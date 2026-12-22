#![forbid(unsafe_code)]

//! Structured logging service for Cordis.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt;
#[cfg(not(target_arch = "wasm32"))]
use std::fs::{self, File, OpenOptions};
#[cfg(not(target_arch = "wasm32"))]
use std::io::{self, BufWriter, Write};
#[cfg(not(target_arch = "wasm32"))]
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use serde::{Deserialize, Serialize};

pub const DEFAULT_BUFFER_SIZE: usize = 1_000;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum LoggerLevel {
    Off = u8::MAX,
    Error = 0,
    Warn = 1,
    Info = 2,
    Debug = 3,
}
impl LoggerLevel {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "off" => Some(Self::Off),
            "error" => Some(Self::Error),
            "warn" => Some(Self::Warn),
            "info" => Some(Self::Info),
            "debug" => Some(Self::Debug),
            _ => None,
        }
    }
}

fn parse_level(s: &str) -> Option<u8> {
    let t = s.trim();
    LoggerLevel::parse(t)
        .map(LoggerLevel::as_u8)
        .or_else(|| t.parse::<u8>().ok().filter(|&l| l <= u8::MAX - 2))
}

fn lookup_prefix<'a>(mut name: &'a str, mut get: impl FnMut(&'a str) -> Option<u8>) -> Option<u8> {
    loop {
        if let Some(level) = get(name) {
            return Some(level);
        }
        name = name.rsplit_once(':')?.0.trim_end_matches(':');
        if name.is_empty() {
            return None;
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LogLevelFilter {
    default_level: Option<u8>,
    targets: HashMap<String, u8>,
}
impl LogLevelFilter {
    pub fn parse(value: &str) -> Option<Self> {
        Self::parse_strict(value).ok()
    }
    pub fn parse_strict(value: &str) -> Result<Self, String> {
        let mut f = Self::default();
        let mut saw = false;
        for part in value
            .trim()
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            saw = true;
            let (t, raw) = part
                .split_once('=')
                .map_or(("*", part), |(a, b)| (a.trim(), b));
            if t.is_empty() {
                return Err(format!("empty target in {part:?}"));
            }
            let lvl = parse_level(raw).ok_or_else(|| format!("invalid level in {part:?}"))?;
            if t == "*" || t.eq_ignore_ascii_case("default") {
                f.default_level = Some(lvl);
            } else {
                f.targets.insert(t.to_owned(), lvl);
            }
        }
        saw.then_some(f)
            .ok_or_else(|| "empty log level filter".into())
    }
    pub const fn default_level(&self) -> Option<u8> {
        self.default_level
    }
    pub fn targets(&self) -> impl Iterator<Item = (&str, u8)> {
        self.targets.iter().map(|(k, &v)| (k.as_str(), v))
    }
    pub fn effective_level(&self, name: &str) -> Option<u8> {
        lookup_prefix(name, |k| self.targets.get(k).copied()).or(self.default_level)
    }
}

fn env_filter(get: impl Fn(&str) -> Option<String>) -> Option<LogLevelFilter> {
    ["CORDIS_LOG_LEVEL", "LOG_LEVEL"]
        .into_iter()
        .find_map(|k| get(k).and_then(|v| LogLevelFilter::parse(&v)))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LogValue {
    String(String),
}
impl LogValue {
    pub fn as_str(&self) -> &str {
        let Self::String(s) = self;
        s
    }
}
impl fmt::Display for LogValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
impl From<String> for LogValue {
    fn from(v: String) -> Self {
        Self::String(v)
    }
}
impl From<&str> for LogValue {
    fn from(v: &str) -> Self {
        Self::String(v.to_owned())
    }
}

mod arc_str_serde {
    use serde::{Deserialize, Deserializer, Serializer};
    use std::sync::Arc;
    pub fn serialize<S: Serializer>(v: &Arc<str>, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(v)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Arc<str>, D::Error> {
        String::deserialize(d).map(Arc::from)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExporterConfig {
    pub levels: Option<BTreeMap<String, u8>>,
    pub format: OutputFormat,
}
impl ExporterConfig {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn with_default_level(mut self, level: u8) -> Self {
        self.levels
            .get_or_insert_default()
            .insert("default".into(), level);
        self
    }
    pub fn with_level_filter(mut self, filter: &LogLevelFilter) -> Self {
        let map = self.levels.get_or_insert_default();
        if let Some(d) = filter.default_level() {
            map.insert("default".into(), d);
        }
        map.extend(filter.targets().map(|(t, l)| (t.to_owned(), l)));
        self
    }
    pub fn with_format(mut self, format: OutputFormat) -> Self {
        self.format = format;
        self
    }
    pub fn effective_level(&self, name: &str, fallback: Option<u8>) -> u8 {
        self.levels
            .as_ref()
            .and_then(|m| {
                lookup_prefix(name, |k| m.get(k).copied()).or_else(|| m.get("default").copied())
            })
            .or(fallback)
            .unwrap_or(LoggerLevel::Info.as_u8())
    }
}

pub trait Exporter: Send + Sync {
    fn config(&self) -> ExporterConfig {
        ExporterConfig::default()
    }
    fn export(&self, message: &Message) -> Result<(), String>;
    fn flush(&self) {}
}

struct Entry {
    id: u64,
    exp: Arc<dyn Exporter>,
    cfg: ExporterConfig,
    ok: AtomicU64,
    err: AtomicU64,
}
#[derive(Default)]
struct State {
    exporters: Vec<Arc<Entry>>,
    console_id: Option<u64>,
    env_filter: Option<LogLevelFilter>,
    buf_cap: usize,
    buf: VecDeque<Message>,
    next_id: u64,
}

#[derive(Clone)]
pub struct LoggerService {
    inner: Arc<(Mutex<State>, AtomicU64)>,
}
impl Default for LoggerService {
    fn default() -> Self {
        Self::new()
    }
}
impl LoggerService {
    pub fn new() -> Self {
        #[cfg(not(target_arch = "wasm32"))]
        let env_filter = env_filter(|k| std::env::var(k).ok());
        #[cfg(target_arch = "wasm32")]
        let env_filter = None;
        let console = Arc::new(Entry {
            id: 1,
            exp: Arc::new(ConsoleExporter::new()),
            cfg: ExporterConfig::default(),
            ok: AtomicU64::new(0),
            err: AtomicU64::new(0),
        });
        let state = State {
            exporters: vec![console],
            console_id: Some(1),
            env_filter,
            buf_cap: DEFAULT_BUFFER_SIZE,
            buf: VecDeque::new(),
            next_id: 1,
        };
        Self {
            inner: Arc::new((Mutex::new(state), AtomicU64::new(0))),
        }
    }
    pub fn console_exporter_id(&self) -> Option<u64> {
        lock(&self.inner.0).console_id
    }
    pub fn has_external_exporter(&self) -> bool {
        !lock(&self.inner.0).exporters.is_empty()
    }
    pub fn sequence_number(&self) -> u64 {
        self.inner.1.load(Ordering::Acquire)
    }
    pub fn register_exporter(&self, exp: Arc<dyn Exporter>) -> u64 {
        let mut s = lock(&self.inner.0);
        s.next_id += 1;
        let (id, cfg) = (s.next_id, exp.config());
        s.exporters.push(Arc::new(Entry {
            id,
            exp,
            cfg,
            ok: AtomicU64::new(0),
            err: AtomicU64::new(0),
        }));
        id
    }
    pub fn remove_exporter(&self, id: u64) -> bool {
        let mut s = lock(&self.inner.0);
        let n = s.exporters.len();
        s.exporters.retain(|e| e.id != id);
        let removed = s.exporters.len() != n;
        if removed && s.console_id == Some(id) {
            s.console_id = None;
        }
        removed
    }
    pub fn refresh_env_log_filter_from<F: Fn(&str) -> Option<String>>(&self, get_var: F) {
        lock(&self.inner.0).env_filter = env_filter(get_var);
    }
    pub fn set_buffer_size(&self, capacity: usize) {
        let mut s = lock(&self.inner.0);
        s.buf_cap = capacity;
        while s.buf.len() > capacity {
            s.buf.pop_front();
        }
    }
    pub fn buffer_snapshot(&self) -> Vec<Message> {
        lock(&self.inner.0).buf.iter().cloned().collect()
    }
    pub fn flush(&self) {
        for e in lock(&self.inner.0).exporters.clone() {
            e.exp.flush();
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
        let msg = Message {
            sn: 0,
            ts: 0,
            name: Arc::from(name),
            kind,
            level,
            args,
            fiber: fiber.map(str::to_owned),
            bindings: bindings.clone(),
        };
        self.dispatch(msg, level_override, false);
    }
    fn dispatch(&self, mut msg: Message, level_override: Option<u8>, is_report: bool) {
        let (exporters, filter) = {
            let s = lock(&self.inner.0);
            (s.exporters.clone(), s.env_filter.clone())
        };
        let env_lvl = filter.as_ref().and_then(|f| f.effective_level(&msg.name));
        let mut emitted = false;
        let mut stamp = |m: &mut Message| {
            if !emitted {
                m.sn = self.inner.1.fetch_add(1, Ordering::Relaxed) + 1;
                m.ts = now_ms();
                emitted = true;
            }
        };
        let mut failures = Vec::new();
        for e in &exporters {
            let target = e.cfg.effective_level(&msg.name, env_lvl.or(level_override));
            if target == LoggerLevel::Off.as_u8() || target < msg.level {
                continue;
            }
            stamp(&mut msg);
            match e.exp.export(&msg) {
                Ok(()) if !is_report => {
                    e.ok.fetch_max(msg.sn, Ordering::AcqRel);
                }
                Err(err) if !is_report => {
                    let (rep, ok) = (e.err.load(Ordering::Acquire), e.ok.load(Ordering::Acquire));
                    if rep == 0 || (rep < ok && ok < msg.sn) {
                        e.err.store(msg.sn, Ordering::Release);
                        failures.push(err);
                    }
                }
                _ => {}
            }
        }
        let mut s = lock(&self.inner.0);
        if s.buf_cap > 0 {
            let fb = env_lvl
                .or(level_override)
                .unwrap_or(LoggerLevel::Info.as_u8());
            if exporters.is_empty() && fb != LoggerLevel::Off.as_u8() && fb >= msg.level {
                stamp(&mut msg);
            }
            if emitted {
                s.buf.push_back(msg);
                while s.buf.len() > s.buf_cap {
                    s.buf.pop_front();
                }
            }
        }
        drop(s);
        for err in failures {
            let rep = Message {
                sn: 0,
                ts: 0,
                name: Arc::from("logger"),
                kind: LoggerType::Error,
                level: 0,
                args: vec![LogValue::String(err)],
                fiber: None,
                bindings: BTreeMap::new(),
            };
            self.dispatch(rep, None, true);
        }
    }
}

fn now_ms() -> u64 {
    #[cfg(not(target_arch = "wasm32"))]
    return std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64);
    #[cfg(target_arch = "wasm32")]
    0
}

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
        self.service.log_with_bindings(
            kind,
            level,
            args,
            &self.name,
            None,
            self.level,
            &self.bindings,
        );
    }
}

fn push_sanitized(out: &mut String, input: &str) {
    for ch in input.chars() {
        match ch {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\x1b' => out.push_str("\\x1b"),
            c if c.is_control() && c != '\t' => {
                let _ = fmt::Write::write_fmt(out, format_args!("\\u{{{:04x}}}", c as u32));
            }
            c => out.push(c),
        }
    }
}

pub fn render_pretty(msg: &Message) -> String {
    let mut line = format!("[{}] ", msg.kind.badge());
    push_sanitized(&mut line, &msg.name);
    line.push(' ');
    for (i, arg) in msg.args.iter().enumerate() {
        if i > 0 {
            line.push(' ');
        }
        push_sanitized(&mut line, arg.as_str());
    }
    for (k, v) in &msg.bindings {
        line.push(' ');
        push_sanitized(&mut line, k);
        line.push('=');
        push_sanitized(&mut line, v.as_str());
    }
    line
}

pub fn render_json(msg: &Message) -> String {
    #[derive(Serialize)]
    struct Rec<'a> {
        sn: u64,
        ts: u64,
        #[serde(rename = "type")]
        kind: LoggerType,
        level: u8,
        name: &'a str,
        msg: String,
        #[serde(flatten)]
        bindings: BTreeMap<&'a str, &'a str>,
    }
    let body = msg
        .args
        .iter()
        .map(LogValue::as_str)
        .collect::<Vec<_>>()
        .join(" ");
    let bindings = msg
        .bindings
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let rec = Rec {
        sn: msg.sn,
        ts: msg.ts,
        kind: msg.kind,
        level: msg.level,
        name: &msg.name,
        msg: body,
        bindings,
    };
    #[cfg(not(target_arch = "wasm32"))]
    return sonic_rs::to_string(&rec).unwrap_or_else(|_| "{}".into());
    #[cfg(target_arch = "wasm32")]
    serde_json::to_string(&rec).unwrap_or_else(|_| "{}".into())
}

fn encode_record(format: OutputFormat, msg: &Message) -> Result<Vec<u8>, String> {
    match format {
        OutputFormat::Pretty => Ok(format!("{}\n", render_pretty(msg)).into_bytes()),
        OutputFormat::Json => Ok(format!("{}\n", render_json(msg)).into_bytes()),
        OutputFormat::Postcard => {
            let body = msg.to_postcard().map_err(|e| e.to_string())?;
            let len = u32::try_from(body.len()).map_err(|_| "postcard frame > u32".to_owned())?;
            Ok([&len.to_be_bytes()[..], &body].concat())
        }
    }
}

#[derive(Default)]
pub struct ConsoleExporter {
    config: ExporterConfig,
}
impl ConsoleExporter {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn with_config(config: ExporterConfig) -> Self {
        Self { config }
    }
}
impl Exporter for ConsoleExporter {
    fn config(&self) -> ExporterConfig {
        self.config.clone()
    }
    fn export(&self, msg: &Message) -> Result<(), String> {
        let bytes = encode_record(self.config.format, msg)?;
        #[cfg(not(target_arch = "wasm32"))]
        {
            let wr = |w: &mut dyn Write| w.write_all(&bytes).and_then(|()| w.flush());
            let r = if matches!(msg.kind, LoggerType::Error | LoggerType::Warn) {
                wr(&mut io::stderr().lock())
            } else {
                wr(&mut io::stdout().lock())
            };
            r.map_err(|e| e.to_string())
        }
        #[cfg(target_arch = "wasm32")]
        {
            let _ = bytes;
            Ok(())
        }
    }
    fn flush(&self) {
        #[cfg(not(target_arch = "wasm32"))]
        let _ = (io::stdout().flush(), io::stderr().flush());
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RotationPolicy {
    #[default]
    None,
    Daily,
    Size(u64),
    DailyOrSize(u64),
}
#[cfg(not(target_arch = "wasm32"))]
impl RotationPolicy {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let err = || format!("invalid log rotation policy \"{raw}\"");
        match raw.trim().to_ascii_lowercase().as_str() {
            "none" => Ok(Self::None),
            "daily" => Ok(Self::Daily),
            t => {
                let (p, s) = t
                    .split_once(':')
                    .map(|(a, b)| (a, b.trim()))
                    .ok_or_else(err)?;
                let b = cordis_env::parse_byte_size(s).map_err(|_| err())?;
                let u = s.trim_start_matches(|c: char| c.is_ascii_digit()).trim();
                let ok = b > 0 && matches!(u, "" | "b" | "kb" | "mb" | "gb");
                match p {
                    "size" if ok => Ok(Self::Size(b)),
                    "daily-or-size" if ok => Ok(Self::DailyOrSize(b)),
                    _ => Err(err()),
                }
            }
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone, Default)]
pub struct FileExporterConfig {
    pub path: PathBuf,
    pub rotation: RotationPolicy,
    pub max_files: Option<usize>,
    pub exporter: ExporterConfig,
}
#[cfg(not(target_arch = "wasm32"))]
impl FileExporterConfig {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            ..Self::default()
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

#[cfg(not(target_arch = "wasm32"))]
type Sink = (BufWriter<File>, u64, u64, u64);

#[cfg(not(target_arch = "wasm32"))]
pub struct FileExporter {
    config: FileExporterConfig,
    state: Mutex<Sink>,
}
#[cfg(not(target_arch = "wasm32"))]
impl FileExporter {
    pub fn new(config: FileExporterConfig) -> io::Result<Self> {
        if let Some(p) = config.path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(p)?;
        }
        let f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&config.path)?;
        let len = f.metadata().map_or(0, |m| m.len());
        Ok(Self {
            config,
            state: Mutex::new((BufWriter::new(f), len, now_ms() / 86_400_000, 0)),
        })
    }
    fn maybe_rotate(&self, s: &mut Sink, ts: u64, n: usize) -> io::Result<()> {
        let day = ts / 86_400_000;
        let over = |lim| s.1.saturating_add(n as u64) > lim;
        let due = s.1 > 0
            && match self.config.rotation {
                RotationPolicy::None => false,
                RotationPolicy::Daily => day > s.2,
                RotationPolicy::Size(lim) => over(lim),
                RotationPolicy::DailyOrSize(lim) => day > s.2 || over(lim),
            };
        if !due {
            return Ok(());
        }
        s.0.flush()?;
        s.3 += 1;
        let p = &self.config.path;
        let name = p.file_name().unwrap_or_default().to_string_lossy();
        let _ = fs::rename(p, p.with_file_name(format!("{name}.{day}.{}", s.3)));
        let f = OpenOptions::new().create(true).append(true).open(p)?;
        *s = (BufWriter::new(f), 0, day, s.3);
        if let (Some(max), Some(dir)) = (self.config.max_files, p.parent())
            && let Ok(entries) = fs::read_dir(dir)
        {
            let pre = format!("{name}.");
            let mut rot: Vec<_> = entries
                .flatten()
                .map(|e| e.path())
                .filter(|x| {
                    x.file_name()
                        .and_then(|f| f.to_str())
                        .is_some_and(|f| f.starts_with(&pre))
                })
                .collect();
            rot.sort();
            for old in rot.into_iter().rev().skip(max) {
                let _ = fs::remove_file(old);
            }
        }
        Ok(())
    }
}
#[cfg(not(target_arch = "wasm32"))]
impl Exporter for FileExporter {
    fn config(&self) -> ExporterConfig {
        self.config.exporter.clone()
    }
    fn export(&self, msg: &Message) -> Result<(), String> {
        let bytes = encode_record(self.config.exporter.format, msg)?;
        let mut s = lock(&self.state);
        self.maybe_rotate(&mut s, msg.ts, bytes.len())
            .map_err(|e| e.to_string())?;
        s.0.write_all(&bytes).map_err(|e| e.to_string())?;
        s.1 = s.1.saturating_add(bytes.len() as u64);
        Ok(())
    }
    fn flush(&self) {
        let _ = lock(&self.state).0.flush();
    }
}

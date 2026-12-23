#![forbid(unsafe_code)]

//! Structured logging service for Cordis.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt;
#[cfg(not(target_arch = "wasm32"))]
use std::fs::{self, File, OpenOptions};
#[cfg(not(target_arch = "wasm32"))]
use std::io::{self, BufWriter, Write};
#[cfg(not(target_arch = "wasm32"))]
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use serde::{Deserialize, Serialize};

pub const DEFAULT_BUFFER_SIZE: usize = 1_000;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
  m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn read_lock<T>(rw: &RwLock<T>) -> RwLockReadGuard<'_, T> {
  rw.read().unwrap_or_else(PoisonError::into_inner)
}

fn write_lock<T>(rw: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
  rw.write().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LoggerType {
  Error,
  Warn,
  Info,
  Debug,
  Trace,
}
impl LoggerType {
  pub const fn badge(self) -> char {
    match self {
      Self::Error => 'E',
      Self::Warn => 'W',
      Self::Info => 'I',
      Self::Debug => 'D',
      Self::Trace => 'T',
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
  Trace = 4,
}
impl LoggerLevel {
  pub const fn as_u8(self) -> u8 {
    self as u8
  }
  pub fn parse(value: &str) -> Option<Self> {
    match value.trim().to_ascii_lowercase().as_str() {
      "off" | "silent" => Some(Self::Off),
      "error" => Some(Self::Error),
      "warn" => Some(Self::Warn),
      "info" => Some(Self::Info),
      "debug" => Some(Self::Debug),
      "trace" => Some(Self::Trace),
      _ => None,
    }
  }
}

fn parse_level(s: &str) -> Option<u8> {
  let t = s.trim();
  LoggerLevel::parse(t).map(LoggerLevel::as_u8).or_else(|| t.parse::<u8>().ok().filter(|&l| l <= u8::MAX - 2))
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
    for part in value.trim().split(',').map(str::trim).filter(|s| !s.is_empty()) {
      saw = true;
      let (t, raw) = part.split_once('=').map_or(("*", part), |(a, b)| (a.trim(), b));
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
    saw.then_some(f).ok_or_else(|| "empty log level filter".into())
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
  ["CORDIS_LOG_LEVEL", "LOG_LEVEL", "RUST_LOG"].into_iter().find_map(|k| get(k).and_then(|v| LogLevelFilter::parse(&v)))
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum LogValue {
  String(String),
  Int(i64),
  Uint(u64),
  Float(f64),
  Bool(bool),
  Null,
}
impl LogValue {
  pub fn as_str(&self) -> Option<&str> {
    match self {
      Self::String(s) => Some(s.as_str()),
      _ => None,
    }
  }
}
impl fmt::Display for LogValue {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::String(s) => f.write_str(s),
      Self::Int(v) => write!(f, "{v}"),
      Self::Uint(v) => write!(f, "{v}"),
      Self::Float(v) => write!(f, "{v}"),
      Self::Bool(v) => write!(f, "{v}"),
      Self::Null => f.write_str("null"),
    }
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
impl From<i8> for LogValue {
  fn from(v: i8) -> Self {
    Self::Int(i64::from(v))
  }
}
impl From<i16> for LogValue {
  fn from(v: i16) -> Self {
    Self::Int(i64::from(v))
  }
}
impl From<i32> for LogValue {
  fn from(v: i32) -> Self {
    Self::Int(i64::from(v))
  }
}
impl From<i64> for LogValue {
  fn from(v: i64) -> Self {
    Self::Int(v)
  }
}
impl From<isize> for LogValue {
  fn from(v: isize) -> Self {
    Self::Int(v as i64)
  }
}
impl From<u8> for LogValue {
  fn from(v: u8) -> Self {
    Self::Uint(u64::from(v))
  }
}
impl From<u16> for LogValue {
  fn from(v: u16) -> Self {
    Self::Uint(u64::from(v))
  }
}
impl From<u32> for LogValue {
  fn from(v: u32) -> Self {
    Self::Uint(u64::from(v))
  }
}
impl From<u64> for LogValue {
  fn from(v: u64) -> Self {
    Self::Uint(v)
  }
}
impl From<usize> for LogValue {
  fn from(v: usize) -> Self {
    Self::Uint(v as u64)
  }
}
impl From<f32> for LogValue {
  fn from(v: f32) -> Self {
    Self::Float(f64::from(v))
  }
}
impl From<f64> for LogValue {
  fn from(v: f64) -> Self {
    Self::Float(v)
  }
}
impl From<bool> for LogValue {
  fn from(v: bool) -> Self {
    Self::Bool(v)
  }
}
impl<T: Into<LogValue>> From<Option<T>> for LogValue {
  fn from(v: Option<T>) -> Self {
    match v {
      Some(inner) => inner.into(),
      None => Self::Null,
    }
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

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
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
    let (msg, trailing) = postcard::take_from_bytes(bytes)?;
    if !trailing.is_empty() {
      return Err(postcard::Error::DeserializeBadEncoding);
    }
    Ok(msg)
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
    self.levels.get_or_insert_default().insert("default".into(), level);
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
    self.levels.as_ref().and_then(|m| lookup_prefix(name, |k| m.get(k).copied()).or_else(|| m.get("default").copied())).or(fallback).unwrap_or(LoggerLevel::Info.as_u8())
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
struct RegistrySnapshot {
  exporters: Vec<Arc<Entry>>,
  env_filter: Option<LogLevelFilter>,
}

struct Registry {
  snapshot: Arc<RegistrySnapshot>,
  console_id: Option<u64>,
  next_id: u64,
}

struct BufferState {
  cap: usize,
  buf: VecDeque<Arc<Message>>,
}

struct ServiceInner {
  registry: RwLock<Registry>,
  buffer_cap: AtomicUsize,
  buffer: Mutex<BufferState>,
  seq: AtomicU64,
}

#[derive(Clone)]
pub struct LoggerService {
  inner: Arc<ServiceInner>,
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
    let console = Arc::new(Entry { id: 1, exp: Arc::new(ConsoleExporter::new()), cfg: ExporterConfig::default(), ok: AtomicU64::new(0), err: AtomicU64::new(0) });
    let snapshot = Arc::new(RegistrySnapshot { exporters: vec![console], env_filter });
    Self {
      inner: Arc::new(ServiceInner {
        registry: RwLock::new(Registry { snapshot, console_id: Some(1), next_id: 1 }),
        buffer_cap: AtomicUsize::new(DEFAULT_BUFFER_SIZE),
        buffer: Mutex::new(BufferState { cap: DEFAULT_BUFFER_SIZE, buf: VecDeque::new() }),
        seq: AtomicU64::new(0),
      }),
    }
  }
  pub fn console_exporter_id(&self) -> Option<u64> {
    read_lock(&self.inner.registry).console_id
  }
  pub fn has_external_exporter(&self) -> bool {
    !read_lock(&self.inner.registry).snapshot.exporters.is_empty()
  }
  pub fn sequence_number(&self) -> u64 {
    self.inner.seq.load(Ordering::Acquire)
  }
  pub fn register_exporter(&self, exp: Arc<dyn Exporter>) -> u64 {
    let mut reg = write_lock(&self.inner.registry);
    reg.next_id += 1;
    let (id, cfg) = (reg.next_id, exp.config());
    let mut exporters = reg.snapshot.exporters.clone();
    exporters.push(Arc::new(Entry { id, exp, cfg, ok: AtomicU64::new(0), err: AtomicU64::new(0) }));
    reg.snapshot = Arc::new(RegistrySnapshot { exporters, env_filter: reg.snapshot.env_filter.clone() });
    id
  }
  pub fn remove_exporter(&self, id: u64) -> bool {
    let mut reg = write_lock(&self.inner.registry);
    if !reg.snapshot.exporters.iter().any(|e| e.id == id) {
      return false;
    }
    let exporters = reg.snapshot.exporters.iter().filter(|e| e.id != id).cloned().collect();
    reg.snapshot = Arc::new(RegistrySnapshot { exporters, env_filter: reg.snapshot.env_filter.clone() });
    if reg.console_id == Some(id) {
      reg.console_id = None;
    }
    true
  }
  pub fn refresh_env_log_filter_from<F: Fn(&str) -> Option<String>>(&self, get_var: F) {
    let filter = env_filter(get_var);
    let mut reg = write_lock(&self.inner.registry);
    reg.snapshot = Arc::new(RegistrySnapshot { exporters: reg.snapshot.exporters.clone(), env_filter: filter });
  }
  pub fn set_buffer_size(&self, capacity: usize) {
    let mut b = lock(&self.inner.buffer);
    b.cap = capacity;
    self.inner.buffer_cap.store(capacity, Ordering::Release);
    while b.buf.len() > capacity {
      b.buf.pop_front();
    }
  }
  pub fn buffer_snapshot(&self) -> Vec<Message> {
    lock(&self.inner.buffer).buf.iter().map(|m| (**m).clone()).collect()
  }
  pub fn flush(&self) {
    let snap = Arc::clone(&read_lock(&self.inner.registry).snapshot);
    for e in &snap.exporters {
      e.exp.flush();
    }
  }
  pub fn logger(&self, name: impl Into<String>) -> Logger {
    Logger { name: name.into(), level: None, bindings: BTreeMap::new(), service: self.clone() }
  }
  pub fn is_enabled(&self, level: u8, name: &str, level_override: Option<u8>) -> bool {
    let reg = read_lock(&self.inner.registry);
    let snap = &reg.snapshot;
    let env_lvl = snap.env_filter.as_ref().and_then(|f| f.effective_level(name));
    let fallback = env_lvl.or(level_override);
    if snap.exporters.is_empty() {
      if self.inner.buffer_cap.load(Ordering::Acquire) == 0 {
        return false;
      }
      let fb = fallback.unwrap_or(LoggerLevel::Info.as_u8());
      return fb != LoggerLevel::Off.as_u8() && fb >= level;
    }
    snap.exporters.iter().any(|e| {
      let target = e.cfg.effective_level(name, fallback);
      target != LoggerLevel::Off.as_u8() && target >= level
    })
  }
  #[allow(clippy::too_many_arguments)]
  pub fn log_with_bindings(&self, kind: LoggerType, level: u8, args: Vec<LogValue>, name: &str, fiber: Option<&str>, level_override: Option<u8>, bindings: &BTreeMap<String, LogValue>) {
    self.dispatch(kind, level, args, name, fiber, level_override, bindings, None::<std::iter::Empty<(String, LogValue)>>, false);
  }
  #[allow(clippy::too_many_arguments)]
  fn dispatch<I, K>(
    &self, kind: LoggerType, level: u8, args: Vec<LogValue>, name: &str, fiber: Option<&str>, level_override: Option<u8>, bindings: &BTreeMap<String, LogValue>, extra_fields: Option<I>,
    is_report: bool,
  ) where
    I: IntoIterator<Item = (K, LogValue)>,
    K: Into<String>,
  {
    let snap = Arc::clone(&read_lock(&self.inner.registry).snapshot);
    let env_lvl = snap.env_filter.as_ref().and_then(|f| f.effective_level(name));
    let fallback = env_lvl.or(level_override);

    let mut args = Some(args);
    let mut extra_fields = extra_fields;
    let mut msg: Option<Arc<Message>> = None;
    let mut make_msg = || {
      let mut merged = bindings.clone();
      if let Some(fields) = extra_fields.take() {
        for (k, v) in fields {
          merged.insert(k.into(), v);
        }
      }
      Arc::new(Message {
        sn: self.inner.seq.fetch_add(1, Ordering::Relaxed) + 1,
        ts: now_ms(),
        name: Arc::from(name),
        kind,
        level,
        args: args.take().unwrap_or_default(),
        fiber: fiber.map(str::to_owned),
        bindings: merged,
      })
    };

    let mut failures = Vec::new();
    for e in &snap.exporters {
      let target = e.cfg.effective_level(name, fallback);
      if target == LoggerLevel::Off.as_u8() || target < level {
        continue;
      }
      let m = msg.get_or_insert_with(&mut make_msg);
      match e.exp.export(m) {
        Ok(()) if !is_report => {
          e.ok.fetch_max(m.sn, Ordering::AcqRel);
        }
        Err(err) if !is_report => {
          let (rep, ok) = (e.err.load(Ordering::Acquire), e.ok.load(Ordering::Acquire));
          if rep == 0 || (rep < ok && ok < m.sn) {
            e.err.store(m.sn, Ordering::Release);
            failures.push(err);
          }
        }
        _ => {}
      }
    }

    if self.inner.buffer_cap.load(Ordering::Acquire) > 0 {
      if snap.exporters.is_empty() {
        let fb = fallback.unwrap_or(LoggerLevel::Info.as_u8());
        if fb != LoggerLevel::Off.as_u8() && fb >= level {
          let _ = msg.get_or_insert_with(&mut make_msg);
        }
      }
      if let Some(m) = msg {
        let mut b = lock(&self.inner.buffer);
        if b.cap > 0 {
          b.buf.push_back(m);
          while b.buf.len() > b.cap {
            b.buf.pop_front();
          }
        }
      }
    }

    if !failures.is_empty() {
      let empty = BTreeMap::new();
      for err in failures {
        self.dispatch(LoggerType::Error, 0, vec![LogValue::String(err)], "logger", None, None, &empty, None::<std::iter::Empty<(String, LogValue)>>, true);
      }
    }
  }
}

fn now_ms() -> u64 {
  #[cfg(not(target_arch = "wasm32"))]
  return std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64);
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
  pub fn trace(&self, args: Vec<LogValue>) {
    self.log(LoggerType::Trace, 4, args);
  }
  pub fn is_enabled(&self, level: u8) -> bool {
    self.service.is_enabled(level, &self.name, self.level)
  }
  pub fn log(&self, kind: LoggerType, level: u8, args: Vec<LogValue>) {
    self.service.log_with_bindings(kind, level, args, &self.name, None, self.level, &self.bindings);
  }
  pub fn error_fields<K: Into<String>>(&self, args: Vec<LogValue>, fields: impl IntoIterator<Item = (K, LogValue)>) {
    self.log_with_fields(LoggerType::Error, 0, args, fields);
  }
  pub fn warn_fields<K: Into<String>>(&self, args: Vec<LogValue>, fields: impl IntoIterator<Item = (K, LogValue)>) {
    self.log_with_fields(LoggerType::Warn, 1, args, fields);
  }
  pub fn info_fields<K: Into<String>>(&self, args: Vec<LogValue>, fields: impl IntoIterator<Item = (K, LogValue)>) {
    self.log_with_fields(LoggerType::Info, 2, args, fields);
  }
  pub fn debug_fields<K: Into<String>>(&self, args: Vec<LogValue>, fields: impl IntoIterator<Item = (K, LogValue)>) {
    self.log_with_fields(LoggerType::Debug, 3, args, fields);
  }
  pub fn trace_fields<K: Into<String>>(&self, args: Vec<LogValue>, fields: impl IntoIterator<Item = (K, LogValue)>) {
    self.log_with_fields(LoggerType::Trace, 4, args, fields);
  }
  pub fn log_with_fields<K: Into<String>>(&self, kind: LoggerType, level: u8, args: Vec<LogValue>, fields: impl IntoIterator<Item = (K, LogValue)>) {
    self.service.dispatch(kind, level, args, &self.name, None, self.level, &self.bindings, Some(fields), false);
  }
}

fn push_sanitized(out: &mut String, input: &str) {
  if !input.chars().any(|c| c.is_control() && c != '\t') {
    out.push_str(input);
    return;
  }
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

fn push_pretty_value(out: &mut String, value: &LogValue) {
  match value {
    LogValue::String(s) => push_sanitized(out, s),
    scalar => {
      let _ = fmt::Write::write_fmt(out, format_args!("{scalar}"));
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
    push_pretty_value(&mut line, arg);
  }
  for (k, v) in &msg.bindings {
    line.push(' ');
    push_sanitized(&mut line, k);
    line.push('=');
    push_pretty_value(&mut line, v);
  }
  line
}

pub fn render_json(msg: &Message) -> String {
  struct JsonLogValue<'a>(&'a LogValue);
  impl Serialize for JsonLogValue<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
      match self.0 {
        LogValue::String(s) => serializer.serialize_str(s),
        LogValue::Int(v) => serializer.serialize_i64(*v),
        LogValue::Uint(v) => serializer.serialize_u64(*v),
        LogValue::Float(v) if v.is_finite() => serializer.serialize_f64(*v),
        LogValue::Float(_) | LogValue::Null => serializer.serialize_none(),
        LogValue::Bool(v) => serializer.serialize_bool(*v),
      }
    }
  }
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
    bindings: BTreeMap<&'a str, JsonLogValue<'a>>,
  }
  let mut body = String::new();
  for (i, arg) in msg.args.iter().enumerate() {
    if i > 0 {
      body.push(' ');
    }
    match arg {
      LogValue::String(s) => body.push_str(s),
      scalar => {
        let _ = fmt::Write::write_fmt(&mut body, format_args!("{scalar}"));
      }
    }
  }
  let bindings = msg.bindings.iter().map(|(k, v)| (k.as_str(), JsonLogValue(v))).collect();
  let rec = Rec { sn: msg.sn, ts: msg.ts, kind: msg.kind, level: msg.level, name: &msg.name, msg: body, bindings };
  serde_json::to_string(&rec).unwrap_or_else(|_| "{}".into())
}

fn encode_record(format: OutputFormat, msg: &Message) -> Result<Vec<u8>, String> {
  match format {
    OutputFormat::Pretty => {
      let mut s = render_pretty(msg);
      s.push('\n');
      Ok(s.into_bytes())
    }
    OutputFormat::Json => {
      let mut s = render_json(msg);
      s.push('\n');
      Ok(s.into_bytes())
    }
    OutputFormat::Postcard => {
      let body = msg.to_postcard().map_err(|e| e.to_string())?;
      let len = u32::try_from(body.len()).map_err(|_| "postcard frame > u32".to_owned())?;
      Ok([&len.to_be_bytes()[..], &body].concat())
    }
  }
}

#[cfg(not(target_arch = "wasm32"))]
const CONSOLE_BUF_CAPACITY: usize = 8 * 1024;

#[cfg(not(target_arch = "wasm32"))]
enum ConsoleSink {
  Stdio { stdout: Mutex<BufWriter<io::Stdout>>, stderr: Mutex<BufWriter<io::Stderr>> },
  Custom(Mutex<BufWriter<Box<dyn Write + Send>>>),
}

pub struct ConsoleExporter {
  config: ExporterConfig,
  #[cfg(not(target_arch = "wasm32"))]
  sink: ConsoleSink,
}
impl Default for ConsoleExporter {
  fn default() -> Self {
    Self::with_config(ExporterConfig::default())
  }
}
impl ConsoleExporter {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn with_config(config: ExporterConfig) -> Self {
    Self {
      config,
      #[cfg(not(target_arch = "wasm32"))]
      sink: ConsoleSink::Stdio { stdout: Mutex::new(BufWriter::with_capacity(CONSOLE_BUF_CAPACITY, io::stdout())), stderr: Mutex::new(BufWriter::with_capacity(CONSOLE_BUF_CAPACITY, io::stderr())) },
    }
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub fn with_writer<W: Write + Send + 'static>(config: ExporterConfig, writer: W) -> Self {
    Self { config, sink: ConsoleSink::Custom(Mutex::new(BufWriter::with_capacity(CONSOLE_BUF_CAPACITY, Box::new(writer)))) }
  }
}
#[cfg(not(target_arch = "wasm32"))]
impl Drop for ConsoleExporter {
  fn drop(&mut self) {
    self.flush();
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
      let immediate = matches!(msg.kind, LoggerType::Error | LoggerType::Warn);
      let wr = |w: &mut dyn Write| -> io::Result<()> {
        w.write_all(&bytes)?;
        if immediate {
          w.flush()?;
        }
        Ok(())
      };
      let r = match &self.sink {
        ConsoleSink::Stdio { stdout, stderr } => {
          if immediate {
            wr(&mut *lock(stderr))
          } else {
            wr(&mut *lock(stdout))
          }
        }
        ConsoleSink::Custom(writer) => wr(&mut *lock(writer)),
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
    match &self.sink {
      ConsoleSink::Stdio { stdout, stderr } => {
        let _ = lock(stdout).flush();
        let _ = lock(stderr).flush();
      }
      ConsoleSink::Custom(writer) => {
        let _ = lock(writer).flush();
      }
    }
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
fn parse_byte_size(input: &str) -> Option<u64> {
  let trimmed = input.trim();
  let bytes = trimmed.as_bytes();
  if bytes.is_empty() || bytes[0] == b'-' {
    return None;
  }
  let (mut i, mut count) = (0usize, 0u64);
  while i < bytes.len() && bytes[i].is_ascii_digit() {
    count = count.checked_mul(10)?.checked_add(u64::from(bytes[i] - b'0'))?;
    i += 1;
  }
  if i == 0 {
    return None;
  }
  while i < bytes.len() && bytes[i].is_ascii_whitespace() {
    i += 1;
  }
  let mult: u64 = match trimmed[i..].to_ascii_lowercase().as_str() {
    "" | "b" => 1,
    "kb" | "kib" => 1 << 10,
    "mb" | "mib" => 1 << 20,
    "gb" | "gib" => 1 << 30,
    "tb" | "tib" => 1 << 40,
    _ => return None,
  };
  count.checked_mul(mult)
}

#[cfg(not(target_arch = "wasm32"))]
impl RotationPolicy {
  pub fn parse(raw: &str) -> Result<Self, String> {
    let err = || format!("invalid log rotation policy \"{raw}\"");
    match raw.trim().to_ascii_lowercase().as_str() {
      "none" => Ok(Self::None),
      "daily" => Ok(Self::Daily),
      t => {
        let (p, s) = t.split_once(':').map(|(a, b)| (a, b.trim())).ok_or_else(err)?;
        let b = parse_byte_size(s).ok_or_else(err)?;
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
    Self { path: path.into(), ..Self::default() }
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
fn open_log_file_nofollow(path: &Path) -> io::Result<(File, fs::Metadata)> {
  let mut opts = OpenOptions::new();
  opts.create(true).append(true);
  #[cfg(unix)]
  {
    use std::os::unix::fs::OpenOptionsExt as _;
    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    const FLAGS: i32 = 0x10000 | 0x800;
    #[cfg(all(
      target_os = "linux",
      not(any(
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "mips",
        target_arch = "mips64",
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "sparc",
        target_arch = "sparc64"
      ))
    ))]
    const FLAGS: i32 = 0x20000 | 0x800;
    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "netbsd", target_os = "openbsd", target_os = "dragonfly"))]
    const FLAGS: i32 = 0x0100 | 0x0004;
    #[cfg(not(any(
      all(target_os = "linux", not(any(target_arch = "mips", target_arch = "mips64", target_arch = "powerpc", target_arch = "powerpc64", target_arch = "sparc", target_arch = "sparc64"))),
      target_os = "macos",
      target_os = "ios",
      target_os = "freebsd",
      target_os = "netbsd",
      target_os = "openbsd",
      target_os = "dragonfly"
    )))]
    const FLAGS: i32 = 0;
    if FLAGS != 0 {
      opts.custom_flags(FLAGS);
    }
  }
  let file = opts.open(path)?;
  let meta = file.metadata()?;
  if !meta.is_file() {
    return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("log path {} is not a regular file", path.display())));
  }
  Ok((file, meta))
}

#[cfg(not(target_arch = "wasm32"))]
fn parse_rotated_archive(base_name: &str, file_name: &str) -> Option<(u64, u64)> {
  let rest = file_name.strip_prefix(base_name)?.strip_prefix('.')?;
  let (day_s, seq_s) = rest.split_once('.')?;
  if day_s.is_empty() || seq_s.is_empty() || !day_s.bytes().all(|b| b.is_ascii_digit()) || !seq_s.bytes().all(|b| b.is_ascii_digit()) {
    return None;
  }
  let day = day_s.parse::<u64>().ok()?;
  let seq = seq_s.parse::<u64>().ok()?;
  Some((day, seq))
}

#[cfg(not(target_arch = "wasm32"))]
fn max_rotated_seq_for_day(path: &Path, target_day: u64) -> u64 {
  let dir = path.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
  let Ok(entries) = fs::read_dir(dir) else {
    return 0;
  };
  let name = path.file_name().unwrap_or_default().to_string_lossy();
  entries.flatten().filter_map(|e| e.file_name().to_str().and_then(|f| parse_rotated_archive(&name, f))).filter(|&(day, _)| day == target_day).map(|(_, seq)| seq).max().unwrap_or(0)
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
    let (f, meta) = open_log_file_nofollow(&config.path)?;
    let active_day = now_ms() / 86_400_000;
    let initial_seq = max_rotated_seq_for_day(&config.path, active_day);
    Ok(Self { config, state: Mutex::new((BufWriter::new(f), meta.len(), active_day, initial_seq)) })
  }
  fn maybe_rotate(&self, s: &mut Sink, ts: u64, n: usize) -> io::Result<bool> {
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
      if s.1 == 0 && day > s.2 {
        s.2 = day;
        s.3 = max_rotated_seq_for_day(&self.config.path, day);
      }
      return Ok(false);
    }
    s.0.flush()?;
    let p = &self.config.path;
    let archive_day = s.2;
    let mut next_seq = s.3.checked_add(1).ok_or_else(|| io::Error::other("rotation sequence overflow"))?;
    match fs::symlink_metadata(p) {
      Ok(meta) if !meta.is_file() => {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("log path {} is not a regular file", p.display())));
      }
      Ok(_) => {
        let name = p.file_name().unwrap_or_default().to_string_lossy();
        let target = loop {
          let candidate = p.with_file_name(format!("{name}.{archive_day}.{next_seq}"));
          match fs::symlink_metadata(&candidate) {
            Ok(meta) if !meta.is_dir() => {
              next_seq = next_seq.checked_add(1).ok_or_else(|| io::Error::other("rotation sequence overflow"))?;
            }
            Ok(_) => break candidate,
            Err(e) if e.kind() == io::ErrorKind::NotFound => break candidate,
            Err(e) => return Err(e),
          }
        };
        match fs::rename(p, &target) {
          Ok(()) => {}
          Err(e) if e.kind() == io::ErrorKind::NotFound => {}
          Err(e) => return Err(e),
        }
      }
      Err(e) if e.kind() == io::ErrorKind::NotFound => {}
      Err(e) => return Err(e),
    }
    let (new_day, new_seq) = if day > s.2 { (day, max_rotated_seq_for_day(p, day)) } else { (s.2, next_seq) };
    let (f, meta) = open_log_file_nofollow(p)?;
    *s = (BufWriter::new(f), meta.len(), new_day, new_seq);
    Ok(true)
  }
  fn prune_rotated(&self, max: usize) {
    let p = &self.config.path;
    let Some(dir) = p.parent() else { return };
    let dir = if dir.as_os_str().is_empty() { std::path::Path::new(".") } else { dir };
    let Ok(entries) = fs::read_dir(dir) else {
      return;
    };
    let name = p.file_name().unwrap_or_default().to_string_lossy();
    let mut rot: Vec<((u64, u64), PathBuf)> = entries
      .flatten()
      .filter_map(|e| {
        let key = e.file_name().to_str().and_then(|f| parse_rotated_archive(&name, f))?;
        Some((key, e.path()))
      })
      .collect();
    rot.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    for (_, old) in rot.into_iter().rev().skip(max) {
      let _ = fs::remove_file(old);
    }
  }
}
#[cfg(not(target_arch = "wasm32"))]
impl Exporter for FileExporter {
  fn config(&self) -> ExporterConfig {
    self.config.exporter.clone()
  }
  fn export(&self, msg: &Message) -> Result<(), String> {
    let bytes = encode_record(self.config.exporter.format, msg)?;
    let rotated = {
      let mut s = lock(&self.state);
      let rotated = self.maybe_rotate(&mut s, msg.ts, bytes.len()).map_err(|e| e.to_string())?;
      s.0.write_all(&bytes).map_err(|e| e.to_string())?;
      s.1 = s.1.saturating_add(bytes.len() as u64);
      rotated
    };
    if rotated && let Some(max) = self.config.max_files {
      self.prune_rotated(max);
    }
    Ok(())
  }
  fn flush(&self) {
    let _ = lock(&self.state).0.flush();
  }
}

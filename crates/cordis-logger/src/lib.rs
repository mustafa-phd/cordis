#![forbid(unsafe_code)]

//! Structured logging service for Cordis.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use serde::{Deserialize, Serialize};

mod exporters;
pub use exporters::{ConsoleExporter, DEFAULT_QUEUE_CAPACITY};
#[cfg(not(target_arch = "wasm32"))]
pub use exporters::{FileExporter, FileExporterConfig, RotationPolicy};

pub const DEFAULT_BUFFER_SIZE: usize = 1_000;
const BUFFER_SHARDS: usize = 8;
const CACHE_MAX_BITS: u32 = 8;
const CACHE_OVERRIDE_BITS: u32 = 9;
const CACHE_GEN_SHIFT: u32 = CACHE_MAX_BITS + CACHE_OVERRIDE_BITS;
const CACHE_GEN_MASK: u64 = (1u64 << (64 - CACHE_GEN_SHIFT)) - 1;
const CACHE_OVERRIDE_NONE: u64 = 256;

#[inline]
fn pack_level_cache(generation: u64, level_override: Option<u8>, max_level: u8) -> u64 {
  let ov = level_override.map_or(CACHE_OVERRIDE_NONE, u64::from);
  ((generation & CACHE_GEN_MASK) << CACHE_GEN_SHIFT) | (ov << CACHE_MAX_BITS) | u64::from(max_level)
}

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
macro_rules! impl_log_value_from {
  ($variant:ident: $($ty:ty),+ $(,)?) => {
    $(
      impl From<$ty> for LogValue {
        fn from(v: $ty) -> Self {
          Self::$variant(v.into())
        }
      }
    )+
  };
  ($variant:ident as $target:ty: $($ty:ty),+ $(,)?) => {
    $(
      impl From<$ty> for LogValue {
        fn from(v: $ty) -> Self {
          Self::$variant(v as $target)
        }
      }
    )+
  };
}
impl_log_value_from!(String: String, &str);
impl_log_value_from!(Int: i8, i16, i32, i64);
impl_log_value_from!(Int as i64: isize);
impl_log_value_from!(Uint: u8, u16, u32, u64);
impl_log_value_from!(Uint as u64: usize);
impl_log_value_from!(Float: f32, f64);
impl_log_value_from!(Bool: bool);
impl<T: Into<LogValue>> From<Option<T>> for LogValue {
  fn from(v: Option<T>) -> Self {
    v.map_or(Self::Null, Into::into)
  }
}

fn ser_arc<T: ?Sized + Serialize, S: serde::Serializer>(v: &Arc<T>, s: S) -> Result<S::Ok, S::Error> {
  v.as_ref().serialize(s)
}

fn de_arc_str<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Arc<str>, D::Error> {
  String::deserialize(d).map(Arc::from)
}

fn de_arc<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(d: D) -> Result<Arc<T>, D::Error> {
  T::deserialize(d).map(Arc::new)
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Message {
  pub sn: u64,
  pub ts: u64,
  #[serde(serialize_with = "ser_arc", deserialize_with = "de_arc_str")]
  pub name: Arc<str>,
  #[serde(rename = "type")]
  pub kind: LoggerType,
  pub level: u8,
  pub args: Vec<LogValue>,
  pub fiber: Option<String>,
  #[serde(default, serialize_with = "ser_arc", deserialize_with = "de_arc")]
  pub bindings: Arc<BTreeMap<String, LogValue>>,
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

pub const DEFAULT_REDACT_CENSOR: &str = "[Redacted]";

fn wildcard_match<T>(pat: &[T], text: &[T], is_wild: impl Fn(&T) -> bool, eq: impl Fn(&T, &T) -> bool) -> bool {
  let (mut pi, mut ti, mut star) = (0, 0, None);
  while ti < text.len() {
    if pi < pat.len() && is_wild(&pat[pi]) {
      star = Some((pi, ti));
      pi += 1;
    } else if pi < pat.len() && eq(&pat[pi], &text[ti]) {
      pi += 1;
      ti += 1;
    } else if let Some((sp, st)) = star {
      star = Some((sp, st + 1));
      pi = sp + 1;
      ti = st + 1;
    } else {
      return false;
    }
  }
  while pi < pat.len() && is_wild(&pat[pi]) {
    pi += 1;
  }
  pi == pat.len()
}

fn match_segment(pat: &[u8], text: &[u8]) -> bool {
  wildcard_match(pat, text, |&b| b == b'*', u8::eq_ignore_ascii_case)
}

fn match_path(pattern: &str, key: &str) -> bool {
  if pattern.is_empty() {
    return false;
  }
  if !pattern.contains('.') && !key.contains('.') {
    return match_segment(pattern.as_bytes(), key.as_bytes());
  }
  let pat: Vec<&str> = pattern.split('.').collect();
  let segs: Vec<&str> = key.split('.').collect();
  wildcard_match(&pat, &segs, |&s| s == "**", |p, k| match_segment(p.as_bytes(), k.as_bytes()))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RedactConfig {
  pub paths: Vec<String>,
  pub censor: String,
  pub remove: bool,
}
impl Default for RedactConfig {
  fn default() -> Self {
    Self { paths: Vec::new(), censor: DEFAULT_REDACT_CENSOR.to_owned(), remove: false }
  }
}
impl RedactConfig {
  pub fn new(paths: impl IntoIterator<Item = impl Into<String>>) -> Self {
    Self { paths: paths.into_iter().map(Into::into).collect(), ..Self::default() }
  }
  pub fn with_path(mut self, path: impl Into<String>) -> Self {
    self.paths.push(path.into());
    self
  }
  pub fn with_paths(mut self, paths: impl IntoIterator<Item = impl Into<String>>) -> Self {
    self.paths.extend(paths.into_iter().map(Into::into));
    self
  }
  pub fn with_censor(mut self, censor: impl Into<String>) -> Self {
    self.censor = censor.into();
    self
  }
  pub fn with_remove(mut self, remove: bool) -> Self {
    self.remove = remove;
    self
  }
  pub fn is_empty(&self) -> bool {
    self.paths.is_empty()
  }
  pub fn matches(&self, key: &str) -> bool {
    self.paths.iter().any(|p| match_path(p, key))
  }
  pub fn apply_to_map(&self, map: &mut BTreeMap<String, LogValue>) {
    if self.paths.is_empty() {
      return;
    }
    if self.remove {
      map.retain(|k, _| !self.matches(k));
    } else {
      for (k, v) in map.iter_mut() {
        if self.matches(k) {
          *v = LogValue::String(self.censor.clone());
        }
      }
    }
  }
  fn apply_to_arc(&self, bindings: &Arc<BTreeMap<String, LogValue>>) -> Option<Arc<BTreeMap<String, LogValue>>> {
    bindings.keys().any(|k| self.matches(k)).then(|| {
      let mut map = (**bindings).clone();
      self.apply_to_map(&mut map);
      Arc::new(map)
    })
  }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExporterConfig {
  pub levels: Option<HashMap<String, u8>>,
  pub format: OutputFormat,
  pub redact: Option<RedactConfig>,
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
  pub fn with_redact(mut self, redact: RedactConfig) -> Self {
    self.redact = (!redact.is_empty()).then_some(redact);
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
  fn export_shared(&self, message: &Arc<Message>) -> Result<(), String> {
    self.export(message)
  }
  fn flush(&self) {}
}

struct Entry {
  id: u64,
  exp: Arc<dyn Exporter>,
  cfg: ExporterConfig,
  ok: AtomicU64,
  err: AtomicU64,
}

#[derive(Default, Clone)]
struct RegistrySnapshot {
  exporters: Vec<Arc<Entry>>,
  env_filter: Option<LogLevelFilter>,
  redact: Option<Arc<RedactConfig>>,
}

struct Registry {
  snapshot: Arc<RegistrySnapshot>,
  console_id: Option<u64>,
  next_id: u64,
}

#[repr(align(64))]
struct BufferShard(Mutex<VecDeque<Arc<Message>>>);

#[repr(align(64))]
struct CachePadded<T>(T);

struct ServiceInner {
  registry: RwLock<Registry>,
  generation: AtomicU64,
  buffer_cap: AtomicUsize,
  empty_bindings: Arc<BTreeMap<String, LogValue>>,
  logger_name: Arc<str>,
  seq: CachePadded<AtomicU64>,
  buffer_shards: [BufferShard; BUFFER_SHARDS],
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
    let snapshot = Arc::new(RegistrySnapshot { exporters: vec![console], env_filter, redact: None });
    Self {
      inner: Arc::new(ServiceInner {
        registry: RwLock::new(Registry { snapshot, console_id: Some(1), next_id: 1 }),
        generation: AtomicU64::new(1),
        buffer_cap: AtomicUsize::new(DEFAULT_BUFFER_SIZE),
        empty_bindings: Arc::new(BTreeMap::new()),
        logger_name: Arc::from("logger"),
        seq: CachePadded(AtomicU64::new(0)),
        buffer_shards: std::array::from_fn(|_| BufferShard(Mutex::new(VecDeque::new()))),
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
    self.inner.seq.0.load(Ordering::Acquire)
  }
  pub fn register_exporter(&self, exp: Arc<dyn Exporter>) -> u64 {
    let mut reg = write_lock(&self.inner.registry);
    reg.next_id += 1;
    let (id, cfg) = (reg.next_id, exp.config());
    let mut snap = (*reg.snapshot).clone();
    snap.exporters.push(Arc::new(Entry { id, exp, cfg, ok: AtomicU64::new(0), err: AtomicU64::new(0) }));
    reg.snapshot = Arc::new(snap);
    self.inner.generation.fetch_add(1, Ordering::Release);
    id
  }
  pub fn remove_exporter(&self, id: u64) -> bool {
    let mut reg = write_lock(&self.inner.registry);
    if !reg.snapshot.exporters.iter().any(|e| e.id == id) {
      return false;
    }
    let mut snap = (*reg.snapshot).clone();
    snap.exporters.retain(|e| e.id != id);
    reg.snapshot = Arc::new(snap);
    if reg.console_id == Some(id) {
      reg.console_id = None;
    }
    self.inner.generation.fetch_add(1, Ordering::Release);
    true
  }
  fn update_snapshot(&self, bump_gen: bool, f: impl FnOnce(&mut RegistrySnapshot)) {
    let mut reg = write_lock(&self.inner.registry);
    let mut snap = (*reg.snapshot).clone();
    f(&mut snap);
    reg.snapshot = Arc::new(snap);
    if bump_gen {
      self.inner.generation.fetch_add(1, Ordering::Release);
    }
  }
  pub fn refresh_env_log_filter_from<F: Fn(&str) -> Option<String>>(&self, get_var: F) {
    self.update_snapshot(true, |snap| snap.env_filter = env_filter(get_var));
  }
  pub fn set_redact_config(&self, config: RedactConfig) {
    self.update_snapshot(false, |snap| snap.redact = (!config.is_empty()).then(|| Arc::new(config)));
  }
  pub fn redact_config(&self) -> RedactConfig {
    read_lock(&self.inner.registry).snapshot.redact.as_deref().cloned().unwrap_or_default()
  }
  pub fn set_buffer_size(&self, capacity: usize) {
    let prev = self.inner.buffer_cap.swap(capacity, Ordering::AcqRel);
    if (prev == 0) != (capacity == 0) {
      self.inner.generation.fetch_add(1, Ordering::Release);
    }
    let shard_cap = if capacity == 0 { 0 } else { capacity.div_ceil(BUFFER_SHARDS) };
    for shard in &self.inner.buffer_shards {
      let mut buf = lock(&shard.0);
      if shard_cap == 0 {
        buf.clear();
      } else {
        while buf.len() > shard_cap {
          buf.pop_front();
        }
      }
    }
  }
  pub fn buffer_snapshot(&self) -> Vec<Message> {
    let cap = self.inner.buffer_cap.load(Ordering::Acquire);
    if cap == 0 {
      return Vec::new();
    }
    let mut out: Vec<Arc<Message>> = Vec::new();
    for shard in &self.inner.buffer_shards {
      let buf = lock(&shard.0);
      out.extend(buf.iter().cloned());
    }
    out.sort_unstable_by_key(|m| m.sn);
    if out.len() > cap {
      out.drain(..out.len() - cap);
    }
    out.into_iter().map(|m| (*m).clone()).collect()
  }
  pub fn flush(&self) {
    let snap = Arc::clone(&read_lock(&self.inner.registry).snapshot);
    for e in &snap.exporters {
      e.exp.flush();
    }
  }
  pub fn logger(&self, name: impl Into<String>) -> Logger {
    let name = name.into();
    let shared_name: Arc<str> = Arc::from(name.as_str());
    Logger { name, shared_name, level: None, bindings: Arc::clone(&self.inner.empty_bindings), service: self.clone(), level_cache: AtomicU64::new(0) }
  }
  fn max_enabled_level(&self, name: &str, level_override: Option<u8>) -> u8 {
    let reg = read_lock(&self.inner.registry);
    let snap = &reg.snapshot;
    let env_lvl = snap.env_filter.as_ref().and_then(|f| f.effective_level(name));
    let fallback = env_lvl.or(level_override);
    if snap.exporters.is_empty() {
      if self.inner.buffer_cap.load(Ordering::Acquire) == 0 {
        return LoggerLevel::Off.as_u8();
      }
      return fallback.unwrap_or(LoggerLevel::Info.as_u8());
    }
    let mut max: Option<u8> = None;
    for e in &snap.exporters {
      let target = e.cfg.effective_level(name, fallback);
      if target != LoggerLevel::Off.as_u8() {
        max = Some(max.map_or(target, |m| m.max(target)));
      }
    }
    max.unwrap_or(LoggerLevel::Off.as_u8())
  }
  pub fn is_enabled(&self, level: u8, name: &str, level_override: Option<u8>) -> bool {
    let max = self.max_enabled_level(name, level_override);
    max != LoggerLevel::Off.as_u8() && level <= max
  }
  #[allow(clippy::too_many_arguments)]
  pub fn log_with_bindings(&self, kind: LoggerType, level: u8, args: Vec<LogValue>, name: &str, fiber: Option<&str>, level_override: Option<u8>, bindings: &BTreeMap<String, LogValue>) {
    if !self.is_enabled(level, name, level_override) {
      return;
    }
    let shared_name: Arc<str> = Arc::from(name);
    let shared_bindings = if bindings.is_empty() { Arc::clone(&self.inner.empty_bindings) } else { Arc::new(bindings.clone()) };
    self.dispatch(kind, level, args, &shared_name, fiber, level_override, &shared_bindings, None::<std::iter::Empty<(String, LogValue)>>, false);
  }
  #[allow(clippy::too_many_arguments)]
  fn dispatch<I, K>(
    &self, kind: LoggerType, level: u8, args: Vec<LogValue>, name: &Arc<str>, fiber: Option<&str>, level_override: Option<u8>, bindings: &Arc<BTreeMap<String, LogValue>>, extra_fields: Option<I>,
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
    let redact = snap.redact.as_deref();
    let mut make_msg = || {
      let merged = merge_and_redact_bindings(bindings, extra_fields.take(), redact);
      Arc::new(Message {
        sn: self.inner.seq.0.fetch_add(1, Ordering::Relaxed) + 1,
        ts: now_ms(),
        name: Arc::clone(name),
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
      match e.exp.export_shared(m) {
        Ok(()) if !is_report => {
          if e.err.load(Ordering::Acquire) != 0 {
            e.ok.fetch_max(m.sn, Ordering::AcqRel);
          }
        }
        Err(err) if !is_report => {
          let reported = e
            .err
            .try_update(Ordering::AcqRel, Ordering::Acquire, |rep| {
              let ok = e.ok.load(Ordering::Acquire);
              (rep == 0 || (rep < ok && ok < m.sn)).then_some(m.sn)
            })
            .is_ok();
          if reported {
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
        let shard_idx = (m.sn as usize) & (BUFFER_SHARDS - 1);
        let mut buf = lock(&self.inner.buffer_shards[shard_idx].0);
        let cur_cap = self.inner.buffer_cap.load(Ordering::Acquire);
        if cur_cap > 0 {
          let shard_cap = cur_cap.div_ceil(BUFFER_SHARDS);
          if buf.back().is_none_or(|last| m.sn >= last.sn) {
            buf.push_back(m);
          } else if buf.len() < shard_cap || buf.front().is_none_or(|first| m.sn > first.sn) {
            let idx = buf.partition_point(|entry| entry.sn < m.sn);
            buf.insert(idx, m);
          }
          while buf.len() > shard_cap {
            buf.pop_front();
          }
        }
      }
    }

    for err in failures {
      self.dispatch(LoggerType::Error, 0, vec![LogValue::String(err)], &self.inner.logger_name, None, None, &self.inner.empty_bindings, None::<std::iter::Empty<(String, LogValue)>>, true);
    }
  }
}

fn merge_and_redact_bindings<I, K>(bindings: &Arc<BTreeMap<String, LogValue>>, extra_fields: Option<I>, redact: Option<&RedactConfig>) -> Arc<BTreeMap<String, LogValue>>
where
  I: IntoIterator<Item = (K, LogValue)>,
  K: Into<String>,
{
  let mut extra = extra_fields.into_iter().flatten().peekable();
  if extra.peek().is_none() {
    return redact.and_then(|r| r.apply_to_arc(bindings)).unwrap_or_else(|| Arc::clone(bindings));
  }
  let mut map = (**bindings).clone();
  for (k, v) in extra {
    map.insert(k.into(), v);
  }
  if let Some(r) = redact {
    r.apply_to_map(&mut map);
  }
  Arc::new(map)
}

fn now_ms() -> u64 {
  #[cfg(not(target_arch = "wasm32"))]
  return std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64);
  #[cfg(target_arch = "wasm32")]
  0
}

macro_rules! impl_level_methods {
  ($(($method:ident, $fields_method:ident, $kind:ident, $level:expr)),+ $(,)?) => {
    $(
      pub fn $method(&self, args: Vec<LogValue>) {
        self.log(LoggerType::$kind, $level, args);
      }
      pub fn $fields_method<K: Into<String>>(&self, args: Vec<LogValue>, fields: impl IntoIterator<Item = (K, LogValue)>) {
        self.log_with_fields(LoggerType::$kind, $level, args, fields);
      }
    )+
  };
}

pub struct Logger {
  pub name: String,
  pub level: Option<u8>,
  pub bindings: Arc<BTreeMap<String, LogValue>>,
  shared_name: Arc<str>,
  service: LoggerService,
  level_cache: AtomicU64,
}
impl Clone for Logger {
  fn clone(&self) -> Self {
    self.clone_with_bindings(Arc::clone(&self.bindings))
  }
}
impl Logger {
  fn clone_with_bindings(&self, bindings: Arc<BTreeMap<String, LogValue>>) -> Self {
    let (shared_name, cache) =
      if self.name.as_str() == self.shared_name.as_ref() { (Arc::clone(&self.shared_name), self.level_cache.load(Ordering::Relaxed)) } else { (Arc::from(self.name.as_str()), 0) };
    Self { name: self.name.clone(), level: self.level, bindings, shared_name, service: self.service.clone(), level_cache: AtomicU64::new(cache) }
  }
  pub fn child(&self, extra: impl IntoIterator<Item = (String, LogValue)>) -> Self {
    let mut iter = extra.into_iter();
    let Some((k, v)) = iter.next() else {
      return self.clone();
    };
    let mut bindings = (*self.bindings).clone();
    bindings.insert(k, v);
    bindings.extend(iter);
    self.clone_with_bindings(Arc::new(bindings))
  }
  #[inline]
  fn max_enabled_level(&self) -> u8 {
    if self.name.as_str() != self.shared_name.as_ref() {
      return self.service.max_enabled_level(&self.name, self.level);
    }
    let generation = self.service.inner.generation.load(Ordering::Acquire) & CACHE_GEN_MASK;
    let ov = self.level.map_or(CACHE_OVERRIDE_NONE, u64::from);
    let expected_tag = (generation << CACHE_GEN_SHIFT) | (ov << CACHE_MAX_BITS);
    let cached = self.level_cache.load(Ordering::Relaxed);
    if generation != 0 && (cached & !0xff) == expected_tag {
      return (cached & 0xff) as u8;
    }
    self.refresh_level_cache()
  }
  #[cold]
  fn refresh_level_cache(&self) -> u8 {
    let generation = self.service.inner.generation.load(Ordering::Acquire) & CACHE_GEN_MASK;
    let max = self.service.max_enabled_level(&self.name, self.level);
    if generation != 0 {
      self.level_cache.store(pack_level_cache(generation, self.level, max), Ordering::Relaxed);
    }
    max
  }
  impl_level_methods!((error, error_fields, Error, 0), (warn, warn_fields, Warn, 1), (info, info_fields, Info, 2), (debug, debug_fields, Debug, 3), (trace, trace_fields, Trace, 4),);
  #[inline]
  pub fn is_enabled(&self, level: u8) -> bool {
    let max = self.max_enabled_level();
    max != LoggerLevel::Off.as_u8() && level <= max
  }
  fn dispatch_inner<I, K>(&self, kind: LoggerType, level: u8, args: Vec<LogValue>, fields: Option<I>)
  where
    I: IntoIterator<Item = (K, LogValue)>,
    K: Into<String>,
  {
    if !self.is_enabled(level) {
      return;
    }
    if self.name.as_str() == self.shared_name.as_ref() {
      self.service.dispatch(kind, level, args, &self.shared_name, None, self.level, &self.bindings, fields, false);
    } else {
      let name: Arc<str> = Arc::from(self.name.as_str());
      self.service.dispatch(kind, level, args, &name, None, self.level, &self.bindings, fields, false);
    }
  }
  pub fn log(&self, kind: LoggerType, level: u8, args: Vec<LogValue>) {
    self.dispatch_inner(kind, level, args, None::<std::iter::Empty<(String, LogValue)>>);
  }
  pub fn log_with_fields<K: Into<String>>(&self, kind: LoggerType, level: u8, args: Vec<LogValue>, fields: impl IntoIterator<Item = (K, LogValue)>) {
    self.dispatch_inner(kind, level, args, Some(fields));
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
  for (k, v) in msg.bindings.as_ref() {
    line.push(' ');
    push_sanitized(&mut line, k);
    line.push('=');
    push_pretty_value(&mut line, v);
  }
  line
}

#[cfg(feature = "json")]
fn is_reserved_json_key(key: &str) -> bool {
  matches!(key, "sn" | "ts" | "type" | "level" | "name" | "msg")
}

#[cfg(feature = "json")]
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
  struct JoinedArgs<'a>(&'a [LogValue]);
  impl fmt::Display for JoinedArgs<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      for (i, arg) in self.0.iter().enumerate() {
        if i > 0 {
          f.write_str(" ")?;
        }
        match arg {
          LogValue::String(s) => f.write_str(s)?,
          scalar => fmt::Display::fmt(scalar, f)?,
        }
      }
      Ok(())
    }
  }
  impl Serialize for JoinedArgs<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
      match self.0 {
        [] => serializer.serialize_str(""),
        [LogValue::String(s)] => serializer.serialize_str(s),
        _ => serializer.collect_str(self),
      }
    }
  }
  struct JsonRecord<'a>(&'a Message);
  impl Serialize for JsonRecord<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
      use serde::ser::SerializeMap as _;
      let m = self.0;
      let extra_len = m.bindings.keys().filter(|k| !is_reserved_json_key(k)).count();
      let mut map = serializer.serialize_map(Some(6 + extra_len))?;
      map.serialize_entry("sn", &m.sn)?;
      map.serialize_entry("ts", &m.ts)?;
      map.serialize_entry("type", &m.kind)?;
      map.serialize_entry("level", &m.level)?;
      map.serialize_entry("name", m.name.as_ref())?;
      map.serialize_entry("msg", &JoinedArgs(&m.args))?;
      for (k, v) in m.bindings.as_ref() {
        if !is_reserved_json_key(k) {
          map.serialize_entry(k.as_str(), &JsonLogValue(v))?;
        }
      }
      map.end()
    }
  }
  serde_json::to_string(&JsonRecord(msg)).unwrap_or_else(|_| "{}".into())
}

fn encode_record(format: OutputFormat, redact: Option<&RedactConfig>, msg: &Message) -> Result<Vec<u8>, String> {
  let owned;
  let msg = match redact.and_then(|r| r.apply_to_arc(&msg.bindings)) {
    Some(bindings) => {
      owned = Message { bindings, ..msg.clone() };
      &owned
    }
    None => msg,
  };
  match format {
    OutputFormat::Pretty => {
      let mut s = render_pretty(msg);
      s.push('\n');
      Ok(s.into_bytes())
    }
    #[cfg(feature = "json")]
    OutputFormat::Json => {
      let mut s = render_json(msg);
      s.push('\n');
      Ok(s.into_bytes())
    }
    #[cfg(not(feature = "json"))]
    OutputFormat::Json => Err("json output format requires the `json` feature".to_owned()),
    OutputFormat::Postcard => {
      let body = msg.to_postcard().map_err(|e| e.to_string())?;
      let len = u32::try_from(body.len()).map_err(|_| "postcard frame > u32".to_owned())?;
      Ok([&len.to_be_bytes()[..], &body].concat())
    }
  }
}

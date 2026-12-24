//! Lean binary-first structured logging service for Cordis.
#![forbid(unsafe_code)]

use arc_swap::{ArcSwap, Guard};
use cordis_core::lock::lock;
pub use cordis_integrity::codec::{DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, PostcardDecodeError};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
pub const DEFAULT_QUEUE_CAPACITY: usize = 4_096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[repr(u8)]
pub enum LoggerType {
  Error,
  Warn,
  Info,
  Debug,
  Trace,
}
impl LoggerType {
  pub const fn badge(self) -> char {
    ['E', 'W', 'I', 'D', 'T'][self as usize]
  }
  const fn ansi_color(self) -> &'static str {
    ["\x1b[1;31m", "\x1b[33m", "\x1b[32m", "\x1b[36m", "\x1b[90m"][self as usize]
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
    use LoggerLevel::*;
    let s = value.trim();
    [("off", Off), ("silent", Off), ("error", Error), ("warn", Warn), ("info", Info), ("debug", Debug), ("trace", Trace)].into_iter().find_map(|(k, v)| s.eq_ignore_ascii_case(k).then_some(v))
  }
}

fn level_allows(limit: u8, level: u8) -> bool {
  limit != u8::MAX && level <= limit
}
fn lookup_prefix(map: &HashMap<String, u8>, mut name: &str) -> Option<u8> {
  loop {
    if let Some(&level) = map.get(name) {
      return Some(level);
    }
    name = name.rsplit_once(':')?.0.trim_end_matches(':');
    if name.is_empty() {
      return None;
    }
  }
}
fn env_filter(get: impl Fn(&str) -> Option<String>) -> Option<LogLevelFilter> {
  ["CORDIS_LOG_LEVEL", "LOG_LEVEL", "RUST_LOG"].into_iter().find_map(|k| get(k).and_then(|v| LogLevelFilter::parse(&v)))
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
    let (mut f, mut saw) = (Self::default(), false);
    for part in value.trim().split(',').map(str::trim).filter(|s| !s.is_empty()) {
      saw = true;
      let (t, raw) = part.split_once('=').map_or(("*", part), |(a, b)| (a.trim(), b));
      if t.is_empty() {
        return Err(format!("empty target in {part:?}"));
      }
      let r = raw.trim();
      let lvl = LoggerLevel::parse(r).map(LoggerLevel::as_u8).or_else(|| r.parse::<u8>().ok().filter(|&l| l <= u8::MAX - 2)).ok_or_else(|| format!("invalid level in {part:?}"))?;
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
  pub fn set_default_level(&mut self, level: Option<u8>) {
    self.default_level = level;
  }
  pub fn set_target(&mut self, target: impl Into<String>, level: u8) {
    self.targets.insert(target.into(), level);
  }
  pub fn remove_target(&mut self, target: &str) -> Option<u8> {
    self.targets.remove(target)
  }
  pub fn effective_level(&self, name: &str) -> Option<u8> {
    lookup_prefix(&self.targets, name).or(self.default_level)
  }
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
    if let Self::String(s) = self { Some(s) } else { None }
  }
}
impl fmt::Display for LogValue {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::String(s) => f.write_str(s),
      Self::Int(v) => v.fmt(f),
      Self::Uint(v) => v.fmt(f),
      Self::Float(v) => v.fmt(f),
      Self::Bool(v) => v.fmt(f),
      Self::Null => f.write_str("null"),
    }
  }
}
macro_rules! impl_log_value_from {
  ($v:ident: $($t:ty),+ $(,)?) => { $(impl From<$t> for LogValue { fn from(x: $t) -> Self { Self::$v(x.into()) } })+ };
  ($v:ident as $to:ty: $($t:ty),+ $(,)?) => { $(impl From<$t> for LogValue { fn from(x: $t) -> Self { Self::$v(x as $to) } })+ };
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

type BindingsArc = Arc<BTreeMap<String, LogValue>>;

#[derive(Debug, Clone, Default)]
pub struct Bindings {
  parent: BindingsArc,
  overlay: Box<[(String, LogValue)]>,
}
impl Bindings {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn from_parent(parent: BindingsArc) -> Self {
    Self { parent, overlay: Box::default() }
  }
  pub fn with_overlay<K: Into<String>>(parent: BindingsArc, extra: impl IntoIterator<Item = (K, LogValue)>) -> Self {
    let mut items: Vec<(String, LogValue)> = extra.into_iter().map(|(k, v)| (k.into(), v)).collect();
    if items.is_empty() {
      return Self::from_parent(parent);
    }
    if items.len() > 1 {
      items.sort_by(|a, b| a.0.cmp(&b.0));
      let mut write = 0;
      for read in 1..items.len() {
        if items[write].0 == items[read].0 {
          items.swap(write, read);
        } else {
          write += 1;
          if write != read {
            items.swap(write, read);
          }
        }
      }
      items.truncate(write + 1);
    }
    Self { parent, overlay: items.into_boxed_slice() }
  }
  pub fn parent(&self) -> &BindingsArc {
    &self.parent
  }
  pub fn overlay(&self) -> &[(String, LogValue)] {
    &self.overlay
  }
  pub fn parent_ptr_eq(&self, other: &Self) -> bool {
    Arc::ptr_eq(&self.parent, &other.parent)
  }
  pub fn get(&self, key: &str) -> Option<&LogValue> {
    if !self.overlay.is_empty()
      && let Ok(idx) = self.overlay.binary_search_by(|(k, _)| k.as_str().cmp(key))
    {
      return Some(&self.overlay[idx].1);
    }
    self.parent.get(key)
  }
  pub fn contains_key(&self, key: &str) -> bool {
    self.get(key).is_some()
  }
  pub fn is_empty(&self) -> bool {
    self.parent.is_empty() && self.overlay.is_empty()
  }
  pub fn len(&self) -> usize {
    if self.overlay.is_empty() {
      return self.parent.len();
    }
    if self.parent.is_empty() {
      return self.overlay.len();
    }
    self.parent.len() + self.overlay.iter().filter(|(k, _)| !self.parent.contains_key(k.as_str())).count()
  }
  pub fn iter(&self) -> BindingsIter<'_> {
    BindingsIter { parent: self.parent.iter().peekable(), overlay: self.overlay.iter().peekable() }
  }
  pub fn values(&self) -> impl Iterator<Item = &LogValue> {
    self.iter().map(|(_, v)| v)
  }
}

pub struct BindingsIter<'a> {
  parent: std::iter::Peekable<std::collections::btree_map::Iter<'a, String, LogValue>>,
  overlay: std::iter::Peekable<std::slice::Iter<'a, (String, LogValue)>>,
}
impl<'a> Iterator for BindingsIter<'a> {
  type Item = (&'a str, &'a LogValue);
  fn next(&mut self) -> Option<Self::Item> {
    match (self.parent.peek(), self.overlay.peek()) {
      (Some(&(pk, _)), Some(&(ok, _))) => match pk.as_str().cmp(ok.as_str()) {
        std::cmp::Ordering::Less => self.parent.next().map(|(k, v)| (k.as_str(), v)),
        std::cmp::Ordering::Greater => self.overlay.next().map(|(k, v)| (k.as_str(), v)),
        std::cmp::Ordering::Equal => {
          let _ = self.parent.next();
          self.overlay.next().map(|(k, v)| (k.as_str(), v))
        }
      },
      (Some(_), None) => self.parent.next().map(|(k, v)| (k.as_str(), v)),
      (None, Some(_)) => self.overlay.next().map(|(k, v)| (k.as_str(), v)),
      (None, None) => None,
    }
  }
}
impl<'a> IntoIterator for &'a Bindings {
  type Item = (&'a str, &'a LogValue);
  type IntoIter = BindingsIter<'a>;
  fn into_iter(self) -> Self::IntoIter {
    self.iter()
  }
}
impl PartialEq for Bindings {
  fn eq(&self, other: &Self) -> bool {
    if self.overlay.is_empty() && other.overlay.is_empty() {
      return Arc::ptr_eq(&self.parent, &other.parent) || self.parent == other.parent;
    }
    self.len() == other.len() && self.iter().eq(other.iter())
  }
}
impl From<BTreeMap<String, LogValue>> for Bindings {
  fn from(map: BTreeMap<String, LogValue>) -> Self {
    Self::from_parent(Arc::new(map))
  }
}
impl From<BindingsArc> for Bindings {
  fn from(parent: BindingsArc) -> Self {
    Self::from_parent(parent)
  }
}
impl<K: Into<String>> FromIterator<(K, LogValue)> for Bindings {
  fn from_iter<T: IntoIterator<Item = (K, LogValue)>>(iter: T) -> Self {
    Self::from(iter.into_iter().map(|(k, v)| (k.into(), v)).collect::<BTreeMap<_, _>>())
  }
}
impl Serialize for Bindings {
  fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
    use serde::ser::SerializeMap as _;
    let mut map = serializer.serialize_map(Some(self.len()))?;
    for (k, v) in self.iter() {
      map.serialize_entry(k, v)?;
    }
    map.end()
  }
}
impl<'de> Deserialize<'de> for Bindings {
  fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
    BTreeMap::<String, LogValue>::deserialize(deserializer).map(Self::from)
  }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Message {
  pub sn: u64,
  pub ts: u64,
  pub name: Arc<str>,
  #[serde(rename = "type")]
  pub kind: LoggerType,
  pub level: u8,
  pub args: Vec<LogValue>,
  #[serde(default)]
  pub bindings: Bindings,
}
impl Message {
  pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
    cordis_integrity::codec::encode_postcard(self)
  }
  pub fn from_postcard(bytes: &[u8]) -> Result<Self, PostcardDecodeError> {
    cordis_integrity::codec::decode_postcard_bounded(bytes)
  }
  pub fn from_postcard_with_limits(bytes: &[u8], max_bytes: usize, max_depth: usize) -> Result<Self, PostcardDecodeError> {
    cordis_integrity::codec::decode_postcard_with_limits(bytes, max_bytes, max_depth)
  }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[repr(u8)]
pub enum OutputFormat {
  #[default]
  Pretty,
  Json,
  Postcard,
}
impl OutputFormat {
  pub fn parse(raw: &str) -> Option<Self> {
    let s = raw.trim();
    [Self::Pretty, Self::Json, Self::Postcard].into_iter().find(|f| s.eq_ignore_ascii_case(f.as_str()))
  }
  pub const fn as_str(self) -> &'static str {
    ["pretty", "json", "postcard"][self as usize]
  }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RotationPolicy {
  #[default]
  None,
  Daily,
  Size(u64),
  DailyOrSize(u64),
}
impl RotationPolicy {
  const UNITS: [(&str, u64); 3] = [("gb", 1024 * 1024 * 1024), ("mb", 1024 * 1024), ("kb", 1024)];
  pub fn parse(raw: &str) -> Result<Self, String> {
    let err = || format!("invalid log rotation policy \"{raw}\"");
    let t = raw.trim();
    let (pfx, rest) = match t {
      _ if t.eq_ignore_ascii_case("none") => return Ok(Self::None),
      _ if t.eq_ignore_ascii_case("daily") => return Ok(Self::Daily),
      _ => t.split_once(':').ok_or_else(err)?,
    };
    let s = rest.trim();
    let split = s.bytes().position(|b| !b.is_ascii_digit()).unwrap_or(s.len());
    let (n, u) = (s[..split].parse::<u64>().map_err(|_| err())?, s[split..].trim());
    let mult = if u.is_empty() || u.eq_ignore_ascii_case("b") { 1 } else { Self::UNITS.iter().find_map(|&(k, m)| u.eq_ignore_ascii_case(k).then_some(m)).ok_or_else(err)? };
    let bytes = n.checked_mul(mult).filter(|&b| b > 0).ok_or_else(err)?;
    match pfx {
      _ if pfx.eq_ignore_ascii_case("size") => Ok(Self::Size(bytes)),
      _ if pfx.eq_ignore_ascii_case("daily-or-size") => Ok(Self::DailyOrSize(bytes)),
      _ => Err(err()),
    }
  }
}
impl std::str::FromStr for RotationPolicy {
  type Err = String;
  fn from_str(s: &str) -> Result<Self, Self::Err> {
    Self::parse(s)
  }
}
impl fmt::Display for RotationPolicy {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let (pfx, n) = match *self {
      Self::None => return f.write_str("none"),
      Self::Daily => return f.write_str("daily"),
      Self::Size(n) => ("size", n),
      Self::DailyOrSize(n) => ("daily-or-size", n),
    };
    if let Some((u, d)) = Self::UNITS.into_iter().find(|&(_, d)| n > 0 && n.is_multiple_of(d)) { write!(f, "{pfx}:{}{u}", n / d) } else { write!(f, "{pfx}:{n}b") }
  }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExporterConfig {
  pub levels: Option<HashMap<String, u8>>,
  pub format: OutputFormat,
  pub timestamps: bool,
  pub ansi: bool,
}
impl Default for ExporterConfig {
  fn default() -> Self {
    Self { levels: None, format: OutputFormat::default(), timestamps: true, ansi: false }
  }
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
    if let Some(d) = filter.default_level {
      map.insert("default".into(), d);
    }
    map.extend(filter.targets().map(|(t, l)| (t.to_owned(), l)));
    self
  }
  pub fn set_level_filter(&mut self, filter: &LogLevelFilter) {
    self.levels = Self::default().with_level_filter(filter).levels.filter(|m| !m.is_empty());
  }
  pub fn with_format(mut self, format: OutputFormat) -> Self {
    self.format = format;
    self
  }
  pub fn with_timestamps(mut self, enabled: bool) -> Self {
    self.timestamps = enabled;
    self
  }
  pub fn with_ansi(mut self, enabled: bool) -> Self {
    self.ansi = enabled;
    self
  }
  pub fn effective_level(&self, name: &str, fallback: Option<u8>) -> u8 {
    let lvl = self.levels.as_ref().filter(|m| !m.is_empty()).and_then(|m| m.get("default").filter(|_| m.len() == 1).copied().or_else(|| lookup_prefix(m, name)).or_else(|| m.get("default").copied()));
    lvl.or(fallback).unwrap_or(LoggerLevel::Info.as_u8())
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
  fn export_with_config(&self, message: &Arc<Message>, _config: &ExporterConfig) -> Result<(), String> {
    self.export_shared(message)
  }
  fn flush(&self) {}
}

#[derive(Default)]
struct ErrorSlot(AtomicBool, Mutex<Option<String>>);
impl ErrorSlot {
  fn get(&self) -> Option<String> {
    self.0.load(Ordering::Acquire).then(|| lock(&self.1).clone()).flatten()
  }
  fn set(&self, err: Option<String>) {
    if err.is_some() || self.0.load(Ordering::Acquire) {
      let has = err.is_some();
      *lock(&self.1) = err;
      self.0.store(has, Ordering::Release);
    }
  }
}

type Entry = (u64, Arc<dyn Exporter>, ExporterConfig, Arc<(AtomicU64, AtomicU64)>);
type RegistryMeta = (u64, Option<u64>);
const FAST_DYNAMIC: u16 = u16::MAX;

#[derive(Clone)]
struct DispatchSnapshot {
  exporters: Vec<Entry>,
  env_filter: Option<LogLevelFilter>,
}
impl DispatchSnapshot {
  fn fallback(&self, name: &str, level_override: Option<u8>) -> Option<u8> {
    self.env_filter.as_ref().and_then(|f| f.effective_level(name)).or(level_override)
  }
}
fn compute_fast_level(snap: &DispatchSnapshot) -> u16 {
  let info = LoggerLevel::Info.as_u8();
  let env_u = snap.env_filter.as_ref().map_or(Some(info), |f| f.targets.is_empty().then_some(f.default_level.unwrap_or(info)));
  if snap.exporters.is_empty() {
    return u16::from(u8::MAX);
  }
  let res = snap.exporters.iter().try_fold(None::<u8>, |acc, (_, _, cfg, _)| {
    let t = match cfg.levels.as_ref().filter(|m| !m.is_empty()) {
      None => env_u?,
      Some(m) if m.len() == 1 => *m.get("default")?,
      Some(_) => return None,
    };
    Some(if t == u8::MAX { acc } else { Some(acc.map_or(t, |c| c.max(t))) })
  });
  res.map_or(FAST_DYNAMIC, |m| u16::from(m.unwrap_or(u8::MAX)))
}

struct ServiceInner {
  fast_level: AtomicU16,
  snapshot: ArcSwap<DispatchSnapshot>,
  reg: Mutex<RegistryMeta>,
  empty_bindings: BindingsArc,
  logger_name: Arc<str>,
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
    let snap = Arc::new(DispatchSnapshot { exporters: vec![(1, Arc::new(ConsoleExporter::new()), ExporterConfig::default(), Arc::default())], env_filter });
    let fast = compute_fast_level(&snap);
    let inner = ServiceInner {
      fast_level: AtomicU16::new(fast),
      snapshot: ArcSwap::new(snap),
      reg: Mutex::new((1, Some(1))),
      empty_bindings: Arc::default(),
      logger_name: Arc::from("logger"),
      seq: AtomicU64::new(0),
    };
    Self { inner: Arc::new(inner) }
  }
  fn snapshot(&self) -> Guard<Arc<DispatchSnapshot>> {
    self.inner.snapshot.load()
  }
  fn update_snapshot<R>(&self, f: impl FnOnce(&mut RegistryMeta, &mut DispatchSnapshot) -> Option<R>) -> Option<R> {
    let mut reg = lock(&self.inner.reg);
    let mut next = (**self.inner.snapshot.load()).clone();
    let out = f(&mut reg, &mut next)?;
    let fast = compute_fast_level(&next);
    self.inner.snapshot.store(Arc::new(next));
    self.inner.fast_level.store(fast, Ordering::Release);
    Some(out)
  }
  fn fast_check(&self, level: u8, level_override: Option<u8>) -> Option<bool> {
    if level == u8::MAX {
      return Some(false);
    }
    level_override.is_none().then(|| self.inner.fast_level.load(Ordering::Acquire)).filter(|&f| f != FAST_DYNAMIC).map(|f| level_allows(f as u8, level))
  }
  pub fn console_exporter_id(&self) -> Option<u64> {
    lock(&self.inner.reg).1
  }
  pub fn register_exporter(&self, exp: Arc<dyn Exporter>) -> u64 {
    let cfg = exp.config();
    self
      .update_snapshot(|reg, next| {
        reg.0 += 1;
        next.exporters.push((reg.0, exp, cfg, Arc::default()));
        Some(reg.0)
      })
      .unwrap_or(0)
  }
  pub fn remove_exporter(&self, id: u64) -> bool {
    self
      .update_snapshot(|reg, next| {
        next.exporters.remove(next.exporters.iter().position(|e| e.0 == id)?);
        if reg.1 == Some(id) {
          reg.1 = None;
        }
        Some(())
      })
      .is_some()
  }
  pub fn refresh_env_log_filter_from<F: Fn(&str) -> Option<String>>(&self, get_var: F) {
    self.set_level_filter(env_filter(get_var));
  }
  pub fn set_level_filter(&self, filter: Option<LogLevelFilter>) {
    self.update_snapshot(|_, next| {
      next.env_filter = filter;
      Some(())
    });
  }
  pub fn level_filter(&self) -> Option<LogLevelFilter> {
    self.snapshot().env_filter.clone()
  }
  pub fn flush(&self) {
    self.inner.snapshot.load_full().exporters.iter().for_each(|e| e.1.flush());
  }
  pub fn logger(&self, name: impl Into<String>) -> Logger {
    let name = name.into();
    let shared_name = Arc::from(name.as_str());
    Logger { name, level: None, bindings: Arc::clone(&self.inner.empty_bindings), shared_name, service: self.clone() }
  }
  pub fn is_enabled(&self, level: u8, name: &str, level_override: Option<u8>) -> bool {
    if let Some(enabled) = self.fast_check(level, level_override) {
      return enabled;
    }
    let snap = self.snapshot();
    let fb = snap.fallback(name, level_override);
    snap.exporters.iter().any(|(_, _, cfg, _)| level_allows(cfg.effective_level(name, fb), level))
  }
  fn dispatch(&self, meta: (LoggerType, u8, bool), name: &str, shared_name: &Arc<str>, level_override: Option<u8>, args: Vec<LogValue>, make_bindings: &mut dyn FnMut() -> Bindings) {
    let (kind, level, is_report) = meta;
    if self.fast_check(level, level_override) == Some(false) {
      return;
    }
    let snap = self.snapshot();
    if snap.exporters.is_empty() {
      return;
    }
    let fb = snap.fallback(name, level_override);
    let (mut args, mut msg, mut failures) = (Some(args), None::<Arc<Message>>, Vec::new());
    let mut mk = || {
      let msg_name = if shared_name.as_ref() == name { Arc::clone(shared_name) } else { Arc::from(name) };
      let sn = self.inner.seq.fetch_add(1, Ordering::Relaxed) + 1;
      Arc::new(Message { sn, ts: cordis_core::now_epoch_ms(), name: msg_name, kind, level, args: args.take().unwrap_or_default(), bindings: make_bindings() })
    };
    for (_, exp, cfg, st) in snap.exporters.iter().filter(|(_, _, cfg, _)| level_allows(cfg.effective_level(name, fb), level)) {
      let m = msg.get_or_insert_with(&mut mk);
      match exp.export_with_config(m, cfg) {
        Ok(()) if !is_report => {
          st.0.fetch_max(m.sn, Ordering::AcqRel);
        }
        Err(err)
          if !is_report
            && st
              .1
              .try_update(Ordering::AcqRel, Ordering::Acquire, |r| {
                let ok = st.0.load(Ordering::Acquire);
                (r == 0 || (r < ok && ok < m.sn)).then_some(m.sn)
              })
              .is_ok() =>
        {
          failures.push(err);
        }
        _ => {}
      }
    }
    drop(snap);
    for err in failures {
      self.dispatch((LoggerType::Error, 0, true), &self.inner.logger_name, &self.inner.logger_name, None, vec![LogValue::String(err)], &mut || {
        Bindings::from_parent(Arc::clone(&self.inner.empty_bindings))
      });
    }
  }
}
impl cordis_core::Service for LoggerService {
  const NAME: &'static str = "std:logger";
  type Metadata = ();
}

fn merge_bindings<K: Into<String>>(base: &BindingsArc, extra: impl IntoIterator<Item = (K, LogValue)>) -> BindingsArc {
  let mut iter = extra.into_iter();
  let Some((k, v)) = iter.next() else { return Arc::clone(base) };
  let mut map = (**base).clone();
  map.insert(k.into(), v);
  map.extend(iter.map(|(k, v)| (k.into(), v)));
  Arc::new(map)
}
#[derive(Clone)]
pub struct Logger {
  pub name: String,
  pub level: Option<u8>,
  pub bindings: BindingsArc,
  shared_name: Arc<str>,
  service: LoggerService,
}
macro_rules! impl_logger_levels {
  ($($m:ident, $mf:ident => $kind:ident, $lvl:expr);+ $(;)?) => {
    $(
      pub fn $m(&self, args: Vec<LogValue>) { self.log(LoggerType::$kind, $lvl, args); }
      pub fn $mf<K: Into<String>>(&self, args: Vec<LogValue>, fields: impl IntoIterator<Item = (K, LogValue)>) { self.log_with_fields(LoggerType::$kind, $lvl, args, fields); }
    )+
  };
}
impl Logger {
  pub fn child<K: Into<String>>(&self, extra: impl IntoIterator<Item = (K, LogValue)>) -> Self {
    Self { bindings: merge_bindings(&self.bindings, extra), ..self.clone() }
  }
  pub fn is_enabled(&self, level: u8) -> bool {
    self.service.is_enabled(level, &self.name, self.level)
  }
  pub fn log(&self, kind: LoggerType, level: u8, args: Vec<LogValue>) {
    self.service.dispatch((kind, level, false), &self.name, &self.shared_name, self.level, args, &mut || Bindings::from_parent(Arc::clone(&self.bindings)));
  }
  pub fn log_with_fields<K: Into<String>>(&self, kind: LoggerType, level: u8, args: Vec<LogValue>, fields: impl IntoIterator<Item = (K, LogValue)>) {
    let mut fields = Some(fields);
    self.service.dispatch((kind, level, false), &self.name, &self.shared_name, self.level, args, &mut || Bindings::with_overlay(Arc::clone(&self.bindings), fields.take().into_iter().flatten()));
  }
  impl_logger_levels!(error, error_fields => Error, 0; warn, warn_fields => Warn, 1; info, info_fields => Info, 2; debug, debug_fields => Debug, 3; trace, trace_fields => Trace, 4);
}

fn is_bidi_char(c: char) -> bool {
  matches!(c, '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}
fn is_pretty_unsafe_char(c: char) -> bool {
  (c.is_control() && c != '\t') || matches!(c, '\u{0085}' | '\u{2028}' | '\u{2029}') || is_bidi_char(c)
}
fn is_pretty_quote_trigger(c: char) -> bool {
  c.is_whitespace() || matches!(c, '=' | '"' | '\\') || is_pretty_unsafe_char(c)
}
fn push_sanitized(out: &mut impl fmt::Write, input: &str) {
  if input.is_empty() {
    let _ = out.write_str("\"\"");
    return;
  }
  let Some(first) = input.char_indices().find_map(|(idx, c)| is_pretty_quote_trigger(c).then_some(idx)) else {
    let _ = out.write_str(input);
    return;
  };
  let _ = out.write_char('"');
  if first > 0 {
    let _ = out.write_str(&input[..first]);
  }
  let tail = &input[first..];
  let mut start = 0;
  for (idx, ch) in tail.char_indices().filter(|&(_, c)| matches!(c, '"' | '\\') || is_pretty_unsafe_char(c)) {
    if idx > start {
      let _ = out.write_str(&tail[start..idx]);
    }
    let _ = match ch {
      '"' => out.write_str("\\\""),
      '\\' => out.write_str("\\\\"),
      '\n' => out.write_str("\\n"),
      '\r' => out.write_str("\\r"),
      '\x1b' => out.write_str("\\x1b"),
      c => write!(out, "\\u{{{:04x}}}", c as u32),
    };
    start = idx + ch.len_utf8();
  }
  if start < tail.len() {
    let _ = out.write_str(&tail[start..]);
  }
  let _ = out.write_char('"');
}
#[cfg(feature = "json")]
mod json_wire {
  use super::*;
  use serde::Serializer;
  use serde::ser::{SerializeMap, SerializeSeq};
  use std::cell::RefCell;
  use std::fmt::Write;

  struct JsonStr<'a>(&'a str, &'a RefCell<String>);
  impl Serialize for JsonStr<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
      if self.0.is_ascii() {
        return serializer.serialize_str(self.0);
      }
      let mut iter = self.0.char_indices();
      let Some((first_idx, first_ch)) = iter.find(|&(_, c)| is_bidi_char(c)) else {
        return serializer.serialize_str(self.0);
      };
      let mut cleaned = self.1.borrow_mut();
      cleaned.clear();
      cleaned.push_str(&self.0[..first_idx]);
      let _ = write!(cleaned, "\\u{{{:04x}}}", first_ch as u32);
      let mut start = first_idx + first_ch.len_utf8();
      for (idx, ch) in iter.filter(|&(_, c)| is_bidi_char(c)) {
        if idx > start {
          cleaned.push_str(&self.0[start..idx]);
        }
        let _ = write!(cleaned, "\\u{{{:04x}}}", ch as u32);
        start = idx + ch.len_utf8();
      }
      if start < self.0.len() {
        cleaned.push_str(&self.0[start..]);
      }
      serializer.serialize_str(&cleaned)
    }
  }
  struct JsonValue<'a>(&'a LogValue, &'a RefCell<String>);
  impl Serialize for JsonValue<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
      match self.0 {
        LogValue::String(s) => JsonStr(s, self.1).serialize(serializer),
        LogValue::Int(v) => serializer.serialize_i64(*v),
        LogValue::Uint(v) => serializer.serialize_u64(*v),
        LogValue::Float(v) => serializer.serialize_f64(*v),
        LogValue::Bool(v) => serializer.serialize_bool(*v),
        LogValue::Null => serializer.serialize_unit(),
      }
    }
  }
  struct JsonArgs<'a>(&'a [LogValue], &'a RefCell<String>);
  impl Serialize for JsonArgs<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
      let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
      for v in self.0 {
        seq.serialize_element(&JsonValue(v, self.1))?;
      }
      seq.end()
    }
  }
  struct JsonBindings<'a>(&'a Bindings, &'a RefCell<String>);
  impl Serialize for JsonBindings<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
      let mut map = serializer.serialize_map(Some(self.0.len()))?;
      for (k, v) in self.0.iter() {
        map.serialize_entry(&JsonStr(k, self.1), &JsonValue(v, self.1))?;
      }
      map.end()
    }
  }
  #[derive(Serialize)]
  pub(super) struct JsonMessage<'a> {
    sn: u64,
    ts: u64,
    name: JsonStr<'a>,
    #[serde(rename = "type")]
    kind: LoggerType,
    level: u8,
    args: JsonArgs<'a>,
    bindings: JsonBindings<'a>,
  }
  impl<'a> JsonMessage<'a> {
    pub(super) fn new(msg: &'a Message, scratch: &'a RefCell<String>) -> Self {
      Self { sn: msg.sn, ts: msg.ts, name: JsonStr(&msg.name, scratch), kind: msg.kind, level: msg.level, args: JsonArgs(&msg.args, scratch), bindings: JsonBindings(&msg.bindings, scratch) }
    }
  }
}
fn write_val(out: &mut impl fmt::Write, v: &LogValue) {
  if let LogValue::String(s) = v {
    push_sanitized(out, s);
  } else {
    let _ = write!(out, "{v}");
  }
}
fn write_pretty(out: &mut impl fmt::Write, msg: &Message, timestamps: bool, ansi: bool) {
  if timestamps {
    let day_ms = msg.ts % 86_400_000;
    let h = day_ms / 3_600_000;
    let m = (day_ms / 60_000) % 60;
    let s = (day_ms / 1_000) % 60;
    let ms = day_ms % 1_000;
    if ansi {
      let _ = write!(out, "\x1b[2m{h:02}:{m:02}:{s:02}.{ms:03}\x1b[0m ");
    } else {
      let _ = write!(out, "{h:02}:{m:02}:{s:02}.{ms:03} ");
    }
  }
  if ansi {
    let _ = write!(out, "{}[{}]\x1b[0m ", msg.kind.ansi_color(), msg.kind.badge());
  } else {
    let _ = write!(out, "[{}] ", msg.kind.badge());
  }
  push_sanitized(out, &msg.name);
  let _ = out.write_char(' ');
  for (i, arg) in msg.args.iter().enumerate() {
    if i > 0 {
      let _ = out.write_char(' ');
    }
    write_val(out, arg);
  }
  for (k, v) in msg.bindings.iter() {
    let _ = out.write_char(' ');
    push_sanitized(out, k);
    let _ = out.write_char('=');
    write_val(out, v);
  }
}
pub fn render_pretty(msg: &Message) -> String {
  render_pretty_with(msg, true, false)
}
pub fn render_pretty_with(msg: &Message, timestamps: bool, ansi: bool) -> String {
  let mut line = String::new();
  write_pretty(&mut line, msg, timestamps, ansi);
  line
}
#[derive(Debug, Clone, Copy)]
struct FormatOptions {
  format: OutputFormat,
  timestamps: bool,
  ansi: bool,
}
impl FormatOptions {
  const fn from_config(cfg: &ExporterConfig) -> Self {
    Self { format: cfg.format, timestamps: cfg.timestamps, ansi: cfg.ansi }
  }
}
struct Utf8Buf<'a>(&'a mut Vec<u8>);
impl fmt::Write for Utf8Buf<'_> {
  fn write_str(&mut self, s: &str) -> fmt::Result {
    self.0.extend_from_slice(s.as_bytes());
    Ok(())
  }
}
struct EncodeScratch {
  buf: Vec<u8>,
  #[cfg(feature = "json")]
  json: std::cell::RefCell<String>,
}
impl EncodeScratch {
  fn new(cap: usize) -> Self {
    Self {
      buf: Vec::with_capacity(cap),
      #[cfg(feature = "json")]
      json: std::cell::RefCell::new(String::new()),
    }
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn maybe_shrink(&mut self, max_retain: usize) {
    if self.buf.capacity() > max_retain {
      self.buf.clear();
      self.buf.shrink_to(4096);
    }
    #[cfg(feature = "json")]
    {
      let json = self.json.get_mut();
      if json.capacity() > max_retain {
        json.clear();
        json.shrink_to(4096);
      }
    }
  }
}
fn validate_record_format(format: OutputFormat, msg: &Message) -> Result<(), String> {
  match format {
    OutputFormat::Pretty | OutputFormat::Postcard => Ok(()),
    #[cfg(feature = "json")]
    OutputFormat::Json => {
      if msg.args.iter().chain(msg.bindings.values()).any(|v| matches!(v, LogValue::Float(f) if !f.is_finite())) {
        return Err("cannot serialize non-finite float to JSON".into());
      }
      Ok(())
    }
    #[cfg(not(feature = "json"))]
    OutputFormat::Json => {
      let _ = msg;
      Err("json output format requires the `json` feature".into())
    }
  }
}
fn encode_validated_record_into(opts: FormatOptions, msg: &Message, scratch: &mut EncodeScratch) -> Result<(), String> {
  scratch.buf.clear();
  match opts.format {
    OutputFormat::Pretty => {
      write_pretty(&mut Utf8Buf(&mut scratch.buf), msg, opts.timestamps, opts.ansi);
      scratch.buf.push(b'\n');
    }
    #[cfg(feature = "json")]
    OutputFormat::Json => {
      serde_json::to_writer(&mut scratch.buf, &json_wire::JsonMessage::new(msg, &scratch.json)).map_err(|e| {
        scratch.buf.clear();
        e.to_string()
      })?;
      scratch.buf.push(b'\n');
    }
    #[cfg(not(feature = "json"))]
    OutputFormat::Json => return Err("json output format requires the `json` feature".into()),
    OutputFormat::Postcard => {
      scratch.buf.extend_from_slice(&[0u8; 4]);
      scratch.buf = postcard::to_extend(msg, std::mem::take(&mut scratch.buf)).map_err(|e| e.to_string())?;
      let len = u32::try_from(scratch.buf.len() - 4).map_err(|_| "postcard frame > u32".to_owned())?;
      scratch.buf[..4].copy_from_slice(&len.to_be_bytes());
    }
  }
  Ok(())
}
macro_rules! impl_sink_exporter {
  ($ty:ty) => {
    impl Exporter for $ty {
      fn config(&self) -> ExporterConfig {
        self.config.clone()
      }
      fn export(&self, msg: &Message) -> Result<(), String> {
        self.write_record(&Arc::new(msg.clone()), FormatOptions::from_config(&self.config))
      }
      fn export_with_config(&self, msg: &Arc<Message>, config: &ExporterConfig) -> Result<(), String> {
        self.write_record(msg, FormatOptions::from_config(config))
      }
      fn flush(&self) {
        self.flush_sink();
      }
    }
    impl Drop for $ty {
      fn drop(&mut self) {
        self.shutdown_sink();
      }
    }
  };
}

#[cfg(target_arch = "wasm32")]
mod native {
  use super::*;
  pub(super) struct ConsoleBackend;
  impl ConsoleBackend {
    pub(super) fn stdio() -> Self {
      Self
    }
    pub(super) fn write_record(&self, msg: &Arc<Message>, opts: FormatOptions, last_error: &Arc<ErrorSlot>) -> Result<(), String> {
      let res = validate_record_format(opts.format, msg).and_then(|()| {
        let mut scratch = EncodeScratch::new(128);
        encode_validated_record_into(opts, msg, &mut scratch)
      });
      last_error.set(res.as_ref().err().cloned());
      res
    }
    pub(super) fn flush(&self) {}
    pub(super) fn shutdown(&self) {}
  }
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
  use super::*;
  use cordis_integrity::safe_open::{CapDir, create_dir_all_nofollow, has_trailing_separator, open_regular_file_in_dir};
  use std::ffi::OsString;
  use std::fs::File;
  use std::io::{self, BufWriter, Write};
  use std::path::{Path, PathBuf};
  use std::sync::{OnceLock, mpsc as std_mpsc};
  use std::thread;
  const DAY_SECS: u64 = 86_400;
  const DAY_MS: u64 = DAY_SECS * 1_000;
  const MAX_SCAN_DIR_ENTRIES: usize = 16_384;
  fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg)
  }
  enum WorkerCmd<P = ()> {
    Write { msg: Arc<Message>, opts: FormatOptions, extra: P },
    Flush(std_mpsc::SyncSender<()>),
    Shutdown,
  }
  struct WorkerHandle<P = ()> {
    tx: std_mpsc::SyncSender<WorkerCmd<P>>,
    join: Mutex<Option<thread::JoinHandle<()>>>,
  }
  impl<P: Send + 'static> WorkerHandle<P> {
    fn spawn(name: &str, cap: usize, run: impl FnOnce(std_mpsc::Receiver<WorkerCmd<P>>) + Send + 'static) -> Result<Self, String> {
      let (tx, rx) = std_mpsc::sync_channel(cap);
      let handle = thread::Builder::new().name(name.to_owned()).spawn(move || run(rx)).map_err(|e| format!("failed to spawn {name} worker: {e}"))?;
      Ok(Self { tx, join: Mutex::new(Some(handle)) })
    }
    fn try_send(&self, cmd: WorkerCmd<P>, last_error: &ErrorSlot, label: &str) -> Result<(), String> {
      match self.tx.try_send(cmd) {
        Ok(()) => Ok(()),
        Err(std_mpsc::TrySendError::Full(_)) => {
          let err = format!("{label} queue full; record dropped");
          last_error.set(Some(err.clone()));
          Err(err)
        }
        Err(std_mpsc::TrySendError::Disconnected(_)) => {
          let err = format!("{label} worker disconnected");
          last_error.set(Some(err.clone()));
          Err(err)
        }
      }
    }
    fn send_blocking(&self, cmd: WorkerCmd<P>) -> bool {
      self.tx.send(cmd).is_ok()
    }
    fn flush_blocking(&self) {
      let (ack_tx, ack_rx) = std_mpsc::sync_channel(1);
      if self.send_blocking(WorkerCmd::Flush(ack_tx)) {
        let _ = ack_rx.recv();
      }
    }
    fn shutdown_blocking(&self) {
      let _ = self.send_blocking(WorkerCmd::Shutdown);
      if let Some(handle) = lock(&self.join).take() {
        let _ = handle.join();
      }
    }
  }
  const WORKER_BUF_INIT_CAP: usize = 256;
  const WORKER_BUF_MAX_RETAIN: usize = 64 * 1024;
  struct ConsoleSink {
    out: BufWriter<io::Stdout>,
    err: BufWriter<io::Stderr>,
    out_slots: Vec<Arc<ErrorSlot>>,
    err_slots: Vec<Arc<ErrorSlot>>,
    scratch: EncodeScratch,
  }
  impl ConsoleSink {
    fn stdio() -> Self {
      Self { out: BufWriter::new(io::stdout()), err: BufWriter::new(io::stderr()), out_slots: Vec::new(), err_slots: Vec::new(), scratch: EncodeScratch::new(WORKER_BUF_INIT_CAP) }
    }
    fn write_buf(&mut self, stderr: bool, slot: Arc<ErrorSlot>) {
      let (res, pending) = if stderr { (self.err.write_all(&self.scratch.buf), &mut self.err_slots) } else { (self.out.write_all(&self.scratch.buf), &mut self.out_slots) };
      match res {
        Ok(()) => {
          slot.set(None);
          if !pending.iter().any(|s| Arc::ptr_eq(s, &slot)) {
            pending.push(slot);
          }
        }
        Err(e) => slot.set(Some(e.to_string())),
      }
    }
    fn flush_stream<W: Write>(writer: &mut BufWriter<W>, slots: &mut Vec<Arc<ErrorSlot>>) {
      if !slots.is_empty() {
        let err = writer.flush().err().map(|e| e.to_string());
        for slot in slots.drain(..) {
          if let Some(ref msg) = err {
            slot.set(Some(msg.clone()));
          }
        }
      }
    }
    fn flush_dirty(&mut self) {
      Self::flush_stream(&mut self.out, &mut self.out_slots);
      Self::flush_stream(&mut self.err, &mut self.err_slots);
    }
    fn handle(&mut self, cmd: WorkerCmd<Arc<ErrorSlot>>) {
      match cmd {
        WorkerCmd::Write { msg, opts, extra: slot } => {
          match encode_validated_record_into(opts, &msg, &mut self.scratch) {
            Ok(()) => self.write_buf(matches!(msg.kind, LoggerType::Error | LoggerType::Warn), slot),
            Err(e) => slot.set(Some(e)),
          }
          self.scratch.maybe_shrink(WORKER_BUF_MAX_RETAIN);
        }
        WorkerCmd::Flush(ack) => {
          self.flush_dirty();
          let _ = ack.send(());
        }
        WorkerCmd::Shutdown => self.flush_dirty(),
      }
    }
  }
  static STDIO_WORKER: OnceLock<Result<WorkerHandle<Arc<ErrorSlot>>, String>> = OnceLock::new();
  fn stdio_worker() -> &'static Result<WorkerHandle<Arc<ErrorSlot>>, String> {
    STDIO_WORKER.get_or_init(|| {
      WorkerHandle::spawn("cordis-console-0", DEFAULT_QUEUE_CAPACITY, |rx| {
        let mut sink = ConsoleSink::stdio();
        while let Ok(first) = rx.recv() {
          sink.handle(first);
          while let Ok(cmd) = rx.try_recv() {
            sink.handle(cmd);
          }
          sink.flush_dirty();
        }
        sink.flush_dirty();
      })
    })
  }
  enum ConsoleBackendInner {
    Stdio { wrote: AtomicBool },
    Custom { state: OnceLock<Result<WorkerHandle<()>, String>>, init: Mutex<Option<Box<dyn Write + Send>>> },
  }
  pub(super) struct ConsoleBackend(ConsoleBackendInner);
  impl ConsoleBackend {
    pub(super) fn stdio() -> Self {
      Self(ConsoleBackendInner::Stdio { wrote: AtomicBool::new(false) })
    }
    pub(super) fn custom(writer: Box<dyn Write + Send>) -> Self {
      Self(ConsoleBackendInner::Custom { state: OnceLock::new(), init: Mutex::new(Some(writer)) })
    }
    pub(super) fn write_record(&self, msg: &Arc<Message>, opts: FormatOptions, last_error: &Arc<ErrorSlot>) -> Result<(), String> {
      if let Err(err) = validate_record_format(opts.format, msg) {
        last_error.set(Some(err.clone()));
        return Err(err);
      }
      match &self.0 {
        ConsoleBackendInner::Stdio { wrote } => {
          wrote.store(true, Ordering::Release);
          match stdio_worker() {
            Ok(w) => w.try_send(WorkerCmd::Write { msg: Arc::clone(msg), opts, extra: Arc::clone(last_error) }, last_error, "console exporter"),
            Err(err) => {
              last_error.set(Some(err.clone()));
              Err(err.clone())
            }
          }
        }
        ConsoleBackendInner::Custom { state, init } => {
          let worker = state.get_or_init(|| {
            let mut writer = lock(init).take().ok_or_else(|| "console writer unavailable".to_owned())?;
            let slot = Arc::clone(last_error);
            WorkerHandle::spawn("cordis-writer", DEFAULT_QUEUE_CAPACITY, move |rx| {
              let mut scratch = EncodeScratch::new(WORKER_BUF_INIT_CAP);
              while let Ok(cmd) = rx.recv() {
                match cmd {
                  WorkerCmd::Write { msg, opts, extra: () } => {
                    let res = encode_validated_record_into(opts, &msg, &mut scratch).and_then(|()| writer.write_all(&scratch.buf).map_err(|e| e.to_string()));
                    slot.set(res.err());
                    scratch.maybe_shrink(WORKER_BUF_MAX_RETAIN);
                  }
                  WorkerCmd::Flush(ack) => {
                    if let Err(e) = writer.flush() {
                      slot.set(Some(e.to_string()));
                    }
                    let _ = ack.send(());
                  }
                  WorkerCmd::Shutdown => {
                    if let Err(e) = writer.flush() {
                      slot.set(Some(e.to_string()));
                    }
                    break;
                  }
                }
              }
            })
          });
          match worker {
            Ok(w) => w.try_send(WorkerCmd::Write { msg: Arc::clone(msg), opts, extra: () }, last_error, "console exporter"),
            Err(err) => {
              last_error.set(Some(err.clone()));
              Err(err.clone())
            }
          }
        }
      }
    }
    pub(super) fn flush(&self) {
      match &self.0 {
        ConsoleBackendInner::Stdio { wrote } => {
          if wrote.load(Ordering::Acquire)
            && let Some(Ok(w)) = STDIO_WORKER.get()
          {
            w.flush_blocking();
          }
        }
        ConsoleBackendInner::Custom { state, .. } => {
          if let Some(Ok(w)) = state.get() {
            w.flush_blocking();
          }
        }
      }
    }
    pub(super) fn shutdown(&self) {
      match &self.0 {
        ConsoleBackendInner::Stdio { .. } => self.flush(),
        ConsoleBackendInner::Custom { state, .. } => {
          if let Some(Ok(w)) = state.get() {
            w.shutdown_blocking();
          }
        }
      }
    }
  }
  fn utc_date(days: u64) -> String {
    let (y, m, d) = cordis_core::civil_from_days(days as i64);
    format!("{y:04}-{m:02}-{d:02}")
  }
  fn parse_archive_name(base: &str, name: &str) -> Option<([u8; 10], u64)> {
    let suf = name.strip_prefix(base)?.strip_prefix('.')?;
    let b = suf.as_bytes();
    let ok = b.len() >= 12 && b[4] == b'-' && b[7] == b'-' && b[10] == b'.' && b.iter().enumerate().all(|(i, c)| matches!(i, 4 | 7 | 10) || c.is_ascii_digit());
    ok.then(|| Some((b[..10].try_into().ok()?, suf[11..].parse().ok()?)))?
  }
  type ArchiveEntry = ([u8; 10], u64, OsString, bool);
  fn scan_archives(dir: &CapDir, base: &str) -> io::Result<Vec<ArchiveEntry>> {
    let mut out = Vec::new();
    for entry in dir.entries()?.take(MAX_SCAN_DIR_ENTRIES) {
      let entry = entry?;
      let name = entry.file_name();
      if let Some((date, seq)) = name.to_str().and_then(|n| parse_archive_name(base, n)) {
        let is_regular = entry.file_type().is_ok_and(|ft| ft.is_file());
        out.push((date, seq, name, is_regular));
      }
    }
    Ok(out)
  }
  fn prune_archives(dir: &CapDir, base: &str, max_files: usize) -> io::Result<()> {
    let mut archives: Vec<_> = scan_archives(dir, base)?.into_iter().filter(|(_, _, _, is_regular)| *is_regular).collect();
    if archives.len() > max_files {
      archives.sort_unstable_by_key(|a| (a.0, a.1));
      for (_, _, old, _) in archives.drain(..archives.len() - max_files) {
        match dir.symlink_metadata(&old) {
          Ok(m) if !m.is_file() => continue,
          Ok(_) => {}
          Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
          Err(e) => return Err(e),
        }
        if let Err(e) = dir.remove_file(&old)
          && e.kind() != io::ErrorKind::NotFound
        {
          return Err(e);
        }
      }
    }
    Ok(())
  }
  #[derive(Clone, Default)]
  pub struct FileExporterConfig {
    pub path: PathBuf,
    pub exporter: ExporterConfig,
    pub rotation: RotationPolicy,
    pub max_files: Option<usize>,
  }
  impl FileExporterConfig {
    pub fn new(path: impl Into<PathBuf>) -> Self {
      Self { path: path.into(), ..Self::default() }
    }
    pub fn with_exporter_config(mut self, exporter: ExporterConfig) -> Self {
      self.exporter = exporter;
      self
    }
    pub fn with_rotation(mut self, rotation: RotationPolicy) -> Self {
      self.rotation = rotation;
      self
    }
    pub fn with_max_files(mut self, max_files: Option<usize>) -> Self {
      self.max_files = max_files;
      self
    }
  }
  struct FileState {
    dir: CapDir,
    file_name: OsString,
    file_name_str: String,
    file: Option<BufWriter<File>>,
    size: u64,
    day: Option<u64>,
    last_archive_day: Option<u64>,
    seq: u64,
  }
  impl FileState {
    fn open_new(path: &Path) -> io::Result<Self> {
      if path.as_os_str().is_empty() || has_trailing_separator(path) {
        return Err(invalid("invalid log file name"));
      }
      let file_name = path.file_name().ok_or_else(|| invalid("invalid log file name"))?;
      let file_name_str = file_name.to_str().ok_or_else(|| invalid("invalid log file name"))?.to_owned();
      let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
      let dir = create_dir_all_nofollow(parent, true)?;
      let mut state = Self { dir, file_name: file_name.to_os_string(), file_name_str, file: None, size: 0, day: None, last_archive_day: None, seq: 0 };
      state.open_in_dir(None)?;
      Ok(state)
    }
    fn open_in_dir(&mut self, override_day: Option<u64>) -> io::Result<()> {
      let file = open_regular_file_in_dir(&self.dir, &self.file_name, true)?;
      let meta = file.metadata()?;
      let size = meta.len();
      let mtime_day = (size > 0).then(|| meta.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs() / DAY_SECS)).flatten();
      (self.file, self.size, self.day) = (Some(BufWriter::new(file)), size, override_day.or(self.day).or(mtime_day));
      Ok(())
    }
    fn day_crossed(&mut self, msg_day: u64) -> bool {
      let crossed = self.day.is_some_and(|cur| msg_day > cur && self.size > 0);
      if !crossed && self.day.is_none_or(|cur| msg_day > cur) {
        self.day = Some(msg_day);
      }
      crossed
    }
    fn next_archive_name(&mut self, archive_day: u64) -> io::Result<String> {
      let date = utc_date(archive_day);
      let next_seq = |s: u64| s.checked_add(1).ok_or_else(|| invalid("archive sequence overflow"));
      let (mut seq, mut scanned) = (if self.last_archive_day == Some(archive_day) { next_seq(self.seq)? } else { 1 }, false);
      loop {
        let cand = format!("{}.{date}.{seq:06}", self.file_name_str);
        match self.dir.symlink_metadata(&cand) {
          Err(e) if e.kind() == io::ErrorKind::NotFound => {
            (self.last_archive_day, self.seq) = (Some(archive_day), seq);
            return Ok(cand);
          }
          Ok(_) if !scanned => {
            scanned = true;
            let max_seq = scan_archives(&self.dir, &self.file_name_str)?.into_iter().filter(|(d, _, _, _)| d.as_slice() == date.as_bytes()).map(|(_, s, _, _)| s).max().unwrap_or(seq);
            seq = next_seq(max_seq.max(seq))?;
          }
          Ok(_) => seq = next_seq(seq)?,
          Err(e) => return Err(e),
        }
      }
    }
    fn rotate(&mut self, archive_day: u64, next_day: u64) -> io::Result<()> {
      if let Some(mut f) = self.file.take() {
        f.flush()?;
      }
      match self.dir.symlink_metadata(&self.file_name) {
        Ok(m) if m.file_type().is_symlink() => return Err(invalid("symlinked log file")),
        Ok(m) if !m.is_file() => return Err(invalid("log path is not a regular file")),
        Ok(_) => {
          let target = self.next_archive_name(archive_day)?;
          if self.dir.symlink_metadata(&target).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(invalid("symlinked archive target"));
          }
          self.dir.rename(&self.file_name, &self.dir, &target)?;
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
      }
      self.open_in_dir(Some(next_day))?;
      Ok(())
    }
  }
  pub struct FileExporter {
    config: ExporterConfig,
    rotation: RotationPolicy,
    max_files: Option<usize>,
    init_state: Mutex<Option<FileState>>,
    worker: OnceLock<Result<WorkerHandle<()>, String>>,
    last_error: Arc<ErrorSlot>,
  }
  impl FileExporter {
    pub fn new(config: FileExporterConfig) -> io::Result<Self> {
      if matches!(config.rotation, RotationPolicy::Size(0) | RotationPolicy::DailyOrSize(0)) || config.max_files == Some(0) {
        return Err(invalid("rotation size and max_files must be greater than 0"));
      }
      let state = FileState::open_new(&config.path)?;
      Ok(Self { config: config.exporter, rotation: config.rotation, max_files: config.max_files, init_state: Mutex::new(Some(state)), worker: OnceLock::new(), last_error: Arc::default() })
    }
    pub fn last_error(&self) -> Option<String> {
      self.last_error.get()
    }
    fn worker(&self) -> &Result<WorkerHandle<()>, String> {
      self.worker.get_or_init(|| {
        let mut state = lock(&self.init_state).take().ok_or_else(|| "file state unavailable".to_owned())?;
        let (rotation, max_files, slot) = (self.rotation, self.max_files, Arc::clone(&self.last_error));
        WorkerHandle::spawn("cordis-file", DEFAULT_QUEUE_CAPACITY, move |rx| {
          let process_write = |state: &mut FileState, dirty: &mut bool, bytes: &[u8], msg_day: u64| -> Result<(), String> {
            let rec_len = bytes.len() as u64;
            let rotate = match rotation {
              RotationPolicy::None => false,
              RotationPolicy::Daily => state.day_crossed(msg_day),
              RotationPolicy::Size(l) => state.size > 0 && state.size.saturating_add(rec_len) > l,
              RotationPolicy::DailyOrSize(l) => state.day_crossed(msg_day) || (state.size > 0 && state.size.saturating_add(rec_len) > l),
            };
            let prune_limit = if rotate {
              let archive_day = state.day.unwrap_or(msg_day);
              state.rotate(archive_day, msg_day).map_err(|e| e.to_string())?;
              *dirty = false;
              max_files
            } else {
              None
            };
            if state.file.is_none() {
              state.open_in_dir(None).map_err(|e| e.to_string())?;
            }
            if let Some(file) = state.file.as_mut() {
              file.write_all(bytes).map_err(|e| {
                let _ = file.flush();
                e.to_string()
              })?;
              state.size = state.size.saturating_add(rec_len);
              *dirty = true;
            }
            if let Some(limit) = prune_limit {
              prune_archives(&state.dir, &state.file_name_str, limit).map_err(|e| e.to_string())?;
            }
            Ok(())
          };
          let flush_if_dirty = |state: &mut FileState, dirty: &mut bool| {
            if *dirty {
              *dirty = false;
              if let Some(f) = state.file.as_mut()
                && let Err(e) = f.flush()
              {
                slot.set(Some(e.to_string()));
              }
            }
          };
          let handle_cmd = |cmd: WorkerCmd<()>, state: &mut FileState, dirty: &mut bool, scratch: &mut EncodeScratch| -> bool {
            match cmd {
              WorkerCmd::Write { msg, opts, extra: () } => {
                let res = encode_validated_record_into(opts, &msg, scratch).and_then(|()| process_write(state, dirty, &scratch.buf, msg.ts / DAY_MS));
                slot.set(res.err());
                scratch.maybe_shrink(WORKER_BUF_MAX_RETAIN);
              }
              WorkerCmd::Flush(ack) => {
                *dirty = false;
                if let Some(f) = state.file.as_mut()
                  && let Err(e) = f.flush()
                {
                  slot.set(Some(e.to_string()));
                }
                let _ = ack.send(());
              }
              WorkerCmd::Shutdown => {
                *dirty = false;
                if let Some(f) = state.file.as_mut()
                  && let Err(e) = f.flush()
                {
                  slot.set(Some(e.to_string()));
                }
                return true;
              }
            }
            false
          };
          let mut dirty = false;
          let mut scratch = EncodeScratch::new(WORKER_BUF_INIT_CAP);
          'worker: while let Ok(first) = rx.recv() {
            if handle_cmd(first, &mut state, &mut dirty, &mut scratch) {
              break 'worker;
            }
            while let Ok(cmd) = rx.try_recv() {
              if handle_cmd(cmd, &mut state, &mut dirty, &mut scratch) {
                break 'worker;
              }
            }
            flush_if_dirty(&mut state, &mut dirty);
          }
          flush_if_dirty(&mut state, &mut dirty);
        })
      })
    }
    fn write_record(&self, msg: &Arc<Message>, opts: FormatOptions) -> Result<(), String> {
      if let Err(err) = validate_record_format(opts.format, msg) {
        self.last_error.set(Some(err.clone()));
        return Err(err);
      }
      match self.worker() {
        Ok(w) => w.try_send(WorkerCmd::Write { msg: Arc::clone(msg), opts, extra: () }, &self.last_error, "file exporter"),
        Err(err) => {
          self.last_error.set(Some(err.clone()));
          Err(err.clone())
        }
      }
    }
    fn flush_sink(&self) {
      if let Some(Ok(w)) = self.worker.get() {
        w.flush_blocking();
      }
    }
    fn shutdown_sink(&self) {
      if let Some(Ok(w)) = self.worker.get() {
        w.shutdown_blocking();
      }
    }
  }
  impl_sink_exporter!(FileExporter);
}
#[cfg(not(target_arch = "wasm32"))]
pub use native::{FileExporter, FileExporterConfig};

pub struct ConsoleExporter {
  config: ExporterConfig,
  backend: native::ConsoleBackend,
  last_error: Arc<ErrorSlot>,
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
    Self { config, backend: native::ConsoleBackend::stdio(), last_error: Arc::default() }
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub fn with_writer<W: std::io::Write + Send + 'static>(config: ExporterConfig, writer: W) -> Self {
    Self { config, backend: native::ConsoleBackend::custom(Box::new(writer)), last_error: Arc::default() }
  }
  pub fn last_error(&self) -> Option<String> {
    self.last_error.get()
  }
  fn write_record(&self, msg: &Arc<Message>, opts: FormatOptions) -> Result<(), String> {
    self.backend.write_record(msg, opts, &self.last_error)
  }
  fn flush_sink(&self) {
    self.backend.flush();
  }
  fn shutdown_sink(&self) {
    self.backend.shutdown();
  }
}
impl_sink_exporter!(ConsoleExporter);

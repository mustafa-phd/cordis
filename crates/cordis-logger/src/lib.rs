//! Lean binary-first structured logging service for Cordis.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::task::{Context, Poll};

use cordis_core::lock::{lock, read, write};
use serde::{Deserialize, Serialize};

pub use cordis_integrity::codec::{DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, PostcardDecodeError};

pub const DEFAULT_BUFFER_SIZE: usize = 1_000;
pub const DEFAULT_REDACT_CENSOR: &str = "[Redacted]";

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
    let (mut f, mut saw) = (Self::default(), false);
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
  #[serde(default, serialize_with = "ser_arc", deserialize_with = "de_arc")]
  pub bindings: Arc<BTreeMap<String, LogValue>>,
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

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RotationPolicy {
  #[default]
  None,
  Daily,
  Size(u64),
  DailyOrSize(u64),
}
impl RotationPolicy {
  const KB: u64 = 1024;
  const MB: u64 = 1024 * 1024;
  const GB: u64 = 1024 * 1024 * 1024;

  pub fn parse(raw: &str) -> Result<Self, String> {
    let err = || format!("invalid log rotation policy \"{raw}\"");
    let t = raw.trim().to_ascii_lowercase();
    match t.as_str() {
      "none" => Ok(Self::None),
      "daily" => Ok(Self::Daily),
      _ => {
        let (pfx, rest) = t.split_once(':').ok_or_else(err)?;
        let s = rest.trim();
        let split = s.bytes().position(|b| !b.is_ascii_digit()).unwrap_or(s.len());
        let (num, unit) = (&s[..split], s[split..].trim());
        let n: u64 = num.parse().map_err(|_| err())?;
        let mult = match unit {
          "" | "b" => 1,
          "kb" => Self::KB,
          "mb" => Self::MB,
          "gb" => Self::GB,
          _ => return Err(err()),
        };
        let bytes = n.checked_mul(mult).filter(|&b| b > 0).ok_or_else(err)?;
        match pfx {
          "size" => Ok(Self::Size(bytes)),
          "daily-or-size" => Ok(Self::DailyOrSize(bytes)),
          _ => Err(err()),
        }
      }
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
    let fmt_bytes = |f: &mut fmt::Formatter<'_>, pfx: &str, n: u64| {
      if n > 0 && n.is_multiple_of(Self::GB) {
        write!(f, "{pfx}:{}gb", n / Self::GB)
      } else if n > 0 && n.is_multiple_of(Self::MB) {
        write!(f, "{pfx}:{}mb", n / Self::MB)
      } else if n > 0 && n.is_multiple_of(Self::KB) {
        write!(f, "{pfx}:{}kb", n / Self::KB)
      } else {
        write!(f, "{pfx}:{n}b")
      }
    };
    match *self {
      Self::None => f.write_str("none"),
      Self::Daily => f.write_str("daily"),
      Self::Size(n) => fmt_bytes(f, "size", n),
      Self::DailyOrSize(n) => fmt_bytes(f, "daily-or-size", n),
    }
  }
}

#[derive(Deserialize)]
#[serde(default)]
struct RedactConfigRaw {
  paths: Vec<String>,
  censor: String,
  remove: bool,
}
impl Default for RedactConfigRaw {
  fn default() -> Self {
    Self { paths: Vec::new(), censor: DEFAULT_REDACT_CENSOR.to_owned(), remove: false }
  }
}
impl From<RedactConfigRaw> for RedactConfig {
  fn from(raw: RedactConfigRaw) -> Self {
    Self::new(raw.paths).with_censor(raw.censor).with_remove(raw.remove)
  }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(from = "RedactConfigRaw")]
pub struct RedactConfig {
  pub paths: Vec<String>,
  pub censor: String,
  pub remove: bool,
  #[serde(skip)]
  exact: HashSet<String>,
  #[serde(skip)]
  prefixes: HashSet<String>,
  #[serde(skip)]
  wildcards: Vec<String>,
}
impl PartialEq for RedactConfig {
  fn eq(&self, other: &Self) -> bool {
    self.paths == other.paths && self.censor == other.censor && self.remove == other.remove
  }
}
impl Eq for RedactConfig {}
impl Default for RedactConfig {
  fn default() -> Self {
    Self { paths: Vec::new(), censor: DEFAULT_REDACT_CENSOR.to_owned(), remove: false, exact: HashSet::new(), prefixes: HashSet::new(), wildcards: Vec::new() }
  }
}
impl RedactConfig {
  fn index_path(&mut self, path: &str) {
    if path.is_empty() {
      return;
    }
    let lower = path.to_ascii_lowercase();
    if let Some(pfx) = lower.strip_suffix(".**").or_else(|| lower.strip_suffix(".*")).or_else(|| lower.strip_suffix('.')) {
      if !pfx.is_empty() {
        if pfx.contains(['*', '?']) {
          self.wildcards.push(lower);
        } else {
          self.prefixes.insert(pfx.to_owned());
        }
      }
    } else if lower.contains(['*', '?']) {
      self.wildcards.push(lower);
    } else {
      self.exact.insert(lower);
    }
  }
  fn has_rules(&self) -> bool {
    !self.exact.is_empty() || !self.prefixes.is_empty() || !self.wildcards.is_empty()
  }
  fn match_lower(&self, lower: &str) -> bool {
    self.exact.contains(lower)
      || (!self.prefixes.is_empty() && lower.match_indices('.').any(|(i, _)| self.prefixes.contains(&lower[..i])))
      || self.wildcards.iter().any(|p| cordis_core::wildcard_match(p, lower))
  }
  pub fn new(paths: impl IntoIterator<Item = impl Into<String>>) -> Self {
    let mut cfg = Self::default();
    for path in paths {
      let p = path.into();
      cfg.index_path(&p);
      cfg.paths.push(p);
    }
    cfg
  }
  pub fn with_path(mut self, path: impl Into<String>) -> Self {
    let p = path.into();
    self.index_path(&p);
    self.paths.push(p);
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
    if !self.has_rules() {
      return false;
    }
    if !key.bytes().any(|b| b.is_ascii_uppercase()) {
      return self.match_lower(key);
    }
    if key.len() <= 128 {
      let mut buf = [0u8; 128];
      for (d, &s) in buf.iter_mut().zip(key.as_bytes()) {
        *d = s.to_ascii_lowercase();
      }
      if let Ok(lower) = std::str::from_utf8(&buf[..key.len()]) {
        return self.match_lower(lower);
      }
    }
    self.match_lower(&key.to_ascii_lowercase())
  }
  pub fn apply_to_map(&self, map: &mut BTreeMap<String, LogValue>) {
    if !self.has_rules() {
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
    if !self.has_rules() || !bindings.keys().any(|k| self.matches(k)) {
      return None;
    }
    let mut map = (**bindings).clone();
    self.apply_to_map(&mut map);
    Some(Arc::new(map))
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
  pub fn set_level_filter(&mut self, filter: &LogLevelFilter) {
    let mut map = HashMap::new();
    if let Some(d) = filter.default_level() {
      map.insert("default".into(), d);
    }
    map.extend(filter.targets().map(|(t, l)| (t.to_owned(), l)));
    self.levels = (!map.is_empty()).then_some(map);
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
    self
      .levels
      .as_ref()
      .and_then(|m| {
        if m.is_empty() {
          None
        } else if m.len() == 1
          && let Some(&d) = m.get("default")
        {
          Some(d)
        } else {
          lookup_prefix(name, |k| m.get(k).copied()).or_else(|| m.get("default").copied())
        }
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
  fn export_shared(&self, message: &Arc<Message>) -> Result<(), String> {
    self.export(message)
  }
  fn flush(&self) {}
}

type BindingsArc = Arc<BTreeMap<String, LogValue>>;

const MAX_SCOPE_REDACT_CACHE: usize = 8;

static NEXT_SERVICE_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_SCOPE_ID: AtomicU64 = AtomicU64::new(1);

struct ScopeFrame {
  id: u64,
  merged: BindingsArc,
  redacted: Vec<(u64, u64, BindingsArc)>,
}

thread_local! {
  static SCOPE_STACK: RefCell<Vec<ScopeFrame>> = const { RefCell::new(Vec::new()) };
}

fn scope_top_id() -> Option<u64> {
  SCOPE_STACK.try_with(|s| s.borrow().last().map(|f| f.id)).ok().flatten()
}

fn scope_top_merged() -> Option<(u64, BindingsArc)> {
  SCOPE_STACK.try_with(|s| s.borrow().last().map(|f| (f.id, Arc::clone(&f.merged)))).ok().flatten()
}

fn scope_top_redacted(service_id: u64, redact: Option<&RedactConfig>, redact_gen: u64) -> Option<BindingsArc> {
  SCOPE_STACK
    .try_with(|s| {
      let Some(r) = redact else {
        return s.borrow().last().map(|f| Arc::clone(&f.merged));
      };
      let mut stack = s.borrow_mut();
      let top = stack.last_mut()?;
      if let Some(entry) = top.redacted.iter_mut().find(|e| e.0 == service_id) {
        if entry.1 == redact_gen {
          return Some(Arc::clone(&entry.2));
        }
        let red = r.apply_to_arc(&top.merged).unwrap_or_else(|| Arc::clone(&top.merged));
        entry.1 = redact_gen;
        entry.2 = Arc::clone(&red);
        return Some(red);
      }
      let red = r.apply_to_arc(&top.merged).unwrap_or_else(|| Arc::clone(&top.merged));
      if top.redacted.len() >= MAX_SCOPE_REDACT_CACHE {
        top.redacted.remove(0);
      }
      top.redacted.push((service_id, redact_gen, Arc::clone(&red)));
      Some(red)
    })
    .ok()
    .flatten()
}

struct ScopeGuard(bool);
impl ScopeGuard {
  fn enter(fields: &BindingsArc) -> Self {
    if fields.is_empty() {
      return Self(false);
    }
    let pushed = SCOPE_STACK
      .try_with(|s| {
        let mut stack = s.borrow_mut();
        let merged = match stack.last() {
          None => Arc::clone(fields),
          Some(prev) => {
            let mut map = (*prev.merged).clone();
            for (k, v) in fields.iter() {
              map.insert(k.clone(), v.clone());
            }
            Arc::new(map)
          }
        };
        stack.push(ScopeFrame { id: NEXT_SCOPE_ID.fetch_add(1, Ordering::Relaxed), merged, redacted: Vec::new() });
      })
      .is_ok();
    Self(pushed)
  }
}
impl Drop for ScopeGuard {
  fn drop(&mut self) {
    if self.0 {
      let _ = SCOPE_STACK.try_with(|s| s.borrow_mut().pop());
    }
  }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct LogScope {
  fields: BindingsArc,
}
impl LogScope {
  pub fn new<K: Into<String>, V: Into<LogValue>>(fields: impl IntoIterator<Item = (K, V)>) -> Self {
    Self { fields: Arc::new(fields.into_iter().map(|(k, v)| (k.into(), v.into())).collect()) }
  }
  pub fn current() -> Self {
    SCOPE_STACK.try_with(|stack| stack.borrow().last().map_or_else(Self::default, |top| Self { fields: Arc::clone(&top.merged) })).unwrap_or_default()
  }
  pub fn is_empty(&self) -> bool {
    self.fields.is_empty()
  }
  pub fn fields(&self) -> &BTreeMap<String, LogValue> {
    &self.fields
  }
  pub fn in_scope<R>(&self, f: impl FnOnce() -> R) -> R {
    let _guard = ScopeGuard::enter(&self.fields);
    f()
  }
  pub fn instrument<F: Future>(self, future: F) -> WithLogScope<F> {
    WithLogScope::new(future, self)
  }
}
impl<K: Into<String>, V: Into<LogValue>> FromIterator<(K, V)> for LogScope {
  fn from_iter<T: IntoIterator<Item = (K, V)>>(iter: T) -> Self {
    Self::new(iter)
  }
}

pub fn with_log_scope<K: Into<String>, V: Into<LogValue>, R>(fields: impl IntoIterator<Item = (K, V)>, f: impl FnOnce() -> R) -> R {
  let mut iter = fields.into_iter().peekable();
  if iter.peek().is_none() {
    return f();
  }
  LogScope::new(iter).in_scope(f)
}

#[derive(Debug)]
pub struct WithLogScope<F> {
  future: Pin<Box<F>>,
  scope: LogScope,
}
impl<F> WithLogScope<F> {
  pub fn new(future: F, scope: LogScope) -> Self {
    Self { future: Box::pin(future), scope }
  }
  pub fn scope(&self) -> &LogScope {
    &self.scope
  }
}
impl<F: Future> Future for WithLogScope<F> {
  type Output = F::Output;
  fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
    let _guard = ScopeGuard::enter(&self.scope.fields);
    self.future.as_mut().poll(cx)
  }
}

pub trait LogScopeFutureExt: Future + Sized {
  fn with_log_scope<K: Into<String>, V: Into<LogValue>>(self, fields: impl IntoIterator<Item = (K, V)>) -> WithLogScope<Self> {
    WithLogScope::new(self, LogScope::new(fields))
  }
}
impl<F: Future> LogScopeFutureExt for F {}

struct FailureState {
  ok: AtomicU64,
  err: AtomicU64,
}

struct Entry {
  id: u64,
  exp: Arc<dyn Exporter>,
  cfg: ExporterConfig,
  state: Arc<FailureState>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReloadError;
impl fmt::Display for ReloadError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("logger service has been dropped")
  }
}
impl std::error::Error for ReloadError {}

#[derive(Clone)]
pub struct ReloadHandle {
  inner: Weak<ServiceInner>,
}
impl fmt::Debug for ReloadHandle {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("ReloadHandle").field("alive", &(self.inner.strong_count() > 0)).finish()
  }
}
impl ReloadHandle {
  pub fn reload(&self, filter: LogLevelFilter) -> Result<(), ReloadError> {
    let inner = self.inner.upgrade().ok_or(ReloadError)?;
    write(&inner.reg).env_filter = Some(filter);
    Ok(())
  }
  pub fn modify(&self, f: impl FnOnce(&mut LogLevelFilter)) -> Result<(), ReloadError> {
    let inner = self.inner.upgrade().ok_or(ReloadError)?;
    let mut reg = write(&inner.reg);
    f(reg.env_filter.get_or_insert_with(LogLevelFilter::default));
    Ok(())
  }
  pub fn update_exporter_level(&self, id: u64, filter: &LogLevelFilter) -> Result<bool, ReloadError> {
    let inner = self.inner.upgrade().ok_or(ReloadError)?;
    Ok(LoggerService { inner }.update_exporter_config(id, |cfg| cfg.set_level_filter(filter)))
  }
}

struct Registry {
  next_id: u64,
  exporters: Vec<Arc<Entry>>,
  env_filter: Option<LogLevelFilter>,
  redact: Option<Arc<RedactConfig>>,
  redact_gen: u64,
  console_id: Option<u64>,
}

struct ServiceInner {
  id: u64,
  reg: RwLock<Registry>,
  ring: Mutex<(usize, VecDeque<Arc<Message>>)>,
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
    let console = Arc::new(Entry { id: 1, exp: Arc::new(ConsoleExporter::new()), cfg: ExporterConfig::default(), state: Arc::new(FailureState { ok: AtomicU64::new(0), err: AtomicU64::new(0) }) });
    Self {
      inner: Arc::new(ServiceInner {
        id: NEXT_SERVICE_ID.fetch_add(1, Ordering::Relaxed),
        reg: RwLock::new(Registry { next_id: 1, exporters: vec![console], env_filter, redact: None, redact_gen: 0, console_id: Some(1) }),
        ring: Mutex::new((DEFAULT_BUFFER_SIZE, VecDeque::new())),
        empty_bindings: Arc::new(BTreeMap::new()),
        logger_name: Arc::from("logger"),
        seq: AtomicU64::new(0),
      }),
    }
  }
  pub fn console_exporter_id(&self) -> Option<u64> {
    read(&self.inner.reg).console_id
  }
  pub fn has_external_exporter(&self) -> bool {
    !read(&self.inner.reg).exporters.is_empty()
  }
  pub fn sequence_number(&self) -> u64 {
    self.inner.seq.load(Ordering::Acquire)
  }
  pub fn register_exporter(&self, exp: Arc<dyn Exporter>) -> u64 {
    let cfg = exp.config();
    let mut reg = write(&self.inner.reg);
    reg.next_id += 1;
    let id = reg.next_id;
    reg.exporters.push(Arc::new(Entry { id, exp, cfg, state: Arc::new(FailureState { ok: AtomicU64::new(0), err: AtomicU64::new(0) }) }));
    id
  }
  pub fn register_exporter_scoped(&self, ctx: &cordis_core::Context, exp: Arc<dyn Exporter>) -> Result<cordis_core::Disposable, cordis_core::CoreError> {
    let svc = self.clone();
    ctx.effect(
      move || {
        let id = svc.register_exporter(Arc::clone(&exp));
        Ok(cordis_core::EffectOutput::sync(move || {
          svc.remove_exporter(id);
          exp.flush();
          Ok(())
        }))
      },
      Some("logger:exporter"),
    )
  }
  pub fn remove_exporter(&self, id: u64) -> bool {
    let mut reg = write(&self.inner.reg);
    let before = reg.exporters.len();
    reg.exporters.retain(|e| e.id != id);
    if reg.console_id == Some(id) {
      reg.console_id = None;
    }
    reg.exporters.len() != before
  }
  pub fn refresh_env_log_filter_from<F: Fn(&str) -> Option<String>>(&self, get_var: F) {
    write(&self.inner.reg).env_filter = env_filter(get_var);
  }
  pub fn set_level_filter(&self, filter: Option<LogLevelFilter>) {
    write(&self.inner.reg).env_filter = filter;
  }
  pub fn level_filter(&self) -> Option<LogLevelFilter> {
    read(&self.inner.reg).env_filter.clone()
  }
  pub fn update_exporter_config(&self, id: u64, f: impl FnOnce(&mut ExporterConfig)) -> bool {
    let mut reg = write(&self.inner.reg);
    let Some(slot) = reg.exporters.iter_mut().find(|e| e.id == id) else {
      return false;
    };
    let mut cfg = slot.cfg.clone();
    f(&mut cfg);
    *slot = Arc::new(Entry { id: slot.id, exp: Arc::clone(&slot.exp), cfg, state: Arc::clone(&slot.state) });
    true
  }
  pub fn reload_handle(&self) -> ReloadHandle {
    ReloadHandle { inner: Arc::downgrade(&self.inner) }
  }
  pub fn set_redact_config(&self, config: RedactConfig) {
    let mut reg = write(&self.inner.reg);
    reg.redact = (!config.is_empty()).then(|| Arc::new(config));
    reg.redact_gen = reg.redact_gen.wrapping_add(1);
  }
  pub fn redact_config(&self) -> RedactConfig {
    read(&self.inner.reg).redact.as_deref().cloned().unwrap_or_default()
  }
  pub fn set_buffer_size(&self, capacity: usize) {
    let mut ring = lock(&self.inner.ring);
    ring.0 = capacity;
    if capacity == 0 {
      ring.1.clear();
    } else if ring.1.len() > capacity {
      let excess = ring.1.len() - capacity;
      ring.1.drain(..excess);
    }
  }
  pub fn buffer_snapshot(&self) -> Vec<Message> {
    lock(&self.inner.ring).1.iter().map(|m| (**m).clone()).collect()
  }
  pub fn flush(&self) {
    let exporters: Vec<_> = read(&self.inner.reg).exporters.clone();
    for e in exporters {
      e.exp.flush();
    }
  }
  pub fn logger(&self, name: impl Into<String>) -> Logger {
    let name = name.into();
    let shared_name = Arc::from(name.as_str());
    Logger { name, level: None, bindings: Arc::clone(&self.inner.empty_bindings), shared_name, service: self.clone(), bindings_cache: Mutex::new(None) }
  }
  pub fn is_enabled(&self, level: u8, name: &str, level_override: Option<u8>) -> bool {
    let reg = read(&self.inner.reg);
    let fb = reg.env_filter.as_ref().and_then(|f| f.effective_level(name)).or(level_override);
    let max = if reg.exporters.is_empty() {
      if lock(&self.inner.ring).0 == 0 { LoggerLevel::Off.as_u8() } else { fb.unwrap_or(LoggerLevel::Info.as_u8()) }
    } else {
      reg.exporters.iter().map(|e| e.cfg.effective_level(name, fb)).filter(|&t| t != LoggerLevel::Off.as_u8()).max().unwrap_or(LoggerLevel::Off.as_u8())
    };
    max != LoggerLevel::Off.as_u8() && level <= max
  }
  fn dispatch(&self, meta: (LoggerType, u8, bool), name: Arc<str>, level_override: Option<u8>, args: Vec<LogValue>, make_bindings: &mut dyn FnMut(Option<&RedactConfig>, u64) -> BindingsArc) {
    let (kind, level, is_report) = meta;
    let (exporters, fb, redact, redact_gen) = {
      let reg = read(&self.inner.reg);
      let fb = reg.env_filter.as_ref().and_then(|f| f.effective_level(&name)).or(level_override);
      (reg.exporters.clone(), fb, reg.redact.clone(), reg.redact_gen)
    };
    let (mut args, mut msg, mut failures) = (Some(args), None::<Arc<Message>>, Vec::new());
    let mut make_msg = || {
      Arc::new(Message {
        sn: self.inner.seq.fetch_add(1, Ordering::Relaxed) + 1,
        ts: cordis_core::now_epoch_ms(),
        name: Arc::clone(&name),
        kind,
        level,
        args: args.take().unwrap_or_default(),
        bindings: make_bindings(redact.as_deref(), redact_gen),
      })
    };
    for e in &exporters {
      let target = e.cfg.effective_level(&name, fb);
      if target == LoggerLevel::Off.as_u8() || target < level {
        continue;
      }
      let m = msg.get_or_insert_with(&mut make_msg);
      let per_exp;
      let target_msg = match e.cfg.redact.as_ref().and_then(|r| r.apply_to_arc(&m.bindings)) {
        Some(bindings) => {
          per_exp = Arc::new(Message { sn: m.sn, ts: m.ts, name: Arc::clone(&m.name), kind: m.kind, level: m.level, args: m.args.clone(), bindings });
          &per_exp
        }
        None => m,
      };
      match e.exp.export_shared(target_msg) {
        Ok(()) if !is_report => {
          if e.state.err.load(Ordering::Acquire) != 0 {
            e.state.ok.fetch_max(m.sn, Ordering::AcqRel);
          }
        }
        Err(err) if !is_report => {
          let reported = e
            .state
            .err
            .try_update(Ordering::AcqRel, Ordering::Acquire, |rep| {
              let ok = e.state.ok.load(Ordering::Acquire);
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
    if exporters.is_empty() && lock(&self.inner.ring).0 > 0 {
      let eff = fb.unwrap_or(LoggerLevel::Info.as_u8());
      if eff != LoggerLevel::Off.as_u8() && eff >= level {
        let _ = msg.get_or_insert_with(&mut make_msg);
      }
    }
    if let Some(m) = msg {
      let mut ring = lock(&self.inner.ring);
      if ring.0 > 0 {
        if ring.1.back().is_none_or(|last| m.sn >= last.sn) {
          if ring.1.len() == ring.0 {
            ring.1.pop_front();
          }
          ring.1.push_back(m);
        } else {
          let pos = ring.1.partition_point(|x| x.sn < m.sn);
          if ring.1.len() < ring.0 {
            ring.1.insert(pos, m);
          } else if pos > 0 {
            ring.1.pop_front();
            ring.1.insert(pos - 1, m);
          }
        }
      }
    }
    for err in failures {
      self.dispatch((LoggerType::Error, 0, true), Arc::clone(&self.inner.logger_name), None, vec![LogValue::String(err)], &mut |_, _| Arc::clone(&self.inner.empty_bindings));
    }
  }
}

impl cordis_core::Service for LoggerService {
  const NAME: &'static str = "std:logger";
  type Metadata = ();
}

struct BindingsCache {
  scope_id: u64,
  base_ptr: usize,
  base_weak: Weak<BTreeMap<String, LogValue>>,
  service_id: u64,
  redact_gen: u64,
  resolved: BindingsArc,
}

pub struct Logger {
  pub name: String,
  pub level: Option<u8>,
  pub bindings: BindingsArc,
  shared_name: Arc<str>,
  service: LoggerService,
  bindings_cache: Mutex<Option<BindingsCache>>,
}
impl Clone for Logger {
  fn clone(&self) -> Self {
    Self {
      name: self.name.clone(),
      level: self.level,
      bindings: Arc::clone(&self.bindings),
      shared_name: Arc::clone(&self.shared_name),
      service: self.service.clone(),
      bindings_cache: Mutex::new(None),
    }
  }
}
impl Logger {
  pub fn child(&self, extra: impl IntoIterator<Item = (String, LogValue)>) -> Self {
    let mut iter = extra.into_iter();
    let Some((k, v)) = iter.next() else { return self.clone() };
    let mut bindings = (*self.bindings).clone();
    bindings.insert(k, v);
    bindings.extend(iter);
    Self { bindings: Arc::new(bindings), ..self.clone() }
  }
  pub fn is_enabled(&self, level: u8) -> bool {
    self.service.is_enabled(level, &self.name, self.level)
  }
  fn resolve_bindings<I: IntoIterator<Item = (K, LogValue)>, K: Into<String>>(&self, extra: Option<I>, redact: Option<&RedactConfig>, redact_gen: u64) -> BindingsArc {
    let mut extra = extra.into_iter().flatten().peekable();
    let service_id = self.service.inner.id;
    if extra.peek().is_none() {
      let Some(scope_id) = scope_top_id() else {
        if redact.is_none() || self.bindings.is_empty() {
          return Arc::clone(&self.bindings);
        }
        let base_ptr = Arc::as_ptr(&self.bindings) as usize;
        if let Some(c) = lock(&self.bindings_cache).as_ref()
          && c.scope_id == 0
          && c.base_ptr == base_ptr
          && c.service_id == service_id
          && c.redact_gen == redact_gen
          && c.base_weak.strong_count() > 0
        {
          return Arc::clone(&c.resolved);
        }
        let resolved = redact.and_then(|r| r.apply_to_arc(&self.bindings)).unwrap_or_else(|| Arc::clone(&self.bindings));
        *lock(&self.bindings_cache) = Some(BindingsCache { scope_id: 0, base_ptr, base_weak: Arc::downgrade(&self.bindings), service_id, redact_gen, resolved: Arc::clone(&resolved) });
        return resolved;
      };
      if self.bindings.is_empty() {
        return scope_top_redacted(service_id, redact, redact_gen).unwrap_or_else(|| Arc::clone(&self.bindings));
      }
      let base_ptr = Arc::as_ptr(&self.bindings) as usize;
      if let Some(c) = lock(&self.bindings_cache).as_ref()
        && c.scope_id == scope_id
        && c.base_ptr == base_ptr
        && c.service_id == service_id
        && c.redact_gen == redact_gen
        && c.base_weak.strong_count() > 0
      {
        return Arc::clone(&c.resolved);
      }
      let mut map = (*self.bindings).clone();
      let mut active_scope_id = scope_id;
      if let Some((top_id, scope_fields)) = scope_top_merged() {
        active_scope_id = top_id;
        for (k, v) in scope_fields.iter() {
          map.insert(k.clone(), v.clone());
        }
      }
      if let Some(r) = redact {
        r.apply_to_map(&mut map);
      }
      let resolved = Arc::new(map);
      *lock(&self.bindings_cache) = Some(BindingsCache { scope_id: active_scope_id, base_ptr, base_weak: Arc::downgrade(&self.bindings), service_id, redact_gen, resolved: Arc::clone(&resolved) });
      return resolved;
    }
    let mut map = match scope_top_merged() {
      Some((_, scope_fields)) if self.bindings.is_empty() => (*scope_fields).clone(),
      Some((_, scope_fields)) => {
        let mut map = (*self.bindings).clone();
        for (k, v) in scope_fields.iter() {
          map.insert(k.clone(), v.clone());
        }
        map
      }
      None => (*self.bindings).clone(),
    };
    for (k, v) in extra {
      map.insert(k.into(), v);
    }
    if let Some(r) = redact {
      r.apply_to_map(&mut map);
    }
    Arc::new(map)
  }
  fn dispatch_inner<I: IntoIterator<Item = (K, LogValue)>, K: Into<String>>(&self, kind: LoggerType, level: u8, args: Vec<LogValue>, fields: Option<I>) {
    if !self.is_enabled(level) {
      return;
    }
    let mut fields = fields;
    let name = if self.shared_name.as_ref() == self.name { Arc::clone(&self.shared_name) } else { Arc::from(self.name.as_str()) };
    self.service.dispatch((kind, level, false), name, self.level, args, &mut |redact, redact_gen| self.resolve_bindings(fields.take(), redact, redact_gen));
  }
  pub fn log(&self, kind: LoggerType, level: u8, args: Vec<LogValue>) {
    self.dispatch_inner(kind, level, args, None::<std::iter::Empty<(String, LogValue)>>);
  }
  pub fn log_with_fields<K: Into<String>>(&self, kind: LoggerType, level: u8, args: Vec<LogValue>, fields: impl IntoIterator<Item = (K, LogValue)>) {
    self.dispatch_inner(kind, level, args, Some(fields));
  }
  pub fn error(&self, args: Vec<LogValue>) {
    self.log(LoggerType::Error, 0, args);
  }
  pub fn error_fields<K: Into<String>>(&self, args: Vec<LogValue>, fields: impl IntoIterator<Item = (K, LogValue)>) {
    self.log_with_fields(LoggerType::Error, 0, args, fields);
  }
  pub fn warn(&self, args: Vec<LogValue>) {
    self.log(LoggerType::Warn, 1, args);
  }
  pub fn warn_fields<K: Into<String>>(&self, args: Vec<LogValue>, fields: impl IntoIterator<Item = (K, LogValue)>) {
    self.log_with_fields(LoggerType::Warn, 1, args, fields);
  }
  pub fn info(&self, args: Vec<LogValue>) {
    self.log(LoggerType::Info, 2, args);
  }
  pub fn info_fields<K: Into<String>>(&self, args: Vec<LogValue>, fields: impl IntoIterator<Item = (K, LogValue)>) {
    self.log_with_fields(LoggerType::Info, 2, args, fields);
  }
  pub fn debug(&self, args: Vec<LogValue>) {
    self.log(LoggerType::Debug, 3, args);
  }
  pub fn debug_fields<K: Into<String>>(&self, args: Vec<LogValue>, fields: impl IntoIterator<Item = (K, LogValue)>) {
    self.log_with_fields(LoggerType::Debug, 3, args, fields);
  }
  pub fn trace(&self, args: Vec<LogValue>) {
    self.log(LoggerType::Trace, 4, args);
  }
  pub fn trace_fields<K: Into<String>>(&self, args: Vec<LogValue>, fields: impl IntoIterator<Item = (K, LogValue)>) {
    self.log_with_fields(LoggerType::Trace, 4, args, fields);
  }
}

fn push_sanitized(out: &mut impl fmt::Write, input: &str) {
  if !input.chars().any(|c| c.is_control() && c != '\t') {
    let _ = out.write_str(input);
    return;
  }
  for ch in input.chars() {
    let _ = match ch {
      '\n' => out.write_str("\\n"),
      '\r' => out.write_str("\\r"),
      '\x1b' => out.write_str("\\x1b"),
      c if c.is_control() && c != '\t' => write!(out, "\\u{{{:04x}}}", c as u32),
      c => out.write_char(c),
    };
  }
}

fn write_pretty(out: &mut impl fmt::Write, msg: &Message, redact: Option<&RedactConfig>) {
  let _ = write!(out, "[{}] ", msg.kind.badge());
  push_sanitized(out, &msg.name);
  let _ = out.write_char(' ');
  for (i, arg) in msg.args.iter().enumerate() {
    if i > 0 {
      let _ = out.write_char(' ');
    }
    match arg {
      LogValue::String(s) => push_sanitized(out, s),
      scalar => {
        let _ = write!(out, "{scalar}");
      }
    }
  }
  for (k, v) in msg.bindings.as_ref() {
    if let Some(r) = redact
      && r.matches(k)
    {
      if !r.remove {
        let _ = out.write_char(' ');
        push_sanitized(out, k);
        let _ = out.write_char('=');
        push_sanitized(out, &r.censor);
      }
      continue;
    }
    let _ = out.write_char(' ');
    push_sanitized(out, k);
    let _ = out.write_char('=');
    match v {
      LogValue::String(s) => push_sanitized(out, s),
      scalar => {
        let _ = write!(out, "{scalar}");
      }
    }
  }
}

pub fn render_pretty(msg: &Message) -> String {
  let mut line = String::new();
  write_pretty(&mut line, msg, None);
  line
}

#[cfg(feature = "json")]
struct JsonRecord<'a> {
  msg: &'a Message,
  redact: Option<&'a RedactConfig>,
}
#[cfg(feature = "json")]
impl Serialize for JsonRecord<'_> {
  fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
    struct JsonVal<'a>(&'a LogValue);
    impl Serialize for JsonVal<'_> {
      fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self.0 {
          LogValue::String(v) => s.serialize_str(v),
          LogValue::Int(v) => s.serialize_i64(*v),
          LogValue::Uint(v) => s.serialize_u64(*v),
          LogValue::Float(v) if v.is_finite() => s.serialize_f64(*v),
          LogValue::Float(_) | LogValue::Null => s.serialize_none(),
          LogValue::Bool(v) => s.serialize_bool(*v),
        }
      }
    }
    struct Joined<'a>(&'a [LogValue]);
    impl fmt::Display for Joined<'_> {
      fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, arg) in self.0.iter().enumerate() {
          if i > 0 {
            f.write_str(" ")?;
          }
          fmt::Display::fmt(arg, f)?;
        }
        Ok(())
      }
    }
    impl Serialize for Joined<'_> {
      fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self.0 {
          [] => s.serialize_str(""),
          [LogValue::String(v)] => s.serialize_str(v),
          _ => s.collect_str(self),
        }
      }
    }
    use serde::ser::SerializeMap as _;
    let reserved = |k: &str| matches!(k, "sn" | "ts" | "type" | "level" | "name" | "msg");
    let m = self.msg;
    let extra = m.bindings.keys().filter(|k| !reserved(k) && !self.redact.is_some_and(|r| r.remove && r.matches(k))).count();
    let mut map = serializer.serialize_map(Some(6 + extra))?;
    map.serialize_entry("sn", &m.sn)?;
    map.serialize_entry("ts", &m.ts)?;
    map.serialize_entry("type", &m.kind)?;
    map.serialize_entry("level", &m.level)?;
    map.serialize_entry("name", m.name.as_ref())?;
    map.serialize_entry("msg", &Joined(&m.args))?;
    for (k, v) in m.bindings.as_ref() {
      if reserved(k) {
        continue;
      }
      if let Some(r) = self.redact
        && r.matches(k)
      {
        if !r.remove {
          map.serialize_entry(k.as_str(), r.censor.as_str())?;
        }
        continue;
      }
      map.serialize_entry(k.as_str(), &JsonVal(v))?;
    }
    map.end()
  }
}

#[cfg(feature = "json")]
pub fn render_json(msg: &Message) -> String {
  serde_json::to_string(&JsonRecord { msg, redact: None }).unwrap_or_else(|_| "{}".into())
}

struct Utf8Buf<'a>(&'a mut Vec<u8>);
impl fmt::Write for Utf8Buf<'_> {
  fn write_str(&mut self, s: &str) -> fmt::Result {
    self.0.extend_from_slice(s.as_bytes());
    Ok(())
  }
}

fn encode_record_into(format: OutputFormat, redact: Option<&RedactConfig>, msg: &Message, buf: &mut Vec<u8>) -> Result<(), String> {
  buf.clear();
  let active = redact.filter(|r| !r.is_empty() && !msg.bindings.is_empty());
  match format {
    OutputFormat::Pretty => {
      write_pretty(&mut Utf8Buf(buf), msg, active);
      buf.push(b'\n');
      Ok(())
    }
    #[cfg(feature = "json")]
    OutputFormat::Json => {
      if serde_json::to_writer(&mut *buf, &JsonRecord { msg, redact: active }).is_err() {
        buf.clear();
        buf.extend_from_slice(b"{}");
      }
      buf.push(b'\n');
      Ok(())
    }
    #[cfg(not(feature = "json"))]
    OutputFormat::Json => Err("json output format requires the `json` feature".to_owned()),
    OutputFormat::Postcard => {
      buf.extend_from_slice(&[0u8; 4]);
      let out = std::mem::take(buf);
      *buf = match active.and_then(|r| r.apply_to_arc(&msg.bindings)) {
        Some(bindings) => postcard::to_extend(&Message { bindings, ..msg.clone() }, out).map_err(|e| e.to_string())?,
        None => postcard::to_extend(msg, out).map_err(|e| e.to_string())?,
      };
      let len = u32::try_from(buf.len() - 4).map_err(|_| "postcard frame > u32".to_owned())?;
      buf[..4].copy_from_slice(&len.to_be_bytes());
      Ok(())
    }
  }
}

#[cfg(not(target_arch = "wasm32"))]
mod native_exporters {
  use std::fs::{self, File, OpenOptions};
  use std::io::{self, Write};
  use std::path::{Path, PathBuf};
  use std::sync::Mutex;

  use crate::{Exporter, ExporterConfig, Message, RotationPolicy, encode_record_into, lock};

  const DAY_MS: u64 = 86_400_000;

  #[cfg(unix)]
  const O_NOFOLLOW: i32 = {
    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly"))]
    {
      0x0100
    }
    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    {
      0o0100000
    }
    #[cfg(all(target_os = "linux", not(any(target_arch = "aarch64", target_arch = "arm"))))]
    {
      0o0400000
    }
  };

  pub(super) enum ConsoleSink {
    Stdio { stdout: io::Stdout, stderr: io::Stderr },
    Custom(Box<dyn Write + Send>),
  }
  impl ConsoleSink {
    pub(super) fn stdio() -> Self {
      Self::Stdio { stdout: io::stdout(), stderr: io::stderr() }
    }
    pub(super) fn custom<W: Write + Send + 'static>(w: W) -> Self {
      Self::Custom(Box::new(w))
    }
    pub(super) fn write_bytes(&mut self, bytes: &[u8], to_stderr: bool) -> Result<(), String> {
      let w: &mut dyn Write = match self {
        Self::Stdio { stderr, .. } if to_stderr => stderr,
        Self::Stdio { stdout, .. } => stdout,
        Self::Custom(w) => w,
      };
      w.write_all(bytes).map_err(|e| e.to_string())
    }
    pub(super) fn flush(&mut self) -> Result<(), String> {
      match self {
        Self::Stdio { stdout, stderr } => stdout.flush().and(stderr.flush()).map_err(|e| e.to_string()),
        Self::Custom(w) => w.flush().map_err(|e| e.to_string()),
      }
    }
  }

  fn ensure_parent_nofollow(path: &Path) -> io::Result<()> {
    let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) else {
      return Ok(());
    };
    let mut cur = PathBuf::new();
    for comp in parent.components() {
      cur.push(comp);
      match fs::symlink_metadata(&cur) {
        Ok(m) if m.file_type().is_symlink() => return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("symlinked log directory {}", cur.display()))),
        Ok(m) if m.is_dir() => {}
        Ok(_) => return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("log parent {} is not a directory", cur.display()))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => fs::create_dir(&cur)?,
        Err(e) => return Err(e),
      }
    }
    Ok(())
  }

  fn open_log_file_nofollow(path: &Path) -> io::Result<(File, u64)> {
    ensure_parent_nofollow(path)?;
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
      use std::os::unix::fs::OpenOptionsExt;
      opts.custom_flags(O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
      use std::os::windows::fs::OpenOptionsExt;
      opts.custom_flags(0x0020_0000);
    }
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
      return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("log path {} is not a regular file", path.display())));
    }
    Ok((file, meta.len()))
  }

  fn utc_ymd(days: u64) -> (i64, u32, u32) {
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (y + i64::from(m <= 2), m as u32, d as u32)
  }

  fn parse_archive_key<'a>(name: &'a str, prefix: &str) -> Option<(&'a str, u64)> {
    let suf = name.strip_prefix(prefix)?;
    let b = suf.as_bytes();
    if b.len() < 12 || b[4] != b'-' || b[7] != b'-' || b[10] != b'.' {
      return None;
    }
    if !b[0..4].iter().chain(&b[5..7]).chain(&b[8..10]).chain(&b[11..]).all(u8::is_ascii_digit) {
      return None;
    }
    let seq = suf[11..].parse::<u64>().ok()?;
    Some((&suf[..10], seq))
  }

  fn archive_dir_and_name(path: &Path) -> io::Result<(&Path, &str)> {
    let dir = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let name = path.file_name().and_then(|n| n.to_str()).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, format!("invalid log file name {}", path.display())))?;
    Ok((dir, name))
  }

  fn prune_archives(path: &Path, max_files: usize) -> io::Result<()> {
    let (dir, base) = archive_dir_and_name(path)?;
    let prefix = format!("{base}.");
    let mut archives = Vec::new();
    for entry in fs::read_dir(dir)? {
      let entry = entry?;
      let name = entry.file_name();
      if let Some(s) = name.to_str()
        && let Some((date, seq)) = parse_archive_key(s, &prefix)
      {
        archives.push((date.to_owned(), seq, entry.path()));
      }
    }
    if archives.len() <= max_files {
      return Ok(());
    }
    archives.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
    let excess = archives.len() - max_files;
    for (_, _, old_path) in archives.into_iter().take(excess) {
      if let Err(e) = fs::remove_file(&old_path)
        && e.kind() != io::ErrorKind::NotFound
      {
        return Err(e);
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
      Self { path: path.into(), exporter: ExporterConfig::default(), rotation: RotationPolicy::None, max_files: None }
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
    file: Option<File>,
    size: u64,
    day: Option<u64>,
    last_archive_day: Option<u64>,
    seq: u64,
    scratch: Vec<u8>,
  }
  impl FileState {
    fn next_archive_path(&mut self, path: &Path, archive_day: u64) -> io::Result<PathBuf> {
      let (dir, base) = archive_dir_and_name(path)?;
      let (y, m, d) = utc_ymd(archive_day);
      let mut seq = if self.last_archive_day == Some(archive_day) { self.seq + 1 } else { 1 };
      loop {
        let candidate = dir.join(format!("{base}.{y:04}-{m:02}-{d:02}.{seq:06}"));
        match fs::symlink_metadata(&candidate) {
          Ok(_) => seq = seq.saturating_add(1),
          Err(e) if e.kind() == io::ErrorKind::NotFound => {
            self.last_archive_day = Some(archive_day);
            self.seq = seq;
            return Ok(candidate);
          }
          Err(e) => return Err(e),
        }
      }
    }
    fn rotate(&mut self, path: &Path, max_files: Option<usize>, archive_day: u64, next_day: u64) -> io::Result<()> {
      if let Some(f) = self.file.as_mut() {
        f.flush()?;
      }
      self.file = None;
      ensure_parent_nofollow(path)?;
      match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("symlinked log file {}", path.display()))),
        Ok(_) => {
          let archive_path = self.next_archive_path(path, archive_day)?;
          fs::rename(path, &archive_path)?;
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
      }
      let (file, size) = open_log_file_nofollow(path)?;
      self.file = Some(file);
      self.size = size;
      self.day = Some(next_day);
      if let Some(limit) = max_files {
        prune_archives(path, limit)?;
      }
      Ok(())
    }
  }

  pub struct FileExporter {
    path: PathBuf,
    config: ExporterConfig,
    rotation: RotationPolicy,
    max_files: Option<usize>,
    state: Mutex<FileState>,
    last_error: Mutex<Option<String>>,
  }
  impl FileExporter {
    pub fn new(config: FileExporterConfig) -> io::Result<Self> {
      if matches!(config.rotation, RotationPolicy::Size(0) | RotationPolicy::DailyOrSize(0)) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "rotation size must be greater than 0"));
      }
      if config.max_files == Some(0) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "max_files must be greater than 0"));
      }
      let (file, size) = open_log_file_nofollow(&config.path)?;
      Ok(Self {
        path: config.path,
        config: config.exporter,
        rotation: config.rotation,
        max_files: config.max_files,
        state: Mutex::new(FileState { file: Some(file), size, day: None, last_archive_day: None, seq: 0, scratch: Vec::new() }),
        last_error: Mutex::new(None),
      })
    }
    pub fn last_error(&self) -> Option<String> {
      lock(&self.last_error).clone()
    }
  }
  impl Exporter for FileExporter {
    fn config(&self) -> ExporterConfig {
      self.config.clone()
    }
    fn export(&self, msg: &Message) -> Result<(), String> {
      let mut g = lock(&self.state);
      let res = encode_record_into(self.config.format, self.config.redact.as_ref(), msg, &mut g.scratch).and_then(|()| {
        let rec_len = g.scratch.len() as u64;
        let msg_day = msg.ts / DAY_MS;
        let rotate = match self.rotation {
          RotationPolicy::None => false,
          RotationPolicy::Daily => match g.day {
            Some(cur) if msg_day > cur => {
              if g.size == 0 {
                g.day = Some(msg_day);
                false
              } else {
                true
              }
            }
            Some(_) => false,
            None => {
              g.day = Some(msg_day);
              false
            }
          },
          RotationPolicy::Size(limit) => g.size > 0 && g.size.saturating_add(rec_len) > limit,
          RotationPolicy::DailyOrSize(limit) => {
            let day_crossed = match g.day {
              Some(cur) if msg_day > cur => {
                if g.size == 0 {
                  g.day = Some(msg_day);
                  false
                } else {
                  true
                }
              }
              Some(_) => false,
              None => {
                g.day = Some(msg_day);
                false
              }
            };
            day_crossed || (g.size > 0 && g.size.saturating_add(rec_len) > limit)
          }
        };
        if rotate {
          let archive_day = g.day.unwrap_or(msg_day);
          g.rotate(&self.path, self.max_files, archive_day, msg_day).map_err(|e| e.to_string())?;
        }
        if g.file.is_none() {
          let (file, size) = open_log_file_nofollow(&self.path).map_err(|e| e.to_string())?;
          g.file = Some(file);
          g.size = size;
        }
        let state = &mut *g;
        let file = state.file.as_mut().ok_or_else(|| "log file unavailable".to_owned())?;
        file.write_all(&state.scratch).map_err(|e| e.to_string())?;
        state.size = state.size.saturating_add(rec_len);
        Ok(())
      });
      *lock(&self.last_error) = res.as_ref().err().cloned();
      res
    }
    fn flush(&self) {
      if let Some(f) = lock(&self.state).file.as_mut()
        && let Err(err) = f.flush()
      {
        *lock(&self.last_error) = Some(err.to_string());
      }
    }
  }
  impl Drop for FileExporter {
    fn drop(&mut self) {
      self.flush();
    }
  }
}

#[cfg(not(target_arch = "wasm32"))]
pub use native_exporters::{FileExporter, FileExporterConfig};

pub struct ConsoleExporter {
  config: ExporterConfig,
  #[cfg(not(target_arch = "wasm32"))]
  sink: Mutex<(native_exporters::ConsoleSink, Vec<u8>)>,
  #[cfg(not(target_arch = "wasm32"))]
  last_error: Mutex<Option<String>>,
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
      sink: Mutex::new((native_exporters::ConsoleSink::stdio(), Vec::new())),
      #[cfg(not(target_arch = "wasm32"))]
      last_error: Mutex::new(None),
    }
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub fn with_writer<W: std::io::Write + Send + 'static>(config: ExporterConfig, writer: W) -> Self {
    Self { config, sink: Mutex::new((native_exporters::ConsoleSink::custom(writer), Vec::new())), last_error: Mutex::new(None) }
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub fn last_error(&self) -> Option<String> {
    lock(&self.last_error).clone()
  }
}
impl Exporter for ConsoleExporter {
  fn config(&self) -> ExporterConfig {
    self.config.clone()
  }
  fn export(&self, msg: &Message) -> Result<(), String> {
    #[cfg(not(target_arch = "wasm32"))]
    {
      let mut g = lock(&self.sink);
      let (sink, scratch) = &mut *g;
      let res = encode_record_into(self.config.format, self.config.redact.as_ref(), msg, scratch).and_then(|()| sink.write_bytes(scratch, matches!(msg.kind, LoggerType::Error | LoggerType::Warn)));
      *lock(&self.last_error) = res.as_ref().err().cloned();
      res
    }
    #[cfg(target_arch = "wasm32")]
    {
      let mut scratch = Vec::new();
      encode_record_into(self.config.format, self.config.redact.as_ref(), msg, &mut scratch)
    }
  }
  fn flush(&self) {
    #[cfg(not(target_arch = "wasm32"))]
    if let Err(err) = lock(&self.sink).0.flush() {
      *lock(&self.last_error) = Some(err);
    }
  }
}
#[cfg(not(target_arch = "wasm32"))]
impl Drop for ConsoleExporter {
  fn drop(&mut self) {
    self.flush();
  }
}

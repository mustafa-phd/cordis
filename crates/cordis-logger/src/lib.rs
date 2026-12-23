//! Structured logging service for Cordis.

use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};

use arc_swap::{ArcSwap, ArcSwapOption};
use serde::{Deserialize, Serialize};

mod exporters;
pub use exporters::{ConsoleExporter, DEFAULT_QUEUE_CAPACITY};
#[cfg(not(target_arch = "wasm32"))]
pub use exporters::{FileExporter, FileExporterConfig, RotationPolicy};

pub const DEFAULT_BUFFER_SIZE: usize = 1_000;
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

fn match_segment(pat: &[u8], text: &[u8]) -> bool {
  let (mut pi, mut ti, mut star) = (0, 0, None);
  while ti < text.len() {
    if pi < pat.len() && pat[pi] == b'*' {
      star = Some((pi, ti));
      pi += 1;
    } else if pi < pat.len() && pat[pi].eq_ignore_ascii_case(&text[ti]) {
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
  while pi < pat.len() && pat[pi] == b'*' {
    pi += 1;
  }
  pi == pat.len()
}

fn split_seg(rem: Option<&str>) -> Option<(&str, Option<&str>)> {
  let cur = rem?;
  Some(match cur.split_once('.') {
    Some((head, tail)) => (head, Some(tail)),
    None => (cur, None),
  })
}

fn match_path(pattern: &str, key: &str) -> bool {
  if pattern.is_empty() {
    return false;
  }
  if !pattern.contains('.') && !key.contains('.') {
    return match_segment(pattern.as_bytes(), key.as_bytes());
  }
  let (mut pat, mut txt, mut star) = (Some(pattern), Some(key), None);
  while let Some((t, t_next)) = split_seg(txt) {
    if let Some((p, p_next)) = split_seg(pat)
      && p == "**"
    {
      star = Some((p_next, txt));
      pat = p_next;
    } else if let Some((p, p_next)) = split_seg(pat)
      && match_segment(p.as_bytes(), t.as_bytes())
    {
      pat = p_next;
      txt = t_next;
    } else if let Some((sp_next, st)) = star
      && let Some((_, st_next)) = split_seg(st)
    {
      star = Some((sp_next, st_next));
      pat = sp_next;
      txt = st_next;
    } else {
      return false;
    }
  }
  while let Some((p, p_next)) = split_seg(pat) {
    if p != "**" {
      return false;
    }
    pat = p_next;
  }
  true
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
    Self { paths: Vec::new(), censor: DEFAULT_REDACT_CENSOR.to_owned(), remove: false, exact: HashSet::new(), wildcards: Vec::new() }
  }
}
impl RedactConfig {
  fn index_path(&mut self, path: &str) {
    if path.is_empty() {
      return;
    }
    if path.contains('*') {
      self.wildcards.push(path.to_owned());
    } else {
      self.exact.insert(path.to_ascii_lowercase());
    }
  }
  fn contains_exact(&self, key: &str) -> bool {
    if self.exact.is_empty() {
      return false;
    }
    if !key.bytes().any(|b| b.is_ascii_uppercase()) {
      return self.exact.contains(key);
    }
    if key.len() <= 128 {
      let mut buf = [0u8; 128];
      for (dst, &src) in buf.iter_mut().zip(key.as_bytes()) {
        *dst = src.to_ascii_lowercase();
      }
      if let Ok(lower) = std::str::from_utf8(&buf[..key.len()]) {
        return self.exact.contains(lower);
      }
    }
    self.exact.contains(&key.to_ascii_lowercase())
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
    self.contains_exact(key) || self.wildcards.iter().any(|p| match_path(p, key))
  }
  pub fn apply_to_map(&self, map: &mut BTreeMap<String, LogValue>) {
    if self.exact.is_empty() && self.wildcards.is_empty() {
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
    if (self.exact.is_empty() && self.wildcards.is_empty()) || bindings.is_empty() {
      return None;
    }
    let mut iter = bindings.iter();
    let mut matched: Option<BTreeMap<String, LogValue>> = None;
    for (seen, (k, _)) in (&mut iter).enumerate() {
      if self.matches(k) {
        let mut map: BTreeMap<String, LogValue> = bindings.iter().take(seen).map(|(pk, pv)| (pk.clone(), pv.clone())).collect();
        if !self.remove {
          map.insert(k.clone(), LogValue::String(self.censor.clone()));
        }
        matched = Some(map);
        break;
      }
    }
    let mut map = matched?;
    for (k, v) in iter {
      if self.matches(k) {
        if !self.remove {
          map.insert(k.clone(), LogValue::String(self.censor.clone()));
        }
      } else {
        map.insert(k.clone(), v.clone());
      }
    }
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

struct Entry {
  id: u64,
  exp: Arc<dyn Exporter>,
  cfg: ExporterConfig,
  ok: AtomicU64,
  err: AtomicU64,
}

type BindingsArc = Arc<BTreeMap<String, LogValue>>;

thread_local! {
  static SCOPE_STACK: RefCell<Vec<BindingsArc>> = const { RefCell::new(Vec::new()) };
}

#[inline]
fn has_active_scope() -> bool {
  SCOPE_STACK.try_with(|stack| !stack.borrow().is_empty()).unwrap_or(false)
}

#[inline]
fn insert_field(map: &mut BTreeMap<String, LogValue>, key: String, value: LogValue, redact: Option<&RedactConfig>) {
  if let Some(r) = redact
    && r.matches(&key)
  {
    if !r.remove {
      map.insert(key, LogValue::String(r.censor.clone()));
    }
    return;
  }
  map.insert(key, value);
}

fn single_active_scope() -> Option<BindingsArc> {
  SCOPE_STACK
    .try_with(|stack| {
      let s = stack.borrow();
      (s.len() == 1).then(|| Arc::clone(&s[0]))
    })
    .ok()
    .flatten()
}

fn apply_active_scope(map: &mut BTreeMap<String, LogValue>, redact: Option<&RedactConfig>) {
  let _ = SCOPE_STACK.try_with(|stack| {
    for frame in stack.borrow().iter() {
      for (k, v) in frame.iter() {
        insert_field(map, k.clone(), v.clone(), redact);
      }
    }
  });
}

struct ScopeGuard {
  pushed: bool,
}
impl ScopeGuard {
  fn enter(fields: &BindingsArc) -> Self {
    if fields.is_empty() {
      return Self { pushed: false };
    }
    let pushed = SCOPE_STACK
      .try_with(|stack| {
        stack.borrow_mut().push(Arc::clone(fields));
      })
      .is_ok();
    Self { pushed }
  }
}
impl Drop for ScopeGuard {
  fn drop(&mut self) {
    if self.pushed {
      let _ = SCOPE_STACK.try_with(|stack| {
        let _ = stack.borrow_mut().pop();
      });
    }
  }
}

/// Ambient structured logging fields attached to a synchronous block or async future.
///
/// Detached spawned tasks do not inherit the caller's thread-local scope automatically;
/// capture and propagate the active scope explicitly with `LogScope::current().instrument(fut)`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct LogScope {
  fields: BindingsArc,
}
impl LogScope {
  pub fn new<K: Into<String>, V: Into<LogValue>>(fields: impl IntoIterator<Item = (K, V)>) -> Self {
    let map: BTreeMap<String, LogValue> = fields.into_iter().map(|(k, v)| (k.into(), v.into())).collect();
    Self { fields: Arc::new(map) }
  }
  /// Captures the currently active merged ambient scope on this thread.
  pub fn current() -> Self {
    SCOPE_STACK
      .try_with(|stack| {
        let s = stack.borrow();
        match s.as_slice() {
          [] => Self::default(),
          [only] => Self { fields: Arc::clone(only) },
          frames => {
            let mut merged = BTreeMap::new();
            for frame in frames {
              for (k, v) in frame.iter() {
                merged.insert(k.clone(), v.clone());
              }
            }
            Self { fields: Arc::new(merged) }
          }
        }
      })
      .unwrap_or_default()
  }
  pub fn is_empty(&self) -> bool {
    self.fields.is_empty()
  }
  pub fn fields(&self) -> &BTreeMap<String, LogValue> {
    &self.fields
  }
  /// Executes `f` with this scope layered on top of any active outer scope.
  pub fn in_scope<R>(&self, f: impl FnOnce() -> R) -> R {
    let _guard = ScopeGuard::enter(&self.fields);
    f()
  }
  /// Attaches this scope to `future` so every poll runs with these fields active.
  ///
  /// Detached spawned tasks do not inherit scopes automatically unless explicitly wrapped
  /// with `LogScope::current().instrument(fut)`.
  pub fn instrument<F: Future>(self, future: F) -> WithLogScope<F> {
    WithLogScope::new(future, self)
  }
}
impl<K: Into<String>, V: Into<LogValue>> FromIterator<(K, V)> for LogScope {
  fn from_iter<T: IntoIterator<Item = (K, V)>>(iter: T) -> Self {
    Self::new(iter)
  }
}

/// Runs `f` with `fields` layered onto the current thread-local log scope, restoring the prior
/// scope on return or panic.
pub fn with_log_scope<K: Into<String>, V: Into<LogValue>, R>(fields: impl IntoIterator<Item = (K, V)>, f: impl FnOnce() -> R) -> R {
  let mut iter = fields.into_iter().peekable();
  if iter.peek().is_none() {
    return f();
  }
  let scope = LogScope::new(iter);
  scope.in_scope(f)
}

/// Runtime-agnostic future wrapper that activates a [`LogScope`] around each `Future::poll`.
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

/// Extension trait for attaching ambient log scope fields to any [`Future`].
///
/// Detached spawned tasks do not inherit scopes automatically unless explicitly wrapped
/// with `LogScope::current().instrument(fut)`.
pub trait LogScopeFutureExt: Future + Sized {
  fn with_log_scope<K: Into<String>, V: Into<LogValue>>(self, fields: impl IntoIterator<Item = (K, V)>) -> WithLogScope<Self> {
    WithLogScope::new(self, LogScope::new(fields))
  }
}
impl<F: Future> LogScopeFutureExt for F {}

#[derive(Default, Clone)]
struct RegistrySnapshot {
  exporters: Vec<Arc<Entry>>,
  env_filter: Option<LogLevelFilter>,
  redact: Option<Arc<RedactConfig>>,
  redact_gen: u64,
  console_id: Option<u64>,
  generation: u64,
}

struct RingBuffer {
  cap: usize,
  mask: usize,
  slots: Box<[ArcSwapOption<Message>]>,
}
impl RingBuffer {
  fn new(cap: usize) -> Self {
    if cap == 0 {
      return Self { cap: 0, mask: 0, slots: Box::new([]) };
    }
    let len = cap.next_power_of_two();
    Self { cap, mask: len - 1, slots: (0..len).map(|_| ArcSwapOption::empty()).collect() }
  }
  fn push(&self, m: Arc<Message>) {
    let slot = &self.slots[((m.sn - 1) as usize) & self.mask];
    slot.rcu(|cur| match cur.as_deref() {
      Some(existing) if existing.sn >= m.sn => cur.clone(),
      _ => Some(Arc::clone(&m)),
    });
  }
  fn collect_sorted(&self) -> Vec<Arc<Message>> {
    let mut out: Vec<Arc<Message>> = self.slots.iter().filter_map(ArcSwapOption::load_full).collect();
    out.sort_unstable_by_key(|m| m.sn);
    if out.len() > self.cap {
      out.drain(..out.len() - self.cap);
    }
    out
  }
}

struct DispatchCache {
  generation: u64,
  level_override: Option<u8>,
  name: Arc<str>,
  fallback: Option<u8>,
  exporter_levels: Box<[u8]>,
}

#[repr(align(64))]
struct CachePadded<T>(T);

struct ServiceInner {
  snapshot: ArcSwap<RegistrySnapshot>,
  write_lock: Mutex<u64>,
  generation: AtomicU64,
  ring: ArcSwap<RingBuffer>,
  empty_bindings: Arc<BTreeMap<String, LogValue>>,
  logger_name: Arc<str>,
  seq: CachePadded<AtomicU64>,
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
    let snapshot = Arc::new(RegistrySnapshot { exporters: vec![console], env_filter, redact: None, redact_gen: 0, console_id: Some(1), generation: 1 });
    Self {
      inner: Arc::new(ServiceInner {
        snapshot: ArcSwap::new(snapshot),
        write_lock: Mutex::new(1),
        generation: AtomicU64::new(1),
        ring: ArcSwap::new(Arc::new(RingBuffer::new(DEFAULT_BUFFER_SIZE))),
        empty_bindings: Arc::new(BTreeMap::new()),
        logger_name: Arc::from("logger"),
        seq: CachePadded(AtomicU64::new(0)),
      }),
    }
  }
  pub fn console_exporter_id(&self) -> Option<u64> {
    self.inner.snapshot.load().console_id
  }
  pub fn has_external_exporter(&self) -> bool {
    !self.inner.snapshot.load().exporters.is_empty()
  }
  pub fn sequence_number(&self) -> u64 {
    self.inner.seq.0.load(Ordering::Acquire)
  }
  pub fn register_exporter(&self, exp: Arc<dyn Exporter>) -> u64 {
    let cfg = exp.config();
    self.update_snapshot(true, |snap, next_id| {
      *next_id += 1;
      let id = *next_id;
      snap.to_mut().exporters.push(Arc::new(Entry { id, exp, cfg, ok: AtomicU64::new(0), err: AtomicU64::new(0) }));
      id
    })
  }
  pub fn remove_exporter(&self, id: u64) -> bool {
    self.update_snapshot(true, |snap, _| {
      if !snap.exporters.iter().any(|e| e.id == id) {
        return false;
      }
      let snap = snap.to_mut();
      snap.exporters.retain(|e| e.id != id);
      if snap.console_id == Some(id) {
        snap.console_id = None;
      }
      true
    })
  }
  fn update_snapshot<R>(&self, bump_gen: bool, f: impl FnOnce(&mut Cow<'_, RegistrySnapshot>, &mut u64) -> R) -> R {
    let mut next_id = lock(&self.inner.write_lock);
    let cur = self.inner.snapshot.load();
    let mut snap = Cow::Borrowed(&**cur);
    let out = f(&mut snap, &mut next_id);
    if let Cow::Owned(mut next) = snap {
      if bump_gen {
        next.generation = next.generation.wrapping_add(1);
      }
      let next_gen = next.generation;
      self.inner.snapshot.store(Arc::new(next));
      if bump_gen {
        self.inner.generation.store(next_gen, Ordering::Release);
      }
    }
    out
  }
  pub fn refresh_env_log_filter_from<F: Fn(&str) -> Option<String>>(&self, get_var: F) {
    self.update_snapshot(true, |snap, _| snap.to_mut().env_filter = env_filter(get_var));
  }
  pub fn set_redact_config(&self, config: RedactConfig) {
    self.update_snapshot(false, |snap, _| {
      let s = snap.to_mut();
      s.redact = (!config.is_empty()).then(|| Arc::new(config));
      s.redact_gen = s.redact_gen.wrapping_add(1);
    });
  }
  pub fn redact_config(&self) -> RedactConfig {
    self.inner.snapshot.load().redact.as_deref().cloned().unwrap_or_default()
  }
  pub fn set_buffer_size(&self, capacity: usize) {
    let _guard = lock(&self.inner.write_lock);
    let old = self.inner.ring.load();
    let prev_cap = old.cap;
    let new_ring = RingBuffer::new(capacity);
    if capacity > 0 && prev_cap > 0 {
      let mut items = old.collect_sorted();
      if items.len() > capacity {
        items.drain(..items.len() - capacity);
      }
      for m in items {
        new_ring.push(m);
      }
    }
    self.inner.ring.store(Arc::new(new_ring));
    if (prev_cap == 0) != (capacity == 0) {
      let mut next = (**self.inner.snapshot.load()).clone();
      next.generation = next.generation.wrapping_add(1);
      let next_gen = next.generation;
      self.inner.snapshot.store(Arc::new(next));
      self.inner.generation.store(next_gen, Ordering::Release);
    }
  }
  pub fn buffer_snapshot(&self) -> Vec<Message> {
    let ring = self.inner.ring.load();
    if ring.cap == 0 {
      return Vec::new();
    }
    ring.collect_sorted().into_iter().map(|m| (*m).clone()).collect()
  }
  pub fn flush(&self) {
    let snap = self.inner.snapshot.load_full();
    for e in &snap.exporters {
      e.exp.flush();
    }
  }
  pub fn logger(&self, name: impl Into<String>) -> Logger {
    let name = name.into();
    let shared_name: Arc<str> = Arc::from(name.as_str());
    Logger {
      name,
      shared_name,
      level: None,
      bindings: Arc::clone(&self.inner.empty_bindings),
      service: self.clone(),
      level_cache: AtomicU64::new(0),
      redact_cache: ArcSwapOption::empty(),
      dispatch_cache: ArcSwapOption::empty(),
    }
  }
  fn max_enabled_level_with_gen(&self, name: &str, level_override: Option<u8>) -> (u64, u8) {
    let snap = self.inner.snapshot.load();
    let fallback = snap.env_filter.as_ref().and_then(|f| f.effective_level(name)).or(level_override);
    if snap.exporters.is_empty() {
      let level = if self.inner.ring.load().cap == 0 { LoggerLevel::Off.as_u8() } else { fallback.unwrap_or(LoggerLevel::Info.as_u8()) };
      return (snap.generation, level);
    }
    let mut max: Option<u8> = None;
    for e in &snap.exporters {
      let target = e.cfg.effective_level(name, fallback);
      if target != LoggerLevel::Off.as_u8() {
        max = Some(max.map_or(target, |m| m.max(target)));
      }
    }
    (snap.generation, max.unwrap_or(LoggerLevel::Off.as_u8()))
  }
  fn max_enabled_level(&self, name: &str, level_override: Option<u8>) -> u8 {
    self.max_enabled_level_with_gen(name, level_override).1
  }
  pub fn is_enabled(&self, level: u8, name: &str, level_override: Option<u8>) -> bool {
    let max = self.max_enabled_level(name, level_override);
    max != LoggerLevel::Off.as_u8() && level <= max
  }
  #[allow(clippy::too_many_arguments)]
  fn dispatch(
    &self, kind: LoggerType, level: u8, args: Vec<LogValue>, name: &str, level_override: Option<u8>, dispatch_cache: Option<&ArcSwapOption<DispatchCache>>, make_name: &mut dyn FnMut() -> Arc<str>,
    make_bindings: &mut dyn FnMut(Option<&RedactConfig>, u64) -> BindingsArc, is_report: bool,
  ) {
    let snap = self.inner.snapshot.load();
    let cached_guard = dispatch_cache.map(ArcSwapOption::load);
    let hit = cached_guard
      .as_ref()
      .and_then(|g| g.as_deref())
      .filter(|c| c.generation == snap.generation && c.level_override == level_override && c.name.as_ref() == name && c.exporter_levels.len() == snap.exporters.len());
    let rebuilt;
    let resolved: Option<&DispatchCache> = if let Some(c) = hit {
      Some(c)
    } else if let Some(slot) = dispatch_cache {
      let fallback = snap.env_filter.as_ref().and_then(|f| f.effective_level(name)).or(level_override);
      let exporter_levels = snap.exporters.iter().map(|e| e.cfg.effective_level(name, fallback)).collect();
      let entry = Arc::new(DispatchCache { generation: snap.generation, level_override, name: make_name(), fallback, exporter_levels });
      slot.store(Some(Arc::clone(&entry)));
      rebuilt = entry;
      Some(&*rebuilt)
    } else {
      None
    };
    let fallback = match resolved {
      Some(c) => c.fallback,
      None => snap.env_filter.as_ref().and_then(|f| f.effective_level(name)).or(level_override),
    };

    let mut args = Some(args);
    let mut msg: Option<Arc<Message>> = None;
    let redact = snap.redact.as_deref();
    let redact_gen = snap.redact_gen;
    let mut make_msg = || {
      Arc::new(Message {
        sn: self.inner.seq.0.fetch_add(1, Ordering::Relaxed) + 1,
        ts: now_ms(),
        name: make_name(),
        kind,
        level,
        args: args.take().unwrap_or_default(),
        bindings: make_bindings(redact, redact_gen),
      })
    };

    let mut failures = Vec::new();
    for (i, e) in snap.exporters.iter().enumerate() {
      let target = match resolved {
        Some(c) => c.exporter_levels[i],
        None => e.cfg.effective_level(name, fallback),
      };
      if target == LoggerLevel::Off.as_u8() || target < level {
        continue;
      }
      let m = msg.get_or_insert_with(&mut make_msg);
      let per_exporter;
      let target_msg = match e.cfg.redact.as_ref().and_then(|r| r.apply_to_arc(&m.bindings)) {
        Some(bindings) => {
          per_exporter = Arc::new(Message { sn: m.sn, ts: m.ts, name: Arc::clone(&m.name), kind: m.kind, level: m.level, args: m.args.clone(), bindings });
          &per_exporter
        }
        None => m,
      };
      match e.exp.export_shared(target_msg) {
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

    if snap.exporters.is_empty() && self.inner.ring.load().cap > 0 {
      let fb = fallback.unwrap_or(LoggerLevel::Info.as_u8());
      if fb != LoggerLevel::Off.as_u8() && fb >= level {
        let _ = msg.get_or_insert_with(&mut make_msg);
      }
    }
    drop(snap);

    if let Some(m) = msg {
      let ring = self.inner.ring.load();
      if !ring.slots.is_empty() {
        ring.push(m);
      }
    }

    for err in failures {
      self.dispatch(
        LoggerType::Error,
        0,
        vec![LogValue::String(err)],
        &self.inner.logger_name,
        None,
        None,
        &mut || Arc::clone(&self.inner.logger_name),
        &mut |_, _| Arc::clone(&self.inner.empty_bindings),
        true,
      );
    }
  }
}

struct RedactBindingsCache {
  redact_gen: u64,
  source: BindingsArc,
  redacted: BindingsArc,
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
  redact_cache: ArcSwapOption<RedactBindingsCache>,
  dispatch_cache: ArcSwapOption<DispatchCache>,
}
impl Clone for Logger {
  fn clone(&self) -> Self {
    self.clone_with_bindings(Arc::clone(&self.bindings), self.redact_cache.load_full())
  }
}
impl Logger {
  fn clone_with_bindings(&self, bindings: Arc<BTreeMap<String, LogValue>>, cached_redact: Option<Arc<RedactBindingsCache>>) -> Self {
    let (shared_name, cache, dispatch_cache) = if self.name.as_str() == self.shared_name.as_ref() {
      (Arc::clone(&self.shared_name), self.level_cache.load(Ordering::Relaxed), self.dispatch_cache.load_full())
    } else {
      (Arc::from(self.name.as_str()), 0, None)
    };
    Self {
      name: self.name.clone(),
      level: self.level,
      bindings,
      shared_name,
      service: self.service.clone(),
      level_cache: AtomicU64::new(cache),
      redact_cache: ArcSwapOption::new(cached_redact),
      dispatch_cache: ArcSwapOption::new(dispatch_cache),
    }
  }
  pub fn child(&self, extra: impl IntoIterator<Item = (String, LogValue)>) -> Self {
    let mut iter = extra.into_iter();
    let Some((k, v)) = iter.next() else {
      return self.clone();
    };
    let mut bindings = (*self.bindings).clone();
    bindings.insert(k, v);
    bindings.extend(iter);
    self.clone_with_bindings(Arc::new(bindings), None)
  }
  fn static_bindings(&self, redact: Option<&RedactConfig>, redact_gen: u64) -> BindingsArc {
    let Some(r) = redact else {
      return Arc::clone(&self.bindings);
    };
    if self.bindings.is_empty() {
      return Arc::clone(&self.bindings);
    }
    let guard = self.redact_cache.load();
    if let Some(cached) = guard.as_deref()
      && cached.redact_gen == redact_gen
      && Arc::ptr_eq(&cached.source, &self.bindings)
    {
      return Arc::clone(&cached.redacted);
    }
    let redacted = r.apply_to_arc(&self.bindings).unwrap_or_else(|| Arc::clone(&self.bindings));
    self.redact_cache.store(Some(Arc::new(RedactBindingsCache { redact_gen, source: Arc::clone(&self.bindings), redacted: Arc::clone(&redacted) })));
    redacted
  }
  fn resolve_bindings<I, K>(&self, extra_fields: Option<I>, redact: Option<&RedactConfig>, redact_gen: u64) -> BindingsArc
  where
    I: IntoIterator<Item = (K, LogValue)>,
    K: Into<String>,
  {
    let mut extra = extra_fields.into_iter().flatten().peekable();
    let has_scope = has_active_scope();
    let base = self.static_bindings(redact, redact_gen);
    if !has_scope && extra.peek().is_none() {
      return base;
    }
    if has_scope
      && base.is_empty()
      && extra.peek().is_none()
      && redact.is_none()
      && let Some(only) = single_active_scope()
    {
      return only;
    }
    let mut map = (*base).clone();
    if has_scope {
      apply_active_scope(&mut map, redact);
    }
    for (k, v) in extra {
      insert_field(&mut map, k.into(), v, redact);
    }
    Arc::new(map)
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
    let (generation, max) = self.service.max_enabled_level_with_gen(&self.name, self.level);
    let gen_masked = generation & CACHE_GEN_MASK;
    if gen_masked != 0 {
      self.level_cache.store(pack_level_cache(gen_masked, self.level, max), Ordering::Relaxed);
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
    let mut fields = fields;
    self.service.dispatch(
      kind,
      level,
      args,
      &self.name,
      self.level,
      Some(&self.dispatch_cache),
      &mut || {
        if self.name.as_str() == self.shared_name.as_ref() { Arc::clone(&self.shared_name) } else { Arc::from(self.name.as_str()) }
      },
      &mut |redact, redact_gen| self.resolve_bindings(fields.take(), redact, redact_gen),
      false,
    );
  }
  pub fn log(&self, kind: LoggerType, level: u8, args: Vec<LogValue>) {
    self.dispatch_inner(kind, level, args, None::<std::iter::Empty<(String, LogValue)>>);
  }
  pub fn log_with_fields<K: Into<String>>(&self, kind: LoggerType, level: u8, args: Vec<LogValue>, fields: impl IntoIterator<Item = (K, LogValue)>) {
    self.dispatch_inner(kind, level, args, Some(fields));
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

fn push_pretty_value(out: &mut impl fmt::Write, value: &LogValue) {
  match value {
    LogValue::String(s) => push_sanitized(out, s),
    scalar => {
      let _ = write!(out, "{scalar}");
    }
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
    push_pretty_value(out, arg);
  }
  for (k, v) in msg.bindings.as_ref() {
    if let Some(r) = redact
      && r.matches(k)
    {
      if r.remove {
        continue;
      }
      let _ = out.write_char(' ');
      push_sanitized(out, k);
      let _ = out.write_char('=');
      push_sanitized(out, &r.censor);
      continue;
    }
    let _ = out.write_char(' ');
    push_sanitized(out, k);
    let _ = out.write_char('=');
    push_pretty_value(out, v);
  }
}

pub fn render_pretty(msg: &Message) -> String {
  let mut line = String::new();
  write_pretty(&mut line, msg, None);
  line
}

#[cfg(feature = "json")]
fn is_reserved_json_key(key: &str) -> bool {
  matches!(key, "sn" | "ts" | "type" | "level" | "name" | "msg")
}

#[cfg(feature = "json")]
struct JsonRecord<'a> {
  msg: &'a Message,
  redact: Option<&'a RedactConfig>,
}

#[cfg(feature = "json")]
impl Serialize for JsonRecord<'_> {
  fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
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
    use serde::ser::SerializeMap as _;
    let m = self.msg;
    let extra_len = m.bindings.keys().filter(|k| !is_reserved_json_key(k) && !self.redact.is_some_and(|r| r.remove && r.matches(k))).count();
    let mut map = serializer.serialize_map(Some(6 + extra_len))?;
    map.serialize_entry("sn", &m.sn)?;
    map.serialize_entry("ts", &m.ts)?;
    map.serialize_entry("type", &m.kind)?;
    map.serialize_entry("level", &m.level)?;
    map.serialize_entry("name", m.name.as_ref())?;
    map.serialize_entry("msg", &JoinedArgs(&m.args))?;
    for (k, v) in m.bindings.as_ref() {
      if is_reserved_json_key(k) {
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
      map.serialize_entry(k.as_str(), &JsonLogValue(v))?;
    }
    map.end()
  }
}

#[cfg(feature = "json")]
pub fn render_json(msg: &Message) -> String {
  serde_json::to_string(&JsonRecord { msg, redact: None }).unwrap_or_else(|_| "{}".into())
}

struct PostcardBindings<'a> {
  bindings: &'a BTreeMap<String, LogValue>,
  redact: &'a RedactConfig,
}
impl Serialize for PostcardBindings<'_> {
  fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
    use serde::ser::SerializeMap as _;
    let r = self.redact;
    let len = if r.remove { self.bindings.keys().filter(|k| !r.matches(k)).count() } else { self.bindings.len() };
    let mut map = serializer.serialize_map(Some(len))?;
    let mut censor_val: Option<LogValue> = None;
    for (k, v) in self.bindings {
      if r.matches(k) {
        if !r.remove {
          let c = censor_val.get_or_insert_with(|| LogValue::String(r.censor.clone()));
          map.serialize_entry(k, c)?;
        }
      } else {
        map.serialize_entry(k, v)?;
      }
    }
    map.end()
  }
}

#[derive(Serialize)]
struct PostcardRecord<'a> {
  sn: u64,
  ts: u64,
  name: &'a str,
  #[serde(rename = "type")]
  kind: LoggerType,
  level: u8,
  args: &'a [LogValue],
  bindings: PostcardBindings<'a>,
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
  let active_redact = redact.filter(|r| !r.is_empty() && !msg.bindings.is_empty());
  match format {
    OutputFormat::Pretty => {
      write_pretty(&mut Utf8Buf(buf), msg, active_redact);
      buf.push(b'\n');
      Ok(())
    }
    #[cfg(feature = "json")]
    OutputFormat::Json => {
      if serde_json::to_writer(&mut *buf, &JsonRecord { msg, redact: active_redact }).is_err() {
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
      *buf = match active_redact {
        Some(r) => postcard::to_extend(
          &PostcardRecord { sn: msg.sn, ts: msg.ts, name: msg.name.as_ref(), kind: msg.kind, level: msg.level, args: &msg.args, bindings: PostcardBindings { bindings: &msg.bindings, redact: r } },
          out,
        )
        .map_err(|e| e.to_string())?,
        None => postcard::to_extend(msg, out).map_err(|e| e.to_string())?,
      };
      let len = u32::try_from(buf.len() - 4).map_err(|_| "postcard frame > u32".to_owned())?;
      buf[..4].copy_from_slice(&len.to_be_bytes());
      Ok(())
    }
  }
}

//! Lean binary-first structured logging service for Cordis.
#![forbid(unsafe_code)]

use arc_swap::{ArcSwap, Guard};
use cordis_core::lock::lock;
pub use cordis_integrity::codec::{DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, PostcardDecodeError};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fmt;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
pub const DEFAULT_BUFFER_SIZE: usize = 1_000;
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

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExporterConfig {
  pub levels: Option<HashMap<String, u8>>,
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

type BindingsArc = Arc<BTreeMap<String, LogValue>>;
type Entry = (u64, Arc<dyn Exporter>, ExporterConfig, Arc<(AtomicU64, AtomicU64)>);
type RegistryMeta = (u64, Option<u64>);
const FAST_DYNAMIC: u16 = u16::MAX;

#[cfg(not(target_arch = "wasm32"))]
#[derive(Default)]
struct ErrorSlot(AtomicBool, Mutex<Option<String>>);
#[cfg(not(target_arch = "wasm32"))]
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
#[cfg(target_arch = "wasm32")]
#[derive(Default)]
struct ErrorSlot();
#[cfg(target_arch = "wasm32")]
impl ErrorSlot {
  fn set(&self, _: Option<String>) {}
}

const RING_SHARDS: usize = 16;

#[repr(align(128))]
struct RingShard(Mutex<Vec<Option<Arc<Message>>>>);

struct RingBuffer {
  cap: usize,
  shards: Box<[RingShard]>,
}
impl RingBuffer {
  fn new(cap: usize) -> Self {
    let n = cap.clamp(1, RING_SHARDS);
    let shards = (0..n).map(|_| RingShard(Mutex::new(Vec::new()))).collect();
    Self { cap, shards }
  }
  fn push(&self, msg: Arc<Message>) {
    let slot = (msg.sn % self.cap as u64) as usize;
    let n = self.shards.len();
    let (shard_idx, local) = (slot % n, slot / n);
    let mut vec = lock(&self.shards[shard_idx].0);
    if local >= vec.len() {
      vec.resize(local + 1, None);
    }
    if vec[local].as_ref().is_none_or(|cur| msg.sn > cur.sn) {
      vec[local] = Some(msg);
    }
  }
  fn sorted(&self) -> Vec<Arc<Message>> {
    let mut out = Vec::new();
    for shard in &self.shards {
      out.extend(lock(&shard.0).iter().flatten().cloned());
    }
    out.sort_unstable_by_key(|m| m.sn);
    out
  }
}

#[derive(Clone)]
struct DispatchSnapshot {
  exporters: Vec<Entry>,
  env_filter: Option<LogLevelFilter>,
  ring: Option<Arc<RingBuffer>>,
}
impl DispatchSnapshot {
  fn fallback(&self, name: &str, level_override: Option<u8>) -> Option<u8> {
    self.env_filter.as_ref().and_then(|f| f.effective_level(name)).or(level_override)
  }
  fn ring_allows(&self, fb: Option<u8>, level: u8) -> bool {
    self.ring.is_some() && level_allows(fb.unwrap_or(LoggerLevel::Info.as_u8()), level)
  }
}
fn compute_fast_level(snap: &DispatchSnapshot) -> u16 {
  let info = LoggerLevel::Info.as_u8();
  let env_u = snap.env_filter.as_ref().map_or(Some(info), |f| f.targets.is_empty().then_some(f.default_level.unwrap_or(info)));
  if snap.exporters.is_empty() {
    return snap.ring.as_ref().map_or(u16::from(u8::MAX), |_| env_u.map_or(FAST_DYNAMIC, u16::from));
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
    let snap = Arc::new(DispatchSnapshot {
      exporters: vec![(1, Arc::new(ConsoleExporter::new()), ExporterConfig::default(), Arc::default())],
      env_filter,
      ring: Some(Arc::new(RingBuffer::new(DEFAULT_BUFFER_SIZE))),
    });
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
  pub fn has_external_exporter(&self) -> bool {
    !self.snapshot().exporters.is_empty()
  }
  pub fn sequence_number(&self) -> u64 {
    self.inner.seq.load(Ordering::Acquire)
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
  pub fn update_exporter_config(&self, id: u64, f: impl FnOnce(&mut ExporterConfig)) -> bool {
    self
      .update_snapshot(|_, next| {
        f(&mut next.exporters.iter_mut().find(|e| e.0 == id)?.2);
        Some(())
      })
      .is_some()
  }
  pub fn set_buffer_size(&self, capacity: usize) {
    self.update_snapshot(|_, next| {
      (next.ring.as_ref().map_or(0, |r| r.cap) != capacity).then(|| {
        next.ring = (capacity > 0).then(|| {
          let buf = RingBuffer::new(capacity);
          if let Some(old) = &next.ring {
            let existing = old.sorted();
            let skip = existing.len().saturating_sub(capacity);
            existing.into_iter().skip(skip).for_each(|m| buf.push(m));
          }
          Arc::new(buf)
        });
      })
    });
  }
  pub fn buffer_snapshot(&self) -> Vec<Message> {
    self.snapshot().ring.as_ref().map_or_else(Vec::new, |r| r.sorted().into_iter().map(Arc::unwrap_or_clone).collect())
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
    if snap.exporters.is_empty() { snap.ring_allows(fb, level) } else { snap.exporters.iter().any(|(_, _, cfg, _)| level_allows(cfg.effective_level(name, fb), level)) }
  }
  fn dispatch(&self, meta: (LoggerType, u8, bool), name: &str, shared_name: &Arc<str>, level_override: Option<u8>, args: Vec<LogValue>, make_bindings: &mut dyn FnMut() -> BindingsArc) {
    let (kind, level, is_report) = meta;
    if self.fast_check(level, level_override) == Some(false) {
      return;
    }
    let snap = self.snapshot();
    if snap.exporters.is_empty() && snap.ring.is_none() {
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
    if snap.exporters.is_empty() && snap.ring_allows(fb, level) {
      msg.get_or_insert_with(&mut mk);
    }
    if let (Some(m), Some(ring)) = (msg, &snap.ring) {
      ring.push(m);
    }
    drop(snap);
    for err in failures {
      self.dispatch((LoggerType::Error, 0, true), &self.inner.logger_name, &self.inner.logger_name, None, vec![LogValue::String(err)], &mut || Arc::clone(&self.inner.empty_bindings));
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
    self.service.dispatch((kind, level, false), &self.name, &self.shared_name, self.level, args, &mut || Arc::clone(&self.bindings));
  }
  pub fn log_with_fields<K: Into<String>>(&self, kind: LoggerType, level: u8, args: Vec<LogValue>, fields: impl IntoIterator<Item = (K, LogValue)>) {
    let mut fields = Some(fields);
    self.service.dispatch((kind, level, false), &self.name, &self.shared_name, self.level, args, &mut || merge_bindings(&self.bindings, fields.take().into_iter().flatten()));
  }
  impl_logger_levels!(error, error_fields => Error, 0; warn, warn_fields => Warn, 1; info, info_fields => Info, 2; debug, debug_fields => Debug, 3; trace, trace_fields => Trace, 4);
}

#[doc(hidden)]
#[macro_export]
macro_rules! __cordis_log_fields {
  ($logger:expr, $level:ident, [$($fields:expr),*] $(,)? ; $($msg:tt)+) => {
    $logger.log_with_fields($crate::LoggerType::$level, $crate::LoggerLevel::$level.as_u8(), ::std::vec![$crate::LogValue::String(::std::format!($($msg)+))], [$($fields),*])
  };
  ($logger:expr, $level:ident, [$($fields:expr),*] $(,)?) => {
    $logger.log_with_fields($crate::LoggerType::$level, $crate::LoggerLevel::$level.as_u8(), ::std::vec::Vec::new(), [$($fields),*])
  };
  ($logger:expr, $level:ident, [$($fields:expr),*], $k:ident = $($rest:tt)+) => {
    $crate::__cordis_log_fields!($logger, $level, [$($fields),*] @ (::std::stringify!($k)) = $($rest)+)
  };
  ($logger:expr, $level:ident, [$($fields:expr),*], $k:literal = $($rest:tt)+) => {
    $crate::__cordis_log_fields!($logger, $level, [$($fields),*] @ ($k) = $($rest)+)
  };
  ($logger:expr, $level:ident, [$($fields:expr),*], % $k:ident $($rest:tt)*) => {
    $crate::__cordis_log_fields!($logger, $level, [$($fields),*] @ (::std::stringify!($k)) = % $k $($rest)*)
  };
  ($logger:expr, $level:ident, [$($fields:expr),*], ? $k:ident $($rest:tt)*) => {
    $crate::__cordis_log_fields!($logger, $level, [$($fields),*] @ (::std::stringify!($k)) = ? $k $($rest)*)
  };
  ($logger:expr, $level:ident, [$($fields:expr),*], $k:ident $($rest:tt)*) => {
    $crate::__cordis_log_fields!($logger, $level, [$($fields),*] @ (::std::stringify!($k)) = $k $($rest)*)
  };
  ($logger:expr, $level:ident, [$($fields:expr),*] @ ($k:expr) = % $v:expr, $($rest:tt)*) => {
    $crate::__cordis_log_fields!($logger, $level, [$($fields,)* ($k, $crate::LogValue::String(::std::format!("{}", $v)))], $($rest)*)
  };
  ($logger:expr, $level:ident, [$($fields:expr),*] @ ($k:expr) = ? $v:expr, $($rest:tt)*) => {
    $crate::__cordis_log_fields!($logger, $level, [$($fields,)* ($k, $crate::LogValue::String(::std::format!("{:?}", $v)))], $($rest)*)
  };
  ($logger:expr, $level:ident, [$($fields:expr),*] @ ($k:expr) = $v:expr, $($rest:tt)*) => {
    $crate::__cordis_log_fields!($logger, $level, [$($fields,)* ($k, $crate::LogValue::from($v))], $($rest)*)
  };
  ($logger:expr, $level:ident, [$($fields:expr),*] @ ($k:expr) = % $v:expr; $($msg:tt)+) => {
    $crate::__cordis_log_fields!($logger, $level, [$($fields,)* ($k, $crate::LogValue::String(::std::format!("{}", $v)))] ; $($msg)+)
  };
  ($logger:expr, $level:ident, [$($fields:expr),*] @ ($k:expr) = ? $v:expr; $($msg:tt)+) => {
    $crate::__cordis_log_fields!($logger, $level, [$($fields,)* ($k, $crate::LogValue::String(::std::format!("{:?}", $v)))] ; $($msg)+)
  };
  ($logger:expr, $level:ident, [$($fields:expr),*] @ ($k:expr) = $v:expr; $($msg:tt)+) => {
    $crate::__cordis_log_fields!($logger, $level, [$($fields,)* ($k, $crate::LogValue::from($v))] ; $($msg)+)
  };
  ($logger:expr, $level:ident, [$($fields:expr),*] @ ($k:expr) = % $v:expr) => {
    $crate::__cordis_log_fields!($logger, $level, [$($fields,)* ($k, $crate::LogValue::String(::std::format!("{}", $v)))])
  };
  ($logger:expr, $level:ident, [$($fields:expr),*] @ ($k:expr) = ? $v:expr) => {
    $crate::__cordis_log_fields!($logger, $level, [$($fields,)* ($k, $crate::LogValue::String(::std::format!("{:?}", $v)))])
  };
  ($logger:expr, $level:ident, [$($fields:expr),*] @ ($k:expr) = $v:expr) => {
    $crate::__cordis_log_fields!($logger, $level, [$($fields,)* ($k, $crate::LogValue::from($v))])
  };
}

/// Emits a lazy structured log event, short-circuiting before evaluating arguments or fields when disabled.
#[macro_export]
macro_rules! log_event {
  ($logger:expr, $level:ident, $k:ident = $($rest:tt)+) => { $crate::log_event!(@fields $logger, $level, $k = $($rest)+) };
  ($logger:expr, $level:ident, $k:literal = $($rest:tt)+) => { $crate::log_event!(@fields $logger, $level, $k = $($rest)+) };
  ($logger:expr, $level:ident, % $k:ident $($rest:tt)*) => { $crate::log_event!(@fields $logger, $level, % $k $($rest)*) };
  ($logger:expr, $level:ident, ? $k:ident $($rest:tt)*) => { $crate::log_event!(@fields $logger, $level, ? $k $($rest)*) };
  ($logger:expr, $level:ident, $k:ident) => { $crate::log_event!(@fields $logger, $level, $k) };
  ($logger:expr, $level:ident, $k:ident, $($rest:tt)*) => { $crate::log_event!(@fields $logger, $level, $k, $($rest)*) };
  ($logger:expr, $level:ident, $k:ident; $($msg:tt)+) => { $crate::log_event!(@fields $logger, $level, $k; $($msg)+) };
  (@fields $logger:expr, $level:ident, $($rest:tt)+) => {{
    let __cordis_logger = &($logger);
    if __cordis_logger.is_enabled($crate::LoggerLevel::$level.as_u8()) {
      $crate::__cordis_log_fields!(__cordis_logger, $level, [], $($rest)+);
    }
  }};
  ($logger:expr, $level:ident, $($msg:tt)+) => {{
    let __cordis_logger = &($logger);
    if __cordis_logger.is_enabled($crate::LoggerLevel::$level.as_u8()) {
      __cordis_logger.log($crate::LoggerType::$level, $crate::LoggerLevel::$level.as_u8(), ::std::vec![$crate::LogValue::String(::std::format!($($msg)+))]);
    }
  }};
}

/// Lazy error-level structured log macro.
#[macro_export]
macro_rules! log_error {
  ($logger:expr, $($rest:tt)+) => { $crate::log_event!($logger, Error, $($rest)+) };
}
/// Lazy warn-level structured log macro.
#[macro_export]
macro_rules! log_warn {
  ($logger:expr, $($rest:tt)+) => { $crate::log_event!($logger, Warn, $($rest)+) };
}
/// Lazy info-level structured log macro.
#[macro_export]
macro_rules! log_info {
  ($logger:expr, $($rest:tt)+) => { $crate::log_event!($logger, Info, $($rest)+) };
}
/// Lazy debug-level structured log macro.
#[macro_export]
macro_rules! log_debug {
  ($logger:expr, $($rest:tt)+) => { $crate::log_event!($logger, Debug, $($rest)+) };
}
/// Lazy trace-level structured log macro.
#[macro_export]
macro_rules! log_trace {
  ($logger:expr, $($rest:tt)+) => { $crate::log_event!($logger, Trace, $($rest)+) };
}

fn is_bidi_char(c: char) -> bool {
  matches!(c, '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}
fn is_pretty_unsafe_char(c: char) -> bool {
  (c.is_control() && c != '\t') || matches!(c, '\u{0085}' | '\u{2028}' | '\u{2029}') || is_bidi_char(c)
}
fn needs_pretty_quoting(input: &str) -> bool {
  input.is_empty() || input.chars().any(|c| c.is_whitespace() || matches!(c, '=' | '"' | '\\') || is_pretty_unsafe_char(c))
}
fn push_sanitized(out: &mut impl fmt::Write, input: &str) {
  if !needs_pretty_quoting(input) {
    let _ = out.write_str(input);
    return;
  }
  let _ = out.write_char('"');
  let mut start = 0;
  let escape = |&(_, c): &(usize, char)| matches!(c, '"' | '\\') || is_pretty_unsafe_char(c);
  for (idx, ch) in input.char_indices().filter(escape) {
    if idx > start {
      let _ = out.write_str(&input[start..idx]);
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
  if start < input.len() {
    let _ = out.write_str(&input[start..]);
  }
  let _ = out.write_char('"');
}
#[cfg(feature = "json")]
mod json_sanitize {
  use super::*;
  use serde::Serializer;
  use serde::ser::{SerializeMap, SerializeSeq};
  use std::fmt::Write;

  fn has_bidi(s: &str) -> bool {
    !s.is_ascii() && s.chars().any(is_bidi_char)
  }
  pub(super) fn message_has_bidi(msg: &Message) -> bool {
    has_bidi(&msg.name) || msg.args.iter().any(|v| v.as_str().is_some_and(has_bidi)) || msg.bindings.iter().any(|(k, v)| has_bidi(k) || v.as_str().is_some_and(has_bidi))
  }
  struct SanitizedStr<'a>(&'a str);
  impl Serialize for SanitizedStr<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
      if !has_bidi(self.0) {
        return serializer.serialize_str(self.0);
      }
      let mut cleaned = String::with_capacity(self.0.len() + 16);
      let mut start = 0;
      for (idx, ch) in self.0.char_indices().filter(|&(_, c)| is_bidi_char(c)) {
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
  struct SanitizedValue<'a>(&'a LogValue);
  impl Serialize for SanitizedValue<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
      match self.0 {
        LogValue::String(s) if has_bidi(s) => serializer.serialize_newtype_variant("LogValue", 0, "String", &SanitizedStr(s)),
        other => other.serialize(serializer),
      }
    }
  }
  struct SanitizedArgs<'a>(&'a [LogValue]);
  impl Serialize for SanitizedArgs<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
      let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
      for v in self.0 {
        seq.serialize_element(&SanitizedValue(v))?;
      }
      seq.end()
    }
  }
  struct SanitizedBindings<'a>(&'a BTreeMap<String, LogValue>);
  impl Serialize for SanitizedBindings<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
      let mut map = serializer.serialize_map(Some(self.0.len()))?;
      for (k, v) in self.0 {
        map.serialize_entry(&SanitizedStr(k), &SanitizedValue(v))?;
      }
      map.end()
    }
  }
  #[derive(Serialize)]
  pub(super) struct SanitizedMessage<'a> {
    sn: u64,
    ts: u64,
    name: SanitizedStr<'a>,
    #[serde(rename = "type")]
    kind: LoggerType,
    level: u8,
    args: SanitizedArgs<'a>,
    bindings: SanitizedBindings<'a>,
  }
  impl<'a> From<&'a Message> for SanitizedMessage<'a> {
    fn from(msg: &'a Message) -> Self {
      Self { sn: msg.sn, ts: msg.ts, name: SanitizedStr(&msg.name), kind: msg.kind, level: msg.level, args: SanitizedArgs(&msg.args), bindings: SanitizedBindings(msg.bindings.as_ref()) }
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
fn write_pretty(out: &mut impl fmt::Write, msg: &Message) {
  let _ = write!(out, "[{}] ", msg.kind.badge());
  push_sanitized(out, &msg.name);
  let _ = out.write_char(' ');
  for (i, arg) in msg.args.iter().enumerate() {
    if i > 0 {
      let _ = out.write_char(' ');
    }
    write_val(out, arg);
  }
  for (k, v) in msg.bindings.as_ref() {
    let _ = out.write_char(' ');
    push_sanitized(out, k);
    let _ = out.write_char('=');
    write_val(out, v);
  }
}
pub fn render_pretty(msg: &Message) -> String {
  let mut line = String::new();
  write_pretty(&mut line, msg);
  line
}
struct Utf8Buf<'a>(&'a mut Vec<u8>);
impl fmt::Write for Utf8Buf<'_> {
  fn write_str(&mut self, s: &str) -> fmt::Result {
    self.0.extend_from_slice(s.as_bytes());
    Ok(())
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
fn encode_record_into(format: OutputFormat, msg: &Message, buf: &mut Vec<u8>) -> Result<(), String> {
  validate_record_format(format, msg)?;
  buf.clear();
  match format {
    OutputFormat::Pretty => {
      write_pretty(&mut Utf8Buf(buf), msg);
      buf.push(b'\n');
    }
    #[cfg(feature = "json")]
    OutputFormat::Json => {
      let res = if json_sanitize::message_has_bidi(msg) { serde_json::to_writer(&mut *buf, &json_sanitize::SanitizedMessage::from(msg)) } else { serde_json::to_writer(&mut *buf, msg) };
      res.map_err(|e| {
        buf.clear();
        e.to_string()
      })?;
      buf.push(b'\n');
    }
    #[cfg(not(feature = "json"))]
    OutputFormat::Json => unreachable!("validate_record_format rejects json without feature"),
    OutputFormat::Postcard => {
      buf.extend_from_slice(&[0u8; 4]);
      *buf = postcard::to_extend(msg, std::mem::take(buf)).map_err(|e| e.to_string())?;
      let len = u32::try_from(buf.len() - 4).map_err(|_| "postcard frame > u32".to_owned())?;
      buf[..4].copy_from_slice(&len.to_be_bytes());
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
        self.write_record(&Arc::new(msg.clone()), self.config.format)
      }
      fn export_with_config(&self, msg: &Arc<Message>, config: &ExporterConfig) -> Result<(), String> {
        self.write_record(msg, config.format)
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
    pub(super) fn write_record(&self, msg: &Arc<Message>, format: OutputFormat, last_error: &ErrorSlot) -> Result<(), String> {
      let mut buf = Vec::with_capacity(128);
      let res = encode_record_into(format, msg, &mut buf);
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
  use std::fs::{self, File, OpenOptions};
  use std::io::{self, BufWriter, Write};
  use std::path::{Path, PathBuf};
  use std::sync::{OnceLock, mpsc as std_mpsc};
  use std::thread;
  use std::time::Duration;
  use tokio::sync::mpsc as async_mpsc;
  const DAY_SECS: u64 = 86_400;
  const DAY_MS: u64 = DAY_SECS * 1_000;
  const MAX_SCAN_DIR_ENTRIES: usize = 16_384;
  #[cfg(unix)]
  const OPEN_NOFOLLOW_NONBLOCK: i32 = libc::O_NOFOLLOW | libc::O_NONBLOCK;
  fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg)
  }
  fn is_symlink(p: &Path) -> bool {
    matches!(fs::symlink_metadata(p), Ok(m) if m.file_type().is_symlink())
  }
  struct WorkerHandle<T> {
    tx: async_mpsc::Sender<T>,
    join: Mutex<Option<thread::JoinHandle<()>>>,
  }
  impl<T: Send + 'static> WorkerHandle<T> {
    fn spawn(name: &str, cap: usize, run: impl FnOnce(async_mpsc::Receiver<T>) + Send + 'static) -> Result<Self, String> {
      let (tx, rx) = async_mpsc::channel(cap);
      let handle = thread::Builder::new().name(name.to_owned()).spawn(move || run(rx)).map_err(|e| format!("failed to spawn {name} worker: {e}"))?;
      Ok(Self { tx, join: Mutex::new(Some(handle)) })
    }
    fn try_send(&self, cmd: T, dropped: &AtomicU64, last_error: &ErrorSlot, label: &str) -> Result<(), String> {
      match self.tx.try_send(cmd) {
        Ok(()) => Ok(()),
        Err(async_mpsc::error::TrySendError::Full(_)) => {
          dropped.fetch_add(1, Ordering::Relaxed);
          let err = format!("{label} queue full; record dropped");
          last_error.set(Some(err.clone()));
          Err(err)
        }
        Err(async_mpsc::error::TrySendError::Closed(_)) => {
          dropped.fetch_add(1, Ordering::Relaxed);
          let err = format!("{label} worker disconnected");
          last_error.set(Some(err.clone()));
          Err(err)
        }
      }
    }
    fn send_blocking(&self, mut cmd: T) -> bool {
      let mut spins = 0u32;
      loop {
        match self.tx.try_send(cmd) {
          Ok(()) => return true,
          Err(async_mpsc::error::TrySendError::Closed(_)) => return false,
          Err(async_mpsc::error::TrySendError::Full(returned)) => {
            cmd = returned;
            if spins < 8 {
              spins += 1;
              thread::yield_now();
            } else {
              thread::sleep(Duration::from_micros(50));
            }
          }
        }
      }
    }
    fn shutdown(&self, cmd: T) {
      let _ = self.send_blocking(cmd);
      if let Some(handle) = lock(&self.join).take() {
        let _ = handle.join();
      }
    }
  }
  const WORKER_BUF_INIT_CAP: usize = 256;
  const WORKER_BUF_MAX_RETAIN: usize = 64 * 1024;
  fn maybe_shrink_worker_buf(buf: &mut Vec<u8>) {
    if buf.capacity() > WORKER_BUF_MAX_RETAIN {
      buf.clear();
      buf.shrink_to(4096);
    }
  }
  enum StdioCmd {
    Write { msg: Arc<Message>, format: OutputFormat, err_slot: Arc<ErrorSlot> },
    Flush(std_mpsc::SyncSender<()>),
  }
  enum CustomCmd {
    Write { msg: Arc<Message>, format: OutputFormat },
    Flush(std_mpsc::SyncSender<()>),
    Shutdown,
  }
  struct ConsoleSink {
    out: BufWriter<io::Stdout>,
    err: BufWriter<io::Stderr>,
    out_slot: Option<Arc<ErrorSlot>>,
    err_slot: Option<Arc<ErrorSlot>>,
    buf: Vec<u8>,
  }
  impl ConsoleSink {
    fn stdio() -> Self {
      Self { out: BufWriter::new(io::stdout()), err: BufWriter::new(io::stderr()), out_slot: None, err_slot: None, buf: Vec::with_capacity(WORKER_BUF_INIT_CAP) }
    }
    fn write_buf(&mut self, stderr: bool, slot: Arc<ErrorSlot>) {
      let (res, pending) = if stderr { (self.err.write_all(&self.buf), &mut self.err_slot) } else { (self.out.write_all(&self.buf), &mut self.out_slot) };
      match res {
        Ok(()) => {
          if let Some(prev) = pending.replace(slot) {
            prev.set(None);
          }
        }
        Err(e) => slot.set(Some(e.to_string())),
      }
    }
    fn flush_dirty(&mut self) {
      if let Some(slot) = self.out_slot.take() {
        slot.set(self.out.flush().err().map(|e| e.to_string()));
      }
      if let Some(slot) = self.err_slot.take() {
        slot.set(self.err.flush().err().map(|e| e.to_string()));
      }
    }
    fn handle(&mut self, cmd: StdioCmd) {
      match cmd {
        StdioCmd::Write { msg, format, err_slot } => {
          match encode_record_into(format, &msg, &mut self.buf) {
            Ok(()) => self.write_buf(matches!(msg.kind, LoggerType::Error | LoggerType::Warn), err_slot),
            Err(e) => err_slot.set(Some(e)),
          }
          maybe_shrink_worker_buf(&mut self.buf);
        }
        StdioCmd::Flush(ack) => {
          self.flush_dirty();
          let _ = ack.send(());
        }
      }
    }
  }
  static STDIO_WORKER: OnceLock<Result<WorkerHandle<StdioCmd>, String>> = OnceLock::new();
  fn stdio_worker() -> &'static Result<WorkerHandle<StdioCmd>, String> {
    STDIO_WORKER.get_or_init(|| {
      WorkerHandle::spawn("cordis-console-0", DEFAULT_QUEUE_CAPACITY, |mut rx| {
        let mut sink = ConsoleSink::stdio();
        while let Some(first) = rx.blocking_recv() {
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
    Custom { state: OnceLock<Result<WorkerHandle<CustomCmd>, String>>, init: Mutex<Option<Box<dyn Write + Send>>> },
  }
  pub(super) struct ConsoleBackend(ConsoleBackendInner);
  impl ConsoleBackend {
    pub(super) fn stdio() -> Self {
      Self(ConsoleBackendInner::Stdio { wrote: AtomicBool::new(false) })
    }
    pub(super) fn custom(writer: Box<dyn Write + Send>) -> Self {
      Self(ConsoleBackendInner::Custom { state: OnceLock::new(), init: Mutex::new(Some(writer)) })
    }
    pub(super) fn write_record(&self, msg: &Arc<Message>, format: OutputFormat, last_error: &Arc<ErrorSlot>, dropped: &AtomicU64) -> Result<(), String> {
      if let Err(err) = validate_record_format(format, msg) {
        last_error.set(Some(err.clone()));
        return Err(err);
      }
      match &self.0 {
        ConsoleBackendInner::Stdio { wrote } => {
          wrote.store(true, Ordering::Release);
          match stdio_worker() {
            Ok(w) => w.try_send(StdioCmd::Write { msg: Arc::clone(msg), format, err_slot: Arc::clone(last_error) }, dropped, last_error, "console exporter"),
            Err(err) => {
              dropped.fetch_add(1, Ordering::Relaxed);
              last_error.set(Some(err.clone()));
              Err(err.clone())
            }
          }
        }
        ConsoleBackendInner::Custom { state, init } => {
          let worker = state.get_or_init(|| {
            let mut writer = lock(init).take().ok_or_else(|| "console writer unavailable".to_owned())?;
            let slot = Arc::clone(last_error);
            WorkerHandle::spawn("cordis-writer", DEFAULT_QUEUE_CAPACITY, move |mut rx| {
              let mut buf = Vec::with_capacity(WORKER_BUF_INIT_CAP);
              while let Some(cmd) = rx.blocking_recv() {
                match cmd {
                  CustomCmd::Write { msg, format } => {
                    let res = encode_record_into(format, &msg, &mut buf).and_then(|()| writer.write_all(&buf).map_err(|e| e.to_string()));
                    slot.set(res.err());
                    maybe_shrink_worker_buf(&mut buf);
                  }
                  CustomCmd::Flush(ack) => {
                    if let Err(e) = writer.flush() {
                      slot.set(Some(e.to_string()));
                    }
                    let _ = ack.send(());
                  }
                  CustomCmd::Shutdown => {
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
            Ok(w) => w.try_send(CustomCmd::Write { msg: Arc::clone(msg), format }, dropped, last_error, "console exporter"),
            Err(err) => {
              dropped.fetch_add(1, Ordering::Relaxed);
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
            let (ack_tx, ack_rx) = std_mpsc::sync_channel(1);
            if w.send_blocking(StdioCmd::Flush(ack_tx)) {
              let _ = ack_rx.recv();
            }
          }
        }
        ConsoleBackendInner::Custom { state, .. } => {
          if let Some(Ok(w)) = state.get() {
            let (ack_tx, ack_rx) = std_mpsc::sync_channel(1);
            if w.send_blocking(CustomCmd::Flush(ack_tx)) {
              let _ = ack_rx.recv();
            }
          }
        }
      }
    }
    pub(super) fn shutdown(&self) {
      match &self.0 {
        ConsoleBackendInner::Stdio { .. } => self.flush(),
        ConsoleBackendInner::Custom { state, .. } => {
          if let Some(Ok(w)) = state.get() {
            w.shutdown(CustomCmd::Shutdown);
          }
        }
      }
    }
  }
  fn check_dir_nofollow(p: &Path) -> io::Result<()> {
    match fs::symlink_metadata(p)? {
      m if m.file_type().is_symlink() => Err(invalid("symlinked log directory")),
      m if !m.is_dir() => Err(invalid("log parent is not a directory")),
      _ => Ok(()),
    }
  }
  fn ensure_parent_nofollow(path: &Path) -> io::Result<PathBuf> {
    use std::path::Component;
    let file_name = path.file_name().ok_or_else(|| invalid("invalid log file name"))?;
    let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) else {
      return Ok(path.to_path_buf());
    };
    let (mut cur, mut rest, temp_dir) = (PathBuf::new(), parent, std::env::temp_dir());
    for trusted in [temp_dir.as_path(), Path::new("/tmp")] {
      if let Ok(stripped) = parent.strip_prefix(trusted)
        && let Ok(canon) = fs::canonicalize(trusted)
      {
        (cur, rest) = (canon, stripped);
        break;
      }
    }
    for comp in rest.components() {
      match comp {
        Component::Prefix(p) => cur.push(p.as_os_str()),
        Component::RootDir => cur.push(comp.as_os_str()),
        Component::CurDir if cur.as_os_str().is_empty() => cur.push("."),
        Component::CurDir => {}
        Component::ParentDir => return Err(invalid("parent directory traversal in log path")),
        Component::Normal(name) => {
          cur.push(name);
          match check_dir_nofollow(&cur) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
              if let Err(ce) = fs::create_dir(&cur) {
                if ce.kind() != io::ErrorKind::AlreadyExists {
                  return Err(ce);
                }
                check_dir_nofollow(&cur)?;
              }
            }
            Err(e) => return Err(e),
          }
        }
      }
    }
    check_dir_nofollow(&cur)?;
    Ok(cur.join(file_name))
  }
  fn open_resolved_nofollow(resolved: &Path) -> io::Result<(BufWriter<File>, u64, Option<u64>)> {
    if is_symlink(resolved) {
      return Err(invalid("symlinked log file"));
    }
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(&mut opts, OPEN_NOFOLLOW_NONBLOCK);
    #[cfg(windows)]
    std::os::windows::fs::OpenOptionsExt::custom_flags(&mut opts, 0x0020_0000);
    let file = opts.open(resolved).map_err(|e| {
      if is_symlink(resolved) {
        invalid("symlinked log file")
      } else if fs::symlink_metadata(resolved).is_ok_and(|m| !m.is_file()) {
        invalid("log path is not a regular file")
      } else {
        e
      }
    })?;
    let meta = file.metadata()?;
    if !meta.is_file() {
      return Err(invalid("log path is not a regular file"));
    }
    let size = meta.len();
    let day = (size > 0).then(|| meta.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs() / DAY_SECS)).flatten();
    Ok((BufWriter::new(file), size, day))
  }
  fn utc_date(days: u64) -> String {
    let z = days as i64 + 719_468;
    let (era, doe) = (z.div_euclid(146_097), z.rem_euclid(146_097) as u64);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let (d, m) = (doy - (153 * mp + 2) / 5 + 1, if mp < 10 { mp + 3 } else { mp - 9 });
    format!("{:04}-{m:02}-{d:02}", yoe as i64 + era * 400 + i64::from(m <= 2))
  }
  fn archive_dir_and_name(path: &Path) -> io::Result<(&Path, &str)> {
    let dir = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    Ok((dir, path.file_name().and_then(|n| n.to_str()).ok_or_else(|| invalid("invalid log file name"))?))
  }
  fn parse_archive_name(base: &str, name: &str) -> Option<([u8; 10], u64)> {
    let suf = name.strip_prefix(base)?.strip_prefix('.')?;
    let b = suf.as_bytes();
    let ok = b.len() >= 12 && b[4] == b'-' && b[7] == b'-' && b[10] == b'.' && b.iter().enumerate().all(|(i, c)| matches!(i, 4 | 7 | 10) || c.is_ascii_digit());
    ok.then(|| Some((b[..10].try_into().ok()?, suf[11..].parse().ok()?)))?
  }
  type ArchiveEntry = ([u8; 10], u64, PathBuf, bool);
  fn scan_archives(dir: &Path, base: &str) -> io::Result<Vec<ArchiveEntry>> {
    check_dir_nofollow(dir)?;
    let mut out = Vec::new();
    for entry in fs::read_dir(dir)?.take(MAX_SCAN_DIR_ENTRIES) {
      let entry = entry?;
      if let Some((date, seq)) = entry.file_name().to_str().and_then(|n| parse_archive_name(base, n)) {
        let is_regular = entry.file_type().is_ok_and(|ft| ft.is_file());
        out.push((date, seq, entry.path(), is_regular));
      }
    }
    Ok(out)
  }
  fn prune_archives(path: &Path, max_files: usize) -> io::Result<()> {
    let (dir, base) = archive_dir_and_name(path)?;
    check_dir_nofollow(dir)?;
    let mut archives: Vec<_> = scan_archives(dir, base)?.into_iter().filter(|(_, _, _, is_regular)| *is_regular).collect();
    if archives.len() > max_files {
      archives.sort_unstable_by_key(|a| (a.0, a.1));
      for (_, _, old, _) in archives.drain(..archives.len() - max_files) {
        if old.parent() != Some(dir) {
          return Err(invalid("archive target escapes log directory"));
        }
        match fs::symlink_metadata(&old) {
          Ok(m) if !m.is_file() => continue,
          Ok(_) => {}
          Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
          Err(e) => return Err(e),
        }
        if let Err(e) = fs::remove_file(&old)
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
  #[derive(Default)]
  struct FileState {
    file: Option<BufWriter<File>>,
    size: u64,
    day: Option<u64>,
    last_archive_day: Option<u64>,
    seq: u64,
  }
  impl FileState {
    fn open_resolved(&mut self, resolved: &Path, override_day: Option<u64>) -> io::Result<()> {
      let (file, size, mtime_day) = open_resolved_nofollow(resolved)?;
      (self.file, self.size, self.day) = (Some(file), size, override_day.or(self.day).or(mtime_day));
      Ok(())
    }
    fn open_path(&mut self, path: &Path) -> io::Result<()> {
      self.open_resolved(&ensure_parent_nofollow(path)?, None)
    }
    fn day_crossed(&mut self, msg_day: u64) -> bool {
      let crossed = self.day.is_some_and(|cur| msg_day > cur && self.size > 0);
      if !crossed && self.day.is_none_or(|cur| msg_day > cur) {
        self.day = Some(msg_day);
      }
      crossed
    }
    fn next_archive_path(&mut self, resolved: &Path, archive_day: u64) -> io::Result<PathBuf> {
      let (dir, base) = archive_dir_and_name(resolved)?;
      check_dir_nofollow(dir)?;
      let date = utc_date(archive_day);
      let next_seq = |s: u64| s.checked_add(1).ok_or_else(|| invalid("archive sequence overflow"));
      let (mut seq, mut scanned) = (if self.last_archive_day == Some(archive_day) { next_seq(self.seq)? } else { 1 }, false);
      loop {
        let cand = dir.join(format!("{base}.{date}.{seq:06}"));
        if cand.parent() != Some(dir) {
          return Err(invalid("archive target escapes log directory"));
        }
        match fs::symlink_metadata(&cand) {
          Err(e) if e.kind() == io::ErrorKind::NotFound => {
            (self.last_archive_day, self.seq) = (Some(archive_day), seq);
            return Ok(cand);
          }
          Ok(_) if !scanned => {
            scanned = true;
            let max_seq = scan_archives(dir, base)?.into_iter().filter(|(d, _, _, _)| d.as_slice() == date.as_bytes()).map(|(_, s, _, _)| s).max().unwrap_or(seq);
            seq = next_seq(max_seq.max(seq))?;
          }
          Ok(_) => seq = next_seq(seq)?,
          Err(e) => return Err(e),
        }
      }
    }
    fn rotate(&mut self, path: &Path, archive_day: u64, next_day: u64) -> io::Result<PathBuf> {
      if let Some(mut f) = self.file.take() {
        f.flush()?;
      }
      let resolved = ensure_parent_nofollow(path)?;
      match fs::symlink_metadata(&resolved) {
        Ok(m) if m.file_type().is_symlink() => return Err(invalid("symlinked log file")),
        Ok(m) if !m.is_file() => return Err(invalid("log path is not a regular file")),
        Ok(_) => {
          let target = self.next_archive_path(&resolved, archive_day)?;
          if target.parent() != resolved.parent() {
            return Err(invalid("archive target escapes log directory"));
          }
          if is_symlink(&target) {
            return Err(invalid("symlinked archive target"));
          }
          fs::rename(&resolved, &target)?;
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
      }
      self.open_resolved(&resolved, Some(next_day))?;
      Ok(resolved)
    }
  }
  enum FileCmd {
    Write { msg: Arc<Message>, format: OutputFormat },
    Flush(std_mpsc::SyncSender<()>),
    Shutdown,
  }
  pub struct FileExporter {
    path: PathBuf,
    config: ExporterConfig,
    rotation: RotationPolicy,
    max_files: Option<usize>,
    init_state: Mutex<Option<FileState>>,
    worker: OnceLock<Result<WorkerHandle<FileCmd>, String>>,
    last_error: Arc<ErrorSlot>,
    dropped: AtomicU64,
  }
  impl FileExporter {
    pub fn new(config: FileExporterConfig) -> io::Result<Self> {
      if matches!(config.rotation, RotationPolicy::Size(0) | RotationPolicy::DailyOrSize(0)) || config.max_files == Some(0) {
        return Err(invalid("rotation size and max_files must be greater than 0"));
      }
      let mut state = FileState::default();
      state.open_path(&config.path)?;
      Ok(Self {
        path: config.path,
        config: config.exporter,
        rotation: config.rotation,
        max_files: config.max_files,
        init_state: Mutex::new(Some(state)),
        worker: OnceLock::new(),
        last_error: Arc::default(),
        dropped: AtomicU64::new(0),
      })
    }
    pub fn last_error(&self) -> Option<String> {
      self.last_error.get()
    }
    pub fn dropped_count(&self) -> u64 {
      self.dropped.load(Ordering::Relaxed)
    }
    fn worker(&self) -> &Result<WorkerHandle<FileCmd>, String> {
      self.worker.get_or_init(|| {
        let mut state = lock(&self.init_state).take().ok_or_else(|| "file state unavailable".to_owned())?;
        let (path, rotation, max_files, slot) = (self.path.clone(), self.rotation, self.max_files, Arc::clone(&self.last_error));
        WorkerHandle::spawn("cordis-file", DEFAULT_QUEUE_CAPACITY, move |mut rx| {
          let process_write = |state: &mut FileState, dirty: &mut bool, bytes: &[u8], msg_day: u64| -> Result<(), String> {
            let rec_len = bytes.len() as u64;
            let rotate = match rotation {
              RotationPolicy::None => false,
              RotationPolicy::Daily => state.day_crossed(msg_day),
              RotationPolicy::Size(l) => state.size > 0 && state.size.saturating_add(rec_len) > l,
              RotationPolicy::DailyOrSize(l) => state.day_crossed(msg_day) || (state.size > 0 && state.size.saturating_add(rec_len) > l),
            };
            let prune_target = if rotate {
              let archive_day = state.day.unwrap_or(msg_day);
              let resolved = state.rotate(&path, archive_day, msg_day).map_err(|e| e.to_string())?;
              *dirty = false;
              max_files.map(|limit| (resolved, limit))
            } else {
              None
            };
            if state.file.is_none() {
              state.open_path(&path).map_err(|e| e.to_string())?;
            }
            if let Some(file) = state.file.as_mut() {
              file.write_all(bytes).map_err(|e| {
                let _ = file.flush();
                e.to_string()
              })?;
              state.size = state.size.saturating_add(rec_len);
              *dirty = true;
            }
            if let Some((resolved, limit)) = prune_target {
              prune_archives(&resolved, limit).map_err(|e| e.to_string())?;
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
          let handle_cmd = |cmd: FileCmd, state: &mut FileState, dirty: &mut bool, buf: &mut Vec<u8>| -> bool {
            match cmd {
              FileCmd::Write { msg, format } => {
                let res = encode_record_into(format, &msg, buf).and_then(|()| process_write(state, dirty, buf, msg.ts / DAY_MS));
                slot.set(res.err());
                maybe_shrink_worker_buf(buf);
              }
              FileCmd::Flush(ack) => {
                *dirty = false;
                if let Some(f) = state.file.as_mut()
                  && let Err(e) = f.flush()
                {
                  slot.set(Some(e.to_string()));
                }
                let _ = ack.send(());
              }
              FileCmd::Shutdown => {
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
          let mut buf = Vec::with_capacity(WORKER_BUF_INIT_CAP);
          'worker: while let Some(first) = rx.blocking_recv() {
            if handle_cmd(first, &mut state, &mut dirty, &mut buf) {
              break 'worker;
            }
            while let Ok(cmd) = rx.try_recv() {
              if handle_cmd(cmd, &mut state, &mut dirty, &mut buf) {
                break 'worker;
              }
            }
            flush_if_dirty(&mut state, &mut dirty);
          }
          flush_if_dirty(&mut state, &mut dirty);
        })
      })
    }
    fn write_record(&self, msg: &Arc<Message>, format: OutputFormat) -> Result<(), String> {
      if let Err(err) = validate_record_format(format, msg) {
        self.last_error.set(Some(err.clone()));
        return Err(err);
      }
      match self.worker() {
        Ok(w) => w.try_send(FileCmd::Write { msg: Arc::clone(msg), format }, &self.dropped, &self.last_error, "file exporter"),
        Err(err) => {
          self.dropped.fetch_add(1, Ordering::Relaxed);
          self.last_error.set(Some(err.clone()));
          Err(err.clone())
        }
      }
    }
    fn flush_sink(&self) {
      if let Some(Ok(w)) = self.worker.get() {
        let (ack_tx, ack_rx) = std_mpsc::sync_channel(1);
        if w.send_blocking(FileCmd::Flush(ack_tx)) {
          let _ = ack_rx.recv();
        }
      }
    }
    fn shutdown_sink(&self) {
      if let Some(Ok(w)) = self.worker.get() {
        w.shutdown(FileCmd::Shutdown);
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
  #[cfg(not(target_arch = "wasm32"))]
  last_error: Arc<ErrorSlot>,
  #[cfg(target_arch = "wasm32")]
  last_error: ErrorSlot,
  #[cfg(not(target_arch = "wasm32"))]
  dropped: AtomicU64,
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
      backend: native::ConsoleBackend::stdio(),
      last_error: Default::default(),
      #[cfg(not(target_arch = "wasm32"))]
      dropped: AtomicU64::new(0),
    }
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub fn with_writer<W: std::io::Write + Send + 'static>(config: ExporterConfig, writer: W) -> Self {
    Self { config, backend: native::ConsoleBackend::custom(Box::new(writer)), last_error: Arc::default(), dropped: AtomicU64::new(0) }
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub fn last_error(&self) -> Option<String> {
    self.last_error.get()
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub fn dropped_count(&self) -> u64 {
    self.dropped.load(Ordering::Relaxed)
  }
  fn write_record(&self, msg: &Arc<Message>, format: OutputFormat) -> Result<(), String> {
    #[cfg(not(target_arch = "wasm32"))]
    {
      self.backend.write_record(msg, format, &self.last_error, &self.dropped)
    }
    #[cfg(target_arch = "wasm32")]
    {
      self.backend.write_record(msg, format, &self.last_error)
    }
  }
  fn flush_sink(&self) {
    self.backend.flush();
  }
  fn shutdown_sink(&self) {
    self.backend.shutdown();
  }
}
impl_sink_exporter!(ConsoleExporter);

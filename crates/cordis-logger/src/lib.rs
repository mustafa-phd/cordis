//! Lean binary-first structured logging service for Cordis.
#![forbid(unsafe_code)]

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::fmt;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};

use cordis_core::lock::{lock, read, write};
use serde::{Deserialize, Serialize};

pub use cordis_integrity::codec::{DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, PostcardDecodeError};

pub const DEFAULT_BUFFER_SIZE: usize = 1_000;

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
  const UNITS: [(&str, u64); 3] = [("gb", 1024 * 1024 * 1024), ("mb", 1024 * 1024), ("kb", 1024)];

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
        let n: u64 = s[..split].parse().map_err(|_| err())?;
        let unit = s[split..].trim();
        let mult = match unit {
          "" | "b" => 1,
          _ => Self::UNITS.iter().find_map(|&(u, m)| (u == unit).then_some(m)).ok_or_else(err)?,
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
      for (unit, div) in Self::UNITS {
        if n > 0 && n.is_multiple_of(div) {
          return write!(f, "{pfx}:{}{unit}", n / div);
        }
      }
      write!(f, "{pfx}:{n}b")
    };
    match *self {
      Self::None => f.write_str("none"),
      Self::Daily => f.write_str("daily"),
      Self::Size(n) => fmt_bytes(f, "size", n),
      Self::DailyOrSize(n) => fmt_bytes(f, "daily-or-size", n),
    }
  }
}

fn apply_filter_to_map(map: &mut HashMap<String, u8>, filter: &LogLevelFilter) {
  if let Some(d) = filter.default_level() {
    map.insert("default".into(), d);
  }
  map.extend(filter.targets().map(|(t, l)| (t.to_owned(), l)));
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
    apply_filter_to_map(self.levels.get_or_insert_default(), filter);
    self
  }
  pub fn set_level_filter(&mut self, filter: &LogLevelFilter) {
    let mut map = HashMap::new();
    apply_filter_to_map(&mut map, filter);
    self.levels = (!map.is_empty()).then_some(map);
  }
  pub fn with_format(mut self, format: OutputFormat) -> Self {
    self.format = format;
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
  fn export_with_config(&self, message: &Arc<Message>, _config: &ExporterConfig) -> Result<(), String> {
    self.export_shared(message)
  }
  fn flush(&self) {}
}

type BindingsArc = Arc<BTreeMap<String, LogValue>>;

#[derive(Default)]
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
impl Entry {
  fn new(id: u64, exp: Arc<dyn Exporter>, cfg: ExporterConfig) -> Arc<Self> {
    Arc::new(Self { id, exp, cfg, state: Arc::new(FailureState::default()) })
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Default)]
struct ErrorSlot {
  has_error: AtomicBool,
  msg: Mutex<Option<String>>,
}
#[cfg(not(target_arch = "wasm32"))]
impl ErrorSlot {
  fn get(&self) -> Option<String> {
    if !self.has_error.load(Ordering::Acquire) {
      return None;
    }
    lock(&self.msg).clone()
  }
  fn set(&self, err: String) {
    let mut g = lock(&self.msg);
    *g = Some(err);
    self.has_error.store(true, Ordering::Release);
  }
  fn clear(&self) {
    if self.has_error.load(Ordering::Acquire) {
      let mut g = lock(&self.msg);
      *g = None;
      self.has_error.store(false, Ordering::Release);
    }
  }
  fn record(&self, res: &Result<(), String>) {
    match res {
      Ok(()) => self.clear(),
      Err(err) => self.set(err.clone()),
    }
  }
}

const FAST_DYNAMIC: u16 = u16::MAX;
const SNAPSHOT_CACHE_SLOTS: usize = 4;
#[cfg(target_arch = "wasm32")]
const RING_SHARDS: usize = 1;
#[cfg(not(target_arch = "wasm32"))]
const RING_SHARDS: usize = 32;

static NEXT_SERVICE_ID: AtomicU64 = AtomicU64::new(1);

type SnapshotCacheEntry = (u64, u64, Weak<DispatchSnapshot>);
type RingShard = Mutex<Vec<Option<Arc<Message>>>>;

thread_local! {
  static SNAPSHOT_CACHE: RefCell<[SnapshotCacheEntry; SNAPSHOT_CACHE_SLOTS]> =
    const { RefCell::new([(0, 0, Weak::new()), (0, 0, Weak::new()), (0, 0, Weak::new()), (0, 0, Weak::new())]) };
}

struct RingBuffer {
  capacity: usize,
  shards: Box<[RingShard]>,
}
impl RingBuffer {
  fn new(capacity: usize) -> Self {
    let shard_count = capacity.min(RING_SHARDS);
    let shards = (0..shard_count).map(|_| Mutex::new(Vec::new())).collect::<Vec<_>>().into_boxed_slice();
    Self { capacity, shards }
  }
  fn push(&self, msg: Arc<Message>) {
    let slot = (msg.sn % (self.capacity as u64)) as usize;
    let shard_count = self.shards.len();
    let shard_idx = slot % shard_count;
    let local_idx = slot / shard_count;
    let mut vec = lock(&self.shards[shard_idx]);
    if local_idx >= vec.len() {
      vec.resize(local_idx + 1, None);
    }
    if vec[local_idx].as_ref().is_none_or(|cur| msg.sn > cur.sn) {
      vec[local_idx] = Some(msg);
    }
  }
  fn collect_sorted(&self) -> Vec<Arc<Message>> {
    let mut out = Vec::new();
    for shard in &self.shards {
      let vec = lock(shard);
      out.extend(vec.iter().flatten().cloned());
    }
    out.sort_unstable_by_key(|m| m.sn);
    out
  }
  fn snapshot(&self) -> Vec<Message> {
    self.collect_sorted().into_iter().map(|m| (*m).clone()).collect()
  }
}

struct DispatchSnapshot {
  exporters: Vec<Arc<Entry>>,
  env_filter: Option<LogLevelFilter>,
  ring: Option<Arc<RingBuffer>>,
}

fn compute_fast_level(snap: &DispatchSnapshot) -> u16 {
  let env_uniform = match &snap.env_filter {
    None => Some(None),
    Some(f) if f.targets.is_empty() => Some(f.default_level),
    Some(_) => None,
  };
  if snap.exporters.is_empty() {
    if snap.ring.is_none() {
      return u16::from(LoggerLevel::Off.as_u8());
    }
    return match env_uniform {
      Some(d) => u16::from(d.unwrap_or(LoggerLevel::Info.as_u8())),
      None => FAST_DYNAMIC,
    };
  }
  let mut max_enabled: Option<u8> = None;
  for e in &snap.exporters {
    let t = match &e.cfg.levels {
      None => match env_uniform {
        Some(d) => d.unwrap_or(LoggerLevel::Info.as_u8()),
        None => return FAST_DYNAMIC,
      },
      Some(m) => {
        if m.is_empty() {
          match env_uniform {
            Some(d) => d.unwrap_or(LoggerLevel::Info.as_u8()),
            None => return FAST_DYNAMIC,
          }
        } else if m.len() == 1
          && let Some(&d) = m.get("default")
        {
          d
        } else {
          return FAST_DYNAMIC;
        }
      }
    };
    if t != LoggerLevel::Off.as_u8() {
      max_enabled = Some(max_enabled.map_or(t, |cur| cur.max(t)));
    }
  }
  u16::from(max_enabled.unwrap_or(LoggerLevel::Off.as_u8()))
}

struct Registry {
  next_id: u64,
  console_id: Option<u64>,
  snapshot: Arc<DispatchSnapshot>,
}

struct ServiceInner {
  id: u64,
  epoch: AtomicU64,
  fast_level: AtomicU16,
  reg: RwLock<Registry>,
  empty_bindings: BindingsArc,
  logger_name: Arc<str>,
  seq: AtomicU64,
}

fn publish_snapshot(inner: &ServiceInner, reg: &mut Registry, snapshot: Arc<DispatchSnapshot>) {
  let fast = compute_fast_level(&snapshot);
  reg.snapshot = snapshot;
  inner.fast_level.store(fast, Ordering::Release);
  inner.epoch.fetch_add(1, Ordering::Release);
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
    let console = Entry::new(1, Arc::new(ConsoleExporter::new()), ExporterConfig::default());
    let ring = Some(Arc::new(RingBuffer::new(DEFAULT_BUFFER_SIZE)));
    let snapshot = Arc::new(DispatchSnapshot { exporters: vec![console], env_filter, ring });
    let fast_level = compute_fast_level(&snapshot);
    Self {
      inner: Arc::new(ServiceInner {
        id: NEXT_SERVICE_ID.fetch_add(1, Ordering::Relaxed),
        epoch: AtomicU64::new(1),
        fast_level: AtomicU16::new(fast_level),
        reg: RwLock::new(Registry { next_id: 1, console_id: Some(1), snapshot }),
        empty_bindings: Arc::new(BTreeMap::new()),
        logger_name: Arc::from("logger"),
        seq: AtomicU64::new(0),
      }),
    }
  }
  fn snapshot(&self) -> Arc<DispatchSnapshot> {
    let epoch = self.inner.epoch.load(Ordering::Acquire);
    let id = self.inner.id;
    if let Some(snap) = SNAPSHOT_CACHE.with(|cell| cell.try_borrow().ok().and_then(|cache| cache.iter().find(|(cid, ce, _)| *cid == id && *ce == epoch).and_then(|(_, _, weak)| weak.upgrade()))) {
      return snap;
    }
    let (snap, loaded_epoch) = {
      let reg = read(&self.inner.reg);
      let snap = Arc::clone(&reg.snapshot);
      let loaded_epoch = self.inner.epoch.load(Ordering::Acquire);
      (snap, loaded_epoch)
    };
    SNAPSHOT_CACHE.with(|cell| {
      if let Ok(mut cache) = cell.try_borrow_mut() {
        let entry = (id, loaded_epoch, Arc::downgrade(&snap));
        if let Some(slot) = cache.iter_mut().find(|(cid, _, _)| *cid == id) {
          *slot = entry;
        } else if let Some(slot) = cache.iter_mut().find(|(cid, _, w)| *cid == 0 || w.strong_count() == 0) {
          *slot = entry;
        } else {
          cache[(id as usize) % SNAPSHOT_CACHE_SLOTS] = entry;
        }
      }
    });
    snap
  }
  pub fn console_exporter_id(&self) -> Option<u64> {
    read(&self.inner.reg).console_id
  }
  pub fn has_external_exporter(&self) -> bool {
    !self.snapshot().exporters.is_empty()
  }
  pub fn sequence_number(&self) -> u64 {
    self.inner.seq.load(Ordering::Acquire)
  }
  pub fn register_exporter(&self, exp: Arc<dyn Exporter>) -> u64 {
    let cfg = exp.config();
    let mut reg = write(&self.inner.reg);
    reg.next_id += 1;
    let id = reg.next_id;
    let mut exporters = reg.snapshot.exporters.clone();
    exporters.push(Entry::new(id, exp, cfg));
    let snapshot = Arc::new(DispatchSnapshot { exporters, env_filter: reg.snapshot.env_filter.clone(), ring: reg.snapshot.ring.clone() });
    publish_snapshot(&self.inner, &mut reg, snapshot);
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
    let before = reg.snapshot.exporters.len();
    let exporters: Vec<_> = reg.snapshot.exporters.iter().filter(|e| e.id != id).cloned().collect();
    if exporters.len() == before {
      return false;
    }
    if reg.console_id == Some(id) {
      reg.console_id = None;
    }
    let snapshot = Arc::new(DispatchSnapshot { exporters, env_filter: reg.snapshot.env_filter.clone(), ring: reg.snapshot.ring.clone() });
    publish_snapshot(&self.inner, &mut reg, snapshot);
    true
  }
  pub fn refresh_env_log_filter_from<F: Fn(&str) -> Option<String>>(&self, get_var: F) {
    self.set_level_filter(env_filter(get_var));
  }
  pub fn set_level_filter(&self, filter: Option<LogLevelFilter>) {
    let mut reg = write(&self.inner.reg);
    let snapshot = Arc::new(DispatchSnapshot { exporters: reg.snapshot.exporters.clone(), env_filter: filter, ring: reg.snapshot.ring.clone() });
    publish_snapshot(&self.inner, &mut reg, snapshot);
  }
  pub fn level_filter(&self) -> Option<LogLevelFilter> {
    self.snapshot().env_filter.clone()
  }
  pub fn update_exporter_config(&self, id: u64, f: impl FnOnce(&mut ExporterConfig)) -> bool {
    let mut reg = write(&self.inner.reg);
    let Some(idx) = reg.snapshot.exporters.iter().position(|e| e.id == id) else {
      return false;
    };
    let mut exporters = reg.snapshot.exporters.clone();
    let slot = &exporters[idx];
    let mut cfg = slot.cfg.clone();
    f(&mut cfg);
    exporters[idx] = Arc::new(Entry { id: slot.id, exp: Arc::clone(&slot.exp), cfg, state: Arc::clone(&slot.state) });
    let snapshot = Arc::new(DispatchSnapshot { exporters, env_filter: reg.snapshot.env_filter.clone(), ring: reg.snapshot.ring.clone() });
    publish_snapshot(&self.inner, &mut reg, snapshot);
    true
  }
  pub fn set_buffer_size(&self, capacity: usize) {
    let mut reg = write(&self.inner.reg);
    let current_cap = reg.snapshot.ring.as_ref().map_or(0, |r| r.capacity);
    if current_cap == capacity {
      return;
    }
    let ring = (capacity > 0).then(|| {
      let next = RingBuffer::new(capacity);
      if let Some(old) = &reg.snapshot.ring {
        let existing = old.collect_sorted();
        let skip = existing.len().saturating_sub(capacity);
        for msg in existing.into_iter().skip(skip) {
          next.push(msg);
        }
      }
      Arc::new(next)
    });
    let snapshot = Arc::new(DispatchSnapshot { exporters: reg.snapshot.exporters.clone(), env_filter: reg.snapshot.env_filter.clone(), ring });
    publish_snapshot(&self.inner, &mut reg, snapshot);
  }
  pub fn buffer_snapshot(&self) -> Vec<Message> {
    let snap = self.snapshot();
    snap.ring.as_ref().map_or_else(Vec::new, |r| r.snapshot())
  }
  pub fn flush(&self) {
    let snap = self.snapshot();
    for e in &snap.exporters {
      e.exp.flush();
    }
  }
  pub fn logger(&self, name: impl Into<String>) -> Logger {
    let name = name.into();
    let shared_name = Arc::from(name.as_str());
    Logger { name, level: None, bindings: Arc::clone(&self.inner.empty_bindings), shared_name, service: self.clone() }
  }
  pub fn is_enabled(&self, level: u8, name: &str, level_override: Option<u8>) -> bool {
    if level == LoggerLevel::Off.as_u8() {
      return false;
    }
    if level_override.is_none() {
      let fast = self.inner.fast_level.load(Ordering::Acquire);
      if fast != FAST_DYNAMIC {
        let eff = fast as u8;
        return eff != LoggerLevel::Off.as_u8() && level <= eff;
      }
    }
    let snap = self.snapshot();
    let fb = snap.env_filter.as_ref().and_then(|f| f.effective_level(name)).or(level_override);
    if snap.exporters.is_empty() {
      if snap.ring.is_none() {
        return false;
      }
      let eff = fb.unwrap_or(LoggerLevel::Info.as_u8());
      eff != LoggerLevel::Off.as_u8() && level <= eff
    } else {
      snap.exporters.iter().any(|e| {
        let t = e.cfg.effective_level(name, fb);
        t != LoggerLevel::Off.as_u8() && level <= t
      })
    }
  }
  fn dispatch(&self, meta: (LoggerType, u8, bool), name: &str, shared_name: &Arc<str>, level_override: Option<u8>, args: Vec<LogValue>, make_bindings: &mut dyn FnMut() -> BindingsArc) {
    let (kind, level, is_report) = meta;
    if level == LoggerLevel::Off.as_u8() {
      return;
    }
    if level_override.is_none() {
      let fast = self.inner.fast_level.load(Ordering::Acquire);
      if fast != FAST_DYNAMIC {
        let eff = fast as u8;
        if eff == LoggerLevel::Off.as_u8() || level > eff {
          return;
        }
      }
    }
    let snap = self.snapshot();
    if snap.exporters.is_empty() && snap.ring.is_none() {
      return;
    }
    let fb = snap.env_filter.as_ref().and_then(|f| f.effective_level(name)).or(level_override);
    let (mut args, mut msg, mut failures) = (Some(args), None::<Arc<Message>>, Vec::new());
    let mut make_msg = || {
      let msg_name = if shared_name.as_ref() == name { Arc::clone(shared_name) } else { Arc::from(name) };
      Arc::new(Message {
        sn: self.inner.seq.fetch_add(1, Ordering::Relaxed) + 1,
        ts: cordis_core::now_epoch_ms(),
        name: msg_name,
        kind,
        level,
        args: args.take().unwrap_or_default(),
        bindings: make_bindings(),
      })
    };
    for e in &snap.exporters {
      let target = e.cfg.effective_level(name, fb);
      if target == LoggerLevel::Off.as_u8() || target < level {
        continue;
      }
      let m = msg.get_or_insert_with(&mut make_msg);
      match e.exp.export_with_config(m, &e.cfg) {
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
    if snap.exporters.is_empty() && snap.ring.is_some() {
      let eff = fb.unwrap_or(LoggerLevel::Info.as_u8());
      if eff != LoggerLevel::Off.as_u8() && eff >= level {
        let _ = msg.get_or_insert_with(&mut make_msg);
      }
    }
    if let Some(m) = msg
      && let Some(ring) = &snap.ring
    {
      ring.push(m);
    }
    for err in failures {
      self.dispatch((LoggerType::Error, 0, true), &self.inner.logger_name, &self.inner.logger_name, None, vec![LogValue::String(err)], &mut || Arc::clone(&self.inner.empty_bindings));
    }
  }
}

impl cordis_core::Service for LoggerService {
  const NAME: &'static str = "std:logger";
  type Metadata = ();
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
      pub fn $m(&self, args: Vec<LogValue>) {
        self.log(LoggerType::$kind, $lvl, args);
      }
      pub fn $mf<K: Into<String>>(&self, args: Vec<LogValue>, fields: impl IntoIterator<Item = (K, LogValue)>) {
        self.log_with_fields(LoggerType::$kind, $lvl, args, fields);
      }
    )+
  };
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
  fn bind_fields<I: IntoIterator<Item = (K, LogValue)>, K: Into<String>>(&self, extra: Option<I>) -> BindingsArc {
    let mut iter = extra.into_iter().flatten();
    let Some((k, v)) = iter.next() else { return Arc::clone(&self.bindings) };
    let mut map = (*self.bindings).clone();
    map.insert(k.into(), v);
    map.extend(iter.map(|(k, v)| (k.into(), v)));
    Arc::new(map)
  }
  fn dispatch_inner<I: IntoIterator<Item = (K, LogValue)>, K: Into<String>>(&self, kind: LoggerType, level: u8, args: Vec<LogValue>, fields: Option<I>) {
    let mut fields = fields;
    self.service.dispatch((kind, level, false), &self.name, &self.shared_name, self.level, args, &mut || self.bind_fields(fields.take()));
  }
  pub fn log(&self, kind: LoggerType, level: u8, args: Vec<LogValue>) {
    self.dispatch_inner(kind, level, args, None::<std::iter::Empty<(String, LogValue)>>);
  }
  pub fn log_with_fields<K: Into<String>>(&self, kind: LoggerType, level: u8, args: Vec<LogValue>, fields: impl IntoIterator<Item = (K, LogValue)>) {
    self.dispatch_inner(kind, level, args, Some(fields));
  }
  impl_logger_levels!(
    error, error_fields => Error, 0;
    warn, warn_fields => Warn, 1;
    info, info_fields => Info, 2;
    debug, debug_fields => Debug, 3;
    trace, trace_fields => Trace, 4;
  );
}

fn needs_log_escape(c: char) -> bool {
  (c.is_control() && c != '\t') || matches!(c, '\u{0085}' | '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{2028}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

fn push_sanitized(out: &mut impl fmt::Write, input: &str) {
  if input.bytes().all(|b| (0x20..0x7f).contains(&b) || b == b'\t') {
    let _ = out.write_str(input);
    return;
  }
  let mut clean_start = 0;
  for (idx, ch) in input.char_indices() {
    if !needs_log_escape(ch) {
      continue;
    }
    if idx > clean_start {
      let _ = out.write_str(&input[clean_start..idx]);
    }
    let _ = match ch {
      '\n' => out.write_str("\\n"),
      '\r' => out.write_str("\\r"),
      '\x1b' => out.write_str("\\x1b"),
      c => write!(out, "\\u{{{:04x}}}", c as u32),
    };
    clean_start = idx + ch.len_utf8();
  }
  if clean_start < input.len() {
    let _ = out.write_str(&input[clean_start..]);
  }
}

fn write_log_value(out: &mut impl fmt::Write, val: &LogValue) {
  match val {
    LogValue::String(s) => push_sanitized(out, s),
    scalar => {
      let _ = write!(out, "{scalar}");
    }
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
    write_log_value(out, arg);
  }
  for (k, v) in msg.bindings.as_ref() {
    let _ = out.write_char(' ');
    push_sanitized(out, k);
    let _ = out.write_char('=');
    write_log_value(out, v);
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

fn encode_record_into(format: OutputFormat, msg: &Message, buf: &mut Vec<u8>) -> Result<(), String> {
  buf.clear();
  match format {
    OutputFormat::Pretty => {
      write_pretty(&mut Utf8Buf(buf), msg);
      buf.push(b'\n');
      Ok(())
    }
    #[cfg(feature = "json")]
    OutputFormat::Json => {
      if msg.args.iter().chain(msg.bindings.values()).any(|v| matches!(v, LogValue::Float(f) if !f.is_finite())) {
        return Err("cannot serialize non-finite float to JSON".to_owned());
      }
      if let Err(err) = serde_json::to_writer(&mut *buf, msg) {
        buf.clear();
        return Err(err.to_string());
      }
      buf.push(b'\n');
      Ok(())
    }
    #[cfg(not(feature = "json"))]
    OutputFormat::Json => Err("json output format requires the `json` feature".to_owned()),
    OutputFormat::Postcard => {
      buf.extend_from_slice(&[0u8; 4]);
      let out = std::mem::take(buf);
      *buf = postcard::to_extend(msg, out).map_err(|e| e.to_string())?;
      let len = u32::try_from(buf.len() - 4).map_err(|_| "postcard frame > u32".to_owned())?;
      buf[..4].copy_from_slice(&len.to_be_bytes());
      Ok(())
    }
  }
}

fn with_encoded_record<R>(format: OutputFormat, msg: &Message, f: impl FnOnce(Result<&[u8], String>) -> R) -> R {
  const MAX_RETAINED_SCRATCH: usize = 64 * 1024;
  thread_local! {
    static SCRATCH: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
  }
  SCRATCH.with(|cell| {
    if let Ok(mut buf) = cell.try_borrow_mut() {
      let out = match encode_record_into(format, msg, &mut buf) {
        Ok(()) => f(Ok(&buf)),
        Err(err) => f(Err(err)),
      };
      if buf.capacity() > MAX_RETAINED_SCRATCH {
        buf.clear();
        buf.shrink_to(4096);
      }
      out
    } else {
      let mut buf = Vec::new();
      match encode_record_into(format, msg, &mut buf) {
        Ok(()) => f(Ok(&buf)),
        Err(err) => f(Err(err)),
      }
    }
  })
}

#[cfg(not(target_arch = "wasm32"))]
mod native_exporters {
  use std::fs::{self, File, OpenOptions};
  use std::io::{self, BufWriter, Write};
  use std::path::{Path, PathBuf};
  use std::sync::{Arc, Mutex};

  use crate::{ErrorSlot, Exporter, ExporterConfig, Message, OutputFormat, RotationPolicy, lock, with_encoded_record};

  const DAY_SECS: u64 = 86_400;
  const DAY_MS: u64 = DAY_SECS * 1_000;

  #[cfg(unix)]
  const O_NOFOLLOW: i32 = if cfg!(any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly")) {
    0x0100
  } else if cfg!(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm"))) {
    0o0100000
  } else {
    0o0400000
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

  fn ensure_parent_nofollow(path: &Path) -> io::Result<PathBuf> {
    let Some(file_name) = path.file_name() else {
      return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("invalid log file name {}", path.display())));
    };
    let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) else {
      return Ok(path.to_path_buf());
    };
    let mut missing = Vec::new();
    let mut ancestor = parent;
    loop {
      match fs::symlink_metadata(ancestor) {
        Ok(_) => break,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
          let Some(name) = ancestor.file_name() else {
            break;
          };
          missing.push(name);
          match ancestor.parent().filter(|p| !p.as_os_str().is_empty()) {
            Some(p) => ancestor = p,
            None => {
              ancestor = Path::new(".");
              break;
            }
          }
        }
        Err(e) => return Err(e),
      }
    }
    let mut cur = fs::canonicalize(ancestor)?;
    if !fs::symlink_metadata(&cur)?.is_dir() {
      return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("log parent {} is not a directory", cur.display())));
    }
    for comp in missing.into_iter().rev() {
      cur.push(comp);
      match fs::create_dir(&cur) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
          let m = fs::symlink_metadata(&cur)?;
          if m.file_type().is_symlink() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("symlinked log directory {}", cur.display())));
          }
          if !m.is_dir() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("log parent {} is not a directory", cur.display())));
          }
        }
        Err(e) => return Err(e),
      }
    }
    Ok(cur.join(file_name))
  }

  fn open_resolved_log_file_nofollow(resolved: &Path) -> io::Result<(BufWriter<File>, u64, Option<u64>)> {
    if matches!(fs::symlink_metadata(resolved), Ok(m) if m.file_type().is_symlink()) {
      return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("symlinked log file {}", resolved.display())));
    }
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
    let file = opts.open(resolved).map_err(|e| {
      if matches!(fs::symlink_metadata(resolved), Ok(m) if m.file_type().is_symlink()) { io::Error::new(io::ErrorKind::InvalidInput, format!("symlinked log file {}", resolved.display())) } else { e }
    })?;
    let meta = file.metadata()?;
    if !meta.is_file() {
      return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("log path {} is not a regular file", resolved.display())));
    }
    let size = meta.len();
    let mtime_day = if size > 0 { meta.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs() / DAY_SECS) } else { None };
    Ok((BufWriter::new(file), size, mtime_day))
  }

  fn open_log_file_nofollow(path: &Path) -> io::Result<(BufWriter<File>, u64, Option<u64>)> {
    let resolved = ensure_parent_nofollow(path)?;
    open_resolved_log_file_nofollow(&resolved)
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
    file: Option<BufWriter<File>>,
    size: u64,
    day: Option<u64>,
    last_archive_day: Option<u64>,
    seq: u64,
  }
  impl FileState {
    fn day_crossed(&mut self, msg_day: u64) -> bool {
      if self.day.is_some_and(|cur| msg_day > cur && self.size > 0) {
        return true;
      }
      if self.day.is_none_or(|cur| msg_day > cur) {
        self.day = Some(msg_day);
      }
      false
    }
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
    fn rotate(&mut self, path: &Path, archive_day: u64, next_day: u64) -> io::Result<PathBuf> {
      if let Some(f) = self.file.as_mut() {
        f.flush()?;
      }
      self.file = None;
      let resolved = ensure_parent_nofollow(path)?;
      match fs::symlink_metadata(&resolved) {
        Ok(m) if m.file_type().is_symlink() => return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("symlinked log file {}", resolved.display()))),
        Ok(_) => {
          let archive_path = self.next_archive_path(&resolved, archive_day)?;
          fs::rename(&resolved, &archive_path)?;
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
      }
      let (file, size, _) = open_resolved_log_file_nofollow(&resolved)?;
      self.file = Some(file);
      self.size = size;
      self.day = Some(next_day);
      Ok(resolved)
    }
  }

  pub struct FileExporter {
    path: PathBuf,
    config: ExporterConfig,
    rotation: RotationPolicy,
    max_files: Option<usize>,
    state: Mutex<FileState>,
    prune_lock: Mutex<()>,
    last_error: ErrorSlot,
  }
  impl FileExporter {
    pub fn new(config: FileExporterConfig) -> io::Result<Self> {
      if matches!(config.rotation, RotationPolicy::Size(0) | RotationPolicy::DailyOrSize(0)) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "rotation size must be greater than 0"));
      }
      if config.max_files == Some(0) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "max_files must be greater than 0"));
      }
      let (file, size, mtime_day) = open_log_file_nofollow(&config.path)?;
      Ok(Self {
        path: config.path,
        config: config.exporter,
        rotation: config.rotation,
        max_files: config.max_files,
        state: Mutex::new(FileState { file: Some(file), size, day: mtime_day, last_archive_day: None, seq: 0 }),
        prune_lock: Mutex::new(()),
        last_error: ErrorSlot::default(),
      })
    }
    pub fn last_error(&self) -> Option<String> {
      self.last_error.get()
    }
    fn write_record(&self, msg: &Message, format: OutputFormat) -> Result<(), String> {
      let mut prune_target = None;
      let write_res = with_encoded_record(format, msg, |encoded| {
        let bytes = encoded?;
        let (rec_len, msg_day) = (bytes.len() as u64, msg.ts / DAY_MS);
        let mut g = lock(&self.state);
        let cur_size = g.size;
        let size_exceeded = |limit| cur_size > 0 && cur_size.saturating_add(rec_len) > limit;
        let rotate = match self.rotation {
          RotationPolicy::None => false,
          RotationPolicy::Daily => g.day_crossed(msg_day),
          RotationPolicy::Size(limit) => size_exceeded(limit),
          RotationPolicy::DailyOrSize(limit) => g.day_crossed(msg_day) || size_exceeded(limit),
        };
        if rotate {
          let archive_day = g.day.unwrap_or(msg_day);
          let resolved = g.rotate(&self.path, archive_day, msg_day).map_err(|e| e.to_string())?;
          if let Some(limit) = self.max_files {
            prune_target = Some((resolved, limit));
          }
        }
        let state = &mut *g;
        let file = match state.file.as_mut() {
          Some(f) => f,
          None => {
            let (f, size, mtime_day) = open_log_file_nofollow(&self.path).map_err(|e| e.to_string())?;
            state.size = size;
            if state.day.is_none() {
              state.day = mtime_day;
            }
            state.file.insert(f)
          }
        };
        if let Err(err) = file.write_all(bytes) {
          let _ = file.flush();
          return Err(err.to_string());
        }
        state.size = state.size.saturating_add(rec_len);
        Ok(())
      });
      let res = write_res.and_then(|()| {
        if let Some((resolved, limit)) = prune_target {
          let _prune_guard = lock(&self.prune_lock);
          prune_archives(&resolved, limit).map_err(|e| e.to_string())?;
        }
        Ok(())
      });
      self.last_error.record(&res);
      res
    }
  }
  impl Exporter for FileExporter {
    fn config(&self) -> ExporterConfig {
      self.config.clone()
    }
    fn export(&self, msg: &Message) -> Result<(), String> {
      self.write_record(msg, self.config.format)
    }
    fn export_with_config(&self, msg: &Arc<Message>, config: &ExporterConfig) -> Result<(), String> {
      self.write_record(msg, config.format)
    }
    fn flush(&self) {
      if let Some(f) = lock(&self.state).file.as_mut()
        && let Err(err) = f.flush()
      {
        self.last_error.set(err.to_string());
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
  sink: Mutex<native_exporters::ConsoleSink>,
  #[cfg(not(target_arch = "wasm32"))]
  last_error: ErrorSlot,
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
      sink: Mutex::new(native_exporters::ConsoleSink::stdio()),
      #[cfg(not(target_arch = "wasm32"))]
      last_error: ErrorSlot::default(),
    }
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub fn with_writer<W: std::io::Write + Send + 'static>(config: ExporterConfig, writer: W) -> Self {
    Self { config, sink: Mutex::new(native_exporters::ConsoleSink::custom(writer)), last_error: ErrorSlot::default() }
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub fn last_error(&self) -> Option<String> {
    self.last_error.get()
  }
  fn write_record(&self, msg: &Message, format: OutputFormat) -> Result<(), String> {
    #[cfg(not(target_arch = "wasm32"))]
    {
      let to_stderr = matches!(msg.kind, LoggerType::Error | LoggerType::Warn);
      let res = with_encoded_record(format, msg, |encoded| {
        let bytes = encoded?;
        lock(&self.sink).write_bytes(bytes, to_stderr)
      });
      self.last_error.record(&res);
      res
    }
    #[cfg(target_arch = "wasm32")]
    {
      with_encoded_record(format, msg, |encoded| encoded.map(|_| ()))
    }
  }
}
impl Exporter for ConsoleExporter {
  fn config(&self) -> ExporterConfig {
    self.config.clone()
  }
  fn export(&self, msg: &Message) -> Result<(), String> {
    self.write_record(msg, self.config.format)
  }
  fn export_with_config(&self, msg: &Arc<Message>, config: &ExporterConfig) -> Result<(), String> {
    self.write_record(msg, config.format)
  }
  fn flush(&self) {
    #[cfg(not(target_arch = "wasm32"))]
    if let Err(err) = lock(&self.sink).flush() {
      self.last_error.set(err);
    }
  }
}
#[cfg(not(target_arch = "wasm32"))]
impl Drop for ConsoleExporter {
  fn drop(&mut self) {
    self.flush();
  }
}

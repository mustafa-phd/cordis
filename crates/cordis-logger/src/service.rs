#[cfg(not(target_arch = "wasm32"))]
use std::cell::Cell;
use std::collections::BTreeMap;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::atomic::{AtomicBool, AtomicUsize};
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use arc_swap::{ArcSwap, Guard};
use cordis_core::lock::lock;

use crate::level::{LogLevelFilter, LoggerLevel, LoggerType, PrefixMap, env_filter, level_allows};
use crate::message::{Bindings, BindingsArc, LogValue, Message};
use crate::sink::{ConsoleExporter, Exporter, ExporterConfig};

#[repr(align(128))]
struct CachePadded<T>(T);

#[cfg(not(target_arch = "wasm32"))]
const OK_SHARDS: usize = 32;
#[cfg(target_arch = "wasm32")]
const OK_SHARDS: usize = 1;

#[cfg(not(target_arch = "wasm32"))]
static SHARD_OVERFLOW: AtomicBool = AtomicBool::new(false);

#[cfg(not(target_arch = "wasm32"))]
thread_local! {
  static MSG_POOL: Cell<Option<Arc<Message>>> = const { Cell::new(None) };
}

#[inline]
fn alloc_message(meta: (u64, u64, LoggerType, u8), name: &str, shared_name: &Arc<str>, args: Vec<LogValue>, bindings: Bindings) -> Arc<Message> {
  let (sn, ts, kind, level) = meta;
  #[cfg(not(target_arch = "wasm32"))]
  if let Some(mut pooled) = MSG_POOL.with(Cell::take)
    && let Some(m) = Arc::get_mut(&mut pooled)
  {
    m.sn = sn;
    m.ts = ts;
    if m.name.as_ref() != name {
      m.name = if shared_name.as_ref() == name { Arc::clone(shared_name) } else { Arc::from(name) };
    }
    m.kind = kind;
    m.level = level;
    m.args = args;
    m.bindings = bindings;
    return pooled;
  }
  let msg_name = if shared_name.as_ref() == name { Arc::clone(shared_name) } else { Arc::from(name) };
  Arc::new(Message { sn, ts, name: msg_name, kind, level, args, bindings })
}

#[cfg(not(target_arch = "wasm32"))]
#[inline]
fn recycle_message(mut msg: Arc<Message>) {
  if let Some(m) = Arc::get_mut(&mut msg) {
    m.args.clear();
    if m.args.capacity() > 16 {
      m.args = Vec::new();
    }
    m.bindings = Bindings::default();
    let _ = MSG_POOL.with(|cell| cell.replace(Some(msg)));
  }
}
#[cfg(target_arch = "wasm32")]
#[inline]
fn recycle_message(_msg: Arc<Message>) {}

#[cfg(not(target_arch = "wasm32"))]
#[inline]
fn ok_shard_index() -> usize {
  static NEXT_SHARD: AtomicUsize = AtomicUsize::new(0);
  thread_local! {
    static SHARD: Cell<usize> = const { Cell::new(usize::MAX) };
  }
  SHARD.with(|cell| {
    let idx = cell.get();
    if idx != usize::MAX {
      return idx;
    }
    let raw = NEXT_SHARD.fetch_add(1, Ordering::Relaxed);
    if raw >= OK_SHARDS {
      SHARD_OVERFLOW.store(true, Ordering::Release);
    }
    let assigned = raw & (OK_SHARDS - 1);
    cell.set(assigned);
    assigned
  })
}
#[cfg(target_arch = "wasm32")]
#[inline]
fn ok_shard_index() -> usize {
  0
}

struct ExporterStatus {
  ok_shards: [CachePadded<AtomicU64>; OK_SHARDS],
  reported_err: CachePadded<AtomicU64>,
}
impl ExporterStatus {
  fn new() -> Self {
    Self { ok_shards: std::array::from_fn(|_| CachePadded(AtomicU64::new(0))), reported_err: CachePadded(AtomicU64::new(0)) }
  }
  #[inline]
  fn record_ok(&self, sn: u64) {
    let shard = &self.ok_shards[ok_shard_index()].0;
    #[cfg(not(target_arch = "wasm32"))]
    if !SHARD_OVERFLOW.load(Ordering::Relaxed) {
      if shard.load(Ordering::Relaxed) < sn {
        shard.store(sn, Ordering::Release);
      }
      return;
    }
    #[cfg(target_arch = "wasm32")]
    if shard.load(Ordering::Relaxed) < sn {
      shard.store(sn, Ordering::Release);
    }
    #[cfg(not(target_arch = "wasm32"))]
    shard.fetch_max(sn, Ordering::Release);
  }
  #[cold]
  fn should_report_err(&self, sn: u64) -> bool {
    self
      .reported_err
      .0
      .try_update(Ordering::AcqRel, Ordering::Acquire, |r| {
        let ok = self.ok_shards.iter().fold(0u64, |acc, s| acc.max(s.0.load(Ordering::Acquire)));
        (r == 0 || (r < ok && ok < sn)).then_some(sn)
      })
      .is_ok()
  }
}

#[derive(Clone)]
enum LevelRule {
  Fallback,
  Static(u8),
  Compiled { default: Option<u8>, targets: PrefixMap },
}
fn classify_levels(cfg: &ExporterConfig, env_filter: Option<&LogLevelFilter>) -> LevelRule {
  match cfg.levels.as_ref().filter(|m| !m.is_empty()) {
    None => match env_filter {
      Some(f) if !f.has_targets() => f.default_level().map_or(LevelRule::Fallback, LevelRule::Static),
      _ => LevelRule::Fallback,
    },
    Some(m) if m.len() == 1 => m.get("default").copied().map_or_else(|| LevelRule::Compiled { default: None, targets: PrefixMap::from_hash_map(m, true) }, LevelRule::Static),
    Some(m) => LevelRule::Compiled { default: m.get("default").copied(), targets: PrefixMap::from_hash_map(m, true) },
  }
}

type Entry = (u64, Arc<dyn Exporter>, ExporterConfig, LevelRule, Arc<ExporterStatus>);
type RegistryMeta = (u64, Option<u64>);

const fn max_non_off(a: u8, b: u8) -> u8 {
  if a == u8::MAX {
    b
  } else if b == u8::MAX || a >= b {
    a
  } else {
    b
  }
}

#[derive(Clone)]
struct DispatchSnapshot {
  exporters: Vec<Entry>,
  env_filter: Option<LogLevelFilter>,
}
impl DispatchSnapshot {
  #[inline]
  fn fallback(&self, name: &str, level_override: Option<u8>) -> Option<u8> {
    self.env_filter.as_ref().and_then(|f| f.effective_level(name)).or(level_override)
  }
  #[inline]
  fn entry_allows(&self, entry: &Entry, name: &str, level: u8, level_override: Option<u8>, fb_cache: &mut Option<Option<u8>>) -> bool {
    let limit = match &entry.3 {
      LevelRule::Static(l) => *l,
      LevelRule::Fallback => fb_cache.get_or_insert_with(|| self.fallback(name, level_override)).unwrap_or(LoggerLevel::Info.as_u8()),
      LevelRule::Compiled { default, targets } => {
        targets.lookup_prefix(name).or(*default).or_else(|| *fb_cache.get_or_insert_with(|| self.fallback(name, level_override))).unwrap_or(LoggerLevel::Info.as_u8())
      }
    };
    level_allows(limit, level)
  }
}
fn compute_max_level(snap: &DispatchSnapshot) -> u8 {
  if snap.exporters.is_empty() {
    return u8::MAX;
  }
  let info = LoggerLevel::Info.as_u8();
  let env_max = snap.env_filter.as_ref().map_or(info, |f| f.targets().fold(f.default_level().unwrap_or(info), |m, (_, l)| max_non_off(m, l)));
  snap.exporters.iter().fold(u8::MAX, |max_lvl, (_, _, cfg, rule, _)| match rule {
    LevelRule::Static(l) => max_non_off(max_lvl, *l),
    LevelRule::Fallback => max_non_off(max_lvl, env_max),
    LevelRule::Compiled { .. } => cfg.levels.as_ref().map_or(max_lvl, |map| {
      let m = map.values().fold(max_lvl, |acc, &l| max_non_off(acc, l));
      if map.contains_key("default") { m } else { max_non_off(m, env_max) }
    }),
  })
}

struct ServiceInner {
  max_level_plus_one: CachePadded<AtomicU8>,
  snapshot: CachePadded<ArcSwap<DispatchSnapshot>>,
  seq: CachePadded<AtomicU64>,
  reg: Mutex<RegistryMeta>,
  empty_bindings: BindingsArc,
  logger_name: Arc<str>,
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
    let cfg = ExporterConfig::default();
    let rule = classify_levels(&cfg, env_filter.as_ref());
    let snap = Arc::new(DispatchSnapshot { exporters: vec![(1, Arc::new(ConsoleExporter::new()), cfg, rule, Arc::new(ExporterStatus::new()))], env_filter });
    let max_lvl = compute_max_level(&snap);
    let inner = ServiceInner {
      max_level_plus_one: CachePadded(AtomicU8::new(max_lvl.wrapping_add(1))),
      snapshot: CachePadded(ArcSwap::new(snap)),
      seq: CachePadded(AtomicU64::new(0)),
      reg: Mutex::new((1, Some(1))),
      empty_bindings: Arc::default(),
      logger_name: Arc::from("logger"),
    };
    Self { inner: Arc::new(inner) }
  }
  #[inline]
  fn snapshot(&self) -> Guard<Arc<DispatchSnapshot>> {
    self.inner.snapshot.0.load()
  }
  fn update_snapshot<R>(&self, f: impl FnOnce(&mut RegistryMeta, &mut DispatchSnapshot) -> Option<R>) -> Option<R> {
    let mut reg = lock(&self.inner.reg);
    let mut next = (**self.inner.snapshot.0.load()).clone();
    let out = f(&mut reg, &mut next)?;
    let max_lvl = compute_max_level(&next);
    self.inner.snapshot.0.store(Arc::new(next));
    self.inner.max_level_plus_one.0.store(max_lvl.wrapping_add(1), Ordering::Release);
    Some(out)
  }
  #[inline]
  fn maybe_enabled(&self, level: u8, level_override: Option<u8>) -> bool {
    let ceiling_p1 = self.inner.max_level_plus_one.0.load(Ordering::Relaxed);
    if ceiling_p1 == 0 {
      return false;
    }
    if level < ceiling_p1 {
      return true;
    }
    match level_override {
      Some(ov) => level_allows(ov, level),
      None => false,
    }
  }
  pub fn console_exporter_id(&self) -> Option<u64> {
    lock(&self.inner.reg).1
  }
  pub fn register_exporter(&self, exp: Arc<dyn Exporter>) -> u64 {
    let cfg = exp.config();
    self
      .update_snapshot(|reg, next| {
        let rule = classify_levels(&cfg, next.env_filter.as_ref());
        reg.0 += 1;
        next.exporters.push((reg.0, exp, cfg, rule, Arc::new(ExporterStatus::new())));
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
      let env_ref = next.env_filter.as_ref();
      for entry in &mut next.exporters {
        entry.3 = classify_levels(&entry.2, env_ref);
      }
      Some(())
    });
  }
  pub fn level_filter(&self) -> Option<LogLevelFilter> {
    self.snapshot().env_filter.clone()
  }
  pub fn flush(&self) {
    self.inner.snapshot.0.load_full().exporters.iter().for_each(|e| e.1.flush());
  }
  pub fn logger(&self, name: impl Into<String>) -> Logger {
    let name = name.into();
    let shared_name = Arc::from(name.as_str());
    let bindings = Arc::clone(&self.inner.empty_bindings);
    Logger { name, level: None, bindings, shared_name, service: self.clone() }
  }
  #[inline]
  pub fn is_enabled(&self, level: u8, name: &str, level_override: Option<u8>) -> bool {
    if !self.maybe_enabled(level, level_override) {
      return false;
    }
    let snap = self.snapshot();
    let mut fb_cache = None;
    snap.exporters.iter().any(|e| snap.entry_allows(e, name, level, level_override, &mut fb_cache))
  }
  #[inline]
  fn dispatch_checked<F: FnOnce() -> Bindings>(&self, meta: (LoggerType, u8, bool), name: &str, shared_name: &Arc<str>, level_override: Option<u8>, args: Vec<LogValue>, make_bindings: F) {
    let (kind, level, is_report) = meta;
    let snap = self.snapshot();
    let exporters = snap.exporters.as_slice();
    if exporters.is_empty() {
      return;
    }
    if let [entry] = exporters {
      let mut fb_cache = None;
      if !snap.entry_allows(entry, name, level, level_override, &mut fb_cache) {
        return;
      }
      let sn = self.inner.seq.0.fetch_add(1, Ordering::Relaxed) + 1;
      let msg = alloc_message((sn, cordis_core::now_epoch_ms(), kind, level), name, shared_name, args, make_bindings());
      let err = match entry.1.export_with_config(&msg, &entry.2) {
        Ok(()) if !is_report => {
          entry.4.record_ok(msg.sn);
          None
        }
        Err(err) if !is_report && entry.4.should_report_err(msg.sn) => Some(err),
        _ => None,
      };
      recycle_message(msg);
      drop(snap);
      if let Some(err) = err {
        self.report_failures(vec![err]);
      }
      return;
    }
    let (mut fb_cache, mut args, mut make_bindings, mut msg, mut failures) = (None, Some(args), Some(make_bindings), None::<Arc<Message>>, Vec::new());
    let mut mk = || {
      let sn = self.inner.seq.0.fetch_add(1, Ordering::Relaxed) + 1;
      let bindings = make_bindings.take().map_or_else(Bindings::default, |f| f());
      alloc_message((sn, cordis_core::now_epoch_ms(), kind, level), name, shared_name, args.take().unwrap_or_default(), bindings)
    };
    for entry in exporters {
      if !snap.entry_allows(entry, name, level, level_override, &mut fb_cache) {
        continue;
      }
      let (_, exp, cfg, _, st) = entry;
      let m = msg.get_or_insert_with(&mut mk);
      match exp.export_with_config(m, cfg) {
        Ok(()) if !is_report => st.record_ok(m.sn),
        Err(err) if !is_report && st.should_report_err(m.sn) => failures.push(err),
        _ => {}
      }
    }
    if let Some(m) = msg {
      recycle_message(m);
    }
    drop(snap);
    if !failures.is_empty() {
      self.report_failures(failures);
    }
  }
  #[cold]
  fn report_failures(&self, failures: Vec<String>) {
    if !self.maybe_enabled(0, None) {
      return;
    }
    for err in failures {
      self.dispatch_checked((LoggerType::Error, 0, true), &self.inner.logger_name, &self.inner.logger_name, None, vec![LogValue::String(err)], Bindings::default);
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
  for (k, v) in iter {
    map.insert(k.into(), v);
  }
  Arc::new(map)
}

#[derive(Clone)]
pub struct Logger {
  pub name: String,
  pub level: Option<u8>,
  bindings: BindingsArc,
  shared_name: Arc<str>,
  service: LoggerService,
}
macro_rules! impl_logger_levels {
  ($($m:ident, $mf:ident => $kind:ident, $lvl:expr);+ $(;)?) => {
    $(
      #[inline]
      pub fn $m(&self, args: Vec<LogValue>) { self.log(LoggerType::$kind, $lvl, args); }
      #[inline]
      pub fn $mf<K: Into<String>>(&self, args: Vec<LogValue>, fields: impl IntoIterator<Item = (K, LogValue)>) { self.log_with_fields(LoggerType::$kind, $lvl, args, fields); }
    )+
  };
}
impl Logger {
  pub fn bindings(&self) -> &BTreeMap<String, LogValue> {
    &self.bindings
  }
  pub fn child<K: Into<String>>(&self, extra: impl IntoIterator<Item = (K, LogValue)>) -> Self {
    let bindings = merge_bindings(&self.bindings, extra);
    Self { name: self.name.clone(), level: self.level, bindings, shared_name: Arc::clone(&self.shared_name), service: self.service.clone() }
  }
  #[inline]
  pub fn is_enabled(&self, level: u8) -> bool {
    self.service.is_enabled(level, &self.name, self.level)
  }
  pub fn flush(&self) {
    self.service.flush();
  }
  #[inline]
  pub fn log(&self, kind: LoggerType, level: u8, args: Vec<LogValue>) {
    if !self.service.maybe_enabled(level, self.level) {
      return;
    }
    self.log_enabled(kind, level, args);
  }
  #[inline(never)]
  fn log_enabled(&self, kind: LoggerType, level: u8, args: Vec<LogValue>) {
    self.service.dispatch_checked((kind, level, false), &self.name, &self.shared_name, self.level, args, || {
      if self.bindings.is_empty() { Bindings::default() } else { Bindings::from_parent(Arc::clone(&self.bindings)) }
    });
  }
  #[inline]
  pub fn log_with_fields<K: Into<String>>(&self, kind: LoggerType, level: u8, args: Vec<LogValue>, fields: impl IntoIterator<Item = (K, LogValue)>) {
    if !self.service.maybe_enabled(level, self.level) {
      return;
    }
    self.log_with_fields_enabled(kind, level, args, fields);
  }
  #[inline(never)]
  fn log_with_fields_enabled<K: Into<String>>(&self, kind: LoggerType, level: u8, args: Vec<LogValue>, fields: impl IntoIterator<Item = (K, LogValue)>) {
    self.service.dispatch_checked((kind, level, false), &self.name, &self.shared_name, self.level, args, || {
      let parent = (!self.bindings.is_empty()).then(|| Arc::clone(&self.bindings));
      Bindings::with_overlay(parent, fields)
    });
  }
  impl_logger_levels!(error, error_fields => Error, 0; warn, warn_fields => Warn, 1; info, info_fields => Info, 2; debug, debug_fields => Debug, 3; trace, trace_fields => Trace, 4);
}

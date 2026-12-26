#[cfg(not(target_arch = "wasm32"))]
use std::cell::Cell;
use std::collections::BTreeMap;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use arc_swap::{ArcSwap, Guard};
use cordis_core::lock::lock;

use crate::level::{LogLevelFilter, LoggerLevel, LoggerType, PrefixMap, env_filter, level_allows};
use crate::message::{Bindings, BindingsArc, FlatBindingsArc, LogValue, Message};
use crate::sink::{ConsoleExporter, Exporter, ExporterConfig};

#[repr(align(64))]
struct CachePadded<T>(T);

#[cfg(not(target_arch = "wasm32"))]
const OK_SHARDS: usize = 32;
#[cfg(target_arch = "wasm32")]
const OK_SHARDS: usize = 1;
#[cfg(not(target_arch = "wasm32"))]
const SEQ_BATCH: u64 = 64;

#[cfg(not(target_arch = "wasm32"))]
struct LocalPool {
  msg: Cell<Option<Arc<Message>>>,
  shard: Cell<usize>,
  seq_svc: Cell<u64>,
  seq_err_epoch: Cell<u64>,
  seq_next: Cell<u64>,
  seq_end: Cell<u64>,
}

#[cfg(not(target_arch = "wasm32"))]
thread_local! {
  static LOCAL: LocalPool = const {
    LocalPool { msg: Cell::new(None), shard: Cell::new(usize::MAX), seq_svc: Cell::new(0), seq_err_epoch: Cell::new(0), seq_next: Cell::new(0), seq_end: Cell::new(0) }
  };
}

#[cfg(not(target_arch = "wasm32"))]
#[inline]
fn now_epoch_ms() -> u64 {
  std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs().saturating_mul(1000).saturating_add(u64::from(d.subsec_millis())))
}
#[cfg(target_arch = "wasm32")]
#[inline]
fn now_epoch_ms() -> u64 {
  cordis_core::now_epoch_ms()
}

#[cfg(not(target_arch = "wasm32"))]
#[cold]
fn init_shard(cell: &Cell<usize>) -> usize {
  static NEXT_SHARD: AtomicUsize = AtomicUsize::new(0);
  let assigned = NEXT_SHARD.fetch_add(1, Ordering::Relaxed) & (OK_SHARDS - 1);
  cell.set(assigned);
  assigned
}

#[inline]
fn alloc_message<F: FnOnce(&mut Bindings)>(meta: (u64, u64, LoggerType, u8), name: &str, shared_name: &Arc<str>, args: Vec<LogValue>, fill_bindings: F) -> (Arc<Message>, usize) {
  let (sn, ts, kind, level) = meta;
  #[cfg(not(target_arch = "wasm32"))]
  let (pooled, shard) = LOCAL
    .try_with(|l| {
      let idx = l.shard.get();
      let shard = if idx != usize::MAX { idx } else { init_shard(&l.shard) };
      (l.msg.take(), shard)
    })
    .unwrap_or((None, 0));
  #[cfg(target_arch = "wasm32")]
  let shard = 0usize;
  #[cfg(not(target_arch = "wasm32"))]
  if let Some(mut pooled) = pooled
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
    fill_bindings(&mut m.bindings);
    return (pooled, shard);
  }
  let msg_name = if shared_name.as_ref() == name { Arc::clone(shared_name) } else { Arc::from(name) };
  let mut bindings = Bindings::default();
  fill_bindings(&mut bindings);
  (Arc::new(Message { sn, ts, name: msg_name, kind, level, args, bindings }), shard)
}

#[cfg(not(target_arch = "wasm32"))]
#[inline]
fn recycle_message(mut msg: Arc<Message>) {
  if let Some(m) = Arc::get_mut(&mut msg) {
    m.args = Vec::new();
    m.bindings.clear_keep_capacity();
    let _ = LOCAL.try_with(|l| l.msg.replace(Some(msg)));
  }
}
#[cfg(target_arch = "wasm32")]
#[inline]
fn recycle_message(_msg: Arc<Message>) {}

struct ExporterStatus {
  ok_shards: [CachePadded<AtomicU64>; OK_SHARDS],
  reported_err: CachePadded<AtomicU64>,
}
impl ExporterStatus {
  fn new() -> Self {
    Self { ok_shards: std::array::from_fn(|_| CachePadded(AtomicU64::new(0))), reported_err: CachePadded(AtomicU64::new(0)) }
  }
  #[inline]
  fn record_ok_shard(&self, shard_idx: usize, sn: u64) {
    let shard = &self.ok_shards[shard_idx].0;
    #[cfg(not(target_arch = "wasm32"))]
    if shard.load(Ordering::Relaxed) < sn {
      shard.fetch_max(sn, Ordering::Release);
    }
    #[cfg(target_arch = "wasm32")]
    if shard.load(Ordering::Relaxed) < sn {
      shard.store(sn, Ordering::Release);
    }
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

const CACHE_EPOCH_MASK: u64 = (1u64 << 47) - 1;
const GATE_HAS_TARGETS: u64 = 1 << 8;
const GATE_SINGLE_STATIC: u64 = 1 << 9;

#[inline]
const fn encode_override(ov: Option<u8>) -> u64 {
  match ov {
    None => 0,
    Some(v) => 0x100 | (v as u64),
  }
}

#[inline]
const fn pack_level_cache(epoch: u64, ov: Option<u8>, max_p1: u8) -> u64 {
  ((epoch & CACHE_EPOCH_MASK) << 17) | (encode_override(ov) << 8) | (max_p1 as u64)
}

#[inline]
const fn pack_gate(epoch: u64, max_p1: u8, has_targets: bool, single_static: bool) -> u64 {
  ((epoch & CACHE_EPOCH_MASK) << 16) | (if has_targets { GATE_HAS_TARGETS } else { 0 }) | (if single_static { GATE_SINGLE_STATIC } else { 0 }) | (max_p1 as u64)
}

#[derive(Clone)]
struct DispatchSnapshot {
  epoch: u64,
  exporters: Vec<Entry>,
  env_filter: Option<LogLevelFilter>,
}
impl DispatchSnapshot {
  #[inline]
  fn fallback(&self, name: &str, level_override: Option<u8>) -> Option<u8> {
    self.env_filter.as_ref().and_then(|f| f.effective_level(name)).or(level_override)
  }
  #[inline]
  fn entry_limit(&self, entry: &Entry, name: &str, level_override: Option<u8>, fb_cache: &mut Option<Option<u8>>) -> u8 {
    match &entry.3 {
      LevelRule::Static(l) => *l,
      LevelRule::Fallback => fb_cache.get_or_insert_with(|| self.fallback(name, level_override)).unwrap_or(LoggerLevel::Info.as_u8()),
      LevelRule::Compiled { default, targets } => {
        targets.lookup_prefix(name).or(*default).or_else(|| *fb_cache.get_or_insert_with(|| self.fallback(name, level_override))).unwrap_or(LoggerLevel::Info.as_u8())
      }
    }
  }
  #[inline]
  fn entry_allows(&self, entry: &Entry, name: &str, level: u8, level_override: Option<u8>, fb_cache: &mut Option<Option<u8>>) -> bool {
    level_allows(self.entry_limit(entry, name, level_override, fb_cache), level)
  }
  #[inline]
  fn effective_max_p1(&self, name: &str, level_override: Option<u8>) -> u8 {
    let mut fb_cache = None;
    let mut max_lvl = u8::MAX;
    for entry in &self.exporters {
      max_lvl = max_non_off(max_lvl, self.entry_limit(entry, name, level_override, &mut fb_cache));
    }
    max_lvl.wrapping_add(1)
  }
}
fn compute_gate_meta(snap: &DispatchSnapshot) -> (u8, bool, bool) {
  if snap.exporters.is_empty() {
    return (0, false, false);
  }
  let info = LoggerLevel::Info.as_u8();
  let env_has_targets = snap.env_filter.as_ref().is_some_and(LogLevelFilter::has_targets);
  let env_max = snap.env_filter.as_ref().map_or(info, |f| f.targets().fold(f.default_level().unwrap_or(info), |m, (_, l)| max_non_off(m, l)));
  let mut has_targets = env_has_targets;
  let max_lvl = snap.exporters.iter().fold(u8::MAX, |max_lvl, (_, _, cfg, rule, _)| match rule {
    LevelRule::Static(l) => max_non_off(max_lvl, *l),
    LevelRule::Fallback => max_non_off(max_lvl, env_max),
    LevelRule::Compiled { .. } => {
      has_targets = true;
      cfg.levels.as_ref().map_or(max_lvl, |map| {
        let m = map.values().fold(max_lvl, |acc, &l| max_non_off(acc, l));
        if map.contains_key("default") { m } else { max_non_off(m, env_max) }
      })
    }
  });
  let single_static = matches!(snap.exporters.as_slice(), [(_, _, _, LevelRule::Static(_), _)]);
  (max_lvl.wrapping_add(1), has_targets, single_static)
}

#[repr(C, align(64))]
struct HotGate {
  max_level_plus_one: AtomicU8,
  gate: AtomicU64,
}

#[repr(C)]
struct ServiceInner {
  gate: HotGate,
  snapshot: CachePadded<ArcSwap<DispatchSnapshot>>,
  seq: CachePadded<AtomicU64>,
  #[cfg(not(target_arch = "wasm32"))]
  err_epoch: CachePadded<AtomicU64>,
  #[cfg(not(target_arch = "wasm32"))]
  service_id: u64,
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
    let snap = Arc::new(DispatchSnapshot { epoch: 1, exporters: vec![(1, Arc::new(ConsoleExporter::new()), cfg, rule, Arc::new(ExporterStatus::new()))], env_filter });
    let (max_p1, has_targets, single_static) = compute_gate_meta(&snap);
    #[cfg(not(target_arch = "wasm32"))]
    let service_id = {
      static NEXT_SERVICE_ID: AtomicU64 = AtomicU64::new(1);
      NEXT_SERVICE_ID.fetch_add(1, Ordering::Relaxed)
    };
    let inner = ServiceInner {
      gate: HotGate { max_level_plus_one: AtomicU8::new(max_p1), gate: AtomicU64::new(pack_gate(1, max_p1, has_targets, single_static)) },
      snapshot: CachePadded(ArcSwap::new(snap)),
      seq: CachePadded(AtomicU64::new(0)),
      #[cfg(not(target_arch = "wasm32"))]
      err_epoch: CachePadded(AtomicU64::new(0)),
      #[cfg(not(target_arch = "wasm32"))]
      service_id,
      reg: Mutex::new((1, Some(1))),
      empty_bindings: Arc::default(),
      logger_name: Arc::from("logger"),
    };
    Self { inner: Arc::new(inner) }
  }
  #[inline]
  fn next_sn(&self, is_report: bool) -> u64 {
    #[cfg(not(target_arch = "wasm32"))]
    {
      if is_report {
        return self.inner.seq.0.fetch_add(1, Ordering::Relaxed) + 1;
      }
      let svc_id = self.inner.service_id;
      let err_ep = self.inner.err_epoch.0.load(Ordering::Relaxed);
      LOCAL
        .try_with(|l| {
          let cur = l.seq_next.get();
          if l.seq_svc.get() == svc_id && l.seq_err_epoch.get() == err_ep && cur < l.seq_end.get() {
            l.seq_next.set(cur + 1);
            cur
          } else {
            let base = self.inner.seq.0.fetch_add(SEQ_BATCH, Ordering::Relaxed) + 1;
            l.seq_svc.set(svc_id);
            l.seq_err_epoch.set(err_ep);
            l.seq_next.set(base + 1);
            l.seq_end.set(base + SEQ_BATCH);
            base
          }
        })
        .unwrap_or_else(|_| self.inner.seq.0.fetch_add(1, Ordering::Relaxed) + 1)
    }
    #[cfg(target_arch = "wasm32")]
    {
      let _ = is_report;
      self.inner.seq.0.fetch_add(1, Ordering::Relaxed) + 1
    }
  }
  #[cold]
  fn bump_err_epoch(&self) {
    #[cfg(not(target_arch = "wasm32"))]
    self.inner.err_epoch.0.fetch_add(1, Ordering::Release);
  }
  #[inline]
  fn snapshot(&self) -> Guard<Arc<DispatchSnapshot>> {
    self.inner.snapshot.0.load()
  }
  #[inline(always)]
  fn load_gate(&self) -> u64 {
    self.inner.gate.gate.load(Ordering::Relaxed)
  }
  fn update_snapshot<R>(&self, f: impl FnOnce(&mut RegistryMeta, &mut DispatchSnapshot) -> Option<R>) -> Option<R> {
    let mut reg = lock(&self.inner.reg);
    let mut next = (**self.inner.snapshot.0.load()).clone();
    let out = f(&mut reg, &mut next)?;
    let next_epoch = (next.epoch.wrapping_add(1) & CACHE_EPOCH_MASK).max(1);
    next.epoch = next_epoch;
    let (max_p1, has_targets, single_static) = compute_gate_meta(&next);
    self.inner.snapshot.0.store(Arc::new(next));
    self.inner.gate.gate.store(pack_gate(next_epoch, max_p1, has_targets, single_static), Ordering::Release);
    self.inner.gate.max_level_plus_one.store(max_p1, Ordering::Release);
    Some(out)
  }
  #[inline(always)]
  fn ceiling_allows(ceiling_p1: u8, level: u8, level_override: Option<u8>) -> bool {
    if level < ceiling_p1 {
      return true;
    }
    match level_override {
      None => false,
      Some(ov) => ceiling_p1 != 0 && level_allows(ov, level),
    }
  }
  #[inline(always)]
  fn maybe_enabled(&self, level: u8, level_override: Option<u8>) -> bool {
    Self::ceiling_allows(self.inner.gate.max_level_plus_one.load(Ordering::Relaxed), level, level_override)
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
    let target = Arc::new(TargetCache { shared_name: Arc::from(name.as_str()), level_cache: AtomicU64::new(0) });
    let bindings = Arc::clone(&self.inner.empty_bindings);
    Logger { name, level: None, bindings, flat_bindings: None, target, service: self.clone() }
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
  fn dispatch_checked<F: FnOnce(&mut Bindings)>(&self, meta: (LoggerType, u8, bool, u64), name: &str, shared_name: &Arc<str>, level_override: Option<u8>, args: Vec<LogValue>, fill_bindings: F) {
    let (kind, level, is_report, known_epoch) = meta;
    let snap = self.snapshot();
    let exporters = snap.exporters.as_slice();
    if exporters.is_empty() {
      return;
    }
    if let [entry] = exporters {
      if known_epoch == 0 || snap.epoch != known_epoch {
        let mut fb_cache = None;
        if !snap.entry_allows(entry, name, level, level_override, &mut fb_cache) {
          return;
        }
      }
      let sn = self.next_sn(is_report);
      let (msg, shard_idx) = alloc_message((sn, now_epoch_ms(), kind, level), name, shared_name, args, fill_bindings);
      let err = match entry.1.export_with_config(&msg, &entry.2) {
        Ok(()) if !is_report => {
          entry.4.record_ok_shard(shard_idx, sn);
          None
        }
        Err(err) if !is_report && entry.4.should_report_err(sn) => {
          self.bump_err_epoch();
          Some(err)
        }
        _ => None,
      };
      recycle_message(msg);
      drop(snap);
      if let Some(err) = err {
        self.report_failures(vec![err]);
      }
      return;
    }
    let mut fb_cache = None;
    let Some(first_idx) = exporters.iter().position(|e| snap.entry_allows(e, name, level, level_override, &mut fb_cache)) else {
      return;
    };
    let sn = self.next_sn(is_report);
    let (msg, shard_idx) = alloc_message((sn, now_epoch_ms(), kind, level), name, shared_name, args, fill_bindings);
    let mut failures = Vec::new();
    for (idx, entry) in exporters[first_idx..].iter().enumerate() {
      if idx > 0 && !snap.entry_allows(entry, name, level, level_override, &mut fb_cache) {
        continue;
      }
      let (_, exp, cfg, _, st) = entry;
      match exp.export_with_config(&msg, cfg) {
        Ok(()) if !is_report => st.record_ok_shard(shard_idx, sn),
        Err(err) if !is_report && st.should_report_err(sn) => {
          self.bump_err_epoch();
          failures.push(err);
        }
        _ => {}
      }
    }
    recycle_message(msg);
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
      self.dispatch_checked((LoggerType::Error, 0, true, 0), &self.inner.logger_name, &self.inner.logger_name, None, vec![LogValue::String(err)], |b| {
        b.set_or_clear_flat_parent(None);
      });
    }
  }
}
impl cordis_core::Service for LoggerService {
  const NAME: &'static str = "std:logger";
  type Metadata = ();
}

struct TargetCache {
  shared_name: Arc<str>,
  level_cache: AtomicU64,
}

fn merge_bindings<K: Into<String>>(base: &BindingsArc, extra: impl IntoIterator<Item = (K, LogValue)>) -> (BindingsArc, Option<FlatBindingsArc>) {
  let mut iter = extra.into_iter();
  let Some((k, v)) = iter.next() else {
    let flat = (!base.is_empty()).then(|| Arc::new(base.iter().map(|(k, v)| (k.clone(), v.clone())).collect()));
    return (Arc::clone(base), flat);
  };
  let mut map = (**base).clone();
  map.insert(k.into(), v);
  for (k, v) in iter {
    map.insert(k.into(), v);
  }
  let flat: FlatBindingsArc = Arc::new(map.iter().map(|(k, v)| (k.clone(), v.clone())).collect());
  (Arc::new(map), Some(flat))
}

#[derive(Clone)]
pub struct Logger {
  pub name: String,
  pub level: Option<u8>,
  bindings: BindingsArc,
  flat_bindings: Option<FlatBindingsArc>,
  target: Arc<TargetCache>,
  service: LoggerService,
}
macro_rules! impl_logger_levels {
  ($($m:ident, $mf:ident => $kind:ident, $lvl:expr);+ $(;)?) => {
    $(
      #[inline(always)]
      pub fn $m(&self, args: Vec<LogValue>) { self.log(LoggerType::$kind, $lvl, args); }
      #[inline(always)]
      pub fn $mf<K: Into<String>>(&self, args: Vec<LogValue>, fields: impl IntoIterator<Item = (K, LogValue)>) { self.log_with_fields(LoggerType::$kind, $lvl, args, fields); }
    )+
  };
}
impl Logger {
  pub fn bindings(&self) -> &BTreeMap<String, LogValue> {
    &self.bindings
  }
  pub fn child<K: Into<String>>(&self, extra: impl IntoIterator<Item = (K, LogValue)>) -> Self {
    let (bindings, flat_bindings) = merge_bindings(&self.bindings, extra);
    Self { name: self.name.clone(), level: self.level, bindings, flat_bindings, target: Arc::clone(&self.target), service: self.service.clone() }
  }
  #[inline]
  fn check_enabled_with_gate(&self, gate: u64, level: u8) -> Option<u64> {
    let epoch = gate >> 16;
    if (gate & GATE_HAS_TARGETS) == 0 {
      if (gate & GATE_SINGLE_STATIC) != 0 && level < (gate as u8) {
        return Some(epoch);
      }
      return Some(0);
    }
    if self.name.as_bytes() == self.target.shared_name.as_bytes() {
      let expected_hi = ((epoch & CACHE_EPOCH_MASK) << 17) | (encode_override(self.level) << 8);
      let cached = self.target.level_cache.load(Ordering::Relaxed);
      if (cached & !0xFF) == expected_hi {
        return (level < (cached as u8)).then_some(epoch);
      }
    }
    self.resolve_and_cache_level(level)
  }
  #[cold]
  fn resolve_and_cache_level(&self, level: u8) -> Option<u64> {
    let snap = self.service.snapshot();
    let max_p1 = snap.effective_max_p1(&self.name, self.level);
    let snap_epoch = snap.epoch;
    if self.name.as_bytes() == self.target.shared_name.as_bytes() {
      self.target.level_cache.store(pack_level_cache(snap_epoch, self.level, max_p1), Ordering::Relaxed);
    }
    (level < max_p1).then_some(snap_epoch)
  }
  #[inline]
  pub fn is_enabled(&self, level: u8) -> bool {
    if !self.service.maybe_enabled(level, self.level) {
      return false;
    }
    let gate = self.service.load_gate();
    if (gate & GATE_HAS_TARGETS) == 0 && (gate & GATE_SINGLE_STATIC) != 0 && level < (gate as u8) {
      return true;
    }
    if (gate & GATE_HAS_TARGETS) != 0 {
      return self.check_enabled_with_gate(gate, level).is_some();
    }
    self.service.is_enabled(level, &self.name, self.level)
  }
  pub fn flush(&self) {
    self.service.flush();
  }
  #[inline(always)]
  pub fn log(&self, kind: LoggerType, level: u8, args: Vec<LogValue>) {
    if !self.service.maybe_enabled(level, self.level) {
      return;
    }
    self.log_enabled(kind, level, args);
  }
  #[inline(never)]
  fn log_enabled(&self, kind: LoggerType, level: u8, args: Vec<LogValue>) {
    let gate = self.service.load_gate();
    let Some(known_epoch) = self.check_enabled_with_gate(gate, level) else {
      return;
    };
    self.service.dispatch_checked((kind, level, false, known_epoch), &self.name, &self.target.shared_name, self.level, args, |b| {
      b.set_or_clear_flat_parent(self.flat_bindings.as_ref());
    });
  }
  #[inline(always)]
  pub fn log_with_fields<K: Into<String>>(&self, kind: LoggerType, level: u8, args: Vec<LogValue>, fields: impl IntoIterator<Item = (K, LogValue)>) {
    if !self.service.maybe_enabled(level, self.level) {
      return;
    }
    self.log_with_fields_enabled(kind, level, args, fields);
  }
  #[inline(never)]
  fn log_with_fields_enabled<K: Into<String>>(&self, kind: LoggerType, level: u8, args: Vec<LogValue>, fields: impl IntoIterator<Item = (K, LogValue)>) {
    let gate = self.service.load_gate();
    let Some(known_epoch) = self.check_enabled_with_gate(gate, level) else {
      return;
    };
    self.service.dispatch_checked((kind, level, false, known_epoch), &self.name, &self.target.shared_name, self.level, args, |b| {
      b.fill_flat_overlay(self.flat_bindings.as_ref(), fields);
    });
  }
  impl_logger_levels!(error, error_fields => Error, 0; warn, warn_fields => Warn, 1; info, info_fields => Info, 2; debug, debug_fields => Debug, 3; trace, trace_fields => Trace, 4);
}

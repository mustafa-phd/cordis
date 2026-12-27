use std::cell::Cell;
use std::collections::{BTreeMap, VecDeque};
#[cfg(not(target_arch = "wasm32"))]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;
use cordis_core::lock::lock;
use cordis_core::{CallableService, Component, Context, CoreError, Disposable, EffectOutput, Scoped, Service};
use serde::{Deserialize, Serialize};

use crate::level::{LogLevelFilter, LoggerLevel, LoggerType, PrefixMap, env_filter, level_allows};
use crate::message::{Bindings, BindingsArc, FlatBindings, FlatBindingsArc, LogValue, Message};
use crate::sink::{CachePadded, ConsoleExporter, Exporter, ExporterConfig};
use crate::trace::{SpanContext, SpanFieldsArc, SpanMeta, with_current_span};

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
  seq: Cell<(u64, u64, u64, u64)>,
}
#[cfg(not(target_arch = "wasm32"))]
thread_local! {
  static LOCAL: LocalPool = const { LocalPool { msg: Cell::new(None), shard: Cell::new(usize::MAX), seq: Cell::new((0, 0, 0, 0)) } };
}

fn alloc_message<F: FnOnce(&mut Bindings, Option<&SpanFieldsArc>)>(
  meta: (u64, u64, LoggerType, u8), name: &str, shared_name: &Arc<str>, args: Vec<LogValue>, span: Option<(SpanContext, Option<&SpanMeta>)>, pooled: Option<Arc<Message>>, fill_bindings: F,
) -> Arc<Message> {
  let (sn, ts, kind, level) = meta;
  let (trace_id, span_id, trace_flags, span_meta) = match span {
    Some((ctx, sm)) if ctx.is_valid() => (Some(ctx.trace_id()), Some(ctx.span_id()), ctx.trace_flags(), sm),
    _ => (None, None, 0, None),
  };
  let span_fields = span_meta.and_then(|m| m.fields.as_ref());
  let resolve_name = || if shared_name.as_ref() == name { Arc::clone(shared_name) } else { Arc::from(name) };
  #[cfg(not(target_arch = "wasm32"))]
  if let Some(mut pooled) = pooled
    && let Some(m) = Arc::get_mut(&mut pooled)
  {
    (m.sn, m.ts, m.kind, m.level, m.args, m.trace_id, m.span_id, m.trace_flags) = (sn, ts, kind, level, args, trace_id, span_id, trace_flags);
    if m.name.as_ref() != name {
      m.name = resolve_name();
    }
    crate::message::assign_arc(&mut m.span_name, span_meta.map(|sm| &sm.name));
    fill_bindings(&mut m.bindings, span_fields);
    return pooled;
  }
  #[cfg(target_arch = "wasm32")]
  let _ = pooled;
  let mut bindings = Bindings::default();
  fill_bindings(&mut bindings, span_fields);
  Arc::new(Message { sn, ts, name: resolve_name(), kind, level, args, bindings, trace_id, span_id, trace_flags, span_name: span_meta.map(|sm| Arc::clone(&sm.name)) })
}

fn recycle_message(#[allow(unused_mut)] mut msg: Arc<Message>) {
  #[cfg(not(target_arch = "wasm32"))]
  if let Some(m) = Arc::get_mut(&mut msg) {
    m.args = Vec::new();
    m.bindings.clear_keep_capacity();
    (m.trace_id, m.span_id, m.trace_flags, m.span_name) = (None, None, 0, None);
    let _ = LOCAL.try_with(|l| l.msg.replace(Some(msg)));
  }
  #[cfg(target_arch = "wasm32")]
  let _ = msg;
}
#[derive(Default)]
struct ExporterStatus {
  ok_shards: [CachePadded<AtomicU64>; OK_SHARDS],
  reported_err: CachePadded<AtomicU64>,
}
impl ExporterStatus {
  fn record_ok_shard(&self, shard_idx: usize, sn: u64) {
    let shard = &self.ok_shards[shard_idx].0;
    if shard.load(Ordering::Relaxed) < sn {
      #[cfg(not(target_arch = "wasm32"))]
      shard.fetch_max(sn, Ordering::Release);
      #[cfg(target_arch = "wasm32")]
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
      Some(f) if f.targets_len() == 0 => f.default_level().map_or(LevelRule::Fallback, LevelRule::Static),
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
const fn pack_level_cache(epoch: u64, ov: Option<u8>, max_p1: u8) -> u64 {
  ((epoch & CACHE_EPOCH_MASK) << 17)
    | (match ov {
      None => 0,
      Some(v) => 0x100 | (v as u64),
    } << 8)
    | (max_p1 as u64)
}
const fn pack_gate(epoch: u64, max_p1: u8, has_targets: bool, single_static: bool) -> u64 {
  ((epoch & CACHE_EPOCH_MASK) << 16) | (if has_targets { GATE_HAS_TARGETS } else { 0 }) | (if single_static { GATE_SINGLE_STATIC } else { 0 }) | (max_p1 as u64)
}
pub const DEFAULT_BUFFER_CAPACITY: usize = 1000;
thread_local! {
  static IN_ERROR_LOG: Cell<bool> = const { Cell::new(false) };
}
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoggerIntercept {
  pub name: Option<String>,
  pub level: Option<u8>,
}
fn hyphenate(source: &str) -> String {
  let (mut out, mut prev) = (String::with_capacity(source.len() + 4), false);
  for ch in source.chars() {
    if ch == '_' {
      out.push('-');
      prev = false;
    } else if ch.is_ascii_uppercase() {
      if prev {
        out.push('-');
      }
      out.push(ch.to_ascii_lowercase());
      prev = true;
    } else {
      out.extend(ch.to_lowercase());
      prev = ch.is_ascii_alphanumeric();
    }
  }
  out
}
#[derive(Clone)]
struct DispatchSnapshot {
  epoch: u64,
  exporters: Vec<Entry>,
  env_filter: Option<LogLevelFilter>,
  buffer_enabled: bool,
}
impl DispatchSnapshot {
  fn fallback(&self, name: &str, level_override: Option<u8>) -> Option<u8> {
    self.env_filter.as_ref().and_then(|f| f.effective_level(name)).or(level_override)
  }
  fn buffer_limit(&self, name: &str, level_override: Option<u8>, fb_cache: &mut Option<Option<u8>>) -> u8 {
    fb_cache.get_or_insert_with(|| self.fallback(name, level_override)).unwrap_or(LoggerLevel::Info.as_u8())
  }
  fn entry_limit(&self, entry: &Entry, name: &str, level_override: Option<u8>, fb_cache: &mut Option<Option<u8>>) -> u8 {
    match &entry.3 {
      LevelRule::Static(l) => *l,
      LevelRule::Fallback => self.buffer_limit(name, level_override, fb_cache),
      LevelRule::Compiled { default, targets } => {
        targets.lookup_prefix(name).or(*default).or_else(|| *fb_cache.get_or_insert_with(|| self.fallback(name, level_override))).unwrap_or(LoggerLevel::Info.as_u8())
      }
    }
  }
  fn effective_max_p1(&self, name: &str, level_override: Option<u8>) -> u8 {
    let mut fb_cache = None;
    let init = if self.buffer_enabled { self.buffer_limit(name, level_override, &mut fb_cache) } else { u8::MAX };
    self.exporters.iter().fold(init, |m, e| max_non_off(m, self.entry_limit(e, name, level_override, &mut fb_cache))).wrapping_add(1)
  }
}
fn compute_gate_meta(snap: &DispatchSnapshot) -> (u8, bool, bool) {
  if snap.exporters.is_empty() && !snap.buffer_enabled {
    return (0, false, false);
  }
  let info = LoggerLevel::Info.as_u8();
  let mut has_targets = snap.env_filter.as_ref().is_some_and(|f| f.targets_len() > 0);
  let env_max = snap.env_filter.as_ref().map_or(info, |f| f.targets().fold(f.default_level().unwrap_or(info), |m, (_, l)| max_non_off(m, l)));
  let max_lvl = snap.exporters.iter().fold(if snap.buffer_enabled { env_max } else { u8::MAX }, |max_lvl, (_, _, cfg, rule, _)| match rule {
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
  (max_lvl.wrapping_add(1), has_targets, !snap.buffer_enabled && matches!(snap.exporters.as_slice(), [(_, _, _, LevelRule::Static(_), _)]))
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
  ring: Mutex<(usize, VecDeque<Arc<Message>>)>,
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
    Self::with_buffer_capacity(DEFAULT_BUFFER_CAPACITY)
  }
  pub fn with_buffer_capacity(capacity: usize) -> Self {
    #[cfg(not(target_arch = "wasm32"))]
    let (env_filter, service_id) = (env_filter(|k| std::env::var(k).ok()), {
      static NEXT_SERVICE_ID: AtomicU64 = AtomicU64::new(1);
      NEXT_SERVICE_ID.fetch_add(1, Ordering::Relaxed)
    });
    #[cfg(target_arch = "wasm32")]
    let env_filter = None;
    let cfg = ExporterConfig::default();
    let rule = classify_levels(&cfg, env_filter.as_ref());
    let snap = Arc::new(DispatchSnapshot { epoch: 1, exporters: vec![(1, Arc::new(ConsoleExporter::new()), cfg, rule, Arc::default())], env_filter, buffer_enabled: capacity > 0 });
    let (max_p1, has_targets, single_static) = compute_gate_meta(&snap);
    Self {
      inner: Arc::new(ServiceInner {
        gate: HotGate { max_level_plus_one: AtomicU8::new(max_p1), gate: AtomicU64::new(pack_gate(1, max_p1, has_targets, single_static)) },
        snapshot: CachePadded(ArcSwap::new(snap)),
        seq: CachePadded(AtomicU64::new(0)),
        #[cfg(not(target_arch = "wasm32"))]
        err_epoch: CachePadded(AtomicU64::new(0)),
        #[cfg(not(target_arch = "wasm32"))]
        service_id,
        reg: Mutex::new((1, Some(1))),
        ring: Mutex::new((capacity, VecDeque::with_capacity(capacity.min(DEFAULT_BUFFER_CAPACITY)))),
        empty_bindings: Arc::default(),
        logger_name: Arc::from("logger"),
      }),
    }
  }
  fn acquire_local(&self, is_report: bool) -> (u64, Option<Arc<Message>>, usize) {
    let next_one = || self.inner.seq.0.fetch_add(1, Ordering::Relaxed) + 1;
    #[cfg(not(target_arch = "wasm32"))]
    if let Ok(res) = LOCAL.try_with(|l| {
      static NEXT_SHARD: AtomicUsize = AtomicUsize::new(0);
      let (svc_id, err_ep) = (self.inner.service_id, self.inner.err_epoch.0.load(Ordering::Relaxed));
      let sn = if is_report {
        next_one()
      } else if let (s, e, cur, end) = l.seq.get()
        && s == svc_id
        && e == err_ep
        && cur < end
      {
        l.seq.set((s, e, cur + 1, end));
        cur
      } else {
        let base = self.inner.seq.0.fetch_add(SEQ_BATCH, Ordering::Relaxed) + 1;
        l.seq.set((svc_id, err_ep, base + 1, base + SEQ_BATCH));
        base
      };
      let mut idx = l.shard.get();
      if idx == usize::MAX {
        idx = NEXT_SHARD.fetch_add(1, Ordering::Relaxed) & (OK_SHARDS - 1);
        l.shard.set(idx);
      }
      (sn, l.msg.take(), idx)
    }) {
      return res;
    }
    let _ = is_report;
    (next_one(), None, 0)
  }
  fn update_snapshot<R>(&self, f: impl FnOnce(&mut RegistryMeta, &mut DispatchSnapshot) -> Option<R>) -> Option<R> {
    let mut reg = lock(&self.inner.reg);
    let mut next = (**self.inner.snapshot.0.load()).clone();
    let out = f(&mut reg, &mut next)?;
    next.epoch = (next.epoch.wrapping_add(1) & CACHE_EPOCH_MASK).max(1);
    let (max_p1, has_targets, single_static) = compute_gate_meta(&next);
    let gate = pack_gate(next.epoch, max_p1, has_targets, single_static);
    self.inner.snapshot.0.store(Arc::new(next));
    self.inner.gate.gate.store(gate, Ordering::Release);
    self.inner.gate.max_level_plus_one.store(max_p1, Ordering::Release);
    Some(out)
  }
  #[inline(always)]
  fn maybe_enabled(&self, level: u8, level_override: Option<u8>) -> bool {
    let ceiling_p1 = self.inner.gate.max_level_plus_one.load(Ordering::Relaxed);
    level < ceiling_p1 || level_override.is_some_and(|ov| ceiling_p1 != 0 && level_allows(ov, level))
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
        next.exporters.push((reg.0, exp, cfg, rule, Arc::default()));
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
  pub fn exporter(&self, ctx: &Context, exp: Arc<dyn Exporter>) -> Result<Disposable, CoreError> {
    let svc = self.clone();
    ctx.effect(
      move || {
        let id = svc.register_exporter(exp);
        Ok(EffectOutput::sync(move || {
          svc.remove_exporter(id);
          Ok(())
        }))
      },
      Some("logger.exporter()"),
    )
  }
  pub fn attach(&self, ctx: &Context) -> Result<Disposable, CoreError> {
    struct Guard;
    impl Drop for Guard {
      fn drop(&mut self) {
        let _ = IN_ERROR_LOG.try_with(|f| f.set(false));
      }
    }
    let (svc, realm) = (self.clone(), ctx.realm_id(Self::NAME));
    ctx.on_error(move |report| {
      let fctx = report.fiber.ctx();
      if fctx.realm_id(Self::NAME) != realm || !IN_ERROR_LOG.try_with(|f| !f.replace(true)).unwrap_or(false) {
        return Ok(());
      }
      let (_g, msg) = (Guard, vec![LogValue::from(report.error.to_string())]);
      if let Some(scoped) = fctx.get_service::<LoggerService>() {
        scoped.call(None).error(msg);
      } else {
        let ic = svc.resolve_intercept(&fctx);
        let mut l = svc.logger(ic.name.filter(|s| !s.is_empty()).unwrap_or_else(|| hyphenate(&report.fiber.name())));
        l.level = ic.level;
        l.error(msg);
      }
      Ok(())
    })
  }
  pub fn buffer_capacity(&self) -> usize {
    lock(&self.inner.ring).0
  }
  pub fn set_buffer_capacity(&self, capacity: usize) {
    self.update_snapshot(|_, next| {
      let mut ring = lock(&self.inner.ring);
      ring.0 = capacity;
      if capacity == 0 {
        ring.1.clear();
        ring.1.shrink_to_fit();
      } else if let Some(excess) = ring.1.len().checked_sub(capacity).filter(|&n| n > 0) {
        ring.1.drain(..excess);
      }
      next.buffer_enabled = capacity > 0;
      Some(())
    });
  }
  pub fn history(&self) -> Vec<Arc<Message>> {
    lock(&self.inner.ring).1.iter().cloned().collect()
  }
  pub fn clear_history(&self) {
    lock(&self.inner.ring).1.clear();
  }
  fn push_ring_buffer(&self, msg: Arc<Message>) {
    let mut ring = lock(&self.inner.ring);
    if ring.0 == 0 {
      drop(ring);
      return recycle_message(msg);
    }
    let evicted = (ring.1.len() == ring.0).then(|| ring.1.pop_front()).flatten();
    ring.1.push_back(msg);
    drop((ring, evicted));
  }
  pub fn refresh_env_log_filter_from<F: Fn(&str) -> Option<String>>(&self, get_var: F) {
    self.set_level_filter(env_filter(get_var));
  }
  pub fn set_level_filter(&self, filter: Option<LogLevelFilter>) {
    self.update_snapshot(|_, next| {
      next.env_filter = filter;
      let env_ref = next.env_filter.as_ref();
      next.exporters.iter_mut().for_each(|e| e.3 = classify_levels(&e.2, env_ref));
      Some(())
    });
  }
  pub fn level_filter(&self) -> Option<LogLevelFilter> {
    self.inner.snapshot.0.load().env_filter.clone()
  }
  pub fn flush(&self) {
    self.inner.snapshot.0.load_full().exporters.iter().for_each(|e| e.1.flush());
  }
  pub fn logger(&self, name: impl Into<String>) -> Logger {
    let name = name.into();
    let target = Arc::new(TargetCache { shared_name: Arc::from(name.as_str()), level_cache: AtomicU64::new(0) });
    Logger { name, level: None, bindings: Arc::clone(&self.inner.empty_bindings), flat_bindings: None, target, service: self.clone() }
  }
  #[inline]
  pub fn is_enabled(&self, level: u8, name: &str, level_override: Option<u8>) -> bool {
    if !self.maybe_enabled(level, level_override) {
      return false;
    }
    let (snap, mut fb_cache) = (self.inner.snapshot.0.load(), None);
    snap.exporters.iter().any(|e| level_allows(snap.entry_limit(e, name, level_override, &mut fb_cache), level))
      || (snap.buffer_enabled && level_allows(snap.buffer_limit(name, level_override, &mut fb_cache), level))
  }
  #[inline(always)]
  fn export_one(&self, entry: &Entry, msg: &Arc<Message>, shard_idx: usize, sn: u64, is_report: bool) -> Option<String> {
    match entry.1.export_with_config(msg, &entry.2) {
      Ok(()) if !is_report => {
        entry.4.record_ok_shard(shard_idx, sn);
        None
      }
      Err(err) if !is_report && entry.4.should_report_err(sn) => {
        #[cfg(not(target_arch = "wasm32"))]
        self.inner.err_epoch.0.fetch_add(1, Ordering::Release);
        Some(err)
      }
      _ => None,
    }
  }
  fn dispatch_checked<F: FnOnce(&mut Bindings, Option<&SpanFieldsArc>)>(
    &self, meta: (LoggerType, u8, bool, u64), name: &str, shared_name: &Arc<str>, level_override: Option<u8>, args: Vec<LogValue>, fill_bindings: F,
  ) {
    let (kind, level, is_report, known_epoch) = meta;
    let snap = self.inner.snapshot.0.load();
    let (exporters, buf_on, mut fb_cache) = (snap.exporters.as_slice(), snap.buffer_enabled, None);
    let first_idx = if !buf_on && known_epoch != 0 && snap.epoch == known_epoch && exporters.len() == 1 {
      0
    } else if let Some(i) = exporters.iter().position(|e| level_allows(snap.entry_limit(e, name, level_override, &mut fb_cache), level)) {
      i
    } else if buf_on && level_allows(snap.buffer_limit(name, level_override, &mut fb_cache), level) {
      exporters.len()
    } else {
      return;
    };
    let (sn, pooled, shard_idx) = self.acquire_local(is_report);
    let make = |span: Option<(SpanContext, Option<&SpanMeta>)>| alloc_message((sn, cordis_core::now_epoch_ms(), kind, level), name, shared_name, args, span, pooled, fill_bindings);
    let msg = if is_report { make(None) } else { with_current_span(make) };
    let mut failures = Vec::new();
    for (idx, entry) in exporters[first_idx..].iter().enumerate() {
      if (idx == 0 || level_allows(snap.entry_limit(entry, name, level_override, &mut fb_cache), level))
        && let Some(err) = self.export_one(entry, &msg, shard_idx, sn, is_report)
      {
        failures.push(err);
      }
    }
    if buf_on && level_allows(snap.buffer_limit(name, level_override, &mut fb_cache), level) {
      self.push_ring_buffer(msg);
    } else {
      recycle_message(msg);
    }
    drop(snap);
    if !failures.is_empty() {
      self.report_failures(failures);
    }
  }
  #[cold]
  fn report_failures(&self, failures: Vec<String>) {
    if self.maybe_enabled(0, None) {
      for err in failures {
        self.dispatch_checked((LoggerType::Error, 0, true, 0), &self.inner.logger_name, &self.inner.logger_name, None, vec![LogValue::String(err)], |b, _| b.set_or_clear_flat_parents(None, None));
      }
    }
  }
}
impl Service for LoggerService {
  const NAME: &'static str = "std:logger";
  type Metadata = LoggerIntercept;
  fn merge_intercept(&self, values: &[Self::Metadata]) -> Self::Metadata {
    values.iter().fold(LoggerIntercept::default(), |mut acc, layer| {
      acc.name = layer.name.as_deref().filter(|s| !s.is_empty()).map(str::to_owned).or(acc.name);
      acc.level = layer.level.or(acc.level);
      acc
    })
  }
}
impl CallableService for LoggerService {
  type Input = Option<String>;
  type Output = Logger;
  fn invoke(&self, scope: &Scoped<Self>, input: Self::Input) -> Self::Output {
    let intercept = scope.resolve_intercept();
    let name = input.filter(|s| !s.is_empty()).or_else(|| intercept.name.filter(|s| !s.is_empty())).unwrap_or_else(|| hyphenate(&scope.caller().fiber().name()));
    let mut logger = self.logger(name);
    logger.level = intercept.level;
    logger
  }
}
pub fn logger_component() -> Component {
  logger_component_with_buffer_capacity(DEFAULT_BUFFER_CAPACITY)
}
pub fn logger_component_with_buffer_capacity(capacity: usize) -> Component {
  Component::new(move |ctx: Context| -> Result<EffectOutput, CoreError> {
    let svc = Arc::new(LoggerService::with_buffer_capacity(capacity));
    Ok(EffectOutput::children(vec![svc.attach(&ctx)?, ctx.provide(svc)?]))
  })
  .with_name(LoggerService::NAME)
  .with_provide([LoggerService::NAME])
}
struct TargetCache {
  shared_name: Arc<str>,
  level_cache: AtomicU64,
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
  pub fn service(&self) -> &LoggerService {
    &self.service
  }
  pub fn bindings(&self) -> &BTreeMap<String, LogValue> {
    &self.bindings
  }
  #[doc(hidden)]
  pub fn flat_bindings_strong_count(&self) -> usize {
    self.flat_bindings.as_ref().map_or(0, Arc::strong_count)
  }
  pub fn child<K: Into<String>>(&self, extra: impl IntoIterator<Item = (K, LogValue)>) -> Self {
    let mut iter = extra.into_iter().peekable();
    let bindings = if iter.peek().is_none() {
      Arc::clone(&self.bindings)
    } else {
      let mut m = (*self.bindings).clone();
      m.extend(iter.map(|(k, v)| (k.into(), v)));
      Arc::new(m)
    };
    let flat_bindings = (!bindings.is_empty()).then(|| Arc::new(FlatBindings::new(bindings.iter().map(|(k, v)| (k.clone(), v.clone())).collect())));
    Self { name: self.name.clone(), level: self.level, bindings, flat_bindings, target: Arc::clone(&self.target), service: self.service.clone() }
  }
  fn check_enabled_with_gate(&self, gate: u64, level: u8) -> Option<u64> {
    let epoch = gate >> 16;
    if (gate & GATE_HAS_TARGETS) == 0 {
      return Some(if (gate & GATE_SINGLE_STATIC) != 0 && level < (gate as u8) { epoch } else { 0 });
    }
    if self.name.as_bytes() == self.target.shared_name.as_bytes() {
      let cached = self.target.level_cache.load(Ordering::Relaxed);
      if (cached & !0xFF) == pack_level_cache(epoch, self.level, 0) {
        return (level < (cached as u8)).then_some(epoch);
      }
    }
    self.resolve_and_cache_level(level)
  }
  #[cold]
  fn resolve_and_cache_level(&self, level: u8) -> Option<u64> {
    let snap = self.service.inner.snapshot.0.load();
    let max_p1 = snap.effective_max_p1(&self.name, self.level);
    if self.name.as_bytes() == self.target.shared_name.as_bytes() {
      self.target.level_cache.store(pack_level_cache(snap.epoch, self.level, max_p1), Ordering::Relaxed);
    }
    (level < max_p1).then_some(snap.epoch)
  }
  #[inline]
  pub fn is_enabled(&self, level: u8) -> bool {
    if !self.service.maybe_enabled(level, self.level) {
      return false;
    }
    let gate = self.service.inner.gate.gate.load(Ordering::Relaxed);
    if (gate & GATE_HAS_TARGETS) != 0 {
      self.check_enabled_with_gate(gate, level).is_some()
    } else {
      ((gate & GATE_SINGLE_STATIC) != 0 && level < (gate as u8)) || self.service.is_enabled(level, &self.name, self.level)
    }
  }
  pub fn flush(&self) {
    self.service.flush();
  }
  #[inline(always)]
  pub fn log(&self, kind: LoggerType, level: u8, args: Vec<LogValue>) {
    if self.service.maybe_enabled(level, self.level) {
      self.dispatch_enabled(kind, level, args, |b, span| b.set_or_clear_flat_parents(span, self.flat_bindings.as_ref()));
    }
  }
  #[inline(always)]
  pub fn log_with_fields<K: Into<String>>(&self, kind: LoggerType, level: u8, args: Vec<LogValue>, fields: impl IntoIterator<Item = (K, LogValue)>) {
    if self.service.maybe_enabled(level, self.level) {
      self.dispatch_enabled(kind, level, args, |b, span| b.fill_flat_overlay(span, self.flat_bindings.as_ref(), fields));
    }
  }
  #[inline(never)]
  fn dispatch_enabled<F: FnOnce(&mut Bindings, Option<&SpanFieldsArc>)>(&self, kind: LoggerType, level: u8, args: Vec<LogValue>, fill: F) {
    if let Some(known_epoch) = self.check_enabled_with_gate(self.service.inner.gate.gate.load(Ordering::Relaxed), level) {
      self.service.dispatch_checked((kind, level, false, known_epoch), &self.name, &self.target.shared_name, self.level, args, fill);
    }
  }
  impl_logger_levels!(error, error_fields => Error, 0; warn, warn_fields => Warn, 1; info, info_fields => Info, 2; debug, debug_fields => Debug, 3; trace, trace_fields => Trace, 4);
}

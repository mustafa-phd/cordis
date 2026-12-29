use std::cell::Cell;
use std::collections::{BTreeMap, VecDeque};
#[cfg(not(target_arch = "wasm32"))]
use std::sync::atomic::AtomicUsize;
use std::sync::{
  Arc, Mutex,
  atomic::{AtomicU8, AtomicU64, Ordering},
};

use arc_swap::ArcSwap;
use cordis_core::lock::lock;
use cordis_core::{CallableService, Component, Context, CoreError, Disposable, EffectOutput, Scoped, Service};
use serde::{Deserialize, Serialize};

use crate::level::{LogLevelFilter, LoggerLevel, LoggerType, PrefixMap};
use crate::message::{Bindings, FlatBindings, LogValue, MAX_LOG_BINDINGS, MAX_LOG_TOTAL_BYTES, Message, clamp_args, clamp_entries_into};
use crate::sampler::{Sampler, SamplingPolicy};
use crate::sink::{CachePadded, ConsoleExporter, Exporter, ExporterConfig};
use crate::trace::{MAX_SPAN_NAME_BYTES, Span, SpanContext, SpanEvents, SpanFieldsArc, SpanMeta, with_current_span};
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
#[inline(always)]
const fn level_allows(limit: u8, level: u8) -> bool {
  level < limit.wrapping_add(1)
}
fn env_filter(get: impl Fn(&str) -> Option<String>) -> Option<LogLevelFilter> {
  ["CORDIS_LOG_LEVEL", "LOG_LEVEL", "RUST_LOG"].into_iter().find_map(|k| get(k).and_then(|v| LogLevelFilter::parse(&v)))
}
#[inline]
fn clamp_logger_name(name: &str) -> &str {
  if name.len() <= MAX_SPAN_NAME_BYTES { name } else { &name[..name.floor_char_boundary(MAX_SPAN_NAME_BYTES)] }
}
fn alloc_message<F: FnOnce(&mut Bindings, Option<&SpanFieldsArc>)>(
  (sn, ts, kind, level): (u64, u64, LoggerType, u8), name: &str, shared_name: &Arc<str>, args: Vec<LogValue>, span: Option<(SpanContext, Option<&SpanMeta>)>, pooled: Option<Arc<Message>>, fill: F,
) -> Arc<Message> {
  let args = clamp_args(args);
  let (trace_id, span_id, trace_flags, span_meta) = match span {
    Some((ctx, sm)) if ctx.is_valid() => (Some(ctx.trace_id()), Some(ctx.span_id()), ctx.trace_flags(), sm),
    _ => (None, None, 0, None),
  };
  let dynamic_fields = span_meta.and_then(SpanMeta::dynamic_fields);
  let span_fields = dynamic_fields.as_ref().or_else(|| span_meta.and_then(|m| m.fields.as_ref()));
  let clamped_name = clamp_logger_name(name);
  let resolve_name = || if shared_name.as_ref() == clamped_name { Arc::clone(shared_name) } else { Arc::from(clamped_name) };
  #[cfg(not(target_arch = "wasm32"))]
  if let Some(mut pooled) = pooled
    && let Some(m) = Arc::get_mut(&mut pooled)
  {
    (m.sn, m.ts, m.kind, m.level, m.args, m.trace_id, m.span_id, m.trace_flags) = (sn, ts, kind, level, args, trace_id, span_id, trace_flags);
    if m.name.as_ref() != clamped_name {
      m.name = resolve_name();
    }
    crate::message::assign_arc(&mut m.span_name, span_meta.map(|sm| &sm.name));
    crate::message::assign_arc(&mut m.bindings.span_names, span_meta.map(|sm| &sm.names));
    fill(&mut m.bindings, span_fields);
    return pooled;
  }
  let _ = pooled;
  let mut bindings = Bindings::default();
  fill(&mut bindings, span_fields);
  bindings.span_names = span_meta.map(|sm| Arc::clone(&sm.names));
  Arc::new(Message { sn, ts, name: resolve_name(), kind, level, args, bindings, trace_id, span_id, trace_flags, span_name: span_meta.map(|sm| Arc::clone(&sm.name)) })
}
fn recycle_message(#[allow(unused_mut)] mut msg: Arc<Message>) {
  #[cfg(not(target_arch = "wasm32"))]
  if let Some(m) = Arc::get_mut(&mut msg) {
    (m.args, m.trace_id, m.span_id, m.trace_flags, m.span_name) = (Vec::new(), None, None, 0, None);
    m.bindings.clear_keep_capacity();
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
  #[inline(always)]
  fn record_ok(&self, shard_idx: usize, sn: u64) {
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
    None => env_filter.filter(|f| f.targets().next().is_none()).and_then(LogLevelFilter::default_level).map_or(LevelRule::Fallback, LevelRule::Static),
    Some(m) if m.len() == 1 && m.contains_key("default") => LevelRule::Static(m["default"]),
    Some(m) => LevelRule::Compiled { default: m.get("default").copied(), targets: PrefixMap::from_hash_map(m, true) },
  }
}
type Entry = (u64, Arc<dyn Exporter>, ExporterConfig, LevelRule, Arc<ExporterStatus>);
type RegistryMeta = (u64, Option<u64>);
const SPAN_LEVELS: [(LoggerLevel, LoggerType); 5] = [
  (LoggerLevel::Error, LoggerType::Error),
  (LoggerLevel::Warn, LoggerType::Warn),
  (LoggerLevel::Info, LoggerType::Info),
  (LoggerLevel::Debug, LoggerType::Debug),
  (LoggerLevel::Trace, LoggerType::Trace),
];
const CACHE_EPOCH_MASK: u64 = (1u64 << 47) - 1;
const GATE_HAS_TARGETS: u64 = 1 << 8;
const GATE_SINGLE_STATIC: u64 = 1 << 9;
pub const DEFAULT_BUFFER_CAPACITY: usize = 1000;
pub const DEFAULT_BUFFER_MAX_BYTES: usize = 4 * 1024 * 1024;
const fn max_non_off(a: u8, b: u8) -> u8 {
  if a == u8::MAX {
    b
  } else if b == u8::MAX || a >= b {
    a
  } else {
    b
  }
}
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
    prev = match ch {
      '_' => {
        out.push('-');
        false
      }
      'A'..='Z' => {
        if prev {
          out.push('-');
        }
        out.push(ch.to_ascii_lowercase());
        true
      }
      _ => {
        out.extend(ch.to_lowercase());
        ch.is_ascii_alphanumeric()
      }
    };
  }
  out
}
#[derive(Clone)]
struct DispatchSnapshot {
  epoch: u64,
  exporters: Vec<Entry>,
  env_filter: Option<LogLevelFilter>,
  buffer_enabled: bool,
  sampler: Option<Arc<Sampler>>,
}
impl DispatchSnapshot {
  fn buffer_limit(&self, name: &str, ov: Option<u8>, fb: &mut Option<Option<u8>>) -> u8 {
    fb.get_or_insert_with(|| self.env_filter.as_ref().and_then(|f| f.effective_level(name)).or(ov)).unwrap_or(LoggerLevel::Info.as_u8())
  }
  fn entry_limit(&self, entry: &Entry, name: &str, ov: Option<u8>, fb: &mut Option<Option<u8>>) -> u8 {
    match &entry.3 {
      LevelRule::Static(l) => *l,
      LevelRule::Fallback => self.buffer_limit(name, ov, fb),
      LevelRule::Compiled { default, targets } => targets.lookup_prefix(name).or(*default).unwrap_or_else(|| self.buffer_limit(name, ov, fb)),
    }
  }
  fn effective_max_p1(&self, name: &str, ov: Option<u8>) -> u8 {
    let mut fb = None;
    let init = if self.buffer_enabled { self.buffer_limit(name, ov, &mut fb) } else { u8::MAX };
    self.exporters.iter().fold(init, |m, e| max_non_off(m, self.entry_limit(e, name, ov, &mut fb))).wrapping_add(1)
  }
}
fn compute_gate(snap: &DispatchSnapshot) -> (u8, u64) {
  if snap.exporters.is_empty() && !snap.buffer_enabled {
    return (0, (snap.epoch & CACHE_EPOCH_MASK) << 16);
  }
  let info = LoggerLevel::Info.as_u8();
  let mut has_targets = snap.env_filter.as_ref().is_some_and(|f| f.targets().next().is_some());
  let env_max = snap.env_filter.as_ref().map_or(info, |f| f.targets().fold(f.default_level().unwrap_or(info), |m, (_, l)| max_non_off(m, l)));
  let max_lvl = snap.exporters.iter().fold(if snap.buffer_enabled { env_max } else { u8::MAX }, |acc, (_, _, cfg, rule, _)| match rule {
    LevelRule::Static(l) => max_non_off(acc, *l),
    LevelRule::Fallback => max_non_off(acc, env_max),
    LevelRule::Compiled { .. } => {
      has_targets = true;
      cfg.levels.as_ref().map_or(acc, |m| {
        let hi = m.values().fold(acc, |a, &l| max_non_off(a, l));
        if m.contains_key("default") { hi } else { max_non_off(hi, env_max) }
      })
    }
  });
  let max_p1 = max_lvl.wrapping_add(1);
  let single = !snap.buffer_enabled && matches!(snap.exporters.as_slice(), [(_, _, _, LevelRule::Static(_), _)]);
  (max_p1, ((snap.epoch & CACHE_EPOCH_MASK) << 16) | if has_targets { GATE_HAS_TARGETS } else { 0 } | if single { GATE_SINGLE_STATIC } else { 0 } | u64::from(max_p1))
}
struct RingBuffer {
  max_records: usize,
  max_bytes: usize,
  used_bytes: usize,
  entries: VecDeque<(Arc<Message>, usize)>,
}
#[repr(C)]
struct ServiceInner {
  gate: CachePadded<(AtomicU8, AtomicU64)>,
  snapshot: CachePadded<ArcSwap<DispatchSnapshot>>,
  seq: CachePadded<AtomicU64>,
  sampled_dropped: CachePadded<AtomicU64>,
  #[cfg(not(target_arch = "wasm32"))]
  native: (CachePadded<AtomicU64>, u64),
  reg: Mutex<RegistryMeta>,
  ring: Mutex<RingBuffer>,
  empty_bindings: Arc<BTreeMap<String, LogValue>>,
  span_events: AtomicU8,
  span_event_level: AtomicU8,
  clock: Option<Arc<dyn Fn() -> u64 + Send + Sync>>,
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
    Self::with_buffer_capacity_inner(capacity, None)
  }
  pub fn with_clock(capacity: usize, clock: impl Fn() -> u64 + Send + Sync + 'static) -> Self {
    Self::with_buffer_capacity_inner(capacity, Some(Arc::new(clock)))
  }
  fn with_buffer_capacity_inner(capacity: usize, clock: Option<Arc<dyn Fn() -> u64 + Send + Sync>>) -> Self {
    #[cfg(not(target_arch = "wasm32"))]
    let (env_filter, service_id) = (env_filter(|k| std::env::var(k).ok()), {
      static NEXT_SERVICE_ID: AtomicU64 = AtomicU64::new(1);
      NEXT_SERVICE_ID.fetch_add(1, Ordering::Relaxed)
    });
    #[cfg(target_arch = "wasm32")]
    let env_filter = None;
    let cfg = ExporterConfig::default();
    let rule = classify_levels(&cfg, env_filter.as_ref());
    let snap = Arc::new(DispatchSnapshot { epoch: 1, exporters: vec![(1, Arc::new(ConsoleExporter::new()), cfg, rule, Arc::default())], env_filter, buffer_enabled: capacity > 0, sampler: None });
    let (max_p1, gate) = compute_gate(&snap);
    Self {
      inner: Arc::new(ServiceInner {
        gate: CachePadded((AtomicU8::new(max_p1), AtomicU64::new(gate))),
        snapshot: CachePadded(ArcSwap::new(snap)),
        seq: CachePadded(AtomicU64::new(0)),
        sampled_dropped: CachePadded(AtomicU64::new(0)),
        #[cfg(not(target_arch = "wasm32"))]
        native: (CachePadded(AtomicU64::new(0)), service_id),
        reg: Mutex::new((1, Some(1))),
        ring: Mutex::new(RingBuffer { max_records: capacity, max_bytes: DEFAULT_BUFFER_MAX_BYTES, used_bytes: 0, entries: VecDeque::with_capacity(capacity.min(DEFAULT_BUFFER_CAPACITY)) }),
        empty_bindings: Arc::default(),
        span_events: AtomicU8::new(SpanEvents::NONE.bits()),
        span_event_level: AtomicU8::new(LoggerLevel::Debug.as_u8()),
        clock,
      }),
    }
  }
  #[inline(always)]
  fn now_ms(&self) -> u64 {
    match self.inner.clock {
      Some(ref f) => f(),
      None => cordis_core::now_epoch_ms(),
    }
  }
  fn acquire_local(&self, is_report: bool) -> (u64, Option<Arc<Message>>, usize) {
    let next_one = || self.inner.seq.0.fetch_add(1, Ordering::Relaxed) + 1;
    #[cfg(not(target_arch = "wasm32"))]
    if let Ok(res) = LOCAL.try_with(|l| {
      static NEXT_SHARD: AtomicUsize = AtomicUsize::new(0);
      let (svc_id, err_ep) = (self.inner.native.1, self.inner.native.0.0.load(Ordering::Relaxed));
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
      let idx = match l.shard.get() {
        usize::MAX => {
          let i = NEXT_SHARD.fetch_add(1, Ordering::Relaxed) & (OK_SHARDS - 1);
          l.shard.set(i);
          i
        }
        i => i,
      };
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
    let (max_p1, gate) = compute_gate(&next);
    self.inner.snapshot.0.store(Arc::new(next));
    self.inner.gate.0.1.store(gate, Ordering::Release);
    self.inner.gate.0.0.store(max_p1, Ordering::Release);
    Some(out)
  }
  #[inline(always)]
  fn maybe_enabled(&self, level: u8, ov: Option<u8>) -> bool {
    let ceiling_p1 = self.inner.gate.0.0.load(Ordering::Relaxed);
    level < ceiling_p1 || ov.is_some_and(|v| ceiling_p1 != 0 && level_allows(v, level))
  }
  pub fn console_exporter_id(&self) -> Option<u64> {
    lock(&self.inner.reg).1
  }

  pub fn buffer_capacity(&self) -> usize {
    lock(&self.inner.ring).max_records
  }

  pub fn buffer_max_bytes(&self) -> usize {
    lock(&self.inner.ring).max_bytes
  }

  pub fn buffer_bytes(&self) -> usize {
    lock(&self.inner.ring).used_bytes
  }

  pub fn history(&self) -> Vec<Arc<Message>> {
    lock(&self.inner.ring).entries.iter().map(|(m, _)| Arc::clone(m)).collect()
  }

  pub fn clear_history(&self) {
    let mut ring = lock(&self.inner.ring);
    ring.entries.clear();
    ring.used_bytes = 0;
  }

  pub fn level_filter(&self) -> Option<LogLevelFilter> {
    self.inner.snapshot.0.load().env_filter.clone()
  }

  pub fn flush(&self) {
    self.inner.snapshot.0.load_full().exporters.iter().for_each(|e| e.1.flush());
  }

  pub fn logger(&self, name: impl Into<String>) -> Logger {
    self.make_logger(name.into(), None)
  }

  pub fn refresh_env_log_filter_from(&self, get_var: impl Fn(&str) -> Option<String>) {
    self.set_level_filter(env_filter(get_var));
  }

  pub fn is_enabled(&self, level: u8, name: &str, ov: Option<u8>) -> bool {
    self.maybe_enabled(level, ov) && level < self.inner.snapshot.0.load().effective_max_p1(name, ov)
  }
  pub fn set_span_events(&self, events: SpanEvents) {
    self.inner.span_events.store(events.bits(), Ordering::Release);
  }
  #[inline]
  pub fn span_events(&self) -> SpanEvents {
    SpanEvents::from_bits(self.inner.span_events.load(Ordering::Acquire))
  }
  pub fn set_span_event_level(&self, level: LoggerLevel) {
    self.inner.span_event_level.store(level.as_u8(), Ordering::Release);
  }
  #[inline]
  pub fn span_event_level(&self) -> LoggerLevel {
    SPAN_LEVELS.get(usize::from(self.inner.span_event_level.load(Ordering::Acquire))).map_or(LoggerLevel::Off, |&(l, _)| l)
  }
  pub fn register_exporter(&self, exp: Arc<dyn Exporter>) -> u64 {
    let cfg = exp.config();
    self
      .update_snapshot(|reg, next| {
        reg.0 += 1;
        let rule = classify_levels(&cfg, next.env_filter.as_ref());
        next.exporters.push((reg.0, exp, cfg, rule, Arc::default()));
        Some(reg.0)
      })
      .unwrap_or(0)
  }
  pub fn remove_exporter(&self, id: u64) -> bool {
    self
      .update_snapshot(|reg, next| {
        next.exporters.remove(next.exporters.iter().position(|e| e.0 == id)?);
        reg.1.take_if(|&mut cid| cid == id);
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
      if report.realm_id(Self::NAME) != realm || !IN_ERROR_LOG.try_with(|f| !f.replace(true)).unwrap_or(false) {
        return Ok(());
      }
      let (_g, msg) = (Guard, vec![LogValue::from(report.error.to_string())]);
      if let Some(scoped) = report.get_service::<LoggerService>() {
        scoped.call(None).error(msg);
      } else {
        let ic = report.resolve_intercept(&svc);
        svc.make_logger(ic.name.filter(|s| !s.is_empty()).unwrap_or_else(|| hyphenate(&report.fiber.name())), ic.level).error(msg);
      }
      Ok(())
    })
  }
  fn update_buffer_limits(&self, capacity: Option<usize>, max_bytes: Option<usize>) {
    self.update_snapshot(|_, next| {
      let mut ring = lock(&self.inner.ring);
      if let Some(c) = capacity {
        ring.max_records = c;
      }
      if let Some(m) = max_bytes {
        ring.max_bytes = m;
      }
      if ring.max_records == 0 || ring.max_bytes == 0 {
        ring.entries = VecDeque::new();
        ring.used_bytes = 0;
      } else {
        while ring.entries.len() > ring.max_records || ring.used_bytes > ring.max_bytes {
          let Some((_, old_bytes)) = ring.entries.pop_front() else { break };
          ring.used_bytes = ring.used_bytes.saturating_sub(old_bytes);
        }
      }
      next.buffer_enabled = ring.max_records > 0 && ring.max_bytes > 0;
      Some(())
    });
  }
  pub fn set_buffer_capacity(&self, capacity: usize) {
    self.update_buffer_limits(Some(capacity), None);
  }
  pub fn set_buffer_max_bytes(&self, max_bytes: usize) {
    self.update_buffer_limits(None, Some(max_bytes));
  }
  fn push_ring_buffer(&self, msg: Arc<Message>) {
    let cost = msg.approx_bytes();
    let (mut first_evicted, mut extra_evicted) = (None, Vec::new());
    {
      let mut ring = lock(&self.inner.ring);
      if ring.max_records == 0 || ring.max_bytes == 0 || cost > ring.max_bytes {
        drop(ring);
        return recycle_message(msg);
      }
      while !ring.entries.is_empty() && (ring.entries.len() >= ring.max_records || ring.used_bytes.saturating_add(cost) > ring.max_bytes) {
        if let Some((old, old_bytes)) = ring.entries.pop_front() {
          ring.used_bytes = ring.used_bytes.saturating_sub(old_bytes);
          if first_evicted.is_none() {
            first_evicted = Some(old);
          } else {
            extra_evicted.push(old);
          }
        }
      }
      ring.used_bytes = ring.used_bytes.saturating_add(cost);
      ring.entries.push_back((msg, cost));
    }
    first_evicted.into_iter().chain(extra_evicted).for_each(recycle_message);
  }
  pub fn set_level_filter(&self, filter: Option<LogLevelFilter>) {
    self.update_snapshot(|_, next| {
      next.env_filter = filter;
      next.exporters.iter_mut().for_each(|e| e.3 = classify_levels(&e.2, next.env_filter.as_ref()));
      Some(())
    });
  }
  pub fn set_sampling_policy(&self, policy: Option<SamplingPolicy>) {
    self.update_snapshot(|_, next| {
      next.sampler = policy.map(|p| Arc::new(Sampler::new(p)));
      Some(())
    });
  }
  pub fn sampling_policy(&self) -> Option<SamplingPolicy> {
    self.inner.snapshot.0.load().sampler.as_ref().map(|s| s.policy())
  }
  pub fn sampled_dropped_count(&self) -> u64 {
    self.inner.sampled_dropped.0.load(Ordering::Relaxed)
  }
  /// Evaluates sampling at an explicit `now_ms` timestamp.
  /// Non-production test hook; disabled by default and gated behind `test-hooks`.
  #[cfg(feature = "test-hooks")]
  #[doc(hidden)]
  pub fn check_sampling_at(&self, level: u8, target: &str, first_arg: Option<&LogValue>, now_ms: u64) -> bool {
    let snap = self.inner.snapshot.0.load();
    if let Some(sampler) = snap.sampler.as_ref()
      && !sampler.allow_at(level, target, first_arg, now_ms)
    {
      self.inner.sampled_dropped.0.fetch_add(1, Ordering::Relaxed);
      return false;
    }
    true
  }
  fn make_logger(&self, mut name: String, level: Option<u8>) -> Logger {
    if name.len() > MAX_SPAN_NAME_BYTES {
      name.truncate(name.floor_char_boundary(MAX_SPAN_NAME_BYTES));
      name.shrink_to_fit();
    }
    let shared_name = Arc::from(name.as_str());
    Logger { name, level, bindings: Arc::clone(&self.inner.empty_bindings), flat_bindings: None, shared_name, service: self.clone() }
  }
  fn dispatch_checked<F: FnOnce(&mut Bindings, Option<&SpanFieldsArc>)>(
    &self, meta: (LoggerType, u8, bool, u64), name: &str, shared_name: &Arc<str>, ov: Option<u8>, args: Vec<LogValue>, fill_bindings: F,
  ) {
    self.dispatch_with_span(meta, (name, shared_name, ov), args, None, fill_bindings);
  }
  fn dispatch_with_span<F: FnOnce(&mut Bindings, Option<&SpanFieldsArc>)>(
    &self, (kind, level, is_report, known_epoch): (LoggerType, u8, bool, u64), (name, shared_name, ov): (&str, &Arc<str>, Option<u8>), args: Vec<LogValue>,
    explicit_span: Option<(SpanContext, Option<&SpanMeta>)>, fill_bindings: F,
  ) {
    let snap = self.inner.snapshot.0.load();
    let (exporters, buf_on, mut fb) = (snap.exporters.as_slice(), snap.buffer_enabled, None);
    let first_idx = if !buf_on && known_epoch != 0 && snap.epoch == known_epoch && exporters.len() == 1 {
      0
    } else if let Some(i) = exporters.iter().position(|e| level_allows(snap.entry_limit(e, name, ov, &mut fb), level)) {
      i
    } else if buf_on && level_allows(snap.buffer_limit(name, ov, &mut fb), level) {
      exporters.len()
    } else {
      return;
    };
    let ts = if !is_report
      && let Some(sampler) = snap.sampler.as_ref()
      && level >= sampler.policy().min_level
    {
      let now = self.now_ms();
      if !sampler.allow_at(level, name, args.first(), now) {
        self.inner.sampled_dropped.0.fetch_add(1, Ordering::Relaxed);
        return;
      }
      now
    } else {
      self.now_ms()
    };
    let (sn, pooled, shard_idx) = self.acquire_local(is_report);
    let make = |span: Option<(SpanContext, Option<&SpanMeta>)>| alloc_message((sn, ts, kind, level), name, shared_name, args, span, pooled, fill_bindings);
    let msg = if is_report {
      make(None)
    } else if explicit_span.is_some() {
      make(explicit_span)
    } else {
      with_current_span(make)
    };
    let mut failures = Vec::new();
    for (idx, entry) in exporters[first_idx..].iter().enumerate() {
      if idx == 0 || level_allows(snap.entry_limit(entry, name, ov, &mut fb), level) {
        match entry.1.export_with_config(&msg, &entry.2) {
          Ok(()) if !is_report => entry.4.record_ok(shard_idx, sn),
          Err(err) if !is_report && entry.4.should_report_err(sn) => {
            #[cfg(not(target_arch = "wasm32"))]
            self.inner.native.0.0.fetch_add(1, Ordering::Release);
            failures.push(err);
          }
          _ => {}
        }
      }
    }
    if buf_on && level_allows(snap.buffer_limit(name, ov, &mut fb), level) {
      self.push_ring_buffer(msg)
    } else {
      recycle_message(msg)
    }
    drop(snap);
    if !failures.is_empty() && self.maybe_enabled(0, None) {
      fn clear(b: &mut Bindings, _: Option<&SpanFieldsArc>) {
        b.set_or_clear_flat_parents(None, None);
      }
      let name: Arc<str> = Arc::from("logger");
      failures.into_iter().for_each(|err| self.dispatch_checked((LoggerType::Error, 0, true, 0), &name, &name, None, vec![LogValue::String(err)], clear));
    }
  }
}
impl Service for LoggerService {
  const NAME: &'static str = "std:logger";
  type Metadata = LoggerIntercept;
  fn merge_intercept(&self, values: &[Self::Metadata]) -> Self::Metadata {
    values.iter().fold(LoggerIntercept::default(), |mut acc, l| {
      acc.name = l.name.as_deref().filter(|s| !s.is_empty()).map(str::to_owned).or(acc.name);
      acc.level = l.level.or(acc.level);
      acc
    })
  }
}
impl CallableService for LoggerService {
  type Input = Option<String>;
  type Output = Logger;
  fn invoke(&self, scope: &Scoped<Self>, input: Self::Input) -> Self::Output {
    let ic = scope.resolve_intercept();
    self.make_logger(input.filter(|s| !s.is_empty()).or_else(|| ic.name.filter(|s| !s.is_empty())).unwrap_or_else(|| hyphenate(&scope.caller().fiber().name())), ic.level)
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
#[derive(Clone)]
pub struct Logger {
  pub name: String,
  pub level: Option<u8>,
  bindings: Arc<BTreeMap<String, LogValue>>,
  flat_bindings: Option<Arc<FlatBindings>>,
  shared_name: Arc<str>,
  service: LoggerService,
}
macro_rules! impl_level_methods {
  ($(($name:ident, $fields:ident, $kind:ident, $lvl:literal)),+ $(,)?) => {
    $(
      #[inline(always)]
      pub fn $name(&self, args: Vec<LogValue>) {
        self.log(LoggerType::$kind, $lvl, args);
      }
      #[inline(always)]
      pub fn $fields<K: Into<String>>(&self, args: Vec<LogValue>, fields: impl IntoIterator<Item = (K, LogValue)>) {
        self.log_with_fields(LoggerType::$kind, $lvl, args, fields);
      }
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

  pub fn flush(&self) {
    self.service.flush();
  }

  pub fn flat_bindings_strong_count(&self) -> usize {
    self.flat_bindings.as_ref().map_or(0, Arc::strong_count)
  }

  pub fn is_enabled(&self, level: u8) -> bool {
    if !self.service.maybe_enabled(level, self.level) {
      return false;
    }
    let g = self.service.inner.gate.0.1.load(Ordering::Relaxed);
    if (g & GATE_HAS_TARGETS) != 0 {
      self.check_enabled_with_gate(g, level).is_some()
    } else {
      ((g & GATE_SINGLE_STATIC) != 0 && level < (g as u8)) || self.service.is_enabled(level, &self.name, self.level)
    }
  }
  pub fn span(&self, name: impl Into<Arc<str>>) -> Span {
    Span::current_or_root_named(name).with_logger(self)
  }

  pub fn span_with_fields<K: Into<String>>(&self, name: impl Into<Arc<str>>, fields: impl IntoIterator<Item = (K, LogValue)>) -> Span {
    Span::current_or_root_named_with_fields(name, fields).with_logger(self)
  }

  pub(crate) fn emit_span_event(&self, ctx: SpanContext, meta: Option<&SpanMeta>, event: &'static str, timing: Option<(u64, u64)>) {
    let level = self.service.inner.span_event_level.load(Ordering::Acquire);
    let Some(&(_, kind)) = SPAN_LEVELS.get(usize::from(level)) else {
      return;
    };
    if !self.service.maybe_enabled(level, self.level) {
      return;
    }
    if let Some(known_epoch) = self.check_enabled_with_gate(self.service.inner.gate.0.1.load(Ordering::Relaxed), level) {
      let args = vec![LogValue::String(event.to_owned())];
      if let Some((busy_ns, idle_ns)) = timing {
        self.service.dispatch_with_span((kind, level, false, known_epoch), (&self.name, &self.shared_name, self.level), args, Some((ctx, meta)), |b, span| {
          b.fill_flat_overlay(span, self.flat_bindings.as_ref(), [("time.busy", LogValue::Uint(busy_ns)), ("time.idle", LogValue::Uint(idle_ns))])
        });
      } else {
        self.service.dispatch_with_span((kind, level, false, known_epoch), (&self.name, &self.shared_name, self.level), args, Some((ctx, meta)), |b, span| {
          b.set_or_clear_flat_parents(span, self.flat_bindings.as_ref())
        });
      }
    }
  }

  pub fn child<K: Into<String>>(&self, extra: impl IntoIterator<Item = (K, LogValue)>) -> Self {
    let mut iter = extra.into_iter().peekable();
    let (bindings, flat_bindings) = if iter.peek().is_none() {
      (Arc::clone(&self.bindings), self.flat_bindings.clone())
    } else {
      let mut entries: Vec<(String, LogValue)> = self.bindings.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
      let mut budget = MAX_LOG_TOTAL_BYTES.saturating_sub(self.flat_bindings.as_deref().map_or(0, FlatBindings::approx_bytes));
      clamp_entries_into(&mut entries, iter, MAX_LOG_BINDINGS, &mut budget);
      if entries.len() >= 2 {
        entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));
      }
      let bindings = Arc::new(entries.iter().cloned().collect::<BTreeMap<_, _>>());
      let flat_bindings = (!entries.is_empty()).then(|| Arc::new(FlatBindings::new(entries)));
      (bindings, flat_bindings)
    };
    Self { name: self.name.clone(), level: self.level, bindings, flat_bindings, shared_name: Arc::clone(&self.shared_name), service: self.service.clone() }
  }
  fn check_enabled_with_gate(&self, gate: u64, level: u8) -> Option<u64> {
    let epoch = gate >> 16;
    if (gate & GATE_HAS_TARGETS) == 0 {
      return Some(if (gate & GATE_SINGLE_STATIC) != 0 && level < (gate as u8) { epoch } else { 0 });
    }
    let snap = self.service.inner.snapshot.0.load();
    (level < snap.effective_max_p1(&self.name, self.level)).then_some(snap.epoch)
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
    if let Some(known_epoch) = self.check_enabled_with_gate(self.service.inner.gate.0.1.load(Ordering::Relaxed), level) {
      self.service.dispatch_checked((kind, level, false, known_epoch), &self.name, &self.shared_name, self.level, args, fill);
    }
  }
  impl_level_methods!((error, error_fields, Error, 0), (warn, warn_fields, Warn, 1), (info, info_fields, Info, 2), (debug, debug_fields, Debug, 3), (trace, trace_fields, Trace, 4));
}

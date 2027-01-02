mod dispatch;
mod log_bridge;
mod logger;

use std::cell::Cell;
use std::collections::{BTreeMap, VecDeque};
#[cfg(not(target_arch = "wasm32"))]
use std::sync::atomic::AtomicUsize;
use std::sync::{
  Arc, Mutex,
  atomic::{AtomicU8, AtomicU64, Ordering},
};

use arc_swap::{ArcSwap, Guard};
use cordis_core::lock::lock;
use cordis_core::{CallableService, Component, Context, CoreError, Disposable, EffectOutput, Scoped, Service};
use serde::{Deserialize, Serialize};

pub use dispatch::{LogHook, LogProcessor};
pub use log_bridge::LogBridge;
pub use logger::Logger;

pub(crate) use dispatch::level_allows;
use dispatch::{
  CACHE_EPOCH_MASK, DispatchSnapshot, Entry, GATE_HAS_SPANS, HookProcessor, MessageMeta, OK_SHARDS, RingBuffer, alloc_message, classify_levels, compute_capture_thread, compute_gate,
  compute_stacktrace_level, recycle_message,
};
#[cfg(not(target_arch = "wasm32"))]
use dispatch::{LOCAL, LOCAL_SHARD, SEQ_BATCH, SeqBatch};

use crate::level::{LogLevelFilter, LoggerLevel, LoggerType};
use crate::message::{Bindings, FlatBindings, LogValue, MAX_LOG_BINDINGS, MAX_LOG_TOTAL_BYTES, Message, clamp_entries_into_sorted};
use crate::sampler::{Sampler, SamplingPolicy};
use crate::sink::{CachePadded, ConsoleExporter, Exporter, ExporterConfig};
use crate::trace::{MAX_SPAN_NAME_BYTES, SpanContext, SpanEvents, SpanFieldsArc, SpanMeta, with_current_span};

type RegistryMeta = (u64, Option<u64>);

pub(super) const SPAN_LEVELS: [(LoggerLevel, LoggerType); 5] = [
  (LoggerLevel::Error, LoggerType::Error),
  (LoggerLevel::Warn, LoggerType::Warn),
  (LoggerLevel::Info, LoggerType::Info),
  (LoggerLevel::Debug, LoggerType::Debug),
  (LoggerLevel::Trace, LoggerType::Trace),
];

pub const DEFAULT_BUFFER_CAPACITY: usize = 0;
pub const DEFAULT_BUFFER_MAX_BYTES: usize = 4 * 1024 * 1024;
const MAX_INITIAL_BUFFER_PREALLOC: usize = 1000;

thread_local! {
  static IN_ERROR_LOG: Cell<bool> = const { Cell::new(false) };
  static IN_LOG_PROCESSOR: Cell<bool> = const { Cell::new(false) };
}

#[inline(never)]
fn run_processors(processors: &[(u64, Arc<dyn LogProcessor>)], msg: &mut Arc<Message>) -> bool {
  struct Reset;
  impl Drop for Reset {
    fn drop(&mut self) {
      let _ = IN_LOG_PROCESSOR.try_with(|c| c.set(false));
    }
  }
  if !IN_LOG_PROCESSOR.try_with(|c| !c.replace(true)).unwrap_or(false) {
    return true;
  }
  let _reset = Reset;
  let m = Arc::make_mut(msg);
  for (_, proc) in processors {
    if !proc.on_emit(m) {
      return false;
    }
  }
  true
}

fn env_filter(get: impl Fn(&str) -> Option<String>) -> Option<LogLevelFilter> {
  ["CORDIS_LOG_LEVEL", "LOG_LEVEL", "RUST_LOG"].into_iter().find_map(|k| get(k).and_then(|v| LogLevelFilter::parse(&v)))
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

#[repr(C)]
struct ServiceInner {
  gate: CachePadded<(AtomicU8, AtomicU64)>,
  snapshot: CachePadded<ArcSwap<DispatchSnapshot>>,
  seq: CachePadded<AtomicU64>,
  sampled_dropped: [CachePadded<AtomicU64>; OK_SHARDS],
  #[cfg(not(target_arch = "wasm32"))]
  native: (CachePadded<AtomicU64>, u64),
  reg: Mutex<RegistryMeta>,
  ring: Mutex<RingBuffer>,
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
    let has_spans = env_filter.as_ref().is_some_and(LogLevelFilter::has_span_directives);
    let snap = Arc::new(DispatchSnapshot {
      epoch: 1,
      exporters: vec![Entry { id: 1, exporter: Arc::new(ConsoleExporter::new()), config: cfg, rule, status: Arc::default() }],
      processors: Vec::new(),
      env_filter,
      buffer_enabled: capacity > 0,
      capture_thread: 0,
      stacktrace_level: LoggerLevel::Off.as_u8(),
      has_spans,
      sampler: None,
      base_bindings: None,
    });
    let (max_p1, gate) = compute_gate(&snap);
    Self {
      inner: Arc::new(ServiceInner {
        gate: CachePadded((AtomicU8::new(max_p1), AtomicU64::new(gate))),
        snapshot: CachePadded(ArcSwap::new(snap)),
        seq: CachePadded(AtomicU64::new(0)),
        sampled_dropped: std::array::from_fn(|_| CachePadded(AtomicU64::new(0))),
        #[cfg(not(target_arch = "wasm32"))]
        native: (CachePadded(AtomicU64::new(0)), service_id),
        reg: Mutex::new((1, Some(1))),
        ring: Mutex::new(RingBuffer { max_records: capacity, max_bytes: DEFAULT_BUFFER_MAX_BYTES, used_bytes: 0, entries: VecDeque::with_capacity(capacity.min(MAX_INITIAL_BUFFER_PREALLOC)) }),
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

  #[inline(always)]
  fn local_shard_idx() -> usize {
    #[cfg(not(target_arch = "wasm32"))]
    {
      static NEXT_SHARD: AtomicUsize = AtomicUsize::new(0);
      crate::tls_shard_idx(&LOCAL_SHARD, &NEXT_SHARD, OK_SHARDS)
    }
    #[cfg(target_arch = "wasm32")]
    {
      0
    }
  }

  fn acquire_local(&self, is_report: bool) -> (u64, Option<Arc<Message>>, usize) {
    let next_one = || self.inner.seq.0.fetch_add(1, Ordering::Relaxed) + 1;
    #[cfg(not(target_arch = "wasm32"))]
    if let Ok(res) = LOCAL.try_with(|l| {
      let (svc_id, err_ep) = (self.inner.native.1, self.inner.native.0.0.load(Ordering::Relaxed));
      let sn = if is_report {
        next_one()
      } else {
        let batch = l.seq.get();
        if batch.service_id == svc_id && batch.err_epoch == err_ep && batch.next < batch.end {
          l.seq.set(SeqBatch { next: batch.next + 1, ..batch });
          batch.next
        } else {
          let base = self.inner.seq.0.fetch_add(SEQ_BATCH, Ordering::Relaxed) + 1;
          l.seq.set(SeqBatch { service_id: svc_id, err_epoch: err_ep, next: base + 1, end: base + SEQ_BATCH });
          base
        }
      };
      (sn, l.msg.take(), Self::local_shard_idx())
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
    next.capture_thread = compute_capture_thread(&next.exporters);
    next.stacktrace_level = compute_stacktrace_level(&next.exporters);
    next.epoch = (next.epoch.wrapping_add(1) & CACHE_EPOCH_MASK).max(1);
    let (max_p1, gate) = compute_gate(&next);
    next.has_spans = (gate & GATE_HAS_SPANS) != 0;
    self.inner.snapshot.0.store(Arc::new(next));
    self.inner.gate.0.1.store(gate, Ordering::Release);
    self.inner.gate.0.0.store(max_p1, Ordering::Release);
    Some(out)
  }

  #[inline(always)]
  pub(super) fn maybe_enabled(&self, level: u8, ov: Option<u8>) -> bool {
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
    self.inner.snapshot.0.load_full().exporters.iter().for_each(|e| e.exporter.flush());
  }
  pub fn logger(&self, name: impl Into<String>) -> Logger {
    self.make_logger(name.into(), None)
  }
  pub fn refresh_env_log_filter_from(&self, get_var: impl Fn(&str) -> Option<String>) {
    self.set_level_filter(env_filter(get_var));
  }
  pub fn is_enabled(&self, level: u8, name: &str, ov: Option<u8>) -> bool {
    if !self.maybe_enabled(level, ov) {
      return false;
    }
    let snap = self.inner.snapshot.0.load();
    let max_p1 = if snap.has_spans { with_current_span(|sp| snap.effective_max_p1(name, ov, sp.and_then(|(_, m)| m))) } else { snap.effective_max_p1(name, ov, None) };
    level < max_p1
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

  pub fn try_register_exporter(&self, exp: Arc<dyn Exporter>) -> Result<u64, &'static str> {
    let cfg = exp.config();
    cfg.validate()?;
    Ok(
      self
        .update_snapshot(|reg, next| {
          reg.0 += 1;
          let rule = classify_levels(&cfg, next.env_filter.as_ref());
          next.exporters.push(Entry { id: reg.0, exporter: exp, config: cfg, rule, status: Arc::default() });
          Some(reg.0)
        })
        .unwrap_or(0),
    )
  }

  pub fn register_exporter(&self, exp: Arc<dyn Exporter>) -> u64 {
    self.try_register_exporter(exp).unwrap_or_else(|err| panic!("invalid exporter config: {err}"))
  }

  pub fn remove_exporter(&self, id: u64) -> bool {
    self
      .update_snapshot(|reg, next| {
        next.exporters.remove(next.exporters.iter().position(|e| e.id == id)?);
        reg.1.take_if(|&mut cid| cid == id);
        Some(())
      })
      .is_some()
  }

  pub fn exporter_config(&self, id: u64) -> Option<ExporterConfig> {
    self.inner.snapshot.0.load().exporters.iter().find(|e| e.id == id).map(|e| e.config.clone())
  }

  pub fn update_exporter_config(&self, id: u64, config: ExporterConfig) -> Result<bool, &'static str> {
    config.validate()?;
    self.modify_exporter_config(id, |cfg| *cfg = config)
  }

  /// Modifies an exporter's configuration in place and validates it before publishing.
  ///
  /// The callback `f` runs outside the internal registry mutex so re-entrant registry calls
  /// do not deadlock and concurrent registry updates are not blocked. Simultaneous
  /// `modify_exporter_config` calls on the same exporter ID use last-writer-wins semantics
  /// because `f` is `FnOnce` and executes once.
  pub fn modify_exporter_config(&self, id: u64, f: impl FnOnce(&mut ExporterConfig)) -> Result<bool, &'static str> {
    let Some(mut candidate) = self.exporter_config(id) else {
      return Ok(false);
    };
    f(&mut candidate);
    candidate.validate()?;
    let mut resize_err: Option<&'static str> = None;
    let updated = self
      .update_snapshot(|_, next| {
        let entry = next.exporters.iter_mut().find(|e| e.id == id)?;
        if candidate.queue_capacity != entry.config.queue_capacity || candidate.queue_max_bytes != entry.config.queue_max_bytes {
          if candidate.queue_capacity == 0 || candidate.queue_max_bytes == 0 {
            resize_err = Some("queue_capacity and queue_max_bytes must be greater than 0");
            return None;
          }
          if let Err(err) = entry.exporter.update_queue_limits(candidate.queue_capacity, candidate.queue_max_bytes) {
            resize_err = Some(err);
            return None;
          }
        }
        entry.rule = classify_levels(&candidate, next.env_filter.as_ref());
        entry.config = candidate;
        Some(())
      })
      .is_some();
    if let Some(err) = resize_err {
      return Err(err);
    }
    Ok(updated)
  }

  pub fn register_processor(&self, processor: Arc<dyn LogProcessor>) -> u64 {
    self
      .update_snapshot(|reg, next| {
        reg.0 += 1;
        next.processors.push((reg.0, processor));
        Some(reg.0)
      })
      .unwrap_or(0)
  }

  pub fn remove_processor(&self, id: u64) -> bool {
    self
      .update_snapshot(|_, next| {
        next.processors.remove(next.processors.iter().position(|(pid, _)| *pid == id)?);
        Some(())
      })
      .is_some()
  }

  pub fn register_hook(&self, hook: LogHook) -> u64 {
    self.register_processor(Arc::new(HookProcessor(hook)))
  }

  pub fn remove_hook(&self, id: u64) -> bool {
    self.remove_processor(id)
  }

  pub fn with_processor(self, processor: Arc<dyn LogProcessor>) -> Self {
    self.register_processor(processor);
    self
  }

  pub fn with_hook(self, hook: LogHook) -> Self {
    self.register_hook(hook);
    self
  }

  pub fn processor(&self, ctx: &Context, processor: Arc<dyn LogProcessor>) -> Result<Disposable, CoreError> {
    let svc = self.clone();
    ctx.effect(
      move || {
        let id = svc.register_processor(processor);
        Ok(EffectOutput::sync(move || {
          svc.remove_processor(id);
          Ok(())
        }))
      },
      Some("logger.processor()"),
    )
  }

  pub fn hook(&self, ctx: &Context, hook: LogHook) -> Result<Disposable, CoreError> {
    let svc = self.clone();
    ctx.effect(
      move || {
        let id = svc.register_hook(hook);
        Ok(EffectOutput::sync(move || {
          svc.remove_hook(id);
          Ok(())
        }))
      },
      Some("logger.hook()"),
    )
  }

  pub fn exporter(&self, ctx: &Context, exp: Arc<dyn Exporter>) -> Result<Disposable, CoreError> {
    let svc = self.clone();
    ctx.effect(
      move || {
        let id = svc.try_register_exporter(exp).map_err(|err| CoreError::custom(format!("invalid exporter config: {err}")))?;
        Ok(EffectOutput::sync(move || {
          svc.remove_exporter(id);
          Ok(())
        }))
      },
      Some("logger.exporter()"),
    )
  }

  pub fn attach(&self, ctx: &Context) -> Result<Disposable, CoreError> {
    let (svc, realm) = (self.clone(), ctx.realm_id(Self::NAME));
    ctx.on_error(move |report| {
      if report.realm_id(Self::NAME) != realm {
        return Ok(());
      }
      crate::with_reentrancy_guard(&IN_ERROR_LOG, || {
        let msg = vec![LogValue::from(report.error.to_string())];
        let ic = report.resolve_intercept(&svc);
        svc.make_logger(ic.name.filter(|s| !s.is_empty()).unwrap_or_else(|| hyphenate(&report.fiber_name())), ic.level).error_err(msg, &report.error);
      });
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
      next.exporters.iter_mut().for_each(|e| e.rule = classify_levels(&e.config, next.env_filter.as_ref()));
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
    self.inner.sampled_dropped.iter().fold(0u64, |acc, s| acc.wrapping_add(s.0.load(Ordering::Relaxed)))
  }
  pub fn set_base_bindings<K: Into<String>>(&self, bindings: impl IntoIterator<Item = (K, LogValue)>) {
    let mut entries = Vec::new();
    let mut budget = MAX_LOG_TOTAL_BYTES;
    clamp_entries_into_sorted(&mut entries, bindings, MAX_LOG_BINDINGS, &mut budget, None);
    let next_bindings = (!entries.is_empty()).then(|| Arc::new(FlatBindings::new(entries)));
    self.update_snapshot(|_, next| {
      next.base_bindings = next_bindings;
      Some(())
    });
  }
  pub fn clear_base_bindings(&self) {
    self.update_snapshot(|_, next| {
      next.base_bindings = None;
      Some(())
    });
  }
  pub fn base_bindings(&self) -> BTreeMap<String, LogValue> {
    self.inner.snapshot.0.load().base_bindings.as_deref().map_or_else(BTreeMap::new, |fb| fb.as_map().clone())
  }

  fn make_logger(&self, mut name: String, level: Option<u8>) -> Logger {
    let clamped = crate::clamp_str(&name, MAX_SPAN_NAME_BYTES).len();
    if clamped < name.len() {
      name.truncate(clamped);
      name.shrink_to_fit();
    }
    let shared_name = Arc::from(name.as_str());
    let flat_bindings = self.inner.snapshot.0.load().base_bindings.clone();
    Logger { name, level, flat_bindings, shared_name, service: self.clone(), level_cache: AtomicU64::new(0) }
  }

  fn dispatch_with_span<A: FnOnce() -> Vec<LogValue>, F: FnOnce(&mut Bindings, Option<&SpanFieldsArc>, Option<&Arc<FlatBindings>>)>(
    &self, meta: DispatchMeta, target: (&str, Option<&Arc<str>>, Option<u8>), make_args: A, explicit_span: Option<(SpanContext, Option<&SpanMeta>)>, cached_snap: Option<Guard<Arc<DispatchSnapshot>>>,
    fill_bindings: F,
  ) {
    let snap = cached_snap.unwrap_or_else(|| self.inner.snapshot.0.load());
    let failures = self.dispatch_on_snap(&snap, meta, target, make_args, explicit_span, fill_bindings);
    drop(snap);
    if !failures.is_empty() && self.maybe_enabled(0, None) {
      self.report_failures(failures);
    }
  }

  fn dispatch_on_snap<A: FnOnce() -> Vec<LogValue>, F: FnOnce(&mut Bindings, Option<&SpanFieldsArc>, Option<&Arc<FlatBindings>>)>(
    &self, snap: &DispatchSnapshot, meta: DispatchMeta, (name, shared_name, ov): (&str, Option<&Arc<str>>, Option<u8>), make_args: A, explicit_span: Option<(SpanContext, Option<&SpanMeta>)>,
    fill_bindings: F,
  ) -> Vec<String> {
    let is_report = meta.is_report;
    let prepared = if !is_report && !meta.span_resolved && explicit_span.is_none() && snap.has_spans {
      with_current_span(|cur| self.prepare_dispatch(snap, meta, (name, shared_name, ov), make_args, cur, fill_bindings))
    } else {
      self.prepare_dispatch(snap, meta, (name, shared_name, ov), make_args, explicit_span, fill_bindings)
    };
    let Some(PreparedDispatch { mut msg, sn, shard_idx, first_idx, match_mask, extra_matches, push_buffer }) = prepared else {
      return Vec::new();
    };
    if !is_report && !snap.processors.is_empty() && !run_processors(&snap.processors, &mut msg) {
      recycle_message(msg);
      return Vec::new();
    }
    let mut failures = Vec::new();
    let mut extra_pos = 0;
    for (idx, entry) in snap.exporters[first_idx..].iter().enumerate() {
      let matched = if idx == 0 {
        true
      } else {
        let offset = idx - 1;
        if offset < 64 {
          (match_mask & (1u64 << offset)) != 0
        } else if extra_matches.get(extra_pos).copied() == Some(offset) {
          extra_pos += 1;
          true
        } else {
          false
        }
      };
      if matched {
        match entry.exporter.export_with_config(&msg, &entry.config) {
          Ok(()) if !is_report => entry.status.record_ok(shard_idx, sn),
          Err(err) if !is_report && entry.status.should_report_err(sn) => {
            #[cfg(not(target_arch = "wasm32"))]
            self.inner.native.0.0.fetch_add(1, Ordering::Release);
            failures.push(err);
          }
          _ => {}
        }
      }
    }
    if push_buffer {
      self.push_ring_buffer(msg);
    } else {
      recycle_message(msg);
    }
    failures
  }

  #[cold]
  fn report_failures(&self, failures: Vec<String>) {
    fn clear(b: &mut Bindings, _: Option<&SpanFieldsArc>, _: Option<&Arc<FlatBindings>>) {
      b.set_or_clear_flat_parents(None, None);
    }
    failures.into_iter().for_each(|err| {
      self.dispatch_with_span(
        DispatchMeta { kind: LoggerType::Error, level: 0, is_report: true, span_resolved: true, known_epoch: 0, location: None },
        ("logger", None, None),
        move || vec![LogValue::String(err)],
        None,
        None,
        clear,
      )
    });
  }

  fn prepare_dispatch<A: FnOnce() -> Vec<LogValue>, F: FnOnce(&mut Bindings, Option<&SpanFieldsArc>, Option<&Arc<FlatBindings>>)>(
    &self, snap: &DispatchSnapshot, DispatchMeta { kind, level, is_report, span_resolved, known_epoch, location }: DispatchMeta, (name, shared_name, ov): (&str, Option<&Arc<str>>, Option<u8>),
    make_args: A, resolved_span: Option<(SpanContext, Option<&SpanMeta>)>, fill_bindings: F,
  ) -> Option<PreparedDispatch> {
    let span_meta = if is_report { None } else { resolved_span.and_then(|(_, m)| m) };
    let (exporters, buf_on, mut fb) = (snap.exporters.as_slice(), snap.buffer_enabled, None);
    let known = known_epoch != 0 && snap.epoch == known_epoch;
    let (first_idx, buf_allows) = if !buf_on && known && exporters.len() == 1 {
      (0, false)
    } else if buf_on && known && exporters.is_empty() {
      (0, true)
    } else if let Some(i) = exporters.iter().position(|e| level_allows(snap.entry_limit(e, name, ov, span_meta, &mut fb), level)) {
      (i, false)
    } else if buf_on && level_allows(snap.buffer_limit(name, ov, span_meta, &mut fb), level) {
      (exporters.len(), true)
    } else {
      return None;
    };
    let args = make_args();
    let ts = if !is_report
      && let Some(sampler) = snap.sampler.as_ref()
      && level >= sampler.min_level()
    {
      let now = self.now_ms();
      if !sampler.allow_at(level, name, args.first(), now) {
        self.inner.sampled_dropped[Self::local_shard_idx()].0.fetch_add(1, Ordering::Relaxed);
        return None;
      }
      now
    } else {
      self.now_ms()
    };
    let (mut match_mask, mut extra_matches) = (0u64, Vec::new());
    let check_st = !is_report && level_allows(snap.stacktrace_level, level);
    let mut capture_stacktrace = false;
    if first_idx < exporters.len() {
      if check_st && level_allows(exporters[first_idx].config.stacktrace_level.as_u8(), level) {
        capture_stacktrace = true;
      }
      for (offset, entry) in exporters[first_idx + 1..].iter().enumerate() {
        if level_allows(snap.entry_limit(entry, name, ov, span_meta, &mut fb), level) {
          if check_st && !capture_stacktrace && level_allows(entry.config.stacktrace_level.as_u8(), level) {
            capture_stacktrace = true;
          }
          if offset < 64 {
            match_mask |= 1u64 << offset;
          } else {
            extra_matches.push(offset);
          }
        }
      }
    }
    let push_buffer = buf_on && (buf_allows || level_allows(snap.buffer_limit(name, ov, span_meta, &mut fb), level));
    let (sn, pooled, shard_idx) = self.acquire_local(is_report);
    let capture_thread = if is_report { 0 } else { snap.capture_thread };
    let base_bindings = snap.base_bindings.as_ref();
    let make = |span: Option<(SpanContext, Option<&SpanMeta>)>| {
      alloc_message(MessageMeta { sn, ts, kind, level, location }, (name, shared_name), args, span, (capture_thread, capture_stacktrace), pooled, |b, sf| fill_bindings(b, sf, base_bindings))
    };
    let msg = if is_report {
      make(None)
    } else if span_resolved || resolved_span.is_some() || snap.has_spans {
      make(resolved_span)
    } else {
      with_current_span(make)
    };
    Some(PreparedDispatch { msg, sn, shard_idx, first_idx, match_mask, extra_matches, push_buffer })
  }
}

#[derive(Clone, Copy)]
pub(super) struct DispatchMeta {
  pub(super) kind: LoggerType,
  pub(super) level: u8,
  pub(super) is_report: bool,
  pub(super) span_resolved: bool,
  pub(super) known_epoch: u64,
  pub(super) location: Option<(&'static str, u32)>,
}

struct PreparedDispatch {
  msg: Arc<Message>,
  sn: u64,
  shard_idx: usize,
  first_idx: usize,
  match_mask: u64,
  extra_matches: Vec<usize>,
  push_buffer: bool,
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

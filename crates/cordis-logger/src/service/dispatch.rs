use std::borrow::Cow;
#[cfg(not(target_arch = "wasm32"))]
use std::cell::Cell;
use std::collections::VecDeque;
use std::sync::{
  Arc,
  atomic::{AtomicU64, Ordering},
};

use crate::level::{LogLevelFilter, LoggerLevel, LoggerType, PrefixMap};
use crate::message::{Bindings, LogValue, Message, clamp_args};
use crate::sampler::Sampler;
use crate::sink::{CachePadded, Exporter, ExporterConfig};
use crate::trace::{MAX_SPAN_NAME_BYTES, SpanContext, SpanFieldsArc, SpanMeta};

#[cfg(not(target_arch = "wasm32"))]
pub(super) const OK_SHARDS: usize = 32;
#[cfg(target_arch = "wasm32")]
pub(super) const OK_SHARDS: usize = 1;
#[cfg(not(target_arch = "wasm32"))]
pub(super) const SEQ_BATCH: u64 = 64;

pub(super) const CACHE_EPOCH_MASK: u64 = (1u64 << 47) - 1;
pub(super) const GATE_HAS_TARGETS: u64 = 1 << 8;
pub(super) const GATE_SINGLE_STATIC: u64 = 1 << 9;
pub(super) const GATE_SINGLE_FALLBACK: u64 = 1 << 10;

#[cfg(not(target_arch = "wasm32"))]
#[derive(Copy, Clone)]
pub(super) struct SeqBatch {
  pub(super) service_id: u64,
  pub(super) err_epoch: u64,
  pub(super) next: u64,
  pub(super) end: u64,
}

#[cfg(not(target_arch = "wasm32"))]
pub(super) struct LocalPool {
  pub(super) msg: Cell<Option<Arc<Message>>>,
  pub(super) seq: Cell<SeqBatch>,
}

#[cfg(not(target_arch = "wasm32"))]
thread_local! {
  pub(super) static LOCAL: LocalPool = const { LocalPool { msg: Cell::new(None), seq: Cell::new(SeqBatch { service_id: 0, err_epoch: 0, next: 0, end: 0 }) } };
  pub(super) static LOCAL_SHARD: Cell<usize> = const { Cell::new(usize::MAX) };
}

#[inline(always)]
pub(super) const fn level_allows(limit: u8, level: u8) -> bool {
  level < limit.wrapping_add(1)
}

#[inline(always)]
const fn max_non_off(a: u8, b: u8) -> u8 {
  if a == u8::MAX {
    b
  } else if b == u8::MAX || a >= b {
    a
  } else {
    b
  }
}

#[inline]
fn clamp_logger_name(name: &str) -> &str {
  if name.len() <= MAX_SPAN_NAME_BYTES { name } else { &name[..name.floor_char_boundary(MAX_SPAN_NAME_BYTES)] }
}

pub(super) fn alloc_message<F: FnOnce(&mut Bindings, Option<&SpanFieldsArc>)>(
  (sn, ts, kind, level, location): (u64, u64, LoggerType, u8, Option<(&'static str, u32)>), name: &str, shared_name: &Arc<str>, args: Vec<LogValue>, span: Option<(SpanContext, Option<&SpanMeta>)>,
  pooled: Option<Arc<Message>>, fill: F,
) -> Arc<Message> {
  let args = if args.is_empty() { args } else { clamp_args(args) };
  let (file, line) = match location {
    Some((f, l)) => (Some(Cow::Borrowed(f)), Some(l)),
    None => (None, None),
  };
  let (trace_id, span_id, parent_span_id, trace_flags, span_meta) = match span {
    Some((ctx, sm)) if ctx.is_valid() => (Some(ctx.trace_id()), Some(ctx.span_id()), ctx.parent_span_id(), ctx.trace_flags(), sm),
    _ => (None, None, None, 0, None),
  };
  let clamped_name = clamp_logger_name(name);
  let resolve_name = || if shared_name.as_ref() == clamped_name { Arc::clone(shared_name) } else { Arc::from(clamped_name) };
  #[cfg(not(target_arch = "wasm32"))]
  if let Some(mut pooled) = pooled
    && let Some(m) = Arc::get_mut(&mut pooled)
  {
    (m.sn, m.ts, m.kind, m.level, m.args, m.trace_id, m.span_id, m.parent_span_id, m.trace_flags, m.file, m.line) =
      (sn, ts, kind, level, args, trace_id, span_id, parent_span_id, trace_flags, file, line);
    if !Arc::ptr_eq(&m.name, shared_name) && m.name.as_ref() != clamped_name {
      m.name = resolve_name();
    }
    crate::message::assign_arc(&mut m.span_name, span_meta.and_then(|sm| sm.name.as_ref()));
    crate::message::assign_arc(&mut m.bindings.span_names, span_meta.filter(|sm| !sm.names.is_empty()).map(|sm| &sm.names));
    crate::message::assign_arc(&mut m.tracestate, span_meta.and_then(|sm| sm.tracestate.as_ref()));
    match span_meta {
      Some(sm) => sm.with_fields(|sf| fill(&mut m.bindings, sf)),
      None => fill(&mut m.bindings, None),
    }
    return pooled;
  }
  let _ = pooled;
  let mut bindings = Bindings::default();
  match span_meta {
    Some(sm) => sm.with_fields(|sf| fill(&mut bindings, sf)),
    None => fill(&mut bindings, None),
  }
  bindings.span_names = span_meta.filter(|sm| !sm.names.is_empty()).map(|sm| Arc::clone(&sm.names));
  Arc::new(Message {
    sn,
    ts,
    name: resolve_name(),
    kind,
    level,
    args,
    bindings,
    trace_id,
    span_id,
    parent_span_id,
    trace_flags,
    span_name: span_meta.and_then(|sm| sm.name.clone()),
    tracestate: span_meta.and_then(|sm| sm.tracestate.clone()),
    file,
    line,
  })
}

pub(super) fn recycle_message(#[allow(unused_mut)] mut msg: Arc<Message>) {
  #[cfg(not(target_arch = "wasm32"))]
  if let Some(m) = Arc::get_mut(&mut msg) {
    (m.args, m.trace_id, m.span_id, m.parent_span_id, m.trace_flags, m.file, m.line) = (Vec::new(), None, None, None, 0, None, None);
    m.bindings.clear_keep_capacity();
    let _ = LOCAL.try_with(|l| l.msg.replace(Some(msg)));
  }
  #[cfg(target_arch = "wasm32")]
  let _ = msg;
}

#[derive(Default)]
pub(super) struct ExporterStatus {
  ok_shards: [CachePadded<AtomicU64>; OK_SHARDS],
  reported_err: CachePadded<AtomicU64>,
}
impl ExporterStatus {
  #[inline(always)]
  pub(super) fn record_ok(&self, shard_idx: usize, sn: u64) {
    let shard = &self.ok_shards[shard_idx].0;
    if shard.load(Ordering::Relaxed) < sn {
      #[cfg(not(target_arch = "wasm32"))]
      shard.fetch_max(sn, Ordering::Release);
      #[cfg(target_arch = "wasm32")]
      shard.store(sn, Ordering::Release);
    }
  }
  #[cold]
  pub(super) fn should_report_err(&self, sn: u64) -> bool {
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
pub(super) enum LevelRule {
  Fallback,
  Static(u8),
  Compiled { default: Option<u8>, targets: PrefixMap },
}

pub(super) fn classify_levels(cfg: &ExporterConfig, env_filter: Option<&LogLevelFilter>) -> LevelRule {
  match cfg.levels.as_ref().filter(|m| !m.is_empty()) {
    None => env_filter.filter(|f| f.targets().next().is_none()).and_then(LogLevelFilter::default_level).map_or(LevelRule::Fallback, LevelRule::Static),
    Some(m) if m.len() == 1 && m.contains_key("default") => LevelRule::Static(m["default"]),
    Some(m) => LevelRule::Compiled { default: m.get("default").copied(), targets: PrefixMap::from_hash_map(m, true) },
  }
}

#[derive(Clone)]
pub(super) struct Entry {
  pub(super) id: u64,
  pub(super) exporter: Arc<dyn Exporter>,
  pub(super) config: ExporterConfig,
  pub(super) rule: LevelRule,
  pub(super) status: Arc<ExporterStatus>,
}

#[derive(Clone)]
pub(super) struct DispatchSnapshot {
  pub(super) epoch: u64,
  pub(super) exporters: Vec<Entry>,
  pub(super) env_filter: Option<LogLevelFilter>,
  pub(super) buffer_enabled: bool,
  pub(super) sampler: Option<Arc<Sampler>>,
}
impl DispatchSnapshot {
  pub(super) fn buffer_limit(&self, name: &str, ov: Option<u8>, fb: &mut Option<Option<u8>>) -> u8 {
    fb.get_or_insert_with(|| self.env_filter.as_ref().and_then(|f| f.effective_level(name)).or(ov)).unwrap_or(LoggerLevel::Info.as_u8())
  }
  pub(super) fn entry_limit(&self, entry: &Entry, name: &str, ov: Option<u8>, fb: &mut Option<Option<u8>>) -> u8 {
    match &entry.rule {
      LevelRule::Static(l) => *l,
      LevelRule::Fallback => self.buffer_limit(name, ov, fb),
      LevelRule::Compiled { default, targets } => targets.lookup_prefix(name).or(*default).unwrap_or_else(|| self.buffer_limit(name, ov, fb)),
    }
  }
  pub(super) fn effective_max_p1(&self, name: &str, ov: Option<u8>) -> u8 {
    let mut fb = None;
    let init = if self.buffer_enabled { self.buffer_limit(name, ov, &mut fb) } else { u8::MAX };
    self.exporters.iter().fold(init, |m, e| max_non_off(m, self.entry_limit(e, name, ov, &mut fb))).wrapping_add(1)
  }
}

pub(super) fn compute_gate(snap: &DispatchSnapshot) -> (u8, u64) {
  if snap.exporters.is_empty() && !snap.buffer_enabled {
    return (0, (snap.epoch & CACHE_EPOCH_MASK) << 16);
  }
  let info = LoggerLevel::Info.as_u8();
  let mut has_targets = snap.env_filter.as_ref().is_some_and(|f| f.targets().next().is_some());
  let env_max = snap.env_filter.as_ref().map_or(info, |f| f.targets().fold(f.default_level().unwrap_or(info), |m, (_, l)| max_non_off(m, l)));
  let max_lvl = snap.exporters.iter().fold(if snap.buffer_enabled { env_max } else { u8::MAX }, |acc, entry| match &entry.rule {
    LevelRule::Static(l) => max_non_off(acc, *l),
    LevelRule::Fallback => max_non_off(acc, env_max),
    LevelRule::Compiled { .. } => {
      has_targets = true;
      entry.config.levels.as_ref().map_or(acc, |m| {
        let hi = m.values().fold(acc, |a, &l| max_non_off(a, l));
        if m.contains_key("default") { hi } else { max_non_off(hi, env_max) }
      })
    }
  });
  let max_p1 = max_lvl.wrapping_add(1);
  let single_flags = if snap.buffer_enabled {
    0
  } else {
    match snap.exporters.as_slice() {
      [Entry { rule: LevelRule::Static(_), .. }] => GATE_SINGLE_STATIC,
      [Entry { rule: LevelRule::Fallback, .. }] if !has_targets => GATE_SINGLE_FALLBACK,
      _ => 0,
    }
  };
  (max_p1, ((snap.epoch & CACHE_EPOCH_MASK) << 16) | if has_targets { GATE_HAS_TARGETS } else { 0 } | single_flags | u64::from(max_p1))
}

pub(super) struct RingBuffer {
  pub(super) max_records: usize,
  pub(super) max_bytes: usize,
  pub(super) used_bytes: usize,
  pub(super) entries: VecDeque<(Arc<Message>, usize)>,
}

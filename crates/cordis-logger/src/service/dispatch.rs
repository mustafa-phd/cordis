use std::borrow::Cow;
#[cfg(not(target_arch = "wasm32"))]
use std::cell::Cell;
use std::collections::VecDeque;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::OnceLock;
use std::sync::{
  Arc,
  atomic::{AtomicU64, Ordering},
};

use crate::level::{LogLevelFilter, LoggerLevel, LoggerType};
use crate::message::{Bindings, FlatBindings, LogValue, Message, clamp_args};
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
pub(super) const GATE_HAS_SPANS: u64 = 1 << 11;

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
pub(crate) const fn level_allows(limit: u8, level: u8) -> bool {
  level < limit.wrapping_add(1)
}

use crate::level::max_non_off_level as max_non_off;

const CAPTURE_THREAD_ID: u8 = 1 << 0;
const CAPTURE_THREAD_NAME: u8 = 1 << 1;

pub(super) fn compute_capture_thread(exporters: &[Entry]) -> u8 {
  exporters.iter().fold(0u8, |mask, e| mask | if e.config.thread_ids { CAPTURE_THREAD_ID } else { 0 } | if e.config.thread_names { CAPTURE_THREAD_NAME } else { 0 })
}

pub(super) fn compute_stacktrace_level(exporters: &[Entry]) -> u8 {
  exporters.iter().fold(LoggerLevel::Off.as_u8(), |acc, e| max_non_off(acc, e.config.stacktrace_level.as_u8()))
}

#[cold]
#[inline(never)]
fn capture_stacktrace() -> Option<Arc<str>> {
  #[cfg(not(target_arch = "wasm32"))]
  {
    let bt = std::backtrace::Backtrace::force_capture();
    if bt.status() != std::backtrace::BacktraceStatus::Captured {
      return None;
    }
    let formatted = bt.to_string();
    let clamped = crate::clamp_str(&formatted, crate::message::MAX_LOG_STACKTRACE_BYTES);
    (!clamped.is_empty()).then(|| Arc::from(clamped))
  }
  #[cfg(target_arch = "wasm32")]
  {
    None
  }
}

#[cold]
#[inline(never)]
fn capture_thread_info(mask: u8) -> (Option<u64>, Option<Arc<str>>) {
  let tid = if (mask & CAPTURE_THREAD_ID) != 0 {
    #[cfg(not(target_arch = "wasm32"))]
    {
      static NEXT_TID: AtomicU64 = AtomicU64::new(1);
      thread_local! {
        static TID: Cell<u64> = const { Cell::new(0) };
      }
      Some(
        TID
          .try_with(|c| match c.get() {
            0 => {
              let id = NEXT_TID.fetch_add(1, Ordering::Relaxed);
              c.set(id);
              id
            }
            id => id,
          })
          .unwrap_or(0),
      )
    }
    #[cfg(target_arch = "wasm32")]
    {
      Some(1)
    }
  } else {
    None
  };
  let tname = if (mask & CAPTURE_THREAD_NAME) != 0 {
    #[cfg(not(target_arch = "wasm32"))]
    {
      thread_local! {
        static TNAME: OnceLock<Option<Arc<str>>> = const { OnceLock::new() };
      }
      TNAME.try_with(|c| c.get_or_init(|| std::thread::current().name().filter(|s| !s.is_empty()).map(|s| Arc::from(crate::clamp_str(s, MAX_SPAN_NAME_BYTES)))).clone()).ok().flatten()
    }
    #[cfg(target_arch = "wasm32")]
    {
      None
    }
  } else {
    None
  };
  (tid, tname)
}

#[inline]
pub(super) fn shared_or_arc_str(shared: &Arc<str>, s: &str) -> Arc<str> {
  if shared.as_ref() == s { Arc::clone(shared) } else { Arc::from(s) }
}

#[derive(Clone, Copy)]
pub(super) struct MessageMeta {
  pub(super) sn: u64,
  pub(super) ts: u64,
  pub(super) kind: LoggerType,
  pub(super) level: u8,
  pub(super) location: Option<(&'static str, u32)>,
}

#[cfg_attr(target_arch = "wasm32", allow(clippy::needless_pass_by_value))]
pub(super) fn alloc_message<F: FnOnce(&mut Bindings, Option<&SpanFieldsArc>)>(
  MessageMeta { sn, ts, kind, level, location }: MessageMeta, (name, shared_name): (&str, Option<&Arc<str>>), args: Vec<LogValue>, span: Option<(SpanContext, Option<&SpanMeta>)>,
  (capture_thread, should_capture_stacktrace): (u8, bool), pooled: Option<Arc<Message>>, fill: F,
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
  let clamped_name = crate::clamp_str(name, MAX_SPAN_NAME_BYTES);
  let resolve_name = || match shared_name {
    Some(shared) => shared_or_arc_str(shared, clamped_name),
    None => Arc::from(clamped_name),
  };
  #[cfg(not(target_arch = "wasm32"))]
  if let Some(mut pooled) = pooled
    && let Some(m) = Arc::get_mut(&mut pooled)
  {
    (m.sn, m.ts, m.kind, m.level, m.args, m.trace_id, m.span_id, m.parent_span_id, m.trace_flags, m.file, m.line) =
      (sn, ts, kind, level, args, trace_id, span_id, parent_span_id, trace_flags, file, line);
    if m.name.as_ref() != clamped_name {
      m.name = resolve_name();
    }
    crate::message::assign_arc(&mut m.span_name, span_meta.and_then(|sm| sm.name.as_ref()));
    crate::message::assign_arc(&mut m.span_names, span_meta.filter(|sm| !sm.names.is_empty()).map(|sm| &sm.names));
    crate::message::assign_arc(&mut m.tracestate, span_meta.and_then(|sm| sm.tracestate.as_ref()));
    if capture_thread != 0 {
      let (tid, tname) = capture_thread_info(capture_thread);
      m.thread_id = tid;
      crate::message::assign_arc(&mut m.thread_name, tname.as_ref());
    } else if m.thread_id.is_some() || m.thread_name.is_some() {
      m.thread_id = None;
      m.thread_name = None;
    }
    if should_capture_stacktrace {
      m.stacktrace = capture_stacktrace();
    } else if m.stacktrace.is_some() {
      m.stacktrace = None;
    }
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
  let (thread_id, thread_name) = if capture_thread != 0 { capture_thread_info(capture_thread) } else { (None, None) };
  let stacktrace = if should_capture_stacktrace { capture_stacktrace() } else { None };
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
    span_names: span_meta.filter(|sm| !sm.names.is_empty()).map(|sm| Arc::clone(&sm.names)),
    tracestate: span_meta.and_then(|sm| sm.tracestate.clone()),
    file,
    line,
    thread_id,
    thread_name,
    stacktrace,
  })
}

pub(super) fn recycle_message(#[allow(unused_mut)] mut msg: Arc<Message>) {
  #[cfg(not(target_arch = "wasm32"))]
  if let Some(m) = Arc::get_mut(&mut msg) {
    (m.args, m.trace_id, m.span_id, m.parent_span_id, m.trace_flags, m.span_names, m.file, m.line, m.thread_id, m.thread_name, m.stacktrace) =
      (Vec::new(), None, None, None, 0, None, None, None, None, None, None);
    m.bindings.clear_keep_capacity();
    let _ = LOCAL.try_with(|l| l.msg.replace(Some(msg)));
  }
  #[cfg(target_arch = "wasm32")]
  let _ = msg;
}

#[derive(Default)]
pub(super) struct ExporterStatus {
  ok_shards: [CachePadded<AtomicU64>; OK_SHARDS],
  err_state: CachePadded<(AtomicU64, AtomicU64)>,
}
#[inline(always)]
fn update_max(atom: &AtomicU64, sn: u64) {
  if atom.load(Ordering::Relaxed) < sn {
    #[cfg(not(target_arch = "wasm32"))]
    atom.fetch_max(sn, Ordering::Release);
    #[cfg(target_arch = "wasm32")]
    atom.store(sn, Ordering::Release);
  }
}

impl ExporterStatus {
  #[inline(always)]
  pub(super) fn record_ok(&self, shard_idx: usize, sn: u64) {
    let (reported_err_atom, recovery_ok_atom) = &self.err_state.0;
    let reported_err = reported_err_atom.load(Ordering::Relaxed);
    if reported_err == 0 {
      update_max(&self.ok_shards[shard_idx].0, sn);
      return;
    }
    if sn <= reported_err {
      return;
    }
    update_max(recovery_ok_atom, sn);
  }
  #[cold]
  pub(super) fn should_report_err(&self, sn: u64) -> bool {
    let (reported_err_atom, recovery_ok_atom) = &self.err_state.0;
    reported_err_atom
      .try_update(Ordering::AcqRel, Ordering::Acquire, |r| {
        let ok = self.ok_shards.iter().fold(recovery_ok_atom.load(Ordering::Acquire), |acc, s| acc.max(s.0.load(Ordering::Acquire)));
        (r == 0 || (r < ok && ok < sn)).then_some(sn)
      })
      .is_ok()
  }
}

#[derive(Clone)]
pub(super) enum LevelRule {
  Fallback,
  Static(u8),
  Compiled(LogLevelFilter),
}

pub(super) fn classify_levels(cfg: &ExporterConfig, env_filter: Option<&LogLevelFilter>) -> LevelRule {
  match cfg.levels.as_ref().filter(|f| !f.is_empty()) {
    None => env_filter.filter(|f| !f.has_targets() && !f.has_span_directives()).and_then(LogLevelFilter::default_level).map_or(LevelRule::Fallback, LevelRule::Static),
    Some(f) if !f.has_targets() && !f.has_span_directives() => f.default_level().map_or(LevelRule::Fallback, LevelRule::Static),
    Some(f) => LevelRule::Compiled(f.clone()),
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

/// Pre-export record processor invoked before a log record is exported or buffered.
///
/// Processors can inspect or enrich `Message` in place and return `false` to drop
/// the record before it reaches exporters and the history ring buffer.
pub trait LogProcessor: Send + Sync {
  /// Invoked before `message` is dispatched to exporters.
  ///
  /// Return `true` to continue exporting `message`, or `false` to drop it.
  fn on_emit(&self, message: &mut Message) -> bool;
}

/// Read-only observation hook invoked before a log record is exported or buffered.
pub type LogHook = Arc<dyn Fn(&Message) + Send + Sync>;

pub(super) struct HookProcessor(pub(super) LogHook);

impl LogProcessor for HookProcessor {
  fn on_emit(&self, message: &mut Message) -> bool {
    (self.0)(message);
    true
  }
}

#[derive(Clone)]
pub(super) struct DispatchSnapshot {
  pub(super) epoch: u64,
  pub(super) exporters: Vec<Entry>,
  pub(super) processors: Vec<(u64, Arc<dyn LogProcessor>)>,
  pub(super) env_filter: Option<LogLevelFilter>,
  pub(super) buffer_enabled: bool,
  pub(super) capture_thread: u8,
  pub(super) stacktrace_level: u8,
  pub(super) has_spans: bool,
  pub(super) sampler: Option<Arc<Sampler>>,
  pub(super) base_bindings: Option<Arc<FlatBindings>>,
}
impl DispatchSnapshot {
  pub(super) fn buffer_limit(&self, name: &str, ov: Option<u8>, span_meta: Option<&SpanMeta>, fb: &mut Option<Option<u8>>) -> u8 {
    fb.get_or_insert_with(|| self.env_filter.as_ref().and_then(|f| f.effective_level_with_meta(name, span_meta)).or(ov)).unwrap_or(LoggerLevel::Info.as_u8())
  }
  pub(super) fn entry_limit(&self, entry: &Entry, name: &str, ov: Option<u8>, span_meta: Option<&SpanMeta>, fb: &mut Option<Option<u8>>) -> u8 {
    match &entry.rule {
      LevelRule::Static(l) => *l,
      LevelRule::Fallback => self.buffer_limit(name, ov, span_meta, fb),
      LevelRule::Compiled(filter) => filter.effective_level_with_meta(name, span_meta).unwrap_or_else(|| self.buffer_limit(name, ov, span_meta, fb)),
    }
  }
  pub(super) fn effective_max_p1(&self, name: &str, ov: Option<u8>, span_meta: Option<&SpanMeta>) -> u8 {
    let mut fb = None;
    let init = if self.buffer_enabled { self.buffer_limit(name, ov, span_meta, &mut fb) } else { u8::MAX };
    self.exporters.iter().fold(init, |m, e| max_non_off(m, self.entry_limit(e, name, ov, span_meta, &mut fb))).wrapping_add(1)
  }
}

pub(super) fn compute_gate(snap: &DispatchSnapshot) -> (u8, u64) {
  if snap.exporters.is_empty() && !snap.buffer_enabled {
    return (0, (snap.epoch & CACHE_EPOCH_MASK) << 16);
  }
  let info = LoggerLevel::Info.as_u8();
  let mut has_spans = snap.env_filter.as_ref().is_some_and(LogLevelFilter::has_span_directives);
  let mut has_targets = has_spans || snap.env_filter.as_ref().is_some_and(LogLevelFilter::has_targets);
  let env_max = snap.env_filter.as_ref().map_or(info, |f| {
    let base = max_non_off(f.default_level().unwrap_or(info), f.max_span_level());
    f.targets().fold(base, |m, (_, l)| max_non_off(m, l))
  });
  let max_lvl = snap.exporters.iter().fold(if snap.buffer_enabled { env_max } else { u8::MAX }, |acc, entry| match &entry.rule {
    LevelRule::Static(l) => max_non_off(acc, *l),
    LevelRule::Fallback => max_non_off(acc, env_max),
    LevelRule::Compiled(filter) => {
      has_targets = true;
      has_spans |= filter.has_span_directives();
      let base = max_non_off(filter.default_level().map_or(acc, |d| max_non_off(acc, d)), filter.max_span_level());
      let hi = filter.targets().fold(base, |a, (_, l)| max_non_off(a, l));
      if filter.default_level().is_some() { hi } else { max_non_off(hi, env_max) }
    }
  });
  let max_p1 = max_lvl.wrapping_add(1);
  let single_flags = if snap.buffer_enabled || has_spans {
    0
  } else {
    match snap.exporters.as_slice() {
      [Entry { rule: LevelRule::Static(_), .. }] => GATE_SINGLE_STATIC,
      [Entry { rule: LevelRule::Fallback, .. }] if !has_targets => GATE_SINGLE_FALLBACK,
      _ => 0,
    }
  };
  (max_p1, ((snap.epoch & CACHE_EPOCH_MASK) << 16) | if has_targets { GATE_HAS_TARGETS } else { 0 } | if has_spans { GATE_HAS_SPANS } else { 0 } | single_flags | u64::from(max_p1))
}

pub(super) struct RingBuffer {
  pub(super) max_records: usize,
  pub(super) max_bytes: usize,
  pub(super) used_bytes: usize,
  pub(super) entries: VecDeque<(Arc<Message>, usize)>,
}

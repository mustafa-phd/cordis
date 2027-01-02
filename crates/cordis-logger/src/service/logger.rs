use std::collections::BTreeMap;
use std::sync::{
  Arc,
  atomic::{AtomicU64, Ordering},
};

use arc_swap::Guard;

use super::dispatch::{CACHE_EPOCH_MASK, DispatchSnapshot, GATE_HAS_SPANS, GATE_HAS_TARGETS, GATE_SINGLE_FALLBACK, GATE_SINGLE_STATIC, level_allows};
use super::{LoggerService, SPAN_LEVELS};
use crate::level::LoggerType;
use crate::message::{Bindings, FlatBindings, LogValue, MAX_LOG_BINDINGS, MAX_LOG_TOTAL_BYTES, clamp_entries_into_sorted};
use crate::trace::{Span, SpanContext, SpanFieldsArc, SpanMeta, with_current_span};

pub struct Logger {
  pub name: String,
  pub level: Option<u8>,
  pub(super) flat_bindings: Option<Arc<FlatBindings>>,
  pub(super) shared_name: Arc<str>,
  pub(super) service: LoggerService,
  pub(super) level_cache: AtomicU64,
}

impl Clone for Logger {
  fn clone(&self) -> Self {
    Self {
      name: self.name.clone(),
      level: self.level,
      flat_bindings: self.flat_bindings.clone(),
      shared_name: Arc::clone(&self.shared_name),
      service: self.service.clone(),
      level_cache: AtomicU64::new(self.level_cache.load(Ordering::Relaxed)),
    }
  }
}

#[inline(always)]
const fn pack_level_cache(epoch: u64, level: Option<u8>, max_p1: u8) -> u64 {
  let lv = match level {
    Some(v) => (1u64 << 8) | (v as u64),
    None => 0,
  };
  ((epoch & CACHE_EPOCH_MASK) << 17) | (lv << 8) | (max_p1 as u64)
}

macro_rules! impl_level_methods {
  ($(($name:ident, $fields:ident, $kind:ident, $lvl:literal)),+ $(,)?) => {
    $(
      #[track_caller]
      #[inline(always)]
      pub fn $name(&self, args: Vec<LogValue>) {
        self.log(LoggerType::$kind, $lvl, args);
      }
      #[track_caller]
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
    static EMPTY: BTreeMap<String, LogValue> = BTreeMap::new();
    self.flat_bindings.as_deref().map_or(&EMPTY, FlatBindings::as_map)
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
    match self.check_enabled_with_gate(g, level) {
      Some((0, _)) => self.service.is_enabled(level, &self.name, self.level),
      res => res.is_some(),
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
    if let Some((known_epoch, cached_snap)) = self.check_enabled_with_gate_and_span(self.service.inner.gate.0.1.load(Ordering::Relaxed), level, Some(meta)) {
      self.service.dispatch_with_span(
        super::DispatchMeta { kind, level, is_report: false, span_resolved: true, known_epoch, location: None },
        (&self.name, Some(&self.shared_name), self.level),
        || vec![LogValue::String(event.to_owned())],
        Some((ctx, meta)),
        cached_snap,
        |b, span, _| {
          if let Some((busy_ns, idle_ns)) = timing {
            b.fill_flat_overlay(span, self.flat_bindings.as_ref(), [("time.busy", LogValue::Uint(busy_ns)), ("time.idle", LogValue::Uint(idle_ns))])
          } else {
            b.set_or_clear_flat_parents(span, self.flat_bindings.as_ref())
          }
        },
      );
    }
  }

  pub fn child<K: Into<String>>(&self, extra: impl IntoIterator<Item = (K, LogValue)>) -> Self {
    let mut iter = extra.into_iter().peekable();
    let flat_bindings = if iter.peek().is_none() {
      self.flat_bindings.clone()
    } else {
      let mut entries = self.flat_bindings.as_deref().map_or_else(Vec::new, |fb| fb.entries().to_vec());
      let mut budget = MAX_LOG_TOTAL_BYTES.saturating_sub(self.flat_bindings.as_deref().map_or(0, FlatBindings::approx_bytes));
      clamp_entries_into_sorted(&mut entries, iter, MAX_LOG_BINDINGS, &mut budget, None);
      (!entries.is_empty()).then(|| Arc::new(FlatBindings::new(entries)))
    };
    let shared_name = super::dispatch::shared_or_arc_str(&self.shared_name, self.name.as_str());
    Self { name: self.name.clone(), level: self.level, flat_bindings, shared_name, service: self.service.clone(), level_cache: AtomicU64::new(0) }
  }

  fn check_enabled_with_gate(&self, gate: u64, level: u8) -> Option<(u64, Option<Guard<Arc<DispatchSnapshot>>>)> {
    self.check_enabled_with_gate_and_span(gate, level, None)
  }

  fn check_enabled_with_gate_and_span(&self, gate: u64, level: u8, explicit_meta: Option<Option<&SpanMeta>>) -> Option<(u64, Option<Guard<Arc<DispatchSnapshot>>>)> {
    let epoch = gate >> 16;
    if (gate & GATE_HAS_TARGETS) == 0 {
      if (gate & GATE_SINGLE_STATIC) != 0 {
        return (level < (gate as u8)).then_some((epoch, None));
      }
      if (gate & GATE_SINGLE_FALLBACK) != 0 {
        return self.level.map_or(level < (gate as u8), |ov| level_allows(ov, level)).then_some((epoch, None));
      }
      return Some((0, None));
    }
    if (gate & GATE_HAS_SPANS) != 0 {
      let snap = self.service.inner.snapshot.0.load();
      let max_p1 = match explicit_meta {
        Some(meta) => snap.effective_max_p1(&self.name, self.level, meta),
        None => with_current_span(|sp| snap.effective_max_p1(&self.name, self.level, sp.and_then(|(_, m)| m))),
      };
      return (level < max_p1).then_some((snap.epoch, Some(snap)));
    }
    let cacheable = self.name.as_str() == self.shared_name.as_ref();
    if epoch != 0 && cacheable {
      let key = pack_level_cache(epoch, self.level, 0);
      let cached = self.level_cache.load(Ordering::Relaxed);
      if (cached & !0xFF) == key {
        return (level < (cached as u8)).then_some((epoch, None));
      }
    }
    let snap = self.service.inner.snapshot.0.load();
    let max_p1 = snap.effective_max_p1(&self.name, self.level, None);
    if snap.epoch != 0 && cacheable {
      self.level_cache.store(pack_level_cache(snap.epoch, self.level, max_p1), Ordering::Relaxed);
    }
    (level < max_p1).then_some((snap.epoch, Some(snap)))
  }

  #[track_caller]
  #[inline(always)]
  pub fn log(&self, kind: LoggerType, level: u8, args: Vec<LogValue>) {
    if self.service.maybe_enabled(level, self.level) {
      let loc = std::panic::Location::caller();
      self.dispatch_enabled(kind, level, loc, args, |b, span| b.set_or_clear_flat_parents(span, self.flat_bindings.as_ref()));
    }
  }

  #[track_caller]
  #[inline(always)]
  pub fn log_with_fields<K: Into<String>>(&self, kind: LoggerType, level: u8, args: Vec<LogValue>, fields: impl IntoIterator<Item = (K, LogValue)>) {
    if self.service.maybe_enabled(level, self.level) {
      let loc = std::panic::Location::caller();
      self.dispatch_enabled(kind, level, loc, args, |b, span| b.fill_flat_overlay(span, self.flat_bindings.as_ref(), fields));
    }
  }

  #[track_caller]
  #[inline(always)]
  pub fn log_error(&self, kind: LoggerType, level: u8, args: Vec<LogValue>, err: &dyn std::error::Error) {
    if self.service.maybe_enabled(level, self.level) {
      let loc = std::panic::Location::caller();
      self.dispatch_enabled(kind, level, loc, args, |b, span| b.fill_flat_overlay(span, self.flat_bindings.as_ref(), [("error", LogValue::from_error(err))]));
    }
  }

  #[track_caller]
  #[inline(always)]
  pub fn error_err(&self, args: Vec<LogValue>, err: &dyn std::error::Error) {
    self.log_error(LoggerType::Error, 0, args, err);
  }

  #[track_caller]
  #[inline(always)]
  pub fn warn_err(&self, args: Vec<LogValue>, err: &dyn std::error::Error) {
    self.log_error(LoggerType::Warn, 1, args, err);
  }

  #[inline(never)]
  fn dispatch_enabled<F: FnOnce(&mut Bindings, Option<&SpanFieldsArc>)>(&self, kind: LoggerType, level: u8, loc: &'static std::panic::Location<'static>, args: Vec<LogValue>, fill: F) {
    if let Some((known_epoch, cached_snap)) = self.check_enabled_with_gate(self.service.inner.gate.0.1.load(Ordering::Relaxed), level) {
      self.service.dispatch_with_span(
        super::DispatchMeta { kind, level, is_report: false, span_resolved: false, known_epoch, location: Some((loc.file(), loc.line())) },
        (&self.name, Some(&self.shared_name), self.level),
        || args,
        None,
        cached_snap,
        |b, span, _| fill(b, span),
      );
    }
  }

  impl_level_methods!((error, error_fields, Error, 0), (warn, warn_fields, Warn, 1), (info, info_fields, Info, 2), (debug, debug_fields, Debug, 3), (trace, trace_fields, Trace, 4));
}

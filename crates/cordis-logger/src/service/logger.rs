use std::collections::BTreeMap;
use std::sync::{Arc, atomic::Ordering};

use super::dispatch::{GATE_HAS_TARGETS, GATE_SINGLE_STATIC};
use super::{LoggerService, SPAN_LEVELS};
use crate::level::LoggerType;
use crate::message::{Bindings, FlatBindings, LogValue, MAX_LOG_BINDINGS, MAX_LOG_TOTAL_BYTES, clamp_entries_into};
use crate::trace::{Span, SpanContext, SpanFieldsArc, SpanMeta};

#[derive(Clone)]
pub struct Logger {
  pub name: String,
  pub level: Option<u8>,
  pub(super) bindings: Arc<BTreeMap<String, LogValue>>,
  pub(super) flat_bindings: Option<Arc<FlatBindings>>,
  pub(super) shared_name: Arc<str>,
  pub(super) service: LoggerService,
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

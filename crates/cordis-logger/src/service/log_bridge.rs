use std::cell::Cell;
use std::sync::atomic::Ordering;

use super::LoggerService;
use super::dispatch::{DispatchSnapshot, GATE_HAS_SPANS, GATE_HAS_TARGETS, GATE_SINGLE_FALLBACK, GATE_SINGLE_STATIC};
use crate::level::{LoggerLevel, LoggerType};
use crate::message::LogValue;
use crate::trace::{SpanContext, SpanMeta, with_current_span};

thread_local! {
  static IN_LOG_BRIDGE: Cell<bool> = const { Cell::new(false) };
}

#[inline(always)]
const fn map_log_level(level: log::Level) -> (LoggerType, u8) {
  match level {
    log::Level::Error => (LoggerType::Error, LoggerLevel::Error.as_u8()),
    log::Level::Warn => (LoggerType::Warn, LoggerLevel::Warn.as_u8()),
    log::Level::Info => (LoggerType::Info, LoggerLevel::Info.as_u8()),
    log::Level::Debug => (LoggerType::Debug, LoggerLevel::Debug.as_u8()),
    log::Level::Trace => (LoggerType::Trace, LoggerLevel::Trace.as_u8()),
  }
}

/// Adapter implementing [`log::Log`] that forwards standard `log` facade records
/// into a [`LoggerService`] with target filtering, base bindings, source locations,
/// and active [`crate::Span`] context propagation.
#[derive(Clone)]
pub struct LogBridge {
  service: LoggerService,
}

impl LogBridge {
  pub fn new(service: LoggerService) -> Self {
    Self { service }
  }

  pub fn service(&self) -> &LoggerService {
    &self.service
  }

  #[inline(never)]
  fn dispatch_on_snap(
    &self, snap: &DispatchSnapshot, kind: LoggerType, level: u8, span_resolved: bool, record: &log::Record<'_>, explicit_span: Option<(SpanContext, Option<&SpanMeta>)>,
  ) -> Vec<String> {
    let mut failures = Vec::new();
    crate::with_reentrancy_guard(&IN_LOG_BRIDGE, || {
      failures = self.service.dispatch_on_snap(
        snap,
        super::DispatchMeta { kind, level, is_report: false, span_resolved, known_epoch: snap.epoch, location: record.file_static().zip(record.line()) },
        (record.target(), None, None),
        || {
          let text = match record.args().as_str() {
            Some(s) => s.to_owned(),
            None => record.args().to_string(),
          };
          vec![LogValue::String(text)]
        },
        explicit_span,
        |b, span, base| b.set_or_clear_flat_parents(span, base),
      );
    });
    failures
  }

  #[inline(never)]
  fn dispatch_fast(&self, kind: LoggerType, level: u8, known_epoch: u64, record: &log::Record<'_>) {
    crate::with_reentrancy_guard(&IN_LOG_BRIDGE, || {
      self.service.dispatch_with_span(
        super::DispatchMeta { kind, level, is_report: false, span_resolved: false, known_epoch, location: record.file_static().zip(record.line()) },
        (record.target(), None, None),
        || {
          let text = match record.args().as_str() {
            Some(s) => s.to_owned(),
            None => record.args().to_string(),
          };
          vec![LogValue::String(text)]
        },
        None,
        None,
        |b, span, base| b.set_or_clear_flat_parents(span, base),
      );
    });
  }
}

impl log::Log for LogBridge {
  fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
    let (_, level) = map_log_level(metadata.level());
    self.service.is_enabled(level, metadata.target(), None)
  }

  fn log(&self, record: &log::Record<'_>) {
    let (kind, level) = map_log_level(record.level());
    let gate = self.service.inner.gate.0.1.load(Ordering::Relaxed);
    if level >= (gate as u8) {
      return;
    }
    if (gate & GATE_HAS_TARGETS) == 0 && (gate & (GATE_SINGLE_STATIC | GATE_SINGLE_FALLBACK)) != 0 {
      self.dispatch_fast(kind, level, gate >> 16, record);
      return;
    }
    let snap = self.service.inner.snapshot.0.load();
    let target = record.target();
    let failures = if (gate & GATE_HAS_SPANS) != 0 || snap.has_spans {
      with_current_span(|cur| if level < snap.effective_max_p1(target, None, cur.and_then(|(_, m)| m)) { self.dispatch_on_snap(&snap, kind, level, true, record, cur) } else { Vec::new() })
    } else if level < snap.effective_max_p1(target, None, None) {
      self.dispatch_on_snap(&snap, kind, level, false, record, None)
    } else {
      return;
    };
    drop(snap);
    if !failures.is_empty() && self.service.maybe_enabled(0, None) {
      crate::with_reentrancy_guard(&IN_LOG_BRIDGE, || self.service.report_failures(failures));
    }
  }

  fn flush(&self) {
    self.service.flush();
  }
}

impl LoggerService {
  /// Returns a [`LogBridge`] adapter implementing [`log::Log`] backed by this service.
  pub fn log_bridge(&self) -> LogBridge {
    LogBridge::new(self.clone())
  }

  /// Installs this service as the global [`log`] facade logger and enables up to
  /// [`log::LevelFilter::Trace`] so dynamic [`crate::LogLevelFilter`] and span directives
  /// control record filtering at runtime.
  pub fn install_log_bridge(&self) -> Result<(), log::SetLoggerError> {
    log::set_boxed_logger(Box::new(self.log_bridge()))?;
    log::set_max_level(log::LevelFilter::Trace);
    Ok(())
  }
}

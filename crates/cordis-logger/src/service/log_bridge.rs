use std::cell::Cell;
use std::sync::Arc;

use super::LoggerService;
use crate::level::{LoggerLevel, LoggerType};
use crate::message::LogValue;
use crate::trace::{MAX_SPAN_NAME_BYTES, with_current_span};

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
}

impl log::Log for LogBridge {
  fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
    let (_, level) = map_log_level(metadata.level());
    self.service.is_enabled(level, metadata.target(), None)
  }

  fn log(&self, record: &log::Record<'_>) {
    let (kind, level) = map_log_level(record.level());
    if !self.service.maybe_enabled(level, None) {
      return;
    }
    crate::with_reentrancy_guard(&IN_LOG_BRIDGE, || {
      let target = record.target();
      let snap = self.service.inner.snapshot.0.load();
      let max_p1 = if snap.has_spans { with_current_span(|sp| snap.effective_max_p1(target, None, sp.and_then(|(_, m)| m))) } else { snap.effective_max_p1(target, None, None) };
      if level >= max_p1 {
        return;
      }
      let base_bindings = snap.base_bindings.clone();
      let text = match record.args().as_str() {
        Some(s) => s.to_owned(),
        None => record.args().to_string(),
      };
      let location = record.file_static().zip(record.line());
      let shared_name: Arc<str> = Arc::from(crate::clamp_str(target, MAX_SPAN_NAME_BYTES));
      self.service.dispatch_with_span(
        super::DispatchMeta { kind, level, is_report: false, known_epoch: 0, location },
        (target, &shared_name, None),
        vec![LogValue::String(text)],
        None,
        Some(snap),
        move |b, span| {
          b.set_or_clear_flat_parents(span, base_bindings.as_ref());
        },
      );
    });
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

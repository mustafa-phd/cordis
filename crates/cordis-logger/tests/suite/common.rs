#[cfg(not(target_arch = "wasm32"))]
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

#[cfg(not(target_arch = "wasm32"))]
use cordis_logger::BackpressureMode;
use cordis_logger::{Bindings, Exporter, ExporterConfig, LogValue, LoggerLevel, LoggerService, LoggerType, Message};

pub(crate) const PINNED_EPOCH_MS: u64 = 1_700_000_000_000;

pub(crate) struct RecordingExporter {
  config: ExporterConfig,
  records: Mutex<Vec<Arc<Message>>>,
  pub(crate) fail: AtomicBool,
}

impl RecordingExporter {
  pub(crate) fn new(config: ExporterConfig) -> Self {
    Self { config, records: Mutex::new(Vec::new()), fail: AtomicBool::new(false) }
  }

  pub(crate) fn with_level(level: LoggerLevel) -> Arc<Self> {
    Arc::new(Self::new(ExporterConfig::new().with_default_level(level.as_u8())))
  }

  pub(crate) fn with_fallback() -> Arc<Self> {
    Arc::new(Self::new(ExporterConfig::new()))
  }

  pub(crate) fn snapshot(&self) -> Vec<Arc<Message>> {
    self.records.lock().unwrap().clone()
  }

  pub(crate) fn take_messages(&self) -> Vec<Message> {
    std::mem::take(&mut *self.records.lock().unwrap()).into_iter().map(|m| (*m).clone()).collect()
  }

  pub(crate) fn clear(&self) {
    self.records.lock().unwrap().clear();
  }

  pub(crate) fn len(&self) -> usize {
    self.records.lock().unwrap().len()
  }

  pub(crate) fn error_reports(&self) -> usize {
    self.records.lock().unwrap().iter().filter(|m| m.name.as_ref() == "logger" && m.kind == LoggerType::Error).count()
  }
}

impl Exporter for RecordingExporter {
  fn config(&self) -> ExporterConfig {
    self.config.clone()
  }

  fn export(&self, msg: &Message) -> Result<(), String> {
    if self.fail.load(Ordering::Acquire) {
      return Err("sink unavailable".into());
    }
    self.records.lock().unwrap().push(Arc::new(msg.clone()));
    Ok(())
  }

  fn export_shared(&self, msg: &Arc<Message>) -> Result<(), String> {
    if self.fail.load(Ordering::Acquire) {
      return Err("sink unavailable".into());
    }
    self.records.lock().unwrap().push(Arc::clone(msg));
    Ok(())
  }
}

pub(crate) fn rec(level: LoggerLevel) -> Arc<RecordingExporter> {
  RecordingExporter::with_level(level)
}

pub(crate) fn strip_console(svc: &LoggerService) {
  if let Some(id) = svc.console_exporter_id() {
    svc.remove_exporter(id);
  }
  svc.refresh_env_log_filter_from(|_| None);
}

pub(crate) fn service_clean() -> LoggerService {
  let svc = LoggerService::new();
  strip_console(&svc);
  svc.set_buffer_capacity(0);
  svc
}

pub(crate) fn new_test_service(buffer_capacity: usize, level: LoggerLevel) -> (LoggerService, Arc<RecordingExporter>) {
  let svc = LoggerService::with_clock(buffer_capacity, || PINNED_EPOCH_MS);
  strip_console(&svc);
  let cap = RecordingExporter::with_level(level);
  svc.register_exporter(cap.clone());
  (svc, cap)
}

pub(crate) fn msg_full(sn: u64, ts: u64, name: &str, kind: LoggerType, args: Vec<LogValue>, bindings: Bindings) -> Message {
  let level = [LoggerLevel::Error, LoggerLevel::Warn, LoggerLevel::Info, LoggerLevel::Debug, LoggerLevel::Trace][kind as usize].as_u8();
  Message { sn, ts, name: Arc::from(name), kind, level, args, bindings, trace_id: None, span_id: None, parent_span_id: None, trace_flags: 0, span_name: None, tracestate: None, file: None, line: None }
}

pub(crate) fn make_msg(sn: u64, ts: u64, name: &str, kind: LoggerType, text: &str) -> Message {
  msg_full(sn, ts, name, kind, vec![LogValue::from(text)], Bindings::default())
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn block_cfg() -> ExporterConfig {
  ExporterConfig::new().with_timestamps(false).with_backpressure(BackpressureMode::Block)
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn read_lines(path: &Path) -> Vec<String> {
  std::fs::read_to_string(path).unwrap().lines().map(str::to_owned).collect()
}

#[cfg(all(not(target_arch = "wasm32"), target_os = "linux"))]
pub(crate) fn has_worker_thread(pred: impl Fn(&str) -> bool) -> bool {
  std::fs::read_dir("/proc/self/task").unwrap().flatten().filter_map(|e| std::fs::read_to_string(e.path().join("comm")).ok()).any(|name| pred(name.trim()))
}

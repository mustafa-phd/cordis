use std::collections::BTreeMap;
use std::io::{self, Write};
#[cfg(not(target_arch = "wasm32"))]
use std::path::Path;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::Condvar;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

#[cfg(not(target_arch = "wasm32"))]
use cordis_logger::BackpressureMode;
use cordis_logger::{Bindings, Exporter, ExporterConfig, LogValue, LoggerLevel, LoggerService, LoggerType, Message};
use serde::Serialize;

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
  Message {
    sn,
    ts,
    name: Arc::from(name),
    kind,
    level,
    args,
    bindings,
    trace_id: None,
    span_id: None,
    parent_span_id: None,
    trace_flags: 0,
    span_name: None,
    span_names: None,
    tracestate: None,
    file: None,
    line: None,
    thread_id: None,
    thread_name: None,
    stacktrace: None,
  }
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

#[derive(Clone, Default)]
pub(crate) struct SharedBuf(Arc<Mutex<Vec<u8>>>);
impl SharedBuf {
  pub(crate) fn bytes(&self) -> Vec<u8> {
    self.0.lock().unwrap().clone()
  }
  pub(crate) fn text(&self) -> String {
    String::from_utf8(self.bytes()).unwrap()
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub(crate) fn line_count(&self) -> usize {
    self.text().lines().count()
  }
}
impl Write for SharedBuf {
  fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
    self.0.lock().unwrap().extend_from_slice(buf);
    Ok(buf.len())
  }
  fn flush(&mut self) -> io::Result<()> {
    Ok(())
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Default)]
pub(crate) struct WriteGate {
  state: Mutex<(bool, bool)>,
  cv: Condvar,
}
#[cfg(not(target_arch = "wasm32"))]
impl WriteGate {
  pub(crate) fn new() -> Arc<Self> {
    Arc::new(Self::default())
  }
  pub(crate) fn wait_entered(&self) {
    let mut st = self.state.lock().unwrap();
    while !st.0 {
      st = self.cv.wait(st).unwrap();
    }
  }
  pub(crate) fn release(&self) {
    let mut st = self.state.lock().unwrap();
    st.1 = true;
    self.cv.notify_all();
  }
  fn block(&self, mark_entered: bool) {
    let mut st = self.state.lock().unwrap();
    if mark_entered && !st.0 {
      st.0 = true;
      self.cv.notify_all();
    }
    while !st.1 {
      st = self.cv.wait(st).unwrap();
    }
  }
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) struct GatedWriter {
  gate: Arc<WriteGate>,
  out: SharedBuf,
  gate_flush: bool,
}
#[cfg(not(target_arch = "wasm32"))]
impl GatedWriter {
  pub(crate) fn new(gate: Arc<WriteGate>, out: SharedBuf, gate_flush: bool) -> Self {
    Self { gate, out, gate_flush }
  }
}
#[cfg(not(target_arch = "wasm32"))]
impl Write for GatedWriter {
  fn write(&mut self, data: &[u8]) -> io::Result<usize> {
    self.gate.block(true);
    self.out.write(data)
  }
  fn flush(&mut self) -> io::Result<()> {
    if self.gate_flush {
      self.gate.block(false);
    }
    Ok(())
  }
}

pub(crate) struct CountingExporter {
  config: ExporterConfig,
  count: AtomicUsize,
}
impl CountingExporter {
  pub(crate) fn with_level(level: LoggerLevel) -> Arc<Self> {
    Arc::new(Self { config: ExporterConfig::new().with_default_level(level.as_u8()), count: AtomicUsize::new(0) })
  }
  pub(crate) fn count(&self) -> usize {
    self.count.load(Ordering::Relaxed)
  }
}
impl Exporter for CountingExporter {
  fn config(&self) -> ExporterConfig {
    self.config.clone()
  }
  fn export(&self, _: &Message) -> Result<(), String> {
    self.count.fetch_add(1, Ordering::Relaxed);
    Ok(())
  }
  fn export_shared(&self, _: &Arc<Message>) -> Result<(), String> {
    self.count.fetch_add(1, Ordering::Relaxed);
    Ok(())
  }
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) struct NoopExporter(pub(crate) ExporterConfig);
#[cfg(not(target_arch = "wasm32"))]
impl Exporter for NoopExporter {
  fn config(&self) -> ExporterConfig {
    self.0.clone()
  }
  fn export(&self, msg: &Message) -> Result<(), String> {
    std::hint::black_box(msg.sn);
    Ok(())
  }
  fn export_shared(&self, msg: &Arc<Message>) -> Result<(), String> {
    std::hint::black_box(msg.sn);
    Ok(())
  }
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) struct PtrObserver(Mutex<Vec<(usize, usize)>>);
#[cfg(not(target_arch = "wasm32"))]
impl PtrObserver {
  pub(crate) fn new() -> Arc<Self> {
    Arc::new(Self(Mutex::new(Vec::new())))
  }
  pub(crate) fn records(&self) -> Vec<(usize, usize)> {
    self.0.lock().unwrap().clone()
  }
}
#[cfg(not(target_arch = "wasm32"))]
impl Exporter for PtrObserver {
  fn config(&self) -> ExporterConfig {
    ExporterConfig::new().with_default_level(LoggerLevel::Trace.as_u8())
  }
  fn export(&self, _: &Message) -> Result<(), String> {
    Ok(())
  }
  fn export_shared(&self, msg: &Arc<Message>) -> Result<(), String> {
    self.0.lock().unwrap().push((Arc::as_ptr(msg) as usize, Arc::strong_count(msg)));
    Ok(())
  }
}

#[derive(Serialize)]
pub(crate) struct RawMessageWireMap {
  pub(crate) sn: u64,
  pub(crate) ts: u64,
  pub(crate) name: String,
  #[serde(rename = "type")]
  pub(crate) kind: LoggerType,
  pub(crate) level: u8,
  pub(crate) args: Vec<LogValue>,
  pub(crate) bindings: BTreeMap<String, LogValue>,
  pub(crate) trace_id: Option<[u8; 16]>,
  pub(crate) span_id: Option<[u8; 8]>,
  pub(crate) parent_span_id: Option<[u8; 8]>,
  pub(crate) trace_flags: u8,
  pub(crate) span_name: Option<String>,
  pub(crate) span_names: Option<Vec<String>>,
  pub(crate) tracestate: Option<String>,
  pub(crate) file: Option<String>,
  pub(crate) line: Option<u32>,
  pub(crate) thread_id: Option<u64>,
  pub(crate) thread_name: Option<String>,
  pub(crate) stacktrace: Option<String>,
}

pub(crate) fn base_wire_map() -> RawMessageWireMap {
  RawMessageWireMap {
    sn: 1,
    ts: PINNED_EPOCH_MS,
    name: "svc:test".into(),
    kind: LoggerType::Info,
    level: LoggerLevel::Info.as_u8(),
    args: Vec::new(),
    bindings: BTreeMap::new(),
    trace_id: None,
    span_id: None,
    parent_span_id: None,
    trace_flags: 0,
    span_name: None,
    span_names: None,
    tracestate: None,
    file: None,
    line: None,
    thread_id: None,
    thread_name: None,
    stacktrace: None,
  }
}

pub(crate) fn value_depth(v: &LogValue) -> usize {
  match v {
    LogValue::Array(items) => 1 + items.iter().map(value_depth).max().unwrap_or(0),
    LogValue::Object(map) => 1 + map.values().map(value_depth).max().unwrap_or(0),
    _ => 0,
  }
}

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use cordis_logger::{Exporter, ExporterConfig, LogValue, LoggerLevel, LoggerService, LoggerType, Message};

#[cfg(not(target_arch = "wasm32"))]
pub const DAY_MS: u64 = 86_400_000;

#[cfg(not(target_arch = "wasm32"))]
pub struct TempDirGuard(std::path::PathBuf);
#[cfg(not(target_arch = "wasm32"))]
impl TempDirGuard {
  pub fn new(prefix: &str) -> Self {
    use std::sync::atomic::AtomicUsize;
    static NEXT_ID: AtomicUsize = AtomicUsize::new(1);
    let path = std::env::temp_dir().join(format!("cordis-logger-{prefix}-{}-{}", std::process::id(), NEXT_ID.fetch_add(1, Ordering::Relaxed)));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).expect("create temp test dir");
    Self(path)
  }
  pub fn path(&self) -> &std::path::Path {
    &self.0
  }
}
#[cfg(not(target_arch = "wasm32"))]
impl std::ops::Deref for TempDirGuard {
  type Target = std::path::Path;
  fn deref(&self) -> &Self::Target {
    &self.0
  }
}
#[cfg(not(target_arch = "wasm32"))]
impl Drop for TempDirGuard {
  fn drop(&mut self) {
    if std::fs::remove_dir_all(&self.0).is_err() {
      #[cfg(unix)]
      {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o755));
        let _ = std::fs::remove_dir_all(&self.0);
      }
    }
  }
}

pub struct RecordingExporter {
  config: ExporterConfig,
  records: Mutex<Vec<Arc<Message>>>,
  pub fail: AtomicBool,
}
impl RecordingExporter {
  pub fn new(config: ExporterConfig) -> Self {
    Self { config, records: Mutex::new(Vec::new()), fail: AtomicBool::new(false) }
  }
  pub fn snapshot(&self) -> Vec<Arc<Message>> {
    self.records.lock().unwrap().clone()
  }
  pub fn len(&self) -> usize {
    self.records.lock().unwrap().len()
  }
  pub fn is_empty(&self) -> bool {
    self.records.lock().unwrap().is_empty()
  }
  pub fn error_report_count(&self) -> usize {
    self.records.lock().unwrap().iter().filter(|m| m.name.as_ref() == "logger" && m.kind == LoggerType::Error).count()
  }
}
impl Exporter for RecordingExporter {
  fn config(&self) -> ExporterConfig {
    self.config.clone()
  }
  fn export(&self, message: &Message) -> Result<(), String> {
    if self.fail.load(Ordering::Relaxed) {
      return Err("sink unavailable".to_owned());
    }
    self.records.lock().unwrap().push(Arc::new(message.clone()));
    Ok(())
  }
  fn export_shared(&self, message: &Arc<Message>) -> Result<(), String> {
    if self.fail.load(Ordering::Relaxed) {
      return Err("sink unavailable".to_owned());
    }
    self.records.lock().unwrap().push(Arc::clone(message));
    Ok(())
  }
}

#[cfg(not(target_arch = "wasm32"))]
pub struct GatingExporter {
  gate_msg: &'static str,
  entered_tx: Mutex<Option<std::sync::mpsc::Sender<()>>>,
  release_rx: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
  pub fail: AtomicBool,
}
#[cfg(not(target_arch = "wasm32"))]
impl GatingExporter {
  pub fn new(gate_msg: &'static str, fail: bool) -> (Arc<Self>, std::sync::mpsc::Receiver<()>, std::sync::mpsc::Sender<()>) {
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let exp = Arc::new(Self { gate_msg, entered_tx: Mutex::new(Some(entered_tx)), release_rx: Mutex::new(Some(release_rx)), fail: AtomicBool::new(fail) });
    (exp, entered_rx, release_tx)
  }
}
#[cfg(not(target_arch = "wasm32"))]
impl Exporter for GatingExporter {
  fn config(&self) -> ExporterConfig {
    ExporterConfig::new().with_default_level(LoggerLevel::Debug.as_u8())
  }
  fn export(&self, message: &Message) -> Result<(), String> {
    if message.args.first().and_then(LogValue::as_str) == Some(self.gate_msg) {
      if let Some(tx) = self.entered_tx.lock().unwrap().take() {
        let _ = tx.send(());
      }
      if let Some(rx) = self.release_rx.lock().unwrap().take() {
        let _ = rx.recv();
      }
      return if self.fail.load(Ordering::Acquire) { Err("delayed stale failure".to_owned()) } else { Ok(()) };
    }
    if self.fail.load(Ordering::Acquire) { Err("immediate failure".to_owned()) } else { Ok(()) }
  }
}

#[cfg(not(target_arch = "wasm32"))]
pub struct SharedBuf(pub Arc<Mutex<Vec<u8>>>);
#[cfg(not(target_arch = "wasm32"))]
impl SharedBuf {
  pub fn pair() -> (Self, Arc<Mutex<Vec<u8>>>) {
    let buf = Arc::new(Mutex::new(Vec::new()));
    (Self(Arc::clone(&buf)), buf)
  }
  pub fn read_utf8(buf: &Arc<Mutex<Vec<u8>>>) -> String {
    String::from_utf8(buf.lock().unwrap().clone()).unwrap()
  }
}
#[cfg(not(target_arch = "wasm32"))]
impl std::io::Write for SharedBuf {
  fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
    self.0.lock().unwrap().extend_from_slice(buf);
    Ok(buf.len())
  }
  fn flush(&mut self) -> std::io::Result<()> {
    Ok(())
  }
}

pub fn rec_exporter(level: LoggerLevel) -> Arc<RecordingExporter> {
  Arc::new(RecordingExporter::new(ExporterConfig::new().with_default_level(level.as_u8())))
}

pub fn service_without_console() -> LoggerService {
  let svc = LoggerService::new();
  if let Some(cid) = svc.console_exporter_id() {
    svc.remove_exporter(cid);
  }
  svc
}

pub fn service_clean() -> LoggerService {
  let svc = service_without_console();
  svc.refresh_env_log_filter_from(|_| None);
  svc
}

pub fn service_with_rec(level: LoggerLevel) -> (LoggerService, Arc<RecordingExporter>) {
  let svc = service_clean();
  let rec = rec_exporter(level);
  svc.register_exporter(Arc::clone(&rec) as _);
  (svc, rec)
}

pub fn make_message(sn: u64, ts: u64, name: &str, kind: LoggerType, text: &str) -> Message {
  let level = match kind {
    LoggerType::Error => LoggerLevel::Error.as_u8(),
    LoggerType::Warn => LoggerLevel::Warn.as_u8(),
    LoggerType::Info => LoggerLevel::Info.as_u8(),
    LoggerType::Debug => LoggerLevel::Debug.as_u8(),
    LoggerType::Trace => LoggerLevel::Trace.as_u8(),
  };
  Message { sn, ts, name: Arc::from(name), kind, level, args: vec![LogValue::from(text)], bindings: Arc::new(BTreeMap::new()) }
}

pub fn assert_ordered_sn(msgs: &[Message]) {
  for w in msgs.windows(2) {
    assert!(w[0].sn < w[1].sn, "messages must be strictly ordered by sn: {} >= {}", w[0].sn, w[1].sn);
  }
}

#[cfg(not(target_arch = "wasm32"))]
pub fn list_rotated(dir: &std::path::Path, prefix: &str) -> Vec<String> {
  let mut out: Vec<String> = std::fs::read_dir(dir).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.starts_with(prefix)).collect();
  out.sort();
  out
}

#[cfg(not(target_arch = "wasm32"))]
pub fn decode_postcard_frames(mut raw: &[u8]) -> Vec<Message> {
  let mut out = Vec::new();
  while !raw.is_empty() {
    assert!(raw.len() >= 4, "truncated frame length header");
    let len = u32::from_be_bytes(raw[..4].try_into().unwrap()) as usize;
    raw = &raw[4..];
    assert!(raw.len() >= len, "truncated frame body: need {len}, have {}", raw.len());
    out.push(Message::from_postcard(&raw[..len]).expect("decode framed postcard message"));
    raw = &raw[len..];
  }
  out
}

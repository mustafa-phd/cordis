#![allow(dead_code)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use cordis_logger::{Exporter, ExporterConfig, LogValue, LoggerLevel, LoggerService, LoggerType, Message};

#[cfg(not(target_arch = "wasm32"))]
pub const DAY_MS: u64 = 86_400_000;

#[cfg(not(target_arch = "wasm32"))]
pub fn utc_day_now() -> u64 {
  std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() / 86_400
}

#[cfg(not(target_arch = "wasm32"))]
pub struct TempDirGuard(std::path::PathBuf);

#[cfg(not(target_arch = "wasm32"))]
impl TempDirGuard {
  pub fn new(prefix: &str) -> Self {
    use std::sync::atomic::AtomicUsize;

    static NEXT_ID: AtomicUsize = AtomicUsize::new(1);
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("cordis-logger-{prefix}-{}-{id}", std::process::id()));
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
impl AsRef<std::path::Path> for TempDirGuard {
  fn as_ref(&self) -> &std::path::Path {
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

pub fn info_message(sn: u64, ts: u64, text: &str) -> Message {
  make_message(sn, ts, "svc", LoggerType::Info, text)
}

pub fn warn_message(sn: u64, name: &str, text: &str) -> Message {
  make_message(sn, 1_700_000_000_000 + sn, name, LoggerType::Warn, text)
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

#[cfg(not(target_arch = "wasm32"))]
pub fn wait_until<T, R>(pair: &(Mutex<T>, std::sync::Condvar), msg: &str, mut pred: impl FnMut(&T) -> Option<R>) -> R {
  use std::time::{Duration, Instant};

  let deadline = Instant::now() + Duration::from_secs(2);
  let mut guard = pair.0.lock().unwrap();
  loop {
    if let Some(res) = pred(&guard) {
      return res;
    }
    let rem = deadline.saturating_duration_since(Instant::now());
    assert!(!rem.is_zero(), "timed out waiting for {msg}");
    let (g, _) = pair.1.wait_timeout(guard, rem).unwrap();
    guard = g;
  }
}

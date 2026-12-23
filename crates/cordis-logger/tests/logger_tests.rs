#![forbid(unsafe_code)]

use std::collections::BTreeMap;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use cordis_logger::{
  ConsoleExporter, DEFAULT_REDACT_CENSOR, Exporter, ExporterConfig, LogLevelFilter, LogValue, LoggerLevel, LoggerService, LoggerType, Message, OutputFormat, RedactConfig, render_json, render_pretty,
};
#[cfg(not(target_arch = "wasm32"))]
use cordis_logger::{FileExporter, FileExporterConfig, RotationPolicy};

struct RecordingExporter {
  config: ExporterConfig,
  records: Mutex<Vec<Message>>,
  fail: AtomicBool,
}

#[cfg(not(target_arch = "wasm32"))]
struct TempDirGuard(std::path::PathBuf);

#[cfg(not(target_arch = "wasm32"))]
impl TempDirGuard {
  fn new(prefix: &str) -> Self {
    static NEXT_ID: AtomicUsize = AtomicUsize::new(1);
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("cordis-logger-{prefix}-{}-{id}", std::process::id()));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).expect("create temp test dir");
    Self(path)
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
    let _ = std::fs::remove_dir_all(&self.0);
  }
}

impl RecordingExporter {
  fn new(config: ExporterConfig) -> Self {
    Self { config, records: Mutex::new(Vec::new()), fail: AtomicBool::new(false) }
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
    self.records.lock().unwrap().push(message.clone());
    Ok(())
  }
}

#[test]
fn level_parsing_and_hierarchical_filter_resolution() {
  assert_eq!(LoggerLevel::parse("OFF"), Some(LoggerLevel::Off));
  assert_eq!(LoggerLevel::parse("error"), Some(LoggerLevel::Error));
  assert_eq!(LoggerLevel::parse("Warn"), Some(LoggerLevel::Warn));
  assert_eq!(LoggerLevel::parse("info"), Some(LoggerLevel::Info));
  assert_eq!(LoggerLevel::parse("DEBUG"), Some(LoggerLevel::Debug));
  assert_eq!(LoggerLevel::parse("bogus"), None);

  assert_eq!(LogLevelFilter::parse("253").and_then(|f| f.default_level()), Some(253));
  assert!(LogLevelFilter::parse("254").is_none());

  let filter = LogLevelFilter::parse_strict("warn,http=debug,db::pool=error,app:auth=info").expect("valid filter");
  assert_eq!(filter.default_level(), Some(LoggerLevel::Warn.as_u8()));
  assert_eq!(filter.effective_level("http"), Some(3));
  assert_eq!(filter.effective_level("http:req:v1"), Some(3));
  assert_eq!(filter.effective_level("db::pool::conn"), Some(0));
  assert_eq!(filter.effective_level("app:auth:jwt"), Some(2));
  assert_eq!(filter.effective_level("other"), Some(1));

  let cfg = ExporterConfig::new().with_level_filter(&filter);
  assert_eq!(cfg.effective_level("http:req", None), 3);
  assert_eq!(cfg.effective_level("other", None), 1);

  assert!(LogLevelFilter::parse_strict("").is_err());
  assert!(LogLevelFilter::parse_strict("=debug").is_err());
  assert!(LogLevelFilter::parse_strict("http=invalid").is_err());

  let svc = LoggerService::new();
  if let Some(cid) = svc.console_exporter_id() {
    svc.remove_exporter(cid);
  }
  svc.refresh_env_log_filter_from(|k| match k {
    "CORDIS_LOG_LEVEL" => Some("error,net=debug".to_owned()),
    "LOG_LEVEL" => Some("info".to_owned()),
    _ => None,
  });
  svc.logger("net:tls").debug(vec!["tls-ok".into()]);
  svc.logger("other").info(vec!["suppressed".into()]);
  let snap = svc.buffer_snapshot();
  assert_eq!(snap.len(), 1);
  assert_eq!(snap[0].name.as_ref(), "net:tls");
}

#[test]
fn ring_buffer_bounds_and_lazy_sn_suppression() {
  let svc = LoggerService::default();
  assert!(svc.has_external_exporter());
  if let Some(cid) = svc.console_exporter_id() {
    assert!(svc.remove_exporter(cid));
  }
  assert!(!svc.has_external_exporter());

  svc.set_buffer_size(3);
  let log = svc.logger("app");
  for i in 0..5 {
    log.info(vec![format!("msg-{i}").into()]);
  }
  let snap = svc.buffer_snapshot();
  assert_eq!(snap.len(), 3);
  assert_eq!(snap[0].args, vec![LogValue::String("msg-2".into())]);
  assert_eq!(snap[2].args, vec![LogValue::String("msg-4".into())]);
  assert_eq!(snap[2].sn, snap[0].sn + 2);
  assert_eq!(svc.sequence_number(), snap[2].sn);

  // Disable buffer and register an Error-only exporter; Debug/Info must not advance `sn`.
  svc.set_buffer_size(0);
  let rec = Arc::new(RecordingExporter::new(ExporterConfig::new().with_default_level(LoggerLevel::Error.as_u8())));
  svc.register_exporter(rec.clone());
  let before_sn = svc.sequence_number();
  log.debug(vec!["suppressed-debug".into()]);
  log.info(vec!["suppressed-info".into()]);
  log.error(vec!["accepted-error".into()]);
  let records = rec.records.lock().unwrap();
  assert_eq!(records.len(), 1);
  assert_eq!(records[0].sn, before_sn + 1);
}

#[test]
fn exporter_failure_suppression_and_recovery() {
  let svc = LoggerService::new();
  if let Some(cid) = svc.console_exporter_id() {
    svc.remove_exporter(cid);
  }
  let observer = Arc::new(RecordingExporter::new(ExporterConfig::new().with_default_level(LoggerLevel::Debug.as_u8())));
  let flaky = Arc::new(RecordingExporter::new(ExporterConfig::new().with_default_level(LoggerLevel::Debug.as_u8())));
  svc.register_exporter(observer.clone());
  svc.register_exporter(flaky.clone());

  let log = svc.logger("worker");
  flaky.fail.store(true, Ordering::Relaxed);
  log.info(vec!["fail-1".into()]);
  log.info(vec!["fail-2".into()]);

  // Consecutive failures must only produce a single error report.
  let reports_first: usize = observer.records.lock().unwrap().iter().filter(|m| m.name.as_ref() == "logger" && m.kind == LoggerType::Error).count();
  assert_eq!(reports_first, 1);

  // After a successful delivery, a subsequent failure is reported again.
  flaky.fail.store(false, Ordering::Relaxed);
  log.info(vec!["ok-1".into()]);
  flaky.fail.store(true, Ordering::Relaxed);
  log.info(vec!["fail-3".into()]);
  let reports_after: usize = observer.records.lock().unwrap().iter().filter(|m| m.name.as_ref() == "logger" && m.kind == LoggerType::Error).count();
  assert_eq!(reports_after, 2);
}

#[test]
fn child_bindings_and_logger_fields() {
  let svc = LoggerService::new();
  if let Some(cid) = svc.console_exporter_id() {
    svc.remove_exporter(cid);
  }
  let parent = svc.logger("http");
  let child = parent.child([("req_id".to_owned(), LogValue::from("r-42"))]);
  child.warn(vec!["slow request".into()]);

  svc.logger("http:api").info_fields(vec!["handled".into()], [("trace", LogValue::String("t-7".into()))]);

  let snap = svc.buffer_snapshot();
  assert_eq!(snap.len(), 2);
  assert_eq!(snap[0].name.as_ref(), "http");
  assert_eq!(snap[0].kind, LoggerType::Warn);
  assert_eq!(snap[0].bindings.get("req_id"), Some(&LogValue::String("r-42".into())));
  assert_eq!(snap[1].name.as_ref(), "http:api");
  assert_eq!(snap[1].bindings.get("trace"), Some(&LogValue::String("t-7".into())));
}

#[test]
fn formatting_sanitization_and_postcard_round_trip() {
  assert_eq!(OutputFormat::parse("pretty"), Some(OutputFormat::Pretty));
  assert_eq!(OutputFormat::parse("JSON"), Some(OutputFormat::Json));
  assert_eq!(OutputFormat::parse("postcard"), Some(OutputFormat::Postcard));
  assert_eq!(OutputFormat::parse("xml"), None);
  assert_eq!(OutputFormat::Json.as_str(), "json");

  let msg = Message {
    sn: 4,
    ts: 1234,
    name: Arc::from("app"),
    kind: LoggerType::Info,
    level: LoggerLevel::Info.as_u8(),
    args: vec!["ready on".into(), "8080".into()],
    bindings: Arc::new(BTreeMap::from([("env".to_owned(), LogValue::String("prod".into()))])),
  };

  assert_eq!(render_pretty(&msg), "[I] app ready on 8080 env=prod");

  // Control-character sanitization neutralizes log injection while keeping tabs.
  let injected = Message {
    name: Arc::from("app\nforged"),
    args: vec!["ok\r\n[E] forged\x1b[31mred\x00\tkeep".into()],
    bindings: Arc::new(BTreeMap::from([("k\r".to_owned(), LogValue::String("v\n2".into()))])),
    ..msg.clone()
  };
  assert_eq!(render_pretty(&injected), "[I] app\\nforged ok\\r\\n[E] forged\\x1b[31mred\\u{0000}\tkeep k\\r=v\\n2");

  let json_line = render_json(&msg);
  let parsed: serde_json::Value = serde_json::from_str(&json_line).expect("valid JSON");
  assert_eq!(parsed["type"], "info");
  assert_eq!(parsed["name"], "app");
  assert_eq!(parsed["msg"], "ready on 8080");
  assert_eq!(parsed["env"], "prod");

  let encoded = msg.to_postcard().expect("encode postcard");
  let decoded = Message::from_postcard(&encoded).expect("decode postcard");
  assert_eq!(decoded, msg);

  let console = ConsoleExporter::with_config(ExporterConfig::new().with_default_level(LoggerLevel::Off.as_u8()));
  assert_eq!(console.config().effective_level("app", None), LoggerLevel::Off.as_u8());
  console.flush();
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn file_exporter_formats_size_and_daily_rotation() {
  assert_eq!(RotationPolicy::parse("none").unwrap(), RotationPolicy::None);
  assert_eq!(RotationPolicy::parse("daily").unwrap(), RotationPolicy::Daily);
  assert_eq!(RotationPolicy::parse("size:64kb").unwrap(), RotationPolicy::Size(64 * 1024));
  assert_eq!(RotationPolicy::parse("daily-or-size:1mb").unwrap(), RotationPolicy::DailyOrSize(1024 * 1024));
  assert!(RotationPolicy::parse("size:0").is_err());
  assert!(RotationPolicy::parse("invalid").is_err());

  // Size rotation with JSON format and max_files pruning.
  let dir = TempDirGuard::new("test");
  let log_path = dir.join("app.log");
  let cfg = FileExporterConfig::new(&log_path).with_rotation(RotationPolicy::Size(40)).with_max_files(2).with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Json));
  let exporter = FileExporter::new(cfg).expect("create file exporter");

  for i in 0..5u64 {
    let msg = Message {
      sn: i + 1,
      ts: 1_700_000_000_000 + i,
      name: Arc::from("app"),
      kind: LoggerType::Info,
      level: LoggerLevel::Info.as_u8(),
      args: vec![format!("line-{i}-payload").into()],
      bindings: Arc::new(BTreeMap::new()),
    };
    exporter.export(&msg).expect("write json log");
  }
  exporter.flush();

  let entries: Vec<_> = std::fs::read_dir(&dir).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
  let rotated_count = entries.iter().filter(|n| n.starts_with("app.log.")).count();
  assert!((1..=2).contains(&rotated_count), "expected 1..=2 rotated files, got {entries:?}");
  let active = std::fs::read_to_string(&log_path).expect("read active log");
  assert!(active.contains("line-4-payload"));

  // Daily rotation and length-prefixed Postcard framing.
  let dir2 = TempDirGuard::new("test");
  let postcard_path = dir2.join("events.bin");
  let cfg2 = FileExporterConfig::new(&postcard_path).with_rotation(RotationPolicy::Daily).with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Postcard));
  let exporter2 = FileExporter::new(cfg2).expect("create postcard file exporter");

  let day_ms: u64 = 86_400_000;
  let now_day = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() / 86_400;
  let first =
    Message { sn: 1, ts: now_day * day_ms + 1_000, name: Arc::from("app"), kind: LoggerType::Info, level: LoggerLevel::Info.as_u8(), args: vec!["day-0".into()], bindings: Arc::new(BTreeMap::new()) };
  let next_day = Message { sn: 2, ts: (now_day + 1) * day_ms + 1_000, args: vec!["day-1".into()], ..first.clone() };
  exporter2.export(&first).expect("write day 0");
  exporter2.export(&next_day).expect("write day 1");
  exporter2.flush();

  let entries2: Vec<_> = std::fs::read_dir(&dir2).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
  assert!(entries2.iter().any(|n| n.starts_with("events.bin.")), "expected daily rotated file, got {entries2:?}");
  let raw = std::fs::read(&postcard_path).expect("read active postcard log");
  let len = u32::from_be_bytes(raw[..4].try_into().unwrap()) as usize;
  let decoded = Message::from_postcard(&raw[4..4 + len]).expect("decode postcard");
  assert_eq!(decoded, next_day);
}

#[test]
fn filtered_dispatch_with_many_rules_and_concurrent_refresh() {
  let svc = LoggerService::new();
  if let Some(cid) = svc.console_exporter_id() {
    svc.remove_exporter(cid);
  }
  let rec = Arc::new(RecordingExporter::new(ExporterConfig::new()));
  svc.register_exporter(rec.clone());

  let mut rules = vec!["error".to_owned()];
  for i in 0..49 {
    rules.push(format!("mod{i}=error"));
  }
  rules.push("mod49=info".to_owned());
  let rule_str = rules.join(",");
  svc.refresh_env_log_filter_from(|k| (k == "CORDIS_LOG_LEVEL").then(|| rule_str.clone()));

  let before_sn = svc.sequence_number();
  let filtered_log = svc.logger("mod49:sub");
  for _ in 0..100 {
    filtered_log.debug(vec!["suppressed".into()]);
  }
  assert_eq!(svc.sequence_number(), before_sn);
  assert!(svc.buffer_snapshot().is_empty());
  assert!(rec.records.lock().unwrap().is_empty());

  // Verify buffer_size(0) skips buffering while still exporting accepted messages.
  svc.set_buffer_size(0);
  filtered_log.info(vec!["accepted-no-buf".into()]);
  assert_eq!(svc.sequence_number(), before_sn + 1);
  assert!(svc.buffer_snapshot().is_empty());
  assert_eq!(rec.records.lock().unwrap().len(), 1);

  // Concurrent filtered + active dispatches alongside snapshot rebuilds.
  #[cfg(not(target_arch = "wasm32"))]
  {
    svc.set_buffer_size(64);
    let mut handles = Vec::new();
    for t in 0..4 {
      let svc = svc.clone();
      handles.push(std::thread::spawn(move || {
        let log = svc.logger(format!("mod49:t{t}"));
        for i in 0..50 {
          log.debug(vec![format!("dbg-{i}").into()]);
          log.info(vec![format!("inf-{i}").into()]);
        }
      }));
    }
    for _ in 0..10 {
      svc.refresh_env_log_filter_from(|k| (k == "CORDIS_LOG_LEVEL").then(|| rule_str.clone()));
    }
    for h in handles {
      h.join().unwrap();
    }
    // 1 initial + 4 * 50 info messages = 201 total emitted; buffer capped at 64.
    assert_eq!(rec.records.lock().unwrap().len(), 201);
    assert_eq!(svc.buffer_snapshot().len(), 64);
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn console_exporter_buffers_info_debug_and_flushes_on_warn_error_flush_drop() {
  use std::sync::Condvar;
  use std::time::{Duration, Instant};

  struct SharedBuf(Arc<(Mutex<Vec<u8>>, Condvar)>);
  impl std::io::Write for SharedBuf {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
      let mut guard = self.0.0.lock().unwrap();
      guard.extend_from_slice(buf);
      self.0.1.notify_all();
      Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
      self.0.1.notify_all();
      Ok(())
    }
  }

  let wait_for_growth = |sink: &Arc<(Mutex<Vec<u8>>, Condvar)>, prev_len: usize| -> String {
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut guard = sink.0.lock().unwrap();
    while guard.len() <= prev_len {
      let rem = deadline.saturating_duration_since(Instant::now());
      assert!(!rem.is_zero(), "timed out waiting for worker write");
      let (g, _) = sink.1.wait_timeout(guard, rem).unwrap();
      guard = g;
    }
    String::from_utf8(guard.clone()).unwrap()
  };

  let make_msg = |sn: u64, kind: LoggerType, text: &str| Message {
    sn,
    ts: 1_700_000_000_000 + sn,
    name: Arc::from("app"),
    kind,
    level: match kind {
      LoggerType::Error => LoggerLevel::Error.as_u8(),
      LoggerType::Warn => LoggerLevel::Warn.as_u8(),
      LoggerType::Info => LoggerLevel::Info.as_u8(),
      LoggerType::Debug => LoggerLevel::Debug.as_u8(),
      LoggerType::Trace => LoggerLevel::Trace.as_u8(),
    },
    args: vec![text.into()],
    bindings: Arc::new(BTreeMap::new()),
  };

  let sink = Arc::new((Mutex::new(Vec::<u8>::new()), Condvar::new()));
  let exporter = ConsoleExporter::with_writer(ExporterConfig::new().with_default_level(LoggerLevel::Debug.as_u8()), SharedBuf(Arc::clone(&sink)));

  // Debug and Info stay buffered.
  exporter.export(&make_msg(1, LoggerType::Debug, "d1")).unwrap();
  exporter.export(&make_msg(2, LoggerType::Info, "i1")).unwrap();
  assert!(sink.0.lock().unwrap().is_empty(), "Debug/Info should remain buffered");

  // Warn flushes immediately on the worker (including prior buffered records).
  exporter.export(&make_msg(3, LoggerType::Warn, "w1")).unwrap();
  let after_warn = wait_for_growth(&sink, 0);
  assert!(after_warn.contains("d1"));
  assert!(after_warn.contains("i1"));
  assert!(after_warn.contains("w1"));
  let len_after_warn = after_warn.len();

  // Subsequent Info stays buffered until Error flushes immediately.
  exporter.export(&make_msg(4, LoggerType::Info, "i2")).unwrap();
  assert_eq!(sink.0.lock().unwrap().len(), len_after_warn);
  exporter.export(&make_msg(5, LoggerType::Error, "e1")).unwrap();
  let after_err = wait_for_growth(&sink, len_after_warn);
  assert!(after_err.contains("i2"));
  assert!(after_err.contains("e1"));
  let len_after_err = after_err.len();

  // Explicit flush() drains buffered Info synchronously.
  exporter.export(&make_msg(6, LoggerType::Info, "i3")).unwrap();
  assert_eq!(sink.0.lock().unwrap().len(), len_after_err);
  exporter.flush();
  let after_flush = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
  assert!(after_flush.contains("i3"));
  let len_after_flush = after_flush.len();

  // Exceeding 8 KiB triggers automatic BufWriter flush even for Info.
  let big_payload = "x".repeat(1024);
  for sn in 7..16 {
    exporter.export(&make_msg(sn, LoggerType::Info, &big_payload)).unwrap();
  }
  let after_big = wait_for_growth(&sink, len_after_flush);
  assert!(after_big.len() > len_after_flush, "exceeding 8 KiB should flush buffered Info writes");
  exporter.flush();
  let len_before_drop = sink.0.lock().unwrap().len();

  // Drop drains any remaining buffered Info synchronously.
  exporter.export(&make_msg(100, LoggerType::Info, "final-on-drop")).unwrap();
  assert_eq!(sink.0.lock().unwrap().len(), len_before_drop);
  drop(exporter);
  let after_drop = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
  assert!(after_drop.contains("final-on-drop"));
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn concurrent_file_exporter_rotation_respects_max_files() {
  let dir = TempDirGuard::new("concurrent-rot");

  let log_path = dir.join("concurrent.log");
  let cfg = FileExporterConfig::new(&log_path).with_rotation(RotationPolicy::Size(160)).with_max_files(3).with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Json));
  let exporter = Arc::new(FileExporter::new(cfg).expect("create file exporter"));

  let mut handles = Vec::new();
  for t in 0..4u64 {
    let exp = Arc::clone(&exporter);
    handles.push(std::thread::spawn(move || {
      for i in 0..25u64 {
        let msg = Message {
          sn: t * 100 + i + 1,
          ts: 1_700_000_000_000 + i,
          name: Arc::from("worker"),
          kind: LoggerType::Info,
          level: LoggerLevel::Info.as_u8(),
          args: vec![format!("thread-{t}-msg-{i}-payload").into()],
          bindings: Arc::new(BTreeMap::new()),
        };
        exp.export(&msg).expect("concurrent export");
      }
    }));
  }
  for h in handles {
    h.join().unwrap();
  }
  exporter.flush();

  let rotated: Vec<String> = std::fs::read_dir(&dir).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.starts_with("concurrent.log.")).collect();
  assert!((1..=3).contains(&rotated.len()), "expected 1..=3 rotated files, got {rotated:?}");
  let active = std::fs::read_to_string(&log_path).expect("read active log");
  for line in active.lines() {
    let parsed: serde_json::Value = serde_json::from_str(line).expect("each active log line must be valid JSON");
    assert_eq!(parsed["name"], "worker");
  }
}

#[test]
fn trace_level_silent_alias_and_formatting() {
  assert_eq!(LoggerLevel::parse("silent"), Some(LoggerLevel::Off));
  assert_eq!(LoggerLevel::parse("SILENT"), Some(LoggerLevel::Off));
  assert_eq!(LoggerLevel::parse(" silent "), Some(LoggerLevel::Off));
  assert_eq!(LoggerLevel::parse("trace"), Some(LoggerLevel::Trace));
  assert_eq!(LoggerLevel::parse("TRACE"), Some(LoggerLevel::Trace));
  assert_eq!(LoggerLevel::Trace.as_u8(), 4);
  assert_eq!(LoggerType::Trace.badge(), 'T');

  let filter = LogLevelFilter::parse_strict("silent,http=trace,db::pool=silent").expect("valid trace/silent filter");
  assert_eq!(filter.default_level(), Some(LoggerLevel::Off.as_u8()));
  assert_eq!(filter.effective_level("http:req"), Some(4));
  assert_eq!(filter.effective_level("db::pool::conn"), Some(LoggerLevel::Off.as_u8()));
  assert_eq!(filter.effective_level("other"), Some(LoggerLevel::Off.as_u8()));

  let msg = Message { sn: 9, ts: 5678, name: Arc::from("net"), kind: LoggerType::Trace, level: LoggerLevel::Trace.as_u8(), args: vec!["packet".into()], bindings: Arc::new(BTreeMap::new()) };
  assert_eq!(render_pretty(&msg), "[T] net packet");
  let parsed: serde_json::Value = serde_json::from_str(&render_json(&msg)).expect("valid trace JSON");
  assert_eq!(parsed["type"], "trace");
  assert_eq!(parsed["level"], 4);
  let encoded = msg.to_postcard().expect("encode trace postcard");
  assert_eq!(Message::from_postcard(&encoded).expect("decode trace postcard"), msg);
}

#[test]
fn rust_log_fallback_and_env_precedence() {
  let svc = LoggerService::new();
  if let Some(cid) = svc.console_exporter_id() {
    svc.remove_exporter(cid);
  }

  // Only RUST_LOG set -> used as fallback.
  svc.refresh_env_log_filter_from(|k| match k {
    "RUST_LOG" => Some("error,net=trace".to_owned()),
    _ => None,
  });
  svc.logger("net:wire").trace(vec!["rust-log-trace".into()]);
  svc.logger("other").info(vec!["suppressed".into()]);
  let snap = svc.buffer_snapshot();
  assert_eq!(snap.len(), 1);
  assert_eq!(snap[0].kind, LoggerType::Trace);
  assert_eq!(snap[0].level, LoggerLevel::Trace.as_u8());
  assert_eq!(snap[0].name.as_ref(), "net:wire");

  // LOG_LEVEL takes precedence over RUST_LOG.
  svc.refresh_env_log_filter_from(|k| match k {
    "LOG_LEVEL" => Some("warn".to_owned()),
    "RUST_LOG" => Some("trace".to_owned()),
    _ => None,
  });
  assert!(svc.logger("app").is_enabled(LoggerLevel::Warn.as_u8()));
  assert!(!svc.logger("app").is_enabled(LoggerLevel::Info.as_u8()));
  assert!(!svc.logger("app").is_enabled(LoggerLevel::Trace.as_u8()));

  // CORDIS_LOG_LEVEL takes precedence over both LOG_LEVEL and RUST_LOG.
  svc.refresh_env_log_filter_from(|k| match k {
    "CORDIS_LOG_LEVEL" => Some("silent".to_owned()),
    "LOG_LEVEL" => Some("debug".to_owned()),
    "RUST_LOG" => Some("trace".to_owned()),
    _ => None,
  });
  assert!(!svc.logger("app").is_enabled(LoggerLevel::Error.as_u8()));
}

#[test]
fn trace_emission_filtering_and_is_enabled() {
  let svc = LoggerService::new();
  if let Some(cid) = svc.console_exporter_id() {
    svc.remove_exporter(cid);
  }
  let rec = Arc::new(RecordingExporter::new(ExporterConfig::new()));
  svc.register_exporter(rec.clone());

  // Default filter is Info: Error/Warn/Info enabled; Debug/Trace/Off disabled.
  svc.refresh_env_log_filter_from(|_| None);
  let app = svc.logger("app");
  let before_sn = svc.sequence_number();
  assert!(app.is_enabled(LoggerLevel::Error.as_u8()));
  assert!(app.is_enabled(LoggerLevel::Warn.as_u8()));
  assert!(app.is_enabled(LoggerLevel::Info.as_u8()));
  assert!(!app.is_enabled(LoggerLevel::Debug.as_u8()));
  assert!(!app.is_enabled(LoggerLevel::Trace.as_u8()));
  assert!(!app.is_enabled(LoggerLevel::Off.as_u8()));
  // is_enabled must not emit records or advance sequence_number.
  assert_eq!(svc.sequence_number(), before_sn);
  assert!(rec.records.lock().unwrap().is_empty());

  // Trace is suppressed at Info and Debug, emitted at Trace.
  app.trace(vec!["suppressed-at-info".into()]);
  assert!(rec.records.lock().unwrap().is_empty());

  svc.refresh_env_log_filter_from(|k| (k == "CORDIS_LOG_LEVEL").then(|| "debug".to_owned()));
  assert!(app.is_enabled(LoggerLevel::Debug.as_u8()));
  assert!(!app.is_enabled(LoggerLevel::Trace.as_u8()));
  app.trace(vec!["suppressed-at-debug".into()]);
  assert!(rec.records.lock().unwrap().is_empty());

  // Per-target filter with trace and silent.
  svc.refresh_env_log_filter_from(|k| (k == "RUST_LOG").then(|| "error,http=trace,http:health=silent".to_owned()));
  let http_api = svc.logger("http:api");
  let http_health = svc.logger("http:health");
  assert!(http_api.is_enabled(LoggerLevel::Trace.as_u8()));
  assert!(!http_health.is_enabled(LoggerLevel::Error.as_u8()));
  assert!(!app.is_enabled(LoggerLevel::Warn.as_u8()));
  assert!(app.is_enabled(LoggerLevel::Error.as_u8()));

  http_api.trace(vec!["req-start".into()]);
  http_health.error(vec!["silenced".into()]);
  let records = rec.records.lock().unwrap();
  assert_eq!(records.len(), 1);
  assert_eq!(records[0].kind, LoggerType::Trace);
  assert_eq!(records[0].level, LoggerLevel::Trace.as_u8());
  assert_eq!(records[0].name.as_ref(), "http:api");
  assert_eq!(records[0].args, vec![LogValue::String("req-start".into())]);
  drop(records);

  // Logger-level override applies when no env filter matches.
  svc.refresh_env_log_filter_from(|_| None);
  let mut trace_logger = svc.logger("custom");
  trace_logger.level = Some(LoggerLevel::Trace.as_u8());
  assert!(trace_logger.is_enabled(LoggerLevel::Trace.as_u8()));
  trace_logger.level = Some(LoggerLevel::Off.as_u8());
  assert!(!trace_logger.is_enabled(LoggerLevel::Error.as_u8()));

  // With no exporters registered: mirrors dispatch buffer behavior.
  let no_exp = LoggerService::new();
  if let Some(cid) = no_exp.console_exporter_id() {
    no_exp.remove_exporter(cid);
  }
  no_exp.refresh_env_log_filter_from(|k| (k == "RUST_LOG").then(|| "trace".to_owned()));
  assert!(no_exp.logger("buf").is_enabled(LoggerLevel::Trace.as_u8()));
  no_exp.set_buffer_size(0);
  assert!(!no_exp.logger("buf").is_enabled(LoggerLevel::Error.as_u8()));
}

#[test]
fn postcard_decoding_rejects_trailing_and_truncated_bytes() {
  let msg = Message {
    sn: 42,
    ts: 1_700_000_000_123,
    name: Arc::from("net:rpc"),
    kind: LoggerType::Warn,
    level: LoggerLevel::Warn.as_u8(),
    args: vec!["timeout".into(), "peer=1".into()],
    bindings: Arc::new(BTreeMap::from([("req_id".to_owned(), LogValue::from("req-1")), ("tenant".to_owned(), LogValue::from("acme"))])),
  };

  let encoded = msg.to_postcard().expect("encode valid postcard");
  assert_eq!(Message::from_postcard(&encoded).expect("decode exact postcard bytes"), msg);

  let mut with_one_trailing = encoded.clone();
  with_one_trailing.push(0x00);
  assert_eq!(Message::from_postcard(&with_one_trailing), Err(postcard::Error::DeserializeBadEncoding));

  let mut with_many_trailing = encoded.clone();
  with_many_trailing.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
  assert_eq!(Message::from_postcard(&with_many_trailing), Err(postcard::Error::DeserializeBadEncoding));

  assert!(Message::from_postcard(&[]).is_err());
  assert!(Message::from_postcard(&encoded[..encoded.len() - 1]).is_err());
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn file_exporter_numeric_rotation_retains_newest_past_ten_and_daily_or_size() {
  let day_ms: u64 = 86_400_000;
  let now_day = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() / 86_400;

  // 1. Trigger 13 size rotations (seq 1..=13) with max_files(3).
  // Lexicographic sort would wrongly retain .7/.8/.9; numeric (day, seq) must retain .11/.12/.13.
  let dir = TempDirGuard::new("rot-num");
  let log_path = dir.join("app.log");
  let cfg = FileExporterConfig::new(&log_path).with_rotation(RotationPolicy::Size(20)).with_max_files(3).with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Pretty));
  let exporter = FileExporter::new(cfg).expect("create file exporter");

  for i in 0..14u64 {
    let msg = Message {
      sn: i + 1,
      ts: now_day * day_ms + i,
      name: Arc::from("app"),
      kind: LoggerType::Info,
      level: LoggerLevel::Info.as_u8(),
      args: vec![format!("payload-record-{i:02}-padding").into()],
      bindings: Arc::new(BTreeMap::new()),
    };
    exporter.export(&msg).expect("export rotated record");
  }
  exporter.flush();

  let mut rotated: Vec<String> = std::fs::read_dir(&dir).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.starts_with("app.log.")).collect();
  rotated.sort();
  let expected = vec![format!("app.log.{now_day}.11"), format!("app.log.{now_day}.12"), format!("app.log.{now_day}.13")];
  assert_eq!(rotated, expected, "must retain numerically newest archives 11, 12, 13");
  assert!(std::fs::read_to_string(dir.join(format!("app.log.{now_day}.11"))).unwrap().contains("payload-record-10"));
  assert!(std::fs::read_to_string(dir.join(format!("app.log.{now_day}.13"))).unwrap().contains("payload-record-12"));
  assert!(std::fs::read_to_string(&log_path).unwrap().contains("payload-record-13"));

  // 2. DailyOrSize across both size limit and a digit-width day rollover (now_day -> 100_000).
  let dir2 = TempDirGuard::new("rot-num");
  let log_path2 = dir2.join("combo.log");
  let cfg2 = FileExporterConfig::new(&log_path2).with_rotation(RotationPolicy::DailyOrSize(32)).with_max_files(2).with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Pretty));
  let exporter2 = FileExporter::new(cfg2).expect("create daily-or-size exporter");

  let future_day: u64 = 100_000;
  let events = [
    (now_day, "day-a-size-0-long-payload"),
    (now_day, "day-a-size-1-long-payload"),
    (now_day, "day-a-size-2-long-payload"),
    (future_day, "day-b-roll-0-long-payload"),
    (future_day, "day-b-size-1-long-payload"),
  ];
  for (idx, (day, text)) in events.iter().enumerate() {
    let msg = Message {
      sn: (idx + 1) as u64,
      ts: day * day_ms + idx as u64,
      name: Arc::from("svc"),
      kind: LoggerType::Info,
      level: LoggerLevel::Info.as_u8(),
      args: vec![(*text).into()],
      bindings: Arc::new(BTreeMap::new()),
    };
    exporter2.export(&msg).expect("export daily-or-size record");
  }
  exporter2.flush();

  let mut rotated2: Vec<String> = std::fs::read_dir(&dir2).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.starts_with("combo.log.")).collect();
  rotated2.sort();
  let mut expected2 = vec![format!("combo.log.{now_day}.3"), format!("combo.log.{future_day}.1")];
  expected2.sort();
  assert_eq!(rotated2, expected2, "must stamp rollover with prior day, reset seq on future_day, and retain newest archives numerically");

  // 3. max_files(0) prunes all rotated files while keeping the active file.
  let dir3 = TempDirGuard::new("rot-num");
  let log_path3 = dir3.join("zero.log");
  let cfg3 = FileExporterConfig::new(&log_path3).with_rotation(RotationPolicy::Size(16)).with_max_files(0);
  let exporter3 = FileExporter::new(cfg3).expect("create zero-retention exporter");
  for i in 0..3u64 {
    let msg = Message {
      sn: i + 1,
      ts: now_day * day_ms + i,
      name: Arc::from("z"),
      kind: LoggerType::Info,
      level: LoggerLevel::Info.as_u8(),
      args: vec![format!("zero-retention-msg-{i}").into()],
      bindings: Arc::new(BTreeMap::new()),
    };
    exporter3.export(&msg).expect("export zero-retention");
  }
  exporter3.flush();
  let rotated3: Vec<String> = std::fs::read_dir(&dir3).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.starts_with("zero.log.")).collect();
  assert!(rotated3.is_empty(), "max_files(0) must prune all rotated files, got {rotated3:?}");
  assert!(std::fs::read_to_string(&log_path3).unwrap().contains("zero-retention-msg-2"));
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn e2e_control_character_sanitization_prevents_log_injection() {
  struct SharedBuf(Arc<Mutex<Vec<u8>>>);
  impl std::io::Write for SharedBuf {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
      self.0.lock().unwrap().extend_from_slice(buf);
      Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
      Ok(())
    }
  }

  let dir = TempDirGuard::new("sanitize-e2e");
  let pretty_file = dir.join("pretty.log");
  let json_file = dir.join("json.log");

  let console_pretty_buf = Arc::new(Mutex::new(Vec::<u8>::new()));
  let console_json_buf = Arc::new(Mutex::new(Vec::<u8>::new()));

  let svc = LoggerService::new();
  if let Some(cid) = svc.console_exporter_id() {
    svc.remove_exporter(cid);
  }
  svc.refresh_env_log_filter_from(|_| None);
  svc.register_exporter(Arc::new(ConsoleExporter::with_writer(ExporterConfig::new().with_format(OutputFormat::Pretty), SharedBuf(Arc::clone(&console_pretty_buf)))));
  svc.register_exporter(Arc::new(ConsoleExporter::with_writer(ExporterConfig::new().with_format(OutputFormat::Json), SharedBuf(Arc::clone(&console_json_buf)))));
  svc
    .register_exporter(Arc::new(FileExporter::new(FileExporterConfig::new(&pretty_file).with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Pretty))).expect("pretty file exporter")));
  svc.register_exporter(Arc::new(FileExporter::new(FileExporterConfig::new(&json_file).with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Json))).expect("json file exporter")));

  let logger = svc.logger("auth\n[E] forged").child([("user\rkey".to_owned(), LogValue::from("alice\x1b[31m\x00\tok"))]);
  logger.info(vec!["login\r\n[E] forged-line\x1b[0m".into()]);
  svc.flush();

  let console_pretty = String::from_utf8(console_pretty_buf.lock().unwrap().clone()).unwrap();
  let file_pretty = std::fs::read_to_string(&pretty_file).unwrap();
  assert_eq!(console_pretty, file_pretty);
  assert_eq!(file_pretty.lines().count(), 1, "pretty output must not allow forged newlines");
  assert!(!file_pretty.contains('\x1b'));
  assert!(!file_pretty.contains('\x00'));
  assert!(!file_pretty.contains('\r'));
  assert_eq!(file_pretty.trim_end_matches('\n'), "[I] auth\\n[E] forged login\\r\\n[E] forged-line\\x1b[0m user\\rkey=alice\\x1b[31m\\u{0000}\tok");

  let console_json = String::from_utf8(console_json_buf.lock().unwrap().clone()).unwrap();
  let file_json = std::fs::read_to_string(&json_file).unwrap();
  assert_eq!(console_json, file_json);
  assert_eq!(file_json.lines().count(), 1, "NDJSON output must remain a single line per record");
  assert!(!file_json.contains('\x1b'));
  assert!(!file_json.contains('\x00'));
  assert!(!file_json.contains('\r'));
  let parsed: serde_json::Value = serde_json::from_str(file_json.trim_end_matches('\n')).expect("valid single-line JSON");
  assert_eq!(parsed["name"], "auth\n[E] forged");
  assert_eq!(parsed["msg"], "login\r\n[E] forged-line\x1b[0m");
  assert_eq!(parsed["user\rkey"], "alice\x1b[31m\x00\tok");
}

#[test]
fn conformance_child_bindings_level_parsing_and_invalid_env_fallback() {
  // Chained child loggers merge and override bindings without mutating parents.
  let svc = LoggerService::new();
  if let Some(cid) = svc.console_exporter_id() {
    svc.remove_exporter(cid);
  }
  let root = svc.logger("http");
  let c1 = root.child([("req_id".to_owned(), LogValue::from("1")), ("region".to_owned(), LogValue::from("us-east")), ("version".to_owned(), LogValue::from("1"))]);
  let c2 = c1.child([("user".to_owned(), LogValue::from("alice")), ("version".to_owned(), LogValue::from("2"))]);
  c1.info(vec!["parent-step".into()]);
  c2.info(vec!["child-step".into()]);

  let snap = svc.buffer_snapshot();
  assert_eq!(snap.len(), 2);
  assert_eq!(snap[0].bindings.get("version"), Some(&LogValue::from("1")));
  assert!(!snap[0].bindings.contains_key("user"));
  assert_eq!(snap[1].bindings.get("req_id"), Some(&LogValue::from("1")));
  assert_eq!(snap[1].bindings.get("region"), Some(&LogValue::from("us-east")));
  assert_eq!(snap[1].bindings.get("user"), Some(&LogValue::from("alice")));
  assert_eq!(snap[1].bindings.get("version"), Some(&LogValue::from("2")));

  // Level parsing conformance (case-insensitive, trimmed, numeric, trace/silent/off, invalid).
  let level_cases: &[(&str, Option<u8>)] = &[
    ("error", Some(0)),
    ("WARN", Some(1)),
    (" info ", Some(2)),
    ("Debug", Some(3)),
    ("trace", Some(4)),
    ("silent", Some(LoggerLevel::Off.as_u8())),
    ("off", Some(LoggerLevel::Off.as_u8())),
    ("0", Some(0)),
    ("3", Some(3)),
    ("253", Some(253)),
    ("254", None),
    ("255", None),
    ("", None),
    ("unknown", None),
  ];
  for &(input, expected) in level_cases {
    let parsed = LogLevelFilter::parse(input).and_then(|f| f.default_level());
    assert_eq!(parsed, expected, "level parse mismatch for {input:?}");
  }

  // Env precedence conformance: invalid higher-precedence var falls back to lower-precedence var.
  svc.refresh_env_log_filter_from(|k| match k {
    "CORDIS_LOG_LEVEL" => Some("invalid".to_owned()),
    "LOG_LEVEL" => Some("debug".to_owned()),
    "RUST_LOG" => Some("error".to_owned()),
    _ => None,
  });
  assert!(svc.logger("app").is_enabled(LoggerLevel::Debug.as_u8()));
  assert!(!svc.logger("app").is_enabled(LoggerLevel::Trace.as_u8()));

  svc.refresh_env_log_filter_from(|k| match k {
    "CORDIS_LOG_LEVEL" => Some("not-a-level".to_owned()),
    "LOG_LEVEL" => Some("".to_owned()),
    "RUST_LOG" => Some("trace".to_owned()),
    _ => None,
  });
  assert!(svc.logger("app").is_enabled(LoggerLevel::Trace.as_u8()));

  // All unset falls back to Info default.
  svc.refresh_env_log_filter_from(|_| None);
  assert!(svc.logger("app").is_enabled(LoggerLevel::Info.as_u8()));
  assert!(!svc.logger("app").is_enabled(LoggerLevel::Debug.as_u8()));
}

#[cfg(unix)]
fn sample_message(sn: u64, ts: u64, text: &str) -> Message {
  Message { sn, ts, name: Arc::from("svc"), kind: LoggerType::Info, level: LoggerLevel::Info.as_u8(), args: vec![text.into()], bindings: Arc::new(BTreeMap::new()) }
}

#[cfg(unix)]
#[test]
fn file_exporter_new_rejects_symlink_without_modifying_target() {
  use std::os::unix::fs::symlink;

  let dir = TempDirGuard::new("nofollow-new-symlink");
  let target = dir.join("target.txt");
  let link = dir.join("app.log");
  std::fs::write(&target, "sentinel-content\n").expect("write sentinel target");
  symlink(&target, &link).expect("create symlink");

  let err = FileExporter::new(FileExporterConfig::new(&link)).err().expect("FileExporter::new must reject symlink");
  assert_ne!(err.kind(), std::io::ErrorKind::NotFound, "unexpected error kind: {err}");
  assert_eq!(std::fs::read_to_string(&target).expect("read sentinel target"), "sentinel-content\n", "symlink target must not be modified");

  // Dangling symlink must also be rejected without creating its target.
  let missing_target = dir.join("missing.txt");
  let dangling = dir.join("dangling.log");
  symlink(&missing_target, &dangling).expect("create dangling symlink");
  assert!(FileExporter::new(FileExporterConfig::new(&dangling)).is_err(), "FileExporter::new must reject dangling symlink");
  assert!(!missing_target.exists(), "dangling symlink target must not be created");
}

#[cfg(unix)]
#[test]
fn file_exporter_rotation_rejects_symlink_swapped_before_rotation() {
  use std::os::unix::fs::symlink;

  let dir = TempDirGuard::new("nofollow-rotate-symlink");
  let log_path = dir.join("app.log");
  let target = dir.join("target.txt");
  std::fs::write(&target, "do-not-touch\n").expect("write sentinel target");

  let cfg = FileExporterConfig::new(&log_path).with_rotation(RotationPolicy::Size(16)).with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Pretty));
  let exporter = FileExporter::new(cfg).expect("create regular file exporter");

  let ts = 20_000 * 86_400_000;
  exporter.export(&sample_message(1, ts, "initial-record-exceeding-limit")).expect("initial export");
  exporter.flush();

  // Swap the regular log file with a symlink before the next rotation-triggering export.
  std::fs::remove_file(&log_path).expect("remove original log file");
  symlink(&target, &log_path).expect("place symlink at log path");

  exporter.export(&sample_message(2, ts + 1, "post-swap-record")).expect("enqueue post-swap record");
  exporter.flush();
  assert!(exporter.last_error().is_some(), "rotation must reject a symlink swapped into place");
  assert_eq!(std::fs::read_to_string(&target).expect("read sentinel target"), "do-not-touch\n", "symlink target must remain unmodified after rejected rotation");

  let rotated: Vec<_> = std::fs::read_dir(&dir).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.starts_with("app.log.")).collect();
  assert!(rotated.is_empty(), "symlink must not be renamed into a rotated archive, got {rotated:?}");
}

#[cfg(unix)]
#[test]
fn file_exporter_new_rejects_non_regular_files() {
  let dir = TempDirGuard::new("nofollow-non-regular");

  // 1. Directory path must be rejected.
  let subdir = dir.join("dir.log");
  std::fs::create_dir(&subdir).expect("create subdir");
  assert!(FileExporter::new(FileExporterConfig::new(&subdir)).is_err(), "FileExporter::new must reject a directory");

  // 2. Character device (/dev/null) must be rejected with InvalidInput via meta.is_file().
  let dev_null = std::path::Path::new("/dev/null");
  if dev_null.exists() {
    let err = FileExporter::new(FileExporterConfig::new(dev_null)).err().expect("FileExporter::new must reject /dev/null");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput, "expected InvalidInput for /dev/null, got {err}");
  }

  // 3. FIFO must be rejected immediately without blocking (O_NONBLOCK + is_file).
  let fifo = dir.join("pipe.log");
  let status = std::process::Command::new("mkfifo").arg(&fifo).status().expect("invoke mkfifo");
  assert!(status.success(), "mkfifo must succeed");
  assert!(FileExporter::new(FileExporterConfig::new(&fifo)).is_err(), "FileExporter::new must reject a FIFO without blocking");
}

#[cfg(unix)]
#[test]
fn file_exporter_rotation_recovers_after_external_removal_and_propagates_rename_errors() {
  let dir = TempDirGuard::new("nofollow-external-removal");
  let log_path = dir.join("recover.log");
  let cfg = FileExporterConfig::new(&log_path).with_rotation(RotationPolicy::Size(16)).with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Pretty));
  let exporter = FileExporter::new(cfg).expect("create file exporter");

  let day = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() / 86_400;
  let ts = day * 86_400_000;
  exporter.export(&sample_message(1, ts, "first-record-over-16-bytes")).expect("first export");
  exporter.flush();

  // Remove the active log file externally before rotation.
  std::fs::remove_file(&log_path).expect("remove log file externally");

  exporter.export(&sample_message(2, ts + 1, "recovered-after-removal")).expect("rotation must recover when active log was externally removed");
  exporter.flush();

  let meta = std::fs::symlink_metadata(&log_path).expect("stat recreated log");
  assert!(meta.is_file(), "recreated log path must be a regular file");
  let content = std::fs::read_to_string(&log_path).expect("read recreated log");
  assert!(content.contains("recovered-after-removal"), "recreated log must contain the post-rotation record, got {content:?}");

  // A directory occupying the next rotation target (seq 2) must be skipped cleanly to seq 3.
  let blocking_dir = dir.join(format!("recover.log.{day}.2"));
  std::fs::create_dir(&blocking_dir).expect("create blocking dir");
  std::fs::write(blocking_dir.join("keep"), "x").expect("populate blocking dir");

  exporter.export(&sample_message(3, ts + 2, "skip-dir-collision-record")).expect("enqueue record past dir collision");
  exporter.flush();
  assert!(exporter.last_error().is_none(), "directory collision must be skipped without error, got {:?}", exporter.last_error());
  assert!(blocking_dir.is_dir(), "existing directory must remain untouched");
  assert!(dir.join(format!("recover.log.{day}.3")).is_file(), "rotation must advance past directory collision to seq 3");

  // Unexpected fs::rename permission errors must still be recorded without advancing seq.
  use std::os::unix::fs::PermissionsExt as _;
  let ro = std::fs::Permissions::from_mode(0o555);
  let rw = std::fs::Permissions::from_mode(0o755);
  std::fs::set_permissions(&dir, ro).expect("make dir read-only");
  let write_blocked = std::fs::File::create(dir.join("perm-probe")).is_err();
  if write_blocked {
    exporter.export(&sample_message(4, ts + 3, "readonly-dir-rename-fail")).expect("enqueue record with read-only dir");
    exporter.flush();
    assert!(exporter.last_error().is_some(), "unexpected fs::rename error must be recorded");

    std::fs::set_permissions(&dir, rw).expect("restore dir permissions");
    let surfaced = exporter.export(&sample_message(5, ts + 4, "unblocked-rotation-record")).expect_err("latched rename error must surface on next enqueue");
    assert!(!surfaced.is_empty());
    exporter.flush();
    assert!(exporter.last_error().is_none(), "successful rotation must clear last_error");
    assert!(dir.join(format!("recover.log.{day}.4")).is_file(), "rotation sequence counter must not advance on failed rename; expected seq 4 archive");
  } else {
    std::fs::set_permissions(&dir, rw).expect("restore dir permissions");
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn file_exporter_same_day_restart_and_collision_avoidance() {
  let dir = TempDirGuard::new("restart");
  let log_path = dir.join("app.log");

  let day_ms: u64 = 86_400_000;
  let now_day = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() / 86_400;
  let make_msg = |sn: u64, text: &str| Message {
    sn,
    ts: now_day * day_ms + sn,
    name: Arc::from("svc"),
    kind: LoggerType::Info,
    level: LoggerLevel::Info.as_u8(),
    args: vec![text.into()],
    bindings: Arc::new(BTreeMap::new()),
  };

  // First process run: trigger one rotation creating app.log.{now_day}.1.
  {
    let cfg = FileExporterConfig::new(&log_path).with_rotation(RotationPolicy::Size(20));
    let exporter = FileExporter::new(cfg).expect("create initial exporter");
    exporter.export(&make_msg(1, "run1-first-record-payload")).unwrap();
    exporter.export(&make_msg(2, "run1-second-record-payload")).unwrap();
    exporter.flush();
  }
  let archive1 = dir.join(format!("app.log.{now_day}.1"));
  assert!(archive1.is_file(), "expected {archive1:?} after first rotation");
  let archive1_content = std::fs::read_to_string(&archive1).unwrap();
  assert!(archive1_content.contains("run1-first-record-payload"));

  // Restart on the same UTC day: next rotation must create .2 and preserve .1.
  let cfg = FileExporterConfig::new(&log_path).with_rotation(RotationPolicy::Size(20));
  let exporter = FileExporter::new(cfg).expect("reopen exporter on same day");
  exporter.export(&make_msg(3, "run2-first-record-payload")).unwrap();
  exporter.flush();

  let archive2 = dir.join(format!("app.log.{now_day}.2"));
  assert!(archive2.is_file(), "same-day restart must rotate to .2");
  assert_eq!(std::fs::read_to_string(&archive1).unwrap(), archive1_content, ".1 archive must not be overwritten");
  assert!(std::fs::read_to_string(&archive2).unwrap().contains("run1-second-record-payload"));

  // Pre-existing collision at .3 on disk must be skipped without overwriting, advancing to .4.
  let archive3 = dir.join(format!("app.log.{now_day}.3"));
  std::fs::write(&archive3, "external-preexisting-archive-3\n").unwrap();
  exporter.export(&make_msg(4, "run2-second-record-payload")).unwrap();
  exporter.flush();

  let archive4 = dir.join(format!("app.log.{now_day}.4"));
  assert_eq!(std::fs::read_to_string(&archive3).unwrap(), "external-preexisting-archive-3\n", "pre-existing .3 archive must not be overwritten");
  assert!(archive4.is_file(), "rotation must advance past collision to .4");
  assert!(std::fs::read_to_string(&archive4).unwrap().contains("run2-first-record-payload"));
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn file_exporter_midnight_rollover_stamps_prior_day_and_resets_sequence() {
  let dir = TempDirGuard::new("rollover");
  let log_path = dir.join("app.log");

  let day_ms: u64 = 86_400_000;
  let now_day = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() / 86_400;
  let next_day = now_day + 1;
  let day_after = now_day + 2;

  let make_msg = |sn: u64, day: u64, text: &str| Message {
    sn,
    ts: day * day_ms + sn,
    name: Arc::from("svc"),
    kind: LoggerType::Info,
    level: LoggerLevel::Info.as_u8(),
    args: vec![text.into()],
    bindings: Arc::new(BTreeMap::new()),
  };

  // Pre-seed an archive on day_after to verify rollover picks up existing max seq for the new day.
  let preseeded = dir.join(format!("app.log.{day_after}.5"));
  std::fs::write(&preseeded, "preseeded-day-after-5\n").unwrap();

  let cfg = FileExporterConfig::new(&log_path).with_rotation(RotationPolicy::DailyOrSize(24));
  let exporter = FileExporter::new(cfg).expect("create daily-or-size exporter");

  // Day 0: write two records -> size rotation produces .{now_day}.1, active holds day0-rec2.
  exporter.export(&make_msg(1, now_day, "day0-rec1-long-payload")).unwrap();
  exporter.export(&make_msg(2, now_day, "day0-rec2-long-payload")).unwrap();

  // Midnight rollover to next_day: active file must be stamped .{now_day}.2, NOT .{next_day}.*!
  exporter.export(&make_msg(3, next_day, "day1-rec1-long-payload")).unwrap();
  exporter.flush();
  assert!(dir.join(format!("app.log.{now_day}.2")).is_file(), "rollover must stamp prior day");
  assert!(std::fs::read_to_string(dir.join(format!("app.log.{now_day}.2"))).unwrap().contains("day0-rec2-long-payload"));
  assert!(!dir.join(format!("app.log.{next_day}.1")).exists(), "next_day must not have an archive yet");

  // Size rotation on next_day: sequence must have reset to 0, so this creates .{next_day}.1.
  exporter.export(&make_msg(4, next_day, "day1-rec2-long-payload")).unwrap();
  exporter.flush();
  assert!(dir.join(format!("app.log.{next_day}.1")).is_file(), "sequence must reset to 1 on new day");
  assert!(std::fs::read_to_string(dir.join(format!("app.log.{next_day}.1"))).unwrap().contains("day1-rec1-long-payload"));

  // Rollover to day_after (which already has .5 on disk): archives next_day to .2, then next rotation on day_after uses .6.
  exporter.export(&make_msg(5, day_after, "day2-rec1-long-payload")).unwrap();
  exporter.flush();
  assert!(dir.join(format!("app.log.{next_day}.2")).is_file());
  exporter.export(&make_msg(6, day_after, "day2-rec2-long-payload")).unwrap();
  exporter.flush();

  assert_eq!(std::fs::read_to_string(&preseeded).unwrap(), "preseeded-day-after-5\n");
  assert!(dir.join(format!("app.log.{day_after}.6")).is_file(), "rollover into day with existing .5 must advance to .6");
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn file_exporter_prune_rotated_preserves_unrelated_sibling_files() {
  let dir = TempDirGuard::new("prune-siblings");
  let log_path = dir.join("app.log");

  // Create unrelated sibling files sharing the `app.log.` prefix and malformed numeric-like names.
  let siblings = [
    ("app.log.lock", "lock-content"),
    ("app.log.bak", "bak-content"),
    ("app.log.meta", "meta-content"),
    ("app.log.old", "old-content"),
    ("app.log.100.1.bak", "trailing-ext"),
    ("app.log.+100.1", "plus-sign"),
    ("app.log.100.", "empty-seq"),
    ("app.log..1", "empty-day"),
  ];
  for (name, content) in siblings {
    std::fs::write(dir.join(name), content).unwrap();
  }

  let day_ms: u64 = 86_400_000;
  let now_day = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() / 86_400;
  let cfg = FileExporterConfig::new(&log_path).with_rotation(RotationPolicy::Size(20)).with_max_files(1);
  let exporter = FileExporter::new(cfg).expect("create exporter with max_files=1");

  for i in 0..4u64 {
    let msg = Message {
      sn: i + 1,
      ts: now_day * day_ms + i,
      name: Arc::from("app"),
      kind: LoggerType::Info,
      level: LoggerLevel::Info.as_u8(),
      args: vec![format!("prune-record-{i}-padding-payload").into()],
      bindings: Arc::new(BTreeMap::new()),
    };
    exporter.export(&msg).unwrap();
  }
  exporter.flush();

  // Only the single newest valid archive (.3) remains; older valid archives (.1, .2) are pruned.
  assert!(!dir.join(format!("app.log.{now_day}.1")).exists());
  assert!(!dir.join(format!("app.log.{now_day}.2")).exists());
  assert!(dir.join(format!("app.log.{now_day}.3")).is_file());

  // Every unrelated sibling file must remain completely untouched.
  for (name, content) in siblings {
    assert_eq!(std::fs::read_to_string(dir.join(name)).expect("sibling must remain intact"), content, "sibling {name} was altered or deleted");
  }
}

#[test]
fn typed_log_value_variants_conversions_json_pretty_and_postcard() {
  // as_str returns Some only for String.
  assert_eq!(LogValue::from("hello").as_str(), Some("hello"));
  assert_eq!(LogValue::from(-5i64).as_str(), None);
  assert_eq!(LogValue::from(5u64).as_str(), None);
  assert_eq!(LogValue::from(1.25f64).as_str(), None);
  assert_eq!(LogValue::from(true).as_str(), None);
  assert_eq!(LogValue::Null.as_str(), None);

  // From conversions for all integer, float, bool, and Option types.
  assert_eq!(LogValue::from(-1i8), LogValue::Int(-1));
  assert_eq!(LogValue::from(-2i16), LogValue::Int(-2));
  assert_eq!(LogValue::from(-3i32), LogValue::Int(-3));
  assert_eq!(LogValue::from(-4i64), LogValue::Int(-4));
  assert_eq!(LogValue::from(-5isize), LogValue::Int(-5));
  assert_eq!(LogValue::from(1u8), LogValue::Uint(1));
  assert_eq!(LogValue::from(2u16), LogValue::Uint(2));
  assert_eq!(LogValue::from(3u32), LogValue::Uint(3));
  assert_eq!(LogValue::from(4u64), LogValue::Uint(4));
  assert_eq!(LogValue::from(5usize), LogValue::Uint(5));
  assert_eq!(LogValue::from(1.5f32), LogValue::Float(1.5));
  assert_eq!(LogValue::from(2.5f64), LogValue::Float(2.5));
  assert_eq!(LogValue::from(false), LogValue::Bool(false));
  assert_eq!(LogValue::from(Some(42i32)), LogValue::Int(42));
  assert_eq!(LogValue::from(None::<i32>), LogValue::Null);

  // Display formatting.
  assert_eq!(LogValue::from("abc").to_string(), "abc");
  assert_eq!(LogValue::Int(-42).to_string(), "-42");
  assert_eq!(LogValue::Uint(99).to_string(), "99");
  assert_eq!(LogValue::Float(3.5).to_string(), "3.5");
  assert_eq!(LogValue::Bool(true).to_string(), "true");
  assert_eq!(LogValue::Null.to_string(), "null");

  let msg = Message {
    sn: 10,
    ts: 9999,
    name: Arc::from("api"),
    kind: LoggerType::Info,
    level: LoggerLevel::Info.as_u8(),
    args: vec!["status".into(), LogValue::from(200u16), LogValue::from(true), LogValue::Null],
    bindings: Arc::new(BTreeMap::from([
      ("active".to_owned(), LogValue::from(true)),
      ("count".to_owned(), LogValue::from(42u64)),
      ("delta".to_owned(), LogValue::from(-7i64)),
      ("empty".to_owned(), LogValue::Null),
      ("inf".to_owned(), LogValue::Float(f64::INFINITY)),
      ("nan".to_owned(), LogValue::Float(f64::NAN)),
      ("neg_inf".to_owned(), LogValue::Float(f64::NEG_INFINITY)),
      ("note".to_owned(), LogValue::from("ok\nline2")),
      ("ratio".to_owned(), LogValue::from(0.75f64)),
    ])),
  };

  // Native JSON output with non-finite floats mapped to null.
  let json_line = render_json(&msg);
  let parsed: serde_json::Value = serde_json::from_str(&json_line).expect("valid JSON even with non-finite floats");
  assert_eq!(parsed["msg"], "status 200 true null");
  assert_eq!(parsed["active"], serde_json::json!(true));
  assert_eq!(parsed["count"], serde_json::json!(42));
  assert_eq!(parsed["delta"], serde_json::json!(-7));
  assert_eq!(parsed["ratio"], serde_json::json!(0.75));
  assert!(parsed["empty"].is_null());
  assert!(parsed["nan"].is_null());
  assert!(parsed["inf"].is_null());
  assert!(parsed["neg_inf"].is_null());
  assert_eq!(parsed["note"], serde_json::json!("ok\nline2"));

  // Pretty rendering sanitizes String while formatting scalars via Display.
  let pretty = render_pretty(&msg);
  assert!(pretty.contains("[I] api status 200 true null"));
  assert!(pretty.contains("active=true"));
  assert!(pretty.contains("count=42"));
  assert!(pretty.contains("delta=-7"));
  assert!(pretty.contains("empty=null"));
  assert!(pretty.contains("note=ok\\nline2"));
  assert!(pretty.contains("ratio=0.75"));

  // Postcard binary round-trip for all finite variants.
  let finite_msg = Message {
    bindings: Arc::new(BTreeMap::from([
      ("b".to_owned(), LogValue::Bool(false)),
      ("f".to_owned(), LogValue::Float(3.25)),
      ("i".to_owned(), LogValue::Int(i64::MIN)),
      ("n".to_owned(), LogValue::Null),
      ("s".to_owned(), LogValue::String("text".to_owned())),
      ("u".to_owned(), LogValue::Uint(u64::MAX)),
    ])),
    ..msg.clone()
  };
  let encoded = finite_msg.to_postcard().expect("encode finite typed message");
  let decoded = Message::from_postcard(&encoded).expect("decode finite typed message");
  assert_eq!(decoded, finite_msg);

  // Postcard round-trip preserves NaN/Infinity variants too.
  let encoded_non_finite = msg.to_postcard().expect("encode non-finite typed message");
  let decoded_non_finite = Message::from_postcard(&encoded_non_finite).expect("decode non-finite typed message");
  assert!(matches!(decoded_non_finite.bindings.get("nan"), Some(LogValue::Float(v)) if v.is_nan()));
  assert!(matches!(decoded_non_finite.bindings.get("inf"), Some(LogValue::Float(v)) if v.is_infinite() && v.is_sign_positive()));
  assert!(matches!(decoded_non_finite.bindings.get("neg_inf"), Some(LogValue::Float(v)) if v.is_infinite() && v.is_sign_negative()));
}

#[test]
fn logger_per_event_fields_override_and_lazy_filter_short_circuit() {
  struct CountingFields {
    calls: Arc<std::sync::atomic::AtomicUsize>,
    items: std::vec::IntoIter<(&'static str, LogValue)>,
  }
  impl Iterator for CountingFields {
    type Item = (&'static str, LogValue);
    fn next(&mut self) -> Option<Self::Item> {
      self.calls.fetch_add(1, Ordering::Relaxed);
      self.items.next()
    }
  }

  let svc = LoggerService::new();
  if let Some(cid) = svc.console_exporter_id() {
    svc.remove_exporter(cid);
  }
  svc.refresh_env_log_filter_from(|k| (k == "CORDIS_LOG_LEVEL").then(|| "trace".to_owned()));

  let logger = svc.logger("http").child([("env".to_owned(), LogValue::from("prod")), ("req_id".to_owned(), LogValue::from("base-1"))]);

  // All per-event *_fields methods work and override persistent keys without mutating Logger.
  logger.error_fields(vec!["err".into()], [("code", LogValue::from(500u16)), ("req_id", LogValue::from("override-err"))]);
  logger.warn_fields(vec!["wrn".into()], [("retry", LogValue::from(true))]);
  logger.info_fields(vec!["inf".into()], [("latency_ms", LogValue::from(12.5f64))]);
  logger.debug_fields(vec!["dbg".into()], [("offset", LogValue::from(-3i32))]);
  logger.trace_fields(vec!["trc".into()], [("opt", LogValue::from(None::<&str>))]);
  logger.log_with_fields(LoggerType::Info, LoggerLevel::Info.as_u8(), vec!["custom".into()], [("k".to_owned(), LogValue::from("v"))]);
  logger.info(vec!["after".into()]);

  let snap = svc.buffer_snapshot();
  assert_eq!(snap.len(), 7);
  assert_eq!(snap[0].kind, LoggerType::Error);
  assert_eq!(snap[0].bindings.get("env"), Some(&LogValue::from("prod")));
  assert_eq!(snap[0].bindings.get("req_id"), Some(&LogValue::from("override-err")));
  assert_eq!(snap[0].bindings.get("code"), Some(&LogValue::Uint(500)));

  assert_eq!(snap[1].kind, LoggerType::Warn);
  assert_eq!(snap[1].bindings.get("retry"), Some(&LogValue::Bool(true)));
  assert_eq!(snap[1].bindings.get("req_id"), Some(&LogValue::from("base-1")));

  assert_eq!(snap[2].kind, LoggerType::Info);
  assert_eq!(snap[2].bindings.get("latency_ms"), Some(&LogValue::Float(12.5)));

  assert_eq!(snap[3].kind, LoggerType::Debug);
  assert_eq!(snap[3].bindings.get("offset"), Some(&LogValue::Int(-3)));

  assert_eq!(snap[4].kind, LoggerType::Trace);
  assert_eq!(snap[4].bindings.get("opt"), Some(&LogValue::Null));

  assert_eq!(snap[5].bindings.get("k"), Some(&LogValue::from("v")));

  // Logger's own persistent bindings were never mutated.
  assert_eq!(snap[6].bindings.get("req_id"), Some(&LogValue::from("base-1")));
  assert!(!snap[6].bindings.contains_key("code"));

  // Level-filtering short-circuit: filtered-out events must NOT iterate fields or advance sn.
  svc.set_buffer_size(0);
  let rec = Arc::new(RecordingExporter::new(ExporterConfig::new().with_default_level(LoggerLevel::Error.as_u8())));
  svc.register_exporter(rec.clone());

  let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
  let before_sn = svc.sequence_number();
  logger.debug_fields(vec!["filtered".into()], CountingFields { calls: Arc::clone(&calls), items: vec![("k", LogValue::Int(1))].into_iter() });
  logger.trace_fields(vec!["filtered".into()], CountingFields { calls: Arc::clone(&calls), items: vec![("k", LogValue::Int(2))].into_iter() });
  assert_eq!(svc.sequence_number(), before_sn, "filtered events must not advance sn");
  assert_eq!(calls.load(Ordering::Relaxed), 0, "filtered events must not consume per-event fields iterator");
  assert!(rec.records.lock().unwrap().is_empty());

  // Passing level consumes the iterator once.
  logger.error_fields(vec!["passed".into()], CountingFields { calls: Arc::clone(&calls), items: vec![("k", LogValue::Int(3))].into_iter() });
  assert_eq!(svc.sequence_number(), before_sn + 1);
  assert!(calls.load(Ordering::Relaxed) > 0);
  assert_eq!(rec.records.lock().unwrap().len(), 1);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn console_exporter_non_blocking_backpressure_and_drop_recovery() {
  use std::sync::Condvar;
  use std::time::{Duration, Instant};

  struct GatedWriter {
    started: Arc<(Mutex<bool>, Condvar)>,
    gate: Arc<(Mutex<bool>, Condvar)>,
    output: Arc<Mutex<Vec<u8>>>,
  }
  impl std::io::Write for GatedWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
      {
        let mut s = self.started.0.lock().unwrap();
        *s = true;
        self.started.1.notify_all();
      }
      {
        let mut open = self.gate.0.lock().unwrap();
        while !*open {
          open = self.gate.1.wait(open).unwrap();
        }
      }
      self.output.lock().unwrap().extend_from_slice(buf);
      Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
      Ok(())
    }
  }

  let started = Arc::new((Mutex::new(false), Condvar::new()));
  let gate = Arc::new((Mutex::new(false), Condvar::new()));
  let output = Arc::new(Mutex::new(Vec::<u8>::new()));
  let writer = GatedWriter { started: Arc::clone(&started), gate: Arc::clone(&gate), output: Arc::clone(&output) };

  // Capacity = 4; Warn forces immediate flush so record #1 enters GatedWriter::write and blocks the worker.
  let exporter = ConsoleExporter::with_writer_and_capacity(ExporterConfig::new().with_format(OutputFormat::Json), writer, 4);
  let make_warn = |sn: u64| Message {
    sn,
    ts: 1_700_000_000_000 + sn,
    name: Arc::from("app"),
    kind: LoggerType::Warn,
    level: LoggerLevel::Warn.as_u8(),
    args: vec![format!("rec-{sn}").into()],
    bindings: Arc::new(BTreeMap::new()),
  };

  exporter.export(&make_warn(1)).expect("enqueue first record");
  {
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut s = started.0.lock().unwrap();
    while !*s {
      let rem = deadline.saturating_duration_since(Instant::now());
      assert!(!rem.is_zero(), "worker did not enter write");
      let (g, _) = started.1.wait_timeout(s, rem).unwrap();
      s = g;
    }
  }

  // While the worker is blocked in write(), enqueueing 20 records must return immediately and drop overflow.
  let start = Instant::now();
  for sn in 2..=21 {
    exporter.export(&make_warn(sn)).expect("non-blocking enqueue");
  }
  assert!(start.elapsed() < Duration::from_millis(250), "export() must not block on slow writer");
  assert_eq!(exporter.dropped_count(), 16, "4 queued + 16 dropped out of 20");

  // Unblock the writer and flush to drain queued records and the drop recovery report.
  {
    let mut open = gate.0.lock().unwrap();
    *open = true;
    gate.1.notify_all();
  }
  exporter.flush();
  exporter.export(&make_warn(22)).expect("enqueue recovery record");
  exporter.flush();

  let written = String::from_utf8(output.lock().unwrap().clone()).unwrap();
  let parsed: Vec<serde_json::Value> = written.lines().map(|l| serde_json::from_str(l).expect("valid JSON line")).collect();
  assert!(
    parsed.iter().any(|v| v["name"] == "logger" && v["type"] == "warn" && v["dropped"] == 16 && v["msg"].as_str().is_some_and(|m| m.contains("16"))),
    "expected drop recovery report in output, got: {written}"
  );
  assert!(parsed.iter().any(|v| v["msg"] == "rec-22"), "expected post-recovery record in output");
}

#[cfg(unix)]
#[test]
fn file_exporter_prune_rotated_skips_symlinks_without_modifying_target() {
  use std::os::unix::fs::symlink;

  let dir = TempDirGuard::new("nofollow-prune-symlink");
  let log_path = dir.join("app.log");
  let target = dir.join("sentinel.txt");
  std::fs::write(&target, "do-not-delete\n").expect("write sentinel");

  let day_ms: u64 = 86_400_000;
  let now_day = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() / 86_400;

  // Place an older symlink matching the rotated archive naming pattern and an older regular archive.
  let symlink_archive = dir.join(format!("app.log.{now_day}.1"));
  let regular_old = dir.join(format!("app.log.{now_day}.2"));
  symlink(&target, &symlink_archive).expect("create rotated archive symlink");
  std::fs::write(&regular_old, "old-regular-archive\n").expect("write old regular archive");

  let cfg = FileExporterConfig::new(&log_path).with_rotation(RotationPolicy::Size(20)).with_max_files(1);
  let exporter = FileExporter::new(cfg).expect("create file exporter");

  for i in 0..3u64 {
    exporter.export(&sample_message(i + 1, now_day * day_ms + i, &format!("prune-symlink-payload-{i}"))).expect("enqueue");
  }
  exporter.flush();

  // Symlink archive and its target must remain completely intact; older regular archive must be pruned.
  assert!(std::fs::symlink_metadata(&symlink_archive).expect("symlink archive must remain").file_type().is_symlink());
  assert_eq!(std::fs::read_to_string(&target).expect("read sentinel"), "do-not-delete\n");
  assert!(!regular_old.exists(), "older regular archive must be pruned");
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn logger_service_flush_drains_console_and_rotating_file_exporters() {
  struct SharedBuf(Arc<Mutex<Vec<u8>>>);
  impl std::io::Write for SharedBuf {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
      self.0.lock().unwrap().extend_from_slice(buf);
      Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
      Ok(())
    }
  }

  let dir = TempDirGuard::new("svc-flush");
  let log_path = dir.join("svc.log");

  let console_buf = Arc::new(Mutex::new(Vec::<u8>::new()));
  let svc = LoggerService::new();
  if let Some(cid) = svc.console_exporter_id() {
    svc.remove_exporter(cid);
  }
  svc.refresh_env_log_filter_from(|_| None);
  svc.register_exporter(Arc::new(ConsoleExporter::with_writer(ExporterConfig::new().with_format(OutputFormat::Json), SharedBuf(Arc::clone(&console_buf)))));
  svc.register_exporter(Arc::new(
    FileExporter::new(FileExporterConfig::new(&log_path).with_rotation(RotationPolicy::Size(120)).with_max_files(16).with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Json)))
      .expect("create rotating file exporter"),
  ));

  let logger = svc.logger("svc:drain");
  for i in 0..10u64 {
    logger.info(vec![format!("drain-event-{i:02}").into()]);
  }
  svc.flush();

  let console_text = String::from_utf8(console_buf.lock().unwrap().clone()).unwrap();
  assert_eq!(console_text.lines().count(), 10, "all 10 records must drain to console writer on flush()");

  let mut file_lines = Vec::new();
  for entry in std::fs::read_dir(&dir).unwrap().flatten() {
    let content = std::fs::read_to_string(entry.path()).unwrap();
    file_lines.extend(content.lines().map(str::to_owned));
  }
  assert_eq!(file_lines.len(), 10, "all 10 records must drain across active + rotated log files on flush()");
  for i in 0..10u64 {
    let needle = format!("drain-event-{i:02}");
    assert!(console_text.contains(&needle), "console missing {needle}");
    assert!(file_lines.iter().any(|l| l.contains(&needle)), "files missing {needle}");
  }
}

#[test]
fn render_json_parity_and_exporter_config_hashmap_levels() {
  // Verify ExporterConfig::levels is HashMap<String, u8> with O(1) prefix lookups.
  let filter = LogLevelFilter::parse_strict("warn,net=debug,net:http=trace").expect("parse filter");
  let cfg = ExporterConfig::new().with_level_filter(&filter);
  let levels: &std::collections::HashMap<String, u8> = cfg.levels.as_ref().expect("levels populated");
  assert_eq!(levels.get("net"), Some(&LoggerLevel::Debug.as_u8()));
  assert_eq!(levels.get("net:http"), Some(&LoggerLevel::Trace.as_u8()));
  assert_eq!(cfg.effective_level("net:http:req", None), LoggerLevel::Trace.as_u8());
  assert_eq!(cfg.effective_level("net:tcp", None), LoggerLevel::Debug.as_u8());
  assert_eq!(cfg.effective_level("other", None), LoggerLevel::Warn.as_u8());

  // Empty args.
  let empty_msg = Message { sn: 1, ts: 100, name: Arc::from("svc"), kind: LoggerType::Info, level: 2, args: vec![], bindings: Arc::new(BTreeMap::new()) };
  assert_eq!(render_json(&empty_msg), r#"{"sn":1,"ts":100,"type":"info","level":2,"name":"svc","msg":""}"#);

  // Single string arg (fast path).
  let single_msg = Message { args: vec!["hello \"world\"".into()], ..empty_msg.clone() };
  assert_eq!(render_json(&single_msg), r#"{"sn":1,"ts":100,"type":"info","level":2,"name":"svc","msg":"hello \"world\""}"#);

  // Multi-arg mixed LogValues + sorted bindings + non-finite floats.
  let multi_msg = Message {
    sn: 7,
    ts: 200,
    name: Arc::from("api"),
    kind: LoggerType::Warn,
    level: 1,
    args: vec!["code".into(), LogValue::Uint(503), LogValue::Bool(false), LogValue::Null],
    bindings: Arc::new(BTreeMap::from([("a".to_owned(), LogValue::Int(-3)), ("b".to_owned(), LogValue::Float(f64::NAN)), ("c".to_owned(), LogValue::String("ok".into()))])),
  };
  assert_eq!(render_json(&multi_msg), r#"{"sn":7,"ts":200,"type":"warn","level":1,"name":"api","msg":"code 503 false null","a":-3,"b":null,"c":"ok"}"#);
}

#[test]
fn render_json_filters_reserved_top_level_keys_without_duplicates() {
  struct UniqueKeyObject(Vec<(String, serde_json::Value)>);
  impl<'de> serde::Deserialize<'de> for UniqueKeyObject {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
      struct ObjVisitor;
      impl<'de> serde::de::Visitor<'de> for ObjVisitor {
        type Value = UniqueKeyObject;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
          f.write_str("a JSON object with unique keys")
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
          let mut entries: Vec<(String, serde_json::Value)> = Vec::new();
          while let Some((k, v)) = map.next_entry::<String, serde_json::Value>()? {
            if entries.iter().any(|(existing, _)| existing == &k) {
              return Err(serde::de::Error::custom(format!("duplicate JSON key: {k}")));
            }
            entries.push((k, v));
          }
          Ok(UniqueKeyObject(entries))
        }
      }
      deserializer.deserialize_map(ObjVisitor)
    }
  }

  let msg = Message {
    sn: 42,
    ts: 1_700_000_000_000,
    name: Arc::from("auth"),
    kind: LoggerType::Warn,
    level: LoggerLevel::Warn.as_u8(),
    args: vec!["login failed".into()],
    bindings: Arc::new(BTreeMap::from([
      ("env".to_owned(), LogValue::from("prod")),
      ("level".to_owned(), LogValue::Uint(0)),
      ("msg".to_owned(), LogValue::from("spoofed-msg")),
      ("name".to_owned(), LogValue::from("spoofed-name")),
      ("req_id".to_owned(), LogValue::from("req-99")),
      ("sn".to_owned(), LogValue::Uint(999_999)),
      ("ts".to_owned(), LogValue::Uint(1)),
      ("type".to_owned(), LogValue::from("error")),
    ])),
  };

  let json_line = render_json(&msg);
  let unique: UniqueKeyObject = serde_json::from_str(&json_line).expect("JSON must not contain duplicate keys");
  assert_eq!(unique.0.len(), 8, "6 reserved top-level keys + 2 non-reserved bindings, got: {json_line}");
  let parsed: serde_json::Value = serde_json::from_str(&json_line).expect("valid JSON");
  assert_eq!(parsed["sn"], 42);
  assert_eq!(parsed["ts"], 1_700_000_000_000u64);
  assert_eq!(parsed["type"], "warn");
  assert_eq!(parsed["level"], 1);
  assert_eq!(parsed["name"], "auth");
  assert_eq!(parsed["msg"], "login failed");
  assert_eq!(parsed["env"], "prod");
  assert_eq!(parsed["req_id"], "req-99");

  // Reserved keys remain intact in Message.bindings for render_pretty and postcard.
  let pretty = render_pretty(&msg);
  assert!(pretty.contains("msg=spoofed-msg"));
  assert!(pretty.contains("sn=999999"));
  let encoded = msg.to_postcard().expect("encode postcard");
  let decoded = Message::from_postcard(&encoded).expect("decode postcard");
  assert_eq!(decoded, msg);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn concurrent_exporter_failure_suppression_atomic_no_duplicates_or_regression() {
  use std::sync::{Barrier, mpsc};

  // Part 1: Concurrent threads failing simultaneously across multiple outage/recovery cycles
  // must emit exactly one failure report per outage.
  struct BarrierFlakyExporter {
    fail: AtomicBool,
    barrier: Mutex<Option<Arc<Barrier>>>,
  }
  impl Exporter for BarrierFlakyExporter {
    fn config(&self) -> ExporterConfig {
      ExporterConfig::new().with_default_level(LoggerLevel::Debug.as_u8())
    }
    fn export(&self, message: &Message) -> Result<(), String> {
      if message.name.as_ref() != "logger" {
        let maybe_barrier = self.barrier.lock().unwrap().clone();
        if let Some(b) = maybe_barrier {
          b.wait();
        }
      }
      if self.fail.load(Ordering::Acquire) {
        return Err("concurrent sink failure".to_owned());
      }
      Ok(())
    }
  }

  let svc = LoggerService::new();
  if let Some(cid) = svc.console_exporter_id() {
    svc.remove_exporter(cid);
  }
  svc.refresh_env_log_filter_from(|_| None);

  let observer = Arc::new(RecordingExporter::new(ExporterConfig::new().with_default_level(LoggerLevel::Debug.as_u8())));
  let flaky = Arc::new(BarrierFlakyExporter { fail: AtomicBool::new(true), barrier: Mutex::new(None) });
  svc.register_exporter(observer.clone());
  svc.register_exporter(flaky.clone());

  let threads = 8usize;
  let rounds = 15usize;
  for round in 1..=rounds {
    flaky.fail.store(true, Ordering::Release);
    *flaky.barrier.lock().unwrap() = Some(Arc::new(Barrier::new(threads)));

    let mut handles = Vec::with_capacity(threads);
    for t in 0..threads {
      let svc = svc.clone();
      handles.push(std::thread::spawn(move || {
        svc.logger(format!("worker-{t}")).info(vec![format!("round-{round}-t-{t}").into()]);
      }));
    }
    for h in handles {
      h.join().unwrap();
    }

    let report_count = observer.records.lock().unwrap().iter().filter(|m| m.name.as_ref() == "logger" && m.kind == LoggerType::Error).count();
    assert_eq!(report_count, round, "round {round}: concurrent failures must emit exactly one report per outage");

    // Recover with a single successful export before the next outage round.
    *flaky.barrier.lock().unwrap() = None;
    flaky.fail.store(false, Ordering::Release);
    svc.logger("recovery").info(vec![format!("ok-{round}").into()]);
  }

  // Part 2: Out-of-order delayed failure with lower sn must not duplicate reports or regress e.err.
  struct StagedExporter {
    gate_msg: &'static str,
    entered_tx: Mutex<Option<mpsc::Sender<()>>>,
    release_rx: Mutex<Option<mpsc::Receiver<()>>>,
    fail: AtomicBool,
  }
  impl Exporter for StagedExporter {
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
        return Err("delayed stale failure".to_owned());
      }
      if self.fail.load(Ordering::Acquire) {
        return Err("immediate failure".to_owned());
      }
      Ok(())
    }
  }

  let svc2 = LoggerService::new();
  if let Some(cid) = svc2.console_exporter_id() {
    svc2.remove_exporter(cid);
  }
  svc2.refresh_env_log_filter_from(|_| None);

  let (entered_tx, entered_rx) = mpsc::channel();
  let (release_tx, release_rx) = mpsc::channel();
  let observer2 = Arc::new(RecordingExporter::new(ExporterConfig::new().with_default_level(LoggerLevel::Debug.as_u8())));
  let staged = Arc::new(StagedExporter { gate_msg: "slow-fail", entered_tx: Mutex::new(Some(entered_tx)), release_rx: Mutex::new(Some(release_rx)), fail: AtomicBool::new(true) });
  svc2.register_exporter(observer2.clone());
  svc2.register_exporter(staged.clone());

  // Thread A acquires sn=1 and blocks inside export() before failing.
  let svc_a = svc2.clone();
  let handle_a = std::thread::spawn(move || {
    svc_a.logger("worker").info(vec!["slow-fail".into()]);
  });
  entered_rx.recv().expect("thread A must enter export()");

  // Main thread acquires sn=2, fails immediately -> sets e.err = 2 and emits 1 report.
  svc2.logger("worker").info(vec!["fast-fail".into()]);
  let reports_mid = observer2.records.lock().unwrap().iter().filter(|m| m.name.as_ref() == "logger" && m.kind == LoggerType::Error).count();
  assert_eq!(reports_mid, 1);

  // Release thread A (sn=1) to return Err: must NOT duplicate the report or regress e.err from 2 to 1.
  release_tx.send(()).unwrap();
  handle_a.join().unwrap();
  let reports_after_stale = observer2.records.lock().unwrap().iter().filter(|m| m.name.as_ref() == "logger" && m.kind == LoggerType::Error).count();
  assert_eq!(reports_after_stale, 1, "delayed lower-sn failure must not emit duplicate report");

  // Recover with sn=4 (sn=3 was the error report), then fail on sn=5 -> emits exactly 1 new report.
  staged.fail.store(false, Ordering::Release);
  svc2.logger("worker").info(vec!["recovered".into()]);
  staged.fail.store(true, Ordering::Release);
  svc2.logger("worker").info(vec!["post-recovery-fail".into()]);
  let reports_final = observer2.records.lock().unwrap().iter().filter(|m| m.name.as_ref() == "logger" && m.kind == LoggerType::Error).count();
  assert_eq!(reports_final, 2, "failure after recovery must emit exactly one new report");
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn file_exporter_restart_continuity_and_sibling_preservation_edge_cases() {
  let dir = TempDirGuard::new("hardening");
  let log_path = dir.join("app.log");

  // Extra malformed sibling names including trailing segments, negative signs, and u64 overflow.
  let siblings =
    [("app.log.2026.1.tmp", "tmp-sibling"), ("app.log.-1.2", "neg-day-sibling"), ("app.log.2026.-2", "neg-seq-sibling"), ("app.log.99999999999999999999999999999.1", "overflow-day-sibling")];
  for (name, content) in siblings {
    std::fs::write(dir.join(name), content).unwrap();
  }

  let day_ms: u64 = 86_400_000;
  let now_day = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() / 86_400;
  let make_msg = |sn: u64, text: &str| Message {
    sn,
    ts: now_day * day_ms + sn,
    name: Arc::from("svc"),
    kind: LoggerType::Info,
    level: LoggerLevel::Info.as_u8(),
    args: vec![text.into()],
    bindings: Arc::new(BTreeMap::new()),
  };

  // Run 1: create .1 and .2 with max_files(2).
  {
    let cfg = FileExporterConfig::new(&log_path).with_rotation(RotationPolicy::Size(20)).with_max_files(2);
    let exporter = FileExporter::new(cfg).expect("create run1 exporter");
    exporter.export(&make_msg(1, "run1-rec1-padding-payload")).unwrap();
    exporter.export(&make_msg(2, "run1-rec2-padding-payload")).unwrap();
    exporter.export(&make_msg(3, "run1-rec3-padding-payload")).unwrap();
    exporter.flush();
  }
  assert!(dir.join(format!("app.log.{now_day}.1")).is_file());
  assert!(dir.join(format!("app.log.{now_day}.2")).is_file());

  // Run 2 (same-day restart with max_files=2): rotates active log to .3, prunes .1, preserves .2 & .3 and all siblings.
  {
    let cfg = FileExporterConfig::new(&log_path).with_rotation(RotationPolicy::Size(20)).with_max_files(2);
    let exporter = FileExporter::new(cfg).expect("create run2 exporter");
    exporter.export(&make_msg(4, "run2-rec1-padding-payload")).unwrap();
    exporter.flush();
  }
  assert!(!dir.join(format!("app.log.{now_day}.1")).exists(), ".1 should be pruned by max_files(2)");
  assert!(dir.join(format!("app.log.{now_day}.2")).is_file(), ".2 must be preserved across restart");
  assert!(dir.join(format!("app.log.{now_day}.3")).is_file(), "restart must advance sequence to .3");
  for (name, content) in siblings {
    assert_eq!(std::fs::read_to_string(dir.join(name)).expect("sibling must remain intact"), content, "sibling {name} was altered or deleted");
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn temp_dir_guard_cleans_up_on_drop_and_panic() {
  let normal_path = {
    let dir = TempDirGuard::new("guard-drop");
    let file = dir.join("probe.txt");
    std::fs::write(&file, "ok").unwrap();
    assert!(file.is_file());
    dir.to_path_buf()
  };
  assert!(!normal_path.exists(), "TempDirGuard must remove directory on normal drop");

  let panic_path = Arc::new(Mutex::new(None));
  let panic_path_ref = Arc::clone(&panic_path);
  let res = std::panic::catch_unwind(move || {
    let dir = TempDirGuard::new("guard-panic");
    std::fs::write(dir.join("probe.txt"), "panic").unwrap();
    *panic_path_ref.lock().unwrap() = Some(dir.to_path_buf());
    panic!("simulated test failure");
  });
  assert!(res.is_err());
  let created = panic_path.lock().unwrap().clone().expect("path recorded before panic");
  assert!(!created.exists(), "TempDirGuard must remove directory on panic unwind");
}

#[test]
fn level_cache_invalidation_across_all_mutators_and_arc_sharing() {
  let svc = LoggerService::new();
  if let Some(cid) = svc.console_exporter_id() {
    svc.remove_exporter(cid);
  }
  svc.refresh_env_log_filter_from(|_| None);

  let mut logger = svc.logger("svc:cache").child([("env".to_owned(), LogValue::from("prod"))]);

  // Prime cache with no exporters and positive buffer_cap (default Info).
  assert!(logger.is_enabled(LoggerLevel::Info.as_u8()));
  assert!(!logger.is_enabled(LoggerLevel::Debug.as_u8()));

  // 1. set_buffer_size transition: >0 -> 0 -> >0 invalidates cached level.
  svc.set_buffer_size(0);
  assert!(!logger.is_enabled(LoggerLevel::Error.as_u8()));
  let sn_before = svc.sequence_number();
  logger.error(vec!["suppressed-zero-buf".into()]);
  assert_eq!(svc.sequence_number(), sn_before);

  svc.set_buffer_size(16);
  assert!(logger.is_enabled(LoggerLevel::Info.as_u8()));
  assert!(!logger.is_enabled(LoggerLevel::Debug.as_u8()));

  // 2. register_exporter / remove_exporter invalidates cached level.
  let trace_rec = Arc::new(RecordingExporter::new(ExporterConfig::new().with_default_level(LoggerLevel::Trace.as_u8())));
  let trace_id = svc.register_exporter(trace_rec.clone());
  assert!(logger.is_enabled(LoggerLevel::Trace.as_u8()));
  logger.trace(vec!["accepted-trace".into()]);
  assert_eq!(trace_rec.records.lock().unwrap().len(), 1);

  // Verify Arc pointer sharing for name and bindings when no per-call extra_fields exist.
  logger.trace(vec!["accepted-trace-2".into()]);
  {
    let records = trace_rec.records.lock().unwrap();
    assert_eq!(records.len(), 2);
    assert!(Arc::ptr_eq(&records[0].name, &records[1].name), "consecutive Message.name must share Arc<str>");
    assert!(Arc::ptr_eq(&records[0].bindings, &logger.bindings), "Message.bindings must share Arc with Logger.bindings when no extra_fields");
    assert!(Arc::ptr_eq(&records[0].bindings, &records[1].bindings));
  }
  logger.trace_fields(vec!["with-extra".into()], [("req", LogValue::from("r-1"))]);
  {
    let records = trace_rec.records.lock().unwrap();
    assert_eq!(records.len(), 3);
    assert!(Arc::ptr_eq(&records[2].name, &records[0].name));
    assert!(!Arc::ptr_eq(&records[2].bindings, &logger.bindings));
    assert_eq!(records[2].bindings.get("req"), Some(&LogValue::from("r-1")));
    assert_eq!(records[2].bindings.get("env"), Some(&LogValue::from("prod")));
  }

  // Direct public field mutation `logger.name = ...` (used by cordis-cli) must not hit stale cache or stale name.
  {
    let mut renamed = logger.clone();
    renamed.name = "renamed:plugin".to_owned();
    renamed.trace(vec!["renamed-msg".into()]);
    let records = trace_rec.records.lock().unwrap();
    assert_eq!(records.last().unwrap().name.as_ref(), "renamed:plugin");
  }

  assert!(svc.remove_exporter(trace_id));
  assert!(!logger.is_enabled(LoggerLevel::Trace.as_u8()));
  assert!(logger.is_enabled(LoggerLevel::Info.as_u8()));

  // 3. refresh_env_log_filter_from invalidates cached level.
  svc.refresh_env_log_filter_from(|k| (k == "CORDIS_LOG_LEVEL").then(|| "svc=debug".to_owned()));
  assert!(logger.is_enabled(LoggerLevel::Debug.as_u8()));
  assert!(!logger.is_enabled(LoggerLevel::Trace.as_u8()));

  svc.refresh_env_log_filter_from(|k| (k == "CORDIS_LOG_LEVEL").then(|| "off".to_owned()));
  assert!(!logger.is_enabled(LoggerLevel::Error.as_u8()));

  svc.refresh_env_log_filter_from(|_| None);
  assert!(logger.is_enabled(LoggerLevel::Info.as_u8()));

  // 4. Direct public field mutation `logger.level = ...` invalidates cached level immediately.
  logger.level = Some(LoggerLevel::Trace.as_u8());
  assert!(logger.is_enabled(LoggerLevel::Trace.as_u8()));
  logger.level = Some(LoggerLevel::Error.as_u8());
  assert!(logger.is_enabled(LoggerLevel::Error.as_u8()));
  assert!(!logger.is_enabled(LoggerLevel::Warn.as_u8()));
  logger.level = Some(LoggerLevel::Off.as_u8());
  assert!(!logger.is_enabled(LoggerLevel::Error.as_u8()));
  logger.level = None;
  assert!(logger.is_enabled(LoggerLevel::Info.as_u8()));
  assert!(!logger.is_enabled(LoggerLevel::Debug.as_u8()));
}

#[test]
fn sharded_ring_buffer_ordering_capacities_and_concurrency() {
  let svc = LoggerService::new();
  if let Some(cid) = svc.console_exporter_id() {
    svc.remove_exporter(cid);
  }
  svc.refresh_env_log_filter_from(|_| None);
  let logger = svc.logger("ring");

  for cap in [1usize, 3, 7, 8, 9, 20] {
    svc.set_buffer_size(0);
    assert!(svc.buffer_snapshot().is_empty());
    svc.set_buffer_size(cap);
    let total = cap + 15;
    for i in 0..total {
      logger.info(vec![LogValue::Uint(i as u64)]);
    }
    let snap = svc.buffer_snapshot();
    assert_eq!(snap.len(), cap, "capacity {cap} must retain exactly {cap} newest messages");
    for w in snap.windows(2) {
      assert!(w[0].sn < w[1].sn, "snapshot must be strictly ordered by sn");
    }
    let first_expected = (total - cap) as u64;
    assert_eq!(snap[0].args, vec![LogValue::Uint(first_expected)]);
    assert_eq!(snap[cap - 1].args, vec![LogValue::Uint((total - 1) as u64)]);
  }

  // Shrinking capacity retains at most the new capacity sorted by sn.
  svc.set_buffer_size(5);
  let shrunk = svc.buffer_snapshot();
  assert_eq!(shrunk.len(), 5);
  for w in shrunk.windows(2) {
    assert!(w[0].sn < w[1].sn);
  }

  #[cfg(not(target_arch = "wasm32"))]
  {
    svc.set_buffer_size(0);
    svc.set_buffer_size(64);
    let mut handles = Vec::new();
    for t in 0..8u64 {
      let log = svc.logger(format!("shard-t{t}"));
      handles.push(std::thread::spawn(move || {
        for i in 0..100u64 {
          log.info(vec![LogValue::Uint(t * 1000 + i)]);
        }
      }));
    }
    for h in handles {
      h.join().unwrap();
    }
    let snap = svc.buffer_snapshot();
    assert_eq!(snap.len(), 64);
    for w in snap.windows(2) {
      assert!(w[0].sn < w[1].sn, "concurrent sharded snapshot must be sorted by sn");
    }
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn worker_handle_concurrent_enqueue_flush_shutdown_and_last_error() {
  use std::sync::Barrier;

  struct ToggleFailWriter {
    fail: Arc<AtomicBool>,
    writes: Arc<std::sync::atomic::AtomicUsize>,
  }
  impl std::io::Write for ToggleFailWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
      if self.fail.load(Ordering::Acquire) {
        return Err(std::io::Error::other("injected write error"));
      }
      self.writes.fetch_add(1, Ordering::Relaxed);
      Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
      Ok(())
    }
  }

  let fail = Arc::new(AtomicBool::new(false));
  let writes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
  let exporter = Arc::new(ConsoleExporter::with_writer_and_capacity(
    ExporterConfig::new().with_default_level(LoggerLevel::Info.as_u8()),
    ToggleFailWriter { fail: Arc::clone(&fail), writes: Arc::clone(&writes) },
    256,
  ));

  // Verify last_error transitions: None -> Some(err) -> None (exercising had_error tracking).
  let make_warn = |sn: u64| Message {
    sn,
    ts: 1_700_000_000_000 + sn,
    name: Arc::from("worker-test"),
    kind: LoggerType::Warn,
    level: LoggerLevel::Warn.as_u8(),
    args: vec![format!("m-{sn}").into()],
    bindings: Arc::new(BTreeMap::new()),
  };

  assert!(exporter.last_error().is_none());
  fail.store(true, Ordering::Release);
  exporter.export(&make_warn(1)).expect("enqueue failing record");
  exporter.flush();
  assert!(exporter.last_error().as_deref().is_some_and(|e| e.contains("injected write error")), "expected recorded error, got {:?}", exporter.last_error());

  fail.store(false, Ordering::Release);
  let surfaced = exporter.export(&make_warn(2)).expect_err("latched worker error must surface on next enqueue");
  assert!(surfaced.contains("injected write error"), "expected surfaced error, got {surfaced:?}");
  exporter.flush();
  assert!(exporter.last_error().is_none(), "expected last_error cleared after Ok write, got {:?}", exporter.last_error());
  exporter.export(&make_warn(3)).expect("enqueue after recovery must succeed");
  exporter.flush();

  // Multi-threaded enqueue + concurrent flush without deadlocks or panics.
  let threads = 8usize;
  let barrier = Arc::new(Barrier::new(threads + 1));
  let mut handles = Vec::with_capacity(threads);
  for t in 0..threads {
    let exp = Arc::clone(&exporter);
    let b = Arc::clone(&barrier);
    handles.push(std::thread::spawn(move || {
      b.wait();
      for i in 0..200u64 {
        let msg = Arc::new(Message {
          sn: (t as u64) * 1_000 + i + 10,
          ts: 1_700_000_000_000 + i,
          name: Arc::from("mt"),
          kind: LoggerType::Info,
          level: LoggerLevel::Info.as_u8(),
          args: vec![LogValue::Uint(i)],
          bindings: Arc::new(BTreeMap::new()),
        });
        exp.export_shared(&msg).expect("lock-free enqueue");
        if i % 50 == 0 {
          exp.flush();
        }
      }
    }));
  }
  barrier.wait();
  for _ in 0..5 {
    exporter.flush();
  }
  for h in handles {
    h.join().unwrap();
  }
  exporter.flush();
  assert!(exporter.last_error().is_none());
  assert!(writes.load(Ordering::Relaxed) > 0);
  drop(exporter);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn sharded_ring_buffer_out_of_order_eviction_preserves_newest_sn() {
  use std::sync::mpsc;

  struct GatingExporter {
    gate_msg: &'static str,
    entered_tx: Mutex<Option<mpsc::Sender<()>>>,
    release_rx: Mutex<Option<mpsc::Receiver<()>>>,
  }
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
      }
      Ok(())
    }
  }

  let make_service = |cap: usize, gate_msg: &'static str| {
    let svc = LoggerService::new();
    if let Some(cid) = svc.console_exporter_id() {
      svc.remove_exporter(cid);
    }
    svc.refresh_env_log_filter_from(|_| None);
    svc.set_buffer_size(cap);
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    svc.register_exporter(Arc::new(GatingExporter { gate_msg, entered_tx: Mutex::new(Some(entered_tx)), release_rx: Mutex::new(Some(release_rx)) }));
    (svc, entered_rx, release_tx)
  };

  // 1. Full shard (cap=8 => shard_cap=1): delayed lower-sn (sn=1) must not evict higher-sn (sn=9) in shard 1.
  {
    let (svc, entered_rx, release_tx) = make_service(8, "slow-low");
    let svc_t = svc.clone();
    let handle = std::thread::spawn(move || {
      svc_t.logger("ring").info(vec!["slow-low".into()]);
    });
    entered_rx.recv().expect("delayed thread must enter exporter");

    let log = svc.logger("ring");
    for i in 2..=9u64 {
      log.info(vec![format!("fast-{i}").into()]);
    }
    release_tx.send(()).unwrap();
    handle.join().unwrap();

    let snap = svc.buffer_snapshot();
    let sns: Vec<u64> = snap.iter().map(|m| m.sn).collect();
    assert_eq!(sns, (2..=9).collect::<Vec<_>>(), "full shard must keep newer sn=9 and drop stale sn=1");
  }

  // 2. Space available (cap=16 => shard_cap=2): delayed lower-sn (sn=1) and higher-sn (sn=9) are both retained in order.
  {
    let (svc, entered_rx, release_tx) = make_service(16, "slow-low");
    let svc_t = svc.clone();
    let handle = std::thread::spawn(move || {
      svc_t.logger("ring").info(vec!["slow-low".into()]);
    });
    entered_rx.recv().expect("delayed thread must enter exporter");

    let log = svc.logger("ring");
    for i in 2..=9u64 {
      log.info(vec![format!("fast-{i}").into()]);
    }
    release_tx.send(()).unwrap();
    handle.join().unwrap();

    let snap = svc.buffer_snapshot();
    let sns: Vec<u64> = snap.iter().map(|m| m.sn).collect();
    assert_eq!(sns, (1..=9).collect::<Vec<_>>(), "shard with space must keep both sn=1 and sn=9 in sorted order");
  }

  // 3. Mid-window insertion when full (cap=16 => shard_cap=2): shard 1 holds [1, 17]; delayed sn=9 evicts sn=1, keeping [9, 17].
  {
    let (svc, entered_rx, release_tx) = make_service(16, "slow-mid");
    let log = svc.logger("ring");
    for i in 1..=8u64 {
      log.info(vec![format!("init-{i}").into()]);
    }
    let svc_t = svc.clone();
    let handle = std::thread::spawn(move || {
      svc_t.logger("ring").info(vec!["slow-mid".into()]);
    });
    entered_rx.recv().expect("delayed mid-window thread must enter exporter");

    for i in 10..=17u64 {
      log.info(vec![format!("after-{i}").into()]);
    }
    release_tx.send(()).unwrap();
    handle.join().unwrap();

    let snap = svc.buffer_snapshot();
    let sns: Vec<u64> = snap.iter().map(|m| m.sn).collect();
    assert_eq!(sns, (2..=17).collect::<Vec<_>>(), "mid-window sn=9 must evict lowest sn=1 and retain [9, 17] in shard 1");
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn console_exporter_surfaces_latched_errors_with_suppression_recovery_and_drops() {
  use std::sync::Condvar;
  use std::time::{Duration, Instant};

  struct ToggleGateWriter {
    fail: Arc<AtomicBool>,
    block: Arc<AtomicBool>,
    entered: Arc<(Mutex<bool>, Condvar)>,
    gate: Arc<(Mutex<bool>, Condvar)>,
  }
  impl std::io::Write for ToggleGateWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
      if self.block.load(Ordering::Acquire) {
        {
          let mut e = self.entered.0.lock().unwrap();
          *e = true;
          self.entered.1.notify_all();
        }
        let mut open = self.gate.0.lock().unwrap();
        while !*open {
          open = self.gate.1.wait(open).unwrap();
        }
      }
      if self.fail.load(Ordering::Acquire) {
        return Err(std::io::Error::other("disk full"));
      }
      Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
      if self.fail.load(Ordering::Acquire) {
        return Err(std::io::Error::other("flush failed"));
      }
      Ok(())
    }
  }

  let fail = Arc::new(AtomicBool::new(true));
  let block = Arc::new(AtomicBool::new(false));
  let entered = Arc::new((Mutex::new(false), Condvar::new()));
  let gate = Arc::new((Mutex::new(false), Condvar::new()));

  let svc = LoggerService::new();
  if let Some(cid) = svc.console_exporter_id() {
    svc.remove_exporter(cid);
  }
  svc.refresh_env_log_filter_from(|_| None);

  let observer = Arc::new(RecordingExporter::new(ExporterConfig::new().with_default_level(LoggerLevel::Debug.as_u8())));
  let console = Arc::new(ConsoleExporter::with_writer_and_capacity(
    ExporterConfig::new().with_default_level(LoggerLevel::Debug.as_u8()),
    ToggleGateWriter { fail: Arc::clone(&fail), block: Arc::clone(&block), entered: Arc::clone(&entered), gate: Arc::clone(&gate) },
    2,
  ));
  svc.register_exporter(observer.clone());
  svc.register_exporter(console.clone());

  let log = svc.logger("app");
  // 1. Write failure latches error; next dispatch surfaces it once and suppresses repeats.
  log.warn(vec!["fail-1".into()]);
  svc.flush();
  assert!(console.last_error().is_some());

  log.warn(vec!["fail-2".into()]);
  log.warn(vec!["fail-3".into()]);
  svc.flush();

  let count_reports = || observer.records.lock().unwrap().iter().filter(|m| m.name.as_ref() == "logger" && m.kind == LoggerType::Error).count();
  assert_eq!(count_reports(), 1, "consecutive latched errors must emit exactly one logger error report");
  assert!(
    observer
      .records
      .lock()
      .unwrap()
      .iter()
      .any(|m| m.name.as_ref() == "logger" && m.kind == LoggerType::Error && m.args.iter().any(|a| a.to_string().contains("disk full") || a.to_string().contains("flush failed"))),
    "logger error report must include latched error text"
  );

  // 2. Recovery clears latched error and resets suppression so a later outage reports again.
  fail.store(false, Ordering::Release);
  log.warn(vec!["recover-1".into()]);
  svc.flush();
  assert!(console.last_error().is_none(), "successful write must clear last_error");
  log.warn(vec!["healthy-1".into()]);
  svc.flush();

  // Trigger a second outage via buffered Info + flush failure.
  fail.store(true, Ordering::Release);
  log.info(vec!["buffered-fail".into()]);
  svc.flush();
  assert!(console.last_error().is_some(), "flush failure must latch error");
  log.warn(vec!["fail-after-recovery".into()]);
  svc.flush();
  assert_eq!(count_reports(), 2, "failure after recovery must emit a new logger error report");

  // 3. Queue-full drops while error is latched still count drops AND return Err on enqueue.
  block.store(true, Ordering::Release);
  let make_warn = |sn: u64| Message {
    sn,
    ts: 1_700_000_000_000 + sn,
    name: Arc::from("drop"),
    kind: LoggerType::Warn,
    level: LoggerLevel::Warn.as_u8(),
    args: vec![format!("d-{sn}").into()],
    bindings: Arc::new(BTreeMap::new()),
  };
  let _ = console.export(&make_warn(100));
  {
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut e = entered.0.lock().unwrap();
    while !*e {
      let rem = deadline.saturating_duration_since(Instant::now());
      assert!(!rem.is_zero(), "worker did not enter blocked write");
      let (g, _) = entered.1.wait_timeout(e, rem).unwrap();
      e = g;
    }
  }
  for sn in 101..=106 {
    assert!(console.export(&make_warn(sn)).is_err(), "enqueue while error latched must return Err even when full");
  }
  assert!(console.dropped_count() > 0, "full queue must still increment dropped_count");

  fail.store(false, Ordering::Release);
  block.store(false, Ordering::Release);
  {
    let mut open = gate.0.lock().unwrap();
    *open = true;
    gate.1.notify_all();
  }
  console.flush();
  assert!(console.last_error().is_none());
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn file_exporter_surfaces_errors_through_service_and_skips_directory_collisions() {
  let dir = TempDirGuard::new("dir-collision-and-errors");
  let log_path = dir.join("app.log");
  let day_ms: u64 = 86_400_000;
  let now_day = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() / 86_400;

  // Pre-populate .1 (empty dir), .2 (non-empty dir), .3 (regular file), and on unix .4 (symlink).
  let empty_dir = dir.join(format!("app.log.{now_day}.1"));
  let nonempty_dir = dir.join(format!("app.log.{now_day}.2"));
  let regular_file = dir.join(format!("app.log.{now_day}.3"));
  std::fs::create_dir(&empty_dir).expect("create empty dir collision");
  std::fs::create_dir(&nonempty_dir).expect("create non-empty dir collision");
  std::fs::write(nonempty_dir.join("keep.txt"), "keep").expect("populate non-empty dir");
  std::fs::write(&regular_file, "existing-file\n").expect("create file collision");

  #[cfg(unix)]
  let expected_seq = {
    let symlink_target = dir.join("target.txt");
    std::fs::write(&symlink_target, "symlink-target\n").expect("write symlink target");
    std::os::unix::fs::symlink(&symlink_target, dir.join(format!("app.log.{now_day}.4"))).expect("create symlink collision");
    5u64
  };
  #[cfg(not(unix))]
  let expected_seq = 4u64;

  // Create exporter BEFORE collisions were created? Test both startup scan and runtime collision skipping:
  // Here create exporter first, then add another directory at the next sequence slot at runtime!
  let exporter = Arc::new(
    FileExporter::new(FileExporterConfig::new(&log_path).with_rotation(RotationPolicy::Size(20)).with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Pretty)))
      .expect("create file exporter"),
  );
  let runtime_dir = dir.join(format!("app.log.{now_day}.{expected_seq}"));
  std::fs::create_dir(&runtime_dir).expect("create runtime dir collision");
  std::fs::write(runtime_dir.join("inner"), "preserve").expect("populate runtime dir");

  let make_msg = |sn: u64, text: &str| Message {
    sn,
    ts: now_day * day_ms + sn,
    name: Arc::from("rot"),
    kind: LoggerType::Info,
    level: LoggerLevel::Info.as_u8(),
    args: vec![text.into()],
    bindings: Arc::new(BTreeMap::new()),
  };
  exporter.export(&make_msg(1, "first-payload-over-20-bytes")).expect("first write");
  exporter.export(&make_msg(2, "second-payload-triggers-rotation")).expect("second write");
  exporter.flush();

  assert!(exporter.last_error().is_none(), "rotation must skip runtime directory collision cleanly, got {:?}", exporter.last_error());
  assert!(empty_dir.is_dir());
  assert!(nonempty_dir.is_dir());
  assert!(runtime_dir.is_dir());
  let rotated = dir.join(format!("app.log.{now_day}.{}", expected_seq + 1));
  assert!(rotated.is_file(), "rotation must advance past runtime directory collision to seq {}", expected_seq + 1);
  assert!(std::fs::read_to_string(&rotated).unwrap().contains("first-payload-over-20-bytes"));

  // End-to-end FileExporter error surfacing, suppression, and recovery via LoggerService.
  #[cfg(unix)]
  {
    let svc_dir = TempDirGuard::new("file-svc-errors");
    let svc_log = svc_dir.join("svc.log");
    let sentinel = svc_dir.join("sentinel.txt");
    std::fs::write(&sentinel, "untouched\n").expect("write sentinel");

    let svc = LoggerService::new();
    if let Some(cid) = svc.console_exporter_id() {
      svc.remove_exporter(cid);
    }
    svc.refresh_env_log_filter_from(|_| None);

    let observer = Arc::new(RecordingExporter::new(ExporterConfig::new().with_default_level(LoggerLevel::Debug.as_u8())));
    let file_exp = Arc::new(
      FileExporter::new(FileExporterConfig::new(&svc_log).with_rotation(RotationPolicy::Size(16)).with_exporter_config(ExporterConfig::new().with_default_level(LoggerLevel::Debug.as_u8())))
        .expect("create service file exporter"),
    );
    svc.register_exporter(observer.clone());
    svc.register_exporter(file_exp.clone());

    let log = svc.logger("svc");
    log.info(vec!["seed-over-16-bytes-for-rotation".into()]);
    svc.flush();

    // Swap active file with symlink so rotation fails with InvalidInput.
    std::fs::remove_file(&svc_log).expect("remove active log");
    std::os::unix::fs::symlink(&sentinel, &svc_log).expect("swap symlink");

    log.info(vec!["trigger-rotation-error".into()]);
    svc.flush();
    assert!(file_exp.last_error().is_some());

    // Subsequent logs surface the latched error once and suppress duplicates.
    log.info(vec!["surface-1".into()]);
    log.info(vec!["surface-2".into()]);
    svc.flush();

    let count_reports = || observer.records.lock().unwrap().iter().filter(|m| m.name.as_ref() == "logger" && m.kind == LoggerType::Error).count();
    assert_eq!(count_reports(), 1, "file exporter failure must emit one logger error report");

    // Remove symlink so FileExporter recovers on next rotation, then verify a second outage reports again.
    std::fs::remove_file(&svc_log).expect("remove symlink");
    log.info(vec!["recover-rotation-over-16-bytes".into()]);
    svc.flush();
    assert!(file_exp.last_error().is_none(), "file exporter must clear last_error after recovery");
    log.info(vec!["healthy-post-recovery-16-bytes".into()]);
    svc.flush();

    std::fs::remove_file(&svc_log).expect("remove active log again");
    std::os::unix::fs::symlink(&sentinel, &svc_log).expect("swap symlink again");
    log.info(vec!["second-rotation-error".into()]);
    svc.flush();
    log.info(vec!["surface-second-outage".into()]);
    svc.flush();
    assert_eq!(count_reports(), 2, "second outage after recovery must emit a new logger error report");
    assert_eq!(std::fs::read_to_string(&sentinel).unwrap(), "untouched\n");
  }
}

#[test]
fn redact_config_matching_case_insensitive_dot_paths_wildcards_and_serde() {
  let default_cfg = RedactConfig::default();
  assert!(default_cfg.is_empty());
  assert_eq!(default_cfg.censor, DEFAULT_REDACT_CENSOR);
  assert!(!default_cfg.remove);
  assert!(!default_cfg.matches("password"));

  let cfg = RedactConfig::new(["password", "req.headers.authorization", "req.headers.*", "*.secret", "**.api_key", "*token*", ""]);
  // Case-insensitive exact keys.
  assert!(cfg.matches("password"));
  assert!(cfg.matches("PASSWORD"));
  assert!(cfg.matches("Password"));
  assert!(!cfg.matches("password_hint"));
  assert!(!cfg.matches("user.password"));

  // Dot-path & single-segment wildcards.
  assert!(cfg.matches("req.headers.authorization"));
  assert!(cfg.matches("Req.Headers.Authorization"));
  assert!(cfg.matches("req.headers.cookie"));
  assert!(!cfg.matches("req.headers.nested.cookie"));
  assert!(cfg.matches("db.secret"));
  assert!(cfg.matches("AUTH.SECRET"));
  assert!(!cfg.matches("secret"));
  assert!(!cfg.matches("a.b.secret"));

  // Multi-segment `**` wildcard.
  assert!(cfg.matches("api_key"));
  assert!(cfg.matches("auth.api_key"));
  assert!(cfg.matches("a.b.c.API_KEY"));
  assert!(!cfg.matches("a.b.c.api_key_id"));

  // Intra-segment glob `*`.
  assert!(cfg.matches("access_token"));
  assert!(cfg.matches("csrfToken"));
  assert!(cfg.matches("TOKEN"));
  assert!(!cfg.matches("user.access_token"));

  // Empty pattern never matches, non-sensitive keys untouched.
  assert!(!cfg.matches("username"));
  assert!(!cfg.matches("req.method"));

  // Serde `#[serde(default)]` backwards compatibility.
  let from_partial: RedactConfig = serde_json::from_str(r#"{"paths":["password"]}"#).expect("deserialize partial RedactConfig");
  assert_eq!(from_partial.paths, vec!["password"]);
  assert_eq!(from_partial.censor, DEFAULT_REDACT_CENSOR);
  assert!(!from_partial.remove);

  let from_empty: RedactConfig = serde_json::from_str("{}").expect("deserialize empty RedactConfig");
  assert_eq!(from_empty, RedactConfig::default());
}

#[test]
fn redact_service_dispatch_protects_buffer_pretty_json_and_child_and_extra_fields() {
  let svc = LoggerService::new();
  if let Some(cid) = svc.console_exporter_id() {
    svc.remove_exporter(cid);
  }
  let rec = Arc::new(RecordingExporter::new(ExporterConfig::new().with_default_level(LoggerLevel::Debug.as_u8())));
  svc.register_exporter(rec.clone());

  let redact = RedactConfig::new(["password", "req.headers.authorization", "*.secret", "*token*"]);
  svc.set_redact_config(redact.clone());
  assert_eq!(svc.redact_config(), redact);

  let parent = svc.logger("auth");
  let child = parent.child([("user".to_owned(), LogValue::from("alice")), ("PASSWORD".to_owned(), LogValue::from("hunter2")), ("db.secret".to_owned(), LogValue::from("s3cr3t"))]);

  child.info_fields(vec!["login attempt".into()], [("req.headers.Authorization", LogValue::from("Bearer xyz-999")), ("access_token", LogValue::from("tok-12345")), ("status", LogValue::from(200u64))]);

  svc.logger("auth:direct").info_fields(vec!["direct".into()], [("password", LogValue::from("topsecret")), ("env", LogValue::from("prod"))]);

  // Verify in-memory buffer has zero unredacted secrets.
  let buffered = svc.buffer_snapshot();
  assert_eq!(buffered.len(), 2);
  let b0 = &buffered[0];
  assert_eq!(b0.bindings.get("user"), Some(&LogValue::from("alice")));
  assert_eq!(b0.bindings.get("status"), Some(&LogValue::from(200u64)));
  assert_eq!(b0.bindings.get("PASSWORD"), Some(&LogValue::from(DEFAULT_REDACT_CENSOR)));
  assert_eq!(b0.bindings.get("db.secret"), Some(&LogValue::from(DEFAULT_REDACT_CENSOR)));
  assert_eq!(b0.bindings.get("req.headers.Authorization"), Some(&LogValue::from(DEFAULT_REDACT_CENSOR)));
  assert_eq!(b0.bindings.get("access_token"), Some(&LogValue::from(DEFAULT_REDACT_CENSOR)));

  let b1 = &buffered[1];
  assert_eq!(b1.bindings.get("password"), Some(&LogValue::from(DEFAULT_REDACT_CENSOR)));
  assert_eq!(b1.bindings.get("env"), Some(&LogValue::from("prod")));

  // Verify exported record matches pretty and JSON redaction with zero secret leaks.
  let exported = rec.records.lock().unwrap();
  assert_eq!(exported.len(), 2);
  let pretty = render_pretty(&exported[0]);
  assert!(pretty.contains("user=alice"));
  assert!(pretty.contains("status=200"));
  assert!(pretty.contains("PASSWORD=[Redacted]"));
  assert!(pretty.contains("req.headers.Authorization=[Redacted]"));
  for secret in ["hunter2", "s3cr3t", "Bearer xyz-999", "tok-12345"] {
    assert!(!pretty.contains(secret), "pretty output leaked {secret}: {pretty}");
  }

  let json_str = render_json(&exported[0]);
  let json_val: serde_json::Value = serde_json::from_str(&json_str).expect("valid JSON");
  assert_eq!(json_val["user"], "alice");
  assert_eq!(json_val["status"], 200);
  assert_eq!(json_val["PASSWORD"], DEFAULT_REDACT_CENSOR);
  assert_eq!(json_val["db.secret"], DEFAULT_REDACT_CENSOR);
  assert_eq!(json_val["req.headers.Authorization"], DEFAULT_REDACT_CENSOR);
  assert_eq!(json_val["access_token"], DEFAULT_REDACT_CENSOR);
  for secret in ["hunter2", "s3cr3t", "Bearer xyz-999", "tok-12345"] {
    assert!(!json_str.contains(secret), "JSON output leaked {secret}: {json_str}");
  }
  drop(exported);

  // Clearing redaction restores passthrough fast path.
  svc.set_redact_config(RedactConfig::default());
  assert!(svc.redact_config().is_empty());
  parent.info_fields(vec!["cleared".into()], [("password", LogValue::from("visible-now"))]);
  let after_clear = svc.buffer_snapshot();
  assert_eq!(after_clear.last().unwrap().bindings.get("password"), Some(&LogValue::from("visible-now")));
}

#[test]
fn redact_custom_censor_and_remove_mode() {
  let svc = LoggerService::new();
  if let Some(cid) = svc.console_exporter_id() {
    svc.remove_exporter(cid);
  }
  let log = svc.logger("api").child([("req_id".to_owned(), LogValue::from("r-1")), ("api_key".to_owned(), LogValue::from("k-secret"))]);

  // Custom censor string.
  svc.set_redact_config(RedactConfig::new(["api_key", "password"]).with_censor("***REDACTED***"));
  log.info_fields(vec!["custom censor".into()], [("password", LogValue::from("pw-1")), ("ok", LogValue::from(true))]);

  // Key removal mode (`remove: true`).
  svc.set_redact_config(RedactConfig::new(["api_key", "password"]).with_remove(true));
  log.info_fields(vec!["remove mode".into()], [("password", LogValue::from("pw-2")), ("ok", LogValue::from(true))]);

  let snap = svc.buffer_snapshot();
  assert_eq!(snap.len(), 2);

  // Record 0: custom censor.
  assert_eq!(snap[0].bindings.get("api_key"), Some(&LogValue::from("***REDACTED***")));
  assert_eq!(snap[0].bindings.get("password"), Some(&LogValue::from("***REDACTED***")));
  assert_eq!(snap[0].bindings.get("req_id"), Some(&LogValue::from("r-1")));
  assert_eq!(snap[0].bindings.get("ok"), Some(&LogValue::from(true)));

  // Record 1: removed keys completely absent from buffer, pretty, and JSON.
  assert!(!snap[1].bindings.contains_key("api_key"));
  assert!(!snap[1].bindings.contains_key("password"));
  assert_eq!(snap[1].bindings.get("req_id"), Some(&LogValue::from("r-1")));
  assert_eq!(snap[1].bindings.get("ok"), Some(&LogValue::from(true)));

  let pretty = render_pretty(&snap[1]);
  assert!(!pretty.contains("api_key") && !pretty.contains("password") && !pretty.contains("k-secret") && !pretty.contains("pw-2"));
  assert!(pretty.contains("req_id=r-1") && pretty.contains("ok=true"));

  let json_val: serde_json::Value = serde_json::from_str(&render_json(&snap[1])).expect("valid JSON");
  assert!(json_val.get("api_key").is_none());
  assert!(json_val.get("password").is_none());
  assert_eq!(json_val["req_id"], "r-1");
  assert_eq!(json_val["ok"], true);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn redact_e2e_console_pretty_json_and_file_exporter_per_exporter_config() {
  struct SharedBuf(Arc<Mutex<Vec<u8>>>);
  impl std::io::Write for SharedBuf {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
      self.0.lock().unwrap().extend_from_slice(buf);
      Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
      Ok(())
    }
  }

  let dir = TempDirGuard::new("redact-e2e");
  let file_path = dir.join("redacted.jsonl");

  let pretty_buf = Arc::new(Mutex::new(Vec::<u8>::new()));
  let json_buf = Arc::new(Mutex::new(Vec::<u8>::new()));

  let svc = LoggerService::new();
  if let Some(cid) = svc.console_exporter_id() {
    svc.remove_exporter(cid);
  }
  svc.set_redact_config(RedactConfig::new(["password", "req.headers.authorization"]));
  svc.register_exporter(Arc::new(ConsoleExporter::with_writer(ExporterConfig::new().with_format(OutputFormat::Pretty), SharedBuf(Arc::clone(&pretty_buf)))));
  svc.register_exporter(Arc::new(ConsoleExporter::with_writer(ExporterConfig::new().with_format(OutputFormat::Json), SharedBuf(Arc::clone(&json_buf)))));
  // File exporter adds an extra per-exporter redaction rule for `internal_note`.
  let file_exp_cfg = ExporterConfig::new().with_format(OutputFormat::Json).with_redact(RedactConfig::new(["internal_note"]).with_remove(true));
  svc.register_exporter(Arc::new(FileExporter::new(FileExporterConfig::new(&file_path).with_exporter_config(file_exp_cfg)).expect("create file exporter")));

  let log = svc.logger("http").child([("password".to_owned(), LogValue::from("p@ss")), ("req_id".to_owned(), LogValue::from("req-7"))]);
  log.info_fields(vec!["handled".into()], [("req.headers.authorization", LogValue::from("Bearer abc")), ("internal_note", LogValue::from("debug-only"))]);
  svc.flush();

  let pretty_out = String::from_utf8(pretty_buf.lock().unwrap().clone()).unwrap();
  assert!(pretty_out.contains("password=[Redacted]"));
  assert!(pretty_out.contains("req.headers.authorization=[Redacted]"));
  assert!(pretty_out.contains("req_id=req-7"));
  assert!(pretty_out.contains("internal_note=debug-only"));
  assert!(!pretty_out.contains("p@ss") && !pretty_out.contains("Bearer abc"));

  let json_out = String::from_utf8(json_buf.lock().unwrap().clone()).unwrap();
  let json_rec: serde_json::Value = serde_json::from_str(json_out.trim()).expect("valid console JSON");
  assert_eq!(json_rec["password"], DEFAULT_REDACT_CENSOR);
  assert_eq!(json_rec["req.headers.authorization"], DEFAULT_REDACT_CENSOR);
  assert_eq!(json_rec["req_id"], "req-7");
  assert_eq!(json_rec["internal_note"], "debug-only");

  let file_out = std::fs::read_to_string(&file_path).expect("read redacted file");
  let file_rec: serde_json::Value = serde_json::from_str(file_out.trim()).expect("valid file JSON");
  assert_eq!(file_rec["password"], DEFAULT_REDACT_CENSOR);
  assert_eq!(file_rec["req.headers.authorization"], DEFAULT_REDACT_CENSOR);
  assert_eq!(file_rec["req_id"], "req-7");
  assert!(file_rec.get("internal_note").is_none(), "per-exporter remove rule must drop internal_note");
}

#[cfg(all(unix, not(target_arch = "wasm32")))]
#[test]
fn file_exporter_rejects_leaf_and_parent_directory_symlinks() {
  use std::os::unix::fs::symlink;

  let dir = TempDirGuard::new("symlink-guard");
  let outside = TempDirGuard::new("symlink-outside");
  let real_target = outside.join("target.log");
  std::fs::write(&real_target, "untouched\n").unwrap();

  // 1. Leaf symlink to existing file is rejected without modifying target.
  let leaf_link = dir.join("app.log");
  symlink(&real_target, &leaf_link).unwrap();
  assert!(FileExporter::new(FileExporterConfig::new(&leaf_link)).is_err(), "leaf symlink must be rejected");
  assert_eq!(std::fs::read_to_string(&real_target).unwrap(), "untouched\n");

  // 2. Dangling leaf symlink is rejected without creating target.
  let dangling_target = outside.join("dangling.log");
  let dangling_link = dir.join("dangling.log");
  symlink(&dangling_target, &dangling_link).unwrap();
  assert!(FileExporter::new(FileExporterConfig::new(&dangling_link)).is_err(), "dangling leaf symlink must be rejected");
  assert!(!dangling_target.exists(), "dangling symlink target must not be created");

  // 3. Parent-directory symlink is rejected (both existing and nested missing subdir).
  let sym_parent = dir.join("sym_parent");
  symlink(&outside.0, &sym_parent).unwrap();
  assert!(FileExporter::new(FileExporterConfig::new(sym_parent.join("escape.log"))).is_err(), "parent-directory symlink must be rejected");
  assert!(!outside.join("escape.log").exists());
  assert!(FileExporter::new(FileExporterConfig::new(sym_parent.join("newsub").join("escape.log"))).is_err(), "nested creation beneath parent-directory symlink must be rejected");
  assert!(!outside.join("newsub").exists());
}

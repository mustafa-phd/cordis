#![forbid(unsafe_code)]

#[cfg(not(target_arch = "wasm32"))]
#[path = "../../../tests/common_temp_dir.rs"]
mod common_temp_dir;

use std::collections::{BTreeMap, HashMap};
#[cfg(all(not(target_arch = "wasm32"), unix))]
use std::os::unix::fs::symlink;
#[cfg(not(target_arch = "wasm32"))]
use std::path::Path;
#[cfg(not(target_arch = "wasm32"))]
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(not(target_arch = "wasm32"))]
use std::sync::atomic::{AtomicU64, AtomicUsize};
use std::sync::{Arc, Mutex};
#[cfg(not(target_arch = "wasm32"))]
use std::sync::{Barrier, mpsc};
#[cfg(not(target_arch = "wasm32"))]
use std::time::{Duration, Instant};

use cordis_core::Service as _;
#[cfg(not(target_arch = "wasm32"))]
use cordis_logger::{BackpressureMode, ConsoleExporter, ConsoleStream, DEFAULT_QUEUE_CAPACITY, DEFAULT_QUEUE_MAX_BYTES, FileExporter, FileExporterConfig};
use cordis_logger::{
  Bindings, DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, EncodeScratch, Exporter, ExporterConfig, FormatOptions, LogLevelFilter, LogValue, LoggerLevel, LoggerService, LoggerType, Message,
  OutputFormat, PostcardDecodeError, RotationPolicy, TimestampFormat, encode_record, encode_record_into,
};

#[cfg(not(target_arch = "wasm32"))]
use common_temp_dir::TempDir;

struct RecordingExporter {
  config: ExporterConfig,
  records: Mutex<Vec<Arc<Message>>>,
  fail: AtomicBool,
}
impl RecordingExporter {
  fn new(config: ExporterConfig) -> Self {
    Self { config, records: Mutex::new(Vec::new()), fail: AtomicBool::new(false) }
  }
  fn snapshot(&self) -> Vec<Arc<Message>> {
    self.records.lock().unwrap().clone()
  }
  fn len(&self) -> usize {
    self.records.lock().unwrap().len()
  }
  fn error_reports(&self) -> usize {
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

fn rec(level: LoggerLevel) -> Arc<RecordingExporter> {
  Arc::new(RecordingExporter::new(ExporterConfig::new().with_default_level(level.as_u8())))
}
fn service_clean() -> LoggerService {
  let svc = LoggerService::new();
  if let Some(id) = svc.console_exporter_id() {
    svc.remove_exporter(id);
  }
  svc.refresh_env_log_filter_from(|_| None);
  svc
}
#[cfg(not(target_arch = "wasm32"))]
fn make_msg(sn: u64, ts: u64, name: &str, kind: LoggerType, text: &str) -> Message {
  let level = match kind {
    LoggerType::Error => LoggerLevel::Error.as_u8(),
    LoggerType::Warn => LoggerLevel::Warn.as_u8(),
    LoggerType::Info => LoggerLevel::Info.as_u8(),
    LoggerType::Debug => LoggerLevel::Debug.as_u8(),
    LoggerType::Trace => LoggerLevel::Trace.as_u8(),
  };
  Message { sn, ts, name: Arc::from(name), kind, level, args: vec![LogValue::from(text)], bindings: Bindings::default() }
}

#[cfg(not(target_arch = "wasm32"))]
struct GatedFailExporter {
  gate_arg: &'static str,
  gate_err: &'static str,
  fresh_err: &'static str,
  level: LoggerLevel,
  entered: Mutex<Option<mpsc::Sender<()>>>,
  release: Mutex<Option<mpsc::Receiver<()>>>,
  fail: AtomicBool,
}
#[cfg(not(target_arch = "wasm32"))]
impl GatedFailExporter {
  fn new(gate_arg: &'static str, gate_err: &'static str, fresh_err: &'static str, level: LoggerLevel) -> (Arc<Self>, mpsc::Receiver<()>, mpsc::Sender<()>) {
    let (e_tx, e_rx) = mpsc::channel();
    let (r_tx, r_rx) = mpsc::channel();
    (Arc::new(Self { gate_arg, gate_err, fresh_err, level, entered: Mutex::new(Some(e_tx)), release: Mutex::new(Some(r_rx)), fail: AtomicBool::new(false) }), e_rx, r_tx)
  }
}
#[cfg(not(target_arch = "wasm32"))]
impl Exporter for GatedFailExporter {
  fn config(&self) -> ExporterConfig {
    ExporterConfig::new().with_default_level(self.level.as_u8())
  }
  fn export(&self, msg: &Message) -> Result<(), String> {
    if msg.args.first().and_then(LogValue::as_str) == Some(self.gate_arg) {
      if let Some(tx) = self.entered.lock().unwrap().take() {
        tx.send(()).expect("gated exporter entered receiver dropped");
      }
      if let Some(rx) = self.release.lock().unwrap().take() {
        rx.recv_timeout(Duration::from_secs(5)).expect("gated exporter release signal timed out or disconnected");
      }
      return Err(self.gate_err.into());
    }
    if self.fail.load(Ordering::Acquire) { Err(self.fresh_err.into()) } else { Ok(()) }
  }
}

#[cfg(all(not(target_arch = "wasm32"), target_os = "linux"))]
fn has_worker_thread(pred: impl Fn(&str) -> bool) -> bool {
  std::fs::read_dir("/proc/self/task").unwrap().flatten().filter_map(|e| std::fs::read_to_string(e.path().join("comm")).ok()).any(|name| pred(name.trim()))
}

#[cfg(not(target_arch = "wasm32"))]
fn run_child_test_with_env(test_name: &str, env_key: &str, extra_env: &[(&str, &std::ffi::OsStr)], timeout: Duration) -> std::process::Output {
  let exe = std::env::current_exe().unwrap();
  let mut cmd = Command::new(exe);
  cmd.args(["--exact", test_name, "--nocapture", "--test-threads=1"]).env(env_key, "1");
  for &(k, v) in extra_env {
    cmd.env(k, v);
  }
  let output = run_subprocess_with_timeout(&mut cmd, timeout);
  assert!(output.status.success(), "subprocess failed: status={:?}, stderr={}", output.status, String::from_utf8_lossy(&output.stderr));
  output
}

#[cfg(not(target_arch = "wasm32"))]
fn run_child_test(test_name: &str, env_key: &str) -> std::process::Output {
  run_child_test_with_env(test_name, env_key, &[], Duration::from_secs(15))
}

#[test]
fn level_parsing_env_precedence_and_hierarchical_resolution() {
  for (raw, expected) in [
    ("off", LoggerLevel::Off),
    ("SILENT", LoggerLevel::Off),
    ("error", LoggerLevel::Error),
    ("warn", LoggerLevel::Warn),
    ("info", LoggerLevel::Info),
    ("debug", LoggerLevel::Debug),
    ("trace", LoggerLevel::Trace),
  ] {
    assert_eq!(LoggerLevel::parse(raw), Some(expected));
  }
  assert_eq!(LoggerLevel::parse("unknown"), None);

  let mut f = LogLevelFilter::parse_strict("warn, app=debug, app:http=trace, app:http:tls=off, custom=7").unwrap();
  assert_eq!(f.default_level(), Some(LoggerLevel::Warn.as_u8()));
  for (target, exp) in
    [("other", LoggerLevel::Warn.as_u8()), ("app:db", LoggerLevel::Debug.as_u8()), ("app:http:req", LoggerLevel::Trace.as_u8()), ("app:http:tls:h2", LoggerLevel::Off.as_u8()), ("custom", 7)]
  {
    assert_eq!(f.effective_level(target), Some(exp));
  }
  f.set_target("app:db", LoggerLevel::Error.as_u8());
  assert_eq!(f.effective_level("app:db"), Some(LoggerLevel::Error.as_u8()));
  assert_eq!(f.remove_target("app:db"), Some(LoggerLevel::Error.as_u8()));
  f.set_default_level(None);
  assert_eq!(f.default_level(), None);

  for (bad, expected_substr) in [
    ("", "empty log level filter"),
    ("   ", "empty log level filter"),
    ("=info", "empty target"),
    ("app=", "invalid level"),
    ("app=nope", "invalid level"),
    ("app=254", "invalid level"),
    ("app=255", "invalid level"),
  ] {
    let err = LogLevelFilter::parse_strict(bad).unwrap_err();
    assert!(err.contains(expected_substr), "expected {expected_substr:?} for {bad:?}, got {err:?}");
  }

  // Env precedence: CORDIS_LOG_LEVEL > LOG_LEVEL > RUST_LOG.
  let svc = service_clean();
  svc.refresh_env_log_filter_from(|k| match k {
    "CORDIS_LOG_LEVEL" => Some("debug".into()),
    "LOG_LEVEL" => Some("error".into()),
    "RUST_LOG" => Some("trace".into()),
    _ => None,
  });
  assert_eq!(svc.level_filter().unwrap().default_level(), Some(LoggerLevel::Debug.as_u8()));
  svc.refresh_env_log_filter_from(|k| (k == "RUST_LOG").then(|| "trace".into()));
  assert_eq!(svc.level_filter().unwrap().default_level(), Some(LoggerLevel::Trace.as_u8()));

  // ExporterConfig HashMap levels + fallback + hierarchical prefix resolution.
  let mut cfg = ExporterConfig { levels: Some(HashMap::from([("default".into(), 1), ("app".into(), 2), ("app:http".into(), 4)])), ..ExporterConfig::default() };
  assert_eq!(cfg.effective_level("other", Some(3)), 1);
  assert_eq!(cfg.effective_level("app:db", None), 2);
  assert_eq!(cfg.effective_level("app:http:req", None), 4);
  cfg.set_level_filter(&LogLevelFilter::parse("info,net=debug").unwrap());
  assert_eq!(cfg.effective_level("net:tcp", None), LoggerLevel::Debug.as_u8());
  assert_eq!(cfg.effective_level("misc", None), LoggerLevel::Info.as_u8());
}

#[test]
fn dispatch_bindings_overlay_arc_sharing_and_runtime_filter_updates() {
  let svc = service_clean();
  let r1 = rec(LoggerLevel::Trace);
  let r2 = Arc::new(RecordingExporter::new(ExporterConfig::new()));
  let id1 = svc.register_exporter(r1.clone());
  let _id2 = svc.register_exporter(r2.clone());

  // Arc sharing across exporters + logger name/level mutation.
  let mut log = svc.logger("svc:api").child([("a", LogValue::from("parent-a")), ("c", LogValue::from("parent-c")), ("e", LogValue::from("parent-e"))]);
  assert!(log.is_enabled(LoggerLevel::Trace.as_u8()));
  assert!(!log.is_enabled(LoggerLevel::Off.as_u8()));

  log.info_fields(vec!["hello".into(), 42i64.into()], [("d", LogValue::Uint(4)), ("c", LogValue::from("shadow-c")), ("b", LogValue::Bool(true)), ("c", LogValue::from("shadow-c-final"))]);
  let s1 = r1.snapshot();
  let s2 = r2.snapshot();
  assert_eq!(s1.len(), 1);
  assert_eq!(s2.len(), 1);
  assert!(Arc::ptr_eq(&s1[0], &s2[0]));
  assert_eq!(s1[0].bindings.len(), 5);
  assert_eq!(s1[0].bindings.get("c"), Some(&LogValue::from("shadow-c-final")));
  assert_eq!(s1[0].bindings.get("missing"), None);
  let keys: Vec<&str> = s1[0].bindings.iter().map(|(k, _)| k).collect();
  assert_eq!(keys, vec!["a", "b", "c", "d", "e"]);
  let flat = Bindings::from(BTreeMap::from([
    ("a".into(), LogValue::from("parent-a")),
    ("b".into(), LogValue::Bool(true)),
    ("c".into(), LogValue::from("shadow-c-final")),
    ("d".into(), LogValue::Uint(4)),
    ("e".into(), LogValue::from("parent-e")),
  ]));
  assert_eq!(s1[0].bindings, flat);
  assert_eq!(Message::from_postcard(&s1[0].to_postcard().unwrap()).unwrap(), *s1[0]);

  // Mutate logger name and level override.
  log.name = "svc:renamed".into();
  log.level = Some(LoggerLevel::Error.as_u8());
  log.warn(vec!["filtered-for-r2".into()]);
  assert_eq!(r1.len(), 2); // r1 has explicit Trace
  assert_eq!(r2.len(), 1); // r2 uses fallback -> level override Error
  assert_eq!(r1.snapshot()[1].name.as_ref(), "svc:renamed");

  // Runtime level filter updates + exporter removal.
  assert!(svc.remove_exporter(id1));
  assert!(!svc.remove_exporter(id1));
  svc.set_level_filter(Some(LogLevelFilter::parse("off,svc:renamed=debug").unwrap()));
  log.debug(vec!["allowed-by-env".into()]);
  assert_eq!(r2.len(), 2);
  svc.set_level_filter(Some(LogLevelFilter::parse("off").unwrap()));
  assert!(!svc.is_enabled(LoggerLevel::Error.as_u8(), "svc:renamed", None));
}

#[test]
fn failure_suppression_recovery_and_logger_service_trait() {
  assert_eq!(LoggerService::NAME, "std:logger");

  let svc = service_clean();
  let flaky = rec(LoggerLevel::Debug);
  let observer = rec(LoggerLevel::Debug);
  svc.register_exporter(flaky.clone());
  svc.register_exporter(observer.clone());

  let log = svc.logger("app");
  flaky.fail.store(true, Ordering::Release);
  log.info(vec!["m1".into()]);
  log.info(vec!["m2".into()]);
  assert_eq!(observer.error_reports(), 1, "consecutive failures must be suppressed");

  flaky.fail.store(false, Ordering::Release);
  log.info(vec!["m3".into()]);
  flaky.fail.store(true, Ordering::Release);
  log.info(vec!["m4".into()]);
  assert_eq!(observer.error_reports(), 2, "failure after recovery must report again");
}

#[test]
fn formatting_sanitization_typed_values_and_postcard_bounds() {
  // LogValue conversions & Display.
  for (val, exp) in [
    (LogValue::from("hi"), "hi"),
    (LogValue::from(-7i32), "-7"),
    (LogValue::from(9usize), "9"),
    (LogValue::from(1.5f64), "1.5"),
    (LogValue::from(true), "true"),
    (LogValue::from(Option::<&str>::None), "null"),
  ] {
    assert_eq!(val.to_string(), exp);
  }
  assert_eq!((OutputFormat::parse("JSON"), OutputFormat::Postcard.as_str(), OutputFormat::parse("yaml")), (Some(OutputFormat::Json), "postcard", None));

  // Postcard round-trip and decode bounds.
  let msg = Message {
    sn: 42,
    ts: 1_700_000_000_042,
    name: Arc::from("auth role=admin"),
    kind: LoggerType::Warn,
    level: LoggerLevel::Warn.as_u8(),
    args: vec!["line1\r\n[E] forged\x1b[31m\u{0085}\u{2028}\u{2029}\u{202E}rtl".into(), "".into()],
    bindings: Bindings::from(BTreeMap::from([("forged=k".into(), LogValue::from("v1")), ("ok".into(), LogValue::from("plain"))])),
  };
  let encoded = msg.to_postcard().unwrap();
  assert_eq!(Message::from_postcard(&encoded).unwrap(), msg);
  assert_eq!(Message::from_postcard_with_limits(&encoded, 4, DEFAULT_MAX_POSTCARD_DEPTH), Err(PostcardDecodeError::PayloadTooLarge { actual: encoded.len(), max: 4 }));
  assert!(matches!(Message::from_postcard_with_limits(&encoded, DEFAULT_MAX_POSTCARD_BYTES, 0), Err(PostcardDecodeError::DepthExceeded { max: 0 })));
  let mut trailing = encoded.clone();
  trailing.push(0xAA);
  assert_eq!(Message::from_postcard(&trailing), Err(PostcardDecodeError::TrailingBytes { count: 1 }));

  // Single non-default target in ExporterConfig must fall back for unmatched names, and empty-target LogLevelFilter must resolve directly.
  let simple_filter = LogLevelFilter::parse("warn").unwrap();
  assert_eq!(simple_filter.effective_level("a:b:c:d"), Some(LoggerLevel::Warn.as_u8()));
  let single_target_cfg = ExporterConfig { levels: Some(HashMap::from([("app".into(), LoggerLevel::Trace.as_u8())])), ..ExporterConfig::default() };
  assert_eq!(single_target_cfg.effective_level("app:http", Some(LoggerLevel::Error.as_u8())), LoggerLevel::Trace.as_u8());
  assert_eq!(single_target_cfg.effective_level("other", Some(LoggerLevel::Error.as_u8())), LoggerLevel::Error.as_u8());
}

#[test]
fn rotation_policy_parse_and_display() {
  for (raw, canon) in [
    ("none", "none"),
    ("DAILY", "daily"),
    ("HOURLY", "hourly"),
    ("minutely", "minutely"),
    ("size:512", "size:512b"),
    ("size:2kb", "size:2kb"),
    ("size:10MB", "size:10mb"),
    ("daily-or-size:1gb", "daily-or-size:1gb"),
    ("hourly-or-size:4kb", "hourly-or-size:4kb"),
    ("MINUTELY-OR-SIZE:2MB", "minutely-or-size:2mb"),
  ] {
    let p: RotationPolicy = raw.parse().unwrap();
    assert_eq!(p.to_string(), canon);
  }
  for bad in ["", "size:0", "size:0mb", "daily-or-size:0", "hourly-or-size:0", "minutely-or-size:0", "hourly-or-size:0kb", "minutely-or-size:0mb", "size:10tb", "weekly", "size:-1"] {
    assert_eq!(bad.parse::<RotationPolicy>(), Err(format!("invalid log rotation policy \"{bad}\"")), "expected exact error for {bad:?}");
  }
}

#[cfg(not(target_arch = "wasm32"))]
const DAY_MS: u64 = 86_400_000;

#[cfg(not(target_arch = "wasm32"))]
fn list_rotated(dir: &Path, prefix: &str) -> Vec<String> {
  let mut out: Vec<String> = std::fs::read_dir(dir).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.starts_with(prefix)).collect();
  out.sort();
  out
}

#[cfg(not(target_arch = "wasm32"))]
fn decode_postcard_frames(mut raw: &[u8]) -> Vec<Message> {
  let mut out = Vec::new();
  while !raw.is_empty() {
    let len = u32::from_be_bytes(raw[..4].try_into().unwrap()) as usize;
    raw = &raw[4..];
    out.push(Message::from_postcard(&raw[..len]).unwrap());
    raw = &raw[len..];
  }
  out
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn concurrent_dispatch_dynamic_registry_and_delayed_failure_suppression() {
  // 1. Concurrent dispatch + dynamic filter/exporter churn.
  let svc = service_clean();
  let base = rec(LoggerLevel::Info);
  svc.register_exporter(base.clone());
  let barrier = Arc::new(Barrier::new(5));
  let mut handles = Vec::new();
  for t in 0..4usize {
    let (svc, b) = (svc.clone(), Arc::clone(&barrier));
    handles.push(std::thread::spawn(move || {
      let log = svc.logger(format!("worker:{t}"));
      b.wait();
      for i in 0..50usize {
        log.info(vec![format!("msg-{t}-{i}").into()]);
      }
    }));
  }
  {
    let (svc, b) = (svc.clone(), Arc::clone(&barrier));
    handles.push(std::thread::spawn(move || {
      b.wait();
      for i in 0..20usize {
        let tmp = rec(LoggerLevel::Debug);
        let id = svc.register_exporter(tmp);
        svc.set_level_filter((i % 2 == 0).then(|| LogLevelFilter::parse("info").unwrap()));
        svc.remove_exporter(id);
      }
    }));
  }
  for h in handles {
    h.join().unwrap();
  }
  assert_eq!(base.len(), 200);

  // 2. Out-of-order delayed failure after newer success must NOT suppress a subsequent failure.
  let (gated, e_rx, r_tx) = GatedFailExporter::new("gate", "delayed stale failure", "fresh failure", LoggerLevel::Debug);
  let obs = rec(LoggerLevel::Debug);
  let svc2 = service_clean();
  svc2.register_exporter(gated.clone());
  svc2.register_exporter(obs.clone());

  let svc_bg = svc2.clone();
  let t = std::thread::spawn(move || svc_bg.logger("g").info(vec!["gate".into()]));
  e_rx.recv_timeout(Duration::from_secs(2)).unwrap();
  // Newer record succeeds while older gated record is still in flight.
  svc2.logger("g").info(vec!["ok-newer".into()]);
  r_tx.send(()).unwrap();
  t.join().unwrap();
  assert_eq!(obs.error_reports(), 1);
  gated.fail.store(true, Ordering::Release);
  svc2.logger("g").info(vec!["fail-after-ok".into()]);
  assert_eq!(obs.error_reports(), 2, "stale failure must not suppress newer failure after intervening success");
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn sink_formats_sanitization_and_buffer_shrinking() {
  let dir = TempDir::new("formats");
  const SHRINK_THRESHOLD: usize = 64 * 1024;

  // 1. Pretty format sanitization + ANSI + timestamp boundaries + buffer shrinking via FileExporter.
  let pretty_path = dir.path().join("pretty.log");
  let exp = FileExporter::new(FileExporterConfig::new(&pretty_path)).unwrap();
  let msg = Message {
    sn: 42,
    ts: 1_700_000_000_042,
    name: Arc::from("auth role=admin"),
    kind: LoggerType::Warn,
    level: LoggerLevel::Warn.as_u8(),
    args: vec!["line1\r\n[E] forged\x1b[31m\u{0085}\u{2028}\u{2029}\u{202E}rtl".into(), "".into()],
    bindings: Bindings::from(BTreeMap::from([("forged=k".into(), LogValue::from("v1")), ("ok".into(), LogValue::from("plain"))])),
  };
  let edge_msg = Message {
    sn: 1,
    ts: 86_399_999,
    name: Arc::from("café"),
    kind: LoggerType::Trace,
    level: LoggerLevel::Trace.as_u8(),
    args: vec![
      LogValue::Int(i64::MIN),
      LogValue::Int(i64::MAX),
      LogValue::Int(0),
      LogValue::Uint(0),
      LogValue::Uint(u64::MAX),
      LogValue::Bool(false),
      LogValue::Null,
      LogValue::from("日本語"),
      LogValue::from("a\tb"),
      LogValue::from("a\"b\\c\x00\x0b\x0c\x7f"),
      LogValue::from("a\u{00A0}b"),
      LogValue::from("日本語\u{202E}x"),
    ],
    bindings: Bindings::default(),
  };
  let zero_ts = make_msg(1, 0, "z", LoggerType::Error, "ok");
  let big = "X".repeat(96 * 1024);
  exp.export(&msg).unwrap();
  exp.export(&edge_msg).unwrap();
  exp.export(&zero_ts).unwrap();
  exp.export(&make_msg(6, 6, "c", LoggerType::Info, &big)).unwrap();
  exp.export(&make_msg(7, 7, "c", LoggerType::Info, "after-shrink")).unwrap();
  exp.flush();
  assert_eq!(exp.last_error(), None);
  let lines: Vec<String> = std::fs::read_to_string(&pretty_path).unwrap().lines().map(str::to_owned).collect();
  assert!(!lines[0].contains('\r') && !lines[0].contains('\x1b') && !lines[0].contains('\u{202E}'));
  assert!(lines[0].starts_with("2023-11-14T22:13:20.042Z [W] \"auth role=admin\" "));
  assert!(lines[0].contains("\\r\\n[E] forged\\x1b[31m\\u{0085}\\u{2028}\\u{2029}\\u{202e}rtl"));
  assert!(lines[0].ends_with(" \"\" \"forged=k\"=v1 ok=plain"));
  assert_eq!(
    lines[1],
    "1970-01-01T23:59:59.999Z [T] café -9223372036854775808 9223372036854775807 0 0 18446744073709551615 false null 日本語 \"a\tb\" \"a\\\"b\\\\c\\u{0000}\\u{000b}\\u{000c}\\u{007f}\" \"a\u{00A0}b\" \"日本語\\u{202e}x\""
  );
  assert_eq!(lines[2], "1970-01-01T00:00:00.000Z [E] z ok");
  assert!(lines[3].contains(&big) && lines[4].contains("after-shrink"));

  // 2. Postcard framing, including >64 KiB shrink boundary.
  let pc_path = dir.path().join("frames.bin");
  let pexp = FileExporter::new(FileExporterConfig::new(&pc_path).with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Postcard))).unwrap();
  let m1 = make_msg(1, 100, "pc", LoggerType::Info, "frame-1");
  let m2 = make_msg(2, 200, "pc", LoggerType::Error, &"P".repeat(SHRINK_THRESHOLD + 1024));
  let m3 = make_msg(3, 300, "pc", LoggerType::Info, "frame-after-shrink");
  pexp.export(&m1).unwrap();
  pexp.export(&m2).unwrap();
  pexp.export(&m3).unwrap();
  pexp.flush();
  assert_eq!(decode_postcard_frames(&std::fs::read(&pc_path).unwrap()), vec![m1, m2, m3]);

  // 3. ExporterConfig timestamps=false + ansi=true end-to-end (including export_shared).
  let ansi_path = dir.path().join("ansi.log");
  let aexp = FileExporter::new(FileExporterConfig::new(&ansi_path).with_exporter_config(ExporterConfig::new().with_timestamps(false).with_ansi(true))).unwrap();
  aexp.export(&make_msg(1, 0, "ansi", LoggerType::Warn, "styled")).unwrap();
  aexp.export_shared(&Arc::new(make_msg(2, 0, "ansi", LoggerType::Debug, "shared"))).unwrap();
  aexp.flush();
  assert_eq!(std::fs::read_to_string(&ansi_path).unwrap(), "\x1b[33m[W]\x1b[0m ansi styled\n\x1b[36m[D]\x1b[0m ansi shared\n");

  // 4. JSON format: flat primitives, bidi sanitization, non-finite float rejection, and >64 KiB bidi scratch shrinking.
  #[cfg(feature = "json")]
  {
    let json_path = dir.path().join("out.jsonl");
    let jexp = FileExporter::new(FileExporterConfig::new(&json_path).with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Json))).unwrap();
    let mut bad_msg = make_msg(1, 0, "j", LoggerType::Info, "bad");
    bad_msg.args.push(LogValue::Float(f64::NAN));
    assert!(jexp.export(&bad_msg).unwrap_err().contains("non-finite"));

    let svc = service_clean();
    let r = rec(LoggerLevel::Trace);
    svc.register_exporter(r.clone());
    let log = svc.logger("svc\u{202E}admin").child([("bad", LogValue::Float(f64::INFINITY)), ("k", LogValue::Bool(true))]);
    log.info_fields(vec!["hi\u{2066}x".into(), LogValue::Int(-3), LogValue::Uint(7), LogValue::Null], [("bad", LogValue::Int(42))]);
    let snap = r.snapshot();
    jexp.export(&snap[0]).expect("shadowed Infinity must pass JSON validation");
    let big_bidi = format!("{}Z\u{202E}end", "J".repeat(SHRINK_THRESHOLD + 512));
    jexp.export(&make_msg(2, 1, "j", LoggerType::Info, &big_bidi)).unwrap();
    jexp.export(&make_msg(3, 2, "j", LoggerType::Info, "ok\u{2066}after")).unwrap();
    jexp.flush();
    let raw = std::fs::read_to_string(&json_path).unwrap();
    assert!(!raw.contains('\u{202E}') && !raw.contains('\u{2066}'));
    let lines: Vec<&str> = raw.lines().collect();
    assert_eq!(lines.len(), 3);
    let v: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(v["args"], serde_json::json!(["hi\\u{2066}x", -3, 7, null]));
    assert_eq!(v["bindings"], serde_json::json!({"bad": 42, "k": true}));
    let v2: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
    assert!(v2["args"][0].as_str().unwrap().ends_with("Z\\u{202e}end"));
    let v3: serde_json::Value = serde_json::from_str(lines[2]).unwrap();
    assert_eq!(v3["args"], serde_json::json!(["ok\\u{2066}after"]));
  }
  #[cfg(not(feature = "json"))]
  {
    let cexp = ConsoleExporter::with_config(ExporterConfig::new().with_format(OutputFormat::Json));
    let err = cexp.export(&make_msg(1, 0, "j", LoggerType::Info, "no-json")).unwrap_err();
    assert!(err.contains("requires the `json` feature"));
    assert_eq!(cexp.last_error().as_deref(), Some(err.as_str()));
  }
  // Smoke-check ConsoleExporter::with_config construction.
  let cexp = ConsoleExporter::with_config(ExporterConfig::new());
  assert_eq!(cexp.last_error(), None);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn file_exporter_formats_rotation_pruning_and_restart() {
  let dir = TempDir::new("file-rot");
  // Invalid configs rejected.
  for cfg in [
    FileExporterConfig::new(dir.path().join("z.log")).with_rotation(RotationPolicy::Size(0)),
    FileExporterConfig::new(dir.path().join("z.log")).with_rotation(RotationPolicy::DailyOrSize(0)),
    FileExporterConfig::new(dir.path().join("z.log")).with_max_files(Some(0)),
    FileExporterConfig::new(""),
    FileExporterConfig::new(format!("{}/", dir.path().display())),
  ] {
    let err = FileExporter::new(cfg).err().expect("invalid FileExporterConfig must be rejected");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
  }

  // Size rotation + max_files pruning + concurrent multi-thread writes.
  let rot_path = dir.path().join("app.log");
  let exp = Arc::new(FileExporter::new(FileExporterConfig::new(&rot_path).with_rotation(RotationPolicy::Size(120)).with_max_files(Some(3))).unwrap());
  let barrier = Arc::new(Barrier::new(4));
  let handles: Vec<_> = (0..4usize)
    .map(|t| {
      let (exp, b) = (Arc::clone(&exp), Arc::clone(&barrier));
      std::thread::spawn(move || {
        b.wait();
        for i in 0..25usize {
          exp.export(&make_msg((t * 25 + i + 1) as u64, 1_700_000_000_000 + i as u64, "w", LoggerType::Info, &format!("t{t}-i{i:02}-payload-0123456789"))).unwrap();
        }
      })
    })
    .collect();
  for h in handles {
    h.join().unwrap();
  }
  exp.flush();
  let archives = list_rotated(dir.path(), "app.log.");
  assert!(!archives.is_empty() && archives.len() <= 3, "expected 1..=3 archives, got {}", archives.len());
  for p in archives.iter().map(|n| dir.path().join(n)).chain(std::iter::once(rot_path.clone())) {
    for line in std::fs::read_to_string(&p).unwrap().lines() {
      assert!(line.contains("[I] w t") && line.ends_with("-payload-0123456789"));
    }
  }

  // Daily rotation + restart sequence jump past existing archives.
  let daily_dir = TempDir::new("file-daily");
  let daily_path = daily_dir.path().join("d.log");
  std::fs::write(daily_dir.path().join("d.log.1970-01-02.000001"), "old1\n").unwrap();
  std::fs::write(daily_dir.path().join("d.log.1970-01-02.000005"), "old5\n").unwrap();
  {
    let dexp = FileExporter::new(FileExporterConfig::new(&daily_path).with_rotation(RotationPolicy::DailyOrSize(1024))).unwrap();
    dexp.export(&make_msg(1, DAY_MS + 1000, "d", LoggerType::Info, "day1")).unwrap();
    dexp.export(&make_msg(2, 2 * DAY_MS + 1000, "d", LoggerType::Info, "day2")).unwrap();
    dexp.flush();
  }
  let daily_archives = list_rotated(daily_dir.path(), "d.log.1970-01-02.");
  assert!(daily_archives.contains(&"d.log.1970-01-02.000006".to_owned()), "got {daily_archives:?}");
  assert!(std::fs::read_to_string(&daily_path).unwrap().contains("day2"));

  // Postcard file rotation preserves framed messages.
  let pc_dir = TempDir::new("file-pc");
  let pc_path = pc_dir.path().join("pc.bin");
  {
    let pexp = FileExporter::new(FileExporterConfig::new(&pc_path).with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Postcard)).with_rotation(RotationPolicy::Size(64))).unwrap();
    pexp.export(&make_msg(1, 1000, "pc", LoggerType::Info, "first-framed-message-0123456789")).unwrap();
    pexp.export(&make_msg(2, 2000, "pc", LoggerType::Info, "second-framed-message-0123456789")).unwrap();
    pexp.flush();
  }
  let pc_archives = list_rotated(pc_dir.path(), "pc.bin.");
  assert_eq!(pc_archives.len(), 1);
  assert_eq!(decode_postcard_frames(&std::fs::read(pc_dir.path().join(&pc_archives[0])).unwrap()).len(), 1);
  assert_eq!(decode_postcard_frames(&std::fs::read(&pc_path).unwrap()).len(), 1);

  // Pure RotationPolicy::Daily rotates only on day change, and max_files=Some(1) keeps the newest archive.
  let pure_daily_dir = TempDir::new("file-pure-daily");
  let pure_daily_path = pure_daily_dir.path().join("pd.log");
  {
    let exp = FileExporter::new(FileExporterConfig::new(&pure_daily_path).with_rotation(RotationPolicy::Daily).with_max_files(Some(1))).unwrap();
    exp.export(&make_msg(1, DAY_MS + 1, "pd", LoggerType::Info, &"A".repeat(256))).unwrap();
    exp.export(&make_msg(2, DAY_MS + 2, "pd", LoggerType::Info, &"B".repeat(256))).unwrap();
    exp.flush();
    assert!(list_rotated(pure_daily_dir.path(), "pd.log.").is_empty(), "same-day writes must not rotate under Daily");
    exp.export(&make_msg(3, 2 * DAY_MS + 1, "pd", LoggerType::Info, "day2")).unwrap();
    exp.export(&make_msg(4, 3 * DAY_MS + 1, "pd", LoggerType::Info, "day3")).unwrap();
    exp.flush();
  }
  assert_eq!(list_rotated(pure_daily_dir.path(), "pd.log."), vec!["pd.log.1970-01-03.000001".to_owned()]);
  assert!(std::fs::read_to_string(&pure_daily_path).unwrap().contains("day3"));

  // RotationPolicy::None never rotates across day boundaries or large writes.
  let none_dir = TempDir::new("file-none");
  let none_path = none_dir.path().join("n.log");
  {
    let exp = FileExporter::new(FileExporterConfig::new(&none_path).with_rotation(RotationPolicy::None)).unwrap();
    exp.export(&make_msg(1, DAY_MS + 1, "n", LoggerType::Info, "day1")).unwrap();
    exp.export(&make_msg(2, 5 * DAY_MS + 1, "n", LoggerType::Info, "day5")).unwrap();
    exp.flush();
  }
  assert!(list_rotated(none_dir.path(), "n.log.").is_empty());
  let none_text = std::fs::read_to_string(&none_path).unwrap();
  assert!(none_text.contains("day1") && none_text.contains("day5"));

  // FileExporter JSON validation/error-path (both with and without `json` feature).
  let json_dir = TempDir::new("file-json");
  let json_path = json_dir.path().join("j.ndjson");
  let jexp = FileExporter::new(FileExporterConfig::new(&json_path).with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Json))).unwrap();
  #[cfg(feature = "json")]
  {
    let mut bad = make_msg(1, 0, "fj", LoggerType::Info, "bad");
    bad.args.push(LogValue::Float(f64::NEG_INFINITY));
    let err = jexp.export(&bad).unwrap_err();
    assert!(err.contains("non-finite"));
    assert_eq!(jexp.last_error().as_deref(), Some(err.as_str()));
    jexp.export(&make_msg(2, 10, "fj", LoggerType::Info, "good-json")).unwrap();
    jexp.flush();
    let v: serde_json::Value = serde_json::from_str(std::fs::read_to_string(&json_path).unwrap().trim()).unwrap();
    assert_eq!(v["args"], serde_json::json!(["good-json"]));
  }
  #[cfg(not(feature = "json"))]
  {
    let err = jexp.export(&make_msg(1, 0, "fj", LoggerType::Info, "no-json")).unwrap_err();
    assert!(err.contains("requires the `json` feature"));
    assert_eq!(jexp.last_error().as_deref(), Some(err.as_str()));
  }
}

#[cfg(all(not(target_arch = "wasm32"), unix))]
#[test]
fn file_exporter_rejects_symlinks_and_fifos_and_preserves_symlink_archives() {
  let dir = TempDir::new("unix-sec");
  let outside = TempDir::new("unix-outside");
  let victim = outside.path().join("victim.log");
  std::fs::write(&victim, "untouched\n").unwrap();

  // 1. Leaf symlink and parent symlink rejected on open.
  let leaf_sym = dir.path().join("leaf.log");
  symlink(&victim, &leaf_sym).unwrap();
  let leaf_err = FileExporter::new(FileExporterConfig::new(&leaf_sym)).err().expect("leaf symlink must be rejected");
  assert_eq!(leaf_err.kind(), std::io::ErrorKind::InvalidInput);
  assert!(leaf_err.to_string().contains("must not be a symlink"), "unexpected leaf symlink error: {leaf_err}");

  let parent_sym = dir.path().join("symdir");
  symlink(outside.path(), &parent_sym).unwrap();
  let parent_err = FileExporter::new(FileExporterConfig::new(parent_sym.join("child.log"))).err().expect("parent symlink must be rejected");
  assert_eq!(parent_err.kind(), std::io::ErrorKind::InvalidInput);
  assert!(parent_err.to_string().contains("must not be a symlink"), "unexpected parent symlink error: {parent_err}");

  // 2. Rotation rejects swapped symlink without touching victim, then recovers.
  let active = dir.path().join("active.log");
  let exp = FileExporter::new(FileExporterConfig::new(&active).with_rotation(RotationPolicy::Size(64)).with_max_files(Some(1))).unwrap();
  exp.export(&make_msg(1, DAY_MS, "s", LoggerType::Info, "initial-record-padding-0123456789abcdef")).unwrap();
  exp.flush();
  // Place a symlinked archive name that prune_archives must skip rather than unlink.
  let sym_archive = dir.path().join("active.log.1970-01-01.000001");
  symlink(&victim, &sym_archive).unwrap();

  std::fs::remove_file(&active).unwrap();
  symlink(&victim, &active).unwrap();
  exp.export(&make_msg(2, DAY_MS + 1, "s", LoggerType::Info, "trigger-symlink-rot-0123456789abcdef012345")).unwrap();
  exp.flush();
  assert_eq!(std::fs::read_to_string(&victim).unwrap(), "untouched\n");

  std::fs::remove_file(&active).unwrap();
  exp.export(&make_msg(3, DAY_MS + 2, "s", LoggerType::Info, "recovered-after-unlink-0123456789abcdef")).unwrap();
  exp.flush();
  assert!(std::fs::read_to_string(&active).unwrap().contains("recovered-after-unlink"));
  assert!(sym_archive.symlink_metadata().unwrap().file_type().is_symlink(), "prune_archives must not unlink symlink");

  // 3. FIFO rejected immediately without hanging (no reader).
  let fifo = dir.path().join("trap.fifo");
  assert!(Command::new("mkfifo").arg(&fifo).status().unwrap().success());
  let (res_tx, res_rx) = mpsc::sync_channel(1);
  let fifo_path = fifo.clone();
  let handle = std::thread::spawn(move || {
    let _ = res_tx.send(FileExporter::new(FileExporterConfig::new(&fifo_path)).err());
  });
  let err = res_rx.recv_timeout(Duration::from_secs(10)).expect("FIFO open must not block without a reader").expect("FIFO must be rejected");
  handle.join().unwrap();
  assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
}

#[cfg(all(not(target_arch = "wasm32"), feature = "json"))]
#[test]
fn json_escapes_all_c1_control_characters() {
  let dir = TempDir::new("json-c1");
  let json_path = dir.path().join("c1.jsonl");
  let jexp = FileExporter::new(FileExporterConfig::new(&json_path).with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Json))).unwrap();

  let all_c1: String = ('\u{0080}'..='\u{009F}').collect();
  let msg = Message {
    sn: 1,
    ts: 1_700_000_000_000,
    name: Arc::from("svc\u{009B}31mname"),
    kind: LoggerType::Warn,
    level: LoggerLevel::Warn.as_u8(),
    args: vec![LogValue::from(format!("prefix-{all_c1}-café")), LogValue::from("csi\u{009B}2Jnel\u{0085}end")],
    bindings: Bindings::from(BTreeMap::from([("k\u{0080}ey".into(), LogValue::from("v\u{009F}al")), ("plain".into(), LogValue::from("ascii"))])),
  };
  jexp.export(&msg).unwrap();
  jexp.flush();
  jexp.shutdown();

  let raw = std::fs::read_to_string(&json_path).unwrap();
  assert!(!raw.chars().any(|c| matches!(c, '\u{0080}'..='\u{009F}')), "raw JSON must not contain unescaped C1 control characters: {raw:?}");
  for code in 0x80u32..=0x9Fu32 {
    let needle = format!("\\u00{code:02x}");
    assert!(raw.contains(&needle), "expected {needle} in JSON output: {raw}");
  }
  let parsed: serde_json::Value = serde_json::from_str(raw.trim()).expect("JSON with C1 escapes must remain valid JSON");
  assert_eq!(parsed["name"], "svc\u{009B}31mname");
  assert_eq!(parsed["args"][0], format!("prefix-{all_c1}-café"));
  assert_eq!(parsed["args"][1], "csi\u{009B}2Jnel\u{0085}end");
  assert_eq!(parsed["bindings"]["k\u{0080}ey"], "v\u{009F}al");
  assert_eq!(parsed["bindings"]["plain"], "ascii");
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn disabled_level_fast_path_skips_allocation_and_sequence_numbers() {
  // 1. Per-target env filter with explicit default: Trace is above global max (Debug), so it short-circuits in O(1).
  let svc = service_clean();
  let exp = Arc::new(RecordingExporter::new(ExporterConfig::new()));
  svc.register_exporter(exp.clone());
  svc.set_level_filter(Some(LogLevelFilter::parse("warn,app:http=debug").unwrap()));

  let mut http = svc.logger("app:http");
  let other = svc.logger("other");
  http.warn(vec!["first".into()]);
  assert_eq!(exp.snapshot()[0].sn, 1);

  // Disabled above global max (Trace) and disabled by target (other Debug) must not allocate messages or advance sn.
  assert!(!http.is_enabled(LoggerLevel::Trace.as_u8()));
  assert!(!other.is_enabled(LoggerLevel::Debug.as_u8()));
  assert!(!other.is_enabled(LoggerLevel::Trace.as_u8()));
  http.trace(vec!["dropped-trace".into()]);
  http.trace_fields(vec!["dropped-trace-fields".into()], [("k", LogValue::from("v"))]);
  other.debug(vec!["dropped-other-debug".into()]);

  // Even with a higher per-logger override, explicit env default prevents fallback to override.
  http.level = Some(LoggerLevel::Trace.as_u8());
  assert!(!http.is_enabled(LoggerLevel::Trace.as_u8()));
  http.trace(vec!["still-dropped".into()]);

  http.debug(vec!["second".into()]);
  let snap = exp.snapshot();
  assert_eq!(snap.len(), 2);
  assert_eq!(snap[1].sn, 2, "disabled logs must not allocate Messages or consume sequence numbers");

  // 2. Per-target env filter WITHOUT default: unmatched target falls back to level override when present.
  svc.set_level_filter(Some(LogLevelFilter::parse("app:http=error").unwrap()));
  let mut custom = svc.logger("custom");
  assert!(!custom.is_enabled(LoggerLevel::Trace.as_u8()));
  custom.level = Some(LoggerLevel::Trace.as_u8());
  assert!(custom.is_enabled(LoggerLevel::Trace.as_u8()));
  custom.trace(vec!["override-allowed".into()]);
  assert_eq!(exp.len(), 3);

  // 3. Dynamic exporter with explicit default + target rule: levels above max short-circuit.
  let svc2 = service_clean();
  let dyn_cfg = ExporterConfig { levels: Some(HashMap::from([("default".into(), LoggerLevel::Error.as_u8()), ("net".into(), LoggerLevel::Info.as_u8())])), ..ExporterConfig::default() };
  let dyn_exp = Arc::new(RecordingExporter::new(dyn_cfg));
  svc2.register_exporter(dyn_exp.clone());
  let net = svc2.logger("net:tcp");
  assert!(net.is_enabled(LoggerLevel::Info.as_u8()));
  assert!(!net.is_enabled(LoggerLevel::Debug.as_u8()));
  assert!(!net.is_enabled(LoggerLevel::Trace.as_u8()));
  net.debug(vec!["dropped".into()]);
  net.info(vec!["kept".into()]);
  assert_eq!(dyn_exp.len(), 1);
  assert_eq!(dyn_exp.snapshot()[0].sn, 1);
}

#[tokio::test(flavor = "current_thread")]
async fn drop_is_non_blocking_on_tokio_current_thread_runtime() {
  let dir = TempDir::new("tokio-drop-ct");
  let path = dir.path().join("async.log");
  let fexp = FileExporter::new(FileExporterConfig::new(&path).with_rotation(RotationPolicy::Size(1024)).with_max_files(Some(3))).unwrap();
  let cexp = ConsoleExporter::with_config(ExporterConfig::new());
  for i in 0..64u64 {
    fexp.export(&make_msg(i + 1, 1_700_000_000_000 + i, "rt", LoggerType::Info, &format!("async-drop-payload-{i:04}"))).unwrap();
  }
  let sibling_ran = Arc::new(AtomicBool::new(false));
  let flag = Arc::clone(&sibling_ran);
  let sibling = tokio::spawn(async move {
    tokio::task::yield_now().await;
    flag.store(true, Ordering::Release);
    42usize
  });
  drop(fexp);
  drop(cexp);

  // Verify sibling async task still runs cleanly on the same current_thread runtime and records flushed.
  let done = tokio::time::timeout(Duration::from_secs(5), sibling).await.expect("sibling task timed out").unwrap();
  assert_eq!(done, 42);
  assert!(sibling_ran.load(Ordering::Acquire));
  let mut total_lines = std::fs::read_to_string(&path).unwrap().lines().count();
  for name in list_rotated(dir.path(), "async.log.") {
    total_lines += std::fs::read_to_string(dir.path().join(name)).unwrap().lines().count();
  }
  assert_eq!(total_lines, 64);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn drop_is_non_blocking_on_tokio_multi_thread_runtime() {
  let dir = TempDir::new("tokio-drop-mt");
  let path = dir.path().join("mt.log");
  let svc = service_clean();
  let fexp = Arc::new(FileExporter::new(FileExporterConfig::new(&path)).unwrap());
  svc.register_exporter(fexp.clone());
  let log = svc.logger("mt");
  for i in 0..32usize {
    log.info(vec![format!("mt-msg-{i}").into()]);
  }
  let barrier = Arc::new(Barrier::new(2));
  let sibling_barrier = Arc::clone(&barrier);
  let sibling = tokio::spawn(async move {
    tokio::time::timeout(Duration::from_secs(5), tokio::task::spawn_blocking(move || sibling_barrier.wait())).await.expect("sibling barrier timed out").unwrap();
    tokio::task::yield_now().await;
    7usize
  });
  drop(log);
  drop(fexp);
  drop(svc);
  barrier.wait();
  assert_eq!(tokio::time::timeout(Duration::from_secs(5), sibling).await.expect("sibling task timed out").unwrap(), 7);
  assert_eq!(std::fs::read_to_string(&path).unwrap().lines().count(), 32);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn buffered_file_exporter_cached_rotation_and_pruning_across_many_rotations() {
  let dir = TempDir::new("cached-rot");
  let path = dir.path().join("many.log");
  // Unrelated file in the same directory must never be touched by cached pruning.
  let unrelated = dir.path().join("README.txt");
  std::fs::write(&unrelated, "keep-me\n").unwrap();

  let exp = FileExporter::new(FileExporterConfig::new(&path).with_rotation(RotationPolicy::Size(90)).with_max_files(Some(3))).unwrap();
  for i in 1..=60u64 {
    exp.export(&make_msg(i, 1_700_000_000_000 + i, "rot", LoggerType::Info, &format!("record-{i:03}-padding-0123456789abcdef"))).unwrap();
  }
  exp.flush();
  exp.shutdown();

  assert_eq!(exp.last_error(), None);
  let archives = list_rotated(dir.path(), "many.log.");
  assert_eq!(archives.len(), 3, "cached pruning must enforce max_files=3, got {archives:?}");
  // Archives should be the 3 highest sequence numbers.
  let seqs: Vec<u64> = archives.iter().map(|n| n.rsplit('.').next().unwrap().parse::<u64>().unwrap()).collect();
  assert_eq!(seqs[1], seqs[0] + 1);
  assert_eq!(seqs[2], seqs[1] + 1);
  assert!(seqs[0] > 10, "expected many rotations to have pruned earlier archives, got {seqs:?}");
  assert_eq!(std::fs::read_to_string(&unrelated).unwrap(), "keep-me\n");
  let active = std::fs::read_to_string(&path).unwrap();
  assert!(active.contains("record-060-padding-0123456789abcdef"));
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn logger_flush_delegates_to_service_and_flushes_file_exporter() {
  let dir = TempDir::new("logger-flush");
  let path = dir.path().join("app.log");
  let svc = LoggerService::new();
  if let Some(cid) = svc.console_exporter_id() {
    svc.remove_exporter(cid);
  }
  let flushes = Arc::new(AtomicUsize::new(0));
  struct CountFlushExporter(Arc<AtomicUsize>);
  impl Exporter for CountFlushExporter {
    fn export(&self, _: &Message) -> Result<(), String> {
      Ok(())
    }
    fn flush(&self) {
      self.0.fetch_add(1, Ordering::AcqRel);
    }
  }
  svc.register_exporter(Arc::new(CountFlushExporter(Arc::clone(&flushes))));
  let file_exp = Arc::new(FileExporter::new(FileExporterConfig::new(&path)).unwrap());
  svc.register_exporter(file_exp);

  let root_log = svc.logger("app");
  let child_log = root_log.child([("req", LogValue::String("42".into()))]);
  root_log.info(vec![LogValue::String("root-msg".into())]);
  child_log.info(vec![LogValue::String("child-msg".into())]);

  child_log.flush();
  assert_eq!(flushes.load(Ordering::Acquire), 1);
  let content = std::fs::read_to_string(&path).unwrap();
  assert!(content.contains("root-msg") && content.contains("child-msg"), "expected flushed file records, got: {content}");

  root_log.flush();
  assert_eq!(flushes.load(Ordering::Acquire), 2);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn backpressure_config_defaults_and_zero_queue_capacity_rejected() {
  assert_eq!(BackpressureMode::default(), BackpressureMode::Lossy);
  let default_cfg = ExporterConfig::default();
  assert_eq!(default_cfg.queue_capacity, DEFAULT_QUEUE_CAPACITY);
  assert_eq!(default_cfg.backpressure, BackpressureMode::Lossy);

  let custom_cfg = ExporterConfig::new().with_queue_capacity(16).with_backpressure(BackpressureMode::Block);
  assert_eq!(custom_cfg.queue_capacity, 16);
  assert_eq!(custom_cfg.backpressure, BackpressureMode::Block);

  // Default Exporter::dropped_count() returns 0 through trait object.
  let dyn_rec: Arc<dyn Exporter> = rec(LoggerLevel::Info);
  assert_eq!(dyn_rec.dropped_count(), 0);
  let dyn_console: Arc<dyn Exporter> = Arc::new(ConsoleExporter::new());
  assert_eq!(dyn_console.dropped_count(), 0);

  let dir = TempDir::new("zero-qcap");
  let path = dir.path().join("zero.log");
  let err = FileExporter::new(FileExporterConfig::new(&path).with_exporter_config(ExporterConfig::new().with_queue_capacity(0))).err().expect("queue_capacity == 0 must be rejected");
  assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn file_exporter_lossy_burst_reports_exact_dropped_count() {
  let dir = TempDir::new("lossy-file");
  let path = dir.path().join("burst.log");
  let cfg = ExporterConfig::new().with_queue_capacity(1).with_backpressure(BackpressureMode::Lossy);
  let exp = Arc::new(FileExporter::new(FileExporterConfig::new(&path).with_exporter_config(cfg)).unwrap());

  // Warm up and park the worker before launching synchronized burst waves so OnceLock init does not serialize producers.
  exp.export(&make_msg(0, 1_700_000_000_000, "burst", LoggerType::Info, "warmup")).unwrap();
  exp.flush();

  const THREADS: usize = 8;
  const WAVES: usize = 32;
  const PER_WAVE: usize = 64;
  let wave_barrier = Arc::new(Barrier::new(THREADS));
  let oks = Arc::new(AtomicU64::new(1));
  let errs = Arc::new(AtomicU64::new(0));
  let attempted = Arc::new(AtomicU64::new(1));
  let payload = "X".repeat(256);

  let handles: Vec<_> = (0..THREADS)
    .map(|t| {
      let (exp, b, oks, errs, attempted, payload) = (Arc::clone(&exp), Arc::clone(&wave_barrier), Arc::clone(&oks), Arc::clone(&errs), Arc::clone(&attempted), payload.clone());
      std::thread::spawn(move || {
        for wave in 0..WAVES {
          let is_leader = b.wait().is_leader();
          if errs.load(Ordering::Acquire) > 0 {
            break;
          }
          if is_leader {
            exp.flush();
          }
          b.wait();
          for i in 0..PER_WAVE {
            let sn = ((wave * THREADS + t) * PER_WAVE + i + 1) as u64;
            let msg = make_msg(sn, 1_700_000_000_000 + sn, "burst", LoggerType::Info, &payload);
            attempted.fetch_add(1, Ordering::Relaxed);
            match exp.export(&msg) {
              Ok(()) => {
                oks.fetch_add(1, Ordering::Relaxed);
              }
              Err(e) => {
                assert_eq!(e, "file exporter queue full; record dropped");
                errs.fetch_add(1, Ordering::Release);
              }
            }
          }
        }
      })
    })
    .collect();
  for h in handles {
    h.join().unwrap();
  }
  exp.flush();
  exp.shutdown();

  let total_ok = oks.load(Ordering::Acquire);
  let total_err = errs.load(Ordering::Acquire);
  let total_attempted = attempted.load(Ordering::Acquire);
  assert!(total_err > 0, "expected barriered burst waves with queue_capacity=1 to trigger drops");
  assert_eq!(exp.dropped_count(), total_err);
  let dyn_exp: Arc<dyn Exporter> = exp.clone();
  assert_eq!(dyn_exp.dropped_count(), total_err);
  let written_lines = std::fs::read_to_string(&path).unwrap().lines().count() as u64;
  assert_eq!(written_lines, total_ok);
  assert_eq!(written_lines + exp.dropped_count(), total_attempted);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn console_exporter_lossy_burst_reports_exact_dropped_count() {
  let cfg = ExporterConfig::new().with_queue_capacity(1).with_backpressure(BackpressureMode::Lossy);
  let exp = Arc::new(ConsoleExporter::with_config(cfg));

  // Warm up and park the dedicated console worker before launching synchronized burst waves.
  exp.export(&make_msg(0, 1_700_000_000_000, "c", LoggerType::Info, "warmup")).unwrap();
  exp.flush();

  const THREADS: usize = 8;
  const WAVES: usize = 32;
  const PER_WAVE: usize = 64;
  let wave_barrier = Arc::new(Barrier::new(THREADS));
  let errs = Arc::new(AtomicU64::new(0));

  let handles: Vec<_> = (0..THREADS)
    .map(|t| {
      let (exp, b, errs) = (Arc::clone(&exp), Arc::clone(&wave_barrier), Arc::clone(&errs));
      std::thread::spawn(move || {
        for wave in 0..WAVES {
          let is_leader = b.wait().is_leader();
          if errs.load(Ordering::Acquire) > 0 {
            break;
          }
          if is_leader {
            exp.flush();
          }
          b.wait();
          for i in 0..PER_WAVE {
            let sn = ((wave * THREADS + t) * PER_WAVE + i + 1) as u64;
            let msg = make_msg(sn, 1_700_000_000_000 + sn, "c", LoggerType::Info, "b");
            if let Err(e) = exp.export(&msg) {
              assert_eq!(e, "console exporter queue full; record dropped");
              errs.fetch_add(1, Ordering::Release);
            }
          }
        }
      })
    })
    .collect();
  for h in handles {
    h.join().unwrap();
  }
  exp.flush();

  let total_err = errs.load(Ordering::Acquire);
  assert!(total_err > 0, "expected barriered console burst waves with queue_capacity=1 to trigger drops");
  assert_eq!(exp.dropped_count(), total_err);
  let dyn_exp: Arc<dyn Exporter> = exp.clone();
  assert_eq!(dyn_exp.dropped_count(), total_err);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn file_exporter_block_mode_delivers_all_records_losslessly() {
  let dir = TempDir::new("block-file");
  let path = dir.path().join("lossless.log");
  let cfg = ExporterConfig::new().with_queue_capacity(2).with_backpressure(BackpressureMode::Block);
  let exp = Arc::new(FileExporter::new(FileExporterConfig::new(&path).with_exporter_config(cfg)).unwrap());

  const THREADS: usize = 4;
  const PER_THREAD: usize = 250;
  let barrier = Arc::new(Barrier::new(THREADS));

  let handles: Vec<_> = (0..THREADS)
    .map(|t| {
      let (exp, b) = (Arc::clone(&exp), Arc::clone(&barrier));
      std::thread::spawn(move || {
        b.wait();
        for i in 0..PER_THREAD {
          let msg = make_msg((t * PER_THREAD + i + 1) as u64, 1_700_000_000_000 + i as u64, "audit", LoggerType::Info, &format!("rec-{t}-{i}"));
          exp.export(&msg).expect("Block mode must not drop records");
        }
      })
    })
    .collect();
  for h in handles {
    h.join().unwrap();
  }
  exp.flush();
  exp.shutdown();

  assert_eq!(exp.dropped_count(), 0);
  let dyn_exp: Arc<dyn Exporter> = exp.clone();
  assert_eq!(dyn_exp.dropped_count(), 0);
  assert_eq!(exp.last_error(), None);
  let written_lines = std::fs::read_to_string(&path).unwrap().lines().count();
  assert_eq!(written_lines, THREADS * PER_THREAD);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn console_exporter_zero_queue_capacity_normalizes_without_spurious_drops() {
  let exp = ConsoleExporter::with_config(ExporterConfig::new().with_queue_capacity(0));
  assert_eq!(exp.config().queue_capacity, DEFAULT_QUEUE_CAPACITY);

  for i in 1..=128u64 {
    let msg = make_msg(i, 1_700_000_000_000 + i, "norm", LoggerType::Info, "zero-cap");
    exp.export(&msg).expect("normalized ConsoleExporter must not drop small bursts");
  }
  exp.flush();

  assert_eq!(exp.dropped_count(), 0);
  assert_eq!(exp.last_error(), None);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn file_exporter_flushes_periodically_under_continuous_writes() {
  let dir = TempDir::new("periodic-flush");
  let path = dir.path().join("continuous.log");
  let cfg = ExporterConfig::new().with_timestamps(false).with_queue_capacity(64).with_backpressure(BackpressureMode::Block);
  let exp = Arc::new(FileExporter::new(FileExporterConfig::new(&path).with_exporter_config(cfg)).unwrap());

  // Phase 1: small burst (< 8 KiB total) so BufWriter cannot auto-flush;
  // only WORKER_FLUSH_INTERVAL (50ms) can flush data to disk.
  let sent = Arc::new(AtomicU64::new(0));
  for i in 1..=4u64 {
    let msg = make_msg(i, 1_700_000_000_000 + i, "p", LoggerType::Info, "x");
    exp.export(&msg).expect("Block mode write must succeed");
    sent.fetch_add(1, Ordering::Release);
  }

  let deadline = Instant::now() + Duration::from_secs(2);
  while std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0) == 0 {
    assert!(Instant::now() < deadline, "expected periodic flush under idle small writes before deadline");
    std::thread::park_timeout(Duration::from_millis(5));
  }
  let paced_bytes = std::fs::metadata(&path).unwrap().len();
  assert!(paced_bytes > 0 && paced_bytes < 8_192, "expected sub-buffer periodic flush, got {paced_bytes} bytes");

  // Phase 2: continuous unpaced writes keeping worker draining past WORKER_FLUSH_INTERVAL.
  let stop_flag = Arc::new(AtomicBool::new(false));
  let (exp_u, stop_u, sent_u) = (Arc::clone(&exp), Arc::clone(&stop_flag), Arc::clone(&sent));
  let fast_producer = std::thread::spawn(move || {
    let mut i = 10_000u64;
    while !stop_u.load(Ordering::Acquire) {
      let msg = make_msg(i, 1_700_000_000_000 + i, "c", LoggerType::Info, "y");
      exp_u.export(&msg).expect("Block mode continuous write must succeed");
      sent_u.fetch_add(1, Ordering::Release);
      i += 1;
    }
  });

  let before_fast = std::fs::metadata(&path).unwrap().len();
  let fast_deadline = Instant::now() + Duration::from_secs(2);
  while std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0) <= before_fast {
    assert!(Instant::now() < fast_deadline, "expected periodic flush under continuous writes before deadline");
    std::thread::park_timeout(Duration::from_millis(5));
  }
  stop_flag.store(true, Ordering::Release);
  fast_producer.join().unwrap();

  exp.flush();
  exp.shutdown();

  assert_eq!(exp.last_error(), None);
  let total_sent = sent.load(Ordering::Acquire) as usize;
  let written_lines = std::fs::read_to_string(&path).unwrap().lines().count();
  assert_eq!(written_lines, total_sent);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn dedicated_console_exporter_drains_and_flushes_on_drop_in_subprocess() {
  const CHILD_ENV: &str = "CORDIS_TEST_DEDICATED_CONSOLE_SHUTDOWN_CHILD";
  const COUNT: usize = 24;

  if std::env::var_os(CHILD_ENV).is_some() {
    let svc = service_clean();
    let cfg = ExporterConfig::new().with_timestamps(false).with_queue_capacity(64).with_backpressure(BackpressureMode::Block).with_default_level(LoggerLevel::Trace.as_u8());
    let exp = Arc::new(ConsoleExporter::with_config(cfg));
    svc.register_exporter(exp.clone());
    let log = svc.logger("sub");
    for i in 0..COUNT {
      log.info(vec![format!("dedicated-out-{i:02}").into()]);
      if i % 2 == 0 {
        log.warn(vec![format!("dedicated-err-{i:02}").into()]);
      } else {
        log.error(vec![format!("dedicated-err-{i:02}").into()]);
      }
    }
    assert_eq!(exp.dropped_count(), 0);
    drop(log);
    drop(exp);
    drop(svc);
    std::process::exit(0);
  }

  let output = run_child_test("dedicated_console_exporter_drains_and_flushes_on_drop_in_subprocess", CHILD_ENV);

  let stdout = String::from_utf8(output.stdout).unwrap();
  let stderr = String::from_utf8(output.stderr).unwrap();
  for i in 0..COUNT {
    let expected_out = format!("[I] sub dedicated-out-{i:02}\n");
    assert!(stdout.contains(&expected_out), "missing stdout record {expected_out:?} in:\n{stdout}");
    let expected_err = if i % 2 == 0 { format!("[W] sub dedicated-err-{i:02}") } else { format!("[E] sub dedicated-err-{i:02}") };
    assert!(stderr.lines().any(|line| line == expected_err), "missing stderr record {expected_err:?} in:\n{stderr}");
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn unused_dedicated_console_exporter_drops_without_spawning_worker() {
  const CHILD_ENV: &str = "CORDIS_TEST_UNUSED_DEDICATED_CONSOLE_CHILD";

  if std::env::var_os(CHILD_ENV).is_some() {
    #[cfg(target_os = "linux")]
    let has_console_worker = || has_worker_thread(|name| name == "cordis-console");

    #[cfg(target_os = "linux")]
    assert!(!has_console_worker(), "unexpected pre-existing cordis-console worker thread");

    let cfg = ExporterConfig::new().with_queue_capacity(32).with_backpressure(BackpressureMode::Block);
    let exp = ConsoleExporter::with_config(cfg);
    assert_eq!(exp.dropped_count(), 0);
    assert_eq!(exp.last_error(), None);
    exp.flush();

    #[cfg(target_os = "linux")]
    assert!(!has_console_worker(), "unused dedicated ConsoleExporter must not spawn worker thread");

    drop(exp);

    #[cfg(target_os = "linux")]
    assert!(!has_console_worker(), "dropping unused dedicated ConsoleExporter must not spawn worker thread");

    std::process::exit(0);
  }

  let _ = run_child_test("unused_dedicated_console_exporter_drops_without_spawning_worker", CHILD_ENV);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn file_exporter_drop_flushes_and_joins_worker() {
  const CHILD_ENV: &str = "CORDIS_TEST_FILE_DROP_FLUSH_CHILD";
  const COUNT: usize = 32;

  if std::env::var_os(CHILD_ENV).is_some() {
    #[cfg(target_os = "linux")]
    let has_file_worker = || has_worker_thread(|name| name == "cordis-file");

    let dir = TempDir::new("file-drop-flush");
    let path = dir.path().join("drop.log");
    {
      let cfg = ExporterConfig::new().with_timestamps(false).with_queue_capacity(64).with_backpressure(BackpressureMode::Block);
      let exp = FileExporter::new(FileExporterConfig::new(&path).with_exporter_config(cfg)).unwrap();
      for i in 0..COUNT {
        exp.export(&make_msg((i + 1) as u64, 1_700_000_000_000 + i as u64, "drop", LoggerType::Info, &format!("drop-rec-{i:03}"))).unwrap();
      }
      // Drop without calling flush() or shutdown().
    }

    #[cfg(target_os = "linux")]
    assert!(!has_file_worker(), "dropping FileExporter must join the cordis-file worker thread");

    let content = std::fs::read_to_string(&path).unwrap();
    let lines: Vec<&str> = content.lines().collect();
    assert_eq!(lines.len(), COUNT, "all buffered records must be flushed on drop");
    for (i, line) in lines.iter().enumerate() {
      assert_eq!(*line, format!("[I] drop drop-rec-{i:03}"));
    }
    std::process::exit(0);
  }

  let _ = run_child_test("file_exporter_drop_flushes_and_joins_worker", CHILD_ENV);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn file_exporter_pre_init_shutdown_prevents_writes_and_worker_spawn() {
  const CHILD_ENV: &str = "CORDIS_TEST_FILE_PRE_INIT_SHUTDOWN_CHILD";

  if std::env::var_os(CHILD_ENV).is_some() {
    #[cfg(target_os = "linux")]
    let has_file_worker = || has_worker_thread(|name| name == "cordis-file");

    #[cfg(target_os = "linux")]
    assert!(!has_file_worker(), "unexpected pre-existing cordis-file worker thread");

    let dir = TempDir::new("file-pre-init");
    let path = dir.path().join("closed.log");
    let exp = FileExporter::new(FileExporterConfig::new(&path)).unwrap();

    // Shutdown before first write must permanently close without spawning a worker.
    exp.shutdown();
    assert_eq!(exp.last_error(), None);
    #[cfg(target_os = "linux")]
    assert!(!has_file_worker(), "pre-init shutdown must not spawn cordis-file worker");

    let err = exp.export(&make_msg(1, 1_700_000_000_001, "pre", LoggerType::Info, "after-shutdown")).unwrap_err();
    assert!(err.contains("worker disconnected"), "unexpected error: {err}");
    assert_eq!(exp.last_error().as_deref(), Some(err.as_str()));
    #[cfg(target_os = "linux")]
    assert!(!has_file_worker(), "write after pre-init shutdown must not spawn cordis-file worker");

    // Repeated flush/shutdown must remain idempotent and deadlock-free.
    exp.flush();
    exp.shutdown();
    assert_eq!(std::fs::metadata(&path).unwrap().len(), 0);
    drop(exp);

    // Concurrent first-write vs pre-init shutdown race must never drop accepted records or leak a worker.
    for round in 0..16usize {
      let race_path = dir.path().join(format!("race-{round}.log"));
      let cfg = ExporterConfig::new().with_timestamps(false).with_queue_capacity(32).with_backpressure(BackpressureMode::Block);
      let race_exp = Arc::new(FileExporter::new(FileExporterConfig::new(&race_path).with_exporter_config(cfg)).unwrap());
      let barrier = Arc::new(Barrier::new(5));
      let accepted = Arc::new(Mutex::new(Vec::<String>::new()));

      let mut handles = Vec::new();
      for t in 0..4usize {
        let (exp_t, b, acc) = (Arc::clone(&race_exp), Arc::clone(&barrier), Arc::clone(&accepted));
        handles.push(std::thread::spawn(move || {
          b.wait();
          for i in 0..8usize {
            let tag = format!("r{round}-t{t}-i{i}");
            if exp_t.export(&make_msg((t * 8 + i + 1) as u64, 1_700_000_000_000 + i as u64, "race", LoggerType::Info, &tag)).is_ok() {
              acc.lock().unwrap().push(tag);
            }
          }
        }));
      }
      {
        let (exp_s, b) = (Arc::clone(&race_exp), Arc::clone(&barrier));
        handles.push(std::thread::spawn(move || {
          b.wait();
          exp_s.shutdown();
        }));
      }
      for h in handles {
        h.join().unwrap();
      }
      assert_eq!(race_exp.export(&make_msg(999, 1_700_000_000_999, "race", LoggerType::Info, "post-shutdown")), Err("file exporter worker disconnected".to_owned()));
      #[cfg(target_os = "linux")]
      assert!(!has_file_worker(), "worker thread must have exited after shutdown in round {round}");

      let mut expected = accepted.lock().unwrap().clone();
      expected.sort();
      let mut actual: Vec<String> = std::fs::read_to_string(&race_path).unwrap().lines().map(|l| l.strip_prefix("[I] race ").unwrap().to_owned()).collect();
      actual.sort();
      assert_eq!(actual, expected, "every accepted write in pre-init race round {round} must be persisted");
    }

    std::process::exit(0);
  }

  let _ = run_child_test("file_exporter_pre_init_shutdown_prevents_writes_and_worker_spawn", CHILD_ENV);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn file_exporter_concurrent_shutdown_waits_for_flush_and_exit() {
  let dir = TempDir::new("concurrent-shutdown");
  const ROUNDS: usize = 16;
  const RECORDS: usize = 256;
  const CALLERS: usize = 6;

  for round in 0..ROUNDS {
    let path = dir.path().join(format!("shutdown-{round}.log"));
    let cfg = ExporterConfig::new().with_timestamps(false).with_queue_capacity(RECORDS).with_backpressure(BackpressureMode::Block);
    let exp = Arc::new(FileExporter::new(FileExporterConfig::new(&path).with_exporter_config(cfg)).unwrap());

    for i in 0..RECORDS {
      exp.export(&make_msg((i + 1) as u64, 1_700_000_000_000 + i as u64, "sd", LoggerType::Info, &format!("payload-{round}-{i:03}-0123456789abcdef"))).unwrap();
    }

    let barrier = Arc::new(Barrier::new(CALLERS));
    let handles: Vec<_> = (0..CALLERS)
      .map(|caller| {
        let (exp_c, b, p) = (Arc::clone(&exp), Arc::clone(&barrier), path.clone());
        std::thread::spawn(move || {
          b.wait();
          exp_c.shutdown();
          // Every concurrent shutdown caller must observe all records flushed immediately on return.
          let written = std::fs::read_to_string(&p).unwrap().lines().count();
          assert_eq!(written, RECORDS, "round {round} caller {caller} returned from shutdown before flush completed");
        })
      })
      .collect();
    for h in handles {
      h.join().unwrap();
    }
    // Idempotent repeat shutdown after exit.
    exp.shutdown();
    assert_eq!(exp.last_error(), None);
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn file_exporter_concurrent_write_and_shutdown_never_drops_accepted_records() {
  let dir = TempDir::new("write-shutdown-race");
  const WRITERS: usize = 4;
  const SHUTDOWNS: usize = 2;
  const PER_WRITER: usize = 200;

  for (mode_idx, (mode, queue_cap)) in [(BackpressureMode::Lossy, 16usize), (BackpressureMode::Block, 4usize)].into_iter().enumerate() {
    for round in 0..8usize {
      let path = dir.path().join(format!("race-{mode_idx}-{round}.log"));
      let cfg = ExporterConfig::new().with_timestamps(false).with_queue_capacity(queue_cap).with_backpressure(mode);
      let exp = Arc::new(FileExporter::new(FileExporterConfig::new(&path).with_exporter_config(cfg)).unwrap());

      // Seed one record so the worker is already spawned before the concurrent race begins.
      exp.export(&make_msg(1, 1_700_000_000_000, "ws", LoggerType::Info, "seed")).unwrap();

      let barrier = Arc::new(Barrier::new(WRITERS + SHUTDOWNS));
      let accepted = Arc::new(Mutex::new(vec!["seed".to_owned()]));
      let mut handles = Vec::new();

      for t in 0..WRITERS {
        let (exp_w, b, acc) = (Arc::clone(&exp), Arc::clone(&barrier), Arc::clone(&accepted));
        handles.push(std::thread::spawn(move || {
          b.wait();
          let mut local_ok = Vec::new();
          for i in 0..PER_WRITER {
            let tag = format!("m{mode_idx}-r{round}-t{t}-i{i:03}");
            match exp_w.export(&make_msg((t * PER_WRITER + i + 2) as u64, 1_700_000_000_001 + i as u64, "ws", LoggerType::Info, &tag)) {
              Ok(()) => local_ok.push(tag),
              Err(e) => {
                let valid = e.contains("worker disconnected") || (mode == BackpressureMode::Lossy && e.contains("queue full; record dropped"));
                assert!(valid, "unexpected export error in {mode:?}: {e}");
              }
            }
          }
          acc.lock().unwrap().extend(local_ok);
        }));
      }

      for _ in 0..SHUTDOWNS {
        let (exp_s, b) = (Arc::clone(&exp), Arc::clone(&barrier));
        handles.push(std::thread::spawn(move || {
          b.wait();
          exp_s.shutdown();
        }));
      }

      for h in handles {
        h.join().unwrap();
      }

      let mut expected = accepted.lock().unwrap().clone();
      expected.sort();
      let mut actual: Vec<String> = std::fs::read_to_string(&path).unwrap().lines().map(|l| l.strip_prefix("[I] ws ").unwrap().to_owned()).collect();
      actual.sort();
      assert_eq!(actual, expected, "silent record loss detected for {mode:?} round {round}");
    }
  }
}

#[test]
fn cached_bindings_len_across_empty_parent_overlay_overlap_and_dups() {
  let empty = Bindings::default();
  assert_eq!(empty.len(), 0);
  assert!(empty.is_empty());
  assert_eq!(empty.iter().count(), 0);

  let from_empty_arc = Bindings::from_parent(Arc::new(BTreeMap::new()));
  assert_eq!(from_empty_arc.len(), 0);
  assert!(from_empty_arc.is_empty());
  assert_eq!(empty, from_empty_arc);

  let svc = service_clean();
  let r = rec(LoggerLevel::Trace);
  svc.register_exporter(r.clone());

  // Overlay-only with duplicate keys.
  let root = svc.logger("len:root");
  root.info_fields(vec!["overlay-only".into()], [("b", LogValue::Int(1)), ("a", LogValue::Int(2)), ("b", LogValue::Int(3)), ("a", LogValue::Int(4))]);
  let m0 = &r.snapshot()[0];
  assert_eq!(m0.bindings.len(), 2);
  assert!(!m0.bindings.is_empty());
  assert_eq!(m0.bindings.iter().count(), 2);
  assert_eq!(m0.bindings.get("a"), Some(&LogValue::Int(4)));
  assert_eq!(m0.bindings.get("b"), Some(&LogValue::Int(3)));

  // 32 parent keys + 16 overlay keys (8 overlapping, 8 new, plus duplicates).
  let parent_fields: Vec<(String, LogValue)> = (0..32).map(|i| (format!("p{i:02}"), LogValue::Int(i as i64))).collect();
  let child = root.child(parent_fields);
  child.info(vec!["parent-only".into()]);
  let m1 = &r.snapshot()[1];
  assert_eq!(m1.bindings.len(), 32);
  assert_eq!(m1.bindings.iter().count(), 32);

  let mut overlay_fields: Vec<(String, LogValue)> =
    (0..16).map(|i| if i < 8 { (format!("p{:02}", i * 2), LogValue::Int(100 + i as i64)) } else { (format!("n{i:02}"), LogValue::Uint(i as u64)) }).collect();
  overlay_fields.push(("p00".into(), LogValue::Int(999)));
  overlay_fields.push(("n08".into(), LogValue::Uint(888)));
  child.info_fields(vec!["merged".into()], overlay_fields);

  let m2 = &r.snapshot()[2];
  assert_eq!(m2.bindings.len(), 40);
  assert_eq!(m2.bindings.iter().count(), 40);
  assert_eq!(m2.bindings.get("p00"), Some(&LogValue::Int(999)));
  assert_eq!(m2.bindings.get("n08"), Some(&LogValue::Uint(888)));
  assert_ne!(m2.bindings, m1.bindings);

  let flat: Bindings = m2.bindings.iter().map(|(k, v)| (k.to_owned(), v.clone())).collect();
  assert_eq!(flat.len(), 40);
  assert_eq!(m2.bindings, flat);
  let rt = Message::from_postcard(&m2.to_postcard().unwrap()).unwrap();
  assert_eq!(rt.bindings.len(), 40);
  assert_eq!(rt, **m2);
}

#[cfg(all(not(target_arch = "wasm32"), feature = "json"))]
#[test]
fn child_logger_bindings_encapsulation_and_non_finite_float_rejection() {
  let dir = TempDir::new("child-bindings");
  let path = dir.path().join("child.jsonl");
  let svc = service_clean();
  let jexp = Arc::new(FileExporter::new(FileExporterConfig::new(&path).with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Json))).unwrap());
  let obs = rec(LoggerLevel::Trace);
  svc.register_exporter(jexp.clone());
  svc.register_exporter(obs.clone());

  let root = svc.logger("encap");
  assert!(root.bindings().is_empty());
  let base = root.child([("metric", LogValue::Float(1.0)), ("ok", LogValue::Bool(true))]);
  assert_eq!(base.bindings().get("metric"), Some(&LogValue::Float(1.0)));
  assert_eq!(base.bindings().get("ok"), Some(&LogValue::Bool(true)));
  base.info(vec!["clean".into()]);
  jexp.flush();
  assert_eq!(jexp.last_error(), None);

  for (idx, bad_val) in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY].into_iter().enumerate() {
    let bad_child = base.child([("metric", LogValue::Float(bad_val))]);
    assert_eq!(bad_child.bindings().len(), 2);
    bad_child.info(vec!["should-reject".into()]);
    assert_eq!(obs.error_reports(), idx + 1, "child bindings with non-finite float must be rejected");
    let reported = obs.snapshot().into_iter().rev().find(|m| m.name.as_ref() == "logger" && m.kind == LoggerType::Error).expect("failure report must be recorded");
    let err = reported.args.first().and_then(LogValue::as_str).expect("failure report must contain error string");
    assert!(err.contains("cannot serialize non-finite float to JSON"), "unexpected error: {err}");

    // Shadowing the non-finite parent binding with a finite overlay value must succeed.
    bad_child.info_fields(vec!["shadowed-overlay-ok".into()], [("metric", LogValue::Float(2.5))]);

    // Shadowing via a further child logger with a finite value must also succeed.
    let fixed_child = bad_child.child([("metric", LogValue::Float(3.5))]);
    assert_eq!(fixed_child.bindings().get("metric"), Some(&LogValue::Float(3.5)));
    fixed_child.info(vec!["shadowed-child-ok".into()]);
  }
  jexp.flush();
  jexp.shutdown();

  let raw = std::fs::read_to_string(&path).unwrap();
  assert!(!raw.contains("should-reject"), "rejected records with non-finite floats must never be written:\n{raw}");
  assert_eq!(obs.error_reports(), 3, "each non-finite child binding failure must be reported");
  let parsed: Vec<serde_json::Value> = raw.lines().map(|line| serde_json::from_str(line).expect("every written line must be valid JSON")).collect();
  let encap_lines: Vec<&serde_json::Value> = parsed.iter().filter(|v| v["name"] == "encap").collect();
  assert_eq!(encap_lines.len(), 7, "expected 1 clean + 3 overlay-shadowed + 3 child-shadowed lines, got:\n{raw}");
  for v in encap_lines {
    assert_eq!(v["bindings"]["ok"], serde_json::json!(true));
  }
}

#[cfg(all(not(target_arch = "wasm32"), feature = "json"))]
#[test]
fn json_synchronous_non_finite_rejection_and_shadowed_parent_acceptance() {
  let dir = TempDir::new("json-sync-reject");
  let path = dir.path().join("sync.jsonl");
  let jexp = FileExporter::new(FileExporterConfig::new(&path).with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Json))).unwrap();

  for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
    // Non-finite in args.
    let mut msg = make_msg(1, 10, "sync", LoggerType::Info, "arg-bad");
    msg.args.push(LogValue::Float(bad));
    let err = jexp.export(&msg).unwrap_err();
    assert!(err.contains("cannot serialize non-finite float to JSON"), "unexpected error: {err}");
    assert_eq!(jexp.last_error().as_deref(), Some(err.as_str()));

    // Non-finite in parent bindings.
    let mut msg = make_msg(2, 20, "sync", LoggerType::Info, "bind-bad");
    msg.bindings = Bindings::from(BTreeMap::from([("f".into(), LogValue::Float(bad))]));
    let err = jexp.export(&msg).unwrap_err();
    assert!(err.contains("cannot serialize non-finite float to JSON"), "unexpected error: {err}");
  }

  // Verify nothing was written on rejected exports.
  jexp.flush();
  assert_eq!(std::fs::read_to_string(&path).unwrap(), "");

  // Shadowed parent non-finite floats must be accepted synchronously and produce valid JSON.
  let svc = service_clean();
  let cap = rec(LoggerLevel::Trace);
  svc.register_exporter(cap.clone());
  let log = svc.logger("sync:shadow").child([("nan", LogValue::Float(f64::NAN)), ("inf", LogValue::Float(f64::INFINITY)), ("ninf", LogValue::Float(f64::NEG_INFINITY))]);
  log.info_fields(vec!["all-shadowed".into()], [("nan", LogValue::Int(1)), ("inf", LogValue::Int(2)), ("ninf", LogValue::Int(3))]);
  jexp.export_shared(&cap.snapshot()[0]).expect("all shadowed non-finite parent floats must be accepted");
  jexp.flush();
  jexp.shutdown();

  let raw = std::fs::read_to_string(&path).unwrap();
  let lines: Vec<&str> = raw.lines().collect();
  assert_eq!(lines.len(), 1);
  let v: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
  assert_eq!(v["bindings"], serde_json::json!({"inf": 2, "nan": 1, "ninf": 3}));
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn concurrent_sharded_out_of_order_failure_suppression_and_recovery() {
  let (gated, e_rx, r_tx) = GatedFailExporter::new("stale-gate", "stale-err", "fresh-err", LoggerLevel::Trace);
  let obs = rec(LoggerLevel::Trace);
  let svc = service_clean();
  svc.register_exporter(gated.clone());
  svc.register_exporter(obs.clone());

  // 1. Start a stale failing record on a background thread.
  let svc_stale = svc.clone();
  let stale_t = std::thread::spawn(move || svc_stale.logger("stale").info(vec!["stale-gate".into()]));
  e_rx.recv_timeout(Duration::from_secs(2)).unwrap();

  // 2. Complete newer healthy records across 8 distinct threads (distinct ExporterStatus shards).
  let barrier = Arc::new(Barrier::new(8));
  let ok_threads: Vec<_> = (0..8usize)
    .map(|t| {
      let (svc_t, b) = (svc.clone(), Arc::clone(&barrier));
      std::thread::spawn(move || {
        let log = svc_t.logger(format!("ok:{t}"));
        b.wait();
        for i in 0..16usize {
          log.info(vec![format!("ok-{t}-{i}").into()]);
        }
      })
    })
    .collect();
  for h in ok_threads {
    h.join().unwrap();
  }

  // 3. Release stale failure -> reports error #1.
  r_tx.send(()).unwrap();
  stale_t.join().unwrap();
  assert_eq!(obs.error_reports(), 1);

  // 4. Subsequent failure after intervening multi-shard successes must NOT be suppressed -> error #2.
  gated.fail.store(true, Ordering::Release);
  let fail_barrier = Arc::new(Barrier::new(4));
  let fail_threads: Vec<_> = (0..4usize)
    .map(|t| {
      let (svc_t, b) = (svc.clone(), Arc::clone(&fail_barrier));
      std::thread::spawn(move || {
        let log = svc_t.logger(format!("fail:{t}"));
        b.wait();
        for i in 0..8usize {
          log.info(vec![format!("fail-{t}-{i}").into()]);
        }
      })
    })
    .collect();
  for h in fail_threads {
    h.join().unwrap();
  }
  assert_eq!(obs.error_reports(), 2, "first post-recovery failure must report and consecutive failures across threads must be suppressed");

  // 5. Recovery on a fresh thread (distinct shard) must allow a subsequent failure to report -> error #3.
  gated.fail.store(false, Ordering::Release);
  let svc_rec = svc.clone();
  std::thread::spawn(move || svc_rec.logger("recover").info(vec!["recovered".into()])).join().unwrap();
  gated.fail.store(true, Ordering::Release);
  let svc_after = svc.clone();
  std::thread::spawn(move || svc_after.logger("after").info(vec!["fail-again".into()])).join().unwrap();
  assert_eq!(obs.error_reports(), 3, "failure after cross-thread recovery must report again");
}

#[test]
fn public_format_api_custom_exporter_and_float_guards() {
  // FormatOptions Default, PartialEq, Eq, and from_config.
  let default_opts = FormatOptions::default();
  assert_eq!(default_opts, FormatOptions { format: OutputFormat::Pretty, timestamps: false, timestamp_format: TimestampFormat::Iso8601, ansi: false });
  let cfg = ExporterConfig::new().with_format(OutputFormat::Pretty).with_timestamps(true).with_ansi(true);
  assert_eq!(FormatOptions::from_config(&cfg), FormatOptions { format: OutputFormat::Pretty, timestamps: true, timestamp_format: TimestampFormat::Iso8601, ansi: true });
  assert_ne!(FormatOptions::from_config(&cfg), default_opts);

  // Custom Exporter reusing FormatOptions::from_config, EncodeScratch, encode_record_into, and maybe_shrink.
  struct CustomFormattedExporter {
    config: ExporterConfig,
    scratch: Mutex<EncodeScratch>,
    frames: Mutex<Vec<Vec<u8>>>,
    max_retain: usize,
  }
  impl CustomFormattedExporter {
    fn new(config: ExporterConfig, max_retain: usize) -> Self {
      Self { config, scratch: Mutex::new(EncodeScratch::new(128)), frames: Mutex::new(Vec::new()), max_retain }
    }
    fn take_frames(&self) -> Vec<Vec<u8>> {
      std::mem::take(&mut *self.frames.lock().unwrap())
    }
  }
  impl Exporter for CustomFormattedExporter {
    fn config(&self) -> ExporterConfig {
      self.config.clone()
    }
    fn export(&self, message: &Message) -> Result<(), String> {
      let opts = FormatOptions::from_config(&self.config);
      let mut scratch = self.scratch.lock().unwrap();
      encode_record_into(opts, message, &mut scratch)?;
      self.frames.lock().unwrap().push(scratch.as_bytes().to_vec());
      scratch.maybe_shrink(self.max_retain);
      Ok(())
    }
    fn export_with_config(&self, message: &Arc<Message>, config: &ExporterConfig) -> Result<(), String> {
      let opts = FormatOptions::from_config(config);
      let mut scratch = self.scratch.lock().unwrap();
      encode_record_into(opts, message, &mut scratch)?;
      self.frames.lock().unwrap().push(scratch.as_bytes().to_vec());
      scratch.maybe_shrink(self.max_retain);
      Ok(())
    }
  }

  let sample = Message {
    sn: 7,
    ts: 1_700_000_000_042,
    name: Arc::from("auth role=admin"),
    kind: LoggerType::Warn,
    level: LoggerLevel::Warn.as_u8(),
    args: vec![LogValue::from("line1\r\nforged\x1b[31m\u{202E}rtl"), LogValue::Float(1.25)],
    bindings: Bindings::from(BTreeMap::from([("k".into(), LogValue::from("v"))])),
  };

  // 1. Pretty format: timestamps + ANSI + CRLF/ESC/bidi escaping + maybe_shrink buffer reuse.
  let pretty_exp =
    Arc::new(CustomFormattedExporter::new(ExporterConfig::new().with_default_level(LoggerLevel::Trace.as_u8()).with_format(OutputFormat::Pretty).with_timestamps(true).with_ansi(true), 1024));
  pretty_exp.export(&sample).unwrap();
  let big_msg = Message {
    sn: 8,
    ts: 1_700_000_000_500,
    name: Arc::from("big"),
    kind: LoggerType::Info,
    level: LoggerLevel::Info.as_u8(),
    args: vec![LogValue::from("X".repeat(8192))],
    bindings: Bindings::default(),
  };
  pretty_exp.export(&big_msg).unwrap();
  pretty_exp.export(&sample).unwrap();
  let frames = pretty_exp.take_frames();
  assert_eq!(frames.len(), 3);
  assert_eq!(frames[0], frames[2]);
  let pretty_line = std::str::from_utf8(&frames[0]).unwrap();
  assert!(pretty_line.starts_with("\x1b[2m2023-11-14T22:13:20.042Z\x1b[0m \x1b[33m[W]\x1b[0m \"auth role=admin\" "));
  assert!(pretty_line.contains("\\r\\nforged\\x1b[31m\\u{202e}rtl"));
  assert!(pretty_line.ends_with(" 1.25 k=v\n"));
  assert_eq!(encode_record(FormatOptions::from_config(&pretty_exp.config()), &sample).unwrap(), frames[0]);

  // Pretty without timestamps/ANSI.
  let plain_pretty = encode_record(FormatOptions::default(), &sample).unwrap();
  let plain_str = std::str::from_utf8(&plain_pretty).unwrap();
  assert!(plain_str.starts_with("[W] \"auth role=admin\" "));
  assert!(!plain_str.contains('\x1b'));

  // 2. Postcard format: 4-byte big-endian length framing round-trip via custom exporter + encode_record.
  let svc = service_clean();
  let pc_exp = Arc::new(CustomFormattedExporter::new(ExporterConfig::new().with_default_level(LoggerLevel::Trace.as_u8()).with_format(OutputFormat::Postcard), 4096));
  svc.register_exporter(pc_exp.clone());
  let child = svc.logger("ext:pc").child([("env", LogValue::from("prod"))]);
  assert_eq!(child.bindings().get("env"), Some(&LogValue::from("prod")));
  child.info(vec![LogValue::from("framed")]);
  let pc_frames = pc_exp.take_frames();
  assert_eq!(pc_frames.len(), 1);
  let frame = &pc_frames[0];
  let payload_len = u32::from_be_bytes(frame[..4].try_into().unwrap()) as usize;
  assert_eq!(payload_len, frame.len() - 4);
  let decoded = Message::from_postcard(&frame[4..]).unwrap();
  assert_eq!(decoded.name.as_ref(), "ext:pc");
  assert_eq!(decoded.bindings.get("env"), Some(&LogValue::from("prod")));
  assert_eq!(encode_record(FormatOptions { format: OutputFormat::Postcard, timestamps: false, timestamp_format: TimestampFormat::Iso8601, ansi: false }, &decoded).unwrap(), *frame);

  // 3. JSON format: sanitized NDJSON, non-finite float rejection (both args & untrusted Bindings::from_parent), and missing-feature error.
  let json_opts = FormatOptions { format: OutputFormat::Json, timestamps: true, timestamp_format: TimestampFormat::Iso8601, ansi: false };
  #[cfg(feature = "json")]
  {
    let json_exp = CustomFormattedExporter::new(ExporterConfig::new().with_format(OutputFormat::Json), 4096);
    json_exp.export(&sample).unwrap();
    let json_frames = json_exp.take_frames();
    assert_eq!(json_frames.len(), 1);
    let raw = std::str::from_utf8(&json_frames[0]).unwrap();
    assert!(raw.ends_with('\n'));
    assert!(!raw.contains('\u{202E}'));
    let parsed: serde_json::Value = serde_json::from_str(raw.trim()).unwrap();
    assert_eq!(parsed["args"], serde_json::json!(["line1\r\nforged\x1b[31m\\u{202e}rtl", 1.25]));
    assert_eq!(parsed["bindings"], serde_json::json!({"k": "v"}));
    assert_eq!(encode_record(json_opts, &sample).unwrap(), json_frames[0]);

    // Direct encode_record / encode_record_into rejection clears scratch buffer for NaN, +Inf, -Inf.
    let mut scratch = EncodeScratch::default();
    encode_record_into(FormatOptions::default(), &sample, &mut scratch).unwrap();
    assert!(!scratch.as_bytes().is_empty());
    for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
      let mut bad_arg = sample.clone();
      bad_arg.args.push(LogValue::Float(bad));
      let err = encode_record_into(json_opts, &bad_arg, &mut scratch).unwrap_err();
      assert!(err.contains("cannot serialize non-finite float to JSON"), "unexpected error: {err}");
      assert!(scratch.as_bytes().is_empty(), "scratch buffer must be cleared on JSON encode error");
      assert!(encode_record(json_opts, &bad_arg).unwrap_err().contains("cannot serialize non-finite float to JSON"));

      let mut bad_bind = sample.clone();
      bad_bind.bindings = Bindings::from_parent(Arc::new(BTreeMap::from([("bad".into(), LogValue::Float(bad))])));
      let err = encode_record(json_opts, &bad_bind).unwrap_err();
      assert!(err.contains("cannot serialize non-finite float to JSON"), "unexpected error: {err}");
    }
  }
  #[cfg(not(feature = "json"))]
  {
    let mut scratch = EncodeScratch::default();
    encode_record_into(FormatOptions::default(), &sample, &mut scratch).unwrap();
    assert!(!scratch.as_bytes().is_empty());
    let err = encode_record_into(json_opts, &sample, &mut scratch).unwrap_err();
    assert!(err.contains("requires the `json` feature"), "unexpected error: {err}");
    assert!(scratch.as_bytes().is_empty(), "scratch buffer must be cleared on feature-gate error");
    assert!(encode_record(json_opts, &sample).unwrap_err().contains("requires the `json` feature"));
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn file_exporter_hourly_minutely_and_mixed_cadence_pruning() {
  const HOUR_MS: u64 = 3_600_000;
  const MIN_MS: u64 = 60_000;

  let dir = TempDir::new("cadence-rot");
  // Zero byte limits rejected for HourlyOrSize and MinutelyOrSize.
  for policy in [RotationPolicy::HourlyOrSize(0), RotationPolicy::MinutelyOrSize(0)] {
    let err = FileExporter::new(FileExporterConfig::new(dir.path().join("z.log")).with_rotation(policy)).err().expect("zero rotation byte limit must be rejected");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
  }

  // 1. Pure Hourly rotation + sequence jump past existing hourly archive.
  let h_dir = TempDir::new("file-hourly");
  let h_path = h_dir.path().join("h.log");
  std::fs::write(h_dir.path().join("h.log.1970-01-01-01.000001"), "preexisting-1\n").unwrap();
  std::fs::write(h_dir.path().join("h.log.1970-01-01-01.000004"), "preexisting-4\n").unwrap();
  {
    let exp = FileExporter::new(FileExporterConfig::new(&h_path).with_rotation(RotationPolicy::Hourly)).unwrap();
    exp.export(&make_msg(1, HOUR_MS + 10, "h", LoggerType::Info, "hour1-a")).unwrap();
    exp.export(&make_msg(2, HOUR_MS + 20, "h", LoggerType::Info, "hour1-b")).unwrap();
    exp.flush();
    assert_eq!(list_rotated(h_dir.path(), "h.log."), vec!["h.log.1970-01-01-01.000001".to_owned(), "h.log.1970-01-01-01.000004".to_owned()], "same-hour writes must not rotate under Hourly");
    exp.export(&make_msg(3, 2 * HOUR_MS + 10, "h", LoggerType::Info, "hour2")).unwrap();
    exp.export(&make_msg(4, 3 * HOUR_MS + 10, "h", LoggerType::Info, "hour3")).unwrap();
    exp.flush();
  }
  assert_eq!(
    list_rotated(h_dir.path(), "h.log."),
    vec!["h.log.1970-01-01-01.000001".to_owned(), "h.log.1970-01-01-01.000004".to_owned(), "h.log.1970-01-01-01.000005".to_owned(), "h.log.1970-01-01-02.000001".to_owned()]
  );
  let h1_content = std::fs::read_to_string(h_dir.path().join("h.log.1970-01-01-01.000005")).unwrap();
  assert!(h1_content.contains("hour1-a") && h1_content.contains("hour1-b"));
  assert!(std::fs::read_to_string(&h_path).unwrap().contains("hour3"));

  // 2. HourlyOrSize rotates on both size limit within the same hour and hour rollover.
  let hs_dir = TempDir::new("file-hourly-size");
  let hs_path = hs_dir.path().join("hs.log");
  {
    let exp = FileExporter::new(FileExporterConfig::new(&hs_path).with_rotation(RotationPolicy::HourlyOrSize(80))).unwrap();
    exp.export(&make_msg(1, 5 * HOUR_MS + 1, "hs", LoggerType::Info, &"A".repeat(50))).unwrap();
    exp.export(&make_msg(2, 5 * HOUR_MS + 2, "hs", LoggerType::Info, &"B".repeat(50))).unwrap();
    exp.export(&make_msg(3, 6 * HOUR_MS + 1, "hs", LoggerType::Info, "hour6")).unwrap();
    exp.flush();
  }
  assert_eq!(list_rotated(hs_dir.path(), "hs.log."), vec!["hs.log.1970-01-01-05.000001".to_owned(), "hs.log.1970-01-01-05.000002".to_owned()]);
  assert!(std::fs::read_to_string(&hs_path).unwrap().contains("hour6"));

  // 3. Pure Minutely rotation across minute and hour boundaries.
  let m_dir = TempDir::new("file-minutely");
  let m_path = m_dir.path().join("m.log");
  {
    let exp = FileExporter::new(FileExporterConfig::new(&m_path).with_rotation(RotationPolicy::Minutely)).unwrap();
    exp.export(&make_msg(1, 59 * MIN_MS + 100, "m", LoggerType::Info, "min59-a")).unwrap();
    exp.export(&make_msg(2, 59 * MIN_MS + 200, "m", LoggerType::Info, "min59-b")).unwrap();
    exp.flush();
    assert!(list_rotated(m_dir.path(), "m.log.").is_empty(), "same-minute writes must not rotate under Minutely");
    exp.export(&make_msg(3, 60 * MIN_MS + 100, "m", LoggerType::Info, "hour1-min00")).unwrap();
    exp.export(&make_msg(4, 61 * MIN_MS + 100, "m", LoggerType::Info, "hour1-min01")).unwrap();
    exp.flush();
  }
  assert_eq!(list_rotated(m_dir.path(), "m.log."), vec!["m.log.1970-01-01-00-59.000001".to_owned(), "m.log.1970-01-01-01-00.000001".to_owned()]);
  assert!(std::fs::read_to_string(&m_path).unwrap().contains("hour1-min01"));

  // 4. MinutelyOrSize rotates on size within the same minute and on minute rollover.
  let ms_dir = TempDir::new("file-minutely-size");
  let ms_path = ms_dir.path().join("ms.log");
  {
    let exp = FileExporter::new(FileExporterConfig::new(&ms_path).with_rotation(RotationPolicy::MinutelyOrSize(80))).unwrap();
    exp.export(&make_msg(1, 10 * MIN_MS + 1, "ms", LoggerType::Info, &"X".repeat(50))).unwrap();
    exp.export(&make_msg(2, 10 * MIN_MS + 2, "ms", LoggerType::Info, &"Y".repeat(50))).unwrap();
    exp.export(&make_msg(3, 11 * MIN_MS + 1, "ms", LoggerType::Info, "min11")).unwrap();
    exp.flush();
  }
  assert_eq!(list_rotated(ms_dir.path(), "ms.log."), vec!["ms.log.1970-01-01-00-10.000001".to_owned(), "ms.log.1970-01-01-00-10.000002".to_owned()]);
  assert!(std::fs::read_to_string(&ms_path).unwrap().contains("min11"));

  // 5. Mixed-cadence chronological pruning with max_files=Some(3) preserves newest across daily/hourly/minutely and skips symlinks.
  let mix_dir = TempDir::new("file-mixed-cadence");
  let mix_path = mix_dir.path().join("mix.log");
  let unrelated = mix_dir.path().join("notes.txt");
  std::fs::write(&unrelated, "keep\n").unwrap();
  std::fs::write(mix_dir.path().join("mix.log.1970-01-01.000001"), "daily\n").unwrap();
  std::fs::write(mix_dir.path().join("mix.log.1970-01-01-02.000001"), "hourly-02\n").unwrap();
  std::fs::write(mix_dir.path().join("mix.log.1970-01-01-02-30.000001"), "minutely-02-30\n").unwrap();
  std::fs::write(mix_dir.path().join("mix.log.1970-01-01-03.000001"), "hourly-03\n").unwrap();
  #[cfg(unix)]
  let sym_archive = {
    let target = mix_dir.path().join("victim.txt");
    std::fs::write(&target, "untouched\n").unwrap();
    let sym = mix_dir.path().join("mix.log.1970-01-01-00.000001");
    symlink(&target, &sym).unwrap();
    sym
  };
  {
    let exp = FileExporter::new(FileExporterConfig::new(&mix_path).with_rotation(RotationPolicy::Minutely).with_max_files(Some(3))).unwrap();
    // 1970-01-01 03:15 UTC -> 1970-01-01 03:16 UTC creates mix.log.1970-01-01-03-15.000001 and prunes oldest 2 regular archives.
    exp.export(&make_msg(1, 3 * HOUR_MS + 15 * MIN_MS + 1, "mix", LoggerType::Info, "m315")).unwrap();
    exp.export(&make_msg(2, 3 * HOUR_MS + 16 * MIN_MS + 1, "mix", LoggerType::Info, "m316")).unwrap();
    exp.flush();
    assert_eq!(exp.last_error(), None);
  }
  let mut remaining = list_rotated(mix_dir.path(), "mix.log.");
  #[cfg(unix)]
  {
    assert!(sym_archive.symlink_metadata().unwrap().file_type().is_symlink(), "mixed-cadence pruning must never unlink symlinked archive");
    remaining.retain(|n| n != "mix.log.1970-01-01-00.000001");
  }
  assert_eq!(
    remaining,
    vec!["mix.log.1970-01-01-02-30.000001".to_owned(), "mix.log.1970-01-01-03-15.000001".to_owned(), "mix.log.1970-01-01-03.000001".to_owned()],
    "mixed-cadence pruning must retain the 3 chronologically newest archives"
  );
  assert_eq!(std::fs::read_to_string(&unrelated).unwrap(), "keep\n");
  assert!(std::fs::read_to_string(&mix_path).unwrap().contains("m316"));
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn coalesced_batch_encode_errors_preserve_prior_records_and_error_slot() {
  let dir = TempDir::new("coalesced-err");

  // 1. Coalesced FileExporter (RotationPolicy::None) with JSON: valid records followed by NaN/Infinity must be preserved and ErrorSlot must retain the error.
  #[cfg(feature = "json")]
  {
    let json_path = dir.path().join("coalesced.jsonl");
    let cfg = ExporterConfig::new().with_format(OutputFormat::Json).with_queue_capacity(64).with_backpressure(BackpressureMode::Block);
    let jexp = FileExporter::new(FileExporterConfig::new(&json_path).with_exporter_config(cfg)).unwrap();

    for i in 1..=5u64 {
      jexp.export(&make_msg(i, 1_700_000_000_000 + i, "batch", LoggerType::Info, &format!("valid-{i}"))).unwrap();
    }
    let mut nan_msg = make_msg(6, 1_700_000_000_006, "batch", LoggerType::Info, "bad-nan");
    nan_msg.args.push(LogValue::Float(f64::NAN));
    let nan_err = jexp.export(&nan_msg).unwrap_err();
    assert!(nan_err.contains("non-finite"), "unexpected error: {nan_err}");
    jexp.flush();
    assert_eq!(jexp.last_error().as_deref(), Some(nan_err.as_str()), "flushing prior valid records must not clear recorded encode error");

    let mut inf_msg = make_msg(7, 1_700_000_000_007, "batch", LoggerType::Info, "bad-inf");
    inf_msg.args.push(LogValue::Float(f64::INFINITY));
    let inf_err = jexp.export(&inf_msg).unwrap_err();
    assert!(inf_err.contains("non-finite"), "unexpected error: {inf_err}");
    jexp.flush();
    assert_eq!(jexp.last_error().as_deref(), Some(inf_err.as_str()));

    let lines: Vec<serde_json::Value> = std::fs::read_to_string(&json_path).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert_eq!(lines.len(), 5, "all 5 valid records prior to encode errors must be preserved");
    for (idx, line) in lines.iter().enumerate() {
      assert_eq!(line["args"], serde_json::json!([format!("valid-{}", idx + 1)]));
    }

    // Dedicated coalesced ConsoleExporter (queue_capacity != DEFAULT_QUEUE_CAPACITY) with JSON.
    let cexp = ConsoleExporter::with_config(ExporterConfig::new().with_format(OutputFormat::Json).with_queue_capacity(64).with_backpressure(BackpressureMode::Block));
    cexp.export(&make_msg(1, 1_700_000_000_001, "cb", LoggerType::Info, "console-valid")).unwrap();
    let cerr = cexp.export(&nan_msg).unwrap_err();
    assert!(cerr.contains("non-finite"));
    cexp.flush();
    assert_eq!(cexp.last_error().as_deref(), Some(cerr.as_str()), "dedicated coalesced ConsoleExporter must retain encode error after flush");
  }

  // 2. Coalesced FileExporter (RotationPolicy::None) with Postcard: valid coalesced frames followed by a failing JSON export_with_config must preserve all valid Postcard frames and retain ErrorSlot.
  let pc_path = dir.path().join("coalesced.bin");
  let pc_cfg = ExporterConfig::new().with_format(OutputFormat::Postcard).with_queue_capacity(64).with_backpressure(BackpressureMode::Block);
  let pexp = FileExporter::new(FileExporterConfig::new(&pc_path).with_exporter_config(pc_cfg)).unwrap();
  let expected: Vec<Message> = (1..=6u64).map(|i| make_msg(i, 1_700_000_000_000 + i, "pc-batch", LoggerType::Info, &format!("frame-{i}"))).collect();
  for m in &expected {
    pexp.export(m).unwrap();
  }
  let json_cfg = ExporterConfig::new().with_format(OutputFormat::Json);
  let mut bad_json = make_msg(99, 1_700_000_000_099, "pc-batch", LoggerType::Info, "bad-interleaved");
  bad_json.args.push(LogValue::Float(f64::NAN));
  let inter_err = pexp.export_with_config(&Arc::new(bad_json), &json_cfg).unwrap_err();
  pexp.flush();
  assert_eq!(pexp.last_error().as_deref(), Some(inter_err.as_str()), "flushing coalesced Postcard batch must not clear recorded encode error");
  assert_eq!(decode_postcard_frames(&std::fs::read(&pc_path).unwrap()), expected, "all valid coalesced Postcard frames must be preserved");
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn msg_pool_recycles_arc_message_for_async_file_and_console_exporters() {
  const CHILD_ENV: &str = "CORDIS_TEST_MSG_POOL_CONSOLE_CHILD";

  struct PtrObserverExporter {
    config: ExporterConfig,
    ptrs: Mutex<Vec<usize>>,
    strong_counts: Mutex<Vec<usize>>,
  }
  impl PtrObserverExporter {
    fn new() -> Self {
      Self { config: ExporterConfig::new().with_default_level(LoggerLevel::Trace.as_u8()), ptrs: Mutex::new(Vec::new()), strong_counts: Mutex::new(Vec::new()) }
    }
    fn assert_recycled(&self, expected: usize, label: &str) {
      let ptrs = self.ptrs.lock().unwrap();
      let counts = self.strong_counts.lock().unwrap();
      assert_eq!(ptrs.len(), expected, "{label}: unexpected record count");
      assert!(counts.iter().all(|&c| c == 1), "{label}: expected Arc::strong_count == 1 on caller thread (pre-encoding), got {counts:?}");
      assert!(ptrs.windows(2).all(|w| w[0] == w[1]), "{label}: expected MSG_POOL to recycle the same Arc<Message> pointer across calls, got {ptrs:?}");
    }
  }
  impl Exporter for PtrObserverExporter {
    fn config(&self) -> ExporterConfig {
      self.config.clone()
    }
    fn export(&self, _msg: &Message) -> Result<(), String> {
      Ok(())
    }
    fn export_shared(&self, msg: &Arc<Message>) -> Result<(), String> {
      self.ptrs.lock().unwrap().push(Arc::as_ptr(msg) as usize);
      self.strong_counts.lock().unwrap().push(Arc::strong_count(msg));
      Ok(())
    }
  }

  let verify_with_exporter = |exp: Arc<dyn Exporter>, label: &str| {
    let svc = service_clean();
    let observer = Arc::new(PtrObserverExporter::new());
    svc.register_exporter(exp);
    svc.register_exporter(observer.clone());
    let log = svc.logger("pool:test");
    for i in 0..16u64 {
      log.info(vec![LogValue::from("steady-state"), LogValue::Uint(i)]);
    }
    svc.flush();
    observer.assert_recycled(16, label);
  };

  if std::env::var_os(CHILD_ENV).is_some() {
    for (fmt_name, fmt) in [("pretty", OutputFormat::Pretty), ("postcard", OutputFormat::Postcard)] {
      let shared_cfg = ExporterConfig::new().with_format(fmt).with_backpressure(BackpressureMode::Block).with_default_level(LoggerLevel::Trace.as_u8());
      verify_with_exporter(Arc::new(ConsoleExporter::with_config(shared_cfg)), &format!("shared-console-{fmt_name}"));

      let dedicated_cfg = ExporterConfig::new().with_format(fmt).with_queue_capacity(64).with_backpressure(BackpressureMode::Block).with_default_level(LoggerLevel::Trace.as_u8());
      verify_with_exporter(Arc::new(ConsoleExporter::with_config(dedicated_cfg)), &format!("dedicated-console-{fmt_name}"));
    }
    std::process::exit(0);
  }

  let dir = TempDir::new("msg-pool-recycle");
  for (fmt_name, fmt) in [("pretty", OutputFormat::Pretty), ("postcard", OutputFormat::Postcard)] {
    let path = dir.path().join(format!("pool-{fmt_name}.log"));
    let cfg = ExporterConfig::new().with_format(fmt).with_backpressure(BackpressureMode::Block).with_default_level(LoggerLevel::Trace.as_u8());
    let fexp = Arc::new(FileExporter::new(FileExporterConfig::new(&path).with_exporter_config(cfg).with_rotation(RotationPolicy::None)).unwrap());
    verify_with_exporter(fexp, &format!("file-none-{fmt_name}"));
  }

  let _ = run_child_test("msg_pool_recycles_arc_message_for_async_file_and_console_exporters", CHILD_ENV);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn shared_console_worker_coalesces_without_crossing_stdout_stderr_or_error_slots() {
  const CHILD_ENV: &str = "CORDIS_TEST_SHARED_CONSOLE_COALESCE_CHILD";

  if std::env::var_os(CHILD_ENV).is_some() {
    println!();
    // 1. Alternating contiguous stdout and stderr runs on ConsoleWorker::Shared.
    let cfg = ExporterConfig::new().with_timestamps(false).with_backpressure(BackpressureMode::Block).with_default_level(LoggerLevel::Trace.as_u8());
    let exp = ConsoleExporter::with_config(cfg);
    let runs: &[(LoggerType, usize)] = &[(LoggerType::Info, 4), (LoggerType::Warn, 3), (LoggerType::Debug, 5), (LoggerType::Error, 2), (LoggerType::Info, 1), (LoggerType::Error, 1)];
    let mut seq = 0u64;
    for &(kind, count) in runs {
      for _ in 0..count {
        seq += 1;
        exp.export(&make_msg(seq, seq, "coal", kind, &format!("rec-{seq:02}"))).unwrap();
      }
    }
    exp.flush();
    assert_eq!(exp.dropped_count(), 0);
    assert_eq!(exp.last_error(), None);

    // 2. Two distinct shared ConsoleExporters preserve independent ErrorSlot tracking.
    let exp_a = ConsoleExporter::with_config(ExporterConfig::new().with_format(OutputFormat::Json).with_backpressure(BackpressureMode::Block));
    let exp_b = ConsoleExporter::with_config(ExporterConfig::new().with_timestamps(false).with_backpressure(BackpressureMode::Block));
    exp_b.export(&make_msg(100, 100, "iso", LoggerType::Info, "b-before")).unwrap();
    let mut bad_a = make_msg(101, 101, "iso", LoggerType::Info, "a-bad");
    bad_a.args.push(LogValue::Float(f64::NAN));
    let err_a = exp_a.export(&bad_a).unwrap_err();
    exp_b.export(&make_msg(102, 102, "iso", LoggerType::Info, "b-after")).unwrap();
    exp_a.flush();
    exp_b.flush();
    assert_eq!(exp_a.last_error().as_deref(), Some(err_a.as_str()), "writes on sibling shared exporter must not clear exp_a error");
    assert_eq!(exp_b.last_error(), None, "error on sibling shared exporter must not leak into exp_b");
    std::process::exit(0);
  }

  let output = run_child_test("shared_console_worker_coalesces_without_crossing_stdout_stderr_or_error_slots", CHILD_ENV);

  let stdout_lines: Vec<&str> = std::str::from_utf8(&output.stdout).unwrap().lines().filter(|l| l.contains(" coal ") || l.contains(" iso ")).collect();
  let stderr_lines: Vec<&str> = std::str::from_utf8(&output.stderr).unwrap().lines().filter(|l| l.contains(" coal ") || l.contains(" iso ")).collect();
  assert_eq!(
    stdout_lines,
    vec![
      "[I] coal rec-01", "[I] coal rec-02", "[I] coal rec-03", "[I] coal rec-04", "[D] coal rec-08", "[D] coal rec-09", "[D] coal rec-10", "[D] coal rec-11", "[D] coal rec-12", "[I] coal rec-15",
      "[I] iso b-before", "[I] iso b-after",
    ],
    "stdout must contain only stdout records in exact order"
  );
  assert_eq!(
    stderr_lines,
    vec!["[W] coal rec-05", "[W] coal rec-06", "[W] coal rec-07", "[E] coal rec-13", "[E] coal rec-14", "[E] coal rec-16"],
    "stderr must contain only stderr records in exact order"
  );
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn rotation_policy_none_output_parity_and_postcard_frame_parity() {
  let dir = TempDir::new("parity-none-postcard");
  let base_ts = DAY_MS + 10_000;
  let parent = Arc::new(BTreeMap::from([("env".into(), LogValue::from("prod")), ("shared".into(), LogValue::Int(-7))]));
  let messages = vec![
    Message {
      sn: 1,
      ts: base_ts,
      name: Arc::from("svc:api"),
      kind: LoggerType::Info,
      level: LoggerLevel::Info.as_u8(),
      args: vec![LogValue::from("hello world"), LogValue::Int(-42), LogValue::Uint(99), LogValue::Float(3.5), LogValue::Bool(true), LogValue::Null],
      bindings: Bindings::from_parent(Arc::clone(&parent)),
    },
    Message {
      sn: 2,
      ts: base_ts + 5,
      name: Arc::from("auth role=admin"),
      kind: LoggerType::Warn,
      level: LoggerLevel::Warn.as_u8(),
      args: vec![LogValue::from("line1\r\n[E] esc\x1b[31m café 日本語"), LogValue::from("")],
      bindings: Bindings::from(BTreeMap::from([("k=1".into(), LogValue::from("v\"2")), ("plain".into(), LogValue::Bool(false))])),
    },
    Message { sn: 3, ts: base_ts + 10, name: Arc::from("empty"), kind: LoggerType::Debug, level: LoggerLevel::Debug.as_u8(), args: Vec::new(), bindings: Bindings::default() },
    Message {
      sn: 4,
      ts: base_ts + 15,
      name: Arc::from("bulk"),
      kind: LoggerType::Error,
      level: LoggerLevel::Error.as_u8(),
      args: vec![LogValue::from("Z".repeat(8192))],
      bindings: Bindings::default(),
    },
  ];

  let configs = vec![
    ("pretty-plain", ExporterConfig::new().with_format(OutputFormat::Pretty).with_timestamps(false).with_ansi(false).with_backpressure(BackpressureMode::Block)),
    ("pretty-ansi", ExporterConfig::new().with_format(OutputFormat::Pretty).with_timestamps(true).with_ansi(true).with_backpressure(BackpressureMode::Block)),
    ("postcard", ExporterConfig::new().with_format(OutputFormat::Postcard).with_backpressure(BackpressureMode::Block)),
    #[cfg(feature = "json")]
    ("json", ExporterConfig::new().with_format(OutputFormat::Json).with_backpressure(BackpressureMode::Block)),
  ];

  for (label, cfg) in configs {
    let none_path = dir.path().join(format!("{label}-none.out"));
    let daily_path = dir.path().join(format!("{label}-daily.out"));
    let none_exp = FileExporter::new(FileExporterConfig::new(&none_path).with_exporter_config(cfg.clone()).with_rotation(RotationPolicy::None)).unwrap();
    let daily_exp = FileExporter::new(FileExporterConfig::new(&daily_path).with_exporter_config(cfg.clone()).with_rotation(RotationPolicy::Daily)).unwrap();

    let opts = FormatOptions::from_config(&cfg);
    let mut expected = Vec::new();
    let mut scratch = EncodeScratch::new(128);
    for msg in &messages {
      none_exp.export(msg).unwrap();
      daily_exp.export(msg).unwrap();
      let direct = encode_record(opts, msg).unwrap();
      encode_record_into(opts, msg, &mut scratch).unwrap();
      assert_eq!(scratch.as_bytes(), direct.as_slice(), "{label}: encode_record_into must match encode_record");
      expected.extend_from_slice(&direct);
    }
    none_exp.flush();
    daily_exp.flush();

    let none_bytes = std::fs::read(&none_path).unwrap();
    let daily_bytes = std::fs::read(&daily_path).unwrap();
    assert_eq!(none_bytes, daily_bytes, "{label}: RotationPolicy::None must match RotationPolicy::Daily byte-for-byte");
    assert_eq!(none_bytes, expected, "{label}: file output must match direct encode_record byte-for-byte");

    if cfg.format == OutputFormat::Postcard {
      assert_eq!(decode_postcard_frames(&none_bytes), messages, "Postcard frames must round-trip all messages identically");
      let mut rest = none_bytes.as_slice();
      for msg in &messages {
        let frame_len = u32::from_be_bytes(rest[..4].try_into().unwrap()) as usize;
        let payload = &rest[4..4 + frame_len];
        assert_eq!(payload, msg.to_postcard().unwrap().as_slice(), "direct VecFlavor payload must match Message::to_postcard() byte-for-byte");
        rest = &rest[4 + frame_len..];
      }
      assert!(rest.is_empty());
    }
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn queue_max_bytes_config_validation_and_normalization() {
  let default_cfg = ExporterConfig::default();
  assert_eq!(default_cfg.queue_max_bytes, DEFAULT_QUEUE_MAX_BYTES);

  let custom_cfg = ExporterConfig::new().with_queue_max_bytes(8_192);
  assert_eq!(custom_cfg.queue_max_bytes, 8_192);

  let dir = TempDir::new("zero-qbytes");
  let path = dir.path().join("zero-bytes.log");
  let err = FileExporter::new(FileExporterConfig::new(&path).with_exporter_config(ExporterConfig::new().with_queue_max_bytes(0))).err().expect("queue_max_bytes == 0 must be rejected");
  assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);

  let norm = ConsoleExporter::with_config(ExporterConfig::new().with_queue_max_bytes(0));
  assert_eq!(norm.config().queue_max_bytes, DEFAULT_QUEUE_MAX_BYTES);
  norm.export(&make_msg(1, 1_700_000_000_001, "norm-bytes", LoggerType::Info, "ok")).unwrap();
  norm.flush();
  assert_eq!(norm.dropped_count(), 0);
  assert_eq!(norm.last_error(), None);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn queue_max_bytes_lossy_and_block_enforcement_and_oversized_records() {
  // 1. FileExporter Lossy mode: oversized record drops cleanly and byte-cap bursts drop before record-cap.
  let dir = TempDir::new("byte-cap");
  let lossy_path = dir.path().join("lossy.log");
  let lossy_cfg = ExporterConfig::new().with_timestamps(false).with_queue_capacity(4_096).with_queue_max_bytes(1_024).with_backpressure(BackpressureMode::Lossy);
  let exp = Arc::new(FileExporter::new(FileExporterConfig::new(&lossy_path).with_exporter_config(lossy_cfg)).unwrap());

  // Warm up worker.
  exp.export(&make_msg(0, 1_700_000_000_000, "b", LoggerType::Info, "warmup")).unwrap();
  exp.flush();

  // Oversized records on an empty queue must drop cleanly in Lossy mode (both <= 4 KiB and > 4 KiB).
  let over_small = "O".repeat(1_500);
  let over_large = "L".repeat(6_000);
  assert_eq!(exp.export(&make_msg(1, 1, "b", LoggerType::Info, &over_small)), Err("file exporter queue full; record dropped".to_owned()));
  assert_eq!(exp.export(&make_msg(2, 2, "b", LoggerType::Info, &over_large)), Err("file exporter queue full; record dropped".to_owned()));
  assert_eq!(exp.dropped_count(), 2);

  // Synchronized multi-threaded burst with ~300B records saturates 1024B cap long before 4096 record cap.
  const THREADS: usize = 8;
  const WAVES: usize = 32;
  const PER_WAVE: usize = 32;
  let wave_barrier = Arc::new(Barrier::new(THREADS));
  let oks = Arc::new(AtomicU64::new(1));
  let errs = Arc::new(AtomicU64::new(2));
  let attempted = Arc::new(AtomicU64::new(3));
  let payload = "B".repeat(300);
  let handles: Vec<_> = (0..THREADS)
    .map(|t| {
      let (exp, b, oks, errs, attempted, payload) = (Arc::clone(&exp), Arc::clone(&wave_barrier), Arc::clone(&oks), Arc::clone(&errs), Arc::clone(&attempted), payload.clone());
      std::thread::spawn(move || {
        for wave in 0..WAVES {
          let is_leader = b.wait().is_leader();
          if errs.load(Ordering::Acquire) > 2 {
            break;
          }
          if is_leader {
            exp.flush();
          }
          b.wait();
          for i in 0..PER_WAVE {
            let sn = ((wave * THREADS + t) * PER_WAVE + i + 10) as u64;
            attempted.fetch_add(1, Ordering::Relaxed);
            match exp.export(&make_msg(sn, 1_700_000_000_000 + sn, "b", LoggerType::Info, &payload)) {
              Ok(()) => {
                oks.fetch_add(1, Ordering::Relaxed);
              }
              Err(e) => {
                assert_eq!(e, "file exporter queue full; record dropped");
                errs.fetch_add(1, Ordering::Release);
              }
            }
          }
        }
      })
    })
    .collect();
  for h in handles {
    h.join().unwrap();
  }
  exp.flush();
  exp.shutdown();

  let total_ok = oks.load(Ordering::Acquire);
  let total_err = errs.load(Ordering::Acquire);
  let total_attempted = attempted.load(Ordering::Acquire);
  assert!(total_err > 2, "expected byte-cap burst to trigger drops beyond oversized records");
  assert_eq!(exp.dropped_count(), total_err);
  let written = std::fs::read_to_string(&lossy_path).unwrap().lines().count() as u64;
  assert_eq!(written, total_ok);
  assert_eq!(written + exp.dropped_count(), total_attempted);

  // 2. ConsoleExporter Lossy mode with default queue_capacity and custom queue_max_bytes uses dedicated worker and enforces byte cap.
  let ccfg = ExporterConfig::new().with_timestamps(false).with_queue_max_bytes(1_024).with_backpressure(BackpressureMode::Lossy);
  let cexp = Arc::new(ConsoleExporter::with_config(ccfg));
  cexp.export(&make_msg(0, 1, "cb", LoggerType::Info, "warmup")).unwrap();
  cexp.flush();
  assert_eq!(cexp.export(&make_msg(1, 2, "cb", LoggerType::Info, &over_large)), Err("console exporter queue full; record dropped".to_owned()));
  assert_eq!(cexp.dropped_count(), 1);

  let c_barrier = Arc::new(Barrier::new(THREADS));
  let c_errs = Arc::new(AtomicU64::new(1));
  let c_handles: Vec<_> = (0..THREADS)
    .map(|t| {
      let (cexp, b, errs, payload) = (Arc::clone(&cexp), Arc::clone(&c_barrier), Arc::clone(&c_errs), payload.clone());
      std::thread::spawn(move || {
        for wave in 0..WAVES {
          let is_leader = b.wait().is_leader();
          if errs.load(Ordering::Acquire) > 1 {
            break;
          }
          if is_leader {
            cexp.flush();
          }
          b.wait();
          for i in 0..PER_WAVE {
            let sn = ((wave * THREADS + t) * PER_WAVE + i + 10) as u64;
            if let Err(e) = cexp.export(&make_msg(sn, sn, "cb", LoggerType::Info, &payload)) {
              assert_eq!(e, "console exporter queue full; record dropped");
              errs.fetch_add(1, Ordering::Release);
            }
          }
        }
      })
    })
    .collect();
  for h in c_handles {
    h.join().unwrap();
  }
  cexp.flush();
  assert!(c_errs.load(Ordering::Acquire) > 1, "expected console byte-cap burst to drop records");
  assert_eq!(cexp.dropped_count(), c_errs.load(Ordering::Acquire));

  // 3. FileExporter Block mode with small queue_max_bytes delivers mixed normal + oversized (> queue_max_bytes & > 4 KiB) records without deadlock.
  let block_path = dir.path().join("block.log");
  let block_cfg = ExporterConfig::new().with_timestamps(false).with_queue_capacity(4_096).with_queue_max_bytes(512).with_backpressure(BackpressureMode::Block);
  let bexp = Arc::new(FileExporter::new(FileExporterConfig::new(&block_path).with_exporter_config(block_cfg)).unwrap());
  let (done_tx, done_rx) = mpsc::sync_channel(1);
  let bexp_run = Arc::clone(&bexp);
  let runner = std::thread::spawn(move || {
    let b = Arc::new(Barrier::new(4));
    let big = "M".repeat(6_000);
    let med = "N".repeat(200);
    let threads: Vec<_> = (0..4usize)
      .map(|t| {
        let (exp, b, big, med) = (Arc::clone(&bexp_run), Arc::clone(&b), big.clone(), med.clone());
        std::thread::spawn(move || {
          b.wait();
          for i in 0..40usize {
            let text = match i % 4 {
              0 => format!("t{t}-i{i:02}-{big}"),
              1 => format!("t{t}-i{i:02}-{med}"),
              _ => format!("t{t}-i{i:02}-small"),
            };
            exp.export(&make_msg((t * 40 + i + 1) as u64, 1_700_000_000_000 + i as u64, "blk", LoggerType::Info, &text)).expect("Block mode must not drop");
          }
        })
      })
      .collect();
    for h in threads {
      h.join().unwrap();
    }
    bexp_run.flush();
    bexp_run.shutdown();
    let _ = done_tx.send(());
  });
  done_rx.recv_timeout(Duration::from_secs(10)).expect("Block mode with oversized records must not deadlock");
  runner.join().unwrap();
  assert_eq!(bexp.dropped_count(), 0);
  assert_eq!(bexp.last_error(), None);
  let block_lines = std::fs::read_to_string(&block_path).unwrap().lines().count();
  assert_eq!(block_lines, 160);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn lossy_queue_full_skips_encoding_across_json_pretty_and_postcard() {
  let dir = TempDir::new("skip-encode");

  // 1. Verify Json skips encoding when Lossy queue is full by records OR by bytes.
  let json_cfg = ExporterConfig::new().with_format(OutputFormat::Json);
  let mut bad_json_msg = make_msg(999, 1_700_000_000_999, "skip", LoggerType::Info, "bad-json");
  bad_json_msg.args.push(LogValue::Float(f64::NAN));
  let bad_json_arc = Arc::new(bad_json_msg);

  for (label, cfg) in [
    ("full-by-records", ExporterConfig::new().with_timestamps(false).with_queue_capacity(1).with_queue_max_bytes(DEFAULT_QUEUE_MAX_BYTES).with_backpressure(BackpressureMode::Lossy)),
    ("full-by-bytes", ExporterConfig::new().with_timestamps(false).with_queue_capacity(4_096).with_queue_max_bytes(256).with_backpressure(BackpressureMode::Lossy)),
  ] {
    let path = dir.path().join(format!("json-{label}.log"));
    let exp = Arc::new(FileExporter::new(FileExporterConfig::new(&path).with_exporter_config(cfg)).unwrap());
    exp.export(&make_msg(0, 1, "skip", LoggerType::Info, "warmup")).unwrap();
    exp.flush();

    const FILLERS: usize = 6;
    let barrier = Arc::new(Barrier::new(FILLERS + 1));
    let skipped = Arc::new(AtomicBool::new(false));
    // "[I] fill " (9) + 246 + "\n" (1) == 256 bytes, saturating queue_max_bytes == 256 exactly.
    let filler_payload = "F".repeat(246);

    let mut handles = Vec::new();
    for t in 0..FILLERS {
      let (exp, b, skipped, payload) = (Arc::clone(&exp), Arc::clone(&barrier), Arc::clone(&skipped), filler_payload.clone());
      handles.push(std::thread::spawn(move || {
        for wave in 0..64usize {
          b.wait();
          if skipped.load(Ordering::Acquire) {
            break;
          }
          b.wait();
          for i in 0..48usize {
            let sn = ((wave * FILLERS + t) * 48 + i + 1) as u64;
            let _ = exp.export(&make_msg(sn, sn, "fill", LoggerType::Info, &payload));
          }
        }
      }));
    }
    {
      let (exp, b, skipped, bad_msg, jcfg) = (Arc::clone(&exp), Arc::clone(&barrier), Arc::clone(&skipped), Arc::clone(&bad_json_arc), json_cfg.clone());
      handles.push(std::thread::spawn(move || {
        for _ in 0..64usize {
          b.wait();
          if skipped.load(Ordering::Acquire) {
            break;
          }
          b.wait();
          for _ in 0..48usize {
            if exp.export_with_config(&bad_msg, &jcfg) == Err("file exporter queue full; record dropped".to_owned()) {
              skipped.store(true, Ordering::Release);
              break;
            }
          }
        }
      }));
    }
    for h in handles {
      h.join().unwrap();
    }
    exp.flush();
    exp.shutdown();
    assert!(skipped.load(Ordering::Acquire), "{label}: expected Lossy full queue to skip Json encoding and drop directly");
    assert!(exp.dropped_count() > 0);
  }

  // 2. Verify Pretty and Postcard drop cleanly under both record-cap and byte-cap saturation.
  for (fmt_name, fmt) in [("pretty", OutputFormat::Pretty), ("postcard", OutputFormat::Postcard)] {
    for (cap_name, qcap, qbytes) in [("records", 1usize, DEFAULT_QUEUE_MAX_BYTES), ("bytes", 4_096usize, 512usize)] {
      let path = dir.path().join(format!("{fmt_name}-{cap_name}.out"));
      let cfg = ExporterConfig::new().with_format(fmt).with_timestamps(false).with_queue_capacity(qcap).with_queue_max_bytes(qbytes).with_backpressure(BackpressureMode::Lossy);
      let exp = Arc::new(FileExporter::new(FileExporterConfig::new(&path).with_exporter_config(cfg)).unwrap());
      exp.export(&make_msg(0, 1, "fmt", LoggerType::Info, "warmup")).unwrap();
      exp.flush();

      const THREADS: usize = 6;
      let barrier = Arc::new(Barrier::new(THREADS));
      let oks = Arc::new(AtomicU64::new(1));
      let errs = Arc::new(AtomicU64::new(0));
      let payload = "P".repeat(256);
      let handles: Vec<_> = (0..THREADS)
        .map(|t| {
          let (exp, b, oks, errs, payload) = (Arc::clone(&exp), Arc::clone(&barrier), Arc::clone(&oks), Arc::clone(&errs), payload.clone());
          std::thread::spawn(move || {
            for wave in 0..32usize {
              let is_leader = b.wait().is_leader();
              if errs.load(Ordering::Acquire) > 0 {
                break;
              }
              if is_leader {
                exp.flush();
              }
              b.wait();
              for i in 0..32usize {
                let sn = ((wave * THREADS + t) * 32 + i + 1) as u64;
                match exp.export(&make_msg(sn, sn, "fmt", LoggerType::Info, &payload)) {
                  Ok(()) => {
                    oks.fetch_add(1, Ordering::Relaxed);
                  }
                  Err(e) => {
                    assert_eq!(e, "file exporter queue full; record dropped");
                    errs.fetch_add(1, Ordering::Release);
                  }
                }
              }
            }
          })
        })
        .collect();
      for h in handles {
        h.join().unwrap();
      }
      exp.flush();
      exp.shutdown();

      let total_err = errs.load(Ordering::Acquire);
      let total_ok = oks.load(Ordering::Acquire);
      assert!(total_err > 0, "{fmt_name}/{cap_name}: expected drops under saturation");
      assert_eq!(exp.dropped_count(), total_err);
      let raw = std::fs::read(&path).unwrap();
      let written = if fmt == OutputFormat::Postcard { decode_postcard_frames(&raw).len() as u64 } else { std::str::from_utf8(&raw).unwrap().lines().count() as u64 };
      assert_eq!(written, total_ok, "{fmt_name}/{cap_name}: written records must match accepted count");
    }
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn mixed_small_and_large_records_preserve_file_rotation_and_console_ordering() {
  const CHILD_ENV: &str = "CORDIS_TEST_MIXED_SIZE_CONSOLE_ORDER_CHILD";
  let big_pad = "Z".repeat(5 * 1024);

  if std::env::var_os(CHILD_ENV).is_some() {
    println!();
    for (tag, cfg) in [
      ("shared", ExporterConfig::new().with_timestamps(false).with_backpressure(BackpressureMode::Block)),
      ("dedicated", ExporterConfig::new().with_timestamps(false).with_queue_max_bytes(1_024).with_backpressure(BackpressureMode::Block)),
    ] {
      let exp = ConsoleExporter::with_config(cfg);
      let seq: &[(LoggerType, bool)] = &[
        (LoggerType::Info, false),
        (LoggerType::Info, true),
        (LoggerType::Warn, false),
        (LoggerType::Error, true),
        (LoggerType::Debug, false),
        (LoggerType::Info, true),
        (LoggerType::Warn, true),
        (LoggerType::Error, false),
      ];
      for (idx, &(kind, is_large)) in seq.iter().enumerate() {
        let body = if is_large { format!("{tag}-rec-{idx:02}-L-{big_pad}") } else { format!("{tag}-rec-{idx:02}-S") };
        exp.export(&make_msg((idx + 1) as u64, (idx + 1) as u64, "mix", kind, &body)).unwrap();
      }
      exp.flush();
      assert_eq!(exp.dropped_count(), 0);
      assert_eq!(exp.last_error(), None);
    }
    std::process::exit(0);
  }

  // 1. FileExporter RotationPolicy::Size with mixed small (inline) and large (off-lock + oversized) records.
  let dir = TempDir::new("mixed-rot");
  let size_path = dir.path().join("size.log");
  let size_cfg = ExporterConfig::new().with_timestamps(false).with_queue_max_bytes(2_048).with_backpressure(BackpressureMode::Block);
  {
    let exp = FileExporter::new(FileExporterConfig::new(&size_path).with_exporter_config(size_cfg).with_rotation(RotationPolicy::Size(1_024))).unwrap();
    for i in 0..12u64 {
      let body = if i % 3 == 1 { format!("sz-{i:02}-L-{big_pad}") } else { format!("sz-{i:02}-S") };
      exp.export(&make_msg(i + 1, DAY_MS + i, "rot", LoggerType::Info, &body)).unwrap();
    }
    exp.flush();
    assert_eq!(exp.dropped_count(), 0);
    assert_eq!(exp.last_error(), None);
  }
  let size_archives = list_rotated(dir.path(), "size.log.");
  assert!(!size_archives.is_empty(), "expected size rotations for mixed small/large records");
  let mut collected = Vec::new();
  for name in &size_archives {
    for line in std::fs::read_to_string(dir.path().join(name)).unwrap().lines() {
      collected.push(line.to_owned());
    }
  }
  for line in std::fs::read_to_string(&size_path).unwrap().lines() {
    collected.push(line.to_owned());
  }
  assert_eq!(collected.len(), 12);
  for (i, line) in collected.iter().enumerate() {
    let expected_prefix = if i % 3 == 1 { format!("[I] rot sz-{i:02}-L-") } else { format!("[I] rot sz-{i:02}-S") };
    assert!(line.starts_with(&expected_prefix), "record {i} out of order or corrupted");
    if i % 3 == 1 {
      assert!(line.ends_with(&big_pad));
    }
  }

  // 2. FileExporter RotationPolicy::Daily with mixed small and large records across day rollover.
  let daily_dir = TempDir::new("mixed-daily");
  let daily_path = daily_dir.path().join("daily.log");
  let daily_cfg = ExporterConfig::new().with_timestamps(false).with_queue_max_bytes(2_048).with_backpressure(BackpressureMode::Block);
  {
    let exp = FileExporter::new(FileExporterConfig::new(&daily_path).with_exporter_config(daily_cfg).with_rotation(RotationPolicy::Daily)).unwrap();
    exp.export(&make_msg(1, DAY_MS + 1, "day", LoggerType::Info, "d1-small-1")).unwrap();
    exp.export(&make_msg(2, DAY_MS + 2, "day", LoggerType::Info, &format!("d1-large-{big_pad}"))).unwrap();
    exp.export(&make_msg(3, DAY_MS + 3, "day", LoggerType::Info, "d1-small-2")).unwrap();
    exp.export(&make_msg(4, 2 * DAY_MS + 1, "day", LoggerType::Info, &format!("d2-large-{big_pad}"))).unwrap();
    exp.export(&make_msg(5, 2 * DAY_MS + 2, "day", LoggerType::Info, "d2-small-1")).unwrap();
    exp.flush();
    assert_eq!(exp.dropped_count(), 0);
  }
  let d_archives = list_rotated(daily_dir.path(), "daily.log.");
  assert_eq!(d_archives, vec!["daily.log.1970-01-02.000001".to_owned()]);
  let d1_lines: Vec<String> = std::fs::read_to_string(daily_dir.path().join(&d_archives[0])).unwrap().lines().map(str::to_owned).collect();
  assert_eq!(d1_lines.len(), 3);
  assert_eq!(d1_lines[0], "[I] day d1-small-1");
  assert_eq!(d1_lines[1], format!("[I] day d1-large-{big_pad}"));
  assert_eq!(d1_lines[2], "[I] day d1-small-2");
  let d2_lines: Vec<String> = std::fs::read_to_string(&daily_path).unwrap().lines().map(str::to_owned).collect();
  assert_eq!(d2_lines.len(), 2);
  assert_eq!(d2_lines[0], format!("[I] day d2-large-{big_pad}"));
  assert_eq!(d2_lines[1], "[I] day d2-small-1");

  // 3. ConsoleExporter stdout/stderr ordering for mixed small and large records (shared + dedicated).
  let output = run_child_test("mixed_small_and_large_records_preserve_file_rotation_and_console_ordering", CHILD_ENV);

  let stdout_lines: Vec<&str> = std::str::from_utf8(&output.stdout).unwrap().lines().filter(|l| l.contains(" mix ")).collect();
  let stderr_lines: Vec<&str> = std::str::from_utf8(&output.stderr).unwrap().lines().filter(|l| l.contains(" mix ")).collect();
  let expected_out = [
    "[I] mix shared-rec-00-S".to_owned(),
    format!("[I] mix shared-rec-01-L-{big_pad}"),
    "[D] mix shared-rec-04-S".to_owned(),
    format!("[I] mix shared-rec-05-L-{big_pad}"),
    "[I] mix dedicated-rec-00-S".to_owned(),
    format!("[I] mix dedicated-rec-01-L-{big_pad}"),
    "[D] mix dedicated-rec-04-S".to_owned(),
    format!("[I] mix dedicated-rec-05-L-{big_pad}"),
  ];
  let expected_err = [
    "[W] mix shared-rec-02-S".to_owned(),
    format!("[E] mix shared-rec-03-L-{big_pad}"),
    format!("[W] mix shared-rec-06-L-{big_pad}"),
    "[E] mix shared-rec-07-S".to_owned(),
    "[W] mix dedicated-rec-02-S".to_owned(),
    format!("[E] mix dedicated-rec-03-L-{big_pad}"),
    format!("[W] mix dedicated-rec-06-L-{big_pad}"),
    "[E] mix dedicated-rec-07-S".to_owned(),
  ];
  assert_eq!(stdout_lines, expected_out.iter().map(String::as_str).collect::<Vec<_>>());
  assert_eq!(stderr_lines, expected_err.iter().map(String::as_str).collect::<Vec<_>>());
}

#[test]
fn prefix_map_hash_spill_matches_linear_mode_including_empty_key() {
  // Linear mode (<= 16 targets) vs hash-spill mode (> 16 targets) with empty key "".
  let mut linear = LogLevelFilter::default();
  linear.set_default_level(Some(LoggerLevel::Warn.as_u8()));
  linear.set_target("", LoggerLevel::Trace.as_u8());
  for i in 0..4usize {
    linear.set_target(format!("t{i:02}"), LoggerLevel::Debug.as_u8());
  }

  let mut spilled = LogLevelFilter::default();
  spilled.set_default_level(Some(LoggerLevel::Warn.as_u8()));
  spilled.set_target("", LoggerLevel::Trace.as_u8());
  for i in 0..24usize {
    spilled.set_target(format!("t{i:02}"), LoggerLevel::Debug.as_u8());
  }
  spilled.set_target("t20:sub", LoggerLevel::Error.as_u8());

  for (query, expected) in [
    ("", LoggerLevel::Trace.as_u8()),
    (":abc", LoggerLevel::Trace.as_u8()),
    ("::abc", LoggerLevel::Trace.as_u8()),
    (":long_name_exceeding_max_target_len", LoggerLevel::Trace.as_u8()),
    ("abc", LoggerLevel::Warn.as_u8()),
    ("long_name_exceeding_max_target_len", LoggerLevel::Warn.as_u8()),
    ("t00", LoggerLevel::Debug.as_u8()),
    ("t00:child", LoggerLevel::Debug.as_u8()),
    ("t00x", LoggerLevel::Warn.as_u8()),
  ] {
    assert_eq!(linear.effective_level(query), Some(expected), "linear mismatch for {query:?}");
    assert_eq!(spilled.effective_level(query), Some(expected), "hash-spill mismatch for {query:?}");
  }
  assert_eq!(spilled.effective_level("t20:sub:leaf"), Some(LoggerLevel::Error.as_u8()));
  assert_eq!(spilled.effective_level("t23:leaf"), Some(LoggerLevel::Debug.as_u8()));

  // Also verify via LoggerService + ExporterConfig::levels (PrefixMap::from_hash_map > 16 entries).
  let mut levels = HashMap::from([("default".to_owned(), LoggerLevel::Warn.as_u8()), (String::new(), LoggerLevel::Trace.as_u8())]);
  for i in 0..24usize {
    levels.insert(format!("svc{i:02}"), LoggerLevel::Debug.as_u8());
  }
  let svc = service_clean();
  let cap = Arc::new(RecordingExporter::new(ExporterConfig { levels: Some(levels), ..ExporterConfig::default() }));
  svc.register_exporter(cap.clone());
  svc.logger(":abc").trace(vec!["empty-key-prefix".into()]);
  svc.logger("abc").trace(vec!["should-not-match-empty-key".into()]);
  svc.logger("svc21:op").debug(vec!["spilled-target-match".into()]);
  let snap = cap.snapshot();
  assert_eq!(snap.len(), 2);
  assert_eq!(snap[0].name.as_ref(), ":abc");
  assert_eq!(snap[1].name.as_ref(), "svc21:op");
}

#[test]
fn bindings_fill_flat_overlay_len_two_and_three_permutations_and_dups() {
  let svc = service_clean();
  let cap = rec(LoggerLevel::Trace);
  svc.register_exporter(cap.clone());

  let root = svc.logger("ov");
  let child = root.child([("b", LogValue::Int(0)), ("p", LogValue::from("parent"))]);

  // len == 2: sorted, reverse-sorted, duplicate (keep last), with and without parent.
  root.info_fields(vec!["2-sorted".into()], [("a", LogValue::Int(1)), ("b", LogValue::Int(2))]);
  root.info_fields(vec!["2-rev".into()], [("b", LogValue::Int(2)), ("a", LogValue::Int(1))]);
  root.info_fields(vec!["2-dup".into()], [("a", LogValue::Int(1)), ("a", LogValue::Int(2))]);
  child.info_fields(vec!["2-parent".into()], [("z", LogValue::Int(9)), ("b", LogValue::Int(20))]);

  // len == 3: all 6 permutations of (a, b, c).
  let perms: [[(&str, i64); 3]; 6] =
    [[("a", 1), ("b", 2), ("c", 3)], [("a", 1), ("c", 3), ("b", 2)], [("b", 2), ("a", 1), ("c", 3)], [("b", 2), ("c", 3), ("a", 1)], [("c", 3), ("a", 1), ("b", 2)], [("c", 3), ("b", 2), ("a", 1)]];
  for (i, perm) in perms.iter().enumerate() {
    root.info_fields(vec![format!("3-perm-{i}").into()], perm.iter().map(|&(k, v)| (k, LogValue::Int(v))));
  }

  // len == 3: duplicate patterns (keep last for each duplicate key).
  root.info_fields(vec!["3-dup-01".into()], [("a", LogValue::Int(1)), ("a", LogValue::Int(2)), ("b", LogValue::Int(3))]);
  root.info_fields(vec!["3-dup-12".into()], [("a", LogValue::Int(1)), ("b", LogValue::Int(2)), ("b", LogValue::Int(3))]);
  root.info_fields(vec!["3-dup-02".into()], [("b", LogValue::Int(1)), ("a", LogValue::Int(2)), ("b", LogValue::Int(3))]);
  root.info_fields(vec!["3-dup-all".into()], [("a", LogValue::Int(1)), ("a", LogValue::Int(2)), ("a", LogValue::Int(3))]);
  child.info_fields(vec!["3-parent".into()], [("c", LogValue::Int(3)), ("b", LogValue::Int(22)), ("a", LogValue::Int(1))]);

  let snap = cap.snapshot();
  let entries = |idx: usize| -> Vec<(&str, &LogValue)> { snap[idx].bindings.iter().collect() };

  assert_eq!(entries(0), vec![("a", &LogValue::Int(1)), ("b", &LogValue::Int(2))]);
  assert_eq!(entries(1), vec![("a", &LogValue::Int(1)), ("b", &LogValue::Int(2))]);
  assert_eq!(entries(2), vec![("a", &LogValue::Int(2))]);
  assert_eq!(snap[2].bindings.len(), 1);
  assert_eq!(entries(3), vec![("b", &LogValue::Int(20)), ("p", &LogValue::from("parent")), ("z", &LogValue::Int(9))]);
  assert_eq!(snap[3].bindings.len(), 3);

  for i in 0..6usize {
    assert_eq!(entries(4 + i), vec![("a", &LogValue::Int(1)), ("b", &LogValue::Int(2)), ("c", &LogValue::Int(3))], "3-perm-{i}");
    assert_eq!(snap[4 + i].bindings.len(), 3);
  }
  assert_eq!(entries(10), vec![("a", &LogValue::Int(2)), ("b", &LogValue::Int(3))]);
  assert_eq!(entries(11), vec![("a", &LogValue::Int(1)), ("b", &LogValue::Int(3))]);
  assert_eq!(entries(12), vec![("a", &LogValue::Int(2)), ("b", &LogValue::Int(3))]);
  assert_eq!(entries(13), vec![("a", &LogValue::Int(3))]);
  assert_eq!(entries(14), vec![("a", &LogValue::Int(1)), ("b", &LogValue::Int(22)), ("c", &LogValue::Int(3)), ("p", &LogValue::from("parent"))]);
  assert_eq!(snap[14].bindings.len(), 4);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn exporter_status_over_32_threads_concurrency_no_lost_updates() {
  const THREADS: usize = 40;
  const ROUNDS: usize = 8;

  let svc = service_clean();
  let flaky = rec(LoggerLevel::Trace);
  let obs = rec(LoggerLevel::Trace);
  svc.register_exporter(flaky.clone());
  svc.register_exporter(obs.clone());

  let barrier = Arc::new(Barrier::new(THREADS + 1));
  let handles: Vec<_> = (0..THREADS)
    .map(|t| {
      let (svc_t, b) = (svc.clone(), Arc::clone(&barrier));
      std::thread::spawn(move || {
        let log = svc_t.logger(format!("shard:{t}"));
        for round in 0..ROUNDS {
          b.wait();
          for i in 0..16usize {
            log.info(vec![format!("r{round}-t{t}-i{i}").into()]);
          }
          b.wait();
        }
      })
    })
    .collect();

  for round in 0..ROUNDS {
    // Trigger initial/post-recovery failure before concurrent >32-thread success wave.
    flaky.fail.store(true, Ordering::Release);
    svc.logger("probe").info(vec![format!("fail-{round}").into()]);
    assert_eq!(obs.error_reports(), round + 1, "round {round} failure must be reported");

    // Flip healthy and run all 40 threads concurrently (wrapping past OK_SHARDS=32 onto shard 0..7).
    flaky.fail.store(false, Ordering::Release);
    barrier.wait();
    barrier.wait();
  }

  for h in handles {
    h.join().unwrap();
  }

  // Final failure after last >32-thread recovery wave must report.
  flaky.fail.store(true, Ordering::Release);
  svc.logger("probe").info(vec!["fail-final".into()]);
  assert_eq!(obs.error_reports(), ROUNDS + 1, "post-recovery failure after >32-thread concurrency must never be lost");
}

#[cfg(not(target_arch = "wasm32"))]
fn run_subprocess_with_timeout(cmd: &mut Command, timeout: Duration) -> std::process::Output {
  let child = cmd.stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped()).spawn().unwrap();
  let (tx, rx) = mpsc::sync_channel(1);
  let waiter = std::thread::spawn(move || {
    let _ = tx.send(child.wait_with_output());
  });
  match rx.recv_timeout(timeout) {
    Ok(res) => {
      waiter.join().unwrap();
      res.unwrap()
    }
    Err(_) => panic!("subprocess timed out after {timeout:?}"),
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn shared_console_exporter_flushes_on_drop_without_explicit_flush_in_subprocess() {
  const CHILD_ENV: &str = "CORDIS_TEST_SHARED_CONSOLE_DROP_FLUSH_CHILD";
  const COUNT: usize = 24;

  if std::env::var_os(CHILD_ENV).is_some() {
    println!();
    {
      let cfg = ExporterConfig::new().with_timestamps(false).with_default_level(LoggerLevel::Trace.as_u8());
      let exp = ConsoleExporter::with_config(cfg);
      for i in 0..COUNT {
        exp.export(&make_msg((i * 2 + 1) as u64, 1_700_000_000_000 + i as u64, "shdrop", LoggerType::Info, &format!("shared-out-{i:02}"))).unwrap();
        let err_kind = if i % 2 == 0 { LoggerType::Warn } else { LoggerType::Error };
        exp.export(&make_msg((i * 2 + 2) as u64, 1_700_000_000_000 + i as u64, "shdrop", err_kind, &format!("shared-err-{i:02}"))).unwrap();
      }
      assert_eq!(exp.dropped_count(), 0);
      // Drop without calling flush().
    }
    {
      let svc = LoggerService::new();
      svc.refresh_env_log_filter_from(|_| None);
      let log = svc.logger("shsvc");
      log.info(vec!["svc-final-info".into()]);
      log.warn(vec!["svc-final-warn".into()]);
      log.error(vec!["svc-final-error".into()]);
      // Drop LoggerService and its default ConsoleExporter without calling flush().
    }
    std::process::exit(0);
  }

  let output = run_child_test("shared_console_exporter_flushes_on_drop_without_explicit_flush_in_subprocess", CHILD_ENV);

  let stdout = String::from_utf8(output.stdout).unwrap();
  let stderr = String::from_utf8(output.stderr).unwrap();
  for i in 0..COUNT {
    let expected_out = format!("[I] shdrop shared-out-{i:02}");
    assert!(stdout.lines().any(|line| line == expected_out), "missing stdout record {expected_out:?} in:\n{stdout}");
    let expected_err = if i % 2 == 0 { format!("[W] shdrop shared-err-{i:02}") } else { format!("[E] shdrop shared-err-{i:02}") };
    assert!(stderr.lines().any(|line| line == expected_err), "missing stderr record {expected_err:?} in:\n{stderr}");
  }
  assert!(stdout.lines().any(|line| line.ends_with("[I] shsvc svc-final-info")), "missing default LoggerService info line in:\n{stdout}");
  assert!(stderr.lines().any(|line| line.ends_with("[W] shsvc svc-final-warn")), "missing default LoggerService warn line in:\n{stderr}");
  assert!(stderr.lines().any(|line| line.ends_with("[E] shsvc svc-final-error")), "missing default LoggerService error line in:\n{stderr}");
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn shared_console_exporter_full_queue_drop_flushes_without_deadlock_in_subprocess() {
  const CHILD_ENV: &str = "CORDIS_TEST_SHARED_CONSOLE_SAT_DROP_CHILD";
  const COUNTS_ENV: &str = "CORDIS_TEST_SHARED_CONSOLE_SAT_COUNTS";

  if std::env::var_os(CHILD_ENV).is_some() {
    println!();
    let counts_path = std::env::var_os(COUNTS_ENV).unwrap();
    let accepted_out = Arc::new(AtomicU64::new(0));
    let accepted_err = Arc::new(AtomicU64::new(0));
    let dropped = Arc::new(AtomicU64::new(0));
    {
      let exp = Arc::new(ConsoleExporter::with_config(ExporterConfig::new().with_timestamps(false)));
      const THREADS: usize = 8;
      const PER_THREAD: usize = 768;
      let barrier = Arc::new(Barrier::new(THREADS));
      let pad = "S".repeat(512);
      let handles: Vec<_> = (0..THREADS)
        .map(|t| {
          let (exp, b, out_c, err_c, drop_c, pad) = (Arc::clone(&exp), Arc::clone(&barrier), Arc::clone(&accepted_out), Arc::clone(&accepted_err), Arc::clone(&dropped), pad.clone());
          std::thread::spawn(move || {
            b.wait();
            for i in 0..PER_THREAD {
              let sn = (t * PER_THREAD + i + 1) as u64;
              let is_err = i % 4 == 0;
              let kind = if is_err { LoggerType::Error } else { LoggerType::Info };
              match exp.export(&make_msg(sn, sn, "shsat", kind, &format!("t{t}-i{i:04}-{pad}"))) {
                Ok(()) => {
                  if is_err {
                    err_c.fetch_add(1, Ordering::Relaxed);
                  } else {
                    out_c.fetch_add(1, Ordering::Relaxed);
                  }
                }
                Err(e) => {
                  assert_eq!(e, "console exporter queue full; record dropped");
                  drop_c.fetch_add(1, Ordering::Relaxed);
                }
              }
            }
          })
        })
        .collect();
      for h in handles {
        h.join().unwrap();
      }
      assert_eq!(exp.dropped_count(), dropped.load(Ordering::Acquire));
      // Drop exp without calling flush() while the shared queue is under heavy/full-queue load.
    }
    let summary = format!("{}\n{}\n", accepted_out.load(Ordering::Acquire), accepted_err.load(Ordering::Acquire));
    std::fs::write(counts_path, summary).unwrap();
    std::process::exit(0);
  }

  let dir = TempDir::new("shared-console-sat");
  let counts_path = dir.path().join("counts.txt");
  let output = run_child_test_with_env("shared_console_exporter_full_queue_drop_flushes_without_deadlock_in_subprocess", CHILD_ENV, &[(COUNTS_ENV, counts_path.as_os_str())], Duration::from_secs(20));

  let raw_counts = std::fs::read_to_string(&counts_path).unwrap();
  let mut lines = raw_counts.lines();
  let expected_out: usize = lines.next().unwrap().parse().unwrap();
  let expected_err: usize = lines.next().unwrap().parse().unwrap();
  assert!(expected_out > 0 && expected_err > 0, "expected accepted stdout/stderr records");

  let actual_out = std::str::from_utf8(&output.stdout).unwrap().lines().filter(|l| l.starts_with("[I] shsat ")).count();
  let actual_err = std::str::from_utf8(&output.stderr).unwrap().lines().filter(|l| l.starts_with("[E] shsat ")).count();
  assert_eq!(actual_out, expected_out, "all accepted stdout records must flush before exit");
  assert_eq!(actual_err, expected_err, "all accepted stderr records must flush before exit");
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn dropping_one_shared_console_exporter_flushes_while_sibling_continues_logging() {
  const CHILD_ENV: &str = "CORDIS_TEST_SHARED_CONSOLE_SIBLING_CHILD";

  if std::env::var_os(CHILD_ENV).is_some() {
    println!();
    let exp_a = ConsoleExporter::with_config(ExporterConfig::new().with_timestamps(false));
    let exp_b = ConsoleExporter::with_config(ExporterConfig::new().with_timestamps(false));

    exp_a.export(&make_msg(1, 1, "sib", LoggerType::Info, "a-out-1")).unwrap();
    exp_a.export(&make_msg(2, 2, "sib", LoggerType::Error, "a-err-1")).unwrap();
    exp_b.export(&make_msg(3, 3, "sib", LoggerType::Info, "b-out-before")).unwrap();
    exp_b.export(&make_msg(4, 4, "sib", LoggerType::Warn, "b-err-before")).unwrap();

    // Drop exp_a without calling flush(); STDIO_WORKER must flush and stay open.
    drop(exp_a);

    exp_b.export(&make_msg(5, 5, "sib", LoggerType::Info, "b-out-after")).unwrap();
    exp_b.export(&make_msg(6, 6, "sib", LoggerType::Warn, "b-err-after")).unwrap();
    exp_b.flush();
    assert_eq!(exp_b.dropped_count(), 0);
    assert_eq!(exp_b.last_error(), None);

    let exp_c = ConsoleExporter::with_config(ExporterConfig::new().with_timestamps(false));
    exp_c.export(&make_msg(7, 7, "sib", LoggerType::Info, "c-out-after")).unwrap();
    exp_c.export(&make_msg(8, 8, "sib", LoggerType::Error, "c-err-after")).unwrap();
    assert_eq!(exp_c.dropped_count(), 0);
    assert_eq!(exp_c.last_error(), None);
    drop(exp_b);
    drop(exp_c);
    std::process::exit(0);
  }

  let output = run_child_test("dropping_one_shared_console_exporter_flushes_while_sibling_continues_logging", CHILD_ENV);

  let stdout_lines: Vec<&str> = std::str::from_utf8(&output.stdout).unwrap().lines().filter(|l| l.contains(" sib ")).collect();
  let stderr_lines: Vec<&str> = std::str::from_utf8(&output.stderr).unwrap().lines().filter(|l| l.contains(" sib ")).collect();
  assert_eq!(stdout_lines, vec!["[I] sib a-out-1", "[I] sib b-out-before", "[I] sib b-out-after", "[I] sib c-out-after"]);
  assert_eq!(stderr_lines, vec!["[E] sib a-err-1", "[W] sib b-err-before", "[W] sib b-err-after", "[E] sib c-err-after"]);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn unused_default_console_exporter_drops_without_spawning_shared_worker() {
  const CHILD_ENV: &str = "CORDIS_TEST_UNUSED_DEFAULT_CONSOLE_CHILD";

  if std::env::var_os(CHILD_ENV).is_some() {
    #[cfg(target_os = "linux")]
    let has_shared_console_worker = || has_worker_thread(|name| name == "cordis-console-0" || name == "cordis-console-");

    #[cfg(target_os = "linux")]
    assert!(!has_shared_console_worker(), "unexpected pre-existing cordis-console-0 worker thread");

    let exp = ConsoleExporter::new();
    let svc = LoggerService::new();
    assert_eq!(exp.dropped_count(), 0);
    assert_eq!(exp.last_error(), None);
    exp.flush();
    svc.flush();

    #[cfg(target_os = "linux")]
    assert!(!has_shared_console_worker(), "unused default ConsoleExporter must not spawn cordis-console-0");

    drop(exp);
    drop(svc);

    #[cfg(target_os = "linux")]
    assert!(!has_shared_console_worker(), "dropping unused default ConsoleExporter must not spawn cordis-console-0");

    // Verify the detector observes the worker once a default exporter actually writes.
    let active = ConsoleExporter::with_config(ExporterConfig::new().with_timestamps(false));
    active.export(&make_msg(1, 1, "lazy", LoggerType::Info, "spawn-now")).unwrap();
    active.flush();
    #[cfg(target_os = "linux")]
    assert!(has_shared_console_worker(), "writing to default ConsoleExporter must spawn cordis-console-0");
    drop(active);

    std::process::exit(0);
  }

  let _ = run_child_test("unused_default_console_exporter_drops_without_spawning_shared_worker", CHILD_ENV);
}

#[test]
fn timestamp_formats_iso8601_time_only_epoch_ms_and_disabled_toggle() {
  assert_eq!(TimestampFormat::default(), TimestampFormat::Iso8601);
  assert_eq!(ExporterConfig::default().timestamp_format, TimestampFormat::Iso8601);
  let cfg_time = ExporterConfig::new().with_timestamp_format(TimestampFormat::TimeOnly);
  assert_eq!(FormatOptions::from_config(&cfg_time).timestamp_format, TimestampFormat::TimeOnly);
  let cfg_epoch = ExporterConfig::new().with_timestamp_format(TimestampFormat::EpochMs);
  assert_eq!(FormatOptions::from_config(&cfg_epoch).timestamp_format, TimestampFormat::EpochMs);

  let msg = |ts: u64| Message { sn: 7, ts, name: Arc::from("ts"), kind: LoggerType::Info, level: LoggerLevel::Info.as_u8(), args: vec![LogValue::from("ok")], bindings: Bindings::default() };

  // 1. Pretty mode (plain and ANSI): Iso8601, TimeOnly, EpochMs, and timestamps: false.
  let sample_ts = 1_700_000_000_042u64; // 2023-11-14T22:13:20.042Z
  let encode_str = |opts: FormatOptions, ts: u64| String::from_utf8(encode_record(opts, &msg(ts)).unwrap()).unwrap();

  assert_eq!(encode_str(FormatOptions { format: OutputFormat::Pretty, timestamps: true, timestamp_format: TimestampFormat::Iso8601, ansi: false }, sample_ts), "2023-11-14T22:13:20.042Z [I] ts ok\n");
  assert_eq!(
    encode_str(FormatOptions { format: OutputFormat::Pretty, timestamps: true, timestamp_format: TimestampFormat::Iso8601, ansi: true }, sample_ts),
    "\x1b[2m2023-11-14T22:13:20.042Z\x1b[0m \x1b[32m[I]\x1b[0m ts ok\n"
  );
  assert_eq!(encode_str(FormatOptions { format: OutputFormat::Pretty, timestamps: true, timestamp_format: TimestampFormat::TimeOnly, ansi: false }, sample_ts), "22:13:20.042 [I] ts ok\n");
  assert_eq!(
    encode_str(FormatOptions { format: OutputFormat::Pretty, timestamps: true, timestamp_format: TimestampFormat::TimeOnly, ansi: true }, sample_ts),
    "\x1b[2m22:13:20.042\x1b[0m \x1b[32m[I]\x1b[0m ts ok\n"
  );
  assert_eq!(encode_str(FormatOptions { format: OutputFormat::Pretty, timestamps: true, timestamp_format: TimestampFormat::EpochMs, ansi: false }, sample_ts), "1700000000042 [I] ts ok\n");
  assert_eq!(
    encode_str(FormatOptions { format: OutputFormat::Pretty, timestamps: true, timestamp_format: TimestampFormat::EpochMs, ansi: true }, sample_ts),
    "\x1b[2m1700000000042\x1b[0m \x1b[32m[I]\x1b[0m ts ok\n"
  );
  assert_eq!(encode_str(FormatOptions { format: OutputFormat::Pretty, timestamps: false, timestamp_format: TimestampFormat::Iso8601, ansi: false }, sample_ts), "[I] ts ok\n");

  // 2. Unix epoch (ts = 0) and leap day (2024-02-29) and midnight rollover sharing one EncodeScratch.
  const LEAP_START: u64 = 1_709_164_800_000; // 2024-02-29T00:00:00.000Z
  const LEAP_END: u64 = 1_709_251_199_999; // 2024-02-29T23:59:59.999Z
  const MAR1_START: u64 = 1_709_251_200_000; // 2024-03-01T00:00:00.000Z
  const YEAR_10000: u64 = 253_402_300_800_000; // 10000-01-01T00:00:00.000Z (out of 0..=9999)

  let iso_plain = FormatOptions { format: OutputFormat::Pretty, timestamps: true, timestamp_format: TimestampFormat::Iso8601, ansi: false };
  let iso_ansi = FormatOptions { format: OutputFormat::Pretty, timestamps: true, timestamp_format: TimestampFormat::Iso8601, ansi: true };
  let mut scratch = EncodeScratch::new(128);
  for (ts, expected) in [
    (0u64, "1970-01-01T00:00:00.000Z [I] ts ok\n"),
    (0u64, "1970-01-01T00:00:00.000Z [I] ts ok\n"),          // exact cache hit
    (456u64, "1970-01-01T00:00:00.456Z [I] ts ok\n"),        // sub-second cache hit
    (86_399_999u64, "1970-01-01T23:59:59.999Z [I] ts ok\n"), // same-day different second
    (86_400_000u64, "1970-01-02T00:00:00.000Z [I] ts ok\n"), // forward midnight rollover
    (86_399_999u64, "1970-01-01T23:59:59.999Z [I] ts ok\n"), // backward midnight rollover
    (LEAP_START, "2024-02-29T00:00:00.000Z [I] ts ok\n"),
    (LEAP_END, "2024-02-29T23:59:59.999Z [I] ts ok\n"),
    (MAR1_START, "2024-03-01T00:00:00.000Z [I] ts ok\n"),
    (YEAR_10000, "253402300800000 [I] ts ok\n"),                // out-of-range year falls back to epoch ms
    (u64::MAX, "18446744073709551615 [I] ts ok\n"),             // u64::MAX falls back safely
    (LEAP_START + 123, "2024-02-29T00:00:00.123Z [I] ts ok\n"), // recovery after out-of-range fallback
  ] {
    encode_record_into(iso_plain, &msg(ts), &mut scratch).unwrap();
    assert_eq!(std::str::from_utf8(scratch.as_bytes()).unwrap(), expected, "pretty plain mismatch for ts={ts}");
  }
  encode_record_into(iso_ansi, &msg(YEAR_10000), &mut scratch).unwrap();
  assert_eq!(std::str::from_utf8(scratch.as_bytes()).unwrap(), "\x1b[2m253402300800000\x1b[0m \x1b[32m[I]\x1b[0m ts ok\n");

  // 3. Postcard binary u64 timestamp is unchanged regardless of timestamps / timestamp_format.
  let pc_a = encode_record(FormatOptions { format: OutputFormat::Postcard, timestamps: true, timestamp_format: TimestampFormat::Iso8601, ansi: false }, &msg(sample_ts)).unwrap();
  let pc_b = encode_record(FormatOptions { format: OutputFormat::Postcard, timestamps: false, timestamp_format: TimestampFormat::EpochMs, ansi: false }, &msg(sample_ts)).unwrap();
  assert_eq!(pc_a, pc_b);
  assert_eq!(Message::from_postcard(&pc_a[4..]).unwrap().ts, sample_ts);

  // 4. JSON mode: Iso8601, TimeOnly, EpochMs, timestamps: false (omits "ts"), midnight rollover, and out-of-range year fallback.
  #[cfg(feature = "json")]
  {
    assert_eq!(serde_json::to_string(&TimestampFormat::Iso8601).unwrap(), "\"iso8601\"");
    assert_eq!(serde_json::to_string(&TimestampFormat::TimeOnly).unwrap(), "\"time-only\"");
    assert_eq!(serde_json::to_string(&TimestampFormat::EpochMs).unwrap(), "\"epoch-ms\"");
    assert_eq!(serde_json::from_str::<TimestampFormat>("\"iso8601\"").unwrap(), TimestampFormat::Iso8601);

    let parse_json = |opts: FormatOptions, ts: u64, sc: &mut EncodeScratch| -> serde_json::Value {
      encode_record_into(opts, &msg(ts), sc).unwrap();
      serde_json::from_slice(sc.as_bytes()).expect("must produce valid JSON")
    };

    let json_iso = FormatOptions { format: OutputFormat::Json, timestamps: true, timestamp_format: TimestampFormat::Iso8601, ansi: false };
    let json_time = FormatOptions { format: OutputFormat::Json, timestamps: true, timestamp_format: TimestampFormat::TimeOnly, ansi: false };
    let json_epoch = FormatOptions { format: OutputFormat::Json, timestamps: true, timestamp_format: TimestampFormat::EpochMs, ansi: false };
    let json_no_ts = FormatOptions { format: OutputFormat::Json, timestamps: false, timestamp_format: TimestampFormat::Iso8601, ansi: false };

    let mut jsc = EncodeScratch::new(256);
    assert_eq!(parse_json(json_iso, 0, &mut jsc)["ts"], serde_json::json!("1970-01-01T00:00:00.000Z"));
    assert_eq!(parse_json(json_iso, sample_ts, &mut jsc)["ts"], serde_json::json!("2023-11-14T22:13:20.042Z"));
    assert_eq!(parse_json(json_iso, LEAP_END, &mut jsc)["ts"], serde_json::json!("2024-02-29T23:59:59.999Z"));
    assert_eq!(parse_json(json_iso, MAR1_START, &mut jsc)["ts"], serde_json::json!("2024-03-01T00:00:00.000Z"));
    assert_eq!(parse_json(json_iso, YEAR_10000, &mut jsc)["ts"], serde_json::json!(YEAR_10000));
    assert_eq!(parse_json(json_iso, u64::MAX, &mut jsc)["ts"], serde_json::json!(u64::MAX));
    assert_eq!(parse_json(json_iso, LEAP_START, &mut jsc)["ts"], serde_json::json!("2024-02-29T00:00:00.000Z"));

    assert_eq!(parse_json(json_time, sample_ts, &mut jsc)["ts"], serde_json::json!("22:13:20.042"));
    assert_eq!(parse_json(json_epoch, sample_ts, &mut jsc)["ts"], serde_json::json!(sample_ts));

    let omitted = parse_json(json_no_ts, sample_ts, &mut jsc);
    assert!(omitted.as_object().unwrap().get("ts").is_none(), "timestamps: false must omit \"ts\" key: {omitted}");
    assert_eq!(omitted["sn"], serde_json::json!(7));
    assert_eq!(omitted["name"], serde_json::json!("ts"));
    assert_eq!(omitted["args"], serde_json::json!(["ok"]));
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn shared_console_exporter_shutdown_rejects_post_shutdown_writes_while_sibling_works() {
  const CHILD_ENV: &str = "CORDIS_TEST_SHARED_CONSOLE_SHUTDOWN_REJECT_CHILD";

  if std::env::var_os(CHILD_ENV).is_some() {
    // 1. Unused default ConsoleExporter::shutdown() marks it closed without spawning STDIO_WORKER.
    let unused = ConsoleExporter::with_config(ExporterConfig::new().with_timestamps(false));
    unused.shutdown();
    let unused_err = unused.export(&make_msg(0, 0, "shcls", LoggerType::Info, "unused-after-shutdown")).unwrap_err();
    assert_eq!(unused_err, "console exporter worker disconnected");
    assert_eq!(unused.last_error().as_deref(), Some("console exporter worker disconnected"));
    assert_eq!(unused.dropped_count(), 0);
    #[cfg(target_os = "linux")]
    assert!(!has_worker_thread(|name| name == "cordis-console-0" || name == "cordis-console-"), "shutting down unused default ConsoleExporter must not spawn STDIO_WORKER");

    println!();
    let exp_a = Arc::new(ConsoleExporter::with_config(ExporterConfig::new().with_timestamps(false)));
    let exp_b = Arc::new(ConsoleExporter::with_config(ExporterConfig::new().with_timestamps(false)));

    exp_a.export(&make_msg(1, 1, "shcls", LoggerType::Info, "a-out-before")).unwrap();
    exp_a.export(&make_msg(2, 2, "shcls", LoggerType::Error, "a-err-before")).unwrap();
    exp_b.export(&make_msg(3, 3, "shcls", LoggerType::Info, "b-out-before")).unwrap();
    exp_b.export(&make_msg(4, 4, "shcls", LoggerType::Warn, "b-err-before")).unwrap();

    // Explicit ConsoleExporter::shutdown() must flush exp_a and mark only exp_a closed.
    exp_a.shutdown();
    // Idempotent second shutdown must not panic or affect sibling.
    exp_a.shutdown();

    let err_out = exp_a.export(&make_msg(5, 5, "shcls", LoggerType::Info, "a-out-rejected")).unwrap_err();
    assert_eq!(err_out, "console exporter worker disconnected");
    assert_eq!(exp_a.last_error().as_deref(), Some("console exporter worker disconnected"));
    assert_eq!(exp_a.dropped_count(), 0);

    let err_err = exp_a.export_shared(&Arc::new(make_msg(6, 6, "shcls", LoggerType::Error, "a-err-rejected"))).unwrap_err();
    assert_eq!(err_err, "console exporter worker disconnected");
    assert_eq!(exp_a.last_error().as_deref(), Some("console exporter worker disconnected"));
    assert_eq!(exp_a.dropped_count(), 0);

    // Sibling sharing STDIO_WORKER continues working normally.
    exp_b.export(&make_msg(7, 7, "shcls", LoggerType::Info, "b-out-after")).unwrap();
    exp_b.export(&make_msg(8, 8, "shcls", LoggerType::Warn, "b-err-after")).unwrap();
    exp_b.shutdown();
    assert_eq!(exp_b.dropped_count(), 0);
    assert_eq!(exp_b.last_error(), None);

    let err_b = exp_b.export(&make_msg(9, 9, "shcls", LoggerType::Info, "b-out-rejected")).unwrap_err();
    assert_eq!(err_b, "console exporter worker disconnected");
    assert_eq!(exp_b.last_error().as_deref(), Some("console exporter worker disconnected"));

    std::process::exit(0);
  }

  let output = run_child_test("shared_console_exporter_shutdown_rejects_post_shutdown_writes_while_sibling_works", CHILD_ENV);
  let stdout_lines: Vec<&str> = std::str::from_utf8(&output.stdout).unwrap().lines().filter(|l| l.contains(" shcls ")).collect();
  let stderr_lines: Vec<&str> = std::str::from_utf8(&output.stderr).unwrap().lines().filter(|l| l.contains(" shcls ")).collect();
  assert_eq!(stdout_lines, vec!["[I] shcls a-out-before", "[I] shcls b-out-before", "[I] shcls b-out-after"]);
  assert_eq!(stderr_lines, vec!["[E] shcls a-err-before", "[W] shcls b-err-before", "[W] shcls b-err-after"]);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn shared_console_exporter_full_queue_explicit_shutdown_drains_and_rejects_afterward() {
  const CHILD_ENV: &str = "CORDIS_TEST_SHARED_CONSOLE_FULL_SHUTDOWN_CHILD";
  const COUNTS_ENV: &str = "CORDIS_TEST_SHARED_CONSOLE_FULL_SHUTDOWN_COUNTS";

  if std::env::var_os(CHILD_ENV).is_some() {
    let counts_path = std::env::var_os(COUNTS_ENV).expect("counts path env");
    let exp = Arc::new(ConsoleExporter::with_config(ExporterConfig::new().with_timestamps(false)));
    exp.export(&make_msg(0, 0, "warm", LoggerType::Info, "init")).unwrap();
    exp.flush();

    const THREADS: usize = 6;
    const PER_THREAD: usize = 2_000;
    let accepted_out = Arc::new(AtomicUsize::new(0));
    let accepted_err = Arc::new(AtomicUsize::new(0));
    let barrier = Arc::new(Barrier::new(THREADS));
    let pad = "Q".repeat(512);
    let handles: Vec<_> = (0..THREADS)
      .map(|t| {
        let (exp, b, out_c, err_c, pad) = (Arc::clone(&exp), Arc::clone(&barrier), Arc::clone(&accepted_out), Arc::clone(&accepted_err), pad.clone());
        std::thread::spawn(move || {
          b.wait();
          for i in 0..PER_THREAD {
            let sn = (t * PER_THREAD + i + 1) as u64;
            let is_err = i % 4 == 0;
            let kind = if is_err { LoggerType::Error } else { LoggerType::Info };
            if exp.export(&make_msg(sn, sn, "shsd", kind, &format!("t{t}-i{i:04}-{pad}"))).is_ok() {
              if is_err {
                err_c.fetch_add(1, Ordering::Relaxed);
              } else {
                out_c.fetch_add(1, Ordering::Relaxed);
              }
            }
          }
        })
      })
      .collect();
    for h in handles {
      h.join().unwrap();
    }

    // Explicit shutdown() under saturated shared queue must drain all accepted logs and reject subsequent writes.
    exp.shutdown();
    let post_err = exp.export(&make_msg(999_999, 999_999, "shsd", LoggerType::Info, "after-shutdown")).unwrap_err();
    assert_eq!(post_err, "console exporter worker disconnected");
    assert_eq!(exp.last_error().as_deref(), Some("console exporter worker disconnected"));

    let summary = format!("{}\n{}\n", accepted_out.load(Ordering::Acquire), accepted_err.load(Ordering::Acquire));
    std::fs::write(counts_path, summary).unwrap();
    std::process::exit(0);
  }

  let dir = TempDir::new("shared-console-full-sd");
  let counts_path = dir.path().join("counts.txt");
  let output =
    run_child_test_with_env("shared_console_exporter_full_queue_explicit_shutdown_drains_and_rejects_afterward", CHILD_ENV, &[(COUNTS_ENV, counts_path.as_os_str())], Duration::from_secs(20));

  let raw_counts = std::fs::read_to_string(&counts_path).unwrap();
  let mut lines = raw_counts.lines();
  let expected_out: usize = lines.next().unwrap().parse().unwrap();
  let expected_err: usize = lines.next().unwrap().parse().unwrap();
  assert!(expected_out > 0 && expected_err > 0, "expected accepted stdout/stderr records");

  let stdout_str = std::str::from_utf8(&output.stdout).unwrap();
  let stderr_str = std::str::from_utf8(&output.stderr).unwrap();
  assert!(!stdout_str.contains("after-shutdown"), "post-shutdown record must never be written");
  let actual_out = stdout_str.lines().filter(|l| l.starts_with("[I] shsd ")).count();
  let actual_err = stderr_str.lines().filter(|l| l.starts_with("[E] shsd ")).count();
  assert_eq!(actual_out, expected_out, "all accepted stdout records must flush before shutdown returns");
  assert_eq!(actual_err, expected_err, "all accepted stderr records must flush before shutdown returns");
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn lossy_concurrent_oversized_payloads_never_bypass_queue_max_bytes() {
  let dir = TempDir::new("lossy-oversized-race");
  const MAX_BYTES: usize = 512;

  // 1. FileExporter: concurrent fillers saturate/drain byte budget while oversized threads try to race through relaxed-load -> lock transition.
  let path = dir.path().join("strict-bytes.log");
  let cfg = ExporterConfig::new().with_timestamps(false).with_queue_capacity(4_096).with_queue_max_bytes(MAX_BYTES).with_backpressure(BackpressureMode::Lossy);
  let exp = Arc::new(FileExporter::new(FileExporterConfig::new(&path).with_exporter_config(cfg)).unwrap());
  exp.export(&make_msg(0, 1, "race", LoggerType::Info, "warmup")).unwrap();
  exp.flush();

  const FILLERS: usize = 4;
  const OVERSIZED: usize = 4;
  const WAVES: usize = 40;
  const ITERS: usize = 64;
  let barrier = Arc::new(Barrier::new(FILLERS + OVERSIZED));
  let accepted_small = Arc::new(AtomicU64::new(1)); // warmup
  let dropped_small = Arc::new(AtomicU64::new(0));
  let accepted_oversized = Arc::new(AtomicU64::new(0));
  let dropped_oversized = Arc::new(AtomicU64::new(0));

  // "[I] f " (6) + 249 + "\n" (1) == 256 bytes (2 records saturate MAX_BYTES == 512).
  let small_payload = "S".repeat(249);
  // Strictly larger than MAX_BYTES (both <= INLINE_ENCODE_THRESHOLD and > INLINE_ENCODE_THRESHOLD).
  let big_2k = "B".repeat(2_048);
  let big_8k = "X".repeat(8_192);

  let mut handles = Vec::new();
  for t in 0..FILLERS {
    let (exp, b, ok_c, drop_c, payload) = (Arc::clone(&exp), Arc::clone(&barrier), Arc::clone(&accepted_small), Arc::clone(&dropped_small), small_payload.clone());
    handles.push(std::thread::spawn(move || {
      for wave in 0..WAVES {
        b.wait();
        for i in 0..ITERS {
          let sn = ((wave * FILLERS + t) * ITERS + i + 1) as u64;
          match exp.export(&make_msg(sn, sn, "f", LoggerType::Info, &payload)) {
            Ok(()) => {
              ok_c.fetch_add(1, Ordering::Relaxed);
            }
            Err(e) => {
              assert_eq!(e, "file exporter queue full; record dropped");
              drop_c.fetch_add(1, Ordering::Relaxed);
            }
          }
        }
      }
    }));
  }
  for t in 0..OVERSIZED {
    let (exp, b, ok_c, drop_c, p2k, p8k) = (Arc::clone(&exp), Arc::clone(&barrier), Arc::clone(&accepted_oversized), Arc::clone(&dropped_oversized), big_2k.clone(), big_8k.clone());
    handles.push(std::thread::spawn(move || {
      for wave in 0..WAVES {
        b.wait();
        for i in 0..ITERS {
          let sn = (1_000_000 + (wave * OVERSIZED + t) * ITERS + i) as u64;
          let payload = if (t + i) % 2 == 0 { &p2k } else { &p8k };
          match exp.export(&make_msg(sn, sn, "huge", LoggerType::Info, payload)) {
            Ok(()) => {
              ok_c.fetch_add(1, Ordering::Relaxed);
            }
            Err(e) => {
              assert_eq!(e, "file exporter queue full; record dropped");
              drop_c.fetch_add(1, Ordering::Relaxed);
            }
          }
        }
      }
    }));
  }
  for h in handles {
    h.join().unwrap();
  }
  exp.shutdown();

  assert_eq!(accepted_oversized.load(Ordering::Acquire), 0, "oversized payload must NEVER bypass queue_max_bytes under Lossy contention");
  assert_eq!(dropped_oversized.load(Ordering::Acquire), (OVERSIZED * WAVES * ITERS) as u64);
  assert_eq!(exp.dropped_count(), dropped_small.load(Ordering::Acquire) + dropped_oversized.load(Ordering::Acquire));

  let content = std::fs::read_to_string(&path).unwrap();
  let lines: Vec<&str> = content.lines().collect();
  assert_eq!(lines.len() as u64, accepted_small.load(Ordering::Acquire), "written lines must equal accepted small records");
  assert!(lines.iter().all(|l| !l.contains(" huge ") && l.len() <= MAX_BYTES), "no oversized record may appear in output");

  // 2. Dedicated ConsoleExporter with Lossy queue_max_bytes: oversized records must also never bypass under contention.
  let ccfg = ExporterConfig::new().with_timestamps(false).with_queue_capacity(4_096).with_queue_max_bytes(MAX_BYTES).with_backpressure(BackpressureMode::Lossy);
  let cexp = Arc::new(ConsoleExporter::with_config(ccfg));
  let cbarrier = Arc::new(Barrier::new(4));
  let c_oversized_ok = Arc::new(AtomicU64::new(0));
  let c_dropped = Arc::new(AtomicU64::new(0));
  let mut chandles = Vec::new();
  for t in 0..4usize {
    let (cexp, b, ok_c, drop_c, small, big) = (Arc::clone(&cexp), Arc::clone(&cbarrier), Arc::clone(&c_oversized_ok), Arc::clone(&c_dropped), small_payload.clone(), big_2k.clone());
    chandles.push(std::thread::spawn(move || {
      for wave in 0..16usize {
        b.wait();
        for i in 0..32usize {
          let sn = ((wave * 4 + t) * 32 + i + 1) as u64;
          if t % 2 == 0 {
            if let Err(e) = cexp.export(&make_msg(sn, sn, "cf", LoggerType::Info, &small)) {
              assert_eq!(e, "console exporter queue full; record dropped");
              drop_c.fetch_add(1, Ordering::Relaxed);
            }
          } else {
            match cexp.export(&make_msg(sn, sn, "chuge", LoggerType::Info, &big)) {
              Ok(()) => {
                ok_c.fetch_add(1, Ordering::Relaxed);
              }
              Err(e) => {
                assert_eq!(e, "console exporter queue full; record dropped");
                drop_c.fetch_add(1, Ordering::Relaxed);
              }
            }
          }
        }
      }
    }));
  }
  for h in chandles {
    h.join().unwrap();
  }
  cexp.shutdown();
  assert_eq!(c_oversized_ok.load(Ordering::Acquire), 0, "console oversized payload must never bypass queue_max_bytes");
  assert_eq!(cexp.dropped_count(), c_dropped.load(Ordering::Acquire));
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn unused_default_console_exporter_drops_and_shuts_down_without_spawning_worker() {
  const CHILD_ENV: &str = "CORDIS_TEST_UNUSED_DEFAULT_CONSOLE_CHILD";

  if std::env::var_os(CHILD_ENV).is_some() {
    #[cfg(target_os = "linux")]
    let has_stdio_worker = || has_worker_thread(|name| name == "cordis-console-0");

    #[cfg(target_os = "linux")]
    assert!(!has_stdio_worker(), "unexpected pre-existing cordis-console-0 worker thread");

    let exp = ConsoleExporter::default();
    assert_eq!(exp.dropped_count(), 0);
    assert_eq!(exp.last_error(), None);
    exp.flush();
    #[cfg(target_os = "linux")]
    assert!(!has_stdio_worker(), "flushing unused default ConsoleExporter must not spawn STDIO_WORKER");
    drop(exp);
    #[cfg(target_os = "linux")]
    assert!(!has_stdio_worker(), "dropping unused default ConsoleExporter must not spawn STDIO_WORKER");

    let exp2 = ConsoleExporter::default();
    exp2.shutdown();
    assert_eq!(exp2.last_error(), None);
    #[cfg(target_os = "linux")]
    assert!(!has_stdio_worker(), "shutting down unused default ConsoleExporter must not spawn STDIO_WORKER");

    let err = exp2.export(&make_msg(1, 1_700_000_000_001, "unused", LoggerType::Info, "after-shutdown")).unwrap_err();
    assert_eq!(err, "console exporter worker disconnected");
    assert_eq!(exp2.last_error().as_deref(), Some("console exporter worker disconnected"));
    #[cfg(target_os = "linux")]
    assert!(!has_stdio_worker(), "post-shutdown write on default ConsoleExporter must not spawn STDIO_WORKER");

    exp2.flush();
    exp2.shutdown();
    drop(exp2);
    #[cfg(target_os = "linux")]
    assert!(!has_stdio_worker(), "repeated shutdown/drop on unused default ConsoleExporter must not spawn STDIO_WORKER");

    std::process::exit(0);
  }

  let _ = run_child_test("unused_default_console_exporter_drops_and_shuts_down_without_spawning_worker", CHILD_ENV);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn default_console_exporter_concurrent_writes_and_shutdown_flushes_all_accepted() {
  const CHILD_ENV: &str = "CORDIS_TEST_SHARED_CONSOLE_SHUTDOWN_CHILD";
  const EXPECTED_PATH_ENV: &str = "CORDIS_TEST_SHARED_CONSOLE_EXPECTED_PATH";
  const ROUNDS: usize = 16;
  const WRITERS: usize = 4;
  const SHUTDOWNS: usize = 2;
  const PER_WRITER: usize = 32;

  if std::env::var_os(CHILD_ENV).is_some() {
    let expected_path = std::env::var_os(EXPECTED_PATH_ENV).expect("expected path env var must be set");
    let mut all_accepted = Vec::<String>::new();

    for round in 0..ROUNDS {
      let exp = Arc::new(ConsoleExporter::default());
      let accepted = Arc::new(Mutex::new(Vec::<String>::new()));

      // Second half seeds a write before the barrier so both pre-init and active-worker races are covered.
      if round >= ROUNDS / 2 {
        let seed = format!("shared-r{round:02}-seed");
        exp.export(&make_msg(1, 1_700_000_000_000 + round as u64, "sc", LoggerType::Info, &seed)).unwrap();
        accepted.lock().unwrap().push(format!("out:{seed}"));
      }

      let barrier = Arc::new(Barrier::new(WRITERS + SHUTDOWNS));
      let mut handles = Vec::new();

      for t in 0..WRITERS {
        let (exp_w, b, acc) = (Arc::clone(&exp), Arc::clone(&barrier), Arc::clone(&accepted));
        handles.push(std::thread::spawn(move || {
          b.wait();
          let mut local_ok = Vec::new();
          for i in 0..PER_WRITER {
            let is_err = (t + i) % 2 == 1;
            let kind = if is_err { LoggerType::Error } else { LoggerType::Info };
            let tag = format!("shared-r{round:02}-t{t}-i{i:02}");
            match exp_w.export(&make_msg((t * PER_WRITER + i + 2) as u64, 1_700_000_000_001 + i as u64, "sc", kind, &tag)) {
              Ok(()) => local_ok.push(format!("{}:{tag}", if is_err { "err" } else { "out" })),
              Err(e) => {
                assert!(e == "console exporter worker disconnected" || e == "console exporter queue full; record dropped", "unexpected export error: {e}");
              }
            }
          }
          acc.lock().unwrap().extend(local_ok);
        }));
      }

      for _ in 0..SHUTDOWNS {
        let (exp_s, b) = (Arc::clone(&exp), Arc::clone(&barrier));
        handles.push(std::thread::spawn(move || {
          b.wait();
          exp_s.shutdown();
        }));
      }

      for h in handles {
        h.join().unwrap();
      }

      let post_err = exp.export(&make_msg(9_999, 1_700_000_009_999, "sc", LoggerType::Info, &format!("post-shutdown-r{round:02}"))).unwrap_err();
      assert_eq!(post_err, "console exporter worker disconnected");
      assert_eq!(exp.last_error().as_deref(), Some("console exporter worker disconnected"));

      all_accepted.extend(accepted.lock().unwrap().iter().cloned());
    }

    std::fs::write(&expected_path, all_accepted.join("\n")).unwrap();
    // Exit immediately without normal teardown so only records flushed by shutdown() appear in stdout/stderr.
    std::process::exit(0);
  }

  let dir = TempDir::new("shared-console-shutdown-race");
  let expected_path = dir.path().join("expected.txt");
  let output =
    run_child_test_with_env("default_console_exporter_concurrent_writes_and_shutdown_flushes_all_accepted", CHILD_ENV, &[(EXPECTED_PATH_ENV, expected_path.as_os_str())], Duration::from_secs(30));

  let stdout = String::from_utf8(output.stdout).unwrap();
  let stderr = String::from_utf8(output.stderr).unwrap();
  let expected_raw = std::fs::read_to_string(&expected_path).unwrap();
  let expected: Vec<&str> = expected_raw.lines().filter(|l| !l.is_empty()).collect();
  assert!(expected.len() >= ROUNDS / 2, "expected at least {} accepted records, got {}", ROUNDS / 2, expected.len());

  for entry in expected {
    if let Some(tag) = entry.strip_prefix("out:") {
      assert!(stdout.contains(tag), "accepted stdout record {tag:?} missing after shutdown");
    } else if let Some(tag) = entry.strip_prefix("err:") {
      assert!(stderr.contains(tag), "accepted stderr record {tag:?} missing after shutdown");
    } else {
      panic!("malformed expected entry: {entry:?}");
    }
  }
  assert!(!stdout.contains("post-shutdown-r"), "post-shutdown record leaked to stdout");
  assert!(!stderr.contains("post-shutdown-r"), "post-shutdown record leaked to stderr");
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn logging_during_thread_local_destructor_exits_cleanly() {
  struct CountingExporter {
    count: AtomicUsize,
  }
  impl Exporter for CountingExporter {
    fn config(&self) -> ExporterConfig {
      ExporterConfig::new().with_default_level(LoggerLevel::Trace.as_u8())
    }
    fn export(&self, _msg: &Message) -> Result<(), String> {
      self.count.fetch_add(1, Ordering::Relaxed);
      Ok(())
    }
    fn export_shared(&self, _msg: &Arc<Message>) -> Result<(), String> {
      self.count.fetch_add(1, Ordering::Relaxed);
      Ok(())
    }
  }

  struct TeardownLogger {
    svc: Arc<LoggerService>,
    label: &'static str,
  }
  impl Drop for TeardownLogger {
    fn drop(&mut self) {
      // Exercises alloc_message/recycle_message (LOCAL) and with_encoded_record (ENCODE_SCRATCH) during TLS teardown.
      self.svc.logger("teardown").info(vec![self.label.into()]);
    }
  }

  thread_local! {
    static TEARDOWN_LOGGER: std::cell::RefCell<Option<TeardownLogger>> = const { std::cell::RefCell::new(None) };
  }

  let dir = TempDir::new("tls-teardown-logger");
  let path = dir.path().join("teardown.log");
  let file_cfg = ExporterConfig::new().with_timestamps(false).with_backpressure(BackpressureMode::Block).with_default_level(LoggerLevel::Trace.as_u8());
  let file_exp = Arc::new(FileExporter::new(FileExporterConfig::new(&path).with_exporter_config(file_cfg)).unwrap());
  let count_exp = Arc::new(CountingExporter { count: AtomicUsize::new(0) });

  let svc = Arc::new(service_clean());
  svc.register_exporter(count_exp.clone());
  svc.register_exporter(file_exp.clone());

  // Thread 1: initialize custom TLS before logger TLS (covers LIFO TLS destruction).
  let svc1 = Arc::clone(&svc);
  let t1 = std::thread::spawn(move || {
    TEARDOWN_LOGGER.with(|slot| *slot.borrow_mut() = Some(TeardownLogger { svc: Arc::clone(&svc1), label: "drop-before" }));
    svc1.logger("teardown").info(vec!["warm-before".into()]);
  });

  // Thread 2: initialize logger TLS before custom TLS (covers FIFO TLS destruction).
  let svc2 = Arc::clone(&svc);
  let t2 = std::thread::spawn(move || {
    svc2.logger("teardown").info(vec!["warm-after".into()]);
    TEARDOWN_LOGGER.with(|slot| *slot.borrow_mut() = Some(TeardownLogger { svc: Arc::clone(&svc2), label: "drop-after" }));
  });

  t1.join().expect("thread with custom TLS initialized before logger TLS must exit cleanly");
  t2.join().expect("thread with custom TLS initialized after logger TLS must exit cleanly");

  // Also test with only the non-retaining CountingExporter so Arc::get_mut succeeds in recycle_message during TLS teardown.
  let recycle_svc = Arc::new(service_clean());
  let recycle_count = Arc::new(CountingExporter { count: AtomicUsize::new(0) });
  recycle_svc.register_exporter(recycle_count.clone());
  let rsvc = Arc::clone(&recycle_svc);
  let t3 = std::thread::spawn(move || {
    TEARDOWN_LOGGER.with(|slot| *slot.borrow_mut() = Some(TeardownLogger { svc: Arc::clone(&rsvc), label: "recycle-drop" }));
    rsvc.logger("teardown").info(vec!["recycle-warm".into()]);
  });
  t3.join().expect("thread exercising recycle_message during TLS teardown must exit cleanly");

  file_exp.shutdown();
  assert_eq!(count_exp.count.load(Ordering::Acquire), 4);
  assert_eq!(recycle_count.count.load(Ordering::Acquire), 2);

  let content = std::fs::read_to_string(&path).unwrap();
  for expected in ["[I] teardown warm-before", "[I] teardown drop-before", "[I] teardown warm-after", "[I] teardown drop-after"] {
    assert!(content.lines().any(|line| line == expected), "missing line {expected:?} in:\n{content}");
  }
}

#[cfg(all(not(target_arch = "wasm32"), unix))]
#[test]
fn file_exporter_retries_pruning_after_transient_permission_error_and_handles_not_found() {
  use std::os::unix::fs::PermissionsExt as _;

  struct DirModeGuard {
    path: std::path::PathBuf,
    restored: bool,
  }
  impl DirModeGuard {
    fn lock_readonly(path: &Path) -> Self {
      std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o500)).expect("remove write permission on archive dir");
      Self { path: path.to_path_buf(), restored: false }
    }
    fn restore(&mut self) {
      if !self.restored {
        std::fs::set_permissions(&self.path, std::fs::Permissions::from_mode(0o700)).expect("restore write permission on archive dir");
        self.restored = true;
      }
    }
  }
  impl Drop for DirModeGuard {
    fn drop(&mut self) {
      if !self.restored {
        let _ = std::fs::set_permissions(&self.path, std::fs::Permissions::from_mode(0o700));
        self.restored = true;
      }
    }
  }

  let dir = TempDir::new("prune-retry");
  let path = dir.path().join("retry.log");
  let cfg = ExporterConfig::new().with_timestamps(false).with_backpressure(BackpressureMode::Block);
  let exp = FileExporter::new(FileExporterConfig::new(&path).with_exporter_config(cfg).with_rotation(RotationPolicy::Size(64)).with_max_files(Some(1))).unwrap();

  let pad = "P".repeat(48);
  // First two writes rotate once, creating archive .000001 (within max_files=1).
  exp.export(&make_msg(1, DAY_MS + 1, "pr", LoggerType::Info, &format!("r1-{pad}"))).unwrap();
  exp.export(&make_msg(2, DAY_MS + 2, "pr", LoggerType::Info, &format!("r2-{pad}"))).unwrap();
  exp.flush();
  assert_eq!(exp.last_error(), None);
  assert_eq!(list_rotated(dir.path(), "retry.log."), vec!["retry.log.1970-01-02.000001".to_owned()]);

  // Simulate transient directory write-permission failure during rotation/pruning.
  let mut guard = DirModeGuard::lock_readonly(dir.path());
  exp.export(&make_msg(3, DAY_MS + 3, "pr", LoggerType::Info, &format!("r3-{pad}"))).unwrap();
  exp.flush();
  let err = exp.last_error().expect("rotation/prune must record permission error while archive dir is read-only");
  assert!(err.to_ascii_lowercase().contains("permission"), "expected permission error, got: {err}");

  // Restore permissions and rotate again; cached archives must be retried and pruned down to max_files=1.
  guard.restore();
  exp.export(&make_msg(4, DAY_MS + 4, "pr", LoggerType::Info, &format!("r4-{pad}"))).unwrap();
  exp.export(&make_msg(5, DAY_MS + 5, "pr", LoggerType::Info, &format!("r5-{pad}"))).unwrap();
  exp.flush();
  assert_eq!(exp.last_error(), None);
  let after_retry = list_rotated(dir.path(), "retry.log.");
  assert_eq!(after_retry.len(), 1, "transient error must not leak older archives: {after_retry:?}");
  assert_ne!(after_retry[0], "retry.log.1970-01-02.000001", "oldest archive must be pruned after recovery");

  // Externally delete the remaining archive (NotFound) and rotate twice more; pruning must pop cleanly without stalling.
  std::fs::remove_file(dir.path().join(&after_retry[0])).unwrap();
  exp.export(&make_msg(6, DAY_MS + 6, "pr", LoggerType::Info, &format!("r6-{pad}"))).unwrap();
  exp.export(&make_msg(7, DAY_MS + 7, "pr", LoggerType::Info, &format!("r7-{pad}"))).unwrap();
  exp.flush();
  exp.shutdown();
  assert_eq!(exp.last_error(), None);
  let final_archives = list_rotated(dir.path(), "retry.log.");
  assert_eq!(final_archives.len(), 1, "NotFound archive must pop cleanly and keep max_files=1: {final_archives:?}");
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn console_stream_routing_split_and_stderr_in_subprocess() {
  const CHILD_ENV: &str = "CORDIS_TEST_CONSOLE_STREAM_CHILD";
  const MODE_ENV: &str = "CORDIS_TEST_CONSOLE_STREAM_MODE";

  if std::env::var_os(CHILD_ENV).is_some() {
    let mode = std::env::var(MODE_ENV).expect("missing stream test mode");
    let all_levels = [(LoggerType::Trace, "trace"), (LoggerType::Debug, "debug"), (LoggerType::Info, "info"), (LoggerType::Warn, "warn"), (LoggerType::Error, "error")];
    match mode.as_str() {
      "stderr" => {
        let shared = ConsoleExporter::with_config(ExporterConfig::new().with_timestamps(false).with_stream(ConsoleStream::Stderr).with_default_level(LoggerLevel::Trace.as_u8()));
        let dedicated = ConsoleExporter::with_config(
          ExporterConfig::new()
            .with_timestamps(false)
            .with_queue_capacity(32)
            .with_backpressure(BackpressureMode::Block)
            .with_stream(ConsoleStream::Stderr)
            .with_default_level(LoggerLevel::Trace.as_u8()),
        );
        for (i, (kind, label)) in all_levels.into_iter().enumerate() {
          shared.export(&make_msg((i + 1) as u64, 1_700_000_000_000, "cs", kind, &format!("shared-stderr-{label}"))).unwrap();
          dedicated.export(&make_msg((i + 10) as u64, 1_700_000_000_000, "cs", kind, &format!("dedicated-stderr-{label}"))).unwrap();
        }
        shared.flush();
        dedicated.flush();
      }
      "split" => {
        println!();
        let shared_split = ConsoleExporter::with_config(ExporterConfig::new().with_timestamps(false).with_default_level(LoggerLevel::Trace.as_u8()));
        let dedicated_split =
          ConsoleExporter::with_config(ExporterConfig::new().with_timestamps(false).with_queue_capacity(32).with_backpressure(BackpressureMode::Block).with_default_level(LoggerLevel::Trace.as_u8()));
        let shared_stderr = ConsoleExporter::with_config(ExporterConfig::new().with_timestamps(false).with_stream(ConsoleStream::Stderr).with_default_level(LoggerLevel::Trace.as_u8()));
        for (i, (kind, label)) in all_levels.into_iter().enumerate() {
          shared_split.export(&make_msg((i + 1) as u64, 1_700_000_000_000, "cs", kind, &format!("shared-split-{label}"))).unwrap();
          dedicated_split.export(&make_msg((i + 10) as u64, 1_700_000_000_000, "cs", kind, &format!("dedicated-split-{label}"))).unwrap();
        }
        shared_stderr.export(&make_msg(99, 1_700_000_000_000, "cs", LoggerType::Info, "coexist-stderr-info")).unwrap();
        shared_split.flush();
        dedicated_split.flush();
        shared_stderr.flush();
      }
      other => panic!("unexpected mode: {other}"),
    }
    std::process::exit(0);
  }

  assert_eq!(ConsoleStream::default(), ConsoleStream::Split);
  assert_eq!(ExporterConfig::default().stream, ConsoleStream::Split);
  assert_eq!(ExporterConfig::new().with_stream(ConsoleStream::Stderr).stream, ConsoleStream::Stderr);

  // 1. ConsoleStream::Stderr routes all levels to stderr and writes nothing to stdout.
  let out_stderr = run_child_test_with_env("console_stream_routing_split_and_stderr_in_subprocess", CHILD_ENV, &[(MODE_ENV, std::ffi::OsStr::new("stderr"))], Duration::from_secs(15));
  let stdout_s = String::from_utf8(out_stderr.stdout).unwrap();
  let stderr_s = String::from_utf8(out_stderr.stderr).unwrap();
  let after_banner = stdout_s.strip_prefix("\nrunning 1 test\ntest console_stream_routing_split_and_stderr_in_subprocess ... ").expect("unexpected libtest stdout banner");
  assert!(after_banner.is_empty(), "expected empty stdout under ConsoleStream::Stderr, got: {after_banner:?}");
  for (badge, label) in [("[T]", "trace"), ("[D]", "debug"), ("[I]", "info"), ("[W]", "warn"), ("[E]", "error")] {
    let exp_shared = format!("{badge} cs shared-stderr-{label}");
    let exp_dedicated = format!("{badge} cs dedicated-stderr-{label}");
    assert!(stderr_s.lines().any(|l| l == exp_shared), "missing {exp_shared:?} in stderr:\n{stderr_s}");
    assert!(stderr_s.lines().any(|l| l == exp_dedicated), "missing {exp_dedicated:?} in stderr:\n{stderr_s}");
  }

  // 2. ConsoleStream::Split (default) routes Trace/Debug/Info to stdout and Warn/Error to stderr,
  //    while a coexisting ConsoleStream::Stderr exporter on the shared worker still routes Info to stderr.
  let out_split = run_child_test_with_env("console_stream_routing_split_and_stderr_in_subprocess", CHILD_ENV, &[(MODE_ENV, std::ffi::OsStr::new("split"))], Duration::from_secs(15));
  let stdout_p = String::from_utf8(out_split.stdout).unwrap();
  let stderr_p = String::from_utf8(out_split.stderr).unwrap();
  for (badge, label) in [("[T]", "trace"), ("[D]", "debug"), ("[I]", "info")] {
    for prefix in ["shared-split", "dedicated-split"] {
      let line = format!("{badge} cs {prefix}-{label}");
      assert!(stdout_p.lines().any(|l| l == line), "missing {line:?} in stdout:\n{stdout_p}");
      assert!(!stderr_p.lines().any(|l| l == line), "unexpected {line:?} in stderr:\n{stderr_p}");
    }
  }
  for (badge, label) in [("[W]", "warn"), ("[E]", "error")] {
    for prefix in ["shared-split", "dedicated-split"] {
      let line = format!("{badge} cs {prefix}-{label}");
      assert!(stderr_p.lines().any(|l| l == line), "missing {line:?} in stderr:\n{stderr_p}");
      assert!(!stdout_p.lines().any(|l| l == line), "unexpected {line:?} in stdout:\n{stdout_p}");
    }
  }
  assert!(stderr_p.lines().any(|l| l == "[I] cs coexist-stderr-info"), "missing coexisting stderr info line in stderr:\n{stderr_p}");
  assert!(!stdout_p.lines().any(|l| l == "[I] cs coexist-stderr-info"), "coexisting stderr info line leaked to stdout:\n{stdout_p}");
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn shared_console_shutdown_wakes_blocked_writers_under_full_stdio_queue_in_subprocess() {
  use std::io::{BufRead, BufReader, Read, Write};
  use std::process::Stdio;

  const CHILD_ENV: &str = "CORDIS_TEST_SHARED_BLOCK_SHUTDOWN_WAKE_CHILD";
  if std::env::var_os(CHILD_ENV).is_some() {
    let exp = Arc::new(ConsoleExporter::with_config(ExporterConfig::new().with_timestamps(false).with_backpressure(BackpressureMode::Block)));
    let started = Arc::new(AtomicUsize::new(0));
    let completed = Arc::new(AtomicUsize::new(0));
    let disconnected = Arc::new(AtomicUsize::new(0));
    let pad = "B".repeat(32 * 1024);

    // 2 writers pushing 32 KiB records will fill the 64 KiB pipe + 64 KiB BufWriter + 4 MiB queue (~130 records) and block.
    let mut writers = Vec::new();
    for t in 0..2usize {
      let (exp_w, st, done, disc, pad) = (Arc::clone(&exp), Arc::clone(&started), Arc::clone(&completed), Arc::clone(&disconnected), pad.clone());
      writers.push(std::thread::spawn(move || {
        for i in 0..256usize {
          st.fetch_add(1, Ordering::AcqRel);
          match exp_w.export(&make_msg((t * 256 + i + 1) as u64, 1, "blk", LoggerType::Info, &pad)) {
            Ok(()) => {
              done.fetch_add(1, Ordering::AcqRel);
            }
            Err(e) => {
              assert_eq!(e, "console exporter worker disconnected");
              disc.fetch_add(1, Ordering::AcqRel);
              break;
            }
          }
        }
      }));
    }

    // Wait until writers have saturated the 4 MiB shared queue and both writers are blocked in export().
    let deadline = Instant::now() + Duration::from_secs(10);
    while completed.load(Ordering::Acquire) < 100 || started.load(Ordering::Acquire).saturating_sub(completed.load(Ordering::Acquire)) < 2 {
      assert!(Instant::now() < deadline, "writers did not saturate shared stdio queue in time");
      std::thread::yield_now();
    }

    // Call shutdown() on a background thread (flush_blocking waits for stdout pipe to be drained by parent,
    // while wake_full_waiters MUST immediately unblock the writers BEFORE stdout is drained!).
    let exp_sd = Arc::clone(&exp);
    let sd_handle = std::thread::spawn(move || exp_sd.shutdown());

    for w in writers {
      w.join().unwrap();
    }
    assert!(disconnected.load(Ordering::Acquire) > 0, "expected blocked writer(s) to wake with disconnected error");

    // Signal parent via stderr that writers woke up BEFORE stdout was drained.
    let mut err = std::io::stderr().lock();
    writeln!(err, "WRITER_DISCONNECTED").unwrap();
    err.flush().unwrap();
    drop(err);

    // Now parent drains stdout, allowing flush_blocking() inside shutdown() to complete cleanly.
    sd_handle.join().unwrap();
    std::process::exit(0);
  }

  let exe = std::env::current_exe().unwrap();
  let mut child = Command::new(exe)
    .args(["--exact", "shared_console_shutdown_wakes_blocked_writers_under_full_stdio_queue_in_subprocess", "--nocapture", "--test-threads=1"])
    .env(CHILD_ENV, "1")
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn()
    .unwrap();

  let mut stdout = child.stdout.take().unwrap();
  let stderr = child.stderr.take().unwrap();

  // Wait for WRITER_DISCONNECTED on stderr BEFORE reading a single byte from stdout!
  let (sig_tx, sig_rx) = mpsc::sync_channel(1);
  let err_reader = std::thread::spawn(move || {
    let mut reader = BufReader::new(stderr);
    let mut line = String::new();
    while reader.read_line(&mut line).unwrap_or(0) > 0 {
      if line.trim() == "WRITER_DISCONNECTED" {
        let _ = sig_tx.send(());
        break;
      }
      line.clear();
    }
  });

  sig_rx.recv_timeout(Duration::from_secs(10)).expect("blocked writers did not wake up promptly on shutdown() while stdout pipe was full");

  // Now drain stdout so STDIO_WORKER finishes flushing and child exits cleanly.
  let out_drainer = std::thread::spawn(move || {
    let mut sink = [0u8; 64 * 1024];
    while stdout.read(&mut sink).unwrap_or(0) > 0 {}
  });

  let (wait_tx, wait_rx) = mpsc::sync_channel(1);
  let waiter = std::thread::spawn(move || {
    let _ = wait_tx.send(child.wait());
  });
  let status = wait_rx.recv_timeout(Duration::from_secs(10)).expect("child process did not exit cleanly after draining stdout").unwrap();
  err_reader.join().unwrap();
  out_drainer.join().unwrap();
  waiter.join().unwrap();
  assert!(status.success(), "child failed with status: {status:?}");
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn block_mode_exact_byte_bounds_and_zero_byte_flush_never_hang() {
  let dir = TempDir::new("block-byte-bounds");

  // 1. Minimal queue_max_bytes = 1 (every record is oversized) + flush() under Block mode must never hang.
  let tiny_path = dir.path().join("tiny.log");
  let tiny_cfg = ExporterConfig::new().with_timestamps(false).with_queue_capacity(4).with_queue_max_bytes(1).with_backpressure(BackpressureMode::Block);
  let tiny_exp = FileExporter::new(FileExporterConfig::new(&tiny_path).with_exporter_config(tiny_cfg)).unwrap();
  for i in 1..=32u64 {
    tiny_exp.export(&make_msg(i, i, "t", LoggerType::Info, &format!("tiny-{i:02}"))).unwrap();
  }
  tiny_exp.flush();
  tiny_exp.shutdown();
  assert_eq!(tiny_exp.dropped_count(), 0);
  assert_eq!(std::fs::read_to_string(&tiny_path).unwrap().lines().count(), 32);

  // 2. Exact-fit queue_max_bytes (2 records fit exactly) across 4 threads under Block mode.
  let sample = make_msg(1, 1, "b", LoggerType::Info, "0123456789");
  let sample_len = encode_record(FormatOptions::from_config(&ExporterConfig::new().with_timestamps(false)), &sample).unwrap().len();
  let exact_path = dir.path().join("exact.log");
  let exact_cfg = ExporterConfig::new().with_timestamps(false).with_queue_capacity(8).with_queue_max_bytes(sample_len * 2).with_backpressure(BackpressureMode::Block);
  let exact_exp = Arc::new(FileExporter::new(FileExporterConfig::new(&exact_path).with_exporter_config(exact_cfg)).unwrap());

  let barrier = Arc::new(Barrier::new(4));
  let handles: Vec<_> = (0..4usize)
    .map(|t| {
      let (exp, b) = (Arc::clone(&exact_exp), Arc::clone(&barrier));
      std::thread::spawn(move || {
        b.wait();
        for i in 0..64usize {
          exp.export(&make_msg((t * 64 + i + 1) as u64, 1, "b", LoggerType::Info, "0123456789")).unwrap();
          if i % 16 == 0 {
            exp.flush();
          }
        }
      })
    })
    .collect();
  for h in handles {
    h.join().unwrap();
  }
  exact_exp.flush();
  exact_exp.shutdown();
  assert_eq!(exact_exp.dropped_count(), 0);
  assert_eq!(exact_exp.last_error(), None);
  assert_eq!(std::fs::read_to_string(&exact_path).unwrap().lines().count(), 256);
}

#[cfg(all(not(target_arch = "wasm32"), unix))]
#[test]
fn shared_console_multi_exporter_error_slot_propagation_and_cleanup_in_subprocess() {
  use std::io::{BufRead, BufReader, Read, Write};
  use std::process::Stdio;

  const CHILD_ENV: &str = "CORDIS_TEST_MULTI_SLOT_ERR_CHILD";
  const RESULT_ENV: &str = "CORDIS_TEST_MULTI_SLOT_ERR_RESULT";

  if std::env::var_os(CHILD_ENV).is_some() {
    let result_path = std::env::var_os(RESULT_ENV).expect("missing result path");

    // 1. Churn 16 shared exporters (write, flush, shutdown, drop) to verify slot reuse and cleanup.
    for round in 0..16usize {
      let tmp = ConsoleExporter::with_config(ExporterConfig::new().with_timestamps(false));
      let _ = tmp.export(&make_msg((round + 1) as u64, 1, "churn", LoggerType::Warn, "stderr-ok"));
      tmp.shutdown();
    }

    // Signal parent that libtest banner has been printed, then wait for parent to close stdout & stdin.
    {
      let mut out = std::io::stdout().lock();
      writeln!(out, "\nREADY").unwrap();
      out.flush().unwrap();
    }
    let mut byte = [0u8; 1];
    let _ = std::io::stdin().read(&mut byte);

    // 2. Create 32 active shared exporters + 1 untouched exporter; parent closed stdout so stdout flush fails with BrokenPipe.
    let exporters: Vec<ConsoleExporter> = (0..32).map(|_| ConsoleExporter::with_config(ExporterConfig::new().with_timestamps(false))).collect();
    let untouched = ConsoleExporter::with_config(ExporterConfig::new().with_timestamps(false));
    for (idx, exp) in exporters.iter().enumerate() {
      // Write multiple times per exporter to ensure O(1) deduped pending-slot tracking.
      for j in 0..4usize {
        let _ = exp.export(&make_msg((idx * 4 + j + 1) as u64, 1, "slot", LoggerType::Info, "to-broken-stdout"));
      }
    }
    exporters[0].flush();

    let err_count = exporters.iter().filter(|e| e.last_error().is_some()).count();
    let untouched_clean = untouched.last_error().is_none();
    for exp in &exporters {
      exp.shutdown();
    }
    untouched.shutdown();

    std::fs::write(&result_path, format!("{err_count}\n{untouched_clean}\n")).unwrap();
    std::process::exit(0);
  }

  let dir = TempDir::new("multi-slot-err");
  let result_path = dir.path().join("result.txt");
  let exe = std::env::current_exe().unwrap();
  let mut child = Command::new(exe)
    .args(["--exact", "shared_console_multi_exporter_error_slot_propagation_and_cleanup_in_subprocess", "--nocapture", "--test-threads=1"])
    .env(CHILD_ENV, "1")
    .env(RESULT_ENV, &result_path)
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::null())
    .spawn()
    .unwrap();

  let stdout = child.stdout.take().unwrap();
  let stdin = child.stdin.take().unwrap();
  let mut reader = BufReader::new(stdout);
  let mut line = String::new();
  while reader.read_line(&mut line).unwrap_or(0) > 0 {
    if line.trim() == "READY" {
      break;
    }
    line.clear();
  }
  // Close stdout read end first so child's stdout flush hits EPIPE/BrokenPipe, then release child by closing stdin.
  drop(reader);
  drop(stdin);

  let status = child.wait().unwrap();
  assert!(status.success(), "child failed: {status:?}");
  let raw = std::fs::read_to_string(&result_path).unwrap();
  let mut lines = raw.lines();
  let err_count: usize = lines.next().unwrap().parse().unwrap();
  let untouched_clean: bool = lines.next().unwrap().parse().unwrap();
  assert_eq!(err_count, 32, "all 32 participating shared ConsoleExporters must observe the stdout flush error");
  assert!(untouched_clean, "untouched ConsoleExporter must not receive errors from sibling writers");
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn multithreaded_console_exporter_flush_shutdown_isolation_under_contention() {
  const CHILD_ENV: &str = "CORDIS_TEST_MT_CONSOLE_ISOLATION_CHILD";
  const COUNTS_ENV: &str = "CORDIS_TEST_MT_CONSOLE_ISOLATION_COUNTS";

  if std::env::var_os(CHILD_ENV).is_some() {
    println!();
    let counts_path = std::env::var_os(COUNTS_ENV).expect("missing counts path");
    let exp_lossy = Arc::new(ConsoleExporter::with_config(ExporterConfig::new().with_timestamps(false).with_backpressure(BackpressureMode::Lossy)));
    let exp_block = Arc::new(ConsoleExporter::with_config(ExporterConfig::new().with_timestamps(false).with_backpressure(BackpressureMode::Block)));

    const THREADS: usize = 8;
    const PER_THREAD: usize = 250;
    let barrier = Arc::new(Barrier::new(THREADS + 1));
    let lossy_ok = Arc::new(AtomicUsize::new(0));
    let lossy_dropped = Arc::new(AtomicUsize::new(0));
    let block_ok = Arc::new(AtomicUsize::new(0));

    let mut handles = Vec::new();
    for t in 0..THREADS {
      let (el, eb, b, lok, ldrop, bok) = (Arc::clone(&exp_lossy), Arc::clone(&exp_block), Arc::clone(&barrier), Arc::clone(&lossy_ok), Arc::clone(&lossy_dropped), Arc::clone(&block_ok));
      handles.push(std::thread::spawn(move || {
        b.wait();
        for i in 0..PER_THREAD {
          let sn = (t * PER_THREAD + i + 1) as u64;
          match el.export(&make_msg(sn, sn, "iso_a", LoggerType::Info, &format!("a-{t}-{i}"))) {
            Ok(()) => {
              lok.fetch_add(1, Ordering::Relaxed);
            }
            Err(e) => {
              if e == "console exporter queue full; record dropped" {
                ldrop.fetch_add(1, Ordering::Relaxed);
              } else {
                assert_eq!(e, "console exporter worker disconnected");
              }
            }
          }
          eb.export(&make_msg(sn, sn, "iso_b", LoggerType::Info, &format!("b-{t}-{i}"))).expect("sibling Block exporter must not be affected by exp_lossy shutdown");
          bok.fetch_add(1, Ordering::Relaxed);
          if i % 64 == 0 {
            eb.flush();
          }
        }
      }));
    }

    // Shut down exp_lossy mid-flight while exp_block continues under 8-thread contention.
    barrier.wait();
    exp_lossy.shutdown();

    for h in handles {
      h.join().unwrap();
    }

    assert_eq!(exp_lossy.dropped_count() as usize, lossy_dropped.load(Ordering::Acquire));
    assert_eq!(exp_lossy.export(&make_msg(999_999, 1, "iso_a", LoggerType::Info, "after-sd")).unwrap_err(), "console exporter worker disconnected");
    assert_eq!(exp_block.dropped_count(), 0);
    exp_block.flush();
    exp_block.shutdown();

    std::fs::write(&counts_path, format!("{}\n{}\n", lossy_ok.load(Ordering::Acquire), block_ok.load(Ordering::Acquire))).unwrap();
    std::process::exit(0);
  }

  let dir = TempDir::new("mt-console-iso");
  let counts_path = dir.path().join("counts.txt");
  let output = run_child_test_with_env("multithreaded_console_exporter_flush_shutdown_isolation_under_contention", CHILD_ENV, &[(COUNTS_ENV, counts_path.as_os_str())], Duration::from_secs(20));
  let raw = std::fs::read_to_string(&counts_path).unwrap();
  let mut lines = raw.lines();
  let expected_a: usize = lines.next().unwrap().parse().unwrap();
  let expected_b: usize = lines.next().unwrap().parse().unwrap();
  assert_eq!(expected_b, 8 * 250);

  let stdout = String::from_utf8(output.stdout).unwrap();
  let actual_a = stdout.lines().filter(|l| l.starts_with("[I] iso_a ")).count();
  let actual_b = stdout.lines().filter(|l| l.starts_with("[I] iso_b ")).count();
  assert_eq!(actual_a, expected_a, "all accepted records on shut-down exporter must flush");
  assert_eq!(actual_b, expected_b, "all sibling Block exporter records must flush");
  assert!(!stdout.contains("after-sd"), "post-shutdown record must not be written");
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn file_exporter_coalescing_preserves_exact_rotation_boundaries_across_all_policies() {
  const HOUR_MS: u64 = 3_600_000;
  const MIN_MS: u64 = 60_000;

  let dir = TempDir::new("coalesce-rot-bounds");
  let base_cfg = ExporterConfig::new().with_timestamps(false).with_backpressure(BackpressureMode::Block);
  let sample = make_msg(1, 1, "r", LoggerType::Info, "line-000");
  let line_len = encode_record(FormatOptions::from_config(&base_cfg), &sample).unwrap().len() as u64;

  // 1. Exact Size boundary: 2 lines per file, queued in one un-flushed burst of 6 lines.
  {
    let sub = dir.path().join("size");
    let path = sub.join("s.log");
    let exp = FileExporter::new(FileExporterConfig::new(&path).with_exporter_config(base_cfg.clone()).with_rotation(RotationPolicy::Size(line_len * 2))).unwrap();
    for i in 0..6u64 {
      exp.export(&make_msg(i + 1, DAY_MS + i, "r", LoggerType::Info, &format!("line-{i:03}"))).unwrap();
    }
    exp.flush();
    exp.shutdown();

    let archives = list_rotated(&sub, "s.log.");
    assert_eq!(archives.len(), 2, "expected 2 archives for 6 lines with 2-line limit, got {archives:?}");
    let mut all_lines = Vec::new();
    for name in &archives {
      let text = std::fs::read_to_string(sub.join(name)).unwrap();
      let lines: Vec<String> = text.lines().map(str::to_owned).collect();
      assert_eq!(lines.len(), 2, "archive {name} must contain exactly 2 lines");
      all_lines.extend(lines);
    }
    let active_lines: Vec<String> = std::fs::read_to_string(&path).unwrap().lines().map(str::to_owned).collect();
    assert_eq!(active_lines.len(), 2, "active file must contain exactly 2 lines");
    all_lines.extend(active_lines);
    let expected: Vec<String> = (0..6).map(|i| format!("[I] r line-{i:03}")).collect();
    assert_eq!(all_lines, expected);
  }

  // 2. Daily, Hourly, Minutely: single un-flushed burst crossing 3 time buckets.
  for (label, policy, step_ms, counts) in
    [("daily", RotationPolicy::Daily, DAY_MS, [3usize, 4, 2]), ("hourly", RotationPolicy::Hourly, HOUR_MS, [3usize, 3, 2]), ("minutely", RotationPolicy::Minutely, MIN_MS, [2usize, 3, 2])]
  {
    let sub = dir.path().join(label);
    let path = sub.join("t.log");
    let exp = FileExporter::new(FileExporterConfig::new(&path).with_exporter_config(base_cfg.clone()).with_rotation(policy)).unwrap();
    let mut sn = 1u64;
    for (bucket_idx, &cnt) in counts.iter().enumerate() {
      let base_ts = DAY_MS + (bucket_idx as u64) * step_ms;
      for j in 0..cnt {
        exp.export(&make_msg(sn, base_ts + j as u64, "r", LoggerType::Info, &format!("b{bucket_idx}-i{j:02}"))).unwrap();
        sn += 1;
      }
    }
    exp.flush();
    exp.shutdown();

    let archives = list_rotated(&sub, "t.log.");
    assert_eq!(archives.len(), 2, "{label}: expected 2 archives, got {archives:?}");
    for (bucket_idx, name) in archives.iter().enumerate() {
      let lines: Vec<String> = std::fs::read_to_string(sub.join(name)).unwrap().lines().map(str::to_owned).collect();
      assert_eq!(lines.len(), counts[bucket_idx], "{label} bucket {bucket_idx} line count mismatch");
      assert!(lines.iter().all(|l| l.contains(&format!("b{bucket_idx}-"))), "{label} archive {name} mixed buckets: {lines:?}");
    }
    let active_lines: Vec<String> = std::fs::read_to_string(&path).unwrap().lines().map(str::to_owned).collect();
    assert_eq!(active_lines.len(), counts[2], "{label} active bucket line count mismatch");
    assert!(active_lines.iter().all(|l| l.contains("b2-")), "{label} active file mixed buckets: {active_lines:?}");
  }

  // 3. Combined *OrSize policies: burst triggering BOTH size rotation inside a bucket AND time-bucket rotation.
  for (label, policy, step_ms) in [
    ("daily-or-size", RotationPolicy::DailyOrSize(line_len * 2), DAY_MS),
    ("hourly-or-size", RotationPolicy::HourlyOrSize(line_len * 2), HOUR_MS),
    ("minutely-or-size", RotationPolicy::MinutelyOrSize(line_len * 2), MIN_MS),
  ] {
    let sub = dir.path().join(label);
    let path = sub.join("c.log");
    let exp = FileExporter::new(FileExporterConfig::new(&path).with_exporter_config(base_cfg.clone()).with_rotation(policy)).unwrap();
    // Bucket 0: 3 records (triggers size rotation after 2 -> archive 1 has 2, then 1 remains before bucket 1).
    // Bucket 1: 3 records (triggers time rotation of the 1 remaining bucket-0 record, then size rotation after 2 -> 1 remains in active).
    let mut expected = Vec::new();
    let mut sn = 1u64;
    for b in 0..2u64 {
      let base_ts = DAY_MS + b * step_ms;
      for j in 0..3usize {
        let text = format!("b{b}-i0{j}x");
        exp.export(&make_msg(sn, base_ts + j as u64, "r", LoggerType::Info, &text)).unwrap();
        expected.push(format!("[I] r {text}"));
        sn += 1;
      }
    }
    exp.flush();
    exp.shutdown();

    let archives = list_rotated(&sub, "c.log.");
    assert_eq!(archives.len(), 3, "{label}: expected 3 archives (2 size + 1 time), got {archives:?}");
    let mut actual = Vec::new();
    let expected_counts = [2usize, 1, 2, 1];
    let files: Vec<_> = archives.iter().map(|n| sub.join(n)).chain(std::iter::once(path)).collect();
    for (idx, file_path) in files.iter().enumerate() {
      let raw = std::fs::read_to_string(file_path).unwrap();
      assert!(raw.len() as u64 <= line_len * 2, "{label}: file {file_path:?} exceeded size limit");
      let lines: Vec<String> = raw.lines().map(str::to_owned).collect();
      assert_eq!(lines.len(), expected_counts[idx], "{label}: file {idx} line count mismatch: {lines:?}");
      actual.extend(lines);
    }
    assert_eq!(actual, expected, "{label}: coalescing lost or reordered lines across rotation boundaries");
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn shared_console_exporter_block_mode_concurrent_shutdown_never_deadlocks() {
  const CHILD_ENV: &str = "CORDIS_TEST_SHARED_BLOCK_SHUTDOWN_CHILD";
  const COUNTS_ENV: &str = "CORDIS_TEST_SHARED_BLOCK_SHUTDOWN_COUNTS";

  if std::env::var_os(CHILD_ENV).is_some() {
    let counts_path = std::env::var_os(COUNTS_ENV).expect("counts path env");
    let exp = Arc::new(ConsoleExporter::with_config(ExporterConfig::new().with_timestamps(false).with_backpressure(BackpressureMode::Block)));
    let sibling = Arc::new(ConsoleExporter::with_config(ExporterConfig::new().with_timestamps(false).with_backpressure(BackpressureMode::Block)));
    exp.export(&make_msg(0, 0, "warm", LoggerType::Info, "init")).unwrap();
    exp.flush();

    const WRITERS: usize = 8;
    const PER_WRITER: usize = 1_500;
    let start_barrier = Arc::new(Barrier::new(WRITERS + 1));
    let entered = Arc::new(AtomicUsize::new(0));
    let accepted = Arc::new(AtomicUsize::new(0));
    let rejected = Arc::new(AtomicUsize::new(0));
    let (ready_tx, ready_rx) = mpsc::sync_channel(1);
    let pad = "B".repeat(2_048);

    let handles: Vec<_> = (0..WRITERS)
      .map(|t| {
        let (exp, b, entered, accepted, rejected, ready_tx, pad) =
          (Arc::clone(&exp), Arc::clone(&start_barrier), Arc::clone(&entered), Arc::clone(&accepted), Arc::clone(&rejected), ready_tx.clone(), pad.clone());
        std::thread::spawn(move || {
          b.wait();
          for i in 0..PER_WRITER {
            if i == 16 && entered.fetch_add(1, Ordering::AcqRel) + 1 == WRITERS {
              let _ = ready_tx.try_send(());
            }
            let sn = (t * PER_WRITER + i + 1) as u64;
            match exp.export(&make_msg(sn, sn, "blksh", LoggerType::Info, &format!("t{t}-i{i:04}-{pad}"))) {
              Ok(()) => {
                accepted.fetch_add(1, Ordering::Relaxed);
              }
              Err(e) => {
                assert_eq!(e, "console exporter worker disconnected");
                rejected.fetch_add(1, Ordering::Relaxed);
              }
            }
          }
        })
      })
      .collect();

    start_barrier.wait();
    let _ = ready_rx.recv_timeout(Duration::from_secs(5));
    // Must not deadlock even while writers are concurrently in BackpressureMode::Block enqueue.
    exp.shutdown();

    for h in handles {
      h.join().unwrap();
    }
    assert_eq!(exp.export(&make_msg(999_999, 999_999, "blksh", LoggerType::Info, "post-sd")), Err("console exporter worker disconnected".to_owned()));
    assert_eq!(exp.dropped_count(), 0);

    // Sibling exporter sharing STDIO_WORKER remains fully operational.
    sibling.export(&make_msg(1, 1, "blksib", LoggerType::Info, "sibling-alive")).unwrap();
    sibling.shutdown();
    assert_eq!(sibling.last_error(), None);

    let summary = format!("{}\n{}\n", accepted.load(Ordering::Acquire), rejected.load(Ordering::Acquire));
    std::fs::write(counts_path, summary).unwrap();
    std::process::exit(0);
  }

  let dir = TempDir::new("shared-block-sd");
  let counts_path = dir.path().join("counts.txt");
  let output = run_child_test_with_env("shared_console_exporter_block_mode_concurrent_shutdown_never_deadlocks", CHILD_ENV, &[(COUNTS_ENV, counts_path.as_os_str())], Duration::from_secs(20));

  let raw = std::fs::read_to_string(&counts_path).unwrap();
  let mut lines = raw.lines();
  let accepted: usize = lines.next().unwrap().parse().unwrap();
  let rejected: usize = lines.next().unwrap().parse().unwrap();
  assert!(accepted > 0, "expected some accepted records before shutdown");
  assert_eq!(accepted + rejected, 8 * 1_500);

  let stdout_str = std::str::from_utf8(&output.stdout).unwrap();
  assert!(!stdout_str.contains("post-sd"), "post-shutdown record must never be written");
  assert!(stdout_str.lines().any(|l| l == "[I] blksib sibling-alive"), "sibling shared console exporter must continue working");
  let actual = stdout_str.lines().filter(|l| l.starts_with("[I] blksh ")).count();
  assert_eq!(actual, accepted, "all accepted records must flush before shutdown returns");
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn shared_console_exporter_many_siblings_preserve_independent_error_slots() {
  const CHILD_ENV: &str = "CORDIS_TEST_MANY_SIBLING_SLOTS_CHILD";

  if std::env::var_os(CHILD_ENV).is_some() {
    println!();
    const EXPORTERS: usize = 64;
    let ok_exporters: Vec<Arc<ConsoleExporter>> =
      (0..EXPORTERS).map(|_| Arc::new(ConsoleExporter::with_config(ExporterConfig::new().with_timestamps(false).with_backpressure(BackpressureMode::Block)))).collect();
    let bad_exporter = Arc::new(ConsoleExporter::with_config(ExporterConfig::new().with_format(OutputFormat::Json).with_backpressure(BackpressureMode::Block)));

    let mut bad_msg = make_msg(1, 1, "bad", LoggerType::Info, "nan");
    bad_msg.args.push(LogValue::Float(f64::NAN));
    let expected_err = bad_exporter.export(&bad_msg).unwrap_err();

    let barrier = Arc::new(Barrier::new(4));
    let handles: Vec<_> = (0..4usize)
      .map(|t| {
        let (exps, b) = (ok_exporters.clone(), Arc::clone(&barrier));
        std::thread::spawn(move || {
          b.wait();
          for round in 0..8usize {
            for (idx, exp) in exps.iter().enumerate() {
              if idx % 4 == t {
                let kind = if round % 2 == 0 { LoggerType::Info } else { LoggerType::Warn };
                exp.export(&make_msg((round * EXPORTERS + idx) as u64, 1, "msib", kind, &format!("e{idx:02}-r{round}"))).unwrap();
              }
            }
          }
        })
      })
      .collect();
    for h in handles {
      h.join().unwrap();
    }
    for exp in &ok_exporters {
      exp.flush();
      assert_eq!(exp.last_error(), None, "healthy sibling exporter must have no error");
    }
    bad_exporter.flush();
    assert_eq!(bad_exporter.last_error().as_deref(), Some(expected_err.as_str()), "sibling writes must not clear bad_exporter error");
    std::process::exit(0);
  }

  let output = run_child_test("shared_console_exporter_many_siblings_preserve_independent_error_slots", CHILD_ENV);
  let out_count = std::str::from_utf8(&output.stdout).unwrap().lines().filter(|l| l.starts_with("[I] msib ")).count();
  let err_count = std::str::from_utf8(&output.stderr).unwrap().lines().filter(|l| l.starts_with("[W] msib ")).count();
  assert_eq!(out_count, 64 * 4);
  assert_eq!(err_count, 64 * 4);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn file_exporter_rotation_coalescing_preserves_exact_boundaries_across_policies() {
  // 1. RotationPolicy::Size: coalesced bursts must never overflow the size limit on any archive.
  let size_dir = TempDir::new("rot-coal-size");
  let size_path = size_dir.path().join("sized.log");
  const SIZE_LIMIT: u64 = 256;
  let size_exp = FileExporter::new(
    FileExporterConfig::new(&size_path).with_rotation(RotationPolicy::Size(SIZE_LIMIT)).with_exporter_config(ExporterConfig::new().with_timestamps(false).with_backpressure(BackpressureMode::Block)),
  )
  .unwrap();
  // Each record is "[I] s r000-XXXXXXXXXXXX\n" = 24 bytes -> 10 records = 240 <= 256, 11th triggers rotation.
  for i in 0..85u64 {
    size_exp.export(&make_msg(i + 1, DAY_MS + i, "s", LoggerType::Info, &format!("r{i:03}-XXXXXXXXXXXX"))).unwrap();
  }
  size_exp.flush();
  size_exp.shutdown();

  let size_archives = list_rotated(size_dir.path(), "sized.log.");
  assert_eq!(size_archives.len(), 8, "expected 8 exact size-bounded archives for 85 x 24B records under 256B limit, got {size_archives:?}");
  let mut total_size_lines = 0usize;
  for name in &size_archives {
    let raw = std::fs::read(size_dir.path().join(name)).unwrap();
    assert!(raw.len() as u64 <= SIZE_LIMIT, "archive {name} exceeded size limit: {} > {SIZE_LIMIT}", raw.len());
    assert_eq!(raw.len(), 240, "archive {name} must contain exactly 10 records (240B)");
    total_size_lines += std::str::from_utf8(&raw).unwrap().lines().count();
  }
  let active_raw = std::fs::read(&size_path).unwrap();
  assert!(active_raw.len() as u64 <= SIZE_LIMIT);
  total_size_lines += std::str::from_utf8(&active_raw).unwrap().lines().count();
  assert_eq!(total_size_lines, 85);

  // 2. RotationPolicy::Daily: same-day records coalesce and day-crossing records split mid-batch.
  let daily_dir = TempDir::new("rot-coal-daily");
  let daily_path = daily_dir.path().join("daily.log");
  let daily_exp = FileExporter::new(
    FileExporterConfig::new(&daily_path).with_rotation(RotationPolicy::Daily).with_exporter_config(ExporterConfig::new().with_timestamps(false).with_backpressure(BackpressureMode::Block)),
  )
  .unwrap();
  for day in 1u64..=3 {
    for i in 0..20u64 {
      daily_exp.export(&make_msg(day * 100 + i, day * DAY_MS + i, "d", LoggerType::Info, &format!("d{day}-r{i:02}"))).unwrap();
    }
  }
  daily_exp.flush();
  daily_exp.shutdown();

  let daily_archives = list_rotated(daily_dir.path(), "daily.log.");
  assert_eq!(daily_archives, vec!["daily.log.1970-01-02.000001", "daily.log.1970-01-03.000001"]);
  assert_eq!(std::fs::read_to_string(daily_dir.path().join(&daily_archives[0])).unwrap().lines().count(), 20);
  assert_eq!(std::fs::read_to_string(daily_dir.path().join(&daily_archives[1])).unwrap().lines().count(), 20);
  assert_eq!(std::fs::read_to_string(&daily_path).unwrap().lines().count(), 20);

  // 3. RotationPolicy::DailyOrSize with concurrent multi-threaded writers and mixed inline/owned payloads.
  let combo_dir = TempDir::new("rot-coal-combo");
  let combo_path = combo_dir.path().join("combo.log");
  let combo_exp = Arc::new(
    FileExporter::new(
      FileExporterConfig::new(&combo_path)
        .with_rotation(RotationPolicy::DailyOrSize(1_024))
        .with_exporter_config(ExporterConfig::new().with_timestamps(false).with_backpressure(BackpressureMode::Block)),
    )
    .unwrap(),
  );
  let barrier = Arc::new(Barrier::new(4));
  let big = "L".repeat(5_000);
  let handles: Vec<_> = (0..4usize)
    .map(|t| {
      let (exp, b, big) = (Arc::clone(&combo_exp), Arc::clone(&barrier), big.clone());
      std::thread::spawn(move || {
        b.wait();
        for i in 0..40usize {
          let ts = if i < 20 { DAY_MS + i as u64 } else { 2 * DAY_MS + i as u64 };
          let body = if i % 15 == 0 { format!("t{t}-big-{i}-{big}") } else { format!("t{t}-small-{i:02}-payload") };
          exp.export(&make_msg((t * 40 + i + 1) as u64, ts, "c", LoggerType::Info, &body)).unwrap();
        }
      })
    })
    .collect();
  for h in handles {
    h.join().unwrap();
  }
  combo_exp.flush();
  combo_exp.shutdown();

  let combo_archives = list_rotated(combo_dir.path(), "combo.log.");
  assert!(!combo_archives.is_empty(), "expected DailyOrSize rotations under concurrent burst");
  let mut total_combo = std::fs::read_to_string(&combo_path).unwrap().lines().count();
  for name in &combo_archives {
    total_combo += std::fs::read_to_string(combo_dir.path().join(name)).unwrap().lines().count();
  }
  assert_eq!(total_combo, 160, "all 160 concurrent records must be preserved across rotated archives");
}

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use cordis_logger::{
  Bindings, ConsoleExporter, DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, Exporter, ExporterConfig, LogLevelFilter, LogValue, LoggerLevel, LoggerService, LoggerType, Message, OutputFormat,
  PostcardDecodeError, RotationPolicy, render_pretty, render_pretty_with,
};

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
  assert_eq!(f.effective_level("other"), Some(LoggerLevel::Warn.as_u8()));
  assert_eq!(f.effective_level("app:db"), Some(LoggerLevel::Debug.as_u8()));
  assert_eq!(f.effective_level("app:http:req"), Some(LoggerLevel::Trace.as_u8()));
  assert_eq!(f.effective_level("app:http:tls:h2"), Some(LoggerLevel::Off.as_u8()));
  assert_eq!(f.effective_level("custom"), Some(7));
  f.set_target("app:db", LoggerLevel::Error.as_u8());
  assert_eq!(f.effective_level("app:db"), Some(LoggerLevel::Error.as_u8()));
  assert_eq!(f.remove_target("app:db"), Some(LoggerLevel::Error.as_u8()));
  f.set_default_level(None);
  assert_eq!(f.default_level(), None);

  for bad in ["", "   ", "=info", "app=", "app=nope", "app=254", "app=255"] {
    assert!(LogLevelFilter::parse_strict(bad).is_err(), "expected error for {bad:?}");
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
  assert!(s1[0].bindings.parent_ptr_eq(&Bindings::from_parent(Arc::clone(&log.bindings))));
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
  use cordis_core::Service as _;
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
  assert_eq!(LogValue::from("hi").to_string(), "hi");
  assert_eq!(LogValue::from(-7i32).to_string(), "-7");
  assert_eq!(LogValue::from(9usize).to_string(), "9");
  assert_eq!(LogValue::from(1.5f64).to_string(), "1.5");
  assert_eq!(LogValue::from(true).to_string(), "true");
  assert_eq!(LogValue::from(Option::<&str>::None).to_string(), "null");
  assert_eq!(OutputFormat::parse("JSON"), Some(OutputFormat::Json));
  assert_eq!(OutputFormat::Postcard.as_str(), "postcard");
  assert_eq!(OutputFormat::parse("yaml"), None);

  // Forged KV, CRLF, ANSI ESC, C1 controls, Unicode line separators & bidi controls.
  let msg = Message {
    sn: 42,
    ts: 1_700_000_000_042,
    name: Arc::from("auth role=admin"),
    kind: LoggerType::Warn,
    level: LoggerLevel::Warn.as_u8(),
    args: vec!["line1\r\n[E] forged\x1b[31m\u{0085}\u{2028}\u{2029}\u{202E}rtl".into(), "".into()],
    bindings: Bindings::from(BTreeMap::from([("forged=k".into(), LogValue::from("v1")), ("ok".into(), LogValue::from("plain"))])),
  };
  let rendered = render_pretty(&msg);
  assert!(!rendered.contains('\n') && !rendered.contains('\r') && !rendered.contains('\x1b') && !rendered.contains('\u{202E}'));
  assert!(rendered.starts_with("22:13:20.042 [W] \"auth role=admin\" "));
  assert!(rendered.contains("\\r\\n[E] forged\\x1b[31m\\u{0085}\\u{2028}\\u{2029}\\u{202e}rtl"));
  assert!(rendered.ends_with(" \"\" \"forged=k\"=v1 ok=plain"));

  let no_ts_ansi = render_pretty_with(&msg, false, true);
  assert!(no_ts_ansi.starts_with("\x1b[33m[W]\x1b[0m "));

  // Postcard round-trip and decode bounds.
  let encoded = msg.to_postcard().unwrap();
  assert_eq!(Message::from_postcard(&encoded).unwrap(), msg);
  assert_eq!(Message::from_postcard_with_limits(&encoded, 4, DEFAULT_MAX_POSTCARD_DEPTH), Err(PostcardDecodeError::PayloadTooLarge { actual: encoded.len(), max: 4 }));
  assert!(matches!(Message::from_postcard_with_limits(&encoded, DEFAULT_MAX_POSTCARD_BYTES, 0), Err(PostcardDecodeError::DepthExceeded { max: 0 })));
  let mut trailing = encoded.clone();
  trailing.push(0xAA);
  assert_eq!(Message::from_postcard(&trailing), Err(PostcardDecodeError::TrailingBytes { count: 1 }));

  // Timestamp boundaries, integer extremes, ANSI timestamps/badges, and ASCII/Unicode sanitization edge cases.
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
  let edge_rendered = render_pretty(&edge_msg);
  assert_eq!(
    edge_rendered,
    "23:59:59.999 [T] café -9223372036854775808 9223372036854775807 0 0 18446744073709551615 false null 日本語 \"a\tb\" \"a\\\"b\\\\c\\u{0000}\\u{000b}\\u{000c}\\u{007f}\" \"a\u{00A0}b\" \"日本語\\u{202e}x\""
  );
  let ansi_edge = render_pretty_with(&edge_msg, true, true);
  assert!(ansi_edge.starts_with("\x1b[2m23:59:59.999\x1b[0m \x1b[90m[T]\x1b[0m café "));
  let zero_ts = make_msg(1, 0, "z", LoggerType::Error, "ok");
  assert_eq!(render_pretty(&zero_ts), "00:00:00.000 [E] z ok");

  // Single non-default target in ExporterConfig must fall back for unmatched names, and empty-target LogLevelFilter must resolve directly.
  let simple_filter = LogLevelFilter::parse("warn").unwrap();
  assert_eq!(simple_filter.effective_level("a:b:c:d"), Some(LoggerLevel::Warn.as_u8()));
  let single_target_cfg = ExporterConfig { levels: Some(HashMap::from([("app".into(), LoggerLevel::Trace.as_u8())])), ..ExporterConfig::default() };
  assert_eq!(single_target_cfg.effective_level("app:http", Some(LoggerLevel::Error.as_u8())), LoggerLevel::Trace.as_u8());
  assert_eq!(single_target_cfg.effective_level("other", Some(LoggerLevel::Error.as_u8())), LoggerLevel::Error.as_u8());
}

#[test]
fn rotation_policy_parse_and_display() {
  for (raw, canon) in [("none", "none"), ("DAILY", "daily"), ("size:512", "size:512b"), ("size:2kb", "size:2kb"), ("size:10MB", "size:10mb"), ("daily-or-size:1gb", "daily-or-size:1gb")] {
    let p: RotationPolicy = raw.parse().unwrap();
    assert_eq!(p.to_string(), canon);
  }
  for bad in ["", "size:0", "size:0mb", "daily-or-size:0", "size:10tb", "hourly", "size:-1"] {
    assert!(bad.parse::<RotationPolicy>().is_err(), "expected error for {bad:?}");
  }
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
  use super::*;
  use std::io::Write;
  use std::path::{Path, PathBuf};
  use std::sync::{Barrier, mpsc};
  use std::time::Duration;

  use cordis_logger::{DEFAULT_QUEUE_CAPACITY, FileExporter, FileExporterConfig};

  const DAY_MS: u64 = 86_400_000;

  struct TempDir(PathBuf);
  impl TempDir {
    fn new(prefix: &str) -> Self {
      static NEXT: AtomicUsize = AtomicUsize::new(1);
      let path = std::env::temp_dir().join(format!("cordis-logger-{prefix}-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
      let _ = std::fs::remove_dir_all(&path);
      std::fs::create_dir_all(&path).unwrap();
      Self(path)
    }
    fn path(&self) -> &Path {
      &self.0
    }
  }
  impl Drop for TempDir {
    fn drop(&mut self) {
      let _ = std::fs::remove_dir_all(&self.0);
    }
  }

  struct SharedBuf(Arc<Mutex<Vec<u8>>>);
  impl SharedBuf {
    fn pair() -> (Self, Arc<Mutex<Vec<u8>>>) {
      let buf = Arc::new(Mutex::new(Vec::new()));
      (Self(Arc::clone(&buf)), buf)
    }
    fn utf8(buf: &Arc<Mutex<Vec<u8>>>) -> String {
      String::from_utf8(buf.lock().unwrap().clone()).unwrap()
    }
  }
  impl Write for SharedBuf {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
      self.0.lock().unwrap().extend_from_slice(buf);
      Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
      Ok(())
    }
  }

  fn list_rotated(dir: &Path, prefix: &str) -> Vec<String> {
    let mut out: Vec<String> = std::fs::read_dir(dir).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.starts_with(prefix)).collect();
    out.sort();
    out
  }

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
    struct GatedFail {
      entered: Mutex<Option<mpsc::Sender<()>>>,
      release: Mutex<Option<mpsc::Receiver<()>>>,
      fail: AtomicBool,
    }
    impl Exporter for GatedFail {
      fn config(&self) -> ExporterConfig {
        ExporterConfig::new().with_default_level(LoggerLevel::Debug.as_u8())
      }
      fn export(&self, msg: &Message) -> Result<(), String> {
        if msg.args.first().and_then(LogValue::as_str) == Some("gate") {
          if let Some(tx) = self.entered.lock().unwrap().take() {
            let _ = tx.send(());
          }
          if let Some(rx) = self.release.lock().unwrap().take() {
            let _ = rx.recv();
          }
          return Err("delayed stale failure".into());
        }
        if self.fail.load(Ordering::Acquire) { Err("fresh failure".into()) } else { Ok(()) }
      }
    }
    let (e_tx, e_rx) = mpsc::channel();
    let (r_tx, r_rx) = mpsc::channel();
    let gated = Arc::new(GatedFail { entered: Mutex::new(Some(e_tx)), release: Mutex::new(Some(r_rx)), fail: AtomicBool::new(false) });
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

  #[test]
  fn console_writer_formats_error_recovery_and_buffer_shrinking() {
    // 1. Custom writer error + flush error + recovery.
    struct FlakyWriter {
      fail_write: Arc<AtomicBool>,
      fail_flush: Arc<AtomicBool>,
      buf: Arc<Mutex<Vec<u8>>>,
    }
    impl Write for FlakyWriter {
      fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if self.fail_write.load(Ordering::Acquire) {
          return Err(std::io::Error::other("write failed"));
        }
        self.buf.lock().unwrap().extend_from_slice(data);
        Ok(data.len())
      }
      fn flush(&mut self) -> std::io::Result<()> {
        if self.fail_flush.load(Ordering::Acquire) { Err(std::io::Error::other("flush failed")) } else { Ok(()) }
      }
    }
    let fail_write = Arc::new(AtomicBool::new(true));
    let fail_flush = Arc::new(AtomicBool::new(false));
    let out = Arc::new(Mutex::new(Vec::new()));
    let exp = ConsoleExporter::with_writer(ExporterConfig::new(), FlakyWriter { fail_write: Arc::clone(&fail_write), fail_flush: Arc::clone(&fail_flush), buf: Arc::clone(&out) });
    exp.export(&make_msg(1, 0, "c", LoggerType::Info, "fail")).unwrap();
    exp.flush();
    assert!(exp.last_error().as_deref().unwrap_or("").contains("write failed"));

    fail_write.store(false, Ordering::Release);
    fail_flush.store(true, Ordering::Release);
    exp.export(&make_msg(2, 1, "c", LoggerType::Info, "flush-fail")).unwrap();
    exp.flush();
    assert!(exp.last_error().as_deref().unwrap_or("").contains("flush failed"));

    fail_flush.store(false, Ordering::Release);
    // Buffer shrinking boundary transitions (threshold = 64 KiB): below, exact, +1, oversized, then small.
    const SHRINK_THRESHOLD: usize = 64 * 1024;
    let prefix_len = render_pretty(&make_msg(3, 2, "c", LoggerType::Info, "")).len() - 2 + 1; // minus `""`, plus `\n`
    let below = "A".repeat(32 * 1024);
    let exact = "B".repeat(SHRINK_THRESHOLD - prefix_len);
    let above_one = "C".repeat(SHRINK_THRESHOLD - prefix_len + 1);
    let big = "X".repeat(96 * 1024);
    assert_eq!(render_pretty(&make_msg(4, 3, "c", LoggerType::Info, &exact)).len() + 1, SHRINK_THRESHOLD);
    assert_eq!(render_pretty(&make_msg(5, 4, "c", LoggerType::Info, &above_one)).len() + 1, SHRINK_THRESHOLD + 1);
    for (sn, payload) in [(3, below.as_str()), (4, exact.as_str()), (5, above_one.as_str()), (6, big.as_str()), (7, "after-shrink")] {
      exp.export(&make_msg(sn, sn, "c", LoggerType::Info, payload)).unwrap();
    }
    exp.flush();
    assert_eq!(exp.last_error(), None);
    let text = SharedBuf::utf8(&out);
    assert!(text.contains(&below) && text.contains(&exact) && text.contains(&above_one) && text.contains(&big) && text.contains("after-shrink"));

    // 2. Postcard framing on ConsoleExporter, including >64 KiB shrink boundary.
    let (pw, pbuf) = SharedBuf::pair();
    let pexp = ConsoleExporter::with_writer(ExporterConfig::new().with_format(OutputFormat::Postcard), pw);
    let m1 = make_msg(1, 100, "pc", LoggerType::Info, "frame-1");
    let m2 = make_msg(2, 200, "pc", LoggerType::Error, &"P".repeat(SHRINK_THRESHOLD + 1024));
    let m3 = make_msg(3, 300, "pc", LoggerType::Info, "frame-after-shrink");
    pexp.export(&m1).unwrap();
    pexp.export(&m2).unwrap();
    pexp.export(&m3).unwrap();
    pexp.flush();
    assert_eq!(decode_postcard_frames(&pbuf.lock().unwrap()), vec![m1, m2, m3]);

    // 3. ExporterConfig timestamps=false + ansi=true end-to-end (including export_shared).
    let (aw, abuf) = SharedBuf::pair();
    let aexp = ConsoleExporter::with_writer(ExporterConfig::new().with_timestamps(false).with_ansi(true), aw);
    aexp.export(&make_msg(1, 0, "ansi", LoggerType::Warn, "styled")).unwrap();
    aexp.export_shared(&Arc::new(make_msg(2, 0, "ansi", LoggerType::Debug, "shared"))).unwrap();
    aexp.flush();
    assert_eq!(SharedBuf::utf8(&abuf), "\x1b[33m[W]\x1b[0m ansi styled\n\x1b[36m[D]\x1b[0m ansi shared\n");

    // 4. JSON format: flat primitives, bidi sanitization, non-finite float rejection, and >64 KiB bidi scratch shrinking.
    #[cfg(feature = "json")]
    {
      let (jw, jbuf) = SharedBuf::pair();
      let jexp = ConsoleExporter::with_writer(ExporterConfig::new().with_format(OutputFormat::Json), jw);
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
      let raw = SharedBuf::utf8(&jbuf);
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
      let (jw, _) = SharedBuf::pair();
      let jexp = ConsoleExporter::with_writer(ExporterConfig::new().with_format(OutputFormat::Json), jw);
      let err = jexp.export(&make_msg(1, 0, "j", LoggerType::Info, "no-json")).unwrap_err();
      assert!(err.contains("requires the `json` feature"));
      assert_eq!(jexp.last_error().as_deref(), Some(err.as_str()));
    }
  }

  #[test]
  fn bounded_queue_backpressure_non_blocking_flush_and_drop_durability() {
    struct GatedWriter {
      entered: Option<mpsc::Sender<()>>,
      release: Option<mpsc::Receiver<()>>,
      lines: Arc<AtomicUsize>,
    }
    impl Write for GatedWriter {
      fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if let Some(tx) = self.entered.take() {
          let _ = tx.send(());
        }
        if let Some(rx) = self.release.take() {
          let _ = rx.recv();
        }
        self.lines.fetch_add(buf.iter().filter(|&&b| b == b'\n').count(), Ordering::Relaxed);
        Ok(buf.len())
      }
      fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
      }
    }

    let (e_tx, e_rx) = mpsc::channel();
    let (r_tx, r_rx) = mpsc::channel();
    let lines = Arc::new(AtomicUsize::new(0));
    let exp = ConsoleExporter::with_writer(ExporterConfig::new(), GatedWriter { entered: Some(e_tx), release: Some(r_rx), lines: Arc::clone(&lines) });
    // Keep release sender declared AFTER `exp` so unwind never deadlocks Drop.
    let mut release_tx = Some(r_tx);

    exp.export(&make_msg(1, 1, "q", LoggerType::Info, "gate")).unwrap();
    e_rx.recv_timeout(Duration::from_secs(2)).unwrap();

    let extra = 32usize;
    let mut overflow = 0usize;
    for i in 0..(DEFAULT_QUEUE_CAPACITY + extra) {
      if let Err(err) = exp.export(&make_msg((i + 2) as u64, i as u64, "q", LoggerType::Info, "fill")) {
        assert!(err.contains("queue full"), "unexpected error: {err}");
        overflow += 1;
      }
    }
    assert_eq!(overflow, extra);
    assert!(exp.last_error().as_deref().unwrap_or("").contains("queue full"));

    // Flush while queue is saturated must block until space opens and drain all queued records.
    let exp = Arc::new(exp);
    let exp_flush = Arc::clone(&exp);
    let (flush_started_tx, flush_started_rx) = mpsc::sync_channel(1);
    let (flush_done_tx, flush_done_rx) = mpsc::sync_channel(1);
    let flush_thread = std::thread::spawn(move || {
      flush_started_tx.send(()).unwrap();
      exp_flush.flush();
      flush_done_tx.send(()).unwrap();
    });
    flush_started_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(flush_done_rx.recv_timeout(Duration::from_millis(30)), Err(mpsc::RecvTimeoutError::Timeout), "flush() must block while the queue is saturated");
    assert_eq!(lines.load(Ordering::Relaxed), 0, "gated writer must still be holding the worker");
    release_tx.take().unwrap().send(()).unwrap();
    flush_done_rx.recv_timeout(Duration::from_secs(5)).expect("flush() must complete once writer is released");
    flush_thread.join().unwrap();
    assert_eq!(lines.load(Ordering::Relaxed), 1 + DEFAULT_QUEUE_CAPACITY);

    exp.export(&make_msg(999_999, 999_999, "q", LoggerType::Info, "recovered")).unwrap();
    drop(exp);
    assert_eq!(lines.load(Ordering::Relaxed), 2 + DEFAULT_QUEUE_CAPACITY);

    // Shutdown (Drop) while queue is saturated must block until space opens and drain all queued records.
    let (e2_tx, e2_rx) = mpsc::channel();
    let (r2_tx, r2_rx) = mpsc::channel();
    let lines2 = Arc::new(AtomicUsize::new(0));
    let exp2 = ConsoleExporter::with_writer(ExporterConfig::new(), GatedWriter { entered: Some(e2_tx), release: Some(r2_rx), lines: Arc::clone(&lines2) });
    let mut release2_tx = Some(r2_tx);
    exp2.export(&make_msg(1, 1, "q2", LoggerType::Info, "gate")).unwrap();
    e2_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    for i in 0..DEFAULT_QUEUE_CAPACITY {
      exp2.export(&make_msg((i + 2) as u64, i as u64, "q2", LoggerType::Info, "fill")).unwrap();
    }
    let (drop_started_tx, drop_started_rx) = mpsc::sync_channel(1);
    let (drop_done_tx, drop_done_rx) = mpsc::sync_channel(1);
    let drop_thread = std::thread::spawn(move || {
      drop_started_tx.send(()).unwrap();
      drop(exp2);
      drop_done_tx.send(()).unwrap();
    });
    drop_started_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(drop_done_rx.recv_timeout(Duration::from_millis(30)), Err(mpsc::RecvTimeoutError::Timeout), "Drop must block while the queue is saturated");
    assert_eq!(lines2.load(Ordering::Relaxed), 0, "gated writer must still be holding the worker before release");
    release2_tx.take().unwrap().send(()).unwrap();
    drop_done_rx.recv_timeout(Duration::from_secs(5)).expect("Drop must complete once writer is released");
    drop_thread.join().unwrap();
    assert_eq!(lines2.load(Ordering::Relaxed), 1 + DEFAULT_QUEUE_CAPACITY);

    // Deterministic idle-drain flush without calling flush() or drop() (channel-synchronized, no polling).
    struct NotifyFlushWriter {
      buf: Arc<Mutex<Vec<u8>>>,
      flushed: mpsc::SyncSender<()>,
    }
    impl Write for NotifyFlushWriter {
      fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.buf.lock().unwrap().extend_from_slice(data);
        Ok(data.len())
      }
      fn flush(&mut self) -> std::io::Result<()> {
        let _ = self.flushed.try_send(());
        Ok(())
      }
    }
    let (flushed_tx, flushed_rx) = mpsc::sync_channel(1);
    let idle_buf = Arc::new(Mutex::new(Vec::new()));
    let idle_exp = ConsoleExporter::with_writer(ExporterConfig::new(), NotifyFlushWriter { buf: Arc::clone(&idle_buf), flushed: flushed_tx });
    idle_exp.export(&make_msg(1, 1_700_000_000_000, "idle", LoggerType::Info, "persisted-on-idle")).unwrap();
    flushed_rx.recv_timeout(Duration::from_secs(2)).expect("worker must flush on idle drain without explicit flush()");
    assert!(SharedBuf::utf8(&idle_buf).contains("persisted-on-idle"));
  }

  #[test]
  fn file_exporter_formats_rotation_pruning_and_restart() {
    let dir = TempDir::new("file-rot");
    // Invalid configs rejected.
    assert!(FileExporter::new(FileExporterConfig::new(dir.path().join("z.log")).with_rotation(RotationPolicy::Size(0))).is_err());
    assert!(FileExporter::new(FileExporterConfig::new(dir.path().join("z.log")).with_rotation(RotationPolicy::DailyOrSize(0))).is_err());
    assert!(FileExporter::new(FileExporterConfig::new(dir.path().join("z.log")).with_max_files(Some(0))).is_err());
    assert!(FileExporter::new(FileExporterConfig::new("")).is_err());
    assert!(FileExporter::new(FileExporterConfig::new(format!("{}/", dir.path().display()))).is_err());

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

  #[cfg(unix)]
  #[test]
  fn file_exporter_rejects_symlinks_and_fifos_and_preserves_symlink_archives() {
    use std::os::unix::fs::symlink;
    use std::process::Command;

    let dir = TempDir::new("unix-sec");
    let outside = TempDir::new("unix-outside");
    let victim = outside.path().join("victim.log");
    std::fs::write(&victim, "untouched\n").unwrap();

    // 1. Leaf symlink and parent symlink rejected on open.
    let leaf_sym = dir.path().join("leaf.log");
    symlink(&victim, &leaf_sym).unwrap();
    assert!(FileExporter::new(FileExporterConfig::new(&leaf_sym)).is_err());

    let parent_sym = dir.path().join("symdir");
    symlink(outside.path(), &parent_sym).unwrap();
    assert!(FileExporter::new(FileExporterConfig::new(parent_sym.join("child.log"))).is_err());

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
}

use std::collections::BTreeMap;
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
use std::sync::{Barrier, Condvar, mpsc};
#[cfg(not(target_arch = "wasm32"))]
use std::time::Duration;

use cordis_core::Service as _;
#[cfg(not(target_arch = "wasm32"))]
use cordis_logger::{BackpressureMode, ConsoleExporter, ConsoleStream, DEFAULT_QUEUE_CAPACITY, DEFAULT_QUEUE_MAX_BYTES, FileExporter, FileExporterConfig};
use cordis_logger::{
  Bindings, DEFAULT_BUFFER_MAX_BYTES, DEFAULT_MAX_ENCODED_BYTES, DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, EncodeScratch, Exporter, ExporterConfig, FormatOptions, Instrument,
  LogLevelFilter, LogValue, LoggerLevel, LoggerService, LoggerType, MAX_LOG_ARGS, MAX_LOG_ARRAY_LEN, MAX_LOG_BINDINGS, MAX_LOG_KEY_BYTES, MAX_LOG_OBJECT_ENTRIES, MAX_LOG_STRING_BYTES,
  MAX_LOG_TOTAL_BYTES, MAX_LOG_VALUE_DEPTH, MAX_SPAN_CHAIN_DEPTH, MAX_SPAN_FIELDS, MAX_SPAN_KEY_BYTES, MAX_SPAN_NAME_BYTES, MAX_SPAN_VALUE_DEPTH, MAX_TLS_POOL_BINDING_BYTES,
  MAX_TLS_POOL_BINDING_ENTRIES, Message, OutputFormat, PostcardDecodeError, RotationPolicy, Span, SpanContext, SpanEvents, TRACE_FLAG_SAMPLED, TimestampFormat, encode_record, encode_record_into,
};

#[cfg(all(not(target_arch = "wasm32"), target_os = "linux"))]
use crate::common::has_worker_thread;
#[cfg(not(target_arch = "wasm32"))]
use crate::common::{CountingExporter, NoopExporter, PtrObserver, block_cfg, read_lines};
use crate::common::{RecordingExporter, base_wire_map, make_msg, msg_full, rec, service_clean, value_depth};
#[cfg(not(target_arch = "wasm32"))]
use crate::common_temp_dir::TempDir;

fn fo(format: OutputFormat, timestamps: bool, timestamp_format: TimestampFormat, ansi: bool) -> FormatOptions {
  FormatOptions { format, timestamps, timestamp_format, ansi, ..FormatOptions::default() }
}
fn enc_str(opts: FormatOptions, msg: &Message) -> String {
  String::from_utf8(encode_record(opts, msg).unwrap()).unwrap()
}
#[cfg(feature = "json")]
fn enc_json(opts: FormatOptions, msg: &Message) -> serde_json::Value {
  serde_json::from_slice(&encode_record(opts, msg).unwrap()).unwrap()
}
fn span_of(m: &Message) -> (Option<[u8; 16]>, Option<[u8; 8]>, u8) {
  (m.trace_id, m.span_id, m.trace_flags)
}
#[cfg(not(target_arch = "wasm32"))]
fn scope_barrier(n: usize, f: impl Fn(usize) + Sync) {
  let b = Barrier::new(n);
  std::thread::scope(|s| {
    for t in 0..n {
      let (b, f) = (&b, &f);
      s.spawn(move || {
        b.wait();
        f(t);
      });
    }
  });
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

#[cfg(not(target_arch = "wasm32"))]
fn lossy_cfg(cap: usize, max_bytes: usize) -> ExporterConfig {
  ExporterConfig::new().with_timestamps(false).with_queue_capacity(cap).with_queue_max_bytes(max_bytes).with_backpressure(BackpressureMode::Lossy)
}
#[cfg(not(target_arch = "wasm32"))]
fn file_exp(path: &Path, cfg: ExporterConfig, rot: RotationPolicy, max_files: Option<usize>) -> FileExporter {
  let mut fc = FileExporterConfig::new(path).with_exporter_config(cfg).with_rotation(rot);
  if max_files.is_some() {
    fc = fc.with_max_files(max_files);
  }
  FileExporter::new(fc).unwrap()
}
#[cfg(not(target_arch = "wasm32"))]
fn all_log_lines(dir: &Path, active: &Path, prefix: &str) -> Vec<String> {
  list_rotated(dir, prefix).into_iter().flat_map(|n| read_lines(&dir.join(n))).chain(read_lines(active)).collect()
}
#[cfg(not(target_arch = "wasm32"))]
fn run_lossy_burst(exp: &(dyn Exporter + Sync), threads: usize, waves: usize, per_wave: usize, payload: &str, name: &str, expected_err: &str) -> (u64, u64) {
  let (b, oks, errs) = (Barrier::new(threads), AtomicU64::new(0), AtomicU64::new(0));
  std::thread::scope(|s| {
    for t in 0..threads {
      let (b, oks, errs) = (&b, &oks, &errs);
      s.spawn(move || {
        for wave in 0..waves {
          let leader = b.wait().is_leader();
          if errs.load(Ordering::Acquire) > 0 {
            break;
          }
          if leader {
            exp.flush();
          }
          b.wait();
          for i in 0..per_wave {
            let sn = ((wave * threads + t) * per_wave + i + 10) as u64;
            match exp.export(&make_msg(sn, 1_700_000_000_000 + sn, name, LoggerType::Info, payload)) {
              Ok(()) => _ = oks.fetch_add(1, Ordering::Relaxed),
              Err(e) => {
                assert_eq!(e, expected_err);
                errs.fetch_add(1, Ordering::Release);
              }
            }
          }
        }
      });
    }
  });
  (oks.load(Ordering::Acquire), errs.load(Ordering::Acquire))
}
#[cfg(not(target_arch = "wasm32"))]
fn run_child(test_name: &str, env_key: &str, child_fn: impl FnOnce()) -> std::process::Output {
  if std::env::var_os(env_key).is_some() {
    child_fn();
    std::process::exit(0);
  }
  run_child_test(test_name, env_key)
}
#[cfg(not(target_arch = "wasm32"))]
fn run_child_env(test_name: &str, env_key: &str, extra_env: &[(&str, &std::ffi::OsStr)], timeout: Duration, child_fn: impl FnOnce()) -> std::process::Output {
  if std::env::var_os(env_key).is_some() {
    child_fn();
    std::process::exit(0);
  }
  run_child_test_with_env(test_name, env_key, extra_env, timeout)
}
#[cfg(not(target_arch = "wasm32"))]
fn lines_matching<'a>(bytes: &'a [u8], needle: &str) -> Vec<&'a str> {
  std::str::from_utf8(bytes).unwrap().lines().filter(|l| l.contains(needle)).collect()
}
#[cfg(not(target_arch = "wasm32"))]
fn parse_two_usize(path: &Path) -> (usize, usize) {
  let raw = std::fs::read_to_string(path).unwrap();
  let mut it = raw.lines();
  (it.next().unwrap().parse().unwrap(), it.next().unwrap().parse().unwrap())
}

#[cfg(not(target_arch = "wasm32"))]
fn run_child_test_with_env(test_name: &str, env_key: &str, extra_env: &[(&str, &std::ffi::OsStr)], timeout: Duration) -> std::process::Output {
  let exe = std::env::current_exe().unwrap();
  let full_name = if test_name.contains("::") { test_name.to_owned() } else { format!("logger::{test_name}") };
  let mut cmd = Command::new(exe);
  cmd.args(["--exact", &full_name, "--nocapture", "--test-threads=1"]).env(env_key, "1");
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

  // ExporterConfig LogLevelFilter levels + fallback + hierarchical prefix resolution.
  let mut cfg = ExporterConfig { levels: LogLevelFilter::parse("warn,app=info,app:http=trace"), ..ExporterConfig::default() };
  assert_eq!(cfg.effective_level("other", Some(3)), 1);
  assert_eq!(cfg.effective_level("app:db", None), 2);
  assert_eq!(cfg.effective_level("app:http:req", None), 4);
  cfg.set_level_filter(&LogLevelFilter::parse("info,net=debug").unwrap());
  assert_eq!(cfg.effective_level("net:tcp", None), LoggerLevel::Debug.as_u8());
  assert_eq!(cfg.effective_level("misc", None), LoggerLevel::Info.as_u8());

  // Empty-key prefix handling matches PrefixMap / LogLevelFilter semantics.
  let mut empty_filter = LogLevelFilter::default();
  empty_filter.set_default_level(Some(1));
  empty_filter.set_target("", 4);
  let empty_cfg = ExporterConfig { levels: Some(empty_filter.clone()), ..ExporterConfig::default() };
  for query in ["", ":foo", "::foo", ":a:b", "foo", "foo:bar"] {
    assert_eq!(Some(empty_cfg.effective_level(query, None)), empty_filter.effective_level(query), "mismatch for {query:?}");
  }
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
  let msg = msg_full(
    42,
    1_700_000_000_042,
    "auth role=admin",
    LoggerType::Warn,
    vec!["line1\r\n[E] forged\x1b[31m\u{0085}\u{2028}\u{2029}\u{202E}rtl".into(), "".into()],
    Bindings::from(BTreeMap::from([("forged=k".into(), LogValue::from("v1")), ("ok".into(), LogValue::from("plain"))])),
  );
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
  let single_target_cfg = ExporterConfig { levels: LogLevelFilter::parse("app=trace"), ..ExporterConfig::default() };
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
  let (svc, base) = (service_clean(), rec(LoggerLevel::Info));
  svc.register_exporter(base.clone());
  let b = Barrier::new(5);
  std::thread::scope(|s| {
    for t in 0..4usize {
      let (svc, b) = (&svc, &b);
      s.spawn(move || {
        let log = svc.logger(format!("worker:{t}"));
        b.wait();
        for i in 0..50usize {
          log.info(vec![format!("msg-{t}-{i}").into()]);
        }
      });
    }
    s.spawn(|| {
      b.wait();
      for i in 0..20usize {
        let id = svc.register_exporter(rec(LoggerLevel::Debug));
        svc.set_level_filter((i % 2 == 0).then(|| LogLevelFilter::parse("info").unwrap()));
        svc.remove_exporter(id);
      }
    });
  });
  assert_eq!(base.len(), 200);

  let ((gated, e_rx, r_tx), obs, svc2) = (GatedFailExporter::new("gate", "delayed stale failure", "fresh failure", LoggerLevel::Debug), rec(LoggerLevel::Debug), service_clean());
  svc2.register_exporter(gated.clone());
  svc2.register_exporter(obs.clone());
  std::thread::scope(|s| {
    let t = s.spawn(|| svc2.logger("g").info(vec!["gate".into()]));
    e_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    svc2.logger("g").info(vec!["ok-newer".into()]);
    r_tx.send(()).unwrap();
    t.join().unwrap();
  });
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

  // 1. Pretty format sanitization + timestamp boundaries + buffer shrinking.
  let pretty_path = dir.path().join("pretty.log");
  let exp = FileExporter::new(FileExporterConfig::new(&pretty_path)).unwrap();
  let msg = msg_full(
    42,
    1_700_000_000_042,
    "auth role=admin",
    LoggerType::Warn,
    vec!["line1\r\n[E] forged\x1b[31m\u{0085}\u{2028}\u{2029}\u{202E}rtl".into(), "".into()],
    Bindings::from(BTreeMap::from([("forged=k".into(), LogValue::from("v1")), ("ok".into(), LogValue::from("plain"))])),
  );
  let edge_msg = msg_full(
    1,
    86_399_999,
    "café",
    LoggerType::Trace,
    vec![
      LogValue::Int(i64::MIN),
      LogValue::Int(i64::MAX),
      LogValue::Int(0),
      LogValue::Uint(0),
      LogValue::Uint(u64::MAX),
      LogValue::Bool(false),
      LogValue::Null,
      "日本語".into(),
      "a\tb".into(),
      "a\"b\\c\x00\x0b\x0c\x7f".into(),
      "a\u{00A0}b".into(),
      "日本語\u{202E}x".into(),
    ],
    Bindings::default(),
  );
  let big = "X".repeat(96 * 1024);
  for m in [&msg, &edge_msg, &make_msg(1, 0, "z", LoggerType::Error, "ok"), &make_msg(6, 6, "c", LoggerType::Info, &big), &make_msg(7, 7, "c", LoggerType::Info, "after-shrink")] {
    exp.export(m).unwrap();
  }
  exp.flush();
  assert_eq!(exp.last_error(), None);
  let lines = read_lines(&pretty_path);
  assert!(!lines[0].contains('\r') && !lines[0].contains('\x1b') && !lines[0].contains('\u{202E}'));
  assert!(
    lines[0].starts_with("2023-11-14T22:13:20.042Z [W] \"auth role=admin\" ")
      && lines[0].contains("\\r\\n[E] forged\\x1b[31m\\u{0085}\\u{2028}\\u{2029}\\u{202e}rtl")
      && lines[0].ends_with(" \"\" \"forged=k\"=v1 ok=plain")
  );
  assert_eq!(
    lines[1],
    "1970-01-01T23:59:59.999Z [T] café -9223372036854775808 9223372036854775807 0 0 18446744073709551615 false null 日本語 \"a\tb\" \"a\\\"b\\\\c\\u{0000}\\u{000b}\\u{000c}\\u{007f}\" \"a\u{00A0}b\" \"日本語\\u{202e}x\""
  );
  assert_eq!(lines[2], "1970-01-01T00:00:00.000Z [E] z ok");
  assert!(lines[3].contains(&big) && lines[4].contains("after-shrink"));

  // 2. Postcard framing (>64 KiB shrink boundary).
  let pc_path = dir.path().join("frames.bin");
  let pexp = file_exp(&pc_path, ExporterConfig::new().with_format(OutputFormat::Postcard), RotationPolicy::None, None);
  let pc_msgs = vec![
    make_msg(1, 100, "pc", LoggerType::Info, "frame-1"),
    make_msg(2, 200, "pc", LoggerType::Error, &"P".repeat(SHRINK_THRESHOLD + 1024)),
    make_msg(3, 300, "pc", LoggerType::Info, "frame-after-shrink"),
  ];
  for m in &pc_msgs {
    pexp.export(m).unwrap();
  }
  pexp.flush();
  let raw_frames = std::fs::read(&pc_path).unwrap();
  let mut cursor = raw_frames.as_slice();
  let mut frames = Vec::new();
  while !cursor.is_empty() {
    let len = u32::from_be_bytes(cursor[..4].try_into().unwrap()) as usize;
    frames.push(&cursor[4..4 + len]);
    cursor = &cursor[4 + len..];
  }
  assert_eq!(frames.len(), 3);
  assert_eq!(Message::from_postcard(frames[0]).unwrap(), pc_msgs[0]);
  assert_eq!(frames[1], pc_msgs[1].to_postcard().unwrap().as_slice());
  assert_eq!(Message::from_postcard(frames[1]), Err(PostcardDecodeError::Postcard(postcard::Error::SerdeDeCustom)), "oversized >64KiB postcard frame must be rejected by decode budget");
  assert_eq!(Message::from_postcard(frames[2]).unwrap(), pc_msgs[2]);

  // 3. timestamps=false + ansi=true end-to-end (including export_shared).
  let ansi_path = dir.path().join("ansi.log");
  let aexp = file_exp(&ansi_path, ExporterConfig::new().with_timestamps(false).with_ansi(true), RotationPolicy::None, None);
  aexp.export(&make_msg(1, 0, "ansi", LoggerType::Warn, "styled")).unwrap();
  aexp.export_shared(&Arc::new(make_msg(2, 0, "ansi", LoggerType::Debug, "shared"))).unwrap();
  aexp.flush();
  assert_eq!(std::fs::read_to_string(&ansi_path).unwrap(), "\x1b[33m[W]\x1b[0m ansi styled\n\x1b[36m[D]\x1b[0m ansi shared\n");

  // 4. JSON format: flat primitives, bidi sanitization, non-finite float rejection, and >64 KiB bidi scratch shrinking.
  #[cfg(feature = "json")]
  {
    let json_path = dir.path().join("out.jsonl");
    let jexp = file_exp(&json_path, ExporterConfig::new().with_format(OutputFormat::Json), RotationPolicy::None, None);
    let mut bad_msg = make_msg(1, 0, "j", LoggerType::Info, "bad");
    bad_msg.args.push(LogValue::Float(f64::NAN));
    assert!(jexp.export(&bad_msg).unwrap_err().contains("non-finite"));

    let (svc, r) = (service_clean(), rec(LoggerLevel::Trace));
    svc.register_exporter(r.clone());
    let log = svc.logger("svc\u{202E}admin").child([("bad", LogValue::Float(f64::INFINITY)), ("k", LogValue::Bool(true))]);
    log.info_fields(vec!["hi\u{2066}x".into(), LogValue::Int(-3), LogValue::Uint(7), LogValue::Null], [("bad", LogValue::Int(42))]);
    jexp.export(&r.snapshot()[0]).expect("shadowed Infinity must pass JSON validation");
    jexp.export(&make_msg(2, 1, "j", LoggerType::Info, &format!("{}Z\u{202E}end", "J".repeat(SHRINK_THRESHOLD + 512)))).unwrap();
    jexp.export(&make_msg(3, 2, "j", LoggerType::Info, "ok\u{2066}after")).unwrap();
    jexp.flush();
    let raw = std::fs::read_to_string(&json_path).unwrap();
    assert!(!raw.contains('\u{202E}') && !raw.contains('\u{2066}') && !raw.contains("\\u{"));
    let parsed: Vec<serde_json::Value> = raw.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert_eq!(parsed.len(), 3);
    assert_eq!((&parsed[0]["args"], &parsed[0]["bindings"]), (&serde_json::json!(["hi\u{2066}x", -3, 7, null]), &serde_json::json!({"bad": 42, "k": true})));
    assert!(parsed[1]["args"][0].as_str().unwrap().ends_with("Z\u{202E}end"));
    assert_eq!(parsed[2]["args"], serde_json::json!(["ok\u{2066}after"]));
  }
  #[cfg(not(feature = "json"))]
  {
    let json_cfg = ExporterConfig::new().with_format(OutputFormat::Json);
    assert_eq!(ConsoleExporter::try_with_config(json_cfg).err(), Some("json output format requires the `json` feature"));
    let err = encode_record(fo(OutputFormat::Json, false, TimestampFormat::Iso8601, false), &make_msg(1, 0, "j", LoggerType::Info, "no-json")).unwrap_err();
    assert!(err.contains("requires the `json` feature"));
  }
  assert_eq!(ConsoleExporter::with_config(ExporterConfig::new()).last_error(), None);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn file_exporter_formats_rotation_pruning_and_restart() {
  let dir = TempDir::new("file-rot");
  for cfg in [
    FileExporterConfig::new(dir.path().join("z.log")).with_rotation(RotationPolicy::Size(0)),
    FileExporterConfig::new(dir.path().join("z.log")).with_rotation(RotationPolicy::DailyOrSize(0)),
    FileExporterConfig::new(dir.path().join("z.log")).with_max_files(Some(0)),
    FileExporterConfig::new(""),
    FileExporterConfig::new(format!("{}/", dir.path().display())),
  ] {
    assert_eq!(FileExporter::new(cfg).err().expect("invalid config").kind(), std::io::ErrorKind::InvalidInput);
  }

  // Size rotation + max_files pruning + concurrent multi-thread writes.
  let rot_path = dir.path().join("app.log");
  let exp = file_exp(&rot_path, ExporterConfig::default(), RotationPolicy::Size(120), Some(3));
  scope_barrier(4, |t| {
    for i in 0..25usize {
      exp.export(&make_msg((t * 25 + i + 1) as u64, 1_700_000_000_000 + i as u64, "w", LoggerType::Info, &format!("t{t}-i{i:02}-payload-0123456789"))).unwrap();
    }
  });
  exp.flush();
  let archives = list_rotated(dir.path(), "app.log.");
  assert!(!archives.is_empty() && archives.len() <= 3);
  assert!(all_log_lines(dir.path(), &rot_path, "app.log.").iter().all(|l| l.contains("[I] w t") && l.ends_with("-payload-0123456789")));

  // Daily rotation + restart sequence jump past existing archives.
  let daily_dir = TempDir::new("file-daily");
  let daily_path = daily_dir.path().join("d.log");
  for name in ["d.log.1970-01-02.000001", "d.log.1970-01-02.000005"] {
    std::fs::write(daily_dir.path().join(name), "old\n").unwrap();
  }
  {
    let dexp = file_exp(&daily_path, ExporterConfig::default(), RotationPolicy::DailyOrSize(1024), None);
    dexp.export(&make_msg(1, DAY_MS + 1000, "d", LoggerType::Info, "day1")).unwrap();
    dexp.export(&make_msg(2, 2 * DAY_MS + 1000, "d", LoggerType::Info, "day2")).unwrap();
    dexp.flush();
  }
  assert!(list_rotated(daily_dir.path(), "d.log.1970-01-02.").contains(&"d.log.1970-01-02.000006".to_owned()));
  assert!(std::fs::read_to_string(&daily_path).unwrap().contains("day2"));

  // Postcard file rotation preserves framed messages.
  let pc_dir = TempDir::new("file-pc");
  let pc_path = pc_dir.path().join("pc.bin");
  {
    let pexp = file_exp(&pc_path, ExporterConfig::new().with_format(OutputFormat::Postcard), RotationPolicy::Size(64), None);
    pexp.export(&make_msg(1, 1000, "pc", LoggerType::Info, "first-framed-message-0123456789")).unwrap();
    pexp.export(&make_msg(2, 2000, "pc", LoggerType::Info, "second-framed-message-0123456789")).unwrap();
    pexp.flush();
  }
  let pc_archives = list_rotated(pc_dir.path(), "pc.bin.");
  assert_eq!(pc_archives.len(), 1);
  assert_eq!((decode_postcard_frames(&std::fs::read(pc_dir.path().join(&pc_archives[0])).unwrap()).len(), decode_postcard_frames(&std::fs::read(&pc_path).unwrap()).len()), (1, 1));

  // Pure Daily rotates only on day change, and max_files=Some(1) keeps newest archive.
  let pd_dir = TempDir::new("file-pure-daily");
  let pd_path = pd_dir.path().join("pd.log");
  {
    let exp = file_exp(&pd_path, ExporterConfig::default(), RotationPolicy::Daily, Some(1));
    exp.export(&make_msg(1, DAY_MS + 1, "pd", LoggerType::Info, &"A".repeat(256))).unwrap();
    exp.export(&make_msg(2, DAY_MS + 2, "pd", LoggerType::Info, &"B".repeat(256))).unwrap();
    exp.flush();
    assert!(list_rotated(pd_dir.path(), "pd.log.").is_empty());
    exp.export(&make_msg(3, 2 * DAY_MS + 1, "pd", LoggerType::Info, "day2")).unwrap();
    exp.export(&make_msg(4, 3 * DAY_MS + 1, "pd", LoggerType::Info, "day3")).unwrap();
    exp.flush();
  }
  assert_eq!(list_rotated(pd_dir.path(), "pd.log."), vec!["pd.log.1970-01-03.000001".to_owned()]);
  assert!(std::fs::read_to_string(&pd_path).unwrap().contains("day3"));

  // RotationPolicy::None never rotates.
  let none_dir = TempDir::new("file-none");
  let none_path = none_dir.path().join("n.log");
  {
    let exp = file_exp(&none_path, ExporterConfig::default(), RotationPolicy::None, None);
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
  #[cfg(feature = "json")]
  {
    let jexp = file_exp(&json_path, ExporterConfig::new().with_format(OutputFormat::Json), RotationPolicy::None, None);
    let mut bad = make_msg(1, 0, "fj", LoggerType::Info, "bad");
    bad.args.push(LogValue::Float(f64::NEG_INFINITY));
    let err = jexp.export(&bad).unwrap_err();
    assert!(err.contains("non-finite") && jexp.last_error().as_deref() == Some(err.as_str()));
    jexp.export(&make_msg(2, 10, "fj", LoggerType::Info, "good-json")).unwrap();
    jexp.flush();
    assert_eq!(serde_json::from_str::<serde_json::Value>(std::fs::read_to_string(&json_path).unwrap().trim()).unwrap()["args"], serde_json::json!(["good-json"]));
  }
  #[cfg(not(feature = "json"))]
  {
    let err = FileExporter::new(FileExporterConfig::new(&json_path).with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Json)))
      .err()
      .expect("JSON file exporter must fail without json feature");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    assert!(err.to_string().contains("requires the `json` feature"));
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
  let msg = msg_full(
    1,
    1_700_000_000_000,
    "svc\u{009B}31mname",
    LoggerType::Warn,
    vec![LogValue::from(format!("prefix-{all_c1}-café")), LogValue::from("csi\u{009B}2Jnel\u{0085}end")],
    Bindings::from(BTreeMap::from([("k\u{0080}ey".into(), LogValue::from("v\u{009F}al")), ("plain".into(), LogValue::from("ascii"))])),
  );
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
  let dyn_cfg = ExporterConfig { levels: LogLevelFilter::parse("error,net=info"), ..ExporterConfig::default() };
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
fn backpressure_and_queue_limits_defaults_validation_and_normalization() {
  assert_eq!(BackpressureMode::default(), BackpressureMode::Lossy);
  let def = ExporterConfig::default();
  assert_eq!((def.queue_capacity, def.queue_max_bytes, def.backpressure), (DEFAULT_QUEUE_CAPACITY, DEFAULT_QUEUE_MAX_BYTES, BackpressureMode::Lossy));

  let custom = ExporterConfig::new().with_queue_capacity(16).with_queue_max_bytes(8_192).with_backpressure(BackpressureMode::Block);
  assert_eq!((custom.queue_capacity, custom.queue_max_bytes, custom.backpressure), (16, 8_192, BackpressureMode::Block));

  let dyn_rec: Arc<dyn Exporter> = rec(LoggerLevel::Info);
  let dyn_console: Arc<dyn Exporter> = Arc::new(ConsoleExporter::new());
  assert_eq!((dyn_rec.dropped_count(), dyn_console.dropped_count()), (0, 0));

  let dir = TempDir::new("zero-q");
  for bad_cfg in [ExporterConfig::new().with_queue_capacity(0), ExporterConfig::new().with_queue_max_bytes(0)] {
    let err = FileExporter::new(FileExporterConfig::new(dir.path().join("z.log")).with_exporter_config(bad_cfg)).err().expect("zero queue limit must be rejected");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
  }

  let norm_cap = ConsoleExporter::with_config(ExporterConfig::new().with_queue_capacity(0));
  assert_eq!(norm_cap.config().queue_capacity, DEFAULT_QUEUE_CAPACITY);
  for i in 1..=128u64 {
    norm_cap.export(&make_msg(i, 1_700_000_000_000 + i, "norm", LoggerType::Info, "zero-cap")).unwrap();
  }
  norm_cap.flush();
  assert_eq!((norm_cap.dropped_count(), norm_cap.last_error()), (0, None));

  let norm_bytes = ConsoleExporter::with_config(ExporterConfig::new().with_queue_max_bytes(0));
  assert_eq!(norm_bytes.config().queue_max_bytes, DEFAULT_QUEUE_MAX_BYTES);
  norm_bytes.export(&make_msg(1, 1_700_000_000_001, "norm-bytes", LoggerType::Info, "ok")).unwrap();
  norm_bytes.flush();
  assert_eq!((norm_bytes.dropped_count(), norm_bytes.last_error()), (0, None));
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn lossy_burst_reports_exact_dropped_count_for_file_and_console() {
  let dir = TempDir::new("lossy-file");
  let path = dir.path().join("burst.log");
  let fexp = Arc::new(file_exp(&path, ExporterConfig::new().with_queue_capacity(1).with_backpressure(BackpressureMode::Lossy), RotationPolicy::None, None));
  fexp.export(&make_msg(0, 1_700_000_000_000, "burst", LoggerType::Info, "warmup")).unwrap();
  fexp.flush();
  let (oks, errs) = run_lossy_burst(fexp.as_ref(), 8, 32, 64, &"X".repeat(256), "burst", "file exporter queue full; record dropped");
  fexp.flush();
  fexp.shutdown();
  assert!(errs > 0, "expected file burst drops");
  let dyn_f: Arc<dyn Exporter> = fexp.clone();
  assert_eq!((fexp.dropped_count(), dyn_f.dropped_count()), (errs, errs));
  assert_eq!(read_lines(&path).len() as u64, oks + 1);

  let cexp = Arc::new(ConsoleExporter::with_config(ExporterConfig::new().with_queue_capacity(1).with_backpressure(BackpressureMode::Lossy)));
  cexp.export(&make_msg(0, 1_700_000_000_000, "c", LoggerType::Info, "warmup")).unwrap();
  cexp.flush();
  let (_, cerrs) = run_lossy_burst(cexp.as_ref(), 8, 32, 64, "b", "c", "console exporter queue full; record dropped");
  cexp.flush();
  assert!(cerrs > 0, "expected console burst drops");
  let dyn_c: Arc<dyn Exporter> = cexp.clone();
  assert_eq!((cexp.dropped_count(), dyn_c.dropped_count()), (cerrs, cerrs));
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn file_exporter_block_mode_delivers_all_records_losslessly() {
  let dir = TempDir::new("block-file");
  let path = dir.path().join("lossless.log");
  let exp = Arc::new(file_exp(&path, ExporterConfig::new().with_queue_capacity(2).with_backpressure(BackpressureMode::Block), RotationPolicy::None, None));
  scope_barrier(4, |t| {
    for i in 0..250usize {
      exp.export(&make_msg((t * 250 + i + 1) as u64, 1_700_000_000_000 + i as u64, "audit", LoggerType::Info, &format!("rec-{t}-{i}"))).expect("Block mode must not drop");
    }
  });
  exp.flush();
  exp.shutdown();
  let dyn_exp: Arc<dyn Exporter> = exp.clone();
  assert_eq!((exp.dropped_count(), dyn_exp.dropped_count(), exp.last_error()), (0, 0, None));
  assert_eq!(read_lines(&path).len(), 1_000);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn file_exporter_flushes_periodically_under_continuous_writes() {
  let dir = TempDir::new("periodic-flush");
  let path = dir.path().join("continuous.log");
  let exp = file_exp(&path, block_cfg().with_queue_capacity(64), RotationPolicy::None, None);
  let sent = AtomicU64::new(0);
  for i in 1..=4u64 {
    exp.export(&make_msg(i, 1_700_000_000_000 + i, "p", LoggerType::Info, "x")).unwrap();
    sent.fetch_add(1, Ordering::Release);
  }
  exp.flush();
  let paced = std::fs::metadata(&path).unwrap().len();
  assert!(paced > 0 && paced < 8_192, "expected sub-buffer flush, got {paced} bytes");

  let (batch_tx, batch_rx) = mpsc::sync_channel(1);
  let stop = AtomicBool::new(false);
  std::thread::scope(|s| {
    s.spawn(|| {
      let mut i = 10_000u64;
      while !stop.load(Ordering::Acquire) {
        exp.export(&make_msg(i, 1_700_000_000_000 + i, "c", LoggerType::Info, "y")).unwrap();
        let total = sent.fetch_add(1, Ordering::AcqRel) + 1;
        if total == 516 {
          let _ = batch_tx.try_send(());
        }
        i += 1;
      }
    });
    batch_rx.recv_timeout(Duration::from_secs(5)).expect("continuous writer did not produce batch in time");
    exp.flush();
    assert!(std::fs::metadata(&path).unwrap().len() > paced, "expected file growth under continuous writes");
    stop.store(true, Ordering::Release);
  });
  exp.flush();
  exp.shutdown();
  assert_eq!(exp.last_error(), None);
  assert_eq!(read_lines(&path).len(), sent.load(Ordering::Acquire) as usize);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn dedicated_console_exporter_drains_and_flushes_on_drop_in_subprocess() {
  const COUNT: usize = 24;
  let output = run_child("dedicated_console_exporter_drains_and_flushes_on_drop_in_subprocess", "CORDIS_TEST_DEDICATED_CONSOLE_SHUTDOWN_CHILD", || {
    let svc = service_clean();
    let exp = Arc::new(ConsoleExporter::with_config(block_cfg().with_queue_capacity(64).with_default_level(LoggerLevel::Trace.as_u8())));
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
    drop((log, exp, svc));
  });
  let (stdout, stderr) = (String::from_utf8(output.stdout).unwrap(), String::from_utf8(output.stderr).unwrap());
  for i in 0..COUNT {
    assert!(stdout.contains(&format!("[I] sub dedicated-out-{i:02}\n")));
    let err_line = format!("[{}] sub dedicated-err-{i:02}", if i % 2 == 0 { "W" } else { "E" });
    assert!(stderr.lines().any(|l| l == err_line));
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn unused_dedicated_console_exporter_drops_without_spawning_worker() {
  let _ = run_child("unused_dedicated_console_exporter_drops_without_spawning_worker", "CORDIS_TEST_UNUSED_DEDICATED_CONSOLE_CHILD", || {
    #[cfg(target_os = "linux")]
    let has_w = || has_worker_thread(|n| n == "cordis-console");
    #[cfg(target_os = "linux")]
    assert!(!has_w());
    let exp = ConsoleExporter::with_config(ExporterConfig::new().with_queue_capacity(32).with_backpressure(BackpressureMode::Block));
    assert_eq!((exp.dropped_count(), exp.last_error()), (0, None));
    exp.flush();
    #[cfg(target_os = "linux")]
    assert!(!has_w());
    drop(exp);
    #[cfg(target_os = "linux")]
    assert!(!has_w());
  });
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn file_exporter_drop_flushes_and_joins_worker() {
  let _ = run_child("file_exporter_drop_flushes_and_joins_worker", "CORDIS_TEST_FILE_DROP_FLUSH_CHILD", || {
    let dir = TempDir::new("file-drop-flush");
    let path = dir.path().join("drop.log");
    {
      let exp = file_exp(&path, block_cfg().with_queue_capacity(64), RotationPolicy::None, None);
      for i in 0..32usize {
        exp.export(&make_msg((i + 1) as u64, 1_700_000_000_000 + i as u64, "drop", LoggerType::Info, &format!("drop-rec-{i:03}"))).unwrap();
      }
    }
    #[cfg(target_os = "linux")]
    assert!(!has_worker_thread(|n| n == "cordis-file"));
    let lines = read_lines(&path);
    assert_eq!(lines, (0..32).map(|i| format!("[I] drop drop-rec-{i:03}")).collect::<Vec<_>>());
  });
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn file_exporter_pre_init_shutdown_prevents_writes_and_worker_spawn() {
  let _ = run_child("file_exporter_pre_init_shutdown_prevents_writes_and_worker_spawn", "CORDIS_TEST_FILE_PRE_INIT_SHUTDOWN_CHILD", || {
    #[cfg(target_os = "linux")]
    let has_w = || has_worker_thread(|n| n == "cordis-file");
    #[cfg(target_os = "linux")]
    assert!(!has_w());

    let dir = TempDir::new("file-pre-init");
    let path = dir.path().join("closed.log");
    let exp = FileExporter::new(FileExporterConfig::new(&path)).unwrap();
    exp.shutdown();
    assert_eq!(exp.last_error(), None);
    #[cfg(target_os = "linux")]
    assert!(!has_w());
    let err = exp.export(&make_msg(1, 1_700_000_000_001, "pre", LoggerType::Info, "after-shutdown")).unwrap_err();
    assert!(err.contains("worker disconnected"));
    assert_eq!(exp.last_error().as_deref(), Some(err.as_str()));
    #[cfg(target_os = "linux")]
    assert!(!has_w());
    exp.flush();
    exp.shutdown();
    assert_eq!(std::fs::metadata(&path).unwrap().len(), 0);
    drop(exp);

    for round in 0..16usize {
      let race_path = dir.path().join(format!("race-{round}.log"));
      let race_exp = file_exp(&race_path, block_cfg().with_queue_capacity(32), RotationPolicy::None, None);
      let (b, accepted) = (Barrier::new(5), Mutex::new(Vec::<String>::new()));
      std::thread::scope(|s| {
        for t in 0..4usize {
          let (exp, b, acc) = (&race_exp, &b, &accepted);
          s.spawn(move || {
            b.wait();
            for i in 0..8usize {
              let tag = format!("r{round}-t{t}-i{i}");
              if exp.export(&make_msg((t * 8 + i + 1) as u64, 1_700_000_000_000 + i as u64, "race", LoggerType::Info, &tag)).is_ok() {
                acc.lock().unwrap().push(tag);
              }
            }
          });
        }
        s.spawn(|| {
          b.wait();
          race_exp.shutdown();
        });
      });
      assert_eq!(race_exp.export(&make_msg(999, 1_700_000_000_999, "race", LoggerType::Info, "post-shutdown")), Err("file exporter worker disconnected".to_owned()));
      #[cfg(target_os = "linux")]
      {
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while has_w() && std::time::Instant::now() < deadline {
          std::thread::yield_now();
        }
        assert!(!has_w());
      }
      let mut expected = accepted.into_inner().unwrap();
      expected.sort();
      let mut actual: Vec<String> = read_lines(&race_path).into_iter().map(|l| l.strip_prefix("[I] race ").unwrap().to_owned()).collect();
      actual.sort();
      assert_eq!(actual, expected);
    }
  });
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn file_exporter_concurrent_shutdown_waits_for_flush_and_exit() {
  let dir = TempDir::new("concurrent-shutdown");
  for round in 0..16usize {
    let path = dir.path().join(format!("shutdown-{round}.log"));
    let exp = file_exp(&path, block_cfg().with_queue_capacity(256), RotationPolicy::None, None);
    for i in 0..256usize {
      exp.export(&make_msg((i + 1) as u64, 1_700_000_000_000 + i as u64, "sd", LoggerType::Info, &format!("payload-{round}-{i:03}-0123456789abcdef"))).unwrap();
    }
    scope_barrier(6, |_| {
      exp.shutdown();
      assert_eq!(read_lines(&path).len(), 256);
    });
    exp.shutdown();
    assert_eq!(exp.last_error(), None);
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn file_exporter_concurrent_write_and_shutdown_never_drops_accepted_records() {
  let dir = TempDir::new("write-shutdown-race");
  for (mode_idx, (mode, queue_cap)) in [(BackpressureMode::Lossy, 16usize), (BackpressureMode::Block, 4usize)].into_iter().enumerate() {
    for round in 0..8usize {
      let path = dir.path().join(format!("race-{mode_idx}-{round}.log"));
      let exp = file_exp(&path, ExporterConfig::new().with_timestamps(false).with_queue_capacity(queue_cap).with_backpressure(mode), RotationPolicy::None, None);
      exp.export(&make_msg(1, 1_700_000_000_000, "ws", LoggerType::Info, "seed")).unwrap();
      let (b, accepted) = (Barrier::new(6), Mutex::new(vec!["seed".to_owned()]));
      std::thread::scope(|s| {
        for t in 0..4usize {
          let (exp, b, acc) = (&exp, &b, &accepted);
          s.spawn(move || {
            b.wait();
            let mut local_ok = Vec::new();
            for i in 0..200usize {
              let tag = format!("m{mode_idx}-r{round}-t{t}-i{i:03}");
              match exp.export(&make_msg((t * 200 + i + 2) as u64, 1_700_000_000_001 + i as u64, "ws", LoggerType::Info, &tag)) {
                Ok(()) => local_ok.push(tag),
                Err(e) => assert!(e.contains("worker disconnected") || (mode == BackpressureMode::Lossy && e.contains("queue full; record dropped")), "unexpected error: {e}"),
              }
            }
            acc.lock().unwrap().extend(local_ok);
          });
        }
        for _ in 0..2usize {
          s.spawn(|| {
            b.wait();
            exp.shutdown();
          });
        }
      });
      let mut expected = accepted.into_inner().unwrap();
      expected.sort();
      let mut actual: Vec<String> = read_lines(&path).into_iter().map(|l| l.strip_prefix("[I] ws ").unwrap().to_owned()).collect();
      actual.sort();
      assert_eq!(actual, expected, "silent record loss for {mode:?} round {round}");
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
  let (svc, jexp, obs) = (service_clean(), Arc::new(file_exp(&path, ExporterConfig::new().with_format(OutputFormat::Json), RotationPolicy::None, None)), rec(LoggerLevel::Trace));
  svc.register_exporter(jexp.clone());
  svc.register_exporter(obs.clone());

  let root = svc.logger("encap");
  assert!(root.bindings().is_empty());
  let base = root.child([("metric", LogValue::Float(1.0)), ("ok", LogValue::Bool(true))]);
  assert_eq!((base.bindings().get("metric"), base.bindings().get("ok")), (Some(&LogValue::Float(1.0)), Some(&LogValue::Bool(true))));
  base.info(vec!["clean".into()]);
  jexp.flush();
  assert_eq!(jexp.last_error(), None);

  for (idx, bad_val) in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY].into_iter().enumerate() {
    let bad_child = base.child([("metric", LogValue::Float(bad_val))]);
    assert_eq!(bad_child.bindings().len(), 2);
    bad_child.info(vec!["should-reject".into()]);
    assert_eq!(obs.error_reports(), idx + 1);
    let rep = obs.snapshot().into_iter().rev().find(|m| m.name.as_ref() == "logger" && m.kind == LoggerType::Error).unwrap();
    assert!(rep.args[0].as_str().unwrap().contains("cannot serialize non-finite float to JSON"));

    bad_child.info_fields(vec!["shadowed-overlay-ok".into()], [("metric", LogValue::Float(2.5))]);
    let fixed = bad_child.child([("metric", LogValue::Float(3.5))]);
    assert_eq!(fixed.bindings().get("metric"), Some(&LogValue::Float(3.5)));
    fixed.info(vec!["shadowed-child-ok".into()]);
  }
  jexp.flush();
  jexp.shutdown();

  let raw = std::fs::read_to_string(&path).unwrap();
  assert!(!raw.contains("should-reject") && obs.error_reports() == 3);
  let encap: Vec<serde_json::Value> = raw.lines().map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap()).filter(|v| v["name"] == "encap").collect();
  assert_eq!(encap.len(), 7);
  assert!(encap.iter().all(|v| v["bindings"]["ok"] == serde_json::json!(true)));
}

#[cfg(all(not(target_arch = "wasm32"), feature = "json"))]
#[test]
fn json_synchronous_non_finite_rejection_and_shadowed_parent_acceptance() {
  let dir = TempDir::new("json-sync-reject");
  let path = dir.path().join("sync.jsonl");
  let jexp = file_exp(&path, ExporterConfig::new().with_format(OutputFormat::Json), RotationPolicy::None, None);
  for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
    let mut m1 = make_msg(1, 10, "sync", LoggerType::Info, "arg-bad");
    m1.args.push(LogValue::Float(bad));
    let e1 = jexp.export(&m1).unwrap_err();
    assert!(e1.contains("cannot serialize non-finite float to JSON") && jexp.last_error().as_deref() == Some(e1.as_str()));
    let mut m2 = make_msg(2, 20, "sync", LoggerType::Info, "bind-bad");
    m2.bindings = Bindings::from(BTreeMap::from([("f".into(), LogValue::Float(bad))]));
    assert!(jexp.export(&m2).unwrap_err().contains("cannot serialize non-finite float to JSON"));
  }
  jexp.flush();
  assert_eq!(std::fs::read_to_string(&path).unwrap(), "");

  let (svc, cap) = (service_clean(), rec(LoggerLevel::Trace));
  svc.register_exporter(cap.clone());
  let log = svc.logger("sync:shadow").child([("nan", LogValue::Float(f64::NAN)), ("inf", LogValue::Float(f64::INFINITY)), ("ninf", LogValue::Float(f64::NEG_INFINITY))]);
  log.info_fields(vec!["all-shadowed".into()], [("nan", LogValue::Int(1)), ("inf", LogValue::Int(2)), ("ninf", LogValue::Int(3))]);
  jexp.export_shared(&cap.snapshot()[0]).unwrap();
  jexp.flush();
  jexp.shutdown();
  let lines = read_lines(&path);
  assert_eq!(lines.len(), 1);
  assert_eq!(serde_json::from_str::<serde_json::Value>(&lines[0]).unwrap()["bindings"], serde_json::json!({"inf": 2, "nan": 1, "ninf": 3}));
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn concurrent_sharded_out_of_order_failure_suppression_and_recovery() {
  let ((gated, e_rx, r_tx), obs, svc) = (GatedFailExporter::new("stale-gate", "stale-err", "fresh-err", LoggerLevel::Trace), rec(LoggerLevel::Trace), service_clean());
  svc.register_exporter(gated.clone());
  svc.register_exporter(obs.clone());
  std::thread::scope(|s| {
    let stale_t = s.spawn(|| svc.logger("stale").info(vec!["stale-gate".into()]));
    e_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    scope_barrier(8, |t| {
      let log = svc.logger(format!("ok:{t}"));
      for i in 0..16usize {
        log.info(vec![format!("ok-{t}-{i}").into()]);
      }
    });
    r_tx.send(()).unwrap();
    stale_t.join().unwrap();
  });
  assert_eq!(obs.error_reports(), 1);

  gated.fail.store(true, Ordering::Release);
  scope_barrier(4, |t| {
    let log = svc.logger(format!("fail:{t}"));
    for i in 0..8usize {
      log.info(vec![format!("fail-{t}-{i}").into()]);
    }
  });
  assert_eq!(obs.error_reports(), 2);

  gated.fail.store(false, Ordering::Release);
  std::thread::scope(|s| s.spawn(|| svc.logger("recover").info(vec!["recovered".into()])).join().unwrap());
  gated.fail.store(true, Ordering::Release);
  std::thread::scope(|s| s.spawn(|| svc.logger("after").info(vec!["fail-again".into()])).join().unwrap());
  assert_eq!(obs.error_reports(), 3);
}

#[test]
fn public_format_api_custom_exporter_and_float_guards() {
  let default_opts = FormatOptions::default();
  assert_eq!(
    default_opts,
    FormatOptions {
      format: OutputFormat::Pretty,
      timestamps: false,
      timestamp_format: TimestampFormat::Iso8601,
      ansi: false,
      span_list: true,
      file: false,
      line_number: false,
      thread_ids: false,
      thread_names: false,
      stacktrace_level: LoggerLevel::Off,
      json: cordis_logger::JsonFormatOptions::CORDIS,
    }
  );
  let cfg = ExporterConfig::new().with_format(OutputFormat::Pretty).with_timestamps(true).with_ansi(true);
  assert_eq!(
    FormatOptions::from_config(&cfg),
    FormatOptions {
      format: OutputFormat::Pretty,
      timestamps: true,
      timestamp_format: TimestampFormat::Iso8601,
      ansi: true,
      span_list: true,
      file: false,
      line_number: false,
      thread_ids: false,
      thread_names: false,
      stacktrace_level: LoggerLevel::Off,
      json: cordis_logger::JsonFormatOptions::CORDIS,
    }
  );
  assert_ne!(FormatOptions::from_config(&cfg), default_opts);

  struct CustomExp(ExporterConfig, Mutex<EncodeScratch>, Mutex<Vec<Vec<u8>>>, usize);
  impl CustomExp {
    fn new(cfg: ExporterConfig, max_retain: usize) -> Self {
      Self(cfg, Mutex::new(EncodeScratch::new(128)), Mutex::new(Vec::new()), max_retain)
    }
    fn run(&self, msg: &Message, cfg: &ExporterConfig) -> Result<(), String> {
      let mut sc = self.1.lock().unwrap();
      encode_record_into(FormatOptions::from_config(cfg), msg, &mut sc)?;
      self.2.lock().unwrap().push(sc.as_bytes().to_vec());
      sc.maybe_shrink(self.3);
      Ok(())
    }
    fn take(&self) -> Vec<Vec<u8>> {
      std::mem::take(&mut *self.2.lock().unwrap())
    }
  }
  impl Exporter for CustomExp {
    fn config(&self) -> ExporterConfig {
      self.0.clone()
    }
    fn export(&self, m: &Message) -> Result<(), String> {
      self.run(m, &self.0)
    }
    fn export_with_config(&self, m: &Arc<Message>, cfg: &ExporterConfig) -> Result<(), String> {
      self.run(m, cfg)
    }
  }

  let sample = msg_full(
    7,
    1_700_000_000_042,
    "auth role=admin",
    LoggerType::Warn,
    vec![LogValue::from("line1\r\nforged\x1b[31m\u{202E}rtl"), LogValue::Float(1.25)],
    Bindings::from(BTreeMap::from([("k".into(), LogValue::from("v"))])),
  );

  // 1. Pretty + ANSI + maybe_shrink.
  let pexp = CustomExp::new(ExporterConfig::new().with_default_level(LoggerLevel::Trace.as_u8()).with_format(OutputFormat::Pretty).with_timestamps(true).with_ansi(true), 1024);
  let big = make_msg(8, 1_700_000_000_500, "big", LoggerType::Info, &"X".repeat(8192));
  for m in [&sample, &big, &sample] {
    pexp.export(m).unwrap();
  }
  let frames = pexp.take();
  assert_eq!((frames.len(), &frames[0]), (3, &frames[2]));
  let line = std::str::from_utf8(&frames[0]).unwrap();
  assert!(line.starts_with("\x1b[2m2023-11-14T22:13:20.042Z\x1b[0m \x1b[33m[W]\x1b[0m \"auth role=admin\" ") && line.contains("\\r\\nforged\\x1b[31m\\u{202e}rtl") && line.ends_with(" 1.25 k=v\n"));
  assert_eq!(encode_record(FormatOptions::from_config(&pexp.config()), &sample).unwrap(), frames[0]);
  let plain = String::from_utf8(encode_record(FormatOptions::default(), &sample).unwrap()).unwrap();
  assert!(plain.starts_with("[W] \"auth role=admin\" ") && !plain.contains('\x1b'));

  // 2. Postcard framing via custom exporter + encode_record.
  let svc = service_clean();
  let pc_exp = Arc::new(CustomExp::new(ExporterConfig::new().with_default_level(LoggerLevel::Trace.as_u8()).with_format(OutputFormat::Postcard), 4096));
  svc.register_exporter(pc_exp.clone());
  let child = svc.logger("ext:pc").child([("env", LogValue::from("prod"))]);
  assert_eq!(child.bindings().get("env"), Some(&LogValue::from("prod")));
  child.info(vec![LogValue::from("framed")]);
  let frame = pc_exp.take().pop().unwrap();
  assert_eq!(u32::from_be_bytes(frame[..4].try_into().unwrap()) as usize, frame.len() - 4);
  let decoded = Message::from_postcard(&frame[4..]).unwrap();
  assert_eq!((decoded.name.as_ref(), decoded.bindings.get("env")), ("ext:pc", Some(&LogValue::from("prod"))));
  assert_eq!(encode_record(FormatOptions { format: OutputFormat::Postcard, ..FormatOptions::default() }, &decoded).unwrap(), frame);

  // 3. JSON format + non-finite float guards (or feature-gate error).
  let json_opts = FormatOptions { format: OutputFormat::Json, timestamps: true, ..FormatOptions::default() };
  let mut scratch = EncodeScratch::default();
  #[cfg(feature = "json")]
  {
    let jexp = CustomExp::new(ExporterConfig::new().with_format(OutputFormat::Json), 4096);
    jexp.export(&sample).unwrap();
    let jf = jexp.take().pop().unwrap();
    let raw = std::str::from_utf8(&jf).unwrap();
    assert!(raw.ends_with('\n') && !raw.contains('\u{202E}') && raw.contains("\\u202e") && !raw.contains("\\u{"));
    let parsed: serde_json::Value = serde_json::from_str(raw.trim()).unwrap();
    assert_eq!((&parsed["args"], &parsed["bindings"]), (&serde_json::json!(["line1\r\nforged\x1b[31m\u{202E}rtl", 1.25]), &serde_json::json!({"k": "v"})));
    assert_eq!(encode_record(json_opts, &sample).unwrap(), jf);

    encode_record_into(FormatOptions::default(), &sample, &mut scratch).unwrap();
    for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
      let mut bad_arg = sample.clone();
      bad_arg.args.push(LogValue::Float(bad));
      assert!(encode_record_into(json_opts, &bad_arg, &mut scratch).unwrap_err().contains("cannot serialize non-finite float to JSON") && scratch.as_bytes().is_empty());
      assert!(encode_record(json_opts, &bad_arg).unwrap_err().contains("cannot serialize non-finite float to JSON"));
      let mut bad_bind = sample.clone();
      bad_bind.bindings = Bindings::from_parent(Arc::new(BTreeMap::from([("bad".into(), LogValue::Float(bad))])));
      assert!(encode_record(json_opts, &bad_bind).unwrap_err().contains("cannot serialize non-finite float to JSON"));
    }
  }
  #[cfg(not(feature = "json"))]
  {
    encode_record_into(FormatOptions::default(), &sample, &mut scratch).unwrap();
    assert!(encode_record_into(json_opts, &sample, &mut scratch).unwrap_err().contains("requires the `json` feature") && scratch.as_bytes().is_empty());
    assert!(encode_record(json_opts, &sample).unwrap_err().contains("requires the `json` feature"));
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn file_exporter_hourly_minutely_and_mixed_cadence_pruning() {
  const HOUR_MS: u64 = 3_600_000;
  const MIN_MS: u64 = 60_000;

  let dir = TempDir::new("cadence-rot");
  for policy in [RotationPolicy::HourlyOrSize(0), RotationPolicy::MinutelyOrSize(0)] {
    assert_eq!(FileExporter::new(FileExporterConfig::new(dir.path().join("z.log")).with_rotation(policy)).err().unwrap().kind(), std::io::ErrorKind::InvalidInput);
  }

  // 1. Hourly + sequence jump past existing archives.
  let h_dir = TempDir::new("file-hourly");
  let h_path = h_dir.path().join("h.log");
  std::fs::write(h_dir.path().join("h.log.1970-01-01-01.000001"), "pre-1\n").unwrap();
  std::fs::write(h_dir.path().join("h.log.1970-01-01-01.000004"), "pre-4\n").unwrap();
  {
    let exp = file_exp(&h_path, ExporterConfig::default(), RotationPolicy::Hourly, None);
    exp.export(&make_msg(1, HOUR_MS + 10, "h", LoggerType::Info, "hour1-a")).unwrap();
    exp.export(&make_msg(2, HOUR_MS + 20, "h", LoggerType::Info, "hour1-b")).unwrap();
    exp.flush();
    assert_eq!(list_rotated(h_dir.path(), "h.log."), vec!["h.log.1970-01-01-01.000001", "h.log.1970-01-01-01.000004"]);
    exp.export(&make_msg(3, 2 * HOUR_MS + 10, "h", LoggerType::Info, "hour2")).unwrap();
    exp.export(&make_msg(4, 3 * HOUR_MS + 10, "h", LoggerType::Info, "hour3")).unwrap();
    exp.flush();
  }
  assert_eq!(list_rotated(h_dir.path(), "h.log."), vec!["h.log.1970-01-01-01.000001", "h.log.1970-01-01-01.000004", "h.log.1970-01-01-01.000005", "h.log.1970-01-01-02.000001"]);
  let h1 = std::fs::read_to_string(h_dir.path().join("h.log.1970-01-01-01.000005")).unwrap();
  assert!(h1.contains("hour1-a") && h1.contains("hour1-b") && std::fs::read_to_string(&h_path).unwrap().contains("hour3"));

  // 2. HourlyOrSize, Minutely, MinutelyOrSize.
  for (tag, rot, msgs, expected_rot, active_needle) in [
    (
      "hs",
      RotationPolicy::HourlyOrSize(80),
      vec![(5 * HOUR_MS + 1, "A".repeat(50)), (5 * HOUR_MS + 2, "B".repeat(50)), (6 * HOUR_MS + 1, "hour6".into())],
      vec!["hs.log.1970-01-01-05.000001", "hs.log.1970-01-01-05.000002"],
      "hour6",
    ),
    (
      "m",
      RotationPolicy::Minutely,
      vec![(59 * MIN_MS + 100, "min59-a".into()), (59 * MIN_MS + 200, "min59-b".into()), (60 * MIN_MS + 100, "h1-m00".into()), (61 * MIN_MS + 100, "h1-m01".into())],
      vec!["m.log.1970-01-01-00-59.000001", "m.log.1970-01-01-01-00.000001"],
      "h1-m01",
    ),
    (
      "ms",
      RotationPolicy::MinutelyOrSize(80),
      vec![(10 * MIN_MS + 1, "X".repeat(50)), (10 * MIN_MS + 2, "Y".repeat(50)), (11 * MIN_MS + 1, "min11".into())],
      vec!["ms.log.1970-01-01-00-10.000001", "ms.log.1970-01-01-00-10.000002"],
      "min11",
    ),
  ] {
    let sub = TempDir::new(&format!("file-{tag}"));
    let p = sub.path().join(format!("{tag}.log"));
    {
      let exp = file_exp(&p, ExporterConfig::default(), rot, None);
      for (i, (ts, text)) in msgs.iter().enumerate() {
        exp.export(&make_msg((i + 1) as u64, *ts, tag, LoggerType::Info, text)).unwrap();
      }
      exp.flush();
    }
    assert_eq!(list_rotated(sub.path(), &format!("{tag}.log.")), expected_rot);
    assert!(std::fs::read_to_string(&p).unwrap().contains(active_needle));
  }

  // 3. Mixed-cadence chronological pruning with max_files=Some(3) skips symlinks.
  let mix_dir = TempDir::new("file-mixed-cadence");
  let mix_path = mix_dir.path().join("mix.log");
  let unrelated = mix_dir.path().join("notes.txt");
  std::fs::write(&unrelated, "keep\n").unwrap();
  for name in ["mix.log.1970-01-01.000001", "mix.log.1970-01-01-02.000001", "mix.log.1970-01-01-02-30.000001", "mix.log.1970-01-01-03.000001"] {
    std::fs::write(mix_dir.path().join(name), "old\n").unwrap();
  }
  #[cfg(unix)]
  let sym_archive = {
    let target = mix_dir.path().join("victim.txt");
    std::fs::write(&target, "untouched\n").unwrap();
    let sym = mix_dir.path().join("mix.log.1970-01-01-00.000001");
    symlink(&target, &sym).unwrap();
    sym
  };
  {
    let exp = file_exp(&mix_path, ExporterConfig::default(), RotationPolicy::Minutely, Some(3));
    exp.export(&make_msg(1, 3 * HOUR_MS + 15 * MIN_MS + 1, "mix", LoggerType::Info, "m315")).unwrap();
    exp.export(&make_msg(2, 3 * HOUR_MS + 16 * MIN_MS + 1, "mix", LoggerType::Info, "m316")).unwrap();
    exp.flush();
    assert_eq!(exp.last_error(), None);
  }
  let mut remaining = list_rotated(mix_dir.path(), "mix.log.");
  #[cfg(unix)]
  {
    assert!(sym_archive.symlink_metadata().unwrap().file_type().is_symlink());
    remaining.retain(|n| n != "mix.log.1970-01-01-00.000001");
  }
  assert_eq!(remaining, vec!["mix.log.1970-01-01-02-30.000001", "mix.log.1970-01-01-03-15.000001", "mix.log.1970-01-01-03.000001"]);
  assert_eq!(std::fs::read_to_string(&unrelated).unwrap(), "keep\n");
  assert!(std::fs::read_to_string(&mix_path).unwrap().contains("m316"));
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn coalesced_batch_encode_errors_preserve_prior_records_and_error_slot() {
  let dir = TempDir::new("coalesced-err");
  #[cfg(feature = "json")]
  {
    let json_path = dir.path().join("coalesced.jsonl");
    let jexp = file_exp(&json_path, block_cfg().with_format(OutputFormat::Json).with_queue_capacity(64), RotationPolicy::None, None);
    for i in 1..=5u64 {
      jexp.export(&make_msg(i, 1_700_000_000_000 + i, "batch", LoggerType::Info, &format!("valid-{i}"))).unwrap();
    }
    for (sn, val) in [(6u64, f64::NAN), (7, f64::INFINITY)] {
      let mut bad = make_msg(sn, 1_700_000_000_000 + sn, "batch", LoggerType::Info, "bad");
      bad.args.push(LogValue::Float(val));
      let err = jexp.export(&bad).unwrap_err();
      assert!(err.contains("non-finite"));
      jexp.flush();
      assert_eq!(jexp.last_error().as_deref(), Some(err.as_str()));
    }
    let lines: Vec<serde_json::Value> = read_lines(&json_path).iter().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert_eq!(lines.len(), 5);
    for (idx, line) in lines.iter().enumerate() {
      assert_eq!(line["args"], serde_json::json!([format!("valid-{}", idx + 1)]));
    }

    let cexp = ConsoleExporter::with_config(block_cfg().with_format(OutputFormat::Json).with_queue_capacity(64));
    cexp.export(&make_msg(1, 1, "cb", LoggerType::Info, "console-valid")).unwrap();
    let mut bad = make_msg(2, 2, "cb", LoggerType::Info, "bad");
    bad.args.push(LogValue::Float(f64::NAN));
    let cerr = cexp.export(&bad).unwrap_err();
    cexp.flush();
    assert!(cerr.contains("non-finite") && cexp.last_error().as_deref() == Some(cerr.as_str()));
  }

  let pc_path = dir.path().join("coalesced.bin");
  let pexp = file_exp(&pc_path, block_cfg().with_format(OutputFormat::Postcard).with_queue_capacity(64), RotationPolicy::None, None);
  let expected: Vec<Message> = (1..=6u64).map(|i| make_msg(i, 1_700_000_000_000 + i, "pc-batch", LoggerType::Info, &format!("frame-{i}"))).collect();
  for m in &expected {
    pexp.export(m).unwrap();
  }
  let mut bad_json = make_msg(99, 1_700_000_000_099, "pc-batch", LoggerType::Info, "bad-interleaved");
  bad_json.args.push(LogValue::Float(f64::NAN));
  let inter_err = pexp.export_with_config(&Arc::new(bad_json), &ExporterConfig::new().with_format(OutputFormat::Json)).unwrap_err();
  pexp.flush();
  assert_eq!(pexp.last_error().as_deref(), Some(inter_err.as_str()));
  assert_eq!(decode_postcard_frames(&std::fs::read(&pc_path).unwrap()), expected);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn msg_pool_recycles_arc_message_for_async_file_and_console_exporters() {
  let verify = |exp: Arc<dyn Exporter>, label: &str| {
    let (svc, obs) = (service_clean(), PtrObserver::new());
    svc.register_exporter(exp);
    svc.register_exporter(obs.clone());
    let log = svc.logger("pool:test");
    for i in 0..16u64 {
      log.info(vec![LogValue::from("steady-state"), LogValue::Uint(i)]);
    }
    svc.flush();
    let recs = obs.records();
    assert!(recs.len() == 16 && recs.iter().all(|&(_, c)| c == 1) && recs.windows(2).all(|w| w[0].0 == w[1].0), "{label}: {recs:?}");
  };

  let _ = run_child("msg_pool_recycles_arc_message_for_async_file_and_console_exporters", "CORDIS_TEST_MSG_POOL_CONSOLE_CHILD", || {
    for (name, fmt) in [("pretty", OutputFormat::Pretty), ("postcard", OutputFormat::Postcard)] {
      let base = block_cfg().with_format(fmt).with_default_level(LoggerLevel::Trace.as_u8());
      verify(Arc::new(ConsoleExporter::with_config(base.clone())), &format!("shared-{name}"));
      verify(Arc::new(ConsoleExporter::with_config(base.with_queue_capacity(64))), &format!("dedicated-{name}"));
    }
  });
  let dir = TempDir::new("msg-pool-recycle");
  for (name, fmt) in [("pretty", OutputFormat::Pretty), ("postcard", OutputFormat::Postcard)] {
    let cfg = block_cfg().with_format(fmt).with_default_level(LoggerLevel::Trace.as_u8());
    verify(Arc::new(file_exp(&dir.path().join(format!("pool-{name}.log")), cfg, RotationPolicy::None, None)), &format!("file-{name}"));
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn shared_console_worker_coalesces_without_crossing_stdout_stderr_or_error_slots() {
  let output = run_child("shared_console_worker_coalesces_without_crossing_stdout_stderr_or_error_slots", "CORDIS_TEST_SHARED_CONSOLE_COALESCE_CHILD", || {
    println!();
    let exp = ConsoleExporter::with_config(block_cfg().with_default_level(LoggerLevel::Trace.as_u8()));
    let mut seq = 0u64;
    for &(kind, count) in &[(LoggerType::Info, 4), (LoggerType::Warn, 3), (LoggerType::Debug, 5), (LoggerType::Error, 2), (LoggerType::Info, 1), (LoggerType::Error, 1)] {
      for _ in 0..count {
        seq += 1;
        exp.export(&make_msg(seq, seq, "coal", kind, &format!("rec-{seq:02}"))).unwrap();
      }
    }
    exp.flush();
    assert_eq!((exp.dropped_count(), exp.last_error()), (0, None));

    let (exp_a, exp_b) = (ConsoleExporter::with_config(block_cfg().with_format(OutputFormat::Postcard)), ConsoleExporter::with_config(block_cfg()));
    exp_b.export(&make_msg(100, 100, "iso", LoggerType::Info, "b-before")).unwrap();
    let bad_a = make_msg(101, 101, "iso", LoggerType::Info, &"X".repeat(DEFAULT_MAX_ENCODED_BYTES + 64));
    let err_a = exp_a.export(&bad_a).unwrap_err();
    exp_b.export(&make_msg(102, 102, "iso", LoggerType::Info, "b-after")).unwrap();
    exp_a.flush();
    exp_b.flush();
    assert_eq!((exp_a.last_error().as_deref(), exp_b.last_error()), (Some(err_a.as_str()), None));
  });
  fn filt(b: &[u8]) -> Vec<&str> {
    std::str::from_utf8(b).unwrap().lines().filter(|l| l.contains(" coal ") || l.contains(" iso ")).collect()
  }
  assert_eq!(
    filt(&output.stdout),
    vec![
      "[I] coal rec-01", "[I] coal rec-02", "[I] coal rec-03", "[I] coal rec-04", "[D] coal rec-08", "[D] coal rec-09", "[D] coal rec-10", "[D] coal rec-11", "[D] coal rec-12", "[I] coal rec-15",
      "[I] iso b-before", "[I] iso b-after",
    ]
  );
  assert_eq!(filt(&output.stderr), vec!["[W] coal rec-05", "[W] coal rec-06", "[W] coal rec-07", "[E] coal rec-13", "[E] coal rec-14", "[E] coal rec-16"]);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn rotation_policy_none_output_parity_and_postcard_frame_parity() {
  let dir = TempDir::new("parity-none-postcard");
  let base_ts = DAY_MS + 10_000;
  let parent = Arc::new(BTreeMap::from([("env".into(), LogValue::from("prod")), ("shared".into(), LogValue::Int(-7))]));
  let messages = vec![
    msg_full(
      1,
      base_ts,
      "svc:api",
      LoggerType::Info,
      vec![LogValue::from("hello world"), LogValue::Int(-42), LogValue::Uint(99), LogValue::Float(3.5), LogValue::Bool(true), LogValue::Null],
      Bindings::from_parent(Arc::clone(&parent)),
    ),
    msg_full(
      2,
      base_ts + 5,
      "auth role=admin",
      LoggerType::Warn,
      vec![LogValue::from("line1\r\n[E] esc\x1b[31m café 日本語"), LogValue::from("")],
      Bindings::from(BTreeMap::from([("k=1".into(), LogValue::from("v\"2")), ("plain".into(), LogValue::Bool(false))])),
    ),
    msg_full(3, base_ts + 10, "empty", LoggerType::Debug, Vec::new(), Bindings::default()),
    make_msg(4, base_ts + 15, "bulk", LoggerType::Error, &"Z".repeat(8192)),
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
fn queue_max_bytes_lossy_and_block_enforcement_and_oversized_records() {
  let dir = TempDir::new("byte-cap");
  let lossy_path = dir.path().join("lossy.log");
  let exp = file_exp(&lossy_path, lossy_cfg(4_096, 1_024), RotationPolicy::None, None);
  exp.export(&make_msg(0, 1_700_000_000_000, "b", LoggerType::Info, "warmup")).unwrap();
  exp.flush();

  for (sn, len) in [(1u64, 1_500usize), (2, 6_000)] {
    assert_eq!(exp.export(&make_msg(sn, sn, "b", LoggerType::Info, &"O".repeat(len))), Err("file exporter queue full; record dropped".into()));
  }
  assert_eq!(exp.dropped_count(), 2);

  let payload = "B".repeat(300);
  let (oks, errs) = run_lossy_burst(&exp, 8, 32, 32, &payload, "b", "file exporter queue full; record dropped");
  exp.flush();
  exp.shutdown();
  assert!(errs > 0, "expected byte-cap burst drops");
  assert_eq!(exp.dropped_count(), errs + 2);
  assert_eq!(read_lines(&lossy_path).len() as u64, oks + 1);

  let cexp = ConsoleExporter::with_config(ExporterConfig::new().with_timestamps(false).with_queue_max_bytes(1_024).with_backpressure(BackpressureMode::Lossy));
  cexp.export(&make_msg(0, 1, "cb", LoggerType::Info, "warmup")).unwrap();
  cexp.flush();
  assert_eq!(cexp.export(&make_msg(1, 2, "cb", LoggerType::Info, &"L".repeat(6_000))), Err("console exporter queue full; record dropped".into()));
  let (_, cerrs) = run_lossy_burst(&cexp, 8, 32, 32, &payload, "cb", "console exporter queue full; record dropped");
  cexp.flush();
  assert!(cerrs > 0);
  assert_eq!(cexp.dropped_count(), cerrs + 1);

  let block_path = dir.path().join("block.log");
  let bexp = Arc::new(file_exp(&block_path, block_cfg().with_queue_capacity(4_096).with_queue_max_bytes(512), RotationPolicy::None, None));
  let (done_tx, done_rx) = mpsc::sync_channel(1);
  let bexp_run = Arc::clone(&bexp);
  let runner = std::thread::spawn(move || {
    let (big, med) = ("M".repeat(6_000), "N".repeat(200));
    scope_barrier(4, |t| {
      for i in 0..40usize {
        let text = match i % 4 {
          0 => format!("t{t}-i{i:02}-{big}"),
          1 => format!("t{t}-i{i:02}-{med}"),
          _ => format!("t{t}-i{i:02}-small"),
        };
        let res = bexp_run.export(&make_msg((t * 40 + i + 1) as u64, 1_700_000_000_000 + i as u64, "blk", LoggerType::Info, &text));
        if i % 4 == 0 {
          assert_eq!(res, Err("file exporter queue full; record dropped".into()));
        } else {
          res.unwrap();
        }
      }
    });
    bexp_run.flush();
    bexp_run.shutdown();
    let _ = done_tx.send(());
  });
  done_rx.recv_timeout(Duration::from_secs(10)).expect("Block mode with oversized records must not deadlock");
  runner.join().unwrap();
  assert_eq!((bexp.dropped_count(), read_lines(&block_path).len()), (40, 120));
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn lossy_queue_full_skips_encoding_across_json_pretty_and_postcard() {
  let dir = TempDir::new("skip-encode");
  let json_cfg = ExporterConfig::new().with_format(OutputFormat::Json);
  let mut bad_json_msg = make_msg(999, 1_700_000_000_999, "skip", LoggerType::Info, "bad-json");
  bad_json_msg.args.push(LogValue::Float(f64::NAN));
  let bad_json_arc = Arc::new(bad_json_msg);

  for (label, cfg) in [("full-by-records", lossy_cfg(1, DEFAULT_QUEUE_MAX_BYTES)), ("full-by-bytes", lossy_cfg(4_096, 256))] {
    let exp = file_exp(&dir.path().join(format!("json-{label}.log")), cfg, RotationPolicy::None, None);
    exp.export(&make_msg(0, 1, "skip", LoggerType::Info, "warmup")).unwrap();
    exp.flush();
    let (b, skipped, filler_payload) = (Barrier::new(7), AtomicBool::new(false), "F".repeat(246));
    std::thread::scope(|s| {
      for t in 0..6usize {
        let (exp, b, skipped, payload) = (&exp, &b, &skipped, &filler_payload);
        s.spawn(move || {
          for wave in 0..64usize {
            b.wait();
            if skipped.load(Ordering::Acquire) {
              break;
            }
            b.wait();
            for i in 0..48usize {
              let sn = ((wave * 6 + t) * 48 + i + 1) as u64;
              let _ = exp.export(&make_msg(sn, sn, "fill", LoggerType::Info, payload));
            }
          }
        });
      }
      s.spawn(|| {
        for _ in 0..64usize {
          b.wait();
          if skipped.load(Ordering::Acquire) {
            break;
          }
          b.wait();
          for _ in 0..48usize {
            if exp.export_with_config(&bad_json_arc, &json_cfg) == Err("file exporter queue full; record dropped".into()) {
              skipped.store(true, Ordering::Release);
              break;
            }
          }
        }
      });
    });
    exp.flush();
    exp.shutdown();
    assert!(skipped.load(Ordering::Acquire) && exp.dropped_count() > 0, "{label}: expected skip-encode drop");
  }

  for (fmt_name, fmt) in [("pretty", OutputFormat::Pretty), ("postcard", OutputFormat::Postcard)] {
    for (cap_name, qcap, qbytes) in [("records", 1usize, DEFAULT_QUEUE_MAX_BYTES), ("bytes", 4_096usize, 512usize)] {
      let path = dir.path().join(format!("{fmt_name}-{cap_name}.out"));
      let exp = file_exp(&path, lossy_cfg(qcap, qbytes).with_format(fmt), RotationPolicy::None, None);
      exp.export(&make_msg(0, 1, "fmt", LoggerType::Info, "warmup")).unwrap();
      exp.flush();
      let (oks, errs) = run_lossy_burst(&exp, 6, 32, 32, &"P".repeat(256), "fmt", "file exporter queue full; record dropped");
      exp.flush();
      exp.shutdown();
      assert!(errs > 0 && exp.dropped_count() == errs);
      let raw = std::fs::read(&path).unwrap();
      let written = if fmt == OutputFormat::Postcard { decode_postcard_frames(&raw).len() as u64 } else { std::str::from_utf8(&raw).unwrap().lines().count() as u64 };
      assert_eq!(written, oks + 1);
    }
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn mixed_small_and_large_records_preserve_file_rotation_and_console_ordering() {
  let big_pad = "Z".repeat(5 * 1024);
  let output = run_child("mixed_small_and_large_records_preserve_file_rotation_and_console_ordering", "CORDIS_TEST_MIXED_SIZE_CONSOLE_ORDER_CHILD", || {
    println!();
    let seq = [
      (LoggerType::Info, false),
      (LoggerType::Info, true),
      (LoggerType::Warn, false),
      (LoggerType::Error, true),
      (LoggerType::Debug, false),
      (LoggerType::Info, true),
      (LoggerType::Warn, true),
      (LoggerType::Error, false),
    ];
    for (tag, cfg) in [("shared", block_cfg()), ("dedicated", block_cfg().with_queue_max_bytes(8 * 1024))] {
      let exp = ConsoleExporter::with_config(cfg);
      for (idx, &(kind, is_large)) in seq.iter().enumerate() {
        let body = if is_large { format!("{tag}-rec-{idx:02}-L-{big_pad}") } else { format!("{tag}-rec-{idx:02}-S") };
        exp.export(&make_msg((idx + 1) as u64, (idx + 1) as u64, "mix", kind, &body)).unwrap();
      }
      exp.flush();
      assert_eq!((exp.dropped_count(), exp.last_error()), (0, None));
    }
  });

  // 1. Size rotation with mixed small/large records.
  let dir = TempDir::new("mixed-rot");
  let size_path = dir.path().join("size.log");
  {
    let exp = file_exp(&size_path, block_cfg().with_queue_max_bytes(8 * 1024), RotationPolicy::Size(1_024), None);
    for i in 0..12u64 {
      let body = if i % 3 == 1 { format!("sz-{i:02}-L-{big_pad}") } else { format!("sz-{i:02}-S") };
      exp.export(&make_msg(i + 1, DAY_MS + i, "rot", LoggerType::Info, &body)).unwrap();
    }
    exp.flush();
    assert_eq!((exp.dropped_count(), exp.last_error()), (0, None));
  }
  assert!(!list_rotated(dir.path(), "size.log.").is_empty());
  let collected = all_log_lines(dir.path(), &size_path, "size.log.");
  assert_eq!(collected.len(), 12);
  for (i, line) in collected.iter().enumerate() {
    let pfx = if i % 3 == 1 { format!("[I] rot sz-{i:02}-L-") } else { format!("[I] rot sz-{i:02}-S") };
    assert!(line.starts_with(&pfx) && (i % 3 != 1 || line.ends_with(&big_pad)));
  }

  // 2. Daily rotation with mixed small/large records.
  let daily_dir = TempDir::new("mixed-daily");
  let daily_path = daily_dir.path().join("daily.log");
  {
    let exp = file_exp(&daily_path, block_cfg().with_queue_max_bytes(8 * 1024), RotationPolicy::Daily, None);
    for (sn, ts, body) in [
      (1, DAY_MS + 1, "d1-small-1".to_owned()),
      (2, DAY_MS + 2, format!("d1-large-{big_pad}")),
      (3, DAY_MS + 3, "d1-small-2".to_owned()),
      (4, 2 * DAY_MS + 1, format!("d2-large-{big_pad}")),
      (5, 2 * DAY_MS + 2, "d2-small-1".to_owned()),
    ] {
      exp.export(&make_msg(sn, ts, "day", LoggerType::Info, &body)).unwrap();
    }
    exp.flush();
    assert_eq!(exp.dropped_count(), 0);
  }
  let d_archives = list_rotated(daily_dir.path(), "daily.log.");
  assert_eq!(d_archives, vec!["daily.log.1970-01-02.000001"]);
  assert_eq!(read_lines(&daily_dir.path().join(&d_archives[0])), vec!["[I] day d1-small-1".to_owned(), format!("[I] day d1-large-{big_pad}"), "[I] day d1-small-2".to_owned()]);
  assert_eq!(read_lines(&daily_path), vec![format!("[I] day d2-large-{big_pad}"), "[I] day d2-small-1".to_owned()]);

  // 3. Console stdout/stderr ordering.
  let expected_out: Vec<String> = ["shared", "dedicated"]
    .into_iter()
    .flat_map(|t| [format!("[I] mix {t}-rec-00-S"), format!("[I] mix {t}-rec-01-L-{big_pad}"), format!("[D] mix {t}-rec-04-S"), format!("[I] mix {t}-rec-05-L-{big_pad}")])
    .collect();
  let expected_err: Vec<String> = ["shared", "dedicated"]
    .into_iter()
    .flat_map(|t| [format!("[W] mix {t}-rec-02-S"), format!("[E] mix {t}-rec-03-L-{big_pad}"), format!("[W] mix {t}-rec-06-L-{big_pad}"), format!("[E] mix {t}-rec-07-S")])
    .collect();
  assert_eq!(lines_matching(&output.stdout, " mix "), expected_out.iter().map(String::as_str).collect::<Vec<_>>());
  assert_eq!(lines_matching(&output.stderr, " mix "), expected_err.iter().map(String::as_str).collect::<Vec<_>>());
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

  // Also verify via LoggerService + ExporterConfig::levels (PrefixMap > 16 entries).
  let mut levels = LogLevelFilter::default();
  levels.set_default_level(Some(LoggerLevel::Warn.as_u8()));
  levels.set_target("", LoggerLevel::Trace.as_u8());
  for i in 0..24usize {
    levels.set_target(format!("svc{i:02}"), LoggerLevel::Debug.as_u8());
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
  let svc = service_clean();
  let (flaky, obs) = (rec(LoggerLevel::Trace), rec(LoggerLevel::Trace));
  svc.register_exporter(flaky.clone());
  svc.register_exporter(obs.clone());
  let b = Barrier::new(41);
  std::thread::scope(|s| {
    for t in 0..40usize {
      let (svc, b) = (&svc, &b);
      s.spawn(move || {
        let log = svc.logger(format!("shard:{t}"));
        for round in 0..8usize {
          b.wait();
          for i in 0..16usize {
            log.info(vec![format!("r{round}-t{t}-i{i}").into()]);
          }
          b.wait();
        }
      });
    }
    for round in 0..8usize {
      flaky.fail.store(true, Ordering::Release);
      svc.logger("probe").info(vec![format!("fail-{round}").into()]);
      assert_eq!(obs.error_reports(), round + 1);
      flaky.fail.store(false, Ordering::Release);
      b.wait();
      b.wait();
    }
  });
  flaky.fail.store(true, Ordering::Release);
  svc.logger("probe").info(vec!["fail-final".into()]);
  assert_eq!(obs.error_reports(), 9);
}

#[cfg(not(target_arch = "wasm32"))]
fn run_subprocess_with_timeout(cmd: &mut Command, timeout: Duration) -> std::process::Output {
  let child = cmd.stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped()).spawn().unwrap();
  let (tx, rx) = mpsc::sync_channel(1);
  let waiter = std::thread::spawn(move || _ = tx.send(child.wait_with_output()));
  let res = rx.recv_timeout(timeout).unwrap_or_else(|_| panic!("subprocess timed out after {timeout:?}"));
  waiter.join().unwrap();
  res.unwrap()
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn shared_console_exporter_flushes_on_drop_without_explicit_flush_in_subprocess() {
  let output = run_child("shared_console_exporter_flushes_on_drop_without_explicit_flush_in_subprocess", "CORDIS_TEST_SHARED_CONSOLE_DROP_FLUSH_CHILD", || {
    println!();
    {
      let exp = ConsoleExporter::with_config(ExporterConfig::new().with_timestamps(false).with_default_level(LoggerLevel::Trace.as_u8()));
      for i in 0..24usize {
        exp.export(&make_msg((i * 2 + 1) as u64, 1_700_000_000_000 + i as u64, "shdrop", LoggerType::Info, &format!("shared-out-{i:02}"))).unwrap();
        exp.export(&make_msg((i * 2 + 2) as u64, 1_700_000_000_000 + i as u64, "shdrop", if i % 2 == 0 { LoggerType::Warn } else { LoggerType::Error }, &format!("shared-err-{i:02}"))).unwrap();
      }
      assert_eq!(exp.dropped_count(), 0);
    }
    {
      let svc = LoggerService::new();
      svc.refresh_env_log_filter_from(|_| None);
      let log = svc.logger("shsvc");
      log.info(vec!["svc-final-info".into()]);
      log.warn(vec!["svc-final-warn".into()]);
      log.error(vec!["svc-final-error".into()]);
    }
  });
  let (stdout, stderr) = (String::from_utf8(output.stdout).unwrap(), String::from_utf8(output.stderr).unwrap());
  for i in 0..24usize {
    assert!(stdout.lines().any(|l| l == format!("[I] shdrop shared-out-{i:02}")));
    assert!(stderr.lines().any(|l| l == format!("[{}] shdrop shared-err-{i:02}", if i % 2 == 0 { "W" } else { "E" })));
  }
  assert!(stdout.lines().any(|l| l.ends_with("[I] shsvc svc-final-info")));
  assert!(stderr.lines().any(|l| l.ends_with("[W] shsvc svc-final-warn")) && stderr.lines().any(|l| l.ends_with("[E] shsvc svc-final-error")));
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn shared_console_exporter_full_queue_drop_flushes_without_deadlock_in_subprocess() {
  const COUNTS_ENV: &str = "CORDIS_TEST_SHARED_CONSOLE_SAT_COUNTS";
  let dir = TempDir::new("shared-console-sat");
  let counts_path = dir.path().join("counts.txt");
  let output = run_child_env(
    "shared_console_exporter_full_queue_drop_flushes_without_deadlock_in_subprocess",
    "CORDIS_TEST_SHARED_CONSOLE_SAT_DROP_CHILD",
    &[(COUNTS_ENV, counts_path.as_os_str())],
    Duration::from_secs(20),
    || {
      println!();
      let (out_c, err_c, drop_c) = (AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0));
      {
        let exp = ConsoleExporter::with_config(ExporterConfig::new().with_timestamps(false));
        let pad = "S".repeat(512);
        scope_barrier(8, |t| {
          for i in 0..768usize {
            let (sn, is_err) = ((t * 768 + i + 1) as u64, i % 4 == 0);
            match exp.export(&make_msg(sn, sn, "shsat", if is_err { LoggerType::Error } else { LoggerType::Info }, &format!("t{t}-i{i:04}-{pad}"))) {
              Ok(()) => _ = (if is_err { &err_c } else { &out_c }).fetch_add(1, Ordering::Relaxed),
              Err(e) => {
                assert_eq!(e, "console exporter queue full; record dropped");
                drop_c.fetch_add(1, Ordering::Relaxed);
              }
            }
          }
        });
        assert_eq!(exp.dropped_count(), drop_c.load(Ordering::Acquire));
      }
      std::fs::write(std::env::var_os(COUNTS_ENV).unwrap(), format!("{}\n{}\n", out_c.load(Ordering::Acquire), err_c.load(Ordering::Acquire))).unwrap();
    },
  );
  let (expected_out, expected_err) = parse_two_usize(&counts_path);
  assert!(expected_out > 0 && expected_err > 0);
  assert_eq!(std::str::from_utf8(&output.stdout).unwrap().lines().filter(|l| l.starts_with("[I] shsat ")).count(), expected_out);
  assert_eq!(std::str::from_utf8(&output.stderr).unwrap().lines().filter(|l| l.starts_with("[E] shsat ")).count(), expected_err);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn dropping_one_shared_console_exporter_flushes_while_sibling_continues_logging() {
  let output = run_child("dropping_one_shared_console_exporter_flushes_while_sibling_continues_logging", "CORDIS_TEST_SHARED_CONSOLE_SIBLING_CHILD", || {
    println!();
    let (exp_a, exp_b) = (ConsoleExporter::shared_with_config(ExporterConfig::new().with_timestamps(false)), ConsoleExporter::shared_with_config(ExporterConfig::new().with_timestamps(false)));
    exp_a.export(&make_msg(1, 1, "sib", LoggerType::Info, "a-out-1")).unwrap();
    exp_a.export(&make_msg(2, 2, "sib", LoggerType::Error, "a-err-1")).unwrap();
    exp_b.export(&make_msg(3, 3, "sib", LoggerType::Info, "b-out-before")).unwrap();
    exp_b.export(&make_msg(4, 4, "sib", LoggerType::Warn, "b-err-before")).unwrap();
    drop(exp_a);
    exp_b.export(&make_msg(5, 5, "sib", LoggerType::Info, "b-out-after")).unwrap();
    exp_b.export(&make_msg(6, 6, "sib", LoggerType::Warn, "b-err-after")).unwrap();
    exp_b.flush();
    assert_eq!((exp_b.dropped_count(), exp_b.last_error()), (0, None));
    let exp_c = ConsoleExporter::shared_with_config(ExporterConfig::new().with_timestamps(false));
    exp_c.export(&make_msg(7, 7, "sib", LoggerType::Info, "c-out-after")).unwrap();
    exp_c.export(&make_msg(8, 8, "sib", LoggerType::Error, "c-err-after")).unwrap();
    assert_eq!((exp_c.dropped_count(), exp_c.last_error()), (0, None));
    drop((exp_b, exp_c));
  });
  assert_eq!(lines_matching(&output.stdout, " sib "), vec!["[I] sib a-out-1", "[I] sib b-out-before", "[I] sib b-out-after", "[I] sib c-out-after"]);
  assert_eq!(lines_matching(&output.stderr, " sib "), vec!["[E] sib a-err-1", "[W] sib b-err-before", "[W] sib b-err-after", "[E] sib c-err-after"]);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn unused_default_console_exporter_drops_and_shuts_down_without_spawning_worker() {
  let _ = run_child("unused_default_console_exporter_drops_and_shuts_down_without_spawning_worker", "CORDIS_TEST_UNUSED_DEFAULT_CONSOLE_CHILD", || {
    #[cfg(target_os = "linux")]
    let has_w = || has_worker_thread(|n| n == "cordis-console" || n == "cordis-console-0" || n == "cordis-console-");
    #[cfg(target_os = "linux")]
    assert!(!has_w());

    let (exp, svc) = (ConsoleExporter::new(), LoggerService::new());
    assert_eq!((exp.dropped_count(), exp.last_error()), (0, None));
    exp.flush();
    svc.flush();
    #[cfg(target_os = "linux")]
    assert!(!has_w());
    drop((exp, svc));
    #[cfg(target_os = "linux")]
    assert!(!has_w());

    let exp2 = ConsoleExporter::default();
    exp2.shutdown();
    assert_eq!(exp2.last_error(), None);
    #[cfg(target_os = "linux")]
    assert!(!has_w());
    assert_eq!(exp2.export(&make_msg(1, 1, "unused", LoggerType::Info, "after-sd")).unwrap_err(), "console exporter worker disconnected");
    assert_eq!(exp2.last_error().as_deref(), Some("console exporter worker disconnected"));
    exp2.flush();
    exp2.shutdown();
    drop(exp2);
    #[cfg(target_os = "linux")]
    assert!(!has_w());

    // Active write spawns cordis-console.
    let active = ConsoleExporter::with_config(ExporterConfig::new().with_timestamps(false));
    active.export(&make_msg(1, 1, "lazy", LoggerType::Info, "spawn-now")).unwrap();
    active.flush();
    #[cfg(target_os = "linux")]
    assert!(has_w());
  });
}

#[test]
fn timestamp_formats_iso8601_time_only_epoch_ms_and_disabled_toggle() {
  assert_eq!((TimestampFormat::default(), ExporterConfig::default().timestamp_format), (TimestampFormat::Iso8601, TimestampFormat::Iso8601));
  for tf in [TimestampFormat::TimeOnly, TimestampFormat::EpochMs] {
    assert_eq!(FormatOptions::from_config(&ExporterConfig::new().with_timestamp_format(tf)).timestamp_format, tf);
  }
  let msg = |ts: u64| make_msg(7, ts, "ts", LoggerType::Info, "ok");

  let sample_ts = 1_700_000_000_042u64; // 2023-11-14T22:13:20.042Z
  for (opts, exp) in [
    (fo(OutputFormat::Pretty, true, TimestampFormat::Iso8601, false), "2023-11-14T22:13:20.042Z [I] ts ok\n"),
    (fo(OutputFormat::Pretty, true, TimestampFormat::Iso8601, true), "\x1b[2m2023-11-14T22:13:20.042Z\x1b[0m \x1b[32m[I]\x1b[0m ts ok\n"),
    (fo(OutputFormat::Pretty, true, TimestampFormat::TimeOnly, false), "22:13:20.042 [I] ts ok\n"),
    (fo(OutputFormat::Pretty, true, TimestampFormat::TimeOnly, true), "\x1b[2m22:13:20.042\x1b[0m \x1b[32m[I]\x1b[0m ts ok\n"),
    (fo(OutputFormat::Pretty, true, TimestampFormat::EpochMs, false), "1700000000042 [I] ts ok\n"),
    (fo(OutputFormat::Pretty, true, TimestampFormat::EpochMs, true), "\x1b[2m1700000000042\x1b[0m \x1b[32m[I]\x1b[0m ts ok\n"),
    (fo(OutputFormat::Pretty, false, TimestampFormat::Iso8601, false), "[I] ts ok\n"),
  ] {
    assert_eq!(String::from_utf8(encode_record(opts, &msg(sample_ts)).unwrap()).unwrap(), exp);
  }

  const LEAP_START: u64 = 1_709_164_800_000;
  const LEAP_END: u64 = 1_709_251_199_999;
  const MAR1_START: u64 = 1_709_251_200_000;
  const YEAR_10000: u64 = 253_402_300_800_000;
  let mut sc = EncodeScratch::new(128);
  let iso_plain = fo(OutputFormat::Pretty, true, TimestampFormat::Iso8601, false);
  for (ts, exp) in [
    (0u64, "1970-01-01T00:00:00.000Z [I] ts ok\n"),
    (0, "1970-01-01T00:00:00.000Z [I] ts ok\n"),
    (456, "1970-01-01T00:00:00.456Z [I] ts ok\n"),
    (86_399_999, "1970-01-01T23:59:59.999Z [I] ts ok\n"),
    (86_400_000, "1970-01-02T00:00:00.000Z [I] ts ok\n"),
    (86_399_999, "1970-01-01T23:59:59.999Z [I] ts ok\n"),
    (LEAP_START, "2024-02-29T00:00:00.000Z [I] ts ok\n"),
    (LEAP_END, "2024-02-29T23:59:59.999Z [I] ts ok\n"),
    (MAR1_START, "2024-03-01T00:00:00.000Z [I] ts ok\n"),
    (YEAR_10000, "253402300800000 [I] ts ok\n"),
    (u64::MAX, "18446744073709551615 [I] ts ok\n"),
    (LEAP_START + 123, "2024-02-29T00:00:00.123Z [I] ts ok\n"),
  ] {
    encode_record_into(iso_plain, &msg(ts), &mut sc).unwrap();
    assert_eq!(std::str::from_utf8(sc.as_bytes()).unwrap(), exp);
  }
  encode_record_into(fo(OutputFormat::Pretty, true, TimestampFormat::Iso8601, true), &msg(YEAR_10000), &mut sc).unwrap();
  assert_eq!(std::str::from_utf8(sc.as_bytes()).unwrap(), "\x1b[2m253402300800000\x1b[0m \x1b[32m[I]\x1b[0m ts ok\n");

  let pc_a = encode_record(fo(OutputFormat::Postcard, true, TimestampFormat::Iso8601, false), &msg(sample_ts)).unwrap();
  let pc_b = encode_record(fo(OutputFormat::Postcard, false, TimestampFormat::EpochMs, false), &msg(sample_ts)).unwrap();
  assert_eq!((&pc_a, Message::from_postcard(&pc_a[4..]).unwrap().ts), (&pc_b, sample_ts));

  #[cfg(feature = "json")]
  {
    for (tf, s) in [(TimestampFormat::Iso8601, "\"iso8601\""), (TimestampFormat::TimeOnly, "\"time-only\""), (TimestampFormat::EpochMs, "\"epoch-ms\"")] {
      assert_eq!(serde_json::to_string(&tf).unwrap(), s);
    }
    assert_eq!(serde_json::from_str::<TimestampFormat>("\"iso8601\"").unwrap(), TimestampFormat::Iso8601);
    let mut jsc = EncodeScratch::new(256);
    let pj = |opts, ts, sc: &mut EncodeScratch| -> serde_json::Value {
      encode_record_into(opts, &msg(ts), sc).unwrap();
      serde_json::from_slice(sc.as_bytes()).unwrap()
    };
    let j_iso = fo(OutputFormat::Json, true, TimestampFormat::Iso8601, false);
    for (ts, exp) in [
      (0, serde_json::json!("1970-01-01T00:00:00.000Z")),
      (sample_ts, serde_json::json!("2023-11-14T22:13:20.042Z")),
      (LEAP_END, serde_json::json!("2024-02-29T23:59:59.999Z")),
      (MAR1_START, serde_json::json!("2024-03-01T00:00:00.000Z")),
      (YEAR_10000, serde_json::json!(YEAR_10000)),
      (u64::MAX, serde_json::json!(u64::MAX)),
      (LEAP_START, serde_json::json!("2024-02-29T00:00:00.000Z")),
    ] {
      assert_eq!(pj(j_iso, ts, &mut jsc)["ts"], exp);
    }
    assert_eq!(pj(fo(OutputFormat::Json, true, TimestampFormat::TimeOnly, false), sample_ts, &mut jsc)["ts"], serde_json::json!("22:13:20.042"));
    assert_eq!(pj(fo(OutputFormat::Json, true, TimestampFormat::EpochMs, false), sample_ts, &mut jsc)["ts"], serde_json::json!(sample_ts));
    let om = pj(fo(OutputFormat::Json, false, TimestampFormat::Iso8601, false), sample_ts, &mut jsc);
    assert!(om.as_object().unwrap().get("ts").is_none());
    assert_eq!((&om["sn"], &om["name"], &om["args"]), (&serde_json::json!(7), &serde_json::json!("ts"), &serde_json::json!(["ok"])));
  }
}

#[test]
fn update_civil_ts_checked_sub_handles_wrap_max_backward_and_same_second() {
  let msg = |ts: u64| make_msg(7, ts, "ts", LoggerType::Info, "ok");
  let near_max = u64::MAX - 500; // 14:25:51.115 (out of ISO-8601 year range)
  let base_sec = 1_700_000_000_000u64; // 2023-11-14T22:13:20.000Z
  let seq_iso = [
    (near_max, "18446744073709551115"),
    (0, "1970-01-01T00:00:00.000Z"),
    (near_max, "18446744073709551115"),
    (615, "1970-01-01T00:00:00.615Z"),
    (near_max, "18446744073709551115"),
    (u64::MAX, "18446744073709551615"),
    (0, "1970-01-01T00:00:00.000Z"),
    (base_sec + 500, "2023-11-14T22:13:20.500Z"),
    (base_sec + 999, "2023-11-14T22:13:20.999Z"),
    (base_sec + 200, "2023-11-14T22:13:20.200Z"),
    (base_sec - 1, "2023-11-14T22:13:19.999Z"),
    (86_400_000, "1970-01-02T00:00:00.000Z"),
    (86_399_999, "1970-01-01T23:59:59.999Z"),
  ];
  let seq_time = [
    (near_max, "14:25:51.115"),
    (0, "00:00:00.000"),
    (near_max, "14:25:51.115"),
    (615, "00:00:00.615"),
    (near_max, "14:25:51.115"),
    (u64::MAX, "14:25:51.615"),
    (0, "00:00:00.000"),
    (base_sec + 500, "22:13:20.500"),
    (base_sec + 999, "22:13:20.999"),
    (base_sec + 200, "22:13:20.200"),
    (base_sec - 1, "22:13:19.999"),
    (86_400_000, "00:00:00.000"),
    (86_399_999, "23:59:59.999"),
  ];

  // Uninitialized EncodeScratch starting at ts = 0 and ts = u64::MAX.
  for (tf, init_ts, exp) in [
    (TimestampFormat::Iso8601, 0, "1970-01-01T00:00:00.000Z"),
    (TimestampFormat::Iso8601, u64::MAX, "18446744073709551615"),
    (TimestampFormat::TimeOnly, 0, "00:00:00.000"),
    (TimestampFormat::TimeOnly, u64::MAX, "14:25:51.615"),
  ] {
    let mut sc = EncodeScratch::new(128);
    encode_record_into(fo(OutputFormat::Pretty, true, tf, false), &msg(init_ts), &mut sc).unwrap();
    assert_eq!(std::str::from_utf8(sc.as_bytes()).unwrap(), format!("{exp} [I] ts ok\n"));
  }

  let mut sc_iso = EncodeScratch::new(128);
  let p_iso = fo(OutputFormat::Pretty, true, TimestampFormat::Iso8601, false);
  for (ts, exp) in seq_iso {
    encode_record_into(p_iso, &msg(ts), &mut sc_iso).unwrap();
    assert_eq!(std::str::from_utf8(sc_iso.as_bytes()).unwrap(), format!("{exp} [I] ts ok\n"));
  }

  let mut sc_time = EncodeScratch::new(128);
  let p_time = fo(OutputFormat::Pretty, true, TimestampFormat::TimeOnly, false);
  for (ts, exp) in seq_time {
    encode_record_into(p_time, &msg(ts), &mut sc_time).unwrap();
    assert_eq!(std::str::from_utf8(sc_time.as_bytes()).unwrap(), format!("{exp} [I] ts ok\n"));
  }

  #[cfg(feature = "json")]
  {
    let pj = |opts, ts, sc: &mut EncodeScratch| -> serde_json::Value {
      encode_record_into(opts, &msg(ts), sc).unwrap();
      serde_json::from_slice(sc.as_bytes()).unwrap()
    };
    for (tf, init_ts, exp) in [
      (TimestampFormat::Iso8601, 0, serde_json::json!("1970-01-01T00:00:00.000Z")),
      (TimestampFormat::Iso8601, u64::MAX, serde_json::json!(u64::MAX)),
      (TimestampFormat::TimeOnly, 0, serde_json::json!("00:00:00.000")),
      (TimestampFormat::TimeOnly, u64::MAX, serde_json::json!("14:25:51.615")),
    ] {
      let mut sc = EncodeScratch::new(256);
      assert_eq!(pj(fo(OutputFormat::Json, true, tf, false), init_ts, &mut sc)["ts"], exp);
    }

    let mut jsc_iso = EncodeScratch::new(256);
    let j_iso = fo(OutputFormat::Json, true, TimestampFormat::Iso8601, false);
    for (ts, exp) in [
      (near_max, serde_json::json!(near_max)),
      (0, serde_json::json!("1970-01-01T00:00:00.000Z")),
      (near_max, serde_json::json!(near_max)),
      (615, serde_json::json!("1970-01-01T00:00:00.615Z")),
      (near_max, serde_json::json!(near_max)),
      (u64::MAX, serde_json::json!(u64::MAX)),
      (0, serde_json::json!("1970-01-01T00:00:00.000Z")),
      (base_sec + 500, serde_json::json!("2023-11-14T22:13:20.500Z")),
      (base_sec + 999, serde_json::json!("2023-11-14T22:13:20.999Z")),
      (base_sec + 200, serde_json::json!("2023-11-14T22:13:20.200Z")),
      (base_sec - 1, serde_json::json!("2023-11-14T22:13:19.999Z")),
      (86_400_000, serde_json::json!("1970-01-02T00:00:00.000Z")),
      (86_399_999, serde_json::json!("1970-01-01T23:59:59.999Z")),
    ] {
      assert_eq!(pj(j_iso, ts, &mut jsc_iso)["ts"], exp);
    }

    let mut jsc_time = EncodeScratch::new(256);
    let j_time = fo(OutputFormat::Json, true, TimestampFormat::TimeOnly, false);
    for (ts, exp) in seq_time {
      assert_eq!(pj(j_time, ts, &mut jsc_time)["ts"], serde_json::json!(exp));
    }
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn shared_console_exporter_shutdown_rejects_post_shutdown_writes_while_sibling_works() {
  let output = run_child("shared_console_exporter_shutdown_rejects_post_shutdown_writes_while_sibling_works", "CORDIS_TEST_SHARED_CONSOLE_SHUTDOWN_REJECT_CHILD", || {
    let unused = ConsoleExporter::shared_with_config(ExporterConfig::new().with_timestamps(false));
    unused.shutdown();
    assert_eq!(unused.export(&make_msg(0, 0, "shcls", LoggerType::Info, "unused-after-sd")).unwrap_err(), "console exporter worker disconnected");
    assert_eq!((unused.last_error().as_deref(), unused.dropped_count()), (Some("console exporter worker disconnected"), 0));
    #[cfg(target_os = "linux")]
    assert!(!has_worker_thread(|n| n == "cordis-console-0" || n == "cordis-console-"));

    println!();
    let (exp_a, exp_b) = (ConsoleExporter::shared_with_config(ExporterConfig::new().with_timestamps(false)), ConsoleExporter::shared_with_config(ExporterConfig::new().with_timestamps(false)));
    exp_a.export(&make_msg(1, 1, "shcls", LoggerType::Info, "a-out-before")).unwrap();
    exp_a.export(&make_msg(2, 2, "shcls", LoggerType::Error, "a-err-before")).unwrap();
    exp_b.export(&make_msg(3, 3, "shcls", LoggerType::Info, "b-out-before")).unwrap();
    exp_b.export(&make_msg(4, 4, "shcls", LoggerType::Warn, "b-err-before")).unwrap();
    exp_a.shutdown();
    exp_a.shutdown();
    assert_eq!(exp_a.export(&make_msg(5, 5, "shcls", LoggerType::Info, "a-out-rej")).unwrap_err(), "console exporter worker disconnected");
    assert_eq!(exp_a.export_shared(&Arc::new(make_msg(6, 6, "shcls", LoggerType::Error, "a-err-rej"))).unwrap_err(), "console exporter worker disconnected");
    assert_eq!((exp_a.last_error().as_deref(), exp_a.dropped_count()), (Some("console exporter worker disconnected"), 0));

    exp_b.export(&make_msg(7, 7, "shcls", LoggerType::Info, "b-out-after")).unwrap();
    exp_b.export(&make_msg(8, 8, "shcls", LoggerType::Warn, "b-err-after")).unwrap();
    exp_b.shutdown();
    assert_eq!((exp_b.dropped_count(), exp_b.last_error()), (0, None));
    assert_eq!(exp_b.export(&make_msg(9, 9, "shcls", LoggerType::Info, "b-out-rej")).unwrap_err(), "console exporter worker disconnected");
  });
  assert_eq!(lines_matching(&output.stdout, " shcls "), vec!["[I] shcls a-out-before", "[I] shcls b-out-before", "[I] shcls b-out-after"]);
  assert_eq!(lines_matching(&output.stderr, " shcls "), vec!["[E] shcls a-err-before", "[W] shcls b-err-before", "[W] shcls b-err-after"]);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn shared_console_exporter_full_queue_explicit_shutdown_drains_and_rejects_afterward() {
  const COUNTS_ENV: &str = "CORDIS_TEST_SHARED_CONSOLE_FULL_SHUTDOWN_COUNTS";
  let dir = TempDir::new("shared-console-full-sd");
  let counts_path = dir.path().join("counts.txt");
  let output = run_child_env(
    "shared_console_exporter_full_queue_explicit_shutdown_drains_and_rejects_afterward",
    "CORDIS_TEST_SHARED_CONSOLE_FULL_SHUTDOWN_CHILD",
    &[(COUNTS_ENV, counts_path.as_os_str())],
    Duration::from_secs(20),
    || {
      let exp = ConsoleExporter::shared_with_config(ExporterConfig::new().with_timestamps(false));
      exp.export(&make_msg(0, 0, "warm", LoggerType::Info, "init")).unwrap();
      exp.flush();
      let (out_c, err_c, pad) = (AtomicUsize::new(0), AtomicUsize::new(0), "Q".repeat(512));
      scope_barrier(6, |t| {
        for i in 0..2_000usize {
          let (sn, is_err) = ((t * 2_000 + i + 1) as u64, i % 4 == 0);
          if exp.export(&make_msg(sn, sn, "shsd", if is_err { LoggerType::Error } else { LoggerType::Info }, &format!("t{t}-i{i:04}-{pad}"))).is_ok() {
            (if is_err { &err_c } else { &out_c }).fetch_add(1, Ordering::Relaxed);
          }
        }
      });
      exp.shutdown();
      assert_eq!(exp.export(&make_msg(999_999, 999_999, "shsd", LoggerType::Info, "after-shutdown")).unwrap_err(), "console exporter worker disconnected");
      assert_eq!(exp.last_error().as_deref(), Some("console exporter worker disconnected"));
      std::fs::write(std::env::var_os(COUNTS_ENV).unwrap(), format!("{}\n{}\n", out_c.load(Ordering::Acquire), err_c.load(Ordering::Acquire))).unwrap();
    },
  );
  let (expected_out, expected_err) = parse_two_usize(&counts_path);
  assert!(expected_out > 0 && expected_err > 0);
  let (stdout_str, stderr_str) = (std::str::from_utf8(&output.stdout).unwrap(), std::str::from_utf8(&output.stderr).unwrap());
  assert!(!stdout_str.contains("after-shutdown"));
  assert_eq!(stdout_str.lines().filter(|l| l.starts_with("[I] shsd ")).count(), expected_out);
  assert_eq!(stderr_str.lines().filter(|l| l.starts_with("[E] shsd ")).count(), expected_err);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn lossy_concurrent_oversized_payloads_never_bypass_queue_max_bytes() {
  let dir = TempDir::new("lossy-oversized-race");
  const MAX_BYTES: usize = 512;
  let path = dir.path().join("strict-bytes.log");
  let exp = file_exp(&path, lossy_cfg(4_096, MAX_BYTES), RotationPolicy::None, None);
  exp.export(&make_msg(0, 1, "race", LoggerType::Info, "warmup")).unwrap();
  exp.flush();

  let (b, ok_small, drop_small, ok_big, drop_big) = (Barrier::new(8), AtomicU64::new(1), AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0));
  let (small, p2k, p8k) = ("S".repeat(249), "B".repeat(2_048), "X".repeat(8_192));
  std::thread::scope(|s| {
    for t in 0..4usize {
      let (exp, b, ok_c, drop_c, small) = (&exp, &b, &ok_small, &drop_small, &small);
      s.spawn(move || {
        for wave in 0..40usize {
          b.wait();
          for i in 0..64usize {
            let sn = ((wave * 4 + t) * 64 + i + 1) as u64;
            match exp.export(&make_msg(sn, sn, "f", LoggerType::Info, small)) {
              Ok(()) => _ = ok_c.fetch_add(1, Ordering::Relaxed),
              Err(e) => {
                assert_eq!(e, "file exporter queue full; record dropped");
                drop_c.fetch_add(1, Ordering::Relaxed);
              }
            }
          }
        }
      });
    }
    for t in 0..4usize {
      let (exp, b, ok_c, drop_c, p2k, p8k) = (&exp, &b, &ok_big, &drop_big, &p2k, &p8k);
      s.spawn(move || {
        for wave in 0..40usize {
          b.wait();
          for i in 0..64usize {
            let sn = (1_000_000 + (wave * 4 + t) * 64 + i) as u64;
            match exp.export(&make_msg(sn, sn, "huge", LoggerType::Info, if (t + i) % 2 == 0 { p2k } else { p8k })) {
              Ok(()) => _ = ok_c.fetch_add(1, Ordering::Relaxed),
              Err(e) => {
                assert_eq!(e, "file exporter queue full; record dropped");
                drop_c.fetch_add(1, Ordering::Relaxed);
              }
            }
          }
        }
      });
    }
  });
  exp.shutdown();
  assert_eq!((ok_big.load(Ordering::Acquire), drop_big.load(Ordering::Acquire)), (0, 4 * 40 * 64));
  assert_eq!(exp.dropped_count(), drop_small.load(Ordering::Acquire) + drop_big.load(Ordering::Acquire));
  let lines = read_lines(&path);
  assert_eq!(lines.len() as u64, ok_small.load(Ordering::Acquire));
  assert!(lines.iter().all(|l| !l.contains(" huge ") && l.len() <= MAX_BYTES));

  let cexp = ConsoleExporter::with_config(lossy_cfg(4_096, MAX_BYTES));
  let (cb, c_ok, c_drop) = (Barrier::new(4), AtomicU64::new(0), AtomicU64::new(0));
  std::thread::scope(|s| {
    for t in 0..4usize {
      let (cexp, cb, c_ok, c_drop, small, p2k) = (&cexp, &cb, &c_ok, &c_drop, &small, &p2k);
      s.spawn(move || {
        for wave in 0..16usize {
          cb.wait();
          for i in 0..32usize {
            let sn = ((wave * 4 + t) * 32 + i + 1) as u64;
            let (name, body) = if t % 2 == 0 { ("cf", small.as_str()) } else { ("chuge", p2k.as_str()) };
            match cexp.export(&make_msg(sn, sn, name, LoggerType::Info, body)) {
              Ok(()) if t % 2 == 1 => _ = c_ok.fetch_add(1, Ordering::Relaxed),
              Ok(()) => {}
              Err(e) => {
                assert_eq!(e, "console exporter queue full; record dropped");
                c_drop.fetch_add(1, Ordering::Relaxed);
              }
            }
          }
        }
      });
    }
  });
  cexp.shutdown();
  assert_eq!((c_ok.load(Ordering::Acquire), cexp.dropped_count()), (0, c_drop.load(Ordering::Acquire)));
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn default_console_exporter_concurrent_writes_and_shutdown_flushes_all_accepted() {
  const EXPECTED_PATH_ENV: &str = "CORDIS_TEST_SHARED_CONSOLE_EXPECTED_PATH";
  let dir = TempDir::new("shared-console-shutdown-race");
  let expected_path = dir.path().join("expected.txt");
  let output = run_child_env(
    "default_console_exporter_concurrent_writes_and_shutdown_flushes_all_accepted",
    "CORDIS_TEST_SHARED_CONSOLE_SHUTDOWN_CHILD",
    &[(EXPECTED_PATH_ENV, expected_path.as_os_str())],
    Duration::from_secs(30),
    || {
      let mut all_accepted = Vec::<String>::new();
      for round in 0..16usize {
        let exp = ConsoleExporter::default();
        let accepted = Mutex::new(Vec::<String>::new());
        if round >= 8 {
          let seed = format!("shared-r{round:02}-seed");
          exp.export(&make_msg(1, 1_700_000_000_000 + round as u64, "sc", LoggerType::Info, &seed)).unwrap();
          accepted.lock().unwrap().push(format!("out:{seed}"));
        }
        let b = Barrier::new(6);
        std::thread::scope(|s| {
          for t in 0..4usize {
            let (exp, b, acc) = (&exp, &b, &accepted);
            s.spawn(move || {
              b.wait();
              let mut local = Vec::new();
              for i in 0..32usize {
                let is_err = (t + i) % 2 == 1;
                let tag = format!("shared-r{round:02}-t{t}-i{i:02}");
                match exp.export(&make_msg((t * 32 + i + 2) as u64, 1_700_000_000_001 + i as u64, "sc", if is_err { LoggerType::Error } else { LoggerType::Info }, &tag)) {
                  Ok(()) => local.push(format!("{}:{tag}", if is_err { "err" } else { "out" })),
                  Err(e) => assert!(e == "console exporter worker disconnected" || e == "console exporter queue full; record dropped"),
                }
              }
              acc.lock().unwrap().extend(local);
            });
          }
          for _ in 0..2usize {
            s.spawn(|| {
              b.wait();
              exp.shutdown();
            });
          }
        });
        assert_eq!(exp.export(&make_msg(9_999, 1_700_000_009_999, "sc", LoggerType::Info, &format!("post-shutdown-r{round:02}"))).unwrap_err(), "console exporter worker disconnected");
        assert_eq!(exp.last_error().as_deref(), Some("console exporter worker disconnected"));
        all_accepted.extend(accepted.into_inner().unwrap());
      }
      std::fs::write(std::env::var_os(EXPECTED_PATH_ENV).unwrap(), all_accepted.join("\n")).unwrap();
    },
  );
  let (stdout, stderr) = (String::from_utf8(output.stdout).unwrap(), String::from_utf8(output.stderr).unwrap());
  let expected_raw = std::fs::read_to_string(&expected_path).unwrap();
  let expected: Vec<&str> = expected_raw.lines().filter(|l| !l.is_empty()).collect();
  assert!(expected.len() >= 8);
  for entry in expected {
    if let Some(tag) = entry.strip_prefix("out:") {
      assert!(stdout.contains(tag), "missing stdout {tag:?}");
    } else if let Some(tag) = entry.strip_prefix("err:") {
      assert!(stderr.contains(tag), "missing stderr {tag:?}");
    } else {
      panic!("malformed entry: {entry:?}");
    }
  }
  assert!(!stdout.contains("post-shutdown-r") && !stderr.contains("post-shutdown-r"));
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn logging_during_thread_local_destructor_exits_cleanly() {
  struct Teardown(Arc<LoggerService>, &'static str);
  impl Drop for Teardown {
    fn drop(&mut self) {
      self.0.logger("teardown").info(vec![self.1.into()]);
    }
  }
  thread_local! {
    static TL: std::cell::RefCell<Option<Teardown>> = const { std::cell::RefCell::new(None) };
  }

  let dir = TempDir::new("tls-teardown-logger");
  let path = dir.path().join("teardown.log");
  let fexp = Arc::new(file_exp(&path, block_cfg().with_default_level(LoggerLevel::Trace.as_u8()), RotationPolicy::None, None));
  let (cexp, svc) = (CountingExporter::with_level(LoggerLevel::Trace), Arc::new(service_clean()));
  svc.register_exporter(cexp.clone());
  svc.register_exporter(fexp.clone());

  let (rsvc, rcnt) = (Arc::new(service_clean()), CountingExporter::with_level(LoggerLevel::Trace));
  rsvc.register_exporter(rcnt.clone());
  let (s1, s2, s3) = (Arc::clone(&svc), Arc::clone(&svc), Arc::clone(&rsvc));
  let t1 = std::thread::spawn(move || {
    TL.with(|slot| *slot.borrow_mut() = Some(Teardown(Arc::clone(&s1), "drop-before")));
    s1.logger("teardown").info(vec!["warm-before".into()]);
  });
  let t2 = std::thread::spawn(move || {
    s2.logger("teardown").info(vec!["warm-after".into()]);
    TL.with(|slot| *slot.borrow_mut() = Some(Teardown(Arc::clone(&s2), "drop-after")));
  });
  t1.join().unwrap();
  t2.join().unwrap();
  std::thread::spawn(move || {
    TL.with(|slot| *slot.borrow_mut() = Some(Teardown(Arc::clone(&s3), "recycle-drop")));
    s3.logger("teardown").info(vec!["recycle-warm".into()]);
  })
  .join()
  .unwrap();

  fexp.shutdown();
  assert_eq!((cexp.count(), rcnt.count()), (4, 2));
  let lines = read_lines(&path);
  for exp in ["[I] teardown warm-before", "[I] teardown drop-before", "[I] teardown warm-after", "[I] teardown drop-after"] {
    assert!(lines.iter().any(|l| l == exp));
  }
}

#[cfg(all(not(target_arch = "wasm32"), unix))]
#[test]
fn file_exporter_retries_pruning_after_transient_permission_error_and_handles_not_found() {
  use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
  use std::os::unix::process::CommandExt as _;
  struct ModeGuard(std::path::PathBuf, bool);
  impl ModeGuard {
    fn lock(p: &Path) -> Self {
      std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o500)).unwrap();
      Self(p.to_path_buf(), false)
    }
    fn restore(&mut self) {
      if !self.1 {
        std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o700)).unwrap();
        self.1 = true;
      }
    }
  }
  impl Drop for ModeGuard {
    fn drop(&mut self) {
      if !self.1 {
        let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o700));
      }
    }
  }

  let dir = TempDir::new("prune-retry");
  if std::fs::metadata(dir.path()).unwrap().uid() == 0 && std::env::var_os("CORDIS_LOGGER_PRUNE_DROPPED_UID").is_none() {
    drop(dir);
    let output = Command::new(std::env::current_exe().unwrap())
      .args(["--exact", "logger::file_exporter_retries_pruning_after_transient_permission_error_and_handles_not_found", "--nocapture"])
      .env("CORDIS_LOGGER_PRUNE_DROPPED_UID", "1")
      .uid(65534)
      .gid(65534)
      .output()
      .expect("spawn unprivileged UID 65534 logger prune subprocess");
    assert!(output.status.success(), "unprivileged logger prune test failed:\nstdout:\n{}\nstderr:\n{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
    return;
  }
  let path = dir.path().join("retry.log");
  let exp = file_exp(&path, block_cfg(), RotationPolicy::Size(64), Some(1));
  let pad = "P".repeat(48);
  for i in 1..=2u64 {
    exp.export(&make_msg(i, DAY_MS + i, "pr", LoggerType::Info, &format!("r{i}-{pad}"))).unwrap();
  }
  exp.flush();
  assert_eq!((exp.last_error(), list_rotated(dir.path(), "retry.log.")), (None, vec!["retry.log.1970-01-02.000001".to_owned()]));

  let mut guard = ModeGuard::lock(dir.path());
  exp.export(&make_msg(3, DAY_MS + 3, "pr", LoggerType::Info, &format!("r3-{pad}"))).unwrap();
  exp.flush();
  assert!(exp.last_error().unwrap().to_ascii_lowercase().contains("permission"));

  guard.restore();
  for i in 4..=5u64 {
    exp.export(&make_msg(i, DAY_MS + i, "pr", LoggerType::Info, &format!("r{i}-{pad}"))).unwrap();
  }
  exp.flush();
  let after = list_rotated(dir.path(), "retry.log.");
  assert!(exp.last_error().is_none() && after.len() == 1 && after[0] != "retry.log.1970-01-02.000001");

  std::fs::remove_file(dir.path().join(&after[0])).unwrap();
  for i in 6..=7u64 {
    exp.export(&make_msg(i, DAY_MS + i, "pr", LoggerType::Info, &format!("r{i}-{pad}"))).unwrap();
  }
  exp.flush();
  exp.shutdown();
  assert_eq!((exp.last_error(), list_rotated(dir.path(), "retry.log.").len()), (None, 1));
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn console_stream_routing_split_and_stderr_in_subprocess() {
  const CHILD_ENV: &str = "CORDIS_TEST_CONSOLE_STREAM_CHILD";
  const MODE_ENV: &str = "CORDIS_TEST_CONSOLE_STREAM_MODE";
  if std::env::var_os(CHILD_ENV).is_some() {
    let all = [(LoggerType::Trace, "trace"), (LoggerType::Debug, "debug"), (LoggerType::Info, "info"), (LoggerType::Warn, "warn"), (LoggerType::Error, "error")];
    let base = ExporterConfig::new().with_timestamps(false).with_default_level(LoggerLevel::Trace.as_u8());
    match std::env::var(MODE_ENV).unwrap().as_str() {
      "stderr" => {
        let s = ConsoleExporter::with_config(base.clone().with_stream(ConsoleStream::Stderr));
        let d = ConsoleExporter::with_config(base.with_queue_capacity(32).with_backpressure(BackpressureMode::Block).with_stream(ConsoleStream::Stderr));
        for (i, (k, l)) in all.into_iter().enumerate() {
          s.export(&make_msg((i + 1) as u64, 1_700_000_000_000, "cs", k, &format!("shared-stderr-{l}"))).unwrap();
          d.export(&make_msg((i + 10) as u64, 1_700_000_000_000, "cs", k, &format!("dedicated-stderr-{l}"))).unwrap();
        }
        s.flush();
        d.flush();
      }
      "split" => {
        println!();
        let s = ConsoleExporter::with_config(base.clone());
        let d = ConsoleExporter::with_config(base.clone().with_queue_capacity(32).with_backpressure(BackpressureMode::Block));
        let e = ConsoleExporter::with_config(base.with_stream(ConsoleStream::Stderr));
        for (i, (k, l)) in all.into_iter().enumerate() {
          s.export(&make_msg((i + 1) as u64, 1_700_000_000_000, "cs", k, &format!("shared-split-{l}"))).unwrap();
          d.export(&make_msg((i + 10) as u64, 1_700_000_000_000, "cs", k, &format!("dedicated-split-{l}"))).unwrap();
        }
        e.export(&make_msg(99, 1_700_000_000_000, "cs", LoggerType::Info, "coexist-stderr-info")).unwrap();
        s.flush();
        d.flush();
        e.flush();
      }
      other => panic!("unexpected mode: {other}"),
    }
    std::process::exit(0);
  }

  assert_eq!(
    (ConsoleStream::default(), ExporterConfig::default().stream, ExporterConfig::new().with_stream(ConsoleStream::Stderr).stream),
    (ConsoleStream::Split, ConsoleStream::Split, ConsoleStream::Stderr)
  );

  let out_e = run_child_test_with_env("console_stream_routing_split_and_stderr_in_subprocess", CHILD_ENV, &[(MODE_ENV, std::ffi::OsStr::new("stderr"))], Duration::from_secs(15));
  let (stdout_s, stderr_s) = (String::from_utf8(out_e.stdout).unwrap(), String::from_utf8(out_e.stderr).unwrap());
  assert!(stdout_s.strip_prefix("\nrunning 1 test\ntest logger::console_stream_routing_split_and_stderr_in_subprocess ... ").unwrap().is_empty());
  for (b, l) in [("[T]", "trace"), ("[D]", "debug"), ("[I]", "info"), ("[W]", "warn"), ("[E]", "error")] {
    for pfx in ["shared-stderr", "dedicated-stderr"] {
      assert!(stderr_s.lines().any(|x| x == format!("{b} cs {pfx}-{l}")));
    }
  }

  let out_p = run_child_test_with_env("console_stream_routing_split_and_stderr_in_subprocess", CHILD_ENV, &[(MODE_ENV, std::ffi::OsStr::new("split"))], Duration::from_secs(15));
  let (stdout_p, stderr_p) = (String::from_utf8(out_p.stdout).unwrap(), String::from_utf8(out_p.stderr).unwrap());
  for (b, l, to_err) in [("[T]", "trace", false), ("[D]", "debug", false), ("[I]", "info", false), ("[W]", "warn", true), ("[E]", "error", true)] {
    for pfx in ["shared-split", "dedicated-split"] {
      let line = format!("{b} cs {pfx}-{l}");
      assert_eq!((stdout_p.lines().any(|x| x == line), stderr_p.lines().any(|x| x == line)), (!to_err, to_err));
    }
  }
  assert!(stderr_p.lines().any(|l| l == "[I] cs coexist-stderr-info") && !stdout_p.lines().any(|l| l == "[I] cs coexist-stderr-info"));
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn shared_console_shutdown_wakes_blocked_writers_under_full_stdio_queue_in_subprocess() {
  use std::io::{BufRead, BufReader, Read, Write};
  use std::process::Stdio;

  const CHILD_ENV: &str = "CORDIS_TEST_SHARED_BLOCK_SHUTDOWN_WAKE_CHILD";
  if std::env::var_os(CHILD_ENV).is_some() {
    let exp = ConsoleExporter::with_config(block_cfg());
    let (progress, cv, disconnected, pad) = (Mutex::new((0usize, 0usize)), Condvar::new(), AtomicUsize::new(0), "B".repeat(32 * 1024));
    std::thread::scope(|s| {
      let writers: Vec<_> = (0..2usize)
        .map(|t| {
          let (exp, progress, cv, disc, pad) = (&exp, &progress, &cv, &disconnected, &pad);
          s.spawn(move || {
            for i in 0..256usize {
              {
                let mut g = progress.lock().unwrap();
                g.0 += 1;
                if g.1 >= 100 && g.0.saturating_sub(g.1) >= 2 {
                  cv.notify_one();
                }
              }
              match exp.export(&make_msg((t * 256 + i + 1) as u64, 1, "blk", LoggerType::Info, pad)) {
                Ok(()) => {
                  let mut g = progress.lock().unwrap();
                  g.1 += 1;
                  if g.1 >= 100 && g.0.saturating_sub(g.1) >= 2 {
                    cv.notify_one();
                  }
                }
                Err(e) => {
                  assert_eq!(e, "console exporter worker disconnected");
                  disc.fetch_add(1, Ordering::AcqRel);
                  break;
                }
              }
            }
          })
        })
        .collect();
      let (guard, wait_res) = cv.wait_timeout_while(progress.lock().unwrap(), Duration::from_secs(10), |&mut (st, done)| done < 100 || st.saturating_sub(done) < 2).unwrap();
      assert!(!wait_res.timed_out(), "writers did not saturate shared stdio queue in time: started={} completed={}", guard.0, guard.1);
      drop(guard);
      let sd = s.spawn(|| exp.shutdown());
      for w in writers {
        w.join().unwrap();
      }
      assert!(disconnected.load(Ordering::Acquire) > 0);
      let mut err = std::io::stderr().lock();
      writeln!(err, "WRITER_DISCONNECTED").unwrap();
      err.flush().unwrap();
      drop(err);
      sd.join().unwrap();
    });
    std::process::exit(0);
  }

  let mut child = Command::new(std::env::current_exe().unwrap())
    .args(["--exact", "logger::shared_console_shutdown_wakes_blocked_writers_under_full_stdio_queue_in_subprocess", "--nocapture", "--test-threads=1"])
    .env(CHILD_ENV, "1")
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn()
    .unwrap();
  let (mut stdout, stderr) = (child.stdout.take().unwrap(), child.stderr.take().unwrap());
  let (sig_tx, sig_rx) = mpsc::sync_channel(1);
  let err_reader = std::thread::spawn(move || {
    let mut line = String::new();
    let mut r = BufReader::new(stderr);
    while r.read_line(&mut line).unwrap_or(0) > 0 {
      if line.trim() == "WRITER_DISCONNECTED" {
        let _ = sig_tx.send(());
        break;
      }
      line.clear();
    }
  });
  sig_rx.recv_timeout(Duration::from_secs(10)).expect("blocked writers did not wake on shutdown");
  let out_drainer = std::thread::spawn(move || while stdout.read(&mut [0u8; 64 * 1024]).unwrap_or(0) > 0 {});
  let (wait_tx, wait_rx) = mpsc::sync_channel(1);
  let waiter = std::thread::spawn(move || _ = wait_tx.send(child.wait()));
  let status = wait_rx.recv_timeout(Duration::from_secs(10)).expect("child did not exit cleanly").unwrap();
  err_reader.join().unwrap();
  out_drainer.join().unwrap();
  waiter.join().unwrap();
  assert!(status.success(), "child failed: {status:?}");
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn block_mode_exact_byte_bounds_and_zero_byte_flush_never_hang() {
  let dir = TempDir::new("block-byte-bounds");
  let tiny_path = dir.path().join("tiny.log");
  let tiny_exp = file_exp(&tiny_path, block_cfg().with_queue_capacity(4).with_queue_max_bytes(1), RotationPolicy::None, None);
  for i in 1..=32u64 {
    assert_eq!(tiny_exp.export(&make_msg(i, i, "t", LoggerType::Info, &format!("tiny-{i:02}"))), Err("file exporter queue full; record dropped".into()));
  }
  tiny_exp.flush();
  tiny_exp.shutdown();
  assert_eq!(tiny_exp.dropped_count(), 32);
  assert!(tiny_exp.last_error().is_some());
  assert!(!tiny_path.exists() || read_lines(&tiny_path).is_empty());

  let sample = make_msg(1, 1, "b", LoggerType::Info, "0123456789");
  let sample_len = encode_record(FormatOptions::from_config(&ExporterConfig::new().with_timestamps(false)), &sample).unwrap().len();
  let exact_path = dir.path().join("exact.log");
  let exact_exp = file_exp(&exact_path, block_cfg().with_queue_capacity(8).with_queue_max_bytes(sample_len * 2), RotationPolicy::None, None);
  scope_barrier(4, |t| {
    for i in 0..64usize {
      exact_exp.export(&make_msg((t * 64 + i + 1) as u64, 1, "b", LoggerType::Info, "0123456789")).unwrap();
      if i % 16 == 0 {
        exact_exp.flush();
      }
    }
  });
  exact_exp.flush();
  exact_exp.shutdown();
  assert_eq!((exact_exp.dropped_count(), exact_exp.last_error(), read_lines(&exact_path).len()), (0, None, 256));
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
      let tmp = ConsoleExporter::shared_with_config(ExporterConfig::new().with_timestamps(false));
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
    let exporters: Vec<ConsoleExporter> = (0..32).map(|_| ConsoleExporter::shared_with_config(ExporterConfig::new().with_timestamps(false))).collect();
    let untouched = ConsoleExporter::shared_with_config(ExporterConfig::new().with_timestamps(false));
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
    .args(["--exact", "logger::shared_console_multi_exporter_error_slot_propagation_and_cleanup_in_subprocess", "--nocapture", "--test-threads=1"])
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
  const COUNTS_ENV: &str = "CORDIS_TEST_MT_CONSOLE_ISOLATION_COUNTS";
  let dir = TempDir::new("mt-console-iso");
  let counts_path = dir.path().join("counts.txt");
  let output = run_child_env(
    "multithreaded_console_exporter_flush_shutdown_isolation_under_contention",
    "CORDIS_TEST_MT_CONSOLE_ISOLATION_CHILD",
    &[(COUNTS_ENV, counts_path.as_os_str())],
    Duration::from_secs(20),
    || {
      println!();
      let exp_lossy = ConsoleExporter::with_config(ExporterConfig::new().with_timestamps(false).with_backpressure(BackpressureMode::Lossy));
      let exp_block = ConsoleExporter::with_config(block_cfg());
      let (b, lossy_ok, lossy_drop, block_ok) = (Barrier::new(9), AtomicUsize::new(0), AtomicUsize::new(0), AtomicUsize::new(0));
      std::thread::scope(|s| {
        for t in 0..8usize {
          let (el, eb, b, lok, ldrop, bok) = (&exp_lossy, &exp_block, &b, &lossy_ok, &lossy_drop, &block_ok);
          s.spawn(move || {
            b.wait();
            for i in 0..250usize {
              let sn = (t * 250 + i + 1) as u64;
              match el.export(&make_msg(sn, sn, "iso_a", LoggerType::Info, &format!("a-{t}-{i}"))) {
                Ok(()) => _ = lok.fetch_add(1, Ordering::Relaxed),
                Err(e) if e == "console exporter queue full; record dropped" => _ = ldrop.fetch_add(1, Ordering::Relaxed),
                Err(e) => assert_eq!(e, "console exporter worker disconnected"),
              }
              eb.export(&make_msg(sn, sn, "iso_b", LoggerType::Info, &format!("b-{t}-{i}"))).unwrap();
              bok.fetch_add(1, Ordering::Relaxed);
              if i % 64 == 0 {
                eb.flush();
              }
            }
          });
        }
        b.wait();
        exp_lossy.shutdown();
      });
      assert_eq!(exp_lossy.dropped_count() as usize, lossy_drop.load(Ordering::Acquire));
      assert_eq!(exp_lossy.export(&make_msg(999_999, 1, "iso_a", LoggerType::Info, "after-sd")).unwrap_err(), "console exporter worker disconnected");
      assert_eq!(exp_block.dropped_count(), 0);
      exp_block.flush();
      exp_block.shutdown();
      std::fs::write(std::env::var_os(COUNTS_ENV).unwrap(), format!("{}\n{}\n", lossy_ok.load(Ordering::Acquire), block_ok.load(Ordering::Acquire))).unwrap();
    },
  );
  let (expected_a, expected_b) = parse_two_usize(&counts_path);
  assert_eq!(expected_b, 8 * 250);
  let stdout = String::from_utf8(output.stdout).unwrap();
  assert_eq!(stdout.lines().filter(|l| l.starts_with("[I] iso_a ")).count(), expected_a);
  assert_eq!(stdout.lines().filter(|l| l.starts_with("[I] iso_b ")).count(), expected_b);
  assert!(!stdout.contains("after-sd"));
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn file_exporter_coalescing_preserves_exact_rotation_boundaries_across_all_policies() {
  const HOUR_MS: u64 = 3_600_000;
  const MIN_MS: u64 = 60_000;
  let dir = TempDir::new("coalesce-rot-bounds");
  let base_cfg = block_cfg();
  let line_len = encode_record(FormatOptions::from_config(&base_cfg), &make_msg(1, 1, "r", LoggerType::Info, "line-000")).unwrap().len() as u64;

  // 1. Exact Size boundary: 2 lines/file (6 lines) and 10 lines/file (85 x 24B under 256B limit).
  {
    let sub = dir.path().join("size");
    let path = sub.join("s.log");
    let exp = file_exp(&path, base_cfg.clone(), RotationPolicy::Size(line_len * 2), None);
    for i in 0..6u64 {
      exp.export(&make_msg(i + 1, DAY_MS + i, "r", LoggerType::Info, &format!("line-{i:03}"))).unwrap();
    }
    exp.flush();
    exp.shutdown();
    let archives = list_rotated(&sub, "s.log.");
    assert_eq!(archives.len(), 2);
    for n in &archives {
      assert_eq!(read_lines(&sub.join(n)).len(), 2);
    }
    assert_eq!(read_lines(&path).len(), 2);
    assert_eq!(all_log_lines(&sub, &path, "s.log."), (0..6).map(|i| format!("[I] r line-{i:03}")).collect::<Vec<_>>());
  }
  {
    let sub = dir.path().join("size-85");
    let path = sub.join("sized.log");
    let exp = file_exp(&path, base_cfg.clone(), RotationPolicy::Size(256), None);
    for i in 0..85u64 {
      exp.export(&make_msg(i + 1, DAY_MS + i, "s", LoggerType::Info, &format!("r{i:03}-XXXXXXXXXXXX"))).unwrap();
    }
    exp.flush();
    exp.shutdown();
    let archives = list_rotated(&sub, "sized.log.");
    assert_eq!(archives.len(), 8);
    for n in &archives {
      assert_eq!(std::fs::read(sub.join(n)).unwrap().len(), 240);
    }
    assert!(std::fs::read(&path).unwrap().len() <= 256);
    assert_eq!(all_log_lines(&sub, &path, "sized.log.").len(), 85);
  }

  // 2. Daily, Hourly, Minutely crossing 3 time buckets in one un-flushed burst.
  for (label, policy, step_ms, counts) in
    [("daily", RotationPolicy::Daily, DAY_MS, [3usize, 4, 2]), ("hourly", RotationPolicy::Hourly, HOUR_MS, [3usize, 3, 2]), ("minutely", RotationPolicy::Minutely, MIN_MS, [2usize, 3, 2])]
  {
    let sub = dir.path().join(label);
    let path = sub.join("t.log");
    let exp = file_exp(&path, base_cfg.clone(), policy, None);
    let mut sn = 1u64;
    for (b, &cnt) in counts.iter().enumerate() {
      for j in 0..cnt {
        exp.export(&make_msg(sn, DAY_MS + (b as u64) * step_ms + j as u64, "r", LoggerType::Info, &format!("b{b}-i{j:02}"))).unwrap();
        sn += 1;
      }
    }
    exp.flush();
    exp.shutdown();
    let archives = list_rotated(&sub, "t.log.");
    assert_eq!(archives.len(), 2);
    for (b, n) in archives.iter().enumerate() {
      let lines = read_lines(&sub.join(n));
      assert_eq!(lines.len(), counts[b]);
      assert!(lines.iter().all(|l| l.contains(&format!("b{b}-"))));
    }
    let active = read_lines(&path);
    assert_eq!(active.len(), counts[2]);
    assert!(active.iter().all(|l| l.contains("b2-")));
  }

  // 3. Combined *OrSize policies triggering both size and time rotation.
  for (label, policy, step_ms) in [
    ("daily-or-size", RotationPolicy::DailyOrSize(line_len * 2), DAY_MS),
    ("hourly-or-size", RotationPolicy::HourlyOrSize(line_len * 2), HOUR_MS),
    ("minutely-or-size", RotationPolicy::MinutelyOrSize(line_len * 2), MIN_MS),
  ] {
    let sub = dir.path().join(label);
    let path = sub.join("c.log");
    let exp = file_exp(&path, base_cfg.clone(), policy, None);
    let (mut expected, mut sn) = (Vec::new(), 1u64);
    for b in 0..2u64 {
      for j in 0..3usize {
        let text = format!("b{b}-i0{j}x");
        exp.export(&make_msg(sn, DAY_MS + b * step_ms + j as u64, "r", LoggerType::Info, &text)).unwrap();
        expected.push(format!("[I] r {text}"));
        sn += 1;
      }
    }
    exp.flush();
    exp.shutdown();
    let archives = list_rotated(&sub, "c.log.");
    assert_eq!(archives.len(), 3);
    let files: Vec<_> = archives.iter().map(|n| sub.join(n)).chain(std::iter::once(path)).collect();
    let mut actual = Vec::new();
    for (idx, fp) in files.iter().enumerate() {
      let raw = std::fs::read_to_string(fp).unwrap();
      assert!(raw.len() as u64 <= line_len * 2);
      let lines: Vec<String> = raw.lines().map(str::to_owned).collect();
      assert_eq!(lines.len(), [2, 1, 2, 1][idx]);
      actual.extend(lines);
    }
    assert_eq!(actual, expected);
  }

  // 4. DailyOrSize under concurrent MT writers with mixed inline/owned payloads.
  let combo_sub = dir.path().join("combo-mt");
  let combo_path = combo_sub.join("combo.log");
  let combo_exp = file_exp(&combo_path, base_cfg, RotationPolicy::DailyOrSize(1_024), None);
  let big = "L".repeat(5_000);
  scope_barrier(4, |t| {
    for i in 0..40usize {
      let ts = if i < 20 { DAY_MS + i as u64 } else { 2 * DAY_MS + i as u64 };
      let body = if i % 15 == 0 { format!("t{t}-big-{i}-{big}") } else { format!("t{t}-small-{i:02}-payload") };
      combo_exp.export(&make_msg((t * 40 + i + 1) as u64, ts, "c", LoggerType::Info, &body)).unwrap();
    }
  });
  combo_exp.flush();
  combo_exp.shutdown();
  assert!(!list_rotated(&combo_sub, "combo.log.").is_empty());
  assert_eq!(all_log_lines(&combo_sub, &combo_path, "combo.log.").len(), 160);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn shared_console_exporter_block_mode_concurrent_shutdown_never_deadlocks() {
  const COUNTS_ENV: &str = "CORDIS_TEST_SHARED_BLOCK_SHUTDOWN_COUNTS";
  let dir = TempDir::new("shared-block-sd");
  let counts_path = dir.path().join("counts.txt");
  let output = run_child_env(
    "shared_console_exporter_block_mode_concurrent_shutdown_never_deadlocks",
    "CORDIS_TEST_SHARED_BLOCK_SHUTDOWN_CHILD",
    &[(COUNTS_ENV, counts_path.as_os_str())],
    Duration::from_secs(20),
    || {
      let (exp, sibling) = (ConsoleExporter::with_config(block_cfg()), ConsoleExporter::with_config(block_cfg()));
      exp.export(&make_msg(0, 0, "warm", LoggerType::Info, "init")).unwrap();
      exp.flush();
      let (b, entered, accepted, rejected, pad) = (Barrier::new(9), AtomicUsize::new(0), AtomicUsize::new(0), AtomicUsize::new(0), "B".repeat(2_048));
      let (ready_tx, ready_rx) = mpsc::sync_channel(1);
      std::thread::scope(|s| {
        for t in 0..8usize {
          let (exp, b, entered, accepted, rejected, ready_tx, pad) = (&exp, &b, &entered, &accepted, &rejected, ready_tx.clone(), &pad);
          s.spawn(move || {
            b.wait();
            for i in 0..1_500usize {
              if i == 16 && entered.fetch_add(1, Ordering::AcqRel) + 1 == 8 {
                let _ = ready_tx.try_send(());
              }
              let sn = (t * 1_500 + i + 1) as u64;
              match exp.export(&make_msg(sn, sn, "blksh", LoggerType::Info, &format!("t{t}-i{i:04}-{pad}"))) {
                Ok(()) => _ = accepted.fetch_add(1, Ordering::Relaxed),
                Err(e) => {
                  assert_eq!(e, "console exporter worker disconnected");
                  rejected.fetch_add(1, Ordering::Relaxed);
                }
              }
            }
          });
        }
        b.wait();
        ready_rx.recv_timeout(Duration::from_secs(5)).expect("writers did not reach shutdown readiness barrier in time");
        exp.shutdown();
      });
      assert_eq!(exp.export(&make_msg(999_999, 999_999, "blksh", LoggerType::Info, "post-sd")), Err("console exporter worker disconnected".into()));
      assert_eq!(exp.dropped_count(), 0);
      sibling.export(&make_msg(1, 1, "blksib", LoggerType::Info, "sibling-alive")).unwrap();
      sibling.shutdown();
      assert_eq!(sibling.last_error(), None);
      std::fs::write(std::env::var_os(COUNTS_ENV).unwrap(), format!("{}\n{}\n", accepted.load(Ordering::Acquire), rejected.load(Ordering::Acquire))).unwrap();
    },
  );
  let (accepted, rejected) = parse_two_usize(&counts_path);
  assert!(accepted > 0 && accepted + rejected == 8 * 1_500);
  let stdout_str = std::str::from_utf8(&output.stdout).unwrap();
  assert!(!stdout_str.contains("post-sd") && stdout_str.lines().any(|l| l == "[I] blksib sibling-alive"));
  assert_eq!(stdout_str.lines().filter(|l| l.starts_with("[I] blksh ")).count(), accepted);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn shared_console_exporter_many_siblings_preserve_independent_error_slots() {
  let output = run_child("shared_console_exporter_many_siblings_preserve_independent_error_slots", "CORDIS_TEST_MANY_SIBLING_SLOTS_CHILD", || {
    println!();
    let ok_exps: Vec<_> = (0..64).map(|_| ConsoleExporter::with_config(block_cfg())).collect();
    let bad_exp = ConsoleExporter::with_config(ExporterConfig::new().with_format(OutputFormat::Postcard).with_backpressure(BackpressureMode::Block));
    let bad_msg = make_msg(1, 1, "bad", LoggerType::Info, &"X".repeat(DEFAULT_MAX_ENCODED_BYTES + 64));
    let expected_err = bad_exp.export(&bad_msg).unwrap_err();
    scope_barrier(4, |t| {
      for round in 0..8usize {
        for (idx, exp) in ok_exps.iter().enumerate().filter(|(idx, _)| idx % 4 == t) {
          exp.export(&make_msg((round * 64 + idx) as u64, 1, "msib", if round % 2 == 0 { LoggerType::Info } else { LoggerType::Warn }, &format!("e{idx:02}-r{round}"))).unwrap();
        }
      }
    });
    for exp in &ok_exps {
      exp.flush();
      assert_eq!(exp.last_error(), None);
    }
    bad_exp.flush();
    assert_eq!(bad_exp.last_error().as_deref(), Some(expected_err.as_str()));
  });
  assert_eq!(std::str::from_utf8(&output.stdout).unwrap().lines().filter(|l| l.starts_with("[I] msib ")).count(), 256);
  assert_eq!(std::str::from_utf8(&output.stderr).unwrap().lines().filter(|l| l.starts_with("[W] msib ")).count(), 256);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn lossy_reclaims_stranded_shard_budgets_without_false_drops() {
  let dir = TempDir::new("lossy-reclaim");
  let path = dir.path().join("reclaim.log");
  const MAX_BYTES: usize = 4_096;
  let exp = Arc::new(file_exp(&path, lossy_cfg(256, MAX_BYTES), RotationPolicy::None, None));

  // Multiple threads each reserve batch budgets on distinct shards, then stop while the queue drains.
  scope_barrier(8, |t| {
    exp.export(&make_msg((t + 1) as u64, 1_700_000_000_000 + t as u64, "sh", LoggerType::Info, "seed")).unwrap();
  });
  exp.flush();
  assert_eq!((exp.dropped_count(), exp.last_error()), (0, None));

  // A large record approaching queue_max_bytes must succeed by reclaiming any stranded shard budgets.
  let near_max = "L".repeat(MAX_BYTES - 32);
  let near_msg = make_msg(100, 1_700_000_000_100, "big", LoggerType::Info, &near_max);
  let encoded_len = encode_record(FormatOptions::from_config(&exp.config()), &near_msg).unwrap().len();
  assert!(encoded_len <= MAX_BYTES && encoded_len > MAX_BYTES / 2, "unexpected encoded len {encoded_len}");
  exp.export(&near_msg).expect("near-max record on empty queue must not suffer false drop");
  exp.flush();
  assert_eq!((exp.dropped_count(), exp.last_error()), (0, None));

  // Even without an explicit flush between waves, another shard must reclaim idle reserves before dropping.
  scope_barrier(8, |t| {
    exp.export(&make_msg((200 + t) as u64, 1_700_000_000_200 + t as u64, "sh2", LoggerType::Info, "s")).unwrap();
  });
  exp.flush();
  let near_msg2 = make_msg(300, 1_700_000_000_300, "big2", LoggerType::Info, &near_max);
  exp.export(&near_msg2).expect("second near-max record must reclaim stranded shard reserves");

  // Oversized records (> queue_max_bytes) must still be rejected immediately in Lossy mode.
  let oversized = make_msg(301, 1_700_000_000_301, "over", LoggerType::Info, &"X".repeat(MAX_BYTES + 128));
  assert_eq!(exp.export(&oversized), Err("file exporter queue full; record dropped".into()));
  exp.flush();
  exp.shutdown();
  assert_eq!(exp.dropped_count(), 1);
  assert_eq!(read_lines(&path).len(), 18);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn error_slot_repeated_static_errors_advance_epoch_and_survive_stale_completion() {
  let dir = TempDir::new("err-slot-epoch");
  let path = dir.path().join("epoch.log");
  let exp = Arc::new(file_exp(&path, lossy_cfg(128, 512), RotationPolicy::None, None));
  let oversized = make_msg(1, 1, "drop", LoggerType::Info, &"O".repeat(1_024));

  // 1. Interleave initial static drop, queued valid records capturing stale epoch, and a newer static drop.
  for round in 0..64u64 {
    assert_eq!(exp.export(&oversized), Err("file exporter queue full; record dropped".into()));
    for i in 0..16u64 {
      let _ = exp.export(&make_msg(round * 100 + i + 2, round * 100 + i + 2, "ok", LoggerType::Info, "v"));
    }
    assert_eq!(exp.export(&oversized), Err("file exporter queue full; record dropped".into()));
    exp.flush();
    assert_eq!(exp.last_error().as_deref(), Some("file exporter queue full; record dropped"), "round {round}: stale queued write completion must not clear newer repeated static drop error");
  }

  // 2. Concurrent stress: static drop errors interleaved with valid writes and last_error() reads.
  scope_barrier(8, |t| {
    for i in 0..200usize {
      if t < 4 {
        let _ = exp.export(&oversized);
        if t == 0 {
          let _ = exp.last_error();
        }
      } else {
        let _ = exp.export(&make_msg((10_000 + (t - 4) * 200 + i) as u64, 1, "ok", LoggerType::Info, "ok"));
      }
    }
  });
  // Final static drop after concurrent burst must remain visible across flush.
  assert_eq!(exp.export(&oversized), Err("file exporter queue full; record dropped".into()));
  exp.flush();
  assert_eq!(exp.last_error().as_deref(), Some("file exporter queue full; record dropped"));
  // A subsequent clean write after flush must clear the error slot.
  exp.export(&make_msg(99_999, 1, "ok", LoggerType::Info, "recovered")).unwrap();
  exp.flush();
  assert_eq!(exp.last_error(), None);
  exp.shutdown();
}

#[test]
fn otel_span_nested_in_scope_and_panic_unwind_restores_parent() {
  let svc = service_clean();
  let cap = rec(LoggerLevel::Trace);
  svc.register_exporter(cap.clone());
  let log = svc.logger("trace:sync");

  assert_eq!(Span::current(), None);
  assert_eq!(SpanContext::current(), None);
  log.info(vec!["before".into()]);

  let root = Span::root();
  assert!(root.context().is_valid());
  assert!(root.context().is_sampled());
  assert_eq!(root.trace_flags(), TRACE_FLAG_SAMPLED);

  let child = root.child();
  assert_eq!(child.trace_id(), root.trace_id());
  assert_ne!(child.span_id(), root.span_id());
  assert_eq!(child.trace_flags(), root.trace_flags());

  let ret = root.in_scope(|| {
    assert_eq!(Span::current(), Some(root.clone()));
    log.info(vec!["in-root-1".into()]);

    let nested = Span::current_or_root();
    assert_eq!(nested.trace_id(), root.trace_id());
    assert_ne!(nested.span_id(), root.span_id());

    child.in_scope(|| {
      assert_eq!(Span::current(), Some(child.clone()));
      log.info_fields(vec!["in-child".into()], [("op", LogValue::from("db"))]);
    });

    assert_eq!(Span::current(), Some(root.clone()));
    log.info(vec!["in-root-after-child".into()]);

    let panic_span = root.child();
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
      panic_span.in_scope(|| {
        assert_eq!(Span::current(), Some(panic_span.clone()));
        log.warn(vec!["before-panic".into()]);
        panic!("simulated failure");
      });
    }));
    let err = res.expect_err("expected simulated failure panic");
    let msg = err.downcast_ref::<&str>().copied().or_else(|| err.downcast_ref::<String>().map(String::as_str));
    assert_eq!(msg, Some("simulated failure"));

    assert_eq!(Span::current(), Some(root.clone()));
    log.info(vec!["in-root-after-panic".into()]);
    42usize
  });

  assert_eq!(ret, 42);
  assert_eq!(Span::current(), None);
  log.info(vec!["after-unspanned".into()]);

  let snap = cap.snapshot();
  let root_t = (Some(root.trace_id()), Some(root.span_id()), TRACE_FLAG_SAMPLED);
  assert_eq!(snap.len(), 7);
  assert_eq!(span_of(&snap[0]), (None, None, 0));
  assert_eq!(span_of(&snap[1]), root_t);
  assert_eq!(span_of(&snap[2]), (Some(root.trace_id()), Some(child.span_id()), TRACE_FLAG_SAMPLED));
  assert_eq!(span_of(&snap[3]), root_t);
  assert!(snap[4].trace_id == Some(root.trace_id()) && snap[4].span_id != Some(root.span_id()));
  assert_eq!(span_of(&snap[5]), root_t);
  assert_eq!(span_of(&snap[6]), (None, None, 0));
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(flavor = "current_thread")]
async fn otel_instrument_isolates_interleaved_async_futures() {
  let svc = service_clean();
  let cap = rec(LoggerLevel::Trace);
  svc.register_exporter(cap.clone());

  let span_a = Span::new([0x01; 16], [0xA1; 8], TRACE_FLAG_SAMPLED);
  let span_b = Span::new([0x02; 16], [0xB2; 8], TRACE_FLAG_SAMPLED);
  let span_a_child = span_a.child();

  let log_a = svc.logger("async:a");
  let log_b = svc.logger("async:b");

  let span_a_child_inner = span_a_child.clone();
  let fut_a = async move {
    log_a.info(vec!["a-1".into()]);
    tokio::task::yield_now().await;
    async {
      log_a.info(vec!["a-child-1".into()]);
      tokio::task::yield_now().await;
      log_a.info(vec!["a-child-2".into()]);
    }
    .instrument(span_a_child_inner)
    .await;
    log_a.info(vec!["a-2".into()]);
  }
  .instrument(span_a.clone());

  let fut_b = async move {
    log_b.info(vec!["b-1".into()]);
    tokio::task::yield_now().await;
    log_b.info(vec!["b-2".into()]);
    tokio::task::yield_now().await;
    log_b.info(vec!["b-3".into()]);
  }
  .instrument(span_b.clone());

  let (ha, hb) = (tokio::spawn(fut_a), tokio::spawn(fut_b));
  ha.await.unwrap();
  hb.await.unwrap();

  assert_eq!(Span::current(), None);
  svc.logger("async:outside").info(vec!["outside".into()]);

  let snap = cap.snapshot();
  assert_eq!(snap.len(), 8);
  for m in &snap {
    let tag = m.args[0].as_str().unwrap();
    match tag {
      "a-1" | "a-2" => assert_eq!((m.trace_id, m.span_id, m.trace_flags), (Some(span_a.trace_id()), Some(span_a.span_id()), TRACE_FLAG_SAMPLED), "tag={tag}"),
      "a-child-1" | "a-child-2" => {
        assert_eq!((m.trace_id, m.span_id, m.trace_flags), (Some(span_a.trace_id()), Some(span_a_child.span_id()), TRACE_FLAG_SAMPLED), "tag={tag}")
      }
      "b-1" | "b-2" | "b-3" => assert_eq!((m.trace_id, m.span_id, m.trace_flags), (Some(span_b.trace_id()), Some(span_b.span_id()), TRACE_FLAG_SAMPLED), "tag={tag}"),
      "outside" => assert_eq!((m.trace_id, m.span_id, m.trace_flags), (None, None, 0), "tag={tag}"),
      other => panic!("unexpected tag {other}"),
    }
  }
}

#[test]
fn otel_trace_fields_format_pretty_json_and_postcard_roundtrip() {
  let tid: [u8; 16] = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10];
  let sid: [u8; 8] = [0x0a, 0x1b, 0x2c, 0x3d, 0x4e, 0x5f, 0x60, 0x71];
  let unspanned = msg_full(10, 1_700_000_000_000, "otel", LoggerType::Info, vec![LogValue::from("hello")], Bindings::from(BTreeMap::from([("k".into(), LogValue::from("v"))])));
  let spanned = Message { trace_id: Some(tid), span_id: Some(sid), trace_flags: TRACE_FLAG_SAMPLED, ..unspanned.clone() };

  let pretty_opts = fo(OutputFormat::Pretty, false, TimestampFormat::Iso8601, false);
  assert_eq!(enc_str(pretty_opts, &spanned), "[I] otel hello k=v trace_id=0123456789abcdeffedcba9876543210 span_id=0a1b2c3d4e5f6071\n");
  assert_eq!(enc_str(pretty_opts, &unspanned), "[I] otel hello k=v\n");

  let pc_spanned = encode_record(FormatOptions { format: OutputFormat::Postcard, ..pretty_opts }, &spanned).unwrap();
  let pc_unspanned = encode_record(FormatOptions { format: OutputFormat::Postcard, ..pretty_opts }, &unspanned).unwrap();
  assert_eq!((Message::from_postcard(&pc_spanned[4..]).unwrap(), Message::from_postcard(&pc_unspanned[4..]).unwrap()), (spanned.clone(), unspanned.clone()));
  assert_eq!(pc_spanned.len() - pc_unspanned.len(), 24, "Postcard must encode raw 16B trace_id + 8B span_id");

  #[cfg(feature = "json")]
  {
    let json_opts = FormatOptions { format: OutputFormat::Json, ..pretty_opts };
    let j_spanned = enc_json(json_opts, &spanned);
    assert_eq!(
      (&j_spanned["trace_id"], &j_spanned["span_id"], &j_spanned["trace_flags"]),
      (&serde_json::json!("0123456789abcdeffedcba9876543210"), &serde_json::json!("0a1b2c3d4e5f6071"), &serde_json::json!(1))
    );
    let j_unspanned = enc_json(json_opts, &unspanned);
    assert!(j_unspanned.get("trace_id").is_none() && j_unspanned.get("span_id").is_none() && j_unspanned.get("trace_flags").is_none());
  }
}

#[test]
fn otel_invalid_span_context_rejected_in_activation_child_and_formatting() {
  let svc = service_clean();
  let cap = rec(LoggerLevel::Trace);
  svc.register_exporter(cap.clone());
  let log = svc.logger("trace:invalid");

  let invalid_cases = [
    SpanContext::new([0; 16], [0; 8], 0),
    SpanContext::new([0; 16], [0; 8], TRACE_FLAG_SAMPLED),
    SpanContext::new([0; 16], [0xAB; 8], TRACE_FLAG_SAMPLED),
    SpanContext::new([0xCD; 16], [0; 8], TRACE_FLAG_SAMPLED),
  ];

  for ctx in invalid_cases {
    assert!(!ctx.is_valid());
    let invalid_span = Span::from_context(ctx);

    // 1. Entering an invalid span when no parent is active must not activate any context.
    invalid_span.in_scope(|| {
      assert_eq!(Span::current(), None);
      assert_eq!(SpanContext::current(), None);
      log.info(vec!["invalid-no-parent".into()]);
    });
    assert_eq!(Span::current(), None);

    // 2. Child derivation from an invalid context must produce a valid fresh root context.
    let derived = ctx.child();
    assert!(derived.is_valid());
    assert_ne!(derived.trace_id(), [0; 16]);
    assert_ne!(derived.span_id(), [0; 8]);
    assert_ne!(derived.trace_id(), [0xCD; 16], "invalid parent trace_id must not be inherited");
    let derived_span = invalid_span.child();
    assert!(derived_span.context().is_valid());
  }

  // 3. Entering an invalid span inside a valid active parent must preserve the parent across scope & drop.
  let root = Span::root();
  root.in_scope(|| {
    for ctx in invalid_cases {
      let invalid_span = Span::from_context(ctx);
      invalid_span.in_scope(|| {
        assert_eq!(Span::current(), Some(root.clone()));
        assert_eq!(SpanContext::current(), Some(root.context()));
        log.info(vec!["invalid-nested".into()]);
      });
      assert_eq!(Span::current(), Some(root.clone()));
    }

    // Out-of-order guard drop: dropping a no-op invalid guard while a valid child is active must not clear the child.
    let child = root.child();
    let invalid_guard = Span::from_context(invalid_cases[1]).enter();
    let child_guard = child.enter();
    assert_eq!(Span::current(), Some(child.clone()));
    drop(invalid_guard);
    assert_eq!(Span::current(), Some(child.clone()));
    log.info(vec!["child-after-invalid-guard-drop".into()]);
    drop(child_guard);
    assert_eq!(Span::current(), Some(root.clone()));
  });
  assert_eq!(Span::current(), None);

  let snap = cap.snapshot();
  assert_eq!(snap.len(), 9);
  for m in &snap[0..4] {
    assert_eq!((m.trace_id, m.span_id, m.trace_flags), (None, None, 0));
  }
  for m in &snap[4..8] {
    assert_eq!((m.trace_id, m.span_id, m.trace_flags), (Some(root.trace_id()), Some(root.span_id()), TRACE_FLAG_SAMPLED));
  }
  assert_eq!(snap[8].trace_id, Some(root.trace_id()));
  assert_ne!(snap[8].span_id, Some(root.span_id()));

  // 4. Direct Message with invalid all-zero / half-zero / mismatched trace fields must not leak into Pretty or JSON,
  //    while Postcard preserves all fields for exact serde round-trip parity.
  let base_msg = make_msg(1, 1_700_000_000_000, "otel", LoggerType::Info, "payload");
  let pretty_opts = fo(OutputFormat::Pretty, false, TimestampFormat::Iso8601, false);
  let postcard_opts = FormatOptions { format: OutputFormat::Postcard, ..pretty_opts };
  for (tid, sid) in [(Some([0; 16]), Some([0; 8])), (Some([0; 16]), Some([1; 8])), (Some([1; 16]), Some([0; 8])), (Some([1; 16]), None), (None, Some([1; 8])), (None, None)] {
    let bad = Message { trace_id: tid, span_id: sid, trace_flags: TRACE_FLAG_SAMPLED, ..base_msg.clone() };
    assert_eq!(enc_str(pretty_opts, &bad), "[I] otel payload\n");
    assert_eq!(span_of(&Message::from_postcard(&encode_record(postcard_opts, &bad).unwrap()[4..]).unwrap()), (tid, sid, TRACE_FLAG_SAMPLED));
    assert_eq!(span_of(&Message::from_postcard(&bad.to_postcard().unwrap()).unwrap()), (tid, sid, TRACE_FLAG_SAMPLED));
    #[cfg(feature = "json")]
    {
      let j = enc_json(FormatOptions { format: OutputFormat::Json, ..pretty_opts }, &bad);
      assert!(j.get("trace_id").is_none() && j.get("span_id").is_none() && j.get("trace_flags").is_none(), "invalid span leaked into JSON: {j}");
    }
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(flavor = "current_thread")]
async fn otel_invalid_instrument_preserves_valid_parent_span() {
  let svc = service_clean();
  let cap = rec(LoggerLevel::Trace);
  svc.register_exporter(cap.clone());
  let log = svc.logger("async:invalid");

  let parent = Span::new([0x11; 16], [0x22; 8], TRACE_FLAG_SAMPLED);
  let invalid = Span::new([0; 16], [0; 8], TRACE_FLAG_SAMPLED);

  async {
    log.info(vec!["outer-before".into()]);
    async {
      tokio::task::yield_now().await;
      log.info(vec!["inner-invalid".into()]);
    }
    .instrument(invalid)
    .await;
    log.info(vec!["outer-after".into()]);
  }
  .instrument(parent.clone())
  .await;

  let snap = cap.snapshot();
  assert_eq!(snap.len(), 3);
  for m in &snap {
    assert_eq!((m.trace_id, m.span_id, m.trace_flags), (Some(parent.trace_id()), Some(parent.span_id()), TRACE_FLAG_SAMPLED));
  }
}

#[cfg(feature = "json")]
#[test]
fn json_escapes_all_ascii_control_bytes_and_del() {
  let all_c0: String = (0x00u8..=0x1Fu8).map(char::from).collect();
  let mut bindings_map = BTreeMap::new();
  // Cover every SWAR 8-byte lane offset (0..8) plus short remainder (<8 bytes).
  for lane in 0..8usize {
    let mut s = "abcdefgh".to_owned();
    s.replace_range(lane..lane + 1, "\x00");
    bindings_map.insert(format!("lane{lane}"), LogValue::from(s));
  }
  bindings_map.insert("short\x01".into(), LogValue::from("x\x1fy\x7f"));
  bindings_map.insert("c0_all".into(), LogValue::from(all_c0.clone()));

  let msg = msg_full(
    7,
    1_700_000_000_000,
    "svc\x00\x07\x1b\x1f\x7fname",
    LoggerType::Info,
    vec![LogValue::from(all_c0.clone()), LogValue::from("del-\x7f-end"), LogValue::from("a\x08b\x09c\x0ad\x0ce\x0df")],
    Bindings::from(bindings_map),
  );

  let raw_bytes = encode_record(fo(OutputFormat::Json, false, TimestampFormat::Iso8601, false), &msg).unwrap();
  assert_eq!(raw_bytes.last(), Some(&b'\n'));
  let line_bytes = &raw_bytes[..raw_bytes.len() - 1];
  assert!(!line_bytes.iter().any(|&b| b < 0x20 || b == 0x7F), "raw JSON line must not contain unescaped ASCII control bytes or DEL: {:?}", String::from_utf8_lossy(line_bytes));

  let line = std::str::from_utf8(line_bytes).unwrap();
  for code in 0x00u8..=0x1Fu8 {
    let expected = match code {
      0x08 => "\\b".to_owned(),
      0x09 => "\\t".to_owned(),
      0x0A => "\\n".to_owned(),
      0x0C => "\\f".to_owned(),
      0x0D => "\\r".to_owned(),
      _ => format!("\\u00{code:02x}"),
    };
    assert!(line.contains(&expected), "expected escape {expected:?} for byte 0x{code:02x} in JSON: {line}");
  }
  assert!(line.contains("\\u007f"), "expected \\u007f escape for DEL in JSON: {line}");

  let parsed: serde_json::Value = serde_json::from_str(line).expect("escaped JSON must parse cleanly");
  assert_eq!(parsed["name"], "svc\x00\x07\x1b\x1f\x7fname");
  assert_eq!(parsed["args"][0], all_c0);
  assert_eq!(parsed["args"][1], "del-\x7f-end");
  assert_eq!(parsed["args"][2], "a\x08b\x09c\x0ad\x0ce\x0df");
  assert_eq!(parsed["bindings"]["short\x01"], "x\x1fy\x7f");
  assert_eq!(parsed["bindings"]["c0_all"], all_c0);
  for lane in 0..8usize {
    let mut expected = "abcdefgh".to_owned();
    expected.replace_range(lane..lane + 1, "\x00");
    assert_eq!(parsed["bindings"][format!("lane{lane}")], expected);
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn file_exporter_rotation_never_clobbers_existing_or_concurrent_archives() {
  let dir = TempDir::new("rot-atomic");
  let log_path = dir.path().join("svc.log");

  // 1. Pre-populate archive 000001 (regular file) and, on Unix, 000002 (symlink) to verify atomic hard_link skips both without clobbering.
  let existing_1 = dir.path().join("svc.log.1970-01-02.000001");
  std::fs::write(&existing_1, "preexisting-archive-1\n").unwrap();
  #[cfg(unix)]
  let victim = {
    let v = dir.path().join("victim.txt");
    std::fs::write(&v, "victim-intact\n").unwrap();
    symlink(&v, dir.path().join("svc.log.1970-01-02.000002")).unwrap();
    v
  };

  {
    let exp = file_exp(&log_path, block_cfg(), RotationPolicy::Size(40), None);
    exp.export(&make_msg(1, DAY_MS + 10, "r", LoggerType::Info, "first-record-padding-0123456789abcdef")).unwrap();
    exp.export(&make_msg(2, DAY_MS + 20, "r", LoggerType::Info, "second-record-padding-0123456789abcdef")).unwrap();
    exp.flush();
  }

  assert_eq!(std::fs::read_to_string(&existing_1).unwrap(), "preexisting-archive-1\n");
  #[cfg(unix)]
  assert_eq!(std::fs::read_to_string(&victim).unwrap(), "victim-intact\n");
  let expected_archive = if cfg!(unix) { "svc.log.1970-01-02.000003" } else { "svc.log.1970-01-02.000002" };
  let rotated = list_rotated(dir.path(), "svc.log.1970-01-02.");
  assert!(rotated.contains(&expected_archive.to_owned()), "expected {expected_archive} in {rotated:?}");
  assert!(std::fs::read_to_string(dir.path().join(expected_archive)).unwrap().contains("first-record-padding"));

  // 2. Concurrent rotations from two exporters sharing a log path must not clobber pre-existing or newly archived files.
  let race_dir = TempDir::new("rot-race");
  let race_path = race_dir.path().join("race.log");
  let sentinel = race_dir.path().join("race.log.1970-01-02.000001");
  std::fs::write(&sentinel, "sentinel-never-clobbered\n").unwrap();

  let e1 = file_exp(&race_path, block_cfg(), RotationPolicy::Size(32), None);
  let e2 = file_exp(&race_path, block_cfg(), RotationPolicy::Size(32), None);
  scope_barrier(2, |t| {
    let (e, base, name) = if t == 0 { (&e1, 100u64, "t1") } else { (&e2, 200u64, "t2") };
    for i in 0..15u64 {
      let _ = e.export(&make_msg(base + i, DAY_MS + i, name, LoggerType::Info, &format!("{name}-rec-{i:02}-0123456789abcdef")));
    }
    e.flush();
  });

  assert_eq!(std::fs::read_to_string(&sentinel).unwrap(), "sentinel-never-clobbered\n");
  let race_archives = list_rotated(race_dir.path(), "race.log.1970-01-02.");
  assert!(race_archives.len() > 1, "expected additional rotated archives beyond sentinel, got {race_archives:?}");
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn file_exporter_rotation_retry_cap_and_archive_scan_truncation() {
  // 1. Pre-existing 64 archives are preserved and rotation advances past them via directory scan.
  let cap_dir = TempDir::new("rot-retry-cap");
  let cap_path = cap_dir.path().join("cap.log");
  for seq in 1..=64u64 {
    std::fs::write(cap_dir.path().join(format!("cap.log.1970-01-02.{seq:06}")), format!("pre-{seq}\n")).unwrap();
  }
  {
    let exp = file_exp(&cap_path, block_cfg(), RotationPolicy::Size(32), None);
    exp.export(&make_msg(1, DAY_MS + 10, "r", LoggerType::Info, "first-record-padding-0123456789abcdef")).unwrap();
    exp.export(&make_msg(2, DAY_MS + 20, "r", LoggerType::Info, "second-record-padding-0123456789abcdef")).unwrap();
    exp.flush();
    assert_eq!(exp.last_error(), None);
  }
  assert_eq!(std::fs::read_to_string(cap_dir.path().join("cap.log.1970-01-02.000001")).unwrap(), "pre-1\n");
  assert_eq!(std::fs::read_to_string(cap_dir.path().join("cap.log.1970-01-02.000064")).unwrap(), "pre-64\n");
  assert!(std::fs::read_to_string(cap_dir.path().join("cap.log.1970-01-02.000065")).unwrap().contains("first-record-padding"));

  // 2. Production MAX_SCAN_DIR_ENTRIES (16_384) truncation end-to-end via FileExporter::new.
  let big_dir = TempDir::new("rot-trunc-16k");
  let big_path = big_dir.path().join("big.log");
  for i in 0..16_385usize {
    let _ = std::fs::File::create(big_dir.path().join(format!("z{i:05}"))).unwrap();
  }
  {
    let exp = file_exp(&big_path, block_cfg(), RotationPolicy::Size(32), Some(1));
    exp.export(&make_msg(1, DAY_MS + 10, "b", LoggerType::Info, "big-first-padding-0123456789abcdef")).unwrap();
    exp.export(&make_msg(2, DAY_MS + 20, "b", LoggerType::Info, "big-second-padding-0123456789abcdef")).unwrap();
    exp.flush();
    let err = exp.last_error().expect("16385+ entries must trigger MAX_SCAN_DIR_ENTRIES truncation error");
    assert!(err.contains("archive scan truncated after 16384 entries"), "unexpected 16k truncation error: {err}");
  }
}

#[test]
fn nested_log_value_array_object_parity_and_bounds() {
  assert!(size_of::<LogValue>() <= 32, "LogValue must stay <= 32 bytes");

  // Constructors, accessors, From conversions, and Display.
  let inner_obj = LogValue::from(BTreeMap::from([("flag".to_owned(), LogValue::Bool(true)), ("nil".to_owned(), LogValue::Null)]));
  let arr = LogValue::from(vec![LogValue::Int(-5), LogValue::from("two"), inner_obj.clone()]);
  assert_eq!(arr.as_array().map(<[LogValue]>::len), Some(3));
  assert_eq!(arr.as_object(), None);
  assert_eq!(arr.as_str(), None);
  assert_eq!(inner_obj.as_object().map(BTreeMap::len), Some(2));
  assert_eq!(inner_obj.as_array(), None);
  assert_eq!(arr.to_string(), "[-5, two, {flag: true, nil: null}]");

  // Nested args & bindings with control/bidi characters for pretty, JSON, and postcard round-trips.
  let nested_arg = LogValue::Object(BTreeMap::from([
    ("items".into(), LogValue::Array(vec![LogValue::from("plain"), LogValue::from("bad\r\n\x1b[31m\u{202E}rtl"), LogValue::Uint(99), LogValue::Float(1.25)])),
    ("k=space".into(), LogValue::Array(vec![])),
  ]));
  let nested_binding = LogValue::Array(vec![LogValue::Object(BTreeMap::from([("nested".into(), LogValue::from("ok\u{2066}v")), ("empty".into(), LogValue::Object(BTreeMap::new()))]))]);
  let msg = msg_full(77, 1_700_000_000_077, "nested:svc", LoggerType::Info, vec![LogValue::from("evt"), nested_arg], Bindings::from(BTreeMap::from([("ctx".into(), nested_binding)])));

  // Pretty format sanitizes nested control/bidi characters and preserves nested structure.
  let pretty = enc_str(fo(OutputFormat::Pretty, false, TimestampFormat::Iso8601, false), &msg);
  assert!(!pretty.contains('\r') && !pretty.contains('\x1b') && !pretty.contains('\u{202E}') && !pretty.contains('\u{2066}'));
  assert!(pretty.contains("{items=[plain, \"bad\\r\\n\\x1b[31m\\u{202e}rtl\", 99, 1.25], \"k=space\"=[]}"), "unexpected pretty output: {pretty}");
  assert!(pretty.contains("ctx=[{empty={}, nested=\"ok\\u{2066}v\"}]"), "unexpected pretty bindings: {pretty}");

  // Postcard round-trip (both to_postcard and framed encode_record match serde postcard wire format).
  let pc = msg.to_postcard().unwrap();
  assert_eq!(pc, postcard::to_allocvec(&msg).unwrap());
  assert_eq!(Message::from_postcard(&pc).unwrap(), msg);
  let framed = encode_record(fo(OutputFormat::Postcard, false, TimestampFormat::Iso8601, false), &msg).unwrap();
  let frame_len = u32::from_be_bytes(framed[..4].try_into().unwrap()) as usize;
  assert_eq!(&framed[4..4 + frame_len], pc.as_slice());

  // JSON format emits valid RFC 8259 nested arrays/objects and rolls back EncodeScratch on nested non-finite floats.
  #[cfg(feature = "json")]
  {
    let json_opts = fo(OutputFormat::Json, false, TimestampFormat::Iso8601, false);
    let parsed = enc_json(json_opts, &msg);
    assert_eq!(parsed["args"][1]["items"], serde_json::json!(["plain", "bad\r\n\x1b[31m\u{202E}rtl", 99, 1.25]));
    assert_eq!(parsed["args"][1]["k=space"], serde_json::json!([]));
    assert_eq!(parsed["bindings"]["ctx"], serde_json::json!([{"empty": {}, "nested": "ok\u{2066}v"}]));

    for bad_float in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
      let mut scratch = EncodeScratch::new(256);
      encode_record_into(json_opts, &msg, &mut scratch).unwrap();
      assert!(!scratch.as_bytes().is_empty());

      let bad_in_arg = msg_full(1, 0, "nf", LoggerType::Info, vec![LogValue::Array(vec![LogValue::Object(BTreeMap::from([("f".into(), LogValue::Float(bad_float))]))])], Bindings::default());
      let err = encode_record_into(json_opts, &bad_in_arg, &mut scratch).unwrap_err();
      assert!(err.contains("non-finite"), "expected non-finite error, got {err}");
      assert!(scratch.as_bytes().is_empty(), "EncodeScratch must be rolled back on nested non-finite arg");

      let bad_in_binding = msg_full(2, 0, "nf", LoggerType::Info, vec![LogValue::from("ok")], Bindings::from(BTreeMap::from([("b".into(), LogValue::Array(vec![LogValue::Float(bad_float)]))])));
      let err = encode_record_into(json_opts, &bad_in_binding, &mut scratch).unwrap_err();
      assert!(err.contains("non-finite"), "expected non-finite error, got {err}");
      assert!(scratch.as_bytes().is_empty(), "EncodeScratch must be rolled back on nested non-finite binding");
    }
  }

  // Depth bounds: depth == 128 accepted by encoders, depth == 129 rejected by pretty, JSON, postcard, and bounded Display.
  let make_nested_arr = |depth: usize| {
    let mut v = LogValue::Int(1);
    for _ in 0..depth {
      v = LogValue::Array(vec![v]);
    }
    v
  };
  let make_nested_obj = |depth: usize| {
    let mut v = LogValue::Int(1);
    for _ in 0..depth {
      v = LogValue::Object(BTreeMap::from([("k".into(), v)]));
    }
    v
  };

  let ok_depth_msg = msg_full(3, 0, "d128", LoggerType::Info, vec![make_nested_arr(DEFAULT_MAX_POSTCARD_DEPTH)], Bindings::default());
  assert!(encode_record(fo(OutputFormat::Pretty, false, TimestampFormat::Iso8601, false), &ok_depth_msg).is_ok());
  #[cfg(feature = "json")]
  {
    let j = encode_record(fo(OutputFormat::Json, false, TimestampFormat::Iso8601, false), &ok_depth_msg).unwrap();
    assert!(!j.is_empty());
  }
  assert!(ok_depth_msg.to_postcard().is_ok());

  let deep_arr = make_nested_arr(DEFAULT_MAX_POSTCARD_DEPTH + 1);
  let deep_obj = make_nested_obj(DEFAULT_MAX_POSTCARD_DEPTH + 1);
  assert!(deep_arr.to_string().contains("[...]"));
  assert!(deep_obj.to_string().contains("{...}"));

  for deep_msg in [
    msg_full(4, 0, "d129", LoggerType::Info, vec![deep_arr], Bindings::default()),
    msg_full(5, 0, "d129", LoggerType::Info, vec![LogValue::from("ok")], Bindings::from(BTreeMap::from([("o".into(), deep_obj)]))),
  ] {
    let mut scratch = EncodeScratch::new(256);
    let perr = encode_record_into(fo(OutputFormat::Pretty, false, TimestampFormat::Iso8601, false), &deep_msg, &mut scratch).unwrap_err();
    assert!(perr.contains("nesting depth"), "unexpected pretty depth error: {perr}");
    assert!(scratch.as_bytes().is_empty());

    #[cfg(feature = "json")]
    {
      let jerr = encode_record_into(fo(OutputFormat::Json, false, TimestampFormat::Iso8601, false), &deep_msg, &mut scratch).unwrap_err();
      assert!(jerr.contains("nesting depth"), "unexpected json depth error: {jerr}");
      assert!(scratch.as_bytes().is_empty());
    }

    let pc_err = encode_record_into(fo(OutputFormat::Postcard, false, TimestampFormat::Iso8601, false), &deep_msg, &mut scratch).unwrap_err();
    assert!(pc_err.contains("nesting depth"), "unexpected postcard depth error: {pc_err}");
    assert!(scratch.as_bytes().is_empty());
    assert_eq!(deep_msg.to_postcard(), Err(postcard::Error::SerdeSerCustom));

    let raw_pc = postcard::to_allocvec(&deep_msg).unwrap();
    assert_eq!(Message::from_postcard(&raw_pc), Err(PostcardDecodeError::Postcard(postcard::Error::SerdeDeCustom)), "postcard decode must reject nesting > MAX_LOG_VALUE_DEPTH");
  }
}

#[test]
fn named_spans_nested_scoping_precedence_and_panic_restore() {
  let svc = service_clean();
  let cap = rec(LoggerLevel::Trace);
  svc.register_exporter(cap.clone());

  let base_log = svc.logger("http:handler");
  let child_log = base_log.child([("shared", LogValue::from("logger-child")), ("logger_only", LogValue::from("from-logger")), ("all_four", LogValue::from("logger-child"))]);

  // Anonymous span has no name or fields.
  let anon = Span::root();
  assert_eq!(anon.name(), None);
  assert!(anon.fields().is_empty());
  assert_eq!(anon.field("k"), None);

  // Named root with duplicate keys (last-write-wins).
  let outer = Span::named_with_fields(
    "http:request",
    [
      ("req_id", LogValue::from("req-old")),
      ("req_id", LogValue::from("req-1")),
      ("outer_only", LogValue::from("outer")),
      ("inner_override", LogValue::from("outer")),
      ("shared", LogValue::from("outer")),
      ("all_four", LogValue::from("outer")),
    ],
  );
  assert_eq!(outer.name(), Some("http:request"));
  assert_eq!(outer.field("req_id"), Some(LogValue::from("req-1")));
  assert_eq!(outer.fields().len(), 5);

  outer.in_scope(|| {
    assert_eq!(Span::current(), Some(outer.clone()));
    base_log.info(vec!["in-outer".into()]);

    // Derive child via current_or_root_named_with_fields (inherits outer fields, overrides colliding keys).
    let inner = Span::current_or_root_named_with_fields(
      "db:query",
      [("inner_override", LogValue::from("inner")), ("inner_only", LogValue::Uint(7)), ("shared", LogValue::from("inner")), ("all_four", LogValue::from("inner"))],
    );
    assert_eq!(inner.trace_id(), outer.trace_id());
    assert_ne!(inner.span_id(), outer.span_id());
    assert_eq!(inner.name(), Some("db:query"));
    assert_eq!(inner.field("req_id"), Some(LogValue::from("req-1")));
    assert_eq!(inner.field("inner_override"), Some(LogValue::from("inner")));

    inner.in_scope(|| {
      assert_eq!(Span::current(), Some(inner.clone()));
      // 4-tier precedence: per-call > logger child > inner span > outer span.
      child_log.info_fields(vec!["in-inner-4tier".into()], [("all_four", LogValue::from("per-call")), ("call_only", LogValue::Bool(true))]);

      // Named child without extra fields inherits inner's fields without copying.
      let sub = Span::current_or_root_named("db:decode");
      assert_eq!(sub.name(), Some("db:decode"));
      assert_eq!(sub.fields(), inner.fields());
      sub.in_scope(|| {
        base_log.info(vec!["in-sub".into()]);
      });

      // Anonymous span nested inside named span clears span_name and span fields, then restores inner on drop.
      anon.in_scope(|| {
        assert_eq!(Span::current(), Some(anon.clone()));
        base_log.info(vec!["in-anon-nested".into()]);
      });
      assert_eq!(Span::current(), Some(inner.clone()));

      // Invalid named span must not disturb active inner span.
      let invalid_named = Span::from_context_named(SpanContext::new([0; 16], [0; 8], TRACE_FLAG_SAMPLED), "bad:span", [("bad", LogValue::from("x"))]);
      invalid_named.in_scope(|| {
        assert_eq!(Span::current(), Some(inner.clone()));
      });
      assert!(invalid_named.child_named_with_fields("fresh", [("k", LogValue::from("v"))]).field("bad").is_none());
    });

    // Panic unwind inside nested named span must restore outer context and metadata.
    let panic_child = outer.child_named_with_fields("panic:op", [("req_id", LogValue::from("req-panic")), ("extra", LogValue::Int(9))]);
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
      panic_child.in_scope(|| {
        assert_eq!(Span::current(), Some(panic_child.clone()));
        base_log.warn(vec!["before-panic".into()]);
        panic!("boom");
      });
    }));
    let err = res.expect_err("expected boom panic");
    let msg = err.downcast_ref::<&str>().copied().or_else(|| err.downcast_ref::<String>().map(String::as_str));
    assert_eq!(msg, Some("boom"));
    assert_eq!(Span::current(), Some(outer.clone()));
    base_log.info(vec!["after-panic".into()]);
  });

  assert_eq!(Span::current(), None);
  base_log.info(vec!["outside".into()]);

  // Named span with no fields via current_or_root_named outside any active span.
  let root_named_only = Span::current_or_root_named("standalone:job");
  assert_eq!(root_named_only.name(), Some("standalone:job"));
  assert!(root_named_only.fields().is_empty());
  root_named_only.in_scope(|| {
    base_log.info(vec!["in-standalone".into()]);
  });

  let snap = cap.snapshot();
  assert_eq!(snap.len(), 8);

  // [0] in-outer
  assert_eq!(snap[0].span_name.as_deref(), Some("http:request"));
  assert_eq!(snap[0].bindings.get("req_id"), Some(&LogValue::from("req-1")));
  assert_eq!(snap[0].bindings.get("inner_override"), Some(&LogValue::from("outer")));

  // [1] in-inner-4tier: verify Bindings::get, len, iter, eq, Pretty, JSON, and Postcard all resolve identical precedence.
  let m4 = &snap[1];
  assert_eq!(m4.span_name.as_deref(), Some("db:query"));
  let expected_map: BTreeMap<String, LogValue> = BTreeMap::from([
    ("all_four".into(), LogValue::from("per-call")),
    ("call_only".into(), LogValue::Bool(true)),
    ("inner_only".into(), LogValue::Uint(7)),
    ("inner_override".into(), LogValue::from("inner")),
    ("logger_only".into(), LogValue::from("from-logger")),
    ("outer_only".into(), LogValue::from("outer")),
    ("req_id".into(), LogValue::from("req-1")),
    ("shared".into(), LogValue::from("logger-child")),
  ]);
  assert_eq!(m4.bindings.len(), expected_map.len());
  for (k, v) in &expected_map {
    assert_eq!(m4.bindings.get(k), Some(v), "key={k}");
  }
  assert_eq!(m4.bindings.get("missing"), None);
  let iter_entries: Vec<(String, LogValue)> = m4.bindings.iter().map(|(k, v)| (k.to_owned(), v.clone())).collect();
  let expected_entries: Vec<(String, LogValue)> = expected_map.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
  assert_eq!(iter_entries, expected_entries);
  assert_eq!(m4.bindings, Bindings::from(expected_map.clone()));

  let pretty_opts = fo(OutputFormat::Pretty, false, TimestampFormat::Iso8601, false);
  let pretty = enc_str(pretty_opts, m4);
  assert!(
    pretty.contains("all_four=per-call call_only=true inner_only=7 inner_override=inner logger_only=from-logger outer_only=outer req_id=req-1 shared=logger-child span_name=db:query trace_id="),
    "unexpected pretty: {pretty}"
  );

  let pc = m4.to_postcard().unwrap();
  assert_eq!(pc, postcard::to_allocvec(m4.as_ref()).unwrap());
  let decoded = Message::from_postcard(&pc).unwrap();
  assert_eq!(decoded, **m4);
  assert_eq!(decoded.span_name.as_deref(), Some("db:query"));

  #[cfg(feature = "json")]
  {
    let j = enc_json(FormatOptions { format: OutputFormat::Json, ..pretty_opts }, m4);
    assert_eq!(j["span_name"], "db:query");
    assert_eq!(
      j["bindings"],
      serde_json::json!({
        "all_four": "per-call",
        "call_only": true,
        "inner_only": 7,
        "inner_override": "inner",
        "logger_only": "from-logger",
        "outer_only": "outer",
        "req_id": "req-1",
        "shared": "logger-child",
      })
    );
  }

  // [2] in-sub
  assert_eq!(snap[2].span_name.as_deref(), Some("db:decode"));
  assert_eq!(snap[2].bindings.get("inner_override"), Some(&LogValue::from("inner")));
  assert_eq!(snap[2].bindings.get("req_id"), Some(&LogValue::from("req-1")));

  // [3] in-anon-nested
  assert_eq!(snap[3].span_name, None);
  assert!(snap[3].bindings.is_empty());
  assert_eq!(span_of(&snap[3]), (Some(anon.trace_id()), Some(anon.span_id()), TRACE_FLAG_SAMPLED));

  // [4] before-panic
  assert_eq!(snap[4].span_name.as_deref(), Some("panic:op"));
  assert_eq!(snap[4].bindings.get("req_id"), Some(&LogValue::from("req-panic")));
  assert_eq!(snap[4].bindings.get("extra"), Some(&LogValue::Int(9)));

  // [5] after-panic (restored to outer!)
  assert_eq!(snap[5].span_name.as_deref(), Some("http:request"));
  assert_eq!(snap[5].bindings.get("req_id"), Some(&LogValue::from("req-1")));
  assert_eq!(snap[5].bindings.get("extra"), None);

  // [6] outside
  assert_eq!(snap[6].span_name, None);
  assert!(snap[6].bindings.is_empty());
  assert_eq!(span_of(&snap[6]), (None, None, 0));

  // [7] in-standalone
  assert_eq!(snap[7].span_name.as_deref(), Some("standalone:job"));
  assert!(snap[7].bindings.is_empty());

  // Shadowed non-finite float in span field must pass JSON serialization when overridden.
  #[cfg(feature = "json")]
  {
    let inf_span = Span::named_with_fields("float:span", [("bad", LogValue::Float(f64::INFINITY)), ("ok", LogValue::Int(1))]);
    let cap2 = rec(LoggerLevel::Trace);
    let svc2 = service_clean();
    svc2.register_exporter(cap2.clone());
    let l2 = svc2.logger("f");
    inf_span.in_scope(|| {
      l2.info_fields(vec!["shadowed".into()], [("bad", LogValue::Int(42))]);
    });
    let j = enc_json(fo(OutputFormat::Json, false, TimestampFormat::Iso8601, false), &cap2.snapshot()[0]);
    assert_eq!(j["span_name"], "float:span");
    assert_eq!(j["bindings"], serde_json::json!({"bad": 42, "ok": 1}));
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(flavor = "current_thread")]
async fn named_spans_async_instrument_interleaved_and_nested() {
  let svc = service_clean();
  let cap = rec(LoggerLevel::Trace);
  svc.register_exporter(cap.clone());
  let log = svc.logger("async:svc");

  let span_a = Span::from_context_named(SpanContext::new([0x11; 16], [0xA1; 8], TRACE_FLAG_SAMPLED), "req:a", [("tenant", LogValue::from("acme")), ("stage", LogValue::from("entry"))]);
  let span_a_child = span_a.child_named_with_fields("req:a:db", [("stage", LogValue::from("db")), ("table", LogValue::from("users"))]);
  let span_b = Span::from_context_named(SpanContext::new([0x22; 16], [0xB2; 8], TRACE_FLAG_SAMPLED), "req:b", [("tenant", LogValue::from("globex"))]);

  let log_a = log.clone();
  let fut_a = async move {
    log_a.info(vec!["a-1".into()]);
    tokio::task::yield_now().await;
    async {
      log_a.info(vec!["a-child-1".into()]);
      tokio::task::yield_now().await;
      log_a.info(vec!["a-child-2".into()]);
    }
    .instrument(span_a_child)
    .await;
    log_a.info(vec!["a-2".into()]);
  }
  .instrument(span_a);

  let log_b = log.clone();
  let fut_b = async move {
    log_b.info(vec!["b-1".into()]);
    tokio::task::yield_now().await;
    log_b.info(vec!["b-2".into()]);
  }
  .instrument(span_b);

  let (ha, hb) = (tokio::spawn(fut_a), tokio::spawn(fut_b));
  ha.await.unwrap();
  hb.await.unwrap();
  assert_eq!(Span::current(), None);

  let snap = cap.snapshot();
  assert_eq!(snap.len(), 6);
  for m in &snap {
    match m.args[0].as_str().unwrap() {
      "a-1" | "a-2" => {
        assert_eq!(m.span_name.as_deref(), Some("req:a"));
        assert_eq!(m.bindings.get("tenant"), Some(&LogValue::from("acme")));
        assert_eq!(m.bindings.get("stage"), Some(&LogValue::from("entry")));
        assert_eq!(m.bindings.get("table"), None);
      }
      "a-child-1" | "a-child-2" => {
        assert_eq!(m.span_name.as_deref(), Some("req:a:db"));
        assert_eq!(m.bindings.get("tenant"), Some(&LogValue::from("acme")));
        assert_eq!(m.bindings.get("stage"), Some(&LogValue::from("db")));
        assert_eq!(m.bindings.get("table"), Some(&LogValue::from("users")));
      }
      "b-1" | "b-2" => {
        assert_eq!(m.span_name.as_deref(), Some("req:b"));
        assert_eq!(m.bindings.get("tenant"), Some(&LogValue::from("globex")));
        assert_eq!(m.bindings.get("stage"), None);
      }
      other => panic!("unexpected tag {other}"),
    }
  }
}

#[test]
fn named_spans_format_pretty_json_postcard_and_sanitization() {
  let tid: [u8; 16] = [0x01; 16];
  let sid: [u8; 8] = [0x02; 8];
  let base = msg_full(1, 1_700_000_000_000, "svc", LoggerType::Info, vec![LogValue::from("hi")], Bindings::default());
  let anon = Message { trace_id: Some(tid), span_id: Some(sid), trace_flags: TRACE_FLAG_SAMPLED, span_name: None, ..base.clone() };
  let named = Message { trace_id: Some(tid), span_id: Some(sid), trace_flags: TRACE_FLAG_SAMPLED, span_name: Some(Arc::from("op k=v\r\n\u{202E}rtl")), ..base.clone() };
  let invalid_named = Message { trace_id: Some([0; 16]), span_id: Some(sid), trace_flags: TRACE_FLAG_SAMPLED, span_name: Some(Arc::from("leaked")), ..base };

  let pretty_opts = fo(OutputFormat::Pretty, false, TimestampFormat::Iso8601, false);
  assert!(!enc_str(pretty_opts, &anon).contains("span_name="));
  let pretty_named = enc_str(pretty_opts, &named);
  assert!(pretty_named.contains("span_name=\"op k=v\\r\\n\\u{202e}rtl\" trace_id="), "unexpected pretty_named: {pretty_named}");
  assert_eq!(enc_str(pretty_opts, &invalid_named), "[I] svc hi\n");

  // Postcard round-trip for named, anonymous, and invalid-span messages.
  assert_eq!(Message::from_postcard(&named.to_postcard().unwrap()).unwrap(), named);
  assert_eq!(named.to_postcard().unwrap(), postcard::to_allocvec(&named).unwrap());
  assert_eq!(Message::from_postcard(&anon.to_postcard().unwrap()).unwrap(), anon);
  assert_eq!(Message::from_postcard(&invalid_named.to_postcard().unwrap()).unwrap(), invalid_named);

  #[cfg(feature = "json")]
  {
    let json_opts = FormatOptions { format: OutputFormat::Json, ..pretty_opts };
    let j_anon = enc_json(json_opts, &anon);
    assert!(j_anon.get("span_name").is_none());
    let j_named = enc_json(json_opts, &named);
    assert_eq!(j_named["span_name"], "op k=v\r\n\u{202E}rtl");
    let j_inv = enc_json(json_opts, &invalid_named);
    assert!(j_inv.get("span_name").is_none());
  }
}

#[test]
fn named_spans_enforce_bounds_and_share_parent_chain_without_cloning() {
  // 1. UTF-8-safe span name capping across all named constructors.
  let long_utf8_name = format!("{}日", "a".repeat(MAX_SPAN_NAME_BYTES - 1));
  assert!(long_utf8_name.len() > MAX_SPAN_NAME_BYTES);
  let ctx = SpanContext::new([0x44; 16], [0x55; 8], TRACE_FLAG_SAMPLED);

  let s_named = Span::named(long_utf8_name.as_str());
  let s_named_f = Span::named_with_fields(long_utf8_name.as_str(), [("k", LogValue::Int(1))]);
  let s_ctx = Span::from_context_named(ctx, long_utf8_name.as_str(), [("k", LogValue::Int(1))]);
  let s_child = s_named_f.child_named(long_utf8_name.as_str());
  let s_child_f = s_named_f.child_named_with_fields(long_utf8_name.as_str(), [("k2", LogValue::Int(2))]);
  let (s_cur, s_cur_f) = s_named_f.in_scope(|| (Span::current_or_root_named(long_utf8_name.as_str()), Span::current_or_root_named_with_fields(long_utf8_name.as_str(), [("k3", LogValue::Int(3))])));
  for sp in [&s_named, &s_named_f, &s_ctx, &s_child, &s_child_f, &s_cur, &s_cur_f] {
    let n = sp.name().unwrap();
    assert_eq!(n.len(), MAX_SPAN_NAME_BYTES - 1, "3-byte UTF-8 char straddling cap must not split");
    assert!(n.is_char_boundary(n.len()));
  }

  // 2. Oversized keys (> MAX_SPAN_KEY_BYTES) are dropped (never truncated) and LogValue nesting depth is capped.
  let long_key = format!("{}é", "k".repeat(MAX_SPAN_KEY_BYTES - 1));
  let valid_key = "k".repeat(MAX_SPAN_KEY_BYTES - 1);
  let mut deep_arr = LogValue::Int(7);
  for _ in 0..(MAX_SPAN_VALUE_DEPTH + 6) {
    deep_arr = LogValue::Array(vec![deep_arr]);
  }
  let mut deep_obj = LogValue::Int(9);
  for _ in 0..(MAX_SPAN_VALUE_DEPTH + 6) {
    deep_obj = LogValue::Object(BTreeMap::from([(valid_key.clone(), deep_obj), (long_key.clone(), LogValue::Int(99))]));
  }
  let bounded = Span::named_with_fields("bounded", [(long_key.clone(), LogValue::Int(1)), (valid_key.clone(), deep_arr), ("obj".to_owned(), deep_obj)]);
  assert!(bounded.field(&long_key).is_none(), "oversized key must be dropped");
  let stored_arr = bounded.field(&valid_key).expect("valid key must be present and not overwritten");
  assert!(value_depth(&stored_arr) <= MAX_SPAN_VALUE_DEPTH, "array depth must be <= {MAX_SPAN_VALUE_DEPTH}, got {}", value_depth(&stored_arr));
  let stored_obj = bounded.field("obj").expect("obj key must be present");
  assert!(value_depth(&stored_obj) <= MAX_SPAN_VALUE_DEPTH, "object depth must be <= {MAX_SPAN_VALUE_DEPTH}, got {}", value_depth(&stored_obj));
  assert!(stored_obj.as_object().unwrap().contains_key(&valid_key));
  assert!(!stored_obj.as_object().unwrap().contains_key(&long_key), "nested oversized object key must be dropped");

  // 3. Field count cap on a single span.
  let many = Span::named_with_fields("many", (0..(MAX_SPAN_FIELDS + 50)).map(|i| (format!("f{i:03}"), LogValue::Uint(i as u64))));
  assert_eq!(many.fields().len(), MAX_SPAN_FIELDS);
  assert!(many.field("f000").is_some());
  assert!(many.field(&format!("f{:03}", MAX_SPAN_FIELDS - 1)).is_some());
  assert!(many.field(&format!("f{:03}", MAX_SPAN_FIELDS)).is_none());

  // 4. Chain depth cap (MAX_SPAN_CHAIN_DEPTH).
  let mut chain = Span::named_with_fields("d0", [("d00", LogValue::Uint(0))]);
  for d in 1..(MAX_SPAN_CHAIN_DEPTH + 5) {
    chain = chain.child_named_with_fields(format!("d{d}"), [(format!("d{d:02}"), LogValue::Uint(d as u64))]);
  }
  assert_eq!(chain.fields_chain_depth(), MAX_SPAN_CHAIN_DEPTH);
  assert_eq!(chain.fields().len(), MAX_SPAN_CHAIN_DEPTH);
  assert_eq!(chain.field("d00"), Some(LogValue::Uint(0)));
  assert_eq!(chain.field(&format!("d{:02}", MAX_SPAN_CHAIN_DEPTH - 1)), Some(LogValue::Uint((MAX_SPAN_CHAIN_DEPTH - 1) as u64)));
  assert_eq!(chain.field(&format!("d{:02}", MAX_SPAN_CHAIN_DEPTH)), None);

  // 5. O(1) parent Arc sharing without cloning + child-overrides-parent semantics.
  let parent = Span::named_with_fields("parent", [("a", LogValue::Int(1)), ("b", LogValue::Int(2))]);
  assert_eq!(parent.fields_strong_count(), 1);
  assert_eq!(parent.fields_chain_depth(), 1);

  let child = parent.child_named_with_fields("child", [("b", LogValue::Int(20)), ("c", LogValue::Int(30))]);
  assert_eq!(parent.fields_strong_count(), 2, "child must share parent's SpanFieldNode Arc in O(1)");
  assert_eq!(child.fields_chain_depth(), 2);
  assert_eq!(child.field("a"), Some(LogValue::Int(1)));
  assert_eq!(child.field("b"), Some(LogValue::Int(20)));
  assert_eq!(child.field("c"), Some(LogValue::Int(30)));
  assert_eq!(child.fields().len(), 3);
  let child_fields = child.fields();
  let pairs: Vec<(&str, &LogValue)> = child_fields.iter().collect();
  assert_eq!(pairs, vec![("a", &LogValue::Int(1)), ("b", &LogValue::Int(20)), ("c", &LogValue::Int(30))]);
  drop(child_fields);

  // Verify multi-node span chain integrates cleanly with Bindings (4-tier precedence).
  {
    let svc = service_clean();
    let cap = rec(LoggerLevel::Trace);
    svc.register_exporter(cap.clone());
    let log = svc.logger("chain:svc").child([("c", LogValue::Int(300)), ("d", LogValue::Int(400))]);
    child.in_scope(|| {
      log.info_fields(vec!["ok".into()], [("d", LogValue::Int(4000)), ("e", LogValue::Int(5000))]);
    });
    let snap = cap.snapshot();
    let m = &snap[0];
    assert_eq!(m.bindings.len(), 5);
    assert_eq!(m.bindings.iter().collect::<Vec<_>>(), vec![("a", &LogValue::Int(1)), ("b", &LogValue::Int(20)), ("c", &LogValue::Int(300)), ("d", &LogValue::Int(4000)), ("e", &LogValue::Int(5000))]);
    assert_eq!(Message::from_postcard(&m.to_postcard().unwrap()).unwrap(), **m);
  }
  drop(child);
  assert_eq!(parent.fields_strong_count(), 1, "dropping child and recorded message must release shared parent Arc");
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn tls_pool_drops_oversized_span_and_logger_bindings_immediately() {
  std::thread::spawn(|| {
    let svc = service_clean();
    svc.register_exporter(Arc::new(NoopExporter(ExporterConfig::new().with_default_level(LoggerLevel::Trace.as_u8()))));
    let base = svc.logger("tls:test");

    // Small span (<= entry cap and <= byte cap) is retained in TLS pool slot.
    let small_span = Span::named_with_fields("small", [("k", LogValue::from("v"))]);
    assert_eq!(small_span.fields_strong_count(), 1);
    small_span.in_scope(|| base.info(vec!["small-span".into()]));
    assert_eq!(small_span.fields_strong_count(), 2, "small span Arc should be retained in TLS pool");

    // Oversized-by-bytes span (> MAX_TLS_POOL_BINDING_BYTES, 1 entry) is dropped immediately on clear_keep_capacity.
    let big_payload = "X".repeat(MAX_TLS_POOL_BINDING_BYTES + 1024);
    let big_span = Span::named_with_fields("big-bytes", [("blob", LogValue::from(big_payload.as_str()))]);
    assert_eq!(big_span.fields_strong_count(), 1);
    big_span.in_scope(|| base.info(vec!["big-span".into()]));
    assert_eq!(big_span.fields_strong_count(), 1, "oversized-by-bytes span Arc must be dropped from TLS pool");

    // Oversized-by-count span (> MAX_TLS_POOL_BINDING_ENTRIES, tiny values) is dropped immediately.
    let many_span = Span::named_with_fields("many-entries", (0..(MAX_TLS_POOL_BINDING_ENTRIES + 2)).map(|i| (format!("k{i:02}"), LogValue::Int(i as i64))));
    assert_eq!(many_span.fields_strong_count(), 1);
    many_span.in_scope(|| base.info(vec!["many-span".into()]));
    assert_eq!(many_span.fields_strong_count(), 1, "oversized-by-count span Arc must be dropped from TLS pool");

    // Small logger child is retained in TLS pool slot.
    let small_log = base.child([("k", LogValue::from("v"))]);
    assert_eq!(small_log.flat_bindings_strong_count(), 1);
    small_log.info(vec!["small-log".into()]);
    assert_eq!(small_log.flat_bindings_strong_count(), 2, "small logger bindings Arc should be retained in TLS pool");

    // Oversized-by-bytes logger child (> MAX_TLS_POOL_BINDING_BYTES) is dropped immediately.
    let big_log = base.child([("blob", LogValue::from(big_payload.as_str()))]);
    assert_eq!(big_log.flat_bindings_strong_count(), 1);
    big_log.info(vec!["big-log".into()]);
    assert_eq!(big_log.flat_bindings_strong_count(), 1, "oversized-by-bytes logger bindings Arc must be dropped from TLS pool");

    // Oversized-by-count logger child (> MAX_TLS_POOL_BINDING_ENTRIES) is dropped immediately.
    let many_log = base.child((0..(MAX_TLS_POOL_BINDING_ENTRIES + 2)).map(|i| (format!("k{i:02}"), LogValue::Int(i as i64))));
    assert_eq!(many_log.flat_bindings_strong_count(), 1);
    many_log.info(vec!["many-log".into()]);
    assert_eq!(many_log.flat_bindings_strong_count(), 1, "oversized-by-count logger bindings Arc must be dropped from TLS pool");
  })
  .join()
  .unwrap();
}

#[test]
fn serde_codecs_wire_compat_depth_limits_and_non_finite_rejection() {
  let svc = service_clean();
  let cap = rec(LoggerLevel::Trace);
  svc.register_exporter(cap.clone());

  let outer = Span::named_with_fields("http:req", [("env", LogValue::from("prod")), ("shared", LogValue::from("outer"))]);
  let inner = outer.child_named_with_fields("db:exec", [("shared", LogValue::from("inner")), ("rows", LogValue::Uint(42))]);
  let log = svc.logger("codec:svc").child([("svc_k", LogValue::Bool(true))]);
  inner.in_scope(|| {
    log.info_fields(vec![LogValue::from("done"), LogValue::Int(-7), LogValue::Float(2.5)], [("call_k", LogValue::Null)]);
  });
  let msg = &cap.snapshot()[0];

  // Postcard wire compatibility: to_postcard == postcard::to_allocvec and framed encode_record round-trips.
  let pc = msg.to_postcard().unwrap();
  assert_eq!(pc, postcard::to_allocvec(msg.as_ref()).unwrap());
  assert_eq!(Message::from_postcard(&pc).unwrap(), **msg);
  let framed = encode_record(fo(OutputFormat::Postcard, true, TimestampFormat::Iso8601, false), msg).unwrap();
  let flen = u32::from_be_bytes(framed[..4].try_into().unwrap()) as usize;
  assert_eq!(&framed[4..4 + flen], pc.as_slice());

  // Depth limit boundary (128 ok, 129 rejected) for postcard and JSON.
  let mk_depth = |d: usize| {
    let mut v = LogValue::Bool(true);
    for _ in 0..d {
      v = LogValue::Array(vec![v]);
    }
    v
  };
  let ok_msg = msg_full(1, 1_700_000_000_000, "d", LoggerType::Info, vec![mk_depth(DEFAULT_MAX_POSTCARD_DEPTH)], Bindings::default());
  let bad_msg = msg_full(2, 1_700_000_000_000, "d", LoggerType::Info, vec![mk_depth(DEFAULT_MAX_POSTCARD_DEPTH + 1)], Bindings::default());
  assert!(ok_msg.to_postcard().is_ok());
  assert_eq!(bad_msg.to_postcard(), Err(postcard::Error::SerdeSerCustom));

  #[cfg(feature = "json")]
  {
    let j = enc_json(fo(OutputFormat::Json, true, TimestampFormat::EpochMs, false), msg);
    assert_eq!(j["name"], "codec:svc");
    assert_eq!(j["type"], "info");
    assert_eq!(j["span_name"], "db:exec");
    assert_eq!(j["trace_flags"], TRACE_FLAG_SAMPLED);
    assert_eq!(j["bindings"], serde_json::json!({"call_k": null, "env": "prod", "rows": 42, "shared": "inner", "svc_k": true}));

    assert!(encode_record(fo(OutputFormat::Json, false, TimestampFormat::Iso8601, false), &ok_msg).is_ok());
    let mut scratch = EncodeScratch::new(256);
    assert!(encode_record_into(fo(OutputFormat::Json, false, TimestampFormat::Iso8601, false), &bad_msg, &mut scratch).unwrap_err().contains("nesting depth"));
    assert!(scratch.as_bytes().is_empty());

    for bad_f in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
      let nf = msg_full(3, 0, "nf", LoggerType::Warn, vec![LogValue::Float(bad_f)], Bindings::default());
      assert!(encode_record_into(fo(OutputFormat::Json, false, TimestampFormat::Iso8601, false), &nf, &mut scratch).unwrap_err().contains("non-finite"));
      assert!(scratch.as_bytes().is_empty());
    }
  }
}

fn service_default_buffered() -> LoggerService {
  let svc = LoggerService::with_buffer_capacity(1000);
  if let Some(id) = svc.console_exporter_id() {
    svc.remove_exporter(id);
  }
  svc.refresh_env_log_filter_from(|_| None);
  svc
}

fn msg_texts(msgs: &[Arc<Message>]) -> Vec<&str> {
  msgs.iter().filter_map(|m| m.args.first().and_then(LogValue::as_str)).collect()
}

#[test]
fn dispatch_single_exporter_stricter_than_default_ring_buffer() {
  // Default buffering enabled (capacity 1000, fallback Info) with a stricter single exporter (Error)
  // and a target-scoped env filter so GATE_HAS_TARGETS is active and cached-epoch hits occur.
  let svc = service_default_buffered();
  svc.set_level_filter(Some(LogLevelFilter::parse("info,app:noisy=debug").unwrap()));
  let strict = rec(LoggerLevel::Error);
  svc.register_exporter(strict.clone());

  let log = svc.logger("app:noisy");
  // Emit multiple times at each level so repeated calls exercise target level_cache (known_epoch == snap.epoch).
  for pass in ["p1", "p2"] {
    log.error(vec![format!("err-{pass}").into()]);
    log.warn(vec![format!("warn-{pass}").into()]);
    log.info(vec![format!("info-{pass}").into()]);
    log.info_fields(vec![format!("info-fields-{pass}").into()], [("k", LogValue::from("v"))]);
    log.debug(vec![format!("dbg-{pass}").into()]);
    log.trace(vec![format!("trace-{pass}").into()]);
  }

  let exported = strict.snapshot();
  assert_eq!(msg_texts(&exported), vec!["err-p1", "err-p2"]);

  let history = svc.history();
  assert_eq!(msg_texts(&history), vec!["err-p1", "warn-p1", "info-p1", "info-fields-p1", "dbg-p1", "err-p2", "warn-p2", "info-p2", "info-fields-p2", "dbg-p2"]);

  // Also test a target-compiled stricter single exporter without an env filter (default buffer Info).
  let svc2 = service_default_buffered();
  let cfg = ExporterConfig { levels: LogLevelFilter::parse("error,app=warn"), ..ExporterConfig::default() };
  let compiled_strict = Arc::new(RecordingExporter::new(cfg));
  svc2.register_exporter(compiled_strict.clone());

  let app_log = svc2.logger("app:svc");
  for pass in ["a1", "a2"] {
    app_log.warn(vec![format!("w-{pass}").into()]);
    app_log.info(vec![format!("i-{pass}").into()]);
    app_log.debug(vec![format!("d-{pass}").into()]);
  }
  assert_eq!(msg_texts(&compiled_strict.snapshot()), vec!["w-a1", "w-a2"]);
  assert_eq!(msg_texts(&svc2.history()), vec!["w-a1", "i-a1", "w-a2", "i-a2"]);
}

#[test]
fn dispatch_verbose_exporter_does_not_pollute_ring_buffer_single_and_multi() {
  // Single-exporter setup: exporter allows Trace, ring buffer defaults to Info.
  let svc = service_default_buffered();
  let verbose = rec(LoggerLevel::Trace);
  svc.register_exporter(verbose.clone());

  let log = svc.logger("worker");
  for pass in ["s1", "s2"] {
    log.error(vec![format!("err-{pass}").into()]);
    log.warn(vec![format!("warn-{pass}").into()]);
    log.info(vec![format!("info-{pass}").into()]);
    log.debug(vec![format!("dbg-{pass}").into()]);
    log.trace(vec![format!("trace-{pass}").into()]);
  }
  assert_eq!(msg_texts(&verbose.snapshot()), vec!["err-s1", "warn-s1", "info-s1", "dbg-s1", "trace-s1", "err-s2", "warn-s2", "info-s2", "dbg-s2", "trace-s2"]);
  assert_eq!(msg_texts(&svc.history()), vec!["err-s1", "warn-s1", "info-s1", "err-s2", "warn-s2", "info-s2"]);

  // Target-specific env filter + logger level override on ring buffer while exporter stays Trace.
  svc.clear_history();
  svc.set_level_filter(Some(LogLevelFilter::parse("warn,worker:special=debug").unwrap()));
  let mut overridden = svc.logger("other");
  overridden.level = Some(LoggerLevel::Error.as_u8());
  overridden.warn(vec!["env-warn".into()]);
  overridden.info(vec!["env-info-rejected".into()]);
  let special = svc.logger("worker:special");
  special.debug(vec!["special-dbg".into()]);
  special.trace(vec!["special-trace-rejected".into()]);
  assert_eq!(msg_texts(&svc.history()), vec!["env-warn", "special-dbg"]);

  // Multi-exporter setup: one strict (Error) + one verbose (Trace), buffer limit Warn.
  let multi = service_default_buffered();
  multi.set_level_filter(Some(LogLevelFilter::parse("warn").unwrap()));
  let exp_strict = rec(LoggerLevel::Error);
  let exp_verbose = rec(LoggerLevel::Trace);
  multi.register_exporter(exp_strict.clone());
  multi.register_exporter(exp_verbose.clone());

  let mlog = multi.logger("multi:svc");
  mlog.error(vec!["m-err".into()]);
  mlog.warn(vec!["m-warn".into()]);
  mlog.info(vec!["m-info".into()]);
  mlog.debug(vec!["m-dbg".into()]);
  mlog.trace(vec!["m-trace".into()]);

  assert_eq!(msg_texts(&exp_strict.snapshot()), vec!["m-err"]);
  assert_eq!(msg_texts(&exp_verbose.snapshot()), vec!["m-err", "m-warn", "m-info", "m-dbg", "m-trace"]);
  assert_eq!(msg_texts(&multi.history()), vec!["m-err", "m-warn"]);
}

#[test]
fn dispatch_single_exporter_with_zero_buffer_capacity() {
  // Buffer capacity 0 with a single static exporter (GATE_SINGLE_STATIC fast path).
  let svc = LoggerService::with_buffer_capacity(0);
  if let Some(id) = svc.console_exporter_id() {
    svc.remove_exporter(id);
  }
  svc.refresh_env_log_filter_from(|_| None);
  let warn_exp = rec(LoggerLevel::Warn);
  let warn_id = svc.register_exporter(warn_exp.clone());

  let log = svc.logger("zero:static");
  for pass in ["z1", "z2"] {
    log.error(vec![format!("err-{pass}").into()]);
    log.warn(vec![format!("warn-{pass}").into()]);
    log.info(vec![format!("info-{pass}").into()]);
  }
  assert_eq!(msg_texts(&warn_exp.snapshot()), vec!["err-z1", "warn-z1", "err-z2", "warn-z2"]);
  assert!(svc.history().is_empty());

  // Buffer capacity 0 with a single target-compiled exporter (GATE_HAS_TARGETS cached-epoch fast path).
  assert!(svc.remove_exporter(warn_id));
  let cfg = ExporterConfig { levels: LogLevelFilter::parse("error,zero:dbg=debug"), ..ExporterConfig::default() };
  let target_exp = Arc::new(RecordingExporter::new(cfg));
  svc.register_exporter(target_exp.clone());

  let dbg_log = svc.logger("zero:dbg:sub");
  let other_log = svc.logger("zero:other");
  for pass in ["t1", "t2"] {
    dbg_log.debug(vec![format!("dbg-{pass}").into()]);
    dbg_log.trace(vec![format!("trace-{pass}").into()]);
    other_log.error(vec![format!("other-err-{pass}").into()]);
    other_log.warn(vec![format!("other-warn-{pass}").into()]);
  }
  assert_eq!(msg_texts(&target_exp.snapshot()), vec!["dbg-t1", "other-err-t1", "dbg-t2", "other-err-t2"]);
  assert!(svc.history().is_empty());

  // Re-enabling buffer dynamically must start buffering allowed records without leaking filtered ones to the exporter.
  svc.set_buffer_capacity(16);
  other_log.info(vec!["buf-only-info".into()]);
  dbg_log.debug(vec!["exp-only-dbg".into()]);
  assert_eq!(msg_texts(&target_exp.snapshot()), vec!["dbg-t1", "other-err-t1", "dbg-t2", "other-err-t2", "exp-only-dbg"]);
  assert_eq!(msg_texts(&svc.history()), vec!["buf-only-info"]);

  // Disabling buffer again returns to zero-buffer behavior.
  svc.set_buffer_capacity(0);
  assert!(svc.history().is_empty());
  other_log.info(vec!["dropped-info".into()]);
  other_log.error(vec!["kept-err".into()]);
  assert_eq!(msg_texts(&target_exp.snapshot()), vec!["dbg-t1", "other-err-t1", "dbg-t2", "other-err-t2", "exp-only-dbg", "kept-err"]);
  assert!(svc.history().is_empty());
}

#[test]
fn traceparent_parse_format_and_span_propagation() {
  let valid_v00 = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
  let parsed = SpanContext::from_traceparent(valid_v00).expect("valid v00 traceparent");
  assert_eq!(parsed.trace_id(), [0x4b, 0xf9, 0x2f, 0x35, 0x77, 0xb3, 0x4d, 0xa6, 0xa3, 0xce, 0x92, 0x9d, 0x0e, 0x0e, 0x47, 0x36]);
  assert_eq!(parsed.span_id(), [0x00, 0xf0, 0x67, 0xaa, 0x0b, 0xa9, 0x02, 0xb7]);
  assert_eq!(parsed.trace_flags(), 0x01);
  assert!(parsed.is_valid());
  assert!(parsed.is_sampled());
  assert_eq!(parsed.to_traceparent().as_deref(), Some(valid_v00));

  // ASCII space and tab trimming, plus unsampled / high trace_flags round-trip.
  let unsampled = SpanContext::from_traceparent(" \t00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00\t ").expect("trimmed traceparent");
  assert!(!unsampled.is_sampled());
  assert_eq!(unsampled.to_traceparent().as_deref(), Some("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00"));
  let custom_flags = SpanContext::from_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-fe").expect("custom flags");
  assert_eq!(custom_flags.trace_flags(), 0xfe);
  assert_eq!(custom_flags.to_traceparent().as_deref(), Some("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-fe"));

  // Future versions 01..=fe: exact 55 bytes and non-empty `-<ext>` tail both accepted; emitted as v00.
  for hdr in
    ["01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01", "01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-ext", "fe-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-extra-fields"]
  {
    let ctx = SpanContext::from_traceparent(hdr).expect("valid future version");
    assert_eq!(ctx, parsed);
    assert_eq!(ctx.to_traceparent().as_deref(), Some(valid_v00));
  }

  // Invalid inputs rejected per W3C Trace Context Level 1.
  for bad in [
    "", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-0", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-ext",
    "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01", "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-ext", "01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-",
    "01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01x", "01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01extra", "0A-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
    "00-4BF92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01", "00-4bf92f3577b34da6a3ce929d0e0e4736-00F067aa0ba902b7-01", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-0F",
    "00-00000000000000000000000000000000-00f067aa0ba902b7-01", "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01", "00_4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
    "00-4bf92f3577b34da6a3ce929d0e0e4736_00f067aa0ba902b7-01", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7_01", "\n00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
    "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\r\n",
  ] {
    assert_eq!(SpanContext::from_traceparent(bad), None, "expected rejection for {bad:?}");
    assert!(Span::from_traceparent(bad).is_none(), "expected Span rejection for {bad:?}");
  }

  // Invalid SpanContext / Span formatting returns None.
  assert_eq!(SpanContext::new([0; 16], [1; 8], 1).to_traceparent(), None);
  assert_eq!(SpanContext::new([1; 16], [0; 8], 1).to_traceparent(), None);
  assert_eq!(Span::new([0; 16], [0; 8], 0).to_traceparent(), None);

  // Span::from_traceparent derives a child span preserving trace_id, remote parent_span_id, & trace_flags with a fresh non-zero span_id.
  let child = Span::from_traceparent(valid_v00).expect("child span from traceparent");
  assert_eq!(child.trace_id(), parsed.trace_id());
  assert_eq!(child.parent_span_id(), Some(parsed.span_id()));
  assert_eq!(child.trace_flags(), parsed.trace_flags());
  assert_ne!(child.span_id(), parsed.span_id());
  assert_ne!(child.span_id(), [0; 8]);
  let child_hdr = child.to_traceparent().expect("child traceparent");
  assert_eq!(child_hdr.len(), 55);
  let child_reparsed = SpanContext::from_traceparent(&child_hdr).expect("reparsed child traceparent");
  assert_eq!(child_reparsed.trace_id(), child.trace_id());
  assert_eq!(child_reparsed.span_id(), child.span_id());
  assert_eq!(child_reparsed.trace_flags(), child.trace_flags());
  assert_eq!(child_reparsed.parent_span_id(), None);
}

#[test]
fn float_formatting_edge_cases_without_serde_json() {
  let pretty_opts = fo(OutputFormat::Pretty, false, TimestampFormat::Iso8601, false);
  let finite_cases: &[(f64, &str)] = &[
    (0.0, "0"),
    (-0.0, "-0"),
    (1.25, "1.25"),
    (-42.5, "-42.5"),
    (42.0, "42"),
    (1.23456789, "1.23456789"),
    (0.00025, "0.00025"),
    (1e12, "1000000000000"),
    (1e20, "1e20"),
    (1e-5, "1e-5"),
    (-1.5e-10, "-1.5e-10"),
  ];
  for &(val, expected_pretty) in finite_cases {
    let m = msg_full(1, 0, "flt", LoggerType::Info, vec![LogValue::Float(val)], Bindings::default());
    let pretty = String::from_utf8(encode_record(pretty_opts, &m).unwrap()).unwrap();
    assert_eq!(pretty, format!("[I] flt {expected_pretty}\n"), "pretty mismatch for {val:?}");
  }

  // Pretty mode renders non-finite floats cleanly without panicking.
  for (val, expected) in [(f64::NAN, "NaN"), (f64::INFINITY, "inf"), (f64::NEG_INFINITY, "-inf")] {
    let m = msg_full(2, 0, "flt", LoggerType::Info, vec![LogValue::Float(val)], Bindings::default());
    let pretty = String::from_utf8(encode_record(pretty_opts, &m).unwrap()).unwrap();
    assert_eq!(pretty, format!("[I] flt {expected}\n"));
  }

  #[cfg(feature = "json")]
  {
    let json_opts = fo(OutputFormat::Json, false, TimestampFormat::Iso8601, false);
    for &(val, _) in finite_cases {
      let m = msg_full(1, 0, "flt", LoggerType::Info, vec![LogValue::Float(val)], Bindings::default());
      let raw = encode_record(json_opts, &m).expect("finite float must encode to valid JSON");
      let parsed: serde_json::Value = serde_json::from_slice(&raw).expect("JSON output must parse cleanly");
      let got = parsed["args"][0].as_f64().expect("float argument must decode as f64");
      assert_eq!(got, val, "JSON float mismatch for {val:?} (raw={})", String::from_utf8_lossy(&raw));
      if val == 0.0 {
        assert_eq!(got.is_sign_negative(), val.is_sign_negative(), "sign of zero must be preserved");
      }
    }
    for extreme in [f64::MAX, f64::MIN_POSITIVE, -f64::MAX] {
      let m = msg_full(3, 0, "flt", LoggerType::Info, vec![LogValue::Float(extreme)], Bindings::default());
      let raw = encode_record(json_opts, &m).expect("extreme finite float must encode to valid JSON");
      let parsed: serde_json::Value = serde_json::from_slice(&raw).expect("extreme float JSON must parse");
      assert_eq!(parsed["args"][0].as_f64(), Some(extreme));
    }
    for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
      let m = msg_full(4, 0, "flt", LoggerType::Info, vec![LogValue::Float(bad)], Bindings::default());
      assert!(encode_record(json_opts, &m).unwrap_err().contains("non-finite"));
    }
  }
}

#[test]
fn ingress_clamping_bounds_spans_child_bindings_overlays_and_args() {
  fn sum_str_bytes(v: &LogValue) -> usize {
    match v {
      LogValue::String(s) => s.len(),
      LogValue::Array(items) => items.iter().map(sum_str_bytes).sum(),
      LogValue::Object(map) => map.iter().map(|(k, val)| k.len() + sum_str_bytes(val)).sum(),
      _ => 0,
    }
  }

  let (svc, r) = (service_clean(), rec(LoggerLevel::Trace));
  svc.register_exporter(r.clone());
  let base = svc.logger("clamp:test");

  // UTF-8 multi-byte string straddling MAX_LOG_STRING_BYTES (3-byte '日' at boundary) and key exceeding MAX_LOG_KEY_BYTES.
  let utf8_str = format!("{}日", "s".repeat(MAX_LOG_STRING_BYTES - 1));
  let utf8_key = format!("{}é", "k".repeat(MAX_LOG_KEY_BYTES - 1));
  let valid_key = "k".repeat(MAX_LOG_KEY_BYTES - 1);

  let mut deep_arr = LogValue::Int(1);
  for _ in 0..(MAX_LOG_VALUE_DEPTH + 8) {
    deep_arr = LogValue::Array(vec![deep_arr]);
  }
  let mut deep_obj = LogValue::Int(2);
  for _ in 0..(MAX_LOG_VALUE_DEPTH + 8) {
    deep_obj = LogValue::Object(BTreeMap::from([(valid_key.clone(), deep_obj), (utf8_key.clone(), LogValue::Int(3))]));
  }
  let huge_arr = LogValue::Array((0..(MAX_LOG_ARRAY_LEN + 100)).map(|i| LogValue::Uint(i as u64)).collect());
  let huge_obj = LogValue::Object((0..(MAX_LOG_OBJECT_ENTRIES + 100)).map(|i| (format!("o{i:03}"), LogValue::Uint(i as u64))).collect());

  // 1. Span fields clamping: strings, arrays, objects, oversized key drop, and total byte budget.
  let sp = Span::named_with_fields(
    "clamp-span",
    [
      (utf8_key.clone(), LogValue::from("dropped")),
      (valid_key.clone(), LogValue::from(utf8_str.as_str())),
      ("arr".to_owned(), huge_arr.clone()),
      ("obj".to_owned(), huge_obj.clone()),
      ("deep_a".to_owned(), deep_arr.clone()),
      ("deep_o".to_owned(), deep_obj.clone()),
    ],
  );
  assert!(sp.field(&utf8_key).is_none());
  let sp_val = sp.field(&valid_key).expect("valid key must exist");
  let sp_str = sp_val.as_str().expect("valid key must be string");
  assert_eq!(sp_str.len(), MAX_LOG_STRING_BYTES - 1);
  assert!(sp_str.is_char_boundary(sp_str.len()));
  assert_eq!(sp.field("arr").as_ref().and_then(LogValue::as_array).unwrap().len(), MAX_LOG_ARRAY_LEN);
  assert_eq!(sp.field("obj").as_ref().and_then(LogValue::as_object).unwrap().len(), MAX_LOG_OBJECT_ENTRIES);
  assert!(value_depth(&sp.field("deep_a").unwrap()) <= MAX_LOG_VALUE_DEPTH);
  assert!(value_depth(&sp.field("deep_o").unwrap()) <= MAX_LOG_VALUE_DEPTH);

  let big_span = Span::named_with_fields("budget-span", (0..10).map(|i| (format!("b{i}"), LogValue::from("X".repeat(MAX_LOG_STRING_BYTES)))));
  let big_span_bytes: usize = big_span.fields().iter().map(|(k, v)| k.len() + sum_str_bytes(v)).sum();
  assert!(big_span_bytes <= MAX_LOG_TOTAL_BYTES, "span byte budget exceeded: {big_span_bytes} > {MAX_LOG_TOTAL_BYTES}");

  // 2. Logger::child clamping: key drop, string bytes, depth, array/object length, entry count, total byte budget.
  let child = base.child([
    (utf8_key.clone(), LogValue::from("dropped")),
    (valid_key.clone(), LogValue::from(utf8_str.as_str())),
    ("arr".to_owned(), huge_arr.clone()),
    ("obj".to_owned(), huge_obj.clone()),
    ("deep_a".to_owned(), deep_arr.clone()),
    ("deep_o".to_owned(), deep_obj.clone()),
  ]);
  assert!(!child.bindings().contains_key(&utf8_key));
  let child_str = child.bindings().get(&valid_key).and_then(LogValue::as_str).expect("child valid key must exist");
  assert_eq!(child_str.len(), MAX_LOG_STRING_BYTES - 1);
  assert_eq!(child.bindings().get("arr").and_then(LogValue::as_array).unwrap().len(), MAX_LOG_ARRAY_LEN);
  assert_eq!(child.bindings().get("obj").and_then(LogValue::as_object).unwrap().len(), MAX_LOG_OBJECT_ENTRIES);
  assert!(value_depth(child.bindings().get("deep_a").unwrap()) <= MAX_LOG_VALUE_DEPTH);
  assert!(value_depth(child.bindings().get("deep_o").unwrap()) <= MAX_LOG_VALUE_DEPTH);

  let many_child = base.child((0..(MAX_LOG_BINDINGS + 50)).map(|i| (format!("c{i:03}"), LogValue::Uint(i as u64))));
  assert_eq!(many_child.bindings().len(), MAX_LOG_BINDINGS);

  let budget_child = base.child((0..10).map(|i| (format!("b{i}"), LogValue::from("Y".repeat(MAX_LOG_STRING_BYTES)))));
  let child_bytes: usize = budget_child.bindings().iter().map(|(k, v)| k.len() + sum_str_bytes(v)).sum();
  assert!(child_bytes <= MAX_LOG_TOTAL_BYTES, "child byte budget exceeded: {child_bytes} > {MAX_LOG_TOTAL_BYTES}");

  // 3. Bindings::fill_flat_overlay (log_with_fields) clamping.
  base.info_fields(
    vec!["overlay".into()],
    [
      (utf8_key.clone(), LogValue::from("dropped")),
      (valid_key.clone(), LogValue::from(utf8_str.as_str())),
      ("arr".to_owned(), huge_arr.clone()),
      ("obj".to_owned(), huge_obj.clone()),
      ("deep_a".to_owned(), deep_arr.clone()),
    ],
  );
  base.info_fields(vec!["overlay-many".into()], (0..(MAX_LOG_BINDINGS + 50)).map(|i| (format!("m{i:03}"), LogValue::Uint(i as u64))));
  base.info_fields(vec!["overlay-budget".into()], (0..10).map(|i| (format!("b{i}"), LogValue::from("Z".repeat(MAX_LOG_STRING_BYTES)))));

  // 4. Message.args clamping: count, string bytes, depth, array/object length, total byte budget.
  base.info(vec![LogValue::from(utf8_str.as_str()), huge_arr, huge_obj, deep_arr, deep_obj]);
  base.info((0..(MAX_LOG_ARGS + 40)).map(|i| LogValue::Uint(i as u64)).collect());
  base.info((0..10).map(|_| LogValue::from("A".repeat(MAX_LOG_STRING_BYTES))).collect());

  let msgs = r.snapshot();
  assert_eq!(msgs.len(), 6);

  // Check overlay clamping (msgs[0..3]).
  assert!(msgs[0].bindings.get(&utf8_key).is_none());
  assert_eq!(msgs[0].bindings.get(&valid_key).and_then(LogValue::as_str).unwrap().len(), MAX_LOG_STRING_BYTES - 1);
  assert_eq!(msgs[0].bindings.get("arr").and_then(LogValue::as_array).unwrap().len(), MAX_LOG_ARRAY_LEN);
  assert_eq!(msgs[0].bindings.get("obj").and_then(LogValue::as_object).unwrap().len(), MAX_LOG_OBJECT_ENTRIES);
  assert!(value_depth(msgs[0].bindings.get("deep_a").unwrap()) <= MAX_LOG_VALUE_DEPTH);
  assert_eq!(msgs[1].bindings.len(), MAX_LOG_BINDINGS);
  let overlay_bytes: usize = msgs[2].bindings.iter().map(|(k, v)| k.len() + sum_str_bytes(v)).sum();
  assert!(overlay_bytes <= MAX_LOG_TOTAL_BYTES, "overlay byte budget exceeded: {overlay_bytes} > {MAX_LOG_TOTAL_BYTES}");

  // Check args clamping (msgs[3..6]).
  assert_eq!(msgs[3].args[0].as_str().unwrap().len(), MAX_LOG_STRING_BYTES - 1);
  assert_eq!(msgs[3].args[1].as_array().unwrap().len(), MAX_LOG_ARRAY_LEN);
  assert_eq!(msgs[3].args[2].as_object().unwrap().len(), MAX_LOG_OBJECT_ENTRIES);
  assert!(value_depth(&msgs[3].args[3]) <= MAX_LOG_VALUE_DEPTH);
  assert!(value_depth(&msgs[3].args[4]) <= MAX_LOG_VALUE_DEPTH);
  assert_eq!(msgs[4].args.len(), MAX_LOG_ARGS);
  let args_bytes: usize = msgs[5].args.iter().map(sum_str_bytes).sum();
  assert!(args_bytes <= MAX_LOG_TOTAL_BYTES, "args byte budget exceeded: {args_bytes} > {MAX_LOG_TOTAL_BYTES}");
}

#[test]
fn history_ring_buffer_enforces_byte_budget_eviction_and_oversized_skip() {
  let svc = LoggerService::new();
  if let Some(id) = svc.console_exporter_id() {
    svc.remove_exporter(id);
  }
  svc.refresh_env_log_filter_from(|_| None);
  assert_eq!(svc.buffer_max_bytes(), DEFAULT_BUFFER_MAX_BYTES);
  assert_eq!(svc.buffer_bytes(), 0);

  // Set high record count cap but tight byte cap (2 KiB).
  svc.set_buffer_capacity(100);
  svc.set_buffer_max_bytes(2048);
  assert_eq!(svc.buffer_max_bytes(), 2048);

  let log = svc.logger("hist:budget");
  for i in 0..10u64 {
    log.info(vec![LogValue::from(format!("rec-{i:02}-{}", "P".repeat(400)))]);
    assert!(svc.buffer_bytes() <= 2048, "running history bytes {} exceeded ceiling 2048", svc.buffer_bytes());
  }
  let hist = svc.history();
  assert!(!hist.is_empty() && hist.len() < 10, "byte cap must evict oldest records before record count cap (got {})", hist.len());
  let last_text = hist.last().unwrap().args[0].as_str().unwrap();
  assert!(last_text.starts_with("rec-09-"), "newest record must be retained, got {last_text}");

  // Single record exceeding buffer_max_bytes must be skipped without evicting existing history.
  let before_hist = svc.history();
  let before_bytes = svc.buffer_bytes();
  log.info(vec![LogValue::from("O".repeat(4096))]);
  assert_eq!(svc.history().len(), before_hist.len(), "oversized record must be skipped without evicting existing history");
  assert_eq!(svc.buffer_bytes(), before_bytes);

  // Shrinking byte budget evicts oldest entries immediately.
  svc.set_buffer_max_bytes(600);
  assert!(svc.buffer_bytes() <= 600);

  // Clearing resets running byte total to 0.
  svc.clear_history();
  assert_eq!(svc.buffer_bytes(), 0);
  assert!(svc.history().is_empty());

  // Setting max_bytes to 0 clears and disables buffering.
  log.info(vec!["before-disable".into()]);
  assert!(!svc.history().is_empty());
  svc.set_buffer_max_bytes(0);
  assert_eq!(svc.buffer_bytes(), 0);
  log.info(vec!["after-disable".into()]);
  assert!(svc.history().is_empty());
}

#[test]
fn encode_scratch_enforces_max_encoded_bytes_without_unbounded_growth() {
  let formats = [
    fo(OutputFormat::Pretty, false, TimestampFormat::Iso8601, false),
    fo(OutputFormat::Postcard, false, TimestampFormat::Iso8601, false),
    #[cfg(feature = "json")]
    fo(OutputFormat::Json, false, TimestampFormat::Iso8601, false),
  ];

  let ok_msg = make_msg(1, 1_700_000_000_000, "enc", LoggerType::Info, "hello");
  let huge_plain = make_msg(2, 1_700_000_000_001, "enc", LoggerType::Info, &"X".repeat(1024 * 1024));
  let huge_escaped = make_msg(3, 1_700_000_000_002, "enc", LoggerType::Info, &"\x00".repeat(100_000));
  let huge_arr = msg_full(4, 1_700_000_000_003, "enc", LoggerType::Info, vec![LogValue::Array((0..10_000).map(LogValue::Int).collect())], Bindings::default());

  for opts in formats {
    let mut scratch = EncodeScratch::with_max_bytes(256, 512);
    assert_eq!(scratch.max_bytes(), 512);
    encode_record_into(opts, &ok_msg, &mut scratch).unwrap();
    assert!(!scratch.as_bytes().is_empty() && scratch.as_bytes().len() <= 512);

    for bad in [&huge_plain, &huge_escaped, &huge_arr] {
      let err = encode_record_into(opts, bad, &mut scratch).unwrap_err();
      assert!(err.contains("exceeds maximum of 512 bytes"), "unexpected error for {:?}: {err}", opts.format);
      assert!(scratch.as_bytes().is_empty(), "failed encode must clear scratch buffer");
      assert!(scratch.capacity() <= 2048, "EncodeScratch grew unbounded ({} bytes) for {:?}", scratch.capacity(), opts.format);
    }
  }

  // Default DEFAULT_MAX_ENCODED_BYTES enforcement in encode_record and FileExporter (with_encoded_record).
  let over_default = make_msg(5, 1_700_000_000_005, "enc", LoggerType::Info, &"M".repeat(DEFAULT_MAX_ENCODED_BYTES + 1024));
  for opts in formats {
    let err = encode_record(opts, &over_default).unwrap_err();
    assert!(err.contains(&format!("exceeds maximum of {DEFAULT_MAX_ENCODED_BYTES} bytes")), "unexpected error for {:?}: {err}", opts.format);
  }

  #[cfg(not(target_arch = "wasm32"))]
  {
    let dir = TempDir::new("encode-cap");
    let path = dir.path().join("cap.log");
    let exp = file_exp(&path, block_cfg(), RotationPolicy::None, None);
    let err = exp.export(&over_default).unwrap_err();
    assert!(err.contains(&format!("exceeds maximum of {DEFAULT_MAX_ENCODED_BYTES} bytes")), "unexpected file export error: {err}");
    exp.export(&ok_msg).unwrap();
    exp.flush();
    exp.shutdown();
    assert_eq!(read_lines(&path), vec!["[I] enc hello"]);
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn worker_enqueue_rejects_oversized_records_in_lossy_and_block_modes() {
  let dir = TempDir::new("enqueue-oversized");
  let oversized = make_msg(1, 1_700_000_000_001, "q", LoggerType::Info, &"Q".repeat(2048));
  let small = make_msg(2, 1_700_000_000_002, "q", LoggerType::Info, "fits");

  for mode in [BackpressureMode::Lossy, BackpressureMode::Block] {
    let path = dir.path().join(format!("file-{mode:?}.log"));
    let cfg = ExporterConfig::new().with_timestamps(false).with_queue_capacity(64).with_queue_max_bytes(512).with_backpressure(mode);
    let fexp = file_exp(&path, cfg.clone(), RotationPolicy::None, None);
    assert_eq!(fexp.export(&oversized), Err("file exporter queue full; record dropped".into()));
    assert_eq!(fexp.dropped_count(), 1);
    assert!(fexp.last_error().is_some());
    fexp.export(&small).unwrap();
    fexp.flush();
    fexp.shutdown();
    assert_eq!(read_lines(&path), vec!["[I] q fits"]);

    let cexp = ConsoleExporter::with_config(cfg);
    assert_eq!(cexp.export(&oversized), Err("console exporter queue full; record dropped".into()));
    assert_eq!(cexp.dropped_count(), 1);
    assert!(cexp.last_error().is_some());
    cexp.export(&small).unwrap();
    cexp.flush();
    cexp.shutdown();
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn size_rotation_stamps_current_utc_day_prunes_chronologically_and_handles_restart() {
  let cfg = ExporterConfig::new().with_timestamps(false);

  // 1. Multi-day size rotations stamp each archive with the rotating batch's UTC day and increment same-day sequence numbers.
  let dir = TempDir::new("size-rot-days");
  let path = dir.path().join("s.log");
  {
    let exp = file_exp(&path, cfg.clone(), RotationPolicy::Size(32), None);
    exp.export(&make_msg(1, DAY_MS + 100, "s", LoggerType::Info, "day1-first-payload-0123456")).unwrap();
    exp.export(&make_msg(2, DAY_MS + 200, "s", LoggerType::Info, "day1-second-payload-012345")).unwrap();
    exp.export(&make_msg(3, 2 * DAY_MS + 100, "s", LoggerType::Info, "day2-first-payload-0123456")).unwrap();
    exp.export(&make_msg(4, 2 * DAY_MS + 200, "s", LoggerType::Info, "day2-second-payload-012345")).unwrap();
    exp.export(&make_msg(5, 4 * DAY_MS + 100, "s", LoggerType::Info, "day4-final-payload-0123456")).unwrap();
    exp.flush();
  }
  assert_eq!(list_rotated(dir.path(), "s.log."), vec!["s.log.1970-01-02.000001", "s.log.1970-01-03.000001", "s.log.1970-01-03.000002", "s.log.1970-01-05.000001"]);
  assert!(std::fs::read_to_string(dir.path().join("s.log.1970-01-02.000001")).unwrap().contains("day1-first"));
  assert!(std::fs::read_to_string(dir.path().join("s.log.1970-01-03.000001")).unwrap().contains("day1-second"));
  assert!(std::fs::read_to_string(dir.path().join("s.log.1970-01-03.000002")).unwrap().contains("day2-first"));
  assert!(std::fs::read_to_string(dir.path().join("s.log.1970-01-05.000001")).unwrap().contains("day2-second"));
  assert!(std::fs::read_to_string(&path).unwrap().contains("day4-final"));

  // 2. max_files prunes oldest archives chronologically across multiple days.
  let prune_dir = TempDir::new("size-rot-prune");
  let prune_path = prune_dir.path().join("p.log");
  {
    let exp = file_exp(&prune_path, cfg.clone(), RotationPolicy::Size(32), Some(2));
    exp.export(&make_msg(1, DAY_MS + 100, "p", LoggerType::Info, "prune-day1-payload-0123456")).unwrap();
    exp.export(&make_msg(2, 2 * DAY_MS + 100, "p", LoggerType::Info, "prune-day2-a-payload-01234")).unwrap();
    exp.export(&make_msg(3, 2 * DAY_MS + 200, "p", LoggerType::Info, "prune-day2-b-payload-01234")).unwrap();
    exp.export(&make_msg(4, 3 * DAY_MS + 100, "p", LoggerType::Info, "prune-day3-payload-0123456")).unwrap();
    exp.export(&make_msg(5, 5 * DAY_MS + 100, "p", LoggerType::Info, "prune-day5-payload-0123456")).unwrap();
    exp.flush();
  }
  assert_eq!(list_rotated(prune_dir.path(), "p.log."), vec!["p.log.1970-01-04.000001", "p.log.1970-01-06.000001"]);
  assert!(std::fs::read_to_string(&prune_path).unwrap().contains("prune-day5"));

  // 3. Restart with a pre-existing non-empty file ignores its filesystem mtime and stamps with the rotating batch's UTC day.
  let restart_dir = TempDir::new("size-rot-restart");
  let restart_path = restart_dir.path().join("r.log");
  std::fs::write(&restart_path, "[I] r pre-existing-active-file-content\n").unwrap();
  std::fs::write(restart_dir.path().join("r.log.1970-01-06.000001"), "prior-archive\n").unwrap();
  {
    let exp = file_exp(&restart_path, cfg, RotationPolicy::Size(32), Some(2));
    exp.export(&make_msg(1, 5 * DAY_MS + 100, "r", LoggerType::Info, "after-restart-day5-0123456")).unwrap();
    exp.export(&make_msg(2, 6 * DAY_MS + 100, "r", LoggerType::Info, "after-restart-day6-0123456")).unwrap();
    exp.flush();
  }
  assert_eq!(list_rotated(restart_dir.path(), "r.log."), vec!["r.log.1970-01-06.000002", "r.log.1970-01-07.000001"]);
  assert!(std::fs::read_to_string(restart_dir.path().join("r.log.1970-01-06.000002")).unwrap().contains("pre-existing-active-file-content"));
  assert!(std::fs::read_to_string(restart_dir.path().join("r.log.1970-01-07.000001")).unwrap().contains("after-restart-day5"));
  assert!(std::fs::read_to_string(&restart_path).unwrap().contains("after-restart-day6"));
}

#[test]
fn codecs_postcard_partial_span_parity_and_json_rfc8259_bidi_escaping() {
  // 1. Postcard round-trip preserves partial span fields and span_name, and enforces max_bytes and depth.
  let partial = Message {
    sn: 7,
    ts: 1_700_000_000_007,
    name: Arc::from("codec:partial"),
    kind: LoggerType::Warn,
    level: LoggerLevel::Warn.as_u8(),
    args: vec![LogValue::from("hello")],
    bindings: Bindings::from(BTreeMap::from([("k".into(), LogValue::Int(-1))])),
    trace_id: Some([0xAB; 16]),
    span_id: None,
    parent_span_id: None,
    trace_flags: TRACE_FLAG_SAMPLED,
    span_name: Some(Arc::from("orphan-span")),
    span_names: None,
    tracestate: None,
    file: None,
    line: None,
    thread_id: None,
    thread_name: None,
    stacktrace: None,
  };
  let raw = partial.to_postcard().unwrap();
  assert_eq!(raw, postcard::to_allocvec(&partial).unwrap());
  assert_eq!(Message::from_postcard(&raw).unwrap(), partial);

  let mut tiny = EncodeScratch::with_max_bytes(16, 16);
  let pc_err = encode_record_into(fo(OutputFormat::Postcard, false, TimestampFormat::Iso8601, false), &partial, &mut tiny).unwrap_err();
  assert!(pc_err.contains("exceeds maximum of 16 bytes"), "unexpected postcard max_bytes err: {pc_err}");
  assert!(tiny.as_bytes().is_empty());

  // 2. JSON escaping of ASCII controls and non-ASCII control/bidi characters via RFC 8259 \uXXXX.
  #[cfg(feature = "json")]
  {
    let text = "a\x00\x08\x0c\x1b\x7f\u{0085}\u{061C}\u{200E}\u{202E}\u{2066}z";
    let msg = msg_full(9, 1_700_000_000_009, text, LoggerType::Info, vec![LogValue::from(text)], Bindings::from(BTreeMap::from([(text.to_owned(), LogValue::from(text))])));
    let encoded = encode_record(fo(OutputFormat::Json, true, TimestampFormat::Iso8601, false), &msg).unwrap();
    let raw_str = std::str::from_utf8(&encoded).unwrap();
    assert!(!raw_str.contains("\\u{"), "must never emit braced escapes in JSON: {raw_str}");
    assert!(
      !raw_str.contains('\x7f') && !raw_str.contains('\u{0085}') && !raw_str.contains('\u{061C}') && !raw_str.contains('\u{200E}') && !raw_str.contains('\u{202E}') && !raw_str.contains('\u{2066}')
    );
    assert!(raw_str.contains("\\u007f") && raw_str.contains("\\u0085") && raw_str.contains("\\u061c") && raw_str.contains("\\u200e") && raw_str.contains("\\u202e") && raw_str.contains("\\u2066"));

    let parsed: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
    assert_eq!(parsed["name"], text);
    assert_eq!(parsed["args"][0], text);
    assert_eq!(parsed["bindings"][text], text);

    let mut small = EncodeScratch::with_max_bytes(32, 32);
    let jerr = encode_record_into(fo(OutputFormat::Json, false, TimestampFormat::Iso8601, false), &msg, &mut small).unwrap_err();
    assert!(jerr.contains("exceeds maximum of 32 bytes"), "unexpected json max_bytes err: {jerr}");
    assert!(small.as_bytes().is_empty());
  }
}

#[test]
fn budget_key_drop_prevents_collisions_and_empty_keys() {
  let (svc, r) = (service_clean(), rec(LoggerLevel::Trace));
  svc.register_exporter(r.clone());
  let base = svc.logger("budget:keys");

  // 1. Nested LogValue::Object near MAX_LOG_TOTAL_BYTES drops keys that do not fit without truncating or colliding.
  let mut obj = BTreeMap::new();
  obj.insert("a".to_owned(), LogValue::from("keep-a"));
  obj.insert("b0".to_owned(), LogValue::from("X".repeat(MAX_LOG_STRING_BYTES)));
  obj.insert("b1".to_owned(), LogValue::from("X".repeat(MAX_LOG_STRING_BYTES)));
  obj.insert("b2".to_owned(), LogValue::from("X".repeat(MAX_LOG_STRING_BYTES)));
  obj.insert("b3".to_owned(), LogValue::from("X".repeat(MAX_LOG_STRING_BYTES - 256)));
  obj.insert("a_should_drop_not_collide_with_a".to_owned(), LogValue::from("overwrite-attempt"));
  obj.insert(format!("a{}", "x".repeat(MAX_LOG_KEY_BYTES)), LogValue::from("over-cap"));

  base.info(vec![LogValue::Object(obj)]);
  let snap = r.snapshot();
  let map = snap[0].args[0].as_object().unwrap();
  assert_eq!(map.get("a"), Some(&LogValue::from("keep-a")), "existing key must never be overwritten by truncated key");
  assert!(!map.contains_key(""), "non-empty key must never become empty string");
  assert!(!map.contains_key(&format!("a{}", "x".repeat(MAX_LOG_KEY_BYTES))));

  // 2. Bindings near MAX_LOG_TOTAL_BYTES drop unfit keys without corrupting existing bindings or inserting empty keys.
  let parent = base.child([
    ("a", LogValue::from("parent-a")),
    ("p0", LogValue::from("Y".repeat(MAX_LOG_STRING_BYTES))),
    ("p1", LogValue::from("Y".repeat(MAX_LOG_STRING_BYTES))),
    ("p2", LogValue::from("Y".repeat(MAX_LOG_STRING_BYTES))),
    ("p3", LogValue::from("Y".repeat(MAX_LOG_STRING_BYTES - 512))),
  ]);
  let child = parent.child([("a_unfit_long_key_that_must_not_truncate_to_a_or_empty".to_owned(), LogValue::from("bad")), ("k".repeat(MAX_LOG_KEY_BYTES + 10), LogValue::from("over-cap"))]);
  assert_eq!(child.bindings().get("a"), Some(&LogValue::from("parent-a")));
  assert!(!child.bindings().contains_key(""));
  assert!(!child.bindings().contains_key(&"k".repeat(MAX_LOG_KEY_BYTES + 10)));
}

#[test]
fn child_logger_overrides_past_cap_and_credits_replaced_bytes() {
  let svc = service_clean();
  let base = svc.logger("child:override");

  // 1. At the 64-binding cap, new keys are skipped while subsequent overrides of existing keys still apply.
  let full_parent = base.child((0..MAX_LOG_BINDINGS).map(|i| (format!("k{i:02}"), LogValue::Uint(i as u64))));
  assert_eq!(full_parent.bindings().len(), MAX_LOG_BINDINGS);

  let updated = full_parent.child([
    ("new_key_1", LogValue::from("ignored")),
    ("new_key_2", LogValue::from("ignored")),
    ("k00", LogValue::from("overridden-00")),
    ("new_key_3", LogValue::from("ignored")),
    ("k63", LogValue::from("overridden-63")),
  ]);
  assert_eq!(updated.bindings().len(), MAX_LOG_BINDINGS);
  assert!(!updated.bindings().contains_key("new_key_1"));
  assert!(!updated.bindings().contains_key("new_key_2"));
  assert!(!updated.bindings().contains_key("new_key_3"));
  assert_eq!(updated.bindings().get("k00"), Some(&LogValue::from("overridden-00")));
  assert_eq!(updated.bindings().get("k63"), Some(&LogValue::from("overridden-63")));

  // 2. Near MAX_LOG_TOTAL_BYTES, overriding a large existing binding credits replaced bytes so replacement is not truncated.
  let large_parent = base.child([
    ("big0", LogValue::from("A".repeat(MAX_LOG_STRING_BYTES))),
    ("big1", LogValue::from("B".repeat(MAX_LOG_STRING_BYTES))),
    ("big2", LogValue::from("C".repeat(MAX_LOG_STRING_BYTES))),
    ("big3", LogValue::from("D".repeat(MAX_LOG_STRING_BYTES - 1024))),
  ]);
  let replacement = "Z".repeat(MAX_LOG_STRING_BYTES - 128);
  let replaced = large_parent.child([("big0", LogValue::from(replacement.as_str()))]);
  assert_eq!(replaced.bindings().get("big0").and_then(LogValue::as_str), Some(replacement.as_str()));
}

#[test]
fn span_events_lifecycle_bitflags_isolation_cloning_and_reentrancy() {
  // 1. Bitflag operations and service defaults.
  assert!(SpanEvents::NONE.is_empty());
  assert!(!SpanEvents::NEW.is_empty());
  assert_eq!(SpanEvents::ACTIVE, SpanEvents::ENTER | SpanEvents::EXIT);
  assert_eq!(SpanEvents::FULL, SpanEvents::NEW | SpanEvents::ENTER | SpanEvents::EXIT | SpanEvents::CLOSE);
  assert!(SpanEvents::FULL.contains(SpanEvents::ACTIVE));
  assert!(!SpanEvents::ACTIVE.contains(SpanEvents::CLOSE));
  assert_eq!(SpanEvents::FULL & SpanEvents::ACTIVE, SpanEvents::ACTIVE);
  assert_eq!(SpanEvents::from_bits(0xFF), SpanEvents::FULL);

  let (svc, r) = (service_clean(), rec(LoggerLevel::Trace));
  svc.register_exporter(r.clone());
  assert_eq!(svc.span_events(), SpanEvents::NONE);
  assert_eq!(svc.span_event_level(), LoggerLevel::Debug);

  // 2. SpanEvents::NONE emits zero lifecycle events and keeps Span PartialEq focused on context+meta.
  let log = svc.logger("span:lc");
  {
    let s1 = log.span_with_fields("noop", [("req", LogValue::from("r1"))]);
    let s2 = Span::from_context_named(s1.context(), "noop", [("req", LogValue::from("r1"))]);
    assert_eq!(s1, s2);
    s1.in_scope(|| {});
  }
  assert_eq!(r.len(), 0);

  // 3. SpanEvents::FULL emits new, enter, exit, close with span context, span_name, and span fields intact.
  svc.set_span_events(SpanEvents::FULL);
  let expected_ctx;
  {
    let s = log.span_with_fields("http:req", [("route", LogValue::from("/health"))]);
    expected_ctx = s.context();
    let cloned = s.clone();
    // Span PartialEq ignores lifecycle attachment.
    assert_eq!(s, Span::from_context_named(expected_ctx, "http:req", [("route", LogValue::from("/health"))]));
    s.in_scope(|| {
      assert_eq!(SpanContext::current(), Some(expected_ctx));
    });
    drop(s);
    // Still one clone alive, so close has NOT fired yet.
    assert_eq!(r.snapshot().iter().map(|m| m.args[0].as_str().unwrap().to_owned()).collect::<Vec<_>>(), vec!["new", "enter", "exit"]);
    drop(cloned);
  }
  let snap = r.snapshot();
  let events: Vec<&str> = snap.iter().map(|m| m.args[0].as_str().unwrap()).collect();
  assert_eq!(events, vec!["new", "enter", "exit", "close"]);
  for m in &snap {
    assert_eq!(m.kind, LoggerType::Debug);
    assert_eq!(m.level, LoggerLevel::Debug.as_u8());
    assert_eq!(m.span_name.as_deref(), Some("http:req"));
    assert_eq!(span_of(m), (Some(expected_ctx.trace_id()), Some(expected_ctx.span_id()), expected_ctx.trace_flags()));
    assert_eq!(m.bindings.get("route"), Some(&LogValue::from("/health")));
  }
  assert!(matches!(snap[3].bindings.get("time.busy"), Some(LogValue::Uint(_))));
  assert!(matches!(snap[3].bindings.get("time.idle"), Some(LogValue::Uint(_))));

  // 4. Individual masks (NEW, ACTIVE, CLOSE) and custom span_event_level + Off.
  let (svc2, r2) = (service_clean(), rec(LoggerLevel::Trace));
  svc2.register_exporter(r2.clone());
  svc2.set_span_events(SpanEvents::ACTIVE);
  svc2.set_span_event_level(LoggerLevel::Info);
  {
    let s = svc2.logger("act").span("op");
    s.in_scope(|| {});
  }
  let s2 = r2.snapshot();
  assert_eq!(s2.iter().map(|m| m.args[0].as_str().unwrap()).collect::<Vec<_>>(), vec!["enter", "exit"]);
  assert!(s2.iter().all(|m| m.kind == LoggerType::Info));

  // Service isolation: svc2's settings do not affect an independent service with NONE.
  let (svc3, r3) = (service_clean(), rec(LoggerLevel::Trace));
  svc3.register_exporter(r3.clone());
  {
    let s = svc3.logger("iso").span("op");
    s.in_scope(|| {});
  }
  assert_eq!(r3.len(), 0);

  // LoggerLevel::Off suppresses lifecycle emission.
  svc2.set_span_event_level(LoggerLevel::Off);
  {
    let s = svc2.logger("off").span("op");
    s.in_scope(|| {});
  }
  assert_eq!(r2.len(), 2);

  // 5. Re-entrancy guard + CURRENT_SPAN restored before EXIT logging.
  struct ReentrantExporter {
    svc: LoggerService,
    saw_exit_without_self_span: AtomicBool,
    exit_count: AtomicUsize,
  }
  impl Exporter for ReentrantExporter {
    fn config(&self) -> ExporterConfig {
      ExporterConfig::new().with_default_level(LoggerLevel::Trace.as_u8())
    }
    fn export(&self, msg: &Message) -> Result<(), String> {
      if msg.args.first().and_then(LogValue::as_str) == Some("exit") {
        self.exit_count.fetch_add(1, Ordering::Relaxed);
        // CURRENT_SPAN must already be restored (None) before EXIT is logged.
        if SpanContext::current().is_none() {
          self.saw_exit_without_self_span.store(true, Ordering::Release);
        }
        // Creating and entering a nested span inside export must not recurse infinitely.
        let nested = self.svc.logger("reentrant").span("inner");
        nested.in_scope(|| {});
      }
      Ok(())
    }
  }
  let re_svc = service_clean();
  re_svc.set_span_events(SpanEvents::FULL);
  let re_exp = Arc::new(ReentrantExporter { svc: re_svc.clone(), saw_exit_without_self_span: AtomicBool::new(false), exit_count: AtomicUsize::new(0) });
  re_svc.register_exporter(re_exp.clone());
  {
    let s = re_svc.logger("outer").span("outer-op");
    s.in_scope(|| {});
  }
  assert!(re_exp.saw_exit_without_self_span.load(Ordering::Acquire));
  assert_eq!(re_exp.exit_count.load(Ordering::Relaxed), 1);
}

#[test]
fn span_events_instrumented_multi_poll_and_cancelled_future() {
  use std::future::Future;
  use std::pin::Pin;
  use std::task::{Context, Poll, Waker};

  struct YieldN {
    remaining: usize,
  }
  impl Future for YieldN {
    type Output = u32;
    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
      if self.remaining == 0 {
        Poll::Ready(42)
      } else {
        self.remaining -= 1;
        Poll::Pending
      }
    }
  }

  let (svc, r) = (service_clean(), rec(LoggerLevel::Trace));
  svc.register_exporter(r.clone());
  svc.set_span_events(SpanEvents::FULL);
  let log = svc.logger("async:svc");

  let waker = Waker::noop();
  let mut cx = Context::from_waker(waker);

  // 1. Multi-poll future completing normally.
  {
    let mut fut = std::pin::pin!(YieldN { remaining: 2 }.instrument(log.span("async:work")));
    assert_eq!(fut.as_mut().poll(&mut cx), Poll::Pending);
    assert_eq!(fut.as_mut().poll(&mut cx), Poll::Pending);
    assert_eq!(fut.as_mut().poll(&mut cx), Poll::Ready(42));
  }
  let snap = r.snapshot();
  let evs: Vec<&str> = snap.iter().map(|m| m.args[0].as_str().unwrap()).collect();
  assert_eq!(evs, vec!["new", "enter", "exit", "enter", "exit", "enter", "exit", "close"]);
  assert!(matches!(snap.last().unwrap().bindings.get("time.busy"), Some(LogValue::Uint(_))));
  assert!(matches!(snap.last().unwrap().bindings.get("time.idle"), Some(LogValue::Uint(_))));

  // 2. Cancelled future dropped after one Pending poll still emits close with time.busy and time.idle.
  let (svc2, r2) = (service_clean(), rec(LoggerLevel::Trace));
  svc2.register_exporter(r2.clone());
  svc2.set_span_events(SpanEvents::CLOSE);
  {
    let mut fut = std::pin::pin!(YieldN { remaining: 5 }.instrument(svc2.logger("async:cancel").span("cancelled")));
    assert_eq!(fut.as_mut().poll(&mut cx), Poll::Pending);
  }
  let snap2 = r2.snapshot();
  assert_eq!(snap2.len(), 1);
  assert_eq!(snap2[0].args[0].as_str(), Some("close"));
  assert_eq!(snap2[0].span_name.as_deref(), Some("cancelled"));
  assert!(matches!(snap2[0].bindings.get("time.busy"), Some(LogValue::Uint(_))));
  assert!(matches!(snap2[0].bindings.get("time.idle"), Some(LogValue::Uint(_))));
}

#[test]
fn ancestor_span_stack_nesting_anonymous_depth_cap_escaping_and_postcard() {
  let (svc, r) = (service_clean(), rec(LoggerLevel::Trace));
  svc.register_exporter(r.clone());
  let log = svc.logger("stack:svc");

  // 1. Nested spans via named, child_named, child_named_with_fields, current_or_root_named, current_or_root_named_with_fields.
  let s_root = Span::named("http:req");
  assert_eq!(s_root.name(), Some("http:req"));
  assert_eq!(s_root.span_names().iter().map(|s| s.as_ref()).collect::<Vec<_>>(), vec!["http:req"]);

  let s_auth = s_root.child_named("auth:check");
  assert_eq!(s_auth.name(), Some("auth:check"));
  assert_eq!(s_auth.span_names().iter().map(|s| s.as_ref()).collect::<Vec<_>>(), vec!["http:req", "auth:check"]);

  let s_db = s_auth.child_named_with_fields("db:query", [("table", LogValue::from("users"))]);
  assert_eq!(s_db.name(), Some("db:query"));
  assert_eq!(s_db.span_names().iter().map(|s| s.as_ref()).collect::<Vec<_>>(), vec!["http:req", "auth:check", "db:query"]);

  let anon = Span::root();
  assert_eq!(anon.name(), None);
  assert!(anon.span_names().is_empty());

  s_db.in_scope(|| {
    let s_cur = Span::current_or_root_named("cache:get");
    assert_eq!(s_cur.span_names().iter().map(|s| s.as_ref()).collect::<Vec<_>>(), vec!["http:req", "auth:check", "db:query", "cache:get"]);
    s_cur.in_scope(|| {
      let s_cur_f = Span::current_or_root_named_with_fields("codec:decode", [("fmt", LogValue::from("pc"))]);
      assert_eq!(s_cur_f.span_names().iter().map(|s| s.as_ref()).collect::<Vec<_>>(), vec!["http:req", "auth:check", "db:query", "cache:get", "codec:decode"]);
      s_cur_f.in_scope(|| {
        log.info(vec!["in-deep".into()]);
        // Anonymous inner span clears both span_name and span_names until dropped.
        anon.in_scope(|| {
          log.info(vec!["in-anon".into()]);
        });
        log.info(vec!["after-anon".into()]);
      });
    });
  });

  // 2. Special/control/bidi characters in ancestor span names.
  let special_parent = Span::named("root k=v\r\n\u{202E}rtl");
  let special_child = special_parent.child_named("leaf \"quoted\"\\x\x1b");
  special_child.in_scope(|| {
    log.info(vec!["special".into()]);
  });

  let snap = r.snapshot();
  assert_eq!(snap.len(), 4);
  let deep = &snap[0];
  let in_anon = &snap[1];
  let after_anon = &snap[2];
  let special = &snap[3];

  let expected_deep = vec!["http:req", "auth:check", "db:query", "cache:get", "codec:decode"];
  assert_eq!(deep.span_name.as_deref(), Some("codec:decode"));
  assert_eq!(deep.span_names().iter().map(|s| s.as_ref()).collect::<Vec<_>>(), expected_deep);
  assert_eq!(in_anon.span_name, None);
  assert!(in_anon.span_names().is_empty());
  assert_eq!(after_anon.span_name.as_deref(), Some("codec:decode"));
  assert_eq!(after_anon.span_names().iter().map(|s| s.as_ref()).collect::<Vec<_>>(), expected_deep);

  // 3. Pretty & JSON formatting with span_list=true vs with_span_list(false).
  let cfg_on = ExporterConfig::new().with_timestamps(false);
  assert!(cfg_on.span_list);
  let cfg_off = ExporterConfig::new().with_timestamps(false).with_span_list(false);
  assert!(!cfg_off.span_list);

  let pretty_on = enc_str(FormatOptions::from_config(&cfg_on), deep);
  assert!(pretty_on.contains("span_name=codec:decode trace_id="), "unexpected pretty_on: {pretty_on}");
  assert!(pretty_on.ends_with(" spans=[http:req, auth:check, db:query, cache:get, codec:decode]\n"), "unexpected pretty_on: {pretty_on}");

  let pretty_off = enc_str(FormatOptions::from_config(&cfg_off), deep);
  assert!(pretty_off.contains("span_name=codec:decode trace_id="), "unexpected pretty_off: {pretty_off}");
  assert!(!pretty_off.contains("spans=["), "spans must be omitted when span_list=false: {pretty_off}");

  let pretty_anon = enc_str(FormatOptions::from_config(&cfg_on), in_anon);
  assert!(!pretty_anon.contains("span_name=") && !pretty_anon.contains("spans=["), "anon must omit span_name and spans: {pretty_anon}");

  let pretty_special = enc_str(FormatOptions::from_config(&cfg_on), special);
  assert!(pretty_special.ends_with(" spans=[\"root k=v\\r\\n\\u{202e}rtl\", \"leaf \\\"quoted\\\"\\\\x\\x1b\"]\n"), "unexpected escaped spans in pretty: {pretty_special}");

  #[cfg(feature = "json")]
  {
    let json_on = enc_json(FormatOptions::from_config(&cfg_on.clone().with_format(OutputFormat::Json)), deep);
    assert_eq!(json_on["span_name"], "codec:decode");
    assert_eq!(json_on["spans"], serde_json::json!(expected_deep));

    let json_off = enc_json(FormatOptions::from_config(&cfg_off.clone().with_format(OutputFormat::Json)), deep);
    assert_eq!(json_off["span_name"], "codec:decode");
    assert!(json_off.get("spans").is_none());

    let json_anon = enc_json(FormatOptions::from_config(&cfg_on.clone().with_format(OutputFormat::Json)), in_anon);
    assert!(json_anon.get("span_name").is_none());
    assert!(json_anon.get("spans").is_none());

    let raw_special = enc_str(FormatOptions::from_config(&cfg_on.clone().with_format(OutputFormat::Json)), special);
    assert!(!raw_special.contains('\u{202E}') && raw_special.contains("\\u202e"), "bidi control must be escaped in JSON: {raw_special}");
    let json_special: serde_json::Value = serde_json::from_str(&raw_special).unwrap();
    assert_eq!(json_special["spans"], serde_json::json!(["root k=v\r\n\u{202E}rtl", "leaf \"quoted\"\\x\x1b"]));
  }

  // 4. Depth cap at MAX_SPAN_CHAIN_DEPTH (16): root-to-leaf capped at 16 while name() stays leaf.
  let mut chain = Span::named("s0");
  for i in 1..(MAX_SPAN_CHAIN_DEPTH + 4) {
    chain = chain.child_named(format!("s{i}"));
  }
  assert_eq!(chain.name(), Some("s19"));
  assert_eq!(chain.span_names().len(), MAX_SPAN_CHAIN_DEPTH);
  assert_eq!(chain.span_names()[0].as_ref(), "s0");
  assert_eq!(chain.span_names()[MAX_SPAN_CHAIN_DEPTH - 1].as_ref(), "s15");

  // 5. Postcard round-trip preserves full span_names and enforces depth & name length bounds on decode.
  let pc = deep.to_postcard().unwrap();
  assert_eq!(pc, postcard::to_allocvec(deep.as_ref()).unwrap());
  let decoded = Message::from_postcard(&pc).unwrap();
  assert_eq!(decoded, **deep);
  assert_eq!(decoded.span_names().iter().map(|s| s.as_ref()).collect::<Vec<_>>(), expected_deep);

  let base_wire = |span_names: Vec<String>| {
    let mut w = base_wire_map();
    w.span_names = Some(span_names);
    w
  };
  let too_deep = postcard::to_allocvec(&base_wire((0..=MAX_SPAN_CHAIN_DEPTH).map(|i| format!("s{i}")).collect())).unwrap();
  let too_deep_err = Message::from_postcard(&too_deep).expect_err("postcard decode must reject span_names > MAX_SPAN_CHAIN_DEPTH");
  assert!(matches!(too_deep_err, PostcardDecodeError::Postcard(postcard::Error::SerdeDeCustom)), "expected SerdeDeCustom depth rejection, got: {too_deep_err:?}");
  let too_long = postcard::to_allocvec(&base_wire(vec!["x".repeat(MAX_SPAN_NAME_BYTES + 1)])).unwrap();
  let too_long_err = Message::from_postcard(&too_long).expect_err("postcard decode must reject span name > MAX_SPAN_NAME_BYTES");
  assert!(matches!(too_long_err, PostcardDecodeError::Postcard(postcard::Error::SerdeDeCustom)), "expected SerdeDeCustom length rejection, got: {too_long_err:?}");
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn span_enter_restores_tls_on_exporter_panic() {
  struct PanicOnEnterExporter {
    should_panic: AtomicBool,
    records: Mutex<Vec<Arc<Message>>>,
  }
  impl Exporter for PanicOnEnterExporter {
    fn config(&self) -> ExporterConfig {
      ExporterConfig::new().with_default_level(LoggerLevel::Trace.as_u8())
    }
    fn export(&self, msg: &Message) -> Result<(), String> {
      assert!(!(self.should_panic.load(Ordering::Acquire) && msg.args.first().and_then(LogValue::as_str) == Some("enter")), "boom during span enter");
      self.records.lock().unwrap().push(Arc::new(msg.clone()));
      Ok(())
    }
  }

  let svc = service_clean();
  svc.set_span_events(SpanEvents::FULL);
  svc.set_span_event_level(LoggerLevel::Debug);
  let exp = Arc::new(PanicOnEnterExporter { should_panic: AtomicBool::new(true), records: Mutex::new(Vec::new()) });
  svc.register_exporter(exp.clone());

  let log = svc.logger("svc:panic-enter");

  // Case 1: No prior span active; panic during enter must leave Span::current() == None.
  assert!(Span::current().is_none());
  let root_span = log.span("failing-root");
  let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
    let _g = root_span.enter();
  }));
  assert!(res.is_err(), "exporter panic must propagate");
  assert!(Span::current().is_none(), "TLS span state must be restored to None after enter panic");
  assert!(SpanContext::current().is_none());

  // Case 2: Parent span active; panic during child enter must restore parent span in TLS.
  exp.should_panic.store(false, Ordering::Release);
  let parent = log.span_with_fields("parent-span", [("role", LogValue::from("parent"))]);
  let _parent_guard = parent.enter();
  assert_eq!(Span::current().as_ref().and_then(Span::name), Some("parent-span"));

  exp.should_panic.store(true, Ordering::Release);
  let child = log.span("failing-child");
  let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
    let _g = child.enter();
  }));
  assert!(res.is_err());
  let restored = Span::current().expect("parent span must be restored after child enter panic");
  assert_eq!(restored.context(), parent.context());
  assert_eq!(restored.name(), Some("parent-span"));
  assert_eq!(restored.field("role"), Some(LogValue::from("parent")));

  // Subsequent non-panicking enter must still emit lifecycle events cleanly (IN_SPAN_EVENT was reset).
  exp.should_panic.store(false, Ordering::Release);
  let ok_child = log.span("ok-child");
  {
    let _g = ok_child.enter();
    assert_eq!(Span::current().as_ref().and_then(Span::name), Some("ok-child"));
  }
  drop(ok_child);
  drop(_parent_guard);
  drop(parent);
  assert!(Span::current().is_none());

  let recs = exp.records.lock().unwrap();
  assert!(recs.iter().any(|m| m.span_name.as_deref() == Some("ok-child") && m.args.first().and_then(LogValue::as_str) == Some("enter")));
  assert!(recs.iter().any(|m| m.span_name.as_deref() == Some("ok-child") && m.args.first().and_then(LogValue::as_str) == Some("exit")));
}

#[test]
fn logger_name_clamped_to_256_bytes_and_roundtrips_postcard_and_json() {
  let svc = service_clean();
  let cap = rec(LoggerLevel::Info);
  svc.register_exporter(cap.clone());

  // 1. ASCII name > MAX_SPAN_NAME_BYTES is clamped to exactly 256 bytes.
  let long_ascii = "a".repeat(MAX_SPAN_NAME_BYTES + 100);
  let ascii_log = svc.logger(long_ascii);
  assert_eq!(ascii_log.name.len(), MAX_SPAN_NAME_BYTES);
  ascii_log.info(vec!["ascii".into()]);

  // 2. Multi-byte UTF-8 straddling byte 256 (255 ASCII + 3-byte '€') clamps to 255 bytes on char boundary.
  let mut utf8_name = "b".repeat(MAX_SPAN_NAME_BYTES - 1);
  utf8_name.push_str("€€€");
  let utf8_log = svc.logger(utf8_name);
  assert_eq!(utf8_log.name.len(), MAX_SPAN_NAME_BYTES - 1);
  assert!(utf8_log.name.is_char_boundary(utf8_log.name.len()));
  utf8_log.info(vec!["utf8".into()]);

  // 3. Direct mutation of `Logger.name` beyond 256 bytes is also clamped on emitted messages.
  let mut mutated_log = svc.logger("short");
  mutated_log.name = "c".repeat(MAX_SPAN_NAME_BYTES + 50);
  mutated_log.info(vec!["mutated".into()]);

  let msgs = cap.snapshot();
  assert_eq!(msgs.len(), 3);
  assert_eq!(msgs[0].name.len(), MAX_SPAN_NAME_BYTES);
  assert_eq!(msgs[1].name.len(), MAX_SPAN_NAME_BYTES - 1);
  assert_eq!(msgs[2].name.len(), MAX_SPAN_NAME_BYTES);

  // Every emitted message round-trips cleanly over postcard and JSON.
  for msg in &msgs {
    let pc = msg.to_postcard().unwrap();
    let from_pc = Message::from_postcard(&pc).unwrap();
    assert_eq!(from_pc, **msg);

    let json = serde_json::to_string(msg.as_ref()).unwrap();
    let from_json: Message = serde_json::from_str(&json).unwrap();
    assert_eq!(from_json, **msg);
  }
}

#[test]
fn span_record_propagates_to_nested_logs_child_spans_and_close_events() {
  let svc = service_clean();
  svc.set_span_events(SpanEvents::NEW | SpanEvents::ENTER | SpanEvents::EXIT | SpanEvents::CLOSE);
  svc.set_span_event_level(LoggerLevel::Debug);
  let cap = rec(LoggerLevel::Trace);
  svc.register_exporter(cap.clone());

  let log = svc.logger("http:middleware");
  let span = log.span_with_fields("http:request", [("method", LogValue::from("POST")), ("status", LogValue::from("pending"))]);

  {
    let _guard = span.enter();
    log.info(vec!["before-record".into()]);

    // Attach new outcome field and overwrite an initial static field via chained `record`.
    span.record("user.id", "u-42").record("status", 200u16);
    log.info(vec!["after-record".into()]);

    // Update via `Span::current()` and batch `record_fields`.
    Span::current().unwrap().record_fields([("status", LogValue::Uint(201)), ("bytes", LogValue::Uint(1024))]);
    log.info(vec!["after-current-record".into()]);

    // Child span created after recording inherits dynamically recorded fields.
    let child = log.span_with_fields("db:query", [("table", LogValue::from("orders"))]);
    child.record("rows", 7u64);
    child.in_scope(|| {
      log.info(vec!["inside-child".into()]);
    });
    drop(child);

    // Oversized key is safely dropped without panicking or corrupting existing fields.
    span.record("x".repeat(MAX_SPAN_KEY_BYTES + 10), "ignored");
  }
  drop(span);

  let msgs = cap.snapshot();
  let find = |text: &str| msgs.iter().find(|m| m.args.first().and_then(LogValue::as_str) == Some(text)).unwrap();

  let before = find("before-record");
  assert_eq!(before.bindings.get("method"), Some(&LogValue::from("POST")));
  assert_eq!(before.bindings.get("status"), Some(&LogValue::from("pending")));
  assert_eq!(before.bindings.get("user.id"), None);

  let after = find("after-record");
  assert_eq!(after.bindings.get("method"), Some(&LogValue::from("POST")));
  assert_eq!(after.bindings.get("status"), Some(&LogValue::Uint(200)));
  assert_eq!(after.bindings.get("user.id"), Some(&LogValue::from("u-42")));

  let after_current = find("after-current-record");
  assert_eq!(after_current.bindings.get("status"), Some(&LogValue::Uint(201)));
  assert_eq!(after_current.bindings.get("bytes"), Some(&LogValue::Uint(1024)));
  assert_eq!(after_current.bindings.get("user.id"), Some(&LogValue::from("u-42")));

  let inside_child = find("inside-child");
  assert_eq!(inside_child.bindings.get("method"), Some(&LogValue::from("POST")));
  assert_eq!(inside_child.bindings.get("status"), Some(&LogValue::Uint(201)));
  assert_eq!(inside_child.bindings.get("user.id"), Some(&LogValue::from("u-42")));
  assert_eq!(inside_child.bindings.get("table"), Some(&LogValue::from("orders")));
  assert_eq!(inside_child.bindings.get("rows"), Some(&LogValue::Uint(7)));

  // Close event for parent span includes all recorded outcome fields + timing.
  let parent_close = msgs.iter().find(|m| m.span_name.as_deref() == Some("http:request") && m.args.first().and_then(LogValue::as_str) == Some("close")).expect("parent close event must be emitted");
  assert_eq!(parent_close.bindings.get("method"), Some(&LogValue::from("POST")));
  assert_eq!(parent_close.bindings.get("status"), Some(&LogValue::Uint(201)));
  assert_eq!(parent_close.bindings.get("user.id"), Some(&LogValue::from("u-42")));
  assert_eq!(parent_close.bindings.get("bytes"), Some(&LogValue::Uint(1024)));
  assert!(parent_close.bindings.get("time.busy").is_some());
  assert!(parent_close.bindings.get("time.idle").is_some());

  // Recording at MAX_SPAN_CHAIN_DEPTH still attaches fields without exceeding chain depth.
  let mut deep = Span::named_with_fields("d00", [("d00", LogValue::Uint(0))]);
  for i in 1..MAX_SPAN_CHAIN_DEPTH {
    deep = deep.child_named_with_fields(format!("d{i:02}"), [(format!("d{i:02}"), LogValue::Uint(i as u64))]);
  }
  deep.record("outcome", "ok");
  deep.in_scope(|| {
    log.info(vec!["at-max-depth".into()]);
  });
  let deep_msg = cap.snapshot().into_iter().find(|m| m.args.first().and_then(LogValue::as_str) == Some("at-max-depth")).unwrap();
  assert_eq!(deep_msg.bindings.get("d00"), Some(&LogValue::Uint(0)));
  assert_eq!(deep_msg.bindings.get("outcome"), Some(&LogValue::from("ok")));
}

#[test]
fn span_dynamic_field_visibility_overwrites_clamping_and_max_depth() {
  let span = Span::named_with_fields("req", [("method", LogValue::from("GET")), ("status", LogValue::from("pending"))]);
  assert_eq!(span.fields_chain_depth(), 1);
  assert_eq!(span.fields_strong_count(), 1);
  assert_eq!(span.field("status"), Some(LogValue::from("pending")));
  assert_eq!(span.field("user"), None);

  // Dynamic writes become immediately visible through field(), fields(), depth, and strong_count.
  span.record("user", "alice").record("status", 200u64).record("user", "bob");
  assert_eq!(span.field("method"), Some(LogValue::from("GET")));
  assert_eq!(span.field("status"), Some(LogValue::Uint(200)));
  assert_eq!(span.field("user"), Some(LogValue::from("bob")));
  assert_eq!(span.fields_chain_depth(), 2);
  assert_eq!(span.fields_strong_count(), 1, "strong count must stay exact without leaking extra Arc clones");

  let snap = span.fields();
  assert_eq!(span.fields_strong_count(), 2);
  assert_eq!(snap.len(), 3);
  assert_eq!(snap.get("status"), Some(&LogValue::Uint(200)));
  assert_eq!(snap.get("user"), Some(&LogValue::from("bob")));
  let pairs: Vec<(&str, &LogValue)> = snap.iter().collect();
  assert_eq!(pairs, vec![("method", &LogValue::from("GET")), ("status", &LogValue::Uint(200)), ("user", &LogValue::from("bob"))]);
  drop(snap);
  assert_eq!(span.fields_strong_count(), 1);

  // Sequential recording respects MAX_SPAN_FIELDS clamping and preserves sorted order.
  let capped = Span::named("capped");
  for i in (0..(MAX_SPAN_FIELDS + 10)).rev() {
    capped.record(format!("k{i:03}"), i as u64);
  }
  let capped_fields = capped.fields();
  assert_eq!(capped_fields.len(), MAX_SPAN_FIELDS);
  let keys: Vec<&str> = capped_fields.iter().map(|(k, _)| k).collect();
  assert!(keys.windows(2).all(|w| w[0] < w[1]), "dynamic span fields must remain strictly sorted");

  // Recording at MAX_SPAN_CHAIN_DEPTH merges into the leaf without exceeding MAX_SPAN_CHAIN_DEPTH.
  let mut deep = Span::named_with_fields("d00", [("d00", LogValue::Uint(0))]);
  for i in 1..MAX_SPAN_CHAIN_DEPTH {
    deep = deep.child_named_with_fields(format!("d{i:02}"), [(format!("d{i:02}"), LogValue::Uint(i as u64))]);
  }
  assert_eq!(deep.fields_chain_depth(), MAX_SPAN_CHAIN_DEPTH);
  deep.record("outcome", "ok").record(format!("d{:02}", MAX_SPAN_CHAIN_DEPTH - 1), 999u64);
  assert_eq!(deep.fields_chain_depth(), MAX_SPAN_CHAIN_DEPTH);
  assert_eq!(deep.fields_strong_count(), 1);
  assert_eq!(deep.field("outcome"), Some(LogValue::from("ok")));
  assert_eq!(deep.field(&format!("d{:02}", MAX_SPAN_CHAIN_DEPTH - 1)), Some(LogValue::Uint(999)));
  assert_eq!(deep.fields().len(), MAX_SPAN_CHAIN_DEPTH + 1);
}

#[test]
fn span_child_and_current_or_root_isolate_dynamic_fields() {
  let parent = Span::named_with_fields("parent", [("a", LogValue::Int(1))]);
  parent.record("shared", "from-parent");

  let child1 = parent.child();
  let child2 = parent.child();
  assert_eq!(child1.name(), Some("parent"));
  assert_eq!(child1.field("shared"), Some(LogValue::from("from-parent")));
  assert_eq!(child2.field("shared"), Some(LogValue::from("from-parent")));

  // Recording on child1 must not mutate parent or sibling child2.
  child1.record("child_key", "c1").record("shared", "from-child1");
  assert_eq!(child1.field("child_key"), Some(LogValue::from("c1")));
  assert_eq!(child1.field("shared"), Some(LogValue::from("from-child1")));
  assert_eq!(parent.field("child_key"), None);
  assert_eq!(parent.field("shared"), Some(LogValue::from("from-parent")));
  assert_eq!(child2.field("child_key"), None);
  assert_eq!(child2.field("shared"), Some(LogValue::from("from-parent")));

  // Recording on parent after child creation must not leak into already-created children.
  parent.record("late_parent", "p2");
  assert_eq!(parent.field("late_parent"), Some(LogValue::from("p2")));
  assert_eq!(child1.field("late_parent"), None);
  assert_eq!(child2.field("late_parent"), None);

  // Span::current_or_root() inside an entered span isolates dynamic fields from the entered parent.
  parent.in_scope(|| {
    // Span::current() still shares SpanMeta so recording through current() updates parent.
    Span::current().unwrap().record("via_current", "yes");
    assert_eq!(parent.field("via_current"), Some(LogValue::from("yes")));

    let derived = Span::current_or_root();
    assert_eq!(derived.field("via_current"), Some(LogValue::from("yes")));
    derived.record("derived_only", "isolated");
    assert_eq!(derived.field("derived_only"), Some(LogValue::from("isolated")));
    assert_eq!(parent.field("derived_only"), None);
  });

  // Invalid and anonymous spans keep meta: None on child().
  let invalid = Span::new([0; 16], [0; 8], 0);
  let invalid_child = invalid.child();
  assert_eq!(invalid_child.name(), None);
  assert!(invalid_child.fields().is_empty());
  assert_eq!(invalid_child.fields_strong_count(), 0);
  assert_eq!(invalid_child.fields_chain_depth(), 0);
  invalid_child.record("ignored", "v");
  assert!(invalid_child.fields().is_empty());

  let anon = Span::root();
  let anon_child = anon.child();
  assert_eq!(anon_child.name(), None);
  assert!(anon_child.fields().is_empty());
  anon_child.record("ignored", "v");
  assert!(anon_child.fields().is_empty());
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn span_record_concurrent_writers_and_log_readers_stay_consistent() {
  let svc = service_clean();
  let cap = rec(LoggerLevel::Trace);
  svc.register_exporter(cap.clone());
  let log = svc.logger("conc:span");
  let span = Span::named_with_fields("conc", [("base", LogValue::Uint(0))]);

  let barrier = Arc::new(Barrier::new(2));
  let (b_w, s_w) = (Arc::clone(&barrier), span.clone());
  let writer = std::thread::spawn(move || {
    b_w.wait();
    for i in 0..32u64 {
      s_w.record(format!("k{i:02}"), i);
    }
  });

  barrier.wait();
  span.in_scope(|| {
    for _ in 0..32 {
      log.info(vec!["probe".into()]);
      let _ = span.fields();
    }
  });
  writer.join().unwrap();

  for i in 0..32u64 {
    assert_eq!(span.field(&format!("k{i:02}")), Some(LogValue::Uint(i)));
  }
  assert_eq!(span.fields().len(), 33);
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(flavor = "current_thread")]
async fn instrument_inline_non_unpin_and_concrete_wrapper() {
  use std::future::Future;
  use std::pin::Pin;
  use std::task::{Context, Poll, Waker};

  let (svc, cap) = (service_clean(), rec(LoggerLevel::Trace));
  svc.register_exporter(cap.clone());
  svc.set_span_events(SpanEvents::FULL);
  let log = svc.logger("inline:inst");

  // 1. !Unpin async block holding a self-reference across .await.
  let span = log.span_with_fields("non-unpin", [("stage", LogValue::from("start"))]);
  let result = async {
    let local = String::from("borrowed-across-yield");
    let local_ref = &local;
    log.info(vec!["before-yield".into()]);
    tokio::task::yield_now().await;
    Span::current().unwrap().record("stage", "done");
    log.info(vec![local_ref.as_str().into()]);
    local_ref.len()
  }
  .instrument(span)
  .await;
  assert_eq!(result, "borrowed-across-yield".len());

  let snap = cap.snapshot();
  let after = snap.iter().find(|m| m.args.first().and_then(LogValue::as_str) == Some("borrowed-across-yield")).unwrap();
  assert_eq!(after.bindings.get("stage"), Some(&LogValue::from("done")));
  let close = snap.iter().find(|m| m.args.first().and_then(LogValue::as_str) == Some("close")).unwrap();
  assert_eq!(close.bindings.get("stage"), Some(&LogValue::from("done")));

  // 2. Concrete Instrumented<F> wrapper retains span(), inner(), into_inner() for Unpin futures.
  let wrapper_span = Span::named("wrapper");
  let mut wrapped = cordis_logger::Instrumented::new(std::future::ready(77u32), wrapper_span.clone());
  assert_eq!(wrapped.span(), wrapper_span);
  let _inner_ref: &std::future::Ready<u32> = wrapped.inner();
  let waker = Waker::noop();
  let mut cx = Context::from_waker(waker);
  assert_eq!(Pin::new(&mut wrapped).poll(&mut cx), Poll::Ready(77));
  let _inner_owned: std::future::Ready<u32> = wrapped.into_inner();
}

#[test]
fn child_logger_single_clone_flat_bindings_and_empty_sharing() {
  let svc = service_clean();
  let root = svc.logger("child:flat");
  assert_eq!(root.flat_bindings_strong_count(), 0);
  assert!(root.bindings().is_empty());

  // Empty child on root keeps no FlatBindings allocation.
  let root_empty = root.child(std::iter::empty::<(&str, LogValue)>());
  assert_eq!(root_empty.flat_bindings_strong_count(), 0);

  // First non-empty child allocates a single FlatBindings Arc.
  let parent = root.child([("env", LogValue::from("prod")), ("svc", LogValue::from("api"))]);
  assert_eq!(parent.flat_bindings_strong_count(), 1);

  // Empty child shares parent's FlatBindings Arc without cloning entries.
  let shared = parent.child(std::iter::empty::<(&str, LogValue)>());
  assert_eq!(parent.flat_bindings_strong_count(), 2);
  assert_eq!(shared.flat_bindings_strong_count(), 2);
  drop(shared);
  assert_eq!(parent.flat_bindings_strong_count(), 1);

  // Non-empty child copies parent entries once into a new FlatBindings Arc and leaves parent untouched.
  let child = parent.child([("svc", LogValue::from("worker")), ("req", LogValue::Uint(42))]);
  assert_eq!(parent.flat_bindings_strong_count(), 1);
  assert_eq!(child.flat_bindings_strong_count(), 1);
  assert_eq!(parent.bindings().get("svc"), Some(&LogValue::from("api")));
  assert_eq!(parent.bindings().get("req"), None);
  assert_eq!(child.bindings().get("env"), Some(&LogValue::from("prod")));
  assert_eq!(child.bindings().get("svc"), Some(&LogValue::from("worker")));
  assert_eq!(child.bindings().get("req"), Some(&LogValue::Uint(42)));
}

#[test]
fn recycle_message_clears_span_names_and_thread_metadata() {
  // Run on a dedicated thread so thread-local scratch recycling is isolated.
  std::thread::Builder::new()
    .name("recycle-meta-worker".into())
    .spawn(|| {
      let svc = LoggerService::with_buffer_capacity(0);
      if let Some(id) = svc.console_exporter_id() {
        svc.remove_exporter(id);
      }
      svc.refresh_env_log_filter_from(|_| None);
      let noop_cfg = ExporterConfig::new().with_default_level(LoggerLevel::Trace.as_u8()).with_thread_ids(true).with_thread_names(true);
      let noop_id = svc.register_exporter(Arc::new(NoopExporter(noop_cfg)));
      let log = svc.logger("recycle:meta");

      let weak_outer = {
        let outer = Span::named("outer-ephemeral-span");
        let _g_outer = outer.enter();
        let inner = Span::current_or_root_named("inner-ephemeral-span");
        let _g_inner = inner.enter();
        let weak = Arc::downgrade(&inner.span_names()[0]);
        assert!(weak.upgrade().is_some());
        // Log inside nested spans: NoopExporter drops its borrow immediately, so recycle_message parks the Message in TLS.
        log.info(vec!["spanned-recycle".into()]);
        weak
      };

      // After dropping both spans, the parked thread-local scratch Message must NOT retain the outer span name via span_names.
      assert!(weak_outer.upgrade().is_none(), "recycled thread-local Message must clear span_names immediately");

      // Subsequent log without span and without thread capture must not see stale span_names, thread_id, or thread_name.
      assert!(svc.remove_exporter(noop_id));
      let cap = rec(LoggerLevel::Trace);
      svc.register_exporter(cap.clone());
      log.info(vec!["after-recycle".into()]);
      let snap = cap.snapshot();
      assert_eq!(snap.len(), 1);
      assert!(snap[0].span_names.is_none());
      assert_eq!(snap[0].thread_id(), None);
      assert_eq!(snap[0].thread_name(), None);
    })
    .unwrap()
    .join()
    .unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn pooled_message_reflects_same_thread_logger_name_mutation() {
  struct NameAndPtrObserver {
    records: Mutex<Vec<(usize, String)>>,
  }
  impl Exporter for NameAndPtrObserver {
    fn config(&self) -> ExporterConfig {
      ExporterConfig::new().with_default_level(LoggerLevel::Trace.as_u8())
    }
    fn export(&self, msg: &Message) -> Result<(), String> {
      self.records.lock().unwrap().push((msg as *const Message as usize, msg.name.to_string()));
      Ok(())
    }
  }

  std::thread::spawn(|| {
    let svc = LoggerService::with_buffer_capacity(0);
    if let Some(id) = svc.console_exporter_id() {
      svc.remove_exporter(id);
    }
    svc.refresh_env_log_filter_from(|_| None);
    let obs = Arc::new(NameAndPtrObserver { records: Mutex::new(Vec::new()) });
    svc.register_exporter(obs.clone());

    let mut log = svc.logger("svc:original");
    log.info(vec!["first".into()]);

    log.name = "svc:mutated".into();
    log.info(vec!["second".into()]);

    log.name = "svc:original".into();
    log.info(vec!["third".into()]);

    let records = obs.records.lock().unwrap().clone();
    assert_eq!(records.len(), 3);
    assert_eq!(records[0].0, records[1].0, "second log must reuse recycled TLS Message: {records:?}");
    assert_eq!(records[1].0, records[2].0, "third log must reuse recycled TLS Message: {records:?}");
    let names: Vec<&str> = records.iter().map(|(_, n)| n.as_str()).collect();
    assert_eq!(names, vec!["svc:original", "svc:mutated", "svc:original"]);
  })
  .join()
  .unwrap();
}

#[test]
fn log_value_from_error_handles_single_chain_cycles_and_depth_bounds() {
  #[derive(Debug)]
  struct ChainError {
    msg: String,
    source: Option<Box<ChainError>>,
  }
  impl std::fmt::Display for ChainError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
      f.write_str(&self.msg)
    }
  }
  impl std::error::Error for ChainError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
      self.source.as_deref().map(|e| e as &(dyn std::error::Error + 'static))
    }
  }

  // 1. Single error without source.
  let single = ChainError { msg: "disk full".into(), source: None };
  let single_val = LogValue::from_error(&single);
  let single_obj = single_val.as_object().expect("error must convert to object");
  assert_eq!(single_obj.get("message"), Some(&LogValue::from("disk full")));
  assert_eq!(single_obj.get("causes"), None);
  assert_eq!(single_obj.get("causes_truncated"), None);

  // 2. Multi-level Error::source() chain.
  let chain = ChainError {
    msg: "request failed".into(),
    source: Some(Box::new(ChainError { msg: "db query failed".into(), source: Some(Box::new(ChainError { msg: "connection reset".into(), source: None })) })),
  };
  let chain_val = LogValue::from_error(&chain);
  let chain_obj = chain_val.as_object().unwrap();
  assert_eq!(chain_obj.get("message"), Some(&LogValue::from("request failed")));
  assert_eq!(chain_obj.get("causes").and_then(LogValue::as_array), Some(&[LogValue::from("db query failed"), LogValue::from("connection reset")][..]));
  assert_eq!(chain_obj.get("causes_truncated"), None);

  // 3. Self-cyclic error (zero unsafe).
  #[derive(Debug)]
  struct SelfCycleError;
  impl std::fmt::Display for SelfCycleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
      f.write_str("self-cycle")
    }
  }
  impl std::error::Error for SelfCycleError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
      Some(self)
    }
  }
  let self_val = LogValue::from_error(&SelfCycleError);
  let self_obj = self_val.as_object().unwrap();
  assert_eq!(self_obj.get("message"), Some(&LogValue::from("self-cycle")));
  assert_eq!(self_obj.get("causes"), None);
  assert_eq!(self_obj.get("causes_truncated"), Some(&LogValue::Bool(true)));

  // 4. Mutual 2-node cyclic error chain (A -> B -> A, zero unsafe).
  #[derive(Debug)]
  struct CycleA(#[allow(dead_code)] u8);
  #[derive(Debug)]
  struct CycleB(#[allow(dead_code)] u8);
  static CYCLE_A: CycleA = CycleA(1);
  static CYCLE_B: CycleB = CycleB(2);
  impl std::fmt::Display for CycleA {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
      f.write_str("cycle-a")
    }
  }
  impl std::fmt::Display for CycleB {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
      f.write_str("cycle-b")
    }
  }
  impl std::error::Error for CycleA {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
      Some(&CYCLE_B)
    }
  }
  impl std::error::Error for CycleB {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
      Some(&CYCLE_A)
    }
  }
  let cycle_val = LogValue::from_error(&CYCLE_A);
  let cycle_obj = cycle_val.as_object().unwrap();
  assert_eq!(cycle_obj.get("message"), Some(&LogValue::from("cycle-a")));
  assert_eq!(cycle_obj.get("causes").and_then(LogValue::as_array), Some(&[LogValue::from("cycle-b")][..]));
  assert_eq!(cycle_obj.get("causes_truncated"), Some(&LogValue::Bool(true)));

  // 5. Exact MAX_LOG_ARRAY_LEN causes is not truncated.
  let build_chain = |cause_count: usize| {
    let mut cur = ChainError { msg: format!("cause-{cause_count}"), source: None };
    for i in (1..cause_count).rev() {
      cur = ChainError { msg: format!("cause-{i}"), source: Some(Box::new(cur)) };
    }
    ChainError { msg: "root-err".into(), source: Some(Box::new(cur)) }
  };
  let exact = build_chain(MAX_LOG_ARRAY_LEN);
  let exact_val = LogValue::from_error(&exact);
  let exact_obj = exact_val.as_object().unwrap();
  assert_eq!(exact_obj.get("message"), Some(&LogValue::from("root-err")));
  let exact_causes = exact_obj.get("causes").and_then(LogValue::as_array).unwrap();
  assert_eq!(exact_causes.len(), MAX_LOG_ARRAY_LEN);
  assert_eq!(exact_causes.first().and_then(LogValue::as_str), Some("cause-1"));
  assert_eq!(exact_causes.last().and_then(LogValue::as_str), Some(format!("cause-{MAX_LOG_ARRAY_LEN}").as_str()));
  assert_eq!(exact_obj.get("causes_truncated"), None);

  // 6. Over-depth chain (> MAX_LOG_ARRAY_LEN) truncates and sets causes_truncated=true.
  let deep = build_chain(MAX_LOG_ARRAY_LEN + 5);
  let deep_val = LogValue::from_error(&deep);
  let deep_obj = deep_val.as_object().unwrap();
  let deep_causes = deep_obj.get("causes").and_then(LogValue::as_array).unwrap();
  assert_eq!(deep_causes.len(), MAX_LOG_ARRAY_LEN);
  assert_eq!(deep_obj.get("causes_truncated"), Some(&LogValue::Bool(true)));

  // 7. #[repr(transparent)] newtype wrapper around std::io::Error preserves causes without false cycle truncation.
  #[derive(Debug)]
  #[repr(transparent)]
  struct TransparentIoError(std::io::Error);
  impl std::fmt::Display for TransparentIoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
      f.write_str("transparent-io")
    }
  }
  impl std::error::Error for TransparentIoError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
      Some(&self.0)
    }
  }
  let transparent_err = TransparentIoError(std::io::Error::other("io-boom"));
  let transparent_val = LogValue::from_error(&transparent_err);
  let transparent_obj = transparent_val.as_object().unwrap();
  assert_eq!(transparent_obj.get("message"), Some(&LogValue::from("transparent-io")));
  assert_eq!(transparent_obj.get("causes").and_then(LogValue::as_array), Some(&[LogValue::from("io-boom")][..]));
  assert_eq!(transparent_obj.get("causes_truncated"), None);

  // 8. Multi-level nested by-value wrappers (Outer(Middle(Inner))) sharing one data address preserve full chain.
  #[derive(Debug)]
  struct InnerValError(&'static str);
  #[derive(Debug)]
  #[repr(transparent)]
  struct MiddleValError(InnerValError);
  #[derive(Debug)]
  #[repr(transparent)]
  struct OuterValError(MiddleValError);
  impl std::fmt::Display for InnerValError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
      f.write_str(self.0)
    }
  }
  impl std::error::Error for InnerValError {}
  impl std::fmt::Display for MiddleValError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
      f.write_str("middle-val")
    }
  }
  impl std::error::Error for MiddleValError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
      Some(&self.0)
    }
  }
  impl std::fmt::Display for OuterValError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
      f.write_str("outer-val")
    }
  }
  impl std::error::Error for OuterValError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
      Some(&self.0)
    }
  }
  let nested = OuterValError(MiddleValError(InnerValError("inner-val")));
  let nested_val = LogValue::from_error(&nested);
  let nested_obj = nested_val.as_object().unwrap();
  assert_eq!(nested_obj.get("message"), Some(&LogValue::from("outer-val")));
  assert_eq!(nested_obj.get("causes").and_then(LogValue::as_array), Some(&[LogValue::from("middle-val"), LogValue::from("inner-val")][..]));
  assert_eq!(nested_obj.get("causes_truncated"), None);

  // 9. Offset-zero struct wrapper with extra fields preserves full cause chain.
  #[derive(Debug)]
  #[repr(C)]
  struct OffsetZeroStructError {
    inner: std::io::Error,
    code: u32,
  }
  impl std::fmt::Display for OffsetZeroStructError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
      write!(f, "offset-zero-struct({})", self.code)
    }
  }
  impl std::error::Error for OffsetZeroStructError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
      Some(&self.inner)
    }
  }
  let offset_zero = OffsetZeroStructError { inner: std::io::Error::other("offset-zero-inner"), code: 42 };
  let offset_zero_val = LogValue::from_error(&offset_zero);
  let offset_zero_obj = offset_zero_val.as_object().unwrap();
  assert_eq!(offset_zero_obj.get("message"), Some(&LogValue::from("offset-zero-struct(42)")));
  assert_eq!(offset_zero_obj.get("causes").and_then(LogValue::as_array), Some(&[LogValue::from("offset-zero-inner")][..]));
  assert_eq!(offset_zero_obj.get("causes_truncated"), None);

  // 10. Payload-first enum wrapper preserves full cause chain.
  #[derive(Debug)]
  enum PayloadFirstEnumError {
    Wrapped(std::io::Error),
  }
  impl std::fmt::Display for PayloadFirstEnumError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
      f.write_str("payload-first-enum")
    }
  }
  impl std::error::Error for PayloadFirstEnumError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
      match self {
        Self::Wrapped(e) => Some(e),
      }
    }
  }
  let enum_err = PayloadFirstEnumError::Wrapped(std::io::Error::other("enum-inner"));
  let enum_val = LogValue::from_error(&enum_err);
  let enum_obj = enum_val.as_object().unwrap();
  assert_eq!(enum_obj.get("message"), Some(&LogValue::from("payload-first-enum")));
  assert_eq!(enum_obj.get("causes").and_then(LogValue::as_array), Some(&[LogValue::from("enum-inner")][..]));
  assert_eq!(enum_obj.get("causes_truncated"), None);

  // 11. ZST wrapper error around ZST inner error preserves full cause chain.
  #[derive(Debug)]
  struct ZstInnerError;
  #[derive(Debug)]
  struct ZstOuterError(ZstInnerError);
  impl std::fmt::Display for ZstInnerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
      f.write_str("zst-inner")
    }
  }
  impl std::error::Error for ZstInnerError {}
  impl std::fmt::Display for ZstOuterError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
      f.write_str("zst-outer")
    }
  }
  impl std::error::Error for ZstOuterError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
      Some(&self.0)
    }
  }
  let zst_err = ZstOuterError(ZstInnerError);
  let zst_val = LogValue::from_error(&zst_err);
  let zst_obj = zst_val.as_object().unwrap();
  assert_eq!(zst_obj.get("message"), Some(&LogValue::from("zst-outer")));
  assert_eq!(zst_obj.get("causes").and_then(LogValue::as_array), Some(&[LogValue::from("zst-inner")][..]));
  assert_eq!(zst_obj.get("causes_truncated"), None);

  // 12. Wrapped cyclic error preserves immediate cause and still stops cleanly with causes_truncated=true.
  #[derive(Debug)]
  #[repr(transparent)]
  struct WrappedSelfCycle(SelfCycleError);
  impl std::fmt::Display for WrappedSelfCycle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
      f.write_str("wrapped-self-cycle")
    }
  }
  impl std::error::Error for WrappedSelfCycle {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
      Some(&self.0)
    }
  }
  let wrapped_cycle = WrappedSelfCycle(SelfCycleError);
  let wrapped_cycle_val = LogValue::from_error(&wrapped_cycle);
  let wrapped_cycle_obj = wrapped_cycle_val.as_object().unwrap();
  assert_eq!(wrapped_cycle_obj.get("message"), Some(&LogValue::from("wrapped-self-cycle")));
  assert_eq!(wrapped_cycle_obj.get("causes").and_then(LogValue::as_array), Some(&[LogValue::from("self-cycle")][..]));
  assert_eq!(wrapped_cycle_obj.get("causes_truncated"), Some(&LogValue::Bool(true)));
}

#[test]
fn logger_error_helpers_gate_disabled_levels_and_round_trip_wire_formats() {
  use std::sync::atomic::AtomicUsize;

  #[derive(Debug)]
  struct CountingError {
    msg: String,
    fmt_calls: Arc<AtomicUsize>,
    source_calls: Arc<AtomicUsize>,
    inner: Option<Box<CountingError>>,
  }
  impl CountingError {
    fn new(msg: impl Into<String>, inner: Option<CountingError>) -> (Self, Arc<AtomicUsize>, Arc<AtomicUsize>) {
      let fmt_calls = Arc::new(AtomicUsize::new(0));
      let source_calls = Arc::new(AtomicUsize::new(0));
      (Self { msg: msg.into(), fmt_calls: Arc::clone(&fmt_calls), source_calls: Arc::clone(&source_calls), inner: inner.map(Box::new) }, fmt_calls, source_calls)
    }
  }
  impl std::fmt::Display for CountingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
      self.fmt_calls.fetch_add(1, Ordering::Relaxed);
      f.write_str(&self.msg)
    }
  }
  impl std::error::Error for CountingError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
      self.source_calls.fetch_add(1, Ordering::Relaxed);
      self.inner.as_deref().map(|e| e as &(dyn std::error::Error + 'static))
    }
  }

  // 1. Disabled-level gating: global ceiling (maybe_enabled), per-target filter (check_enabled_with_gate), and logger Off override.
  let svc = service_clean();
  let cap = rec(LoggerLevel::Error);
  svc.register_exporter(cap.clone());
  let (inner_err, inner_fmt, inner_src) = CountingError::new("inner-io", None);
  let (err, fmt_calls, src_calls) = CountingError::new("outer-op", Some(inner_err));

  let log = svc.logger("svc:gated");
  log.warn_err(vec!["should-skip-warn".into()], &err);
  assert_eq!(fmt_calls.load(Ordering::Relaxed), 0, "warn_err must not format error when warn is below ceiling");
  assert_eq!(src_calls.load(Ordering::Relaxed), 0, "warn_err must not walk source() when warn is below ceiling");
  assert_eq!(inner_fmt.load(Ordering::Relaxed), 0);
  assert_eq!(inner_src.load(Ordering::Relaxed), 0);

  let svc_target = service_clean();
  let target_cap = Arc::new(RecordingExporter::new(ExporterConfig::new()));
  svc_target.register_exporter(target_cap.clone());
  svc_target.set_level_filter(Some(LogLevelFilter::parse("off,other=trace").unwrap()));
  svc_target.logger("svc:gated").log_error(LoggerType::Error, LoggerLevel::Error.as_u8(), vec!["should-skip-target".into()], &err);
  assert_eq!(fmt_calls.load(Ordering::Relaxed), 0, "log_error must not format error when target is disabled");
  assert_eq!(src_calls.load(Ordering::Relaxed), 0, "log_error must not walk source() when target is disabled");
  assert!(target_cap.snapshot().is_empty());

  let svc_fb = service_clean();
  let fb_cap = Arc::new(RecordingExporter::new(ExporterConfig::new()));
  svc_fb.register_exporter(fb_cap.clone());
  let mut silent = svc_fb.logger("svc:silent");
  silent.level = Some(LoggerLevel::Off.as_u8());
  silent.error_err(vec!["should-skip-off".into()], &err);
  assert_eq!(fmt_calls.load(Ordering::Relaxed), 0, "error_err must not format error when logger override is Off");
  assert_eq!(src_calls.load(Ordering::Relaxed), 0, "error_err must not walk source() when logger override is Off");
  assert!(cap.snapshot().is_empty() && fb_cap.snapshot().is_empty());

  // 2. Enabled error_err and warn_err populate structured error binding, preserve args & child bindings, and track caller location.
  let svc_ok = service_clean();
  let ok_cap = rec(LoggerLevel::Trace);
  svc_ok.register_exporter(ok_cap.clone());
  let child = svc_ok.logger("svc:api").child([("req", LogValue::Uint(7))]);
  child.error_err(vec!["request failed".into()], &err);
  child.warn_err(vec!["retrying".into()], &err);

  assert_eq!(fmt_calls.load(Ordering::Relaxed), 2);
  assert_eq!(src_calls.load(Ordering::Relaxed), 2);
  assert_eq!(inner_fmt.load(Ordering::Relaxed), 2);

  let snap = ok_cap.snapshot();
  assert_eq!(snap.len(), 2);
  assert_eq!((snap[0].kind, snap[0].level), (LoggerType::Error, LoggerLevel::Error.as_u8()));
  assert_eq!((snap[1].kind, snap[1].level), (LoggerType::Warn, LoggerLevel::Warn.as_u8()));
  assert_eq!(snap[0].args, vec![LogValue::from("request failed")]);
  assert_eq!(snap[1].args, vec![LogValue::from("retrying")]);
  assert!(snap[0].file.is_some() && snap[0].line.is_some());
  assert!(snap[1].file.is_some() && snap[1].line.is_some());
  assert_eq!(snap[0].bindings.get("req"), Some(&LogValue::Uint(7)));
  let err_obj = snap[0].bindings.get("error").and_then(LogValue::as_object).expect("error binding must be an object");
  assert_eq!(err_obj.get("message"), Some(&LogValue::from("outer-op")));
  assert_eq!(err_obj.get("causes").and_then(LogValue::as_array), Some(&[LogValue::from("inner-io")][..]));

  // 3. Postcard round-trip and JSON encoding of structured error binding.
  let encoded = snap[0].to_postcard().unwrap();
  assert_eq!(Message::from_postcard(&encoded).unwrap(), *snap[0]);

  #[cfg(feature = "json")]
  {
    let parsed = enc_json(FormatOptions { format: OutputFormat::Json, ..FormatOptions::default() }, &snap[0]);
    assert_eq!(parsed["args"], serde_json::json!(["request failed"]));
    assert_eq!(parsed["bindings"]["req"], serde_json::json!(7));
    assert_eq!(parsed["bindings"]["error"], serde_json::json!({"message": "outer-op", "causes": ["inner-io"]}));
  }

  // 4. Oversized error string is clamped by clamp_log_value when logged.
  let (big_err, _, _) = CountingError::new("E".repeat(MAX_LOG_STRING_BYTES + 1024), None);
  child.error_err(vec!["oversized".into()], &big_err);
  let last = ok_cap.snapshot().pop().unwrap();
  let clamped_msg = last.bindings.get("error").and_then(LogValue::as_object).and_then(|o| o.get("message")).and_then(LogValue::as_str).unwrap();
  assert_eq!(clamped_msg.len(), MAX_LOG_STRING_BYTES);
}

#[test]
fn target_filtered_per_epoch_cache_handles_disabled_multi_exporter_buffer_and_invalidation() {
  let svc = service_clean();
  svc.set_level_filter(LogLevelFilter::parse("warn,app:hot=trace"));

  let exp_a = Arc::new(RecordingExporter::new(ExporterConfig::default()));
  let id_a = svc.register_exporter(exp_a.clone());

  let cold = svc.logger("app:cold");
  let hot = svc.logger("app:hot:req");

  // 1. Cold target is below global ceiling (trace), so cache populates on first call and resolves disabled logs in O(1).
  assert!(!cold.is_enabled(LoggerLevel::Info.as_u8()));
  assert!(!cold.is_enabled(LoggerLevel::Debug.as_u8()));
  assert!(cold.is_enabled(LoggerLevel::Warn.as_u8()));
  cold.debug(vec!["cold-debug-1".into()]);
  cold.info(vec!["cold-info-1".into()]);
  cold.warn(vec!["cold-warn-1".into()]);

  // Hot target is enabled up to trace on single exporter (cache miss -> reuse snapshot, then cache hit).
  hot.trace(vec!["hot-trace-1".into()]);
  hot.trace(vec!["hot-trace-2".into()]);
  assert_eq!(exp_a.len(), 3);

  // 2. Dynamic epoch invalidation via set_level_filter updates cached limits immediately.
  svc.set_level_filter(LogLevelFilter::parse("warn,app:cold=debug,app:hot=error"));
  assert!(cold.is_enabled(LoggerLevel::Debug.as_u8()));
  assert!(!hot.is_enabled(LoggerLevel::Info.as_u8()));
  cold.debug(vec!["cold-debug-2".into()]);
  hot.info(vec!["hot-info-blocked".into()]);
  assert_eq!(exp_a.len(), 4);

  // 3. Multi-exporter dispatch with distinct target rules + active ring buffer.
  let mut cfg_b = ExporterConfig::new();
  cfg_b.levels = LogLevelFilter::parse("error,app:hot=trace");
  let exp_b = Arc::new(RecordingExporter::new(cfg_b));
  let id_b = svc.register_exporter(exp_b.clone());
  svc.set_buffer_capacity(16);

  assert!(hot.is_enabled(LoggerLevel::Trace.as_u8()));
  hot.trace(vec!["hot-trace-exp-b-only".into()]);
  cold.debug(vec!["cold-debug-exp-a-and-buf".into()]);
  assert_eq!(exp_a.len(), 5);
  assert_eq!(exp_b.len(), 1);
  assert_eq!(svc.history().len(), 1, "ring buffer uses env_filter so only cold-debug is buffered");

  // 4. Buffer-only dispatch (all exporters removed while buffer_enabled is true).
  assert!(svc.remove_exporter(id_a));
  assert!(svc.remove_exporter(id_b));
  assert!(cold.is_enabled(LoggerLevel::Debug.as_u8()));
  assert!(!hot.is_enabled(LoggerLevel::Info.as_u8()));
  cold.debug(vec!["cold-buffer-only".into()]);
  hot.info(vec!["hot-buffer-blocked".into()]);
  assert_eq!(svc.history().len(), 2);

  // 5. Re-register exporter, verify exporter config reload invalidates cache, and verify direct Logger.level/name mutations + clone/child isolation.
  let id_c = svc.register_exporter(exp_a.clone());
  svc.set_buffer_capacity(0);
  svc.set_level_filter(LogLevelFilter::parse("warn,app:hot=trace"));

  let mut mutable = svc.logger("app:cold");
  assert!(!mutable.is_enabled(LoggerLevel::Debug.as_u8())); // warms cache for ("app:cold", None)
  let cloned = mutable.clone();
  assert!(!cloned.is_enabled(LoggerLevel::Debug.as_u8()));

  // Mutating public `level` invalidates cache via packed level key; `env_filter` takes precedence over logger override, so clear env target default to test override.
  svc.set_level_filter(LogLevelFilter::parse("app:hot=trace"));
  assert!(!mutable.is_enabled(LoggerLevel::Debug.as_u8())); // warms cache for ("app:cold", None) -> Info
  mutable.level = Some(LoggerLevel::Debug.as_u8());
  assert!(mutable.is_enabled(LoggerLevel::Debug.as_u8()));
  assert!(!cloned.is_enabled(LoggerLevel::Debug.as_u8()));

  // Child inherits level without sharing mutable cache state.
  let mut child = cloned.child([("k", LogValue::from("v"))]);
  assert!(!child.is_enabled(LoggerLevel::Debug.as_u8()));
  child.level = Some(LoggerLevel::Debug.as_u8());
  assert!(child.is_enabled(LoggerLevel::Debug.as_u8()));
  assert!(!cloned.is_enabled(LoggerLevel::Debug.as_u8()));

  // Mutating public `name` bypasses cache safely.
  let mut renamed = svc.logger("app:cold");
  assert!(!renamed.is_enabled(LoggerLevel::Trace.as_u8()));
  renamed.name = "app:hot".into();
  assert!(renamed.is_enabled(LoggerLevel::Trace.as_u8()));

  // Exporter config update invalidates cache.
  assert_eq!(svc.update_exporter_config(id_c, ExporterConfig::new().with_default_level(LoggerLevel::Off.as_u8())), Ok(true));
  assert!(!hot.is_enabled(LoggerLevel::Error.as_u8()));
  assert!(!renamed.is_enabled(LoggerLevel::Error.as_u8()));
}

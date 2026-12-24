use std::collections::BTreeMap;
use std::sync::Arc;

use cordis_logger::{
  ConsoleExporter, DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, Exporter, ExporterConfig, LogLevelFilter, LogValue, LoggerLevel, LoggerType, Message, OutputFormat, PostcardDecodeError,
  render_pretty,
};

#[cfg(not(target_arch = "wasm32"))]
use crate::common::{SharedBuf, TempDirGuard, decode_postcard_frames, service_clean};

#[test]
fn formatting_sanitization_typed_values_and_postcard_bounds() {
  assert_eq!(
    (OutputFormat::parse("pretty"), OutputFormat::parse("JSON"), OutputFormat::parse("postcard"), OutputFormat::parse("xml")),
    (Some(OutputFormat::Pretty), Some(OutputFormat::Json), Some(OutputFormat::Postcard), None)
  );
  assert_eq!(OutputFormat::Json.as_str(), "json");

  // LogValue conversions, as_str, and Display.
  assert_eq!(LogValue::from("hello").as_str(), Some("hello"));
  for v in [LogValue::from(-5i64), LogValue::from(5u64), LogValue::from(1.25f64), LogValue::from(true), LogValue::Null] {
    assert_eq!(v.as_str(), None);
  }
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
  assert_eq!(
    [LogValue::from("abc"), LogValue::Int(-42), LogValue::Uint(99), LogValue::Float(3.5), LogValue::Bool(true), LogValue::Null].map(|v| v.to_string()),
    ["abc", "-42", "99", "3.5", "true", "null"]
  );

  // Control-character sanitization keeps tabs and escapes CR/LF/ESC/NUL.
  let base = Message {
    sn: 4,
    ts: 1234,
    name: Arc::from("app"),
    kind: LoggerType::Info,
    level: LoggerLevel::Info.as_u8(),
    args: vec!["ready on".into(), "8080".into()],
    bindings: Arc::new(BTreeMap::from([("env".to_owned(), LogValue::from("prod"))])),
  };
  assert_eq!(render_pretty(&base), "[I] app ready on 8080 env=prod");
  let injected = Message {
    name: Arc::from("app\nforged"),
    args: vec!["ok\r\n[E] forged\x1b[31mred\x00\tkeep".into()],
    bindings: Arc::new(BTreeMap::from([("k\r".to_owned(), LogValue::from("v\n2"))])),
    ..base.clone()
  };
  assert_eq!(render_pretty(&injected), "[I] app\\nforged ok\\r\\n[E] forged\\x1b[31mred\\u{0000}\tkeep k\\r=v\\n2");

  // Typed bindings + non-finite floats in pretty and postcard.
  let typed = Message {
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
  let pretty = render_pretty(&typed);
  for needle in ["[I] api status 200 true null", "active=true", "count=42", "delta=-7", "empty=null", "note=ok\\nline2", "ratio=0.75"] {
    assert!(pretty.contains(needle), "missing {needle}: {pretty}");
  }

  let decoded_nf = Message::from_postcard(&typed.to_postcard().unwrap()).unwrap();
  assert!(matches!(decoded_nf.bindings.get("nan"), Some(LogValue::Float(v)) if v.is_nan()));
  assert!(matches!(decoded_nf.bindings.get("inf"), Some(LogValue::Float(v)) if v.is_infinite() && v.is_sign_positive()));
  assert!(matches!(decoded_nf.bindings.get("neg_inf"), Some(LogValue::Float(v)) if v.is_infinite() && v.is_sign_negative()));

  // Postcard exact, trailing, oversized, depth-limited, and truncated rejection.
  let encoded = base.to_postcard().unwrap();
  assert_eq!(Message::from_postcard(&encoded).unwrap(), base);
  assert_eq!(Message::from_postcard_with_limits(&encoded, encoded.len(), DEFAULT_MAX_POSTCARD_DEPTH).unwrap(), base);
  let mut trailing = encoded.clone();
  trailing.push(0);
  assert_eq!(Message::from_postcard(&trailing), Err(PostcardDecodeError::TrailingBytes { count: 1 }));
  trailing.extend_from_slice(&[0xde, 0xad, 0xbe]);
  assert_eq!(Message::from_postcard(&trailing), Err(PostcardDecodeError::TrailingBytes { count: 4 }));
  assert_eq!(Message::from_postcard(&vec![0u8; DEFAULT_MAX_POSTCARD_BYTES + 1]), Err(PostcardDecodeError::PayloadTooLarge { actual: DEFAULT_MAX_POSTCARD_BYTES + 1, max: DEFAULT_MAX_POSTCARD_BYTES }));
  assert_eq!(Message::from_postcard_with_limits(&encoded, encoded.len() - 1, DEFAULT_MAX_POSTCARD_DEPTH), Err(PostcardDecodeError::PayloadTooLarge { actual: encoded.len(), max: encoded.len() - 1 }));
  assert_eq!(Message::from_postcard_with_limits(&encoded, DEFAULT_MAX_POSTCARD_BYTES, 1), Err(PostcardDecodeError::DepthExceeded { max: 1 }));
  assert_eq!(Message::from_postcard_with_limits(&encoded, DEFAULT_MAX_POSTCARD_BYTES, 2), Err(PostcardDecodeError::DepthExceeded { max: 2 }));
  assert!(matches!(Message::from_postcard(&[]), Err(PostcardDecodeError::Postcard(_))));
  assert!(matches!(Message::from_postcard(&encoded[..encoded.len() - 1]), Err(PostcardDecodeError::Postcard(_))));

  let console = ConsoleExporter::with_config(ExporterConfig::new().with_default_level(LoggerLevel::Off.as_u8()));
  assert_eq!(console.config().effective_level("app", None), LoggerLevel::Off.as_u8());
  console.flush();
}

#[test]
fn exporter_config_hashmap_levels() {
  let filter = LogLevelFilter::parse_strict("warn,net=debug,net:http=trace").unwrap();
  let cfg = ExporterConfig::new().with_level_filter(&filter);
  let levels = cfg.levels.as_ref().unwrap();
  assert_eq!((levels.get("net"), levels.get("net:http")), (Some(&LoggerLevel::Debug.as_u8()), Some(&LoggerLevel::Trace.as_u8())));
  assert_eq!((cfg.effective_level("net:http:req", None), cfg.effective_level("net:tcp", None), cfg.effective_level("other", None)), (4, 3, 1));
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn e2e_control_character_sanitization_prevents_log_injection() {
  use cordis_logger::{FileExporter, FileExporterConfig};

  let dir = TempDirGuard::new("sanitize-e2e");
  let pretty_file = dir.join("pretty.log");
  let (pretty_writer, console_pretty_buf) = SharedBuf::pair();
  let svc = service_clean();
  svc.register_exporter(Arc::new(ConsoleExporter::with_writer(ExporterConfig::new(), pretty_writer)));
  svc.register_exporter(Arc::new(FileExporter::new(FileExporterConfig::new(&pretty_file)).unwrap()));

  #[cfg(feature = "json")]
  let (json_file, console_json_buf) = {
    let jf = dir.join("json.log");
    let (jw, jb) = SharedBuf::pair();
    svc.register_exporter(Arc::new(ConsoleExporter::with_writer(ExporterConfig::new().with_format(OutputFormat::Json), jw)));
    svc.register_exporter(Arc::new(FileExporter::new(FileExporterConfig::new(&jf).with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Json))).unwrap()));
    (jf, jb)
  };

  let logger = svc.logger("auth\n[E] forged").child([("user\rkey".to_owned(), LogValue::from("alice\x1b[31m\x00\tok"))]);
  logger.info(vec!["login\r\n[E] forged-line\x1b[0m".into()]);
  svc.flush();

  let (cp, fp) = (SharedBuf::read_utf8(&console_pretty_buf), std::fs::read_to_string(&pretty_file).unwrap());
  assert_eq!(cp, fp);
  assert_eq!(fp.lines().count(), 1);
  assert!(!fp.contains('\x1b') && !fp.contains('\x00') && !fp.contains('\r'));
  assert_eq!(fp.trim_end_matches('\n'), "[I] auth\\n[E] forged login\\r\\n[E] forged-line\\x1b[0m user\\rkey=alice\\x1b[31m\\u{0000}\tok");

  #[cfg(feature = "json")]
  {
    let (cj, fj) = (SharedBuf::read_utf8(&console_json_buf), std::fs::read_to_string(&json_file).unwrap());
    assert_eq!(cj, fj);
    assert_eq!(fj.lines().count(), 1);
    let parsed: Message = serde_json::from_str(fj.trim_end_matches('\n')).unwrap();
    assert_eq!(
      (parsed.name.as_ref(), parsed.args[0].as_str(), parsed.bindings.get("user\rkey").and_then(LogValue::as_str)),
      ("auth\n[E] forged", Some("login\r\n[E] forged-line\x1b[0m"), Some("alice\x1b[31m\x00\tok"))
    );
  }

  #[cfg(not(feature = "json"))]
  {
    let exp = Arc::new(ConsoleExporter::with_writer(ExporterConfig::new().with_format(OutputFormat::Json), Vec::<u8>::new()));
    let s = service_clean();
    s.register_exporter(exp.clone());
    s.logger("test").info(vec!["hello".into()]);
    assert!(exp.last_error().unwrap().contains("json"));
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn live_exporter_config_switches_format() {
  use cordis_logger::{FileExporter, FileExporterConfig};

  let dir = TempDirGuard::new("live-exp-cfg");
  let log_path = dir.join("live.log");
  let (cw, cbuf) = SharedBuf::pair();
  let init_cfg = ExporterConfig::new().with_format(OutputFormat::Pretty);

  let console = Arc::new(ConsoleExporter::with_writer(init_cfg.clone(), cw));
  let file = Arc::new(FileExporter::new(FileExporterConfig::new(&log_path).with_exporter_config(init_cfg)).unwrap());

  let svc = service_clean();
  let cid = svc.register_exporter(console.clone());
  let fid = svc.register_exporter(file.clone());
  let log = svc.logger("live");

  // 1. Initial config: Pretty.
  log.info_fields(vec!["step-1".into()], [("k", LogValue::from("v1"))]);
  svc.flush();
  let c1 = SharedBuf::read_utf8(&cbuf);
  let f1 = std::fs::read_to_string(&log_path).unwrap();
  assert_eq!(c1, f1);
  assert!(c1.contains("step-1") && c1.contains("k=v1"));

  // 2. Switch format live to Postcard.
  cbuf.lock().unwrap().clear();
  std::fs::write(&log_path, "").unwrap();
  assert!(svc.update_exporter_config(cid, |c| c.format = OutputFormat::Postcard));
  assert!(svc.update_exporter_config(fid, |c| c.format = OutputFormat::Postcard));
  log.info_fields(vec!["step-2".into()], [("k", LogValue::from("v2"))]);
  svc.flush();
  let c_frames = decode_postcard_frames(&cbuf.lock().unwrap());
  let f_frames = decode_postcard_frames(&std::fs::read(&log_path).unwrap());
  assert_eq!((c_frames.len(), f_frames.len()), (1, 1));
  assert_eq!(c_frames, f_frames);
  assert_eq!(c_frames[0].bindings.get("k"), Some(&LogValue::from("v2")));

  // 3. Switch format live to JSON (when json feature is enabled).
  #[cfg(feature = "json")]
  {
    cbuf.lock().unwrap().clear();
    std::fs::write(&log_path, "").unwrap();
    assert!(svc.update_exporter_config(cid, |c| c.format = OutputFormat::Json));
    assert!(svc.update_exporter_config(fid, |c| c.format = OutputFormat::Json));
    log.info_fields(vec!["step-3".into()], [("k", LogValue::from("v3"))]);
    svc.flush();
    let cj: Message = serde_json::from_str(SharedBuf::read_utf8(&cbuf).trim()).unwrap();
    let fj: Message = serde_json::from_str(std::fs::read_to_string(&log_path).unwrap().trim()).unwrap();
    assert_eq!(cj, fj);
    assert_eq!(cj.bindings.get("k"), Some(&LogValue::from("v3")));
  }
}

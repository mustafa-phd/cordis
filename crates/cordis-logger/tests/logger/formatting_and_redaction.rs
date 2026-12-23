use std::collections::BTreeMap;
use std::sync::Arc;

#[cfg(feature = "json")]
use cordis_logger::render_json;
use cordis_logger::{
  ConsoleExporter, DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, DEFAULT_REDACT_CENSOR, Exporter, ExporterConfig, LogLevelFilter, LogValue, LoggerLevel, LoggerType, Message, OutputFormat,
  PostcardDecodeError, RedactConfig, render_pretty,
};

use crate::common::{RecordingExporter, service_without_console};
#[cfg(not(target_arch = "wasm32"))]
use crate::common::{SharedBuf, TempDirGuard, service_clean};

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

  #[cfg(feature = "json")]
  {
    let json_line = render_json(&msg);
    let parsed: serde_json::Value = serde_json::from_str(&json_line).expect("valid JSON");
    assert_eq!(parsed["type"], "info");
    assert_eq!(parsed["name"], "app");
    assert_eq!(parsed["msg"], "ready on 8080");
    assert_eq!(parsed["env"], "prod");
  }

  let encoded = msg.to_postcard().expect("encode postcard");
  let decoded = Message::from_postcard(&encoded).expect("decode postcard");
  assert_eq!(decoded, msg);

  let console = ConsoleExporter::with_config(ExporterConfig::new().with_default_level(LoggerLevel::Off.as_u8()));
  assert_eq!(console.config().effective_level("app", None), LoggerLevel::Off.as_u8());
  console.flush();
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
  assert_eq!(Message::from_postcard_with_limits(&encoded, encoded.len(), DEFAULT_MAX_POSTCARD_DEPTH).expect("decode at exact byte limit"), msg);

  let mut with_one_trailing = encoded.clone();
  with_one_trailing.push(0x00);
  assert_eq!(Message::from_postcard(&with_one_trailing), Err(PostcardDecodeError::TrailingBytes { count: 1 }));

  let mut with_many_trailing = encoded.clone();
  with_many_trailing.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
  assert_eq!(Message::from_postcard(&with_many_trailing), Err(PostcardDecodeError::TrailingBytes { count: 4 }));

  // Oversized payloads are rejected before allocation/deserialization.
  let oversized = vec![0u8; DEFAULT_MAX_POSTCARD_BYTES + 1];
  assert_eq!(Message::from_postcard(&oversized), Err(PostcardDecodeError::PayloadTooLarge { actual: DEFAULT_MAX_POSTCARD_BYTES + 1, max: DEFAULT_MAX_POSTCARD_BYTES }));
  assert_eq!(Message::from_postcard_with_limits(&encoded, encoded.len() - 1, DEFAULT_MAX_POSTCARD_DEPTH), Err(PostcardDecodeError::PayloadTooLarge { actual: encoded.len(), max: encoded.len() - 1 }));

  // Excessive nesting depth is rejected deterministically.
  assert_eq!(Message::from_postcard_with_limits(&encoded, DEFAULT_MAX_POSTCARD_BYTES, 1), Err(PostcardDecodeError::DepthExceeded { max: 1 }));
  assert_eq!(Message::from_postcard_with_limits(&encoded, DEFAULT_MAX_POSTCARD_BYTES, 2), Err(PostcardDecodeError::DepthExceeded { max: 2 }));

  assert!(matches!(Message::from_postcard(&[]), Err(PostcardDecodeError::Postcard(_))));
  assert!(matches!(Message::from_postcard(&encoded[..encoded.len() - 1]), Err(PostcardDecodeError::Postcard(_))));
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn e2e_control_character_sanitization_prevents_log_injection() {
  use cordis_logger::{FileExporter, FileExporterConfig};

  let dir = TempDirGuard::new("sanitize-e2e");
  let pretty_file = dir.join("pretty.log");
  #[cfg(feature = "json")]
  let json_file = dir.join("json.log");
  let (pretty_writer, console_pretty_buf) = SharedBuf::pair();
  #[cfg(feature = "json")]
  let (json_writer, console_json_buf) = SharedBuf::pair();

  let svc = service_clean();
  svc.register_exporter(Arc::new(ConsoleExporter::with_writer(ExporterConfig::new().with_format(OutputFormat::Pretty), pretty_writer)));
  #[cfg(feature = "json")]
  svc.register_exporter(Arc::new(ConsoleExporter::with_writer(ExporterConfig::new().with_format(OutputFormat::Json), json_writer)));
  svc
    .register_exporter(Arc::new(FileExporter::new(FileExporterConfig::new(&pretty_file).with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Pretty))).expect("pretty file exporter")));
  #[cfg(feature = "json")]
  svc.register_exporter(Arc::new(FileExporter::new(FileExporterConfig::new(&json_file).with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Json))).expect("json file exporter")));

  let logger = svc.logger("auth\n[E] forged").child([("user\rkey".to_owned(), LogValue::from("alice\x1b[31m\x00\tok"))]);
  logger.info(vec!["login\r\n[E] forged-line\x1b[0m".into()]);
  svc.flush();

  let console_pretty = SharedBuf::read_utf8(&console_pretty_buf);
  let file_pretty = std::fs::read_to_string(&pretty_file).unwrap();
  assert_eq!(console_pretty, file_pretty);
  assert_eq!(file_pretty.lines().count(), 1, "pretty output must not allow forged newlines");
  assert!(!file_pretty.contains('\x1b') && !file_pretty.contains('\x00') && !file_pretty.contains('\r'));
  assert_eq!(file_pretty.trim_end_matches('\n'), "[I] auth\\n[E] forged login\\r\\n[E] forged-line\\x1b[0m user\\rkey=alice\\x1b[31m\\u{0000}\tok");

  #[cfg(feature = "json")]
  {
    let console_json = SharedBuf::read_utf8(&console_json_buf);
    let file_json = std::fs::read_to_string(&json_file).unwrap();
    assert_eq!(console_json, file_json);
    assert_eq!(file_json.lines().count(), 1, "NDJSON output must remain a single line per record");
    assert!(!file_json.contains('\x1b') && !file_json.contains('\x00') && !file_json.contains('\r'));
    let parsed: serde_json::Value = serde_json::from_str(file_json.trim_end_matches('\n')).expect("valid single-line JSON");
    assert_eq!(parsed["name"], "auth\n[E] forged");
    assert_eq!(parsed["msg"], "login\r\n[E] forged-line\x1b[0m");
    assert_eq!(parsed["user\rkey"], "alice\x1b[31m\x00\tok");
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

  #[cfg(feature = "json")]
  {
    // Native JSON output with non-finite floats mapped to null.
    let parsed: serde_json::Value = serde_json::from_str(&render_json(&msg)).expect("valid JSON even with non-finite floats");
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
  }

  // Pretty rendering sanitizes String while formatting scalars via Display.
  let pretty = render_pretty(&msg);
  for needle in ["[I] api status 200 true null", "active=true", "count=42", "delta=-7", "empty=null", "note=ok\\nline2", "ratio=0.75"] {
    assert!(pretty.contains(needle), "pretty missing {needle}: {pretty}");
  }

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
  assert_eq!(Message::from_postcard(&encoded).expect("decode finite typed message"), finite_msg);

  // Postcard round-trip preserves NaN/Infinity variants too.
  let decoded_non_finite = Message::from_postcard(&msg.to_postcard().expect("encode non-finite typed message")).expect("decode non-finite typed message");
  assert!(matches!(decoded_non_finite.bindings.get("nan"), Some(LogValue::Float(v)) if v.is_nan()));
  assert!(matches!(decoded_non_finite.bindings.get("inf"), Some(LogValue::Float(v)) if v.is_infinite() && v.is_sign_positive()));
  assert!(matches!(decoded_non_finite.bindings.get("neg_inf"), Some(LogValue::Float(v)) if v.is_infinite() && v.is_sign_negative()));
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

  #[cfg(feature = "json")]
  {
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
}

#[cfg(feature = "json")]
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
  assert_eq!(Message::from_postcard(&msg.to_postcard().expect("encode postcard")).expect("decode postcard"), msg);
}

#[test]
fn redact_config_matching_case_insensitive_exact_and_dot_prefix_and_serde() {
  let default_cfg = RedactConfig::default();
  assert!(default_cfg.is_empty());
  assert_eq!(default_cfg.censor, DEFAULT_REDACT_CENSOR);
  assert!(!default_cfg.remove);
  assert!(!default_cfg.matches("password"));

  let cfg = RedactConfig::new(["password", "req.headers.authorization", "req.headers.*", "auth.**", "secret.", ""]);
  // Case-insensitive exact keys.
  assert!(cfg.matches("password"));
  assert!(cfg.matches("PASSWORD"));
  assert!(cfg.matches("Password"));
  assert!(!cfg.matches("password_hint"));
  assert!(!cfg.matches("user.password"));

  // Exact dot-path & dot-prefix matching (O(1) per dot depth).
  assert!(cfg.matches("req.headers.authorization"));
  assert!(cfg.matches("Req.Headers.Authorization"));
  assert!(cfg.matches("req.headers.cookie"));
  assert!(cfg.matches("req.headers.nested.cookie"));
  assert!(!cfg.matches("req.headers"));
  assert!(!cfg.matches("req.headers_extra.cookie"));
  assert!(cfg.matches("auth.api_key"));
  assert!(cfg.matches("AUTH.nested.token"));
  assert!(cfg.matches("secret.key"));
  assert!(!cfg.matches("secret"));

  // Empty pattern never matches, non-sensitive keys untouched.
  assert!(!cfg.matches("username"));
  assert!(!cfg.matches("req.method"));

  #[cfg(feature = "json")]
  {
    // Serde `#[serde(default)]` backwards compatibility.
    let from_partial: RedactConfig = serde_json::from_str(r#"{"paths":["password"]}"#).expect("deserialize partial RedactConfig");
    assert_eq!(from_partial.paths, vec!["password"]);
    assert_eq!(from_partial.censor, DEFAULT_REDACT_CENSOR);
    assert!(!from_partial.remove);

    let from_empty: RedactConfig = serde_json::from_str("{}").expect("deserialize empty RedactConfig");
    assert_eq!(from_empty, RedactConfig::default());
  }
}

#[test]
fn redact_service_dispatch_protects_buffer_pretty_json_and_child_and_extra_fields() {
  let svc = service_without_console();
  let rec = Arc::new(RecordingExporter::new(ExporterConfig::new().with_default_level(LoggerLevel::Debug.as_u8())));
  svc.register_exporter(rec.clone());

  let redact = RedactConfig::new(["password", "req.headers.authorization", "db.*", "access_token"]);
  svc.set_redact_config(redact.clone());
  assert_eq!(svc.redact_config(), redact);

  let parent = svc.logger("auth");
  let child = parent.child([("user".to_owned(), LogValue::from("alice")), ("PASSWORD".to_owned(), LogValue::from("hunter2")), ("db.secret".to_owned(), LogValue::from("s3cr3t"))]);

  child.info_fields(vec!["login attempt".into()], [("req.headers.Authorization", LogValue::from("Bearer xyz-999")), ("access_token", LogValue::from("tok-12345")), ("status", LogValue::from(200u64))]);
  svc.logger("auth:direct").info_fields(vec!["direct".into()], [("password", LogValue::from("topsecret")), ("env", LogValue::from("prod"))]);

  // Verify in-memory buffer has zero unredacted secrets.
  let buffered = svc.buffer_snapshot();
  assert_eq!(buffered.len(), 2);
  assert_eq!(buffered[0].bindings.get("user"), Some(&LogValue::from("alice")));
  assert_eq!(buffered[0].bindings.get("status"), Some(&LogValue::from(200u64)));
  for key in ["PASSWORD", "db.secret", "req.headers.Authorization", "access_token"] {
    assert_eq!(buffered[0].bindings.get(key), Some(&LogValue::from(DEFAULT_REDACT_CENSOR)));
  }
  assert_eq!(buffered[1].bindings.get("password"), Some(&LogValue::from(DEFAULT_REDACT_CENSOR)));
  assert_eq!(buffered[1].bindings.get("env"), Some(&LogValue::from("prod")));

  // Verify exported record matches pretty and JSON redaction with zero secret leaks.
  let exported = rec.snapshot();
  assert_eq!(exported.len(), 2);
  let pretty = render_pretty(&exported[0]);
  for needle in ["user=alice", "status=200", "PASSWORD=[Redacted]", "req.headers.Authorization=[Redacted]"] {
    assert!(pretty.contains(needle), "pretty missing {needle}: {pretty}");
  }
  for secret in ["hunter2", "s3cr3t", "Bearer xyz-999", "tok-12345"] {
    assert!(!pretty.contains(secret), "pretty output leaked {secret}: {pretty}");
  }
  #[cfg(feature = "json")]
  {
    let json_str = render_json(&exported[0]);
    let json_val: serde_json::Value = serde_json::from_str(&json_str).expect("valid JSON");
    assert_eq!(json_val["user"], "alice");
    assert_eq!(json_val["status"], 200);
    for key in ["PASSWORD", "db.secret", "req.headers.Authorization", "access_token"] {
      assert_eq!(json_val[key], DEFAULT_REDACT_CENSOR);
    }
    for secret in ["hunter2", "s3cr3t", "Bearer xyz-999", "tok-12345"] {
      assert!(!json_str.contains(secret), "JSON output leaked {secret}: {json_str}");
    }
  }

  // Clearing redaction restores passthrough fast path.
  svc.set_redact_config(RedactConfig::default());
  assert!(svc.redact_config().is_empty());
  parent.info_fields(vec!["cleared".into()], [("password", LogValue::from("visible-now"))]);
  assert_eq!(svc.buffer_snapshot().last().unwrap().bindings.get("password"), Some(&LogValue::from("visible-now")));
}

#[test]
fn redact_custom_censor_and_remove_mode() {
  let svc = service_without_console();
  let log = svc.logger("api").child([("req_id".to_owned(), LogValue::from("r-1")), ("api_key".to_owned(), LogValue::from("k-secret"))]);

  svc.set_redact_config(RedactConfig::new(["api_key", "password"]).with_censor("***REDACTED***"));
  log.info_fields(vec!["custom censor".into()], [("password", LogValue::from("pw-1")), ("ok", LogValue::from(true))]);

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

  #[cfg(feature = "json")]
  {
    let json_val: serde_json::Value = serde_json::from_str(&render_json(&snap[1])).expect("valid JSON");
    assert!(json_val.get("api_key").is_none());
    assert!(json_val.get("password").is_none());
    assert_eq!(json_val["req_id"], "r-1");
    assert_eq!(json_val["ok"], true);
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn redact_e2e_console_pretty_json_and_file_exporter_per_exporter_config() {
  #[cfg(feature = "json")]
  use cordis_logger::{FileExporter, FileExporterConfig};

  #[cfg(feature = "json")]
  let dir = TempDirGuard::new("redact-e2e");
  #[cfg(feature = "json")]
  let file_path = dir.join("redacted.jsonl");
  let (pretty_writer, pretty_buf) = SharedBuf::pair();
  #[cfg(feature = "json")]
  let (json_writer, json_buf) = SharedBuf::pair();

  let svc = service_without_console();
  svc.set_redact_config(RedactConfig::new(["password", "req.headers.authorization"]));
  svc.register_exporter(Arc::new(ConsoleExporter::with_writer(ExporterConfig::new().with_format(OutputFormat::Pretty), pretty_writer)));
  #[cfg(feature = "json")]
  {
    svc.register_exporter(Arc::new(ConsoleExporter::with_writer(ExporterConfig::new().with_format(OutputFormat::Json), json_writer)));
    // File exporter adds an extra per-exporter redaction rule for `internal_note`.
    let file_exp_cfg = ExporterConfig::new().with_format(OutputFormat::Json).with_redact(RedactConfig::new(["internal_note"]).with_remove(true));
    svc.register_exporter(Arc::new(FileExporter::new(FileExporterConfig::new(&file_path).with_exporter_config(file_exp_cfg)).expect("create file exporter")));
  }

  let log = svc.logger("http").child([("password".to_owned(), LogValue::from("p@ss")), ("req_id".to_owned(), LogValue::from("req-7"))]);
  log.info_fields(vec!["handled".into()], [("req.headers.authorization", LogValue::from("Bearer abc")), ("internal_note", LogValue::from("debug-only"))]);
  svc.flush();

  let pretty_out = SharedBuf::read_utf8(&pretty_buf);
  assert!(pretty_out.contains("password=[Redacted]"));
  assert!(pretty_out.contains("req.headers.authorization=[Redacted]"));
  assert!(pretty_out.contains("req_id=req-7"));
  assert!(pretty_out.contains("internal_note=debug-only"));
  assert!(!pretty_out.contains("p@ss") && !pretty_out.contains("Bearer abc"));

  #[cfg(feature = "json")]
  {
    let json_rec: serde_json::Value = serde_json::from_str(SharedBuf::read_utf8(&json_buf).trim()).expect("valid console JSON");
    assert_eq!(json_rec["password"], DEFAULT_REDACT_CENSOR);
    assert_eq!(json_rec["req.headers.authorization"], DEFAULT_REDACT_CENSOR);
    assert_eq!(json_rec["req_id"], "req-7");
    assert_eq!(json_rec["internal_note"], "debug-only");

    let file_rec: serde_json::Value = serde_json::from_str(std::fs::read_to_string(&file_path).expect("read redacted file").trim()).expect("valid file JSON");
    assert_eq!(file_rec["password"], DEFAULT_REDACT_CENSOR);
    assert_eq!(file_rec["req.headers.authorization"], DEFAULT_REDACT_CENSOR);
    assert_eq!(file_rec["req_id"], "req-7");
    assert!(file_rec.get("internal_note").is_none(), "per-exporter remove rule must drop internal_note");
  }
}

#[test]
fn redact_config_exact_hashset_and_wildcard_edge_cases() {
  let long_key = format!("req.headers.{}", "x".repeat(160));
  let long_key_upper = format!("REQ.HEADERS.{}", "X".repeat(160));
  let mut paths: Vec<String> = (0..1_000).map(|i| format!("exact.key_{i}")).collect();
  paths.push(long_key.clone());
  paths.push("café.Secret".to_owned());
  paths.push("req.headers.Authorization".to_owned());
  paths.push("exact.key_42".to_owned()); // duplicate exact key
  paths.push(String::new()); // empty pattern must never match
  paths.push("auth.*".to_owned());
  paths.push("audit.**".to_owned());

  let cfg = RedactConfig::new(paths).with_path("added.Exact").with_path("dyn.*").with_censor("[MASK]");

  // Exact keys: lowercase fast path, mixed-case stack path, >128-byte heap fallback, UTF-8, and incremental with_path.
  assert!(cfg.matches("exact.key_0"));
  assert!(cfg.matches("EXACT.KEY_999"));
  assert!(cfg.matches("Exact.Key_42"));
  assert!(!cfg.matches("exact.key_1000"));
  assert!(cfg.matches(&long_key));
  assert!(cfg.matches(&long_key_upper));
  assert!(!cfg.matches(&format!("{long_key}_extra")));
  assert!(cfg.matches("café.secret"));
  assert!(cfg.matches("café.SECRET"));
  assert!(!cfg.matches("cafe.secret"));
  assert!(cfg.matches("req.headers.authorization"));
  assert!(cfg.matches("REQ.HEADERS.AUTHORIZATION"));
  assert!(cfg.matches("added.exact"));
  assert!(cfg.matches("ADDED.EXACT"));

  // Dot-prefix matching alongside large exact set.
  assert!(cfg.matches("auth.token"));
  assert!(cfg.matches("AUTH.TOKEN"));
  assert!(!cfg.matches("token"));
  assert!(cfg.matches("audit.secret"));
  assert!(cfg.matches("audit.a.b.SECRET"));
  assert!(cfg.matches("dyn.anything"));
  assert!(cfg.matches("dyn.a.b"));
  assert!(!cfg.matches("dyn"));
  assert!(!cfg.matches(""));

  // apply_to_map in censor and remove modes.
  let mut map = BTreeMap::from([("EXACT.KEY_7".to_owned(), LogValue::from("v1")), ("auth.token".to_owned(), LogValue::from("v2")), ("safe".to_owned(), LogValue::from("keep"))]);
  cfg.apply_to_map(&mut map);
  assert_eq!(map.get("EXACT.KEY_7"), Some(&LogValue::from("[MASK]")));
  assert_eq!(map.get("auth.token"), Some(&LogValue::from("[MASK]")));
  assert_eq!(map.get("safe"), Some(&LogValue::from("keep")));

  let remove_cfg = cfg.clone().with_remove(true);
  let mut map_rm = BTreeMap::from([("EXACT.KEY_7".to_owned(), LogValue::from("v1")), ("audit.x.secret".to_owned(), LogValue::from("v2")), ("safe".to_owned(), LogValue::from("keep"))]);
  remove_cfg.apply_to_map(&mut map_rm);
  assert!(!map_rm.contains_key("EXACT.KEY_7"));
  assert!(!map_rm.contains_key("audit.x.secret"));
  assert_eq!(map_rm.get("safe"), Some(&LogValue::from("keep")));

  // Serde round-trip rebuilds both exact HashSet and wildcard indices.
  #[cfg(feature = "json")]
  {
    let raw = serde_json::to_string(&cfg).expect("serialize RedactConfig");
    let decoded: RedactConfig = serde_json::from_str(&raw).expect("deserialize RedactConfig");
    assert_eq!(decoded, cfg);
    assert!(decoded.matches("EXACT.KEY_500"));
    assert!(decoded.matches(&long_key_upper));
    assert!(decoded.matches("audit.deep.secret"));
    assert!(!decoded.matches("unrelated"));
  }
}

#[test]
fn single_pass_dispatch_redaction_shares_message_across_exporters() {
  let svc = service_without_console();
  svc.set_redact_config(RedactConfig::new(["password", "req.headers.authorization", "db.*"]).with_censor("[SVC]"));

  let rec_a = Arc::new(RecordingExporter::new(ExporterConfig::new().with_default_level(LoggerLevel::Info.as_u8())));
  let rec_b = Arc::new(RecordingExporter::new(ExporterConfig::new().with_default_level(LoggerLevel::Info.as_u8())));
  let rec_per_exp = Arc::new(RecordingExporter::new(ExporterConfig::new().with_default_level(LoggerLevel::Info.as_u8()).with_redact(RedactConfig::new(["internal_id", "audit.*"]).with_remove(true))));
  let rec_nomatch = Arc::new(RecordingExporter::new(ExporterConfig::new().with_default_level(LoggerLevel::Info.as_u8()).with_redact(RedactConfig::new(["nonexistent.key"]))));
  svc.register_exporter(rec_a.clone());
  svc.register_exporter(rec_b.clone());
  svc.register_exporter(rec_per_exp.clone());
  svc.register_exporter(rec_nomatch.clone());

  let log = svc.logger("auth:login").child([("password".to_owned(), LogValue::from("p@ss")), ("db.secret".to_owned(), LogValue::from("db-sec"))]);
  log.info_fields(
    vec!["attempt".into()],
    [("req.headers.Authorization", LogValue::from("Bearer tok")), ("internal_id", LogValue::from("int-99")), ("audit.trace", LogValue::from("tr-1")), ("user", LogValue::from("alice"))],
  );

  let a = rec_a.snapshot();
  let b = rec_b.snapshot();
  let per = rec_per_exp.snapshot();
  let nomatch = rec_nomatch.snapshot();
  let buf = svc.buffer_snapshot();
  assert_eq!(a.len(), 1);
  assert_eq!(b.len(), 1);
  assert_eq!(per.len(), 1);
  assert_eq!(nomatch.len(), 1);
  assert_eq!(buf.len(), 1);

  // Exporters without matching per-exporter redaction share the exact same single-pass redacted Arc<Message>.
  assert!(Arc::ptr_eq(&a[0], &b[0]), "exporters must share the single-pass redacted Arc<Message>");
  assert!(Arc::ptr_eq(&a[0], &nomatch[0]), "non-matching per-exporter redact must still share Arc<Message>");
  assert!(Arc::ptr_eq(&a[0].bindings, &b[0].bindings));

  for key in ["password", "db.secret", "req.headers.Authorization"] {
    assert_eq!(a[0].bindings.get(key), Some(&LogValue::from("[SVC]")));
    assert_eq!(buf[0].bindings.get(key), Some(&LogValue::from("[SVC]")));
    assert_eq!(per[0].bindings.get(key), Some(&LogValue::from("[SVC]")));
  }
  assert_eq!(a[0].bindings.get("internal_id"), Some(&LogValue::from("int-99")));
  assert_eq!(a[0].bindings.get("audit.trace"), Some(&LogValue::from("tr-1")));
  assert_eq!(buf[0].bindings.get("internal_id"), Some(&LogValue::from("int-99")));

  // Per-exporter redaction applies only to rec_per_exp without mutating the shared message or ring buffer.
  assert!(!Arc::ptr_eq(&a[0], &per[0]));
  assert!(!per[0].bindings.contains_key("internal_id"));
  assert!(!per[0].bindings.contains_key("audit.trace"));
  assert_eq!(per[0].bindings.get("user"), Some(&LogValue::from("alice")));

  // Direct ConsoleExporter::export (bypassing LoggerService::dispatch) still applies per-exporter redaction inline.
  #[cfg(not(target_arch = "wasm32"))]
  {
    let (writer, out_buf) = SharedBuf::pair();
    let direct = ConsoleExporter::with_writer(ExporterConfig::new().with_format(OutputFormat::Pretty).with_redact(RedactConfig::new(["direct_secret"]).with_censor("[DIRECT]")), writer);
    let raw_msg = Message {
      sn: 1,
      ts: 1_700_000_000_000,
      name: Arc::from("direct"),
      kind: LoggerType::Info,
      level: LoggerLevel::Info.as_u8(),
      args: vec!["hi".into()],
      bindings: Arc::new(BTreeMap::from([("direct_secret".to_owned(), LogValue::from("raw-val")), ("ok".to_owned(), LogValue::from(true))])),
    };
    direct.export(&raw_msg).expect("direct export");
    direct.flush();
    let rendered = SharedBuf::read_utf8(&out_buf);
    assert!(rendered.contains("direct_secret=[DIRECT]"), "direct export must redact: {rendered}");
    assert!(rendered.contains("ok=true"), "direct export must preserve non-sensitive keys: {rendered}");
    assert!(!rendered.contains("raw-val"), "direct export leaked secret: {rendered}");
  }
}

#[test]
fn redact_config_general_wildcard_patterns_via_core() {
  let cfg = RedactConfig::new(["*.secret", "req.*.token", "api_?_key", "*.headers.*"]).with_censor("[W]");

  assert!(cfg.matches("db.secret"));
  assert!(cfg.matches("DB.SECRET"));
  assert!(cfg.matches("a.b.secret"));
  assert!(!cfg.matches("secret"));
  assert!(cfg.matches("req.auth.token"));
  assert!(cfg.matches("REQ.V1.AUTH.TOKEN"));
  assert!(!cfg.matches("req.token"));
  assert!(cfg.matches("api_1_key"));
  assert!(cfg.matches("API_é_KEY"));
  assert!(!cfg.matches("api_12_key"));
  assert!(cfg.matches("http.headers.authorization"));
  assert!(!cfg.matches("http.body.authorization"));

  let mut map = BTreeMap::from([("req.auth.token".to_owned(), LogValue::from("tok")), ("api_x_key".to_owned(), LogValue::from("k")), ("safe".to_owned(), LogValue::from("ok"))]);
  cfg.apply_to_map(&mut map);
  assert_eq!(map.get("req.auth.token"), Some(&LogValue::from("[W]")));
  assert_eq!(map.get("api_x_key"), Some(&LogValue::from("[W]")));
  assert_eq!(map.get("safe"), Some(&LogValue::from("ok")));

  #[cfg(feature = "json")]
  {
    let raw = serde_json::to_string(&cfg).expect("serialize RedactConfig");
    let decoded: RedactConfig = serde_json::from_str(&raw).expect("deserialize RedactConfig");
    assert_eq!(decoded, cfg);
    assert!(decoded.matches("req.v2.token"));
    assert!(decoded.matches("api_z_key"));
    assert!(!decoded.matches("safe"));
  }
}

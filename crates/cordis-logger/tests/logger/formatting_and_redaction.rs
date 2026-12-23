use std::collections::BTreeMap;
use std::sync::Arc;

#[cfg(feature = "json")]
use cordis_logger::render_json;
use cordis_logger::{
  ConsoleExporter, DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, DEFAULT_REDACT_CENSOR, Exporter, ExporterConfig, LogLevelFilter, LogValue, LoggerLevel, LoggerType, Message, OutputFormat,
  PostcardDecodeError, RedactConfig, render_pretty,
};

use crate::common::{RecordingExporter, rec_exporter, service_without_console};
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

  // Typed bindings + non-finite floats in pretty, JSON, and postcard.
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
  #[cfg(feature = "json")]
  {
    let v: serde_json::Value = serde_json::from_str(&render_json(&typed)).unwrap();
    assert_eq!((v["msg"].as_str(), v["active"].as_bool(), v["count"].as_u64(), v["delta"].as_i64(), v["ratio"].as_f64()), (Some("status 200 true null"), Some(true), Some(42), Some(-7), Some(0.75)));
    assert!(v["empty"].is_null() && v["nan"].is_null() && v["inf"].is_null() && v["neg_inf"].is_null());
    assert_eq!(v["note"], "ok\nline2");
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
fn render_json_parity_reserved_keys_and_hashmap_levels() {
  let filter = LogLevelFilter::parse_strict("warn,net=debug,net:http=trace").unwrap();
  let cfg = ExporterConfig::new().with_level_filter(&filter);
  let levels = cfg.levels.as_ref().unwrap();
  assert_eq!((levels.get("net"), levels.get("net:http")), (Some(&LoggerLevel::Debug.as_u8()), Some(&LoggerLevel::Trace.as_u8())));
  assert_eq!((cfg.effective_level("net:http:req", None), cfg.effective_level("net:tcp", None), cfg.effective_level("other", None)), (4, 3, 1));

  #[cfg(feature = "json")]
  {
    struct UniqueKeyObject(Vec<(String, serde_json::Value)>);
    impl<'de> serde::Deserialize<'de> for UniqueKeyObject {
      fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
          type Value = UniqueKeyObject;
          fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("JSON object with unique keys")
          }
          fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut entries = Vec::<(String, serde_json::Value)>::new();
            while let Some((k, v)) = map.next_entry::<String, serde_json::Value>()? {
              if entries.iter().any(|(ek, _)| ek == &k) {
                return Err(serde::de::Error::custom(format!("duplicate JSON key: {k}")));
              }
              entries.push((k, v));
            }
            Ok(UniqueKeyObject(entries))
          }
        }
        d.deserialize_map(V)
      }
    }

    let empty = Message { sn: 1, ts: 100, name: Arc::from("svc"), kind: LoggerType::Info, level: 2, args: vec![], bindings: Arc::new(BTreeMap::new()) };
    assert_eq!(render_json(&empty), r#"{"sn":1,"ts":100,"type":"info","level":2,"name":"svc","msg":""}"#);
    assert_eq!(render_json(&Message { args: vec!["hello \"world\"".into()], ..empty.clone() }), r#"{"sn":1,"ts":100,"type":"info","level":2,"name":"svc","msg":"hello \"world\""}"#);

    let reserved_msg = Message {
      sn: 42,
      ts: 1_700_000_000_000,
      name: Arc::from("auth"),
      kind: LoggerType::Warn,
      level: 1,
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
    let json_line = render_json(&reserved_msg);
    let unique: UniqueKeyObject = serde_json::from_str(&json_line).expect("no duplicate JSON keys");
    assert_eq!(unique.0.len(), 8);
    let parsed: serde_json::Value = serde_json::from_str(&json_line).unwrap();
    assert_eq!((parsed["sn"].as_u64(), parsed["name"].as_str(), parsed["msg"].as_str(), parsed["env"].as_str()), (Some(42), Some("auth"), Some("login failed"), Some("prod")));
    assert!(render_pretty(&reserved_msg).contains("msg=spoofed-msg"));
  }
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
    let parsed: serde_json::Value = serde_json::from_str(fj.trim_end_matches('\n')).unwrap();
    assert_eq!((parsed["name"].as_str(), parsed["msg"].as_str(), parsed["user\rkey"].as_str()), (Some("auth\n[E] forged"), Some("login\r\n[E] forged-line\x1b[0m"), Some("alice\x1b[31m\x00\tok")));
  }
}

#[test]
fn redact_config_matching_wildcards_apply_and_serde() {
  let def = RedactConfig::default();
  assert!(def.is_empty() && def.censor == DEFAULT_REDACT_CENSOR && !def.remove && !def.matches("password"));
  assert!(!RedactConfig::new([""]).matches(""));

  let long_key = format!("custom.long.{}", "x".repeat(160));
  let long_key_upper = format!("CUSTOM.LONG.{}", "X".repeat(160));
  let mut paths: Vec<String> = (0..1_000).map(|i| format!("exact.key_{i}")).collect();
  paths.extend([
    long_key.clone(),
    "café.Key".into(),
    "password".into(),
    "req.headers.Authorization".into(),
    "exact.key_42".into(),
    String::new(),
    "req.headers.*".into(),
    "auth.**".into(),
    "secret.".into(),
    "*.secret".into(),
    "req.*.token".into(),
    "api_?_key".into(),
    "*.headers.*".into(),
  ]);
  let cfg = RedactConfig::new(paths).with_path("added.Exact").with_path("dyn.*").with_censor("[MASK]");

  for hit in [
    "password", "PASSWORD", "exact.key_0", "EXACT.KEY_999", "Exact.Key_42", &long_key, &long_key_upper, "café.key", "café.KEY", "req.headers.authorization", "Req.Headers.Cookie",
    "req.headers.nested.cookie", "auth.api_key", "AUTH.nested.token", "secret.key", "added.exact", "ADDED.EXACT", "dyn.a.b", "db.secret", "DB.SECRET", "req.auth.token", "REQ.V1.AUTH.TOKEN",
    "api_1_key", "API_é_KEY", "http.headers.authorization",
  ] {
    assert!(cfg.matches(hit), "expected match for {hit:?}");
  }
  for miss in [
    "",
    "password_hint",
    "exact.key_1000",
    &format!("{long_key}_extra"),
    "cafe.key",
    "req.headers",
    "req.headers_extra.cookie",
    "secret",
    "dyn",
    "req.token",
    "api_12_key",
    "http.body.authorization",
    "username",
  ] {
    assert!(!cfg.matches(miss), "expected non-match for {miss:?}");
  }

  let mut map = BTreeMap::from([("EXACT.KEY_7".into(), LogValue::from("v1")), ("req.auth.token".into(), LogValue::from("v2")), ("safe".into(), LogValue::from("ok"))]);
  cfg.apply_to_map(&mut map);
  assert_eq!((map.get("EXACT.KEY_7"), map.get("req.auth.token"), map.get("safe")), (Some(&LogValue::from("[MASK]")), Some(&LogValue::from("[MASK]")), Some(&LogValue::from("ok"))));

  let mut map_rm = BTreeMap::from([("EXACT.KEY_7".into(), LogValue::from("v1")), ("auth.x.y".into(), LogValue::from("v2")), ("safe".into(), LogValue::from("ok"))]);
  cfg.clone().with_remove(true).apply_to_map(&mut map_rm);
  assert!(!map_rm.contains_key("EXACT.KEY_7") && !map_rm.contains_key("auth.x.y") && map_rm.get("safe") == Some(&LogValue::from("ok")));

  #[cfg(feature = "json")]
  {
    let from_partial: RedactConfig = serde_json::from_str(r#"{"paths":["password"]}"#).unwrap();
    assert_eq!((from_partial.paths(), from_partial.censor.as_str(), from_partial.remove), (&["password".to_owned()][..], DEFAULT_REDACT_CENSOR, false));
    assert_eq!(serde_json::from_str::<RedactConfig>("{}").unwrap(), RedactConfig::default());

    let decoded: RedactConfig = serde_json::from_str(&serde_json::to_string(&cfg).unwrap()).unwrap();
    assert_eq!(decoded, cfg);
    assert!(decoded.matches("EXACT.KEY_500") && decoded.matches(&long_key_upper) && decoded.matches("req.v2.token") && !decoded.matches("unrelated"));
  }

  // Cache-maintaining mutating accessors: push_path and set_paths (including clearing).
  let mut dyn_cfg = RedactConfig::default().with_censor("[DYN]");
  assert!(dyn_cfg.is_empty() && dyn_cfg.paths().is_empty());
  dyn_cfg.push_path("password");
  dyn_cfg.push_path("auth.*");
  dyn_cfg.push_path("*.token");
  dyn_cfg.push_path("");
  assert_eq!(dyn_cfg.paths(), &["password", "auth.*", "*.token", ""]);
  assert!(!dyn_cfg.is_empty());
  assert!(dyn_cfg.matches("PASSWORD") && dyn_cfg.matches("auth.key") && dyn_cfg.matches("req.token") && !dyn_cfg.matches(""));
  let mut dyn_map =
    BTreeMap::from([("password".into(), LogValue::from("p1")), ("auth.key".into(), LogValue::from("k1")), ("req.token".into(), LogValue::from("t1")), ("safe".into(), LogValue::from("ok"))]);
  dyn_cfg.apply_to_map(&mut dyn_map);
  assert_eq!(
    (dyn_map.get("password"), dyn_map.get("auth.key"), dyn_map.get("req.token"), dyn_map.get("safe")),
    (Some(&LogValue::from("[DYN]")), Some(&LogValue::from("[DYN]")), Some(&LogValue::from("[DYN]")), Some(&LogValue::from("ok")))
  );

  dyn_cfg.set_paths(["api_key", "db.**", ""]);
  assert_eq!(dyn_cfg.paths(), &["api_key", "db.**", ""]);
  assert!(!dyn_cfg.is_empty());
  assert!(!dyn_cfg.matches("password") && !dyn_cfg.matches("auth.key") && !dyn_cfg.matches("req.token"));
  assert!(dyn_cfg.matches("API_KEY") && dyn_cfg.matches("db.nested.secret") && !dyn_cfg.matches(""));
  let mut replaced_map = BTreeMap::from([("password".into(), LogValue::from("p2")), ("db.nested.secret".into(), LogValue::from("s2"))]);
  dyn_cfg.apply_to_map(&mut replaced_map);
  assert_eq!((replaced_map.get("password"), replaced_map.get("db.nested.secret")), (Some(&LogValue::from("p2")), Some(&LogValue::from("[DYN]"))));

  dyn_cfg.set_paths(std::iter::empty::<&str>());
  assert!(dyn_cfg.is_empty() && dyn_cfg.paths().is_empty());
  assert!(!dyn_cfg.matches("api_key") && !dyn_cfg.matches("db.nested.secret"));
  let mut cleared_map = BTreeMap::from([("api_key".into(), LogValue::from("raw")), ("db.nested.secret".into(), LogValue::from("raw2"))]);
  dyn_cfg.apply_to_map(&mut cleared_map);
  assert_eq!((cleared_map.get("api_key"), cleared_map.get("db.nested.secret")), (Some(&LogValue::from("raw")), Some(&LogValue::from("raw2"))));
}

#[test]
fn redact_config_wildcard_trailing_dot_and_leading_dot_rules() {
  // Wildcard trailing-dot patterns index with a trailing '*' and match nested keys without over-matching siblings.
  let trailing = RedactConfig::new(["*.token.", "?.cred."]).with_censor("[MASK]");
  for hit in ["req.token.secret", "REQ.TOKEN.SECRET", "req.v1.token.nested.value", "a.cred.key", "A.CRED.NESTED"] {
    assert!(trailing.matches(hit), "expected match for {hit:?}");
  }
  for miss in ["", "req.token", "req.token_other.secret", "req.other.secret", "token.secret", "ab.cred.key", "a.cred", "a.cred_extra.key"] {
    assert!(!trailing.matches(miss), "expected non-match for {miss:?}");
  }
  let mut trailing_map = BTreeMap::from([
    ("req.token.secret".into(), LogValue::from("s1")),
    ("req.token".into(), LogValue::from("keep1")),
    ("req.token_other.secret".into(), LogValue::from("keep2")),
    ("a.cred.key".into(), LogValue::from("s2")),
    ("ab.cred.key".into(), LogValue::from("keep3")),
  ]);
  trailing.apply_to_map(&mut trailing_map);
  assert_eq!(
    (trailing_map.get("req.token.secret"), trailing_map.get("req.token"), trailing_map.get("req.token_other.secret"), trailing_map.get("a.cred.key"), trailing_map.get("ab.cred.key"),),
    (Some(&LogValue::from("[MASK]")), Some(&LogValue::from("keep1")), Some(&LogValue::from("keep2")), Some(&LogValue::from("[MASK]")), Some(&LogValue::from("keep3")))
  );

  // Leading-dot wildcard rules (.* and .**) stay active in the wildcard index and do not match non-leading-dot keys.
  for pattern in [".*", ".**"] {
    let leading = RedactConfig::new([pattern]).with_censor("[DOT]");
    assert!(!leading.is_empty());
    for hit in [".secret", ".SECRET", ".nested.secret", "."] {
      assert!(leading.matches(hit), "pattern {pattern:?} should match {hit:?}");
    }
    for miss in ["", "secret", "req.secret", "a.b.secret"] {
      assert!(!leading.matches(miss), "pattern {pattern:?} should not match {miss:?}");
    }
    let mut leading_map = BTreeMap::from([
      (".secret".into(), LogValue::from("hidden")),
      (".nested.key".into(), LogValue::from("hidden2")),
      ("secret".into(), LogValue::from("visible")),
      ("req.secret".into(), LogValue::from("visible2")),
    ]);
    leading.apply_to_map(&mut leading_map);
    assert_eq!(
      (leading_map.get(".secret"), leading_map.get(".nested.key"), leading_map.get("secret"), leading_map.get("req.secret")),
      (Some(&LogValue::from("[DOT]")), Some(&LogValue::from("[DOT]")), Some(&LogValue::from("visible")), Some(&LogValue::from("visible2")))
    );
  }

  // Bare non-wildcard "." remains inactive.
  let bare_dot = RedactConfig::new(["."]);
  assert!(!bare_dot.matches(".secret") && !bare_dot.matches("secret") && !bare_dot.matches("."));

  // Dynamic mutation (push_path / set_paths) and coexistence with exact + prefix rules.
  let mut mixed = RedactConfig::new(["password", "auth."]);
  mixed.push_path("*.token.");
  mixed.push_path(".*");
  assert!(mixed.matches("password") && mixed.matches("auth.key") && mixed.matches("req.token.secret") && mixed.matches(".hidden"));
  assert!(!mixed.matches("auth") && !mixed.matches("req.token") && !mixed.matches("hidden"));

  #[cfg(feature = "json")]
  {
    let roundtrip: RedactConfig = serde_json::from_str(&serde_json::to_string(&mixed).unwrap()).unwrap();
    assert_eq!(roundtrip, mixed);
    assert!(roundtrip.matches("req.token.secret") && roundtrip.matches(".hidden") && !roundtrip.matches("req.token") && !roundtrip.matches("hidden"));
  }
}

#[test]
fn redact_service_dispatch_hot_reload_and_single_pass_arc_sharing() {
  let svc = service_without_console();
  let rec_a = rec_exporter(LoggerLevel::Info);
  let rec_b = rec_exporter(LoggerLevel::Info);
  let rec_per = Arc::new(RecordingExporter::new(ExporterConfig::new().with_default_level(LoggerLevel::Info.as_u8()).with_redact(RedactConfig::new(["internal_id", "audit.*"]).with_remove(true))));
  let rec_nomatch = Arc::new(RecordingExporter::new(ExporterConfig::new().with_default_level(LoggerLevel::Info.as_u8()).with_redact(RedactConfig::new(["nonexistent.key"]))));
  for exp in [&rec_a, &rec_b, &rec_per, &rec_nomatch] {
    svc.register_exporter(exp.clone());
  }

  let redact = RedactConfig::new(["password", "req.headers.authorization", "db.*", "new.*"]).with_censor("[SVC]");
  svc.set_redact_config(redact.clone());
  assert_eq!(svc.redact_config(), redact);

  let mut matching = svc.logger("auth:login").child([("password".into(), LogValue::from("p@ss")), ("db.secret".into(), LogValue::from("db-sec")), ("user".into(), LogValue::from("alice"))]);
  let non_matching = svc.logger("pub").child([("user".into(), LogValue::from("bob"))]);

  matching.info_fields(vec!["attempt".into()], [("req.headers.Authorization", LogValue::from("Bearer tok")), ("internal_id", LogValue::from("int-99")), ("audit.trace", LogValue::from("tr-1"))]);
  matching.info(vec!["m1".into()]);
  matching.info(vec!["m2".into()]);
  matching.info_fields(vec!["empty-dyn".into()], std::iter::empty::<(&str, LogValue)>());
  non_matching.info(vec!["nm1".into()]);
  non_matching.info(vec!["nm2".into()]);

  let (a, b, per, nm, buf) = (rec_a.snapshot(), rec_b.snapshot(), rec_per.snapshot(), rec_nomatch.snapshot(), svc.buffer_snapshot());
  assert!(Arc::ptr_eq(&a[0], &b[0]) && Arc::ptr_eq(&a[0], &nm[0]) && !Arc::ptr_eq(&a[0], &per[0]));
  for key in ["password", "db.secret", "req.headers.Authorization"] {
    assert_eq!(a[0].bindings.get(key), Some(&LogValue::from("[SVC]")));
    assert_eq!(buf[0].bindings.get(key), Some(&LogValue::from("[SVC]")));
  }
  assert!(!per[0].bindings.contains_key("internal_id") && !per[0].bindings.contains_key("audit.trace"));
  assert_eq!(a[0].bindings.get("internal_id"), Some(&LogValue::from("int-99")));
  assert_eq!(matching.bindings.get("password"), Some(&LogValue::from("p@ss")));
  assert!(Arc::ptr_eq(&a[1].bindings, &a[2].bindings) && Arc::ptr_eq(&a[1].bindings, &a[3].bindings));
  assert!(Arc::ptr_eq(&a[4].bindings, &non_matching.bindings) && Arc::ptr_eq(&a[4].bindings, &a[5].bindings));

  // Hot-reload to remove mode + direct Logger.bindings mutation + clear redaction.
  svc.set_redact_config(RedactConfig::new(["password", "db.*", "new.*"]).with_remove(true));
  matching.info(vec!["rm".into()]);
  matching.bindings = Arc::new(BTreeMap::from([("new.secret".into(), LogValue::from("hidden")), ("id".into(), LogValue::from(7u64))]));
  matching.info(vec!["mutated".into()]);
  svc.set_redact_config(RedactConfig::default());
  assert!(svc.redact_config().is_empty());
  matching.info(vec!["cleared".into()]);

  let a = rec_a.snapshot();
  assert!(!a[6].bindings.contains_key("password") && !a[6].bindings.contains_key("db.secret") && a[6].bindings.get("user") == Some(&LogValue::from("alice")));
  assert!(!a[7].bindings.contains_key("new.secret") && a[7].bindings.get("id") == Some(&LogValue::from(7u64)));
  assert!(Arc::ptr_eq(&a[8].bindings, &matching.bindings) && a[8].bindings.get("new.secret") == Some(&LogValue::from("hidden")));
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn redact_e2e_console_file_and_framed_postcard_with_per_exporter_rules() {
  use cordis_logger::{FileExporter, FileExporterConfig};

  let dir = TempDirGuard::new("redact-e2e");
  let (pretty_writer, pretty_buf) = SharedBuf::pair();
  let (pc_redact_w, pc_redact_buf) = SharedBuf::pair();
  let (pc_nomatch_w, pc_nomatch_buf) = SharedBuf::pair();
  let pc_file = dir.join("events.bin");

  let svc = service_without_console();
  svc.set_redact_config(RedactConfig::new(["password", "req.headers.authorization"]));
  svc.register_exporter(Arc::new(ConsoleExporter::with_writer(ExporterConfig::new(), pretty_writer)));
  svc.register_exporter(Arc::new(ConsoleExporter::with_writer(
    ExporterConfig::new().with_format(OutputFormat::Postcard).with_redact(RedactConfig::new(["exp.secret"]).with_censor("[EXP]")),
    pc_redact_w,
  )));
  svc.register_exporter(Arc::new(ConsoleExporter::with_writer(ExporterConfig::new().with_format(OutputFormat::Postcard).with_redact(RedactConfig::new(["does.not.match"])), pc_nomatch_w)));
  svc.register_exporter(Arc::new(
    FileExporter::new(FileExporterConfig::new(&pc_file).with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Postcard).with_redact(RedactConfig::new(["file.**"]).with_remove(true))))
      .unwrap(),
  ));

  #[cfg(feature = "json")]
  let (json_buf, json_file) = {
    let (jw, jb) = SharedBuf::pair();
    let jf = dir.join("redacted.jsonl");
    svc.register_exporter(Arc::new(ConsoleExporter::with_writer(ExporterConfig::new().with_format(OutputFormat::Json), jw)));
    svc.register_exporter(Arc::new(
      FileExporter::new(FileExporterConfig::new(&jf).with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Json).with_redact(RedactConfig::new(["internal_note"]).with_remove(true))))
        .unwrap(),
    ));
    (jb, jf)
  };

  let big = "Z".repeat(2048);
  let log = svc.logger("http").child([("password".into(), LogValue::from("p@ss")), ("req_id".into(), LogValue::from("req-7"))]);
  log.info_fields(
    vec![big.as_str().into()],
    [
      ("req.headers.authorization", LogValue::from("Bearer abc")),
      ("internal_note", LogValue::from("debug-only")),
      ("exp.secret", LogValue::from("c-sec")),
      ("file.nested.key", LogValue::from("f-sec")),
    ],
  );
  log.warn(vec!["small-2".into()]);
  svc.flush();

  let pretty_out = SharedBuf::read_utf8(&pretty_buf);
  assert!(pretty_out.contains("password=[Redacted]") && pretty_out.contains("req.headers.authorization=[Redacted]") && !pretty_out.contains("p@ss") && !pretty_out.contains("Bearer abc"));

  let pc_r = decode_postcard_frames(&pc_redact_buf.lock().unwrap());
  let pc_n = decode_postcard_frames(&pc_nomatch_buf.lock().unwrap());
  let pc_f = decode_postcard_frames(&std::fs::read(&pc_file).unwrap());
  assert_eq!((pc_r.len(), pc_n.len(), pc_f.len()), (2, 2, 2));
  assert_eq!(pc_r[0].args, vec![LogValue::from(big.as_str())]);
  assert_eq!(pc_r[1].args, vec![LogValue::from("small-2")]);
  assert_eq!(pc_r[0].bindings.get("exp.secret"), Some(&LogValue::from("[EXP]")));
  assert_eq!(pc_n[0].bindings.get("exp.secret"), Some(&LogValue::from("c-sec")));
  assert!(!pc_f[0].bindings.contains_key("file.nested.key") && pc_f[0].bindings.get("exp.secret") == Some(&LogValue::from("c-sec")));

  #[cfg(feature = "json")]
  {
    let j: serde_json::Value = serde_json::from_str(SharedBuf::read_utf8(&json_buf).lines().next().unwrap()).unwrap();
    let f: serde_json::Value = serde_json::from_str(std::fs::read_to_string(&json_file).unwrap().lines().next().unwrap()).unwrap();
    assert_eq!((j["password"].as_str(), j["internal_note"].as_str()), (Some(DEFAULT_REDACT_CENSOR), Some("debug-only")));
    assert!(f.get("internal_note").is_none() && f["password"] == DEFAULT_REDACT_CENSOR);
  }

  // Direct ConsoleExporter::export (bypassing LoggerService::dispatch) applies per-exporter redaction inline.
  let (dw, dbuf) = SharedBuf::pair();
  let direct = ConsoleExporter::with_writer(ExporterConfig::new().with_redact(RedactConfig::new(["direct_secret"]).with_censor("[DIRECT]")), dw);
  let raw_msg = Message {
    sn: 1,
    ts: 1_700_000_000_000,
    name: Arc::from("direct"),
    kind: LoggerType::Info,
    level: 2,
    args: vec!["hi".into()],
    bindings: Arc::new(BTreeMap::from([("direct_secret".into(), LogValue::from("raw-val")), ("ok".into(), LogValue::from(true))])),
  };
  direct.export(&raw_msg).unwrap();
  let rendered = SharedBuf::read_utf8(&dbuf);
  assert!(rendered.contains("direct_secret=[DIRECT]") && rendered.contains("ok=true") && !rendered.contains("raw-val"));

  #[cfg(not(feature = "json"))]
  {
    let exp = Arc::new(ConsoleExporter::with_writer(ExporterConfig::new().with_format(OutputFormat::Json), Vec::<u8>::new()));
    let s = service_without_console();
    s.register_exporter(exp.clone());
    s.logger("test").info(vec!["hello".into()]);
    assert!(exp.last_error().unwrap().contains("json"));
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn live_exporter_config_switches_format_and_redaction_single_pass() {
  use cordis_logger::{FileExporter, FileExporterConfig};

  let dir = TempDirGuard::new("live-exp-cfg");
  let log_path = dir.join("live.log");
  let (cw, cbuf) = SharedBuf::pair();
  let init_cfg = ExporterConfig::new().with_format(OutputFormat::Pretty).with_redact(RedactConfig::new(["init_secret"]).with_censor("[INIT]"));

  let console = Arc::new(ConsoleExporter::with_writer(init_cfg.clone(), cw));
  let file = Arc::new(FileExporter::new(FileExporterConfig::new(&log_path).with_exporter_config(init_cfg)).unwrap());

  let svc = service_clean();
  let cid = svc.register_exporter(console.clone());
  let fid = svc.register_exporter(file.clone());
  let log = svc.logger("live");

  // 1. Initial config: Pretty + init_secret redacted.
  log.info_fields(vec!["step-1".into()], [("init_secret", LogValue::from("i1")), ("live_secret", LogValue::from("l1"))]);
  svc.flush();
  let c1 = SharedBuf::read_utf8(&cbuf);
  let f1 = std::fs::read_to_string(&log_path).unwrap();
  assert_eq!(c1, f1);
  assert!(c1.contains("init_secret=[INIT]") && c1.contains("live_secret=l1") && !c1.contains("i1"));

  // 2. Disable redaction live: clearing initial redaction must stop masking immediately.
  cbuf.lock().unwrap().clear();
  std::fs::write(&log_path, "").unwrap();
  assert!(svc.update_exporter_config(cid, |c| c.redact = None));
  assert!(svc.update_exporter_config(fid, |c| c.redact = None));
  log.info_fields(vec!["step-2".into()], [("init_secret", LogValue::from("i2")), ("live_secret", LogValue::from("l2"))]);
  svc.flush();
  let c2 = SharedBuf::read_utf8(&cbuf);
  let f2 = std::fs::read_to_string(&log_path).unwrap();
  assert_eq!(c2, f2);
  assert!(c2.contains("init_secret=i2") && c2.contains("live_secret=l2") && !c2.contains("[INIT]"));

  // 3. Switch format live to Postcard and apply new redaction rules.
  cbuf.lock().unwrap().clear();
  std::fs::write(&log_path, "").unwrap();
  let live_redact = RedactConfig::new(["live_secret"]).with_censor("[LIVE]");
  assert!(svc.update_exporter_config(cid, |c| {
    c.format = OutputFormat::Postcard;
    c.redact = Some(live_redact.clone());
  }));
  assert!(svc.update_exporter_config(fid, |c| {
    c.format = OutputFormat::Postcard;
    c.redact = Some(live_redact);
  }));
  log.info_fields(vec!["step-3".into()], [("init_secret", LogValue::from("i3")), ("live_secret", LogValue::from("l3"))]);
  svc.flush();
  let c_frames = decode_postcard_frames(&cbuf.lock().unwrap());
  let f_frames = decode_postcard_frames(&std::fs::read(&log_path).unwrap());
  assert_eq!((c_frames.len(), f_frames.len()), (1, 1));
  assert_eq!(c_frames, f_frames);
  assert_eq!((c_frames[0].bindings.get("init_secret"), c_frames[0].bindings.get("live_secret")), (Some(&LogValue::from("i3")), Some(&LogValue::from("[LIVE]"))));

  // 4. Switch format live to JSON (when json feature is enabled).
  #[cfg(feature = "json")]
  {
    cbuf.lock().unwrap().clear();
    std::fs::write(&log_path, "").unwrap();
    assert!(svc.update_exporter_config(cid, |c| c.format = OutputFormat::Json));
    assert!(svc.update_exporter_config(fid, |c| c.format = OutputFormat::Json));
    log.info_fields(vec!["step-4".into()], [("init_secret", LogValue::from("i4")), ("live_secret", LogValue::from("l4"))]);
    svc.flush();
    let cj: serde_json::Value = serde_json::from_str(SharedBuf::read_utf8(&cbuf).trim()).unwrap();
    let fj: serde_json::Value = serde_json::from_str(std::fs::read_to_string(&log_path).unwrap().trim()).unwrap();
    assert_eq!(cj, fj);
    assert_eq!((cj["init_secret"].as_str(), cj["live_secret"].as_str()), (Some("i4"), Some("[LIVE]")));
  }

  // 5. Single-pass contract: export_with_config passes None for redaction (dispatch already redacted),
  //    while direct Exporter::export still applies construction-time self.config.redact.
  cbuf.lock().unwrap().clear();
  std::fs::write(&log_path, "").unwrap();
  let raw = Arc::new(Message {
    sn: 99,
    ts: 1_700_000_000_000,
    name: Arc::from("single-pass"),
    kind: LoggerType::Info,
    level: 2,
    args: vec!["raw".into()],
    bindings: Arc::new(BTreeMap::from([("init_secret".into(), LogValue::from("raw-secret"))])),
  });
  let cfg_with_redact = ExporterConfig::new().with_format(OutputFormat::Pretty).with_redact(RedactConfig::new(["init_secret"]).with_censor("[SECOND]"));
  console.export_with_config(&raw, &cfg_with_redact).unwrap();
  file.export_with_config(&raw, &cfg_with_redact).unwrap();
  file.flush();
  let cw_out = SharedBuf::read_utf8(&cbuf);
  let fw_out = std::fs::read_to_string(&log_path).unwrap();
  assert!(cw_out.contains("init_secret=raw-secret") && !cw_out.contains("[INIT]") && !cw_out.contains("[SECOND]"));
  assert!(fw_out.contains("init_secret=raw-secret") && !fw_out.contains("[INIT]") && !fw_out.contains("[SECOND]"));

  cbuf.lock().unwrap().clear();
  std::fs::write(&log_path, "").unwrap();
  console.export(&raw).unwrap();
  file.export(&raw).unwrap();
  file.flush();
  assert!(SharedBuf::read_utf8(&cbuf).contains("init_secret=[INIT]"));
  assert!(std::fs::read_to_string(&log_path).unwrap().contains("init_secret=[INIT]"));
}

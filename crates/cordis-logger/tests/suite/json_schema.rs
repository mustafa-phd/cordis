use std::borrow::Cow;
use std::sync::Arc;

use cordis_logger::{
  Bindings, ConsoleExporter, DEFAULT_MAX_POSTCARD_DEPTH, EncodeScratch, Exporter, ExporterConfig, FormatOptions, JsonFormatOptions, JsonLevelFormat, LogValue, LoggerLevel, LoggerType, Message,
  OutputFormat, TRACE_FLAG_SAMPLED, TimestampFormat, TraceState, WriterExporter, encode_record, encode_record_into,
};
use serde_json::{Value, json};

use crate::common::{PINNED_EPOCH_MS, SharedBuf, msg_full};

fn encode_json(opts: FormatOptions, msg: &Message) -> Value {
  let bytes = encode_record(opts, msg).expect("encode_record should succeed");
  assert!(bytes.ends_with(b"\n"), "JSON record must end with newline");
  serde_json::from_slice(&bytes).expect("encoded record should be valid JSON")
}

fn json_opts(json: JsonFormatOptions) -> FormatOptions {
  FormatOptions { format: OutputFormat::Json, timestamps: true, timestamp_format: TimestampFormat::Iso8601, ..FormatOptions::default() }.with_json_options(json)
}

#[test]
fn cordis_default_preset_matches_legacy_schema_and_is_const_copy() {
  const DEFAULT_JSON: JsonFormatOptions = JsonFormatOptions::CORDIS;
  const CUSTOM_CONST: JsonFormatOptions = JsonFormatOptions::CORDIS.with_level_key("sev").with_level_format(JsonLevelFormat::Lowercase);
  const OPTS_CONST: FormatOptions = FormatOptions::from_config(&ExporterConfig {
    levels: None,
    format: OutputFormat::Json,
    timestamps: true,
    timestamp_format: TimestampFormat::Iso8601,
    ansi: false,
    span_list: true,
    file: false,
    line_number: false,
    thread_ids: false,
    thread_names: false,
    stacktrace_level: LoggerLevel::Off,
    json: DEFAULT_JSON,
    stream: cordis_logger::ConsoleStream::Split,
    queue_capacity: cordis_logger::DEFAULT_QUEUE_CAPACITY,
    queue_max_bytes: cordis_logger::DEFAULT_QUEUE_MAX_BYTES,
    backpressure: cordis_logger::BackpressureMode::Lossy,
  })
  .with_json_options(CUSTOM_CONST);

  let copy_a = OPTS_CONST;
  let copy_b = copy_a;
  assert_eq!(copy_a, copy_b);
  assert_eq!(JsonFormatOptions::default(), JsonFormatOptions::CORDIS);
  assert_eq!(FormatOptions::default().json, JsonFormatOptions::CORDIS);
  assert_eq!(ExporterConfig::default().json, JsonFormatOptions::CORDIS);

  let bindings = Bindings::from_iter([("req_id", LogValue::from(42))]);
  let msg = msg_full(7, PINNED_EPOCH_MS, "svc:api", LoggerType::Info, vec![LogValue::from("ready")], bindings);

  let raw = String::from_utf8(encode_record(json_opts(JsonFormatOptions::CORDIS), &msg).unwrap()).unwrap();
  assert_eq!(raw, "{\"sn\":7,\"ts\":\"2023-11-14T22:13:20.000Z\",\"name\":\"svc:api\",\"type\":\"info\",\"level\":2,\"args\":[\"ready\"],\"bindings\":{\"req_id\":42}}\n");
}

#[test]
fn custom_key_remapping_and_exporter_config_propagation() {
  let schema = JsonFormatOptions::CORDIS
    .with_sn_key("seq")
    .with_timestamp_key("time")
    .with_name_key("logger")
    .with_type_key("kind")
    .with_level_key("lvl")
    .with_args_key("msg")
    .with_bindings_key(Some("fields"))
    .with_level_format(JsonLevelFormat::Lowercase);

  let cfg = ExporterConfig::new().with_format(OutputFormat::Json).with_timestamps(true).with_timestamp_format(TimestampFormat::EpochMs).with_json_options(schema);
  assert_eq!(FormatOptions::from_config(&cfg).json, schema);

  let buf = SharedBuf::default();
  let exp = WriterExporter::with_config(buf.clone(), cfg);

  let bindings = Bindings::from_iter([("user", LogValue::from("alice"))]);
  let msg = msg_full(9, PINNED_EPOCH_MS, "auth", LoggerType::Warn, vec![LogValue::from("token expired")], bindings);
  exp.export(&msg).unwrap();
  exp.flush();

  let parsed: Value = serde_json::from_str(buf.text().trim()).unwrap();
  assert_eq!(
    parsed,
    json!({
      "seq": 9,
      "time": PINNED_EPOCH_MS,
      "logger": "auth",
      "kind": "warn",
      "lvl": "warn",
      "msg": ["token expired"],
      "fields": {"user": "alice"},
    })
  );
}

#[test]
fn empty_keys_omit_core_fields_and_bindings() {
  let schema = JsonFormatOptions::CORDIS.with_sn_key("").with_timestamp_key("").with_name_key("").with_type_key("").with_level_key("level").with_args_key("msg").with_bindings_key(Some(""));

  let bindings = Bindings::from_iter([("hidden", LogValue::from(true))]);
  let msg = msg_full(1, PINNED_EPOCH_MS, "svc", LoggerType::Error, vec![LogValue::from("boom")], bindings);

  let parsed = encode_json(json_opts(schema), &msg);
  assert_eq!(parsed, json!({"level": LoggerLevel::Error.as_u8(), "msg": ["boom"]}));
}

#[test]
fn string_severity_formatting_covers_all_logger_types() {
  let cases = [
    (LoggerType::Error, LoggerLevel::Error.as_u8(), "error", "ERROR"),
    (LoggerType::Warn, LoggerLevel::Warn.as_u8(), "warn", "WARN"),
    (LoggerType::Info, LoggerLevel::Info.as_u8(), "info", "INFO"),
    (LoggerType::Debug, LoggerLevel::Debug.as_u8(), "debug", "DEBUG"),
    (LoggerType::Trace, LoggerLevel::Trace.as_u8(), "trace", "TRACE"),
  ];

  for (kind, num, lower, upper) in cases {
    let msg = msg_full(1, PINNED_EPOCH_MS, "svc", kind, vec![LogValue::from("x")], Bindings::default());
    let j_num = encode_json(json_opts(JsonFormatOptions::CORDIS.with_level_format(JsonLevelFormat::Numeric)), &msg);
    let j_low = encode_json(json_opts(JsonFormatOptions::CORDIS.with_level_format(JsonLevelFormat::Lowercase)), &msg);
    let j_up = encode_json(json_opts(JsonFormatOptions::CORDIS.with_level_format(JsonLevelFormat::Uppercase)), &msg);

    assert_eq!(j_num["level"], json!(num));
    assert_eq!(j_low["level"], json!(lower));
    assert_eq!(j_up["level"], json!(upper));
  }
}

#[test]
fn gcp_preset_formats_severity_message_timestamp_and_flattens_bindings() {
  let bindings = Bindings::from_iter([("http_status", LogValue::from(200)), ("latency_ms", LogValue::from(12.5)), ("type", LogValue::from("http_request"))]);
  let msg = msg_full(3, PINNED_EPOCH_MS, "gateway", LoggerType::Info, vec![LogValue::from("handled")], bindings);

  let parsed = encode_json(json_opts(JsonFormatOptions::GCP), &msg);
  assert_eq!(
    parsed,
    json!({
      "sn": 3,
      "timestamp": "2023-11-14T22:13:20.000Z",
      "name": "gateway",
      "severity": "INFO",
      "message": ["handled"],
      "http_status": 200,
      "latency_ms": 12.5,
      "type": "http_request",
    })
  );
  assert!(parsed.get("bindings").is_none());
}

#[test]
fn flattened_bindings_protect_active_envelope_keys_from_spoofing() {
  let bindings = Bindings::from_iter([
    // Attempt to spoof active core keys under GCP preset.
    ("sn", LogValue::from(999_999)),
    ("timestamp", LogValue::from("1999-01-01T00:00:00.000Z")),
    ("name", LogValue::from("spoofed-logger")),
    ("severity", LogValue::from("DEBUG")),
    ("message", LogValue::from("spoofed-msg")),
    // Attempt to spoof active contextual keys (trace/span, source location, thread).
    ("span_name", LogValue::from("fake-span")),
    ("spans", LogValue::from("fake-spans")),
    ("trace_id", LogValue::from("00000000000000000000000000000000")),
    ("span_id", LogValue::from("0000000000000000")),
    ("parent_span_id", LogValue::from("0000000000000000")),
    ("trace_flags", LogValue::from(0)),
    ("tracestate", LogValue::from("evil=1")),
    ("code.file.path", LogValue::from("/etc/passwd")),
    ("code.line.number", LogValue::from(1)),
    ("thread.id", LogValue::from(1)),
    ("thread.name", LogValue::from("fake-thread")),
    // Safe user binding must still be emitted.
    ("tenant", LogValue::from("acme")),
  ]);

  let mut msg = msg_full(12, PINNED_EPOCH_MS, "real-logger", LoggerType::Error, vec![LogValue::from("real-msg")], bindings);
  msg.trace_id = Some([0x11; 16]);
  msg.span_id = Some([0x22; 8]);
  msg.parent_span_id = Some([0x33; 8]);
  msg.trace_flags = TRACE_FLAG_SAMPLED;
  msg.span_name = Some(Arc::from("real-span"));
  msg.span_names = Some(Arc::from([Arc::from("root"), Arc::from("real-span")]));
  msg.tracestate = TraceState::parse("vendor=ok").map(Arc::new);
  msg.file = Some(Cow::Borrowed("src/app.rs"));
  msg.line = Some(88);
  msg.thread_id = Some(404);
  msg.thread_name = Some(Arc::from("worker-1"));

  let opts = json_opts(JsonFormatOptions::GCP).with_file(true).with_line_number(true).with_thread_ids(true).with_thread_names(true);
  let raw = String::from_utf8(encode_record(opts, &msg).unwrap()).unwrap();
  // Ensure no duplicate keys were emitted in the raw JSON stream.
  assert_eq!(raw.matches("\"severity\":").count(), 1);
  assert_eq!(raw.matches("\"trace_id\":").count(), 1);
  assert_eq!(raw.matches("\"code.file.path\":").count(), 1);
  assert_eq!(raw.matches("\"thread.name\":").count(), 1);

  let parsed: Value = serde_json::from_str(raw.trim()).unwrap();
  assert_eq!(parsed["sn"], json!(12));
  assert_eq!(parsed["timestamp"], json!("2023-11-14T22:13:20.000Z"));
  assert_eq!(parsed["name"], json!("real-logger"));
  assert_eq!(parsed["severity"], json!("ERROR"));
  assert_eq!(parsed["message"], json!(["real-msg"]));
  assert_eq!(parsed["span_name"], json!("real-span"));
  assert_eq!(parsed["spans"], json!(["root", "real-span"]));
  assert_eq!(parsed["trace_id"], json!("11111111111111111111111111111111"));
  assert_eq!(parsed["span_id"], json!("2222222222222222"));
  assert_eq!(parsed["parent_span_id"], json!("3333333333333333"));
  assert_eq!(parsed["trace_flags"], json!(TRACE_FLAG_SAMPLED));
  assert_eq!(parsed["tracestate"], json!("vendor=ok"));
  assert_eq!(parsed["code.file.path"], json!("src/app.rs"));
  assert_eq!(parsed["code.line.number"], json!(88));
  assert_eq!(parsed["thread.id"], json!(404));
  assert_eq!(parsed["thread.name"], json!("worker-1"));
  assert_eq!(parsed["tenant"], json!("acme"));
}

#[test]
fn flattened_schema_preserves_safe_escaping_float_guards_depth_and_max_bytes() {
  // 1. SafeJsonFormatter escaping for control/BiDi chars in flattened keys & values.
  let bindings = Bindings::from_iter([("note", LogValue::from("safe\u{202E}rtl\x7fend"))]);
  let msg = msg_full(1, PINNED_EPOCH_MS, "svc", LoggerType::Info, vec![LogValue::from("ok")], bindings);
  let raw = String::from_utf8(encode_record(json_opts(JsonFormatOptions::GCP), &msg).unwrap()).unwrap();
  assert!(!raw.contains('\u{202E}') && raw.contains("\\u202e") && raw.contains("\\u007f"));

  // 2. Non-finite float rejection in flattened binding.
  let nan_bindings = Bindings::from_iter([("bad_float", LogValue::Float(f64::NAN))]);
  let nan_msg = msg_full(2, PINNED_EPOCH_MS, "svc", LoggerType::Info, vec![], nan_bindings);
  let err = encode_record(json_opts(JsonFormatOptions::GCP), &nan_msg).unwrap_err();
  assert!(err.contains("non-finite float"), "unexpected error: {err}");

  // 3. Nesting depth guard in flattened binding.
  let mut deep = LogValue::from("leaf");
  for _ in 0..=DEFAULT_MAX_POSTCARD_DEPTH {
    deep = LogValue::Array(vec![deep]);
  }
  let deep_msg = msg_full(3, PINNED_EPOCH_MS, "svc", LoggerType::Info, vec![], Bindings::from_iter([("deep", deep)]));
  let depth_err = encode_record(json_opts(JsonFormatOptions::GCP), &deep_msg).unwrap_err();
  assert!(depth_err.contains("nesting depth"), "unexpected error: {depth_err}");

  // 4. BoundedVecWriter max_bytes overflow clears scratch buffer and reports MaxBytes.
  let big_bindings = Bindings::from_iter([("payload", LogValue::from("x".repeat(256)))]);
  let big_msg = msg_full(4, PINNED_EPOCH_MS, "svc", LoggerType::Info, vec![LogValue::from("hello")], big_bindings);
  let mut scratch = EncodeScratch::with_max_bytes(64, 64);
  let overflow_err = encode_record_into(json_opts(JsonFormatOptions::GCP), &big_msg, &mut scratch).unwrap_err();
  assert!(overflow_err.contains("exceeds maximum of 64 bytes"), "unexpected error: {overflow_err}");
  assert!(scratch.as_bytes().is_empty(), "scratch buffer must be cleared on overflow");
}

fn make_deep_value(depth: usize) -> LogValue {
  let mut v = LogValue::from("leaf");
  for _ in 0..depth {
    v = LogValue::Array(vec![v]);
  }
  v
}

#[test]
fn json_fused_depth_checks_cover_suppressed_fields_colliding_keys_and_max_bytes_precedence() {
  let ok_deep = make_deep_value(DEFAULT_MAX_POSTCARD_DEPTH);
  let too_deep = make_deep_value(DEFAULT_MAX_POSTCARD_DEPTH + 1);
  let expected_err = format!("log value nesting depth exceeds maximum of {DEFAULT_MAX_POSTCARD_DEPTH}");

  // Exact boundary (DEFAULT_MAX_POSTCARD_DEPTH) succeeds.
  let ok_msg = msg_full(1, PINNED_EPOCH_MS, "svc", LoggerType::Info, vec![ok_deep.clone()], Bindings::from_iter([("ok", ok_deep)]));
  assert!(encode_record(json_opts(JsonFormatOptions::CORDIS), &ok_msg).is_ok());
  assert!(encode_record(json_opts(JsonFormatOptions::GCP), &ok_msg).is_ok());

  // 1. Suppressed args (args_key == "") still rejects deep arg.
  let suppressed_args_opts = json_opts(JsonFormatOptions::CORDIS.with_args_key(""));
  let deep_arg_msg = msg_full(2, PINNED_EPOCH_MS, "svc", LoggerType::Info, vec![too_deep.clone()], Bindings::default());
  assert_eq!(encode_record(suppressed_args_opts, &deep_arg_msg).unwrap_err(), expected_err);

  // 2. Suppressed bindings (bindings_key == Some("")) still rejects deep binding.
  let suppressed_bindings_opts = json_opts(JsonFormatOptions::CORDIS.with_bindings_key(Some("")));
  let deep_binding_msg = msg_full(3, PINNED_EPOCH_MS, "svc", LoggerType::Info, vec![], Bindings::from_iter([("hidden", too_deep.clone())]));
  assert_eq!(encode_record(suppressed_bindings_opts, &deep_binding_msg).unwrap_err(), expected_err);

  // 3. Flattened binding colliding with active envelope key still rejects deep value.
  let colliding_msg = msg_full(4, PINNED_EPOCH_MS, "svc", LoggerType::Info, vec![], Bindings::from_iter([("severity", too_deep.clone()), ("ok", LogValue::Int(1))]));
  assert_eq!(encode_record(json_opts(JsonFormatOptions::GCP), &colliding_msg).unwrap_err(), expected_err);

  // 4. EncErr::Depth takes precedence over EncErr::MaxBytes even when max_bytes is tiny.
  let deep_and_large = msg_full(5, PINNED_EPOCH_MS, "svc", LoggerType::Info, vec![LogValue::from("x".repeat(256))], Bindings::from_iter([("deep", too_deep)]));
  for opts in [json_opts(JsonFormatOptions::CORDIS), json_opts(JsonFormatOptions::GCP)] {
    let mut scratch = EncodeScratch::with_max_bytes(32, 32);
    assert_eq!(encode_record_into(opts, &deep_and_large, &mut scratch).unwrap_err(), expected_err);
    assert!(scratch.as_bytes().is_empty());
  }
}

#[test]
fn multilayer_bindings_json_byte_parity_and_precedence() {
  use cordis_logger::Span;

  let (svc, cap) = crate::common::new_test_service(0, LoggerLevel::Trace);
  let root = Span::named_with_fields("root", [("a", LogValue::from("root_a")), ("shared", LogValue::from("root")), ("z", LogValue::Int(1))]);
  let mid = root.child_named_with_fields("mid", [("b", LogValue::from("mid_b")), ("shared", LogValue::from("mid"))]);
  let leaf = mid.child_named_with_fields("leaf", [("c", LogValue::from("leaf_c")), ("shared", LogValue::from("leaf")), ("severity", LogValue::from("spoof"))]);
  let child = svc.logger("svc:multi").child([("d", LogValue::from("child_d")), ("shared", LogValue::from("child"))]);

  leaf.in_scope(|| {
    child.log_with_fields(LoggerType::Info, LoggerLevel::Info.as_u8(), vec![LogValue::from("ok")], [("e", LogValue::from("overlay_e")), ("shared", LogValue::from("overlay"))]);
  });

  let multi_msg = cap.take_messages().into_iter().next().expect("captured message");
  let flat_bindings = Bindings::from_iter(multi_msg.bindings.iter().map(|(k, v)| (k.to_owned(), v.clone())));
  let mut single_msg = multi_msg.clone();
  single_msg.bindings = flat_bindings;

  for opts in [json_opts(JsonFormatOptions::CORDIS), json_opts(JsonFormatOptions::GCP)] {
    let multi_bytes = encode_record(opts, &multi_msg).unwrap();
    let single_bytes = encode_record(opts, &single_msg).unwrap();
    assert_eq!(multi_bytes, single_bytes, "multi-layer and single-layer JSON bytes must be identical");
  }
}

#[test]
fn json_format_options_validate_const_and_presets() {
  const CORDIS_OK: Result<(), &'static str> = JsonFormatOptions::CORDIS.validate();
  const GCP_OK: Result<(), &'static str> = JsonFormatOptions::GCP.validate();
  const CUSTOM_OK: Result<(), &'static str> = JsonFormatOptions::CORDIS.with_type_key("").with_level_key("type").validate();
  const DUP_ERR: Result<(), &'static str> = JsonFormatOptions::CORDIS.with_level_key("type").validate();
  const RESERVED_ERR: Result<(), &'static str> = JsonFormatOptions::CORDIS.with_args_key("span_name").validate();

  assert!(CORDIS_OK.is_ok());
  assert!(GCP_OK.is_ok());
  assert!(CUSTOM_OK.is_ok());
  assert!(DUP_ERR.is_err());
  assert!(RESERVED_ERR.is_err());

  let all_empty = JsonFormatOptions::CORDIS.with_sn_key("").with_timestamp_key("").with_name_key("").with_type_key("").with_level_key("").with_args_key("").with_bindings_key(Some(""));
  assert!(all_empty.validate().is_ok());
  assert!(all_empty.with_bindings_key(None).validate().is_ok());
}

#[test]
fn json_format_options_rejects_duplicate_envelope_keys_and_leaves_scratch_empty() {
  let msg = msg_full(1, PINNED_EPOCH_MS, "svc", LoggerType::Info, vec![LogValue::from("hello")], Bindings::from_iter([("k", LogValue::from("v"))]));

  let dup_cases = [
    (JsonFormatOptions::CORDIS.with_level_key("type"), "type_key", "level_key"),
    (JsonFormatOptions::CORDIS.with_sn_key("ts"), "sn_key", "timestamp_key"),
    (JsonFormatOptions::CORDIS.with_name_key("args"), "name_key", "args_key"),
    (JsonFormatOptions::CORDIS.with_bindings_key(Some("sn")), "sn_key", "bindings_key"),
    (JsonFormatOptions::GCP.with_args_key("severity"), "level_key", "args_key"),
  ];

  for (schema, field_a, field_b) in dup_cases {
    let err = schema.validate().unwrap_err();
    assert!(err.contains(field_a) && err.contains(field_b), "unexpected validate error: {err}");

    let enc_err = encode_record(json_opts(schema), &msg).unwrap_err();
    assert_eq!(enc_err, err);

    let mut scratch = EncodeScratch::new(256);
    encode_record_into(json_opts(JsonFormatOptions::CORDIS), &msg, &mut scratch).unwrap();
    assert!(!scratch.as_bytes().is_empty());

    let into_err = encode_record_into(json_opts(schema), &msg, &mut scratch).unwrap_err();
    assert_eq!(into_err, err);
    assert!(scratch.as_bytes().is_empty(), "scratch buffer must remain empty on validation error");
  }
}

#[test]
fn json_format_options_rejects_all_reserved_metadata_key_collisions() {
  let reserved_keys = ["span_name", "spans", "trace_id", "span_id", "parent_span_id", "trace_flags", "tracestate", "code.file.path", "code.line.number", "thread.id", "thread.name"];
  let mut msg = msg_full(2, PINNED_EPOCH_MS, "svc", LoggerType::Warn, vec![LogValue::from("payload")], Bindings::from_iter([("req", LogValue::from(1))]));
  msg.trace_id = Some([0x11; 16]);
  msg.span_id = Some([0x22; 8]);
  msg.span_name = Some(Arc::from("op"));

  for key in reserved_keys {
    let schemas = [
      JsonFormatOptions::CORDIS.with_sn_key(key),
      JsonFormatOptions::CORDIS.with_timestamp_key(key),
      JsonFormatOptions::CORDIS.with_name_key(key),
      JsonFormatOptions::CORDIS.with_type_key(key),
      JsonFormatOptions::CORDIS.with_level_key(key),
      JsonFormatOptions::CORDIS.with_args_key(key),
      JsonFormatOptions::CORDIS.with_bindings_key(Some(key)),
    ];
    for schema in schemas {
      let err = schema.validate().unwrap_err();
      assert!(err.contains(key), "error `{err}` must name reserved key `{key}`");

      let mut scratch = EncodeScratch::new(256);
      let enc_err = encode_record_into(json_opts(schema), &msg, &mut scratch).unwrap_err();
      assert_eq!(enc_err, err);
      assert!(scratch.as_bytes().is_empty(), "scratch buffer must remain empty on reserved key collision");
    }
  }
}

#[test]
fn json_format_options_allows_remapping_after_disabling_original_field() {
  let schema = JsonFormatOptions::CORDIS.with_type_key("").with_level_key("type").with_level_format(JsonLevelFormat::Uppercase);
  assert!(schema.validate().is_ok());

  let msg = msg_full(5, PINNED_EPOCH_MS, "svc", LoggerType::Error, vec![LogValue::from("boom")], Bindings::default());
  let raw = String::from_utf8(encode_record(json_opts(schema), &msg).unwrap()).unwrap();
  assert_eq!(raw.matches("\"type\":").count(), 1);

  let parsed: Value = serde_json::from_str(raw.trim()).unwrap();
  assert_eq!(parsed["type"], json!("ERROR"));
}

#[test]
fn exporter_config_validate_enforces_json_keys_only_for_json_format() {
  const DUP_JSON: JsonFormatOptions = JsonFormatOptions::CORDIS.with_level_key("type");
  const RESERVED_JSON: JsonFormatOptions = JsonFormatOptions::CORDIS.with_args_key("trace_id");
  const BASE_CFG: ExporterConfig = ExporterConfig {
    levels: None,
    format: OutputFormat::Json,
    timestamps: true,
    timestamp_format: TimestampFormat::Iso8601,
    ansi: false,
    span_list: true,
    file: false,
    line_number: false,
    thread_ids: false,
    thread_names: false,
    stacktrace_level: LoggerLevel::Off,
    json: JsonFormatOptions::CORDIS,
    stream: cordis_logger::ConsoleStream::Split,
    queue_capacity: cordis_logger::DEFAULT_QUEUE_CAPACITY,
    queue_max_bytes: cordis_logger::DEFAULT_QUEUE_MAX_BYTES,
    backpressure: cordis_logger::BackpressureMode::Lossy,
  };
  const VALID_JSON_CFG: Result<(), &'static str> = BASE_CFG.validate();
  const INVALID_JSON_CFG: Result<(), &'static str> = ExporterConfig { json: DUP_JSON, ..BASE_CFG }.validate();
  const INVALID_PRETTY_CFG: Result<(), &'static str> = ExporterConfig { format: OutputFormat::Pretty, json: DUP_JSON, ..BASE_CFG }.validate();

  assert!(VALID_JSON_CFG.is_ok());
  assert_eq!(INVALID_JSON_CFG, DUP_JSON.validate());
  assert!(INVALID_PRETTY_CFG.is_ok());

  for invalid in [DUP_JSON, RESERVED_JSON] {
    let expected = invalid.validate().unwrap_err();
    assert_eq!(ExporterConfig::new().with_format(OutputFormat::Json).with_json_options(invalid).validate(), Err(expected));
    assert!(ExporterConfig::new().with_format(OutputFormat::Pretty).with_json_options(invalid).validate().is_ok());
    assert!(ExporterConfig::new().with_format(OutputFormat::Postcard).with_json_options(invalid).validate().is_ok());
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn file_exporter_rejects_invalid_json_options_without_creating_files() {
  use std::io::ErrorKind;

  use cordis_logger::{FileExporter, FileExporterConfig};

  use crate::common_temp_dir::TempDir;

  let dir = TempDir::new("json-opt-validate");
  let cases = [("dup", JsonFormatOptions::CORDIS.with_level_key("type")), ("reserved", JsonFormatOptions::CORDIS.with_args_key("span_name"))];

  for (label, bad_json) in cases {
    let nested_dir = dir.path().join(format!("missing-{label}"));
    let log_path = nested_dir.join("app.jsonl");
    let cfg = FileExporterConfig::new(&log_path).with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Json).with_json_options(bad_json));

    let err = FileExporter::new(cfg).err().expect("invalid JSON options must fail FileExporter::new");
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
    assert!(err.to_string().contains(bad_json.validate().unwrap_err()), "unexpected error: {err}");
    assert!(!log_path.exists(), "log file must not be created on invalid JSON options");
    assert!(!nested_dir.exists(), "parent directory must not be created on invalid JSON options");
  }

  // Non-JSON formats ignore invalid JsonFormatOptions and construct cleanly.
  for (name, fmt) in [("pretty.log", OutputFormat::Pretty), ("bin.log", OutputFormat::Postcard)] {
    let path = dir.path().join(name);
    let cfg = FileExporterConfig::new(&path).with_exporter_config(ExporterConfig::new().with_format(fmt).with_json_options(JsonFormatOptions::CORDIS.with_level_key("type")));
    let exp = FileExporter::new(cfg).expect("non-JSON FileExporter should ignore invalid JSON key config");
    exp.shutdown();
    assert!(path.exists());
  }

  // Valid JSON presets construct cleanly.
  for (name, preset) in [("cordis.log", JsonFormatOptions::CORDIS), ("gcp.log", JsonFormatOptions::GCP)] {
    let path = dir.path().join(name);
    let cfg = FileExporterConfig::new(&path).with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Json).with_json_options(preset));
    let exp = FileExporter::new(cfg).expect("valid JSON preset must construct FileExporter");
    exp.shutdown();
    assert!(path.exists());
  }
}

#[test]
fn console_and_writer_exporters_validate_json_options_and_keep_runtime_override_guard() {
  let bad_cases = [JsonFormatOptions::CORDIS.with_level_key("type"), JsonFormatOptions::CORDIS.with_args_key("trace_id")];

  for bad_json in bad_cases {
    let expected = bad_json.validate().unwrap_err();
    let json_cfg = ExporterConfig::new().with_format(OutputFormat::Json).with_json_options(bad_json);

    assert_eq!(ConsoleExporter::try_with_config(json_cfg.clone()).err(), Some(expected));
    assert_eq!(WriterExporter::try_with_config(SharedBuf::default(), json_cfg.clone()).err(), Some(expected));

    let console_panic = std::panic::catch_unwind(|| ConsoleExporter::with_config(json_cfg.clone()));
    assert!(console_panic.is_err(), "ConsoleExporter::with_config must fail fast on invalid JSON config");

    let writer_panic = std::panic::catch_unwind(|| WriterExporter::with_config(SharedBuf::default(), json_cfg.clone()));
    assert!(writer_panic.is_err(), "WriterExporter::with_config must fail fast on invalid JSON config");

    for fmt in [OutputFormat::Pretty, OutputFormat::Postcard] {
      let non_json_cfg = ExporterConfig::new().with_format(fmt).with_json_options(bad_json);
      let cexp = ConsoleExporter::try_with_config(non_json_cfg.clone()).expect("non-JSON ConsoleExporter must construct");
      cexp.shutdown();
      let wexp = WriterExporter::try_with_config(SharedBuf::default(), non_json_cfg).expect("non-JSON WriterExporter must construct");
      wexp.shutdown();
    }
  }

  // Per-record export_with_config override still rejects invalid JSON options at encode time.
  let buf = SharedBuf::default();
  let exp = WriterExporter::try_with_config(buf.clone(), ExporterConfig::new().with_format(OutputFormat::Json)).expect("valid JSON WriterExporter must construct");
  let bad_override = ExporterConfig::new().with_format(OutputFormat::Json).with_json_options(JsonFormatOptions::CORDIS.with_level_key("type"));
  let msg = Arc::new(msg_full(1, PINNED_EPOCH_MS, "svc", LoggerType::Info, vec![LogValue::from("hi")], Bindings::default()));
  let err = exp.export_with_config(&msg, &bad_override).unwrap_err();
  assert_eq!(err, bad_override.json.validate().unwrap_err());
  exp.shutdown();
  assert!(buf.text().is_empty());
}

#[test]
fn encode_scratch_caches_custom_schemas_alternating_variants_and_flattened_metadata_parity() {
  let schema_a = JsonFormatOptions::CORDIS.with_sn_key("seq").with_timestamp_key("time").with_name_key("svc").with_type_key("kind").with_level_key("lvl").with_args_key("msg").with_bindings_key(None);
  let schema_b = JsonFormatOptions::GCP.with_sn_key("id").with_timestamp_key("at").with_name_key("mod").with_level_key("sev").with_args_key("body").with_bindings_key(Some("extra"));
  let gcp_lower = JsonFormatOptions::GCP.with_level_format(JsonLevelFormat::Lowercase);
  let cordis_upper = JsonFormatOptions::CORDIS.with_level_format(JsonLevelFormat::Uppercase);

  // Bindings colliding with both core keys and all 11 metadata keys.
  let bindings = Bindings::from_iter([
    ("seq", LogValue::from("drop-a")),
    ("time", LogValue::from("drop-ts-when-enabled")),
    ("sn", LogValue::from("drop-gcp")),
    ("timestamp", LogValue::from("drop-gcp-ts")),
    ("span_name", LogValue::from("b-span-name")),
    ("spans", LogValue::from("b-spans")),
    ("trace_id", LogValue::from("b-trace-id")),
    ("span_id", LogValue::from("b-span-id")),
    ("parent_span_id", LogValue::from("b-parent-span-id")),
    ("trace_flags", LogValue::from("b-trace-flags")),
    ("tracestate", LogValue::from("b-tracestate")),
    ("code.file.path", LogValue::from("b-file")),
    ("code.line.number", LogValue::from("b-line")),
    ("thread.id", LogValue::from("b-tid")),
    ("thread.name", LogValue::from("b-tname")),
    ("custom_ok", LogValue::from("keep")),
  ]);
  let msg_plain = msg_full(5, PINNED_EPOCH_MS, "api", LoggerType::Warn, vec![LogValue::from("ok")], bindings.clone());
  let msg_meta = Message {
    trace_id: Some([0x11; 16]),
    span_id: Some([0x22; 8]),
    parent_span_id: Some([0x33; 8]),
    trace_flags: TRACE_FLAG_SAMPLED,
    span_name: Some(Arc::from("req")),
    span_names: Some(Arc::from([Arc::from("root"), Arc::from("req")])),
    tracestate: Some(Arc::new(TraceState::parse("k=v").unwrap())),
    file: Some(Cow::Borrowed("src/lib.rs")),
    line: Some(42),
    thread_id: Some(9),
    thread_name: Some(Arc::from("main")),
    ..msg_plain.clone()
  };

  let mut scratch = EncodeScratch::new(512);

  // Alternate two custom schemas + level_format-only preset variants on a single EncodeScratch.
  for _ in 0..4 {
    encode_record_into(json_opts(schema_a), &msg_plain, &mut scratch).unwrap();
    let va: Value = serde_json::from_slice(scratch.as_bytes()).unwrap();
    assert_eq!(va["seq"], 5);
    assert_eq!(va["custom_ok"], "keep");
    // Inactive metadata keys pass through when metadata is absent.
    assert_eq!(va["trace_id"], "b-trace-id");
    assert_eq!(va["code.file.path"], "b-file");
    assert_eq!(va["thread.name"], "b-tname");

    encode_record_into(json_opts(schema_b), &msg_plain, &mut scratch).unwrap();
    let vb: Value = serde_json::from_slice(scratch.as_bytes()).unwrap();
    assert_eq!(vb["id"], 5);
    assert_eq!(vb["extra"]["custom_ok"], "keep");

    encode_record_into(json_opts(gcp_lower), &msg_plain, &mut scratch).unwrap();
    let vg: Value = serde_json::from_slice(scratch.as_bytes()).unwrap();
    assert_eq!(vg["severity"], "warn");

    encode_record_into(json_opts(cordis_upper), &msg_plain, &mut scratch).unwrap();
    let vc: Value = serde_json::from_slice(scratch.as_bytes()).unwrap();
    assert_eq!(vc["level"], "WARN");
  }

  // When timestamps=false, flattened binding matching timestamp_key ("time") MUST pass through.
  let no_ts_opts = FormatOptions { format: OutputFormat::Json, timestamps: false, ..FormatOptions::default() }.with_json_options(schema_a);
  encode_record_into(no_ts_opts, &msg_plain, &mut scratch).unwrap();
  let v_no_ts: Value = serde_json::from_slice(scratch.as_bytes()).unwrap();
  assert_eq!(v_no_ts["time"], "drop-ts-when-enabled");

  // When metadata is active, all 11 metadata keys win over colliding flattened bindings.
  let meta_opts = FormatOptions { format: OutputFormat::Json, timestamps: true, span_list: true, file: true, line_number: true, thread_ids: true, thread_names: true, ..FormatOptions::default() }
    .with_json_options(JsonFormatOptions::GCP);
  encode_record_into(meta_opts, &msg_meta, &mut scratch).unwrap();
  let vm: Value = serde_json::from_slice(scratch.as_bytes()).unwrap();
  assert_eq!(vm["span_name"], "req");
  assert_eq!(vm["spans"], json!(["root", "req"]));
  assert_eq!(vm["trace_id"], "11111111111111111111111111111111");
  assert_eq!(vm["span_id"], "2222222222222222");
  assert_eq!(vm["parent_span_id"], "3333333333333333");
  assert_eq!(vm["trace_flags"], TRACE_FLAG_SAMPLED);
  assert_eq!(vm["tracestate"], "k=v");
  assert_eq!(vm["code.file.path"], "src/lib.rs");
  assert_eq!(vm["code.line.number"], 42);
  assert_eq!(vm["thread.id"], 9);
  assert_eq!(vm["thread.name"], "main");
  assert_eq!(vm["custom_ok"], "keep");

  // Invalid custom schema on warm EncodeScratch must still fail and leave scratch clean.
  let bad = JsonFormatOptions::CORDIS.with_level_key("trace_id");
  let err = encode_record_into(json_opts(bad), &msg_plain, &mut scratch).unwrap_err();
  assert_eq!(err, bad.validate().unwrap_err());
  assert!(scratch.as_bytes().is_empty());
}

#[test]
fn otlp_json_preset_emits_standard_log_record_schema_and_all_severities() {
  const OTLP_PRESET: JsonFormatOptions = JsonFormatOptions::OTLP;
  const OTLP_VALID: Result<(), &'static str> = OTLP_PRESET.validate();
  assert!(OTLP_PRESET.is_otlp());
  assert!(!JsonFormatOptions::CORDIS.is_otlp());
  assert!(!JsonFormatOptions::GCP.is_otlp());
  assert!(OTLP_VALID.is_ok());

  let expected_nanos = format!("{}", u128::from(PINNED_EPOCH_MS) * 1_000_000);
  let cases = [(LoggerType::Error, 17, "ERROR"), (LoggerType::Warn, 13, "WARN"), (LoggerType::Info, 9, "INFO"), (LoggerType::Debug, 5, "DEBUG"), (LoggerType::Trace, 1, "TRACE")];
  for (kind, sev_num, sev_text) in cases {
    let msg = msg_full(1, PINNED_EPOCH_MS, "svc:otlp", kind, vec![LogValue::from("hello")], Bindings::default());
    let parsed = encode_json(json_opts(JsonFormatOptions::OTLP), &msg);
    assert_eq!(parsed["timeUnixNano"], json!(expected_nanos));
    assert_eq!(parsed["observedTimeUnixNano"], json!(expected_nanos));
    assert_eq!(parsed["severityNumber"], json!(sev_num));
    assert_eq!(parsed["severityText"], json!(sev_text));
    assert_eq!(parsed["body"], json!({"stringValue": "hello"}));
    assert_eq!(parsed["attributes"], json!([{"key": "logger.name", "value": {"stringValue": "svc:otlp"}}]));
    assert!(parsed.get("traceId").is_none());
    assert!(parsed.get("spanId").is_none());
    assert!(parsed.get("flags").is_none());
  }

  // Empty args omits `body`; multi-arg emits `arrayValue`.
  let empty_msg = msg_full(2, PINNED_EPOCH_MS, "svc", LoggerType::Info, vec![], Bindings::default());
  let empty_parsed = encode_json(json_opts(JsonFormatOptions::OTLP), &empty_msg);
  assert!(empty_parsed.get("body").is_none());

  let multi_msg = msg_full(3, PINNED_EPOCH_MS, "svc", LoggerType::Info, vec![LogValue::from("a"), LogValue::Int(-7)], Bindings::default());
  let multi_parsed = encode_json(json_opts(JsonFormatOptions::OTLP), &multi_msg);
  assert_eq!(multi_parsed["body"], json!({"arrayValue": {"values": [{"stringValue": "a"}, {"intValue": "-7"}]}}));

  // Full OTLP LogRecord with all LogValue types, trace/span context, source location, thread, and stacktrace.
  let bindings = Bindings::from_iter([
    ("b_bool", LogValue::Bool(true)),
    ("b_float", LogValue::Float(1.5)),
    ("b_int", LogValue::Int(-42)),
    ("b_null", LogValue::Null),
    ("b_obj", LogValue::Object(std::collections::BTreeMap::from([("nested".into(), LogValue::from("v"))]))),
    ("b_u64_big", LogValue::Uint(u64::MAX)),
    ("b_uint", LogValue::Uint(99)),
  ]);
  let mut full = msg_full(4, PINNED_EPOCH_MS, "svc:full", LoggerType::Error, vec![LogValue::from("boom")], bindings);
  full.trace_id = Some([0xab; 16]);
  full.span_id = Some([0xcd; 8]);
  full.parent_span_id = Some([0xef; 8]);
  full.trace_flags = TRACE_FLAG_SAMPLED;
  full.span_name = Some(Arc::from("http.handle"));
  full.tracestate = TraceState::parse("vendor=1").map(Arc::new);
  full.file = Some(Cow::Borrowed("src/main.rs"));
  full.line = Some(77);
  full.thread_id = Some(12);
  full.thread_name = Some(Arc::from("worker-0"));
  full.stacktrace = Some(Arc::from("frame0\nframe1"));

  let opts = json_opts(JsonFormatOptions::OTLP).with_file(true).with_line_number(true).with_thread_ids(true).with_thread_names(true).with_stacktrace_level(LoggerLevel::Error);
  let parsed = encode_json(opts, &full);
  assert_eq!(parsed["traceId"], json!("abababababababababababababababab"));
  assert_eq!(parsed["spanId"], json!("cdcdcdcdcdcdcdcd"));
  assert_eq!(parsed["flags"], json!(u32::from(TRACE_FLAG_SAMPLED)));
  assert_eq!(
    parsed["attributes"],
    json!([
      {"key": "logger.name", "value": {"stringValue": "svc:full"}},
      {"key": "b_bool", "value": {"boolValue": true}},
      {"key": "b_float", "value": {"doubleValue": 1.5}},
      {"key": "b_int", "value": {"intValue": "-42"}},
      {"key": "b_null", "value": {}},
      {"key": "b_obj", "value": {"kvlistValue": {"values": [{"key": "nested", "value": {"stringValue": "v"}}]}}},
      {"key": "b_u64_big", "value": {"stringValue": "18446744073709551615"}},
      {"key": "b_uint", "value": {"intValue": "99"}},
      {"key": "span.name", "value": {"stringValue": "http.handle"}},
      {"key": "parent.span.id", "value": {"stringValue": "efefefefefefefef"}},
      {"key": "tracestate", "value": {"stringValue": "vendor=1"}},
      {"key": "code.file.path", "value": {"stringValue": "src/main.rs"}},
      {"key": "code.line.number", "value": {"intValue": "77"}},
      {"key": "thread.id", "value": {"intValue": "12"}},
      {"key": "thread.name", "value": {"stringValue": "worker-0"}},
      {"key": "exception.stacktrace", "value": {"stringValue": "frame0\nframe1"}},
    ])
  );
}

#[test]
fn otlp_json_preserves_safe_escaping_float_guards_depth_max_bytes_and_writer_exporter() {
  // 1. SafeJsonFormatter escaping for control/BiDi chars.
  let msg = msg_full(1, PINNED_EPOCH_MS, "svc", LoggerType::Info, vec![LogValue::from("safe\u{202E}rtl\x7fend")], Bindings::default());
  let raw = String::from_utf8(encode_record(json_opts(JsonFormatOptions::OTLP), &msg).unwrap()).unwrap();
  assert!(!raw.contains('\u{202E}') && raw.contains("\\u202e") && raw.contains("\\u007f"));

  // 2. Non-finite float rejection.
  let nan_msg = msg_full(2, PINNED_EPOCH_MS, "svc", LoggerType::Info, vec![LogValue::Float(f64::NAN)], Bindings::default());
  assert!(encode_record(json_opts(JsonFormatOptions::OTLP), &nan_msg).unwrap_err().contains("non-finite float"));

  // 3. Depth guard and precedence over max_bytes.
  let too_deep = make_deep_value(DEFAULT_MAX_POSTCARD_DEPTH + 1);
  let deep_msg = msg_full(3, PINNED_EPOCH_MS, "svc", LoggerType::Info, vec![LogValue::from("x".repeat(256))], Bindings::from_iter([("deep", too_deep)]));
  let mut scratch = EncodeScratch::with_max_bytes(32, 32);
  let err = encode_record_into(json_opts(JsonFormatOptions::OTLP), &deep_msg, &mut scratch).unwrap_err();
  assert!(err.contains("nesting depth"), "unexpected error: {err}");
  assert!(scratch.as_bytes().is_empty());

  // 4. MaxBytes overflow clears scratch.
  let big_msg = msg_full(4, PINNED_EPOCH_MS, "svc", LoggerType::Info, vec![LogValue::from("x".repeat(256))], Bindings::default());
  let err = encode_record_into(json_opts(JsonFormatOptions::OTLP), &big_msg, &mut scratch).unwrap_err();
  assert!(err.contains("exceeds maximum of 32 bytes"), "unexpected error: {err}");
  assert!(scratch.as_bytes().is_empty());

  // 5. WriterExporter integration.
  let buf = SharedBuf::default();
  let exp = WriterExporter::with_config(buf.clone(), ExporterConfig::new().with_format(OutputFormat::Json).with_json_options(JsonFormatOptions::OTLP));
  let rec = msg_full(5, PINNED_EPOCH_MS, "otlp:writer", LoggerType::Warn, vec![LogValue::from("disk full")], Bindings::from_iter([("disk", LogValue::from("/var"))]));
  exp.export(&rec).unwrap();
  exp.flush();
  let parsed: Value = serde_json::from_str(buf.text().trim()).unwrap();
  assert_eq!(parsed["severityNumber"], json!(13));
  assert_eq!(parsed["severityText"], json!("WARN"));
  assert_eq!(parsed["body"], json!({"stringValue": "disk full"}));
  exp.shutdown();
}

use std::collections::BTreeMap;
use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use cordis_logger::{
    ConsoleExporter, DEFAULT_REDACT_MAX_DEPTH, DEFAULT_SHOW_TIME, EncodedRecord, ExportOutcome,
    Exporter, ExporterConfig, ExporterMeta, LabelAlign, LabelStyle, LogError, LogLevelFilter,
    LogValue, Logger, LoggerLevel, LoggerService, LoggerType, Message, OutputFormat, RedactConfig,
    SanitizeOptions, TraceContext, current_trace_context, detect_color_depth_from,
    detect_stream_color_depths_from, encode_message_postcard, expand_error, format_duration_ms,
    format_timestamp_template, hyphenate, parse_log_level, parse_log_level_filter, redact_message,
    redact_message_postcard, redact_value, redact_value_postcard, resolve_env_log_filter_from,
    resolve_env_log_level_from, sanitize_for_json, scope_trace_context, spawn_with_trace_context,
    with_sync_trace_context,
};

struct CaptureExporter {
    config: ExporterConfig,
    messages: Arc<Mutex<Vec<Message>>>,
}

impl CaptureExporter {
    fn new(level: u8) -> (Arc<Self>, Arc<Mutex<Vec<Message>>>) {
        let messages = Arc::new(Mutex::new(Vec::new()));
        let exp = Arc::new(Self {
            config: ExporterConfig::new()
                .with_colors(Some(0))
                .with_default_level(level),
            messages: Arc::clone(&messages),
        });
        (exp, messages)
    }
}

impl Exporter for CaptureExporter {
    fn config(&self) -> Result<ExporterConfig, LogError> {
        Ok(self.config.clone())
    }
    fn export(&self, message: &Message) -> ExportOutcome {
        self.messages.lock().unwrap().push(message.clone());
        ExportOutcome::Delivered
    }
}

#[test]
fn bounded_buffer_stays_chronological_and_respects_resizing() {
    let service = LoggerService::new();
    let logger = service.logger("root");

    service.set_buffer_size(2);
    logger.info(vec!["one".into()]);
    logger.info(vec!["two".into()]);
    logger.info(vec!["three".into()]);
    let snap: Vec<String> = service
        .buffer_snapshot()
        .into_iter()
        .map(|m| m.args[0].to_display_string())
        .collect();
    assert_eq!(snap, vec!["two", "three"]);

    service.set_buffer_size(1);
    logger.info(vec!["four".into()]);
    let snap: Vec<String> = service
        .buffer_snapshot()
        .into_iter()
        .map(|m| m.args[0].to_display_string())
        .collect();
    assert_eq!(snap, vec!["four"]);

    service.set_buffer_size(0);
    logger.info(vec!["five".into()]);
    assert!(service.buffer_snapshot().is_empty());
}

#[test]
fn disposes_only_target_exporter() {
    let service = LoggerService::new();
    service.clear_exporters();

    let (e1, m1) = CaptureExporter::new(3);
    let (e2, m2) = CaptureExporter::new(3);
    let id1 = service.register_exporter(e1);
    let id2 = service.register_exporter(e2);

    assert!(service.remove_exporter(id1));
    service.logger("root").info(vec!["test".into()]);
    assert!(m1.lock().unwrap().is_empty());
    assert_eq!(m2.lock().unwrap().len(), 1);

    assert!(service.remove_exporter(id2));
    service.logger("root").info(vec!["test".into()]);
    assert_eq!(m2.lock().unwrap().len(), 1);
}

#[test]
fn ansi_code_and_color_match_js_wrapping_math() {
    // Verified against packages/logger/src/index.ts Logger.code / Logger.color
    assert_eq!(Logger::code("app", None), None);
    assert_eq!(Logger::code("app", Some(0)), None);
    assert!(Logger::code("app", Some(1)).is_some());
    assert!(Logger::code("app", Some(2)).is_some());

    let code = Logger::code("root", Some(1)).unwrap();
    assert_eq!(Logger::color(None, code, "root", ";1"), "root");
    assert_eq!(Logger::color(Some(0), code, "root", ";1"), "root");
    assert_eq!(
        Logger::color(Some(1), code, "root", ";1"),
        format!("\u{001b}[3{code}mroot\u{001b}[0m")
    );
    let code256 = Logger::code("root", Some(2)).unwrap();
    assert_eq!(
        Logger::color(Some(2), code256, "root", ";1"),
        format!("\u{001b}[38;5;{code256};1mroot\u{001b}[0m")
    );
}

#[test]
fn format_printf_circular_bigint_truncation_and_custom_formatters() {
    let cfg = ExporterConfig::new().with_colors(Some(0));
    let fmt = |args: Vec<LogValue>| {
        let msg = Message {
            sn: 1,
            ts: 0,
            name: "test".into(),
            kind: LoggerType::Info,
            level: LoggerLevel::Info.as_u8(),
            args,
            fiber: None,
            bindings: Arc::new(BTreeMap::new()),
            trace_id: None,
            span_id: None,
            trace_flags: None,
        };
        Logger::format(&cfg, &msg)
    };

    assert_eq!(
        fmt(vec!["hello %s %d %%".into(), "world".into(), 3.9.into()]),
        "hello world 3 %"
    );

    let mut obj = BTreeMap::new();
    obj.insert("id".into(), LogValue::BigInt("1".into()));
    obj.insert("self".into(), LogValue::Circular);
    assert_eq!(
        fmt(vec!["%o".into(), LogValue::Object(obj)]),
        "{\"id\":\"1n\",\"self\":\"[Circular]\"}"
    );

    // Custom throwing formatter must NOT reveal secret value
    let broken_cfg = ExporterConfig::new()
        .with_formatter('x', Arc::new(|_, _, _| Err("broken".into())))
        .with_formatter('o', Arc::new(|_, _, _| Err("broken".into())));
    let msg1 = Message {
        sn: 1,
        ts: 0,
        name: "test".into(),
        kind: LoggerType::Info,
        level: 2,
        args: vec!["secret=%x".into(), "value".into()],
        fiber: None,
        bindings: Arc::new(BTreeMap::new()),
        trace_id: None,
        span_id: None,
        trace_flags: None,
    };
    assert_eq!(Logger::format(&broken_cfg, &msg1), "secret=[unformattable]");

    let mut map = BTreeMap::new();
    map.insert("value".into(), 1i64.into());
    let msg2 = Message {
        sn: 2,
        ts: 0,
        name: "test".into(),
        kind: LoggerType::Info,
        level: 2,
        args: vec!["secret".into(), LogValue::Object(map)],
        fiber: None,
        bindings: Arc::new(BTreeMap::new()),
        trace_id: None,
        span_id: None,
        trace_flags: None,
    };
    assert_eq!(Logger::format(&broken_cfg, &msg2), "secret [unformattable]");

    // Per-line truncation
    let short_cfg = ExporterConfig::new().with_max_length(5);
    let msg3 = Message {
        sn: 3,
        ts: 0,
        name: "test".into(),
        kind: LoggerType::Info,
        level: 2,
        args: vec!["1234567\r\nabc".into()],
        fiber: None,
        bindings: Arc::new(BTreeMap::new()),
        trace_id: None,
        span_id: None,
        trace_flags: None,
    };
    assert_eq!(Logger::format(&short_cfg, &msg3), "12345...\nabc");
}

#[test]
fn expands_aggregate_suppressed_and_shared_cause_errors() {
    let empty_agg = LogError::aggregate(vec![], "empty");
    assert!(expand_error(&empty_agg).is_empty());

    let inner = LogError::new("inner");
    let agg = LogError::aggregate(vec![inner.clone()], "outer");
    assert_eq!(expand_error(&agg), vec![inner]);

    let e1 = LogError::new("first");
    let e2 = LogError::new("second");
    let e3 = LogError::new("third");
    let sup = LogError::suppressed(
        e3.clone(),
        LogError::suppressed(e2.clone(), e1.clone(), ""),
        "",
    );
    assert_eq!(expand_error(&sup), vec![e1, e2, e3]);

    // Shared cause deduplicated by id
    let cause = LogError::new("cause").with_id(100);
    let x = LogError::new("x").with_id(101).with_cause(cause.clone());
    let y = LogError::new("y").with_id(102).with_cause(cause.clone());
    let expanded = expand_error(&LogError::aggregate(vec![x.clone(), y.clone()], ""));
    let msgs: Vec<&str> = expanded.iter().map(|e| e.message.as_str()).collect();
    assert_eq!(msgs, vec!["cause", "x", "y"]);
}

#[test]
fn exporter_failure_suppression_and_out_of_order_async_settlement() {
    let service = LoggerService::new();
    let broken = Arc::new(AtomicBool::new(true));
    let broken_clone = Arc::clone(&broken);

    struct ToggleFailExporter {
        broken: Arc<AtomicBool>,
    }
    impl Exporter for ToggleFailExporter {
        fn config(&self) -> Result<ExporterConfig, LogError> {
            Ok(ExporterConfig::new().with_default_level(3))
        }
        fn export(&self, message: &Message) -> ExportOutcome {
            if self.broken.load(Ordering::SeqCst) && message.name.as_ref() != "logger" {
                ExportOutcome::Failed(LogError::new(format!(
                    "cannot export {}",
                    message.args[0].to_display_string()
                )))
            } else {
                ExportOutcome::Delivered
            }
        }
    }

    service.register_exporter(Arc::new(ToggleFailExporter {
        broken: broken_clone,
    }));
    let (cap, captured) = CaptureExporter::new(3);
    service.register_exporter(cap);

    let logger = service.logger("root");
    logger.info(vec!["one".into()]);
    logger.info(vec!["two".into()]);
    assert_eq!(
        captured
            .lock()
            .unwrap()
            .iter()
            .filter(|m| m.name.as_ref() == "logger")
            .count(),
        1
    );

    broken.store(false, Ordering::SeqCst);
    logger.info(vec!["three".into()]);
    broken.store(true, Ordering::SeqCst);
    logger.info(vec!["four".into()]);
    assert_eq!(
        captured
            .lock()
            .unwrap()
            .iter()
            .filter(|m| m.name.as_ref() == "logger")
            .count(),
        2
    );
}

#[test]
fn out_of_order_async_runs_report_once_per_run() {
    let service = LoggerService::new();
    let pending: Arc<Mutex<BTreeMap<String, u64>>> = Arc::new(Mutex::new(BTreeMap::new()));
    let pending_clone = Arc::clone(&pending);

    struct AsyncSimExporter {
        pending: Arc<Mutex<BTreeMap<String, u64>>>,
    }
    impl Exporter for AsyncSimExporter {
        fn config(&self) -> Result<ExporterConfig, LogError> {
            Ok(ExporterConfig::new().with_default_level(3))
        }
        fn export(&self, message: &Message) -> ExportOutcome {
            if message.name.as_ref() == "logger" {
                return ExportOutcome::Delivered;
            }
            let label = message.args[0].to_display_string();
            if label == "s" {
                ExportOutcome::Delivered
            } else {
                self.pending.lock().unwrap().insert(label, message.sn);
                ExportOutcome::Pending
            }
        }
    }

    let async_id = service.register_exporter(Arc::new(AsyncSimExporter {
        pending: pending_clone,
    }));
    let (cap, captured) = CaptureExporter::new(3);
    service.register_exporter(cap);

    let logger = service.logger("root");
    for label in ["a", "b", "s", "c", "d"] {
        logger.info(vec![label.into()]);
    }
    let sns = pending.lock().unwrap().clone();
    for label in ["a", "c", "b", "d"] {
        service.reject_export(async_id, sns[label], false, LogError::new(label));
    }
    assert_eq!(
        captured
            .lock()
            .unwrap()
            .iter()
            .filter(|m| m.name.as_ref() == "logger")
            .count(),
        2
    );
}

#[test]
fn lazy_sn_and_clock_skipped_when_all_exporters_suppress() {
    let clock_calls = Arc::new(AtomicUsize::new(0));
    let clock_clone = Arc::clone(&clock_calls);
    let service = LoggerService::with_clock(Arc::new(move || {
        clock_clone.fetch_add(1, Ordering::SeqCst);
        12345
    }));

    let initial_sn = service.sequence_number();
    service.logger("root").debug(vec!["suppressed".into()]);
    assert_eq!(service.sequence_number(), initial_sn);
    assert_eq!(clock_calls.load(Ordering::SeqCst), 0);

    service.logger("root").info(vec!["accepted".into()]);
    assert_eq!(service.sequence_number(), initial_sn + 1);
    assert_eq!(clock_calls.load(Ordering::SeqCst), 1);
}

#[test]
fn isolates_exporter_with_failing_config_and_deduplicates_failures() {
    let service = LoggerService::new();
    struct BrokenConfigExporter;
    impl Exporter for BrokenConfigExporter {
        fn config(&self) -> Result<ExporterConfig, LogError> {
            Err(LogError::new("broken levels"))
        }
        fn export(&self, _message: &Message) -> ExportOutcome {
            ExportOutcome::Delivered
        }
    }

    service.register_exporter(Arc::new(BrokenConfigExporter));
    let (cap, captured) = CaptureExporter::new(3);
    service.register_exporter(cap);

    service.logger("shared").debug(vec!["hello".into()]);
    service.logger("shared").debug(vec!["hello again".into()]);

    let msgs = captured.lock().unwrap();
    let reports: Vec<String> = msgs
        .iter()
        .filter(|m| m.name.as_ref() == "logger")
        .map(|m| m.args[0].to_display_string())
        .collect();
    assert_eq!(reports, vec!["Error: broken levels"]);
}

#[test]
fn hyphenate_and_postcard_round_trip() {
    assert_eq!(hyphenate("fooBar"), "foo-bar");
    assert_eq!(hyphenate("foo_bar"), "foo-bar");
    assert_eq!(hyphenate("foo:driver"), "foo:driver");

    let msg = Message {
        sn: 42,
        ts: 1700000000000,
        name: "cordis".into(),
        kind: LoggerType::Warn,
        level: LoggerLevel::Warn.as_u8(),
        args: vec!["hello".into(), 123i64.into()],
        fiber: Some("root".into()),
        bindings: Arc::new(BTreeMap::new()),
        trace_id: None,
        span_id: None,
        trace_flags: None,
    };
    let bytes = msg.to_postcard().unwrap();
    let decoded = Message::from_postcard(&bytes).unwrap();
    assert_eq!(decoded, msg);
}

#[test]
fn ansi_hashing_matches_shared_json_parity_fixture() {
    #[derive(serde::Deserialize)]
    struct FixtureCase {
        name: String,
        c16: u8,
        c256: u8,
        color1: String,
        color2: String,
        color0: String,
    }

    let raw = include_str!("fixtures/ansi_hashing_parity.json");
    let cases: Vec<FixtureCase> = serde_json::from_str(raw).unwrap();
    for case in cases {
        let c16 = Logger::code(&case.name, Some(1)).unwrap();
        let c256 = Logger::code(&case.name, Some(2)).unwrap();
        assert_eq!(c16, case.c16, "c16 mismatch for {:?}", case.name);
        assert_eq!(c256, case.c256, "c256 mismatch for {:?}", case.name);
        assert_eq!(
            Logger::color(Some(1), c16, &case.name, ";1"),
            case.color1,
            "color1 mismatch for {:?}",
            case.name
        );
        assert_eq!(
            Logger::color(Some(2), c256, &case.name, ";1"),
            case.color2,
            "color2 mismatch for {:?}",
            case.name
        );
        assert_eq!(
            Logger::color(Some(0), c16, &case.name, ";1"),
            case.color0,
            "color0 mismatch for {:?}",
            case.name
        );
    }
}

fn json_to_log_value(v: &serde_json::Value) -> LogValue {
    match v {
        serde_json::Value::Null => LogValue::Null,
        serde_json::Value::Bool(b) => LogValue::Bool(*b),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                LogValue::Int(i)
            } else {
                LogValue::Float(n.as_f64().unwrap_or(0.0))
            }
        }
        serde_json::Value::String(s) => LogValue::String(s.clone()),
        serde_json::Value::Array(arr) => {
            LogValue::Array(arr.iter().map(json_to_log_value).collect())
        }
        serde_json::Value::Object(map) => LogValue::Object(
            map.iter()
                .map(|(k, val)| (k.clone(), json_to_log_value(val)))
                .collect(),
        ),
    }
}

#[test]
fn child_logger_merges_bindings_without_mutating_parent() {
    let service = LoggerService::with_clock(Arc::new(|| 1_700_000_000_000));
    let (cap, captured) = CaptureExporter::new(3);
    service.register_exporter(cap);

    let parent = service.logger("http");
    let req_logger = parent.child([("reqId", LogValue::from("1"))]);
    let user_logger = req_logger.child([("user", LogValue::from("a"))]);

    parent.info(vec!["parent".into()]);
    req_logger.info(vec!["req".into()]);
    user_logger.info(vec!["user".into()]);

    let msgs = captured.lock().unwrap();
    assert_eq!(msgs.len(), 3);
    assert!(msgs[0].bindings.is_empty());
    assert_eq!(
        *msgs[1].bindings,
        BTreeMap::from([("reqId".into(), LogValue::from("1"))])
    );
    assert_eq!(
        *msgs[2].bindings,
        BTreeMap::from([
            ("reqId".into(), LogValue::from("1")),
            ("user".into(), LogValue::from("a")),
        ])
    );
}

#[test]
fn redaction_applies_before_buffer_json_and_postcard_encoding() {
    let service = LoggerService::with_clock(Arc::new(|| 1_700_000_000_123));
    service.set_redact(Some(RedactConfig::new([
        "req.headers.authorization",
        "*.password",
    ])));

    let mut headers = BTreeMap::new();
    headers.insert("authorization".into(), LogValue::from("Bearer top-secret"));
    headers.insert("host".into(), LogValue::from("api.example.com"));
    let mut req = BTreeMap::new();
    req.insert("headers".into(), LogValue::Object(headers));
    let mut payload = BTreeMap::new();
    payload.insert("req".into(), LogValue::Object(req));

    let mut creds = BTreeMap::new();
    creds.insert("password".into(), LogValue::from("hunter2"));
    creds.insert("username".into(), LogValue::from("alice"));

    let child = service
        .logger("auth")
        .child([("creds", LogValue::Object(creds))]);
    child.info(vec!["request %o".into(), LogValue::Object(payload)]);

    // Verify ring buffer never stores unredacted secrets
    let buffered = service.buffer_snapshot();
    assert_eq!(buffered.len(), 1);
    let msg = &buffered[0];
    let json_cfg = ExporterConfig::new().with_format(OutputFormat::Json);
    let EncodedRecord::Text(ndjson) = Logger::encode(&json_cfg, msg).unwrap() else {
        panic!("expected Text for Json format");
    };
    assert!(!ndjson.contains('\n'));
    assert!(!ndjson.contains("Bearer top-secret"));
    assert!(!ndjson.contains("hunter2"));

    let parsed: serde_json::Value = serde_json::from_str(&ndjson).unwrap();
    assert_eq!(parsed["ts"], 1_700_000_000_123u64);
    assert_eq!(parsed["level"], 2);
    assert_eq!(parsed["type"], "info");
    assert_eq!(parsed["name"], "auth");
    assert!(parsed["msg"].as_str().unwrap().contains("[Redacted]"));
    assert_eq!(parsed["bindings"]["creds"]["password"], "[Redacted]");
    assert_eq!(parsed["bindings"]["creds"]["username"], "alice");

    // Verify postcard binary round-trip preserves redacted message & bindings
    let postcard_cfg = ExporterConfig::new().with_format(OutputFormat::Postcard);
    let EncodedRecord::Binary(bytes) = Logger::encode(&postcard_cfg, msg).unwrap() else {
        panic!("expected Binary for Postcard format");
    };
    let decoded = Message::from_postcard(&bytes).unwrap();
    assert_eq!(decoded, *msg);
    assert_eq!(
        decoded.bindings.get("creds"),
        Some(&LogValue::Object(BTreeMap::from([
            ("password".into(), LogValue::from("[Redacted]")),
            ("username".into(), LogValue::from("alice")),
        ])))
    );
}

#[test]
fn exporter_meta_deserializes_string_and_numeric_levels_and_roundtrips_postcard() {
    let raw = r#"{
        "colors": 2,
        "format": "json",
        "levels": { "default": "debug", "http": "warn", "db": 0 },
        "redact": { "paths": ["req.headers.authorization"], "remove": true }
    }"#;
    let meta: ExporterMeta = serde_json::from_str(raw).unwrap();
    assert_eq!(meta.format, OutputFormat::Json);
    let levels = meta.levels.as_ref().unwrap();
    assert_eq!(levels.get("default"), Some(&3));
    assert_eq!(levels.get("http"), Some(&1));
    assert_eq!(levels.get("db"), Some(&0));
    assert!(meta.redact.as_ref().unwrap().remove);

    // Postcard binary round-trip of ExporterMeta
    let bytes = postcard::to_allocvec(&meta).unwrap();
    let decoded: ExporterMeta = postcard::from_bytes(&bytes).unwrap();
    assert_eq!(decoded, meta);
}

#[test]
fn structured_logging_matches_shared_conformance_fixture() {
    let raw = include_str!("fixtures/structured_logging_conformance.json");
    let fixture: serde_json::Value = serde_json::from_str(raw).unwrap();

    // 1. Redaction conformance
    for case in fixture["redaction"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let paths: Vec<String> = case["paths"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        let cfg = RedactConfig::new(paths)
            .with_censor(case["censor"].as_str().unwrap())
            .with_remove(case["remove"].as_bool().unwrap());
        let input = json_to_log_value(&case["input"]);
        let expected = json_to_log_value(&case["expected"]);
        let actual = redact_value(&input, &cfg);
        assert_eq!(actual, expected, "redaction mismatch for {name}");
    }

    // 2. Child bindings conformance
    for case in fixture["childBindings"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let service = LoggerService::new();
        let (cap, captured) = CaptureExporter::new(3);
        service.register_exporter(cap);

        let mut logger = service.logger("conformance");
        for step in case["steps"].as_array().unwrap() {
            let LogValue::Object(map) = json_to_log_value(step) else {
                panic!("step must be object");
            };
            logger = logger.child(map);
        }
        logger.info(vec!["hello".into()]);
        let msgs = captured.lock().unwrap();
        let LogValue::Object(expected) = json_to_log_value(&case["expected"]) else {
            panic!("expected must be object");
        };
        assert_eq!(*msgs[0].bindings, expected, "bindings mismatch for {name}");
    }

    // 3. Level parsing conformance
    for case in fixture["levelParsing"].as_array().unwrap() {
        let input = case["input"].as_str().unwrap();
        let expected = case["expected"].as_u64().map(|n| n as u8);
        assert_eq!(
            parse_log_level(input),
            expected,
            "level mismatch for {input:?}"
        );
    }

    // 4. Env precedence conformance
    for case in fixture["envPrecedence"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let cordis = case["cordisLogLevel"].as_str().map(ToString::to_string);
        let log = case["logLevel"].as_str().map(ToString::to_string);
        let expected = case["expected"].as_u64().map(|n| n as u8);
        let actual = resolve_env_log_level_from(|k| match k {
            "CORDIS_LOG_LEVEL" => cordis.clone(),
            "LOG_LEVEL" => log.clone(),
            _ => None,
        });
        assert_eq!(actual, expected, "env precedence mismatch for {name}");
    }
}

#[derive(Clone, Default)]
struct SharedWriter(Arc<Mutex<Vec<u8>>>);

impl SharedWriter {
    fn take_string(&self) -> String {
        let mut guard = self.0.lock().unwrap();
        let out = String::from_utf8(guard.clone()).unwrap();
        guard.clear();
        out
    }

    fn take_bytes(&self) -> Vec<u8> {
        let mut guard = self.0.lock().unwrap();
        std::mem::take(&mut *guard)
    }
}

impl Write for SharedWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn has_external_exporter_tracks_default_console_custom_and_clear_transitions() {
    let service = LoggerService::new();

    // Default ConsoleExporter is registered alongside BufferExporter.
    assert!(service.has_external_exporter());
    let console_id = service
        .console_exporter_id()
        .expect("default ConsoleExporter should be registered");

    // Removing the default ConsoleExporter leaves only BufferExporter.
    assert!(service.remove_exporter(console_id));
    assert!(!service.remove_exporter(console_id));
    assert_eq!(service.console_exporter_id(), None);
    assert!(!service.has_external_exporter());

    // BufferExporter still captures snapshots when ConsoleExporter is removed.
    service.logger("root").info(vec!["buffered only".into()]);
    let snap = service.buffer_snapshot();
    assert_eq!(snap.len(), 1);
    assert_eq!(snap[0].args[0].to_display_string(), "buffered only");

    // Registering and removing a custom exporter toggles has_external_exporter.
    let (cap, _captured) = CaptureExporter::new(3);
    let cap_id = service.register_exporter(cap);
    assert!(service.has_external_exporter());
    assert!(service.remove_exporter(cap_id));
    assert!(!service.has_external_exporter());

    // clear_exporters removes all exporters (including BufferExporter and ConsoleExporter).
    let service2 = LoggerService::new();
    assert!(service2.has_external_exporter());
    service2.clear_exporters();
    assert!(!service2.has_external_exporter());
    assert_eq!(service2.console_exporter_id(), None);
    service2.logger("root").info(vec!["dropped".into()]);
    assert!(service2.buffer_snapshot().is_empty());

    // Registering a new exporter after clear_exporters re-enables has_external_exporter.
    let (cap2, captured2) = CaptureExporter::new(3);
    service2.register_exporter(cap2);
    assert!(service2.has_external_exporter());
    service2.logger("root").info(vec!["after clear".into()]);
    assert_eq!(captured2.lock().unwrap().len(), 1);
}

#[test]
fn console_exporter_formats_pretty_json_and_postcard_with_custom_writer() {
    let service = LoggerService::with_clock(Arc::new(|| 1_700_000_000_555));
    let console_id = service.console_exporter_id().unwrap();
    assert!(service.remove_exporter(console_id));

    // Pretty mode (default) with debug level enabled and multiline output.
    let pretty_writer = SharedWriter::default();
    let pretty_exporter = Arc::new(ConsoleExporter::with_writer(
        ExporterConfig::new().with_default_level(LoggerLevel::Debug.as_u8()),
        pretty_writer.clone(),
    ));
    let pretty_id = service.register_exporter(pretty_exporter);

    let logger = service.logger("app");
    logger.info(vec!["hello %s %d".into(), "world".into(), 42i64.into()]);
    logger.warn(vec!["line1\nline2".into()]);
    logger.error(vec!["boom".into()]);
    logger.debug(vec!["trace".into()]);
    service.flush();

    let pretty_out = pretty_writer.take_string();
    assert_eq!(
        pretty_out,
        "[I] app hello world 42\n[W] app line1\n    line2\n[E] app boom\n[D] app trace\n"
    );
    assert!(service.remove_exporter(pretty_id));

    // Pretty mode with ANSI colors enabled.
    let color_writer = SharedWriter::default();
    let color_exporter = Arc::new(ConsoleExporter::with_writer(
        ExporterConfig::new().with_colors(Some(2)),
        color_writer.clone(),
    ));
    let color_id = service.register_exporter(color_exporter);
    logger.info(vec!["colored".into()]);
    service.flush();
    let code = Logger::code("app", Some(2)).unwrap();
    let expected_label = Logger::color(Some(2), code, "app", ";1");
    assert_eq!(
        color_writer.take_string(),
        format!("[I] {expected_label} colored\n")
    );
    assert!(service.remove_exporter(color_id));

    // JSON (NDJSON) mode.
    let json_writer = SharedWriter::default();
    let json_exporter = Arc::new(ConsoleExporter::with_writer(
        ExporterConfig::new().with_format(OutputFormat::Json),
        json_writer.clone(),
    ));
    let json_id = service.register_exporter(json_exporter);
    logger.info(vec!["structured %s".into(), "ok".into()]);
    service.flush();
    let json_line = json_writer.take_string();
    assert!(json_line.ends_with('\n'));
    let parsed: serde_json::Value = serde_json::from_str(json_line.trim_end()).unwrap();
    assert_eq!(parsed["ts"], 1_700_000_000_555u64);
    assert_eq!(parsed["level"], 2);
    assert_eq!(parsed["type"], "info");
    assert_eq!(parsed["name"], "app");
    assert_eq!(parsed["msg"], "structured ok");
    assert!(service.remove_exporter(json_id));

    // Postcard binary mode.
    let bin_writer = SharedWriter::default();
    let bin_exporter = Arc::new(ConsoleExporter::with_writer(
        ExporterConfig::new().with_format(OutputFormat::Postcard),
        bin_writer.clone(),
    ));
    service.register_exporter(bin_exporter);
    logger.warn(vec!["binary".into()]);
    service.flush();
    let bytes = bin_writer.take_bytes();
    let decoded = Message::from_postcard(&bytes).unwrap();
    assert_eq!(decoded.name.as_ref(), "app");
    assert_eq!(decoded.kind, LoggerType::Warn);
    assert_eq!(decoded.args, vec![LogValue::from("binary")]);
}

#[test]
fn console_exporter_redacts_secrets_and_renders_child_bindings() {
    let service = LoggerService::with_clock(Arc::new(|| 1_700_000_000_999));
    let console_id = service.console_exporter_id().unwrap();
    assert!(service.remove_exporter(console_id));

    // Service-wide redaction for auth headers, plus exporter-level redaction for api_key.
    service.set_redact(Some(RedactConfig::new(["req.authorization"])));

    let pretty_writer = SharedWriter::default();
    let pretty_exporter = Arc::new(ConsoleExporter::with_writer(
        ExporterConfig::new().with_redact(RedactConfig::new(["*.api_key"])),
        pretty_writer.clone(),
    ));
    service.register_exporter(pretty_exporter);

    let json_writer = SharedWriter::default();
    let json_exporter = Arc::new(ConsoleExporter::with_writer(
        ExporterConfig::new()
            .with_format(OutputFormat::Json)
            .with_redact(RedactConfig::new(["*.api_key"])),
        json_writer.clone(),
    ));
    service.register_exporter(json_exporter);

    let mut req = BTreeMap::new();
    req.insert("authorization".into(), LogValue::from("Bearer secret-jwt"));
    req.insert("method".into(), LogValue::from("POST"));
    let mut payload = BTreeMap::new();
    payload.insert("req".into(), LogValue::Object(req));

    let mut ctx_binding = BTreeMap::new();
    ctx_binding.insert("api_key".into(), LogValue::from("sk-live-123"));
    ctx_binding.insert("tenant".into(), LogValue::from("acme"));

    let child = service
        .logger("http")
        .child([("reqId", LogValue::from("req-7"))])
        .child([("auth", LogValue::Object(ctx_binding))]);

    child.info(vec!["handled %o".into(), LogValue::Object(payload)]);
    service.flush();

    let pretty_out = pretty_writer.take_string();
    assert!(!pretty_out.contains("Bearer secret-jwt"));
    assert!(!pretty_out.contains("sk-live-123"));
    assert!(pretty_out.starts_with("[I] http handled "));
    assert!(pretty_out.contains("\"authorization\":\"[Redacted]\""));
    assert!(pretty_out.contains("\"api_key\":\"[Redacted]\""));
    assert!(pretty_out.contains("\"reqId\":\"req-7\""));
    assert!(pretty_out.contains("\"tenant\":\"acme\""));

    let json_out = json_writer.take_string();
    assert!(!json_out.contains("Bearer secret-jwt"));
    assert!(!json_out.contains("sk-live-123"));
    let parsed: serde_json::Value = serde_json::from_str(json_out.trim_end()).unwrap();
    assert_eq!(parsed["bindings"]["reqId"], "req-7");
    assert_eq!(parsed["bindings"]["auth"]["api_key"], "[Redacted]");
    assert_eq!(parsed["bindings"]["auth"]["tenant"], "acme");
}

#[test]
fn console_exporter_reports_writer_errors_with_failure_suppression() {
    struct FailingWriter;
    impl Write for FailingWriter {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::other("disk full"))
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let service = LoggerService::new();
    let console_id = service.console_exporter_id().unwrap();
    assert!(service.remove_exporter(console_id));

    service.register_exporter(Arc::new(ConsoleExporter::with_writer(
        ExporterConfig::new(),
        FailingWriter,
    )));
    let (cap, captured) = CaptureExporter::new(3);
    service.register_exporter(cap);

    let logger = service.logger("root");
    logger.info(vec!["first".into()]);
    logger.info(vec!["second".into()]);
    service.flush();

    let reports: Vec<String> = captured
        .lock()
        .unwrap()
        .iter()
        .filter(|m| m.name.as_ref() == "logger")
        .map(|m| m.args[0].to_display_string())
        .collect();
    assert_eq!(reports, vec!["Error: disk full"]);
}

#[test]
fn clear_exporters_preserves_lazy_sn_and_clock_skip() {
    let clock_calls = Arc::new(AtomicUsize::new(0));
    let clock_clone = Arc::clone(&clock_calls);
    let service = LoggerService::with_clock(Arc::new(move || {
        clock_clone.fetch_add(1, Ordering::SeqCst);
        999
    }));
    service.clear_exporters();

    service.logger("root").info(vec!["no exporters".into()]);
    assert_eq!(service.sequence_number(), 0);
    assert_eq!(clock_calls.load(Ordering::SeqCst), 0);
    assert!(!service.has_external_exporter());
}

#[test]
fn console_exporter_detects_color_depth_from_tty_and_env() {
    let empty = |_: &str| None;
    assert_eq!(detect_color_depth_from(false, empty), 0);
    assert_eq!(detect_color_depth_from(true, empty), 1);

    // NO_COLOR disables colors on TTY.
    let no_color = |k: &str| (k == "NO_COLOR").then(|| "1".to_string());
    assert_eq!(detect_color_depth_from(true, no_color), 0);

    // Empty NO_COLOR does not disable colors.
    let empty_no_color = |k: &str| (k == "NO_COLOR").then(String::new);
    assert_eq!(detect_color_depth_from(true, empty_no_color), 1);

    // FORCE_COLOR overrides NO_COLOR and non-TTY.
    let force_2 = |k: &str| match k {
        "FORCE_COLOR" => Some("2".to_string()),
        "NO_COLOR" => Some("1".to_string()),
        _ => None,
    };
    assert_eq!(detect_color_depth_from(false, force_2), 2);

    let force_3 = |k: &str| (k == "FORCE_COLOR").then(|| "3".to_string());
    assert_eq!(detect_color_depth_from(false, force_3), 3);

    let force_0 = |k: &str| (k == "FORCE_COLOR").then(|| "0".to_string());
    assert_eq!(detect_color_depth_from(true, force_0), 0);

    let force_false = |k: &str| (k == "FORCE_COLOR").then(|| "false".to_string());
    assert_eq!(detect_color_depth_from(true, force_false), 0);

    let force_true = |k: &str| (k == "FORCE_COLOR").then(|| "true".to_string());
    assert_eq!(detect_color_depth_from(false, force_true), 1);

    // TERM=dumb disables colors on TTY.
    let dumb = |k: &str| (k == "TERM").then(|| "dumb".to_string());
    assert_eq!(detect_color_depth_from(true, dumb), 0);

    // COLORTERM=truecolor => depth 3; TERM=xterm-256color => depth 2.
    let truecolor = |k: &str| (k == "COLORTERM").then(|| "truecolor".to_string());
    assert_eq!(detect_color_depth_from(true, truecolor), 3);

    let term_256 = |k: &str| (k == "TERM").then(|| "xterm-256color".to_string());
    assert_eq!(detect_color_depth_from(true, term_256), 2);
}

#[test]
fn console_exporter_renders_label_style_show_time_show_diff_and_multiline_indent() {
    // 2023-11-14T22:13:20.000Z = 1_700_000_000_000 ms
    assert_eq!(
        format_timestamp_template(DEFAULT_SHOW_TIME, 1_700_000_000_000),
        "2023-11-14 22:13:20 "
    );
    assert_eq!(format_duration_ms(42), "42ms");
    assert_eq!(format_duration_ms(2_000), "2s");
    assert_eq!(format_duration_ms(120_000), "2m");
    assert_eq!(format_duration_ms(7_200_000), "2h");

    // Left-aligned padded label with margin=2, show_time, and multiline indentation.
    let writer = SharedWriter::default();
    let exporter = ConsoleExporter::with_writer(ExporterConfig::new(), writer.clone())
        .with_label(
            LabelStyle::new()
                .with_width(8)
                .with_margin(2)
                .with_align(LabelAlign::Left),
        )
        .with_show_time(DEFAULT_SHOW_TIME)
        .with_show_diff(true)
        .with_initial_timestamp(1_699_999_999_750);

    let msg = Message {
        sn: 1,
        ts: 1_700_000_000_000,
        name: Arc::from("app"),
        kind: LoggerType::Info,
        level: LoggerLevel::Info.as_u8(),
        args: vec!["line1\nline2".into()],
        fiber: None,
        bindings: Arc::new(BTreeMap::new()),
        trace_id: None,
        span_id: None,
        trace_flags: None,
    };
    let rendered = exporter.render(&msg);
    // indent = 3 ("[I]") + 2 (margin) + 20 ("2023-11-14 22:13:20 ") = 25 spaces
    let expected_indent = " ".repeat(25);
    assert_eq!(
        rendered,
        format!("2023-11-14 22:13:20 [I]  app       line1\n{expected_indent}line2 +250ms")
    );

    // Right-aligned padded label with colors enabled and multiline indentation.
    let right_exporter = ConsoleExporter::with_writer(
        ExporterConfig::new().with_colors(Some(2)),
        SharedWriter::default(),
    )
    .with_label(
        LabelStyle::new()
            .with_width(6)
            .with_margin(1)
            .with_align(LabelAlign::Right),
    );
    let code = Logger::code("api", Some(2)).unwrap();
    let colored_label = Logger::color(Some(2), code, "api", ";1");
    let right_msg = Message {
        sn: 2,
        ts: 1_700_000_001_000,
        name: Arc::from("api"),
        kind: LoggerType::Warn,
        level: LoggerLevel::Warn.as_u8(),
        args: vec!["first\nsecond".into()],
        fiber: None,
        bindings: Arc::new(BTreeMap::new()),
        trace_id: None,
        span_id: None,
        trace_flags: None,
    };
    // indent = 3 + 1 + 6 + 1 = 11 spaces
    let right_indent = " ".repeat(11);
    assert_eq!(
        right_exporter.render(&right_msg),
        format!("   {colored_label} [W] first\n{right_indent}second")
    );
}

#[test]
fn console_exporter_routes_error_and_warn_to_stderr_and_info_debug_to_stdout() {
    let service = LoggerService::with_clock(Arc::new(|| 1_700_000_000_000));
    let console_id = service.console_exporter_id().unwrap();
    assert!(service.remove_exporter(console_id));

    let stdout_buf = SharedWriter::default();
    let stderr_buf = SharedWriter::default();
    service.register_exporter(Arc::new(ConsoleExporter::with_writers(
        ExporterConfig::new().with_default_level(LoggerLevel::Debug.as_u8()),
        stdout_buf.clone(),
        stderr_buf.clone(),
    )));

    let logger = service.logger("srv");
    logger.debug(vec!["dbg".into()]);
    logger.info(vec!["inf".into()]);
    logger.warn(vec!["wrn".into()]);
    logger.error(vec!["err".into()]);
    service.flush();

    assert_eq!(stdout_buf.take_string(), "[D] srv dbg\n[I] srv inf\n");
    assert_eq!(stderr_buf.take_string(), "[W] srv wrn\n[E] srv err\n");
}

#[test]
fn console_exporter_swallows_broken_pipe_epipe_gracefully() {
    struct BrokenPipeWriter;
    impl Write for BrokenPipeWriter {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe"))
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let exporter = ConsoleExporter::with_writer(ExporterConfig::new(), BrokenPipeWriter);
    let msg = Message {
        sn: 1,
        ts: 1_700_000_000_000,
        name: Arc::from("pipe"),
        kind: LoggerType::Info,
        level: LoggerLevel::Info.as_u8(),
        args: vec!["hello".into()],
        fiber: None,
        bindings: Arc::new(BTreeMap::new()),
        trace_id: None,
        span_id: None,
        trace_flags: None,
    };
    assert_eq!(exporter.export(&msg), ExportOutcome::Delivered);

    let bin_exporter = ConsoleExporter::with_writer(
        ExporterConfig::new().with_format(OutputFormat::Postcard),
        BrokenPipeWriter,
    );
    assert_eq!(bin_exporter.export(&msg), ExportOutcome::Delivered);
}

#[test]
fn cached_env_log_level_and_refresh_update_atomic_fast_path() {
    assert_eq!(LoggerLevel::parse("  ERROR "), Some(LoggerLevel::Error));
    assert_eq!(LoggerLevel::parse("WaRn"), Some(LoggerLevel::Warn));
    assert_eq!(LoggerLevel::parse("InFo"), Some(LoggerLevel::Info));
    assert_eq!(LoggerLevel::parse("debug"), Some(LoggerLevel::Debug));
    assert_eq!(LoggerLevel::parse("trace"), None);

    let clock_calls = Arc::new(AtomicUsize::new(0));
    let clock_clone = Arc::clone(&clock_calls);
    let service = LoggerService::with_clock(Arc::new(move || {
        clock_clone.fetch_add(1, Ordering::SeqCst);
        1_700_000_000_000
    }));
    let console_id = service.console_exporter_id().unwrap();
    assert!(service.remove_exporter(console_id));

    let writer = SharedWriter::default();
    service.register_exporter(Arc::new(ConsoleExporter::with_writer(
        ExporterConfig::new(),
        writer.clone(),
    )));

    // Start from deterministic unset env level (default Info = 2).
    assert_eq!(service.refresh_env_log_level_from(|_| None), None);
    let logger = service.logger("env");
    logger.debug(vec!["filtered-1".into()]);
    assert_eq!(service.sequence_number(), 0);
    assert_eq!(clock_calls.load(Ordering::SeqCst), 0);
    assert!(writer.take_string().is_empty());

    // Refresh to debug via CORDIS_LOG_LEVEL.
    assert_eq!(
        service.refresh_env_log_level_from(|k| (k == "CORDIS_LOG_LEVEL").then(|| "DEBUG".into())),
        Some(LoggerLevel::Debug.as_u8())
    );
    logger.debug(vec!["accepted-debug".into()]);
    service.flush();
    assert_eq!(service.sequence_number(), 1);
    assert_eq!(clock_calls.load(Ordering::SeqCst), 1);
    assert_eq!(writer.take_string(), "[D] env accepted-debug\n");

    // Refresh to error via LOG_LEVEL fallback.
    assert_eq!(
        service.refresh_env_log_level_from(|k| (k == "LOG_LEVEL").then(|| "Error".into())),
        Some(LoggerLevel::Error.as_u8())
    );
    logger.info(vec!["filtered-info".into()]);
    logger.warn(vec!["filtered-warn".into()]);
    service.flush();
    assert_eq!(service.sequence_number(), 1);
    assert_eq!(clock_calls.load(Ordering::SeqCst), 1);
    assert!(writer.take_string().is_empty());

    logger.error(vec!["accepted-error".into()]);
    service.flush();
    assert_eq!(service.sequence_number(), 2);
    assert_eq!(clock_calls.load(Ordering::SeqCst), 2);
    assert_eq!(writer.take_string(), "[E] env accepted-error\n");

    // Refresh back to unset (Info default) and verify live refresh_env_log_level compiles/runs.
    assert_eq!(service.refresh_env_log_level_from(|_| None), None);
    logger.info(vec!["accepted-info".into()]);
    service.flush();
    assert_eq!(service.sequence_number(), 3);
    assert_eq!(writer.take_string(), "[I] env accepted-info\n");

    let _ = service.refresh_env_log_level();
}

#[test]
fn atomic_fast_path_preserves_broken_config_exporter_and_logger_level_override() {
    let clock_calls = Arc::new(AtomicUsize::new(0));
    let clock_clone = Arc::clone(&clock_calls);
    let service = LoggerService::with_clock(Arc::new(move || {
        clock_clone.fetch_add(1, Ordering::SeqCst);
        1_700_000_000_100
    }));
    let console_id = service.console_exporter_id().unwrap();
    assert!(service.remove_exporter(console_id));
    service.refresh_env_log_level_from(|_| None);

    let writer = SharedWriter::default();
    service.register_exporter(Arc::new(ConsoleExporter::with_writer(
        ExporterConfig::new(),
        writer.clone(),
    )));

    // Per-logger debug override must bypass the default Info fast path.
    let verbose = service.logger_with_options("verbose", Some(LoggerLevel::Debug.as_u8()), None);
    verbose.debug(vec!["override-debug".into()]);
    service.flush();
    assert_eq!(service.sequence_number(), 1);
    assert_eq!(clock_calls.load(Ordering::SeqCst), 1);
    assert_eq!(writer.take_string(), "[D] verbose override-debug\n");

    // Default logger debug is skipped on the atomic fast path.
    let root = service.logger("root");
    root.debug(vec!["skipped-debug".into()]);
    assert_eq!(service.sequence_number(), 1);
    assert_eq!(clock_calls.load(Ordering::SeqCst), 1);

    // Registering a custom BrokenConfigExporter (no shared_config override) marks service dynamic.
    struct BrokenConfigExporter;
    impl Exporter for BrokenConfigExporter {
        fn config(&self) -> Result<ExporterConfig, LogError> {
            Err(LogError::new("broken dynamic config"))
        }
        fn export(&self, _message: &Message) -> ExportOutcome {
            ExportOutcome::Delivered
        }
    }
    let broken_id = service.register_exporter(Arc::new(BrokenConfigExporter));
    root.debug(vec!["triggers-broken-config".into()]);
    root.debug(vec!["deduped-broken-config".into()]);
    service.flush();
    assert_eq!(
        writer.take_string(),
        "[E] logger Error: broken dynamic config\n"
    );

    // Removing BrokenConfigExporter restores the atomic fast path.
    assert!(service.remove_exporter(broken_id));
    let sn_before = service.sequence_number();
    let clock_before = clock_calls.load(Ordering::SeqCst);
    root.debug(vec!["fast-path-restored".into()]);
    assert_eq!(service.sequence_number(), sn_before);
    assert_eq!(clock_calls.load(Ordering::SeqCst), clock_before);
    assert!(writer.take_string().is_empty());
}

#[test]
fn console_exporter_single_pass_redaction_and_pre_redacted_dispatch() {
    let mut secret_obj = BTreeMap::new();
    secret_obj.insert("token".to_string(), LogValue::from("super-secret"));
    secret_obj.insert("public".to_string(), LogValue::from("ok"));
    let raw_msg = Message {
        sn: 1,
        ts: 1_700_000_000_200,
        name: Arc::from("auth"),
        kind: LoggerType::Info,
        level: LoggerLevel::Info.as_u8(),
        args: vec!["payload %o".into(), LogValue::Object(secret_obj.clone())],
        fiber: None,
        bindings: Arc::new(BTreeMap::from([(
            "token".to_string(),
            LogValue::from("binding-secret"),
        )])),
        trace_id: None,
        span_id: None,
        trace_flags: None,
    };

    // Direct render() and export() apply pre-compiled redaction once.
    let writer = SharedWriter::default();
    let mut cfg = ExporterConfig::new().with_format(OutputFormat::Json);
    cfg.meta.redact = Some(RedactConfig::new(["token"]));
    let exporter = ConsoleExporter::with_writer(cfg, writer.clone());

    let rendered = exporter.render(&raw_msg);
    assert!(!rendered.contains("super-secret"));
    assert!(!rendered.contains("binding-secret"));
    assert!(rendered.contains("[Redacted]"));

    assert_eq!(exporter.export(&raw_msg), ExportOutcome::Delivered);
    exporter.flush();
    let exported = writer.take_string();
    assert!(!exported.contains("super-secret"));
    assert!(!exported.contains("binding-secret"));
    assert!(exported.contains("[Redacted]"));

    // export_pre_redacted() skips duplicate redaction when called directly.
    assert_eq!(
        exporter.export_pre_redacted(&raw_msg),
        ExportOutcome::Delivered
    );
    exporter.flush();
    let pre_redacted_out = writer.take_string();
    assert!(pre_redacted_out.contains("super-secret"));
    assert!(pre_redacted_out.contains("binding-secret"));

    // Dispatch through LoggerService calls export_pre_redacted() after redacting once.
    struct TrackPreRedactedExporter {
        export_calls: Arc<AtomicUsize>,
        pre_redacted_calls: Arc<AtomicUsize>,
    }
    impl Exporter for TrackPreRedactedExporter {
        fn config(&self) -> Result<ExporterConfig, LogError> {
            Ok(ExporterConfig::new().with_redact(RedactConfig::new(["token"])))
        }
        fn export(&self, _message: &Message) -> ExportOutcome {
            self.export_calls.fetch_add(1, Ordering::SeqCst);
            ExportOutcome::Delivered
        }
        fn export_pre_redacted(&self, message: &Message) -> ExportOutcome {
            self.pre_redacted_calls.fetch_add(1, Ordering::SeqCst);
            assert_eq!(
                message.bindings.get("token"),
                Some(&LogValue::from("[Redacted]"))
            );
            ExportOutcome::Delivered
        }
    }

    let service = LoggerService::with_clock(Arc::new(|| 1_700_000_000_200));
    let console_id = service.console_exporter_id().unwrap();
    assert!(service.remove_exporter(console_id));

    let dispatch_writer = SharedWriter::default();
    service.register_exporter(Arc::new(ConsoleExporter::with_writer(
        ExporterConfig::new().with_redact(RedactConfig::new(["token"])),
        dispatch_writer.clone(),
    )));
    let export_calls = Arc::new(AtomicUsize::new(0));
    let pre_redacted_calls = Arc::new(AtomicUsize::new(0));
    service.register_exporter(Arc::new(TrackPreRedactedExporter {
        export_calls: Arc::clone(&export_calls),
        pre_redacted_calls: Arc::clone(&pre_redacted_calls),
    }));

    service
        .logger("auth")
        .child([("token", LogValue::from("binding-secret"))])
        .info(vec!["payload %o".into(), LogValue::Object(secret_obj)]);
    service.flush();

    assert_eq!(export_calls.load(Ordering::SeqCst), 0);
    assert_eq!(pre_redacted_calls.load(Ordering::SeqCst), 1);
    let dispatched = dispatch_writer.take_string();
    assert!(!dispatched.contains("super-secret"));
    assert!(!dispatched.contains("binding-secret"));
    assert!(dispatched.contains("[Redacted]"));
}

#[test]
fn concurrent_multithreaded_dispatch_preserves_sequence_buffer_and_redaction() {
    let service = LoggerService::with_clock(Arc::new(|| 1_700_000_000_300));
    let console_id = service.console_exporter_id().unwrap();
    assert!(service.remove_exporter(console_id));
    service.refresh_env_log_level_from(|_| None);
    service.set_buffer_size(2_000);
    service.set_redact(Some(RedactConfig::new(["secret"])));

    let writer = SharedWriter::default();
    service.register_exporter(Arc::new(ConsoleExporter::with_writer(
        ExporterConfig::new().with_redact(RedactConfig::new(["api_key"])),
        writer.clone(),
    )));

    let threads = 4;
    let per_thread = 250;
    let mut handles = Vec::with_capacity(threads);
    for t in 0..threads {
        let svc = service.clone();
        handles.push(std::thread::spawn(move || {
            let logger = svc.logger(format!("worker-{t}")).child([
                ("secret", LogValue::from("s3cr3t")),
                ("api_key", LogValue::from("k3y")),
            ]);
            for i in 0..per_thread {
                logger.debug(vec!["filtered".into()]);
                logger.info(vec!["msg %d".into(), (i as i64).into()]);
            }
        }));
    }
    for handle in handles {
        handle.join().unwrap();
    }
    service.flush();

    let expected_total = (threads * per_thread) as u64;
    assert_eq!(service.sequence_number(), expected_total);

    let snap = service.buffer_snapshot();
    assert_eq!(snap.len(), expected_total as usize);
    let mut sns: Vec<u64> = snap.iter().map(|m| m.sn).collect();
    sns.sort_unstable();
    let expected_sns: Vec<u64> = (1..=expected_total).collect();
    assert_eq!(sns, expected_sns);
    for msg in &snap {
        assert_eq!(
            msg.bindings.get("secret"),
            Some(&LogValue::from("[Redacted]"))
        );
    }

    let out = writer.take_string();
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), expected_total as usize);
    assert!(!out.contains("s3cr3t"));
    assert!(!out.contains("k3y"));
}

#[test]
fn redacts_tagged_non_plain_objects_across_json_postcard_format_and_buffer() {
    const MARKER: &str = "INERT_CLASS_TOKEN_MARKER_001";
    const BINDING_MARKER: &str = "INERT_BINDING_TOKEN_MARKER_002";

    let auth_ctx = LogValue::tagged_object(
        "AuthContext",
        [
            ("user", LogValue::from("alice")),
            ("token", LogValue::from(MARKER)),
        ],
    );
    let payload = LogValue::object([("auth", auth_ctx.clone())]);
    let redact = RedactConfig::new(["auth.token", "**.token"]);

    // 1. redact_value returns a plain redacted Object copy without mutating the original input.
    let redacted = redact_value(&payload, &redact);
    assert_eq!(
        redacted,
        LogValue::object([(
            "auth",
            LogValue::object([
                ("user", LogValue::from("alice")),
                ("token", LogValue::from("[Redacted]")),
            ]),
        )])
    );
    assert_eq!(
        payload,
        LogValue::object([(
            "auth",
            LogValue::tagged_object(
                "AuthContext",
                [
                    ("user", LogValue::from("alice")),
                    ("token", LogValue::from(MARKER)),
                ],
            ),
        )])
    );

    // 2. sanitize_for_json redacts nested TaggedObject fields with zero plaintext marker leak.
    let sanitized = sanitize_for_json(
        &payload,
        &SanitizeOptions::new().with_redact(redact.clone()),
    );
    let sanitized_json = sanitized.stringify().unwrap();
    assert!(!sanitized_json.contains(MARKER));
    let parsed_sanitized: serde_json::Value = serde_json::from_str(&sanitized_json).unwrap();
    assert_eq!(parsed_sanitized["auth"]["user"], "alice");
    assert_eq!(parsed_sanitized["auth"]["token"], "[Redacted]");

    // 3. encode_message_postcard redacts TaggedObject fields with zero plaintext bytes.
    let msg = Message {
        sn: 1,
        ts: 1_700_000_000_000,
        name: Arc::from("auth"),
        kind: LoggerType::Info,
        level: LoggerLevel::Info.as_u8(),
        args: vec!["login".into(), payload.clone()],
        fiber: None,
        bindings: Arc::new(BTreeMap::from([(
            "session".to_string(),
            LogValue::tagged_object(
                "SessionContext",
                [
                    ("id", LogValue::from("sess-1")),
                    ("token", LogValue::from(BINDING_MARKER)),
                ],
            ),
        )])),
        trace_id: None,
        span_id: None,
        trace_flags: None,
    };
    let postcard_bytes =
        encode_message_postcard(&msg, &SanitizeOptions::new().with_redact(redact.clone())).unwrap();
    let raw_text = String::from_utf8_lossy(&postcard_bytes);
    assert!(!raw_text.contains(MARKER));
    assert!(!raw_text.contains(BINDING_MARKER));
    assert!(raw_text.contains("[Redacted]"));
    let decoded = Message::from_postcard(&postcard_bytes).unwrap();
    assert_eq!(
        decoded.args[1],
        LogValue::object([(
            "auth",
            LogValue::object([
                ("user", LogValue::from("alice")),
                ("token", LogValue::from("[Redacted]")),
            ]),
        )])
    );

    // 4. Logger::format, Logger::format_json, and Logger::encode all redact TaggedObject.
    let cfg = ExporterConfig::new().with_redact(redact.clone());
    let formatted = Logger::format(&cfg, &msg);
    assert!(!formatted.contains(MARKER));
    assert!(formatted.contains("\"token\":\"[Redacted]\""));
    assert!(formatted.contains("\"user\":\"alice\""));

    let json_line = Logger::format_json(&cfg, &msg);
    assert!(!json_line.contains(MARKER));
    assert!(!json_line.contains(BINDING_MARKER));
    let parsed_json: serde_json::Value = serde_json::from_str(&json_line).unwrap();
    assert!(parsed_json["msg"].as_str().unwrap().contains("[Redacted]"));
    assert_eq!(parsed_json["bindings"]["session"]["token"], "[Redacted]");
    assert_eq!(parsed_json["bindings"]["session"]["id"], "sess-1");

    let EncodedRecord::Binary(encoded_bin) =
        Logger::encode(&cfg.clone().with_format(OutputFormat::Postcard), &msg).unwrap()
    else {
        panic!("expected Binary for Postcard format");
    };
    assert!(!String::from_utf8_lossy(&encoded_bin).contains(MARKER));
    assert!(!String::from_utf8_lossy(&encoded_bin).contains(BINDING_MARKER));

    // 5. LoggerService::set_redact + ConsoleExporter + ring buffer never store or emit plaintext.
    let service = LoggerService::with_clock(Arc::new(|| 1_700_000_000_000));
    let console_id = service.console_exporter_id().unwrap();
    assert!(service.remove_exporter(console_id));
    service.set_redact(Some(redact.clone()));

    let writer = SharedWriter::default();
    service.register_exporter(Arc::new(ConsoleExporter::with_writer(
        ExporterConfig::new(),
        writer.clone(),
    )));

    service
        .logger("auth")
        .child([("auth", auth_ctx)])
        .info(vec!["login".into(), payload]);
    service.flush();

    let console_out = writer.take_string();
    assert!(!console_out.contains(MARKER));
    assert!(console_out.contains("[Redacted]"));

    let buffered = service.buffer_snapshot();
    assert_eq!(buffered.len(), 1);
    let buf_bytes = buffered[0].to_postcard().unwrap();
    assert!(!String::from_utf8_lossy(&buf_bytes).contains(MARKER));
}

#[test]
fn preserves_unmatched_tagged_objects_and_supports_nested_arrays_and_remove() {
    let unmatched = LogValue::tagged_object(
        "PublicContext",
        [
            ("user", LogValue::from("bob")),
            ("role", LogValue::from("viewer")),
        ],
    );
    let redact = RedactConfig::new(["auth.token", "**.secret"]);
    // Fast path: untouched TaggedObject preserves its tag and fields.
    assert_eq!(redact_value(&unmatched, &redact), unmatched);

    let nested = LogValue::object([(
        "items",
        LogValue::Array(vec![
            LogValue::tagged_object(
                "Cred",
                [
                    ("name", LogValue::from("primary")),
                    ("secret", LogValue::from("SECRET_ARR_1")),
                ],
            ),
            LogValue::tagged_object(
                "Cred",
                [
                    ("name", LogValue::from("backup")),
                    ("secret", LogValue::from("SECRET_ARR_2")),
                ],
            ),
        ]),
    )]);
    let removed = redact_value(&nested, &RedactConfig::new(["**.secret"]).with_remove(true));
    assert_eq!(
        removed,
        LogValue::object([(
            "items",
            LogValue::Array(vec![
                LogValue::object([("name", LogValue::from("primary"))]),
                LogValue::object([("name", LogValue::from("backup"))]),
            ]),
        )])
    );
}

#[test]
fn redacts_error_chains_and_own_properties_without_mutating_inputs() {
    let cause_err = LogError::new("inner db auth failed").with_property(
        "auth",
        LogValue::tagged_object(
            "DbAuth",
            [
                ("user", LogValue::from("dbadmin")),
                ("token", LogValue::from("CANARY_CAUSE_TOKEN")),
            ],
        ),
    );
    let outer_err = LogError::new("request failed")
        .with_stack("Error: request failed\n    at handler")
        .with_cause(cause_err)
        .with_property("token", LogValue::from("CANARY_OUTER_TOKEN"))
        .with_property("code", LogValue::from("E_AUTH"));

    let input = LogValue::Error(outer_err.clone());
    let redact = RedactConfig::new(["**.token", "cause.auth.token"]);

    let redacted = redact_value(&input, &redact);
    let sanitized = sanitize_for_json(&input, &SanitizeOptions::new().with_redact(redact.clone()));
    let sanitized_json = sanitized.stringify().unwrap();
    assert!(!sanitized_json.contains("CANARY_CAUSE_TOKEN"));
    assert!(!sanitized_json.contains("CANARY_OUTER_TOKEN"));

    let parsed: serde_json::Value = serde_json::from_str(&sanitized_json).unwrap();
    assert_eq!(parsed["name"], "Error");
    assert_eq!(parsed["message"], "request failed");
    assert_eq!(parsed["code"], "E_AUTH");
    assert_eq!(parsed["token"], "[Redacted]");
    assert_eq!(parsed["cause"]["auth"]["token"], "[Redacted]");
    assert_eq!(parsed["cause"]["auth"]["user"], "dbadmin");

    // Original error remains completely unmutated.
    assert_eq!(
        outer_err.properties.get("token"),
        Some(&LogValue::from("CANARY_OUTER_TOKEN"))
    );

    // Direct match on `cause` with remove: true omits cause from redacted output & service expansion.
    let removed_cause = sanitize_for_json(
        &input,
        &SanitizeOptions::new().with_redact(RedactConfig::new(["cause"]).with_remove(true)),
    );
    let removed_json = removed_cause.stringify().unwrap();
    assert!(!removed_json.contains("inner db auth failed"));
    assert!(!removed_json.contains("CANARY_CAUSE_TOKEN"));

    // Broad single-segment wildcard `*` redacts chain keys and own properties but preserves name/message/stack.
    let wildcard_sanitized = sanitize_for_json(
        &input,
        &SanitizeOptions::new().with_redact(RedactConfig::new(["*"])),
    );
    let wc_json: serde_json::Value =
        serde_json::from_str(&wildcard_sanitized.stringify().unwrap()).unwrap();
    assert_eq!(wc_json["name"], "Error");
    assert_eq!(wc_json["message"], "request failed");
    assert!(wc_json["stack"].as_str().unwrap().contains("at handler"));
    assert_eq!(wc_json["cause"], "[Redacted]");
    assert_eq!(wc_json["token"], "[Redacted]");

    // AggregateError & SuppressedError chains with own properties.
    let agg = LogValue::Error(LogError::aggregate(
        vec![LogError::new("member").with_property("token", LogValue::from("CANARY_AGG_TOKEN"))],
        "batch failed",
    ));
    let agg_json = sanitize_for_json(&agg, &SanitizeOptions::new().with_redact(redact.clone()))
        .stringify()
        .unwrap();
    assert!(!agg_json.contains("CANARY_AGG_TOKEN"));
    assert!(agg_json.contains("[Redacted]"));

    let sup = LogValue::Error(LogError::suppressed(
        LogError::new("primary").with_property("token", LogValue::from("CANARY_PRI_TOKEN")),
        LogError::new("suppressed").with_property("token", LogValue::from("CANARY_SUP_TOKEN")),
        "suppressed failure",
    ));
    let sup_json = sanitize_for_json(&sup, &SanitizeOptions::new().with_redact(redact.clone()))
        .stringify()
        .unwrap();
    assert!(!sup_json.contains("CANARY_PRI_TOKEN"));
    assert!(!sup_json.contains("CANARY_SUP_TOKEN"));
    assert!(sup_json.contains("[Redacted]"));

    // LoggerService single-Error dispatch redacts `cause` BEFORE expand_error.
    let service = LoggerService::with_clock(Arc::new(|| 1_700_000_000_000));
    let console_id = service.console_exporter_id().unwrap();
    assert!(service.remove_exporter(console_id));
    service.set_redact(Some(RedactConfig::new(["cause"])));
    let writer = SharedWriter::default();
    service.register_exporter(Arc::new(ConsoleExporter::with_writer(
        ExporterConfig::new(),
        writer.clone(),
    )));

    service.logger("err").error(vec![LogValue::Error(
        LogError::new("outer failure").with_cause(LogError::new("CANARY_EXPANDED_CAUSE_SECRET")),
    )]);
    service.flush();
    let console_out = writer.take_string();
    assert!(console_out.contains("outer failure"));
    assert!(!console_out.contains("CANARY_EXPANDED_CAUSE_SECRET"));
    let buffered = service.buffer_snapshot();
    assert_eq!(buffered.len(), 1);
    assert!(
        !String::from_utf8_lossy(&buffered[0].to_postcard().unwrap())
            .contains("CANARY_EXPANDED_CAUSE_SECRET")
    );

    // Postcard redaction of Error chains.
    let err_msg = Message {
        sn: 2,
        ts: 1_700_000_000_000,
        name: Arc::from("svc"),
        kind: LoggerType::Error,
        level: LoggerLevel::Error.as_u8(),
        args: vec![redacted],
        fiber: None,
        bindings: Arc::new(BTreeMap::new()),
        trace_id: None,
        span_id: None,
        trace_flags: None,
    };
    let pc = encode_message_postcard(&err_msg, &SanitizeOptions::new()).unwrap();
    assert!(!String::from_utf8_lossy(&pc).contains("CANARY_CAUSE_TOKEN"));
    assert!(!String::from_utf8_lossy(&pc).contains("CANARY_OUTER_TOKEN"));
}

#[test]
fn leaves_atomic_values_intact_and_handles_cycles_and_depth_limits_safely() {
    let created = LogValue::date("2026-12-20T14:30:00.000Z");
    let raw_bytes = LogValue::bytes(vec![0xde, 0xad, 0xbe, 0xef]);
    let payload = LogValue::tagged_object(
        "AuditRecord",
        [
            ("createdAt", created.clone()),
            ("digest", raw_bytes.clone()),
            ("token", LogValue::from("INERT_ATOMIC_TEST_SECRET")),
            ("count", LogValue::Int(42)),
            ("active", LogValue::Bool(true)),
        ],
    );
    let redact = RedactConfig::new(["**.token"]);

    let redacted = redact_value(&payload, &redact);
    let LogValue::Object(map) = &redacted else {
        panic!("expected plain redacted Object");
    };
    assert_eq!(map.get("createdAt"), Some(&created));
    assert_eq!(map.get("digest"), Some(&raw_bytes));
    assert_eq!(map.get("token"), Some(&LogValue::from("[Redacted]")));
    assert_eq!(map.get("count"), Some(&LogValue::Int(42)));
    assert_eq!(map.get("active"), Some(&LogValue::Bool(true)));

    // Sanitized JSON preserves atomic date string and bytes array while redacting token.
    let sanitized = sanitize_for_json(
        &payload,
        &SanitizeOptions::new().with_redact(redact.clone()),
    );
    let json = sanitized.stringify().unwrap();
    assert!(!json.contains("INERT_ATOMIC_TEST_SECRET"));
    let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed["createdAt"], "2026-12-20T14:30:00.000Z");
    assert_eq!(
        parsed["digest"],
        serde_json::json!([0xde, 0xad, 0xbe, 0xef])
    );
    assert_eq!(parsed["token"], "[Redacted]");

    // Cyclic LogError (same id in cause) resolves safely to [Circular].
    let cyclic_err = LogValue::Error(
        LogError::new("cyclic boom")
            .with_id(77)
            .with_cause(LogError::new("cyclic boom").with_id(77)),
    );
    let cyc_sanitized = sanitize_for_json(
        &cyclic_err,
        &SanitizeOptions::new().with_redact(redact.clone()),
    );
    let cyc_json: serde_json::Value =
        serde_json::from_str(&cyc_sanitized.stringify().unwrap()).unwrap();
    assert_eq!(cyc_json["name"], "Error");
    assert_eq!(cyc_json["message"], "cyclic boom");
    assert_eq!(cyc_json["cause"], "[Circular]");

    // Bounded depth truncation in sanitize_for_json & encode_message_postcard.
    let deep = LogValue::object([(
        "l1",
        LogValue::object([("l2", LogValue::object([("l3", LogValue::from("deep"))]))]),
    )]);
    assert_eq!(
        sanitize_for_json(&deep, &SanitizeOptions::new().with_max_depth(2)),
        LogValue::object([("l1", LogValue::object([("l2", LogValue::from("[Object]"))]))])
    );

    let deep_msg = Message {
        sn: 3,
        ts: 1_700_000_000_000,
        name: Arc::from("depth"),
        kind: LoggerType::Info,
        level: LoggerLevel::Info.as_u8(),
        args: vec![deep],
        fiber: None,
        bindings: Arc::new(BTreeMap::new()),
        trace_id: None,
        span_id: None,
        trace_flags: None,
    };
    let deep_bytes =
        encode_message_postcard(&deep_msg, &SanitizeOptions::new().with_max_depth(2)).unwrap();
    let decoded_deep = Message::from_postcard(&deep_bytes).unwrap();
    assert_eq!(
        decoded_deep.args[0],
        LogValue::object([("l1", LogValue::object([("l2", LogValue::from("[Object]"))]))])
    );

    // Exceeding DEFAULT_REDACT_MAX_DEPTH truncates safely without stack overflow or secret leak.
    let mut very_deep = LogValue::object([("token", LogValue::from("TOO_DEEP_SECRET"))]);
    for _ in 0..(DEFAULT_REDACT_MAX_DEPTH + 4) {
        very_deep = LogValue::object([("nest", very_deep)]);
    }
    let deep_redacted = redact_value(&very_deep, &redact);
    assert!(
        !deep_redacted
            .stringify()
            .unwrap()
            .contains("TOO_DEEP_SECRET")
    );
}

#[test]
fn postcard_redaction_helpers_round_trip_tagged_objects_and_messages() {
    const MARKER: &str = "INERT_WASM_POSTCARD_MARKER_003";
    let config = RedactConfig::new(["auth.token", "**.token"]);
    let config_bytes = postcard::to_allocvec(&config).unwrap();

    let value = LogValue::object([
        (
            "auth",
            LogValue::tagged_object(
                "AuthContext",
                [
                    ("user", LogValue::from("carol")),
                    ("token", LogValue::from(MARKER)),
                ],
            ),
        ),
        ("at", LogValue::date("2026-12-20T00:00:00.000Z")),
        ("raw", LogValue::bytes(vec![1, 2, 3])),
    ]);
    let value_bytes = postcard::to_allocvec(&value).unwrap();
    let redacted_value_bytes = redact_value_postcard(&value_bytes, &config_bytes).unwrap();
    assert!(!String::from_utf8_lossy(&redacted_value_bytes).contains(MARKER));
    let decoded_value: LogValue = postcard::from_bytes(&redacted_value_bytes).unwrap();
    assert_eq!(
        decoded_value,
        LogValue::object([
            (
                "auth",
                LogValue::object([
                    ("user", LogValue::from("carol")),
                    ("token", LogValue::from("[Redacted]")),
                ]),
            ),
            ("at", LogValue::date("2026-12-20T00:00:00.000Z")),
            ("raw", LogValue::bytes(vec![1, 2, 3])),
        ])
    );

    let msg = Message {
        sn: 9,
        ts: 1_700_000_000_000,
        name: Arc::from("wasm"),
        kind: LoggerType::Info,
        level: LoggerLevel::Info.as_u8(),
        args: vec!["event".into(), value],
        fiber: Some("f1".to_string()),
        bindings: Arc::new(BTreeMap::new()),
        trace_id: None,
        span_id: None,
        trace_flags: None,
    };
    let msg_bytes = msg.to_postcard().unwrap();
    let redacted_msg_bytes = redact_message_postcard(&msg_bytes, &config_bytes).unwrap();
    assert!(!String::from_utf8_lossy(&redacted_msg_bytes).contains(MARKER));
    let decoded_msg = Message::from_postcard(&redacted_msg_bytes).unwrap();
    assert_eq!(decoded_msg, redact_message(&msg, &config));
}

#[test]
fn console_exporter_backpressure_never_blocks_and_counts_drops() {
    use std::sync::Condvar;
    use std::sync::atomic::AtomicBool;
    use std::time::{Duration, Instant};

    struct BlockingWriter {
        entered: Arc<AtomicBool>,
        gate: Arc<(Mutex<bool>, Condvar)>,
        inner: SharedWriter,
    }
    impl Write for BlockingWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.entered.store(true, Ordering::Release);
            let (lock, cvar) = &*self.gate;
            let mut open = lock.lock().unwrap();
            while !*open {
                open = cvar.wait(open).unwrap();
            }
            self.inner.write(buf)
        }
        fn flush(&mut self) -> io::Result<()> {
            self.inner.flush()
        }
    }

    let entered = Arc::new(AtomicBool::new(false));
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let inner = SharedWriter::default();

    let exporter = ConsoleExporter::with_writer_capacity(
        ExporterConfig::new(),
        BlockingWriter {
            entered: Arc::clone(&entered),
            gate: Arc::clone(&gate),
            inner: inner.clone(),
        },
        4,
    );

    let mk_msg = |sn: u64| Message {
        sn,
        ts: 1_700_000_000_000 + sn,
        name: Arc::from("bp"),
        kind: LoggerType::Info,
        level: LoggerLevel::Info.as_u8(),
        args: vec![format!("msg-{sn}").into()],
        fiber: None,
        bindings: Arc::new(BTreeMap::new()),
        trace_id: None,
        span_id: None,
        trace_flags: None,
    };

    // Trigger first write and wait until the worker thread is blocked inside BlockingWriter.
    assert_eq!(exporter.export(&mk_msg(1)), ExportOutcome::Delivered);
    let wait_start = Instant::now();
    while !entered.load(Ordering::Acquire) {
        assert!(
            wait_start.elapsed() < Duration::from_secs(2),
            "worker did not enter writer in time"
        );
        std::thread::sleep(Duration::from_millis(1));
    }

    // Flood well past the channel capacity (4) while the worker is blocked.
    let flood_start = Instant::now();
    let mut failed_count = 0u64;
    for sn in 2..=64 {
        match exporter.export(&mk_msg(sn)) {
            ExportOutcome::Delivered => {}
            ExportOutcome::Failed(err) => {
                assert!(
                    err.message.contains("backpressure"),
                    "expected backpressure error, got: {}",
                    err.message
                );
                failed_count += 1;
            }
            other => panic!("unexpected export outcome under backpressure: {other:?}"),
        }
    }
    assert!(
        flood_start.elapsed() < Duration::from_secs(1),
        "caller thread blocked under writer backpressure"
    );
    let dropped = exporter.dropped_count();
    assert!(
        dropped > 0,
        "expected dropped_count() > 0 under backpressure, got 0"
    );
    assert_eq!(failed_count, dropped);

    // Release the gate, flush, and verify accepted records were delivered cleanly.
    {
        let (lock, cvar) = &*gate;
        *lock.lock().unwrap() = true;
        cvar.notify_all();
    }
    exporter.flush();

    let written = inner.take_string();
    let lines: Vec<&str> = written.lines().collect();
    assert_eq!(lines.len() as u64 + dropped, 64);
    assert!(lines.contains(&"[I] bp msg-1"));
}

#[test]
fn console_exporter_flushes_buffered_records_on_drop() {
    // 1. Direct ConsoleExporter drop flushes all queued writes.
    let direct_writer = SharedWriter::default();
    {
        let exporter = ConsoleExporter::with_writer(ExporterConfig::new(), direct_writer.clone());
        for sn in 1..=25u64 {
            let msg = Message {
                sn,
                ts: 1_700_000_000_000,
                name: Arc::from("drop"),
                kind: LoggerType::Info,
                level: LoggerLevel::Info.as_u8(),
                args: vec![format!("direct-{sn}").into()],
                fiber: None,
                bindings: Arc::new(BTreeMap::new()),
                trace_id: None,
                span_id: None,
                trace_flags: None,
            };
            assert_eq!(exporter.export(&msg), ExportOutcome::Delivered);
        }
    }
    let direct_out = direct_writer.take_string();
    assert_eq!(direct_out.lines().count(), 25);
    assert!(direct_out.contains("[I] drop direct-1\n"));
    assert!(direct_out.contains("[I] drop direct-25\n"));

    // 2. Dropping LoggerService flushes registered ConsoleExporter without explicit flush().
    let service_writer = SharedWriter::default();
    {
        let service = LoggerService::with_clock(Arc::new(|| 1_700_000_000_000));
        let console_id = service.console_exporter_id().unwrap();
        assert!(service.remove_exporter(console_id));
        service.register_exporter(Arc::new(ConsoleExporter::with_writer(
            ExporterConfig::new(),
            service_writer.clone(),
        )));
        let logger = service.logger("svc-drop");
        for i in 1..=20 {
            logger.info(vec![format!("queued-{i}").into()]);
        }
    }
    let service_out = service_writer.take_string();
    assert_eq!(service_out.lines().count(), 20);
    assert!(service_out.contains("[I] svc-drop queued-1\n"));
    assert!(service_out.contains("[I] svc-drop queued-20\n"));
}

#[test]
fn console_exporter_broken_pipe_in_background_worker_reports_no_errors() {
    struct BrokenPipeWriter;
    impl Write for BrokenPipeWriter {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe"))
        }
        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe"))
        }
    }

    let service = LoggerService::with_clock(Arc::new(|| 1_700_000_000_000));
    let console_id = service.console_exporter_id().unwrap();
    assert!(service.remove_exporter(console_id));

    service.register_exporter(Arc::new(ConsoleExporter::with_writer(
        ExporterConfig::new(),
        BrokenPipeWriter,
    )));
    service.register_exporter(Arc::new(ConsoleExporter::with_writer(
        ExporterConfig::new().with_format(OutputFormat::Postcard),
        BrokenPipeWriter,
    )));
    let (cap, captured) = CaptureExporter::new(3);
    service.register_exporter(cap);

    let logger = service.logger("pipe-bg");
    logger.info(vec!["one".into()]);
    logger.warn(vec!["two".into()]);
    logger.error(vec!["three".into()]);
    service.flush();

    let reports: Vec<Message> = captured
        .lock()
        .unwrap()
        .iter()
        .filter(|m| m.name.as_ref() == "logger")
        .cloned()
        .collect();
    assert!(
        reports.is_empty(),
        "BrokenPipe should be swallowed without emitting logger error reports"
    );
}

#[test]
fn rwlock_registry_concurrent_dispatch_settlement_and_mutation() {
    struct PendingExporter {
        config: Arc<ExporterConfig>,
    }
    impl Exporter for PendingExporter {
        fn config(&self) -> Result<ExporterConfig, LogError> {
            Ok((*self.config).clone())
        }
        fn shared_config(&self) -> Result<Arc<ExporterConfig>, LogError> {
            Ok(Arc::clone(&self.config))
        }
        fn export(&self, _message: &Message) -> ExportOutcome {
            ExportOutcome::Pending
        }
    }

    let service = LoggerService::with_clock(Arc::new(|| 1_700_000_000_500));
    let console_id = service.console_exporter_id().unwrap();
    assert!(service.remove_exporter(console_id));
    service.set_buffer_size(2_000);

    let writer = SharedWriter::default();
    service.register_exporter(Arc::new(ConsoleExporter::with_writer(
        ExporterConfig::new(),
        writer.clone(),
    )));

    let mut pending_ids = Vec::new();
    for _ in 0..8 {
        let id = service.register_exporter(Arc::new(PendingExporter {
            config: Arc::new(ExporterConfig::new()),
        }));
        pending_ids.push(id);
    }

    let mut handles = Vec::new();
    // 6 logging threads exercising concurrent RwLock::read() in dispatch.
    for t in 0..6 {
        let svc = service.clone();
        handles.push(std::thread::spawn(move || {
            let logger = svc.logger(format!("t-{t}"));
            for i in 0..100 {
                logger.info(vec!["item %d".into(), (i as i64).into()]);
            }
        }));
    }
    // 1 settlement thread exercising O(1) resolve_export / reject_export under RwLock::read().
    {
        let svc = service.clone();
        let ids = pending_ids.clone();
        handles.push(std::thread::spawn(move || {
            for sn in 1..=200u64 {
                let id = ids[(sn as usize) % ids.len()];
                svc.resolve_export(id, sn, false);
            }
            // Non-existent exporter ID must be a safe O(1) no-op.
            svc.resolve_export(999_999, 1, false);
            svc.reject_export(999_999, 1, false, LogError::new("ignored"));
        }));
    }
    // 1 mutator thread exercising RwLock::write() via register_exporter / remove_exporter.
    {
        let svc = service.clone();
        handles.push(std::thread::spawn(move || {
            for _ in 0..20 {
                let temp_id = svc.register_exporter(Arc::new(PendingExporter {
                    config: Arc::new(ExporterConfig::new()),
                }));
                assert!(svc.remove_exporter(temp_id));
            }
        }));
    }

    for h in handles {
        h.join().unwrap();
    }
    service.flush();

    assert_eq!(service.sequence_number(), 600);
    let out = writer.take_string();
    assert_eq!(out.lines().count(), 600);
}

#[test]
fn single_pass_formatter_preserves_exact_parity_across_edge_cases() {
    let mk = |args: Vec<LogValue>, bindings: BTreeMap<String, LogValue>| Message {
        sn: 1,
        ts: 1_700_000_000_000,
        name: Arc::from("parity"),
        kind: LoggerType::Info,
        level: LoggerLevel::Info.as_u8(),
        args,
        fiber: None,
        bindings: Arc::new(bindings),
        trace_id: None,
        span_id: None,
        trace_flags: None,
    };

    // 1. \r\n normalization across chunk boundaries, standalone \r, and \r\r\n.
    let cfg = ExporterConfig::new();
    assert_eq!(
        Logger::format(
            &cfg,
            &mk(
                vec!["%s%s".into(), "abc\r".into(), "\ndef".into()],
                BTreeMap::new()
            )
        ),
        "abc\ndef"
    );
    assert_eq!(
        Logger::format(&cfg, &mk(vec!["a\r\r\nb".into()], BTreeMap::new())),
        "a\r\nb"
    );
    assert_eq!(
        Logger::format(&cfg, &mk(vec!["trail\r".into()], BTreeMap::new())),
        "trail\r"
    );

    // 2. max_length truncation: 0, exact boundary, overflow, multibyte UTF-8, trailing \r.
    let max0 = ExporterConfig::new().with_max_length(0);
    assert_eq!(
        Logger::format(&max0, &mk(vec!["".into()], BTreeMap::new())),
        ""
    );
    assert_eq!(
        Logger::format(&max0, &mk(vec!["a".into()], BTreeMap::new())),
        "..."
    );
    let max3 = ExporterConfig::new().with_max_length(3);
    assert_eq!(
        Logger::format(&max3, &mk(vec!["abc\r\ndef".into()], BTreeMap::new())),
        "abc\ndef"
    );
    assert_eq!(
        Logger::format(&max3, &mk(vec!["abc\r".into()], BTreeMap::new())),
        "abc..."
    );
    let max2 = ExporterConfig::new().with_max_length(2);
    assert_eq!(
        Logger::format(&max2, &mk(vec!["你好世界".into()], BTreeMap::new())),
        "你好..."
    );

    // 3. Empty args -> "%o" with Null -> "null"; nested Unformattable rollback -> "[object Object]".
    assert_eq!(Logger::format(&cfg, &mk(vec![], BTreeMap::new())), "null");
    let nested_unformattable = LogValue::Array(vec![LogValue::Int(1), LogValue::Unformattable]);
    assert_eq!(
        Logger::format(
            &cfg,
            &mk(vec!["val=%o".into(), nested_unformattable], BTreeMap::new())
        ),
        "val=[object Object]"
    );

    // 4. ANSI color depths 0, 1, 2, 3 and %C specifier.
    let c0 = ExporterConfig::new().with_colors(Some(0));
    let c1 = ExporterConfig::new().with_colors(Some(1));
    let c2 = ExporterConfig::new().with_colors(Some(2));
    assert_eq!(
        Logger::format(&c0, &mk(vec!["%C".into(), "hi".into()], BTreeMap::new())),
        "hi"
    );
    let code1 = Logger::code("parity", Some(1)).unwrap();
    assert_eq!(
        Logger::format(&c1, &mk(vec!["%C".into(), "hi".into()], BTreeMap::new())),
        Logger::color(Some(1), code1, "hi", "")
    );
    let code2 = Logger::code("parity", Some(2)).unwrap();
    assert_eq!(
        Logger::format(&c2, &mk(vec!["%C".into(), "hi".into()], BTreeMap::new())),
        Logger::color(Some(2), code2, "hi", "")
    );

    // 5. JSON escaping (quotes, backslashes, control characters) and bindings fallback.
    let tricky = "a\"b\\c\u{0008}\u{000c}\n\r\t\u{0007}✓";
    let mut bindings = BTreeMap::new();
    bindings.insert("k\"1".to_string(), LogValue::from(tricky));
    let json_line = Logger::format_json(&cfg, &mk(vec!["%s".into(), tricky.into()], bindings));
    let parsed: serde_json::Value = serde_json::from_str(&json_line).unwrap();
    assert_eq!(parsed["msg"], tricky);
    assert_eq!(parsed["bindings"]["k\"1"], tricky);

    let mut bad_bindings = BTreeMap::new();
    bad_bindings.insert("bad".to_string(), LogValue::Unformattable);
    let fallback_json = Logger::format_json(&cfg, &mk(vec!["ok".into()], bad_bindings));
    let parsed_fallback: serde_json::Value = serde_json::from_str(&fallback_json).unwrap();
    assert_eq!(parsed_fallback["bindings"], serde_json::json!({}));

    // 6. ConsoleExporter multiline indentation with \r\n + max_length truncation + bindings.
    let exporter = ConsoleExporter::with_writer(
        ExporterConfig::new().with_max_length(5),
        SharedWriter::default(),
    )
    .with_label(
        LabelStyle::new()
            .with_width(6)
            .with_margin(1)
            .with_align(LabelAlign::Right),
    );
    let rendered = exporter.render(&mk(
        vec!["123456\r\n789".into()],
        BTreeMap::from([("env".to_string(), LogValue::from("prod"))]),
    ));
    // indent = 3 ("[I]") + 1 (margin) + 6 (width) + 1 (margin) = 11 spaces
    assert_eq!(
        rendered,
        format!(
            "parity [I] 12345...\n{}789 {{\"env\":\"prod\"}}",
            " ".repeat(11)
        )
    );
}

#[test]
fn ansi_aware_streaming_truncation_colors_osc8_split_writes_and_edge_cases() {
    let mk = |args: Vec<LogValue>| Message {
        sn: 1,
        ts: 1_700_000_000_000,
        name: "ansi".into(),
        kind: LoggerType::Info,
        level: LoggerLevel::Info.as_u8(),
        args,
        fiber: None,
        bindings: Arc::new(BTreeMap::new()),
        trace_id: None,
        span_id: None,
        trace_flags: None,
    };

    // 1. %C colored output: exact visible length does not truncate; overflow closes SGR before "...".
    let code = Logger::code("ansi", Some(2)).unwrap();
    let prefix = format!("\u{001b}[38;5;{code}m");
    let c2_max5 = ExporterConfig::new()
        .with_colors(Some(2))
        .with_max_length(5);
    assert_eq!(
        Logger::format(&c2_max5, &mk(vec!["%C".into(), "hello".into()])),
        format!("{prefix}hello\u{001b}[0m")
    );
    assert_eq!(
        Logger::format(&c2_max5, &mk(vec!["%C".into(), "hello world".into()])),
        format!("{prefix}hello\u{001b}[0m...")
    );

    // 2. 256-color index 0 (\x1b[38;5;0m) stays active and closes on truncation, while
    //    explicit \x1b[0m or \x1b[m resets SGR so later truncation does not add a redundant reset.
    let max4 = ExporterConfig::new().with_max_length(4);
    assert_eq!(
        Logger::format(&max4, &mk(vec!["\u{001b}[38;5;0mabcdef\u{001b}[0m".into()])),
        "\u{001b}[38;5;0mabcd\u{001b}[0m..."
    );
    assert_eq!(
        Logger::format(&max4, &mk(vec!["\u{001b}[31mab\u{001b}[mcdef".into()])),
        "\u{001b}[31mab\u{001b}[mcd..."
    );
    assert_eq!(
        Logger::format(&max4, &mk(vec!["\u{001b}[31mab\u{001b}[0mcdef".into()])),
        "\u{001b}[31mab\u{001b}[0mcd..."
    );

    // 3. OSC 8 hyperlinks (ST and BEL terminators, with params, and combined with SGR).
    let max5 = ExporterConfig::new().with_max_length(5);
    assert_eq!(
        Logger::format(
            &max5,
            &mk(vec![
                "\u{001b}]8;;https://example.com\u{001b}\\hello world\u{001b}]8;;\u{001b}\\".into()
            ])
        ),
        "\u{001b}]8;;https://example.com\u{001b}\\hello\u{001b}]8;;\u{001b}\\..."
    );
    assert_eq!(
        Logger::format(
            &max5,
            &mk(vec![
                "\u{001b}]8;id=1;https://example.com\u{0007}hello world\u{001b}]8;;\u{0007}".into()
            ])
        ),
        "\u{001b}]8;id=1;https://example.com\u{0007}hello\u{001b}]8;;\u{001b}\\..."
    );
    assert_eq!(
        Logger::format(
            &max5,
            &mk(vec![
                "\u{001b}]8;;https://example.com\u{001b}\\\u{001b}[31mhello world\u{001b}[0m\u{001b}]8;;\u{001b}\\".into()
            ])
        ),
        "\u{001b}]8;;https://example.com\u{001b}\\\u{001b}[31mhello\u{001b}]8;;\u{001b}\\\u{001b}[0m..."
    );
    // Closed OSC 8 before truncation should not emit a duplicate OSC 8 terminator.
    assert_eq!(
        Logger::format(
            &max5,
            &mk(vec![
                "\u{001b}]8;;https://example.com\u{001b}\\hi\u{001b}]8;;\u{001b}\\ 12345".into()
            ])
        ),
        "\u{001b}]8;;https://example.com\u{001b}\\hi\u{001b}]8;;\u{001b}\\ 12..."
    );

    // 4. Split escape sequences across multiple push_str / %s calls.
    assert_eq!(
        Logger::format(
            &max4,
            &mk(vec![
                "%s%s%s%s".into(),
                "\u{001b}".into(),
                "[32".into(),
                "mabc".into(),
                "def\u{001b}[0m".into(),
            ])
        ),
        "\u{001b}[32mabcd\u{001b}[0m..."
    );
    assert_eq!(
        Logger::format(
            &max4,
            &mk(vec![
                "%s%s%s%s".into(),
                "\u{001b}]8;;https://ex".into(),
                "ample.com\u{001b}".into(),
                "\\abc".into(),
                "def".into(),
            ])
        ),
        "\u{001b}]8;;https://example.com\u{001b}\\abcd\u{001b}]8;;\u{001b}\\..."
    );

    // 5. max_length = 0 with styled text vs escape-only text.
    let max0 = ExporterConfig::new().with_max_length(0);
    assert_eq!(
        Logger::format(&max0, &mk(vec!["\u{001b}[31mabc\u{001b}[0m".into()])),
        "\u{001b}[31m\u{001b}[0m..."
    );
    assert_eq!(
        Logger::format(&max0, &mk(vec!["\u{001b}[31m\u{001b}[0m".into()])),
        "\u{001b}[31m\u{001b}[0m"
    );

    // 6. Multibyte UTF-8 combined with ANSI escapes.
    let max2 = ExporterConfig::new().with_max_length(2);
    assert_eq!(
        Logger::format(&max2, &mk(vec!["\u{001b}[36m你好世界\u{001b}[0m".into()])),
        "\u{001b}[36m你好\u{001b}[0m..."
    );

    // 7. %o checkpoint rollback restores ANSI state cleanly when stringify fails midway.
    let rollback_val = LogValue::Array(vec![
        LogValue::String("\u{001b}[31mred".into()),
        LogValue::Unformattable,
    ]);
    assert_eq!(
        Logger::format(
            &ExporterConfig::new().with_max_length(6),
            &mk(vec!["%o".into(), rollback_val])
        ),
        "[objec..."
    );

    // 8. Unterminated escapes: trailing ESC at EOF, non-CSI/OSC ESC, and newline resets.
    assert_eq!(
        Logger::format(&max5, &mk(vec!["abc\u{001b}".into()])),
        "abc\u{001b}"
    );
    assert_eq!(
        Logger::format(
            &ExporterConfig::new().with_max_length(3),
            &mk(vec!["abc\u{001b}".into()])
        ),
        "abc..."
    );
    assert_eq!(
        Logger::format(&max5, &mk(vec!["a\u{001b}Xbc".into()])),
        "a\u{001b}Xbc"
    );
    assert_eq!(
        Logger::format(&max4, &mk(vec!["\u{001b}[31\nabcdef".into()])),
        "\u{001b}[31\nabcd..."
    );
    assert_eq!(
        Logger::format(&max4, &mk(vec!["\u{001b}]8;;https://a\nabcdef".into()])),
        "\u{001b}]8;;https://a\nabcd..."
    );

    // 9. Multiline \r\n resets truncation; active SGR across non-truncated newline closes on line 2.
    assert_eq!(
        Logger::format(
            &max4,
            &mk(vec!["\u{001b}[31mhi\r\nabcdef\u{001b}[0m".into()])
        ),
        "\u{001b}[31mhi\nabcd\u{001b}[0m..."
    );
    assert_eq!(
        Logger::format(&max4, &mk(vec!["\u{001b}[31mabcdef\r\n12345".into()])),
        "\u{001b}[31mabcd\u{001b}[0m...\n1234..."
    );
}

#[test]
fn log_level_filter_parsing_directives_whitespace_and_invalid_handling() {
    // Scalar levels (names & numeric).
    let scalar = parse_log_level_filter("debug").unwrap();
    assert_eq!(scalar.default_level(), Some(LoggerLevel::Debug.as_u8()));
    assert_eq!(scalar.max_level(), Some(3));
    assert_eq!(scalar.resolve("anything"), Some(3));

    let numeric = parse_log_level_filter(" 1 ").unwrap();
    assert_eq!(numeric.default_level(), Some(1));

    // Multi-directive with whitespace and trailing/empty commas.
    let multi =
        LogLevelFilter::parse(" info , http = debug , db::pool = warn , app:auth = error , , ")
            .unwrap();
    assert_eq!(multi.default_level(), Some(LoggerLevel::Info.as_u8()));
    assert_eq!(multi.resolve("http"), Some(LoggerLevel::Debug.as_u8()));
    assert_eq!(multi.resolve("db::pool"), Some(LoggerLevel::Warn.as_u8()));
    assert_eq!(multi.resolve("app:auth"), Some(LoggerLevel::Error.as_u8()));
    assert_eq!(multi.resolve("other"), Some(LoggerLevel::Info.as_u8()));
    assert_eq!(multi.max_level(), Some(LoggerLevel::Debug.as_u8()));

    // Target-only directive (no default level).
    let target_only = LogLevelFilter::parse("http=debug").unwrap();
    assert_eq!(target_only.default_level(), None);
    assert_eq!(target_only.resolve("http"), Some(3));
    assert_eq!(target_only.resolve("other"), None);

    // `default=...` and last-write-wins for duplicates.
    let dup = LogLevelFilter::parse("default=warn,http=error,http=debug").unwrap();
    assert_eq!(dup.default_level(), Some(LoggerLevel::Warn.as_u8()));
    assert_eq!(dup.resolve("http"), Some(LoggerLevel::Debug.as_u8()));

    // Lenient parsing skips malformed tokens when valid directives exist, and returns None when none are valid.
    let lenient = LogLevelFilter::parse("info,bad=nope,=debug,http=,http=debug,bogus").unwrap();
    assert_eq!(lenient.default_level(), Some(LoggerLevel::Info.as_u8()));
    assert_eq!(lenient.resolve("http"), Some(LoggerLevel::Debug.as_u8()));
    assert_eq!(lenient.resolve_target("bad"), None);

    assert!(LogLevelFilter::parse("").is_none());
    assert!(LogLevelFilter::parse("   , , ").is_none());
    assert!(LogLevelFilter::parse("invalid").is_none());
    assert!(LogLevelFilter::parse("=debug").is_none());
    assert!(LogLevelFilter::parse("http=").is_none());
    assert!(LogLevelFilter::parse("http=trace").is_none());
    assert!(LogLevelFilter::parse("a=b=c").is_none());

    // Strict parsing (FromStr) rejects any malformed directive.
    assert!("info,http=debug".parse::<LogLevelFilter>().is_ok());
    assert!("".parse::<LogLevelFilter>().is_err());
    assert!("info,bogus".parse::<LogLevelFilter>().is_err());
    assert!("info,=debug".parse::<LogLevelFilter>().is_err());
    assert!("info,http=".parse::<LogLevelFilter>().is_err());
    assert!("info,http=trace".parse::<LogLevelFilter>().is_err());

    // to_levels_map and ExporterConfig::with_level_filter round-trip.
    let map = multi.to_levels_map();
    assert_eq!(map.get("default"), Some(&2));
    assert_eq!(map.get("http"), Some(&3));
    assert_eq!(map.get("db::pool"), Some(&1));
    assert_eq!(map.get("app:auth"), Some(&0));

    let cfg = ExporterConfig::new().with_level_filter(&multi);
    assert_eq!(cfg.meta.levels.as_ref(), Some(&map));
}

#[test]
fn hierarchical_prefix_inheritance_colon_and_double_colon_in_filter_and_dispatch() {
    // 1. Direct LogLevelFilter longest-prefix matching for `:` and `::`.
    let filter = LogLevelFilter::parse(
        "error,http=debug,http:client=warn,db=info,db::pool=error,app:auth=debug",
    )
    .unwrap();

    assert_eq!(filter.resolve("http"), Some(3));
    assert_eq!(filter.resolve("http:server"), Some(3));
    assert_eq!(filter.resolve("http::server"), Some(3));
    assert_eq!(filter.resolve("http:client"), Some(1));
    assert_eq!(filter.resolve("http:client:pool"), Some(1));
    assert_eq!(filter.resolve("http:client::retry"), Some(1));
    assert_eq!(filter.resolve("db"), Some(2));
    assert_eq!(filter.resolve("db::query"), Some(2));
    assert_eq!(filter.resolve("db::pool"), Some(0));
    assert_eq!(filter.resolve("db::pool::conn"), Some(0));
    assert_eq!(filter.resolve("app:auth:jwt"), Some(3));
    // Non-boundary names must NOT inherit `http` or `db`.
    assert_eq!(filter.resolve("https"), Some(0));
    assert_eq!(filter.resolve("http_server"), Some(0));
    assert_eq!(filter.resolve("db2"), Some(0));
    assert_eq!(filter.resolve(":http"), Some(0));
    assert_eq!(filter.resolve("http:"), Some(3));

    // 2. CORDIS_LOG_LEVEL vs LOG_LEVEL precedence with directives.
    let resolved = resolve_env_log_filter_from(|k| match k {
        "CORDIS_LOG_LEVEL" => Some("warn,http=debug".into()),
        "LOG_LEVEL" => Some("error".into()),
        _ => None,
    })
    .unwrap();
    assert_eq!(resolved.default_level(), Some(1));
    assert_eq!(resolved.resolve("http:client"), Some(3));

    let fallback = resolve_env_log_filter_from(|k| match k {
        "CORDIS_LOG_LEVEL" => Some("not-a-level".into()),
        "LOG_LEVEL" => Some("error,db::pool=debug".into()),
        _ => None,
    })
    .unwrap();
    assert_eq!(fallback.default_level(), Some(0));
    assert_eq!(fallback.resolve("db::pool::conn"), Some(3));

    // 3. LoggerService::dispatch with env directive filter + atomic fast path.
    let clock_calls = Arc::new(AtomicUsize::new(0));
    let clock_clone = Arc::clone(&clock_calls);
    let service = LoggerService::with_clock(Arc::new(move || {
        clock_clone.fetch_add(1, Ordering::SeqCst);
        1_700_000_000_500
    }));
    let console_id = service.console_exporter_id().unwrap();
    assert!(service.remove_exporter(console_id));

    let writer = SharedWriter::default();
    service.register_exporter(Arc::new(ConsoleExporter::with_writer(
        ExporterConfig::new(),
        writer.clone(),
    )));

    let applied = service
        .refresh_env_log_filter_from(|k| {
            (k == "CORDIS_LOG_LEVEL").then(|| "error,http=debug,http:client=warn".into())
        })
        .unwrap();
    assert_eq!(applied.default_level(), Some(0));

    service.logger("http:server").debug(vec!["srv-dbg".into()]);
    service.logger("http::ws").debug(vec!["ws-dbg".into()]);
    service
        .logger("http:client:v2")
        .info(vec!["cli-info-filtered".into()]);
    service
        .logger("http:client:v2")
        .warn(vec!["cli-warn".into()]);
    service.logger("https").info(vec!["https-filtered".into()]);
    service.logger("other").warn(vec!["other-filtered".into()]);
    service.logger("other").error(vec!["other-err".into()]);
    service.flush();

    assert_eq!(service.sequence_number(), 4);
    assert_eq!(clock_calls.load(Ordering::SeqCst), 4);
    assert_eq!(
        writer.take_string(),
        "[D] http:server srv-dbg\n[D] http::ws ws-dbg\n[W] http:client:v2 cli-warn\n[E] other other-err\n"
    );

    // 4. ExporterMeta.levels hierarchical prefix matching & precedence over env filter.
    let exp_writer = SharedWriter::default();
    let exp_cfg = ExporterConfig::new()
        .with_default_level(LoggerLevel::Error.as_u8())
        .with_level("db", LoggerLevel::Info.as_u8())
        .with_level("db::pool", LoggerLevel::Debug.as_u8());
    service.register_exporter(Arc::new(ConsoleExporter::with_writer(
        exp_cfg,
        exp_writer.clone(),
    )));

    service.logger("db::query").info(vec!["q-info".into()]);
    service
        .logger("db::query")
        .debug(vec!["q-dbg-filtered".into()]);
    service
        .logger("db::pool::conn")
        .debug(vec!["pool-dbg".into()]);
    // Env has http=debug, but exp_cfg has default=error so exp_writer suppresses http:server debug.
    service
        .logger("http:server")
        .debug(vec!["srv-only-env".into()]);
    service.flush();

    assert_eq!(
        exp_writer.take_string(),
        "[I] db::query q-info\n[D] db::pool::conn pool-dbg\n"
    );
    assert_eq!(writer.take_string(), "[D] http:server srv-only-env\n");
}

#[test]
fn child_logger_level_overrides_without_mutating_parent() {
    let service = LoggerService::with_clock(Arc::new(|| 1_700_000_000_900));
    let console_id = service.console_exporter_id().unwrap();
    assert!(service.remove_exporter(console_id));
    service.refresh_env_log_filter_from(|k| (k == "CORDIS_LOG_LEVEL").then(|| "warn".into()));

    let writer = SharedWriter::default();
    service.register_exporter(Arc::new(ConsoleExporter::with_writer(
        ExporterConfig::new(),
        writer.clone(),
    )));

    let parent = service.logger("api");
    let verbose_child = parent.child_with_level(
        [("reqId", LogValue::from("r1"))],
        Some(LoggerLevel::Debug.as_u8()),
    );
    let quiet_grandchild = verbose_child.child_with_level(
        [("step", LogValue::from("auth"))],
        Some(LoggerLevel::Error.as_u8()),
    );
    let inherited_env_child =
        verbose_child.child_with_level([("mode", LogValue::from("env"))], None);
    let cloned_info = parent.with_level(Some(LoggerLevel::Info.as_u8()));

    // Parent stays unchanged (env=warn -> debug/info suppressed).
    assert_eq!(parent.level, None);
    parent.debug(vec!["parent-dbg-filtered".into()]);
    parent.warn(vec!["parent-warn".into()]);

    // Verbose child overrides env=warn to debug and merges bindings.
    assert_eq!(verbose_child.level, Some(LoggerLevel::Debug.as_u8()));
    verbose_child.debug(vec!["child-dbg".into()]);

    // Quiet grandchild overrides verbose child to error and merges both bindings.
    assert_eq!(quiet_grandchild.level, Some(LoggerLevel::Error.as_u8()));
    quiet_grandchild.warn(vec!["grandchild-warn-filtered".into()]);
    quiet_grandchild.error(vec!["grandchild-err".into()]);

    // Clearing level override with None falls back to env=warn.
    assert_eq!(inherited_env_child.level, None);
    inherited_env_child.info(vec!["env-child-info-filtered".into()]);
    inherited_env_child.warn(vec!["env-child-warn".into()]);

    // with_level clones without mutating parent.
    assert_eq!(cloned_info.level, Some(LoggerLevel::Info.as_u8()));
    cloned_info.info(vec!["cloned-info".into()]);
    cloned_info.debug(vec!["cloned-dbg-filtered".into()]);

    service.flush();
    assert_eq!(
        writer.take_string(),
        concat!(
            "[W] api parent-warn\n",
            "[D] api child-dbg {\"reqId\":\"r1\"}\n",
            "[E] api grandchild-err {\"reqId\":\"r1\",\"step\":\"auth\"}\n",
            "[W] api env-child-warn {\"mode\":\"env\",\"reqId\":\"r1\"}\n",
            "[I] api cloned-info\n",
        )
    );
}

#[test]
fn console_exporter_per_stream_colors_across_all_four_tty_combinations() {
    let env_256 = |k: &str| (k == "TERM").then(|| "xterm-256color".to_string());

    for (stdout_tty, stderr_tty) in [(false, false), (true, false), (false, true), (true, true)] {
        let (stdout_depth, stderr_depth) =
            detect_stream_color_depths_from(stdout_tty, stderr_tty, env_256);
        assert_eq!(stdout_depth > 0, stdout_tty);
        assert_eq!(stderr_depth > 0, stderr_tty);

        let out_writer = SharedWriter::default();
        let err_writer = SharedWriter::default();
        let exporter = ConsoleExporter::with_writers(
            ExporterConfig::new().with_default_level(LoggerLevel::Debug.as_u8()),
            out_writer.clone(),
            err_writer.clone(),
        )
        .with_stream_colors(
            (stdout_depth > 0).then_some(stdout_depth),
            (stderr_depth > 0).then_some(stderr_depth),
        );

        let service = LoggerService::with_clock(Arc::new(|| 1_700_000_001_000));
        let console_id = service.console_exporter_id().unwrap();
        assert!(service.remove_exporter(console_id));
        service.register_exporter(Arc::new(exporter));

        let logger = service.logger("app");
        logger.info(vec!["out-info".into()]);
        logger.debug(vec!["out-debug".into()]);
        logger.warn(vec!["err-warn".into()]);
        logger.error(vec!["err-error".into()]);
        service.flush();

        let stdout_text = out_writer.take_string();
        let stderr_text = err_writer.take_string();

        assert!(stdout_text.contains("out-info"));
        assert!(stdout_text.contains("out-debug"));
        assert!(stderr_text.contains("err-warn"));
        assert!(stderr_text.contains("err-error"));

        assert_eq!(
            stdout_text.contains("\x1b["),
            stdout_tty,
            "stdout ANSI mismatch for ({stdout_tty}, {stderr_tty}): {stdout_text:?}"
        );
        assert_eq!(
            stderr_text.contains("\x1b["),
            stderr_tty,
            "stderr ANSI mismatch for ({stdout_tty}, {stderr_tty}): {stderr_text:?}"
        );
    }

    // Explicit ExporterConfig::with_colors applies to both streams when with_stream_colors is unused.
    let out_writer = SharedWriter::default();
    let err_writer = SharedWriter::default();
    let exporter = ConsoleExporter::with_writers(
        ExporterConfig::new().with_colors(Some(2)),
        out_writer.clone(),
        err_writer.clone(),
    );
    let service = LoggerService::with_clock(Arc::new(|| 1_700_000_001_000));
    let console_id = service.console_exporter_id().unwrap();
    assert!(service.remove_exporter(console_id));
    service.register_exporter(Arc::new(exporter));
    let logger = service.logger("cfg");
    logger.info(vec!["colored-out".into()]);
    logger.error(vec!["colored-err".into()]);
    service.flush();
    assert!(out_writer.take_string().contains("\x1b["));
    assert!(err_writer.take_string().contains("\x1b["));
}

#[test]
fn console_exporter_single_sink_flush_failure_does_not_double_flush_or_advance_success() {
    use std::sync::Condvar;
    use std::time::{Duration, Instant};

    struct FailOnceSingleFlushWriter {
        write_entered: Arc<AtomicBool>,
        gate: Arc<(Mutex<bool>, Condvar)>,
        flush_calls: Arc<AtomicUsize>,
        failed_once: bool,
    }

    impl Write for FailOnceSingleFlushWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.write_entered.store(true, Ordering::Release);
            let (lock, cvar) = &*self.gate;
            let mut open = lock.lock().unwrap();
            while !*open {
                open = cvar.wait(open).unwrap();
            }
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            self.flush_calls.fetch_add(1, Ordering::AcqRel);
            if !self.failed_once {
                self.failed_once = true;
                return Err(io::Error::other("single sink flush failed"));
            }
            Ok(())
        }
    }

    let write_entered = Arc::new(AtomicBool::new(false));
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let flush_calls = Arc::new(AtomicUsize::new(0));

    let service = LoggerService::with_clock(Arc::new(|| 1_700_000_002_000));
    let console_id = service.console_exporter_id().unwrap();
    assert!(service.remove_exporter(console_id));

    let exporter = Arc::new(ConsoleExporter::with_writer(
        ExporterConfig::new(),
        FailOnceSingleFlushWriter {
            write_entered: Arc::clone(&write_entered),
            gate: Arc::clone(&gate),
            flush_calls: Arc::clone(&flush_calls),
            failed_once: false,
        },
    ));
    service.register_exporter(exporter.clone());

    let logger = service.logger("single");
    // Queue an info (Stdout) and an error (Stderr) record so both land in the same batch.
    // The first record triggers BufWriter buffering (small write does not flush yet), so we
    // emit a >8KiB payload for the first write to hit write() and block on the gate, then
    // queue the second write while blocked.
    let big = "x".repeat(9 * 1024);
    logger.info(vec![big.into()]);
    let wait_start = Instant::now();
    while !write_entered.load(Ordering::Acquire) {
        assert!(
            wait_start.elapsed() < Duration::from_secs(2),
            "worker did not enter write in time"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    logger.error(vec!["err-in-same-batch".into()]);

    {
        let (lock, cvar) = &*gate;
        *lock.lock().unwrap() = true;
        cvar.notify_all();
    }
    service.flush();

    // Wait briefly for the asynchronous report_error callback to settle into the buffer.
    let reports: Vec<Message> = service
        .buffer_snapshot()
        .into_iter()
        .filter(|m| m.name.as_ref() == "logger" && m.kind == LoggerType::Error)
        .collect();
    assert_eq!(
        reports.len(),
        1,
        "expected single sink flush failure to be reported, got {reports:?}"
    );
    assert!(format!("{:?}", reports[0].args).contains("single sink flush failed"));

    // Only one flush for the batch (plus possibly one from explicit service.flush() which had
    // no extra writes, never two flushes per batch). In particular, flush_calls <= 2 and the
    // second flush was not a duplicate stderr flush in the same batch.
    assert!(
        flush_calls.load(Ordering::Acquire) <= 2,
        "unexpected duplicate flushes: {}",
        flush_calls.load(Ordering::Acquire)
    );
}

#[test]
fn console_exporter_split_sink_settles_earlier_stderr_failure_before_newer_stdout_success() {
    use std::sync::Condvar;
    use std::time::{Duration, Instant};

    struct GatedFailStderr {
        fail_writes: Arc<AtomicBool>,
        block_next: Arc<AtomicBool>,
        entered: Arc<AtomicBool>,
        gate: Arc<(Mutex<bool>, Condvar)>,
    }

    impl Write for GatedFailStderr {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.block_next.swap(false, Ordering::AcqRel) {
                self.entered.store(true, Ordering::Release);
                let (lock, cvar) = &*self.gate;
                let mut open = lock.lock().unwrap();
                while !*open {
                    open = cvar.wait(open).unwrap();
                }
            }
            if self.fail_writes.load(Ordering::Acquire) {
                Err(io::Error::other("stderr io failure"))
            } else {
                Ok(buf.len())
            }
        }

        fn flush(&mut self) -> io::Result<()> {
            if self.fail_writes.load(Ordering::Acquire) {
                Err(io::Error::other("stderr io failure"))
            } else {
                Ok(())
            }
        }
    }

    let fail_writes = Arc::new(AtomicBool::new(true));
    let block_next = Arc::new(AtomicBool::new(false));
    let entered = Arc::new(AtomicBool::new(false));
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let stdout_writer = SharedWriter::default();

    let service = LoggerService::with_clock(Arc::new(|| 1_700_000_003_000));
    let console_id = service.console_exporter_id().unwrap();
    assert!(service.remove_exporter(console_id));

    let exporter = Arc::new(ConsoleExporter::with_writers(
        ExporterConfig::new(),
        stdout_writer.clone(),
        GatedFailStderr {
            fail_writes: Arc::clone(&fail_writes),
            block_next: Arc::clone(&block_next),
            entered: Arc::clone(&entered),
            gate: Arc::clone(&gate),
        },
    ));
    service.register_exporter(exporter.clone());
    let logger = service.logger("split");

    // Step 1: First outage on stderr (sn=1) -> reported = Some(1).
    logger.error(vec!["first-outage".into()]);
    service.flush();
    // Step 2: Recovery on stdout (sn=2) -> success = 2 (so reported=1 < success=2).
    logger.info(vec!["recovery-ok".into()]);
    service.flush();

    let reports_before = service
        .buffer_snapshot()
        .into_iter()
        .filter(|m| m.name.as_ref() == "logger" && m.kind == LoggerType::Error)
        .count();
    assert_eq!(reports_before, 1);

    // Step 3: Queue a >8KiB stderr record (sn=3, fails) that blocks on the gate so that a
    // newer stdout record (sn=4, succeeds) is drained into the EXACT SAME worker batch.
    block_next.store(true, Ordering::Release);
    let big_err = "e".repeat(9 * 1024);
    logger.error(vec![big_err.into()]);

    let wait_start = Instant::now();
    while !entered.load(Ordering::Acquire) {
        assert!(
            wait_start.elapsed() < Duration::from_secs(2),
            "worker did not enter stderr write in time"
        );
        std::thread::sleep(Duration::from_millis(1));
    }

    // Queue newer stdout record (sn=4) while worker is inside sn=3's batch.
    logger.info(vec!["newer-stdout-ok".into()]);

    // Release gate and flush.
    {
        let (lock, cvar) = &*gate;
        *lock.lock().unwrap() = true;
        cvar.notify_all();
    }
    service.flush();

    // If on_resolve(4) ran before on_reject(3), entry.success would become 4 and reject_entry(3)
    // would suppress the error because !(1 < 4 && 4 < 3). With ascending sequence settlement,
    // on_reject(3) runs first while entry.success is still 2, so the second outage IS reported!
    let reports_after = service
        .buffer_snapshot()
        .into_iter()
        .filter(|m| m.name.as_ref() == "logger" && m.kind == LoggerType::Error)
        .count();
    assert_eq!(
        reports_after, 2,
        "expected earlier stderr failure (sn=3) to be reported before newer stdout success (sn=4)"
    );
    assert!(stdout_writer.take_string().contains("newer-stdout-ok"));
}

#[test]
fn console_exporter_backpressure_reports_failure_once_via_logger_service() {
    use std::sync::Condvar;
    use std::time::{Duration, Instant};

    struct BlockingWriter {
        entered: Arc<AtomicBool>,
        gate: Arc<(Mutex<bool>, Condvar)>,
    }

    impl Write for BlockingWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.entered.store(true, Ordering::Release);
            let (lock, cvar) = &*self.gate;
            let mut open = lock.lock().unwrap();
            while !*open {
                open = cvar.wait(open).unwrap();
            }
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let entered = Arc::new(AtomicBool::new(false));
    let gate = Arc::new((Mutex::new(false), Condvar::new()));

    let service = LoggerService::with_clock(Arc::new(|| 1_700_000_004_000));
    let console_id = service.console_exporter_id().unwrap();
    assert!(service.remove_exporter(console_id));

    let exporter = Arc::new(ConsoleExporter::with_writer_capacity(
        ExporterConfig::new(),
        BlockingWriter {
            entered: Arc::clone(&entered),
            gate: Arc::clone(&gate),
        },
        2,
    ));
    service.register_exporter(exporter.clone());

    let logger = service.logger("bp-svc");
    let big = "b".repeat(9 * 1024);
    logger.info(vec![big.into()]);
    let wait_start = Instant::now();
    while !entered.load(Ordering::Acquire) {
        assert!(
            wait_start.elapsed() < Duration::from_secs(2),
            "worker did not enter blocking writer"
        );
        std::thread::sleep(Duration::from_millis(1));
    }

    let start = Instant::now();
    for i in 0..32 {
        logger.info(vec![format!("flood-{i}").into()]);
    }
    assert!(start.elapsed() < Duration::from_secs(1));
    assert!(exporter.dropped_count() > 0);

    {
        let (lock, cvar) = &*gate;
        *lock.lock().unwrap() = true;
        cvar.notify_all();
    }
    service.flush();

    let reports: Vec<Message> = service
        .buffer_snapshot()
        .into_iter()
        .filter(|m| m.name.as_ref() == "logger" && m.kind == LoggerType::Error)
        .collect();
    assert_eq!(
        reports.len(),
        1,
        "expected backpressure outage to be reported once, got {reports:?}"
    );
    assert!(format!("{:?}", reports[0].args).contains("backpressure"));
}

#[test]
fn trace_context_parse_traceparent_validation_and_round_trip() {
    let valid = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    let ctx = TraceContext::parse_traceparent(valid).expect("valid traceparent");
    assert_eq!(ctx.trace_id_hex(), "4bf92f3577b34da6a3ce929d0e0e4736");
    assert_eq!(ctx.span_id_hex(), "00f067aa0ba902b7");
    assert_eq!(ctx.trace_flags, 0x01);
    assert_eq!(ctx.trace_flags_hex(), "01");
    assert!(ctx.is_sampled());
    assert_eq!(ctx.to_traceparent(), valid);

    let unsampled = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00";
    let ctx0 = TraceContext::parse_traceparent(unsampled).expect("unsampled traceparent");
    assert!(!ctx0.is_sampled());
    assert_eq!(ctx0.to_traceparent(), unsampled);

    // Future version (non-ff) of 55 bytes is accepted.
    let v01 = "01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    assert!(TraceContext::parse_traceparent(v01).is_some());

    // Rejections:
    // Wrong lengths
    assert!(TraceContext::parse_traceparent("").is_none());
    assert!(
        TraceContext::parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-0")
            .is_none()
    );
    assert!(
        TraceContext::parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-010")
            .is_none()
    );
    // Invalid separators
    assert!(
        TraceContext::parse_traceparent("00_4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
            .is_none()
    );
    assert!(
        TraceContext::parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736/00f067aa0ba902b7-01")
            .is_none()
    );
    assert!(
        TraceContext::parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7:01")
            .is_none()
    );
    // Uppercase hex (non-lowercase)
    assert!(
        TraceContext::parse_traceparent("00-4BF92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
            .is_none()
    );
    assert!(
        TraceContext::parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00F067aa0ba902b7-01")
            .is_none()
    );
    assert!(
        TraceContext::parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-0A")
            .is_none()
    );
    // Invalid hex character
    assert!(
        TraceContext::parse_traceparent("00-4gf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
            .is_none()
    );
    // All-zero trace_id
    assert!(
        TraceContext::parse_traceparent("00-00000000000000000000000000000000-00f067aa0ba902b7-01")
            .is_none()
    );
    // All-zero span_id
    assert!(
        TraceContext::parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01")
            .is_none()
    );
    // Forbidden version ff
    assert!(
        TraceContext::parse_traceparent("ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
            .is_none()
    );
}

#[tokio::test]
async fn async_scope_trace_context_attaches_fields_in_message_json_pretty_and_postcard() {
    let ctx =
        TraceContext::parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
            .unwrap();
    let inner_ctx =
        TraceContext::parse_traceparent("00-11111111111111111111111111111111-2222222222222222-00")
            .unwrap();

    let service = LoggerService::with_clock(Arc::new(|| 1_700_000_005_000));
    let console_id = service.console_exporter_id().unwrap();
    assert!(service.remove_exporter(console_id));

    let json_writer = SharedWriter::default();
    let pretty_writer = SharedWriter::default();
    service.register_exporter(Arc::new(ConsoleExporter::with_writer(
        ExporterConfig::new().with_format(OutputFormat::Json),
        json_writer.clone(),
    )));
    service.register_exporter(Arc::new(ConsoleExporter::with_writer(
        ExporterConfig::new().with_format(OutputFormat::Pretty),
        pretty_writer.clone(),
    )));

    let logger = service.logger("http");

    // Outside scope: no trace context attached.
    assert_eq!(current_trace_context(), None);
    logger.info(vec!["outside".into()]);

    // Inside async scope: trace fields attached automatically across await points.
    scope_trace_context(ctx, async {
        assert_eq!(current_trace_context(), Some(ctx));
        tokio::task::yield_now().await;
        logger.info(vec!["inside-async".into()]);

        // Sync override inside async scope restores outer async context on exit.
        with_sync_trace_context(inner_ctx, || {
            assert_eq!(current_trace_context(), Some(inner_ctx));
            logger.info(vec!["inside-sync-override".into()]);
        });
        assert_eq!(current_trace_context(), Some(ctx));
    })
    .await;

    // Spawned task with trace context.
    let spawned_logger = logger.clone();
    spawn_with_trace_context(ctx, async move {
        spawned_logger.info(vec!["from-spawned-task".into()]);
    })
    .await
    .unwrap();

    assert_eq!(current_trace_context(), None);
    service.flush();

    let buf = service.buffer_snapshot();
    assert_eq!(buf.len(), 4);

    // 0: outside
    assert_eq!(buf[0].trace_id, None);
    assert_eq!(buf[0].span_id, None);
    assert_eq!(buf[0].trace_flags, None);

    // 1: inside-async
    assert_eq!(
        buf[1].trace_id.as_deref(),
        Some("4bf92f3577b34da6a3ce929d0e0e4736")
    );
    assert_eq!(buf[1].span_id.as_deref(), Some("00f067aa0ba902b7"));
    assert_eq!(buf[1].trace_flags, Some(1));

    // 2: inside-sync-override
    assert_eq!(
        buf[2].trace_id.as_deref(),
        Some("11111111111111111111111111111111")
    );
    assert_eq!(buf[2].span_id.as_deref(), Some("2222222222222222"));
    assert_eq!(buf[2].trace_flags, Some(0));

    // 3: from-spawned-task
    assert_eq!(
        buf[3].trace_id.as_deref(),
        Some("4bf92f3577b34da6a3ce929d0e0e4736")
    );
    assert_eq!(buf[3].span_id.as_deref(), Some("00f067aa0ba902b7"));
    assert_eq!(buf[3].trace_flags, Some(1));

    // Verify JSON output omits trace fields when None and includes them when Some.
    let json_text = json_writer.take_string();
    let json_lines: Vec<serde_json::Value> = json_text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(json_lines.len(), 4);
    assert!(json_lines[0].get("trace_id").is_none());
    assert!(json_lines[0].get("span_id").is_none());
    assert!(json_lines[0].get("trace_flags").is_none());
    assert_eq!(
        json_lines[1]["trace_id"],
        "4bf92f3577b34da6a3ce929d0e0e4736"
    );
    assert_eq!(json_lines[1]["span_id"], "00f067aa0ba902b7");
    assert_eq!(json_lines[1]["trace_flags"], 1);

    // Verify pretty output omits trace fields when None and includes them when Some.
    let pretty_text = pretty_writer.take_string();
    let pretty_lines: Vec<&str> = pretty_text.lines().collect();
    assert_eq!(pretty_lines[0], "[I] http outside");
    assert_eq!(
        pretty_lines[1],
        "[I] http inside-async trace_id=4bf92f3577b34da6a3ce929d0e0e4736 span_id=00f067aa0ba902b7 trace_flags=01"
    );

    // Verify postcard round-trip preserves trace fields.
    let encoded = buf[1].to_postcard().unwrap();
    let decoded = Message::from_postcard(&encoded).unwrap();
    assert_eq!(decoded, buf[1]);
}

#[test]
fn logger_with_trace_context_explicit_attachment_inheritance_and_override() {
    let ambient =
        TraceContext::parse_traceparent("00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb-00")
            .unwrap();
    let explicit =
        TraceContext::parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
            .unwrap();

    let service = LoggerService::with_clock(Arc::new(|| 1_700_000_006_000));
    let console_id = service.console_exporter_id().unwrap();
    assert!(service.remove_exporter(console_id));

    let parent = service.logger("svc");
    let bound = parent.with_trace_context(explicit);
    let child = bound.child([("req", LogValue::from("r1"))]);
    let cleared = bound.without_trace_context();

    // Parent was not mutated.
    assert_eq!(parent.trace_context, None);
    assert_eq!(bound.trace_context, Some(explicit));
    assert_eq!(child.trace_context, Some(explicit));
    assert_eq!(cleared.trace_context, None);

    // Explicit trace context works without any ambient scope.
    bound.info(vec!["explicit-only".into()]);
    child.info(vec!["child-inherits".into()]);

    // Explicit trace context overrides ambient scope; cleared logger falls back to ambient.
    with_sync_trace_context(ambient, || {
        bound.info(vec!["explicit-wins".into()]);
        cleared.info(vec!["falls-back-to-ambient".into()]);
    });

    let buf = service.buffer_snapshot();
    assert_eq!(buf.len(), 4);
    for msg in &buf[0..3] {
        assert_eq!(
            msg.trace_id.as_deref(),
            Some("4bf92f3577b34da6a3ce929d0e0e4736")
        );
        assert_eq!(msg.span_id.as_deref(), Some("00f067aa0ba902b7"));
        assert_eq!(msg.trace_flags, Some(1));
    }
    assert_eq!(
        buf[3].trace_id.as_deref(),
        Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
    );
    assert_eq!(buf[3].span_id.as_deref(), Some("bbbbbbbbbbbbbbbb"));
    assert_eq!(buf[3].trace_flags, Some(0));
}

#[test]
fn message_serialization_backwards_compatible_for_json_and_legacy_postcard() {
    #[derive(serde::Serialize)]
    struct LegacyMessage {
        sn: u64,
        ts: u64,
        name: String,
        #[serde(rename = "type")]
        kind: LoggerType,
        level: u8,
        args: Vec<LogValue>,
        fiber: Option<String>,
        bindings: BTreeMap<String, LogValue>,
    }

    let legacy = LegacyMessage {
        sn: 7,
        ts: 1_700_000_007_000,
        name: "legacy".to_string(),
        kind: LoggerType::Info,
        level: LoggerLevel::Info.as_u8(),
        args: vec!["compat".into()],
        fiber: Some("root".to_string()),
        bindings: BTreeMap::new(),
    };

    // Legacy 8-field postcard payload decodes cleanly via Message::from_postcard.
    let legacy_bytes = postcard::to_allocvec(&legacy).unwrap();
    let decoded = Message::from_postcard(&legacy_bytes).unwrap();
    assert_eq!(decoded.sn, 7);
    assert_eq!(decoded.name.as_ref(), "legacy");
    assert_eq!(decoded.trace_id, None);
    assert_eq!(decoded.span_id, None);
    assert_eq!(decoded.trace_flags, None);

    // JSON serialization omits trace fields when None, and legacy JSON deserializes cleanly.
    let json_val = serde_json::to_value(&decoded).unwrap();
    assert!(json_val.get("trace_id").is_none());
    assert!(json_val.get("span_id").is_none());
    assert!(json_val.get("trace_flags").is_none());

    let legacy_json = serde_json::to_string(&legacy).unwrap();
    let from_legacy_json: Message = serde_json::from_str(&legacy_json).unwrap();
    assert_eq!(from_legacy_json, decoded);
}

#[test]
fn lock_free_enqueue_multithreaded_contention_zero_drops() {
    use std::sync::Barrier;
    use std::sync::atomic::AtomicUsize;

    struct LineCounterWriter {
        lines: Arc<AtomicUsize>,
    }

    impl Write for LineCounterWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let count = buf.iter().filter(|&&b| b == b'\n').count();
            self.lines.fetch_add(count, Ordering::Relaxed);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let lines = Arc::new(AtomicUsize::new(0));
    let service = LoggerService::with_clock(Arc::new(|| 1_700_000_010_000));
    service.clear_exporters();

    let exporter = Arc::new(ConsoleExporter::with_writer_capacity(
        ExporterConfig::new(),
        LineCounterWriter {
            lines: Arc::clone(&lines),
        },
        65_536,
    ));
    service.register_exporter(exporter.clone());

    let base_logger = service.logger("http").child([
        ("reqId", LogValue::from("req-123")),
        ("tenant", LogValue::from("acme")),
        ("region", LogValue::from("us-east-1")),
        ("service", LogValue::from("api-gateway")),
        ("env", LogValue::from("prod")),
    ]);

    let threads = 4usize;
    let per_thread = 5_000usize;
    let start = Arc::new(Barrier::new(threads));
    let mut handles = Vec::with_capacity(threads);

    for tid in 0..threads {
        let logger = base_logger.clone();
        let barrier = Arc::clone(&start);
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            for i in 0..per_thread {
                logger.info(vec![format!("worker {tid} msg {i}").into()]);
            }
        }));
    }

    for h in handles {
        h.join().unwrap();
    }

    service.flush();
    assert_eq!(exporter.dropped_count(), 0);
    assert_eq!(lines.load(Ordering::Acquire), threads * per_thread);
}

#[test]
fn dynamic_settlement_attachment_detachment_and_ordered_shutdown() {
    let writer = SharedWriter::default();
    let exporter = Arc::new(ConsoleExporter::with_writer(
        ExporterConfig::new(),
        writer.clone(),
    ));

    let mk_msg = |sn: u64, text: &str| Message {
        sn,
        ts: 1_700_000_011_000 + sn,
        name: Arc::from("settle"),
        kind: LoggerType::Info,
        level: LoggerLevel::Info.as_u8(),
        args: vec![text.into()],
        fiber: None,
        bindings: Arc::new(BTreeMap::new()),
        trace_id: None,
        span_id: None,
        trace_flags: None,
    };

    // Unregistered exporter has no settlement callbacks attached -> Delivered immediately.
    assert_eq!(
        exporter.export(&mk_msg(1, "unregistered")),
        ExportOutcome::Delivered
    );

    // Registering with LoggerService attaches settlement callbacks -> Pending.
    let service = LoggerService::with_clock(Arc::new(|| 1_700_000_011_000));
    service.clear_exporters();
    let id = service.register_exporter(exporter.clone());
    assert_eq!(
        exporter.export(&mk_msg(2, "registered")),
        ExportOutcome::Pending
    );
    service.flush();

    // Removing from LoggerService detaches settlement callbacks -> Delivered again.
    assert!(service.remove_exporter(id));
    assert_eq!(
        exporter.export(&mk_msg(3, "detached")),
        ExportOutcome::Delivered
    );

    // Dropping the last Arc flushes and joins cleanly in order.
    drop(exporter);
    let output = writer.take_string();
    let lines: Vec<&str> = output.lines().collect();
    assert_eq!(lines.len(), 3);
    assert!(lines[0].contains("unregistered"));
    assert!(lines[1].contains("registered"));
    assert!(lines[2].contains("detached"));
}

#[test]
fn shared_bindings_and_name_arc_reuse_with_redaction_copy_on_write() {
    let service = LoggerService::with_clock(Arc::new(|| 1_700_000_012_000));
    let console_id = service.console_exporter_id().unwrap();
    assert!(service.remove_exporter(console_id));

    let logger = service.logger("shared-meta").child([
        ("reqId", LogValue::from("req-1")),
        ("tenant", LogValue::from("acme")),
        ("region", LogValue::from("us-west")),
        ("token", LogValue::from("super-secret-value")),
        ("version", LogValue::from(2i64)),
    ]);

    // Empty child inherits exact same Arc<BTreeMap> without reallocating.
    let same_child = logger.child(std::iter::empty::<(&str, LogValue)>());
    assert!(Arc::ptr_eq(&same_child.bindings, &logger.bindings));
    assert_eq!(same_child.name, logger.name);

    // 1. No service redaction -> Message shares exact Arc<BTreeMap> and Arc<str>.
    logger.info(vec!["plain one".into()]);
    logger.info(vec!["plain two".into()]);

    // 2. Non-matching service redaction -> still shares exact Arc<BTreeMap> (no deep clone).
    service.set_redact(Some(RedactConfig::new(["nonexistent"])));
    logger.info(vec!["unmatched redact".into()]);

    // 3. Matching service redaction -> copy-on-write allocates redacted map without mutating logger.
    service.set_redact(Some(RedactConfig::new(["token"])));
    logger.info(vec!["matched redact".into()]);

    // 4. Direct mutation of public `logger.name` is respected.
    let mut renamed = logger.clone();
    renamed.name = "renamed-meta".to_string();
    renamed.info(vec!["renamed".into()]);

    let msgs = service.buffer_snapshot();
    assert_eq!(msgs.len(), 5);

    assert_eq!(msgs[0].name.as_ref(), "shared-meta");
    assert!(Arc::ptr_eq(&msgs[0].name, &msgs[1].name));
    assert!(Arc::ptr_eq(&msgs[0].name, &msgs[2].name));
    assert!(Arc::ptr_eq(&msgs[0].name, &msgs[3].name));
    assert!(Arc::ptr_eq(&msgs[0].bindings, &logger.bindings));
    assert!(Arc::ptr_eq(&msgs[1].bindings, &logger.bindings));
    assert!(Arc::ptr_eq(&msgs[2].bindings, &logger.bindings));

    assert!(!Arc::ptr_eq(&msgs[3].bindings, &logger.bindings));
    assert_eq!(
        msgs[3].bindings.get("token"),
        Some(&LogValue::from("[Redacted]"))
    );
    assert_eq!(
        logger.bindings.get("token"),
        Some(&LogValue::from("super-secret-value"))
    );
    assert_eq!(msgs[4].name.as_ref(), "renamed-meta");
}

#[test]
#[ignore = "manual release-mode throughput benchmark"]
fn bench_logger_info_throughput_1t_and_4t() {
    use std::sync::Barrier;
    use std::time::Instant;

    let run_bench = |threads: usize, total_calls: usize| -> (f64, u64) {
        let service = LoggerService::with_clock(Arc::new(|| 1_700_000_020_000));
        service.clear_exporters();
        let exporter = Arc::new(ConsoleExporter::with_writer_capacity(
            ExporterConfig::new(),
            io::sink(),
            total_calls.max(65_536),
        ));
        service.register_exporter(exporter.clone());

        let logger = service.logger("bench").child([
            ("reqId", LogValue::from("req-0001")),
            ("tenant", LogValue::from("acme-corp")),
            ("region", LogValue::from("us-east-1")),
            ("service", LogValue::from("api-gateway")),
            ("env", LogValue::from("production")),
        ]);

        // Warm up thread caches.
        logger.info(vec!["warmup".into()]);
        service.flush();

        let per_thread = total_calls / threads;
        let barrier = Arc::new(Barrier::new(threads));
        let start = Instant::now();
        if threads == 1 {
            for _ in 0..per_thread {
                logger.info(vec!["request completed".into()]);
            }
        } else {
            let mut handles = Vec::with_capacity(threads);
            for _ in 0..threads {
                let l = logger.clone();
                let b = Arc::clone(&barrier);
                handles.push(std::thread::spawn(move || {
                    // Warm up this worker's TLS sender & buffer pool before timing barrier.
                    l.info(vec!["warmup".into()]);
                    b.wait();
                    for _ in 0..per_thread {
                        l.info(vec!["request completed".into()]);
                    }
                }));
            }
            for h in handles {
                h.join().unwrap();
            }
        }
        let elapsed = start.elapsed();
        service.flush();
        let dropped = exporter.dropped_count();
        let throughput = (total_calls as f64) / elapsed.as_secs_f64();
        (throughput, dropped)
    };

    let mut t1_samples = Vec::new();
    let mut t4_samples = Vec::new();
    for _ in 0..3 {
        let (t1, d1) = run_bench(1, 100_000);
        assert_eq!(d1, 0, "1-thread benchmark dropped {d1} records");
        t1_samples.push(t1);

        let (t4, d4) = run_bench(4, 100_000);
        assert_eq!(d4, 0, "4-thread benchmark dropped {d4} records");
        t4_samples.push(t4);
    }
    t1_samples.sort_by(|a, b| a.total_cmp(b));
    t4_samples.sort_by(|a, b| a.total_cmp(b));
    eprintln!(
        "1-thread median: {:.0} logs/s (samples: {:?})",
        t1_samples[1], t1_samples
    );
    eprintln!(
        "4-thread median: {:.0} logs/s (samples: {:?})",
        t4_samples[1], t4_samples
    );
}

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use cordis_logger::{
    ConsoleExporter, Exporter, ExporterConfig, LogError, LogLevelFilter, LogValue, Logger,
    LoggerLevel, LoggerService, LoggerType, Message, OutputFormat, RedactConfig,
    detect_color_depth_from, expand_error, parse_log_level, redact_message, redact_value,
    render_json, render_pretty, resolve_env_log_filter_from, sanitize_log_text,
};
#[cfg(not(target_arch = "wasm32"))]
use cordis_logger::{FileExporter, FileExporterConfig, RotationPolicy};

#[derive(Clone, Default)]
struct SharedBuf(Arc<Mutex<Vec<u8>>>);

impl Write for SharedBuf {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

struct RecordingExporter {
    config: ExporterConfig,
    records: Mutex<Vec<Message>>,
    fail: AtomicBool,
}

impl RecordingExporter {
    fn new(config: ExporterConfig) -> Self {
        Self {
            config,
            records: Mutex::new(Vec::new()),
            fail: AtomicBool::new(false),
        }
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
    assert_eq!(parse_log_level("OFF"), Some(LoggerLevel::Off.as_u8()));
    assert_eq!(parse_log_level("error"), Some(0));
    assert_eq!(parse_log_level("Warn"), Some(1));
    assert_eq!(parse_log_level("info"), Some(2));
    assert_eq!(parse_log_level("DEBUG"), Some(3));
    assert_eq!(parse_log_level("253"), Some(253));
    assert_eq!(parse_log_level("254"), None);
    assert_eq!(parse_log_level("bogus"), None);

    let filter = LogLevelFilter::parse_strict("warn,http=debug,db::pool=error,app:auth=info")
        .expect("valid filter");
    assert_eq!(filter.default_level(), Some(LoggerLevel::Warn.as_u8()));
    assert_eq!(filter.effective_level("http"), Some(3));
    assert_eq!(filter.effective_level("http:req:v1"), Some(3));
    assert_eq!(filter.effective_level("db::pool::conn"), Some(0));
    assert_eq!(filter.effective_level("app:auth:jwt"), Some(2));
    assert_eq!(filter.effective_level("other"), Some(1));

    assert!(LogLevelFilter::parse_strict("").is_err());
    assert!(LogLevelFilter::parse_strict("=debug").is_err());
    assert!(LogLevelFilter::parse_strict("http=invalid").is_err());

    let from_env = resolve_env_log_filter_from(|k| match k {
        "CORDIS_LOG_LEVEL" => Some("error,net=debug".to_owned()),
        "LOG_LEVEL" => Some("info".to_owned()),
        _ => None,
    })
    .expect("env filter");
    assert_eq!(from_env.effective_level("net:tls"), Some(3));
    assert_eq!(from_env.effective_level("other"), Some(0));
}

#[test]
fn ring_buffer_bounds_and_lazy_sn_suppression() {
    let svc = LoggerService::new();
    if let Some(cid) = svc.console_exporter_id() {
        assert!(svc.remove_exporter(cid));
    }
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

    // Disable buffer and register an Error-only exporter; Debug/Info must not advance `sn`.
    svc.set_buffer_size(0);
    let rec = Arc::new(RecordingExporter::new(
        ExporterConfig::new().with_default_level(LoggerLevel::Error.as_u8()),
    ));
    svc.register_exporter(rec.clone());
    let before_sn = snap[2].sn;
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
    let observer = Arc::new(RecordingExporter::new(
        ExporterConfig::new().with_default_level(LoggerLevel::Debug.as_u8()),
    ));
    let flaky = Arc::new(RecordingExporter::new(
        ExporterConfig::new().with_default_level(LoggerLevel::Debug.as_u8()),
    ));
    svc.register_exporter(observer.clone());
    svc.register_exporter(flaky.clone());

    let log = svc.logger("worker");
    flaky.fail.store(true, Ordering::Relaxed);
    log.info(vec!["fail-1".into()]);
    log.info(vec!["fail-2".into()]);

    // Consecutive failures must only produce a single error report.
    let reports_first: usize = observer
        .records
        .lock()
        .unwrap()
        .iter()
        .filter(|m| m.name.as_ref() == "logger" && m.kind == LoggerType::Error)
        .count();
    assert_eq!(reports_first, 1);

    // After a successful delivery, a subsequent failure is reported again.
    flaky.fail.store(false, Ordering::Relaxed);
    log.info(vec!["ok-1".into()]);
    flaky.fail.store(true, Ordering::Relaxed);
    log.info(vec!["fail-3".into()]);
    let reports_after: usize = observer
        .records
        .lock()
        .unwrap()
        .iter()
        .filter(|m| m.name.as_ref() == "logger" && m.kind == LoggerType::Error)
        .count();
    assert_eq!(reports_after, 2);
}

#[test]
fn error_expansion_and_child_bindings() {
    let root = LogError::new("root-cause");
    let mut outer = LogError::new("outer-failure");
    outer.cause = Some(Box::new(root));
    let expanded = expand_error(&outer);
    assert_eq!(expanded.len(), 2);
    assert_eq!(expanded[0].message, "root-cause");
    assert_eq!(expanded[1].message, "outer-failure");

    let mut agg = LogError::new("aggregate");
    agg.name = "AggregateError".to_owned();
    agg.errors = vec![LogError::new("e1"), LogError::new("e2")];
    let agg_expanded = expand_error(&agg);
    assert_eq!(agg_expanded.len(), 2);
    assert_eq!(agg_expanded[0].message, "e1");
    assert_eq!(agg_expanded[1].message, "e2");

    let svc = LoggerService::new();
    if let Some(cid) = svc.console_exporter_id() {
        svc.remove_exporter(cid);
    }
    let child = svc
        .logger("http")
        .child([("req_id".to_owned(), LogValue::String("r-42".into()))]);
    child.error(vec![LogValue::Error(outer)]);
    let snap = svc.buffer_snapshot();
    assert_eq!(snap.len(), 2);
    assert_eq!(
        snap[0].bindings.get("req_id"),
        Some(&LogValue::String("r-42".into()))
    );
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn ansi_hashing_matches_js_parity_fixture() {
    use serde::Deserialize;

    #[derive(Deserialize)]
    struct Case {
        name: String,
        c16: u8,
        c256: u8,
        color1: String,
        color2: String,
        color0: String,
    }

    let raw = include_str!("fixtures/ansi_hashing_parity.json");
    let cases: Vec<Case> = sonic_rs::from_str(raw).expect("parse parity fixture");
    for case in cases {
        assert_eq!(Logger::code(&case.name, 0), None);
        assert_eq!(Logger::code(&case.name, 1), Some(case.c16), "{}", case.name);
        assert_eq!(
            Logger::code(&case.name, 2),
            Some(case.c256),
            "{}",
            case.name
        );
        assert_eq!(Logger::color(0, case.c16, &case.name, ";1"), case.color0);
        assert_eq!(Logger::color(1, case.c16, &case.name, ";1"), case.color1);
        assert_eq!(Logger::color(2, case.c256, &case.name, ";1"), case.color2);
    }
}

#[test]
fn printf_formatting_truncation_and_sanitization() {
    let mut obj = BTreeMap::new();
    obj.insert("k".to_owned(), LogValue::Int(7));
    let msg = Message {
        sn: 1,
        ts: 1_700_000_000_000,
        name: Arc::from("app"),
        kind: LoggerType::Info,
        level: LoggerLevel::Info.as_u8(),
        args: vec![
            "hello %s %d %f %o %% %c".into(),
            "world".into(),
            LogValue::Float(42.9),
            LogValue::Float(1.5),
            LogValue::Object(obj),
            "ignored-style".into(),
            "trailing".into(),
        ],
        fiber: None,
        bindings: BTreeMap::new(),
    };
    let mut cfg = ExporterConfig::new();
    assert_eq!(
        Logger::format(&cfg, &msg),
        "hello world 42 1.5 {\"k\":7} %  trailing"
    );

    cfg.max_length = Some(5);
    let multi = Message {
        args: vec!["abcdef\r\n12345\nxyz".into()],
        ..msg.clone()
    };
    assert_eq!(Logger::format(&cfg, &multi), "abcde...\n12345\nxyz");

    // Log injection neutralization.
    let injected = sanitize_log_text("ok\r\n[E] forged\x1b[31mred\x00");
    assert_eq!(injected, "ok\\r\\n[E] forged\\x1b[31mred\\u{0000}");
    assert_eq!(sanitize_log_text("clean\tline"), "clean\tline");
}

#[test]
fn redaction_covers_exact_dotted_wildcard_and_nested_arrays() {
    let cfg = RedactConfig::new(["password", "user.secret", "headers.*"]);
    let mut headers = BTreeMap::new();
    headers.insert(
        "authorization".to_owned(),
        LogValue::String("Bearer x".into()),
    );
    let mut user = BTreeMap::new();
    user.insert("secret".to_owned(), LogValue::String("s3cr3t".into()));
    user.insert("name".to_owned(), LogValue::String("alice".into()));

    let mut bindings = BTreeMap::new();
    bindings.insert("password".to_owned(), LogValue::String("pw".into()));
    bindings.insert("user".to_owned(), LogValue::Object(user));
    bindings.insert("headers".to_owned(), LogValue::Object(headers));

    let msg = Message {
        sn: 9,
        ts: 100,
        name: Arc::from("auth"),
        kind: LoggerType::Warn,
        level: LoggerLevel::Warn.as_u8(),
        args: vec![LogValue::Array(vec![LogValue::Object(BTreeMap::from([(
            "password".to_owned(),
            LogValue::String("nested-pw".into()),
        )]))])],
        fiber: None,
        bindings,
    };

    let redacted = redact_message(&msg, &cfg);
    assert_eq!(
        redacted.bindings.get("password"),
        Some(&LogValue::String("[Redacted]".into()))
    );
    let LogValue::Object(u) = redacted.bindings.get("user").unwrap() else {
        panic!("expected user object");
    };
    assert_eq!(
        u.get("secret"),
        Some(&LogValue::String("[Redacted]".into()))
    );
    assert_eq!(u.get("name"), Some(&LogValue::String("alice".into())));
    let LogValue::Object(h) = redacted.bindings.get("headers").unwrap() else {
        panic!("expected headers object");
    };
    assert_eq!(
        h.get("authorization"),
        Some(&LogValue::String("[Redacted]".into()))
    );

    let LogValue::Array(arr) = &redacted.args[0] else {
        panic!("expected array");
    };
    let LogValue::Object(inner) = &arr[0] else {
        panic!("expected inner object");
    };
    assert_eq!(
        inner.get("password"),
        Some(&LogValue::String("[Redacted]".into()))
    );

    // Max depth bound leaves deeper values untouched.
    let shallow = RedactConfig {
        max_depth: 0,
        ..cfg
    };
    let unchanged = redact_value(&msg.args[0], &shallow);
    assert_eq!(unchanged, msg.args[0]);
}

#[test]
fn color_depth_detection_and_console_formats() {
    assert_eq!(
        detect_color_depth_from(true, |k| (k == "NO_COLOR").then(|| "1".into())),
        0
    );
    assert_eq!(
        detect_color_depth_from(false, |k| (k == "FORCE_COLOR").then(|| "2".into())),
        2
    );
    assert_eq!(detect_color_depth_from(false, |_| None), 0);
    assert_eq!(
        detect_color_depth_from(true, |k| (k == "COLORTERM").then(|| "truecolor".into())),
        3
    );
    assert_eq!(
        detect_color_depth_from(true, |k| (k == "TERM").then(|| "xterm-256color".into())),
        2
    );

    let msg = Message {
        sn: 4,
        ts: 1234,
        name: Arc::from("app"),
        kind: LoggerType::Info,
        level: LoggerLevel::Info.as_u8(),
        args: vec!["ready on %d".into(), LogValue::Int(8080)],
        fiber: None,
        bindings: BTreeMap::from([("env".to_owned(), LogValue::String("prod".into()))]),
    };

    let pretty = render_pretty(&ExporterConfig::new(), &msg, true);
    assert_eq!(pretty, "[I] app ready on 8080 env=prod");

    let json_line = render_json(&ExporterConfig::new(), &msg);
    #[cfg(not(target_arch = "wasm32"))]
    {
        let parsed: sonic_rs::Value = sonic_rs::from_str(&json_line).expect("valid JSON");
        assert_eq!(parsed["type"], "info");
        assert_eq!(parsed["name"], "app");
        assert_eq!(parsed["msg"], "ready on 8080");
        assert_eq!(parsed["env"], "prod");
    }

    // ConsoleExporter writing to a custom sink in Postcard format.
    #[cfg(not(target_arch = "wasm32"))]
    {
        let sink = SharedBuf::default();
        let cfg = ExporterConfig::new().with_format(OutputFormat::Postcard);
        let exporter = ConsoleExporter::with_writer(cfg, Box::new(sink.clone()));
        exporter.export(&msg).expect("export postcard");
        exporter.flush();
        let raw = sink.0.lock().unwrap();
        let len = u32::from_be_bytes(raw[..4].try_into().unwrap()) as usize;
        let decoded = Message::from_postcard(&raw[4..4 + len]).expect("decode postcard");
        assert_eq!(decoded, msg);
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn file_exporter_formats_and_size_rotation() {
    static NEXT_ID: AtomicUsize = AtomicUsize::new(1);
    let dir = std::env::temp_dir().join(format!(
        "cordis-logger-test-{}-{}",
        std::process::id(),
        NEXT_ID.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    assert_eq!(RotationPolicy::parse("none").unwrap(), RotationPolicy::None);
    assert_eq!(
        RotationPolicy::parse("daily").unwrap(),
        RotationPolicy::Daily
    );
    assert_eq!(
        RotationPolicy::parse("size:64kb").unwrap(),
        RotationPolicy::Size(64 * 1024)
    );
    assert_eq!(
        RotationPolicy::parse("daily-or-size:1mb").unwrap(),
        RotationPolicy::DailyOrSize(1024 * 1024)
    );
    assert!(RotationPolicy::parse("size:0").is_err());
    assert!(RotationPolicy::parse("invalid").is_err());

    let log_path = dir.join("app.log");
    let cfg = FileExporterConfig::new(&log_path)
        .with_rotation(RotationPolicy::Size(40))
        .with_max_files(2)
        .with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Json));
    let exporter = FileExporter::new(cfg).expect("create file exporter");

    for i in 0..5u64 {
        let msg = Message {
            sn: i + 1,
            ts: 1_700_000_000_000 + i,
            name: Arc::from("app"),
            kind: LoggerType::Info,
            level: LoggerLevel::Info.as_u8(),
            args: vec![format!("line-{i}-payload").into()],
            fiber: None,
            bindings: BTreeMap::new(),
        };
        exporter.export(&msg).expect("write log");
    }
    exporter.flush();

    let entries: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    let rotated_count = entries.iter().filter(|n| n.starts_with("app.log.")).count();
    assert!(
        (1..=2).contains(&rotated_count),
        "expected 1..=2 rotated files, got {entries:?}"
    );
    let active = std::fs::read_to_string(&log_path).expect("read active log");
    assert!(active.contains("line-4-payload"));

    let _ = std::fs::remove_dir_all(&dir);
}

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use cordis_logger::{
    ConsoleExporter, Exporter, ExporterConfig, LogLevelFilter, LogValue, LoggerLevel,
    LoggerService, LoggerType, Message, OutputFormat, render_json, render_pretty,
};
#[cfg(not(target_arch = "wasm32"))]
use cordis_logger::{FileExporter, FileExporterConfig, RotationPolicy};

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
    assert_eq!(LoggerLevel::parse("OFF"), Some(LoggerLevel::Off));
    assert_eq!(LoggerLevel::parse("error"), Some(LoggerLevel::Error));
    assert_eq!(LoggerLevel::parse("Warn"), Some(LoggerLevel::Warn));
    assert_eq!(LoggerLevel::parse("info"), Some(LoggerLevel::Info));
    assert_eq!(LoggerLevel::parse("DEBUG"), Some(LoggerLevel::Debug));
    assert_eq!(LoggerLevel::parse("bogus"), None);

    assert_eq!(
        LogLevelFilter::parse("253").and_then(|f| f.default_level()),
        Some(253)
    );
    assert!(LogLevelFilter::parse("254").is_none());

    let filter = LogLevelFilter::parse_strict("warn,http=debug,db::pool=error,app:auth=info")
        .expect("valid filter");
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
    let rec = Arc::new(RecordingExporter::new(
        ExporterConfig::new().with_default_level(LoggerLevel::Error.as_u8()),
    ));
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
fn child_bindings_and_log_with_bindings() {
    let svc = LoggerService::new();
    if let Some(cid) = svc.console_exporter_id() {
        svc.remove_exporter(cid);
    }
    let parent = svc.logger("http");
    let child = parent.child([("req_id".to_owned(), LogValue::from("r-42"))]);
    child.warn(vec!["slow request".into()]);

    let extra = BTreeMap::from([("trace".to_owned(), LogValue::String("t-7".into()))]);
    svc.log_with_bindings(
        LoggerType::Info,
        LoggerLevel::Info.as_u8(),
        vec!["handled".into()],
        "http:api",
        Some("fiber-1"),
        None,
        &extra,
    );

    let snap = svc.buffer_snapshot();
    assert_eq!(snap.len(), 2);
    assert_eq!(snap[0].name.as_ref(), "http");
    assert_eq!(snap[0].kind, LoggerType::Warn);
    assert_eq!(
        snap[0].bindings.get("req_id"),
        Some(&LogValue::String("r-42".into()))
    );
    assert_eq!(snap[1].name.as_ref(), "http:api");
    assert_eq!(snap[1].fiber.as_deref(), Some("fiber-1"));
    assert_eq!(
        snap[1].bindings.get("trace"),
        Some(&LogValue::String("t-7".into()))
    );
}

#[test]
fn formatting_sanitization_and_postcard_round_trip() {
    assert_eq!(OutputFormat::parse("pretty"), Some(OutputFormat::Pretty));
    assert_eq!(OutputFormat::parse("JSON"), Some(OutputFormat::Json));
    assert_eq!(
        OutputFormat::parse("postcard"),
        Some(OutputFormat::Postcard)
    );
    assert_eq!(OutputFormat::parse("xml"), None);
    assert_eq!(OutputFormat::Json.as_str(), "json");

    let msg = Message {
        sn: 4,
        ts: 1234,
        name: Arc::from("app"),
        kind: LoggerType::Info,
        level: LoggerLevel::Info.as_u8(),
        args: vec!["ready on".into(), "8080".into()],
        fiber: None,
        bindings: BTreeMap::from([("env".to_owned(), LogValue::String("prod".into()))]),
    };

    assert_eq!(render_pretty(&msg), "[I] app ready on 8080 env=prod");

    // Control-character sanitization neutralizes log injection while keeping tabs.
    let injected = Message {
        name: Arc::from("app\nforged"),
        args: vec!["ok\r\n[E] forged\x1b[31mred\x00\tkeep".into()],
        bindings: BTreeMap::from([("k\r".to_owned(), LogValue::String("v\n2".into()))]),
        ..msg.clone()
    };
    assert_eq!(
        render_pretty(&injected),
        "[I] app\\nforged ok\\r\\n[E] forged\\x1b[31mred\\u{0000}\tkeep k\\r=v\\n2"
    );

    let json_line = render_json(&msg);
    let parsed: serde_json::Value = serde_json::from_str(&json_line).expect("valid JSON");
    assert_eq!(parsed["type"], "info");
    assert_eq!(parsed["name"], "app");
    assert_eq!(parsed["msg"], "ready on 8080");
    assert_eq!(parsed["env"], "prod");

    let encoded = msg.to_postcard().expect("encode postcard");
    let decoded = Message::from_postcard(&encoded).expect("decode postcard");
    assert_eq!(decoded, msg);

    let console = ConsoleExporter::with_config(
        ExporterConfig::new().with_default_level(LoggerLevel::Off.as_u8()),
    );
    assert_eq!(
        console.config().effective_level("app", None),
        LoggerLevel::Off.as_u8()
    );
    console.flush();
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn file_exporter_formats_size_and_daily_rotation() {
    static NEXT_ID: AtomicUsize = AtomicUsize::new(1);
    let make_dir = || {
        let dir = std::env::temp_dir().join(format!(
            "cordis-logger-test-{}-{}",
            std::process::id(),
            NEXT_ID.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    };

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

    // Size rotation with JSON format and max_files pruning.
    let dir = make_dir();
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
        exporter.export(&msg).expect("write json log");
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

    // Daily rotation and length-prefixed Postcard framing.
    let dir2 = make_dir();
    let postcard_path = dir2.join("events.bin");
    let cfg2 = FileExporterConfig::new(&postcard_path)
        .with_rotation(RotationPolicy::Daily)
        .with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Postcard));
    let exporter2 = FileExporter::new(cfg2).expect("create postcard file exporter");

    let day_ms: u64 = 86_400_000;
    let now_day = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        / 86_400;
    let first = Message {
        sn: 1,
        ts: now_day * day_ms + 1_000,
        name: Arc::from("app"),
        kind: LoggerType::Info,
        level: LoggerLevel::Info.as_u8(),
        args: vec!["day-0".into()],
        fiber: None,
        bindings: BTreeMap::new(),
    };
    let next_day = Message {
        sn: 2,
        ts: (now_day + 1) * day_ms + 1_000,
        args: vec!["day-1".into()],
        ..first.clone()
    };
    exporter2.export(&first).expect("write day 0");
    exporter2.export(&next_day).expect("write day 1");
    exporter2.flush();

    let entries2: Vec<_> = std::fs::read_dir(&dir2)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        entries2.iter().any(|n| n.starts_with("events.bin.")),
        "expected daily rotated file, got {entries2:?}"
    );
    let raw = std::fs::read(&postcard_path).expect("read active postcard log");
    let len = u32::from_be_bytes(raw[..4].try_into().unwrap()) as usize;
    let decoded = Message::from_postcard(&raw[4..4 + len]).expect("decode postcard");
    assert_eq!(decoded, next_day);
    let _ = std::fs::remove_dir_all(&dir2);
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
            svc.refresh_env_log_filter_from(|k| {
                (k == "CORDIS_LOG_LEVEL").then(|| rule_str.clone())
            });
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
        fiber: None,
        bindings: BTreeMap::new(),
    };

    let sink = Arc::new(Mutex::new(Vec::<u8>::new()));
    let exporter = ConsoleExporter::with_writer(
        ExporterConfig::new().with_default_level(LoggerLevel::Debug.as_u8()),
        SharedBuf(Arc::clone(&sink)),
    );

    // Debug and Info stay buffered.
    exporter
        .export(&make_msg(1, LoggerType::Debug, "d1"))
        .unwrap();
    exporter
        .export(&make_msg(2, LoggerType::Info, "i1"))
        .unwrap();
    assert!(
        sink.lock().unwrap().is_empty(),
        "Debug/Info should remain buffered"
    );

    // Warn flushes immediately (including prior buffered records).
    exporter
        .export(&make_msg(3, LoggerType::Warn, "w1"))
        .unwrap();
    let after_warn = String::from_utf8(sink.lock().unwrap().clone()).unwrap();
    assert!(after_warn.contains("d1"));
    assert!(after_warn.contains("i1"));
    assert!(after_warn.contains("w1"));
    let len_after_warn = after_warn.len();

    // Subsequent Info stays buffered until Error flushes immediately.
    exporter
        .export(&make_msg(4, LoggerType::Info, "i2"))
        .unwrap();
    assert_eq!(sink.lock().unwrap().len(), len_after_warn);
    exporter
        .export(&make_msg(5, LoggerType::Error, "e1"))
        .unwrap();
    let after_err = String::from_utf8(sink.lock().unwrap().clone()).unwrap();
    assert!(after_err.contains("i2"));
    assert!(after_err.contains("e1"));
    let len_after_err = after_err.len();

    // Explicit flush() drains buffered Info.
    exporter
        .export(&make_msg(6, LoggerType::Info, "i3"))
        .unwrap();
    assert_eq!(sink.lock().unwrap().len(), len_after_err);
    exporter.flush();
    let after_flush = String::from_utf8(sink.lock().unwrap().clone()).unwrap();
    assert!(after_flush.contains("i3"));
    let len_after_flush = after_flush.len();

    // Exceeding 8 KiB triggers automatic BufWriter flush even for Info.
    let big_payload = "x".repeat(1024);
    for sn in 7..16 {
        exporter
            .export(&make_msg(sn, LoggerType::Info, &big_payload))
            .unwrap();
    }
    assert!(
        sink.lock().unwrap().len() > len_after_flush,
        "exceeding 8 KiB should flush buffered Info writes"
    );
    exporter.flush();
    let len_before_drop = sink.lock().unwrap().len();

    // Drop drains any remaining buffered Info.
    exporter
        .export(&make_msg(100, LoggerType::Info, "final-on-drop"))
        .unwrap();
    assert_eq!(sink.lock().unwrap().len(), len_before_drop);
    drop(exporter);
    let after_drop = String::from_utf8(sink.lock().unwrap().clone()).unwrap();
    assert!(after_drop.contains("final-on-drop"));
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn concurrent_file_exporter_rotation_respects_max_files() {
    let dir = std::env::temp_dir().join(format!(
        "cordis-logger-concurrent-rot-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let log_path = dir.join("concurrent.log");
    let cfg = FileExporterConfig::new(&log_path)
        .with_rotation(RotationPolicy::Size(160))
        .with_max_files(3)
        .with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Json));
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
                    fiber: None,
                    bindings: BTreeMap::new(),
                };
                exp.export(&msg).expect("concurrent export");
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    exporter.flush();

    let rotated: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("concurrent.log."))
        .collect();
    assert!(
        (1..=3).contains(&rotated.len()),
        "expected 1..=3 rotated files, got {rotated:?}"
    );
    let active = std::fs::read_to_string(&log_path).expect("read active log");
    for line in active.lines() {
        let parsed: serde_json::Value =
            serde_json::from_str(line).expect("each active log line must be valid JSON");
        assert_eq!(parsed["name"], "worker");
    }
    let _ = std::fs::remove_dir_all(&dir);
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

    let filter = LogLevelFilter::parse_strict("silent,http=trace,db::pool=silent")
        .expect("valid trace/silent filter");
    assert_eq!(filter.default_level(), Some(LoggerLevel::Off.as_u8()));
    assert_eq!(filter.effective_level("http:req"), Some(4));
    assert_eq!(
        filter.effective_level("db::pool::conn"),
        Some(LoggerLevel::Off.as_u8())
    );
    assert_eq!(
        filter.effective_level("other"),
        Some(LoggerLevel::Off.as_u8())
    );

    let msg = Message {
        sn: 9,
        ts: 5678,
        name: Arc::from("net"),
        kind: LoggerType::Trace,
        level: LoggerLevel::Trace.as_u8(),
        args: vec!["packet".into()],
        fiber: None,
        bindings: BTreeMap::new(),
    };
    assert_eq!(render_pretty(&msg), "[T] net packet");
    let parsed: serde_json::Value =
        serde_json::from_str(&render_json(&msg)).expect("valid trace JSON");
    assert_eq!(parsed["type"], "trace");
    assert_eq!(parsed["level"], 4);
    let encoded = msg.to_postcard().expect("encode trace postcard");
    assert_eq!(
        Message::from_postcard(&encoded).expect("decode trace postcard"),
        msg
    );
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
    svc.refresh_env_log_filter_from(|k| {
        (k == "RUST_LOG").then(|| "error,http=trace,http:health=silent".to_owned())
    });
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
        fiber: Some("fiber-9".to_owned()),
        bindings: BTreeMap::from([
            ("req_id".to_owned(), LogValue::from("req-1")),
            ("tenant".to_owned(), LogValue::from("acme")),
        ]),
    };

    let encoded = msg.to_postcard().expect("encode valid postcard");
    assert_eq!(
        Message::from_postcard(&encoded).expect("decode exact postcard bytes"),
        msg
    );

    let mut with_one_trailing = encoded.clone();
    with_one_trailing.push(0x00);
    assert_eq!(
        Message::from_postcard(&with_one_trailing),
        Err(postcard::Error::DeserializeBadEncoding)
    );

    let mut with_many_trailing = encoded.clone();
    with_many_trailing.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
    assert_eq!(
        Message::from_postcard(&with_many_trailing),
        Err(postcard::Error::DeserializeBadEncoding)
    );

    assert!(Message::from_postcard(&[]).is_err());
    assert!(Message::from_postcard(&encoded[..encoded.len() - 1]).is_err());
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn file_exporter_numeric_rotation_retains_newest_past_ten_and_daily_or_size() {
    static NEXT_ID: AtomicUsize = AtomicUsize::new(100);
    let make_dir = || {
        let dir = std::env::temp_dir().join(format!(
            "cordis-logger-rot-num-{}-{}",
            std::process::id(),
            NEXT_ID.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    };

    let day_ms: u64 = 86_400_000;
    let now_day = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        / 86_400;

    // 1. Trigger 13 size rotations (seq 1..=13) with max_files(3).
    // Lexicographic sort would wrongly retain .7/.8/.9; numeric (day, seq) must retain .11/.12/.13.
    let dir = make_dir();
    let log_path = dir.join("app.log");
    let cfg = FileExporterConfig::new(&log_path)
        .with_rotation(RotationPolicy::Size(20))
        .with_max_files(3)
        .with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Pretty));
    let exporter = FileExporter::new(cfg).expect("create file exporter");

    for i in 0..14u64 {
        let msg = Message {
            sn: i + 1,
            ts: now_day * day_ms + i,
            name: Arc::from("app"),
            kind: LoggerType::Info,
            level: LoggerLevel::Info.as_u8(),
            args: vec![format!("payload-record-{i:02}-padding").into()],
            fiber: None,
            bindings: BTreeMap::new(),
        };
        exporter.export(&msg).expect("export rotated record");
    }
    exporter.flush();

    let mut rotated: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("app.log."))
        .collect();
    rotated.sort();
    let expected = vec![
        format!("app.log.{now_day}.11"),
        format!("app.log.{now_day}.12"),
        format!("app.log.{now_day}.13"),
    ];
    assert_eq!(
        rotated, expected,
        "must retain numerically newest archives 11, 12, 13"
    );
    assert!(
        std::fs::read_to_string(dir.join(format!("app.log.{now_day}.11")))
            .unwrap()
            .contains("payload-record-10")
    );
    assert!(
        std::fs::read_to_string(dir.join(format!("app.log.{now_day}.13")))
            .unwrap()
            .contains("payload-record-12")
    );
    assert!(
        std::fs::read_to_string(&log_path)
            .unwrap()
            .contains("payload-record-13")
    );
    let _ = std::fs::remove_dir_all(&dir);

    // 2. DailyOrSize across both size limit and a digit-width day rollover (now_day -> 100_000).
    let dir2 = make_dir();
    let log_path2 = dir2.join("combo.log");
    let cfg2 = FileExporterConfig::new(&log_path2)
        .with_rotation(RotationPolicy::DailyOrSize(32))
        .with_max_files(2)
        .with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Pretty));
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
            fiber: None,
            bindings: BTreeMap::new(),
        };
        exporter2.export(&msg).expect("export daily-or-size record");
    }
    exporter2.flush();

    let mut rotated2: Vec<String> = std::fs::read_dir(&dir2)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("combo.log."))
        .collect();
    rotated2.sort();
    let expected2 = vec![
        format!("combo.log.{future_day}.3"),
        format!("combo.log.{future_day}.4"),
    ];
    assert_eq!(
        rotated2, expected2,
        "must retain newest future_day archives numerically over 5-digit now_day"
    );
    let _ = std::fs::remove_dir_all(&dir2);

    // 3. max_files(0) prunes all rotated files while keeping the active file.
    let dir3 = make_dir();
    let log_path3 = dir3.join("zero.log");
    let cfg3 = FileExporterConfig::new(&log_path3)
        .with_rotation(RotationPolicy::Size(16))
        .with_max_files(0);
    let exporter3 = FileExporter::new(cfg3).expect("create zero-retention exporter");
    for i in 0..3u64 {
        let msg = Message {
            sn: i + 1,
            ts: now_day * day_ms + i,
            name: Arc::from("z"),
            kind: LoggerType::Info,
            level: LoggerLevel::Info.as_u8(),
            args: vec![format!("zero-retention-msg-{i}").into()],
            fiber: None,
            bindings: BTreeMap::new(),
        };
        exporter3.export(&msg).expect("export zero-retention");
    }
    exporter3.flush();
    let rotated3: Vec<String> = std::fs::read_dir(&dir3)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("zero.log."))
        .collect();
    assert!(
        rotated3.is_empty(),
        "max_files(0) must prune all rotated files, got {rotated3:?}"
    );
    assert!(
        std::fs::read_to_string(&log_path3)
            .unwrap()
            .contains("zero-retention-msg-2")
    );
    let _ = std::fs::remove_dir_all(&dir3);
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

    let dir =
        std::env::temp_dir().join(format!("cordis-logger-sanitize-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let pretty_file = dir.join("pretty.log");
    let json_file = dir.join("json.log");

    let console_pretty_buf = Arc::new(Mutex::new(Vec::<u8>::new()));
    let console_json_buf = Arc::new(Mutex::new(Vec::<u8>::new()));

    let svc = LoggerService::new();
    if let Some(cid) = svc.console_exporter_id() {
        svc.remove_exporter(cid);
    }
    svc.refresh_env_log_filter_from(|_| None);
    svc.register_exporter(Arc::new(ConsoleExporter::with_writer(
        ExporterConfig::new().with_format(OutputFormat::Pretty),
        SharedBuf(Arc::clone(&console_pretty_buf)),
    )));
    svc.register_exporter(Arc::new(ConsoleExporter::with_writer(
        ExporterConfig::new().with_format(OutputFormat::Json),
        SharedBuf(Arc::clone(&console_json_buf)),
    )));
    svc.register_exporter(Arc::new(
        FileExporter::new(
            FileExporterConfig::new(&pretty_file)
                .with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Pretty)),
        )
        .expect("pretty file exporter"),
    ));
    svc.register_exporter(Arc::new(
        FileExporter::new(
            FileExporterConfig::new(&json_file)
                .with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Json)),
        )
        .expect("json file exporter"),
    ));

    let logger = svc.logger("auth\n[E] forged").child([(
        "user\rkey".to_owned(),
        LogValue::from("alice\x1b[31m\x00\tok"),
    )]);
    logger.info(vec!["login\r\n[E] forged-line\x1b[0m".into()]);
    svc.flush();

    let console_pretty = String::from_utf8(console_pretty_buf.lock().unwrap().clone()).unwrap();
    let file_pretty = std::fs::read_to_string(&pretty_file).unwrap();
    assert_eq!(console_pretty, file_pretty);
    assert_eq!(
        file_pretty.lines().count(),
        1,
        "pretty output must not allow forged newlines"
    );
    assert!(!file_pretty.contains('\x1b'));
    assert!(!file_pretty.contains('\x00'));
    assert!(!file_pretty.contains('\r'));
    assert_eq!(
        file_pretty.trim_end_matches('\n'),
        "[I] auth\\n[E] forged login\\r\\n[E] forged-line\\x1b[0m user\\rkey=alice\\x1b[31m\\u{0000}\tok"
    );

    let console_json = String::from_utf8(console_json_buf.lock().unwrap().clone()).unwrap();
    let file_json = std::fs::read_to_string(&json_file).unwrap();
    assert_eq!(console_json, file_json);
    assert_eq!(
        file_json.lines().count(),
        1,
        "NDJSON output must remain a single line per record"
    );
    assert!(!file_json.contains('\x1b'));
    assert!(!file_json.contains('\x00'));
    assert!(!file_json.contains('\r'));
    let parsed: serde_json::Value =
        serde_json::from_str(file_json.trim_end_matches('\n')).expect("valid single-line JSON");
    assert_eq!(parsed["name"], "auth\n[E] forged");
    assert_eq!(parsed["msg"], "login\r\n[E] forged-line\x1b[0m");
    assert_eq!(parsed["user\rkey"], "alice\x1b[31m\x00\tok");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn conformance_child_bindings_level_parsing_and_invalid_env_fallback() {
    // Chained child loggers merge and override bindings without mutating parents.
    let svc = LoggerService::new();
    if let Some(cid) = svc.console_exporter_id() {
        svc.remove_exporter(cid);
    }
    let root = svc.logger("http");
    let c1 = root.child([
        ("req_id".to_owned(), LogValue::from("1")),
        ("region".to_owned(), LogValue::from("us-east")),
        ("version".to_owned(), LogValue::from("1")),
    ]);
    let c2 = c1.child([
        ("user".to_owned(), LogValue::from("alice")),
        ("version".to_owned(), LogValue::from("2")),
    ]);
    c1.info(vec!["parent-step".into()]);
    c2.info(vec!["child-step".into()]);

    let snap = svc.buffer_snapshot();
    assert_eq!(snap.len(), 2);
    assert_eq!(snap[0].bindings.get("version"), Some(&LogValue::from("1")));
    assert!(!snap[0].bindings.contains_key("user"));
    assert_eq!(snap[1].bindings.get("req_id"), Some(&LogValue::from("1")));
    assert_eq!(
        snap[1].bindings.get("region"),
        Some(&LogValue::from("us-east"))
    );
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
fn unique_unix_test_dir(tag: &str) -> std::path::PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "cordis-logger-nofollow-{tag}-{}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

#[cfg(unix)]
fn sample_message(sn: u64, ts: u64, text: &str) -> Message {
    Message {
        sn,
        ts,
        name: Arc::from("svc"),
        kind: LoggerType::Info,
        level: LoggerLevel::Info.as_u8(),
        args: vec![text.into()],
        fiber: None,
        bindings: BTreeMap::new(),
    }
}

#[cfg(unix)]
#[test]
fn file_exporter_new_rejects_symlink_without_modifying_target() {
    use std::os::unix::fs::symlink;

    let dir = unique_unix_test_dir("new-symlink");
    let target = dir.join("target.txt");
    let link = dir.join("app.log");
    std::fs::write(&target, "sentinel-content\n").expect("write sentinel target");
    symlink(&target, &link).expect("create symlink");

    let err = FileExporter::new(FileExporterConfig::new(&link))
        .err()
        .expect("FileExporter::new must reject symlink");
    assert_ne!(
        err.kind(),
        std::io::ErrorKind::NotFound,
        "unexpected error kind: {err}"
    );
    assert_eq!(
        std::fs::read_to_string(&target).expect("read sentinel target"),
        "sentinel-content\n",
        "symlink target must not be modified"
    );

    // Dangling symlink must also be rejected without creating its target.
    let missing_target = dir.join("missing.txt");
    let dangling = dir.join("dangling.log");
    symlink(&missing_target, &dangling).expect("create dangling symlink");
    assert!(
        FileExporter::new(FileExporterConfig::new(&dangling)).is_err(),
        "FileExporter::new must reject dangling symlink"
    );
    assert!(
        !missing_target.exists(),
        "dangling symlink target must not be created"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn file_exporter_rotation_rejects_symlink_swapped_before_rotation() {
    use std::os::unix::fs::symlink;

    let dir = unique_unix_test_dir("rotate-symlink");
    let log_path = dir.join("app.log");
    let target = dir.join("target.txt");
    std::fs::write(&target, "do-not-touch\n").expect("write sentinel target");

    let cfg = FileExporterConfig::new(&log_path)
        .with_rotation(RotationPolicy::Size(16))
        .with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Pretty));
    let exporter = FileExporter::new(cfg).expect("create regular file exporter");

    let ts = 20_000 * 86_400_000;
    exporter
        .export(&sample_message(1, ts, "initial-record-exceeding-limit"))
        .expect("initial export");
    exporter.flush();

    // Swap the regular log file with a symlink before the next rotation-triggering export.
    std::fs::remove_file(&log_path).expect("remove original log file");
    symlink(&target, &log_path).expect("place symlink at log path");

    let res = exporter.export(&sample_message(2, ts + 1, "post-swap-record"));
    assert!(
        res.is_err(),
        "rotation must reject a symlink swapped into place"
    );
    assert_eq!(
        std::fs::read_to_string(&target).expect("read sentinel target"),
        "do-not-touch\n",
        "symlink target must remain unmodified after rejected rotation"
    );

    let rotated: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("app.log."))
        .collect();
    assert!(
        rotated.is_empty(),
        "symlink must not be renamed into a rotated archive, got {rotated:?}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn file_exporter_new_rejects_non_regular_files() {
    let dir = unique_unix_test_dir("non-regular");

    // 1. Directory path must be rejected.
    let subdir = dir.join("dir.log");
    std::fs::create_dir(&subdir).expect("create subdir");
    assert!(
        FileExporter::new(FileExporterConfig::new(&subdir)).is_err(),
        "FileExporter::new must reject a directory"
    );

    // 2. Character device (/dev/null) must be rejected with InvalidInput via meta.is_file().
    let dev_null = std::path::Path::new("/dev/null");
    if dev_null.exists() {
        let err = FileExporter::new(FileExporterConfig::new(dev_null))
            .err()
            .expect("FileExporter::new must reject /dev/null");
        assert_eq!(
            err.kind(),
            std::io::ErrorKind::InvalidInput,
            "expected InvalidInput for /dev/null, got {err}"
        );
    }

    // 3. FIFO must be rejected immediately without blocking (O_NONBLOCK + is_file).
    let fifo = dir.join("pipe.log");
    let status = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .expect("invoke mkfifo");
    assert!(status.success(), "mkfifo must succeed");
    assert!(
        FileExporter::new(FileExporterConfig::new(&fifo)).is_err(),
        "FileExporter::new must reject a FIFO without blocking"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn file_exporter_rotation_recovers_after_external_removal_and_propagates_rename_errors() {
    let dir = unique_unix_test_dir("external-removal");
    let log_path = dir.join("recover.log");
    let cfg = FileExporterConfig::new(&log_path)
        .with_rotation(RotationPolicy::Size(16))
        .with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Pretty));
    let exporter = FileExporter::new(cfg).expect("create file exporter");

    let day = 20_000u64;
    let ts = day * 86_400_000;
    exporter
        .export(&sample_message(1, ts, "first-record-over-16-bytes"))
        .expect("first export");
    exporter.flush();

    // Remove the active log file externally before rotation.
    std::fs::remove_file(&log_path).expect("remove log file externally");

    exporter
        .export(&sample_message(2, ts + 1, "recovered-after-removal"))
        .expect("rotation must recover when active log was externally removed");
    exporter.flush();

    let meta = std::fs::symlink_metadata(&log_path).expect("stat recreated log");
    assert!(meta.is_file(), "recreated log path must be a regular file");
    let content = std::fs::read_to_string(&log_path).expect("read recreated log");
    assert!(
        content.contains("recovered-after-removal"),
        "recreated log must contain the post-rotation record, got {content:?}"
    );

    // Block the next rotation target (seq 2) with a non-empty directory so fs::rename fails.
    let blocking_dir = dir.join(format!("recover.log.{day}.2"));
    std::fs::create_dir(&blocking_dir).expect("create blocking dir");
    std::fs::write(blocking_dir.join("keep"), "x").expect("populate blocking dir");

    let rename_err = exporter.export(&sample_message(3, ts + 2, "blocked-rotation-record"));
    assert!(
        rename_err.is_err(),
        "unexpected fs::rename error must be propagated"
    );

    // Removing the blocker allows rotation to succeed with seq 2 (not skipped to seq 3).
    std::fs::remove_dir_all(&blocking_dir).expect("remove blocking dir");
    exporter
        .export(&sample_message(4, ts + 3, "unblocked-rotation-record"))
        .expect("rotation must succeed once blocker is removed");
    exporter.flush();
    assert!(
        blocking_dir.is_file(),
        "rotation sequence counter must not advance on failed rename; expected seq 2 archive"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

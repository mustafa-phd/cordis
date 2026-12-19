use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use cordis_logger::{
    expand_error, hyphenate, ExportOutcome, Exporter, ExporterConfig, LogError, LogValue, Logger,
    LoggerLevel, LoggerService, LoggerType, Message,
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
            if self.broken.load(Ordering::SeqCst) && message.name != "logger" {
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
            .filter(|m| m.name == "logger")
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
            .filter(|m| m.name == "logger")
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
            if message.name == "logger" {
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
            .filter(|m| m.name == "logger")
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
        .filter(|m| m.name == "logger")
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

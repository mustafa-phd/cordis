use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use cordis_logger::{
    ExportOutcome, Exporter, ExporterConfig, ExporterMeta, LogError, LogValue, LoggerLevel,
    LoggerService, Message, OutputFormat, RedactConfig, SamplingPolicy,
};

struct StaticCaptureExporter {
    config: Arc<ExporterConfig>,
    messages: Arc<Mutex<Vec<Message>>>,
    export_calls: Arc<AtomicUsize>,
}

impl StaticCaptureExporter {
    fn new(config: ExporterConfig) -> (Arc<Self>, Arc<Mutex<Vec<Message>>>, Arc<AtomicUsize>) {
        let messages = Arc::new(Mutex::new(Vec::new()));
        let export_calls = Arc::new(AtomicUsize::new(0));
        let exporter = Arc::new(Self {
            config: Arc::new(config),
            messages: Arc::clone(&messages),
            export_calls: Arc::clone(&export_calls),
        });
        (exporter, messages, export_calls)
    }
}

impl Exporter for StaticCaptureExporter {
    fn config(&self) -> Result<ExporterConfig, LogError> {
        Ok((*self.config).clone())
    }

    fn shared_config(&self) -> Result<Arc<ExporterConfig>, LogError> {
        Ok(Arc::clone(&self.config))
    }

    fn export(&self, message: &Message) -> ExportOutcome {
        self.export_calls.fetch_add(1, Ordering::Relaxed);
        self.messages.lock().unwrap().push(message.clone());
        ExportOutcome::Delivered
    }
}

struct FailingExporter {
    config: Arc<ExporterConfig>,
}

impl FailingExporter {
    fn new(config: ExporterConfig) -> Arc<Self> {
        Arc::new(Self {
            config: Arc::new(config),
        })
    }
}

impl Exporter for FailingExporter {
    fn config(&self) -> Result<ExporterConfig, LogError> {
        Ok((*self.config).clone())
    }

    fn shared_config(&self) -> Result<Arc<ExporterConfig>, LogError> {
        Ok(Arc::clone(&self.config))
    }

    fn export(&self, _message: &Message) -> ExportOutcome {
        ExportOutcome::Failed(LogError::new("sink failure"))
    }
}

#[test]
fn exporter_meta_with_sampling_policy_roundtrips_json_and_postcard() {
    let raw_with_string_level = r#"{
        "colors": 2,
        "format": "json",
        "sampling": {
            "tick_ms": 1000,
            "initial": 10,
            "thereafter": 100,
            "min_level": "warn"
        }
    }"#;
    let meta: ExporterMeta = sonic_rs::from_str(raw_with_string_level).unwrap();
    assert_eq!(meta.format, OutputFormat::Json);
    assert_eq!(
        meta.sampling,
        Some(SamplingPolicy {
            tick_ms: 1_000,
            initial: 10,
            thereafter: 100,
            min_level: Some(LoggerLevel::Warn.as_u8()),
        })
    );

    let bytes = postcard::to_allocvec(&meta).unwrap();
    let decoded: ExporterMeta = postcard::from_bytes(&bytes).unwrap();
    assert_eq!(decoded, meta);

    let meta_no_min = ExporterConfig::new()
        .with_sampling(SamplingPolicy::new(500, 5, 50))
        .meta;
    let bytes_no_min = postcard::to_allocvec(&meta_no_min).unwrap();
    let decoded_no_min: ExporterMeta = postcard::from_bytes(&bytes_no_min).unwrap();
    assert_eq!(decoded_no_min, meta_no_min);
    assert_eq!(decoded_no_min.sampling.unwrap().min_level, None);

    // Backwards compatibility: existing JSON without `sampling` defaults to None.
    let legacy_raw = r#"{ "colors": 0, "format": "pretty" }"#;
    let legacy_meta: ExporterMeta = sonic_rs::from_str(legacy_raw).unwrap();
    assert_eq!(legacy_meta.sampling, None);
    let legacy_bytes = postcard::to_allocvec(&legacy_meta).unwrap();
    let legacy_decoded: ExporterMeta = postcard::from_bytes(&legacy_bytes).unwrap();
    assert_eq!(legacy_decoded, legacy_meta);
}

#[test]
fn burst_sampling_emits_19_of_1000_and_resets_after_tick_ms() {
    let clock = Arc::new(AtomicU64::new(10_000));
    let clock_ref = Arc::clone(&clock);
    let service = LoggerService::with_clock(Arc::new(move || clock_ref.load(Ordering::Acquire)));
    service.clear_exporters();

    let policy = SamplingPolicy::new(1_000, 10, 100);
    let cfg = ExporterConfig::new()
        .with_default_level(LoggerLevel::Debug.as_u8())
        .with_sampling(policy);
    let (exporter, captured, _) = StaticCaptureExporter::new(cfg);
    let exporter_id = service.register_exporter(exporter);

    let logger = service.logger("api");
    for i in 1..=1_000u64 {
        logger.info(vec![LogValue::from(i as i64)]);
    }

    // Window 1: first 10 (1..=10) + 9 subsequent 100ths (110, 210, ..., 910) = 19 emitted, 981 dropped.
    let expected_indices: Vec<i64> = (1..=10).chain((110..=910).step_by(100)).collect();
    {
        let msgs = captured.lock().unwrap();
        assert_eq!(msgs.len(), 19);
        let actual_indices: Vec<i64> = msgs
            .iter()
            .map(|m| match &m.args[0] {
                LogValue::Int(n) => *n,
                other => panic!("expected Int, got {other:?}"),
            })
            .collect();
        assert_eq!(actual_indices, expected_indices);
    }
    assert_eq!(service.exporter_dropped_count(exporter_id), Some(981));
    assert_eq!(service.sequence_number(), 19);

    // Advancing clock by 999 ms stays in the same window; next event is #1001 -> dropped.
    clock.store(10_999, Ordering::Release);
    logger.info(vec![LogValue::from(1001i64)]);
    assert_eq!(captured.lock().unwrap().len(), 19);
    assert_eq!(service.exporter_dropped_count(exporter_id), Some(982));

    // Advancing clock by 1,000 ms from window start resets the window.
    clock.store(11_000, Ordering::Release);
    captured.lock().unwrap().clear();
    for i in 1..=1_000u64 {
        logger.info(vec![LogValue::from(i as i64)]);
    }
    assert_eq!(captured.lock().unwrap().len(), 19);
    assert_eq!(service.exporter_dropped_count(exporter_id), Some(982 + 981));
    assert_eq!(service.sequence_number(), 38);
}

#[test]
fn dropped_events_do_not_increment_sequence_number_or_run_redaction() {
    let clock = Arc::new(AtomicU64::new(0));
    let clock_ref = Arc::clone(&clock);
    let service = LoggerService::with_clock(Arc::new(move || clock_ref.load(Ordering::Acquire)));
    service.clear_exporters();
    service.set_redact(Some(RedactConfig::new(["secret", "nested.token"])));

    let policy = SamplingPolicy::new(1_000, 2, 0);
    let cfg = ExporterConfig::new()
        .with_default_level(LoggerLevel::Info.as_u8())
        .with_redact(RedactConfig::new(["exporter_secret"]))
        .with_sampling(policy);
    let (exporter, captured, export_calls) = StaticCaptureExporter::new(cfg);
    let exporter_id = service.register_exporter(exporter);

    let logger = service.logger("worker");
    for i in 0..50 {
        let mut obj = BTreeMap::new();
        obj.insert("secret".to_string(), LogValue::from("top-secret"));
        obj.insert("exporter_secret".to_string(), LogValue::from("exp-secret"));
        obj.insert("iter".to_string(), LogValue::from(i));
        logger.info(vec![LogValue::Object(obj)]);
    }

    // Only the first 2 events pass; the remaining 48 are shed before alloc_sn_ts and redaction.
    assert_eq!(service.sequence_number(), 2);
    assert_eq!(export_calls.load(Ordering::Relaxed), 2);
    assert_eq!(service.exporter_dropped_count(exporter_id), Some(48));

    let msgs = captured.lock().unwrap();
    assert_eq!(msgs.len(), 2);
    assert_eq!(msgs[0].sn, 1);
    assert_eq!(msgs[1].sn, 2);
    // The 2 emitted messages still had redaction applied properly.
    for msg in msgs.iter() {
        let LogValue::Object(map) = &msg.args[0] else {
            panic!("expected object");
        };
        assert_eq!(map.get("secret"), Some(&LogValue::from("[Redacted]")));
        assert_eq!(
            map.get("exporter_secret"),
            Some(&LogValue::from("[Redacted]"))
        );
    }
}

#[test]
fn per_exporter_isolation_and_dropped_counter() {
    let service = LoggerService::with_clock(Arc::new(|| 5_000));
    service.clear_exporters();

    let sampled_cfg = ExporterConfig::new()
        .with_default_level(LoggerLevel::Info.as_u8())
        .with_sampling(SamplingPolicy::new(1_000, 3, 0));
    let unsampled_cfg = ExporterConfig::new().with_default_level(LoggerLevel::Info.as_u8());

    let (sampled_exp, sampled_msgs, _) = StaticCaptureExporter::new(sampled_cfg);
    let (unsampled_exp, unsampled_msgs, _) = StaticCaptureExporter::new(unsampled_cfg);

    let sampled_id = service.register_exporter(sampled_exp);
    let unsampled_id = service.register_exporter(unsampled_exp);

    let logger = service.logger("http");
    for i in 0..20 {
        logger.info(vec![LogValue::from(i)]);
    }

    assert_eq!(sampled_msgs.lock().unwrap().len(), 3);
    assert_eq!(unsampled_msgs.lock().unwrap().len(), 20);
    assert_eq!(service.exporter_dropped_count(sampled_id), Some(17));
    assert_eq!(service.exporter_dropped_count(unsampled_id), Some(0));
    assert_eq!(service.sequence_number(), 20);

    // Removing exporter causes dropped_count lookup to return None.
    assert!(service.remove_exporter(sampled_id));
    assert_eq!(service.exporter_dropped_count(sampled_id), None);
}

#[test]
fn internal_reports_and_more_severe_than_min_level_always_bypass_sampling() {
    let service = LoggerService::with_clock(Arc::new(|| 20_000));
    service.clear_exporters();

    // Sample Warn (1), Info (2), Debug (3) aggressively (initial = 0, thereafter = 0 -> drop all),
    // but Error (0) is strictly more severe than min_level = Warn (1), so Error must bypass.
    let policy = SamplingPolicy::new(1_000, 0, 0)
        .with_min_level_name("warn")
        .unwrap();
    let capture_cfg = ExporterConfig::new()
        .with_default_level(LoggerLevel::Debug.as_u8())
        .with_sampling(policy);
    let (capture_exp, captured, _) = StaticCaptureExporter::new(capture_cfg);
    let capture_id = service.register_exporter(capture_exp);

    let logger = service.logger("auth");
    for _ in 0..5 {
        logger.debug(vec!["debug".into()]);
        logger.info(vec!["info".into()]);
        logger.warn(vec!["warn".into()]);
        logger.error(vec!["error".into()]);
    }

    // All 5 Error logs bypass sampling; all 15 Debug/Info/Warn logs are dropped.
    assert_eq!(captured.lock().unwrap().len(), 5);
    assert!(
        captured
            .lock()
            .unwrap()
            .iter()
            .all(|m| m.level == LoggerLevel::Error.as_u8())
    );
    assert_eq!(service.exporter_dropped_count(capture_id), Some(15));

    // Now test internal failure report (is_report == true) with min_level = None and initial = 0, thereafter = 0.
    let service2 = LoggerService::with_clock(Arc::new(|| 30_000));
    service2.clear_exporters();

    let strict_policy = SamplingPolicy::new(1_000, 0, 0);
    let observer_cfg = ExporterConfig::new()
        .with_default_level(LoggerLevel::Debug.as_u8())
        .with_sampling(strict_policy);
    let (observer_exp, observed, _) = StaticCaptureExporter::new(observer_cfg);
    let observer_id = service2.register_exporter(observer_exp);

    let failing_cfg = ExporterConfig::new().with_default_level(LoggerLevel::Debug.as_u8());
    service2.register_exporter(FailingExporter::new(failing_cfg));

    // Normal error log is dropped by observer_exp (min_level = None, initial = 0),
    // delivered to failing_exp which fails and triggers an internal report (is_report == true).
    // That internal report MUST bypass observer_exp's sampling!
    service2.logger("app").error(vec!["trigger".into()]);

    assert_eq!(service2.exporter_dropped_count(observer_id), Some(1));
    let msgs = observed.lock().unwrap();
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0].name.as_ref(), "logger");
    assert_eq!(msgs[0].level, LoggerLevel::Error.as_u8());
}

#[test]
fn clock_is_not_called_redundantly_when_unsampled_or_sampled() {
    // 1. No sampling policy: clock called once per accepted event, zero times for filtered events.
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_ref = Arc::clone(&calls);
    let service = LoggerService::with_clock(Arc::new(move || {
        calls_ref.fetch_add(1, Ordering::Relaxed);
        1_000
    }));
    service.clear_exporters();

    let (exp, _, _) = StaticCaptureExporter::new(
        ExporterConfig::new().with_default_level(LoggerLevel::Info.as_u8()),
    );
    service.register_exporter(exp);

    let logger = service.logger("perf");
    logger.debug(vec!["filtered".into()]);
    assert_eq!(calls.load(Ordering::Relaxed), 0);

    logger.info(vec!["accepted".into()]);
    assert_eq!(calls.load(Ordering::Relaxed), 1);

    // 2. With sampling policy: clock is still called at most once per dispatch even when accepted.
    calls.store(0, Ordering::Relaxed);
    service.clear_exporters();
    let (sampled_exp, _, _) = StaticCaptureExporter::new(
        ExporterConfig::new()
            .with_default_level(LoggerLevel::Info.as_u8())
            .with_sampling(SamplingPolicy::new(1_000, 1, 0)),
    );
    service.register_exporter(sampled_exp);

    logger.info(vec!["first".into()]);
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    logger.info(vec!["second-dropped".into()]);
    assert_eq!(calls.load(Ordering::Relaxed), 2);
}

#[test]
fn sampling_edge_cases_and_bucket_isolation() {
    let service = LoggerService::with_clock(Arc::new(|| 0));
    service.clear_exporters();

    // tick_ms == 0 disables sampling completely.
    let (disabled_exp, disabled_msgs, _) = StaticCaptureExporter::new(
        ExporterConfig::new()
            .with_default_level(LoggerLevel::Info.as_u8())
            .with_sampling(SamplingPolicy::new(0, 0, 0)),
    );
    let disabled_id = service.register_exporter(disabled_exp);
    let logger = service.logger("edge");
    for _ in 0..10 {
        logger.info(vec!["hi".into()]);
    }
    assert_eq!(disabled_msgs.lock().unwrap().len(), 10);
    assert_eq!(service.exporter_dropped_count(disabled_id), Some(0));

    // Separate (logger_name, level) keys use separate buckets.
    service.clear_exporters();
    let (exp, msgs, _) = StaticCaptureExporter::new(
        ExporterConfig::new()
            .with_default_level(LoggerLevel::Debug.as_u8())
            .with_sampling(SamplingPolicy::new(1_000, 2, 0)),
    );
    let exp_id = service.register_exporter(exp);

    let a = service.logger("service-a");
    let b = service.logger("service-b");
    for _ in 0..5 {
        a.info(vec!["a-info".into()]);
        a.warn(vec!["a-warn".into()]);
        b.info(vec!["b-info".into()]);
    }
    // Each of the 3 (name, level) pairs gets its own initial=2 quota -> 6 emitted, 9 dropped.
    assert_eq!(msgs.lock().unwrap().len(), 6);
    assert_eq!(service.exporter_dropped_count(exp_id), Some(9));
}

#[test]
fn concurrent_multithreaded_bursts_have_no_races_or_lost_accounting() {
    let clock = Arc::new(AtomicU64::new(1_000));
    let clock_ref = Arc::clone(&clock);
    let service = LoggerService::with_clock(Arc::new(move || clock_ref.load(Ordering::Acquire)));
    service.clear_exporters();

    let cfg = ExporterConfig::new()
        .with_default_level(LoggerLevel::Info.as_u8())
        .with_sampling(SamplingPolicy::new(1_000, 10, 50));
    let (exporter, _msgs, export_calls) = StaticCaptureExporter::new(cfg);
    let exporter_id = service.register_exporter(exporter);

    let threads = 8usize;
    let per_thread = 500usize;
    let total_sent = (threads * per_thread) as u64;

    let mut handles = Vec::with_capacity(threads);
    for t in 0..threads {
        let svc = service.clone();
        let clk = Arc::clone(&clock);
        handles.push(thread::spawn(move || {
            let logger = svc.logger("concurrent-storm");
            for i in 0..per_thread {
                // Periodically advance clock across threads to stress concurrent window resets.
                if t == 0 && i % 200 == 0 && i > 0 {
                    clk.fetch_add(1_000, Ordering::AcqRel);
                }
                logger.info(vec![LogValue::from(i as i64)]);
            }
        }));
    }

    for h in handles {
        h.join().unwrap();
    }

    let emitted = export_calls.load(Ordering::Relaxed) as u64;
    let dropped = service.exporter_dropped_count(exporter_id).unwrap();
    assert_eq!(emitted + dropped, total_sent);
    assert_eq!(service.sequence_number(), emitted);
    assert!(emitted > 0);
    assert!(dropped > 0);
}

use std::collections::BTreeMap;
use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use cordis_logger::{
    ConsoleExporter, ExportOutcome, Exporter, ExporterConfig, LogError, LogValue, LoggerLevel,
    LoggerService, LoggerType, Message, RedactConfig,
};

use crate::harness::{CaptureExporter, SharedWriter};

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

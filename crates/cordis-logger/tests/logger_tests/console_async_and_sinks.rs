use std::collections::BTreeMap;
use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use cordis_logger::{
    ConsoleExporter, ExportOutcome, Exporter, ExporterConfig, LoggerLevel, LoggerService,
    LoggerType, Message, OutputFormat,
};

use crate::harness::{CaptureExporter, SharedWriter};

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

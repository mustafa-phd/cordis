use std::collections::{BTreeMap, HashSet};
use std::io::Write;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Barrier, Mutex, MutexGuard, PoisonError};

use cordis_logger::__internal::{
    BackgroundConsoleWriter, BackgroundFileWriter, ConsoleStream, NEXT_WRITER_ID, RotatingFileSink,
    THREAD_SENDER_CACHE_LIMIT, WorkerSink, acquire_byte_buffer, acquire_format_buffer,
};
use cordis_logger::{
    ConsoleExporter, ExportOutcome, Exporter, ExporterConfig, LoggerLevel, LoggerType, Message,
    RotationPolicy,
};

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[test]
fn buffer_pool_recycles_backing_allocations_in_steady_state() {
    let exporter = ConsoleExporter::with_writer(ExporterConfig::new(), std::io::sink());
    let msg = Message {
        sn: 1,
        ts: 1_700_000_000_000,
        name: Arc::from("recycle"),
        kind: LoggerType::Info,
        level: LoggerLevel::Info.as_u8(),
        args: vec!["steady-state line".into()],
        fiber: None,
        bindings: Arc::new(BTreeMap::new()),
        trace_id: None,
        span_id: None,
        trace_flags: None,
    };

    // Warm up sender cache and recycler registration.
    for _ in 0..4 {
        assert_eq!(exporter.export_pre_redacted(&msg), ExportOutcome::Delivered);
        exporter.flush();
    }

    // Track buffer pointers across 32 sequential format + flush cycles.
    let mut seen_ptrs = HashSet::new();
    let mut reuse_hits = 0usize;
    for _ in 0..32 {
        let (mut buf, recycler_id) = acquire_format_buffer();
        assert_ne!(recycler_id, 0);
        let ptr = buf.as_ptr() as usize;
        if !seen_ptrs.insert(ptr) {
            reuse_hits += 1;
        }
        exporter.render_pre_redacted_into(&msg, &mut buf);
        buf.push('\n');
        assert_eq!(
            exporter
                .write_owned_line_bytes(msg.kind, buf.into_bytes(), msg.sn, false, recycler_id,),
            ExportOutcome::Delivered
        );
        exporter.flush();
    }

    assert!(
        reuse_hits >= 28,
        "expected steady-state buffer pointer reuse across cycles, got {reuse_hits} hits across {} unique pointers",
        seen_ptrs.len()
    );
}

#[test]
fn background_writer_settlement_flag_toggles_atomically_on_attach_and_detach() {
    let writer = BackgroundConsoleWriter::spawn(
        WorkerSink::Single(std::io::BufWriter::new(Box::new(std::io::sink()))),
        64,
    );
    assert!(!writer.has_settlement_flag());

    assert_eq!(
        writer.enqueue(ConsoleStream::Stdout, b"before\n".to_vec(), 1, false, 0),
        ExportOutcome::Delivered
    );
    writer.flush();

    let resolved = Arc::new(Mutex::new(Vec::<u64>::new()));
    let resolved_cb = Arc::clone(&resolved);
    writer.attach_settlement(
        Arc::new(move |sn| lock(&resolved_cb).push(sn)),
        Arc::new(|_, _| {}),
    );
    assert!(writer.has_settlement_flag());

    assert_eq!(
        writer.enqueue(ConsoleStream::Stdout, b"attached\n".to_vec(), 2, false, 0),
        ExportOutcome::Pending
    );
    writer.flush();
    assert_eq!(*lock(&resolved), vec![2]);

    writer.detach_settlement();
    assert!(!writer.has_settlement_flag());

    assert_eq!(
        writer.enqueue(ConsoleStream::Stdout, b"detached\n".to_vec(), 3, false, 0),
        ExportOutcome::Delivered
    );
    writer.flush();
    assert_eq!(*lock(&resolved), vec![2]);

    writer.shutdown_and_join();
}

#[test]
fn background_writer_ordered_flush_and_clean_shutdown_with_cached_senders() {
    let output = Arc::new(Mutex::new(Vec::<u8>::new()));
    struct VecSink(Arc<Mutex<Vec<u8>>>);
    impl Write for VecSink {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            lock(&self.0).extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let writer = Arc::new(BackgroundConsoleWriter::spawn(
        WorkerSink::Single(std::io::BufWriter::new(Box::new(VecSink(Arc::clone(
            &output,
        ))))),
        1024,
    ));

    let done_enqueue = Arc::new(Barrier::new(4));
    let allow_exit = Arc::new(Barrier::new(4));
    let mut handles = Vec::new();
    for tid in 0..3usize {
        let w = Arc::clone(&writer);
        let b1 = Arc::clone(&done_enqueue);
        let b2 = Arc::clone(&allow_exit);
        handles.push(std::thread::spawn(move || {
            for i in 0..100usize {
                let line = format!("t{tid}-{i}\n").into_bytes();
                assert_eq!(
                    w.enqueue(
                        ConsoleStream::Stdout,
                        line,
                        (tid * 100 + i + 1) as u64,
                        false,
                        0
                    ),
                    ExportOutcome::Delivered
                );
            }
            // Keep thread alive (retaining TLS cached SyncSender) while main thread shuts down.
            b1.wait();
            b2.wait();
        }));
    }

    done_enqueue.wait();
    writer.flush();
    writer.shutdown_and_join();
    allow_exit.wait();
    for h in handles {
        h.join().unwrap();
    }

    assert_eq!(writer.dropped_count(), 0);
    let text = String::from_utf8(lock(&output).clone()).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 300);

    // Verify per-thread ordering is preserved.
    for tid in 0..3usize {
        let prefix = format!("t{tid}-");
        let seq: Vec<usize> = lines
            .iter()
            .filter_map(|line| line.strip_prefix(&prefix)?.parse::<usize>().ok())
            .collect();
        assert_eq!(seq, (0..100).collect::<Vec<_>>());
    }

    // Enqueue after shutdown must fail cleanly and increment dropped count.
    assert!(matches!(
        writer.enqueue(ConsoleStream::Stdout, b"after\n".to_vec(), 999, false, 0),
        ExportOutcome::Failed(_)
    ));
    assert_eq!(writer.dropped_count(), 1);
}

#[test]
fn repeated_tls_cache_misses_across_many_writers_drain_pending_recyclers() {
    let writer_count = THREAD_SENDER_CACHE_LIMIT + 4;

    // Exercise CONSOLE_SENDER_CACHE eviction and pending_recyclers draining.
    let console_writers: Vec<_> = (0..writer_count)
        .map(|_| {
            let sink = WorkerSink::Single(std::io::BufWriter::new(Box::new(std::io::sink())));
            BackgroundConsoleWriter::spawn(sink, 64)
        })
        .collect();
    for round in 0..12 {
        for writer in &console_writers {
            let (mut buf, recycler_id) = acquire_byte_buffer();
            buf.extend_from_slice(format!("round-{round}\n").as_bytes());
            let outcome = writer.enqueue(ConsoleStream::Stdout, buf, 0, false, recycler_id);
            assert!(matches!(outcome, ExportOutcome::Delivered));
        }
    }
    for writer in &console_writers {
        writer.flush();
        assert!(
            writer.pending_recyclers_is_empty(),
            "console pending_recyclers should be drained after flush"
        );
        assert!(!writer.has_pending_recyclers_flag());
        writer.shutdown_and_join();
    }

    // Exercise FILE_SENDER_CACHE eviction and pending_recyclers draining.
    let dir = std::env::temp_dir().join(format!(
        "cordis-logger-file-writer-cache-miss-{}",
        NEXT_WRITER_ID.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let file_writers: Vec<_> = (0..writer_count)
        .map(|i| {
            let sink =
                RotatingFileSink::open(&dir.join(format!("w{i}.log")), RotationPolicy::None, None)
                    .expect("open file sink");
            BackgroundFileWriter::spawn(sink, 64)
        })
        .collect();
    for round in 0..12 {
        for writer in &file_writers {
            let (mut buf, recycler_id) = acquire_byte_buffer();
            buf.extend_from_slice(format!("round-{round}\n").as_bytes());
            let outcome = writer.enqueue(1_700_000_000_000, buf, 0, false, recycler_id);
            assert!(matches!(outcome, ExportOutcome::Delivered));
        }
    }
    for writer in &file_writers {
        writer.flush();
        assert!(
            writer.pending_recyclers_is_empty(),
            "file pending_recyclers should be drained after flush"
        );
        assert!(!writer.has_pending_recyclers_flag());
        writer.shutdown_and_join();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

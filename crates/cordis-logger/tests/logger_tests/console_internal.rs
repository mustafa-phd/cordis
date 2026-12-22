use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier, Mutex, MutexGuard, PoisonError};

use cordis_logger::__internal::{
    BackgroundConsoleWriter, BackgroundFileWriter, ConsoleStream, RotatingFileSink, WorkerSink,
};
use cordis_logger::{ExportOutcome, RotationPolicy};

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[test]
fn background_writer_settlement_flag_toggles_atomically_on_attach_and_detach() {
    let writer = BackgroundConsoleWriter::spawn(
        WorkerSink::Single(std::io::BufWriter::new(Box::new(std::io::sink()))),
        64,
    );
    assert!(!writer.has_settlement_flag());

    assert_eq!(
        writer.enqueue(ConsoleStream::Stdout, b"before\n".to_vec(), 1, false),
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
        writer.enqueue(ConsoleStream::Stdout, b"attached\n".to_vec(), 2, false),
        ExportOutcome::Pending
    );
    writer.flush();
    assert_eq!(*lock(&resolved), vec![2]);

    writer.detach_settlement();
    assert!(!writer.has_settlement_flag());

    assert_eq!(
        writer.enqueue(ConsoleStream::Stdout, b"detached\n".to_vec(), 3, false),
        ExportOutcome::Delivered
    );
    writer.flush();
    assert_eq!(*lock(&resolved), vec![2]);

    writer.shutdown_and_join();
}

#[test]
fn background_writer_ordered_flush_and_clean_shutdown() {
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
                    ),
                    ExportOutcome::Delivered
                );
            }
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
        writer.enqueue(ConsoleStream::Stdout, b"after\n".to_vec(), 999, false),
        ExportOutcome::Failed(_)
    ));
    assert_eq!(writer.dropped_count(), 1);
}

#[test]
fn many_concurrent_console_and_file_writers_flush_and_shutdown_cleanly() {
    static NEXT_DIR_ID: AtomicU64 = AtomicU64::new(0);
    let writer_count = 12;

    let console_writers: Vec<_> = (0..writer_count)
        .map(|_| {
            let sink = WorkerSink::Single(std::io::BufWriter::new(Box::new(std::io::sink())));
            BackgroundConsoleWriter::spawn(sink, 64)
        })
        .collect();
    for round in 0..12 {
        for writer in &console_writers {
            let buf = format!("round-{round}\n").into_bytes();
            let outcome = writer.enqueue(ConsoleStream::Stdout, buf, 0, false);
            assert!(matches!(outcome, ExportOutcome::Delivered));
        }
    }
    for writer in &console_writers {
        writer.flush();
        assert_eq!(writer.dropped_count(), 0);
        writer.shutdown_and_join();
    }

    let dir = std::env::temp_dir().join(format!(
        "cordis-logger-file-writer-multi-{}-{}",
        std::process::id(),
        NEXT_DIR_ID.fetch_add(1, Ordering::Relaxed)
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
            let buf = format!("round-{round}\n").into_bytes();
            let outcome = writer.enqueue(1_700_000_000_000, buf, 0, false);
            assert!(matches!(outcome, ExportOutcome::Delivered));
        }
    }
    for (i, writer) in file_writers.iter().enumerate() {
        writer.flush();
        assert_eq!(writer.dropped_count(), 0);
        writer.shutdown_and_join();
        let content = std::fs::read_to_string(dir.join(format!("w{i}.log"))).expect("read log");
        assert_eq!(content.lines().count(), 12);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

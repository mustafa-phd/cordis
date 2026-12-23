use std::sync::Arc;
use std::sync::atomic::Ordering;

use cordis_logger::{ExporterConfig, LoggerLevel};

use crate::common::{RecordingExporter, service_without_console};

#[test]
fn exporter_failure_suppression_and_recovery() {
  let svc = service_without_console();
  let observer = Arc::new(RecordingExporter::new(ExporterConfig::new().with_default_level(LoggerLevel::Debug.as_u8())));
  let flaky = Arc::new(RecordingExporter::new(ExporterConfig::new().with_default_level(LoggerLevel::Debug.as_u8())));
  svc.register_exporter(observer.clone());
  svc.register_exporter(flaky.clone());

  let log = svc.logger("worker");
  flaky.fail.store(true, Ordering::Relaxed);
  log.info(vec!["fail-1".into()]);
  log.info(vec!["fail-2".into()]);

  // Consecutive failures must only produce a single error report.
  assert_eq!(observer.error_report_count(), 1);

  // After a successful delivery, a subsequent failure is reported again.
  flaky.fail.store(false, Ordering::Relaxed);
  log.info(vec!["ok-1".into()]);
  flaky.fail.store(true, Ordering::Relaxed);
  log.info(vec!["fail-3".into()]);
  assert_eq!(observer.error_report_count(), 2);
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
  use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
  use std::sync::{Arc, Barrier, Condvar, Mutex, mpsc};
  #[cfg(feature = "json")]
  use std::time::{Duration, Instant};

  use cordis_logger::{ConsoleExporter, Exporter, ExporterConfig, LogValue, LoggerLevel, LoggerType, Message};
  #[cfg(feature = "json")]
  use cordis_logger::{FileExporter, FileExporterConfig, OutputFormat, RotationPolicy};

  use crate::common::{RecordingExporter, make_message, service_clean, wait_until, warn_message};
  #[cfg(feature = "json")]
  use crate::common::{SharedBuf, TempDirGuard};

  #[test]
  fn console_exporter_buffers_info_debug_and_flushes_on_warn_error_flush_drop() {
    struct NotifyBuf(Arc<(Mutex<Vec<u8>>, Condvar)>);
    impl std::io::Write for NotifyBuf {
      fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let mut guard = self.0.0.lock().unwrap();
        guard.extend_from_slice(buf);
        self.0.1.notify_all();
        Ok(buf.len())
      }
      fn flush(&mut self) -> std::io::Result<()> {
        self.0.1.notify_all();
        Ok(())
      }
    }

    let wait_for_growth =
      |sink: &Arc<(Mutex<Vec<u8>>, Condvar)>, prev_len: usize| -> String { wait_until(sink, "worker write", |buf| (buf.len() > prev_len).then(|| String::from_utf8(buf.clone()).unwrap())) };

    let make = |sn: u64, kind: LoggerType, text: &str| make_message(sn, 1_700_000_000_000 + sn, "app", kind, text);
    let sink = Arc::new((Mutex::new(Vec::<u8>::new()), Condvar::new()));
    let exporter = ConsoleExporter::with_writer(ExporterConfig::new().with_default_level(LoggerLevel::Debug.as_u8()), NotifyBuf(Arc::clone(&sink)));

    // Debug and Info stay buffered.
    exporter.export(&make(1, LoggerType::Debug, "d1")).unwrap();
    exporter.export(&make(2, LoggerType::Info, "i1")).unwrap();
    assert!(sink.0.lock().unwrap().is_empty(), "Debug/Info should remain buffered");

    // Warn flushes immediately on the worker (including prior buffered records).
    exporter.export(&make(3, LoggerType::Warn, "w1")).unwrap();
    let after_warn = wait_for_growth(&sink, 0);
    assert!(after_warn.contains("d1") && after_warn.contains("i1") && after_warn.contains("w1"));
    let len_after_warn = after_warn.len();

    // Subsequent Info stays buffered until Error flushes immediately.
    exporter.export(&make(4, LoggerType::Info, "i2")).unwrap();
    assert_eq!(sink.0.lock().unwrap().len(), len_after_warn);
    exporter.export(&make(5, LoggerType::Error, "e1")).unwrap();
    let after_err = wait_for_growth(&sink, len_after_warn);
    assert!(after_err.contains("i2") && after_err.contains("e1"));
    let len_after_err = after_err.len();

    // Explicit flush() drains buffered Info synchronously.
    exporter.export(&make(6, LoggerType::Info, "i3")).unwrap();
    assert_eq!(sink.0.lock().unwrap().len(), len_after_err);
    exporter.flush();
    let after_flush = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
    assert!(after_flush.contains("i3"));
    let len_after_flush = after_flush.len();

    // Exceeding 8 KiB triggers automatic BufWriter flush even for Info.
    let big_payload = "x".repeat(1024);
    for sn in 7..16 {
      exporter.export(&make(sn, LoggerType::Info, &big_payload)).unwrap();
    }
    let after_big = wait_for_growth(&sink, len_after_flush);
    assert!(after_big.len() > len_after_flush, "exceeding 8 KiB should flush buffered Info writes");
    exporter.flush();
    let len_before_drop = sink.0.lock().unwrap().len();

    // Drop drains any remaining buffered Info synchronously.
    exporter.export(&make(100, LoggerType::Info, "final-on-drop")).unwrap();
    assert_eq!(sink.0.lock().unwrap().len(), len_before_drop);
    drop(exporter);
    let after_drop = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
    assert!(after_drop.contains("final-on-drop"));
  }

  #[cfg(feature = "json")]
  #[test]
  fn console_exporter_non_blocking_backpressure_and_drop_recovery() {
    struct GatedWriter {
      started: Arc<(Mutex<bool>, Condvar)>,
      gate: Arc<(Mutex<bool>, Condvar)>,
      output: Arc<Mutex<Vec<u8>>>,
    }
    impl std::io::Write for GatedWriter {
      fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        {
          let mut s = self.started.0.lock().unwrap();
          *s = true;
          self.started.1.notify_all();
        }
        {
          let mut open = self.gate.0.lock().unwrap();
          while !*open {
            open = self.gate.1.wait(open).unwrap();
          }
        }
        self.output.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
      }
      fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
      }
    }

    let started = Arc::new((Mutex::new(false), Condvar::new()));
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let output = Arc::new(Mutex::new(Vec::<u8>::new()));
    let writer = GatedWriter { started: Arc::clone(&started), gate: Arc::clone(&gate), output: Arc::clone(&output) };

    // Capacity = 4; Warn forces immediate flush so record #1 enters GatedWriter::write and blocks the worker.
    let exporter = ConsoleExporter::with_writer_and_capacity(ExporterConfig::new().with_format(OutputFormat::Json), writer, 4);

    exporter.export(&warn_message(1, "app", "rec-1")).expect("enqueue first record");
    wait_until(&started, "worker to enter write", |&s| s.then_some(()));

    // While the worker is blocked in write() (gate stays closed), enqueueing 20 records must return without blocking and drop overflow.
    let start = Instant::now();
    for sn in 2..=21 {
      exporter.export(&warn_message(sn, "app", &format!("rec-{sn}"))).expect("non-blocking enqueue");
    }
    assert!(start.elapsed() < Duration::from_secs(2), "export() must not block on slow writer");
    assert_eq!(exporter.dropped_count(), 16, "4 queued + 16 dropped out of 20");

    // Unblock the writer and flush to drain queued records and the drop recovery report.
    *gate.0.lock().unwrap() = true;
    gate.1.notify_all();
    exporter.flush();
    exporter.export(&warn_message(22, "app", "rec-22")).expect("enqueue recovery record");
    exporter.flush();

    let written = SharedBuf::read_utf8(&output);
    let parsed: Vec<serde_json::Value> = written.lines().map(|l| serde_json::from_str(l).expect("valid JSON line")).collect();
    assert!(
      parsed.iter().any(|v| v["name"] == "logger" && v["type"] == "warn" && v["dropped"] == 16 && v["msg"].as_str().is_some_and(|m| m.contains("16"))),
      "expected drop recovery report in output, got: {written}"
    );
    assert!(parsed.iter().any(|v| v["msg"] == "rec-22"), "expected post-recovery record in output");
  }

  #[cfg(feature = "json")]
  #[test]
  fn logger_service_flush_drains_console_and_rotating_file_exporters() {
    let dir = TempDirGuard::new("svc-flush");
    let log_path = dir.join("svc.log");
    let (console_writer, console_buf) = SharedBuf::pair();

    let svc = service_clean();
    svc.register_exporter(Arc::new(ConsoleExporter::with_writer(ExporterConfig::new().with_format(OutputFormat::Json), console_writer)));
    svc.register_exporter(Arc::new(
      FileExporter::new(FileExporterConfig::new(&log_path).with_rotation(RotationPolicy::Size(120)).with_max_files(16).with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Json)))
        .expect("create rotating file exporter"),
    ));

    let logger = svc.logger("svc:drain");
    for i in 0..10u64 {
      logger.info(vec![format!("drain-event-{i:02}").into()]);
    }
    svc.flush();

    let console_text = SharedBuf::read_utf8(&console_buf);
    assert_eq!(console_text.lines().count(), 10, "all 10 records must drain to console writer on flush()");

    let mut file_lines = Vec::new();
    for entry in std::fs::read_dir(&dir).unwrap().flatten() {
      file_lines.extend(std::fs::read_to_string(entry.path()).unwrap().lines().map(str::to_owned));
    }
    assert_eq!(file_lines.len(), 10, "all 10 records must drain across active + rotated log files on flush()");
    for i in 0..10u64 {
      let needle = format!("drain-event-{i:02}");
      assert!(console_text.contains(&needle), "console missing {needle}");
      assert!(file_lines.iter().any(|l| l.contains(&needle)), "files missing {needle}");
    }
  }

  #[test]
  fn concurrent_exporter_failure_suppression_atomic_no_duplicates() {
    struct BarrierFlakyExporter {
      fail: AtomicBool,
      barrier: Mutex<Option<Arc<Barrier>>>,
    }
    impl Exporter for BarrierFlakyExporter {
      fn config(&self) -> ExporterConfig {
        ExporterConfig::new().with_default_level(LoggerLevel::Debug.as_u8())
      }
      fn export(&self, message: &Message) -> Result<(), String> {
        if message.name.as_ref() != "logger" {
          let maybe_barrier = self.barrier.lock().unwrap().clone();
          if let Some(b) = maybe_barrier {
            b.wait();
          }
        }
        if self.fail.load(Ordering::Acquire) {
          return Err("concurrent sink failure".to_owned());
        }
        Ok(())
      }
    }

    let svc = service_clean();
    let observer = Arc::new(RecordingExporter::new(ExporterConfig::new().with_default_level(LoggerLevel::Debug.as_u8())));
    let flaky = Arc::new(BarrierFlakyExporter { fail: AtomicBool::new(true), barrier: Mutex::new(None) });
    svc.register_exporter(observer.clone());
    svc.register_exporter(flaky.clone());

    let threads = 8usize;
    for round in 1..=15usize {
      flaky.fail.store(true, Ordering::Release);
      *flaky.barrier.lock().unwrap() = Some(Arc::new(Barrier::new(threads)));

      let handles: Vec<_> = (0..threads)
        .map(|t| {
          let svc = svc.clone();
          std::thread::spawn(move || svc.logger(format!("worker-{t}")).info(vec![format!("round-{round}-t-{t}").into()]))
        })
        .collect();
      for h in handles {
        h.join().unwrap();
      }
      assert_eq!(observer.error_report_count(), round, "round {round}: concurrent failures must emit exactly one report per outage");

      // Recover with a single successful export before the next outage round.
      *flaky.barrier.lock().unwrap() = None;
      flaky.fail.store(false, Ordering::Release);
      svc.logger("recovery").info(vec![format!("ok-{round}").into()]);
    }
  }

  #[test]
  fn delayed_stale_failure_does_not_duplicate_report_or_regress_error_sn() {
    struct StagedExporter {
      gate_msg: &'static str,
      entered_tx: Mutex<Option<mpsc::Sender<()>>>,
      release_rx: Mutex<Option<mpsc::Receiver<()>>>,
      fail: AtomicBool,
    }
    impl Exporter for StagedExporter {
      fn config(&self) -> ExporterConfig {
        ExporterConfig::new().with_default_level(LoggerLevel::Debug.as_u8())
      }
      fn export(&self, message: &Message) -> Result<(), String> {
        if message.args.first().and_then(LogValue::as_str) == Some(self.gate_msg) {
          if let Some(tx) = self.entered_tx.lock().unwrap().take() {
            let _ = tx.send(());
          }
          if let Some(rx) = self.release_rx.lock().unwrap().take() {
            let _ = rx.recv();
          }
          return Err("delayed stale failure".to_owned());
        }
        if self.fail.load(Ordering::Acquire) {
          return Err("immediate failure".to_owned());
        }
        Ok(())
      }
    }

    let svc = service_clean();
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let observer = Arc::new(RecordingExporter::new(ExporterConfig::new().with_default_level(LoggerLevel::Debug.as_u8())));
    let staged = Arc::new(StagedExporter { gate_msg: "slow-fail", entered_tx: Mutex::new(Some(entered_tx)), release_rx: Mutex::new(Some(release_rx)), fail: AtomicBool::new(true) });
    svc.register_exporter(observer.clone());
    svc.register_exporter(staged.clone());

    // Thread A acquires sn=1 and blocks inside export() before failing.
    let svc_a = svc.clone();
    let handle_a = std::thread::spawn(move || svc_a.logger("worker").info(vec!["slow-fail".into()]));
    entered_rx.recv().expect("thread A must enter export()");

    // Main thread acquires sn=2, fails immediately -> sets e.err = 2 and emits 1 report.
    svc.logger("worker").info(vec!["fast-fail".into()]);
    assert_eq!(observer.error_report_count(), 1);

    // Release thread A (sn=1) to return Err: must NOT duplicate the report or regress e.err from 2 to 1.
    release_tx.send(()).unwrap();
    handle_a.join().unwrap();
    assert_eq!(observer.error_report_count(), 1, "delayed lower-sn failure must not emit duplicate report");

    // Recover with sn=4 (sn=3 was the error report), then fail on sn=5 -> emits exactly 1 new report.
    staged.fail.store(false, Ordering::Release);
    svc.logger("worker").info(vec!["recovered".into()]);
    staged.fail.store(true, Ordering::Release);
    svc.logger("worker").info(vec!["post-recovery-fail".into()]);
    assert_eq!(observer.error_report_count(), 2, "failure after recovery must emit exactly one new report");
  }

  #[test]
  fn worker_handle_concurrent_enqueue_flush_shutdown_and_last_error() {
    struct ToggleFailWriter {
      fail: Arc<AtomicBool>,
      writes: Arc<AtomicUsize>,
    }
    impl std::io::Write for ToggleFailWriter {
      fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.fail.load(Ordering::Acquire) {
          return Err(std::io::Error::other("injected write error"));
        }
        self.writes.fetch_add(1, Ordering::Relaxed);
        Ok(buf.len())
      }
      fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
      }
    }

    let fail = Arc::new(AtomicBool::new(false));
    let writes = Arc::new(AtomicUsize::new(0));
    let exporter = Arc::new(ConsoleExporter::with_writer_and_capacity(
      ExporterConfig::new().with_default_level(LoggerLevel::Info.as_u8()),
      ToggleFailWriter { fail: Arc::clone(&fail), writes: Arc::clone(&writes) },
      256,
    ));

    // Verify last_error transitions: None -> Some(err) -> None (exercising had_error tracking).
    assert!(exporter.last_error().is_none());
    fail.store(true, Ordering::Release);
    exporter.export(&warn_message(1, "worker-test", "m-1")).expect("enqueue failing record");
    exporter.flush();
    assert!(exporter.last_error().as_deref().is_some_and(|e| e.contains("injected write error")), "expected recorded error, got {:?}", exporter.last_error());

    fail.store(false, Ordering::Release);
    let surfaced = exporter.export(&warn_message(2, "worker-test", "m-2")).expect_err("latched worker error must surface on next enqueue");
    assert!(surfaced.contains("injected write error"), "expected surfaced error, got {surfaced:?}");
    exporter.flush();
    assert!(exporter.last_error().is_none(), "expected last_error cleared after Ok write, got {:?}", exporter.last_error());
    exporter.export(&warn_message(3, "worker-test", "m-3")).expect("enqueue after recovery must succeed");
    exporter.flush();

    // Multi-threaded enqueue + concurrent flush without deadlocks or panics.
    let threads = 8usize;
    let barrier = Arc::new(Barrier::new(threads + 1));
    let handles: Vec<_> = (0..threads)
      .map(|t| {
        let exp = Arc::clone(&exporter);
        let b = Arc::clone(&barrier);
        std::thread::spawn(move || {
          b.wait();
          for i in 0..200u64 {
            let msg = Arc::new(make_message((t as u64) * 1_000 + i + 10, 1_700_000_000_000 + i, "mt", LoggerType::Info, &i.to_string()));
            exp.export_shared(&msg).expect("lock-free enqueue");
            if i % 50 == 0 {
              exp.flush();
            }
          }
        })
      })
      .collect();
    barrier.wait();
    for _ in 0..5 {
      exporter.flush();
    }
    for h in handles {
      h.join().unwrap();
    }
    exporter.flush();
    assert!(exporter.last_error().is_none());
    assert!(writes.load(Ordering::Relaxed) > 0);
    drop(exporter);
  }

  #[test]
  fn console_exporter_surfaces_latched_errors_with_suppression_recovery_and_drops() {
    struct ToggleGateWriter {
      fail: Arc<AtomicBool>,
      block: Arc<AtomicBool>,
      entered: Arc<(Mutex<bool>, Condvar)>,
      gate: Arc<(Mutex<bool>, Condvar)>,
    }
    impl std::io::Write for ToggleGateWriter {
      fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.block.load(Ordering::Acquire) {
          {
            let mut e = self.entered.0.lock().unwrap();
            *e = true;
            self.entered.1.notify_all();
          }
          let mut open = self.gate.0.lock().unwrap();
          while !*open {
            open = self.gate.1.wait(open).unwrap();
          }
        }
        if self.fail.load(Ordering::Acquire) {
          return Err(std::io::Error::other("disk full"));
        }
        Ok(buf.len())
      }
      fn flush(&mut self) -> std::io::Result<()> {
        if self.fail.load(Ordering::Acquire) {
          return Err(std::io::Error::other("flush failed"));
        }
        Ok(())
      }
    }

    let fail = Arc::new(AtomicBool::new(true));
    let block = Arc::new(AtomicBool::new(false));
    let entered = Arc::new((Mutex::new(false), Condvar::new()));
    let gate = Arc::new((Mutex::new(false), Condvar::new()));

    let svc = service_clean();
    let observer = Arc::new(RecordingExporter::new(ExporterConfig::new().with_default_level(LoggerLevel::Debug.as_u8())));
    let console = Arc::new(ConsoleExporter::with_writer_and_capacity(
      ExporterConfig::new().with_default_level(LoggerLevel::Debug.as_u8()),
      ToggleGateWriter { fail: Arc::clone(&fail), block: Arc::clone(&block), entered: Arc::clone(&entered), gate: Arc::clone(&gate) },
      2,
    ));
    svc.register_exporter(observer.clone());
    svc.register_exporter(console.clone());

    let log = svc.logger("app");
    // 1. Write failure latches error; next dispatch surfaces it once and suppresses repeats.
    log.warn(vec!["fail-1".into()]);
    svc.flush();
    assert!(console.last_error().is_some());

    log.warn(vec!["fail-2".into()]);
    log.warn(vec!["fail-3".into()]);
    svc.flush();

    assert_eq!(observer.error_report_count(), 1, "consecutive latched errors must emit exactly one logger error report");
    assert!(
      observer
        .snapshot()
        .iter()
        .any(|m| m.name.as_ref() == "logger" && m.kind == LoggerType::Error && m.args.iter().any(|a| a.to_string().contains("disk full") || a.to_string().contains("flush failed"))),
      "logger error report must include latched error text"
    );

    // 2. Recovery clears latched error and resets suppression so a later outage reports again.
    fail.store(false, Ordering::Release);
    log.warn(vec!["recover-1".into()]);
    svc.flush();
    assert!(console.last_error().is_none(), "successful write must clear last_error");
    log.warn(vec!["healthy-1".into()]);
    svc.flush();

    // Trigger a second outage via buffered Info + flush failure.
    fail.store(true, Ordering::Release);
    log.info(vec!["buffered-fail".into()]);
    svc.flush();
    assert!(console.last_error().is_some(), "flush failure must latch error");
    log.warn(vec!["fail-after-recovery".into()]);
    svc.flush();
    assert_eq!(observer.error_report_count(), 2, "failure after recovery must emit a new logger error report");

    // 3. Queue-full drops while error is latched still count drops AND return Err on enqueue.
    block.store(true, Ordering::Release);
    let _ = console.export(&warn_message(100, "drop", "d-100"));
    wait_until(&entered, "worker to enter blocked write", |&e| e.then_some(()));
    for sn in 101..=106 {
      assert!(console.export(&warn_message(sn, "drop", &format!("d-{sn}"))).is_err(), "enqueue while error latched must return Err even when full");
    }
    assert!(console.dropped_count() > 0, "full queue must still increment dropped_count");

    fail.store(false, Ordering::Release);
    block.store(false, Ordering::Release);
    *gate.0.lock().unwrap() = true;
    gate.1.notify_all();
    console.flush();
    assert!(console.last_error().is_none());
  }

  #[test]
  fn console_exporter_lazy_worker_thread_spawns_only_on_first_export() {
    use cordis_logger::LoggerService;

    #[cfg(target_os = "linux")]
    fn count_console_worker_threads() -> usize {
      std::fs::read_dir("/proc/self/task")
        .expect("read /proc/self/task")
        .flatten()
        .filter(|entry| std::fs::read_to_string(entry.path().join("comm")).is_ok_and(|comm| comm.trim().starts_with("cordis-console-")))
        .count()
    }

    struct ThreadNameWriter {
      thread_name: Arc<Mutex<Option<String>>>,
      output: Arc<Mutex<Vec<u8>>>,
    }
    impl std::io::Write for ThreadNameWriter {
      fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        *self.thread_name.lock().unwrap() = std::thread::current().name().map(str::to_owned);
        self.output.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
      }
      fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
      }
    }

    // Constructing many LoggerService::new() and ConsoleExporter instances without exporting must not spawn background worker threads.
    let services: Vec<LoggerService> = (0..32).map(|_| LoggerService::new()).collect();
    let unused_exporters: Vec<ConsoleExporter> = (0..32).map(|_| ConsoleExporter::with_writer(ExporterConfig::new(), Vec::<u8>::new())).collect();
    for svc in &services {
      svc.flush();
    }
    for exp in &unused_exporters {
      assert_eq!(exp.dropped_count(), 0);
      assert!(exp.last_error().is_none());
      exp.flush();
    }
    #[cfg(target_os = "linux")]
    {
      let active = count_console_worker_threads();
      assert!(active < 16, "constructing 64 unused console exporters must not spawn cordis-console-log threads (found {active})");
    }

    // Replacing/removing default console exporters on all services also never spawns a worker thread.
    for svc in &services {
      if let Some(cid) = svc.console_exporter_id() {
        assert!(svc.remove_exporter(cid));
      }
    }
    #[cfg(target_os = "linux")]
    {
      let active = count_console_worker_threads();
      assert!(active < 16, "removing unused default console exporters must not spawn cordis-console-log threads (found {active})");
    }

    // First export on a ConsoleExporter lazily spawns the "cordis-console-log" worker thread and delivers the record.
    let thread_name = Arc::new(Mutex::new(None));
    let output = Arc::new(Mutex::new(Vec::new()));
    let exporter =
      ConsoleExporter::with_writer(ExporterConfig::new().with_default_level(LoggerLevel::Info.as_u8()), ThreadNameWriter { thread_name: Arc::clone(&thread_name), output: Arc::clone(&output) });
    assert!(thread_name.lock().unwrap().is_none());
    exporter.flush();
    assert!(thread_name.lock().unwrap().is_none(), "flush() before first export must not spawn worker");

    exporter.export(&make_message(1, 1_700_000_000_001, "lazy", LoggerType::Info, "first-record")).expect("first export spawns worker");
    exporter.flush();
    assert_eq!(thread_name.lock().unwrap().as_deref(), Some("cordis-console-log"));
    let written = String::from_utf8(output.lock().unwrap().clone()).unwrap();
    assert!(written.contains("first-record"), "expected record written by lazy worker, got: {written}");

    drop(exporter);
    drop(unused_exporters);
    drop(services);
  }
}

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
  use std::sync::{Arc, Barrier, Mutex, mpsc};

  use cordis_logger::{ConsoleExporter, Exporter, ExporterConfig, LogValue, LoggerLevel, LoggerService, LoggerType, Message};
  #[cfg(feature = "json")]
  use cordis_logger::{FileExporter, FileExporterConfig, OutputFormat};

  use crate::common::{RecordingExporter, make_message, service_clean, warn_message};
  #[cfg(feature = "json")]
  use crate::common::{SharedBuf, TempDirGuard};

  #[test]
  fn console_exporter_buffers_info_debug_and_flushes_on_warn_error_flush_drop() {
    let sink = Arc::new(Mutex::new(Vec::<u8>::new()));
    struct VecWriter(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for VecWriter {
      fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
      }
      fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
      }
    }

    let make = |sn: u64, kind: LoggerType, text: &str| make_message(sn, 1_700_000_000_000 + sn, "app", kind, text);
    let exporter = ConsoleExporter::with_writer(ExporterConfig::new().with_default_level(LoggerLevel::Debug.as_u8()), VecWriter(Arc::clone(&sink)));

    // Debug and Info stay buffered.
    exporter.export(&make(1, LoggerType::Debug, "d1")).unwrap();
    exporter.export(&make(2, LoggerType::Info, "i1")).unwrap();
    assert!(sink.lock().unwrap().is_empty(), "Debug/Info should remain buffered");

    // Warn flushes immediately (including prior buffered records).
    exporter.export(&make(3, LoggerType::Warn, "w1")).unwrap();
    let after_warn = String::from_utf8(sink.lock().unwrap().clone()).unwrap();
    assert!(after_warn.contains("d1") && after_warn.contains("i1") && after_warn.contains("w1"));
    let len_after_warn = after_warn.len();

    // Subsequent Info stays buffered until Error flushes immediately.
    exporter.export(&make(4, LoggerType::Info, "i2")).unwrap();
    assert_eq!(sink.lock().unwrap().len(), len_after_warn);
    exporter.export(&make(5, LoggerType::Error, "e1")).unwrap();
    let after_err = String::from_utf8(sink.lock().unwrap().clone()).unwrap();
    assert!(after_err.contains("i2") && after_err.contains("e1"));
    let len_after_err = after_err.len();

    // Explicit flush() drains buffered Info synchronously.
    exporter.export(&make(6, LoggerType::Info, "i3")).unwrap();
    assert_eq!(sink.lock().unwrap().len(), len_after_err);
    exporter.flush();
    let after_flush = String::from_utf8(sink.lock().unwrap().clone()).unwrap();
    assert!(after_flush.contains("i3"));
    let len_after_flush = after_flush.len();

    // Exceeding 8 KiB triggers automatic BufWriter flush even for Info.
    let big_payload = "x".repeat(1024);
    for sn in 7..16 {
      exporter.export(&make(sn, LoggerType::Info, &big_payload)).unwrap();
    }
    assert!(sink.lock().unwrap().len() > len_after_flush, "exceeding 8 KiB should flush buffered Info writes");
    exporter.flush();
    let len_before_drop = sink.lock().unwrap().len();

    // Drop drains any remaining buffered Info synchronously.
    exporter.export(&make(100, LoggerType::Info, "final-on-drop")).unwrap();
    assert_eq!(sink.lock().unwrap().len(), len_before_drop);
    drop(exporter);
    let after_drop = String::from_utf8(sink.lock().unwrap().clone()).unwrap();
    assert!(after_drop.contains("final-on-drop"));
  }

  #[cfg(feature = "json")]
  #[test]
  fn logger_service_flush_drains_console_and_file_exporters() {
    let dir = TempDirGuard::new("svc-flush");
    let log_path = dir.join("svc.log");
    let (console_writer, console_buf) = SharedBuf::pair();

    let svc = service_clean();
    svc.register_exporter(Arc::new(ConsoleExporter::with_writer(ExporterConfig::new().with_format(OutputFormat::Json), console_writer)));
    svc.register_exporter(Arc::new(FileExporter::new(FileExporterConfig::new(&log_path).with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Json))).expect("create file exporter")));

    let logger = svc.logger("svc:drain");
    for i in 0..10u64 {
      logger.info(vec![format!("drain-event-{i:02}").into()]);
    }
    svc.flush();

    let console_text = SharedBuf::read_utf8(&console_buf);
    let file_text = std::fs::read_to_string(&log_path).unwrap();
    assert_eq!(console_text.lines().count(), 10);
    assert_eq!(file_text.lines().count(), 10);
    for i in 0..10u64 {
      let needle = format!("drain-event-{i:02}");
      assert!(console_text.contains(&needle), "console missing {needle}");
      assert!(file_text.contains(&needle), "file missing {needle}");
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

    let svc_a = svc.clone();
    let handle_a = std::thread::spawn(move || svc_a.logger("worker").info(vec!["slow-fail".into()]));
    entered_rx.recv().expect("thread A must enter export()");

    svc.logger("worker").info(vec!["fast-fail".into()]);
    assert_eq!(observer.error_report_count(), 1);

    release_tx.send(()).unwrap();
    handle_a.join().unwrap();
    assert_eq!(observer.error_report_count(), 1, "delayed lower-sn failure must not emit duplicate report");

    staged.fail.store(false, Ordering::Release);
    svc.logger("worker").info(vec!["recovered".into()]);
    staged.fail.store(true, Ordering::Release);
    svc.logger("worker").info(vec!["post-recovery-fail".into()]);
    assert_eq!(observer.error_report_count(), 2, "failure after recovery must emit exactly one new report");
  }

  #[test]
  fn console_exporter_spawns_zero_worker_threads_and_tracks_last_error() {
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

    let _services: Vec<LoggerService> = (0..16).map(|_| LoggerService::new()).collect();
    #[cfg(target_os = "linux")]
    {
      let worker_threads = std::fs::read_dir("/proc/self/task")
        .expect("read /proc/self/task")
        .flatten()
        .filter(|e| std::fs::read_to_string(e.path().join("comm")).is_ok_and(|c| c.trim().starts_with("cordis-console-")))
        .count();
      assert_eq!(worker_threads, 0, "LoggerService::new() must spawn zero OS worker threads");
    }

    let fail = Arc::new(AtomicBool::new(true));
    let writes = Arc::new(AtomicUsize::new(0));
    let exporter = ConsoleExporter::with_writer(ExporterConfig::new().with_default_level(LoggerLevel::Info.as_u8()), ToggleFailWriter { fail: Arc::clone(&fail), writes: Arc::clone(&writes) });

    assert!(exporter.last_error().is_none());
    let err = exporter.export(&warn_message(1, "sync-test", "m-1")).expect_err("failing write returns Err synchronously");
    assert!(err.contains("injected write error"));
    assert!(exporter.last_error().as_deref().is_some_and(|e| e.contains("injected write error")));

    fail.store(false, Ordering::Release);
    exporter.export(&warn_message(2, "sync-test", "m-2")).expect("write after recovery succeeds");
    assert!(exporter.last_error().is_none());
    assert!(writes.load(Ordering::Relaxed) > 0);
  }
}

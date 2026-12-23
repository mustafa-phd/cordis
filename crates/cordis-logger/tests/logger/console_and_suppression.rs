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
  fn console_exporter_writes_all_levels_immediately_and_flushes_custom_buffered_writer() {
    struct CountingWriter {
      buf: Arc<Mutex<Vec<u8>>>,
      writes: Arc<AtomicUsize>,
    }
    impl std::io::Write for CountingWriter {
      fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.writes.fetch_add(1, Ordering::Relaxed);
        self.buf.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
      }
      fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
      }
    }

    let make = |sn: u64, kind: LoggerType, text: &str| make_message(sn, 1_700_000_000_000 + sn, "app", kind, text);

    // Every log level is immediately visible in a single write call before flush() or Drop.
    let sink = Arc::new(Mutex::new(Vec::<u8>::new()));
    let writes = Arc::new(AtomicUsize::new(0));
    let exporter = ConsoleExporter::with_writer(ExporterConfig::new().with_default_level(LoggerLevel::Trace.as_u8()), CountingWriter { buf: Arc::clone(&sink), writes: Arc::clone(&writes) });

    let cases =
      [(1, LoggerType::Error, "level-error"), (2, LoggerType::Warn, "level-warn"), (3, LoggerType::Info, "level-info"), (4, LoggerType::Debug, "level-debug"), (5, LoggerType::Trace, "level-trace")];
    for (idx, (sn, kind, token)) in cases.into_iter().enumerate() {
      exporter.export(&make(sn, kind, token)).unwrap();
      assert_eq!(writes.load(Ordering::Relaxed), idx + 1, "each record must issue a single write_all");
      let content = String::from_utf8(sink.lock().unwrap().clone()).unwrap();
      assert!(content.contains(token), "{kind:?} record {token} must be immediately visible before flush or drop");
    }
    drop(exporter);

    // A caller-supplied buffered writer is still flushed cleanly on flush() and Drop.
    let buffered_sink = Arc::new(Mutex::new(Vec::<u8>::new()));
    let buffered_writes = Arc::new(AtomicUsize::new(0));
    let buffered_writer = std::io::BufWriter::new(CountingWriter { buf: Arc::clone(&buffered_sink), writes: Arc::clone(&buffered_writes) });
    let buffered_exporter = ConsoleExporter::with_writer(ExporterConfig::new().with_default_level(LoggerLevel::Trace.as_u8()), buffered_writer);

    buffered_exporter.export(&make(10, LoggerType::Info, "explicit-flush-token")).unwrap();
    assert!(buffered_sink.lock().unwrap().is_empty(), "caller BufWriter holds bytes until flush");
    buffered_exporter.flush();
    assert!(String::from_utf8(buffered_sink.lock().unwrap().clone()).unwrap().contains("explicit-flush-token"));

    buffered_exporter.export(&make(11, LoggerType::Trace, "drop-flush-token")).unwrap();
    drop(buffered_exporter);
    assert!(String::from_utf8(buffered_sink.lock().unwrap().clone()).unwrap().contains("drop-flush-token"));
  }

  #[test]
  fn console_exporter_piped_stdio_immediate_visibility_and_routing() {
    use std::io::{BufRead, BufReader, Read};
    use std::process::{Command, Stdio};
    use std::time::Duration;

    const CHILD_ENV: &str = "CORDIS_LOGGER_STDIO_CHILD";

    if std::env::var_os(CHILD_ENV).is_some() {
      let exporter = ConsoleExporter::with_config(ExporterConfig::new().with_default_level(LoggerLevel::Trace.as_u8()));
      let cases = [
        (1, LoggerType::Error, "stdio-err-token"),
        (2, LoggerType::Warn, "stdio-warn-token"),
        (3, LoggerType::Info, "stdio-info-token"),
        (4, LoggerType::Debug, "stdio-debug-token"),
        (5, LoggerType::Trace, "stdio-trace-token"),
      ];
      for (sn, kind, token) in cases {
        exporter.export(&make_message(sn, 1_700_000_000_000 + sn, "pipe", kind, token)).unwrap();
      }
      // Hold exporter alive (neither flushed nor dropped) until parent closes stdin.
      let mut scratch = Vec::new();
      let _ = std::io::stdin().read_to_end(&mut scratch);
      std::mem::forget(exporter);
      std::process::exit(0);
    }

    let exe = std::env::current_exe().expect("current test binary path");
    let mut child = Command::new(exe)
      .args(["--exact", "console_and_suppression::native::console_exporter_piped_stdio_immediate_visibility_and_routing", "--nocapture"])
      .env(CHILD_ENV, "1")
      .stdin(Stdio::piped())
      .stdout(Stdio::piped())
      .stderr(Stdio::piped())
      .spawn()
      .expect("spawn piped stdio child");

    let child_stdin = child.stdin.take().expect("child stdin");
    let child_stdout = child.stdout.take().expect("child stdout");
    let child_stderr = child.stderr.take().expect("child stderr");

    let (stdout_tx, stdout_rx) = mpsc::channel();
    let stdout_handle = std::thread::spawn(move || {
      let mut reader = BufReader::new(child_stdout);
      let mut line = String::new();
      while reader.read_line(&mut line).unwrap_or(0) > 0 {
        if stdout_tx.send(std::mem::take(&mut line)).is_err() {
          break;
        }
      }
    });

    let (stderr_tx, stderr_rx) = mpsc::channel();
    let stderr_handle = std::thread::spawn(move || {
      let mut reader = BufReader::new(child_stderr);
      let mut line = String::new();
      while reader.read_line(&mut line).unwrap_or(0) > 0 {
        if stderr_tx.send(std::mem::take(&mut line)).is_err() {
          break;
        }
      }
    });

    let timeout = Duration::from_secs(5);
    let mut stdout_collected = String::new();
    let expected_stdout = ["stdio-info-token", "stdio-debug-token", "stdio-trace-token"];
    while !expected_stdout.iter().all(|t| stdout_collected.contains(t)) {
      match stdout_rx.recv_timeout(timeout) {
        Ok(line) => stdout_collected.push_str(&line),
        Err(err) => {
          let _ = child.kill();
          let _ = child.wait();
          panic!("timed out waiting for immediate stdout records before flush/drop ({err}); got: {stdout_collected:?}");
        }
      }
    }

    let mut stderr_collected = String::new();
    let expected_stderr = ["stdio-err-token", "stdio-warn-token"];
    while !expected_stderr.iter().all(|t| stderr_collected.contains(t)) {
      match stderr_rx.recv_timeout(timeout) {
        Ok(line) => stderr_collected.push_str(&line),
        Err(err) => {
          let _ = child.kill();
          let _ = child.wait();
          panic!("timed out waiting for immediate stderr records before flush/drop ({err}); got: {stderr_collected:?}");
        }
      }
    }

    // Release child after verifying immediate visibility while exporter is still live.
    drop(child_stdin);
    let status = child.wait().expect("wait for piped stdio child");
    assert!(status.success(), "child process failed with {status}");
    stdout_handle.join().unwrap();
    stderr_handle.join().unwrap();

    // Drain any remaining lines after exit to verify no cross-stream routing occurred.
    while let Ok(line) = stdout_rx.try_recv() {
      stdout_collected.push_str(&line);
    }
    while let Ok(line) = stderr_rx.try_recv() {
      stderr_collected.push_str(&line);
    }

    for token in expected_stdout {
      assert!(stdout_collected.contains(token), "stdout missing {token}");
      assert!(!stderr_collected.contains(token), "stderr must not contain stdout token {token}");
    }
    for token in expected_stderr {
      assert!(stderr_collected.contains(token), "stderr missing {token}");
      assert!(!stdout_collected.contains(token), "stdout must not contain stderr token {token}");
    }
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

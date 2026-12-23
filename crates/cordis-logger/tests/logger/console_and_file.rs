use std::sync::atomic::Ordering;

use cordis_logger::LoggerLevel;

use crate::common::{rec_exporter, service_without_console};

#[test]
fn exporter_failure_suppression_and_recovery() {
  let svc = service_without_console();
  let observer = rec_exporter(LoggerLevel::Debug);
  let flaky = rec_exporter(LoggerLevel::Debug);
  svc.register_exporter(observer.clone());
  svc.register_exporter(flaky.clone());

  let log = svc.logger("worker");
  flaky.fail.store(true, Ordering::Relaxed);
  log.info(vec!["fail-1".into()]);
  log.info(vec!["fail-2".into()]);
  assert_eq!(observer.error_report_count(), 1);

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

  use cordis_logger::{ConsoleExporter, Exporter, ExporterConfig, FileExporter, FileExporterConfig, LoggerLevel, LoggerService, LoggerType, Message, OutputFormat, RotationPolicy};

  #[cfg(feature = "json")]
  use crate::common::SharedBuf;
  use crate::common::{DAY_MS, GatingExporter, TempDirGuard, decode_postcard_frames, list_rotated, make_message, rec_exporter, service_clean};

  #[test]
  fn console_exporter_writes_all_levels_immediately_and_flushes_custom_buffered_writer() {
    struct CountingWriter(Arc<Mutex<Vec<u8>>>, Arc<AtomicUsize>);
    impl std::io::Write for CountingWriter {
      fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.1.fetch_add(1, Ordering::Relaxed);
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
      }
      fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
      }
    }

    let make = |sn, kind, text| make_message(sn, 1_700_000_000_000 + sn, "app", kind, text);
    let (sink, writes) = (Arc::new(Mutex::new(Vec::new())), Arc::new(AtomicUsize::new(0)));
    let exp = ConsoleExporter::with_writer(ExporterConfig::new().with_default_level(LoggerLevel::Trace.as_u8()), CountingWriter(Arc::clone(&sink), Arc::clone(&writes)));
    for (idx, (kind, token)) in [(LoggerType::Error, "err"), (LoggerType::Warn, "warn"), (LoggerType::Info, "info"), (LoggerType::Debug, "dbg"), (LoggerType::Trace, "trc")].into_iter().enumerate() {
      exp.export(&make(idx as u64 + 1, kind, token)).unwrap();
      assert_eq!(writes.load(Ordering::Relaxed), idx + 1);
      assert!(String::from_utf8(sink.lock().unwrap().clone()).unwrap().contains(token));
    }
    drop(exp);

    let (bsink, bwrites) = (Arc::new(Mutex::new(Vec::new())), Arc::new(AtomicUsize::new(0)));
    let bexp = ConsoleExporter::with_writer(ExporterConfig::new().with_default_level(LoggerLevel::Trace.as_u8()), std::io::BufWriter::new(CountingWriter(Arc::clone(&bsink), Arc::clone(&bwrites))));
    bexp.export(&make(10, LoggerType::Info, "explicit-flush-token")).unwrap();
    assert!(bsink.lock().unwrap().is_empty());
    bexp.flush();
    assert!(String::from_utf8(bsink.lock().unwrap().clone()).unwrap().contains("explicit-flush-token"));
    bexp.export(&make(11, LoggerType::Trace, "drop-flush-token")).unwrap();
    drop(bexp);
    assert!(String::from_utf8(bsink.lock().unwrap().clone()).unwrap().contains("drop-flush-token"));
  }

  #[test]
  fn console_exporter_piped_stdio_immediate_visibility_and_routing() {
    use std::io::{BufRead, BufReader, Read};
    use std::process::{Command, Stdio};
    use std::time::Duration;

    const CHILD_ENV: &str = "CORDIS_LOGGER_STDIO_CHILD";
    if std::env::var_os(CHILD_ENV).is_some() {
      let exp = ConsoleExporter::with_config(ExporterConfig::new().with_default_level(LoggerLevel::Trace.as_u8()));
      for (sn, (kind, tok)) in [
        (LoggerType::Error, "stdio-err-token"),
        (LoggerType::Warn, "stdio-warn-token"),
        (LoggerType::Info, "stdio-info-token"),
        (LoggerType::Debug, "stdio-debug-token"),
        (LoggerType::Trace, "stdio-trace-token"),
      ]
      .into_iter()
      .enumerate()
      {
        exp.export(&make_message(sn as u64 + 1, 1_700_000_000_000 + sn as u64, "pipe", kind, tok)).unwrap();
      }
      let mut scratch = Vec::new();
      let _ = std::io::stdin().read_to_end(&mut scratch);
      std::mem::forget(exp);
      std::process::exit(0);
    }

    fn spawn_reader<R: Read + Send + 'static>(pipe: R) -> (mpsc::Receiver<String>, std::thread::JoinHandle<()>) {
      let (tx, rx) = mpsc::channel();
      let handle = std::thread::spawn(move || {
        let mut r = BufReader::new(pipe);
        let mut line = String::new();
        while r.read_line(&mut line).unwrap_or(0) > 0 && tx.send(std::mem::take(&mut line)).is_ok() {}
      });
      (rx, handle)
    }

    let mut child = Command::new(std::env::current_exe().unwrap())
      .args(["--exact", "console_and_file::native::console_exporter_piped_stdio_immediate_visibility_and_routing", "--nocapture"])
      .env(CHILD_ENV, "1")
      .stdin(Stdio::piped())
      .stdout(Stdio::piped())
      .stderr(Stdio::piped())
      .spawn()
      .expect("spawn piped stdio child");

    let child_stdin = child.stdin.take().unwrap();
    let (out_rx, out_h) = spawn_reader(child.stdout.take().unwrap());
    let (err_rx, err_h) = spawn_reader(child.stderr.take().unwrap());
    let wait_tokens = |rx: &mpsc::Receiver<String>, expected: &[&str], label: &str, child: &mut std::process::Child| -> String {
      let mut buf = String::new();
      while !expected.iter().all(|t| buf.contains(t)) {
        match rx.recv_timeout(Duration::from_secs(5)) {
          Ok(line) => buf.push_str(&line),
          Err(err) => {
            let _ = child.kill();
            let _ = child.wait();
            panic!("timed out waiting for immediate {label} records ({err}); got: {buf:?}");
          }
        }
      }
      buf
    };

    let expected_out = ["stdio-info-token", "stdio-debug-token", "stdio-trace-token"];
    let expected_err = ["stdio-err-token", "stdio-warn-token"];
    let mut out_buf = wait_tokens(&out_rx, &expected_out, "stdout", &mut child);
    let mut err_buf = wait_tokens(&err_rx, &expected_err, "stderr", &mut child);

    drop(child_stdin);
    assert!(child.wait().unwrap().success());
    out_h.join().unwrap();
    err_h.join().unwrap();
    while let Ok(line) = out_rx.try_recv() {
      out_buf.push_str(&line);
    }
    while let Ok(line) = err_rx.try_recv() {
      err_buf.push_str(&line);
    }
    for tok in expected_out {
      assert!(out_buf.contains(tok) && !err_buf.contains(tok), "bad stdout routing for {tok}");
    }
    for tok in expected_err {
      assert!(err_buf.contains(tok) && !out_buf.contains(tok), "bad stderr routing for {tok}");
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
    svc.register_exporter(Arc::new(FileExporter::new(FileExporterConfig::new(&log_path).with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Json))).unwrap()));
    let logger = svc.logger("svc:drain");
    for i in 0..10u64 {
      logger.info(vec![format!("drain-event-{i:02}").into()]);
    }
    svc.flush();
    let (console_text, file_text) = (SharedBuf::read_utf8(&console_buf), std::fs::read_to_string(&log_path).unwrap());
    assert_eq!(console_text.lines().count(), 10);
    assert_eq!(file_text.lines().count(), 10);
    for i in 0..10u64 {
      let needle = format!("drain-event-{i:02}");
      assert!(console_text.contains(&needle) && file_text.contains(&needle));
    }
  }

  #[test]
  fn concurrent_and_delayed_exporter_failure_suppression_atomic_no_duplicates() {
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
          let barrier = self.barrier.lock().unwrap().clone();
          if let Some(b) = barrier {
            b.wait();
          }
        }
        if self.fail.load(Ordering::Acquire) { Err("concurrent sink failure".to_owned()) } else { Ok(()) }
      }
    }

    let svc = service_clean();
    let observer = rec_exporter(LoggerLevel::Debug);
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
      assert_eq!(observer.error_report_count(), round);
      *flaky.barrier.lock().unwrap() = None;
      flaky.fail.store(false, Ordering::Release);
      svc.logger("recovery").info(vec![format!("ok-{round}").into()]);
    }

    // Delayed lower-sn failure must not duplicate report or regress error sn.
    let svc2 = service_clean();
    let obs2 = rec_exporter(LoggerLevel::Debug);
    let (staged, entered_rx, release_tx) = GatingExporter::new("slow-fail", true);
    svc2.register_exporter(obs2.clone());
    svc2.register_exporter(staged.clone());

    let svc_a = svc2.clone();
    let handle_a = std::thread::spawn(move || svc_a.logger("worker").info(vec!["slow-fail".into()]));
    entered_rx.recv().unwrap();
    svc2.logger("worker").info(vec!["fast-fail".into()]);
    assert_eq!(obs2.error_report_count(), 1);
    release_tx.send(()).unwrap();
    handle_a.join().unwrap();
    assert_eq!(obs2.error_report_count(), 1);

    staged.fail.store(false, Ordering::Release);
    svc2.logger("worker").info(vec!["recovered".into()]);
    staged.fail.store(true, Ordering::Release);
    svc2.logger("worker").info(vec!["post-recovery-fail".into()]);
    assert_eq!(obs2.error_report_count(), 2);
  }

  #[test]
  fn console_exporter_spawns_zero_worker_threads_and_tracks_last_error() {
    struct ToggleFailWriter(Arc<AtomicBool>, Arc<AtomicUsize>);
    impl std::io::Write for ToggleFailWriter {
      fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.0.load(Ordering::Acquire) {
          return Err(std::io::Error::other("injected write error"));
        }
        self.1.fetch_add(1, Ordering::Relaxed);
        Ok(buf.len())
      }
      fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
      }
    }

    let _services: Vec<LoggerService> = (0..16).map(|_| LoggerService::new()).collect();
    #[cfg(target_os = "linux")]
    {
      let workers = std::fs::read_dir("/proc/self/task").unwrap().flatten().filter(|e| std::fs::read_to_string(e.path().join("comm")).is_ok_and(|c| c.trim().starts_with("cordis-console-"))).count();
      assert_eq!(workers, 0);
    }

    let (fail, writes) = (Arc::new(AtomicBool::new(true)), Arc::new(AtomicUsize::new(0)));
    let exp = ConsoleExporter::with_writer(ExporterConfig::new().with_default_level(LoggerLevel::Info.as_u8()), ToggleFailWriter(Arc::clone(&fail), Arc::clone(&writes)));
    assert!(exp.last_error().is_none());
    let err = exp.export(&make_message(1, 1_700_000_000_001, "sync-test", LoggerType::Warn, "m-1")).unwrap_err();
    assert!(err.contains("injected write error"));
    assert!(exp.last_error().as_deref().is_some_and(|e| e.contains("injected write error")));
    fail.store(false, Ordering::Release);
    exp.export(&make_message(2, 1_700_000_000_002, "sync-test", LoggerType::Warn, "m-2")).unwrap();
    assert!(exp.last_error().is_none() && writes.load(Ordering::Relaxed) > 0);
  }

  #[test]
  fn file_exporter_immediate_visibility_all_formats_and_concurrency() {
    let dir = TempDirGuard::new("file-formats");
    let cases =
      [(1, LoggerType::Error, "file-err"), (2, LoggerType::Warn, "file-warn"), (3, LoggerType::Info, "file-info"), (4, LoggerType::Debug, "file-debug"), (5, LoggerType::Trace, "file-trace")];

    let pretty_path = dir.join("immediate.log");
    let pretty_exp = FileExporter::new(FileExporterConfig::new(&pretty_path).with_exporter_config(ExporterConfig::new().with_default_level(LoggerLevel::Trace.as_u8()))).unwrap();
    for (sn, kind, tok) in cases {
      pretty_exp.export(&make_message(sn, 1_700_000_000_000 + sn, "app", kind, tok)).unwrap();
      assert!(std::fs::read_to_string(&pretty_path).unwrap().contains(tok));
    }
    pretty_exp.flush();

    #[cfg(feature = "json")]
    {
      let json_path = dir.join("immediate.jsonl");
      let json_exp =
        FileExporter::new(FileExporterConfig::new(&json_path).with_exporter_config(ExporterConfig::new().with_default_level(LoggerLevel::Trace.as_u8()).with_format(OutputFormat::Json))).unwrap();
      for (sn, kind, tok) in cases {
        json_exp.export(&make_message(sn, 1_700_000_000_000 + sn, "app", kind, tok)).unwrap();
        assert!(std::fs::read_to_string(&json_path).unwrap().contains(tok));
      }
      json_exp.flush();
      assert_eq!(std::fs::read_to_string(&json_path).unwrap().lines().count(), 5);
    }

    let pc_path = dir.join("events.bin");
    let pc_exp =
      FileExporter::new(FileExporterConfig::new(&pc_path).with_exporter_config(ExporterConfig::new().with_default_level(LoggerLevel::Trace.as_u8()).with_format(OutputFormat::Postcard))).unwrap();
    let m1 = make_message(1, 1_700_000_000_000, "app", LoggerType::Info, "bin-0");
    let m2 = make_message(2, 1_700_000_000_001, "app", LoggerType::Warn, "bin-1");
    pc_exp.export(&m1).unwrap();
    assert_eq!(decode_postcard_frames(&std::fs::read(&pc_path).unwrap()), vec![m1.clone()]);
    pc_exp.export(&m2).unwrap();
    pc_exp.flush();
    assert_eq!(decode_postcard_frames(&std::fs::read(&pc_path).unwrap()), vec![m1, m2]);

    // Concurrent writes stay line-consistent.
    let conc_path = dir.join("concurrent.log");
    let conc_exp = Arc::new(FileExporter::new(FileExporterConfig::new(&conc_path)).unwrap());
    let handles: Vec<_> = (0..4u64)
      .map(|t| {
        let exp = Arc::clone(&conc_exp);
        std::thread::spawn(move || {
          for i in 0..25u64 {
            exp.export(&make_message(t * 100 + i + 1, 1_700_000_000_000 + i, "worker", LoggerType::Info, &format!("t-{t}-m-{i}"))).unwrap();
          }
        })
      })
      .collect();
    for h in handles {
      h.join().unwrap();
    }
    conc_exp.flush();
    assert_eq!(std::fs::read_to_string(&conc_path).unwrap().lines().count(), 100);
  }

  #[cfg(unix)]
  #[test]
  fn file_exporter_rejects_symlinks_on_open_parent_rotation_reopen_and_archive_slot() {
    use std::os::unix::fs::symlink;

    let dir = TempDirGuard::new("symlink-guard");
    let outside = TempDirGuard::new("symlink-outside");

    // 1. Leaf symlink (existing + dangling) and dangling/non-dir symlinked ancestors are rejected.
    let real_target = outside.join("target.log");
    std::fs::write(&real_target, "original\n").unwrap();
    let leaf_link = dir.join("leaf.log");
    symlink(&real_target, &leaf_link).unwrap();
    let leaf_err = FileExporter::new(FileExporterConfig::new(&leaf_link)).err().unwrap();
    assert_eq!(leaf_err.kind(), std::io::ErrorKind::InvalidInput);
    assert_eq!(std::fs::read_to_string(&real_target).unwrap(), "original\n");

    let dangling_target = outside.join("never-created.log");
    let dangling_link = dir.join("dangling.log");
    symlink(&dangling_target, &dangling_link).unwrap();
    let dangling_err = FileExporter::new(FileExporterConfig::new(&dangling_link)).err().unwrap();
    assert_eq!(dangling_err.kind(), std::io::ErrorKind::InvalidInput);
    assert!(!dangling_target.exists());

    let dangling_dir = dir.join("dangling_dir");
    symlink(outside.join("missing-dir"), &dangling_dir).unwrap();
    assert!(FileExporter::new(FileExporterConfig::new(dangling_dir.join("escape.log"))).is_err());
    assert!(!outside.join("missing-dir").exists());

    let file_sym_dir = dir.join("file_sym_dir");
    symlink(&real_target, &file_sym_dir).unwrap();
    let file_sym_err = FileExporter::new(FileExporterConfig::new(file_sym_dir.join("escape.log"))).err().unwrap();
    assert_eq!(file_sym_err.kind(), std::io::ErrorKind::InvalidInput);

    // 2. Replacing active log with symlink before rotation & reopen must fail without touching target, then recover after unlink.
    let active = dir.join("app.log");
    let victim = outside.join("victim.log");
    std::fs::write(&victim, "do-not-touch\n").unwrap();
    let exp = FileExporter::new(FileExporterConfig::new(&active).with_rotation(RotationPolicy::Size(64))).unwrap();
    exp.export(&make_message(1, 1_700_000_000_000, "app", LoggerType::Info, "first-record-payload-padding-000000")).unwrap();
    std::fs::remove_file(&active).unwrap();
    symlink(&victim, &active).unwrap();
    assert!(exp.export(&make_message(2, 1_700_000_000_001, "app", LoggerType::Info, "trigger-rotation-payload-padding-111111")).is_err());
    assert!(exp.last_error().is_some());
    assert!(exp.export(&make_message(3, 1_700_000_000_002, "app", LoggerType::Info, "still-symlinked")).is_err());
    assert_eq!(std::fs::read_to_string(&victim).unwrap(), "do-not-touch\n");
    std::fs::remove_file(&active).unwrap();
    exp.export(&make_message(4, 1_700_000_000_003, "app", LoggerType::Info, "recovered-after-unlink")).unwrap();
    assert!(std::fs::read_to_string(&active).unwrap().contains("recovered-after-unlink"));

    // 3. Pre-planted dangling symlink at archive slot .000001 must be skipped.
    let dir2 = TempDirGuard::new("symlink-archive-slot");
    let active2 = dir2.join("svc.log");
    let dangling_archive = outside.join("never-create-archive.log");
    let planted = dir2.join("svc.log.2023-11-14.000001");
    symlink(&dangling_archive, &planted).unwrap();
    let exp2 = FileExporter::new(FileExporterConfig::new(&active2).with_rotation(RotationPolicy::Size(40))).unwrap();
    exp2.export(&make_message(1, 1_700_000_000_000, "svc", LoggerType::Info, "aaaaaaaaaaaaaaaaaaaaaaaaaaaa")).unwrap();
    exp2.export(&make_message(2, 1_700_000_000_001, "svc", LoggerType::Info, "bbbbbbbbbbbbbbbbbbbbbbbbbbbb")).unwrap();
    exp2.flush();
    assert!(!dangling_archive.exists());
    assert!(std::fs::symlink_metadata(&planted).unwrap().file_type().is_symlink());
    assert!(list_rotated(dir2.path(), "svc.log.").iter().any(|n| n == "svc.log.2023-11-14.000002"));
  }

  #[cfg(unix)]
  #[test]
  fn file_exporter_allows_symlinked_ancestor_and_rotates_while_blocking_leaf_symlink() {
    use std::os::unix::fs::symlink;

    let real_root = TempDirGuard::new("sym-ancestor-real");
    let link_root = TempDirGuard::new("sym-ancestor-link");
    let sym_ancestor = link_root.join("os_var");
    symlink(real_root.path(), &sym_ancestor).unwrap();

    // 1. Direct file under symlinked ancestor opens, writes, and rotates cleanly.
    let direct_path = sym_ancestor.join("app.log");
    let exp = FileExporter::new(FileExporterConfig::new(&direct_path).with_rotation(RotationPolicy::Size(50))).unwrap();
    exp.export(&make_message(1, 1_700_000_000_000, "app", LoggerType::Info, "first-record-under-symlink-ancestor")).unwrap();
    exp.export(&make_message(2, 1_700_000_000_001, "app", LoggerType::Info, "second-record-triggers-rotation-here")).unwrap();
    exp.flush();
    let archives = list_rotated(real_root.path(), "app.log.");
    assert_eq!(archives.len(), 1);
    assert!(std::fs::read_to_string(real_root.join(&archives[0])).unwrap().contains("first-record-under-symlink-ancestor"));
    assert!(std::fs::read_to_string(real_root.join("app.log")).unwrap().contains("second-record-triggers-rotation-here"));

    // 2. Missing nested subdirectories under symlinked ancestor are created and rotated cleanly.
    let nested_path = sym_ancestor.join("nested").join("deep").join("sub.log");
    let nested_exp = FileExporter::new(FileExporterConfig::new(&nested_path).with_rotation(RotationPolicy::Size(50))).unwrap();
    nested_exp.export(&make_message(1, 1_700_000_000_000, "sub", LoggerType::Info, "nested-first-record-padding-0000000")).unwrap();
    nested_exp.export(&make_message(2, 1_700_000_000_001, "sub", LoggerType::Info, "nested-second-record-triggers-rotat")).unwrap();
    nested_exp.flush();
    let nested_real_dir = real_root.join("nested").join("deep");
    assert_eq!(list_rotated(&nested_real_dir, "sub.log.").len(), 1);
    assert!(std::fs::read_to_string(nested_real_dir.join("sub.log")).unwrap().contains("nested-second-record-triggers-rotat"));

    // 3. Symlinked leaf log file under the symlinked ancestor is still rejected with InvalidInput.
    let victim = real_root.join("victim.log");
    std::fs::write(&victim, "untouched\n").unwrap();
    let leaf_link = sym_ancestor.join("leaf.log");
    symlink(&victim, &leaf_link).unwrap();
    let err = FileExporter::new(FileExporterConfig::new(&leaf_link)).err().unwrap();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    assert_eq!(std::fs::read_to_string(&victim).unwrap(), "untouched\n");
  }

  #[test]
  fn rotation_policy_parsing_formatting_and_invalid_config_rejection() {
    for (raw, expected) in [
      ("none", RotationPolicy::None),
      ("  NONE  ", RotationPolicy::None),
      ("daily", RotationPolicy::Daily),
      ("DAILY", RotationPolicy::Daily),
      ("size:512", RotationPolicy::Size(512)),
      ("size:512b", RotationPolicy::Size(512)),
      ("size:10kb", RotationPolicy::Size(10 * 1024)),
      ("SIZE:5 MB", RotationPolicy::Size(5 * 1024 * 1024)),
      ("size:2gb", RotationPolicy::Size(2 * 1024 * 1024 * 1024)),
      ("daily-or-size:64", RotationPolicy::DailyOrSize(64)),
      ("DAILY-OR-SIZE:10MB", RotationPolicy::DailyOrSize(10 * 1024 * 1024)),
    ] {
      assert_eq!(raw.parse::<RotationPolicy>(), Ok(expected), "{raw:?}");
    }
    for policy in [
      RotationPolicy::None,
      RotationPolicy::Daily,
      RotationPolicy::Size(777),
      RotationPolicy::Size(4 * 1024),
      RotationPolicy::Size(10 * 1024 * 1024),
      RotationPolicy::Size(2 * 1024 * 1024 * 1024),
      RotationPolicy::DailyOrSize(50 * 1024 * 1024),
    ] {
      assert_eq!(policy.to_string().parse::<RotationPolicy>(), Ok(policy));
    }
    for invalid in [
      "", "   ", "hourly", "weekly", "size:", "size:0", "size:0b", "size:0kb", "size:0mb", "daily-or-size:0", "daily-or-size:0gb", "size:-10mb", "size:+10mb", "size:abc", "size:10tb",
      "size:10mb extra", "size:18446744073709551615kb", "size:18446744073709551616b", "daily-or-size:20000000000gb", "size:10µb", "unknown:10mb",
    ] {
      assert!(invalid.parse::<RotationPolicy>().is_err(), "{invalid:?}");
    }

    let dir = TempDirGuard::new("invalid-rotation-cfg");
    assert!(FileExporter::new(FileExporterConfig::new(dir.join("a.log")).with_rotation(RotationPolicy::Size(0))).is_err());
    assert!(FileExporter::new(FileExporterConfig::new(dir.join("b.log")).with_rotation(RotationPolicy::DailyOrSize(0))).is_err());
    assert!(FileExporter::new(FileExporterConfig::new(dir.join("c.log")).with_max_files(Some(0))).is_err());
  }

  #[test]
  fn file_exporter_size_rotation_preserves_pretty_json_and_postcard_records() {
    let dir = TempDirGuard::new("size-rotation");
    let base_ts = 1_700_000_000_000u64;

    let pretty_path = dir.join("pretty.log");
    let pretty_exp = FileExporter::new(FileExporterConfig::new(&pretty_path).with_rotation(RotationPolicy::Size(60))).unwrap();
    for i in 1..=8u64 {
      pretty_exp.export(&make_message(i, base_ts, "app", LoggerType::Info, &format!("pretty-payload-{i:02}-xxxxxxxxxx"))).unwrap();
    }
    pretty_exp.flush();
    let archives = list_rotated(dir.path(), "pretty.log.");
    assert!(archives.len() >= 3);
    let mut all_pretty = String::new();
    for name in &archives {
      assert!(name.starts_with("pretty.log.2023-11-14."));
      all_pretty.push_str(&std::fs::read_to_string(dir.join(name)).unwrap());
    }
    all_pretty.push_str(&std::fs::read_to_string(&pretty_path).unwrap());
    for i in 1..=8u64 {
      assert!(all_pretty.contains(&format!("pretty-payload-{i:02}-xxxxxxxxxx")));
    }

    #[cfg(feature = "json")]
    {
      let json_path = dir.join("app.jsonl");
      let json_exp =
        FileExporter::new(FileExporterConfig::new(&json_path).with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Json)).with_rotation(RotationPolicy::Size(140))).unwrap();
      for i in 1..=6u64 {
        json_exp.export(&make_message(i, base_ts, "app", LoggerType::Info, &format!("json-rec-{i}-padding-1234567890"))).unwrap();
      }
      json_exp.flush();
      let json_archives = list_rotated(dir.path(), "app.jsonl.");
      assert!(!json_archives.is_empty());
      let sns: Vec<u64> = json_archives
        .iter()
        .map(|n| dir.join(n))
        .chain(std::iter::once(json_path))
        .flat_map(|p| std::fs::read_to_string(p).unwrap().lines().map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap()["sn"].as_u64().unwrap()).collect::<Vec<_>>())
        .collect();
      assert_eq!(sns, vec![1, 2, 3, 4, 5, 6]);
    }

    let pc_path = dir.join("events.bin");
    let pc_exp = FileExporter::new(FileExporterConfig::new(&pc_path).with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Postcard)).with_rotation(RotationPolicy::Size(70))).unwrap();
    let expected: Vec<_> = (1..=6u64).map(|i| make_message(i, base_ts + i, "app", LoggerType::Warn, &format!("pc-frame-{i}-zzzzzzzzzzzz"))).collect();
    for m in &expected {
      pc_exp.export(m).unwrap();
    }
    pc_exp.flush();
    let pc_archives = list_rotated(dir.path(), "events.bin.");
    assert!(!pc_archives.is_empty());
    let decoded: Vec<_> = pc_archives.iter().map(|n| dir.join(n)).chain(std::iter::once(pc_path)).flat_map(|p| decode_postcard_frames(&std::fs::read(p).unwrap())).collect();
    assert_eq!(decoded, expected);
  }

  #[test]
  fn file_exporter_seeding_daily_combo_rotation_and_max_files_pruning() {
    let day0 = 1_700_000_000_000u64; // 2023-11-14 UTC
    let (day1, day2) = (day0 + DAY_MS, day0 + 2 * DAY_MS);

    // 1. Existing file size seeded on startup.
    let dir = TempDirGuard::new("seed-size");
    let seeded = dir.join("seeded.log");
    std::fs::write(&seeded, "existing-log-line-before-restart-0123456789\n").unwrap();
    let exp = FileExporter::new(FileExporterConfig::new(&seeded).with_rotation(RotationPolicy::Size(50))).unwrap();
    exp.export(&make_message(1, day0, "app", LoggerType::Info, "after-restart")).unwrap();
    exp.flush();
    let archives = list_rotated(dir.path(), "seeded.log.");
    assert_eq!(archives.len(), 1);
    assert_eq!(std::fs::read_to_string(dir.join(&archives[0])).unwrap(), "existing-log-line-before-restart-0123456789\n");
    assert!(std::fs::read_to_string(&seeded).unwrap().contains("after-restart"));

    // 2. Daily UTC rollover + out-of-order timestamp does not spuriously rotate.
    let daily_path = dir.join("daily.log");
    let daily = FileExporter::new(FileExporterConfig::new(&daily_path).with_rotation(RotationPolicy::Daily)).unwrap();
    daily.export(&make_message(1, day0, "svc", LoggerType::Info, "day0-a")).unwrap();
    daily.export(&make_message(2, day0 + 5_000, "svc", LoggerType::Info, "day0-b")).unwrap();
    assert!(list_rotated(dir.path(), "daily.log.").is_empty());
    daily.export(&make_message(3, day1, "svc", LoggerType::Info, "day1-a")).unwrap();
    daily.export(&make_message(4, day0 + 10_000, "svc", LoggerType::Info, "late-day0")).unwrap();
    daily.export(&make_message(5, day2, "svc", LoggerType::Info, "day2-a")).unwrap();
    daily.flush();
    let d_archives = list_rotated(dir.path(), "daily.log.");
    assert_eq!(d_archives, vec!["daily.log.2023-11-14.000001", "daily.log.2023-11-15.000001"]);
    let a0 = std::fs::read_to_string(dir.join(&d_archives[0])).unwrap();
    let a1 = std::fs::read_to_string(dir.join(&d_archives[1])).unwrap();
    assert!(a0.contains("day0-a") && a0.contains("day0-b") && a1.contains("day1-a") && a1.contains("late-day0"));
    assert!(std::fs::read_to_string(&daily_path).unwrap().contains("day2-a"));

    // 3. DailyOrSize triggers on either boundary.
    let combo_path = dir.join("combo.log");
    let combo = FileExporter::new(FileExporterConfig::new(&combo_path).with_rotation(RotationPolicy::DailyOrSize(60))).unwrap();
    combo.export(&make_message(1, day0, "svc", LoggerType::Info, "size-burst-1-aaaaaaaaaaaaaaaaaaaaaa")).unwrap();
    combo.export(&make_message(2, day0 + 1, "svc", LoggerType::Info, "size-burst-2-bbbbbbbbbbbbbbbbbbbbbb")).unwrap();
    assert_eq!(list_rotated(dir.path(), "combo.log."), vec!["combo.log.2023-11-14.000001"]);
    combo.export(&make_message(3, day1, "svc", LoggerType::Info, "day1-small")).unwrap();
    combo.flush();
    assert_eq!(list_rotated(dir.path(), "combo.log."), vec!["combo.log.2023-11-14.000001", "combo.log.2023-11-14.000002"]);
    assert!(std::fs::read_to_string(&combo_path).unwrap().contains("day1-small"));

    // 4. Pruning retains max_files newest archives and leaves unrelated files untouched.
    let pdir = TempDirGuard::new("max-files-prune");
    let app_log = pdir.join("app.log");
    let (keep_pfx, keep_other) = (pdir.join("app.log.keep"), pdir.join("other.log"));
    std::fs::write(&keep_pfx, "keep-me\n").unwrap();
    std::fs::write(&keep_other, "keep-other\n").unwrap();
    let pruned = FileExporter::new(FileExporterConfig::new(&app_log).with_rotation(RotationPolicy::Size(45)).with_max_files(Some(3))).unwrap();
    for i in 1..=8u64 {
      pruned.export(&make_message(i, day0 + i, "svc", LoggerType::Info, &format!("prune-msg-{i:02}-padding-xxxxxxxx"))).unwrap();
    }
    pruned.flush();
    let p_archives: Vec<_> = list_rotated(pdir.path(), "app.log.").into_iter().filter(|n| n != "app.log.keep").collect();
    assert_eq!(p_archives, vec!["app.log.2023-11-14.000005", "app.log.2023-11-14.000006", "app.log.2023-11-14.000007"]);
    assert!(std::fs::read_to_string(pdir.join(&p_archives[0])).unwrap().contains("prune-msg-05"));
    assert!(std::fs::read_to_string(pdir.join(&p_archives[2])).unwrap().contains("prune-msg-07"));
    assert!(std::fs::read_to_string(&app_log).unwrap().contains("prune-msg-08"));
    assert_eq!(std::fs::read_to_string(&keep_pfx).unwrap(), "keep-me\n");
    assert_eq!(std::fs::read_to_string(&keep_other).unwrap(), "keep-other\n");
  }
}

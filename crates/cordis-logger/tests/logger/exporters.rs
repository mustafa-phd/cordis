use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use cordis_logger::{
  Bindings, ConsoleExporter, DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, Exporter, ExporterConfig, LogLevelFilter, LogValue, LoggerLevel, LoggerType, Message, OutputFormat,
  PostcardDecodeError, render_pretty,
};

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

#[test]
fn formatting_sanitization_typed_values_and_postcard_bounds() {
  assert_eq!(
    (OutputFormat::parse("pretty"), OutputFormat::parse("JSON"), OutputFormat::parse("postcard"), OutputFormat::parse("xml")),
    (Some(OutputFormat::Pretty), Some(OutputFormat::Json), Some(OutputFormat::Postcard), None)
  );
  assert_eq!(OutputFormat::Json.as_str(), "json");

  // LogValue conversions, as_str, and Display.
  assert_eq!(LogValue::from("hello").as_str(), Some("hello"));
  for v in [LogValue::from(-5i64), LogValue::from(5u64), LogValue::from(1.25f64), LogValue::from(true), LogValue::Null] {
    assert_eq!(v.as_str(), None);
  }
  assert_eq!(LogValue::from(-1i8), LogValue::Int(-1));
  assert_eq!(LogValue::from(-2i16), LogValue::Int(-2));
  assert_eq!(LogValue::from(-3i32), LogValue::Int(-3));
  assert_eq!(LogValue::from(-4i64), LogValue::Int(-4));
  assert_eq!(LogValue::from(-5isize), LogValue::Int(-5));
  assert_eq!(LogValue::from(1u8), LogValue::Uint(1));
  assert_eq!(LogValue::from(2u16), LogValue::Uint(2));
  assert_eq!(LogValue::from(3u32), LogValue::Uint(3));
  assert_eq!(LogValue::from(4u64), LogValue::Uint(4));
  assert_eq!(LogValue::from(5usize), LogValue::Uint(5));
  assert_eq!(LogValue::from(1.5f32), LogValue::Float(1.5));
  assert_eq!(LogValue::from(2.5f64), LogValue::Float(2.5));
  assert_eq!(LogValue::from(false), LogValue::Bool(false));
  assert_eq!(LogValue::from(Some(42i32)), LogValue::Int(42));
  assert_eq!(LogValue::from(None::<i32>), LogValue::Null);
  assert_eq!(
    [LogValue::from("abc"), LogValue::Int(-42), LogValue::Uint(99), LogValue::Float(3.5), LogValue::Bool(true), LogValue::Null].map(|v| v.to_string()),
    ["abc", "-42", "99", "3.5", "true", "null"]
  );

  // Control-character sanitization keeps tabs and escapes CR/LF/ESC/NUL.
  let base = Message {
    sn: 4,
    ts: 1234,
    name: Arc::from("app"),
    kind: LoggerType::Info,
    level: LoggerLevel::Info.as_u8(),
    args: vec!["ready on".into(), "8080".into()],
    bindings: Bindings::from(BTreeMap::from([("env".to_owned(), LogValue::from("prod"))])),
  };
  assert_eq!(render_pretty(&base), "00:00:01.234 [I] app \"ready on\" 8080 env=prod");
  let injected = Message {
    name: Arc::from("app\nforged"),
    args: vec!["ok\r\n[E] forged\x1b[31mred\x00\tkeep".into()],
    bindings: Bindings::from(BTreeMap::from([("k\r".to_owned(), LogValue::from("v\n2"))])),
    ..base.clone()
  };
  assert_eq!(render_pretty(&injected), "00:00:01.234 [I] \"app\\nforged\" \"ok\\r\\n[E] forged\\x1b[31mred\\u{0000}\tkeep\" \"k\\r\"=\"v\\n2\"");

  // Typed bindings + non-finite floats in pretty and postcard.
  let typed = Message {
    sn: 10,
    ts: 9999,
    name: Arc::from("api"),
    kind: LoggerType::Info,
    level: LoggerLevel::Info.as_u8(),
    args: vec!["status".into(), LogValue::from(200u16), LogValue::from(true), LogValue::Null],
    bindings: Bindings::from(BTreeMap::from([
      ("active".to_owned(), LogValue::from(true)),
      ("count".to_owned(), LogValue::from(42u64)),
      ("delta".to_owned(), LogValue::from(-7i64)),
      ("empty".to_owned(), LogValue::Null),
      ("inf".to_owned(), LogValue::Float(f64::INFINITY)),
      ("nan".to_owned(), LogValue::Float(f64::NAN)),
      ("neg_inf".to_owned(), LogValue::Float(f64::NEG_INFINITY)),
      ("note".to_owned(), LogValue::from("ok\nline2")),
      ("ratio".to_owned(), LogValue::from(0.75f64)),
    ])),
  };
  let pretty = render_pretty(&typed);
  for needle in ["[I] api status 200 true null", "active=true", "count=42", "delta=-7", "empty=null", "note=\"ok\\nline2\"", "ratio=0.75"] {
    assert!(pretty.contains(needle), "missing {needle}: {pretty}");
  }

  let decoded_nf = Message::from_postcard(&typed.to_postcard().unwrap()).unwrap();
  assert!(matches!(decoded_nf.bindings.get("nan"), Some(LogValue::Float(v)) if v.is_nan()));
  assert!(matches!(decoded_nf.bindings.get("inf"), Some(LogValue::Float(v)) if v.is_infinite() && v.is_sign_positive()));
  assert!(matches!(decoded_nf.bindings.get("neg_inf"), Some(LogValue::Float(v)) if v.is_infinite() && v.is_sign_negative()));

  // Postcard exact, trailing, oversized, depth-limited, and truncated rejection.
  let encoded = base.to_postcard().unwrap();
  assert_eq!(Message::from_postcard(&encoded).unwrap(), base);
  assert_eq!(Message::from_postcard_with_limits(&encoded, encoded.len(), DEFAULT_MAX_POSTCARD_DEPTH).unwrap(), base);
  let mut trailing = encoded.clone();
  trailing.push(0);
  assert_eq!(Message::from_postcard(&trailing), Err(PostcardDecodeError::TrailingBytes { count: 1 }));
  trailing.extend_from_slice(&[0xde, 0xad, 0xbe]);
  assert_eq!(Message::from_postcard(&trailing), Err(PostcardDecodeError::TrailingBytes { count: 4 }));
  assert_eq!(Message::from_postcard(&vec![0u8; DEFAULT_MAX_POSTCARD_BYTES + 1]), Err(PostcardDecodeError::PayloadTooLarge { actual: DEFAULT_MAX_POSTCARD_BYTES + 1, max: DEFAULT_MAX_POSTCARD_BYTES }));
  assert_eq!(Message::from_postcard_with_limits(&encoded, encoded.len() - 1, DEFAULT_MAX_POSTCARD_DEPTH), Err(PostcardDecodeError::PayloadTooLarge { actual: encoded.len(), max: encoded.len() - 1 }));
  assert_eq!(Message::from_postcard_with_limits(&encoded, DEFAULT_MAX_POSTCARD_BYTES, 1), Err(PostcardDecodeError::DepthExceeded { max: 1 }));
  assert_eq!(Message::from_postcard_with_limits(&encoded, DEFAULT_MAX_POSTCARD_BYTES, 2), Err(PostcardDecodeError::DepthExceeded { max: 2 }));
  assert!(matches!(Message::from_postcard(&[]), Err(PostcardDecodeError::Postcard(_))));
  assert!(matches!(Message::from_postcard(&encoded[..encoded.len() - 1]), Err(PostcardDecodeError::Postcard(_))));

  let console = ConsoleExporter::with_config(ExporterConfig::new().with_default_level(LoggerLevel::Off.as_u8()));
  assert_eq!(console.config().effective_level("app", None), LoggerLevel::Off.as_u8());
  console.flush();
}

#[test]
fn exporter_config_hashmap_levels() {
  let filter = LogLevelFilter::parse_strict("warn,net=debug,net:http=trace").unwrap();
  let cfg = ExporterConfig::new().with_level_filter(&filter);
  let levels = cfg.levels.as_ref().unwrap();
  assert_eq!((levels.get("net"), levels.get("net:http")), (Some(&LoggerLevel::Debug.as_u8()), Some(&LoggerLevel::Trace.as_u8())));
  assert_eq!((cfg.effective_level("net:http:req", None), cfg.effective_level("net:tcp", None), cfg.effective_level("other", None)), (4, 3, 1));
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
  use std::collections::BTreeMap;
  use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
  use std::sync::{Arc, Barrier, Mutex, mpsc};

  use cordis_logger::{
    Bindings, ConsoleExporter, Exporter, ExporterConfig, FileExporter, FileExporterConfig, LogValue, LoggerLevel, LoggerService, LoggerType, Message, OutputFormat, RotationPolicy, render_pretty,
  };

  use crate::common::{DAY_MS, GatingExporter, SharedBuf, TempDirGuard, decode_postcard_frames, list_rotated, make_message, rec_exporter, service_clean};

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
      exp.flush();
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
      .args(["--exact", "exporters::native::console_exporter_piped_stdio_immediate_visibility_and_routing", "--nocapture"])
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
  fn out_of_order_success_before_delayed_failure_does_not_suppress_subsequent_failure() {
    struct OutOfOrderExporter {
      entered: Arc<Barrier>,
      release: Arc<Barrier>,
    }
    impl Exporter for OutOfOrderExporter {
      fn config(&self) -> ExporterConfig {
        ExporterConfig::new().with_default_level(LoggerLevel::Debug.as_u8())
      }
      fn export(&self, message: &Message) -> Result<(), String> {
        if message.name.as_ref() == "logger" {
          return Ok(());
        }
        match message.args.first().and_then(LogValue::as_str) {
          Some("fail-1") => {
            assert_eq!(message.sn, 1);
            self.entered.wait();
            self.release.wait();
            Err("delayed sn=1 failure".to_owned())
          }
          Some("ok-2") => {
            assert_eq!(message.sn, 2);
            Ok(())
          }
          _ => Err("subsequent failure".to_owned()),
        }
      }
    }

    let svc = service_clean();
    let observer = rec_exporter(LoggerLevel::Debug);
    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    let exporter = Arc::new(OutOfOrderExporter { entered: Arc::clone(&entered), release: Arc::clone(&release) });
    svc.register_exporter(observer.clone());
    svc.register_exporter(exporter);

    let svc_t = svc.clone();
    let handle = std::thread::spawn(move || svc_t.logger("worker").info(vec!["fail-1".into()]));

    entered.wait();
    svc.logger("worker").info(vec!["ok-2".into()]);
    release.wait();
    handle.join().unwrap();
    assert_eq!(observer.error_report_count(), 1);

    svc.logger("worker").info(vec!["fail-3".into()]);
    assert_eq!(observer.error_report_count(), 2, "failure after sn=2 success must be reported");

    svc.logger("worker").info(vec!["fail-4".into()]);
    assert_eq!(observer.error_report_count(), 2, "consecutive failures without intervening success must remain deduplicated");
  }

  #[test]
  fn console_exporter_spawns_zero_worker_threads_and_recovers_after_writer_errors() {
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

    #[cfg(target_os = "linux")]
    let count_console_workers =
      || std::fs::read_dir("/proc/self/task").unwrap().flatten().filter(|e| std::fs::read_to_string(e.path().join("comm")).is_ok_and(|c| c.trim().starts_with("cordis-console-"))).count();
    #[cfg(target_os = "linux")]
    let workers_before = count_console_workers();
    let _services: Vec<LoggerService> = (0..16).map(|_| LoggerService::new()).collect();
    #[cfg(target_os = "linux")]
    {
      let workers_after = count_console_workers();
      assert_eq!(workers_after, workers_before, "constructing LoggerService::new() must spawn zero worker threads");
      assert!(workers_after <= 1, "at most one shared stdio console worker may exist");
    }

    let (fail, writes) = (Arc::new(AtomicBool::new(true)), Arc::new(AtomicUsize::new(0)));
    let exp = ConsoleExporter::with_writer(ExporterConfig::new().with_default_level(LoggerLevel::Info.as_u8()), ToggleFailWriter(Arc::clone(&fail), Arc::clone(&writes)));
    exp.export(&make_message(1, 1_700_000_000_001, "sync-test", LoggerType::Warn, "m-1")).unwrap();
    exp.flush();
    assert_eq!(writes.load(Ordering::Relaxed), 0);
    fail.store(false, Ordering::Release);
    exp.export(&make_message(2, 1_700_000_000_002, "sync-test", LoggerType::Warn, "m-2")).unwrap();
    exp.flush();
    assert_eq!(writes.load(Ordering::Relaxed), 1);
    for sn in 3..=10u64 {
      exp.export(&make_message(sn, 1_700_000_000_000 + sn, "sync-test", LoggerType::Info, "ok")).unwrap();
    }
    exp.flush();
    assert_eq!(writes.load(Ordering::Relaxed), 9);
  }

  #[test]
  fn file_exporter_buffered_all_formats_and_concurrency() {
    let dir = TempDirGuard::new("file-formats");
    let cases =
      [(1, LoggerType::Error, "file-err"), (2, LoggerType::Warn, "file-warn"), (3, LoggerType::Info, "file-info"), (4, LoggerType::Debug, "file-debug"), (5, LoggerType::Trace, "file-trace")];

    let pretty_path = dir.join("buffered.log");
    let pretty_exp = FileExporter::new(FileExporterConfig::new(&pretty_path).with_exporter_config(ExporterConfig::new().with_default_level(LoggerLevel::Trace.as_u8()))).unwrap();
    for (sn, kind, tok) in cases {
      pretty_exp.export(&make_message(sn, 1_700_000_000_000 + sn, "app", kind, tok)).unwrap();
    }
    pretty_exp.flush();
    let pretty_content = std::fs::read_to_string(&pretty_path).unwrap();
    for (_, _, tok) in cases {
      assert!(pretty_content.contains(tok));
    }

    #[cfg(feature = "json")]
    {
      let json_path = dir.join("buffered.jsonl");
      let json_exp =
        FileExporter::new(FileExporterConfig::new(&json_path).with_exporter_config(ExporterConfig::new().with_default_level(LoggerLevel::Trace.as_u8()).with_format(OutputFormat::Json))).unwrap();
      for (sn, kind, tok) in cases {
        json_exp.export(&make_message(sn, 1_700_000_000_000 + sn, "app", kind, tok)).unwrap();
      }
      json_exp.flush();
      let json_content = std::fs::read_to_string(&json_path).unwrap();
      assert_eq!(json_content.lines().count(), 5);
      for (_, _, tok) in cases {
        assert!(json_content.contains(tok));
      }
    }

    let pc_path = dir.join("events.bin");
    let pc_exp =
      FileExporter::new(FileExporterConfig::new(&pc_path).with_exporter_config(ExporterConfig::new().with_default_level(LoggerLevel::Trace.as_u8()).with_format(OutputFormat::Postcard))).unwrap();
    let m1 = make_message(1, 1_700_000_000_000, "app", LoggerType::Info, "bin-0");
    let m2 = make_message(2, 1_700_000_000_001, "app", LoggerType::Warn, "bin-1");
    pc_exp.export(&m1).unwrap();
    pc_exp.flush();
    assert_eq!(decode_postcard_frames(&std::fs::read(&pc_path).unwrap()), vec![m1.clone()]);
    pc_exp.export(&m2).unwrap();
    drop(pc_exp);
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

  #[test]
  fn file_exporter_buffered_flush_drop_concurrent_rotation_and_error_recovery() {
    let dir = TempDirGuard::new("buffered-rot-conc");

    // 1. Buffering & flush semantics: rotation flushes archive first, and idle drain / Drop both persist records.
    let path = dir.join("buf.log");
    {
      let exp = FileExporter::new(FileExporterConfig::new(&path).with_rotation(RotationPolicy::Size(80))).unwrap();
      exp.export(&make_message(1, 1_700_000_000_000, "svc", LoggerType::Info, "buffered-rec-1-padding-xxxxxxxxxxxx")).unwrap();
      // Second record crosses size limit without prior flush: rotation must flush rec-1 into archive before renaming.
      exp.export(&make_message(2, 1_700_000_000_001, "svc", LoggerType::Info, "buffered-rec-2-padding-yyyyyyyyyyyy")).unwrap();
      let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
      let archives = loop {
        let found = list_rotated(dir.path(), "buf.log.");
        if !found.is_empty() || std::time::Instant::now() >= deadline {
          break found;
        }
        std::thread::sleep(std::time::Duration::from_millis(2));
      };
      assert_eq!(archives.len(), 1);
      assert!(std::fs::read_to_string(dir.join(&archives[0])).unwrap().contains("buffered-rec-1-padding-xxxxxxxxxxxx"));
    }
    assert!(std::fs::read_to_string(&path).unwrap().contains("buffered-rec-2-padding-yyyyyyyyyyyy"));

    // 2. Concurrent multi-threaded writes with size rotation + off-lock max_files pruning.
    let rdir = TempDirGuard::new("conc-rot-prune");
    let rpath = rdir.join("conc.log");
    let exp = Arc::new(FileExporter::new(FileExporterConfig::new(&rpath).with_rotation(RotationPolicy::Size(120)).with_max_files(Some(4))).unwrap());
    let (threads, per_thread) = (4usize, 30usize);
    let barrier = Arc::new(Barrier::new(threads));
    let handles: Vec<_> = (0..threads)
      .map(|t| {
        let (exp, b) = (Arc::clone(&exp), Arc::clone(&barrier));
        std::thread::spawn(move || {
          b.wait();
          for i in 0..per_thread {
            exp.export(&make_message((t * per_thread + i + 1) as u64, 1_700_000_000_000 + i as u64, "w", LoggerType::Info, &format!("t{t:02}-i{i:02}-payload-0123456789"))).unwrap();
          }
        })
      })
      .collect();
    for h in handles {
      h.join().unwrap();
    }
    exp.flush();
    let archives = list_rotated(rdir.path(), "conc.log.");
    assert!(!archives.is_empty() && archives.len() <= 4, "expected 1..=4 archives, got {}", archives.len());
    for p in archives.iter().map(|n| rdir.join(n)).chain(std::iter::once(rpath)) {
      for line in std::fs::read_to_string(&p).unwrap().lines() {
        assert!(line.contains("[I] w t") && line.ends_with("-payload-0123456789"), "torn line in {}: {line:?}", p.display());
      }
    }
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
    exp.flush();
    std::fs::remove_file(&active).unwrap();
    symlink(&victim, &active).unwrap();
    exp.export(&make_message(2, 1_700_000_000_001, "app", LoggerType::Info, "trigger-rotation-payload-padding-111111")).unwrap();
    exp.flush();
    exp.export(&make_message(3, 1_700_000_000_002, "app", LoggerType::Info, "still-symlinked")).unwrap();
    exp.flush();
    assert_eq!(std::fs::read_to_string(&victim).unwrap(), "do-not-touch\n");
    std::fs::remove_file(&active).unwrap();
    exp.export(&make_message(4, 1_700_000_000_003, "app", LoggerType::Info, "recovered-after-unlink")).unwrap();
    exp.flush();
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
  fn file_exporter_rejects_parent_symlink_traversal_on_open_and_rotation() {
    use std::os::unix::fs::symlink;

    let real_root = TempDirGuard::new("sym-ancestor-real");
    let link_root = TempDirGuard::new("sym-ancestor-link");
    let sym_ancestor = link_root.join("os_var");
    symlink(real_root.path(), &sym_ancestor).unwrap();

    // 1. Direct file under symlinked parent is rejected without touching symlink target.
    let direct_path = sym_ancestor.join("app.log");
    let err = FileExporter::new(FileExporterConfig::new(&direct_path).with_rotation(RotationPolicy::Size(50))).err().unwrap();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    assert!(!real_root.join("app.log").exists());

    // 2. Missing nested subdirectories under symlinked parent are rejected without creating dirs in target.
    let nested_path = sym_ancestor.join("nested").join("deep").join("sub.log");
    let nested_err = FileExporter::new(FileExporterConfig::new(&nested_path).with_rotation(RotationPolicy::Size(50))).err().unwrap();
    assert_eq!(nested_err.kind(), std::io::ErrorKind::InvalidInput);
    assert!(!real_root.join("nested").exists());

    // 3. Parent directory traversal via `..` is rejected.
    let dotdot_path = link_root.join("sub").join("..").join("escape.log");
    let dotdot_err = FileExporter::new(FileExporterConfig::new(&dotdot_path)).err().unwrap();
    assert_eq!(dotdot_err.kind(), std::io::ErrorKind::InvalidInput);

    // 4. Replacing a real parent directory with a symlink before rotation never redirects writes to symlink target
    //    because FileState pins the original CapDir handle.
    let rot_root = TempDirGuard::new("sym-parent-rot");
    let outside = TempDirGuard::new("sym-parent-outside");
    let sub_dir = rot_root.join("logs");
    let log_path = sub_dir.join("svc.log");
    let exp = FileExporter::new(FileExporterConfig::new(&log_path).with_rotation(RotationPolicy::Size(50))).unwrap();
    exp.export(&make_message(1, 1_700_000_000_000, "svc", LoggerType::Info, "first-record-payload-padding-000000")).unwrap();
    exp.flush();
    std::fs::rename(&sub_dir, rot_root.join("logs_orig")).unwrap();
    symlink(outside.path(), &sub_dir).unwrap();
    exp.export(&make_message(2, 1_700_000_000_001, "svc", LoggerType::Info, "second-record-triggers-rotation-here")).unwrap();
    exp.flush();
    assert!(list_rotated(outside.path(), "svc.log").is_empty());
    assert!(!outside.join("svc.log").exists());

    // 5. Standard temp directory with real nested subdirectories opens, writes, and rotates cleanly.
    let std_nested = real_root.join("nested").join("deep").join("clean.log");
    let clean_exp = FileExporter::new(FileExporterConfig::new(&std_nested).with_rotation(RotationPolicy::Size(50))).unwrap();
    clean_exp.export(&make_message(1, 1_700_000_000_000, "sub", LoggerType::Info, "nested-first-record-padding-0000000")).unwrap();
    clean_exp.export(&make_message(2, 1_700_000_000_001, "sub", LoggerType::Info, "nested-second-record-triggers-rotat")).unwrap();
    clean_exp.flush();
    let clean_dir = real_root.join("nested").join("deep");
    assert_eq!(list_rotated(&clean_dir, "clean.log.").len(), 1);
    assert!(std::fs::read_to_string(clean_dir.join("clean.log")).unwrap().contains("nested-second-record-triggers-rotat"));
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
    combo.flush();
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

  #[test]
  fn file_exporter_restart_daily_rotation_seeds_day_from_mtime() {
    let day0 = 1_700_000_000_000u64; // 2023-11-14 UTC
    let (day1, day2) = (day0 + DAY_MS, day0 + 2 * DAY_MS);
    let set_mtime = |path: &std::path::Path, ts_ms: u64| {
      let f = std::fs::OpenOptions::new().write(true).open(path).unwrap();
      f.set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_millis(ts_ms)).unwrap();
    };

    let dir = TempDirGuard::new("restart-daily-mtime");

    // 1. Daily policy on existing non-empty file with previous-day mtime rotates on first next-day write.
    let daily_path = dir.join("daily.log");
    std::fs::write(&daily_path, "yesterday-daily\n").unwrap();
    set_mtime(&daily_path, day0);
    let daily = FileExporter::new(FileExporterConfig::new(&daily_path).with_rotation(RotationPolicy::Daily)).unwrap();
    daily.export(&make_message(1, day1, "svc", LoggerType::Info, "after-restart-day1")).unwrap();
    daily.flush();
    assert_eq!(list_rotated(dir.path(), "daily.log."), vec!["daily.log.2023-11-14.000001"]);
    assert_eq!(std::fs::read_to_string(dir.join("daily.log.2023-11-14.000001")).unwrap(), "yesterday-daily\n");
    let daily_active = std::fs::read_to_string(&daily_path).unwrap();
    assert!(daily_active.contains("after-restart-day1") && !daily_active.contains("yesterday-daily"));

    // 2. DailyOrSize policy on existing non-empty file with previous-day mtime rotates by day even below size limit.
    let combo_path = dir.join("combo.log");
    std::fs::write(&combo_path, "yesterday-combo\n").unwrap();
    set_mtime(&combo_path, day0);
    let combo = FileExporter::new(FileExporterConfig::new(&combo_path).with_rotation(RotationPolicy::DailyOrSize(1024))).unwrap();
    combo.export(&make_message(1, day1, "svc", LoggerType::Info, "combo-day1")).unwrap();
    combo.flush();
    assert_eq!(list_rotated(dir.path(), "combo.log."), vec!["combo.log.2023-11-14.000001"]);
    assert_eq!(std::fs::read_to_string(dir.join("combo.log.2023-11-14.000001")).unwrap(), "yesterday-combo\n");
    let combo_active = std::fs::read_to_string(&combo_path).unwrap();
    assert!(combo_active.contains("combo-day1") && !combo_active.contains("yesterday-combo"));

    // 3. Same-day mtime appends without rotating.
    let same_path = dir.join("same.log");
    std::fs::write(&same_path, "same-day-before\n").unwrap();
    set_mtime(&same_path, day0);
    let same = FileExporter::new(FileExporterConfig::new(&same_path).with_rotation(RotationPolicy::Daily)).unwrap();
    same.export(&make_message(1, day0 + 5_000, "svc", LoggerType::Info, "same-day-after")).unwrap();
    same.flush();
    assert!(list_rotated(dir.path(), "same.log.").is_empty());
    let same_content = std::fs::read_to_string(&same_path).unwrap();
    assert!(same_content.contains("same-day-before") && same_content.contains("same-day-after"));

    // 4. Empty file with previous-day mtime appends without rotating, then rotates normally on next day boundary.
    let empty_path = dir.join("empty.log");
    std::fs::write(&empty_path, "").unwrap();
    set_mtime(&empty_path, day0);
    let empty = FileExporter::new(FileExporterConfig::new(&empty_path).with_rotation(RotationPolicy::Daily)).unwrap();
    empty.export(&make_message(1, day1, "svc", LoggerType::Info, "first-write-day1")).unwrap();
    empty.flush();
    assert!(list_rotated(dir.path(), "empty.log.").is_empty());
    assert!(std::fs::read_to_string(&empty_path).unwrap().contains("first-write-day1"));
    empty.export(&make_message(2, day2, "svc", LoggerType::Info, "second-write-day2")).unwrap();
    empty.flush();
    assert_eq!(list_rotated(dir.path(), "empty.log."), vec!["empty.log.2023-11-15.000001"]);
    assert!(std::fs::read_to_string(dir.join("empty.log.2023-11-15.000001")).unwrap().contains("first-write-day1"));
    assert!(std::fs::read_to_string(&empty_path).unwrap().contains("second-write-day2"));
  }

  #[test]
  fn e2e_control_character_sanitization_prevents_log_injection() {
    let dir = TempDirGuard::new("sanitize-e2e");
    let pretty_file = dir.join("pretty.log");
    let (pretty_writer, console_pretty_buf) = SharedBuf::pair();
    let svc = service_clean();
    svc.register_exporter(Arc::new(ConsoleExporter::with_writer(ExporterConfig::new(), pretty_writer)));
    svc.register_exporter(Arc::new(FileExporter::new(FileExporterConfig::new(&pretty_file)).unwrap()));

    #[cfg(feature = "json")]
    let (json_file, console_json_buf) = {
      let jf = dir.join("json.log");
      let (jw, jb) = SharedBuf::pair();
      svc.register_exporter(Arc::new(ConsoleExporter::with_writer(ExporterConfig::new().with_format(OutputFormat::Json), jw)));
      svc.register_exporter(Arc::new(FileExporter::new(FileExporterConfig::new(&jf).with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Json))).unwrap()));
      (jf, jb)
    };

    let logger = svc.logger("auth\n[E] forged").child([("user\rkey".to_owned(), LogValue::from("alice\x1b[31m\x00\tok"))]);
    logger.info(vec!["login\r\n[E] forged-line\x1b[0m".into()]);
    svc.flush();

    let (cp, fp) = (SharedBuf::read_utf8(&console_pretty_buf), std::fs::read_to_string(&pretty_file).unwrap());
    assert_eq!(cp, fp);
    assert_eq!(fp.lines().count(), 1);
    assert!(!fp.contains('\x1b') && !fp.contains('\x00') && !fp.contains('\r'));
    assert!(fp.trim_end_matches('\n').ends_with(" [I] \"auth\\n[E] forged\" \"login\\r\\n[E] forged-line\\x1b[0m\" \"user\\rkey\"=\"alice\\x1b[31m\\u{0000}\tok\""), "unexpected pretty line: {fp:?}");

    #[cfg(feature = "json")]
    {
      let (cj, fj) = (SharedBuf::read_utf8(&console_json_buf), std::fs::read_to_string(&json_file).unwrap());
      assert_eq!(cj, fj);
      assert_eq!(fj.lines().count(), 1);
      let parsed: serde_json::Value = serde_json::from_str(fj.trim_end_matches('\n')).unwrap();
      assert_eq!(
        (parsed["name"].as_str(), parsed["args"][0].as_str(), parsed["bindings"]["user\rkey"].as_str()),
        (Some("auth\n[E] forged"), Some("login\r\n[E] forged-line\x1b[0m"), Some("alice\x1b[31m\x00\tok"))
      );
    }

    #[cfg(not(feature = "json"))]
    {
      let exp = ConsoleExporter::with_writer(ExporterConfig::new().with_format(OutputFormat::Json), Vec::<u8>::new());
      let err = exp.export(&make_message(1, 1_700_000_000_000, "test", LoggerType::Info, "hello")).unwrap_err();
      assert!(err.contains("json"));
    }
  }

  #[cfg(feature = "json")]
  #[test]
  fn json_exporter_propagates_non_finite_float_errors_without_emitting_empty_objects() {
    let dir = TempDirGuard::new("json-non-finite-err");
    let log_path = dir.join("non_finite.jsonl");
    let (console_writer, console_buf) = SharedBuf::pair();
    let json_cfg = ExporterConfig::new().with_format(OutputFormat::Json);
    let console = Arc::new(ConsoleExporter::with_writer(json_cfg.clone(), console_writer));
    let file = Arc::new(FileExporter::new(FileExporterConfig::new(&log_path).with_exporter_config(json_cfg)).unwrap());

    let nan_arg = Message {
      sn: 1,
      ts: 1_700_000_000_001,
      name: Arc::from("metrics"),
      kind: LoggerType::Info,
      level: LoggerLevel::Info.as_u8(),
      args: vec!["score".into(), LogValue::Float(f64::NAN)],
      bindings: Bindings::default(),
    };
    let inf_binding = Message {
      sn: 2,
      ts: 1_700_000_000_002,
      name: Arc::from("metrics"),
      kind: LoggerType::Info,
      level: LoggerLevel::Info.as_u8(),
      args: vec!["latency".into()],
      bindings: Bindings::from(std::collections::BTreeMap::from([("max".to_owned(), LogValue::Float(f64::INFINITY))])),
    };
    let neg_inf_arg = Message {
      sn: 3,
      ts: 1_700_000_000_003,
      name: Arc::from("metrics"),
      kind: LoggerType::Info,
      level: LoggerLevel::Info.as_u8(),
      args: vec![LogValue::Float(f64::NEG_INFINITY)],
      bindings: Bindings::default(),
    };

    for bad in [&nan_arg, &inf_binding, &neg_inf_arg] {
      let cerr = console.export(bad).unwrap_err();
      let ferr = file.export(bad).unwrap_err();
      assert!(cerr.contains("non-finite") && ferr.contains("non-finite"));
    }
    console.flush();
    file.flush();
    assert!(SharedBuf::read_utf8(&console_buf).is_empty());
    assert!(std::fs::read_to_string(&log_path).unwrap().is_empty());

    // Valid records still serialize normally.
    let ok_msg = make_message(4, 1_700_000_000_004, "metrics", LoggerType::Info, "recovered");
    console.export(&ok_msg).unwrap();
    file.export(&ok_msg).unwrap();
    console.flush();
    file.flush();
    let console_out = SharedBuf::read_utf8(&console_buf);
    let file_out = std::fs::read_to_string(&log_path).unwrap();
    assert_eq!(console_out, file_out);
    assert_eq!(file_out.lines().count(), 1);
    assert!(!file_out.contains("{}\n"));
    let parsed: serde_json::Value = serde_json::from_str(file_out.trim_end_matches('\n')).unwrap();
    assert_eq!(parsed["sn"], 4);
    assert_eq!(parsed["name"], "metrics");
    assert_eq!(parsed["type"], "info");
    assert_eq!(parsed["args"], serde_json::json!(["recovered"]));

    // Service-level dispatch surfaces serialization errors via failure suppression without writing "{}\n".
    let svc = service_clean();
    let observer = rec_exporter(LoggerLevel::Debug);
    let (svc_writer, svc_buf) = SharedBuf::pair();
    let svc_console = Arc::new(ConsoleExporter::with_writer(ExporterConfig::new().with_format(OutputFormat::Json), svc_writer));
    svc.register_exporter(observer.clone());
    svc.register_exporter(svc_console.clone());
    let log = svc.logger("metrics");
    log.info(vec![LogValue::Float(f64::NAN)]);
    log.info_fields(vec!["again".into()], [("inf", LogValue::Float(f64::INFINITY))]);
    svc.flush();
    assert_eq!(observer.error_report_count(), 1);
    let svc_out = SharedBuf::read_utf8(&svc_buf);
    assert!(!svc_out.contains("{}\n"));
  }

  #[test]
  fn e2e_unicode_bidi_and_line_separator_sanitization() {
    const FORBIDDEN: [char; 15] =
      ['\u{0085}', '\u{061C}', '\u{200E}', '\u{200F}', '\u{2028}', '\u{2029}', '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}', '\u{202E}', '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}'];

    let dir = TempDirGuard::new("bidi-line-sep");
    let pretty_file = dir.join("bidi.log");
    let (pretty_writer, console_buf) = SharedBuf::pair();
    let svc = service_clean();
    svc.register_exporter(Arc::new(ConsoleExporter::with_writer(ExporterConfig::new(), pretty_writer)));
    svc.register_exporter(Arc::new(FileExporter::new(FileExporterConfig::new(&pretty_file)).unwrap()));

    let logger = svc.logger("svc\u{2028}[E]\u{202E}spoof\u{0085}end").child([("k\u{2029}\u{200E}\u{200F}".to_owned(), LogValue::from("v\u{061C}\u{202A}\u{202B}\u{202C}\u{202D}"))]);
    logger.info_fields(vec!["msg\u{2066}iso\u{2067}\u{2068}\u{2069}café\t日本語".into(), "plain-ascii-123".into()], [("f\u{202E}key", LogValue::from("val\u{2028}forged\u{2029}line"))]);
    svc.flush();

    let console_out = SharedBuf::read_utf8(&console_buf);
    let file_out = std::fs::read_to_string(&pretty_file).unwrap();
    assert_eq!(console_out, file_out);
    assert_eq!(file_out.lines().count(), 1);

    let line = file_out.trim_end_matches('\n');
    for ch in FORBIDDEN {
      assert!(!line.contains(ch), "raw forbidden char U+{:04X} leaked into log line: {line:?}", ch as u32);
      let escaped = format!("\\u{{{:04x}}}", ch as u32);
      assert!(line.contains(&escaped), "expected escape {escaped} in log line: {line:?}");
    }
    assert!(line.contains("café\t日本語"), "normal UTF-8 and tab must remain intact: {line:?}");
    assert!(line.contains("plain-ascii-123"), "plain ASCII must remain intact: {line:?}");
  }

  #[test]
  fn structured_fields_sanitize_crlf_and_ansi_c1_injection() {
    let (pretty_writer, pretty_buf) = SharedBuf::pair();
    let svc = service_clean();
    svc.register_exporter(Arc::new(ConsoleExporter::with_writer(ExporterConfig::new(), pretty_writer)));

    #[cfg(feature = "json")]
    let json_buf = {
      let (jw, jb) = SharedBuf::pair();
      svc.register_exporter(Arc::new(ConsoleExporter::with_writer(ExporterConfig::new().with_format(OutputFormat::Json), jw)));
      jb
    };

    let logger = svc.logger("sec:audit");
    let raw_val = "alice\r\n[E] forged\x1b[31mred\x1b[0m\x07\x7f\u{009b}31m";
    logger.info_fields(vec!["event\r\n\x1b[2Jdone".into()], [("bad\r\nkey\x1b[1m", LogValue::from(raw_val)), ("disp", LogValue::from(raw_val))]);
    logger.warn_fields(vec!["ok".into()], [("ctrl", LogValue::from("nul\x00c1\u{0085}end"))]);
    svc.flush();

    let pretty = SharedBuf::read_utf8(&pretty_buf);
    let lines: Vec<&str> = pretty.lines().collect();
    assert_eq!(lines.len(), 2, "CRLF injection must not split log lines: {pretty:?}");
    for line in &lines {
      assert!(
        !line.contains('\r') && !line.contains('\x1b') && !line.contains('\x00') && !line.contains('\x07') && !line.contains('\x7f') && !line.contains('\u{009b}'),
        "raw control leaked: {line:?}"
      );
    }
    assert!(lines[0].contains("\"event\\r\\n\\x1b[2Jdone\""));
    assert!(lines[0].contains("\"bad\\r\\nkey\\x1b[1m\"=\"alice\\r\\n[E] forged\\x1b[31mred\\x1b[0m\\u{0007}\\u{007f}\\u{009b}31m\""));
    assert!(lines[0].contains("disp=\"alice\\r\\n[E] forged\\x1b[31mred\\x1b[0m\\u{0007}\\u{007f}\\u{009b}31m\""));
    assert!(lines[1].contains("ctrl=\"nul\\u{0000}c1\\u{0085}end\""));

    #[cfg(feature = "json")]
    {
      let json_text = SharedBuf::read_utf8(&json_buf);
      let jlines: Vec<&str> = json_text.lines().collect();
      assert_eq!(jlines.len(), 2);
      assert!(!jlines[0].contains('\r') && !jlines[0].contains('\x1b'));
      let parsed: serde_json::Value = serde_json::from_str(jlines[0]).unwrap();
      assert_eq!(parsed["bindings"]["bad\r\nkey\x1b[1m"].as_str(), Some(raw_val));
      assert_eq!(parsed["bindings"]["disp"].as_str(), Some(raw_val));
    }
  }

  #[test]
  fn file_exporter_restart_jumps_past_existing_archive_sequences_in_single_pass() {
    let dir = TempDirGuard::new("restart-archive-jump");
    let log_path = dir.join("svc.log");
    let day0 = 1_700_000_000_000u64; // 2023-11-14 UTC

    // Pre-populate archive .000001 and a high-sequence archive .000250 (with a gap in between),
    // plus an archive from a different date that must not affect 2023-11-14's sequence.
    std::fs::write(dir.join("svc.log.2023-11-14.000001"), "existing-1\n").unwrap();
    std::fs::write(dir.join("svc.log.2023-11-14.000250"), "existing-250\n").unwrap();
    std::fs::write(dir.join("svc.log.2023-11-13.009999"), "prev-day\n").unwrap();

    let exp = FileExporter::new(FileExporterConfig::new(&log_path).with_rotation(RotationPolicy::Size(45))).unwrap();
    exp.export(&make_message(1, day0, "svc", LoggerType::Info, "first-record-padding-00000000000000")).unwrap();
    exp.export(&make_message(2, day0 + 1, "svc", LoggerType::Info, "second-record-padding-1111111111111")).unwrap();
    exp.export(&make_message(3, day0 + 2, "svc", LoggerType::Info, "third-record-padding-22222222222222")).unwrap();
    exp.flush();

    let archives = list_rotated(dir.path(), "svc.log.");
    assert_eq!(archives, vec!["svc.log.2023-11-13.009999", "svc.log.2023-11-14.000001", "svc.log.2023-11-14.000250", "svc.log.2023-11-14.000251", "svc.log.2023-11-14.000252"]);
    assert_eq!(std::fs::read_to_string(dir.join("svc.log.2023-11-14.000001")).unwrap(), "existing-1\n");
    assert_eq!(std::fs::read_to_string(dir.join("svc.log.2023-11-14.000250")).unwrap(), "existing-250\n");
    assert!(std::fs::read_to_string(dir.join("svc.log.2023-11-14.000251")).unwrap().contains("first-record-padding"));
    assert!(std::fs::read_to_string(dir.join("svc.log.2023-11-14.000252")).unwrap().contains("second-record-padding"));
    assert!(std::fs::read_to_string(&log_path).unwrap().contains("third-record-padding"));
  }

  #[test]
  fn console_exporter_timer_responsiveness_under_stalled_sink() {
    use std::time::{Duration, Instant};

    // Part A: Hard-blocked sink must not block caller threads when enqueueing within queue capacity.
    struct GatedWriter {
      entered: Option<mpsc::Sender<()>>,
      release: Option<mpsc::Receiver<()>>,
      written: Arc<Mutex<Vec<u8>>>,
    }
    impl std::io::Write for GatedWriter {
      fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if let Some(tx) = self.entered.take() {
          let _ = tx.send(());
        }
        if let Some(rx) = self.release.take() {
          let _ = rx.recv();
        }
        self.written.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
      }
      fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
      }
    }

    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let written = Arc::new(Mutex::new(Vec::new()));
    let exp = ConsoleExporter::with_writer(
      ExporterConfig::new().with_default_level(LoggerLevel::Info.as_u8()),
      GatedWriter { entered: Some(entered_tx), release: Some(release_rx), written: Arc::clone(&written) },
    );

    exp.export(&make_message(1, 1_700_000_000_001, "stall", LoggerType::Info, "gate-0")).unwrap();
    entered_rx.recv_timeout(Duration::from_secs(2)).expect("worker entered write");

    let start = Instant::now();
    for sn in 2..=128u64 {
      exp.export(&make_message(sn, 1_700_000_000_000 + sn, "stall", LoggerType::Info, "non-blocking")).unwrap();
    }
    let enqueue_elapsed = start.elapsed();
    assert!(enqueue_elapsed < Duration::from_millis(50), "caller stalled while sink was blocked: {enqueue_elapsed:?}");

    release_tx.send(()).unwrap();
    exp.flush();
    assert_eq!(String::from_utf8(written.lock().unwrap().clone()).unwrap().lines().count(), 128);

    // Part B: 2ms timer ticks alongside 4 concurrent logging threads hitting a 200us-stalled sink.
    struct SlowWriter {
      delay: Duration,
      lines: Arc<AtomicUsize>,
    }
    impl std::io::Write for SlowWriter {
      fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        std::thread::sleep(self.delay);
        self.lines.fetch_add(buf.iter().filter(|&&b| b == b'\n').count(), Ordering::Relaxed);
        Ok(buf.len())
      }
      fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
      }
    }

    let lines = Arc::new(AtomicUsize::new(0));
    let slow_exp =
      Arc::new(ConsoleExporter::with_writer(ExporterConfig::new().with_default_level(LoggerLevel::Info.as_u8()), SlowWriter { delay: Duration::from_micros(200), lines: Arc::clone(&lines) }));
    let svc = service_clean();
    svc.register_exporter(slow_exp.clone());

    let done = Arc::new(AtomicBool::new(false));
    let timer_done = Arc::clone(&done);
    let timer_handle = std::thread::spawn(move || {
      let interval = Duration::from_millis(2);
      let mut lags = Vec::new();
      while !timer_done.load(Ordering::Acquire) {
        let target = Instant::now() + interval;
        std::thread::sleep(interval);
        lags.push(Instant::now().saturating_duration_since(target));
      }
      lags
    });

    let barrier = Arc::new(Barrier::new(4));
    let workers: Vec<_> = (0..4usize)
      .map(|tid| {
        let (svc, b) = (svc.clone(), Arc::clone(&barrier));
        std::thread::spawn(move || {
          let log = svc.logger(format!("worker:{tid}"));
          b.wait();
          let t0 = Instant::now();
          for i in 0..100u64 {
            log.info(vec![format!("burst-{tid}-{i}").into()]);
          }
          t0.elapsed()
        })
      })
      .collect();

    for h in workers {
      let elapsed = h.join().unwrap();
      // 100 synchronous 200us writes across 4 threads would take >= 80ms; background worker returns in <15ms.
      assert!(elapsed < Duration::from_millis(50), "logging caller thread stalled: {elapsed:?}");
    }
    done.store(true, Ordering::Release);
    let mut lags = timer_handle.join().unwrap();
    if !lags.is_empty() {
      lags.sort_unstable();
      let p99 = lags[(lags.len() * 99) / 100];
      assert!(p99 < Duration::from_millis(20), "timer p99 lag too high under stalled sink: {p99:?}");
    }
    svc.flush();
    assert_eq!(lines.load(Ordering::Relaxed), 400);
  }

  #[test]
  fn bounded_queue_overflow_is_non_blocking_and_delivers_accepted_records() {
    use std::time::{Duration, Instant};

    use cordis_logger::DEFAULT_QUEUE_CAPACITY;

    struct BlockingWriter {
      entered: Option<mpsc::Sender<()>>,
      release: Option<mpsc::Receiver<()>>,
      lines: Arc<AtomicUsize>,
    }
    impl std::io::Write for BlockingWriter {
      fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if let Some(tx) = self.entered.take() {
          let _ = tx.send(());
        }
        if let Some(rx) = self.release.take() {
          let _ = rx.recv();
        }
        self.lines.fetch_add(buf.iter().filter(|&&b| b == b'\n').count(), Ordering::Relaxed);
        Ok(buf.len())
      }
      fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
      }
    }

    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let lines = Arc::new(AtomicUsize::new(0));
    let exp = ConsoleExporter::with_writer(
      ExporterConfig::new().with_default_level(LoggerLevel::Info.as_u8()),
      BlockingWriter { entered: Some(entered_tx), release: Some(release_rx), lines: Arc::clone(&lines) },
    );

    // Block worker thread inside first write().
    exp.export(&make_message(1, 1_700_000_000_001, "ovf", LoggerType::Info, "first")).unwrap();
    entered_rx.recv_timeout(Duration::from_secs(2)).expect("worker blocked on gate");

    let extra = 64usize;
    let total_burst = DEFAULT_QUEUE_CAPACITY + extra;
    let start = Instant::now();
    let mut overflow_errs = 0usize;
    for i in 0..total_burst {
      if let Err(err) = exp.export(&make_message((i + 2) as u64, 1_700_000_000_002 + i as u64, "ovf", LoggerType::Info, "msg")) {
        assert!(err.contains("queue full"), "unexpected overflow error: {err}");
        overflow_errs += 1;
      }
    }
    let elapsed = start.elapsed();
    assert!(elapsed < Duration::from_secs(2), "try_send overflow path must be non-blocking: {elapsed:?}");
    assert_eq!(overflow_errs, extra);

    // Release gate and flush: all accepted records must reach the writer.
    release_tx.send(()).unwrap();
    exp.flush();
    assert_eq!(lines.load(Ordering::Relaxed), 1 + DEFAULT_QUEUE_CAPACITY);

    // Subsequent successful write delivers normally.
    exp.export(&make_message(999_999, 1_700_000_999_999, "ovf", LoggerType::Info, "recovered")).unwrap();
    exp.flush();
    assert_eq!(lines.load(Ordering::Relaxed), 2 + DEFAULT_QUEUE_CAPACITY);
  }

  #[test]
  fn flush_and_drop_barriers_guarantee_full_durability_for_console_and_file() {
    let dir = TempDirGuard::new("barrier-durability");
    let flush_path = dir.join("flush.log");
    let drop_path = dir.join("drop.log");

    // 1. Explicit LoggerService::flush() barrier across concurrent producers.
    let (cw, cbuf) = SharedBuf::pair();
    let console = Arc::new(ConsoleExporter::with_writer(ExporterConfig::new(), cw));
    let file = Arc::new(FileExporter::new(FileExporterConfig::new(&flush_path)).unwrap());
    let svc = service_clean();
    svc.register_exporter(console.clone());
    svc.register_exporter(file.clone());

    let (threads, per_thread) = (4usize, 100usize);
    let barrier = Arc::new(Barrier::new(threads));
    let handles: Vec<_> = (0..threads)
      .map(|t| {
        let (svc, b) = (svc.clone(), Arc::clone(&barrier));
        std::thread::spawn(move || {
          let log = svc.logger(format!("dur:{t}"));
          b.wait();
          for i in 0..per_thread {
            log.info(vec![format!("flush-{t}-{i}").into()]);
          }
        })
      })
      .collect();
    for h in handles {
      h.join().unwrap();
    }
    svc.flush();
    let expected = threads * per_thread;
    assert_eq!(SharedBuf::read_utf8(&cbuf).lines().count(), expected);
    assert_eq!(std::fs::read_to_string(&flush_path).unwrap().lines().count(), expected);

    // 2. Drop barrier without explicit flush() writes and flushes 100% of accepted records.
    let (dcw, dcbuf) = SharedBuf::pair();
    {
      let drop_console = ConsoleExporter::with_writer(ExporterConfig::new(), dcw);
      let drop_file = FileExporter::new(FileExporterConfig::new(&drop_path)).unwrap();
      for i in 0..200u64 {
        let msg = make_message(i + 1, 1_700_000_000_000 + i, "drop", LoggerType::Info, &format!("drop-rec-{i}"));
        drop_console.export(&msg).unwrap();
        drop_file.export(&msg).unwrap();
      }
    }
    assert_eq!(SharedBuf::read_utf8(&dcbuf).lines().count(), 200);
    assert_eq!(std::fs::read_to_string(&drop_path).unwrap().lines().count(), 200);
  }

  #[cfg(unix)]
  #[test]
  fn file_exporter_background_worker_rotation_pruning_and_symlink_rejection() {
    use std::os::unix::fs::symlink;

    let dir = TempDirGuard::new("bg-file-rot-sym");
    let outside = TempDirGuard::new("bg-file-outside");
    let log_path = dir.join("worker.log");
    let victim = outside.join("victim.log");
    std::fs::write(&victim, "untouched\n").unwrap();

    let exp = FileExporter::new(FileExporterConfig::new(&log_path).with_rotation(RotationPolicy::Size(64)).with_max_files(Some(3))).unwrap();
    for i in 1..=20u64 {
      exp.export(&make_message(i, 1_700_000_000_000 + i, "bg", LoggerType::Info, &format!("rot-payload-{i:02}-0123456789abcdef"))).unwrap();
    }
    exp.flush();
    let archives = list_rotated(dir.path(), "worker.log.");
    assert!(!archives.is_empty() && archives.len() <= 3, "expected 1..=3 pruned archives, got {}", archives.len());

    // Replace active file with a symlink and trigger background rotation: must reject via O_NOFOLLOW without touching victim.
    std::fs::remove_file(&log_path).unwrap();
    symlink(&victim, &log_path).unwrap();
    exp.export(&make_message(21, 1_700_000_000_021, "bg", LoggerType::Info, "trigger-symlink-rot-0123456789abcdef0123456789")).unwrap();
    exp.flush();
    assert_eq!(std::fs::read_to_string(&victim).unwrap(), "untouched\n");

    // Unlink symlink and recover on background worker.
    std::fs::remove_file(&log_path).unwrap();
    exp.export(&make_message(22, 1_700_000_000_022, "bg", LoggerType::Info, "bg-recovered")).unwrap();
    exp.flush();
    assert!(std::fs::read_to_string(&log_path).unwrap().contains("bg-recovered"));
  }

  #[cfg(unix)]
  #[test]
  fn file_exporter_rejects_fifo_without_hanging() {
    use std::process::Command;
    use std::time::{Duration, Instant};

    let dir = TempDirGuard::new("fifo-reject");
    let fifo_path = dir.join("trap.log");
    let status = Command::new("mkfifo").arg(&fifo_path).status().expect("run mkfifo");
    assert!(status.success(), "mkfifo failed");

    // 1. Opening a FIFO with no reader must fail fast (O_NONBLOCK -> ENXIO -> InvalidInput) without hanging.
    let start = Instant::now();
    let err = FileExporter::new(FileExporterConfig::new(&fifo_path)).err().expect("FIFO must be rejected");
    assert!(start.elapsed() < Duration::from_secs(1), "FIFO open hung: {:?}", start.elapsed());
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);

    // 2. Opening a FIFO even when a reader is attached must fail fast via !meta.is_file().
    let (ready_tx, ready_rx) = mpsc::channel();
    let (done_tx, done_rx) = mpsc::channel();
    let fifo_for_reader = fifo_path.clone();
    let reader_handle = std::thread::spawn(move || {
      // Open FIFO read+write so open() never blocks on POSIX and keeps a reader attached.
      let _reader = std::fs::OpenOptions::new().read(true).write(true).open(&fifo_for_reader);
      let _ = ready_tx.send(());
      let _ = done_rx.recv_timeout(Duration::from_secs(2));
    });
    ready_rx.recv_timeout(Duration::from_secs(2)).expect("reader ready");
    let start_with_reader = Instant::now();
    let err_with_reader = FileExporter::new(FileExporterConfig::new(&fifo_path)).err().expect("FIFO with reader must be rejected");
    assert!(start_with_reader.elapsed() < Duration::from_secs(1), "FIFO open with reader hung: {:?}", start_with_reader.elapsed());
    assert_eq!(err_with_reader.kind(), std::io::ErrorKind::InvalidInput);
    let _ = done_tx.send(());
    reader_handle.join().unwrap();

    // 3. Replacing an active log file with a FIFO before rotation must fail fast without hanging.
    let active_path = dir.join("active.log");
    let exp = FileExporter::new(FileExporterConfig::new(&active_path).with_rotation(RotationPolicy::Size(50))).unwrap();
    exp.export(&make_message(1, 1_700_000_000_000, "fifo", LoggerType::Info, "first-record-padding-0123456789abcdef")).unwrap();
    exp.flush();
    std::fs::remove_file(&active_path).unwrap();
    assert!(Command::new("mkfifo").arg(&active_path).status().expect("mkfifo active").success());
    let rot_start = Instant::now();
    exp.export(&make_message(2, 1_700_000_000_001, "fifo", LoggerType::Info, "second-record-triggers-rotation-abcdef")).unwrap();
    exp.flush();
    assert!(rot_start.elapsed() < Duration::from_secs(1), "FIFO rotation hung: {:?}", rot_start.elapsed());
  }

  #[test]
  fn file_exporter_flushes_bufwriter_on_idle_drain() {
    use std::time::{Duration, Instant};

    let dir = TempDirGuard::new("idle-drain-flush");
    let log_path = dir.join("idle.log");
    let exp = FileExporter::new(FileExporterConfig::new(&log_path)).unwrap();
    exp.export(&make_message(1, 1_700_000_000_000, "idle", LoggerType::Info, "persisted-without-explicit-flush")).unwrap();

    // Do NOT call exp.flush() or drop(exp): the worker must flush BufWriter<File> as soon as the channel drains.
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
      let content = std::fs::read_to_string(&log_path).unwrap();
      if content.contains("persisted-without-explicit-flush") {
        break;
      }
      assert!(Instant::now() < deadline, "timed out waiting for idle-drain flush; file content: {content:?}");
      std::thread::sleep(Duration::from_millis(5));
    }
  }

  #[test]
  fn pretty_format_quotes_forged_key_value_fields() {
    use std::collections::BTreeMap;

    let msg = Message {
      sn: 42,
      ts: 1_700_000_000_042,
      name: Arc::from("auth role=admin"),
      kind: LoggerType::Warn,
      level: LoggerLevel::Warn.as_u8(),
      args: vec!["login failed".into(), "role=admin".into(), "quote=\"bad\"\\path".into(), "".into()],
      bindings: Bindings::from(BTreeMap::from([
        ("empty".to_owned(), LogValue::from("")),
        ("forged=key".to_owned(), LogValue::from("v1")),
        ("normal".to_owned(), LogValue::from("ok")),
        ("user".to_owned(), LogValue::from("alice role=admin \"quoted\"")),
      ])),
    };

    let rendered = cordis_logger::render_pretty(&msg);
    assert_eq!(
      rendered,
      "22:13:20.042 [W] \"auth role=admin\" \"login failed\" \"role=admin\" \"quote=\\\"bad\\\"\\\\path\" \"\" empty=\"\" \"forged=key\"=v1 normal=ok user=\"alice role=admin \\\"quoted\\\"\""
    );
    // Ensure `role=admin` never appears as an unquoted top-level structured field.
    assert!(rendered.contains("user=\"alice role=admin \\\"quoted\\\"\""));
    assert!(rendered.contains(" \"role=admin\" "));
    assert!(!rendered.ends_with(" role=admin"));
  }

  #[cfg(feature = "json")]
  #[test]
  fn json_format_sanitizes_unicode_bidi_controls() {
    const BIDI: [char; 12] = ['\u{061C}', '\u{200E}', '\u{200F}', '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}', '\u{202E}', '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}'];

    let dir = TempDirGuard::new("json-bidi-sanitize");
    let json_path = dir.join("bidi.jsonl");
    let (writer, console_buf) = SharedBuf::pair();
    let svc = service_clean();
    svc.register_exporter(Arc::new(ConsoleExporter::with_writer(ExporterConfig::new().with_format(OutputFormat::Json), writer)));
    svc.register_exporter(Arc::new(FileExporter::new(FileExporterConfig::new(&json_path).with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Json))).unwrap()));

    let logger = svc.logger("svc\u{202E}admin\u{2066}x\u{2069}").child([("k\u{200E}\u{200F}".to_owned(), LogValue::from("v\u{061C}\u{202A}\u{202B}\u{202C}\u{202D}"))]);
    logger.info_fields(vec!["hello\u{202E}world café 日本語".into(), LogValue::Uint(7)], [("f\u{2067}\u{2068}", LogValue::from("val\u{2066}\u{2069}"))]);
    svc.flush();

    let console_out = SharedBuf::read_utf8(&console_buf);
    let file_out = std::fs::read_to_string(&json_path).unwrap();
    assert_eq!(console_out, file_out);
    assert_eq!(file_out.lines().count(), 1);

    // Raw JSON wire output must contain zero raw BiDi characters.
    for ch in BIDI {
      assert!(!file_out.contains(ch), "raw BiDi U+{:04X} leaked into JSON output: {file_out:?}", ch as u32);
    }

    // Parsed JSON must emit flat primitives with BiDi chars escaped and normal UTF-8 intact.
    let parsed: serde_json::Value = serde_json::from_str(file_out.trim_end_matches('\n')).unwrap();
    let name = parsed["name"].as_str().unwrap();
    let arg0 = parsed["args"][0].as_str().unwrap();
    for ch in BIDI {
      assert!(!name.contains(ch), "raw BiDi U+{:04X} in parsed.name", ch as u32);
      assert!(!arg0.contains(ch), "raw BiDi U+{:04X} in parsed.args[0]", ch as u32);
      for (k, v) in parsed["bindings"].as_object().unwrap() {
        assert!(!k.contains(ch), "raw BiDi U+{:04X} in parsed.bindings key", ch as u32);
        if let Some(s) = v.as_str() {
          assert!(!s.contains(ch), "raw BiDi U+{:04X} in parsed.bindings value", ch as u32);
        }
      }
    }
    assert!(name.contains("\\u{202e}"));
    assert!(arg0.contains("café 日本語"));
    assert_eq!(parsed["args"][1], serde_json::json!(7));
  }

  #[cfg(unix)]
  #[test]
  fn file_exporter_prune_archives_skips_symlinks() {
    use std::os::unix::fs::symlink;

    let dir = TempDirGuard::new("prune-skip-sym");
    let outside = TempDirGuard::new("prune-outside");
    let target = outside.join("precious.log");
    std::fs::write(&target, "keep-precious\n").unwrap();

    // Plant an old-dated symlink matching the archive pattern; pruning must not delete or follow it.
    let sym_archive = dir.join("app.log.2020-01-01.000001");
    symlink(&target, &sym_archive).unwrap();

    let log_path = dir.join("app.log");
    let exp = FileExporter::new(FileExporterConfig::new(&log_path).with_rotation(RotationPolicy::Size(50)).with_max_files(Some(2))).unwrap();
    for i in 1..=6u64 {
      exp.export(&make_message(i, 1_700_000_000_000 + i, "app", LoggerType::Info, &format!("rec-{i:02}-padding-0123456789abcdef"))).unwrap();
    }
    exp.flush();

    assert!(std::fs::symlink_metadata(&sym_archive).unwrap().file_type().is_symlink(), "symlinked archive entry must not be removed");
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep-precious\n");
    let regular_archives: Vec<_> = list_rotated(dir.path(), "app.log.2023-").into_iter().collect();
    assert_eq!(regular_archives.len(), 2);
  }

  #[test]
  fn worker_side_encoding_reuses_buffer_across_formats_and_validates_synchronously() {
    let dir = TempDirGuard::new("worker-encode-formats");
    let postcard_path = dir.join("records.postcard");
    let pretty_path = dir.join("records.log");
    let (writer, console_buf) = SharedBuf::pair();

    let svc = service_clean();
    let console_exp = Arc::new(ConsoleExporter::with_writer(ExporterConfig::new().with_format(OutputFormat::Pretty), writer));
    let file_pretty = Arc::new(FileExporter::new(FileExporterConfig::new(&pretty_path).with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Pretty))).unwrap());
    let file_postcard = Arc::new(FileExporter::new(FileExporterConfig::new(&postcard_path).with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Postcard))).unwrap());

    svc.register_exporter(console_exp);
    svc.register_exporter(file_pretty);
    svc.register_exporter(file_postcard);

    // Emit records concurrently across threads, including an oversized payload (> 64 KiB) to exercise
    // worker buffer reuse and shrink-back without losing or corrupting any frames.
    let barrier = Arc::new(Barrier::new(4));
    let mut handles = Vec::new();
    for tid in 0..4usize {
      let s = svc.clone();
      let b = Arc::clone(&barrier);
      handles.push(std::thread::spawn(move || {
        let log = s.logger(format!("worker:{tid}"));
        b.wait();
        if tid == 0 {
          log.info_fields(vec![LogValue::from("x".repeat(70 * 1024))], [("kind", LogValue::from("oversized"))]);
        }
        for i in 0..25u64 {
          log.info_fields(vec![LogValue::from(format!("msg-{tid}-{i}"))], [("tid", LogValue::Uint(tid as u64)), ("idx", LogValue::Uint(i))]);
        }
      }));
    }
    for h in handles {
      h.join().unwrap();
    }
    svc.flush();

    let console_out = SharedBuf::read_utf8(&console_buf);
    let pretty_out = std::fs::read_to_string(&pretty_path).unwrap();
    assert_eq!(console_out.lines().count(), 101);
    assert_eq!(pretty_out.lines().count(), 101);

    let frames = decode_postcard_frames(&std::fs::read(&postcard_path).unwrap());
    assert_eq!(frames.len(), 101);
    assert!(frames.iter().any(|m| m.bindings.get("kind") == Some(&LogValue::from("oversized"))));

    // Synchronous validation rejects non-finite JSON floats on caller thread before enqueueing.
    let nan_msg = Message {
      sn: 999,
      ts: 1_700_000_000_000,
      name: Arc::from("nan"),
      kind: LoggerType::Info,
      level: LoggerLevel::Info.as_u8(),
      args: vec![LogValue::Float(f64::NAN)],
      bindings: Bindings::default(),
    };
    let json_path = dir.join("nan.jsonl");
    let json_file = FileExporter::new(FileExporterConfig::new(&json_path).with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Json))).unwrap();
    let err = json_file.export(&nan_msg).unwrap_err();
    #[cfg(feature = "json")]
    assert!(err.contains("non-finite"), "unexpected error: {err}");
    #[cfg(not(feature = "json"))]
    assert!(err.contains("json"), "unexpected error: {err}");
  }

  #[test]
  fn pretty_timestamps_and_ansi_options() {
    use cordis_logger::{render_pretty, render_pretty_with};

    // Default ExporterConfig enables timestamps and disables ANSI.
    let def = ExporterConfig::default();
    assert!(def.timestamps && !def.ansi);

    // 1_700_000_000_042 ms % 86_400_000 == 22:13:20.042 UTC.
    let msg = make_message(1, 1_700_000_000_042, "http", LoggerType::Info, "ready");
    assert_eq!(render_pretty(&msg), "22:13:20.042 [I] http ready");
    assert_eq!(render_pretty_with(&msg, true, false), "22:13:20.042 [I] http ready");
    assert_eq!(render_pretty_with(&msg, false, false), "[I] http ready");
    assert_eq!(render_pretty_with(&msg, true, true), "\x1b[2m22:13:20.042\x1b[0m \x1b[32m[I]\x1b[0m http ready");
    assert_eq!(render_pretty_with(&msg, false, true), "\x1b[32m[I]\x1b[0m http ready");

    // Verify all 5 LoggerType ANSI colors.
    for (kind, expected_prefix) in [
      (LoggerType::Error, "\x1b[1;31m[E]\x1b[0m "),
      (LoggerType::Warn, "\x1b[33m[W]\x1b[0m "),
      (LoggerType::Info, "\x1b[32m[I]\x1b[0m "),
      (LoggerType::Debug, "\x1b[36m[D]\x1b[0m "),
      (LoggerType::Trace, "\x1b[90m[T]\x1b[0m "),
    ] {
      let m = make_message(1, 0, "lvl", kind, "ok");
      assert!(render_pretty_with(&m, false, true).starts_with(expected_prefix), "unexpected color for {kind:?}");
    }

    // Untrusted escape sequences in user data are still sanitized when ansi=true.
    let hostile = make_message(2, 0, "app\x1b[31m", LoggerType::Warn, "msg\x1b[2J");
    let rendered = render_pretty_with(&hostile, false, true);
    assert_eq!(rendered, "\x1b[33m[W]\x1b[0m \"app\\x1b[31m\" \"msg\\x1b[2J\"");

    // ExporterConfig builders thread through ConsoleExporter.
    let (writer, buf) = SharedBuf::pair();
    let cfg = ExporterConfig::new().with_timestamps(false).with_ansi(true);
    let exp = ConsoleExporter::with_writer(cfg, writer);
    exp.export(&msg).unwrap();
    exp.flush();
    assert_eq!(SharedBuf::read_utf8(&buf), "\x1b[32m[I]\x1b[0m http ready\n");
  }

  #[cfg(feature = "json")]
  #[test]
  fn json_wire_emits_flat_primitives_for_all_log_value_variants() {
    use std::collections::BTreeMap;

    let msg = Message {
      sn: 7,
      ts: 1_700_000_000_123,
      name: Arc::from("api"),
      kind: LoggerType::Info,
      level: LoggerLevel::Info.as_u8(),
      args: vec![LogValue::from("hello"), LogValue::Int(-42), LogValue::Uint(99), LogValue::Float(1.5), LogValue::Bool(true), LogValue::Null],
      bindings: Bindings::from(BTreeMap::from([
        ("b".to_owned(), LogValue::Bool(false)),
        ("f".to_owned(), LogValue::Float(0.25)),
        ("i".to_owned(), LogValue::Int(-7)),
        ("n".to_owned(), LogValue::Null),
        ("s".to_owned(), LogValue::from("ok")),
        ("u".to_owned(), LogValue::Uint(200)),
      ])),
    };

    let (writer, buf) = SharedBuf::pair();
    let exp = ConsoleExporter::with_writer(ExporterConfig::new().with_format(OutputFormat::Json), writer);
    exp.export(&msg).unwrap();
    exp.flush();
    let raw = SharedBuf::read_utf8(&buf);
    for forbidden in ["\"String\"", "\"Int\"", "\"Uint\"", "\"Float\"", "\"Bool\"", "\"Null\""] {
      assert!(!raw.contains(forbidden), "unexpected enum tag {forbidden} in JSON output: {raw}");
    }
    let v: serde_json::Value = serde_json::from_str(raw.trim()).unwrap();
    assert_eq!(v["args"], serde_json::json!(["hello", -42, 99, 1.5, true, null]));
    assert_eq!(v["bindings"], serde_json::json!({"b": false, "f": 0.25, "i": -7, "n": null, "s": "ok", "u": 200}));
  }

  #[test]
  fn console_sink_batched_multi_exporter_flush_error_propagates_to_all() {
    use std::io::{Read, Write};
    use std::process::{Command, Stdio};

    const CHILD_ENV: &str = "CORDIS_LOGGER_MULTI_FLUSH_ERR_CHILD";
    if std::env::var_os(CHILD_ENV).is_some() {
      // Signal readiness on stderr after the Rust test harness has finished writing its header to stdout,
      // then wait for parent to close stdout pipe and signal via stdin EOF.
      let mut stderr = std::io::stderr().lock();
      let _ = stderr.write_all(b"READY\n");
      let _ = stderr.flush();
      drop(stderr);
      let mut wait = Vec::new();
      let _ = std::io::stdin().read_to_end(&mut wait);

      let cfg = ExporterConfig::new().with_default_level(LoggerLevel::Trace.as_u8());
      let exp1 = ConsoleExporter::with_config(cfg.clone());
      let exp2 = ConsoleExporter::with_config(cfg);

      // Small records (< 8 KiB) stay in BufWriter until flush(), so both exporters enter out_slots
      // in the same flush batch and must BOTH receive the broken-pipe flush error.
      let _ = exp1.export(&make_message(1, 1_700_000_000_001, "m1", LoggerType::Info, "small-1"));
      let _ = exp2.export(&make_message(2, 1_700_000_000_002, "m2", LoggerType::Info, "small-2"));
      exp1.flush();
      exp2.flush();

      let e1 = exp1.last_error();
      let e2 = exp2.last_error();
      assert!(e1.is_some(), "exp1 must record broken-pipe flush error");
      assert!(e2.is_some(), "exp2 must record broken-pipe flush error");
      std::mem::forget(exp1);
      std::mem::forget(exp2);
      std::process::exit(0);
    }

    let mut child = Command::new(std::env::current_exe().unwrap())
      .args(["--exact", "exporters::native::console_sink_batched_multi_exporter_flush_error_propagates_to_all", "--nocapture"])
      .env(CHILD_ENV, "1")
      .stdin(Stdio::piped())
      .stdout(Stdio::piped())
      .stderr(Stdio::piped())
      .spawn()
      .expect("spawn child");

    // Wait until the child enters our test body before closing its stdout pipe.
    let mut stderr = child.stderr.take().unwrap();
    let mut ready_buf = [0u8; 6];
    stderr.read_exact(&mut ready_buf).expect("read child READY marker");
    assert_eq!(&ready_buf, b"READY\n");

    // Close child's stdout read end so flushing stdout fails with EPIPE / broken pipe, then release child via stdin EOF.
    drop(child.stdout.take());
    drop(child.stdin.take());
    let mut err_rest = String::new();
    let _ = stderr.read_to_string(&mut err_rest);
    let status = child.wait().expect("wait child");
    assert!(status.success(), "child failed: stderr={err_rest}");
  }

  #[test]
  fn console_sink_succeeding_flush_preserves_prior_write_error_and_custom_writer_reports_flush_error() {
    use std::io::Read;
    use std::process::{Command, Stdio};
    use std::sync::atomic::AtomicBool;

    const CHILD_ENV: &str = "CORDIS_LOGGER_PRESERVE_ERR_CHILD";
    if std::env::var_os(CHILD_ENV).is_some() {
      // Wait for parent to close stderr pipe while keeping stdout open.
      let mut wait = Vec::new();
      let _ = std::io::stdin().read_to_end(&mut wait);

      let exp = ConsoleExporter::with_config(ExporterConfig::new().with_default_level(LoggerLevel::Trace.as_u8()));
      // 1. Enqueue a small stdout record so `exp`'s slot is queued in `out_slots`.
      let _ = exp.export(&make_message(1, 1_700_000_000_001, "ok", LoggerType::Info, "small-stdout"));
      // 2. Enqueue a > 8 KiB stderr record so `err.write_all` overflows BufWriter immediately onto closed stderr pipe and records an error in `exp`'s ErrorSlot.
      let big = "e".repeat(16 * 1024);
      let _ = exp.export(&make_message(2, 1_700_000_000_002, "bad", LoggerType::Error, &big));
      // 3. Flush drains `out_slots` and succeeds on stdout; it must NOT clear `exp`'s recorded error!
      exp.flush();
      assert!(exp.last_error().is_some(), "succeeding stdout flush must not clear prior stderr write error");
      std::mem::forget(exp);
      std::process::exit(0);
    }

    let mut child = Command::new(std::env::current_exe().unwrap())
      .args(["--exact", "exporters::native::console_sink_succeeding_flush_preserves_prior_write_error_and_custom_writer_reports_flush_error", "--nocapture"])
      .env(CHILD_ENV, "1")
      .stdin(Stdio::piped())
      .stdout(Stdio::piped())
      .stderr(Stdio::piped())
      .spawn()
      .expect("spawn child");

    // Close stderr so stderr write fails, keep stdout drained so stdout flush succeeds.
    drop(child.stderr.take());
    let mut stdout = child.stdout.take().unwrap();
    let reader = std::thread::spawn(move || {
      let mut sink = Vec::new();
      let _ = stdout.read_to_end(&mut sink);
    });
    drop(child.stdin.take());
    let status = child.wait().expect("wait child");
    reader.join().unwrap();
    assert!(status.success(), "child process failed with {status:?}");

    // Also verify custom writer flush error reporting and recovery via `last_error()`.
    struct FlakyFlushWriter {
      fail_flush: Arc<AtomicBool>,
      out: Arc<Mutex<Vec<u8>>>,
    }
    impl std::io::Write for FlakyFlushWriter {
      fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.out.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
      }
      fn flush(&mut self) -> std::io::Result<()> {
        if self.fail_flush.load(Ordering::Acquire) { Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, "forced flush failure")) } else { Ok(()) }
      }
    }

    let fail_flush = Arc::new(AtomicBool::new(true));
    let out = Arc::new(Mutex::new(Vec::new()));
    let exp = ConsoleExporter::with_writer(ExporterConfig::new(), FlakyFlushWriter { fail_flush: Arc::clone(&fail_flush), out: Arc::clone(&out) });
    exp.export(&make_message(1, 0, "w", LoggerType::Info, "first")).unwrap();
    exp.flush();
    assert!(exp.last_error().as_deref().unwrap_or("").contains("forced flush failure"));

    // Once writer recovers, a subsequent write clears last_error().
    fail_flush.store(false, Ordering::Release);
    exp.export(&make_message(2, 1, "w", LoggerType::Info, "second")).unwrap();
    exp.flush();
    assert_eq!(exp.last_error(), None);
  }

  #[test]
  fn layered_bindings_overlay_shadowing_order_serialization_and_json_validation() {
    let svc = service_clean();
    let rec = rec_exporter(LoggerLevel::Trace);
    svc.register_exporter(rec.clone());

    let logger = svc.logger("svc:layer").child([("a", LogValue::from("parent-a")), ("c", LogValue::from("parent-c")), ("e", LogValue::from("parent-e"))]);

    // Call-site fields shadow "c", insert "b" and "d", and deduplicate duplicate key "c" (last-write-wins).
    logger.info_fields(vec!["evt".into()], [("d", LogValue::Uint(4)), ("c", LogValue::from("first-c")), ("b", LogValue::Bool(true)), ("c", LogValue::from("shadow-c"))]);

    let msg = rec.snapshot().pop().unwrap();
    assert!(Arc::ptr_eq(msg.bindings.parent(), &logger.bindings));
    assert_eq!(msg.bindings.len(), 5);
    assert!(!msg.bindings.is_empty());
    assert_eq!(msg.bindings.get("a"), Some(&LogValue::from("parent-a")));
    assert_eq!(msg.bindings.get("b"), Some(&LogValue::Bool(true)));
    assert_eq!(msg.bindings.get("c"), Some(&LogValue::from("shadow-c")));
    assert_eq!(msg.bindings.get("d"), Some(&LogValue::Uint(4)));
    assert_eq!(msg.bindings.get("e"), Some(&LogValue::from("parent-e")));
    assert_eq!(msg.bindings.get("missing"), None);

    // Deterministic sorted key order across parent + overlay.
    let pairs: Vec<(&str, &LogValue)> = msg.bindings.iter().collect();
    let keys: Vec<&str> = pairs.iter().map(|(k, _)| *k).collect();
    assert_eq!(keys, vec!["a", "b", "c", "d", "e"]);

    // Flat Bindings built from BTreeMap compares equal to layered Bindings.
    let flat = Bindings::from(BTreeMap::from([
      ("a".to_owned(), LogValue::from("parent-a")),
      ("b".to_owned(), LogValue::Bool(true)),
      ("c".to_owned(), LogValue::from("shadow-c")),
      ("d".to_owned(), LogValue::Uint(4)),
      ("e".to_owned(), LogValue::from("parent-e")),
    ]));
    assert_eq!(msg.bindings, flat);

    // Pretty and postcard serialization reflect shadowed values in sorted order.
    let pretty = render_pretty(&msg);
    assert!(pretty.ends_with("a=parent-a b=true c=shadow-c d=4 e=parent-e"), "pretty={pretty}");
    let decoded = Message::from_postcard(&msg.to_postcard().unwrap()).unwrap();
    assert_eq!(decoded, *msg);

    // JSON validation respects shadowed keys: parent NaN shadowed by overlay Int succeeds; unshadowed parent NaN fails.
    #[cfg(feature = "json")]
    {
      let (writer, buf) = SharedBuf::pair();
      let json_exp = ConsoleExporter::with_writer(ExporterConfig::new().with_format(OutputFormat::Json), writer);
      let nan_parent = svc.logger("svc:nan").child([("bad", LogValue::Float(f64::NAN)), ("ok", LogValue::Int(1))]);
      let rec2 = rec_exporter(LoggerLevel::Trace);
      svc.register_exporter(rec2.clone());
      nan_parent.info_fields(vec!["shadowed".into()], [("bad", LogValue::Int(42))]);
      nan_parent.info(vec!["unshadowed".into()]);
      let snap = rec2.snapshot();
      let shadowed_msg = &snap[snap.len() - 2];
      let unshadowed_msg = &snap[snap.len() - 1];

      json_exp.export(shadowed_msg).expect("shadowed NaN should be valid JSON");
      let err = json_exp.export(unshadowed_msg).unwrap_err();
      assert!(err.contains("non-finite"), "expected non-finite error, got: {err}");
      json_exp.flush();
      let parsed: serde_json::Value = serde_json::from_str(SharedBuf::read_utf8(&buf).trim()).unwrap();
      assert_eq!(parsed["bindings"], serde_json::json!({"bad": 42, "ok": 1}));
    }
  }

  #[test]
  fn nonblocking_queue_full_drops_record_error_and_blocking_flush_shutdown_unblock() {
    use std::time::{Duration, Instant};

    struct GatedWriter {
      entered_tx: Mutex<Option<mpsc::Sender<()>>>,
      release_rx: Mutex<Option<mpsc::Receiver<()>>>,
      writes: Arc<Mutex<usize>>,
    }
    impl std::io::Write for GatedWriter {
      fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if let Some(tx) = self.entered_tx.lock().unwrap().take() {
          let _ = tx.send(());
        }
        if let Some(rx) = self.release_rx.lock().unwrap().take() {
          let _ = rx.recv();
        }
        *self.writes.lock().unwrap() += 1;
        Ok(buf.len())
      }
      fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
      }
    }

    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let writes = Arc::new(Mutex::new(0usize));
    let exp = ConsoleExporter::with_writer(ExporterConfig::new(), GatedWriter { entered_tx: Mutex::new(Some(entered_tx)), release_rx: Mutex::new(Some(release_rx)), writes: Arc::clone(&writes) });
    // Keep release_tx in a guard declared AFTER `exp` so unwind drops it BEFORE `exp` and never deadlocks.
    let mut release_tx = Some(release_tx);

    // First message enters the writer and blocks on the gate.
    exp.export(&make_message(0, 0, "q", LoggerType::Info, "gate")).unwrap();
    entered_rx.recv_timeout(Duration::from_secs(2)).expect("worker entered gated writer");

    // Fill the bounded channel until `export()` fails fast with "queue full".
    let mut saw_full = false;
    for i in 1..=(cordis_logger::DEFAULT_QUEUE_CAPACITY as u64 + 64) {
      if let Err(err) = exp.export(&make_message(i, i, "q", LoggerType::Info, "fill")) {
        assert!(err.contains("queue full"), "unexpected error: {err}");
        saw_full = true;
        break;
      }
    }
    assert!(saw_full, "expected bounded channel to report queue full");
    assert!(exp.last_error().as_deref().unwrap_or("").contains("queue full"));

    // Release the worker shortly after calling blocking `flush()`, verifying flush unblocks promptly.
    let tx = release_tx.take().unwrap();
    let release_thread = std::thread::spawn(move || {
      std::thread::sleep(Duration::from_millis(20));
      let _ = tx.send(());
    });
    let start = Instant::now();
    exp.flush();
    release_thread.join().unwrap();
    assert!(start.elapsed() < Duration::from_secs(2), "flush took too long: {:?}", start.elapsed());

    // Subsequent successful write clears last_error() and Drop shuts down promptly.
    exp.export(&make_message(9999, 9999, "q", LoggerType::Info, "after")).unwrap();
    exp.flush();
    assert_eq!(exp.last_error(), None);
    let drop_start = Instant::now();
    drop(exp);
    assert!(drop_start.elapsed() < Duration::from_secs(2), "drop took too long: {:?}", drop_start.elapsed());
    assert!(*writes.lock().unwrap() > 1);
  }
}

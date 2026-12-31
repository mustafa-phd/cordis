use std::io::{self, Write};
use std::sync::{
  Arc,
  atomic::{AtomicBool, Ordering},
};

#[cfg(feature = "json")]
use cordis_logger::TimestampFormat;
use cordis_logger::{BackpressureMode, ConsoleExporter, Exporter, ExporterConfig, JsonFormatOptions, LogValue, LoggerLevel, LoggerService, Message, OutputFormat, WriterExporter};

#[cfg(not(target_arch = "wasm32"))]
use crate::common::{GatedWriter, WriteGate};
use crate::common::{SharedBuf, strip_console};

#[test]
fn writer_exporter_formats_pretty_postcard_and_json_into_custom_sink() {
  // Pretty format via LoggerService
  let buf = SharedBuf::default();
  let exp = Arc::new(WriterExporter::with_config(buf.clone(), ExporterConfig::new().with_format(OutputFormat::Pretty).with_timestamps(false).with_backpressure(BackpressureMode::Block)));
  let svc = LoggerService::new();
  strip_console(&svc);
  svc.register_exporter(exp.clone());

  let log = svc.logger("custom:sink");
  log.info_fields(vec!["hello writer".into()], [("req", LogValue::Uint(42))]);
  exp.flush();

  let out = buf.text();
  assert!(out.contains("[I] custom:sink \"hello writer\" req=42\n"), "unexpected pretty output: {out:?}");
  assert_eq!(exp.last_error(), None);
  assert_eq!(exp.dropped_count(), 0);
  exp.shutdown();

  // Subsequent exports after shutdown return disconnected error.
  let err = exp.export(&Message {
    sn: 1,
    ts: 0,
    name: Arc::from("after"),
    kind: cordis_logger::LoggerType::Info,
    level: LoggerLevel::Info.as_u8(),
    args: vec![],
    bindings: Default::default(),
    trace_id: None,
    span_id: None,
    parent_span_id: None,
    trace_flags: 0,
    span_name: None,
    span_names: None,
    tracestate: None,
    file: None,
    line: None,
    thread_id: None,
    thread_name: None,
  });
  let err = err.expect_err("export after shutdown must fail");
  assert!(err.to_string().contains("disconnected"), "expected disconnected error, got: {err}");
  assert!(exp.last_error().is_some_and(|e| e.contains("disconnected")));

  // Postcard framed format
  let pc_buf = SharedBuf::default();
  let pc_exp = Arc::new(WriterExporter::with_config(pc_buf.clone(), ExporterConfig::new().with_format(OutputFormat::Postcard).with_backpressure(BackpressureMode::Block)));
  let pc_svc = LoggerService::new();
  strip_console(&pc_svc);
  pc_svc.register_exporter(pc_exp.clone());
  pc_svc.logger("pc:sink").warn(vec!["framed".into()]);
  pc_exp.flush();
  let raw = pc_buf.bytes();
  assert!(raw.len() > 4);
  let frame_len = u32::from_be_bytes(raw[..4].try_into().unwrap()) as usize;
  assert_eq!(raw.len(), 4 + frame_len);
  let decoded = Message::from_postcard(&raw[4..]).expect("valid postcard frame");
  assert_eq!(decoded.name.as_ref(), "pc:sink");
  assert_eq!(decoded.args[0].as_str(), Some("framed"));
  pc_exp.shutdown();

  // JSON format when json feature is enabled
  #[cfg(feature = "json")]
  {
    let json_buf = SharedBuf::default();
    let json_exp = Arc::new(WriterExporter::with_config(
      json_buf.clone(),
      ExporterConfig::new().with_format(OutputFormat::Json).with_timestamps(true).with_timestamp_format(TimestampFormat::EpochMs).with_backpressure(BackpressureMode::Block),
    ));
    let json_svc = LoggerService::new();
    strip_console(&json_svc);
    json_svc.register_exporter(json_exp.clone());
    json_svc.logger("json:sink").info(vec!["structured".into()]);
    json_exp.flush();
    let parsed: serde_json::Value = serde_json::from_str(json_buf.text().trim()).expect("valid json line");
    assert_eq!(parsed["name"], "json:sink");
    assert_eq!(parsed["args"][0], "structured");
    json_exp.shutdown();
  }
}

#[test]
fn writer_exporter_reports_and_recovers_from_io_errors() {
  struct FlakyWriter {
    fail: Arc<AtomicBool>,
    out: SharedBuf,
  }
  impl Write for FlakyWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
      if self.fail.load(Ordering::Acquire) {
        return Err(io::Error::new(io::ErrorKind::BrokenPipe, "synthetic sink failure"));
      }
      self.out.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
      Ok(())
    }
  }

  let fail = Arc::new(AtomicBool::new(true));
  let out = SharedBuf::default();
  let exp = Arc::new(WriterExporter::with_config(FlakyWriter { fail: Arc::clone(&fail), out: out.clone() }, ExporterConfig::new().with_timestamps(false).with_backpressure(BackpressureMode::Block)));
  let svc = LoggerService::new();
  strip_console(&svc);
  svc.register_exporter(exp.clone());

  let log = svc.logger("flaky");
  log.info(vec!["first".into()]);
  exp.flush();
  assert!(exp.last_error().is_some_and(|e| e.contains("synthetic sink failure")));

  fail.store(false, Ordering::Release);
  log.info(vec!["recovered".into()]);
  exp.flush();
  assert_eq!(exp.last_error(), None);
  assert!(out.text().contains("recovered"));
  exp.shutdown();
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn writer_exporter_lossy_backpressure_and_concurrent_writes() {
  use std::sync::Barrier;

  // Test Lossy backpressure drops when bounded queue is saturated.
  let gate = WriteGate::new();
  let blocked_out = SharedBuf::default();
  let lossy = Arc::new(WriterExporter::with_config(
    GatedWriter::new(Arc::clone(&gate), blocked_out.clone(), true),
    ExporterConfig::new().with_timestamps(false).with_queue_capacity(2).with_queue_max_bytes(256).with_backpressure(BackpressureMode::Lossy),
  ));
  let svc = LoggerService::new();
  strip_console(&svc);
  svc.register_exporter(lossy.clone());
  let log = svc.logger("bp");
  for i in 0..32u64 {
    log.info(vec![LogValue::from(format!("payload-{i:02}-xxxxxxxxxxxx"))]);
  }
  assert!(lossy.dropped_count() > 0, "expected bounded lossy queue to drop records under saturation");
  gate.release();
  lossy.shutdown();

  // Test concurrent multi-threaded writes with Block backpressure lose zero records.
  let mt_buf = SharedBuf::default();
  let mt_exp = Arc::new(WriterExporter::with_config(mt_buf.clone(), ExporterConfig::new().with_timestamps(false).with_backpressure(BackpressureMode::Block)));
  let mt_svc = LoggerService::new();
  strip_console(&mt_svc);
  mt_svc.register_exporter(mt_exp.clone());

  let threads = 4usize;
  let per_thread = 100usize;
  let barrier = Arc::new(Barrier::new(threads));
  let handles: Vec<_> = (0..threads)
    .map(|t| {
      let (svc, b) = (mt_svc.clone(), Arc::clone(&barrier));
      std::thread::spawn(move || {
        let log = svc.logger(format!("mt:w{t}"));
        b.wait();
        for i in 0..per_thread {
          log.info(vec![LogValue::from(format!("t{t}-m{i}"))]);
        }
      })
    })
    .collect();
  for h in handles {
    h.join().unwrap();
  }
  mt_exp.flush();
  assert_eq!(mt_exp.dropped_count(), 0);
  assert_eq!(mt_buf.text().lines().count(), threads * per_thread);
  mt_exp.shutdown();
}

#[test]
fn exporter_try_with_config_and_with_config_validate_json_options() {
  let invalid_schemas = [JsonFormatOptions::CORDIS.with_level_key("type"), JsonFormatOptions::CORDIS.with_args_key("trace_id")];

  for schema in invalid_schemas {
    let expected_err = schema.validate().unwrap_err();
    let bad_json_cfg = ExporterConfig::new().with_format(OutputFormat::Json).with_json_options(schema);
    assert_eq!(bad_json_cfg.validate(), Err(expected_err));

    assert_eq!(WriterExporter::try_with_config(SharedBuf::default(), bad_json_cfg.clone()).err(), Some(expected_err));
    assert_eq!(ConsoleExporter::try_with_config(bad_json_cfg.clone()).err(), Some(expected_err));

    // with_config fails fast on invalid JSON key configuration.
    let writer_panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
      let _ = WriterExporter::with_config(SharedBuf::default(), bad_json_cfg.clone());
    }));
    assert!(writer_panic.is_err(), "WriterExporter::with_config must fail fast on invalid JSON options");

    let console_panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
      let _ = ConsoleExporter::with_config(bad_json_cfg);
    }));
    assert!(console_panic.is_err(), "ConsoleExporter::with_config must fail fast on invalid JSON options");

    // Non-JSON formats must ignore invalid JsonFormatOptions.
    for format in [OutputFormat::Pretty, OutputFormat::Postcard] {
      let non_json_cfg = ExporterConfig::new().with_format(format).with_json_options(schema);
      assert_eq!(non_json_cfg.validate(), Ok(()));
      let w_exp = WriterExporter::try_with_config(SharedBuf::default(), non_json_cfg.clone()).expect("non-JSON WriterExporter must succeed");
      w_exp.shutdown();
      let c_exp = ConsoleExporter::try_with_config(non_json_cfg).expect("non-JSON ConsoleExporter must succeed");
      c_exp.shutdown();
    }
  }

  // Valid JSON presets construct cleanly via try_with_config.
  for preset in [JsonFormatOptions::CORDIS, JsonFormatOptions::GCP] {
    let ok_cfg = ExporterConfig::new().with_format(OutputFormat::Json).with_json_options(preset);
    assert_eq!(ok_cfg.validate(), Ok(()));
    let w_exp = WriterExporter::try_with_config(SharedBuf::default(), ok_cfg.clone()).expect("valid JSON WriterExporter must succeed");
    w_exp.shutdown();
    let c_exp = ConsoleExporter::try_with_config(ok_cfg).expect("valid JSON ConsoleExporter must succeed");
    c_exp.shutdown();
  }
}

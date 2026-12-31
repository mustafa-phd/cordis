use std::borrow::Cow;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

#[cfg(feature = "json")]
use cordis_logger::OutputFormat;
use cordis_logger::{
  EncodeScratch, Exporter, ExporterConfig, FormatOptions, LogValue, LoggerLevel, LoggerService, LoggerType, MAX_LOG_FILE_BYTES, MAX_LOG_STRING_BYTES, Message, PostcardDecodeError, encode_record,
  encode_record_into,
};

use crate::common::{make_msg, new_test_service, strip_console};

#[test]
fn track_caller_captures_borrowed_file_and_exact_line_across_level_methods() {
  let (svc, cap) = new_test_service(0, LoggerLevel::Trace);
  let log = svc.logger("loc:test");

  let l_error = line!() + 1;
  log.error(vec!["e".into()]);
  let l_error_f = line!() + 1;
  log.error_fields(vec!["ef".into()], [("k", LogValue::Uint(1))]);
  let l_warn = line!() + 1;
  log.warn(vec!["w".into()]);
  let l_warn_f = line!() + 1;
  log.warn_fields(vec!["wf".into()], [("k", LogValue::Uint(2))]);
  let l_info = line!() + 1;
  log.info(vec!["i".into()]);
  let l_info_f = line!() + 1;
  log.info_fields(vec!["if".into()], [("k", LogValue::Uint(3))]);
  let l_debug = line!() + 1;
  log.debug(vec!["d".into()]);
  let l_debug_f = line!() + 1;
  log.debug_fields(vec!["df".into()], [("k", LogValue::Uint(4))]);
  let l_trace = line!() + 1;
  log.trace(vec!["t".into()]);
  let l_trace_f = line!() + 1;
  log.trace_fields(vec!["tf".into()], [("k", LogValue::Uint(5))]);
  let l_log = line!() + 1;
  log.log(LoggerType::Info, LoggerLevel::Info.as_u8(), vec!["raw".into()]);
  let l_log_f = line!() + 1;
  log.log_with_fields(LoggerType::Warn, LoggerLevel::Warn.as_u8(), vec!["rawf".into()], [("k", LogValue::Uint(6))]);

  let expected_lines = [l_error, l_error_f, l_warn, l_warn_f, l_info, l_info_f, l_debug, l_debug_f, l_trace, l_trace_f, l_log, l_log_f];
  let records = cap.snapshot();
  assert_eq!(records.len(), expected_lines.len());
  for (msg, expected_line) in records.iter().zip(expected_lines) {
    assert!(matches!(msg.file, Some(Cow::Borrowed(f)) if f == file!()), "expected Cow::Borrowed({}), got {:?}", file!(), msg.file);
    assert_eq!(msg.line, Some(expected_line));
  }
}

#[test]
fn postcard_roundtrip_and_oversized_file_and_budget_rejection() {
  let mut msg = make_msg(10, 1_700_000_000_010, "loc:wire", LoggerType::Info, "hello");
  msg.file = Some(Cow::Borrowed("crates/cordis-logger/src/lib.rs"));
  msg.line = Some(123);

  let raw = msg.to_postcard().unwrap();
  let decoded = Message::from_postcard(&raw).unwrap();
  assert_eq!(decoded, msg);
  assert_eq!(decoded.file.as_deref(), Some("crates/cordis-logger/src/lib.rs"));
  assert_eq!(decoded.line, Some(123));

  // Exact MAX_LOG_FILE_BYTES boundary succeeds.
  let mut exact = make_msg(11, 1_700_000_000_011, "loc:exact", LoggerType::Info, "ok");
  exact.file = Some(Cow::Owned("a".repeat(MAX_LOG_FILE_BYTES)));
  exact.line = Some(1);
  let exact_raw = exact.to_postcard().unwrap();
  assert_eq!(Message::from_postcard(&exact_raw).unwrap(), exact);

  // Exceeding MAX_LOG_FILE_BYTES by 1 byte is rejected.
  let mut oversized = make_msg(12, 1_700_000_000_012, "loc:over", LoggerType::Info, "bad");
  oversized.file = Some(Cow::Owned("a".repeat(MAX_LOG_FILE_BYTES + 1)));
  oversized.line = Some(2);
  let oversized_raw = oversized.to_postcard().unwrap();
  let err = Message::from_postcard(&oversized_raw).expect_err("oversized file path must be rejected");
  assert!(matches!(err, PostcardDecodeError::Postcard(postcard::Error::SerdeDeCustom)), "unexpected error: {err:?}");

  // File path charges the total decode byte budget.
  let mut budget_msg = make_msg(13, 1_700_000_000_013, "loc:budget", LoggerType::Info, "x");
  budget_msg.args = vec![
    LogValue::String("a".repeat(MAX_LOG_STRING_BYTES)),
    LogValue::String("b".repeat(MAX_LOG_STRING_BYTES)),
    LogValue::String("c".repeat(MAX_LOG_STRING_BYTES)),
    LogValue::String("d".repeat(MAX_LOG_STRING_BYTES - 512)),
  ];
  budget_msg.file = Some(Cow::Owned("p".repeat(MAX_LOG_FILE_BYTES)));
  let budget_raw = budget_msg.to_postcard().unwrap();
  let budget_err = Message::from_postcard(&budget_raw).expect_err("file path must charge decode byte budget");
  assert!(matches!(budget_err, PostcardDecodeError::Postcard(postcard::Error::SerdeDeCustom) | PostcardDecodeError::PayloadTooLarge { .. }), "unexpected budget error: {budget_err:?}");

  #[cfg(feature = "json")]
  {
    let json_wire = serde_json::to_string(&msg).unwrap();
    assert_eq!(serde_json::from_str::<Message>(&json_wire).unwrap(), msg);

    let over_json = serde_json::to_string(&oversized).unwrap();
    let over_json_err = serde_json::from_str::<Message>(&over_json).unwrap_err().to_string();
    assert!(over_json_err.contains("maximum byte length"), "unexpected json oversized file error: {over_json_err}");

    let budget_json = serde_json::to_string(&budget_msg).unwrap();
    let budget_json_err = serde_json::from_str::<Message>(&budget_json).unwrap_err().to_string();
    assert!(budget_json_err.contains("maximum total byte budget"), "unexpected json budget error: {budget_json_err}");

    let legacy_json = r#"{"sn":1,"ts":2,"name":"legacy","type":"info","level":2,"args":[{"String":"hi"}]}"#;
    let legacy: Message = serde_json::from_str(legacy_json).unwrap();
    assert_eq!(legacy.file, None);
    assert_eq!(legacy.line, None);
  }
}

#[test]
fn pretty_toggles_and_sanitization() {
  let mut msg = make_msg(1, 1_700_000_000_001, "app", LoggerType::Info, "ready");
  msg.file = Some(Cow::Borrowed("src/main.rs"));
  msg.line = Some(42);

  let base = FormatOptions::default();
  assert!(!base.file && !base.line_number);
  assert!(!ExporterConfig::default().file && !ExporterConfig::default().line_number);

  let render = |opts: FormatOptions, m: &Message| String::from_utf8(encode_record(opts, m).unwrap()).unwrap();

  assert_eq!(render(base, &msg), "[I] app ready\n");
  assert_eq!(render(base.with_file(true), &msg), "[I] app src/main.rs ready\n");
  assert_eq!(render(base.with_line_number(true), &msg), "[I] app 42 ready\n");
  assert_eq!(render(base.with_file(true).with_line_number(true), &msg), "[I] app src/main.rs:42 ready\n");

  // ExporterConfig builders propagate to FormatOptions::from_config.
  let cfg = ExporterConfig::new().with_timestamps(false).with_file(true).with_line_number(true);
  assert_eq!(render(FormatOptions::from_config(&cfg), &msg), "[I] app src/main.rs:42 ready\n");

  // Missing file or line emits no stray colon or extra space.
  let mut file_only = msg.clone();
  file_only.line = None;
  assert_eq!(render(base.with_file(true).with_line_number(true), &file_only), "[I] app src/main.rs ready\n");

  let mut line_only = msg.clone();
  line_only.file = None;
  assert_eq!(render(base.with_file(true).with_line_number(true), &line_only), "[I] app 42 ready\n");

  let mut neither = msg.clone();
  neither.file = None;
  neither.line = None;
  assert_eq!(render(base.with_file(true).with_line_number(true), &neither), "[I] app ready\n");

  // Untrusted file paths with ANSI escapes, newlines, and bidi controls are sanitized via push_str.
  let mut evil = msg.clone();
  evil.file = Some(Cow::Borrowed("evil\x1b[31m\n\r\u{202E}path.rs"));
  let out = render(base.with_file(true).with_line_number(true), &evil);
  assert!(!out.contains('\x1b'), "raw ESC must be escaped: {out:?}");
  assert_eq!(out.matches('\n').count(), 1, "only trailing newline allowed: {out:?}");
  assert!(out.contains("\\x1b[31m\\n\\r\\u{202e}path.rs\":42"), "expected sanitized file:line, got: {out:?}");

  // Tight max_bytes overflow clears scratch buffer cleanly.
  let mut tiny = EncodeScratch::with_max_bytes(12, 12);
  let err = encode_record_into(base.with_file(true).with_line_number(true), &msg, &mut tiny).unwrap_err();
  assert!(err.contains("exceeds maximum"), "unexpected error: {err}");
  assert!(tiny.as_bytes().is_empty());
}

#[cfg(feature = "json")]
#[test]
fn json_otel_keys_and_toggles() {
  let mut msg = make_msg(1, 1_700_000_000_001, "app", LoggerType::Info, "ready");
  msg.file = Some(Cow::Borrowed("src/server.rs"));
  msg.line = Some(88);

  let base = FormatOptions { format: OutputFormat::Json, ..FormatOptions::default() };
  let render_json = |opts: FormatOptions, m: &Message| -> serde_json::Value { serde_json::from_slice(&encode_record(opts, m).unwrap()).unwrap() };

  let v_off = render_json(base, &msg);
  assert!(v_off.get("code.file.path").is_none());
  assert!(v_off.get("code.line.number").is_none());

  let v_file = render_json(base.with_file(true), &msg);
  assert_eq!(v_file["code.file.path"], "src/server.rs");
  assert!(v_file.get("code.line.number").is_none());

  let v_line = render_json(base.with_line_number(true), &msg);
  assert!(v_line.get("code.file.path").is_none());
  assert_eq!(v_line["code.line.number"], 88);

  let cfg = ExporterConfig::new().with_format(OutputFormat::Json).with_timestamps(false).with_file(true).with_line_number(true);
  let v_both = render_json(FormatOptions::from_config(&cfg), &msg);
  assert_eq!(v_both["code.file.path"], "src/server.rs");
  assert_eq!(v_both["code.line.number"], 88);

  let mut absent = msg.clone();
  absent.file = None;
  absent.line = None;
  let v_absent = render_json(base.with_file(true).with_line_number(true), &absent);
  assert!(v_absent.get("code.file.path").is_none());
  assert!(v_absent.get("code.line.number").is_none());
}

#[test]
fn pooled_message_recycle_does_not_leak_callsite_into_internal_error_report() {
  type SnapshotRow = (String, LoggerType, Option<String>, Option<u32>);
  struct SnapshotExporter {
    config: ExporterConfig,
    records: Mutex<Vec<SnapshotRow>>,
    fail: AtomicBool,
  }
  impl Exporter for SnapshotExporter {
    fn config(&self) -> ExporterConfig {
      self.config.clone()
    }
    fn export(&self, msg: &Message) -> Result<(), String> {
      if self.fail.load(Ordering::Acquire) {
        return Err("forced exporter failure".into());
      }
      self.records.lock().unwrap().push((msg.name.to_string(), msg.kind, msg.file.as_deref().map(str::to_owned), msg.line));
      Ok(())
    }
  }

  let svc = LoggerService::with_buffer_capacity(0);
  strip_console(&svc);

  let observer = Arc::new(SnapshotExporter { config: ExporterConfig::new().with_default_level(LoggerLevel::Trace.as_u8()), records: Mutex::new(Vec::new()), fail: AtomicBool::new(false) });
  let flaky = Arc::new(SnapshotExporter { config: ExporterConfig::new().with_default_level(LoggerLevel::Trace.as_u8()), records: Mutex::new(Vec::new()), fail: AtomicBool::new(false) });
  svc.register_exporter(observer.clone());
  svc.register_exporter(flaky.clone());

  let log = svc.logger("pool:iso");

  // Emit a normal log; because buffer_capacity == 0 and neither exporter retains the Arc<Message>,
  // the Arc<Message> is recycled into the thread-local pool with file/line cleared.
  let first_line = line!() + 1;
  log.info(vec!["first".into()]);

  // Trigger a failure on the flaky exporter so LoggerService reuses the pooled Arc<Message>
  // for an internal "logger" error report (which has no user callsite).
  flaky.fail.store(true, Ordering::Release);
  let second_line = line!() + 1;
  log.info(vec!["second".into()]);

  // Emit a third log at a distinct line to verify pool reuse picks up the new callsite.
  flaky.fail.store(false, Ordering::Release);
  let third_line = line!() + 1;
  log.info(vec!["third".into()]);

  let rows = observer.records.lock().unwrap().clone();
  assert_eq!(rows.len(), 4, "expected 3 user logs + 1 internal error report, got: {rows:?}");
  assert_eq!(rows[0], ("pool:iso".into(), LoggerType::Info, Some(file!().into()), Some(first_line)));
  assert_eq!(rows[1], ("pool:iso".into(), LoggerType::Info, Some(file!().into()), Some(second_line)));
  assert_eq!(rows[2], ("logger".into(), LoggerType::Error, None, None));
  assert_eq!(rows[3], ("pool:iso".into(), LoggerType::Info, Some(file!().into()), Some(third_line)));
}

#[test]
fn thread_ids_and_names_opt_in_formatting_wire_roundtrip_and_sanitization() {
  let msg = make_msg(20, 1_700_000_000_020, "app", LoggerType::Info, "hello").with_thread_id(Some(7)).with_thread_name(Some("worker-alpha"));
  assert_eq!(msg.thread_id(), Some(7));
  assert_eq!(msg.thread_name(), Some("worker-alpha"));

  let base = FormatOptions::default();
  assert!(!base.thread_ids && !base.thread_names);
  assert!(!ExporterConfig::default().thread_ids && !ExporterConfig::default().thread_names);

  let render = |opts: FormatOptions, m: &Message| String::from_utf8(encode_record(opts, m).unwrap()).unwrap();
  assert_eq!(render(base, &msg), "[I] app hello\n");
  assert_eq!(render(base.with_thread_ids(true), &msg), "[I] app hello thread_id=7\n");
  assert_eq!(render(base.with_thread_names(true), &msg), "[I] app hello thread_name=worker-alpha\n");
  assert_eq!(render(base.with_thread_ids(true).with_thread_names(true), &msg), "[I] app hello thread_id=7 thread_name=worker-alpha\n");

  let cfg = ExporterConfig::new().with_timestamps(false).with_thread_ids(true).with_thread_names(true);
  assert_eq!(render(FormatOptions::from_config(&cfg), &msg), "[I] app hello thread_id=7 thread_name=worker-alpha\n");

  // Sanitization of untrusted thread_name in pretty output.
  let evil = msg.clone().with_thread_name(Some("bad\x1b[31m\n\u{202E}name"));
  let evil_out = render(base.with_thread_names(true), &evil);
  assert!(!evil_out.contains('\x1b'));
  assert_eq!(evil_out.matches('\n').count(), 1);
  assert!(evil_out.contains(r#"thread_name="bad\x1b[31m\n\u{202e}name""#), "unexpected sanitized thread_name: {evil_out:?}");

  // Postcard roundtrip preserves thread_id and thread_name.
  let raw = msg.to_postcard().unwrap();
  let decoded = Message::from_postcard(&raw).unwrap();
  assert_eq!(decoded, msg);
  assert_eq!(decoded.thread_id(), Some(7));
  assert_eq!(decoded.thread_name(), Some("worker-alpha"));

  // Oversized thread_name (> MAX_SPAN_NAME_BYTES) is rejected on postcard decode.
  let oversized = msg.clone().with_thread_name(Some("t".repeat(cordis_logger::MAX_SPAN_NAME_BYTES + 1)));
  let over_err = Message::from_postcard(&oversized.to_postcard().unwrap()).expect_err("oversized thread_name must be rejected");
  assert!(matches!(over_err, PostcardDecodeError::Postcard(postcard::Error::SerdeDeCustom)), "unexpected error: {over_err:?}");

  #[cfg(feature = "json")]
  {
    let jbase = FormatOptions { format: OutputFormat::Json, ..FormatOptions::default() };
    let render_json = |opts: FormatOptions, m: &Message| -> serde_json::Value { serde_json::from_slice(&encode_record(opts, m).unwrap()).unwrap() };

    let v_off = render_json(jbase, &msg);
    assert!(v_off.get("thread.id").is_none());
    assert!(v_off.get("thread.name").is_none());

    let v_both = render_json(jbase.with_thread_ids(true).with_thread_names(true), &msg);
    assert_eq!(v_both["thread.id"], 7);
    assert_eq!(v_both["thread.name"], "worker-alpha");

    let wire_json = serde_json::to_string(&msg).unwrap();
    assert_eq!(serde_json::from_str::<Message>(&wire_json).unwrap(), msg);

    let legacy: Message = serde_json::from_str(r#"{"sn":1,"ts":2,"name":"legacy","type":"info","level":2,"args":[]}"#).unwrap();
    assert_eq!(legacy.thread_id(), None);
    assert_eq!(legacy.thread_name(), None);
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn service_captures_thread_metadata_only_when_opted_in() {
  use crate::common::RecordingExporter;

  // 1. Disabled by default: thread_id and thread_name are None (zero capture overhead).
  let (svc_off, cap_off) = new_test_service(0, LoggerLevel::Info);
  svc_off.logger("thr:off").info(vec!["no-thread".into()]);
  let recs_off = cap_off.snapshot();
  assert_eq!(recs_off.len(), 1);
  assert_eq!(recs_off[0].thread_id(), None);
  assert_eq!(recs_off[0].thread_name(), None);

  // 2. Enabled on exporter: captures unique non-zero thread_id and exact thread name on named threads.
  let svc_on = LoggerService::with_buffer_capacity(0);
  strip_console(&svc_on);
  let cap_on = Arc::new(RecordingExporter::new(ExporterConfig::new().with_default_level(LoggerLevel::Info.as_u8()).with_thread_ids(true).with_thread_names(true)));
  svc_on.register_exporter(cap_on.clone());

  let h1 = std::thread::Builder::new()
    .name("cordis-worker-a".into())
    .spawn({
      let svc = svc_on.clone();
      move || svc.logger("thr:on").info(vec!["from-a".into()])
    })
    .unwrap();
  let h2 = std::thread::Builder::new()
    .name("cordis-worker-b".into())
    .spawn({
      let svc = svc_on.clone();
      move || svc.logger("thr:on").info(vec!["from-b".into()])
    })
    .unwrap();
  h1.join().unwrap();
  h2.join().unwrap();

  let recs = cap_on.snapshot();
  assert_eq!(recs.len(), 2);
  let a = recs.iter().find(|m| m.thread_name() == Some("cordis-worker-a")).expect("worker-a record");
  let b = recs.iter().find(|m| m.thread_name() == Some("cordis-worker-b")).expect("worker-b record");
  assert!(a.thread_id().is_some_and(|id| id > 0));
  assert!(b.thread_id().is_some_and(|id| id > 0));
  assert_ne!(a.thread_id(), b.thread_id());
}

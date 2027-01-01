use std::sync::Arc;
use std::sync::atomic::Ordering;

#[cfg(feature = "json")]
use cordis_logger::{Bindings, OutputFormat};
use cordis_logger::{
  EncodeScratch, ExporterConfig, FormatOptions, JsonFormatOptions, LogValue, LoggerLevel, LoggerService, LoggerType, MAX_LOG_STACKTRACE_BYTES, MAX_LOG_STRING_BYTES, Message, PostcardDecodeError,
  WriterExporter, encode_record, encode_record_into,
};

use crate::common::{PINNED_EPOCH_MS, RecordingExporter, SharedBuf, make_msg, strip_console};

#[test]
fn default_off_captures_none_and_error_threshold_gates_by_level() {
  assert_eq!(ExporterConfig::default().stacktrace_level, LoggerLevel::Off);
  assert_eq!(FormatOptions::default().stacktrace_level, LoggerLevel::Off);

  // Default Off captures no stacktrace at any level.
  let svc_off = LoggerService::with_clock(0, || PINNED_EPOCH_MS);
  strip_console(&svc_off);
  let exp_off = RecordingExporter::with_level(LoggerLevel::Trace);
  svc_off.register_exporter(exp_off.clone());
  let log_off = svc_off.logger("st:off");
  log_off.error(vec!["err".into()]);
  log_off.warn(vec!["warn".into()]);
  log_off.info(vec!["info".into()]);
  let off_records = exp_off.snapshot();
  assert_eq!(off_records.len(), 3);
  for rec in &off_records {
    assert_eq!(rec.stacktrace(), None);
  }

  // Error threshold captures stacktrace only on Error (native) and None on Warn/Info.
  let svc = LoggerService::with_clock(0, || PINNED_EPOCH_MS);
  strip_console(&svc);
  let cfg = ExporterConfig::new().with_default_level(LoggerLevel::Trace.as_u8()).with_stacktrace_level(LoggerLevel::Error);
  let exp = Arc::new(RecordingExporter::new(cfg));
  svc.register_exporter(exp.clone());
  let log = svc.logger("st:err");
  log.error(vec!["boom".into()]);
  log.warn(vec!["careful".into()]);
  log.info(vec!["ok".into()]);

  let records = exp.snapshot();
  assert_eq!(records.len(), 3);
  #[cfg(not(target_arch = "wasm32"))]
  {
    let st = records[0].stacktrace().expect("Error log must capture stacktrace on native targets");
    assert!(!st.is_empty(), "captured stacktrace must be non-empty");
    assert!(st.len() <= MAX_LOG_STACKTRACE_BYTES, "captured stacktrace must be clamped to MAX_LOG_STACKTRACE_BYTES");
  }
  #[cfg(target_arch = "wasm32")]
  {
    assert_eq!(records[0].stacktrace(), None);
  }
  assert_eq!(records[1].stacktrace(), None, "Warn log must not capture stacktrace when threshold is Error");
  assert_eq!(records[2].stacktrace(), None, "Info log must not capture stacktrace when threshold is Error");
}

#[test]
fn per_exporter_stacktrace_thresholds_emit_independently() {
  let svc = LoggerService::with_clock(0, || PINNED_EPOCH_MS);
  strip_console(&svc);

  let buf_off = SharedBuf::default();
  let buf_err = SharedBuf::default();
  let buf_warn = SharedBuf::default();

  let exp_off = Arc::new(WriterExporter::with_config(buf_off.clone(), ExporterConfig::new().with_default_level(LoggerLevel::Trace.as_u8()).with_timestamps(false)));
  let exp_err =
    Arc::new(WriterExporter::with_config(buf_err.clone(), ExporterConfig::new().with_default_level(LoggerLevel::Trace.as_u8()).with_timestamps(false).with_stacktrace_level(LoggerLevel::Error)));
  let exp_warn =
    Arc::new(WriterExporter::with_config(buf_warn.clone(), ExporterConfig::new().with_default_level(LoggerLevel::Trace.as_u8()).with_timestamps(false).with_stacktrace_level(LoggerLevel::Warn)));

  svc.register_exporter(exp_off.clone());
  svc.register_exporter(exp_err.clone());
  svc.register_exporter(exp_warn.clone());

  let log = svc.logger("multi:st");
  log.error(vec!["e-msg".into()]);
  log.warn(vec!["w-msg".into()]);
  log.info(vec!["i-msg".into()]);
  svc.flush();

  let off_lines: Vec<String> = buf_off.text().lines().map(str::to_owned).collect();
  let err_lines: Vec<String> = buf_err.text().lines().map(str::to_owned).collect();
  let warn_lines: Vec<String> = buf_warn.text().lines().map(str::to_owned).collect();

  assert_eq!(off_lines.len(), 3);
  assert_eq!(err_lines.len(), 3);
  assert_eq!(warn_lines.len(), 3);

  for line in &off_lines {
    assert!(!line.contains("stacktrace="), "Off exporter must never emit stacktrace: {line}");
  }

  #[cfg(not(target_arch = "wasm32"))]
  {
    assert!(err_lines[0].contains("stacktrace="), "Error exporter must emit stacktrace on Error: {}", err_lines[0]);
    assert!(!err_lines[1].contains("stacktrace="), "Error exporter must omit stacktrace on Warn: {}", err_lines[1]);
    assert!(!err_lines[2].contains("stacktrace="), "Error exporter must omit stacktrace on Info: {}", err_lines[2]);

    assert!(warn_lines[0].contains("stacktrace="), "Warn exporter must emit stacktrace on Error: {}", warn_lines[0]);
    assert!(warn_lines[1].contains("stacktrace="), "Warn exporter must emit stacktrace on Warn: {}", warn_lines[1]);
    assert!(!warn_lines[2].contains("stacktrace="), "Warn exporter must omit stacktrace on Info: {}", warn_lines[2]);
  }
  #[cfg(target_arch = "wasm32")]
  {
    for line in err_lines.iter().chain(&warn_lines) {
      assert!(!line.contains("stacktrace="), "wasm32 must not capture stacktrace: {line}");
    }
  }

  exp_off.shutdown();
  exp_err.shutdown();
  exp_warn.shutdown();
}

#[test]
fn runtime_exporter_config_reload_toggles_stacktrace_immediately() {
  let svc = LoggerService::with_clock(0, || PINNED_EPOCH_MS);
  strip_console(&svc);

  let exp = RecordingExporter::with_level(LoggerLevel::Trace);
  let id = svc.register_exporter(exp.clone());
  let log = svc.logger("reload:st");

  log.warn(vec!["before-enable".into()]);
  assert_eq!(exp.snapshot()[0].stacktrace(), None);

  assert_eq!(
    svc.modify_exporter_config(id, |cfg| {
      cfg.stacktrace_level = LoggerLevel::Warn;
    }),
    Ok(true)
  );
  assert_eq!(svc.exporter_config(id).unwrap().stacktrace_level, LoggerLevel::Warn);

  log.warn(vec!["after-enable-warn".into()]);
  log.info(vec!["after-enable-info".into()]);

  let snap = exp.snapshot();
  assert_eq!(snap.len(), 3);
  #[cfg(not(target_arch = "wasm32"))]
  assert!(snap[1].stacktrace().is_some_and(|s| !s.is_empty()), "Warn after runtime reload must capture stacktrace");
  #[cfg(target_arch = "wasm32")]
  assert_eq!(snap[1].stacktrace(), None);
  assert_eq!(snap[2].stacktrace(), None, "Info below Warn threshold must not capture stacktrace");

  // Disable via update_exporter_config and verify recycled/new messages have stacktrace == None.
  let disabled_cfg = ExporterConfig::new().with_default_level(LoggerLevel::Trace.as_u8()).with_stacktrace_level(LoggerLevel::Off);
  assert_eq!(svc.update_exporter_config(id, disabled_cfg), Ok(true));
  assert_eq!(svc.exporter_config(id).unwrap().stacktrace_level, LoggerLevel::Off);

  log.error(vec!["after-disable-err".into()]);
  let snap2 = exp.snapshot();
  assert_eq!(snap2.len(), 4);
  assert_eq!(snap2[3].stacktrace(), None, "Error after disabling stacktrace must not capture stacktrace");
}

#[test]
fn internal_exporter_failure_report_skips_stacktrace_capture() {
  let svc = LoggerService::with_clock(0, || PINNED_EPOCH_MS);
  strip_console(&svc);

  let failing = RecordingExporter::with_level(LoggerLevel::Trace);
  failing.fail.store(true, Ordering::Release);
  let observer = Arc::new(RecordingExporter::new(ExporterConfig::new().with_default_level(LoggerLevel::Trace.as_u8()).with_stacktrace_level(LoggerLevel::Trace)));

  svc.register_exporter(failing);
  svc.register_exporter(observer.clone());

  svc.logger("app:work").info(vec!["trigger".into()]);

  let records = observer.snapshot();
  assert_eq!(records.len(), 2, "expected original record + internal failure report");
  let report = records.iter().find(|m| m.name.as_ref() == "logger" && m.kind == LoggerType::Error).expect("expected internal exporter failure report");
  assert_eq!(report.stacktrace(), None, "internal failure report (is_report=true) must skip stacktrace capture");
}

#[test]
fn message_helpers_and_ring_buffer_byte_accounting() {
  let base = make_msg(1, PINNED_EPOCH_MS, "buf:st", LoggerType::Error, "err");
  assert_eq!(base.stacktrace(), None);

  let with_st = base.clone().with_stacktrace(Some("frame0\nframe1"));
  assert_eq!(with_st.stacktrace(), Some("frame0\nframe1"));
  let cleared = with_st.clone().with_stacktrace(None::<&str>);
  assert_eq!(cleared.stacktrace(), None);

  // Verify ring buffer accounts for stacktrace bytes.
  let svc_no_st = LoggerService::with_clock(8, || PINNED_EPOCH_MS);
  strip_console(&svc_no_st);
  let svc_st = LoggerService::with_clock(8, || PINNED_EPOCH_MS);
  strip_console(&svc_st);
  let exp_st = Arc::new(RecordingExporter::new(ExporterConfig::new().with_default_level(LoggerLevel::Error.as_u8()).with_stacktrace_level(LoggerLevel::Error)));
  svc_st.register_exporter(exp_st);

  svc_no_st.logger("ring:test").error(vec!["boom".into()]);
  svc_st.logger("ring:test").error(vec!["boom".into()]);

  let bytes_no_st = svc_no_st.buffer_bytes();
  let bytes_st = svc_st.buffer_bytes();
  let hist_st = svc_st.history();
  assert_eq!(hist_st.len(), 1);
  #[cfg(not(target_arch = "wasm32"))]
  {
    let st_len = hist_st[0].stacktrace().expect("buffered Error must contain stacktrace").len();
    assert!(bytes_st >= bytes_no_st + st_len, "buffer_bytes ({bytes_st}) must account for stacktrace ({st_len}) over baseline ({bytes_no_st})");
  }
  #[cfg(target_arch = "wasm32")]
  assert_eq!(bytes_st, bytes_no_st);
}

#[test]
fn pretty_formatting_sanitization_threshold_and_max_bytes() {
  let raw_st = "0: app::fail\n1: app::run\r\n\x1b[31m\u{202E}rtl \"quoted\" \\path\\";
  let err_msg = make_msg(1, PINNED_EPOCH_MS, "app", LoggerType::Error, "failed").with_stacktrace(Some(raw_st));
  let warn_msg = make_msg(2, PINNED_EPOCH_MS, "app", LoggerType::Warn, "warned").with_stacktrace(Some(raw_st));

  // Default Off omits stacktrace.
  let out_off = String::from_utf8(encode_record(FormatOptions::default(), &err_msg).unwrap()).unwrap();
  assert!(!out_off.contains("stacktrace="), "Off must omit stacktrace: {out_off:?}");

  // Error threshold emits sanitized stacktrace on Error, omits on Warn.
  let opts_err = FormatOptions::default().with_stacktrace_level(LoggerLevel::Error);
  let out_err = String::from_utf8(encode_record(opts_err, &err_msg).unwrap()).unwrap();
  assert!(out_err.contains(" stacktrace=\""), "expected quoted stacktrace field: {out_err:?}");
  assert!(out_err.contains("\\n1: app::run\\r\\n\\x1b[31m\\u{202e}rtl \\\"quoted\\\" \\\\path\\\\\""), "stacktrace must be sanitized: {out_err:?}");
  assert_eq!(out_err.matches('\n').count(), 1, "pretty record must remain a single line: {out_err:?}");
  assert!(!out_err.contains('\x1b'), "raw ESC must be escaped");
  assert!(!out_err.contains('\u{202E}'), "raw bidi control must be escaped");

  let out_warn = String::from_utf8(encode_record(opts_err, &warn_msg).unwrap()).unwrap();
  assert!(!out_warn.contains("stacktrace="), "Warn below Error threshold must omit stacktrace: {out_warn:?}");

  // Max-bytes enforcement clears scratch and returns an error.
  let mut tiny = EncodeScratch::with_max_bytes(24, 24);
  let err = encode_record_into(opts_err, &err_msg, &mut tiny).expect_err("tiny scratch must reject record with stacktrace");
  assert!(err.contains("exceeds maximum of 24 bytes"), "unexpected max_bytes error: {err}");
  assert!(tiny.as_bytes().is_empty(), "scratch must be cleared on max_bytes error");
}

#[test]
fn reserved_json_key_validation_rejects_exception_stacktrace() {
  let candidates = [
    JsonFormatOptions::CORDIS.with_sn_key("exception.stacktrace"),
    JsonFormatOptions::CORDIS.with_timestamp_key("exception.stacktrace"),
    JsonFormatOptions::CORDIS.with_name_key("exception.stacktrace"),
    JsonFormatOptions::CORDIS.with_type_key("exception.stacktrace"),
    JsonFormatOptions::CORDIS.with_level_key("exception.stacktrace"),
    JsonFormatOptions::CORDIS.with_args_key("exception.stacktrace"),
    JsonFormatOptions::CORDIS.with_bindings_key(Some("exception.stacktrace")),
  ];
  for opts in candidates {
    let err = opts.validate().expect_err("exception.stacktrace must be rejected as a reserved JSON key");
    assert!(err.contains("exception.stacktrace"), "unexpected reserved key error: {err}");
  }
}

#[cfg(feature = "json")]
#[test]
fn json_formatting_threshold_and_flattened_bindings_precedence() {
  let st = "0: mod::err\n1: main";
  let bindings = Bindings::from_iter([("exception.stacktrace", LogValue::from("user-binding")), ("ok", LogValue::Uint(1))]);
  let mut err_msg = make_msg(10, PINNED_EPOCH_MS, "svc:json", LoggerType::Error, "boom").with_stacktrace(Some(st));
  err_msg.bindings = bindings.clone();
  let mut warn_msg = make_msg(11, PINNED_EPOCH_MS, "svc:json", LoggerType::Warn, "warn").with_stacktrace(Some(st));
  warn_msg.bindings = bindings;

  // Nested CORDIS JSON with Error threshold.
  let cfg_err = ExporterConfig::new().with_format(OutputFormat::Json).with_stacktrace_level(LoggerLevel::Error);
  let opts_err = FormatOptions::from_config(&cfg_err);

  let v_err: serde_json::Value = serde_json::from_slice(&encode_record(opts_err, &err_msg).unwrap()).unwrap();
  assert_eq!(v_err["exception.stacktrace"], st);

  let v_warn: serde_json::Value = serde_json::from_slice(&encode_record(opts_err, &warn_msg).unwrap()).unwrap();
  assert!(v_warn.get("exception.stacktrace").is_none(), "Warn must omit exception.stacktrace under Error threshold");

  let opts_off = FormatOptions { format: OutputFormat::Json, ..FormatOptions::default() };
  let v_off: serde_json::Value = serde_json::from_slice(&encode_record(opts_off, &err_msg).unwrap()).unwrap();
  assert!(v_off.get("exception.stacktrace").is_none(), "Off must omit exception.stacktrace");

  // Flattened GCP JSON: active exception.stacktrace suppresses colliding user binding; inactive allows pass-through.
  let gcp_err = FormatOptions { format: OutputFormat::Json, ..FormatOptions::default() }.with_json_options(JsonFormatOptions::GCP).with_stacktrace_level(LoggerLevel::Error);
  let raw_gcp_active = String::from_utf8(encode_record(gcp_err, &err_msg).unwrap()).unwrap();
  assert_eq!(raw_gcp_active.matches("\"exception.stacktrace\"").count(), 1, "must not duplicate exception.stacktrace key: {raw_gcp_active}");
  let v_gcp_active: serde_json::Value = serde_json::from_str(&raw_gcp_active).unwrap();
  assert_eq!(v_gcp_active["exception.stacktrace"], st);
  assert_eq!(v_gcp_active["ok"], 1);

  let v_gcp_inactive: serde_json::Value = serde_json::from_slice(&encode_record(gcp_err, &warn_msg).unwrap()).unwrap();
  assert_eq!(v_gcp_inactive["exception.stacktrace"], "user-binding");

  // Max-bytes enforcement on JSON output with stacktrace.
  let mut tiny = EncodeScratch::with_max_bytes(48, 48);
  let err = encode_record_into(opts_err, &err_msg, &mut tiny).expect_err("tiny scratch must reject JSON with stacktrace");
  assert!(err.contains("exceeds maximum of 48 bytes"), "unexpected JSON max_bytes error: {err}");
  assert!(tiny.as_bytes().is_empty());
}

#[test]
fn postcard_and_json_wire_roundtrip_bounds_and_backward_compat() {
  // 1. Valid stacktrace roundtrip.
  let msg = make_msg(1, PINNED_EPOCH_MS, "wire:st", LoggerType::Error, "boom").with_stacktrace(Some("0: foo::bar\n1: main"));
  let pc = msg.to_postcard().unwrap();
  let decoded = Message::from_postcard(&pc).unwrap();
  assert_eq!(decoded, msg);
  assert_eq!(decoded.stacktrace(), Some("0: foo::bar\n1: main"));

  // 2. Exact MAX_LOG_STACKTRACE_BYTES succeeds.
  let exact = make_msg(2, PINNED_EPOCH_MS, "wire:exact", LoggerType::Error, "ok").with_stacktrace(Some("s".repeat(MAX_LOG_STACKTRACE_BYTES)));
  let exact_pc = exact.to_postcard().unwrap();
  assert_eq!(Message::from_postcard(&exact_pc).unwrap(), exact);

  // 3. MAX_LOG_STACKTRACE_BYTES + 1 is rejected.
  let oversized = make_msg(3, PINNED_EPOCH_MS, "wire:over", LoggerType::Error, "bad").with_stacktrace(Some("s".repeat(MAX_LOG_STACKTRACE_BYTES + 1)));
  let oversized_pc = oversized.to_postcard().unwrap();
  let err = Message::from_postcard(&oversized_pc).expect_err("oversized stacktrace must be rejected");
  assert!(matches!(err, PostcardDecodeError::Postcard(postcard::Error::SerdeDeCustom)), "unexpected postcard error: {err:?}");

  // 4. Stacktrace charges total decode byte budget (MAX_LOG_TOTAL_BYTES = 64 KiB).
  let mut budget_msg = make_msg(4, PINNED_EPOCH_MS, "wire:budget", LoggerType::Error, "x").with_stacktrace(Some("t".repeat(MAX_LOG_STACKTRACE_BYTES)));
  budget_msg.args = vec![
    LogValue::String("a".repeat(MAX_LOG_STRING_BYTES)),
    LogValue::String("b".repeat(MAX_LOG_STRING_BYTES)),
    LogValue::String("c".repeat(MAX_LOG_STRING_BYTES)),
    LogValue::String("d".repeat(2048)),
  ];
  let budget_pc = budget_msg.to_postcard().unwrap();
  let budget_err = Message::from_postcard(&budget_pc).expect_err("stacktrace must charge total decode byte budget");
  assert!(matches!(budget_err, PostcardDecodeError::Postcard(postcard::Error::SerdeDeCustom) | PostcardDecodeError::PayloadTooLarge { .. }), "unexpected budget error: {budget_err:?}");

  #[cfg(feature = "json")]
  {
    let json_wire = serde_json::to_string(&msg).unwrap();
    assert_eq!(serde_json::from_str::<Message>(&json_wire).unwrap(), msg);

    let exact_json = serde_json::to_string(&exact).unwrap();
    assert_eq!(serde_json::from_str::<Message>(&exact_json).unwrap(), exact);

    let over_json = serde_json::to_string(&oversized).unwrap();
    let over_err = serde_json::from_str::<Message>(&over_json).unwrap_err().to_string();
    assert!(over_err.contains("maximum byte length"), "unexpected json oversized stacktrace error: {over_err}");

    let budget_json = serde_json::to_string(&budget_msg).unwrap();
    let budget_json_err = serde_json::from_str::<Message>(&budget_json).unwrap_err().to_string();
    assert!(budget_json_err.contains("maximum total byte budget"), "unexpected json budget error: {budget_json_err}");

    // Legacy JSON omitting "stacktrace" decodes cleanly via #[serde(default)].
    let legacy_json = r#"{"sn":1,"ts":2,"name":"legacy","type":"info","level":2,"args":[{"String":"hi"}]}"#;
    let legacy: Message = serde_json::from_str(legacy_json).unwrap();
    assert_eq!(legacy.stacktrace(), None);
  }
}

#[test]
fn stacktrace_captured_only_when_matching_exporter_requests_it() {
  let svc = LoggerService::with_clock(16, || PINNED_EPOCH_MS);
  strip_console(&svc);

  // Exporter A wants stacktraces at Error, but ONLY matches target "db".
  let mut cfg_a = ExporterConfig::new().with_stacktrace_level(LoggerLevel::Error);
  cfg_a.levels = Some(cordis_logger::LogLevelFilter::parse("off,db=error").unwrap());
  let exp_a = Arc::new(RecordingExporter::new(cfg_a));
  // Exporter B matches everything at Trace, but has stacktrace_level = Off.
  let exp_b = Arc::new(RecordingExporter::new(ExporterConfig::new().with_default_level(LoggerLevel::Trace.as_u8()).with_stacktrace_level(LoggerLevel::Off)));
  svc.register_exporter(exp_a.clone());
  svc.register_exporter(exp_b.clone());

  // Logging an error to "http" matches Exporter B (stacktrace=Off) and ring buffer, NOT Exporter A.
  svc.logger("http").error(vec!["http-err".into()]);
  // Logging an error to "db" matches BOTH Exporter A (stacktrace=Error) and Exporter B.
  svc.logger("db").error(vec!["db-err".into()]);

  let b_snap = exp_b.snapshot();
  assert_eq!(b_snap.len(), 2);
  assert_eq!(b_snap[0].stacktrace(), None, "non-matching exporter with stacktrace enabled must not trigger capture for 'http'");
  #[cfg(not(target_arch = "wasm32"))]
  assert!(b_snap[1].stacktrace().is_some_and(|s| !s.is_empty()), "matching exporter A must trigger stacktrace capture for 'db'");
  #[cfg(target_arch = "wasm32")]
  assert_eq!(b_snap[1].stacktrace(), None);

  // Ring buffer alone (when no exporter matches) must NOT capture stacktraces even though Exporter A has stacktrace enabled.
  let svc2 = LoggerService::with_clock(16, || PINNED_EPOCH_MS);
  strip_console(&svc2);
  let mut cfg_db = ExporterConfig::new().with_stacktrace_level(LoggerLevel::Error);
  cfg_db.levels = Some(cordis_logger::LogLevelFilter::parse("off,db=error").unwrap());
  let exp_only_db = Arc::new(RecordingExporter::new(cfg_db));
  svc2.register_exporter(exp_only_db);
  svc2.logger("other").error(vec!["ring-only-err".into()]);
  let hist = svc2.history();
  assert_eq!(hist.len(), 1);
  assert_eq!(hist[0].stacktrace(), None, "ring-buffer-only record must not capture stacktrace when no matching exporter requests it");
}

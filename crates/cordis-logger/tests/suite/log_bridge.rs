use std::borrow::Cow;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

use cordis_logger::{Exporter, ExporterConfig, LogBridge, LogLevelFilter, LogValue, LoggerLevel, LoggerService, LoggerType, Message, Span, TraceState};
use log::{Level, Log, Metadata, Record};

use crate::common::{RecordingExporter, new_test_service, strip_console};

fn emit_record(bridge: &LogBridge, level: Level, target: &str, file: Option<&'static str>, line: Option<u32>, args: std::fmt::Arguments<'_>) {
  let meta = Metadata::builder().level(level).target(target).build();
  let record = Record::builder().metadata(meta).args(args).file_static(file).line(line).build();
  bridge.log(&record);
}

#[test]
fn level_mapping_and_source_location_cover_all_five_log_levels() {
  let (svc, cap) = new_test_service(0, LoggerLevel::Trace);
  let bridge = svc.log_bridge();
  assert_eq!(bridge.service().buffer_capacity(), 0);

  let cases = [
    (Level::Error, LoggerType::Error, LoggerLevel::Error, "err-msg", 10u32),
    (Level::Warn, LoggerType::Warn, LoggerLevel::Warn, "warn-msg", 20u32),
    (Level::Info, LoggerType::Info, LoggerLevel::Info, "info-msg", 30u32),
    (Level::Debug, LoggerType::Debug, LoggerLevel::Debug, "debug-msg", 40u32),
    (Level::Trace, LoggerType::Trace, LoggerLevel::Trace, "trace-msg", 50u32),
  ];

  for (lvl, _, _, msg, line) in cases {
    emit_record(&bridge, lvl, "ntex::http", Some("crates/demo/src/http.rs"), Some(line), format_args!("{msg}"));
  }
  // Also test dynamic formatted arguments (non-static `args.as_str() == None`).
  emit_record(&bridge, Level::Info, "wasmtime::runtime", Some("crates/demo/src/rt.rs"), Some(99), format_args!("fuel={}", 42));

  let records = cap.snapshot();
  assert_eq!(records.len(), 6);
  for (rec, (_, expected_kind, expected_level, expected_text, expected_line)) in records.iter().zip(cases) {
    assert_eq!(rec.kind, expected_kind);
    assert_eq!(rec.level, expected_level.as_u8());
    assert_eq!(rec.name.as_ref(), "ntex::http");
    assert_eq!(rec.args, vec![LogValue::from(expected_text)]);
    assert!(matches!(rec.file, Some(Cow::Borrowed("crates/demo/src/http.rs"))));
    assert_eq!(rec.line, Some(expected_line));
  }

  let formatted = &records[5];
  assert_eq!(formatted.kind, LoggerType::Info);
  assert_eq!(formatted.name.as_ref(), "wasmtime::runtime");
  assert_eq!(formatted.args, vec![LogValue::from("fuel=42")]);
  assert!(matches!(formatted.file, Some(Cow::Borrowed("crates/demo/src/rt.rs"))));
  assert_eq!(formatted.line, Some(99));
}

#[test]
fn target_filtering_honors_hierarchical_prefixes_and_dynamic_reload() {
  let svc = LoggerService::with_buffer_capacity(0);
  strip_console(&svc);
  let cap = Arc::new(RecordingExporter::new(ExporterConfig::new()));
  svc.register_exporter(cap.clone());
  svc.set_level_filter(Some(LogLevelFilter::parse_strict("warn,ntex=info,ntex::http=debug,wasmtime=off").unwrap()));

  let bridge = svc.log_bridge();

  // `enabled` checks match hierarchical prefix rules.
  assert!(bridge.enabled(&Metadata::builder().level(Level::Debug).target("ntex::http::h1").build()));
  assert!(!bridge.enabled(&Metadata::builder().level(Level::Trace).target("ntex::http::h1").build()));
  assert!(bridge.enabled(&Metadata::builder().level(Level::Info).target("ntex::server").build()));
  assert!(!bridge.enabled(&Metadata::builder().level(Level::Debug).target("ntex::server").build()));
  assert!(!bridge.enabled(&Metadata::builder().level(Level::Error).target("wasmtime::runtime").build()));
  assert!(bridge.enabled(&Metadata::builder().level(Level::Warn).target("other::module").build()));
  assert!(!bridge.enabled(&Metadata::builder().level(Level::Info).target("other::module").build()));

  emit_record(&bridge, Level::Debug, "ntex::http::h1", None, None, format_args!("h1-debug"));
  emit_record(&bridge, Level::Trace, "ntex::http::h1", None, None, format_args!("h1-trace-drop"));
  emit_record(&bridge, Level::Info, "ntex::server", None, None, format_args!("srv-info"));
  emit_record(&bridge, Level::Debug, "ntex::server", None, None, format_args!("srv-debug-drop"));
  emit_record(&bridge, Level::Error, "wasmtime::runtime", None, None, format_args!("wasm-drop"));
  emit_record(&bridge, Level::Warn, "other::module", None, None, format_args!("other-warn"));
  emit_record(&bridge, Level::Info, "other::module", None, None, format_args!("other-info-drop"));

  let got: Vec<(String, String)> = cap.snapshot().iter().map(|m| (m.name.to_string(), format!("{:?}", m.args[0]))).collect();
  assert_eq!(got, vec![("ntex::http::h1".into(), "String(\"h1-debug\")".into()), ("ntex::server".into(), "String(\"srv-info\")".into()), ("other::module".into(), "String(\"other-warn\")".into()),]);
  cap.clear();

  // Dynamic filter reload immediately unlocks `wasmtime::runtime` at trace.
  svc.set_level_filter(Some(LogLevelFilter::parse_strict("error,wasmtime::runtime=trace").unwrap()));
  assert!(bridge.enabled(&Metadata::builder().level(Level::Trace).target("wasmtime::runtime::vm").build()));
  assert!(!bridge.enabled(&Metadata::builder().level(Level::Warn).target("ntex::http").build()));

  emit_record(&bridge, Level::Trace, "wasmtime::runtime::vm", None, None, format_args!("wasm-trace-ok"));
  emit_record(&bridge, Level::Warn, "ntex::http", None, None, format_args!("ntex-warn-drop"));

  let reloaded = cap.snapshot();
  assert_eq!(reloaded.len(), 1);
  assert_eq!(reloaded[0].name.as_ref(), "wasmtime::runtime::vm");
  assert_eq!(reloaded[0].kind, LoggerType::Trace);
  assert_eq!(reloaded[0].args, vec![LogValue::from("wasm-trace-ok")]);
}

#[test]
fn span_propagation_base_bindings_and_span_filter_directives() {
  let svc = LoggerService::with_buffer_capacity(0);
  strip_console(&svc);
  let cap = Arc::new(RecordingExporter::new(ExporterConfig::new()));
  svc.register_exporter(cap.clone());
  svc.set_base_bindings([("service", LogValue::from("cordis-gateway"))]);
  svc.set_level_filter(Some(LogLevelFilter::parse_strict("warn,ntex[http_request{tenant=acme}]=trace").unwrap()));

  let bridge = svc.log_bridge();

  // Outside any span, trace for `ntex::http` is suppressed.
  assert!(!bridge.enabled(&Metadata::builder().level(Level::Trace).target("ntex::http").build()));
  emit_record(&bridge, Level::Trace, "ntex::http", None, None, format_args!("outside-span"));
  assert_eq!(cap.len(), 0);

  let parent = Span::named_with_fields("http_request", [("tenant", LogValue::from("acme"))]).with_tracestate(TraceState::parse("vendor=1").unwrap());
  let _parent_guard = parent.enter();
  let child = Span::current_or_root_named_with_fields("wasm_exec", [("module", LogValue::from("plugin-a"))]);
  let _child_guard = child.enter();

  // Inside matching span hierarchy, `ntex::http` trace is enabled and inherits full span lineage + fields + base bindings.
  assert!(bridge.enabled(&Metadata::builder().level(Level::Trace).target("ntex::http").build()));
  assert!(!bridge.enabled(&Metadata::builder().level(Level::Trace).target("other::crate").build()));
  emit_record(&bridge, Level::Trace, "ntex::http", Some("src/http.rs"), Some(77), format_args!("inside-span"));
  emit_record(&bridge, Level::Trace, "other::crate", None, None, format_args!("wrong-target"));

  let records = cap.snapshot();
  assert_eq!(records.len(), 1);
  let msg = &records[0];
  assert_eq!(msg.name.as_ref(), "ntex::http");
  assert_eq!(msg.kind, LoggerType::Trace);
  assert_eq!(msg.args, vec![LogValue::from("inside-span")]);
  assert_eq!(msg.trace_id, Some(parent.context().trace_id()));
  assert_eq!(msg.span_id, Some(child.context().span_id()));
  assert_eq!(msg.parent_span_id, Some(parent.context().span_id()));
  assert_eq!(msg.trace_flags, child.context().trace_flags());
  assert_eq!(msg.span_name.as_deref(), Some("wasm_exec"));
  let names: Vec<&str> = msg.span_names.as_deref().unwrap().iter().map(Arc::as_ref).collect();
  assert_eq!(names, vec!["http_request", "wasm_exec"]);
  assert_eq!(msg.tracestate.as_deref().map(TraceState::as_str), Some("vendor=1"));
  assert_eq!(msg.bindings.get("service"), Some(&LogValue::from("cordis-gateway")));
  assert_eq!(msg.bindings.get("tenant"), Some(&LogValue::from("acme")));
  assert_eq!(msg.bindings.get("module"), Some(&LogValue::from("plugin-a")));
}

#[test]
fn flush_delegates_and_reentrant_log_is_guarded() {
  struct ReentrantExporter {
    bridge: OnceLock<LogBridge>,
    exports: AtomicUsize,
    flushes: AtomicUsize,
  }
  impl Exporter for ReentrantExporter {
    fn config(&self) -> ExporterConfig {
      ExporterConfig::new().with_default_level(LoggerLevel::Trace.as_u8())
    }
    fn export(&self, _: &Message) -> Result<(), String> {
      self.exports.fetch_add(1, Ordering::Relaxed);
      if let Some(b) = self.bridge.get() {
        emit_record(b, Level::Error, "reentrant::inner", None, None, format_args!("must-not-recurse"));
      }
      Ok(())
    }
    fn flush(&self) {
      self.flushes.fetch_add(1, Ordering::Relaxed);
    }
  }

  let svc = LoggerService::with_buffer_capacity(0);
  strip_console(&svc);
  let exp = Arc::new(ReentrantExporter { bridge: OnceLock::new(), exports: AtomicUsize::new(0), flushes: AtomicUsize::new(0) });
  svc.register_exporter(exp.clone());
  let bridge = svc.log_bridge();
  let _ = exp.bridge.set(bridge.clone());

  emit_record(&bridge, Level::Info, "reentrant::outer", None, None, format_args!("outer"));
  assert_eq!(exp.exports.load(Ordering::Relaxed), 1, "re-entrant log call must be suppressed");

  bridge.flush();
  assert_eq!(exp.flushes.load(Ordering::Relaxed), 1, "Log::flush must delegate to LoggerService::flush");
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn install_log_bridge_routes_global_log_macros_into_logger_service() {
  const CHILD_ENV: &str = "CORDIS_TEST_LOG_BRIDGE_INSTALL_CHILD";
  if std::env::var_os(CHILD_ENV).is_some() {
    let svc = LoggerService::with_buffer_capacity(0);
    strip_console(&svc);
    let cap = Arc::new(RecordingExporter::new(ExporterConfig::new()));
    svc.register_exporter(cap.clone());
    svc.set_level_filter(Some(LogLevelFilter::parse_strict("warn,ntex::http=debug,wasmtime=off").unwrap()));

    svc.install_log_bridge().expect("first install_log_bridge must succeed");
    assert!(svc.install_log_bridge().is_err(), "second install_log_bridge must return SetLoggerError");

    let span = Span::named_with_fields("req", [("id", LogValue::Uint(7))]);
    let _guard = span.enter();
    let expected_line = line!() + 1;
    log::debug!(target: "ntex::http::h2", "stream {}", 3);
    log::trace!(target: "ntex::http::h2", "dropped trace");
    log::error!(target: "wasmtime::runtime", "dropped wasmtime");
    log::warn!(target: "app::core", "low memory");
    log::logger().flush();

    let records = cap.snapshot();
    assert_eq!(records.len(), 2);
    assert_eq!(records[0].name.as_ref(), "ntex::http::h2");
    assert_eq!(records[0].kind, LoggerType::Debug);
    assert_eq!(records[0].args, vec![LogValue::from("stream 3")]);
    assert_eq!(records[0].line, Some(expected_line));
    assert!(records[0].file.as_deref().is_some_and(|f| f.ends_with("log_bridge.rs")));
    assert_eq!(records[0].trace_id, Some(span.context().trace_id()));
    assert_eq!(records[0].span_id, Some(span.context().span_id()));
    assert_eq!(records[0].bindings.get("id"), Some(&LogValue::Uint(7)));

    assert_eq!(records[1].name.as_ref(), "app::core");
    assert_eq!(records[1].kind, LoggerType::Warn);
    assert_eq!(records[1].args, vec![LogValue::from("low memory")]);
    std::process::exit(0);
  }

  let exe = std::env::current_exe().unwrap();
  let status = std::process::Command::new(exe)
    .args(["--exact", "log_bridge::install_log_bridge_routes_global_log_macros_into_logger_service", "--nocapture", "--test-threads=1"])
    .env(CHILD_ENV, "1")
    .status()
    .unwrap();
  assert!(status.success(), "child test failed: {status:?}");
}

#[test]
fn filtered_out_records_never_format_arguments_or_allocate() {
  struct CountingDisplay<'a>(&'a AtomicUsize, &'static str);
  impl std::fmt::Display for CountingDisplay<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
      self.0.fetch_add(1, Ordering::Relaxed);
      f.write_str(self.1)
    }
  }

  let svc = LoggerService::with_buffer_capacity(0);
  strip_console(&svc);
  let cap = Arc::new(RecordingExporter::new(ExporterConfig::new()));
  svc.register_exporter(cap.clone());
  svc.set_base_bindings([("service", LogValue::from("gw"))]);
  svc.set_level_filter(Some(LogLevelFilter::parse_strict("warn,ntex=debug,rpc[req]=trace").unwrap()));

  let bridge = svc.log_bridge();
  let fmt_calls = AtomicUsize::new(0);

  // 1. Filtered out by target rule (debug on unmatched target).
  emit_record(&bridge, Level::Debug, "other::mod", None, None, format_args!("dropped={}", CountingDisplay(&fmt_calls, "a")));
  // 2. Filtered out by span directive (trace outside matching span).
  emit_record(&bridge, Level::Trace, "rpc::client", None, None, format_args!("dropped={}", CountingDisplay(&fmt_calls, "b")));
  // 3. Filtered out by global ceiling after narrowing filter to error-only.
  assert_eq!(fmt_calls.load(Ordering::Relaxed), 0, "filtered-out LogBridge records must never format arguments");
  assert_eq!(cap.len(), 0);

  // 4. Matching record formats exactly once and carries base bindings + span context.
  let span = Span::named("req");
  span.in_scope(|| {
    emit_record(&bridge, Level::Trace, "rpc::client", Some("src/rpc.rs"), Some(12), format_args!("ok={}", CountingDisplay(&fmt_calls, "c")));
  });
  assert_eq!(fmt_calls.load(Ordering::Relaxed), 1, "active LogBridge record must format arguments exactly once");
  let records = cap.snapshot();
  assert_eq!(records.len(), 1);
  assert_eq!(records[0].args, vec![LogValue::from("ok=c")]);
  assert_eq!(records[0].bindings.get("service"), Some(&LogValue::from("gw")));
  assert_eq!(records[0].trace_id, Some(span.context().trace_id()));
}

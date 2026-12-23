use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

#[cfg(feature = "json")]
use cordis_logger::render_json;
use cordis_logger::{ExporterConfig, LogLevelFilter, LogValue, LoggerLevel, LoggerService, LoggerType, Message, render_pretty};

use crate::common::{RecordingExporter, service_clean, service_without_console};

#[test]
fn level_parsing_and_hierarchical_filter_resolution() {
  assert_eq!(LoggerLevel::parse("OFF"), Some(LoggerLevel::Off));
  assert_eq!(LoggerLevel::parse("error"), Some(LoggerLevel::Error));
  assert_eq!(LoggerLevel::parse("Warn"), Some(LoggerLevel::Warn));
  assert_eq!(LoggerLevel::parse("info"), Some(LoggerLevel::Info));
  assert_eq!(LoggerLevel::parse("DEBUG"), Some(LoggerLevel::Debug));
  assert_eq!(LoggerLevel::parse("bogus"), None);

  assert_eq!(LogLevelFilter::parse("253").and_then(|f| f.default_level()), Some(253));
  assert!(LogLevelFilter::parse("254").is_none());

  let filter = LogLevelFilter::parse_strict("warn,http=debug,db::pool=error,app:auth=info").expect("valid filter");
  assert_eq!(filter.default_level(), Some(LoggerLevel::Warn.as_u8()));
  assert_eq!(filter.effective_level("http"), Some(3));
  assert_eq!(filter.effective_level("http:req:v1"), Some(3));
  assert_eq!(filter.effective_level("db::pool::conn"), Some(0));
  assert_eq!(filter.effective_level("app:auth:jwt"), Some(2));
  assert_eq!(filter.effective_level("other"), Some(1));

  let cfg = ExporterConfig::new().with_level_filter(&filter);
  assert_eq!(cfg.effective_level("http:req", None), 3);
  assert_eq!(cfg.effective_level("other", None), 1);

  assert!(LogLevelFilter::parse_strict("").is_err());
  assert!(LogLevelFilter::parse_strict("=debug").is_err());
  assert!(LogLevelFilter::parse_strict("http=invalid").is_err());

  let svc = service_without_console();
  svc.refresh_env_log_filter_from(|k| match k {
    "CORDIS_LOG_LEVEL" => Some("error,net=debug".to_owned()),
    "LOG_LEVEL" => Some("info".to_owned()),
    _ => None,
  });
  svc.logger("net:tls").debug(vec!["tls-ok".into()]);
  svc.logger("other").info(vec!["suppressed".into()]);
  let snap = svc.buffer_snapshot();
  assert_eq!(snap.len(), 1);
  assert_eq!(snap[0].name.as_ref(), "net:tls");
}

#[test]
fn ring_buffer_bounds_and_lazy_sn_suppression() {
  let svc = LoggerService::default();
  assert!(svc.has_external_exporter());
  if let Some(cid) = svc.console_exporter_id() {
    assert!(svc.remove_exporter(cid));
  }
  assert!(!svc.has_external_exporter());

  svc.set_buffer_size(3);
  let log = svc.logger("app");
  for i in 0..5 {
    log.info(vec![format!("msg-{i}").into()]);
  }
  let snap = svc.buffer_snapshot();
  assert_eq!(snap.len(), 3);
  assert_eq!(snap[0].args, vec![LogValue::String("msg-2".into())]);
  assert_eq!(snap[2].args, vec![LogValue::String("msg-4".into())]);
  assert_eq!(snap[2].sn, snap[0].sn + 2);
  assert_eq!(svc.sequence_number(), snap[2].sn);

  // Disable buffer and register an Error-only exporter; Debug/Info must not advance `sn`.
  svc.set_buffer_size(0);
  let rec = Arc::new(RecordingExporter::new(ExporterConfig::new().with_default_level(LoggerLevel::Error.as_u8())));
  svc.register_exporter(rec.clone());
  let before_sn = svc.sequence_number();
  log.debug(vec!["suppressed-debug".into()]);
  log.info(vec!["suppressed-info".into()]);
  log.error(vec!["accepted-error".into()]);
  let records = rec.snapshot();
  assert_eq!(records.len(), 1);
  assert_eq!(records[0].sn, before_sn + 1);
}

#[test]
fn child_bindings_and_logger_fields() {
  let svc = service_without_console();
  let parent = svc.logger("http");
  let child = parent.child([("req_id".to_owned(), LogValue::from("r-42"))]);
  child.warn(vec!["slow request".into()]);

  svc.logger("http:api").info_fields(vec!["handled".into()], [("trace", LogValue::String("t-7".into()))]);

  let snap = svc.buffer_snapshot();
  assert_eq!(snap.len(), 2);
  assert_eq!(snap[0].name.as_ref(), "http");
  assert_eq!(snap[0].kind, LoggerType::Warn);
  assert_eq!(snap[0].bindings.get("req_id"), Some(&LogValue::String("r-42".into())));
  assert_eq!(snap[1].name.as_ref(), "http:api");
  assert_eq!(snap[1].bindings.get("trace"), Some(&LogValue::String("t-7".into())));
}

#[test]
fn filtered_dispatch_with_many_rules_and_concurrent_refresh() {
  let svc = service_without_console();
  let rec = Arc::new(RecordingExporter::new(ExporterConfig::new()));
  svc.register_exporter(rec.clone());

  let mut rules = vec!["error".to_owned()];
  for i in 0..49 {
    rules.push(format!("mod{i}=error"));
  }
  rules.push("mod49=info".to_owned());
  let rule_str = rules.join(",");
  svc.refresh_env_log_filter_from(|k| (k == "CORDIS_LOG_LEVEL").then(|| rule_str.clone()));

  let before_sn = svc.sequence_number();
  let filtered_log = svc.logger("mod49:sub");
  for _ in 0..100 {
    filtered_log.debug(vec!["suppressed".into()]);
  }
  assert_eq!(svc.sequence_number(), before_sn);
  assert!(svc.buffer_snapshot().is_empty());
  assert!(rec.is_empty());

  // Verify buffer_size(0) skips buffering while still exporting accepted messages.
  svc.set_buffer_size(0);
  filtered_log.info(vec!["accepted-no-buf".into()]);
  assert_eq!(svc.sequence_number(), before_sn + 1);
  assert!(svc.buffer_snapshot().is_empty());
  assert_eq!(rec.len(), 1);

  // Concurrent filtered + active dispatches alongside snapshot rebuilds.
  #[cfg(not(target_arch = "wasm32"))]
  {
    svc.set_buffer_size(64);
    let mut handles = Vec::new();
    for t in 0..4 {
      let svc = svc.clone();
      handles.push(std::thread::spawn(move || {
        let log = svc.logger(format!("mod49:t{t}"));
        for i in 0..50 {
          log.debug(vec![format!("dbg-{i}").into()]);
          log.info(vec![format!("inf-{i}").into()]);
        }
      }));
    }
    for _ in 0..10 {
      svc.refresh_env_log_filter_from(|k| (k == "CORDIS_LOG_LEVEL").then(|| rule_str.clone()));
    }
    for h in handles {
      h.join().unwrap();
    }
    // 1 initial + 4 * 50 info messages = 201 total emitted; buffer capped at 64.
    assert_eq!(rec.len(), 201);
    assert_eq!(svc.buffer_snapshot().len(), 64);
  }
}

#[test]
fn trace_level_silent_alias_and_formatting() {
  assert_eq!(LoggerLevel::parse("silent"), Some(LoggerLevel::Off));
  assert_eq!(LoggerLevel::parse("SILENT"), Some(LoggerLevel::Off));
  assert_eq!(LoggerLevel::parse(" silent "), Some(LoggerLevel::Off));
  assert_eq!(LoggerLevel::parse("trace"), Some(LoggerLevel::Trace));
  assert_eq!(LoggerLevel::parse("TRACE"), Some(LoggerLevel::Trace));
  assert_eq!(LoggerLevel::Trace.as_u8(), 4);
  assert_eq!(LoggerType::Trace.badge(), 'T');

  let filter = LogLevelFilter::parse_strict("silent,http=trace,db::pool=silent").expect("valid trace/silent filter");
  assert_eq!(filter.default_level(), Some(LoggerLevel::Off.as_u8()));
  assert_eq!(filter.effective_level("http:req"), Some(4));
  assert_eq!(filter.effective_level("db::pool::conn"), Some(LoggerLevel::Off.as_u8()));
  assert_eq!(filter.effective_level("other"), Some(LoggerLevel::Off.as_u8()));

  let msg = Message { sn: 9, ts: 5678, name: Arc::from("net"), kind: LoggerType::Trace, level: LoggerLevel::Trace.as_u8(), args: vec!["packet".into()], bindings: Arc::new(BTreeMap::new()) };
  assert_eq!(render_pretty(&msg), "[T] net packet");
  #[cfg(feature = "json")]
  {
    let parsed: serde_json::Value = serde_json::from_str(&render_json(&msg)).expect("valid trace JSON");
    assert_eq!(parsed["type"], "trace");
    assert_eq!(parsed["level"], 4);
  }
  let encoded = msg.to_postcard().expect("encode trace postcard");
  assert_eq!(Message::from_postcard(&encoded).expect("decode trace postcard"), msg);
}

#[test]
fn rust_log_fallback_and_env_precedence() {
  let svc = service_without_console();

  // Only RUST_LOG set -> used as fallback.
  svc.refresh_env_log_filter_from(|k| match k {
    "RUST_LOG" => Some("error,net=trace".to_owned()),
    _ => None,
  });
  svc.logger("net:wire").trace(vec!["rust-log-trace".into()]);
  svc.logger("other").info(vec!["suppressed".into()]);
  let snap = svc.buffer_snapshot();
  assert_eq!(snap.len(), 1);
  assert_eq!(snap[0].kind, LoggerType::Trace);
  assert_eq!(snap[0].level, LoggerLevel::Trace.as_u8());
  assert_eq!(snap[0].name.as_ref(), "net:wire");

  // LOG_LEVEL takes precedence over RUST_LOG.
  svc.refresh_env_log_filter_from(|k| match k {
    "LOG_LEVEL" => Some("warn".to_owned()),
    "RUST_LOG" => Some("trace".to_owned()),
    _ => None,
  });
  assert!(svc.logger("app").is_enabled(LoggerLevel::Warn.as_u8()));
  assert!(!svc.logger("app").is_enabled(LoggerLevel::Info.as_u8()));
  assert!(!svc.logger("app").is_enabled(LoggerLevel::Trace.as_u8()));

  // CORDIS_LOG_LEVEL takes precedence over both LOG_LEVEL and RUST_LOG.
  svc.refresh_env_log_filter_from(|k| match k {
    "CORDIS_LOG_LEVEL" => Some("silent".to_owned()),
    "LOG_LEVEL" => Some("debug".to_owned()),
    "RUST_LOG" => Some("trace".to_owned()),
    _ => None,
  });
  assert!(!svc.logger("app").is_enabled(LoggerLevel::Error.as_u8()));
}

#[test]
fn trace_emission_filtering_and_is_enabled() {
  let svc = service_clean();
  let rec = Arc::new(RecordingExporter::new(ExporterConfig::new()));
  svc.register_exporter(rec.clone());

  // Default filter is Info: Error/Warn/Info enabled; Debug/Trace/Off disabled.
  let app = svc.logger("app");
  let before_sn = svc.sequence_number();
  assert!(app.is_enabled(LoggerLevel::Error.as_u8()));
  assert!(app.is_enabled(LoggerLevel::Warn.as_u8()));
  assert!(app.is_enabled(LoggerLevel::Info.as_u8()));
  assert!(!app.is_enabled(LoggerLevel::Debug.as_u8()));
  assert!(!app.is_enabled(LoggerLevel::Trace.as_u8()));
  assert!(!app.is_enabled(LoggerLevel::Off.as_u8()));
  // is_enabled must not emit records or advance sequence_number.
  assert_eq!(svc.sequence_number(), before_sn);
  assert!(rec.is_empty());

  // Trace is suppressed at Info and Debug, emitted at Trace.
  app.trace(vec!["suppressed-at-info".into()]);
  assert!(rec.is_empty());

  svc.refresh_env_log_filter_from(|k| (k == "CORDIS_LOG_LEVEL").then(|| "debug".to_owned()));
  assert!(app.is_enabled(LoggerLevel::Debug.as_u8()));
  assert!(!app.is_enabled(LoggerLevel::Trace.as_u8()));
  app.trace(vec!["suppressed-at-debug".into()]);
  assert!(rec.is_empty());

  // Per-target filter with trace and silent.
  svc.refresh_env_log_filter_from(|k| (k == "RUST_LOG").then(|| "error,http=trace,http:health=silent".to_owned()));
  let http_api = svc.logger("http:api");
  let http_health = svc.logger("http:health");
  assert!(http_api.is_enabled(LoggerLevel::Trace.as_u8()));
  assert!(!http_health.is_enabled(LoggerLevel::Error.as_u8()));
  assert!(!app.is_enabled(LoggerLevel::Warn.as_u8()));
  assert!(app.is_enabled(LoggerLevel::Error.as_u8()));

  http_api.trace(vec!["req-start".into()]);
  http_health.error(vec!["silenced".into()]);
  let records = rec.snapshot();
  assert_eq!(records.len(), 1);
  assert_eq!(records[0].kind, LoggerType::Trace);
  assert_eq!(records[0].level, LoggerLevel::Trace.as_u8());
  assert_eq!(records[0].name.as_ref(), "http:api");
  assert_eq!(records[0].args, vec![LogValue::String("req-start".into())]);

  // Logger-level override applies when no env filter matches.
  svc.refresh_env_log_filter_from(|_| None);
  let mut trace_logger = svc.logger("custom");
  trace_logger.level = Some(LoggerLevel::Trace.as_u8());
  assert!(trace_logger.is_enabled(LoggerLevel::Trace.as_u8()));
  trace_logger.level = Some(LoggerLevel::Off.as_u8());
  assert!(!trace_logger.is_enabled(LoggerLevel::Error.as_u8()));

  // With no exporters registered: mirrors dispatch buffer behavior.
  let no_exp = service_without_console();
  no_exp.refresh_env_log_filter_from(|k| (k == "RUST_LOG").then(|| "trace".to_owned()));
  assert!(no_exp.logger("buf").is_enabled(LoggerLevel::Trace.as_u8()));
  no_exp.set_buffer_size(0);
  assert!(!no_exp.logger("buf").is_enabled(LoggerLevel::Error.as_u8()));
}

#[test]
fn conformance_child_bindings_level_parsing_and_invalid_env_fallback() {
  // Chained child loggers merge and override bindings without mutating parents.
  let svc = service_without_console();
  let root = svc.logger("http");
  let c1 = root.child([("req_id".to_owned(), LogValue::from("1")), ("region".to_owned(), LogValue::from("us-east")), ("version".to_owned(), LogValue::from("1"))]);
  let c2 = c1.child([("user".to_owned(), LogValue::from("alice")), ("version".to_owned(), LogValue::from("2"))]);
  c1.info(vec!["parent-step".into()]);
  c2.info(vec!["child-step".into()]);

  let snap = svc.buffer_snapshot();
  assert_eq!(snap.len(), 2);
  assert_eq!(snap[0].bindings.get("version"), Some(&LogValue::from("1")));
  assert!(!snap[0].bindings.contains_key("user"));
  assert_eq!(snap[1].bindings.get("req_id"), Some(&LogValue::from("1")));
  assert_eq!(snap[1].bindings.get("region"), Some(&LogValue::from("us-east")));
  assert_eq!(snap[1].bindings.get("user"), Some(&LogValue::from("alice")));
  assert_eq!(snap[1].bindings.get("version"), Some(&LogValue::from("2")));

  // Level parsing conformance (case-insensitive, trimmed, numeric, trace/silent/off, invalid).
  let level_cases: &[(&str, Option<u8>)] = &[
    ("error", Some(0)),
    ("WARN", Some(1)),
    (" info ", Some(2)),
    ("Debug", Some(3)),
    ("trace", Some(4)),
    ("silent", Some(LoggerLevel::Off.as_u8())),
    ("off", Some(LoggerLevel::Off.as_u8())),
    ("0", Some(0)),
    ("3", Some(3)),
    ("253", Some(253)),
    ("254", None),
    ("255", None),
    ("", None),
    ("unknown", None),
  ];
  for &(input, expected) in level_cases {
    let parsed = LogLevelFilter::parse(input).and_then(|f| f.default_level());
    assert_eq!(parsed, expected, "level parse mismatch for {input:?}");
  }

  // Env precedence conformance: invalid higher-precedence var falls back to lower-precedence var.
  svc.refresh_env_log_filter_from(|k| match k {
    "CORDIS_LOG_LEVEL" => Some("invalid".to_owned()),
    "LOG_LEVEL" => Some("debug".to_owned()),
    "RUST_LOG" => Some("error".to_owned()),
    _ => None,
  });
  assert!(svc.logger("app").is_enabled(LoggerLevel::Debug.as_u8()));
  assert!(!svc.logger("app").is_enabled(LoggerLevel::Trace.as_u8()));

  svc.refresh_env_log_filter_from(|k| match k {
    "CORDIS_LOG_LEVEL" => Some("not-a-level".to_owned()),
    "LOG_LEVEL" => Some("".to_owned()),
    "RUST_LOG" => Some("trace".to_owned()),
    _ => None,
  });
  assert!(svc.logger("app").is_enabled(LoggerLevel::Trace.as_u8()));

  // All unset falls back to Info default.
  svc.refresh_env_log_filter_from(|_| None);
  assert!(svc.logger("app").is_enabled(LoggerLevel::Info.as_u8()));
  assert!(!svc.logger("app").is_enabled(LoggerLevel::Debug.as_u8()));
}

#[test]
fn logger_per_event_fields_override_and_lazy_filter_short_circuit() {
  struct CountingFields {
    calls: Arc<AtomicUsize>,
    items: std::vec::IntoIter<(&'static str, LogValue)>,
  }
  impl Iterator for CountingFields {
    type Item = (&'static str, LogValue);
    fn next(&mut self) -> Option<Self::Item> {
      self.calls.fetch_add(1, Ordering::Relaxed);
      self.items.next()
    }
  }

  let svc = service_without_console();
  svc.refresh_env_log_filter_from(|k| (k == "CORDIS_LOG_LEVEL").then(|| "trace".to_owned()));

  let logger = svc.logger("http").child([("env".to_owned(), LogValue::from("prod")), ("req_id".to_owned(), LogValue::from("base-1"))]);

  // All per-event *_fields methods work and override persistent keys without mutating Logger.
  logger.error_fields(vec!["err".into()], [("code", LogValue::from(500u16)), ("req_id", LogValue::from("override-err"))]);
  logger.warn_fields(vec!["wrn".into()], [("retry", LogValue::from(true))]);
  logger.info_fields(vec!["inf".into()], [("latency_ms", LogValue::from(12.5f64))]);
  logger.debug_fields(vec!["dbg".into()], [("offset", LogValue::from(-3i32))]);
  logger.trace_fields(vec!["trc".into()], [("opt", LogValue::from(None::<&str>))]);
  logger.log_with_fields(LoggerType::Info, LoggerLevel::Info.as_u8(), vec!["custom".into()], [("k".to_owned(), LogValue::from("v"))]);
  logger.info(vec!["after".into()]);

  let snap = svc.buffer_snapshot();
  assert_eq!(snap.len(), 7);
  assert_eq!(snap[0].kind, LoggerType::Error);
  assert_eq!(snap[0].bindings.get("env"), Some(&LogValue::from("prod")));
  assert_eq!(snap[0].bindings.get("req_id"), Some(&LogValue::from("override-err")));
  assert_eq!(snap[0].bindings.get("code"), Some(&LogValue::Uint(500)));

  assert_eq!(snap[1].kind, LoggerType::Warn);
  assert_eq!(snap[1].bindings.get("retry"), Some(&LogValue::Bool(true)));
  assert_eq!(snap[1].bindings.get("req_id"), Some(&LogValue::from("base-1")));

  assert_eq!(snap[2].kind, LoggerType::Info);
  assert_eq!(snap[2].bindings.get("latency_ms"), Some(&LogValue::Float(12.5)));

  assert_eq!(snap[3].kind, LoggerType::Debug);
  assert_eq!(snap[3].bindings.get("offset"), Some(&LogValue::Int(-3)));

  assert_eq!(snap[4].kind, LoggerType::Trace);
  assert_eq!(snap[4].bindings.get("opt"), Some(&LogValue::Null));

  assert_eq!(snap[5].bindings.get("k"), Some(&LogValue::from("v")));

  // Logger's own persistent bindings were never mutated.
  assert_eq!(snap[6].bindings.get("req_id"), Some(&LogValue::from("base-1")));
  assert!(!snap[6].bindings.contains_key("code"));

  // Level-filtering short-circuit: filtered-out events must NOT iterate fields or advance sn.
  svc.set_buffer_size(0);
  let rec = Arc::new(RecordingExporter::new(ExporterConfig::new().with_default_level(LoggerLevel::Error.as_u8())));
  svc.register_exporter(rec.clone());

  let calls = Arc::new(AtomicUsize::new(0));
  let before_sn = svc.sequence_number();
  logger.debug_fields(vec!["filtered".into()], CountingFields { calls: Arc::clone(&calls), items: vec![("k", LogValue::Int(1))].into_iter() });
  logger.trace_fields(vec!["filtered".into()], CountingFields { calls: Arc::clone(&calls), items: vec![("k", LogValue::Int(2))].into_iter() });
  assert_eq!(svc.sequence_number(), before_sn, "filtered events must not advance sn");
  assert_eq!(calls.load(Ordering::Relaxed), 0, "filtered events must not consume per-event fields iterator");
  assert!(rec.is_empty());

  // Passing level consumes the iterator once.
  logger.error_fields(vec!["passed".into()], CountingFields { calls: Arc::clone(&calls), items: vec![("k", LogValue::Int(3))].into_iter() });
  assert_eq!(svc.sequence_number(), before_sn + 1);
  assert!(calls.load(Ordering::Relaxed) > 0);
  assert_eq!(rec.len(), 1);
}

#[test]
fn level_cache_invalidation_across_all_mutators_and_arc_sharing() {
  let svc = service_clean();
  let mut logger = svc.logger("svc:cache").child([("env".to_owned(), LogValue::from("prod"))]);

  // Prime cache with no exporters and positive buffer_cap (default Info).
  assert!(logger.is_enabled(LoggerLevel::Info.as_u8()));
  assert!(!logger.is_enabled(LoggerLevel::Debug.as_u8()));

  // 1. set_buffer_size transition: >0 -> 0 -> >0 invalidates cached level.
  svc.set_buffer_size(0);
  assert!(!logger.is_enabled(LoggerLevel::Error.as_u8()));
  let sn_before = svc.sequence_number();
  logger.error(vec!["suppressed-zero-buf".into()]);
  assert_eq!(svc.sequence_number(), sn_before);

  svc.set_buffer_size(16);
  assert!(logger.is_enabled(LoggerLevel::Info.as_u8()));
  assert!(!logger.is_enabled(LoggerLevel::Debug.as_u8()));

  // 2. register_exporter / remove_exporter invalidates cached level.
  let trace_rec = Arc::new(RecordingExporter::new(ExporterConfig::new().with_default_level(LoggerLevel::Trace.as_u8())));
  let trace_id = svc.register_exporter(trace_rec.clone());
  assert!(logger.is_enabled(LoggerLevel::Trace.as_u8()));
  logger.trace(vec!["accepted-trace".into()]);
  assert_eq!(trace_rec.len(), 1);

  // Verify Arc pointer sharing for name and bindings when no per-call extra_fields exist.
  logger.trace(vec!["accepted-trace-2".into()]);
  let records = trace_rec.snapshot();
  assert_eq!(records.len(), 2);
  assert!(Arc::ptr_eq(&records[0].name, &records[1].name), "consecutive Message.name must share Arc<str>");
  assert!(Arc::ptr_eq(&records[0].bindings, &logger.bindings), "Message.bindings must share Arc with Logger.bindings when no extra_fields");
  assert!(Arc::ptr_eq(&records[0].bindings, &records[1].bindings));

  logger.trace_fields(vec!["with-extra".into()], [("req", LogValue::from("r-1"))]);
  let records = trace_rec.snapshot();
  assert_eq!(records.len(), 3);
  assert!(Arc::ptr_eq(&records[2].name, &records[0].name));
  assert!(!Arc::ptr_eq(&records[2].bindings, &logger.bindings));
  assert_eq!(records[2].bindings.get("req"), Some(&LogValue::from("r-1")));
  assert_eq!(records[2].bindings.get("env"), Some(&LogValue::from("prod")));

  // Direct public field mutation `logger.name = ...` (used by cordis-cli) must not hit stale cache or stale name.
  let mut renamed = logger.clone();
  renamed.name = "renamed:plugin".to_owned();
  renamed.trace(vec!["renamed-msg".into()]);
  assert_eq!(trace_rec.snapshot().last().unwrap().name.as_ref(), "renamed:plugin");

  assert!(svc.remove_exporter(trace_id));
  assert!(!logger.is_enabled(LoggerLevel::Trace.as_u8()));
  assert!(logger.is_enabled(LoggerLevel::Info.as_u8()));

  // 3. refresh_env_log_filter_from invalidates cached level.
  svc.refresh_env_log_filter_from(|k| (k == "CORDIS_LOG_LEVEL").then(|| "svc=debug".to_owned()));
  assert!(logger.is_enabled(LoggerLevel::Debug.as_u8()));
  assert!(!logger.is_enabled(LoggerLevel::Trace.as_u8()));

  svc.refresh_env_log_filter_from(|k| (k == "CORDIS_LOG_LEVEL").then(|| "off".to_owned()));
  assert!(!logger.is_enabled(LoggerLevel::Error.as_u8()));

  svc.refresh_env_log_filter_from(|_| None);
  assert!(logger.is_enabled(LoggerLevel::Info.as_u8()));

  // 4. Direct public field mutation `logger.level = ...` invalidates cached level immediately.
  logger.level = Some(LoggerLevel::Trace.as_u8());
  assert!(logger.is_enabled(LoggerLevel::Trace.as_u8()));
  logger.level = Some(LoggerLevel::Error.as_u8());
  assert!(logger.is_enabled(LoggerLevel::Error.as_u8()));
  assert!(!logger.is_enabled(LoggerLevel::Warn.as_u8()));
  logger.level = Some(LoggerLevel::Off.as_u8());
  assert!(!logger.is_enabled(LoggerLevel::Error.as_u8()));
  logger.level = None;
  assert!(logger.is_enabled(LoggerLevel::Info.as_u8()));
  assert!(!logger.is_enabled(LoggerLevel::Debug.as_u8()));
}

#[test]
fn sharded_ring_buffer_ordering_capacities_and_concurrency() {
  let svc = service_clean();
  let logger = svc.logger("ring");

  for cap in [1usize, 3, 7, 8, 9, 20] {
    svc.set_buffer_size(0);
    assert!(svc.buffer_snapshot().is_empty());
    svc.set_buffer_size(cap);
    let total = cap + 15;
    for i in 0..total {
      logger.info(vec![LogValue::Uint(i as u64)]);
    }
    let snap = svc.buffer_snapshot();
    assert_eq!(snap.len(), cap, "capacity {cap} must retain exactly {cap} newest messages");
    for w in snap.windows(2) {
      assert!(w[0].sn < w[1].sn, "snapshot must be strictly ordered by sn");
    }
    let first_expected = (total - cap) as u64;
    assert_eq!(snap[0].args, vec![LogValue::Uint(first_expected)]);
    assert_eq!(snap[cap - 1].args, vec![LogValue::Uint((total - 1) as u64)]);
  }

  // Shrinking capacity retains at most the new capacity sorted by sn.
  svc.set_buffer_size(5);
  let shrunk = svc.buffer_snapshot();
  assert_eq!(shrunk.len(), 5);
  for w in shrunk.windows(2) {
    assert!(w[0].sn < w[1].sn);
  }

  #[cfg(not(target_arch = "wasm32"))]
  {
    svc.set_buffer_size(0);
    svc.set_buffer_size(64);
    let mut handles = Vec::new();
    for t in 0..8u64 {
      let log = svc.logger(format!("shard-t{t}"));
      handles.push(std::thread::spawn(move || {
        for i in 0..100u64 {
          log.info(vec![LogValue::Uint(t * 1000 + i)]);
        }
      }));
    }
    for h in handles {
      h.join().unwrap();
    }
    let snap = svc.buffer_snapshot();
    assert_eq!(snap.len(), 64);
    for w in snap.windows(2) {
      assert!(w[0].sn < w[1].sn, "concurrent sharded snapshot must be sorted by sn");
    }
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn sharded_ring_buffer_out_of_order_eviction_preserves_newest_sn() {
  use std::sync::{Mutex, mpsc};

  use cordis_logger::Exporter;

  struct GatingExporter {
    gate_msg: &'static str,
    entered_tx: Mutex<Option<mpsc::Sender<()>>>,
    release_rx: Mutex<Option<mpsc::Receiver<()>>>,
  }
  impl Exporter for GatingExporter {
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
      }
      Ok(())
    }
  }

  let run_case = |cap: usize, pre: std::ops::Range<u64>, gate_msg: &'static str, post: std::ops::RangeInclusive<u64>| -> Vec<u64> {
    let svc = service_clean();
    svc.set_buffer_size(cap);
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    svc.register_exporter(Arc::new(GatingExporter { gate_msg, entered_tx: Mutex::new(Some(entered_tx)), release_rx: Mutex::new(Some(release_rx)) }));

    let log = svc.logger("ring");
    for i in pre {
      log.info(vec![format!("init-{i}").into()]);
    }
    let svc_t = svc.clone();
    let handle = std::thread::spawn(move || {
      svc_t.logger("ring").info(vec![gate_msg.into()]);
    });
    entered_rx.recv().expect("delayed thread must enter exporter");

    for i in post {
      log.info(vec![format!("fast-{i}").into()]);
    }
    release_tx.send(()).unwrap();
    handle.join().unwrap();

    svc.buffer_snapshot().into_iter().map(|m| m.sn).collect()
  };

  // 1. Full shard (cap=8 => shard_cap=1): delayed lower-sn (sn=1) must not evict higher-sn (sn=9) in shard 1.
  assert_eq!(run_case(8, 0..0, "slow-low", 2..=9), (2..=9).collect::<Vec<_>>(), "full shard must keep newer sn=9 and drop stale sn=1");

  // 2. Space available (cap=16 => shard_cap=2): delayed lower-sn (sn=1) and higher-sn (sn=9) are both retained in order.
  assert_eq!(run_case(16, 0..0, "slow-low", 2..=9), (1..=9).collect::<Vec<_>>(), "shard with space must keep both sn=1 and sn=9 in sorted order");

  // 3. Mid-window insertion when full (cap=16 => shard_cap=2): shard 1 holds [1, 17]; delayed sn=9 evicts sn=1, keeping [9, 17].
  assert_eq!(run_case(16, 1..9, "slow-mid", 10..=17), (2..=17).collect::<Vec<_>>(), "mid-window sn=9 must evict lowest sn=1 and retain [9, 17] in shard 1");
}

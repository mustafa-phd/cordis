use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;

use cordis_logger::{Exporter, ExporterConfig, LogLevelFilter, LogValue, LoggerLevel, LoggerService, LoggerType, Message, RedactConfig};

struct RecordingExporter {
  cfg: ExporterConfig,
  records: Mutex<Vec<Arc<Message>>>,
}

impl RecordingExporter {
  fn new(cfg: ExporterConfig) -> Self {
    Self { cfg, records: Mutex::new(Vec::new()) }
  }

  fn snapshot(&self) -> Vec<Arc<Message>> {
    self.records.lock().unwrap().clone()
  }
}

impl Exporter for RecordingExporter {
  fn config(&self) -> ExporterConfig {
    self.cfg.clone()
  }

  fn export(&self, message: &Message) -> Result<(), String> {
    self.records.lock().unwrap().push(Arc::new(message.clone()));
    Ok(())
  }

  fn export_shared(&self, message: &Arc<Message>) -> Result<(), String> {
    self.records.lock().unwrap().push(Arc::clone(message));
    Ok(())
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn concurrent_dispatch_and_dynamic_registry_updates_are_lock_free_and_consistent() {
  let svc = LoggerService::new();
  if let Some(cid) = svc.console_exporter_id() {
    assert!(svc.remove_exporter(cid));
  }
  assert_eq!(svc.console_exporter_id(), None);

  let persistent = Arc::new(RecordingExporter::new(ExporterConfig::new().with_default_level(LoggerLevel::Info.as_u8())));
  let debug_sink = Arc::new(RecordingExporter::new(ExporterConfig::new().with_level_filter(&LogLevelFilter::parse("svc=debug,*=info").expect("valid filter"))));
  let _persistent_id = svc.register_exporter(Arc::clone(&persistent) as Arc<dyn Exporter>);
  let _debug_id = svc.register_exporter(Arc::clone(&debug_sink) as Arc<dyn Exporter>);

  let logger_threads = 3usize;
  let bindings_threads = 2usize;
  let per_thread = 300usize;
  let barrier = Arc::new(Barrier::new(logger_threads + bindings_threads + 1));

  let mut handles = Vec::new();

  for tid in 0..logger_threads {
    let svc = svc.clone();
    let barrier = Arc::clone(&barrier);
    handles.push(thread::spawn(move || {
      let logger = svc.logger(format!("svc:worker:{tid}"));
      barrier.wait();
      for i in 0..per_thread {
        logger.info(vec![LogValue::from("worker-info"), LogValue::from(tid), LogValue::from(i)]);
        logger.debug(vec![LogValue::from("worker-debug"), LogValue::from(i)]);
      }
    }));
  }

  for tid in 0..bindings_threads {
    let svc = svc.clone();
    let barrier = Arc::clone(&barrier);
    handles.push(thread::spawn(move || {
      let mut bindings = BTreeMap::new();
      bindings.insert("secret".to_owned(), LogValue::from("top-secret"));
      bindings.insert("tid".to_owned(), LogValue::from(tid));
      let name = format!("svc:api:v{tid}");
      barrier.wait();
      for i in 0..per_thread {
        svc.log_with_bindings(LoggerType::Info, LoggerLevel::Info.as_u8(), vec![LogValue::from("bindings-info"), LogValue::from(i)], &name, Some("fiber-a"), None, &bindings);
        svc.log_with_bindings(LoggerType::Trace, LoggerLevel::Trace.as_u8(), vec![LogValue::from("bindings-trace"), LogValue::from(i)], &name, None, None, &bindings);
      }
    }));
  }

  {
    let svc = svc.clone();
    let barrier = Arc::clone(&barrier);
    handles.push(thread::spawn(move || {
      barrier.wait();
      for step in 0..80usize {
        let transient = Arc::new(RecordingExporter::new(ExporterConfig::new().with_default_level(LoggerLevel::Warn.as_u8())));
        let tid = svc.register_exporter(transient);
        if step % 3 == 0 {
          svc.refresh_env_log_filter_from(|k| (k == "CORDIS_LOG_LEVEL").then(|| "svc=debug".to_owned()));
        } else if step % 3 == 1 {
          svc.refresh_env_log_filter_from(|k| (k == "CORDIS_LOG_LEVEL").then(|| "svc=info".to_owned()));
        } else {
          svc.refresh_env_log_filter_from(|_| None);
        }
        if step % 2 == 0 {
          svc.set_redact_config(RedactConfig::new(["secret"]));
        } else {
          svc.set_redact_config(RedactConfig::default());
        }
        svc.set_buffer_size(if step % 4 == 0 { 0 } else { 128 });
        svc.flush();
        assert!(svc.remove_exporter(tid));
      }
      svc.refresh_env_log_filter_from(|_| None);
      svc.set_redact_config(RedactConfig::default());
      svc.set_buffer_size(256);
    }));
  }

  for handle in handles {
    handle.join().expect("thread must not panic");
  }

  let expected_info = (logger_threads + bindings_threads) * per_thread;
  let persistent_records = persistent.snapshot();
  assert_eq!(persistent_records.len(), expected_info, "every info record must reach the persistent exporter");

  let sns: HashSet<u64> = persistent_records.iter().map(|m| m.sn).collect();
  assert_eq!(sns.len(), expected_info, "every record must have a unique sequence number");
  assert!(sns.iter().all(|&sn| sn > 0));

  // Debug sink must have received all info records plus all debug records from logger threads.
  let debug_records = debug_sink.snapshot();
  assert_eq!(debug_records.len(), expected_info + logger_threads * per_thread);
  assert!(svc.sequence_number() >= debug_records.len() as u64);

  // Confirm dynamic filter invalidation is reflected immediately on a cached Logger.
  let cached = svc.logger("other:mod");
  assert!(!cached.is_enabled(LoggerLevel::Debug.as_u8()));
  svc.refresh_env_log_filter_from(|k| (k == "CORDIS_LOG_LEVEL").then(|| "other=debug".to_owned()));
  assert!(!cached.is_enabled(LoggerLevel::Debug.as_u8()), "explicit exporter levels take precedence over env filter");
  let fallback_exp = Arc::new(RecordingExporter::new(ExporterConfig::new()));
  svc.register_exporter(Arc::clone(&fallback_exp) as Arc<dyn Exporter>);
  assert!(cached.is_enabled(LoggerLevel::Debug.as_u8()));
  cached.debug(vec![LogValue::from("after-invalidation")]);
  assert_eq!(fallback_exp.snapshot().len(), 1);
}

#[test]
fn log_with_bindings_single_pass_disabled_zero_side_effects_and_redaction() {
  let svc = LoggerService::new();
  if let Some(cid) = svc.console_exporter_id() {
    svc.remove_exporter(cid);
  }
  let sink = Arc::new(RecordingExporter::new(ExporterConfig::new().with_default_level(LoggerLevel::Info.as_u8())));
  let sink_id = svc.register_exporter(Arc::clone(&sink) as Arc<dyn Exporter>);

  let mut caller_bindings = BTreeMap::new();
  caller_bindings.insert("token".to_owned(), LogValue::from("raw-secret"));
  caller_bindings.insert("req".to_owned(), LogValue::from(42u64));

  // Disabled level must not allocate sequence numbers or populate buffer/exporters.
  svc.log_with_bindings(LoggerType::Debug, LoggerLevel::Debug.as_u8(), vec![LogValue::from("ignored")], "app:core", None, None, &caller_bindings);
  svc.log_with_bindings(LoggerType::Error, LoggerLevel::Off.as_u8(), vec![LogValue::from("off-level")], "app:core", None, None, &caller_bindings);
  assert_eq!(svc.sequence_number(), 0);
  assert!(svc.buffer_snapshot().is_empty());
  assert!(sink.snapshot().is_empty());

  // Enabled log with redaction redacts in-place without mutating caller bindings.
  svc.set_redact_config(RedactConfig::new(["token"]).with_censor("***"));
  svc.log_with_bindings(LoggerType::Info, LoggerLevel::Info.as_u8(), vec![LogValue::from("accepted")], "app:core", Some("f-1"), None, &caller_bindings);
  assert_eq!(caller_bindings.get("token"), Some(&LogValue::from("raw-secret")));

  let recs = sink.snapshot();
  assert_eq!(recs.len(), 1);
  assert_eq!(recs[0].sn, 1);
  assert_eq!(recs[0].fiber.as_deref(), Some("f-1"));
  assert_eq!(recs[0].bindings.get("token"), Some(&LogValue::from("***")));
  assert_eq!(recs[0].bindings.get("req"), Some(&LogValue::from(42u64)));

  // Empty bindings share the service empty_bindings Arc across calls.
  let empty = BTreeMap::new();
  svc.log_with_bindings(LoggerType::Info, LoggerLevel::Info.as_u8(), vec![LogValue::from("e1")], "app:core", None, None, &empty);
  svc.log_with_bindings(LoggerType::Info, LoggerLevel::Info.as_u8(), vec![LogValue::from("e2")], "app:core", None, None, &empty);
  let recs = sink.snapshot();
  assert_eq!(recs.len(), 3);
  assert!(Arc::ptr_eq(&recs[1].bindings, &recs[2].bindings));

  // No exporters + buffer enabled respects level_override; buffer disabled has zero side effects.
  assert!(svc.remove_exporter(sink_id));
  svc.log_with_bindings(LoggerType::Debug, LoggerLevel::Debug.as_u8(), vec![LogValue::from("buf-disabled")], "app:core", None, None, &empty);
  assert_eq!(svc.sequence_number(), 3);
  svc.log_with_bindings(LoggerType::Debug, LoggerLevel::Debug.as_u8(), vec![LogValue::from("buf-enabled")], "app:core", None, Some(LoggerLevel::Debug.as_u8()), &empty);
  assert_eq!(svc.sequence_number(), 4);
  assert_eq!(svc.buffer_snapshot().last().map(|m| m.sn), Some(4));

  svc.set_buffer_size(0);
  svc.log_with_bindings(LoggerType::Error, LoggerLevel::Error.as_u8(), vec![LogValue::from("dropped-no-sink")], "app:core", None, None, &empty);
  assert_eq!(svc.sequence_number(), 4);
}

#[test]
fn hierarchical_filter_and_default_only_exporter_resolution() {
  // Default-only exporter fast path.
  let default_only = ExporterConfig::new().with_default_level(LoggerLevel::Warn.as_u8());
  assert_eq!(default_only.effective_level("a:b:c", Some(LoggerLevel::Trace.as_u8())), LoggerLevel::Warn.as_u8());
  assert_eq!(default_only.effective_level("default", None), LoggerLevel::Warn.as_u8());
  assert_eq!(default_only.effective_level("default:sub", None), LoggerLevel::Warn.as_u8());

  // Empty levels map falls back cleanly.
  let empty_levels = ExporterConfig { levels: Some(HashMap::new()), ..ExporterConfig::default() };
  assert_eq!(empty_levels.effective_level("a:b", Some(LoggerLevel::Debug.as_u8())), LoggerLevel::Debug.as_u8());
  assert_eq!(empty_levels.effective_level("a:b", None), LoggerLevel::Info.as_u8());

  let svc = LoggerService::new();
  if let Some(cid) = svc.console_exporter_id() {
    svc.remove_exporter(cid);
  }
  svc.refresh_env_log_filter_from(|k| (k == "CORDIS_LOG_LEVEL").then(|| "app=info,other=debug".to_owned()));

  let hierarchical_filter = LogLevelFilter::parse("app=warn,app:http=debug,app:http:health=off,*=error").expect("valid filter");
  let exp_hier = Arc::new(RecordingExporter::new(ExporterConfig::new().with_level_filter(&hierarchical_filter)));
  let exp_default_only = Arc::new(RecordingExporter::new(ExporterConfig::new().with_default_level(LoggerLevel::Warn.as_u8())));
  let exp_fallback = Arc::new(RecordingExporter::new(ExporterConfig::new()));

  svc.register_exporter(Arc::clone(&exp_hier) as Arc<dyn Exporter>);
  svc.register_exporter(Arc::clone(&exp_default_only) as Arc<dyn Exporter>);
  svc.register_exporter(Arc::clone(&exp_fallback) as Arc<dyn Exporter>);

  let empty = BTreeMap::new();
  // "app:http:router" -> exp_hier=Debug, exp_default_only=Warn, exp_fallback=Info (via env "app=info")
  svc.log_with_bindings(LoggerType::Debug, LoggerLevel::Debug.as_u8(), vec![LogValue::from("http-debug")], "app:http:router", None, None, &empty);
  svc.log_with_bindings(LoggerType::Info, LoggerLevel::Info.as_u8(), vec![LogValue::from("http-info")], "app:http:router", None, None, &empty);
  svc.log_with_bindings(LoggerType::Warn, LoggerLevel::Warn.as_u8(), vec![LogValue::from("http-warn")], "app:http:router", None, None, &empty);

  // "app:http:health:live" -> exp_hier=Off, exp_default_only=Warn, exp_fallback=Info
  svc.log_with_bindings(LoggerType::Error, LoggerLevel::Error.as_u8(), vec![LogValue::from("health-err")], "app:http:health:live", None, None, &empty);

  // "other:sub" -> exp_hier=Error, exp_default_only=Warn, exp_fallback=Debug (via env "other=debug")
  svc.log_with_bindings(LoggerType::Debug, LoggerLevel::Debug.as_u8(), vec![LogValue::from("other-debug")], "other:sub", None, None, &empty);

  let hier_recs = exp_hier.snapshot();
  let def_recs = exp_default_only.snapshot();
  let fb_recs = exp_fallback.snapshot();

  assert_eq!(hier_recs.len(), 3, "exp_hier accepts http-debug, http-info, http-warn only");
  assert_eq!(def_recs.len(), 2, "exp_default_only accepts http-warn and health-err only");
  assert_eq!(fb_recs.len(), 4, "exp_fallback accepts http-info, http-warn, health-err, other-debug");

  // Shared Arc<Message> must be reused across exporters receiving the same event ("http-warn").
  assert!(Arc::ptr_eq(&hier_recs[2], &def_recs[0]));
  assert!(Arc::ptr_eq(&hier_recs[2], &fb_recs[1]));
}

#[cfg(all(not(feature = "json"), not(target_arch = "wasm32")))]
#[test]
fn no_default_features_json_format_returns_error() {
  use cordis_logger::{ConsoleExporter, OutputFormat};

  let exp = ConsoleExporter::with_writer(ExporterConfig::new().with_format(OutputFormat::Json), Vec::<u8>::new());
  let svc = LoggerService::new();
  if let Some(cid) = svc.console_exporter_id() {
    svc.remove_exporter(cid);
  }
  let exp = Arc::new(exp);
  svc.register_exporter(Arc::clone(&exp) as Arc<dyn Exporter>);
  svc.logger("test").info(vec![LogValue::from("hello")]);
  svc.flush();
  let err = exp.last_error().expect("json format without json feature must latch an error");
  assert!(err.contains("json"), "unexpected error: {err}");
}

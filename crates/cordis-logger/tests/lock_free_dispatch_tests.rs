use std::collections::{HashMap, HashSet};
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
      let logger = svc.logger(format!("svc:api:v{tid}")).child([("secret".to_owned(), LogValue::from("top-secret")), ("tid".to_owned(), LogValue::from(tid))]);
      barrier.wait();
      for i in 0..per_thread {
        logger.info(vec![LogValue::from("bindings-info"), LogValue::from(i)]);
        logger.trace(vec![LogValue::from("bindings-trace"), LogValue::from(i)]);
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
fn logger_bindings_disabled_zero_side_effects_and_redaction() {
  let svc = LoggerService::new();
  if let Some(cid) = svc.console_exporter_id() {
    assert!(svc.remove_exporter(cid));
    assert!(!svc.remove_exporter(cid));
  }
  let sink = Arc::new(RecordingExporter::new(ExporterConfig::new().with_default_level(LoggerLevel::Info.as_u8())));
  let sink_id = svc.register_exporter(Arc::clone(&sink) as Arc<dyn Exporter>);
  assert!(!svc.remove_exporter(u64::MAX));

  let base_logger = svc.logger("app:core");
  let bound_logger = base_logger.child([("token".to_owned(), LogValue::from("raw-secret")), ("req".to_owned(), LogValue::from(42u64))]);

  // Disabled level must not allocate sequence numbers or populate buffer/exporters.
  bound_logger.debug(vec![LogValue::from("ignored")]);
  bound_logger.log(LoggerType::Error, LoggerLevel::Off.as_u8(), vec![LogValue::from("off-level")]);
  assert_eq!(svc.sequence_number(), 0);
  assert!(svc.buffer_snapshot().is_empty());
  assert!(sink.snapshot().is_empty());

  // Enabled log with redaction redacts without mutating logger bindings.
  svc.set_redact_config(RedactConfig::new(["token"]).with_censor("***"));
  bound_logger.info(vec![LogValue::from("accepted")]);
  assert_eq!(bound_logger.bindings.get("token"), Some(&LogValue::from("raw-secret")));

  let recs = sink.snapshot();
  assert_eq!(recs.len(), 1);
  assert_eq!(recs[0].sn, 1);
  assert_eq!(recs[0].bindings.get("token"), Some(&LogValue::from("***")));
  assert_eq!(recs[0].bindings.get("req"), Some(&LogValue::from(42u64)));

  // Empty bindings share the service empty_bindings Arc across calls.
  base_logger.info(vec![LogValue::from("e1")]);
  base_logger.info(vec![LogValue::from("e2")]);
  let recs = sink.snapshot();
  assert_eq!(recs.len(), 3);
  assert!(Arc::ptr_eq(&recs[1].bindings, &recs[2].bindings));

  // No exporters + buffer enabled respects level override; buffer disabled has zero side effects.
  assert!(svc.remove_exporter(sink_id));
  assert!(!svc.remove_exporter(sink_id));
  base_logger.debug(vec![LogValue::from("buf-disabled")]);
  assert_eq!(svc.sequence_number(), 3);
  let mut debug_logger = svc.logger("app:core");
  debug_logger.level = Some(LoggerLevel::Debug.as_u8());
  debug_logger.debug(vec![LogValue::from("buf-enabled")]);
  assert_eq!(svc.sequence_number(), 4);
  assert_eq!(svc.buffer_snapshot().last().map(|m| m.sn), Some(4));

  svc.set_buffer_size(0);
  base_logger.error(vec![LogValue::from("dropped-no-sink")]);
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

  let http_router = svc.logger("app:http:router");
  // "app:http:router" -> exp_hier=Debug, exp_default_only=Warn, exp_fallback=Info (via env "app=info")
  http_router.debug(vec![LogValue::from("http-debug")]);
  http_router.info(vec![LogValue::from("http-info")]);
  http_router.warn(vec![LogValue::from("http-warn")]);

  // "app:http:health:live" -> exp_hier=Off, exp_default_only=Warn, exp_fallback=Info
  svc.logger("app:http:health:live").error(vec![LogValue::from("health-err")]);

  // "other:sub" -> exp_hier=Error, exp_default_only=Warn, exp_fallback=Debug (via env "other=debug")
  svc.logger("other:sub").debug(vec![LogValue::from("other-debug")]);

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

#[test]
fn redact_dotted_and_wildcard_edge_cases() {
  // Multi-segment `**` in leading, middle, trailing, consecutive, and standalone positions.
  let cfg = RedactConfig::new(["**.secret", "a.**.b", "prefix.**", "x.**.**.y", "m.**.n.**.p", "req.hdr_*.auth*", "a.", ".b"]);

  assert!(cfg.matches("secret"));
  assert!(cfg.matches("db.secret"));
  assert!(cfg.matches("a.b.c.SECRET"));
  assert!(!cfg.matches("a.b.secret_id"));

  assert!(cfg.matches("a.b"));
  assert!(cfg.matches("a.mid.b"));
  assert!(cfg.matches("A.x.y.z.B"));
  assert!(!cfg.matches("a.x.c"));
  assert!(!cfg.matches("b"));

  assert!(cfg.matches("prefix"));
  assert!(cfg.matches("prefix.one"));
  assert!(cfg.matches("PREFIX.one.two.three"));
  assert!(!cfg.matches("other.prefix"));

  assert!(cfg.matches("x.y"));
  assert!(cfg.matches("x.1.2.y"));
  assert!(!cfg.matches("x.1.z"));

  assert!(cfg.matches("m.n.p"));
  assert!(cfg.matches("m.1.n.2.n.3.p"));
  assert!(!cfg.matches("m.1.n.2.q"));

  // Intra-segment glob combined with dot paths.
  assert!(cfg.matches("req.hdr_x.authorization"));
  assert!(cfg.matches("req.hdr_.auth"));
  assert!(!cfg.matches("req.hdr_x.nested.auth"));

  // Empty segments from leading/trailing dots.
  assert!(cfg.matches("a."));
  assert!(!cfg.matches("a"));
  assert!(cfg.matches(".b"));
  assert!(!cfg.matches("b"));

  // Standalone `**` matches single- and multi-segment keys.
  let star_all = RedactConfig::new(["**"]);
  assert!(star_all.matches("single"));
  assert!(star_all.matches("a.b.c"));
  assert!(star_all.matches(""));

  // Empty pattern never matches, even empty key.
  let empty_pat = RedactConfig::new([""]);
  assert!(!empty_pat.matches(""));
  assert!(!empty_pat.matches("a"));
}

#[test]
fn static_bindings_redaction_cache_hot_reload_and_no_match_preservation() {
  use std::collections::BTreeMap;

  let svc = LoggerService::new();
  if let Some(cid) = svc.console_exporter_id() {
    svc.remove_exporter(cid);
  }
  let sink = Arc::new(RecordingExporter::new(ExporterConfig::new().with_default_level(LoggerLevel::Info.as_u8())));
  svc.register_exporter(Arc::clone(&sink) as Arc<dyn Exporter>);

  let mut matching = svc.logger("svc:auth").child([("user".to_owned(), LogValue::from("alice")), ("api.secret".to_owned(), LogValue::from("s1")), ("req.token".to_owned(), LogValue::from("t1"))]);
  let non_matching = svc.logger("svc:pub").child([("user".to_owned(), LogValue::from("bob")), ("region".to_owned(), LogValue::from("us"))]);

  svc.set_redact_config(RedactConfig::new(["*.secret", "req.*token*"]).with_censor("***"));

  // Repeated static-binding calls reuse the cached pre-redacted Arc without mutating logger.bindings.
  matching.info(vec!["m1".into()]);
  matching.info(vec!["m2".into()]);
  assert_eq!(matching.bindings.get("api.secret"), Some(&LogValue::from("s1")));

  // Non-matching static bindings preserve the exact original Arc (no map clone).
  non_matching.info(vec!["nm1".into()]);
  non_matching.info(vec!["nm2".into()]);

  // Static + dynamic fields: both static and dynamic secrets are redacted; non-matching dynamic keys preserved.
  matching.info_fields(vec!["dyn-censor".into()], [("req.token", LogValue::from("t2")), ("db.secret", LogValue::from("s2")), ("status", LogValue::from(200u64))]);

  // Empty extra fields iterator takes the static cached fast path.
  matching.info_fields(vec!["dyn-empty".into()], std::iter::empty::<(&str, LogValue)>());

  // Cloned logger inherits cached bindings; child logger computes fresh bindings.
  let cloned = matching.clone();
  cloned.info(vec!["cloned".into()]);
  let grandchild = matching.child([("extra.secret".to_owned(), LogValue::from("s3"))]);
  grandchild.info(vec!["grandchild".into()]);

  let recs = sink.snapshot();
  assert_eq!(recs.len(), 8);
  assert!(Arc::ptr_eq(&recs[0].bindings, &recs[1].bindings), "repeated static calls must reuse cached redacted Arc");
  assert!(Arc::ptr_eq(&recs[0].bindings, &recs[5].bindings), "empty extra fields must reuse cached redacted Arc");
  assert!(Arc::ptr_eq(&recs[0].bindings, &recs[6].bindings), "cloned logger must inherit cached redacted Arc");
  assert_eq!(recs[0].bindings.get("api.secret"), Some(&LogValue::from("***")));
  assert_eq!(recs[0].bindings.get("req.token"), Some(&LogValue::from("***")));
  assert_eq!(recs[0].bindings.get("user"), Some(&LogValue::from("alice")));

  assert!(Arc::ptr_eq(&recs[2].bindings, &non_matching.bindings), "non-matching bindings must not clone map");
  assert!(Arc::ptr_eq(&recs[2].bindings, &recs[3].bindings));

  assert_eq!(recs[4].bindings.get("api.secret"), Some(&LogValue::from("***")));
  assert_eq!(recs[4].bindings.get("req.token"), Some(&LogValue::from("***")));
  assert_eq!(recs[4].bindings.get("db.secret"), Some(&LogValue::from("***")));
  assert_eq!(recs[4].bindings.get("status"), Some(&LogValue::from(200u64)));

  assert_eq!(recs[7].bindings.get("extra.secret"), Some(&LogValue::from("***")));
  assert_eq!(recs[7].bindings.get("api.secret"), Some(&LogValue::from("***")));

  // Hot-reload to remove mode invalidates the cache immediately.
  svc.set_redact_config(RedactConfig::new(["*.secret", "req.*token*"]).with_remove(true));
  matching.info(vec!["rm1".into()]);
  matching.info(vec!["rm2".into()]);
  matching.info_fields(vec!["rm-dyn".into()], [("db.secret", LogValue::from("drop-me")), ("keep", LogValue::from("ok"))]);

  // Direct mutation of pub `logger.bindings` invalidates the cache via Arc::ptr_eq check.
  matching.bindings = Arc::new(BTreeMap::from([("new.secret".to_owned(), LogValue::from("hidden")), ("id".to_owned(), LogValue::from(7u64))]));
  matching.info(vec!["mutated".into()]);

  // Clearing redaction restores passthrough of raw static bindings Arc.
  svc.set_redact_config(RedactConfig::default());
  matching.info(vec!["cleared".into()]);

  let recs = sink.snapshot();
  assert_eq!(recs.len(), 13);
  assert!(Arc::ptr_eq(&recs[8].bindings, &recs[9].bindings), "remove-mode static calls must reuse cached Arc");
  assert!(!recs[8].bindings.contains_key("api.secret"));
  assert!(!recs[8].bindings.contains_key("req.token"));
  assert_eq!(recs[8].bindings.get("user"), Some(&LogValue::from("alice")));

  assert!(!recs[10].bindings.contains_key("api.secret"));
  assert!(!recs[10].bindings.contains_key("db.secret"));
  assert_eq!(recs[10].bindings.get("keep"), Some(&LogValue::from("ok")));

  assert!(!recs[11].bindings.contains_key("new.secret"));
  assert_eq!(recs[11].bindings.get("id"), Some(&LogValue::from(7u64)));

  assert!(Arc::ptr_eq(&recs[12].bindings, &matching.bindings), "clearing redact config must restore raw bindings Arc");
  assert_eq!(recs[12].bindings.get("new.secret"), Some(&LogValue::from("hidden")));
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn multi_record_framed_postcard_console_and_file_exporters_with_per_exporter_redaction() {
  use cordis_logger::{ConsoleExporter, FileExporter, FileExporterConfig, OutputFormat};

  struct SharedBuf(Arc<Mutex<Vec<u8>>>);
  impl std::io::Write for SharedBuf {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
      self.0.lock().unwrap().extend_from_slice(buf);
      Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
      Ok(())
    }
  }

  fn decode_frames(mut raw: &[u8]) -> Vec<Message> {
    let mut out = Vec::new();
    while !raw.is_empty() {
      assert!(raw.len() >= 4, "truncated frame length header");
      let len = u32::from_be_bytes(raw[..4].try_into().unwrap()) as usize;
      raw = &raw[4..];
      assert!(raw.len() >= len, "truncated frame body: need {len}, have {}", raw.len());
      out.push(Message::from_postcard(&raw[..len]).expect("decode framed postcard message"));
      raw = &raw[len..];
    }
    out
  }

  let dir = std::env::temp_dir().join(format!("cordis-logger-postcard-frames-{}", std::process::id()));
  let _ = std::fs::remove_dir_all(&dir);
  std::fs::create_dir_all(&dir).expect("create temp dir");
  let file_path = dir.join("events.bin");

  let console_redact_buf = Arc::new(Mutex::new(Vec::<u8>::new()));
  let console_nomatch_buf = Arc::new(Mutex::new(Vec::<u8>::new()));

  let svc = LoggerService::new();
  if let Some(cid) = svc.console_exporter_id() {
    svc.remove_exporter(cid);
  }
  svc.register_exporter(Arc::new(ConsoleExporter::with_writer(
    ExporterConfig::new().with_format(OutputFormat::Postcard).with_redact(RedactConfig::new(["exp.secret"]).with_censor("[EXP]")),
    SharedBuf(Arc::clone(&console_redact_buf)),
  )));
  svc.register_exporter(Arc::new(ConsoleExporter::with_writer(
    ExporterConfig::new().with_format(OutputFormat::Postcard).with_redact(RedactConfig::new(["does.not.match"])),
    SharedBuf(Arc::clone(&console_nomatch_buf)),
  )));
  svc.register_exporter(Arc::new(
    FileExporter::new(
      FileExporterConfig::new(&file_path).with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Postcard).with_redact(RedactConfig::new(["file.**"]).with_remove(true))),
    )
    .expect("create postcard file exporter"),
  ));

  let log = svc.logger("net:frame");
  let big = "Z".repeat(2048);
  log.info(vec!["small-1".into()]);
  log.info_fields(vec![big.as_str().into()], [("exp.secret", LogValue::from("c-sec")), ("file.nested.key", LogValue::from("f-sec")), ("ok", LogValue::from(1u64))]);
  log.warn(vec!["small-2".into()]);
  log.info_fields(vec!["medium".into()], [("exp.secret", LogValue::from("c-sec-2")), ("keep", LogValue::from(true))]);
  log.info(vec!["small-3".into()]);
  svc.flush();

  let console_redacted = decode_frames(&console_redact_buf.lock().unwrap());
  let console_nomatch = decode_frames(&console_nomatch_buf.lock().unwrap());
  let file_frames = decode_frames(&std::fs::read(&file_path).expect("read postcard file"));
  let _ = std::fs::remove_dir_all(&dir);

  assert_eq!(console_redacted.len(), 5);
  assert_eq!(console_nomatch.len(), 5);
  assert_eq!(file_frames.len(), 5);

  // Verify payload sizes & ordering across scratch buffer reuse (small -> large -> small -> medium -> small).
  for frames in [&console_redacted, &console_nomatch, &file_frames] {
    assert_eq!(frames[0].args, vec![LogValue::from("small-1")]);
    assert_eq!(frames[1].args, vec![LogValue::from(big.as_str())]);
    assert_eq!(frames[2].args, vec![LogValue::from("small-2")]);
    assert_eq!(frames[3].args, vec![LogValue::from("medium")]);
    assert_eq!(frames[4].args, vec![LogValue::from("small-3")]);
  }

  // Console exporter with `exp.secret` redaction censored only `exp.secret`.
  assert_eq!(console_redacted[1].bindings.get("exp.secret"), Some(&LogValue::from("[EXP]")));
  assert_eq!(console_redacted[1].bindings.get("file.nested.key"), Some(&LogValue::from("f-sec")));
  assert_eq!(console_redacted[3].bindings.get("exp.secret"), Some(&LogValue::from("[EXP]")));

  // No-match console exporter preserved all bindings untouched.
  assert_eq!(console_nomatch[1].bindings.get("exp.secret"), Some(&LogValue::from("c-sec")));
  assert_eq!(console_nomatch[1].bindings.get("file.nested.key"), Some(&LogValue::from("f-sec")));

  // File exporter with `file.**` remove rule dropped `file.nested.key` and preserved `exp.secret`.
  assert!(!file_frames[1].bindings.contains_key("file.nested.key"));
  assert_eq!(file_frames[1].bindings.get("exp.secret"), Some(&LogValue::from("c-sec")));
  assert_eq!(file_frames[1].bindings.get("ok"), Some(&LogValue::from(1u64)));
}

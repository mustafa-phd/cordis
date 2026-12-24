use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

use cordis_logger::{ExporterConfig, LogLevelFilter, LogValue, LoggerLevel, LoggerService, LoggerType, Message, render_pretty};

use crate::common::{RecordingExporter, make_message, rec_exporter, service_clean, service_without_console};

fn block_on<F: Future>(fut: F) -> F::Output {
  let mut fut = Box::pin(fut);
  let mut cx = Context::from_waker(Waker::noop());
  loop {
    if let Poll::Ready(out) = fut.as_mut().poll(&mut cx) {
      return out;
    }
  }
}

#[test]
fn level_parsing_env_precedence_and_hierarchical_filter_resolution() {
  for (raw, expected) in [
    ("OFF", Some(LoggerLevel::Off)),
    ("silent", Some(LoggerLevel::Off)),
    (" SILENT ", Some(LoggerLevel::Off)),
    ("error", Some(LoggerLevel::Error)),
    ("Warn", Some(LoggerLevel::Warn)),
    ("info", Some(LoggerLevel::Info)),
    ("DEBUG", Some(LoggerLevel::Debug)),
    ("trace", Some(LoggerLevel::Trace)),
    ("TRACE", Some(LoggerLevel::Trace)),
    ("bogus", None),
  ] {
    assert_eq!(LoggerLevel::parse(raw), expected, "{raw:?}");
  }
  assert_eq!((LoggerLevel::Trace.as_u8(), LoggerType::Trace.badge()), (4, 'T'));

  for &(input, expected) in &[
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
  ] {
    assert_eq!(LogLevelFilter::parse(input).and_then(|f| f.default_level()), expected, "{input:?}");
  }
  for bad in ["", "=debug", "http=invalid"] {
    assert!(LogLevelFilter::parse_strict(bad).is_err(), "{bad:?}");
  }

  let filter = LogLevelFilter::parse_strict("warn,http=debug,db::pool=error,app:auth=info").unwrap();
  assert_eq!(filter.default_level(), Some(LoggerLevel::Warn.as_u8()));
  assert_eq!(filter.effective_level("http"), Some(3));
  assert_eq!(filter.effective_level("http:req:v1"), Some(3));
  assert_eq!(filter.effective_level("db::pool::conn"), Some(0));
  assert_eq!(filter.effective_level("app:auth:jwt"), Some(2));
  assert_eq!(filter.effective_level("other"), Some(1));

  let silent_filter = LogLevelFilter::parse_strict("silent,http=trace,db::pool=silent").unwrap();
  assert_eq!(silent_filter.effective_level("http:req"), Some(4));
  assert_eq!(silent_filter.effective_level("db::pool::conn"), Some(LoggerLevel::Off.as_u8()));
  assert_eq!(silent_filter.effective_level("other"), Some(LoggerLevel::Off.as_u8()));

  // Trace formatting & postcard round-trip.
  let msg = make_message(9, 5678, "net", LoggerType::Trace, "packet");
  assert_eq!(render_pretty(&msg), "00:00:05.678 [T] net packet");
  assert_eq!(Message::from_postcard(&msg.to_postcard().unwrap()).unwrap(), msg);

  // Env precedence: CORDIS_LOG_LEVEL > LOG_LEVEL > RUST_LOG, invalid falls back to lower var, unset falls back to Info.
  let svc = service_without_console();
  let rec = Arc::new(RecordingExporter::new(ExporterConfig::new()));
  svc.register_exporter(rec.clone());
  svc.refresh_env_log_filter_from(|k| (k == "RUST_LOG").then(|| "error,net=trace".to_owned()));
  svc.logger("net:wire").trace(vec!["rust-log-trace".into()]);
  svc.logger("other").info(vec!["suppressed".into()]);
  let snap = rec.snapshot();
  assert_eq!(snap.len(), 1);
  assert_eq!((snap[0].kind, snap[0].name.as_ref()), (LoggerType::Trace, "net:wire"));

  svc.refresh_env_log_filter_from(|k| match k {
    "LOG_LEVEL" => Some("warn".to_owned()),
    "RUST_LOG" => Some("trace".to_owned()),
    _ => None,
  });
  assert!(svc.logger("app").is_enabled(LoggerLevel::Warn.as_u8()) && !svc.logger("app").is_enabled(LoggerLevel::Info.as_u8()));

  svc.refresh_env_log_filter_from(|k| match k {
    "CORDIS_LOG_LEVEL" => Some("invalid".to_owned()),
    "LOG_LEVEL" => Some("debug".to_owned()),
    "RUST_LOG" => Some("error".to_owned()),
    _ => None,
  });
  assert!(svc.logger("app").is_enabled(LoggerLevel::Debug.as_u8()) && !svc.logger("app").is_enabled(LoggerLevel::Trace.as_u8()));

  svc.refresh_env_log_filter_from(|k| match k {
    "CORDIS_LOG_LEVEL" => Some("silent".to_owned()),
    "LOG_LEVEL" => Some("debug".to_owned()),
    "RUST_LOG" => Some("trace".to_owned()),
    _ => None,
  });
  assert!(!svc.logger("app").is_enabled(LoggerLevel::Error.as_u8()));

  svc.refresh_env_log_filter_from(|_| None);
  assert!(svc.logger("app").is_enabled(LoggerLevel::Info.as_u8()) && !svc.logger("app").is_enabled(LoggerLevel::Debug.as_u8()));
}

#[test]
fn hierarchical_exporter_resolution_is_enabled_and_trace_filtering() {
  let default_only = ExporterConfig::new().with_default_level(LoggerLevel::Warn.as_u8());
  assert_eq!(default_only.effective_level("a:b:c", Some(LoggerLevel::Trace.as_u8())), LoggerLevel::Warn.as_u8());
  assert_eq!(default_only.effective_level("default:sub", None), LoggerLevel::Warn.as_u8());
  let empty_levels = ExporterConfig { levels: Some(HashMap::new()), ..ExporterConfig::default() };
  assert_eq!(empty_levels.effective_level("a:b", Some(LoggerLevel::Debug.as_u8())), LoggerLevel::Debug.as_u8());
  assert_eq!(empty_levels.effective_level("a:b", None), LoggerLevel::Info.as_u8());

  let svc = service_clean();
  let rec = Arc::new(RecordingExporter::new(ExporterConfig::new()));
  svc.register_exporter(rec.clone());
  let app = svc.logger("app");
  assert!(app.is_enabled(LoggerLevel::Error.as_u8()) && app.is_enabled(LoggerLevel::Info.as_u8()));
  assert!(!app.is_enabled(LoggerLevel::Debug.as_u8()) && !app.is_enabled(LoggerLevel::Trace.as_u8()) && !app.is_enabled(LoggerLevel::Off.as_u8()));

  svc.refresh_env_log_filter_from(|k| (k == "CORDIS_LOG_LEVEL").then(|| "app=info,other=debug".to_owned()));
  let hier_f = LogLevelFilter::parse("app=warn,app:http=debug,app:http:health=off,*=error").unwrap();
  let exp_hier = Arc::new(RecordingExporter::new(ExporterConfig::new().with_level_filter(&hier_f)));
  let exp_def = rec_exporter(LoggerLevel::Warn);
  svc.register_exporter(exp_hier.clone());
  svc.register_exporter(exp_def.clone());

  let router = svc.logger("app:http:router");
  router.debug(vec!["http-debug".into()]);
  router.info(vec!["http-info".into()]);
  router.warn(vec!["http-warn".into()]);
  svc.logger("app:http:health:live").error(vec!["health-err".into()]);
  svc.logger("other:sub").debug(vec!["other-debug".into()]);

  let (hr, dr, fr) = (exp_hier.snapshot(), exp_def.snapshot(), rec.snapshot());
  assert_eq!((hr.len(), dr.len(), fr.len()), (3, 2, 4));
  assert!(Arc::ptr_eq(&hr[2], &dr[0]) && Arc::ptr_eq(&hr[2], &fr[1]));
}

#[test]
fn child_bindings_per_event_fields_and_lazy_filter_short_circuit() {
  struct CountingFields(Arc<AtomicUsize>, std::vec::IntoIter<(&'static str, LogValue)>);
  impl Iterator for CountingFields {
    type Item = (&'static str, LogValue);
    fn next(&mut self) -> Option<Self::Item> {
      self.0.fetch_add(1, Ordering::Relaxed);
      self.1.next()
    }
  }

  let svc = service_without_console();
  let trace_rec = Arc::new(RecordingExporter::new(ExporterConfig::new()));
  let trace_id = svc.register_exporter(trace_rec.clone());
  svc.refresh_env_log_filter_from(|k| (k == "CORDIS_LOG_LEVEL").then(|| "trace".to_owned()));
  let root = svc.logger("http");
  let c1 = root.child([("env".to_owned(), LogValue::from("prod")), ("req_id".to_owned(), LogValue::from("base-1")), ("version".to_owned(), LogValue::from("1"))]);
  let c2 = c1.child([("user".to_owned(), LogValue::from("alice")), ("version".to_owned(), LogValue::from("2"))]);

  c1.error_fields(vec!["err".into()], [("code", LogValue::from(500u16)), ("req_id", LogValue::from("override-err"))]);
  c1.warn_fields(vec!["wrn".into()], [("retry", LogValue::from(true))]);
  c1.info_fields(vec!["inf".into()], [("latency_ms", LogValue::from(12.5f64))]);
  c1.debug_fields(vec!["dbg".into()], [("offset", LogValue::from(-3i32))]);
  c1.trace_fields(vec!["trc".into()], [("opt", LogValue::from(None::<&str>))]);
  c1.log_with_fields(LoggerType::Info, LoggerLevel::Info.as_u8(), vec!["custom".into()], [("k".to_owned(), LogValue::from("v"))]);
  c2.info(vec!["child".into()]);
  c1.info(vec!["after".into()]);

  let snap = trace_rec.snapshot();
  assert_eq!(snap.len(), 8);
  assert_eq!((snap[0].kind, snap[0].bindings.get("req_id"), snap[0].bindings.get("code")), (LoggerType::Error, Some(&LogValue::from("override-err")), Some(&LogValue::Uint(500))));
  assert_eq!((snap[1].kind, snap[1].bindings.get("retry"), snap[1].bindings.get("req_id")), (LoggerType::Warn, Some(&LogValue::Bool(true)), Some(&LogValue::from("base-1"))));
  assert_eq!(snap[2].bindings.get("latency_ms"), Some(&LogValue::Float(12.5)));
  assert_eq!(snap[3].bindings.get("offset"), Some(&LogValue::Int(-3)));
  assert_eq!(snap[4].bindings.get("opt"), Some(&LogValue::Null));
  assert_eq!(snap[5].bindings.get("k"), Some(&LogValue::from("v")));
  assert_eq!((snap[6].bindings.get("user"), snap[6].bindings.get("version")), (Some(&LogValue::from("alice")), Some(&LogValue::from("2"))));
  assert_eq!((snap[7].bindings.get("version"), snap[7].bindings.contains_key("code"), snap[7].bindings.contains_key("user")), (Some(&LogValue::from("1")), false, false));

  // Disabled level must NOT iterate fields or populate exporters.
  svc.remove_exporter(trace_id);
  let rec = rec_exporter(LoggerLevel::Error);
  svc.register_exporter(rec.clone());
  let calls = Arc::new(AtomicUsize::new(0));
  c1.debug_fields(vec!["filtered".into()], CountingFields(Arc::clone(&calls), vec![("k", LogValue::Int(1))].into_iter()));
  c1.trace_fields(vec!["filtered".into()], CountingFields(Arc::clone(&calls), vec![("k", LogValue::Int(2))].into_iter()));
  c1.log(LoggerType::Error, LoggerLevel::Off.as_u8(), vec!["off".into()]);
  assert_eq!((calls.load(Ordering::Relaxed), rec.len()), (0, 0));

  c1.error_fields(vec!["passed".into()], CountingFields(Arc::clone(&calls), vec![("k", LogValue::Int(3))].into_iter()));
  assert_eq!(rec.len(), 1);
  assert!(calls.load(Ordering::Relaxed) > 0);
}

#[test]
fn cache_invalidation_arc_sharing_and_name_level_mutation() {
  let svc = service_clean();
  let logger = svc.logger("svc:cache").child([("env".to_owned(), LogValue::from("prod"))]);
  assert!(!logger.is_enabled(LoggerLevel::Error.as_u8()));

  // Generic &str/String child keys and Arc sharing on empty iterators.
  let c_str = logger.child([("region", LogValue::from("us-east"))]);
  let c_empty = c_str.child(std::iter::empty::<(&str, LogValue)>());
  assert!(Arc::ptr_eq(&c_str.bindings, &c_empty.bindings));

  // Exporter add/remove + Arc sharing for name and bindings.
  let trace_rec = rec_exporter(LoggerLevel::Trace);
  let trace_id = svc.register_exporter(trace_rec.clone());
  assert!(logger.is_enabled(LoggerLevel::Trace.as_u8()));
  assert!(!svc.remove_exporter(u64::MAX));
  logger.trace(vec!["t1".into()]);
  logger.trace(vec!["t2".into()]);
  let recs = trace_rec.snapshot();
  assert!(Arc::ptr_eq(&recs[0].name, &recs[1].name));
  assert!(Arc::ptr_eq(recs[0].bindings.parent(), &logger.bindings) && recs[0].bindings.parent_ptr_eq(&recs[1].bindings));

  // Empty bindings share service empty_bindings Arc.
  let base = svc.logger("empty");
  base.info(vec!["e1".into()]);
  base.info(vec!["e2".into()]);
  let recs = trace_rec.snapshot();
  assert!(recs[2].bindings.parent_ptr_eq(&recs[3].bindings));

  // Call-site fields use an overlay on top of the shared parent Arc without cloning the parent map.
  logger.trace_fields(vec!["extra".into()], [("req", LogValue::from("r-1"))]);
  let recs = trace_rec.snapshot();
  assert!(Arc::ptr_eq(recs[4].bindings.parent(), &logger.bindings));
  assert_eq!(recs[4].bindings.overlay(), &[("req".to_owned(), LogValue::from("r-1"))]);
  assert_eq!(recs[4].bindings.get("req"), Some(&LogValue::from("r-1")));

  // Direct Logger.name and Logger.level mutation take effect immediately.
  let exp_a = Arc::new(RecordingExporter::new(ExporterConfig::new().with_level_filter(&LogLevelFilter::parse("app=warn,alt=trace,*=error").unwrap())));
  let exp_b = Arc::new(RecordingExporter::new(ExporterConfig::new()));
  assert!(svc.remove_exporter(trace_id) && !svc.remove_exporter(trace_id));
  let (id_a, id_b) = (svc.register_exporter(exp_a.clone()), svc.register_exporter(exp_b.clone()));
  svc.refresh_env_log_filter_from(|k| (k == "CORDIS_LOG_LEVEL").then(|| "app=debug,alt=error".to_owned()));
  let mut log = svc.logger("app:api:v1");
  log.debug(vec!["app-dbg".into()]);
  assert_eq!((exp_a.len(), exp_b.len()), (0, 1));
  log.name = "alt:worker".to_owned();
  log.trace(vec!["alt-trc".into()]);
  log.error(vec!["alt-err".into()]);
  assert_eq!((exp_a.len(), exp_b.len()), (2, 2));
  assert_eq!(exp_a.snapshot().last().unwrap().name.as_ref(), "alt:worker");

  svc.refresh_env_log_filter_from(|_| None);
  log.name = "other:svc".to_owned();
  log.level = Some(LoggerLevel::Debug.as_u8());
  log.debug(vec!["other-dbg".into()]);
  assert_eq!((exp_a.len(), exp_b.len()), (2, 3));
  assert!(svc.remove_exporter(id_a) && svc.remove_exporter(id_b));
  assert!(!log.is_enabled(LoggerLevel::Error.as_u8()));
  log.level = Some(LoggerLevel::Off.as_u8());
  assert!(!log.is_enabled(LoggerLevel::Error.as_u8()));
}

#[test]
fn runtime_level_filter_updates_dispatch() {
  let svc = service_clean();
  let rec = Arc::new(RecordingExporter::new(ExporterConfig::new()));
  svc.register_exporter(rec.clone());
  assert_eq!(svc.level_filter(), None);

  let f1 = LogLevelFilter::parse_strict("error,http=trace").unwrap();
  svc.set_level_filter(Some(f1.clone()));
  assert_eq!(svc.level_filter(), Some(f1));
  let (app, http) = (svc.logger("app"), svc.logger("http:api"));
  app.warn(vec!["sup".into()]);
  app.error(vec!["ok-err".into()]);
  http.trace(vec!["ok-trc".into()]);
  assert_eq!(rec.len(), 2);

  svc.set_level_filter(None);
  assert!(app.is_enabled(LoggerLevel::Info.as_u8()) && !app.is_enabled(LoggerLevel::Debug.as_u8()));

  // Mutate LogLevelFilter directly and apply via set_level_filter.
  let (db, net) = (svc.logger("db:pool"), svc.logger("net:tls"));
  let mut f = LogLevelFilter::default();
  f.set_default_level(Some(LoggerLevel::Warn.as_u8()));
  f.set_target("db", LoggerLevel::Debug.as_u8());
  svc.set_level_filter(Some(f.clone()));
  assert!(db.is_enabled(LoggerLevel::Debug.as_u8()) && !net.is_enabled(LoggerLevel::Info.as_u8()));
  assert_eq!(f.remove_target("db"), Some(LoggerLevel::Debug.as_u8()));
  f.set_target("net", LoggerLevel::Trace.as_u8());
  svc.set_level_filter(Some(f));
  assert!(!db.is_enabled(LoggerLevel::Info.as_u8()) && net.is_enabled(LoggerLevel::Trace.as_u8()));

  let replacement = LogLevelFilter::parse_strict("off,db:pool=error").unwrap();
  svc.set_level_filter(Some(replacement.clone()));
  assert_eq!(svc.level_filter(), Some(replacement));
  assert!(!net.is_enabled(LoggerLevel::Error.as_u8()) && db.is_enabled(LoggerLevel::Error.as_u8()));
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn concurrent_dispatch_dynamic_registry_and_runtime_reloads_are_consistent() {
  use std::collections::HashSet;
  use std::sync::Barrier;

  let svc = service_clean();
  let persistent = rec_exporter(LoggerLevel::Info);
  let debug_sink = Arc::new(RecordingExporter::new(ExporterConfig::new().with_level_filter(&LogLevelFilter::parse("svc=debug,*=info").unwrap())));
  svc.register_exporter(persistent.clone());
  svc.register_exporter(debug_sink.clone());

  let (workers, per_worker) = (4usize, 250usize);
  let barrier = Arc::new(Barrier::new(workers + 1));
  let mut threads: Vec<_> = (0..workers)
    .map(|tid| {
      let (svc, b) = (svc.clone(), Arc::clone(&barrier));
      std::thread::spawn(move || {
        let log = svc.logger(format!("svc:worker:{tid}")).child([("tid".to_owned(), LogValue::from(tid))]);
        b.wait();
        for i in 0..per_worker {
          log.error(vec![LogValue::from("err"), LogValue::from(tid), LogValue::from(i)]);
          log.info(vec![LogValue::from("inf"), LogValue::from(i)]);
          log.debug(vec![LogValue::from("dbg"), LogValue::from(i)]);
        }
      })
    })
    .collect();

  {
    let (svc, b) = (svc.clone(), Arc::clone(&barrier));
    let f_debug = LogLevelFilter::parse_strict("error,svc=debug").unwrap();
    let f_error = LogLevelFilter::parse_strict("error").unwrap();
    threads.push(std::thread::spawn(move || {
      b.wait();
      for step in 0..80usize {
        let tid = svc.register_exporter(rec_exporter(LoggerLevel::Warn));
        match step % 2 {
          0 => svc.set_level_filter(Some(f_debug.clone())),
          _ => svc.set_level_filter(Some(f_error.clone())),
        }
        svc.flush();
        assert!(svc.remove_exporter(tid));
      }
      svc.set_level_filter(Some(f_debug));
    }));
  }
  for t in threads {
    t.join().unwrap();
  }

  let expected_errors = workers * per_worker;
  let recs = persistent.snapshot();
  assert_eq!(recs.len(), 2 * expected_errors);
  let sns: HashSet<u64> = recs.iter().map(|m| m.sn).collect();
  assert_eq!(sns.len(), recs.len());
  assert_eq!(debug_sink.len(), 3 * expected_errors);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn concurrent_is_enabled_dispatch_and_level_reload_under_contention() {
  use std::sync::Barrier;
  use std::sync::atomic::AtomicBool;

  use cordis_logger::ConsoleExporter;

  use crate::common::SharedBuf;

  let svc = service_clean();
  let rec = rec_exporter(LoggerLevel::Error);
  let (writer, console_buf) = SharedBuf::pair();
  let console = Arc::new(ConsoleExporter::with_writer(ExporterConfig::new(), writer));
  svc.register_exporter(rec.clone());
  svc.register_exporter(console);

  let (writers, per_writer) = (6usize, 300usize);
  let barrier = Arc::new(Barrier::new(writers + 1));
  let done = Arc::new(AtomicBool::new(false));
  let mut writer_handles = Vec::with_capacity(writers);

  for tid in 0..writers {
    let (svc, b) = (svc.clone(), Arc::clone(&barrier));
    writer_handles.push(std::thread::spawn(move || {
      let log = svc.logger(format!("hot:{tid}")).child([("tid".to_owned(), LogValue::from(tid))]);
      b.wait();
      for i in 0..per_writer {
        assert!(!log.is_enabled(LoggerLevel::Off.as_u8()));
        assert!(log.is_enabled(LoggerLevel::Error.as_u8()));
        let _ = log.is_enabled(LoggerLevel::Debug.as_u8());
        log.error(vec![LogValue::from("e"), LogValue::from(i)]);
        if log.is_enabled(LoggerLevel::Info.as_u8()) {
          log.info_fields(vec![LogValue::from("i")], [("seq", LogValue::from(i))]);
        }
        log.debug(vec![LogValue::from("d"), LogValue::from(i)]);
      }
    }));
  }

  let reloader = {
    let (svc, b, done) = (svc.clone(), Arc::clone(&barrier), Arc::clone(&done));
    let f_info = LogLevelFilter::parse_strict("info").unwrap();
    let f_debug = LogLevelFilter::parse_strict("debug").unwrap();
    let f_targeted = LogLevelFilter::parse_strict("error,hot:0=trace,hot:1=info").unwrap();
    std::thread::spawn(move || {
      b.wait();
      let mut step = 0usize;
      while !done.load(Ordering::Acquire) {
        match step % 4 {
          0 => svc.set_level_filter(Some(f_info.clone())),
          1 => svc.set_level_filter(Some(f_debug.clone())),
          2 => svc.set_level_filter(Some(f_targeted.clone())),
          _ => svc.set_level_filter(None),
        }
        step = step.wrapping_add(1);
      }
      svc.set_level_filter(None);
    })
  };

  for h in writer_handles {
    h.join().unwrap();
  }
  done.store(true, Ordering::Release);
  reloader.join().unwrap();

  svc.flush();
  assert_eq!(rec.len(), writers * per_writer);

  let rendered = SharedBuf::read_utf8(&console_buf);
  assert!(!rendered.is_empty());
  for line in rendered.lines() {
    assert!(line.contains("] hot:"), "corrupted console line: {line:?}");
  }
}

#[test]
fn logger_service_implements_cordis_core_service() {
  use cordis_core::{Component, Context, EffectOutput, Inject, Service};

  assert_eq!(<LoggerService as Service>::NAME, "std:logger");
  let root = Context::new();
  let svc = Arc::new(service_clean());
  let rec = rec_exporter(LoggerLevel::Info);
  let _id = svc.register_exporter(rec.clone());
  let _prov = root.provide(Arc::clone(&svc)).unwrap();

  let comp = Component::new(move |ctx: Context| {
    let resolved = ctx.service::<LoggerService>()?;
    let named = ctx.get_named::<LoggerService>("std:logger").unwrap();
    resolved.logger("core:test").info(vec!["via-service".into()]);
    named.logger("core:named").info(vec!["via-named".into()]);
    Ok(EffectOutput::None)
  })
  .with_name("logger-plugin")
  .with_inject(Inject::empty().require::<LoggerService>());

  let fiber = root.use_component(comp).unwrap();
  block_on(root.flush());
  assert_eq!(rec.len(), 2);
  block_on(fiber.dispose()).unwrap();
}

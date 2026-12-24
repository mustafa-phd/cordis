use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

use cordis_logger::{Exporter, ExporterConfig, LogLevelFilter, LogValue, LoggerLevel, LoggerService, LoggerType, Message, render_pretty};

use crate::common::{RecordingExporter, assert_ordered_sn, make_message, rec_exporter, service_clean, service_without_console};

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
  assert_eq!(render_pretty(&msg), "[T] net packet");
  assert_eq!(Message::from_postcard(&msg.to_postcard().unwrap()).unwrap(), msg);

  // Env precedence: CORDIS_LOG_LEVEL > LOG_LEVEL > RUST_LOG, invalid falls back to lower var, unset falls back to Info.
  let svc = service_without_console();
  svc.refresh_env_log_filter_from(|k| (k == "RUST_LOG").then(|| "error,net=trace".to_owned()));
  svc.logger("net:wire").trace(vec!["rust-log-trace".into()]);
  svc.logger("other").info(vec!["suppressed".into()]);
  let snap = svc.buffer_snapshot();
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
  let before_sn = svc.sequence_number();
  assert!(app.is_enabled(LoggerLevel::Error.as_u8()) && app.is_enabled(LoggerLevel::Info.as_u8()));
  assert!(!app.is_enabled(LoggerLevel::Debug.as_u8()) && !app.is_enabled(LoggerLevel::Trace.as_u8()) && !app.is_enabled(LoggerLevel::Off.as_u8()));
  assert_eq!(svc.sequence_number(), before_sn);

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

  let snap = svc.buffer_snapshot();
  assert_eq!(snap.len(), 8);
  assert_eq!((snap[0].kind, snap[0].bindings.get("req_id"), snap[0].bindings.get("code")), (LoggerType::Error, Some(&LogValue::from("override-err")), Some(&LogValue::Uint(500))));
  assert_eq!((snap[1].kind, snap[1].bindings.get("retry"), snap[1].bindings.get("req_id")), (LoggerType::Warn, Some(&LogValue::Bool(true)), Some(&LogValue::from("base-1"))));
  assert_eq!(snap[2].bindings.get("latency_ms"), Some(&LogValue::Float(12.5)));
  assert_eq!(snap[3].bindings.get("offset"), Some(&LogValue::Int(-3)));
  assert_eq!(snap[4].bindings.get("opt"), Some(&LogValue::Null));
  assert_eq!(snap[5].bindings.get("k"), Some(&LogValue::from("v")));
  assert_eq!((snap[6].bindings.get("user"), snap[6].bindings.get("version")), (Some(&LogValue::from("alice")), Some(&LogValue::from("2"))));
  assert_eq!((snap[7].bindings.get("version"), snap[7].bindings.contains_key("code"), snap[7].bindings.contains_key("user")), (Some(&LogValue::from("1")), false, false));

  // Disabled level must NOT iterate fields, advance sn, or populate buffer/exporters.
  svc.set_buffer_size(0);
  let rec = rec_exporter(LoggerLevel::Error);
  svc.register_exporter(rec.clone());
  let calls = Arc::new(AtomicUsize::new(0));
  let before_sn = svc.sequence_number();
  c1.debug_fields(vec!["filtered".into()], CountingFields(Arc::clone(&calls), vec![("k", LogValue::Int(1))].into_iter()));
  c1.trace_fields(vec!["filtered".into()], CountingFields(Arc::clone(&calls), vec![("k", LogValue::Int(2))].into_iter()));
  c1.log(LoggerType::Error, LoggerLevel::Off.as_u8(), vec!["off".into()]);
  assert_eq!((svc.sequence_number(), calls.load(Ordering::Relaxed), rec.len()), (before_sn, 0, 0));

  c1.error_fields(vec!["passed".into()], CountingFields(Arc::clone(&calls), vec![("k", LogValue::Int(3))].into_iter()));
  assert_eq!((svc.sequence_number(), rec.len()), (before_sn + 1, 1));
  assert!(calls.load(Ordering::Relaxed) > 0);
}

#[test]
fn cache_invalidation_arc_sharing_and_name_level_mutation() {
  let svc = service_clean();
  let logger = svc.logger("svc:cache").child([("env".to_owned(), LogValue::from("prod"))]);
  assert!(logger.is_enabled(LoggerLevel::Info.as_u8()) && !logger.is_enabled(LoggerLevel::Debug.as_u8()));

  // set_buffer_size >0 -> 0 -> >0 invalidates level.
  svc.set_buffer_size(0);
  assert!(!logger.is_enabled(LoggerLevel::Error.as_u8()));
  let sn0 = svc.sequence_number();
  logger.error(vec!["suppressed".into()]);
  assert_eq!(svc.sequence_number(), sn0);
  svc.set_buffer_size(16);
  assert!(logger.is_enabled(LoggerLevel::Info.as_u8()));

  // Exporter add/remove + Arc sharing for name and bindings.
  let trace_rec = rec_exporter(LoggerLevel::Trace);
  let trace_id = svc.register_exporter(trace_rec.clone());
  assert!(!svc.remove_exporter(u64::MAX));
  logger.trace(vec!["t1".into()]);
  logger.trace(vec!["t2".into()]);
  let recs = trace_rec.snapshot();
  assert!(Arc::ptr_eq(&recs[0].name, &recs[1].name));
  assert!(Arc::ptr_eq(&recs[0].bindings, &logger.bindings) && Arc::ptr_eq(&recs[0].bindings, &recs[1].bindings));

  // Empty bindings share service empty_bindings Arc.
  let base = svc.logger("empty");
  base.info(vec!["e1".into()]);
  base.info(vec!["e2".into()]);
  let recs = trace_rec.snapshot();
  assert!(Arc::ptr_eq(&recs[2].bindings, &recs[3].bindings));

  logger.trace_fields(vec!["extra".into()], [("req", LogValue::from("r-1"))]);
  let recs = trace_rec.snapshot();
  assert!(!Arc::ptr_eq(&recs[4].bindings, &logger.bindings) && recs[4].bindings.get("req") == Some(&LogValue::from("r-1")));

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
  log.level = Some(LoggerLevel::Off.as_u8());
  assert!(!log.is_enabled(LoggerLevel::Error.as_u8()));
}

#[test]
fn ring_buffer_bounds_resizing_and_lazy_sn() {
  let svc = LoggerService::default();
  assert!(svc.has_external_exporter());
  if let Some(cid) = svc.console_exporter_id() {
    assert!(svc.remove_exporter(cid));
  }
  assert!(!svc.has_external_exporter());

  let log = svc.logger("ring");
  for cap in [1usize, 3, 7, 8, 9, 20] {
    svc.set_buffer_size(0);
    assert!(svc.buffer_snapshot().is_empty());
    svc.set_buffer_size(cap);
    let total = cap + 15;
    for i in 0..total {
      log.info(vec![LogValue::Uint(i as u64)]);
    }
    let snap = svc.buffer_snapshot();
    assert_eq!(snap.len(), cap);
    assert_ordered_sn(&snap);
    assert_eq!(snap[0].args, vec![LogValue::Uint((total - cap) as u64)]);
    assert_eq!(snap[cap - 1].args, vec![LogValue::Uint((total - 1) as u64)]);
  }

  // Shrink & grow across boundaries preserve newest messages in exact sn order.
  svc.set_buffer_size(0);
  svc.set_buffer_size(10);
  let base_sn = svc.sequence_number();
  for i in 1..=12u64 {
    log.info(vec![LogValue::Uint(i)]);
  }
  svc.set_buffer_size(4);
  assert_eq!(svc.buffer_snapshot().iter().map(|m| m.sn - base_sn).collect::<Vec<_>>(), (9..=12).collect::<Vec<_>>());
  svc.set_buffer_size(12);
  for i in 13..=24u64 {
    log.info(vec![LogValue::Uint(i)]);
  }
  svc.set_buffer_size(5);
  assert_eq!(svc.buffer_snapshot().iter().map(|m| m.sn - base_sn).collect::<Vec<_>>(), (20..=24).collect::<Vec<_>>());

  // Zero buffer + Error-only exporter: suppressed levels must not advance sn.
  svc.set_buffer_size(0);
  let rec = rec_exporter(LoggerLevel::Error);
  svc.register_exporter(rec.clone());
  let before = svc.sequence_number();
  log.debug(vec!["sup-dbg".into()]);
  log.info(vec!["sup-inf".into()]);
  log.error(vec!["ok-err".into()]);
  assert_eq!(rec.snapshot()[0].sn, before + 1);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn ring_buffer_out_of_order_eviction_and_concurrent_wrap_around() {
  use std::sync::Barrier;

  use crate::common::GatingExporter;

  let run_case = |cap: usize, pre: std::ops::Range<u64>, gate_msg: &'static str, post: std::ops::RangeInclusive<u64>| -> Vec<u64> {
    let svc = service_clean();
    svc.set_buffer_size(cap);
    let (exp, entered_rx, release_tx) = GatingExporter::new(gate_msg, false);
    svc.register_exporter(exp);
    let log = svc.logger("ring");
    for i in pre {
      log.info(vec![format!("init-{i}").into()]);
    }
    let svc_t = svc.clone();
    let h = std::thread::spawn(move || svc_t.logger("ring").info(vec![gate_msg.into()]));
    entered_rx.recv().unwrap();
    for i in post {
      log.info(vec![format!("fast-{i}").into()]);
    }
    release_tx.send(()).unwrap();
    h.join().unwrap();
    svc.buffer_snapshot().into_iter().map(|m| m.sn).collect()
  };

  assert_eq!(run_case(8, 0..0, "slow-low", 2..=9), (2..=9).collect::<Vec<_>>());
  assert_eq!(run_case(16, 0..0, "slow-low", 2..=9), (1..=9).collect::<Vec<_>>());
  assert_eq!(run_case(16, 1..9, "slow-mid", 10..=17), (2..=17).collect::<Vec<_>>());

  for cap in [16usize, 25usize] {
    let svc = service_without_console();
    svc.set_buffer_size(cap);
    let (threads, per_thread) = (8usize, 500usize);
    let total = (threads * per_thread) as u64;
    let barrier = Arc::new(Barrier::new(threads));
    let handles: Vec<_> = (0..threads)
      .map(|t| {
        let (svc, b) = (svc.clone(), Arc::clone(&barrier));
        std::thread::spawn(move || {
          let log = svc.logger(format!("wrap:t{t}"));
          b.wait();
          for i in 0..per_thread {
            log.info(vec![LogValue::Uint((t * per_thread + i) as u64)]);
          }
        })
      })
      .collect();
    for h in handles {
      h.join().unwrap();
    }
    assert_eq!(svc.sequence_number(), total);
    let snap = svc.buffer_snapshot();
    assert_eq!(snap.len(), cap);
    assert_ordered_sn(&snap);
    assert_eq!((snap.first().map(|m| m.sn), snap.last().map(|m| m.sn)), (Some(total - cap as u64 + 1), Some(total)));
  }
}

#[test]
fn runtime_level_filter_and_exporter_config_preserves_suppression() {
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

  // update_exporter_config preserves failure suppression counters.
  let svc2 = service_clean();
  let obs = rec_exporter(LoggerLevel::Debug);
  let flaky = Arc::new(RecordingExporter::new(ExporterConfig::new().with_level_filter(&LogLevelFilter::parse_strict("warn,http=debug").unwrap())));
  svc2.register_exporter(obs.clone());
  let flaky_id = svc2.register_exporter(flaky.clone());
  assert!(!svc2.update_exporter_config(u64::MAX, |c| c.levels = None));

  flaky.fail.store(true, Ordering::Release);
  svc2.logger("http:req").debug(vec!["f1".into()]);
  svc2.logger("http:req").debug(vec!["f2".into()]);
  assert_eq!(obs.error_report_count(), 1);
  let worker_filter = LogLevelFilter::parse_strict("error,worker=trace").unwrap();
  assert!(svc2.update_exporter_config(flaky_id, |c| c.set_level_filter(&worker_filter)));
  svc2.logger("worker").trace(vec!["f3".into()]);
  assert_eq!(obs.error_report_count(), 1, "active suppression must survive exporter reload");

  flaky.fail.store(false, Ordering::Release);
  svc2.logger("http:req").debug(vec!["filtered".into()]);
  assert!(flaky.is_empty());
  svc2.logger("worker").trace(vec!["ok-1".into()]);
  svc2.logger("http:req").error(vec!["ok-2".into()]);
  assert_eq!(flaky.len(), 2);

  flaky.fail.store(true, Ordering::Release);
  svc2.logger("worker").trace(vec!["f4".into()]);
  assert_eq!(obs.error_report_count(), 2);

  flaky.fail.store(false, Ordering::Release);
  assert!(svc2.update_exporter_config(flaky_id, |c| c.levels = None));
  svc2.set_level_filter(Some(LogLevelFilter::parse_strict("debug").unwrap()));
  svc2.logger("http:req").debug_fields(vec!["after-clear".into()], [("k", LogValue::from("v"))]);
  assert_eq!(flaky.snapshot()[2].bindings.get("k"), Some(&LogValue::from("v")));
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn concurrent_dispatch_dynamic_registry_and_runtime_reloads_are_consistent() {
  use std::collections::HashSet;
  use std::sync::Barrier;

  let svc = service_clean();
  let persistent = rec_exporter(LoggerLevel::Info);
  let debug_sink = Arc::new(RecordingExporter::new(ExporterConfig::new().with_level_filter(&LogLevelFilter::parse("svc=debug,*=info").unwrap())));
  let explicit_sink = rec_exporter(LoggerLevel::Info);
  svc.register_exporter(persistent.clone());
  svc.register_exporter(debug_sink.clone());
  let explicit_id = svc.register_exporter(explicit_sink.clone());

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
    let f_trace = LogLevelFilter::parse_strict("svc=trace,*=error").unwrap();
    threads.push(std::thread::spawn(move || {
      b.wait();
      for step in 0..80usize {
        let tid = svc.register_exporter(rec_exporter(LoggerLevel::Warn));
        match step % 3 {
          0 => svc.set_level_filter(Some(f_debug.clone())),
          1 => svc.set_level_filter(Some(f_error.clone())),
          _ => assert!(svc.update_exporter_config(explicit_id, |c| c.set_level_filter(if step % 2 == 0 { &f_trace } else { &f_error }))),
        }
        svc.set_buffer_size(if step % 4 == 0 { 0 } else { 128 });
        svc.flush();
        assert!(svc.remove_exporter(tid));
      }
      svc.set_level_filter(Some(f_debug));
      assert!(svc.update_exporter_config(explicit_id, |c| c.set_level_filter(&f_error)));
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

  let post = svc.logger("svc:post");
  let (before_exp, before_dbg) = (explicit_sink.len(), debug_sink.len());
  post.debug(vec!["post-dbg".into()]);
  assert_eq!((explicit_sink.len(), debug_sink.len()), (before_exp, before_dbg + 1));
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn concurrent_is_enabled_dispatch_replay_and_level_reload_under_contention() {
  use std::sync::Barrier;
  use std::sync::atomic::AtomicBool;

  use cordis_logger::ConsoleExporter;

  use crate::common::SharedBuf;

  let svc = service_clean();
  svc.set_buffer_size(64);
  let rec = rec_exporter(LoggerLevel::Error);
  let (writer, console_buf) = SharedBuf::pair();
  let console = Arc::new(ConsoleExporter::with_writer(ExporterConfig::new(), writer));
  svc.register_exporter(rec.clone());
  let console_id = svc.register_exporter(console);

  let (writers, per_writer, replayers) = (6usize, 300usize, 2usize);
  let barrier = Arc::new(Barrier::new(writers + replayers + 1));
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

  let mut aux_handles = Vec::with_capacity(replayers + 1);
  for _ in 0..replayers {
    let (svc, b, done) = (svc.clone(), Arc::clone(&barrier), Arc::clone(&done));
    aux_handles.push(std::thread::spawn(move || {
      b.wait();
      while !done.load(Ordering::Acquire) {
        let snap = svc.buffer_snapshot();
        assert_ordered_sn(&snap);
        for m in &snap {
          assert!(m.name.starts_with("hot:"), "corrupted logger name in replay: {:?}", m.name);
          assert!(!m.args.is_empty(), "corrupted empty args in replay");
        }
      }
    }));
  }

  {
    let (svc, b, done) = (svc.clone(), Arc::clone(&barrier), Arc::clone(&done));
    let f_info = LogLevelFilter::parse_strict("info").unwrap();
    let f_debug = LogLevelFilter::parse_strict("debug").unwrap();
    let f_targeted = LogLevelFilter::parse_strict("error,hot:0=trace,hot:1=info").unwrap();
    aux_handles.push(std::thread::spawn(move || {
      b.wait();
      let mut step = 0usize;
      while !done.load(Ordering::Acquire) {
        match step % 4 {
          0 => svc.set_level_filter(Some(f_info.clone())),
          1 => svc.set_level_filter(Some(f_debug.clone())),
          2 => svc.set_level_filter(Some(f_targeted.clone())),
          _ => svc.set_level_filter(None),
        }
        svc.set_buffer_size(match step % 4 {
          0 => 0,
          1 => 16,
          2 => 64,
          _ => 128,
        });
        assert!(svc.update_exporter_config(console_id, |c| {
          if step.is_multiple_of(2) {
            c.levels = None;
          } else {
            c.set_level_filter(&f_info);
          }
        }));
        step = step.wrapping_add(1);
      }
      svc.set_buffer_size(64);
      svc.set_level_filter(None);
    }));
  }

  for h in writer_handles {
    h.join().unwrap();
  }
  done.store(true, Ordering::Release);
  for h in aux_handles {
    h.join().unwrap();
  }

  svc.flush();
  assert_eq!(rec.len(), writers * per_writer);
  let snap = svc.buffer_snapshot();
  assert!(snap.len() <= 64);
  assert_ordered_sn(&snap);

  let rendered = SharedBuf::read_utf8(&console_buf);
  assert!(!rendered.is_empty());
  for line in rendered.lines() {
    assert!(line.starts_with('[') && line.contains(" hot:"), "corrupted console line: {line:?}");
  }
}

#[test]
fn disabled_ring_buffer_off_short_circuit_and_snapshot_isolation() {
  // Ring buffer disabled with no exporters: is_enabled is false, seq does not advance, snapshot empty.
  let svc = service_clean();
  svc.set_buffer_size(0);
  let log = svc.logger("fast:path");
  assert!(!log.is_enabled(LoggerLevel::Error.as_u8()));
  assert!(!log.is_enabled(LoggerLevel::Off.as_u8()));
  let sn0 = svc.sequence_number();
  log.error(vec!["dropped".into()]);
  log.log(LoggerType::Error, LoggerLevel::Off.as_u8(), vec!["off".into()]);
  assert_eq!(svc.sequence_number(), sn0);
  assert!(svc.buffer_snapshot().is_empty());

  // Ring buffer disabled with an active exporter: exporter receives messages while ring buffer stays empty.
  let rec = rec_exporter(LoggerLevel::Info);
  let rec_id = svc.register_exporter(rec.clone());
  assert!(log.is_enabled(LoggerLevel::Info.as_u8()));
  assert!(!log.is_enabled(LoggerLevel::Debug.as_u8()));
  log.debug(vec!["filtered-dbg".into()]);
  assert_eq!(svc.sequence_number(), sn0);
  log.info(vec!["delivered".into()]);
  assert_eq!(svc.sequence_number(), sn0 + 1);
  assert_eq!(rec.len(), 1);
  assert!(svc.buffer_snapshot().is_empty());

  // Removing the last exporter with ring buffer disabled immediately disables logging again.
  assert!(svc.remove_exporter(rec_id));
  assert!(!log.is_enabled(LoggerLevel::Error.as_u8()));
  log.error(vec!["after-remove".into()]);
  assert_eq!(svc.sequence_number(), sn0 + 1);
  assert!(svc.buffer_snapshot().is_empty());

  // Re-enabling ring buffer restores buffering without any registered exporter.
  svc.set_buffer_size(4);
  assert!(log.is_enabled(LoggerLevel::Info.as_u8()));
  log.info(vec!["buffered-again".into()]);
  let snap = svc.buffer_snapshot();
  assert_eq!(snap.len(), 1);
  assert_eq!(snap[0].args[0].as_str(), Some("buffered-again"));
}

#[test]
fn logger_service_implements_cordis_core_service_and_scoped_exporter_disposal() {
  use cordis_core::{Component, Context, EffectOutput, Inject, Service};

  struct FlushTracker(RecordingExporter, AtomicUsize);
  impl FlushTracker {
    fn new() -> Self {
      Self(RecordingExporter::new(ExporterConfig::new().with_default_level(LoggerLevel::Info.as_u8())), AtomicUsize::new(0))
    }
    fn flushes(&self) -> usize {
      self.1.load(Ordering::Acquire)
    }
  }
  impl Exporter for FlushTracker {
    fn config(&self) -> ExporterConfig {
      self.0.config()
    }
    fn export(&self, msg: &Message) -> Result<(), String> {
      self.0.export(msg)
    }
    fn export_shared(&self, msg: &Arc<Message>) -> Result<(), String> {
      self.0.export_shared(msg)
    }
    fn flush(&self) {
      self.1.fetch_add(1, Ordering::AcqRel);
    }
  }

  assert_eq!(<LoggerService as Service>::NAME, "std:logger");
  let root = Context::new();
  let svc = Arc::new(service_clean());
  let _prov = root.provide(Arc::clone(&svc)).unwrap();

  let (fiber_exp, explicit_exp) = (Arc::new(FlushTracker::new()), Arc::new(FlushTracker::new()));
  let (disp_slot, ctx_slot) = (Arc::new(std::sync::Mutex::new(None)), Arc::new(std::sync::Mutex::new(None)));
  let (fe, ee, ds, cs) = (Arc::clone(&fiber_exp), Arc::clone(&explicit_exp), Arc::clone(&disp_slot), Arc::clone(&ctx_slot));

  let comp = Component::new(move |ctx: Context| {
    let resolved = ctx.service::<LoggerService>()?;
    let named = ctx.get_named::<LoggerService>("std:logger").unwrap();
    assert_eq!(resolved.sequence_number(), named.sequence_number());
    let _fiber_bound = resolved.register_exporter_scoped(&ctx, Arc::clone(&fe) as _)?;
    *ds.lock().unwrap() = Some(resolved.register_exporter_scoped(&ctx, Arc::clone(&ee) as _)?);
    *cs.lock().unwrap() = Some(ctx);
    Ok(EffectOutput::None)
  })
  .with_name("logger-plugin")
  .with_inject(Inject::empty().require::<LoggerService>());

  let fiber = root.use_component(comp).unwrap();
  block_on(root.flush());
  let log = svc.logger("core:test");
  log.info(vec!["active".into()]);
  assert_eq!((fiber_exp.0.len(), explicit_exp.0.len(), fiber_exp.flushes(), explicit_exp.flushes()), (1, 1, 0, 0));

  disp_slot.lock().unwrap().take().unwrap().dispose_sync().unwrap();
  log.info(vec!["after-explicit".into()]);
  assert_eq!((explicit_exp.flushes(), explicit_exp.0.len(), fiber_exp.flushes(), fiber_exp.0.len()), (1, 1, 0, 2));

  block_on(fiber.dispose()).unwrap();
  log.info(vec!["after-fiber".into()]);
  assert_eq!((fiber_exp.flushes(), explicit_exp.flushes(), fiber_exp.0.len()), (1, 1, 2));
  assert!(!svc.has_external_exporter());

  let stale_ctx = ctx_slot.lock().unwrap().take().unwrap();
  let late = Arc::new(FlushTracker::new());
  assert!(svc.register_exporter_scoped(&stale_ctx, Arc::clone(&late) as _).is_err());
  assert!(!svc.has_external_exporter() && late.flushes() == 0);
}

#[test]
fn lazy_log_macros_short_circuit_and_emit_structured_fields() {
  use cordis_logger::{log_debug, log_error, log_event, log_info, log_trace, log_warn};

  let svc = service_clean();
  let rec = rec_exporter(LoggerLevel::Info);
  svc.register_exporter(rec.clone());
  let logger = svc.logger("macro:svc");

  let evals = AtomicUsize::new(0);
  let bump = |v: u64| -> u64 {
    evals.fetch_add(1, Ordering::Relaxed);
    v
  };
  let bump_str = |s: &'static str| -> &'static str {
    evals.fetch_add(1, Ordering::Relaxed);
    s
  };

  // Disabled levels must short-circuit BEFORE evaluating format args or structured field expressions.
  let sn0 = svc.sequence_number();
  log_debug!(logger, "never {}", bump(1));
  log_debug!(&logger, user = %bump_str("alice"), count = bump(2), dbg = ?bump(3); "never {}", bump(4));
  log_trace!(logger, "http.path" = bump_str("/health"), ok = { evals.fetch_add(1, Ordering::Relaxed); true }; "trace {}", bump(5));
  log_event!(logger, Trace, k = bump(6));
  assert_eq!((evals.load(Ordering::Relaxed), svc.sequence_number(), rec.len()), (0, sn0, 0));

  // Completely disabled service (buffer=0, no exporters) skips even Error/Warn/Info.
  let off_svc = service_clean();
  off_svc.set_buffer_size(0);
  let off_log = off_svc.logger("macro:off");
  log_error!(off_log, code = bump(500); "err {}", bump(1));
  log_warn!(off_log, "warn {}", bump(2));
  log_info!(off_log, k = %bump_str("v"); "info {}", bump(3));
  assert_eq!((evals.load(Ordering::Relaxed), off_svc.sequence_number()), (0, 0));

  // Enabled levels evaluate expressions and record typed/formatted structured fields.
  let trace_rec = rec_exporter(LoggerLevel::Trace);
  svc.register_exporter(trace_rec.clone());
  let user = "bob";
  log_error!(logger, code = 500u16, user = %user; "failed {}", bump(10));
  log_warn!(&logger, "http.method" = "POST", retry = true, detail = ?vec![1, 2]; "retrying");
  log_info!(logger, "plain info {}", bump(20));
  log_debug!(logger, offset = -3i32, opt = None::<&str>,);
  log_trace!(logger, "plain literal");
  log_event!(logger, Info, via = "event",; "custom {}", 7);

  assert_eq!(evals.load(Ordering::Relaxed), 2);
  let msgs = trace_rec.snapshot();
  assert_eq!(msgs.len(), 6);
  assert_eq!(
    (msgs[0].kind, msgs[0].args[0].as_str(), msgs[0].bindings.get("code"), msgs[0].bindings.get("user")),
    (LoggerType::Error, Some("failed 10"), Some(&LogValue::Uint(500)), Some(&LogValue::from("bob")))
  );
  assert_eq!(
    (msgs[1].kind, msgs[1].args[0].as_str(), msgs[1].bindings.get("http.method"), msgs[1].bindings.get("retry"), msgs[1].bindings.get("detail")),
    (LoggerType::Warn, Some("retrying"), Some(&LogValue::from("POST")), Some(&LogValue::Bool(true)), Some(&LogValue::from("[1, 2]")))
  );
  assert_eq!((msgs[2].kind, msgs[2].args[0].as_str()), (LoggerType::Info, Some("plain info 20")));
  assert_eq!((msgs[3].kind, msgs[3].args.is_empty(), msgs[3].bindings.get("offset"), msgs[3].bindings.get("opt")), (LoggerType::Debug, true, Some(&LogValue::Int(-3)), Some(&LogValue::Null)));
  assert_eq!((msgs[4].kind, msgs[4].args[0].as_str()), (LoggerType::Trace, Some("plain literal")));
  assert_eq!((msgs[5].kind, msgs[5].args[0].as_str(), msgs[5].bindings.get("via")), (LoggerType::Info, Some("custom 7"), Some(&LogValue::from("event"))));
}

#[test]
fn shorthand_log_macro_fields_and_generic_child_keys() {
  use cordis_logger::{log_debug, log_error, log_event, log_info, log_trace, log_warn};
  use std::fmt;

  struct TrackedFmt<'a>(&'a AtomicUsize, &'static str);
  impl fmt::Display for TrackedFmt<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      self.0.fetch_add(1, Ordering::Relaxed);
      f.write_str(self.1)
    }
  }
  impl fmt::Debug for TrackedFmt<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      self.0.fetch_add(1, Ordering::Relaxed);
      write!(f, "Tracked({})", self.1)
    }
  }

  let svc = service_clean();
  let rec = rec_exporter(LoggerLevel::Info);
  svc.register_exporter(rec.clone());

  // Logger::child accepts both &str and String keys, and preserves Arc sharing on empty iterators.
  let root = svc.logger("shorthand:svc");
  let c_str = root.child([("env", LogValue::from("prod")), ("region", LogValue::from("us-east"))]);
  let c_owned = c_str.child([("req_id".to_owned(), LogValue::from("r-42")), ("region".to_owned(), LogValue::from("eu-west"))]);
  let c_empty = c_owned.child(std::iter::empty::<(&str, LogValue)>());
  assert!(Arc::ptr_eq(&c_owned.bindings, &c_empty.bindings));

  let fmt_calls = AtomicUsize::new(0);
  let evals = AtomicUsize::new(0);
  let bump = |v: u64| -> u64 {
    evals.fetch_add(1, Ordering::Relaxed);
    v
  };

  let user_id = 42u64;
  let err = TrackedFmt(&fmt_calls, "timeout");
  let req = TrackedFmt(&fmt_calls, "GET /items");

  // Disabled levels must short-circuit BEFORE formatting %ident/?ident or evaluating args.
  let sn0 = svc.sequence_number();
  log_debug!(c_owned, user_id);
  log_debug!(c_owned, user_id,);
  log_debug!(c_owned, %err, ?req, user_id; "never {}", bump(1));
  log_trace!(c_owned, ?req, %err, extra = bump(2); "never {}", bump(3));
  log_event!(c_owned, Debug, user_id; "never {}", bump(4));
  log_debug!(c_owned, concat!("skip ", "{}"), bump(5));
  assert_eq!((fmt_calls.load(Ordering::Relaxed), evals.load(Ordering::Relaxed), svc.sequence_number(), rec.len()), (0, 0, sn0, 0));

  // Enabled levels capture bare ident, %ident, ?ident, mixed explicit+shorthand, trailing commas, and concat! format strings.
  let trace_rec = rec_exporter(LoggerLevel::Trace);
  svc.register_exporter(trace_rec.clone());

  log_info!(c_owned, user_id);
  log_warn!(c_owned, %err);
  log_error!(c_owned, ?req,);
  log_debug!(c_owned, user_id, %err, ?req, code = 503u16, "http.method" = "POST",; "mixed {}", bump(7));
  log_trace!(c_owned, code = 200u16, user_id, %err, ?req; "explicit first");
  log_event!(c_owned, Info, %err, user_id,);
  log_info!(c_owned, user_id; "bare with msg");
  log_info!(c_owned, concat!("a", "{}"), bump(9));
  log_info!(c_owned, concat!("plain", " literal"));

  assert_eq!((fmt_calls.load(Ordering::Relaxed), evals.load(Ordering::Relaxed)), (7, 2));
  let msgs = trace_rec.snapshot();
  assert_eq!(msgs.len(), 9);

  // Child bindings (&str + String override) are present on emitted events.
  assert_eq!(
    (msgs[0].kind, msgs[0].args.is_empty(), msgs[0].bindings.get("env"), msgs[0].bindings.get("region"), msgs[0].bindings.get("req_id"), msgs[0].bindings.get("user_id")),
    (LoggerType::Info, true, Some(&LogValue::from("prod")), Some(&LogValue::from("eu-west")), Some(&LogValue::from("r-42")), Some(&LogValue::Uint(42)))
  );
  assert_eq!((msgs[1].kind, msgs[1].args.is_empty(), msgs[1].bindings.get("err")), (LoggerType::Warn, true, Some(&LogValue::from("timeout"))));
  assert_eq!((msgs[2].kind, msgs[2].args.is_empty(), msgs[2].bindings.get("req")), (LoggerType::Error, true, Some(&LogValue::from("Tracked(GET /items)"))));
  assert_eq!(
    (
      msgs[3].kind,
      msgs[3].args[0].as_str(),
      msgs[3].bindings.get("user_id"),
      msgs[3].bindings.get("err"),
      msgs[3].bindings.get("req"),
      msgs[3].bindings.get("code"),
      msgs[3].bindings.get("http.method")
    ),
    (
      LoggerType::Debug,
      Some("mixed 7"),
      Some(&LogValue::Uint(42)),
      Some(&LogValue::from("timeout")),
      Some(&LogValue::from("Tracked(GET /items)")),
      Some(&LogValue::Uint(503)),
      Some(&LogValue::from("POST"))
    )
  );
  assert_eq!(
    (msgs[4].kind, msgs[4].args[0].as_str(), msgs[4].bindings.get("code"), msgs[4].bindings.get("user_id"), msgs[4].bindings.get("err"), msgs[4].bindings.get("req")),
    (LoggerType::Trace, Some("explicit first"), Some(&LogValue::Uint(200)), Some(&LogValue::Uint(42)), Some(&LogValue::from("timeout")), Some(&LogValue::from("Tracked(GET /items)")))
  );
  assert_eq!(
    (msgs[5].kind, msgs[5].args.is_empty(), msgs[5].bindings.get("err"), msgs[5].bindings.get("user_id")),
    (LoggerType::Info, true, Some(&LogValue::from("timeout")), Some(&LogValue::Uint(42)))
  );
  assert_eq!((msgs[6].kind, msgs[6].args[0].as_str(), msgs[6].bindings.get("user_id")), (LoggerType::Info, Some("bare with msg"), Some(&LogValue::Uint(42))));
  assert_eq!((msgs[7].kind, msgs[7].args[0].as_str()), (LoggerType::Info, Some("a9")));
  assert_eq!((msgs[8].kind, msgs[8].args[0].as_str()), (LoggerType::Info, Some("plain literal")));
}

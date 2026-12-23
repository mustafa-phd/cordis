use std::sync::Arc;
use std::sync::atomic::Ordering;

use cordis_logger::{Exporter, ExporterConfig, LogLevelFilter, LogValue, LoggerLevel, RedactConfig, ReloadError, ReloadHandle};

use crate::common::{RecordingExporter, service_clean};

#[test]
fn set_level_filter_and_level_filter_apply_immediately() {
  let svc = service_clean();
  let rec = Arc::new(RecordingExporter::new(ExporterConfig::new()));
  svc.register_exporter(Arc::clone(&rec) as Arc<dyn Exporter>);

  assert_eq!(svc.level_filter(), None);

  let app = svc.logger("app");
  let http = svc.logger("http:api");
  assert!(app.is_enabled(LoggerLevel::Info.as_u8()));
  assert!(!app.is_enabled(LoggerLevel::Debug.as_u8()));
  assert!(!http.is_enabled(LoggerLevel::Trace.as_u8()));

  // Replace global filter at runtime without mutating environment variables.
  let f1 = LogLevelFilter::parse_strict("error,http=trace").expect("valid filter");
  svc.set_level_filter(Some(f1.clone()));
  assert_eq!(svc.level_filter(), Some(f1));

  assert!(app.is_enabled(LoggerLevel::Error.as_u8()));
  assert!(!app.is_enabled(LoggerLevel::Warn.as_u8()));
  assert!(http.is_enabled(LoggerLevel::Trace.as_u8()));

  app.warn(vec!["suppressed-warn".into()]);
  app.error(vec!["accepted-error".into()]);
  http.trace(vec!["accepted-trace".into()]);
  let recs = rec.snapshot();
  assert_eq!(recs.len(), 2);
  assert_eq!(recs[0].args, vec![LogValue::from("accepted-error")]);
  assert_eq!(recs[1].args, vec![LogValue::from("accepted-trace")]);

  // Clear global filter -> falls back to default Info.
  svc.set_level_filter(None);
  assert_eq!(svc.level_filter(), None);
  assert!(app.is_enabled(LoggerLevel::Info.as_u8()));
  assert!(!app.is_enabled(LoggerLevel::Debug.as_u8()));
  assert!(!http.is_enabled(LoggerLevel::Debug.as_u8()));

  http.debug(vec!["suppressed-after-clear".into()]);
  app.info(vec!["accepted-after-clear".into()]);
  assert_eq!(rec.len(), 3);
}

#[test]
fn reload_handle_reload_and_modify_semantics() {
  fn assert_send_sync_clone<T: Send + Sync + Clone>() {}
  assert_send_sync_clone::<ReloadHandle>();

  let svc = service_clean();
  let rec = Arc::new(RecordingExporter::new(ExporterConfig::new()));
  svc.register_exporter(Arc::clone(&rec) as Arc<dyn Exporter>);

  let handle = svc.reload_handle();
  let cloned = handle.clone();
  let db = svc.logger("db:pool");
  let net = svc.logger("net:tls");

  // Calling modify when level_filter is None initializes a default filter and applies the mutation.
  handle
    .modify(|f| {
      f.set_default_level(Some(LoggerLevel::Warn.as_u8()));
      f.set_target("db", LoggerLevel::Debug.as_u8());
    })
    .expect("modify on live service");

  assert!(db.is_enabled(LoggerLevel::Debug.as_u8()));
  assert!(!db.is_enabled(LoggerLevel::Trace.as_u8()));
  assert!(net.is_enabled(LoggerLevel::Warn.as_u8()));
  assert!(!net.is_enabled(LoggerLevel::Info.as_u8()));

  db.debug(vec!["db-dbg-1".into()]);
  net.info(vec!["net-info-suppressed".into()]);
  assert_eq!(rec.len(), 1);

  // Modify in place via cloned handle: add net=trace, remove db target (falls back to Warn).
  cloned
    .modify(|f| {
      assert_eq!(f.remove_target("db"), Some(LoggerLevel::Debug.as_u8()));
      f.set_target("net", LoggerLevel::Trace.as_u8());
    })
    .expect("modify via cloned handle");

  assert!(!db.is_enabled(LoggerLevel::Info.as_u8()));
  assert!(db.is_enabled(LoggerLevel::Warn.as_u8()));
  assert!(net.is_enabled(LoggerLevel::Trace.as_u8()));

  db.info(vec!["db-info-suppressed".into()]);
  net.trace(vec!["net-trace-1".into()]);
  assert_eq!(rec.len(), 2);

  // Full replacement via reload().
  let replacement = LogLevelFilter::parse_strict("off,db:pool=error").expect("valid filter");
  handle.reload(replacement.clone()).expect("reload on live service");
  assert_eq!(svc.level_filter(), Some(replacement));
  assert!(!net.is_enabled(LoggerLevel::Error.as_u8()));
  assert!(db.is_enabled(LoggerLevel::Error.as_u8()));
  assert!(!db.is_enabled(LoggerLevel::Warn.as_u8()));

  net.error(vec!["net-err-silenced".into()]);
  db.error(vec!["db-err-accepted".into()]);
  assert_eq!(rec.len(), 3);
}

#[test]
fn update_exporter_config_and_level_preserves_suppression_counters() {
  let svc = service_clean();
  let observer = Arc::new(RecordingExporter::new(ExporterConfig::new().with_default_level(LoggerLevel::Debug.as_u8())));
  let flaky = Arc::new(RecordingExporter::new(ExporterConfig::new().with_level_filter(&LogLevelFilter::parse_strict("warn,http=debug").expect("valid filter"))));

  let _obs_id = svc.register_exporter(Arc::clone(&observer) as Arc<dyn Exporter>);
  let flaky_id = svc.register_exporter(Arc::clone(&flaky) as Arc<dyn Exporter>);

  // Nonexistent ID returns false.
  assert!(!svc.update_exporter_config(u64::MAX, |cfg| {
    cfg.levels = None;
  }));
  let handle = svc.reload_handle();
  assert_eq!(handle.update_exporter_level(u64::MAX, &LogLevelFilter::parse("debug").unwrap()), Ok(false));

  // Trigger an active failure on `flaky` so error suppression is engaged.
  let http = svc.logger("http:req");
  let worker = svc.logger("worker");
  flaky.fail.store(true, Ordering::Release);
  http.debug(vec!["fail-before-reload-1".into()]);
  http.debug(vec!["fail-before-reload-2".into()]);
  assert_eq!(observer.error_report_count(), 1, "consecutive failures must be throttled to one report");

  // Reload `flaky`'s explicit level filter via ReloadHandle::update_exporter_level:
  // replaces previous `http=debug` with `worker=trace,*=error`, clearing stale `http` target.
  let new_filter = LogLevelFilter::parse_strict("error,worker=trace").expect("valid filter");
  assert_eq!(handle.update_exporter_level(flaky_id, &new_filter), Ok(true));

  // Subsequent failure on the reloaded exporter must STILL be suppressed (ok/err counters preserved).
  worker.trace(vec!["fail-after-reload".into()]);
  assert_eq!(observer.error_report_count(), 1, "reloading exporter config must preserve active failure suppression");

  // Recover `flaky`: verify new filter routing (`worker=trace` accepted, `http:req` at debug rejected, `http:req` at error accepted).
  flaky.fail.store(false, Ordering::Release);
  http.debug(vec!["http-debug-now-filtered".into()]);
  assert!(flaky.is_empty(), "stale http=debug rule must be cleared after update_exporter_level");

  worker.trace(vec!["worker-trace-ok".into()]);
  http.error(vec!["http-error-ok".into()]);
  assert_eq!(flaky.len(), 2);

  // After recovery, a fresh failure triggers exactly one new error report.
  flaky.fail.store(true, Ordering::Release);
  worker.trace(vec!["fail-post-recovery".into()]);
  assert_eq!(observer.error_report_count(), 2);

  // Update per-exporter redaction & clear explicit levels via update_exporter_config.
  flaky.fail.store(false, Ordering::Release);
  assert!(svc.update_exporter_config(flaky_id, |cfg| {
    cfg.levels = None;
    cfg.redact = Some(RedactConfig::new(["secret"]).with_censor("[X]"));
  }));
  svc.set_level_filter(Some(LogLevelFilter::parse_strict("debug").expect("valid filter")));
  http.debug_fields(vec!["redacted-after-update".into()], [("secret", LogValue::from("top"))]);

  let recs = flaky.snapshot();
  assert_eq!(recs.len(), 3);
  assert_eq!(recs[2].bindings.get("secret"), Some(&LogValue::from("[X]")));
}

#[test]
fn reload_handle_returns_reload_error_after_service_dropped() {
  let handle = {
    let svc = service_clean();
    let h = svc.reload_handle();
    assert!(format!("{h:?}").contains("alive: true"));
    h
  };

  assert!(format!("{handle:?}").contains("alive: false"));
  let filter = LogLevelFilter::parse_strict("debug").expect("valid filter");
  let err = handle.reload(filter.clone()).expect_err("reload after drop must return ReloadError");
  assert_eq!(err, ReloadError);
  assert!(!err.to_string().is_empty());

  assert_eq!(handle.modify(|f| f.set_default_level(Some(LoggerLevel::Trace.as_u8()))), Err(ReloadError));
  assert_eq!(handle.update_exporter_level(1, &filter), Err(ReloadError));
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn concurrent_dispatch_during_runtime_reloads_is_consistent() {
  use std::collections::HashSet;
  use std::sync::Barrier;
  use std::thread;

  let svc = service_clean();
  let global_sink = Arc::new(RecordingExporter::new(ExporterConfig::new()));
  let explicit_sink = Arc::new(RecordingExporter::new(ExporterConfig::new().with_default_level(LoggerLevel::Info.as_u8())));
  let _global_id = svc.register_exporter(Arc::clone(&global_sink) as Arc<dyn Exporter>);
  let explicit_id = svc.register_exporter(Arc::clone(&explicit_sink) as Arc<dyn Exporter>);

  let handle = svc.reload_handle();
  let workers = 4usize;
  let per_worker = 250usize;
  let barrier = Arc::new(Barrier::new(workers + 1));
  let mut threads = Vec::new();

  for tid in 0..workers {
    let svc = svc.clone();
    let barrier = Arc::clone(&barrier);
    threads.push(thread::spawn(move || {
      let log = svc.logger(format!("svc:worker:{tid}"));
      barrier.wait();
      for i in 0..per_worker {
        log.error(vec![LogValue::from("err"), LogValue::from(tid), LogValue::from(i)]);
        log.debug(vec![LogValue::from("dbg"), LogValue::from(i)]);
      }
    }));
  }

  {
    let handle = handle.clone();
    let barrier = Arc::clone(&barrier);
    let f_debug = LogLevelFilter::parse_strict("error,svc=debug").expect("valid filter");
    let f_error = LogLevelFilter::parse_strict("error").expect("valid filter");
    let f_trace = LogLevelFilter::parse_strict("svc=trace,*=error").expect("valid filter");
    threads.push(thread::spawn(move || {
      barrier.wait();
      for step in 0..90usize {
        match step % 3 {
          0 => handle.reload(f_debug.clone()).expect("reload debug"),
          1 => handle.modify(|f| f.set_target("svc", LoggerLevel::Error.as_u8())).expect("modify error"),
          _ => {
            assert_eq!(handle.update_exporter_level(explicit_id, if step % 2 == 0 { &f_trace } else { &f_error }), Ok(true));
          }
        }
      }
      handle.reload(f_debug).expect("final reload");
      assert_eq!(handle.update_exporter_level(explicit_id, &f_error), Ok(true));
    }));
  }

  for t in threads {
    t.join().expect("thread must not panic");
  }

  // Every worker emitted `per_worker` Error events and error level was always enabled on both sinks.
  let expected_errors = workers * per_worker;
  let global_recs = global_sink.snapshot();
  let error_sns: HashSet<u64> = global_recs.iter().filter(|m| m.level == LoggerLevel::Error.as_u8()).map(|m| m.sn).collect();
  assert_eq!(error_sns.len(), expected_errors, "all error events must be delivered with unique sn");

  // Post-reload state: global_sink accepts debug via `svc=debug`, explicit_sink only accepts error.
  let post = svc.logger("svc:post");
  let before_global = global_sink.len();
  let before_explicit = explicit_sink.len();
  post.debug(vec!["post-debug".into()]);
  assert_eq!(global_sink.len(), before_global + 1);
  assert_eq!(explicit_sink.len(), before_explicit);
}

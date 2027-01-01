use std::sync::{Arc, Mutex};

use cordis_core::{Component, Context, CoreError, EffectOutput, ErrorEvent, FiberErrorReport, Service as _};
use cordis_logger::{
  DEFAULT_BUFFER_CAPACITY, Exporter, ExporterConfig, LogValue, LoggerIntercept, LoggerLevel, LoggerService, LoggerType, Message, logger_component, logger_component_with_buffer_capacity,
};

#[cfg(not(target_arch = "wasm32"))]
use crate::common::PtrObserver;
use crate::common::{RecordingExporter, strip_console};

#[test]
fn intercept_merge_inner_non_empty_overrides_outer() {
  let svc = LoggerService::with_buffer_capacity(0);
  let merged = svc.merge_intercept(&[
    LoggerIntercept { name: Some("outer".into()), level: Some(LoggerLevel::Warn.as_u8()) },
    LoggerIntercept { name: Some(String::new()), level: None },
    LoggerIntercept { name: None, level: Some(LoggerLevel::Debug.as_u8()) },
  ]);
  assert_eq!(merged, LoggerIntercept { name: Some("outer".into()), level: Some(LoggerLevel::Debug.as_u8()) });

  let overridden = svc.merge_intercept(&[LoggerIntercept { name: Some("outer".into()), level: Some(LoggerLevel::Error.as_u8()) }, LoggerIntercept { name: Some("inner".into()), level: None }]);
  assert_eq!(overridden, LoggerIntercept { name: Some("inner".into()), level: Some(LoggerLevel::Error.as_u8()) });
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn callable_service_resolves_name_precedence_and_level_override() {
  let ctx = Context::new();
  let _svc_fiber = ctx.use_component(logger_component_with_buffer_capacity(0)).unwrap();
  ctx.flush().await;

  let svc = ctx.service::<LoggerService>().unwrap();
  strip_console(&svc);
  let cap = RecordingExporter::with_fallback();
  let _exp = svc.exporter(&ctx, cap.clone()).unwrap();

  // 1. Default caller fiber name ("root").
  let root_log = svc.call(None);
  assert_eq!(root_log.name, "root");
  assert_eq!(root_log.level, None);

  // 2. Hyphenated child fiber name (camelCase & snake_case -> kebab-case, preserving ':').
  let captured_names = Arc::new(Mutex::new(Vec::<(String, Option<u8>)>::new()));
  let out = Arc::clone(&captured_names);
  let child_comp = Component::new(move |c: Context| -> Result<EffectOutput, CoreError> {
    let scoped = c.service::<LoggerService>()?;
    let from_fiber = scoped.call(None);
    out.lock().unwrap().push((from_fiber.name.clone(), from_fiber.level));
    let from_explicit = scoped.call(Some("explicit:name".into()));
    out.lock().unwrap().push((from_explicit.name.clone(), from_explicit.level));
    from_fiber.info(vec!["from-fiber".into()]);
    Ok(EffectOutput::None)
  })
  .with_name("fooBar:baz_Qux")
  .with_inject([LoggerService::NAME]);
  let child_fiber = ctx.use_component(child_comp).unwrap();
  ctx.flush().await;

  // 3. Intercept name + level override, with outer/inner merging and explicit input precedence.
  let outer = ctx.intercept::<LoggerService>(LoggerIntercept { name: Some("outer-name".into()), level: Some(LoggerLevel::Warn.as_u8()) });
  let inner = outer.intercept::<LoggerService>(LoggerIntercept { name: Some(String::new()), level: Some(LoggerLevel::Debug.as_u8()) });
  let inner_scoped = inner.service::<LoggerService>().unwrap();

  let via_intercept = inner_scoped.call(None);
  assert_eq!(via_intercept.name, "outer-name");
  assert_eq!(via_intercept.level, Some(LoggerLevel::Debug.as_u8()));
  via_intercept.debug(vec!["debug-allowed-by-intercept".into()]);

  let via_explicit = inner_scoped.call(Some("manual".into()));
  assert_eq!(via_explicit.name, "manual");
  assert_eq!(via_explicit.level, Some(LoggerLevel::Debug.as_u8()));

  // Empty explicit input falls back to intercept name.
  let via_empty_explicit = inner_scoped.call(Some(String::new()));
  assert_eq!(via_empty_explicit.name, "outer-name");

  child_fiber.dispose().await.unwrap();

  let names = captured_names.lock().unwrap().clone();
  assert_eq!(names, vec![("foo-bar:baz-qux".to_owned(), None), ("explicit:name".to_owned(), None)]);

  let msgs = cap.snapshot();
  assert_eq!(msgs.len(), 2);
  assert_eq!(msgs[0].name.as_ref(), "foo-bar:baz-qux");
  assert_eq!(msgs[1].name.as_ref(), "outer-name");
  assert_eq!(msgs[1].kind, LoggerType::Debug);
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn fiber_scoped_exporter_cleans_up_on_disposable_and_fiber_dispose() {
  let ctx = Context::new();
  let _svc_fiber = ctx.use_component(logger_component_with_buffer_capacity(0)).unwrap();
  ctx.flush().await;

  let svc = ctx.service::<LoggerService>().unwrap();
  strip_console(&svc);

  // 1. Cleanup via explicit Disposable::dispose_sync / dispose.
  let cap_a = RecordingExporter::with_level(LoggerLevel::Trace);
  let disp_a = svc.exporter(&ctx, cap_a.clone()).unwrap();
  svc.logger("app").info(vec!["before-dispose".into()]);
  assert_eq!(cap_a.snapshot().len(), 1);

  disp_a.dispose().await.unwrap();
  svc.logger("app").info(vec!["after-dispose".into()]);
  assert_eq!(cap_a.snapshot().len(), 1);

  // 2. Cleanup automatically when the owning child fiber is disposed.
  let cap_b = RecordingExporter::with_level(LoggerLevel::Trace);
  let cap_b_clone = cap_b.clone();
  let comp = Component::new(move |c: Context| -> Result<EffectOutput, CoreError> {
    let scoped = c.service::<LoggerService>()?;
    let disp = scoped.exporter(&c, cap_b_clone.clone())?;
    Ok(EffectOutput::from(disp))
  })
  .with_name("exporterOwner")
  .with_inject([LoggerService::NAME]);

  let fiber = ctx.use_component(comp).unwrap();
  ctx.flush().await;

  svc.logger("app").info(vec!["while-fiber-alive".into()]);
  assert_eq!(cap_b.snapshot().len(), 1);

  fiber.dispose().await.unwrap();
  svc.logger("app").info(vec!["after-fiber-disposed".into()]);
  assert_eq!(cap_b.snapshot().len(), 1);
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn error_event_filters_by_logger_realm_and_guards_reentrancy() {
  let ctx = Context::new();
  let _main_logger = ctx.use_component(logger_component()).unwrap();
  let isolated = ctx.isolate::<LoggerService>(None);
  let _iso_logger = isolated.use_component(logger_component()).unwrap();
  ctx.flush().await;

  let main_svc = ctx.service::<LoggerService>().unwrap();
  let iso_svc = isolated.service::<LoggerService>().unwrap();
  strip_console(&main_svc);
  strip_console(&iso_svc);

  let main_cap = RecordingExporter::with_level(LoggerLevel::Trace);
  let iso_cap = RecordingExporter::with_level(LoggerLevel::Trace);
  let _a1 = main_svc.attach(&ctx).unwrap();
  let _a2 = iso_svc.attach(&isolated).unwrap();
  let _d1 = main_svc.exporter(&ctx, main_cap.clone()).unwrap();
  let _d2 = iso_svc.exporter(&isolated, iso_cap.clone()).unwrap();

  // Trigger a cleanup error in a child fiber within the main realm.
  let failing_main = Component::new(|c: Context| -> Result<EffectOutput, CoreError> {
    c.on_dispose(|| Err(CoreError::custom("cleanup boom")))?;
    Ok(EffectOutput::None)
  })
  .with_name("fooBarWorker");
  let f = ctx.use_component(failing_main).unwrap();
  ctx.flush().await;
  let _ = f.dispose().await;

  let main_errs: Vec<_> = main_cap.snapshot().into_iter().filter(|m| m.kind == LoggerType::Error).collect();
  assert_eq!(main_errs.len(), 1);
  assert_eq!(main_errs[0].name.as_ref(), "foo-bar-worker");
  assert!(main_errs[0].args[0].to_string().contains("cleanup boom"));
  assert!(iso_cap.snapshot().is_empty(), "isolated realm must not receive errors from main realm");

  // Re-entrancy guard: exporter synchronously emits another ErrorEvent while logging an error.
  struct ReentrantExporter {
    ctx: Context,
    calls: Mutex<usize>,
  }
  impl Exporter for ReentrantExporter {
    fn config(&self) -> ExporterConfig {
      ExporterConfig::new().with_default_level(LoggerLevel::Trace.as_u8())
    }
    fn export(&self, msg: &Message) -> Result<(), String> {
      let mut count = self.calls.lock().unwrap();
      *count += 1;
      let n = *count;
      drop(count);
      if n == 1 && msg.kind == LoggerType::Error {
        let _ = self.ctx.emit::<ErrorEvent>(&FiberErrorReport::new(&self.ctx, CoreError::custom("reentrant boom")));
      }
      Ok(())
    }
  }

  let reentrant = Arc::new(ReentrantExporter { ctx: ctx.clone(), calls: Mutex::new(0) });
  let _d3 = main_svc.exporter(&ctx, reentrant.clone()).unwrap();

  let _ = ctx.emit::<ErrorEvent>(&FiberErrorReport::new(&ctx, CoreError::custom("outer boom")));

  assert_eq!(*reentrant.calls.lock().unwrap(), 1, "re-entrant ErrorEvent must be suppressed to prevent infinite recursion");
}

#[test]
fn ring_buffer_retains_in_order_evicts_oldest_and_clears() {
  let svc = LoggerService::new();
  strip_console(&svc);
  assert_eq!(svc.buffer_capacity(), DEFAULT_BUFFER_CAPACITY);

  svc.set_buffer_capacity(3);
  assert_eq!(svc.buffer_capacity(), 3);

  let log = svc.logger("ring:test");
  for i in 1..=5u64 {
    log.info(vec![LogValue::from(format!("m{i}"))]);
  }

  let hist = svc.history();
  let texts: Vec<&str> = hist.iter().filter_map(|m| m.args.first().and_then(LogValue::as_str)).collect();
  assert_eq!(texts, vec!["m3", "m4", "m5"]);

  // Shrinking capacity evicts oldest retained entries immediately.
  svc.set_buffer_capacity(2);
  let hist = svc.history();
  let texts: Vec<&str> = hist.iter().filter_map(|m| m.args.first().and_then(LogValue::as_str)).collect();
  assert_eq!(texts, vec!["m4", "m5"]);

  // Clear empties history without changing capacity.
  svc.clear_history();
  assert!(svc.history().is_empty());
  assert_eq!(svc.buffer_capacity(), 2);

  log.info(vec!["after-clear".into()]);
  assert_eq!(svc.history().len(), 1);
  assert_eq!(svc.history()[0].args[0].as_str(), Some("after-clear"));
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn ring_buffer_capacity_zero_disables_retention_and_keeps_tls_recycling_active() {
  // Run on a fresh thread so TLS message pool state is isolated.
  std::thread::spawn(|| {
    let svc = LoggerService::with_buffer_capacity(0);
    strip_console(&svc);
    let obs = PtrObserver::new();
    svc.register_exporter(obs.clone());

    let log = svc.logger("zero:cap");
    for i in 0..8u64 {
      log.info(vec![LogValue::Uint(i)]);
    }

    assert!(svc.history().is_empty(), "capacity 0 must not retain messages");
    let recs = obs.records();
    assert_eq!(recs.len(), 8);
    assert!(recs.iter().all(|&(_, count)| count == 1), "Arc::strong_count must stay 1 when ring buffer is disabled: {recs:?}");
    assert!(recs.windows(2).all(|w| w[0].0 == w[1].0), "TLS Arc<Message> pointer must be recycled when capacity is 0: {recs:?}");
  })
  .join()
  .unwrap();
}

#[test]
fn default_service_and_component_disable_ring_buffer_and_respect_overrides() {
  assert_eq!(DEFAULT_BUFFER_CAPACITY, 0);

  let svc = LoggerService::new();
  strip_console(&svc);
  assert_eq!(svc.buffer_capacity(), 0);

  let cap = Arc::new(RecordingExporter::new(ExporterConfig::default()));
  svc.register_exporter(cap.clone());

  let base = svc.logger("fast:base");
  assert!(base.is_enabled(LoggerLevel::Info.as_u8()));
  assert!(!base.is_enabled(LoggerLevel::Debug.as_u8()));
  base.info(vec!["info-ok".into()]);
  base.debug(vec!["debug-filtered".into()]);

  let mut verbose = svc.logger("fast:verbose");
  verbose.level = Some(LoggerLevel::Debug.as_u8());
  assert!(verbose.is_enabled(LoggerLevel::Debug.as_u8()));
  assert!(!verbose.is_enabled(LoggerLevel::Trace.as_u8()));
  verbose.debug(vec!["debug-ok".into()]);
  verbose.trace(vec!["trace-filtered".into()]);

  let mut silent = svc.logger("fast:silent");
  silent.level = Some(LoggerLevel::Off.as_u8());
  assert!(!silent.is_enabled(LoggerLevel::Error.as_u8()));
  silent.error(vec!["silent-filtered".into()]);

  let texts: Vec<String> = cap.snapshot().iter().filter_map(|m| m.args.first().and_then(LogValue::as_str).map(str::to_owned)).collect();
  assert_eq!(texts, vec!["info-ok", "debug-ok"]);
  assert!(svc.history().is_empty(), "default LoggerService::new() must not retain ring-buffer history");

  // Default logger_component() also uses DEFAULT_BUFFER_CAPACITY (0).
  let ctx = Context::new();
  let _fiber = ctx.use_component(logger_component()).unwrap();
  let comp_svc = ctx.service::<LoggerService>().expect("logger service provided");
  assert_eq!(comp_svc.buffer_capacity(), 0);
}

#[test]
fn exporter_error_suppression_and_single_export_recovery_cycle() {
  use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

  struct FlakyExporter {
    fail: AtomicBool,
    ok_count: AtomicUsize,
  }
  impl Exporter for FlakyExporter {
    fn config(&self) -> ExporterConfig {
      ExporterConfig::new().with_default_level(LoggerLevel::Info.as_u8())
    }
    fn export(&self, _msg: &Message) -> Result<(), String> {
      if self.fail.load(Ordering::Acquire) {
        Err("sink-down".into())
      } else {
        self.ok_count.fetch_add(1, Ordering::Relaxed);
        Ok(())
      }
    }
  }

  let svc = LoggerService::with_buffer_capacity(0);
  strip_console(&svc);
  let flaky = Arc::new(FlakyExporter { fail: AtomicBool::new(false), ok_count: AtomicUsize::new(0) });
  let obs = RecordingExporter::with_level(LoggerLevel::Trace);
  svc.register_exporter(flaky.clone());
  svc.register_exporter(obs.clone());

  let error_reports = || obs.snapshot().iter().filter(|m| m.name.as_ref() == "logger" && m.kind == LoggerType::Error).count();
  let log = svc.logger("app:flaky");

  // 1. Error-free burst emits zero error reports.
  for i in 0..100u64 {
    log.info(vec![LogValue::Uint(i)]);
  }
  assert_eq!(flaky.ok_count.load(Ordering::Relaxed), 100);
  assert_eq!(error_reports(), 0);

  // 2. Consecutive failures emit exactly one report (remaining 9 suppressed).
  flaky.fail.store(true, Ordering::Release);
  for i in 0..10u64 {
    log.info(vec![LogValue::Uint(i)]);
  }
  assert_eq!(error_reports(), 1);

  // 3. A single recovery export updates recovery state so the next failure reports normally.
  flaky.fail.store(false, Ordering::Release);
  log.info(vec!["single-recovery".into()]);
  assert_eq!(flaky.ok_count.load(Ordering::Relaxed), 101);
  assert_eq!(error_reports(), 1);

  flaky.fail.store(true, Ordering::Release);
  for i in 0..5u64 {
    log.info(vec![LogValue::Uint(i)]);
  }
  assert_eq!(error_reports(), 2);

  // 4. Multi-export post-recovery steady state followed by another failure reports again.
  flaky.fail.store(false, Ordering::Release);
  for i in 0..50u64 {
    log.info(vec![LogValue::Uint(i)]);
  }
  assert_eq!(flaky.ok_count.load(Ordering::Relaxed), 151);

  flaky.fail.store(true, Ordering::Release);
  for i in 0..3u64 {
    log.info(vec![LogValue::Uint(i)]);
  }
  assert_eq!(error_reports(), 3);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn exporter_recovery_watermark_advances_past_multiple_successes_before_delayed_error() {
  use std::sync::mpsc;
  use std::time::Duration;

  struct OrderedRecoveryExporter {
    err3_entered: Mutex<Option<mpsc::Sender<()>>>,
    err3_release: Mutex<Option<mpsc::Receiver<()>>>,
  }
  impl Exporter for OrderedRecoveryExporter {
    fn config(&self) -> ExporterConfig {
      ExporterConfig::new().with_default_level(LoggerLevel::Info.as_u8())
    }
    fn export(&self, msg: &Message) -> Result<(), String> {
      match msg.args.first().and_then(LogValue::as_str) {
        Some("err-1") => Err("err-1".into()),
        Some("ok-2") | Some("ok-5") => Ok(()),
        Some("err-3") => {
          if let Some(tx) = self.err3_entered.lock().unwrap().take() {
            tx.send(()).expect("err-3 entered receiver dropped");
          }
          if let Some(rx) = self.err3_release.lock().unwrap().take() {
            rx.recv_timeout(Duration::from_secs(5)).expect("err-3 release timed out");
          }
          Err("err-3".into())
        }
        Some("err-6") => Err("err-6".into()),
        other => panic!("unexpected log arg: {other:?}"),
      }
    }
  }

  let (entered_tx, entered_rx) = mpsc::channel();
  let (release_tx, release_rx) = mpsc::channel();
  let svc = LoggerService::with_buffer_capacity(0);
  strip_console(&svc);
  let exp = Arc::new(OrderedRecoveryExporter { err3_entered: Mutex::new(Some(entered_tx)), err3_release: Mutex::new(Some(release_rx)) });
  let obs = RecordingExporter::with_level(LoggerLevel::Trace);
  svc.register_exporter(exp);
  svc.register_exporter(obs.clone());

  // Sequence: err(s1), ok(s2), ok(s5), delayed err(s3), err(s6) with s1 < s2 < s3 < s5 < s6.
  // Separate threads ensure strictly increasing sequence batches across steps.
  let s1_log = svc.logger("app:watermark");
  s1_log.info(vec!["err-1".into()]);
  s1_log.info(vec!["ok-2".into()]);

  std::thread::scope(|s| {
    let t_err3 = s.spawn(|| {
      svc.logger("app:watermark").info(vec!["err-3".into()]);
    });
    entered_rx.recv_timeout(Duration::from_secs(5)).expect("err-3 did not enter export");

    // Higher-sn success completes while err-3 is still in flight.
    s.spawn(|| {
      svc.logger("app:watermark").info(vec!["ok-5".into()]);
    })
    .join()
    .unwrap();

    // Release delayed err-3 after ok-5 has advanced the recovery watermark.
    release_tx.send(()).unwrap();
    t_err3.join().unwrap();

    // Subsequent failure err-6 must be reported.
    s.spawn(|| {
      svc.logger("app:watermark").info(vec!["err-6".into()]);
    })
    .join()
    .unwrap();
  });

  let err_msgs: Vec<String> =
    obs.snapshot().into_iter().filter(|m| m.name.as_ref() == "logger" && m.kind == LoggerType::Error).filter_map(|m| m.args.first().and_then(LogValue::as_str).map(str::to_owned)).collect();
  assert_eq!(err_msgs, vec!["err-1", "err-6"], "delayed err-3 must not suppress subsequent err-6 after ok-5: {err_msgs:?}");
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn exporter_concurrent_record_ok_never_regresses_shard_watermark() {
  use std::sync::Barrier;
  use std::sync::atomic::{AtomicBool, Ordering};
  use std::sync::mpsc;
  use std::time::Duration;

  struct ConcurrentOkThenFailExporter {
    fail_all: AtomicBool,
    stale_entered: Mutex<Option<mpsc::Sender<()>>>,
    stale_release: Mutex<Option<mpsc::Receiver<()>>>,
  }
  impl Exporter for ConcurrentOkThenFailExporter {
    fn config(&self) -> ExporterConfig {
      ExporterConfig::new().with_default_level(LoggerLevel::Info.as_u8())
    }
    fn export(&self, msg: &Message) -> Result<(), String> {
      if msg.args.first().and_then(LogValue::as_str) == Some("stale-err") {
        if let Some(tx) = self.stale_entered.lock().unwrap().take() {
          tx.send(()).expect("stale-err entered receiver dropped");
        }
        if let Some(rx) = self.stale_release.lock().unwrap().take() {
          rx.recv_timeout(Duration::from_secs(5)).expect("stale-err release timed out");
        }
        return Err("stale-err".into());
      }
      if self.fail_all.load(Ordering::Acquire) { Err("fresh-err".into()) } else { Ok(()) }
    }
  }

  // Spawn more threads than OK_SHARDS (32) so multiple threads contend on every shard while reported_err == 0.
  const THREADS: usize = 64;
  const PER_THREAD: usize = 64;

  let (entered_tx, entered_rx) = mpsc::channel();
  let (release_tx, release_rx) = mpsc::channel();
  let svc = LoggerService::with_buffer_capacity(0);
  strip_console(&svc);
  let exp = Arc::new(ConcurrentOkThenFailExporter { fail_all: AtomicBool::new(false), stale_entered: Mutex::new(Some(entered_tx)), stale_release: Mutex::new(Some(release_rx)) });
  let obs = RecordingExporter::with_level(LoggerLevel::Trace);
  svc.register_exporter(exp.clone());
  svc.register_exporter(obs.clone());

  std::thread::scope(|s| {
    // Pause a failure that acquired a low sn before the concurrent Ok burst.
    let t_stale = s.spawn(|| {
      svc.logger("app:mt").info(vec!["stale-err".into()]);
    });
    entered_rx.recv_timeout(Duration::from_secs(5)).expect("stale-err did not enter export");

    let barrier = Barrier::new(THREADS);
    std::thread::scope(|burst| {
      for t in 0..THREADS {
        let (svc, barrier) = (&svc, &barrier);
        burst.spawn(move || {
          let log = svc.logger(format!("app:mt:{t}"));
          barrier.wait();
          for i in 0..PER_THREAD {
            log.info(vec![LogValue::Uint((t * PER_THREAD + i) as u64)]);
          }
        });
      }
    });

    // All 64 concurrent Ok threads have finished recording while reported_err == 0.
    // Release stale-err (lower sn), then emit a fresh failure (higher sn).
    release_tx.send(()).unwrap();
    t_stale.join().unwrap();

    exp.fail_all.store(true, Ordering::Release);
    s.spawn(|| {
      svc.logger("app:mt").info(vec!["after-burst".into()]);
    })
    .join()
    .unwrap();
  });

  let err_msgs: Vec<String> =
    obs.snapshot().into_iter().filter(|m| m.name.as_ref() == "logger" && m.kind == LoggerType::Error).filter_map(|m| m.args.first().and_then(LogValue::as_str).map(str::to_owned)).collect();
  assert_eq!(err_msgs, vec!["stale-err", "fresh-err"], "concurrent record_ok must preserve monotonic shard watermarks: {err_msgs:?}");
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn attach_populates_structured_error_binding_while_preserving_args() {
  let ctx = Context::new();
  let _svc_fiber = ctx.use_component(logger_component()).unwrap();
  ctx.flush().await;

  let svc = ctx.service::<LoggerService>().unwrap();
  strip_console(&svc);
  let cap = RecordingExporter::with_level(LoggerLevel::Trace);
  let _attach = svc.attach(&ctx).unwrap();
  let _exp = svc.exporter(&ctx, cap.clone()).unwrap();

  let failing = Component::new(|c: Context| -> Result<EffectOutput, CoreError> {
    c.on_dispose(|| Err(CoreError::custom("attach structured boom")))?;
    Ok(EffectOutput::None)
  })
  .with_name("structuredErrWorker");
  let fiber = ctx.use_component(failing).unwrap();
  ctx.flush().await;
  let _ = fiber.dispose().await;

  let errs: Vec<_> = cap.snapshot().into_iter().filter(|m| m.kind == LoggerType::Error).collect();
  assert_eq!(errs.len(), 1);
  assert_eq!(errs[0].name.as_ref(), "structured-err-worker");
  let arg_msg = errs[0].args[0].as_str().expect("args[0] must preserve top-level error string");
  assert!(arg_msg.contains("attach structured boom"), "unexpected args[0]: {arg_msg}");

  let err_obj = errs[0].bindings.get("error").and_then(LogValue::as_object).expect("attach must populate structured bindings[\"error\"]");
  assert_eq!(err_obj.get("message").and_then(LogValue::as_str), Some(arg_msg));
  assert_eq!(err_obj.get("causes"), None);
  assert_eq!(err_obj.get("causes_truncated"), None);
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn exporter_rejects_invalid_config_with_custom_error_without_panicking() {
  use cordis_logger::{JsonFormatOptions, OutputFormat};

  let ctx = Context::new();
  let _svc_fiber = ctx.use_component(logger_component_with_buffer_capacity(0)).unwrap();
  ctx.flush().await;

  let svc = ctx.service::<LoggerService>().unwrap();
  strip_console(&svc);

  let valid = RecordingExporter::with_level(LoggerLevel::Info);
  let _valid_disp = svc.exporter(&ctx, valid.clone()).unwrap();

  let bad_cfg = ExporterConfig::new().with_default_level(LoggerLevel::Trace.as_u8()).with_format(OutputFormat::Json).with_json_options(JsonFormatOptions::CORDIS.with_level_key("type"));
  let bad = Arc::new(RecordingExporter::new(bad_cfg));

  let err = svc.exporter(&ctx, bad.clone()).expect_err("invalid exporter config must return Err");
  match err {
    CoreError::Custom(msg) => assert!(msg.contains("invalid exporter config:"), "unexpected custom error: {msg}"),
    other => panic!("expected CoreError::Custom without panicking, got {other:?}"),
  }

  // Registry remains intact and invalid exporter was not registered.
  assert!(!svc.is_enabled(LoggerLevel::Trace.as_u8(), "app", None));
  svc.logger("app").info(vec!["still-ok".into()]);
  assert_eq!(valid.len(), 1);
  assert_eq!(bad.len(), 0);
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn service_base_bindings_inherited_by_root_callable_attach_and_overridden() {
  use cordis_logger::{MAX_LOG_BINDINGS, MAX_LOG_KEY_BYTES};

  let ctx = Context::new();
  let _svc_fiber = ctx.use_component(logger_component_with_buffer_capacity(0)).unwrap();
  ctx.flush().await;

  let svc = ctx.service::<LoggerService>().unwrap();
  strip_console(&svc);
  let cap = RecordingExporter::with_level(LoggerLevel::Trace);
  let _attach = svc.attach(&ctx).unwrap();
  let _exp = svc.exporter(&ctx, cap.clone()).unwrap();

  assert!(svc.base_bindings().is_empty());
  let pre_logger = svc.logger("pre:base");
  assert!(pre_logger.bindings().is_empty());

  // Configure service-level base bindings.
  svc.set_base_bindings([("service.name", LogValue::from("billing")), ("service.version", LogValue::from("1.2.3")), ("env", LogValue::from("prod"))]);
  let snap = svc.base_bindings();
  assert_eq!(snap.get("service.name").and_then(LogValue::as_str), Some("billing"));
  assert_eq!(snap.get("service.version").and_then(LogValue::as_str), Some("1.2.3"));
  assert_eq!(snap.get("env").and_then(LogValue::as_str), Some("prod"));

  // Pre-existing logger is not mutated retroactively.
  assert!(pre_logger.bindings().is_empty());

  // Root logger inherits Arc-shared base bindings.
  let root_a = svc.logger("app:root");
  let root_b = svc.logger("app:root2");
  assert_eq!(root_a.bindings().get("service.name").and_then(LogValue::as_str), Some("billing"));
  assert!(root_a.flat_bindings_strong_count() >= 3, "snapshot + root_a + root_b should share one Arc");
  root_a.info(vec!["from-root".into()]);

  // CallableService::invoke inherits base bindings.
  let invoked = svc.call(Some("app:callable".into()));
  assert_eq!(invoked.bindings().get("env").and_then(LogValue::as_str), Some("prod"));
  invoked.info(vec!["from-callable".into()]);

  // Child logger inherits base bindings and overrides duplicate keys without mutating service snapshot.
  let child = root_b.child([("env", LogValue::from("staging")), ("component", LogValue::from("checkout"))]);
  assert_eq!(child.bindings().get("service.name").and_then(LogValue::as_str), Some("billing"));
  assert_eq!(child.bindings().get("env").and_then(LogValue::as_str), Some("staging"));
  assert_eq!(child.bindings().get("component").and_then(LogValue::as_str), Some("checkout"));
  assert_eq!(svc.base_bindings().get("env").and_then(LogValue::as_str), Some("prod"));

  // Per-call fields override both child and service base bindings.
  child.info_fields(vec!["from-child".into()], [("env", LogValue::from("canary")), ("req_id", LogValue::from("r-1"))]);

  // Automatic uncaught fiber error via LoggerService::attach includes base bindings + structured error.
  let failing = Component::new(|c: Context| -> Result<EffectOutput, CoreError> {
    c.on_dispose(|| Err(CoreError::custom("base-bindings-boom")))?;
    Ok(EffectOutput::None)
  })
  .with_name("baseErrWorker");
  let fiber = ctx.use_component(failing).unwrap();
  ctx.flush().await;
  let _ = fiber.dispose().await;

  let msgs = cap.snapshot();
  assert_eq!(msgs.len(), 4);
  assert_eq!(msgs[0].bindings.get("service.name").and_then(LogValue::as_str), Some("billing"));
  assert_eq!(msgs[1].bindings.get("service.version").and_then(LogValue::as_str), Some("1.2.3"));
  assert_eq!(msgs[2].bindings.get("service.name").and_then(LogValue::as_str), Some("billing"));
  assert_eq!(msgs[2].bindings.get("component").and_then(LogValue::as_str), Some("checkout"));
  assert_eq!(msgs[2].bindings.get("env").and_then(LogValue::as_str), Some("canary"));
  assert_eq!(msgs[2].bindings.get("req_id").and_then(LogValue::as_str), Some("r-1"));
  assert_eq!(msgs[3].name.as_ref(), "base-err-worker");
  assert_eq!(msgs[3].bindings.get("service.name").and_then(LogValue::as_str), Some("billing"));
  assert!(msgs[3].bindings.get("error").and_then(LogValue::as_object).is_some());

  // Clearing base bindings affects newly created loggers only.
  svc.clear_base_bindings();
  assert!(svc.base_bindings().is_empty());
  assert!(svc.logger("after:clear").bindings().is_empty());
  assert_eq!(root_a.bindings().get("service.name").and_then(LogValue::as_str), Some("billing"));

  // Invalid-only keys clear to empty, and excessive entries clamp to MAX_LOG_BINDINGS.
  svc.set_base_bindings([("k".repeat(MAX_LOG_KEY_BYTES + 1), LogValue::from("dropped"))]);
  assert!(svc.base_bindings().is_empty());
  svc.set_base_bindings((0..(MAX_LOG_BINDINGS + 16)).map(|i| (format!("k{i:03}"), LogValue::Uint(i as u64))));
  assert_eq!(svc.base_bindings().len(), MAX_LOG_BINDINGS);
}

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

#[cfg(feature = "json")]
use cordis_logger::render_json;
use cordis_logger::{DEFAULT_REDACT_CENSOR, ExporterConfig, LogScope, LogScopeFutureExt, LogValue, LoggerLevel, Message, RedactConfig, WithLogScope, with_log_scope};

use crate::common::{RecordingExporter, service_clean, service_with_rec};

struct YieldOnce(bool);
impl Future for YieldOnce {
  type Output = ();
  fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
    if self.0 {
      Poll::Ready(())
    } else {
      self.0 = true;
      Poll::Pending
    }
  }
}

fn poll_once<F: Future + Unpin>(fut: &mut F) -> Poll<F::Output> {
  Pin::new(fut).poll(&mut Context::from_waker(Waker::noop()))
}

fn block_on<F: Future>(fut: F) -> F::Output {
  let mut fut = Box::pin(fut);
  let mut cx = Context::from_waker(Waker::noop());
  loop {
    if let Poll::Ready(out) = fut.as_mut().poll(&mut cx) {
      return out;
    }
  }
}

fn enter_depth(depth: usize, f: &mut dyn FnMut()) {
  if depth == 0 {
    return f();
  }
  with_log_scope([(format!("k{depth}"), format!("v{depth}")), ("depth".into(), depth.to_string()), ("secret".into(), format!("s{depth}"))], || enter_depth(depth - 1, f));
}

#[test]
fn interleaved_not_unpin_futures_have_zero_cross_contamination() {
  let (svc, rec) = service_with_rec(LoggerLevel::Info);
  let logger = svc.logger("http");

  let la = logger.clone();
  let mut fut_a = async move {
    let local = String::from("alpha");
    let b = local.as_str();
    la.info(vec![format!("start-{b}").into()]);
    YieldOnce(false).await;
    la.info(vec![format!("mid-{b}").into()]);
    YieldOnce(false).await;
    la.info(vec![format!("end-{b}").into()]);
    b.len()
  }
  .with_log_scope([("request_id", "req-a"), ("tenant", "acme")]);

  let lb = logger.clone();
  let mut fut_b = async move {
    let local = String::from("beta");
    let b = local.as_str();
    lb.info(vec![format!("start-{b}").into()]);
    YieldOnce(false).await;
    lb.info(vec![format!("end-{b}").into()]);
    b.len()
  }
  .with_log_scope([("request_id", "req-b"), ("region", "eu")]);

  assert_eq!(poll_once(&mut fut_a), Poll::Pending);
  logger.info(vec!["unscoped-1".into()]);
  assert_eq!(poll_once(&mut fut_b), Poll::Pending);
  assert_eq!(poll_once(&mut fut_a), Poll::Pending);
  assert_eq!(poll_once(&mut fut_b), Poll::Ready(4));
  logger.info(vec!["unscoped-2".into()]);
  assert_eq!(poll_once(&mut fut_a), Poll::Ready(5));

  let records = rec.snapshot();
  let by_msg = |t: &str| records.iter().find(|m| m.args.first().and_then(LogValue::as_str) == Some(t)).unwrap();
  for label in ["start-alpha", "mid-alpha", "end-alpha"] {
    let b = &by_msg(label).bindings;
    assert_eq!((b.get("request_id"), b.get("tenant"), b.get("region")), (Some(&LogValue::from("req-a")), Some(&LogValue::from("acme")), None));
  }
  for label in ["start-beta", "end-beta"] {
    let b = &by_msg(label).bindings;
    assert_eq!((b.get("request_id"), b.get("region"), b.get("tenant")), (Some(&LogValue::from("req-b")), Some(&LogValue::from("eu")), None));
  }
  for label in ["unscoped-1", "unscoped-2"] {
    assert!(by_msg(label).bindings.is_empty());
  }
}

#[test]
fn binding_precedence_redaction_and_panic_recovery() {
  let (svc, rec) = service_with_rec(LoggerLevel::Info);
  let child = svc.logger("svc").child([
    ("shared".into(), LogValue::from("static")),
    ("only_static".into(), LogValue::from("s")),
    ("override_outer".into(), LogValue::from("static")),
    ("override_inner".into(), LogValue::from("static")),
  ]);

  with_log_scope([("shared", "outer"), ("override_outer", "outer"), ("override_inner", "outer"), ("only_outer", "o")], || {
    with_log_scope([("shared", "inner"), ("override_inner", "inner"), ("only_inner", "i")], || {
      child.info_fields(vec!["sync".into()], [("shared", LogValue::from("explicit")), ("only_explicit", LogValue::from("e"))]);
    });
    child.info(vec!["after-inner".into()]);
  });

  let ca = child.clone();
  block_on(
    async move {
      let inner = ca.clone();
      async move {
        YieldOnce(false).await;
        inner.info_fields(vec!["async".into()], [("shared", LogValue::from("explicit")), ("only_explicit", LogValue::from("e"))]);
      }
      .with_log_scope([("shared", "inner"), ("override_inner", "inner"), ("only_inner", "i")])
      .await;
    }
    .with_log_scope([("shared", "outer"), ("override_outer", "outer"), ("override_inner", "outer"), ("only_outer", "o")]),
  );
  child.info(vec!["outside".into()]);

  let recs = rec.snapshot();
  for idx in [0, 2] {
    let b = &recs[idx].bindings;
    for (k, v) in [("only_static", "s"), ("only_outer", "o"), ("only_inner", "i"), ("only_explicit", "e"), ("override_outer", "outer"), ("override_inner", "inner"), ("shared", "explicit")] {
      assert_eq!(b.get(k), Some(&LogValue::from(v)));
    }
  }
  assert_eq!((recs[1].bindings.get("shared"), recs[1].bindings.get("only_inner")), (Some(&LogValue::from("outer")), None));
  assert_eq!((recs[3].bindings.get("shared"), recs[3].bindings.get("only_outer")), (Some(&LogValue::from("static")), None));

  // Ambient scope redaction (censor + remove) and panic unwind restoration.
  let (svc2, rec2) = service_with_rec(LoggerLevel::Info);
  let log = svc2.logger("auth");
  svc2.set_redact_config(RedactConfig::new(["authorization", "user.password"]));
  with_log_scope([("authorization", "Bearer s"), ("user.password", "hunter2"), ("req", "r-1")], || log.info(vec!["censor".into()]));
  let la = log.clone();
  block_on(
    async move {
      YieldOnce(false).await;
      la.info(vec!["censor-async".into()]);
    }
    .with_log_scope([("authorization", "Bearer s2"), ("req", "r-2")]),
  );

  svc2.set_redact_config(RedactConfig::new(["token", "api.*"]).with_remove(true));
  with_log_scope([("token", "t"), ("api.secret", "s"), ("tenant", "acme")], || log.info(vec!["rm".into()]));

  // Panic in sync & async scopes restores stack cleanly.
  svc2.set_redact_config(RedactConfig::default());
  with_log_scope([("outer", "keep")], || {
    assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| with_log_scope([("inner", "leaked")], || panic!("sync boom")))).is_err());
    log.info(vec!["after-sync-panic".into()]);
  });
  assert!(LogScope::current().is_empty());
  assert!(
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
      let mut fut = WithLogScope::new(
        async {
          YieldOnce(false).await;
          panic!("async boom");
        },
        LogScope::new([("async_scope", "leaked")]),
      );
      assert_eq!(poll_once(&mut fut), Poll::Pending);
      let _ = poll_once(&mut fut);
    }))
    .is_err()
  );
  assert!(LogScope::current().is_empty());
  log.info(vec!["after-async-panic".into()]);

  let r2 = rec2.snapshot();
  assert_eq!((r2[0].bindings.get("authorization"), r2[0].bindings.get("user.password")), (Some(&LogValue::from(DEFAULT_REDACT_CENSOR)), Some(&LogValue::from(DEFAULT_REDACT_CENSOR))));
  assert_eq!(r2[1].bindings.get("authorization"), Some(&LogValue::from(DEFAULT_REDACT_CENSOR)));
  assert_eq!((r2[2].bindings.get("token"), r2[2].bindings.get("api.secret"), r2[2].bindings.get("tenant")), (None, None, Some(&LogValue::from("acme"))));
  assert_eq!((r2[3].bindings.get("outer"), r2[3].bindings.get("inner")), (Some(&LogValue::from("keep")), None));
  assert!(r2[4].bindings.is_empty());
}

#[test]
fn current_scope_instrument_wire_format_and_arc_sharing_across_depths() {
  let (svc, rec) = service_with_rec(LoggerLevel::Info);
  assert!(LogScope::current().is_empty());

  let captured = with_log_scope([("request_id", "req-42"), ("stage", "outer")], || with_log_scope([("stage", "inner"), ("attempt", "2")], LogScope::current));
  assert!(LogScope::current().is_empty());
  let ld = svc.logger("detached");
  let detached_fut = captured.instrument(async move {
    YieldOnce(false).await;
    ld.info(vec!["detached-work".into()]);
  });
  #[cfg(not(target_arch = "wasm32"))]
  std::thread::spawn(move || block_on(detached_fut)).join().unwrap();
  #[cfg(target_arch = "wasm32")]
  block_on(detached_fut);

  let msg = &rec.snapshot()[0];
  assert_eq!((msg.bindings.get("request_id"), msg.bindings.get("stage"), msg.bindings.get("attempt")), (Some(&LogValue::from("req-42")), Some(&LogValue::from("inner")), Some(&LogValue::from("2"))));
  assert_eq!(Message::from_postcard(&msg.to_postcard().unwrap()).unwrap(), **msg);
  #[cfg(feature = "json")]
  {
    let parsed: serde_json::Value = serde_json::from_str(&render_json(msg)).unwrap();
    assert_eq!((parsed["request_id"].as_str(), parsed["stage"].as_str(), parsed["msg"].as_str()), (Some("req-42"), Some("inner"), Some("detached-work")));
  }

  // Arc pointer sharing at depths 1/2/4/8 for LogScope::current() and repeated logs (raw, censor, remove).
  let (svc2, rec2) = service_with_rec(LoggerLevel::Info);
  let logger = svc2.logger("nested");
  for depth in [1usize, 2, 4, 8] {
    enter_depth(depth, &mut || {
      let (a, b) = (LogScope::current(), LogScope::current());
      assert!(std::ptr::eq(a.fields(), b.fields()));
      assert_eq!((a.fields().get("depth"), a.fields().get("k1")), (Some(&LogValue::from("1")), Some(&LogValue::from("v1"))));

      svc2.set_redact_config(RedactConfig::default());
      logger.info(vec!["raw-1".into()]);
      logger.info(vec!["raw-2".into()]);
      svc2.set_redact_config(RedactConfig::new(["secret"]).with_censor("[MASK]"));
      logger.info(vec!["censor-1".into()]);
      logger.info(vec!["censor-2".into()]);
      svc2.set_redact_config(RedactConfig::new(["secret"]).with_remove(true));
      logger.info(vec!["remove-1".into()]);
      logger.info(vec!["remove-2".into()]);
    });
  }
  let recs = rec2.snapshot();
  for i in 0..4 {
    let base = i * 6;
    assert!(Arc::ptr_eq(&recs[base].bindings, &recs[base + 1].bindings) && recs[base].bindings.get("secret") == Some(&LogValue::from("s1")));
    assert!(Arc::ptr_eq(&recs[base + 2].bindings, &recs[base + 3].bindings) && !Arc::ptr_eq(&recs[base].bindings, &recs[base + 2].bindings));
    assert_eq!(recs[base + 2].bindings.get("secret"), Some(&LogValue::from("[MASK]")));
    assert!(Arc::ptr_eq(&recs[base + 4].bindings, &recs[base + 5].bindings) && recs[base + 4].bindings.get("secret").is_none());
  }
}

#[test]
fn child_logger_scope_cache_invalidation_and_multi_service_isolation() {
  let (svc, rec) = service_with_rec(LoggerLevel::Info);
  let mut child = svc.logger("child").child([("service".into(), LogValue::from("api")), ("token".into(), LogValue::from("child-tok"))]);

  with_log_scope([("request_id", "req-1"), ("scope_secret", "s-1")], || {
    child.info(vec!["s1-a".into()]);
    child.info(vec!["s1-b".into()]);
    with_log_scope([("span_id", "sp-1")], || {
      child.info(vec!["inner-a".into()]);
      child.info(vec!["inner-b".into()]);
    });
    child.info(vec!["outer-a".into()]);
    child.info(vec!["outer-b".into()]);
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
      with_log_scope([("leaked", "yes")], || {
        child.info(vec!["pre-panic".into()]);
        panic!("boom");
      });
    }));
    child.info(vec!["post-panic".into()]);
    child.bindings = Arc::new(BTreeMap::from([("service".into(), LogValue::from("api-v2")), ("token".into(), LogValue::from("child-tok-2"))]));
    child.info(vec!["mut-a".into()]);
    child.info(vec!["mut-b".into()]);
    svc.set_redact_config(RedactConfig::new(["token", "scope_secret"]).with_censor("***"));
    child.info(vec!["red-a".into()]);
    child.info(vec!["red-b".into()]);
  });
  child.info(vec!["out-a".into()]);
  child.info(vec!["out-b".into()]);

  let r = rec.snapshot();
  assert_eq!(r.len(), 14);
  for (a, b) in [(0, 1), (2, 3), (4, 5), (8, 9), (10, 11), (12, 13)] {
    assert!(Arc::ptr_eq(&r[a].bindings, &r[b].bindings));
  }
  for (a, b) in [(0, 2), (2, 4), (6, 7), (7, 8), (8, 10), (10, 12)] {
    assert!(!Arc::ptr_eq(&r[a].bindings, &r[b].bindings));
  }
  assert_eq!((r[7].bindings.get("leaked"), r[8].bindings.get("service")), (None, Some(&LogValue::from("api-v2"))));
  assert_eq!((r[10].bindings.get("token"), r[10].bindings.get("scope_secret")), (Some(&LogValue::from("***")), Some(&LogValue::from("***"))));
  assert_eq!((r[12].bindings.get("request_id"), r[12].bindings.get("token")), (None, Some(&LogValue::from("***"))));

  // Two services with matching redact_gen == 1 isolate cached scope redaction.
  let (svc_a, rec_a) = service_with_rec(LoggerLevel::Info);
  let (svc_b, rec_b) = service_with_rec(LoggerLevel::Info);
  svc_a.set_redact_config(RedactConfig::new(["secret_a"]).with_censor("[A]"));
  svc_b.set_redact_config(RedactConfig::new(["secret_b"]).with_remove(true));
  let (la, lb) = (svc_a.logger("a"), svc_b.logger("b"));
  with_log_scope([("secret_a", "va"), ("secret_b", "vb"), ("shared", "ok")], || {
    la.info(vec!["a1".into()]);
    lb.info(vec!["b1".into()]);
    la.info(vec!["a2".into()]);
    lb.info(vec!["b2".into()]);
  });
  let (ra, rb) = (rec_a.snapshot(), rec_b.snapshot());
  assert!(Arc::ptr_eq(&ra[0].bindings, &ra[1].bindings) && Arc::ptr_eq(&rb[0].bindings, &rb[1].bindings) && !Arc::ptr_eq(&ra[0].bindings, &rb[0].bindings));
  assert_eq!((ra[0].bindings.get("secret_a"), ra[0].bindings.get("secret_b")), (Some(&LogValue::from("[A]")), Some(&LogValue::from("vb"))));
  assert_eq!((rb[0].bindings.get("secret_a"), rb[0].bindings.get("secret_b")), (Some(&LogValue::from("va")), None));
}

#[test]
fn logger_service_implements_cordis_core_service_and_scoped_exporter_disposal() {
  use std::sync::atomic::{AtomicUsize, Ordering};

  use cordis_core::{Component, Context, EffectOutput, Inject, Service};
  use cordis_logger::{Exporter, LoggerService};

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
fn timed_spans_sync_nested_unwind_disabled_redacted_and_async_lifecycle() {
  use cordis_logger::LoggerType;

  // 1. Sync SpanGuard: normal exit, nested scopes, early return, and panic unwind.
  let (svc, rec) = service_with_rec(LoggerLevel::Trace);
  let log = svc.logger("span:svc");

  {
    let _outer = log.span("outer.op", [("req_id", "r-1")]);
    log.info(vec!["in-outer".into()]);
    {
      let _inner = log.span_at(LoggerType::Debug, LoggerLevel::Debug.as_u8(), "inner.op", [("step", "db")]);
      log.debug(vec!["in-inner".into()]);
    }
    log.info(vec!["after-inner".into()]);
  }
  log.info(vec!["outside".into()]);

  let early = |early_exit: bool| -> &'static str {
    let _g = log.span("early.op", [("flag", early_exit)]);
    if early_exit {
      return "early";
    }
    "normal"
  };
  assert_eq!(early(true), "early");

  let panic_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
    let _g = log.span("panic.op", [("stage", "boom")]);
    panic!("span unwind");
  }));
  assert!(panic_res.is_err());
  assert!(LogScope::current().is_empty());

  let recs = rec.snapshot();
  // Expected order: in-outer, in-inner, inner.op(close), after-inner, outer.op(close), outside, early.op(close), panic.op(close)
  assert_eq!(recs.len(), 8);
  assert_eq!((recs[0].bindings.get("req_id"), recs[0].bindings.get("span")), (Some(&LogValue::from("r-1")), Some(&LogValue::from("outer.op"))));
  assert_eq!(
    (recs[1].bindings.get("req_id"), recs[1].bindings.get("step"), recs[1].bindings.get("span")),
    (Some(&LogValue::from("r-1")), Some(&LogValue::from("db")), Some(&LogValue::from("inner.op")))
  );
  assert_eq!(recs[2].kind, LoggerType::Debug);
  assert_eq!(recs[2].bindings.get("span"), Some(&LogValue::from("inner.op")));
  assert_eq!(recs[2].bindings.get("req_id"), Some(&LogValue::from("r-1")));
  assert_eq!(recs[2].bindings.get("step"), Some(&LogValue::from("db")));
  assert!(matches!(recs[2].bindings.get("duration_ms"), Some(LogValue::Uint(_))));
  assert_eq!((recs[3].bindings.get("req_id"), recs[3].bindings.get("step"), recs[3].bindings.get("span")), (Some(&LogValue::from("r-1")), None, Some(&LogValue::from("outer.op"))));
  assert_eq!((recs[4].kind, recs[4].bindings.get("span"), recs[4].bindings.get("req_id")), (LoggerType::Info, Some(&LogValue::from("outer.op")), Some(&LogValue::from("r-1"))));
  assert!(matches!(recs[4].bindings.get("duration_ms"), Some(LogValue::Uint(_))));
  assert!(recs[5].bindings.is_empty());
  assert_eq!((recs[6].bindings.get("span"), recs[6].bindings.get("flag")), (Some(&LogValue::from("early.op")), Some(&LogValue::Bool(true))));
  assert!(matches!(recs[6].bindings.get("duration_ms"), Some(LogValue::Uint(_))));
  assert_eq!((recs[7].bindings.get("span"), recs[7].bindings.get("stage")), (Some(&LogValue::from("panic.op")), Some(&LogValue::from("boom"))));
  assert!(matches!(recs[7].bindings.get("duration_ms"), Some(LogValue::Uint(_))));

  // 2. Disabled span level skips completion log while keeping scope fields for inner error logs.
  let (svc_err, rec_err) = service_with_rec(LoggerLevel::Error);
  let err_log = svc_err.logger("quiet");
  {
    let _g = err_log.span_at(LoggerType::Debug, LoggerLevel::Debug.as_u8(), "hidden.span", [("tenant", "acme")]);
    err_log.error(vec!["inner-failure".into()]);
  }
  let err_recs = rec_err.snapshot();
  assert_eq!(err_recs.len(), 1);
  assert_eq!(err_recs[0].args, vec![LogValue::from("inner-failure")]);
  assert_eq!((err_recs[0].bindings.get("tenant"), err_recs[0].bindings.get("span")), (Some(&LogValue::from("acme")), Some(&LogValue::from("hidden.span"))));

  // 3. Redaction applies automatically to span fields and completion logs.
  let (svc_red, rec_red) = service_with_rec(LoggerLevel::Info);
  svc_red.set_redact_config(RedactConfig::new(["secret"]).with_censor("[MASK]"));
  let red_log = svc_red.logger("sec");
  {
    let _g = red_log.span("auth.check", [("secret", "top-secret"), ("user", "alice")]);
    red_log.info(vec!["inside".into()]);
  }
  let red_recs = rec_red.snapshot();
  assert_eq!(red_recs.len(), 2);
  for m in &red_recs {
    assert_eq!((m.bindings.get("secret"), m.bindings.get("user")), (Some(&LogValue::from("[MASK]")), Some(&LogValue::from("alice"))));
  }

  // 4. Async TimedFuture: normal completion across yields + cancelled future drop.
  let (svc_async, rec_async) = service_with_rec(LoggerLevel::Trace);
  let alog = svc_async.logger("async:svc");
  let l1 = alog.clone();
  let mut completed_fut = alog.instrument_span("async.ok", [("req", "a-1")], async move {
    l1.info(vec!["before-yield".into()]);
    YieldOnce(false).await;
    l1.info(vec!["after-yield".into()]);
    42usize
  });
  assert_eq!(poll_once(&mut completed_fut), Poll::Pending);
  assert_eq!(poll_once(&mut completed_fut), Poll::Ready(42));
  drop(completed_fut); // Must NOT emit a second log after Ready.

  let l2 = alog.clone();
  let mut cancelled_fut = alog.instrument_span_at(LoggerType::Warn, LoggerLevel::Warn.as_u8(), "async.cancel", [("req", "a-2")], async move {
    l2.info(vec!["started".into()]);
    YieldOnce(false).await;
    l2.info(vec!["never-reached".into()]);
  });
  assert_eq!(poll_once(&mut cancelled_fut), Poll::Pending);
  drop(cancelled_fut);

  let arecs = rec_async.snapshot();
  assert_eq!(arecs.len(), 5);
  assert_eq!((arecs[0].bindings.get("req"), arecs[0].bindings.get("span")), (Some(&LogValue::from("a-1")), Some(&LogValue::from("async.ok"))));
  assert_eq!((arecs[1].bindings.get("req"), arecs[1].bindings.get("span")), (Some(&LogValue::from("a-1")), Some(&LogValue::from("async.ok"))));
  assert_eq!((arecs[2].bindings.get("span"), arecs[2].bindings.get("cancelled")), (Some(&LogValue::from("async.ok")), None));
  assert!(matches!(arecs[2].bindings.get("duration_ms"), Some(LogValue::Uint(_))));
  assert_eq!(arecs[3].args, vec![LogValue::from("started")]);
  assert_eq!(
    (arecs[4].kind, arecs[4].bindings.get("span"), arecs[4].bindings.get("req"), arecs[4].bindings.get("cancelled")),
    (LoggerType::Warn, Some(&LogValue::from("async.cancel")), Some(&LogValue::from("a-2")), Some(&LogValue::Bool(true)))
  );
  assert!(matches!(arecs[4].bindings.get("duration_ms"), Some(LogValue::Uint(_))));
}

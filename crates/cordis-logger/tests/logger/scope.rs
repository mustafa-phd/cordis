use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

#[cfg(feature = "json")]
use cordis_logger::render_json;
use cordis_logger::{DEFAULT_REDACT_CENSOR, ExporterConfig, LogScope, LogScopeFutureExt, LogValue, LoggerLevel, Message, RedactConfig, WithLogScope, with_log_scope};

use crate::common::{RecordingExporter, service_clean};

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

fn yield_once() -> YieldOnce {
  YieldOnce(false)
}

fn poll_once<F: Future + Unpin>(fut: &mut F) -> Poll<F::Output> {
  let mut cx = Context::from_waker(Waker::noop());
  Pin::new(fut).poll(&mut cx)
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

#[test]
fn interleaved_not_unpin_futures_have_zero_cross_contamination() {
  let svc = service_clean();
  let rec = Arc::new(RecordingExporter::new(ExporterConfig::new().with_default_level(LoggerLevel::Info.as_u8())));
  svc.register_exporter(Arc::clone(&rec) as _);
  let logger = svc.logger("http");

  // Both async blocks borrow a local `String` across `.await`, making them `!Unpin`.
  let logger_a = logger.clone();
  let mut fut_a = async move {
    let local = String::from("alpha");
    let borrowed = local.as_str();
    logger_a.info(vec![LogValue::from(format!("start-{borrowed}"))]);
    yield_once().await;
    logger_a.info(vec![LogValue::from(format!("mid-{borrowed}"))]);
    yield_once().await;
    logger_a.info(vec![LogValue::from(format!("end-{borrowed}"))]);
    borrowed.len()
  }
  .with_log_scope([("request_id", "req-a"), ("tenant", "acme")]);

  let logger_b = logger.clone();
  let mut fut_b = async move {
    let local = String::from("beta");
    let borrowed = local.as_str();
    logger_b.info(vec![LogValue::from(format!("start-{borrowed}"))]);
    yield_once().await;
    logger_b.info(vec![LogValue::from(format!("end-{borrowed}"))]);
    borrowed.len()
  }
  .with_log_scope([("request_id", "req-b"), ("region", "eu")]);

  // Interleave polls on the same thread, plus unscoped logs in between.
  assert_eq!(poll_once(&mut fut_a), Poll::Pending);
  logger.info(vec!["unscoped-1".into()]);
  assert_eq!(poll_once(&mut fut_b), Poll::Pending);
  assert_eq!(poll_once(&mut fut_a), Poll::Pending);
  assert_eq!(poll_once(&mut fut_b), Poll::Ready(4));
  logger.info(vec!["unscoped-2".into()]);
  assert_eq!(poll_once(&mut fut_a), Poll::Ready(5));

  let records = rec.snapshot();
  assert_eq!(records.len(), 7);

  let by_msg = |text: &str| records.iter().find(|m| m.args.first().and_then(LogValue::as_str) == Some(text)).unwrap();

  for label in ["start-alpha", "mid-alpha", "end-alpha"] {
    let b = &by_msg(label).bindings;
    assert_eq!(b.get("request_id"), Some(&LogValue::from("req-a")), "{label}");
    assert_eq!(b.get("tenant"), Some(&LogValue::from("acme")), "{label}");
    assert_eq!(b.get("region"), None, "{label} must not see fut_b fields");
  }

  for label in ["start-beta", "end-beta"] {
    let b = &by_msg(label).bindings;
    assert_eq!(b.get("request_id"), Some(&LogValue::from("req-b")), "{label}");
    assert_eq!(b.get("region"), Some(&LogValue::from("eu")), "{label}");
    assert_eq!(b.get("tenant"), None, "{label} must not see fut_a fields");
  }

  for label in ["unscoped-1", "unscoped-2"] {
    assert!(by_msg(label).bindings.is_empty(), "{label} must remain unscoped");
  }
}

#[test]
fn binding_precedence_static_outer_inner_and_explicit_fields() {
  let svc = service_clean();
  let rec = Arc::new(RecordingExporter::new(ExporterConfig::new().with_default_level(LoggerLevel::Info.as_u8())));
  svc.register_exporter(Arc::clone(&rec) as _);

  let child = svc.logger("svc").child([
    ("shared".to_owned(), LogValue::from("static")),
    ("only_static".to_owned(), LogValue::from("s")),
    ("override_outer".to_owned(), LogValue::from("static")),
    ("override_inner".to_owned(), LogValue::from("static")),
  ]);

  // Synchronous nested scopes
  with_log_scope([("shared", "outer"), ("override_outer", "outer"), ("override_inner", "outer"), ("only_outer", "o")], || {
    with_log_scope([("shared", "inner"), ("override_inner", "inner"), ("only_inner", "i")], || {
      child.info_fields(vec!["sync".into()], [("shared", LogValue::from("explicit")), ("only_explicit", LogValue::from("e"))]);
    });
    // Inner scope must be popped; outer remains active.
    child.info(vec!["after-inner".into()]);
  });

  // Async nested scopes
  let child_async = child.clone();
  block_on(
    async move {
      let inner_logger = child_async.clone();
      async move {
        yield_once().await;
        inner_logger.info_fields(vec!["async".into()], [("shared", LogValue::from("explicit")), ("only_explicit", LogValue::from("e"))]);
      }
      .with_log_scope([("shared", "inner"), ("override_inner", "inner"), ("only_inner", "i")])
      .await;
    }
    .with_log_scope([("shared", "outer"), ("override_outer", "outer"), ("override_inner", "outer"), ("only_outer", "o")]),
  );

  // Outside all scopes, only static bindings remain.
  child.info(vec!["outside".into()]);

  let records = rec.snapshot();
  assert_eq!(records.len(), 4);

  for idx in [0, 2] {
    let b = &records[idx].bindings;
    assert_eq!(b.get("only_static"), Some(&LogValue::from("s")));
    assert_eq!(b.get("only_outer"), Some(&LogValue::from("o")));
    assert_eq!(b.get("only_inner"), Some(&LogValue::from("i")));
    assert_eq!(b.get("only_explicit"), Some(&LogValue::from("e")));
    assert_eq!(b.get("override_outer"), Some(&LogValue::from("outer")));
    assert_eq!(b.get("override_inner"), Some(&LogValue::from("inner")));
    assert_eq!(b.get("shared"), Some(&LogValue::from("explicit")));
  }

  let after_inner = &records[1].bindings;
  assert_eq!(after_inner.get("shared"), Some(&LogValue::from("outer")));
  assert_eq!(after_inner.get("only_inner"), None);

  let outside = &records[3].bindings;
  assert_eq!(outside.get("shared"), Some(&LogValue::from("static")));
  assert_eq!(outside.get("only_outer"), None);
}

#[test]
fn redact_config_censors_and_removes_ambient_scope_fields() {
  // Censor mode
  let svc = service_clean();
  svc.set_redact_config(RedactConfig::new(["authorization", "user.password"]));
  let rec = Arc::new(RecordingExporter::new(ExporterConfig::new().with_default_level(LoggerLevel::Info.as_u8())));
  svc.register_exporter(Arc::clone(&rec) as _);
  let logger = svc.logger("auth");

  with_log_scope([("authorization", "Bearer secret"), ("user.password", "hunter2"), ("request_id", "r-1")], || {
    logger.info(vec!["censor-sync".into()]);
  });

  let logger_async = logger.clone();
  block_on(
    async move {
      yield_once().await;
      logger_async.info(vec!["censor-async".into()]);
    }
    .with_log_scope([("authorization", "Bearer secret2"), ("request_id", "r-2")]),
  );

  let records = rec.snapshot();
  assert_eq!(records.len(), 2);
  assert_eq!(records[0].bindings.get("authorization"), Some(&LogValue::from(DEFAULT_REDACT_CENSOR)));
  assert_eq!(records[0].bindings.get("user.password"), Some(&LogValue::from(DEFAULT_REDACT_CENSOR)));
  assert_eq!(records[0].bindings.get("request_id"), Some(&LogValue::from("r-1")));
  assert_eq!(records[1].bindings.get("authorization"), Some(&LogValue::from(DEFAULT_REDACT_CENSOR)));
  assert_eq!(records[1].bindings.get("request_id"), Some(&LogValue::from("r-2")));

  // Remove mode
  svc.set_redact_config(RedactConfig::new(["token", "api.*"]).with_remove(true));
  with_log_scope([("token", "tok-123"), ("api.secret", "s-999"), ("tenant", "acme")], || {
    logger.info(vec!["remove-sync".into()]);
  });

  let records = rec.snapshot();
  assert_eq!(records.len(), 3);
  assert_eq!(records[2].bindings.get("token"), None);
  assert_eq!(records[2].bindings.get("api.secret"), None);
  assert_eq!(records[2].bindings.get("tenant"), Some(&LogValue::from("acme")));
}

#[test]
fn panics_in_sync_and_async_scopes_restore_stack_cleanly() {
  let svc = service_clean();
  let rec = Arc::new(RecordingExporter::new(ExporterConfig::new().with_default_level(LoggerLevel::Info.as_u8())));
  svc.register_exporter(Arc::clone(&rec) as _);
  let logger = svc.logger("panic");

  // Panic inside nested sync scope restores outer scope and then empty stack.
  with_log_scope([("outer", "keep")], || {
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
      with_log_scope([("inner", "leaked")], || {
        panic!("sync boom");
      });
    }));
    assert!(res.is_err());
    logger.info(vec!["after-sync-panic".into()]);
  });
  assert!(LogScope::current().is_empty());

  // Panic inside WithLogScope::poll restores stack cleanly.
  let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
    let mut fut = WithLogScope::new(
      async {
        yield_once().await;
        panic!("async boom");
      },
      LogScope::new([("async_scope", "leaked")]),
    );
    assert_eq!(poll_once(&mut fut), Poll::Pending);
    let _ = poll_once(&mut fut);
  }));
  assert!(res.is_err());
  assert!(LogScope::current().is_empty());

  logger.info(vec!["after-async-panic".into()]);

  let records = rec.snapshot();
  assert_eq!(records.len(), 2);
  assert_eq!(records[0].bindings.get("outer"), Some(&LogValue::from("keep")));
  assert_eq!(records[0].bindings.get("inner"), None);
  assert!(records[1].bindings.is_empty());
}

#[test]
fn current_scope_instrument_propagates_to_detached_context_and_preserves_wire_format() {
  let svc = service_clean();
  let rec = Arc::new(RecordingExporter::new(ExporterConfig::new().with_default_level(LoggerLevel::Info.as_u8())));
  svc.register_exporter(Arc::clone(&rec) as _);
  let logger = svc.logger("detached");

  assert!(LogScope::current().is_empty());

  // Capture merged nested scope.
  let captured = with_log_scope([("request_id", "req-42"), ("stage", "outer")], || with_log_scope([("stage", "inner"), ("attempt", "2")], LogScope::current));
  assert!(LogScope::current().is_empty());
  assert_eq!(captured.fields().get("request_id"), Some(&LogValue::from("req-42")));
  assert_eq!(captured.fields().get("stage"), Some(&LogValue::from("inner")));
  assert_eq!(captured.fields().get("attempt"), Some(&LogValue::from("2")));

  // Poll instrumented future outside the original scope (and on a separate thread on native).
  let logger_detached = logger.clone();
  let detached_fut = captured.instrument(async move {
    yield_once().await;
    logger_detached.info(vec!["detached-work".into()]);
  });

  #[cfg(not(target_arch = "wasm32"))]
  std::thread::spawn(move || block_on(detached_fut)).join().unwrap();
  #[cfg(target_arch = "wasm32")]
  block_on(detached_fut);

  let records = rec.snapshot();
  assert_eq!(records.len(), 1);
  let msg = &records[0];
  assert_eq!(msg.bindings.get("request_id"), Some(&LogValue::from("req-42")));
  assert_eq!(msg.bindings.get("stage"), Some(&LogValue::from("inner")));
  assert_eq!(msg.bindings.get("attempt"), Some(&LogValue::from("2")));

  // Wire compatibility: postcard round-trip and JSON output.
  let encoded = msg.to_postcard().expect("postcard encode");
  let decoded = Message::from_postcard(&encoded).expect("postcard decode");
  assert_eq!(decoded, **msg);

  #[cfg(feature = "json")]
  {
    let json = render_json(msg);
    let parsed: serde_json::Value = serde_json::from_str(&json).expect("valid json");
    assert_eq!(parsed["request_id"], "req-42");
    assert_eq!(parsed["stage"], "inner");
    assert_eq!(parsed["attempt"], "2");
    assert_eq!(parsed["msg"], "detached-work");
  }
}

fn enter_depth(depth: usize, f: &mut dyn FnMut()) {
  if depth == 0 {
    f();
    return;
  }
  let key = format!("k{depth}");
  let val = format!("v{depth}");
  with_log_scope([(key, val), ("depth".to_owned(), depth.to_string()), ("secret".to_owned(), format!("s{depth}"))], || {
    enter_depth(depth - 1, f);
  });
}

#[test]
fn current_scope_shares_arc_pointer_across_repeated_calls_at_depths_1_2_4_8() {
  for depth in [1usize, 2, 4, 8] {
    enter_depth(depth, &mut || {
      let a = LogScope::current();
      let b = LogScope::current();
      let c = LogScope::current();
      assert!(std::ptr::eq(a.fields(), b.fields()), "depth {depth}: repeated LogScope::current must share Arc");
      assert!(std::ptr::eq(b.fields(), c.fields()), "depth {depth}: repeated LogScope::current must share Arc");
      assert_eq!(a.fields().get("depth"), Some(&LogValue::from("1")));
      assert_eq!(a.fields().get(&format!("k{depth}")), Some(&LogValue::from(format!("v{depth}"))));
      assert_eq!(a.fields().get("k1"), Some(&LogValue::from("v1")));
    });
  }
  assert!(LogScope::current().is_empty());
}

#[test]
fn repeated_logs_in_nested_scopes_share_bindings_arc_with_and_without_redaction() {
  let svc = service_clean();
  let rec = Arc::new(RecordingExporter::new(ExporterConfig::new().with_default_level(LoggerLevel::Info.as_u8())));
  svc.register_exporter(Arc::clone(&rec) as _);
  let logger = svc.logger("nested");

  for depth in [1usize, 2, 4, 8] {
    enter_depth(depth, &mut || {
      // Without RedactConfig: repeated logs reuse top cumulative frame Arc.
      svc.set_redact_config(RedactConfig::default());
      logger.info(vec!["raw-1".into()]);
      logger.info(vec!["raw-2".into()]);

      // With RedactConfig (censor): repeated logs reuse cached redacted Arc.
      svc.set_redact_config(RedactConfig::new(["secret"]).with_censor("[MASK]"));
      logger.info(vec!["censor-1".into()]);
      logger.info(vec!["censor-2".into()]);

      // Updating RedactConfig (remove) invalidates cache immediately and caches new Arc.
      svc.set_redact_config(RedactConfig::new(["secret"]).with_remove(true));
      logger.info(vec!["remove-1".into()]);
      logger.info(vec!["remove-2".into()]);
    });
  }

  let recs = rec.snapshot();
  assert_eq!(recs.len(), 4 * 6);
  for (i, depth) in [1usize, 2, 4, 8].into_iter().enumerate() {
    let base = i * 6;
    assert!(Arc::ptr_eq(&recs[base].bindings, &recs[base + 1].bindings), "depth {depth}: raw logs must share Arc");
    assert_eq!(recs[base].bindings.get("secret"), Some(&LogValue::from("s1")));

    assert!(Arc::ptr_eq(&recs[base + 2].bindings, &recs[base + 3].bindings), "depth {depth}: censored logs must share Arc");
    assert!(!Arc::ptr_eq(&recs[base].bindings, &recs[base + 2].bindings), "depth {depth}: censored Arc must differ from raw Arc");
    assert_eq!(recs[base + 2].bindings.get("secret"), Some(&LogValue::from("[MASK]")));

    assert!(Arc::ptr_eq(&recs[base + 4].bindings, &recs[base + 5].bindings), "depth {depth}: removed logs must share Arc");
    assert!(!Arc::ptr_eq(&recs[base + 2].bindings, &recs[base + 4].bindings), "depth {depth}: remove update must invalidate cache");
    assert_eq!(recs[base + 4].bindings.get("secret"), None);
    assert_eq!(recs[base + 4].bindings.get(&format!("k{depth}")), Some(&LogValue::from(format!("v{depth}"))));
  }
}

#[test]
fn child_logger_caches_merged_scope_bindings_and_invalidates_on_all_changes() {
  use std::collections::BTreeMap;

  let svc = service_clean();
  let rec = Arc::new(RecordingExporter::new(ExporterConfig::new().with_default_level(LoggerLevel::Info.as_u8())));
  svc.register_exporter(Arc::clone(&rec) as _);

  let mut child = svc.logger("child").child([("service".to_owned(), LogValue::from("api")), ("token".to_owned(), LogValue::from("child-tok"))]);

  with_log_scope([("request_id", "req-1"), ("scope_secret", "s-1")], || {
    // Repeated logs in same scope share cached merged Arc.
    child.info(vec!["s1-a".into()]);
    child.info(vec!["s1-b".into()]);

    // Entering inner scope invalidates cache; repeated logs in inner scope share new Arc.
    with_log_scope([("span_id", "sp-1")], || {
      child.info(vec!["inner-a".into()]);
      child.info(vec!["inner-b".into()]);
    });

    // Exiting inner scope invalidates inner cache; outer scope logs see only outer fields.
    child.info(vec!["back-outer-a".into()]);
    child.info(vec!["back-outer-b".into()]);

    // Panic unwind inside nested scope invalidates cleanly.
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
      with_log_scope([("leaked", "yes")], || {
        child.info(vec!["before-panic".into()]);
        panic!("child scope panic");
      });
    }));
    child.info(vec!["after-panic".into()]);

    // Mutating Logger.bindings invalidates cache immediately (even across drop/realloc).
    child.bindings = Arc::new(BTreeMap::from([("service".to_owned(), LogValue::from("api-v2")), ("token".to_owned(), LogValue::from("child-tok-2"))]));
    child.info(vec!["mutated-a".into()]);
    child.info(vec!["mutated-b".into()]);

    // Updating RedactConfig invalidates cache immediately.
    svc.set_redact_config(RedactConfig::new(["token", "scope_secret"]).with_censor("***"));
    child.info(vec!["redacted-a".into()]);
    child.info(vec!["redacted-b".into()]);
  });

  // Exiting outer scope restores static redacted bindings without scope fields.
  child.info(vec!["outside-a".into()]);
  child.info(vec!["outside-b".into()]);

  let recs = rec.snapshot();
  assert_eq!(recs.len(), 14);

  // 0,1: outer scope
  assert!(Arc::ptr_eq(&recs[0].bindings, &recs[1].bindings));
  assert_eq!(recs[0].bindings.get("service"), Some(&LogValue::from("api")));
  assert_eq!(recs[0].bindings.get("request_id"), Some(&LogValue::from("req-1")));

  // 2,3: inner scope
  assert!(Arc::ptr_eq(&recs[2].bindings, &recs[3].bindings));
  assert!(!Arc::ptr_eq(&recs[0].bindings, &recs[2].bindings));
  assert_eq!(recs[2].bindings.get("span_id"), Some(&LogValue::from("sp-1")));

  // 4,5: back to outer scope
  assert!(Arc::ptr_eq(&recs[4].bindings, &recs[5].bindings));
  assert!(!Arc::ptr_eq(&recs[2].bindings, &recs[4].bindings));
  assert_eq!(recs[4].bindings.get("span_id"), None);

  // 6: before panic, 7: after panic
  assert_eq!(recs[6].bindings.get("leaked"), Some(&LogValue::from("yes")));
  assert_eq!(recs[7].bindings.get("leaked"), None);
  assert!(!Arc::ptr_eq(&recs[6].bindings, &recs[7].bindings));

  // 8,9: after Logger.bindings mutation
  assert!(Arc::ptr_eq(&recs[8].bindings, &recs[9].bindings));
  assert!(!Arc::ptr_eq(&recs[7].bindings, &recs[8].bindings));
  assert_eq!(recs[8].bindings.get("service"), Some(&LogValue::from("api-v2")));
  assert_eq!(recs[8].bindings.get("token"), Some(&LogValue::from("child-tok-2")));

  // 10,11: after set_redact_config
  assert!(Arc::ptr_eq(&recs[10].bindings, &recs[11].bindings));
  assert!(!Arc::ptr_eq(&recs[8].bindings, &recs[10].bindings));
  assert_eq!(recs[10].bindings.get("token"), Some(&LogValue::from("***")));
  assert_eq!(recs[10].bindings.get("scope_secret"), Some(&LogValue::from("***")));

  // 12,13: outside all scopes
  assert!(Arc::ptr_eq(&recs[12].bindings, &recs[13].bindings));
  assert!(!Arc::ptr_eq(&recs[10].bindings, &recs[12].bindings));
  assert_eq!(recs[12].bindings.get("request_id"), None);
  assert_eq!(recs[12].bindings.get("token"), Some(&LogValue::from("***")));
}

#[test]
fn two_logger_services_with_matching_redact_gen_isolate_cached_scope_redaction() {
  let svc_a = service_clean();
  let svc_b = service_clean();
  let rec_a = Arc::new(RecordingExporter::new(ExporterConfig::new().with_default_level(LoggerLevel::Info.as_u8())));
  let rec_b = Arc::new(RecordingExporter::new(ExporterConfig::new().with_default_level(LoggerLevel::Info.as_u8())));
  svc_a.register_exporter(Arc::clone(&rec_a) as _);
  svc_b.register_exporter(Arc::clone(&rec_b) as _);

  // Both services call set_redact_config once, so both have identical redact_gen == 1.
  svc_a.set_redact_config(RedactConfig::new(["secret_a"]).with_censor("[A]"));
  svc_b.set_redact_config(RedactConfig::new(["secret_b"]).with_remove(true));

  let log_a = svc_a.logger("svc_a");
  let log_b = svc_b.logger("svc_b");

  with_log_scope([("secret_a", "val-a"), ("secret_b", "val-b"), ("shared", "ok")], || {
    log_a.info(vec!["a1".into()]);
    log_b.info(vec!["b1".into()]);
    log_a.info(vec!["a2".into()]);
    log_b.info(vec!["b2".into()]);
  });

  let recs_a = rec_a.snapshot();
  let recs_b = rec_b.snapshot();
  assert_eq!(recs_a.len(), 2);
  assert_eq!(recs_b.len(), 2);

  // Service A censored secret_a and kept secret_b raw, reusing its own Arc across interleaved calls.
  assert!(Arc::ptr_eq(&recs_a[0].bindings, &recs_a[1].bindings));
  assert_eq!(recs_a[0].bindings.get("secret_a"), Some(&LogValue::from("[A]")));
  assert_eq!(recs_a[0].bindings.get("secret_b"), Some(&LogValue::from("val-b")));
  assert_eq!(recs_a[0].bindings.get("shared"), Some(&LogValue::from("ok")));

  // Service B removed secret_b and kept secret_a raw, reusing its own Arc across interleaved calls.
  assert!(Arc::ptr_eq(&recs_b[0].bindings, &recs_b[1].bindings));
  assert_eq!(recs_b[0].bindings.get("secret_a"), Some(&LogValue::from("val-a")));
  assert_eq!(recs_b[0].bindings.get("secret_b"), None);
  assert_eq!(recs_b[0].bindings.get("shared"), Some(&LogValue::from("ok")));

  assert!(!Arc::ptr_eq(&recs_a[0].bindings, &recs_b[0].bindings));
}

#[test]
fn logger_service_implements_cordis_core_service_and_scoped_exporter_unregisters_and_flushes_on_disposal() {
  use std::sync::atomic::{AtomicUsize, Ordering};

  use cordis_core::{Component, Context, EffectOutput, Inject, Service};
  use cordis_logger::{Exporter, LoggerService};

  struct FlushTrackingExporter {
    inner: RecordingExporter,
    flushes: AtomicUsize,
  }
  impl FlushTrackingExporter {
    fn new(config: ExporterConfig) -> Self {
      Self { inner: RecordingExporter::new(config), flushes: AtomicUsize::new(0) }
    }
    fn flushes(&self) -> usize {
      self.flushes.load(Ordering::Acquire)
    }
  }
  impl Exporter for FlushTrackingExporter {
    fn config(&self) -> ExporterConfig {
      self.inner.config()
    }
    fn export(&self, message: &Message) -> Result<(), String> {
      self.inner.export(message)
    }
    fn export_shared(&self, message: &Arc<Message>) -> Result<(), String> {
      self.inner.export_shared(message)
    }
    fn flush(&self) {
      self.flushes.fetch_add(1, Ordering::AcqRel);
    }
  }

  assert_eq!(<LoggerService as Service>::NAME, "std:logger");

  let root = Context::new();
  let svc = Arc::new(service_clean());
  let _prov = root.provide(Arc::clone(&svc)).expect("provide LoggerService");

  // Resolve via typed Service and named lookup from a child component that injects `std:logger`.
  let fiber_exp = Arc::new(FlushTrackingExporter::new(ExporterConfig::new().with_default_level(LoggerLevel::Info.as_u8())));
  let explicit_exp = Arc::new(FlushTrackingExporter::new(ExporterConfig::new().with_default_level(LoggerLevel::Info.as_u8())));
  let captured_disp = Arc::new(std::sync::Mutex::new(None));
  let captured_ctx = Arc::new(std::sync::Mutex::new(None));

  let exp_for_comp = Arc::clone(&fiber_exp);
  let explicit_for_comp = Arc::clone(&explicit_exp);
  let disp_slot = Arc::clone(&captured_disp);
  let ctx_slot = Arc::clone(&captured_ctx);

  let comp = Component::new(move |ctx: Context| {
    let resolved = ctx.service::<LoggerService>()?;
    let named = ctx.get_named::<LoggerService>("std:logger").expect("named std:logger lookup");
    assert_eq!(resolved.sequence_number(), named.sequence_number());

    let _fiber_bound = resolved.register_exporter_scoped(&ctx, Arc::clone(&exp_for_comp) as _)?;
    let explicit = resolved.register_exporter_scoped(&ctx, Arc::clone(&explicit_for_comp) as _)?;
    *disp_slot.lock().unwrap() = Some(explicit);
    *ctx_slot.lock().unwrap() = Some(ctx);
    Ok(EffectOutput::None)
  })
  .with_name("logger-plugin")
  .with_inject(Inject::empty().require::<LoggerService>());

  let fiber = root.use_component(comp).expect("mount logger plugin");
  block_on(root.flush());
  let log = svc.logger("core:test");

  // Both scoped exporters receive records while active.
  log.info(vec!["while-active".into()]);
  assert_eq!(fiber_exp.inner.len(), 1);
  assert_eq!(explicit_exp.inner.len(), 1);
  assert_eq!(fiber_exp.flushes(), 0);
  assert_eq!(explicit_exp.flushes(), 0);

  // Explicit disposal unregisters and flushes only the disposed exporter immediately.
  let explicit_disp = captured_disp.lock().unwrap().take().expect("captured disposable");
  explicit_disp.dispose_sync().expect("dispose explicit exporter");
  assert_eq!(explicit_exp.flushes(), 1);
  assert_eq!(fiber_exp.flushes(), 0);

  log.info(vec!["after-explicit-dispose".into()]);
  assert_eq!(explicit_exp.inner.len(), 1, "explicitly disposed exporter must stop receiving records");
  assert_eq!(fiber_exp.inner.len(), 2, "fiber-bound exporter remains active until fiber disposal");

  // Disposing the owning fiber automatically unregisters and flushes the remaining scoped exporter.
  block_on(fiber.dispose()).expect("dispose child fiber");
  assert_eq!(fiber_exp.flushes(), 1, "fiber disposal must flush scoped exporter exactly once");
  assert_eq!(explicit_exp.flushes(), 1, "already-disposed exporter must not flush twice");

  log.info(vec!["after-fiber-dispose".into()]);
  assert_eq!(fiber_exp.inner.len(), 2, "disposed fiber exporter must not receive post-disposal records");
  assert!(!svc.has_external_exporter(), "all scoped exporters must be removed after fiber disposal");

  // Registering against an already-disposed context fails cleanly without registering the exporter.
  let stale_ctx = captured_ctx.lock().unwrap().take().expect("captured child ctx");
  let late_exp = Arc::new(FlushTrackingExporter::new(ExporterConfig::new().with_default_level(LoggerLevel::Info.as_u8())));
  assert!(svc.register_exporter_scoped(&stale_ctx, Arc::clone(&late_exp) as _).is_err());
  assert!(!svc.has_external_exporter());
  assert_eq!(late_exp.flushes(), 0);
}

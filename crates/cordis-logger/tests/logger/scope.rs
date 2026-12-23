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
  svc.set_redact_config(RedactConfig::new(["token", "*.secret"]).with_remove(true));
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

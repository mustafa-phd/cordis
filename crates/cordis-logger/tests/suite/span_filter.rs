use std::sync::Arc;

use cordis_logger::{ExporterConfig, LogLevelFilter, LogValue, LoggerLevel, LoggerService, Span};

use crate::common::{RecordingExporter, strip_console};

#[test]
fn parse_span_filter_directives_valid_and_invalid() {
  let cfg = LogLevelFilter::parse_strict("warn,[http_request]=debug,[db_query{table=users,slow}]=trace,[{tenant=\"acme,inc\"}]=info,api[auth{role=\"admin\\\"1\"}]=trace,[bare_span]").unwrap();
  assert_eq!(cfg.default_level(), Some(LoggerLevel::Warn.as_u8()));
  assert!(cfg.has_span_directives());
  assert_eq!(cfg.span_directive_count(), 5);

  let s_http = Span::named("http_request");
  assert_eq!(cfg.effective_level_in_span("worker", Some(&s_http)), Some(LoggerLevel::Debug.as_u8()));

  let s_db = Span::named_with_fields("db_query", vec![("table", LogValue::from("users")), ("slow", LogValue::Bool(true))]);
  assert_eq!(cfg.effective_level_in_span("worker", Some(&s_db)), Some(LoggerLevel::Trace.as_u8()));

  let s_tenant = Span::named_with_fields("any_name", vec![("tenant", LogValue::from("acme,inc"))]);
  assert_eq!(cfg.effective_level_in_span("worker", Some(&s_tenant)), Some(LoggerLevel::Info.as_u8()));

  let s_auth = Span::named_with_fields("auth", vec![("role", LogValue::from("admin\"1"))]);
  assert_eq!(cfg.effective_level_in_span("api", Some(&s_auth)), Some(LoggerLevel::Trace.as_u8()));
  assert_eq!(cfg.effective_level_in_span("worker", Some(&s_auth)), Some(LoggerLevel::Warn.as_u8()));

  let s_bare = Span::named("bare_span");
  assert_eq!(cfg.effective_level_in_span("worker", Some(&s_bare)), Some(LoggerLevel::Trace.as_u8()));

  for bad in [
    "[unclosed=debug", "[span{unclosed]=debug", "[span{k=\"unterminated}]=debug", "[span{=val}]=debug", "[span{k=v}extra]=debug", "[]=debug", "[span{}]=debug", "[span]=not_a_level",
    "[span]extra=debug", "[span{a=1,a=2}]=debug", "[span{a=1,}=debug",
  ] {
    assert!(LogLevelFilter::parse_strict(bad).is_err(), "expected parse error for {bad:?}");
  }
}

#[test]
fn parse_strict_rejects_unclosed_and_unmatched_delimiters() {
  for unclosed in [
    "[unclosed", "[unclosed=debug", "api[span=debug", "{unclosed", "[span{unclosed]=debug", "[span{k=v]=debug", "\"unclosed", "[span{k=\"unterminated}]=debug", "[span{k=\"trailing\\\"}]=debug",
    "[span{k=\"a=b}]=debug", "warn,[span{k=\"val\\\"",
  ] {
    let err = LogLevelFilter::parse_strict(unclosed).expect_err(&format!("expected unclosed delimiter error for {unclosed:?}"));
    assert!(err.contains("unclosed delimiter"), "expected 'unclosed delimiter' for {unclosed:?}, got: {err}");
  }

  for (unmatched, expected) in [("span]=debug", "unmatched ']'"), ("span}=debug", "unmatched '}'"), ("[span]]=debug", "unmatched ']'"), ("[span{k=v}}]=debug", "unmatched '}'")] {
    let err = LogLevelFilter::parse_strict(unmatched).expect_err(&format!("expected unmatched delimiter error for {unmatched:?}"));
    assert!(err.contains(expected), "expected {expected:?} for {unmatched:?}, got: {err}");
  }

  // Delimiters and escaped quotes inside quoted field values remain valid.
  let cfg = LogLevelFilter::parse_strict("[span{k=\"a=b]c}d,e\\\"f\"}]=debug").unwrap();
  let matching = Span::named_with_fields("span", vec![("k", LogValue::from("a=b]c}d,e\"f"))]);
  assert_eq!(cfg.effective_level_in_span("worker", Some(&matching)), Some(LoggerLevel::Debug.as_u8()));
}

#[test]
fn span_filter_matches_span_name_fields_target_dynamic_record_and_nested_spans() {
  let svc = LoggerService::with_buffer_capacity(64);
  strip_console(&svc);
  let cap = Arc::new(RecordingExporter::new(ExporterConfig::new()));
  svc.register_exporter(cap.clone());
  let cfg = LogLevelFilter::parse_strict("warn,[http_request]=debug,[http_request{method=POST,tenant}]=trace,[{user_id=42}]=debug,api[checkout{tag=\"a,b\"}]=trace").unwrap();
  svc.set_level_filter(Some(cfg));

  let api = svc.logger("api");
  let worker = svc.logger("worker");

  // Outside any span: only warn/error pass.
  assert!(!api.is_enabled(LoggerLevel::Info.as_u8()));
  assert!(api.is_enabled(LoggerLevel::Warn.as_u8()));
  api.debug(vec!["outside-debug".into()]);
  api.warn(vec!["outside-warn".into()]);
  assert_eq!(cap.snapshot().len(), 1);
  cap.clear();

  // [http_request]=debug enables debug (not trace) inside http_request span.
  let req_span = Span::named_with_fields("http_request", vec![("method", LogValue::from("GET"))]);
  {
    let _g = req_span.enter();
    assert!(worker.is_enabled(LoggerLevel::Debug.as_u8()));
    assert!(!worker.is_enabled(LoggerLevel::Trace.as_u8()));
    worker.debug(vec!["req-debug".into()]);
    worker.trace(vec!["req-trace-suppressed".into()]);
  }
  assert_eq!(cap.snapshot().len(), 1);
  assert_eq!(cap.snapshot()[0].args[0], LogValue::from("req-debug"));
  cap.clear();

  // Dynamic Span::record activates [http_request{method=POST,tenant}]=trace once `tenant` is recorded.
  let post_span = Span::named_with_fields("http_request", vec![("method", LogValue::from("POST"))]);
  {
    let _g = post_span.enter();
    assert!(!worker.is_enabled(LoggerLevel::Trace.as_u8()));
    worker.trace(vec!["before-tenant".into()]);
    post_span.record("tenant", "acme");
    assert!(worker.is_enabled(LoggerLevel::Trace.as_u8()));
    worker.trace(vec!["after-tenant".into()]);
  }
  assert_eq!(cap.snapshot().len(), 1);
  assert_eq!(cap.snapshot()[0].args[0], LogValue::from("after-tenant"));
  cap.clear();

  // Any-span field match [{user_id=42}]=debug matches regardless of span name and integer LogValue.
  let user_span = Span::named_with_fields("background_job", vec![("user_id", LogValue::Uint(42))]);
  {
    let _g = user_span.enter();
    assert!(worker.is_enabled(LoggerLevel::Debug.as_u8()));
    worker.debug(vec!["user-42-debug".into()]);
  }
  assert_eq!(cap.snapshot().len(), 1);
  assert_eq!(cap.snapshot()[0].args[0], LogValue::from("user-42-debug"));
  cap.clear();

  // Target-scoped span directive api[checkout{tag="a,b"}]=trace matches `api` (and children like `api:v2`) but not `worker`.
  let outer = Span::named_with_fields("checkout", vec![("tag", LogValue::from("a,b"))]);
  let inner = outer.child_named("db_call");
  {
    let _g1 = outer.enter();
    let _g2 = inner.enter();
    assert!(api.is_enabled(LoggerLevel::Trace.as_u8()));
    assert!(svc.logger("api:v2").is_enabled(LoggerLevel::Trace.as_u8()));
    assert!(!worker.is_enabled(LoggerLevel::Trace.as_u8()));
    api.trace(vec!["nested-api-trace".into()]);
    worker.trace(vec!["nested-worker-suppressed".into()]);
  }
  assert_eq!(cap.snapshot().len(), 1);
  assert_eq!(cap.snapshot()[0].args[0], LogValue::from("nested-api-trace"));
}

#[test]
fn span_filter_off_override_and_per_exporter_filters() {
  let svc = LoggerService::with_buffer_capacity(0);
  strip_console(&svc);

  // Global: info default, suppress [noisy_span]=off.
  svc.set_level_filter(Some(LogLevelFilter::parse_strict("info,[noisy_span]=off").unwrap()));

  // Exporter A inherits global (no custom level_filter).
  let exp_global = Arc::new(RecordingExporter::new(ExporterConfig::new()));
  // Exporter B has its own span-scoped filter: warn default, [audit{critical=true}]=debug.
  let mut audit_cfg = ExporterConfig::new();
  audit_cfg.set_level_filter(&LogLevelFilter::parse_strict("warn,[audit{critical=true}]=debug").unwrap());
  let exp_audit = Arc::new(RecordingExporter::new(audit_cfg));
  svc.register_exporter(exp_global.clone());
  svc.register_exporter(exp_audit.clone());

  let log = svc.logger("app");

  // Inside [noisy_span]=off, global exporter suppresses even errors; audit exporter still sees warn/error.
  let noisy = Span::named("noisy_span");
  {
    let _g = noisy.enter();
    log.info(vec!["noisy-info".into()]);
    log.error(vec!["noisy-error".into()]);
  }
  assert_eq!(exp_global.snapshot().len(), 0);
  assert_eq!(exp_audit.snapshot().len(), 1);
  assert_eq!(exp_audit.snapshot()[0].args[0], LogValue::from("noisy-error"));
  exp_audit.clear();

  // Inside [audit{critical=true}], audit exporter receives debug while global exporter (info) does not.
  let audit = Span::named_with_fields("audit", vec![("critical", LogValue::Bool(true))]);
  {
    let _g = audit.enter();
    log.debug(vec!["audit-debug".into()]);
  }
  assert_eq!(exp_global.snapshot().len(), 0);
  assert_eq!(exp_audit.snapshot().len(), 1);
  assert_eq!(exp_audit.snapshot()[0].args[0], LogValue::from("audit-debug"));
}

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use cordis_logger::{Exporter, ExporterConfig, LogLevelFilter, LogValue, Logger, LoggerLevel, LoggerService, Message, Span, TraceState};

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

#[derive(Debug, Clone, PartialEq)]
struct ObservedSpanSnapshot {
  msg_text: String,
  name: Option<String>,
  span_names: Vec<String>,
  field_count: usize,
  req_id: Option<LogValue>,
  tracestate: Option<String>,
}

struct SpanInspectingExporter {
  config: ExporterConfig,
  observed: Mutex<Vec<ObservedSpanSnapshot>>,
  messages: Mutex<Vec<Message>>,
  reentrant: Option<(Logger, AtomicBool)>,
}

impl SpanInspectingExporter {
  fn new(config: ExporterConfig, reentrant_logger: Option<Logger>) -> Self {
    Self { config, observed: Mutex::new(Vec::new()), messages: Mutex::new(Vec::new()), reentrant: reentrant_logger.map(|l| (l, AtomicBool::new(false))) }
  }

  fn observed(&self) -> Vec<ObservedSpanSnapshot> {
    self.observed.lock().unwrap().clone()
  }

  fn messages(&self) -> Vec<Message> {
    self.messages.lock().unwrap().clone()
  }
}

impl Exporter for SpanInspectingExporter {
  fn config(&self) -> ExporterConfig {
    self.config.clone()
  }

  fn export(&self, msg: &Message) -> Result<(), String> {
    let cur = Span::current();
    let snap = ObservedSpanSnapshot {
      msg_text: msg.args.first().map(|v| format!("{v}")).unwrap_or_default(),
      name: cur.as_ref().and_then(|s| s.name().map(str::to_owned)),
      span_names: cur.as_ref().map(|s| s.span_names().iter().map(|n| n.as_ref().to_owned()).collect()).unwrap_or_default(),
      field_count: cur.as_ref().map(|s| s.fields().len()).unwrap_or(0),
      req_id: cur.as_ref().and_then(|s| s.field("req_id")),
      tracestate: cur.as_ref().and_then(Span::to_tracestate),
    };
    self.observed.lock().unwrap().push(snap);
    self.messages.lock().unwrap().push(msg.clone());
    if let Some((logger, entered)) = &self.reentrant
      && !entered.swap(true, Ordering::AcqRel)
    {
      logger.debug(vec!["reentrant-debug".into()]);
    }
    Ok(())
  }
}

#[test]
fn exporter_preserves_current_span_metadata_under_span_filter_and_reentrant_logging() {
  let svc = LoggerService::with_buffer_capacity(16);
  strip_console(&svc);
  svc.set_level_filter(Some(LogLevelFilter::parse("info,[req]=debug").unwrap()));

  let log = svc.logger("app");
  let inspector = Arc::new(SpanInspectingExporter::new(ExporterConfig::new(), Some(log.clone())));
  svc.register_exporter(inspector.clone());

  let ts = TraceState::parse("vendor=abc,tier=edge").unwrap();
  let parent = Span::named_with_fields("outer", vec![("env", LogValue::from("prod"))]).with_tracestate(ts);
  let child = parent.child_named_with_fields("req", vec![("req_id", LogValue::from("r-42"))]);

  {
    let _g1 = parent.enter();
    let _g2 = child.enter();
    log.debug(vec!["outer-debug".into()]);
  }

  let observed = inspector.observed();
  assert_eq!(observed.len(), 2, "expected both outer and re-entrant debug logs to pass [req]=debug");
  for (idx, expected_text) in ["outer-debug", "reentrant-debug"].into_iter().enumerate() {
    assert_eq!(observed[idx].msg_text, expected_text);
    assert_eq!(observed[idx].name.as_deref(), Some("req"));
    assert_eq!(observed[idx].span_names, vec!["outer".to_owned(), "req".to_owned()]);
    assert_eq!(observed[idx].field_count, 2);
    assert_eq!(observed[idx].req_id, Some(LogValue::from("r-42")));
    assert_eq!(observed[idx].tracestate.as_deref(), Some("vendor=abc,tier=edge"));
  }

  let msgs = inspector.messages();
  assert_eq!(msgs.len(), 2);
  for msg in &msgs {
    assert_eq!(msg.span_name.as_deref(), Some("req"));
    let names: Vec<&str> = msg.span_names.as_deref().unwrap_or(&[]).iter().map(Arc::as_ref).collect();
    assert_eq!(names, vec!["outer", "req"]);
    assert_eq!(msg.bindings.get("req_id"), Some(&LogValue::from("r-42")));
    assert_eq!(msg.bindings.get("env"), Some(&LogValue::from("prod")));
    assert_eq!(msg.tracestate.as_deref().map(TraceState::as_str), Some("vendor=abc,tier=edge"));
  }
  assert_eq!(svc.history().len(), 2);
}

#[test]
fn multi_exporter_span_filter_accuracy_and_current_span_intact() {
  let svc = LoggerService::with_buffer_capacity(0);
  strip_console(&svc);
  svc.set_level_filter(Some(LogLevelFilter::parse("info,[req]=debug").unwrap()));

  // Exporter 0: warn only (skipped for debug -> first_idx > 0).
  let skip_exp = Arc::new(RecordingExporter::new(ExporterConfig::new().with_default_level(LoggerLevel::Warn.as_u8())));
  // Exporter 1: inherits global (matches [req]=debug -> first_idx == 1).
  let first_exp = Arc::new(SpanInspectingExporter::new(ExporterConfig::new(), None));
  // Exporters 2..68: test both bitmask (<64) and overflow (>64) subsequent exporter slots.
  let mut tail_exporters = Vec::new();
  svc.register_exporter(skip_exp.clone());
  svc.register_exporter(first_exp.clone());
  for i in 0..67 {
    let mut cfg = ExporterConfig::new();
    if i % 2 == 0 {
      cfg.set_level_filter(&LogLevelFilter::parse("warn,[req{keep=true}]=debug").unwrap());
    } else {
      cfg.set_level_filter(&LogLevelFilter::parse("warn,[other]=debug").unwrap());
    }
    let exp = Arc::new(SpanInspectingExporter::new(cfg, None));
    svc.register_exporter(exp.clone());
    tail_exporters.push((i % 2 == 0, exp));
  }

  let log = svc.logger("app");
  let span = Span::named_with_fields("req", vec![("keep", LogValue::Bool(true)), ("req_id", LogValue::from("m-1"))]).with_tracestate(TraceState::parse("k=v").unwrap());
  {
    let _g = span.enter();
    log.debug(vec!["multi-debug".into()]);
  }

  assert_eq!(skip_exp.snapshot().len(), 0);
  assert_eq!(first_exp.observed().len(), 1);
  assert_eq!(first_exp.observed()[0].name.as_deref(), Some("req"));
  assert_eq!(first_exp.observed()[0].tracestate.as_deref(), Some("k=v"));
  for (should_match, exp) in &tail_exporters {
    let obs = exp.observed();
    if *should_match {
      assert_eq!(obs.len(), 1);
      assert_eq!(obs[0].name.as_deref(), Some("req"));
      assert_eq!(obs[0].field_count, 2);
      assert_eq!(obs[0].req_id, Some(LogValue::from("m-1")));
      assert_eq!(obs[0].tracestate.as_deref(), Some("k=v"));
    } else {
      assert_eq!(obs.len(), 0);
    }
  }
}

#[test]
fn panicking_exporter_does_not_corrupt_current_span_under_span_filter() {
  struct PanicExporter;
  impl Exporter for PanicExporter {
    fn config(&self) -> ExporterConfig {
      ExporterConfig::new()
    }
    fn export(&self, _: &Message) -> Result<(), String> {
      let cur = Span::current().expect("active span must be visible before panic");
      assert_eq!(cur.name(), Some("req"));
      assert_eq!(cur.field("req_id"), Some(LogValue::from("p-1")));
      panic!("simulated exporter failure");
    }
  }

  let svc = LoggerService::with_buffer_capacity(0);
  strip_console(&svc);
  svc.set_level_filter(Some(LogLevelFilter::parse("info,[req]=debug").unwrap()));
  svc.register_exporter(Arc::new(PanicExporter));

  let log = svc.logger("app");
  let span = Span::named_with_fields("req", vec![("req_id", LogValue::from("p-1"))]).with_tracestate(TraceState::parse("panic=ok").unwrap());
  {
    let _g = span.enter();
    let res = catch_unwind(AssertUnwindSafe(|| {
      log.debug(vec!["will-panic".into()]);
    }));
    assert!(res.is_err());

    let after = Span::current().expect("active span must remain intact after exporter panic");
    assert_eq!(after.name(), Some("req"));
    assert_eq!(after.span_names().iter().map(Arc::as_ref).collect::<Vec<_>>(), vec!["req"]);
    assert_eq!(after.field("req_id"), Some(LogValue::from("p-1")));
    assert_eq!(after.to_tracestate().as_deref(), Some("panic=ok"));
  }
  assert!(Span::current().is_none());
}

#[derive(Debug, PartialEq)]
struct ObservedSpan {
  msg: LogValue,
  name: Option<String>,
  span_names: Vec<String>,
  fields: Vec<(String, LogValue)>,
  tracestate: Option<String>,
}

fn observe_current_span(msg: &Message) -> ObservedSpan {
  let cur = Span::current();
  ObservedSpan {
    msg: msg.args.first().cloned().unwrap_or(LogValue::Null),
    name: cur.as_ref().and_then(|s| s.name().map(str::to_owned)),
    span_names: cur.as_ref().map(|s| s.span_names().iter().map(|n| n.to_string()).collect()).unwrap_or_default(),
    fields: cur.as_ref().map(|s| s.fields().iter().map(|(k, v)| (k.to_owned(), v.clone())).collect()).unwrap_or_default(),
    tracestate: cur.as_ref().and_then(Span::to_tracestate),
  }
}

struct InspectingExporter {
  config: ExporterConfig,
  observed: Mutex<Vec<ObservedSpan>>,
  reenter: Option<(LoggerService, AtomicBool)>,
  panic_on_export: bool,
}

impl InspectingExporter {
  fn new(config: ExporterConfig) -> Arc<Self> {
    Arc::new(Self { config, observed: Mutex::new(Vec::new()), reenter: None, panic_on_export: false })
  }

  fn with_reenter(config: ExporterConfig, svc: LoggerService) -> Arc<Self> {
    Arc::new(Self { config, observed: Mutex::new(Vec::new()), reenter: Some((svc, AtomicBool::new(false))), panic_on_export: false })
  }

  fn panicking(config: ExporterConfig) -> Arc<Self> {
    Arc::new(Self { config, observed: Mutex::new(Vec::new()), reenter: None, panic_on_export: true })
  }

  fn take_observed(&self) -> Vec<ObservedSpan> {
    std::mem::take(&mut *self.observed.lock().unwrap())
  }
}

impl Exporter for InspectingExporter {
  fn config(&self) -> ExporterConfig {
    self.config.clone()
  }

  fn export(&self, msg: &Message) -> Result<(), String> {
    if self.panic_on_export {
      panic!("exporter boom");
    }
    self.observed.lock().unwrap().push(observe_current_span(msg));
    if let Some((svc, entered)) = &self.reenter
      && !entered.swap(true, Ordering::AcqRel)
    {
      svc.logger("reentrant").debug(vec!["inner".into()]);
    }
    Ok(())
  }
}

#[test]
fn span_filter_preserves_current_span_metadata_in_exporter() {
  let svc = LoggerService::with_buffer_capacity(0);
  strip_console(&svc);
  let exp = InspectingExporter::new(ExporterConfig::new());
  svc.register_exporter(exp.clone());
  svc.set_level_filter(Some(LogLevelFilter::parse("info,[req]=debug").unwrap()));

  let log = svc.logger("app");
  let ts = TraceState::parse("vendor=abc,tier=edge").unwrap();
  let outer = Span::named_with_fields("outer", vec![("env", LogValue::from("prod"))]).with_tracestate(ts);
  let req = outer.child_named_with_fields("req", vec![("id", LogValue::Uint(7))]);
  {
    let _g1 = outer.enter();
    let _g2 = req.enter();
    req.record("tenant", "acme");
    log.debug(vec!["hello".into()]);
  }

  let observed = exp.take_observed();
  assert_eq!(observed.len(), 1);
  assert_eq!(observed[0].msg, LogValue::from("hello"));
  assert_eq!(observed[0].name.as_deref(), Some("req"));
  assert_eq!(observed[0].span_names, vec!["outer".to_owned(), "req".to_owned()]);
  assert_eq!(observed[0].tracestate.as_deref(), Some("vendor=abc,tier=edge"));
  assert!(observed[0].fields.contains(&("env".to_owned(), LogValue::from("prod"))));
  assert!(observed[0].fields.contains(&("id".to_owned(), LogValue::Uint(7))));
  assert!(observed[0].fields.contains(&("tenant".to_owned(), LogValue::from("acme"))));
}

#[test]
fn span_filter_preserves_current_span_during_reentrant_logging_and_multi_exporter() {
  let svc = LoggerService::with_buffer_capacity(0);
  strip_console(&svc);
  svc.set_level_filter(Some(LogLevelFilter::parse("info,[req]=debug").unwrap()));

  let exp_primary = InspectingExporter::with_reenter(ExporterConfig::new(), svc.clone());
  let mut admin_cfg = ExporterConfig::new();
  admin_cfg.set_level_filter(&LogLevelFilter::parse_strict("warn,[req{role=admin}]=debug").unwrap());
  let exp_admin = InspectingExporter::new(admin_cfg);
  svc.register_exporter(exp_primary.clone());
  svc.register_exporter(exp_admin.clone());

  let log = svc.logger("app");
  let ts = TraceState::parse("k=v").unwrap();

  // role=admin matches both exporters; primary also triggers a re-entrant debug log.
  let admin_span = Span::named_with_fields("req", vec![("role", LogValue::from("admin"))]).with_tracestate(ts.clone());
  {
    let _g = admin_span.enter();
    log.debug(vec!["outer-admin".into()]);
  }

  let primary_obs = exp_primary.take_observed();
  assert_eq!(primary_obs.len(), 2);
  assert_eq!(primary_obs[0].msg, LogValue::from("outer-admin"));
  assert_eq!(primary_obs[1].msg, LogValue::from("inner"));
  for obs in &primary_obs {
    assert_eq!(obs.name.as_deref(), Some("req"));
    assert_eq!(obs.span_names, vec!["req".to_owned()]);
    assert_eq!(obs.tracestate.as_deref(), Some("k=v"));
    assert!(obs.fields.contains(&("role".to_owned(), LogValue::from("admin"))));
  }

  let admin_obs = exp_admin.take_observed();
  assert_eq!(admin_obs.len(), 2);
  assert_eq!(admin_obs[0].msg, LogValue::from("inner"));
  assert_eq!(admin_obs[1].msg, LogValue::from("outer-admin"));
  for obs in &admin_obs {
    assert_eq!(obs.name.as_deref(), Some("req"));
    assert_eq!(obs.tracestate.as_deref(), Some("k=v"));
    assert!(obs.fields.contains(&("role".to_owned(), LogValue::from("admin"))));
  }

  // role=guest matches primary ([req]=debug) but NOT exp_admin ([req{role=admin}]=debug).
  let guest_span = Span::named_with_fields("req", vec![("role", LogValue::from("guest"))]).with_tracestate(ts);
  {
    let _g = guest_span.enter();
    log.debug(vec!["outer-guest".into()]);
  }
  let primary_guest = exp_primary.take_observed();
  assert_eq!(primary_guest.len(), 1);
  assert_eq!(primary_guest[0].name.as_deref(), Some("req"));
  assert!(exp_admin.take_observed().is_empty());
}

#[test]
fn span_filter_exporter_panic_preserves_current_span_metadata() {
  let svc = LoggerService::with_buffer_capacity(0);
  strip_console(&svc);
  svc.set_level_filter(Some(LogLevelFilter::parse("info,[req]=debug").unwrap()));
  svc.register_exporter(InspectingExporter::panicking(ExporterConfig::new()));

  let log = svc.logger("app");
  let ts = TraceState::parse("p=1").unwrap();
  let span = Span::named_with_fields("req", vec![("k", LogValue::from("v"))]).with_tracestate(ts);
  let _g = span.enter();

  let panicked = catch_unwind(AssertUnwindSafe(|| log.debug(vec!["boom".into()])));
  assert!(panicked.is_err());

  let cur = Span::current().expect("current span must remain active after exporter panic");
  assert_eq!(cur.name(), Some("req"));
  assert_eq!(cur.span_names().iter().map(|s| s.as_ref()).collect::<Vec<_>>(), vec!["req"]);
  assert_eq!(cur.field("k"), Some(LogValue::from("v")));
  assert_eq!(cur.to_tracestate().as_deref(), Some("p=1"));
}

#[test]
fn target_prefix_specificity_compares_span_and_target_directives() {
  let req = Span::named("req");

  // 1. [req]=debug,app:auth=off: specific target rule (len 8) beats wildcard span rule (len 0).
  let f1 = LogLevelFilter::parse_strict("[req]=debug,app:auth=off").unwrap();
  assert_eq!(f1.effective_level_in_span("app:auth", Some(&req)), Some(LoggerLevel::Off.as_u8()));
  assert_eq!(f1.effective_level_in_span("app:auth:jwt", Some(&req)), Some(LoggerLevel::Off.as_u8()));
  assert_eq!(f1.effective_level_in_span("app:other", Some(&req)), Some(LoggerLevel::Debug.as_u8()));
  assert_eq!(f1.effective_level_in_span("app:auth", None), Some(LoggerLevel::Off.as_u8()));
  assert_eq!(f1.effective_level_in_span("app:other", None), None);

  // 2. app:auth[req]=debug,app:auth=off: equal target prefix length (8 == 8) breaks tie in favor of span directive.
  let f2 = LogLevelFilter::parse_strict("app:auth[req]=debug,app:auth=off").unwrap();
  assert_eq!(f2.effective_level_in_span("app:auth", Some(&req)), Some(LoggerLevel::Debug.as_u8()));
  assert_eq!(f2.effective_level_in_span("app:auth:jwt", Some(&req)), Some(LoggerLevel::Debug.as_u8()));
  assert_eq!(f2.effective_level_in_span("app:auth", None), Some(LoggerLevel::Off.as_u8()));

  // 3. app:auth[req]=trace,app=warn: longer span target prefix (len 8) beats broader target rule (len 3).
  let f3 = LogLevelFilter::parse_strict("app:auth[req]=trace,app=warn").unwrap();
  assert_eq!(f3.effective_level_in_span("app:auth", Some(&req)), Some(LoggerLevel::Trace.as_u8()));
  assert_eq!(f3.effective_level_in_span("app:other", Some(&req)), Some(LoggerLevel::Warn.as_u8()));
  assert_eq!(f3.effective_level_in_span("app:auth", None), Some(LoggerLevel::Warn.as_u8()));

  // 4. [req]=debug,info: wildcard span rule enables unmatched targets inside span, default applies outside.
  let f4 = LogLevelFilter::parse_strict("[req]=debug,info").unwrap();
  assert_eq!(f4.effective_level_in_span("app:auth", Some(&req)), Some(LoggerLevel::Debug.as_u8()));
  assert_eq!(f4.effective_level_in_span("app:auth", None), Some(LoggerLevel::Info.as_u8()));

  // End-to-end LoggerService dispatch with [req]=debug,app:auth=off.
  let svc = LoggerService::with_buffer_capacity(0);
  strip_console(&svc);
  let exp = RecordingExporter::with_fallback();
  svc.register_exporter(exp.clone());
  svc.set_level_filter(Some(f1));

  let auth = svc.logger("app:auth");
  let other = svc.logger("app:other");
  req.in_scope(|| {
    assert!(!auth.is_enabled(LoggerLevel::Error.as_u8()));
    assert!(other.is_enabled(LoggerLevel::Debug.as_u8()));
    auth.error(vec!["auth-suppressed".into()]);
    other.debug(vec!["other-enabled".into()]);
  });
  let msgs = exp.take_messages();
  assert_eq!(msgs.len(), 1);
  assert_eq!(msgs[0].args[0], LogValue::from("other-enabled"));
}

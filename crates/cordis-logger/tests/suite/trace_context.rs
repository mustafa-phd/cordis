use std::collections::HashSet;
use std::sync::Arc;

use cordis_logger::{
  FormatOptions, Instrument as _, LogValue, LoggerLevel, LoggerService, MAX_TRACESTATE_BYTES, MAX_TRACESTATE_ENTRIES, Message, OutputFormat, Span, SpanContext, SpanEvents, TRACE_FLAG_SAMPLED,
  TimestampFormat, TraceState, encode_record,
};

use crate::common::{RecordingExporter, service_clean};

fn new_service() -> (LoggerService, Arc<RecordingExporter>) {
  let svc = service_clean();
  let exp = RecordingExporter::with_level(LoggerLevel::Trace);
  svc.register_exporter(exp.clone());
  (svc, exp)
}

#[test]
fn span_context_copy_drop_free_and_parent_span_id_lineage() {
  fn assert_copy_eq_hash<T: Copy + Eq + std::hash::Hash>(_: T) {}
  assert!(!std::mem::needs_drop::<SpanContext>());

  let root = SpanContext::generate();
  assert_copy_eq_hash(root);
  assert_eq!(root.parent_span_id(), None);
  assert!(root.is_valid());

  let child = root.child();
  assert_eq!(child.trace_id(), root.trace_id());
  assert_eq!(child.trace_flags(), root.trace_flags());
  assert_ne!(child.span_id(), root.span_id());
  assert_eq!(child.parent_span_id(), Some(root.span_id()));

  let grandchild = child.child();
  assert_eq!(grandchild.trace_id(), root.trace_id());
  assert_eq!(grandchild.parent_span_id(), Some(child.span_id()));
  assert_ne!(grandchild.parent_span_id(), Some(root.span_id()));

  // Invalid context child generates a fresh root with no parent_span_id.
  let invalid = SpanContext::new([0; 16], [1; 8], TRACE_FLAG_SAMPLED);
  let recovered = invalid.child();
  assert!(recovered.is_valid());
  assert_eq!(recovered.parent_span_id(), None);

  // Explicit with_parent_span_id handles Some(non-zero), Some([0; 8]), and None.
  let explicit = SpanContext::new([0x11; 16], [0x22; 8], TRACE_FLAG_SAMPLED).with_parent_span_id(Some([0x33; 8]));
  assert_eq!(explicit.parent_span_id(), Some([0x33; 8]));
  assert_eq!(explicit.with_parent_span_id(Some([0; 8])).parent_span_id(), None);
  assert_eq!(explicit.with_parent_span_id(None).parent_span_id(), None);

  // Hash & Eq distinguish parent_span_id.
  let mut set = HashSet::new();
  set.insert(root);
  set.insert(child);
  set.insert(SpanContext::new(child.trace_id(), child.span_id(), child.trace_flags()));
  assert_eq!(set.len(), 3);
}

#[test]
fn tracestate_parse_validate_mutate_bounds_and_roundtrip() {
  // Empty and whitespace/empty-member headers parse as empty TraceState.
  for empty in ["", "   ", " , \t , "] {
    let ts = TraceState::parse(empty).expect("valid empty tracestate");
    assert!(ts.is_empty());
    assert_eq!(ts.len(), 0);
    assert_eq!(ts.as_str(), "");
  }

  // Valid simple & multi-tenant vendor keys with OWS and empty list members.
  let parsed = TraceState::parse("  rojo=00f067aa0ba902b7 , , 123_tenant-a*b/c@sys-1=t61rcWkgMzE , k=v with space  ").expect("valid tracestate");
  assert_eq!(parsed.len(), 3);
  assert_eq!(parsed.get("rojo"), Some("00f067aa0ba902b7"));
  assert_eq!(parsed.get("123_tenant-a*b/c@sys-1"), Some("t61rcWkgMzE"));
  assert_eq!(parsed.get("k"), Some("v with space"));
  assert_eq!(parsed.get("missing"), None);
  assert_eq!(parsed.as_str(), "rojo=00f067aa0ba902b7,123_tenant-a*b/c@sys-1=t61rcWkgMzE,k=v with space");
  assert_eq!(TraceState::parse(parsed.as_str()), Some(parsed.clone()));
  assert_eq!(parsed.to_string(), parsed.as_str());
  assert_eq!(parsed.as_str().parse::<TraceState>().unwrap(), parsed);

  // Insert updates existing key and moves it to front; new key prepends to front.
  let updated = parsed.insert("k", "newval").expect("valid update");
  assert_eq!(updated.iter().collect::<Vec<_>>(), vec![("k", "newval"), ("rojo", "00f067aa0ba902b7"), ("123_tenant-a*b/c@sys-1", "t61rcWkgMzE")]);
  let prepended = updated.insert("cordis", "hop2").expect("valid insert");
  assert_eq!(prepended.iter().next(), Some(("cordis", "hop2")));
  assert_eq!(prepended.len(), 4);

  // Delete removes key; deleting absent key is a no-op.
  let deleted = prepended.delete("rojo");
  assert_eq!(deleted.get("rojo"), None);
  assert_eq!(deleted.len(), 3);
  assert_eq!(deleted.delete("nonexistent"), deleted);

  // Exact 32-entry cap accepted on parse, 33rd rejected.
  let ok_32 = (0..MAX_TRACESTATE_ENTRIES).map(|i| format!("k{i:02}=v{i:02}")).collect::<Vec<_>>().join(",");
  let ts_32 = TraceState::parse(&ok_32).expect("32 entries valid");
  assert_eq!(ts_32.len(), MAX_TRACESTATE_ENTRIES);
  let bad_33 = (0..=MAX_TRACESTATE_ENTRIES).map(|i| format!("k{i:02}=v{i:02}")).collect::<Vec<_>>().join(",");
  assert_eq!(TraceState::parse(&bad_33), None);

  // Inserting a 33rd distinct key evicts the rightmost entry; updating an existing key at 32 keeps all 32.
  let evicted = ts_32.insert("fresh", "1").expect("evict oldest");
  assert_eq!(evicted.len(), MAX_TRACESTATE_ENTRIES);
  assert_eq!(evicted.iter().next(), Some(("fresh", "1")));
  assert_eq!(evicted.get("k31"), None);
  assert_eq!(evicted.get("k30"), Some("v30"));
  let in_place = ts_32.insert("k31", "updated").expect("move existing to front");
  assert_eq!(in_place.len(), MAX_TRACESTATE_ENTRIES);
  assert_eq!(in_place.iter().next(), Some(("k31", "updated")));
  assert_eq!(in_place.get("k00"), Some("v00"));

  // Byte-length cap enforcement.
  let over_bytes = format!("a={}", "x".repeat(MAX_TRACESTATE_BYTES));
  assert_eq!(TraceState::parse(&over_bytes), None);

  // Reject malformed keys, values, duplicates, and control characters.
  let long_key = format!("{}=1", "a".repeat(257));
  let long_tenant = format!("{}@sys=1", "a".repeat(242));
  let long_system = format!("t@{}=1", "a".repeat(15));
  let long_val = format!("a={}", "v".repeat(257));
  for bad in [
    "noequals",
    "=val",
    "key=",
    "key= ",
    "Upper=1",
    "1simple=1",
    "a@1sys=1",
    "a@b@c=1",
    "@sys=1",
    "tenant@=1",
    "bad key=1",
    "k=v=2",
    "k=val\twith_tab",
    "k=val\r\n",
    "k=val\x7f",
    "k=nonasciié",
    "dup=1,dup=2",
    long_key.as_str(),
    long_tenant.as_str(),
    long_system.as_str(),
    long_val.as_str(),
  ] {
    assert_eq!(TraceState::parse(bad), None, "expected rejection for {bad:?}");
  }
  assert_eq!(TraceState::empty().insert("BadKey", "1"), None);
  assert_eq!(TraceState::empty().insert("ok", "bad=val"), None);
  assert_eq!(TraceState::empty().insert("ok", "bad,val"), None);
  assert_eq!(TraceState::empty().insert("ok", "trailing "), None);
}

#[test]
fn local_parent_child_tree_emits_parent_span_id_in_message_json_pretty_and_postcard() {
  let (svc, exp) = new_service();
  let log = svc.logger("svc:tree");
  let ts = TraceState::parse("vendor=v1,other=v2").unwrap();

  let root = Span::named("http:request").with_tracestate(ts.clone());
  assert_eq!(root.parent_span_id(), None);
  assert_eq!(root.tracestate(), Some(&ts));

  root.in_scope(|| {
    log.info(vec![LogValue::from("root-log")]);
    let child = root.child_named("db:query");
    assert_eq!(child.parent_span_id(), Some(root.span_id()));
    assert_eq!(child.tracestate(), Some(&ts));
    child.in_scope(|| {
      log.info(vec![LogValue::from("child-log")]);
      let anon_grandchild = child.child();
      assert_eq!(anon_grandchild.parent_span_id(), Some(child.span_id()));
      assert_eq!(anon_grandchild.tracestate(), Some(&ts));
      anon_grandchild.in_scope(|| {
        log.info(vec![LogValue::from("grandchild-log")]);
      });
    });
  });

  let msgs = exp.take_messages();
  assert_eq!(msgs.len(), 3);
  assert_eq!(msgs[0].parent_span_id, None);
  assert_eq!(msgs[0].tracestate.as_deref(), Some(&ts));
  assert_eq!(msgs[1].parent_span_id, Some(root.span_id()));
  assert_eq!(msgs[1].trace_id, Some(root.trace_id()));
  assert_eq!(msgs[1].tracestate.as_deref(), Some(&ts));
  assert_eq!(msgs[2].parent_span_id, msgs[1].span_id);
  assert_eq!(msgs[2].tracestate.as_deref(), Some(&ts));

  // Postcard round-trip preserves parent_span_id and tracestate.
  for m in &msgs {
    let encoded = m.to_postcard().unwrap();
    let decoded = Message::from_postcard(&encoded).unwrap();
    assert_eq!(decoded, *m);
  }

  // Pretty format omits parent_span_id for root and includes 16-char lowercase hex for child.
  let pretty_opts = FormatOptions { format: OutputFormat::Pretty, timestamps: false, timestamp_format: TimestampFormat::Iso8601, ansi: false, span_list: true };
  let root_pretty = String::from_utf8(encode_record(pretty_opts, &msgs[0]).unwrap()).unwrap();
  let child_pretty = String::from_utf8(encode_record(pretty_opts, &msgs[1]).unwrap()).unwrap();
  assert!(!root_pretty.contains("parent_span_id="));
  let expected_parent_hex: String = root.span_id().iter().map(|b| format!("{b:02x}")).collect();
  assert!(child_pretty.contains(&format!("parent_span_id={expected_parent_hex}")), "child_pretty: {child_pretty}");

  #[cfg(feature = "json")]
  {
    let json_opts = FormatOptions { format: OutputFormat::Json, timestamps: false, timestamp_format: TimestampFormat::Iso8601, ansi: false, span_list: true };
    let j_root: serde_json::Value = serde_json::from_slice(&encode_record(json_opts, &msgs[0]).unwrap()).unwrap();
    let j_child: serde_json::Value = serde_json::from_slice(&encode_record(json_opts, &msgs[1]).unwrap()).unwrap();

    assert!(j_root.get("parent_span_id").is_none());
    assert_eq!(j_root["tracestate"], "vendor=v1,other=v2");

    assert_eq!(j_child["parent_span_id"], expected_parent_hex);
    assert_eq!(j_child["parent_span_id"].as_str().unwrap().len(), 16);
    assert_eq!(j_child["tracestate"], "vendor=v1,other=v2");
  }
}

#[test]
fn remote_trace_headers_preserve_parent_span_id_tracestate_and_support_record() {
  let (svc, exp) = new_service();
  svc.set_span_events(SpanEvents::FULL);
  let log = svc.logger("http:handler");

  let remote_tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
  let remote_ts = "rojo=00f067aa0ba902b7,congo=t61rcWkgMzE";
  let remote_ctx = SpanContext::from_traceparent(remote_tp).unwrap();

  // 1. Unnamed Span::from_traceparent retains remote parent_span_id.
  let unnamed = Span::from_traceparent(remote_tp).unwrap();
  assert_eq!(unnamed.parent_span_id(), Some(remote_ctx.span_id()));
  assert_eq!(unnamed.name(), None);
  assert_eq!(unnamed.tracestate(), None);

  // 2. Named Span::from_traceparent_named accepts Span::record().
  let named_only = Span::from_traceparent_named(remote_tp, "http:named").unwrap();
  assert_eq!(named_only.parent_span_id(), Some(remote_ctx.span_id()));
  assert_eq!(named_only.name(), Some("http:named"));
  named_only.record("status", 200u64);
  assert_eq!(named_only.field("status"), Some(LogValue::Uint(200)));

  // 3. Full Span::from_trace_headers preserves remote parent_span_id, tracestate, supports record() and outbound headers.
  let span = Span::from_trace_headers(remote_tp, Some(remote_ts), "http:inbound").unwrap().with_logger(&log);
  assert_eq!(span.trace_id(), remote_ctx.trace_id());
  assert_eq!(span.parent_span_id(), Some(remote_ctx.span_id()));
  assert_ne!(span.span_id(), remote_ctx.span_id());
  assert_eq!(span.name(), Some("http:inbound"));
  assert_eq!(span.to_tracestate().as_deref(), Some(remote_ts));

  span.record("route", "/v1/orders");
  span.record("status", 201u64);

  let updated_ts = span.tracestate().unwrap().insert("cordis", "svc-a").unwrap();
  let outbound_span = span.child_named("http:downstream").with_tracestate(updated_ts);
  let (out_tp, out_ts) = outbound_span.to_trace_headers().unwrap();
  assert_eq!(SpanContext::from_traceparent(&out_tp).unwrap().trace_id(), remote_ctx.trace_id());
  assert_eq!(out_ts.as_deref(), Some("cordis=svc-a,rojo=00f067aa0ba902b7,congo=t61rcWkgMzE"));
  assert_eq!(outbound_span.parent_span_id(), Some(span.span_id()));

  span.in_scope(|| {
    log.info(vec![LogValue::from("handled")]);
  });
  drop(span);

  let msgs = exp.take_messages();
  // Lifecycle: new, enter, handled, exit, close.
  assert_eq!(msgs.len(), 5);
  let handled = msgs.iter().find(|m| m.args == vec![LogValue::from("handled")]).unwrap();
  assert_eq!(handled.parent_span_id, Some(remote_ctx.span_id()));
  assert_eq!(handled.span_name.as_deref(), Some("http:inbound"));
  assert_eq!(handled.tracestate.as_deref().map(TraceState::as_str), Some(remote_ts));
  assert_eq!(handled.bindings.get("route"), Some(&LogValue::from("/v1/orders")));
  assert_eq!(handled.bindings.get("status"), Some(&LogValue::Uint(201)));
  // Lifecycle events also retain parent_span_id and tracestate.
  for m in &msgs {
    assert_eq!(m.parent_span_id, Some(remote_ctx.span_id()));
    assert_eq!(m.tracestate.as_deref().map(TraceState::as_str), Some(remote_ts));
  }

  // 4. Malformed tracestate does not break valid traceparent in from_trace_headers (W3C spec).
  let graceful = Span::from_trace_headers(remote_tp, Some("INVALID=1"), "http:graceful").unwrap();
  assert_eq!(graceful.parent_span_id(), Some(remote_ctx.span_id()));
  assert_eq!(graceful.tracestate(), None);
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn async_instrumented_child_span_preserves_parent_span_id_and_tracestate() {
  let (svc, exp) = new_service();
  let log = svc.logger("async:tree");
  let remote_tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
  let parent = Span::from_trace_headers(remote_tp, Some("vendor=abc"), "async:parent").unwrap();
  let child = parent.child_named("async:child");
  let expected_parent_id = parent.span_id();

  async move {
    tokio::task::yield_now().await;
    log.info(vec![LogValue::from("in-task")]);
  }
  .instrument(child)
  .await;

  let msgs = exp.take_messages();
  assert_eq!(msgs.len(), 1);
  assert_eq!(msgs[0].parent_span_id, Some(expected_parent_id));
  assert_eq!(msgs[0].tracestate.as_deref().map(TraceState::as_str), Some("vendor=abc"));
}

#[test]
fn span_with_tracestate_syncs_lifecycle_metadata_and_recorded_fields() {
  let (svc, exp) = new_service();
  svc.set_span_events(SpanEvents::FULL);
  svc.set_span_event_level(LoggerLevel::Info);
  let log = svc.logger("trace:lifecycle");

  // 1. Named logger-backed span: record before & after with_tracestate.
  let span = log.span("http:req");
  span.record("before", 1u64);
  let ts = TraceState::parse("vendor=updated,k=v").unwrap();
  let span = span.with_tracestate(ts);
  span.record("after", 2u64);
  span.in_scope(|| {
    log.info(vec![LogValue::from("inside")]);
  });
  drop(span);

  let msgs = exp.take_messages();
  let events: Vec<&str> = msgs.iter().filter_map(|m| m.args.first().and_then(LogValue::as_str)).collect();
  // Exact lifecycle sequence: no spurious `close` event from `with_tracestate`.
  assert_eq!(events, vec!["new", "enter", "inside", "exit", "close"]);
  assert_eq!(msgs[0].tracestate, None);
  for m in &msgs[1..] {
    assert_eq!(m.span_name.as_deref(), Some("http:req"));
    assert_eq!(m.tracestate.as_deref().map(TraceState::as_str), Some("vendor=updated,k=v"));
    assert_eq!(m.bindings.get("before"), Some(&LogValue::Uint(1)));
    assert_eq!(m.bindings.get("after"), Some(&LogValue::Uint(2)));
  }
  assert!(msgs[4].bindings.get("time.busy").is_some());
  assert!(msgs[4].bindings.get("time.idle").is_some());

  // 2. Unnamed logger-backed span: with_tracestate creates meta, syncs lifecycle, and enables record().
  let anon = Span::root().with_logger(&log).with_tracestate(TraceState::parse("anon=1").unwrap());
  anon.record("dyn_key", "dyn_val");
  anon.in_scope(|| {});
  drop(anon);

  let anon_msgs = exp.take_messages();
  let anon_events: Vec<&str> = anon_msgs.iter().filter_map(|m| m.args.first().and_then(LogValue::as_str)).collect();
  assert_eq!(anon_events, vec!["new", "enter", "exit", "close"]);
  for m in &anon_msgs[1..] {
    assert_eq!(m.tracestate.as_deref().map(TraceState::as_str), Some("anon=1"));
    assert_eq!(m.bindings.get("dyn_key"), Some(&LogValue::from("dyn_val")));
  }

  // 3. Clearing tracestate on a logger-backed span clears it on subsequent lifecycle events while keeping recorded fields.
  let cleared = log.span("http:clear").with_tracestate(TraceState::parse("tmp=1").unwrap()).with_tracestate(TraceState::empty());
  cleared.record("kept", true);
  cleared.in_scope(|| {});
  drop(cleared);

  let cleared_msgs = exp.take_messages();
  let cleared_events: Vec<&str> = cleared_msgs.iter().filter_map(|m| m.args.first().and_then(LogValue::as_str)).collect();
  assert_eq!(cleared_events, vec!["new", "enter", "exit", "close"]);
  for m in &cleared_msgs[1..] {
    assert_eq!(m.tracestate, None);
    assert_eq!(m.bindings.get("kept"), Some(&LogValue::Bool(true)));
  }
}

#[test]
fn span_with_tracestate_preserves_shared_dynamic_fields_and_tracestate_across_clones() {
  let (svc, exp) = new_service();
  svc.set_span_events(SpanEvents::FULL);
  svc.set_span_event_level(LoggerLevel::Info);
  let log = svc.logger("trace:cloned");

  // 1. Named logger-backed span cloned before with_tracestate; record before and after on both clones.
  let span = log.span("http:cloned");
  span.record("before", 1u64);
  let sibling = span.clone();
  let ts1 = TraceState::parse("vendor=v1,k=a").unwrap();
  let updated = span.with_tracestate(ts1.clone());

  sibling.record("from_sibling", 2u64);
  updated.record("from_updated", 3u64);

  assert_eq!(updated.tracestate(), Some(&ts1));
  assert_eq!(updated.to_tracestate().as_deref(), Some("vendor=v1,k=a"));
  assert_eq!(sibling.to_tracestate().as_deref(), Some("vendor=v1,k=a"));
  assert_eq!(sibling, updated);
  for s in [&sibling, &updated] {
    assert_eq!(s.field("before"), Some(LogValue::Uint(1)));
    assert_eq!(s.field("from_sibling"), Some(LogValue::Uint(2)));
    assert_eq!(s.field("from_updated"), Some(LogValue::Uint(3)));
  }

  // Child span created from sibling inherits both updated tracestate and all recorded fields.
  let child = sibling.child_named("db:query");
  assert_eq!(child.tracestate(), Some(&ts1));
  assert_eq!(child.field("before"), Some(LogValue::Uint(1)));
  assert_eq!(child.field("from_sibling"), Some(LogValue::Uint(2)));
  assert_eq!(child.field("from_updated"), Some(LogValue::Uint(3)));

  sibling.in_scope(|| {
    log.info(vec![LogValue::from("sib-log")]);
  });
  updated.in_scope(|| {
    log.info(vec![LogValue::from("upd-log")]);
  });
  drop(updated);
  drop(sibling);

  let msgs = exp.take_messages();
  let events: Vec<&str> = msgs.iter().filter_map(|m| m.args.first().and_then(LogValue::as_str)).collect();
  assert_eq!(events, vec!["new", "enter", "sib-log", "exit", "enter", "upd-log", "exit", "close"]);
  assert_eq!(msgs[0].tracestate, None);
  for m in &msgs[1..] {
    assert_eq!(m.span_name.as_deref(), Some("http:cloned"));
    assert_eq!(m.tracestate.as_deref().map(TraceState::as_str), Some("vendor=v1,k=a"));
    assert_eq!(m.bindings.get("before"), Some(&LogValue::Uint(1)));
    assert_eq!(m.bindings.get("from_sibling"), Some(&LogValue::Uint(2)));
    assert_eq!(m.bindings.get("from_updated"), Some(&LogValue::Uint(3)));
  }

  // 2. Cloned named span with NO record() before with_tracestate, plus subsequent updates and clear.
  let span2 = log.span("http:late");
  let sib2 = span2.clone();
  let upd2 = span2.with_tracestate(ts1);
  sib2.record("late_sib", "s");
  upd2.record("late_upd", "u");

  // Second update hits Arc::get_mut on upd2.meta while DynamicSpanFields is still shared with sib2.
  let ts2 = TraceState::parse("vendor=v2").unwrap();
  let upd2 = upd2.with_tracestate(ts2.clone());
  assert_eq!(upd2.tracestate(), Some(&ts2));
  assert_eq!(sib2.to_tracestate().as_deref(), Some("vendor=v2"));
  sib2.in_scope(|| {
    log.info(vec![LogValue::from("sib2-v2")]);
  });

  // Clearing tracestate propagates to sibling scoped logs and lifecycle close without losing fields.
  let upd2 = upd2.with_tracestate(TraceState::empty());
  sib2.record("after_clear", true);
  assert_eq!(upd2.tracestate(), None);
  assert_eq!(sib2.to_tracestate(), None);
  sib2.in_scope(|| {
    log.info(vec![LogValue::from("sib2-cleared")]);
  });
  drop(upd2);
  drop(sib2);

  let msgs2 = exp.take_messages();
  let sib2_v2 = msgs2.iter().find(|m| m.args == vec![LogValue::from("sib2-v2")]).unwrap();
  assert_eq!(sib2_v2.tracestate.as_deref().map(TraceState::as_str), Some("vendor=v2"));
  assert_eq!(sib2_v2.bindings.get("late_sib"), Some(&LogValue::from("s")));
  assert_eq!(sib2_v2.bindings.get("late_upd"), Some(&LogValue::from("u")));

  let sib2_cleared = msgs2.iter().find(|m| m.args == vec![LogValue::from("sib2-cleared")]).unwrap();
  assert_eq!(sib2_cleared.tracestate, None);
  assert_eq!(sib2_cleared.bindings.get("late_sib"), Some(&LogValue::from("s")));
  assert_eq!(sib2_cleared.bindings.get("late_upd"), Some(&LogValue::from("u")));
  assert_eq!(sib2_cleared.bindings.get("after_clear"), Some(&LogValue::Bool(true)));

  let close2 = msgs2.last().unwrap();
  assert_eq!(close2.args, vec![LogValue::from("close")]);
  assert_eq!(close2.tracestate, None);
  assert_eq!(close2.bindings.get("late_sib"), Some(&LogValue::from("s")));
  assert_eq!(close2.bindings.get("late_upd"), Some(&LogValue::from("u")));
  assert_eq!(close2.bindings.get("after_clear"), Some(&LogValue::Bool(true)));

  // 3. Cloned unnamed logger-backed span gaining tracestate on one clone syncs sibling record/in_scope/close.
  let anon = Span::root().with_logger(&log);
  let anon_sib = anon.clone();
  let anon_upd = anon.with_tracestate(TraceState::parse("anon=shared").unwrap());
  anon_sib.record("sib_key", 10u64);
  anon_upd.record("upd_key", 20u64);
  anon_sib.in_scope(|| {
    log.info(vec![LogValue::from("anon-sib-log")]);
  });
  drop(anon_upd);
  drop(anon_sib);

  let anon_msgs = exp.take_messages();
  let anon_log = anon_msgs.iter().find(|m| m.args == vec![LogValue::from("anon-sib-log")]).unwrap();
  assert_eq!(anon_log.tracestate.as_deref().map(TraceState::as_str), Some("anon=shared"));
  assert_eq!(anon_log.bindings.get("sib_key"), Some(&LogValue::Uint(10)));
  assert_eq!(anon_log.bindings.get("upd_key"), Some(&LogValue::Uint(20)));
  let anon_close = anon_msgs.last().unwrap();
  assert_eq!(anon_close.args, vec![LogValue::from("close")]);
  assert_eq!(anon_close.tracestate.as_deref().map(TraceState::as_str), Some("anon=shared"));
  assert_eq!(anon_close.bindings.get("sib_key"), Some(&LogValue::Uint(10)));
  assert_eq!(anon_close.bindings.get("upd_key"), Some(&LogValue::Uint(20)));

  // 4. Cloned non-logger named span shares dynamic fields and live tracestate across clones.
  let plain = Span::named("plain:cloned");
  let plain_sib = plain.clone();
  let plain_upd = plain.with_tracestate(TraceState::parse("plain=1").unwrap());
  plain_sib.record("a", 1u64);
  plain_upd.record("b", 2u64);
  plain_sib.in_scope(|| {
    log.info(vec![LogValue::from("plain-sib")]);
  });
  let plain_msgs = exp.take_messages();
  assert_eq!(plain_msgs.len(), 1);
  assert_eq!(plain_msgs[0].tracestate.as_deref().map(TraceState::as_str), Some("plain=1"));
  assert_eq!(plain_msgs[0].bindings.get("a"), Some(&LogValue::Uint(1)));
  assert_eq!(plain_msgs[0].bindings.get("b"), Some(&LogValue::Uint(2)));
}

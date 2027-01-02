use crate::common::{ResetGuard, UNSUPPORTED_HOST_MSG, assert_unsupported, close_stream, dispatch_http, dispatch_typed, make_http_request, open_stream, pull_chunk};
use cordis_package_sdk::prelude::*;
use cordis_package_sdk::runtime::{dispatch_call, dispatch_event, run_disposers};
use cordis_package_sdk::services::http::HttpStreamOpenResponse;
use cordis_package_sdk::services::kv::{KvCompareAndSwapRequest, KvDeleteManyRequest, KvGetManyRequest, KvListKeysPageRequest, KvSetEntry, KvSetManyRequest, KvSetRequest, KvSetWithTtlRequest};
use cordis_package_sdk::services::server::{HttpStreamChunkResponse, HttpStreamRouteCloseResponse, HttpStreamRouteResponse};
#[cfg(feature = "ssr")]
use cordis_package_sdk::services::ssr::HeadElement;
use cordis_package_sdk::{HttpRequestStream as RootReqStream, HttpResponseStream as RootRespStream, KvStore as RootKvStore, Logger as RootLogger};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PluginConfig {
  greeting: String,
}
#[test]
fn local_callbacks_o1_routing_reentrancy_and_disposers() {
  let _guard = ResetGuard::new();
  assert_unsupported(provide(SERVICE_SERVER, |_, _| Ok(Vec::new())));
  assert_unsupported(provide(SERVICE_SSR, |_, _| Ok(Vec::new())));
  struct DefaultCallPlugin;
  impl CordisPlugin for DefaultCallPlugin {
    type Config = ();
    fn apply(_: ()) -> Result<(), String> {
      Ok(())
    }
  }
  register_callback_raw(SERVICE_SERVER, "health", |p| Ok([b"ok:".as_slice(), p].concat()));
  assert_eq!(DefaultCallPlugin::on_call(SERVICE_SERVER, "health", b"ping").unwrap(), b"ok:ping");
  let miss = DefaultCallPlugin::on_call(SERVICE_SERVER, "missing_route", b"").unwrap_err();
  assert!(miss.contains(SERVICE_SERVER) && miss.contains("missing_route"));
  let miss_svc = dispatch_call("unknown_svc", "op", b"").unwrap_err();
  assert!(miss_svc.contains("unknown_svc") && miss_svc.contains("op"));
  dispatch_event("unsubscribed.topic", b"").unwrap();
  for i in 0..256u32 {
    let svc = if i % 2 == 0 { SERVICE_SERVER } else { SERVICE_SSR };
    register_callback::<u32, u32, _>(svc, &format!("route_{i}"), move |x| Ok(x + i));
  }
  for i in [0u32, 1, 7, 128, 255] {
    let svc = if i % 2 == 0 { SERVICE_SERVER } else { SERVICE_SSR };
    assert_eq!(dispatch_typed::<u32, u32>(svc, &format!("route_{i}"), &10).unwrap(), 10 + i);
  }
  register_callback::<u32, u32, _>(SERVICE_SERVER, "route_0", |x| Ok(x * 100));
  assert_eq!(dispatch_typed::<u32, u32>(SERVICE_SERVER, "route_0", &4).unwrap(), 400);
  register_callback::<u32, u32, _>(SERVICE_SERVER, "outer", |x| Ok(dispatch_typed::<u32, u32>(SERVICE_SSR, "route_1", &x)? * 2));
  assert_eq!(dispatch_typed::<u32, u32>(SERVICE_SERVER, "outer", &5).unwrap(), 12);
  let bad_payload_err = dispatch_call(SERVICE_SERVER, "route_0", &[0xFF; 6]).unwrap_err();
  assert!(bad_payload_err.contains("postcard") || bad_payload_err.contains("deserialize") || bad_payload_err.contains("varint"), "unexpected decode error: {bad_payload_err}");
  register_callback(SERVICE_SERVER, "fail", |_: ()| -> Result<(), String> { Err("boom".into()) });
  assert_eq!(dispatch_typed::<(), ()>(SERVICE_SERVER, "fail", &()).unwrap_err(), "boom");
  register_callback(SERVICE_SERVER, "once", |_: ()| {
    assert!(unregister_callback(SERVICE_SERVER, "once"));
    Ok(7u32)
  });
  assert_eq!(dispatch_typed::<(), u32>(SERVICE_SERVER, "once", &()).unwrap(), 7);
  assert!(dispatch_typed::<(), u32>(SERVICE_SERVER, "once", &()).unwrap_err().contains("once"));
  register_callback(SERVICE_SERVER, "swap", |_: ()| {
    register_callback(SERVICE_SERVER, "swap", |_: ()| Ok(2u32));
    Ok(1u32)
  });
  assert_eq!((dispatch_typed::<(), u32>(SERVICE_SERVER, "swap", &()).unwrap(), dispatch_typed::<(), u32>(SERVICE_SERVER, "swap", &()).unwrap()), (1, 2));
  assert!(unregister_callback(SERVICE_SERVER, "health"));
  assert!(!unregister_callback(SERVICE_SERVER, "health"));
  let order = Arc::new(Mutex::new(Vec::new()));
  for n in [1, 2] {
    let o = Arc::clone(&order);
    on_dispose(move || o.lock().unwrap().push(n));
  }
  DefaultCallPlugin::dispose();
  assert_eq!(*order.lock().unwrap(), vec![2, 1]);
  assert!(dispatch_call(SERVICE_SERVER, "route_0", &encode(&1u32).unwrap()).unwrap_err().contains("route_0"));
  assert!(dispatch_call(SERVICE_SSR, "route_1", &encode(&1u32).unwrap()).unwrap_err().contains("route_1"));
  run_disposers();
  assert_eq!(*order.lock().unwrap(), vec![2, 1]);
}
#[test]
fn typed_server_and_ssr_callbacks_streaming_and_cleanup() {
  let _guard = ResetGuard::new();
  rpc::server::on_route("route:echo", |req| {
    let id = req.params.get("id").cloned().unwrap_or_default();
    if id == "fail" {
      return Err("simulated failure".into());
    }
    Ok(HttpResponseEnvelope::text(format!("{}:{}:{}", req.method, id, String::from_utf8_lossy(&req.body))))
  });
  let mut req = make_http_request("POST", "/items/42");
  req.params.insert("id".into(), "42".into());
  req.body = b"hello".to_vec();
  assert_eq!(dispatch_http("route:echo", &req).unwrap().body, b"POST:42:hello");
  let mut fail_req = req.clone();
  fail_req.params.insert("id".into(), "fail".into());
  assert_eq!(dispatch_http("route:echo", &fail_req).unwrap_err(), "simulated failure");
  let mut trailing = encode(&req).unwrap();
  trailing.push(0xFF);
  assert!(dispatch_call(SERVICE_SERVER, "route:echo", &trailing).unwrap_err().contains("trailing"));
  assert!(rpc::server::off_route("route:echo") && !rpc::server::off_route("route:echo") && dispatch_http("route:echo", &req).unwrap_err().contains("route:echo"));
  let streams: Arc<Mutex<BTreeMap<u64, Vec<Vec<u8>>>>> = Arc::new(Mutex::new(BTreeMap::new()));
  let closed: Arc<Mutex<Vec<u64>>> = Arc::new(Mutex::new(Vec::new()));
  let s1 = Arc::clone(&streams);
  rpc::server::on_streaming_route("route:stream", move |r| {
    s1.lock().unwrap().insert(77, vec![b"chunk-2".to_vec(), b"chunk-1".to_vec()]);
    Ok(HttpStreamRouteResponse::ok(77).initial_chunk(format!("init:{}", r.path).into_bytes()))
  });
  let s2 = Arc::clone(&streams);
  rpc::server::on_stream_chunk(move |r| {
    let mut g = s2.lock().unwrap();
    let q = g.get_mut(&r.stream_id).ok_or_else(|| format!("unknown stream {}", r.stream_id))?;
    let chunk = q.pop().unwrap_or_default();
    Ok(HttpStreamChunkResponse { chunk, eof: q.is_empty() })
  });
  let (s3, c3) = (Arc::clone(&streams), Arc::clone(&closed));
  rpc::server::on_stream_close(move |r| {
    let removed = s3.lock().unwrap().remove(&r.stream_id).is_some();
    c3.lock().unwrap().push(r.stream_id);
    Ok(HttpStreamRouteCloseResponse { closed: removed })
  });
  let open = open_stream("route:stream", &make_http_request("GET", "/events"));
  assert_eq!((open.status, open.stream_id, open.initial_chunk.as_slice(), open.eof), (200, 77, b"init:/events".as_slice(), false));
  let p1 = pull_chunk(77, Some(1024)).unwrap();
  assert_eq!((p1.chunk.as_slice(), p1.eof), (b"chunk-1".as_slice(), false));
  let p2 = pull_chunk(77, Some(1024)).unwrap();
  assert_eq!((p2.chunk.as_slice(), p2.eof), (b"chunk-2".as_slice(), true));
  assert!(close_stream(77).unwrap().closed);
  assert_eq!(*closed.lock().unwrap(), vec![77]);
  assert!(rpc::server::off_stream_chunk() && !rpc::server::off_stream_chunk() && pull_chunk(77, None).unwrap_err().contains(rpc::server::METHOD_STREAM_CHUNK));
  assert!(!close_stream(77).unwrap().closed);
  assert!(rpc::server::off_stream_close() && rpc::server::off_route("route:stream"));
  #[cfg(feature = "ssr")]
  {
    rpc::ssr::on_head_hook("head:seo", |path, title| Ok(vec![HeadElement::Meta { name: "description".into(), content: format!("{title} @ {path}") }]));
    let head_els: Vec<HeadElement> = dispatch_typed(SERVICE_SSR, "head:seo", &("/docs", "Cordis Docs")).unwrap();
    assert_eq!(head_els, vec![HeadElement::Meta { name: "description".into(), content: "Cordis Docs @ /docs".into() }]);
    rpc::ssr::on_slot_provider("slot:banner", |slot, props| {
      let (user, unread): (String, u32) = decode(&props).map_err(|e| e.to_string())?;
      Ok(format!("[{slot}] {user} ({unread})"))
    });
    let props_bytes = encode(&("alice", 3u32)).unwrap();
    let rendered: String = dispatch_typed(SERVICE_SSR, "slot:banner", &("header", props_bytes.as_slice())).unwrap();
    assert_eq!(rendered, "[header] alice (3)");
    rpc::ssr::on_slot_provider_fragment("slot:card", |slot, props| {
      let (user, _): (String, u32) = decode(&props).map_err(|e| e.to_string())?;
      Ok(ssr::FragmentBody::Nodes(vec![ssr::HtmlNode::element("section").attr("data-slot", slot).child(user)]))
    });
    let body: ssr::FragmentBody = dispatch_typed(SERVICE_SSR, "slot:card", &("hero", props_bytes.as_slice())).unwrap();
    assert_eq!(body, ssr::FragmentBody::Nodes(vec![ssr::HtmlNode::element("section").attr("data-slot", "hero").child("alice")]));
    rpc::ssr::on_template_helper("helper:upper", |args| match args.first() {
      Some(ssr::TemplateValue::String(s)) => Ok(ssr::TemplateValue::String(s.to_ascii_uppercase())),
      _ => Ok(ssr::TemplateValue::Null),
    });
    let helper_out: ssr::TemplateValue = dispatch_typed(SERVICE_SSR, "helper:upper", &vec![ssr::TemplateValue::String("cordis".into())]).unwrap();
    assert_eq!(helper_out, ssr::TemplateValue::String("CORDIS".into()));
    assert!(rpc::ssr::off_head_hook("head:seo") && !rpc::ssr::off_head_hook("head:seo"));
    assert!(rpc::ssr::off_slot_provider("slot:banner") && !rpc::ssr::off_slot_provider("slot:banner"));
    assert!(rpc::ssr::off_slot_provider("slot:card") && !rpc::ssr::off_slot_provider("slot:card"));
    assert!(rpc::ssr::off_template_helper("helper:upper") && !rpc::ssr::off_template_helper("helper:upper"));
  }
}
#[test]
fn borrowed_rpc_request_tuples_match_owned_wire_structs() {
  fn assert_parity<B: Serialize, O: Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug>(b: &B, o: &O) {
    let bb = encode(b).unwrap();
    assert_eq!(bb, encode(o).unwrap());
    assert_eq!(decode::<O>(&bb).unwrap(), *o);
  }
  let pc = encode(&42u32).unwrap();
  let batch = vec![KvSetEntry { key: "k1".into(), value: b"v1".to_vec(), ttl_ms: Some(100) }];
  assert_parity(&("/a/b",), &fs::ReadFileRequest { path: "/a/b".into() });
  assert_parity(&("/a/b",), &fs::StatRequest { path: "/a/b".into() });
  assert_parity(&("/a/b",), &fs::ReadDirRequest { path: "/a/b".into() });
  assert_parity(&("/w", b"bytes".as_slice()), &fs::WriteFileRequest { path: "/w".into(), data: b"bytes".to_vec() });
  assert_parity(&("/d", true), &fs::MkdirRequest { path: "/d".into(), recursive: true });
  assert_parity(&("/r", true, false), &fs::RemoveRequest { path: "/r".into(), recursive: true, force: false });
  assert_parity(&("/old", "/new"), &fs::RenameRequest { from: "/old".into(), to: "/new".into() });
  assert_parity(&("GET", "https://example.test/ping", &[] as &[(&str, &str)], &[] as &[u8], None::<u64>), &http::HttpRequest::get("https://example.test/ping"));
  assert_parity(&("POST", "https://example.test/raw", &[] as &[(&str, &str)], b"abc".as_slice(), None::<u64>), &http::HttpRequest::post("https://example.test/raw").body(b"abc".to_vec()));
  assert_parity(
    &("POST", "https://example.test/rpc", &[("content-type", server::POSTCARD_CONTENT_TYPE)][..], pc.as_slice(), Some(1500u64)),
    &http::HttpRequest::post("https://example.test/rpc").body_postcard(&42u32).unwrap().timeout_ms(1500),
  );
  assert_parity(&(9u64, b"abc".as_slice()), &http::HttpStreamWriteRequest { stream_id: 9, chunk: b"abc".to_vec() });
  assert_parity(&(logger::LogLevel::Trace, "sdk", "hello", &[("k", "v")][..]), &logger::LogEntry::trace("sdk", "hello").field("k", "v"));
  assert_parity(&("nightly",), &timer::NamedTimerRequest { name: "nightly".into() });
  assert_parity(&("RUST_LOG",), &env::EnvGetRequest { key: "RUST_LOG".into() });
  assert_parity(&("s", "k"), &kv::KvGetRequest { store: "s".into(), key: "k".into() });
  assert_parity(&("s",), &kv::KvListKeysRequest { store: "s".into() });
  assert_parity(&("s", "pre:"), &kv::KvListKeysPrefixRequest { store: "s".into(), prefix: "pre:".into() });
  assert_parity(&("s", Some("pre:"), Some("pre:1"), Some(25u32)), &KvListKeysPageRequest { store: "s".into(), prefix: Some("pre:".into()), cursor: Some("pre:1".into()), limit: Some(25) });
  assert_parity(&("s", "k", b"val".as_slice()), &KvSetRequest { store: "s".into(), key: "k".into(), value: b"val".to_vec() });
  assert_parity(&("s", "k", b"val".as_slice(), 5_000u64), &KvSetWithTtlRequest { store: "s".into(), key: "k".into(), value: b"val".to_vec(), ttl_ms: 5_000 });
  assert_parity(&("s", "cnt", -3i64, Some(1_000u64)), &kv::KvIncrementRequest { store: "s".into(), key: "cnt".into(), delta: -3, ttl_ms: Some(1_000) });
  assert_parity(
    &("s", "k", Some(7u64), b"val".as_slice(), Some(500u64)),
    &KvCompareAndSwapRequest { store: "s".into(), key: "k".into(), expected_version: Some(7), value: b"val".to_vec(), ttl_ms: Some(500) },
  );
  assert_parity(&("s", &["k1", "k2"][..]), &KvGetManyRequest { store: "s".into(), keys: vec!["k1".into(), "k2".into()] });
  assert_parity(&("s", batch.as_slice()), &KvSetManyRequest { store: "s".into(), entries: batch.clone() });
  assert_parity(&("s", &["k1", "k2"][..]), &KvDeleteManyRequest { store: "s".into(), keys: vec!["k1".into(), "k2".into()] });
  assert_parity(&("API_URL",), &variables::VariableGetRequest { key: "API_URL".into() });
  assert_parity(&("GET", "/items", "ev.items"), &server::RegisterRouteRequest { method: "GET".into(), path: "/items".into(), event_name: "ev.items".into() });
  #[cfg(feature = "ssr")]
  {
    assert_parity(&("head.seo", 10i32), &ssr::RegisterHeadHookRequest { event_name: "head.seo".into(), priority: 10 });
    assert_parity(
      &("main", &ssr::SlotProviderSource::Event("slot:text".into()), 5i32),
      &ssr::RegisterSlotProviderRequest { slot_name: "main".into(), source: ssr::SlotProviderSource::Event("slot:text".into()), priority: 5 },
    );
    assert_parity(
      &("main", &ssr::SlotProviderSource::FragmentEvent("slot:frag".into()), 5i32),
      &ssr::RegisterSlotProviderRequest { slot_name: "main".into(), source: ssr::SlotProviderSource::FragmentEvent("slot:frag".into()), priority: 5 },
    );
    assert_parity(&("shout", "ev.shout"), &ssr::RegisterTemplateHelperRequest { helper_name: "shout".into(), event_name: "ev.shout".into() });
  }
}
#[test]
fn native_stubs_rpc_clients_logger_kv_and_stream_guards() {
  let _guard = ResetGuard::new();
  for lvl in [HostLogLevel::Trace, HostLogLevel::Debug, HostLogLevel::Info, HostLogLevel::Warn, HostLogLevel::Error] {
    log(lvl, "noop");
  }
  for f in [trace, debug, info, warn, error, trace, debug, info, warn, error, trace, debug, info, warn, error] {
    f("m");
  }
  let unsup = GuestError::Host(UNSUPPORTED_HOST_MSG.into());
  assert_eq!(emit_raw("t", b"p").unwrap_err(), unsup);
  assert_eq!(emit("t", &42u32).unwrap_err(), unsup);
  assert_eq!(on_raw("t", |_| Ok(())).unwrap_err(), unsup);
  assert_eq!(on::<u32, _>("t", |_| Ok(())).unwrap_err(), unsup);
  assert_eq!(provide("svc", |_, _| Ok(Vec::new())).unwrap_err(), unsup);
  assert_unsupported(call_raw("svc", "ping", b""));
  assert_eq!(call::<u32, u32>("svc", "ping", &1).unwrap_err(), unsup);
  macro_rules! check_unsup { ($($e:expr;)*) => { $(assert_unsupported($e);)* }; }
  check_unsup! {
    rpc::server::register_route_handler("GET", "/a", "ev:a", |_| Ok(HttpResponseEnvelope::text("a")));
    rpc::server::register_streaming_route_handler("GET", "/b", "ev:b", |_| Ok(HttpStreamRouteResponse::ok(1).eof(true)));
  }
  assert!(!rpc::server::off_route("ev:a") && !rpc::server::off_route("ev:b"));
  #[cfg(feature = "ssr")]
  {
    check_unsup! {
      rpc::ssr::register_head_hook_handler("ev:head", 0, |_, _| Ok(Vec::new()));
      rpc::ssr::register_slot_provider_handler("main", "ev:slot", 0, |_, _| Ok(String::new()));
      rpc::ssr::register_slot_provider_fragment_handler("main", "ev:slot_frag", 0, |_, _| Ok(ssr::FragmentBody::Text(String::new())));
      rpc::ssr::register_template_helper_handler("fmt", "ev:helper", |_| Ok(ssr::TemplateValue::Null));
    }
    assert!(!rpc::ssr::off_head_hook("ev:head") && !rpc::ssr::off_slot_provider("ev:slot") && !rpc::ssr::off_slot_provider("ev:slot_frag") && !rpc::ssr::off_template_helper("ev:helper"));
  }
  let (owned, bytes) = (String::from("/tmp/file"), b"hello".to_vec());
  check_unsup! {
    rpc::fs::read_file("/tmp/file"); rpc::fs::read_file(&owned); rpc::fs::write_file("/tmp/file", b"hello"); rpc::fs::write_file(owned.clone(), bytes.clone());
    rpc::fs::stat(&owned); rpc::fs::read_dir("/tmp"); rpc::fs::mkdir("/tmp/d", true); rpc::fs::remove("/tmp/d", true, true); rpc::fs::rename("/a", "/b");
    rpc::http::request(&http::HttpRequest::get("https://example.test/")); rpc::http::stream_open(&http::HttpStreamOpenRequest::get("https://example.test/s"));
    rpc::http::stream_read(1, Some(64)); rpc::http::stream_close(1); rpc::http::stream_request_open(&http::HttpStreamRequestOpenRequest::post("https://example.test/up"));
    rpc::http::stream_write(1, b"chunk"); rpc::http::stream_finish(1); rpc::http::get("https://example.test/ping");
    rpc::http::post_bytes("https://example.test/raw", bytes.clone()); rpc::http::post_postcard("https://example.test/rpc", &true);
    rpc::timer::schedule(&timer::ScheduleTimerRequest { delay_ms: 10, event_name: "t".into(), payload: Vec::new(), repeat: false });
    rpc::timer::cancel(1); rpc::timer::pause(1); rpc::timer::resume(1); rpc::timer::trigger(1); rpc::timer::get(1); rpc::timer::list();
    rpc::timer::active_count(); rpc::timer::next_runs(1, 5);
    rpc::timer::schedule_cron(&timer::ScheduleCronRequest { expression: "* * * * *".into(), utc_offset_secs: 0, event_name: "t".into(), payload: Vec::new() });
    rpc::timer::schedule_named(&timer::ScheduleNamedTimerRequest { name: "job".into(), kind: timer::NamedTimerKind::Timeout { delay_ms: 10 }, policy: timer::ConflictPolicy::Reject, event_name: "t".into(), payload: Vec::new() });
    rpc::timer::cancel_named("job"); rpc::timer::pause_named("job"); rpc::timer::resume_named("job"); rpc::timer::trigger_named("job"); rpc::timer::get_named("job"); rpc::timer::list_named();
    rpc::logger::log(&logger::LogEntry::info("sdk", "hi")); rpc::env::get("HOME"); rpc::env::list(); rpc::variables::get("TOKEN"); rpc::variables::list();
    rpc::server::register_route("GET", "/x", "ev.x"); rpc::server::register_streaming_route("GET", "/y", "ev.y"); rpc::server::unregister_route(1);
  }
  #[cfg(feature = "ssr")]
  check_unsup! {
    rpc::ssr::register_head_hook("h", 0); rpc::ssr::unregister_head_hook(1);
    rpc::ssr::register_slot_provider("s", ssr::SlotProviderSource::Text("hi".into()), 0); rpc::ssr::unregister_slot_provider(1);
    rpc::ssr::register_template_helper("h", "ev:h"); rpc::ssr::unregister_template_helper(1);
    rpc::ssr::render_fragment(&ssr::RenderFragmentRequest { fragment: "f".into(), path: "/".into(), props: Vec::new() });
    rpc::ssr::render_template(&ssr::RenderTemplateRequest { template_id: "t".into(), props: Vec::new() });
  }
  let scoped = Logger::new("auth").with_field("service", "oauth").with_fields([("region", "us-west")]);
  assert_eq!(scoped, RootLogger::new("auth").with_field("service", "oauth").with_field("region", "us-west"));
  assert_eq!((scoped.target(), scoped.default_fields().len()), ("auth", 2));
  assert_eq!(scoped.entry(logger::LogLevel::Info, "boot"), logger::LogEntry::info("auth", "boot").field("service", "oauth").field("region", "us-west"));
  check_unsup! {
    rpc::logger::error("t", "e"); rpc::logger::warn("t", "w"); rpc::logger::info("t", "i"); rpc::logger::debug("t", "d"); rpc::logger::trace("t", "tr");
    scoped.error("m"); scoped.warn("m"); scoped.info("m"); scoped.debug("m"); scoped.trace("m");
    scoped.error_with("m", [("k", "v")]); scoped.warn_with("m", [("k", "v")]); scoped.info_with("m", [("k", "v")]); scoped.debug_with("m", [("k", "v")]); scoped.trace_with("m", [("k", "v")]);
  }
  let store = KvStore::open("sessions");
  assert_eq!((&store, store.name()), (&RootKvStore::open(String::from("sessions")), "sessions"));
  check_unsup! {
    store.get("k"); store.set("k", b"v"); store.set_with_ttl("k", b"v", 5_000); store.delete("k"); store.exists("k"); store.list_keys(); store.list_keys_prefix("u:");
    store.list_keys_page(Some("u:"), None, Some(5)); store.increment("c", 1, Some(1_000)); store.get_versioned("k"); store.compare_and_swap("k", None, b"v", None);
    store.get_many(&["k1", "k2"]); store.set_many(&[KvSetEntry { key: "k1".into(), value: b"v".to_vec(), ttl_ms: None }]); store.delete_many(&["k1"]);
    store.get_postcard::<u32>("k"); store.get_versioned_postcard::<u32>("k"); store.set_postcard("k", &7u32); store.set_postcard_with_ttl("k", &7u32, 60_000);
    store.compare_and_swap_postcard("k", None, &7u32, None); store.get_str("k"); store.set_str("k", "v");
  }
  let big = vec![0u8; DEFAULT_MAX_WIRE_PAYLOAD_BYTES + 1];
  let big_str = "x".repeat(DEFAULT_MAX_WIRE_PAYLOAD_BYTES + 1);
  assert!(matches!(emit("big", &big), Err(GuestError::PayloadTooLarge { limit: DEFAULT_MAX_WIRE_PAYLOAD_BYTES, .. })));
  assert!(matches!(call::<Vec<u8>, ()>("svc", "m", &big), Err(GuestError::PayloadTooLarge { limit: DEFAULT_MAX_WIRE_PAYLOAD_BYTES, .. })));
  for err in [
    rpc::fs::write_file("/big", &big).unwrap_err(),
    rpc::http::post_bytes("https://example.test/big", big.clone()).unwrap_err(),
    rpc::http::post_postcard("https://example.test/big", &big).unwrap_err(),
    rpc::logger::info("t", &big_str).unwrap_err(),
    scoped.error(&big_str).unwrap_err(),
    store.set_postcard("big", &big).unwrap_err(),
    store.set_postcard_with_ttl("big", &big, 1_000).unwrap_err(),
    store.set_str("big", &big_str).unwrap_err(),
    store.set("big", &big).unwrap_err(),
    store.set_with_ttl("big", &big, 1_000).unwrap_err(),
  ] {
    assert!(err.contains("exceeds limit"), "expected limit error, got: {err}");
  }
  assert_unsupported(HttpResponseStream::open(&http::HttpStreamOpenRequest::get("https://example.test/s")));
  let mut rs: HttpResponseStream = HttpStreamOpenResponse { stream_id: 42, status: 200, headers: HttpHeaders::from_pairs([("Content-Type", "text/plain")]) }.into();
  assert_eq!((rs.stream_id(), rs.status(), rs.is_success(), rs.is_client_error(), rs.is_server_error(), rs.is_closed()), (42, 200, true, false, false, false));
  assert_eq!(rs.header("content-type"), Some("text/plain"));
  assert_unsupported(rs.read(Some(1024)));
  assert_unsupported(rs.close());
  assert!(rs.is_closed() && !rs.close().unwrap());
  assert!(rs.read(Some(64)).unwrap_err().contains("already closed") && rs.read_all(1024).unwrap_err().contains("already closed"));
  let mut rs404: HttpResponseStream = HttpStreamOpenResponse { stream_id: 43, status: 404, headers: HttpHeaders::new() }.into();
  assert!(rs404.is_client_error());
  assert_unsupported(rs404.read_all(64));
  assert!(rs404.is_closed());
  assert!(HttpResponseStream::from(HttpStreamOpenResponse { stream_id: 44, status: 503, headers: HttpHeaders::new() }).is_server_error());
  assert_eq!(RootRespStream::from_stream_id(99).stream_id(), 99);
  assert_unsupported(HttpRequestStream::open(&http::HttpStreamRequestOpenRequest::post("https://example.test/up")));
  let mut reqs = RootReqStream::from_stream_id(7);
  assert_eq!((reqs.stream_id(), reqs.is_closed()), (7, false));
  assert_unsupported(reqs.write(b"part-1"));
  assert!(reqs.write(&big).unwrap_err().contains("exceeds limit"));
  assert_unsupported(reqs.close());
  assert!(reqs.is_closed() && !reqs.close().unwrap());
  assert!(reqs.write(b"after").unwrap_err().contains("already closed") && reqs.finish().unwrap_err().contains("already closed"));
  assert_unsupported(HttpRequestStream::from_stream_id(8).finish());
}
#[test]
fn cordis_plugin_macros_and_service_router_contract() {
  let _guard = ResetGuard::new();
  struct TraitPlugin;
  impl CordisPlugin for TraitPlugin {
    type Config = PluginConfig;
    const CONFIG_ENCODING: ConfigEncoding = ConfigEncoding::Raw;
    fn apply(cfg: Self::Config) -> Result<(), String> {
      rpc::server::on_route("greet", move |req| Ok(HttpResponseEnvelope::text(format!("{}, {}", cfg.greeting, req.path))));
      Ok(())
    }
  }
  export_plugin!(TraitPlugin);
  assert!(cordis_package_sdk::__apply_trait_plugin::<TraitPlugin>(&[0xFF; 3]).unwrap_err().starts_with("config decode failed:"));
  cordis_package_sdk::__apply_trait_plugin::<TraitPlugin>(&encode(&PluginConfig { greeting: "hello".into() }).unwrap()).unwrap();
  let resp: HttpResponseEnvelope = decode(&TraitPlugin::on_call(SERVICE_SERVER, "greet", &encode(&make_http_request("GET", "/world")).unwrap()).unwrap()).unwrap();
  assert_eq!(resp.body, b"hello, /world");
  TraitPlugin::on_event("noop", b"").unwrap();
  TraitPlugin::dispose();
  assert!(TraitPlugin::on_call(SERVICE_SERVER, "greet", &encode(&make_http_request("GET", "/world")).unwrap()).unwrap_err().contains("greet"));
  struct CustomPlugin;
  impl CordisPlugin for CustomPlugin {
    type Config = ();
    fn apply((): ()) -> Result<(), String> {
      Ok(())
    }
    fn on_event(topic: &str, payload: &[u8]) -> Result<(), String> {
      if topic == "fail" { Err(format!("rejected:{}", payload.len())) } else { Ok(()) }
    }
    fn on_call(service: &str, method: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
      Ok(format!("{service}:{method}:{}", payload.len()).into_bytes())
    }
  }
  cordis_package_sdk::__apply_trait_plugin::<CustomPlugin>(&[]).unwrap();
  CustomPlugin::on_event("ok", b"abc").unwrap();
  assert_eq!(CustomPlugin::on_event("fail", b"abcd").unwrap_err(), "rejected:4");
  assert_eq!(CustomPlugin::on_call("svc", "op", b"xy").unwrap(), b"svc:op:2");
  mod fn_plugin_ok {
    use super::*;
    fn init(cfg: PluginConfig) -> Result<(), String> {
      register_callback(SERVICE_SSR, "fn.slot", move |(slot, _): (String, Vec<u8>)| Ok(format!("{}:{slot}", cfg.greeting)));
      Ok(())
    }
    plugin!(raw PluginConfig, init);
    pub(crate) fn check() {
      cordis_package_sdk::__apply_trait_plugin::<__CordisFnPlugin>(&encode(&PluginConfig { greeting: "hi".into() }).unwrap()).unwrap();
      let payload = encode(&("hero", b"".as_slice())).unwrap();
      assert_eq!(decode::<String>(&__CordisFnPlugin::on_call(SERVICE_SSR, "fn.slot", &payload).unwrap()).unwrap(), "hi:hero");
      __CordisFnPlugin::dispose();
      assert!(__CordisFnPlugin::on_call(SERVICE_SSR, "fn.slot", &payload).unwrap_err().contains("fn.slot"));
    }
  }
  mod fn_plugin_err {
    use super::*;
    #[allow(clippy::needless_pass_by_value)]
    fn fail(cfg: PluginConfig) -> Result<(), String> {
      Err(format!("bad greeting: {}", cfg.greeting))
    }
    plugin!(raw PluginConfig, fail);
    pub(crate) fn check() {
      let err = cordis_package_sdk::__apply_trait_plugin::<__CordisFnPlugin>(&encode(&PluginConfig { greeting: "nope".into() }).unwrap()).unwrap_err();
      assert_eq!(err, "bad greeting: nope");
    }
  }
  fn_plugin_ok::check();
  fn_plugin_err::check();
  #[derive(Serialize, Deserialize)]
  struct AddReq(i32, i32);
  let mut calls = 0i32;
  let mut router = ServiceRouter::default()
    .method("add", move |r: AddReq| {
      calls += 1;
      Ok(r.0 + r.1 + calls)
    })
    .method_raw("echo", |b| Ok(b.iter().rev().copied().collect()))
    .method("rep", |x: u32| Ok(x + 1))
    .method("rep", |x: u32| Ok(x * 10));
  assert_eq!(decode::<i32>(&router.dispatch("add", &encode(&AddReq(2, 3)).unwrap()).unwrap()).unwrap(), 6);
  assert_eq!(decode::<i32>(&router.dispatch("add", &encode(&AddReq(2, 3)).unwrap()).unwrap()).unwrap(), 7);
  assert_eq!(router.dispatch("echo", b"cordis").unwrap(), b"sidroc");
  assert_eq!(decode::<u32>(&router.dispatch("rep", &encode(&4u32).unwrap()).unwrap()).unwrap(), 40);
  assert!(router.dispatch("missing_op", b"").unwrap_err().contains("missing_op"));
  let bad_router_err = router.dispatch("add", &[0xFF; 6]).unwrap_err();
  assert!(bad_router_err.contains("postcard") || bad_router_err.contains("deserialize") || bad_router_err.contains("varint"), "unexpected decode error: {bad_router_err}");
  assert_eq!(ServiceRouter::new().method("ping", |_: ()| Ok(1u8)).register("math.svc").unwrap_err(), GuestError::Host(UNSUPPORTED_HOST_MSG.into()));
}
#[test]
fn dx_helpers_plugin_macros_responses_timers_kv_and_http() {
  let _guard = ResetGuard::new();
  mod zero_cfg_plugin {
    use super::*;
    pub(crate) static APPLIED: AtomicUsize = AtomicUsize::new(0);
    plugin!(|| {
      APPLIED.fetch_add(1, Ordering::SeqCst);
      Ok(())
    });
    pub(crate) fn run() {
      cordis_package_sdk::__apply_trait_plugin::<__CordisFnPlugin>(&[]).unwrap();
    }
  }
  zero_cfg_plugin::run();
  assert_eq!(zero_cfg_plugin::APPLIED.load(Ordering::SeqCst), 1);
  mod dispose_plugin {
    use super::*;
    pub(crate) static ORDER: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());
    plugin!(
      raw PluginConfig,
      |cfg| {
        assert_eq!(cfg.greeting, "hi");
        on_dispose(|| ORDER.lock().unwrap().push("registered-disposer"));
        Ok(())
      },
      || {
        ORDER.lock().unwrap().push("custom-dispose");
      }
    );
    pub(crate) fn run_and_dispose() {
      let bytes = encode(&PluginConfig { greeting: "hi".into() }).unwrap();
      cordis_package_sdk::__apply_trait_plugin::<__CordisFnPlugin>(&bytes).unwrap();
      <__CordisFnPlugin as CordisPlugin>::dispose();
    }
  }
  dispose_plugin::run_and_dispose();
  assert_eq!(*dispose_plugin::ORDER.lock().unwrap(), vec!["custom-dispose", "registered-disposer"]);
  let html = HttpResponseEnvelope::html("<h1>hi</h1>");
  assert_eq!((html.status, html.headers.as_slice(), html.body.as_slice()), (200, &[("content-type".to_string(), "text/html;charset=UTF-8".to_string())][..], b"<h1>hi</h1>".as_slice()));
  let redir = HttpResponseEnvelope::redirect(302, "/login");
  assert_eq!((redir.status, redir.headers.as_slice(), redir.body.is_empty()), (302, &[("location".to_string(), "/login".to_string())][..], true));
  let pc = HttpResponseEnvelope::postcard(201, &42u32).unwrap();
  assert_eq!((pc.status, decode::<u32>(&pc.body).unwrap()), (201, 42));
}
#[test]
fn round3_dispatch_event_buckets_and_reentrancy() {
  let _guard = ResetGuard::new();
  assert!(on_raw("bucket.one", |_| Ok(())).unwrap_err().to_string().contains("wasm32"));
  assert!(dispatch_event("bucket.one", b"abc").is_ok());
}
#[test]
fn round3_dispatch_call_service_handlers_and_reentrant_errors() {
  let _guard = ResetGuard::new();
  let mut router = ServiceRouter::new().method("double", |x: i32| Ok(x * 2)).method_raw("echo", |b| Ok(b.to_vec()));
  assert_eq!(decode::<i32>(&router.dispatch("double", &encode(&21i32).unwrap()).unwrap()).unwrap(), 42);
  assert_eq!(router.dispatch("echo", b"hi").unwrap(), b"hi");
  assert!(router.dispatch("nope", b"").unwrap_err().contains("nope"));
  register_callback_raw("svc.math", "echo", |_| Ok(b"override".to_vec()));
  assert_eq!(dispatch_call("svc.math", "echo", b"hi").unwrap(), b"override");
  assert!(unregister_callback("svc.math", "echo"));
  assert!(dispatch_call("svc.math", "echo", b"hi").unwrap_err().contains("no handler registered"));
  register_callback_raw("svc.re", "cb", |_| dispatch_call("svc.re", "cb", b""));
  let cb_err = dispatch_call("svc.re", "cb", b"").unwrap_err();
  assert!(cb_err.contains("reentrant") && cb_err.contains("svc.re") && cb_err.contains("cb"));
  assert!(provide("svc.re_srv", |_, _| Ok(Vec::new())).unwrap_err().to_string().contains("wasm32"));
}
#[test]
fn round3_flat_pair_table_remove_collision_chains() {
  let _guard = ResetGuard::new();
  const TOTAL: usize = 96;
  let key = |i: usize| (format!("s{}", i % 7), format!("m{i}"));
  for i in 0..TOTAL {
    let (s, m) = key(i);
    register_callback_raw(&s, &m, move |_| Ok(i.to_le_bytes().to_vec()));
  }
  for i in (0..TOTAL).filter(|i| i % 3 != 0) {
    let (s, m) = key(i);
    assert!(unregister_callback(&s, &m) && !unregister_callback(&s, &m));
  }
  for i in 0..TOTAL {
    let (s, m) = key(i);
    if i % 3 == 0 {
      assert_eq!(dispatch_call(&s, &m, b"").unwrap(), i.to_le_bytes().to_vec());
    } else {
      assert!(dispatch_call(&s, &m, b"").unwrap_err().contains("no handler registered"));
    }
  }
  for i in (0..TOTAL).filter(|i| i % 3 == 1) {
    let (s, m) = key(i);
    register_callback_raw(&s, &m, move |_| Ok((i + 1000).to_le_bytes().to_vec()));
    assert_eq!(dispatch_call(&s, &m, b"").unwrap(), (i + 1000).to_le_bytes().to_vec());
  }
}
#[test]
fn round3_logger_log_with_fields_size_hint_guards() {
  struct DishonestIter {
    hint: (usize, Option<usize>),
    yielded: usize,
    actual: usize,
  }
  impl Iterator for DishonestIter {
    type Item = (&'static str, &'static str);
    fn next(&mut self) -> Option<Self::Item> {
      (self.yielded < self.actual).then(|| {
        self.yielded += 1;
        ("k", "v")
      })
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
      self.hint
    }
  }
  let logger = Logger::new("test.target").with_field("env", "test");
  // Imprecise size_hint iterators within bounds succeed cleanly (reaching native host stub error).
  for (hint, actual) in [((3, Some(3)), 1), ((1, Some(1)), 3), ((0, Some(5)), 2), ((0, None), 2)] {
    let err = logger.info_with("msg", DishonestIter { hint, yielded: 0, actual }).unwrap_err();
    assert_eq!(err, UNSUPPORTED_HOST_MSG, "expected valid imprecise iterator to reach host call, got: {err}");
  }
  // Impossible lower bounds and actual counts exceeding max_extra are rejected.
  for (hint, actual, needle) in [
    ((DEFAULT_MAX_WIRE_PAYLOAD_BYTES / 2, Some(DEFAULT_MAX_WIRE_PAYLOAD_BYTES / 2)), 0, "exceeds limit"),
    ((usize::MAX, Some(usize::MAX)), 0, "exceeds limit"),
    ((0, None), DEFAULT_MAX_WIRE_PAYLOAD_BYTES / 2 + 5, "exceeds limit"),
  ] {
    let err = logger.info_with("msg", DishonestIter { hint, yielded: 0, actual }).unwrap_err();
    assert!(err.contains(needle), "expected {needle:?}, got: {err}");
  }
}
#[test]
fn round3_http_response_stream_read_all_max_bytes_and_host_closed() {
  let mut stream = HttpResponseStream::from_stream_id(7);
  assert!(!stream.is_closed());
  assert!(stream.read_all(16).unwrap_err().contains("wasm32"));
  assert!(stream.is_closed());
}
#[test]
fn rpc_postcard_128b_inline_vs_129b_spill_boundary() {
  let _guard = ResetGuard::new();
  let exact_128_payload = vec![0xABu8; 127]; // 1-byte len varint + 127 bytes = 128 bytes encoded
  let enc_128 = encode(&exact_128_payload).unwrap();
  assert_eq!(enc_128.len(), 128);
  let spill_129_payload = (0xCDu8, vec![0xEFu8; 127]); // 1 byte + 1-byte len varint + 127 bytes = 129 bytes encoded
  let enc_129 = encode(&spill_129_payload).unwrap();
  assert_eq!(enc_129.len(), 129);
  register_callback_raw("echo", "roundtrip", |payload| Ok(payload.to_vec()));
  assert_eq!(decode::<Vec<u8>>(&dispatch_call("echo", "roundtrip", &enc_128).unwrap()).unwrap(), exact_128_payload);
  assert_eq!(decode::<(u8, Vec<u8>)>(&dispatch_call("echo", "roundtrip", &enc_129).unwrap()).unwrap(), spill_129_payload);
  assert!(call::<_, Vec<u8>>("echo", "roundtrip", &exact_128_payload).unwrap_err().to_string().contains("wasm32"));
  assert!(call::<_, (u8, Vec<u8>)>("echo", "roundtrip", &spill_129_payload).unwrap_err().to_string().contains("wasm32"));
}
#[test]
fn on_route_http_response_encoding_matches_postcard_and_enforces_limit() {
  let _guard = ResetGuard::new();
  let req_bytes = encode(&make_http_request("GET", "/resp-encode")).unwrap();
  let mut custom_small = HttpResponseEnvelope::ok(b"small".to_vec()).header("x-one", "1");
  custom_small.status = 201;
  custom_small.status_text = String::from("Created");
  let mut boundary_128 = HttpResponseEnvelope::ok(vec![0xAB; 123]);
  boundary_128.status_text.clear();
  boundary_128.headers.clear();
  let mut boundary_129 = HttpResponseEnvelope::ok(vec![0xCD; 124]);
  boundary_129.status_text.clear();
  boundary_129.headers.clear();
  let mut large = HttpResponseEnvelope::ok(vec![0x5A; 4096]).header("content-type", "application/octet-stream").header("x-trace", "trace-large-response");
  large.status = 206;
  large.status_text = String::from("Partial Content");
  // Empty status_text/headers overhead for 200 status: 2-byte status varint + 1-byte empty status_text + 1-byte empty headers = 4 bytes.
  // Body length varint for ~DEFAULT_MAX_WIRE_PAYLOAD_BYTES bytes: compute exact body len so total encoded len == DEFAULT_MAX_WIRE_PAYLOAD_BYTES.
  let base_empty = HttpResponseEnvelope { status: 200, status_text: String::new(), headers: Vec::new(), body: Vec::new() };
  let base_overhead = postcard::to_allocvec(&base_empty).unwrap().len() - 1; // exclude empty body's 1-byte len varint
  let mut max_body_len = DEFAULT_MAX_WIRE_PAYLOAD_BYTES - base_overhead;
  loop {
    let probe = HttpResponseEnvelope { status: 200, status_text: String::new(), headers: Vec::new(), body: vec![0xEF; max_body_len] };
    let encoded_len = postcard::to_allocvec(&probe).unwrap().len();
    if encoded_len == DEFAULT_MAX_WIRE_PAYLOAD_BYTES {
      break;
    }
    max_body_len -= encoded_len - DEFAULT_MAX_WIRE_PAYLOAD_BYTES;
  }
  let exact_limit = HttpResponseEnvelope { status: 200, status_text: String::new(), headers: Vec::new(), body: vec![0xEF; max_body_len] };
  assert!(postcard::to_allocvec(&custom_small).unwrap().len() <= 128);
  assert_eq!(postcard::to_allocvec(&boundary_128).unwrap().len(), 128);
  assert_eq!(postcard::to_allocvec(&boundary_129).unwrap().len(), 129);
  assert!(postcard::to_allocvec(&large).unwrap().len() > 128);
  assert_eq!(postcard::to_allocvec(&exact_limit).unwrap().len(), DEFAULT_MAX_WIRE_PAYLOAD_BYTES);
  for (i, expected) in [HttpResponseEnvelope::no_content(), custom_small, boundary_128, boundary_129, large, exact_limit].into_iter().enumerate() {
    let route = format!("route:resp_{i}");
    let cloned = expected.clone();
    rpc::server::on_route(&route, move |_| Ok(cloned.clone()));
    let wire = dispatch_call(SERVICE_SERVER, &route, &req_bytes).unwrap();
    let postcard_bytes = postcard::to_allocvec(&expected).unwrap();
    assert_eq!(wire, postcard_bytes);
    assert_eq!(wire, encode(&expected).unwrap());
    assert_eq!(decode::<HttpResponseEnvelope>(&wire).unwrap(), expected);
    assert!(rpc::server::off_route(&route));
  }
  let oversized = HttpResponseEnvelope { status: 200, status_text: String::new(), headers: Vec::new(), body: vec![0xEE; max_body_len + 1] };
  assert_eq!(postcard::to_allocvec(&oversized).unwrap().len(), DEFAULT_MAX_WIRE_PAYLOAD_BYTES + 1);
  rpc::server::on_route("route:resp_oversized", move |_| Ok(oversized.clone()));
  let err = dispatch_call(SERVICE_SERVER, "route:resp_oversized", &req_bytes).unwrap_err();
  assert!(err.contains("exceeds limit") && err.contains(&DEFAULT_MAX_WIRE_PAYLOAD_BYTES.to_string()), "unexpected oversized response error: {err}");
  assert!(rpc::server::off_route("route:resp_oversized"));
}

#[test]
fn server_routes_validate_http_headers_and_status_text_across_all_modes() {
  use cordis_package_wasm::wire::services::server::{HttpStreamRouteResponse, HttpStreamingRequestEnvelope};
  let _guard = ResetGuard::new();

  let make_req_with_headers = |headers: Vec<(String, String)>| {
    let mut r = make_http_request("GET", "/p");
    r.headers = headers;
    r
  };
  let valid_req = encode(&make_http_request("GET", "/validate")).unwrap();
  let valid_stream_req = encode(&HttpStreamingRequestEnvelope {
    method: "POST".into(),
    url: "http://localhost/stream".into(),
    path: "/stream".into(),
    query: Vec::new(),
    params: BTreeMap::new(),
    headers: HttpHeaders::from_pairs([("x-ok", "1")]),
    body_stream_id: 2,
  })
  .unwrap();

  // 1. Inbound request validation in on_route: invalid header name/value with CR, LF, NUL, DEL, or bad token chars.
  rpc::server::on_route("route:val_in", |_| Ok(HttpResponseEnvelope::ok(b"ok".to_vec())));
  let bad_inbound_reqs = [
    make_req_with_headers(vec![("bad name".into(), "v".into())]),
    make_req_with_headers(vec![("x-cr".into(), "a\rb".into())]),
    make_req_with_headers(vec![("x-lf".into(), "a\nb".into())]),
    make_req_with_headers(vec![("x-nul".into(), "a\0b".into())]),
    make_req_with_headers(vec![("x-del".into(), "a\x7fb".into())]),
  ];
  for bad_req in &bad_inbound_reqs {
    let raw = postcard::to_allocvec(bad_req).unwrap();
    let err = dispatch_call(SERVICE_SERVER, "route:val_in", &raw).expect_err(&format!("on_route must reject invalid inbound request: {bad_req:?}"));
    assert!(err.contains("postcard codec error: The original data was not well encoded"), "expected postcard decode validation error, got: {err}");
  }
  assert!(rpc::server::off_route("route:val_in"));

  // 2. Outbound response validation in on_route: invalid header name/value or status_text (CR, LF, NUL, DEL).
  let bad_responses = [
    HttpResponseEnvelope { status: 200, status_text: "OK".into(), headers: vec![("bad header".into(), "v".into())], body: Vec::new() },
    HttpResponseEnvelope { status: 200, status_text: "OK".into(), headers: vec![("x-hdr".into(), "v\r\nInjected: 1".into())], body: Vec::new() },
    HttpResponseEnvelope { status: 200, status_text: "OK".into(), headers: vec![("x-hdr".into(), "v\0nul".into())], body: Vec::new() },
    HttpResponseEnvelope { status: 200, status_text: "OK".into(), headers: vec![("x-hdr".into(), "v\x7fdel".into())], body: Vec::new() },
    HttpResponseEnvelope { status: 200, status_text: "OK\r\nBad".into(), headers: Vec::new(), body: Vec::new() },
    HttpResponseEnvelope { status: 200, status_text: "OK\0".into(), headers: Vec::new(), body: Vec::new() },
    HttpResponseEnvelope { status: 200, status_text: "OK\x7f".into(), headers: Vec::new(), body: Vec::new() },
  ];
  for (i, bad_resp) in bad_responses.iter().enumerate() {
    let route = format!("route:val_out_{i}");
    let r = bad_resp.clone();
    rpc::server::on_route(&route, move |_| Ok(r.clone()));
    let err = dispatch_call(SERVICE_SERVER, &route, &valid_req).expect_err(&format!("on_route must reject invalid outbound response: {bad_resp:?}"));
    assert!(err.contains("postcard codec error: Serde Serialization Error"), "expected postcard encode validation error, got: {err}");
    assert!(rpc::server::off_route(&route));
  }

  // 3. Streaming route callbacks (on_streaming_route, on_inbound_streaming_route, on_duplex_streaming_route):
  //    reject invalid inbound headers and invalid outbound response headers/status_text.
  let bad_req_wire = postcard::to_allocvec(&make_req_with_headers(vec![("x-bad".into(), "val\r\nEvil: 1".into())])).unwrap();
  let bad_stream_in = postcard::to_allocvec(&HttpStreamingRequestEnvelope {
    method: "POST".into(),
    url: "http://localhost/stream".into(),
    path: "/stream".into(),
    query: Vec::new(),
    params: BTreeMap::new(),
    headers: HttpHeaders::from_pairs([("x-bad", "val\r\nEvil: 1")]),
    body_stream_id: 2,
  })
  .unwrap();
  let ok_stream_resp = HttpStreamRouteResponse::ok(1);
  let mut bad_stream_resp = HttpStreamRouteResponse::ok(1);
  bad_stream_resp.headers = HttpHeaders::from_pairs([("x-bad", "val\nEvil: 1")]);
  let mut bad_stream_status = HttpStreamRouteResponse::ok(1);
  bad_stream_status.status_text = "OK\r\nBad".into();

  let ok1 = ok_stream_resp.clone();
  rpc::server::on_streaming_route("route:s_in", move |_| Ok(ok1.clone()));
  let err = dispatch_call(SERVICE_SERVER, "route:s_in", &bad_req_wire).expect_err("on_streaming_route must reject invalid inbound headers");
  assert!(err.contains("postcard codec error: The original data was not well encoded"), "expected postcard decode validation error, got: {err}");
  assert!(rpc::server::off_route("route:s_in"));

  let r1 = bad_stream_resp.clone();
  rpc::server::on_streaming_route("route:s_out", move |_| Ok(r1.clone()));
  let err = dispatch_call(SERVICE_SERVER, "route:s_out", &valid_req).expect_err("on_streaming_route must reject invalid outbound headers");
  assert!(err.contains("postcard codec error: Serde Serialization Error"), "expected postcard encode validation error, got: {err}");
  assert!(rpc::server::off_route("route:s_out"));

  let r1s = bad_stream_status.clone();
  rpc::server::on_streaming_route("route:s_out_status", move |_| Ok(r1s.clone()));
  let err = dispatch_call(SERVICE_SERVER, "route:s_out_status", &valid_req).expect_err("on_streaming_route must reject invalid outbound status_text");
  assert!(err.contains("postcard codec error: Serde Serialization Error"), "expected postcard encode validation error, got: {err}");
  assert!(rpc::server::off_route("route:s_out_status"));

  rpc::server::on_inbound_streaming_route("route:is_in", |_| Ok(HttpResponseEnvelope::ok(b"ok".to_vec())));
  let err = dispatch_call(SERVICE_SERVER, "route:is_in", &bad_stream_in).expect_err("on_inbound_streaming_route must reject invalid inbound headers");
  assert!(err.contains("postcard codec error: The original data was not well encoded"), "expected postcard decode validation error, got: {err}");
  assert!(rpc::server::off_route("route:is_in"));

  rpc::server::on_inbound_streaming_route("route:is_out", |_| Ok(HttpResponseEnvelope { status: 200, status_text: "OK\r".into(), headers: Vec::new(), body: Vec::new() }));
  let err = dispatch_call(SERVICE_SERVER, "route:is_out", &valid_stream_req).expect_err("on_inbound_streaming_route must reject invalid outbound status_text");
  assert!(err.contains("postcard codec error: Serde Serialization Error"), "expected postcard encode validation error, got: {err}");
  assert!(rpc::server::off_route("route:is_out"));

  let ok2 = ok_stream_resp;
  rpc::server::on_duplex_streaming_route("route:ds_in", move |_| Ok(ok2.clone()));
  let err = dispatch_call(SERVICE_SERVER, "route:ds_in", &bad_stream_in).expect_err("on_duplex_streaming_route must reject invalid inbound headers");
  assert!(err.contains("postcard codec error: The original data was not well encoded"), "expected postcard decode validation error, got: {err}");
  assert!(rpc::server::off_route("route:ds_in"));

  let r2 = bad_stream_resp;
  rpc::server::on_duplex_streaming_route("route:ds_out", move |_| Ok(r2.clone()));
  let err = dispatch_call(SERVICE_SERVER, "route:ds_out", &valid_stream_req).expect_err("on_duplex_streaming_route must reject invalid outbound headers");
  assert!(err.contains("postcard codec error: Serde Serialization Error"), "expected postcard encode validation error, got: {err}");
  assert!(rpc::server::off_route("route:ds_out"));
}
#[cfg(feature = "ssr")]
#[test]
fn ssr_fragment_slot_source_and_ambiguous_fragment_body_wire_encoding() {
  let _guard = ResetGuard::new();
  let event_wire = encode(&ssr::SlotProviderSource::Event("slot:ev".into())).unwrap();
  let frag_wire = encode(&ssr::SlotProviderSource::FragmentEvent("slot:ev".into())).unwrap();
  assert_eq!((event_wire[0], frag_wire[0]), (1, 2));
  assert_ne!(event_wire, frag_wire);
  let empty_nodes = ssr::FragmentBody::Nodes(Vec::new());
  let html_nodes = ssr::FragmentBody::Nodes(vec![ssr::HtmlNode::element("div").attr("class", "card").child("ok")]);
  let err_body = ssr::FragmentBody::Error("x".into());
  rpc::ssr::on_slot_provider_fragment("slot:empty", |_, _| Ok(ssr::FragmentBody::Nodes(Vec::new())));
  rpc::ssr::on_slot_provider_fragment("slot:html", |_, _| Ok(ssr::FragmentBody::Nodes(vec![ssr::HtmlNode::element("div").attr("class", "card").child("ok")])));
  rpc::ssr::on_slot_provider_fragment("slot:err", |_, _| Ok(ssr::FragmentBody::Error("x".into())));
  let req = encode(&("main", b"".as_slice())).unwrap();
  let empty_wire = dispatch_call(SERVICE_SSR, "slot:empty", &req).unwrap();
  let html_wire = dispatch_call(SERVICE_SSR, "slot:html", &req).unwrap();
  let err_wire = dispatch_call(SERVICE_SSR, "slot:err", &req).unwrap();
  // Empty Nodes ([0x01, 0x00]) and Error("x") ([0x02, 0x01, 0x78]) are valid postcard Strings,
  // which is why fragment handlers must register SlotProviderSource::FragmentEvent.
  assert_eq!(empty_wire, [0x01, 0x00]);
  assert_eq!(decode::<String>(&empty_wire).unwrap(), "\0");
  assert_eq!(decode::<ssr::FragmentBody>(&empty_wire).unwrap(), empty_nodes);
  assert_eq!(decode::<ssr::FragmentBody>(&html_wire).unwrap(), html_nodes);
  assert_eq!(err_wire, [0x02, 0x01, 0x78]);
  assert_eq!(decode::<String>(&err_wire).unwrap(), "\x01x");
  assert_eq!(decode::<ssr::FragmentBody>(&err_wire).unwrap(), err_body);
  assert!(rpc::ssr::off_slot_provider("slot:empty") && rpc::ssr::off_slot_provider("slot:html") && rpc::ssr::off_slot_provider("slot:err"));
}
#[test]
fn logger_log_with_fields_over_128_bytes_consumes_all_extra_fields_and_preserves_guards() {
  struct CountingIter {
    items: Vec<(&'static str, String)>,
    idx: usize,
    hint: (usize, Option<usize>),
    yielded: Arc<AtomicUsize>,
  }
  impl Iterator for CountingIter {
    type Item = (&'static str, String);
    fn next(&mut self) -> Option<Self::Item> {
      let item = self.items.get(self.idx).cloned()?;
      self.idx += 1;
      self.yielded.fetch_add(1, Ordering::SeqCst);
      Some(item)
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
      self.hint
    }
  }

  let logger = Logger::new("logger.overflow").with_field("service", "gateway");

  // Case 1: crosses 128-byte boundary INSIDE extra fields (short message + 6 x 40-byte values).
  let yielded_inside = Arc::new(AtomicUsize::new(0));
  let items_inside: Vec<_> = (0..6).map(|i| ("field", format!("val-{i}-{}", "x".repeat(36)))).collect();
  let err = logger.info_with("short", CountingIter { items: items_inside, idx: 0, hint: (6, Some(6)), yielded: Arc::clone(&yielded_inside) }).unwrap_err();
  assert_eq!(err, UNSUPPORTED_HOST_MSG);
  assert_eq!(yielded_inside.load(Ordering::SeqCst), 6, "all 6 extra fields must be serialized in a single pass");

  // Case 2: crosses 128-byte boundary BEFORE extra fields (160-byte message + 4 extra fields).
  let yielded_before = Arc::new(AtomicUsize::new(0));
  let items_before: Vec<_> = (0..4).map(|i| ("k", format!("v-{i}"))).collect();
  let long_msg = "m".repeat(160);
  let err = logger.info_with(&long_msg, CountingIter { items: items_before, idx: 0, hint: (4, Some(4)), yielded: Arc::clone(&yielded_before) }).unwrap_err();
  assert_eq!(err, UNSUPPORTED_HOST_MSG);
  assert_eq!(yielded_before.load(Ordering::SeqCst), 4, "all 4 extra fields must be serialized after >128B message");

  // Case 3: valid iterators with imprecise size_hint (filter-like, underestimate, overestimate) succeed in a single pass.
  let short_yielded = Arc::new(AtomicUsize::new(0));
  let short_items: Vec<_> = (0..3).map(|i| ("k", format!("payload-{i}-{}", "y".repeat(48)))).collect();
  let short_err = logger.info_with("short", CountingIter { items: short_items, idx: 0, hint: (5, Some(5)), yielded: Arc::clone(&short_yielded) }).unwrap_err();
  assert_eq!(short_err, UNSUPPORTED_HOST_MSG);
  assert_eq!(short_yielded.load(Ordering::SeqCst), 3);

  let long_yielded = Arc::new(AtomicUsize::new(0));
  let long_items: Vec<_> = (0..5).map(|i| ("k", format!("payload-{i}-{}", "z".repeat(48)))).collect();
  let long_err = logger.info_with("short", CountingIter { items: long_items, idx: 0, hint: (3, Some(3)), yielded: Arc::clone(&long_yielded) }).unwrap_err();
  assert_eq!(long_err, UNSUPPORTED_HOST_MSG);
  assert_eq!(long_yielded.load(Ordering::SeqCst), 5);

  let filter_yielded = Arc::new(AtomicUsize::new(0));
  let filter_items: Vec<_> = (0..4).map(|i| ("f", format!("v-{i}"))).collect();
  let filter_err = logger.info_with("short", CountingIter { items: filter_items, idx: 0, hint: (0, None), yielded: Arc::clone(&filter_yielded) }).unwrap_err();
  assert_eq!(filter_err, UNSUPPORTED_HOST_MSG);
  assert_eq!(filter_yielded.load(Ordering::SeqCst), 4);
}

#[test]
fn rpc_http_streaming_body_io_and_fmt_traits() {
  use cordis_package_sdk::rpc::http::{HttpRequestStream, HttpResponseStream};
  use core::fmt::Write as _;

  // HttpRequestStream implements core::fmt::Write and (under std) std::io::Write.
  let mut req = HttpRequestStream::from_stream_id(7);
  // Empty write is a no-op returning Ok(0) even on native without a WASM host.
  #[cfg(feature = "std")]
  {
    assert_eq!(std::io::Write::write(&mut req, &[]).unwrap(), 0);
    std::io::Write::flush(&mut req).unwrap();
    let err = std::io::Write::write(&mut req, b"abc").unwrap_err();
    assert!(err.to_string().contains("host"), "unexpected write error: {err}");
  }
  assert!(write!(req, "").is_ok());
  assert!(write!(req, "hello").is_err());

  // HttpResponseStream implements std::io::Read (empty buf or closed stream -> Ok(0)).
  #[cfg(feature = "std")]
  {
    let mut resp = HttpResponseStream::from_stream_id(9);
    assert_eq!(std::io::Read::read(&mut resp, &mut []).unwrap(), 0);
    let mut buf = [0u8; 8];
    let err = std::io::Read::read(&mut resp, &mut buf).unwrap_err();
    assert!(err.to_string().contains("host"), "unexpected read error: {err}");
  }
}

#[test]
fn formatted_logging_helpers_and_macros_coexist_with_str_fns_and_enforce_limits() {
  let _guard = ResetGuard::new();
  let id = 42u32;

  // 1. Host log_fmt + trace!..error! macros coexist with &str functions via prelude::* and crate root.
  for lvl in [HostLogLevel::Trace, HostLogLevel::Debug, HostLogLevel::Info, HostLogLevel::Warn, HostLogLevel::Error] {
    log_fmt(lvl, format_args!("static-host"));
    log_fmt(lvl, format_args!("dyn-host:{id}"));
  }
  trace("fn-trace");
  debug("fn-debug");
  info("fn-info");
  warn("fn-warn");
  error("fn-error");
  trace!("static-trace");
  trace!("static-trace-comma",);
  debug!("dyn-debug={id}");
  info!("dyn-info={}", id);
  warn!("dyn-warn={}", id,);
  error!("multi={} {}", id, "boom",);
  info("root-fn");
  cordis_package_sdk::info!("root-macro:{id}");

  // 2. RPC logger log_fmt, Logger::log_fmt, Logger::log_fmt_with_fields, and rpc_log!.
  let scoped = Logger::new("auth").with_field("env", "test");
  let lvl = logger::LogLevel::Debug;
  for res in [
    rpc::logger::log_fmt(logger::LogLevel::Info, "auth", format_args!("static")),
    rpc::logger::log_fmt(logger::LogLevel::Warn, "auth", format_args!("id={id}")),
    scoped.log_fmt(logger::LogLevel::Info, format_args!("static")),
    scoped.log_fmt(logger::LogLevel::Error, format_args!("id={id}")),
    scoped.log_fmt_with_fields(logger::LogLevel::Info, format_args!("static"), [("k", "v")]),
    scoped.log_fmt_with_fields(logger::LogLevel::Warn, format_args!("id={id}"), [("k", "v")]),
    rpc_log!(trace, "auth", "static-trace"),
    rpc_log!(debug, "auth", "static-debug",),
    rpc_log!(info, "auth", "id={id}"),
    rpc_log!(warn, "auth", "id={}", id,),
    rpc_log!(error, "auth", "err={} {}", id, "x"),
    rpc_log!(target: "auth", info, "target-static"),
    rpc_log!(target: "auth", lvl, "target-var={id}"),
    rpc_log!(target: "auth", logger::LogLevel::Warn, "target-expr={}", id,),
    rpc_log!(scoped, trace, "scoped-static"),
    rpc_log!(&scoped, info, "scoped-dyn={id}"),
    rpc_log!(scoped, lvl, "scoped-var={}", id,),
    rpc_log!(scoped, logger::LogLevel::Error, "scoped-expr={id}"),
    rpc_log!(scoped, info, fields: [("req", "1")], "scoped-fields-static"),
    rpc_log!(&scoped, warn, fields: [("req", "2")], "scoped-fields-dyn={}", id,),
    rpc_log!(scoped, logger::LogLevel::Error, fields: [("req", "3")], "scoped-fields-expr={id}"),
  ] {
    assert_unsupported(res);
  }

  // 3. Payload-limit errors propagate through log_fmt and rpc_log!.
  let big = "x".repeat(DEFAULT_MAX_WIRE_PAYLOAD_BYTES + 1);
  for err in [
    rpc::logger::log_fmt(logger::LogLevel::Info, "t", format_args!("{big}")).unwrap_err(),
    scoped.log_fmt(logger::LogLevel::Error, format_args!("{big}")).unwrap_err(),
    scoped.log_fmt_with_fields(logger::LogLevel::Warn, format_args!("{big}"), [("k", "v")]).unwrap_err(),
    rpc_log!(info, "t", "{big}").unwrap_err(),
    rpc_log!(scoped, error, "{big}").unwrap_err(),
    rpc_log!(scoped, warn, fields: [("k", "v")], "{big}").unwrap_err(),
  ] {
    assert!(err.contains("exceeds limit"), "expected limit error, got: {err}");
  }
}

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use cordis_package_sdk::prelude::*;
use cordis_package_sdk::runtime::{dispatch_call, dispatch_event, run_disposers};
use cordis_package_sdk::services::http::HttpStreamOpenResponse;
use cordis_package_sdk::services::kv::{
  KvCasResult, KvCompareAndSwapRequest, KvCompareAndSwapResponse, KvDeleteManyRequest, KvDeleteManyResponse, KvGetManyRequest, KvGetManyResponse, KvGetRequest, KvGetResponse, KvGetVersionedRequest,
  KvGetVersionedResponse, KvListKeysPageRequest, KvListKeysPageResponse, KvSetEntry, KvSetManyRequest, KvSetRequest, KvSetWithTtlRequest, KvVersionedValue,
};
use cordis_package_sdk::services::server::{HttpStreamChunkResponse, HttpStreamRouteCloseResponse, HttpStreamRouteResponse, HttpStreamingRequestEnvelope};
use cordis_package_sdk::services::ssr::HeadElement;
use cordis_package_sdk::{HttpRequestStream as RootReqStream, HttpResponseStream as RootRespStream, KvStore as RootKvStore, Logger as RootLogger, with_host_call_handler};

use crate::common::{ResetGuard, UNSUPPORTED_HOST_MSG, assert_unsupported, close_stream, dispatch_http, dispatch_typed, make_http_request, open_stream, pull_chunk, register_recording};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PluginConfig {
  greeting: String,
}

#[test]
fn local_callbacks_o1_routing_reentrancy_and_disposers() {
  let _guard = ResetGuard::new();

  // Default CordisPlugin::on_call dispatches local callbacks without host::provide.
  assert!(provide(SERVICE_SERVER, |_, _| Ok(Vec::new())).is_err());
  assert!(provide(SERVICE_SSR, |_, _| Ok(Vec::new())).is_err());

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

  // O(1) table across 256 pairs, replacement, service isolation, and reentrancy.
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

  // Bad payload, error propagation, self-unregister, and self-replacement.
  assert!(dispatch_call(SERVICE_SERVER, "route_0", &[0xFF; 6]).is_err());
  register_callback(SERVICE_SERVER, "fail", |_: ()| -> Result<(), String> { Err("boom".into()) });
  assert_eq!(dispatch_typed::<(), ()>(SERVICE_SERVER, "fail", &()).unwrap_err(), "boom");

  register_callback(SERVICE_SERVER, "once", |_: ()| {
    assert!(unregister_callback(SERVICE_SERVER, "once"));
    Ok(7u32)
  });
  assert_eq!(dispatch_typed::<(), u32>(SERVICE_SERVER, "once", &()).unwrap(), 7);
  assert!(dispatch_typed::<(), u32>(SERVICE_SERVER, "once", &()).is_err());

  register_callback(SERVICE_SERVER, "swap", |_: ()| {
    register_callback(SERVICE_SERVER, "swap", |_: ()| Ok(2u32));
    Ok(1u32)
  });
  assert_eq!((dispatch_typed::<(), u32>(SERVICE_SERVER, "swap", &()).unwrap(), dispatch_typed::<(), u32>(SERVICE_SERVER, "swap", &()).unwrap()), (1, 2));

  assert!(unregister_callback(SERVICE_SERVER, "health"));
  assert!(!unregister_callback(SERVICE_SERVER, "health"));

  // Disposers execute LIFO, clear all callbacks, and are idempotent on repeat.
  let order = Arc::new(Mutex::new(Vec::new()));
  for n in [1, 2] {
    let o = Arc::clone(&order);
    on_dispose(move || o.lock().unwrap().push(n));
  }
  DefaultCallPlugin::dispose();
  assert_eq!(*order.lock().unwrap(), vec![2, 1]);
  assert!(dispatch_call(SERVICE_SERVER, "route_0", &encode(&1u32).unwrap()).is_err());
  assert!(dispatch_call(SERVICE_SSR, "route_1", &encode(&1u32).unwrap()).is_err());
  run_disposers();
  assert_eq!(*order.lock().unwrap(), vec![2, 1]);
}

#[test]
fn typed_server_and_ssr_callbacks_streaming_and_cleanup() {
  let _guard = ResetGuard::new();

  // Buffered route callback + trailing-byte rejection + off_route.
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
  assert!(dispatch_call(SERVICE_SERVER, "route:echo", &trailing).is_err());
  assert!(rpc::server::off_route("route:echo") && !rpc::server::off_route("route:echo") && dispatch_http("route:echo", &req).is_err());

  // Manual streaming route + chunk pull + close callbacks.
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
  assert!(rpc::server::off_stream_chunk() && !rpc::server::off_stream_chunk() && pull_chunk(77, None).is_err());
  assert!(!close_stream(77).unwrap().closed);
  assert!(rpc::server::off_stream_close() && rpc::server::off_route("route:stream"));

  // SSR head hook & dynamic slot provider wire compatibility.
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

  assert!(rpc::ssr::off_head_hook("head:seo") && !rpc::ssr::off_head_hook("head:seo"));
  assert!(rpc::ssr::off_slot_provider("slot:banner") && !rpc::ssr::off_slot_provider("slot:banner"));
}

#[test]
fn borrowed_rpc_request_tuples_match_owned_wire_structs() {
  fn assert_parity<B: Serialize, O: Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug>(b: &B, o: &O) {
    let bb = encode(b).unwrap();
    assert_eq!(bb, encode(o).unwrap());
    assert_eq!(decode::<O>(&bb).unwrap(), *o);
  }
  let pc = encode(&42u32).unwrap();
  let batch = vec![kv::KvSetEntry { key: "k1".into(), value: b"v1".to_vec(), ttl_ms: Some(100) }];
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
  assert_parity(&("head.seo", 10i32), &ssr::RegisterHeadHookRequest { event_name: "head.seo".into(), priority: 10 });
}

#[test]
fn native_stubs_rpc_clients_logger_kv_and_stream_guards() {
  let _guard = ResetGuard::new();

  // Log wrappers across prelude, crate-root, and runtime module.
  for lvl in [HostLogLevel::Trace, HostLogLevel::Debug, HostLogLevel::Info, HostLogLevel::Warn, HostLogLevel::Error] {
    log(lvl, "noop");
  }
  trace("t");
  debug("d");
  info("i");
  warn("w");
  error("e");
  cordis_package_sdk::trace("t");
  cordis_package_sdk::debug("d");
  cordis_package_sdk::info("i");
  cordis_package_sdk::warn("w");
  cordis_package_sdk::error("e");
  cordis_package_sdk::runtime::trace("t");
  cordis_package_sdk::runtime::debug("d");
  cordis_package_sdk::runtime::info("i");
  cordis_package_sdk::runtime::warn("w");
  cordis_package_sdk::runtime::error("e");

  // Core host stubs + failed registrations do not leak callbacks.
  assert_eq!(emit_raw("t", b"p").unwrap_err(), GuestError::Host(UNSUPPORTED_HOST_MSG.into()));
  assert_eq!(emit("t", &42u32).unwrap_err(), GuestError::Host(UNSUPPORTED_HOST_MSG.into()));
  assert_eq!(on_raw("t", |_| Ok(())).unwrap_err(), GuestError::Host(UNSUPPORTED_HOST_MSG.into()));
  assert_eq!(on::<u32, _>("t", |_| Ok(())).unwrap_err(), GuestError::Host(UNSUPPORTED_HOST_MSG.into()));
  assert_eq!(provide("svc", |_, _| Ok(Vec::new())).unwrap_err(), GuestError::Host(UNSUPPORTED_HOST_MSG.into()));
  assert_unsupported(call_raw("svc", "ping", b""));
  assert_eq!(call::<u32, u32>("svc", "ping", &1).unwrap_err(), GuestError::Host(UNSUPPORTED_HOST_MSG.into()));

  assert_unsupported(rpc::server::register_route_handler("GET", "/a", "ev:a", |_| Ok(HttpResponseEnvelope::text("a"))));
  assert!(!rpc::server::off_route("ev:a"));
  assert_unsupported(rpc::server::register_streaming_route_handler("GET", "/b", "ev:b", |_| Ok(HttpStreamRouteResponse::ok(1).eof(true))));
  assert!(!rpc::server::off_route("ev:b"));
  assert_unsupported(rpc::ssr::register_head_hook_handler("ev:head", 0, |_, _| Ok(Vec::new())));
  assert!(!rpc::ssr::off_head_hook("ev:head"));
  assert_unsupported(rpc::ssr::register_slot_provider_handler("main", "ev:slot", 0, |_, _| Ok(String::new())));
  assert!(!rpc::ssr::off_slot_provider("ev:slot"));

  // All RPC client surfaces accept borrowed/owned inputs and enforce wire bounds.
  let owned = String::from("/tmp/file");
  let bytes = b"hello".to_vec();
  assert_unsupported(rpc::fs::read_file("/tmp/file"));
  assert_unsupported(rpc::fs::read_file(&owned));
  assert_unsupported(rpc::fs::write_file("/tmp/file", b"hello"));
  assert_unsupported(rpc::fs::write_file(owned.clone(), bytes.clone()));
  assert_unsupported(rpc::fs::stat(&owned));
  assert_unsupported(rpc::fs::read_dir("/tmp"));
  assert_unsupported(rpc::fs::mkdir("/tmp/d", true));
  assert_unsupported(rpc::fs::remove("/tmp/d", true, true));
  assert_unsupported(rpc::fs::rename("/a", "/b"));
  assert_unsupported(rpc::http::request(&http::HttpRequest::get("https://example.test/")));
  assert_unsupported(rpc::http::stream_open(&http::HttpStreamOpenRequest::get("https://example.test/s")));
  assert_unsupported(rpc::http::stream_read(1, Some(64)));
  assert_unsupported(rpc::http::stream_close(1));
  assert_unsupported(rpc::http::stream_request_open(&http::HttpStreamRequestOpenRequest::post("https://example.test/up")));
  assert_unsupported(rpc::http::stream_write(1, b"chunk"));
  assert_unsupported(rpc::http::stream_finish(1));
  assert_unsupported(rpc::http::get("https://example.test/ping"));
  assert_unsupported(rpc::http::post_bytes("https://example.test/raw", bytes.clone()));
  assert_unsupported(rpc::http::post_postcard("https://example.test/rpc", &true));
  assert_unsupported(rpc::timer::schedule(&timer::ScheduleTimerRequest { delay_ms: 10, event_name: "t".into(), payload: Vec::new(), repeat: false }));
  assert_unsupported(rpc::timer::cancel(1));
  assert_unsupported(rpc::timer::schedule_cron(&timer::ScheduleCronRequest { expression: "* * * * *".into(), utc_offset_secs: 0, event_name: "t".into(), payload: Vec::new() }));
  assert_unsupported(rpc::timer::schedule_named(&timer::ScheduleNamedTimerRequest {
    name: "job".into(),
    kind: timer::NamedTimerKind::Timeout { delay_ms: 10 },
    policy: timer::ConflictPolicy::Reject,
    event_name: "t".into(),
    payload: Vec::new(),
  }));
  assert_unsupported(rpc::timer::cancel_named("job"));
  assert_unsupported(rpc::timer::pause_named("job"));
  assert_unsupported(rpc::timer::resume_named("job"));
  assert_unsupported(rpc::timer::get_named("job"));
  assert_unsupported(rpc::timer::list_named());
  assert_unsupported(rpc::logger::log(&logger::LogEntry::info("sdk", "hi")));
  assert_unsupported(rpc::env::get("HOME"));
  assert_unsupported(rpc::env::list());
  assert_unsupported(rpc::variables::get("TOKEN"));
  assert_unsupported(rpc::variables::list());
  assert_unsupported(rpc::server::register_route("GET", "/x", "ev.x"));
  assert_unsupported(rpc::server::register_streaming_route("GET", "/y", "ev.y"));
  assert_unsupported(rpc::server::unregister_route(1));
  assert_unsupported(rpc::ssr::register_head_hook("h", 0));
  assert_unsupported(rpc::ssr::unregister_head_hook(1));
  assert_unsupported(rpc::ssr::register_slot_provider("s", ssr::SlotProviderSource::Text("hi".into()), 0));
  assert_unsupported(rpc::ssr::unregister_slot_provider(1));
  assert_unsupported(rpc::ssr::render_fragment(&ssr::RenderFragmentRequest { fragment: "f".into(), path: "/".into(), props: Vec::new() }));
  assert_unsupported(rpc::ssr::render_template(&ssr::RenderTemplateRequest { template_id: "t".into(), props: Vec::new() }));

  // Scoped Logger handle + level helpers.
  let scoped = Logger::new("auth").with_field("service", "oauth").with_fields([("region", "us-west")]);
  assert_eq!(scoped, RootLogger::new("auth").with_field("service", "oauth").with_field("region", "us-west"));
  assert_eq!((scoped.target(), scoped.default_fields().len()), ("auth", 2));
  assert_eq!(scoped.entry(logger::LogLevel::Info, "boot"), logger::LogEntry::info("auth", "boot").field("service", "oauth").field("region", "us-west"));
  assert_unsupported(rpc::logger::error("t", "e"));
  assert_unsupported(rpc::logger::warn("t", "w"));
  assert_unsupported(rpc::logger::info("t", "i"));
  assert_unsupported(rpc::logger::debug("t", "d"));
  assert_unsupported(rpc::logger::trace("t", "tr"));
  assert_unsupported(scoped.error("m"));
  assert_unsupported(scoped.warn("m"));
  assert_unsupported(scoped.info("m"));
  assert_unsupported(scoped.debug("m"));
  assert_unsupported(scoped.trace("m"));
  assert_unsupported(scoped.error_with("m", [("k", "v")]));
  assert_unsupported(scoped.warn_with("m", [("k", "v")]));
  assert_unsupported(scoped.info_with("m", [("k", "v")]));
  assert_unsupported(scoped.debug_with("m", [("k", "v")]));
  assert_unsupported(scoped.trace_with("m", [("k", "v")]));

  // Scoped KvStore native stubs & wire bounds.
  let store = KvStore::open("sessions");
  assert_eq!(store, RootKvStore::open(String::from("sessions")));
  assert_eq!(store.name(), "sessions");
  assert_unsupported(store.get("k"));
  assert_unsupported(store.set("k", b"v"));
  assert_unsupported(store.set_with_ttl("k", b"v", 5_000));
  assert_unsupported(store.delete("k"));
  assert_unsupported(store.exists("k"));
  assert_unsupported(store.list_keys());
  assert_unsupported(store.list_keys_prefix("u:"));
  assert_unsupported(store.list_keys_page(Some("u:"), None, Some(5)));
  assert_unsupported(store.increment("c", 1, Some(1_000)));
  assert_unsupported(store.get_versioned("k"));
  assert_unsupported(store.compare_and_swap("k", None, b"v", None));
  assert_unsupported(store.get_many(&["k1", "k2"]));
  assert_unsupported(store.set_many(&[KvSetEntry { key: "k1".into(), value: b"v".to_vec(), ttl_ms: None }]));
  assert_unsupported(store.delete_many(&["k1"]));
  assert_unsupported(store.get_postcard::<u32>("k"));
  assert_unsupported(store.get_versioned_postcard::<u32>("k"));
  assert_unsupported(store.set_postcard("k", &7u32));
  assert_unsupported(store.set_postcard_with_ttl("k", &7u32, 60_000));
  assert_unsupported(store.compare_and_swap_postcard("k", None, &7u32, None));
  assert_unsupported(store.get_str("k"));
  assert_unsupported(store.set_str("k", "v"));

  // Oversized payload checks across emit/call/fs/http/logger/kv.
  let big = vec![0u8; MAX_WIRE_PAYLOAD_BYTES + 1];
  let big_str = "x".repeat(MAX_WIRE_PAYLOAD_BYTES + 1);
  assert!(matches!(emit("big", &big), Err(GuestError::PayloadTooLarge { limit: MAX_WIRE_PAYLOAD_BYTES, .. })));
  assert!(matches!(call::<Vec<u8>, ()>("svc", "m", &big), Err(GuestError::PayloadTooLarge { limit: MAX_WIRE_PAYLOAD_BYTES, .. })));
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

  // RAII HTTP response & request stream guards: close idempotency, status checks, drop.
  assert_unsupported(HttpResponseStream::open(&http::HttpStreamOpenRequest::get("https://example.test/s")));
  let mut rs: HttpResponseStream = HttpStreamOpenResponse { stream_id: 42, status: 200, headers: vec![("Content-Type".into(), "text/plain".into())] }.into();
  assert_eq!((rs.stream_id(), rs.status(), rs.is_success(), rs.is_client_error(), rs.is_server_error(), rs.is_closed()), (42, 200, true, false, false, false));
  assert_eq!(rs.header("content-type"), Some("text/plain"));
  assert_unsupported(rs.read(Some(1024)));
  assert_unsupported(rs.close());
  assert!(rs.is_closed() && !rs.close().unwrap());
  assert!(rs.read(Some(64)).unwrap_err().contains("already closed") && rs.read_all(1024).unwrap_err().contains("already closed"));

  let mut rs404: HttpResponseStream = HttpStreamOpenResponse { stream_id: 43, status: 404, headers: Vec::new() }.into();
  assert!(rs404.is_client_error());
  assert_unsupported(rs404.read_all(64));
  assert!(rs404.is_closed());
  assert!(HttpResponseStream::from(HttpStreamOpenResponse { stream_id: 44, status: 503, headers: Vec::new() }).is_server_error());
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
fn kv_store_real_host_handler_execution_and_error_paths() {
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  struct UserRecord {
    id: u64,
    role: String,
  }
  let store = KvStore::open("app");
  let mut mem: BTreeMap<String, (Vec<u8>, u64, Option<u64>)> = BTreeMap::new();
  let mut next_ver = 0u64;

  with_host_call_handler(
    move |service, method, payload| {
      assert_eq!(service, SERVICE_KV);
      match method {
        "set" => {
          let r: KvSetRequest = decode(payload).map_err(|e| e.to_string())?;
          next_ver += 1;
          mem.insert(r.key, (r.value, next_ver, None));
          encode(&()).map_err(|e| e.to_string())
        }
        "set_with_ttl" => {
          let r: KvSetWithTtlRequest = decode(payload).map_err(|e| e.to_string())?;
          next_ver += 1;
          mem.insert(r.key, (r.value, next_ver, Some(r.ttl_ms)));
          encode(&()).map_err(|e| e.to_string())
        }
        "get" => {
          let r: KvGetRequest = decode(payload).map_err(|e| e.to_string())?;
          encode(&KvGetResponse { value: mem.get(&r.key).map(|(v, _, _)| v.clone()) }).map_err(|e| e.to_string())
        }
        "get_versioned" => {
          let r: KvGetVersionedRequest = decode(payload).map_err(|e| e.to_string())?;
          encode(&KvGetVersionedResponse { entry: mem.get(&r.key).map(|(v, ver, _)| KvVersionedValue { value: v.clone(), version: *ver }) }).map_err(|e| e.to_string())
        }
        "compare_and_swap" => {
          let r: KvCompareAndSwapRequest = decode(payload).map_err(|e| e.to_string())?;
          let cur = mem.get(&r.key).map(|(_, ver, _)| *ver);
          let result = if cur == r.expected_version {
            next_ver += 1;
            mem.insert(r.key, (r.value, next_ver, r.ttl_ms));
            KvCasResult::Swapped { version: next_ver }
          } else {
            KvCasResult::Conflict { current_version: cur }
          };
          encode(&KvCompareAndSwapResponse { result }).map_err(|e| e.to_string())
        }
        "list_keys_page" => {
          let r: KvListKeysPageRequest = decode(payload).map_err(|e| e.to_string())?;
          let prefix = r.prefix.as_deref().unwrap_or("");
          let matching: Vec<String> = mem.keys().filter(|k| k.starts_with(prefix) && r.cursor.as_deref().is_none_or(|c| k.as_str() > c)).cloned().collect();
          let lim = r.limit.map_or(matching.len(), |l| l as usize);
          let has_more = matching.len() > lim;
          let keys: Vec<String> = matching.into_iter().take(lim).collect();
          let next_cursor = has_more.then(|| keys.last().cloned()).flatten();
          encode(&KvListKeysPageResponse { keys, next_cursor }).map_err(|e| e.to_string())
        }
        "get_many" => {
          let r: KvGetManyRequest = decode(payload).map_err(|e| e.to_string())?;
          encode(&KvGetManyResponse { values: r.keys.iter().map(|k| mem.get(k).map(|(v, _, _)| v.clone())).collect() }).map_err(|e| e.to_string())
        }
        "set_many" => {
          let r: KvSetManyRequest = decode(payload).map_err(|e| e.to_string())?;
          for e in r.entries {
            if e.ttl_ms == Some(0) {
              mem.remove(&e.key);
            } else {
              next_ver += 1;
              mem.insert(e.key, (e.value, next_ver, e.ttl_ms));
            }
          }
          encode(&()).map_err(|e| e.to_string())
        }
        "delete_many" => {
          let r: KvDeleteManyRequest = decode(payload).map_err(|e| e.to_string())?;
          let deleted = r.keys.into_iter().filter(|k| mem.remove(k).is_some()).count() as u32;
          encode(&KvDeleteManyResponse { deleted }).map_err(|e| e.to_string())
        }
        other => Err(format!("unexpected method: {other}")),
      }
    },
    || {
      let alice = UserRecord { id: 1, role: "admin".into() };
      let bob = UserRecord { id: 2, role: "editor".into() };
      let bob_v2 = UserRecord { id: 2, role: "owner".into() };

      store.set_postcard("u:1", &alice).unwrap();
      assert_eq!(store.get_postcard::<UserRecord>("u:1").unwrap(), Some(alice));
      assert_eq!(store.get_postcard::<UserRecord>("u:missing").unwrap(), None);

      store.set_postcard_with_ttl("u:2", &bob, 30_000).unwrap();
      let (got_bob, ver) = store.get_versioned_postcard::<UserRecord>("u:2").unwrap().unwrap();
      assert_eq!(got_bob, bob);
      assert_eq!(store.compare_and_swap_postcard("u:2", Some(ver + 99), &bob_v2, None).unwrap(), KvCasResult::Conflict { current_version: Some(ver) });
      let KvCasResult::Swapped { version: new_ver } = store.compare_and_swap_postcard("u:2", Some(ver), &bob_v2, Some(60_000)).unwrap() else {
        panic!("expected Swapped");
      };
      assert_eq!(store.get_versioned_postcard::<UserRecord>("u:2").unwrap(), Some((bob_v2, new_ver)));

      store.set_str("msg:hi", "world").unwrap();
      assert_eq!(store.get_str("msg:hi").unwrap().as_deref(), Some("world"));
      assert_eq!(store.get_str("msg:none").unwrap(), None);

      store.set_many(&[KvSetEntry { key: "u:3".into(), value: b"v3".to_vec(), ttl_ms: None }, KvSetEntry { key: "u:4".into(), value: b"v4".to_vec(), ttl_ms: Some(1_000) }]).unwrap();
      assert_eq!(store.get_many(&["u:3", "u:missing", "u:4"]).unwrap(), vec![Some(b"v3".to_vec()), None, Some(b"v4".to_vec())]);

      let p1 = store.list_keys_page(Some("u:"), None, Some(2)).unwrap();
      assert_eq!((p1.keys.as_slice(), p1.next_cursor.as_deref()), (&["u:1".to_string(), "u:2".to_string()][..], Some("u:2")));
      let p2 = store.list_keys_page(Some("u:"), p1.next_cursor.as_deref(), Some(10)).unwrap();
      assert_eq!((p2.keys.as_slice(), p2.next_cursor), (&["u:3".to_string(), "u:4".to_string()][..], None));

      assert_eq!(store.delete_many(&["u:3", "u:missing", "u:4", "u:3"]).unwrap(), 2);
      assert_eq!(store.get_many(&["u:3", "u:4"]).unwrap(), vec![None, None]);
    },
  );

  // Decode error paths + host error propagation.
  with_host_call_handler(
    |_, method, _| match method {
      "get" => encode(&KvGetResponse { value: Some(vec![0xff, 0xfe, 0xfd]) }).map_err(|e| e.to_string()),
      "get_versioned" => encode(&KvGetVersionedResponse { entry: Some(KvVersionedValue { value: vec![0xff, 0xfe], version: 7 }) }).map_err(|e| e.to_string()),
      _ => Ok(vec![0xff; 3]),
    },
    || {
      assert!(store.get_postcard::<UserRecord>("bad").unwrap_err().contains("postcard"));
      assert!(store.get_versioned_postcard::<UserRecord>("bad").unwrap_err().contains("postcard"));
      assert!(store.get_str("bad").unwrap_err().contains("utf-8"));
      assert!(store.list_keys_page(None, None, Some(1)).unwrap_err().contains("postcard"));
      assert!(store.get_many(&["k"]).unwrap_err().contains("postcard"));
      assert!(store.delete_many(&["k"]).unwrap_err().contains("postcard"));
      assert!(store.compare_and_swap_postcard("k", None, &UserRecord { id: 1, role: "x".into() }, None).unwrap_err().contains("postcard"));
    },
  );
  with_host_call_handler(
    |_, method, _| Err(format!("denied:{method}")),
    || {
      let rec = UserRecord { id: 9, role: "guest".into() };
      assert_eq!(store.get_postcard::<UserRecord>("k").unwrap_err(), "denied:get");
      assert_eq!(store.get_versioned_postcard::<UserRecord>("k").unwrap_err(), "denied:get_versioned");
      assert_eq!(store.set_postcard("k", &rec).unwrap_err(), "denied:set");
      assert_eq!(store.set_postcard_with_ttl("k", &rec, 500).unwrap_err(), "denied:set_with_ttl");
      assert_eq!(store.compare_and_swap_postcard("k", None, &rec, None).unwrap_err(), "denied:compare_and_swap");
      assert_eq!(store.get_str("k").unwrap_err(), "denied:get");
      assert_eq!(store.set_str("k", "v").unwrap_err(), "denied:set");
      assert_eq!(store.list_keys_page(None, None, Some(1)).unwrap_err(), "denied:list_keys_page");
      assert_eq!(store.get_many(&["k"]).unwrap_err(), "denied:get_many");
      assert_eq!(store.set_many(&[KvSetEntry { key: "k".into(), value: b"v".to_vec(), ttl_ms: None }]).unwrap_err(), "denied:set_many");
      assert_eq!(store.delete_many(&["k"]).unwrap_err(), "denied:delete_many");
    },
  );
  assert_unsupported(store.get_str("k"));
}

#[test]
fn cordis_plugin_macros_and_service_router_contract() {
  let _guard = ResetGuard::new();

  struct TraitPlugin;
  impl CordisPlugin for TraitPlugin {
    type Config = PluginConfig;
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
  assert!(TraitPlugin::on_call(SERVICE_SERVER, "greet", &encode(&make_http_request("GET", "/world")).unwrap()).is_err());

  // Custom overrides + unit config + plugin! macro (success & failure).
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
      rpc::ssr::on_slot_provider("fn.slot", move |slot, _| Ok(format!("{}:{slot}", cfg.greeting)));
      Ok(())
    }
    plugin!(PluginConfig, init);
    pub fn check() {
      cordis_package_sdk::__apply_trait_plugin::<__CordisFnPlugin>(&encode(&PluginConfig { greeting: "hi".into() }).unwrap()).unwrap();
      let payload = encode(&("hero", b"".as_slice())).unwrap();
      assert_eq!(decode::<String>(&__CordisFnPlugin::on_call(SERVICE_SSR, "fn.slot", &payload).unwrap()).unwrap(), "hi:hero");
      __CordisFnPlugin::dispose();
      assert!(__CordisFnPlugin::on_call(SERVICE_SSR, "fn.slot", &payload).is_err());
    }
  }
  mod fn_plugin_err {
    use super::*;
    fn fail(cfg: PluginConfig) -> Result<(), String> {
      Err(format!("bad greeting: {}", cfg.greeting))
    }
    plugin!(PluginConfig, fail);
    pub fn check() {
      let err = cordis_package_sdk::__apply_trait_plugin::<__CordisFnPlugin>(&encode(&PluginConfig { greeting: "nope".into() }).unwrap()).unwrap_err();
      assert_eq!(err, "bad greeting: nope");
    }
  }
  fn_plugin_ok::check();
  fn_plugin_err::check();

  // ServiceRouter: typed, raw, replaced, unknown, bad payload, and native register error.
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
  assert!(router.dispatch("add", &[0xFF; 6]).is_err());
  assert_eq!(ServiceRouter::new().method("ping", |_: ()| Ok(1u8)).register("math.svc").unwrap_err(), GuestError::Host(UNSUPPORTED_HOST_MSG.into()));
}

#[test]
fn http_router_verbs_nest_merge_middleware_rollback_and_unregister() {
  let _guard = ResetGuard::new();

  // Verbs + multi-register coexistence + callback precedence + reentrancy.
  let (ids, reg) = register_recording(
    HttpRouter::default()
      .get("/health", |r| Ok(HttpResponseEnvelope::text(format!("get:{}", r.path))))
      .post("/items", |r| Ok(HttpResponseEnvelope::text(format!("post:{}", String::from_utf8_lossy(&r.body)))))
      .put("/items/:id", |r| Ok(HttpResponseEnvelope::text(format!("put:{}", r.param("id").unwrap_or("")))))
      .patch("/items/:id", |_| Ok(HttpResponseEnvelope::text("patch")))
      .delete("/items/:id", |_| Ok(HttpResponseEnvelope::text("delete")))
      .route("OPTIONS", "/items", |_| Ok(HttpResponseEnvelope::text("options"))),
  );
  assert_eq!(ids, vec![1, 2, 3, 4, 5, 6]);
  assert_eq!(dispatch_http(&reg[0].3, &make_http_request("GET", "/health")).unwrap().body, b"get:/health");
  let mut post_req = make_http_request("POST", "/items");
  post_req.body = b"payload".to_vec();
  assert_eq!(dispatch_http(&reg[1].3, &post_req).unwrap().body, b"post:payload");
  let mut put_req = make_http_request("PUT", "/items/99");
  put_req.params.insert("id".into(), "99".into());
  assert_eq!(dispatch_http(&reg[2].3, &put_req).unwrap().body, b"put:99");
  assert!(dispatch_http("http:99:GET:/nope", &make_http_request("GET", "/nope")).unwrap_err().contains("http:99:GET:/nope"));

  // Local callback overrides HttpRouter entry until unregistered.
  register_callback_raw(SERVICE_SERVER, &reg[0].3, |_| encode(&HttpResponseEnvelope::text("override")).map_err(|e| e.to_string()));
  assert_eq!(dispatch_http(&reg[0].3, &make_http_request("GET", "/health")).unwrap().body, b"override");
  assert!(unregister_callback(SERVICE_SERVER, &reg[0].3));
  assert_eq!(dispatch_http(&reg[0].3, &make_http_request("GET", "/health")).unwrap().body, b"get:/health");

  // Additive second registration + isolated rollback on failure.
  let mut reg2_key = String::new();
  let reg2_ids = HttpRouter::new()
    .post("/jobs", |_| Ok(HttpResponseEnvelope::text("created")))
    .register_routes_with(
      |_, _, _, key| {
        reg2_key = key.to_string();
        Ok(100)
      },
      |_| Ok(true),
    )
    .unwrap();
  assert_eq!(reg2_ids, vec![100]);
  assert_eq!(dispatch_http(&reg2_key, &make_http_request("POST", "/jobs")).unwrap().body, b"created");
  let mut rolled_back = Vec::new();
  let mut next_id = 10u64;
  let err = HttpRouter::new()
    .get("/a", |_| Ok(HttpResponseEnvelope::text("a")))
    .post("/b", |_| Ok(HttpResponseEnvelope::text("b")))
    .delete("/boom", |_| Ok(HttpResponseEnvelope::text("boom")))
    .register_routes_with(
      |_, _, path, _| {
        if path == "/boom" {
          return Err("route limit exceeded".into());
        }
        let id = next_id;
        next_id += 1;
        Ok(id)
      },
      |id| {
        rolled_back.push(id);
        Ok(true)
      },
    )
    .unwrap_err();
  assert_eq!((err.as_str(), rolled_back.as_slice()), ("route limit exceeded", &[11, 10][..]));
  assert_eq!(dispatch_http(&reg[0].3, &make_http_request("GET", "/health")).unwrap().body, b"get:/health");
  assert_unsupported(HttpRouter::new().get("/native", |_| Ok(HttpResponseEnvelope::text("n"))).register());

  // Unregister drops captured closure state immediately.
  run_disposers();
  let captured = Arc::new(String::from("heavy-state"));
  let weak = Arc::downgrade(&captured);
  let mut keys = Vec::new();
  HttpRouter::new()
    .get("/ephemeral", move |_| Ok(HttpResponseEnvelope::text(captured.as_str())))
    .register_routes_with(
      |_, _, _, key| {
        keys.push(key.to_string());
        Ok(42)
      },
      |_| Ok(true),
    )
    .unwrap();
  assert!(weak.upgrade().is_some());
  assert!(!HttpRouter::unregister_route_with(42, |_| Ok(false)).unwrap() && weak.upgrade().is_some());
  assert!(HttpRouter::unregister_route_with(42, |id| Ok(id == 42)).unwrap() && weak.upgrade().is_none());
  assert!(dispatch_http(&keys[0], &make_http_request("GET", "/ephemeral")).is_err());
  assert_unsupported(HttpRouter::unregister_route(42));

  // Nest path normalization across edge cases + multi-level nesting.
  run_disposers();
  let (_, nested) = register_recording(
    HttpRouter::new()
      .nest("/api/", HttpRouter::new().get("/users", |_| Ok(HttpResponseEnvelope::text("users"))).get("/", |_| Ok(HttpResponseEnvelope::text("api-root"))))
      .nest("/", HttpRouter::new().get("/users", |_| Ok(HttpResponseEnvelope::text("slash-users"))))
      .nest("", HttpRouter::new().get("", |_| Ok(HttpResponseEnvelope::text("empty-root"))))
      .nest("/", HttpRouter::new().get("/", |_| Ok(HttpResponseEnvelope::text("slash-root"))))
      .nest("/api//", HttpRouter::new().nest("/v1/", HttpRouter::new().get("/items/:id", |_| Ok(HttpResponseEnvelope::text("item"))))),
  );
  let paths: Vec<&str> = nested.iter().map(|r| r.2.as_str()).collect();
  assert_eq!(paths, vec!["/api/users", "/api", "/users", "/", "/", "/api/v1/items/:id"]);

  // Middleware order, mutation, short-circuit, and merge isolation.
  run_disposers();
  let trace: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));
  let (t_h, t_c, t_o, t_i) = (Arc::clone(&trace), Arc::clone(&trace), Arc::clone(&trace), Arc::clone(&trace));
  let child = HttpRouter::new()
    .get("/secret", move |req| {
      t_h.lock().unwrap().push("handler");
      Ok(HttpResponseEnvelope::text(req.headers.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join(",")))
    })
    .wrap(move |mut req, next| {
      t_c.lock().unwrap().push("child:before");
      if req.header("x-block") == Some("child") {
        t_c.lock().unwrap().push("child:short");
        return Ok(HttpResponseEnvelope::text("child-denied").status(403));
      }
      req.headers.push(("x-child".into(), "1".into()));
      let mut res = next(req)?;
      res.headers.push(("x-res-child".into(), "1".into()));
      t_c.lock().unwrap().push("child:after");
      Ok(res)
    });
  let (_, mw_reg) = register_recording(
    HttpRouter::new()
      .wrap(move |mut req, next| {
        t_o.lock().unwrap().push("outer:before");
        if req.header("x-block") == Some("outer") {
          t_o.lock().unwrap().push("outer:short");
          return Ok(HttpResponseEnvelope::text("outer-denied").status(401));
        }
        req.headers.push(("x-outer".into(), "1".into()));
        let mut res = next(req)?;
        res.headers.push(("x-res-outer".into(), "1".into()));
        t_o.lock().unwrap().push("outer:after");
        Ok(res)
      })
      .wrap(move |mut req, next| {
        t_i.lock().unwrap().push("inner:before");
        req.headers.push(("x-inner".into(), "1".into()));
        let mut res = next(req)?;
        res.headers.push(("x-res-inner".into(), "1".into()));
        t_i.lock().unwrap().push("inner:after");
        Ok(res)
      })
      .nest("/v1", child),
  );
  let res = dispatch_http(&mw_reg[0].3, &make_http_request("GET", "/v1/secret")).unwrap();
  assert_eq!(res.body, b"x-outer=1,x-inner=1,x-child=1");
  assert_eq!(*trace.lock().unwrap(), vec!["outer:before", "inner:before", "child:before", "handler", "child:after", "inner:after", "outer:after"]);

  trace.lock().unwrap().clear();
  let mut blk = make_http_request("GET", "/v1/secret");
  blk.headers.push(("x-block".into(), "child".into()));
  assert_eq!(dispatch_http(&mw_reg[0].3, &blk).unwrap().status, 403);
  assert_eq!(*trace.lock().unwrap(), vec!["outer:before", "inner:before", "child:before", "child:short", "inner:after", "outer:after"]);

  trace.lock().unwrap().clear();
  blk.headers[0].1 = "outer".into();
  assert_eq!(dispatch_http(&mw_reg[0].3, &blk).unwrap().status, 401);
  assert_eq!(*trace.lock().unwrap(), vec!["outer:before", "outer:short"]);

  // Merge preserves per-router middleware isolation.
  run_disposers();
  let ra = HttpRouter::new().get("/a", |r| Ok(HttpResponseEnvelope::text(r.headers.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join(",")))).wrap(|mut r, n| {
    r.headers.push(("x-from".into(), "a".into()));
    n(r)
  });
  let rb = HttpRouter::new().get("/b", |r| Ok(HttpResponseEnvelope::text(r.headers.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join(",")))).wrap(|mut r, n| {
    r.headers.push(("x-from".into(), "b".into()));
    n(r)
  });
  let (_, m_reg) = register_recording(ra.merge(rb).wrap(|mut r, n| {
    r.headers.push(("x-shared".into(), "1".into()));
    n(r)
  }));
  assert_eq!(dispatch_http(&m_reg[0].3, &make_http_request("GET", "/a")).unwrap().body, b"x-shared=1,x-from=a");
  assert_eq!(dispatch_http(&m_reg[1].3, &make_http_request("GET", "/b")).unwrap().body, b"x-shared=1,x-from=b");
}

#[test]
fn http_router_streaming_on_close_reentrancy_and_inbound_duplex() {
  let _guard = ResetGuard::new();

  // 1. Unified streaming routes with middleware, EOF, short-circuit, explicit close, manual override, and rollback.
  let closed: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));
  let (c1, c2) = (Arc::clone(&closed), Arc::clone(&closed));
  let sub = HttpRouter::new()
    .get("/info", |r| Ok(HttpResponseEnvelope::text(format!("info:{}", r.header("x-outer").unwrap_or("")))))
    .stream_get("/events", move |r| {
      let (o, s, c) = (r.header("x-outer").unwrap_or("").to_string(), r.header("x-sub").unwrap_or("").to_string(), Arc::clone(&c1));
      Ok(HttpStreamBody::sse().initial_chunk(format!("init:{o}:{s}").into_bytes()).from_chunks(vec![b"c1".to_vec(), b"c2".to_vec()]).on_close(move || c.lock().unwrap().push("events")))
    })
    .wrap(|mut r, n| {
      r.headers.push(("x-sub".into(), "1".into()));
      let mut res = n(r)?;
      res.headers.push(("x-res-sub".into(), "1".into()));
      Ok(res)
    });
  let extra = HttpRouter::new()
    .stream_post("/up", move |_| {
      let c = Arc::clone(&c2);
      Ok(HttpStreamBody::ok().status(202).initial_chunk(b"start".to_vec()).chunks(|_| Ok(HttpStreamChunkResponse { chunk: b"more".to_vec(), eof: false })).on_close(move || {
        c.lock().unwrap().push("up");
      }))
    })
    .stream_put("/p", |_| Ok(HttpStreamBody::ok().eof(true)))
    .stream_patch("/pa", |_| Ok(HttpStreamBody::ok().eof(true)))
    .stream_delete("/d", |_| Ok(HttpStreamBody::ok().eof(true)));
  let (_, reg) = register_recording(HttpRouter::new().nest("/api", sub).merge(extra).wrap(|mut r, n| {
    if r.header("x-deny") == Some("1") {
      return Ok(HttpResponseEnvelope::text("blocked").status(401));
    }
    r.headers.push(("x-outer".into(), "yes".into()));
    let mut res = n(r)?;
    res.headers.push(("x-res-outer".into(), "yes".into()));
    Ok(res)
  }));
  assert_eq!((reg[0].0, reg[1].0, reg[2].0), (HttpRouteKind::Buffered, HttpRouteKind::Streaming, HttpRouteKind::Streaming));
  assert_eq!(dispatch_http(&reg[0].3, &make_http_request("GET", "/api/info")).unwrap().body, b"info:yes");

  let open = open_stream(&reg[1].3, &make_http_request("GET", "/api/events"));
  assert_eq!((open.status, open.initial_chunk.as_slice(), open.eof), (200, b"init:yes:1".as_slice(), false));
  assert_eq!(pull_chunk(open.stream_id, Some(64)).unwrap().chunk, b"c1");
  let ch2 = pull_chunk(open.stream_id, Some(64)).unwrap();
  assert!(ch2.eof && ch2.chunk == b"c2");
  assert_eq!(*closed.lock().unwrap(), vec!["events"]);
  assert!(pull_chunk(open.stream_id, None).is_err());

  let mut deny = make_http_request("GET", "/api/events");
  deny.headers.push(("x-deny".into(), "1".into()));
  let denied = open_stream(&reg[1].3, &deny);
  assert_eq!((denied.status, denied.initial_chunk.as_slice(), denied.eof), (401, b"blocked".as_slice(), true));
  assert!(pull_chunk(denied.stream_id, None).is_err());

  let up = open_stream(&reg[2].3, &make_http_request("POST", "/up"));
  assert!(close_stream(up.stream_id).unwrap().closed && !close_stream(up.stream_id).unwrap().closed);
  assert_eq!(*closed.lock().unwrap(), vec!["events", "up"]);

  // Manual on_stream_chunk takes precedence over managed streams.
  let up2 = open_stream(&reg[2].3, &make_http_request("POST", "/up"));
  rpc::server::on_stream_chunk(|_| Ok(HttpStreamChunkResponse { chunk: b"manual".to_vec(), eof: false }));
  assert_eq!(pull_chunk(up2.stream_id, None).unwrap().chunk, b"manual");
  assert!(rpc::server::off_stream_chunk());
  run_disposers();
  assert_eq!(*closed.lock().unwrap(), vec!["events", "up", "up"]);

  // 2. on_close runs exactly once across all exit paths (immediate EOF, no producer, producer err, mw override/err, direct drop/replace) + reentrant SDK access.
  let counters: Vec<Arc<AtomicUsize>> = (0..6).map(|_| Arc::new(AtomicUsize::new(0))).collect();
  let mk_close = |a: &Arc<AtomicUsize>| {
    let a = Arc::clone(a);
    move || {
      register_callback("reentrant", "cb", |x: u32| Ok(x + 1));
      assert_eq!(dispatch_typed::<u32, u32>("reentrant", "cb", &1).unwrap(), 2);
      assert!(unregister_callback("reentrant", "cb"));
      a.fetch_add(1, Ordering::SeqCst);
    }
  };
  let (a0, a1, a2, a3, a4, a5) = (Arc::clone(&counters[0]), Arc::clone(&counters[1]), Arc::clone(&counters[2]), Arc::clone(&counters[3]), Arc::clone(&counters[4]), Arc::clone(&counters[5]));
  let (_, exit_reg) = register_recording(
    HttpRouter::new()
      .stream_get("/imm", move |_| Ok(HttpStreamBody::ok().initial_chunk(b"done".to_vec()).eof(true).on_close(mk_close(&a0))))
      .stream_get("/none", move |_| Ok(HttpStreamBody::ok().initial_chunk(b"only".to_vec()).on_close(mk_close(&a1))))
      .stream_get("/perr", move |_| {
        let mut step = 0u8;
        Ok(
          HttpStreamBody::ok()
            .chunks(move |_| {
              step += 1;
              if step == 1 { Ok(HttpStreamChunkResponse { chunk: b"ok".to_vec(), eof: false }) } else { Err("cursor failed".into()) }
            })
            .on_close(mk_close(&a2)),
        )
      })
      .stream_get("/mwo", move |_| Ok(HttpStreamBody::ok().chunks(|_| Ok(HttpStreamChunkResponse { chunk: Vec::new(), eof: false })).on_close(mk_close(&a3))))
      .stream_get("/mwe", move |_| Ok(HttpStreamBody::ok().chunks(|_| Ok(HttpStreamChunkResponse { chunk: Vec::new(), eof: false })).on_close(mk_close(&a4))))
      .stream_get("/disp", move |_| Ok(HttpStreamBody::ok().chunks(|_| Ok(HttpStreamChunkResponse { chunk: Vec::new(), eof: false })).on_close(mk_close(&a5))))
      .wrap(|req, next| {
        let path = req.path.clone();
        let res = next(req)?;
        if path == "/mwo" {
          return Ok(HttpResponseEnvelope::text("overridden"));
        }
        if path == "/mwe" {
          return Err("mw failed".into());
        }
        Ok(res)
      }),
  );
  assert!(open_stream(&exit_reg[0].3, &make_http_request("GET", "/imm")).eof);
  assert!(open_stream(&exit_reg[1].3, &make_http_request("GET", "/none")).eof);
  let perr = open_stream(&exit_reg[2].3, &make_http_request("GET", "/perr"));
  assert_eq!(pull_chunk(perr.stream_id, None).unwrap().chunk, b"ok");
  assert_eq!(pull_chunk(perr.stream_id, None).unwrap_err(), "cursor failed");
  assert_eq!(open_stream(&exit_reg[3].3, &make_http_request("GET", "/mwo")).initial_chunk, b"overridden");
  assert_eq!(dispatch_call(SERVICE_SERVER, &exit_reg[4].3, &encode(&make_http_request("GET", "/mwe")).unwrap()).unwrap_err(), "mw failed");
  let _disp = open_stream(&exit_reg[5].3, &make_http_request("GET", "/disp"));
  run_disposers();
  for (i, ctr) in counters.iter().enumerate() {
    assert_eq!(ctr.load(Ordering::SeqCst), 1, "exit path {i} should fire on_close once");
  }

  // Replacing on_close disarms prior callback; direct drop fires replacement once.
  let (d1, d2) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
  {
    let (a, b) = (Arc::clone(&d1), Arc::clone(&d2));
    let _body = HttpStreamBody::ok().on_close(move || _ = a.fetch_add(1, Ordering::SeqCst)).on_close(move || _ = b.fetch_add(1, Ordering::SeqCst));
  }
  assert_eq!((d1.load(Ordering::SeqCst), d2.load(Ordering::SeqCst)), (0, 1));

  // 3. HttpStreamingRequestEnvelope, IncomingRequest, inbound & duplex streaming routes + unregister cleanup.
  let env = HttpStreamingRequestEnvelope {
    method: "POST".into(),
    url: "/upload/42?mode=fast".into(),
    path: "/upload/42".into(),
    headers: vec![("Content-Type".into(), "application/octet-stream".into()), ("X-Auth".into(), "token".into())],
    query: vec![("mode".into(), "fast".into())],
    params: BTreeMap::from([("id".into(), "42".into())]),
    body_stream_id: 77,
  };
  assert_eq!(decode::<HttpStreamingRequestEnvelope>(&encode(&env).unwrap()).unwrap(), env);
  assert!(HttpStreamingRequestEnvelope { headers: vec![("X-Bad\r\n".into(), "v".into())], ..env.clone() }.validate_headers().is_err());

  let mut incoming = IncomingRequest::from_envelope(env.clone());
  assert_eq!((incoming.method(), incoming.path(), incoming.header("x-auth"), incoming.query_param("mode"), incoming.param("id")), ("POST", "/upload/42", Some("token"), Some("fast"), Some("42")));
  assert_eq!(incoming.body().stream_id(), 77);
  let mut body_handle = incoming.into_body();
  assert_unsupported(body_handle.read_chunk(Some(1024)));
  drop(body_handle);

  let (cap_in, cap_dup) = (Arc::new(String::from("in-state")), Arc::new(String::from("dup-state")));
  let (w_in, w_dup) = (Arc::downgrade(&cap_in), Arc::downgrade(&cap_dup));
  let (_, io_reg) = register_recording(
    HttpRouter::new()
      .inbound_stream_route("POST", "/in", move |mut r| {
        let path = r.path().to_string();
        let sid = r.body().stream_id();
        Ok(HttpResponseEnvelope::text(format!("{cap_in}:{path}:{sid}")))
      })
      .duplex_stream_route("POST", "/dup", move |mut r| Ok(HttpStreamBody::ok().initial_chunk(format!("{}:{}", cap_dup, r.body().stream_id()).into_bytes()).eof(true))),
  );
  assert_eq!((io_reg[0].0, io_reg[1].0), (HttpRouteKind::InboundStreaming, HttpRouteKind::DuplexStreaming));
  let in_res: HttpResponseEnvelope = dispatch_typed(SERVICE_SERVER, &io_reg[0].3, &env).unwrap();
  assert_eq!(in_res.body, b"in-state:/upload/42:77");
  let dup_res: HttpStreamRouteResponse = dispatch_typed(SERVICE_SERVER, &io_reg[1].3, &env).unwrap();
  assert!(dup_res.eof && dup_res.initial_chunk == b"dup-state:77");

  assert!(HttpRouter::unregister_route_with(1, |id| Ok(id == 1)).unwrap() && w_in.upgrade().is_none());
  assert!(HttpRouter::unregister_route_with(2, |id| Ok(id == 2)).unwrap() && w_dup.upgrade().is_none());
}

#[test]
fn dx_helpers_plugin_macros_responses_timers_kv_and_http() {
  use cordis_package_sdk::services::http::{HttpRequest, HttpResponse};
  use cordis_package_sdk::services::kv::{KvIncrementRequest, KvIncrementResponse};
  use cordis_package_sdk::services::timer::{ScheduleTimerRequest, ScheduleTimerResponse};

  let _guard = ResetGuard::new();

  // 1. Concise `plugin!` macro forms: zero-config and custom dispose hook.
  mod zero_cfg_plugin {
    use super::*;
    pub static APPLIED: AtomicUsize = AtomicUsize::new(0);
    plugin!(|| {
      APPLIED.fetch_add(1, Ordering::SeqCst);
      Ok(())
    });
    pub fn run() {
      cordis_package_sdk::__apply_trait_plugin::<__CordisFnPlugin>(&[]).unwrap();
    }
  }
  zero_cfg_plugin::run();
  assert_eq!(zero_cfg_plugin::APPLIED.load(Ordering::SeqCst), 1);

  mod dispose_plugin {
    use super::*;
    pub static ORDER: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());
    plugin!(
      PluginConfig,
      |cfg| {
        assert_eq!(cfg.greeting, "hi");
        on_dispose(|| ORDER.lock().unwrap().push("registered-disposer"));
        Ok(())
      },
      || {
        ORDER.lock().unwrap().push("custom-dispose");
      }
    );
    pub fn run_and_dispose() {
      let bytes = encode(&PluginConfig { greeting: "hi".into() }).unwrap();
      cordis_package_sdk::__apply_trait_plugin::<__CordisFnPlugin>(&bytes).unwrap();
      <__CordisFnPlugin as CordisPlugin>::dispose();
    }
  }
  dispose_plugin::run_and_dispose();
  assert_eq!(*dispose_plugin::ORDER.lock().unwrap(), vec!["custom-dispose", "registered-disposer"]);

  // 2. HttpResponseEnvelope DX constructors.
  let html = HttpResponseEnvelope::html("<h1>hi</h1>");
  assert_eq!((html.status, html.headers.as_slice(), html.body.as_slice()), (200, &[("content-type".to_string(), "text/html;charset=UTF-8".to_string())][..], b"<h1>hi</h1>".as_slice()));
  let redir = HttpResponseEnvelope::redirect(302, "/login");
  assert_eq!((redir.status, redir.headers.as_slice(), redir.body.is_empty()), (302, &[("location".to_string(), "/login".to_string())][..], true));
  let pc = HttpResponseEnvelope::postcard(201, &42u32).unwrap();
  assert_eq!((pc.status, decode::<u32>(&pc.body).unwrap()), (201, 42));
  #[cfg(feature = "json")]
  {
    let js = HttpResponseEnvelope::json(202, &PluginConfig { greeting: "ok".into() }).unwrap();
    assert_eq!(js.status, 202);
    assert_eq!(js.headers.as_slice(), &[("content-type".to_string(), "application/json".to_string())][..]);
    assert_eq!(serde_json::from_slice::<PluginConfig>(&js.body).unwrap().greeting, "ok");
  }

  // 3. rpc::timer::{after, every, after_typed, every_typed} wire compatibility.
  let seen_timers = Arc::new(Mutex::new(Vec::<ScheduleTimerRequest>::new()));
  let seen_timers_c = Arc::clone(&seen_timers);
  let timer_res = with_host_call_handler(
    move |svc, method, payload| {
      assert_eq!((svc, method), (SERVICE_TIMER, "schedule"));
      let req: ScheduleTimerRequest = decode(payload).unwrap();
      let mut g = seen_timers_c.lock().unwrap();
      g.push(req);
      encode(&ScheduleTimerResponse { timer_id: g.len() as u64 }).map_err(|e| e.to_string())
    },
    || -> Result<Vec<u64>, String> {
      Ok(vec![
        rpc::timer::after(50, "t.one", b"raw")?,
        rpc::timer::every(100, "t.rep", b"tick")?,
        rpc::timer::after_typed(75, "t.typed", &99u32)?,
        rpc::timer::every_typed(200, "t.typed_rep", &"pulse")?,
      ])
    },
  )
  .unwrap();
  assert_eq!(timer_res, vec![1, 2, 3, 4]);
  let timers = seen_timers.lock().unwrap();
  assert_eq!((timers[0].delay_ms, timers[0].event_name.as_str(), timers[0].payload.as_slice(), timers[0].repeat), (50, "t.one", b"raw".as_slice(), false));
  assert_eq!((timers[1].delay_ms, timers[1].event_name.as_str(), timers[1].payload.as_slice(), timers[1].repeat), (100, "t.rep", b"tick".as_slice(), true));
  assert_eq!((timers[2].delay_ms, decode::<u32>(&timers[2].payload).unwrap(), timers[2].repeat), (75, 99, false));
  assert_eq!((timers[3].delay_ms, decode::<String>(&timers[3].payload).unwrap().as_str(), timers[3].repeat), (200, "pulse", true));

  // 4. KvStore::{get_or_default_postcard, incr, decr}.
  let store = RootKvStore::open("metrics");
  let kv_out = with_host_call_handler(
    |svc, method, payload| {
      assert_eq!(svc, SERVICE_KV);
      match method {
        "get" => {
          let req: KvGetRequest = decode(payload).unwrap();
          let value = if req.key == "present" { Some(encode(&77u32).unwrap()) } else { None };
          encode(&KvGetResponse { value }).map_err(|e| e.to_string())
        }
        "increment" => {
          let req: KvIncrementRequest = decode(payload).unwrap();
          encode(&KvIncrementResponse { value: 10 + req.delta }).map_err(|e| e.to_string())
        }
        other => Err(format!("unexpected kv method {other}")),
      }
    },
    || -> Result<(u32, u32, i64, i64), String> { Ok((store.get_or_default_postcard::<u32>("missing")?, store.get_or_default_postcard::<u32>("present")?, store.incr("hits")?, store.decr("hits")?)) },
  )
  .unwrap();
  assert_eq!(kv_out, (0, 77, 11, 9));

  // 5. rpc::http::{get_text, get_postcard, delete, post_bytes(&[u8])}.
  let http_out = with_host_call_handler(
    |svc, method, payload| {
      assert_eq!((svc, method), (SERVICE_HTTP, "request"));
      let req: HttpRequest = decode(payload).unwrap();
      let body = match (req.method.as_str(), req.url.as_str()) {
        ("GET", "https://example.test/txt") => b"hello-text".to_vec(),
        ("GET", "https://example.test/pc") => encode(&123u32).unwrap(),
        ("DELETE", "https://example.test/item/1") => b"deleted".to_vec(),
        ("POST", "https://example.test/raw") => req.body,
        _ => return Err("unexpected request".into()),
      };
      encode(&HttpResponse { status: 200, headers: Vec::new(), body }).map_err(|e| e.to_string())
    },
    || -> Result<(String, u32, Vec<u8>, Vec<u8>), String> {
      Ok((
        rpc::http::get_text("https://example.test/txt")?,
        rpc::http::get_postcard::<u32>("https://example.test/pc")?,
        rpc::http::delete("https://example.test/item/1")?.body,
        rpc::http::post_bytes("https://example.test/raw", b"zero-alloc-slice")?.body,
      ))
    },
  )
  .unwrap();
  assert_eq!(http_out, ("hello-text".into(), 123, b"deleted".to_vec(), b"zero-alloc-slice".to_vec()));
}

#[test]
fn http_router_wrap_enforces_middleware_on_inbound_and_duplex_streams() {
  use cordis_package_sdk::services::server::{HttpRequestBodyCloseRequest, HttpRequestBodyCloseResponse, HttpRequestBodyReadRequest, HttpRequestBodyReadResponse};

  let _guard = ResetGuard::new();

  let calls = Arc::new(Mutex::new(Vec::<(String, u64)>::new()));
  let calls_c = Arc::clone(&calls);
  let handler_hits = Arc::new(AtomicUsize::new(0));
  let h_in = Arc::clone(&handler_hits);
  let h_dup = Arc::clone(&handler_hits);
  let h_merged = Arc::clone(&handler_hits);

  let child = HttpRouter::new()
    .inbound_stream_route("POST", "/in", move |mut req| {
      h_in.fetch_add(1, Ordering::SeqCst);
      let outer = req.header("x-outer").unwrap_or("").to_string();
      let child = req.header("x-child").unwrap_or("").to_string();
      let sid = req.body().stream_id();
      Ok(HttpResponseEnvelope::text(format!("in:{outer}:{child}:{sid}")))
    })
    .duplex_stream_route("POST", "/dup", move |mut req| {
      h_dup.fetch_add(1, Ordering::SeqCst);
      let outer = req.header("x-outer").unwrap_or("").to_string();
      let child = req.header("x-child").unwrap_or("").to_string();
      let sid = req.body().stream_id();
      Ok(HttpStreamBody::ok().initial_chunk(format!("dup:{outer}:{child}:{sid}").into_bytes()).from_chunks(vec![b"tail".to_vec()]))
    })
    .wrap(|mut req, next| {
      if req.header("x-deny") == Some("child") {
        return Ok(HttpResponseEnvelope::text("child-denied").status(403));
      }
      req.headers.push(("x-child".into(), "1".into()));
      let mut res = next(req)?;
      res.headers.push(("x-res-child".into(), "1".into()));
      Ok(res)
    });

  let merged = HttpRouter::new()
    .inbound_stream_route("POST", "/merged", move |mut req| {
      h_merged.fetch_add(1, Ordering::SeqCst);
      let outer = req.header("x-outer").unwrap_or("").to_string();
      let merged_hdr = req.header("x-merged").unwrap_or("").to_string();
      let sid = req.body().stream_id();
      Ok(HttpResponseEnvelope::text(format!("merged:{outer}:{merged_hdr}:{sid}")))
    })
    .wrap(|mut req, next| {
      req.headers.push(("x-merged".into(), "yes".into()));
      let mut res = next(req)?;
      res.headers.push(("x-res-merged".into(), "yes".into()));
      Ok(res)
    });

  let (_, reg) = register_recording(HttpRouter::new().nest("/v1", child).merge(merged).wrap(|mut req, next| {
    if req.header("x-deny") == Some("outer") {
      return Ok(HttpResponseEnvelope::text("outer-denied").status(401));
    }
    req.headers.push(("x-outer".into(), "ok".into()));
    let mut res = next(req)?;
    res.headers.push(("x-res-outer".into(), "ok".into()));
    Ok(res)
  }));

  assert_eq!((reg[0].0, reg[1].0, reg[2].0), (HttpRouteKind::InboundStreaming, HttpRouteKind::DuplexStreaming, HttpRouteKind::InboundStreaming));

  let mk_env = |path: &str, sid: u64, deny: Option<&str>| HttpStreamingRequestEnvelope {
    method: "POST".into(),
    url: path.into(),
    path: path.into(),
    headers: deny.map(|d| vec![("X-Deny".into(), d.into())]).unwrap_or_default(),
    query: Vec::new(),
    params: BTreeMap::new(),
    body_stream_id: sid,
  };

  with_host_call_handler(
    move |svc, method, payload| {
      assert_eq!(svc, SERVICE_SERVER);
      match method {
        "request_body_close" => {
          let req: HttpRequestBodyCloseRequest = decode(payload).map_err(|e| e.to_string())?;
          calls_c.lock().unwrap().push((method.into(), req.stream_id));
          encode(&HttpRequestBodyCloseResponse { closed: true }).map_err(|e| e.to_string())
        }
        "request_body_read" => {
          let req: HttpRequestBodyReadRequest = decode(payload).map_err(|e| e.to_string())?;
          calls_c.lock().unwrap().push((method.into(), req.stream_id));
          encode(&HttpRequestBodyReadResponse { chunk: Vec::new(), eof: true }).map_err(|e| e.to_string())
        }
        other => Err(format!("unexpected server method {other}")),
      }
    },
    || {
      // 1. Short-circuiting middleware rejects before handler runs and auto-closes the inbound body stream.
      let denied_in: HttpResponseEnvelope = dispatch_typed(SERVICE_SERVER, &reg[0].3, &mk_env("/v1/in", 101, Some("outer"))).unwrap();
      assert_eq!((denied_in.status, denied_in.body.as_slice()), (401, b"outer-denied".as_slice()));
      let denied_dup: HttpStreamRouteResponse = dispatch_typed(SERVICE_SERVER, &reg[1].3, &mk_env("/v1/dup", 102, Some("child"))).unwrap();
      assert_eq!((denied_dup.status, denied_dup.initial_chunk.as_slice(), denied_dup.eof), (403, b"child-denied".as_slice(), true));
      assert_eq!(handler_hits.load(Ordering::SeqCst), 0);
      assert_eq!(*calls.lock().unwrap(), vec![("request_body_close".to_string(), 101), ("request_body_close".to_string(), 102)]);
      calls.lock().unwrap().clear();

      // 2. Allowed requests forward mutated headers into IncomingRequest and wrap response headers.
      let ok_in: HttpResponseEnvelope = dispatch_typed(SERVICE_SERVER, &reg[0].3, &mk_env("/v1/in", 201, None)).unwrap();
      assert_eq!((ok_in.status, ok_in.body.as_slice()), (200, b"in:ok:1:201".as_slice()));
      assert!(ok_in.headers.iter().any(|(k, v)| k == "x-res-child" && v == "1"));
      assert!(ok_in.headers.iter().any(|(k, v)| k == "x-res-outer" && v == "ok"));

      let ok_dup: HttpStreamRouteResponse = dispatch_typed(SERVICE_SERVER, &reg[1].3, &mk_env("/v1/dup", 202, None)).unwrap();
      assert_eq!((ok_dup.status, ok_dup.initial_chunk.as_slice(), ok_dup.eof), (200, b"dup:ok:1:202".as_slice(), false));
      assert!(ok_dup.headers.iter().any(|(k, v)| k == "x-res-child" && v == "1"));
      assert!(ok_dup.headers.iter().any(|(k, v)| k == "x-res-outer" && v == "ok"));
      let chunk = pull_chunk(ok_dup.stream_id, Some(64)).unwrap();
      assert_eq!((chunk.chunk.as_slice(), chunk.eof), (b"tail".as_slice(), true));

      // 3. Merged router enforces both its own middleware and outer wrapper middleware.
      let ok_merged: HttpResponseEnvelope = dispatch_typed(SERVICE_SERVER, &reg[2].3, &mk_env("/merged", 203, None)).unwrap();
      assert_eq!((ok_merged.status, ok_merged.body.as_slice()), (200, b"merged:ok:yes:203".as_slice()));
      assert!(ok_merged.headers.iter().any(|(k, v)| k == "x-res-merged" && v == "yes"));
      assert!(ok_merged.headers.iter().any(|(k, v)| k == "x-res-outer" && v == "ok"));
      assert_eq!(handler_hits.load(Ordering::SeqCst), 3);
    },
  );
}

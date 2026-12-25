use std::collections::{BTreeMap, VecDeque};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use cordis_package_sdk::fs::{
  ReadFileRangeRequest, ReadFileRangeResponse, WriteStreamAbortRequest, WriteStreamAbortResponse, WriteStreamChunkRequest, WriteStreamChunkResponse, WriteStreamFinishRequest, WriteStreamOpenRequest,
  WriteStreamOpenResponse,
};
use cordis_package_sdk::prelude::*;
use cordis_package_sdk::runtime::{dispatch_call, dispatch_event, run_disposers};
use cordis_package_sdk::services::http::{
  HttpRequest, HttpResponse, HttpStreamCloseRequest, HttpStreamCloseResponse, HttpStreamFinishRequest, HttpStreamOpenRequest, HttpStreamOpenResponse, HttpStreamReadRequest, HttpStreamReadResponse,
  HttpStreamRequestOpenRequest, HttpStreamRequestOpenResponse, HttpStreamWriteRequest, HttpStreamWriteResponse,
};
use cordis_package_sdk::services::kv::{
  KvCasResult, KvCompareAndSwapRequest, KvCompareAndSwapResponse, KvDeleteManyRequest, KvDeleteManyResponse, KvGetManyRequest, KvGetManyResponse, KvGetRequest, KvGetResponse, KvGetVersionedRequest,
  KvGetVersionedResponse, KvIncrementRequest, KvIncrementResponse, KvListKeysPageRequest, KvListKeysPageResponse, KvSetEntry, KvSetManyRequest, KvSetRequest, KvSetWithTtlRequest, KvVersionedValue,
};
use cordis_package_sdk::services::logger::LogEntry;
use cordis_package_sdk::services::server::{
  HttpRequestBodyCloseRequest, HttpRequestBodyCloseResponse, HttpRequestBodyReadRequest, HttpRequestBodyReadResponse, HttpStreamChunkResponse, HttpStreamRouteCloseResponse, HttpStreamRouteResponse,
  POSTCARD_CONTENT_TYPE, RegisterRouteRequest, RegisterRouteResponse, UnregisterRouteRequest, UnregisterRouteResponse,
};
#[cfg(feature = "ssr")]
use cordis_package_sdk::services::ssr::HeadElement;
use cordis_package_sdk::services::timer::{ScheduleTimerRequest, ScheduleTimerResponse};
use cordis_package_sdk::{HttpRequestStream as RootReqStream, HttpResponseStream as RootRespStream, KvStore as RootKvStore, Logger as RootLogger, with_host_call_handler};

use crate::common::{ResetGuard, UNSUPPORTED_HOST_MSG, assert_unsupported, close_stream, dispatch_http, dispatch_typed, make_http_request, open_stream, pull_chunk};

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

    assert!(rpc::ssr::off_head_hook("head:seo") && !rpc::ssr::off_head_hook("head:seo"));
    assert!(rpc::ssr::off_slot_provider("slot:banner") && !rpc::ssr::off_slot_provider("slot:banner"));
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
  #[cfg(feature = "ssr")]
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
  #[cfg(feature = "ssr")]
  {
    assert_unsupported(rpc::ssr::register_head_hook_handler("ev:head", 0, |_, _| Ok(Vec::new())));
    assert!(!rpc::ssr::off_head_hook("ev:head"));
    assert_unsupported(rpc::ssr::register_slot_provider_handler("main", "ev:slot", 0, |_, _| Ok(String::new())));
    assert!(!rpc::ssr::off_slot_provider("ev:slot"));
  }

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
  #[cfg(feature = "ssr")]
  {
    assert_unsupported(rpc::ssr::register_head_hook("h", 0));
    assert_unsupported(rpc::ssr::unregister_head_hook(1));
    assert_unsupported(rpc::ssr::register_slot_provider("s", ssr::SlotProviderSource::Text("hi".into()), 0));
    assert_unsupported(rpc::ssr::unregister_slot_provider(1));
    assert_unsupported(rpc::ssr::render_fragment(&ssr::RenderFragmentRequest { fragment: "f".into(), path: "/".into(), props: Vec::new() }));
    assert_unsupported(rpc::ssr::render_template(&ssr::RenderTemplateRequest { template_id: "t".into(), props: Vec::new() }));
  }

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
      register_callback(SERVICE_SSR, "fn.slot", move |(slot, _): (String, Vec<u8>)| Ok(format!("{}:{slot}", cfg.greeting)));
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
fn dx_helpers_plugin_macros_responses_timers_kv_and_http() {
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
fn http_response_stream_read_all_bounds_and_request_stream_lifecycle() {
  let _guard = ResetGuard::new();

  let read_chunks = Arc::new(Mutex::new(BTreeMap::from([
    (
      101u64,
      VecDeque::from([
        Ok(HttpStreamReadResponse { chunk: b"hello ".to_vec(), eof: false }),
        Ok(HttpStreamReadResponse { chunk: Vec::new(), eof: false }),
        Ok(HttpStreamReadResponse { chunk: b"world!".to_vec(), eof: true }),
      ]),
    ),
    (102, VecDeque::from([Ok(HttpStreamReadResponse { chunk: b"1234".to_vec(), eof: false }), Ok(HttpStreamReadResponse { chunk: b"5678".to_vec(), eof: false })])),
    (103, VecDeque::from([Err(String::from("transient i/o error"))])),
    (104, VecDeque::from([Err(String::from("stream timed out"))])),
    (301, VecDeque::from([Ok(HttpStreamReadResponse { chunk: b"uploaded:part-a+part-b".to_vec(), eof: true })])),
  ])));
  let read_hints = Arc::new(Mutex::new(Vec::<(u64, Option<u32>)>::new()));
  let closed_ids: Arc<Mutex<Vec<u64>>> = Arc::new(Mutex::new(Vec::new()));
  let uploaded: Arc<Mutex<BTreeMap<u64, Vec<u8>>>> = Arc::new(Mutex::new(BTreeMap::new()));
  let next_open_id = Arc::new(AtomicUsize::new(0));
  let open_ids = [101u64, 102, 103, 104];
  let next_req_id = Arc::new(AtomicUsize::new(0));
  let req_ids = [201u64, 202, 203];

  let (rc, rh, cl, up, no, nr) = (Arc::clone(&read_chunks), Arc::clone(&read_hints), Arc::clone(&closed_ids), Arc::clone(&uploaded), Arc::clone(&next_open_id), Arc::clone(&next_req_id));

  with_host_call_handler(
    move |svc, method, payload| {
      assert_eq!(svc, SERVICE_HTTP);
      match method {
        "stream_open" => {
          let _req: HttpStreamOpenRequest = decode(payload).map_err(|e| e.to_string())?;
          let id = open_ids[no.fetch_add(1, Ordering::SeqCst)];
          encode(&HttpStreamOpenResponse { stream_id: id, status: 200, headers: vec![("content-type".into(), "application/octet-stream".into())] }).map_err(|e| e.to_string())
        }
        "stream_read" => {
          let req: HttpStreamReadRequest = decode(payload).map_err(|e| e.to_string())?;
          rh.lock().unwrap().push((req.stream_id, req.max_bytes));
          let next = rc.lock().unwrap().get_mut(&req.stream_id).and_then(VecDeque::pop_front).ok_or_else(|| format!("unexpected read for {}", req.stream_id))?;
          let resp = next?;
          encode(&resp).map_err(|e| e.to_string())
        }
        "stream_close" => {
          let req: HttpStreamCloseRequest = decode(payload).map_err(|e| e.to_string())?;
          cl.lock().unwrap().push(req.stream_id);
          encode(&HttpStreamCloseResponse { closed: true }).map_err(|e| e.to_string())
        }
        "stream_request_open" => {
          let req: HttpStreamRequestOpenRequest = decode(payload).map_err(|e| e.to_string())?;
          assert_eq!(req.method, "POST");
          let id = req_ids[nr.fetch_add(1, Ordering::SeqCst)];
          up.lock().unwrap().insert(id, Vec::new());
          encode(&HttpStreamRequestOpenResponse { stream_id: id }).map_err(|e| e.to_string())
        }
        "stream_write" => {
          let req: HttpStreamWriteRequest = decode(payload).map_err(|e| e.to_string())?;
          let len = req.chunk.len() as u32;
          up.lock().unwrap().get_mut(&req.stream_id).ok_or_else(|| "unknown upload stream".to_string())?.extend_from_slice(&req.chunk);
          encode(&HttpStreamWriteResponse { written: len }).map_err(|e| e.to_string())
        }
        "stream_finish" => {
          let req: HttpStreamFinishRequest = decode(payload).map_err(|e| e.to_string())?;
          assert_eq!(req.stream_id, 201);
          encode(&HttpStreamOpenResponse { stream_id: 301, status: 201, headers: vec![("x-done".into(), "1".into())] }).map_err(|e| e.to_string())
        }
        other => Err(format!("unexpected http method {other}")),
      }
    },
    || {
      // 1. Multi-chunk reassembly (including empty intermediate chunk) at exact max_bytes boundary.
      let mut s1 = HttpResponseStream::open(&HttpStreamOpenRequest::get("https://example.test/ok")).unwrap();
      assert_eq!(s1.read_all(12).unwrap(), b"hello world!");
      assert!(s1.is_closed());
      drop(s1);

      // 2. max_bytes overflow triggers auto-close exactly once (no duplicate close on drop).
      let mut s2 = HttpResponseStream::open(&HttpStreamOpenRequest::get("https://example.test/big")).unwrap();
      let err = s2.read_all(6).unwrap_err();
      assert!(err.contains("exceeded max_bytes limit (8 > 6)"), "got: {err}");
      assert!(s2.is_closed());
      drop(s2);

      // 3. Transient read error inside read_all triggers auto-close; host-closed error marks closed on read.
      let mut s3 = HttpResponseStream::open(&HttpStreamOpenRequest::get("https://example.test/err")).unwrap();
      assert_eq!(s3.read_all(32).unwrap_err(), "transient i/o error");
      assert!(s3.is_closed());
      drop(s3);

      let mut s4 = HttpResponseStream::open(&HttpStreamOpenRequest::get("https://example.test/timeout")).unwrap();
      assert_eq!(s4.read(Some(16)).unwrap_err(), "stream timed out");
      assert!(s4.is_closed());
      drop(s4);

      // 4. HttpRequestStream full lifecycle: open -> write -> finish -> read response stream.
      let mut req1 = HttpRequestStream::open(&HttpStreamRequestOpenRequest::post("https://example.test/up")).unwrap();
      assert_eq!(req1.write(b"part-a+").unwrap(), 7);
      assert_eq!(req1.write(b"part-b").unwrap(), 6);
      let mut resp1 = req1.finish().unwrap();
      assert_eq!((resp1.stream_id(), resp1.status(), resp1.header("x-done")), (301, 201, Some("1")));
      assert_eq!(resp1.read_all(64).unwrap(), b"uploaded:part-a+part-b");

      // 5. Unclosed HttpRequestStream triggers stream_close on drop.
      {
        let mut req2 = HttpRequestStream::open(&HttpStreamRequestOpenRequest::post("https://example.test/abort")).unwrap();
        assert_eq!(req2.write(b"partial").unwrap(), 7);
      }

      // 6. Explicit close on HttpRequestStream closes once and drop does not double-close.
      {
        let mut req3 = HttpRequestStream::open(&HttpStreamRequestOpenRequest::post("https://example.test/close")).unwrap();
        assert!(req3.close().unwrap());
        assert!(req3.is_closed());
      }
    },
  );

  // Verify read hints (remaining + 1), uploaded bytes, and exact close RPC invocations.
  assert_eq!(*read_hints.lock().unwrap(), vec![(101, Some(13)), (101, Some(7)), (101, Some(7)), (102, Some(7)), (102, Some(3)), (103, Some(33)), (104, Some(16)), (301, Some(65))]);
  assert_eq!(uploaded.lock().unwrap().get(&201).map(Vec::as_slice), Some(b"part-a+part-b".as_slice()));
  assert_eq!(*closed_ids.lock().unwrap(), vec![102, 103, 202, 203]);
}

#[test]
fn chunked_fs_and_inbound_duplex_server_streaming_rpc() {
  let _guard = ResetGuard::new();

  // 1. Chunked rpc::fs write stream (finish + abort) and looped read_file_range.
  let files: Arc<Mutex<BTreeMap<String, Vec<u8>>>> = Arc::new(Mutex::new(BTreeMap::new()));
  let pending = Arc::new(Mutex::new(BTreeMap::<u64, (String, Vec<u8>)>::new()));
  let next_fs_id = Arc::new(AtomicUsize::new(1));
  let (f_c, p_c, id_c) = (Arc::clone(&files), Arc::clone(&pending), Arc::clone(&next_fs_id));

  with_host_call_handler(
    move |svc, method, payload| {
      assert_eq!(svc, SERVICE_FS);
      match method {
        "write_stream_open" => {
          let req: WriteStreamOpenRequest = decode(payload).map_err(|e| e.to_string())?;
          let id = id_c.fetch_add(1, Ordering::SeqCst) as u64;
          p_c.lock().unwrap().insert(id, (req.path, Vec::new()));
          encode(&WriteStreamOpenResponse { stream_id: id }).map_err(|e| e.to_string())
        }
        "write_stream_chunk" => {
          let req: WriteStreamChunkRequest = decode(payload).map_err(|e| e.to_string())?;
          let mut g = p_c.lock().unwrap();
          let (_, buf) = g.get_mut(&req.stream_id).ok_or_else(|| format!("unknown fs stream {}", req.stream_id))?;
          buf.extend_from_slice(&req.chunk);
          encode(&WriteStreamChunkResponse { written: req.chunk.len() as u32 }).map_err(|e| e.to_string())
        }
        "write_stream_finish" => {
          let req: WriteStreamFinishRequest = decode(payload).map_err(|e| e.to_string())?;
          let (path, buf) = p_c.lock().unwrap().remove(&req.stream_id).ok_or_else(|| "unknown fs stream".to_string())?;
          f_c.lock().unwrap().insert(path, buf);
          encode(&()).map_err(|e| e.to_string())
        }
        "write_stream_abort" => {
          let req: WriteStreamAbortRequest = decode(payload).map_err(|e| e.to_string())?;
          let aborted = p_c.lock().unwrap().remove(&req.stream_id).is_some();
          encode(&WriteStreamAbortResponse { aborted }).map_err(|e| e.to_string())
        }
        "read_file_range" => {
          let req: ReadFileRangeRequest = decode(payload).map_err(|e| e.to_string())?;
          let g = f_c.lock().unwrap();
          let data = g.get(&req.path).ok_or_else(|| format!("missing file {}", req.path))?;
          let start = (req.offset as usize).min(data.len());
          let end = start.saturating_add(req.length as usize).min(data.len());
          encode(&ReadFileRangeResponse { data: data[start..end].to_vec(), eof: end >= data.len() }).map_err(|e| e.to_string())
        }
        other => Err(format!("unexpected fs method {other}")),
      }
    },
    || {
      let sid = rpc::fs::write_stream_open("/data/blob.bin").unwrap();
      assert_eq!(rpc::fs::write_stream_chunk(sid, b"alpha-").unwrap(), 6);
      assert_eq!(rpc::fs::write_stream_chunk(sid, b"beta-gamma").unwrap(), 10);
      rpc::fs::write_stream_finish(sid).unwrap();

      let mut reassembled = Vec::new();
      let mut offset = 0u64;
      loop {
        let range = rpc::fs::read_file_range("/data/blob.bin", offset, 5).unwrap();
        offset += range.data.len() as u64;
        reassembled.extend_from_slice(&range.data);
        if range.eof {
          break;
        }
      }
      assert_eq!(reassembled, b"alpha-beta-gamma");

      let abort_id = rpc::fs::write_stream_open("/data/aborted.bin").unwrap();
      assert_eq!(rpc::fs::write_stream_chunk(abort_id, b"discard").unwrap(), 7);
      assert!(rpc::fs::write_stream_abort(abort_id).unwrap());
      assert!(!rpc::fs::write_stream_abort(abort_id).unwrap());
      assert!(rpc::fs::write_stream_chunk(abort_id, b"more").is_err());

      let oversized = vec![0u8; DEFAULT_MAX_WIRE_PAYLOAD_BYTES + 1];
      assert!(rpc::fs::write_stream_chunk(sid, &oversized).unwrap_err().contains("exceeds limit"));
    },
  );
  assert!(!files.lock().unwrap().contains_key("/data/aborted.bin"));

  // 2. Inbound & duplex rpc::server streaming routes, request_body_read/close, and unregister_route_handler.
  let req_bodies: Arc<Mutex<BTreeMap<u64, VecDeque<HttpRequestBodyReadResponse>>>> = Arc::new(Mutex::new(BTreeMap::from([
    (501, VecDeque::from([HttpRequestBodyReadResponse { chunk: b"in-1:".to_vec(), eof: false }, HttpRequestBodyReadResponse { chunk: b"in-2".to_vec(), eof: true }])),
    (502, VecDeque::from([HttpRequestBodyReadResponse { chunk: b"dup-req".to_vec(), eof: true }])),
  ])));
  let closed_req_bodies: Arc<Mutex<Vec<u64>>> = Arc::new(Mutex::new(Vec::new()));
  let registered = Arc::new(Mutex::new(Vec::<(String, String, String, String)>::new()));
  let next_route_id = Arc::new(AtomicUsize::new(10));
  let (rb_c, cb_c, reg_c, rid_c) = (Arc::clone(&req_bodies), Arc::clone(&closed_req_bodies), Arc::clone(&registered), Arc::clone(&next_route_id));

  with_host_call_handler(
    move |svc, method, payload| {
      assert_eq!(svc, SERVICE_SERVER);
      match method {
        "register_inbound_streaming_route" | "register_duplex_streaming_route" => {
          let req: RegisterRouteRequest = decode(payload).map_err(|e| e.to_string())?;
          if req.path == "/deny" {
            return Err("route denied".into());
          }
          reg_c.lock().unwrap().push((method.into(), req.method, req.path, req.event_name));
          encode(&RegisterRouteResponse { route_id: rid_c.fetch_add(1, Ordering::SeqCst) as u64 }).map_err(|e| e.to_string())
        }
        "unregister_route" => {
          let req: UnregisterRouteRequest = decode(payload).map_err(|e| e.to_string())?;
          encode(&UnregisterRouteResponse { removed: req.route_id != 999 }).map_err(|e| e.to_string())
        }
        "request_body_read" => {
          let req: HttpRequestBodyReadRequest = decode(payload).map_err(|e| e.to_string())?;
          let next = rb_c.lock().unwrap().get_mut(&req.stream_id).and_then(VecDeque::pop_front).ok_or_else(|| "no body chunk".to_string())?;
          encode(&next).map_err(|e| e.to_string())
        }
        "request_body_close" => {
          let req: HttpRequestBodyCloseRequest = decode(payload).map_err(|e| e.to_string())?;
          cb_c.lock().unwrap().push(req.stream_id);
          encode(&HttpRequestBodyCloseResponse { closed: true }).map_err(|e| e.to_string())
        }
        other => Err(format!("unexpected server method {other}")),
      }
    },
    || {
      let make_stream_env = |path: &str, body_stream_id: u64| HttpStreamingRequestEnvelope {
        method: "POST".into(),
        url: path.into(),
        path: path.into(),
        query: Vec::new(),
        headers: Vec::new(),
        params: BTreeMap::new(),
        body_stream_id,
      };

      // Failed registrations must not leak local callbacks.
      assert_eq!(rpc::server::register_inbound_streaming_route_handler("POST", "/deny", "ev:deny_in", |_| Ok(HttpResponseEnvelope::no_content())).unwrap_err(), "route denied");
      assert!(!rpc::server::off_route("ev:deny_in"));
      assert_eq!(rpc::server::register_duplex_streaming_route_handler("POST", "/deny", "ev:deny_dup", |_| Ok(HttpStreamRouteResponse::ok(1))).unwrap_err(), "route denied");
      assert!(!rpc::server::off_route("ev:deny_dup"));

      // Inbound streaming route handler reads all body chunks and closes the body stream.
      let in_id = rpc::server::register_inbound_streaming_route_handler("POST", "/upload", "ev:upload", |req| {
        let mut buf = Vec::new();
        loop {
          let part = rpc::server::request_body_read(req.body_stream_id, Some(4))?;
          buf.extend_from_slice(&part.chunk);
          if part.eof {
            break;
          }
        }
        assert!(rpc::server::request_body_close(req.body_stream_id)?);
        Ok(HttpResponseEnvelope::text(format!("got:{}", String::from_utf8_lossy(&buf))))
      })
      .unwrap();

      let resp: HttpResponseEnvelope = dispatch_typed(SERVICE_SERVER, "ev:upload", &make_stream_env("/upload", 501)).unwrap();
      assert_eq!(resp.body, b"got:in-1:in-2");
      // unregister_route_handler keeps callback when host reports removed=false, unbinds on true.
      assert!(!rpc::server::unregister_route_handler(999, "ev:upload").unwrap());
      assert!(rpc::server::unregister_route_handler(in_id, "ev:upload").unwrap());
      assert!(dispatch_typed::<_, HttpResponseEnvelope>(SERVICE_SERVER, "ev:upload", &make_stream_env("/upload", 501)).is_err());

      // Duplex streaming route handler reads inbound body and streams outbound chunks.
      let dup_id = rpc::server::register_duplex_streaming_route_handler("POST", "/duplex", "ev:duplex", |req| {
        let part = rpc::server::request_body_read(req.body_stream_id, Some(16))?;
        let _ = rpc::server::request_body_close(req.body_stream_id)?;
        Ok(HttpStreamRouteResponse::ok(88).initial_chunk(part.chunk))
      })
      .unwrap();
      rpc::server::on_stream_chunk(|req| {
        assert_eq!(req.stream_id, 88);
        Ok(HttpStreamChunkResponse { chunk: b":tail".to_vec(), eof: true })
      });
      rpc::server::on_stream_close(|req| Ok(HttpStreamRouteCloseResponse { closed: req.stream_id == 88 }));

      let opened: HttpStreamRouteResponse = dispatch_typed(SERVICE_SERVER, "ev:duplex", &make_stream_env("/duplex", 502)).unwrap();
      assert_eq!((opened.stream_id, opened.initial_chunk.as_slice(), opened.eof), (88, b"dup-req".as_slice(), false));
      let tail = pull_chunk(88, Some(32)).unwrap();
      assert_eq!((tail.chunk.as_slice(), tail.eof), (b":tail".as_slice(), true));
      assert!(close_stream(88).unwrap().closed);
      assert!(rpc::server::unregister_route_handler(dup_id, "ev:duplex").unwrap());
      assert!(rpc::server::off_stream_chunk() && rpc::server::off_stream_close());
    },
  );
  assert_eq!(*closed_req_bodies.lock().unwrap(), vec![501, 502]);
  assert_eq!(registered.lock().unwrap().len(), 2);
}

#[test]
fn http_post_postcard_serialization_and_response_handling() {
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  struct CreateItem {
    name: String,
    count: u32,
  }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  struct CreatedItem {
    id: u64,
    accepted: bool,
  }

  let seen: Arc<Mutex<Vec<HttpRequest>>> = Arc::new(Mutex::new(Vec::new()));
  let seen_c = Arc::clone(&seen);

  with_host_call_handler(
    move |svc, method, payload| {
      assert_eq!((svc, method), (SERVICE_HTTP, "request"));
      let req: HttpRequest = decode(payload).map_err(|e| e.to_string())?;
      seen_c.lock().unwrap().push(req.clone());
      match req.url.as_str() {
        "https://api.test/items" => {
          let body: CreateItem = decode(&req.body).map_err(|e| e.to_string())?;
          assert_eq!(body, CreateItem { name: "widget".into(), count: 3 });
          encode(&HttpResponse { status: 201, headers: vec![("content-type".into(), POSTCARD_CONTENT_TYPE.into())], body: encode(&CreatedItem { id: 42, accepted: true }).unwrap() })
            .map_err(|e| e.to_string())
        }
        "https://api.test/bad-body" => encode(&HttpResponse { status: 200, headers: Vec::new(), body: vec![0xFF; 4] }).map_err(|e| e.to_string()),
        "https://api.test/conflict" => encode(&HttpResponse { status: 409, headers: Vec::new(), body: b"duplicate".to_vec() }).map_err(|e| e.to_string()),
        "https://api.test/host-err" => Err("network unreachable".into()),
        other => Err(format!("unexpected url {other}")),
      }
    },
    || {
      let item = CreateItem { name: "widget".into(), count: 3 };
      let resp = rpc::http::post_postcard("https://api.test/items", &item).unwrap();
      assert_eq!((resp.status, resp.is_success(), resp.header("content-type")), (201, true, Some(POSTCARD_CONTENT_TYPE)));
      assert_eq!(resp.postcard::<CreatedItem>().unwrap(), CreatedItem { id: 42, accepted: true });

      let bad = rpc::http::post_postcard("https://api.test/bad-body", &item).unwrap();
      assert!(bad.postcard::<CreatedItem>().is_err());

      let conflict = rpc::http::post_postcard("https://api.test/conflict", &item).unwrap();
      assert!((conflict.status, conflict.is_client_error(), conflict.text().unwrap()) == (409, true, "duplicate"));

      assert_eq!(rpc::http::post_postcard("https://api.test/host-err", &item).unwrap_err(), "network unreachable");

      // Custom request via HttpRequest::post().body_postcard().timeout_ms() preserves custom headers & timeout.
      let custom = HttpRequest::post("https://api.test/items").header("x-trace", "abc").body_postcard(&item).unwrap().timeout_ms(2_500);
      assert_eq!(rpc::http::request(&custom).unwrap().postcard::<CreatedItem>().unwrap().id, 42);
    },
  );

  let reqs = seen.lock().unwrap();
  assert_eq!(reqs[0].method, "POST");
  assert_eq!(reqs[0].headers, vec![("content-type".into(), POSTCARD_CONTENT_TYPE.into())]);
  assert_eq!(reqs[0].timeout_ms, None);
  assert_eq!(reqs[4].headers, vec![("x-trace".into(), "abc".into()), ("content-type".into(), POSTCARD_CONTENT_TYPE.into())]);
  assert_eq!(reqs[4].timeout_ms, Some(2_500));
}

#[test]
fn event_and_callback_reentrancy_and_host_handler_panic_safety() {
  let _guard = ResetGuard::new();

  // 1. Nested dispatch_event inside a custom plugin listener and inside a dispatch_call callback.
  let trace = Arc::new(Mutex::new(Vec::<String>::new()));
  let trace_c = Arc::clone(&trace);
  register_callback_raw(SERVICE_SERVER, "reentrant_evt", move |payload| {
    trace_c.lock().unwrap().push(format!("cb:{}", String::from_utf8_lossy(payload)));
    dispatch_event("inner.topic", b"nested")?;
    Ok(b"ok".to_vec())
  });
  assert_eq!(dispatch_call(SERVICE_SERVER, "reentrant_evt", b"go").unwrap(), b"ok");

  struct ReentrantEventPlugin;
  impl CordisPlugin for ReentrantEventPlugin {
    type Config = ();
    fn apply((): ()) -> Result<(), String> {
      Ok(())
    }
    fn on_event(topic: &str, payload: &[u8]) -> Result<(), String> {
      if topic == "outer.topic" {
        dispatch_event("inner.topic", payload)?;
        return Self::on_event("leaf.topic", payload);
      }
      dispatch_event(topic, payload)
    }
  }
  ReentrantEventPlugin::on_event("outer.topic", b"ping").unwrap();

  // 2. Same-key re-entrant dispatch_call: inner call sees slot removed, outer finishes and restores slot.
  register_callback::<u32, u32, _>(SERVICE_SERVER, "self_reenter", |n| {
    if n == 0 {
      let inner = dispatch_typed::<u32, u32>(SERVICE_SERVER, "self_reenter", &1);
      assert!(inner.is_err());
    }
    Ok(n + 10)
  });
  assert_eq!(dispatch_typed::<u32, u32>(SERVICE_SERVER, "self_reenter", &0).unwrap(), 10);
  assert_eq!(dispatch_typed::<u32, u32>(SERVICE_SERVER, "self_reenter", &5).unwrap(), 15);
  assert_eq!(*trace.lock().unwrap(), vec!["cb:go"]);

  // 3. with_host_call_handler panic safety: restores None when no prior handler existed.
  assert_unsupported(call_raw("svc", "op", b""));
  let res = catch_unwind(AssertUnwindSafe(|| {
    with_host_call_handler(
      |_, _, _| Ok(b"temp".to_vec()),
      || {
        assert_eq!(call_raw("svc", "op", b"").unwrap(), b"temp");
        panic!("boom inside closure");
      },
    );
  }));
  assert!(res.is_err());
  assert_unsupported(call_raw("svc", "op", b""));

  // 4. Nested with_host_call_handler panic safety: inner panic restores outer handler cleanly.
  with_host_call_handler(
    |_, _, _| Ok(b"outer".to_vec()),
    || {
      assert_eq!(call_raw("svc", "op", b"").unwrap(), b"outer");
      let inner_closure_panic = catch_unwind(AssertUnwindSafe(|| {
        with_host_call_handler(
          |_, _, _| Ok(b"inner".to_vec()),
          || {
            assert_eq!(call_raw("svc", "op", b"").unwrap(), b"inner");
            panic!("inner closure panic");
          },
        );
      }));
      assert!(inner_closure_panic.is_err());
      assert_eq!(call_raw("svc", "op", b"").unwrap(), b"outer");

      let handler_panic = catch_unwind(AssertUnwindSafe(|| {
        let _ = with_host_call_handler(|_, _, _| panic!("handler panic"), || call_raw("svc", "op", b""));
      }));
      assert!(handler_panic.is_err());
      assert_eq!(call_raw("svc", "op", b"").unwrap(), b"outer");
    },
  );
  assert_unsupported(call_raw("svc", "op", b""));
}

#[test]
fn reentrant_encoding_pool_structured_logging_and_dispatch_semantics() {
  let _guard = ResetGuard::new();

  // 1. Nested/reentrant typed RPC encoding preserves all layers cleanly via the scratch buffer pool.
  let seen_logs = Arc::new(Mutex::new(Vec::<LogEntry>::new()));
  let seen_logs_c = Arc::clone(&seen_logs);
  let seen_timers = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
  let seen_timers_c = Arc::clone(&seen_timers);
  with_host_call_handler(
    move |svc, method, payload| match (svc, method) {
      (SERVICE_TIMER, "schedule") => {
        let req: ScheduleTimerRequest = decode(payload).map_err(|e| e.to_string())?;
        let inner_msg: String = decode(&req.payload).map_err(|e| e.to_string())?;
        seen_timers_c.lock().unwrap().push((req.event_name.clone(), inner_msg));
        encode(&ScheduleTimerResponse { timer_id: 1 }).map_err(|e| e.to_string())
      }
      (SERVICE_LOGGER, "log") => {
        let entry: LogEntry = decode(payload).map_err(|e| e.to_string())?;
        seen_logs_c.lock().unwrap().push(entry);
        encode(&()).map_err(|e| e.to_string())
      }
      _ => Err(format!("unexpected call {svc}.{method}")),
    },
    || {
      // Trigger nested with_encoded (outer encodes payload, inner encodes ScheduleTimerRequest).
      for i in 0..8u32 {
        assert_eq!(rpc::timer::after_typed(25, "t.nested", &format!("msg-{i}")).unwrap(), 1);
      }

      // 2. Structured logging: exact-size iterator (no Vec) and non-exact Filter iterator both match LogEntry wire format.
      let logger = Logger::new("auth").with_field("env", "prod");
      logger.info_with("exact-fields", [("req", "r1"), ("user", "alice")]).unwrap();
      let filtered = [("a", "1"), ("skip", "x"), ("b", "2")].into_iter().filter(|(k, _)| *k != "skip");
      logger.warn_with("filtered-fields", filtered).unwrap();
      logger.debug_with("empty-fields", core::iter::empty::<(&str, &str)>()).unwrap();
    },
  );
  assert_eq!(seen_timers.lock().unwrap().len(), 8);
  assert_eq!(seen_timers.lock().unwrap()[7], ("t.nested".into(), "msg-7".into()));
  let logs = seen_logs.lock().unwrap();
  assert_eq!(logs.len(), 3);
  assert_eq!(logs[0], LogEntry::info("auth", "exact-fields").field("env", "prod").field("req", "r1").field("user", "alice"));
  assert_eq!(logs[1], LogEntry::warn("auth", "filtered-fields").field("env", "prod").field("a", "1").field("b", "2"));
  assert_eq!(logs[2], LogEntry::debug("auth", "empty-fields").field("env", "prod"));

  // 3. Reentrant dispatch: same-callback reentrancy returns clean error and preserves callback;
  //    self-replace followed by immediate reentrant call dispatches to the replacement cleanly.
  register_callback::<u32, u32, _>(SERVICE_SERVER, "reenter_err", |n| {
    if n == 0 {
      let err = dispatch_typed::<u32, u32>(SERVICE_SERVER, "reenter_err", &1).unwrap_err();
      assert!(err.contains("reentrant"), "expected reentrant error, got: {err}");
    }
    Ok(n + 1)
  });
  assert_eq!(dispatch_typed::<u32, u32>(SERVICE_SERVER, "reenter_err", &0).unwrap(), 1);
  assert_eq!(dispatch_typed::<u32, u32>(SERVICE_SERVER, "reenter_err", &41).unwrap(), 42);

  register_callback::<u32, u32, _>(SERVICE_SERVER, "replace_and_call", |n| {
    register_callback::<u32, u32, _>(SERVICE_SERVER, "replace_and_call", |m| Ok(m * 10));
    dispatch_typed::<u32, u32>(SERVICE_SERVER, "replace_and_call", &(n + 1))
  });
  assert_eq!(dispatch_typed::<u32, u32>(SERVICE_SERVER, "replace_and_call", &3).unwrap(), 40);
}

#[test]
fn fast_logger_rejects_oversized_payloads_and_untrusted_size_hints_without_oom() {
  let _guard = ResetGuard::new();

  struct LyingHintIter<I> {
    inner: I,
    hint: (usize, Option<usize>),
  }
  impl<I: Iterator> Iterator for LyingHintIter<I> {
    type Item = I::Item;
    fn next(&mut self) -> Option<Self::Item> {
      self.inner.next()
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
      self.hint
    }
  }

  let host_calls = Arc::new(AtomicUsize::new(0));
  let host_calls_c = Arc::clone(&host_calls);
  let last_entry = Arc::new(Mutex::new(None::<LogEntry>));
  let last_entry_c = Arc::clone(&last_entry);

  with_host_call_handler(
    move |svc, method, payload| {
      assert_eq!((svc, method), (SERVICE_LOGGER, "log"));
      host_calls_c.fetch_add(1, Ordering::SeqCst);
      *last_entry_c.lock().unwrap() = Some(decode(payload).map_err(|e| e.to_string())?);
      encode(&()).map_err(|e| e.to_string())
    },
    || {
      let oversized_msg = "a".repeat(DEFAULT_MAX_WIRE_PAYLOAD_BYTES + 1);
      let plain_logger = Logger::new("t");
      let scoped_logger = Logger::new("t").with_field("k", "v");

      // 1. 4 MiB + 1 byte message fails fast with PayloadTooLarge across all fast logger entrypoints.
      for err in
        [rpc::logger::info("t", &oversized_msg).unwrap_err(), plain_logger.info(&oversized_msg).unwrap_err(), scoped_logger.info_with(&oversized_msg, core::iter::empty::<(&str, &str)>()).unwrap_err()]
      {
        assert!(err.contains("exceeds limit"), "expected PayloadTooLarge, got: {err}");
      }

      // 2. Untrusted size_hint() == (usize::MAX, Some(usize::MAX)) fails fast with PayloadTooLarge without panicking or allocating.
      let max_empty = LyingHintIter { inner: core::iter::empty::<(&str, &str)>(), hint: (usize::MAX, Some(usize::MAX)) };
      let max_empty_with_defaults = LyingHintIter { inner: core::iter::empty::<(&str, &str)>(), hint: (usize::MAX, Some(usize::MAX)) };
      let max_oversized = LyingHintIter { inner: core::iter::once(("k", oversized_msg.as_str())), hint: (usize::MAX, Some(usize::MAX)) };
      for err in [plain_logger.info_with("ok", max_empty).unwrap_err(), scoped_logger.info_with("ok", max_empty_with_defaults).unwrap_err(), plain_logger.info_with("ok", max_oversized).unwrap_err()] {
        assert!(err.contains("exceeds limit"), "expected PayloadTooLarge for usize::MAX size_hint, got: {err}");
      }

      // 3. Small size_hint() yielding an oversized field fails before copying/allocating the field payload.
      let small_hint_huge_field = LyingHintIter { inner: core::iter::once(("big", oversized_msg.as_str())), hint: (1, Some(1)) };
      assert!(plain_logger.info_with("ok", small_hint_huge_field).unwrap_err().contains("exceeds limit"));
      assert_eq!(host_calls.load(Ordering::SeqCst), 0);

      // 4. Untrusted non-exact size_hint() == (usize::MAX, None) with small data succeeds without panicking on Vec::with_capacity.
      let non_exact_huge_hint = LyingHintIter { inner: [("k", "v")].into_iter(), hint: (usize::MAX, None) };
      plain_logger.info_with("bounded", non_exact_huge_hint).unwrap();
      assert_eq!(host_calls.load(Ordering::SeqCst), 1);
      assert_eq!(*last_entry.lock().unwrap(), Some(LogEntry::info("t", "bounded").field("k", "v")));

      // 5. Exact 4 MiB boundary: fits at DEFAULT_MAX_WIRE_PAYLOAD_BYTES, rejected at +1 byte.
      // Wire bytes for target="t" (2B), level (1B), fields=0 (1B), msg len varint (3B for ~4MiB) => overhead = 7B.
      let exact_msg = "b".repeat(DEFAULT_MAX_WIRE_PAYLOAD_BYTES - 7);
      plain_logger.info(&exact_msg).unwrap();
      assert_eq!(host_calls.load(Ordering::SeqCst), 2);
      assert_eq!(last_entry.lock().unwrap().as_ref().unwrap().message.len(), exact_msg.len());

      let over_by_one = "b".repeat(DEFAULT_MAX_WIRE_PAYLOAD_BYTES - 6);
      assert!(plain_logger.info(&over_by_one).unwrap_err().contains("exceeds limit"));
      assert_eq!(host_calls.load(Ordering::SeqCst), 2);
    },
  );
}

#[test]
fn fast_logger_varint_boundaries_at_127_and_128_match_postcard() {
  let _guard = ResetGuard::new();

  let captured = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
  let captured_c = Arc::clone(&captured);

  with_host_call_handler(
    move |svc, method, payload| {
      assert_eq!((svc, method), (SERVICE_LOGGER, "log"));
      captured_c.lock().unwrap().push(payload.to_vec());
      encode(&()).map_err(|e| e.to_string())
    },
    || {
      // Table-driven ISO 29119 boundaries around 1-byte (127) vs 2-byte (128) varints.
      // (target_len, msg_len, default_fields, extra_fields, key_len, val_len, non_exact_iter)
      let cases = [
        (127usize, 127usize, 0usize, 0usize, 1usize, 1usize, false),
        (128, 128, 0, 0, 1, 1, false),
        (4, 4, 127, 0, 1, 1, false),
        (4, 4, 128, 0, 1, 1, false),
        (4, 4, 0, 127, 1, 1, false),
        (4, 4, 0, 128, 1, 1, false),
        (4, 4, 64, 64, 1, 1, false),
        (4, 4, 0, 128, 1, 1, true),
        (4, 4, 1, 1, 127, 128, false),
        (4, 4, 1, 1, 128, 127, false),
      ];

      for (target_len, msg_len, default_n, extra_n, key_len, val_len, non_exact) in cases {
        let target = "t".repeat(target_len);
        let msg = "m".repeat(msg_len);
        let key_pad = "k".repeat(key_len.saturating_sub(1));
        let val_pad = "v".repeat(val_len.saturating_sub(1));
        let defaults: Vec<(String, String)> = (0..default_n).map(|i| (format!("d{i:03}{key_pad}")[..key_len].to_string(), format!("u{i:03}{val_pad}")[..val_len].to_string())).collect();
        let extras: Vec<(String, String)> = (0..extra_n).map(|i| (format!("e{i:03}{key_pad}")[..key_len].to_string(), format!("w{i:03}{val_pad}")[..val_len].to_string())).collect();

        let logger = Logger::new(target.clone()).with_fields(defaults.clone());
        let expected = LogEntry { level: logger::LogLevel::Info, target, message: msg.clone(), fields: defaults.into_iter().chain(extras.clone()).collect() };

        if extra_n == 0 {
          logger.info(&msg).unwrap();
        } else if non_exact {
          logger.info_with(&msg, extras.iter().filter(|_| true).map(|(k, v)| (k.as_str(), v.as_str()))).unwrap();
        } else {
          logger.info_with(&msg, extras.iter().map(|(k, v)| (k.as_str(), v.as_str()))).unwrap();
        }

        let raw = captured.lock().unwrap().pop().expect("captured log payload");
        assert_eq!(raw, encode(&expected).unwrap(), "wire mismatch for case ({target_len}, {msg_len}, {default_n}, {extra_n}, {key_len}, {val_len}, {non_exact})");
        assert_eq!(decode::<LogEntry>(&raw).unwrap(), expected);
      }
    },
  );
}

#[test]
fn scratch_buf_nested_spills_and_run_disposers_clearing() {
  let _guard = ResetGuard::new();

  fn nested_call(remaining: usize, payload_len: usize) -> Result<String, GuestError> {
    let body = format!("d{remaining}:{}", "x".repeat(payload_len));
    with_host_call_handler(
      move |svc, method, raw| {
        assert_eq!((svc, method), ("scratch.test", "echo"));
        let before: String = decode(raw).map_err(|e| e.to_string())?;
        let inner = if remaining > 1 { nested_call(remaining - 1, payload_len).map_err(|e| e.to_string())? } else { String::from("leaf") };
        // Re-decode outer scratch slice after nested calls unwind to prove zero aliasing/corruption.
        let after: String = decode(raw).map_err(|e| e.to_string())?;
        assert_eq!(before, after);
        encode(&format!("{before}>{inner}")).map_err(|e| e.to_string())
      },
      || call::<String, String>("scratch.test", "echo", &body),
    )
  }

  // Table-driven nesting depths spanning SCRATCH_PRIMARY (1), SCRATCH_SECONDARY (2),
  // encode_bufs spill pool (3..=6, MAX_SCRATCH_POOL = 4), overflow drop (7), and >64 KiB cap discard.
  for (depth, payload_len) in [(1usize, 16usize), (2, 16), (3, 16), (6, 32), (7, 32), (7, 32), (3, 70 * 1024)] {
    let out = nested_call(depth, payload_len).unwrap();
    assert!(out.starts_with(&format!("d{depth}:")) && out.ends_with(">leaf"), "unexpected nested output for depth={depth}, len={payload_len}");
  }

  // run_disposers() clears SCRATCH_PRIMARY, SCRATCH_SECONDARY, and encode_bufs and executes disposers LIFO,
  // even when a disposer itself allocates a fresh scratch buffer via an encoded call.
  let disposed = Arc::new(Mutex::new(Vec::<String>::new()));
  let d1 = Arc::clone(&disposed);
  on_dispose(move || {
    let res = nested_call(3, 16).unwrap();
    d1.lock().unwrap().push(format!("first:{res}"));
  });
  let d2 = Arc::clone(&disposed);
  on_dispose(move || {
    d2.lock().unwrap().push(String::from("second"));
  });

  run_disposers();
  let log = disposed.lock().unwrap();
  assert_eq!(log.len(), 2);
  assert_eq!(log[0], "second");
  assert!(log[1].starts_with("first:d3:") && log[1].ends_with(">leaf"));

  // Subsequent nested calls after run_disposers() start with fresh scratch buffers cleanly.
  assert!(nested_call(7, 24).unwrap().ends_with(">leaf"));
}

#[test]
fn stack_to_scratch_encoder_wire_parity_and_custom_service_pair_map() {
  let _guard = ResetGuard::new();

  #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
  struct UnitStruct;
  #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
  struct NewtypeStruct(u64);
  #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
  struct TupleStruct(i16, char);
  #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
  enum ComplexEnum {
    Unit,
    Newtype(i128),
    Tuple(u128, bool),
    Struct { a: f32, b: f64 },
  }
  #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
  struct AllTypes {
    b: bool,
    i8v: i8,
    i16v: i16,
    i32v: i32,
    i64v: i64,
    i128v: i128,
    u8v: u8,
    u16v: u16,
    u32v: u32,
    u64v: u64,
    u128v: u128,
    f32v: f32,
    f64v: f64,
    ch: char,
    opt_none: Option<u32>,
    opt_some: Option<String>,
    unit: UnitStruct,
    newtype: NewtypeStruct,
    tuple_s: TupleStruct,
    enums: Vec<ComplexEnum>,
    map: BTreeMap<String, i32>,
    pad: String,
  }

  let base = AllTypes {
    b: true,
    i8v: i8::MIN,
    i16v: i16::MIN,
    i32v: i32::MAX,
    i64v: i64::MIN,
    i128v: i128::MIN + 1,
    u8v: 255,
    u16v: 128,
    u32v: u32::MAX,
    u64v: u64::MAX,
    u128v: u128::MAX,
    f32v: 1.5,
    f64v: -2.25,
    ch: '🦀',
    opt_none: None,
    opt_some: Some("hi".into()),
    unit: UnitStruct,
    newtype: NewtypeStruct(127),
    tuple_s: TupleStruct(-42, 'z'),
    enums: vec![ComplexEnum::Unit, ComplexEnum::Newtype(-999_999_999_999), ComplexEnum::Tuple(u128::MAX - 7, false), ComplexEnum::Struct { a: 0.25, b: 3.5 }],
    map: BTreeMap::from([("alpha".into(), -1), ("beta".into(), 128)]),
    pad: String::new(),
  };

  // Verify exact byte-for-byte parity against postcard across stack (<128B), boundary (127..=129B), and spilled (>512B) sizes.
  let captured = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
  let captured_c = Arc::clone(&captured);
  with_host_call_handler(
    move |_, _, payload| {
      captured_c.lock().unwrap().push(payload.to_vec());
      encode(&()).map_err(|e| e.to_string())
    },
    || {
      for pad_len in [0usize, 10, 40, 60, 128, 512, 4096] {
        let mut val = base.clone();
        val.pad = "p".repeat(pad_len);
        let expected = postcard::to_allocvec(&val).unwrap();
        call::<AllTypes, ()>("parity.svc", "check", &val).unwrap();
        let got = captured.lock().unwrap().pop().unwrap();
        assert_eq!(got, expected, "with_encoded mismatch for pad_len={pad_len}");
      }
      // Verify exact parity for 127/128/129-byte raw string payloads right across STACK_ENCODE_CAP.
      for s_len in [0usize, 125, 126, 127, 128, 129, 256] {
        let s = "x".repeat(s_len);
        call::<String, ()>("parity.svc", "str", &s).unwrap();
        assert_eq!(captured.lock().unwrap().pop().unwrap(), postcard::to_allocvec(&s).unwrap(), "str len={s_len}");
      }
    },
  );

  // Verify encode_to_vec parity via register_callback on custom services (exercises PairMap).
  for i in 0..96u32 {
    let svc = format!("custom.svc.{}", i % 8);
    let method = format!("op_{i}");
    let val = AllTypes { pad: "q".repeat((i as usize) * 4), ..base.clone() };
    register_callback::<(), AllTypes, _>(&svc, &method, move |()| Ok(val.clone()));
  }
  for i in [0u32, 7, 33, 64, 95] {
    let svc = format!("custom.svc.{}", i % 8);
    let method = format!("op_{i}");
    let expected = AllTypes { pad: "q".repeat((i as usize) * 4), ..base.clone() };
    let bytes = dispatch_call(&svc, &method, &[]).unwrap();
    assert_eq!(bytes, postcard::to_allocvec(&expected).unwrap());
  }
  assert!(unregister_callback("custom.svc.0", "op_0"));
  assert!(!unregister_callback("custom.svc.0", "op_0"));
  assert!(dispatch_call("custom.svc.0", "op_0", &[]).is_err());
}

#[test]
#[ignore = "run explicitly with --release -- --ignored --nocapture"]
fn perf_benchmark_hot_paths() {
  use std::hint::black_box;
  use std::time::Instant;

  let _guard = ResetGuard::new();

  fn bench(name: &str, iters: usize, mut f: impl FnMut(usize)) {
    // Warmup
    for i in 0..(iters / 10).max(16) {
      f(i);
    }
    let start = Instant::now();
    for i in 0..iters {
      f(i);
    }
    let elapsed = start.elapsed();
    let ns_per_op = elapsed.as_nanos() as f64 / iters as f64;
    let mops = (iters as f64) / elapsed.as_secs_f64() / 1_000_000.0;
    println!("{name:<42} | {ns_per_op:>8.2} ns/op | {mops:>7.2} M ops/s ({iters} iters, {elapsed:?})");
  }

  println!("\n=== cordis-package-sdk hot-path benchmarks ===");

  // 1. Local callback dispatch_call (raw, 1 route)
  register_callback_raw(SERVICE_SERVER, "route:health", |p| Ok(p.to_vec()));
  bench("dispatch_call_raw_1_route", 500_000, |_| {
    black_box(dispatch_call(black_box(SERVICE_SERVER), black_box("route:health"), black_box(b"ok")).unwrap());
  });

  // 2. Local callback dispatch_call (typed, 256 routes across services)
  for i in 0..256u32 {
    let svc = if i % 2 == 0 { SERVICE_SERVER } else { SERVICE_SSR };
    register_callback::<u32, u32, _>(svc, &format!("route:{i}"), move |x| Ok(x.wrapping_add(i)));
  }
  let route_keys: Vec<(&str, String)> = (0..256u32).map(|i| (if i % 2 == 0 { SERVICE_SERVER } else { SERVICE_SSR }, format!("route:{i}"))).collect();
  let encoded_u32 = encode(&42u32).unwrap();
  bench("dispatch_call_typed_256_routes", 300_000, |i| {
    let (svc, ref method) = route_keys[i & 255];
    black_box(dispatch_call(black_box(svc), black_box(method.as_str()), black_box(&encoded_u32)).unwrap());
  });

  // 3. Local callback dispatch_call (typed unit response)
  register_callback::<u32, (), _>(SERVICE_SERVER, "route:unit", |_| Ok(()));
  bench("dispatch_call_typed_unit_resp", 300_000, |_| {
    black_box(dispatch_call(black_box(SERVICE_SERVER), black_box("route:unit"), black_box(&encoded_u32)).unwrap());
  });

  // 4. Local callback dispatch_call miss
  bench("dispatch_call_miss", 300_000, |_| {
    let _ = black_box(dispatch_call(black_box(SERVICE_SERVER), black_box("route:missing"), black_box(b"")));
  });

  // 5. register_callback + unregister_callback churn
  bench("callback_register_unregister_churn", 100_000, |i| {
    let key = &route_keys[i & 63].1;
    register_callback_raw("churn.svc", key, |p| Ok(p.to_vec()));
    black_box(unregister_callback("churn.svc", key));
  });

  // 6. ServiceRouter::dispatch (64 methods)
  let mut router = ServiceRouter::new();
  let method_names: Vec<String> = (0..64u32).map(|i| format!("op_{i}")).collect();
  for i in 0..64u32 {
    router = router.method::<u32, u32, _>(format!("op_{i}"), move |x| Ok(x.wrapping_add(i)));
  }
  bench("service_router_dispatch_64_methods", 300_000, |i| {
    let m = &method_names[i & 63];
    black_box(router.dispatch(black_box(m.as_str()), black_box(&encoded_u32)).unwrap());
  });

  // 7. RPC clients via native host call handler (zero-overhead echo/empty response)
  let empty_resp = encode(&()).unwrap();
  let kv_get_resp = encode(&KvGetResponse { value: Some(b"hello-world".to_vec()) }).unwrap();
  let timer_resp = encode(&ScheduleTimerResponse { timer_id: 99 }).unwrap();
  let http_resp = encode(&HttpResponse { status: 200, headers: Vec::new(), body: b"ok".to_vec() }).unwrap();
  let fs_write_resp = encode(&()).unwrap();

  let kv_get_resp_c = kv_get_resp.clone();
  let timer_resp_c = timer_resp.clone();
  let http_resp_c = http_resp.clone();
  let fs_write_resp_c = fs_write_resp.clone();
  let empty_resp_c = empty_resp.clone();

  with_host_call_handler(
    move |svc, method, payload| {
      black_box(payload);
      match (svc, method) {
        (SERVICE_KV, "get") => Ok(kv_get_resp_c.clone()),
        (SERVICE_KV, "set") => Ok(empty_resp_c.clone()),
        (SERVICE_LOGGER, "log") => Ok(empty_resp_c.clone()),
        (SERVICE_TIMER, "schedule") => Ok(timer_resp_c.clone()),
        (SERVICE_HTTP, "request") => Ok(http_resp_c.clone()),
        (SERVICE_FS, "write_file") => Ok(fs_write_resp_c.clone()),
        ("bench.svc", "echo") => Ok(encoded_u32.clone()),
        _ => Ok(empty_resp_c.clone()),
      }
    },
    || {
      let kv = KvStore::open("bench_store");
      bench("rpc_kv_get", 300_000, |_| {
        black_box(kv.get(black_box("session:user:42")).unwrap());
      });

      bench("rpc_kv_set_small_32b", 300_000, |_| {
        kv.set(black_box("session:user:42"), black_box(&[0xABu8; 32])).unwrap();
      });

      let payload_struct = PluginConfig { greeting: String::from("hello-cordis-sdk") };
      bench("rpc_kv_set_postcard_nested", 300_000, |_| {
        kv.set_postcard(black_box("cfg:main"), black_box(&payload_struct)).unwrap();
      });

      let logger = Logger::new("auth.service").with_field("env", "prod").with_field("region", "us-east");
      bench("rpc_logger_info_defaults", 300_000, |_| {
        logger.info(black_box("user authenticated successfully")).unwrap();
      });

      bench("rpc_logger_info_with_extra_fields", 300_000, |_| {
        logger.info_with(black_box("request handled"), [("req_id", "r-12345"), ("status", "200")]).unwrap();
      });

      let buf_4k = vec![0x5Au8; 4096];
      let buf_64k = vec![0x5Au8; 65536];
      bench("rpc_fs_write_file_4k", 100_000, |_| {
        rpc::fs::write_file(black_box("/data/blob.bin"), black_box(&buf_4k)).unwrap();
      });

      bench("rpc_fs_write_file_64k", 20_000, |_| {
        rpc::fs::write_file(black_box("/data/large.bin"), black_box(&buf_64k)).unwrap();
      });

      bench("rpc_http_post_bytes_4k", 100_000, |_| {
        black_box(rpc::http::post_bytes(black_box("https://api.example.test/upload"), black_box(&buf_4k)).unwrap());
      });

      bench("rpc_http_post_postcard_nested", 200_000, |_| {
        black_box(rpc::http::post_postcard(black_box("https://api.example.test/rpc"), black_box(&payload_struct)).unwrap());
      });

      bench("rpc_timer_after_typed_nested", 200_000, |_| {
        black_box(rpc::timer::after_typed(500, black_box("job.tick"), black_box(&payload_struct)).unwrap());
      });

      bench("runtime_call_typed_u32", 300_000, |_| {
        black_box(call::<u32, u32>(black_box("bench.svc"), black_box("echo"), black_box(&42u32)).unwrap());
      });
    },
  );

  // 8. WireConfigValue deserialization (config::decode_wire_config)
  #[derive(Deserialize)]
  #[allow(dead_code)]
  struct BenchConfig {
    name: String,
    port: u16,
    enabled: bool,
    timeout_ms: u64,
    ratio: f64,
    tags: Vec<String>,
    labels: BTreeMap<String, String>,
    optional_note: Option<String>,
  }
  let wire_cfg = cfg_val!({
    "name" => "edge-gateway",
    "port" => 8080i64,
    "enabled" => true,
    "timeout_ms" => 5000i64,
    "ratio" => 0.75f64,
    "tags" => ["prod", "edge", "wasm", "cordis"],
    "labels" => { "team" => "core", "tier" => "1", "region" => "iad" },
    "optional_note" => "benchmark"
  });
  bench("config_decode_wire_config", 200_000, |_| {
    black_box(cordis_package_sdk::config::decode_wire_config::<BenchConfig>(black_box(&wire_cfg)).unwrap());
  });
}

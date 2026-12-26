use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use cordis_package_sdk::prelude::*;
use cordis_package_sdk::runtime::{dispatch_call, dispatch_event, run_disposers};
use cordis_package_sdk::services::http::HttpStreamOpenResponse;
use cordis_package_sdk::services::kv::{KvCompareAndSwapRequest, KvDeleteManyRequest, KvGetManyRequest, KvListKeysPageRequest, KvSetEntry, KvSetManyRequest, KvSetRequest, KvSetWithTtlRequest};
use cordis_package_sdk::services::server::{HttpStreamChunkResponse, HttpStreamRouteCloseResponse, HttpStreamRouteResponse};
#[cfg(feature = "ssr")]
use cordis_package_sdk::services::ssr::HeadElement;
use cordis_package_sdk::{HttpRequestStream as RootReqStream, HttpResponseStream as RootRespStream, KvStore as RootKvStore, Logger as RootLogger};

use crate::common::{ResetGuard, UNSUPPORTED_HOST_MSG, assert_unsupported, close_stream, dispatch_http, dispatch_typed, make_http_request, open_stream, pull_chunk};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PluginConfig {
  greeting: String,
}

#[test]
fn local_callbacks_o1_routing_reentrancy_and_disposers() {
  let _guard = ResetGuard::new();

  // Default CordisPlugin::on_call dispatches local callbacks without host::provide.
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

  // Disposers execute LIFO, clear all callbacks, and are idempotent on repeat.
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
  assert!(dispatch_call(SERVICE_SERVER, "route:echo", &trailing).unwrap_err().contains("trailing"));
  assert!(rpc::server::off_route("route:echo") && !rpc::server::off_route("route:echo") && dispatch_http("route:echo", &req).unwrap_err().contains("route:echo"));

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
  assert!(rpc::server::off_stream_chunk() && !rpc::server::off_stream_chunk() && pull_chunk(77, None).unwrap_err().contains(rpc::server::METHOD_STREAM_CHUNK));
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
  assert_unsupported(rpc::timer::pause(1));
  assert_unsupported(rpc::timer::resume(1));
  assert_unsupported(rpc::timer::trigger(1));
  assert_unsupported(rpc::timer::get(1));
  assert_unsupported(rpc::timer::list());
  assert_unsupported(rpc::timer::active_count());
  assert_unsupported(rpc::timer::next_runs(1, 5));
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
  assert_unsupported(rpc::timer::trigger_named("job"));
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
  assert!(TraitPlugin::on_call(SERVICE_SERVER, "greet", &encode(&make_http_request("GET", "/world")).unwrap()).unwrap_err().contains("greet"));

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
      assert!(__CordisFnPlugin::on_call(SERVICE_SSR, "fn.slot", &payload).unwrap_err().contains("fn.slot"));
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
  let bad_router_err = router.dispatch("add", &[0xFF; 6]).unwrap_err();
  assert!(bad_router_err.contains("postcard") || bad_router_err.contains("deserialize") || bad_router_err.contains("varint"), "unexpected decode error: {bad_router_err}");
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
}

#[test]
fn round3_dispatch_event_buckets_and_reentrancy() {
  let _guard = ResetGuard::new();
  use cordis_package_sdk::runtime::{NativeHostOverride, with_native_host};

  with_native_host(NativeHostOverride { allow_subscribe: true, allow_provide: false, on_call: None }, || {
    // 1. One listener bucket.
    let hits = Arc::new(Mutex::new(Vec::<usize>::new()));
    let h0 = hits.clone();
    on_raw("bucket.one", move |p| {
      h0.lock().unwrap().push(p.len());
      Ok(())
    })
    .unwrap();
    dispatch_event("bucket.one", b"abc").unwrap();
    assert_eq!(*hits.lock().unwrap(), vec![3]);

    // 2. Inline bucket (2..=8 listeners).
    let inline_order = Arc::new(Mutex::new(Vec::<usize>::new()));
    for i in 0..8usize {
      let ord = inline_order.clone();
      on_raw("bucket.inline", move |_| {
        ord.lock().unwrap().push(i);
        Ok(())
      })
      .unwrap();
    }
    dispatch_event("bucket.inline", b"").unwrap();
    assert_eq!(*inline_order.lock().unwrap(), (0..8).collect::<Vec<_>>());

    // 3. Spill bucket (>8 listeners, e.g. 11).
    let spill_order = Arc::new(Mutex::new(Vec::<usize>::new()));
    for i in 0..11usize {
      let ord = spill_order.clone();
      on_raw("bucket.spill", move |_| {
        ord.lock().unwrap().push(i);
        Ok(())
      })
      .unwrap();
    }
    dispatch_event("bucket.spill", b"").unwrap();
    assert_eq!(*spill_order.lock().unwrap(), (0..11).collect::<Vec<_>>());

    // 4. Reentrant dispatch_event: listener dispatches another topic and registers a new listener on self.
    let trace = Arc::new(Mutex::new(Vec::<String>::new()));
    let t_inner = trace.clone();
    on_raw("reenter.inner", move |p| {
      t_inner.lock().unwrap().push(format!("inner:{}", std::str::from_utf8(p).unwrap()));
      Ok(())
    })
    .unwrap();
    let t_outer = trace.clone();
    on_raw("reenter.outer", move |p| {
      t_outer.lock().unwrap().push(format!("outer:{}", std::str::from_utf8(p).unwrap()));
      dispatch_event("reenter.inner", b"nested")?;
      Ok(())
    })
    .unwrap();
    dispatch_event("reenter.outer", b"top").unwrap();
    assert_eq!(*trace.lock().unwrap(), vec!["outer:top", "inner:nested"]);

    // 5. Listener error short-circuits remaining listeners.
    let after_err = Arc::new(AtomicUsize::new(0));
    on_raw("bucket.err", |_| Err("listener boom".into())).unwrap();
    let ae = after_err.clone();
    on_raw("bucket.err", move |_| {
      ae.fetch_add(1, Ordering::SeqCst);
      Ok(())
    })
    .unwrap();
    assert_eq!(dispatch_event("bucket.err", b"").unwrap_err(), "listener boom");
    assert_eq!(after_err.load(Ordering::SeqCst), 0);
  });
}

#[test]
fn round3_dispatch_call_service_handlers_and_reentrant_errors() {
  let _guard = ResetGuard::new();
  use cordis_package_sdk::runtime::{NativeHostOverride, with_native_host};

  with_native_host(NativeHostOverride { allow_subscribe: false, allow_provide: true, on_call: None }, || {
    // 1. ServiceRouter::register dispatches via service_handlers.
    ServiceRouter::new().method("double", |x: i32| Ok(x * 2)).method_raw("echo", |b| Ok(b.to_vec())).register("svc.math").unwrap();
    let res = dispatch_call("svc.math", "double", &encode(&21i32).unwrap()).unwrap();
    assert_eq!(decode::<i32>(&res).unwrap(), 42);
    assert_eq!(dispatch_call("svc.math", "echo", b"hi").unwrap(), b"hi");
    assert!(dispatch_call("svc.math", "nope", b"").unwrap_err().contains("nope"));

    // 2. Callback overrides service handler for the same (service, method).
    register_callback_raw("svc.math", "echo", |_| Ok(b"override".to_vec()));
    assert_eq!(dispatch_call("svc.math", "echo", b"hi").unwrap(), b"override");
    assert!(unregister_callback("svc.math", "echo"));
    assert_eq!(dispatch_call("svc.math", "echo", b"hi").unwrap(), b"hi");

    // 3. Reentrant dispatch_call into both a callback handler and a service handler returns reentrant_call_err.
    register_callback_raw("svc.re", "cb", |_| dispatch_call("svc.re", "cb", b""));
    let cb_err = dispatch_call("svc.re", "cb", b"").unwrap_err();
    assert!(cb_err.contains("reentrant") && cb_err.contains("svc.re") && cb_err.contains("cb"), "unexpected: {cb_err}");

    provide("svc.re_srv", |method, _| dispatch_call("svc.re_srv", method, b"")).unwrap();
    let srv_err = dispatch_call("svc.re_srv", "op", b"").unwrap_err();
    assert!(srv_err.contains("reentrant") && srv_err.contains("svc.re_srv") && srv_err.contains("op"), "unexpected: {srv_err}");
  });
}

#[test]
fn round3_flat_pair_table_remove_collision_chains() {
  let _guard = ResetGuard::new();

  // Populate enough entries to trigger multiple resizes and dense probe chains.
  const TOTAL: usize = 96;
  for i in 0..TOTAL {
    let svc = format!("s{}", i % 7);
    let m = format!("m{i}");
    register_callback_raw(&svc, &m, move |_| Ok(i.to_le_bytes().to_vec()));
  }
  // Remove two-thirds in a non-sequential stride to exercise backward-shift across probe chains and wraparound.
  for i in (0..TOTAL).filter(|i| i % 3 != 0) {
    let svc = format!("s{}", i % 7);
    let m = format!("m{i}");
    assert!(unregister_callback(&svc, &m), "expected ({svc}, {m}) to exist");
    assert!(!unregister_callback(&svc, &m), "second remove must return false");
  }
  // Verify every surviving entry still resolves accurately and every removed entry misses.
  for i in 0..TOTAL {
    let svc = format!("s{}", i % 7);
    let m = format!("m{i}");
    if i % 3 == 0 {
      assert_eq!(dispatch_call(&svc, &m, b"").unwrap(), i.to_le_bytes().to_vec());
    } else {
      let err = dispatch_call(&svc, &m, b"").unwrap_err();
      assert!(err.contains("no handler registered"), "unexpected error for removed ({svc}, {m}): {err}");
    }
  }
  // Re-insert removed keys and verify they work cleanly after backward-shift.
  for i in (0..TOTAL).filter(|i| i % 3 == 1) {
    let svc = format!("s{}", i % 7);
    let m = format!("m{i}");
    register_callback_raw(&svc, &m, move |_| Ok((i + 1000).to_le_bytes().to_vec()));
  }
  for i in (0..TOTAL).filter(|i| i % 3 == 1) {
    let svc = format!("s{}", i % 7);
    let m = format!("m{i}");
    assert_eq!(dispatch_call(&svc, &m, b"").unwrap(), (i + 1000).to_le_bytes().to_vec());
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
      if self.yielded < self.actual {
        self.yielded += 1;
        Some(("k", "v"))
      } else {
        None
      }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
      self.hint
    }
  }

  let logger = Logger::new("test.target").with_field("env", "test");

  // 1. Exact size_hint claiming more items than actually yielded.
  let err_short = logger.info_with("msg", DishonestIter { hint: (3, Some(3)), yielded: 0, actual: 1 }).unwrap_err();
  assert!(err_short.contains("shorter than size_hint"), "unexpected: {err_short}");

  // 2. Exact size_hint claiming fewer items than actually yielded.
  let err_long = logger.info_with("msg", DishonestIter { hint: (1, Some(1)), yielded: 0, actual: 3 }).unwrap_err();
  assert!(err_long.contains("exceeded size_hint"), "unexpected: {err_long}");

  // 3. Exact size_hint >= DEFAULT_MAX_WIRE_PAYLOAD_BYTES / 2 rejected before iteration.
  let err_huge = logger.info_with("msg", DishonestIter { hint: (DEFAULT_MAX_WIRE_PAYLOAD_BYTES / 2, Some(DEFAULT_MAX_WIRE_PAYLOAD_BYTES / 2)), yielded: 0, actual: 0 }).unwrap_err();
  assert!(err_huge.contains("exceeds limit"), "unexpected: {err_huge}");

  // 4. Exact size_hint = usize::MAX triggers checked_add overflow guard.
  let err_overflow = logger.info_with("msg", DishonestIter { hint: (usize::MAX, Some(usize::MAX)), yielded: 0, actual: 0 }).unwrap_err();
  assert!(err_overflow.contains("exceeds limit"), "unexpected: {err_overflow}");

  // 5. Unbounded size_hint (0, None) exceeding max_extra is rejected cleanly.
  let err_unbounded = logger.info_with("msg", DishonestIter { hint: (0, None), yielded: 0, actual: DEFAULT_MAX_WIRE_PAYLOAD_BYTES / 2 + 5 }).unwrap_err();
  assert!(err_unbounded.contains("exceeds limit"), "unexpected: {err_unbounded}");
}

#[test]
fn round3_http_response_stream_read_all_max_bytes_and_host_closed() {
  use cordis_package_sdk::runtime::{NativeHostOverride, with_native_host};
  use cordis_package_sdk::services::http::{HttpStreamCloseRequest, HttpStreamCloseResponse, HttpStreamReadRequest, HttpStreamReadResponse};

  // 1. Multi-chunk accumulation up to exact max_bytes succeeds and marks stream closed on EOF.
  let read_calls = Arc::new(AtomicUsize::new(0));
  let close_calls = Arc::new(AtomicUsize::new(0));
  let rc = read_calls.clone();
  let cc = close_calls.clone();
  with_native_host(
    NativeHostOverride {
      allow_subscribe: false,
      allow_provide: false,
      on_call: Some(Box::new(move |svc, method, payload| {
        assert_eq!(svc, SERVICE_HTTP);
        match method {
          "stream_read" => {
            let req: HttpStreamReadRequest = decode(payload).unwrap();
            assert_eq!(req.stream_id, 7);
            let n = rc.fetch_add(1, Ordering::SeqCst);
            let resp = match n {
              0 => HttpStreamReadResponse { chunk: b"hel".to_vec(), eof: false },
              _ => HttpStreamReadResponse { chunk: b"lo".to_vec(), eof: true },
            };
            Ok(encode(&resp).unwrap())
          }
          "stream_close" => {
            let _: HttpStreamCloseRequest = decode(payload).unwrap();
            cc.fetch_add(1, Ordering::SeqCst);
            Ok(encode(&HttpStreamCloseResponse { closed: true }).unwrap())
          }
          other => Err(format!("unexpected method {other}")),
        }
      })),
    },
    || {
      let mut stream = HttpResponseStream::from_stream_id(7);
      let body = stream.read_all(5).unwrap();
      assert_eq!(body, b"hello");
      assert!(stream.is_closed());
    },
  );
  assert_eq!(read_calls.load(Ordering::SeqCst), 2);
  assert_eq!(close_calls.load(Ordering::SeqCst), 0);

  // 2. Exceeding max_bytes returns error and closes the stream.
  let close_calls = Arc::new(AtomicUsize::new(0));
  let cc = close_calls.clone();
  with_native_host(
    NativeHostOverride {
      allow_subscribe: false,
      allow_provide: false,
      on_call: Some(Box::new(move |_, method, _| match method {
        "stream_read" => Ok(encode(&HttpStreamReadResponse { chunk: b"123456".to_vec(), eof: false }).unwrap()),
        "stream_close" => {
          cc.fetch_add(1, Ordering::SeqCst);
          Ok(encode(&HttpStreamCloseResponse { closed: true }).unwrap())
        }
        other => Err(format!("unexpected method {other}")),
      })),
    },
    || {
      let mut stream = HttpResponseStream::from_stream_id(9);
      let err = stream.read_all(4).unwrap_err();
      assert!(err.contains("exceeded max_bytes limit") && err.contains("6 > 4"), "unexpected: {err}");
      assert!(stream.is_closed());
    },
  );
  assert_eq!(close_calls.load(Ordering::SeqCst), 1);

  // 3. Host-closed error marks stream closed without sending a redundant stream_close RPC.
  let close_calls = Arc::new(AtomicUsize::new(0));
  let cc = close_calls.clone();
  with_native_host(
    NativeHostOverride {
      allow_subscribe: false,
      allow_provide: false,
      on_call: Some(Box::new(move |_, method, _| match method {
        "stream_read" => Err("stream 11 not found".into()),
        "stream_close" => {
          cc.fetch_add(1, Ordering::SeqCst);
          Ok(encode(&HttpStreamCloseResponse { closed: false }).unwrap())
        }
        other => Err(format!("unexpected method {other}")),
      })),
    },
    || {
      let mut stream = HttpResponseStream::from_stream_id(11);
      let err = stream.read_all(16).unwrap_err();
      assert!(err.contains("not found"), "unexpected: {err}");
      assert!(stream.is_closed());
    },
  );
  assert_eq!(close_calls.load(Ordering::SeqCst), 0);

  // 4. Non-host-closed read error closes the stream once via stream_close.
  let close_calls = Arc::new(AtomicUsize::new(0));
  let cc = close_calls.clone();
  with_native_host(
    NativeHostOverride {
      allow_subscribe: false,
      allow_provide: false,
      on_call: Some(Box::new(move |_, method, _| match method {
        "stream_read" => Err("temporary read failure".into()),
        "stream_close" => {
          cc.fetch_add(1, Ordering::SeqCst);
          Ok(encode(&HttpStreamCloseResponse { closed: true }).unwrap())
        }
        other => Err(format!("unexpected method {other}")),
      })),
    },
    || {
      let mut stream = HttpResponseStream::from_stream_id(12);
      let err = stream.read_all(16).unwrap_err();
      assert!(err.contains("temporary read failure"), "unexpected: {err}");
      assert!(stream.is_closed());
    },
  );
  assert_eq!(close_calls.load(Ordering::SeqCst), 1);
}

#[test]
fn rpc_postcard_128b_inline_vs_129b_spill_boundary() {
  use cordis_package_sdk::runtime::{NativeHostOverride, with_native_host};

  // Postcard encodes Vec<u8> of length 127 with a 1-byte varint => 128 bytes (exact stack buffer cap),
  // and (u8, Vec<u8>) with length 127 => 129 bytes (exact heap spill boundary).
  let exact_128_payload = vec![0xABu8; 127]; // 1-byte len varint + 127 bytes = 128 bytes encoded
  assert_eq!(encode(&exact_128_payload).unwrap().len(), 128);

  let spill_129_payload = (0xCDu8, vec![0xEFu8; 127]); // 1 byte + 1-byte len varint + 127 bytes = 129 bytes encoded
  assert_eq!(encode(&spill_129_payload).unwrap().len(), 129);

  let seen_lens = Arc::new(std::sync::Mutex::new(Vec::<usize>::new()));
  let seen = Arc::clone(&seen_lens);
  with_native_host(
    NativeHostOverride {
      allow_subscribe: false,
      allow_provide: false,
      on_call: Some(Box::new(move |svc, method, payload| {
        assert_eq!(svc, "echo");
        assert_eq!(method, "roundtrip");
        seen.lock().unwrap().push(payload.len());
        Ok(payload.to_vec())
      })),
    },
    || {
      let r128: Vec<u8> = cordis_package_sdk::call("echo", "roundtrip", &exact_128_payload).expect("128B inline call");
      assert_eq!(r128, exact_128_payload);

      let r129: (u8, Vec<u8>) = cordis_package_sdk::call("echo", "roundtrip", &spill_129_payload).expect("129B spill call");
      assert_eq!(r129, spill_129_payload);
    },
  );
  assert_eq!(*seen_lens.lock().unwrap(), vec![128, 129]);
}

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use cordis_package_sdk::prelude::*;
use cordis_package_sdk::runtime::{dispatch_call, dispatch_event, run_disposers};
use cordis_package_sdk::server::{HttpStreamChunkRequest, HttpStreamChunkResponse, HttpStreamRouteCloseRequest, HttpStreamRouteCloseResponse, HttpStreamRouteResponse};
use cordis_package_sdk::ssr::HeadElement;

const UNSUPPORTED_HOST_MSG: &str = "cordis:plugin/host@1.0.0 is only available on wasm32 targets";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PluginConfig {
  greeting: String,
}

#[test]
fn non_wasm32_host_stubs_return_expected_errors_and_defaults() {
  run_disposers();

  for lvl in [HostLogLevel::Trace, HostLogLevel::Debug, HostLogLevel::Info, HostLogLevel::Warn, HostLogLevel::Error] {
    log(lvl, "native noop");
  }

  assert_eq!(emit_raw("topic.a", b"payload"), 0);
  assert_eq!(emit("topic.a", &42u32).unwrap(), 0);

  assert_eq!(on_raw("topic.a", |_| Ok(())).unwrap_err(), GuestError::Host(UNSUPPORTED_HOST_MSG.to_string()));
  assert_eq!(on::<u32, _>("topic.a", |_| Ok(())).unwrap_err(), GuestError::Host(UNSUPPORTED_HOST_MSG.to_string()));
  assert_eq!(provide("custom.svc", |_, _| Ok(Vec::new())).unwrap_err(), GuestError::Host(UNSUPPORTED_HOST_MSG.to_string()));
  assert_eq!(call_raw("custom.svc", "ping", b"").unwrap_err(), UNSUPPORTED_HOST_MSG);
  assert_eq!(call::<u32, u32>("custom.svc", "ping", &1).unwrap_err(), GuestError::Host(UNSUPPORTED_HOST_MSG.to_string()));

  // Host-coupled registration helpers must fail cleanly without leaving dangling local callbacks.
  assert_eq!(rpc::server::register_route_handler("GET", "/a", "route_a", |_| Ok(HttpResponseEnvelope::text("ok"))).unwrap_err(), UNSUPPORTED_HOST_MSG);
  assert!(!rpc::server::off_route("route_a"));

  assert_eq!(
    rpc::server::register_streaming_route_handler("GET", "/s", "stream_a", |_| Ok(HttpStreamRouteResponse {
      status: 200,
      status_text: String::new(),
      headers: Vec::new(),
      stream_id: 1,
      initial_chunk: Vec::new(),
      eof: true,
    }))
    .unwrap_err(),
    UNSUPPORTED_HOST_MSG
  );
  assert!(!rpc::server::off_route("stream_a"));

  assert_eq!(rpc::ssr::register_head_hook_handler("head_a", 0, |_, _| Ok(Vec::new())).unwrap_err(), UNSUPPORTED_HOST_MSG);
  assert!(!rpc::ssr::off_head_hook("head_a"));

  assert_eq!(rpc::ssr::register_slot_provider_handler("sidebar", "slot_a", 0, |_, _| Ok(String::new())).unwrap_err(), UNSUPPORTED_HOST_MSG);
  assert!(!rpc::ssr::off_slot_provider("slot_a"));
}

#[test]
fn local_callback_dispatch_isolation_errors_reentrancy_and_cleanup() {
  run_disposers();

  // Missing handler returns clear service + method error; missing event topic is a no-op.
  let missing_err = dispatch_call("server", "missing", b"").unwrap_err();
  assert!(missing_err.contains("server") && missing_err.contains("missing"), "unexpected error: {missing_err}");
  dispatch_event("unsubscribed.topic", b"").unwrap();

  // Register multiple callbacks across services and methods without calling host::provide.
  register_callback(SERVICE_SERVER, "echo", |n: u32| Ok(n + 1));
  register_callback(SERVICE_SSR, "echo", |n: u32| Ok(n + 10));
  register_callback_raw(SERVICE_SERVER, "raw", |bytes| Ok(bytes.iter().rev().copied().collect()));

  let s1: u32 = decode(&dispatch_call(SERVICE_SERVER, "echo", &encode(&5u32).unwrap()).unwrap()).unwrap();
  let s2: u32 = decode(&dispatch_call(SERVICE_SSR, "echo", &encode(&5u32).unwrap()).unwrap()).unwrap();
  assert_eq!(s1, 6);
  assert_eq!(s2, 15);
  assert_eq!(dispatch_call(SERVICE_SERVER, "raw", b"abc").unwrap(), b"cba");

  // Decode and handler errors propagate cleanly.
  assert!(dispatch_call(SERVICE_SERVER, "echo", &[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]).is_err());
  register_callback(SERVICE_SERVER, "fail", |_: ()| -> Result<(), String> { Err(String::from("boom")) });
  assert_eq!(dispatch_call(SERVICE_SERVER, "fail", &encode(&()).unwrap()).unwrap_err(), "boom");

  // Re-entrant dispatch from one callback into another does not panic on RefCell borrow.
  register_callback(SERVICE_SERVER, "outer", |n: u32| {
    let inner_bytes = dispatch_call(SERVICE_SSR, "echo", &encode(&n).unwrap())?;
    let inner_val: u32 = decode(&inner_bytes).map_err(|e| e.to_string())?;
    Ok(inner_val * 2)
  });
  let outer_val: u32 = decode(&dispatch_call(SERVICE_SERVER, "outer", &encode(&3u32).unwrap()).unwrap()).unwrap();
  assert_eq!(outer_val, 26);

  // Self-unregistration during execution must not resurrect the callback.
  register_callback(SERVICE_SERVER, "once", |_: ()| {
    assert!(unregister_callback(SERVICE_SERVER, "once"));
    Ok(7u32)
  });
  let once_val: u32 = decode(&dispatch_call(SERVICE_SERVER, "once", &encode(&()).unwrap()).unwrap()).unwrap();
  assert_eq!(once_val, 7);
  assert!(dispatch_call(SERVICE_SERVER, "once", &encode(&()).unwrap()).is_err());

  // Self-replacement during execution must retain the new callback.
  register_callback(SERVICE_SERVER, "swap", |_: ()| {
    register_callback(SERVICE_SERVER, "swap", |_: ()| Ok(2u32));
    Ok(1u32)
  });
  let first: u32 = decode(&dispatch_call(SERVICE_SERVER, "swap", &encode(&()).unwrap()).unwrap()).unwrap();
  let second: u32 = decode(&dispatch_call(SERVICE_SERVER, "swap", &encode(&()).unwrap()).unwrap()).unwrap();
  assert_eq!((first, second), (1, 2));

  // Explicit unregister returns true once, then false, and dispatch fails.
  assert!(unregister_callback(SERVICE_SERVER, "raw"));
  assert!(!unregister_callback(SERVICE_SERVER, "raw"));
  assert!(dispatch_call(SERVICE_SERVER, "raw", b"abc").is_err());

  // Disposers run in LIFO order and clear all remaining callbacks.
  let order = Arc::new(Mutex::new(Vec::new()));
  let o1 = Arc::clone(&order);
  let o2 = Arc::clone(&order);
  on_dispose(move || o1.lock().unwrap().push(1));
  on_dispose(move || o2.lock().unwrap().push(2));

  run_disposers();
  assert_eq!(*order.lock().unwrap(), vec![2, 1]);
  assert!(dispatch_call(SERVICE_SERVER, "echo", &encode(&1u32).unwrap()).is_err());
  assert!(dispatch_call(SERVICE_SSR, "echo", &encode(&1u32).unwrap()).is_err());

  // Second run_disposers is a no-op.
  run_disposers();
  assert_eq!(*order.lock().unwrap(), vec![2, 1]);
}

#[test]
fn typed_server_and_ssr_callback_helpers_round_trip_wire_format() {
  run_disposers();

  // Buffered HTTP route callback.
  rpc::server::on_route("route.hello", |req| Ok(HttpResponseEnvelope::text(format!("{}:{}", req.method, req.path))));
  let req = HttpRequestEnvelope {
    method: String::from("GET"),
    url: String::from("/hello?x=1"),
    path: String::from("/hello"),
    query: vec![(String::from("x"), String::from("1"))],
    headers: Vec::new(),
    params: BTreeMap::new(),
    body: Vec::new(),
  };
  let resp: HttpResponseEnvelope = decode(&dispatch_call(SERVICE_SERVER, "route.hello", &encode(&req).unwrap()).unwrap()).unwrap();
  assert_eq!(resp.status, 200);
  assert_eq!(resp.body, b"GET:/hello");
  assert!(rpc::server::off_route("route.hello"));
  assert!(dispatch_call(SERVICE_SERVER, "route.hello", &encode(&req).unwrap()).is_err());

  // Streaming HTTP route, stream_chunk, and stream_close callbacks.
  rpc::server::on_streaming_route("route.stream", |_| {
    Ok(HttpStreamRouteResponse { status: 200, status_text: String::new(), headers: Vec::new(), stream_id: 9, initial_chunk: b"init".to_vec(), eof: false })
  });
  rpc::server::on_stream_chunk(|pull| Ok(HttpStreamChunkResponse { chunk: format!("chunk-{}", pull.stream_id).into_bytes(), eof: true }));
  rpc::server::on_stream_close(|close| Ok(HttpStreamRouteCloseResponse { closed: close.stream_id == 9 }));

  let stream_resp: HttpStreamRouteResponse = decode(&dispatch_call(SERVICE_SERVER, "route.stream", &encode(&req).unwrap()).unwrap()).unwrap();
  assert_eq!(stream_resp.stream_id, 9);
  assert_eq!(stream_resp.initial_chunk, b"init");

  let chunk_resp: HttpStreamChunkResponse = decode(&dispatch_call(SERVICE_SERVER, "stream_chunk", &encode(&HttpStreamChunkRequest { stream_id: 9, max_bytes: Some(128) }).unwrap()).unwrap()).unwrap();
  assert_eq!(chunk_resp.chunk, b"chunk-9");
  assert!(chunk_resp.eof);

  let close_resp: HttpStreamRouteCloseResponse = decode(&dispatch_call(SERVICE_SERVER, "stream_close", &encode(&HttpStreamRouteCloseRequest { stream_id: 9 }).unwrap()).unwrap()).unwrap();
  assert!(close_resp.closed);

  assert!(rpc::server::off_stream_chunk());
  assert!(rpc::server::off_stream_close());
  assert!(dispatch_call(SERVICE_SERVER, "stream_chunk", &encode(&HttpStreamChunkRequest { stream_id: 9, max_bytes: None }).unwrap()).is_err());
  assert!(dispatch_call(SERVICE_SERVER, "stream_close", &encode(&HttpStreamRouteCloseRequest { stream_id: 9 }).unwrap()).is_err());

  // SSR head hook callback: host encodes (&str, &str) and decodes Vec<HeadElement>.
  rpc::ssr::on_head_hook("head.meta", |path, title| Ok(vec![HeadElement::Meta { name: String::from("description"), content: format!("{title} @ {path}") }]));
  let head_payload = encode(&("/docs", "Guide")).unwrap();
  let head_els: Vec<HeadElement> = decode(&dispatch_call(SERVICE_SSR, "head.meta", &head_payload).unwrap()).unwrap();
  assert_eq!(head_els, vec![HeadElement::Meta { name: String::from("description"), content: String::from("Guide @ /docs") }]);
  assert!(rpc::ssr::off_head_hook("head.meta"));
  assert!(dispatch_call(SERVICE_SSR, "head.meta", &head_payload).is_err());

  // SSR dynamic slot provider callback: host encodes (&str, &[u8]) and decodes String.
  rpc::ssr::on_slot_provider("slot.banner", |slot, props| Ok(format!("{slot}:{}", String::from_utf8_lossy(&props))));
  let slot_payload = encode(&("banner", b"hello".as_slice())).unwrap();
  let rendered: String = decode(&dispatch_call(SERVICE_SSR, "slot.banner", &slot_payload).unwrap()).unwrap();
  assert_eq!(rendered, "banner:hello");
  assert!(rpc::ssr::off_slot_provider("slot.banner"));
  assert!(dispatch_call(SERVICE_SSR, "slot.banner", &slot_payload).is_err());

  run_disposers();
}

struct TraitPlugin;

impl CordisPlugin for TraitPlugin {
  type Config = PluginConfig;

  fn apply(config: Self::Config) -> Result<(), String> {
    rpc::server::on_route("greet", move |req| Ok(HttpResponseEnvelope::text(format!("{}, {}", config.greeting, req.path))));
    Ok(())
  }
}

export_plugin!(TraitPlugin);

mod fn_plugin_mod {
  use super::*;

  fn init(cfg: PluginConfig) -> Result<(), String> {
    rpc::ssr::on_slot_provider("fn.slot", move |slot, _| Ok(format!("{}:{slot}", cfg.greeting)));
    Ok(())
  }

  plugin!(PluginConfig, init);

  pub fn run_contract() {
    let cfg_bytes = encode(&PluginConfig { greeting: String::from("hi") }).unwrap();
    cordis_package_sdk::__apply_trait_plugin::<__CordisFnPlugin>(&cfg_bytes).unwrap();

    let payload = encode(&("hero", b"".as_slice())).unwrap();
    let out: String = decode(&__CordisFnPlugin::on_call(SERVICE_SSR, "fn.slot", &payload).unwrap()).unwrap();
    assert_eq!(out, "hi:hero");

    __CordisFnPlugin::on_event("unused", b"").unwrap();
    __CordisFnPlugin::dispose();
    assert!(__CordisFnPlugin::on_call(SERVICE_SSR, "fn.slot", &payload).is_err());
  }
}

#[test]
fn cordis_plugin_defaults_apply_helper_and_macros_work_end_to_end() {
  run_disposers();

  // Bad config bytes return a clear decode error from __apply_trait_plugin.
  let err = cordis_package_sdk::__apply_trait_plugin::<TraitPlugin>(&[0xFF, 0xFF, 0xFF]).unwrap_err();
  assert!(err.starts_with("config decode failed:"), "unexpected error: {err}");

  // Valid config applies TraitPlugin and default on_call dispatches local callbacks.
  let cfg_bytes = encode(&PluginConfig { greeting: String::from("hello") }).unwrap();
  cordis_package_sdk::__apply_trait_plugin::<TraitPlugin>(&cfg_bytes).unwrap();

  let req =
    HttpRequestEnvelope { method: String::from("GET"), url: String::from("/world"), path: String::from("/world"), query: Vec::new(), headers: Vec::new(), params: BTreeMap::new(), body: Vec::new() };
  let resp: HttpResponseEnvelope = decode(&TraitPlugin::on_call(SERVICE_SERVER, "greet", &encode(&req).unwrap()).unwrap()).unwrap();
  assert_eq!(resp.body, b"hello, /world");

  // Default on_event and dispose delegate to runtime.
  TraitPlugin::on_event("noop", b"").unwrap();
  TraitPlugin::dispose();
  assert!(TraitPlugin::on_call(SERVICE_SERVER, "greet", &encode(&req).unwrap()).is_err());

  // Function-based plugin! macro expansion behaves identically.
  fn_plugin_mod::run_contract();
}

#[test]
fn dispatch_event_unknown_topics_and_oversized_payloads() {
  run_disposers();

  for i in 0..1_000u32 {
    let topic = format!("unknown.topic.{i}");
    dispatch_event(&topic, b"payload").unwrap();
  }

  let oversized = vec![0u8; MAX_WIRE_PAYLOAD_BYTES + 1];
  assert!(matches!(emit("topic.big", &oversized), Err(GuestError::PayloadTooLarge { limit: MAX_WIRE_PAYLOAD_BYTES, .. })));
  assert!(matches!(call::<Vec<u8>, ()>("svc", "m", &oversized), Err(GuestError::PayloadTooLarge { limit: MAX_WIRE_PAYLOAD_BYTES, .. })));

  run_disposers();
}

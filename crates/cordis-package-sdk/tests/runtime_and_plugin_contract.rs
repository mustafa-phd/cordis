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

  assert_eq!(emit_raw("topic.a", b"payload").unwrap_err(), GuestError::Host(UNSUPPORTED_HOST_MSG.to_string()));
  assert_eq!(emit("topic.a", &42u32).unwrap_err(), GuestError::Host(UNSUPPORTED_HOST_MSG.to_string()));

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

#[test]
fn service_router_dispatches_typed_raw_unknown_and_replaced_methods() {
  run_disposers();

  #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
  struct AddReq {
    a: i32,
    b: i32,
  }

  let mut calls = 0u32;
  let mut router = ServiceRouter::default()
    .method("add", move |req: AddReq| {
      calls += 1;
      Ok(req.a + req.b + calls as i32)
    })
    .method_raw("echo", |bytes| Ok(bytes.iter().rev().copied().collect()))
    .method("replace_me", |x: u32| Ok(x + 1))
    .method("replace_me", |x: u32| Ok(x * 10));

  // Typed postcard dispatch (including FnMut statefulness).
  let r1: i32 = decode(&router.dispatch("add", &encode(&AddReq { a: 2, b: 3 }).unwrap()).unwrap()).unwrap();
  let r2: i32 = decode(&router.dispatch("add", &encode(&AddReq { a: 2, b: 3 }).unwrap()).unwrap()).unwrap();
  assert_eq!((r1, r2), (6, 7));

  // Raw byte dispatch.
  assert_eq!(router.dispatch("echo", b"cordis").unwrap(), b"sidroc");

  // Duplicate method name replaces the previous handler.
  let replaced: u32 = decode(&router.dispatch("replace_me", &encode(&4u32).unwrap()).unwrap()).unwrap();
  assert_eq!(replaced, 40);

  // Unknown method returns a clear error naming the unknown method.
  let err = router.dispatch("missing_op", b"").unwrap_err();
  assert!(err.contains("missing_op"), "unknown-method error should name the method: {err}");

  // Invalid postcard payload fails cleanly.
  assert!(router.dispatch("add", &[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]).is_err());

  // `ServiceRouter::register` delegates to `runtime::provide` (returns host error on non-wasm32).
  let reg_err = ServiceRouter::new().method("ping", |_: ()| Ok(1u8)).register("math.svc").unwrap_err();
  assert_eq!(reg_err, GuestError::Host(UNSUPPORTED_HOST_MSG.to_string()));
  assert!(dispatch_call("math.svc", "ping", &encode(&()).unwrap()).is_err());

  run_disposers();
}

#[test]
fn http_router_registers_dispatches_and_rolls_back_on_partial_failure() {
  run_disposers();

  // Successful registration via custom host hooks assigns deterministic keys and registers one
  // `SERVICE_SERVER` ServiceRouter for O(1) HttpRequestEnvelope -> HttpResponseEnvelope dispatch.
  let mut registered = Vec::new();
  let ids = HttpRouter::default()
    .get("/health", |req| Ok(HttpResponseEnvelope::text(format!("get:{}", req.path))))
    .post("/items", |req| Ok(HttpResponseEnvelope::text(format!("post:{}", String::from_utf8_lossy(&req.body)))))
    .put("/items/:id", |req| Ok(HttpResponseEnvelope::text(format!("put:{}", req.params.get("id").map(String::as_str).unwrap_or("")))))
    .patch("/items/:id", |_| Ok(HttpResponseEnvelope::text("patch")))
    .delete("/items/:id", |_| Ok(HttpResponseEnvelope::text("delete")))
    .route("OPTIONS", "/items", |_| Ok(HttpResponseEnvelope::text("options")))
    .register_with(
      |method, path, key| {
        registered.push((method.to_string(), path.to_string(), key.to_string()));
        Ok(registered.len() as u64)
      },
      |_| Ok(true),
    )
    .expect("http router registration should succeed");

  assert_eq!(ids, vec![1, 2, 3, 4, 5, 6]);
  assert_eq!(
    registered,
    vec![
      (String::from("GET"), String::from("/health"), String::from("http:0:GET:/health")),
      (String::from("POST"), String::from("/items"), String::from("http:1:POST:/items")),
      (String::from("PUT"), String::from("/items/:id"), String::from("http:2:PUT:/items/:id")),
      (String::from("PATCH"), String::from("/items/:id"), String::from("http:3:PATCH:/items/:id")),
      (String::from("DELETE"), String::from("/items/:id"), String::from("http:4:DELETE:/items/:id")),
      (String::from("OPTIONS"), String::from("/items"), String::from("http:5:OPTIONS:/items")),
    ]
  );

  let get_req =
    HttpRequestEnvelope { method: String::from("GET"), url: String::from("/health"), path: String::from("/health"), query: Vec::new(), headers: Vec::new(), params: BTreeMap::new(), body: Vec::new() };
  let get_resp: HttpResponseEnvelope = decode(&dispatch_call(SERVICE_SERVER, "http:0:GET:/health", &encode(&get_req).unwrap()).unwrap()).unwrap();
  assert_eq!(get_resp.status, 200);
  assert_eq!(get_resp.body, b"get:/health");

  let post_req = HttpRequestEnvelope {
    method: String::from("POST"),
    url: String::from("/items"),
    path: String::from("/items"),
    query: Vec::new(),
    headers: Vec::new(),
    params: BTreeMap::new(),
    body: b"payload".to_vec(),
  };
  let post_resp: HttpResponseEnvelope = decode(&dispatch_call(SERVICE_SERVER, "http:1:POST:/items", &encode(&post_req).unwrap()).unwrap()).unwrap();
  assert_eq!(post_resp.body, b"post:payload");

  let put_req = HttpRequestEnvelope {
    method: String::from("PUT"),
    url: String::from("/items/99"),
    path: String::from("/items/99"),
    query: Vec::new(),
    headers: Vec::new(),
    params: BTreeMap::from([(String::from("id"), String::from("99"))]),
    body: Vec::new(),
  };
  let put_resp: HttpResponseEnvelope = decode(&dispatch_call(SERVICE_SERVER, "http:2:PUT:/items/:id", &encode(&put_req).unwrap()).unwrap()).unwrap();
  assert_eq!(put_resp.body, b"put:99");

  let unknown_err = dispatch_call(SERVICE_SERVER, "http:99:GET:/nope", &encode(&get_req).unwrap()).unwrap_err();
  assert!(unknown_err.contains("http:99:GET:/nope"), "unexpected error: {unknown_err}");

  run_disposers();

  // Partial registration failure rolls back already-registered routes in reverse order and leaves
  // no `SERVICE_SERVER` router installed.
  let mut next_id = 10u64;
  let mut rolled_back = Vec::new();
  let err = HttpRouter::new()
    .get("/a", |_| Ok(HttpResponseEnvelope::text("a")))
    .post("/b", |_| Ok(HttpResponseEnvelope::text("b")))
    .delete("/c", |_| Ok(HttpResponseEnvelope::text("c")))
    .register_with(
      |_method, path, _key| {
        if path == "/c" {
          return Err(String::from("route limit exceeded"));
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

  assert_eq!(err, "route limit exceeded");
  assert_eq!(rolled_back, vec![11, 10]);
  assert!(dispatch_call(SERVICE_SERVER, "http:0:GET:/a", &encode(&get_req).unwrap()).is_err());

  // Native `HttpRouter::register()` delegates to `rpc::server::register_route` (unsupported on non-wasm32).
  let native_err = HttpRouter::new().get("/native", |_| Ok(HttpResponseEnvelope::text("native"))).register().unwrap_err();
  assert_eq!(native_err, UNSUPPORTED_HOST_MSG);
  assert!(dispatch_call(SERVICE_SERVER, "http:0:GET:/native", &encode(&get_req).unwrap()).is_err());

  run_disposers();
}

#[test]
fn cordis_plugin_unit_config_error_propagation_and_custom_overrides() {
  run_disposers();

  struct UnitConfigPlugin;
  impl CordisPlugin for UnitConfigPlugin {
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

  // Empty bytes decode as unit `()` config.
  cordis_package_sdk::__apply_trait_plugin::<UnitConfigPlugin>(&[]).unwrap();
  UnitConfigPlugin::on_event("ok", b"abc").unwrap();
  assert_eq!(UnitConfigPlugin::on_event("fail", b"abcd").unwrap_err(), "rejected:4");
  assert_eq!(UnitConfigPlugin::on_call("svc", "op", b"xy").unwrap(), b"svc:op:2");

  // Error returned from `apply` propagates through `__apply_trait_plugin` and `plugin!`.
  mod failing_fn_plugin {
    use super::*;

    fn fail_init(cfg: PluginConfig) -> Result<(), String> {
      Err(format!("bad greeting: {}", cfg.greeting))
    }

    plugin!(PluginConfig, fail_init);

    pub fn verify() {
      let bytes = encode(&PluginConfig { greeting: String::from("nope") }).unwrap();
      let err = cordis_package_sdk::__apply_trait_plugin::<__CordisFnPlugin>(&bytes).unwrap_err();
      assert_eq!(err, "bad greeting: nope");
    }
  }

  failing_fn_plugin::verify();
  run_disposers();
}

#[test]
fn dispatch_call_callback_precedence_service_reentrancy_and_disposer_cleanup() {
  run_disposers();

  let order = Arc::new(Mutex::new(Vec::new()));
  let disposer_order = Arc::clone(&order);

  // Register a local callback on SERVICE_SERVER and a SERVICE_SERVER router via HttpRouter.
  register_callback(SERVICE_SERVER, "helper", |n: u32| Ok(n * 3));
  let ids = HttpRouter::new()
    .get("/reentrant", move |req| {
      let o = Arc::clone(&disposer_order);
      on_dispose(move || o.lock().unwrap().push("from_route"));
      let inner = dispatch_call(SERVICE_SERVER, "helper", &encode(&7u32).unwrap())?;
      let val: u32 = decode(&inner).map_err(|e| e.to_string())?;
      Ok(HttpResponseEnvelope::text(format!("{}:{val}", req.path)))
    })
    .register_with(|_, _, _| Ok(1), |_| Ok(true))
    .unwrap();
  assert_eq!(ids, vec![1]);

  let req = HttpRequestEnvelope {
    method: String::from("GET"),
    url: String::from("/reentrant"),
    path: String::from("/reentrant"),
    query: Vec::new(),
    headers: Vec::new(),
    params: BTreeMap::new(),
    body: Vec::new(),
  };

  // Re-entrant dispatch from service handler into local callback succeeds and restores the service handler.
  let r1: HttpResponseEnvelope = decode(&dispatch_call(SERVICE_SERVER, "http:0:GET:/reentrant", &encode(&req).unwrap()).unwrap()).unwrap();
  assert_eq!(r1.body, b"/reentrant:21");
  let r2: HttpResponseEnvelope = decode(&dispatch_call(SERVICE_SERVER, "http:0:GET:/reentrant", &encode(&req).unwrap()).unwrap()).unwrap();
  assert_eq!(r2.body, b"/reentrant:21");

  // A local callback registered for the exact same (service, method) takes precedence over service_handlers.
  register_callback_raw(SERVICE_SERVER, "http:0:GET:/reentrant", |_| encode(&HttpResponseEnvelope::text("override")).map_err(|e| e.to_string()));
  let overridden: HttpResponseEnvelope = decode(&dispatch_call(SERVICE_SERVER, "http:0:GET:/reentrant", &encode(&req).unwrap()).unwrap()).unwrap();
  assert_eq!(overridden.body, b"override");

  // Unregistering the local override falls back to the service handler again.
  assert!(unregister_callback(SERVICE_SERVER, "http:0:GET:/reentrant"));
  let restored: HttpResponseEnvelope = decode(&dispatch_call(SERVICE_SERVER, "http:0:GET:/reentrant", &encode(&req).unwrap()).unwrap()).unwrap();
  assert_eq!(restored.body, b"/reentrant:21");

  // run_disposers executes disposers in LIFO order and clears both callback and service handlers.
  let outer_order = Arc::clone(&order);
  on_dispose(move || outer_order.lock().unwrap().push("last"));
  run_disposers();

  assert_eq!(*order.lock().unwrap(), vec!["last", "from_route", "from_route", "from_route"]);
  assert!(dispatch_call(SERVICE_SERVER, "helper", &encode(&1u32).unwrap()).is_err());
  assert!(dispatch_call(SERVICE_SERVER, "http:0:GET:/reentrant", &encode(&req).unwrap()).is_err());
}

fn make_http_request(method: &str, path: &str) -> HttpRequestEnvelope {
  HttpRequestEnvelope { method: String::from(method), url: String::from(path), path: String::from(path), query: Vec::new(), headers: Vec::new(), params: BTreeMap::new(), body: Vec::new() }
}

fn dispatch_http(key: &str, req: &HttpRequestEnvelope) -> Result<HttpResponseEnvelope, String> {
  let bytes = dispatch_call(SERVICE_SERVER, key, &encode(req).unwrap())?;
  decode(&bytes).map_err(|e| e.to_string())
}

#[test]
fn http_router_nest_normalizes_paths_across_edge_cases_and_multi_level_nesting() {
  run_disposers();

  let users = HttpRouter::new().get("/users", |_| Ok(HttpResponseEnvelope::text("users"))).get("/", |_| Ok(HttpResponseEnvelope::text("api-root")));
  let root_slash = HttpRouter::new().get("/users", |_| Ok(HttpResponseEnvelope::text("slash-users")));
  let both_empty = HttpRouter::new().get("", |_| Ok(HttpResponseEnvelope::text("empty-root")));
  let both_slash = HttpRouter::new().get("/", |_| Ok(HttpResponseEnvelope::text("slash-root")));

  let leaf = HttpRouter::new().get("/items/:id", |_| Ok(HttpResponseEnvelope::text("item")));
  let v1 = HttpRouter::new().nest("/v1/", leaf);

  let mut registered = Vec::new();
  let ids = HttpRouter::new()
    .nest("/api/", users)
    .nest("/", root_slash)
    .nest("", both_empty)
    .nest("/", both_slash)
    .nest("/api//", v1)
    .register_with(
      |method, path, key| {
        registered.push((method.to_string(), path.to_string(), key.to_string()));
        Ok(registered.len() as u64)
      },
      |_| Ok(true),
    )
    .expect("nested router registration should succeed");

  assert_eq!(ids, vec![1, 2, 3, 4, 5, 6]);
  assert_eq!(
    registered,
    vec![
      (String::from("GET"), String::from("/api/users"), String::from("http:0:GET:/api/users")),
      (String::from("GET"), String::from("/api"), String::from("http:1:GET:/api")),
      (String::from("GET"), String::from("/users"), String::from("http:2:GET:/users")),
      (String::from("GET"), String::from("/"), String::from("http:3:GET:/")),
      (String::from("GET"), String::from("/"), String::from("http:4:GET:/")),
      (String::from("GET"), String::from("/api/v1/items/:id"), String::from("http:5:GET:/api/v1/items/:id")),
    ]
  );

  assert_eq!(dispatch_http("http:0:GET:/api/users", &make_http_request("GET", "/api/users")).unwrap().body, b"users");
  assert_eq!(dispatch_http("http:1:GET:/api", &make_http_request("GET", "/api")).unwrap().body, b"api-root");
  assert_eq!(dispatch_http("http:2:GET:/users", &make_http_request("GET", "/users")).unwrap().body, b"slash-users");
  assert_eq!(dispatch_http("http:3:GET:/", &make_http_request("GET", "/")).unwrap().body, b"empty-root");
  assert_eq!(dispatch_http("http:4:GET:/", &make_http_request("GET", "/")).unwrap().body, b"slash-root");
  assert_eq!(dispatch_http("http:5:GET:/api/v1/items/:id", &make_http_request("GET", "/api/v1/items/7")).unwrap().body, b"item");

  run_disposers();
}

#[test]
fn http_router_middleware_order_nesting_mutation_and_short_circuit() {
  run_disposers();

  let trace: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

  let t_child = Arc::clone(&trace);
  let child = HttpRouter::new()
    .get("/secret", {
      let t_handler = Arc::clone(&trace);
      move |req| {
        t_handler.lock().unwrap().push(String::from("handler"));
        let hdr = req.headers.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join(",");
        Ok(HttpResponseEnvelope::text(hdr))
      }
    })
    .wrap(move |mut req, next| {
      t_child.lock().unwrap().push(String::from("child:before"));
      if req.headers.iter().any(|(k, v)| k == "x-block" && v == "child") {
        t_child.lock().unwrap().push(String::from("child:short"));
        return Ok(HttpResponseEnvelope { status: 403, ..HttpResponseEnvelope::text("child-denied") });
      }
      req.headers.push((String::from("x-child"), String::from("1")));
      let mut res = next(req)?;
      res.headers.push((String::from("x-res-child"), String::from("1")));
      t_child.lock().unwrap().push(String::from("child:after"));
      Ok(res)
    });

  let t_outer = Arc::clone(&trace);
  let t_inner = Arc::clone(&trace);
  let parent = HttpRouter::new()
    .wrap(move |mut req, next| {
      t_outer.lock().unwrap().push(String::from("outer:before"));
      if req.headers.iter().any(|(k, v)| k == "x-block" && v == "outer") {
        t_outer.lock().unwrap().push(String::from("outer:short"));
        return Ok(HttpResponseEnvelope { status: 401, ..HttpResponseEnvelope::text("outer-denied") });
      }
      req.headers.push((String::from("x-outer"), String::from("1")));
      let mut res = next(req)?;
      res.headers.push((String::from("x-res-outer"), String::from("1")));
      t_outer.lock().unwrap().push(String::from("outer:after"));
      Ok(res)
    })
    .wrap(move |mut req, next| {
      t_inner.lock().unwrap().push(String::from("inner:before"));
      req.headers.push((String::from("x-inner"), String::from("1")));
      let mut res = next(req)?;
      res.headers.push((String::from("x-res-inner"), String::from("1")));
      t_inner.lock().unwrap().push(String::from("inner:after"));
      Ok(res)
    })
    .nest("/v1", child);

  let mut keys = Vec::new();
  parent
    .register_with(
      |_, _, key| {
        keys.push(key.to_string());
        Ok(keys.len() as u64)
      },
      |_| Ok(true),
    )
    .expect("nested middleware router should register");
  assert_eq!(keys, vec![String::from("http:0:GET:/v1/secret")]);

  // Full pass-through verifies outer -> inner -> child -> handler -> child -> inner -> outer.
  let res = dispatch_http("http:0:GET:/v1/secret", &make_http_request("GET", "/v1/secret")).unwrap();
  assert_eq!(res.status, 200);
  assert_eq!(res.body, b"x-outer=1,x-inner=1,x-child=1");
  assert_eq!(
    res.headers,
    vec![
      (String::from("content-type"), String::from("text/plain;charset=UTF-8")),
      (String::from("x-res-child"), String::from("1")),
      (String::from("x-res-inner"), String::from("1")),
      (String::from("x-res-outer"), String::from("1")),
    ]
  );
  assert_eq!(*trace.lock().unwrap(), vec!["outer:before", "inner:before", "child:before", "handler", "child:after", "inner:after", "outer:after"]);

  // Child middleware short-circuit skips leaf handler, while outer/inner post-processing still runs.
  trace.lock().unwrap().clear();
  let mut child_block_req = make_http_request("GET", "/v1/secret");
  child_block_req.headers.push((String::from("x-block"), String::from("child")));
  let blocked_child = dispatch_http("http:0:GET:/v1/secret", &child_block_req).unwrap();
  assert_eq!(blocked_child.status, 403);
  assert_eq!(blocked_child.body, b"child-denied");
  assert_eq!(*trace.lock().unwrap(), vec!["outer:before", "inner:before", "child:before", "child:short", "inner:after", "outer:after"]);

  // Outer middleware short-circuit skips inner middleware, child middleware, and leaf handler.
  trace.lock().unwrap().clear();
  let mut outer_block_req = make_http_request("GET", "/v1/secret");
  outer_block_req.headers.push((String::from("x-block"), String::from("outer")));
  let blocked_outer = dispatch_http("http:0:GET:/v1/secret", &outer_block_req).unwrap();
  assert_eq!(blocked_outer.status, 401);
  assert_eq!(blocked_outer.body, b"outer-denied");
  assert_eq!(*trace.lock().unwrap(), vec!["outer:before", "outer:short"]);

  run_disposers();
}

#[test]
fn http_router_merge_preserves_per_router_middleware_isolation() {
  run_disposers();

  let router_a = HttpRouter::new().get("/a", |req| Ok(HttpResponseEnvelope::text(req.headers.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join(",")))).wrap(|mut req, next| {
    req.headers.push((String::from("x-from"), String::from("a")));
    next(req)
  });

  let router_b = HttpRouter::new().get("/b", |req| Ok(HttpResponseEnvelope::text(req.headers.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join(",")))).wrap(|mut req, next| {
    req.headers.push((String::from("x-from"), String::from("b")));
    next(req)
  });

  let merged = router_a.merge(router_b).wrap(|mut req, next| {
    req.headers.push((String::from("x-shared"), String::from("1")));
    next(req)
  });

  let mut keys = Vec::new();
  merged
    .register_with(
      |_, _, key| {
        keys.push(key.to_string());
        Ok(keys.len() as u64)
      },
      |_| Ok(true),
    )
    .expect("merged router should register");
  assert_eq!(keys, vec![String::from("http:0:GET:/a"), String::from("http:1:GET:/b")]);

  let res_a = dispatch_http("http:0:GET:/a", &make_http_request("GET", "/a")).unwrap();
  let res_b = dispatch_http("http:1:GET:/b", &make_http_request("GET", "/b")).unwrap();
  assert_eq!(res_a.body, b"x-shared=1,x-from=a");
  assert_eq!(res_b.body, b"x-shared=1,x-from=b");

  run_disposers();
}

#[test]
fn http_router_multiple_register_with_calls_coexist_and_rollback_isolated() {
  run_disposers();

  let mut next_id = 1u64;
  let mut keys_first = Vec::new();
  let ids_first = HttpRouter::new()
    .get("/health", |_| Ok(HttpResponseEnvelope::text("ok")))
    .get("/version", |_| Ok(HttpResponseEnvelope::text("1.0")))
    .register_with(
      |_, _, key| {
        keys_first.push(key.to_string());
        let id = next_id;
        next_id += 1;
        Ok(id)
      },
      |_| Ok(true),
    )
    .expect("first router should register");
  assert_eq!(ids_first, vec![1, 2]);
  assert_eq!(keys_first, vec![String::from("http:0:GET:/health"), String::from("http:1:GET:/version")]);

  // Second independent HttpRouter registers additively with monotonic unique keys.
  let mut keys_second = Vec::new();
  let ids_second = HttpRouter::new()
    .post("/jobs", |_| Ok(HttpResponseEnvelope::text("created")))
    .register_with(
      |_, _, key| {
        keys_second.push(key.to_string());
        let id = next_id;
        next_id += 1;
        Ok(id)
      },
      |_| Ok(true),
    )
    .expect("second router should register additively");
  assert_eq!(ids_second, vec![3]);
  assert_eq!(keys_second, vec![String::from("http:2:POST:/jobs")]);

  // Both routers coexist and dispatch via SERVICE_SERVER.
  assert_eq!(dispatch_http("http:0:GET:/health", &make_http_request("GET", "/health")).unwrap().body, b"ok");
  assert_eq!(dispatch_http("http:1:GET:/version", &make_http_request("GET", "/version")).unwrap().body, b"1.0");
  assert_eq!(dispatch_http("http:2:POST:/jobs", &make_http_request("POST", "/jobs")).unwrap().body, b"created");

  // Third router fails partway through: only its own partial routes roll back, while the
  // previously registered routers remain intact and callable.
  let mut failed_keys = Vec::new();
  let mut rolled_back = Vec::new();
  let err = HttpRouter::new()
    .get("/partial-1", |_| Ok(HttpResponseEnvelope::text("p1")))
    .get("/partial-2", |_| Ok(HttpResponseEnvelope::text("p2")))
    .get("/boom", |_| Ok(HttpResponseEnvelope::text("boom")))
    .register_with(
      |_, path, key| {
        failed_keys.push(key.to_string());
        if path == "/boom" {
          return Err(String::from("host rejected /boom"));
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

  assert_eq!(err, "host rejected /boom");
  assert_eq!(rolled_back, vec![5, 4]);
  assert_eq!(failed_keys, vec![String::from("http:3:GET:/partial-1"), String::from("http:4:GET:/partial-2"), String::from("http:5:GET:/boom")]);

  // Partial routes from the failed batch are NOT installed.
  assert!(dispatch_http("http:3:GET:/partial-1", &make_http_request("GET", "/partial-1")).is_err());
  assert!(dispatch_http("http:4:GET:/partial-2", &make_http_request("GET", "/partial-2")).is_err());
  assert!(dispatch_http("http:5:GET:/boom", &make_http_request("GET", "/boom")).is_err());

  // Previously registered routes from routers 1 & 2 remain completely intact.
  assert_eq!(dispatch_http("http:0:GET:/health", &make_http_request("GET", "/health")).unwrap().body, b"ok");
  assert_eq!(dispatch_http("http:1:GET:/version", &make_http_request("GET", "/version")).unwrap().body, b"1.0");
  assert_eq!(dispatch_http("http:2:POST:/jobs", &make_http_request("POST", "/jobs")).unwrap().body, b"created");

  run_disposers();
}

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use cordis_package_sdk::prelude::*;
use cordis_package_sdk::runtime::{dispatch_call, dispatch_event, run_disposers};
use cordis_package_sdk::server::{HttpStreamChunkRequest, HttpStreamChunkResponse, HttpStreamRouteCloseRequest, HttpStreamRouteCloseResponse, HttpStreamRouteResponse};
use cordis_package_sdk::ssr::HeadElement;

use crate::common::{UNSUPPORTED_HOST_MSG, dispatch_http, make_http_request};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PluginConfig {
  greeting: String,
}

#[test]
fn host_runtime_log_level_wrappers_are_accessible_across_all_reexport_paths() {
  // Prelude re-exports
  trace("p-trace");
  debug("p-debug");
  info("p-info");
  warn("p-warn");
  error("p-error");

  // Crate-root re-exports
  cordis_package_sdk::trace("r-trace");
  cordis_package_sdk::debug("r-debug");
  cordis_package_sdk::info("r-info");
  cordis_package_sdk::warn("r-warn");
  cordis_package_sdk::error("r-error");

  // runtime module direct functions
  cordis_package_sdk::runtime::trace("rt-trace");
  cordis_package_sdk::runtime::debug("rt-debug");
  cordis_package_sdk::runtime::info("rt-info");
  cordis_package_sdk::runtime::warn("rt-warn");
  cordis_package_sdk::runtime::error("rt-error");
}

#[test]
fn non_wasm32_host_stubs_return_expected_errors_and_defaults() {
  run_disposers();

  for lvl in [HostLogLevel::Trace, HostLogLevel::Debug, HostLogLevel::Info, HostLogLevel::Warn, HostLogLevel::Error] {
    log(lvl, "native noop");
  }
  trace("noop-trace");
  debug("noop-debug");
  info("noop-info");
  warn("noop-warn");
  error("noop-error");

  assert_eq!(emit_raw("topic.a", b"payload").unwrap_err(), GuestError::Host(UNSUPPORTED_HOST_MSG.to_string()));
  assert_eq!(emit("topic.a", &42u32).unwrap_err(), GuestError::Host(UNSUPPORTED_HOST_MSG.to_string()));

  assert_eq!(on_raw("topic.a", |_| Ok(())).unwrap_err(), GuestError::Host(UNSUPPORTED_HOST_MSG.to_string()));
  assert_eq!(on::<u32, _>("topic.a", |_| Ok(())).unwrap_err(), GuestError::Host(UNSUPPORTED_HOST_MSG.to_string()));
  assert_eq!(provide("custom.svc", |_, _| Ok(Vec::new())).unwrap_err(), GuestError::Host(UNSUPPORTED_HOST_MSG.to_string()));
  assert_eq!(call_raw("custom.svc", "ping", b"").unwrap_err(), UNSUPPORTED_HOST_MSG);
  assert_eq!(call::<u32, u32>("custom.svc", "ping", &1).unwrap_err(), GuestError::Host(UNSUPPORTED_HOST_MSG.to_string()));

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

  let missing_err = dispatch_call("server", "missing", b"").unwrap_err();
  assert!(missing_err.contains("server") && missing_err.contains("missing"), "unexpected error: {missing_err}");
  dispatch_event("unsubscribed.topic", b"").unwrap();

  register_callback(SERVICE_SERVER, "echo", |n: u32| Ok(n + 1));
  register_callback(SERVICE_SSR, "echo", |n: u32| Ok(n + 10));
  register_callback_raw(SERVICE_SERVER, "raw", |bytes| Ok(bytes.iter().rev().copied().collect()));

  let s1: u32 = decode(&dispatch_call(SERVICE_SERVER, "echo", &encode(&5u32).unwrap()).unwrap()).unwrap();
  let s2: u32 = decode(&dispatch_call(SERVICE_SSR, "echo", &encode(&5u32).unwrap()).unwrap()).unwrap();
  assert_eq!(s1, 6);
  assert_eq!(s2, 15);
  assert_eq!(dispatch_call(SERVICE_SERVER, "raw", b"abc").unwrap(), b"cba");

  assert!(dispatch_call(SERVICE_SERVER, "echo", &[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]).is_err());
  register_callback(SERVICE_SERVER, "fail", |_: ()| -> Result<(), String> { Err(String::from("boom")) });
  assert_eq!(dispatch_call(SERVICE_SERVER, "fail", &encode(&()).unwrap()).unwrap_err(), "boom");

  register_callback(SERVICE_SERVER, "outer", |n: u32| {
    let inner_bytes = dispatch_call(SERVICE_SSR, "echo", &encode(&n).unwrap())?;
    let inner_val: u32 = decode(&inner_bytes).map_err(|e| e.to_string())?;
    Ok(inner_val * 2)
  });
  let outer_val: u32 = decode(&dispatch_call(SERVICE_SERVER, "outer", &encode(&3u32).unwrap()).unwrap()).unwrap();
  assert_eq!(outer_val, 26);

  register_callback(SERVICE_SERVER, "once", |_: ()| {
    assert!(unregister_callback(SERVICE_SERVER, "once"));
    Ok(7u32)
  });
  let once_val: u32 = decode(&dispatch_call(SERVICE_SERVER, "once", &encode(&()).unwrap()).unwrap()).unwrap();
  assert_eq!(once_val, 7);
  assert!(dispatch_call(SERVICE_SERVER, "once", &encode(&()).unwrap()).is_err());

  register_callback(SERVICE_SERVER, "swap", |_: ()| {
    register_callback(SERVICE_SERVER, "swap", |_: ()| Ok(2u32));
    Ok(1u32)
  });
  let first: u32 = decode(&dispatch_call(SERVICE_SERVER, "swap", &encode(&()).unwrap()).unwrap()).unwrap();
  let second: u32 = decode(&dispatch_call(SERVICE_SERVER, "swap", &encode(&()).unwrap()).unwrap()).unwrap();
  assert_eq!((first, second), (1, 2));

  assert!(unregister_callback(SERVICE_SERVER, "raw"));
  assert!(!unregister_callback(SERVICE_SERVER, "raw"));
  assert!(dispatch_call(SERVICE_SERVER, "raw", b"abc").is_err());

  let order = Arc::new(Mutex::new(Vec::new()));
  let o1 = Arc::clone(&order);
  let o2 = Arc::clone(&order);
  on_dispose(move || o1.lock().unwrap().push(1));
  on_dispose(move || o2.lock().unwrap().push(2));

  run_disposers();
  assert_eq!(*order.lock().unwrap(), vec![2, 1]);
  assert!(dispatch_call(SERVICE_SERVER, "echo", &encode(&1u32).unwrap()).is_err());
  assert!(dispatch_call(SERVICE_SSR, "echo", &encode(&1u32).unwrap()).is_err());

  run_disposers();
  assert_eq!(*order.lock().unwrap(), vec![2, 1]);
}

#[test]
fn typed_server_and_ssr_callback_helpers_round_trip_wire_format() {
  run_disposers();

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

  rpc::ssr::on_head_hook("head.meta", |path, title| Ok(vec![HeadElement::Meta { name: String::from("description"), content: format!("{title} @ {path}") }]));
  let head_payload = encode(&("/docs", "Guide")).unwrap();
  let head_els: Vec<HeadElement> = decode(&dispatch_call(SERVICE_SSR, "head.meta", &head_payload).unwrap()).unwrap();
  assert_eq!(head_els, vec![HeadElement::Meta { name: String::from("description"), content: String::from("Guide @ /docs") }]);
  assert!(rpc::ssr::off_head_hook("head.meta"));
  assert!(dispatch_call(SERVICE_SSR, "head.meta", &head_payload).is_err());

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

  let err = cordis_package_sdk::__apply_trait_plugin::<TraitPlugin>(&[0xFF, 0xFF, 0xFF]).unwrap_err();
  assert!(err.starts_with("config decode failed:"), "unexpected error: {err}");

  let cfg_bytes = encode(&PluginConfig { greeting: String::from("hello") }).unwrap();
  cordis_package_sdk::__apply_trait_plugin::<TraitPlugin>(&cfg_bytes).unwrap();

  let req =
    HttpRequestEnvelope { method: String::from("GET"), url: String::from("/world"), path: String::from("/world"), query: Vec::new(), headers: Vec::new(), params: BTreeMap::new(), body: Vec::new() };
  let resp: HttpResponseEnvelope = decode(&TraitPlugin::on_call(SERVICE_SERVER, "greet", &encode(&req).unwrap()).unwrap()).unwrap();
  assert_eq!(resp.body, b"hello, /world");

  TraitPlugin::on_event("noop", b"").unwrap();
  TraitPlugin::dispose();
  assert!(TraitPlugin::on_call(SERVICE_SERVER, "greet", &encode(&req).unwrap()).is_err());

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

  let r1: i32 = decode(&router.dispatch("add", &encode(&AddReq { a: 2, b: 3 }).unwrap()).unwrap()).unwrap();
  let r2: i32 = decode(&router.dispatch("add", &encode(&AddReq { a: 2, b: 3 }).unwrap()).unwrap()).unwrap();
  assert_eq!((r1, r2), (6, 7));

  assert_eq!(router.dispatch("echo", b"cordis").unwrap(), b"sidroc");

  let replaced: u32 = decode(&router.dispatch("replace_me", &encode(&4u32).unwrap()).unwrap()).unwrap();
  assert_eq!(replaced, 40);

  let err = router.dispatch("missing_op", b"").unwrap_err();
  assert!(err.contains("missing_op"), "unknown-method error should name the method: {err}");

  assert!(router.dispatch("add", &[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]).is_err());

  let reg_err = ServiceRouter::new().method("ping", |_: ()| Ok(1u8)).register("math.svc").unwrap_err();
  assert_eq!(reg_err, GuestError::Host(UNSUPPORTED_HOST_MSG.to_string()));
  assert!(dispatch_call("math.svc", "ping", &encode(&()).unwrap()).is_err());

  run_disposers();
}

#[test]
fn http_router_registers_dispatches_and_rolls_back_on_partial_failure() {
  run_disposers();

  let mut registered = Vec::new();
  let ids = HttpRouter::default()
    .get("/health", |req| Ok(HttpResponseEnvelope::text(format!("get:{}", req.path))))
    .post("/items", |req| Ok(HttpResponseEnvelope::text(format!("post:{}", String::from_utf8_lossy(&req.body)))))
    .put("/items/:id", |req| Ok(HttpResponseEnvelope::text(format!("put:{}", req.params.get("id").map(String::as_str).unwrap_or("")))))
    .patch("/items/:id", |_| Ok(HttpResponseEnvelope::text("patch")))
    .delete("/items/:id", |_| Ok(HttpResponseEnvelope::text("delete")))
    .route("OPTIONS", "/items", |_| Ok(HttpResponseEnvelope::text("options")))
    .register_routes_with(
      |_kind, method, path, key| {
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

  let get_req = make_http_request("GET", "/health");
  let get_resp = dispatch_http("http:0:GET:/health", &get_req).unwrap();
  assert_eq!(get_resp.status, 200);
  assert_eq!(get_resp.body, b"get:/health");

  let mut post_req = make_http_request("POST", "/items");
  post_req.body = b"payload".to_vec();
  assert_eq!(dispatch_http("http:1:POST:/items", &post_req).unwrap().body, b"post:payload");

  let mut put_req = make_http_request("PUT", "/items/99");
  put_req.params.insert(String::from("id"), String::from("99"));
  assert_eq!(dispatch_http("http:2:PUT:/items/:id", &put_req).unwrap().body, b"put:99");

  let unknown_err = dispatch_call(SERVICE_SERVER, "http:99:GET:/nope", &encode(&get_req).unwrap()).unwrap_err();
  assert!(unknown_err.contains("http:99:GET:/nope"), "unexpected error: {unknown_err}");

  run_disposers();

  let mut next_id = 10u64;
  let mut rolled_back = Vec::new();
  let err = HttpRouter::new()
    .get("/a", |_| Ok(HttpResponseEnvelope::text("a")))
    .post("/b", |_| Ok(HttpResponseEnvelope::text("b")))
    .delete("/c", |_| Ok(HttpResponseEnvelope::text("c")))
    .register_routes_with(
      |_kind, _method, path, _key| {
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

  cordis_package_sdk::__apply_trait_plugin::<UnitConfigPlugin>(&[]).unwrap();
  UnitConfigPlugin::on_event("ok", b"abc").unwrap();
  assert_eq!(UnitConfigPlugin::on_event("fail", b"abcd").unwrap_err(), "rejected:4");
  assert_eq!(UnitConfigPlugin::on_call("svc", "op", b"xy").unwrap(), b"svc:op:2");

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

  register_callback(SERVICE_SERVER, "helper", |n: u32| Ok(n * 3));
  let ids = HttpRouter::new()
    .get("/reentrant", move |req| {
      let o = Arc::clone(&disposer_order);
      on_dispose(move || o.lock().unwrap().push("from_route"));
      let inner = dispatch_call(SERVICE_SERVER, "helper", &encode(&7u32).unwrap())?;
      let val: u32 = decode(&inner).map_err(|e| e.to_string())?;
      Ok(HttpResponseEnvelope::text(format!("{}:{val}", req.path)))
    })
    .register_routes_with(|_, _, _, _| Ok(1), |_| Ok(true))
    .unwrap();
  assert_eq!(ids, vec![1]);

  let req = make_http_request("GET", "/reentrant");
  assert_eq!(dispatch_http("http:0:GET:/reentrant", &req).unwrap().body, b"/reentrant:21");
  assert_eq!(dispatch_http("http:0:GET:/reentrant", &req).unwrap().body, b"/reentrant:21");

  register_callback_raw(SERVICE_SERVER, "http:0:GET:/reentrant", |_| encode(&HttpResponseEnvelope::text("override")).map_err(|e| e.to_string()));
  assert_eq!(dispatch_http("http:0:GET:/reentrant", &req).unwrap().body, b"override");

  assert!(unregister_callback(SERVICE_SERVER, "http:0:GET:/reentrant"));
  assert_eq!(dispatch_http("http:0:GET:/reentrant", &req).unwrap().body, b"/reentrant:21");

  let outer_order = Arc::clone(&order);
  on_dispose(move || outer_order.lock().unwrap().push("last"));
  run_disposers();

  assert_eq!(*order.lock().unwrap(), vec!["last", "from_route", "from_route", "from_route"]);
  assert!(dispatch_call(SERVICE_SERVER, "helper", &encode(&1u32).unwrap()).is_err());
  assert!(dispatch_call(SERVICE_SERVER, "http:0:GET:/reentrant", &encode(&req).unwrap()).is_err());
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
    .register_routes_with(
      |_kind, method, path, key| {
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
    .register_routes_with(
      |_, _, _, key| {
        keys.push(key.to_string());
        Ok(keys.len() as u64)
      },
      |_| Ok(true),
    )
    .expect("nested middleware router should register");
  assert_eq!(keys, vec![String::from("http:0:GET:/v1/secret")]);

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

  trace.lock().unwrap().clear();
  let mut child_block_req = make_http_request("GET", "/v1/secret");
  child_block_req.headers.push((String::from("x-block"), String::from("child")));
  let blocked_child = dispatch_http("http:0:GET:/v1/secret", &child_block_req).unwrap();
  assert_eq!(blocked_child.status, 403);
  assert_eq!(blocked_child.body, b"child-denied");
  assert_eq!(*trace.lock().unwrap(), vec!["outer:before", "inner:before", "child:before", "child:short", "inner:after", "outer:after"]);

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
    .register_routes_with(
      |_, _, _, key| {
        keys.push(key.to_string());
        Ok(keys.len() as u64)
      },
      |_| Ok(true),
    )
    .expect("merged router should register");
  assert_eq!(keys, vec![String::from("http:0:GET:/a"), String::from("http:1:GET:/b")]);

  assert_eq!(dispatch_http("http:0:GET:/a", &make_http_request("GET", "/a")).unwrap().body, b"x-shared=1,x-from=a");
  assert_eq!(dispatch_http("http:1:GET:/b", &make_http_request("GET", "/b")).unwrap().body, b"x-shared=1,x-from=b");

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
    .register_routes_with(
      |_, _, _, key| {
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

  let mut keys_second = Vec::new();
  let ids_second = HttpRouter::new()
    .post("/jobs", |_| Ok(HttpResponseEnvelope::text("created")))
    .register_routes_with(
      |_, _, _, key| {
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

  assert_eq!(dispatch_http("http:0:GET:/health", &make_http_request("GET", "/health")).unwrap().body, b"ok");
  assert_eq!(dispatch_http("http:1:GET:/version", &make_http_request("GET", "/version")).unwrap().body, b"1.0");
  assert_eq!(dispatch_http("http:2:POST:/jobs", &make_http_request("POST", "/jobs")).unwrap().body, b"created");

  let mut failed_keys = Vec::new();
  let mut rolled_back = Vec::new();
  let err = HttpRouter::new()
    .get("/partial-1", |_| Ok(HttpResponseEnvelope::text("p1")))
    .get("/partial-2", |_| Ok(HttpResponseEnvelope::text("p2")))
    .get("/boom", |_| Ok(HttpResponseEnvelope::text("boom")))
    .register_routes_with(
      |_, _, path, key| {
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

  assert!(dispatch_http("http:3:GET:/partial-1", &make_http_request("GET", "/partial-1")).is_err());
  assert!(dispatch_http("http:4:GET:/partial-2", &make_http_request("GET", "/partial-2")).is_err());
  assert!(dispatch_http("http:5:GET:/boom", &make_http_request("GET", "/boom")).is_err());

  assert_eq!(dispatch_http("http:0:GET:/health", &make_http_request("GET", "/health")).unwrap().body, b"ok");
  assert_eq!(dispatch_http("http:1:GET:/version", &make_http_request("GET", "/version")).unwrap().body, b"1.0");
  assert_eq!(dispatch_http("http:2:POST:/jobs", &make_http_request("POST", "/jobs")).unwrap().body, b"created");

  run_disposers();
}

#[test]
fn http_router_unified_streaming_routes_middleware_nest_merge_rollback_and_managed_streams() {
  use cordis_package_sdk::services::server::{HttpStreamChunkRequest, HttpStreamChunkResponse, HttpStreamRouteCloseRequest, HttpStreamRouteCloseResponse, HttpStreamRouteResponse};
  run_disposers();

  let closed_events: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));
  let c1 = Arc::clone(&closed_events);
  let c2 = Arc::clone(&closed_events);

  let sub = HttpRouter::new()
    .get("/info", |req| Ok(HttpResponseEnvelope::text(format!("info:{}", req.header("x-outer").unwrap_or("")))))
    .stream_get("/events", move |req| {
      let seen_outer = req.header("x-outer").unwrap_or("").to_string();
      let seen_sub = req.header("x-sub").unwrap_or("").to_string();
      let c1 = Arc::clone(&c1);
      Ok(
        HttpStreamBody::sse()
          .initial_chunk(format!("init:{seen_outer}:{seen_sub}").into_bytes())
          .from_chunks(vec![b"chunk-1".to_vec(), b"chunk-2".to_vec()])
          .on_close(move || c1.lock().unwrap().push("events-closed")),
      )
    })
    .wrap(|mut req, next| {
      req.headers.push((String::from("x-sub"), String::from("1")));
      let mut res = next(req)?;
      res.headers.push((String::from("x-res-sub"), String::from("1")));
      Ok(res)
    });

  let extra = HttpRouter::new()
    .stream_post("/upload", move |_| {
      let c2 = Arc::clone(&c2);
      Ok(HttpStreamBody::ok().status(202).initial_chunk(b"start".to_vec()).chunks(|_| Ok(HttpStreamChunkResponse { chunk: b"more".to_vec(), eof: false })).on_close(move || {
        c2.lock().unwrap().push("upload-closed");
      }))
    })
    .stream_put("/p", |_| Ok(HttpStreamBody::ok().eof(true)))
    .stream_patch("/pa", |_| Ok(HttpStreamBody::ok().eof(true)))
    .stream_delete("/d", |_| Ok(HttpStreamBody::ok().eof(true)))
    .stream_route("OPTIONS", "/o", |_| Ok(HttpStreamBody::ok().eof(true)));

  let router = HttpRouter::new().nest("/api", sub).merge(extra).wrap(|mut req, next| {
    if req.header("x-deny") == Some("1") {
      return Ok(HttpResponseEnvelope::text("blocked").status(401));
    }
    req.headers.push((String::from("x-outer"), String::from("yes")));
    let mut res = next(req)?;
    res.headers.push((String::from("x-res-outer"), String::from("yes")));
    Ok(res)
  });

  let mut registered = Vec::new();
  let ids = router
    .register_routes_with(
      |kind, method, path, key| {
        registered.push((kind, method.to_string(), path.to_string(), key.to_string()));
        Ok(registered.len() as u64)
      },
      |_| Ok(true),
    )
    .expect("unified router registration should succeed");
  assert_eq!(ids, vec![1, 2, 3, 4, 5, 6, 7]);
  assert_eq!(registered[0].0, HttpRouteKind::Buffered);
  assert_eq!(registered[0].2, "/api/info");
  assert_eq!(registered[1].0, HttpRouteKind::Streaming);
  assert_eq!(registered[1].2, "/api/events");
  assert_eq!(registered[2].0, HttpRouteKind::Streaming);
  assert_eq!(registered[2].2, "/upload");

  // Buffered route runs shared middleware.
  let info_resp = dispatch_http(&registered[0].3, &make_http_request("GET", "/api/info")).unwrap();
  assert_eq!(info_resp.body, b"info:yes");
  assert!(info_resp.headers.iter().any(|(k, v)| k == "x-res-sub" && v == "1"));
  assert!(info_resp.headers.iter().any(|(k, v)| k == "x-res-outer" && v == "yes"));

  // Streaming route runs outer + sub middleware and allocates a managed stream.
  let open_bytes = dispatch_call(SERVICE_SERVER, &registered[1].3, &encode(&make_http_request("GET", "/api/events")).unwrap()).unwrap();
  let open: HttpStreamRouteResponse = decode(&open_bytes).unwrap();
  assert_eq!(open.status, 200);
  assert_eq!(open.initial_chunk, b"init:yes:1");
  assert!(!open.eof);
  assert!(open.headers.iter().any(|(k, v)| k == "x-res-sub" && v == "1"));
  assert!(open.headers.iter().any(|(k, v)| k == "x-res-outer" && v == "yes"));

  let c1_bytes = dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CHUNK, &encode(&HttpStreamChunkRequest { stream_id: open.stream_id, max_bytes: Some(64) }).unwrap()).unwrap();
  let chunk1: HttpStreamChunkResponse = decode(&c1_bytes).unwrap();
  assert_eq!(chunk1.chunk, b"chunk-1");
  assert!(!chunk1.eof);
  assert!(closed_events.lock().unwrap().is_empty());

  let c2_bytes = dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CHUNK, &encode(&HttpStreamChunkRequest { stream_id: open.stream_id, max_bytes: Some(64) }).unwrap()).unwrap();
  let chunk2: HttpStreamChunkResponse = decode(&c2_bytes).unwrap();
  assert_eq!(chunk2.chunk, b"chunk-2");
  assert!(chunk2.eof);
  assert_eq!(*closed_events.lock().unwrap(), vec!["events-closed"]);

  // Stream is removed immediately on EOF.
  assert!(dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CHUNK, &encode(&HttpStreamChunkRequest { stream_id: open.stream_id, max_bytes: None }).unwrap()).is_err());

  // Middleware short-circuiting a streaming route returns eof=true without registering an active stream.
  let mut deny_req = make_http_request("GET", "/api/events");
  deny_req.headers.push((String::from("x-deny"), String::from("1")));
  let denied_bytes = dispatch_call(SERVICE_SERVER, &registered[1].3, &encode(&deny_req).unwrap()).unwrap();
  let denied: HttpStreamRouteResponse = decode(&denied_bytes).unwrap();
  assert_eq!(denied.status, 401);
  assert_eq!(denied.initial_chunk, b"blocked");
  assert!(denied.eof);
  assert_ne!(denied.stream_id, open.stream_id);
  assert!(dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CHUNK, &encode(&HttpStreamChunkRequest { stream_id: denied.stream_id, max_bytes: None }).unwrap()).is_err());

  // Disconnect via stream_close invokes on_close and is idempotent.
  let up_bytes = dispatch_call(SERVICE_SERVER, &registered[2].3, &encode(&make_http_request("POST", "/upload")).unwrap()).unwrap();
  let up: HttpStreamRouteResponse = decode(&up_bytes).unwrap();
  assert_eq!(up.status, 202);
  assert!(!up.eof);
  let close_bytes = dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CLOSE, &encode(&HttpStreamRouteCloseRequest { stream_id: up.stream_id }).unwrap()).unwrap();
  let close_resp: HttpStreamRouteCloseResponse = decode(&close_bytes).unwrap();
  assert!(close_resp.closed);
  assert_eq!(*closed_events.lock().unwrap(), vec!["events-closed", "upload-closed"]);
  let close_again: HttpStreamRouteCloseResponse =
    decode(&dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CLOSE, &encode(&HttpStreamRouteCloseRequest { stream_id: up.stream_id }).unwrap()).unwrap()).unwrap();
  assert!(!close_again.closed);

  // Manual on_stream_chunk callback takes precedence over managed streams.
  let up2_bytes = dispatch_call(SERVICE_SERVER, &registered[2].3, &encode(&make_http_request("POST", "/upload")).unwrap()).unwrap();
  let up2: HttpStreamRouteResponse = decode(&up2_bytes).unwrap();
  rpc::server::on_stream_chunk(|_| Ok(HttpStreamChunkResponse { chunk: b"manual".to_vec(), eof: false }));
  let manual_chunk: HttpStreamChunkResponse =
    decode(&dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CHUNK, &encode(&HttpStreamChunkRequest { stream_id: up2.stream_id, max_bytes: None }).unwrap()).unwrap()).unwrap();
  assert_eq!(manual_chunk.chunk, b"manual");
  assert!(rpc::server::off_stream_chunk());

  // Atomic rollback on partial failure across mixed buffered + streaming routes.
  let mut rolled_back = Vec::new();
  let err = HttpRouter::new()
    .get("/ok", |_| Ok(HttpResponseEnvelope::text("ok")))
    .stream_get("/ok-stream", |_| Ok(HttpStreamBody::ok().eof(true)))
    .stream_post("/fail-stream", |_| Ok(HttpStreamBody::ok().eof(true)))
    .register_routes_with(
      |_kind, _method, path, _key| {
        if path == "/fail-stream" {
          return Err(String::from("stream limit exceeded"));
        }
        Ok(if path == "/ok" { 100 } else { 101 })
      },
      |id| {
        rolled_back.push(id);
        Ok(true)
      },
    )
    .unwrap_err();
  assert_eq!(err, "stream limit exceeded");
  assert_eq!(rolled_back, vec![101, 100]);

  // run_disposers clears remaining active streams and fires on_close.
  run_disposers();
  assert_eq!(*closed_events.lock().unwrap(), vec!["events-closed", "upload-closed", "upload-closed"]);
  assert!(dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CHUNK, &encode(&HttpStreamChunkRequest { stream_id: up2.stream_id, max_bytes: None }).unwrap()).is_err());
}

#[test]
fn http_stream_on_close_runs_once_across_all_exit_paths() {
  use cordis_package_sdk::services::server::{HttpStreamChunkRequest, HttpStreamChunkResponse, HttpStreamRouteCloseRequest, HttpStreamRouteCloseResponse, HttpStreamRouteResponse};
  use std::sync::atomic::{AtomicUsize, Ordering};
  run_disposers();

  let eof_closes = Arc::new(AtomicUsize::new(0));
  let immediate_eof_closes = Arc::new(AtomicUsize::new(0));
  let no_producer_closes = Arc::new(AtomicUsize::new(0));
  let producer_err_closes = Arc::new(AtomicUsize::new(0));
  let mw_override_closes = Arc::new(AtomicUsize::new(0));
  let mw_err_closes = Arc::new(AtomicUsize::new(0));
  let explicit_close_closes = Arc::new(AtomicUsize::new(0));
  let dispose_closes = Arc::new(AtomicUsize::new(0));

  let c_eof = Arc::clone(&eof_closes);
  let c_imm = Arc::clone(&immediate_eof_closes);
  let c_none = Arc::clone(&no_producer_closes);
  let c_perr = Arc::clone(&producer_err_closes);
  let c_mwo = Arc::clone(&mw_override_closes);
  let c_mwe = Arc::clone(&mw_err_closes);
  let c_exp = Arc::clone(&explicit_close_closes);
  let c_disp = Arc::clone(&dispose_closes);

  let mut keys = Vec::new();
  HttpRouter::new()
    .stream_get("/eof", move |_| {
      let c = Arc::clone(&c_eof);
      Ok(HttpStreamBody::ok().from_chunks(vec![b"a".to_vec(), b"b".to_vec()]).on_close(move || {
        c.fetch_add(1, Ordering::SeqCst);
      }))
    })
    .stream_get("/immediate-eof", move |_| {
      let c = Arc::clone(&c_imm);
      Ok(HttpStreamBody::ok().initial_chunk(b"done".to_vec()).eof(true).chunks(|_| Ok(HttpStreamChunkResponse { chunk: b"never".to_vec(), eof: true })).on_close(move || {
        c.fetch_add(1, Ordering::SeqCst);
      }))
    })
    .stream_get("/no-producer", move |_| {
      let c = Arc::clone(&c_none);
      Ok(HttpStreamBody::ok().initial_chunk(b"only".to_vec()).on_close(move || {
        c.fetch_add(1, Ordering::SeqCst);
      }))
    })
    .stream_get("/producer-err", move |_| {
      let c = Arc::clone(&c_perr);
      let mut step = 0u8;
      Ok(
        HttpStreamBody::ok()
          .chunks(move |_| {
            step += 1;
            if step == 1 { Ok(HttpStreamChunkResponse { chunk: b"ok".to_vec(), eof: false }) } else { Err(String::from("cursor failed")) }
          })
          .on_close(move || {
            c.fetch_add(1, Ordering::SeqCst);
          }),
      )
    })
    .stream_get("/mw-override", move |_| {
      let c = Arc::clone(&c_mwo);
      Ok(HttpStreamBody::ok().chunks(|_| Ok(HttpStreamChunkResponse { chunk: b"never".to_vec(), eof: false })).on_close(move || {
        c.fetch_add(1, Ordering::SeqCst);
      }))
    })
    .stream_get("/mw-err", move |_| {
      let c = Arc::clone(&c_mwe);
      Ok(HttpStreamBody::ok().chunks(|_| Ok(HttpStreamChunkResponse { chunk: b"never".to_vec(), eof: false })).on_close(move || {
        c.fetch_add(1, Ordering::SeqCst);
      }))
    })
    .stream_get("/explicit-close", move |_| {
      let c = Arc::clone(&c_exp);
      Ok(HttpStreamBody::ok().chunks(|_| Ok(HttpStreamChunkResponse { chunk: b"tick".to_vec(), eof: false })).on_close(move || {
        c.fetch_add(1, Ordering::SeqCst);
      }))
    })
    .stream_get("/dispose-close", move |_| {
      let c = Arc::clone(&c_disp);
      Ok(HttpStreamBody::ok().chunks(|_| Ok(HttpStreamChunkResponse { chunk: b"tick".to_vec(), eof: false })).on_close(move || {
        c.fetch_add(1, Ordering::SeqCst);
      }))
    })
    .wrap(|req, next| {
      let path = req.path.clone();
      let res = next(req)?;
      if path == "/mw-override" {
        return Ok(HttpResponseEnvelope::text("overridden").status(200));
      }
      if path == "/mw-err" {
        return Err(String::from("middleware failed"));
      }
      Ok(res)
    })
    .register_routes_with(
      |_kind, _method, _path, key| {
        keys.push(key.to_string());
        Ok(keys.len() as u64)
      },
      |_| Ok(true),
    )
    .expect("streaming routes should register");

  // 1. Normal EOF: does not fire until eof=true, fires once, clears active_streams.
  let eof_open: HttpStreamRouteResponse = decode(&dispatch_call(SERVICE_SERVER, &keys[0], &encode(&make_http_request("GET", "/eof")).unwrap()).unwrap()).unwrap();
  assert!(!eof_open.eof);
  assert_eq!(eof_closes.load(Ordering::SeqCst), 0);
  let ch1: HttpStreamChunkResponse =
    decode(&dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CHUNK, &encode(&HttpStreamChunkRequest { stream_id: eof_open.stream_id, max_bytes: None }).unwrap()).unwrap()).unwrap();
  assert!(!ch1.eof);
  assert_eq!(eof_closes.load(Ordering::SeqCst), 0);
  let ch2: HttpStreamChunkResponse =
    decode(&dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CHUNK, &encode(&HttpStreamChunkRequest { stream_id: eof_open.stream_id, max_bytes: None }).unwrap()).unwrap()).unwrap();
  assert!(ch2.eof);
  assert_eq!(eof_closes.load(Ordering::SeqCst), 1);
  let close_after_eof: HttpStreamRouteCloseResponse =
    decode(&dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CLOSE, &encode(&HttpStreamRouteCloseRequest { stream_id: eof_open.stream_id }).unwrap()).unwrap()).unwrap();
  assert!(!close_after_eof.closed);
  assert_eq!(eof_closes.load(Ordering::SeqCst), 1);

  // 2. Immediate EOF (`eof: true`) invokes on_close once and registers no active stream.
  let imm_open: HttpStreamRouteResponse = decode(&dispatch_call(SERVICE_SERVER, &keys[1], &encode(&make_http_request("GET", "/immediate-eof")).unwrap()).unwrap()).unwrap();
  assert!(imm_open.eof);
  assert_eq!(imm_open.initial_chunk, b"done");
  assert_eq!(immediate_eof_closes.load(Ordering::SeqCst), 1);
  assert!(dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CHUNK, &encode(&HttpStreamChunkRequest { stream_id: imm_open.stream_id, max_bytes: None }).unwrap()).is_err());

  // 3. `producer: None` invokes on_close once and registers no active stream.
  let none_open: HttpStreamRouteResponse = decode(&dispatch_call(SERVICE_SERVER, &keys[2], &encode(&make_http_request("GET", "/no-producer")).unwrap()).unwrap()).unwrap();
  assert!(none_open.eof);
  assert_eq!(none_open.initial_chunk, b"only");
  assert_eq!(no_producer_closes.load(Ordering::SeqCst), 1);
  assert!(dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CHUNK, &encode(&HttpStreamChunkRequest { stream_id: none_open.stream_id, max_bytes: None }).unwrap()).is_err());

  // 4. Producer returning Err invokes on_close once and clears active_streams.
  let perr_open: HttpStreamRouteResponse = decode(&dispatch_call(SERVICE_SERVER, &keys[3], &encode(&make_http_request("GET", "/producer-err")).unwrap()).unwrap()).unwrap();
  let ok_ch: HttpStreamChunkResponse =
    decode(&dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CHUNK, &encode(&HttpStreamChunkRequest { stream_id: perr_open.stream_id, max_bytes: None }).unwrap()).unwrap()).unwrap();
  assert_eq!(ok_ch.chunk, b"ok");
  assert_eq!(producer_err_closes.load(Ordering::SeqCst), 0);
  let err = dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CHUNK, &encode(&HttpStreamChunkRequest { stream_id: perr_open.stream_id, max_bytes: None }).unwrap()).unwrap_err();
  assert_eq!(err, "cursor failed");
  assert_eq!(producer_err_closes.load(Ordering::SeqCst), 1);
  assert!(dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CHUNK, &encode(&HttpStreamChunkRequest { stream_id: perr_open.stream_id, max_bytes: None }).unwrap()).is_err());

  // 5. Middleware body override drops stashed HttpStreamBody and invokes on_close once.
  let mwo_open: HttpStreamRouteResponse = decode(&dispatch_call(SERVICE_SERVER, &keys[4], &encode(&make_http_request("GET", "/mw-override")).unwrap()).unwrap()).unwrap();
  assert!(mwo_open.eof);
  assert_eq!(mwo_open.initial_chunk, b"overridden");
  assert_eq!(mw_override_closes.load(Ordering::SeqCst), 1);
  assert!(dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CHUNK, &encode(&HttpStreamChunkRequest { stream_id: mwo_open.stream_id, max_bytes: None }).unwrap()).is_err());

  // 6. Middleware returning Err drops stashed HttpStreamBody and invokes on_close once.
  let mw_err = dispatch_call(SERVICE_SERVER, &keys[5], &encode(&make_http_request("GET", "/mw-err")).unwrap()).unwrap_err();
  assert_eq!(mw_err, "middleware failed");
  assert_eq!(mw_err_closes.load(Ordering::SeqCst), 1);

  // 7. Explicit stream_close invokes on_close once and is idempotent.
  let exp_open: HttpStreamRouteResponse = decode(&dispatch_call(SERVICE_SERVER, &keys[6], &encode(&make_http_request("GET", "/explicit-close")).unwrap()).unwrap()).unwrap();
  assert_eq!(explicit_close_closes.load(Ordering::SeqCst), 0);
  let close1: HttpStreamRouteCloseResponse =
    decode(&dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CLOSE, &encode(&HttpStreamRouteCloseRequest { stream_id: exp_open.stream_id }).unwrap()).unwrap()).unwrap();
  assert!(close1.closed);
  assert_eq!(explicit_close_closes.load(Ordering::SeqCst), 1);
  let close2: HttpStreamRouteCloseResponse =
    decode(&dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CLOSE, &encode(&HttpStreamRouteCloseRequest { stream_id: exp_open.stream_id }).unwrap()).unwrap()).unwrap();
  assert!(!close2.closed);
  assert_eq!(explicit_close_closes.load(Ordering::SeqCst), 1);

  // 8. Early direct drop of HttpStreamBody invokes on_close once (and replacing on_close disarms prior callback).
  let direct_drop = Arc::new(AtomicUsize::new(0));
  let replaced_cb = Arc::new(AtomicUsize::new(0));
  {
    let d = Arc::clone(&direct_drop);
    let r = Arc::clone(&replaced_cb);
    let _body = HttpStreamBody::ok()
      .on_close(move || {
        r.fetch_add(1, Ordering::SeqCst);
      })
      .on_close(move || {
        d.fetch_add(1, Ordering::SeqCst);
      });
    assert_eq!(replaced_cb.load(Ordering::SeqCst), 0);
    assert_eq!(direct_drop.load(Ordering::SeqCst), 0);
  }
  assert_eq!(replaced_cb.load(Ordering::SeqCst), 0);
  assert_eq!(direct_drop.load(Ordering::SeqCst), 1);

  // 9. run_disposers drops remaining active streams and invokes on_close once.
  let disp_open: HttpStreamRouteResponse = decode(&dispatch_call(SERVICE_SERVER, &keys[7], &encode(&make_http_request("GET", "/dispose-close")).unwrap()).unwrap()).unwrap();
  assert_eq!(dispose_closes.load(Ordering::SeqCst), 0);
  run_disposers();
  assert_eq!(dispose_closes.load(Ordering::SeqCst), 1);
  assert!(dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CHUNK, &encode(&HttpStreamChunkRequest { stream_id: disp_open.stream_id, max_bytes: None }).unwrap()).is_err());
}

#[test]
fn http_stream_on_close_allows_reentrant_sdk_state_access_without_borrow_panic() {
  use cordis_package_sdk::services::server::{HttpStreamChunkRequest, HttpStreamChunkResponse, HttpStreamRouteCloseRequest, HttpStreamRouteCloseResponse, HttpStreamRouteResponse};
  run_disposers();

  let events: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));
  let e_eof = Arc::clone(&events);
  let e_err = Arc::clone(&events);
  let e_close = Arc::clone(&events);
  let e_disp = Arc::clone(&events);

  let mut keys = Vec::new();
  HttpRouter::new()
    .stream_get("/reentrant-eof", move |_| {
      let e = Arc::clone(&e_eof);
      Ok(HttpStreamBody::ok().from_chunks(vec![b"end".to_vec()]).on_close(move || {
        register_callback("reentrant", "eof", |x: u32| Ok(x + 1));
        let out: u32 = decode(&dispatch_call("reentrant", "eof", &encode(&1u32).unwrap()).unwrap()).unwrap();
        assert_eq!(out, 2);
        assert!(unregister_callback("reentrant", "eof"));
        e.lock().unwrap().push("eof");
      }))
    })
    .stream_get("/reentrant-err", move |_| {
      let e = Arc::clone(&e_err);
      Ok(HttpStreamBody::ok().chunks(|_| Err(String::from("boom"))).on_close(move || {
        on_dispose(|| {});
        register_callback("reentrant", "err", |x: u32| Ok(x + 1));
        assert!(unregister_callback("reentrant", "err"));
        e.lock().unwrap().push("err");
      }))
    })
    .stream_get("/reentrant-close", move |_| {
      let e = Arc::clone(&e_close);
      Ok(HttpStreamBody::ok().chunks(|_| Ok(HttpStreamChunkResponse { chunk: b"x".to_vec(), eof: false })).on_close(move || {
        register_callback("reentrant", "close", |x: u32| Ok(x + 1));
        assert!(unregister_callback("reentrant", "close"));
        e.lock().unwrap().push("close");
      }))
    })
    .stream_get("/reentrant-dispose", move |_| {
      let e = Arc::clone(&e_disp);
      Ok(HttpStreamBody::ok().chunks(|_| Ok(HttpStreamChunkResponse { chunk: b"x".to_vec(), eof: false })).on_close(move || {
        register_callback("reentrant", "dispose", |x: u32| Ok(x + 1));
        assert!(unregister_callback("reentrant", "dispose"));
        e.lock().unwrap().push("dispose");
      }))
    })
    .register_routes_with(
      |_kind, _method, _path, key| {
        keys.push(key.to_string());
        Ok(keys.len() as u64)
      },
      |_| Ok(true),
    )
    .expect("reentrant routes should register");

  let s_eof: HttpStreamRouteResponse = decode(&dispatch_call(SERVICE_SERVER, &keys[0], &encode(&make_http_request("GET", "/reentrant-eof")).unwrap()).unwrap()).unwrap();
  let _: HttpStreamChunkResponse =
    decode(&dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CHUNK, &encode(&HttpStreamChunkRequest { stream_id: s_eof.stream_id, max_bytes: None }).unwrap()).unwrap()).unwrap();

  let s_err: HttpStreamRouteResponse = decode(&dispatch_call(SERVICE_SERVER, &keys[1], &encode(&make_http_request("GET", "/reentrant-err")).unwrap()).unwrap()).unwrap();
  assert!(dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CHUNK, &encode(&HttpStreamChunkRequest { stream_id: s_err.stream_id, max_bytes: None }).unwrap()).is_err());

  let s_close: HttpStreamRouteResponse = decode(&dispatch_call(SERVICE_SERVER, &keys[2], &encode(&make_http_request("GET", "/reentrant-close")).unwrap()).unwrap()).unwrap();
  let close_resp: HttpStreamRouteCloseResponse =
    decode(&dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CLOSE, &encode(&HttpStreamRouteCloseRequest { stream_id: s_close.stream_id }).unwrap()).unwrap()).unwrap();
  assert!(close_resp.closed);

  let _s_disp: HttpStreamRouteResponse = decode(&dispatch_call(SERVICE_SERVER, &keys[3], &encode(&make_http_request("GET", "/reentrant-dispose")).unwrap()).unwrap()).unwrap();
  run_disposers();

  assert_eq!(*events.lock().unwrap(), vec!["eof", "err", "close", "dispose"]);
}

#[test]
fn http_router_unregister_route_drops_captured_closure_state() {
  run_disposers();

  let captured = Arc::new(String::from("heavy-route-state"));
  let weak = Arc::downgrade(&captured);
  let mut keys = Vec::new();
  let ids = HttpRouter::new()
    .get("/ephemeral", move |_| Ok(HttpResponseEnvelope::text(captured.as_str())))
    .register_routes_with(
      |_, _, _, key| {
        keys.push(key.to_string());
        Ok(42)
      },
      |_| Ok(true),
    )
    .expect("register ephemeral route");
  assert_eq!(ids, vec![42]);
  assert!(weak.upgrade().is_some(), "closure should still hold captured Arc while registered");
  assert_eq!(dispatch_http(&keys[0], &make_http_request("GET", "/ephemeral")).unwrap().body, b"heavy-route-state");

  // Returning false from host unregister leaves the local closure intact.
  assert!(!HttpRouter::unregister_route_with(42, |_| Ok(false)).unwrap());
  assert!(weak.upgrade().is_some());

  // Returning true from host unregister drops the local route closure immediately.
  assert!(HttpRouter::unregister_route_with(42, |id| Ok(id == 42)).unwrap());
  assert!(weak.upgrade().is_none(), "unregistering route must drop captured closure state");
  assert!(dispatch_http(&keys[0], &make_http_request("GET", "/ephemeral")).is_err());

  // Calling unregister_route on native without a host returns UNSUPPORTED_HOST_MSG.
  assert_eq!(HttpRouter::unregister_route(42).unwrap_err(), UNSUPPORTED_HOST_MSG);

  run_disposers();
}

#[test]
fn http_streaming_request_envelope_incoming_request_and_inbound_duplex_router() {
  use cordis_package_sdk::services::server::{HttpStreamRouteResponse, HttpStreamingRequestEnvelope};
  use cordis_package_sdk::{HttpRouteKind, IncomingRequest};

  run_disposers();

  // 1. HttpStreamingRequestEnvelope round-trip and header validation.
  let mut params = BTreeMap::new();
  params.insert("id".into(), "42".into());
  let env = HttpStreamingRequestEnvelope {
    method: "POST".into(),
    url: "/upload/42?mode=fast".into(),
    path: "/upload/42".into(),
    headers: vec![("Content-Type".into(), "application/octet-stream".into()), ("X-Auth".into(), "token".into())],
    query: vec![("mode".into(), "fast".into())],
    params,
    body_stream_id: 77,
  };
  let encoded = encode(&env).expect("encode HttpStreamingRequestEnvelope");
  let decoded: HttpStreamingRequestEnvelope = decode(&encoded).expect("decode HttpStreamingRequestEnvelope");
  assert_eq!(decoded, env);
  assert_eq!(decoded.header("content-type"), Some("application/octet-stream"));
  assert_eq!(decoded.query_param("mode"), Some("fast"));
  assert_eq!(decoded.param("id"), Some("42"));

  let bad_env = HttpStreamingRequestEnvelope {
    method: "POST".into(),
    url: "/bad".into(),
    path: "/bad".into(),
    headers: vec![("X-Bad\r\n".into(), "v".into())],
    query: Vec::new(),
    params: BTreeMap::new(),
    body_stream_id: 1,
  };
  assert!(bad_env.validate_headers().is_err());

  // 2. IncomingRequest accessors and body()/into_body() handles.
  let mut incoming = IncomingRequest::from_envelope(env.clone());
  assert_eq!(incoming.method(), "POST");
  assert_eq!(incoming.url(), "/upload/42?mode=fast");
  assert_eq!(incoming.path(), "/upload/42");
  assert_eq!(incoming.header("x-auth"), Some("token"));
  assert_eq!(incoming.query_param("mode"), Some("fast"));
  assert_eq!(incoming.param("id"), Some("42"));
  assert_eq!(incoming.body().stream_id(), 77);
  let mut body_handle = incoming.into_body();
  assert_eq!(body_handle.stream_id(), 77);
  // On native without a host, read_chunk returns UNSUPPORTED_HOST_MSG cleanly.
  assert_eq!(body_handle.read_chunk(Some(1024)).unwrap_err(), UNSUPPORTED_HOST_MSG);
  drop(body_handle);

  // 3. HttpRouter::inbound_stream_route and duplex_stream_route registration, dispatch, and unregister cleanup.
  let captured_in = Arc::new(String::from("inbound-state"));
  let weak_in = Arc::downgrade(&captured_in);
  let captured_dup = Arc::new(String::from("duplex-state"));
  let weak_dup = Arc::downgrade(&captured_dup);

  let mut registered = Vec::new();
  let ids = HttpRouter::new()
    .inbound_stream_route("POST", "/in", move |mut req| {
      let sid = req.body().stream_id();
      Ok(HttpResponseEnvelope::text(format!("{}:{}:{sid}", captured_in.as_str(), req.path())))
    })
    .duplex_stream_route("POST", "/dup", move |mut req| {
      let sid = req.body().stream_id();
      Ok(HttpStreamBody::ok().initial_chunk(format!("{}:{sid}", captured_dup.as_str()).into_bytes()).eof(true))
    })
    .register_routes_with(
      |kind, method, path, key| {
        registered.push((kind, method.to_string(), path.to_string(), key.to_string()));
        Ok(registered.len() as u64)
      },
      |_| Ok(true),
    )
    .expect("inbound and duplex routes should register");

  assert_eq!(ids, vec![1, 2]);
  assert_eq!(registered[0].0, HttpRouteKind::InboundStreaming);
  assert_eq!(registered[0].1, "POST");
  assert_eq!(registered[0].2, "/in");
  assert_eq!(registered[1].0, HttpRouteKind::DuplexStreaming);
  assert_eq!(registered[1].1, "POST");
  assert_eq!(registered[1].2, "/dup");

  // Dispatch inbound streaming route.
  let in_resp_bytes = dispatch_call(SERVICE_SERVER, &registered[0].3, &encode(&env).unwrap()).unwrap();
  let in_resp: HttpResponseEnvelope = decode(&in_resp_bytes).unwrap();
  assert_eq!(in_resp.status, 200);
  assert_eq!(in_resp.body, b"inbound-state:/upload/42:77");

  // Dispatch duplex streaming route.
  let dup_resp_bytes = dispatch_call(SERVICE_SERVER, &registered[1].3, &encode(&env).unwrap()).unwrap();
  let dup_resp: HttpStreamRouteResponse = decode(&dup_resp_bytes).unwrap();
  assert_eq!(dup_resp.status, 200);
  assert!(dup_resp.eof);
  assert_eq!(dup_resp.initial_chunk, b"duplex-state:77");

  // Unregister drops captured closure state immediately.
  assert!(weak_in.upgrade().is_some());
  assert!(weak_dup.upgrade().is_some());
  assert!(HttpRouter::unregister_route_with(1, |id| Ok(id == 1)).unwrap());
  assert!(weak_in.upgrade().is_none());
  assert!(dispatch_call(SERVICE_SERVER, &registered[0].3, &encode(&env).unwrap()).is_err());

  assert!(HttpRouter::unregister_route_with(2, |id| Ok(id == 2)).unwrap());
  assert!(weak_dup.upgrade().is_none());
  assert!(dispatch_call(SERVICE_SERVER, &registered[1].3, &encode(&env).unwrap()).is_err());

  run_disposers();
}

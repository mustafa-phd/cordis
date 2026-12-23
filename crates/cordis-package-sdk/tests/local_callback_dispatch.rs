#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use cordis_package_sdk::prelude::*;
use cordis_package_sdk::runtime::{self, dispatch_call};
use cordis_package_sdk::services::server::{HttpStreamChunkRequest, HttpStreamChunkResponse, HttpStreamRouteCloseRequest, HttpStreamRouteCloseResponse, HttpStreamRouteResponse};
use cordis_package_sdk::services::ssr::HeadElement;

struct ResetGuard;

impl ResetGuard {
  fn new() -> Self {
    runtime::run_disposers();
    Self
  }
}

impl Drop for ResetGuard {
  fn drop(&mut self) {
    runtime::run_disposers();
  }
}

#[test]
fn local_callback_registers_without_host_provide_and_dispatches_via_default_plugin_on_call() {
  let _guard = ResetGuard::new();

  // `provide` always invokes `host::provide` (which fails on non-wasm32 and is blocked for
  // reserved names like "server"/"ssr" on the host).
  assert!(provide(SERVICE_SERVER, |_method, _payload| Ok(Vec::new())).is_err());
  assert!(provide(SERVICE_SSR, |_method, _payload| Ok(Vec::new())).is_err());

  struct DefaultCallPlugin;
  impl CordisPlugin for DefaultCallPlugin {
    type Config = ();
    fn apply(_config: Self::Config) -> Result<(), String> {
      Ok(())
    }
  }

  register_callback(SERVICE_SERVER, "health", |payload| {
    let mut out = b"ok:".to_vec();
    out.extend_from_slice(payload);
    Ok(out)
  });

  let reply = DefaultCallPlugin::on_call(SERVICE_SERVER, "health", b"ping").expect("default on_call should dispatch local callback");
  assert_eq!(reply, b"ok:ping");

  // Missing method on the same service returns a clear error mentioning both service and method.
  let missing_method = DefaultCallPlugin::on_call(SERVICE_SERVER, "missing_route", b"").unwrap_err();
  assert!(missing_method.contains(SERVICE_SERVER), "error should mention service: {missing_method}");
  assert!(missing_method.contains("missing_route"), "error should mention method: {missing_method}");

  // Missing service returns a clear error mentioning both service and method.
  let missing_service = dispatch_call("unknown_svc", "op", b"").unwrap_err();
  assert!(missing_service.contains("unknown_svc"), "error should mention service: {missing_service}");
  assert!(missing_service.contains("op"), "error should mention method: {missing_service}");

  // `CordisPlugin::dispose` delegates to `run_disposers`, clearing local callbacks.
  DefaultCallPlugin::dispose();
  assert!(DefaultCallPlugin::on_call(SERVICE_SERVER, "health", b"ping").is_err());
}

#[test]
fn o1_callback_table_routes_many_service_method_pairs_replacement_and_reentrancy() {
  let _guard = ResetGuard::new();

  for i in 0..256u32 {
    let svc = if i % 2 == 0 { SERVICE_SERVER } else { SERVICE_SSR };
    let method = format!("route_{i}");
    register_typed_callback::<u32, u32, _>(svc, &method, move |x| Ok(x + i));
  }

  for i in [0u32, 1, 7, 128, 255] {
    let svc = if i % 2 == 0 { SERVICE_SERVER } else { SERVICE_SSR };
    let method = format!("route_{i}");
    let raw = dispatch_call(svc, &method, &encode(&10u32).unwrap()).expect("dispatch should succeed");
    assert_eq!(decode::<u32>(&raw).unwrap(), 10 + i);
  }

  // Replacing an existing `(service, method)` callback overwrites the previous handler.
  register_typed_callback::<u32, u32, _>(SERVICE_SERVER, "route_0", |x| Ok(x * 100));
  let replaced = dispatch_call(SERVICE_SERVER, "route_0", &encode(&4u32).unwrap()).unwrap();
  assert_eq!(decode::<u32>(&replaced).unwrap(), 400);

  // Re-entrant `dispatch_call` from inside a callback does not panic on RefCell borrow.
  register_typed_callback::<u32, u32, _>(SERVICE_SERVER, "outer", |x| {
    let inner_bytes = dispatch_call(SERVICE_SSR, "route_1", &encode(&x).map_err(|e| e.to_string())?)?;
    let inner_val: u32 = decode(&inner_bytes).map_err(|e| e.to_string())?;
    Ok(inner_val * 2)
  });
  let nested = dispatch_call(SERVICE_SERVER, "outer", &encode(&5u32).unwrap()).unwrap();
  assert_eq!(decode::<u32>(&nested).unwrap(), (5 + 1) * 2);
}

#[test]
fn rpc_server_buffered_route_typed_postcard_roundtrip_errors_and_unregister() {
  let _guard = ResetGuard::new();

  rpc::server::on_route("route:echo", |req| {
    let id = req.params.get("id").cloned().unwrap_or_default();
    if id == "fail" {
      return Err(String::from("simulated handler failure"));
    }
    let body = format!("{}:{}:{}", req.method, id, String::from_utf8_lossy(&req.body));
    Ok(HttpResponseEnvelope::text(body))
  });

  let req = HttpRequestEnvelope {
    method: String::from("POST"),
    url: String::from("/items/42?verbose=1"),
    path: String::from("/items/42"),
    query: vec![(String::from("verbose"), String::from("1"))],
    headers: vec![(String::from("x-test"), String::from("1"))],
    params: BTreeMap::from([(String::from("id"), String::from("42"))]),
    body: b"hello".to_vec(),
  };

  let raw_resp = dispatch_call(SERVICE_SERVER, "route:echo", &encode(&req).unwrap()).expect("buffered route callback");
  let resp: HttpResponseEnvelope = decode(&raw_resp).expect("decode HttpResponseEnvelope");
  assert_eq!(resp.status, 200);
  assert_eq!(resp.body, b"POST:42:hello");

  // Handler error propagates cleanly.
  let mut err_req = req.clone();
  err_req.params.insert(String::from("id"), String::from("fail"));
  let err = dispatch_call(SERVICE_SERVER, "route:echo", &encode(&err_req).unwrap()).unwrap_err();
  assert_eq!(err, "simulated handler failure");

  // Trailing bytes in postcard payload are rejected.
  let mut bad_payload = encode(&req).unwrap();
  bad_payload.push(0xFF);
  assert!(dispatch_call(SERVICE_SERVER, "route:echo", &bad_payload).is_err());

  // Unregister removes the callback and returns false on subsequent removal.
  assert!(rpc::server::off_route("route:echo"));
  assert!(!rpc::server::off_route("route:echo"));
  assert!(dispatch_call(SERVICE_SERVER, "route:echo", &encode(&req).unwrap()).is_err());
}

#[test]
fn rpc_server_streaming_route_chunk_pull_and_close_flow() {
  let _guard = ResetGuard::new();

  let streams: Arc<Mutex<BTreeMap<u64, Vec<Vec<u8>>>>> = Arc::new(Mutex::new(BTreeMap::new()));
  let closed_ids: Arc<Mutex<Vec<u64>>> = Arc::new(Mutex::new(Vec::new()));

  let open_streams = Arc::clone(&streams);
  rpc::server::on_streaming_route("route:stream", move |req| {
    let stream_id = 77u64;
    open_streams.lock().unwrap().insert(stream_id, vec![b"chunk-2".to_vec(), b"chunk-1".to_vec()]);
    Ok(HttpStreamRouteResponse {
      status: 200,
      status_text: String::new(),
      headers: vec![(String::from("content-type"), String::from("text/plain"))],
      stream_id,
      initial_chunk: format!("init:{}", req.path).into_bytes(),
      eof: false,
    })
  });

  let pull_streams = Arc::clone(&streams);
  rpc::server::on_stream_chunk(move |req| {
    let mut guard = pull_streams.lock().unwrap();
    let Some(queue) = guard.get_mut(&req.stream_id) else {
      return Err(format!("unknown stream {}", req.stream_id));
    };
    let chunk = queue.pop().unwrap_or_default();
    let eof = queue.is_empty();
    Ok(HttpStreamChunkResponse { chunk, eof })
  });

  let close_streams = Arc::clone(&streams);
  let close_log = Arc::clone(&closed_ids);
  rpc::server::on_stream_close(move |req| {
    let removed = close_streams.lock().unwrap().remove(&req.stream_id).is_some();
    close_log.lock().unwrap().push(req.stream_id);
    Ok(HttpStreamRouteCloseResponse { closed: removed })
  });

  let req =
    HttpRequestEnvelope { method: String::from("GET"), url: String::from("/events"), path: String::from("/events"), query: Vec::new(), headers: Vec::new(), params: BTreeMap::new(), body: Vec::new() };

  let open_bytes = dispatch_call(SERVICE_SERVER, "route:stream", &encode(&req).unwrap()).expect("streaming open");
  let open: HttpStreamRouteResponse = decode(&open_bytes).unwrap();
  assert_eq!(open.status, 200);
  assert_eq!(open.stream_id, 77);
  assert_eq!(open.initial_chunk, b"init:/events");
  assert!(!open.eof);

  let pull1_bytes = dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CHUNK, &encode(&HttpStreamChunkRequest { stream_id: 77, max_bytes: Some(1024) }).unwrap()).expect("chunk 1");
  let pull1: HttpStreamChunkResponse = decode(&pull1_bytes).unwrap();
  assert_eq!(pull1.chunk, b"chunk-1");
  assert!(!pull1.eof);

  let pull2_bytes = dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CHUNK, &encode(&HttpStreamChunkRequest { stream_id: 77, max_bytes: Some(1024) }).unwrap()).expect("chunk 2");
  let pull2: HttpStreamChunkResponse = decode(&pull2_bytes).unwrap();
  assert_eq!(pull2.chunk, b"chunk-2");
  assert!(pull2.eof);

  let close_bytes = dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CLOSE, &encode(&HttpStreamRouteCloseRequest { stream_id: 77 }).unwrap()).expect("stream close");
  let close_resp: HttpStreamRouteCloseResponse = decode(&close_bytes).unwrap();
  assert!(close_resp.closed);
  assert_eq!(*closed_ids.lock().unwrap(), vec![77]);

  // Individual unregister removes only the targeted callbacks.
  assert!(rpc::server::off_stream_chunk());
  assert!(!rpc::server::off_stream_chunk());
  assert!(dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CHUNK, &encode(&HttpStreamChunkRequest { stream_id: 77, max_bytes: None }).unwrap()).is_err());

  // `stream_close` still works until unregistered.
  let close2_bytes = dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CLOSE, &encode(&HttpStreamRouteCloseRequest { stream_id: 77 }).unwrap()).expect("stream close still bound");
  let close2: HttpStreamRouteCloseResponse = decode(&close2_bytes).unwrap();
  assert!(!close2.closed);

  assert!(rpc::server::off_stream_close());
  assert!(rpc::server::off_route("route:stream"));
}

#[test]
fn rpc_ssr_head_hook_and_dynamic_slot_provider_wire_compatibility_and_cleanup() {
  let _guard = ResetGuard::new();

  rpc::ssr::on_head_hook("head:seo", |path, title| {
    Ok(vec![
      HeadElement::Meta { name: String::from("description"), content: format!("{title} @ {path}") },
      HeadElement::Link { rel: String::from("canonical"), href: format!("https://example.test{path}") },
    ])
  });

  #[derive(Debug, Serialize, Deserialize)]
  struct BannerProps {
    user: String,
    unread: u32,
  }

  rpc::ssr::on_slot_provider("slot:banner", |slot_name, props| {
    let parsed: BannerProps = decode(&props).map_err(|e| e.to_string())?;
    Ok(format!("[{slot_name}] hello {} ({})", parsed.user, parsed.unread))
  });

  // Matches host `SsrBridge::collect_head_elements` wire format: `(&str, &str)` -> `Vec<HeadElement>`.
  let head_payload = encode(&("/docs", "Cordis Docs")).unwrap();
  let head_reply = dispatch_call(SERVICE_SSR, "head:seo", &head_payload).expect("head hook dispatch");
  let elements: Vec<HeadElement> = decode(&head_reply).expect("decode Vec<HeadElement>");
  assert_eq!(
    elements,
    vec![
      HeadElement::Meta { name: String::from("description"), content: String::from("Cordis Docs @ /docs") },
      HeadElement::Link { rel: String::from("canonical"), href: String::from("https://example.test/docs") },
    ]
  );

  // Matches host `SsrBridge::render_slot_raw` wire format: `(&str, &[u8])` -> `String`.
  let props_bytes = encode(&BannerProps { user: String::from("alice"), unread: 3 }).unwrap();
  let slot_payload = encode(&("header-banner", props_bytes.as_slice())).unwrap();
  let slot_reply = dispatch_call(SERVICE_SSR, "slot:banner", &slot_payload).expect("slot provider dispatch");
  let rendered: String = decode(&slot_reply).expect("decode String");
  assert_eq!(rendered, "[header-banner] hello alice (3)");

  // Unregistering head hook leaves slot provider active.
  assert!(rpc::ssr::off_head_hook("head:seo"));
  assert!(!rpc::ssr::off_head_hook("head:seo"));
  assert!(dispatch_call(SERVICE_SSR, "head:seo", &head_payload).is_err());
  assert!(dispatch_call(SERVICE_SSR, "slot:banner", &slot_payload).is_ok());

  assert!(rpc::ssr::off_slot_provider("slot:banner"));
  assert!(!rpc::ssr::off_slot_provider("slot:banner"));
  assert!(dispatch_call(SERVICE_SSR, "slot:banner", &slot_payload).is_err());
}

#[test]
fn failed_host_registration_does_not_leak_local_callbacks() {
  let _guard = ResetGuard::new();

  // On non-wasm32 targets `host::call` fails; combined registration helpers must not leave a
  // dangling local callback behind when the host rejects registration.
  assert!(rpc::server::register_route_handler("GET", "/a", "ev:a", |_| Ok(HttpResponseEnvelope::text("a"))).is_err());
  assert!(!rpc::server::off_route("ev:a"));

  assert!(
    rpc::server::register_streaming_route_handler("GET", "/b", "ev:b", |_| {
      Ok(HttpStreamRouteResponse { status: 200, status_text: String::new(), headers: Vec::new(), stream_id: 1, initial_chunk: Vec::new(), eof: true })
    })
    .is_err()
  );
  assert!(!rpc::server::off_route("ev:b"));

  assert!(rpc::ssr::register_head_hook_handler("ev:head", 0, |_, _| Ok(Vec::new())).is_err());
  assert!(!rpc::ssr::off_head_hook("ev:head"));

  assert!(rpc::ssr::register_slot_provider_handler("main", "ev:slot", 0, |_, _| Ok(String::new())).is_err());
  assert!(!rpc::ssr::off_slot_provider("ev:slot"));
}

#[test]
fn run_disposers_clears_all_local_callbacks_and_runs_disposers_lifo() {
  let _guard = ResetGuard::new();

  let order = Arc::new(Mutex::new(Vec::new()));
  let o1 = Arc::clone(&order);
  on_dispose(move || o1.lock().unwrap().push(1));
  let o2 = Arc::clone(&order);
  on_dispose(move || o2.lock().unwrap().push(2));

  register_callback(SERVICE_SERVER, "cb1", |_| Ok(vec![1]));
  register_callback(SERVICE_SSR, "cb2", |_| Ok(vec![2]));
  assert_eq!(dispatch_call(SERVICE_SERVER, "cb1", b"").unwrap(), vec![1]);
  assert_eq!(dispatch_call(SERVICE_SSR, "cb2", b"").unwrap(), vec![2]);

  runtime::run_disposers();

  assert_eq!(*order.lock().unwrap(), vec![2, 1]);
  assert!(!unregister_callback(SERVICE_SERVER, "cb1"));
  assert!(!unregister_callback(SERVICE_SSR, "cb2"));
  assert!(dispatch_call(SERVICE_SERVER, "cb1", b"").is_err());
  assert!(dispatch_call(SERVICE_SSR, "cb2", b"").is_err());
}

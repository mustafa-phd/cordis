#![forbid(unsafe_code)]
#![cfg(all(feature = "runtime", feature = "std"))]

#[path = "../../../tests/common_bench.rs"]
mod common_bench;

use std::collections::BTreeMap;
use std::hint::black_box;

use cordis_package_sdk::__apply_trait_plugin;
use cordis_package_sdk::prelude::*;
use cordis_package_sdk::runtime::{dispatch_call, dispatch_event, run_disposers};
use cordis_package_sdk::wasi_http::{Method, Request, Response, Router};

fn bench(name: &str, iters: u32, f: impl FnMut()) -> f64 {
  common_bench::bench_pipe_compact(name, 9, 16, 36, iters as usize, f)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BenchReq {
  id: u64,
  tag: String,
  flags: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BenchRes {
  ok: bool,
  score: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BenchConfig {
  greeting: String,
  port: u16,
  tags: Vec<String>,
  metadata: BTreeMap<String, String>,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct DefaultBenchConfig {
  #[serde(default)]
  retries: u32,
  #[serde(default)]
  label: String,
}

struct RawCfgPlugin;
impl CordisPlugin for RawCfgPlugin {
  type Config = BenchConfig;
  const CONFIG_ENCODING: ConfigEncoding = ConfigEncoding::Raw;
  fn apply(cfg: Self::Config) -> Result<(), String> {
    let _ = black_box(cfg);
    Ok(())
  }
}

struct WireCfgPlugin;
impl CordisPlugin for WireCfgPlugin {
  type Config = BenchConfig;
  fn apply(cfg: Self::Config) -> Result<(), String> {
    let _ = black_box(cfg);
    Ok(())
  }
}

struct DefaultCfgPlugin;
impl CordisPlugin for DefaultCfgPlugin {
  type Config = DefaultBenchConfig;
  fn apply(cfg: Self::Config) -> Result<(), String> {
    let _ = black_box(cfg);
    Ok(())
  }
}

fn sample_http_req() -> HttpRequestEnvelope {
  HttpRequestEnvelope {
    method: String::from("POST"),
    url: String::from("/api/v1/items/42?page=2&limit=50"),
    path: String::from("/api/v1/items/42"),
    query: vec![(String::from("page"), String::from("2")), (String::from("limit"), String::from("50"))],
    headers: vec![(String::from("content-type"), String::from("application/json")), (String::from("x-request-id"), String::from("req-123456"))],
    params: BTreeMap::from([(String::from("id"), String::from("42"))]),
    body: b"{\"name\":\"widget\",\"qty\":3}".to_vec(),
  }
}

#[test]
#[ignore = "performance benchmark harness; run with --release -- --ignored --nocapture"]
fn cordis_package_sdk_perf_suite() {
  // 1. dispatch_call local hit (16 callbacks)
  run_disposers();
  for i in 0..16u32 {
    register_callback_raw(SERVICE_SERVER, &format!("route_{i:02}"), |p| Ok(p.to_vec()));
  }
  bench("dispatch_call_local_hit_small", 200_000, || {
    let out = dispatch_call(black_box(SERVICE_SERVER), black_box("route_08"), black_box(b"ok")).unwrap();
    black_box(out);
  });

  // 2. dispatch_call local hit (256 callbacks across 2 services)
  run_disposers();
  for i in 0..256u32 {
    let svc = if i % 2 == 0 { SERVICE_SERVER } else { SERVICE_SSR };
    register_callback_raw(svc, &format!("route_{i:03}"), |p| Ok(p.to_vec()));
  }
  bench("dispatch_call_local_hit_256", 200_000, || {
    let out = dispatch_call(black_box(SERVICE_SERVER), black_box("route_128"), black_box(b"ok")).unwrap();
    black_box(out);
  });

  // 3. dispatch_call typed RPC (decode + encode)
  run_disposers();
  for i in 0..64u32 {
    register_callback::<BenchReq, BenchRes, _>(SERVICE_SERVER, &format!("op_{i:02}"), move |req| Ok(BenchRes { ok: req.flags > 0, score: req.id + u64::from(i) }));
  }
  let typed_req = encode(&BenchReq { id: 99, tag: String::from("alpha"), flags: 7 }).unwrap();
  bench("dispatch_call_typed_rpc", 100_000, || {
    let out = dispatch_call(black_box(SERVICE_SERVER), black_box("op_32"), black_box(&typed_req)).unwrap();
    black_box(out);
  });

  // 4. dispatch_call miss
  bench("dispatch_call_miss", 200_000, || {
    let err = dispatch_call(black_box(SERVICE_SERVER), black_box("does_not_exist"), black_box(b""));
    let _ = black_box(err);
  });

  // 5. dispatch_event (miss — native host::subscribe is stubbed, so test event miss)
  // Note: on_raw requires wasm32 host::subscribe, so we benchmark dispatch_event miss path.
  bench("dispatch_event_miss", 200_000, || {
    let res = dispatch_event(black_box("metrics.tick"), black_box(b"1234"));
    let _ = black_box(res);
  });

  // 6. ServiceRouter dispatch raw (64 methods)
  let mut raw_router = ServiceRouter::new();
  for i in 0..64u32 {
    raw_router = raw_router.method_raw(format!("method_{i:02}"), |p| Ok(p.to_vec()));
  }
  bench("service_router_dispatch_raw", 200_000, || {
    let out = raw_router.dispatch(black_box("method_37"), black_box(b"ping")).unwrap();
    black_box(out);
  });

  // 7. ServiceRouter dispatch typed (64 methods)
  let mut typed_router = ServiceRouter::new();
  for i in 0..64u32 {
    typed_router = typed_router.method(format!("method_{i:02}"), move |req: BenchReq| Ok(BenchRes { ok: req.flags > 0, score: req.id + u64::from(i) }));
  }
  bench("service_router_dispatch_typed", 100_000, || {
    let out = typed_router.dispatch(black_box("method_37"), black_box(&typed_req)).unwrap();
    black_box(out);
  });

  // 8. rpc::server::on_route round-trip (HttpRequestEnvelope -> HttpResponseEnvelope)
  run_disposers();
  rpc::server::on_route("api:items:create", |req| Ok(HttpResponseEnvelope::ok(req.body)));
  let http_req_bytes = encode(&sample_http_req()).unwrap();
  bench("rpc_http_route_roundtrip", 50_000, || {
    let out = dispatch_call(black_box(SERVICE_SERVER), black_box("api:items:create"), black_box(&http_req_bytes)).unwrap();
    black_box(out);
  });

  // 9. rpc::kv::set request framing (with_encoded + BorrowedBytes)
  let store = KvStore::open("sessions");
  let kv_val = b"{\"user\":\"alice\",\"role\":\"admin\",\"exp\":1700000000}";
  bench("rpc_encode_kv_set", 100_000, || {
    let res = store.set(black_box("session:12345"), black_box(kv_val));
    let _ = black_box(res);
  });

  // 10. rpc::logger::Logger::info_with request framing (FieldsSeq + with_encoded)
  let logger = Logger::new("auth::oauth").with_field("service", "gateway").with_field("region", "us-west-2");
  bench("rpc_encode_logger_with_fields", 100_000, || {
    let res = logger.info_with(black_box("token validated"), [("req_id", "abc-123"), ("latency_ms", "4")]);
    let _ = black_box(res);
  });

  // 11. __apply_trait_plugin canonical postcard config
  let cfg = BenchConfig {
    greeting: String::from("hello cordis"),
    port: 8080,
    tags: vec![String::from("edge"), String::from("wasm"), String::from("rpc")],
    metadata: BTreeMap::from([(String::from("env"), String::from("prod")), (String::from("region"), String::from("us-east-1"))]),
  };
  let raw_cfg_bytes = encode(&cfg).unwrap();
  bench("apply_trait_plugin_raw", 50_000, || {
    __apply_trait_plugin::<RawCfgPlugin>(black_box(&raw_cfg_bytes)).unwrap();
  });

  // 12. __apply_trait_plugin WireConfigValue config
  let wire_cfg = WireConfigValue::Object(vec![
    (String::from("greeting"), WireConfigValue::String(String::from("hello cordis"))),
    (String::from("port"), WireConfigValue::Int(8080)),
    (String::from("tags"), WireConfigValue::Array(vec![WireConfigValue::String(String::from("edge")), WireConfigValue::String(String::from("wasm")), WireConfigValue::String(String::from("rpc"))])),
    (
      String::from("metadata"),
      WireConfigValue::Object(vec![(String::from("env"), WireConfigValue::String(String::from("prod"))), (String::from("region"), WireConfigValue::String(String::from("us-east-1")))]),
    ),
  ]);
  let wire_cfg_bytes = encode(&wire_cfg).unwrap();
  bench("apply_trait_plugin_wire_config", 25_000, || {
    __apply_trait_plugin::<WireCfgPlugin>(black_box(&wire_cfg_bytes)).unwrap();
  });

  // 13. __apply_trait_plugin empty config for defaulted struct
  bench("apply_trait_plugin_empty", 100_000, || {
    __apply_trait_plugin::<DefaultCfgPlugin>(black_box(&[])).unwrap();
  });

  // 14. wasi_http::Method::parse
  let methods = ["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD", "CONNECT", "TRACE", "post"];
  bench("wasi_http_method_parse", 100_000, || {
    for &m in &methods {
      let _ = black_box(Method::parse(black_box(m)));
    }
  });

  // 15. wasi_http::Request::query_param
  let wasi_req = Request::get("/api/v1/search?sort=desc&filter=active&page=3&limit=25&cursor=tok_9981");
  bench("wasi_http_query_param", 200_000, || {
    let v = wasi_req.query_param(black_box("cursor")).expect("query_param");
    black_box(v);
  });

  // 16. wasi_http::Router dispatch
  let mut http_router = Router::new();
  http_router
    .get("/api/v1/users/:id/posts/{post_id}", |_req, params| Response::text(format!("{}:{}", params.get("id").unwrap_or(""), params.get("post_id").unwrap_or(""))))
    .get("/static/*path", |_req, params| Response::text(params.get("path").unwrap_or("")));
  bench("wasi_http_router_dispatch", 100_000, || {
    let req = Request::get("/api/v1/users/42/posts/99?expand=true");
    let resp = http_router.handle(black_box(req));
    black_box(resp);
  });
  bench("wasi_http_router_wildcard_dispatch", 100_000, || {
    let req = Request::get("/static/assets/js/app.min.js?v=2");
    let resp = http_router.handle(black_box(req));
    black_box(resp);
  });

  // 17. wasi_http::Router static route dispatch (4 vs 256 sibling routes)
  let mut static_router_4 = Router::new();
  for i in 0..4usize {
    static_router_4.get(&format!("/api/v1/resource_{i:03}"), |_, _| Response::no_content());
  }
  let static_paths_4: Vec<String> = (0..4usize).map(|i| format!("/api/v1/resource_{i:03}")).collect();
  let mut idx4 = 0usize;
  bench("wasi_http_router_static_4", 200_000, || {
    let req = Request::get(black_box(static_paths_4[idx4 & 3].as_str()));
    idx4 = idx4.wrapping_add(1);
    black_box(static_router_4.handle(black_box(req)));
  });

  let mut static_router_256 = Router::new();
  for i in 0..256usize {
    static_router_256.get(&format!("/api/v1/resource_{i:03}"), |_, _| Response::no_content());
  }
  let static_paths_256: Vec<String> = (0..256usize).map(|i| format!("/api/v1/resource_{i:03}")).collect();
  let mut idx256 = 0usize;
  bench("wasi_http_router_static_256", 200_000, || {
    let req = Request::get(black_box(static_paths_256[idx256 & 255].as_str()));
    idx256 = idx256.wrapping_add(1);
    black_box(static_router_256.handle(black_box(req)));
  });

  run_disposers();
}

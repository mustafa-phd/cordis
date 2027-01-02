#![forbid(unsafe_code)]
#![cfg(all(not(target_arch = "wasm32"), feature = "acl", feature = "compression", feature = "cors", feature = "forwarded", feature = "rate-limit",))]

#[path = "../../../tests/common_bench.rs"]
mod common_bench;
#[cfg(feature = "static-files")]
#[path = "../../../tests/common_temp_dir.rs"]
mod common_temp_dir;

use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Instant;

use common_bench::bench;
use cordis_core::Context;
use cordis_server::acl::{AclConfig, AllowedHosts};
use cordis_server::compression::select_compression;
use cordis_server::cookie::{CookieKey, CookieKeyRing, CookieOptions, SameSite, format_set_cookie, sign_cookie_value, verify_cookie_value};
use cordis_server::cors::{CorsConfig, OriginPolicy};
use cordis_server::forwarded::{TrustProxyConfig, parse_ip};
use cordis_server::http::accept::negotiate_media_type;
use cordis_server::rate_limit::{RateLimitConfig, RateLimitStore};
use cordis_server::sse::SseEvent;
use cordis_server::{CompressionConfig, Headers, Path, Request, RouteOptions, Server, ServerConfig};
use serde::Deserialize;

#[derive(Deserialize)]
#[allow(dead_code)]
struct IssueParams {
  org: String,
  repo: String,
  id: u64,
}

fn build_bench_server() -> (Context, Server) {
  let ctx = Context::new();
  let srv = Server::new_in_memory(&ctx, ServerConfig::default()).unwrap();
  for i in 0..25 {
    let path = format!("/api/v1/static/resource-{i:02}");
    srv
      .get_async(&ctx, path, |_req, res| async move {
        res.text("ok");
        Ok(())
      })
      .unwrap();
  }
  srv
    .get_async(&ctx, "/api/v1/health", |_req, res| async move {
      res.text("healthy");
      Ok(())
    })
    .unwrap();
  for i in 0..24 {
    let path = format!("/api/v1/items/{i:02}/:item_id/details/:section");
    srv
      .get_async(&ctx, path, |_req, res| async move {
        res.text("detail");
        Ok(())
      })
      .unwrap();
  }
  srv
    .get_async(&ctx, "/api/v1/orgs/:org/repos/:repo/issues/:id", |req, res| async move {
      let id = req.param("id").unwrap_or("");
      res.text(id);
      Ok(())
    })
    .unwrap();
  srv.handle(&ctx, "GET", "/api/v1/typed/orgs/:org/repos/:repo/issues/:id", |Path(p): Path<IssueParams>| async move { p.org }).unwrap();
  srv
    .get_async(&ctx, "/coords/:lat-:lng", |req, res| async move {
      let lat = req.param("lat").unwrap_or("");
      res.text(lat);
      Ok(())
    })
    .unwrap();
  (ctx, srv)
}

#[test]
#[ignore]
fn run_perf_benchmarks() {
  let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();

  // 1-5: HTTP dispatch & routing benchmarks
  let (_ctx, srv) = build_bench_server();
  let req_static = Request::get("/api/v1/health");
  bench("inject_static_route_mixed_50", 20_000, || {
    let resp = rt.block_on(srv.inject(black_box(req_static.clone())));
    black_box(resp.status);
  });

  let req_dyn = Request::get("/api/v1/orgs/acme/repos/cordis/issues/42");
  bench("inject_dynamic_deep_params", 20_000, || {
    let resp = rt.block_on(srv.inject(black_box(req_dyn.clone())));
    black_box(resp.status);
  });

  let req_inline = Request::get("/coords/37.77--122.41");
  bench("inject_inline_params", 20_000, || {
    let resp = rt.block_on(srv.inject(black_box(req_inline.clone())));
    black_box(resp.status);
  });

  let req_typed = Request::get("/api/v1/typed/orgs/acme/repos/cordis/issues/42");
  bench("inject_typed_path_extractor", 15_000, || {
    let resp = rt.block_on(srv.inject(black_box(req_typed.clone())));
    black_box(resp.status);
  });

  #[cfg(feature = "json")]
  {
    #[derive(Deserialize)]
    #[allow(dead_code)]
    struct BenchQuery {
      page: u32,
      sort: String,
    }
    #[derive(Deserialize)]
    #[allow(dead_code)]
    struct BenchBody {
      title: String,
      priority: u32,
    }
    let jb_ctx = Context::new();
    let jb_srv = Server::new_in_memory(&jb_ctx, ServerConfig::default()).unwrap();
    jb_srv
      .handle(
        &jb_ctx,
        "POST",
        "/api/v1/typed/orgs/:org/repos/:repo/issues/:id",
        |Path(p): Path<IssueParams>, cordis_server::Query(q): cordis_server::Query<BenchQuery>, _h: Headers, cordis_server::Json(b): cordis_server::Json<BenchBody>| async move {
          format!("{}:{}:{}", p.org, q.page, b.priority)
        },
      )
      .unwrap();
    let req_typed_json = Request::post("/api/v1/typed/orgs/acme/repos/cordis/issues/42?page=2&sort=asc")
      .with_header("content-type", "application/json")
      .with_header("x-request-id", "bench-req-1")
      .with_body(r#"{"title":"fix bug","priority":1}"#);
    assert_eq!(rt.block_on(jb_srv.inject(req_typed_json.clone())).status, 200);
    bench("inject_typed_parts_with_json", 15_000, || {
      let resp = rt.block_on(jb_srv.inject(black_box(req_typed_json.clone())));
      black_box(resp.status);
    });
  }

  let req_405 = Request::delete("/api/v1/health");
  bench("inject_method_not_allowed", 15_000, || {
    let resp = rt.block_on(srv.inject(black_box(req_405.clone())));
    black_box(resp.status);
  });

  // 5: Global middleware chain (4 layers)
  let mw_ctx = Context::new();
  let mw_srv = Server::new_in_memory(&mw_ctx, ServerConfig::default()).unwrap();
  for _ in 0..4 {
    mw_srv.wrap(&mw_ctx, |_req, _res, next| async move { next.run().await }).unwrap();
  }
  mw_srv
    .get_async(&mw_ctx, "/api/v1/health", |_req, res| async move {
      res.text("ok");
      Ok(())
    })
    .unwrap();
  bench("inject_middleware_chain_4", 15_000, || {
    let resp = rt.block_on(mw_srv.inject(black_box(req_static.clone())));
    black_box(resp.status);
  });

  // 6: CORS Reflect, List, and Preflight middleware
  let cors_ctx = Context::new();
  let cors_srv = Server::new_in_memory(&cors_ctx, ServerConfig::default()).unwrap();
  let _cors = cordis_server::cors::register(&cors_ctx, CorsConfig { origin: OriginPolicy::Reflect, credentials: false, ..CorsConfig::default() }).unwrap();
  cors_srv
    .get_async(&cors_ctx, "/api/v1/health", |_req, res| async move {
      res.text("ok");
      Ok(())
    })
    .unwrap();
  let req_cors = Request::get("/api/v1/health").with_header("origin", "https://app.example.com:8443");
  bench("inject_with_cors_reflect", 15_000, || {
    let resp = rt.block_on(cors_srv.inject(black_box(req_cors.clone())));
    black_box(resp.status);
  });

  let req_preflight = Request::options("/api/v1/health")
    .with_header("origin", "https://app.example.com:8443")
    .with_header("access-control-request-method", "POST")
    .with_header("access-control-request-headers", "content-type, authorization, x-request-id");
  bench("inject_with_cors_preflight", 15_000, || {
    let resp = rt.block_on(cors_srv.inject(black_box(req_preflight.clone())));
    black_box(resp.status);
  });

  let cors_list_ctx = Context::new();
  let cors_list_srv = Server::new_in_memory(&cors_list_ctx, ServerConfig::default()).unwrap();
  let origins = (0..8).map(|i| format!("https://app-{i}.example.com")).collect();
  let _cors_list = cordis_server::cors::register(&cors_list_ctx, CorsConfig { origin: OriginPolicy::List(origins), credentials: true, ..CorsConfig::default() }).unwrap();
  cors_list_srv
    .get_async(&cors_list_ctx, "/api/v1/health", |_req, res| async move {
      res.text("ok");
      Ok(())
    })
    .unwrap();
  let req_cors_list = Request::get("/api/v1/health").with_header("origin", "https://app-5.example.com");
  bench("inject_with_cors_list_hit", 15_000, || {
    let resp = rt.block_on(cors_list_srv.inject(black_box(req_cors_list.clone())));
    black_box(resp.status);
  });

  let url_ctx = Context::new();
  let url_srv = Server::new_in_memory(&url_ctx, ServerConfig::default()).unwrap();
  url_srv
    .on_with_options(&url_ctx, "GET", "/orgs/:org/repos/:repo/issues/:id", RouteOptions { name: Some("issue".into()), ..RouteOptions::new() }, |_req, res| async move {
      res.text("ok");
      Ok(())
    })
    .unwrap();
  url_srv
    .on_with_options(&url_ctx, "GET", "/a/:p1/b/:p2/c/:p3/d/:p4/e/:p5/f/:p6/g/:p7/h/:p8", RouteOptions { name: Some("deep8".into()), ..RouteOptions::new() }, |_req, res| async move {
      res.text("ok");
      Ok(())
    })
    .unwrap();
  bench("router_url_for_3_params", 100_000, || {
    let u = url_srv.url_for("issue", black_box([("org", "acme"), ("repo", "cordis"), ("id", "42")])).unwrap();
    black_box(u);
  });
  bench("router_url_for_8_params", 100_000, || {
    let u = url_srv.url_for("deep8", black_box([("p1", "1"), ("p2", "2"), ("p3", "3"), ("p4", "4"), ("p5", "5"), ("p6", "6"), ("p7", "7"), ("p8", "8")])).unwrap();
    black_box(u);
  });

  // 6b: Dynamic route with 6 params (exercises CapBuf inline vs heap spill)
  let dyn6_ctx = Context::new();
  let dyn6_srv = Server::new_in_memory(&dyn6_ctx, ServerConfig::default()).unwrap();
  dyn6_srv
    .get_async(&dyn6_ctx, "/v1/:a/:b/:c/:d/:e/:f", |req, res| async move {
      let f = req.param("f").unwrap_or("");
      res.text(f);
      Ok(())
    })
    .unwrap();
  let req_dyn6 = Request::get("/v1/alpha-segment/beta-segment/gamma-segment/delta-segment/epsilon-segment/zeta-segment");
  bench("inject_dynamic_6_params", 20_000, || {
    let resp = rt.block_on(dyn6_srv.inject(black_box(req_dyn6.clone())));
    black_box(resp.status);
  });

  // 6c: Prefix fallback dispatch (nested prefixes, longest match finalizes)
  let fb_ctx = Context::new();
  let fb_srv = Server::new_in_memory(&fb_ctx, ServerConfig::default()).unwrap();
  for prefix in ["/", "/api", "/api/v1", "/api/v1/users"] {
    fb_srv
      .group(&fb_ctx, prefix)
      .fallback_async(|_req, res| async move {
        res.status(200).text("fallback");
        Ok(())
      })
      .unwrap();
  }
  let req_fb = Request::get("/api/v1/users/profile/settings");
  bench("inject_fallback_prefix", 20_000, || {
    let resp = rt.block_on(fb_srv.inject(black_box(req_fb.clone())));
    black_box(resp.status);
  });

  // 6d: Fresh request with app state + named routes + decompression + request IDs active
  let ctx_att = Context::new();
  let ctx_cfg = ServerConfig {
    request_id_header: Some("x-request-id".into()),
    request_decompression: cordis_server::RequestDecompressionConfig { enabled: true, ..cordis_server::RequestDecompressionConfig::default() },
    ..ServerConfig::default()
  };
  let ctx_srv = Server::new_in_memory(&ctx_att, ctx_cfg).unwrap();
  ctx_srv.with_state(42u64);
  ctx_srv
    .on_with_options(&ctx_att, "GET", "/api/v1/ctx", RouteOptions { name: Some("ctx_route".into()), ..RouteOptions::new() }, |req, res| async move {
      let n = req.state::<u64>().map(|v| *v).unwrap_or(0);
      res.text(if n == 42 { "ok" } else { "bad" });
      Ok(())
    })
    .unwrap();
  bench("inject_with_context_attached", 20_000, || {
    let resp = rt.block_on(ctx_srv.inject(black_box(Request::get("/api/v1/ctx"))));
    black_box(resp.status);
  });

  // 6e: Multi-thread concurrent dispatch (exercises active/req_id vs flags/dispatch_ver cache lines)
  {
    let workers = 4usize;
    let iters_per_worker = 25_000usize;
    let total = workers * iters_per_worker;
    let mut samples = [0.0f64; 5];
    for slot in &mut samples {
      let barrier = std::sync::Arc::new(std::sync::Barrier::new(workers + 1));
      let mut handles = Vec::with_capacity(workers);
      for _ in 0..workers {
        let s = ctx_srv.clone();
        let b = std::sync::Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
          let wrt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
          for _ in 0..500 {
            black_box(wrt.block_on(s.inject(Request::get("/api/v1/ctx"))).status);
          }
          b.wait();
          for _ in 0..iters_per_worker {
            black_box(wrt.block_on(s.inject(black_box(Request::get("/api/v1/ctx")))).status);
          }
        }));
      }
      barrier.wait();
      let t0 = Instant::now();
      for h in handles {
        h.join().unwrap();
      }
      *slot = t0.elapsed().as_secs_f64() * 1e9 / total as f64;
    }
    samples.sort_by(f64::total_cmp);
    let med = samples[samples.len() / 2];
    let rps = 1e9 / med;
    println!("inject_concurrent_4w                     {med:>6.1} ns/op  ({rps:.0} req/s, median of 5 x {total})");
  }

  // 7: Rate-limit middleware (allowed + headers)
  let rl_ctx = Context::new();
  let rl_srv = Server::new_in_memory(&rl_ctx, ServerConfig::default()).unwrap();
  let _rl = cordis_server::rate_limit::register(&rl_ctx, RateLimitConfig { max: 1_000_000, window_ms: 60_000, add_headers: true, ..RateLimitConfig::default() }).unwrap();
  rl_srv
    .get_async(&rl_ctx, "/api/v1/health", |_req, res| async move {
      res.text("ok");
      Ok(())
    })
    .unwrap();
  let req_rl = Request::get("/api/v1/health").with_remote_ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)));
  bench("inject_with_rate_limit", 15_000, || {
    let resp = rt.block_on(rl_srv.inject(black_box(req_rl.clone())));
    black_box(resp.status);
  });

  // 8-11: Request target, query, cookie, params_as
  let req_long = Request::get("/api/v1/organizations/acme-corp/repositories/cordis-server/issues?state=open&page=3&limit=50&sort=updated&dir=desc&author=alice")
    .with_header("cookie", "theme=dark; lang=en-US; tz=UTC; session_id=tok_0123456789abcdef; csrf=xyz987");
  bench("request_has_valid_target_long", 200_000, || {
    black_box(black_box(&req_long).has_valid_target());
  });
  bench("request_query_param_single", 200_000, || {
    let r = Request::get("/api/v1/items?state=open&page=3&limit=50&sort=updated&dir=desc&author=alice");
    black_box(r.query_param(black_box("limit")));
  });
  bench("request_cookie_single", 100_000, || {
    let r = Request::get("/api/v1/items").with_header("cookie", "theme=dark; lang=en-US; tz=UTC; session_id=tok_0123456789abcdef; csrf=xyz987");
    black_box(r.cookie(black_box("session_id")));
  });

  // params_as directly via a handler-captured request
  let p_ctx = Context::new();
  let p_srv = Server::new_in_memory(&p_ctx, ServerConfig::default()).unwrap();
  let captured = std::sync::Arc::new(std::sync::Mutex::new(None::<Request>));
  let cap_clone = std::sync::Arc::clone(&captured);
  p_srv
    .get(
      &p_ctx,
      "/orgs/:org/repos/:repo/issues/:id",
      std::sync::Arc::new(move |req, res, _| {
        *cap_clone.lock().unwrap() = Some(req);
        res.text("ok");
        Box::pin(async { Ok(None) })
      }),
      RouteOptions::new(),
    )
    .unwrap();
  rt.block_on(p_srv.inject(Request::get("/orgs/acme/repos/cordis/issues/42")));
  let req_with_params = captured.lock().unwrap().take().unwrap();
  bench("request_params_as_struct", 50_000, || {
    let p: IssueParams = black_box(&req_with_params).params_as().unwrap();
    black_box(p.id);
  });

  // 12-14: Forwarded / proxy header parsing
  bench("forwarded_parse_ip_v4_port", 500_000, || {
    black_box(parse_ip(black_box(" 203.0.113.42:54321 ")));
  });
  bench("forwarded_parse_ip_v6_bracket", 200_000, || {
    black_box(parse_ip(black_box(" [2001:db8:85a3::8a2e:370:7334]:443 ")));
  });
  let proxy_matcher = TrustProxyConfig::Ranges(vec!["loopback".into(), "uniquelocal".into(), "198.51.100.0/24".into()]).compile();
  let peer = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
  let xff = "203.0.113.9, 198.51.100.12, 172.16.0.5, 10.0.0.2";
  bench("forwarded_resolve_xff_4_hops", 200_000, || {
    black_box(proxy_matcher.resolve_client_ip(black_box(peer), black_box(Some(xff))));
  });

  // 15-17: RateLimitStore & ACL
  let store = RateLimitStore::<IpAddr>::new(&RateLimitConfig { max: 1_000_000, window_ms: 60_000, max_keys: 1024, ..RateLimitConfig::default() });
  let ip_hit = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42));
  let now = Instant::now();
  store.check_at(ip_hit, now);
  bench("rate_limit_store_hit", 300_000, || {
    black_box(store.check_at(black_box(ip_hit), black_box(now)));
  });

  let store_evict = RateLimitStore::<IpAddr>::new(&RateLimitConfig { max: 10, window_ms: 60_000, max_keys: 256, ..RateLimitConfig::default() });
  let mut seq = 0u32;
  bench("rate_limit_store_miss_evict", 100_000, || {
    seq = seq.wrapping_add(1);
    let ip = IpAddr::V4(Ipv4Addr::from(seq));
    black_box(store_evict.check_at(black_box(ip), black_box(now)));
  });

  let acl = AclConfig { allowed_hosts: Some(AllowedHosts::Any), deny_hosts: vec!["admin.internal.local".into(), "metadata.google.internal".into(), "evil.example.org".into()] }.compile();
  bench("acl_allows_host_any_deny", 500_000, || {
    black_box(acl.allows_host(black_box("api.example.com")));
  });

  // 18-22: Accept negotiation, compression selection, SSE, Cookie formatting
  let offered = ["application/json", "text/html", "text/plain", "application/xml"];
  let accept_hdr = "text/html, application/xhtml+xml, application/xml;q=0.9, image/avif, image/webp, */*;q=0.8";
  bench("accept_negotiate_media_browser", 100_000, || {
    black_box(negotiate_media_type(black_box(Some(accept_hdr)), black_box(&offered)));
  });
  bench("accept_negotiate_media_wildcard", 500_000, || {
    black_box(negotiate_media_type(black_box(Some("*/*")), black_box(&offered)));
  });

  let comp_cfg = CompressionConfig::default();
  let mut comp_hdrs = Headers::new();
  comp_hdrs.set_str("content-type", "application/json; charset=utf-8");
  bench("compression_select_gzip_br_zstd", 300_000, || {
    black_box(select_compression(black_box(&comp_cfg), 200, black_box(Some("gzip, deflate, br, zstd")), black_box(&comp_hdrs), Some(4096)));
  });

  let sse_payload = "line one of event payload\nline two of event payload\nline three of event payload with some extra text";
  bench("sse_event_multiline_frame", 200_000, || {
    let ev = SseEvent::new().event("update").unwrap().id("42").unwrap().data(black_box(sse_payload));
    black_box(ev.into_bytes());
  });

  let cookie_opts = CookieOptions::new().with_path("/api").with_domain("example.com").with_max_age(3600).with_http_only(true).with_secure(true).with_same_site(SameSite::Lax);
  bench("cookie_format_set_cookie", 200_000, || {
    black_box(format_set_cookie(black_box("session_id"), black_box("tok_0123456789abcdef"), black_box(&cookie_opts)).unwrap());
  });

  let cookie_ring = CookieKeyRing::new(CookieKey::from_bytes([0x5Au8; 32]));
  let signed_cookie = sign_cookie_value("session_id", "tok_0123456789abcdef", &cookie_ring);
  bench("cookie_sign_value", 200_000, || {
    black_box(sign_cookie_value(black_box("session_id"), black_box("tok_0123456789abcdef"), black_box(&cookie_ring)));
  });
  bench("cookie_verify_value", 200_000, || {
    black_box(verify_cookie_value(black_box("session_id"), black_box(&signed_cookie), black_box(&cookie_ring)));
  });
}

#[cfg(feature = "static-files")]
#[test]
#[ignore]
fn bench_static_files_get() {
  use cordis_fs::{Fs, LocalFs};
  use cordis_server::static_files::{self, StaticConfig};
  use std::sync::Arc;

  let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
  let dir = common_temp_dir::TempDir::new("static-bench");
  dir.write_file("1k.bin", vec![b'a'; 1024]);
  dir.write_file("4k.bin", vec![b'b'; 4 * 1024]);
  dir.write_file("32k.bin", vec![b'c'; 32 * 1024]);

  let ctx = Context::new();
  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  ctx.provide(Arc::new(fs)).unwrap();
  let srv = Server::new_in_memory(&ctx, ServerConfig { compression: CompressionConfig { enabled: false, ..CompressionConfig::default() }, ..ServerConfig::default() }).unwrap();
  static_files::register(&ctx, StaticConfig { root: dir.path().to_string_lossy().into_owned(), fallthrough: false, ..StaticConfig::default() }).unwrap();

  for (name, path, expected_len) in [("static_get_1k", "/1k.bin", 1024usize), ("static_get_4k", "/4k.bin", 4 * 1024), ("static_get_32k", "/32k.bin", 32 * 1024)] {
    let req = Request::get(path);
    let check = rt.block_on(srv.inject(req.clone()));
    assert_eq!(check.status, 200);
    assert!(matches!(check.body, cordis_server::FinalizedBody::Bytes(ref b) if b.len() == expected_len));
    bench(name, 2_000, || {
      let resp = rt.block_on(srv.inject(black_box(req.clone())));
      black_box(resp.status);
    });
  }

  let first = rt.block_on(srv.inject(Request::get("/4k.bin")));
  let etag = first.headers.get("etag").unwrap().to_owned();
  let req_304 = Request::get("/4k.bin").with_header("if-none-match", etag);
  assert_eq!(rt.block_on(srv.inject(req_304.clone())).status, 304);
  bench("static_get_4k_304", 2_000, || {
    let resp = rt.block_on(srv.inject(black_box(req_304.clone())));
    black_box(resp.status);
  });

  let req_range = Request::get("/32k.bin").with_header("range", "bytes=0-1023");
  assert_eq!(rt.block_on(srv.inject(req_range.clone())).status, 206);
  bench("static_get_32k_range_1k", 2_000, || {
    let resp = rt.block_on(srv.inject(black_box(req_range.clone())));
    black_box(resp.status);
  });
}

#[cfg(feature = "static-files")]
#[test]
#[ignore]
fn bench_rooted_single_file() {
  use cordis_fs::{Fs, LocalFs};
  use cordis_server::{NamedFile, SendFileOptions};
  use std::sync::Arc;

  let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
  let dir = common_temp_dir::TempDir::new("single-file-bench");
  dir.write_file("4k.bin", vec![b'b'; 4 * 1024]);
  let root = dir.path().to_string_lossy().into_owned();

  let ctx = Context::new();
  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  let srv = Server::new_in_memory(&ctx, ServerConfig { compression: CompressionConfig::disabled(), ..ServerConfig::default() }).unwrap();

  let fs_send = fs.clone();
  let root_send = root.clone();
  srv
    .on(&ctx, "GET", "/send/*path", move |req, res| {
      let fs_send = fs_send.clone();
      let root_send = root_send.clone();
      async move {
        let rel = req.param("path").unwrap_or("").to_owned();
        let opts = SendFileOptions::new().with_root(root_send);
        res.send_file(&req, &fs_send, &rel, &opts).await?;
        Ok(())
      }
    })
    .unwrap();

  let fs_named = fs.clone();
  let root_named = root;
  srv
    .handle(&ctx, "GET", "/named/*path", move |req: Request| {
      let fs_named = fs_named.clone();
      let root_named = root_named.clone();
      async move {
        let rel = req.param("path").unwrap_or("").to_owned();
        let opts = SendFileOptions::new().with_root(root_named);
        NamedFile::open_for_request(&req, &fs_named, &rel, opts).await
      }
    })
    .unwrap();

  for (name, path) in [("send_file_rooted_4k", "/send/4k.bin"), ("named_file_rooted_4k", "/named/4k.bin")] {
    let req = Request::get(path);
    let check = rt.block_on(srv.inject(req.clone()));
    assert_eq!(check.status, 200);
    assert!(matches!(check.body, cordis_server::FinalizedBody::Bytes(ref b) if b.len() == 4 * 1024));
    bench(name, 2_000, || {
      let resp = rt.block_on(srv.inject(black_box(req.clone())));
      black_box(resp.status);
    });
  }
}

#[test]
#[ignore]
fn bench_http_upload_streaming() {
  use cordis_server::BodyLimit;
  use futures_util::StreamExt;
  use std::sync::Arc;
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::TcpStream;

  let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
  rt.block_on(async {
    let ctx = Context::new();
    let cfg = ServerConfig {
      host: "127.0.0.1".into(),
      port: 0,
      max_port: None,
      workers: Some(1),
      compression: CompressionConfig::disabled(),
      body_limit: BodyLimit::Unlimited,
      request_timeout_ms: 0,
      keep_alive_ms: 60_000,
      ..ServerConfig::default()
    };
    let srv = Server::start(&ctx, cfg).await.unwrap();
    let addr = srv.public_url().strip_prefix("http://").unwrap().to_owned();

    srv
      .on(&ctx, "POST", "/stream", |req, res| async move {
        let mut s = req.raw_stream().await?;
        let mut total = 0usize;
        while let Some(chunk) = s.next().await {
          total += chunk?.len();
        }
        black_box(total);
        res.text("ok");
        Ok(())
      })
      .unwrap();
    srv
      .on(&ctx, "POST", "/body", |req, res| async move {
        let b = req.body_bytes().await?;
        black_box(b.len());
        res.text("ok");
        Ok(())
      })
      .unwrap();

    fn build_cl_req(path: &str, body_len: usize) -> Vec<u8> {
      let hdr = format!("POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {body_len}\r\nConnection: keep-alive\r\n\r\n");
      let mut out = Vec::with_capacity(hdr.len() + body_len);
      out.extend_from_slice(hdr.as_bytes());
      out.resize(hdr.len() + body_len, b'x');
      out
    }

    fn build_chunked_req(path: &str, total_len: usize, chunk_size: usize) -> Vec<u8> {
      let hdr = format!("POST {path} HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n");
      let mut out = Vec::with_capacity(hdr.len() + total_len + 256);
      out.extend_from_slice(hdr.as_bytes());
      let mut rem = total_len;
      while rem > 0 {
        let n = rem.min(chunk_size);
        out.extend_from_slice(format!("{n:x}\r\n").as_bytes());
        let cur = out.len();
        out.resize(cur + n, b'x');
        out.extend_from_slice(b"\r\n");
        rem -= n;
      }
      out.extend_from_slice(b"0\r\n\r\n");
      out
    }

    async fn read_http_200(stream: &mut TcpStream, buf: &mut Vec<u8>) {
      buf.clear();
      let mut tmp = [0u8; 512];
      let hdr_end = loop {
        let n = stream.read(&mut tmp).await.unwrap();
        assert!(n > 0, "unexpected EOF");
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
          break pos + 4;
        }
      };
      assert!(buf.starts_with(b"HTTP/1.1 200"), "bad status: {}", String::from_utf8_lossy(&buf[..hdr_end]));
      let hdrs = std::str::from_utf8(&buf[..hdr_end]).unwrap();
      let cl = hdrs.lines().find_map(|l| l.split_once(':').filter(|(k, _)| k.eq_ignore_ascii_case("content-length")).and_then(|(_, v)| v.trim().parse::<usize>().ok())).unwrap_or(0);
      while buf.len() < hdr_end + cl {
        let n = stream.read(&mut tmp).await.unwrap();
        assert!(n > 0, "unexpected EOF in body");
        buf.extend_from_slice(&tmp[..n]);
      }
    }

    async fn run_case(addr: &str, label: &str, payload: Arc<Vec<u8>>, clients: usize, total_reqs: usize) {
      let warmup_per_client = (32 / clients).max(2);
      let reqs_per_client = (total_reqs / clients).max(4);
      let actual_total = reqs_per_client * clients;

      let mut conns = Vec::with_capacity(clients);
      for _ in 0..clients {
        let s = TcpStream::connect(addr).await.unwrap();
        s.set_nodelay(true).unwrap();
        conns.push(s);
      }

      // Warmup
      let mut handles = Vec::with_capacity(clients);
      for mut s in conns {
        let p = Arc::clone(&payload);
        handles.push(tokio::spawn(async move {
          let mut buf = Vec::with_capacity(512);
          for _ in 0..warmup_per_client {
            s.write_all(&p).await.unwrap();
            read_http_200(&mut s, &mut buf).await;
          }
          s
        }));
      }
      let mut warmed = Vec::with_capacity(clients);
      for h in handles {
        warmed.push(h.await.unwrap());
      }

      // Timed run
      let start = Instant::now();
      let mut handles = Vec::with_capacity(clients);
      for mut s in warmed {
        let p = Arc::clone(&payload);
        handles.push(tokio::spawn(async move {
          let mut buf = Vec::with_capacity(512);
          let mut lats = Vec::with_capacity(reqs_per_client);
          for _ in 0..reqs_per_client {
            let t0 = Instant::now();
            s.write_all(&p).await.unwrap();
            read_http_200(&mut s, &mut buf).await;
            lats.push(t0.elapsed().as_nanos() as u64);
          }
          lats
        }));
      }
      let mut all_lats = Vec::with_capacity(actual_total);
      for h in handles {
        all_lats.extend(h.await.unwrap());
      }
      let elapsed = start.elapsed();
      all_lats.sort_unstable();
      let p50_us = all_lats[all_lats.len() / 2] as f64 / 1000.0;
      let p99_us = all_lats[((all_lats.len() * 99) / 100).min(all_lats.len() - 1)] as f64 / 1000.0;
      let rps = actual_total as f64 / elapsed.as_secs_f64();
      println!("{label:<28} c={clients:<2}  {rps:>9.1} req/s  p50={p50_us:>7.1}us  p99={p99_us:>8.1}us");
    }

    let cases: Vec<(&str, &str, Vec<u8>, usize)> = vec![
      ("stream_4k_cl", "/stream", build_cl_req("/stream", 4 * 1024), 2048),
      ("stream_60k_cl", "/stream", build_cl_req("/stream", 60 * 1024), 1024),
      ("stream_64k_cl", "/stream", build_cl_req("/stream", 64 * 1024), 1024),
      ("stream_128k_cl", "/stream", build_cl_req("/stream", 128 * 1024), 1024),
      ("stream_128k_chunked16k", "/stream", build_chunked_req("/stream", 128 * 1024, 16 * 1024), 1024),
      ("stream_512k_cl", "/stream", build_cl_req("/stream", 512 * 1024), 512),
      ("stream_1m_cl", "/stream", build_cl_req("/stream", 1024 * 1024), 256),
      ("body_4k_cl", "/body", build_cl_req("/body", 4 * 1024), 2048),
      ("body_64k_cl", "/body", build_cl_req("/body", 64 * 1024), 1024),
      ("body_128k_cl", "/body", build_cl_req("/body", 128 * 1024), 1024),
      ("body_512k_cl", "/body", build_cl_req("/body", 512 * 1024), 512),
    ];

    for (name, _path, bytes, total_reqs) in cases {
      let payload = Arc::new(bytes);
      for clients in [1usize, 16, 64] {
        run_case(&addr, name, Arc::clone(&payload), clients, total_reqs).await;
      }
    }

    ctx.fiber().dispose().await.unwrap();
  });
}

#[cfg(feature = "static-files")]
#[test]
#[ignore]
fn bench_streaming_trailers_and_static() {
  use bytes::Bytes;
  use cordis_fs::{Fs, LocalFs};
  use cordis_server::static_files::{self, StaticConfig};
  use cordis_server::{ResponseTrailers, ServerError};
  use futures_util::stream;
  use std::sync::Arc;
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::TcpStream;

  let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
  rt.block_on(async {
    let dir = common_temp_dir::TempDir::new("static-stream-bench");
    dir.write_file("256k.bin", vec![b's'; 256 * 1024]);
    dir.write_file("512k.bin", vec![b't'; 512 * 1024]);

    let ctx = Context::new();
    let fs = Fs::new();
    let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
    ctx.provide(Arc::new(fs)).unwrap();
    let cfg = ServerConfig {
      host: "127.0.0.1".into(),
      port: 0,
      max_port: None,
      workers: Some(1),
      compression: CompressionConfig::disabled(),
      request_timeout_ms: 0,
      keep_alive_ms: 60_000,
      ..ServerConfig::default()
    };
    let srv = Server::start(&ctx, cfg).await.unwrap();
    let addr = srv.public_url().strip_prefix("http://").unwrap().to_owned();
    let small_chunk = Bytes::from_static(&[b'c'; 64]);
    srv
      .get_async(&ctx, "/chunked-trailers", move |_req, res| {
        let chunk = small_chunk.clone();
        async move {
          let trailers = ResponseTrailers::new();
          let mut hdrs = Headers::new();
          hdrs.append("x-checksum", "sha256=ok");
          trailers.set(hdrs);
          let body = Box::pin(stream::iter((0..4096).map(move |_| Ok::<_, ServerError>(chunk.clone()))));
          res.status(200).stream_with_trailers(body, trailers);
          Ok(())
        }
      })
      .unwrap();
    static_files::register(&ctx, StaticConfig { root: dir.path().to_string_lossy().into_owned(), fallthrough: true, ..StaticConfig::default() }).unwrap();

    async fn read_cl_response(stream: &mut TcpStream, buf: &mut Vec<u8>) -> usize {
      buf.clear();
      let mut tmp = [0u8; 16 * 1024];
      let hdr_end = loop {
        let n = stream.read(&mut tmp).await.unwrap();
        assert!(n > 0, "unexpected EOF reading headers");
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
          break pos + 4;
        }
      };
      let hdrs = std::str::from_utf8(&buf[..hdr_end]).unwrap();
      let cl = hdrs.lines().find_map(|l| l.split_once(':').filter(|(k, _)| k.eq_ignore_ascii_case("content-length")).and_then(|(_, v)| v.trim().parse::<usize>().ok())).unwrap();
      while buf.len() < hdr_end + cl {
        let n = stream.read(&mut tmp).await.unwrap();
        assert!(n > 0, "unexpected EOF reading body");
        buf.extend_from_slice(&tmp[..n]);
      }
      cl
    }

    async fn fetch_chunked_trailer(addr: &str, req: &[u8], buf: &mut Vec<u8>) -> usize {
      buf.clear();
      let mut stream = TcpStream::connect(addr).await.unwrap();
      stream.set_nodelay(true).unwrap();
      stream.write_all(req).await.unwrap();
      stream.read_to_end(buf).await.unwrap();
      assert!(buf.ends_with(b"0\r\nx-checksum: sha256=ok\r\n\r\n"), "missing trailer terminator");
      buf.len()
    }

    let mut buf = Vec::with_capacity(512 * 1024 + 512);
    let trailer_req = b"GET /chunked-trailers HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    for _ in 0..10 {
      black_box(fetch_chunked_trailer(&addr, trailer_req, &mut buf).await);
    }
    let trailer_iters = 200usize;
    let t0 = Instant::now();
    for _ in 0..trailer_iters {
      black_box(fetch_chunked_trailer(&addr, trailer_req, &mut buf).await);
    }
    let elapsed = t0.elapsed();
    let chunks_per_sec = (trailer_iters * 4096) as f64 / elapsed.as_secs_f64();
    println!(
      "chunked_trailers_4096x64b    {:>9.1} req/s  {:>8.0} chunks/s  avg={:>7.1}us",
      trailer_iters as f64 / elapsed.as_secs_f64(),
      chunks_per_sec,
      elapsed.as_secs_f64() * 1e6 / trailer_iters as f64
    );

    let mut conn = TcpStream::connect(&addr).await.unwrap();
    conn.set_nodelay(true).unwrap();
    for (label, path, expected_len, iters) in [("static_stream_256k_http", "/256k.bin", 256 * 1024usize, 600usize), ("static_stream_512k_http", "/512k.bin", 512 * 1024usize, 400usize)] {
      let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n");
      for _ in 0..20 {
        conn.write_all(req.as_bytes()).await.unwrap();
        assert_eq!(read_cl_response(&mut conn, &mut buf).await, expected_len);
      }
      let t0 = Instant::now();
      for _ in 0..iters {
        conn.write_all(req.as_bytes()).await.unwrap();
        black_box(read_cl_response(&mut conn, &mut buf).await);
      }
      let elapsed = t0.elapsed();
      let mb_s = (iters * expected_len) as f64 / (1024.0 * 1024.0) / elapsed.as_secs_f64();
      println!("{label:<28} {:>9.1} req/s  {:>7.1} MB/s  avg={:>7.1}us", iters as f64 / elapsed.as_secs_f64(), mb_s, elapsed.as_secs_f64() * 1e6 / iters as f64);
    }

    drop(conn);

    // Direct in-memory native stream consumption (measures FinalizedBody::NativeStream vs Stream+bytes_to_native)
    let inject_req = Request::get("/512k.bin");
    for _ in 0..20 {
      let mut s = srv.inject(inject_req.clone()).await.body.into_native_stream().unwrap();
      let mut n = 0usize;
      while let Some(c) = futures_util::StreamExt::next(&mut s).await {
        n += c.unwrap().len();
      }
      assert_eq!(n, 512 * 1024);
    }
    let inject_iters = 400usize;
    let t0 = Instant::now();
    for _ in 0..inject_iters {
      let mut s = srv.inject(black_box(inject_req.clone())).await.body.into_native_stream().unwrap();
      let mut n = 0usize;
      while let Some(c) = futures_util::StreamExt::next(&mut s).await {
        n += c.unwrap().len();
      }
      black_box(n);
    }
    let elapsed = t0.elapsed();
    let mb_s = (inject_iters * 512 * 1024) as f64 / (1024.0 * 1024.0) / elapsed.as_secs_f64();
    println!("static_stream_512k_inject    {:>9.1} req/s  {:>7.1} MB/s  avg={:>7.1}us", inject_iters as f64 / elapsed.as_secs_f64(), mb_s, elapsed.as_secs_f64() * 1e6 / inject_iters as f64);

    ctx.fiber().dispose().await.unwrap();
  });
}

#[test]
#[ignore]
fn bench_private_cookies_and_root_cache() {
  use cordis_server::cookie::{decrypt_cookie_value, encrypt_cookie_value};

  let ring = CookieKeyRing::new(CookieKey::from_bytes([0x5Au8; 32]));
  let encrypted = encrypt_cookie_value("session_id", "tok_0123456789abcdef_payload_data", &ring).unwrap();

  bench("cookie_private_encrypt", 100_000, || {
    black_box(encrypt_cookie_value(black_box("session_id"), black_box("tok_0123456789abcdef_payload_data"), black_box(&ring)).unwrap());
  });
  bench("cookie_private_decrypt", 100_000, || {
    black_box(decrypt_cookie_value(black_box("session_id"), black_box(&encrypted), black_box(&ring)).unwrap());
  });
  let private_ring = cordis_server::PrivateCookieKeyRing::from_key_ring(&ring);
  bench("cookie_private_ring_encrypt", 100_000, || {
    black_box(private_ring.encrypt(black_box("session_id"), black_box("tok_0123456789abcdef_payload_data")).unwrap());
  });
  bench("cookie_private_ring_decrypt", 100_000, || {
    black_box(private_ring.decrypt(black_box("session_id"), black_box(&encrypted)).unwrap());
  });

  #[cfg(feature = "static-files")]
  {
    use cordis_fs::{Fs, LocalFs};
    use cordis_server::SendFileOptions;
    use std::sync::{Arc, Barrier};

    let dir = common_temp_dir::TempDir::new("root-cache-conc-bench");
    dir.write_file("4k.bin", vec![b'b'; 4 * 1024]);
    let root = dir.path().to_string_lossy().into_owned();

    let ctx = Context::new();
    let fs = Fs::new();
    let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
    let srv = Server::new_in_memory(&ctx, ServerConfig { compression: CompressionConfig::disabled(), ..ServerConfig::default() }).unwrap();

    let fs_send = fs.clone();
    let root_send = root;
    srv
      .on(&ctx, "GET", "/send/*path", move |req, res| {
        let fs_send = fs_send.clone();
        let root_send = root_send.clone();
        async move {
          let rel = req.param("path").unwrap_or("").to_owned();
          let opts = SendFileOptions::new().with_root(root_send);
          res.send_file(&req, &fs_send, &rel, &opts).await?;
          Ok(())
        }
      })
      .unwrap();

    let workers = 4usize;
    let iters_per_worker = 1_500usize;
    let total = workers * iters_per_worker;
    let mut samples = [0.0f64; 5];
    for slot in &mut samples {
      let barrier = Arc::new(Barrier::new(workers + 1));
      let mut handles = Vec::with_capacity(workers);
      for _ in 0..workers {
        let s = srv.clone();
        let b = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
          let wrt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
          for _ in 0..50 {
            black_box(wrt.block_on(s.inject(Request::get("/send/4k.bin"))).status);
          }
          b.wait();
          for _ in 0..iters_per_worker {
            black_box(wrt.block_on(s.inject(black_box(Request::get("/send/4k.bin")))).status);
          }
        }));
      }
      barrier.wait();
      let t0 = Instant::now();
      for h in handles {
        h.join().unwrap();
      }
      *slot = t0.elapsed().as_secs_f64() * 1e9 / total as f64;
    }
    samples.sort_by(f64::total_cmp);
    let med = samples[samples.len() / 2];
    println!("send_file_rooted_4k_4w                   {med:>6.1} ns/op  ({:.0} req/s, median of 5 x {total})", 1e9 / med);
  }
}

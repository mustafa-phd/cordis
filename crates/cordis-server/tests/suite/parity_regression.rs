#[cfg(feature = "forwarded")]
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};

use cordis_core::Context;
#[cfg(feature = "forwarded")]
use cordis_server::Headers;
#[cfg(any(feature = "forwarded", feature = "acl"))]
use cordis_server::Request;
#[cfg(feature = "acl")]
use cordis_server::ServerIntercept;
use cordis_server::{Server, ServerConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::oneshot;

use crate::common::{TestRequest, connect_loopback, dispose, send, send_get, start_no_comp, start_with, text_route, timed};

#[cfg(feature = "forwarded")]
#[tokio::test]
async fn x_forwarded_first_falls_back_to_forwarded_header_for_ip_proto_and_host() {
  use cordis_server::middleware::forwarded::{ForwardedHeaderPolicy, TrustProxyConfig};

  let ctx = Context::new();
  let cfg = ServerConfig { trust_proxy: TrustProxyConfig::Ranges(vec!["loopback".into()]), forwarded_headers: ForwardedHeaderPolicy::XForwardedFirst, ..ServerConfig::default() };
  let srv = Server::new_in_memory(&ctx, cfg).unwrap();

  srv
    .get_async(&ctx, "/info", |req, res| async move {
      res.text(format!("{}|{}|{}", req.client_ip().map_or_else(String::new, |ip| ip.to_string()), req.scheme(), req.hostname().unwrap_or_default()));
      Ok(())
    })
    .unwrap();

  // 1. X-Forwarded-* absent -> falls back to Forwarded for ip, proto, and host.
  let mut h1 = Headers::new();
  h1.set("forwarded", r#"for=203.0.113.42;proto=https;host="app.example.com:8443""#);
  let r1 = srv.inject(Request::new("GET", "/info", h1, None, Default::default()).with_remote_ip(IpAddr::V4(Ipv4Addr::LOCALHOST))).await;
  assert_eq!(std::str::from_utf8(r1.body_bytes().unwrap()).unwrap(), "203.0.113.42|https|app.example.com");

  // 2. X-Forwarded-For invalid / empty -> falls back to Forwarded for ip.
  let mut h2 = Headers::new();
  h2.set("x-forwarded-for", "not-an-ip");
  h2.set("forwarded", "for=198.51.100.7;proto=https;host=fallback.example.org");
  let r2 = srv.inject(Request::new("GET", "/info", h2, None, Default::default()).with_remote_ip(IpAddr::V4(Ipv4Addr::LOCALHOST))).await;
  assert_eq!(std::str::from_utf8(r2.body_bytes().unwrap()).unwrap(), "198.51.100.7|https|fallback.example.org");

  // 3. When X-Forwarded-* IS valid, XForwardedFirst prefers it over Forwarded.
  let mut h3 = Headers::new();
  h3.set("x-forwarded-for", "192.0.2.9");
  h3.set("x-forwarded-proto", "http");
  h3.set("x-forwarded-host", "xff.example.net");
  h3.set("forwarded", "for=203.0.113.42;proto=https;host=fwd.example.com");
  let r3 = srv.inject(Request::new("GET", "/info", h3, None, Default::default()).with_remote_ip(IpAddr::V4(Ipv4Addr::LOCALHOST))).await;
  assert_eq!(std::str::from_utf8(r3.body_bytes().unwrap()).unwrap(), "192.0.2.9|http|xff.example.net");
}

#[tokio::test]
async fn early_hints_http10_fallback_cross_thread_flush_and_dropped_sink_error() {
  let (ctx, srv) = start_with(|c| c.compression.enabled = false).await;
  let captured_res: Arc<Mutex<Option<cordis_server::Response>>> = Arc::new(Mutex::new(None));
  let captured_res_route = Arc::clone(&captured_res);

  // Route that writes early hints and also appends the same Link header on final response.
  srv
    .get_async(&ctx, "/h10", |_, res| async move {
      res.write_early_hints_links(["</app.css>; rel=preload; as=style"])?;
      res.append_header("link", "</app.css>; rel=preload; as=style");
      res.text("h10-ok");
      Ok(())
    })
    .unwrap();

  // Route that flushes early hints from an off-worker blocking thread.
  srv
    .get_async(&ctx, "/cross-thread", |_, res| async move {
      let res_bg = res.clone();
      tokio::task::spawn_blocking(move || res_bg.write_early_hints_links(["</bg.js>; rel=modulepreload"]).map(|_| ())).await.expect("join blocking")?;
      res.text("bg-ok");
      Ok(())
    })
    .unwrap();

  // Route that leaks a cloned Response (unfinalized early hints sink test after guard drops).
  let (done_tx, done_rx) = oneshot::channel::<()>();
  let done_tx = Arc::new(Mutex::new(Some(done_tx)));
  srv
    .get_async(&ctx, "/leak", move |_, res| {
      let captured = Arc::clone(&captured_res_route);
      let done_tx = Arc::clone(&done_tx);
      async move {
        *captured.lock().unwrap() = Some(res.clone());
        res.text("leaked");
        if let Some(tx) = done_tx.lock().unwrap().take() {
          let _ = tx.send(());
        }
        Ok(())
      }
    })
    .unwrap();

  // 1. HTTP/1.0 must NOT emit 103 Early Hints and MUST preserve Link header on final response.
  let mut stream10 = connect_loopback(srv.port()).await;
  stream10.write_all(b"GET /h10 HTTP/1.0\r\nHost: localhost\r\n\r\n").await.unwrap();
  let mut raw10 = Vec::new();
  timed(stream10.read_to_end(&mut raw10), "read http/1.0").await.unwrap();
  let text10 = String::from_utf8(raw10).unwrap();
  assert!(!text10.contains("103 Early Hints"), "HTTP/1.0 must not emit 103: {text10}");
  assert!(text10.starts_with("HTTP/1.1 200 OK\r\n") || text10.starts_with("HTTP/1.0 200 OK\r\n"), "unexpected status line: {text10}");
  assert!(text10.to_ascii_lowercase().contains("link: </app.css>; rel=preload; as=style"), "HTTP/1.0 must preserve Link header: {text10}");

  // 2. Cross-thread flush on HTTP/1.1 synchronously delivers 103 before 200.
  let mut stream11 = connect_loopback(srv.port()).await;
  stream11.write_all(b"GET /cross-thread HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await.unwrap();
  let mut raw11 = Vec::new();
  timed(stream11.read_to_end(&mut raw11), "read http/1.1 cross-thread").await.unwrap();
  let text11 = String::from_utf8(raw11).unwrap();
  let pos_103 = text11.find("HTTP/1.1 103 Early Hints\r\n").expect("expected 103 from cross-thread flush");
  let pos_200 = text11.find("HTTP/1.1 200 OK\r\n").expect("expected 200 after 103");
  assert!(pos_103 < pos_200);
  assert!(text11[pos_103..pos_200].to_ascii_lowercase().contains("link: </bg.js>; rel=modulepreload"));

  // 3. Leaked response after completion rejects further early hints writes.
  let r_leak = send_get(&srv, "/leak").await;
  assert_eq!(r_leak.status(), 200);
  let _ = done_rx.await;
  let leaked = captured_res.lock().unwrap().take().unwrap();
  assert!(leaked.write_early_hints_links(["</late.css>; rel=preload"]).is_err());

  dispose(&ctx).await;
}

#[tokio::test]
async fn live_ntex_server_rejects_invalid_request_targets_with_400() {
  let (ctx, srv) = start_no_comp().await;
  text_route(&srv, &ctx, "ANY", "/*rest", "reached");

  for raw in [
    "GET * HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", "GET http://user@localhost/secret HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    "GET /bad%zz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", "GET /bad%2 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    "CONNECT example.com:0 HTTP/1.1\r\nHost: example.com:0\r\nConnection: close\r\n\r\n",
  ] {
    let mut stream = connect_loopback(srv.port()).await;
    stream.write_all(raw.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    timed(stream.read_to_end(&mut buf), "read invalid target").await.unwrap();
    let resp = String::from_utf8_lossy(&buf);
    assert!(resp.starts_with("HTTP/1.1 400 "), "expected 400 for {raw:?}, got {resp:?}");
    assert!(!resp.contains("reached"), "handler must not run for invalid target {raw:?}");
  }

  dispose(&ctx).await;
}

#[cfg(feature = "static-files")]
#[tokio::test]
async fn static_files_respects_std_fs_base_url_intercept() {
  use crate::common_temp_dir::TempDir;
  use cordis_fs::{Fs, FsIntercept, LocalFs};
  use cordis_server::middleware::static_files::{self, StaticConfig};
  use url::Url;

  let tmp = TempDir::new("static-base-url");
  std::fs::create_dir_all(tmp.path().join("public")).unwrap();
  std::fs::write(tmp.path().join("public/hello.txt"), b"from-base-url").unwrap();

  let ctx = Context::new();
  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  ctx.provide(Arc::new(fs)).unwrap();
  let srv = Server::start(&ctx, ServerConfig { port: 0, ..ServerConfig::default() }).await.unwrap();

  let base_url = Url::from_directory_path(tmp.path()).unwrap();
  let fs_scoped = ctx.intercept::<Fs>(FsIntercept::default().with_base_url(base_url));
  static_files::register(&fs_scoped, StaticConfig { root: "public".into(), fallthrough: false, ..StaticConfig::default() }).unwrap();

  let resp = send_get(&srv, "/hello.txt").await;
  assert_eq!((resp.status(), resp.text().as_str()), (200, "from-base-url"));

  dispose(&ctx).await;
}

#[cfg(feature = "acl")]
#[tokio::test]
async fn acl_allowed_hosts_list_implicitly_allows_loopback_unless_explicitly_denied() {
  use cordis_server::middleware::acl::{AclConfig, AllowedHosts};

  let allow_list = AclConfig { allowed_hosts: Some(AllowedHosts::List(vec!["api.example.com".into()])), deny_hosts: vec![] };
  for h in ["api.example.com", "localhost", "localhost:8080", "127.0.0.1", "127.0.0.1:3000", "::1", "[::1]:8080"] {
    assert!(allow_list.allows_host(h), "expected {h} to be allowed");
  }
  assert!(!allow_list.allows_host("evil.example.org"));

  let deny_loopback = AclConfig { allowed_hosts: Some(AllowedHosts::List(vec!["api.example.com".into()])), deny_hosts: vec!["localhost".into()] };
  assert!(!deny_loopback.allows_host("localhost"));
  assert!(deny_loopback.allows_host("127.0.0.1"));
  assert!(deny_loopback.allows_host("api.example.com"));
}

#[tokio::test]
async fn router_evaluates_head_body_stripping_after_middlewares() {
  use cordis_server::middleware::etag::{self, EtagConfig};

  let (ctx, srv) = start_no_comp().await;
  let _etag = etag::register(&ctx, EtagConfig::default()).unwrap();

  // Middleware short-circuits /mw-head with a body; HEAD stripping must run after middleware
  // so ETag is computed and Content-Length is preserved while wire body is empty.
  srv
    .wrap(&ctx, |req, res, next| async move {
      if req.path() == "/mw-head" {
        res.text("from-middleware");
        return Ok(None);
      }
      next.run().await
    })
    .unwrap();

  srv
    .get_async(&ctx, "/route-head", |_req, res| async move {
      res.text("from-route");
      Ok(())
    })
    .unwrap();

  let r_get_mw = send(&srv, TestRequest::get("/mw-head")).await;
  let r_head_mw = send(&srv, TestRequest::new("HEAD", "/mw-head")).await;
  assert_eq!(r_head_mw.status(), 200);
  assert!(r_head_mw.body().is_empty(), "expected empty body for HEAD on middleware response");
  assert_eq!(r_head_mw.header("content-length").as_deref(), Some("15"));
  assert_eq!(r_head_mw.header("etag"), r_get_mw.header("etag"));

  let r_get_rt = send(&srv, TestRequest::get("/route-head")).await;
  let r_head_rt = send(&srv, TestRequest::new("HEAD", "/route-head")).await;
  assert_eq!(r_head_rt.status(), 200);
  assert!(r_head_rt.body().is_empty(), "expected empty body for HEAD on route response");
  assert_eq!(r_head_rt.header("content-length").as_deref(), Some("10"));
  assert_eq!(r_head_rt.header("etag"), r_get_rt.header("etag"));

  dispose(&ctx).await;
}

#[cfg(all(feature = "cors", feature = "rate-limit"))]
#[tokio::test]
async fn builtin_middleware_scoping_route_group_prefix_and_server_intercept() {
  use cordis_server::middleware::{
    cors::{self, CorsConfig, OriginPolicy},
    etag::{self, EtagConfig},
    rate_limit::{self, RateLimitConfig},
  };

  let (ctx, srv) = start_no_comp().await;

  // 1. RouteGroup builders: with_cors, with_rate_limit, with_etag only affect that group.
  let api = srv
    .group(&ctx, "/group")
    .with_cors(CorsConfig { origin: OriginPolicy::Exact("https://app.test".into()), ..CorsConfig::default() })
    .unwrap()
    .with_rate_limit(RateLimitConfig { max: 1, window_ms: 60_000, ..RateLimitConfig::default() })
    .with_etag(EtagConfig::default());
  api
    .get_async("/items", |_req, res| async move {
      res.text("group-items");
      Ok(())
    })
    .unwrap();

  // Sibling route outside the group.
  text_route(&srv, &ctx, "GET", "/open", "open-body");

  let r_grp1 = send(&srv, TestRequest::get("/group/items").header("origin", "https://app.test")).await;
  assert_eq!(r_grp1.status(), 200);
  assert_eq!(r_grp1.header("access-control-allow-origin").as_deref(), Some("https://app.test"));
  assert_eq!(r_grp1.header("x-ratelimit-limit").as_deref(), Some("1"));
  assert!(r_grp1.header("etag").is_some());

  // Second request hits group rate limit.
  let r_grp2 = send(&srv, TestRequest::get("/group/items").header("origin", "https://app.test")).await;
  assert_eq!(r_grp2.status(), 429);

  // Sibling route is unaffected by group's CORS, rate-limit, and ETag.
  let r_open = send(&srv, TestRequest::get("/open").header("origin", "https://app.test")).await;
  assert_eq!(r_open.status(), 200);
  assert_eq!(r_open.header("access-control-allow-origin"), None);
  assert_eq!(r_open.header("x-ratelimit-limit"), None);
  assert_eq!(r_open.header("etag"), None);

  // 2. register_prefix enforces segment boundaries (/pfx matches /pfx/a, NOT /pfx2).
  let _d1 = cors::register_prefix(&ctx, "/pfx", CorsConfig { origin: OriginPolicy::Exact("https://pfx.test".into()), ..CorsConfig::default() }).unwrap();
  let _d2 = rate_limit::register_prefix(&ctx, "/pfx", RateLimitConfig { max: 2, window_ms: 60_000, ..RateLimitConfig::default() }).unwrap();
  let _d3 = etag::register_prefix(&ctx, "/pfx", EtagConfig::default()).unwrap();

  text_route(&srv, &ctx, "GET", "/pfx/a", "pfx-body");
  text_route(&srv, &ctx, "GET", "/pfx2", "pfx2-body");

  let r_pfx = send(&srv, TestRequest::get("/pfx/a").header("origin", "https://pfx.test")).await;
  assert_eq!(r_pfx.status(), 200);
  assert_eq!(r_pfx.header("access-control-allow-origin").as_deref(), Some("https://pfx.test"));
  assert_eq!(r_pfx.header("x-ratelimit-limit").as_deref(), Some("2"));
  assert!(r_pfx.header("etag").is_some());

  let r_pfx2 = send(&srv, TestRequest::get("/pfx2").header("origin", "https://pfx.test")).await;
  assert_eq!(r_pfx2.status(), 200);
  assert_eq!(r_pfx2.header("access-control-allow-origin"), None);
  assert_eq!(r_pfx2.header("x-ratelimit-limit"), None);
  assert_eq!(r_pfx2.header("etag"), None);

  // 3. ServerIntercept::path auto-scopes register() calls.
  let scoped_ctx = ctx.intercept::<Server>(ServerIntercept { path: Some("/sub".into()), ..Default::default() });
  let _s1 = cors::register(&scoped_ctx, CorsConfig { origin: OriginPolicy::Exact("https://sub.test".into()), ..CorsConfig::default() }).unwrap();
  let _s2 = etag::register(&scoped_ctx, EtagConfig::default()).unwrap();
  text_route(&srv, &scoped_ctx, "GET", "/ping", "sub-pong");

  let r_sub = send(&srv, TestRequest::get("/sub/ping").header("origin", "https://sub.test")).await;
  assert_eq!(r_sub.status(), 200);
  assert_eq!(r_sub.header("access-control-allow-origin").as_deref(), Some("https://sub.test"));
  assert!(r_sub.header("etag").is_some());

  let r_open2 = send(&srv, TestRequest::get("/open").header("origin", "https://sub.test")).await;
  assert_eq!(r_open2.header("access-control-allow-origin"), None);
  assert_eq!(r_open2.header("etag"), None);

  dispose(&ctx).await;
}

#[cfg(feature = "cors")]
#[tokio::test]
async fn route_group_with_cors_handles_preflight_options_for_allowed_and_disallowed_origins() {
  use cordis_server::middleware::cors::{CorsConfig, OriginPolicy};

  let (ctx, srv) = start_no_comp().await;
  let api = srv.group(&ctx, "/cors-api").with_cors(CorsConfig { origin: OriginPolicy::Exact("https://app.test".into()), ..CorsConfig::default() }).unwrap();
  api
    .post_async("/items", |_req, res| async move {
      res.text("created");
      Ok(())
    })
    .unwrap();

  let dyn_api = srv.group(&ctx, "/dyn-cors").with_cors_origin(CorsConfig::default(), |origin, _req| origin == "https://partner.test").unwrap();
  dyn_api
    .get_async("/data", |_req, res| async move {
      res.text("ok");
      Ok(())
    })
    .unwrap();

  text_route(&srv, &ctx, "GET", "/plain", "plain");

  // Allowed preflight OPTIONS on RouteGroup::with_cors -> 204 with CORS headers.
  let ok_pre = send(&srv, TestRequest::new("OPTIONS", "/cors-api/items").header("origin", "https://app.test").header("access-control-request-method", "POST")).await;
  assert_eq!(ok_pre.status(), 204);
  assert_eq!(ok_pre.header("access-control-allow-origin").as_deref(), Some("https://app.test"));
  assert!(ok_pre.header("access-control-allow-methods").is_some());

  // Disallowed preflight OPTIONS on RouteGroup::with_cors -> 403 without ACAO.
  let bad_pre = send(&srv, TestRequest::new("OPTIONS", "/cors-api/items").header("origin", "https://evil.test").header("access-control-request-method", "POST")).await;
  assert_eq!(bad_pre.status(), 403);
  assert_eq!(bad_pre.header("access-control-allow-origin"), None);

  // RouteGroup::with_cors_origin preflight OPTIONS.
  let dyn_ok = send(&srv, TestRequest::new("OPTIONS", "/dyn-cors/data").header("origin", "https://partner.test").header("access-control-request-method", "GET")).await;
  assert_eq!(dyn_ok.status(), 204);
  assert_eq!(dyn_ok.header("access-control-allow-origin").as_deref(), Some("https://partner.test"));

  let dyn_bad = send(&srv, TestRequest::new("OPTIONS", "/dyn-cors/data").header("origin", "https://other.test").header("access-control-request-method", "GET")).await;
  assert_eq!(dyn_bad.status(), 403);

  // Route without CORS still gets normal 204 + Allow header without CORS headers.
  let plain_opt = send(&srv, TestRequest::new("OPTIONS", "/plain").header("origin", "https://app.test").header("access-control-request-method", "GET")).await;
  assert_eq!(plain_opt.status(), 204);
  assert!(plain_opt.header("allow").is_some());
  assert_eq!(plain_opt.header("access-control-allow-origin"), None);

  dispose(&ctx).await;
}

#[tokio::test]
async fn server_start_with_prebound_tcp_and_unix_listeners() {
  // 1. Pre-bound TCP listener.
  let tcp_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
  let expected_addr = tcp_listener.local_addr().unwrap();
  let ctx = Context::new();
  let srv = Server::start_with_tcp_listener(&ctx, ServerConfig::default(), tcp_listener).await.unwrap();
  assert_eq!(srv.port(), expected_addr.port());
  assert_eq!(srv.local_addr(), Some(expected_addr));
  text_route(&srv, &ctx, "GET", "/hello", "prebound-tcp");
  let res = send_get(&srv, "/hello").await;
  assert_eq!(res.status(), 200);
  assert_eq!(res.text(), "prebound-tcp");
  dispose(&ctx).await;

  // 2. Pre-bound Unix listener (Unix only) must serve requests and NOT unlink the socket on close.
  #[cfg(unix)]
  {
    struct SocketFileGuard(std::path::PathBuf);
    impl Drop for SocketFileGuard {
      fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
      }
    }
    let sock_guard = SocketFileGuard(std::env::temp_dir().join(format!("cordis-prebound-{}-{}.sock", std::process::id(), expected_addr.port())));
    let sock_path = &sock_guard.0;
    let _ = std::fs::remove_file(sock_path);
    let unix_listener = std::os::unix::net::UnixListener::bind(sock_path).unwrap();
    let uctx = Context::new();
    let usrv = Server::start_with_unix_listener(&uctx, ServerConfig::default(), unix_listener).await.unwrap();
    assert_eq!(usrv.unix_socket(), sock_path.to_str());
    text_route(&usrv, &uctx, "GET", "/unix", "prebound-unix");

    let mut stream = tokio::net::UnixStream::connect(sock_path).await.unwrap();
    stream.write_all(b"GET /unix HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await.unwrap();
    let mut raw = Vec::new();
    timed(stream.read_to_end(&mut raw), "pre-bound unix response").await.unwrap();
    let text = String::from_utf8_lossy(&raw);
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "unexpected unix response: {text}");
    assert!(text.ends_with("prebound-unix"), "unexpected unix body: {text}");

    dispose(&uctx).await;
  }
}

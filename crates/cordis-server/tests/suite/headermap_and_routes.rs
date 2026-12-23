use std::sync::Arc;

use crate::common::{TempDirGuard, TestRequest, send, start_server};
use cordis_core::Context;
use cordis_server::http::decode_percent_lenient;
use cordis_server::{BodyLimit, Headers, Request, RouteOptions, Server, ServerConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[test]
fn headers_multi_value_case_insensitivity_and_sanitization() {
  let mut h = Headers::new();
  h.append("Set-Cookie", "a=1; Path=/");
  h.append("set-cookie", "b=2; HttpOnly");
  h.append("SET-COOKIE", "c=3");

  assert!(h.has("set-cookie"));
  assert!(h.has("Set-Cookie"));
  assert_eq!(h.get_all("SET-COOKIE"), vec!["a=1; Path=/", "b=2; HttpOnly", "c=3"]);
  assert_eq!(h.get("set-cookie").as_deref(), Some("a=1; Path=/, b=2; HttpOnly, c=3"));

  // `set` replaces all previous values for the header
  h.set("Set-Cookie", "only=1");
  assert_eq!(h.get_all("set-cookie"), vec!["only=1"]);
  assert_eq!(h.get("set-cookie").as_deref(), Some("only=1"));

  // Control characters (\r, \n, NUL) are stripped from values while preserving \t
  h.set("X-Clean", "ok\r\nX-Injected: evil\0\tend");
  assert_eq!(h.get("x-clean").as_deref(), Some("okX-Injected: evil\tend"));
  h.append("X-Clean", "second\r\nline\0");
  assert_eq!(h.get_all("x-clean"), vec!["okX-Injected: evil\tend", "secondline"]);

  // Invalid header names with control characters or empty name are ignored
  h.set("bad\r\nname", "value");
  h.append("bad\0name", "value");
  h.set("", "value");
  assert!(!h.has("bad\r\nname"));
  assert!(!h.has("bad\0name"));
  assert!(!h.has(""));

  // `delete` removes all values case-insensitively
  h.delete("X-CLEAN");
  assert!(!h.has("x-clean"));
  assert!(h.get("x-clean").is_none());
  assert!(h.get_all("x-clean").is_empty());
}

#[tokio::test]
async fn live_ntex_multi_value_headers_borrowing_and_sanitization() {
  let ctx = Context::new();
  let cfg = ServerConfig { host: "127.0.0.1".into(), port: 0, ..ServerConfig::default() };
  let server = Server::start(&ctx, cfg).await.unwrap();
  let port = server.port();

  server
    .get(
      &ctx,
      "/headers",
      Arc::new(|req, res, _next| {
        Box::pin(async move {
          // Request::headers() borrows without cloning
          assert!(std::ptr::eq(req.headers(), req.headers()));
          let vals = req.headers().get_all("x-multi").join("|");
          res.append_header("set-cookie", "first=1; Path=/").append_header("set-cookie", "second=2; HttpOnly").set_header("x-sanitized", "safe\r\nX-Injected: pwned\0-end").text(vals);
          Ok(None)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
  stream.write_all(b"GET /headers HTTP/1.1\r\nHost: localhost\r\nX-Multi: alpha\r\nX-Multi: beta\r\nConnection: close\r\n\r\n").await.unwrap();
  let mut raw = Vec::new();
  stream.read_to_end(&mut raw).await.unwrap();
  let text = String::from_utf8_lossy(&raw);

  assert!(text.starts_with("HTTP/1.1 200"), "response: {text}");
  let (head, body) = text.split_once("\r\n\r\n").unwrap();
  assert_eq!(body, "alpha|beta");

  let lower = head.to_ascii_lowercase();
  assert!(lower.contains("set-cookie: first=1; path=/"), "head: {head}");
  assert!(lower.contains("set-cookie: second=2; httponly"), "head: {head}");
  assert!(lower.contains("x-sanitized: safex-injected: pwned-end"), "head: {head}");
  assert!(!lower.contains("\r\nx-injected:"), "header injection must not occur: {head}");

  server.close().await;
}

#[tokio::test]
async fn dynamic_route_and_prefix_unregistration_preserves_order() {
  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;

  fn make_step(label: &'static str, terminal: bool) -> cordis_server::HttpMiddleware {
    Arc::new(move |_req, res, next| {
      Box::pin(async move {
        res.append_header("x-trace", label);
        if terminal {
          res.text(label);
          Ok(None)
        } else {
          next().await
        }
      })
    })
  }

  // Static path: 3 routes, unregister middle, then first, then last
  let r1 = server.get(&ctx, "/items", make_step("r1", false), RouteOptions::new()).unwrap();
  let r2 = server.get(&ctx, "/items", make_step("r2", false), RouteOptions::new()).unwrap();
  let r3 = server.get(&ctx, "/items", make_step("r3", true), RouteOptions::new()).unwrap();

  let resp = send(&server, TestRequest::get("/items")).await;
  assert_eq!(resp.status(), 200);
  assert_eq!(resp.headers().get_all("x-trace"), vec!["r1", "r2", "r3"]);

  r2.dispose();
  let resp = send(&server, TestRequest::get("/items")).await;
  assert_eq!(resp.status(), 200);
  assert_eq!(resp.headers().get_all("x-trace"), vec!["r1", "r3"]);

  r1.dispose();
  let resp = send(&server, TestRequest::get("/items")).await;
  assert_eq!(resp.status(), 200);
  assert_eq!(resp.headers().get_all("x-trace"), vec!["r3"]);

  r3.dispose();
  let resp = send(&server, TestRequest::get("/items")).await;
  assert_eq!(resp.status(), 404);

  // Wildcard path: 3 routes, unregister middle, verify registration order preserved
  let w1 = server.get(&ctx, "/files/*rest", make_step("w1", false), RouteOptions::new()).unwrap();
  let w2 = server.get(&ctx, "/files/*rest", make_step("w2", false), RouteOptions::new()).unwrap();
  let w3 = server.get(&ctx, "/files/*rest", make_step("w3", true), RouteOptions::new()).unwrap();

  w2.dispose();
  let resp = send(&server, TestRequest::get("/files/a/b")).await;
  assert_eq!(resp.status(), 200);
  assert_eq!(resp.headers().get_all("x-trace"), vec!["w1", "w3"]);
  w1.dispose();
  w3.dispose();

  // Prefix fallbacks: longest prefix first, reverse-registration order within same prefix
  let root1 = server.prefix_fallback(&ctx, "/", make_step("root1", true), RouteOptions::new()).unwrap();
  let root2 = server.prefix_fallback(&ctx, "/", make_step("root2", false), RouteOptions::new()).unwrap();
  let api1 = server.prefix_fallback(&ctx, "/api", make_step("api1", false), RouteOptions::new()).unwrap();
  let api2 = server.prefix_fallback(&ctx, "/api", make_step("api2", false), RouteOptions::new()).unwrap();
  let api3 = server.prefix_fallback(&ctx, "/api", make_step("api3", false), RouteOptions::new()).unwrap();

  let resp = send(&server, TestRequest::get("/api/v1/test")).await;
  assert_eq!(resp.status(), 404);
  assert_eq!(resp.text(), "root1");
  assert_eq!(resp.headers().get_all("x-trace"), vec!["api3", "api2", "api1", "root2", "root1"]);

  // Unregister middle /api and newest /api and newest /
  api2.dispose();
  api3.dispose();
  root2.dispose();

  let resp = send(&server, TestRequest::get("/api/v1/test")).await;
  assert_eq!(resp.status(), 404);
  assert_eq!(resp.text(), "root1");
  assert_eq!(resp.headers().get_all("x-trace"), vec!["api1", "root1"]);

  api1.dispose();
  root1.dispose();
  let resp = send(&server, TestRequest::get("/api/v1/test")).await;
  assert_eq!(resp.status(), 404);
  assert!(resp.headers().get_all("x-trace").is_empty());
  ctx.fiber().dispose().await.unwrap();
}

#[cfg(feature = "static-files")]
#[tokio::test]
async fn static_files_rejects_malformed_percent_encoding_and_lenient_decoder_preserves_literals() {
  use cordis_server::static_files::{self, StaticConfig};

  // Verify decode_percent_lenient preserves +, &, =, malformed escapes, UTF-8, lossy replacement, and zero-copy fast path
  assert!(matches!(decode_percent_lenient("plain-ascii"), std::borrow::Cow::Borrowed("plain-ascii")));
  assert_eq!(decode_percent_lenient("hello%20world"), "hello world");
  assert_eq!(decode_percent_lenient("a+b%20c&d=e"), "a+b c&d=e");
  assert_eq!(decode_percent_lenient("caf%C3%A9%20%f0%9f%9a%80"), "café 🚀");
  assert!(matches!(decode_percent_lenient("bad%"), std::borrow::Cow::Borrowed("bad%")));
  assert!(matches!(decode_percent_lenient("bad%2"), std::borrow::Cow::Borrowed("bad%2")));
  assert!(matches!(decode_percent_lenient("bad%ZZ"), std::borrow::Cow::Borrowed("bad%ZZ")));
  assert_eq!(decode_percent_lenient("bad%2gok%21"), "bad%2gok!");
  assert_eq!(decode_percent_lenient("raw%FFend"), "raw\u{FFFD}end");

  let tmp = TempDirGuard::new("cordis-percent-test");
  let dir = tmp.path();
  std::fs::write(dir.join("hello world.txt"), b"valid-percent").unwrap();

  let ctx = Context::new();
  let fs = cordis_fs::Fs::new();
  let _mount = fs.mount("file:///", Arc::new(cordis_fs::LocalFs::new())).unwrap();
  ctx.provide(Arc::new(fs)).unwrap();
  let server = start_server(&ctx, ServerConfig::default()).await;

  let handle = static_files::register(&ctx, StaticConfig { root: dir.to_string_lossy().into_owned(), fallthrough: false, ..StaticConfig::default() }).unwrap();

  // Valid percent-encoding succeeds
  let ok = send(&server, TestRequest::get("/hello%20world.txt")).await;
  assert_eq!(ok.status(), 200);
  assert_eq!(ok.body(), b"valid-percent");

  // Malformed percent-encodings are strictly rejected with 400
  for bad in ["/%2", "/%ZZ", "/hello%2gworld.txt", "/%FF"] {
    let r = send(&server, TestRequest::get(bad)).await;
    assert_eq!(r.status(), 400, "expected 400 for {bad}");
  }

  // With fallthrough: true, malformed percent-encoding falls through to next route
  handle.dispose();
  static_files::register(&ctx, StaticConfig { root: dir.to_string_lossy().into_owned(), fallthrough: true, ..StaticConfig::default() }).unwrap();
  server
    .get(
      &ctx,
      "/*rest",
      Arc::new(|_req, res, _next| {
        Box::pin(async move {
          res.text("fell-through");
          Ok(None)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  // With fallthrough: true, invalid UTF-8 percent-encoding (%FF) falls through to next route,
  // while malformed percent syntax (%ZZ) is rejected at the transport layer with 400.
  let ft = send(&server, TestRequest::get("/%FF")).await;
  assert_eq!(ft.status(), 200);
  assert_eq!(ft.text(), "fell-through");

  let malformed = send(&server, TestRequest::get("/%ZZ")).await;
  assert_eq!(malformed.status(), 400);

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn tcp_and_inject_reject_malformed_request_targets_with_400() {
  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;

  server
    .all(
      &ctx,
      "/*rest",
      Arc::new(|req, res, _| {
        Box::pin(async move {
          res.text(format!("{} {}", req.method(), req.url()));
          Ok(None)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  let bad_cases = [("GET", "/a%zz"), ("GET", "/a%2"), ("GET", "/a#frag"), ("GET", "*"), ("GET", "http://user@example.com/"), ("GET", "example.com:443")];

  // Real TCP requests rejected by ntex request-target validation with 400
  for (method, target) in bad_cases {
    let resp = send(&server, TestRequest::new(method, target)).await;
    assert_eq!(resp.status(), 400, "TCP expected 400 for {method} {target}");
  }

  // Matching Request::from_incoming validation via Server::inject rejects with 400
  for (method, target) in bad_cases {
    let resp = server.inject(Request::new(method, target, Headers::new(), None, BodyLimit::default())).await;
    assert_eq!(resp.status, 400, "inject expected 400 for {method} {target}");
  }

  // Valid unnormalized target reaches handler unchanged on both TCP and inject
  let tcp_ok = send(&server, TestRequest::get("/%41/../b?x=%7e")).await;
  assert_eq!(tcp_ok.status(), 200);
  assert_eq!(tcp_ok.text(), "GET /%41/../b?x=%7e");

  let inj_ok = server.inject(Request::new("GET", "/%41/../b?x=%7e", Headers::new(), None, BodyLimit::default())).await;
  assert_eq!(inj_ok.status, 200);

  // OPTIONS * is valid on both TCP and inject
  let tcp_opt = send(&server, TestRequest::new("OPTIONS", "*")).await;
  assert_ne!(tcp_opt.status(), 400);

  let inj_opt = server.inject(Request::new("OPTIONS", "*", Headers::new(), None, BodyLimit::default())).await;
  assert_ne!(inj_opt.status, 400);

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn method_partitioned_routing_preserves_405_and_compiled_cors() {
  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;

  #[cfg(feature = "cors")]
  {
    use cordis_server::cors::{self, CorsConfig, OriginPolicy};
    cors::register(
      &ctx,
      CorsConfig {
        origin: OriginPolicy::List(vec!["https://app.example".into(), "https://admin.example".into()]),
        methods: vec!["GET".into(), "POST".into()],
        allowed_headers: Some(vec!["Authorization".into(), "Content-Type".into()]),
        exposed_headers: vec!["X-Request-Id".into(), "X-Total".into()],
        credentials: true,
        max_age: Some(600),
        preflight_continue: false,
        options_success_status: 204,
      },
    )
    .unwrap();
  }

  server
    .get(
      &ctx,
      "/items/:id",
      Arc::new(|req, res, _| {
        Box::pin(async move {
          res.text(format!("get:{}", req.param("id").unwrap_or_default()));
          Ok(None)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  server
    .post(
      &ctx,
      "/items/:id",
      Arc::new(|req, res, _| {
        Box::pin(async move {
          res.text(format!("post:{}", req.param("id").unwrap_or_default()));
          Ok(None)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  // Method-partitioned GET, POST, HEAD, and 405 DELETE
  let r_get = send(&server, TestRequest::get("/items/9").header("origin", "https://app.example")).await;
  assert_eq!(r_get.status(), 200);
  assert_eq!(r_get.text(), "get:9");
  #[cfg(feature = "cors")]
  {
    assert_eq!(r_get.headers().get("access-control-allow-origin").as_deref(), Some("https://app.example"));
    assert_eq!(r_get.headers().get("access-control-expose-headers").as_deref(), Some("X-Request-Id, X-Total"));
  }

  let r_head = send(&server, TestRequest::new("HEAD", "/items/9")).await;
  assert_eq!(r_head.status(), 200);

  let r_del = send(&server, TestRequest::new("DELETE", "/items/9")).await;
  assert_eq!(r_del.status(), 405);
  assert_eq!(r_del.headers().get("allow").as_deref(), Some("GET, HEAD, POST"));

  #[cfg(feature = "cors")]
  {
    let preflight = send(&server, TestRequest::new("OPTIONS", "/items/9").header("origin", "https://admin.example").header("access-control-request-method", "POST")).await;
    assert_eq!(preflight.status(), 204);
    assert_eq!(preflight.headers().get("access-control-allow-methods").as_deref(), Some("GET, POST"));
    assert_eq!(preflight.headers().get("access-control-allow-headers").as_deref(), Some("Authorization, Content-Type"));
    assert_eq!(preflight.headers().get("access-control-max-age").as_deref(), Some("600"));
  }

  ctx.fiber().dispose().await.unwrap();
}

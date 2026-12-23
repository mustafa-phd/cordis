#![forbid(unsafe_code)]

mod common;

use std::sync::Arc;

use common::{TestRequest, send, start_server};
use cordis_core::Context;
use cordis_server::{BodyLimit, Headers, Request, RouteOptions, ServerConfig};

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

use std::sync::Arc;
#[cfg(feature = "cors")]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicBool, Ordering};

use bytes::Bytes;
#[cfg(feature = "cors")]
use cordis_server::cors::{self, CorsConfig, OriginPolicy};
#[cfg(feature = "forwarded")]
use cordis_server::forwarded::{ForwardedHeaderPolicy, TrustProxyConfig};
#[cfg(feature = "rate-limit")]
use cordis_server::rate_limit::{self, RateLimitConfig};
use cordis_server::{BodyLimit, FinalizedBody, Request, RouteOptions, Server, ServerIntercept, TrailingSlashPolicy};
use futures_util::StreamExt;
use tokio::sync::{Notify, mpsc};

#[cfg(feature = "cors")]
use crate::common::{TestRequest, send};
use crate::common::{dispose, get_sync, ok_route, send_raw, start_default, start_with, text_route};

#[cfg(feature = "forwarded")]
fn body_text(body: FinalizedBody) -> String {
  match body {
    FinalizedBody::Bytes(b) => String::from_utf8_lossy(&b).into_owned(),
    FinalizedBody::Empty => String::new(),
    _ => panic!("expected buffered body"),
  }
}

#[cfg(feature = "cors")]
#[tokio::test]
async fn cors_credentials_never_reflects_request_headers_and_disallowed_preflight_blocks_downstream() {
  let (ctx, srv) = start_default().await;
  let downstream_hits = Arc::new(AtomicUsize::new(0));
  let hits = Arc::clone(&downstream_hits);
  srv
    .wrap(&ctx, move |_req, _res, next| {
      let hits = Arc::clone(&hits);
      async move {
        hits.fetch_add(1, Ordering::SeqCst);
        next.run().await
      }
    })
    .unwrap();
  cors::register(&ctx, CorsConfig { origin: OriginPolicy::Exact("https://app.example".into()), credentials: true, allowed_headers: None, ..CorsConfig::default() }).unwrap();
  let route_hits = Arc::new(AtomicUsize::new(0));
  let rh = Arc::clone(&route_hits);
  srv
    .on(&ctx, "POST", "/secret", move |_req, res| {
      let rh = Arc::clone(&rh);
      async move {
        rh.fetch_add(1, Ordering::SeqCst);
        res.text("ok");
        Ok(())
      }
    })
    .unwrap();

  // Allowed origin with credentials: true & allowed_headers: None must NOT reflect request headers
  let allowed = send(
    &srv,
    TestRequest::options("/secret").header("origin", "https://app.example").header("access-control-request-method", "POST").header("access-control-request-headers", "authorization, x-api-key"),
  )
  .await;
  assert_eq!(allowed.status, 204);
  allowed.assert_headers(&[("access-control-allow-origin", Some("https://app.example")), ("access-control-allow-credentials", Some("true")), ("access-control-allow-headers", None)]);
  assert!(allowed.has_vary("origin"));
  assert!(!allowed.has_vary("access-control-request-headers"));
  assert_eq!(downstream_hits.load(Ordering::SeqCst), 0);
  assert_eq!(route_hits.load(Ordering::SeqCst), 0);

  // Disallowed origin preflight must be rejected with 403 and NEVER reach downstream handlers or auto-OPTIONS
  let denied =
    send(&srv, TestRequest::options("/secret").header("origin", "https://evil.example").header("access-control-request-method", "POST").header("access-control-request-headers", "authorization"))
      .await;
  assert_eq!(denied.status, 403);
  denied.assert_headers(&[
    ("access-control-allow-origin", None),
    ("access-control-allow-credentials", None),
    ("access-control-allow-methods", None),
    ("access-control-allow-headers", None),
    ("allow", None),
  ]);
  assert!(denied.has_vary("origin"));
  assert_eq!(downstream_hits.load(Ordering::SeqCst), 0);
  assert_eq!(route_hits.load(Ordering::SeqCst), 0);
  dispose(&ctx).await;

  // Disallowed preflight also blocks downstream even when preflight_continue: true
  let (ctx2, srv2) = start_default().await;
  let hits2 = Arc::new(AtomicUsize::new(0));
  let h2 = Arc::clone(&hits2);
  cors::register(
    &ctx2,
    CorsConfig {
      origin: OriginPolicy::Exact("https://app.example".into()),
      credentials: true,
      allowed_headers: Some(vec!["content-type".into(), "x-csrf".into()]),
      preflight_continue: true,
      ..CorsConfig::default()
    },
  )
  .unwrap();
  srv2
    .on(&ctx2, "OPTIONS", "/secret", move |_req, res| {
      let h2 = Arc::clone(&h2);
      async move {
        h2.fetch_add(1, Ordering::SeqCst);
        res.status(200).text("leaked");
        Ok(())
      }
    })
    .unwrap();

  let denied2 = send(&srv2, TestRequest::options("/secret").header("origin", "https://evil.example").header("access-control-request-method", "DELETE")).await;
  assert_eq!(denied2.status, 403);
  assert_eq!(hits2.load(Ordering::SeqCst), 0);

  // Explicit allowed_headers works with credentials: true
  let ok2 =
    send(&srv2, TestRequest::options("/secret").header("origin", "https://app.example").header("access-control-request-method", "POST").header("access-control-request-headers", "content-type")).await;
  assert_eq!(ok2.status, 200);
  assert_eq!(ok2.header("access-control-allow-headers").as_deref(), Some("content-type, x-csrf"));
  assert_eq!(ok2.header("access-control-allow-credentials").as_deref(), Some("true"));
  assert_eq!(hits2.load(Ordering::SeqCst), 1);
  dispose(&ctx2).await;
}

#[tokio::test]
async fn streaming_response_holds_active_guard_for_concurrency_and_shutdown_drain() {
  let (ctx, srv) = start_with(|c| {
    c.max_concurrent_requests = 1;
    c.close_timeout_ms = Some(5_000);
  })
  .await;
  ok_route(&srv, &ctx, "/ping");

  let (tx, rx) = mpsc::channel::<Result<Bytes, cordis_server::ServerError>>(4);
  let rx = Arc::new(tokio::sync::Mutex::new(Some(rx)));
  srv
    .on(&ctx, "GET", "/stream", move |_req, res| {
      let rx = Arc::clone(&rx);
      async move {
        let ch = rx.lock().await.take().expect("single stream request");
        let stream = futures_util::stream::unfold(ch, |mut ch| async move { ch.recv().await.map(|item| (item, ch)) });
        res.status(200).stream(Box::pin(stream));
        Ok(())
      }
    })
    .unwrap();

  // Start streaming response via inject; ActiveGuard must stay alive until stream completes or drops
  let resp = srv.inject(Request::get("/stream")).await;
  assert_eq!(resp.status, 200);
  let FinalizedBody::Stream { stream: mut body_stream, .. } = resp.body else {
    panic!("expected streaming body");
  };

  // While stream is open, max_concurrent_requests = 1 rejects concurrent requests with 503
  assert_eq!(srv.inject(Request::get("/ping")).await.status, 503);

  // Send first chunk and read it; stream is still open so slot remains occupied
  tx.send(Ok(Bytes::from_static(b"chunk1"))).await.unwrap();
  let first = body_stream.next().await.unwrap().unwrap();
  assert_eq!(first.as_ref(), b"chunk1");
  assert_eq!(srv.inject(Request::get("/ping")).await.status, 503);

  // Dropping the stream early must release the ActiveGuard immediately
  drop(body_stream);
  drop(tx);
  assert_eq!(srv.inject(Request::get("/ping")).await.status, 200);
  dispose(&ctx).await;

  // Verify graceful shutdown drain waits for an active streaming response to finish
  let (ctx2, srv2) = start_with(|c| {
    c.max_concurrent_requests = 2;
    c.close_timeout_ms = Some(5_000);
  })
  .await;
  let (tx2, rx2) = mpsc::channel::<Result<Bytes, cordis_server::ServerError>>(4);
  let rx2 = Arc::new(tokio::sync::Mutex::new(Some(rx2)));
  srv2
    .on(&ctx2, "GET", "/drain", move |_req, res| {
      let rx2 = Arc::clone(&rx2);
      async move {
        let ch = rx2.lock().await.take().expect("single drain request");
        let stream = futures_util::stream::unfold(ch, |mut ch| async move { ch.recv().await.map(|item| (item, ch)) });
        res.status(200).stream(Box::pin(stream));
        Ok(())
      }
    })
    .unwrap();

  let resp2 = srv2.inject(Request::get("/drain")).await;
  let FinalizedBody::Stream { stream: mut drain_stream, .. } = resp2.body else {
    panic!("expected streaming body");
  };

  let close_done = Arc::new(Notify::new());
  let close_done_flag = Arc::new(AtomicBool::new(false));
  let close_done_task = Arc::clone(&close_done);
  let close_flag_task = Arc::clone(&close_done_flag);
  let srv2_close = srv2.clone();
  let close_handle = tokio::spawn(async move {
    srv2_close.close().await;
    close_flag_task.store(true, Ordering::SeqCst);
    close_done_task.notify_one();
  });

  // Yield several times: close() must still be waiting on the active stream
  for _ in 0..8 {
    tokio::task::yield_now().await;
  }
  assert!(!close_done_flag.load(Ordering::SeqCst), "shutdown must wait for active streaming response");

  // Finish the stream and confirm close() completes cleanly
  tx2.send(Ok(Bytes::from_static(b"done"))).await.unwrap();
  drop(tx2);
  let chunk = drain_stream.next().await.unwrap().unwrap();
  assert_eq!(chunk.as_ref(), b"done");
  assert!(drain_stream.next().await.is_none());
  drop(drain_stream);

  close_handle.await.unwrap();
  assert!(close_done_flag.load(Ordering::SeqCst));
  dispose(&ctx2).await;
}

#[cfg(feature = "forwarded")]
#[tokio::test]
async fn forwarded_header_precedence_and_spoofing_protection() {
  let loopback_ip: std::net::IpAddr = "127.0.0.1".parse().unwrap();
  let trust_loopback = || TrustProxyConfig::Ranges(vec!["loopback".into()]);
  let inspect = |srv: &Server, ctx: &cordis_core::Context| {
    get_sync(srv, ctx, "/who", |req, res| {
      let ip = req.client_ip().map_or_else(String::new, |ip| ip.to_string());
      res.text(format!("{ip}|{}|{}", req.scheme(), req.host().unwrap_or("")));
      Ok(())
    });
  };

  // 1. Forwarded without valid `for=` must NOT spoof scheme or host; duplicate params fail closed;
  //    empty rightmost hop in X-Forwarded-* must NOT leak leftmost spoofed values.
  let (ctx, srv) = start_with(|c| {
    c.trust_proxy = trust_loopback();
  })
  .await;
  inspect(&srv, &ctx);

  let no_for = srv.inject(Request::get("/who").with_remote_ip(loopback_ip).with_header("host", "real.example").with_header("forwarded", "proto=https;host=evil.example")).await;
  assert_eq!(body_text(no_for.body), "127.0.0.1|http|real.example");

  let dup_params = srv
    .inject(
      Request::get("/who")
        .with_remote_ip(loopback_ip)
        .with_header("host", "real.example")
        .with_header("forwarded", "for=203.0.113.1;for=198.51.100.2;proto=http;proto=https;host=a.example;host=evil.example"),
    )
    .await;
  assert_eq!(body_text(dup_params.body), "127.0.0.1|http|real.example");

  let empty_right_hop = srv
    .inject(
      Request::get("/who")
        .with_remote_ip(loopback_ip)
        .with_header("host", "real.example")
        .with_header("x-forwarded-for", "203.0.113.9")
        .with_header("x-forwarded-host", "evil.example, ")
        .with_header("x-forwarded-proto", "https, "),
    )
    .await;
  assert_eq!(body_text(empty_right_hop.body), "203.0.113.9|http|real.example");
  dispose(&ctx).await;

  // 2. ForwardedHeaderPolicy matrix (ForwardedFirst, XForwardedFirst, ForwardedOnly, XForwardedOnly)
  for (policy, expected_both, expected_xff_only, expected_fwd_only) in [
    (ForwardedHeaderPolicy::ForwardedFirst, "198.51.100.1|https|fwd.example", "203.0.113.5|https|xff.example", "198.51.100.1|https|fwd.example"),
    (ForwardedHeaderPolicy::XForwardedFirst, "203.0.113.5|https|xff.example", "203.0.113.5|https|xff.example", "198.51.100.1|https|fwd.example"),
    (ForwardedHeaderPolicy::ForwardedOnly, "198.51.100.1|https|fwd.example", "127.0.0.1|http|real.example", "198.51.100.1|https|fwd.example"),
    (ForwardedHeaderPolicy::XForwardedOnly, "203.0.113.5|https|xff.example", "203.0.113.5|https|xff.example", "127.0.0.1|http|real.example"),
  ] {
    let (ctx, srv) = start_with(|c| {
      c.trust_proxy = trust_loopback();
      c.forwarded_headers = policy;
    })
    .await;
    inspect(&srv, &ctx);

    let both = srv
      .inject(
        Request::get("/who")
          .with_remote_ip(loopback_ip)
          .with_header("host", "real.example")
          .with_header("forwarded", "for=198.51.100.1;proto=https;host=fwd.example")
          .with_header("x-forwarded-for", "203.0.113.5")
          .with_header("x-forwarded-proto", "https")
          .with_header("x-forwarded-host", "xff.example"),
      )
      .await;
    assert_eq!(body_text(both.body), expected_both, "both headers failed for {policy:?}");

    let xff_only = srv
      .inject(
        Request::get("/who")
          .with_remote_ip(loopback_ip)
          .with_header("host", "real.example")
          .with_header("x-forwarded-for", "203.0.113.5")
          .with_header("x-forwarded-proto", "https")
          .with_header("x-forwarded-host", "xff.example"),
      )
      .await;
    assert_eq!(body_text(xff_only.body), expected_xff_only, "xff-only failed for {policy:?}");

    let fwd_only = srv.inject(Request::get("/who").with_remote_ip(loopback_ip).with_header("host", "real.example").with_header("forwarded", "for=198.51.100.1;proto=https;host=fwd.example")).await;
    assert_eq!(body_text(fwd_only.body), expected_fwd_only, "fwd-only failed for {policy:?}");
    dispose(&ctx).await;
  }

  // 3. RateLimitConfig respects forwarded_headers policy (XForwardedOnly blocks Forwarded key spoofing)
  #[cfg(feature = "rate-limit")]
  {
    let (ctx, srv) = start_default().await;
    rate_limit::register(&ctx, RateLimitConfig { max: 1, window_ms: 60_000, trust_proxy: trust_loopback(), forwarded_headers: ForwardedHeaderPolicy::XForwardedOnly, ..RateLimitConfig::default() })
      .unwrap();
    ok_route(&srv, &ctx, "/rl");

    let r1 = srv.inject(Request::get("/rl").with_remote_ip(loopback_ip).with_header("x-forwarded-for", "203.0.113.77").with_header("forwarded", "for=198.51.100.1")).await;
    assert_eq!(r1.status, 200);
    // Changing Forwarded must NOT bypass the rate limit when policy is XForwardedOnly
    let r2 = srv.inject(Request::get("/rl").with_remote_ip(loopback_ip).with_header("x-forwarded-for", "203.0.113.77").with_header("forwarded", "for=198.51.100.2")).await;
    assert_eq!(r2.status, 429);
    dispose(&ctx).await;
  }
}

#[tokio::test]
async fn trailing_slash_policy_ignore_strict_and_redirect() {
  // 1. Ignore (default)
  let (ctx, srv) = start_default().await;
  text_route(&srv, &ctx, "GET", "/users", "users");
  assert_eq!(srv.inject(Request::get("/users")).await.status, 200);
  assert_eq!(srv.inject(Request::get("/users/")).await.status, 200);
  dispose(&ctx).await;

  // 2. Strict (non-root routes are canonicalized without trailing slash; trailing-slash requests return 404)
  let (ctx, srv) = start_with(|c| {
    c.trailing_slash = TrailingSlashPolicy::Strict;
  })
  .await;
  text_route(&srv, &ctx, "GET", "/", "root");
  text_route(&srv, &ctx, "GET", "/users", "users");
  text_route(&srv, &ctx, "GET", "/items/", "items");
  assert_eq!(srv.inject(Request::get("/")).await.status, 200);
  assert_eq!(srv.inject(Request::get("/users")).await.status, 200);
  assert_eq!(srv.inject(Request::get("/users/")).await.status, 404);
  assert_eq!(srv.inject(Request::get("/items")).await.status, 200);
  assert_eq!(srv.inject(Request::get("/items/")).await.status, 404);
  dispose(&ctx).await;

  // 3. Redirect (308 Permanent Redirect preserving method & query string)
  let (ctx, srv) = start_with(|c| {
    c.trailing_slash = TrailingSlashPolicy::Redirect;
  })
  .await;
  text_route(&srv, &ctx, "GET", "/", "root");
  text_route(&srv, &ctx, "GET", "/users", "users");
  text_route(&srv, &ctx, "POST", "/users", "created");
  text_route(&srv, &ctx, "GET", "/items/", "items");
  get_sync(&srv, &ctx, "/orgs/:id", |req, res| {
    res.text(format!("org:{}", req.param("id").unwrap_or("")));
    Ok(())
  });

  // Root is unaffected
  assert_eq!(srv.inject(Request::get("/")).await.status, 200);
  // Canonical paths succeed directly
  assert_eq!(srv.inject(Request::get("/users")).await.status, 200);
  assert_eq!(srv.inject(Request::get("/items")).await.status, 200);

  // Trailing slash stripped with query preservation
  let r1 = srv.inject(Request::get("/users/?a=1&b=2")).await;
  assert_eq!(r1.status, 308);
  assert_eq!(r1.headers.get("location"), Some("/users?a=1&b=2"));

  // Empty query string omitted cleanly
  let r2 = srv.inject(Request::get("/users/?")).await;
  assert_eq!(r2.status, 308);
  assert_eq!(r2.headers.get("location"), Some("/users"));

  // POST gets 308 (method-preserving)
  let r3 = srv.inject(Request::post("/users/")).await;
  assert_eq!(r3.status, 308);
  assert_eq!(r3.headers.get("location"), Some("/users"));

  // Route registered as "/items/" is canonicalized to "/items", so "/items/?x=1" redirects to "/items?x=1"
  let r4 = srv.inject(Request::get("/items/?x=1")).await;
  assert_eq!(r4.status, 308);
  assert_eq!(r4.headers.get("location"), Some("/items?x=1"));

  // Dynamic parameter routes redirect cleanly
  let r5 = srv.inject(Request::get("/orgs/42/")).await;
  assert_eq!(r5.status, 308);
  assert_eq!(r5.headers.get("location"), Some("/orgs/42"));

  // Nonexistent routes still return 404 (no redirect)
  let r6 = srv.inject(Request::get("/missing/")).await;
  assert_eq!(r6.status, 404);
  assert!(r6.headers.get("location").is_none());
  dispose(&ctx).await;
}

#[tokio::test]
async fn server_intercept_route_overrides_public_url_and_options_204() {
  let (ctx, srv) = start_default().await;

  // Nested intercepts: parent sets /api + route overrides, child sets /v1 + overrides one route
  let parent_ctx = ctx.intercept::<Server>(
    ServerIntercept::default()
      .with_path("/api")
      .with_route("GET /items", RouteOptions::new().with_meta("tier", "parent").name("list_items"))
      .with_route("POST /items", RouteOptions::new().with_body_limit(BodyLimit::Bytes(8))),
  );
  let child_ctx = parent_ctx.intercept::<Server>(ServerIntercept::default().with_path("/v1").with_route("GET /items", RouteOptions::new().with_meta("tier", "child")));

  // public_url_for reflects intercept path prefix
  let base_url = srv.public_url();
  assert_eq!(srv.public_url_for(&parent_ctx), format!("{base_url}/api"));
  assert_eq!(srv.public_url_for(&child_ctx), format!("{base_url}/api/v1"));

  // Register routes on child_ctx: GET /items gets merged metadata (tier=child) + parent name (list_items),
  // POST /items gets body_limit = 8 bytes from parent intercept.
  let _get_handle = srv
    .on(&child_ctx, "GET", "/items", |_req, res| async move {
      res.text("items");
      Ok(())
    })
    .unwrap();
  let get_desc = srv.routes().into_iter().find(|r| r.name() == Some("list_items")).expect("GET /api/v1/items route with intercept name override");
  assert_eq!(get_desc.pattern.full_pattern(), "/api/v1/items");
  assert_eq!(get_desc.options.metadata.get("tier"), Some(&cordis_server::RouteOptionValue::String("child".into())));

  srv
    .on(&child_ctx, "POST", "/items", |req, res| async move {
      let body = req.body_bytes().await?;
      res.text(format!("len:{}", body.len()));
      Ok(())
    })
    .unwrap();

  assert_eq!(srv.inject(Request::get("/api/v1/items")).await.status, 200);
  // POST /api/v1/items enforces body_limit override (8 bytes)
  assert_eq!(srv.inject(Request::post("/api/v1/items").with_body(Bytes::from_static(b"12345678"))).await.status, 200);
  assert_eq!(srv.inject(Request::post("/api/v1/items").with_body(Bytes::from_static(b"123456789"))).await.status, 413);

  // Standard OPTIONS returns 204 with Allow header
  let opt = srv.inject(Request::options("/api/v1/items")).await;
  assert_eq!(opt.status, 204);
  let allow = opt.headers.get("allow").unwrap_or_default();
  assert!(allow.contains("GET") && allow.contains("POST") && allow.contains("OPTIONS"));

  let opt_star = srv.inject(Request::options("*")).await;
  assert_eq!(opt_star.status, 204);
  assert!(opt_star.headers.get("allow").is_some());
  dispose(&ctx).await;

  // Explicit config.public_url appends intercept path prefix without double slashes
  let (ctx2, srv2) = start_with(|c| {
    c.public_url = Some("https://cdn.example.com/base/".into());
  })
  .await;
  let sub_ctx = ctx2.intercept::<Server>(ServerIntercept::default().with_path("/api"));
  assert_eq!(srv2.public_url(), "https://cdn.example.com/base");
  assert_eq!(srv2.public_url_for(&sub_ctx), "https://cdn.example.com/base/api");
  dispose(&ctx2).await;

  // Live TCP sanity check
  let (ctx3, srv3) = start_with(|c| {
    c.max_concurrent_requests = 1;
  })
  .await;
  ok_route(&srv3, &ctx3, "/ok");
  let raw_ping = format!("GET /ok HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n", srv3.port());
  let raw_resp = String::from_utf8_lossy(&send_raw(&srv3, raw_ping.as_bytes()).await).into_owned();
  assert!(raw_resp.starts_with("HTTP/1.1 200"));
  dispose(&ctx3).await;
}

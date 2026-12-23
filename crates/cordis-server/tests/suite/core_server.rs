use std::sync::Arc;

use crate::common::{TestRequest, send, start_server};
use cordis_core::Context;
use cordis_server::cookie::{CookieOptions, SameSite, format_set_cookie};
use cordis_server::http::{format_http_date, is_fresh};
use cordis_server::sse::SseEvent;
use cordis_server::{
  BodyLimit, CompressionConfig, ErrorFormat, Headers, HttpError, HttpRequestEnvelope, HttpResponseData, HttpResponseEnvelope, RouteOptions, RoutePatternDescriptor, Server, ServerConfig, ServerError,
  ServerErrorEvent, ServerIntercept, ServerRequestEvent,
};
use futures_util::stream;

#[tokio::test]
async fn routing_params_wildcards_chaining_and_disposal() {
  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;

  // Middleware chaining via next()
  server
    .get(
      &ctx,
      "/users/:id",
      Arc::new(|_req, res, next| {
        Box::pin(async move {
          res.set_header("x-mw", "passed");
          next().await
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  let route = server
    .get(
      &ctx,
      "/users/:id",
      Arc::new(|req, res, _next| {
        Box::pin(async move {
          let id = req.params().get("id").unwrap_or_default().to_owned();
          assert!(req.params().get("missing").is_none());
          let q = req.query().iter().find(|(k, _)| k == "tab").map(|(_, v)| v.as_str()).unwrap_or("none");
          res.text(format!("user={id};tab={q}"));
          Ok(None)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  server
    .get(
      &ctx,
      "/files/*rest",
      Arc::new(|req, res, _next| {
        Box::pin(async move {
          let rest = req.params().get("rest").unwrap_or_default().to_owned();
          assert!(req.params().get("other").is_none());
          res.text(rest);
          Ok(None)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  let r = send(&server, TestRequest::new("GET", "/users/a%20b?tab=profile")).await;
  assert_eq!(r.status, 200);
  assert_eq!(r.headers().get("x-mw").as_deref(), Some("passed"));
  assert_eq!(String::from_utf8_lossy(&r.body), "user=a b;tab=profile");

  // HEAD falls back to GET and strips body
  let head = send(&server, TestRequest::new("HEAD", "/users/42")).await;
  assert_eq!(head.status, 200);
  assert!(head.body.is_empty());

  // Wildcard match
  let wc = send(&server, TestRequest::new("GET", "/files/docs/a/b.txt")).await;
  assert_eq!(wc.status, 200);
  assert_eq!(String::from_utf8_lossy(&wc.body), "docs/a/b.txt");

  // 404 on unknown route
  let nf = send(&server, TestRequest::new("GET", "/missing")).await;
  assert_eq!(nf.status, 404);

  // Explicit disposal removes handler
  route.dispose();
  let after = send(&server, TestRequest::new("GET", "/users/1")).await;
  assert_eq!(after.status, 404);

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn extractors_json_form_cookies_and_body_limits() {
  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;

  server
    .post(
      &ctx,
      "/json",
      Arc::new(|req, res, _| {
        Box::pin(async move {
          let v: serde_json::Value = req.json().await?;
          res.json(&serde_json::json!({ "echo": v }))?;
          Ok(None)
        })
      }),
      RouteOptions::new().with_body_limit(BodyLimit::Bytes(64)),
    )
    .unwrap();

  server
    .post(
      &ctx,
      "/form",
      Arc::new(|req, res, _| {
        Box::pin(async move {
          let pairs = req.form().await?;
          res.json(&pairs)?;
          Ok(None)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  // Valid JSON
  let ok = send(&server, TestRequest::new("POST", "/json").header("content-type", "application/json").body(br#"{"a":1}"#.to_vec())).await;
  assert_eq!(ok.status, 200);
  assert!(String::from_utf8_lossy(&ok.body).contains(r#""a":1"#));

  // Invalid JSON -> 400
  let bad = send(&server, TestRequest::new("POST", "/json").body(b"{bad".to_vec())).await;
  assert_eq!(bad.status, 400);

  // Per-route body limit -> 413
  let big = send(&server, TestRequest::new("POST", "/json").body(vec![b'x'; 128])).await;
  assert_eq!(big.status, 413);

  // URL-encoded form
  let form = send(&server, TestRequest::new("POST", "/form").header("content-type", "application/x-www-form-urlencoded").body(b"name=alice&role=admin".to_vec())).await;
  assert_eq!(form.status, 200);
  assert!(String::from_utf8_lossy(&form.body).contains("alice"));

  // Wrong content-type -> 415
  let wrong_ct = send(&server, TestRequest::new("POST", "/form").header("content-type", "text/plain").body(b"a=1".to_vec())).await;
  assert_eq!(wrong_ct.status, 415);

  // Set-Cookie validation
  let set_hdr = format_set_cookie("sid", "sid-123", &CookieOptions::new()).unwrap();
  assert!(set_hdr.contains("HttpOnly") && set_hdr.contains("SameSite=Lax"));
  assert!(format_set_cookie("sid", "val", &CookieOptions { same_site: Some(SameSite::None), secure: false, ..CookieOptions::default() }).is_err());

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn compression_sse_etag_security_headers_and_error_formats() {
  let ctx = Context::new();
  let cfg = ServerConfig { error_format: ErrorFormat::ProblemDetails, compression: CompressionConfig { enabled: true, threshold: 32, ..CompressionConfig::default() }, ..ServerConfig::default() };
  let server = start_server(&ctx, cfg).await;

  server
    .get(
      &ctx,
      "/compress",
      Arc::new(|_, res, _| {
        Box::pin(async move {
          res.set_header("etag", "\"abc\"").text("compressible-payload-".repeat(20));
          Ok(None)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  server
    .get(
      &ctx,
      "/events",
      Arc::new(|_, res, _| {
        Box::pin(async move {
          let ev1 = SseEvent::new().event("ping")?.id("1")?.data("line1\nline2");
          res.sse(stream::iter(vec![Ok::<_, ServerError>(ev1)]));
          Ok(None)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  server
    .get(
      &ctx,
      "/panic",
      Arc::new(|_, _, _| {
        Box::pin(async move {
          panic!("boom");
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  // Dynamic gzip compression + ETag weakening + Vary + security headers + request id
  let gz = send(&server, TestRequest::new("GET", "/compress").header("accept-encoding", "gzip")).await;
  assert_eq!(gz.status, 200);
  assert_eq!(gz.headers().get("content-encoding").as_deref(), Some("gzip"));
  assert_eq!(gz.headers().get("etag").as_deref(), Some("W/\"abc\""));
  assert!(gz.headers().get("vary").unwrap_or_default().contains("Accept-Encoding"));
  assert_eq!(gz.headers().get("x-content-type-options").as_deref(), Some("nosniff"));
  assert!(gz.headers().has("x-request-id"));

  // SSE stream (must not be compressed)
  let sse = send(&server, TestRequest::new("GET", "/events").header("accept-encoding", "gzip")).await;
  assert_eq!(sse.status, 200);
  assert!(sse.headers().get("content-encoding").is_none());
  assert_eq!(String::from_utf8_lossy(&sse.body), "event: ping\nid: 1\ndata: line1\ndata: line2\n\n");
  assert!(SseEvent::new().event("bad\nname").is_err());

  // Panic isolation + RFC 9457 ProblemDetails
  let pan = send(&server, TestRequest::new("GET", "/panic")).await;
  assert_eq!(pan.status, 500);
  assert_eq!(pan.headers().get("content-type").as_deref(), Some("application/problem+json"));
  let pan_body = String::from_utf8_lossy(&pan.body);
  assert!(pan_body.contains("panicked") && pan_body.contains("boom"));

  // Conditional freshness helper
  let mut hdrs = Headers::new();
  hdrs.set("if-none-match", "W/\"abc\"");
  assert!(is_fresh(&hdrs, Some("\"abc\""), None));
  assert!(format_http_date(0).as_deref() == Some("Thu, 01 Jan 1970 00:00:00 GMT"));

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn wasm_routes_and_graceful_closing_503() {
  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;

  // Typed & binary postcard WASM routes
  server
    .register_typed_wasm_route(
      &ctx,
      "GET",
      "/wasm-typed/:id",
      Arc::new(|env: HttpRequestEnvelope| {
        Box::pin(async move {
          Ok(HttpResponseEnvelope { status: 200, status_text: "OK".into(), headers: vec![("x-wasm".into(), "typed".into())], body: env.params.get("id").cloned().unwrap_or_default().into_bytes() })
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  server
    .register_wasm_route(
      &ctx,
      "POST",
      "/wasm-bin",
      Arc::new(|raw| {
        Box::pin(async move {
          let req = HttpRequestEnvelope::from_postcard(&raw)?;
          let resp = HttpResponseEnvelope { status: 200, status_text: "OK".into(), headers: vec![], body: req.body };
          resp.to_postcard().map_err(ServerError::from)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  let wt = send(&server, TestRequest::new("GET", "/wasm-typed/hello")).await;
  assert_eq!(wt.status, 200);
  assert_eq!(wt.headers().get("x-wasm").as_deref(), Some("typed"));
  assert_eq!(wt.body, b"hello");

  let wb = send(&server, TestRequest::new("POST", "/wasm-bin").body(b"binary-echo".to_vec())).await;
  assert_eq!(wb.status, 200);
  assert_eq!(wb.body, b"binary-echo");

  // While an in-flight request holds close() open, new requests receive 503
  let started = Arc::new(tokio::sync::Notify::new());
  let release = Arc::new(tokio::sync::Notify::new());
  let started_h = Arc::clone(&started);
  let release_h = Arc::clone(&release);
  server
    .get(
      &ctx,
      "/hold",
      Arc::new(move |_, res, _| {
        let s = Arc::clone(&started_h);
        let r = Arc::clone(&release_h);
        Box::pin(async move {
          s.notify_one();
          r.notified().await;
          res.text("released");
          Ok(None)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  let srv_hold = server.clone();
  let hold_task = tokio::spawn(async move { send(&srv_hold, TestRequest::get("/hold")).await });
  started.notified().await;

  let srv_close = server.clone();
  let close_task = tokio::spawn(async move { srv_close.close().await });

  let closed = tokio::time::timeout(std::time::Duration::from_secs(2), async {
    loop {
      tokio::task::yield_now().await;
      let resp = send(&server, TestRequest::new("GET", "/wasm-typed/x")).await;
      if resp.status == 503 {
        return resp;
      }
    }
  })
  .await
  .expect("server did not enter closing 503 state in time");
  assert_eq!(closed.status, 503);

  release.notify_one();
  assert_eq!(hold_task.await.unwrap().status, 200);
  close_task.await.unwrap();

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn real_tcp_server_roundtrip_and_custom_error() {
  let ctx = Context::new();
  let server = Server::start(&ctx, ServerConfig::new(0)).await.unwrap();
  server.get(&ctx, "/ping", Arc::new(|_, _, _| Box::pin(async move { Ok(Some(HttpResponseData::text(200, "pong"))) })), RouteOptions::new()).unwrap();
  server.get(&ctx, "/err", Arc::new(|_, _, _| Box::pin(async move { Err(HttpError::new(409, Some("conflict")).into()) })), RouteOptions::new()).unwrap();

  let http = cordis_http::Http::register(&ctx, Default::default()).unwrap();
  let r = http.get(format!("{}/ping", server.public_url())).send().await.unwrap();
  assert_eq!(r.status, 200);
  assert_eq!(r.text().await.unwrap(), "pong");

  let e = http.get(format!("{}/err", server.public_url())).send().await.unwrap();
  assert_eq!(e.status, 409);

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn method_not_allowed_405_with_allow_header_and_acl_hiding() {
  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig { error_format: ErrorFormat::ProblemDetails, ..ServerConfig::default() }).await;

  server.get(&ctx, "/items", Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "list"))) })), RouteOptions::new()).unwrap();
  server.get(&ctx, "/multi", Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "get"))) })), RouteOptions::new()).unwrap();
  server.post(&ctx, "/multi", Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(201, "post"))) })), RouteOptions::new()).unwrap();
  server.all(&ctx, "/any", Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "any"))) })), RouteOptions::new()).unwrap();

  // GET-only path rejects POST/PUT/DELETE with 405 and Allow: GET, HEAD
  for method in ["POST", "PUT", "DELETE"] {
    let r = send(&server, TestRequest::new(method, "/items")).await;
    assert_eq!(r.status, 405);
    assert_eq!(r.headers().get("allow").as_deref(), Some("GET, HEAD"));
    assert_eq!(r.headers().get("content-type").as_deref(), Some("application/problem+json"));
  }

  // Multiple registered methods yield sorted deduplicated Allow header
  let multi = send(&server, TestRequest::new("DELETE", "/multi")).await;
  assert_eq!(multi.status, 405);
  assert_eq!(multi.headers().get("allow").as_deref(), Some("GET, HEAD, POST"));

  // Catch-all ALL route is not rejected with 405
  let any = send(&server, TestRequest::new("PATCH", "/any")).await;
  assert_eq!(any.status, 200);

  // Unregistered path returns 404 with no Allow header
  let nf = send(&server, TestRequest::new("POST", "/unknown")).await;
  assert_eq!(nf.status, 404);
  assert!(nf.headers().get("allow").is_none());

  // ACL-disallowed host receives 404 with no Allow header (no route existence leak)
  #[cfg(feature = "acl")]
  {
    use cordis_server::acl::{self, AclConfig, AllowedHosts};
    let acl_ctx = Context::new();
    let acl_server = start_server(&acl_ctx, ServerConfig::default()).await;
    acl::register(&acl_ctx, AclConfig { allowed_hosts: Some(AllowedHosts::List(vec!["allowed.example".into()])), deny_hosts: vec![] }).unwrap();
    acl_server.get(&acl_ctx, "/private", Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "ok"))) })), RouteOptions::new()).unwrap();

    let blocked = send(&acl_server, TestRequest::new("POST", "/private").header("host", "evil.example")).await;
    assert_eq!(blocked.status, 404);
    assert!(blocked.headers().get("allow").is_none());

    let allowed = send(&acl_server, TestRequest::new("POST", "/private").header("host", "allowed.example")).await;
    assert_eq!(allowed.status, 405);
    assert_eq!(allowed.headers().get("allow").as_deref(), Some("GET, HEAD"));

    acl_ctx.fiber().dispose().await.unwrap();
  }

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn per_route_timeout_ms_overrides_server_default_and_middleware() {
  use std::sync::atomic::{AtomicBool, Ordering};

  assert_eq!(RouteOptions::default().timeout_ms, None);
  assert_eq!(RouteOptions::new().with_timeout_ms(250).timeout_ms, Some(250));

  let ctx = Context::new();
  let saw_error_event = Arc::new(AtomicBool::new(false));
  let flag = Arc::clone(&saw_error_event);
  ctx
    .events()
    .on_cascade_async::<ServerErrorEvent, _>(
      move |p, next| {
        let flag = Arc::clone(&flag);
        Box::pin(async move {
          if matches!(p.error, ServerError::Http(ref e) if e.status == 408) {
            flag.store(true, Ordering::SeqCst);
          }
          next().await
        })
      },
      Default::default(),
    )
    .unwrap();

  // Pre-route middleware that pends indefinitely when x-slow-mw header is set
  ctx
    .events()
    .on_cascade_async::<ServerRequestEvent, _>(
      |p, next| {
        Box::pin(async move {
          if p.req.header("x-slow-mw").is_some() {
            futures_util::future::pending::<()>().await;
          }
          next().await
        })
      },
      Default::default(),
    )
    .unwrap();

  let server = Server::start(&ctx, ServerConfig { port: 0, request_timeout_ms: 40, error_format: ErrorFormat::ProblemDetails, ..ServerConfig::default() }).await.unwrap();

  // Default inherits server 40ms -> times out on pending future
  server
    .get(
      &ctx,
      "/default-slow",
      Arc::new(|_, _, _| {
        Box::pin(async {
          futures_util::future::pending::<()>().await;
          Ok(Some(HttpResponseData::text(200, "late")))
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  // Tightened 15ms timeout -> times out on pending future
  server
    .get(
      &ctx,
      "/tight",
      Arc::new(|_, _, _| {
        Box::pin(async {
          futures_util::future::pending::<()>().await;
          Ok(Some(HttpResponseData::text(200, "late")))
        })
      }),
      RouteOptions::new().with_timeout_ms(15),
    )
    .unwrap();

  // Relaxed 5000ms timeout -> survives past 40ms global timeout via Notify gate
  let relaxed_entered = Arc::new(tokio::sync::Notify::new());
  let relaxed_release = Arc::new(tokio::sync::Notify::new());
  let re = Arc::clone(&relaxed_entered);
  let rr = Arc::clone(&relaxed_release);
  server
    .get(
      &ctx,
      "/relaxed",
      Arc::new(move |_, _, _| {
        let re = Arc::clone(&re);
        let rr = Arc::clone(&rr);
        Box::pin(async move {
          re.notify_one();
          rr.notified().await;
          Ok(Some(HttpResponseData::text(200, "relaxed-ok")))
        })
      }),
      RouteOptions::new().with_timeout_ms(5_000),
    )
    .unwrap();

  // Disabled timeout (0) -> survives past 40ms global timeout via Notify gate
  let unlim_entered = Arc::new(tokio::sync::Notify::new());
  let unlim_release = Arc::new(tokio::sync::Notify::new());
  let ue = Arc::clone(&unlim_entered);
  let ur = Arc::clone(&unlim_release);
  server
    .get(
      &ctx,
      "/unlimited",
      Arc::new(move |_, _, _| {
        let ue = Arc::clone(&ue);
        let ur = Arc::clone(&ur);
        Box::pin(async move {
          ue.notify_one();
          ur.notified().await;
          Ok(Some(HttpResponseData::text(200, "unlimited-ok")))
        })
      }),
      RouteOptions::new().with_timeout_ms(0),
    )
    .unwrap();

  let r_def = send(&server, TestRequest::get("/default-slow")).await;
  assert_eq!(r_def.status, 408);
  assert_eq!(r_def.headers().get("content-type").as_deref(), Some("application/problem+json"));
  assert!(saw_error_event.load(Ordering::SeqCst));

  let r_tight = send(&server, TestRequest::get("/tight")).await;
  assert_eq!(r_tight.status, 408);

  // Hold /relaxed open while /default-slow actually hits the 40ms global timeout
  let srv_rel = server.clone();
  let rel_task = tokio::spawn(async move { send(&srv_rel, TestRequest::get("/relaxed")).await });
  relaxed_entered.notified().await;
  assert_eq!(send(&server, TestRequest::get("/default-slow")).await.status, 408);
  relaxed_release.notify_one();
  let r_relaxed = rel_task.await.unwrap();
  assert_eq!(r_relaxed.status, 200);
  assert_eq!(r_relaxed.text(), "relaxed-ok");

  // Hold /unlimited open while /default-slow actually hits the 40ms global timeout
  let srv_unl = server.clone();
  let unl_task = tokio::spawn(async move { send(&srv_unl, TestRequest::get("/unlimited")).await });
  unlim_entered.notified().await;
  assert_eq!(send(&server, TestRequest::get("/default-slow")).await.status, 408);
  unlim_release.notify_one();
  let r_unlim = unl_task.await.unwrap();
  assert_eq!(r_unlim.status, 200);
  assert_eq!(r_unlim.text(), "unlimited-ok");

  // Pre-route ServerRequestEvent middleware still bounded by global timeout
  let r_mw = send(&server, TestRequest::get("/unlimited").header("x-slow-mw", "1")).await;
  assert_eq!(r_mw.status, 408);

  // Verify live ntex HTTP server uses the exact same per-route timeout pipeline
  let http = cordis_http::Http::register(&ctx, Default::default()).unwrap();
  let http_unlim = http.clone();
  let url_unlim = format!("{}/unlimited", server.public_url());
  let live_task = tokio::spawn(async move { http_unlim.get(url_unlim).send().await.unwrap() });
  unlim_entered.notified().await;
  assert_eq!(send(&server, TestRequest::get("/default-slow")).await.status, 408);
  unlim_release.notify_one();
  let live_ok = live_task.await.unwrap();
  assert_eq!(live_ok.status, 200);
  assert_eq!(live_ok.text().await.unwrap(), "unlimited-ok");

  let live_408 = http.get(format!("{}/default-slow", server.public_url())).send().await.unwrap();
  assert_eq!(live_408.status, 408);

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn prefix_scoped_fallbacks_cascading_hooks_disposal_and_wasm() {
  let ctx = Context::new();
  let server = Server::start(&ctx, ServerConfig::new(0)).await.unwrap();

  // Normal route that falls through without finalizing
  server.get(&ctx, "/fallthrough", Arc::new(|_, _, next| Box::pin(async move { next().await })), RouteOptions::new()).unwrap();

  // GET-only route to verify 405 takes precedence over fallbacks
  server.get(&ctx, "/api/only-get", Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "ok"))) })), RouteOptions::new()).unwrap();

  // Root fallback (default 404 when status not explicitly changed)
  let _root_fb = server
    .fallback(
      &ctx,
      Arc::new(|req, res, _| {
        Box::pin(async move {
          if req.path() == "/custom-ok" {
            res.status(200).text("custom-200");
          } else {
            res.text(format!("root-fb:{}", req.path()));
          }
          Ok(None)
        })
      }),
    )
    .unwrap();

  // /api group fallback with pre_handler and on_send hooks
  let api = server
    .group(&ctx, "/api")
    .pre_handler(|_req, res| {
      Box::pin(async move {
        res.set_header("x-api-pre", "yes");
        Ok(None)
      })
    })
    .on_send(|_req, res| {
      Box::pin(async move {
        res.set_header("x-api-send", "yes");
        Ok(())
      })
    });
  let _api_fb = api
    .fallback(Arc::new(|req, res, _| {
      Box::pin(async move {
        res.text(format!("api-fb:{}", req.path()));
        Ok(None)
      })
    }))
    .unwrap();

  // Nested /api/v1 fallback that cascades on /api/v1/pass
  let v1 = api.group("/v1");
  let v1_fb = v1
    .fallback(Arc::new(|req, res, _| {
      Box::pin(async move {
        if req.path() == "/api/v1/pass" {
          return Ok(None);
        }
        res.text(format!("v1-fb:{}", req.path()));
        Ok(None)
      })
    }))
    .unwrap();

  // WASM typed fallback under /wasm-scope
  let wasm_group = server.group(&ctx, "/wasm-scope");
  let _wasm_fb = wasm_group
    .fallback_typed_wasm(Arc::new(|env: HttpRequestEnvelope| {
      Box::pin(
        async move { Ok(HttpResponseEnvelope { status: 404, status_text: "Not Found".into(), headers: vec![("x-wasm-fb".into(), "1".into())], body: format!("wasm-fb:{}", env.path).into_bytes() }) },
      )
    }))
    .unwrap();

  // Longest prefix wins (/api/v1) and executes group hooks
  let r_v1 = send(&server, TestRequest::get("/api/v1/missing")).await;
  assert_eq!(r_v1.status, 404);
  assert_eq!(r_v1.text(), "v1-fb:/api/v1/missing");
  assert_eq!(r_v1.headers().get("x-api-pre").as_deref(), Some("yes"));
  assert_eq!(r_v1.headers().get("x-api-send").as_deref(), Some("yes"));

  // Unfinalized nested fallback cascades to parent /api fallback
  let r_pass = send(&server, TestRequest::get("/api/v1/pass")).await;
  assert_eq!(r_pass.status, 404);
  assert_eq!(r_pass.text(), "api-fb:/api/v1/pass");

  // Segment boundary safety: /api-other does NOT match /api
  let r_seg = send(&server, TestRequest::get("/api-other")).await;
  assert_eq!(r_seg.status, 404);
  assert_eq!(r_seg.text(), "root-fb:/api-other");
  assert!(r_seg.headers().has("x-request-id"));
  assert_eq!(r_seg.headers().get("x-content-type-options").as_deref(), Some("nosniff"));

  // Custom status from fallback
  let r_200 = send(&server, TestRequest::get("/custom-ok")).await;
  assert_eq!(r_200.status, 200);
  assert_eq!(r_200.text(), "custom-200");

  // Matched route that falls through without finalizing invokes fallback
  let r_ft = send(&server, TestRequest::get("/fallthrough")).await;
  assert_eq!(r_ft.status, 404);
  assert_eq!(r_ft.text(), "root-fb:/fallthrough");

  // 405 takes precedence over prefix fallback
  let r_405 = send(&server, TestRequest::post("/api/only-get")).await;
  assert_eq!(r_405.status, 405);
  assert_eq!(r_405.headers().get("allow").as_deref(), Some("GET, HEAD"));

  // WASM fallback works
  let r_wasm = send(&server, TestRequest::get("/wasm-scope/anything")).await;
  assert_eq!(r_wasm.status, 404);
  assert_eq!(r_wasm.headers().get("x-wasm-fb").as_deref(), Some("1"));
  assert_eq!(r_wasm.text(), "wasm-fb:/wasm-scope/anything");

  // Disposing v1 fallback restores /api fallback for /api/v1/*
  v1_fb.dispose();
  let r_after_dispose = send(&server, TestRequest::get("/api/v1/missing")).await;
  assert_eq!(r_after_dispose.status, 404);
  assert_eq!(r_after_dispose.text(), "api-fb:/api/v1/missing");

  // Routes exclude all fallback handlers
  assert_eq!(server.routes().len(), 2);
  assert_eq!(server.http_routes().len(), 2);

  // Live ntex TCP roundtrip hits prefix fallback
  let http = cordis_http::Http::register(&ctx, Default::default()).unwrap();
  let live = http.get(format!("{}/api/live-miss", server.public_url())).send().await.unwrap();
  assert_eq!(live.status, 404);
  assert_eq!(live.text().await.unwrap(), "api-fb:/api/live-miss");

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn server_intercept_concatenates_nested_prefixes_and_populates_descriptor() {
  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;

  let api_ctx = ctx.intercept::<Server>(ServerIntercept { path: Some("/api".into()) });
  let v1_ctx = api_ctx.intercept::<Server>(ServerIntercept { path: Some("/v1/".into()) });

  server
    .get(
      &v1_ctx,
      "/items/:id",
      Arc::new(|req, res, _| {
        Box::pin(async move {
          let id = req.params().get("id").unwrap_or_default().to_owned();
          res.text(format!("item:{id}"));
          Ok(None)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  let routes = server.routes();
  assert_eq!(routes.len(), 1);
  let RoutePatternDescriptor::Pattern { ref prefix, ref pattern, ref full_pattern } = routes[0].pattern;
  assert_eq!(prefix, "/api/v1");
  assert_eq!(pattern, "/items/:id");
  assert_eq!(full_pattern, "/api/v1/items/:id");

  let ok = send(&server, TestRequest::get("/api/v1/items/42")).await;
  assert_eq!(ok.status, 200);
  assert_eq!(ok.text(), "item:42");

  let unprefixed = send(&server, TestRequest::get("/items/42")).await;
  assert_eq!(unprefixed.status, 404);

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn sse_retry_comment_and_keepalive_heartbeats() {
  use cordis_server::sse::{SseEvent, SseKeepAlive};
  use futures_util::stream;
  use std::time::Duration;

  // Wire encoding for retry and comment
  let frame = SseEvent::new().comment("welcome").unwrap().retry(Duration::from_millis(2500)).event("update").unwrap().id("7").unwrap().data("hello").into_bytes();
  assert_eq!(&frame[..], b":welcome\nretry: 2500\nevent: update\nid: 7\ndata: hello\n\n");

  // Reject \r and \n in SseEvent::comment and SseKeepAlive::text
  assert!(SseEvent::new().comment("bad\ncomment").is_err());
  assert!(SseEvent::new().comment("bad\rcomment").is_err());
  assert!(SseKeepAlive::new().text("bad\nping").is_err());
  assert!(SseKeepAlive::new().text("bad\rping").is_err());

  let ctx = Context::new();
  let server = Server::start(&ctx, ServerConfig { compression: CompressionConfig::disabled(), ..ServerConfig::default() }).await.unwrap();

  // Round-trip SSE with retry + comment parsed via cordis-http
  server
    .get(
      &ctx,
      "/sse-basic",
      Arc::new(|_, res, _| {
        Box::pin(async move {
          let ev = SseEvent::new().comment("ignored-comment")?.retry(Duration::from_millis(3000)).event("tick")?.id("1")?.data("payload");
          res.sse(stream::iter([Ok::<_, ServerError>(ev)]));
          Ok(None)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  // Keep-alive idle heartbeat emission + clean stream termination (Notify-gated, zero sleep)
  let send_second = Arc::new(tokio::sync::Notify::new());
  let send_second_h = Arc::clone(&send_second);
  server
    .get(
      &ctx,
      "/sse-ka",
      Arc::new(move |_, res, _| {
        let gate = Arc::clone(&send_second_h);
        Box::pin(async move {
          let (tx, mut rx) = tokio::sync::mpsc::channel::<Result<SseEvent, ServerError>>(4);
          tokio::spawn(async move {
            let _ = tx.send(Ok(SseEvent::new().data("first"))).await;
            gate.notified().await;
            let _ = tx.send(Ok(SseEvent::new().data("second"))).await;
          });
          let ka = SseKeepAlive::new().interval(Duration::from_millis(25)).text("hb")?;
          res.sse_with_keepalive(stream::poll_fn(move |cx| rx.poll_recv(cx)), ka);
          Ok(None)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  // Timer reset on real events: Notify-paced events with 2s keep-alive emit zero heartbeats
  let next_reset_ev = Arc::new(tokio::sync::Notify::new());
  let next_reset_ev_h = Arc::clone(&next_reset_ev);
  server
    .get(
      &ctx,
      "/sse-reset",
      Arc::new(move |_, res, _| {
        let gate = Arc::clone(&next_reset_ev_h);
        Box::pin(async move {
          let (tx, mut rx) = tokio::sync::mpsc::channel::<Result<SseEvent, ServerError>>(4);
          tokio::spawn(async move {
            for i in 0..3 {
              gate.notified().await;
              let _ = tx.send(Ok(SseEvent::new().data(format!("e{i}")))).await;
            }
          });
          let ka = SseKeepAlive::new().interval(Duration::from_secs(2)).text("should-not-fire")?;
          res.sse_with_keepalive(stream::poll_fn(move |cx| rx.poll_recv(cx)), ka);
          Ok(None)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  // Duration::ZERO delegates safely to Response::sse without panicking
  server
    .get(
      &ctx,
      "/sse-zero",
      Arc::new(|_, res, _| {
        Box::pin(async move {
          let ka = SseKeepAlive::new().interval(Duration::ZERO).event(SseEvent::new().data("unused"));
          res.sse_with_keepalive(stream::iter([Ok::<_, ServerError>(SseEvent::new().data("zero-ok"))]), ka);
          Ok(None)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  // Verify live SSE response headers and wire format (retry, event, id, data, comment)
  let http = cordis_http::Http::register(&ctx, Default::default()).unwrap();
  let basic = http.get(format!("{}/sse-basic", server.public_url())).send().await.unwrap();
  assert_eq!(basic.status, 200);
  assert_eq!(basic.headers.get("content-type"), Some("text/event-stream"));
  assert_eq!(basic.headers.get("cache-control"), Some("no-cache"));
  let basic_text = basic.text().await.unwrap();
  assert_eq!(basic_text, ":ignored-comment\nretry: 3000\nevent: tick\nid: 1\ndata: payload\n\n");

  // Verify idle heartbeat frames appear between first and second events and stream terminates cleanly
  let mut ka_stream = tokio::net::TcpStream::connect(("127.0.0.1", server.port())).await.unwrap();
  tokio::io::AsyncWriteExt::write_all(&mut ka_stream, format!("GET /sse-ka HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n", server.port()).as_bytes()).await.unwrap();
  let mut ka_raw = Vec::new();
  let mut ka_buf = [0u8; 1024];
  let mut released = false;
  tokio::time::timeout(Duration::from_secs(5), async {
    loop {
      let n = tokio::io::AsyncReadExt::read(&mut ka_stream, &mut ka_buf).await.unwrap();
      if n == 0 {
        break;
      }
      ka_raw.extend_from_slice(&ka_buf[..n]);
      if !released {
        let s = String::from_utf8_lossy(&ka_raw);
        if s.contains("data: first\n\n") && s.contains(":hb\n\n") {
          released = true;
          send_second.notify_one();
        }
      }
    }
  })
  .await
  .expect("SSE keep-alive stream timed out");
  let ka_text = String::from_utf8_lossy(&ka_raw);
  assert!(ka_text.contains("HTTP/1.1 200"), "unexpected status: {ka_text:?}");
  assert!(ka_text.contains("data: first\n\n"), "missing first event: {ka_text:?}");
  assert!(ka_text.contains(":hb\n\n"), "missing keep-alive heartbeat: {ka_text:?}");
  assert!(ka_text.contains("data: second\n\n"), "missing second event: {ka_text:?}");

  // Verify real events reset the keep-alive timer with Notify-paced delivery
  let mut reset_stream = tokio::net::TcpStream::connect(("127.0.0.1", server.port())).await.unwrap();
  tokio::io::AsyncWriteExt::write_all(&mut reset_stream, format!("GET /sse-reset HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n", server.port()).as_bytes()).await.unwrap();
  let mut reset_raw = Vec::new();
  let mut reset_buf = [0u8; 1024];
  let mut sent_idx = 0usize;
  next_reset_ev.notify_one();
  tokio::time::timeout(Duration::from_secs(5), async {
    loop {
      let n = tokio::io::AsyncReadExt::read(&mut reset_stream, &mut reset_buf).await.unwrap();
      if n == 0 {
        break;
      }
      reset_raw.extend_from_slice(&reset_buf[..n]);
      let s = String::from_utf8_lossy(&reset_raw);
      while sent_idx < 2 && s.contains(&format!("data: e{sent_idx}\n\n")) {
        sent_idx += 1;
        next_reset_ev.notify_one();
      }
    }
  })
  .await
  .expect("SSE reset stream timed out");
  let reset_text = String::from_utf8_lossy(&reset_raw);
  assert!(reset_text.contains("HTTP/1.1 200"), "unexpected status: {reset_text:?}");
  assert!(reset_text.contains("data: e0\n\n") && reset_text.contains("data: e1\n\n") && reset_text.contains("data: e2\n\n"));
  assert!(!reset_text.contains(":should-not-fire"), "unexpected keep-alive heartbeat: {reset_text:?}");

  // Verify Duration::ZERO works cleanly
  let zero_resp = send(&server, TestRequest::get("/sse-zero")).await;
  assert_eq!(zero_resp.status, 200);
  assert_eq!(zero_resp.text(), "data: zero-ok\n\n");

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn sse_data_splits_all_line_endings_and_blocks_cr_injection() {
  use cordis_server::sse::{SseEvent, SseKeepAlive};
  use futures_util::{StreamExt, stream};

  // Wire encoding for empty, bare CR, consecutive CR, mixed CRLF/CR/LF, and trailing CR
  for (input, expected) in [
    ("", b"data: \n\n".as_slice()),
    ("a\rb", b"data: a\ndata: b\n\n".as_slice()),
    ("a\r\rb", b"data: a\ndata: \ndata: b\n\n".as_slice()),
    ("a\r\nb\rc\nd", b"data: a\ndata: b\ndata: c\ndata: d\n\n".as_slice()),
    ("hello\r", b"data: hello\ndata: \n\n".as_slice()),
    ("hello\r\n", b"data: hello\ndata: \n\n".as_slice()),
    ("hello\n", b"data: hello\ndata: \n\n".as_slice()),
    ("\n\r", b"data: \ndata: \ndata: \n\n".as_slice()),
  ] {
    let frame = SseEvent::new().data(input).into_bytes();
    assert!(!frame.contains(&b'\r'), "raw CR leaked for input {input:?}: {frame:?}");
    assert_eq!(&frame[..], expected, "unexpected frame for input {input:?}");
  }

  // Reject CR/LF (and NUL for id) in event, id, comment, and keep-alive text
  for bad in ["bad\rval", "bad\nval", "bad\r\nval"] {
    assert!(SseEvent::new().event(bad).is_err());
    assert!(SseEvent::new().id(bad).is_err());
    assert!(SseEvent::new().comment(bad).is_err());
    assert!(SseKeepAlive::new().text(bad).is_err());
  }
  assert!(SseEvent::new().id("bad\0id").is_err());

  // Live HTTP round-trip via cordis-http WHATWG SseStream
  let untrusted = "hello\r\revent: injected\rid: spoofed\rretry: 100\rdata: marker";
  let frame = SseEvent::new().event("message").unwrap().id("1").unwrap().data(untrusted).into_bytes();
  assert!(!frame.contains(&b'\r'), "serialized SSE frame must not contain bare CR");

  let ctx = Context::new();
  let server = Server::start(&ctx, ServerConfig { compression: CompressionConfig::disabled(), ..ServerConfig::default() }).await.unwrap();
  server
    .get(
      &ctx,
      "/sse-cr",
      Arc::new(move |_, res, _| {
        Box::pin(async move {
          let ev = SseEvent::new().event("message")?.id("1")?.data(untrusted);
          res.sse(stream::iter([Ok::<_, ServerError>(ev)]));
          Ok(None)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  let http = cordis_http::Http::register(&ctx, Default::default()).unwrap();
  let resp = http.get(format!("{}/sse-cr", server.public_url())).send().await.unwrap();
  assert_eq!(resp.status, 200);
  let events: Vec<_> = resp.sse().collect::<Vec<_>>().await.into_iter().map(Result::unwrap).collect();
  assert_eq!(events.len(), 1, "bare CR must not split into synthetic SSE events: {events:?}");
  assert_eq!(events[0].event, "message");
  assert_eq!(events[0].id.as_deref(), Some("1"));
  assert_eq!(events[0].retry, None);
  assert_eq!(events[0].data, "hello\n\nevent: injected\nid: spoofed\nretry: 100\ndata: marker");

  ctx.fiber().dispose().await.unwrap();
}

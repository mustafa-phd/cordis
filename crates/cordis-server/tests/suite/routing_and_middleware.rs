use std::borrow::Cow;
#[cfg(feature = "rate-limit")]
use std::collections::BTreeSet;
#[cfg(any(feature = "forwarded", feature = "rate-limit"))]
use std::net::Ipv6Addr;
#[cfg(any(feature = "forwarded", feature = "rate-limit", feature = "json"))]
use std::net::{IpAddr, Ipv4Addr};
#[cfg(feature = "rate-limit")]
use std::sync::Barrier;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
#[cfg(feature = "rate-limit")]
use std::time::Instant;

use bytes::Bytes;
use cordis_core::Context;
#[cfg(feature = "tls")]
use cordis_http::HttpTlsConfig;
use cordis_integrity::codec::{decode_postcard_bounded, encode_postcard};
use cordis_server::ServerTlsConfig;
use cordis_server::accept::negotiate_media_type;
#[cfg(feature = "acl")]
use cordis_server::acl::{self, AclConfig, AllowedHosts};
use cordis_server::cookie::{CookieOptions, SameSite, format_set_cookie};
#[cfg(feature = "cors")]
use cordis_server::cors::{self, CorsConfig, OriginPolicy};
#[cfg(feature = "forwarded")]
use cordis_server::forwarded::{IpRange, TrustProxyConfig, parse_ip};
use cordis_server::http::{format_http_date, is_fresh};
#[cfg(feature = "rate-limit")]
use cordis_server::rate_limit::{self, RateLimitConfig, RateLimitResult, RateLimitStore};
#[cfg(feature = "json")]
use cordis_server::sse::SseEvent;
#[cfg(feature = "tls")]
use cordis_server::tls::build_ntex_tls_server_config;
use cordis_server::{
  AppendHeaders, BodyLimit, CompressionConfig, ErrorFormat, FinalizedBody, ForceCloseConnections, Headers, Html, HttpError, HttpResponseData, HttpResponseEnvelope, IntoResponse, IntoResponseParts,
  POSTCARD_CONTENT_TYPE, Postcard, Redirect, Request, Response, ResponseParts, RouteHooks, RouteOptions, RoutePatternDescriptor, Server, ServerConfig, ServerError, ServerErrorEvent, ServerIntercept,
  ServerRequestEvent, ServerRouteRequestEvent, StatusCode, Text, async_handler, async_middleware,
};
#[cfg(feature = "json")]
use cordis_server::{Json, Sse};
#[cfg(feature = "ssr")]
use cordis_ssr::{RenderOptions, h};
use futures_util::future::join_all;
use futures_util::stream;
#[cfg(feature = "tls")]
use rcgen::ExtendedKeyUsagePurpose;
use serde::{Deserialize, Serialize};
#[cfg(feature = "json")]
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Notify;

#[cfg(feature = "acl")]
use crate::common::root_text_fallback;
use crate::common::{
  FailingSerialize, TestRequest, TraceLog, all_sync, assert_hdrs, assert_internal_err, check_405, check_gets, connect_loopback, dispose, get_sync, hdrs, head_sync, in_mem, inject_get, inject_get_raw,
  inject_raw, inject_req, no_comp_cfg, observe_errors, ok_route, on_cascade, on_route_check, open_raw, open_raw_get, post_sync, prefix_text_fallback, read_keep_alive_response, send, send_get,
  send_get_hdr, send_post, send_post_ct, send_raw, start_default, start_no_comp, start_server, start_with, text_route, timed, trace_on_send, trace_pre_noop, trace_wrap_hdr, typed_get, wasm_typed,
};
#[cfg(feature = "tls")]
use crate::common::{TlsProbeErr, generate_ca, generate_leaf, probe_tls_get};

fn gate() -> (Arc<Notify>, Arc<Notify>) {
  (Arc::new(Notify::new()), Arc::new(Notify::new()))
}

fn pending_route(srv: &Server, ctx: &Context, path: &str, opts: RouteOptions) {
  srv
    .on_with_options(ctx, "GET", path, opts, |_, _| async move {
      futures_util::future::pending::<()>().await;
      Ok(())
    })
    .unwrap();
}

fn gated_route(srv: &Server, ctx: &Context, path: &str, opts: RouteOptions, entered: Arc<Notify>, rel: Arc<Notify>, body: &'static str) {
  srv
    .on_with_options(ctx, "GET", path, opts, move |_, res| {
      let (e, r) = (Arc::clone(&entered), Arc::clone(&rel));
      async move {
        e.notify_one();
        timed(r.notified(), "release gated route").await;
        res.text(body);
        Ok(())
      }
    })
    .unwrap();
}

fn drop_route(srv: &Server, ctx: &Context, path: &str, body: &'static str) -> (Arc<cordis_server::HttpRoute>, std::sync::Weak<()>) {
  let tok = Arc::new(());
  let w = Arc::downgrade(&tok);
  let r = get_sync(srv, ctx, path, move |_, res| {
    let _k = &tok;
    res.text(body);
    Ok(())
  });
  (r, w)
}

fn drop_fb(srv: &Server, ctx: &Context, prefix: &str, body: &'static str) -> (Arc<cordis_server::FallbackHandle>, std::sync::Weak<()>) {
  let tok = Arc::new(());
  let w = Arc::downgrade(&tok);
  let f = srv
    .prefix_fallback(
      ctx,
      prefix,
      async_handler(move |_, res| {
        let _k = Arc::clone(&tok);
        async move {
          res.status(200).text(body);
          Ok(())
        }
      }),
      RouteOptions::new(),
    )
    .unwrap();
  (f, w)
}

#[tokio::test]
async fn routing_params_wildcards_chaining_disposal_intercept_and_tcp_roundtrip() {
  let (ctx, server) = start_default().await;

  server
    .get(
      &ctx,
      "/users/:id",
      async_middleware(|_, res, next| async move {
        res.set_header("x-mw", "passed");
        next.run().await
      }),
      RouteOptions::new(),
    )
    .unwrap();
  let route = get_sync(&server, &ctx, "/users/:id", |req, res| {
    let id = req.params().get("id").unwrap_or_default().to_owned();
    assert!(req.params().get("missing").is_none());
    let q = req.query().iter().find(|(k, _)| k == "tab").map_or("none", |(_, v)| v.as_str());
    res.text(format!("user={id};tab={q}"));
    Ok(())
  });
  get_sync(&server, &ctx, "/files/*rest", |req, res| {
    assert!(req.params().get("other").is_none());
    res.text(req.params().get("rest").unwrap_or_default());
    Ok(())
  });
  text_route(&server, &ctx, "GET", "/ping", "pong");
  get_sync(&server, &ctx, "/err", |_, _| Err(HttpError::new(409, Some("conflict")).into()));

  let v1_ctx = ctx.intercept::<Server>(ServerIntercept { path: Some("/api".into()), ..Default::default() }).intercept::<Server>(ServerIntercept { path: Some("/v1/".into()), ..Default::default() });
  get_sync(&server, &v1_ctx, "/items/:id", |req, res| {
    res.text(format!("item:{}", req.params().get("id").unwrap_or_default()));
    Ok(())
  });

  let desc = server.routes().into_iter().find(|r| matches!(&r.pattern, RoutePatternDescriptor::Pattern { full_pattern, .. } if full_pattern == "/api/v1/items/:id")).unwrap();
  let RoutePatternDescriptor::Pattern { prefix, pattern, full_pattern } = desc.pattern;
  assert_eq!((prefix.as_str(), pattern.as_str(), full_pattern.as_str()), ("/api/v1", "/items/:id", "/api/v1/items/:id"));

  let r = send_get(&server, "/users/a%20b?tab=profile").await;
  assert_eq!((r.status, r.header("x-mw").as_deref(), r.text().as_str()), (200, Some("passed"), "user=a b;tab=profile"));
  let head = send(&server, TestRequest::head("/users/42")).await;
  assert_eq!((head.status, head.body.is_empty()), (200, true));
  let wc = send_get(&server, "/files/docs/a/b.txt").await;
  assert_eq!((wc.status, wc.text().as_str()), (200, "docs/a/b.txt"));
  assert_eq!(send_get(&server, "/missing").await.status, 404);
  let ok_v1 = send_get(&server, "/api/v1/items/42").await;
  assert_eq!((ok_v1.status, ok_v1.text().as_str()), (200, "item:42"));
  assert_eq!(send_get(&server, "/items/42").await.status, 404);

  let http = cordis_http::Http::register(&ctx, Default::default()).unwrap();
  let live = http.get(format!("{}/ping", server.public_url())).send().await.unwrap();
  assert_eq!((live.status, live.text().await.unwrap().as_str()), (200, "pong"));
  assert_eq!(http.get(format!("{}/err", server.public_url())).send().await.unwrap().status, 409);

  route.dispose();
  assert_eq!(send_get(&server, "/users/1").await.status, 404);
  dispose(&ctx).await;
}

#[tokio::test]
async fn wasm_routes_and_graceful_closing_503() {
  let (ctx, server) = start_default().await;

  wasm_typed(&server, &ctx, "GET", "/wasm-typed/:id", |env| {
    Ok(HttpResponseEnvelope { status: 200, status_text: "OK".into(), headers: vec![("x-wasm".into(), "typed".into())], body: env.params.get("id").cloned().unwrap_or_default().into_bytes() })
  });
  server
    .register_wasm_route(
      &ctx,
      "POST",
      "/wasm-bin",
      Arc::new(|raw| {
        Box::pin(async move {
          let req = cordis_server::HttpRequestEnvelope::from_postcard(&raw)?;
          Ok(HttpResponseEnvelope { status: 200, status_text: "OK".into(), headers: vec![], body: req.body }.to_postcard()?)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  let wt = send_get(&server, "/wasm-typed/hello").await;
  assert_eq!((wt.status, wt.header("x-wasm").as_deref(), wt.body.as_slice()), (200, Some("typed"), &b"hello"[..]));
  let wb = send_post(&server, "/wasm-bin", b"binary-echo".to_vec()).await;
  assert_eq!((wb.status, wb.body.as_slice()), (200, &b"binary-echo"[..]));

  let (started, release) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
  let (s_h, r_h) = (Arc::clone(&started), Arc::clone(&release));
  server
    .get_async(&ctx, "/hold", move |_, res| {
      let (s, r) = (Arc::clone(&s_h), Arc::clone(&r_h));
      async move {
        s.notify_one();
        timed(r.notified(), "test must release /hold").await;
        res.text("released");
        Ok(())
      }
    })
    .unwrap();

  let srv_hold = server.clone();
  let hold_task = tokio::spawn(async move { send_get(&srv_hold, "/hold").await });
  timed(started.notified(), "/hold handler did not start").await;

  let mut close_fut = std::pin::pin!(server.close());
  let first_poll = futures_util::future::poll_fn(|cx| std::task::Poll::Ready(Future::poll(close_fut.as_mut(), cx))).await;
  assert!(first_poll.is_pending(), "close must wait for in-flight /hold request");
  let closed = send_get(&server, "/wasm-typed/x").await;
  assert_eq!(closed.status, 503);

  release.notify_one();
  assert_eq!(hold_task.await.unwrap().status, 200);
  close_fut.await;
  dispose(&ctx).await;
}

#[tokio::test]
async fn method_not_allowed_405_with_allow_header_cors_and_acl_hiding() {
  let (ctx, server) = start_with(|c| c.error_format = ErrorFormat::ProblemDetails).await;

  #[cfg(feature = "cors")]
  {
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

  text_route(&server, &ctx, "GET", "/items", "list");
  text_route(&server, &ctx, "GET", "/multi", "get");
  post_sync(&server, &ctx, "/multi", |_, res| {
    res.status(201).text("post");
    Ok(())
  });
  all_sync(&server, &ctx, "/any", |_, res| {
    res.text("any");
    Ok(())
  });
  get_sync(&server, &ctx, "/items/:id", |req, res| {
    res.text(format!("get:{}", req.param("id").unwrap_or_default()));
    Ok(())
  });
  post_sync(&server, &ctx, "/items/:id", |req, res| {
    res.text(format!("post:{}", req.param("id").unwrap_or_default()));
    Ok(())
  });

  for method in ["POST", "PUT", "DELETE"] {
    let r = send(&server, TestRequest::new(method, "/items")).await;
    assert_eq!((r.status, r.header("allow").as_deref(), r.header("content-type").as_deref()), (405, Some("GET, HEAD, OPTIONS"), Some(crate::common::expected_error_ct(ErrorFormat::ProblemDetails))));
  }
  let multi = send(&server, TestRequest::delete("/multi")).await;
  assert_eq!((multi.status, multi.header("allow").as_deref()), (405, Some("GET, HEAD, OPTIONS, POST")));
  assert_eq!(send(&server, TestRequest::new("PATCH", "/any")).await.status, 200);
  let nf = send(&server, TestRequest::post("/unknown")).await;
  assert_eq!((nf.status, nf.header("allow")), (404, None));

  let r_get = send_get_hdr(&server, "/items/9", "origin", "https://app.example").await;
  assert_eq!((r_get.status(), r_get.text().as_str()), (200, "get:9"));
  assert_eq!(send(&server, TestRequest::head("/items/9")).await.status(), 200);
  let r_del = send(&server, TestRequest::delete("/items/9")).await;
  assert_eq!((r_del.status(), r_del.header("allow").as_deref()), (405, Some("GET, HEAD, OPTIONS, POST")));

  #[cfg(feature = "cors")]
  {
    assert_eq!((r_get.header("access-control-allow-origin").as_deref(), r_get.header("access-control-expose-headers").as_deref()), (Some("https://app.example"), Some("X-Request-Id, X-Total")));
    let pre = send(&server, TestRequest::options("/items/9").header("origin", "https://admin.example").header("access-control-request-method", "POST")).await;
    assert_eq!(
      (pre.status(), pre.header("access-control-allow-methods").as_deref(), pre.header("access-control-allow-headers").as_deref(), pre.header("access-control-max-age").as_deref()),
      (204, Some("GET, POST"), Some("Authorization, Content-Type"), Some("600"))
    );
  }

  #[cfg(feature = "acl")]
  {
    let (acl_ctx, acl_server) = start_default().await;
    acl::register(&acl_ctx, AclConfig { allowed_hosts: Some(AllowedHosts::List(vec!["allowed.example".into()])), deny_hosts: vec![] }).unwrap();
    text_route(&acl_server, &acl_ctx, "GET", "/private", "ok");
    let blocked = send(&acl_server, TestRequest::post("/private").header("host", "evil.example")).await;
    assert_eq!((blocked.status, blocked.header("allow")), (404, None));
    let allowed = send(&acl_server, TestRequest::post("/private").header("host", "allowed.example")).await;
    assert_eq!((allowed.status, allowed.header("allow").as_deref()), (405, Some("GET, HEAD, OPTIONS")));
    dispose(&acl_ctx).await;
  }
  dispose(&ctx).await;
}

#[tokio::test]
async fn per_route_timeout_ms_overrides_server_default_and_middleware() {
  assert_eq!((RouteOptions::default().timeout_ms, RouteOptions::new().with_timeout_ms(250).timeout_ms), (None, Some(250)));
  let ctx = Context::new();
  let saw_error_event = Arc::new(AtomicBool::new(false));
  let flag = Arc::clone(&saw_error_event);
  on_cascade::<ServerErrorEvent, _, _>(&ctx, move |p, next| {
    let flag = Arc::clone(&flag);
    async move {
      if matches!(p.error, ServerError::Http(ref e) if e.status == 408) {
        flag.store(true, Ordering::SeqCst);
      }
      next().await
    }
  });
  on_cascade::<ServerRequestEvent, _, _>(&ctx, |p, next| async move {
    if p.req.header("x-slow-mw").is_some() {
      futures_util::future::pending::<()>().await;
    }
    next().await
  });

  let server = start_server(&ctx, ServerConfig { request_timeout_ms: 40, error_format: ErrorFormat::ProblemDetails, ..ServerConfig::default() }).await;
  pending_route(&server, &ctx, "/default-slow", RouteOptions::new());
  pending_route(&server, &ctx, "/tight", RouteOptions::new().with_timeout_ms(15));

  let ((r_in, r_rel), (u_in, u_rel)) = (gate(), gate());
  gated_route(&server, &ctx, "/relaxed", RouteOptions::new().with_timeout_ms(5_000), Arc::clone(&r_in), Arc::clone(&r_rel), "relaxed-ok");
  gated_route(&server, &ctx, "/unlimited", RouteOptions::new().with_timeout_ms(0), Arc::clone(&u_in), Arc::clone(&u_rel), "unlimited-ok");

  let r_def = send_get(&server, "/default-slow").await;
  assert_eq!((r_def.status, r_def.header("content-type").as_deref(), saw_error_event.load(Ordering::SeqCst)), (408, Some(crate::common::expected_error_ct(ErrorFormat::ProblemDetails)), false));
  assert_eq!(send_get(&server, "/tight").await.status, 408);
  assert!(saw_error_event.load(Ordering::SeqCst), "route timeout override with remaining request budget must still invoke ServerErrorEvent");

  for (path, entered, release, expected) in [("/relaxed", &r_in, &r_rel, "relaxed-ok"), ("/unlimited", &u_in, &u_rel, "unlimited-ok")] {
    let srv = server.clone();
    let task = tokio::spawn(async move { send_get(&srv, path).await });
    timed(entered.notified(), "timeout override route did not start").await;
    assert_eq!(send_get(&server, "/default-slow").await.status, 408);
    release.notify_one();
    let r = task.await.unwrap();
    assert_eq!((r.status, r.text().as_str()), (200, expected));
  }
  assert_eq!(send_get_hdr(&server, "/unlimited", "x-slow-mw", "1").await.status, 408);

  let http = cordis_http::Http::register(&ctx, Default::default()).unwrap();
  let (http_u, url_u) = (http.clone(), format!("{}/unlimited", server.public_url()));
  let live_task = tokio::spawn(async move { http_u.get(url_u).send().await.unwrap() });
  timed(u_in.notified(), "live /unlimited route did not start").await;
  assert_eq!(send_get(&server, "/default-slow").await.status, 408);
  u_rel.notify_one();
  let live_ok = live_task.await.unwrap();
  assert_eq!((live_ok.status, live_ok.text().await.unwrap().as_str()), (200, "unlimited-ok"));
  assert_eq!(http.get(format!("{}/default-slow", server.public_url())).send().await.unwrap().status, 408);
  dispose(&ctx).await;
}

#[tokio::test]
async fn prefix_scoped_fallbacks_cascading_hooks_disposal_and_wasm() {
  let (ctx, server) = start_default().await;
  server.get(&ctx, "/fallthrough", Arc::new(|_, _, next| Box::pin(async move { next.run().await })), RouteOptions::new()).unwrap();
  text_route(&server, &ctx, "GET", "/api/only-get", "ok");

  let _root_fb = server
    .fallback_async(&ctx, |req, res| async move {
      if req.path() == "/custom-ok" {
        res.status(200).text("custom-200");
      } else {
        res.text(format!("root-fb:{}", req.path()));
      }
      Ok(())
    })
    .unwrap();
  let api = server
    .group(&ctx, "/api")
    .pre_handler(|_, res| async move {
      res.set_header("x-api-pre", "yes");
      Ok(None)
    })
    .on_send(|_, res| async move {
      res.set_header("x-api-send", "yes");
      Ok(())
    });
  let _api_fb = api
    .fallback_async(|req, res| async move {
      res.text(format!("api-fb:{}", req.path()));
      Ok(())
    })
    .unwrap();
  let v1_fb = api
    .group("/v1")
    .fallback_async(|req, res| async move {
      if req.path() != "/api/v1/pass" {
        res.text(format!("v1-fb:{}", req.path()));
      }
      Ok(())
    })
    .unwrap();
  let _wasm_fb = server
    .group(&ctx, "/wasm-scope")
    .fallback_typed_wasm(Arc::new(|env: cordis_server::HttpRequestEnvelope| {
      Box::pin(
        async move { Ok(HttpResponseEnvelope { status: 404, status_text: "Not Found".into(), headers: vec![("x-wasm-fb".into(), "1".into())], body: format!("wasm-fb:{}", env.path).into_bytes() }) },
      )
    }))
    .unwrap();

  for (path, status, body, pre, send_h) in [
    ("/api/v1/missing", 404, "v1-fb:/api/v1/missing", Some("yes"), Some("yes")),
    ("/api/v1/pass", 404, "api-fb:/api/v1/pass", Some("yes"), Some("yes")),
    ("/custom-ok", 200, "custom-200", None, None),
    ("/fallthrough", 404, "root-fb:/fallthrough", None, None),
  ] {
    let r = send_get(&server, path).await;
    assert_eq!((r.status, r.text().as_str(), r.header("x-api-pre").as_deref(), r.header("x-api-send").as_deref()), (status, body, pre, send_h));
  }
  let r_seg = send_get(&server, "/api-other").await;
  assert_eq!((r_seg.status, r_seg.text().as_str(), r_seg.headers().contains("x-request-id"), r_seg.header("x-content-type-options").as_deref()), (404, "root-fb:/api-other", true, Some("nosniff")));
  let r_405 = send(&server, TestRequest::post("/api/only-get")).await;
  assert_eq!((r_405.status, r_405.header("allow").as_deref()), (405, Some("GET, HEAD, OPTIONS")));
  let r_wasm = send_get(&server, "/wasm-scope/anything").await;
  assert_eq!((r_wasm.status, r_wasm.header("x-wasm-fb").as_deref(), r_wasm.text().as_str()), (404, Some("1"), "wasm-fb:/wasm-scope/anything"));

  v1_fb.dispose();
  let r_after = send_get(&server, "/api/v1/missing").await;
  assert_eq!((r_after.status, r_after.text().as_str(), server.routes().len()), (404, "api-fb:/api/v1/missing", 2));

  let http = cordis_http::Http::register(&ctx, Default::default()).unwrap();
  let live = http.get(format!("{}/api/live-miss", server.public_url())).send().await.unwrap();
  assert_eq!((live.status, live.text().await.unwrap().as_str()), (404, "api-fb:/api/live-miss"));
  dispose(&ctx).await;
}

#[tokio::test]
async fn headers_dates_freshness_mime_and_live_sanitization() {
  let mut h = Headers::new();
  assert!(h.get("x-missing").is_none() && h.get("x-missing").is_none() && h.get_all("x-missing").is_empty());
  for (k, v) in [("Set-Cookie", "a=1; Path=/"), ("set-cookie", "b=2; HttpOnly"), ("SET-COOKIE", "c=3")] {
    h.append(k, v);
  }
  assert!(h.contains("set-cookie") && h.contains("Set-Cookie") && h.get("set-cookie") == Some("a=1; Path=/"));
  assert_eq!(h.get_all("SET-COOKIE"), vec!["a=1; Path=/", "b=2; HttpOnly", "c=3"]);
  assert_eq!(h.get_joined("set-cookie").as_deref(), Some("a=1; Path=/, b=2; HttpOnly, c=3"));

  h.set("Set-Cookie", "only=1");
  assert_eq!((h.get("set-cookie"), h.get("SET-COOKIE"), h.get_all("set-cookie")), (Some("only=1"), Some("only=1"), vec!["only=1"]));

  h.set_sanitized("X-Clean", "ok\r\nX-Injected: evil\0\tend");
  assert_eq!(h.get("x-clean"), Some("okX-Injected: evil\tend"));
  h.append_sanitized("X-Clean", "second\r\nline\0");
  assert_eq!(h.get_all("x-clean"), vec!["okX-Injected: evil\tend", "secondline"]);
  for bad in ["bad\r\nname", "bad\0name", ""] {
    h.set(bad, "value");
    h.append(bad, "value");
    assert!(!h.contains(bad));
  }
  h.remove_discard("X-CLEAN");
  assert!(!h.contains("x-clean") && h.get("x-clean").is_none() && h.get_all("x-clean").is_empty());

  h.set("X-Single", "alpha");
  for (k, v) in [("X-Multi", "first"), ("x-multi", "second"), ("X-MULTI", "third")] {
    h.append(k, v);
  }
  let req = Request::new("GET", "/test?a=1", h, None, BodyLimit::default());
  assert_eq!(
    (req.header("x-single").as_deref(), req.header("x-multi").as_deref(), req.header("x-missing"), req.path(), req.url()),
    (Some("alpha"), Some("first, second, third"), None, "/test", "/test?a=1")
  );

  assert_eq!(format_http_date(0).as_deref(), Some("Thu, 01 Jan 1970 00:00:00 GMT"));
  assert_eq!(format_http_date(1_700_000_000).as_deref(), Some("Tue, 14 Nov 2023 22:13:20 GMT"));
  assert_eq!(format_http_date(253_402_300_799).as_deref(), Some("Fri, 31 Dec 9999 23:59:59 GMT"));
  assert!(format_http_date(253_402_300_800).is_none());

  let cond = hdrs(&[("if-none-match", "\"a\""), ("if-none-match", "\"b\"")]);
  assert!(is_fresh(&cond, Some("\"b\""), None) && !is_fresh(&cond, Some("\"c\""), None));
  let mtime_ms = 1_700_000_000i64 * 1000 + 750;
  for (ims, expected) in
    [("Tue, 14 Nov 2023 22:13:20 GMT", true), ("Wed, 15 Nov 2023 00:00:00 GMT", true), ("Tue, 14 Nov 2023 22:13:19 GMT", false), ("not-a-valid-http-date", false), ("Tue Nov 14 22:13:20 2023", true)]
  {
    assert_eq!(is_fresh(&hdrs(&[("if-modified-since", ims)]), None, Some(mtime_ms)), expected, "ims={ims}");
  }
  assert!(!is_fresh(&hdrs(&[("if-none-match", "\"different\""), ("if-modified-since", "Wed, 15 Nov 2023 00:00:00 GMT")]), Some("\"actual\""), Some(mtime_ms)));

  #[cfg(feature = "static-files")]
  {
    for (path, expected) in [
      ("/index.HTML", "text/html; charset=utf-8"),
      ("/assets/app.Mjs", "text/javascript; charset=utf-8"),
      ("/img/logo.PNG", "image/png"),
      ("/fonts/a.WOFF2", "font/woff2"),
      ("/bin/mod.wasm", "application/wasm"),
      ("/.hidden.html", "text/html; charset=utf-8"),
    ] {
      assert_eq!(cordis_server::static_files::mime_type_for_path(path), expected);
    }
    for path in ["/archive.tar.gz", "/no_extension", "/html", "/dir.v1/svg", "/dir.html/", "/.html", "/emoji.🦀"] {
      assert_eq!(cordis_server::static_files::mime_type_for_path(path), "application/octet-stream");
    }
  }

  let (ctx, server) = start_default().await;
  get_sync(&server, &ctx, "/headers", |req, res| {
    assert!(std::ptr::eq(req.headers(), req.headers()));
    res
      .append_header("set-cookie", "first=1; Path=/")
      .append_header("set-cookie", "second=2; HttpOnly")
      .set_header("x-sanitized", "safe\r\nX-Injected: pwned\0-end")
      .text(req.headers().get_all("x-multi").join("|"));
    Ok(())
  });
  let raw = send_raw(&server, b"GET /headers HTTP/1.1\r\nHost: localhost\r\nX-Multi: alpha\r\nX-Multi: beta\r\nConnection: close\r\n\r\n").await;
  let text = String::from_utf8_lossy(&raw);
  let (head, body) = text.split_once("\r\n\r\n").unwrap();
  let lower = head.to_ascii_lowercase();
  assert!(text.starts_with("HTTP/1.1 200") && body == "alpha|beta");
  assert!(
    lower.contains("set-cookie: first=1; path=/") && lower.contains("set-cookie: second=2; httponly") && lower.contains("x-sanitized: safex-injected: pwned-end") && !lower.contains("\r\nx-injected:")
  );
  server.close().await;
}

#[tokio::test]
async fn dynamic_route_and_prefix_unregistration_preserves_order() {
  let (ctx, server) = start_default().await;
  let step = |label: &'static str, terminal: bool| {
    async_middleware(move |_, res, next| async move {
      res.append_header("x-trace", label);
      if terminal {
        res.text(label);
        Ok(None)
      } else {
        next.run().await
      }
    })
  };

  let (r1, r2, r3) = (
    server.get(&ctx, "/items", step("r1", false), RouteOptions::new()).unwrap(),
    server.get(&ctx, "/items", step("r2", false), RouteOptions::new()).unwrap(),
    server.get(&ctx, "/items", step("r3", true), RouteOptions::new()).unwrap(),
  );
  assert_eq!(send_get(&server, "/items").await.headers().get_all("x-trace"), vec!["r1", "r2", "r3"]);
  r2.dispose();
  assert_eq!(send_get(&server, "/items").await.headers().get_all("x-trace"), vec!["r1", "r3"]);
  r1.dispose();
  assert_eq!(send_get(&server, "/items").await.headers().get_all("x-trace"), vec!["r3"]);
  r3.dispose();
  assert_eq!(send_get(&server, "/items").await.status(), 404);

  let (w1, w2, w3) = (
    server.get(&ctx, "/files/*rest", step("w1", false), RouteOptions::new()).unwrap(),
    server.get(&ctx, "/files/*rest", step("w2", false), RouteOptions::new()).unwrap(),
    server.get(&ctx, "/files/*rest", step("w3", true), RouteOptions::new()).unwrap(),
  );
  w2.dispose();
  assert_eq!(send_get(&server, "/files/a/b").await.headers().get_all("x-trace"), vec!["w1", "w3"]);
  w1.dispose();
  w3.dispose();

  let (root1, root2) = (server.prefix_fallback(&ctx, "/", step("root1", true), RouteOptions::new()).unwrap(), server.prefix_fallback(&ctx, "/", step("root2", false), RouteOptions::new()).unwrap());
  let (api1, api2, api3) = (
    server.prefix_fallback(&ctx, "/api", step("api1", false), RouteOptions::new()).unwrap(),
    server.prefix_fallback(&ctx, "/api", step("api2", false), RouteOptions::new()).unwrap(),
    server.prefix_fallback(&ctx, "/api", step("api3", false), RouteOptions::new()).unwrap(),
  );
  let resp = send_get(&server, "/api/v1/test").await;
  assert_eq!((resp.status(), resp.text().as_str(), resp.headers().get_all("x-trace")), (404, "root1", vec!["api3", "api2", "api1", "root2", "root1"]));
  for h in [api2, api3, root2] {
    h.dispose();
  }
  let resp = send_get(&server, "/api/v1/test").await;
  assert_eq!((resp.status(), resp.text().as_str(), resp.headers().get_all("x-trace")), (404, "root1", vec!["api1", "root1"]));
  for h in [api1, root1] {
    h.dispose();
  }
  let resp = send_get(&server, "/api/v1/test").await;
  assert_eq!((resp.status(), resp.headers().get_all("x-trace").is_empty()), (404, true));
  dispose(&ctx).await;
}

#[tokio::test]
async fn request_target_validation_and_live_payload_fast_path() {
  let (ctx, server) = start_no_comp().await;

  server
    .get_async(&ctx, "/static/ping", |req, res| async move {
      assert!(req.bytes().await?.is_empty());
      res.text("pong");
      Ok(())
    })
    .unwrap();
  server
    .post_async(&ctx, "/echo", |req, res| async move {
      res.bytes(req.bytes().await?);
      Ok(())
    })
    .unwrap();
  server
    .on_with_options(&ctx, "POST", "/limited", RouteOptions::new().with_body_limit(BodyLimit::Bytes(8)), |req, res| async move {
      res.bytes(req.bytes().await?);
      Ok(())
    })
    .unwrap();
  get_sync(&server, &ctx, "/users/:id/files/*path", |req, res| {
    let (id, path) = (req.param("id").unwrap_or_default(), req.param("path").unwrap_or_default());
    assert_eq!(path, req.params().wildcard.as_deref().unwrap_or_default());
    res.text(format!("{id}|{path}"));
    Ok(())
  });
  all_sync(&server, &ctx, "/*rest", |req, res| {
    res.text(format!("{}|{}|{}", req.method(), req.path(), req.url()));
    Ok(())
  });

  for (method, target) in [
    ("GET", ""),
    ("GET", "/a%zz"),
    ("GET", "/a%2"),
    ("GET", "/bad%2g"),
    ("GET", "/a#frag"),
    ("GET", "/has#fragment"),
    ("GET", "*"),
    ("GET", "http://user@example.com/"),
    ("GET", "example.com:443"),
    ("GET", "no-leading-slash"),
    ("GET", "//evil.com/path"),
    ("GET", "//"),
    ("POST", "/a\\b"),
    ("CONNECT", "example.com:0"),
    ("CONNECT", "example.com:+443"),
    ("CONNECT", "example.com:65536"),
    ("CONNECT", "[::1:443"),
    ("CONNECT", "::1:443"),
    ("CONNECT", ":443"),
  ] {
    let req = Request::new(method, target, Headers::new(), None, BodyLimit::default());
    assert!(!req.has_valid_target() && server.inject(req).await.status == 400, "{method} {target:?}");
    if !target.is_empty() && method != "CONNECT" && !target.starts_with("//") {
      assert_eq!(send(&server, TestRequest::new(method, target)).await.status(), 400, "TCP {method} {target:?}");
    }
  }
  for connect_target in ["example.com:443", "127.0.0.1:8443", "[::1]:443"] {
    let req = Request::new("CONNECT", connect_target, Headers::new(), None, BodyLimit::default());
    assert!(req.has_valid_target(), "CONNECT {connect_target:?}");
  }
  for (target, expected_path) in [("/%41/../b?x=%7e", "/%41/../b"), ("/ok/path?foo=bar", "/ok/path")] {
    let req = Request::new("GET", target, Headers::new(), None, BodyLimit::default());
    assert!(req.has_valid_target() && req.path() == expected_path && req.url() == target && server.inject(req).await.status == 200);
    let live = send_get(&server, target).await;
    assert_eq!((live.status(), live.text()), (200, format!("GET|{expected_path}|{target}")));
  }
  assert_ne!(send(&server, TestRequest::options("*")).await.status(), 400);
  assert_ne!(inject_req(&server, "OPTIONS", "*", &[], b"").await.0, 400);

  assert_eq!(send_get(&server, "/static/ping").await.body(), b"pong");
  assert!(send_post(&server, "/echo", b"").await.body().is_empty());
  assert_eq!(send_post(&server, "/echo", b"hello-fast-path").await.body(), b"hello-fast-path");
  assert_eq!(send_post(&server, "/limited", b"123456789").await.status, 413);
  assert_eq!(send_get(&server, "/users/alice%20smith/files/a//b%20c/d.txt").await.body(), b"alice smith|a/b c/d.txt");

  // Bounded response buffering: content_length pre-check, runaway chunk streams, and custom limits.
  let mk_stream = |chunks: Vec<&'static [u8]>, content_length: Option<u64>| {
    let s = stream::iter(chunks.into_iter().map(|c| Ok(Bytes::from_static(c))));
    FinalizedBody::Stream { stream: Box::pin(s), content_length }
  };
  let assert_413 = |err: ServerError| {
    assert!(matches!(err, ServerError::Http(ref h) if h.status == 413 && h.code.as_deref() == Some("PAYLOAD_TOO_LARGE")), "unexpected err: {err:?}");
  };
  assert_413(mk_stream(vec![b"tiny"], Some(2 * 1024 * 1024)).into_bytes().await.unwrap_err());
  assert_413(mk_stream(vec![b"12345", b"67890"], None).into_bytes_with_limit(BodyLimit::Bytes(8)).await.unwrap_err());
  assert_413(mk_stream(vec![b"hello ", b"world"], None).into_text_with_limit(BodyLimit::Bytes(5)).await.unwrap_err());

  let ok_bytes = mk_stream(vec![b"1234", b"5678"], Some(8)).into_bytes_with_limit(BodyLimit::Bytes(8)).await.unwrap();
  assert_eq!(ok_bytes.as_ref(), b"12345678");

  let unlimited = mk_stream(vec![b"abcdefghij"], Some(10)).into_bytes_with_limit(BodyLimit::Unlimited).await.unwrap();
  assert_eq!(unlimited.as_ref(), b"abcdefghij");

  let mut big_resp = HttpResponseData::new(200, Bytes::from_static(b"0123456789"));
  big_resp.body = mk_stream(vec![b"{\"k\":\"value\"}"], None);
  let resp_text = big_resp.into_text_with_limit(BodyLimit::Bytes(32)).await.unwrap();
  assert_eq!(resp_text, "{\"k\":\"value\"}");

  dispose(&ctx).await;
}

#[tokio::test]
async fn hot_path_zero_hooks_vs_hooked_events_and_timeout_enforcement() {
  let (ctx, server) = start_with(|c| {
    c.compression = CompressionConfig::disabled();
    c.request_timeout_ms = 60;
  })
  .await;
  get_sync(&server, &ctx, "/health", |req, res| {
    let peer = req.remote_addr().unwrap_or("none");
    assert_eq!(req.remote_addr().unwrap_or("none"), peer);
    res.text(format!("{}|{}|{}", req.path(), req.url(), peer));
    Ok(())
  });
  pending_route(&server, &ctx, "/slow-default", RouteOptions::new());
  pending_route(&server, &ctx, "/slow-override", RouteOptions::new().with_timeout_ms(25));

  let r1 = send_get_hdr(&server, "/health", "x-request-id", "rid-fast-1").await;
  assert_eq!((r1.status, r1.header("x-request-id").as_deref(), r1.text().as_str()), (200, Some("rid-fast-1"), "/health|/health|127.0.0.1"));
  assert_eq!(send_get(&server, "/health?k=v&n=2").await.text(), "/health|/health?k=v&n=2|127.0.0.1");
  for slow in ["/slow-default", "/slow-override"] {
    assert_eq!(inject_get(&server, slow).await.0, 408);
  }

  let (ctx0, srv0) = in_mem(ServerConfig { request_timeout_ms: 0, ..no_comp_cfg() });
  text_route(&srv0, &ctx0, "GET", "/ping", "ok");
  assert_eq!(inject_get(&srv0, "/ping").await.0, 200);
  dispose(&ctx0).await;

  let hits = Arc::new(AtomicUsize::new(0));
  let h_req = Arc::clone(&hits);
  let d_req = on_cascade::<ServerRequestEvent, _, _>(&ctx, move |p, next| {
    let h_req = Arc::clone(&h_req);
    async move {
      h_req.fetch_add(1, Ordering::Relaxed);
      if p.req.header("x-short-circuit").as_deref() == Some("1") {
        p.res.status(202).text("short-circuited");
        return Ok(Ok(()));
      }
      if p.req.header("x-hang-req-hook").as_deref() == Some("1") {
        std::future::pending::<()>().await;
      }
      p.res.set_header("x-req-hook", "ran");
      next().await
    }
  });
  let d_check = on_route_check(&ctx, |p| Ok((p.req.header("x-skip-route").as_deref() == Some("1")).then_some(true)));
  let d_route = on_cascade::<ServerRouteRequestEvent, _, _>(&ctx, |p, next| async move {
    p.res.set_header("x-route-hook", "ran");
    next().await
  });

  let hooked = send_get(&server, "/health").await;
  assert_eq!((hooked.status, hooked.header("x-req-hook").as_deref(), hooked.header("x-route-hook").as_deref(), hits.load(Ordering::Relaxed)), (200, Some("ran"), Some("ran"), 1));
  let sc = send_get_hdr(&server, "/health", "x-short-circuit", "1").await;
  assert_eq!((sc.status, sc.text().as_str(), sc.header("x-route-hook")), (202, "short-circuited", None));
  assert_eq!(inject_req(&server, "GET", "/health", &[("x-hang-req-hook", "1")], b"").await.0, 408);
  let skipped = send_get_hdr(&server, "/health", "x-skip-route", "1").await;
  assert_eq!((skipped.status, skipped.header("x-route-hook")), (404, None));

  for d in [d_req, d_check, d_route] {
    d.dispose().await.unwrap();
  }
  let after = send_get(&server, "/health").await;
  assert_eq!((after.status, after.header("x-req-hook"), after.header("x-route-hook")), (200, None, None));
  dispose(&ctx).await;
}

#[tokio::test]
async fn radix_colliding_params_wildcards_middleware_wasm_and_pruning() {
  let (ctx, server) = start_default().await;

  for (pat, key, forbidden, prefix) in [("/users/:id/posts", "id", "userId", "posts"), ("/users/:userId/profile", "userId", "id", "profile")] {
    get_sync(&server, &ctx, pat, move |req, res| {
      let p = req.params();
      assert!(!p.named.contains_key(forbidden));
      res.text(format!("{prefix}:{key}={}", p.named.get(key).cloned().unwrap_or_default()));
      Ok(())
    });
  }
  assert_eq!((send_get(&server, "/users/alice/posts").await.text(), send_get(&server, "/users/bob/profile").await.text()), ("posts:id=alice".into(), "profile:userId=bob".into()));

  server
    .get(
      &ctx,
      "/chain/:first/:second",
      async_middleware(|req, res, next| async move {
        res.set_header("x-mw-params", format!("{}:{}", req.param("first").unwrap_or_default(), req.param("second").unwrap_or_default()));
        next.run().await
      }),
      RouteOptions::new(),
    )
    .unwrap();
  get_sync(&server, &ctx, "/chain/:alpha/:beta", |req, res| {
    assert!(req.param("first").is_none());
    res.text(format!("{}/{}", req.param("alpha").unwrap_or_default(), req.param("beta").unwrap_or_default()));
    Ok(())
  });
  let rc = send_get(&server, "/chain/one/two").await;
  assert_eq!((rc.status, rc.header("x-mw-params").as_deref(), rc.text().as_str()), (200, Some("one:two"), "one/two"));

  for (pat, hdr, key, forbidden) in [("/files/*path", "x-wc-path", "path", None), ("/files/*rest", "x-wc-rest", "rest", Some("path"))] {
    server
      .get(
        &ctx,
        pat,
        async_middleware(move |req, res, next| async move {
          if let Some(f) = forbidden {
            assert!(req.param(f).is_none());
          }
          res.set_header(hdr, req.param(key).unwrap_or_default());
          next.run().await
        }),
        RouteOptions::new(),
      )
      .unwrap();
  }
  get_sync(&server, &ctx, "/files/*", |req, res| {
    assert!(req.params().named.is_empty());
    res.text(req.params().wildcard.as_deref().unwrap_or_default());
    Ok(())
  });
  let rwc = send_get(&server, "/files/docs/sub/a%20b.txt").await;
  assert_eq!((rwc.status, rwc.header("x-wc-path").as_deref(), rwc.header("x-wc-rest").as_deref(), rwc.text().as_str()), (200, Some("docs/sub/a b.txt"), Some("docs/sub/a b.txt"), "docs/sub/a b.txt"));

  for (pat, key, prefix, forbidden) in [("/wasm/:id/a", "id", "a", None), ("/wasm/:userId/b", "userId", "b", Some("id"))] {
    wasm_typed(&server, &ctx, "GET", pat, move |env| {
      if let Some(f) = forbidden {
        assert!(!env.params.contains_key(f));
      }
      Ok(HttpResponseEnvelope { status: 200, status_text: "OK".into(), headers: vec![], body: format!("{prefix}:{}", env.params.get(key).cloned().unwrap_or_default()).into_bytes() })
    });
  }
  assert_eq!((send_get(&server, "/wasm/42/a").await.text(), send_get(&server, "/wasm/99/b").await.text()), ("a:42".into(), "b:99".into()));

  let old_p = get_sync(&server, &ctx, "/reuse/:oldParam/leaf", |req, res| {
    res.text(req.param("oldParam").unwrap_or_default());
    Ok(())
  });
  let old_w = get_sync(&server, &ctx, "/reuse-wc/*oldWc", |req, res| {
    res.text(req.param("oldWc").unwrap_or_default());
    Ok(())
  });
  assert_eq!(send_get(&server, "/reuse/v1/leaf").await.text(), "v1");
  old_p.dispose();
  old_w.dispose();
  assert_eq!((send_get(&server, "/reuse/v1/leaf").await.status, send_get(&server, "/reuse-wc/a/b").await.status), (404, 404));

  for (pat, key, forbidden) in [("/reuse/:newParam/leaf", "newParam", "oldParam"), ("/reuse-wc/*newWc", "newWc", "oldWc")] {
    get_sync(&server, &ctx, pat, move |req, res| {
      assert!(req.param(forbidden).is_none());
      res.text(req.param(key).unwrap_or_default());
      Ok(())
    });
  }
  assert_eq!((send_get(&server, "/reuse/v2/leaf").await.text(), send_get(&server, "/reuse-wc/x/y").await.text()), ("v2".into(), "x/y".into()));
  dispose(&ctx).await;
}

#[tokio::test]
async fn route_group_register_typed_wasm_route_applies_prefix_hooks_options_and_params() {
  let (ctx, server) = start_default().await;
  let users = server
    .group(&ctx, "/api/v1")
    .with_options(RouteOptions::new().with_body_limit(BodyLimit::Bytes(32)))
    .pre_handler(|req, res| async move {
      if req.header("x-auth").as_deref() != Some("secret") {
        return Ok(Some(HttpResponseData::text(401, "unauthorized")));
      }
      res.set_header("x-group-pre", "ok");
      Ok(None)
    })
    .on_send(|_, res| async move {
      res.set_header("x-group-on-send", "done");
      Ok(())
    })
    .group("/users");
  assert_eq!(users.prefix(), "/api/v1/users");

  users
    .register_typed_wasm_route(
      "POST",
      "/:userId/items/:itemId",
      Arc::new(|env: cordis_server::HttpRequestEnvelope| {
        Box::pin(async move {
          Ok(HttpResponseEnvelope {
            status: 201,
            status_text: "Created".into(),
            headers: vec![("x-wasm-handler".into(), "grouped".into())],
            body: format!("{}:{}:{}", env.params.get("userId").cloned().unwrap_or_default(), env.params.get("itemId").cloned().unwrap_or_default(), String::from_utf8_lossy(&env.body)).into_bytes(),
          })
        })
      }),
      RouteOptions::new().with_meta("scope", "users"),
    )
    .unwrap();

  let unauth = send_post(&server, "/api/v1/users/u1/items/i2", b"hello").await;
  assert_eq!((unauth.status, unauth.text().as_str(), unauth.header("x-group-on-send").as_deref()), (401, "unauthorized", Some("done")));
  let ok = send(&server, TestRequest::post("/api/v1/users/u1/items/i2").header("x-auth", "secret").body(b"hello".to_vec())).await;
  assert_eq!(
    (ok.status, ok.header("x-group-pre").as_deref(), ok.header("x-wasm-handler").as_deref(), ok.header("x-group-on-send").as_deref(), ok.text().as_str()),
    (201, Some("ok"), Some("grouped"), Some("done"), "u1:i2:hello")
  );
  assert_eq!(send(&server, TestRequest::post("/api/v1/users/u1/items/i2").header("x-auth", "secret").body(vec![b'z'; 64])).await.status, 413);
  dispose(&ctx).await;
}

#[derive(Debug, PartialEq, Eq)]
struct AuthUser {
  id: u64,
  role: String,
}
struct NonCloneToken(String);
#[derive(Debug, PartialEq, Eq)]
struct TraceTag(&'static str);

#[tokio::test]
async fn request_extensions_unit_and_propagation() {
  let req = Request::new("GET", "/ext", Headers::new(), None, BodyLimit::default());
  assert!(!req.has_ext::<AuthUser>() && req.ext::<AuthUser>().is_none() && req.remove_ext::<AuthUser>().is_none());
  assert!(req.insert_ext(AuthUser { id: 7, role: "admin".into() }).is_none());
  assert!(req.has_ext::<AuthUser>() && req.ext::<AuthUser>().as_deref() == Some(&AuthUser { id: 7, role: "admin".into() }));
  assert_eq!(req.insert_ext(AuthUser { id: 9, role: "editor".into() }).as_deref(), Some(&AuthUser { id: 7, role: "admin".into() }));
  assert_eq!(req.ext::<AuthUser>().as_deref(), Some(&AuthUser { id: 9, role: "editor".into() }));

  let cloned = req.clone();
  assert!(req.insert_ext(NonCloneToken("secret-tok".into())).is_none());
  assert_eq!(cloned.ext::<NonCloneToken>().map(|t| t.0.clone()).as_deref(), Some("secret-tok"));
  assert_eq!(cloned.remove_ext::<NonCloneToken>().as_ref().map(|t| t.0.as_str()), Some("secret-tok"));
  assert!(!req.has_ext::<NonCloneToken>() && req.ext::<NonCloneToken>().is_none());

  let (ctx, server) = start_default().await;
  server
    .all(
      &ctx,
      "/api/*rest",
      async_middleware(|req, _, next| async move {
        req.insert_ext(TraceTag("mw-trace"));
        next.run().await
      }),
      RouteOptions::new(),
    )
    .unwrap();
  server
    .group(&ctx, "/api")
    .pre_handler(|req, _| async move {
      req.insert_ext(AuthUser { id: 42, role: "member".into() });
      Ok(None)
    })
    .on_send(|req, res| async move {
      if let Some(u) = req.ext::<AuthUser>() {
        res.set_header("x-ext-user", format!("{}:{}", u.id, u.role));
      }
      if let Some(t) = req.ext::<TraceTag>() {
        res.set_header("x-ext-trace", t.0);
      }
      Ok(())
    })
    .get_async("/profile", |req, res| async move {
      let (u, t) = (req.ext::<AuthUser>().unwrap(), req.ext::<TraceTag>().unwrap());
      res.text(format!("{}|{}|{}", u.id, u.role, t.0));
      Ok(())
    })
    .unwrap();
  let (status, h, body) = inject_get(&server, "/api/profile").await;
  assert_eq!((status, h.get("x-ext-user"), h.get("x-ext-trace"), body.as_slice()), (200, Some("42:member"), Some("mw-trace"), &b"42|member|mw-trace"[..]));

  server
    .all(
      &ctx,
      "/live",
      async_middleware(|req, _, next| async move {
        req.insert_ext(NonCloneToken("tcp-token".into()));
        next.run().await
      }),
      RouteOptions::new(),
    )
    .unwrap();
  get_sync(&server, &ctx, "/live", |req, res| {
    res.text(req.ext::<NonCloneToken>().unwrap().0.clone());
    Ok(())
  });
  let live = send_get(&server, "/live").await;
  assert_eq!((live.status(), live.text().as_str()), (200, "tcp-token"));
  dispose(&ctx).await;
}

#[tokio::test]
async fn error_redaction_and_expose_internal_errors_in_both_formats() {
  for format in [ErrorFormat::ProblemDetails, ErrorFormat::Legacy] {
    let expected_ct = crate::common::expected_error_ct(format);
    for expose in [false, true] {
      let ctx = Context::new();
      let (observed, _d) = observe_errors(&ctx);
      let server = start_server(&ctx, ServerConfig { error_format: format, expose_internal_errors: expose, ..ServerConfig::default() }).await;
      get_sync(&server, &ctx, "/panic", |_, _| panic!("secret-db-password"));
      get_sync(&server, &ctx, "/internal", |_, _| Err(ServerError::internal("db-dsn-secret")));
      get_sync(&server, &ctx, "/core", |_, _| Err(ServerError::Core(cordis_core::CoreError::Custom("core-custom-secret".into()))));
      get_sync(&server, &ctx, "/http-err", |_, _| Err(HttpError::new(418, Some("teapot-msg")).into()));

      for (path, secret) in [("/panic", "secret-db-password"), ("/internal", "db-dsn-secret"), ("/core", "core-custom-secret")] {
        let r = send_get(&server, path).await;
        let (st, msg, code) = crate::common::decode_error_fields(format, r.body());
        assert_eq!((r.status(), st, r.header("content-type").as_deref(), code.as_deref()), (500, 500, Some(expected_ct), Some("INTERNAL_ERROR")));
        if expose && path != "/panic" {
          assert!(msg.contains(secret));
        } else if !expose {
          assert!(!msg.contains(secret) && msg.contains("Internal Server Error"));
        }
      }
      let http_err = send_get(&server, "/http-err").await;
      let (st, msg, _) = crate::common::decode_error_fields(format, http_err.body());
      assert!(http_err.status() == 418 && st == 418 && msg.contains("teapot-msg"));
      let seen = observed.lock().unwrap().clone();
      for secret in ["secret-db-password", "db-dsn-secret", "core-custom-secret"] {
        assert!(seen.iter().any(|m| m.contains(secret)));
      }
      dispose(&ctx).await;
    }
  }

  let ctx = Context::new();
  let custom_seen = Arc::new(Mutex::new(None::<String>));
  let obs = Arc::clone(&custom_seen);
  on_cascade::<ServerErrorEvent, _, _>(&ctx, move |p, _| {
    let obs = Arc::clone(&obs);
    async move {
      *obs.lock().unwrap() = Some(p.error.to_string());
      p.res.status(500).text("custom-handled");
      Ok(Ok(()))
    }
  });
  let server = start_server(&ctx, ServerConfig::default()).await;
  get_sync(&server, &ctx, "/panic", |_, _| panic!("secret-db-password"));
  let resp = send_get(&server, "/panic").await;
  assert_eq!((resp.status(), resp.text().as_str()), (500, "custom-handled"));
  assert!(custom_seen.lock().unwrap().as_deref().is_some_and(|m| m.contains("secret-db-password")));
  dispose(&ctx).await;
}

#[tokio::test]
async fn arc_swap_snapshot_concurrent_mutation_custom_method_405_and_deferred_query() {
  let (ctx, server) = in_mem(ServerConfig::default());
  text_route(&server, &ctx, "GET", "/exact", "get-ok");
  text_route(&server, &ctx, "OPTIONS", "/exact", "opt-ok");
  text_route(&server, &ctx, "PURGE", "/custom", "purged");

  let (s, h, _) = inject_req(&server, "DELETE", "/exact", &[], b"").await;
  assert_eq!((s, h.get("allow")), (405, Some("GET, HEAD, OPTIONS")));
  assert_eq!(inject_req(&server, "PURGE", "/custom", &[], b"").await.0, 200);
  let (s, h, _) = inject_get(&server, "/custom").await;
  assert_eq!((s, h.get("allow")), (405, Some("OPTIONS, PURGE")));

  let req_no_q = Request::new("GET", "/exact", Headers::new(), None, BodyLimit::default());
  assert!(req_no_q.query().is_empty() && req_no_q.query_param("a").is_none());
  let req_q = Request::new("GET", "/exact?a=1&b=hello%20world", Headers::new(), None, BodyLimit::default());
  assert_eq!((req_q.path(), req_q.query_param("a"), req_q.query_param("b"), req_q.query().len()), ("/exact", Some("1"), Some("hello world"), 2));

  let tasks: Vec<_> = (0..8usize)
    .map(|_| {
      let srv = server.clone();
      tokio::spawn(async move {
        for _ in 0..20 {
          assert_eq!(inject_get(&srv, "/exact").await.0, 200);
        }
      })
    })
    .collect();
  for j in 0..10usize {
    let h = get_sync(&server, &ctx, format!("/dyn/{j}/:id"), |_, res| {
      res.text("ok");
      Ok(())
    });
    let (s, hdrs, _) = inject_req(&server, "POST", &format!("/dyn/{j}/99"), &[], b"").await;
    assert_eq!((s, hdrs.get("allow")), (405, Some("GET, HEAD, OPTIONS")));
    h.dispose();
    assert_eq!(inject_get(&server, &format!("/dyn/{j}/99")).await.0, 404);
  }
  for t in tasks {
    t.await.unwrap();
  }
  dispose(&ctx).await;
}

#[tokio::test]
async fn error_hooks_reset_pre_error_response_and_on_send_inspection() {
  let mut h = hdrs(&[("X-Keep", "1"), ("X-Drop", "2"), ("Vary", "Origin")]);
  h.retain_keys(|k| matches!(k, "x-keep" | "vary"));
  assert_eq!((h.get("x-keep"), h.get("vary"), h.get("x-drop")), (Some("1"), Some("Origin"), None));

  // 1. Passive ServerErrorEvent + on_send response inspection & header removal
  let ctx = Context::new();
  let (seen, _d) = observe_errors(&ctx);
  let server = start_server(&ctx, ServerConfig::default()).await;
  let g = server.group(&ctx, "");
  for (path, is_panic) in [("/on-send-err", false), ("/on-send-panic", true)] {
    g.register_http_with_hooks(
      "GET",
      path,
      async_handler(move |_, res| async move {
        if !is_panic {
          res.set_header("content-length", "2").set_header("content-encoding", "gzip");
        }
        res.text("ok");
        Ok(())
      }),
      RouteOptions::new(),
      RouteHooks::new().on_send(move |_, _| async move {
        assert!(!is_panic, "on-send-panic-boom");
        Err(ServerError::internal("on-send-boom"))
      }),
    )
    .unwrap();
  }
  get_sync(&server, &ctx, "/post-write-err", |_, res| {
    res.status(200).set_header("content-length", "15").text("already-written");
    Err(ServerError::internal("post-write-boom"))
  });

  let observed = Arc::new(Mutex::new(Vec::<(u16, Option<String>, bool, bool)>::new()));
  let obs_h = Arc::clone(&observed);
  server
    .group(&ctx, "/inspect")
    .on_send(move |_, res| {
      let obs = Arc::clone(&obs_h);
      async move {
        let st = res.status_code();
        obs.lock().unwrap().push((st, res.header("X-Internal-Token"), res.has_header("x-internal-token"), res.has_header("x-does-not-exist")));
        res.remove_header("X-Internal-Token").set_header("x-observed-status", st.to_string());
        assert!(!res.has_header("x-internal-token") && res.header("x-internal-token").is_none());
        Ok(())
      }
    })
    .get_async("/created", |_, res| async move {
      res.status(201).set_header("X-Internal-Token", "secret-42").set_header("x-public", "visible").text("created");
      Ok(())
    })
    .unwrap();

  for path in ["/on-send-err", "/on-send-panic", "/post-write-err"] {
    let r = send_get(&server, path).await;
    let (_, msg, code) = crate::common::decode_error_fields(ErrorFormat::Legacy, r.body());
    assert_eq!((r.status(), r.header("content-type").as_deref(), r.header("content-encoding")), (500, Some(crate::common::expected_error_ct(ErrorFormat::Legacy)), None));
    assert_eq!(code.as_deref(), Some("INTERNAL_ERROR"));
    assert!(!msg.contains("already-written"));
  }
  assert_eq!(seen.lock().unwrap().len(), 3);

  let r = send_get(&server, "/inspect/created").await;
  assert_eq!(
    (r.status(), r.text().as_str(), r.header("x-observed-status").as_deref(), r.header("x-public").as_deref(), r.header("x-internal-token")),
    (201, "created", Some("201"), Some("visible"), None)
  );
  assert_eq!(*observed.lock().unwrap(), vec![(201, Some("secret-42".into()), true, false)]);
  dispose(&ctx).await;

  // 2. Active ServerErrorEvent hook writes custom 503 after pre-error writes
  let ctx2 = Context::new();
  on_cascade::<ServerErrorEvent, _, _>(&ctx2, |p, _| async move {
    assert!(!p.res.is_finalized());
    p.res.status(503).text("custom-error-fallback");
    Ok(Ok(()))
  });
  let srv2 = start_server(&ctx2, ServerConfig::default()).await;
  srv2
    .group(&ctx2, "")
    .register_http_with_hooks(
      "GET",
      "/on-send-err",
      async_handler(|_, res| async move {
        res.set_header("content-type", "text/html").set_header("content-encoding", "gzip").text("<h1>ok</h1>");
        Ok(())
      }),
      RouteOptions::new(),
      RouteHooks::new().on_send(|_, _| async { Err(ServerError::internal("on-send-boom")) }),
    )
    .unwrap();
  get_sync(&srv2, &ctx2, "/post-write-err", |_, res| {
    res.status(200).text("already-written");
    Err(ServerError::internal("post-write-boom"))
  });
  for path in ["/on-send-err", "/post-write-err"] {
    let r = send_get(&srv2, path).await;
    assert_eq!((r.status(), r.header("content-type").as_deref(), r.header("content-encoding"), r.text().as_str()), (503, Some("text/plain; charset=utf-8"), None, "custom-error-fallback"));
  }
  dispose(&ctx2).await;
}

// ---------------------------------------------------------------------------
// Extractors, Cookies, Redirects, Postcard, Accept Negotiation, Status Text
// ---------------------------------------------------------------------------

#[cfg(feature = "json")]
#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
struct SearchQuery {
  q: String,
  #[serde(default = "default_page")]
  page: u32,
  tag: Option<String>,
}
#[cfg(feature = "json")]
fn default_page() -> u32 {
  1
}
#[cfg(feature = "json")]
#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
struct OptionalQuery {
  q: Option<String>,
  #[serde(default)]
  limit: u32,
}
#[cfg(feature = "json")]
#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
struct LoginForm {
  username: String,
  remember: bool,
  note: Option<String>,
}
#[cfg(feature = "json")]
#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
struct OrgItemParams {
  org: String,
  id: u64,
}
#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
struct PostcardEcho {
  id: u64,
  label: String,
  tags: Vec<String>,
}

#[cfg(feature = "json")]
#[tokio::test]
async fn extractors_json_form_query_and_params() {
  #[derive(Debug, PartialEq, Deserialize, Serialize)]
  struct NewtypeId(u32);
  #[derive(Debug, PartialEq, Deserialize, Serialize)]
  #[serde(rename_all = "lowercase")]
  enum Mode {
    Fast,
    Safe,
  }
  #[derive(Debug, PartialEq, Deserialize, Serialize)]
  struct RichParams {
    id: NewtypeId,
    flag: bool,
    ratio: f64,
    ch: char,
    mode: Mode,
    #[serde(default)]
    opt: Option<u16>,
  }

  let (ctx, server) = start_default().await;

  server
    .post_async(&ctx, "/json", |req, res| async move {
      let v: Value = req.json().await?;
      res.json(&json!({ "echo": v }))?;
      Ok(())
    })
    .unwrap();
  server
    .on_with_options(&ctx, "POST", "/limited", RouteOptions::new().with_body_limit(BodyLimit::Bytes(64)), |req, res| async move {
      let v: Value = req.json().await?;
      res.json(&json!({ "echo": v }))?;
      Ok(())
    })
    .unwrap();
  server
    .post_async(&ctx, "/form", |req, res| async move {
      res.json(&req.form().await?)?;
      Ok(())
    })
    .unwrap();
  server
    .on_with_options(&ctx, "POST", "/login", RouteOptions::new().with_body_limit(BodyLimit::Bytes(64)), |req, res| async move {
      res.json(&req.form_as::<LoginForm>().await?)?;
      Ok(())
    })
    .unwrap();
  get_sync(&server, &ctx, "/search", |req, res| {
    res.json(&json!({ "parsed": req.query_as::<SearchQuery>()?, "first_tag": req.query_param("tag") }))?;
    Ok(())
  });
  get_sync(&server, &ctx, "/optional", |req, res| {
    res.json(&req.query_as::<OptionalQuery>()?)?;
    Ok(())
  });
  get_sync(&server, &ctx, "/dup", |req, res| {
    res.json(&json!({ "first_tag": req.query_param("tag"), "pairs": req.query_as::<Vec<(String, String)>>()? }))?;
    Ok(())
  });
  get_sync(&server, &ctx, "/orgs/:org/items/:id", |req, res| {
    let (id, all): (u64, OrgItemParams) = (req.param_as("id")?, req.params_as()?);
    assert_eq!(id, all.id);
    res.json(&all)?;
    Ok(())
  });
  get_sync(&server, &ctx, "/missing-param", |req, res| {
    let _: u64 = req.param_as("id")?;
    res.text("unreachable");
    Ok(())
  });
  get_sync(&server, &ctx, "/empty-params", |req, res| {
    res.json(&req.params_as::<OptionalQuery>()?)?;
    Ok(())
  });
  get_sync(&server, &ctx, "/rich/:id/:flag/:ratio/:ch/:mode", |req, res| {
    res.json(&req.params_as::<RichParams>()?)?;
    Ok(())
  });

  // JSON & raw form
  let ok = send_post_ct(&server, "/json", "application/json", br#"{"a":1}"#).await;
  assert!(ok.status == 200 && ok.text().contains(r#""a":1"#));
  assert_eq!(send_post(&server, "/json", b"{bad").await.status, 400);
  assert_eq!(send_post(&server, "/limited", vec![b'x'; 128]).await.status, 413);
  let form = send_post_ct(&server, "/form", "application/x-www-form-urlencoded", b"name=alice&role=admin").await;
  assert!(form.status == 200 && form.text().contains("alice"));
  assert_eq!(send_post_ct(&server, "/form", "text/plain", b"a=1").await.status, 415);

  // Typed form_as
  let login = send_post_ct(&server, "/login", "application/x-www-form-urlencoded; charset=utf-8", b"username=alice%40example.com&remember=true&note=hi+there").await;
  assert_eq!((login.status(), login.json::<LoginForm>()), (200, LoginForm { username: "alice@example.com".into(), remember: true, note: Some("hi there".into()) }));
  assert_eq!(send_post_ct(&server, "/login", "application/json", b"{}").await.status(), 415);
  let bad_form = send_post_ct(&server, "/login", "application/x-www-form-urlencoded", b"username=bob&remember=maybe").await;
  assert_eq!((bad_form.status(), bad_form.json::<Value>()["code"].as_str()), (400, Some("INVALID_FORM")));
  let big_form = send_post_ct(&server, "/login", "application/x-www-form-urlencoded", format!("username={}&remember=true", "x".repeat(128)).into_bytes()).await;
  assert_eq!((big_form.status(), big_form.json::<Value>()["code"].as_str()), (413, Some("PAYLOAD_TOO_LARGE")));

  // Query
  let body: Value = send_get(&server, "/search?q=hello%20world&tag=rust").await.json();
  assert_eq!((&body["parsed"]["q"], &body["parsed"]["page"], &body["parsed"]["tag"], &body["first_tag"]), (&json!("hello world"), &json!(1), &json!("rust"), &json!("rust")));
  let dup: Value = send_get(&server, "/dup?tag=rust&tag=web").await.json();
  assert_eq!((&dup["first_tag"], &dup["pairs"]), (&json!("rust"), &json!([["tag", "rust"], ["tag", "web"]])));
  assert_eq!(send_get(&server, "/optional").await.json::<OptionalQuery>(), OptionalQuery { q: None, limit: 0 });
  for bad in ["/search?q=ok&tag=rust&tag=web", "/search?page=2", "/search?q=ok&page=notanumber"] {
    let r = send_get(&server, bad).await;
    assert_eq!((r.status(), r.json::<Value>()["code"].as_str()), (400, Some("INVALID_QUERY")));
  }

  // Params
  assert_eq!(send_get(&server, "/orgs/cordis%20labs/items/42").await.json::<OrgItemParams>(), OrgItemParams { org: "cordis labs".into(), id: 42 });
  assert_eq!(send_get(&server, "/empty-params").await.json::<OptionalQuery>(), OptionalQuery { q: None, limit: 0 });
  assert_eq!(send_get(&server, "/rich/7/true/1.5/x/fast").await.json::<RichParams>(), RichParams { id: NewtypeId(7), flag: true, ratio: 1.5, ch: 'x', mode: Mode::Fast, opt: None });
  for bad in ["/orgs/cordis/items/abc", "/missing-param", "/rich/7/notbool/1.5/x/fast", "/rich/7/true/1.5/ab/fast", "/rich/7/true/1.5/x/unknown"] {
    let r = send_get(&server, bad).await;
    assert_eq!((r.status(), r.json::<Value>()["code"].as_str()), (400, Some("INVALID_PARAM")), "url={bad}");
  }
  dispose(&ctx).await;
}

#[tokio::test]
async fn cookies_no_content_redirects_and_postcard_body_limits() {
  #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
  enum NestedPostcard {
    Leaf(u32),
    Wrap(Box<NestedPostcard>),
  }

  let set_hdr = format_set_cookie("sid", "sid-123", &CookieOptions::new()).unwrap();
  assert!(set_hdr.contains("HttpOnly") && set_hdr.contains("SameSite=Lax"));
  assert_internal_err(format_set_cookie("sid", "val", &CookieOptions { same_site: Some(SameSite::None), secure: false, ..CookieOptions::default() }), "invalid cookie");

  let (ctx, server) = start_no_comp().await;

  get_sync(&server, &ctx, "/cookie-read", |req, res| {
    res.text(format!("session={};theme={}", req.cookie("session").unwrap_or("missing"), req.cookie("theme").unwrap_or("none")));
    Ok(())
  });
  get_sync(&server, &ctx, "/cookie-set", |_, res| {
    let sid = CookieOptions::new().with_path("/").with_max_age(3600).with_http_only(true).with_secure(true).with_same_site(SameSite::Strict);
    let theme = CookieOptions::new().with_path("/").with_http_only(false).with_same_site(SameSite::Lax);
    res.set_cookie("session", "tok123", &sid)?.set_cookie("theme", "dark", &theme)?.text("ok");
    Ok(())
  });
  post_sync(&server, &ctx, "/logout", |_, res| {
    let opts = CookieOptions::new().with_path("/app").with_domain("example.com").with_max_age(3600).with_http_only(true).with_secure(true).with_same_site(SameSite::Strict);
    res.set_header("content-type", "application/json").set_header("content-length", "42").clear_cookie("session", &opts)?.no_content();
    assert!(res.status_code() == 204 && res.is_finalized() && !res.has_header("content-type") && !res.has_header("content-length"));
    Ok(())
  });
  get_sync(&server, &ctx, "/redir-default", |_, res| {
    res.redirect("/dashboard")?;
    Ok(())
  });
  post_sync(&server, &ctx, "/redir-temp", |_, res| {
    res.redirect_temporary("/v2/submit")?;
    Ok(())
  });
  get_sync(&server, &ctx, "/redir-perm", |_, res| {
    res.redirect_permanent("https://example.com/new")?;
    Ok(())
  });
  get_sync(&server, &ctx, "/redir-302", |_, res| {
    res.redirect_with_status(302, "/found")?;
    Ok(())
  });
  server
    .post_async(&ctx, "/postcard", |req, res| async move {
      let mut m: PostcardEcho = req.postcard().await?;
      m.tags.push("server".into());
      res.postcard(&m)?;
      Ok(())
    })
    .unwrap();
  server
    .post_async(&ctx, "/postcard-nested", |req, res| async move {
      res.postcard(&req.postcard::<NestedPostcard>().await?)?;
      Ok(())
    })
    .unwrap();
  for (path, lim) in [("/postcard-small", BodyLimit::Bytes(64)), ("/postcard-8m", BodyLimit::Bytes(8 * 1024 * 1024)), ("/postcard-unlimited", BodyLimit::Unlimited)] {
    server
      .on_with_options(&ctx, "POST", path, RouteOptions::new().with_body_limit(lim), |req, res| async move {
        let p: Vec<u8> = req.postcard().await?;
        res.text(p.len().to_string());
        Ok(())
      })
      .unwrap();
  }

  // Cookies + clear_cookie + no_content
  let rc = send_get_hdr(&server, "/cookie-read", "cookie", "session=abc123; theme=solarized").await;
  assert_eq!((rc.status(), rc.text().as_str()), (200, "session=abc123;theme=solarized"));
  assert_eq!(send_get(&server, "/cookie-read").await.text(), "session=missing;theme=none");

  let rset = send_get(&server, "/cookie-set").await;
  let sc = rset.headers().get_all("set-cookie");
  assert_eq!((rset.status(), sc.len()), (200, 2));
  assert!(["session=tok123", "Max-Age=3600", "HttpOnly", "Secure", "SameSite=Strict"].iter().all(|s| sc[0].contains(s)));
  assert!(sc[1].contains("theme=dark") && !sc[1].contains("HttpOnly") && sc[1].contains("SameSite=Lax"));

  let lo = send(&server, TestRequest::post("/logout")).await;
  assert_eq!(
    (lo.status(), lo.body().is_empty(), lo.header("content-type"), lo.headers().get_all("set-cookie")),
    (204, true, None, vec!["session=; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Domain=example.com; Path=/app; HttpOnly; Secure; SameSite=Strict"])
  );

  // Redirects + validation
  for (req, status, loc) in [
    (TestRequest::get("/redir-default"), 303, "/dashboard"),
    (TestRequest::post("/redir-temp"), 307, "/v2/submit"),
    (TestRequest::get("/redir-perm"), 308, "https://example.com/new"),
    (TestRequest::get("/redir-302"), 302, "/found"),
  ] {
    let r = send(&server, req).await;
    assert_eq!((r.status(), r.header("location").as_deref(), r.body().is_empty()), (status, Some(loc), true));
  }
  let res = Response::new();
  for bad_loc in ["/ok\r\nSet-Cookie: evil=1", "/ok\nX-Injected: 1", "/ok\r", "/ok\0", ""] {
    assert_internal_err(res.redirect(bad_loc), "redirect location");
  }
  assert_internal_err(res.redirect_with_status(200, "/ok"), "redirect status");
  assert_internal_err(res.redirect_with_status(404, "/ok"), "redirect status");
  assert_internal_err(res.set_cookie("bad;name", "val", &CookieOptions::new()), "cookie");
  assert_internal_err(res.clear_cookie("bad;name", &CookieOptions::new()), "cookie");
  let bad_ss = CookieOptions::new().with_same_site(SameSite::None).with_secure(false);
  assert_internal_err(res.set_cookie("ok", "val", &bad_ss), "invalid cookie");
  assert_internal_err(res.clear_cookie("ok", &bad_ss), "invalid cookie");
  let exp_hdr = format_set_cookie("sid", "v", &CookieOptions::new().with_expires(1_700_000_000)).unwrap();
  assert!(exp_hdr.contains("; Expires=Tue, 14 Nov 2023 22:13:20 GMT") && !exp_hdr.contains("; Partitioned"));
  for bad_exp in [253_402_300_800u64, u64::MAX] {
    let o = CookieOptions::new().with_expires(bad_exp);
    assert_internal_err(format_set_cookie("sid", "v", &o), "invalid cookie");
    assert_internal_err(res.set_cookie("sid", "v", &o), "invalid cookie");
  }
  let bad_part = CookieOptions::new().with_partitioned(true);
  assert_internal_err(format_set_cookie("chips", "v", &bad_part), "invalid cookie");
  assert_internal_err(res.set_cookie("chips", "v", &bad_part), "invalid cookie");
  assert_internal_err(res.clear_cookie("chips", &bad_part), "invalid cookie");
  let chips_opts = CookieOptions::new().with_path("/embed").with_secure(true).with_same_site(SameSite::None).with_partitioned(true);
  let chips_hdr = format_set_cookie("chips", "abc", &chips_opts).unwrap();
  assert_eq!(chips_hdr, "chips=abc; Path=/embed; HttpOnly; Secure; SameSite=None; Partitioned");
  let clear_res = Response::new();
  clear_res.clear_cookie("chips", &chips_opts).unwrap();
  assert_eq!(clear_res.header("set-cookie").as_deref(), Some("chips=; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/embed; HttpOnly; Secure; SameSite=None; Partitioned"));
  #[cfg(feature = "json")]
  {
    let legacy: CookieOptions = serde_json::from_str(r#"{"path":"/","domain":null,"max_age":null,"http_only":true,"secure":false,"same_site":"Lax"}"#).unwrap();
    assert_eq!((legacy.expires, legacy.partitioned), (None, false));
  }

  // Postcard roundtrip, depth/trailing rejection, and body limits (64B, 8MiB, Unlimited)
  let encoded = encode_postcard(&PostcardEcho { id: 7, label: "cordis".into(), tags: vec!["rust".into()] }).unwrap();
  let rpc = send_post_ct(&server, "/postcard", POSTCARD_CONTENT_TYPE, encoded.clone()).await;
  assert_eq!((rpc.status(), rpc.header("content-type").as_deref()), (200, Some(POSTCARD_CONTENT_TYPE)));
  assert_eq!(decode_postcard_bounded::<PostcardEcho>(rpc.body()).unwrap(), PostcardEcho { id: 7, label: "cordis".into(), tags: vec!["rust".into(), "server".into()] });

  let shallow = NestedPostcard::Wrap(Box::new(NestedPostcard::Leaf(42)));
  let sr = send_post_ct(&server, "/postcard-nested", POSTCARD_CONTENT_TYPE, encode_postcard(&shallow).unwrap()).await;
  assert_eq!((sr.status(), decode_postcard_bounded::<NestedPostcard>(sr.body()).unwrap()), (200, shallow));

  let large_payload = vec![0x5a_u8; 4 * 1024 * 1024 + 1024];
  let encoded_large = encode_postcard(&large_payload).unwrap();
  for path in ["/postcard-8m", "/postcard-unlimited"] {
    let r = send_post_ct(&server, path, POSTCARD_CONTENT_TYPE, encoded_large.clone()).await;
    assert_eq!((r.status(), r.text().parse::<usize>().ok()), (200, Some(large_payload.len())));
  }
  assert_eq!(server.inject(Request::new("POST", "/postcard-small", hdrs(&[("content-type", POSTCARD_CONTENT_TYPE)]), Some(encoded_large), BodyLimit::default())).await.status, 413);

  let (mut trailing_pc, mut deep, mut trail_vec) = (encoded, vec![1u8; 200], encode_postcard(&vec![1u8, 2, 3]).unwrap());
  trailing_pc.extend_from_slice(&[0xaa, 0xbb]);
  deep.extend_from_slice(&[0, 0]);
  trail_vec.push(0xff);
  for (path, body, status, code) in [
    ("/postcard", vec![0xff, 0xff], 400, "INVALID_POSTCARD"),
    ("/postcard", trailing_pc, 400, "INVALID_POSTCARD"),
    ("/postcard-nested", deep, 400, "INVALID_POSTCARD"),
    ("/postcard-unlimited", trail_vec, 400, "INVALID_POSTCARD"),
    ("/postcard-small", encode_postcard(&vec![0x5a_u8; 128]).unwrap(), 413, "PAYLOAD_TOO_LARGE"),
  ] {
    let r = send_post_ct(&server, path, POSTCARD_CONTENT_TYPE, body).await;
    let (err_st, _, err_code) = crate::common::decode_error_fields(ErrorFormat::Legacy, r.body());
    assert_eq!((r.status(), err_st, err_code.as_deref()), (status, status, Some(code)), "path={path}");
  }
  dispose(&ctx).await;
}

#[cfg(not(feature = "json"))]
#[tokio::test]
async fn non_json_write_error_postcard_encodes_problem_details_and_legacy_cleanly() {
  use crate::common::{DecodedLegacyError, DecodedProblemDetailsError};
  let tricky_msg = "bad \"quote\" \\slash\\\x08\x0c\n\r\t\x00\x1fend";

  for (format, expose) in [(ErrorFormat::ProblemDetails, false), (ErrorFormat::Legacy, true)] {
    let (ctx, srv) = in_mem(ServerConfig { error_format: format, expose_internal_errors: expose, ..no_comp_cfg() });
    get_sync(&srv, &ctx, "/with-code", move |_, _| Err(HttpError::new(422, Some(tricky_msg)).with_code("E\"\\1").into()));
    get_sync(&srv, &ctx, "/no-code", |_, _| Err(HttpError::new(404, Some("plain not found")).into()));
    get_sync(&srv, &ctx, "/internal", |_, _| Err(ServerError::internal("secret\nboom")));

    for (path, status, title, expected_msg, expected_code) in [
      ("/with-code", 422u16, "Unprocessable Entity", tricky_msg, Some("E\"\\1")),
      ("/no-code", 404, "Not Found", "plain not found", None),
      ("/internal", 500, "Internal Server Error", if expose { "secret\nboom" } else { "Internal Server Error" }, Some("INTERNAL_ERROR")),
    ] {
      let r = srv.inject(Request::get(path)).await;
      assert_eq!((r.status, r.headers.get("content-type")), (status, Some(POSTCARD_CONTENT_TYPE)));
      let raw = r.bytes().await.unwrap();
      match format {
        ErrorFormat::Legacy => {
          assert_eq!(decode_postcard_bounded::<DecodedLegacyError>(&raw).unwrap(), DecodedLegacyError { status, message: expected_msg.into(), code: expected_code.map(str::to_owned) })
        }
        ErrorFormat::ProblemDetails => assert_eq!(
          decode_postcard_bounded::<DecodedProblemDetailsError>(&raw).unwrap(),
          DecodedProblemDetailsError { kind: "about:blank".into(), title: title.into(), status, detail: expected_msg.into(), code: expected_code.map(str::to_owned) }
        ),
      }
    }
    dispose(&ctx).await;
  }
}

#[cfg(feature = "json")]
async fn named_user_handler(req: Request, res: Response) -> Result<(), ServerError> {
  res.json(&json!({ "user_id": req.param_as::<u64>("id")? }))?;
  Ok(())
}

#[cfg(feature = "json")]
#[tokio::test]
async fn ergonomic_async_handlers_on_server_and_route_group() {
  let (ctx, server) = start_default().await;

  server.get_async(&ctx, "/users/:id", named_user_handler).unwrap();
  server
    .post_async(&ctx, "/echo", |req, res| async move {
      res.status(201).text(format!("echo:{}", req.text().await?));
      Ok(())
    })
    .unwrap();
  server
    .on(&ctx, "PUT", "/items/:id", |req, res| async move {
      res.text(format!("put:{}", req.param_as::<u64>("id")?));
      Ok(())
    })
    .unwrap();
  server
    .get(
      &ctx,
      "/chain",
      async_middleware(|_, res, next| async move {
        res.set_header("x-mw", "ran");
        next.run().await
      }),
      RouteOptions::new(),
    )
    .unwrap();
  server
    .get(
      &ctx,
      "/chain",
      async_handler(|_, res| async move {
        res.text("chained-ok");
        Ok(())
      }),
      RouteOptions::new(),
    )
    .unwrap();

  let api = server.group(&ctx, "/api/v1");
  api.get_async("/users/:id", named_user_handler).unwrap();
  api
    .delete_async("/users/:id", |req, res| async move {
      res.status(200).text(format!("deleted:{}", req.param_as::<u64>("id")?));
      Ok(())
    })
    .unwrap();
  api
    .fallback_async(|req, res| async move {
      res.status(404).text(format!("api-404:{}", req.path()));
      Ok(())
    })
    .unwrap();
  server
    .fallback_async(&ctx, |req, res| async move {
      res.status(404).text(format!("root-404:{}", req.path()));
      Ok(())
    })
    .unwrap();

  assert_eq!(send_get(&server, "/users/42").await.json::<Value>()["user_id"], 42);
  let r2 = send_post(&server, "/echo", b"hello").await;
  assert_eq!((r2.status(), r2.text().as_str()), (201, "echo:hello"));
  assert_eq!(send(&server, TestRequest::put("/items/9")).await.text(), "put:9");
  let r4 = send_get(&server, "/chain").await;
  assert_eq!((r4.status(), r4.header("x-mw").as_deref(), r4.text().as_str()), (200, Some("ran"), "chained-ok"));
  assert_eq!(send_get(&server, "/api/v1/users/99").await.json::<Value>()["user_id"], 99);
  assert_eq!(send(&server, TestRequest::delete("/api/v1/users/99")).await.text(), "deleted:99");
  assert_eq!((send_get(&server, "/api/v1/unknown").await.status(), send_get(&server, "/api/v1/unknown").await.text().as_str()), (404, "api-404:/api/v1/unknown"));
  assert_eq!((send_get(&server, "/missing").await.status(), send_get(&server, "/missing").await.text().as_str()), (404, "root-404:/missing"));
  dispose(&ctx).await;
}

#[tokio::test]
async fn accept_negotiation_rfc9110_malformed_params_and_406() {
  let cases: &[(Option<&str>, &[&str], Option<&str>)] = &[
    (None, &["application/json", "text/html"], Some("application/json")),
    (Some(""), &["application/json", "text/html"], Some("application/json")),
    (Some("   \t  "), &["text/html", "application/json"], Some("text/html")),
    (None, &[], None),
    (Some("*/*"), &[], None),
    (Some("APPLICATION/JSON"), &["text/html", "application/json"], Some("application/json")),
    (Some("text/HTML; CHARSET=\"utf-8\""), &["text/html", "text/html; charset=utf-8"], Some("text/html; charset=utf-8")),
    (Some("text/html; level=1; q=0.9, text/html; q=0.5"), &["text/html", "text/html; level=1"], Some("text/html; level=1")),
    (Some("text/html; level=1; q=0.2, text/html; q=0.8"), &["text/html; level=1", "text/html"], Some("text/html")),
    (Some("text/*, text/html"), &["text/plain", "text/html"], Some("text/html")),
    (Some("*/*, text/*"), &["application/json", "text/plain"], Some("text/plain")),
    (Some("text/*"), &["application/json", "text/plain"], Some("text/plain")),
    (Some("*/*"), &["application/json", "text/plain"], Some("application/json")),
    (Some("image/*"), &["application/json", "text/plain"], None),
    (Some("text/html; q=0.5, application/json; q=0.9"), &["text/html", "application/json"], Some("application/json")),
    (Some("text/plain; q=0.8, text/html; q=0.8"), &["text/html", "text/plain"], Some("text/html")),
    (Some("text/html; level=1; q=0.8, text/html; q=0.8"), &["text/html", "text/html; level=1"], Some("text/html; level=1")),
    (Some("text/html; q=0, */*; q=0.8"), &["text/html", "application/json"], Some("application/json")),
    (Some("*/*; q=0.8, text/html; q=0"), &["text/html", "application/json"], Some("application/json")),
    (Some("text/html; q=0, */*; q=0"), &["text/html", "application/json"], None),
    (Some("application/json; q=0"), &["application/json"], None),
    (Some("application/json; q=1.5, text/plain; q=0.5"), &["application/json", "text/plain"], Some("text/plain")),
    (Some("application/json; q=-0.1, text/plain; q=0.5"), &["application/json", "text/plain"], Some("text/plain")),
    (Some("application/json; q=NaN, text/plain; q=0.5"), &["application/json", "text/plain"], Some("text/plain")),
    (Some("application/json; q=inf, text/plain; q=0.5"), &["application/json", "text/plain"], Some("text/plain")),
    (Some("application/json; q=abc, text/plain; q=0.5"), &["application/json", "text/plain"], Some("text/plain")),
    (Some("application/json; q=0.1234"), &["application/json"], None),
    (Some("application/json; q=2.0"), &["application/json"], None),
    (Some(r#"text/html; note="a\"b\\c""#), &["text/html", r#"text/html; note="a\"b\\c""#], Some(r#"text/html; note="a\"b\\c""#)),
    (Some(r#"text/html; note="unterminated"#), &[r#"text/html; note="unterminated""#], None),
    (Some(r#"text/html; note="unterminated"#), &["text/html; note=unterminated"], None),
    (Some(r#"text/html; note="bad\"#), &["text/html; note=bad"], None),
    (Some(r#"text/html; note="bad\", text/plain; q=0.5"#), &["text/html", "text/plain"], None),
    (Some(r#"text/html; note="a"extra, text/plain; q=0.5"#), &["text/html", "text/plain"], Some("text/plain")),
    (
      Some(r#"application/vnd.test; profile="a,b;c\"d\\e"; q=0.9, text/plain; q=0.5"#),
      &["text/plain", r#"application/vnd.test; profile="a,b;c\"d\\e""#],
      Some(r#"application/vnd.test; profile="a,b;c\"d\\e""#),
    ),
    (Some(r#"text/html; note="x, application/json; q=1"; q=0.2, text/plain; q=0.8"#), &["application/json", "text/plain"], Some("text/plain")),
    (Some("text/html; bad name=1, text/plain; q=0.5"), &["text/html", "text/plain"], Some("text/plain")),
    (Some("text/html; a/b=1"), &["text/html"], None),
    (Some("text/html; level=1; LEVEL=1; q=0.8, text/html; level=1; charset=utf-8; q=0.8"), &["text/html; level=1", "text/html; level=1; charset=utf-8"], Some("text/html; level=1; charset=utf-8")),
    (Some("text/html; level=1; level=1; q=0.8, text/html; charset=utf-8; q=0.8"), &["text/html; charset=utf-8", "text/html; level=1"], Some("text/html; charset=utf-8")),
    (Some("text/html; q=0.8; ext=1; flag=yes, text/plain; q=0.5"), &["text/plain", "text/html"], Some("text/html")),
    (Some("text/html; q=0.8; ext1=a; ext2=b, text/html; level=1; q=0.8"), &["text/html", "text/html; level=1"], Some("text/html; level=1")),
    (Some("*/html"), &["text/html"], None),
    (Some("*/html, text/plain; q=0.5"), &["text/html", "text/plain"], Some("text/plain")),
  ];
  for &(hdr, offered, expected) in cases {
    assert_eq!(negotiate_media_type(hdr, offered), expected, "hdr={hdr:?}");
  }
  for bad in [
    "text/html; charset=utf 8", r#"text/html; charset=utf"8"#, "text/html; profile=a/b", "text/html; version=(1)", "text/html; k=a=b", "text/html; charset=utf\x008", "text/html; charset=utf\x7f8",
    "text/html; charset=utf\r\n8", "text/html; note=\"bad\x00val\"", "text/html; note=\"bad\x0bval\"", "text/html; note=\"bad\x7fval\"", "text/html; note=\"bad\r\nval\"",
    "text/html; note=\"unterminated", "text/html; note=\"trailing\"junk", r#"text/html; note="dangling\"#,
  ] {
    assert_eq!(negotiate_media_type(Some(bad), &["text/html", "text/html; charset=utf-8"]), None);
    if bad.bytes().filter(|&b| b == b'"').count().is_multiple_of(2) {
      assert_eq!(negotiate_media_type(Some(&format!("{bad}, text/plain; q=0.5")), &["text/html", "text/plain"]), Some("text/plain"));
    }
  }

  let req = Request::new("GET", "/items", hdrs(&[("Accept", "text/html; q=0.4"), ("Accept", "application/json; q=0.9")]), None, BodyLimit::default());
  assert_eq!((req.accepts(&["text/html", "application/json"]), req.accepts(&["application/xml"]), req.accepts(&[])), (Some("application/json"), None, None));

  let (ctx, server) = start_default().await;
  get_sync(&server, &ctx, "/negotiate", |req, res| {
    match req.accepts(&["application/json", "text/plain"]) {
      Some("application/json") => {
        #[cfg(feature = "json")]
        res.json(&json!({ "ok": true }))?;
        #[cfg(not(feature = "json"))]
        {
          res.set_header("content-type", "application/json");
          res.bytes(Bytes::from_static(br#"{"ok":true}"#));
        }
      }
      Some("text/plain") => {
        res.text("ok");
      }
      _ => {
        res.status(406).text("Not Acceptable");
      }
    }
    Ok(())
  });
  get_sync(&server, &ctx, "/accept-check", |req, res| {
    match req.accepts(&["text/html; charset=utf-8", "text/plain"]) {
      Some(mt) => {
        res.text(mt);
      }
      None => {
        res.status(406).text("Not Acceptable");
      }
    }
    Ok(())
  });

  assert!(send_get(&server, "/negotiate").await.text().contains(r#""ok":true"#));
  let multi = send(&server, TestRequest::get("/negotiate").header("accept", "application/json; q=0.2").header("accept", "text/plain; q=0.8")).await;
  assert_eq!((multi.status(), multi.text().as_str()), (200, "ok"));
  assert_eq!(send_get_hdr(&server, "/negotiate", "accept", "application/xml").await.status(), 406);
  assert_eq!(send_get_hdr(&server, "/negotiate", "accept", "application/json; q=0, text/plain; q=0, */*; q=0.5").await.status(), 406);
  for bad in ["text/html; charset=utf 8", r#"text/html; charset=utf"8"#, "text/html; profile=a/b", "text/html; note=\"trailing\"junk"] {
    assert_eq!(send_get_hdr(&server, "/accept-check", "accept", bad).await.status, 406);
  }
  let valid = send_get_hdr(&server, "/accept-check", "accept", r#"text/html; charset="utf-8""#).await;
  assert_eq!((valid.status, valid.text().as_str()), (200, "text/html; charset=utf-8"));
  dispose(&ctx).await;
}

#[tokio::test]
async fn response_status_text_mutations_apply_data_wasm_and_feature_clears() {
  let (ctx, server) = start_no_comp().await;

  let observed = Arc::new(Mutex::new(Vec::<String>::new()));
  let obs_h = Arc::clone(&observed);
  let grp = server.group(&ctx, "/st").on_send(move |_, res| {
    let obs = Arc::clone(&obs_h);
    async move {
      obs.lock().unwrap().push(res.status_text());
      Ok(())
    }
  });
  for (path, code, st, check_st) in
    [("/custom", 418u16, "Short And Stout", Some("Short And Stout")), ("/cleared", 201, "", Some("Created")), ("/sanitized", 200, "Clean\r\nX-Evil: 1", None), ("/ctrl", 202, "\r\n\x00", None)]
  {
    grp
      .get_async(path, move |_, res| async move {
        res.status(code);
        if st.is_empty() {
          res.set_status_text("Temp");
        }
        res.set_status_text(st).text(if code == 418 { "tea" } else { "ok" });
        if let Some(exp) = check_st {
          assert_eq!(res.status_text(), exp);
        }
        Ok(())
      })
      .unwrap();
  }

  for (path, stale, code, body) in [("/apply/changed", "Stale Reason", 201u16, &b"created"[..]), ("/apply/same", "Kept Reason", 200, b"same")] {
    server
      .get(
        &ctx,
        path,
        Arc::new(move |_, res, _| {
          Box::pin(async move {
            res.status(200).set_status_text(stale);
            Ok(Some(HttpResponseData::new(code, Bytes::from_static(body))))
          })
        }),
        RouteOptions::new(),
      )
      .unwrap();
  }
  for (path, s1, t1, s2, t2, body, exp) in [
    ("/reason/static", 200u16, "Created", None, None, "ok", None),
    ("/reason/dynamic", 418, "Short And Stout", None, None, "tea", None),
    ("/mut/changed", 200, "Accepted", Some(201), None, "created", Some("Created")),
    ("/mut/same", 201, "Accepted", Some(201), None, "same", Some("Accepted")),
    ("/mut/after", 200, "Accepted", Some(201), Some("No Content"), "after", Some("No Content")),
  ] {
    get_sync(&server, &ctx, path, move |_, res| {
      res.status(s1).set_status_text(t1);
      if let Some(s) = s2 {
        res.status(s);
      }
      if let Some(t) = t2 {
        res.set_status_text(t);
      }
      res.text(body);
      if let Some(e) = exp {
        assert_eq!(res.status_text(), e);
      }
      Ok(())
    });
  }
  for (path, init_st, is_redir) in [("/nc/changed", 200u16, false), ("/nc/same", 204, false), ("/rd/changed", 200, true), ("/rd/same", 302, true)] {
    get_sync(&server, &ctx, path, move |_, res| {
      res.status(init_st).set_status_text("Accepted");
      if is_redir {
        res.redirect_with_status(302, "/next")?;
      } else {
        res.no_content();
      }
      Ok(())
    });
  }
  let _err_hook = on_cascade::<ServerErrorEvent, _, _>(&ctx, |p, next| async move {
    p.res.set_status_text("Accepted");
    next().await
  });
  get_sync(&server, &ctx, "/err/404", |_, _| Err(HttpError::new(404, Some("missing")).into()));

  #[cfg(feature = "ssr")]
  for (path, st, html) in [("/ssr/changed", 404u16, "<p>m</p>"), ("/ssr/same", 200, "<p>ok</p>")] {
    get_sync(&server, &ctx, path, move |_, res| {
      let o = RenderOptions::new();
      o.response.set_status(st);
      res.status(200).set_status_text("Accepted").set_html_with_options(html, &o);
      Ok(())
    });
  }

  for (path, status, exp_inj, exp_tcp) in [
    ("/st/custom", 418, Some("Short And Stout"), None),
    ("/st/cleared", 201, None, None),
    ("/st/sanitized", 200, Some("CleanX-Evil: 1"), None),
    ("/st/ctrl", 202, None, None),
    ("/apply/changed", 201, None, None),
    ("/apply/same", 200, Some("Kept Reason"), None),
    ("/reason/static", 200, Some("Created"), Some("Created")),
    ("/reason/dynamic", 418, Some("Short And Stout"), Some("I'm a teapot")),
    ("/mut/changed", 201, None, Some("Created")),
    ("/mut/same", 201, Some("Accepted"), Some("Accepted")),
    ("/mut/after", 201, Some("No Content"), Some("No Content")),
    ("/nc/changed", 204, None, Some("No Content")),
    ("/nc/same", 204, Some("Accepted"), Some("Accepted")),
    ("/rd/changed", 302, None, Some("Found")),
    ("/rd/same", 302, Some("Accepted"), Some("Accepted")),
    ("/err/404", 404, None, Some("Not Found")),
  ] {
    let inj = inject_get_raw(&server, path).await;
    assert_eq!((inj.status, inj.status_text.as_deref()), (status, exp_inj), "inject {path}");
    if let Some(t) = exp_tcp {
      let tcp = send_get(&server, path).await;
      assert_eq!((tcp.status, tcp.status_text.as_str()), (status, t), "tcp {path}");
    }
  }
  assert_eq!(*observed.lock().unwrap(), vec!["Short And Stout", "Created", "CleanX-Evil: 1", "Accepted"]);

  #[cfg(feature = "ssr")]
  for (path, status, exp_inj, exp_tcp) in [("/ssr/changed", 404, None, "Not Found"), ("/ssr/same", 200, Some("Accepted"), "Accepted")] {
    let (inj, tcp) = (inject_get_raw(&server, path).await, send_get(&server, path).await);
    assert_eq!((inj.status, inj.status_text.as_deref(), tcp.status, tcp.status_text.as_str()), (status, exp_inj, status, exp_tcp));
  }

  // Typed WASM middleware rejects invalid status_text and invalid response headers with 500
  for (path, st, hdrs_vec) in [
    ("/wasm/sanitize", "Safe\r\nX-Injected: 1", vec![]),
    ("/wasm/ctrl", "\r\n\x00", vec![]),
    ("/wasm/bad-space", "OK", vec![("Bad Header", "val")]),
    ("/wasm/bad-empty", "OK", vec![("", "val")]),
    ("/wasm/bad-crlf", "OK", vec![("x-test", "ok\r\nX-Injected: 1")]),
    ("/wasm/bad-nul", "OK", vec![("x-test", "ok\x00val")]),
    ("/wasm/bad-del", "OK", vec![("x-test", "ok\x7fval")]),
  ] {
    wasm_typed(&server, &ctx, "GET", path, move |_| {
      let headers: Vec<(String, String)> = hdrs_vec.iter().map(|&(k, v)| (k.into(), v.into())).collect();
      Ok(HttpResponseEnvelope { status: 200, status_text: st.into(), headers, body: b"ok".to_vec() })
    });
    let (inj, tcp) = (inject_get_raw(&server, path).await, send_get(&server, path).await);
    assert!(inj.status == 500 && !inj.headers.contains("x-injected") && tcp.status == 500 && !tcp.headers().contains("x-injected"), "path={path}");
  }
  dispose(&ctx).await;

  #[cfg(feature = "cors")]
  {
    let (ctx_c, srv_c) = start_no_comp().await;
    let _pre = on_cascade::<ServerRequestEvent, _, _>(&ctx_c, |p, next| async move {
      p.res.status(200).set_status_text("Accepted");
      next().await
    });
    let _cors = cors::register(&ctx_c, CorsConfig::default()).unwrap();
    let inj = inject_raw(&srv_c, "OPTIONS", "/api", &[("origin", "https://example.com"), ("access-control-request-method", "POST")]).await;
    let tcp = send(&srv_c, TestRequest::options("/api").header("origin", "https://example.com").header("access-control-request-method", "POST")).await;
    assert_eq!((inj.status, inj.status_text.as_deref(), tcp.status, tcp.status_text.as_str()), (204, None, 204, "No Content"));
    dispose(&ctx_c).await;
  }

  #[cfg(feature = "static-files")]
  {
    let app = crate::common::StaticApp::new("static-206-reason", &[("hello.txt", b"0123456789")], |_| {}).await;
    let _pre = on_cascade::<ServerRequestEvent, _, _>(&app.ctx, |p, next| async move {
      p.res.status(200).set_status_text("Accepted");
      next().await
    });
    let inj = inject_raw(&app.server, "GET", "/hello.txt", &[("range", "bytes=0-3")]).await;
    let tcp = send_get_hdr(&app.server, "/hello.txt", "range", "bytes=0-3").await;
    assert_eq!((inj.status, inj.status_text.as_deref(), tcp.status, tcp.status_text.as_str()), (206, None, 206, "Partial Content"));
    app.dispose().await;
  }
}

// ---------------------------------------------------------------------------
// CORS
// ---------------------------------------------------------------------------

#[cfg(feature = "cors")]
#[tokio::test]
async fn cors_preflight_origin_policies_reflect_and_error_reset() {
  let (ctx, server) = start_default().await;
  assert_internal_err(cors::register(&ctx, CorsConfig { origin: OriginPolicy::Any, credentials: true, ..CorsConfig::default() }), "CORS credentials");

  cors::register(
    &ctx,
    CorsConfig { origin: OriginPolicy::Exact("https://app.example".into()), credentials: true, exposed_headers: vec!["x-custom".into()], max_age: Some(600), ..CorsConfig::default() },
  )
  .unwrap();
  ok_route(&server, &ctx, "/api");
  get_sync(&server, &ctx, "/cors-fail", |_, res| {
    res.set_header("cache-control", "public, max-age=600").set_header("set-cookie", "sid=abc").set_header("location", "/next").set_header("content-disposition", "inline");
    Err(ServerError::internal("downstream failure"))
  });

  let preflight = |h: Option<&str>| {
    let req = TestRequest::options("/api").header("origin", "https://app.example").header("access-control-request-method", "POST");
    h.map_or(req.clone(), |v| req.header("access-control-request-headers", v))
  };
  let pre = send(&server, preflight(Some("authorization"))).await;
  assert_eq!(pre.status, 204);
  pre.assert_headers(&[
    ("access-control-allow-origin", Some("https://app.example")),
    ("access-control-allow-credentials", Some("true")),
    ("access-control-allow-headers", None),
    ("access-control-max-age", Some("600")),
  ]);
  let pv = pre.headers().get_all("vary");
  assert!(pv.iter().filter(|v| v.eq_ignore_ascii_case("origin")).count() == 1 && !pre.has_vary("access-control-request-headers"));

  let pre0 = send(&server, preflight(None)).await;
  assert!(pre0.status == 204 && pre0.header("access-control-allow-headers").is_none() && !pre0.has_vary("access-control-request-headers"));

  for origin in [None, Some("https://evil.example")] {
    let req = origin.map_or_else(|| TestRequest::get("/api"), |o| TestRequest::get("/api").header("origin", o));
    let r = send(&server, req).await;
    assert!(r.status == 200 && r.header("access-control-allow-origin").is_none() && r.headers().get_all("vary").iter().filter(|v| v.eq_ignore_ascii_case("origin")).count() == 1);
  }
  for bad_val in ["x-foo\x00bar", "x-foo\x0bbar", "x-foo\x7fbar", "x-foo\rbar", "x-foo\nbar", "x-foo\r\nX-Injected: evil"] {
    let raw = format!(
      "OPTIONS /api HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\nOrigin: https://app.example\r\nAccess-Control-Request-Method: POST\r\nAccess-Control-Request-Headers: {bad_val}\r\n\r\n",
      server.port()
    );
    let resp = String::from_utf8_lossy(&send_raw(&server, raw.as_bytes()).await).into_owned();
    assert!(resp.starts_with("HTTP/1.1 ") && !resp.to_ascii_lowercase().contains("x-injected"));
    if !bad_val.contains("\r\n") {
      assert!(resp.starts_with("HTTP/1.1 400"));
    }
  }

  // Non-credentialed CORS reflects Access-Control-Request-Headers and rejects control bytes (e.g. tab)
  let (ctx_nr, srv_nr) = start_default().await;
  cors::register(&ctx_nr, CorsConfig { origin: OriginPolicy::Exact("https://app.example".into()), credentials: false, ..CorsConfig::default() }).unwrap();
  ok_route(&srv_nr, &ctx_nr, "/api");
  let nr_ok = send(&srv_nr, preflight(Some("x-custom"))).await;
  assert_eq!((nr_ok.status, nr_ok.header("access-control-allow-headers").as_deref()), (204, Some("x-custom")));
  assert!(nr_ok.has_vary("access-control-request-headers"));
  let bad_tab = send(&srv_nr, preflight(Some("x-good\tx-bad"))).await;
  assert_eq!((bad_tab.status, bad_tab.header("access-control-allow-headers")), (400, None));
  dispose(&ctx_nr).await;

  // Error reset preserves CORS headers while stripping handler headers
  let fail = send_get_hdr(&server, "/cors-fail", "origin", "https://app.example").await;
  assert_eq!(fail.status, 500);
  fail.assert_headers(&[
    ("access-control-allow-origin", Some("https://app.example")),
    ("access-control-allow-credentials", Some("true")),
    ("access-control-expose-headers", Some("x-custom")),
    ("x-content-type-options", Some("nosniff")),
    ("cache-control", None),
    ("set-cookie", None),
    ("location", None),
    ("content-disposition", None),
  ]);
  assert!(fail.headers().contains("x-request-id") && fail.has_vary("origin"));
  dispose(&ctx).await;

  // Static allowed_headers & wildcard OriginPolicy::Any
  for (cfg, req, status, exp_hdr, hdr_name, vary_o, vary_acrh) in [
    (
      CorsConfig { origin: OriginPolicy::List(vec!["https://a.example".into()]), allowed_headers: Some(vec!["content-type".into()]), ..CorsConfig::default() },
      TestRequest::options("/api").header("origin", "https://a.example").header("access-control-request-method", "POST").header("access-control-request-headers", "x-custom"),
      204,
      Some("content-type"),
      "access-control-allow-headers",
      true,
      false,
    ),
    (CorsConfig { origin: OriginPolicy::Any, ..CorsConfig::default() }, TestRequest::get("/api").header("origin", "https://any.example"), 200, Some("*"), "access-control-allow-origin", false, false),
  ] {
    let (c, srv) = start_default().await;
    cors::register(&c, cfg).unwrap();
    ok_route(&srv, &c, "/api");
    let r = send(&srv, req).await;
    assert_eq!(
      (
        r.status,
        r.header(hdr_name).as_deref(),
        r.headers().get_all("vary").iter().any(|v| v.eq_ignore_ascii_case("origin")),
        r.headers().get_all("vary").iter().any(|v| v.eq_ignore_ascii_case("access-control-request-headers"))
      ),
      (status, exp_hdr, vary_o, vary_acrh)
    );
    dispose(&c).await;
  }

  // Reflect with credentials: true is rejected; Reflect without credentials rejects null, malformed, and duplicate Origin headers
  let (ctx_r, srv_r) = start_default().await;
  assert!(cors::register(&ctx_r, CorsConfig { origin: OriginPolicy::Reflect, credentials: true, ..CorsConfig::default() }).is_err());
  cors::register(&ctx_r, CorsConfig { origin: OriginPolicy::Reflect, credentials: false, ..CorsConfig::default() }).unwrap();
  ok_route(&srv_r, &ctx_r, "/reflect");
  for valid in ["https://app.example", "http://localhost:3000", "http://[::1]:8080"] {
    let r = send_get_hdr(&srv_r, "/reflect", "origin", valid).await;
    assert_eq!((r.status, r.header("access-control-allow-origin").as_deref(), r.header("access-control-allow-credentials").as_deref()), (200, Some(valid), None));
    assert!(r.headers().get_all("vary").iter().any(|v| v.eq_ignore_ascii_case("origin")));
  }
  for invalid in [
    "null", "NULL", "javascript:alert(1)", "file:///etc/passwd", "ftp://example.com", "https://app.example/", "https://app.example/path", "https://user@app.example", "https://app.example?q=1",
    "https://app.example#frag", "https://app.example:99999", "https://", "https://a.example, https://b.example", "https://app.example\t", "https://app.example\\evil",
  ] {
    let (st, h, _) = inject_req(&srv_r, "GET", "/reflect", &[("origin", invalid)], b"").await;
    assert_eq!((st, h.get("access-control-allow-origin"), h.get("access-control-allow-credentials")), (200, None, None), "origin={invalid:?}");
    assert!(h.get_all("vary").iter().any(|v| v.eq_ignore_ascii_case("origin")));
  }
  let (ds, dh, _) = inject_req(&srv_r, "GET", "/reflect", &[("origin", "https://a.example"), ("origin", "https://b.example")], b"").await;
  assert_eq!((ds, dh.get("access-control-allow-origin"), dh.get("access-control-allow-credentials")), (200, None, None));
  let pn = send(&srv_r, TestRequest::options("/reflect").header("origin", "null").header("access-control-request-method", "POST")).await;
  assert_eq!((pn.header("access-control-allow-origin"), pn.header("access-control-allow-credentials")), (None, None));
  dispose(&ctx_r).await;
}

#[cfg(feature = "cors")]
#[tokio::test]
async fn cors_preserves_preset_native_response_body() {
  let (ctx, server) = start_no_comp().await;
  let _preset = on_cascade::<ServerRequestEvent, _, _>(&ctx, |p, next| async move {
    match p.req.path() {
      "/preset-text" => {
        p.res.text("preset-native-text");
      }
      #[cfg(feature = "json")]
      "/preset-json" => {
        p.res.json(&json!({ "ok": true, "source": "middleware" })).unwrap();
      }
      _ => {}
    }
    next().await
  });
  cors::register(&ctx, CorsConfig { origin: OriginPolicy::Exact("https://app.example".into()), credentials: true, exposed_headers: vec!["x-custom".into()], ..CorsConfig::default() }).unwrap();
  get_sync(&server, &ctx, "/preset-text", |_, _| Ok(()));
  get_sync(&server, &ctx, "/preset-json", |_, _| Ok(()));

  let txt = send_get_hdr(&server, "/preset-text", "origin", "https://app.example").await;
  assert_eq!((txt.status, txt.text().as_str()), (200, "preset-native-text"));
  txt.assert_headers(&[("access-control-allow-origin", Some("https://app.example")), ("access-control-allow-credentials", Some("true")), ("access-control-expose-headers", Some("x-custom"))]);
  assert!(txt.has_vary("origin"));

  #[cfg(feature = "json")]
  {
    let js = send_get_hdr(&server, "/preset-json", "origin", "https://app.example").await;
    assert_eq!((js.status, js.json::<Value>()), (200, json!({ "ok": true, "source": "middleware" })));
    assert_eq!(js.header("access-control-allow-origin").as_deref(), Some("https://app.example"));
    assert!(js.has_vary("origin"));
  }

  let unm = send_get_hdr(&server, "/preset-text", "origin", "https://other.example").await;
  assert_eq!((unm.status, unm.text().as_str(), unm.header("access-control-allow-origin")), (200, "preset-native-text", None));
  assert!(unm.has_vary("origin"));

  let pre = send(&server, TestRequest::options("/preset-text").header("origin", "https://app.example").header("access-control-request-method", "GET")).await;
  assert_eq!((pre.status, pre.body.as_slice()), (204, &b""[..]));
  assert_eq!(pre.header("access-control-allow-origin").as_deref(), Some("https://app.example"));
  dispose(&ctx).await;
}

#[cfg(feature = "cors")]
#[tokio::test]
async fn cors_register_with_origin_predicate_subdomain_tenant_preflight_and_malformed_rejection() {
  use std::sync::atomic::{AtomicUsize, Ordering};

  let (ctx, srv) = in_mem(no_comp_cfg());
  let calls = Arc::new(AtomicUsize::new(0));
  let calls_cb = Arc::clone(&calls);

  // Default cfg.origin is OriginPolicy::Any, yet credentials: true is allowed with a predicate.
  cors::register_with_origin(
    &ctx,
    CorsConfig { credentials: true, allowed_headers: Some(vec!["x-tenant".into(), "content-type".into()]), exposed_headers: vec!["x-trace".into()], max_age: Some(600), ..CorsConfig::default() },
    move |origin, req| {
      calls_cb.fetch_add(1, Ordering::SeqCst);
      if let Some(tenant) = req.header_first("x-tenant") {
        let expected = format!("https://{tenant}.trusted.example");
        return origin == expected;
      }
      origin.ends_with(".trusted.example") && origin.starts_with("https://")
    },
  )
  .unwrap();
  ok_route(&srv, &ctx, "/data");

  // 1. Subdomain suffix match succeeds with credentials and Vary: Origin
  let (st, h, _) = inject_req(&srv, "GET", "/data", &[("origin", "https://app.trusted.example")], b"").await;
  assert_eq!(
    (st, h.get("access-control-allow-origin"), h.get("access-control-allow-credentials"), h.get("access-control-expose-headers")),
    (200, Some("https://app.trusted.example"), Some("true"), Some("x-trace"))
  );
  assert!(h.get_all("vary").iter().any(|v| v.eq_ignore_ascii_case("origin")));

  // 2. Non-matching valid origin is rejected, still emits Vary: Origin
  let (st, h, _) = inject_req(&srv, "GET", "/data", &[("origin", "https://evil.example")], b"").await;
  assert_eq!((st, h.get("access-control-allow-origin"), h.get("access-control-allow-credentials")), (200, None, None));
  assert!(h.get_all("vary").iter().any(|v| v.eq_ignore_ascii_case("origin")));

  // 3. Request-aware multi-tenant check
  let (st, h, _) = inject_req(&srv, "GET", "/data", &[("origin", "https://acme.trusted.example"), ("x-tenant", "acme")], b"").await;
  assert_eq!((st, h.get("access-control-allow-origin"), h.get("access-control-allow-credentials")), (200, Some("https://acme.trusted.example"), Some("true")));
  let (st, h, _) = inject_req(&srv, "GET", "/data", &[("origin", "https://other.trusted.example"), ("x-tenant", "acme")], b"").await;
  assert_eq!((st, h.get("access-control-allow-origin"), h.get("access-control-allow-credentials")), (200, None, None));
  assert!(h.get_all("vary").iter().any(|v| v.eq_ignore_ascii_case("origin")));

  // 4. Credentialed preflight OPTIONS response
  let (st, h, body) = inject_req(
    &srv,
    "OPTIONS",
    "/data",
    &[("origin", "https://acme.trusted.example"), ("x-tenant", "acme"), ("access-control-request-method", "POST"), ("access-control-request-headers", "x-tenant, content-type")],
    b"",
  )
  .await;
  assert_eq!((st, body.as_slice()), (204, &b""[..]));
  assert_eq!(
    (h.get("access-control-allow-origin"), h.get("access-control-allow-credentials"), h.get("access-control-max-age"), h.get("access-control-allow-headers")),
    (Some("https://acme.trusted.example"), Some("true"), Some("600"), Some("x-tenant, content-type"))
  );
  assert!(h.get_all("vary").iter().any(|v| v.eq_ignore_ascii_case("origin")));

  // 5. Malformed and `null` origins MUST be rejected BEFORE predicate execution
  calls.store(0, Ordering::SeqCst);
  for bad in [
    "null", "NULL", "https://evil.com?.trusted.example", "https://evil.com#.trusted.example", "https://user@app.trusted.example", "https://app.trusted.example/path", "javascript:alert(1)",
    "https://a.trusted.example, https://b.trusted.example",
  ] {
    let (st, h, _) = inject_req(&srv, "GET", "/data", &[("origin", bad)], b"").await;
    assert_eq!((st, h.get("access-control-allow-origin"), h.get("access-control-allow-credentials")), (200, None, None), "bad origin={bad:?}");
    assert!(h.get_all("vary").iter().any(|v| v.eq_ignore_ascii_case("origin")), "missing Vary: Origin for {bad:?}");
  }
  assert_eq!(calls.load(Ordering::SeqCst), 0, "malformed or null origins must never invoke predicate");

  dispose(&ctx).await;
}

// ---------------------------------------------------------------------------
// ACL
// ---------------------------------------------------------------------------

#[cfg(feature = "acl")]
#[tokio::test]
async fn acl_host_allow_deny_duplicates_ipv6_mapped_and_fallbacks() {
  // Unit checks: wildcards, IPv6, ports, malformed, large wildcard table, IPv4-mapped IPv6
  let cfg = AclConfig {
    allowed_hosts: Some(AllowedHosts::List(vec!["[::1]:9000".into(), "2001:0db8::1".into(), "*.example.com".into(), "127.0.0.1:8080".into()])),
    deny_hosts: vec!["[2001:db8::bad]:443".into(), "blocked.example.com:8443".into()],
  };
  for h in ["[::1]:8080", "[::1]", "::1", "[0:0:0:0:0:0:0:1]:8080", "[2001:db8::1]:443", "[2001:0DB8::1]:443", "2001:db8::1", "api.example.com:8080", "a.b.example.com", "127.0.0.1", "127.0.0.1:3000"]
  {
    assert!(cfg.allows_host(h), "allow {h:?}");
  }
  for h in ["[2001:db8::2]:443", "example.com", "evil-example.com", "blocked.example.com", "blocked.example.com:443", "[::1", "[::1]evil", "[not-an-ip]:8080", "api.example.com:notaport"] {
    assert!(!cfg.allows_host(h), "deny {h:?}");
  }

  let mut many_wc: Vec<String> = (0..256).map(|i| format!("*.tenant-{i}.service.internal")).collect();
  many_wc.push("*.sub.example.org".into());
  let large_m = AclConfig { allowed_hosts: Some(AllowedHosts::List(many_wc)), deny_hosts: vec!["*.blocked.tenant-42.service.internal".into()] }.compile();
  for h in ["api.tenant-42.service.internal", "a.b.c.tenant-255.service.internal:8443", "deep.sub.example.org."] {
    assert!(large_m.allows_host(h));
  }
  for h in ["tenant-42.service.internal", "evil-tenant-42.service.internal", "x.blocked.tenant-42.service.internal"] {
    assert!(!large_m.allows_host(h));
  }

  let deny_v6 = AclConfig { allowed_hosts: Some(AllowedHosts::Any), deny_hosts: vec!["[::1]".into(), "[2001:db8::1]:443".into()] };
  for (h, ok) in [("[::1]:8080", false), ("::1", false), ("[2001:db8::1]:443", false), ("2001:db8::1", false), ("[2001:db8::2]:443", true), ("[::1", false)] {
    assert_eq!(deny_v6.allows_host(h), ok);
  }

  let allow_dot = AclConfig { allowed_hosts: Some(AllowedHosts::List(vec!["*.example.com.".into(), "[::1]".into()])), deny_hosts: vec![] };
  for (h, ok) in [("api.example.com.", true), ("api.example.com.:8443", true), ("[::1]:8080", true), ("example.com.", false), ("", false), (".", false)] {
    assert_eq!(allow_dot.allows_host(h), ok);
  }

  let mapped_forms = [
    "[::ffff:127.0.0.1]", "[::ffff:127.0.0.1]:8080", "::ffff:127.0.0.1", "[::ffff:7f00:1]", "[::ffff:7f00:1]:8080", "::ffff:7f00:1", "[::FFFF:7F00:1]:8080", "[0:0:0:0:0:ffff:7f00:1]",
    "[0:0:0:0:0:ffff:127.0.0.1]:8080", "0:0:0:0:0:ffff:7f00:1",
  ];
  let deny_v4 = AclConfig { allowed_hosts: None, deny_hosts: vec!["127.0.0.1".into()] };
  let allow_v4 = AclConfig { allowed_hosts: Some(AllowedHosts::List(vec!["127.0.0.1:8080".into()])), deny_hosts: vec![] };
  let deny_mapped = AclConfig { allowed_hosts: None, deny_hosts: vec!["[::ffff:127.0.0.1]:8080".into()] };
  let allow_mapped = AclConfig { allowed_hosts: Some(AllowedHosts::List(vec!["::ffff:7f00:1".into()])), deny_hosts: vec![] };
  for h in mapped_forms {
    assert!(!deny_v4.allows_host(h) && allow_v4.allows_host(h), "mapped={h:?}");
  }
  for h in ["[::ffff:10.0.0.1]:8080", "[::1]:8080", "::1", "[2001:db8::1]:443", "2001:db8::1"] {
    assert!(deny_v4.allows_host(h));
  }
  for h in ["[::ffff:127.0.0.1", "[::ffff:127.0.0.1]:bad", "[::ffff:127.0.0.1]evil"] {
    assert!(!deny_v4.allows_host(h));
  }
  for h in ["[::ffff:10.0.0.1]", "[2001:db8::1]:443"] {
    assert!(!allow_v4.allows_host(h));
  }
  assert!(allow_v4.allows_host("[::1]:8080"));
  for (h, ok) in [("127.0.0.1", false), ("127.0.0.1:8080", false), ("[::ffff:7f00:1]:443", false), ("10.0.0.1", true), ("[::1]", true)] {
    assert_eq!(deny_mapped.allows_host(h), ok);
  }
  for (h, ok) in [("127.0.0.1", true), ("127.0.0.1:3000", true), ("[::ffff:127.0.0.1]:8080", true), ("10.0.0.1", false), ("::1", true)] {
    assert_eq!(allow_mapped.allows_host(h), ok);
  }

  // Live server matrix: allow/deny, trailing dots, duplicate Host, IPv6, IPv4-mapped IPv6
  let live_mapped = ["[::ffff:127.0.0.1]", "[::ffff:127.0.0.1]:8080", "[::ffff:7f00:1]:8080", "[0:0:0:0:0:ffff:7f00:1]"];
  for (acl_cfg, checks) in [
    (
      AclConfig { allowed_hosts: Some(AllowedHosts::List(vec!["*.example.com".into(), "[::1]".into()])), deny_hosts: vec!["blocked.example.com".into()] },
      vec![("api.example.com:8080", 200), ("blocked.example.com", 404), ("other.org", 404), ("[::1]:8080", 200), ("[2001:db8::1]:443", 404)],
    ),
    (deny_v4, vec![(live_mapped[0], 404), (live_mapped[1], 404), (live_mapped[2], 404), (live_mapped[3], 404), ("[::1]:8080", 200), ("10.0.0.1:8080", 200)]),
    (allow_v4, vec![(live_mapped[0], 200), (live_mapped[1], 200), (live_mapped[2], 200), (live_mapped[3], 200), ("[::ffff:10.0.0.1]:8080", 404), ("[::1]:8080", 200)]),
    (deny_mapped, vec![("127.0.0.1:8080", 404), ("10.0.0.1:8080", 200)]),
    (
      AclConfig { allowed_hosts: Some(AllowedHosts::Loopback), deny_hosts: vec![] },
      vec![("localhost", 200), ("localhost:3000", 200), ("127.0.0.1", 200), ("127.0.0.1:8080", 200), ("[::1]", 200), ("[::1]:8080", 200), ("example.com", 404), ("10.0.0.1", 404)],
    ),
    (
      AclConfig { allowed_hosts: Some(AllowedHosts::Loopback), deny_hosts: vec!["127.0.0.1".into()] },
      vec![("localhost:3000", 200), ("[::1]:8080", 200), ("127.0.0.1:8080", 404), ("example.com", 404)],
    ),
    (
      AclConfig { allowed_hosts: Some(AllowedHosts::List(vec![".example.com".into()])), deny_hosts: vec!["blocked.example.com".into()] },
      vec![("example.com", 200), ("example.com.", 200), ("sub.example.com", 200), ("a.b.example.com:8443", 200), ("evil-example.com", 404), ("blocked.example.com", 404)],
    ),
  ] {
    let (c, s) = start_default().await;
    acl::register(&c, acl_cfg).unwrap();
    ok_route(&s, &c, "/check");
    for (host, status) in checks {
      assert_eq!(send_get_hdr(&s, "/check", "host", host).await.status, status, "host={host:?}");
    }
    dispose(&c).await;
  }

  // Unit checks for AllowedHosts::Loopback (including bare ::1 & deny precedence) and leading-dot patterns
  let lb = AclConfig { allowed_hosts: Some(AllowedHosts::Loopback), deny_hosts: vec![] };
  for h in ["localhost", "localhost:3000", "127.0.0.1", "127.0.0.1:8080", "::1", "[::1]", "[::1]:8080"] {
    assert!(lb.allows_host(h), "loopback allow {h:?}");
  }
  for h in ["example.com", "10.0.0.1", "127.0.0.2"] {
    assert!(!lb.allows_host(h), "loopback deny {h:?}");
  }
  let lb_deny = AclConfig { allowed_hosts: Some(AllowedHosts::Loopback), deny_hosts: vec!["::1".into(), "localhost".into()] };
  assert!(lb_deny.allows_host("127.0.0.1:8080") && !lb_deny.allows_host("localhost") && !lb_deny.allows_host("::1") && !lb_deny.allows_host("[::1]:8080"));
  let dot = AclConfig { allowed_hosts: Some(AllowedHosts::List(vec![".example.com".into(), "..bad.com".into(), ".".into()])), deny_hosts: vec![] };
  for (h, ok) in
    [("example.com", true), ("example.com.", true), ("sub.example.com", true), ("a.b.example.com:8443", true), ("evil-example.com", false), ("bad.com", false), ("sub.bad.com", false), (".", false)]
  {
    assert_eq!(dot.allows_host(h), ok, "dot host={h:?}");
  }

  // Per-route overrides with AllowedHosts::Loopback and leading-dot patterns
  let (ctx_o, srv_o) = start_default().await;
  acl::register(&ctx_o, AclConfig { allowed_hosts: Some(AllowedHosts::Loopback), deny_hosts: vec!["blocked.example.com".into()] }).unwrap();
  srv_o
    .on_with_options(&ctx_o, "GET", "/dot", RouteOptions::new().with_allowed_hosts(AllowedHosts::List(vec![".example.com".into()])), |_req, res| async move {
      res.text("dot-ok");
      Ok(())
    })
    .unwrap();
  srv_o
    .on_with_options(&ctx_o, "GET", "/local", RouteOptions::new().with_allowed_hosts(AllowedHosts::Loopback), |_req, res| async move {
      res.text("local-ok");
      Ok(())
    })
    .unwrap();
  for (path, host, status) in [
    ("/dot", "example.com", 200),
    ("/dot", "api.example.com:8443", 200),
    ("/dot", "evil-example.com", 404),
    ("/dot", "blocked.example.com", 404),
    ("/dot", "localhost", 200),
    ("/dot", "other.org", 404),
    ("/local", "localhost:3000", 200),
    ("/local", "[::1]:8080", 200),
    ("/local", "example.com", 404),
  ] {
    assert_eq!(send_get_hdr(&srv_o, path, "host", host).await.status, status, "path={path} host={host:?}");
  }
  dispose(&ctx_o).await;

  // Trailing-dot/malformed bypasses & duplicate/comma-joined Host rejection
  let (ctx_d, srv_d) = start_default().await;
  let deny_cfg = AclConfig { allowed_hosts: None, deny_hosts: vec!["admin.internal".into(), "*.restricted.internal".into(), "::1".into()] };
  acl::register(&ctx_d, deny_cfg.clone()).unwrap();
  ok_route(&srv_d, &ctx_d, "/status");
  for bypass in ["admin.internal", "admin.internal.", "admin.internal..", "admin.internal.:8080", "api.restricted.internal.", "[::1]", "[::1]:8080", "::1", "", ".", "[::1"] {
    assert!(!deny_cfg.allows_host(bypass));
    assert!(matches!(send_get_hdr(&srv_d, "/status", "host", bypass).await.status, 400 | 404));
  }
  assert_eq!(send_get_hdr(&srv_d, "/status", "host", "public.example.com.").await.status, 200);
  for h_list in [
    &[("host", "admin.internal"), ("host", "public.example")][..],
    &[("host", "public.example"), ("host", "admin.internal")],
    &[("host", "public.example"), ("host", "public.example")],
    &[("host", "admin.internal, public.example")],
  ] {
    assert_eq!(inject_req(&srv_d, "GET", "/status", h_list, b"").await.0, 404);
  }
  assert_eq!(inject_req(&srv_d, "GET", "/status", &[("host", "public.example")], b"").await.0, 200);
  let raw_dup = String::from_utf8_lossy(&send_raw(&srv_d, b"GET /status HTTP/1.1\r\nHost: admin.internal\r\nHost: public.example\r\nConnection: close\r\n\r\n").await).into_owned();
  assert!(raw_dup.starts_with("HTTP/1.1 400") || raw_dup.starts_with("HTTP/1.1 404"));
  dispose(&ctx_d).await;

  // ACL blocks fallbacks & health routes; ServerRouteCheckEvent applies to fallbacks
  let (ctx_f, srv_f) = start_default().await;
  acl::register(&ctx_f, AclConfig { allowed_hosts: Some(AllowedHosts::List(vec!["app.example".into()])), deny_hosts: vec![] }).unwrap();
  for (p, b) in [("/explicit", "explicit-ok"), ("/healthz", "health-ok"), ("/readyz", "internal-db-canary")] {
    text_route(&srv_f, &ctx_f, "GET", p, b);
  }
  prefix_text_fallback(&srv_f, &ctx_f, "/api", 200, "API_FALLBACK_CANARY");
  root_text_fallback(&srv_f, &ctx_f, 200, "FALLBACK_CANARY");
  assert_eq!(inject_req(&srv_f, "GET", "/explicit", &[("host", "app.example"), ("host", "evil.example")], b"").await.0, 404);
  assert_eq!(inject_req(&srv_f, "GET", "/explicit", &[("host", "app.example"), ("host", "app.example")], b"").await.0, 404);
  for (m, p) in [("GET", "/explicit"), ("POST", "/explicit"), ("GET", "/unmatched"), ("GET", "/api/unmatched"), ("GET", "/healthz"), ("GET", "/readyz")] {
    let r = send(&srv_f, TestRequest::new(m, p).header("host", "evil.example")).await;
    assert!(r.status == 404 && r.header("allow").is_none() && !r.text().contains("CANARY") && !r.text().contains("internal-db-canary"));
  }
  for (p, exp) in [("/explicit", "explicit-ok"), ("/healthz", "health-ok"), ("/readyz", "internal-db-canary"), ("/api/unmatched", "API_FALLBACK_CANARY"), ("/unmatched", "FALLBACK_CANARY")] {
    assert_eq!(send_get_hdr(&srv_f, p, "host", "app.example").await.text(), exp);
  }
  dispose(&ctx_f).await;

  let (ctx_rc, srv_rc) = start_default().await;
  on_route_check(&ctx_rc, |p| {
    let RoutePatternDescriptor::Pattern { ref full_pattern, .. } = p.route.pattern;
    if p.req.header("x-skip-all").is_some() {
      return Ok(Some(true));
    }
    Ok((full_pattern == "/api" && p.req.header("x-skip-api").is_some()).then_some(true))
  });
  prefix_text_fallback(&srv_rc, &ctx_rc, "/api", 200, "api-fb");
  root_text_fallback(&srv_rc, &ctx_rc, 200, "root-fb");
  assert_eq!(send_get(&srv_rc, "/api/miss").await.text(), "api-fb");
  assert_eq!(send_get_hdr(&srv_rc, "/api/miss", "x-skip-api", "1").await.text(), "root-fb");
  let skipped = send_get_hdr(&srv_rc, "/api/miss", "x-skip-all", "1").await;
  assert!(skipped.status == 404 && !skipped.text().contains("fb"));
  dispose(&ctx_rc).await;
}

// ---------------------------------------------------------------------------
// Forwarded / TrustProxy & Serde schemas
// ---------------------------------------------------------------------------

#[cfg(feature = "forwarded")]
#[test]
fn trust_proxy_cidrs_presets_ipv4_mapped_large_o1_and_cross_crate_parity() {
  let ip = |s: &str| s.parse::<IpAddr>().unwrap();
  let check = |ranges: &[&str], cases: &[(&str, &str, &str)]| {
    let m = TrustProxyConfig::Ranges(ranges.iter().map(|&s| s.into()).collect()).compile();
    for &(peer, xff, expected) in cases {
      assert_eq!(m.resolve_client_ip(ip(peer), Some(xff)), ip(expected), "ranges={ranges:?} peer={peer}");
    }
  };

  let r10 = IpRange::parse("10.0.0.0/8").unwrap();
  assert!(r10.contains(ip("10.1.2.3")) && !r10.contains(ip("192.168.1.1")) && r10.contains(ip("::ffff:10.0.0.5")));
  assert_eq!(TrustProxyConfig::Ranges(vec!["loopback".into(), "10.0.0.0/8".into()]).resolve_client_ip(ip("127.0.0.1"), Some("203.0.113.9, 10.0.0.2")), ip("203.0.113.9"));
  assert_eq!(TrustProxyConfig::None.resolve_client_ip(ip("127.0.0.1"), Some("203.0.113.9")), ip("127.0.0.1"));

  check(
    &["198.51.100.42/32", "203.0.113.7", "10.9.8.7/24"],
    &[
      ("198.51.100.42", "1.2.3.4", "1.2.3.4"),
      ("198.51.100.43", "1.2.3.4", "198.51.100.43"),
      ("203.0.113.7", "1.2.3.4", "1.2.3.4"),
      ("10.9.8.250", "1.2.3.4", "1.2.3.4"),
      ("10.9.9.1", "1.2.3.4", "10.9.9.1"),
      ("::ffff:198.51.100.42", "1.2.3.4", "1.2.3.4"),
    ],
  );
  check(
    &["2001:db8::1/128", "2001:db8::2", "2001:db8:abcd::ffff/48"],
    &[
      ("2001:db8::1", "198.51.100.9", "198.51.100.9"),
      ("2001:db8::3", "198.51.100.9", "2001:db8::3"),
      ("2001:db8::2", "198.51.100.9", "198.51.100.9"),
      ("2001:db8:abcd:9999::1", "198.51.100.9", "198.51.100.9"),
      ("2001:db8:abce::1", "198.51.100.9", "2001:db8:abce::1"),
    ],
  );
  check(&["0.0.0.0/0"], &[("198.51.100.1", "2001:db8::99, 10.0.0.1", "2001:db8::99"), ("::ffff:198.51.100.1", "2001:db8::99", "2001:db8::99"), ("2001:db8::1", "198.51.100.9", "2001:db8::1")]);
  check(&["::/0"], &[("2001:db8::1", "198.51.100.9, 2001:db8::2", "198.51.100.9"), ("198.51.100.1", "1.2.3.4", "198.51.100.1"), ("::ffff:198.51.100.1", "1.2.3.4", "1.2.3.4")]);

  assert_eq!(IpRange::parse("::ffff:10.0.0.0/104"), IpRange::parse("10.0.0.0/8"));
  assert_eq!(IpRange::parse("::ffff:127.0.0.1/128"), IpRange::parse("127.0.0.1/32"));
  assert_eq!(IpRange::parse("::ffff:127.0.0.1"), IpRange::parse("127.0.0.1/32"));
  assert_eq!(IpRange::parse("::ffff:0.0.0.0/96"), IpRange::parse("0.0.0.0/0"));
  assert_eq!(IpRange::parse("::ffff:10.0.0.0/8"), IpRange::parse("::/8"));
  assert_eq!(IpRange::parse("::ffff:10.0.0.0/129"), None);
  check(&["::ffff:10.0.0.0/104"], &[("10.1.2.3", "1.2.3.4", "1.2.3.4"), ("::ffff:10.1.2.3", "1.2.3.4", "1.2.3.4"), ("11.0.0.1", "1.2.3.4", "11.0.0.1"), ("2001:db8::1", "1.2.3.4", "2001:db8::1")]);
  check(&["::ffff:127.0.0.1/128"], &[("127.0.0.1", "1.2.3.4", "1.2.3.4"), ("::ffff:127.0.0.1", "1.2.3.4", "1.2.3.4"), ("127.0.0.2", "1.2.3.4", "127.0.0.2")]);
  check(&["::ffff:0.0.0.0/96"], &[("198.51.100.1", "2001:db8::99", "2001:db8::99"), ("::ffff:198.51.100.1", "2001:db8::99", "2001:db8::99"), ("2001:db8::1", "198.51.100.9", "2001:db8::1")]);
  check(
    &["::ffff:10.0.0.0/8"],
    &[
      ("10.0.0.1", "198.51.100.9", "10.0.0.1"),
      ("::ffff:10.0.0.1", "198.51.100.9", "198.51.100.9"),
      ("::1", "198.51.100.9", "198.51.100.9"),
      ("00ff::1", "198.51.100.9", "198.51.100.9"),
      ("0100::1", "198.51.100.9", "0100::1"),
    ],
  );
  check(&["not-an-ip", "10.0.0.0/33", "::1/129", "::ffff:10.0.0.0/129"], &[("10.0.0.1", "1.2.3.4", "10.0.0.1")]);

  // Presets
  for &(preset, client, cases) in &[
    ("LoopBack", "198.51.100.5", &[("127.0.0.1", true), ("127.255.255.254", true), ("::1", true), ("128.0.0.1", false), ("::2", false)][..]),
    ("LINKLOCAL", "198.51.100.6", &[("169.254.0.1", true), ("169.254.255.254", true), ("169.255.0.1", false), ("fe80::1", true), ("febf:ffff::1", true), ("fec0::1", false)]),
    (
      "UniqueLocal",
      "198.51.100.7",
      &[
        ("10.0.0.1", true),
        ("172.16.0.1", true),
        ("172.31.255.254", true),
        ("172.32.0.1", false),
        ("192.168.1.1", true),
        ("192.169.1.1", false),
        ("fc00::1", true),
        ("fdff::1", true),
        ("fe00::1", false),
      ],
    ),
  ] {
    let m = TrustProxyConfig::Ranges(vec![preset.into()]).compile();
    for &(peer, trusted) in cases {
      assert_eq!(m.resolve_client_ip(ip(peer), Some(client)), ip(if trusted { client } else { peer }));
    }
  }

  // Large 6,000-rule O(1) lookup
  let mut rules = Vec::with_capacity(6_096);
  for b in 0..16u8 {
    for c in 0..=255u8 {
      rules.push(format!("100.{b}.{c}.0/24"));
    }
  }
  for i in 0..1_000u32 {
    rules.push(format!("198.18.{}.{}/32", (i / 250) as u8, (i % 250) as u8));
  }
  for i in 0..1_000u16 {
    rules.push(format!("2001:db8:{i:x}::/48"));
  }
  let large = TrustProxyConfig::Ranges(rules).compile();
  let client = ip("203.0.113.200");
  for b in [0u8, 7, 15] {
    for c in [0u8, 128, 255] {
      assert_eq!(large.resolve_client_ip(IpAddr::V4(Ipv4Addr::new(100, b, c, 42)), Some("203.0.113.200")), client);
    }
  }
  let (miss4, miss_ex) = (IpAddr::V4(Ipv4Addr::new(100, 16, 0, 1)), IpAddr::V4(Ipv4Addr::new(198, 18, 3, 250)));
  assert_eq!(large.resolve_client_ip(miss4, Some("203.0.113.200")), miss4);
  assert_eq!(large.resolve_client_ip(IpAddr::V4(Ipv4Addr::new(198, 18, 3, 249)), Some("203.0.113.200")), client);
  assert_eq!(large.resolve_client_ip(miss_ex, Some("203.0.113.200")), miss_ex);
  let (v6_hit, v6_miss) = (IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 999, 0x1234, 0, 0, 0, 1)), IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 1000, 0, 0, 0, 0, 1)));
  assert_eq!(
    (large.resolve_client_ip(v6_hit, Some("203.0.113.200")), large.resolve_client_ip(v6_miss, Some("203.0.113.200")), large.resolve_client_ip(v6_hit, Some("203.0.113.200, 198.18.0.1, 100.15.255.9"))),
    (client, v6_miss, client)
  );

  // Cross-crate parity with cordis_http::ProxyConfig no_proxy
  let (sentinel, proxy_base) = (ip("203.0.113.250"), cordis_http::ProxyConfig::all("http://proxy.local:8080"));
  for cidr in ["0.0.0.0/0", "::/0", "10.0.0.1/8", "::ffff:10.0.0.1/104", "::ffff:10.0.0.1/96", "::ffff:10.0.0.0/80", "::ffff:10.0.0.0/8", "::/8", "2001:db8::1/32", "::ffff:127.0.0.1/128"] {
    let (range, matcher, proxy_cfg) = (IpRange::parse(cidr).unwrap(), TrustProxyConfig::Ranges(vec![cidr.into()]).compile(), proxy_base.clone().with_no_proxy(cidr));
    for ip_str in ["10.0.0.1", "11.0.0.1", "127.0.0.1", "::ffff:10.0.0.1", "::ffff:11.0.0.1", "::ffff:127.0.0.1", "::1", "00ff::1", "0100::1", "2001:db8::42"] {
      let addr = ip(ip_str);
      let direct = range.contains(addr);
      let url_str = if addr.is_ipv6() { format!("http://[{ip_str}]/") } else { format!("http://{ip_str}/") };
      assert_eq!(direct, matcher.resolve_client_ip(addr, Some("203.0.113.250")) == sentinel);
      assert_eq!(direct, proxy_cfg.resolve_for(&url::Url::parse(&url_str).unwrap()).unwrap().is_none());
    }
  }
}

#[cfg(all(feature = "acl", feature = "cors", feature = "forwarded"))]
#[tokio::test]
async fn precompiled_matchers_and_tagged_serde_roundtrips_json_and_postcard() {
  fn assert_rt<T: Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug>(val: &T) {
    #[cfg(feature = "json")]
    assert_eq!(&serde_json::from_str::<T>(&serde_json::to_string(val).unwrap()).unwrap(), val);
    assert_eq!(&decode_postcard_bounded::<T>(&encode_postcard(val).unwrap()).unwrap(), val);
  }

  let acl_none = AclConfig { allowed_hosts: None, deny_hosts: vec![] };
  let acl_any = AclConfig { allowed_hosts: Some(AllowedHosts::Any), deny_hosts: vec!["bad.example".into()] };
  let acl_loopback = AclConfig { allowed_hosts: Some(AllowedHosts::Loopback), deny_hosts: vec!["127.0.0.1".into()] };
  let acl_list = AclConfig {
    allowed_hosts: Some(AllowedHosts::List(vec!["api.example.com".into(), "*.svc.example.com.".into(), "[2001:0db8::1]:8443".into(), "127.0.0.1:3000".into()])),
    deny_hosts: vec!["admin.svc.example.com".into(), "*.blocked.svc.example.com".into()],
  };
  for c in [&acl_none, &acl_any, &acl_loopback, &acl_list] {
    assert_rt(c);
  }
  #[cfg(feature = "json")]
  {
    assert_ne!(serde_json::to_string(&acl_none.allowed_hosts).unwrap(), serde_json::to_string(&acl_any.allowed_hosts).unwrap());
    for (json, exp) in [
      (r#"{"allowed_hosts": true}"#, Some(AllowedHosts::Any)),
      (r#"{"allowed_hosts": false}"#, Some(AllowedHosts::Loopback)),
      (r#"{"allowedHosts": false}"#, Some(AllowedHosts::Loopback)),
      (r#"{"allowedHosts": true}"#, Some(AllowedHosts::Any)),
      (r#"{"allowed_hosts": [".example.com", "localhost"]}"#, Some(AllowedHosts::List(vec![".example.com".into(), "localhost".into()]))),
      (r#"{"allowed_hosts": "any"}"#, Some(AllowedHosts::Any)),
      (r#"{"allowed_hosts": "Any"}"#, Some(AllowedHosts::Any)),
      (r#"{"allowed_hosts": "loopback"}"#, Some(AllowedHosts::Loopback)),
      (r#"{"allowed_hosts": "Loopback"}"#, Some(AllowedHosts::Loopback)),
      (r#"{"allowed_hosts": {"list": [".example.com"]}}"#, Some(AllowedHosts::List(vec![".example.com".into()]))),
      (r#"{"allowed_hosts": {"List": ["a.example"]}}"#, Some(AllowedHosts::List(vec!["a.example".into()]))),
      (r#"{"allowed_hosts": null}"#, None),
      (r#"{}"#, None),
    ] {
      assert_eq!(serde_json::from_str::<AclConfig>(json).unwrap().allowed_hosts, exp, "json={json}");
    }
    for bad in [r#"{"allowed_hosts": "unknown"}"#, r#"{"allowed_hosts": {}}"#, r#"{"allowed_hosts": {"other": []}}"#, r#"{"allowed_hosts": {"list": ["a"], "extra": 1}}"#, r#"{"allowed_hosts": 42}"#] {
      assert!(serde_json::from_str::<AclConfig>(bad).is_err(), "expected err for {bad}");
    }
  }
  let acl_m = acl_list.compile();
  for h in ["API.EXAMPLE.COM:443", "api.example.com.", "v1.svc.example.com", "[2001:db8::1]:443", "2001:db8::1", "127.0.0.1:8080"] {
    assert!(acl_m.allows_host(h));
  }
  for h in ["svc.example.com", "admin.svc.example.com", "x.blocked.svc.example.com", "unlisted.example.com"] {
    assert!(!acl_m.allows_host(h));
  }

  for origin in [OriginPolicy::Any, OriginPolicy::Reflect, OriginPolicy::Exact("https://app.example".into()), OriginPolicy::List(vec!["https://a.example".into(), "https://b.example".into()])] {
    assert_rt(&origin);
  }
  let tp_cfg = TrustProxyConfig::Ranges(vec!["LoopBack".into(), "linklocal".into(), "uniquelocal".into(), "2001:db8:abcd::/48".into()]);
  for tp in [TrustProxyConfig::None, TrustProxyConfig::All(true), TrustProxyConfig::All(false), TrustProxyConfig::Hops(2), tp_cfg.clone()] {
    assert_rt(&tp);
  }
  let (ip, tp_m) = (|s: &str| s.parse::<IpAddr>().unwrap(), tp_cfg.compile());
  for (p, x, e) in [
    ("127.0.0.1", "198.51.100.7, 10.2.3.4, 172.16.0.9, 192.168.1.5", "198.51.100.7"),
    ("::1", "2606:2800:220:1::1, 2001:db8:abcd::5, fd12:3456::1, fe80::1", "2606:2800:220:1::1"),
    ("169.254.10.20", "203.0.113.42", "203.0.113.42"),
    ("203.0.113.5", "198.51.100.99", "203.0.113.5"),
  ] {
    assert_eq!(tp_m.resolve_client_ip(ip(p), Some(x)), ip(e));
  }

  let cors_cfg = CorsConfig { origin: OriginPolicy::Exact("https://browser.example".into()), credentials: true, ..CorsConfig::default() };
  assert_rt(&cors_cfg);
  let cors_bin: CorsConfig = decode_postcard_bounded(&encode_postcard(&cors_cfg).unwrap()).unwrap();
  let (ctx, server) = start_default().await;
  cors::register(&ctx, cors_bin).unwrap();
  ok_route(&server, &ctx, "/reflect");
  let r = send_get_hdr(&server, "/reflect", "origin", "https://browser.example").await;
  assert_eq!((r.status, r.header("access-control-allow-origin").as_deref(), r.header("access-control-allow-credentials").as_deref()), (200, Some("https://browser.example"), Some("true")));
  dispose(&ctx).await;
}

// ---------------------------------------------------------------------------
// Rate Limit & Forwarded XFF Hardening
// ---------------------------------------------------------------------------

#[cfg(feature = "rate-limit")]
#[tokio::test]
async fn rate_limit_quota_o1_slab_eviction_and_expiry() {
  let (ctx, server) = start_default().await;
  rate_limit::register(&ctx, RateLimitConfig { max: 2, window_ms: 60_000, ..RateLimitConfig::default() }).unwrap();
  ok_route(&server, &ctx, "/rl");
  assert_eq!((send_get(&server, "/rl").await.status, send_get(&server, "/rl").await.header("x-ratelimit-remaining").as_deref()), (200, Some("0")));
  let r3 = send_get(&server, "/rl").await;
  assert_eq!((r3.status, r3.headers().contains("retry-after")), (429, true));
  dispose(&ctx).await;

  // Expired-front pruning before eviction
  let t0 = Instant::now();
  let prune = RateLimitStore::new(&RateLimitConfig { max: 2, window_ms: 40, max_keys: 64, ..RateLimitConfig::default() });
  for i in 0..128 {
    assert!(prune.check_at(&format!("old-{i}"), t0).allowed);
  }
  let t1 = t0 + Duration::from_millis(25);
  assert!(prune.check_at("active-client", t1).allowed && prune.check_at("active-client", t1).allowed && !prune.check_at("active-client", t1).allowed);
  let t2 = t0 + Duration::from_millis(50);
  for i in 0..16 {
    assert!(prune.check_at(&format!("new-{i}"), t2).allowed);
  }
  assert!(!prune.check_at("active-client", t2).allowed && prune.check_at("active-client", t0 + Duration::from_millis(65)).allowed);

  // Saturation: non-throttled evicted before throttled; throttled churn never fails closed; expiry resets
  let store = RateLimitStore::new(&RateLimitConfig { max: 2, window_ms: 60_000, max_keys: 32, ..RateLimitConfig::default() });
  let (a, b, c) = (store.check_at("hot", t0), store.check_at("hot", t0), store.check_at("hot", t0));
  assert!(a.allowed && a.limit == 2 && a.remaining == 1 && a.reset_secs >= 1 && b.allowed && b.remaining == 0 && !c.allowed && c.remaining == 0);
  for i in 0..256 {
    let r = store.check_at(&format!("active-{i}"), t0);
    assert!(r.allowed && r.remaining == 1);
  }
  assert!(!store.check_at("hot", t0).allowed);
  for i in 0..20_000usize {
    let k = format!("flood-{i}");
    assert!(store.check_at(&k, t0).allowed && store.check_at(&k, t0).allowed && !store.check_at(&k, t0).allowed);
  }
  let t_exp = t0 + Duration::from_millis(60_000);
  for i in 0..256usize {
    let r = store.check_at(&format!("flood-{}", 19_744 + i), t_exp);
    assert!(r.allowed && r.remaining == 1);
  }

  let short = RateLimitStore::new(&RateLimitConfig { max: 1, window_ms: 25, max_keys: 16, ..RateLimitConfig::default() });
  assert!(short.check_at("eph", t0).allowed && !short.check_at("eph", t0).allowed && short.check_at("eph", t0 + Duration::from_millis(25)).allowed);
}

#[cfg(feature = "rate-limit")]
#[tokio::test]
async fn rate_limit_zero_max_is_consistently_fail_closed() {
  let cfg = RateLimitConfig { max: 0, window_ms: 5_000, add_headers: true, ..RateLimitConfig::default() };
  let store = RateLimitStore::new(&cfg);
  let now = Instant::now();
  let expected = RateLimitResult { allowed: false, limit: 0, remaining: 0, reset_secs: 5 };
  assert_eq!(store.check_at("client-a", now), expected);
  assert_eq!(store.check_at("client-a", now + Duration::from_secs(10)), expected);
  assert_eq!(store.check("client-b"), expected);

  // Middleware with add_headers=true denies all requests with 429 and rate-limit headers.
  let (ctx, server) = start_default().await;
  let hits = Arc::new(AtomicUsize::new(0));
  let hits_c = Arc::clone(&hits);
  rate_limit::register(&ctx, cfg).unwrap();
  get_sync(&server, &ctx, "/zero", move |_, res| {
    hits_c.fetch_add(1, Ordering::SeqCst);
    res.text("should-not-run");
    Ok(())
  });
  for _ in 0..3 {
    let resp = send_get(&server, "/zero").await;
    assert_eq!(resp.status, 429);
    assert_eq!(resp.header("x-ratelimit-limit").as_deref(), Some("0"));
    assert_eq!(resp.header("x-ratelimit-remaining").as_deref(), Some("0"));
    assert_eq!(resp.header("retry-after").as_deref(), Some("5"));
  }
  assert_eq!(hits.load(Ordering::SeqCst), 0);
  dispose(&ctx).await;

  // Middleware with add_headers=false also denies all requests without rate-limit headers.
  let (ctx2, server2) = start_default().await;
  rate_limit::register(&ctx2, RateLimitConfig { max: 0, window_ms: 5_000, add_headers: false, ..RateLimitConfig::default() }).unwrap();
  ok_route(&server2, &ctx2, "/zero-no-hdr");
  let resp = send_get(&server2, "/zero-no-hdr").await;
  assert_eq!(resp.status, 429);
  assert!(!resp.headers().contains("x-ratelimit-limit") && !resp.headers().contains("retry-after"));
  dispose(&ctx2).await;
}

#[cfg(feature = "rate-limit")]
#[tokio::test]
async fn rate_limit_custom_key_extractor_and_skip_predicate() {
  let (ctx, server) = start_default().await;
  let cfg = RateLimitConfig { max: 2, window_ms: 60_000, add_headers: true, ..RateLimitConfig::default() };
  rate_limit::register_with(&ctx, cfg, |req: &Request| req.header("x-api-key").map(Cow::into_owned), |req: &Request| req.path() == "/health").unwrap();
  ok_route(&server, &ctx, "/api");
  ok_route(&server, &ctx, "/health");

  // Health probe is skipped in O(1) with zero rate-limit headers and no quota consumption.
  for _ in 0..5 {
    let h = send(&server, TestRequest::get("/health").header("x-api-key", "tenant-a")).await;
    assert_eq!(h.status, 200);
    assert!(!h.headers().contains("x-ratelimit-limit") && !h.headers().contains("x-ratelimit-remaining") && !h.headers().contains("x-ratelimit-reset"));
  }

  // Tenant A gets its own quota of 2, then 429; Tenant B is isolated and unaffected.
  assert_eq!(send(&server, TestRequest::get("/api").header("x-api-key", "tenant-a")).await.status, 200);
  let a2 = send(&server, TestRequest::get("/api").header("x-api-key", "tenant-a")).await;
  assert_eq!((a2.status, a2.header("x-ratelimit-remaining").as_deref()), (200, Some("0")));
  assert_eq!(send(&server, TestRequest::get("/api").header("x-api-key", "tenant-a")).await.status, 429);

  assert_eq!(send(&server, TestRequest::get("/api").header("x-api-key", "tenant-b")).await.status, 200);
  assert_eq!(send(&server, TestRequest::get("/api").header("x-api-key", "tenant-b")).await.status, 200);
  assert_eq!(send(&server, TestRequest::get("/api").header("x-api-key", "tenant-b")).await.status, 429);

  // Missing key falls back to shared None bucket without panicking.
  assert_eq!(send_get(&server, "/api").await.status, 200);
  assert_eq!(send_get(&server, "/api").await.status, 200);
  assert_eq!(send_get(&server, "/api").await.status, 429);
  dispose(&ctx).await;

  // Built-in ClientIpKeyExtractor works with register_with and respects skip predicate.
  let (ctx2, server2) = start_default().await;
  let cfg2 = RateLimitConfig { max: 1, window_ms: 60_000, add_headers: true, ..RateLimitConfig::default() };
  let ip_extractor = rate_limit::ClientIpKeyExtractor::new(&cfg2.trust_proxy);
  rate_limit::register_with(&ctx2, cfg2, ip_extractor, |req: &Request| req.path() == "/ready").unwrap();
  ok_route(&server2, &ctx2, "/work");
  ok_route(&server2, &ctx2, "/ready");
  assert_eq!(send_get(&server2, "/work").await.status, 200);
  assert_eq!(send_get(&server2, "/work").await.status, 429);
  let ready = send_get(&server2, "/ready").await;
  assert_eq!(ready.status, 200);
  assert!(!ready.headers().contains("x-ratelimit-limit"));
  dispose(&ctx2).await;
}

#[cfg(feature = "rate-limit")]
#[tokio::test]
async fn rate_limit_concurrent_burst_and_eviction_under_contention() {
  const THREADS: usize = 32;
  const BURST: u64 = 10;
  let store = Arc::new(RateLimitStore::new(&RateLimitConfig { max: BURST, window_ms: 60_000, max_keys: 64, ..RateLimitConfig::default() }));
  let barrier = Arc::new(Barrier::new(THREADS));
  let handles: Vec<_> = (0..THREADS)
    .map(|_| {
      let (s, b) = (Arc::clone(&store), Arc::clone(&barrier));
      std::thread::spawn(move || {
        b.wait();
        s.check("burst-hot-key")
      })
    })
    .collect();
  let (mut rem_set, mut ok_n, mut rej_n) = (BTreeSet::new(), 0u64, 0u64);
  for h in handles {
    let res = h.join().unwrap();
    assert!(res.limit == BURST && res.reset_secs >= 1);
    if res.allowed {
      ok_n += 1;
      assert!(rem_set.insert(res.remaining));
    } else {
      rej_n += 1;
      assert_eq!(res.remaining, 0);
    }
  }
  assert_eq!((ok_n, rej_n, rem_set), (BURST, THREADS as u64 - BURST, (0..BURST).collect()));

  let evict = Arc::new(RateLimitStore::new(&RateLimitConfig { max: 2, window_ms: 60_000, max_keys: 160, ..RateLimitConfig::default() }));
  let canaries: Vec<String> = (0..8).map(|i| format!("canary-{i}")).collect();
  for k in &canaries {
    assert!(evict.check(k).allowed && evict.check(k).allowed && !evict.check(k).allowed);
  }
  let fb = Arc::new(Barrier::new(16));
  let fh: Vec<_> = (0..16)
    .map(|tid| {
      let (s, b) = (Arc::clone(&evict), Arc::clone(&fb));
      std::thread::spawn(move || {
        b.wait();
        for k in 0..64 {
          let r = s.check(&format!("flood-{tid}-{k}"));
          assert!(r.allowed && r.limit == 2 && r.remaining == 1 && r.reset_secs >= 1);
        }
      })
    })
    .collect();
  for h in fh {
    h.join().unwrap();
  }
  for k in &canaries {
    assert!(!evict.check(k).allowed);
  }

  let (ctx, server) = start_default().await;
  rate_limit::register(&ctx, RateLimitConfig { max: 8, window_ms: 60_000, max_keys: 64, ..RateLimitConfig::default() }).unwrap();
  ok_route(&server, &ctx, "/burst");
  let resps = join_all((0..24).map(|_| {
    let s = server.clone();
    async move { send_get(&s, "/burst").await }
  }))
  .await;
  assert_eq!((resps.iter().filter(|r| r.status == 200).count(), resps.iter().filter(|r| r.status == 429).count()), (8, 16));
  assert!(resps.iter().filter(|r| r.status == 429).all(|r| r.headers().contains("retry-after") && r.header("x-ratelimit-remaining").as_deref() == Some("0")));
  dispose(&ctx).await;
}

#[cfg(all(feature = "forwarded", feature = "rate-limit"))]
#[tokio::test]
async fn forwarded_malformed_xff_and_ipv6_tokens_stop_traversal_and_prevent_rate_limit_bypass() {
  let ip = |s: &str| s.parse::<IpAddr>().unwrap();
  for (tok, exp) in [("[::1]", "::1"), ("[::1]:8080", "::1"), ("\"[::1]:443\"", "::1"), ("[::ffff:10.0.0.2]:8080", "10.0.0.2")] {
    assert_eq!(parse_ip(tok), Some(ip(exp)));
  }
  let bad_v6 = ["[::1]garbage", "[::1]:notaport", "[::1]:8080garbage", "[::1]:", "[::1]:70000", "[::1]:99999", "[::1]:+80", "[::1][::2]", "[::1", "[]", "\"[::1]garbage\""];
  for tok in bad_v6 {
    assert_eq!(parse_ip(tok), None, "tok={tok:?}");
  }

  let (hops2, ranges, all) = (TrustProxyConfig::Hops(2).compile(), TrustProxyConfig::Ranges(vec!["loopback".into(), "10.0.0.0/8".into()]).compile(), TrustProxyConfig::All(true).compile());
  for (xff, exp) in [("1.2.3.4, not-an-ip", "127.0.0.1"), ("1.2.3.4, ", "127.0.0.1"), ("1.2.3.4, not-an-ip, 10.0.0.2", "10.0.0.2"), ("1.2.3.4, , 10.0.0.2", "10.0.0.2"), ("not-an-ip", "127.0.0.1")] {
    assert_eq!(hops2.resolve_client_ip(ip("127.0.0.1"), Some(xff)), ip(exp));
  }
  for (xff, exp) in [("1.2.3.4, bogus", "127.0.0.1"), ("1.2.3.4, bogus, 10.0.0.2", "10.0.0.2"), ("bogus, 198.51.100.7, 10.0.0.2", "198.51.100.7"), ("203.0.113.9, [::1]:8080", "203.0.113.9")] {
    assert_eq!(ranges.resolve_client_ip(ip("127.0.0.1"), Some(xff)), ip(exp));
  }
  assert_eq!((all.resolve_client_ip(ip("127.0.0.1"), Some("1.2.3.4, bogus, 10.0.0.2")), all.resolve_client_ip(ip("127.0.0.1"), Some("1.2.3.4, bogus"))), (ip("10.0.0.2"), ip("127.0.0.1")));
  for tok in &bad_v6[..7] {
    for m in [&ranges, &hops2, &all] {
      assert_eq!(m.resolve_client_ip(ip("127.0.0.1"), Some(&format!("203.0.113.99, {tok}"))), ip("127.0.0.1"));
      assert_eq!(m.resolve_client_ip(ip("127.0.0.1"), Some(&format!("203.0.113.99, {tok}, 10.0.0.2"))), ip("10.0.0.2"));
    }
  }

  for (tp, checks) in [
    (
      TrustProxyConfig::Hops(2),
      &[
        ("203.0.113.1, bogus", 200, Some("1")),
        ("203.0.113.2, invalid-token", 200, Some("0")),
        ("203.0.113.3, ", 429, Some("0")),
        ("198.51.100.1, bogus, 10.0.0.2", 200, Some("1")),
        ("198.51.100.2, bad-ip, 10.0.0.2", 200, Some("0")),
        ("198.51.100.3, , 10.0.0.2", 429, Some("0")),
      ][..],
    ),
    (
      TrustProxyConfig::Ranges(vec!["loopback".into()]),
      &[("203.0.113.10, [::1]garbage", 200, Some("1")), ("203.0.113.11, [::1]:notaport", 200, Some("0")), ("203.0.113.12, [::1]:8080garbage", 429, Some("0"))],
    ),
  ] {
    let (ctx, server) = start_default().await;
    rate_limit::register(&ctx, RateLimitConfig { max: 2, window_ms: 60_000, trust_proxy: tp, ..RateLimitConfig::default() }).unwrap();
    ok_route(&server, &ctx, "/lim");
    for &(xff, status, rem) in checks {
      let r = send_get_hdr(&server, "/lim", "x-forwarded-for", xff).await;
      assert_eq!((r.status, r.header("x-ratelimit-remaining").as_deref()), (status, rem), "xff={xff}");
    }
    dispose(&ctx).await;
  }
}

// ---------------------------------------------------------------------------
// Connection & Slowloris Hardening, Header Byte Budget (431) + TLS & mTLS
// ---------------------------------------------------------------------------

#[tokio::test]
async fn max_header_bytes_enforces_431_and_scales_ntex_buffer_above_64kib() {
  let build_req = |count: usize, val_len: usize| {
    let val = "a".repeat(val_len);
    (0..count).fold(TestRequest::get("/ok"), |req, i| req.header(format!("x-h{i:02}"), val.clone()))
  };
  let req_base = || TestRequest::get("/ok").header("Host", "127.0.0.1").header("Connection", "close");

  // 1. Small budget (256 bytes): exact byte boundary (256 -> 200, 257 -> 431) and combined headers > budget -> 431
  // Accounting: k.len() + v.len() + 4 per header; base headers = (4+9+4) + (10+5+4) = 36 bytes.
  let (ctx_s, srv_s) = start_with(|c| c.max_header_bytes = 256).await;
  ok_route(&srv_s, &ctx_s, "/ok");
  let at_limit = send(&srv_s, req_base().header("X-Pad", "a".repeat(211))).await; // 36 + (5 + 211 + 4) = 256
  assert_eq!((at_limit.status, at_limit.text().as_str()), (200, "ok"));
  let over_one = send(&srv_s, req_base().header("X-Pad", "a".repeat(212))).await; // 36 + (5 + 212 + 4) = 257
  assert_eq!((over_one.status, over_one.status_text.as_str(), over_one.text().as_str()), (431, "Request Header Fields Too Large", "Request Header Fields Too Large"));
  for (n, len) in [(1, 300), (4, 70)] {
    let r = send(&srv_s, build_req(n, len)).await;
    assert_eq!((r.status, r.status_text.as_str(), r.text().as_str()), (431, "Request Header Fields Too Large", "Request Header Fields Too Large"), "n={n} len={len}");
  }
  dispose(&ctx_s).await;

  // 2. Default budget (16 KiB): 200 within budget, 431 above 16 KiB
  let (ctx_d, srv_d) = start_default().await;
  ok_route(&srv_d, &ctx_d, "/ok");
  let ok_d = send(&srv_d, build_req(2, 4_096)).await;
  assert_eq!((ok_d.status, ok_d.text().as_str()), (200, "ok"));
  let over_d = send(&srv_d, build_req(4, 4_500)).await;
  assert_eq!((over_d.status, over_d.status_text.as_str(), over_d.text().as_str()), (431, "Request Header Fields Too Large", "Request Header Fields Too Large"));
  dispose(&ctx_d).await;

  // 3. Scaled budget above 65,535 bytes (96 KiB): >64 KiB headers succeed via ntex set_max_buf_size scaling, >96 KiB returns 431
  let (ctx_l, srv_l) = start_with(|c| c.max_header_bytes = 96 * 1024).await;
  ok_route(&srv_l, &ctx_l, "/ok");
  let over_64k = send(&srv_l, build_req(10, 7_200)).await;
  assert_eq!((over_64k.status, over_64k.text().as_str()), (200, "ok"));
  let over_96k = send(&srv_l, build_req(14, 7_100)).await;
  assert_eq!((over_96k.status, over_96k.status_text.as_str(), over_96k.text().as_str()), (431, "Request Header Fields Too Large", "Request Header Fields Too Large"));
  dispose(&ctx_l).await;

  // 4. Disabled (max_header_bytes == 0): headers larger than default 16 KiB succeed
  let (ctx_z, srv_z) = start_with(|c| c.max_header_bytes = 0).await;
  ok_route(&srv_z, &ctx_z, "/ok");
  let ok_z = send(&srv_z, build_req(5, 4_000)).await;
  assert_eq!((ok_z.status, ok_z.text().as_str()), (200, "ok"));
  dispose(&ctx_z).await;
}

#[tokio::test]
async fn slowloris_timeout_and_http1_max_connections() {
  let (ctx1, srv1) = start_with(|c| {
    c.workers = Some(1);
    c.client_request_timeout_ms = 1000;
  })
  .await;
  ok_route(&srv1, &ctx1, "/slow");
  let mut stream = open_raw(&srv1, b"GET /slow HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Slow: ").await;
  let mut raw = Vec::new();
  tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut raw)).await.expect("slowloris timeout").unwrap();
  let text = String::from_utf8_lossy(&raw);
  assert!(!text.contains("200 OK") && (text.is_empty() || text.starts_with("HTTP/1.1 408")));
  dispose(&ctx1).await;

  let (ctx2, srv2) = start_with(|c| {
    c.workers = Some(1);
    c.max_connections = 1;
    c.compression = CompressionConfig::disabled();
  })
  .await;
  let fast_entered = Arc::new(AtomicBool::new(false));
  let fast_flag = Arc::clone(&fast_entered);
  text_route(&srv2, &ctx2, "GET", "/probe", "probe-ok");
  get_sync(&srv2, &ctx2, "/fast", move |_, res| {
    fast_flag.store(true, Ordering::SeqCst);
    res.text("fast-ok");
    Ok(())
  });

  let probe_req = format!("GET /probe HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: keep-alive\r\n\r\n", srv2.port());
  let mut first = connect_loopback(srv2.port()).await;
  first.write_all(probe_req.as_bytes()).await.unwrap();
  let p1 = read_keep_alive_response(&mut first).await;
  assert_eq!((p1.0, p1.1.as_slice()), (200, b"probe-ok".as_slice()));

  // Open a second connection while `first` holds the single max_connections=1 slot, then perform
  // another keep-alive round-trip on `first` to deterministically prove the worker stays on `first`
  // without accepting `second`.
  let mut second = open_raw_get(&srv2, "/fast").await;
  first.write_all(probe_req.as_bytes()).await.unwrap();
  let p2 = read_keep_alive_response(&mut first).await;
  assert_eq!((p2.0, p2.1.as_slice()), (200, b"probe-ok".as_slice()));
  assert!(!fast_entered.load(Ordering::SeqCst), "/fast must not run while max_connections=1 slot is held");
  assert!(matches!(second.try_read(&mut [0u8; 64]), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock));

  drop(first);
  let mut rest = Vec::new();
  tokio::time::timeout(Duration::from_secs(3), second.read_to_end(&mut rest)).await.expect("second completes").unwrap();
  let st = String::from_utf8_lossy(&rest);
  assert!(st.starts_with("HTTP/1.1 200") && st.ends_with("fast-ok") && fast_entered.load(Ordering::SeqCst));
  dispose(&ctx2).await;
}

#[cfg(feature = "tls")]
#[tokio::test]
async fn tls_config_validation_and_live_mtls_matrix() {
  let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
  let cfg = ServerTlsConfig::from_pem(cert.cert.pem().into_bytes(), cert.signing_key.serialize_pem().into_bytes());
  assert!(build_ntex_tls_server_config(&cfg).is_ok());
  let other = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
  assert_internal_err(build_ntex_tls_server_config(&ServerTlsConfig::from_pem(cert.cert.pem().into_bytes(), other.signing_key.serialize_pem().into_bytes())), "");
  assert_internal_err(build_ntex_tls_server_config(&ServerTlsConfig::from_der(vec![cert.cert.der().to_vec()], other.signing_key.serialize_der())), "");
  let mut bad_mtls = cfg.clone();
  bad_mtls.require_client_cert = true;
  assert_internal_err(build_ntex_tls_server_config(&bad_mtls), "client CA");
  assert_internal_err(build_ntex_tls_server_config(&ServerTlsConfig::default()), "PEM or DER");

  let (ca, trusted_issuer) = generate_ca("Cordis Trusted Test CA");
  let (_, rogue_issuer) = generate_ca("Cordis Untrusted Rogue CA");
  let srv_cert = generate_leaf(vec!["localhost".into(), "127.0.0.1".into()], "localhost", ExtendedKeyUsagePurpose::ServerAuth, &trusted_issuer);
  let good_cli = generate_leaf(vec!["client.cordis.test".into()], "trusted-client", ExtendedKeyUsagePurpose::ClientAuth, &trusted_issuer);
  let bad_cli = generate_leaf(vec!["rogue.cordis.test".into()], "untrusted-client", ExtendedKeyUsagePurpose::ClientAuth, &rogue_issuer);

  let assert_mtls_rejected = |err: TlsProbeErr, expected_alerts: &[&str], label: &str| match err {
    TlsProbeErr::ConnectIo { kind, msg } | TlsProbeErr::SendIo { kind, msg } => {
      assert!(!matches!(kind, std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::AddrNotAvailable | std::io::ErrorKind::TimedOut), "{label}: unrelated transport error ({kind:?}): {msg}");
      let lower = msg.to_ascii_lowercase();
      assert!(
        matches!(kind, std::io::ErrorKind::InvalidData | std::io::ErrorKind::Other) && lower.contains("received fatal alert") && expected_alerts.iter().any(|a| lower.contains(a)),
        "{label}: expected rustls TLS fatal alert ({expected_alerts:?}) with InvalidData/Other, got kind={kind:?}, msg={msg}"
      );
    }
    TlsProbeErr::Unexpected(msg) => panic!("{label}: expected TLS handshake/certificate rejection, got unrelated error: {msg}"),
  };

  let send_tls = |port: u16, tls_cfg: HttpTlsConfig, alpn: Vec<Vec<u8>>| probe_tls_get(port, "/whoami", tls_cfg, alpn, "mtls-test-client");

  let alpn_both = || vec![b"h2".to_vec(), b"http/1.1".to_vec()];
  let alpn_h1 = || vec![b"http/1.1".to_vec()];

  for (use_der_ca, require_client_cert) in [(false, true), (true, true), (false, false), (true, false)] {
    let ctx = Context::new();
    let mut tls = ServerTlsConfig::from_pem(srv_cert.cert_pem.clone(), srv_cert.key_pem.clone());
    if use_der_ca {
      tls.client_ca_der = vec![ca.cert_der.clone()];
    } else {
      tls.client_ca_pem = vec![ca.cert_pem.clone()];
    }
    tls.require_client_cert = require_client_cert;
    let server = start_server(&ctx, ServerConfig::new(0).with_tls(tls)).await;
    let port = server.port();
    get_sync(&server, &ctx, "/whoami", |req, res| {
      res.text(format!("peer={}", req.remote_addr().unwrap_or("none")));
      Ok(())
    });

    let base = || HttpTlsConfig::new().with_webpki_roots(false).with_custom_ca_pem(ca.cert_pem.clone());
    let (st, body) = send_tls(port, base().with_client_identity_pem(good_cli.cert_pem.clone(), good_cli.key_pem.clone()), alpn_both()).await.expect("valid PEM client");
    assert!(st == 200 && (body == "peer=127.0.0.1" || body == "peer=::1"));
    assert_eq!(send_tls(port, base().with_client_identity_der(vec![good_cli.cert_der.clone()], good_cli.key_der.clone()), alpn_both()).await.expect("valid DER client").0, 200);
    let no_cert = send_tls(port, base(), alpn_h1()).await;
    if require_client_cert {
      assert_mtls_rejected(
        no_cert.expect_err("missing client cert must be rejected when require_client_cert=true"),
        &["certificaterequired", "certificate_required"],
        &format!("no_cert (der_ca={use_der_ca})"),
      );
    } else {
      assert_eq!(no_cert.unwrap().0, 200);
    }
    let bad_cert = send_tls(port, base().with_client_identity_pem(bad_cli.cert_pem.clone(), bad_cli.key_pem.clone()), alpn_h1()).await;
    assert_mtls_rejected(
      bad_cert.expect_err("untrusted client cert must be rejected"),
      &["unknownca", "unknown_ca", "badcertificate", "bad_certificate", "certificateunknown"],
      &format!("bad_cli (der_ca={use_der_ca}, require={require_client_cert})"),
    );
    dispose(&ctx).await;
  }
}

#[cfg(feature = "tls")]
#[tokio::test]
async fn tls_sni_selection_and_zero_downtime_hot_reload() {
  use cordis_server::SniCertConfig;
  use rustls::pki_types::ServerName;
  use std::io::{Read, Write};

  let (ca, issuer) = generate_ca("Cordis SNI & Reload Test CA");
  let def_v1 = generate_leaf(vec!["default.cordis.test".into(), "other.cordis.test".into(), "a.b.wild.cordis.test".into()], "default-v1", ExtendedKeyUsagePurpose::ServerAuth, &issuer);
  let def_v2 = generate_leaf(vec!["default.cordis.test".into(), "other.cordis.test".into()], "default-v2", ExtendedKeyUsagePurpose::ServerAuth, &issuer);
  let alpha_v1 = generate_leaf(vec!["alpha.cordis.test".into()], "alpha-v1", ExtendedKeyUsagePurpose::ServerAuth, &issuer);
  let alpha_v2 = generate_leaf(vec!["alpha.cordis.test".into()], "alpha-v2", ExtendedKeyUsagePurpose::ServerAuth, &issuer);
  let wild_v1 = generate_leaf(vec!["*.wild.cordis.test".into()], "wild-v1", ExtendedKeyUsagePurpose::ServerAuth, &issuer);
  let beta_v1 = generate_leaf(vec!["beta.cordis.test".into()], "beta-v1", ExtendedKeyUsagePurpose::ServerAuth, &issuer);

  let tls = ServerTlsConfig::from_pem(def_v1.cert_pem.clone(), def_v1.key_pem.clone())
    .with_sni_cert(SniCertConfig::from_pem("alpha.cordis.test", alpha_v1.cert_pem.clone(), alpha_v1.key_pem.clone()))
    .with_sni_cert(SniCertConfig::from_pem("*.wild.cordis.test", wild_v1.cert_pem.clone(), wild_v1.key_pem.clone()));

  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::new(0).with_tls(tls)).await;
  get_sync(&server, &ctx, "/ok", |_req, res| {
    res.text("tls-ok");
    Ok(())
  });
  let port = server.port();
  let handle = server.tls_reload_handle().expect("TLS server must expose TlsReloadHandle");

  let fetch_peer_cert_der = |sni: &'static str| {
    let ca_pem = ca.cert_pem.clone();
    async move {
      tokio::task::spawn_blocking(move || {
        // Fresh ClientConfig per probe avoids TLS 1.3 session ticket resumption caching the previous peer cert.
        let cfg = cordis_http::build_rustls_client_config(&HttpTlsConfig::new().with_webpki_roots(false).with_custom_ca_pem(ca_pem), vec![b"http/1.1".to_vec()]).unwrap();
        let tcp = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        let server_name = ServerName::try_from(sni).unwrap();
        let conn = rustls::ClientConnection::new(cfg, server_name).unwrap();
        let mut tls_stream = rustls::StreamOwned::new(conn, tcp);
        tls_stream.write_all(format!("GET /ok HTTP/1.1\r\nHost: {sni}\r\nConnection: close\r\n\r\n").as_bytes()).unwrap();
        let mut resp = Vec::new();
        let _ = tls_stream.read_to_end(&mut resp);
        let resp_str = String::from_utf8_lossy(&resp).into_owned();
        assert!(resp_str.contains("200 OK") && resp_str.ends_with("tls-ok"), "TLS GET failed for {sni}: {resp_str:?}");
        tls_stream.conn.peer_certificates().unwrap()[0].as_ref().to_vec()
      })
      .await
      .unwrap()
    }
  };

  // 1. Exact SNI match, single-label wildcard match, multi-label wildcard non-match, and default fallback.
  assert_eq!(fetch_peer_cert_der("alpha.cordis.test").await, alpha_v1.cert_der);
  assert_eq!(fetch_peer_cert_der("sub.wild.cordis.test").await, wild_v1.cert_der);
  assert_eq!(fetch_peer_cert_der("a.b.wild.cordis.test").await, def_v1.cert_der, "wildcard must only match a single DNS label");
  assert_eq!(fetch_peer_cert_der("other.cordis.test").await, def_v1.cert_der);

  // 2. Zero-downtime hot-reload of default cert + upsert/update/remove SNI certs on live server.
  handle.reload_default_pem(&def_v2.cert_pem, &def_v2.key_pem).expect("reload default cert");
  assert_eq!(fetch_peer_cert_der("other.cordis.test").await, def_v2.cert_der);

  handle.upsert_sni_cert(&SniCertConfig::from_pem("alpha.cordis.test", alpha_v2.cert_pem.clone(), alpha_v2.key_pem.clone())).expect("rotate alpha SNI cert");
  assert_eq!(fetch_peer_cert_der("alpha.cordis.test").await, alpha_v2.cert_der);

  handle.upsert_sni_cert(&SniCertConfig::from_pem("beta.cordis.test", beta_v1.cert_pem.clone(), beta_v1.key_pem.clone())).expect("add beta SNI cert");
  assert_eq!(fetch_peer_cert_der("beta.cordis.test").await, beta_v1.cert_der);

  assert!(handle.remove_sni_cert("beta.cordis.test"));
  assert!(!handle.remove_sni_cert("beta.cordis.test"));

  // 3. Invalid reload (mismatched key) fails cleanly without clobbering active certificates.
  assert_internal_err(handle.reload_default_pem(&def_v1.cert_pem, &alpha_v1.key_pem), "");
  assert_eq!(fetch_peer_cert_der("other.cordis.test").await, def_v2.cert_der, "failed reload must preserve active default cert");
  assert_eq!(fetch_peer_cert_der("alpha.cordis.test").await, alpha_v2.cert_der, "failed reload must preserve active SNI cert");

  dispose(&ctx).await;
}

#[cfg(feature = "tls")]
#[tokio::test]
async fn tls_key_redaction_zeroize_and_version_bounds() {
  use cordis_server::TlsVersion;
  use zeroize::Zeroize;

  // 1. Manual Debug redaction on ServerTlsConfig and ServerConfig
  let pem_secret = b"SECRET_PEM_KEY_MATERIAL_987654321".to_vec();
  let der_secret = b"SECRET_DER_KEY_MATERIAL_123456789".to_vec();
  let mut tls_cfg = ServerTlsConfig::from_pem(b"cert-pem-bytes".to_vec(), pem_secret.clone());
  tls_cfg.private_key_der = Some(der_secret.clone());
  let tls_dbg = format!("{tls_cfg:?}");
  assert!(tls_dbg.contains("[REDACTED]"), "ServerTlsConfig Debug must contain [REDACTED]: {tls_dbg}");
  assert!(!tls_dbg.contains("SECRET_PEM_KEY_MATERIAL") && !tls_dbg.contains("SECRET_DER_KEY_MATERIAL"), "ServerTlsConfig Debug leaked secret: {tls_dbg}");
  assert!(!tls_dbg.contains(&format!("{:?}", &pem_secret[..8])), "ServerTlsConfig Debug leaked raw PEM key bytes: {tls_dbg}");
  assert!(!tls_dbg.contains(&format!("{:?}", &der_secret[..8])), "ServerTlsConfig Debug leaked raw DER key bytes: {tls_dbg}");

  let srv_cfg = ServerConfig::new(8443).with_tls(tls_cfg.clone());
  let srv_dbg = format!("{srv_cfg:?}");
  assert!(srv_dbg.contains("[REDACTED]"), "ServerConfig Debug must contain [REDACTED]: {srv_dbg}");
  assert!(!srv_dbg.contains("SECRET_PEM_KEY_MATERIAL") && !srv_dbg.contains("SECRET_DER_KEY_MATERIAL"), "ServerConfig Debug leaked secret: {srv_dbg}");

  // 2. Zeroize wipes private key buffers
  tls_cfg.zeroize();
  assert!(tls_cfg.private_key_pem.as_deref().is_some_and(|k| k.iter().all(|&b| b == 0)));
  assert!(tls_cfg.private_key_der.as_deref().is_some_and(|k| k.iter().all(|&b| b == 0)));

  // 3. Invalid version bounds rejected by validate_version_bounds & build_ntex_tls_server_config
  let (ca, trusted_issuer) = generate_ca("Cordis Version Bounds Test CA");
  let srv_cert = generate_leaf(vec!["localhost".into(), "127.0.0.1".into()], "localhost", ExtendedKeyUsagePurpose::ServerAuth, &trusted_issuer);
  let base_srv = || ServerTlsConfig::from_pem(srv_cert.cert_pem.clone(), srv_cert.key_pem.clone());

  let mut inverted = base_srv();
  (inverted.min_tls_version, inverted.max_tls_version) = (Some(TlsVersion::Tls13), Some(TlsVersion::Tls12));
  assert_internal_err(build_ntex_tls_server_config(&inverted), "min_tls_version");

  let mut pq_min12 = base_srv();
  (pq_min12.require_pq_kex, pq_min12.min_tls_version) = (true, Some(TlsVersion::Tls12));
  assert_internal_err(build_ntex_tls_server_config(&pq_min12), "require_pq_kex");

  let mut pq_max12 = base_srv();
  (pq_max12.require_pq_kex, pq_max12.max_tls_version) = (true, Some(TlsVersion::Tls12));
  assert_internal_err(build_ntex_tls_server_config(&pq_max12), "require_pq_kex");

  // 4. Live TLS 1.2-only and TLS 1.3-only handshakes
  let assert_tls_version_rejected = |err: TlsProbeErr, label: &str| match err {
    TlsProbeErr::ConnectIo { kind, msg } | TlsProbeErr::SendIo { kind, msg } => {
      assert!(!matches!(kind, std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::AddrNotAvailable | std::io::ErrorKind::TimedOut), "{label}: unrelated transport error ({kind:?}): {msg}");
      let lower = msg.to_ascii_lowercase();
      let is_tls_version_or_handshake = lower.contains("protocolversion")
        || lower.contains("protocol_version")
        || lower.contains("protocol version")
        || lower.contains("received fatal alert")
        || lower.contains("peer is incompatible")
        || lower.contains("handshake");
      assert!(
        matches!(kind, std::io::ErrorKind::InvalidData | std::io::ErrorKind::Other) && is_tls_version_or_handshake,
        "{label}: expected TLS handshake/protocol-version failure with InvalidData/Other, got kind={kind:?}, msg={msg}"
      );
    }
    TlsProbeErr::Unexpected(msg) => panic!("{label}: expected TLS handshake/protocol-version failure, got unrelated error: {msg}"),
  };
  let send_ver = |port: u16, tls_cfg: HttpTlsConfig| probe_tls_get(port, "/ver", tls_cfg, vec![b"http/1.1".to_vec()], "tls-version-client");
  let base_cli = || HttpTlsConfig::new().with_webpki_roots(false).with_custom_ca_pem(ca.cert_pem.clone());

  // Server pinned to TLS 1.3 only
  let ctx13 = Context::new();
  let mut tls13 = base_srv();
  tls13.min_tls_version = Some(TlsVersion::Tls13);
  let srv13 = start_server(&ctx13, ServerConfig::new(0).with_tls(tls13)).await;
  get_sync(&srv13, &ctx13, "/ver", |_, res| {
    res.text("tls13-ok");
    Ok(())
  });
  let ok13 = send_ver(srv13.port(), base_cli().with_min_tls_version(TlsVersion::Tls13)).await;
  assert_eq!(ok13.expect("TLS 1.3 client should succeed against TLS 1.3 server"), (200, "tls13-ok".into()));
  let rej12 = send_ver(srv13.port(), base_cli().with_max_tls_version(TlsVersion::Tls12)).await;
  assert_tls_version_rejected(rej12.expect_err("TLS 1.2-only client must fail against TLS 1.3-only server"), "TLS 1.2 client vs TLS 1.3 server");
  dispose(&ctx13).await;

  // Server pinned to TLS 1.2 only
  let ctx12 = Context::new();
  let mut tls12 = base_srv();
  (tls12.min_tls_version, tls12.max_tls_version) = (Some(TlsVersion::Tls12), Some(TlsVersion::Tls12));
  let srv12 = start_server(&ctx12, ServerConfig::new(0).with_tls(tls12)).await;
  get_sync(&srv12, &ctx12, "/ver", |_, res| {
    res.text("tls12-ok");
    Ok(())
  });
  let ok12 = send_ver(srv12.port(), base_cli().with_max_tls_version(TlsVersion::Tls12)).await;
  assert_eq!(ok12.expect("TLS 1.2 client should succeed against TLS 1.2 server"), (200, "tls12-ok".into()));
  let rej13 = send_ver(srv12.port(), base_cli().with_min_tls_version(TlsVersion::Tls13)).await;
  assert_tls_version_rejected(rej13.expect_err("TLS 1.3-only client must fail against TLS 1.2-only server"), "TLS 1.3 client vs TLS 1.2 server");
  dispose(&ctx12).await;
}

// ---------------------------------------------------------------------------
// RouteGroup, RouteHooks, RouteChain & Global Hooks
// ---------------------------------------------------------------------------

#[tokio::test]
async fn route_group_hooks_wrapping_indexed_dispatch_and_errors() {
  let (ctx, server) = start_no_comp().await;
  let (trace, hits) = (TraceLog::new(), Arc::new(AtomicUsize::new(0)));
  text_route(&server, &ctx, "GET", "/public", "public");

  // 1. Nested RouteGroup + wrap + middleware + route_hooks + recovery + short-circuit + fallback
  let (t_outer, t_handler, h1) = (trace.clone(), trace.clone(), Arc::clone(&hits));
  let api = server
    .group(&ctx, "/api")
    .pre_handler(trace_pre_noop(&trace, "pre"))
    .wrap(move |req, res, next| {
      let t = t_outer.clone();
      async move {
        let tag = format!("outer:{}", req.path());
        t.push("outer:before");
        if req.header("x-short-circuit").as_deref() == Some("1") {
          t.push("outer:short");
          return Ok(Some(HttpResponseData::text(401, "short-circuited")));
        }
        let out = match next.run().await {
          Ok(v) => v,
          Err(e) if req.header("x-recover").as_deref() == Some("1") => {
            t.push("outer:recovered");
            res.status(200).text(format!("recovered:{e}"));
            None
          }
          Err(e) => return Err(e),
        };
        res.set_header("x-outer-tag", tag);
        t.push("outer:after");
        Ok(out)
      }
    })
    .on_send(trace_on_send(&trace, "on_send", "x-on-send", "ran"));
  let v1 = api.group("/v1").middleware(trace_wrap_hdr(&trace, "child:before", "child:after", "x-child-mw", "1"));
  let rh = RouteHooks::new().middleware(trace_wrap_hdr(&trace, "route:before", "route:after", "x-route-mw", "1"));
  v1.register_http_with_hooks(
    "GET",
    "/items",
    async_handler(move |req, res| {
      let (t, h) = (t_handler.clone(), Arc::clone(&h1));
      async move {
        h.fetch_add(1, Ordering::SeqCst);
        t.push("handler");
        if req.header("x-fail").as_deref() == Some("1") {
          return Err(HttpError::new(500, Some("boom")).into());
        }
        res.text("items-ok");
        Ok(())
      }
    }),
    RouteOptions::new(),
    rh,
  )
  .unwrap();
  v1.fallback_async(|req, res| async move {
    res.status(404).text(format!("v1-fb:{}", req.path()));
    Ok(())
  })
  .unwrap();

  for (req, status, body, outer, child, rmw, os, exp_t, exp_h) in [
    (
      TestRequest::get("/api/v1/items"),
      200,
      "items-ok",
      Some("outer:/api/v1/items"),
      Some("1"),
      Some("1"),
      Some("ran"),
      Some(&["pre", "outer:before", "child:before", "route:before", "handler", "route:after", "child:after", "outer:after", "on_send"][..]),
      Some(1),
    ),
    (TestRequest::get("/api/v1/items").header("x-short-circuit", "1"), 401, "short-circuited", None, None, None, Some("ran"), Some(&["pre", "outer:before", "outer:short", "on_send"][..]), Some(1)),
    (
      TestRequest::get("/api/v1/items").header("x-fail", "1").header("x-recover", "1"),
      200,
      "recovered:boom",
      Some("outer:/api/v1/items"),
      None,
      None,
      Some("ran"),
      Some(&["pre", "outer:before", "child:before", "route:before", "handler", "outer:recovered", "outer:after", "on_send"][..]),
      None,
    ),
    (TestRequest::get("/api/v1/nope"), 404, "v1-fb:/api/v1/nope", Some("outer:/api/v1/nope"), Some("1"), None, Some("ran"), None, None),
    (TestRequest::get("/public"), 200, "public", None, None, None, None, None, None),
  ] {
    trace.clear();
    let r = send(&server, req).await;
    assert_eq!((r.status(), r.text().as_str()), (status, body));
    r.assert_headers(&[("x-outer-tag", outer), ("x-child-mw", child), ("x-route-mw", rmw), ("x-on-send", os)]);
    if let Some(t) = exp_t {
      assert_eq!(trace.snapshot(), t);
    }
    if let Some(h) = exp_h {
      assert_eq!(hits.load(Ordering::SeqCst), h);
    }
  }

  // 2. Indexed dispatch: 4-deep middleware + double-next + pre_handler/on_send short-circuit/errors
  let mut mw_g = server.group(&ctx, "/mw-only");
  for idx in 0..4usize {
    let t = trace.clone();
    mw_g = mw_g.wrap(move |req, res, next| {
      let t = t.clone();
      async move {
        t.push(format!("m{idx}:in"));
        if idx == 1 && req.header("x-double-next").as_deref() == Some("1") {
          let _ = next.run().await?;
        }
        let out = next.run().await?;
        res.set_header(format!("x-m{idx}"), "1");
        t.push(format!("m{idx}:out"));
        Ok(out)
      }
    });
  }
  let tl = trace.clone();
  mw_g
    .get_async("/hit", move |_, res| {
      let t = tl.clone();
      async move {
        t.push("leaf");
        res.text("mw-only-ok");
        Ok(())
      }
    })
    .unwrap();

  trace.clear();
  let (st, h, body) = inject_get(&server, "/mw-only/hit").await;
  assert!(st == 200 && body == b"mw-only-ok" && (0..4).all(|i| h.get(&format!("x-m{i}")) == Some("1")));
  assert_eq!(trace.snapshot(), vec!["m0:in", "m1:in", "m2:in", "m3:in", "leaf", "m3:out", "m2:out", "m1:out", "m0:out"]);
  trace.clear();
  assert_eq!(inject_req(&server, "GET", "/mw-only/hit", &[("x-double-next", "1")], b"").await.0, 200);
  assert_eq!(trace.snapshot().iter().filter(|s| s.as_str() == "leaf").count(), 2);

  // 3. Unboxed async pre_handler / on_send on group + route_hooks: ordering, short-circuit, errors
  let (tp1, tm, ts1, th, tfb) = (trace.clone(), trace.clone(), trace.clone(), trace.clone(), trace.clone());
  let hooked = server
    .group(&ctx, "/hooked")
    .pre_handler(move |req, res| {
      let t = tp1.clone();
      async move {
        t.push("pre1");
        if req.header("x-pre-data").as_deref() == Some("1") {
          return Ok(Some(HttpResponseData::text(403, "pre-data")));
        }
        if req.header("x-pre-final").as_deref() == Some("1") {
          res.status(401).text("pre-final");
          return Ok(None);
        }
        if req.header("x-pre-err").as_deref() == Some("1") {
          return Err(HttpError::new(400, Some("pre-err")).into());
        }
        Ok(None)
      }
    })
    .pre_handler(trace_pre_noop(&trace, "pre2"))
    .wrap(move |req, _, next| {
      let t = tm.clone();
      async move {
        t.push("mw");
        if req.header("x-mw-err").as_deref() == Some("1") {
          return Err(HttpError::new(502, Some("mw-err")).into());
        }
        next.run().await
      }
    })
    .on_send(move |req, res| {
      let t = ts1.clone();
      async move {
        res.set_header("x-s1", "1");
        t.push("send1");
        if req.header("x-fail-send").as_deref() == Some("1") {
          return Err(ServerError::internal("send-boom"));
        }
        Ok(())
      }
    });
  let r_hooks = RouteHooks::new().on_send(trace_on_send(&trace, "send2", "x-s2", "1"));
  hooked
    .register_http_with_hooks(
      "GET",
      "/ok",
      async_handler(move |_, res| {
        let t = th.clone();
        async move {
          t.push("handler");
          res.text("hooked-ok");
          Ok(())
        }
      }),
      RouteOptions::new(),
      r_hooks,
    )
    .unwrap();
  hooked
    .fallback_async(move |_, res| {
      let t = tfb.clone();
      async move {
        t.push("fallback");
        res.status(404).text("hooked-fb");
        Ok(())
      }
    })
    .unwrap();

  for &(path, hdrs_in, status, exp_body, exp_trace) in &[
    ("/hooked/ok", &[][..], 200u16, Some("hooked-ok"), &["pre1", "pre2", "mw", "handler", "send1", "send2"][..]),
    ("/hooked/ok", &[("x-pre-data", "1")], 403, Some("pre-data"), &["pre1", "send1", "send2"]),
    ("/hooked/ok", &[("x-pre-final", "1")], 401, Some("pre-final"), &["pre1", "send1", "send2"]),
    ("/hooked/ok", &[("x-pre-err", "1")], 400, None, &["pre1"]),
    ("/hooked/ok", &[("x-mw-err", "1")], 502, None, &["pre1", "pre2", "mw"]),
    ("/hooked/ok", &[("x-fail-send", "1")], 500, None, &["pre1", "pre2", "mw", "handler", "send1"]),
    ("/hooked/missing", &[], 404, Some("hooked-fb"), &["pre1", "pre2", "mw", "fallback", "send1"]),
  ] {
    trace.clear();
    let (st, rh, body) = inject_req(&server, "GET", path, hdrs_in, b"").await;
    assert_eq!(st, status, "path={path} hdrs={hdrs_in:?}");
    if let Some(b) = exp_body {
      assert_eq!(String::from_utf8_lossy(&body), b);
    }
    if exp_trace.contains(&"send2") {
      assert_eq!((rh.get("x-s1"), rh.get("x-s2")), (Some("1"), Some("1")));
    }
    assert_eq!(trace.snapshot(), exp_trace);
  }
  dispose(&ctx).await;
}

#[tokio::test]
async fn server_global_hooks_and_on_error_lifecycle() {
  let (ctx, server) = in_mem(ServerConfig::default());
  let trace = TraceLog::new();

  let child = Context::new();
  let t = trace.clone();
  let pre_h = server
    .pre_handler(&child, move |req, res| {
      let t = t.clone();
      async move {
        t.push(format!("pre1:{}", req.path()));
        if req.path() == "/short-pre" {
          res.status(401).text("blocked-by-pre");
        }
        Ok(None)
      }
    })
    .unwrap();
  let t = trace.clone();
  let _mw_h = server
    .middleware(
      &child,
      async_middleware(move |req, _, next| {
        let t = t.clone();
        async move {
          t.push("mw1:before");
          if req.path() == "/short-mw" {
            return Ok(Some(HttpResponseData::new(403, Bytes::from_static(b"blocked-by-mw"))));
          }
          let out = next.run().await;
          t.push("mw1:after");
          out
        }
      }),
    )
    .unwrap();
  let t = trace.clone();
  let _wrap_h = server
    .wrap(&child, move |_, _, next| {
      let t = t.clone();
      async move {
        t.push("wrap2:before");
        let out = next.run().await;
        t.push("wrap2:after");
        out
      }
    })
    .unwrap();
  let _send_h = server.on_send(&child, trace_on_send(&trace, "on_send", "x-global-send", "1")).unwrap();

  let t = trace.clone();
  get_sync(&server, &ctx, "/ok", move |_, res| {
    t.push("handler");
    res.text("ok");
    Ok(())
  });
  let t = trace.clone();
  server
    .prefix_fallback(
      &ctx,
      "/fb",
      async_handler(move |_, res| {
        let t = t.clone();
        async move {
          t.push("fallback");
          res.status(200).text("from-fb");
          Ok(())
        }
      }),
      RouteOptions::new(),
    )
    .unwrap();

  for &(m, p, st, exp) in &[
    ("GET", "/ok", 200u16, &["pre1:/ok", "mw1:before", "wrap2:before", "handler", "wrap2:after", "mw1:after", "on_send"][..]),
    ("GET", "/fb/any", 200, &["pre1:/fb/any", "mw1:before", "wrap2:before", "fallback", "wrap2:after", "mw1:after", "on_send"]),
    ("GET", "/missing", 404, &["pre1:/missing", "mw1:before", "wrap2:before", "wrap2:after", "mw1:after", "on_send"]),
    ("POST", "/ok", 405, &["pre1:/ok", "mw1:before", "wrap2:before", "wrap2:after", "mw1:after", "on_send"]),
    ("GET", "/short-pre", 401, &["pre1:/short-pre", "on_send"]),
    ("GET", "/short-mw", 403, &["pre1:/short-mw", "mw1:before", "on_send"]),
  ] {
    trace.clear();
    let r = inject_raw(&server, m, p, &[]).await;
    assert_eq!((r.status, r.headers.get("x-global-send")), (st, Some("1")));
    assert_eq!(trace.snapshot(), exp);
  }

  pre_h.dispose();
  trace.clear();
  assert_eq!(inject_get_raw(&server, "/ok").await.status, 200);
  assert_eq!(trace.snapshot(), vec!["mw1:before", "wrap2:before", "handler", "wrap2:after", "mw1:after", "on_send"]);

  dispose(&child).await;
  trace.clear();
  let after = inject_get_raw(&server, "/ok").await;
  assert_eq!((after.status, after.headers.get("x-global-send")), (200, None));
  assert_eq!(trace.snapshot(), vec!["handler"]);

  // Global on_error: routes, 404, 405, panics, passthrough, and fiber disposal
  let err_status = |e: &ServerError| match e {
    ServerError::Http(h) => h.status,
    _ => 500,
  };
  let seen = TraceLog::new();
  get_sync(&server, &ctx, "/err", |_, _| Err(ServerError::bad_request("bad input").with_code("BAD_IN")));
  get_sync(&server, &ctx, "/panic", |_, _| panic!("boom-panic"));
  get_sync(&server, &ctx, "/passthrough", |_, _| Err(ServerError::not_found("let default format")));

  let err_child = Context::new();
  for (tag, handle_non_pt) in [("h1", false), ("h2", true), ("h3", false)] {
    let s = seen.clone();
    server
      .on_error(&err_child, move |err, req, res| {
        let s = s.clone();
        async move {
          let code = err_status(&err);
          s.push(if tag == "h3" { format!("h3:{}", req.path()) } else { format!("{tag}:{}:{code}", req.path()) });
          if handle_non_pt && req.path() != "/passthrough" {
            res.status(code).set_header("x-custom-err", "yes").text(format!("handled:{code}"));
          }
          Ok(())
        }
      })
      .unwrap();
  }

  for (m, p, st) in [("GET", "/err", 400), ("GET", "/missing", 404), ("POST", "/err", 405), ("GET", "/panic", 500)] {
    seen.clear();
    let (got_st, h, body) = inject_req(&server, m, p, &[], b"").await;
    assert_eq!((got_st, h.get("x-custom-err"), String::from_utf8(body).unwrap()), (st, Some("yes"), format!("handled:{st}")));
    assert_eq!(seen.snapshot(), vec![format!("h1:{p}:{st}"), format!("h2:{p}:{st}")]);
  }
  seen.clear();
  let (pt_st, pt_h, _) = inject_get(&server, "/passthrough").await;
  assert_eq!((pt_st, pt_h.get("content-type")), (404, Some(crate::common::expected_error_ct(ErrorFormat::Legacy))));
  assert_eq!(seen.snapshot(), vec!["h1:/passthrough:404", "h2:/passthrough:404", "h3:/passthrough"]);

  dispose(&err_child).await;
  seen.clear();
  let (af_st, af_h, _) = inject_get(&server, "/err").await;
  assert_eq!((af_st, af_h.get("content-type"), af_h.get("x-custom-err")), (400, Some(crate::common::expected_error_ct(ErrorFormat::Legacy)), None));
  assert!(seen.snapshot().is_empty());
  dispose(&ctx).await;
}

// ---------------------------------------------------------------------------
// Security hardening, bulk route table, deferred body, state, errors, HTML
// ---------------------------------------------------------------------------

#[tokio::test]
async fn error_reset_allowlist_named_constructors_html_getters_and_head_cl() {
  #[derive(Debug, PartialEq, Eq, serde::Deserialize)]
  struct ItemParams {
    id: u64,
    flag: bool,
    tag: String,
  }

  for (err, status, msg) in [
    (ServerError::http(418, "teapot"), 418, "teapot"),
    (ServerError::bad_request("bad"), 400, "bad"),
    (ServerError::unauthorized("unauth"), 401, "unauth"),
    (ServerError::forbidden("forbid"), 403, "forbid"),
    (ServerError::not_found("missing"), 404, "missing"),
    (ServerError::method_not_allowed("no-method"), 405, "no-method"),
    (ServerError::request_timeout("slow"), 408, "slow"),
    (ServerError::conflict("dup"), 409, "dup"),
    (ServerError::payload_too_large("big"), 413, "big"),
    (ServerError::unsupported_media_type("bad-ct"), 415, "bad-ct"),
    (ServerError::unprocessable_entity("invalid"), 422, "invalid"),
    (ServerError::too_many_requests("slow-down"), 429, "slow-down"),
    (ServerError::bad_gateway("upstream"), 502, "upstream"),
    (ServerError::service_unavailable("down"), 503, "down"),
    (ServerError::gateway_timeout("gw-slow"), 504, "gw-slow"),
  ] {
    let ServerError::Http(h) = err else { panic!("expected Http") };
    assert_eq!((h.status, h.message.as_str()), (status, msg));
  }

  let (ctx, server) = start_default().await;
  let kept_hdrs = [
    ("access-control-allow-origin", "https://app.example"),
    ("access-control-allow-credentials", "true"),
    ("access-control-expose-headers", "x-exposed"),
    ("access-control-allow-methods", "GET, POST"),
    ("access-control-allow-headers", "authorization"),
    ("access-control-max-age", "600"),
    ("vary", "Origin"),
  ];
  let drop_hdrs = [
    ("cache-control", "public, max-age=3600"),
    ("set-cookie", "session=leaked; Path=/; HttpOnly"),
    ("location", "https://evil.example/redirect"),
    ("content-disposition", "attachment; filename=\"secret.txt\""),
    ("expires", "Wed, 21 Oct 2026 07:28:00 GMT"),
    ("pragma", "cache"),
    ("x-handler-secret", "nope"),
  ];
  let set_all = move |res: &Response| {
    for (k, v) in kept_hdrs.into_iter().chain(drop_hdrs) {
      res.set_header(k, v);
    }
  };
  get_sync(&server, &ctx, "/err-4xx", move |_, res| {
    set_all(&res);
    Err(HttpError::new(429, Some("slow down")).with_header("retry-after", "30").with_header("www-authenticate", "Bearer").into())
  });
  get_sync(&server, &ctx, "/err-500", move |_, res| {
    set_all(&res);
    Err(ServerError::internal("boom"))
  });
  get_sync(&server, &ctx, "/err-panic", move |_, res| {
    set_all(&res);
    panic!("handler panic")
  });
  get_sync(&server, &ctx, "/teapot", |_, _| Err(ServerError::http(418, "short and stout").with_code("TEAPOT").with_header("x-tea", "oolong")));
  get_sync(&server, &ctx, "/internal-secret", |_, _| Err(ServerError::internal("db-password-leak").with_code("DB_FAIL").with_header("x-leak", "nope")));
  get_sync(&server, &ctx, "/html-default", |_, res| {
    res.html("<h1>Hello</h1>");
    Ok(())
  });
  get_sync(&server, &ctx, "/html-custom", |_, res| {
    res.set_header("content-type", "text/html; charset=iso-8859-1").html("<p>Custom</p>");
    Ok(())
  });
  get_sync(&server, &ctx, "/items/:id/:flag/:tag", |req, res| {
    assert!(matches!(req.header("x-single"), Some(Cow::Borrowed("one"))));
    assert!(matches!(req.header("x-multi"), Some(Cow::Owned(ref s)) if s == "a, b"));
    assert_eq!((req.header_first("x-multi"), req.header("x-absent"), req.header_first("x-absent")), (Some("a"), None, None));
    let p: ItemParams = req.params_as()?;
    assert_eq!(req.param("id"), Some("42"));
    res.text(format!("{}:{}:{}", p.id, p.flag, p.tag));
    Ok(())
  });
  head_sync(&server, &ctx, "/dup-cl", |_, res| {
    res.append_header("content-length", "10").append_header("content-length", "20").stream(Box::pin(stream::empty()));
    Ok(())
  });
  head_sync(&server, &ctx, "/bad-cl", |_, res| {
    res.set_header("content-length", "not-a-number").stream(Box::pin(stream::empty()));
    Ok(())
  });

  for (path, status) in [("/err-4xx", 429), ("/err-500", 500), ("/err-panic", 500)] {
    let r = send_get(&server, path).await;
    assert_eq!((r.status, r.header("x-content-type-options").as_deref(), r.headers().contains("x-request-id")), (status, Some("nosniff"), true));
    for (k, v) in kept_hdrs {
      assert_eq!(r.header(k).as_deref(), Some(v));
    }
    for (k, _) in drop_hdrs {
      assert_eq!(r.header(k), None);
    }
    if status == 429 {
      assert_eq!((r.header("retry-after").as_deref(), r.header("www-authenticate").as_deref()), (Some("30"), Some("Bearer")));
    }
  }

  let tp = send_get(&server, "/teapot").await;
  assert!(tp.status == 418 && tp.header("x-tea").as_deref() == Some("oolong") && tp.text().contains("short and stout") && tp.text().contains("TEAPOT"));
  let isec = send_get(&server, "/internal-secret").await;
  assert!(isec.status == 500 && isec.header("x-leak").is_none() && !isec.text().contains("db-password-leak") && !isec.text().contains("DB_FAIL"));

  let h1 = send_get(&server, "/html-default").await;
  assert_eq!((h1.status, h1.header("content-type").as_deref(), h1.text().as_str()), (200, Some("text/html; charset=utf-8"), "<h1>Hello</h1>"));
  let h2 = send_get(&server, "/html-custom").await;
  assert_eq!((h2.status, h2.header("content-type").as_deref(), h2.text().as_str()), (200, Some("text/html; charset=iso-8859-1"), "<p>Custom</p>"));
  let it = send(&server, TestRequest::get("/items/42/true/a+b%26c%3Dd").header("x-single", "one").header("x-multi", "a").header("x-multi", "b")).await;
  assert_eq!((it.status, it.text().as_str()), (200, "42:true:a+b&c=d"));
  let bad_it = send(&server, TestRequest::get("/items/not-a-num/true/ok").header("x-single", "one").header("x-multi", "a").header("x-multi", "b")).await;
  assert!(bad_it.status == 400 && bad_it.text().contains("INVALID_PARAM"));

  for path in ["/dup-cl", "/bad-cl"] {
    let raw = send_raw(&server, format!("HEAD {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").as_bytes()).await;
    let head = std::str::from_utf8(&raw[..raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap_or(raw.len())]).unwrap();
    assert!(head.starts_with("HTTP/1.1 200") && !head.lines().any(|l| l.to_ascii_lowercase().starts_with("content-length:")));
  }
  dispose(&ctx).await;
}

#[cfg(feature = "ssr")]
#[tokio::test]
async fn ssr_csp_nonce_rejects_malformed_and_injection_values() {
  let (ctx, server) = start_default().await;
  let bad_nonces = [
    ("empty", ""),
    ("quote", "abc' 'unsafe-inline"),
    ("semicolon", "abc; default-src *"),
    ("space", "abc def"),
    ("tab", "abc\tdef"),
    ("crlf", "abc\r\nX-Injected: evil"),
    ("lf", "abc\ndef"),
    ("nul", "abc\x00def"),
    ("del", "abc\x7fdef"),
  ];
  for &(name, bad) in &bad_nonces {
    get_sync(&server, &ctx, format!("/csp-buf/{name}"), move |_, res| {
      let mut o = RenderOptions::new();
      o.nonce = Some(bad.into());
      res.set_html_with_options("<p>hi</p>", &o);
      Ok(())
    });
    get_sync(&server, &ctx, format!("/csp-stream/{name}"), move |_, res| {
      let mut o = RenderOptions::new();
      o.nonce = Some(bad.into());
      res.set_html_stream_with_options(h("p").text("hi"), o);
      Ok(())
    });
  }
  get_sync(&server, &ctx, "/csp-valid", |_, res| {
    let mut o = RenderOptions::new();
    o.nonce = Some("validNonce_123-abc".into());
    res.set_html_with_options("<p>ok</p>", &o);
    Ok(())
  });

  get_sync(&server, &ctx, "/csp-disabled", |_, res| {
    let mut o = RenderOptions::new().with_nonce_policy(cordis_ssr::NoncePolicy::Disabled);
    o.nonce = Some("abc; default-src *".into());
    res.set_html_with_options("<p>no-csp</p>", &o);
    Ok(())
  });

  for &(name, _) in &bad_nonces {
    let rb = send_get(&server, &format!("/csp-buf/{name}")).await;
    assert_eq!(
      (rb.status, rb.header("content-security-policy").as_deref(), rb.header("x-injected")),
      (200, Some("script-src 'none'; style-src 'none'; object-src 'none'; base-uri 'none'"), None),
      "path=/csp-buf/{name}"
    );
    let rs = send_get(&server, &format!("/csp-stream/{name}")).await;
    assert_eq!(
      (rs.status, rs.header("content-type").as_deref(), rs.header("x-content-type-options").as_deref(), rs.header("content-security-policy"), rs.header("x-injected"), rs.text().as_str()),
      (500, Some("text/plain; charset=utf-8"), Some("nosniff"), None, None, "Internal Server Error"),
      "path=/csp-stream/{name}"
    );
  }
  let disabled = send_get(&server, "/csp-disabled").await;
  assert_eq!((disabled.status, disabled.header("content-security-policy"), disabled.header("x-injected")), (200, None, None));
  let valid = send_get(&server, "/csp-valid").await;
  assert_eq!(
    (valid.status, valid.header("content-security-policy").as_deref()),
    (200, Some("script-src 'nonce-validNonce_123-abc' 'strict-dynamic'; style-src 'nonce-validNonce_123-abc' 'self'; object-src 'none'; base-uri 'none'"))
  );
  dispose(&ctx).await;
}

#[tokio::test]
async fn incremental_route_table_bulk_1000_register_dispose_order_and_405() {
  let (ctx, server) = in_mem(no_comp_cfg());
  let exact: Vec<_> = (0..600usize)
    .map(|i| {
      let b = format!("exact-{i}");
      get_sync(&server, &ctx, format!("/exact/{i}"), move |_, res| {
        res.text(b.clone());
        Ok(())
      })
    })
    .collect();
  let dyn_h: Vec<_> = (0..400usize)
    .map(|i| {
      post_sync(&server, &ctx, format!("/dyn/{i}/:item/sub"), move |req, res| {
        res.text(format!("dyn-{i}:{}", req.param("item").unwrap_or_default()));
        Ok(())
      })
    })
    .collect();
  let h1 = get_sync(&server, &ctx, "/order/fixed", |_, res| {
    res.text("first");
    Ok(())
  });
  let h2 = get_sync(&server, &ctx, "/order/:slug", |req, res| {
    res.text(format!("second:{}", req.param("slug").unwrap_or_default()));
    Ok(())
  });
  assert_eq!(server.routes().len(), 1002);

  assert_eq!((inject_get(&server, "/exact/599").await.0, String::from_utf8(inject_get(&server, "/exact/599").await.2).unwrap()), (200, "exact-599".into()));
  let (s, h, _) = inject_req(&server, "DELETE", "/exact/42", &[], b"").await;
  assert_eq!((s, h.get("allow")), (405, Some("GET, HEAD, OPTIONS")));
  let (s, _, b) = inject_req(&server, "POST", "/dyn/399/abc/sub", &[], b"").await;
  assert_eq!((s, String::from_utf8(b).unwrap()), (200, "dyn-399:abc".into()));
  let (s, h, _) = inject_get(&server, "/dyn/399/abc/sub").await;
  assert_eq!((s, h.get("allow")), (405, Some("OPTIONS, POST")));
  assert_eq!(String::from_utf8(inject_get(&server, "/order/fixed").await.2).unwrap(), "first");

  h1.dispose();
  assert_eq!(String::from_utf8(inject_get(&server, "/order/fixed").await.2).unwrap(), "second:fixed");
  h2.dispose();
  for h in exact.into_iter().chain(dyn_h) {
    h.dispose();
  }
  assert!(server.routes().is_empty());
  assert_eq!(
    (
      inject_get(&server, "/exact/42").await.0,
      inject_req(&server, "DELETE", "/exact/42", &[], b"").await.0,
      inject_req(&server, "POST", "/dyn/399/abc/sub", &[], b"").await.0,
      inject_get(&server, "/dyn/399/abc/sub").await.0
    ),
    (404, 404, 404, 404)
  );
  dispose(&ctx).await;
}

#[tokio::test]
async fn deferred_ntex_body_skips_payload_pump_and_typed_app_state() {
  #[derive(Debug, PartialEq, Eq)]
  struct AppTag(String);
  #[derive(Debug)]
  struct HitCounter(AtomicUsize);

  let (ctx, server) = start_no_comp().await;
  text_route(&server, &ctx, "GET", "/only-get", "ok");
  server
    .post_async(&ctx, "/echo", |req, res| async move {
      res.bytes(req.body_bytes().await?);
      Ok(())
    })
    .unwrap();

  for (path, expected) in [("/missing-route", "HTTP/1.1 404"), ("/only-get", "HTTP/1.1 405")] {
    let mut s = tokio::net::TcpStream::connect(("127.0.0.1", server.port())).await.unwrap();
    s.write_all(format!("POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n", server.port()).as_bytes()).await.unwrap();
    let mut buf = [0u8; 1024];
    let n = tokio::time::timeout(Duration::from_secs(2), s.read(&mut buf)).await.expect("must not wait for unread body").unwrap();
    assert!(String::from_utf8_lossy(&buf[..n]).starts_with(expected));
  }
  let echo = send_post(&server, "/echo", b"lazy-body-ok").await;
  assert_eq!((echo.status, echo.body()), (200, &b"lazy-body-ok"[..]));

  // Typed app state + per-request ext isolation
  assert!(!server.has_state::<AppTag>() && server.state::<AppTag>().is_none() && server.remove_state::<AppTag>().is_none());
  server.with_state(AppTag("v1".into())).with_state(HitCounter(AtomicUsize::new(0)));
  assert!(server.has_state::<AppTag>() && server.has_state::<HitCounter>() && server.state::<AppTag>().unwrap().0 == "v1");
  assert_eq!(server.set_state(AppTag("v2".into())).unwrap().0, "v1");

  get_sync(&server, &ctx, "/state", |req, res| {
    let had_ext = req.has_ext::<AppTag>();
    req.insert_ext(AppTag("per-req".into()));
    let st = req.state::<AppTag>().map_or_default(|t| t.0.clone());
    let ex = req.ext::<AppTag>().map_or_default(|t| t.0.clone());
    let hits = req.state::<HitCounter>().map_or(0, |c| c.0.fetch_add(1, Ordering::SeqCst) + 1);
    res.text(format!("state={st};ext={ex};had_ext={had_ext};has_state={};hits={hits}", req.has_state::<AppTag>()));
    Ok(())
  });

  let body_text = |b: FinalizedBody| match b {
    FinalizedBody::Bytes(b) => String::from_utf8(b.to_vec()).unwrap(),
    _ => String::new(),
  };
  assert_eq!(body_text(inject_get_raw(&server, "/state").await.body), "state=v2;ext=per-req;had_ext=false;has_state=true;hits=1");
  assert_eq!(send_get(&server, "/state").await.text(), "state=v2;ext=per-req;had_ext=false;has_state=true;hits=2");
  assert_eq!(server.remove_state::<AppTag>().unwrap().0, "v2");
  assert_eq!(body_text(inject_get_raw(&server, "/state").await.body), "state=;ext=per-req;had_ext=false;has_state=false;hits=3");
  assert!(server.remove_state::<HitCounter>().is_some() && !server.has_state::<HitCounter>());
  assert_eq!(body_text(inject_get_raw(&server, "/state").await.body), "state=;ext=per-req;had_ext=false;has_state=false;hits=0");
  dispose(&ctx).await;
}

#[cfg(feature = "rate-limit")]
fn find_same_shard_keys(store: &RateLimitStore, seed: &str, count: usize, max: u64, window: Duration, mut t: Instant) -> (Vec<String>, Instant) {
  let mut found = Vec::with_capacity(count);
  let mut idx = 0usize;
  while found.len() < count {
    t += window;
    for _ in 0..max {
      assert!(store.check_at(seed, t).allowed);
    }
    assert!(!store.check_at(seed, t).allowed);
    loop {
      let cand = format!("probe-{idx}");
      idx += 1;
      for _ in 0..max {
        let _ = store.check_at(&cand, t);
      }
      if store.check_at(seed, t).allowed {
        found.push(cand);
        break;
      }
    }
  }
  (found, t + window * 2)
}

#[cfg(feature = "rate-limit")]
#[tokio::test]
async fn rate_limit_o1_by_exp_out_of_order_throttled_and_16_shard_saturation() {
  let win = Duration::from_millis(40);

  // 1. Out-of-order throttling in the SAME shard (cap=2 per shard):
  //    earlier-created key A throttled AFTER later-created key B must still expire first via `by_exp`,
  //    reclaiming A's slot so unexpired throttled key B is preserved when C enters the same shard.
  let small = RateLimitStore::new(&RateLimitConfig { max: 2, window_ms: 40, max_keys: 32, ..RateLimitConfig::default() });
  let (keys, t0) = find_same_shard_keys(&small, "seed-ooo", 3, 2, win, Instant::now());
  let (ka, kb, kc) = (&keys[0], &keys[1], &keys[2]);
  let (t1, t2, t3, t_after_a) = (t0 + Duration::from_millis(10), t0 + Duration::from_millis(15), t0 + Duration::from_millis(20), t0 + Duration::from_millis(45));

  assert!(small.check_at(ka, t0).allowed);
  assert!(small.check_at(kb, t1).allowed);
  let r_b2 = small.check_at(kb, t2);
  assert!(r_b2.allowed && r_b2.remaining == 0 && !small.check_at(kb, t2).allowed);
  let r_a2 = small.check_at(ka, t3);
  assert!(r_a2.allowed && r_a2.remaining == 0 && !small.check_at(ka, t3).allowed);

  // At t_after_a (t0+45ms), ka (exp t0+40ms) is expired while kb (exp t0+50ms) still has 5ms left.
  let r_c = small.check_at(kc, t_after_a);
  assert!(r_c.allowed && r_c.remaining == 1);
  assert!(!small.check_at(kb, t_after_a).allowed, "expired ka must be reclaimed via by_exp before evicting live throttled kb");
  assert!(small.check_at(kb, t0 + Duration::from_millis(50)).allowed);

  // 2. Deterministic shard eviction order at cap=2: active (non-throttled) evicted before throttled,
  //    and oldest throttled evicted FIFO when all slots are throttled.
  let order = RateLimitStore::new(&RateLimitConfig { max: 2, window_ms: 60_000, max_keys: 32, ..RateLimitConfig::default() });
  let (okeys, t_ord) = find_same_shard_keys(&order, "seed-ord", 3, 2, Duration::from_millis(60_000), Instant::now());
  let (hot, act1, act2) = (&okeys[0], &okeys[1], &okeys[2]);
  assert!(order.check_at(hot, t_ord).allowed && order.check_at(hot, t_ord).allowed && !order.check_at(hot, t_ord).allowed);
  assert_eq!(order.check_at(act1, t_ord).remaining, 1);
  assert_eq!(order.check_at(act2, t_ord).remaining, 1);
  assert!(!order.check_at(hot, t_ord).allowed, "throttled key must survive active-key eviction");
  assert_eq!(order.check_at(act1, t_ord).remaining, 1, "active key must have been evicted before throttled key");

  let fifo = RateLimitStore::new(&RateLimitConfig { max: 1, window_ms: 60_000, max_keys: 32, ..RateLimitConfig::default() });
  let (fkeys, t_fifo) = find_same_shard_keys(&fifo, "seed-fifo", 3, 1, Duration::from_millis(60_000), Instant::now());
  let (f1, f2, f3) = (&fkeys[0], &fkeys[1], &fkeys[2]);
  assert!(fifo.check_at(f1, t_fifo).allowed && !fifo.check_at(f1, t_fifo).allowed);
  assert!(fifo.check_at(f2, t_fifo).allowed && !fifo.check_at(f2, t_fifo).allowed);
  assert!(fifo.check_at(f3, t_fifo).allowed);
  assert!(!fifo.check_at(f2, t_fifo).allowed && !fifo.check_at(f3, t_fifo).allowed);
  assert!(fifo.check_at(f1, t_fifo).allowed, "oldest throttled key must be evicted FIFO at cap=2");

  // 3. Single-slot shard capacity (max_keys=16 -> cap=1 per shard): second key in same shard evicts first.
  let single = RateLimitStore::new(&RateLimitConfig { max: 2, window_ms: 40, max_keys: 16, ..RateLimitConfig::default() });
  let (skeys, t_s) = find_same_shard_keys(&single, "seed-cap1", 2, 2, win, Instant::now());
  assert!(single.check_at(&skeys[0], t_s).allowed && single.check_at(&skeys[0], t_s).allowed && !single.check_at(&skeys[0], t_s).allowed);
  assert!(single.check_at(&skeys[1], t_s).allowed);
  assert!(single.check_at(&skeys[0], t_s).allowed, "cap=1 shard must evict prior entry on collision");

  // 4. Full 16-shard saturation churn with cap=2 per shard (max_keys=32).
  let sat = RateLimitStore::new(&RateLimitConfig { max: 1, window_ms: 60_000, max_keys: 16 * 2, ..RateLimitConfig::default() });
  let t_sat = Instant::now();
  for i in 0..50_000usize {
    let k = format!("sat-{i}");
    let first = sat.check_at(&k, t_sat);
    let second = sat.check_at(&k, t_sat);
    assert!(first.allowed && first.remaining == 0 && !second.allowed && second.remaining == 0);
  }
  assert!(sat.check_at("sat-0", t_sat).allowed, "earliest key must have been evicted under saturation");
  assert!(!sat.check_at("sat-49999", t_sat).allowed, "most recent key must remain throttled");
  assert!(sat.check_at("sat-49999", t_sat + Duration::from_millis(60_000)).allowed);
}

#[tokio::test]
async fn ntex_hot_path_streaming_body_deep_params_accept_and_global_hook_snapshots() {
  let (ctx, server) = start_with(|c| c.body_limit = BodyLimit::Bytes(256 * 1024)).await;

  // 1. Dynamic radix route with 10 params (exercises ParamBuf inline[8] -> overflow Vec -> pop back)
  get_sync(&server, &ctx, "/p/:p1/:p2/:p3/:p4/:p5/:p6/:p7/:p8/:p9/:p10", |req, res| {
    let vals: Vec<_> = (1..=10).map(|i| req.param(&format!("p{i}")).unwrap_or("").to_owned()).collect();
    res.text(vals.join("-"));
    Ok(())
  });

  // 2. Eager (<=64KB) and streaming (>64KB) real ntex body echo + unread body early response
  server
    .post_async(&ctx, "/echo-len", |req, res| async move {
      res.text(req.body_bytes().await?.len().to_string());
      Ok(())
    })
    .unwrap();
  text_route(&server, &ctx, "POST", "/ignore-body", "ignored");

  // 3. Global hook snapshot add/remove
  let h_pre = server
    .pre_handler(&ctx, |_, res| async move {
      res.set_header("x-snap-pre", "1");
      Ok(None)
    })
    .unwrap();
  let h_send = server
    .on_send(&ctx, |_, res| async move {
      res.set_header("x-snap-send", "1");
      Ok(())
    })
    .unwrap();

  let deep = send_get(&server, "/p/a/b/c/d/e/f/g/h/i/j").await;
  assert_eq!((deep.status, deep.text().as_str()), (200, "a-b-c-d-e-f-g-h-i-j"));
  assert_eq!((deep.header("x-snap-pre").as_deref(), deep.header("x-snap-send").as_deref()), (Some("1"), Some("1")));

  // Dispose hooks and confirm snapshot updates immediately
  h_pre.dispose();
  h_send.dispose();
  let after = send_get(&server, "/p/1/2/3/4/5/6/7/8/9/10").await;
  assert_eq!((after.status, after.text().as_str()), (200, "1-2-3-4-5-6-7-8-9-10"));
  assert_eq!((after.header("x-snap-pre"), after.header("x-snap-send")), (None, None));

  // Zero-fallback 404 fast path
  assert_eq!(send_get(&server, "/does-not-exist").await.status, 404);

  // Real TCP ntex body sizes: empty (0B), eager (4KB), streaming (128KB), and unread 128KB drop
  for sz in [0usize, 4 * 1024, 128 * 1024] {
    let resp = send_post(&server, "/echo-len", vec![b'x'; sz]).await;
    assert_eq!((resp.status, resp.text()), (200, sz.to_string()));
  }
  let ignored = send_post(&server, "/ignore-body", vec![b'y'; 128 * 1024]).await;
  assert_eq!((ignored.status, ignored.text().as_str()), (200, "ignored"));

  // Accept negotiation: parity across small (<=8) and large (>8) range counts
  let offered = &["text/html", "application/json", "application/xml", "text/plain"];
  assert_eq!(negotiate_media_type(Some("text/plain;q=0.5, application/json;q=0.9, */*;q=0.1"), offered), Some("application/json"));
  let many_ranges = "image/png;q=0.9, image/webp;q=0.8, audio/mpeg;q=0.7, video/mp4;q=0.6, font/woff2;q=0.5, application/pdf;q=0.4, text/csv;q=0.3, text/css;q=0.2, application/xml;q=0.85, text/plain;q=0.5, */*;q=0.1";
  assert_eq!(negotiate_media_type(Some(many_ranges), offered), Some("application/xml"));

  dispose(&ctx).await;
}

#[tokio::test]
async fn global_hooks_enforce_shared_request_deadline_and_preserve_route_overrides() {
  for kind in 0..3u8 {
    let (c, s) = in_mem(ServerConfig { request_timeout_ms: 40, ..ServerConfig::default() });
    match kind {
      0 => {
        s.pre_handler(&c, |_, _| async move { std::future::pending::<Result<Option<HttpResponseData>, ServerError>>().await }).unwrap();
      }
      1 => {
        s.wrap(&c, |_, _, _| async move { std::future::pending::<Result<Option<HttpResponseData>, ServerError>>().await }).unwrap();
      }
      _ => {
        s.on_send(&c, |_, _| async move { std::future::pending::<Result<(), ServerError>>().await }).unwrap();
      }
    }
    ok_route(&s, &c, "/ok");
    assert_eq!(s.inject(Request::get("/ok")).await.status, 408);
  }

  let (ctx4, srv4) = in_mem(ServerConfig { request_timeout_ms: 40, ..ServerConfig::default() });
  let ((entered_long, release_long), (entered_dis, release_dis)) = (gate(), gate());
  srv4
    .pre_handler(&ctx4, |req, _| async move {
      if req.path() == "/slow-pre" {
        std::future::pending::<()>().await;
      }
      Ok(None)
    })
    .unwrap();
  srv4
    .wrap(&ctx4, |_, res, next| async move {
      res.set_header("x-global-mw", "1");
      next.run().await
    })
    .unwrap();
  srv4
    .on_send(&ctx4, |_, res| async move {
      res.set_header("x-global-send", "1");
      Ok(())
    })
    .unwrap();
  pending_route(&srv4, &ctx4, "/default-stall", RouteOptions::new());
  gated_route(&srv4, &ctx4, "/override-long", RouteOptions::new().with_timeout_ms(2_000), Arc::clone(&entered_long), Arc::clone(&release_long), "long-ok");
  gated_route(&srv4, &ctx4, "/override-disabled", RouteOptions::new().with_timeout_ms(0), Arc::clone(&entered_dis), Arc::clone(&release_dis), "unlimited-ok");
  srv4
    .on_with_options(&ctx4, "GET", "/slow-pre", RouteOptions::new().with_timeout_ms(2_000), |_, res| async move {
      res.text("unreachable");
      Ok(())
    })
    .unwrap();

  let (s_long, s_dis) = (srv4.clone(), srv4.clone());
  let (h_long, h_dis) = (tokio::spawn(async move { s_long.inject(Request::get("/override-long")).await }), tokio::spawn(async move { s_dis.inject(Request::get("/override-disabled")).await }));
  timed(entered_long.notified(), "/override-long did not start").await;
  timed(entered_dis.notified(), "/override-disabled did not start").await;
  assert_eq!(srv4.inject(Request::get("/default-stall")).await.status, 408);
  assert!(!h_long.is_finished() && !h_dis.is_finished());
  release_long.notify_one();
  release_dis.notify_one();

  let (r_long, r_dis) = (h_long.await.unwrap(), h_dis.await.unwrap());
  assert_eq!((r_long.status, r_long.headers.get("x-global-mw"), r_long.headers.get("x-global-send")), (200, Some("1"), Some("1")));
  assert_eq!(r_long.into_text().await.unwrap(), "long-ok");
  assert_eq!((r_dis.status, r_dis.headers.get("x-global-send")), (200, Some("1")));
  assert_eq!(r_dis.into_text().await.unwrap(), "unlimited-ok");
  assert_eq!(srv4.inject(Request::get("/slow-pre")).await.status, 408);
}

#[tokio::test]
async fn typed_handlers_per_route_hooks_fluent_request_and_response_body_helpers() {
  let (ctx, server) = in_mem(ServerConfig::default());

  server
    .on(&ctx, "GET", "/hello/:name", |req, res| async move {
      res.text(format!("hello {}", req.param("name").unwrap_or("world")));
      Ok(())
    })
    .unwrap();
  server
    .on(&ctx, "GET", "/created", |_, res| async move {
      res.status(201).text("created-ok");
      Ok(())
    })
    .unwrap();
  server
    .on(&ctx, "DELETE", "/empty", |_, res| async move {
      res.no_content();
      Ok(())
    })
    .unwrap();

  #[cfg(feature = "json")]
  {
    let hooks = RouteHooks::new().on_send(|_, res| async move {
      res.set_header("x-route-hook", "applied");
      Ok(())
    });
    server
      .on_with_hooks(&ctx, "POST", "/echo-json", RouteOptions::new(), hooks, |req, res| async move {
        let mut payload: Value = req.json().await?;
        payload["hdr"] = serde_json::json!(req.header_first("x-custom").unwrap_or(""));
        payload["ip"] = serde_json::json!(req.remote_addr().unwrap_or(""));
        res.status(201).json(&payload)?;
        Ok(())
      })
      .unwrap();
  }

  server
    .on_with_hooks(
      &ctx,
      "GET",
      "/stream-body",
      RouteOptions::new(),
      RouteHooks::new().on_send(|_, res| async move {
        res.set_header("x-stream-hook", "yes");
        Ok(())
      }),
      |_, res| async move {
        res.stream(Box::pin(stream::iter([Ok(Bytes::from_static(b"chunk-a-")), Ok(Bytes::from_static(b"chunk-b"))])));
        Ok(())
      },
    )
    .unwrap();

  let r_hello = server.inject(Request::get("/hello/cordis")).await;
  assert_eq!((r_hello.status, r_hello.body_bytes()), (200, Some(&b"hello cordis"[..])));
  assert_eq!(r_hello.into_text().await.unwrap(), "hello cordis");

  let r_created = server.inject(Request::get("/created")).await;
  assert_eq!((r_created.status, r_created.into_text().await.unwrap().as_str()), (201, "created-ok"));

  let r_empty = server.inject(Request::delete("/empty")).await;
  assert_eq!((r_empty.status, r_empty.body.as_bytes()), (204, Some(&b""[..])));

  #[cfg(feature = "json")]
  {
    let req_json = Request::post("/echo-json").with_header("x-custom", "fluent").with_remote_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 7))).with_json(&serde_json::json!({ "ok": true })).unwrap();
    let r_json = server.inject(req_json).await;
    assert_eq!((r_json.status, r_json.headers.get("x-route-hook")), (201, Some("applied")));
    let parsed: Value = r_json.into_json().await.unwrap();
    assert_eq!(parsed, serde_json::json!({ "ok": true, "hdr": "fluent", "ip": "10.0.0.7" }));
  }

  let r_stream = server.inject(Request::get("/stream-body")).await;
  assert_eq!((r_stream.status, r_stream.headers.get("x-stream-hook"), r_stream.body_bytes()), (200, Some("yes"), None));
  assert_eq!(r_stream.bytes().await.unwrap(), Bytes::from_static(b"chunk-a-chunk-b"));
}

#[tokio::test]
async fn overflow_route_params_and_live_worker_snapshot_updates() {
  #[derive(serde::Deserialize, serde::Serialize, PartialEq, Debug)]
  struct DeepParams {
    a: String,
    b: u32,
    c: String,
    d: String,
    e: String,
    f: u32,
    rest: String,
  }

  let (ctx, srv) = start_with(|c| c.workers = Some(2)).await;

  // 6 named params (> INLINE_PARAMS=4) + named wildcard, exercising both zero-copy Slice and Owned percent-decoded paths.
  get_sync(&srv, &ctx, "/deep/:a/:b/:c/:d/:e/:f/*rest", |req, res| {
    let by_param = (req.param("a").unwrap().to_owned(), req.param_as::<u32>("b")?, req.param("e").unwrap().to_owned(), req.param_as::<u32>("f")?, req.param("rest").unwrap().to_owned());
    let parsed: DeepParams = req.params_as()?;
    let materialized = req.params();
    assert_eq!(materialized.named.get("a").map(String::as_str), Some(by_param.0.as_str()));
    assert_eq!(materialized.named.get("e").map(String::as_str), Some(by_param.2.as_str()));
    assert_eq!(materialized.named.get("rest").map(String::as_str), Some(by_param.4.as_str()));
    assert_eq!(materialized.wildcard.as_deref(), Some(by_param.4.as_str()));
    #[cfg(feature = "json")]
    res.json(&parsed)?;
    #[cfg(not(feature = "json"))]
    res.postcard(&parsed)?;
    Ok(())
  });

  let r = send_get(&srv, "/deep/alpha/42/hello%20world/delta/eps%2Filon/99/tail/one%20two").await;
  assert_eq!(r.status, 200);
  #[cfg(feature = "json")]
  let parsed: DeepParams = serde_json::from_slice(&r.body).unwrap();
  #[cfg(not(feature = "json"))]
  let parsed: DeepParams = decode_postcard_bounded(&r.body).unwrap();
  assert_eq!(parsed, DeepParams { a: "alpha".into(), b: 42, c: "hello world".into(), d: "delta".into(), e: "eps/ilon".into(), f: 99, rest: "tail/one two".into() });

  // Live multi-worker DispatchSnapshot invalidation: route + app_state + global hook added after initial requests.
  srv.set_state(1u32);
  get_sync(&srv, &ctx, "/snap", |req, res| {
    res.text(format!("v={}", req.state::<u32>().map_or(0, |x| *x)));
    Ok(())
  });
  for _ in 0..8 {
    let resp = send_get(&srv, "/snap").await;
    assert_eq!((resp.status, resp.text().as_str()), (200, "v=1"));
    assert_eq!(resp.header("x-live-hook"), None);
  }

  srv.set_state(2u32);
  let d_hook = srv
    .on_send(&ctx, |_, res| async move {
      res.set_header("x-live-hook", "active");
      Ok(())
    })
    .unwrap();
  let d_route = get_sync(&srv, &ctx, "/snap-new", |_, res| {
    res.text("new-route");
    Ok(())
  });

  let mut futs = Vec::new();
  for i in 0..16 {
    let s = srv.clone();
    futs.push(tokio::spawn(async move {
      if i % 2 == 0 {
        let resp = send_get(&s, "/snap").await;
        assert_eq!((resp.status, resp.text().as_str(), resp.header("x-live-hook").as_deref()), (200, "v=2", Some("active")));
      } else {
        let resp = send_get(&s, "/snap-new").await;
        assert_eq!((resp.status, resp.text().as_str(), resp.header("x-live-hook").as_deref()), (200, "new-route", Some("active")));
      }
    }));
  }
  for f in futs {
    f.await.unwrap();
  }

  // Disposing the route and hook removes them across all workers.
  d_route.dispose();
  d_hook.dispose();
  for _ in 0..8 {
    assert_eq!(send_get(&srv, "/snap-new").await.status, 404);
    let resp2 = send_get(&srv, "/snap").await;
    assert_eq!((resp2.status, resp2.header("x-live-hook")), (200, None));
  }

  dispose(&ctx).await;
}

#[tokio::test]
async fn ipv6_public_url_brackets_literals_and_produces_valid_urls() {
  for (host, port, tls, expected) in [
    ("::1", 8080, false, "http://[::1]:8080"),
    ("2001:db8::1", 443, false, "http://[2001:db8::1]:443"),
    ("[::1]", 9090, false, "http://[::1]:9090"),
    ("::", 3000, false, "http://127.0.0.1:3000"),
    ("0.0.0.0", 3000, false, "http://127.0.0.1:3000"),
    ("127.0.0.1", 8080, false, "http://127.0.0.1:8080"),
    ("::1", 8443, true, "https://[::1]:8443"),
  ] {
    let mut cfg = ServerConfig { host: host.into(), port, ..ServerConfig::default() };
    if tls {
      cfg.tls = Some(ServerTlsConfig::default());
    }
    let (_ctx, srv) = in_mem(cfg);
    let url = srv.public_url();
    assert_eq!(url, expected, "host={host} port={port} tls={tls}");
    assert!(url::Url::parse(&url).is_ok(), "invalid URL emitted: {url}");
  }
}

#[tokio::test]
async fn nested_route_timeout_overrides_and_bounded_error_hooks() {
  let (ctx, srv) = in_mem(ServerConfig { request_timeout_ms: 40, ..ServerConfig::default() });
  let ((in_a, rel_a), (in_bi, rel_bi), (in_bo, rel_bo), (in_c, rel_c)) = (gate(), gate(), gate(), gate());
  srv
    .wrap(&ctx, |_, res, next| async move {
      res.set_header("x-global-mw", "1");
      next.run().await
    })
    .unwrap();
  srv
    .on_send(&ctx, |req, res| async move {
      if req.path() == "/b-stall-onsend" {
        std::future::pending::<()>().await;
      }
      res.set_header("x-on-send", "1");
      Ok(())
    })
    .unwrap();
  pending_route(&srv, &ctx, "/stall", RouteOptions::new());

  srv
    .get(
      &ctx,
      "/nested-a",
      async_middleware(|_, res, next| async move {
        res.set_header("x-outer", "a");
        next.run().await
      }),
      RouteOptions::new(),
    )
    .unwrap();
  gated_route(&srv, &ctx, "/nested-a", RouteOptions::new().with_timeout_ms(2_000), Arc::clone(&in_a), Arc::clone(&rel_a), "a-ok");

  let (ebo, rbo) = (Arc::clone(&in_bo), Arc::clone(&rel_bo));
  srv
    .get(
      &ctx,
      "/nested-b",
      async_middleware(move |_, res, next| {
        let (e, n) = (Arc::clone(&ebo), Arc::clone(&rbo));
        async move {
          let out = next.run().await?;
          e.notify_one();
          timed(n.notified(), "release /nested-b outer").await;
          res.set_header("x-outer-after", "1");
          Ok(out)
        }
      }),
      RouteOptions::new().with_timeout_ms(2_000),
    )
    .unwrap();
  gated_route(&srv, &ctx, "/nested-b", RouteOptions::new().with_timeout_ms(2_000), Arc::clone(&in_bi), Arc::clone(&rel_bi), "b-ok");

  srv.get(&ctx, "/nested-c", async_middleware(|_, _, next| async move { next.run().await }), RouteOptions::new().with_timeout_ms(2_000)).unwrap();
  gated_route(&srv, &ctx, "/nested-c", RouteOptions::new(), Arc::clone(&in_c), Arc::clone(&rel_c), "c-ok");

  let (sa, sb, sc) = (srv.clone(), srv.clone(), srv.clone());
  let (ha, hb, hc) = (
    tokio::spawn(async move { sa.inject(Request::get("/nested-a")).await }),
    tokio::spawn(async move { sb.inject(Request::get("/nested-b")).await }),
    tokio::spawn(async move { sc.inject(Request::get("/nested-c")).await }),
  );
  for n in [&in_a, &in_bi, &in_c] {
    timed(n.notified(), "nested route start").await;
  }
  assert_eq!(srv.inject(Request::get("/stall")).await.status, 408);
  for r in [&rel_a, &rel_bi, &rel_c] {
    r.notify_one();
  }
  timed(in_bo.notified(), "/nested-b outer resume").await;
  assert_eq!(srv.inject(Request::get("/stall")).await.status, 408);
  rel_bo.notify_one();

  let (ra, rb, rc) = (ha.await.unwrap(), hb.await.unwrap(), hc.await.unwrap());
  assert_eq!((ra.status, ra.headers.get("x-outer"), ra.headers.get("x-on-send")), (200, Some("a"), Some("1")));
  assert_eq!(ra.into_text().await.unwrap(), "a-ok");
  assert_eq!((rb.status, rb.headers.get("x-outer-after"), rb.headers.get("x-on-send")), (200, Some("1"), Some("1")));
  assert_eq!(rb.into_text().await.unwrap(), "b-ok");
  assert_eq!((rc.status, rc.headers.get("x-on-send")), (200, Some("1")));
  assert_eq!(rc.into_text().await.unwrap(), "c-ok");

  let (ectx, esrv) = in_mem(ServerConfig { request_timeout_ms: 40, ..ServerConfig::default() });
  esrv.on_error(&ectx, |_, _, _| async move { std::future::pending::<Result<(), ServerError>>().await }).unwrap();
  esrv.on_send(&ectx, |_, _| async move { std::future::pending::<Result<(), ServerError>>().await }).unwrap();
  esrv.get_async(&ectx, "/fail", |_, _| async move { Err(ServerError::bad_request("boom")) }).unwrap();
  let err_res = timed(esrv.inject(Request::get("/fail")), "hanging error hooks bounded").await;
  assert_eq!(err_res.status, 400);
  let (_, msg, _) = crate::common::decode_error_fields(ErrorFormat::Legacy, &err_res.bytes().await.unwrap());
  assert!(msg.contains("boom"));
}

#[cfg(feature = "rate-limit")]
#[tokio::test]
async fn rate_limit_ignores_spoofed_xff_and_drains_expired_before_live_eviction() {
  // 1. Default TrustProxyConfig::None ignores spoofed X-Forwarded-For headers.
  let (ctx, srv) = in_mem(ServerConfig::default());
  rate_limit::register(&ctx, RateLimitConfig { max: 2, window_ms: 60_000, trust_proxy: TrustProxyConfig::None, ..RateLimitConfig::default() }).unwrap();
  ok_route(&srv, &ctx, "/rl");
  let peer = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42));
  for (spoof, expected_status) in [("1.1.1.1", 200), ("2.2.2.2", 200), ("3.3.3.3", 429)] {
    let req = Request::get("/rl").with_remote_ip(peer).with_header("x-forwarded-for", spoof);
    assert_eq!(srv.inject(req).await.status, expected_status, "spoof={spoof}");
  }

  // 2. Expired entries in the SAME shard (cap=2 per shard) are drained before evicting live throttled keys.
  let store = RateLimitStore::new(&RateLimitConfig { max: 1, window_ms: 100, max_keys: 32, ..RateLimitConfig::default() });
  let (keys, t0) = find_same_shard_keys(&store, "seed-drain", 3, 1, Duration::from_millis(100), Instant::now());
  let (exp_k, live_k, fresh_k) = (&keys[0], &keys[1], &keys[2]);
  assert!(store.check_at(exp_k, t0).allowed);
  let t1 = t0 + Duration::from_millis(50);
  assert!(store.check_at(live_k, t1).allowed);
  assert!(!store.check_at(live_k, t1).allowed);
  // Advance past exp_k's window (t0 + 110ms) while live_k (expires at t0 + 150ms) is still live in the same shard.
  let t2 = t0 + Duration::from_millis(110);
  assert!(store.check_at(fresh_k, t2).allowed);
  assert!(!store.check_at(live_k, t2).allowed, "expired entries must be reclaimed before evicting live throttled key");
  assert!(store.check_at(live_k, t0 + Duration::from_millis(150)).allowed);
  // Repeated expiries on the same key must keep working cleanly.
  for step in 1..=200u64 {
    let ts = t0 + Duration::from_millis(step * 200);
    assert!(store.check_at("repeat-key", ts).allowed);
    assert!(!store.check_at("repeat-key", ts).allowed);
  }
}

#[tokio::test]
async fn truncated_content_length_response_stream_aborts_instead_of_stalling() {
  let (ctx, srv) = start_no_comp().await;
  srv
    .get_async(&ctx, "/short-stream", |_, res| async move {
      res.set_header("content-length", "100").stream(Box::pin(stream::once(std::future::ready(Ok(Bytes::from_static(b"short"))))));
      Ok(())
    })
    .unwrap();

  let mut tcp = connect_loopback(srv.port()).await;
  tcp.write_all(format!("GET /short-stream HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: keep-alive\r\n\r\n", srv.port()).as_bytes()).await.unwrap();
  let mut raw = Vec::new();
  match tokio::time::timeout(Duration::from_secs(2), tcp.read_to_end(&mut raw)).await.expect("truncated Content-Length stream must close connection instead of stalling") {
    Ok(_) => {}
    Err(e) if matches!(e.kind(), std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted | std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::BrokenPipe) => {}
    Err(e) => panic!("unexpected io error on truncated Content-Length stream: {e}"),
  }
  assert!(raw.ends_with(b"short"));
  dispose(&ctx).await;
}

#[tokio::test]
async fn typed_into_response_wrappers_axum_style_ergonomics() {
  #[cfg(feature = "json")]
  #[derive(serde::Serialize, serde::Deserialize, Debug, PartialEq)]
  struct Item {
    id: u32,
    name: String,
  }

  let (ctx, srv) = in_mem(ServerConfig::default());
  srv.handle(&ctx, "GET", "/text", |_: Request| async { Text("hello-text") }).unwrap();
  srv.handle(&ctx, "GET", "/html", |_: Request| async { Html("<h1>hi</h1>") }).unwrap();
  #[cfg(feature = "json")]
  srv
    .handle(&ctx, "GET", "/json/:id", |req: Request| async move {
      let id: u32 = req.param_as("id")?;
      Ok::<_, ServerError>((StatusCode::CREATED, Json(Item { id, name: "widget".into() })))
    })
    .unwrap();
  typed_get(&srv, &ctx, "/nocontent", |_| async { StatusCode::NO_CONTENT });
  srv.group(&ctx, "/api").handle("GET", "/hdr", |_: Request| async { (hdrs(&[("x-custom", "yes")]), (202u16, Text("accepted"))) }).unwrap();
  #[cfg(feature = "json")]
  srv
    .on(&ctx, "GET", "/res-send", |_, res| async move {
      res.send((StatusCode::OK, Json(Item { id: 9, name: "direct".into() })))?;
      Ok(())
    })
    .unwrap();

  for (path, status, exp_hdr, exp_body) in [
    ("/text", 200u16, Some(("content-type", "text/plain; charset=utf-8")), "hello-text"),
    ("/html", 200, Some(("content-type", "text/html; charset=utf-8")), "<h1>hi</h1>"),
    ("/nocontent", 204, None, ""),
    ("/api/hdr", 202, Some(("x-custom", "yes")), "accepted"),
  ] {
    let r = srv.inject(Request::get(path)).await;
    assert_eq!(r.status, status, "path={path}");
    if let Some((k, v)) = exp_hdr {
      assert_eq!(r.headers.get(k), Some(v), "path={path}");
    }
    assert_eq!(r.into_text().await.unwrap(), exp_body, "path={path}");
  }

  #[cfg(feature = "json")]
  {
    let r3 = srv.inject(Request::get("/json/7")).await;
    assert_eq!((r3.status, r3.headers.get("content-type")), (201, Some("application/json")));
    assert_eq!(r3.into_json::<Item>().await.unwrap(), Item { id: 7, name: "widget".into() });
    assert_eq!(srv.inject(Request::get("/json/not-a-num")).await.status, 400);

    let r6 = srv.inject(Request::get("/res-send")).await;
    assert_eq!((r6.status, r6.into_json::<Item>().await.unwrap()), (200, Item { id: 9, name: "direct".into() }));
  }

  let direct = (StatusCode::ACCEPTED, Text("standalone")).to_response_data().unwrap();
  assert_eq!((direct.status, direct.into_text().await.unwrap().as_str()), (202, "standalone"));
}

#[tokio::test]
async fn typed_postcard_and_redirect_into_response_wrappers_and_validation() {
  #[derive(serde::Serialize, serde::Deserialize, Debug, PartialEq)]
  struct WireItem {
    id: u32,
    label: String,
  }

  let (ctx, srv) = start_no_comp().await;
  srv.handle(&ctx, "GET", "/postcard", |_: Request| async { Postcard(WireItem { id: 42, label: "wire".into() }) }).unwrap();
  srv.handle(&ctx, "GET", "/postcard-created", |_: Request| async { (StatusCode::CREATED, Postcard(WireItem { id: 7, label: "created".into() })) }).unwrap();
  typed_get(&srv, &ctx, "/postcard-err", |_| async { Postcard(FailingSerialize("postcard serialize boom")) });
  srv.handle(&ctx, "GET", "/redir-to", |_: Request| async { Redirect::to("/dest") }).unwrap();
  srv.handle(&ctx, "GET", "/redir-temp", |_: Request| async { Redirect::temporary("/temp") }).unwrap();
  srv.handle(&ctx, "GET", "/redir-perm", |_: Request| async { Redirect::permanent("/perm") }).unwrap();
  srv.handle(&ctx, "GET", "/redir-found", |_: Request| async { Redirect::with_status(302, "/found") }).unwrap();
  srv.handle(&ctx, "GET", "/redir-hdr", |_: Request| async { (hdrs(&[("x-redir", "1")]), Redirect::to("/with-hdr")) }).unwrap();
  srv.handle(&ctx, "GET", "/redir-bad-status", |_: Request| async { Redirect::with_status(200, "/nope") }).unwrap();
  srv.handle(&ctx, "GET", "/redir-bad-loc", |_: Request| async { Redirect::to("/bad\r\nX-Evil: 1") }).unwrap();

  for (path, status, expected) in [("/postcard", 200u16, WireItem { id: 42, label: "wire".into() }), ("/postcard-created", 201, WireItem { id: 7, label: "created".into() })] {
    let pc = send_get(&srv, path).await;
    assert_eq!((pc.status(), pc.header("content-type").as_deref()), (status, Some(POSTCARD_CONTENT_TYPE)));
    assert_eq!(cordis_integrity::codec::decode_postcard::<WireItem>(pc.body()).unwrap(), expected);
  }

  assert_eq!(send_get(&srv, "/postcard-err").await.status(), 500);
  assert_internal_err(Postcard(FailingSerialize("postcard serialize boom")).to_response_data(), "postcard error:");

  for (path, status, loc) in [("/redir-to", 303, "/dest"), ("/redir-temp", 307, "/temp"), ("/redir-perm", 308, "/perm"), ("/redir-found", 302, "/found")] {
    let r = send_get(&srv, path).await;
    assert_eq!((r.status(), r.header("location").as_deref(), r.body().is_empty()), (status, Some(loc), true), "{path}");
  }

  let rh = send_get(&srv, "/redir-hdr").await;
  assert_eq!((rh.status(), rh.header("location").as_deref(), rh.header("x-redir").as_deref(), rh.body().is_empty()), (303, Some("/with-hdr"), Some("1"), true));

  assert_eq!(send_get(&srv, "/redir-bad-status").await.status(), 500);
  assert_eq!(send_get(&srv, "/redir-bad-loc").await.status(), 500);

  for (bad, needle) in [
    (Redirect::with_status(200, "/ok"), "redirect status"),
    (Redirect::with_status(299, "/low"), "redirect status"),
    (Redirect::with_status(400, "/high"), "redirect status"),
    (Redirect::to(""), "redirect location"),
    (Redirect::to("/bad\nloc"), "redirect location"),
    (Redirect::to("/bad\0loc"), "redirect location"),
    (Redirect::to("/bad\x7floc"), "redirect location"),
  ] {
    assert_internal_err(bad.to_response_data(), needle);
  }

  dispose(&ctx).await;
}

#[tokio::test]
async fn typed_handler_unit_and_unit_tuples_finalize_empty_without_404_fallback() {
  let (ctx, srv) = in_mem(ServerConfig::default());
  typed_get(&srv, &ctx, "/unit", |_| async {});
  typed_get(&srv, &ctx, "/status-u16-unit", |_| async { (204u16, ()) });
  typed_get(&srv, &ctx, "/status-code-unit", |_| async { (StatusCode::ACCEPTED, ()) });
  typed_get(&srv, &ctx, "/headers-unit", |_| async { (hdrs(&[("x-unit", "kept"), ("x-trace", "abc")]), ()) });
  typed_get(&srv, &ctx, "/headers-status-unit", |_| async { (hdrs(&[("x-combo", "yes")]), (204u16, ())) });
  typed_get(&srv, &ctx, "/result-ok-unit", |_| async { Ok::<(), ServerError>(()) });
  typed_get(&srv, &ctx, "/result-err-unit", |_| async { Err::<(), ServerError>(HttpError::new(409, Some("conflict")).into()) });

  for (path, status, exp_hdrs) in [
    ("/unit", 200u16, &[][..]),
    ("/status-u16-unit", 204, &[]),
    ("/status-code-unit", 202, &[]),
    ("/headers-unit", 200, &[("x-unit", Some("kept")), ("x-trace", Some("abc"))]),
    ("/headers-status-unit", 204, &[("x-combo", Some("yes"))]),
    ("/result-ok-unit", 200, &[]),
  ] {
    let r = srv.inject(Request::get(path)).await;
    assert_eq!(r.status, status, "path={path}");
    assert_hdrs(&r.headers, exp_hdrs);
    assert!(r.bytes().await.unwrap().is_empty(), "path={path}");
  }
  assert_eq!(srv.inject(Request::get("/result-err-unit")).await.status, 409);

  // Direct Response::send(()) preserves status, custom status_text, and headers when unfinalized,
  // and does not overwrite an already-finalized body.
  let res = Response::new();
  res.status(202).set_status_text("Custom Accepted").set_header("x-keep", "1");
  res.send(()).unwrap();
  assert!(res.is_finalized());
  let data = res.finalize();
  assert_eq!((data.status, data.status_text.as_deref(), data.headers.get("x-keep")), (202, Some("Custom Accepted"), Some("1")));
  assert!(data.bytes().await.unwrap().is_empty());

  let already = Response::new();
  already.status(201).text("preserved");
  ().into_response(&already).unwrap();
  let already_data = already.finalize();
  assert_eq!((already_data.status, already_data.into_text().await.unwrap().as_str()), (201, "preserved"));
}

#[tokio::test]
async fn status_tuple_into_response_overrides_inner_status_and_propagates_errors() {
  let (ctx, srv) = in_mem(ServerConfig::default());
  typed_get(&srv, &ctx, "/u16-over-data", |_| async {
    let mut inner = HttpResponseData::text(200, "ok").with_header("x-inner", "1");
    inner.status_text = Some("Stale OK".into());
    (201u16, inner)
  });
  typed_get(&srv, &ctx, "/sc-over-data", |_| async { (StatusCode::ACCEPTED, HttpResponseData::new(200, "ok").with_header("x-inner", "2")) });
  typed_get(&srv, &ctx, "/nested-u16", |_| async { (201u16, (202u16, HttpResponseData::text(200, "nested"))) });
  typed_get(&srv, &ctx, "/nested-sc", |_| async { (StatusCode::CREATED, (202u16, "nested-text")) });
  typed_get(&srv, &ctx, "/u16-inner-err", |_| async { (201u16, Err::<HttpResponseData, ServerError>(HttpError::new(422, Some("unprocessable")).into())) });

  for (path, status, exp_st, exp_hdrs, exp_body) in [
    ("/u16-over-data", 201u16, None, &[("x-inner", Some("1")), ("content-type", Some("text/plain; charset=utf-8"))][..], Some("ok")),
    ("/sc-over-data", 202, None, &[("x-inner", Some("2"))], Some("ok")),
    ("/nested-u16", 201, None, &[], Some("nested")),
    ("/nested-sc", 201, None, &[], Some("nested-text")),
    ("/u16-inner-err", 422, None, &[], None),
  ] {
    let r = srv.inject(Request::get(path)).await;
    assert_eq!((r.status, r.status_text.as_deref()), (status, exp_st), "path={path}");
    assert_hdrs(&r.headers, exp_hdrs);
    if let Some(body) = exp_body {
      assert_eq!(r.into_text().await.unwrap(), body, "path={path}");
    }
  }

  // When inner IntoResponse fails, outer status tuple must short-circuit without mutating Response status.
  for is_u16 in [true, false] {
    let res = Response::new();
    res.status(418);
    let err = if is_u16 {
      #[cfg(feature = "json")]
      {
        (201u16, Json(FailingSerialize("forced serialization failure"))).into_response(&res)
      }
      #[cfg(not(feature = "json"))]
      {
        (201u16, Postcard(FailingSerialize("forced serialization failure"))).into_response(&res)
      }
    } else {
      #[cfg(feature = "json")]
      {
        (StatusCode::ACCEPTED, Json(FailingSerialize("forced serialization failure"))).into_response(&res)
      }
      #[cfg(not(feature = "json"))]
      {
        (StatusCode::ACCEPTED, Postcard(FailingSerialize("forced serialization failure"))).into_response(&res)
      }
    };
    #[cfg(feature = "json")]
    assert_internal_err(err, "forced serialization failure");
    #[cfg(not(feature = "json"))]
    assert_internal_err(err, "postcard error:");
    assert_eq!((res.status_code(), res.is_finalized()), (418, false));
  }
}

#[tokio::test]
async fn composable_response_parts_tuples_append_headers_and_fallible_parts() {
  struct TaggedPart {
    key: &'static str,
    val: &'static str,
    fail: Option<ServerError>,
  }

  impl IntoResponseParts for TaggedPart {
    type Error = ServerError;

    fn into_response_parts<'a>(self, mut res: ResponseParts<'a>) -> Result<ResponseParts<'a>, Self::Error> {
      if let Some(err) = self.fail {
        return Err(err);
      }
      if !res.headers().contains("x-seen-before") {
        res.headers_mut().set_sanitized("x-seen-before", "yes");
      }
      res.headers_mut().append_sanitized(self.key, self.val);
      Ok(res)
    }
  }

  let (ctx, srv) = in_mem(ServerConfig::default());

  // 3-element and 4-element tuples with u16, StatusCode, [(K, V); N], Headers, AppendHeaders, Option<P>, ()
  typed_get(&srv, &ctx, "/tuple-3-u16", |_| async { (201u16, [("x-one", "1"), ("x-two", "2")], "created") });
  typed_get(&srv, &ctx, "/tuple-3-sc", |_| async { (StatusCode::ACCEPTED, AppendHeaders([("vary", "Accept-Encoding"), ("vary", "Origin")]), "accepted") });
  typed_get(&srv, &ctx, "/tuple-4-sc", |_| async {
    let mut extra = Headers::new();
    extra.append("link", "</a.css>; rel=preload");
    extra.append("link", "</b.js>; rel=preload");
    (StatusCode::CREATED, [("vary", "Accept-Encoding"), ("x-over", "first")], AppendHeaders(extra), AppendHeaders(vec![("vary", "Origin"), ("vary", "Accept-Language")]), "four-parts")
  });
  typed_get(&srv, &ctx, "/tuple-4-no-status", |_| async {
    let slice: &[(&str, &str)] = &[("vary", "Origin"), ("link", "</c.js>; rel=preload")];
    (
      [("x-mode", "initial"), ("set-cookie", "a=1")],
      hdrs(&[("x-mode", "overridden"), ("set-cookie", "b=2")]),
      AppendHeaders(slice),
      (),
      HttpResponseData::text(200, "composed").with_header("vary", "Accept-Encoding"),
    )
  });
  typed_get(&srv, &ctx, "/option-parts", |req: Request| async move {
    let opt = req.query_param("flag").map(|v| [("x-flag", v.to_owned())]);
    (200u16, opt, Option::<AppendHeaders<[(&str, &str); 1]>>::None, "opt-ok")
  });
  typed_get(&srv, &ctx, "/crlf-sanitize", |_| async { (200u16, [("x-clean", "ok\r\nEvil: 1"), ("bad name", "ignored")], AppendHeaders([("vary", "Accept\r\nX-Injected: 1")]), "safe") });
  typed_get(&srv, &ctx, "/standalone-headers", |_| async { hdrs(&[("x-standalone", "hdr")]) });
  typed_get(&srv, &ctx, "/standalone-array", |_| async { [("x-standalone", "arr")] });
  typed_get(&srv, &ctx, "/standalone-append", |_| async { (StatusCode::NO_CONTENT, AppendHeaders([("vary", "Origin"), ("vary", "Accept")])) });
  typed_get(&srv, &ctx, "/custom-part-ok", |_| async { (StatusCode::CREATED, TaggedPart { key: "x-custom", val: "ok", fail: None }, "tagged") });
  typed_get(&srv, &ctx, "/custom-part-err", |_| async { (StatusCode::CREATED, TaggedPart { key: "x-custom", val: "nope", fail: Some(HttpError::new(403, Some("part forbidden")).into()) }, "never") });

  let r1 = srv.inject(Request::get("/tuple-3-u16")).await;
  assert_eq!(r1.status, 201);
  assert_hdrs(&r1.headers, &[("x-one", Some("1")), ("x-two", Some("2")), ("content-type", Some("text/plain; charset=utf-8"))]);
  assert_eq!(r1.into_text().await.unwrap(), "created");

  let r2 = srv.inject(Request::get("/tuple-3-sc")).await;
  assert_eq!(r2.status, 202);
  assert_eq!(r2.headers.get_all("vary"), vec!["Accept-Encoding", "Origin"]);
  assert_eq!(r2.into_text().await.unwrap(), "accepted");

  let r3 = srv.inject(Request::get("/tuple-4-sc")).await;
  assert_eq!(r3.status, 201);
  assert_eq!(r3.headers.get("x-over"), Some("first"));
  assert_eq!(r3.headers.get_all("vary"), vec!["Accept-Encoding", "Origin", "Accept-Language"]);
  assert_eq!(r3.headers.get_all("link"), vec!["</a.css>; rel=preload", "</b.js>; rel=preload"]);
  assert_eq!(r3.into_text().await.unwrap(), "four-parts");

  let r4 = srv.inject(Request::get("/tuple-4-no-status")).await;
  assert_eq!(r4.status, 200);
  assert_eq!(r4.headers.get("x-mode"), Some("overridden"));
  assert_eq!(r4.headers.get_all("set-cookie"), vec!["a=1", "b=2"]);
  assert_eq!(r4.headers.get_all("vary"), vec!["Accept-Encoding", "Origin"]);
  assert_eq!(r4.headers.get_all("link"), vec!["</c.js>; rel=preload"]);
  assert_eq!(r4.into_text().await.unwrap(), "composed");

  let r_opt_some = srv.inject(Request::get("/option-parts?flag=on")).await;
  assert_eq!((r_opt_some.status, r_opt_some.headers.get("x-flag")), (200, Some("on")));
  let r_opt_none = srv.inject(Request::get("/option-parts")).await;
  assert_eq!((r_opt_none.status, r_opt_none.headers.get("x-flag")), (200, None));

  let r_san = srv.inject(Request::get("/crlf-sanitize")).await;
  assert_eq!(r_san.headers.get("x-clean"), Some("okEvil: 1"));
  assert_eq!(r_san.headers.get("bad name"), None);
  assert_eq!(r_san.headers.get("vary"), Some("AcceptX-Injected: 1"));
  assert_eq!(r_san.headers.get("x-injected"), None);

  let r_sh = srv.inject(Request::get("/standalone-headers")).await;
  assert_eq!((r_sh.status, r_sh.headers.get("x-standalone")), (200, Some("hdr")));
  assert!(r_sh.bytes().await.unwrap().is_empty());
  let r_sa = srv.inject(Request::get("/standalone-array")).await;
  assert_eq!((r_sa.status, r_sa.headers.get("x-standalone")), (200, Some("arr")));
  assert!(r_sa.bytes().await.unwrap().is_empty());
  let r_sap = srv.inject(Request::get("/standalone-append")).await;
  assert_eq!((r_sap.status, r_sap.headers.get_all("vary")), (204, vec!["Origin", "Accept"]));
  assert!(r_sap.bytes().await.unwrap().is_empty());

  let r_custom_ok = srv.inject(Request::get("/custom-part-ok")).await;
  assert_eq!((r_custom_ok.status, r_custom_ok.headers.get("x-seen-before"), r_custom_ok.headers.get("x-custom")), (201, Some("yes"), Some("ok")));
  assert_eq!(r_custom_ok.into_text().await.unwrap(), "tagged");

  let r_custom_err = srv.inject(Request::get("/custom-part-err")).await;
  assert_eq!(r_custom_err.status, 403);

  // Body error short-circuiting: parts and status must not be applied when body fails.
  let res_body_err = Response::new();
  res_body_err.status(418);
  let err = (201u16, [("x-should-not-set", "1")], AppendHeaders([("vary", "Origin")]), Postcard(FailingSerialize("boom"))).into_response(&res_body_err);
  assert_internal_err(err, "postcard error:");
  assert_eq!((res_body_err.status_code(), res_body_err.is_finalized(), res_body_err.has_header("x-should-not-set"), res_body_err.has_header("vary")), (418, false, false, false));

  // Fallible part error short-circuiting: subsequent parts and status must not be applied.
  let res_part_err = Response::new();
  res_part_err.status(418);
  let err = (StatusCode::CREATED, TaggedPart { key: "x-first", val: "1", fail: Some(ServerError::internal("part boom")) }, [("x-second", "2")], "body-ok").into_response(&res_part_err);
  assert_internal_err(err, "part boom");
  assert_eq!((res_part_err.status_code(), res_part_err.has_header("x-second")), (418, false));
}

#[cfg(feature = "json")]
#[tokio::test]
async fn outer_headers_tuple_overrides_inner_response_headers_and_short_circuits_on_error() {
  let (ctx, srv) = in_mem(ServerConfig::default());
  typed_get(&srv, &ctx, "/json", |_| async {
    let mut h = Headers::new();
    h.set("content-type", "application/problem+json");
    h.append("vary", "Accept-Encoding");
    h.append("vary", "Origin");
    h.append("set-cookie", "outer=1; Path=/");
    (h, Json(json!({ "ok": true })))
  });
  typed_get(&srv, &ctx, "/postcard", |_| async { (Headers::new().with("content-type", "application/vnd.cordis.custom+postcard"), Postcard(42u32)) });
  typed_get(&srv, &ctx, "/redirect", |_| async { (Headers::new().with("location", "/outer-target").with("x-redir", "1"), Redirect::to("/inner-target")) });
  typed_get(&srv, &ctx, "/sse", |_| async {
    let h = Headers::new().with("cache-control", "no-store, max-age=0").with("content-type", "text/event-stream; charset=utf-8");
    (h, Sse::new(stream::iter([Ok::<_, ServerError>(SseEvent::new().data("hello"))])))
  });
  typed_get(&srv, &ctx, "/nested", |_| async {
    let mut outer = Headers::new();
    outer.set("content-type", "application/vnd.outer+json");
    outer.set("x-layer", "outer");
    outer.append("set-cookie", "c=outer");
    let mut inner = Headers::new();
    inner.set("content-type", "application/vnd.inner+json");
    inner.set("x-layer", "inner");
    inner.set("x-inner-only", "kept");
    inner.append("set-cookie", "c=inner");
    (201u16, (outer, (inner, Json(json!({ "nested": 1 })))))
  });

  for (path, status, exp_all, exp_body) in [
    ("/json", 200u16, &[("content-type", &["application/problem+json"][..]), ("vary", &["Accept-Encoding", "Origin"]), ("set-cookie", &["outer=1; Path=/"])][..], Some(r#"{"ok":true}"#)),
    ("/postcard", 200, &[("content-type", &["application/vnd.cordis.custom+postcard"][..])], None),
    ("/redirect", 303, &[("location", &["/outer-target"][..]), ("x-redir", &["1"])], None),
    ("/sse", 200, &[("cache-control", &["no-store, max-age=0"][..]), ("content-type", &["text/event-stream; charset=utf-8"])], Some("data: hello\n\n")),
    ("/nested", 201, &[("content-type", &["application/vnd.outer+json"][..]), ("x-layer", &["outer"]), ("x-inner-only", &["kept"]), ("set-cookie", &["c=inner", "c=outer"])], None),
  ] {
    let r = srv.inject(Request::get(path)).await;
    assert_eq!(r.status, status, "path={path}");
    for &(k, vals) in exp_all {
      assert_eq!(r.headers.get_all(k), vals, "path={path} header={k}");
    }
    if let Some(body) = exp_body {
      assert_eq!(r.into_text().await.unwrap(), body, "path={path}");
    }
  }

  // Inner error must short-circuit without mutating pre-existing Response headers.
  let outer_err = Headers::new().with("x-existing", "clobbered").with("x-leaked", "bad");
  for is_json in [true, false] {
    let res = Response::new();
    res.set_header("x-existing", "untouched");
    let err = if is_json {
      (outer_err.clone(), Json(FailingSerialize("forced serialization failure"))).into_response(&res)
    } else {
      (outer_err.clone(), Redirect::with_status(200, "/invalid")).into_response(&res)
    };
    assert_internal_err(err, if is_json { "forced serialization failure" } else { "redirect status" });
    assert_eq!(res.header("x-existing").as_deref(), Some("untouched"));
    assert!(!res.has_header("x-leaked") && !res.is_finalized());
  }
}

#[tokio::test]
async fn inject_max_header_bytes_431_sets_connection_close_and_skips_pipeline() {
  let (ctx, srv) = in_mem(ServerConfig { max_header_bytes: 64, ..no_comp_cfg() });
  let (req_hooks, handler_hits) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
  let (rh, hh) = (Arc::clone(&req_hooks), Arc::clone(&handler_hits));
  on_cascade::<ServerRequestEvent, _, _>(&ctx, move |_, next| {
    let rh = Arc::clone(&rh);
    async move {
      rh.fetch_add(1, Ordering::SeqCst);
      next().await
    }
  });
  get_sync(&srv, &ctx, "/ok", move |_, res| {
    hh.fetch_add(1, Ordering::SeqCst);
    res.text("ok");
    Ok(())
  });

  // Exact boundary: "x-pad" (5) + 55 + 4 = 64 bytes -> 200
  let ok = srv.inject(Request::get("/ok").with_header("x-pad", "a".repeat(55))).await;
  assert_eq!((ok.status, ok.force_close, ok.headers.get("connection")), (200, false, None));
  assert_eq!(ok.into_text().await.unwrap(), "ok");
  assert_eq!((req_hooks.load(Ordering::SeqCst), handler_hits.load(Ordering::SeqCst)), (1, 1));

  // +1 byte (65 bytes) -> 431 early reject with Connection: close, force_close=true, pipeline skipped
  let over = srv.inject(Request::get("/ok").with_header("x-pad", "a".repeat(56))).await;
  assert_eq!((over.status, over.force_close, over.headers.get("connection")), (431, true, Some("close")));
  assert_eq!(over.into_text().await.unwrap(), "Request Header Fields Too Large");
  assert_eq!((req_hooks.load(Ordering::SeqCst), handler_hits.load(Ordering::SeqCst)), (1, 1));

  // Multiple headers combined > 64 bytes -> 431
  let multi = srv.inject(Request::get("/ok").with_header("x-a", "a".repeat(28)).with_header("x-b", "b".repeat(28))).await;
  assert_eq!((multi.status, multi.force_close, multi.headers.get("connection")), (431, true, Some("close")));
  assert_eq!((req_hooks.load(Ordering::SeqCst), handler_hits.load(Ordering::SeqCst)), (1, 1));

  // max_header_bytes == 0 disables the limit for inject() as well
  let (ctx0, srv0) = in_mem(ServerConfig { max_header_bytes: 0, ..no_comp_cfg() });
  ok_route(&srv0, &ctx0, "/ok");
  let big = srv0.inject(Request::get("/ok").with_header("x-big", "z".repeat(20_000))).await;
  assert_eq!((big.status, big.force_close), (200, false));

  // Live TCP keep-alive request exceeding max_header_bytes returns 431 with Connection: close and closes socket
  let (ctx_tcp, srv_tcp) = start_with(|c| c.max_header_bytes = 128).await;
  ok_route(&srv_tcp, &ctx_tcp, "/ok");
  let wire = format!("GET /ok HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: keep-alive\r\nX-Big: {}\r\n\r\n", srv_tcp.port(), "a".repeat(128));
  let mut stream = open_raw(&srv_tcp, wire.as_bytes()).await;
  let mut raw = Vec::new();
  tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut raw)).await.expect("431 must close keep-alive socket").unwrap();
  let text = String::from_utf8_lossy(&raw);
  assert!(text.starts_with("HTTP/1.1 431") && text.to_ascii_lowercase().contains("connection: close") && text.ends_with("Request Header Fields Too Large"));
  dispose(&ctx_tcp).await;
}

#[tokio::test]
async fn force_close_response_and_server_shutdown_close_keep_alive_connections() {
  let (ctx, srv) = start_with(|c| {
    c.compression = CompressionConfig::disabled();
    c.keep_alive_ms = 60_000;
    c.force_close_connections = ForceCloseConnections::Force;
  })
  .await;
  srv.handle(&ctx, "GET", "/stay", |_: Request| async { HttpResponseData::text(200, "stay") }).unwrap();
  srv
    .handle(&ctx, "GET", "/force-close", |_: Request| async {
      let mut r = HttpResponseData::text(200, "bye");
      r.force_close = true;
      r
    })
    .unwrap();

  // 1. inject() preserves force_close=true on returned HttpResponseData
  let inj = srv.inject(Request::get("/force-close")).await;
  assert_eq!((inj.status, inj.force_close), (200, true));
  assert_eq!(inj.into_text().await.unwrap(), "bye");

  // 2. Normal response keeps HTTP/1.1 keep-alive connection reusable across requests
  let mut ka = connect_loopback(srv.port()).await;
  let stay_req = format!("GET /stay HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: keep-alive\r\n\r\n", srv.port());
  for _ in 0..2 {
    ka.write_all(stay_req.as_bytes()).await.unwrap();
    let (st, body) = read_keep_alive_response(&mut ka).await;
    assert_eq!((st, body.as_slice()), (200, b"stay".as_slice()));
  }

  // 3. force_close=true closes the keep-alive TCP connection immediately after response (EOF reached without hang)
  let fc_req = format!("GET /force-close HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: keep-alive\r\n\r\n", srv.port());
  let mut fc_stream = open_raw(&srv, fc_req.as_bytes()).await;
  let mut raw = Vec::new();
  tokio::time::timeout(Duration::from_secs(3), fc_stream.read_to_end(&mut raw)).await.expect("force_close=true must close keep-alive socket").unwrap();
  let fc_text = String::from_utf8_lossy(&raw);
  assert!(fc_text.starts_with("HTTP/1.1 200") && fc_text.ends_with("bye"));

  // 4. ForceCloseConnections::Force closes idle keep-alive connections promptly on server.close()
  tokio::time::timeout(Duration::from_secs(3), srv.close()).await.expect("force_close server shutdown must not hang");
  let mut eof_buf = [0u8; 16];
  let n = tokio::time::timeout(Duration::from_secs(3), ka.read(&mut eof_buf)).await.expect("idle keep-alive must observe EOF on force close").unwrap();
  assert_eq!(n, 0);
  dispose(&ctx).await;
}

#[cfg(feature = "rate-limit")]
#[tokio::test]
async fn rate_limit_window_ms_zero_clamps_to_1ms_and_enforces_quota() {
  let store = RateLimitStore::new(&RateLimitConfig { max: 2, window_ms: 0, max_keys: 32, ..RateLimitConfig::default() });
  let t0 = Instant::now();
  assert_eq!(store.check_at("k", t0), RateLimitResult { allowed: true, limit: 2, remaining: 1, reset_secs: 1 });
  assert_eq!(store.check_at("k", t0), RateLimitResult { allowed: true, limit: 2, remaining: 0, reset_secs: 1 });
  assert_eq!(store.check_at("k", t0), RateLimitResult { allowed: false, limit: 2, remaining: 0, reset_secs: 1 });
  // Still within clamped 1ms window at +999us
  assert_eq!(store.check_at("k", t0 + Duration::from_micros(999)), RateLimitResult { allowed: false, limit: 2, remaining: 0, reset_secs: 1 });
  // Resets cleanly at +1ms
  assert_eq!(store.check_at("k", t0 + Duration::from_millis(1)), RateLimitResult { allowed: true, limit: 2, remaining: 1, reset_secs: 1 });

  // max=0 + window_ms=0 fails closed without panic or zero reset_secs
  let zero = RateLimitStore::new(&RateLimitConfig { max: 0, window_ms: 0, ..RateLimitConfig::default() });
  assert_eq!(zero.check_at("k", t0), RateLimitResult { allowed: false, limit: 0, remaining: 0, reset_secs: 1 });

  // Middleware integration with window_ms=0 emits valid rate-limit headers (reset=1)
  let (ctx, srv) = in_mem(ServerConfig::default());
  rate_limit::register(&ctx, RateLimitConfig { max: 1, window_ms: 0, add_headers: true, ..RateLimitConfig::default() }).unwrap();
  ok_route(&srv, &ctx, "/rl0");
  let r = srv.inject(Request::get("/rl0").with_remote_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)))).await;
  assert_eq!((r.status, r.headers.get("x-ratelimit-limit"), r.headers.get("x-ratelimit-remaining"), r.headers.get("x-ratelimit-reset")), (200, Some("1"), Some("0"), Some("1")));
}

#[tokio::test]
async fn live_dispatch_snapshot_mutation_updates_routes_methods_and_fallbacks_across_workers() {
  let (ctx, srv) = start_with(|c| {
    c.workers = Some(2);
    c.compression = CompressionConfig::disabled();
  })
  .await;
  let r_a = get_sync(&srv, &ctx, "/v1/a", |_, res| {
    res.text("a-v1");
    Ok(())
  });
  let r_b = get_sync(&srv, &ctx, "/v1/b", |_, res| {
    res.text("b-v1");
    Ok(())
  });
  for _ in 0..8 {
    check_gets(&srv, &[("/v1/a", 200, "a-v1"), ("/v1/b", 200, "b-v1"), ("/v1/c", 404, "")]).await;
  }

  let r_c = get_sync(&srv, &ctx, "/v1/c", |_, res| {
    res.text("c-live");
    Ok(())
  });
  let r_param = get_sync(&srv, &ctx, "/items/:id", |req, res| {
    res.text(format!("item:{}", req.param("id").unwrap_or_default()));
    Ok(())
  });
  let r_wc = get_sync(&srv, &ctx, "/assets/*path", |req, res| {
    res.text(format!("asset:{}", req.param("path").unwrap_or_default()));
    Ok(())
  });
  let r_post_a = post_sync(&srv, &ctx, "/v1/a", |_, res| {
    res.status(201).text("a-posted");
    Ok(())
  });
  assert_eq!(srv.routes().len(), 6);

  join_all((0..12).map(|i| {
    let s = srv.clone();
    async move {
      match i % 4 {
        0 => assert_eq!(send_get(&s, "/v1/c").await.text(), "c-live"),
        1 => assert_eq!(send_get(&s, "/items/42").await.text(), "item:42"),
        2 => assert_eq!(send_get(&s, "/assets/js/app.js").await.text(), "asset:js/app.js"),
        _ => check_405(&s, TestRequest::put("/v1/a"), "GET, HEAD, OPTIONS, POST").await,
      }
    }
  }))
  .await;

  r_b.dispose();
  r_post_a.dispose();
  let fb = srv
    .fallback_async(&ctx, |req, res| async move {
      res.text(format!("fb:{}", req.path()));
      Ok(())
    })
    .unwrap();
  for _ in 0..8 {
    check_gets(&srv, &[("/v1/b", 404, "fb:/v1/b")]).await;
    check_405(&srv, TestRequest::put("/v1/a"), "GET, HEAD, OPTIONS").await;
  }

  let r_b2 = get_sync(&srv, &ctx, "/v1/b", |_, res| {
    res.text("b-v2");
    Ok(())
  });
  for _ in 0..8 {
    assert_eq!(send_get(&srv, "/v1/b").await.text(), "b-v2");
  }
  for h in [r_a, r_b2, r_c, r_param, r_wc] {
    h.dispose();
  }
  fb.dispose();
  assert!(srv.routes().is_empty());
  for _ in 0..4 {
    check_gets(&srv, &[("/v1/a", 404, ""), ("/v1/b", 404, "")]).await;
  }
  dispose(&ctx).await;
}

#[cfg(feature = "rate-limit")]
#[tokio::test]
async fn rate_limit_intrusive_slab_churn_sync_expiry_and_native_ip_keys() {
  // 1. Synchronized expiry across many keys: reclaiming 1 expired head slot at capacity
  //    must preserve a live throttled key inserted later in the same shard without scanning all expired keys.
  let win = Duration::from_millis(100);
  let sync_store = RateLimitStore::new(&RateLimitConfig { max: 2, window_ms: 100, max_keys: 2048, ..RateLimitConfig::default() });
  let t0 = Instant::now();
  for i in 0..2048usize {
    let r = sync_store.check_at(&format!("sync-exp-{i}"), t0);
    assert!(r.allowed && r.remaining == 1);
  }
  let t_mid = t0 + Duration::from_millis(50);
  // Insert and throttle a live key at t0 + 50ms (expires at t0 + 150ms)
  assert!(sync_store.check_at("live-survivor", t_mid).allowed);
  assert!(sync_store.check_at("live-survivor", t_mid).allowed);
  assert!(!sync_store.check_at("live-survivor", t_mid).allowed);

  // At t0 + 110ms, all 2048 t0 keys are expired while live-survivor still has 40ms left.
  let t_after = t0 + Duration::from_millis(110);
  for i in 0..256usize {
    let r = sync_store.check_at(&format!("post-wave-{i}"), t_after);
    assert!(r.allowed && r.remaining == 1);
  }
  assert!(!sync_store.check_at("live-survivor", t_after).allowed, "live throttled key must survive synchronized expiry wave");
  assert!(sync_store.check_at("live-survivor", t0 + Duration::from_millis(150)).allowed, "live key must reset cleanly at its own expiry");

  // 2. Native Option<IpAddr> key store: IPv4, IPv6, and None keys are distinct and preserve quota & expiry.
  let ip_store = RateLimitStore::<Option<IpAddr>>::new(&RateLimitConfig { max: 2, window_ms: 50, max_keys: 64, ..RateLimitConfig::default() });
  let v4 = Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)));
  let v6 = Some(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)));
  let none: Option<IpAddr> = None;
  for key in [v4, v6, none] {
    assert_eq!(ip_store.check_at(key, t0).remaining, 1);
    assert_eq!(ip_store.check_at(key, t0).remaining, 0);
    assert!(!ip_store.check_at(key, t0).allowed);
  }
  for key in [v4, v6, none] {
    assert!(ip_store.check_at(key, t0 + Duration::from_millis(50)).allowed);
  }
  // Churn 10,000 distinct native IPv4 keys across cap=64 to verify slab reuse and bounded eviction.
  for i in 0..10_000u32 {
    let ip = Some(IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + i)));
    assert!(ip_store.check_at(ip, t0).allowed);
  }

  // 3. HTTP middleware with native Option<IpAddr> keys: IPv4, IPv6, and missing peer IP (None) are isolated.
  let (ctx, srv) = in_mem(ServerConfig::default());
  rate_limit::register(&ctx, RateLimitConfig { max: 2, window_ms: 60_000, trust_proxy: TrustProxyConfig::None, ..RateLimitConfig::default() }).unwrap();
  ok_route(&srv, &ctx, "/ip-rl");
  let peer_v4 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
  let peer_v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 9));
  for (ip, expected) in [(Some(peer_v4), [200, 200, 429]), (Some(peer_v6), [200, 200, 429]), (None, [200, 200, 429])] {
    for status in expected {
      let mut req = Request::get("/ip-rl");
      if let Some(addr) = ip {
        req = req.with_remote_ip(addr);
      }
      let resp = srv.inject(req).await;
      assert_eq!(resp.status, status, "ip={ip:?}");
    }
  }
  let _ = win;
}

#[tokio::test]
async fn deferred_bulk_route_and_fallback_snapshot_publish_and_concurrent_dispatch() {
  let (ctx, srv) = start_with(|c| c.workers = Some(2)).await;
  let mut exact_h: Vec<_> = (0..300usize)
    .map(|i| {
      get_sync(&srv, &ctx, format!("/bulk/e/{i}"), move |_, res| {
        res.text(format!("exact-{i}"));
        Ok(())
      })
    })
    .collect();
  let mut dyn_h: Vec<_> = (0..300usize)
    .map(|i| {
      get_sync(&srv, &ctx, format!("/bulk/d/{i}/:id"), move |req, res| {
        res.text(format!("dyn-{i}:{}", req.param("id").unwrap_or_default()));
        Ok(())
      })
    })
    .collect();
  let mut fb_h: Vec<_> = (0..100usize).map(|i| prefix_text_fallback(&srv, &ctx, format!("/fb/{i}"), 200, Box::leak(format!("fb-{i}").into_boxed_str()))).collect();
  assert_eq!(srv.routes().len(), 600);

  srv.set_state(42u32);
  let hook = srv
    .on_send(&ctx, |_, res| async move {
      res.set_header("x-dirty-flush", "ok");
      Ok(())
    })
    .unwrap();

  let inj_e = srv.inject(Request::get("/bulk/e/299")).await;
  assert_eq!((inj_e.status, inj_e.headers.get("x-dirty-flush")), (200, Some("ok")));
  assert_eq!(inj_e.into_text().await.unwrap(), "exact-299");
  for (p, exp) in [("/bulk/d/150/xyz", "dyn-150:xyz"), ("/fb/77/anything", "fb-77")] {
    let r = send_get(&srv, p).await;
    assert_eq!((r.status, r.header("x-dirty-flush").as_deref(), r.text().as_str()), (200, Some("ok"), exp));
  }

  for h in exact_h.drain(..150).chain(dyn_h.drain(..150)) {
    h.dispose();
  }
  for h in fb_h.drain(..50) {
    h.dispose();
  }
  assert_eq!(srv.routes().len(), 300);
  for _ in 0..8 {
    check_gets(
      &srv,
      &[("/bulk/e/0", 404, ""), ("/bulk/d/0/abc", 404, ""), ("/fb/0/missing", 404, ""), ("/bulk/e/200", 200, "exact-200"), ("/bulk/d/200/ok", 200, "dyn-200:ok"), ("/fb/80/hit", 200, "fb-80")],
    )
    .await;
  }

  let done = Arc::new(AtomicBool::new(false));
  let (done_w, srv_w, ctx_w) = (Arc::clone(&done), srv.clone(), ctx.clone());
  let mutator = tokio::spawn(async move {
    for round in 0..40usize {
      let r = get_sync(&srv_w, &ctx_w, format!("/churn/{round}"), move |_, res| {
        res.text(format!("r-{round}"));
        Ok(())
      });
      let f = srv_w
        .prefix_fallback(
          &ctx_w,
          format!("/churn-fb/{round}"),
          async_handler(move |_, res| async move {
            res.status(200).text(format!("f-{round}"));
            Ok(())
          }),
          RouteOptions::new(),
        )
        .unwrap();
      assert_eq!((send_get(&srv_w, &format!("/churn/{round}")).await.text(), send_get(&srv_w, &format!("/churn-fb/{round}/x")).await.text()), (format!("r-{round}"), format!("f-{round}")));
      r.dispose();
      f.dispose();
      assert_eq!((send_get(&srv_w, &format!("/churn/{round}")).await.status, send_get(&srv_w, &format!("/churn-fb/{round}/x")).await.status), (404, 404));
    }
    done_w.store(true, Ordering::Release);
  });
  let readers = join_all((0..4).map(|_| {
    let (s, d) = (srv.clone(), Arc::clone(&done));
    async move {
      while !d.load(Ordering::Acquire) {
        check_gets(&s, &[("/bulk/e/250", 200, "exact-250"), ("/fb/99/probe", 200, "fb-99")]).await;
      }
    }
  }));
  tokio::join!(mutator, readers).0.unwrap();

  hook.dispose();
  for h in exact_h.into_iter().chain(dyn_h) {
    h.dispose();
  }
  for h in fb_h {
    h.dispose();
  }
  assert!(srv.routes().is_empty());
  dispose(&ctx).await;
}

#[tokio::test]
async fn dispose_and_close_immediately_drop_captured_state_in_memory() {
  let (ctx, srv) = in_mem(no_comp_cfg());
  let (route, rw) = drop_route(&srv, &ctx, "/drop-route", "ok");
  assert_eq!(inject_get(&srv, "/drop-route").await.0, 200);
  assert!(rw.upgrade().is_some());
  route.dispose();
  assert!(rw.upgrade().is_none());

  let (fb, fw) = drop_fb(&srv, &ctx, "/drop-fb", "fb");
  assert_eq!(inject_get(&srv, "/drop-fb/hit").await.0, 200);
  assert!(fw.upgrade().is_some());
  fb.dispose();
  assert!(fw.upgrade().is_none());

  let (dirty, dw) = drop_route(&srv, &ctx, "/dirty-only", "dirty");
  assert!(dw.upgrade().is_some());
  dirty.dispose();
  assert!(dw.upgrade().is_none());

  let (_r, crw) = drop_route(&srv, &ctx, "/close-route", "r");
  let (_f, cfw) = drop_fb(&srv, &ctx, "/close-fb", "f");
  let htok = Arc::new(());
  let chw = Arc::downgrade(&htok);
  let _h = srv
    .on_send(&ctx, move |_, _| {
      let _k = Arc::clone(&htok);
      async move { Ok(()) }
    })
    .unwrap();
  #[derive(Clone)]
  struct CloseState(#[allow(dead_code)] Arc<()>);
  let stok = Arc::new(());
  let csw = Arc::downgrade(&stok);
  srv.set_state(CloseState(stok));

  assert_eq!(inject_get(&srv, "/close-route").await.0, 200);
  assert!(crw.upgrade().is_some() && cfw.upgrade().is_some() && chw.upgrade().is_some() && csw.upgrade().is_some());
  srv.close().await;
  assert!(crw.upgrade().is_none() && cfw.upgrade().is_none() && chw.upgrade().is_none() && csw.upgrade().is_none());
  assert!(srv.routes().is_empty() && !srv.has_state::<CloseState>());
  dispose(&ctx).await;
}

#[tokio::test]
async fn dispose_and_close_immediately_drop_captured_state_on_idle_live_ntex_server() {
  let (ctx, srv) = start_with(|c| c.workers = Some(2)).await;
  let (route, rw) = drop_route(&srv, &ctx, "/live-drop-route", "live-ok");
  for _ in 0..4 {
    check_gets(&srv, &[("/live-drop-route", 200, "live-ok")]).await;
  }
  assert!(rw.upgrade().is_some());
  route.dispose();
  assert!(rw.upgrade().is_none());

  let (fb, fw) = drop_fb(&srv, &ctx, "/live-drop-fb", "live-fb");
  for _ in 0..4 {
    check_gets(&srv, &[("/live-drop-fb/x", 200, "live-fb")]).await;
  }
  assert!(fw.upgrade().is_some());
  fb.dispose();
  assert!(fw.upgrade().is_none());
  check_gets(&srv, &[("/live-drop-route", 404, ""), ("/live-drop-fb/x", 404, "")]).await;

  let (_r, crw) = drop_route(&srv, &ctx, "/live-close-route", "live-close");
  let (_f, cfw) = drop_fb(&srv, &ctx, "/live-close-fb", "live-close-fb");
  assert_eq!(send_get(&srv, "/live-close-route").await.status, 200);
  assert!(crw.upgrade().is_some() && cfw.upgrade().is_some());
  srv.close().await;
  assert!(crw.upgrade().is_none() && cfw.upgrade().is_none());
  dispose(&ctx).await;
}

#[tokio::test]
async fn wildcard_star_method_matches_all_http_methods() {
  let (ctx, server) = start_default().await;
  for (pat, kind) in [("/star-exact", 0u8), ("/star-dyn/:id", 1), ("/star-wild/*rest", 2)] {
    server
      .register_route(
        &ctx,
        "*",
        pat,
        async_handler(move |req, res| async move {
          let m = req.method().to_owned();
          let body = match kind {
            0 => "star-exact".to_owned(),
            1 => format!("{m}:{}", req.param("id").unwrap_or_default()),
            _ => format!("{m}:{}", req.params().wildcard.as_deref().unwrap_or_default()),
          };
          res.set_header("x-seen-method", &m).text(body);
          Ok(())
        }),
        RouteOptions::new(),
      )
      .unwrap();
  }

  for method in ["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "PROPFIND", "PURGE", "MKCOL"] {
    for (path, exp) in [("/star-exact", "star-exact".to_owned()), ("/star-dyn/42", format!("{method}:42")), ("/star-wild/a/b/c", format!("{method}:a/b/c"))] {
      let r = send(&server, TestRequest::new(method, path)).await;
      assert_eq!((r.status, r.header("x-seen-method").as_deref(), r.text().as_str()), (200, Some(method), exp.as_str()), "{method} {path}");
    }
  }
  for (path, len) in [("/star-exact", "star-exact".len()), ("/star-dyn/42", "HEAD:42".len()), ("/star-wild/a/b/c", "HEAD:a/b/c".len())] {
    let head = send(&server, TestRequest::head(path)).await;
    assert_eq!((head.status, head.body.is_empty(), head.header("x-seen-method").as_deref(), head.header("content-length").as_deref()), (200, true, Some("HEAD"), Some(len.to_string().as_str())));
  }
  for method in ["GET", "HEAD", "PROPFIND", "PURGE"] {
    for path in ["/unmatched", "/star-dyn/42/extra", "/star-exact/child"] {
      let miss = send(&server, TestRequest::new(method, path)).await;
      assert!(miss.status == 404 && (method != "HEAD" || miss.body.is_empty()));
    }
  }
  dispose(&ctx).await;
}

#[cfg(feature = "rate-limit")]
#[test]
fn rate_limit_store_randomizes_shard_hashing_across_instances() {
  let cfg = RateLimitConfig { max: 10, window_ms: 60_000, max_keys: 16, ..RateLimitConfig::default() };
  let now = Instant::now();
  let same_shard = |store: &RateLimitStore<Arc<str>>, anchor: &str, candidate: &str| -> bool {
    let r1 = store.check_at(anchor, now);
    let _ = store.check_at(candidate, now);
    let r2 = store.check_at(anchor, now);
    r2.remaining >= r1.remaining
  };
  let shard_peers = || -> BTreeSet<usize> {
    let store = RateLimitStore::<Arc<str>>::new(&cfg);
    (0..128)
      .filter(|i| {
        let cand = format!("k-{i}");
        same_shard(&store, "anchor", &cand)
      })
      .collect()
  };
  let p1 = shard_peers();
  let p2 = shard_peers();
  let p3 = shard_peers();
  assert!(p1 != p2 || p1 != p3, "independent RateLimitStore instances must not share deterministic shard collisions: p1={p1:?}, p2={p2:?}, p3={p3:?}");
}

#[cfg(feature = "rate-limit")]
#[test]
fn rate_limit_store_resists_fast_hasher_bit63_bit4_collision_families() {
  use cordis_core::FastBuildHasher;
  use cordis_server::rate_limit::RateLimitLookup;
  use std::hash::BuildHasher;

  // Build 64-byte keys whose 8-byte chunks flip bit 63 of chunk 2j and bit 4 of chunk 2j+1.
  // Under FastHasher, all 64 keys produce the exact same 64-bit hash regardless of seed.
  #[derive(Clone, PartialEq, Eq, Hash)]
  struct CollisionBlock([u8; 64]);
  impl std::borrow::Borrow<[u8; 64]> for CollisionBlock {
    fn borrow(&self) -> &[u8; 64] {
      &self.0
    }
  }
  impl RateLimitLookup<CollisionBlock> for &[u8; 64] {
    type Key = [u8; 64];
    fn as_lookup(&self) -> &Self::Key {
      self
    }
    fn into_owned_key(self) -> CollisionBlock {
      CollisionBlock(*self)
    }
  }

  let mut family = Vec::with_capacity(64);
  for mask in 0u8..64 {
    let mut k = [0x41u8; 64];
    for i in 0..6usize {
      if (mask & (1 << i)) != 0 {
        k[i * 8 + 7] ^= 0x80; // bit 63 of chunk i (little-endian)
        k[(i + 1) * 8] ^= 0x10; // bit 4 of chunk i+1
      }
    }
    family.push(k);
  }
  let fast = FastBuildHasher::new();
  let expected_fast_hash = fast.hash_one(family[0].as_slice());
  for k in &family {
    assert_eq!(fast.hash_one(k.as_slice()), expected_fast_hash, "all family keys must collide under FastHasher");
  }

  // With max_keys = 16 (1 slot per shard), a single-shard collision would only retain 1 key.
  // Under RandomState SipHash-1-3, keys distribute across multiple shards so many distinct keys survive.
  let cfg = RateLimitConfig { max: 5, window_ms: 60_000, max_keys: 16, ..RateLimitConfig::default() };
  let now = Instant::now();
  let store = RateLimitStore::<CollisionBlock>::new(&cfg);
  for k in &family {
    let r = store.check_at(k, now);
    assert!(r.allowed && r.remaining == 4);
  }
  // Iterate in reverse so the last key inserted into each shard is checked first (cache hit, remaining == 3)
  // without earlier evicted keys displacing survivors before they are counted.
  let survivors = family.iter().rev().filter(|k| store.check_at(*k, now).remaining == 3).count();
  assert!(survivors >= 4, "expected FastHasher collision family to spread across multiple shards, only {survivors} survived");

  // IPv6 bit-63 / bit-4 colliding pairs under FastHasher must get independent quotas and randomized shards.
  let mut v6_a = [0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01];
  let mut v6_b = v6_a;
  v6_b[7] ^= 0x80;
  v6_b[8] ^= 0x10;
  let ip_a = IpAddr::V6(Ipv6Addr::from(v6_a));
  let ip_b = IpAddr::V6(Ipv6Addr::from(v6_b));
  assert_eq!(fast.hash_one(ip_a), fast.hash_one(ip_b), "IPv6 pair must collide under FastHasher");
  let ip_store = RateLimitStore::<IpAddr>::new(&RateLimitConfig { max: 2, window_ms: 60_000, max_keys: 64, ..RateLimitConfig::default() });
  assert_eq!(ip_store.check_at(ip_a, now).remaining, 1);
  assert_eq!(ip_store.check_at(ip_a, now).remaining, 0);
  assert!(!ip_store.check_at(ip_a, now).allowed);
  assert_eq!(ip_store.check_at(ip_b, now).remaining, 1);
  v6_a[15] = 2;
  let _ = v6_a;
}

#[tokio::test(start_paused = true)]
async fn request_deadline_is_shared_across_hooks_routes_and_fallbacks_without_multiplication() {
  let (ctx, server) = in_mem(ServerConfig { request_timeout_ms: 120, ..no_comp_cfg() });
  let ((hook_in, hook_rel), (route_in, route_rel), fb_in) = (gate(), gate(), Arc::new(Notify::new()));

  let (he, hr) = (Arc::clone(&hook_in), Arc::clone(&hook_rel));
  let _hook = on_cascade::<ServerRequestEvent, _, _>(&ctx, move |_, next| {
    let (he, hr) = (Arc::clone(&he), Arc::clone(&hr));
    async move {
      he.notify_one();
      timed(hr.notified(), "release hook").await;
      next().await
    }
  });
  let re = Arc::clone(&route_in);
  server
    .get_async(&ctx, "/shared-budget", move |_, _| {
      let re = Arc::clone(&re);
      async move {
        re.notify_one();
        futures_util::future::pending::<()>().await;
        Ok(())
      }
    })
    .unwrap();
  let (re2, rr2) = (Arc::clone(&route_in), Arc::clone(&route_rel));
  server
    .get_async(&ctx, "/fallback-budget", move |_, _| {
      let (re2, rr2) = (Arc::clone(&re2), Arc::clone(&rr2));
      async move {
        re2.notify_one();
        timed(rr2.notified(), "release route").await;
        Ok(())
      }
    })
    .unwrap();
  let fe = Arc::clone(&fb_in);
  server
    .fallback_async(&ctx, move |_, _| {
      let fe = Arc::clone(&fe);
      async move {
        fe.notify_one();
        futures_util::future::pending::<()>().await;
        Ok(())
      }
    })
    .unwrap();

  let (t0, srv1) = (tokio::time::Instant::now(), server.clone());
  let h1 = tokio::spawn(async move { inject_get(&srv1, "/shared-budget").await.0 });
  timed(hook_in.notified(), "hook start").await;
  tokio::time::advance(Duration::from_millis(65)).await;
  assert!(!h1.is_finished());
  hook_rel.notify_one();
  timed(route_in.notified(), "route start").await;
  tokio::time::advance(Duration::from_millis(55)).await;
  assert_eq!((timed(h1, "shared-budget timeout").await.unwrap(), t0.elapsed()), (408, Duration::from_millis(120)));

  let (t1, srv2) = (tokio::time::Instant::now(), server.clone());
  let h2 = tokio::spawn(async move { inject_get(&srv2, "/fallback-budget").await.0 });
  timed(hook_in.notified(), "hook start").await;
  tokio::time::advance(Duration::from_millis(50)).await;
  hook_rel.notify_one();
  timed(route_in.notified(), "route start").await;
  tokio::time::advance(Duration::from_millis(40)).await;
  route_rel.notify_one();
  timed(fb_in.notified(), "fb start").await;
  tokio::time::advance(Duration::from_millis(30)).await;
  assert_eq!((timed(h2, "fallback-budget timeout").await.unwrap(), t1.elapsed()), (408, Duration::from_millis(120)));
  dispose(&ctx).await;

  let (ctx_ok, server_ok) = in_mem(ServerConfig { request_timeout_ms: 120, ..no_comp_cfg() });
  let _hook_ok = on_cascade::<ServerRequestEvent, _, _>(&ctx_ok, |_, next| async move { next().await });
  text_route(&server_ok, &ctx_ok, "GET", "/within-budget", "within-budget");
  let (st, _, body) = inject_get(&server_ok, "/within-budget").await;
  assert_eq!((st, body.as_slice()), (200, b"within-budget".as_slice()));
  dispose(&ctx_ok).await;
}

#[test]
fn accept_and_header_parsers_reject_partial_wildcards_and_unicode_whitespace() {
  for bad in ["text*/html", "text/html*", "text*/html*", "*/html", "*text/html", "text/*html"] {
    assert_eq!(negotiate_media_type(Some(bad), &["text/html", "text/plain", bad]), None);
  }
  assert_eq!(negotiate_media_type(Some("*/*"), &["text*/html", "text/html*"]), None);
  assert_eq!(negotiate_media_type(Some(" \ttext/*\t ; \tq=0.9 "), &["application/json", "text/html"]), Some("text/html"));
  assert_eq!(negotiate_media_type(Some("*/*"), &["application/json"]), Some("application/json"));

  for ws in ["\u{00a0}", "\u{2003}", "\u{3000}"] {
    for bad in [ws.to_owned(), format!("{ws}text/html"), format!("text/html{ws}"), format!("text/html;{ws}q=0.5"), format!("text/html; q={ws}0.5")] {
      assert_eq!(negotiate_media_type(Some(&bad), &["text/html"]), None, "bad={bad:?}");
    }
  }

  assert!(is_fresh(&hdrs(&[("if-none-match", " \t\"abc\"\t ")]), Some("\"abc\""), None));
  assert!(!is_fresh(&hdrs(&[("if-none-match", "\u{00a0}\"abc\"")]), Some("\"abc\""), None));
  assert!(!cordis_server::http::if_range_matches(&hdrs(&[("if-range", "\u{00a0}\"abc\"")]), Some("\"abc\""), None));

  let mut cookies = std::collections::HashMap::new();
  cordis_server::cookie::parse_cookie_header_into(" \ta\t=\t1\t ; \u{00a0}b=\u{00a0}2", &mut cookies);
  assert_eq!((cookies.get("a").map(String::as_str), cookies.get("b"), cookies.get("\u{00a0}b").map(String::as_str)), (Some("1"), None, Some("\u{00a0}2")));

  #[cfg(feature = "forwarded")]
  assert_eq!((parse_ip(" \t127.0.0.1\t "), parse_ip("\u{00a0}127.0.0.1"), parse_ip("127.0.0.1\u{00a0}")), (Some(IpAddr::V4(Ipv4Addr::LOCALHOST)), None, None));

  #[cfg(feature = "static-files")]
  assert_eq!(
    (
      cordis_server::static_files::parse_single_byte_range(" \tbytes=0-1\t ", 10),
      cordis_server::static_files::parse_single_byte_range("\u{00a0}bytes=0-1", 10),
      cordis_server::static_files::parse_single_byte_range("bytes=\u{00a0}0-1", 10),
    ),
    (Ok(Some((0, 1))), Ok(None), Err("range"))
  );
}

#[cfg(feature = "forwarded")]
#[test]
fn forwarded_ipv6_ipv4_embedded_40_to_45_bytes_and_xff_resolution() {
  let ip = |s: &str| s.parse::<IpAddr>().unwrap();
  for (raw, expected) in [
    ("ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
    ("[ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255]:443", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
    ("\"[ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255]:8443\"", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
    ("0000:0000:0000:0000:0000:ffff:192.168.100.200", "192.168.100.200"),
    ("[0000:0000:0000:0000:0000:ffff:10.20.30.40]:8080", "10.20.30.40"),
    ("2001:0db8:85a3:0000:0000:8a2e:192.168.1.1", "2001:db8:85a3::8a2e:c0a8:101"),
    ("::ffff:ffff:ffff:ffff:ffff:255.255.255.255", "::ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
  ] {
    assert_eq!(parse_ip(raw), Some(ip(expected)), "raw={raw:?}");
  }
  for bad in
    ["ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.2550", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "ffff:ffff:ffff:ffff:ffff:ffff:256.255.255.255", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:1.2.3.4"]
  {
    assert_eq!(parse_ip(bad), None, "bad={bad:?}");
  }

  let ranges = TrustProxyConfig::Ranges(vec!["loopback".into(), "10.0.0.0/8".into(), "2001:db8::/32".into()]).compile();
  let hops2 = TrustProxyConfig::Hops(2).compile();
  let all = TrustProxyConfig::All(true).compile();

  // 45-byte IPv4-mapped IPv6 proxy in X-Forwarded-For does not stop trusted traversal early.
  let xff_mapped = "203.0.113.55, 0000:0000:0000:0000:0000:ffff:10.0.0.2";
  assert_eq!(ranges.resolve_client_ip(ip("127.0.0.1"), Some(xff_mapped)), ip("203.0.113.55"));
  assert_eq!(hops2.resolve_client_ip(ip("127.0.0.1"), Some(xff_mapped)), ip("203.0.113.55"));
  assert_eq!(all.resolve_client_ip(ip("127.0.0.1"), Some(xff_mapped)), ip("203.0.113.55"));

  // 45-byte non-mapped IPv4-embedded IPv6 client behind a 41-byte trusted IPv6 proxy.
  let xff_embedded = "\"[ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255]:443\", [2001:0db8:85a3:0000:0000:8a2e:192.168.1.1]:8080";
  assert_eq!(ranges.resolve_client_ip(ip("::1"), Some(xff_embedded)), ip("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"));
  assert_eq!(hops2.resolve_client_ip(ip("::1"), Some(xff_embedded)), ip("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"));
}

#[cfg(feature = "acl")]
#[test]
fn acl_matcher_o1_many_same_length_hosts_and_edge_cases() {
  let mut deny_hosts: Vec<String> = (0..1024).map(|i| format!("h{i:04}.denied.example.com")).collect();
  // Also include >=63-byte hosts colliding on bit 63 of the length bitmask.
  let long_prefix = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
  for i in 0..128 {
    deny_hosts.push(format!("{long_prefix}-h{i:04}.denied.example.com"));
  }
  let matcher = AclConfig { allowed_hosts: Some(AllowedHosts::Any), deny_hosts }.compile();

  for i in [0, 1, 42, 511, 1023] {
    let h = format!("h{i:04}.denied.example.com");
    assert!(!matcher.allows_host(&h));
    assert!(!matcher.allows_host(&h.to_ascii_uppercase()));
    assert!(!matcher.allows_host(&format!("{h}.")));
    assert!(!matcher.allows_host(&format!("{h}:443")));
  }
  for i in [0, 63, 127] {
    assert!(!matcher.allows_host(&format!("{long_prefix}-h{i:04}.denied.example.com")));
  }
  // Same-length non-denied hosts (both 24-byte and >=63-byte) are allowed.
  assert!(matcher.allows_host("h9999.denied.example.com"));
  assert!(matcher.allows_host("api01.allowed.example.co"));
  assert!(matcher.allows_host(&format!("{long_prefix}-h9999.denied.example.com")));
  assert!(matcher.allows_host("short.example"));

  // Wildcards, mixed-case deny rules, and allow-list combinations preserve exact semantics.
  let mixed = AclConfig {
    allowed_hosts: Some(AllowedHosts::List(vec!["*.svc.example.com".into(), "api.example.com".into()])),
    deny_hosts: vec!["ADMIN.SVC.EXAMPLE.COM".into(), "*.blocked.svc.example.com".into()],
  }
  .compile();
  assert!(mixed.allows_host("app.svc.example.com"));
  assert!(mixed.allows_host("API.EXAMPLE.COM:8443"));
  assert!(!mixed.allows_host("admin.svc.example.com"));
  assert!(!mixed.allows_host("a.blocked.svc.example.com"));
  assert!(!mixed.allows_host("other.example.com"));
  assert!(!mixed.allows_host(""));
}

#[cfg(feature = "cors")]
#[tokio::test]
async fn cors_rejects_invalid_allowed_headers_and_preserves_empty_allowlist() {
  let (ctx, _srv) = in_mem(no_comp_cfg());
  for bad in ["X-Bad\r\nX-Injected: 1", "X-Bad\nVal", "X-Bad\rVal", "X-Bad\0Val", "X-Bad\tVal", "X-Bad\x7fVal", "X-Bad\u{00e9}"] {
    let cfg = CorsConfig { origin: OriginPolicy::Exact("https://app.example".into()), allowed_headers: Some(vec!["Authorization".into(), bad.into()]), ..CorsConfig::default() };
    assert_internal_err(cors::register(&ctx, cfg.clone()), "allowed_headers");
    assert_internal_err(cors::register_with_origin(&ctx, cfg, |_, _| true), "allowed_headers");
  }
  dispose(&ctx).await;

  // Explicit empty allowlist Some(vec![]) must not reflect Access-Control-Request-Headers
  let (ctx_empty, srv_empty) = in_mem(no_comp_cfg());
  cors::register(&ctx_empty, CorsConfig { origin: OriginPolicy::Exact("https://app.example".into()), allowed_headers: Some(vec![]), ..CorsConfig::default() }).unwrap();
  ok_route(&srv_empty, &ctx_empty, "/api");
  let (st, h, _) =
    inject_req(&srv_empty, "OPTIONS", "/api", &[("origin", "https://app.example"), ("access-control-request-method", "POST"), ("access-control-request-headers", "x-client-secret")], b"").await;
  assert_eq!((st, h.get("access-control-allow-headers")), (204, Some("")));
  assert!(!h.get_all("vary").iter().any(|v| v.eq_ignore_ascii_case("access-control-request-headers")));
  dispose(&ctx_empty).await;

  // None still reflects valid Access-Control-Request-Headers
  let (ctx_none, srv_none) = in_mem(no_comp_cfg());
  cors::register(&ctx_none, CorsConfig { origin: OriginPolicy::Exact("https://app.example".into()), allowed_headers: None, ..CorsConfig::default() }).unwrap();
  ok_route(&srv_none, &ctx_none, "/api");
  let (st, h, _) =
    inject_req(&srv_none, "OPTIONS", "/api", &[("origin", "https://app.example"), ("access-control-request-method", "POST"), ("access-control-request-headers", "x-client-header")], b"").await;
  assert_eq!((st, h.get("access-control-allow-headers")), (204, Some("x-client-header")));
  assert!(h.get_all("vary").iter().any(|v| v.eq_ignore_ascii_case("access-control-request-headers")));
  dispose(&ctx_none).await;

  // Valid Some(...) enforces explicit allowlist
  let (ctx_ok, srv_ok) = in_mem(no_comp_cfg());
  cors::register(
    &ctx_ok,
    CorsConfig { origin: OriginPolicy::Exact("https://app.example".into()), allowed_headers: Some(vec!["Authorization".into(), "Content-Type".into()]), ..CorsConfig::default() },
  )
  .unwrap();
  ok_route(&srv_ok, &ctx_ok, "/api");
  let (st, h, _) =
    inject_req(&srv_ok, "OPTIONS", "/api", &[("origin", "https://app.example"), ("access-control-request-method", "POST"), ("access-control-request-headers", "x-client-header")], b"").await;
  assert_eq!((st, h.get("access-control-allow-headers")), (204, Some("Authorization, Content-Type")));
  assert!(!h.get_all("vary").iter().any(|v| v.eq_ignore_ascii_case("access-control-request-headers")));
  dispose(&ctx_ok).await;
}

#[cfg(feature = "static-files")]
#[tokio::test]
async fn static_directory_redirect_omits_empty_query_string() {
  use crate::common::{TempDir, mount_static_no_comp, write_files};
  let dir = TempDir::new("static-dir-redirect-query");
  write_files(dir.path(), &[("sub/index.html", b"<h1>sub</h1>")]);
  let (ctx, server, _mount) = mount_static_no_comp(dir.path(), Arc::new(cordis_fs::LocalFs::new()), |_| {}).await;

  for (req_url, expected_loc) in [("/sub?", "/sub/"), ("/sub", "/sub/"), ("/sub?a=1&b=2", "/sub/?a=1&b=2"), ("/sub?a=1?2", "/sub/?a=1?2")] {
    let r = send_get(&server, req_url).await;
    assert_eq!((r.status, r.header("location").as_deref()), (301, Some(expected_loc)), "req_url={req_url}");
  }
  dispose(&ctx).await;
}

#[cfg(feature = "rate-limit")]
#[test]
fn rate_limit_hash_collision_chain_eviction_expiry_shard_isolation_and_concurrency() {
  use cordis_server::rate_limit::RateLimitLookup;
  use std::hash::{Hash, Hasher};

  #[derive(Debug, Clone, Copy, PartialEq, Eq)]
  struct CollidingKey(u32);
  impl Hash for CollidingKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
      state.write_u64(0xdead_beef_cafe_babe);
    }
  }
  impl RateLimitLookup<CollidingKey> for CollidingKey {
    type Key = CollidingKey;
    fn as_lookup(&self) -> &Self::Key {
      self
    }
    fn into_owned_key(self) -> CollidingKey {
      self
    }
  }

  // 1. 64-bit hash collision chain: coexistence, len-based cap enforcement, and same-hash eviction.
  // max_keys = 48 => cap = 3 per shard; all CollidingKey values hash to the exact same 64-bit value.
  let t0 = Instant::now();
  let store = RateLimitStore::<CollidingKey>::new(&RateLimitConfig { max: 3, window_ms: 40, max_keys: 48, ..RateLimitConfig::default() });
  // Exhaust key 1 so it moves to LIST_THROTTLED, while keys 2 and 3 remain active.
  for expected_rem in [2, 1, 0] {
    let r = store.check_at(CollidingKey(1), t0);
    assert!(r.allowed && r.remaining == expected_rem);
  }
  assert!(!store.check_at(CollidingKey(1), t0).allowed);
  assert_eq!(store.check_at(CollidingKey(2), t0).remaining, 2);
  assert_eq!(store.check_at(CollidingKey(2), t0).remaining, 1);
  assert_eq!(store.check_at(CollidingKey(3), t0).remaining, 2);

  // Inserting colliding key 4 must enforce shard cap=3 via self.len (even though map.len()==1),
  // evicting oldest active key 2 while keeping throttled key 1 and active key 3 intact.
  let r4 = store.check_at(CollidingKey(4), t0);
  assert!(r4.allowed && r4.remaining == 2);
  assert!(!store.check_at(CollidingKey(1), t0).allowed, "throttled colliding peer must survive active eviction");
  let r3 = store.check_at(CollidingKey(3), t0);
  assert!(r3.allowed && r3.remaining == 1, "active colliding peer must keep its count");
  // Re-inserting key 2 proves it was evicted (fresh remaining==2) and evicts key 3.
  let r2_fresh = store.check_at(CollidingKey(2), t0);
  assert!(r2_fresh.allowed && r2_fresh.remaining == 2);
  assert_eq!(store.check_at(CollidingKey(4), t0).remaining, 1);

  // 2. Expiration cleanup inside a collision chain preserves non-expired peers.
  let exp_store = RateLimitStore::<CollidingKey>::new(&RateLimitConfig { max: 3, window_ms: 40, max_keys: 48, ..RateLimitConfig::default() });
  assert_eq!(exp_store.check_at(CollidingKey(10), t0).remaining, 2);
  let t1 = t0 + Duration::from_millis(20);
  assert_eq!(exp_store.check_at(CollidingKey(11), t1).remaining, 2);
  assert_eq!(exp_store.check_at(CollidingKey(11), t1).remaining, 1);
  assert_eq!(exp_store.check_at(CollidingKey(12), t1).remaining, 2);

  // At t2 = t0 + 45ms, key 10 is expired while keys 11 and 12 are still live.
  // Inserting key 13 must pop expired key 10 from the collision chain and reuse its slot.
  let t2 = t0 + Duration::from_millis(45);
  assert_eq!(exp_store.check_at(CollidingKey(13), t2).remaining, 2);
  assert_eq!(exp_store.check_at(CollidingKey(11), t2).remaining, 0);
  assert!(!exp_store.check_at(CollidingKey(11), t2).allowed);
  assert_eq!(exp_store.check_at(CollidingKey(12), t2).remaining, 1);
  // Key 10 expired and was removed; re-checking at t2 starts a fresh window (evicting active key 12).
  assert_eq!(exp_store.check_at(CollidingKey(10), t2).remaining, 2);

  // 3. Shard isolation: saturating one shard does not evict keys in other shards.
  let iso_store = RateLimitStore::<Arc<str>>::new(&RateLimitConfig { max: 10, window_ms: 60_000, max_keys: 16, ..RateLimitConfig::default() });
  let anchor = "iso-anchor";
  let r_a1 = iso_store.check_at(anchor, t0);
  assert_eq!(r_a1.remaining, 9);
  let mut other_shard_key = None;
  for i in 0..256 {
    let probe = format!("iso-probe-{i}");
    let _ = iso_store.check_at(&probe, t0);
    let r_after = iso_store.check_at(anchor, t0);
    if r_after.remaining < r_a1.remaining {
      other_shard_key = Some(probe);
      break;
    }
    // Anchor was evicted by a same-shard probe; reset anchor's count for next iteration.
    let _ = iso_store.check_at(anchor, t0);
  }
  let other = other_shard_key.expect("must find a key mapped to a different shard");
  let before = iso_store.check_at(anchor, t0).remaining;
  let _ = iso_store.check_at(&other, t0);
  assert_eq!(iso_store.check_at(anchor, t0).remaining, before - 1, "activity on another shard must not evict anchor");

  // 4. Multi-thread concurrency across all 16 padded shards (hits + misses + evictions).
  const WORKERS: usize = 16;
  const HOT_MAX: u64 = 5;
  let conc_store = Arc::new(RateLimitStore::<IpAddr>::new(&RateLimitConfig { max: HOT_MAX, window_ms: 60_000, max_keys: 256, ..RateLimitConfig::default() }));
  let barrier = Arc::new(Barrier::new(WORKERS));
  let handles: Vec<_> = (0..WORKERS)
    .map(|tid| {
      let (s, b) = (Arc::clone(&conc_store), Arc::clone(&barrier));
      std::thread::spawn(move || {
        let hot_ip = IpAddr::V4(Ipv4Addr::new(10, 0, tid as u8, 1));
        b.wait();
        let mut allowed = 0u64;
        for _ in 0..(HOT_MAX + 4) {
          if s.check_at(hot_ip, t0).allowed {
            allowed += 1;
          }
        }
        b.wait();
        for seq in 0..128u32 {
          let ip = IpAddr::V4(Ipv4Addr::new(192, 168, tid as u8, (seq & 0xff) as u8));
          let res = s.check_at(ip, t0);
          assert!(res.allowed && res.limit == HOT_MAX);
        }
        allowed
      })
    })
    .collect();
  for h in handles {
    assert_eq!(h.join().unwrap(), HOT_MAX);
  }
  for tid in 0..WORKERS {
    let hot_ip = IpAddr::V4(Ipv4Addr::new(10, 0, tid as u8, 1));
    assert!(!conc_store.check_at(hot_ip, t0).allowed, "throttled hot key must survive concurrent active-key flood");
  }
}

#[cfg(feature = "acl")]
#[tokio::test]
async fn acl_per_route_allowed_hosts_override_group_merge_and_global_fallback() {
  // Verify RouteOptions builder, merge_overrides propagation, and serde defaults
  let base = RouteOptions::new().with_allowed_hosts(AllowedHosts::List(vec!["group.internal".into()]));
  let mut merged_keep = base.clone();
  merged_keep.merge_overrides(&RouteOptions::new());
  assert_eq!(merged_keep.allowed_hosts, Some(AllowedHosts::List(vec!["group.internal".into()])));
  let mut merged_override = base.clone();
  merged_override.merge_overrides(&RouteOptions::new().with_allowed_hosts(AllowedHosts::Any));
  assert_eq!(merged_override.allowed_hosts, Some(AllowedHosts::Any));
  #[cfg(feature = "json")]
  {
    let legacy: RouteOptions = serde_json::from_str(r#"{"body_limit":null,"metadata":{}}"#).unwrap();
    assert_eq!(legacy.allowed_hosts, None);
    let rt: RouteOptions = serde_json::from_str(&serde_json::to_string(&base).unwrap()).unwrap();
    assert_eq!(rt.allowed_hosts, base.allowed_hosts);
  }

  // Global policy restricts to app.example and denies banned.example
  let (ctx, srv) = start_default().await;
  acl::register(&ctx, AclConfig { allowed_hosts: Some(AllowedHosts::List(vec!["app.example".into()])), deny_hosts: vec!["banned.example".into()] }).unwrap();

  // Route 1: no override -> inherits global policy (app.example only)
  text_route(&srv, &ctx, "GET", "/default", "default-ok");

  // Route 2: overrides to AllowedHosts::Any -> allows public hosts, still respects global deny_hosts
  srv
    .on_with_options(&ctx, "GET", "/public", RouteOptions::new().with_allowed_hosts(AllowedHosts::Any), |_req, res| async move {
      res.text("public-ok");
      Ok(())
    })
    .unwrap();

  // Route 3: overrides to admin.internal only -> rejects even global app.example
  srv
    .on_with_options(&ctx, "GET", "/admin", RouteOptions::new().with_allowed_hosts(AllowedHosts::List(vec!["admin.internal".into()])), |_req, res| async move {
      res.text("admin-ok");
      Ok(())
    })
    .unwrap();

  // RouteGroup: group-level allowed_hosts inherited by child routes and overridable per route
  let grp = srv.group(&ctx, "/internal").with_options(RouteOptions::new().with_allowed_hosts(AllowedHosts::List(vec!["*.corp.internal".into()])));
  grp
    .on("GET", "/metrics", |_req, res| async move {
      res.text("metrics-ok");
      Ok(())
    })
    .unwrap();
  grp
    .on_with_options("GET", "/health", RouteOptions::new().with_allowed_hosts(AllowedHosts::Any), |_req, res| async move {
      res.text("health-ok");
      Ok(())
    })
    .unwrap();

  // Fallback with same numeric id=1 as first route, testing collision-free route cache
  srv
    .prefix_fallback(
      &ctx,
      "/fb",
      async_middleware(|_req, res, _next| async move {
        res.status(200).text("fb-ok");
        Ok(None)
      }),
      RouteOptions::new().with_allowed_hosts(AllowedHosts::List(vec!["fb.internal".into()])),
    )
    .unwrap();

  // Repeated calls exercise both cache miss and O(1) cache hit paths
  for _ in 0..2 {
    assert_eq!(send_get_hdr(&srv, "/default", "host", "app.example").await.status, 200);
    assert_eq!(send_get_hdr(&srv, "/default", "host", "other.example").await.status, 404);

    let pub_ok = send_get_hdr(&srv, "/public", "host", "other.example").await;
    assert_eq!((pub_ok.status, pub_ok.text().as_str()), (200, "public-ok"));
    assert_eq!(send_get_hdr(&srv, "/public", "host", "banned.example").await.status, 404);

    let adm_ok = send_get_hdr(&srv, "/admin", "host", "admin.internal").await;
    assert_eq!((adm_ok.status, adm_ok.text().as_str()), (200, "admin-ok"));
    assert_eq!(send_get_hdr(&srv, "/admin", "host", "app.example").await.status, 404);
    assert_eq!(send_get_hdr(&srv, "/admin", "host", "other.example").await.status, 404);

    let met_ok = send_get_hdr(&srv, "/internal/metrics", "host", "ops.corp.internal").await;
    assert_eq!((met_ok.status, met_ok.text().as_str()), (200, "metrics-ok"));
    assert_eq!(send_get_hdr(&srv, "/internal/metrics", "host", "app.example").await.status, 404);

    let hlt_ok = send_get_hdr(&srv, "/internal/health", "host", "anywhere.example").await;
    assert_eq!((hlt_ok.status, hlt_ok.text().as_str()), (200, "health-ok"));

    let fb_ok = send_get_hdr(&srv, "/fb/anything", "host", "fb.internal").await;
    assert_eq!((fb_ok.status, fb_ok.text().as_str()), (200, "fb-ok"));
    assert_eq!(send_get_hdr(&srv, "/fb/anything", "host", "app.example").await.status, 404);
  }

  dispose(&ctx).await;
}

#[cfg(feature = "static-files")]
#[tokio::test]
async fn static_files_disposition_and_confined_error_pages() {
  use crate::common::{StaticApp, TempDir, mount_static_no_comp};
  use cordis_fs::LocalFs;
  use cordis_server::DispositionType;
  use cordis_server::static_files::DotfilesPolicy;

  // 1. Attachment disposition (ASCII + non-ASCII RFC 5987) + custom 404 & 403 error pages + custom headers
  let fx = StaticApp::no_comp(
    "disp-err",
    &[
      ("report.txt", &b"hello report"[..]),
      ("r\u{00e9}sum\u{00e9}.txt", &b"utf8 doc"[..]),
      (".secret", &b"top secret"[..]),
      ("errors/404.html", &b"<h1>Custom 404</h1>"[..]),
      ("errors/403.html", &b"<h1>Custom 403</h1>"[..]),
    ],
    |c| {
      c.fallthrough = false;
      c.dotfiles = DotfilesPolicy::Deny;
      c.disposition = Some(DispositionType::Attachment);
      c.headers.insert("x-static-custom".into(), "error-safe".into());
      c.headers.insert("content-security-policy".into(), "default-src 'none'".into());
      c.error_pages.insert(404, "errors/404.html".into());
      c.error_pages.insert(403, "errors/403.html".into());
    },
  )
  .await;

  let r_ascii = send(&fx.server, TestRequest::get("/report.txt")).await;
  assert_eq!(r_ascii.status, 200);
  assert_eq!(r_ascii.text(), "hello report");
  assert_eq!(r_ascii.header("content-disposition").as_deref(), Some("attachment; filename=\"report.txt\""));

  let r_utf8 = send(&fx.server, TestRequest::get("/r%C3%A9sum%C3%A9.txt")).await;
  assert_eq!(r_utf8.status, 200);
  assert_eq!(r_utf8.text(), "utf8 doc");
  let cd = r_utf8.header("content-disposition").expect("missing content-disposition");
  assert!(cd.starts_with("attachment; filename=\""), "cd={cd}");
  assert!(cd.contains("filename*=UTF-8''r%C3%A9sum%C3%A9.txt"), "cd={cd}");

  // Missing path -> serves custom 404 page with 404 status, text/html, custom headers, and no attachment disposition
  let r_404 = send(&fx.server, TestRequest::get("/does-not-exist")).await;
  assert_eq!(r_404.status, 404);
  assert_eq!(r_404.text(), "<h1>Custom 404</h1>");
  assert_eq!(r_404.header("content-type").as_deref(), Some("text/html; charset=utf-8"));
  assert_eq!(r_404.header("x-static-custom").as_deref(), Some("error-safe"));
  assert_eq!(r_404.header("content-security-policy").as_deref(), Some("default-src 'none'"));
  assert!(r_404.header("content-disposition").is_none());

  // HEAD on missing path -> preserves 404 status and Content-Length without body
  let r_404_head = send(&fx.server, TestRequest::head("/does-not-exist")).await;
  assert_eq!(r_404_head.status, 404);
  assert!(r_404_head.body.is_empty());
  assert_eq!(r_404_head.header("content-length").as_deref(), Some("19"));

  // Denied dotfile -> serves custom 403 page with 403 status and custom headers
  let r_403 = send(&fx.server, TestRequest::get("/.secret")).await;
  assert_eq!(r_403.status, 403);
  assert_eq!(r_403.text(), "<h1>Custom 403</h1>");
  assert_eq!(r_403.header("content-type").as_deref(), Some("text/html; charset=utf-8"));
  assert_eq!(r_403.header("x-static-custom").as_deref(), Some("error-safe"));
  assert!(r_403.header("content-disposition").is_none());

  fx.dispose().await;

  // 2. Inline disposition + fallthrough delegates 404 to next route
  let fx_inline = StaticApp::no_comp("disp-inline", &[("doc.txt", &b"inline body"[..]), ("404.html", &b"unused 404"[..])], |c| {
    c.fallthrough = true;
    c.disposition = Some(DispositionType::Inline);
    c.error_pages.insert(404, "404.html".into());
  })
  .await;
  text_route(&fx_inline.server, &fx_inline.ctx, "GET", "/fallback-target", "next-route-ok");
  let r_in = send(&fx_inline.server, TestRequest::get("/doc.txt")).await;
  assert_eq!(r_in.status, 200);
  assert_eq!(r_in.header("content-disposition").as_deref(), Some("inline"));
  let r_ft = send(&fx_inline.server, TestRequest::get("/fallback-target")).await;
  assert_eq!((r_ft.status, r_ft.text().as_str()), (200, "next-route-ok"));
  fx_inline.dispose().await;

  // 3. Invalid/traversal/empty error_pages paths fail fast at registration; valid missing error page falls back cleanly
  let parent = TempDir::new("err-escape");
  let root_dir = parent.path().join("public");
  std::fs::create_dir_all(&root_dir).unwrap();
  std::fs::write(parent.path().join("outside.html"), b"SECRET_OUTSIDE").unwrap();
  std::fs::write(root_dir.join("ok.txt"), b"ok").unwrap();
  let (ctx_bad, _srv_bad) = start_no_comp().await;
  let fs = cordis_fs::Fs::new();
  let _bad_mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  ctx_bad.provide(Arc::new(fs)).unwrap();
  for bad_path in ["../outside.html", "", "/", ".", "./."] {
    let mut cfg = cordis_server::static_files::StaticConfig::new(root_dir.to_string_lossy().into_owned());
    cfg.error_pages.insert(404, bad_path.into());
    let err = cordis_server::static_files::register(&ctx_bad, cfg).err().expect("invalid error_pages must fail fast");
    assert!(err.to_string().contains("404"), "error for {bad_path:?} should mention status 404: {err}");
  }
  dispose(&ctx_bad).await;

  let (ctx_esc, srv_esc, _mg) = mount_static_no_comp(&root_dir, Arc::new(LocalFs::new()), |c| {
    c.fallthrough = false;
    c.dotfiles = DotfilesPolicy::Deny;
    c.error_pages.insert(403, "missing-403.html".into());
  })
  .await;
  let r_miss_ep = send(&srv_esc, TestRequest::get("/.hidden")).await;
  assert_eq!(r_miss_ep.status, 403);
  assert!(r_miss_ep.body.is_empty(), "missing error page must fall back to empty 403");
  dispose(&ctx_esc).await;

  // 4. Real in-root symlink escape (#[cfg(unix)]), directory configured as error page (EntryType::File check),
  //    and custom 400 error page with fallthrough = false.
  std::fs::create_dir_all(root_dir.join("dir-403")).unwrap();
  std::fs::write(root_dir.join("errors-400.html"), b"<h1>Custom 400</h1>").unwrap();
  #[cfg(unix)]
  std::os::unix::fs::symlink(parent.path().join("outside.html"), root_dir.join("escape-404.html")).unwrap();

  let (ctx_conf, srv_conf, _mg_conf) = mount_static_no_comp(&root_dir, Arc::new(LocalFs::new()), |c| {
    c.fallthrough = false;
    c.dotfiles = DotfilesPolicy::Deny;
    c.error_pages.insert(400, "errors-400.html".into());
    c.error_pages.insert(403, "dir-403".into());
    #[cfg(unix)]
    c.error_pages.insert(404, "escape-404.html".into());
  })
  .await;

  // Custom 400 error page on invalid relative path with fallthrough = false
  let r_400 = send(&srv_conf, TestRequest::get("/%2e%2e/outside.html")).await;
  assert_eq!(r_400.status, 400);
  assert_eq!(r_400.text(), "<h1>Custom 400</h1>");
  assert_eq!(r_400.header("content-type").as_deref(), Some("text/html; charset=utf-8"));

  // Directory configured as 403 error page fails EntryType::File check -> empty 403
  let r_dir_403 = send(&srv_conf, TestRequest::get("/.secret-dir")).await;
  assert_eq!(r_dir_403.status, 403);
  assert!(r_dir_403.body.is_empty(), "directory error page must fall back to empty 403");

  // In-root symlink pointing outside root configured as 404 error page -> blocked by confinement, empty 404
  #[cfg(unix)]
  {
    let r_sym_404 = send(&srv_conf, TestRequest::get("/nonexistent-symlink-check")).await;
    assert_eq!(r_sym_404.status, 404);
    assert!(r_sym_404.body.is_empty(), "symlink-escaped error page must fall back to empty 404, got: {:?}", r_sym_404.text());
    assert!(!r_sym_404.text().contains("SECRET_OUTSIDE"));
  }
  dispose(&ctx_conf).await;
}

#[cfg(feature = "acl")]
#[tokio::test]
async fn acl_early_request_entry_guard_blocks_before_global_hooks_and_options_star() {
  let (ctx, srv) = start_default().await;
  let pre_hits = Arc::new(AtomicUsize::new(0));
  let mw_hits = Arc::new(AtomicUsize::new(0));
  let pre_c = Arc::clone(&pre_hits);
  let mw_c = Arc::clone(&mw_hits);

  srv
    .pre_handler(&ctx, move |_req, _res| {
      let pre_c = Arc::clone(&pre_c);
      async move {
        pre_c.fetch_add(1, Ordering::SeqCst);
        Ok(None)
      }
    })
    .unwrap();
  srv
    .wrap(&ctx, move |_req, _res, next| {
      let mw_c = Arc::clone(&mw_c);
      async move {
        mw_c.fetch_add(1, Ordering::SeqCst);
        next.run().await
      }
    })
    .unwrap();

  let acl_disp = acl::register(&ctx, AclConfig { allowed_hosts: Some(AllowedHosts::List(vec!["app.example".into()])), deny_hosts: vec!["banned.example".into()] }).unwrap();

  text_route(&srv, &ctx, "GET", "/early", "early-ok");
  srv
    .on_with_options(&ctx, "GET", "/override", RouteOptions::new().with_allowed_hosts(AllowedHosts::List(vec!["override.example".into()])), |_req, res| async move {
      res.text("override-ok");
      Ok(())
    })
    .unwrap();

  // OPTIONS * allows globally allowed host and rejects banned/unlisted/missing/duplicate/malformed hosts
  let opt_ok = srv.inject(Request::options("*").with_header("host", "app.example")).await;
  assert_eq!(opt_ok.status, 204);
  assert!(opt_ok.headers.get("allow").is_some());

  pre_hits.store(0, Ordering::SeqCst);
  mw_hits.store(0, Ordering::SeqCst);
  for req in [
    Request::options("*").with_header("host", "banned.example"),
    Request::options("*").with_header("host", "other.example"),
    Request::options("*"),
    Request::options("*").with_header("host", "app.example").with_append_header("host", "app.example"),
    Request::options("*").with_header("host", "bad host!!"),
    Request::get("/early").with_header("host", "banned.example"),
    Request::get("/early"),
    Request::get("/early").with_header("host", "app.example").with_append_header("host", "evil.example"),
    Request::get("/early").with_header("host", "bad host!!"),
  ] {
    let r = srv.inject(req).await;
    assert_eq!(r.status, 404);
  }
  assert_eq!(pre_hits.load(Ordering::SeqCst), 0, "global pre_handler must not run for early-rejected hosts");
  assert_eq!(mw_hits.load(Ordering::SeqCst), 0, "global middleware must not run for early-rejected hosts");

  // Non-OPTIONS * valid non-denied host still reaches per-route allowed_hosts override
  let ov = srv.inject(Request::get("/override").with_header("host", "override.example")).await;
  assert_eq!(ov.status, 200);
  assert_eq!(pre_hits.load(Ordering::SeqCst), 1);
  assert_eq!(mw_hits.load(Ordering::SeqCst), 1);

  // Disposing ACL handle removes both early and route hooks
  acl_disp.dispose().await.unwrap();
  let after = srv.inject(Request::get("/early").with_header("host", "banned.example")).await;
  assert_eq!(after.status, 200);

  dispose(&ctx).await;
}

#[cfg(feature = "acl")]
#[tokio::test]
async fn native_per_route_allowed_hosts_without_acl_middleware() {
  let (ctx, srv) = start_default().await;

  // Single route with allowed_hosts (no acl::register installed)
  srv
    .on_with_options(&ctx, "GET", "/admin", RouteOptions::new().with_allowed_hosts(AllowedHosts::List(vec!["admin.internal".into()])), |_req, res| async move {
      res.text("admin-ok");
      Ok(())
    })
    .unwrap();

  // Chained routes on same path with different allowed_hosts
  srv
    .get(
      &ctx,
      "/chain",
      async_middleware(|_req, res, _next| async move {
        res.text("chain-a");
        Ok(None)
      }),
      RouteOptions::new().with_allowed_hosts(AllowedHosts::List(vec!["a.internal".into()])),
    )
    .unwrap();
  srv
    .get(
      &ctx,
      "/chain",
      async_middleware(|_req, res, _next| async move {
        res.text("chain-b");
        Ok(None)
      }),
      RouteOptions::new().with_allowed_hosts(AllowedHosts::List(vec!["b.internal".into()])),
    )
    .unwrap();

  // Fallback with allowed_hosts
  srv
    .prefix_fallback(
      &ctx,
      "/fb",
      async_middleware(|_req, res, _next| async move {
        res.status(200).text("fb-ok");
        Ok(None)
      }),
      RouteOptions::new().with_allowed_hosts(AllowedHosts::List(vec!["fb.internal".into()])),
    )
    .unwrap();

  // Single route enforcement + missing/duplicate Host rejection
  assert_eq!(send_get_hdr(&srv, "/admin", "host", "admin.internal").await.status, 200);
  assert_eq!(send_get_hdr(&srv, "/admin", "host", "public.example").await.status, 404);
  assert_eq!(srv.inject(Request::get("/admin")).await.status, 404);
  assert_eq!(srv.inject(Request::get("/admin").with_header("host", "admin.internal").with_append_header("host", "admin.internal")).await.status, 404);

  // OPTIONS and 405 must not leak methods to disallowed hosts
  let opt_allowed = send(&srv, TestRequest::options("/admin").header("host", "admin.internal")).await;
  assert_eq!(opt_allowed.status, 204);
  assert!(opt_allowed.header("allow").is_some());
  assert_eq!(send(&srv, TestRequest::options("/admin").header("host", "public.example")).await.status, 404);
  assert_eq!(send(&srv, TestRequest::post("/admin").header("host", "admin.internal")).await.status, 405);
  assert_eq!(send(&srv, TestRequest::post("/admin").header("host", "public.example")).await.status, 404);

  // Multi-route chain skips host-denied route and dispatches matching route
  let ca = send_get_hdr(&srv, "/chain", "host", "a.internal").await;
  assert_eq!((ca.status, ca.text().as_str()), (200, "chain-a"));
  let cb = send_get_hdr(&srv, "/chain", "host", "b.internal").await;
  assert_eq!((cb.status, cb.text().as_str()), (200, "chain-b"));
  assert_eq!(send_get_hdr(&srv, "/chain", "host", "c.internal").await.status, 404);

  // Fallback enforcement
  let fb_ok = send_get_hdr(&srv, "/fb/item", "host", "fb.internal").await;
  assert_eq!((fb_ok.status, fb_ok.text().as_str()), (200, "fb-ok"));
  assert_eq!(send_get_hdr(&srv, "/fb/item", "host", "public.example").await.status, 404);

  // RouteDescriptor serde round-trip preserves equality ignoring cached HostPatternSet
  #[cfg(feature = "json")]
  {
    let routes = srv.routes();
    let admin_desc = routes.iter().find(|d| d.pattern.full_pattern() == "/admin").unwrap();
    let rt: cordis_server::RouteDescriptor = serde_json::from_str(&serde_json::to_string(admin_desc).unwrap()).unwrap();
    assert_eq!(&rt, admin_desc);
  }

  dispose(&ctx).await;
}

#[cfg(all(feature = "acl", feature = "cors"))]
#[tokio::test]
async fn acl_global_allowlist_blocks_disallowed_hosts_before_cors_and_global_layers() {
  for cors_first in [true, false] {
    let (ctx, srv) = start_default().await;
    let pre_hits = Arc::new(AtomicUsize::new(0));
    let mw_hits = Arc::new(AtomicUsize::new(0));
    let pre_c = Arc::clone(&pre_hits);
    let mw_c = Arc::clone(&mw_hits);

    srv
      .pre_handler(&ctx, move |req, res| {
        let pre_c = Arc::clone(&pre_c);
        async move {
          pre_c.fetch_add(1, Ordering::SeqCst);
          if req.path() == "/pre-short-circuit" {
            res.text("bypassed-pre");
          }
          Ok(None)
        }
      })
      .unwrap();
    srv
      .wrap(&ctx, move |req, res, next| {
        let mw_c = Arc::clone(&mw_c);
        async move {
          mw_c.fetch_add(1, Ordering::SeqCst);
          if req.path() == "/mw-short-circuit" {
            res.text("bypassed-mw");
            return Ok(None);
          }
          next.run().await
        }
      })
      .unwrap();

    let acl_cfg = AclConfig { allowed_hosts: Some(AllowedHosts::List(vec!["app.example".into(), "::1".into()])), deny_hosts: vec!["banned.example".into()] };
    let cors_cfg = CorsConfig::default();
    if cors_first {
      cors::register(&ctx, cors_cfg).unwrap();
      acl::register(&ctx, acl_cfg).unwrap();
    } else {
      acl::register(&ctx, acl_cfg).unwrap();
      cors::register(&ctx, cors_cfg).unwrap();
    }

    text_route(&srv, &ctx, "GET", "/api", "api-ok");

    // Disallowed hosts must be rejected before CORS preflight, global pre-handlers, and global middlewares
    for req in [
      Request::options("/api").with_header("host", "evil.example").with_header("origin", "https://frontend.example").with_header("access-control-request-method", "GET"),
      Request::get("/pre-short-circuit").with_header("host", "evil.example").with_header("origin", "https://frontend.example"),
      Request::get("/mw-short-circuit").with_header("host", "evil.example").with_header("origin", "https://frontend.example"),
      Request::get("/api").with_header("host", "evil.example").with_header("origin", "https://frontend.example"),
      Request::get("/api").with_header("host", "banned.example"),
      Request::get("/api"),
    ] {
      let r = srv.inject(req).await;
      assert_eq!(r.status, 404, "cors_first={cors_first}");
      assert!(r.headers.get("access-control-allow-origin").is_none(), "CORS header leaked (cors_first={cors_first})");
      assert!(r.headers.get("access-control-allow-methods").is_none(), "CORS preflight header leaked (cors_first={cors_first})");
    }
    assert_eq!(pre_hits.load(Ordering::SeqCst), 0, "global pre_handler must not run for disallowed hosts (cors_first={cors_first})");
    assert_eq!(mw_hits.load(Ordering::SeqCst), 0, "global middleware must not run for disallowed hosts (cors_first={cors_first})");

    // Allowed hosts (including host:port and IPv6) work normally with CORS preflight, global layers, and routes
    let preflight =
      srv.inject(Request::options("/api").with_header("host", "app.example:8080").with_header("origin", "https://frontend.example").with_header("access-control-request-method", "GET")).await;
    assert_eq!(preflight.status, 204);
    assert_eq!(preflight.headers.get("access-control-allow-origin"), Some("*"));

    let ok_domain = srv.inject(Request::get("/api").with_header("host", "app.example").with_header("origin", "https://frontend.example")).await;
    assert_eq!(ok_domain.status, 200);
    assert_eq!(ok_domain.body.as_bytes(), Some(&b"api-ok"[..]));
    assert_eq!(ok_domain.headers.get("access-control-allow-origin"), Some("*"));
    assert_eq!(pre_hits.load(Ordering::SeqCst), 1);
    assert_eq!(mw_hits.load(Ordering::SeqCst), 1);

    let ok_ipv6 = srv.inject(Request::get("/api").with_header("host", "[::1]:8080")).await;
    assert_eq!(ok_ipv6.status, 200);
    assert_eq!(ok_ipv6.body.as_bytes(), Some(&b"api-ok"[..]));

    dispose(&ctx).await;
  }
}

#[cfg(all(feature = "acl", feature = "cors"))]
#[tokio::test]
async fn acl_per_route_override_still_blocks_disallowed_hosts_on_non_matching_routes_and_cors() {
  let (ctx, srv) = start_default().await;
  let pre_hits = Arc::new(AtomicUsize::new(0));
  let mw_hits = Arc::new(AtomicUsize::new(0));
  let pre_c = Arc::clone(&pre_hits);
  let mw_c = Arc::clone(&mw_hits);

  srv
    .pre_handler(&ctx, move |_req, _res| {
      let pre_c = Arc::clone(&pre_c);
      async move {
        pre_c.fetch_add(1, Ordering::SeqCst);
        Ok(None)
      }
    })
    .unwrap();
  srv
    .wrap(&ctx, move |_req, _res, next| {
      let mw_c = Arc::clone(&mw_c);
      async move {
        mw_c.fetch_add(1, Ordering::SeqCst);
        next.run().await
      }
    })
    .unwrap();

  // Register CORS before ACL to verify ACL still executes first
  cors::register(&ctx, CorsConfig::default()).unwrap();
  acl::register(&ctx, AclConfig { allowed_hosts: Some(AllowedHosts::List(vec!["app.example".into()])), deny_hosts: vec!["banned.example".into()] }).unwrap();

  text_route(&srv, &ctx, "GET", "/default", "default-ok");
  srv
    .on_with_options(&ctx, "POST", "/override", RouteOptions::new().with_allowed_hosts(AllowedHosts::List(vec!["override.example".into()])), |_req, res| async move {
      res.text("override-ok");
      Ok(())
    })
    .unwrap();
  srv
    .on_with_options(&ctx, "GET", "/public", RouteOptions::new().with_allowed_hosts(AllowedHosts::Any), |_req, res| async move {
      res.text("public-ok");
      Ok(())
    })
    .unwrap();
  srv
    .prefix_fallback(
      &ctx,
      "/fb",
      async_middleware(|_req, res, _next| async move {
        res.status(200).text("fb-ok");
        Ok(None)
      }),
      RouteOptions::new().with_allowed_hosts(AllowedHosts::List(vec!["fb.internal".into()])),
    )
    .unwrap();

  // Disallowed hosts and hosts only allowed on other routes must be rejected before CORS and global hooks
  for req in [
    Request::options("/default").with_header("host", "evil.example").with_header("origin", "https://frontend.example").with_header("access-control-request-method", "GET"),
    Request::options("/override").with_header("host", "evil.example").with_header("origin", "https://frontend.example").with_header("access-control-request-method", "POST"),
    Request::options("/default").with_header("host", "override.example").with_header("origin", "https://frontend.example").with_header("access-control-request-method", "GET"),
    Request::options("*").with_header("host", "override.example").with_header("origin", "https://frontend.example").with_header("access-control-request-method", "GET"),
    Request::get("/default").with_header("host", "override.example").with_header("origin", "https://frontend.example"),
    Request::get("/nonexistent").with_header("host", "override.example").with_header("origin", "https://frontend.example"),
    Request::get("/fb/item").with_header("host", "evil.example").with_header("origin", "https://frontend.example"),
    Request::get("/public").with_header("host", "banned.example").with_header("origin", "https://frontend.example"),
    Request::options("/public").with_header("host", "banned.example").with_header("origin", "https://frontend.example").with_header("access-control-request-method", "GET"),
  ] {
    let r = srv.inject(req).await;
    assert_eq!(r.status, 404);
    assert!(r.headers.get("access-control-allow-origin").is_none(), "CORS header must not be returned for rejected host");
  }
  assert_eq!(pre_hits.load(Ordering::SeqCst), 0, "global pre_handler must not run for rejected hosts");
  assert_eq!(mw_hits.load(Ordering::SeqCst), 0, "global middleware must not run for rejected hosts");

  // Legitimate per-route override works for both CORS preflight and actual request
  let ov_preflight =
    srv.inject(Request::options("/override").with_header("host", "override.example").with_header("origin", "https://frontend.example").with_header("access-control-request-method", "POST")).await;
  assert_eq!(ov_preflight.status, 204);
  assert_eq!(ov_preflight.headers.get("access-control-allow-origin"), Some("*"));

  let ov_post = srv.inject(Request::post("/override").with_header("host", "override.example").with_header("origin", "https://frontend.example")).await;
  assert_eq!(ov_post.status, 200);
  assert_eq!(ov_post.body.as_bytes(), Some(&b"override-ok"[..]));
  assert_eq!(ov_post.headers.get("access-control-allow-origin"), Some("*"));
  assert_eq!(pre_hits.load(Ordering::SeqCst), 1);
  assert_eq!(mw_hits.load(Ordering::SeqCst), 1);

  // Per-route fallback override and global allowlist continue to work normally
  let fb_ok = srv.inject(Request::get("/fb/item").with_header("host", "fb.internal")).await;
  assert_eq!(fb_ok.status, 200);
  assert_eq!(fb_ok.body.as_bytes(), Some(&b"fb-ok"[..]));

  let def_ok = srv.inject(Request::get("/default").with_header("host", "app.example")).await;
  assert_eq!(def_ok.status, 200);
  assert_eq!(def_ok.body.as_bytes(), Some(&b"default-ok"[..]));

  dispose(&ctx).await;
}

#[tokio::test]
async fn server_request_event_wraps_downstream_dispatch_in_onion_order() {
  let (ctx, srv) = start_no_comp().await;
  let log: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));
  let push = |l: &Arc<Mutex<Vec<&'static str>>>, s: &'static str| l.lock().unwrap().push(s);

  let (l_req, l_pre, l_mw, l_route, l_fb, l_send) = (Arc::clone(&log), Arc::clone(&log), Arc::clone(&log), Arc::clone(&log), Arc::clone(&log), Arc::clone(&log));
  let _req_hook = on_cascade::<ServerRequestEvent, _, _>(&ctx, move |p, next| {
    let l_req = Arc::clone(&l_req);
    async move {
      if p.req.header("x-short-unfinalized").is_some() {
        push(&l_req, "req:short");
        return Ok(Ok(()));
      }
      push(&l_req, "req:before");
      let out = next().await;
      match out {
        Ok(Ok(())) => {
          let st = p.res.status_code();
          p.res.set_header("x-after-status", st.to_string());
          p.res.set_header("x-wrapped", "yes");
          push(&l_req, "req:after");
          Ok(Ok(()))
        }
        Ok(Err(err)) => {
          push(&l_req, "req:err");
          if p.req.header("x-recover").is_some() {
            p.res.status(200).set_header("x-recovered", "1").text("recovered");
            Ok(Ok(()))
          } else {
            let err = match err {
              ServerError::Http(e) => e.with_header("x-saw-err", "1").into(),
              other => other,
            };
            Ok(Err(err))
          }
        }
        Err(e) => Err(e),
      }
    }
  });

  srv
    .pre_handler(&ctx, move |_, _| {
      let l_pre = Arc::clone(&l_pre);
      async move {
        push(&l_pre, "pre");
        Ok(None)
      }
    })
    .unwrap();
  srv
    .wrap(&ctx, move |_, _, next| {
      let l_mw = Arc::clone(&l_mw);
      async move {
        push(&l_mw, "mw:before");
        let r = next.run().await;
        push(&l_mw, "mw:after");
        r
      }
    })
    .unwrap();
  srv
    .on_send(&ctx, move |_, res| {
      let l_send = Arc::clone(&l_send);
      async move {
        push(&l_send, "on_send");
        res.with_headers(|h| {
          if h.get("x-wrapped") == Some("yes") {
            h.set_str("x-on-send", "saw-wrap");
          }
        });
        Ok(())
      }
    })
    .unwrap();
  get_sync(&srv, &ctx, "/ok", move |_, res| {
    push(&l_route, "route");
    res.status(201).text("created");
    Ok(())
  });
  get_sync(&srv, &ctx, "/fail", |_, _| Err(HttpError::new(500, Some("boom")).into()));
  srv
    .fallback_async(&ctx, move |_, res| {
      let l_fb = Arc::clone(&l_fb);
      async move {
        push(&l_fb, "fallback");
        res.status(404).text("fb");
        Ok(())
      }
    })
    .unwrap();

  // 1. Strict onion order + post-next() status inspection and header mutation (live HTTP + inject).
  let live = send_get(&srv, "/ok").await;
  assert_eq!((live.status, live.text().as_str()), (201, "created"));
  assert_eq!(live.header("x-after-status").as_deref(), Some("201"));
  assert_eq!(live.header("x-wrapped").as_deref(), Some("yes"));
  assert_eq!(live.header("x-on-send").as_deref(), Some("saw-wrap"));
  assert_eq!(*log.lock().unwrap(), vec!["req:before", "pre", "mw:before", "route", "mw:after", "req:after", "on_send"]);

  log.lock().unwrap().clear();
  let inj = srv.inject(Request::get("/ok")).await;
  assert_eq!(inj.status, 201);
  assert_eq!((inj.headers.get("x-after-status"), inj.headers.get("x-wrapped"), inj.headers.get("x-on-send")), (Some("201"), Some("yes"), Some("saw-wrap")));
  assert_eq!(inj.into_text().await.unwrap(), "created");
  assert_eq!(*log.lock().unwrap(), vec!["req:before", "pre", "mw:before", "route", "mw:after", "req:after", "on_send"]);

  // 2. Omitting next().await without finalizing p.res skips pre-handlers, middlewares, routes, and fallbacks while running on_send.
  log.lock().unwrap().clear();
  let sc = srv.inject(Request::get("/missing").with_header("x-short-unfinalized", "1")).await;
  assert_eq!((sc.status, sc.into_text().await.unwrap().as_str()), (200, ""));
  assert_eq!(*log.lock().unwrap(), vec!["req:short", "on_send"]);

  // 3. Error catch & propagation vs recovery via ServerRequestEvent.
  log.lock().unwrap().clear();
  let err_prop = send_get(&srv, "/fail").await;
  assert_eq!((err_prop.status, err_prop.header("x-saw-err").as_deref()), (500, Some("1")));
  assert_eq!(*log.lock().unwrap(), vec!["req:before", "pre", "mw:before", "mw:after", "req:err", "on_send"]);

  log.lock().unwrap().clear();
  let err_rec = send_get_hdr(&srv, "/fail", "x-recover", "1").await;
  assert_eq!((err_rec.status, err_rec.text().as_str(), err_rec.header("x-recovered").as_deref()), (200, "recovered", Some("1")));
  assert_eq!(*log.lock().unwrap(), vec!["req:before", "pre", "mw:before", "mw:after", "req:err", "on_send"]);

  dispose(&ctx).await;
}

#[tokio::test(start_paused = true)]
async fn server_request_event_pauses_deadline_for_route_timeout_override_without_global_hooks() {
  let (ctx, srv) = in_mem(ServerConfig { request_timeout_ms: 40, ..no_comp_cfg() });
  let (entered, release) = gate();
  let _hook = on_cascade::<ServerRequestEvent, _, _>(&ctx, |p, next| async move {
    let out = next().await;
    if matches!(out, Ok(Ok(()))) {
      p.res.set_header("x-after-override", "1");
    }
    out
  });
  gated_route(&srv, &ctx, "/unlimited", RouteOptions::new().with_timeout_ms(0), Arc::clone(&entered), Arc::clone(&release), "ok-after-pause");

  let srv_c = srv.clone();
  let task = tokio::spawn(async move { srv_c.inject(Request::get("/unlimited")).await });
  timed(entered.notified(), "unlimited route did not start").await;
  tokio::time::advance(Duration::from_millis(100)).await;
  assert!(!task.is_finished(), "route timeout override must pause outer ServerRequestEvent deadline");
  release.notify_one();
  let resp = timed(task, "unlimited route completion").await.unwrap();
  assert_eq!((resp.status, resp.headers.get("x-after-override")), (200, Some("1")));
  assert_eq!(resp.into_text().await.unwrap(), "ok-after-pause");
  dispose(&ctx).await;
}

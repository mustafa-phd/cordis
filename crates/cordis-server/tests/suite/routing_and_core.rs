use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use crate::common::{TestRequest, send, start_server};
use cordis_core::Context;
use cordis_server::http::{format_http_date, is_fresh};
use cordis_server::{
  BodyLimit, CompressionConfig, ErrorFormat, FinalizedBody, Headers, HttpError, HttpRequestEnvelope, HttpResponseData, HttpResponseEnvelope, Request, RouteOptions, RoutePatternDescriptor, Server,
  ServerConfig, ServerError, ServerErrorEvent, ServerIntercept, ServerRequestEvent, ServerRouteCheckEvent, ServerRouteRequestEvent,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

// ---------------------------------------------------------------------------
// Core routing, fallbacks, prefixes, timeouts, WASM routes, graceful close
// ---------------------------------------------------------------------------

#[tokio::test]
async fn routing_params_wildcards_chaining_and_disposal() {
  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;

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

  let r = send(&server, TestRequest::get("/users/a%20b?tab=profile")).await;
  assert_eq!(r.status, 200);
  assert_eq!(r.headers().get("x-mw").as_deref(), Some("passed"));
  assert_eq!(r.text(), "user=a b;tab=profile");

  let head = send(&server, TestRequest::new("HEAD", "/users/42")).await;
  assert_eq!(head.status, 200);
  assert!(head.body.is_empty());

  let wc = send(&server, TestRequest::get("/files/docs/a/b.txt")).await;
  assert_eq!(wc.status, 200);
  assert_eq!(wc.text(), "docs/a/b.txt");

  let nf = send(&server, TestRequest::get("/missing")).await;
  assert_eq!(nf.status, 404);

  route.dispose();
  let after = send(&server, TestRequest::get("/users/1")).await;
  assert_eq!(after.status, 404);

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn wasm_routes_and_graceful_closing_503() {
  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;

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

  let wt = send(&server, TestRequest::get("/wasm-typed/hello")).await;
  assert_eq!(wt.status, 200);
  assert_eq!(wt.headers().get("x-wasm").as_deref(), Some("typed"));
  assert_eq!(wt.body, b"hello");

  let wb = send(&server, TestRequest::post("/wasm-bin").body(b"binary-echo".to_vec())).await;
  assert_eq!(wb.status, 200);
  assert_eq!(wb.body, b"binary-echo");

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
      let resp = send(&server, TestRequest::get("/wasm-typed/x")).await;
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

  for method in ["POST", "PUT", "DELETE"] {
    let r = send(&server, TestRequest::new(method, "/items")).await;
    assert_eq!(r.status, 405);
    assert_eq!(r.headers().get("allow").as_deref(), Some("GET, HEAD"));
    assert_eq!(r.headers().get("content-type").as_deref(), Some("application/problem+json"));
  }

  let multi = send(&server, TestRequest::new("DELETE", "/multi")).await;
  assert_eq!(multi.status, 405);
  assert_eq!(multi.headers().get("allow").as_deref(), Some("GET, HEAD, POST"));

  let any = send(&server, TestRequest::new("PATCH", "/any")).await;
  assert_eq!(any.status, 200);

  let nf = send(&server, TestRequest::post("/unknown")).await;
  assert_eq!(nf.status, 404);
  assert!(nf.headers().get("allow").is_none());

  #[cfg(feature = "acl")]
  {
    use cordis_server::acl::{self, AclConfig, AllowedHosts};
    let acl_ctx = Context::new();
    let acl_server = start_server(&acl_ctx, ServerConfig::default()).await;
    acl::register(&acl_ctx, AclConfig { allowed_hosts: Some(AllowedHosts::List(vec!["allowed.example".into()])), deny_hosts: vec![] }).unwrap();
    acl_server.get(&acl_ctx, "/private", Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "ok"))) })), RouteOptions::new()).unwrap();

    let blocked = send(&acl_server, TestRequest::post("/private").header("host", "evil.example")).await;
    assert_eq!(blocked.status, 404);
    assert!(blocked.headers().get("allow").is_none());

    let allowed = send(&acl_server, TestRequest::post("/private").header("host", "allowed.example")).await;
    assert_eq!(allowed.status, 405);
    assert_eq!(allowed.headers().get("allow").as_deref(), Some("GET, HEAD"));

    acl_ctx.fiber().dispose().await.unwrap();
  }

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn per_route_timeout_ms_overrides_server_default_and_middleware() {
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

  let srv_rel = server.clone();
  let rel_task = tokio::spawn(async move { send(&srv_rel, TestRequest::get("/relaxed")).await });
  relaxed_entered.notified().await;
  assert_eq!(send(&server, TestRequest::get("/default-slow")).await.status, 408);
  relaxed_release.notify_one();
  let r_relaxed = rel_task.await.unwrap();
  assert_eq!(r_relaxed.status, 200);
  assert_eq!(r_relaxed.text(), "relaxed-ok");

  let srv_unl = server.clone();
  let unl_task = tokio::spawn(async move { send(&srv_unl, TestRequest::get("/unlimited")).await });
  unlim_entered.notified().await;
  assert_eq!(send(&server, TestRequest::get("/default-slow")).await.status, 408);
  unlim_release.notify_one();
  let r_unlim = unl_task.await.unwrap();
  assert_eq!(r_unlim.status, 200);
  assert_eq!(r_unlim.text(), "unlimited-ok");

  let r_mw = send(&server, TestRequest::get("/unlimited").header("x-slow-mw", "1")).await;
  assert_eq!(r_mw.status, 408);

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

  server.get(&ctx, "/fallthrough", Arc::new(|_, _, next| Box::pin(async move { next().await })), RouteOptions::new()).unwrap();
  server.get(&ctx, "/api/only-get", Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "ok"))) })), RouteOptions::new()).unwrap();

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

  let wasm_group = server.group(&ctx, "/wasm-scope");
  let _wasm_fb = wasm_group
    .fallback_typed_wasm(Arc::new(|env: HttpRequestEnvelope| {
      Box::pin(
        async move { Ok(HttpResponseEnvelope { status: 404, status_text: "Not Found".into(), headers: vec![("x-wasm-fb".into(), "1".into())], body: format!("wasm-fb:{}", env.path).into_bytes() }) },
      )
    }))
    .unwrap();

  let r_v1 = send(&server, TestRequest::get("/api/v1/missing")).await;
  assert_eq!(r_v1.status, 404);
  assert_eq!(r_v1.text(), "v1-fb:/api/v1/missing");
  assert_eq!(r_v1.headers().get("x-api-pre").as_deref(), Some("yes"));
  assert_eq!(r_v1.headers().get("x-api-send").as_deref(), Some("yes"));

  let r_pass = send(&server, TestRequest::get("/api/v1/pass")).await;
  assert_eq!(r_pass.status, 404);
  assert_eq!(r_pass.text(), "api-fb:/api/v1/pass");

  let r_seg = send(&server, TestRequest::get("/api-other")).await;
  assert_eq!(r_seg.status, 404);
  assert_eq!(r_seg.text(), "root-fb:/api-other");
  assert!(r_seg.headers().has("x-request-id"));
  assert_eq!(r_seg.headers().get("x-content-type-options").as_deref(), Some("nosniff"));

  let r_200 = send(&server, TestRequest::get("/custom-ok")).await;
  assert_eq!(r_200.status, 200);
  assert_eq!(r_200.text(), "custom-200");

  let r_ft = send(&server, TestRequest::get("/fallthrough")).await;
  assert_eq!(r_ft.status, 404);
  assert_eq!(r_ft.text(), "root-fb:/fallthrough");

  let r_405 = send(&server, TestRequest::post("/api/only-get")).await;
  assert_eq!(r_405.status, 405);
  assert_eq!(r_405.headers().get("allow").as_deref(), Some("GET, HEAD"));

  let r_wasm = send(&server, TestRequest::get("/wasm-scope/anything")).await;
  assert_eq!(r_wasm.status, 404);
  assert_eq!(r_wasm.headers().get("x-wasm-fb").as_deref(), Some("1"));
  assert_eq!(r_wasm.text(), "wasm-fb:/wasm-scope/anything");

  v1_fb.dispose();
  let r_after_dispose = send(&server, TestRequest::get("/api/v1/missing")).await;
  assert_eq!(r_after_dispose.status, 404);
  assert_eq!(r_after_dispose.text(), "api-fb:/api/v1/missing");

  assert_eq!(server.routes().len(), 2);
  assert_eq!(server.http_routes().len(), 2);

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

// ---------------------------------------------------------------------------
// Headers, dynamic route unregistration, request targets, method routing
// ---------------------------------------------------------------------------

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

  h.set("Set-Cookie", "only=1");
  assert_eq!(h.get_all("set-cookie"), vec!["only=1"]);
  assert_eq!(h.get("set-cookie").as_deref(), Some("only=1"));

  h.set("X-Clean", "ok\r\nX-Injected: evil\0\tend");
  assert_eq!(h.get("x-clean").as_deref(), Some("okX-Injected: evil\tend"));
  h.append("X-Clean", "second\r\nline\0");
  assert_eq!(h.get_all("x-clean"), vec!["okX-Injected: evil\tend", "secondline"]);

  h.set("bad\r\nname", "value");
  h.append("bad\0name", "value");
  h.set("", "value");
  assert!(!h.has("bad\r\nname"));
  assert!(!h.has("bad\0name"));
  assert!(!h.has(""));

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

  let w1 = server.get(&ctx, "/files/*rest", make_step("w1", false), RouteOptions::new()).unwrap();
  let w2 = server.get(&ctx, "/files/*rest", make_step("w2", false), RouteOptions::new()).unwrap();
  let w3 = server.get(&ctx, "/files/*rest", make_step("w3", true), RouteOptions::new()).unwrap();

  w2.dispose();
  let resp = send(&server, TestRequest::get("/files/a/b")).await;
  assert_eq!(resp.status(), 200);
  assert_eq!(resp.headers().get_all("x-trace"), vec!["w1", "w3"]);
  w1.dispose();
  w3.dispose();

  let root1 = server.prefix_fallback(&ctx, "/", make_step("root1", true), RouteOptions::new()).unwrap();
  let root2 = server.prefix_fallback(&ctx, "/", make_step("root2", false), RouteOptions::new()).unwrap();
  let api1 = server.prefix_fallback(&ctx, "/api", make_step("api1", false), RouteOptions::new()).unwrap();
  let api2 = server.prefix_fallback(&ctx, "/api", make_step("api2", false), RouteOptions::new()).unwrap();
  let api3 = server.prefix_fallback(&ctx, "/api", make_step("api3", false), RouteOptions::new()).unwrap();

  let resp = send(&server, TestRequest::get("/api/v1/test")).await;
  assert_eq!(resp.status(), 404);
  assert_eq!(resp.text(), "root1");
  assert_eq!(resp.headers().get_all("x-trace"), vec!["api3", "api2", "api1", "root2", "root1"]);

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

  for (method, target) in bad_cases {
    let resp = send(&server, TestRequest::new(method, target)).await;
    assert_eq!(resp.status(), 400, "TCP expected 400 for {method} {target}");
  }

  for (method, target) in bad_cases {
    let resp = server.inject(Request::new(method, target, Headers::new(), None, BodyLimit::default())).await;
    assert_eq!(resp.status, 400, "inject expected 400 for {method} {target}");
  }

  let tcp_ok = send(&server, TestRequest::get("/%41/../b?x=%7e")).await;
  assert_eq!(tcp_ok.status(), 200);
  assert_eq!(tcp_ok.text(), "GET /%41/../b?x=%7e");

  let inj_ok = server.inject(Request::new("GET", "/%41/../b?x=%7e", Headers::new(), None, BodyLimit::default())).await;
  assert_eq!(inj_ok.status, 200);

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

// ---------------------------------------------------------------------------
// HTTP date/freshness, hot paths, radix tree, route groups
// ---------------------------------------------------------------------------

#[test]
fn http_date_formatting_and_rfc9110_is_fresh() {
  assert_eq!(format_http_date(0).as_deref(), Some("Thu, 01 Jan 1970 00:00:00 GMT"));
  assert_eq!(format_http_date(1_700_000_000).as_deref(), Some("Tue, 14 Nov 2023 22:13:20 GMT"));
  assert_eq!(format_http_date(253_402_300_799).as_deref(), Some("Fri, 31 Dec 9999 23:59:59 GMT"));
  assert!(format_http_date(253_402_300_800).is_none());

  let mtime_secs: i64 = 1_700_000_000;
  let mtime_ms = mtime_secs * 1000 + 750;

  let mut h_eq = Headers::new();
  h_eq.set("if-modified-since", "Tue, 14 Nov 2023 22:13:20 GMT");
  assert!(is_fresh(&h_eq, None, Some(mtime_ms)));

  let mut h_newer = Headers::new();
  h_newer.set("if-modified-since", "Wed, 15 Nov 2023 00:00:00 GMT");
  assert!(is_fresh(&h_newer, None, Some(mtime_ms)));

  let mut h_older = Headers::new();
  h_older.set("if-modified-since", "Tue, 14 Nov 2023 22:13:19 GMT");
  assert!(!is_fresh(&h_older, None, Some(mtime_ms)));

  let mut h_bad = Headers::new();
  h_bad.set("if-modified-since", "not-a-valid-http-date");
  assert!(!is_fresh(&h_bad, None, Some(mtime_ms)));

  let mut h_asctime = Headers::new();
  h_asctime.set("if-modified-since", "Tue Nov 14 22:13:20 2023");
  assert!(is_fresh(&h_asctime, None, Some(mtime_ms)));

  let mut h_inm = Headers::new();
  h_inm.set("if-none-match", "\"different\"");
  h_inm.set("if-modified-since", "Wed, 15 Nov 2023 00:00:00 GMT");
  assert!(!is_fresh(&h_inm, Some("\"actual\""), Some(mtime_ms)));
}

#[tokio::test]
async fn live_payload_fast_path_and_route_matching_edge_cases() {
  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig { compression: CompressionConfig::disabled(), ..ServerConfig::default() }).await;

  server
    .get_async(&ctx, "/static/ping", |req, res| async move {
      let body = req.bytes().await?;
      assert!(body.is_empty());
      res.text("pong");
      Ok(())
    })
    .unwrap();

  server
    .post_async(&ctx, "/echo", |req, res| async move {
      let body = req.bytes().await?;
      res.bytes(body);
      Ok(())
    })
    .unwrap();

  server
    .on_with_options(&ctx, "POST", "/limited", RouteOptions::new().with_body_limit(BodyLimit::Bytes(8)), |req, res| async move {
      let body = req.bytes().await?;
      res.bytes(body);
      Ok(())
    })
    .unwrap();

  server
    .get_async(&ctx, "/users/:id/files/*path", |req, res| async move {
      let id = req.param("id").unwrap_or_default();
      let path = req.param("path").unwrap_or_default();
      let wc = req.params().wildcard.clone().unwrap_or_default();
      assert_eq!(path, wc);
      res.text(format!("{id}|{path}"));
      Ok(())
    })
    .unwrap();

  let r = send(&server, TestRequest::get("/static/ping")).await;
  assert_eq!(r.status, 200);
  assert_eq!(r.body(), b"pong");

  let r = send(&server, TestRequest::post("/echo").body(b"".as_slice())).await;
  assert_eq!(r.status, 200);
  assert!(r.body().is_empty());

  let r = send(&server, TestRequest::post("/echo").body(b"hello-fast-path".as_slice())).await;
  assert_eq!(r.status, 200);
  assert_eq!(r.body(), b"hello-fast-path");

  let r = send(&server, TestRequest::post("/limited").body(b"123456789".as_slice())).await;
  assert_eq!(r.status, 413);

  let r = send(&server, TestRequest::get("/users/alice%20smith/files/a//b%20c/d.txt")).await;
  assert_eq!(r.status, 200);
  assert_eq!(r.body(), b"alice smith|a/b c/d.txt");

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn hot_path_zero_hooks_vs_hooked_events_and_timeout_enforcement() {
  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig { compression: CompressionConfig::disabled(), request_timeout_ms: 60, ..ServerConfig::default() }).await;

  server
    .get_async(&ctx, "/health", |req, res| async move {
      let peer = req.remote_addr().unwrap_or("none");
      assert_eq!(req.remote_addr().unwrap_or("none"), peer);
      res.text(format!("{}|{}|{}", req.path(), req.url(), peer));
      Ok(())
    })
    .unwrap();

  server
    .on_with_options(&ctx, "GET", "/slow-default", RouteOptions::new(), |_req, _res| async move {
      std::future::pending::<()>().await;
      Ok(())
    })
    .unwrap();

  server
    .on_with_options(&ctx, "GET", "/slow-override", RouteOptions::new().with_timeout_ms(25), |_req, _res| async move {
      std::future::pending::<()>().await;
      Ok(())
    })
    .unwrap();

  let r1 = send(&server, TestRequest::get("/health").header("x-request-id", "rid-fast-1")).await;
  assert_eq!(r1.status, 200);
  assert_eq!(r1.headers().get("x-request-id").as_deref(), Some("rid-fast-1"));
  assert_eq!(r1.text(), "/health|/health|127.0.0.1");

  let r2 = send(&server, TestRequest::get("/health?k=v&n=2")).await;
  assert_eq!(r2.status, 200);
  assert_eq!(r2.text(), "/health|/health?k=v&n=2|127.0.0.1");

  let t1 = server.inject(Request::new("GET", "/slow-default", Headers::new(), None, BodyLimit::default())).await;
  assert_eq!(t1.status, 408);
  let t2 = server.inject(Request::new("GET", "/slow-override", Headers::new(), None, BodyLimit::default())).await;
  assert_eq!(t2.status, 408);

  let ctx0 = Context::new();
  let srv0 = Server::new_in_memory(&ctx0, ServerConfig { request_timeout_ms: 0, compression: CompressionConfig::disabled(), ..ServerConfig::default() }).unwrap();
  srv0
    .get_async(&ctx0, "/ping", |_req, res| async move {
      res.text("ok");
      Ok(())
    })
    .unwrap();
  let r0 = srv0.inject(Request::new("GET", "/ping", Headers::new(), None, BodyLimit::default())).await;
  assert_eq!(r0.status, 200);
  ctx0.fiber().dispose().await.unwrap();

  let hits = Arc::new(AtomicUsize::new(0));
  let h_req = Arc::clone(&hits);
  let d_req = ctx
    .events()
    .on_cascade_async::<ServerRequestEvent, _>(
      move |p, next| {
        let h_req = Arc::clone(&h_req);
        Box::pin(async move {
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
        })
      },
      Default::default(),
    )
    .unwrap();

  let d_check = ctx.events().on::<ServerRouteCheckEvent, _>(|p| Ok((p.req.header("x-skip-route").as_deref() == Some("1")).then_some(true)), Default::default()).unwrap();

  let d_route = ctx
    .events()
    .on_cascade_async::<ServerRouteRequestEvent, _>(
      |p, next| {
        Box::pin(async move {
          p.res.set_header("x-route-hook", "ran");
          next().await
        })
      },
      Default::default(),
    )
    .unwrap();

  let hooked = send(&server, TestRequest::get("/health")).await;
  assert_eq!(hooked.status, 200);
  assert_eq!(hooked.headers().get("x-req-hook").as_deref(), Some("ran"));
  assert_eq!(hooked.headers().get("x-route-hook").as_deref(), Some("ran"));
  assert_eq!(hits.load(Ordering::Relaxed), 1);

  let sc = send(&server, TestRequest::get("/health").header("x-short-circuit", "1")).await;
  assert_eq!(sc.status, 202);
  assert_eq!(sc.text(), "short-circuited");
  assert!(sc.headers().get("x-route-hook").is_none());

  let mut hang_h = Headers::new();
  hang_h.set("x-hang-req-hook", "1");
  let hung = server.inject(Request::new("GET", "/health", hang_h, None, BodyLimit::default())).await;
  assert_eq!(hung.status, 408);

  let skipped = send(&server, TestRequest::get("/health").header("x-skip-route", "1")).await;
  assert_eq!(skipped.status, 404);
  assert!(skipped.headers().get("x-route-hook").is_none());

  d_req.dispose().await.unwrap();
  d_check.dispose().await.unwrap();
  d_route.dispose().await.unwrap();

  let after = send(&server, TestRequest::get("/health")).await;
  assert_eq!(after.status, 200);
  assert!(after.headers().get("x-req-hook").is_none());
  assert!(after.headers().get("x-route-hook").is_none());

  ctx.fiber().dispose().await.unwrap();
}

#[test]
fn headers_single_and_multi_value_borrowed_and_joined_semantics() {
  let mut h = Headers::new();
  assert!(h.get("x-missing").is_none());
  assert!(h.get_first("x-missing").is_none());
  assert!(h.get_all("x-missing").is_empty());

  h.set("X-Single", "alpha");
  assert_eq!(h.get_first("x-single"), Some("alpha"));
  assert_eq!(h.get("X-SINGLE").as_deref(), Some("alpha"));
  assert_eq!(h.get_all("x-single"), vec!["alpha"]);

  h.append("X-Multi", "first");
  h.append("x-multi", "second");
  h.append("X-MULTI", "third");
  assert_eq!(h.get_first("x-multi"), Some("first"));
  assert_eq!(h.get("x-multi").as_deref(), Some("first, second, third"));
  assert_eq!(h.get_all("x-multi"), vec!["first", "second", "third"]);

  let req = Request::new("GET", "/test?a=1", h.clone(), None, BodyLimit::default());
  assert_eq!(req.header("x-single").as_deref(), Some("alpha"));
  assert_eq!(req.header("x-multi").as_deref(), Some("first, second, third"));
  assert!(req.header("x-missing").is_none());
  assert_eq!(req.path(), "/test");
  assert_eq!(req.url(), "/test?a=1");

  let mut cond = Headers::new();
  cond.append("if-none-match", "\"a\"");
  cond.append("if-none-match", "\"b\"");
  assert!(is_fresh(&cond, Some("\"b\""), None));
  assert!(!is_fresh(&cond, Some("\"c\""), None));
}

#[tokio::test]
async fn request_target_validation_on_inject_and_live_http() {
  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig { compression: CompressionConfig::disabled(), ..ServerConfig::default() }).await;

  server
    .all_async(&ctx, "/*rest", |req, res| async move {
      res.text(format!("{}|{}|{}", req.method(), req.path(), req.url()));
      Ok(())
    })
    .unwrap();

  for (method, target) in [("GET", ""), ("GET", "/bad%2g"), ("GET", "/has#fragment"), ("GET", "*"), ("GET", "no-leading-slash"), ("POST", "/a\\b")] {
    let req = Request::new(method, target, Headers::new(), None, BodyLimit::default());
    assert!(!req.has_valid_target(), "expected invalid target for {method} {target:?}");
    let inj = server.inject(req).await;
    assert_eq!(inj.status, 400, "inject expected 400 for {method} {target:?}");
    if !target.is_empty() {
      let live = send(&server, TestRequest::new(method, target)).await;
      assert_eq!(live.status, 400, "live HTTP expected 400 for {method} {target:?}");
    }
  }

  let valid_req = Request::new("GET", "/ok/path?foo=bar", Headers::new(), None, BodyLimit::default());
  assert!(valid_req.has_valid_target());
  assert_eq!(valid_req.path(), "/ok/path");
  assert_eq!(valid_req.url(), "/ok/path?foo=bar");
  let inj_ok = server.inject(valid_req).await;
  assert_eq!(inj_ok.status, 200);

  let live_ok = send(&server, TestRequest::get("/ok/path?foo=bar")).await;
  assert_eq!(live_ok.status, 200);
  assert_eq!(live_ok.text(), "GET|/ok/path|/ok/path?foo=bar");

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn radix_colliding_params_wildcards_middleware_wasm_and_pruning() {
  let ctx = Context::new();
  let server = Server::start(&ctx, ServerConfig::new(0)).await.unwrap();

  server
    .get(
      &ctx,
      "/users/:id/posts",
      Arc::new(|req, res, _| {
        Box::pin(async move {
          let p = req.params();
          assert!(!p.named.contains_key("userId"));
          res.text(format!("posts:id={}", p.named.get("id").cloned().unwrap_or_default()));
          Ok(None)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();
  server
    .get(
      &ctx,
      "/users/:userId/profile",
      Arc::new(|req, res, _| {
        Box::pin(async move {
          let p = req.params();
          assert!(!p.named.contains_key("id"));
          res.text(format!("profile:userId={}", p.named.get("userId").cloned().unwrap_or_default()));
          Ok(None)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  let r_posts = send(&server, TestRequest::get("/users/alice/posts")).await;
  assert_eq!(r_posts.status, 200);
  assert_eq!(r_posts.text(), "posts:id=alice");

  let r_profile = send(&server, TestRequest::get("/users/bob/profile")).await;
  assert_eq!(r_profile.status, 200);
  assert_eq!(r_profile.text(), "profile:userId=bob");

  server
    .get(
      &ctx,
      "/chain/:first/:second",
      Arc::new(|req, res, next| {
        Box::pin(async move {
          let a = req.param("first").unwrap_or_default();
          let b = req.param("second").unwrap_or_default();
          res.set_header("x-mw-params", format!("{a}:{b}"));
          next().await
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();
  server
    .get(
      &ctx,
      "/chain/:alpha/:beta",
      Arc::new(|req, res, _| {
        Box::pin(async move {
          assert!(req.param("first").is_none());
          let a = req.param("alpha").unwrap_or_default();
          let b = req.param("beta").unwrap_or_default();
          res.text(format!("{a}/{b}"));
          Ok(None)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  let r_chain = send(&server, TestRequest::get("/chain/one/two")).await;
  assert_eq!(r_chain.status, 200);
  assert_eq!(r_chain.headers().get("x-mw-params").as_deref(), Some("one:two"));
  assert_eq!(r_chain.text(), "one/two");

  server
    .get(
      &ctx,
      "/files/*path",
      Arc::new(|req, res, next| {
        Box::pin(async move {
          res.set_header("x-wc-path", req.param("path").unwrap_or_default());
          next().await
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();
  server
    .get(
      &ctx,
      "/files/*rest",
      Arc::new(|req, res, next| {
        Box::pin(async move {
          assert!(req.param("path").is_none());
          res.set_header("x-wc-rest", req.param("rest").unwrap_or_default());
          next().await
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();
  server
    .get(
      &ctx,
      "/files/*",
      Arc::new(|req, res, _| {
        Box::pin(async move {
          let p = req.params();
          assert!(p.named.is_empty());
          res.text(p.wildcard.as_deref().unwrap_or_default());
          Ok(None)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  let r_wc = send(&server, TestRequest::get("/files/docs/sub/a%20b.txt")).await;
  assert_eq!(r_wc.status, 200);
  assert_eq!(r_wc.headers().get("x-wc-path").as_deref(), Some("docs/sub/a b.txt"));
  assert_eq!(r_wc.headers().get("x-wc-rest").as_deref(), Some("docs/sub/a b.txt"));
  assert_eq!(r_wc.text(), "docs/sub/a b.txt");

  server
    .register_typed_wasm_route(
      &ctx,
      "GET",
      "/wasm/:id/a",
      Arc::new(|env: HttpRequestEnvelope| {
        Box::pin(
          async move { Ok(HttpResponseEnvelope { status: 200, status_text: "OK".into(), headers: vec![], body: format!("a:{}", env.params.get("id").cloned().unwrap_or_default()).into_bytes() }) },
        )
      }),
      RouteOptions::new(),
    )
    .unwrap();
  server
    .register_typed_wasm_route(
      &ctx,
      "GET",
      "/wasm/:userId/b",
      Arc::new(|env: HttpRequestEnvelope| {
        Box::pin(async move {
          assert!(!env.params.contains_key("id"));
          Ok(HttpResponseEnvelope { status: 200, status_text: "OK".into(), headers: vec![], body: format!("b:{}", env.params.get("userId").cloned().unwrap_or_default()).into_bytes() })
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  let r_wa = send(&server, TestRequest::get("/wasm/42/a")).await;
  assert_eq!(r_wa.status, 200);
  assert_eq!(r_wa.text(), "a:42");
  let r_wb = send(&server, TestRequest::get("/wasm/99/b")).await;
  assert_eq!(r_wb.status, 200);
  assert_eq!(r_wb.text(), "b:99");

  let old_param = server
    .get(
      &ctx,
      "/reuse/:oldParam/leaf",
      Arc::new(|req, res, _| {
        Box::pin(async move {
          res.text(req.param("oldParam").unwrap_or_default());
          Ok(None)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();
  let old_wc = server
    .get(
      &ctx,
      "/reuse-wc/*oldWc",
      Arc::new(|req, res, _| {
        Box::pin(async move {
          res.text(req.param("oldWc").unwrap_or_default());
          Ok(None)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  assert_eq!(send(&server, TestRequest::get("/reuse/v1/leaf")).await.text(), "v1");
  old_param.dispose();
  old_wc.dispose();

  assert_eq!(send(&server, TestRequest::get("/reuse/v1/leaf")).await.status, 404);
  assert_eq!(send(&server, TestRequest::get("/reuse-wc/a/b")).await.status, 404);

  server
    .get(
      &ctx,
      "/reuse/:newParam/leaf",
      Arc::new(|req, res, _| {
        Box::pin(async move {
          assert!(req.param("oldParam").is_none());
          res.text(req.param("newParam").unwrap_or_default());
          Ok(None)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();
  server
    .get(
      &ctx,
      "/reuse-wc/*newWc",
      Arc::new(|req, res, _| {
        Box::pin(async move {
          assert!(req.param("oldWc").is_none());
          res.text(req.param("newWc").unwrap_or_default());
          Ok(None)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  let reused_p = send(&server, TestRequest::get("/reuse/v2/leaf")).await;
  assert_eq!(reused_p.status, 200);
  assert_eq!(reused_p.text(), "v2");

  let reused_wc = send(&server, TestRequest::get("/reuse-wc/x/y")).await;
  assert_eq!(reused_wc.status, 200);
  assert_eq!(reused_wc.text(), "x/y");

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn route_group_register_typed_wasm_route_applies_prefix_hooks_options_and_params() {
  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;

  let api = server
    .group(&ctx, "/api/v1")
    .with_options(RouteOptions::new().with_body_limit(BodyLimit::Bytes(32)))
    .pre_handler(|req, res| {
      Box::pin(async move {
        if req.header("x-auth").as_deref() != Some("secret") {
          return Ok(Some(HttpResponseData::text(401, "unauthorized")));
        }
        res.set_header("x-group-pre", "ok");
        Ok(None)
      })
    })
    .on_send(|_req, res| {
      Box::pin(async move {
        res.set_header("x-group-on-send", "done");
        Ok(())
      })
    });

  let users = api.group("/users");
  assert_eq!(users.prefix(), "/api/v1/users");

  users
    .register_typed_wasm_route(
      "POST",
      "/:userId/items/:itemId",
      Arc::new(|env: HttpRequestEnvelope| {
        Box::pin(async move {
          let uid = env.params.get("userId").cloned().unwrap_or_default();
          let iid = env.params.get("itemId").cloned().unwrap_or_default();
          let body = String::from_utf8_lossy(&env.body);
          Ok(HttpResponseEnvelope { status: 201, status_text: "Created".into(), headers: vec![("x-wasm-handler".into(), "grouped".into())], body: format!("{uid}:{iid}:{body}").into_bytes() })
        })
      }),
      RouteOptions::new().with_meta("scope", "users"),
    )
    .unwrap();

  let unauth = send(&server, TestRequest::post("/api/v1/users/u1/items/i2").body(b"hello".to_vec())).await;
  assert_eq!(unauth.status, 401);
  assert_eq!(unauth.text(), "unauthorized");
  assert_eq!(unauth.headers().get("x-group-on-send").as_deref(), Some("done"));

  let ok = send(&server, TestRequest::post("/api/v1/users/u1/items/i2").header("x-auth", "secret").body(b"hello".to_vec())).await;
  assert_eq!(ok.status, 201);
  assert_eq!(ok.headers().get("x-group-pre").as_deref(), Some("ok"));
  assert_eq!(ok.headers().get("x-wasm-handler").as_deref(), Some("grouped"));
  assert_eq!(ok.headers().get("x-group-on-send").as_deref(), Some("done"));
  assert_eq!(ok.text(), "u1:i2:hello");

  let too_large = send(&server, TestRequest::post("/api/v1/users/u1/items/i2").header("x-auth", "secret").body(vec![b'z'; 64])).await;
  assert_eq!(too_large.status, 413);

  ctx.fiber().dispose().await.unwrap();
}

// ---------------------------------------------------------------------------
// Request extensions
// ---------------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
struct AuthUser {
  id: u64,
  role: String,
}

struct NonCloneToken(String);

#[derive(Debug, PartialEq, Eq)]
struct TraceTag(&'static str);

#[test]
fn request_extensions_insert_replace_remove_and_non_clone() {
  let req = Request::new("GET", "/ext", Headers::new(), None, BodyLimit::default());

  assert!(!req.has_ext::<AuthUser>());
  assert!(req.ext::<AuthUser>().is_none());
  assert!(req.remove_ext::<AuthUser>().is_none());

  let prev = req.insert_ext(AuthUser { id: 7, role: "admin".into() });
  assert!(prev.is_none());
  assert!(req.has_ext::<AuthUser>());
  assert_eq!(req.ext::<AuthUser>().as_deref(), Some(&AuthUser { id: 7, role: "admin".into() }));

  let replaced = req.insert_ext(AuthUser { id: 9, role: "editor".into() });
  assert_eq!(replaced.as_deref(), Some(&AuthUser { id: 7, role: "admin".into() }));
  assert_eq!(req.ext::<AuthUser>().as_deref(), Some(&AuthUser { id: 9, role: "editor".into() }));

  let cloned = req.clone();
  assert!(req.insert_ext(NonCloneToken("secret-tok".into())).is_none());
  assert_eq!(cloned.ext::<NonCloneToken>().map(|t| t.0.clone()).as_deref(), Some("secret-tok"));

  let removed = cloned.remove_ext::<NonCloneToken>();
  assert_eq!(removed.as_ref().map(|t| t.0.as_str()), Some("secret-tok"));
  assert!(!req.has_ext::<NonCloneToken>());
  assert!(req.ext::<NonCloneToken>().is_none());
}

#[tokio::test]
async fn request_extensions_propagate_across_hooks_middleware_handler_and_on_send() {
  let ctx = Context::new();
  let server = Server::new_in_memory(&ctx, ServerConfig::default()).unwrap();

  server
    .all(
      &ctx,
      "/api/*rest",
      Arc::new(|req, _res, next| {
        Box::pin(async move {
          req.insert_ext(TraceTag("mw-trace"));
          next().await
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  let group = server
    .group(&ctx, "/api")
    .pre_handler(|req, _res| {
      Box::pin(async move {
        req.insert_ext(AuthUser { id: 42, role: "member".into() });
        Ok(None)
      })
    })
    .on_send(|req, res| {
      Box::pin(async move {
        if let Some(user) = req.ext::<AuthUser>() {
          res.set_header("x-ext-user", format!("{}:{}", user.id, user.role));
        }
        if let Some(tag) = req.ext::<TraceTag>() {
          res.set_header("x-ext-trace", tag.0);
        }
        Ok(())
      })
    });

  group
    .get(
      "/profile",
      Arc::new(|req, res, _| {
        Box::pin(async move {
          let user = req.ext::<AuthUser>().expect("auth user from pre_handler");
          let tag = req.ext::<TraceTag>().expect("trace tag from middleware");
          res.text(format!("{}|{}|{}", user.id, user.role, tag.0));
          Ok(None)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  let resp = server.inject(Request::new("GET", "/api/profile", Headers::new(), None, BodyLimit::default())).await;
  assert_eq!(resp.status, 200);
  assert_eq!(resp.headers.get("x-ext-user").as_deref(), Some("42:member"));
  assert_eq!(resp.headers.get("x-ext-trace").as_deref(), Some("mw-trace"));
  let FinalizedBody::Bytes(body) = resp.body else {
    panic!("expected bytes body");
  };
  assert_eq!(body.as_ref(), b"42|member|mw-trace");

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn request_extensions_work_over_live_tcp() {
  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;

  server
    .all(
      &ctx,
      "/live",
      Arc::new(|req, _res, next| {
        Box::pin(async move {
          req.insert_ext(NonCloneToken("tcp-token".into()));
          next().await
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  server
    .get(
      &ctx,
      "/live",
      Arc::new(|req, res, _| {
        Box::pin(async move {
          let tok = req.ext::<NonCloneToken>().expect("token from middleware");
          res.text(tok.0.clone());
          Ok(None)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  let resp = send(&server, TestRequest::get("/live")).await;
  assert_eq!(resp.status(), 200);
  assert_eq!(resp.text(), "tcp-token");

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn panic_payload_redacted_in_http_500_responses_and_preserved_for_error_hooks() {
  for (format, expected_ct) in [(ErrorFormat::ProblemDetails, "application/problem+json"), (ErrorFormat::Legacy, "application/json")] {
    let ctx = Context::new();
    let observed = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let observed_hook = Arc::clone(&observed);
    ctx
      .events()
      .on_cascade_async::<ServerErrorEvent, _>(
        move |p, next| {
          let observed_hook = Arc::clone(&observed_hook);
          Box::pin(async move {
            observed_hook.lock().unwrap().push(p.error.to_string());
            next().await
          })
        },
        Default::default(),
      )
      .unwrap();

    let server = start_server(&ctx, ServerConfig { error_format: format, ..ServerConfig::default() }).await;

    server
      .get(
        &ctx,
        "/panic",
        Arc::new(|_, _, _| {
          Box::pin(async move {
            panic!("secret-db-password");
          })
        }),
        RouteOptions::new(),
      )
      .unwrap();

    server.get(&ctx, "/internal", Arc::new(|_, _, _| Box::pin(async move { Err(ServerError::internal("internal-secret-detail")) })), RouteOptions::new()).unwrap();

    server.get(&ctx, "/http-err", Arc::new(|_, _, _| Box::pin(async move { Err(HttpError::new(418, Some("teapot-msg")).into()) })), RouteOptions::new()).unwrap();

    let pan = send(&server, TestRequest::get("/panic")).await;
    assert_eq!(pan.status(), 500);
    assert_eq!(pan.headers().get("content-type").as_deref(), Some(expected_ct));
    let pan_body = pan.text();
    assert!(!pan_body.contains("secret-db-password"), "panic payload leaked in {format:?}: {pan_body}");
    assert!(pan_body.contains("Internal Server Error"), "missing generic 500 message in {format:?}: {pan_body}");
    assert!(pan_body.contains("INTERNAL_ERROR"), "missing INTERNAL_ERROR code in {format:?}: {pan_body}");

    let internal = send(&server, TestRequest::get("/internal")).await;
    assert_eq!(internal.status(), 500);
    let internal_body = internal.text();
    assert!(!internal_body.contains("internal-secret-detail"), "internal error leaked in {format:?}: {internal_body}");
    assert!(internal_body.contains("Internal Server Error"));

    let http_err = send(&server, TestRequest::get("/http-err")).await;
    assert_eq!(http_err.status(), 418);
    assert!(http_err.text().contains("teapot-msg"));

    let seen = observed.lock().unwrap().clone();
    assert!(seen.iter().any(|m| m.contains("secret-db-password")), "ServerErrorEvent did not receive full panic message: {seen:?}");
    assert!(seen.iter().any(|m| m.contains("internal-secret-detail")), "ServerErrorEvent did not receive full internal error: {seen:?}");

    ctx.fiber().dispose().await.unwrap();
  }

  // Custom ServerErrorEvent handler that finalizes a custom response still receives the full panic error
  let ctx = Context::new();
  let custom_seen = Arc::new(std::sync::Mutex::new(None::<String>));
  let custom_seen_hook = Arc::clone(&custom_seen);
  ctx
    .events()
    .on_cascade_async::<ServerErrorEvent, _>(
      move |p, _next| {
        let custom_seen_hook = Arc::clone(&custom_seen_hook);
        Box::pin(async move {
          *custom_seen_hook.lock().unwrap() = Some(p.error.to_string());
          p.res.status(500).text("custom-handled");
          Ok(Ok(()))
        })
      },
      Default::default(),
    )
    .unwrap();

  let server = start_server(&ctx, ServerConfig::default()).await;
  server
    .get(
      &ctx,
      "/panic",
      Arc::new(|_, _, _| {
        Box::pin(async move {
          panic!("secret-db-password");
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  let resp = send(&server, TestRequest::get("/panic")).await;
  assert_eq!(resp.status(), 500);
  assert_eq!(resp.text(), "custom-handled");
  assert!(custom_seen.lock().unwrap().as_deref().is_some_and(|m| m.contains("secret-db-password")));

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn expose_internal_errors_opt_in_controls_500_detail_in_both_formats() {
  for (format, expected_ct) in [(ErrorFormat::ProblemDetails, "application/problem+json"), (ErrorFormat::Legacy, "application/json")] {
    for expose in [false, true] {
      let ctx = Context::new();
      let observed = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
      let observed_hook = Arc::clone(&observed);
      ctx
        .events()
        .on_cascade_async::<ServerErrorEvent, _>(
          move |p, next| {
            let observed_hook = Arc::clone(&observed_hook);
            Box::pin(async move {
              observed_hook.lock().unwrap().push(p.error.to_string());
              next().await
            })
          },
          Default::default(),
        )
        .unwrap();

      let server = start_server(&ctx, ServerConfig { error_format: format, expose_internal_errors: expose, ..ServerConfig::default() }).await;

      server.get(&ctx, "/internal", Arc::new(|_, _, _| Box::pin(async move { Err(ServerError::internal("db-dsn-secret")) })), RouteOptions::new()).unwrap();
      server
        .get(
          &ctx,
          "/core",
          Arc::new(|_, _, _| Box::pin(async move { Err(ServerError::Core(cordis_core::CoreError::from(cordis_core::CoreErrorKind::Custom("core-custom-secret".into())))) })),
          RouteOptions::new(),
        )
        .unwrap();

      for (path, secret) in [("/internal", "db-dsn-secret"), ("/core", "core-custom-secret")] {
        let resp = send(&server, TestRequest::get(path)).await;
        assert_eq!(resp.status(), 500);
        assert_eq!(resp.headers().get("content-type").as_deref(), Some(expected_ct));
        let body = resp.text();
        assert!(body.contains("INTERNAL_ERROR"), "missing code in {format:?} (expose={expose}): {body}");
        if expose {
          assert!(body.contains(secret), "expected exposed detail `{secret}` in {format:?}: {body}");
        } else {
          assert!(!body.contains(secret), "leaked `{secret}` in {format:?}: {body}");
          assert!(body.contains("Internal Server Error"), "missing generic message in {format:?}: {body}");
        }
      }

      let seen = observed.lock().unwrap().clone();
      assert!(seen.iter().any(|m| m.contains("db-dsn-secret")), "ServerErrorEvent missing internal error: {seen:?}");
      assert!(seen.iter().any(|m| m.contains("core-custom-secret")), "ServerErrorEvent missing core error: {seen:?}");

      ctx.fiber().dispose().await.unwrap();
    }
  }
}

#[tokio::test]
async fn arc_swap_snapshot_concurrent_mutation_custom_method_405_and_deferred_query() {
  let ctx = Context::new();
  let server = Server::new_in_memory(&ctx, ServerConfig::default()).unwrap();

  // Exact-path-only routes (has_dynamic == false fast path)
  server
    .get(
      &ctx,
      "/exact",
      Arc::new(|_, res, _| {
        Box::pin(async move {
          res.text("get-ok");
          Ok(None)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();
  server
    .options(
      &ctx,
      "/exact",
      Arc::new(|_, res, _| {
        Box::pin(async move {
          res.text("opt-ok");
          Ok(None)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();
  server
    .register_route(
      &ctx,
      "PURGE",
      "/custom",
      Arc::new(|_, res, _| {
        Box::pin(async move {
          res.text("purged");
          Ok(None)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  // Exact-path 405 via method bitmask (GET expands to GET, HEAD + OPTIONS -> alphabetical)
  let r405 = server.inject(Request::new("DELETE", "/exact", Headers::new(), None, BodyLimit::default())).await;
  assert_eq!(r405.status, 405);
  assert_eq!(r405.headers.get("allow").as_deref(), Some("GET, HEAD, OPTIONS"));

  // Custom method match & 405 Allow header
  let r_purge = server.inject(Request::new("PURGE", "/custom", Headers::new(), None, BodyLimit::default())).await;
  assert_eq!(r_purge.status, 200);
  let r_custom_405 = server.inject(Request::new("GET", "/custom", Headers::new(), None, BodyLimit::default())).await;
  assert_eq!(r_custom_405.status, 405);
  assert_eq!(r_custom_405.headers.get("allow").as_deref(), Some("PURGE"));

  // Deferred query parsing: without '?' and with '?'
  let req_no_q = Request::new("GET", "/exact", Headers::new(), None, BodyLimit::default());
  assert!(req_no_q.query().is_empty());
  assert_eq!(req_no_q.query_param("a"), None);
  let req_q = Request::new("GET", "/exact?a=1&b=hello%20world", Headers::new(), None, BodyLimit::default());
  assert_eq!(req_q.path(), "/exact");
  assert_eq!(req_q.query_param("a"), Some("1"));
  assert_eq!(req_q.query_param("b"), Some("hello world"));
  assert_eq!(req_q.query().len(), 2);

  // Concurrent reads while mutating (register + dispose) routes via ArcSwap<RouteSnapshot>
  let mut tasks = Vec::new();
  for i in 0..8usize {
    let srv = server.clone();
    tasks.push(tokio::spawn(async move {
      for _ in 0..20 {
        let r = srv.inject(Request::new("GET", "/exact", Headers::new(), None, BodyLimit::default())).await;
        assert_eq!(r.status, 200, "reader {i} saw unexpected status");
      }
    }));
  }
  for j in 0..10usize {
    let h = server
      .get(
        &ctx,
        format!("/dyn/{j}/:id"),
        Arc::new(|_, res, _| {
          Box::pin(async move {
            res.text("ok");
            Ok(None)
          })
        }),
        RouteOptions::new(),
      )
      .unwrap();
    let r = server.inject(Request::new("POST", format!("/dyn/{j}/99"), Headers::new(), None, BodyLimit::default())).await;
    assert_eq!(r.status, 405);
    assert_eq!(r.headers.get("allow").as_deref(), Some("GET, HEAD"));
    h.dispose();
    let r404 = server.inject(Request::new("GET", format!("/dyn/{j}/99"), Headers::new(), None, BodyLimit::default())).await;
    assert_eq!(r404.status, 404);
  }
  for t in tasks {
    t.await.unwrap();
  }

  ctx.fiber().dispose().await.unwrap();
}

#[cfg(feature = "static-files")]
#[test]
fn mime_type_lookup_case_insensitive_and_edge_cases() {
  use cordis_server::static_files::mime_type_for_path;
  assert_eq!(mime_type_for_path("/index.HTML"), "text/html; charset=utf-8");
  assert_eq!(mime_type_for_path("/assets/app.Mjs"), "text/javascript; charset=utf-8");
  assert_eq!(mime_type_for_path("/img/logo.PNG"), "image/png");
  assert_eq!(mime_type_for_path("/fonts/a.WOFF2"), "font/woff2");
  assert_eq!(mime_type_for_path("/bin/mod.wasm"), "application/wasm");
  assert_eq!(mime_type_for_path("/archive.tar.gz"), "application/octet-stream");
  assert_eq!(mime_type_for_path("/no_extension"), "application/octet-stream");
  assert_eq!(mime_type_for_path("/emoji.🦀"), "application/octet-stream");
}

#[tokio::test]
async fn error_hooks_reset_pre_error_response_for_passive_and_active_handlers() {
  // 1. Passive ServerErrorEvent logging hook must still produce default 500 fallback
  // even when res was already finalized before entering handle_error.
  {
    let ctx = Context::new();
    let seen = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let seen_hook = Arc::clone(&seen);
    ctx
      .events()
      .on_cascade_async::<ServerErrorEvent, _>(
        move |p, next| {
          let seen_hook = Arc::clone(&seen_hook);
          Box::pin(async move {
            seen_hook.lock().unwrap().push(p.error.to_string());
            next().await
          })
        },
        Default::default(),
      )
      .unwrap();

    let server = start_server(&ctx, ServerConfig::default()).await;

    server
      .group(&ctx, "")
      .register_http_with_hooks(
        "GET",
        "/on-send-err",
        Arc::new(|_, res, _| {
          Box::pin(async move {
            res.set_header("content-length", "2").set_header("content-encoding", "gzip").text("ok");
            Ok(None)
          })
        }),
        RouteOptions::new(),
        cordis_server::RouteHooks::new().on_send(|_, _| Box::pin(async { Err(ServerError::internal("on-send-boom")) })),
      )
      .unwrap();

    server
      .group(&ctx, "")
      .register_http_with_hooks(
        "GET",
        "/on-send-panic",
        Arc::new(|_, res, _| {
          Box::pin(async move {
            res.text("ok");
            Ok(None)
          })
        }),
        RouteOptions::new(),
        cordis_server::RouteHooks::new().on_send(|_, _| {
          Box::pin(async {
            panic!("on-send-panic-boom");
          })
        }),
      )
      .unwrap();

    server
      .get(
        &ctx,
        "/post-write-err",
        Arc::new(|_, res, _| {
          Box::pin(async move {
            res.status(200).set_header("content-length", "15").text("already-written");
            Err(ServerError::internal("post-write-boom"))
          })
        }),
        RouteOptions::new(),
      )
      .unwrap();

    for path in ["/on-send-err", "/on-send-panic", "/post-write-err"] {
      let resp = send(&server, TestRequest::get(path)).await;
      assert_eq!(resp.status(), 500, "expected 500 for {path}, got {}", resp.status());
      assert_eq!(resp.headers().get("content-type").as_deref(), Some("application/json"));
      assert!(resp.headers().get("content-encoding").is_none(), "stale content-encoding leaked on {path}");
      let body = resp.text();
      assert!(body.contains("INTERNAL_ERROR"), "missing INTERNAL_ERROR on {path}: {body}");
      assert!(!body.contains("already-written"), "pre-error body leaked on {path}: {body}");
    }

    let logged = seen.lock().unwrap().clone();
    assert_eq!(logged.len(), 3, "passive hook should observe all 3 errors: {logged:?}");
    ctx.fiber().dispose().await.unwrap();
  }

  // 2. Active ServerErrorEvent hook can still write a custom status and body after pre-error writes.
  {
    let ctx = Context::new();
    ctx
      .events()
      .on_cascade_async::<ServerErrorEvent, _>(
        move |p, _next| {
          Box::pin(async move {
            assert!(!p.res.is_finalized(), "res should not be finalized on entering error hook");
            p.res.status(503).text("custom-error-fallback");
            Ok(Ok(()))
          })
        },
        Default::default(),
      )
      .unwrap();

    let server = start_server(&ctx, ServerConfig::default()).await;

    server
      .group(&ctx, "")
      .register_http_with_hooks(
        "GET",
        "/on-send-err",
        Arc::new(|_, res, _| {
          Box::pin(async move {
            res.set_header("content-type", "text/html").set_header("content-encoding", "gzip").text("<h1>ok</h1>");
            Ok(None)
          })
        }),
        RouteOptions::new(),
        cordis_server::RouteHooks::new().on_send(|_, _| Box::pin(async { Err(ServerError::internal("on-send-boom")) })),
      )
      .unwrap();

    server
      .get(
        &ctx,
        "/post-write-err",
        Arc::new(|_, res, _| {
          Box::pin(async move {
            res.status(200).text("already-written");
            Err(ServerError::internal("post-write-boom"))
          })
        }),
        RouteOptions::new(),
      )
      .unwrap();

    for path in ["/on-send-err", "/post-write-err"] {
      let resp = send(&server, TestRequest::get(path)).await;
      assert_eq!(resp.status(), 503, "expected custom 503 for {path}");
      assert_eq!(resp.headers().get("content-type").as_deref(), Some("text/plain; charset=utf-8"));
      assert!(resp.headers().get("content-encoding").is_none());
      assert_eq!(resp.text(), "custom-error-fallback");
    }

    ctx.fiber().dispose().await.unwrap();
  }
}

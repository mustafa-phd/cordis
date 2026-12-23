use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use crate::common::{TestRequest, inject_get, inject_req, send, send_raw, start_server};
use cordis_core::Context;
use cordis_server::http::{format_http_date, is_fresh};
use cordis_server::{
  BodyLimit, CompressionConfig, ErrorFormat, Headers, HttpError, HttpRequestEnvelope, HttpResponseData, HttpResponseEnvelope, Request, RouteHooks, RouteOptions, RoutePatternDescriptor, Server,
  ServerConfig, ServerError, ServerErrorEvent, ServerIntercept, ServerRequestEvent, ServerRouteCheckEvent, ServerRouteRequestEvent, async_handler, async_middleware,
};

fn text_route(server: &Server, ctx: &Context, method: &str, path: &str, body: &'static str) {
  server
    .on(ctx, method, path, move |_, res| async move {
      res.text(body);
      Ok(())
    })
    .unwrap();
}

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
      async_middleware(|_, res, next| async move {
        res.set_header("x-mw", "passed");
        next().await
      }),
      RouteOptions::new(),
    )
    .unwrap();
  let route = server
    .get_async(&ctx, "/users/:id", |req, res| async move {
      let id = req.params().get("id").unwrap_or_default().to_owned();
      assert!(req.params().get("missing").is_none());
      let q = req.query().iter().find(|(k, _)| k == "tab").map(|(_, v)| v.as_str()).unwrap_or("none");
      res.text(format!("user={id};tab={q}"));
      Ok(())
    })
    .unwrap();
  server
    .get_async(&ctx, "/files/*rest", |req, res| async move {
      let rest = req.params().get("rest").unwrap_or_default().to_owned();
      assert!(req.params().get("other").is_none());
      res.text(rest);
      Ok(())
    })
    .unwrap();

  let r = send(&server, TestRequest::get("/users/a%20b?tab=profile")).await;
  assert_eq!((r.status, r.header("x-mw").as_deref(), r.text().as_str()), (200, Some("passed"), "user=a b;tab=profile"));

  let head = send(&server, TestRequest::head("/users/42")).await;
  assert_eq!((head.status, head.body.is_empty()), (200, true));

  let wc = send(&server, TestRequest::get("/files/docs/a/b.txt")).await;
  assert_eq!((wc.status, wc.text().as_str()), (200, "docs/a/b.txt"));
  assert_eq!(send(&server, TestRequest::get("/missing")).await.status, 404);

  route.dispose();
  assert_eq!(send(&server, TestRequest::get("/users/1")).await.status, 404);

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
          HttpResponseEnvelope { status: 200, status_text: "OK".into(), headers: vec![], body: req.body }.to_postcard().map_err(ServerError::from)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  let wt = send(&server, TestRequest::get("/wasm-typed/hello")).await;
  assert_eq!((wt.status, wt.header("x-wasm").as_deref(), wt.body.as_slice()), (200, Some("typed"), &b"hello"[..]));
  let wb = send(&server, TestRequest::post("/wasm-bin").body(b"binary-echo".to_vec())).await;
  assert_eq!((wb.status, wb.body.as_slice()), (200, &b"binary-echo"[..]));

  let (started, release) = (Arc::new(tokio::sync::Notify::new()), Arc::new(tokio::sync::Notify::new()));
  let (s_h, r_h) = (Arc::clone(&started), Arc::clone(&release));
  server
    .get_async(&ctx, "/hold", move |_, res| {
      let (s, r) = (Arc::clone(&s_h), Arc::clone(&r_h));
      async move {
        s.notify_one();
        r.notified().await;
        res.text("released");
        Ok(())
      }
    })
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
  .expect("server entered closing 503 state");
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
  text_route(&server, &ctx, "GET", "/ping", "pong");
  server.get_async(&ctx, "/err", |_, _| async move { Err(HttpError::new(409, Some("conflict")).into()) }).unwrap();

  let http = cordis_http::Http::register(&ctx, Default::default()).unwrap();
  let r = http.get(format!("{}/ping", server.public_url())).send().await.unwrap();
  assert_eq!((r.status, r.text().await.unwrap().as_str()), (200, "pong"));
  assert_eq!(http.get(format!("{}/err", server.public_url())).send().await.unwrap().status, 409);

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn method_not_allowed_405_with_allow_header_and_acl_hiding() {
  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig { error_format: ErrorFormat::ProblemDetails, ..ServerConfig::default() }).await;

  text_route(&server, &ctx, "GET", "/items", "list");
  text_route(&server, &ctx, "GET", "/multi", "get");
  server
    .post_async(&ctx, "/multi", |_, res| async move {
      res.status(201).text("post");
      Ok(())
    })
    .unwrap();
  server
    .all_async(&ctx, "/any", |_, res| async move {
      res.text("any");
      Ok(())
    })
    .unwrap();

  for method in ["POST", "PUT", "DELETE"] {
    let r = send(&server, TestRequest::new(method, "/items")).await;
    assert_eq!((r.status, r.header("allow").as_deref(), r.header("content-type").as_deref()), (405, Some("GET, HEAD"), Some("application/problem+json")));
  }
  let multi = send(&server, TestRequest::delete("/multi")).await;
  assert_eq!((multi.status, multi.header("allow").as_deref()), (405, Some("GET, HEAD, POST")));
  assert_eq!(send(&server, TestRequest::new("PATCH", "/any")).await.status, 200);
  let nf = send(&server, TestRequest::post("/unknown")).await;
  assert_eq!((nf.status, nf.header("allow")), (404, None));

  #[cfg(feature = "acl")]
  {
    use cordis_server::acl::{self, AclConfig, AllowedHosts};
    let acl_ctx = Context::new();
    let acl_server = start_server(&acl_ctx, ServerConfig::default()).await;
    acl::register(&acl_ctx, AclConfig { allowed_hosts: Some(AllowedHosts::List(vec!["allowed.example".into()])), deny_hosts: vec![] }).unwrap();
    text_route(&acl_server, &acl_ctx, "GET", "/private", "ok");

    let blocked = send(&acl_server, TestRequest::post("/private").header("host", "evil.example")).await;
    assert_eq!((blocked.status, blocked.header("allow")), (404, None));
    let allowed = send(&acl_server, TestRequest::post("/private").header("host", "allowed.example")).await;
    assert_eq!((allowed.status, allowed.header("allow").as_deref()), (405, Some("GET, HEAD")));
    acl_ctx.fiber().dispose().await.unwrap();
  }

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn per_route_timeout_ms_overrides_server_default_and_middleware() {
  assert_eq!((RouteOptions::default().timeout_ms, RouteOptions::new().with_timeout_ms(250).timeout_ms), (None, Some(250)));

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

  for (path, opts) in [("/default-slow", RouteOptions::new()), ("/tight", RouteOptions::new().with_timeout_ms(15))] {
    server
      .on_with_options(&ctx, "GET", path, opts, |_, res| async move {
        futures_util::future::pending::<()>().await;
        res.text("late");
        Ok(())
      })
      .unwrap();
  }

  let (relaxed_entered, relaxed_release) = (Arc::new(tokio::sync::Notify::new()), Arc::new(tokio::sync::Notify::new()));
  let (unlim_entered, unlim_release) = (Arc::new(tokio::sync::Notify::new()), Arc::new(tokio::sync::Notify::new()));
  for (path, timeout, entered, release, body) in
    [("/relaxed", 5_000, Arc::clone(&relaxed_entered), Arc::clone(&relaxed_release), "relaxed-ok"), ("/unlimited", 0, Arc::clone(&unlim_entered), Arc::clone(&unlim_release), "unlimited-ok")]
  {
    server
      .on_with_options(&ctx, "GET", path, RouteOptions::new().with_timeout_ms(timeout), move |_, res| {
        let (e, r) = (Arc::clone(&entered), Arc::clone(&release));
        async move {
          e.notify_one();
          r.notified().await;
          res.text(body);
          Ok(())
        }
      })
      .unwrap();
  }

  let r_def = send(&server, TestRequest::get("/default-slow")).await;
  assert_eq!((r_def.status, r_def.header("content-type").as_deref(), saw_error_event.load(Ordering::SeqCst)), (408, Some("application/problem+json"), true));
  assert_eq!(send(&server, TestRequest::get("/tight")).await.status, 408);

  for (path, entered, release, expected) in [("/relaxed", &relaxed_entered, &relaxed_release, "relaxed-ok"), ("/unlimited", &unlim_entered, &unlim_release, "unlimited-ok")] {
    let srv = server.clone();
    let task = tokio::spawn(async move { send(&srv, TestRequest::get(path)).await });
    entered.notified().await;
    assert_eq!(send(&server, TestRequest::get("/default-slow")).await.status, 408);
    release.notify_one();
    let r = task.await.unwrap();
    assert_eq!((r.status, r.text().as_str()), (200, expected));
  }
  assert_eq!(send(&server, TestRequest::get("/unlimited").header("x-slow-mw", "1")).await.status, 408);

  let http = cordis_http::Http::register(&ctx, Default::default()).unwrap();
  let http_unlim = http.clone();
  let url_unlim = format!("{}/unlimited", server.public_url());
  let live_task = tokio::spawn(async move { http_unlim.get(url_unlim).send().await.unwrap() });
  unlim_entered.notified().await;
  assert_eq!(send(&server, TestRequest::get("/default-slow")).await.status, 408);
  unlim_release.notify_one();
  let live_ok = live_task.await.unwrap();
  assert_eq!((live_ok.status, live_ok.text().await.unwrap().as_str()), (200, "unlimited-ok"));
  assert_eq!(http.get(format!("{}/default-slow", server.public_url())).send().await.unwrap().status, 408);

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn prefix_scoped_fallbacks_cascading_hooks_disposal_and_wasm() {
  let ctx = Context::new();
  let server = Server::start(&ctx, ServerConfig::new(0)).await.unwrap();

  server.get(&ctx, "/fallthrough", Arc::new(|_, _, next| Box::pin(async move { next().await })), RouteOptions::new()).unwrap();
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
    .pre_handler(|_, res| {
      Box::pin(async move {
        res.set_header("x-api-pre", "yes");
        Ok(None)
      })
    })
    .on_send(|_, res| {
      Box::pin(async move {
        res.set_header("x-api-send", "yes");
        Ok(())
      })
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
    .fallback_typed_wasm(Arc::new(|env: HttpRequestEnvelope| {
      Box::pin(
        async move { Ok(HttpResponseEnvelope { status: 404, status_text: "Not Found".into(), headers: vec![("x-wasm-fb".into(), "1".into())], body: format!("wasm-fb:{}", env.path).into_bytes() }) },
      )
    }))
    .unwrap();

  let r_v1 = send(&server, TestRequest::get("/api/v1/missing")).await;
  assert_eq!((r_v1.status, r_v1.text().as_str(), r_v1.header("x-api-pre").as_deref(), r_v1.header("x-api-send").as_deref()), (404, "v1-fb:/api/v1/missing", Some("yes"), Some("yes")));

  let r_pass = send(&server, TestRequest::get("/api/v1/pass")).await;
  assert_eq!((r_pass.status, r_pass.text().as_str()), (404, "api-fb:/api/v1/pass"));

  let r_seg = send(&server, TestRequest::get("/api-other")).await;
  assert_eq!((r_seg.status, r_seg.text().as_str(), r_seg.headers().has("x-request-id"), r_seg.header("x-content-type-options").as_deref()), (404, "root-fb:/api-other", true, Some("nosniff")));

  let r_200 = send(&server, TestRequest::get("/custom-ok")).await;
  assert_eq!((r_200.status, r_200.text().as_str()), (200, "custom-200"));

  let r_ft = send(&server, TestRequest::get("/fallthrough")).await;
  assert_eq!((r_ft.status, r_ft.text().as_str()), (404, "root-fb:/fallthrough"));

  let r_405 = send(&server, TestRequest::post("/api/only-get")).await;
  assert_eq!((r_405.status, r_405.header("allow").as_deref()), (405, Some("GET, HEAD")));

  let r_wasm = send(&server, TestRequest::get("/wasm-scope/anything")).await;
  assert_eq!((r_wasm.status, r_wasm.header("x-wasm-fb").as_deref(), r_wasm.text().as_str()), (404, Some("1"), "wasm-fb:/wasm-scope/anything"));

  v1_fb.dispose();
  let r_after = send(&server, TestRequest::get("/api/v1/missing")).await;
  assert_eq!((r_after.status, r_after.text().as_str()), (404, "api-fb:/api/v1/missing"));
  assert_eq!((server.routes().len(), server.http_routes().len()), (2, 2));

  let http = cordis_http::Http::register(&ctx, Default::default()).unwrap();
  let live = http.get(format!("{}/api/live-miss", server.public_url())).send().await.unwrap();
  assert_eq!((live.status, live.text().await.unwrap().as_str()), (404, "api-fb:/api/live-miss"));

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn server_intercept_concatenates_nested_prefixes_and_populates_descriptor() {
  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;

  let v1_ctx = ctx.intercept::<Server>(ServerIntercept { path: Some("/api".into()) }).intercept::<Server>(ServerIntercept { path: Some("/v1/".into()) });
  server
    .get_async(&v1_ctx, "/items/:id", |req, res| async move {
      res.text(format!("item:{}", req.params().get("id").unwrap_or_default()));
      Ok(())
    })
    .unwrap();

  let routes = server.routes();
  assert_eq!(routes.len(), 1);
  let RoutePatternDescriptor::Pattern { ref prefix, ref pattern, ref full_pattern } = routes[0].pattern;
  assert_eq!((prefix.as_str(), pattern.as_str(), full_pattern.as_str()), ("/api/v1", "/items/:id", "/api/v1/items/:id"));

  let ok = send(&server, TestRequest::get("/api/v1/items/42")).await;
  assert_eq!((ok.status, ok.text().as_str()), (200, "item:42"));
  assert_eq!(send(&server, TestRequest::get("/items/42")).await.status, 404);

  ctx.fiber().dispose().await.unwrap();
}

// ---------------------------------------------------------------------------
// Headers, dynamic route unregistration, request targets, method routing
// ---------------------------------------------------------------------------

#[test]
fn headers_semantics_sanitization_and_is_fresh() {
  let mut h = Headers::new();
  assert!(h.get("x-missing").is_none() && h.get_first("x-missing").is_none() && h.get_all("x-missing").is_empty());

  h.append("Set-Cookie", "a=1; Path=/");
  h.append("set-cookie", "b=2; HttpOnly");
  h.append("SET-COOKIE", "c=3");
  assert!(h.has("set-cookie") && h.has("Set-Cookie"));
  assert_eq!(h.get_first("set-cookie"), Some("a=1; Path=/"));
  assert_eq!(h.get_all("SET-COOKIE"), vec!["a=1; Path=/", "b=2; HttpOnly", "c=3"]);
  assert_eq!(h.get("set-cookie").as_deref(), Some("a=1; Path=/, b=2; HttpOnly, c=3"));

  h.set("Set-Cookie", "only=1");
  assert_eq!((h.get_first("set-cookie"), h.get("SET-COOKIE").as_deref(), h.get_all("set-cookie")), (Some("only=1"), Some("only=1"), vec!["only=1"]));

  h.set("X-Clean", "ok\r\nX-Injected: evil\0\tend");
  assert_eq!(h.get("x-clean").as_deref(), Some("okX-Injected: evil\tend"));
  h.append("X-Clean", "second\r\nline\0");
  assert_eq!(h.get_all("x-clean"), vec!["okX-Injected: evil\tend", "secondline"]);

  for bad in ["bad\r\nname", "bad\0name", ""] {
    h.set(bad, "value");
    h.append(bad, "value");
    assert!(!h.has(bad));
  }
  h.delete("X-CLEAN");
  assert!(!h.has("x-clean") && h.get("x-clean").is_none() && h.get_all("x-clean").is_empty());

  h.set("X-Single", "alpha");
  h.append("X-Multi", "first");
  h.append("x-multi", "second");
  h.append("X-MULTI", "third");
  let req = Request::new("GET", "/test?a=1", h, None, BodyLimit::default());
  assert_eq!((req.header("x-single").as_deref(), req.header("x-multi").as_deref(), req.header("x-missing")), (Some("alpha"), Some("first, second, third"), None));
  assert_eq!((req.path(), req.url()), ("/test", "/test?a=1"));

  let mut cond = Headers::new();
  cond.append("if-none-match", "\"a\"");
  cond.append("if-none-match", "\"b\"");
  assert!(is_fresh(&cond, Some("\"b\""), None) && !is_fresh(&cond, Some("\"c\""), None));
}

#[tokio::test]
async fn live_ntex_multi_value_headers_borrowing_and_sanitization() {
  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;

  server
    .get_async(&ctx, "/headers", |req, res| async move {
      assert!(std::ptr::eq(req.headers(), req.headers()));
      let vals = req.headers().get_all("x-multi").join("|");
      res.append_header("set-cookie", "first=1; Path=/").append_header("set-cookie", "second=2; HttpOnly").set_header("x-sanitized", "safe\r\nX-Injected: pwned\0-end").text(vals);
      Ok(())
    })
    .unwrap();

  let raw = send_raw(&server, b"GET /headers HTTP/1.1\r\nHost: localhost\r\nX-Multi: alpha\r\nX-Multi: beta\r\nConnection: close\r\n\r\n").await;
  let text = String::from_utf8_lossy(&raw);
  assert!(text.starts_with("HTTP/1.1 200"), "response: {text}");
  let (head, body) = text.split_once("\r\n\r\n").unwrap();
  assert_eq!(body, "alpha|beta");
  let lower = head.to_ascii_lowercase();
  assert!(lower.contains("set-cookie: first=1; path=/") && lower.contains("set-cookie: second=2; httponly") && lower.contains("x-sanitized: safex-injected: pwned-end"));
  assert!(!lower.contains("\r\nx-injected:"), "header injection must not occur: {head}");

  server.close().await;
}

#[tokio::test]
async fn dynamic_route_and_prefix_unregistration_preserves_order() {
  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;

  fn make_step(label: &'static str, terminal: bool) -> cordis_server::HttpMiddleware {
    async_middleware(move |_, res, next| async move {
      res.append_header("x-trace", label);
      if terminal {
        res.text(label);
        Ok(None)
      } else {
        next().await
      }
    })
  }

  let r1 = server.get(&ctx, "/items", make_step("r1", false), RouteOptions::new()).unwrap();
  let r2 = server.get(&ctx, "/items", make_step("r2", false), RouteOptions::new()).unwrap();
  let r3 = server.get(&ctx, "/items", make_step("r3", true), RouteOptions::new()).unwrap();

  assert_eq!(send(&server, TestRequest::get("/items")).await.headers().get_all("x-trace"), vec!["r1", "r2", "r3"]);
  r2.dispose();
  assert_eq!(send(&server, TestRequest::get("/items")).await.headers().get_all("x-trace"), vec!["r1", "r3"]);
  r1.dispose();
  assert_eq!(send(&server, TestRequest::get("/items")).await.headers().get_all("x-trace"), vec!["r3"]);
  r3.dispose();
  assert_eq!(send(&server, TestRequest::get("/items")).await.status(), 404);

  let w1 = server.get(&ctx, "/files/*rest", make_step("w1", false), RouteOptions::new()).unwrap();
  let w2 = server.get(&ctx, "/files/*rest", make_step("w2", false), RouteOptions::new()).unwrap();
  let w3 = server.get(&ctx, "/files/*rest", make_step("w3", true), RouteOptions::new()).unwrap();
  w2.dispose();
  assert_eq!(send(&server, TestRequest::get("/files/a/b")).await.headers().get_all("x-trace"), vec!["w1", "w3"]);
  w1.dispose();
  w3.dispose();

  let root1 = server.prefix_fallback(&ctx, "/", make_step("root1", true), RouteOptions::new()).unwrap();
  let root2 = server.prefix_fallback(&ctx, "/", make_step("root2", false), RouteOptions::new()).unwrap();
  let api1 = server.prefix_fallback(&ctx, "/api", make_step("api1", false), RouteOptions::new()).unwrap();
  let api2 = server.prefix_fallback(&ctx, "/api", make_step("api2", false), RouteOptions::new()).unwrap();
  let api3 = server.prefix_fallback(&ctx, "/api", make_step("api3", false), RouteOptions::new()).unwrap();

  let resp = send(&server, TestRequest::get("/api/v1/test")).await;
  assert_eq!((resp.status(), resp.text().as_str(), resp.headers().get_all("x-trace")), (404, "root1", vec!["api3", "api2", "api1", "root2", "root1"]));
  api2.dispose();
  api3.dispose();
  root2.dispose();
  let resp = send(&server, TestRequest::get("/api/v1/test")).await;
  assert_eq!((resp.status(), resp.text().as_str(), resp.headers().get_all("x-trace")), (404, "root1", vec!["api1", "root1"]));
  api1.dispose();
  root1.dispose();
  let resp = send(&server, TestRequest::get("/api/v1/test")).await;
  assert_eq!((resp.status(), resp.headers().get_all("x-trace").is_empty()), (404, true));

  ctx.fiber().dispose().await.unwrap();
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

  let bad_cases = [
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
    ("POST", "/a\\b"),
  ];
  for (method, target) in bad_cases {
    let req = Request::new(method, target, Headers::new(), None, BodyLimit::default());
    assert!(!req.has_valid_target(), "expected invalid target for {method} {target:?}");
    assert_eq!(server.inject(req).await.status, 400, "inject {method} {target:?}");
    if !target.is_empty() {
      assert_eq!(send(&server, TestRequest::new(method, target)).await.status(), 400, "TCP {method} {target:?}");
    }
  }

  for (target, expected_path) in [("/%41/../b?x=%7e", "/%41/../b"), ("/ok/path?foo=bar", "/ok/path")] {
    let req = Request::new("GET", target, Headers::new(), None, BodyLimit::default());
    assert!(req.has_valid_target() && req.path() == expected_path && req.url() == target);
    assert_eq!(server.inject(req).await.status, 200);
    let live = send(&server, TestRequest::get(target)).await;
    assert_eq!((live.status(), live.text()), (200, format!("GET|{expected_path}|{target}")));
  }

  assert_ne!(send(&server, TestRequest::options("*")).await.status(), 400);
  assert_ne!(inject_req(&server, "OPTIONS", "*", &[], b"").await.0, 400);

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
    .get_async(&ctx, "/items/:id", |req, res| async move {
      res.text(format!("get:{}", req.param("id").unwrap_or_default()));
      Ok(())
    })
    .unwrap();
  server
    .post_async(&ctx, "/items/:id", |req, res| async move {
      res.text(format!("post:{}", req.param("id").unwrap_or_default()));
      Ok(())
    })
    .unwrap();

  let r_get = send(&server, TestRequest::get("/items/9").header("origin", "https://app.example")).await;
  assert_eq!((r_get.status(), r_get.text().as_str()), (200, "get:9"));
  #[cfg(feature = "cors")]
  assert_eq!((r_get.header("access-control-allow-origin").as_deref(), r_get.header("access-control-expose-headers").as_deref()), (Some("https://app.example"), Some("X-Request-Id, X-Total")));

  assert_eq!(send(&server, TestRequest::head("/items/9")).await.status(), 200);
  let r_del = send(&server, TestRequest::delete("/items/9")).await;
  assert_eq!((r_del.status(), r_del.header("allow").as_deref()), (405, Some("GET, HEAD, POST")));

  #[cfg(feature = "cors")]
  {
    let pre = send(&server, TestRequest::options("/items/9").header("origin", "https://admin.example").header("access-control-request-method", "POST")).await;
    assert_eq!(
      (pre.status(), pre.header("access-control-allow-methods").as_deref(), pre.header("access-control-allow-headers").as_deref(), pre.header("access-control-max-age").as_deref()),
      (204, Some("GET, POST"), Some("Authorization, Content-Type"), Some("600"))
    );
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

  let mtime_ms = 1_700_000_000i64 * 1000 + 750;
  for (ims, expected) in
    [("Tue, 14 Nov 2023 22:13:20 GMT", true), ("Wed, 15 Nov 2023 00:00:00 GMT", true), ("Tue, 14 Nov 2023 22:13:19 GMT", false), ("not-a-valid-http-date", false), ("Tue Nov 14 22:13:20 2023", true)]
  {
    let mut h = Headers::new();
    h.set("if-modified-since", ims);
    assert_eq!(is_fresh(&h, None, Some(mtime_ms)), expected, "ims={ims}");
  }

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
  server
    .get_async(&ctx, "/users/:id/files/*path", |req, res| async move {
      let (id, path) = (req.param("id").unwrap_or_default(), req.param("path").unwrap_or_default());
      assert_eq!(path, req.params().wildcard.as_deref().unwrap_or_default());
      res.text(format!("{id}|{path}"));
      Ok(())
    })
    .unwrap();

  assert_eq!(send(&server, TestRequest::get("/static/ping")).await.body(), b"pong");
  assert!(send(&server, TestRequest::post("/echo").body(b"".as_slice())).await.body().is_empty());
  assert_eq!(send(&server, TestRequest::post("/echo").body(b"hello-fast-path".as_slice())).await.body(), b"hello-fast-path");
  assert_eq!(send(&server, TestRequest::post("/limited").body(b"123456789".as_slice())).await.status, 413);
  assert_eq!(send(&server, TestRequest::get("/users/alice%20smith/files/a//b%20c/d.txt")).await.body(), b"alice smith|a/b c/d.txt");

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
  for (path, opts) in [("/slow-default", RouteOptions::new()), ("/slow-override", RouteOptions::new().with_timeout_ms(25))] {
    server
      .on_with_options(&ctx, "GET", path, opts, |_, _| async move {
        std::future::pending::<()>().await;
        Ok(())
      })
      .unwrap();
  }

  let r1 = send(&server, TestRequest::get("/health").header("x-request-id", "rid-fast-1")).await;
  assert_eq!((r1.status, r1.header("x-request-id").as_deref(), r1.text().as_str()), (200, Some("rid-fast-1"), "/health|/health|127.0.0.1"));
  assert_eq!(send(&server, TestRequest::get("/health?k=v&n=2")).await.text(), "/health|/health?k=v&n=2|127.0.0.1");
  assert_eq!(inject_get(&server, "/slow-default").await.0, 408);
  assert_eq!(inject_get(&server, "/slow-override").await.0, 408);

  let ctx0 = Context::new();
  let srv0 = Server::new_in_memory(&ctx0, ServerConfig { request_timeout_ms: 0, compression: CompressionConfig::disabled(), ..ServerConfig::default() }).unwrap();
  text_route(&srv0, &ctx0, "GET", "/ping", "ok");
  assert_eq!(inject_get(&srv0, "/ping").await.0, 200);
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
  assert_eq!((hooked.status, hooked.header("x-req-hook").as_deref(), hooked.header("x-route-hook").as_deref(), hits.load(Ordering::Relaxed)), (200, Some("ran"), Some("ran"), 1));

  let sc = send(&server, TestRequest::get("/health").header("x-short-circuit", "1")).await;
  assert_eq!((sc.status, sc.text().as_str(), sc.header("x-route-hook")), (202, "short-circuited", None));
  assert_eq!(inject_req(&server, "GET", "/health", &[("x-hang-req-hook", "1")], b"").await.0, 408);

  let skipped = send(&server, TestRequest::get("/health").header("x-skip-route", "1")).await;
  assert_eq!((skipped.status, skipped.header("x-route-hook")), (404, None));

  d_req.dispose().await.unwrap();
  d_check.dispose().await.unwrap();
  d_route.dispose().await.unwrap();
  let after = send(&server, TestRequest::get("/health")).await;
  assert_eq!((after.status, after.header("x-req-hook"), after.header("x-route-hook")), (200, None, None));

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn radix_colliding_params_wildcards_middleware_wasm_and_pruning() {
  let ctx = Context::new();
  let server = Server::start(&ctx, ServerConfig::new(0)).await.unwrap();

  server
    .get_async(&ctx, "/users/:id/posts", |req, res| async move {
      let p = req.params();
      assert!(!p.named.contains_key("userId"));
      res.text(format!("posts:id={}", p.named.get("id").cloned().unwrap_or_default()));
      Ok(())
    })
    .unwrap();
  server
    .get_async(&ctx, "/users/:userId/profile", |req, res| async move {
      let p = req.params();
      assert!(!p.named.contains_key("id"));
      res.text(format!("profile:userId={}", p.named.get("userId").cloned().unwrap_or_default()));
      Ok(())
    })
    .unwrap();
  assert_eq!(send(&server, TestRequest::get("/users/alice/posts")).await.text(), "posts:id=alice");
  assert_eq!(send(&server, TestRequest::get("/users/bob/profile")).await.text(), "profile:userId=bob");

  server
    .get(
      &ctx,
      "/chain/:first/:second",
      async_middleware(|req, res, next| async move {
        res.set_header("x-mw-params", format!("{}:{}", req.param("first").unwrap_or_default(), req.param("second").unwrap_or_default()));
        next().await
      }),
      RouteOptions::new(),
    )
    .unwrap();
  server
    .get_async(&ctx, "/chain/:alpha/:beta", |req, res| async move {
      assert!(req.param("first").is_none());
      res.text(format!("{}/{}", req.param("alpha").unwrap_or_default(), req.param("beta").unwrap_or_default()));
      Ok(())
    })
    .unwrap();
  let r_chain = send(&server, TestRequest::get("/chain/one/two")).await;
  assert_eq!((r_chain.status, r_chain.header("x-mw-params").as_deref(), r_chain.text().as_str()), (200, Some("one:two"), "one/two"));

  server
    .get(
      &ctx,
      "/files/*path",
      async_middleware(|req, res, next| async move {
        res.set_header("x-wc-path", req.param("path").unwrap_or_default());
        next().await
      }),
      RouteOptions::new(),
    )
    .unwrap();
  server
    .get(
      &ctx,
      "/files/*rest",
      async_middleware(|req, res, next| async move {
        assert!(req.param("path").is_none());
        res.set_header("x-wc-rest", req.param("rest").unwrap_or_default());
        next().await
      }),
      RouteOptions::new(),
    )
    .unwrap();
  server
    .get_async(&ctx, "/files/*", |req, res| async move {
      let p = req.params();
      assert!(p.named.is_empty());
      res.text(p.wildcard.as_deref().unwrap_or_default());
      Ok(())
    })
    .unwrap();
  let r_wc = send(&server, TestRequest::get("/files/docs/sub/a%20b.txt")).await;
  assert_eq!(
    (r_wc.status, r_wc.header("x-wc-path").as_deref(), r_wc.header("x-wc-rest").as_deref(), r_wc.text().as_str()),
    (200, Some("docs/sub/a b.txt"), Some("docs/sub/a b.txt"), "docs/sub/a b.txt")
  );

  for (pat, key, prefix, forbidden) in [("/wasm/:id/a", "id", "a", None), ("/wasm/:userId/b", "userId", "b", Some("id"))] {
    server
      .register_typed_wasm_route(
        &ctx,
        "GET",
        pat,
        Arc::new(move |env: HttpRequestEnvelope| {
          Box::pin(async move {
            if let Some(f) = forbidden {
              assert!(!env.params.contains_key(f));
            }
            Ok(HttpResponseEnvelope { status: 200, status_text: "OK".into(), headers: vec![], body: format!("{prefix}:{}", env.params.get(key).cloned().unwrap_or_default()).into_bytes() })
          })
        }),
        RouteOptions::new(),
      )
      .unwrap();
  }
  assert_eq!(send(&server, TestRequest::get("/wasm/42/a")).await.text(), "a:42");
  assert_eq!(send(&server, TestRequest::get("/wasm/99/b")).await.text(), "b:99");

  let old_param = server
    .get_async(&ctx, "/reuse/:oldParam/leaf", |req, res| async move {
      res.text(req.param("oldParam").unwrap_or_default());
      Ok(())
    })
    .unwrap();
  let old_wc = server
    .get_async(&ctx, "/reuse-wc/*oldWc", |req, res| async move {
      res.text(req.param("oldWc").unwrap_or_default());
      Ok(())
    })
    .unwrap();
  assert_eq!(send(&server, TestRequest::get("/reuse/v1/leaf")).await.text(), "v1");
  old_param.dispose();
  old_wc.dispose();
  assert_eq!(send(&server, TestRequest::get("/reuse/v1/leaf")).await.status, 404);
  assert_eq!(send(&server, TestRequest::get("/reuse-wc/a/b")).await.status, 404);

  server
    .get_async(&ctx, "/reuse/:newParam/leaf", |req, res| async move {
      assert!(req.param("oldParam").is_none());
      res.text(req.param("newParam").unwrap_or_default());
      Ok(())
    })
    .unwrap();
  server
    .get_async(&ctx, "/reuse-wc/*newWc", |req, res| async move {
      assert!(req.param("oldWc").is_none());
      res.text(req.param("newWc").unwrap_or_default());
      Ok(())
    })
    .unwrap();
  assert_eq!(send(&server, TestRequest::get("/reuse/v2/leaf")).await.text(), "v2");
  assert_eq!(send(&server, TestRequest::get("/reuse-wc/x/y")).await.text(), "x/y");

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn route_group_register_typed_wasm_route_applies_prefix_hooks_options_and_params() {
  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;

  let users = server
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
    .on_send(|_, res| {
      Box::pin(async move {
        res.set_header("x-group-on-send", "done");
        Ok(())
      })
    })
    .group("/users");
  assert_eq!(users.prefix(), "/api/v1/users");

  users
    .register_typed_wasm_route(
      "POST",
      "/:userId/items/:itemId",
      Arc::new(|env: HttpRequestEnvelope| {
        Box::pin(async move {
          let uid = env.params.get("userId").cloned().unwrap_or_default();
          let iid = env.params.get("itemId").cloned().unwrap_or_default();
          Ok(HttpResponseEnvelope {
            status: 201,
            status_text: "Created".into(),
            headers: vec![("x-wasm-handler".into(), "grouped".into())],
            body: format!("{uid}:{iid}:{}", String::from_utf8_lossy(&env.body)).into_bytes(),
          })
        })
      }),
      RouteOptions::new().with_meta("scope", "users"),
    )
    .unwrap();

  let unauth = send(&server, TestRequest::post("/api/v1/users/u1/items/i2").body(b"hello".to_vec())).await;
  assert_eq!((unauth.status, unauth.text().as_str(), unauth.header("x-group-on-send").as_deref()), (401, "unauthorized", Some("done")));

  let ok = send(&server, TestRequest::post("/api/v1/users/u1/items/i2").header("x-auth", "secret").body(b"hello".to_vec())).await;
  assert_eq!(
    (ok.status, ok.header("x-group-pre").as_deref(), ok.header("x-wasm-handler").as_deref(), ok.header("x-group-on-send").as_deref(), ok.text().as_str()),
    (201, Some("ok"), Some("grouped"), Some("done"), "u1:i2:hello")
  );
  assert_eq!(send(&server, TestRequest::post("/api/v1/users/u1/items/i2").header("x-auth", "secret").body(vec![b'z'; 64])).await.status, 413);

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
  assert!(!req.has_ext::<AuthUser>() && req.ext::<AuthUser>().is_none() && req.remove_ext::<AuthUser>().is_none());

  assert!(req.insert_ext(AuthUser { id: 7, role: "admin".into() }).is_none());
  assert!(req.has_ext::<AuthUser>() && req.ext::<AuthUser>().as_deref() == Some(&AuthUser { id: 7, role: "admin".into() }));

  let replaced = req.insert_ext(AuthUser { id: 9, role: "editor".into() });
  assert_eq!(replaced.as_deref(), Some(&AuthUser { id: 7, role: "admin".into() }));
  assert_eq!(req.ext::<AuthUser>().as_deref(), Some(&AuthUser { id: 9, role: "editor".into() }));

  let cloned = req.clone();
  assert!(req.insert_ext(NonCloneToken("secret-tok".into())).is_none());
  assert_eq!(cloned.ext::<NonCloneToken>().map(|t| t.0.clone()).as_deref(), Some("secret-tok"));
  assert_eq!(cloned.remove_ext::<NonCloneToken>().as_ref().map(|t| t.0.as_str()), Some("secret-tok"));
  assert!(!req.has_ext::<NonCloneToken>() && req.ext::<NonCloneToken>().is_none());
}

#[tokio::test]
async fn request_extensions_propagate_across_hooks_middleware_handler_and_live_tcp() {
  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;

  server
    .all(
      &ctx,
      "/api/*rest",
      async_middleware(|req, _, next| async move {
        req.insert_ext(TraceTag("mw-trace"));
        next().await
      }),
      RouteOptions::new(),
    )
    .unwrap();
  server
    .group(&ctx, "/api")
    .pre_handler(|req, _| {
      Box::pin(async move {
        req.insert_ext(AuthUser { id: 42, role: "member".into() });
        Ok(None)
      })
    })
    .on_send(|req, res| {
      Box::pin(async move {
        if let Some(u) = req.ext::<AuthUser>() {
          res.set_header("x-ext-user", format!("{}:{}", u.id, u.role));
        }
        if let Some(t) = req.ext::<TraceTag>() {
          res.set_header("x-ext-trace", t.0);
        }
        Ok(())
      })
    })
    .get_async("/profile", |req, res| async move {
      let (u, t) = (req.ext::<AuthUser>().unwrap(), req.ext::<TraceTag>().unwrap());
      res.text(format!("{}|{}|{}", u.id, u.role, t.0));
      Ok(())
    })
    .unwrap();

  let (status, hdrs, body) = inject_get(&server, "/api/profile").await;
  assert_eq!((status, hdrs.get("x-ext-user").as_deref(), hdrs.get("x-ext-trace").as_deref(), body.as_slice()), (200, Some("42:member"), Some("mw-trace"), &b"42|member|mw-trace"[..]));

  server
    .all(
      &ctx,
      "/live",
      async_middleware(|req, _, next| async move {
        req.insert_ext(NonCloneToken("tcp-token".into()));
        next().await
      }),
      RouteOptions::new(),
    )
    .unwrap();
  server
    .get_async(&ctx, "/live", |req, res| async move {
      res.text(req.ext::<NonCloneToken>().unwrap().0.clone());
      Ok(())
    })
    .unwrap();
  let live = send(&server, TestRequest::get("/live")).await;
  assert_eq!((live.status(), live.text().as_str()), (200, "tcp-token"));

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn error_redaction_and_expose_internal_errors_in_both_formats() {
  for (format, expected_ct) in [(ErrorFormat::ProblemDetails, "application/problem+json"), (ErrorFormat::Legacy, "application/json")] {
    for expose in [false, true] {
      let ctx = Context::new();
      let observed = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
      let obs = Arc::clone(&observed);
      ctx
        .events()
        .on_cascade_async::<ServerErrorEvent, _>(
          move |p, next| {
            let obs = Arc::clone(&obs);
            Box::pin(async move {
              obs.lock().unwrap().push(p.error.to_string());
              next().await
            })
          },
          Default::default(),
        )
        .unwrap();

      let server = start_server(&ctx, ServerConfig { error_format: format, expose_internal_errors: expose, ..ServerConfig::default() }).await;
      server.get_async(&ctx, "/panic", |_, _| async move { panic!("secret-db-password") }).unwrap();
      server.get_async(&ctx, "/internal", |_, _| async move { Err(ServerError::internal("db-dsn-secret")) }).unwrap();
      server.get_async(&ctx, "/core", |_, _| async move { Err(ServerError::Core(cordis_core::CoreError::from(cordis_core::CoreErrorKind::Custom("core-custom-secret".into())))) }).unwrap();
      server.get_async(&ctx, "/http-err", |_, _| async move { Err(HttpError::new(418, Some("teapot-msg")).into()) }).unwrap();

      for (path, secret) in [("/panic", "secret-db-password"), ("/internal", "db-dsn-secret"), ("/core", "core-custom-secret")] {
        let r = send(&server, TestRequest::get(path)).await;
        let body = r.text();
        assert_eq!((r.status(), r.header("content-type").as_deref()), (500, Some(expected_ct)));
        assert!(body.contains("INTERNAL_ERROR"), "{path} ({format:?}, expose={expose}): {body}");
        if expose && path != "/panic" {
          assert!(body.contains(secret), "expected `{secret}` in {body}");
        } else if !expose {
          assert!(!body.contains(secret) && body.contains("Internal Server Error"), "leaked `{secret}` in {body}");
        }
      }
      let http_err = send(&server, TestRequest::get("/http-err")).await;
      assert_eq!(http_err.status(), 418);
      assert!(http_err.text().contains("teapot-msg"));

      let seen = observed.lock().unwrap().clone();
      for secret in ["secret-db-password", "db-dsn-secret", "core-custom-secret"] {
        assert!(seen.iter().any(|m| m.contains(secret)), "missing `{secret}` in {seen:?}");
      }
      ctx.fiber().dispose().await.unwrap();
    }
  }

  // Custom ServerErrorEvent handler finalizing a custom response still receives the full panic error
  let ctx = Context::new();
  let custom_seen = Arc::new(std::sync::Mutex::new(None::<String>));
  let obs = Arc::clone(&custom_seen);
  ctx
    .events()
    .on_cascade_async::<ServerErrorEvent, _>(
      move |p, _| {
        let obs = Arc::clone(&obs);
        Box::pin(async move {
          *obs.lock().unwrap() = Some(p.error.to_string());
          p.res.status(500).text("custom-handled");
          Ok(Ok(()))
        })
      },
      Default::default(),
    )
    .unwrap();
  let server = start_server(&ctx, ServerConfig::default()).await;
  server.get_async(&ctx, "/panic", |_, _| async move { panic!("secret-db-password") }).unwrap();
  let resp = send(&server, TestRequest::get("/panic")).await;
  assert_eq!((resp.status(), resp.text().as_str()), (500, "custom-handled"));
  assert!(custom_seen.lock().unwrap().as_deref().is_some_and(|m| m.contains("secret-db-password")));
  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn arc_swap_snapshot_concurrent_mutation_custom_method_405_and_deferred_query() {
  let ctx = Context::new();
  let server = Server::new_in_memory(&ctx, ServerConfig::default()).unwrap();

  text_route(&server, &ctx, "GET", "/exact", "get-ok");
  text_route(&server, &ctx, "OPTIONS", "/exact", "opt-ok");
  text_route(&server, &ctx, "PURGE", "/custom", "purged");

  let (s, h, _) = inject_req(&server, "DELETE", "/exact", &[], b"").await;
  assert_eq!((s, h.get("allow").as_deref()), (405, Some("GET, HEAD, OPTIONS")));
  assert_eq!(inject_req(&server, "PURGE", "/custom", &[], b"").await.0, 200);
  let (s, h, _) = inject_get(&server, "/custom").await;
  assert_eq!((s, h.get("allow").as_deref()), (405, Some("PURGE")));

  let req_no_q = Request::new("GET", "/exact", Headers::new(), None, BodyLimit::default());
  assert!(req_no_q.query().is_empty() && req_no_q.query_param("a").is_none());
  let req_q = Request::new("GET", "/exact?a=1&b=hello%20world", Headers::new(), None, BodyLimit::default());
  assert_eq!((req_q.path(), req_q.query_param("a"), req_q.query_param("b"), req_q.query().len()), ("/exact", Some("1"), Some("hello world"), 2));

  let tasks: Vec<_> = (0..8usize)
    .map(|i| {
      let srv = server.clone();
      tokio::spawn(async move {
        for _ in 0..20 {
          assert_eq!(inject_get(&srv, "/exact").await.0, 200, "reader {i}");
        }
      })
    })
    .collect();
  for j in 0..10usize {
    let h = server
      .get_async(&ctx, format!("/dyn/{j}/:id"), |_, res| async move {
        res.text("ok");
        Ok(())
      })
      .unwrap();
    let (s, hdrs, _) = inject_req(&server, "POST", &format!("/dyn/{j}/99"), &[], b"").await;
    assert_eq!((s, hdrs.get("allow").as_deref()), (405, Some("GET, HEAD")));
    h.dispose();
    assert_eq!(inject_get(&server, &format!("/dyn/{j}/99")).await.0, 404);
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
  for (path, expected) in [
    ("/index.HTML", "text/html; charset=utf-8"),
    ("/assets/app.Mjs", "text/javascript; charset=utf-8"),
    ("/img/logo.PNG", "image/png"),
    ("/fonts/a.WOFF2", "font/woff2"),
    ("/bin/mod.wasm", "application/wasm"),
    ("/archive.tar.gz", "application/octet-stream"),
    ("/no_extension", "application/octet-stream"),
    ("/emoji.🦀", "application/octet-stream"),
  ] {
    assert_eq!(mime_type_for_path(path), expected);
  }
}

#[tokio::test]
async fn error_hooks_reset_pre_error_response_for_passive_and_active_handlers() {
  // 1. Passive ServerErrorEvent logging hook still produces default 500 fallback
  {
    let ctx = Context::new();
    let seen = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let obs = Arc::clone(&seen);
    ctx
      .events()
      .on_cascade_async::<ServerErrorEvent, _>(
        move |p, next| {
          let obs = Arc::clone(&obs);
          Box::pin(async move {
            obs.lock().unwrap().push(p.error.to_string());
            next().await
          })
        },
        Default::default(),
      )
      .unwrap();

    let server = start_server(&ctx, ServerConfig::default()).await;
    let g = server.group(&ctx, "");
    g.register_http_with_hooks(
      "GET",
      "/on-send-err",
      async_handler(|_, res| async move {
        res.set_header("content-length", "2").set_header("content-encoding", "gzip").text("ok");
        Ok(())
      }),
      RouteOptions::new(),
      RouteHooks::new().on_send(|_, _| Box::pin(async { Err(ServerError::internal("on-send-boom")) })),
    )
    .unwrap();
    g.register_http_with_hooks(
      "GET",
      "/on-send-panic",
      async_handler(|_, res| async move {
        res.text("ok");
        Ok(())
      }),
      RouteOptions::new(),
      RouteHooks::new().on_send(|_, _| Box::pin(async { panic!("on-send-panic-boom") })),
    )
    .unwrap();
    server
      .get_async(&ctx, "/post-write-err", |_, res| async move {
        res.status(200).set_header("content-length", "15").text("already-written");
        Err(ServerError::internal("post-write-boom"))
      })
      .unwrap();

    for path in ["/on-send-err", "/on-send-panic", "/post-write-err"] {
      let r = send(&server, TestRequest::get(path)).await;
      let body = r.text();
      assert_eq!((r.status(), r.header("content-type").as_deref(), r.header("content-encoding")), (500, Some("application/json"), None), "path={path}");
      assert!(body.contains("INTERNAL_ERROR") && !body.contains("already-written"), "path={path}: {body}");
    }
    assert_eq!(seen.lock().unwrap().len(), 3);
    ctx.fiber().dispose().await.unwrap();
  }

  // 2. Active ServerErrorEvent hook writes custom 503 after pre-error writes
  {
    let ctx = Context::new();
    ctx
      .events()
      .on_cascade_async::<ServerErrorEvent, _>(
        |p, _| {
          Box::pin(async move {
            assert!(!p.res.is_finalized());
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
        async_handler(|_, res| async move {
          res.set_header("content-type", "text/html").set_header("content-encoding", "gzip").text("<h1>ok</h1>");
          Ok(())
        }),
        RouteOptions::new(),
        RouteHooks::new().on_send(|_, _| Box::pin(async { Err(ServerError::internal("on-send-boom")) })),
      )
      .unwrap();
    server
      .get_async(&ctx, "/post-write-err", |_, res| async move {
        res.status(200).text("already-written");
        Err(ServerError::internal("post-write-boom"))
      })
      .unwrap();

    for path in ["/on-send-err", "/post-write-err"] {
      let r = send(&server, TestRequest::get(path)).await;
      assert_eq!((r.status(), r.header("content-type").as_deref(), r.header("content-encoding"), r.text().as_str()), (503, Some("text/plain; charset=utf-8"), None, "custom-error-fallback"));
    }
    ctx.fiber().dispose().await.unwrap();
  }
}

#[tokio::test]
async fn response_inspection_and_header_removal_in_on_send_hooks() {
  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;

  let mut hdrs = Headers::new();
  hdrs.set("X-Keep", "1");
  hdrs.set("X-Drop", "2");
  hdrs.set("Vary", "Origin");
  hdrs.retain_keys(|k| matches!(k, "x-keep" | "vary"));
  assert_eq!((hdrs.get("x-keep").as_deref(), hdrs.get("vary").as_deref(), hdrs.get("x-drop")), (Some("1"), Some("Origin"), None));

  let observed = Arc::new(std::sync::Mutex::new(Vec::<(u16, Option<String>, bool, bool)>::new()));
  let obs_hook = Arc::clone(&observed);

  let group = server.group(&ctx, "/inspect").on_send(move |_, res| {
    let obs = Arc::clone(&obs_hook);
    Box::pin(async move {
      let status = res.status_code();
      let token = res.header("X-Internal-Token");
      let had_token = res.has_header("x-internal-token");
      let had_missing = res.has_header("x-does-not-exist");
      obs.lock().unwrap().push((status, token, had_token, had_missing));
      res.remove_header("X-Internal-Token").set_header("x-observed-status", status.to_string());
      assert!(!res.has_header("x-internal-token"));
      assert_eq!(res.header("x-internal-token"), None);
      Ok(())
    })
  });

  group
    .get_async("/created", |_, res| async move {
      res.status(201).set_header("X-Internal-Token", "secret-42").set_header("x-public", "visible").text("created");
      Ok(())
    })
    .unwrap();

  let r = send(&server, TestRequest::get("/inspect/created")).await;
  assert_eq!(r.status(), 201);
  assert_eq!(r.text(), "created");
  assert_eq!(r.header("x-observed-status").as_deref(), Some("201"));
  assert_eq!(r.header("x-public").as_deref(), Some("visible"));
  assert_eq!(r.header("x-internal-token"), None);
  assert_eq!(*observed.lock().unwrap(), vec![(201, Some("secret-42".into()), true, false)]);

  ctx.fiber().dispose().await.unwrap();
}

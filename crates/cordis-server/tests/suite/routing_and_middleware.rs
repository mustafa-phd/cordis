mod routing_and_core {
  use std::sync::Arc;
  use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

  use crate::common::{TestRequest, inject_get, inject_req, send, send_raw, start_server, text_route};
  use cordis_core::Context;
  use cordis_server::http::{format_http_date, is_fresh};
  use cordis_server::{
    BodyLimit, CompressionConfig, ErrorFormat, Headers, HttpError, HttpRequestEnvelope, HttpResponseData, HttpResponseEnvelope, Request, RouteHooks, RouteOptions, RoutePatternDescriptor, Server,
    ServerConfig, ServerError, ServerErrorEvent, ServerIntercept, ServerRequestEvent, ServerRouteCheckEvent, ServerRouteRequestEvent, async_handler, async_middleware,
  };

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
    let (http_unlim, url_unlim) = (http.clone(), format!("{}/unlimited", server.public_url()));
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
      .fallback_typed_wasm(Arc::new(|env: HttpRequestEnvelope| {
        Box::pin(async move {
          Ok(HttpResponseEnvelope { status: 404, status_text: "Not Found".into(), headers: vec![("x-wasm-fb".into(), "1".into())], body: format!("wasm-fb:{}", env.path).into_bytes() })
        })
      }))
      .unwrap();

    for (path, status, body, pre, send_h) in [
      ("/api/v1/missing", 404, "v1-fb:/api/v1/missing", Some("yes"), Some("yes")),
      ("/api/v1/pass", 404, "api-fb:/api/v1/pass", Some("yes"), Some("yes")),
      ("/custom-ok", 200, "custom-200", None, None),
      ("/fallthrough", 404, "root-fb:/fallthrough", None, None),
    ] {
      let r = send(&server, TestRequest::get(path)).await;
      assert_eq!((r.status, r.text().as_str(), r.header("x-api-pre").as_deref(), r.header("x-api-send").as_deref()), (status, body, pre, send_h));
    }
    let r_seg = send(&server, TestRequest::get("/api-other")).await;
    assert_eq!((r_seg.status, r_seg.text().as_str(), r_seg.headers().has("x-request-id"), r_seg.header("x-content-type-options").as_deref()), (404, "root-fb:/api-other", true, Some("nosniff")));
    let r_405 = send(&server, TestRequest::post("/api/only-get")).await;
    assert_eq!((r_405.status, r_405.header("allow").as_deref()), (405, Some("GET, HEAD")));
    let r_wasm = send(&server, TestRequest::get("/wasm-scope/anything")).await;
    assert_eq!((r_wasm.status, r_wasm.header("x-wasm-fb").as_deref(), r_wasm.text().as_str()), (404, Some("1"), "wasm-fb:/wasm-scope/anything"));

    v1_fb.dispose();
    let r_after = send(&server, TestRequest::get("/api/v1/missing")).await;
    assert_eq!((r_after.status, r_after.text().as_str(), server.routes().len()), (404, "api-fb:/api/v1/missing", 2));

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
    for slow in ["/slow-default", "/slow-override"] {
      assert_eq!(inject_get(&server, slow).await.0, 408);
    }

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

    for d in [d_req, d_check, d_route] {
      d.dispose().await.unwrap();
    }
    let after = send(&server, TestRequest::get("/health")).await;
    assert_eq!((after.status, after.header("x-req-hook"), after.header("x-route-hook")), (200, None, None));
    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn radix_colliding_params_wildcards_middleware_wasm_and_pruning() {
    let ctx = Context::new();
    let server = Server::start(&ctx, ServerConfig::new(0)).await.unwrap();

    for (pat, key, forbidden, prefix) in [("/users/:id/posts", "id", "userId", "posts"), ("/users/:userId/profile", "userId", "id", "profile")] {
      server
        .get_async(&ctx, pat, move |req, res| async move {
          let p = req.params();
          assert!(!p.named.contains_key(forbidden));
          res.text(format!("{prefix}:{key}={}", p.named.get(key).cloned().unwrap_or_default()));
          Ok(())
        })
        .unwrap();
    }
    assert_eq!(
      (send(&server, TestRequest::get("/users/alice/posts")).await.text(), send(&server, TestRequest::get("/users/bob/profile")).await.text()),
      ("posts:id=alice".into(), "profile:userId=bob".into())
    );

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
            next().await
          }),
          RouteOptions::new(),
        )
        .unwrap();
    }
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
    assert_eq!((send(&server, TestRequest::get("/wasm/42/a")).await.text(), send(&server, TestRequest::get("/wasm/99/b")).await.text()), ("a:42".into(), "b:99".into()));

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
    assert_eq!((send(&server, TestRequest::get("/reuse/v1/leaf")).await.status, send(&server, TestRequest::get("/reuse-wc/a/b")).await.status), (404, 404));

    for (pat, key, forbidden) in [("/reuse/:newParam/leaf", "newParam", "oldParam"), ("/reuse-wc/*newWc", "newWc", "oldWc")] {
      server
        .get_async(&ctx, pat, move |req, res| async move {
          assert!(req.param(forbidden).is_none());
          res.text(req.param(key).unwrap_or_default());
          Ok(())
        })
        .unwrap();
    }
    assert_eq!((send(&server, TestRequest::get("/reuse/v2/leaf")).await.text(), send(&server, TestRequest::get("/reuse-wc/x/y")).await.text()), ("v2".into(), "x/y".into()));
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
        server.get_async(&ctx, "/core", |_, _| async move { Err(ServerError::Core(cordis_core::CoreError::Custom("core-custom-secret".into()))) }).unwrap();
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
}

mod extractors_and_handlers {
  use crate::common::{TestRequest, send, start_server};
  use cordis_core::Context;
  use cordis_server::accept::negotiate_media_type;
  use cordis_server::cookie::{CookieOptions, SameSite, format_set_cookie};
  use cordis_server::{BodyLimit, Headers, POSTCARD_CONTENT_TYPE, Request, Response, RouteOptions, Server, ServerConfig, ServerError, async_handler, async_middleware};
  use serde::{Deserialize, Serialize};
  use serde_json::{Value, json};

  #[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
  struct SearchQuery {
    q: String,
    #[serde(default = "default_page")]
    page: u32,
    tag: Option<String>,
  }
  fn default_page() -> u32 {
    1
  }

  #[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
  struct OptionalQuery {
    q: Option<String>,
    #[serde(default)]
    limit: u32,
  }

  #[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
  struct LoginForm {
    username: String,
    remember: bool,
    note: Option<String>,
  }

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

  #[tokio::test]
  async fn extractor_json_form_and_body_limit() {
    let ctx = Context::new();
    let server = start_server(&ctx, ServerConfig::default()).await;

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

    let ok = send(&server, TestRequest::post("/json").header("content-type", "application/json").body(br#"{"a":1}"#.to_vec())).await;
    assert_eq!(ok.status, 200);
    assert!(ok.text().contains(r#""a":1"#));
    assert_eq!(send(&server, TestRequest::post("/json").body(b"{bad".to_vec())).await.status, 400);
    assert_eq!(send(&server, TestRequest::post("/limited").body(vec![b'x'; 128])).await.status, 413);

    let form = send(&server, TestRequest::post("/form").header("content-type", "application/x-www-form-urlencoded").body(b"name=alice&role=admin".to_vec())).await;
    assert_eq!(form.status, 200);
    assert!(form.text().contains("alice"));
    assert_eq!(send(&server, TestRequest::post("/form").header("content-type", "text/plain").body(b"a=1".to_vec())).await.status, 415);

    ctx.fiber().dispose().await.unwrap();
  }

  #[test]
  fn cookie_format_set_cookie_defaults_and_samesite_validation() {
    let set_hdr = format_set_cookie("sid", "sid-123", &CookieOptions::new()).unwrap();
    assert!(set_hdr.contains("HttpOnly") && set_hdr.contains("SameSite=Lax"));
    assert!(format_set_cookie("sid", "val", &CookieOptions { same_site: Some(SameSite::None), secure: false, ..CookieOptions::default() }).is_err());
  }

  #[tokio::test]
  async fn query_param_and_query_as_extractors() {
    let ctx = Context::new();
    let server = start_server(&ctx, ServerConfig::default()).await;

    server
      .get_async(&ctx, "/search", |req, res| async move {
        let first_tag = req.query_param("tag").map(str::to_owned);
        let parsed: SearchQuery = req.query_as()?;
        res.json(&json!({ "parsed": parsed, "first_tag": first_tag }))?;
        Ok(())
      })
      .unwrap();
    server
      .get_async(&ctx, "/optional", |req, res| async move {
        res.json(&req.query_as::<OptionalQuery>()?)?;
        Ok(())
      })
      .unwrap();
    server
      .get_async(&ctx, "/dup", |req, res| async move {
        let first_tag = req.query_param("tag").map(str::to_owned);
        let pairs: Vec<(String, String)> = req.query_as()?;
        res.json(&json!({ "first_tag": first_tag, "pairs": pairs }))?;
        Ok(())
      })
      .unwrap();

    let resp = send(&server, TestRequest::get("/search?q=hello%20world&tag=rust")).await;
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json();
    assert_eq!((&body["parsed"]["q"], &body["parsed"]["page"], &body["parsed"]["tag"], &body["first_tag"]), (&json!("hello world"), &json!(1), &json!("rust"), &json!("rust")));

    let dup = send(&server, TestRequest::get("/dup?tag=rust&tag=web")).await;
    assert_eq!(dup.status(), 200);
    let body: Value = dup.json();
    assert_eq!(body["first_tag"], "rust");
    assert_eq!(body["pairs"], json!([["tag", "rust"], ["tag", "web"]]));

    let empty_ok = send(&server, TestRequest::get("/optional")).await;
    assert_eq!(empty_ok.status(), 200);
    assert_eq!(empty_ok.json::<OptionalQuery>(), OptionalQuery { q: None, limit: 0 });

    for bad_url in ["/search?q=ok&tag=rust&tag=web", "/search?page=2", "/search?q=ok&page=notanumber"] {
      let r = send(&server, TestRequest::get(bad_url)).await;
      assert_eq!(r.status(), 400, "url={bad_url}");
      assert_eq!(r.json::<Value>()["code"], "INVALID_QUERY");
    }

    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn param_as_and_params_as_extractors() {
    let ctx = Context::new();
    let server = start_server(&ctx, ServerConfig::default()).await;

    server
      .get_async(&ctx, "/orgs/:org/items/:id", |req, res| async move {
        let id: u64 = req.param_as("id")?;
        let all: OrgItemParams = req.params_as()?;
        assert_eq!(id, all.id);
        res.json(&all)?;
        Ok(())
      })
      .unwrap();
    server
      .get_async(&ctx, "/missing-param", |req, res| async move {
        let _: u64 = req.param_as("id")?;
        res.text("unreachable");
        Ok(())
      })
      .unwrap();
    server
      .get_async(&ctx, "/empty-params", |req, res| async move {
        res.json(&req.params_as::<OptionalQuery>()?)?;
        Ok(())
      })
      .unwrap();

    let ok = send(&server, TestRequest::get("/orgs/cordis%20labs/items/42")).await;
    assert_eq!(ok.status(), 200);
    assert_eq!(ok.json::<OrgItemParams>(), OrgItemParams { org: "cordis labs".into(), id: 42 });

    for bad_url in ["/orgs/cordis/items/abc", "/missing-param"] {
      let r = send(&server, TestRequest::get(bad_url)).await;
      assert_eq!(r.status(), 400, "url={bad_url}");
      assert_eq!(r.json::<Value>()["code"], "INVALID_PARAM");
    }

    let empty = send(&server, TestRequest::get("/empty-params")).await;
    assert_eq!(empty.status(), 200);
    assert_eq!(empty.json::<OptionalQuery>(), OptionalQuery { q: None, limit: 0 });

    #[derive(Debug, PartialEq, serde::Deserialize, serde::Serialize)]
    struct NewtypeId(u32);
    #[derive(Debug, PartialEq, serde::Deserialize, serde::Serialize)]
    #[serde(rename_all = "lowercase")]
    enum Mode {
      Fast,
      Safe,
    }
    #[derive(Debug, PartialEq, serde::Deserialize, serde::Serialize)]
    struct RichParams {
      id: NewtypeId,
      flag: bool,
      ratio: f64,
      ch: char,
      mode: Mode,
      #[serde(default)]
      opt: Option<u16>,
    }
    server
      .get_async(&ctx, "/rich/:id/:flag/:ratio/:ch/:mode", |req, res| async move {
        let p: RichParams = req.params_as()?;
        res.json(&p)?;
        Ok(())
      })
      .unwrap();
    let rich = send(&server, TestRequest::get("/rich/7/true/1.5/x/fast")).await;
    assert_eq!(rich.status(), 200);
    assert_eq!(rich.json::<RichParams>(), RichParams { id: NewtypeId(7), flag: true, ratio: 1.5, ch: 'x', mode: Mode::Fast, opt: None });
    for bad in ["/rich/7/notbool/1.5/x/fast", "/rich/7/true/1.5/ab/fast", "/rich/7/true/1.5/x/unknown"] {
      let r = send(&server, TestRequest::get(bad)).await;
      assert_eq!(r.status(), 400, "url={bad}");
      assert_eq!(r.json::<Value>()["code"], "INVALID_PARAM");
    }

    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn form_as_enforces_content_type_body_limit_and_decoding() {
    let ctx = Context::new();
    let server = start_server(&ctx, ServerConfig::default()).await;

    server
      .on_with_options(&ctx, "POST", "/login", RouteOptions::new().with_body_limit(BodyLimit::Bytes(64)), |req, res| async move {
        res.json(&req.form_as::<LoginForm>().await?)?;
        Ok(())
      })
      .unwrap();

    let ok =
      send(&server, TestRequest::post("/login").header("content-type", "application/x-www-form-urlencoded; charset=utf-8").body(b"username=alice%40example.com&remember=true&note=hi+there".to_vec()))
        .await;
    assert_eq!(ok.status(), 200);
    assert_eq!(ok.json::<LoginForm>(), LoginForm { username: "alice@example.com".into(), remember: true, note: Some("hi there".into()) });

    assert_eq!(send(&server, TestRequest::post("/login").header("content-type", "application/json").body(b"{}".to_vec())).await.status(), 415);

    let bad = send(&server, TestRequest::post("/login").header("content-type", "application/x-www-form-urlencoded").body(b"username=bob&remember=maybe".to_vec())).await;
    assert_eq!(bad.status(), 400);
    assert_eq!(bad.json::<Value>()["code"], "INVALID_FORM");

    let big = format!("username={}&remember=true", "x".repeat(128));
    let too_big = send(&server, TestRequest::post("/login").header("content-type", "application/x-www-form-urlencoded").body(big.into_bytes())).await;
    assert_eq!(too_big.status(), 413);
    assert_eq!(too_big.json::<Value>()["code"], "PAYLOAD_TOO_LARGE");

    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn request_and_response_cookie_redirect_and_postcard_helpers() {
    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    enum NestedPostcard {
      Leaf(u32),
      Wrap(Box<NestedPostcard>),
    }

    let ctx = Context::new();
    let server = start_server(&ctx, ServerConfig::default()).await;
    server
      .get_async(&ctx, "/cookie-read", |req, res| async move {
        res.json(&json!({ "session": req.cookie("session").unwrap_or("missing"), "theme": req.cookie("theme").unwrap_or("none") }))?;
        Ok(())
      })
      .unwrap();
    server
      .get_async(&ctx, "/cookie-set", |_, res| async move {
        let sid = CookieOptions::new().with_path("/").with_max_age(3600).with_http_only(true).with_secure(true).with_same_site(SameSite::Strict);
        let theme = CookieOptions::new().with_path("/").with_http_only(false).with_same_site(SameSite::Lax);
        res.set_cookie("session", "tok123", &sid)?.set_cookie("theme", "dark", &theme)?.text("ok");
        Ok(())
      })
      .unwrap();
    server
      .get_async(&ctx, "/redir-default", |_, res| async move {
        res.redirect("/dashboard")?;
        Ok(())
      })
      .unwrap();
    server
      .post_async(&ctx, "/redir-temp", |_, res| async move {
        res.redirect_temporary("/v2/submit")?;
        Ok(())
      })
      .unwrap();
    server
      .get_async(&ctx, "/redir-perm", |_, res| async move {
        res.redirect_permanent("https://example.com/new")?;
        Ok(())
      })
      .unwrap();
    server
      .get_async(&ctx, "/redir-302", |_, res| async move {
        res.redirect_with_status(302, "/found")?;
        Ok(())
      })
      .unwrap();
    server
      .post_async(&ctx, "/postcard", |req, res| async move {
        let mut msg: PostcardEcho = req.postcard().await?;
        msg.tags.push("server".into());
        res.postcard(&msg)?;
        Ok(())
      })
      .unwrap();
    server
      .post_async(&ctx, "/postcard-nested", |req, res| async move {
        res.postcard(&req.postcard::<NestedPostcard>().await?)?;
        Ok(())
      })
      .unwrap();
    server
      .on_with_options(&ctx, "POST", "/postcard-capped", RouteOptions::new().with_body_limit(BodyLimit::Bytes(128)), |req, res| async move {
        let _: Vec<u8> = req.postcard().await?;
        res.text("ok");
        Ok(())
      })
      .unwrap();

    let rc = send(&server, TestRequest::get("/cookie-read").header("cookie", "session=abc123; theme=solarized")).await;
    assert_eq!((rc.status(), rc.json::<Value>()), (200, json!({ "session": "abc123", "theme": "solarized" })));
    assert_eq!(send(&server, TestRequest::get("/cookie-read")).await.json::<Value>()["session"], "missing");

    let rset = send(&server, TestRequest::get("/cookie-set")).await;
    let set_cookies = rset.headers().get_all("set-cookie");
    assert_eq!((rset.status(), set_cookies.len()), (200, 2));
    assert!(["session=tok123", "Max-Age=3600", "HttpOnly", "Secure", "SameSite=Strict"].iter().all(|s| set_cookies[0].contains(s)));
    assert!(set_cookies[1].contains("theme=dark") && !set_cookies[1].contains("HttpOnly") && set_cookies[1].contains("SameSite=Lax"));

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
      assert!(res.redirect(bad_loc).is_err(), "loc={bad_loc:?}");
    }
    assert!(res.redirect_with_status(200, "/ok").is_err() && res.redirect_with_status(404, "/ok").is_err());
    assert!(res.set_cookie("bad;name", "val", &CookieOptions::new()).is_err());
    assert!(res.set_cookie("ok", "val", &CookieOptions::new().with_same_site(SameSite::None).with_secure(false)).is_err());

    let encoded = postcard::to_allocvec(&PostcardEcho { id: 7, label: "cordis".into(), tags: vec!["rust".into()] }).unwrap();
    let rpc = send(&server, TestRequest::post("/postcard").header("content-type", POSTCARD_CONTENT_TYPE).body(encoded.clone())).await;
    assert_eq!((rpc.status(), rpc.header("content-type").as_deref()), (200, Some(POSTCARD_CONTENT_TYPE)));
    assert_eq!(postcard::from_bytes::<PostcardEcho>(rpc.body()).unwrap(), PostcardEcho { id: 7, label: "cordis".into(), tags: vec!["rust".into(), "server".into()] });

    let shallow = NestedPostcard::Wrap(Box::new(NestedPostcard::Leaf(42)));
    let shallow_res = send(&server, TestRequest::post("/postcard-nested").header("content-type", POSTCARD_CONTENT_TYPE).body(postcard::to_allocvec(&shallow).unwrap())).await;
    assert_eq!((shallow_res.status(), postcard::from_bytes::<NestedPostcard>(shallow_res.body()).unwrap()), (200, shallow));

    let (mut trailing_pc, mut deep) = (encoded, vec![1u8; 200]);
    trailing_pc.extend_from_slice(&[0xaa, 0xbb]);
    deep.extend_from_slice(&[0, 0]);
    for (path, body, status, code) in [
      ("/postcard", vec![0xff, 0xff], 400, "INVALID_POSTCARD"),
      ("/postcard", trailing_pc, 400, "INVALID_POSTCARD"),
      ("/postcard-nested", deep, 400, "INVALID_POSTCARD"),
      ("/postcard-capped", vec![0u8; 256], 413, "PAYLOAD_TOO_LARGE"),
    ] {
      let r = send(&server, TestRequest::post(path).header("content-type", POSTCARD_CONTENT_TYPE).body(body)).await;
      assert_eq!((r.status(), r.json::<Value>()["code"].as_str()), (status, Some(code)));
    }
    ctx.fiber().dispose().await.unwrap();
  }

  async fn named_user_handler(req: Request, res: Response) -> Result<(), ServerError> {
    let id: u64 = req.param_as("id")?;
    res.json(&json!({ "user_id": id }))?;
    Ok(())
  }

  #[tokio::test]
  async fn ergonomic_async_handlers_on_server_and_route_group() {
    let ctx = Context::new();
    let server = start_server(&ctx, ServerConfig::default()).await;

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
          next().await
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

    assert_eq!(send(&server, TestRequest::get("/users/42")).await.json::<Value>()["user_id"], 42);
    let r2 = send(&server, TestRequest::post("/echo").body(b"hello".to_vec())).await;
    assert_eq!((r2.status(), r2.text().as_str()), (201, "echo:hello"));
    assert_eq!(send(&server, TestRequest::put("/items/9")).await.text(), "put:9");
    let r4 = send(&server, TestRequest::get("/chain")).await;
    assert_eq!((r4.status(), r4.header("x-mw").as_deref(), r4.text().as_str()), (200, Some("ran"), "chained-ok"));
    assert_eq!(send(&server, TestRequest::get("/api/v1/users/99")).await.json::<Value>()["user_id"], 99);
    assert_eq!(send(&server, TestRequest::delete("/api/v1/users/99")).await.text(), "deleted:99");
    let r7 = send(&server, TestRequest::get("/api/v1/unknown")).await;
    assert_eq!((r7.status(), r7.text().as_str()), (404, "api-404:/api/v1/unknown"));
    let r8 = send(&server, TestRequest::get("/missing")).await;
    assert_eq!((r8.status(), r8.text().as_str()), (404, "root-404:/missing"));

    ctx.fiber().dispose().await.unwrap();
  }

  #[test]
  fn accept_negotiate_media_type_rfc9110() {
    let cases: &[(Option<&str>, &[&str], Option<&str>)] = &[
      // Missing, empty, whitespace-only headers, and empty offered list
      (None, &["application/json", "text/html"], Some("application/json")),
      (Some(""), &["application/json", "text/html"], Some("application/json")),
      (Some("   \t  "), &["text/html", "application/json"], Some("text/html")),
      (None, &[], None),
      (Some("*/*"), &[], None),
      // Exact type/subtype match and ASCII case-insensitivity
      (Some("APPLICATION/JSON"), &["text/html", "application/json"], Some("application/json")),
      (Some("text/HTML; CHARSET=\"utf-8\""), &["text/html", "text/html; charset=utf-8"], Some("text/html; charset=utf-8")),
      // Parameter specificity beats bare type/subtype, which beats type/* and */*
      (Some("text/html; level=1; q=0.9, text/html; q=0.5"), &["text/html", "text/html; level=1"], Some("text/html; level=1")),
      (Some("text/html; level=1; q=0.2, text/html; q=0.8"), &["text/html; level=1", "text/html"], Some("text/html")),
      (Some("text/*, text/html"), &["text/plain", "text/html"], Some("text/html")),
      (Some("*/*, text/*"), &["application/json", "text/plain"], Some("text/plain")),
      // Wildcards: type/* and */*
      (Some("text/*"), &["application/json", "text/plain"], Some("text/plain")),
      (Some("*/*"), &["application/json", "text/plain"], Some("application/json")),
      (Some("image/*"), &["application/json", "text/plain"], None),
      // q-weight ordering and tie-breaking
      (Some("text/html; q=0.5, application/json; q=0.9"), &["text/html", "application/json"], Some("application/json")),
      (Some("text/plain; q=0.8, text/html; q=0.8"), &["text/html", "text/plain"], Some("text/html")),
      (Some("text/html; level=1; q=0.8, text/html; q=0.8"), &["text/html", "text/html; level=1"], Some("text/html; level=1")),
      // q=0 exclusions
      (Some("text/html; q=0, */*; q=0.8"), &["text/html", "application/json"], Some("application/json")),
      (Some("*/*; q=0.8, text/html; q=0"), &["text/html", "application/json"], Some("application/json")),
      (Some("text/html; q=0, */*; q=0"), &["text/html", "application/json"], None),
      (Some("application/json; q=0"), &["application/json"], None),
      // Invalid q values ignored
      (Some("application/json; q=1.5, text/plain; q=0.5"), &["application/json", "text/plain"], Some("text/plain")),
      (Some("application/json; q=-0.1, text/plain; q=0.5"), &["application/json", "text/plain"], Some("text/plain")),
      (Some("application/json; q=NaN, text/plain; q=0.5"), &["application/json", "text/plain"], Some("text/plain")),
      (Some("application/json; q=inf, text/plain; q=0.5"), &["application/json", "text/plain"], Some("text/plain")),
      (Some("application/json; q=abc, text/plain; q=0.5"), &["application/json", "text/plain"], Some("text/plain")),
      (Some("application/json; q=0.1234"), &["application/json"], None),
      (Some("application/json; q=2.0"), &["application/json"], None),
      // Quoted strings, escapes, delimiters, and unterminated quotes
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
      // Invalid parameter tokens, duplicate keys, accept-ext, malformed */subtype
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
      assert_eq!(negotiate_media_type(hdr, offered), expected, "hdr={hdr:?} offered={offered:?}");
    }

    let mut headers = Headers::new();
    headers.append("Accept", "text/html; q=0.4");
    headers.append("Accept", "application/json; q=0.9");
    let req = Request::new("GET", "/items", headers, None, BodyLimit::default());
    assert_eq!(req.accepts(&["text/html", "application/json"]), Some("application/json"));
    assert_eq!(req.accepts(&["application/xml"]), None);
    assert_eq!(req.accepts(&[]), None);
  }

  #[tokio::test]
  async fn request_accepts_handler_negotiation_and_406() {
    let ctx = Context::new();
    let server = start_server(&ctx, ServerConfig::default()).await;

    server
      .get_async(&ctx, "/negotiate", |req, res| async move {
        match req.accepts(&["application/json", "text/plain"]) {
          Some("application/json") => {
            res.json(&json!({ "ok": true }))?;
          }
          Some("text/plain") => {
            res.text("ok");
          }
          _ => {
            res.status(406).text("Not Acceptable");
          }
        }
        Ok(())
      })
      .unwrap();

    let missing = send(&server, TestRequest::get("/negotiate")).await;
    assert_eq!(missing.status(), 200);
    assert!(missing.text().contains(r#""ok":true"#));

    let multi = send(&server, TestRequest::get("/negotiate").header("accept", "application/json; q=0.2").header("accept", "text/plain; q=0.8")).await;
    assert_eq!((multi.status(), multi.text().as_str()), (200, "ok"));

    assert_eq!(send(&server, TestRequest::get("/negotiate").header("accept", "application/xml")).await.status(), 406);
    assert_eq!(send(&server, TestRequest::get("/negotiate").header("accept", "application/json; q=0, text/plain; q=0, */*; q=0.5")).await.status(), 406);

    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn response_clear_cookie_and_no_content_helpers() {
    let ctx = Context::new();
    let server = start_server(&ctx, ServerConfig::default()).await;

    server
      .post_async(&ctx, "/logout", |_, res| async move {
        let opts = CookieOptions::new().with_path("/app").with_domain("example.com").with_max_age(3600).with_http_only(true).with_secure(true).with_same_site(SameSite::Strict);
        res.set_header("content-type", "application/json").set_header("content-length", "42").clear_cookie("session", &opts)?.no_content();
        assert_eq!(res.status_code(), 204);
        assert!(res.is_finalized());
        assert!(!res.has_header("content-type"));
        assert!(!res.has_header("content-length"));
        Ok(())
      })
      .unwrap();

    let r = send(&server, TestRequest::post("/logout")).await;
    assert_eq!(r.status(), 204);
    assert!(r.body().is_empty());
    assert_eq!(r.header("content-type"), None);
    let cookies = r.headers().get_all("set-cookie");
    assert_eq!(cookies.len(), 1);
    assert_eq!(cookies[0], "session=; Max-Age=0; Domain=example.com; Path=/app; HttpOnly; Secure; SameSite=Strict");

    let unit_res = Response::new();
    assert!(unit_res.clear_cookie("bad;name", &CookieOptions::new()).is_err());
    assert!(unit_res.clear_cookie("session", &CookieOptions::new().with_same_site(SameSite::None).with_secure(false)).is_err());

    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn response_set_status_text_custom_and_empty_handling() {
    let ctx = Context::new();
    let server = Server::new_in_memory(&ctx, ServerConfig { compression: cordis_server::CompressionConfig::disabled(), ..ServerConfig::default() }).unwrap();

    let observed = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let obs_hook = std::sync::Arc::clone(&observed);
    let group = server.group(&ctx, "/status").on_send(move |_req, res| {
      let obs = std::sync::Arc::clone(&obs_hook);
      Box::pin(async move {
        obs.lock().unwrap().push(res.status_text());
        Ok(())
      })
    });

    group
      .get_async("/custom", |_, res| async move {
        res.status(418).set_status_text("Short And Stout").text("tea");
        assert_eq!(res.status_text(), "Short And Stout");
        Ok(())
      })
      .unwrap();

    group
      .get_async("/cleared", |_, res| async move {
        res.status(201).set_status_text("Temp").set_status_text("").text("ok");
        assert_eq!(res.status_text(), "Created");
        Ok(())
      })
      .unwrap();

    group
      .get_async("/sanitized", |_, res| async move {
        res.status(200).set_status_text("Clean\r\nX-Evil: 1").text("ok");
        Ok(())
      })
      .unwrap();

    group
      .get_async("/control-only", |_, res| async move {
        res.status(202).set_status_text("\r\n\x00").text("ok");
        Ok(())
      })
      .unwrap();

    let r1 = server.inject(Request::new("GET", "/status/custom", Headers::new(), None, BodyLimit::default())).await;
    assert_eq!(r1.status, 418);
    assert_eq!(r1.status_text.as_deref(), Some("Short And Stout"));

    let r2 = server.inject(Request::new("GET", "/status/cleared", Headers::new(), None, BodyLimit::default())).await;
    assert_eq!(r2.status, 201);
    assert_eq!(r2.status_text, None);

    let r3 = server.inject(Request::new("GET", "/status/sanitized", Headers::new(), None, BodyLimit::default())).await;
    assert_eq!(r3.status, 200);
    assert_eq!(r3.status_text.as_deref(), Some("CleanX-Evil: 1"));

    let r4 = server.inject(Request::new("GET", "/status/control-only", Headers::new(), None, BodyLimit::default())).await;
    assert_eq!(r4.status, 202);
    assert_eq!(r4.status_text, None);

    assert_eq!(*observed.lock().unwrap(), vec!["Short And Stout", "Created", "CleanX-Evil: 1", "Accepted"]);

    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn request_postcard_honors_configured_body_limit() {
    let ctx = Context::new();
    let server = start_server(&ctx, ServerConfig { compression: cordis_server::CompressionConfig::disabled(), ..ServerConfig::default() }).await;

    server
      .on_with_options(&ctx, "POST", "/postcard-8m", RouteOptions::new().with_body_limit(BodyLimit::Bytes(8 * 1024 * 1024)), |req, res| async move {
        let payload: Vec<u8> = req.postcard().await?;
        res.json(&json!({ "len": payload.len() }))?;
        Ok(())
      })
      .unwrap();
    server
      .on_with_options(&ctx, "POST", "/postcard-unlimited", RouteOptions::new().with_body_limit(BodyLimit::Unlimited), |req, res| async move {
        let payload: Vec<u8> = req.postcard().await?;
        res.json(&json!({ "len": payload.len() }))?;
        Ok(())
      })
      .unwrap();
    server
      .on_with_options(&ctx, "POST", "/postcard-small", RouteOptions::new().with_body_limit(BodyLimit::Bytes(64)), |req, res| async move {
        let payload: Vec<u8> = req.postcard().await?;
        res.json(&json!({ "len": payload.len() }))?;
        Ok(())
      })
      .unwrap();

    let large_payload = vec![0x5a_u8; 4 * 1024 * 1024 + 1024];
    let encoded_large = postcard::to_allocvec(&large_payload).unwrap();
    assert!(encoded_large.len() > 4 * 1024 * 1024);

    let r8m = send(&server, TestRequest::post("/postcard-8m").header("content-type", POSTCARD_CONTENT_TYPE).body(encoded_large.clone())).await;
    assert_eq!((r8m.status(), r8m.json::<Value>()["len"].as_u64()), (200, Some(large_payload.len() as u64)));

    let runlim = send(&server, TestRequest::post("/postcard-unlimited").header("content-type", POSTCARD_CONTENT_TYPE).body(encoded_large.clone())).await;
    assert_eq!((runlim.status(), runlim.json::<Value>()["len"].as_u64()), (200, Some(large_payload.len() as u64)));

    let small_exceeding = postcard::to_allocvec(&vec![0x5a_u8; 128]).unwrap();
    let rsmall = send(&server, TestRequest::post("/postcard-small").header("content-type", POSTCARD_CONTENT_TYPE).body(small_exceeding)).await;
    assert_eq!((rsmall.status(), rsmall.json::<Value>()["code"].as_str()), (413, Some("PAYLOAD_TOO_LARGE")));

    let mut hdrs = Headers::new();
    hdrs.set("content-type", POSTCARD_CONTENT_TYPE);
    let rsmall_large = server.inject(Request::new("POST", "/postcard-small", hdrs, Some(encoded_large), BodyLimit::default())).await;
    assert_eq!(rsmall_large.status, 413);

    let mut trailing = postcard::to_allocvec(&vec![1u8, 2, 3]).unwrap();
    trailing.push(0xff);
    let rtrail = send(&server, TestRequest::post("/postcard-unlimited").header("content-type", POSTCARD_CONTENT_TYPE).body(trailing)).await;
    assert_eq!((rtrail.status(), rtrail.json::<Value>()["code"].as_str()), (400, Some("INVALID_POSTCARD")));

    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn response_status_text_apply_data_wasm_sanitization_and_live_tcp_contract() {
    let ctx = Context::new();
    let server = start_server(&ctx, ServerConfig { compression: cordis_server::CompressionConfig::disabled(), ..ServerConfig::default() }).await;

    server
      .get(
        &ctx,
        "/apply/changed",
        std::sync::Arc::new(|_req, res, _next| {
          Box::pin(async move {
            res.status(200).set_status_text("Stale Reason");
            Ok(Some(cordis_server::HttpResponseData::new(201, bytes::Bytes::from_static(b"created"))))
          })
        }),
        RouteOptions::new(),
      )
      .unwrap();

    server
      .get(
        &ctx,
        "/apply/same",
        std::sync::Arc::new(|_req, res, _next| {
          Box::pin(async move {
            res.status(200).set_status_text("Kept Reason");
            Ok(Some(cordis_server::HttpResponseData::new(200, bytes::Bytes::from_static(b"same"))))
          })
        }),
        RouteOptions::new(),
      )
      .unwrap();

    server
      .register_typed_wasm_route(
        &ctx,
        "GET",
        "/wasm/sanitize",
        std::sync::Arc::new(|_env| {
          Box::pin(async move { Ok(cordis_server::HttpResponseEnvelope { status: 200, status_text: "Safe\r\nX-Injected: 1".into(), headers: vec![], body: b"ok".to_vec() }) })
        }),
        RouteOptions::new(),
      )
      .unwrap();

    server
      .register_typed_wasm_route(
        &ctx,
        "GET",
        "/wasm/control-only",
        std::sync::Arc::new(|_env| Box::pin(async move { Ok(cordis_server::HttpResponseEnvelope { status: 202, status_text: "\r\n\x00".into(), headers: vec![], body: b"ok".to_vec() }) })),
        RouteOptions::new(),
      )
      .unwrap();

    server
      .get_async(&ctx, "/reason/static", |_, res| async move {
        res.status(200).set_status_text("Created").text("ok");
        Ok(())
      })
      .unwrap();

    server
      .get_async(&ctx, "/reason/dynamic", |_, res| async move {
        res.status(418).set_status_text("Short And Stout").text("tea");
        Ok(())
      })
      .unwrap();

    // apply_data clears stale status_text on status change, preserves when status is unchanged.
    let changed = server.inject(Request::new("GET", "/apply/changed", Headers::new(), None, BodyLimit::default())).await;
    assert_eq!((changed.status, changed.status_text.as_deref()), (201, None));
    let same = server.inject(Request::new("GET", "/apply/same", Headers::new(), None, BodyLimit::default())).await;
    assert_eq!((same.status, same.status_text.as_deref()), (200, Some("Kept Reason")));

    // typed_wasm_middleware validates out.status_text and out.headers via validate_headers()
    // matching HttpResponseEnvelope::from_postcard (rejecting control bytes / CRLF with 500).
    let wasm_sanitized = server.inject(Request::new("GET", "/wasm/sanitize", Headers::new(), None, BodyLimit::default())).await;
    assert_eq!(wasm_sanitized.status, 500);
    let wasm_ctrl = server.inject(Request::new("GET", "/wasm/control-only", Headers::new(), None, BodyLimit::default())).await;
    assert_eq!(wasm_ctrl.status, 500);

    // Live TCP vs server.inject() reason-phrase contract:
    // Known static reason phrases are forwarded on live TCP; dynamic strings are preserved in
    // inject() and fall back to canonical reason phrases on live TCP without leaking heap strings.
    let inj_static = server.inject(Request::new("GET", "/reason/static", Headers::new(), None, BodyLimit::default())).await;
    let tcp_static = send(&server, TestRequest::get("/reason/static")).await;
    assert_eq!((inj_static.status, inj_static.status_text.as_deref()), (200, Some("Created")));
    assert_eq!((tcp_static.status, tcp_static.status_text.as_str()), (200, "Created"));

    let inj_dyn = server.inject(Request::new("GET", "/reason/dynamic", Headers::new(), None, BodyLimit::default())).await;
    let tcp_dyn = send(&server, TestRequest::get("/reason/dynamic")).await;
    assert_eq!((inj_dyn.status, inj_dyn.status_text.as_deref()), (418, Some("Short And Stout")));
    assert_eq!((tcp_dyn.status, tcp_dyn.status_text.as_str()), (418, "I'm a teapot"));

    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn response_status_mutations_clear_stale_status_text() {
    let ctx = Context::new();
    let server = start_server(&ctx, ServerConfig { compression: cordis_server::CompressionConfig::disabled(), ..ServerConfig::default() }).await;

    // 1. Response::status clears prior status_text on change, preserves when unchanged, and allows setting afterwards.
    server
      .get_async(&ctx, "/status/changed", |_, res| async move {
        res.status(200).set_status_text("Accepted").status(201).text("created");
        assert_eq!(res.status_text(), "Created");
        Ok(())
      })
      .unwrap();
    server
      .get_async(&ctx, "/status/same", |_, res| async move {
        res.status(201).set_status_text("Accepted").status(201).text("same");
        assert_eq!(res.status_text(), "Accepted");
        Ok(())
      })
      .unwrap();
    server
      .get_async(&ctx, "/status/set-after", |_, res| async move {
        res.status(200).set_status_text("Accepted").status(201).set_status_text("No Content").text("after");
        assert_eq!(res.status_text(), "No Content");
        Ok(())
      })
      .unwrap();

    // 2. no_content and redirect_with_status clear on status change and preserve when status matches.
    server
      .get_async(&ctx, "/no-content/changed", |_, res| async move {
        res.status(200).set_status_text("Accepted").no_content();
        Ok(())
      })
      .unwrap();
    server
      .get_async(&ctx, "/no-content/same", |_, res| async move {
        res.status(204).set_status_text("Accepted").no_content();
        Ok(())
      })
      .unwrap();
    server
      .get_async(&ctx, "/redirect/changed", |_, res| async move {
        res.status(200).set_status_text("Accepted").redirect_with_status(302, "/next")?;
        Ok(())
      })
      .unwrap();
    server
      .get_async(&ctx, "/redirect/same", |_, res| async move {
        res.status(302).set_status_text("Accepted").redirect_with_status(302, "/next")?;
        Ok(())
      })
      .unwrap();

    // 3. handle_error clears status_text set by a non-finalizing ServerErrorEvent hook when error status != 200.
    let _err_hook = ctx
      .events()
      .on_cascade_async::<cordis_server::ServerErrorEvent, _>(
        |p, next| {
          Box::pin(async move {
            p.res.set_status_text("Accepted");
            next().await
          })
        },
        Default::default(),
      )
      .unwrap();
    server.get_async(&ctx, "/err/404", |_, _| async move { Err(cordis_server::HttpError::new(404, Some("missing")).into()) }).unwrap();

    let r = server.inject(Request::new("GET", "/status/changed", Headers::new(), None, BodyLimit::default())).await;
    let tcp = send(&server, TestRequest::get("/status/changed")).await;
    assert_eq!((r.status, r.status_text.as_deref(), tcp.status, tcp.status_text.as_str()), (201, None, 201, "Created"));

    let r = server.inject(Request::new("GET", "/status/same", Headers::new(), None, BodyLimit::default())).await;
    let tcp = send(&server, TestRequest::get("/status/same")).await;
    assert_eq!((r.status, r.status_text.as_deref(), tcp.status, tcp.status_text.as_str()), (201, Some("Accepted"), 201, "Accepted"));

    let r = server.inject(Request::new("GET", "/status/set-after", Headers::new(), None, BodyLimit::default())).await;
    let tcp = send(&server, TestRequest::get("/status/set-after")).await;
    assert_eq!((r.status, r.status_text.as_deref(), tcp.status, tcp.status_text.as_str()), (201, Some("No Content"), 201, "No Content"));

    let r = server.inject(Request::new("GET", "/no-content/changed", Headers::new(), None, BodyLimit::default())).await;
    let tcp = send(&server, TestRequest::get("/no-content/changed")).await;
    assert_eq!((r.status, r.status_text.as_deref(), tcp.status, tcp.status_text.as_str()), (204, None, 204, "No Content"));

    let r = server.inject(Request::new("GET", "/no-content/same", Headers::new(), None, BodyLimit::default())).await;
    let tcp = send(&server, TestRequest::get("/no-content/same")).await;
    assert_eq!((r.status, r.status_text.as_deref(), tcp.status, tcp.status_text.as_str()), (204, Some("Accepted"), 204, "Accepted"));

    let r = server.inject(Request::new("GET", "/redirect/changed", Headers::new(), None, BodyLimit::default())).await;
    let tcp = send(&server, TestRequest::get("/redirect/changed")).await;
    assert_eq!((r.status, r.status_text.as_deref(), tcp.status, tcp.status_text.as_str()), (302, None, 302, "Found"));

    let r = server.inject(Request::new("GET", "/redirect/same", Headers::new(), None, BodyLimit::default())).await;
    let tcp = send(&server, TestRequest::get("/redirect/same")).await;
    assert_eq!((r.status, r.status_text.as_deref(), tcp.status, tcp.status_text.as_str()), (302, Some("Accepted"), 302, "Accepted"));

    let r = server.inject(Request::new("GET", "/err/404", Headers::new(), None, BodyLimit::default())).await;
    let tcp = send(&server, TestRequest::get("/err/404")).await;
    assert_eq!((r.status, r.status_text.as_deref(), tcp.status, tcp.status_text.as_str()), (404, None, 404, "Not Found"));

    ctx.fiber().dispose().await.unwrap();
  }

  #[cfg(feature = "cors")]
  #[tokio::test]
  async fn cors_preflight_clears_stale_status_text() {
    let ctx = Context::new();
    let server = start_server(&ctx, ServerConfig { compression: cordis_server::CompressionConfig::disabled(), ..ServerConfig::default() }).await;

    let _pre = ctx
      .events()
      .on_cascade_async::<cordis_server::ServerRequestEvent, _>(
        |p, next| {
          Box::pin(async move {
            p.res.status(200).set_status_text("Accepted");
            next().await
          })
        },
        Default::default(),
      )
      .unwrap();
    let _cors = cordis_server::cors::register(&ctx, cordis_server::cors::CorsConfig::default()).unwrap();

    let mut hdrs = Headers::new();
    hdrs.set("origin", "https://example.com");
    hdrs.set("access-control-request-method", "POST");
    let inj = server.inject(Request::new("OPTIONS", "/api", hdrs, None, BodyLimit::default())).await;
    let tcp = send(&server, TestRequest::options("/api").header("origin", "https://example.com").header("access-control-request-method", "POST")).await;
    assert_eq!((inj.status, inj.status_text.as_deref(), tcp.status, tcp.status_text.as_str()), (204, None, 204, "No Content"));

    ctx.fiber().dispose().await.unwrap();
  }

  #[cfg(feature = "ssr")]
  #[tokio::test]
  async fn ssr_options_status_change_clears_stale_status_text() {
    let ctx = Context::new();
    let server = start_server(&ctx, ServerConfig { compression: cordis_server::CompressionConfig::disabled(), ..ServerConfig::default() }).await;

    server
      .get_async(&ctx, "/ssr/changed", |_, res| async move {
        let opts = cordis_ssr::RenderOptions::new();
        opts.response.set_status(404);
        res.status(200).set_status_text("Accepted").set_html_with_options("<p>missing</p>", &opts);
        Ok(())
      })
      .unwrap();
    server
      .get_async(&ctx, "/ssr/same", |_, res| async move {
        let opts = cordis_ssr::RenderOptions::new();
        opts.response.set_status(200);
        res.status(200).set_status_text("Accepted").set_html_with_options("<p>ok</p>", &opts);
        Ok(())
      })
      .unwrap();

    let changed = server.inject(Request::new("GET", "/ssr/changed", Headers::new(), None, BodyLimit::default())).await;
    let tcp_changed = send(&server, TestRequest::get("/ssr/changed")).await;
    assert_eq!((changed.status, changed.status_text.as_deref(), tcp_changed.status, tcp_changed.status_text.as_str()), (404, None, 404, "Not Found"));

    let same = server.inject(Request::new("GET", "/ssr/same", Headers::new(), None, BodyLimit::default())).await;
    let tcp_same = send(&server, TestRequest::get("/ssr/same")).await;
    assert_eq!((same.status, same.status_text.as_deref(), tcp_same.status, tcp_same.status_text.as_str()), (200, Some("Accepted"), 200, "Accepted"));

    ctx.fiber().dispose().await.unwrap();
  }

  #[cfg(feature = "static-files")]
  #[tokio::test]
  async fn static_range_206_clears_stale_status_text() {
    let app = crate::common::StaticApp::new("static-206-reason", &[("hello.txt", b"0123456789")], |_| {}).await;
    let _pre = app
      .ctx
      .events()
      .on_cascade_async::<cordis_server::ServerRequestEvent, _>(
        |p, next| {
          Box::pin(async move {
            p.res.status(200).set_status_text("Accepted");
            next().await
          })
        },
        Default::default(),
      )
      .unwrap();

    let mut hdrs = Headers::new();
    hdrs.set("range", "bytes=0-3");
    let inj = app.server.inject(Request::new("GET", "/hello.txt", hdrs, None, BodyLimit::default())).await;
    let tcp = send(&app.server, TestRequest::get("/hello.txt").header("range", "bytes=0-3")).await;
    assert_eq!((inj.status, inj.status_text.as_deref(), tcp.status, tcp.status_text.as_str()), (206, None, 206, "Partial Content"));

    app.dispose().await;
  }

  #[tokio::test]
  async fn typed_wasm_middleware_rejects_invalid_response_headers() {
    let ctx = Context::new();
    let server = start_server(&ctx, ServerConfig { compression: cordis_server::CompressionConfig::disabled(), ..ServerConfig::default() }).await;

    let cases = [
      ("/bad-name-space", "OK", ("Bad Header", "val")),
      ("/bad-name-empty", "OK", ("", "val")),
      ("/bad-val-crlf", "OK", ("x-test", "ok\r\nX-Injected: 1")),
      ("/bad-val-nul", "OK", ("x-test", "ok\x00val")),
      ("/bad-val-del", "OK", ("x-test", "ok\x7fval")),
    ];
    for (path, status_text, (hk, hv)) in cases {
      server
        .register_typed_wasm_route(
          &ctx,
          "GET",
          path,
          std::sync::Arc::new(move |_env| {
            Box::pin(async move { Ok(cordis_server::HttpResponseEnvelope { status: 200, status_text: status_text.into(), headers: vec![(hk.into(), hv.into())], body: b"ok".to_vec() }) })
          }),
          RouteOptions::new(),
        )
        .unwrap();

      let inj = server.inject(Request::new("GET", path, Headers::new(), None, BodyLimit::default())).await;
      assert_eq!(inj.status, 500, "inject {path} should reject invalid response headers");
      assert!(!inj.headers.has("x-injected"), "inject {path} leaked header");

      let tcp = send(&server, TestRequest::get(path)).await;
      assert_eq!(tcp.status, 500, "tcp {path} should reject invalid response headers");
      assert!(!tcp.headers().has("x-injected"), "tcp {path} leaked header");
    }

    ctx.fiber().dispose().await.unwrap();
  }
}

mod middleware_and_security {
  use std::sync::Arc;
  use std::time::Duration;

  #[cfg(feature = "tls")]
  use crate::common::run_tls_client;
  #[cfg(any(feature = "cors", feature = "acl"))]
  use crate::common::send_raw;
  use crate::common::{TestRequest, inject_get, inject_req, ok_route, open_raw, open_raw_get, send, start_server};
  use cordis_core::Context;
  #[cfg(feature = "tls")]
  use cordis_http::HttpTlsConfig;
  #[cfg(feature = "tls")]
  use cordis_server::ServerTlsConfig;
  #[cfg(feature = "tls")]
  use cordis_server::tls::build_ntex_tls_server_config;
  use cordis_server::{CompressionConfig, HttpError, HttpResponseData, RouteHooks, RouteOptions, Server, ServerConfig, async_handler, async_middleware};
  #[cfg(feature = "tls")]
  use ntex::http::Method;
  #[cfg(feature = "tls")]
  use rcgen::{BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose};
  use tokio::io::AsyncReadExt;
  use tokio::sync::Notify;

  // ---------------------------------------------------------------------------
  // CORS, ACL, Forwarded / TrustProxy, Rate-Limit
  // ---------------------------------------------------------------------------

  #[cfg(feature = "cors")]
  #[tokio::test]
  async fn cors_preflight_and_origin_policies() {
    use cordis_server::cors::{self, CorsConfig, OriginPolicy};

    let ctx = Context::new();
    assert!(cors::register(&ctx, CorsConfig { origin: OriginPolicy::Any, credentials: true, ..CorsConfig::default() }).is_err());

    let server = start_server(&ctx, ServerConfig::default()).await;
    cors::register(
      &ctx,
      CorsConfig { origin: OriginPolicy::Exact("https://app.example".into()), credentials: true, exposed_headers: vec!["x-custom".into()], max_age: Some(600), ..CorsConfig::default() },
    )
    .unwrap();
    ok_route(&server, &ctx, "/api");

    let preflight = |hdrs: Option<&str>| {
      let req = TestRequest::options("/api").header("origin", "https://app.example").header("access-control-request-method", "POST");
      match hdrs {
        Some(h) => req.header("access-control-request-headers", h),
        None => req,
      }
    };
    let pre = send(&server, preflight(Some("authorization"))).await;
    assert_eq!(
      (
        pre.status,
        pre.header("access-control-allow-origin").as_deref(),
        pre.header("access-control-allow-credentials").as_deref(),
        pre.header("access-control-allow-headers").as_deref(),
        pre.header("access-control-max-age").as_deref(),
      ),
      (204, Some("https://app.example"), Some("true"), Some("authorization"), Some("600"))
    );
    let pre_vary = pre.headers().get_all("vary");
    assert_eq!(pre_vary.iter().filter(|v| v.eq_ignore_ascii_case("origin")).count(), 1);
    assert!(pre_vary.iter().any(|v| v.eq_ignore_ascii_case("access-control-request-headers")));

    let pre_no_hdr = send(&server, preflight(None)).await;
    assert_eq!((pre_no_hdr.status, pre_no_hdr.header("access-control-allow-headers")), (204, None));
    assert!(pre_no_hdr.headers().get_all("vary").iter().any(|v| v.eq_ignore_ascii_case("access-control-request-headers")));

    for origin in [None, Some("https://evil.example")] {
      let req = origin.map_or_else(|| TestRequest::get("/api"), |o| TestRequest::get("/api").header("origin", o));
      let r = send(&server, req).await;
      assert_eq!((r.status, r.header("access-control-allow-origin")), (200, None));
      assert_eq!(r.headers().get_all("vary").iter().filter(|v| v.eq_ignore_ascii_case("origin")).count(), 1);
    }

    let bad_tab = send(&server, preflight(Some("x-good\tx-bad"))).await;
    assert_eq!((bad_tab.status, bad_tab.header("access-control-allow-headers")), (400, None));

    for bad_val in ["x-foo\x00bar", "x-foo\x0bbar", "x-foo\x7fbar", "x-foo\rbar", "x-foo\nbar", "x-foo\r\nX-Injected: evil"] {
      let raw_req = format!(
        "OPTIONS /api HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\nOrigin: https://app.example\r\nAccess-Control-Request-Method: POST\r\nAccess-Control-Request-Headers: {bad_val}\r\n\r\n",
        server.port()
      );
      let raw_resp = String::from_utf8_lossy(&send_raw(&server, raw_req.as_bytes()).await).into_owned();
      assert!(raw_resp.starts_with("HTTP/1.1 "), "expected HTTP/1.1 response for {bad_val:?}, got: {raw_resp:?}");
      assert!(!raw_resp.to_ascii_lowercase().contains("x-injected"), "CRLF injection leaked: {raw_resp:?}");
      if !bad_val.contains("\r\n") {
        assert!(raw_resp.starts_with("HTTP/1.1 400"), "control-char preflight {bad_val:?} got: {raw_resp:?}");
      }
    }
    ctx.fiber().dispose().await.unwrap();

    // Static allowed_headers omits Vary: A-C-R-H; wildcard OriginPolicy::Any omits Vary: Origin
    for (cfg, req, expected_status, expected_hdr, hdr_name, vary_origin, vary_acrh) in [
      (
        CorsConfig { origin: OriginPolicy::List(vec!["https://a.example".into()]), allowed_headers: Some(vec!["content-type".into()]), ..CorsConfig::default() },
        TestRequest::options("/api").header("origin", "https://a.example").header("access-control-request-method", "POST").header("access-control-request-headers", "x-custom"),
        204,
        Some("content-type"),
        "access-control-allow-headers",
        true,
        false,
      ),
      (
        CorsConfig { origin: OriginPolicy::Any, ..CorsConfig::default() },
        TestRequest::get("/api").header("origin", "https://any.example"),
        200,
        Some("*"),
        "access-control-allow-origin",
        false,
        false,
      ),
    ] {
      let c = Context::new();
      let srv = start_server(&c, ServerConfig::default()).await;
      cors::register(&c, cfg).unwrap();
      ok_route(&srv, &c, "/api");
      let r = send(&srv, req).await;
      assert_eq!((r.status, r.header(hdr_name).as_deref()), (expected_status, expected_hdr));
      assert_eq!(r.headers().get_all("vary").iter().any(|v| v.eq_ignore_ascii_case("origin")), vary_origin);
      assert_eq!(r.headers().get_all("vary").iter().any(|v| v.eq_ignore_ascii_case("access-control-request-headers")), vary_acrh);
      c.fiber().dispose().await.unwrap();
    }
  }

  #[cfg(feature = "cors")]
  #[tokio::test]
  async fn cors_reflect_rejects_null_and_malformed_origins_with_credentials() {
    use cordis_server::cors::{self, CorsConfig, OriginPolicy};

    let ctx = Context::new();
    let server = start_server(&ctx, ServerConfig::default()).await;
    cors::register(&ctx, CorsConfig { origin: OriginPolicy::Reflect, credentials: true, ..CorsConfig::default() }).unwrap();
    ok_route(&server, &ctx, "/reflect");

    for valid in ["https://app.example", "http://localhost:3000", "http://[::1]:8080"] {
      let r = send(&server, TestRequest::get("/reflect").header("origin", valid)).await;
      assert_eq!(
        (r.status, r.header("access-control-allow-origin").as_deref(), r.header("access-control-allow-credentials").as_deref()),
        (200, Some(valid), Some("true")),
        "valid origin {valid:?} should be reflected"
      );
      assert!(r.headers().get_all("vary").iter().any(|v| v.eq_ignore_ascii_case("origin")));
    }

    for invalid in [
      "null", "NULL", "javascript:alert(1)", "file:///etc/passwd", "ftp://example.com", "https://app.example/", "https://app.example/path", "https://user@app.example", "https://app.example?q=1",
      "https://app.example#frag", "https://app.example:99999", "https://", "https://a.example, https://b.example", "https://app.example\t", "https://app.example\\evil",
    ] {
      let (status, hdrs, _) = inject_req(&server, "GET", "/reflect", &[("origin", invalid)], b"").await;
      assert_eq!((status, hdrs.get("access-control-allow-origin"), hdrs.get("access-control-allow-credentials")), (200, None, None), "origin {invalid:?} must not be reflected");
      assert!(hdrs.get_all("vary").iter().any(|v| v.eq_ignore_ascii_case("origin")));
    }

    // Duplicate Origin headers must not be reflected either.
    let (dup_status, dup_hdrs, _) = inject_req(&server, "GET", "/reflect", &[("origin", "https://a.example"), ("origin", "https://b.example")], b"").await;
    assert_eq!((dup_status, dup_hdrs.get("access-control-allow-origin"), dup_hdrs.get("access-control-allow-credentials")), (200, None, None));

    // Preflight with Origin: null must not emit CORS allow headers.
    let pre_null = send(&server, TestRequest::options("/reflect").header("origin", "null").header("access-control-request-method", "POST")).await;
    assert_eq!((pre_null.header("access-control-allow-origin"), pre_null.header("access-control-allow-credentials")), (None, None));

    ctx.fiber().dispose().await.unwrap();
  }

  #[cfg(feature = "acl")]
  #[tokio::test]
  async fn acl_host_allow_and_deny() {
    use cordis_server::acl::{self, AclConfig, AllowedHosts};

    let ctx = Context::new();
    let server = start_server(&ctx, ServerConfig::default()).await;
    acl::register(&ctx, AclConfig { allowed_hosts: Some(AllowedHosts::List(vec!["*.example.com".into()])), deny_hosts: vec!["blocked.example.com".into()] }).unwrap();
    ok_route(&server, &ctx, "/secret");

    for (host, expected) in [("api.example.com:8080", 200), ("blocked.example.com", 404), ("other.org", 404)] {
      assert_eq!(send(&server, TestRequest::get("/secret").header("host", host)).await.status, expected);
    }

    let ctx2 = Context::new();
    let server2 = start_server(&ctx2, ServerConfig::default()).await;
    let deny_cfg = AclConfig { allowed_hosts: None, deny_hosts: vec!["admin.internal".into(), "*.restricted.internal".into(), "::1".into()] };
    acl::register(&ctx2, deny_cfg.clone()).unwrap();
    ok_route(&server2, &ctx2, "/internal-status");

    for bypass in ["admin.internal", "admin.internal.", "admin.internal..", "admin.internal.:8080", "api.restricted.internal.", "[::1]", "[::1]:8080", "::1", "", ".", "[::1"] {
      assert!(!deny_cfg.allows_host(bypass), "bypass={bypass:?}");
      let resp = send(&server2, TestRequest::get("/internal-status").header("host", bypass)).await;
      assert!(matches!(resp.status, 400 | 404), "host {bypass:?} got {}", resp.status);
    }
    assert_eq!(send(&server2, TestRequest::get("/internal-status").header("host", "public.example.com.")).await.status, 200);

    let allow_cfg = AclConfig { allowed_hosts: Some(AllowedHosts::List(vec!["*.example.com.".into(), "[::1]".into()])), deny_hosts: vec![] };
    for (h, ok) in [("api.example.com.", true), ("api.example.com.:8443", true), ("[::1]:8080", true), ("example.com.", false), ("", false), (".", false)] {
      assert_eq!(allow_cfg.allows_host(h), ok, "host={h:?}");
    }

    ctx2.fiber().dispose().await.unwrap();
    ctx.fiber().dispose().await.unwrap();
  }

  #[cfg(feature = "acl")]
  #[tokio::test]
  async fn acl_rejects_duplicate_and_comma_joined_host_headers() {
    use cordis_server::acl::{self, AclConfig, AllowedHosts};

    let ctx_deny = Context::new();
    let srv_deny = start_server(&ctx_deny, ServerConfig::default()).await;
    acl::register(&ctx_deny, AclConfig { allowed_hosts: None, deny_hosts: vec!["admin.internal".into()] }).unwrap();
    ok_route(&srv_deny, &ctx_deny, "/status");

    // Duplicate Host headers (denied + allowed, allowed + denied, identical allowed) must be rejected.
    for hdrs in [
      &[("host", "admin.internal"), ("host", "public.example")][..],
      &[("host", "public.example"), ("host", "admin.internal")][..],
      &[("host", "public.example"), ("host", "public.example")][..],
      &[("host", "admin.internal, public.example")][..],
    ] {
      let (st, _, _) = inject_req(&srv_deny, "GET", "/status", hdrs, b"").await;
      assert_eq!(st, 404, "expected 404 for host headers {hdrs:?}");
    }
    assert_eq!(inject_req(&srv_deny, "GET", "/status", &[("host", "public.example")], b"").await.0, 200);

    // Raw TCP duplicate Host headers must be rejected (400 by HTTP parser or 404 by ACL).
    let raw_dup = String::from_utf8_lossy(&send_raw(&srv_deny, b"GET /status HTTP/1.1\r\nHost: admin.internal\r\nHost: public.example\r\nConnection: close\r\n\r\n").await).into_owned();
    assert!(raw_dup.starts_with("HTTP/1.1 400") || raw_dup.starts_with("HTTP/1.1 404"), "unexpected raw response for duplicate Host: {raw_dup:?}");

    let ctx_allow = Context::new();
    let srv_allow = start_server(&ctx_allow, ServerConfig::default()).await;
    acl::register(&ctx_allow, AclConfig { allowed_hosts: Some(AllowedHosts::List(vec!["allowed.example".into()])), deny_hosts: vec![] }).unwrap();
    ok_route(&srv_allow, &ctx_allow, "/secret");

    assert_eq!(inject_req(&srv_allow, "GET", "/secret", &[("host", "allowed.example"), ("host", "evil.example")], b"").await.0, 404);
    assert_eq!(inject_req(&srv_allow, "GET", "/secret", &[("host", "allowed.example"), ("host", "allowed.example")], b"").await.0, 404);
    assert_eq!(inject_req(&srv_allow, "GET", "/secret", &[("host", "allowed.example")], b"").await.0, 200);

    ctx_allow.fiber().dispose().await.unwrap();
    ctx_deny.fiber().dispose().await.unwrap();
  }

  #[cfg(feature = "acl")]
  #[tokio::test]
  async fn acl_allows_host_ipv6_ports_wildcards_and_malformed() {
    use cordis_server::acl::{self, AclConfig, AllowedHosts};

    let cfg = AclConfig {
      allowed_hosts: Some(AllowedHosts::List(vec!["[::1]:9000".into(), "2001:0db8::1".into(), "*.example.com".into(), "127.0.0.1:8080".into()])),
      deny_hosts: vec!["[2001:db8::bad]:443".into(), "blocked.example.com:8443".into()],
    };
    for (host, expected) in [
      ("[::1]:8080", true),
      ("[::1]", true),
      ("::1", true),
      ("[0:0:0:0:0:0:0:1]:8080", true),
      ("[2001:db8::1]:443", true),
      ("[2001:0DB8::1]:443", true),
      ("2001:db8::1", true),
      ("[2001:db8::2]:443", false),
      ("api.example.com:8080", true),
      ("a.b.example.com", true),
      ("example.com", false),
      ("evil-example.com", false),
      ("blocked.example.com", false),
      ("blocked.example.com:443", false),
      ("127.0.0.1", true),
      ("127.0.0.1:3000", true),
      ("[::1", false),
      ("[::1]evil", false),
      ("[not-an-ip]:8080", false),
      ("api.example.com:notaport", false),
    ] {
      assert_eq!(cfg.allows_host(host), expected, "host={host:?}");
    }

    let mut many_wildcards: Vec<String> = (0..256).map(|i| format!("*.tenant-{i}.service.internal")).collect();
    many_wildcards.push("*.sub.example.org".into());
    let large_matcher = AclConfig { allowed_hosts: Some(AllowedHosts::List(many_wildcards)), deny_hosts: vec!["*.blocked.tenant-42.service.internal".into()] }.compile();
    for (host, expected) in [
      ("api.tenant-42.service.internal", true),
      ("a.b.c.tenant-255.service.internal:8443", true),
      ("deep.sub.example.org.", true),
      ("tenant-42.service.internal", false),
      ("evil-tenant-42.service.internal", false),
      ("x.blocked.tenant-42.service.internal", false),
    ] {
      assert_eq!(large_matcher.allows_host(host), expected, "large host={host:?}");
    }

    let deny_v6 = AclConfig { allowed_hosts: Some(AllowedHosts::Any), deny_hosts: vec!["[::1]".into(), "[2001:db8::1]:443".into()] };
    for (host, expected) in [("[::1]:8080", false), ("::1", false), ("[2001:db8::1]:443", false), ("2001:db8::1", false), ("[2001:db8::2]:443", true), ("[::1", false)] {
      assert_eq!(deny_v6.allows_host(host), expected, "deny_v6 host={host:?}");
    }

    let ctx = Context::new();
    let server = start_server(&ctx, ServerConfig::default()).await;
    acl::register(&ctx, AclConfig { allowed_hosts: Some(AllowedHosts::List(vec!["[::1]".into()])), deny_hosts: vec![] }).unwrap();
    ok_route(&server, &ctx, "/v6");
    assert_eq!(send(&server, TestRequest::get("/v6").header("host", "[::1]:8080")).await.status, 200);
    assert_eq!(send(&server, TestRequest::get("/v6").header("host", "[2001:db8::1]:443")).await.status, 404);
    ctx.fiber().dispose().await.unwrap();
  }

  #[cfg(feature = "acl")]
  #[tokio::test]
  async fn acl_normalizes_ipv4_mapped_ipv6_hosts() {
    use cordis_server::acl::{self, AclConfig, AllowedHosts};

    let mapped_loopback_forms = [
      "[::ffff:127.0.0.1]", "[::ffff:127.0.0.1]:8080", "::ffff:127.0.0.1", "[::ffff:7f00:1]", "[::ffff:7f00:1]:8080", "::ffff:7f00:1", "[::FFFF:7F00:1]:8080", "[0:0:0:0:0:ffff:7f00:1]",
      "[0:0:0:0:0:ffff:127.0.0.1]:8080", "0:0:0:0:0:ffff:7f00:1",
    ];

    let deny_v4 = AclConfig { allowed_hosts: None, deny_hosts: vec!["127.0.0.1".into()] };
    for host in mapped_loopback_forms {
      assert!(!deny_v4.allows_host(host), "deny_v4 host={host:?}");
    }
    for host in ["[::ffff:10.0.0.1]:8080", "[::1]:8080", "::1", "[2001:db8::1]:443", "2001:db8::1"] {
      assert!(deny_v4.allows_host(host), "deny_v4 allow={host:?}");
    }
    for malformed in ["[::ffff:127.0.0.1", "[::ffff:127.0.0.1]:bad", "[::ffff:127.0.0.1]evil"] {
      assert!(!deny_v4.allows_host(malformed), "malformed={malformed:?}");
    }

    let allow_v4 = AclConfig { allowed_hosts: Some(AllowedHosts::List(vec!["127.0.0.1:8080".into()])), deny_hosts: vec![] };
    for host in mapped_loopback_forms {
      assert!(allow_v4.allows_host(host), "allow_v4 host={host:?}");
    }
    for host in ["[::ffff:10.0.0.1]", "[::1]:8080", "[2001:db8::1]:443"] {
      assert!(!allow_v4.allows_host(host), "allow_v4 deny={host:?}");
    }

    let deny_mapped = AclConfig { allowed_hosts: None, deny_hosts: vec!["[::ffff:127.0.0.1]:8080".into()] };
    for (host, ok) in [("127.0.0.1", false), ("127.0.0.1:8080", false), ("[::ffff:7f00:1]:443", false), ("10.0.0.1", true), ("[::1]", true)] {
      assert_eq!(deny_mapped.allows_host(host), ok, "deny_mapped={host:?}");
    }

    let allow_mapped = AclConfig { allowed_hosts: Some(AllowedHosts::List(vec!["::ffff:7f00:1".into()])), deny_hosts: vec![] };
    for (host, ok) in [("127.0.0.1", true), ("127.0.0.1:3000", true), ("[::ffff:127.0.0.1]:8080", true), ("10.0.0.1", false), ("::1", false)] {
      assert_eq!(allow_mapped.allows_host(host), ok, "allow_mapped={host:?}");
    }

    let live_mapped = ["[::ffff:127.0.0.1]", "[::ffff:127.0.0.1]:8080", "[::ffff:7f00:1]:8080", "[0:0:0:0:0:ffff:7f00:1]"];
    for (cfg, checks) in [
      (deny_v4, vec![(live_mapped[0], 404), (live_mapped[1], 404), (live_mapped[2], 404), (live_mapped[3], 404), ("[::1]:8080", 200), ("10.0.0.1:8080", 200)]),
      (allow_v4, vec![(live_mapped[0], 200), (live_mapped[1], 200), (live_mapped[2], 200), (live_mapped[3], 200), ("[::ffff:10.0.0.1]:8080", 404), ("[::1]:8080", 404)]),
      (deny_mapped, vec![("127.0.0.1:8080", 404), ("10.0.0.1:8080", 200)]),
    ] {
      let ctx = Context::new();
      let srv = start_server(&ctx, ServerConfig::default()).await;
      acl::register(&ctx, cfg).unwrap();
      ok_route(&srv, &ctx, "/check");
      for (host, expected) in checks {
        assert_eq!(send(&srv, TestRequest::get("/check").header("host", host)).await.status, expected, "host={host:?}");
      }
      ctx.fiber().dispose().await.unwrap();
    }
  }

  #[cfg(feature = "acl")]
  #[tokio::test]
  async fn acl_blocks_disallowed_hosts_on_fallbacks_and_health_routes_and_route_check_applies_to_fallbacks() {
    use cordis_server::acl::{self, AclConfig, AllowedHosts};
    use cordis_server::{RoutePatternDescriptor, ServerRouteCheckEvent};

    let ctx = Context::new();
    let server = start_server(&ctx, ServerConfig::default()).await;
    acl::register(&ctx, AclConfig { allowed_hosts: Some(AllowedHosts::List(vec!["app.example".into()])), deny_hosts: vec![] }).unwrap();
    for (path, body) in [("/explicit", "explicit-ok"), ("/healthz", "health-ok"), ("/readyz", "internal-db-canary")] {
      server
        .get_async(&ctx, path, move |_, res| async move {
          res.text(body);
          Ok(())
        })
        .unwrap();
    }
    server.prefix_fallback(&ctx, "/api", Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "API_FALLBACK_CANARY"))) })), RouteOptions::new()).unwrap();
    server.fallback(&ctx, Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "FALLBACK_CANARY"))) }))).unwrap();

    for (method, path) in [("GET", "/explicit"), ("POST", "/explicit"), ("GET", "/unmatched"), ("GET", "/api/unmatched"), ("GET", "/healthz"), ("GET", "/readyz")] {
      let resp = send(&server, TestRequest::new(method, path).header("host", "evil.example")).await;
      assert_eq!((resp.status, resp.header("allow")), (404, None), "{method} {path}");
      let body = resp.text();
      assert!(!body.contains("FALLBACK_CANARY") && !body.contains("API_FALLBACK_CANARY") && !body.contains("internal-db-canary"));
    }
    for (path, expected) in [("/explicit", "explicit-ok"), ("/healthz", "health-ok"), ("/readyz", "internal-db-canary"), ("/api/unmatched", "API_FALLBACK_CANARY"), ("/unmatched", "FALLBACK_CANARY")] {
      assert_eq!(send(&server, TestRequest::get(path).header("host", "app.example")).await.text(), expected);
    }
    ctx.fiber().dispose().await.unwrap();

    let ctx2 = Context::new();
    let server2 = start_server(&ctx2, ServerConfig::default()).await;
    ctx2
      .events()
      .on::<ServerRouteCheckEvent, _>(
        |p| {
          let RoutePatternDescriptor::Pattern { ref full_pattern, .. } = p.route.pattern;
          if p.req.header("x-skip-all").is_some() {
            return Ok(Some(true));
          }
          Ok((full_pattern == "/api" && p.req.header("x-skip-api").is_some()).then_some(true))
        },
        Default::default(),
      )
      .unwrap();
    server2.prefix_fallback(&ctx2, "/api", Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "api-fb"))) })), RouteOptions::new()).unwrap();
    server2.fallback(&ctx2, Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "root-fb"))) }))).unwrap();

    let normal = send(&server2, TestRequest::get("/api/miss")).await;
    assert_eq!((normal.status, normal.text().as_str()), (200, "api-fb"));
    let skipped_api = send(&server2, TestRequest::get("/api/miss").header("x-skip-api", "1")).await;
    assert_eq!((skipped_api.status, skipped_api.text().as_str()), (200, "root-fb"));
    let skipped_all = send(&server2, TestRequest::get("/api/miss").header("x-skip-all", "1")).await;
    assert_eq!(skipped_all.status, 404);
    assert!(!skipped_all.text().contains("fb"));
    ctx2.fiber().dispose().await.unwrap();
  }

  #[cfg(feature = "forwarded")]
  #[test]
  fn forwarded_ip_range_and_trust_proxy() {
    use cordis_server::forwarded::{IpRange, TrustProxyConfig};
    use std::net::IpAddr;

    let ip = |s: &str| s.parse::<IpAddr>().unwrap();
    let r = IpRange::parse("10.0.0.0/8").unwrap();
    assert!(r.contains(ip("10.1.2.3")) && !r.contains(ip("192.168.1.1")) && r.contains(ip("::ffff:10.0.0.5")));

    let cfg = TrustProxyConfig::Ranges(vec!["loopback".into(), "10.0.0.0/8".into()]);
    assert_eq!(cfg.resolve_client_ip(ip("127.0.0.1"), Some("203.0.113.9, 10.0.0.2")), ip("203.0.113.9"));
    assert_eq!(TrustProxyConfig::None.resolve_client_ip(ip("127.0.0.1"), Some("203.0.113.9")), ip("127.0.0.1"));
  }

  #[cfg(feature = "forwarded")]
  #[test]
  fn trust_proxy_matcher_cidr_edge_prefixes_and_ipv4_mapped_v6() {
    use cordis_server::forwarded::{IpRange, TrustProxyConfig};
    use std::net::IpAddr;

    let ip = |s: &str| s.parse::<IpAddr>().unwrap();
    let check_cases = |ranges: &[&str], cases: &[(&str, &str, &str)]| {
      let m = TrustProxyConfig::Ranges(ranges.iter().map(|&s| s.into()).collect()).compile();
      for &(peer, xff, expected) in cases {
        assert_eq!(m.resolve_client_ip(ip(peer), Some(xff)), ip(expected), "ranges={ranges:?} peer={peer} xff={xff}");
      }
    };

    check_cases(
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
    check_cases(
      &["2001:db8::1/128", "2001:db8::2", "2001:db8:abcd::ffff/48"],
      &[
        ("2001:db8::1", "198.51.100.9", "198.51.100.9"),
        ("2001:db8::3", "198.51.100.9", "2001:db8::3"),
        ("2001:db8::2", "198.51.100.9", "198.51.100.9"),
        ("2001:db8:abcd:9999::1", "198.51.100.9", "198.51.100.9"),
        ("2001:db8:abce::1", "198.51.100.9", "2001:db8:abce::1"),
      ],
    );
    check_cases(&["0.0.0.0/0"], &[("198.51.100.1", "2001:db8::99, 10.0.0.1", "2001:db8::99"), ("::ffff:198.51.100.1", "2001:db8::99", "2001:db8::99"), ("2001:db8::1", "198.51.100.9", "2001:db8::1")]);
    check_cases(&["::/0"], &[("2001:db8::1", "198.51.100.9, 2001:db8::2", "198.51.100.9"), ("198.51.100.1", "1.2.3.4", "198.51.100.1"), ("::ffff:198.51.100.1", "1.2.3.4", "198.51.100.1")]);

    let mapped_104 = IpRange::parse("::ffff:10.0.0.0/104").unwrap();
    assert_eq!(mapped_104, IpRange::parse("10.0.0.0/8").unwrap());
    assert!(mapped_104.contains(ip("10.1.2.3")) && mapped_104.contains(ip("::ffff:10.1.2.3")) && !mapped_104.contains(ip("11.0.0.1")) && !mapped_104.contains(ip("2001:db8::1")));
    check_cases(
      &["::ffff:10.0.0.0/104"],
      &[("10.1.2.3", "1.2.3.4", "1.2.3.4"), ("::ffff:10.1.2.3", "1.2.3.4", "1.2.3.4"), ("11.0.0.1", "1.2.3.4", "11.0.0.1"), ("2001:db8::1", "1.2.3.4", "2001:db8::1")],
    );

    let mapped_128 = IpRange::parse("::ffff:127.0.0.1/128").unwrap();
    assert_eq!(mapped_128, IpRange::parse("127.0.0.1/32").unwrap());
    assert_eq!(IpRange::parse("::ffff:127.0.0.1").unwrap(), mapped_128);
    for range_str in ["::ffff:127.0.0.1/128", "::ffff:127.0.0.1"] {
      check_cases(&[range_str], &[("127.0.0.1", "1.2.3.4", "1.2.3.4"), ("::ffff:127.0.0.1", "1.2.3.4", "1.2.3.4"), ("127.0.0.2", "1.2.3.4", "127.0.0.2")]);
    }

    let mapped_96 = IpRange::parse("::ffff:0.0.0.0/96").unwrap();
    assert_eq!(mapped_96, IpRange::parse("0.0.0.0/0").unwrap());
    assert!(mapped_96.contains(ip("198.51.100.1")) && mapped_96.contains(ip("::ffff:198.51.100.1")) && !mapped_96.contains(ip("2001:db8::1")));
    check_cases(&["::ffff:0.0.0.0/96"], &[("198.51.100.1", "2001:db8::99", "2001:db8::99"), ("::ffff:198.51.100.1", "2001:db8::99", "2001:db8::99"), ("2001:db8::1", "198.51.100.9", "2001:db8::1")]);

    let mapped_8 = IpRange::parse("::ffff:10.0.0.0/8").unwrap();
    assert_eq!(mapped_8, IpRange::parse("::/8").unwrap());
    assert!(!mapped_8.contains(ip("10.0.0.1")) && !mapped_8.contains(ip("1.2.3.4")) && !mapped_8.contains(ip("::ffff:10.0.0.1")));
    assert!(mapped_8.contains(ip("::1")) && mapped_8.contains(ip("00ff::1")) && !mapped_8.contains(ip("0100::1")));
    check_cases(
      &["::ffff:10.0.0.0/8"],
      &[
        ("10.0.0.1", "198.51.100.9", "10.0.0.1"),
        ("1.2.3.4", "198.51.100.9", "1.2.3.4"),
        ("::ffff:10.0.0.1", "198.51.100.9", "10.0.0.1"),
        ("::1", "198.51.100.9", "198.51.100.9"),
        ("00ff::1", "198.51.100.9", "198.51.100.9"),
        ("0100::1", "198.51.100.9", "0100::1"),
      ],
    );

    assert_eq!(IpRange::parse("::ffff:10.0.0.0/129"), None);
    check_cases(&["not-an-ip", "10.0.0.0/33", "::1/129", "::ffff:10.0.0.0/129"], &[("10.0.0.1", "1.2.3.4", "10.0.0.1")]);

    // Cross-crate parity: IpRange::contains, TrustProxyMatcher, and cordis_http::ProxyConfig no_proxy must agree.
    let sentinel = ip("203.0.113.250");
    let proxy_base = cordis_http::ProxyConfig::all("http://proxy.local:8080");
    let parity_cidrs = ["0.0.0.0/0", "::/0", "10.0.0.1/8", "::ffff:10.0.0.1/104", "::ffff:10.0.0.1/96", "::ffff:10.0.0.0/80", "::ffff:10.0.0.0/8", "::/8", "2001:db8::1/32", "::ffff:127.0.0.1/128"];
    let parity_ips = ["10.0.0.1", "11.0.0.1", "127.0.0.1", "::ffff:10.0.0.1", "::ffff:11.0.0.1", "::ffff:127.0.0.1", "::1", "00ff::1", "0100::1", "2001:db8::42"];
    for cidr in parity_cidrs {
      let range = IpRange::parse(cidr).expect("valid parity CIDR");
      let matcher = TrustProxyConfig::Ranges(vec![cidr.into()]).compile();
      let proxy_cfg = proxy_base.clone().with_no_proxy(cidr);
      for ip_str in parity_ips {
        let addr = ip(ip_str);
        let direct = range.contains(addr);
        let trusted = matcher.resolve_client_ip(addr, Some("203.0.113.250")) == sentinel;
        let url_str = if addr.is_ipv6() { format!("http://[{ip_str}]/") } else { format!("http://{ip_str}/") };
        let no_proxy_hit = proxy_cfg.resolve_for(&url::Url::parse(&url_str).unwrap()).unwrap().is_none();
        assert_eq!(direct, trusted, "IpRange::contains vs TrustProxyMatcher mismatch for cidr={cidr} ip={ip_str}");
        assert_eq!(direct, no_proxy_hit, "IpRange::contains vs no_proxy mismatch for cidr={cidr} ip={ip_str}");
      }
    }
  }

  #[cfg(feature = "forwarded")]
  #[test]
  fn trust_proxy_matcher_presets_loopback_linklocal_and_uniquelocal() {
    use cordis_server::forwarded::TrustProxyConfig;
    use std::net::IpAddr;

    let ip = |s: &str| s.parse::<IpAddr>().unwrap();
    type PresetCase<'a> = (&'a str, &'a str, &'a [(&'a str, bool)]);
    let presets: &[PresetCase<'_>] = &[
      ("LoopBack", "198.51.100.5", &[("127.0.0.1", true), ("127.255.255.254", true), ("::1", true), ("128.0.0.1", false), ("::2", false)]),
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
    ];
    for &(preset, client, cases) in presets {
      let m = TrustProxyConfig::Ranges(vec![preset.into()]).compile();
      for &(peer, trusted) in cases {
        let expected = if trusted { client } else { peer };
        assert_eq!(m.resolve_client_ip(ip(peer), Some(client)), ip(expected), "preset={preset} peer={peer}");
      }
    }
  }

  #[cfg(feature = "forwarded")]
  #[test]
  fn trust_proxy_matcher_large_rule_set_o1_lookup() {
    use cordis_server::forwarded::TrustProxyConfig;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    let mut rules = Vec::with_capacity(6_000);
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

    let matcher = TrustProxyConfig::Ranges(rules).compile();
    let client_ip: IpAddr = "203.0.113.200".parse().unwrap();

    for b in [0u8, 7, 15] {
      for c in [0u8, 128, 255] {
        assert_eq!(matcher.resolve_client_ip(IpAddr::V4(Ipv4Addr::new(100, b, c, 42)), Some("203.0.113.200")), client_ip);
      }
    }
    let miss_v4 = IpAddr::V4(Ipv4Addr::new(100, 16, 0, 1));
    assert_eq!(matcher.resolve_client_ip(miss_v4, Some("203.0.113.200")), miss_v4);
    assert_eq!(matcher.resolve_client_ip(IpAddr::V4(Ipv4Addr::new(198, 18, 3, 249)), Some("203.0.113.200")), client_ip);
    let exact_miss = IpAddr::V4(Ipv4Addr::new(198, 18, 3, 250));
    assert_eq!(matcher.resolve_client_ip(exact_miss, Some("203.0.113.200")), exact_miss);

    let v6_hit = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 999, 0x1234, 0, 0, 0, 1));
    let v6_miss = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 1000, 0, 0, 0, 0, 1));
    assert_eq!(matcher.resolve_client_ip(v6_hit, Some("203.0.113.200")), client_ip);
    assert_eq!(matcher.resolve_client_ip(v6_miss, Some("203.0.113.200")), v6_miss);
    assert_eq!(matcher.resolve_client_ip(v6_hit, Some("203.0.113.200, 198.18.0.1, 100.15.255.9")), client_ip);
  }

  #[cfg(all(feature = "acl", feature = "forwarded"))]
  #[test]
  fn precompiled_acl_and_trust_proxy_matchers_and_serde_schemas() {
    use cordis_server::acl::{AclConfig, AllowedHosts};
    use cordis_server::forwarded::TrustProxyConfig;
    use std::net::IpAddr;

    let acl_cfg = AclConfig {
      allowed_hosts: Some(AllowedHosts::List(vec!["api.example.com".into(), "*.svc.example.com.".into(), "[2001:0db8::1]:8443".into(), "127.0.0.1:3000".into()])),
      deny_hosts: vec!["admin.svc.example.com".into(), "*.blocked.svc.example.com".into()],
    };
    assert_eq!(serde_json::from_str::<AclConfig>(&serde_json::to_string(&acl_cfg).unwrap()).unwrap(), acl_cfg);

    let acl_matcher = acl_cfg.compile();
    for (host, ok) in [
      ("API.EXAMPLE.COM:443", true),
      ("api.example.com.", true),
      ("v1.svc.example.com", true),
      ("[2001:db8::1]:443", true),
      ("2001:db8::1", true),
      ("127.0.0.1:8080", true),
      ("svc.example.com", false),
      ("admin.svc.example.com", false),
      ("x.blocked.svc.example.com", false),
      ("unlisted.example.com", false),
    ] {
      assert_eq!(acl_matcher.allows_host(host), ok, "host={host:?}");
    }

    let tp_cfg = TrustProxyConfig::Ranges(vec!["LoopBack".into(), "linklocal".into(), "uniquelocal".into(), "2001:db8:abcd::/48".into()]);
    assert_eq!(serde_json::from_str::<TrustProxyConfig>(&serde_json::to_string(&tp_cfg).unwrap()).unwrap(), tp_cfg);

    let ip = |s: &str| s.parse::<IpAddr>().unwrap();
    let tp_matcher = tp_cfg.compile();
    for (peer, xff, expected) in [
      ("127.0.0.1", "198.51.100.7, 10.2.3.4, 172.16.0.9, 192.168.1.5", "198.51.100.7"),
      ("::1", "2606:2800:220:1::1, 2001:db8:abcd::5, fd12:3456::1, fe80::1", "2606:2800:220:1::1"),
      ("169.254.10.20", "203.0.113.42", "203.0.113.42"),
      ("203.0.113.5", "198.51.100.99", "203.0.113.5"),
    ] {
      assert_eq!(tp_matcher.resolve_client_ip(ip(peer), Some(xff)), ip(expected));
    }
  }

  #[cfg(all(feature = "acl", feature = "cors", feature = "forwarded"))]
  #[tokio::test]
  async fn tagged_serde_roundtrips_json_and_postcard_for_acl_cors_and_trust_proxy() {
    use cordis_server::acl::{AclConfig, AllowedHosts};
    use cordis_server::cors::{self, CorsConfig, OriginPolicy};
    use cordis_server::forwarded::TrustProxyConfig;

    fn assert_roundtrip<T: serde::Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug>(val: &T) {
      assert_eq!(&serde_json::from_str::<T>(&serde_json::to_string(val).unwrap()).unwrap(), val);
      assert_eq!(&postcard::from_bytes::<T>(&postcard::to_allocvec(val).unwrap()).unwrap(), val);
    }

    let acl_none = AclConfig { allowed_hosts: None, deny_hosts: vec![] };
    let acl_any = AclConfig { allowed_hosts: Some(AllowedHosts::Any), deny_hosts: vec!["bad.example".into()] };
    let acl_list = AclConfig { allowed_hosts: Some(AllowedHosts::List(vec!["app.example".into(), "*.svc.example".into()])), deny_hosts: vec![] };
    assert_roundtrip(&acl_none);
    assert_roundtrip(&acl_any);
    assert_roundtrip(&acl_list);
    assert_ne!(serde_json::to_string(&acl_none.allowed_hosts).unwrap(), serde_json::to_string(&acl_any.allowed_hosts).unwrap());

    for origin in [OriginPolicy::Any, OriginPolicy::Reflect, OriginPolicy::Exact("https://app.example".into()), OriginPolicy::List(vec!["https://a.example".into(), "https://b.example".into()])] {
      assert_roundtrip(&origin);
    }
    for tp in [TrustProxyConfig::None, TrustProxyConfig::All(true), TrustProxyConfig::All(false), TrustProxyConfig::Hops(2), TrustProxyConfig::Ranges(vec!["loopback".into(), "10.0.0.0/8".into()])] {
      assert_roundtrip(&tp);
    }

    let cors_cfg = CorsConfig { origin: OriginPolicy::Reflect, credentials: true, ..CorsConfig::default() };
    assert_roundtrip(&cors_cfg);
    let cors_from_bin: CorsConfig = postcard::from_bytes(&postcard::to_allocvec(&cors_cfg).unwrap()).unwrap();

    let ctx = Context::new();
    let server = start_server(&ctx, ServerConfig::default()).await;
    cors::register(&ctx, cors_from_bin).unwrap();
    ok_route(&server, &ctx, "/reflect");

    let resp = send(&server, TestRequest::get("/reflect").header("origin", "https://browser.example")).await;
    assert_eq!((resp.status, resp.header("access-control-allow-origin").as_deref(), resp.header("access-control-allow-credentials").as_deref()), (200, Some("https://browser.example"), Some("true")));
    ctx.fiber().dispose().await.unwrap();
  }

  #[cfg(feature = "rate-limit")]
  #[tokio::test]
  async fn rate_limit_enforces_quota_and_headers() {
    use cordis_server::rate_limit::{self, RateLimitConfig};

    let ctx = Context::new();
    let server = start_server(&ctx, ServerConfig::default()).await;
    rate_limit::register(&ctx, RateLimitConfig { max: 2, window_ms: 60_000, ..RateLimitConfig::default() }).unwrap();
    ok_route(&server, &ctx, "/rl");

    let r1 = send(&server, TestRequest::get("/rl")).await;
    assert_eq!((r1.status, r1.header("x-ratelimit-remaining").as_deref()), (200, Some("1")));
    let r2 = send(&server, TestRequest::get("/rl")).await;
    assert_eq!((r2.status, r2.header("x-ratelimit-remaining").as_deref()), (200, Some("0")));
    let r3 = send(&server, TestRequest::get("/rl")).await;
    assert_eq!((r3.status, r3.headers().has("retry-after")), (429, true));

    ctx.fiber().dispose().await.unwrap();
  }

  #[cfg(feature = "rate-limit")]
  #[tokio::test]
  async fn rate_limit_store_prunes_expired_front_keys_before_eviction() {
    use cordis_server::rate_limit::{RateLimitConfig, RateLimitStore};
    use std::time::Instant;

    let t0 = Instant::now();
    let store = RateLimitStore::new(&RateLimitConfig { max: 2, window_ms: 40, max_keys: 64, ..RateLimitConfig::default() });
    for i in 0..128 {
      // Single request per key leaves them non-throttled (cnt=1 < max=2), so FIFO eviction applies.
      assert!(store.check_at(&format!("old-{i}"), t0).allowed);
    }
    let t1 = t0 + Duration::from_millis(25);
    assert!(store.check_at("active-client", t1).allowed);
    assert!(store.check_at("active-client", t1).allowed);
    assert!(!store.check_at("active-client", t1).allowed);

    let t2 = t0 + Duration::from_millis(50);
    for i in 0..16 {
      assert!(store.check_at(&format!("new-{i}"), t2).allowed);
    }
    assert!(!store.check_at("active-client", t2).allowed);
    assert!(store.check_at("active-client", t0 + Duration::from_millis(65)).allowed);
  }

  #[cfg(feature = "rate-limit")]
  #[tokio::test]
  async fn rate_limit_store_saturation_eviction_and_expiry_reset() {
    use cordis_server::rate_limit::{RateLimitConfig, RateLimitStore};

    // Flooding distinct non-throttled keys evicts non-throttled entries first in O(1),
    // keeping actively throttled keys enforced while never failing closed on new clients.
    let t0 = std::time::Instant::now();
    let store = RateLimitStore::new(&RateLimitConfig { max: 2, window_ms: 60_000, max_keys: 32, ..RateLimitConfig::default() });
    let r1 = store.check_at("hot-client", t0);
    assert!(r1.allowed && r1.limit == 2 && r1.remaining == 1 && r1.reset_secs >= 1);
    let r2 = store.check_at("hot-client", t0);
    assert!(r2.allowed && r2.remaining == 0);
    let r3 = store.check_at("hot-client", t0);
    assert!(!r3.allowed && r3.remaining == 0);

    // Non-throttled flood keys (1 request each) must be admitted AND must not evict hot-client.
    for i in 0..256 {
      let a = store.check_at(&format!("active-flood-{i}"), t0);
      assert!(a.allowed && a.remaining == 1, "new clients must be admitted via O(1) bounded eviction");
    }
    let still_throttled = store.check_at("hot-client", t0);
    assert!(!still_throttled.allowed && still_throttled.remaining == 0, "non-throttled flood must evict active keys before throttled keys");

    // Even when flooding with throttled keys beyond shard capacity, new unknown keys must NOT
    // fail closed with HTTP 429 DoS — O(1) bounded eviction admits them cleanly.
    for i in 0..512 {
      let key = format!("flood-client-{i}");
      let a = store.check_at(&key, t0);
      assert!(a.allowed && a.remaining == 1, "new client {key} must not be permanently blocked with 429 at shard capacity");
      let b = store.check_at(&key, t0);
      let c = store.check_at(&key, t0);
      assert!(b.allowed && b.remaining == 0 && !c.allowed && c.remaining == 0);
    }

    // Once the window expires, a previously throttled key is admitted again.
    let after_expiry = store.check_at("flood-client-511", t0 + Duration::from_millis(60_000));
    assert!(after_expiry.allowed && after_expiry.remaining == 1);

    let short_store = RateLimitStore::new(&RateLimitConfig { max: 1, window_ms: 25, max_keys: 16, ..RateLimitConfig::default() });
    assert!(short_store.check_at("ephemeral", t0).allowed && !short_store.check_at("ephemeral", t0).allowed);
    let reset = short_store.check_at("ephemeral", t0 + Duration::from_millis(25));
    assert!(reset.allowed && reset.remaining == 0);
  }

  #[cfg(feature = "rate-limit")]
  #[tokio::test]
  async fn rate_limit_concurrent_burst_and_eviction_under_contention() {
    use cordis_server::rate_limit::{self, RateLimitConfig, RateLimitStore};
    use futures_util::future::join_all;
    use std::collections::BTreeSet;
    use std::sync::Barrier;

    const THREADS: usize = 32;
    const BURST: u64 = 10;
    let store = Arc::new(RateLimitStore::new(&RateLimitConfig { max: BURST, window_ms: 60_000, max_keys: 64, ..RateLimitConfig::default() }));
    let barrier = Arc::new(Barrier::new(THREADS));
    let handles: Vec<_> = (0..THREADS)
      .map(|_| {
        let (store, barrier) = (Arc::clone(&store), Arc::clone(&barrier));
        std::thread::spawn(move || {
          barrier.wait();
          store.check("burst-hot-key")
        })
      })
      .collect();

    let (mut allowed_remaining, mut allowed_count, mut rejected_count) = (BTreeSet::new(), 0u64, 0u64);
    for h in handles {
      let res = h.join().unwrap();
      assert!(res.limit == BURST && res.reset_secs >= 1);
      if res.allowed {
        allowed_count += 1;
        assert!(allowed_remaining.insert(res.remaining));
      } else {
        rejected_count += 1;
        assert_eq!(res.remaining, 0);
      }
    }
    assert_eq!((allowed_count, rejected_count, allowed_remaining), (BURST, THREADS as u64 - BURST, (0..BURST).collect::<BTreeSet<u64>>()));

    // Under concurrent non-throttled key flooding, actively throttled canaries remain protected
    // while every new client is admitted in O(1) without fail-closed 429 DoS.
    // 160 keys across 16 shards gives per-shard cap = 10, so even in the worst-case hash
    // distribution where all 8 canaries land in one shard, >= 2 active slots remain for flood keys.
    let evict_store = Arc::new(RateLimitStore::new(&RateLimitConfig { max: 2, window_ms: 60_000, max_keys: 160, ..RateLimitConfig::default() }));
    let canaries: Vec<String> = (0..8).map(|i| format!("canary-{i}")).collect();
    for key in &canaries {
      assert!(evict_store.check(key).allowed && evict_store.check(key).allowed && !evict_store.check(key).allowed);
    }
    let flood_barrier = Arc::new(Barrier::new(16));
    let flood_handles: Vec<_> = (0..16)
      .map(|tid| {
        let (store, barrier) = (Arc::clone(&evict_store), Arc::clone(&flood_barrier));
        std::thread::spawn(move || {
          barrier.wait();
          for k in 0..64 {
            let key = format!("flood-{tid}-{k}");
            let r = store.check(&key);
            assert!(r.allowed && r.limit == 2 && r.remaining == 1 && r.reset_secs >= 1);
          }
        })
      })
      .collect();
    for h in flood_handles {
      h.join().unwrap();
    }
    for key in &canaries {
      let r = evict_store.check(key);
      assert!(!r.allowed && r.remaining == 0, "actively throttled canary {key} must not be evicted by non-throttled flood");
    }

    let ctx = Context::new();
    let server = start_server(&ctx, ServerConfig::default()).await;
    rate_limit::register(&ctx, RateLimitConfig { max: 8, window_ms: 60_000, max_keys: 64, ..RateLimitConfig::default() }).unwrap();
    ok_route(&server, &ctx, "/burst");
    let responses = join_all((0..24).map(|_| {
      let srv = server.clone();
      async move { send(&srv, TestRequest::get("/burst")).await }
    }))
    .await;
    assert_eq!((responses.iter().filter(|r| r.status == 200).count(), responses.iter().filter(|r| r.status == 429).count()), (8, 16));
    assert!(responses.iter().filter(|r| r.status == 429).all(|r| r.headers().has("retry-after") && r.header("x-ratelimit-remaining").as_deref() == Some("0")));

    let t0 = std::time::Instant::now();
    let expiry_store = RateLimitStore::new(&RateLimitConfig { max: 1, window_ms: 30, max_keys: 16, ..RateLimitConfig::default() });
    assert!(expiry_store.check_at("win-key", t0).allowed && !expiry_store.check_at("win-key", t0).allowed && expiry_store.check_at("win-key", t0 + Duration::from_millis(30)).allowed);
    ctx.fiber().dispose().await.unwrap();
  }

  #[cfg(feature = "rate-limit")]
  #[test]
  fn rate_limit_o1_slab_saturation_flood_regression() {
    use cordis_server::rate_limit::{RateLimitConfig, RateLimitStore};
    use std::time::Instant;

    let t0 = Instant::now();
    let store = RateLimitStore::new(&RateLimitConfig { max: 2, window_ms: 60_000, max_keys: 64, ..RateLimitConfig::default() });
    // Saturate and churn 20_000 distinct keys across the bounded slab; must remain fast O(1)
    // and reuse freed slab slots without unbounded growth.
    for i in 0..20_000usize {
      let key = format!("flood-key-{i}");
      let r1 = store.check_at(&key, t0);
      assert!(r1.allowed && r1.remaining == 1);
      let r2 = store.check_at(&key, t0);
      assert!(r2.allowed && r2.remaining == 0);
      let r3 = store.check_at(&key, t0);
      assert!(!r3.allowed && r3.remaining == 0);
    }
    // After window expiry, expired slots are pruned from the front in O(1) and reused cleanly.
    let t1 = t0 + Duration::from_millis(60_000);
    for i in 0..128usize {
      let r = store.check_at(&format!("post-expiry-{i}"), t1);
      assert!(r.allowed && r.remaining == 1);
    }
  }

  #[cfg(all(feature = "forwarded", feature = "rate-limit"))]
  #[tokio::test]
  async fn forwarded_malformed_xff_tokens_stop_traversal_and_prevent_rate_limit_bypass() {
    use cordis_server::forwarded::TrustProxyConfig;
    use cordis_server::rate_limit::{self, RateLimitConfig};
    use std::net::IpAddr;

    let ip = |s: &str| s.parse::<IpAddr>().unwrap();
    let hops2 = TrustProxyConfig::Hops(2).compile();
    for (xff, expected) in
      [("1.2.3.4, not-an-ip", "127.0.0.1"), ("1.2.3.4, ", "127.0.0.1"), ("1.2.3.4, not-an-ip, 10.0.0.2", "10.0.0.2"), ("1.2.3.4, , 10.0.0.2", "10.0.0.2"), ("not-an-ip", "127.0.0.1")]
    {
      assert_eq!(hops2.resolve_client_ip(ip("127.0.0.1"), Some(xff)), ip(expected));
    }
    let ranges = TrustProxyConfig::Ranges(vec!["loopback".into(), "10.0.0.0/8".into()]).compile();
    for (xff, expected) in [("1.2.3.4, bogus", "127.0.0.1"), ("1.2.3.4, bogus, 10.0.0.2", "10.0.0.2"), ("bogus, 198.51.100.7, 10.0.0.2", "198.51.100.7")] {
      assert_eq!(ranges.resolve_client_ip(ip("127.0.0.1"), Some(xff)), ip(expected));
    }
    let all = TrustProxyConfig::All(true).compile();
    assert_eq!(all.resolve_client_ip(ip("127.0.0.1"), Some("1.2.3.4, bogus, 10.0.0.2")), ip("10.0.0.2"));
    assert_eq!(all.resolve_client_ip(ip("127.0.0.1"), Some("1.2.3.4, bogus")), ip("127.0.0.1"));

    let ctx = Context::new();
    let server = start_server(&ctx, ServerConfig::default()).await;
    rate_limit::register(&ctx, RateLimitConfig { max: 2, window_ms: 60_000, trust_proxy: TrustProxyConfig::Hops(2), ..RateLimitConfig::default() }).unwrap();
    ok_route(&server, &ctx, "/limited");

    for (xff, status, rem) in [
      ("203.0.113.1, bogus", 200, Some("1")),
      ("203.0.113.2, invalid-token", 200, Some("0")),
      ("203.0.113.3, ", 429, Some("0")),
      ("198.51.100.1, bogus, 10.0.0.2", 200, Some("1")),
      ("198.51.100.2, bad-ip, 10.0.0.2", 200, Some("0")),
      ("198.51.100.3, , 10.0.0.2", 429, Some("0")),
    ] {
      let r = send(&server, TestRequest::get("/limited").header("x-forwarded-for", xff)).await;
      assert_eq!((r.status, r.header("x-ratelimit-remaining").as_deref()), (status, rem), "xff={xff}");
    }

    ctx.fiber().dispose().await.unwrap();
  }

  #[cfg(all(feature = "forwarded", feature = "rate-limit"))]
  #[tokio::test]
  async fn forwarded_malformed_bracketed_ipv6_tokens_are_rejected_and_stop_proxy_traversal() {
    use cordis_server::forwarded::{TrustProxyConfig, parse_ip};
    use cordis_server::rate_limit::{self, RateLimitConfig};
    use std::net::IpAddr;

    let ip = |s: &str| s.parse::<IpAddr>().unwrap();
    for (tok, expected) in [("[::1]", "::1"), ("[::1]:8080", "::1"), ("\"[::1]:443\"", "::1"), ("[::ffff:10.0.0.2]:8080", "10.0.0.2")] {
      assert_eq!(parse_ip(tok), Some(ip(expected)));
    }
    for tok in ["[::1]garbage", "[::1]:notaport", "[::1]:8080garbage", "[::1]:", "[::1]:70000", "[::1]:99999", "[::1]:+80", "[::1][::2]", "[::1", "[]", "\"[::1]garbage\""] {
      assert_eq!(parse_ip(tok), None, "tok={tok:?}");
    }

    let matchers = [TrustProxyConfig::Ranges(vec!["loopback".into(), "10.0.0.0/8".into()]).compile(), TrustProxyConfig::Hops(2).compile(), TrustProxyConfig::All(true).compile()];
    assert_eq!(matchers[0].resolve_client_ip(ip("127.0.0.1"), Some("203.0.113.9, [::1]:8080")), ip("203.0.113.9"));
    for tok in ["[::1]garbage", "[::1]:notaport", "[::1]:8080garbage", "[::1]:", "[::1]:70000", "[::1]:99999", "[::1]:+80"] {
      for m in &matchers {
        assert_eq!(m.resolve_client_ip(ip("127.0.0.1"), Some(&format!("203.0.113.99, {tok}"))), ip("127.0.0.1"));
        assert_eq!(m.resolve_client_ip(ip("127.0.0.1"), Some(&format!("203.0.113.99, {tok}, 10.0.0.2"))), ip("10.0.0.2"));
      }
    }

    let ctx = Context::new();
    let server = start_server(&ctx, ServerConfig::default()).await;
    rate_limit::register(&ctx, RateLimitConfig { max: 2, window_ms: 60_000, trust_proxy: TrustProxyConfig::Ranges(vec!["loopback".into()]), ..RateLimitConfig::default() }).unwrap();
    ok_route(&server, &ctx, "/v6-limited");

    for (xff, status, rem) in [("203.0.113.10, [::1]garbage", 200, Some("1")), ("203.0.113.11, [::1]:notaport", 200, Some("0")), ("203.0.113.12, [::1]:8080garbage", 429, Some("0"))] {
      let r = send(&server, TestRequest::get("/v6-limited").header("x-forwarded-for", xff)).await;
      assert_eq!((r.status, r.header("x-ratelimit-remaining").as_deref()), (status, rem), "xff={xff}");
    }
    ctx.fiber().dispose().await.unwrap();
  }

  // ---------------------------------------------------------------------------
  // Connection & Slowloris Hardening
  // ---------------------------------------------------------------------------

  #[tokio::test]
  async fn slowloris_incomplete_headers_triggers_client_request_timeout() {
    let ctx = Context::new();
    let server = start_server(&ctx, ServerConfig { workers: Some(1), client_request_timeout_ms: 1000, ..ServerConfig::default() }).await;
    ok_route(&server, &ctx, "/slow");

    let mut stream = open_raw(&server, b"GET /slow HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Slow: ").await;
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut raw)).await.expect("slowloris timeout").unwrap();
    let text = String::from_utf8_lossy(&raw);
    assert!(!text.contains("200 OK") && (text.is_empty() || text.starts_with("HTTP/1.1 408")), "got: {text:?}");

    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn http1_max_connections_enforces_connection_limit() {
    let ctx = Context::new();
    let server = start_server(&ctx, ServerConfig { workers: Some(1), max_connections: 1, ..ServerConfig::default() }).await;

    let (entered, release) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    let (entered_h, release_h) = (Arc::clone(&entered), Arc::clone(&release));
    server
      .get_async(&ctx, "/hold", move |_, res| {
        let (entered, release) = (Arc::clone(&entered_h), Arc::clone(&release_h));
        async move {
          entered.notify_one();
          release.notified().await;
          res.text("held-ok");
          Ok(())
        }
      })
      .unwrap();
    server
      .get_async(&ctx, "/fast", |_, res| async move {
        res.text("fast-ok");
        Ok(())
      })
      .unwrap();

    let hold_srv = server.clone();
    let hold_task = tokio::spawn(async move { send(&hold_srv, TestRequest::get("/hold")).await });
    tokio::time::timeout(Duration::from_secs(2), entered.notified()).await.expect("first connection entered");

    let mut second = open_raw_get(&server, "/fast").await;
    let mut probe = [0u8; 64];
    assert!(tokio::time::timeout(Duration::from_millis(250), second.read(&mut probe)).await.is_err());

    release.notify_one();
    let hold_resp = hold_task.await.unwrap();
    assert_eq!((hold_resp.status, hold_resp.text().as_str()), (200, "held-ok"));

    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), second.read_to_end(&mut rest)).await.expect("second completes").unwrap();
    let second_text = String::from_utf8_lossy(&rest);
    assert!(second_text.starts_with("HTTP/1.1 200") && second_text.ends_with("fast-ok"), "got: {second_text:?}");

    ctx.fiber().dispose().await.unwrap();
  }

  // ---------------------------------------------------------------------------
  // TLS & mTLS
  // ---------------------------------------------------------------------------

  #[cfg(feature = "tls")]
  #[test]
  fn tls_config_validation() {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cfg = ServerTlsConfig::from_pem(cert.cert.pem().into_bytes(), cert.signing_key.serialize_pem().into_bytes());
    assert!(build_ntex_tls_server_config(&cfg).is_ok());

    let other_cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    assert!(build_ntex_tls_server_config(&ServerTlsConfig::from_pem(cert.cert.pem().into_bytes(), other_cert.signing_key.serialize_pem().into_bytes())).is_err());
    assert!(
      build_ntex_tls_server_config(&ServerTlsConfig { cert_chain_der: vec![cert.cert.der().to_vec()], private_key_der: Some(other_cert.signing_key.serialize_der()), ..ServerTlsConfig::default() })
        .is_err()
    );

    let mut bad_mtls = cfg.clone();
    bad_mtls.require_client_cert = true;
    assert!(build_ntex_tls_server_config(&bad_mtls).is_err());
    assert!(build_ntex_tls_server_config(&ServerTlsConfig::default()).is_err());
  }

  #[cfg(feature = "tls")]
  struct CertBundle {
    cert_pem: Vec<u8>,
    cert_der: Vec<u8>,
    key_pem: Vec<u8>,
    key_der: Vec<u8>,
  }

  #[cfg(feature = "tls")]
  fn generate_ca(cn: &str) -> (CertBundle, Issuer<'static, KeyPair>) {
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, cn);
    params.distinguished_name = dn;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let cert = params.self_signed(&key).unwrap();
    let bundle = CertBundle { cert_pem: cert.pem().into_bytes(), cert_der: cert.der().to_vec(), key_pem: key.serialize_pem().into_bytes(), key_der: key.serialize_der() };
    (bundle, Issuer::new(params, key))
  }

  #[cfg(feature = "tls")]
  fn generate_leaf(sans: Vec<String>, cn: &str, eku: ExtendedKeyUsagePurpose, issuer: &Issuer<'static, KeyPair>) -> CertBundle {
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(sans).unwrap();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, cn);
    params.distinguished_name = dn;
    params.extended_key_usages = vec![eku];
    let cert = params.signed_by(&key, issuer).unwrap();
    CertBundle { cert_pem: cert.pem().into_bytes(), cert_der: cert.der().to_vec(), key_pem: key.serialize_pem().into_bytes(), key_der: key.serialize_der() }
  }

  #[cfg(feature = "tls")]
  async fn send_tls_get(port: u16, tls_cfg: HttpTlsConfig) -> Result<(u16, String), String> {
    run_tls_client(tls_cfg, vec![b"h2".to_vec(), b"http/1.1".to_vec()], "mtls-test-client", move |client| async move {
      let resp = client.request(Method::GET, format!("https://localhost:{port}/whoami")).send().await.map_err(|e| e.to_string())?;
      let status = resp.status().as_u16();
      let body = resp.body().await.map_err(|e| e.to_string())?;
      Ok((status, String::from_utf8_lossy(&body).into_owned()))
    })
    .await?
  }

  #[cfg(feature = "tls")]
  async fn run_mtls_matrix(use_der_ca: bool, require_client_cert: bool) {
    let (ca, trusted_issuer) = generate_ca("Cordis Trusted Test CA");
    let (_, rogue_issuer) = generate_ca("Cordis Untrusted Rogue CA");
    let server_cert = generate_leaf(vec!["localhost".into(), "127.0.0.1".into()], "localhost", ExtendedKeyUsagePurpose::ServerAuth, &trusted_issuer);
    let trusted_client = generate_leaf(vec!["client.cordis.test".into()], "trusted-client", ExtendedKeyUsagePurpose::ClientAuth, &trusted_issuer);
    let untrusted_client = generate_leaf(vec!["rogue.cordis.test".into()], "untrusted-client", ExtendedKeyUsagePurpose::ClientAuth, &rogue_issuer);

    let ctx = Context::new();
    let mut tls_cfg = ServerTlsConfig::from_pem(server_cert.cert_pem, server_cert.key_pem);
    if use_der_ca {
      tls_cfg.client_ca_der = vec![ca.cert_der];
    } else {
      tls_cfg.client_ca_pem = vec![ca.cert_pem.clone()];
    }
    tls_cfg.require_client_cert = require_client_cert;

    let server = Server::start(&ctx, ServerConfig::new(0).with_tls(tls_cfg)).await.expect("start mTLS server");
    let port = server.port();
    server
      .get_async(&ctx, "/whoami", |req, res| async move {
        res.text(format!("peer={}", req.remote_addr().unwrap_or("none")));
        Ok(())
      })
      .unwrap();

    let base = || HttpTlsConfig::new().with_webpki_roots(false).with_custom_ca_pem(ca.cert_pem.clone());

    let (status, body) = send_tls_get(port, base().with_client_identity_pem(trusted_client.cert_pem, trusted_client.key_pem)).await.expect("valid PEM client");
    assert!(status == 200 && (body == "peer=127.0.0.1" || body == "peer=::1"), "body={body}");
    let (der_status, _) = send_tls_get(port, base().with_client_identity_der(vec![trusted_client.cert_der], trusted_client.key_der)).await.expect("valid DER client");
    assert_eq!(der_status, 200);

    let no_cert = send_tls_get(port, base()).await;
    if require_client_cert {
      assert!(no_cert.is_err());
    } else {
      assert_eq!(no_cert.expect("optional client cert").0, 200);
    }
    assert!(send_tls_get(port, base().with_client_identity_pem(untrusted_client.cert_pem, untrusted_client.key_pem)).await.is_err());

    ctx.fiber().dispose().await.unwrap();
  }

  #[cfg(feature = "tls")]
  #[tokio::test]
  async fn live_server_mtls_required_pem_and_der_ca_bundles() {
    run_mtls_matrix(false, true).await;
    run_mtls_matrix(true, true).await;
  }

  #[cfg(feature = "tls")]
  #[tokio::test]
  async fn live_server_mtls_optional_pem_and_der_ca_bundles() {
    run_mtls_matrix(false, false).await;
    run_mtls_matrix(true, false).await;
  }

  // ---------------------------------------------------------------------------
  // RouteGroup, RouteHooks & RouteChain
  // ---------------------------------------------------------------------------

  #[tokio::test]
  async fn route_group_and_hooks_wrapping_middleware() {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let ctx = Context::new();
    let server = start_server(&ctx, ServerConfig::default()).await;
    let (trace, inner_hits) = (Arc::new(Mutex::new(Vec::<String>::new())), Arc::new(AtomicUsize::new(0)));
    crate::common::text_route(&server, &ctx, "GET", "/public", "public");

    let (t_pre, t_outer, t_onsend) = (Arc::clone(&trace), Arc::clone(&trace), Arc::clone(&trace));
    let api = server
      .group(&ctx, "/api")
      .pre_handler(move |_, _| {
        let t = Arc::clone(&t_pre);
        Box::pin(async move {
          t.lock().unwrap().push("pre".into());
          Ok(None)
        })
      })
      .wrap(move |req, res, next| {
        let t = Arc::clone(&t_outer);
        async move {
          let local_tag = format!("outer:{}", req.path());
          t.lock().unwrap().push("outer:before".into());
          if req.header("x-short-circuit").as_deref() == Some("1") {
            t.lock().unwrap().push("outer:short".into());
            return Ok(Some(HttpResponseData::text(401, "short-circuited")));
          }
          let out = match next().await {
            Ok(v) => v,
            Err(e) if req.header("x-recover").as_deref() == Some("1") => {
              t.lock().unwrap().push("outer:recovered".into());
              res.status(200).text(format!("recovered:{e}"));
              None
            }
            Err(e) => return Err(e),
          };
          res.set_header("x-outer-tag", local_tag);
          t.lock().unwrap().push("outer:after".into());
          Ok(out)
        }
      })
      .on_send(move |_, res| {
        let t = Arc::clone(&t_onsend);
        Box::pin(async move {
          res.set_header("x-on-send", "ran");
          t.lock().unwrap().push("on_send".into());
          Ok(())
        })
      });

    let (t_child, t_route_mw, t_handler, hits) = (Arc::clone(&trace), Arc::clone(&trace), Arc::clone(&trace), Arc::clone(&inner_hits));
    let v1 = api.group("/v1").middleware(async_middleware(move |_, res, next| {
      let t = Arc::clone(&t_child);
      async move {
        t.lock().unwrap().push("child:before".into());
        let out = next().await?;
        res.set_header("x-child-mw", "1");
        t.lock().unwrap().push("child:after".into());
        Ok(out)
      }
    }));
    let route_hooks = RouteHooks::new().wrap(move |_, res, next| {
      let t = Arc::clone(&t_route_mw);
      async move {
        t.lock().unwrap().push("route:before".into());
        let out = next().await?;
        res.set_header("x-route-mw", "1");
        t.lock().unwrap().push("route:after".into());
        Ok(out)
      }
    });
    v1.register_http_with_hooks(
      "GET",
      "/items",
      async_handler(move |req, res| {
        let (t, hits) = (Arc::clone(&t_handler), Arc::clone(&hits));
        async move {
          hits.fetch_add(1, Ordering::SeqCst);
          t.lock().unwrap().push("handler".into());
          if req.header("x-fail").as_deref() == Some("1") {
            return Err(HttpError::new(500, Some("boom")).into());
          }
          res.text("items-ok");
          Ok(())
        }
      }),
      RouteOptions::new(),
      route_hooks,
    )
    .unwrap();
    v1.fallback_async(|req, res| async move {
      res.status(404).text(format!("v1-fb:{}", req.path()));
      Ok(())
    })
    .unwrap();

    type WrapCase<'a> = (TestRequest, u16, &'a str, Option<&'a str>, Option<&'a str>, Option<&'a str>, Option<&'a str>, Option<&'a [&'a str]>, Option<usize>);
    let cases: Vec<WrapCase<'_>> = vec![
      (
        TestRequest::get("/api/v1/items"),
        200,
        "items-ok",
        Some("outer:/api/v1/items"),
        Some("1"),
        Some("1"),
        Some("ran"),
        Some(&["pre", "outer:before", "child:before", "route:before", "handler", "route:after", "child:after", "outer:after", "on_send"]),
        Some(1),
      ),
      (TestRequest::get("/api/v1/items").header("x-short-circuit", "1"), 401, "short-circuited", None, None, None, Some("ran"), Some(&["pre", "outer:before", "outer:short", "on_send"]), Some(1)),
      (
        TestRequest::get("/api/v1/items").header("x-fail", "1").header("x-recover", "1"),
        200,
        "recovered:boom",
        Some("outer:/api/v1/items"),
        None,
        None,
        Some("ran"),
        Some(&["pre", "outer:before", "child:before", "route:before", "handler", "outer:recovered", "outer:after", "on_send"]),
        None,
      ),
      (TestRequest::get("/api/v1/nope"), 404, "v1-fb:/api/v1/nope", Some("outer:/api/v1/nope"), Some("1"), None, Some("ran"), None, None),
      (TestRequest::get("/public"), 200, "public", None, None, None, None, None, None),
    ];
    for (req, status, body, outer, child, route_mw, on_send, exp_trace, exp_hits) in cases {
      trace.lock().unwrap().clear();
      let r = send(&server, req).await;
      assert_eq!(
        (r.status(), r.text().as_str(), r.header("x-outer-tag").as_deref(), r.header("x-child-mw").as_deref(), r.header("x-route-mw").as_deref(), r.header("x-on-send").as_deref()),
        (status, body, outer, child, route_mw, on_send)
      );
      if let Some(t) = exp_trace {
        assert_eq!(*trace.lock().unwrap(), t);
      }
      if let Some(h) = exp_hits {
        assert_eq!(inner_hits.load(Ordering::SeqCst), h);
      }
    }
    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn route_chain_indexed_dispatch_via_inject_covers_fast_paths_hooks_errors_and_fallback() {
    use std::sync::Mutex;

    let ctx = Context::new();
    let server = Server::new_in_memory(&ctx, ServerConfig::default()).unwrap();
    let trace = Arc::new(Mutex::new(Vec::<String>::new()));

    let mut mw_group = server.group(&ctx, "/mw-only");
    for idx in 0..4usize {
      let t = Arc::clone(&trace);
      mw_group = mw_group.wrap(move |req, res, next| {
        let t = Arc::clone(&t);
        async move {
          t.lock().unwrap().push(format!("m{idx}:in"));
          if idx == 1 && req.header("x-double-next").as_deref() == Some("1") {
            let _ = next().await?;
          }
          let out = next().await?;
          res.set_header(format!("x-m{idx}"), "1");
          t.lock().unwrap().push(format!("m{idx}:out"));
          Ok(out)
        }
      });
    }
    let t_leaf = Arc::clone(&trace);
    mw_group
      .get_async("/hit", move |_, res| {
        let t = Arc::clone(&t_leaf);
        async move {
          t.lock().unwrap().push("leaf".into());
          res.text("mw-only-ok");
          Ok(())
        }
      })
      .unwrap();

    let (status, hdrs, body) = inject_req(&server, "GET", "/mw-only/hit", &[], b"").await;
    assert_eq!((status, String::from_utf8_lossy(&body).as_ref()), (200, "mw-only-ok"));
    assert!((0..4).all(|i| hdrs.get(&format!("x-m{i}")).as_deref() == Some("1")));
    assert_eq!(*trace.lock().unwrap(), vec!["m0:in", "m1:in", "m2:in", "m3:in", "leaf", "m3:out", "m2:out", "m1:out", "m0:out"]);

    trace.lock().unwrap().clear();
    assert_eq!(inject_req(&server, "GET", "/mw-only/hit", &[("x-double-next", "1")], b"").await.0, 200);
    assert_eq!(trace.lock().unwrap().iter().filter(|s| s.as_str() == "leaf").count(), 2);

    let (t_p1, t_p2, t_m, t_s1, t_s2, t_h, t_fb) = (Arc::clone(&trace), Arc::clone(&trace), Arc::clone(&trace), Arc::clone(&trace), Arc::clone(&trace), Arc::clone(&trace), Arc::clone(&trace));
    let hooked = server
      .group(&ctx, "/hooked")
      .pre_handler(move |req, res| {
        let t = Arc::clone(&t_p1);
        Box::pin(async move {
          t.lock().unwrap().push("pre1".into());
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
        })
      })
      .pre_handler(move |_, _| {
        let t = Arc::clone(&t_p2);
        Box::pin(async move {
          t.lock().unwrap().push("pre2".into());
          Ok(None)
        })
      })
      .wrap(move |req, _, next| {
        let t = Arc::clone(&t_m);
        async move {
          t.lock().unwrap().push("mw".into());
          if req.header("x-mw-err").as_deref() == Some("1") {
            return Err(HttpError::new(502, Some("mw-err")).into());
          }
          next().await
        }
      })
      .on_send(move |_, res| {
        let t = Arc::clone(&t_s1);
        Box::pin(async move {
          res.set_header("x-s1", "1");
          t.lock().unwrap().push("send1".into());
          Ok(())
        })
      })
      .on_send(move |_, res| {
        let t = Arc::clone(&t_s2);
        Box::pin(async move {
          res.set_header("x-s2", "1");
          t.lock().unwrap().push("send2".into());
          Ok(())
        })
      });
    hooked
      .get_async("/ok", move |_, res| {
        let t = Arc::clone(&t_h);
        async move {
          t.lock().unwrap().push("handler".into());
          res.text("hooked-ok");
          Ok(())
        }
      })
      .unwrap();
    hooked
      .fallback_async(move |_, res| {
        let t = Arc::clone(&t_fb);
        async move {
          t.lock().unwrap().push("fallback".into());
          res.status(404).text("hooked-fb");
          Ok(())
        }
      })
      .unwrap();

    type HookCase<'a> = (&'a str, &'a [(&'a str, &'a str)], u16, Option<&'a str>, &'a [&'a str]);
    let cases: &[HookCase<'_>] = &[
      ("/hooked/ok", &[], 200, Some("hooked-ok"), &["pre1", "pre2", "mw", "handler", "send1", "send2"]),
      ("/hooked/ok", &[("x-pre-data", "1")], 403, Some("pre-data"), &["pre1", "send1", "send2"]),
      ("/hooked/ok", &[("x-pre-final", "1")], 401, Some("pre-final"), &["pre1", "send1", "send2"]),
      ("/hooked/ok", &[("x-pre-err", "1")], 400, None, &["pre1"]),
      ("/hooked/ok", &[("x-mw-err", "1")], 502, None, &["pre1", "pre2", "mw"]),
      ("/hooked/missing", &[], 404, Some("hooked-fb"), &["pre1", "pre2", "mw", "fallback", "send1", "send2"]),
    ];
    for &(path, hdrs, expected_status, expected_body, expected_trace) in cases {
      trace.lock().unwrap().clear();
      let (status, resp_hdrs, body) = inject_req(&server, "GET", path, hdrs, b"").await;
      assert_eq!(status, expected_status, "path={path} hdrs={hdrs:?}");
      if let Some(exp) = expected_body {
        assert_eq!(String::from_utf8_lossy(&body), exp);
      }
      if expected_trace.contains(&"send1") {
        assert_eq!((resp_hdrs.get("x-s1").as_deref(), resp_hdrs.get("x-s2").as_deref()), (Some("1"), Some("1")));
      }
      assert_eq!(*trace.lock().unwrap(), expected_trace);
    }
    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn error_reset_retains_only_allowlisted_cors_and_vary_headers() {
    use cordis_server::ServerError;

    let ctx = Context::new();
    let server = start_server(&ctx, ServerConfig::default()).await;

    let set_all_headers = |res: &cordis_server::Response| {
      res
        .set_header("access-control-allow-origin", "https://app.example")
        .set_header("access-control-allow-credentials", "true")
        .set_header("access-control-expose-headers", "x-exposed")
        .set_header("access-control-allow-methods", "GET, POST")
        .set_header("access-control-allow-headers", "authorization")
        .set_header("access-control-max-age", "600")
        .set_header("vary", "Origin")
        .set_header("cache-control", "public, max-age=3600")
        .set_header("set-cookie", "session=leaked; Path=/; HttpOnly")
        .set_header("location", "https://evil.example/redirect")
        .set_header("content-disposition", "attachment; filename=\"secret.txt\"")
        .set_header("expires", "Wed, 21 Oct 2026 07:28:00 GMT")
        .set_header("pragma", "cache")
        .set_header("x-handler-secret", "should-not-leak");
    };

    server
      .get_async(&ctx, "/err-4xx", move |_, res| async move {
        set_all_headers(&res);
        Err(HttpError::new(429, Some("slow down")).with_header("retry-after", "30").with_header("www-authenticate", "Bearer").into())
      })
      .unwrap();
    server
      .get_async(&ctx, "/err-500", move |_, res| async move {
        set_all_headers(&res);
        Err(ServerError::internal("boom"))
      })
      .unwrap();
    server
      .get_async(&ctx, "/err-panic", move |_, res| async move {
        set_all_headers(&res);
        panic!("handler panic after setting headers");
      })
      .unwrap();

    for (path, expected_status) in [("/err-4xx", 429), ("/err-500", 500), ("/err-panic", 500)] {
      let r = send(&server, TestRequest::get(path)).await;
      assert_eq!(r.status, expected_status, "path={path}");
      assert_eq!(r.header("access-control-allow-origin").as_deref(), Some("https://app.example"), "path={path}");
      assert_eq!(r.header("access-control-allow-credentials").as_deref(), Some("true"), "path={path}");
      assert_eq!(r.header("access-control-expose-headers").as_deref(), Some("x-exposed"), "path={path}");
      assert_eq!(r.header("access-control-allow-methods").as_deref(), Some("GET, POST"), "path={path}");
      assert_eq!(r.header("access-control-allow-headers").as_deref(), Some("authorization"), "path={path}");
      assert_eq!(r.header("access-control-max-age").as_deref(), Some("600"), "path={path}");
      assert_eq!(r.header("vary").as_deref(), Some("Origin"), "path={path}");
      for stripped in ["cache-control", "set-cookie", "location", "content-disposition", "expires", "pragma", "x-handler-secret"] {
        assert_eq!(r.header(stripped), None, "path={path} leaked {stripped}");
      }
      assert!(r.headers().has("x-request-id"), "path={path} missing x-request-id");
      assert_eq!(r.header("x-content-type-options").as_deref(), Some("nosniff"), "path={path}");
      if expected_status == 429 {
        assert_eq!(r.header("retry-after").as_deref(), Some("30"));
        assert_eq!(r.header("www-authenticate").as_deref(), Some("Bearer"));
      }
    }

    ctx.fiber().dispose().await.unwrap();
  }

  #[cfg(feature = "cors")]
  #[tokio::test]
  async fn error_reset_preserves_cors_middleware_headers_while_stripping_handler_headers() {
    use cordis_server::ServerError;
    use cordis_server::cors::{self, CorsConfig, OriginPolicy};

    let ctx = Context::new();
    let server = start_server(&ctx, ServerConfig::default()).await;
    cors::register(&ctx, CorsConfig { origin: OriginPolicy::Exact("https://app.example".into()), credentials: true, exposed_headers: vec!["x-exposed".into()], ..CorsConfig::default() }).unwrap();

    server
      .get_async(&ctx, "/cors-fail", |_, res| async move {
        res.set_header("cache-control", "public, max-age=600").set_header("set-cookie", "sid=abc").set_header("location", "/next").set_header("content-disposition", "inline");
        Err(ServerError::internal("downstream failure"))
      })
      .unwrap();

    let r = send(&server, TestRequest::get("/cors-fail").header("origin", "https://app.example")).await;
    assert_eq!(r.status, 500);
    assert_eq!(r.header("access-control-allow-origin").as_deref(), Some("https://app.example"));
    assert_eq!(r.header("access-control-allow-credentials").as_deref(), Some("true"));
    assert_eq!(r.header("access-control-expose-headers").as_deref(), Some("x-exposed"));
    assert!(r.headers().get_all("vary").iter().any(|v| v.eq_ignore_ascii_case("origin")));
    for stripped in ["cache-control", "set-cookie", "location", "content-disposition"] {
      assert_eq!(r.header(stripped), None, "leaked {stripped}");
    }
    assert!(r.headers().has("x-request-id"));
    assert_eq!(r.header("x-content-type-options").as_deref(), Some("nosniff"));

    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn accept_header_rejects_invalid_parameter_values_and_controls() {
    use cordis_server::accept::negotiate_media_type;

    let invalid_ranges = [
      "text/html; charset=utf 8", r#"text/html; charset=utf"8"#, "text/html; profile=a/b", "text/html; version=(1)", "text/html; k=a=b", "text/html; charset=utf\x008", "text/html; charset=utf\x7f8",
      "text/html; charset=utf\r\n8", "text/html; note=\"bad\x00val\"", "text/html; note=\"bad\x0bval\"", "text/html; note=\"bad\x7fval\"", "text/html; note=\"bad\r\nval\"",
      "text/html; note=\"unterminated", "text/html; note=\"trailing\"junk", r#"text/html; note="dangling\"#,
    ];
    for bad in invalid_ranges {
      assert_eq!(negotiate_media_type(Some(bad), &["text/html", "text/html; charset=utf-8"]), None, "bad Accept must not match: {bad:?}");
      let with_fallback = format!("{bad}, text/plain; q=0.5");
      if bad.bytes().filter(|&b| b == b'"').count().is_multiple_of(2) {
        assert_eq!(negotiate_media_type(Some(&with_fallback), &["text/html", "text/plain"]), Some("text/plain"), "fallback must win over malformed range: {with_fallback:?}");
      }
    }

    let ctx = Context::new();
    let server = start_server(&ctx, ServerConfig::default()).await;
    server
      .get_async(&ctx, "/accept-check", |req, res| async move {
        match req.accepts(&["text/html; charset=utf-8", "text/plain"]) {
          Some(mt) => {
            res.text(mt);
          }
          None => {
            res.status(406).text("Not Acceptable");
          }
        }
        Ok(())
      })
      .unwrap();

    for bad in ["text/html; charset=utf 8", r#"text/html; charset=utf"8"#, "text/html; profile=a/b", "text/html; note=\"trailing\"junk"] {
      let r = send(&server, TestRequest::get("/accept-check").header("accept", bad)).await;
      assert_eq!(r.status, 406, "malformed Accept {bad:?} must return 406");
    }
    let valid = send(&server, TestRequest::get("/accept-check").header("accept", r#"text/html; charset="utf-8""#)).await;
    assert_eq!((valid.status, valid.text().as_str()), (200, "text/html; charset=utf-8"));

    ctx.fiber().dispose().await.unwrap();
  }

  #[cfg(feature = "ssr")]
  #[tokio::test]
  async fn ssr_csp_nonce_rejects_malformed_and_injection_values() {
    use cordis_ssr::{RenderOptions, h};

    let ctx = Context::new();
    let server = start_server(&ctx, ServerConfig::default()).await;

    let bad_nonces: &[(&str, &str)] = &[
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

    for &(name, bad_nonce) in bad_nonces {
      let buffered_path = format!("/csp-buf/{name}");
      let stream_path = format!("/csp-stream/{name}");
      server
        .get_async(&ctx, buffered_path, move |_, res| {
          let mut opts = RenderOptions::new();
          opts.nonce = Some(bad_nonce.to_owned());
          async move {
            res.set_html_with_options("<p>hi</p>", &opts);
            Ok(())
          }
        })
        .unwrap();
      server
        .get_async(&ctx, stream_path, move |_, res| {
          let mut opts = RenderOptions::new();
          opts.nonce = Some(bad_nonce.to_owned());
          async move {
            res.set_html_stream_with_options(h("p").text("hi"), opts);
            Ok(())
          }
        })
        .unwrap();
    }

    server
      .get_async(&ctx, "/csp-valid", |_, res| {
        let mut opts = RenderOptions::new();
        opts.nonce = Some("validNonce_123-abc".to_owned());
        async move {
          res.set_html_with_options("<p>ok</p>", &opts);
          Ok(())
        }
      })
      .unwrap();

    for &(name, _) in bad_nonces {
      for path in [format!("/csp-buf/{name}"), format!("/csp-stream/{name}")] {
        let resp = send(&server, TestRequest::get(&path)).await;
        assert_eq!(resp.status, 200, "path={path}");
        assert_eq!(resp.header("content-security-policy"), None, "malicious nonce {name} must not emit CSP on {path}");
        assert_eq!(resp.header("x-injected"), None, "malicious nonce {name} leaked injected header on {path}");
      }
    }

    let valid = send(&server, TestRequest::get("/csp-valid")).await;
    assert_eq!((valid.status, valid.header("content-security-policy").as_deref()), (200, Some("script-src 'nonce-validNonce_123-abc'")));

    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn incremental_route_table_bulk_1000_register_dispose_order_and_405() {
    let ctx = Context::new();
    let server = Server::new_in_memory(&ctx, ServerConfig { compression: CompressionConfig::disabled(), ..ServerConfig::default() }).unwrap();

    let mut exact_handles = Vec::with_capacity(600);
    for i in 0..600usize {
      let path = format!("/exact/{i}");
      let body = format!("exact-{i}");
      let h = server
        .get_async(&ctx, path, move |_, res| {
          let body = body.clone();
          async move {
            res.text(body);
            Ok(())
          }
        })
        .unwrap();
      exact_handles.push(h);
    }

    let mut dyn_handles = Vec::with_capacity(400);
    for i in 0..400usize {
      let path = format!("/dyn/{i}/:item/sub");
      let h = server
        .post_async(&ctx, path, move |req, res| async move {
          res.text(format!("dyn-{i}:{}", req.param("item").unwrap_or_default()));
          Ok(())
        })
        .unwrap();
      dyn_handles.push(h);
    }

    // Registration order preserved for overlapping exact + dynamic routes
    let h_first = server
      .get_async(&ctx, "/order/fixed", |_, res| async move {
        res.text("first");
        Ok(())
      })
      .unwrap();
    let h_second = server
      .get_async(&ctx, "/order/:slug", |req, res| async move {
        res.text(format!("second:{}", req.param("slug").unwrap_or_default()));
        Ok(())
      })
      .unwrap();

    assert_eq!(server.routes().len(), 1002);

    // Spot-check exact & dynamic matches and 405 Allow headers
    let (st, _, body) = inject_get(&server, "/exact/599").await;
    assert_eq!((st, String::from_utf8(body).unwrap()), (200, "exact-599".to_owned()));

    let (st405, hdrs405, _) = inject_req(&server, "DELETE", "/exact/42", &[], b"").await;
    assert_eq!(st405, 405);
    assert_eq!(hdrs405.get("allow").as_deref(), Some("GET, HEAD"));

    let (st_dyn, _, body_dyn) = inject_req(&server, "POST", "/dyn/399/abc/sub", &[], b"").await;
    assert_eq!((st_dyn, String::from_utf8(body_dyn).unwrap()), (200, "dyn-399:abc".to_owned()));

    let (st_dyn_405, hdrs_dyn_405, _) = inject_get(&server, "/dyn/399/abc/sub").await;
    assert_eq!(st_dyn_405, 405);
    assert_eq!(hdrs_dyn_405.get("allow").as_deref(), Some("POST"));

    let (st_ord, _, body_ord) = inject_get(&server, "/order/fixed").await;
    assert_eq!((st_ord, String::from_utf8(body_ord).unwrap()), (200, "first".to_owned()));

    // Disposing first route falls through to second dynamic route
    h_first.dispose();
    let (st_ord2, _, body_ord2) = inject_get(&server, "/order/fixed").await;
    assert_eq!((st_ord2, String::from_utf8(body_ord2).unwrap()), (200, "second:fixed".to_owned()));
    h_second.dispose();

    // Dispose all 1,000 bulk routes and verify pruning + 404
    for h in exact_handles.into_iter().chain(dyn_handles) {
      h.dispose();
    }
    assert!(server.routes().is_empty());
    assert_eq!(inject_get(&server, "/exact/42").await.0, 404);
    assert_eq!(inject_req(&server, "DELETE", "/exact/42", &[], b"").await.0, 404);
    assert_eq!(inject_req(&server, "POST", "/dyn/399/abc/sub", &[], b"").await.0, 404);
    assert_eq!(inject_get(&server, "/dyn/399/abc/sub").await.0, 404);

    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn deferred_ntex_body_skips_payload_pump_on_rejected_requests() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use tokio::time::{Duration, timeout};

    let ctx = Context::new();
    let server = start_server(&ctx, ServerConfig { compression: CompressionConfig::disabled(), ..ServerConfig::default() }).await;

    server
      .get_async(&ctx, "/only-get", |_, res| async move {
        res.text("ok");
        Ok(())
      })
      .unwrap();
    server
      .post_async(&ctx, "/echo", |req, res| async move {
        let body = req.body_bytes().await?;
        res.bytes(body);
        Ok(())
      })
      .unwrap();

    // Send a POST with an unclosed chunked body to a 404 and a 405 route.
    // Because body extraction is deferred until consumed, the server must reply immediately
    // without blocking on the unfinished request body.
    for (path, expected_status) in [("/missing-route", "HTTP/1.1 404"), ("/only-get", "HTTP/1.1 405")] {
      let mut stream = TcpStream::connect(("127.0.0.1", server.port())).await.unwrap();
      let req = format!("POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n", server.port());
      stream.write_all(req.as_bytes()).await.unwrap();
      let mut buf = [0u8; 1024];
      let n = timeout(Duration::from_secs(2), stream.read(&mut buf)).await.expect("rejected response must not wait for unread body").unwrap();
      let resp = String::from_utf8_lossy(&buf[..n]);
      assert!(resp.starts_with(expected_status), "path={path} got: {resp}");
    }

    // Verify normal POST body reading still works seamlessly via lazy extraction + zero-copy body_bytes.
    let echo = send(&server, TestRequest::post("/echo").body(b"lazy-body-ok".to_vec())).await;
    assert_eq!((echo.status, echo.body()), (200, &b"lazy-body-ok"[..]));

    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn unboxed_async_pre_handler_and_on_send_hooks() {
    use cordis_server::{RouteHooks, RouteOptions, async_handler};
    use std::sync::Mutex;

    let ctx = Context::new();
    let server = Server::new_in_memory(&ctx, ServerConfig::default()).unwrap();
    let trace: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let (t_gpre, t_gon, t_rpre, t_ron, t_h) = (Arc::clone(&trace), Arc::clone(&trace), Arc::clone(&trace), Arc::clone(&trace), Arc::clone(&trace));

    let group = server
      .group(&ctx, "/unboxed")
      .pre_handler(move |req, _| {
        let t = Arc::clone(&t_gpre);
        async move {
          t.lock().unwrap().push("group_pre".into());
          if req.header("x-block").as_deref() == Some("1") {
            return Ok(Some(HttpResponseData::text(403, "blocked")));
          }
          Ok(None)
        }
      })
      .on_send(move |_, res| {
        let t = Arc::clone(&t_gon);
        async move {
          res.set_header("x-group-on-send", "yes");
          t.lock().unwrap().push("group_on_send".into());
          Ok(())
        }
      });

    let route_hooks = RouteHooks::new()
      .pre_handler(move |_, _| {
        let t = Arc::clone(&t_rpre);
        async move {
          t.lock().unwrap().push("route_pre".into());
          Ok(None)
        }
      })
      .on_send(move |_, res| {
        let t = Arc::clone(&t_ron);
        async move {
          res.set_header("x-route-on-send", "yes");
          t.lock().unwrap().push("route_on_send".into());
          Ok(())
        }
      });

    group
      .register_http_with_hooks(
        "GET",
        "/ping",
        async_handler(move |_, res| {
          let t = Arc::clone(&t_h);
          async move {
            t.lock().unwrap().push("handler".into());
            res.text("pong");
            Ok(())
          }
        }),
        RouteOptions::new(),
        route_hooks,
      )
      .unwrap();

    let (st, hdrs, body) = inject_req(&server, "GET", "/unboxed/ping", &[], b"").await;
    assert_eq!((st, body.as_slice()), (200, b"pong".as_slice()));
    assert_eq!(hdrs.get("x-group-on-send").as_deref(), Some("yes"));
    assert_eq!(hdrs.get("x-route-on-send").as_deref(), Some("yes"));
    assert_eq!(*trace.lock().unwrap(), vec!["group_pre", "route_pre", "handler", "group_on_send", "route_on_send"]);

    trace.lock().unwrap().clear();
    let (st2, hdrs2, body2) = inject_req(&server, "GET", "/unboxed/ping", &[("x-block", "1")], b"").await;
    assert_eq!((st2, body2.as_slice()), (403, b"blocked".as_slice()));
    assert_eq!(hdrs2.get("x-group-on-send").as_deref(), Some("yes"));
    assert_eq!(*trace.lock().unwrap(), vec!["group_pre", "group_on_send", "route_on_send"]);

    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn async_route_hooks_plain_closures_ordering_short_circuit_and_errors() {
    use cordis_server::ServerError;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let ctx = Context::new();
    let server = start_server(&ctx, ServerConfig { compression: CompressionConfig::disabled(), ..ServerConfig::default() }).await;

    let trace = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let handler_hits = Arc::new(AtomicUsize::new(0));

    let t_group_pre = Arc::clone(&trace);
    let t_group_send = Arc::clone(&trace);
    let group = server
      .group(&ctx, "/hooks")
      .pre_handler(move |req, res| {
        let t = Arc::clone(&t_group_pre);
        async move {
          t.lock().unwrap().push("group:pre".into());
          res.set_header("x-group-pre", "1");
          if req.header("x-fail-pre").as_deref() == Some("1") {
            return Err(HttpError::new(403, Some("pre-denied")).into());
          }
          if req.header("x-short-pre").as_deref() == Some("1") {
            let mut r = HttpResponseData::new(401, bytes::Bytes::from_static(b"short-pre"));
            r.headers.set("content-type", "text/plain");
            return Ok(Some(r));
          }
          Ok(None)
        }
      })
      .on_send(move |req, res| {
        let t = Arc::clone(&t_group_send);
        async move {
          t.lock().unwrap().push("group:on_send".into());
          res.set_header("x-group-send", "1");
          if req.header("x-fail-send").as_deref() == Some("1") {
            return Err(ServerError::internal("send-boom"));
          }
          Ok(())
        }
      });

    let t_route_pre = Arc::clone(&trace);
    let t_route_send = Arc::clone(&trace);
    let t_handler = Arc::clone(&trace);
    let hits = Arc::clone(&handler_hits);
    let route_hooks = RouteHooks::new()
      .pre_handler(move |_, res| {
        let t = Arc::clone(&t_route_pre);
        async move {
          t.lock().unwrap().push("route:pre".into());
          res.set_header("x-route-pre", "1");
          Ok(None)
        }
      })
      .on_send(move |_, res| {
        let t = Arc::clone(&t_route_send);
        async move {
          t.lock().unwrap().push("route:on_send".into());
          res.set_header("x-route-send", "1");
          Ok(())
        }
      });

    group
      .register_http_with_hooks(
        "GET",
        "/item",
        async_handler(move |_, res| {
          let t = Arc::clone(&t_handler);
          let hits = Arc::clone(&hits);
          async move {
            hits.fetch_add(1, Ordering::SeqCst);
            t.lock().unwrap().push("handler".into());
            res.text("ok");
            Ok(())
          }
        }),
        RouteOptions::new(),
        route_hooks,
      )
      .unwrap();

    // 1. Normal execution: ordering + header mutation
    let ok = send(&server, TestRequest::get("/hooks/item")).await;
    assert_eq!((ok.status, ok.text().as_str()), (200, "ok"));
    assert_eq!(
      (ok.header("x-group-pre").as_deref(), ok.header("x-route-pre").as_deref(), ok.header("x-group-send").as_deref(), ok.header("x-route-send").as_deref()),
      (Some("1"), Some("1"), Some("1"), Some("1"))
    );
    assert_eq!(*trace.lock().unwrap(), vec!["group:pre", "route:pre", "handler", "group:on_send", "route:on_send"]);
    assert_eq!(handler_hits.load(Ordering::SeqCst), 1);

    // 2. Short-circuit in pre_handler: skips route:pre and handler, still runs on_send
    trace.lock().unwrap().clear();
    let short = send(&server, TestRequest::get("/hooks/item").header("x-short-pre", "1")).await;
    assert_eq!((short.status, short.text().as_str()), (401, "short-pre"));
    assert_eq!((short.header("x-group-send").as_deref(), short.header("x-route-send").as_deref()), (Some("1"), Some("1")));
    assert_eq!(*trace.lock().unwrap(), vec!["group:pre", "group:on_send", "route:on_send"]);
    assert_eq!(handler_hits.load(Ordering::SeqCst), 1);

    // 3. Error propagation from pre_handler
    trace.lock().unwrap().clear();
    let pre_err = send(&server, TestRequest::get("/hooks/item").header("x-fail-pre", "1")).await;
    assert_eq!(pre_err.status, 403);
    assert_eq!(*trace.lock().unwrap(), vec!["group:pre"]);
    assert_eq!(handler_hits.load(Ordering::SeqCst), 1);

    // 4. Error propagation from on_send
    trace.lock().unwrap().clear();
    let send_err = send(&server, TestRequest::get("/hooks/item").header("x-fail-send", "1")).await;
    assert_eq!(send_err.status, 500);
    assert_eq!(*trace.lock().unwrap(), vec!["group:pre", "route:pre", "handler", "group:on_send"]);
    assert_eq!(handler_hits.load(Ordering::SeqCst), 2);

    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn server_error_named_constructors_with_code_with_header_and_internal_redaction() {
    use cordis_server::ServerError;

    let cases: &[(ServerError, u16, &str)] = &[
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
    ];
    for (err, status, msg) in cases {
      let ServerError::Http(h) = err else { panic!("expected ServerError::Http for status {status}") };
      assert_eq!((h.status, h.message.as_str()), (*status, *msg));
    }

    let ctx = Context::new();
    let server = start_server(&ctx, ServerConfig::default()).await;
    server.get_async(&ctx, "/teapot", |_, _| async { Err(ServerError::http(418, "short and stout").with_code("TEAPOT").with_header("x-tea", "oolong")) }).unwrap();
    server.get_async(&ctx, "/internal-secret", |_, _| async { Err(ServerError::internal("db-password-leak").with_code("DB_FAIL").with_header("x-leak", "nope")) }).unwrap();

    let teapot = send(&server, TestRequest::get("/teapot")).await;
    assert_eq!(teapot.status, 418);
    assert_eq!(teapot.header("x-tea").as_deref(), Some("oolong"));
    let body = teapot.text();
    assert!(body.contains("short and stout") && body.contains("TEAPOT"), "body: {body}");

    let internal = send(&server, TestRequest::get("/internal-secret")).await;
    assert_eq!(internal.status, 500);
    assert!(internal.header("x-leak").is_none(), "internal error headers must not leak when expose_internal_errors is false");
    let ibody = internal.text();
    assert!(!ibody.contains("db-password-leak") && !ibody.contains("DB_FAIL"), "internal error must be redacted: {ibody}");

    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn response_html_zero_copy_request_getters_and_params_as_serde_urlencoded() {
    use std::borrow::Cow;

    #[derive(Debug, PartialEq, Eq, serde::Deserialize)]
    struct ItemParams {
      id: u64,
      flag: bool,
      tag: String,
    }

    let ctx = Context::new();
    let server = start_server(&ctx, ServerConfig::default()).await;
    server
      .get_async(&ctx, "/html-default", |_, res| async move {
        res.html("<h1>Hello</h1>");
        Ok(())
      })
      .unwrap();
    server
      .get_async(&ctx, "/html-custom", |_, res| async move {
        res.set_header("content-type", "text/html; charset=iso-8859-1").html("<p>Custom</p>");
        Ok(())
      })
      .unwrap();
    server
      .get_async(&ctx, "/items/:id/:flag/:tag", |req, res| async move {
        let p_id: Option<&str> = req.param("id");
        assert!(p_id.is_some());
        let single = req.header("x-single");
        assert!(matches!(single, Some(Cow::Borrowed("one"))), "single-value header must borrow without allocation, got: {single:?}");
        let multi = req.header("x-multi");
        assert!(matches!(multi, Some(Cow::Owned(ref s)) if s == "a, b"), "multi-value header must join with ', ', got: {multi:?}");
        assert_eq!(req.header_first("x-multi"), Some("a"));
        assert_eq!(req.header("x-absent"), None);
        assert_eq!(req.header_first("x-absent"), None);

        let parsed: ItemParams = req.params_as()?;
        assert_eq!(p_id, Some("42"));
        res.text(format!("{}:{}:{}", parsed.id, parsed.flag, parsed.tag));
        Ok(())
      })
      .unwrap();

    let r1 = send(&server, TestRequest::get("/html-default")).await;
    assert_eq!((r1.status, r1.header("content-type").as_deref(), r1.text().as_str()), (200, Some("text/html; charset=utf-8"), "<h1>Hello</h1>"));

    let r2 = send(&server, TestRequest::get("/html-custom")).await;
    assert_eq!((r2.status, r2.header("content-type").as_deref(), r2.text().as_str()), (200, Some("text/html; charset=iso-8859-1"), "<p>Custom</p>"));

    let r3 = send(&server, TestRequest::get("/items/42/true/a+b%26c%3Dd").header("x-single", "one").header("x-multi", "a").header("x-multi", "b")).await;
    assert_eq!((r3.status, r3.text().as_str()), (200, "42:true:a+b&c=d"));

    let bad = send(&server, TestRequest::get("/items/not-a-num/true/ok").header("x-single", "one").header("x-multi", "a").header("x-multi", "b")).await;
    assert_eq!(bad.status, 400);
    assert!(bad.text().contains("INVALID_PARAM"));

    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn head_response_strips_malformed_or_duplicate_content_length_on_live_wire() {
    use crate::common::send_raw;

    let ctx = Context::new();
    let server = start_server(&ctx, ServerConfig::default()).await;
    server
      .head_async(&ctx, "/dup-cl", |_, res| async move {
        res.append_header("content-length", "10").append_header("content-length", "20").stream(Box::pin(futures_util::stream::empty()));
        Ok(())
      })
      .unwrap();
    server
      .head_async(&ctx, "/bad-cl", |_, res| async move {
        res.set_header("content-length", "not-a-number").stream(Box::pin(futures_util::stream::empty()));
        Ok(())
      })
      .unwrap();

    for path in ["/dup-cl", "/bad-cl"] {
      let raw = send_raw(&server, format!("HEAD {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").as_bytes()).await;
      let head_end = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap_or(raw.len());
      let head_str = std::str::from_utf8(&raw[..head_end]).unwrap();
      assert!(head_str.starts_with("HTTP/1.1 200"), "unexpected status line for {path}: {head_str}");
      let cl_lines: Vec<&str> = head_str.lines().filter(|l| l.to_ascii_lowercase().starts_with("content-length:")).collect();
      assert!(cl_lines.is_empty(), "HEAD response with invalid/duplicate Content-Length must strip Content-Length on {path}, got: {cl_lines:?}");
    }

    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn server_typed_app_state_inject_live_http_and_ext_isolation() {
    use cordis_server::{BodyLimit, FinalizedBody, Headers, Request};
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Debug, PartialEq, Eq)]
    struct AppTag(String);
    #[derive(Debug)]
    struct HitCounter(AtomicUsize);

    let body_text = |body: FinalizedBody| match body {
      FinalizedBody::Bytes(b) => String::from_utf8(b.to_vec()).unwrap(),
      _ => String::new(),
    };

    let ctx = Context::new();
    let server = start_server(&ctx, ServerConfig::default()).await;

    assert!(!server.has_state::<AppTag>());
    assert!(server.state::<AppTag>().is_none());
    assert!(server.remove_state::<AppTag>().is_none());

    server.with_state(AppTag("v1".into())).with_state(HitCounter(AtomicUsize::new(0)));
    assert!(server.has_state::<AppTag>() && server.has_state::<HitCounter>());
    assert_eq!(server.state::<AppTag>().unwrap().0, "v1");

    let prev = server.set_state(AppTag("v2".into())).expect("set_state must return previous value");
    assert_eq!(prev.0, "v1");
    assert_eq!(server.state::<AppTag>().unwrap().0, "v2");

    server
      .get_async(&ctx, "/state", |req, res| async move {
        let had_ext_before = req.has_ext::<AppTag>();
        req.insert_ext(AppTag("per-req".into()));
        let state_tag = req.state::<AppTag>().map(|t| t.0.clone()).unwrap_or_default();
        let ext_tag = req.ext::<AppTag>().map(|t| t.0.clone()).unwrap_or_default();
        let hits = req.state::<HitCounter>().map(|c| c.0.fetch_add(1, Ordering::SeqCst) + 1).unwrap_or(0);
        res.text(format!("state={state_tag};ext={ext_tag};had_ext={had_ext_before};has_state={};hits={hits}", req.has_state::<AppTag>()));
        Ok(())
      })
      .unwrap();

    // 1. Server::inject path
    let inj = server.inject(Request::new("GET", "/state", Headers::new(), None, BodyLimit::default())).await;
    assert_eq!(inj.status, 200);
    assert_eq!(body_text(inj.body), "state=v2;ext=per-req;had_ext=false;has_state=true;hits=1");

    // 2. Live ntex HTTP path — Request::ext must reset while Request::state persists
    let live = send(&server, TestRequest::get("/state")).await;
    assert_eq!(live.status, 200);
    assert_eq!(live.text(), "state=v2;ext=per-req;had_ext=false;has_state=true;hits=2");

    // 3. remove_state clears state for subsequent requests
    let removed = server.remove_state::<AppTag>().expect("remove_state must return removed value");
    assert_eq!(removed.0, "v2");
    assert!(!server.has_state::<AppTag>());
    let after_rm = server.inject(Request::new("GET", "/state", Headers::new(), None, BodyLimit::default())).await;
    assert_eq!(body_text(after_rm.body), "state=;ext=per-req;had_ext=false;has_state=false;hits=3");

    // Removing last state restores empty fast-path
    assert!(server.remove_state::<HitCounter>().is_some());
    assert!(!server.has_state::<HitCounter>());
    let empty_req = server.inject(Request::new("GET", "/state", Headers::new(), None, BodyLimit::default())).await;
    assert_eq!(body_text(empty_req.body), "state=;ext=per-req;had_ext=false;has_state=false;hits=0");

    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn server_global_hooks_order_short_circuit_fallbacks_and_disposal() {
    use bytes::Bytes;
    use cordis_server::{BodyLimit, Headers, HttpResponseData, Request, RouteOptions, async_handler, async_middleware};
    use std::sync::Mutex;

    let ctx = Context::new();
    let server = Server::new_in_memory(&ctx, ServerConfig::default()).unwrap();
    let trace = Arc::new(Mutex::new(Vec::<String>::new()));

    let child = Context::new();
    let t = Arc::clone(&trace);
    let pre_handle = server
      .pre_handler(&child, move |req, res| {
        let t = Arc::clone(&t);
        async move {
          t.lock().unwrap().push(format!("pre1:{}", req.path()));
          if req.path() == "/short-pre" {
            res.status(401).text("blocked-by-pre");
          }
          Ok(None)
        }
      })
      .unwrap();

    let t = Arc::clone(&trace);
    let _mw_handle = server
      .middleware(
        &child,
        async_middleware(move |req, res, next| {
          let t = Arc::clone(&t);
          async move {
            t.lock().unwrap().push("mw1:before".into());
            if req.path() == "/short-mw" {
              return Ok(Some(HttpResponseData::new(403, Bytes::from_static(b"blocked-by-mw"))));
            }
            let out = next().await;
            t.lock().unwrap().push("mw1:after".into());
            let _ = res;
            out
          }
        }),
      )
      .unwrap();

    let t = Arc::clone(&trace);
    let _wrap_handle = server
      .wrap(&child, move |_req, _res, next| {
        let t = Arc::clone(&t);
        async move {
          t.lock().unwrap().push("wrap2:before".into());
          let out = next().await;
          t.lock().unwrap().push("wrap2:after".into());
          out
        }
      })
      .unwrap();

    let t = Arc::clone(&trace);
    let _send_handle = server
      .on_send(&child, move |_req, res| {
        let t = Arc::clone(&t);
        async move {
          t.lock().unwrap().push("on_send".into());
          res.set_header("x-global-send", "1");
          Ok(())
        }
      })
      .unwrap();

    let t = Arc::clone(&trace);
    server
      .get_async(&ctx, "/ok", move |_req, res| {
        let t = Arc::clone(&t);
        async move {
          t.lock().unwrap().push("handler".into());
          res.text("ok");
          Ok(())
        }
      })
      .unwrap();

    let t = Arc::clone(&trace);
    server
      .prefix_fallback(
        &ctx,
        "/fb",
        async_handler(move |_req, res| {
          let t = Arc::clone(&t);
          async move {
            t.lock().unwrap().push("fallback".into());
            res.status(200).text("from-fb");
            Ok(())
          }
        }),
        RouteOptions::new(),
      )
      .unwrap();

    // 1. Matched route executes pre_handler -> middleware -> wrap -> handler -> wrap(after) -> mw(after) -> on_send
    let r = server.inject(Request::new("GET", "/ok", Headers::new(), None, BodyLimit::default())).await;
    assert_eq!((r.status, r.headers.get("x-global-send").as_deref()), (200, Some("1")));
    assert_eq!(*trace.lock().unwrap(), vec!["pre1:/ok", "mw1:before", "wrap2:before", "handler", "wrap2:after", "mw1:after", "on_send"]);

    // 2. Fallback dispatch is wrapped by global hooks too
    trace.lock().unwrap().clear();
    let fb = server.inject(Request::new("GET", "/fb/any", Headers::new(), None, BodyLimit::default())).await;
    assert_eq!((fb.status, fb.headers.get("x-global-send").as_deref()), (200, Some("1")));
    assert_eq!(*trace.lock().unwrap(), vec!["pre1:/fb/any", "mw1:before", "wrap2:before", "fallback", "wrap2:after", "mw1:after", "on_send"]);

    // 3. 404 and 405 also pass through pre_handler, middleware, wrap, and on_send
    trace.lock().unwrap().clear();
    let nf = server.inject(Request::new("GET", "/missing", Headers::new(), None, BodyLimit::default())).await;
    assert_eq!((nf.status, nf.headers.get("x-global-send").as_deref()), (404, Some("1")));
    assert_eq!(*trace.lock().unwrap(), vec!["pre1:/missing", "mw1:before", "wrap2:before", "wrap2:after", "mw1:after", "on_send"]);

    trace.lock().unwrap().clear();
    let mna = server.inject(Request::new("POST", "/ok", Headers::new(), None, BodyLimit::default())).await;
    assert_eq!((mna.status, mna.headers.get("x-global-send").as_deref()), (405, Some("1")));
    assert_eq!(*trace.lock().unwrap(), vec!["pre1:/ok", "mw1:before", "wrap2:before", "wrap2:after", "mw1:after", "on_send"]);

    // 4. Short-circuit in pre_handler skips middlewares & route, still runs on_send
    trace.lock().unwrap().clear();
    let sp = server.inject(Request::new("GET", "/short-pre", Headers::new(), None, BodyLimit::default())).await;
    assert_eq!((sp.status, sp.headers.get("x-global-send").as_deref()), (401, Some("1")));
    assert_eq!(*trace.lock().unwrap(), vec!["pre1:/short-pre", "on_send"]);

    // 5. Short-circuit in middleware skips inner wrap & route, still runs on_send
    trace.lock().unwrap().clear();
    let sm = server.inject(Request::new("GET", "/short-mw", Headers::new(), None, BodyLimit::default())).await;
    assert_eq!((sm.status, sm.headers.get("x-global-send").as_deref()), (403, Some("1")));
    assert_eq!(*trace.lock().unwrap(), vec!["pre1:/short-mw", "mw1:before", "on_send"]);

    // 6. Manual handle disposal stops only that hook
    pre_handle.dispose();
    trace.lock().unwrap().clear();
    let after_pre = server.inject(Request::new("GET", "/ok", Headers::new(), None, BodyLimit::default())).await;
    assert_eq!(after_pre.status, 200);
    assert_eq!(*trace.lock().unwrap(), vec!["mw1:before", "wrap2:before", "handler", "wrap2:after", "mw1:after", "on_send"]);

    // 7. Fiber disposal removes all remaining hooks registered on child
    child.fiber().dispose().await.unwrap();
    trace.lock().unwrap().clear();
    let after_fiber = server.inject(Request::new("GET", "/ok", Headers::new(), None, BodyLimit::default())).await;
    assert_eq!((after_fiber.status, after_fiber.headers.get("x-global-send")), (200, None));
    assert_eq!(*trace.lock().unwrap(), vec!["handler"]);

    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn server_global_on_error_routes_404_405_panics_and_fallback() {
    use cordis_server::{BodyLimit, FinalizedBody, Headers, Request, ServerError};
    use std::sync::Mutex;

    let err_status = |err: &ServerError| match err {
      ServerError::Http(e) => e.status,
      _ => 500,
    };
    let body_text = |body: FinalizedBody| match body {
      FinalizedBody::Bytes(b) => String::from_utf8(b.to_vec()).unwrap(),
      _ => String::new(),
    };

    let ctx = Context::new();
    let server = Server::new_in_memory(&ctx, ServerConfig::default()).unwrap();
    let seen = Arc::new(Mutex::new(Vec::<String>::new()));

    server.get_async(&ctx, "/err", |_req, _res| async move { Err(ServerError::bad_request("bad input").with_code("BAD_IN")) }).unwrap();
    server.get_async(&ctx, "/panic", |_req, _res| async move { panic!("boom-panic") }).unwrap();
    server.get_async(&ctx, "/passthrough", |_req, _res| async move { Err(ServerError::not_found("let default format")) }).unwrap();

    let child = Context::new();
    let s1 = Arc::clone(&seen);
    let _h1 = server
      .on_error(&child, move |err, req, _res| {
        let s1 = Arc::clone(&s1);
        async move {
          s1.lock().unwrap().push(format!("h1:{}:{}", req.path(), err_status(&err)));
          Ok(())
        }
      })
      .unwrap();

    let s2 = Arc::clone(&seen);
    let _h2 = server
      .on_error(&child, move |err, req, res| {
        let s2 = Arc::clone(&s2);
        async move {
          let code = err_status(&err);
          s2.lock().unwrap().push(format!("h2:{}:{code}", req.path()));
          if req.path() != "/passthrough" {
            res.status(code).set_header("x-custom-err", "yes").text(format!("handled:{code}"));
          }
          Ok(())
        }
      })
      .unwrap();

    let s3 = Arc::clone(&seen);
    let _h3 = server
      .on_error(&child, move |_err, req, _res| {
        let s3 = Arc::clone(&s3);
        async move {
          s3.lock().unwrap().push(format!("h3:{}", req.path()));
          Ok(())
        }
      })
      .unwrap();

    // Route error, 404, 405, and panic are intercepted by h2; h3 does NOT run once h2 finalizes.
    for (method, path, expected_status) in [("GET", "/err", 400), ("GET", "/missing", 404), ("POST", "/err", 405), ("GET", "/panic", 500)] {
      seen.lock().unwrap().clear();
      let r = server.inject(Request::new(method, path, Headers::new(), None, BodyLimit::default())).await;
      assert_eq!((r.status, r.headers.get("x-custom-err").as_deref()), (expected_status, Some("yes")));
      assert_eq!(body_text(r.body), format!("handled:{expected_status}"));
      assert_eq!(*seen.lock().unwrap(), vec![format!("h1:{path}:{expected_status}"), format!("h2:{path}:{expected_status}")]);
    }

    // When no callback finalizes, all callbacks run and built-in Legacy JSON fallback formats the response.
    seen.lock().unwrap().clear();
    let pt = server.inject(Request::new("GET", "/passthrough", Headers::new(), None, BodyLimit::default())).await;
    assert_eq!((pt.status, pt.headers.get("content-type").as_deref()), (404, Some("application/json")));
    assert_eq!(*seen.lock().unwrap(), vec!["h1:/passthrough:404", "h2:/passthrough:404", "h3:/passthrough"]);

    // After fiber disposal, on_error callbacks stop running and built-in formatting applies to /err.
    child.fiber().dispose().await.unwrap();
    seen.lock().unwrap().clear();
    let after = server.inject(Request::new("GET", "/err", Headers::new(), None, BodyLimit::default())).await;
    assert_eq!((after.status, after.headers.get("content-type").as_deref(), after.headers.get("x-custom-err")), (400, Some("application/json"), None));
    assert!(seen.lock().unwrap().is_empty());

    ctx.fiber().dispose().await.unwrap();
  }

  #[cfg(feature = "rate-limit")]
  #[test]
  fn rate_limit_o1_bounded_eviction_and_simultaneous_expiry() {
    use cordis_server::rate_limit::{RateLimitConfig, RateLimitStore};
    use std::time::Instant;

    let t0 = Instant::now();
    let store = RateLimitStore::new(&RateLimitConfig { max: 2, window_ms: 10_000, max_keys: 64, ..RateLimitConfig::default() });
    // Fill all shards with active keys, then transition all of them to throttled, then churn with new keys.
    for i in 0..256usize {
      let k = format!("promo-{i}");
      assert!(store.check_at(&k, t0).allowed);
      assert!(store.check_at(&k, t0).allowed);
      assert!(!store.check_at(&k, t0).allowed);
    }
    // Simultaneous mass expiry: every key expires at t1, and new keys + reused keys must be admitted cleanly in O(1).
    let t1 = t0 + Duration::from_millis(10_000);
    for i in 0..256usize {
      let r = store.check_at(&format!("promo-{i}"), t1);
      assert!(r.allowed && r.remaining == 1);
    }
  }
}

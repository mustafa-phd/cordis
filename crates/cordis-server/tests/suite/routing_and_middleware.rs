mod routing_and_core {
  use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
  use std::sync::{Arc, Mutex};

  use crate::common::{TestRequest, hdrs, in_mem, inject_get, inject_req, send, send_get, send_raw, start_server, text_route};
  use cordis_core::Context;
  use cordis_server::http::{format_http_date, is_fresh};
  use cordis_server::{
    BodyLimit, CompressionConfig, ErrorFormat, Headers, HttpError, HttpRequestEnvelope, HttpResponseData, HttpResponseEnvelope, Request, RouteHooks, RouteOptions, RoutePatternDescriptor, Server,
    ServerConfig, ServerError, ServerErrorEvent, ServerIntercept, ServerRequestEvent, ServerRouteCheckEvent, ServerRouteRequestEvent, async_handler, async_middleware,
  };

  #[tokio::test]
  async fn routing_params_wildcards_chaining_disposal_intercept_and_tcp_roundtrip() {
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
        assert!(req.params().get("other").is_none());
        res.text(req.params().get("rest").unwrap_or_default());
        Ok(())
      })
      .unwrap();
    text_route(&server, &ctx, "GET", "/ping", "pong");
    server.get_async(&ctx, "/err", |_, _| async move { Err(HttpError::new(409, Some("conflict")).into()) }).unwrap();

    let v1_ctx = ctx.intercept::<Server>(ServerIntercept { path: Some("/api".into()) }).intercept::<Server>(ServerIntercept { path: Some("/v1/".into()) });
    server
      .get_async(&v1_ctx, "/items/:id", |req, res| async move {
        res.text(format!("item:{}", req.params().get("id").unwrap_or_default()));
        Ok(())
      })
      .unwrap();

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

    let wt = send_get(&server, "/wasm-typed/hello").await;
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
    let hold_task = tokio::spawn(async move { send_get(&srv_hold, "/hold").await });
    started.notified().await;

    let srv_close = server.clone();
    let close_task = tokio::spawn(async move { srv_close.close().await });
    let closed = tokio::time::timeout(std::time::Duration::from_secs(2), async {
      loop {
        tokio::task::yield_now().await;
        let resp = send_get(&server, "/wasm-typed/x").await;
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
  async fn method_not_allowed_405_with_allow_header_cors_and_acl_hiding() {
    let ctx = Context::new();
    let server = start_server(&ctx, ServerConfig { error_format: ErrorFormat::ProblemDetails, ..ServerConfig::default() }).await;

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

    for method in ["POST", "PUT", "DELETE"] {
      let r = send(&server, TestRequest::new(method, "/items")).await;
      assert_eq!((r.status, r.header("allow").as_deref(), r.header("content-type").as_deref()), (405, Some("GET, HEAD"), Some("application/problem+json")));
    }
    let multi = send(&server, TestRequest::delete("/multi")).await;
    assert_eq!((multi.status, multi.header("allow").as_deref()), (405, Some("GET, HEAD, POST")));
    assert_eq!(send(&server, TestRequest::new("PATCH", "/any")).await.status, 200);
    let nf = send(&server, TestRequest::post("/unknown")).await;
    assert_eq!((nf.status, nf.header("allow")), (404, None));

    let r_get = send(&server, TestRequest::get("/items/9").header("origin", "https://app.example")).await;
    assert_eq!((r_get.status(), r_get.text().as_str()), (200, "get:9"));
    assert_eq!(send(&server, TestRequest::head("/items/9")).await.status(), 200);
    let r_del = send(&server, TestRequest::delete("/items/9")).await;
    assert_eq!((r_del.status(), r_del.header("allow").as_deref()), (405, Some("GET, HEAD, POST")));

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

    let server = start_server(&ctx, ServerConfig { request_timeout_ms: 40, error_format: ErrorFormat::ProblemDetails, ..ServerConfig::default() }).await;
    for (path, opts) in [("/default-slow", RouteOptions::new()), ("/tight", RouteOptions::new().with_timeout_ms(15))] {
      server
        .on_with_options(&ctx, "GET", path, opts, |_, res| async move {
          futures_util::future::pending::<()>().await;
          res.text("late");
          Ok(())
        })
        .unwrap();
    }

    let (r_in, r_rel) = (Arc::new(tokio::sync::Notify::new()), Arc::new(tokio::sync::Notify::new()));
    let (u_in, u_rel) = (Arc::new(tokio::sync::Notify::new()), Arc::new(tokio::sync::Notify::new()));
    for (path, timeout, entered, release, body) in [("/relaxed", 5_000, Arc::clone(&r_in), Arc::clone(&r_rel), "relaxed-ok"), ("/unlimited", 0, Arc::clone(&u_in), Arc::clone(&u_rel), "unlimited-ok")]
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

    let r_def = send_get(&server, "/default-slow").await;
    assert_eq!((r_def.status, r_def.header("content-type").as_deref(), saw_error_event.load(Ordering::SeqCst)), (408, Some("application/problem+json"), true));
    assert_eq!(send_get(&server, "/tight").await.status, 408);

    for (path, entered, release, expected) in [("/relaxed", &r_in, &r_rel, "relaxed-ok"), ("/unlimited", &u_in, &u_rel, "unlimited-ok")] {
      let srv = server.clone();
      let task = tokio::spawn(async move { send_get(&srv, path).await });
      entered.notified().await;
      assert_eq!(send_get(&server, "/default-slow").await.status, 408);
      release.notify_one();
      let r = task.await.unwrap();
      assert_eq!((r.status, r.text().as_str()), (200, expected));
    }
    assert_eq!(send(&server, TestRequest::get("/unlimited").header("x-slow-mw", "1")).await.status, 408);

    let http = cordis_http::Http::register(&ctx, Default::default()).unwrap();
    let (http_u, url_u) = (http.clone(), format!("{}/unlimited", server.public_url()));
    let live_task = tokio::spawn(async move { http_u.get(url_u).send().await.unwrap() });
    u_in.notified().await;
    assert_eq!(send_get(&server, "/default-slow").await.status, 408);
    u_rel.notify_one();
    let live_ok = live_task.await.unwrap();
    assert_eq!((live_ok.status, live_ok.text().await.unwrap().as_str()), (200, "unlimited-ok"));
    assert_eq!(http.get(format!("{}/default-slow", server.public_url())).send().await.unwrap().status, 408);
    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn prefix_scoped_fallbacks_cascading_hooks_disposal_and_wasm() {
    let ctx = Context::new();
    let server = start_server(&ctx, ServerConfig::default()).await;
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
      let r = send_get(&server, path).await;
      assert_eq!((r.status, r.text().as_str(), r.header("x-api-pre").as_deref(), r.header("x-api-send").as_deref()), (status, body, pre, send_h));
    }
    let r_seg = send_get(&server, "/api-other").await;
    assert_eq!((r_seg.status, r_seg.text().as_str(), r_seg.headers().has("x-request-id"), r_seg.header("x-content-type-options").as_deref()), (404, "root-fb:/api-other", true, Some("nosniff")));
    let r_405 = send(&server, TestRequest::post("/api/only-get")).await;
    assert_eq!((r_405.status, r_405.header("allow").as_deref()), (405, Some("GET, HEAD")));
    let r_wasm = send_get(&server, "/wasm-scope/anything").await;
    assert_eq!((r_wasm.status, r_wasm.header("x-wasm-fb").as_deref(), r_wasm.text().as_str()), (404, Some("1"), "wasm-fb:/wasm-scope/anything"));

    v1_fb.dispose();
    let r_after = send_get(&server, "/api/v1/missing").await;
    assert_eq!((r_after.status, r_after.text().as_str(), server.routes().len()), (404, "api-fb:/api/v1/missing", 2));

    let http = cordis_http::Http::register(&ctx, Default::default()).unwrap();
    let live = http.get(format!("{}/api/live-miss", server.public_url())).send().await.unwrap();
    assert_eq!((live.status, live.text().await.unwrap().as_str()), (404, "api-fb:/api/live-miss"));
    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn headers_dates_freshness_mime_and_live_sanitization() {
    let mut h = Headers::new();
    assert!(h.get("x-missing").is_none() && h.get_first("x-missing").is_none() && h.get_all("x-missing").is_empty());
    for (k, v) in [("Set-Cookie", "a=1; Path=/"), ("set-cookie", "b=2; HttpOnly"), ("SET-COOKIE", "c=3")] {
      h.append(k, v);
    }
    assert!(h.has("set-cookie") && h.has("Set-Cookie") && h.get_first("set-cookie") == Some("a=1; Path=/"));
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
      assert_eq!(cordis_server::static_files::mime_type_for_path(path), expected);
    }

    let ctx = Context::new();
    let server = start_server(&ctx, ServerConfig::default()).await;
    server
      .get_async(&ctx, "/headers", |req, res| async move {
        assert!(std::ptr::eq(req.headers(), req.headers()));
        res
          .append_header("set-cookie", "first=1; Path=/")
          .append_header("set-cookie", "second=2; HttpOnly")
          .set_header("x-sanitized", "safe\r\nX-Injected: pwned\0-end")
          .text(req.headers().get_all("x-multi").join("|"));
        Ok(())
      })
      .unwrap();
    let raw = send_raw(&server, b"GET /headers HTTP/1.1\r\nHost: localhost\r\nX-Multi: alpha\r\nX-Multi: beta\r\nConnection: close\r\n\r\n").await;
    let text = String::from_utf8_lossy(&raw);
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    let lower = head.to_ascii_lowercase();
    assert!(text.starts_with("HTTP/1.1 200") && body == "alpha|beta");
    assert!(
      lower.contains("set-cookie: first=1; path=/")
        && lower.contains("set-cookie: second=2; httponly")
        && lower.contains("x-sanitized: safex-injected: pwned-end")
        && !lower.contains("\r\nx-injected:")
    );
    server.close().await;
  }

  #[tokio::test]
  async fn dynamic_route_and_prefix_unregistration_preserves_order() {
    let ctx = Context::new();
    let server = start_server(&ctx, ServerConfig::default()).await;
    let step = |label: &'static str, terminal: bool| {
      async_middleware(move |_, res, next| async move {
        res.append_header("x-trace", label);
        if terminal {
          res.text(label);
          Ok(None)
        } else {
          next().await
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
    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn request_target_validation_and_live_payload_fast_path() {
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
    server
      .all_async(&ctx, "/*rest", |req, res| async move {
        res.text(format!("{}|{}|{}", req.method(), req.path(), req.url()));
        Ok(())
      })
      .unwrap();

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
      ("POST", "/a\\b"),
    ] {
      let req = Request::new(method, target, Headers::new(), None, BodyLimit::default());
      assert!(!req.has_valid_target() && server.inject(req).await.status == 400, "{method} {target:?}");
      if !target.is_empty() {
        assert_eq!(send(&server, TestRequest::new(method, target)).await.status(), 400, "TCP {method} {target:?}");
      }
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
    assert!(send(&server, TestRequest::post("/echo").body(b"".as_slice())).await.body().is_empty());
    assert_eq!(send(&server, TestRequest::post("/echo").body(b"hello-fast-path".as_slice())).await.body(), b"hello-fast-path");
    assert_eq!(send(&server, TestRequest::post("/limited").body(b"123456789".as_slice())).await.status, 413);
    assert_eq!(send_get(&server, "/users/alice%20smith/files/a//b%20c/d.txt").await.body(), b"alice smith|a/b c/d.txt");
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
    assert_eq!(send_get(&server, "/health?k=v&n=2").await.text(), "/health|/health?k=v&n=2|127.0.0.1");
    for slow in ["/slow-default", "/slow-override"] {
      assert_eq!(inject_get(&server, slow).await.0, 408);
    }

    let (ctx0, srv0) = in_mem(ServerConfig { request_timeout_ms: 0, compression: CompressionConfig::disabled(), ..ServerConfig::default() });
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

    let hooked = send_get(&server, "/health").await;
    assert_eq!((hooked.status, hooked.header("x-req-hook").as_deref(), hooked.header("x-route-hook").as_deref(), hits.load(Ordering::Relaxed)), (200, Some("ran"), Some("ran"), 1));
    let sc = send(&server, TestRequest::get("/health").header("x-short-circuit", "1")).await;
    assert_eq!((sc.status, sc.text().as_str(), sc.header("x-route-hook")), (202, "short-circuited", None));
    assert_eq!(inject_req(&server, "GET", "/health", &[("x-hang-req-hook", "1")], b"").await.0, 408);
    let skipped = send(&server, TestRequest::get("/health").header("x-skip-route", "1")).await;
    assert_eq!((skipped.status, skipped.header("x-route-hook")), (404, None));

    for d in [d_req, d_check, d_route] {
      d.dispose().await.unwrap();
    }
    let after = send_get(&server, "/health").await;
    assert_eq!((after.status, after.header("x-req-hook"), after.header("x-route-hook")), (200, None, None));
    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn radix_colliding_params_wildcards_middleware_wasm_and_pruning() {
    let ctx = Context::new();
    let server = start_server(&ctx, ServerConfig::default()).await;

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
    assert_eq!((send_get(&server, "/users/alice/posts").await.text(), send_get(&server, "/users/bob/profile").await.text()), ("posts:id=alice".into(), "profile:userId=bob".into()));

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
            next().await
          }),
          RouteOptions::new(),
        )
        .unwrap();
    }
    server
      .get_async(&ctx, "/files/*", |req, res| async move {
        assert!(req.params().named.is_empty());
        res.text(req.params().wildcard.as_deref().unwrap_or_default());
        Ok(())
      })
      .unwrap();
    let rwc = send_get(&server, "/files/docs/sub/a%20b.txt").await;
    assert_eq!(
      (rwc.status, rwc.header("x-wc-path").as_deref(), rwc.header("x-wc-rest").as_deref(), rwc.text().as_str()),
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
    assert_eq!((send_get(&server, "/wasm/42/a").await.text(), send_get(&server, "/wasm/99/b").await.text()), ("a:42".into(), "b:99".into()));

    let old_p = server
      .get_async(&ctx, "/reuse/:oldParam/leaf", |req, res| async move {
        res.text(req.param("oldParam").unwrap_or_default());
        Ok(())
      })
      .unwrap();
    let old_w = server
      .get_async(&ctx, "/reuse-wc/*oldWc", |req, res| async move {
        res.text(req.param("oldWc").unwrap_or_default());
        Ok(())
      })
      .unwrap();
    assert_eq!(send_get(&server, "/reuse/v1/leaf").await.text(), "v1");
    old_p.dispose();
    old_w.dispose();
    assert_eq!((send_get(&server, "/reuse/v1/leaf").await.status, send_get(&server, "/reuse-wc/a/b").await.status), (404, 404));

    for (pat, key, forbidden) in [("/reuse/:newParam/leaf", "newParam", "oldParam"), ("/reuse-wc/*newWc", "newWc", "oldWc")] {
      server
        .get_async(&ctx, pat, move |req, res| async move {
          assert!(req.param(forbidden).is_none());
          res.text(req.param(key).unwrap_or_default());
          Ok(())
        })
        .unwrap();
    }
    assert_eq!((send_get(&server, "/reuse/v2/leaf").await.text(), send_get(&server, "/reuse-wc/x/y").await.text()), ("v2".into(), "x/y".into()));
    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn route_group_register_typed_wasm_route_applies_prefix_hooks_options_and_params() {
    let ctx = Context::new();
    let server = start_server(&ctx, ServerConfig::default()).await;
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
        Arc::new(|env: HttpRequestEnvelope| {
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
    assert_eq!((status, h.get("x-ext-user").as_deref(), h.get("x-ext-trace").as_deref(), body.as_slice()), (200, Some("42:member"), Some("mw-trace"), &b"42|member|mw-trace"[..]));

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
    let live = send_get(&server, "/live").await;
    assert_eq!((live.status(), live.text().as_str()), (200, "tcp-token"));
    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn error_redaction_and_expose_internal_errors_in_both_formats() {
    for (format, expected_ct) in [(ErrorFormat::ProblemDetails, "application/problem+json"), (ErrorFormat::Legacy, "application/json")] {
      for expose in [false, true] {
        let ctx = Context::new();
        let observed = Arc::new(Mutex::new(Vec::<String>::new()));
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
          let r = send_get(&server, path).await;
          let body = r.text();
          assert_eq!((r.status(), r.header("content-type").as_deref()), (500, Some(expected_ct)));
          assert!(body.contains("INTERNAL_ERROR"));
          if expose && path != "/panic" {
            assert!(body.contains(secret));
          } else if !expose {
            assert!(!body.contains(secret) && body.contains("Internal Server Error"));
          }
        }
        let http_err = send_get(&server, "/http-err").await;
        assert!(http_err.status() == 418 && http_err.text().contains("teapot-msg"));
        let seen = observed.lock().unwrap().clone();
        for secret in ["secret-db-password", "db-dsn-secret", "core-custom-secret"] {
          assert!(seen.iter().any(|m| m.contains(secret)));
        }
        ctx.fiber().dispose().await.unwrap();
      }
    }

    let ctx = Context::new();
    let custom_seen = Arc::new(Mutex::new(None::<String>));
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
    let resp = send_get(&server, "/panic").await;
    assert_eq!((resp.status(), resp.text().as_str()), (500, "custom-handled"));
    assert!(custom_seen.lock().unwrap().as_deref().is_some_and(|m| m.contains("secret-db-password")));
    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn arc_swap_snapshot_concurrent_mutation_custom_method_405_and_deferred_query() {
    let (ctx, server) = in_mem(ServerConfig::default());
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

  #[tokio::test]
  async fn error_hooks_reset_pre_error_response_and_on_send_inspection() {
    let mut h = hdrs(&[("X-Keep", "1"), ("X-Drop", "2"), ("Vary", "Origin")]);
    h.retain_keys(|k| matches!(k, "x-keep" | "vary"));
    assert_eq!((h.get("x-keep").as_deref(), h.get("vary").as_deref(), h.get("x-drop")), (Some("1"), Some("Origin"), None));

    // 1. Passive ServerErrorEvent + on_send response inspection & header removal
    let ctx = Context::new();
    let seen = Arc::new(Mutex::new(Vec::<String>::new()));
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
      RouteHooks::new().on_send(|_, _| async { Err(ServerError::internal("on-send-boom")) }),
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
      RouteHooks::new().on_send(|_, _| async { panic!("on-send-panic-boom") }),
    )
    .unwrap();
    server
      .get_async(&ctx, "/post-write-err", |_, res| async move {
        res.status(200).set_header("content-length", "15").text("already-written");
        Err(ServerError::internal("post-write-boom"))
      })
      .unwrap();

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
      let body = r.text();
      assert_eq!((r.status(), r.header("content-type").as_deref(), r.header("content-encoding")), (500, Some("application/json"), None));
      assert!(body.contains("INTERNAL_ERROR") && !body.contains("already-written"));
    }
    assert_eq!(seen.lock().unwrap().len(), 3);

    let r = send_get(&server, "/inspect/created").await;
    assert_eq!(
      (r.status(), r.text().as_str(), r.header("x-observed-status").as_deref(), r.header("x-public").as_deref(), r.header("x-internal-token")),
      (201, "created", Some("201"), Some("visible"), None)
    );
    assert_eq!(*observed.lock().unwrap(), vec![(201, Some("secret-42".into()), true, false)]);
    ctx.fiber().dispose().await.unwrap();

    // 2. Active ServerErrorEvent hook writes custom 503 after pre-error writes
    let ctx2 = Context::new();
    ctx2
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
    srv2
      .get_async(&ctx2, "/post-write-err", |_, res| async move {
        res.status(200).text("already-written");
        Err(ServerError::internal("post-write-boom"))
      })
      .unwrap();
    for path in ["/on-send-err", "/post-write-err"] {
      let r = send_get(&srv2, path).await;
      assert_eq!((r.status(), r.header("content-type").as_deref(), r.header("content-encoding"), r.text().as_str()), (503, Some("text/plain; charset=utf-8"), None, "custom-error-fallback"));
    }
    ctx2.fiber().dispose().await.unwrap();
  }
}

mod extractors_and_handlers {
  use std::sync::{Arc, Mutex};

  use crate::common::{TestRequest, hdrs, send, send_get, start_server};
  use cordis_core::Context;
  use cordis_server::accept::negotiate_media_type;
  use cordis_server::cookie::{CookieOptions, SameSite, format_set_cookie};
  use cordis_server::{
    BodyLimit, CompressionConfig, Headers, HttpError, HttpResponseData, HttpResponseEnvelope, POSTCARD_CONTENT_TYPE, Request, Response, RouteOptions, ServerConfig, ServerError, ServerErrorEvent,
    ServerRequestEvent, async_handler, async_middleware,
  };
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
    server
      .on_with_options(&ctx, "POST", "/login", RouteOptions::new().with_body_limit(BodyLimit::Bytes(64)), |req, res| async move {
        res.json(&req.form_as::<LoginForm>().await?)?;
        Ok(())
      })
      .unwrap();
    server
      .get_async(&ctx, "/search", |req, res| async move {
        res.json(&json!({ "parsed": req.query_as::<SearchQuery>()?, "first_tag": req.query_param("tag") }))?;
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
        res.json(&json!({ "first_tag": req.query_param("tag"), "pairs": req.query_as::<Vec<(String, String)>>()? }))?;
        Ok(())
      })
      .unwrap();
    server
      .get_async(&ctx, "/orgs/:org/items/:id", |req, res| async move {
        let (id, all): (u64, OrgItemParams) = (req.param_as("id")?, req.params_as()?);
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
    server
      .get_async(&ctx, "/rich/:id/:flag/:ratio/:ch/:mode", |req, res| async move {
        res.json(&req.params_as::<RichParams>()?)?;
        Ok(())
      })
      .unwrap();

    // JSON & raw form
    let ok = send(&server, TestRequest::post("/json").header("content-type", "application/json").body(br#"{"a":1}"#.to_vec())).await;
    assert!(ok.status == 200 && ok.text().contains(r#""a":1"#));
    assert_eq!(send(&server, TestRequest::post("/json").body(b"{bad".to_vec())).await.status, 400);
    assert_eq!(send(&server, TestRequest::post("/limited").body(vec![b'x'; 128])).await.status, 413);
    let form = send(&server, TestRequest::post("/form").header("content-type", "application/x-www-form-urlencoded").body(b"name=alice&role=admin".to_vec())).await;
    assert!(form.status == 200 && form.text().contains("alice"));
    assert_eq!(send(&server, TestRequest::post("/form").header("content-type", "text/plain").body(b"a=1".to_vec())).await.status, 415);

    // Typed form_as
    let login =
      send(&server, TestRequest::post("/login").header("content-type", "application/x-www-form-urlencoded; charset=utf-8").body(b"username=alice%40example.com&remember=true&note=hi+there".to_vec()))
        .await;
    assert_eq!((login.status(), login.json::<LoginForm>()), (200, LoginForm { username: "alice@example.com".into(), remember: true, note: Some("hi there".into()) }));
    assert_eq!(send(&server, TestRequest::post("/login").header("content-type", "application/json").body(b"{}".to_vec())).await.status(), 415);
    let bad_form = send(&server, TestRequest::post("/login").header("content-type", "application/x-www-form-urlencoded").body(b"username=bob&remember=maybe".to_vec())).await;
    assert_eq!((bad_form.status(), bad_form.json::<Value>()["code"].as_str()), (400, Some("INVALID_FORM")));
    let big_form =
      send(&server, TestRequest::post("/login").header("content-type", "application/x-www-form-urlencoded").body(format!("username={}&remember=true", "x".repeat(128)).into_bytes())).await;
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
    ctx.fiber().dispose().await.unwrap();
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
    assert!(format_set_cookie("sid", "val", &CookieOptions { same_site: Some(SameSite::None), secure: false, ..CookieOptions::default() }).is_err());

    let ctx = Context::new();
    let server = start_server(&ctx, ServerConfig { compression: CompressionConfig::disabled(), ..ServerConfig::default() }).await;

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
      .post_async(&ctx, "/logout", |_, res| async move {
        let opts = CookieOptions::new().with_path("/app").with_domain("example.com").with_max_age(3600).with_http_only(true).with_secure(true).with_same_site(SameSite::Strict);
        res.set_header("content-type", "application/json").set_header("content-length", "42").clear_cookie("session", &opts)?.no_content();
        assert!(res.status_code() == 204 && res.is_finalized() && !res.has_header("content-type") && !res.has_header("content-length"));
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
          res.json(&json!({ "len": p.len() }))?;
          Ok(())
        })
        .unwrap();
    }

    // Cookies + clear_cookie + no_content
    let rc = send(&server, TestRequest::get("/cookie-read").header("cookie", "session=abc123; theme=solarized")).await;
    assert_eq!((rc.status(), rc.json::<Value>()), (200, json!({ "session": "abc123", "theme": "solarized" })));
    assert_eq!(send_get(&server, "/cookie-read").await.json::<Value>()["session"], "missing");

    let rset = send_get(&server, "/cookie-set").await;
    let sc = rset.headers().get_all("set-cookie");
    assert_eq!((rset.status(), sc.len()), (200, 2));
    assert!(["session=tok123", "Max-Age=3600", "HttpOnly", "Secure", "SameSite=Strict"].iter().all(|s| sc[0].contains(s)));
    assert!(sc[1].contains("theme=dark") && !sc[1].contains("HttpOnly") && sc[1].contains("SameSite=Lax"));

    let lo = send(&server, TestRequest::post("/logout")).await;
    assert_eq!(
      (lo.status(), lo.body().is_empty(), lo.header("content-type"), lo.headers().get_all("set-cookie")),
      (204, true, None, vec!["session=; Max-Age=0; Domain=example.com; Path=/app; HttpOnly; Secure; SameSite=Strict"])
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
      assert!(res.redirect(bad_loc).is_err());
    }
    assert!(res.redirect_with_status(200, "/ok").is_err() && res.redirect_with_status(404, "/ok").is_err());
    assert!(res.set_cookie("bad;name", "val", &CookieOptions::new()).is_err() && res.clear_cookie("bad;name", &CookieOptions::new()).is_err());
    let bad_ss = CookieOptions::new().with_same_site(SameSite::None).with_secure(false);
    assert!(res.set_cookie("ok", "val", &bad_ss).is_err() && res.clear_cookie("ok", &bad_ss).is_err());

    // Postcard roundtrip, depth/trailing rejection, and body limits (64B, 8MiB, Unlimited)
    let encoded = postcard::to_allocvec(&PostcardEcho { id: 7, label: "cordis".into(), tags: vec!["rust".into()] }).unwrap();
    let rpc = send(&server, TestRequest::post("/postcard").header("content-type", POSTCARD_CONTENT_TYPE).body(encoded.clone())).await;
    assert_eq!((rpc.status(), rpc.header("content-type").as_deref()), (200, Some(POSTCARD_CONTENT_TYPE)));
    assert_eq!(postcard::from_bytes::<PostcardEcho>(rpc.body()).unwrap(), PostcardEcho { id: 7, label: "cordis".into(), tags: vec!["rust".into(), "server".into()] });

    let shallow = NestedPostcard::Wrap(Box::new(NestedPostcard::Leaf(42)));
    let sr = send(&server, TestRequest::post("/postcard-nested").header("content-type", POSTCARD_CONTENT_TYPE).body(postcard::to_allocvec(&shallow).unwrap())).await;
    assert_eq!((sr.status(), postcard::from_bytes::<NestedPostcard>(sr.body()).unwrap()), (200, shallow));

    let large_payload = vec![0x5a_u8; 4 * 1024 * 1024 + 1024];
    let encoded_large = postcard::to_allocvec(&large_payload).unwrap();
    for path in ["/postcard-8m", "/postcard-unlimited"] {
      let r = send(&server, TestRequest::post(path).header("content-type", POSTCARD_CONTENT_TYPE).body(encoded_large.clone())).await;
      assert_eq!((r.status(), r.json::<Value>()["len"].as_u64()), (200, Some(large_payload.len() as u64)));
    }
    assert_eq!(server.inject(Request::new("POST", "/postcard-small", hdrs(&[("content-type", POSTCARD_CONTENT_TYPE)]), Some(encoded_large), BodyLimit::default())).await.status, 413);

    let (mut trailing_pc, mut deep, mut trail_vec) = (encoded, vec![1u8; 200], postcard::to_allocvec(&vec![1u8, 2, 3]).unwrap());
    trailing_pc.extend_from_slice(&[0xaa, 0xbb]);
    deep.extend_from_slice(&[0, 0]);
    trail_vec.push(0xff);
    for (path, body, status, code) in [
      ("/postcard", vec![0xff, 0xff], 400, "INVALID_POSTCARD"),
      ("/postcard", trailing_pc, 400, "INVALID_POSTCARD"),
      ("/postcard-nested", deep, 400, "INVALID_POSTCARD"),
      ("/postcard-unlimited", trail_vec, 400, "INVALID_POSTCARD"),
      ("/postcard-small", postcard::to_allocvec(&vec![0x5a_u8; 128]).unwrap(), 413, "PAYLOAD_TOO_LARGE"),
    ] {
      let r = send(&server, TestRequest::post(path).header("content-type", POSTCARD_CONTENT_TYPE).body(body)).await;
      assert_eq!((r.status(), r.json::<Value>()["code"].as_str()), (status, Some(code)));
    }
    ctx.fiber().dispose().await.unwrap();
  }

  async fn named_user_handler(req: Request, res: Response) -> Result<(), ServerError> {
    res.json(&json!({ "user_id": req.param_as::<u64>("id")? }))?;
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

    assert_eq!(send_get(&server, "/users/42").await.json::<Value>()["user_id"], 42);
    let r2 = send(&server, TestRequest::post("/echo").body(b"hello".to_vec())).await;
    assert_eq!((r2.status(), r2.text().as_str()), (201, "echo:hello"));
    assert_eq!(send(&server, TestRequest::put("/items/9")).await.text(), "put:9");
    let r4 = send_get(&server, "/chain").await;
    assert_eq!((r4.status(), r4.header("x-mw").as_deref(), r4.text().as_str()), (200, Some("ran"), "chained-ok"));
    assert_eq!(send_get(&server, "/api/v1/users/99").await.json::<Value>()["user_id"], 99);
    assert_eq!(send(&server, TestRequest::delete("/api/v1/users/99")).await.text(), "deleted:99");
    assert_eq!((send_get(&server, "/api/v1/unknown").await.status(), send_get(&server, "/api/v1/unknown").await.text().as_str()), (404, "api-404:/api/v1/unknown"));
    assert_eq!((send_get(&server, "/missing").await.status(), send_get(&server, "/missing").await.text().as_str()), (404, "root-404:/missing"));
    ctx.fiber().dispose().await.unwrap();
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

    assert!(send_get(&server, "/negotiate").await.text().contains(r#""ok":true"#));
    let multi = send(&server, TestRequest::get("/negotiate").header("accept", "application/json; q=0.2").header("accept", "text/plain; q=0.8")).await;
    assert_eq!((multi.status(), multi.text().as_str()), (200, "ok"));
    assert_eq!(send(&server, TestRequest::get("/negotiate").header("accept", "application/xml")).await.status(), 406);
    assert_eq!(send(&server, TestRequest::get("/negotiate").header("accept", "application/json; q=0, text/plain; q=0, */*; q=0.5")).await.status(), 406);
    for bad in ["text/html; charset=utf 8", r#"text/html; charset=utf"8"#, "text/html; profile=a/b", "text/html; note=\"trailing\"junk"] {
      assert_eq!(send(&server, TestRequest::get("/accept-check").header("accept", bad)).await.status, 406);
    }
    let valid = send(&server, TestRequest::get("/accept-check").header("accept", r#"text/html; charset="utf-8""#)).await;
    assert_eq!((valid.status, valid.text().as_str()), (200, "text/html; charset=utf-8"));
    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn response_status_text_mutations_apply_data_wasm_and_feature_clears() {
    let ctx = Context::new();
    let server = start_server(&ctx, ServerConfig { compression: CompressionConfig::disabled(), ..ServerConfig::default() }).await;

    let observed = Arc::new(Mutex::new(Vec::<String>::new()));
    let obs_h = Arc::clone(&observed);
    let grp = server.group(&ctx, "/st").on_send(move |_, res| {
      let obs = Arc::clone(&obs_h);
      async move {
        obs.lock().unwrap().push(res.status_text());
        Ok(())
      }
    });
    grp
      .get_async("/custom", |_, res| async move {
        res.status(418).set_status_text("Short And Stout").text("tea");
        assert_eq!(res.status_text(), "Short And Stout");
        Ok(())
      })
      .unwrap();
    grp
      .get_async("/cleared", |_, res| async move {
        res.status(201).set_status_text("Temp").set_status_text("").text("ok");
        assert_eq!(res.status_text(), "Created");
        Ok(())
      })
      .unwrap();
    grp
      .get_async("/sanitized", |_, res| async move {
        res.status(200).set_status_text("Clean\r\nX-Evil: 1").text("ok");
        Ok(())
      })
      .unwrap();
    grp
      .get_async("/ctrl", |_, res| async move {
        res.status(202).set_status_text("\r\n\x00").text("ok");
        Ok(())
      })
      .unwrap();

    server
      .get(
        &ctx,
        "/apply/changed",
        Arc::new(|_, res, _| {
          Box::pin(async move {
            res.status(200).set_status_text("Stale Reason");
            Ok(Some(HttpResponseData::new(201, bytes::Bytes::from_static(b"created"))))
          })
        }),
        RouteOptions::new(),
      )
      .unwrap();
    server
      .get(
        &ctx,
        "/apply/same",
        Arc::new(|_, res, _| {
          Box::pin(async move {
            res.status(200).set_status_text("Kept Reason");
            Ok(Some(HttpResponseData::new(200, bytes::Bytes::from_static(b"same"))))
          })
        }),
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
    server
      .get_async(&ctx, "/mut/changed", |_, res| async move {
        res.status(200).set_status_text("Accepted").status(201).text("created");
        assert_eq!(res.status_text(), "Created");
        Ok(())
      })
      .unwrap();
    server
      .get_async(&ctx, "/mut/same", |_, res| async move {
        res.status(201).set_status_text("Accepted").status(201).text("same");
        assert_eq!(res.status_text(), "Accepted");
        Ok(())
      })
      .unwrap();
    server
      .get_async(&ctx, "/mut/after", |_, res| async move {
        res.status(200).set_status_text("Accepted").status(201).set_status_text("No Content").text("after");
        assert_eq!(res.status_text(), "No Content");
        Ok(())
      })
      .unwrap();
    server
      .get_async(&ctx, "/nc/changed", |_, res| async move {
        res.status(200).set_status_text("Accepted").no_content();
        Ok(())
      })
      .unwrap();
    server
      .get_async(&ctx, "/nc/same", |_, res| async move {
        res.status(204).set_status_text("Accepted").no_content();
        Ok(())
      })
      .unwrap();
    server
      .get_async(&ctx, "/rd/changed", |_, res| async move {
        res.status(200).set_status_text("Accepted").redirect_with_status(302, "/next")?;
        Ok(())
      })
      .unwrap();
    server
      .get_async(&ctx, "/rd/same", |_, res| async move {
        res.status(302).set_status_text("Accepted").redirect_with_status(302, "/next")?;
        Ok(())
      })
      .unwrap();
    let _err_hook = ctx
      .events()
      .on_cascade_async::<ServerErrorEvent, _>(
        |p, next| {
          Box::pin(async move {
            p.res.set_status_text("Accepted");
            next().await
          })
        },
        Default::default(),
      )
      .unwrap();
    server.get_async(&ctx, "/err/404", |_, _| async move { Err(HttpError::new(404, Some("missing")).into()) }).unwrap();

    #[cfg(feature = "ssr")]
    {
      server
        .get_async(&ctx, "/ssr/changed", |_, res| async move {
          let o = cordis_ssr::RenderOptions::new();
          o.response.set_status(404);
          res.status(200).set_status_text("Accepted").set_html_with_options("<p>m</p>", &o);
          Ok(())
        })
        .unwrap();
      server
        .get_async(&ctx, "/ssr/same", |_, res| async move {
          let o = cordis_ssr::RenderOptions::new();
          o.response.set_status(200);
          res.status(200).set_status_text("Accepted").set_html_with_options("<p>ok</p>", &o);
          Ok(())
        })
        .unwrap();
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
      let inj = server.inject(Request::new("GET", path, Headers::new(), None, BodyLimit::default())).await;
      assert_eq!((inj.status, inj.status_text.as_deref()), (status, exp_inj), "inject {path}");
      if let Some(t) = exp_tcp {
        let tcp = send_get(&server, path).await;
        assert_eq!((tcp.status, tcp.status_text.as_str()), (status, t), "tcp {path}");
      }
    }
    assert_eq!(*observed.lock().unwrap(), vec!["Short And Stout", "Created", "CleanX-Evil: 1", "Accepted"]);

    #[cfg(feature = "ssr")]
    for (path, status, exp_inj, exp_tcp) in [("/ssr/changed", 404, None, "Not Found"), ("/ssr/same", 200, Some("Accepted"), "Accepted")] {
      let inj = server.inject(Request::new("GET", path, Headers::new(), None, BodyLimit::default())).await;
      let tcp = send_get(&server, path).await;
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
      server
        .register_typed_wasm_route(
          &ctx,
          "GET",
          path,
          Arc::new(move |_| {
            let headers: Vec<(String, String)> = hdrs_vec.iter().map(|&(k, v)| (k.into(), v.into())).collect();
            Box::pin(async move { Ok(HttpResponseEnvelope { status: 200, status_text: st.into(), headers, body: b"ok".to_vec() }) })
          }),
          RouteOptions::new(),
        )
        .unwrap();
      let inj = server.inject(Request::new("GET", path, Headers::new(), None, BodyLimit::default())).await;
      let tcp = send_get(&server, path).await;
      assert!(inj.status == 500 && !inj.headers.has("x-injected") && tcp.status == 500 && !tcp.headers().has("x-injected"), "path={path}");
    }
    ctx.fiber().dispose().await.unwrap();

    #[cfg(feature = "cors")]
    {
      let ctx_c = Context::new();
      let srv_c = start_server(&ctx_c, ServerConfig { compression: CompressionConfig::disabled(), ..ServerConfig::default() }).await;
      let _pre = ctx_c
        .events()
        .on_cascade_async::<ServerRequestEvent, _>(
          |p, next| {
            Box::pin(async move {
              p.res.status(200).set_status_text("Accepted");
              next().await
            })
          },
          Default::default(),
        )
        .unwrap();
      let _cors = cordis_server::cors::register(&ctx_c, cordis_server::cors::CorsConfig::default()).unwrap();
      let inj = srv_c.inject(Request::new("OPTIONS", "/api", hdrs(&[("origin", "https://example.com"), ("access-control-request-method", "POST")]), None, BodyLimit::default())).await;
      let tcp = send(&srv_c, TestRequest::options("/api").header("origin", "https://example.com").header("access-control-request-method", "POST")).await;
      assert_eq!((inj.status, inj.status_text.as_deref(), tcp.status, tcp.status_text.as_str()), (204, None, 204, "No Content"));
      ctx_c.fiber().dispose().await.unwrap();
    }

    #[cfg(feature = "static-files")]
    {
      let app = crate::common::StaticApp::new("static-206-reason", &[("hello.txt", b"0123456789")], |_| {}).await;
      let _pre = app
        .ctx
        .events()
        .on_cascade_async::<ServerRequestEvent, _>(
          |p, next| {
            Box::pin(async move {
              p.res.status(200).set_status_text("Accepted");
              next().await
            })
          },
          Default::default(),
        )
        .unwrap();
      let inj = app.server.inject(Request::new("GET", "/hello.txt", hdrs(&[("range", "bytes=0-3")]), None, BodyLimit::default())).await;
      let tcp = send(&app.server, TestRequest::get("/hello.txt").header("range", "bytes=0-3")).await;
      assert_eq!((inj.status, inj.status_text.as_deref(), tcp.status, tcp.status_text.as_str()), (206, None, 206, "Partial Content"));
      app.dispose().await;
    }
  }
}

mod middleware_and_security {
  use std::borrow::Cow;
  use std::sync::atomic::{AtomicUsize, Ordering};
  use std::sync::{Arc, Mutex};
  use std::time::Duration;

  use crate::common::{TestRequest, in_mem, inject_get, inject_req, ok_route, open_raw, open_raw_get, send, send_get, send_raw, start_server, text_route};
  #[cfg(feature = "tls")]
  use crate::common::{generate_ca, generate_leaf, run_tls_client};
  use cordis_core::Context;
  #[cfg(feature = "tls")]
  use cordis_http::HttpTlsConfig;
  #[cfg(feature = "tls")]
  use cordis_server::ServerTlsConfig;
  #[cfg(feature = "tls")]
  use cordis_server::tls::build_ntex_tls_server_config;
  use cordis_server::{
    BodyLimit, CompressionConfig, FinalizedBody, Headers, HttpError, HttpResponseData, Request, RouteHooks, RouteOptions, ServerConfig, ServerError, async_handler, async_middleware,
  };
  #[cfg(feature = "tls")]
  use ntex::http::Method;
  #[cfg(feature = "tls")]
  use rcgen::ExtendedKeyUsagePurpose;
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::sync::Notify;

  // ---------------------------------------------------------------------------
  // CORS
  // ---------------------------------------------------------------------------

  #[cfg(feature = "cors")]
  #[tokio::test]
  async fn cors_preflight_origin_policies_reflect_and_error_reset() {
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
    server
      .get_async(&ctx, "/cors-fail", |_, res| async move {
        res.set_header("cache-control", "public, max-age=600").set_header("set-cookie", "sid=abc").set_header("location", "/next").set_header("content-disposition", "inline");
        Err(ServerError::internal("downstream failure"))
      })
      .unwrap();

    let preflight = |h: Option<&str>| {
      let req = TestRequest::options("/api").header("origin", "https://app.example").header("access-control-request-method", "POST");
      h.map_or(req.clone(), |v| req.header("access-control-request-headers", v))
    };
    let pre = send(&server, preflight(Some("authorization"))).await;
    assert_eq!(
      (
        pre.status,
        pre.header("access-control-allow-origin").as_deref(),
        pre.header("access-control-allow-credentials").as_deref(),
        pre.header("access-control-allow-headers").as_deref(),
        pre.header("access-control-max-age").as_deref()
      ),
      (204, Some("https://app.example"), Some("true"), Some("authorization"), Some("600"))
    );
    let pv = pre.headers().get_all("vary");
    assert!(pv.iter().filter(|v| v.eq_ignore_ascii_case("origin")).count() == 1 && pv.iter().any(|v| v.eq_ignore_ascii_case("access-control-request-headers")));

    let pre0 = send(&server, preflight(None)).await;
    assert!(pre0.status == 204 && pre0.header("access-control-allow-headers").is_none() && pre0.headers().get_all("vary").iter().any(|v| v.eq_ignore_ascii_case("access-control-request-headers")));

    for origin in [None, Some("https://evil.example")] {
      let req = origin.map_or_else(|| TestRequest::get("/api"), |o| TestRequest::get("/api").header("origin", o));
      let r = send(&server, req).await;
      assert!(r.status == 200 && r.header("access-control-allow-origin").is_none() && r.headers().get_all("vary").iter().filter(|v| v.eq_ignore_ascii_case("origin")).count() == 1);
    }
    let bad_tab = send(&server, preflight(Some("x-good\tx-bad"))).await;
    assert_eq!((bad_tab.status, bad_tab.header("access-control-allow-headers")), (400, None));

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

    // Error reset preserves CORS headers while stripping handler headers
    let fail = send(&server, TestRequest::get("/cors-fail").header("origin", "https://app.example")).await;
    assert_eq!(
      (
        fail.status,
        fail.header("access-control-allow-origin").as_deref(),
        fail.header("access-control-allow-credentials").as_deref(),
        fail.header("access-control-expose-headers").as_deref(),
        fail.header("x-content-type-options").as_deref()
      ),
      (500, Some("https://app.example"), Some("true"), Some("x-custom"), Some("nosniff"))
    );
    assert!(fail.headers().has("x-request-id") && fail.headers().get_all("vary").iter().any(|v| v.eq_ignore_ascii_case("origin")));
    for s in ["cache-control", "set-cookie", "location", "content-disposition"] {
      assert_eq!(fail.header(s), None);
    }
    ctx.fiber().dispose().await.unwrap();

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
      assert_eq!(
        (
          r.status,
          r.header(hdr_name).as_deref(),
          r.headers().get_all("vary").iter().any(|v| v.eq_ignore_ascii_case("origin")),
          r.headers().get_all("vary").iter().any(|v| v.eq_ignore_ascii_case("access-control-request-headers"))
        ),
        (status, exp_hdr, vary_o, vary_acrh)
      );
      c.fiber().dispose().await.unwrap();
    }

    // Reflect rejects null, malformed, and duplicate Origin headers
    let ctx_r = Context::new();
    let srv_r = start_server(&ctx_r, ServerConfig::default()).await;
    cors::register(&ctx_r, CorsConfig { origin: OriginPolicy::Reflect, credentials: true, ..CorsConfig::default() }).unwrap();
    ok_route(&srv_r, &ctx_r, "/reflect");
    for valid in ["https://app.example", "http://localhost:3000", "http://[::1]:8080"] {
      let r = send(&srv_r, TestRequest::get("/reflect").header("origin", valid)).await;
      assert_eq!((r.status, r.header("access-control-allow-origin").as_deref(), r.header("access-control-allow-credentials").as_deref()), (200, Some(valid), Some("true")));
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
    ctx_r.fiber().dispose().await.unwrap();
  }

  // ---------------------------------------------------------------------------
  // ACL
  // ---------------------------------------------------------------------------

  #[cfg(feature = "acl")]
  #[tokio::test]
  async fn acl_host_allow_deny_duplicates_ipv6_mapped_and_fallbacks() {
    use cordis_server::acl::{self, AclConfig, AllowedHosts};
    use cordis_server::{RoutePatternDescriptor, ServerRouteCheckEvent};

    // Unit checks: wildcards, IPv6, ports, malformed, large wildcard table, IPv4-mapped IPv6
    let cfg = AclConfig {
      allowed_hosts: Some(AllowedHosts::List(vec!["[::1]:9000".into(), "2001:0db8::1".into(), "*.example.com".into(), "127.0.0.1:8080".into()])),
      deny_hosts: vec!["[2001:db8::bad]:443".into(), "blocked.example.com:8443".into()],
    };
    for (h, ok) in [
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
      assert_eq!(cfg.allows_host(h), ok, "host={h:?}");
    }

    let mut many_wc: Vec<String> = (0..256).map(|i| format!("*.tenant-{i}.service.internal")).collect();
    many_wc.push("*.sub.example.org".into());
    let large_m = AclConfig { allowed_hosts: Some(AllowedHosts::List(many_wc)), deny_hosts: vec!["*.blocked.tenant-42.service.internal".into()] }.compile();
    for (h, ok) in [
      ("api.tenant-42.service.internal", true),
      ("a.b.c.tenant-255.service.internal:8443", true),
      ("deep.sub.example.org.", true),
      ("tenant-42.service.internal", false),
      ("evil-tenant-42.service.internal", false),
      ("x.blocked.tenant-42.service.internal", false),
    ] {
      assert_eq!(large_m.allows_host(h), ok);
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
    for h in ["[::ffff:10.0.0.1]", "[::1]:8080", "[2001:db8::1]:443"] {
      assert!(!allow_v4.allows_host(h));
    }
    for (h, ok) in [("127.0.0.1", false), ("127.0.0.1:8080", false), ("[::ffff:7f00:1]:443", false), ("10.0.0.1", true), ("[::1]", true)] {
      assert_eq!(deny_mapped.allows_host(h), ok);
    }
    for (h, ok) in [("127.0.0.1", true), ("127.0.0.1:3000", true), ("[::ffff:127.0.0.1]:8080", true), ("10.0.0.1", false), ("::1", false)] {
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
      (allow_v4, vec![(live_mapped[0], 200), (live_mapped[1], 200), (live_mapped[2], 200), (live_mapped[3], 200), ("[::ffff:10.0.0.1]:8080", 404), ("[::1]:8080", 404)]),
      (deny_mapped, vec![("127.0.0.1:8080", 404), ("10.0.0.1:8080", 200)]),
    ] {
      let c = Context::new();
      let s = start_server(&c, ServerConfig::default()).await;
      acl::register(&c, acl_cfg).unwrap();
      ok_route(&s, &c, "/check");
      for (host, status) in checks {
        assert_eq!(send(&s, TestRequest::get("/check").header("host", host)).await.status, status, "host={host:?}");
      }
      c.fiber().dispose().await.unwrap();
    }

    // Trailing-dot/malformed bypasses & duplicate/comma-joined Host rejection
    let ctx_d = Context::new();
    let srv_d = start_server(&ctx_d, ServerConfig::default()).await;
    let deny_cfg = AclConfig { allowed_hosts: None, deny_hosts: vec!["admin.internal".into(), "*.restricted.internal".into(), "::1".into()] };
    acl::register(&ctx_d, deny_cfg.clone()).unwrap();
    ok_route(&srv_d, &ctx_d, "/status");
    for bypass in ["admin.internal", "admin.internal.", "admin.internal..", "admin.internal.:8080", "api.restricted.internal.", "[::1]", "[::1]:8080", "::1", "", ".", "[::1"] {
      assert!(!deny_cfg.allows_host(bypass));
      assert!(matches!(send(&srv_d, TestRequest::get("/status").header("host", bypass)).await.status, 400 | 404));
    }
    assert_eq!(send(&srv_d, TestRequest::get("/status").header("host", "public.example.com.")).await.status, 200);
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
    ctx_d.fiber().dispose().await.unwrap();

    // ACL blocks fallbacks & health routes; ServerRouteCheckEvent applies to fallbacks
    let ctx_f = Context::new();
    let srv_f = start_server(&ctx_f, ServerConfig::default()).await;
    acl::register(&ctx_f, AclConfig { allowed_hosts: Some(AllowedHosts::List(vec!["app.example".into()])), deny_hosts: vec![] }).unwrap();
    for (p, b) in [("/explicit", "explicit-ok"), ("/healthz", "health-ok"), ("/readyz", "internal-db-canary")] {
      text_route(&srv_f, &ctx_f, "GET", p, b);
    }
    srv_f.prefix_fallback(&ctx_f, "/api", Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "API_FALLBACK_CANARY"))) })), RouteOptions::new()).unwrap();
    srv_f.fallback(&ctx_f, Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "FALLBACK_CANARY"))) }))).unwrap();
    assert_eq!(inject_req(&srv_f, "GET", "/explicit", &[("host", "app.example"), ("host", "evil.example")], b"").await.0, 404);
    assert_eq!(inject_req(&srv_f, "GET", "/explicit", &[("host", "app.example"), ("host", "app.example")], b"").await.0, 404);
    for (m, p) in [("GET", "/explicit"), ("POST", "/explicit"), ("GET", "/unmatched"), ("GET", "/api/unmatched"), ("GET", "/healthz"), ("GET", "/readyz")] {
      let r = send(&srv_f, TestRequest::new(m, p).header("host", "evil.example")).await;
      assert!(r.status == 404 && r.header("allow").is_none() && !r.text().contains("CANARY") && !r.text().contains("internal-db-canary"));
    }
    for (p, exp) in [("/explicit", "explicit-ok"), ("/healthz", "health-ok"), ("/readyz", "internal-db-canary"), ("/api/unmatched", "API_FALLBACK_CANARY"), ("/unmatched", "FALLBACK_CANARY")] {
      assert_eq!(send(&srv_f, TestRequest::get(p).header("host", "app.example")).await.text(), exp);
    }
    ctx_f.fiber().dispose().await.unwrap();

    let ctx_rc = Context::new();
    let srv_rc = start_server(&ctx_rc, ServerConfig::default()).await;
    ctx_rc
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
    srv_rc.prefix_fallback(&ctx_rc, "/api", Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "api-fb"))) })), RouteOptions::new()).unwrap();
    srv_rc.fallback(&ctx_rc, Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "root-fb"))) }))).unwrap();
    assert_eq!(send_get(&srv_rc, "/api/miss").await.text(), "api-fb");
    assert_eq!(send(&srv_rc, TestRequest::get("/api/miss").header("x-skip-api", "1")).await.text(), "root-fb");
    let skipped = send(&srv_rc, TestRequest::get("/api/miss").header("x-skip-all", "1")).await;
    assert!(skipped.status == 404 && !skipped.text().contains("fb"));
    ctx_rc.fiber().dispose().await.unwrap();
  }

  // ---------------------------------------------------------------------------
  // Forwarded / TrustProxy & Serde schemas
  // ---------------------------------------------------------------------------

  #[cfg(feature = "forwarded")]
  #[test]
  fn trust_proxy_cidrs_presets_ipv4_mapped_large_o1_and_cross_crate_parity() {
    use cordis_server::forwarded::{IpRange, TrustProxyConfig};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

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
    check(&["::/0"], &[("2001:db8::1", "198.51.100.9, 2001:db8::2", "198.51.100.9"), ("198.51.100.1", "1.2.3.4", "198.51.100.1"), ("::ffff:198.51.100.1", "1.2.3.4", "198.51.100.1")]);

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
        ("::ffff:10.0.0.1", "198.51.100.9", "10.0.0.1"),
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
      (
        large.resolve_client_ip(v6_hit, Some("203.0.113.200")),
        large.resolve_client_ip(v6_miss, Some("203.0.113.200")),
        large.resolve_client_ip(v6_hit, Some("203.0.113.200, 198.18.0.1, 100.15.255.9"))
      ),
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
    use cordis_server::acl::{AclConfig, AllowedHosts};
    use cordis_server::cors::{self, CorsConfig, OriginPolicy};
    use cordis_server::forwarded::TrustProxyConfig;
    use std::net::IpAddr;

    fn assert_rt<T: serde::Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug>(val: &T) {
      assert_eq!(&serde_json::from_str::<T>(&serde_json::to_string(val).unwrap()).unwrap(), val);
      assert_eq!(&postcard::from_bytes::<T>(&postcard::to_allocvec(val).unwrap()).unwrap(), val);
    }

    let acl_none = AclConfig { allowed_hosts: None, deny_hosts: vec![] };
    let acl_any = AclConfig { allowed_hosts: Some(AllowedHosts::Any), deny_hosts: vec!["bad.example".into()] };
    let acl_list = AclConfig {
      allowed_hosts: Some(AllowedHosts::List(vec!["api.example.com".into(), "*.svc.example.com.".into(), "[2001:0db8::1]:8443".into(), "127.0.0.1:3000".into()])),
      deny_hosts: vec!["admin.svc.example.com".into(), "*.blocked.svc.example.com".into()],
    };
    for c in [&acl_none, &acl_any, &acl_list] {
      assert_rt(c);
    }
    assert_ne!(serde_json::to_string(&acl_none.allowed_hosts).unwrap(), serde_json::to_string(&acl_any.allowed_hosts).unwrap());
    let acl_m = acl_list.compile();
    for (h, ok) in [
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
      assert_eq!(acl_m.allows_host(h), ok);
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

    let cors_cfg = CorsConfig { origin: OriginPolicy::Reflect, credentials: true, ..CorsConfig::default() };
    assert_rt(&cors_cfg);
    let cors_bin: CorsConfig = postcard::from_bytes(&postcard::to_allocvec(&cors_cfg).unwrap()).unwrap();
    let ctx = Context::new();
    let server = start_server(&ctx, ServerConfig::default()).await;
    cors::register(&ctx, cors_bin).unwrap();
    ok_route(&server, &ctx, "/reflect");
    let r = send(&server, TestRequest::get("/reflect").header("origin", "https://browser.example")).await;
    assert_eq!((r.status, r.header("access-control-allow-origin").as_deref(), r.header("access-control-allow-credentials").as_deref()), (200, Some("https://browser.example"), Some("true")));
    ctx.fiber().dispose().await.unwrap();
  }

  // ---------------------------------------------------------------------------
  // Rate Limit & Forwarded XFF Hardening
  // ---------------------------------------------------------------------------

  #[cfg(feature = "rate-limit")]
  #[tokio::test]
  async fn rate_limit_quota_o1_slab_eviction_and_expiry() {
    use cordis_server::rate_limit::{self, RateLimitConfig, RateLimitStore};
    use std::time::Instant;

    let ctx = Context::new();
    let server = start_server(&ctx, ServerConfig::default()).await;
    rate_limit::register(&ctx, RateLimitConfig { max: 2, window_ms: 60_000, ..RateLimitConfig::default() }).unwrap();
    ok_route(&server, &ctx, "/rl");
    assert_eq!((send_get(&server, "/rl").await.status, send_get(&server, "/rl").await.header("x-ratelimit-remaining").as_deref()), (200, Some("0")));
    let r3 = send_get(&server, "/rl").await;
    assert_eq!((r3.status, r3.headers().has("retry-after")), (429, true));
    ctx.fiber().dispose().await.unwrap();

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
    use cordis_server::rate_limit::{self, RateLimitConfig, RateLimitResult, RateLimitStore};
    use std::time::Instant;

    let cfg = RateLimitConfig { max: 0, window_ms: 5_000, add_headers: true, ..RateLimitConfig::default() };
    let store = RateLimitStore::new(&cfg);
    let now = Instant::now();
    let expected = RateLimitResult { allowed: false, limit: 0, remaining: 0, reset_secs: 5 };
    assert_eq!(store.check_at("client-a", now), expected);
    assert_eq!(store.check_at("client-a", now + Duration::from_secs(10)), expected);
    assert_eq!(store.check("client-b"), expected);

    // Middleware with add_headers=true denies all requests with 429 and rate-limit headers.
    let ctx = Context::new();
    let server = start_server(&ctx, ServerConfig::default()).await;
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_c = Arc::clone(&hits);
    rate_limit::register(&ctx, cfg).unwrap();
    server
      .get_async(&ctx, "/zero", move |_req, res| {
        let hits = Arc::clone(&hits_c);
        async move {
          hits.fetch_add(1, Ordering::SeqCst);
          res.text("should-not-run");
          Ok(())
        }
      })
      .unwrap();
    for _ in 0..3 {
      let resp = send_get(&server, "/zero").await;
      assert_eq!(resp.status, 429);
      assert_eq!(resp.header("x-ratelimit-limit").as_deref(), Some("0"));
      assert_eq!(resp.header("x-ratelimit-remaining").as_deref(), Some("0"));
      assert_eq!(resp.header("retry-after").as_deref(), Some("5"));
    }
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    ctx.fiber().dispose().await.unwrap();

    // Middleware with add_headers=false also denies all requests without rate-limit headers.
    let ctx2 = Context::new();
    let server2 = start_server(&ctx2, ServerConfig::default()).await;
    rate_limit::register(&ctx2, RateLimitConfig { max: 0, window_ms: 5_000, add_headers: false, ..RateLimitConfig::default() }).unwrap();
    ok_route(&server2, &ctx2, "/zero-no-hdr");
    let resp = send_get(&server2, "/zero-no-hdr").await;
    assert_eq!(resp.status, 429);
    assert!(!resp.headers().has("x-ratelimit-limit") && !resp.headers().has("retry-after"));
    ctx2.fiber().dispose().await.unwrap();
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

    let ctx = Context::new();
    let server = start_server(&ctx, ServerConfig::default()).await;
    rate_limit::register(&ctx, RateLimitConfig { max: 8, window_ms: 60_000, max_keys: 64, ..RateLimitConfig::default() }).unwrap();
    ok_route(&server, &ctx, "/burst");
    let resps = join_all((0..24).map(|_| {
      let s = server.clone();
      async move { send_get(&s, "/burst").await }
    }))
    .await;
    assert_eq!((resps.iter().filter(|r| r.status == 200).count(), resps.iter().filter(|r| r.status == 429).count()), (8, 16));
    assert!(resps.iter().filter(|r| r.status == 429).all(|r| r.headers().has("retry-after") && r.header("x-ratelimit-remaining").as_deref() == Some("0")));
    ctx.fiber().dispose().await.unwrap();
  }

  #[cfg(all(feature = "forwarded", feature = "rate-limit"))]
  #[tokio::test]
  async fn forwarded_malformed_xff_and_ipv6_tokens_stop_traversal_and_prevent_rate_limit_bypass() {
    use cordis_server::forwarded::{TrustProxyConfig, parse_ip};
    use cordis_server::rate_limit::{self, RateLimitConfig};
    use std::net::IpAddr;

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
      let ctx = Context::new();
      let server = start_server(&ctx, ServerConfig::default()).await;
      rate_limit::register(&ctx, RateLimitConfig { max: 2, window_ms: 60_000, trust_proxy: tp, ..RateLimitConfig::default() }).unwrap();
      ok_route(&server, &ctx, "/lim");
      for &(xff, status, rem) in checks {
        let r = send(&server, TestRequest::get("/lim").header("x-forwarded-for", xff)).await;
        assert_eq!((r.status, r.header("x-ratelimit-remaining").as_deref()), (status, rem), "xff={xff}");
      }
      ctx.fiber().dispose().await.unwrap();
    }
  }

  // ---------------------------------------------------------------------------
  // Connection & Slowloris Hardening + TLS & mTLS
  // ---------------------------------------------------------------------------

  #[tokio::test]
  async fn slowloris_timeout_and_http1_max_connections() {
    let ctx1 = Context::new();
    let srv1 = start_server(&ctx1, ServerConfig { workers: Some(1), client_request_timeout_ms: 1000, ..ServerConfig::default() }).await;
    ok_route(&srv1, &ctx1, "/slow");
    let mut stream = open_raw(&srv1, b"GET /slow HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Slow: ").await;
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut raw)).await.expect("slowloris timeout").unwrap();
    let text = String::from_utf8_lossy(&raw);
    assert!(!text.contains("200 OK") && (text.is_empty() || text.starts_with("HTTP/1.1 408")));
    ctx1.fiber().dispose().await.unwrap();

    let ctx2 = Context::new();
    let srv2 = start_server(&ctx2, ServerConfig { workers: Some(1), max_connections: 1, ..ServerConfig::default() }).await;
    let (entered, release) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    let (e_h, r_h) = (Arc::clone(&entered), Arc::clone(&release));
    srv2
      .get_async(&ctx2, "/hold", move |_, res| {
        let (e, r) = (Arc::clone(&e_h), Arc::clone(&r_h));
        async move {
          e.notify_one();
          r.notified().await;
          res.text("held-ok");
          Ok(())
        }
      })
      .unwrap();
    text_route(&srv2, &ctx2, "GET", "/fast", "fast-ok");

    let hold_srv = srv2.clone();
    let hold_task = tokio::spawn(async move { send_get(&hold_srv, "/hold").await });
    tokio::time::timeout(Duration::from_secs(2), entered.notified()).await.expect("first entered");

    let mut second = open_raw_get(&srv2, "/fast").await;
    assert!(tokio::time::timeout(Duration::from_millis(250), second.read(&mut [0u8; 64])).await.is_err());

    release.notify_one();
    let hold_resp = hold_task.await.unwrap();
    assert_eq!((hold_resp.status, hold_resp.text().as_str()), (200, "held-ok"));
    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), second.read_to_end(&mut rest)).await.expect("second completes").unwrap();
    let st = String::from_utf8_lossy(&rest);
    assert!(st.starts_with("HTTP/1.1 200") && st.ends_with("fast-ok"));
    ctx2.fiber().dispose().await.unwrap();
  }

  #[cfg(feature = "tls")]
  #[tokio::test]
  async fn tls_config_validation_and_live_mtls_matrix() {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cfg = ServerTlsConfig::from_pem(cert.cert.pem().into_bytes(), cert.signing_key.serialize_pem().into_bytes());
    assert!(build_ntex_tls_server_config(&cfg).is_ok());
    let other = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    assert!(build_ntex_tls_server_config(&ServerTlsConfig::from_pem(cert.cert.pem().into_bytes(), other.signing_key.serialize_pem().into_bytes())).is_err());
    assert!(
      build_ntex_tls_server_config(&ServerTlsConfig { cert_chain_der: vec![cert.cert.der().to_vec()], private_key_der: Some(other.signing_key.serialize_der()), ..ServerTlsConfig::default() })
        .is_err()
    );
    let mut bad_mtls = cfg.clone();
    bad_mtls.require_client_cert = true;
    assert!(build_ntex_tls_server_config(&bad_mtls).is_err() && build_ntex_tls_server_config(&ServerTlsConfig::default()).is_err());

    let (ca, trusted_issuer) = generate_ca("Cordis Trusted Test CA");
    let (_, rogue_issuer) = generate_ca("Cordis Untrusted Rogue CA");
    let srv_cert = generate_leaf(vec!["localhost".into(), "127.0.0.1".into()], "localhost", ExtendedKeyUsagePurpose::ServerAuth, &trusted_issuer);
    let good_cli = generate_leaf(vec!["client.cordis.test".into()], "trusted-client", ExtendedKeyUsagePurpose::ClientAuth, &trusted_issuer);
    let bad_cli = generate_leaf(vec!["rogue.cordis.test".into()], "untrusted-client", ExtendedKeyUsagePurpose::ClientAuth, &rogue_issuer);

    let send_tls = |port: u16, tls_cfg: HttpTlsConfig| async move {
      run_tls_client(tls_cfg, vec![b"h2".to_vec(), b"http/1.1".to_vec()], "mtls-test-client", move |client| async move {
        let resp = client.request(Method::GET, format!("https://localhost:{port}/whoami")).send().await.map_err(|e| e.to_string())?;
        Ok::<_, String>((resp.status().as_u16(), String::from_utf8_lossy(&resp.body().await.map_err(|e| e.to_string())?).into_owned()))
      })
      .await?
    };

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
      server
        .get_async(&ctx, "/whoami", |req, res| async move {
          res.text(format!("peer={}", req.remote_addr().unwrap_or("none")));
          Ok(())
        })
        .unwrap();

      let base = || HttpTlsConfig::new().with_webpki_roots(false).with_custom_ca_pem(ca.cert_pem.clone());
      let (st, body) = send_tls(port, base().with_client_identity_pem(good_cli.cert_pem.clone(), good_cli.key_pem.clone())).await.expect("valid PEM client");
      assert!(st == 200 && (body == "peer=127.0.0.1" || body == "peer=::1"));
      assert_eq!(send_tls(port, base().with_client_identity_der(vec![good_cli.cert_der.clone()], good_cli.key_der.clone())).await.expect("valid DER client").0, 200);
      let no_cert = send_tls(port, base()).await;
      if require_client_cert {
        assert!(no_cert.is_err());
      } else {
        assert_eq!(no_cert.unwrap().0, 200);
      }
      assert!(send_tls(port, base().with_client_identity_pem(bad_cli.cert_pem.clone(), bad_cli.key_pem.clone())).await.is_err());
      ctx.fiber().dispose().await.unwrap();
    }
  }

  // ---------------------------------------------------------------------------
  // RouteGroup, RouteHooks, RouteChain & Global Hooks
  // ---------------------------------------------------------------------------

  #[tokio::test]
  async fn route_group_hooks_wrapping_indexed_dispatch_and_errors() {
    let ctx = Context::new();
    let server = start_server(&ctx, ServerConfig { compression: CompressionConfig::disabled(), ..ServerConfig::default() }).await;
    let (trace, hits) = (Arc::new(Mutex::new(Vec::<String>::new())), Arc::new(AtomicUsize::new(0)));
    text_route(&server, &ctx, "GET", "/public", "public");

    // 1. Nested RouteGroup + wrap + middleware + route_hooks + recovery + short-circuit + fallback
    let (t1, t2, t3, t4, t5, t6, h1) = (Arc::clone(&trace), Arc::clone(&trace), Arc::clone(&trace), Arc::clone(&trace), Arc::clone(&trace), Arc::clone(&trace), Arc::clone(&hits));
    let api = server
      .group(&ctx, "/api")
      .pre_handler(move |_, _| {
        let t = Arc::clone(&t1);
        async move {
          t.lock().unwrap().push("pre".into());
          Ok(None)
        }
      })
      .wrap(move |req, res, next| {
        let t = Arc::clone(&t2);
        async move {
          let tag = format!("outer:{}", req.path());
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
          res.set_header("x-outer-tag", tag);
          t.lock().unwrap().push("outer:after".into());
          Ok(out)
        }
      })
      .on_send(move |_, res| {
        let t = Arc::clone(&t3);
        async move {
          res.set_header("x-on-send", "ran");
          t.lock().unwrap().push("on_send".into());
          Ok(())
        }
      });
    let v1 = api.group("/v1").middleware(async_middleware(move |_, res, next| {
      let t = Arc::clone(&t4);
      async move {
        t.lock().unwrap().push("child:before".into());
        let out = next().await?;
        res.set_header("x-child-mw", "1");
        t.lock().unwrap().push("child:after".into());
        Ok(out)
      }
    }));
    let rh = RouteHooks::new().wrap(move |_, res, next| {
      let t = Arc::clone(&t5);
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
        let (t, h) = (Arc::clone(&t6), Arc::clone(&h1));
        async move {
          h.fetch_add(1, Ordering::SeqCst);
          t.lock().unwrap().push("handler".into());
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
      trace.lock().unwrap().clear();
      let r = send(&server, req).await;
      assert_eq!(
        (r.status(), r.text().as_str(), r.header("x-outer-tag").as_deref(), r.header("x-child-mw").as_deref(), r.header("x-route-mw").as_deref(), r.header("x-on-send").as_deref()),
        (status, body, outer, child, rmw, os)
      );
      if let Some(t) = exp_t {
        assert_eq!(*trace.lock().unwrap(), t);
      }
      if let Some(h) = exp_h {
        assert_eq!(hits.load(Ordering::SeqCst), h);
      }
    }

    // 2. Indexed dispatch: 4-deep middleware + double-next + pre_handler/on_send short-circuit/errors
    let mut mw_g = server.group(&ctx, "/mw-only");
    for idx in 0..4usize {
      let t = Arc::clone(&trace);
      mw_g = mw_g.wrap(move |req, res, next| {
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
    let tl = Arc::clone(&trace);
    mw_g
      .get_async("/hit", move |_, res| {
        let t = Arc::clone(&tl);
        async move {
          t.lock().unwrap().push("leaf".into());
          res.text("mw-only-ok");
          Ok(())
        }
      })
      .unwrap();

    trace.lock().unwrap().clear();
    let (st, h, body) = inject_get(&server, "/mw-only/hit").await;
    assert!(st == 200 && body == b"mw-only-ok" && (0..4).all(|i| h.get(&format!("x-m{i}")).as_deref() == Some("1")));
    assert_eq!(*trace.lock().unwrap(), vec!["m0:in", "m1:in", "m2:in", "m3:in", "leaf", "m3:out", "m2:out", "m1:out", "m0:out"]);
    trace.lock().unwrap().clear();
    assert_eq!(inject_req(&server, "GET", "/mw-only/hit", &[("x-double-next", "1")], b"").await.0, 200);
    assert_eq!(trace.lock().unwrap().iter().filter(|s| s.as_str() == "leaf").count(), 2);

    // 3. Unboxed async pre_handler / on_send on group + route_hooks: ordering, short-circuit, errors
    let (tp1, tp2, tm, ts1, ts2, th, tfb) = (Arc::clone(&trace), Arc::clone(&trace), Arc::clone(&trace), Arc::clone(&trace), Arc::clone(&trace), Arc::clone(&trace), Arc::clone(&trace));
    let hooked = server
      .group(&ctx, "/hooked")
      .pre_handler(move |req, res| {
        let t = Arc::clone(&tp1);
        async move {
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
        }
      })
      .pre_handler(move |_, _| {
        let t = Arc::clone(&tp2);
        async move {
          t.lock().unwrap().push("pre2".into());
          Ok(None)
        }
      })
      .wrap(move |req, _, next| {
        let t = Arc::clone(&tm);
        async move {
          t.lock().unwrap().push("mw".into());
          if req.header("x-mw-err").as_deref() == Some("1") {
            return Err(HttpError::new(502, Some("mw-err")).into());
          }
          next().await
        }
      })
      .on_send(move |req, res| {
        let t = Arc::clone(&ts1);
        async move {
          res.set_header("x-s1", "1");
          t.lock().unwrap().push("send1".into());
          if req.header("x-fail-send").as_deref() == Some("1") {
            return Err(ServerError::internal("send-boom"));
          }
          Ok(())
        }
      });
    let r_hooks = RouteHooks::new().on_send(move |_, res| {
      let t = Arc::clone(&ts2);
      async move {
        res.set_header("x-s2", "1");
        t.lock().unwrap().push("send2".into());
        Ok(())
      }
    });
    hooked
      .register_http_with_hooks(
        "GET",
        "/ok",
        async_handler(move |_, res| {
          let t = Arc::clone(&th);
          async move {
            t.lock().unwrap().push("handler".into());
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
        let t = Arc::clone(&tfb);
        async move {
          t.lock().unwrap().push("fallback".into());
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
      trace.lock().unwrap().clear();
      let (st, rh, body) = inject_req(&server, "GET", path, hdrs_in, b"").await;
      assert_eq!(st, status, "path={path} hdrs={hdrs_in:?}");
      if let Some(b) = exp_body {
        assert_eq!(String::from_utf8_lossy(&body), b);
      }
      if exp_trace.contains(&"send2") {
        assert_eq!((rh.get("x-s1").as_deref(), rh.get("x-s2").as_deref()), (Some("1"), Some("1")));
      }
      assert_eq!(*trace.lock().unwrap(), exp_trace);
    }
    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn server_global_hooks_and_on_error_lifecycle() {
    let (ctx, server) = in_mem(ServerConfig::default());
    let trace = Arc::new(Mutex::new(Vec::<String>::new()));

    let child = Context::new();
    let t = Arc::clone(&trace);
    let pre_h = server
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
    let _mw_h = server
      .middleware(
        &child,
        async_middleware(move |req, _, next| {
          let t = Arc::clone(&t);
          async move {
            t.lock().unwrap().push("mw1:before".into());
            if req.path() == "/short-mw" {
              return Ok(Some(HttpResponseData::new(403, bytes::Bytes::from_static(b"blocked-by-mw"))));
            }
            let out = next().await;
            t.lock().unwrap().push("mw1:after".into());
            out
          }
        }),
      )
      .unwrap();
    let t = Arc::clone(&trace);
    let _wrap_h = server
      .wrap(&child, move |_, _, next| {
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
    let _send_h = server
      .on_send(&child, move |_, res| {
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
      .get_async(&ctx, "/ok", move |_, res| {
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
        async_handler(move |_, res| {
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

    for &(m, p, st, exp) in &[
      ("GET", "/ok", 200u16, &["pre1:/ok", "mw1:before", "wrap2:before", "handler", "wrap2:after", "mw1:after", "on_send"][..]),
      ("GET", "/fb/any", 200, &["pre1:/fb/any", "mw1:before", "wrap2:before", "fallback", "wrap2:after", "mw1:after", "on_send"]),
      ("GET", "/missing", 404, &["pre1:/missing", "mw1:before", "wrap2:before", "wrap2:after", "mw1:after", "on_send"]),
      ("POST", "/ok", 405, &["pre1:/ok", "mw1:before", "wrap2:before", "wrap2:after", "mw1:after", "on_send"]),
      ("GET", "/short-pre", 401, &["pre1:/short-pre", "on_send"]),
      ("GET", "/short-mw", 403, &["pre1:/short-mw", "mw1:before", "on_send"]),
    ] {
      trace.lock().unwrap().clear();
      let r = server.inject(Request::new(m, p, Headers::new(), None, BodyLimit::default())).await;
      assert_eq!((r.status, r.headers.get("x-global-send").as_deref()), (st, Some("1")));
      assert_eq!(*trace.lock().unwrap(), exp);
    }

    pre_h.dispose();
    trace.lock().unwrap().clear();
    assert_eq!(server.inject(Request::new("GET", "/ok", Headers::new(), None, BodyLimit::default())).await.status, 200);
    assert_eq!(*trace.lock().unwrap(), vec!["mw1:before", "wrap2:before", "handler", "wrap2:after", "mw1:after", "on_send"]);

    child.fiber().dispose().await.unwrap();
    trace.lock().unwrap().clear();
    let after = server.inject(Request::new("GET", "/ok", Headers::new(), None, BodyLimit::default())).await;
    assert_eq!((after.status, after.headers.get("x-global-send")), (200, None));
    assert_eq!(*trace.lock().unwrap(), vec!["handler"]);

    // Global on_error: routes, 404, 405, panics, passthrough, and fiber disposal
    let err_status = |e: &ServerError| match e {
      ServerError::Http(h) => h.status,
      _ => 500,
    };
    let seen = Arc::new(Mutex::new(Vec::<String>::new()));
    server.get_async(&ctx, "/err", |_, _| async move { Err(ServerError::bad_request("bad input").with_code("BAD_IN")) }).unwrap();
    server.get_async(&ctx, "/panic", |_, _| async move { panic!("boom-panic") }).unwrap();
    server.get_async(&ctx, "/passthrough", |_, _| async move { Err(ServerError::not_found("let default format")) }).unwrap();

    let err_child = Context::new();
    let s1 = Arc::clone(&seen);
    let _h1 = server
      .on_error(&err_child, move |err, req, _| {
        let s = Arc::clone(&s1);
        async move {
          s.lock().unwrap().push(format!("h1:{}:{}", req.path(), err_status(&err)));
          Ok(())
        }
      })
      .unwrap();
    let s2 = Arc::clone(&seen);
    let _h2 = server
      .on_error(&err_child, move |err, req, res| {
        let s = Arc::clone(&s2);
        async move {
          let code = err_status(&err);
          s.lock().unwrap().push(format!("h2:{}:{code}", req.path()));
          if req.path() != "/passthrough" {
            res.status(code).set_header("x-custom-err", "yes").text(format!("handled:{code}"));
          }
          Ok(())
        }
      })
      .unwrap();
    let s3 = Arc::clone(&seen);
    let _h3 = server
      .on_error(&err_child, move |_, req, _| {
        let s = Arc::clone(&s3);
        async move {
          s.lock().unwrap().push(format!("h3:{}", req.path()));
          Ok(())
        }
      })
      .unwrap();

    for (m, p, st) in [("GET", "/err", 400), ("GET", "/missing", 404), ("POST", "/err", 405), ("GET", "/panic", 500)] {
      seen.lock().unwrap().clear();
      let (got_st, h, body) = inject_req(&server, m, p, &[], b"").await;
      assert_eq!((got_st, h.get("x-custom-err").as_deref(), String::from_utf8(body).unwrap()), (st, Some("yes"), format!("handled:{st}")));
      assert_eq!(*seen.lock().unwrap(), vec![format!("h1:{p}:{st}"), format!("h2:{p}:{st}")]);
    }
    seen.lock().unwrap().clear();
    let (pt_st, pt_h, _) = inject_get(&server, "/passthrough").await;
    assert_eq!((pt_st, pt_h.get("content-type").as_deref()), (404, Some("application/json")));
    assert_eq!(*seen.lock().unwrap(), vec!["h1:/passthrough:404", "h2:/passthrough:404", "h3:/passthrough"]);

    err_child.fiber().dispose().await.unwrap();
    seen.lock().unwrap().clear();
    let (af_st, af_h, _) = inject_get(&server, "/err").await;
    assert_eq!((af_st, af_h.get("content-type").as_deref(), af_h.get("x-custom-err")), (400, Some("application/json"), None));
    assert!(seen.lock().unwrap().is_empty());
    ctx.fiber().dispose().await.unwrap();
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

    let ctx = Context::new();
    let server = start_server(&ctx, ServerConfig::default()).await;
    let set_all = |res: &cordis_server::Response| {
      for (k, v) in [
        ("access-control-allow-origin", "https://app.example"),
        ("access-control-allow-credentials", "true"),
        ("access-control-expose-headers", "x-exposed"),
        ("access-control-allow-methods", "GET, POST"),
        ("access-control-allow-headers", "authorization"),
        ("access-control-max-age", "600"),
        ("vary", "Origin"),
        ("cache-control", "public, max-age=3600"),
        ("set-cookie", "session=leaked; Path=/; HttpOnly"),
        ("location", "https://evil.example/redirect"),
        ("content-disposition", "attachment; filename=\"secret.txt\""),
        ("expires", "Wed, 21 Oct 2026 07:28:00 GMT"),
        ("pragma", "cache"),
        ("x-handler-secret", "nope"),
      ] {
        res.set_header(k, v);
      }
    };
    server
      .get_async(&ctx, "/err-4xx", move |_, res| async move {
        set_all(&res);
        Err(HttpError::new(429, Some("slow down")).with_header("retry-after", "30").with_header("www-authenticate", "Bearer").into())
      })
      .unwrap();
    server
      .get_async(&ctx, "/err-500", move |_, res| async move {
        set_all(&res);
        Err(ServerError::internal("boom"))
      })
      .unwrap();
    server
      .get_async(&ctx, "/err-panic", move |_, res| async move {
        set_all(&res);
        panic!("handler panic")
      })
      .unwrap();
    server.get_async(&ctx, "/teapot", |_, _| async { Err(ServerError::http(418, "short and stout").with_code("TEAPOT").with_header("x-tea", "oolong")) }).unwrap();
    server.get_async(&ctx, "/internal-secret", |_, _| async { Err(ServerError::internal("db-password-leak").with_code("DB_FAIL").with_header("x-leak", "nope")) }).unwrap();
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
        assert!(matches!(req.header("x-single"), Some(Cow::Borrowed("one"))));
        assert!(matches!(req.header("x-multi"), Some(Cow::Owned(ref s)) if s == "a, b"));
        assert_eq!((req.header_first("x-multi"), req.header("x-absent"), req.header_first("x-absent")), (Some("a"), None, None));
        let p: ItemParams = req.params_as()?;
        assert_eq!(req.param("id"), Some("42"));
        res.text(format!("{}:{}:{}", p.id, p.flag, p.tag));
        Ok(())
      })
      .unwrap();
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

    for (path, status) in [("/err-4xx", 429), ("/err-500", 500), ("/err-panic", 500)] {
      let r = send_get(&server, path).await;
      assert_eq!(r.status, status);
      for (k, v) in [
        ("access-control-allow-origin", "https://app.example"),
        ("access-control-allow-credentials", "true"),
        ("access-control-expose-headers", "x-exposed"),
        ("access-control-allow-methods", "GET, POST"),
        ("access-control-allow-headers", "authorization"),
        ("access-control-max-age", "600"),
        ("vary", "Origin"),
        ("x-content-type-options", "nosniff"),
      ] {
        assert_eq!(r.header(k).as_deref(), Some(v));
      }
      assert!(r.headers().has("x-request-id"));
      for stripped in ["cache-control", "set-cookie", "location", "content-disposition", "expires", "pragma", "x-handler-secret"] {
        assert_eq!(r.header(stripped), None);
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
    ctx.fiber().dispose().await.unwrap();
  }

  #[cfg(feature = "ssr")]
  #[tokio::test]
  async fn ssr_csp_nonce_rejects_malformed_and_injection_values() {
    use cordis_ssr::{RenderOptions, h};

    let ctx = Context::new();
    let server = start_server(&ctx, ServerConfig::default()).await;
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
      server
        .get_async(&ctx, format!("/csp-buf/{name}"), move |_, res| {
          let mut o = RenderOptions::new();
          o.nonce = Some(bad.into());
          async move {
            res.set_html_with_options("<p>hi</p>", &o);
            Ok(())
          }
        })
        .unwrap();
      server
        .get_async(&ctx, format!("/csp-stream/{name}"), move |_, res| {
          let mut o = RenderOptions::new();
          o.nonce = Some(bad.into());
          async move {
            res.set_html_stream_with_options(h("p").text("hi"), o);
            Ok(())
          }
        })
        .unwrap();
    }
    server
      .get_async(&ctx, "/csp-valid", |_, res| {
        let mut o = RenderOptions::new();
        o.nonce = Some("validNonce_123-abc".into());
        async move {
          res.set_html_with_options("<p>ok</p>", &o);
          Ok(())
        }
      })
      .unwrap();

    for &(name, _) in &bad_nonces {
      for path in [format!("/csp-buf/{name}"), format!("/csp-stream/{name}")] {
        let r = send_get(&server, &path).await;
        assert_eq!((r.status, r.header("content-security-policy"), r.header("x-injected")), (200, None, None), "path={path}");
      }
    }
    let valid = send_get(&server, "/csp-valid").await;
    assert_eq!((valid.status, valid.header("content-security-policy").as_deref()), (200, Some("script-src 'nonce-validNonce_123-abc'")));
    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn incremental_route_table_bulk_1000_register_dispose_order_and_405() {
    let (ctx, server) = in_mem(ServerConfig { compression: CompressionConfig::disabled(), ..ServerConfig::default() });
    let exact: Vec<_> = (0..600usize)
      .map(|i| {
        let b = format!("exact-{i}");
        server
          .get_async(&ctx, format!("/exact/{i}"), move |_, res| {
            let b = b.clone();
            async move {
              res.text(b);
              Ok(())
            }
          })
          .unwrap()
      })
      .collect();
    let dyn_h: Vec<_> = (0..400usize)
      .map(|i| {
        server
          .post_async(&ctx, format!("/dyn/{i}/:item/sub"), move |req, res| async move {
            res.text(format!("dyn-{i}:{}", req.param("item").unwrap_or_default()));
            Ok(())
          })
          .unwrap()
      })
      .collect();
    let h1 = server
      .get_async(&ctx, "/order/fixed", |_, res| async move {
        res.text("first");
        Ok(())
      })
      .unwrap();
    let h2 = server
      .get_async(&ctx, "/order/:slug", |req, res| async move {
        res.text(format!("second:{}", req.param("slug").unwrap_or_default()));
        Ok(())
      })
      .unwrap();
    assert_eq!(server.routes().len(), 1002);

    assert_eq!((inject_get(&server, "/exact/599").await.0, String::from_utf8(inject_get(&server, "/exact/599").await.2).unwrap()), (200, "exact-599".into()));
    let (s, h, _) = inject_req(&server, "DELETE", "/exact/42", &[], b"").await;
    assert_eq!((s, h.get("allow").as_deref()), (405, Some("GET, HEAD")));
    let (s, _, b) = inject_req(&server, "POST", "/dyn/399/abc/sub", &[], b"").await;
    assert_eq!((s, String::from_utf8(b).unwrap()), (200, "dyn-399:abc".into()));
    let (s, h, _) = inject_get(&server, "/dyn/399/abc/sub").await;
    assert_eq!((s, h.get("allow").as_deref()), (405, Some("POST")));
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
    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn deferred_ntex_body_skips_payload_pump_and_typed_app_state() {
    #[derive(Debug, PartialEq, Eq)]
    struct AppTag(String);
    #[derive(Debug)]
    struct HitCounter(AtomicUsize);

    let ctx = Context::new();
    let server = start_server(&ctx, ServerConfig { compression: CompressionConfig::disabled(), ..ServerConfig::default() }).await;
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
    let echo = send(&server, TestRequest::post("/echo").body(b"lazy-body-ok".to_vec())).await;
    assert_eq!((echo.status, echo.body()), (200, &b"lazy-body-ok"[..]));

    // Typed app state + per-request ext isolation
    assert!(!server.has_state::<AppTag>() && server.state::<AppTag>().is_none() && server.remove_state::<AppTag>().is_none());
    server.with_state(AppTag("v1".into())).with_state(HitCounter(AtomicUsize::new(0)));
    assert!(server.has_state::<AppTag>() && server.has_state::<HitCounter>() && server.state::<AppTag>().unwrap().0 == "v1");
    assert_eq!(server.set_state(AppTag("v2".into())).unwrap().0, "v1");

    server
      .get_async(&ctx, "/state", |req, res| async move {
        let had_ext = req.has_ext::<AppTag>();
        req.insert_ext(AppTag("per-req".into()));
        let st = req.state::<AppTag>().map(|t| t.0.clone()).unwrap_or_default();
        let ex = req.ext::<AppTag>().map(|t| t.0.clone()).unwrap_or_default();
        let hits = req.state::<HitCounter>().map(|c| c.0.fetch_add(1, Ordering::SeqCst) + 1).unwrap_or(0);
        res.text(format!("state={st};ext={ex};had_ext={had_ext};has_state={};hits={hits}", req.has_state::<AppTag>()));
        Ok(())
      })
      .unwrap();

    let body_text = |b: FinalizedBody| match b {
      FinalizedBody::Bytes(b) => String::from_utf8(b.to_vec()).unwrap(),
      _ => String::new(),
    };
    assert_eq!(body_text(server.inject(Request::new("GET", "/state", Headers::new(), None, BodyLimit::default())).await.body), "state=v2;ext=per-req;had_ext=false;has_state=true;hits=1");
    assert_eq!(send_get(&server, "/state").await.text(), "state=v2;ext=per-req;had_ext=false;has_state=true;hits=2");
    assert_eq!(server.remove_state::<AppTag>().unwrap().0, "v2");
    assert_eq!(body_text(server.inject(Request::new("GET", "/state", Headers::new(), None, BodyLimit::default())).await.body), "state=;ext=per-req;had_ext=false;has_state=false;hits=3");
    assert!(server.remove_state::<HitCounter>().is_some() && !server.has_state::<HitCounter>());
    assert_eq!(body_text(server.inject(Request::new("GET", "/state", Headers::new(), None, BodyLimit::default())).await.body), "state=;ext=per-req;had_ext=false;has_state=false;hits=0");
    ctx.fiber().dispose().await.unwrap();
  }

  #[cfg(feature = "rate-limit")]
  #[tokio::test]
  async fn rate_limit_o1_by_exp_out_of_order_throttled_and_16_shard_saturation() {
    use cordis_server::rate_limit::{RateLimitConfig, RateLimitStore};
    use std::time::Instant;

    // Out-of-order throttling: earlier-created key A throttled AFTER later-created key B must still
    // be expired first via `by_exp` when its window elapses, preserving unexpired throttled key B.
    let store = RateLimitStore::new(&RateLimitConfig { max: 2, window_ms: 40, max_keys: 16, ..RateLimitConfig::default() });
    let t0 = Instant::now();
    // Saturate all 16 shards (cap=1 per shard) or place keys deterministically across shards:
    // Use cap=2 per shard (max_keys=32) and find two keys hashing to the same shard by probing.
    let small = RateLimitStore::new(&RateLimitConfig { max: 2, window_ms: 40, max_keys: 32, ..RateLimitConfig::default() });
    let t1 = t0 + Duration::from_millis(10);
    let t2 = t0 + Duration::from_millis(15);
    let t3 = t0 + Duration::from_millis(20);
    let t_after_a = t0 + Duration::from_millis(45);

    // Insert 128 keys at t0 (cnt=1) and 128 keys at t1 (cnt=1); throttle the t1 batch BEFORE the t0 batch.
    for i in 0..128 {
      assert!(small.check_at(&format!("a-{i}"), t0).allowed);
    }
    for i in 0..128 {
      assert!(small.check_at(&format!("b-{i}"), t1).allowed);
    }
    for i in 0..128 {
      let k = format!("b-{i}");
      let _ = small.check_at(&k, t2);
    }
    for i in 0..128 {
      let k = format!("a-{i}");
      let _ = small.check_at(&k, t3);
    }
    // At t_after_a, all t0 keys are expired while t1 keys still have 5ms remaining.
    // Checking new keys must prune expired t0 entries via by_exp in O(1) without error.
    for i in 0..64 {
      let r = small.check_at(&format!("c-{i}"), t_after_a);
      assert!(r.allowed && r.remaining == 1);
    }

    // Full 16-shard saturation churn: 50,000 requests across saturated shards with cap=1..4 per shard.
    let sat = RateLimitStore::new(&RateLimitConfig { max: 1, window_ms: 60_000, max_keys: 16 * 32, ..RateLimitConfig::default() });
    for i in 0..50_000usize {
      let k = format!("sat-{i}");
      let first = sat.check_at(&k, t0);
      let second = sat.check_at(&k, t0);
      assert!(first.allowed && first.remaining == 0 && !second.allowed && second.remaining == 0);
    }
    // Confirm store still enforces expiry cleanly after heavy saturation.
    assert!(store.check_at("after-sat", t0).allowed && store.check_at("after-sat", t0).allowed && !store.check_at("after-sat", t0).allowed);
    assert!(store.check_at("after-sat", t0 + Duration::from_millis(40)).allowed);
  }

  #[tokio::test]
  async fn ntex_hot_path_streaming_body_deep_params_accept_and_global_hook_snapshots() {
    use cordis_server::accept::negotiate_media_type;

    let ctx = Context::new();
    let server = start_server(&ctx, ServerConfig { body_limit: BodyLimit::Bytes(256 * 1024), ..ServerConfig::default() }).await;

    // 1. Dynamic radix route with 10 params (exercises ParamBuf inline[8] -> overflow Vec -> pop back)
    server
      .get_async(&ctx, "/p/:p1/:p2/:p3/:p4/:p5/:p6/:p7/:p8/:p9/:p10", |req, res| async move {
        let vals: Vec<_> = (1..=10).map(|i| req.param(&format!("p{i}")).unwrap_or("").to_owned()).collect();
        res.text(vals.join("-"));
        Ok(())
      })
      .unwrap();

    // 2. Eager (<=64KB) and streaming (>64KB) real ntex body echo + unread body early response
    server
      .post_async(&ctx, "/echo-len", |req, res| async move {
        let body = req.body_bytes().await?;
        res.text(body.len().to_string());
        Ok(())
      })
      .unwrap();
    server
      .post_async(&ctx, "/ignore-body", |_req, res| async move {
        res.text("ignored");
        Ok(())
      })
      .unwrap();

    // 3. Global hook snapshot add/remove
    let h_pre = server
      .pre_handler(&ctx, |_req, res| async move {
        res.set_header("x-snap-pre", "1");
        Ok(None)
      })
      .unwrap();
    let h_send = server
      .on_send(&ctx, |_req, res| async move {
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
      let resp = send(&server, TestRequest::post("/echo-len").body(vec![b'x'; sz])).await;
      assert_eq!((resp.status, resp.text()), (200, sz.to_string()));
    }
    let ignored = send(&server, TestRequest::post("/ignore-body").body(vec![b'y'; 128 * 1024])).await;
    assert_eq!((ignored.status, ignored.text().as_str()), (200, "ignored"));

    // Accept negotiation: parity across small (<=8) and large (>8) range counts
    let offered = &["text/html", "application/json", "application/xml", "text/plain"];
    assert_eq!(negotiate_media_type(Some("text/plain;q=0.5, application/json;q=0.9, */*;q=0.1"), offered), Some("application/json"));
    let many_ranges = "image/png;q=0.9, image/webp;q=0.8, audio/mpeg;q=0.7, video/mp4;q=0.6, font/woff2;q=0.5, application/pdf;q=0.4, text/csv;q=0.3, text/css;q=0.2, application/xml;q=0.85, text/plain;q=0.5, */*;q=0.1";
    assert_eq!(negotiate_media_type(Some(many_ranges), offered), Some("application/xml"));

    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn global_hooks_enforce_shared_request_deadline_and_preserve_route_overrides() {
    use tokio::sync::Notify;

    // 1. Stalled pre_handler times out with HTTP 408 within request_timeout_ms.
    let (ctx1, srv1) = in_mem(ServerConfig { request_timeout_ms: 40, ..ServerConfig::default() });
    srv1.pre_handler(&ctx1, |_, _| async move { std::future::pending::<Result<Option<HttpResponseData>, ServerError>>().await }).unwrap();
    srv1
      .get_async(&ctx1, "/ok", |_, res| async move {
        res.text("ok");
        Ok(())
      })
      .unwrap();
    assert_eq!(srv1.inject(Request::get("/ok")).await.status, 408);

    // 2. Stalled global middleware times out with HTTP 408 within request_timeout_ms.
    let (ctx2, srv2) = in_mem(ServerConfig { request_timeout_ms: 40, ..ServerConfig::default() });
    srv2.wrap(&ctx2, |_, _, _| async move { std::future::pending::<Result<Option<HttpResponseData>, ServerError>>().await }).unwrap();
    srv2
      .get_async(&ctx2, "/ok", |_, res| async move {
        res.text("ok");
        Ok(())
      })
      .unwrap();
    assert_eq!(srv2.inject(Request::get("/ok")).await.status, 408);

    // 3. Stalled on_send hook times out with HTTP 408 within request_timeout_ms.
    let (ctx3, srv3) = in_mem(ServerConfig { request_timeout_ms: 40, ..ServerConfig::default() });
    srv3.on_send(&ctx3, |_, _| async move { std::future::pending::<Result<(), ServerError>>().await }).unwrap();
    srv3
      .get_async(&ctx3, "/ok", |_, res| async move {
        res.text("ok");
        Ok(())
      })
      .unwrap();
    assert_eq!(srv3.inject(Request::get("/ok")).await.status, 408);

    // 4. Explicit per-route timeout_ms override is honored (both longer and 0=disabled) even with global hooks,
    //    while outer global hooks remain strictly bounded by request_timeout_ms.
    let (ctx4, srv4) = in_mem(ServerConfig { request_timeout_ms: 40, ..ServerConfig::default() });
    let release_long = Arc::new(Notify::new());
    let release_dis = Arc::new(Notify::new());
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
        next().await
      })
      .unwrap();
    srv4
      .on_send(&ctx4, |_, res| async move {
        res.set_header("x-global-send", "1");
        Ok(())
      })
      .unwrap();
    srv4
      .get_async(&ctx4, "/default-stall", |_, _| async move {
        std::future::pending::<()>().await;
        Ok(())
      })
      .unwrap();
    let rel_long_c = Arc::clone(&release_long);
    srv4
      .on_with_options(&ctx4, "GET", "/override-long", RouteOptions::new().with_timeout_ms(2_000), move |_, res| {
        let n = Arc::clone(&rel_long_c);
        async move {
          n.notified().await;
          res.text("long-ok");
          Ok(())
        }
      })
      .unwrap();
    let rel_dis_c = Arc::clone(&release_dis);
    srv4
      .on_with_options(&ctx4, "GET", "/override-disabled", RouteOptions::new().with_timeout_ms(0), move |_, res| {
        let n = Arc::clone(&rel_dis_c);
        async move {
          n.notified().await;
          res.text("unlimited-ok");
          Ok(())
        }
      })
      .unwrap();
    srv4
      .on_with_options(&ctx4, "GET", "/slow-pre", RouteOptions::new().with_timeout_ms(2_000), |_, res| async move {
        res.text("unreachable");
        Ok(())
      })
      .unwrap();

    // Start both override requests, wait for /default-stall to hit the 40ms global timeout, then release them.
    let (s_long, s_dis) = (srv4.clone(), srv4.clone());
    let h_long = tokio::spawn(async move { s_long.inject(Request::get("/override-long")).await });
    let h_dis = tokio::spawn(async move { s_dis.inject(Request::get("/override-disabled")).await });
    assert_eq!(srv4.inject(Request::get("/default-stall")).await.status, 408);
    release_long.notify_one();
    release_dis.notify_one();

    let r_long = h_long.await.unwrap();
    assert_eq!((r_long.status, r_long.headers.get("x-global-mw").as_deref(), r_long.headers.get("x-global-send").as_deref()), (200, Some("1"), Some("1")));
    assert_eq!(r_long.into_text().await.unwrap(), "long-ok");

    let r_dis = h_dis.await.unwrap();
    assert_eq!((r_dis.status, r_dis.headers.get("x-global-send").as_deref()), (200, Some("1")));
    assert_eq!(r_dis.into_text().await.unwrap(), "unlimited-ok");

    // Global pre_handler stalling still times out at 40ms even though route sets timeout_ms=2000.
    assert_eq!(srv4.inject(Request::get("/slow-pre")).await.status, 408);
  }

  #[tokio::test]
  async fn typed_handlers_per_route_hooks_fluent_request_and_response_body_helpers() {
    use bytes::Bytes;
    use futures_util::stream;
    use std::net::{IpAddr, Ipv4Addr};

    let (ctx, server) = in_mem(ServerConfig::default());

    server.on_typed(&ctx, "GET", "/hello/:name", |req| async move { Ok(format!("hello {}", req.param("name").unwrap_or("world"))) }).unwrap();
    server.on_typed(&ctx, "GET", "/created", |_| async move { Ok((201, "created-ok")) }).unwrap();
    server.on_typed(&ctx, "DELETE", "/empty", |_| async move { Ok(()) }).unwrap();

    let hooks = RouteHooks::new().on_send(|_, res| async move {
      res.set_header("x-route-hook", "applied");
      Ok(())
    });
    server
      .on_typed_with(&ctx, "POST", "/echo-json", RouteOptions::new(), hooks, |req| async move {
        let mut payload: serde_json::Value = req.json().await?;
        payload["hdr"] = serde_json::json!(req.header_first("x-custom").unwrap_or(""));
        payload["ip"] = serde_json::json!(req.remote_addr().unwrap_or(""));
        HttpResponseData::json(201, &payload)
      })
      .unwrap();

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

    let req_json = Request::post("/echo-json").with_header("x-custom", "fluent").with_remote_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 7))).with_json(&serde_json::json!({ "ok": true })).unwrap();
    let r_json = server.inject(req_json).await;
    assert_eq!((r_json.status, r_json.headers.get("x-route-hook").as_deref()), (201, Some("applied")));
    let parsed: serde_json::Value = r_json.into_json().await.unwrap();
    assert_eq!(parsed, serde_json::json!({ "ok": true, "hdr": "fluent", "ip": "10.0.0.7" }));

    let r_stream = server.inject(Request::get("/stream-body")).await;
    assert_eq!((r_stream.status, r_stream.headers.get("x-stream-hook").as_deref(), r_stream.body_bytes()), (200, Some("yes"), None));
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

    let ctx = Context::new();
    let cfg = ServerConfig { workers: Some(2), ..ServerConfig::default() };
    let srv = start_server(&ctx, cfg).await;

    // 6 named params (> INLINE_PARAMS=4) + named wildcard, exercising both zero-copy Slice and Owned percent-decoded paths.
    srv
      .on(&ctx, "GET", "/deep/:a/:b/:c/:d/:e/:f/*rest", |req, res| async move {
        let by_param = (req.param("a").unwrap().to_owned(), req.param_as::<u32>("b")?, req.param("e").unwrap().to_owned(), req.param_as::<u32>("f")?, req.param("rest").unwrap().to_owned());
        let parsed: DeepParams = req.params_as()?;
        let materialized = req.params();
        assert_eq!(materialized.named.get("a").map(String::as_str), Some(by_param.0.as_str()));
        assert_eq!(materialized.named.get("e").map(String::as_str), Some(by_param.2.as_str()));
        assert_eq!(materialized.named.get("rest").map(String::as_str), Some(by_param.4.as_str()));
        assert_eq!(materialized.wildcard.as_deref(), Some(by_param.4.as_str()));
        res.json(&parsed)?;
        Ok(())
      })
      .unwrap();

    let r = send_get(&srv, "/deep/alpha/42/hello%20world/delta/eps%2Filon/99/tail/one%20two").await;
    assert_eq!(r.status, 200);
    let parsed: DeepParams = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(parsed, DeepParams { a: "alpha".into(), b: 42, c: "hello world".into(), d: "delta".into(), e: "eps/ilon".into(), f: 99, rest: "tail/one two".into() });

    // Live multi-worker DispatchSnapshot invalidation: route + app_state + global hook added after initial requests.
    srv.set_state(1u32);
    srv
      .on(&ctx, "GET", "/snap", |req, res| async move {
        let v = req.state::<u32>().map(|x| *x).unwrap_or(0);
        res.text(format!("v={v}"));
        Ok(())
      })
      .unwrap();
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
    let d_route = srv
      .on(&ctx, "GET", "/snap-new", |_, res| async move {
        res.text("new-route");
        Ok(())
      })
      .unwrap();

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
      let resp = send_get(&srv, "/snap-new").await;
      assert_eq!(resp.status, 404);
      let resp2 = send_get(&srv, "/snap").await;
      assert_eq!((resp2.status, resp2.header("x-live-hook")), (200, None));
    }

    ctx.fiber().dispose().await.unwrap();
  }
}

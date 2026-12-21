use sonic_rs::JsonContainerTrait;

use super::harness::*;

#[tokio::test]
async fn server_healthz_and_readyz_probes_indicators_disposal_and_negotiation() {
    let (ctx, server) = setup(ServerConfig {
        health: cordis_server::HealthProbeConfig {
            indicator_timeout_ms: 100,
            ..cordis_server::HealthProbeConfig::default()
        },
        ..ServerConfig::default()
    })
    .await;

    // Register a middleware that would record hits if probes went through `server/request`.
    let mw_hits = Arc::new(AtomicUsize::new(0));
    let mw_hits_clone = Arc::clone(&mw_hits);
    server
        .use_middleware(&ctx, move |_req, _res, next| {
            let hits = Arc::clone(&mw_hits_clone);
            Box::pin(async move {
                hits.fetch_add(1, Ordering::SeqCst);
                next().await.map_err(ServerError::from)?
            })
        })
        .unwrap();

    // 1. GET /healthz returns 200 OK JSON and bypasses `server/request` middleware.
    let healthz = http_request(server.port(), "GET", "/healthz", &[], None).await;
    assert_eq!(healthz.status, 200);
    assert_eq!(
        healthz.header("content-type").as_deref(),
        Some("application/json")
    );
    assert_eq!(healthz.json()["status"].as_str(), Some("ok"));
    assert_eq!(mw_hits.load(Ordering::SeqCst), 0);

    // HEAD /healthz returns 200 with empty body.
    let head_healthz = http_request(server.port(), "HEAD", "/healthz", &[], None).await;
    assert_eq!(head_healthz.status, 200);
    assert!(head_healthz.body.is_empty());

    // POST /healthz returns 405 Method Not Allowed with Allow: GET, HEAD.
    let post_healthz = http_request(server.port(), "POST", "/healthz", &[], None).await;
    assert_eq!(post_healthz.status, 405);
    assert_eq!(post_healthz.header("allow").as_deref(), Some("GET, HEAD"));

    // 2. GET /readyz with no indicators returns 200 OK.
    let readyz = http_request(server.port(), "GET", "/readyz", &[], None).await;
    assert_eq!(readyz.status, 200);
    assert_eq!(readyz.json()["status"].as_str(), Some("ok"));

    // 3. Fiber-scoped healthy indicator + Accept: application/x-postcard content negotiation.
    let db_healthy = Arc::new(AtomicBool::new(true));
    let db_healthy_clone = Arc::clone(&db_healthy);
    let srv_for_plugin = server.clone();
    let plugin_fiber = ctx
        .use_component(Component::new(move |sub_ctx| {
            let db_flag = Arc::clone(&db_healthy_clone);
            srv_for_plugin.register_health_indicator(&sub_ctx, "database", move || {
                let ok = db_flag.load(Ordering::SeqCst);
                Box::pin(async move {
                    if ok {
                        Ok(())
                    } else {
                        Err("connection refused".to_owned())
                    }
                })
            })?;
            Ok(EffectOutput::None)
        }))
        .unwrap();
    ctx.flush().await;
    assert_eq!(server.health_indicator_count(), 1);

    let ready_pc = http_request(
        server.port(),
        "GET",
        "/readyz",
        &[("Accept", cordis_server::POSTCARD_CONTENT_TYPE)],
        None,
    )
    .await;
    assert_eq!(ready_pc.status, 200);
    assert_eq!(
        ready_pc.header("content-type").as_deref(),
        Some(cordis_server::POSTCARD_CONTENT_TYPE)
    );
    let report = cordis_server::HealthReport::from_postcard(&ready_pc.body)
        .expect("decode postcard HealthReport");
    assert_eq!(report.status, cordis_server::HealthStatus::Ok);
    assert_eq!(report.indicators.len(), 1);
    assert_eq!(report.indicators[0].name, "database");
    assert!(report.indicators[0].healthy);

    // 4. Unhealthy indicator flips /readyz to 503 Service Unavailable + Connection: close.
    db_healthy.store(false, Ordering::SeqCst);
    let ready_fail = http_request(server.port(), "GET", "/readyz", &[], None).await;
    assert_eq!(ready_fail.status, 503);
    assert_eq!(ready_fail.header("connection").as_deref(), Some("close"));
    let fail_json = ready_fail.json();
    assert_eq!(fail_json["status"].as_str(), Some("error"));
    assert_eq!(
        fail_json["indicators"][0]["name"].as_str(),
        Some("database")
    );
    assert_eq!(fail_json["indicators"][0]["healthy"].as_bool(), Some(false));

    // 5. Disposing the child fiber automatically unregisters the indicator.
    plugin_fiber.dispose().await.unwrap();
    assert_eq!(server.health_indicator_count(), 0);
    let ready_after_dispose = http_request(server.port(), "GET", "/readyz", &[], None).await;
    assert_eq!(ready_after_dispose.status, 200);
    assert_eq!(
        ready_after_dispose.json()["indicators"]
            .as_array()
            .unwrap()
            .len(),
        0
    );

    // 6. Indicator exceeding `indicator_timeout_ms` returns 503.
    let slow_disp = server
        .register_health_indicator(&ctx, "slow-dep", || {
            Box::pin(async {
                tokio::time::sleep(Duration::from_millis(500)).await;
                Ok(())
            })
        })
        .unwrap();
    let ready_timeout = http_request(server.port(), "GET", "/readyz", &[], None).await;
    assert_eq!(ready_timeout.status, 503);
    assert_eq!(ready_timeout.json()["status"].as_str(), Some("error"));
    slow_disp.dispose_sync().unwrap();

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn server_readyz_returns_503_draining_with_connection_close_during_shutdown() {
    let (ctx, server) = setup(ServerConfig {
        close_timeout_ms: Some(2_000),
        ..ServerConfig::default()
    })
    .await;

    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let started_clone = Arc::clone(&started);
    let release_clone = Arc::clone(&release);

    server
        .get(
            &ctx,
            "/hold",
            Arc::new(move |_req, _res, _next| {
                let s = Arc::clone(&started_clone);
                let r = Arc::clone(&release_clone);
                Box::pin(async move {
                    s.notify_one();
                    r.notified().await;
                    Ok(Some(HttpResponseData::text(200, "done")))
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let port = server.port();

    // Open a persistent keep-alive connection for probing BEFORE initiating shutdown.
    let mut probe_stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect probe stream");
    let warm_req = format!("GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    probe_stream.write_all(warm_req.as_bytes()).await.unwrap();
    let mut warm_buf = vec![0u8; 2048];
    let n = probe_stream.read(&mut warm_buf).await.unwrap();
    let warm_resp = parse_http_response(&warm_buf[..n]);
    assert_eq!(warm_resp.status, 200);

    // Start an in-flight request that holds the server in draining state.
    let inflight = tokio::spawn(async move { http_request(port, "GET", "/hold", &[], None).await });
    started.notified().await;

    // Begin graceful shutdown on a background task; server enters `closing = true` and drains.
    let server_close = server.clone();
    let close_task = tokio::spawn(async move {
        server_close.close().await;
    });

    // Wait until `closing` flips to `true`.
    for _ in 0..50 {
        if server.closing() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(server.closing());

    // Probe `/readyz` on the existing keep-alive connection while draining.
    let ready_req = format!("GET /readyz HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    probe_stream.write_all(ready_req.as_bytes()).await.unwrap();
    let mut ready_buf = Vec::new();
    let _ = probe_stream.read_to_end(&mut ready_buf).await;
    let draining_resp = parse_http_response(&ready_buf);
    assert_eq!(draining_resp.status, 503);
    assert_eq!(draining_resp.header("connection").as_deref(), Some("close"));
    assert_eq!(draining_resp.json()["status"].as_str(), Some("draining"));

    // Release in-flight request and finish shutdown cleanly.
    release.notify_one();
    let inflight_resp = inflight.await.unwrap();
    assert_eq!(inflight_resp.status, 200);
    close_task.await.unwrap();

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn server_health_probes_disabled_allows_user_defined_healthz() {
    let (ctx, server) = setup(ServerConfig {
        health: cordis_server::HealthProbeConfig::disabled(),
        ..ServerConfig::default()
    })
    .await;

    server
        .get(
            &ctx,
            "/healthz",
            Arc::new(|_req, _res, _next| {
                Box::pin(async { Ok(Some(HttpResponseData::text(200, "custom-healthz"))) })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let resp = http_request(server.port(), "GET", "/healthz", &[], None).await;
    assert_eq!(resp.status, 200);
    assert_eq!(resp.text(), "custom-healthz");

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn head_fallback_to_get_explicit_head_precedence_and_allow_headers() {
    let (ctx, server) = setup_default().await;

    // 1. GET-only route: HEAD falls back to GET, strips body, preserves Content-Length.
    server
        .get(
            &ctx,
            "/get-only",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.set_header("x-source", "get-handler");
                    res.text("hello-head-fallback");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    // 2. GET registered BEFORE explicit HEAD on same path: explicit HEAD takes precedence.
    server
        .get(
            &ctx,
            "/both",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.set_header("x-source", "get");
                    res.text("from-get");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();
    server
        .head(
            &ctx,
            "/both",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.set_header("x-source", "explicit-head");
                    res.set_header("content-length", "42");
                    res.set_status(200);
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    // 3. POST-only route: HEAD must NOT fall back and must return 405 with Allow: POST.
    server
        .post(
            &ctx,
            "/post-only",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.text("posted");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let p = server.port();

    // `has_route` and `match_http_route` parity for HEAD.
    assert!(server.has_route("HEAD", "/get-only"));
    assert!(server.has_route("HEAD", "/both"));
    assert!(!server.has_route("HEAD", "/post-only"));

    let req_get_only = Request::new(
        "HEAD",
        "/get-only",
        Headers::new(),
        None,
        BodyLimit::default(),
    );
    let matched_get_only = server
        .match_http_route(&req_get_only, "HEAD")
        .expect("HEAD should match GET route via fallback");
    assert_eq!(
        matched_get_only.kind,
        cordis_server::RouteKind::Http {
            method: "get".to_owned()
        }
    );

    let req_both = Request::new("HEAD", "/both", Headers::new(), None, BodyLimit::default());
    let matched_both = server
        .match_http_route(&req_both, "HEAD")
        .expect("HEAD should match explicit HEAD route");
    assert_eq!(
        matched_both.kind,
        cordis_server::RouteKind::Http {
            method: "head".to_owned()
        }
    );

    // HEAD /get-only falls back to GET, strips body, preserves Content-Length.
    let head_fallback = http_request(p, "HEAD", "/get-only", &[], None).await;
    assert_eq!(head_fallback.status, 200);
    assert_eq!(
        head_fallback.header("x-source").as_deref(),
        Some("get-handler")
    );
    assert_eq!(
        head_fallback.header("content-length").as_deref(),
        Some("19")
    );
    assert!(
        head_fallback.body.is_empty(),
        "HEAD response must have empty body"
    );

    // HEAD /both hits explicit HEAD even though GET was registered earlier.
    let head_explicit = http_request(p, "HEAD", "/both", &[], None).await;
    assert_eq!(head_explicit.status, 200);
    assert_eq!(
        head_explicit.header("x-source").as_deref(),
        Some("explicit-head")
    );
    assert_eq!(
        head_explicit.header("content-length").as_deref(),
        Some("42")
    );
    assert!(head_explicit.body.is_empty());

    // 405 and OPTIONS Allow include HEAD when GET is present, without duplicating HEAD.
    let mna_get_only = http_request(p, "DELETE", "/get-only", &[], None).await;
    assert_eq!(mna_get_only.status, 405);
    assert_eq!(mna_get_only.header("allow").as_deref(), Some("GET, HEAD"));

    let opt_both = http_request(p, "OPTIONS", "/both", &[], None).await;
    assert_eq!(opt_both.status, 204);
    assert_eq!(opt_both.header("allow").as_deref(), Some("GET, HEAD"));

    let head_post_only = http_request(p, "HEAD", "/post-only", &[], None).await;
    assert_eq!(head_post_only.status, 405);
    assert_eq!(head_post_only.header("allow").as_deref(), Some("POST"));

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn response_apply_overrides_non_set_cookie_and_preserves_set_cookie() {
    let (ctx, server) = setup_default().await;

    server
        .use_middleware(&ctx, |_req, res, next| {
            Box::pin(async move {
                res.set_header("content-type", "text/plain");
                res.set_header("x-custom", "from-middleware");
                res.set_header("x-keep", "kept");
                res.append_header("set-cookie", "mw=1; Path=/");
                next().await??;
                Ok(())
            })
        })
        .unwrap();

    server
        .get(
            &ctx,
            "/merge",
            Arc::new(|_req, _res, _next| {
                Box::pin(async move {
                    let mut data = HttpResponseData::json(200, &sonic_rs::json!({"ok": true}))?;
                    data.headers.append("x-custom", "handler-a");
                    data.headers.append("x-custom", "handler-b");
                    data.headers.append("set-cookie", "h1=a; HttpOnly");
                    data.headers.append("set-cookie", "h2=b; Secure");
                    Ok(Some(data))
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let r = http_request(server.port(), "GET", "/merge", &[], None).await;
    assert_eq!(r.status, 200);
    assert_eq!(
        r.header("content-type").as_deref(),
        Some("application/json")
    );
    assert_eq!(r.header("x-keep").as_deref(), Some("kept"));

    let custom_vals: Vec<&str> = r
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("x-custom"))
        .map(|(_, v)| v.as_str())
        .collect();
    assert_eq!(custom_vals, vec!["handler-a", "handler-b"]);

    let cookies: Vec<&str> = r
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
        .map(|(_, v)| v.as_str())
        .collect();
    assert_eq!(
        cookies,
        vec!["mw=1; Path=/", "h1=a; HttpOnly", "h2=b; Secure"]
    );

    ctx.fiber().dispose().await.unwrap();
}

// ============================================================================
// RFC 6265 Cookies & BLAKE3 Signing
// ============================================================================

#[tokio::test]
async fn cookies_request_parsing_signed_rotation_and_clear_cookie() {
    use cordis_server::{CookieOptions, CookieSigner, SameSite};

    let (ctx, server) = setup_default().await;
    let signer_v1 = Arc::new(CookieSigner::new("secret-v1").unwrap());
    let signer_v2 = Arc::new(CookieSigner::with_secrets(["secret-v2", "secret-v1"]).unwrap());

    let s1 = Arc::clone(&signer_v1);
    server
        .get(
            &ctx,
            "/login",
            Arc::new(move |_req, res, _next| {
                let signer = Arc::clone(&s1);
                Box::pin(async move {
                    res.set_signed_cookie(
                        "session",
                        "alice",
                        &CookieOptions::default().with_max_age(3600),
                        &signer,
                    )
                    .unwrap();
                    res.set_cookie(
                        "theme",
                        "dark",
                        &CookieOptions::new()
                            .with_http_only(false)
                            .with_same_site(SameSite::Strict),
                    )
                    .unwrap();
                    res.text("logged-in");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let s2 = Arc::clone(&signer_v2);
    server
        .get(
            &ctx,
            "/whoami",
            Arc::new(move |req, res, _next| {
                let signer = Arc::clone(&s2);
                Box::pin(async move {
                    let user = req
                        .signed_cookie("session", &signer)
                        .unwrap_or_else(|| "anon".to_owned());
                    let theme = req.cookie("theme").unwrap_or_else(|| "none".to_owned());
                    let count = req.cookies().len();
                    res.text(format!("{user}:{theme}:{count}"));
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/logout",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.clear_cookie("session", &CookieOptions::default())
                        .unwrap();
                    res.text("bye");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let p = server.port();

    // 1. Cookieless request returns anon and zero cookies.
    let anon = http_request(p, "GET", "/whoami", &[], None).await;
    assert_eq!(anon.status, 200);
    assert_eq!(anon.text(), "anon:none:0");

    // 2. Login emits multiple Set-Cookie headers with safe defaults.
    let login = http_request(p, "GET", "/login", &[], None).await;
    assert_eq!(login.status, 200);
    let set_cookies: Vec<&str> = login
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
        .map(|(_, v)| v.as_str())
        .collect();
    assert_eq!(set_cookies.len(), 2);
    assert!(set_cookies[0].starts_with("session=alice."));
    assert!(set_cookies[0].contains("HttpOnly"));
    assert!(set_cookies[0].contains("SameSite=Lax"));
    assert!(set_cookies[0].contains("Path=/"));
    assert!(set_cookies[1].starts_with("theme=dark"));
    assert!(set_cookies[1].contains("SameSite=Strict"));

    // 3. Send signed v1 cookie to rotated v2/v1 verifier.
    let session_pair = set_cookies[0].split(';').next().unwrap();
    let cookie_hdr = format!("{session_pair}; theme=\"dark\"");
    let who = http_request(p, "GET", "/whoami", &[("cookie", &cookie_hdr)], None).await;
    assert_eq!(who.status, 200);
    assert_eq!(who.text(), "alice:dark:2");

    // 4. Tampered cookie fails verification.
    let tampered = format!("{session_pair}X; theme=dark");
    let bad = http_request(p, "GET", "/whoami", &[("cookie", &tampered)], None).await;
    assert_eq!(bad.status, 200);
    assert_eq!(bad.text(), "anon:dark:2");

    // 5. Logout emits Max-Age=0 and Unix epoch Expires.
    let logout = http_request(p, "GET", "/logout", &[], None).await;
    assert_eq!(logout.status, 200);
    let clear_hdr = logout.header("set-cookie").unwrap();
    assert!(clear_hdr.starts_with("session=;"));
    assert!(clear_hdr.contains("Max-Age=0"));
    assert!(clear_hdr.contains("Expires=Thu, 01 Jan 1970 00:00:00 GMT"));

    ctx.fiber().dispose().await.unwrap();
}

// ============================================================================
// GCRA Rate-Limit Middleware
// ============================================================================

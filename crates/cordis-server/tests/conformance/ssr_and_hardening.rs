use super::harness::*;

#[cfg(feature = "ssr")]
#[tokio::test]
async fn ssr_html_stream_out_of_order_suspense_and_strict_error_mapping() {
    use futures_util::StreamExt;

    let (ctx, server) = setup_default().await;

    // 1. Out-of-order Suspense streaming via Response::set_html_stream
    server
        .get(
            &ctx,
            "/ssr",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    let slow = cordis_ssr::suspense(
                        cordis_ssr::h("span").text("loading slow..."),
                        async {
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            cordis_ssr::h("p").text("SLOW_SECTION")
                        },
                    );
                    let fast = cordis_ssr::suspense(
                        cordis_ssr::h("span").text("loading fast..."),
                        async { cordis_ssr::h("p").text("FAST_SECTION") },
                    );
                    let doc = cordis_ssr::document(
                        "en",
                        cordis_ssr::h("head").child(cordis_ssr::h("title").text("Cordis SSR")),
                        cordis_ssr::h("body").child(slow).child(fast),
                    );
                    res.set_html_stream(doc);
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    // 2. Custom RenderOptions (CSP nonce) via Response::set_html_stream_with_options
    server
        .get(
            &ctx,
            "/ssr-nonce",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    let doc = cordis_ssr::document(
                        "en",
                        cordis_ssr::h("head"),
                        cordis_ssr::h("body").child(cordis_ssr::suspense("wait", async {
                            cordis_ssr::h("em").text("NONCED")
                        })),
                    );
                    res.set_html_stream_with_options(
                        doc,
                        cordis_ssr::RenderOptions::new().with_nonce("nonce-42"),
                    );
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let p = server.port();

    let ssr_resp = http_request(p, "GET", "/ssr", &[], None).await;
    assert_eq!(ssr_resp.status, 200);
    assert_eq!(
        ssr_resp.header("content-type").as_deref(),
        Some("text/html; charset=utf-8")
    );
    let body = ssr_resp.text();
    assert!(body.starts_with(
        "<!doctype html><html lang=\"en\"><head><title>Cordis SSR</title></head><body>"
    ));
    assert!(body.contains(
        "<template id=\"cordis-s-0\" data-cordis-s=\"0\"></template><span>loading slow...</span><!--/cordis-s-0-->"
    ));
    assert!(body.contains(
        "<template id=\"cordis-s-1\" data-cordis-s=\"1\"></template><span>loading fast...</span><!--/cordis-s-1-->"
    ));
    assert!(body.contains("<script>window.$cordisRC="));
    assert!(body.contains("document.getElementById('cordis-s-'+i)"));
    let fast_pos = body
        .find("<template id=\"cordis-c-1\" data-cordis-c=\"1\"><p>FAST_SECTION</p></template>")
        .expect("fast resolved template chunk");
    let slow_pos = body
        .find("<template id=\"cordis-c-0\" data-cordis-c=\"0\"><p>SLOW_SECTION</p></template>")
        .expect("slow resolved template chunk");
    assert!(
        fast_pos < slow_pos,
        "fast Suspense boundary must stream before slow boundary"
    );
    assert!(body.ends_with("</body></html>"));

    let nonce_resp = http_request(p, "GET", "/ssr-nonce", &[], None).await;
    assert_eq!(nonce_resp.status, 200);
    assert_eq!(
        nonce_resp.header("content-type").as_deref(),
        Some("text/html; charset=utf-8")
    );
    let nonce_body = nonce_resp.text();
    assert!(nonce_body.contains("<script nonce=\"nonce-42\">window.$cordisRC="));
    assert!(nonce_body.contains("<script nonce=\"nonce-42\">$cordisRC(0)</script>"));
    assert!(
        nonce_body
            .contains("<template id=\"cordis-c-0\" data-cordis-c=\"0\"><em>NONCED</em></template>")
    );
    assert!(nonce_body.ends_with("</body></html>"));

    // 3. Strict mode maps SsrError cleanly into ServerError::Internal after emitting
    //    terminal cleanup markup (no unclosed document or stuck placeholders).
    let strict_doc = cordis_ssr::document(
        "en",
        cordis_ssr::h("head"),
        cordis_ssr::h("body").child(cordis_ssr::try_suspense("loading...", async {
            Err::<cordis_ssr::Html, _>("upstream boom")
        })),
    );
    let strict_res = cordis_server::Response::new();
    strict_res.set_html_stream_with_options(
        strict_doc,
        cordis_ssr::RenderOptions::new().with_error_mode(cordis_ssr::ErrorMode::Strict),
    );
    assert_eq!(
        strict_res.headers().get("content-type").as_deref(),
        Some("text/html; charset=utf-8")
    );
    let (_, _, _, finalized, _) = strict_res.into_finalized_parts().await;
    let mut stream = match finalized {
        cordis_server::FinalizedBody::Stream(s) => s,
        _ => panic!("expected streaming finalized body"),
    };
    let mut ok_chunks = Vec::new();
    let mut mapped_err = None;
    while let Some(item) = stream.next().await {
        match item {
            Ok(bytes) => ok_chunks.push(String::from_utf8(bytes.to_vec()).expect("utf8")),
            Err(err) => {
                mapped_err = Some(err);
                break;
            }
        }
    }
    let joined = ok_chunks.concat();
    assert!(joined.contains(cordis_ssr::FALLBACK));
    assert!(joined.ends_with("</body></html>"));
    match mapped_err.expect("strict mode must yield mapped ServerError") {
        ServerError::Internal(message) => {
            assert!(
                message.contains("upstream boom"),
                "expected SsrError message in ServerError::Internal, got: {message}"
            );
        }
        other => panic!("expected ServerError::Internal, got: {other:?}"),
    }

    ctx.fiber().dispose().await.unwrap();
}

// ============================================================================
// Server Hardening: Header Limits (431), Request Timeout (504), Security Headers
// ============================================================================

#[tokio::test]
async fn server_rejects_oversized_headers_with_431() {
    let (ctx, server) = setup(ServerConfig {
        max_header_bytes: 256,
        ..ServerConfig::default()
    })
    .await;

    server
        .get(
            &ctx,
            "/ok",
            Arc::new(|_req, _res, _next| {
                Box::pin(async { Ok(Some(HttpResponseData::text(200, "ok"))) })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    // Small headers succeed.
    let ok = http_request(server.port(), "GET", "/ok", &[("X-Small", "1")], None).await;
    assert_eq!(ok.status, 200);
    assert_eq!(ok.text(), "ok");

    // Oversized header triggers HTTP 431 Request Header Fields Too Large.
    let huge = "a".repeat(512);
    let rejected = http_request(server.port(), "GET", "/ok", &[("X-Huge", &huge)], None).await;
    assert_eq!(rejected.status, 431);
    assert_eq!(
        rejected.json()["code"].as_str(),
        Some("REQUEST_HEADER_FIELDS_TOO_LARGE")
    );

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn server_rejects_oversized_ws_upgrade_headers_with_431() {
    // 1. Legacy error format with max_header_bytes limit.
    let (ctx, server) = setup(ServerConfig {
        max_header_bytes: 256,
        ..ServerConfig::default()
    })
    .await;

    let handler_invocations = Arc::new(AtomicUsize::new(0));
    let invocations_clone = Arc::clone(&handler_invocations);
    server
        .ws(
            &ctx,
            "/ws",
            Some(Arc::new(move |_req, accept| {
                let invocations = Arc::clone(&invocations_clone);
                Box::pin(async move {
                    invocations.fetch_add(1, Ordering::SeqCst);
                    let _ws = accept().await?;
                    Ok(None)
                })
            })),
            RouteOptions::default(),
        )
        .unwrap();

    // Valid WebSocket upgrade within max_header_bytes succeeds.
    let (_ws, head) = WsClient::connect_with_headers(server.port(), "/ws", &[])
        .await
        .expect("valid ws upgrade within limit should succeed");
    assert_eq!(head.status, 101);
    assert_eq!(handler_invocations.load(Ordering::SeqCst), 1);

    // Oversized WebSocket upgrade is rejected with 431 without invoking the handler.
    let huge = "a".repeat(512);
    let rejected = WsClient::connect_with_headers(server.port(), "/ws", &[("X-Huge", &huge)])
        .await
        .err()
        .expect("oversized ws upgrade should be rejected with 431");
    assert_eq!(rejected.status, 431);
    assert_eq!(rejected.header("connection").as_deref(), Some("close"));
    assert_eq!(
        rejected.header("content-type").as_deref(),
        Some("application/json")
    );
    let body = rejected.json();
    assert_eq!(body["status"], 431);
    assert_eq!(
        body["code"].as_str(),
        Some("REQUEST_HEADER_FIELDS_TOO_LARGE")
    );
    assert_eq!(
        handler_invocations.load(Ordering::SeqCst),
        1,
        "oversized ws upgrade must not invoke ws route handler"
    );

    ctx.fiber().dispose().await.unwrap();

    // 2. ProblemDetails error format preserves application/problem+json on 431 upgrade rejection.
    let (ctx_pd, server_pd) = setup(ServerConfig {
        max_header_bytes: 256,
        error_format: cordis_server::ErrorFormat::ProblemDetails,
        ..ServerConfig::default()
    })
    .await;

    server_pd
        .ws(
            &ctx_pd,
            "/ws-pd",
            Some(Arc::new(|_req, accept| {
                Box::pin(async move {
                    let _ws = accept().await?;
                    Ok(None)
                })
            })),
            RouteOptions::default(),
        )
        .unwrap();

    let rejected_pd =
        WsClient::connect_with_headers(server_pd.port(), "/ws-pd", &[("X-Huge", &huge)])
            .await
            .err()
            .expect("oversized ws upgrade with ProblemDetails should be rejected with 431");
    assert_eq!(rejected_pd.status, 431);
    assert_eq!(rejected_pd.header("connection").as_deref(), Some("close"));
    assert_eq!(
        rejected_pd.header("content-type").as_deref(),
        Some("application/problem+json")
    );
    let pd_body = rejected_pd.json();
    assert_eq!(pd_body["status"], 431);
    assert_eq!(
        pd_body["code"].as_str(),
        Some("REQUEST_HEADER_FIELDS_TOO_LARGE")
    );
    assert_eq!(pd_body["instance"].as_str(), Some("/ws-pd"));

    ctx_pd.fiber().dispose().await.unwrap();

    // 3. max_header_bytes: 0 disables the header size limit on WebSocket upgrades.
    let (ctx_unlimited, server_unlimited) = setup(ServerConfig {
        max_header_bytes: 0,
        ..ServerConfig::default()
    })
    .await;

    server_unlimited
        .ws(
            &ctx_unlimited,
            "/ws-unlimited",
            Some(Arc::new(|_req, accept| {
                Box::pin(async move {
                    let _ws = accept().await?;
                    Ok(None)
                })
            })),
            RouteOptions::default(),
        )
        .unwrap();

    let (_ws_unlimited, head_unlimited) = WsClient::connect_with_headers(
        server_unlimited.port(),
        "/ws-unlimited",
        &[("X-Huge", &huge)],
    )
    .await
    .expect("ws upgrade with max_header_bytes: 0 should allow oversized headers");
    assert_eq!(head_unlimited.status, 101);

    ctx_unlimited.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn server_request_timeout_returns_504_and_releases_active_requests() {
    let (ctx, server) = setup(ServerConfig {
        request_timeout_ms: 80,
        ..ServerConfig::default()
    })
    .await;

    server
        .get(
            &ctx,
            "/slow",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    // Claim status early to verify timeout resets and overrides with 504.
                    res.set_status(200);
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    Ok(Some(HttpResponseData::text(200, "too-late")))
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/fast",
            Arc::new(|_req, _res, _next| {
                Box::pin(async { Ok(Some(HttpResponseData::text(200, "fast"))) })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let fast = http_request(server.port(), "GET", "/fast", &[], None).await;
    assert_eq!(fast.status, 200);
    assert_eq!(fast.text(), "fast");

    let timed_out = http_request(server.port(), "GET", "/slow", &[], None).await;
    assert_eq!(timed_out.status, 504);
    assert_eq!(timed_out.json()["code"].as_str(), Some("GATEWAY_TIMEOUT"));

    // Active requests counter must drop back to 0 cleanly after timeout.
    for _ in 0..20 {
        if server.active_requests() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(server.active_requests(), 0);

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn server_default_security_headers_override_and_disable() {
    // 1. Default security headers + per-route override preservation
    let (ctx, server) = setup(ServerConfig::default()).await;
    server
        .get(
            &ctx,
            "/default",
            Arc::new(|_req, _res, _next| {
                Box::pin(async { Ok(Some(HttpResponseData::text(200, "default"))) })
            }),
            RouteOptions::new(),
        )
        .unwrap();
    server
        .get(
            &ctx,
            "/override",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.set_header("x-frame-options", "SAMEORIGIN");
                    res.set_header("referrer-policy", "strict-origin");
                    Ok(Some(HttpResponseData::text(200, "override")))
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let def = http_request(server.port(), "GET", "/default", &[], None).await;
    assert_eq!(def.status, 200);
    assert_eq!(
        def.header("x-content-type-options").as_deref(),
        Some("nosniff")
    );
    assert_eq!(def.header("x-frame-options").as_deref(), Some("DENY"));
    assert_eq!(
        def.header("referrer-policy").as_deref(),
        Some("no-referrer")
    );

    let ov = http_request(server.port(), "GET", "/override", &[], None).await;
    assert_eq!(ov.status, 200);
    assert_eq!(
        ov.header("x-content-type-options").as_deref(),
        Some("nosniff")
    );
    assert_eq!(ov.header("x-frame-options").as_deref(), Some("SAMEORIGIN"));
    assert_eq!(
        ov.header("referrer-policy").as_deref(),
        Some("strict-origin")
    );

    ctx.fiber().dispose().await.unwrap();

    // 2. Disabled security headers omit all defaults
    let (ctx2, server2) = setup(ServerConfig {
        security_headers: cordis_server::SecurityHeadersConfig::disabled(),
        ..ServerConfig::default()
    })
    .await;
    server2
        .get(
            &ctx2,
            "/plain",
            Arc::new(|_req, _res, _next| {
                Box::pin(async { Ok(Some(HttpResponseData::text(200, "plain"))) })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let plain = http_request(server2.port(), "GET", "/plain", &[], None).await;
    assert_eq!(plain.status, 200);
    assert_eq!(plain.header("x-content-type-options"), None);
    assert_eq!(plain.header("x-frame-options"), None);
    assert_eq!(plain.header("referrer-policy"), None);

    ctx2.fiber().dispose().await.unwrap();
}

// ============================================================================
// Built-in /healthz & Drain-Aware /readyz Probes
// ============================================================================

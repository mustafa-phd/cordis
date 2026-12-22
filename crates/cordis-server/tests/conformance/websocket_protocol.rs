use super::harness::*;

#[tokio::test]
async fn websocket_subprotocol_and_sanitized_accept_headers() {
    // Postcard round-trip for WsAcceptOptions
    let opts = cordis_server::WsAcceptOptions::new()
        .with_protocol("cordis.v1")
        .with_header("x-custom", "ok");
    let encoded = opts.to_postcard().unwrap();
    assert_eq!(
        cordis_server::WsAcceptOptions::from_postcard(&encoded).unwrap(),
        opts
    );

    // Header sanitization unit check
    let sanitized = cordis_server::sanitize_ws_accept_headers(&[
        ("X-Custom\r\n".to_owned(), "val\r\nInjected: bad".to_owned()),
        (
            "X-Control".to_owned(),
            "ok\x00\x07\tkeep\x1f\x7f".to_owned(),
        ),
        ("Bad Name".to_owned(), "drop".to_owned()),
        ("Bad:Name".to_owned(), "drop".to_owned()),
        ("Connection".to_owned(), "keep-alive, x-strip-me".to_owned()),
        ("x-strip-me".to_owned(), "secret".to_owned()),
        ("Upgrade".to_owned(), "h2c".to_owned()),
        ("Transfer-Encoding".to_owned(), "chunked".to_owned()),
        ("Content-Length".to_owned(), "99".to_owned()),
        ("Sec-WebSocket-Accept".to_owned(), "forged".to_owned()),
        ("Sec-WebSocket-Protocol".to_owned(), "forged".to_owned()),
        ("Sec-WebSocket-Version".to_owned(), "99".to_owned()),
        ("X-Safe".to_owned(), "allowed".to_owned()),
    ]);
    assert_eq!(
        sanitized,
        vec![
            ("X-Custom".to_owned(), "valInjected: bad".to_owned()),
            ("X-Control".to_owned(), "ok\tkeep".to_owned()),
            ("X-Safe".to_owned(), "allowed".to_owned()),
        ]
    );

    let (ctx, server) = setup_default().await;
    let negotiated = Arc::new(Mutex::new(Option::<String>::None));
    let neg_clone = Arc::clone(&negotiated);
    server
        .ws_with_options(
            &ctx,
            "/ws-proto",
            Arc::new(move |_req, accept| {
                let neg = Arc::clone(&neg_clone);
                Box::pin(async move {
                    let ws = accept(
                        cordis_server::WsAcceptOptions::new()
                            .with_protocol("cordis.v1")
                            .with_header("x-ws-trace", "ok\r\nignored")
                            .with_header("sec-websocket-accept", "forged")
                            .with_header("transfer-encoding", "chunked"),
                    )
                    .await?;
                    *neg.lock().unwrap() = ws.protocol().map(str::to_owned);
                    let ws_echo = ws.clone();
                    ws.on_message(move |msg| ws_echo.send(msg));
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    // Offered matching subprotocol -> 101 with Sec-WebSocket-Protocol + sanitized custom header
    let (mut client, head) = WsClient::connect_with_headers(
        server.port(),
        "/ws-proto",
        &[("Sec-WebSocket-Protocol", "other, cordis.v1")],
    )
    .await
    .expect("ws connect with subprotocol");
    assert_eq!(head.status, 101);
    assert_eq!(
        head.header("sec-websocket-protocol").as_deref(),
        Some("cordis.v1")
    );
    assert_eq!(head.header("x-ws-trace").as_deref(), Some("okignored"));
    assert_eq!(head.header("transfer-encoding"), None);
    assert_eq!(negotiated.lock().unwrap().as_deref(), Some("cordis.v1"));

    client.send_text("hello-proto").await;
    let (op, payload) = client.read_frame().await.expect("echo frame");
    assert_eq!(op, 0x1);
    assert_eq!(payload, b"hello-proto");
    client.send_close().await;

    // Client did not offer required subprotocol -> rejected with 400
    let err_resp = WsClient::connect_with_headers(
        server.port(),
        "/ws-proto",
        &[("Sec-WebSocket-Protocol", "unsupported")],
    )
    .await
    .err()
    .expect("unoffered subprotocol should fail");
    assert_eq!(err_resp.status, 400);

    ctx.fiber().dispose().await.unwrap();
}

// ============================================================================
// 29. WebSocket max_payload (single + continuation frames) & reassembly
// ============================================================================

#[tokio::test]
async fn websocket_max_payload_single_and_continuation_frames() {
    let (ctx, server) = setup(ServerConfig {
        max_payload: 32,
        ..ServerConfig::default()
    })
    .await;

    let received = Arc::new(Mutex::new(Vec::<WsMessage>::new()));
    let rec_clone = Arc::clone(&received);
    server
        .ws(
            &ctx,
            "/ws-limit",
            Some(Arc::new(move |_req, accept| {
                let rec = Arc::clone(&rec_clone);
                Box::pin(async move {
                    let ws = accept().await?;
                    let ws_echo = ws.clone();
                    ws.on_message(move |msg| {
                        rec.lock().unwrap().push(msg.clone());
                        ws_echo.send(msg);
                    });
                    Ok(None)
                })
            })),
            RouteOptions::default(),
        )
        .unwrap();

    let p = server.port();

    // 1. Single frame within limit + continuation frames reassembled within limit
    let mut c1 = WsClient::connect(p, "/ws-limit").await.unwrap();
    c1.send_text("0123456789abcdef").await; // 16 bytes <= 32
    let (op, payload) = c1.read_frame().await.unwrap();
    assert_eq!(op, 0x1);
    assert_eq!(payload, b"0123456789abcdef");

    // Fragmented 30-byte text message (10 + 10 + 10 <= 32)
    c1.send_raw_frame(false, 0x1, b"aaaaaaaaaa").await;
    c1.send_raw_frame(false, 0x0, b"bbbbbbbbbb").await;
    c1.send_raw_frame(true, 0x0, b"cccccccccc").await;
    let (op2, payload2) = c1.read_frame().await.unwrap();
    assert_eq!(op2, 0x1);
    assert_eq!(payload2, b"aaaaaaaaaabbbbbbbbbbcccccccccc");
    c1.send_close().await;

    // 2. Single frame exceeding max_payload (33 bytes > 32) -> closed with 1009
    let mut c2 = WsClient::connect(p, "/ws-limit").await.unwrap();
    c2.send_text(&"x".repeat(33)).await;
    let close_code = c2.wait_close_code().await;
    assert_eq!(close_code, Some(1009));

    // 3. Continuation frames whose cumulative payload exceeds max_payload (20 + 20 = 40 > 32) -> closed with 1009
    let mut c3 = WsClient::connect(p, "/ws-limit").await.unwrap();
    c3.send_raw_frame(false, 0x2, &[1u8; 20]).await;
    c3.send_raw_frame(true, 0x0, &[2u8; 20]).await;
    let close_code3 = c3.wait_close_code().await;
    assert_eq!(close_code3, Some(1009));

    ctx.fiber().dispose().await.unwrap();
}

// ============================================================================
// 30. WebSocket server heartbeat ping/pong & unresponsive peer termination
// ============================================================================

#[tokio::test]
async fn websocket_heartbeat_ping_pong_and_timeout_termination() {
    let (ctx, server) = setup(ServerConfig {
        heartbeat_interval_ms: Some(40),
        heartbeat_timeout_ms: Some(80),
        ..ServerConfig::default()
    })
    .await;

    let closed_count = Arc::new(AtomicUsize::new(0));
    let cc = Arc::clone(&closed_count);
    server
        .ws(
            &ctx,
            "/ws-hb",
            Some(Arc::new(move |_req, accept| {
                let cc = Arc::clone(&cc);
                Box::pin(async move {
                    let ws = accept().await?;
                    let ws_echo = ws.clone();
                    ws.on_message(move |msg| ws_echo.send(msg));
                    ws.on_close(move |_, _| {
                        cc.fetch_add(1, Ordering::SeqCst);
                    });
                    Ok(None)
                })
            })),
            RouteOptions::default(),
        )
        .unwrap();

    let p = server.port();

    // 1. Responsive peer answers pings with pongs and stays open
    let mut good = WsClient::connect(p, "/ws-hb").await.unwrap();
    let mut pings_seen = 0usize;
    let deadline = Instant::now() + Duration::from_secs(2);
    while pings_seen < 2 && Instant::now() < deadline {
        if let Some((op, payload)) =
            tokio::time::timeout(Duration::from_millis(500), good.read_frame())
                .await
                .ok()
                .flatten()
            && op == 0x9
        {
            pings_seen += 1;
            good.send_pong(&payload).await;
        }
    }
    assert!(pings_seen >= 2, "expected at least 2 heartbeat pings");
    good.send_text("still-alive").await;
    let mut got_echo = false;
    for _ in 0..5 {
        if let Some((op, payload)) =
            tokio::time::timeout(Duration::from_millis(500), good.read_frame())
                .await
                .ok()
                .flatten()
        {
            if op == 0x9 {
                good.send_pong(&payload).await;
            } else if op == 0x1 && payload == b"still-alive" {
                got_echo = true;
                break;
            }
        }
    }
    assert!(got_echo, "responsive peer should remain open");
    good.send_close().await;

    // 2. Unresponsive peer ignores pings and is terminated after heartbeat_timeout_ms
    let mut silent = WsClient::connect(p, "/ws-hb").await.unwrap();
    let terminated = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match silent.read_frame().await {
                None => return true,
                Some((0x8, _)) => return true,
                Some((0x9, _)) => continue, // intentionally ignore ping
                Some(_) => continue,
            }
        }
    })
    .await
    .unwrap_or(false);
    assert!(
        terminated,
        "unresponsive peer should be terminated by heartbeat timeout"
    );

    ctx.fiber().dispose().await.unwrap();
}

// ============================================================================
// 31. WebSocket RFC 6455 close codes: 1001, 1008, and 1011
// ============================================================================

#[tokio::test]
async fn websocket_rfc6455_close_codes_1001_1008_1011() {
    let (ctx, server) = setup_default().await;
    let p = server.port();

    // 1. Route disposal -> 1001 Going Away
    let route_dispose = server
        .ws(&ctx, "/ws-dispose", None, RouteOptions::default())
        .unwrap();
    let mut c_dispose = WsClient::connect(p, "/ws-dispose").await.unwrap();
    route_dispose.dispose();
    assert_eq!(c_dispose.wait_close_code().await, Some(1001));

    // 2. Validation error after accept -> 1008 Policy Violation
    server
        .ws(
            &ctx,
            "/ws-validation",
            Some(Arc::new(|_req, accept| {
                Box::pin(async move {
                    let _ws = accept().await?;
                    Err(ServerError::Validation(ValidationError::new(vec![
                        ValidationIssue {
                            message: "invalid token".to_owned(),
                            path: vec!["token".to_owned()],
                        },
                    ])))
                })
            })),
            RouteOptions::default(),
        )
        .unwrap();
    let mut c_val = WsClient::connect(p, "/ws-validation").await.unwrap();
    assert_eq!(c_val.wait_close_code().await, Some(1008));

    // 3. Internal error after accept -> 1011 Internal Error
    server
        .ws(
            &ctx,
            "/ws-internal",
            Some(Arc::new(|_req, accept| {
                Box::pin(async move {
                    let _ws = accept().await?;
                    Err(ServerError::internal("ws handler boom"))
                })
            })),
            RouteOptions::default(),
        )
        .unwrap();
    let mut c_int = WsClient::connect(p, "/ws-internal").await.unwrap();
    assert_eq!(c_int.wait_close_code().await, Some(1011));

    // 4. Server shutdown -> 1001 Going Away
    let _route_shutdown = server
        .ws(&ctx, "/ws-shutdown", None, RouteOptions::default())
        .unwrap();
    let mut c_shut = WsClient::connect(p, "/ws-shutdown").await.unwrap();
    let dispose_task = tokio::spawn(async move {
        ctx.fiber().dispose().await.unwrap();
    });
    assert_eq!(c_shut.wait_close_code().await, Some(1001));
    dispose_task.await.unwrap();
}

// ============================================================================
// 32. WebSocket upgrade ServerError::Http parity, WS intercept overrides,
//     early Content-Length rejection, close metadata, heartbeat cleanup,
//     and Server route introspection API
// ============================================================================

#[tokio::test]
async fn ws_upgrade_http_error_parity_and_logging() {
    let ctx = Context::new();
    let logged_errors = Arc::new(Mutex::new(Vec::<String>::new()));
    let logged_clone = Arc::clone(&logged_errors);
    let logger = ServerLogger::new(move |msg| {
        logged_clone.lock().unwrap().push(msg.to_owned());
    });
    ctx.provide_named("std:logger", Arc::new(logger)).unwrap();

    let server = Server::start(&ctx, ServerConfig::new(0)).await.unwrap();
    let p = server.port();

    // 1. Pre-accept 403 HttpError -> exact status, headers, JSON body, NO error log
    server
        .ws(
            &ctx,
            "/ws-forbidden",
            Some(Arc::new(|_req, _accept| {
                Box::pin(async move {
                    Err(HttpError::new(403, Some("WS Forbidden"))
                        .with_code("WS_DENIED")
                        .with_header("x-auth-reason", "missing-token")
                        .into())
                })
            })),
            RouteOptions::default(),
        )
        .unwrap();

    let r403 = WsClient::connect(p, "/ws-forbidden").await.err().unwrap();
    assert_eq!(r403.status, 403);
    assert_eq!(
        r403.header("x-auth-reason").as_deref(),
        Some("missing-token")
    );
    let body403: sonic_rs::Value = sonic_rs::from_slice(&r403.body).unwrap();
    assert_eq!(body403["status"], 403);
    assert_eq!(body403["message"], "WS Forbidden");
    assert_eq!(body403["code"], "WS_DENIED");
    assert!(
        logged_errors.lock().unwrap().is_empty(),
        "4xx HttpError on WS upgrade should not log an error"
    );

    // 2. Pre-accept 503 HttpError -> exact status, JSON body, AND logs structured error
    server
        .ws(
            &ctx,
            "/ws-unavailable",
            Some(Arc::new(|_req, _accept| {
                Box::pin(async move {
                    Err(HttpError::new(503, Some("Overloaded"))
                        .with_header("retry-after", "30")
                        .into())
                })
            })),
            RouteOptions::default(),
        )
        .unwrap();

    let r503 = WsClient::connect(p, "/ws-unavailable").await.err().unwrap();
    assert_eq!(r503.status, 503);
    assert_eq!(r503.header("retry-after").as_deref(), Some("30"));
    let body503: sonic_rs::Value = sonic_rs::from_slice(&r503.body).unwrap();
    assert_eq!(body503["status"], 503);
    assert_eq!(body503["message"], "Overloaded");
    assert_eq!(logged_errors.lock().unwrap().len(), 1);

    // 3. Post-accept 403 HttpError -> closes accepted WebSocket with 1008
    server
        .ws(
            &ctx,
            "/ws-post-accept-403",
            Some(Arc::new(|_req, accept| {
                Box::pin(async move {
                    let _ws = accept().await?;
                    Err(HttpError::new(403, Some("Denied after accept")).into())
                })
            })),
            RouteOptions::default(),
        )
        .unwrap();
    let mut c_post = WsClient::connect(p, "/ws-post-accept-403").await.unwrap();
    assert_eq!(c_post.wait_close_code().await, Some(1008));

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn ws_route_merges_server_intercept_route_overrides() {
    let (ctx, server) = setup_default().await;

    let scoped = ctx.intercept::<Server>(
        ServerIntercept::with_path("/ws-scoped").with_route(
            "WS /chat",
            RouteOptions::new()
                .with_body_limit(BodyLimit::Bytes(256))
                .with_meta("allowedHosts", "chat.example.com"),
        ),
    );

    let ws_route = server
        .ws(
            &scoped,
            "/chat",
            None,
            RouteOptions::new().with_meta("k", "v"),
        )
        .unwrap();
    assert_eq!(
        ws_route.descriptor().options.body_limit,
        Some(BodyLimit::Bytes(256))
    );
    assert_eq!(
        ws_route.descriptor().options.metadata.get("allowedHosts"),
        Some(&RouteOptionValue::String("chat.example.com".to_owned()))
    );
    assert_eq!(
        ws_route.descriptor().options.metadata.get("k"),
        Some(&RouteOptionValue::String("v".to_owned()))
    );

    let ws_opt_route = server
        .ws_with_options(
            &scoped,
            "/chat",
            Arc::new(|_req, accept| {
                Box::pin(async move {
                    let _ws = accept(WsAcceptOptions::default()).await?;
                    Ok(None)
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();
    assert_eq!(
        ws_opt_route.descriptor().options.body_limit,
        Some(BodyLimit::Bytes(256))
    );

    ctx.fiber().dispose().await.unwrap();
}

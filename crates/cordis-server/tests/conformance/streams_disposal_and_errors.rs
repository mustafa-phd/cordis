use super::harness::*;

#[tokio::test]
async fn stream_body_concurrent_reads_and_flush() {
    let (ctx, server) = setup_default().await;
    let inspected = Arc::new(Mutex::new(String::new()));
    let concurrent_pair = Arc::new(Mutex::new((String::new(), String::new())));

    let insp = Arc::clone(&inspected);
    server
        .get(
            &ctx,
            "/stream1",
            Arc::new(move |_req, res, _next| {
                let insp = Arc::clone(&insp);
                Box::pin(async move {
                    let s = stream::iter(vec![
                        Ok(cordis_server::Bytes::from_static(b"hello")),
                        Ok(cordis_server::Bytes::from_static(b" ")),
                        Ok(cordis_server::Bytes::from_static(b"world")),
                    ]);
                    res.set_body_stream(Box::pin(s));
                    *insp.lock().unwrap() = res.read_text().await?;
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let pair = Arc::clone(&concurrent_pair);
    server
        .get(
            &ctx,
            "/stream2",
            Arc::new(move |_req, res, _next| {
                let pair = Arc::clone(&pair);
                Box::pin(async move {
                    let s = stream::iter(vec![
                        Ok(cordis_server::Bytes::from_static(b"foo")),
                        Ok(cordis_server::Bytes::from_static(b"bar")),
                    ]);
                    res.set_body_stream(Box::pin(s));
                    let (a, b) = tokio::join!(res.read_text(), res.read_text());
                    *pair.lock().unwrap() = (a?, b?);
                    res.text("done");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let p = server.port();

    let r = http_request(p, "GET", "/stream1", &[], None).await;
    assert_eq!(r.text(), "hello world");
    assert_eq!(*inspected.lock().unwrap(), "hello world");

    let r = http_request(p, "GET", "/stream2", &[], None).await;
    assert_eq!(r.text(), "done");
    assert_eq!(
        *concurrent_pair.lock().unwrap(),
        ("foobar".to_owned(), "foobar".to_owned())
    );

    ctx.fiber().dispose().await.unwrap();
}

// ============================================================================
// 10. Route disposal & fiber-scoped disposal
// ============================================================================

#[tokio::test]
async fn route_disposal_and_fiber_cleanup() {
    let (ctx, server) = setup_default().await;
    let route = server
        .get(
            &ctx,
            "/temp",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.text("exists");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let p = server.port();
    assert_eq!(http_request(p, "GET", "/temp", &[], None).await.status, 200);

    route.dispose();
    assert_eq!(http_request(p, "GET", "/temp", &[], None).await.status, 404);

    // Child fiber registration + automatic cleanup on fiber.dispose()
    let srv_clone = server.clone();
    let plugin = ctx
        .use_component(Component::new(move |sub_ctx| {
            srv_clone
                .get(
                    &sub_ctx,
                    "/plugin-route",
                    Arc::new(|_req, res, _next| {
                        Box::pin(async move {
                            res.text("from-plugin");
                            Ok(None)
                        })
                    }),
                    RouteOptions::default(),
                )
                .map_err(|e| CoreError::custom(e.to_string()))?;
            Ok(EffectOutput::None)
        }))
        .unwrap();
    ctx.flush().await;

    assert_eq!(
        http_request(p, "GET", "/plugin-route", &[], None)
            .await
            .status,
        200
    );

    plugin.dispose().await.unwrap();
    assert_eq!(
        http_request(p, "GET", "/plugin-route", &[], None)
            .await
            .status,
        404
    );

    ctx.fiber().dispose().await.unwrap();
}

// ============================================================================
// 11. publicUrl resolution
// ============================================================================

#[tokio::test]
async fn public_url_resolution_all_cases() {
    let (ctx, server) = setup_default().await;
    assert_eq!(
        server.public_url(),
        format!("http://127.0.0.1:{}", server.port())
    );

    // Wildcard host 0.0.0.0 -> 127.0.0.1
    server.set_host("0.0.0.0");
    assert_eq!(
        server.public_url(),
        format!("http://127.0.0.1:{}", server.port())
    );

    // IPv6 host bracketing
    server.set_host("::1");
    server.set_port(8080);
    assert_eq!(server.public_url(), "http://[::1]:8080");

    // Port 80 & 443 omission
    server.set_host("example.com");
    server.set_port(80);
    assert_eq!(server.public_url(), "http://example.com");
    server.set_port(443);
    assert_eq!(server.public_url(), "https://example.com");

    // Intercept path prefix appended to public_url
    let scoped = ctx.intercept::<Server>(ServerIntercept::with_path("/api"));
    assert_eq!(server.public_url_for(&scoped), "https://example.com/api");
    ctx.fiber().dispose().await.unwrap();

    // Explicit config.public_url with trailing slash trimmed
    let (ctx2, server2) = setup(ServerConfig {
        public_url: Some("https://example.com/".to_owned()),
        ..ServerConfig::default()
    })
    .await;
    assert_eq!(server2.public_url(), "https://example.com");
    ctx2.fiber().dispose().await.unwrap();
}

// ============================================================================
// 12. Error handling & malformed percent-encoded paths
// ============================================================================

#[tokio::test]
async fn error_handling_500_400_malformed_and_claimed_status() {
    let (ctx, server) = setup_default().await;

    server
        .get(
            &ctx,
            "/error",
            Arc::new(|_req, _res, _next| {
                Box::pin(async move { Err(ServerError::internal("test error")) })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/files/:name",
            Arc::new(|req, res, _next| {
                Box::pin(async move {
                    res.text(req.params().get("name").unwrap_or("").to_owned());
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/error-claimed",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.set_status(503);
                    Err(ServerError::internal("test error"))
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let p = server.port();

    assert_eq!(
        http_request(p, "GET", "/error", &[], None).await.status,
        500
    );
    assert_eq!(
        http_request(p, "GET", "/files/%", &[], None).await.status,
        400
    );
    assert_eq!(
        http_request(p, "GET", "/files/%zz", &[], None).await.status,
        400
    );
    assert_eq!(
        http_request(p, "GET", "/missing/%FF", &[], None)
            .await
            .status,
        400
    );
    assert_eq!(
        http_request(p, "GET", "/error-claimed", &[], None)
            .await
            .status,
        503
    );

    ctx.fiber().dispose().await.unwrap();
}

// ============================================================================
// 13. WebSocket routing (all 15 scenarios)
// ============================================================================

#[tokio::test]
async fn websocket_accept_404_400_client_tracking_and_dispose() {
    let (ctx, server) = setup_default().await;
    let route = server
        .ws(&ctx, "/ws", None, RouteOptions::default())
        .unwrap();
    let _param_route = server
        .ws(&ctx, "/ws/:name", None, RouteOptions::default())
        .unwrap();

    let p = server.port();

    // Unmatched -> 404
    let err = WsClient::connect(p, "/no-such-ws").await.err().unwrap();
    assert_eq!(err.status, 404);

    // Malformed percent-encoded upgrade -> 400
    assert_eq!(
        WsClient::connect(p, "/ws/%").await.err().unwrap().status,
        400
    );
    assert_eq!(
        WsClient::connect(p, "/ws/%zz").await.err().unwrap().status,
        400
    );

    // Accept and track clients
    let mut client = WsClient::connect(p, "/ws").await.expect("ws open");
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(route.client_count(), 1);
    assert_eq!(route.clients()[0].ready_state(), WsReadyState::Open);

    // Clean up on client close
    let closed_notify = Arc::new(Notify::new());
    let cn = Arc::clone(&closed_notify);
    route.clients()[0].on_close(move |_, _| cn.notify_one());
    client.send_close().await;
    let _ = tokio::time::timeout(Duration::from_secs(2), closed_notify.notified()).await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(route.client_count(), 0);

    // Close clients on route dispose
    let mut client2 = WsClient::connect(p, "/ws").await.expect("ws open 2");
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(route.client_count(), 1);
    route.dispose();
    assert!(client2.wait_closed().await);

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn websocket_handlers_rejections_and_upgrade_cascade() {
    let (ctx, server) = setup_default().await;
    let p = server.port();

    // Handler with accept & message
    let messages = Arc::new(Mutex::new(Vec::<String>::new()));
    let msgs = Arc::clone(&messages);
    server
        .ws(
            &ctx,
            "/ws-msg",
            Some(Arc::new(move |_req, accept| {
                let msgs = Arc::clone(&msgs);
                Box::pin(async move {
                    let ws = accept().await?;
                    ws.on_message(move |m| {
                        if let WsMessage::Text(t) = m {
                            msgs.lock().unwrap().push(t);
                        }
                    });
                    Ok(None)
                })
            })),
            RouteOptions::default(),
        )
        .unwrap();

    // Handler throws -> 500
    server
        .ws(
            &ctx,
            "/ws-throw",
            Some(Arc::new(|_req, _accept| {
                Box::pin(async move { Err(ServerError::internal("ws error")) })
            })),
            RouteOptions::default(),
        )
        .unwrap();

    // Handler does not accept or return Response -> 500
    server
        .ws(
            &ctx,
            "/ws-noop",
            Some(Arc::new(|_req, _accept| Box::pin(async move { Ok(None) }))),
            RouteOptions::default(),
        )
        .unwrap();

    // Handler returns Response with hop-by-hop headers stripped
    server
        .ws(
            &ctx,
            "/ws-reject",
            Some(Arc::new(|_req, _accept| {
                Box::pin(async move {
                    Ok(Some(
                        HttpResponseData::new(403, b"forbidden reason".to_vec())
                            .with_header("x-reason", "denied")
                            .with_header("keep-alive", "timeout=5")
                            .with_header("connection", "x-hop-only")
                            .with_header("x-hop-only", "secret"),
                    ))
                })
            })),
            RouteOptions::default(),
        )
        .unwrap();

    // Handler returns Response AFTER accept() -> ignored, socket stays functional
    server
        .ws(
            &ctx,
            "/ws-echo-after",
            Some(Arc::new(|_req, accept| {
                Box::pin(async move {
                    let ws = accept().await?;
                    let ws_echo = ws.clone();
                    ws.on_message(move |m| ws_echo.send(m));
                    Ok(Some(HttpResponseData::new(400, b"too late".to_vec())))
                })
            })),
            RouteOptions::default(),
        )
        .unwrap();

    let mut c = WsClient::connect(p, "/ws-msg").await.ok().unwrap();
    c.send_text("hello").await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(*messages.lock().unwrap(), vec!["hello"]);
    c.send_close().await;

    assert_eq!(
        WsClient::connect(p, "/ws-throw")
            .await
            .err()
            .unwrap()
            .status,
        500
    );
    assert_eq!(
        WsClient::connect(p, "/ws-noop").await.err().unwrap().status,
        500
    );

    let rej = WsClient::connect(p, "/ws-reject").await.err().unwrap();
    assert_eq!(rej.status, 403);
    assert_eq!(rej.header("x-reason").as_deref(), Some("denied"));
    assert_eq!(rej.header("keep-alive"), None);
    assert_eq!(rej.header("x-hop-only"), None);
    assert_eq!(rej.text(), "forbidden reason");

    let mut c_echo = WsClient::connect(p, "/ws-echo-after").await.ok().unwrap();
    c_echo.send_text("ping").await;
    let (opcode, payload) = c_echo.read_frame().await.expect("echo frame");
    assert_eq!(opcode, 0x1);
    assert_eq!(String::from_utf8_lossy(&payload), "ping");
    c_echo.send_close().await;

    // server/upgrade cascade: reject with 401
    let disp = ctx
        .events()
        .on_cascade_async::<ServerUpgradeEvent, _>(
            |_payload, _next| {
                Box::pin(async move {
                    Ok(Ok(Some(
                        HttpResponseData::new(401, b"unauthorized".to_vec())
                            .with_header("www-authenticate", "Bearer"),
                    )))
                })
            },
            EventOptions::default(),
        )
        .unwrap();
    let r = WsClient::connect(p, "/ws-msg").await.err().unwrap();
    assert_eq!(r.status, 401);
    assert_eq!(r.header("www-authenticate").as_deref(), Some("Bearer"));
    assert_eq!(r.text(), "unauthorized");
    disp.dispose_sync().unwrap();

    // server/upgrade throws unexpected -> 500
    let disp = ctx
        .events()
        .on_cascade_async::<ServerUpgradeEvent, _>(
            |_payload, _next| {
                Box::pin(async move { Ok(Err(ServerError::internal("upgrade fail"))) })
            },
            EventOptions::default(),
        )
        .unwrap();
    assert_eq!(
        WsClient::connect(p, "/ws-msg").await.err().unwrap().status,
        500
    );
    disp.dispose_sync().unwrap();

    // server/upgrade throws ValidationError -> 422 JSON
    let disp = ctx
        .events()
        .on_cascade_async::<ServerUpgradeEvent, _>(
            |_payload, _next| {
                Box::pin(async move {
                    Ok(Err(ServerError::Validation(ValidationError::new(vec![
                        ValidationIssue::new("invalid upgrade parameter"),
                    ]))))
                })
            },
            EventOptions::default(),
        )
        .unwrap();
    let r = WsClient::connect(p, "/ws-msg").await.err().unwrap();
    assert_eq!(r.status, 422);
    assert!(
        r.header("content-type")
            .unwrap_or_default()
            .contains("application/json")
    );
    assert_eq!(
        r.json()["issues"][0]["message"],
        "invalid upgrade parameter"
    );
    disp.dispose_sync().unwrap();

    // Legacy server/upgrade listener ignores next() return value -> preserves ws handler 418 Response
    server
        .ws(
            &ctx,
            "/ws-418",
            Some(Arc::new(|_req, _accept| {
                Box::pin(async move { Ok(Some(HttpResponseData::new(418, b"rejected".to_vec()))) })
            })),
            RouteOptions::default(),
        )
        .unwrap();
    let disp = ctx
        .events()
        .on_cascade_async::<ServerUpgradeEvent, _>(
            |_payload, next| {
                Box::pin(async move {
                    let _ = next().await?;
                    Ok(Ok(None))
                })
            },
            EventOptions::default(),
        )
        .unwrap();
    let r = WsClient::connect(p, "/ws-418").await.err().unwrap();
    assert_eq!(r.status, 418);
    assert_eq!(r.text(), "rejected");
    disp.dispose_sync().unwrap();

    ctx.fiber().dispose().await.unwrap();
}

// ============================================================================
// 14, 15, 17. Intercept path prefix, RouteOptions, server/route-request,
//             server/route-check bail, and Route.pattern separation
// ============================================================================

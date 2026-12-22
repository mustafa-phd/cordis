use super::harness::*;

#[tokio::test]
async fn http_error_json_parse_errors_logging_and_server_error_cascade() {
    let (ctx, server) = setup_default().await;
    let error_logs = Arc::new(Mutex::new(Vec::<String>::new()));
    let logs_clone = Arc::clone(&error_logs);
    ctx.provide_named(
        "std:logger",
        Arc::new(ServerLogger::new(move |msg| {
            logs_clone.lock().unwrap().push(msg.to_owned());
        })),
    )
    .unwrap();

    let validator_called = Arc::new(AtomicBool::new(false));
    let vc = Arc::clone(&validator_called);
    server
        .post(
            &ctx,
            "/parse",
            Arc::new(move |req, res, _next| {
                let vc = Arc::clone(&vc);
                Box::pin(async move {
                    let val: cordis_server::JsonValue = req
                        .json_validated(move |v| {
                            Box::pin(async move {
                                vc.store(true, Ordering::SeqCst);
                                Ok(v)
                            })
                        })
                        .await?;
                    res.json(&val)?;
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/not-found",
            Arc::new(|_req, _res, _next| {
                Box::pin(async move {
                    let mut details = BTreeMap::new();
                    details.insert("id".to_owned(), RouteOptionValue::String("42".to_owned()));
                    Err(HttpError::new(404, Some("User not found"))
                        .with_code("USER_NOT_FOUND")
                        .with_details(RouteOptionValue::Map(details))
                        .with_header("x-error-id", "err-42")
                        .into())
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/rate-limited",
            Arc::new(|_req, _res, _next| {
                Box::pin(async move {
                    Err(HttpError::new(429, None::<String>)
                        .with_header("retry-after", "60")
                        .into())
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/upstream-503",
            Arc::new(|_req, _res, _next| {
                Box::pin(async move { Err(HttpError::new(503, Some("Maintenance")).into()) })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/boom",
            Arc::new(|_req, _res, _next| {
                Box::pin(
                    async move { Err(ServerError::internal("secret database password leaked")) },
                )
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/claimed-http-error",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.set_status(202)
                        .set_header("x-preserved", "yes")
                        .text("already written");
                    Err(HttpError::new(400, Some("Too late")).into())
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let p = server.port();

    // Malformed & empty JSON -> 400 INVALID_JSON, validator not called, no error logs
    let r = http_request(
        p,
        "POST",
        "/parse",
        &[("content-type", "application/json")],
        Some(b"{invalid"),
    )
    .await;
    assert_eq!(r.status, 400);
    let r_json = r.json();
    assert_eq!(r_json["status"], 400);
    assert_eq!(r_json["message"], "Invalid JSON body");
    assert_eq!(r_json["code"], "INVALID_JSON");
    assert_eq!(r_json["details"]["kind"], "syntax");
    let r_reason = r_json["details"]["reason"].as_str().expect("reason string");
    assert!(!r_reason.is_empty());
    assert!(
        r_reason.contains("line 1") && r_reason.contains("column 2"),
        "expected line/column in reason, got: {r_reason}"
    );
    let r_empty = http_request(
        p,
        "POST",
        "/parse",
        &[("content-type", "application/json")],
        Some(b""),
    )
    .await;
    assert_eq!(r_empty.status, 400);
    assert_eq!(r_empty.json()["code"], "INVALID_JSON");
    assert!(!validator_called.load(Ordering::SeqCst));
    assert!(error_logs.lock().unwrap().is_empty());

    // 404 & 429 HttpError
    let r404 = http_request(p, "GET", "/not-found", &[], None).await;
    assert_eq!(r404.status, 404);
    assert_eq!(r404.header("x-error-id").as_deref(), Some("err-42"));
    assert_eq!(
        r404.json(),
        sonic_rs::json!({
            "status": 404,
            "message": "User not found",
            "code": "USER_NOT_FOUND",
            "details": { "id": "42" },
        })
    );

    let r429 = http_request(p, "GET", "/rate-limited", &[], None).await;
    assert_eq!(r429.status, 429);
    assert_eq!(r429.header("retry-after").as_deref(), Some("60"));
    assert_eq!(
        r429.json(),
        sonic_rs::json!({
            "status": 429,
            "message": "Too Many Requests",
        })
    );
    assert!(error_logs.lock().unwrap().is_empty());

    // 503 HttpError logs
    let r503 = http_request(p, "GET", "/upstream-503", &[], None).await;
    assert_eq!(r503.status, 503);
    assert_eq!(error_logs.lock().unwrap().len(), 1);

    // Unexpected 500 does not leak internal message
    let r500 = http_request(p, "GET", "/boom", &[], None).await;
    assert_eq!(r500.status, 500);
    assert!(!r500.text().contains("secret database password"));
    assert_eq!(
        r500.json(),
        sonic_rs::json!({
            "status": 500,
            "message": "Internal Server Error",
        })
    );
    assert_eq!(error_logs.lock().unwrap().len(), 2);

    // Claimed response preserved
    let r_claimed = http_request(p, "GET", "/claimed-http-error", &[], None).await;
    assert_eq!(r_claimed.status, 202);
    assert_eq!(r_claimed.header("x-preserved").as_deref(), Some("yes"));
    assert_eq!(r_claimed.text(), "already written");

    // server/error cascade listener + fiber disposal
    server
        .get(
            &ctx,
            "/fail",
            Arc::new(|_req, _res, _next| {
                Box::pin(async move {
                    Err(HttpError::new(403, Some("Denied"))
                        .with_code("DENIED")
                        .into())
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let plugin = ctx
        .use_component(Component::new(|sub_ctx| {
            sub_ctx.events().on_cascade_async::<ServerErrorEvent, _>(
                |payload, _next| {
                    Box::pin(async move {
                        let (status, code) = match &payload.error {
                            ServerError::Http(e) => (
                                e.status,
                                e.code.clone().unwrap_or_else(|| "UNKNOWN".to_owned()),
                            ),
                            _ => (500, "UNKNOWN".to_owned()),
                        };
                        payload
                            .res
                            .set_status(status)
                            .set_header("x-custom-error-handler", "true")
                            .json(&sonic_rs::json!({
                                "handledBy": "plugin",
                                "path": payload.req.path(),
                                "code": code,
                            }))
                            .map_err(|e| CoreError::custom(e.to_string()))?;
                        Ok(Ok(()))
                    })
                },
                EventOptions::default(),
            )?;
            Ok(EffectOutput::None)
        }))
        .unwrap();
    ctx.flush().await;

    let custom = http_request(p, "GET", "/fail", &[], None).await;
    assert_eq!(custom.status, 403);
    assert_eq!(
        custom.header("x-custom-error-handler").as_deref(),
        Some("true")
    );
    assert_eq!(custom.json()["handledBy"], "plugin");

    plugin.dispose().await.unwrap();
    let fallback = http_request(p, "GET", "/fail", &[], None).await;
    assert_eq!(fallback.status, 403);
    assert_eq!(fallback.header("x-custom-error-handler"), None);
    assert_eq!(fallback.json()["code"], "DENIED");

    // server/error observe and delegate to next()
    let observed = Arc::new(AtomicUsize::new(0));
    let obs = Arc::clone(&observed);
    ctx.events()
        .on_cascade_async::<ServerErrorEvent, _>(
            move |_payload, next| {
                let obs = Arc::clone(&obs);
                Box::pin(async move {
                    obs.fetch_add(1, Ordering::SeqCst);
                    next().await
                })
            },
            EventOptions::default(),
        )
        .unwrap();

    let r_obs = http_request(p, "GET", "/fail", &[], None).await;
    assert_eq!(r_obs.status, 403);
    assert_eq!(observed.load(Ordering::SeqCst), 1);

    ctx.fiber().dispose().await.unwrap();
}

// ============================================================================
// 21. Graceful shutdown and keep-alive drain
// ============================================================================

#[tokio::test]
async fn graceful_shutdown_defaults_and_idle_keepalive() {
    let defaults = ServerConfig::default();
    assert_eq!(
        defaults.force_close_connections,
        ForceCloseConnections::Idle
    );
    assert!(defaults.return_503_on_closing);
    assert_eq!(defaults.close_timeout_ms, Some(DEFAULT_CLOSE_TIMEOUT_MS));
    assert_eq!(DEFAULT_CLOSE_TIMEOUT_MS, 10_000);

    let (ctx, server) = setup_default().await;
    server
        .get(
            &ctx,
            "/ping",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.text("pong");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    // Hold an idle HTTP/1.1 keep-alive connection open
    let mut sock = TcpStream::connect(("127.0.0.1", server.port()))
        .await
        .unwrap();
    sock.write_all(b"GET /ping HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n")
        .await
        .unwrap();
    let mut buf = [0u8; 512];
    let n = sock.read(&mut buf).await.unwrap();
    assert!(String::from_utf8_lossy(&buf[..n]).contains("pong"));

    let started = Instant::now();
    ctx.fiber().dispose().await.unwrap();
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[tokio::test]
async fn graceful_shutdown_503_on_closing_and_ws_503_and_opt_out() {
    // Case A: return_503_on_closing = true (HTTP pipelined follow-up)
    let (ctx, server) = setup_default().await;
    let (started_tx, started_rx) = oneshot::channel::<()>();
    let started_tx = Arc::new(Mutex::new(Some(started_tx)));
    let (release_tx, release_rx) = oneshot::channel::<()>();
    let release_rx = Arc::new(tokio::sync::Mutex::new(Some(release_rx)));

    server
        .get(
            &ctx,
            "/slow",
            Arc::new(move |_req, res, _next| {
                let stx = Arc::clone(&started_tx);
                let rrx = Arc::clone(&release_rx);
                Box::pin(async move {
                    if let Some(tx) = stx.lock().unwrap().take() {
                        let _ = tx.send(());
                    }
                    if let Some(rx) = rrx.lock().await.take() {
                        let _ = rx.await;
                    }
                    res.text("completed");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();
    server
        .get(
            &ctx,
            "/fast",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.text("ok");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let mut sock = TcpStream::connect(("127.0.0.1", server.port()))
        .await
        .unwrap();
    sock.write_all(b"GET /slow HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n")
        .await
        .unwrap();
    started_rx.await.unwrap();

    let dispose_fut = ctx.fiber().dispose();
    tokio::pin!(dispose_fut);
    tokio::select! {
        _ = &mut dispose_fut => panic!("dispose should wait for /slow"),
        _ = tokio::time::sleep(Duration::from_millis(30)) => {}
    }
    assert!(server.closing());

    // Send follow-up request on same active keep-alive socket while closing
    sock.write_all(b"GET /fast HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n")
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    let _ = release_tx.send(());

    let mut raw = Vec::new();
    let (_, _) = tokio::join!(dispose_fut, sock.read_to_end(&mut raw));
    let raw_str = String::from_utf8_lossy(&raw);
    assert!(raw_str.contains("200 OK"), "raw={raw_str}");
    assert!(raw_str.contains("completed"), "raw={raw_str}");
    assert!(raw_str.contains("503 Service Unavailable"), "raw={raw_str}");
    assert!(
        raw_str.to_ascii_lowercase().contains("connection: close"),
        "raw={raw_str}"
    );

    // Case B: WebSocket upgrade arriving during closing -> 503 + Connection: close
    let (ctx2, server2) = setup_default().await;
    let (stx2, srx2) = oneshot::channel::<()>();
    let stx2 = Arc::new(Mutex::new(Some(stx2)));
    let (rtx2, rrx2) = oneshot::channel::<()>();
    let rrx2 = Arc::new(tokio::sync::Mutex::new(Some(rrx2)));

    server2
        .get(
            &ctx2,
            "/slow",
            Arc::new(move |_req, res, _next| {
                let stx = Arc::clone(&stx2);
                let rrx = Arc::clone(&rrx2);
                Box::pin(async move {
                    if let Some(tx) = stx.lock().unwrap().take() {
                        let _ = tx.send(());
                    }
                    if let Some(rx) = rrx.lock().await.take() {
                        let _ = rx.await;
                    }
                    res.text("done");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();
    server2
        .ws(&ctx2, "/ws", None, RouteOptions::default())
        .unwrap();

    let mut sock2 = TcpStream::connect(("127.0.0.1", server2.port()))
        .await
        .unwrap();
    sock2
        .write_all(b"GET /slow HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n")
        .await
        .unwrap();
    srx2.await.unwrap();

    let dispose2 = ctx2.fiber().dispose();
    tokio::pin!(dispose2);
    tokio::select! {
        _ = &mut dispose2 => panic!("dispose2 should wait for /slow"),
        _ = tokio::time::sleep(Duration::from_millis(30)) => {}
    }

    sock2
        .write_all(
            b"GET /ws HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    let _ = rtx2.send(());

    let mut raw2 = Vec::new();
    let (_, _) = tokio::join!(dispose2, sock2.read_to_end(&mut raw2));
    let raw2_str = String::from_utf8_lossy(&raw2);
    assert!(
        raw2_str.contains("503 Service Unavailable"),
        "raw2={raw2_str}"
    );
    assert!(
        raw2_str.to_ascii_lowercase().contains("connection: close"),
        "raw2={raw2_str}"
    );

    // Case C: return_503_on_closing = false allows requests during closing
    let (ctx3, server3) = setup(ServerConfig {
        return_503_on_closing: false,
        ..ServerConfig::default()
    })
    .await;
    let (stx3, srx3) = oneshot::channel::<()>();
    let stx3 = Arc::new(Mutex::new(Some(stx3)));
    let (rtx3, rrx3) = oneshot::channel::<()>();
    let rrx3 = Arc::new(tokio::sync::Mutex::new(Some(rrx3)));

    server3
        .get(
            &ctx3,
            "/slow",
            Arc::new(move |_req, res, _next| {
                let stx = Arc::clone(&stx3);
                let rrx = Arc::clone(&rrx3);
                Box::pin(async move {
                    if let Some(tx) = stx.lock().unwrap().take() {
                        let _ = tx.send(());
                    }
                    if let Some(rx) = rrx.lock().await.take() {
                        let _ = rx.await;
                    }
                    res.text("done");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();
    server3
        .get(
            &ctx3,
            "/fast",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.text("ok");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let mut sock3 = TcpStream::connect(("127.0.0.1", server3.port()))
        .await
        .unwrap();
    sock3
        .write_all(b"GET /slow HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n")
        .await
        .unwrap();
    srx3.await.unwrap();

    let dispose3 = ctx3.fiber().dispose();
    tokio::pin!(dispose3);
    tokio::select! {
        _ = &mut dispose3 => panic!("dispose3 should wait for /slow"),
        _ = tokio::time::sleep(Duration::from_millis(30)) => {}
    }

    sock3
        .write_all(b"GET /fast HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    let _ = rtx3.send(());

    let mut raw3 = Vec::new();
    let (_, _) = tokio::join!(dispose3, sock3.read_to_end(&mut raw3));
    let raw3_str = String::from_utf8_lossy(&raw3);
    assert!(raw3_str.contains("done"), "raw3={raw3_str}");
    assert_eq!(raw3_str.matches("200 OK").count(), 2, "raw3={raw3_str}");
    assert!(!raw3_str.contains("503"), "raw3={raw3_str}");
}

#[tokio::test]
async fn graceful_shutdown_close_timeout_escalation_and_force_close() {
    // Timeout escalation
    let (ctx, server) = setup(ServerConfig {
        close_timeout_ms: Some(100),
        ..ServerConfig::default()
    })
    .await;
    let (stx, srx) = oneshot::channel::<()>();
    let stx = Arc::new(Mutex::new(Some(stx)));
    server
        .get(
            &ctx,
            "/hang",
            Arc::new(move |_req, _res, _next| {
                let stx = Arc::clone(&stx);
                Box::pin(async move {
                    if let Some(tx) = stx.lock().unwrap().take() {
                        let _ = tx.send(());
                    }
                    std::future::pending::<()>().await;
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let port = server.port();
    let hang_task = tokio::spawn(async move {
        let mut sock = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let _ = sock
            .write_all(b"GET /hang HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await;
        let mut buf = Vec::new();
        let _ = sock.read_to_end(&mut buf).await;
        buf
    });
    srx.await.unwrap();

    let started = Instant::now();
    ctx.fiber().dispose().await.unwrap();
    let elapsed = started.elapsed();
    assert!(elapsed >= Duration::from_millis(80), "elapsed={elapsed:?}");
    assert!(elapsed < Duration::from_secs(3), "elapsed={elapsed:?}");
    let _ = tokio::time::timeout(Duration::from_secs(2), hang_task).await;

    // Immediate force close
    let (ctx2, server2) = setup(ServerConfig {
        force_close_connections: ForceCloseConnections::Force,
        close_timeout_ms: Some(10_000),
        ..ServerConfig::default()
    })
    .await;
    let (stx2, srx2) = oneshot::channel::<()>();
    let stx2 = Arc::new(Mutex::new(Some(stx2)));
    server2
        .get(
            &ctx2,
            "/hang",
            Arc::new(move |_req, _res, _next| {
                let stx = Arc::clone(&stx2);
                Box::pin(async move {
                    if let Some(tx) = stx.lock().unwrap().take() {
                        let _ = tx.send(());
                    }
                    std::future::pending::<()>().await;
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let port2 = server2.port();
    let hang_task2 = tokio::spawn(async move {
        let mut sock = TcpStream::connect(("127.0.0.1", port2)).await.unwrap();
        let _ = sock
            .write_all(b"GET /hang HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await;
        let mut buf = Vec::new();
        let _ = sock.read_to_end(&mut buf).await;
        buf
    });
    srx2.await.unwrap();

    let started2 = Instant::now();
    ctx2.fiber().dispose().await.unwrap();
    assert!(started2.elapsed() < Duration::from_secs(2));
    let _ = tokio::time::timeout(Duration::from_secs(2), hang_task2).await;
}

// ============================================================================
// 22. Postcard serialization round-trips & WASM-only plugin route registration
// ============================================================================

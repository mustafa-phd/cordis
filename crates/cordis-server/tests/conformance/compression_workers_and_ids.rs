use super::harness::*;

#[tokio::test]
async fn dynamic_http_compression_parity_and_guards() {
    use std::io::Read;

    let (ctx, server) = setup(ServerConfig::default()).await;
    let payload = "cordis dynamic compression payload line\n".repeat(64); // > 1024 bytes

    let p_large = payload.clone();
    server
        .get(
            &ctx,
            "/large",
            Arc::new(move |_req, res, _next| {
                let body = p_large.clone();
                Box::pin(async move {
                    res.set_header("etag", "\"strong-123\"");
                    res.text(body);
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/small",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.set_header("etag", "\"small-1\"");
                    res.text("too small to compress");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let p_vary = payload.clone();
    server
        .get(
            &ctx,
            "/vary-origin",
            Arc::new(move |_req, res, _next| {
                let body = p_vary.clone();
                Box::pin(async move {
                    res.set_header("vary", "Origin");
                    res.text(body);
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let p_vary_dup = payload.clone();
    server
        .get(
            &ctx,
            "/vary-dup",
            Arc::new(move |_req, res, _next| {
                let body = p_vary_dup.clone();
                Box::pin(async move {
                    res.set_header("vary", "Origin, Accept-Encoding");
                    res.text(body);
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let p_vary_star = payload.clone();
    server
        .get(
            &ctx,
            "/vary-star",
            Arc::new(move |_req, res, _next| {
                let body = p_vary_star.clone();
                Box::pin(async move {
                    res.set_header("vary", "*");
                    res.text(body);
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let p_notrans = payload.clone();
    server
        .get(
            &ctx,
            "/no-transform",
            Arc::new(move |_req, res, _next| {
                let body = p_notrans.clone();
                Box::pin(async move {
                    res.set_header("cache-control", "public, no-transform, max-age=60");
                    res.text(body);
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let p_sse = payload.clone();
    server
        .get(
            &ctx,
            "/events",
            Arc::new(move |_req, res, _next| {
                let body = p_sse.clone();
                Box::pin(async move {
                    res.set_header("content-type", "text/event-stream");
                    res.bytes(body.into_bytes());
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let p_pre = payload.clone();
    server
        .get(
            &ctx,
            "/preencoded",
            Arc::new(move |_req, res, _next| {
                let body = p_pre.clone();
                Box::pin(async move {
                    res.set_header("content-encoding", "gzip");
                    res.text(body);
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let p_206 = payload.clone();
    server
        .get(
            &ctx,
            "/partial",
            Arc::new(move |_req, res, _next| {
                let body = p_206.clone();
                Box::pin(async move {
                    res.set_status(206);
                    res.text(body);
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let p_disabled = payload.clone();
    server
        .get(
            &ctx,
            "/no-comp-route",
            Arc::new(move |_req, res, _next| {
                let body = p_disabled.clone();
                Box::pin(async move {
                    res.text(body);
                    Ok(None)
                })
            }),
            RouteOptions::new().with_compression(cordis_server::CompressionOptions::disabled()),
        )
        .unwrap();

    let port = server.port();

    // 1. Default preference order: br > gzip > deflate
    let r_br = http_request(
        port,
        "GET",
        "/large",
        &[("Accept-Encoding", "gzip, deflate, br")],
        None,
    )
    .await;
    assert_eq!(r_br.status, 200);
    assert_eq!(r_br.header("content-encoding").as_deref(), Some("br"));
    assert_eq!(r_br.header("etag").as_deref(), Some("W/\"strong-123\""));
    assert_eq!(r_br.header("vary").as_deref(), Some("Accept-Encoding"));
    let mut decompressed_br = String::new();
    brotli::Decompressor::new(r_br.body.as_slice(), 4096)
        .read_to_string(&mut decompressed_br)
        .unwrap();
    assert_eq!(decompressed_br, payload);

    // 2. Gzip negotiation
    let r_gz = http_request(
        port,
        "GET",
        "/large",
        &[("Accept-Encoding", "gzip, deflate")],
        None,
    )
    .await;
    assert_eq!(r_gz.status, 200);
    assert_eq!(r_gz.header("content-encoding").as_deref(), Some("gzip"));
    let mut decompressed_gz = String::new();
    flate2::read::GzDecoder::new(r_gz.body.as_slice())
        .read_to_string(&mut decompressed_gz)
        .unwrap();
    assert_eq!(decompressed_gz, payload);

    // 3. Deflate negotiation
    let r_df = http_request(
        port,
        "GET",
        "/large",
        &[("Accept-Encoding", "deflate")],
        None,
    )
    .await;
    assert_eq!(r_df.status, 200);
    assert_eq!(r_df.header("content-encoding").as_deref(), Some("deflate"));
    let mut decompressed_df = String::new();
    flate2::read::ZlibDecoder::new(r_df.body.as_slice())
        .read_to_string(&mut decompressed_df)
        .unwrap();
    assert_eq!(decompressed_df, payload);

    // 4. Below 1024B threshold bypasses compression and keeps strong ETag
    let r_small = http_request(
        port,
        "GET",
        "/small",
        &[("Accept-Encoding", "br, gzip, deflate")],
        None,
    )
    .await;
    assert_eq!(r_small.header("content-encoding"), None);
    assert_eq!(r_small.header("etag").as_deref(), Some("\"small-1\""));
    assert_eq!(r_small.text(), "too small to compress");

    // 5. Vary handling: append, no duplicate, preserve Vary: *
    let r_v1 = http_request(
        port,
        "GET",
        "/vary-origin",
        &[("Accept-Encoding", "gzip")],
        None,
    )
    .await;
    assert_eq!(
        r_v1.header("vary").as_deref(),
        Some("Origin, Accept-Encoding")
    );

    let r_v2 = http_request(
        port,
        "GET",
        "/vary-dup",
        &[("Accept-Encoding", "gzip")],
        None,
    )
    .await;
    assert_eq!(
        r_v2.header("vary").as_deref(),
        Some("Origin, Accept-Encoding")
    );

    let r_v3 = http_request(
        port,
        "GET",
        "/vary-star",
        &[("Accept-Encoding", "gzip")],
        None,
    )
    .await;
    assert_eq!(r_v3.header("vary").as_deref(), Some("*"));

    // 6. Bypasses: Cache-Control: no-transform, text/event-stream, existing Content-Encoding, 206, per-route disable
    let r_nt = http_request(
        port,
        "GET",
        "/no-transform",
        &[("Accept-Encoding", "br, gzip")],
        None,
    )
    .await;
    assert_eq!(r_nt.header("content-encoding"), None);
    assert_eq!(r_nt.text(), payload);

    let r_sse = http_request(
        port,
        "GET",
        "/events",
        &[("Accept-Encoding", "br, gzip")],
        None,
    )
    .await;
    assert_eq!(r_sse.header("content-encoding"), None);
    assert_eq!(r_sse.text(), payload);

    let r_pre = http_request(
        port,
        "GET",
        "/preencoded",
        &[("Accept-Encoding", "br")],
        None,
    )
    .await;
    assert_eq!(r_pre.header("content-encoding").as_deref(), Some("gzip"));
    assert_eq!(r_pre.text(), payload);

    let r_206 = http_request(
        port,
        "GET",
        "/partial",
        &[("Accept-Encoding", "br, gzip")],
        None,
    )
    .await;
    assert_eq!(r_206.status, 206);
    assert_eq!(r_206.header("content-encoding"), None);

    let r_off = http_request(
        port,
        "GET",
        "/no-comp-route",
        &[("Accept-Encoding", "br, gzip")],
        None,
    )
    .await;
    assert_eq!(r_off.header("content-encoding"), None);
    assert_eq!(r_off.text(), payload);

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn workers_config_multi_worker_concurrency_disposal_and_override() {
    // 1. Default & resolution semantics
    assert_eq!(ServerConfig::default().workers, None);
    assert!(cordis_server::resolve_worker_count(None) >= 1);
    assert_eq!(cordis_server::resolve_worker_count(Some(0)), 1);
    assert_eq!(cordis_server::resolve_worker_count(Some(3)), 3);

    // 2. Postcard round-trip for workers & compression
    let cfg = ServerConfig {
        workers: Some(2),
        compression: cordis_server::CompressionConfig {
            enabled: true,
            threshold: 2048,
            encodings: vec![
                cordis_server::CompressionEncoding::Gzip,
                cordis_server::CompressionEncoding::Br,
            ],
            mime_types: Some(vec!["text/*".to_owned(), "+json".to_owned()]),
        },
        ..ServerConfig::default()
    };
    let bytes = cfg.to_postcard().unwrap();
    assert_eq!(ServerConfig::from_postcard(&bytes).unwrap(), cfg);

    // 3. Explicit workers: Some(1) override
    let (ctx1, srv1) = setup(ServerConfig {
        workers: Some(1),
        ..ServerConfig::default()
    })
    .await;
    assert_eq!(srv1.workers(), 1);
    srv1.get(
        &ctx1,
        "/one",
        Arc::new(|_req, res, _next| {
            Box::pin(async move {
                res.text("single-worker");
                Ok(None)
            })
        }),
        RouteOptions::default(),
    )
    .unwrap();
    let r1 = http_request(srv1.port(), "GET", "/one", &[], None).await;
    assert_eq!(r1.status, 200);
    assert_eq!(r1.text(), "single-worker");
    ctx1.fiber().dispose().await.unwrap();

    // 4. Default multi-worker concurrent handling + dynamic route disposal across workers
    let (ctx, server) = setup(ServerConfig::default()).await;
    assert_eq!(server.workers(), cordis_server::resolve_worker_count(None));

    let route = server
        .get(
            &ctx,
            "/concurrent/:id",
            Arc::new(|req, res, _next| {
                Box::pin(async move {
                    let id = req.params().get("id").unwrap_or("").to_owned();
                    res.text(format!("ok:{id}"));
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let port = server.port();
    let mut handles = Vec::new();
    for i in 0..24usize {
        handles.push(tokio::spawn(async move {
            let r = http_request(port, "GET", &format!("/concurrent/{i}"), &[], None).await;
            (i, r.status, r.text())
        }));
    }
    for h in handles {
        let (i, status, body) = h.await.unwrap();
        assert_eq!(status, 200);
        assert_eq!(body, format!("ok:{i}"));
    }

    // Dispose route and verify every worker immediately observes 404.
    route.dispose();
    for i in 0..12usize {
        let r = http_request(port, "GET", &format!("/concurrent/{i}"), &[], None).await;
        assert_eq!(r.status, 404);
    }

    // Unread POST body to unmatched route (lazy payload must cleanly return 404 without errors).
    let r_unread = http_request(
        port,
        "POST",
        "/does-not-exist",
        &[("Content-Type", "text/plain")],
        Some(b"unread payload body"),
    )
    .await;
    assert_eq!(r_unread.status, 404);

    ctx.fiber().dispose().await.unwrap();
}

// ============================================================================
// 26. Accept-Encoding negotiation on Request
// ============================================================================

#[test]
fn accept_encoding_negotiation_and_request_api() {
    let make_req = |ae: Option<&str>| {
        let mut headers = Headers::new();
        if let Some(v) = ae {
            headers.set("accept-encoding", v);
        }
        Request::new("GET", "/test", headers, None, BodyLimit::default())
    };

    // Absent header accepts only identity
    let req_none = make_req(None);
    assert_eq!(req_none.accepts_encodings(&["br", "gzip"]), None);
    assert_eq!(
        req_none.accepts_encodings(&["br", "identity"]),
        Some("identity")
    );
    assert_eq!(req_none.accepts_encodings_all(), vec!["identity"]);

    // Quality weights, x-gzip alias, server preference tie-breaking
    let req_q = make_req(Some("gzip;q=0.8, br;q=0.9, deflate;q=0.8"));
    assert_eq!(req_q.accepts_encodings(&["gzip", "br"]), Some("br"));
    assert_eq!(
        req_q.accepts_encodings(&["deflate", "gzip"]),
        Some("deflate")
    );
    assert_eq!(req_q.accepts_encodings(&["gzip", "deflate"]), Some("gzip"));
    assert_eq!(req_q.accepts_encodings_all(), vec!["br", "gzip", "deflate"]);

    // x-gzip matches gzip
    let req_xgzip = make_req(Some("x-gzip"));
    assert_eq!(req_xgzip.accepts_encodings(&["br", "gzip"]), Some("gzip"));

    // Explicit q=0 overrides wildcard
    let req_zero = make_req(Some("br;q=0, *;q=0.5"));
    assert_eq!(req_zero.accepts_encodings(&["br", "gzip"]), Some("gzip"));
    assert_eq!(req_zero.accepts_encodings(&["br"]), None);

    // Wildcard q=0 rejects identity too
    let req_reject_all = make_req(Some("*;q=0"));
    assert_eq!(
        req_reject_all.accepts_encodings(&["br", "gzip", "identity"]),
        None
    );

    // Invalid q-values are skipped without panicking
    let req_bad_q = make_req(Some("br;q=invalid, gzip;q=1.5, deflate;q=0.6"));
    assert_eq!(
        req_bad_q.accepts_encodings(&["br", "gzip", "deflate"]),
        Some("deflate")
    );
}

// ============================================================================
// 27. Request ID propagation, latency tracking, and structured error logging
// ============================================================================

#[tokio::test]
async fn request_id_propagation_latency_and_structured_error_logging() {
    let (ctx, server) = setup_default().await;

    let req_logs = Arc::new(Mutex::new(Vec::<cordis_server::RequestLogEntry>::new()));
    let err_logs = Arc::new(Mutex::new(Vec::<cordis_server::ErrorLogEntry>::new()));
    let plain_err_logs = Arc::new(Mutex::new(Vec::<String>::new()));

    let rl = Arc::clone(&req_logs);
    let el = Arc::clone(&err_logs);
    let pl = Arc::clone(&plain_err_logs);
    ctx.provide_named(
        "std:logger",
        Arc::new(
            ServerLogger::new(move |msg| {
                pl.lock().unwrap().push(msg.to_owned());
            })
            .with_request_logger(move |entry| {
                rl.lock().unwrap().push(entry.clone());
            })
            .with_error_logger(move |entry| {
                el.lock().unwrap().push(entry.clone());
            }),
        ),
    )
    .unwrap();

    server
        .get(
            &ctx,
            "/echo-id",
            Arc::new(|req, res, _next| {
                Box::pin(async move {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    res.text(req.id().to_owned());
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/fail-502",
            Arc::new(|_req, _res, _next| {
                Box::pin(async move { Err(HttpError::new(502, Some("Bad Gateway")).into()) })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/fail-500",
            Arc::new(|_req, _res, _next| {
                Box::pin(async move { Err(ServerError::internal("unexpected failure")) })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/fail-400",
            Arc::new(|_req, _res, _next| {
                Box::pin(async move { Err(HttpError::new(400, Some("Bad Request")).into()) })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let p = server.port();

    // 1. Propagated X-Request-Id matches Request::id() and response header
    let r1 = http_request(
        p,
        "GET",
        "/echo-id?foo=1",
        &[("X-Request-Id", "trace-abc-123")],
        None,
    )
    .await;
    assert_eq!(r1.status, 200);
    assert_eq!(r1.text(), "trace-abc-123");
    assert_eq!(r1.header("x-request-id").as_deref(), Some("trace-abc-123"));

    // 2. Generated X-Request-Id when absent
    let r2 = http_request(p, "GET", "/echo-id", &[], None).await;
    assert_eq!(r2.status, 200);
    let gen_id = r2.header("x-request-id").expect("generated x-request-id");
    assert!(!gen_id.is_empty());
    assert_eq!(r2.text(), gen_id);
    assert_ne!(gen_id, "trace-abc-123");

    // 3. 4xx does not emit structured error logs; 5xx and unexpected 500 do
    let r400 = http_request(p, "GET", "/fail-400", &[("X-Request-Id", "req-400")], None).await;
    assert_eq!(r400.status, 400);
    assert_eq!(r400.header("x-request-id").as_deref(), Some("req-400"));
    assert!(err_logs.lock().unwrap().is_empty());

    let r502 = http_request(p, "GET", "/fail-502", &[("X-Request-Id", "req-502")], None).await;
    assert_eq!(r502.status, 502);
    assert_eq!(r502.header("x-request-id").as_deref(), Some("req-502"));

    let r500 = http_request(p, "GET", "/fail-500", &[("X-Request-Id", "req-500")], None).await;
    assert_eq!(r500.status, 500);
    assert_eq!(r500.header("x-request-id").as_deref(), Some("req-500"));

    // Verify latency and request log entries
    {
        let rlogs = req_logs.lock().unwrap();
        assert_eq!(rlogs.len(), 5);
        assert_eq!(rlogs[0].req_id, "trace-abc-123");
        assert_eq!(rlogs[0].method, "GET");
        assert_eq!(rlogs[0].path, "/echo-id");
        assert_eq!(rlogs[0].status, 200);
        assert!(rlogs[0].latency >= Duration::from_millis(4));

        // Verify structured error logs
        let elogs = err_logs.lock().unwrap();
        assert_eq!(elogs.len(), 2);
        assert_eq!(elogs[0].req_id, "req-502");
        assert_eq!(elogs[0].method, "GET");
        assert_eq!(elogs[0].path, "/fail-502");
        assert_eq!(elogs[0].status, 502);
        assert_eq!(elogs[1].req_id, "req-500");
        assert_eq!(elogs[1].method, "GET");
        assert_eq!(elogs[1].path, "/fail-500");
        assert_eq!(elogs[1].status, 500);
        let plain = plain_err_logs.lock().unwrap();
        assert!(plain[1].contains("req-500"));
        assert!(plain[1].contains("/fail-500"));
    }

    ctx.fiber().dispose().await.unwrap();

    // 4. Custom request_id_header and disabled request_id_header: None
    let (ctx_custom, srv_custom) = setup(ServerConfig {
        request_id_header: Some("x-correlation-id".to_owned()),
        ..ServerConfig::default()
    })
    .await;
    srv_custom
        .get(
            &ctx_custom,
            "/id",
            Arc::new(|req, res, _next| {
                Box::pin(async move {
                    res.text(req.id().to_owned());
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();
    let rc = http_request(
        srv_custom.port(),
        "GET",
        "/id",
        &[("X-Correlation-Id", "corr-99")],
        None,
    )
    .await;
    assert_eq!(rc.text(), "corr-99");
    assert_eq!(rc.header("x-correlation-id").as_deref(), Some("corr-99"));
    assert_eq!(rc.header("x-request-id"), None);
    ctx_custom.fiber().dispose().await.unwrap();

    let (ctx_off, srv_off) = setup(ServerConfig {
        request_id_header: None,
        ..ServerConfig::default()
    })
    .await;
    srv_off
        .get(
            &ctx_off,
            "/id",
            Arc::new(|req, res, _next| {
                Box::pin(async move {
                    res.text(req.id().to_owned());
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();
    let roff = http_request(srv_off.port(), "GET", "/id", &[], None).await;
    assert!(!roff.text().is_empty());
    assert_eq!(roff.header("x-request-id"), None);
    ctx_off.fiber().dispose().await.unwrap();
}

// ============================================================================
// 28. WebSocket subprotocol negotiation & sanitized WsAcceptOptions headers
// ============================================================================

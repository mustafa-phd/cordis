use super::harness::*;

#[tokio::test]
async fn postcard_round_trips_and_wasm_plugin_route() {
    // ServerConfig round-trip
    let cfg = ServerConfig {
        host: "0.0.0.0".to_owned(),
        port: 8080,
        max_port: Some(8090),
        public_url: Some("https://cordis.example".to_owned()),
        body_limit: BodyLimit::Bytes(65536),
        force_close_connections: ForceCloseConnections::Idle,
        return_503_on_closing: true,
        close_timeout_ms: Some(5000),
        workers: Some(4),
        compression: cordis_server::CompressionConfig::default(),
        request_id_header: Some("x-correlation-id".to_owned()),
        max_payload: 2_097_152,
        heartbeat_interval_ms: Some(15_000),
        heartbeat_timeout_ms: Some(5_000),
        keep_alive_ms: 20_000,
        client_request_timeout_ms: 8_000,
        request_timeout_ms: 15_000,
        max_connections: 2048,
        max_header_bytes: 32_768,
        security_headers: cordis_server::SecurityHeadersConfig {
            enabled: true,
            x_content_type_options: Some("nosniff".to_owned()),
            x_frame_options: Some("SAMEORIGIN".to_owned()),
            referrer_policy: None,
            custom: vec![("x-custom-sec".to_owned(), "strict".to_owned())],
        },
        health: cordis_server::HealthProbeConfig {
            enabled: true,
            liveness_path: "/livez".to_owned(),
            readiness_path: "/ready".to_owned(),
            indicator_timeout_ms: 1_500,
        },
        error_format: cordis_server::ErrorFormat::ProblemDetails,
        tls: None,
    };
    let encoded_cfg = cfg.to_postcard().expect("encode config");
    assert_eq!(ServerConfig::from_postcard(&encoded_cfg).unwrap(), cfg);

    // Default ServerConfig postcard round-trip
    let default_cfg = ServerConfig::default();
    assert_eq!(
        ServerConfig::from_postcard(&default_cfg.to_postcard().unwrap()).unwrap(),
        default_cfg
    );

    // RouteDescriptor + RoutePatternDescriptor + RouteOptions round-trip
    let desc = RouteDescriptor {
        id: 7,
        kind: RouteKind::Http {
            method: "get".to_owned(),
        },
        pattern: RoutePatternDescriptor::Pattern {
            prefix: "/api".to_owned(),
            pattern: "/users/:id".to_owned(),
            full_pattern: "/api/users/:id".to_owned(),
        },
        options: RouteOptions::new()
            .with_body_limit(BodyLimit::Bytes(4096))
            .with_meta("role", "admin"),
    };
    let encoded_desc = desc.to_postcard().expect("encode route descriptor");
    assert_eq!(RouteDescriptor::from_postcard(&encoded_desc).unwrap(), desc);

    // ErrorEnvelope round-trip
    let err_env = HttpError::new(404, Some("Missing"))
        .with_code("NOT_FOUND")
        .with_details(RouteOptionValue::Int(42))
        .with_header("x-err", "1")
        .to_envelope();
    let encoded_err = err_env.to_postcard().expect("encode error envelope");
    assert_eq!(ErrorEnvelope::from_postcard(&encoded_err).unwrap(), err_env);

    // WasmRequestEnvelope & WasmResponseEnvelope round-trip
    let wasm_req = WasmRequestEnvelope {
        method: "POST".to_owned(),
        url: "/wasm/42?q=ok".to_owned(),
        path: "/wasm/42".to_owned(),
        query: vec![("q".to_owned(), "ok".to_owned())],
        headers: vec![("x-token".to_owned(), "abc".to_owned())],
        params: BTreeMap::from([("id".to_owned(), "42".to_owned())]),
        body: b"ping".to_vec(),
    };
    let req_bytes = wasm_req.to_postcard().unwrap();
    assert_eq!(
        WasmRequestEnvelope::from_postcard(&req_bytes).unwrap(),
        wasm_req
    );

    let wasm_res = WasmResponseEnvelope::text("pong");
    let res_bytes = wasm_res.to_postcard().unwrap();
    assert_eq!(
        WasmResponseEnvelope::from_postcard(&res_bytes).unwrap(),
        wasm_res
    );

    // Live WASM plugin route over postcard envelope
    let (ctx, server) = setup_default().await;
    let wasm_handler = wrap_wasm_handler(|req| {
        let id = req.params.get("id").cloned().unwrap_or_default();
        let body = String::from_utf8_lossy(&req.body).into_owned();
        let mut resp = WasmResponseEnvelope::text(format!("wasm:{id}:{body}"));
        resp.headers
            .push(("x-plugin-runtime".to_owned(), "wasm-postcard".to_owned()));
        Ok(resp)
    });

    server
        .register_wasm_route(
            &ctx,
            "post",
            "/wasm/:id",
            wasm_handler,
            RouteOptions::default(),
        )
        .unwrap();

    let r = http_request(server.port(), "POST", "/wasm/99", &[], Some(b"hello-wasm")).await;
    assert_eq!(r.status, 200);
    assert_eq!(
        r.header("x-plugin-runtime").as_deref(),
        Some("wasm-postcard")
    );
    assert_eq!(r.text(), "wasm:99:hello-wasm");

    // Async WASM plugin route using canonical HttpRequestEnvelope / HttpResponseEnvelope
    let async_wasm_handler = wrap_async_wasm_handler(|req: HttpRequestEnvelope| async move {
        tokio::task::yield_now().await;
        let id = req.params.get("id").cloned().unwrap_or_default();
        let mut resp =
            HttpResponseEnvelope::text(format!("async-wasm:{id}")).with_status_text("Async OK");
        resp.headers
            .push(("x-async-wasm".to_owned(), "true".to_owned()));
        Ok(resp)
    });
    server
        .register_wasm_route(
            &ctx,
            "get",
            "/wasm-async/:id",
            async_wasm_handler,
            RouteOptions::default(),
        )
        .unwrap();

    let r2 = http_request(server.port(), "GET", "/wasm-async/77", &[], None).await;
    assert_eq!(r2.status, 200);
    assert_eq!(r2.header("x-async-wasm").as_deref(), Some("true"));
    assert_eq!(r2.text(), "async-wasm:77");

    ctx.fiber().dispose().await.unwrap();
}

// ============================================================================
// 26. RouteIndex: 500-route dispatch, registration order, single-pass Allow,
//     fiber disposal snapshot swap, and MAX_COMBINATIONS rejection
// ============================================================================

#[tokio::test]
async fn route_index_500_routes_registration_order_allow_and_snapshot_swap() {
    let (ctx, server) = setup_default().await;

    // 1. Register 500 routes (400 static + 100 radix parameterized).
    for i in 0..400 {
        let path = format!("/bench/static-{i}");
        let label = format!("static-{i}");
        server
            .get(
                &ctx,
                path,
                Arc::new(move |_req, res, _next| {
                    let label = label.clone();
                    Box::pin(async move {
                        res.text(label);
                        Ok(None)
                    })
                }),
                RouteOptions::default(),
            )
            .unwrap();
    }
    for i in 0..100 {
        let path = format!("/bench/radix-{i}/:item");
        let group = format!("radix-{i}");
        server
            .get(
                &ctx,
                path,
                Arc::new(move |req, res, _next| {
                    let group = group.clone();
                    Box::pin(async move {
                        let item = req.params().get("item").unwrap_or("").to_owned();
                        res.text(format!("{group}:{item}"));
                        Ok(None)
                    })
                }),
                RouteOptions::default(),
            )
            .unwrap();
    }

    let p = server.port();

    // Verify O(1) static and O(segments) radix lookups on the last registered routes.
    let r = http_request(p, "GET", "/bench/static-399", &[], None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.text(), "static-399");

    // Case-insensitive path lookup on static route.
    let r = http_request(p, "GET", "/BENCH/Static-399/", &[], None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.text(), "static-399");

    let r = http_request(p, "GET", "/bench/radix-99/hello%20world", &[], None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.text(), "radix-99:hello world");

    // 405 & OPTIONS 204 Allow accuracy from single candidate pass.
    let r = http_request(p, "POST", "/bench/static-399", &[], None).await;
    assert_eq!(r.status, 405);
    assert_eq!(r.header("allow").as_deref(), Some("GET, HEAD"));

    let r = http_request(p, "OPTIONS", "/bench/radix-99/probe", &[], None).await;
    assert_eq!(r.status, 204);
    assert_eq!(r.header("allow").as_deref(), Some("GET, HEAD"));

    // 2. Registration-order preservation across wildcard (radix), complex, param (radix), and static routes.
    let order = Arc::new(Mutex::new(Vec::<String>::new()));

    let o0 = Arc::clone(&order);
    server
        .all(
            &ctx,
            "/ordered{/*rest}",
            Arc::new(move |_req, _res, next| {
                let o = Arc::clone(&o0);
                Box::pin(async move {
                    o.lock().unwrap().push("wildcard".to_owned());
                    next().await
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let o1 = Arc::clone(&order);
    server
        .get(
            &ctx,
            "/ordered/:name.json",
            Arc::new(move |req, _res, next| {
                let o = Arc::clone(&o1);
                Box::pin(async move {
                    let name = req.params().get("name").unwrap_or("").to_owned();
                    o.lock().unwrap().push(format!("complex:{name}"));
                    next().await
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let o2 = Arc::clone(&order);
    server
        .get(
            &ctx,
            "/ordered/:file",
            Arc::new(move |req, _res, next| {
                let o = Arc::clone(&o2);
                Box::pin(async move {
                    let file = req.params().get("file").unwrap_or("").to_owned();
                    o.lock().unwrap().push(format!("radix:{file}"));
                    next().await
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let o3 = Arc::clone(&order);
    server
        .get(
            &ctx,
            "/ordered/data.json",
            Arc::new(move |_req, res, _next| {
                let o = Arc::clone(&o3);
                Box::pin(async move {
                    o.lock().unwrap().push("static".to_owned());
                    res.text("done");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let r = http_request(p, "GET", "/ordered/data.json", &[], None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.text(), "done");
    assert_eq!(
        *order.lock().unwrap(),
        vec![
            "wildcard".to_owned(),
            "complex:data".to_owned(),
            "radix:data.json".to_owned(),
            "static".to_owned(),
        ]
    );

    // 3. Single-pass `server/route-check` invocation count & `Allow` accuracy.
    let check_calls = Arc::new(AtomicUsize::new(0));
    let check_calls_cb = Arc::clone(&check_calls);
    let _check_disp = ctx
        .events()
        .on::<ServerRouteCheckEvent, _>(
            move |payload| {
                if payload.req.path() == "/guarded" {
                    check_calls_cb.fetch_add(1, Ordering::SeqCst);
                    if payload.req.header("x-block").as_deref() == Some("1") {
                        return Ok(Some(true));
                    }
                }
                Ok(None)
            },
            EventOptions::default(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/guarded",
            Arc::new(|_req, _res, next| Box::pin(async move { next().await })),
            RouteOptions::default(),
        )
        .unwrap();
    server
        .post(
            &ctx,
            "/guarded",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.text("posted");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    // GET passes through via next() without claiming -> 405 with Allow: GET, HEAD, POST
    // and each of the 2 routes is checked at most once (not re-checked in 405 pass).
    check_calls.store(0, Ordering::SeqCst);
    let r = http_request(p, "GET", "/guarded", &[], None).await;
    assert_eq!(r.status, 405);
    assert_eq!(r.header("allow").as_deref(), Some("GET, HEAD, POST"));
    assert_eq!(check_calls.load(Ordering::SeqCst), 2);

    // Blocked by server/route-check -> 404.
    let r = http_request(p, "GET", "/guarded", &[("x-block", "1")], None).await;
    assert_eq!(r.status, 404);

    // 4. Fiber disposal snapshot swap.
    let srv_clone = server.clone();
    let plugin = ctx
        .use_component(Component::new(move |sub_ctx| {
            srv_clone
                .get(
                    &sub_ctx,
                    "/ephemeral/:id",
                    Arc::new(|req, res, _next| {
                        Box::pin(async move {
                            res.text(format!("live:{}", req.params().get("id").unwrap_or("")));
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

    let r = http_request(p, "GET", "/ephemeral/42", &[], None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.text(), "live:42");

    plugin.dispose().await.unwrap();

    let r = http_request(p, "GET", "/ephemeral/42", &[], None).await;
    assert_eq!(r.status, 404);
    // Existing routes remain intact after snapshot swap.
    let r = http_request(p, "GET", "/bench/static-399", &[], None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.text(), "static-399");

    // 5. Optional-group MAX_COMBINATIONS (256) rejection at registration time.
    let too_many_groups = format!("/{}end", "{a}".repeat(9));
    let reg_err = server.get(
        &ctx,
        too_many_groups,
        Arc::new(|_req, res, _next| {
            Box::pin(async move {
                res.text("unreachable");
                Ok(None)
            })
        }),
        RouteOptions::default(),
    );
    assert!(reg_err.is_err());

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn streaming_ttfb_first_chunk_arrives_before_producer_closes() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    let (ctx, server) = setup(ServerConfig::default()).await;
    let release_second = Arc::new(tokio::sync::Notify::new());
    let release_for_route = Arc::clone(&release_second);

    server
        .get(
            &ctx,
            "/live-stream",
            Arc::new(move |_req, res, _next| {
                let release = Arc::clone(&release_for_route);
                Box::pin(async move {
                    res.set_header("content-type", "text/plain");
                    let s = stream::unfold(0u8, move |step| {
                        let release = Arc::clone(&release);
                        async move {
                            match step {
                                0 => {
                                    Some((Ok(cordis_server::Bytes::from_static(b"chunk-one-")), 1))
                                }
                                1 => {
                                    release.notified().await;
                                    Some((Ok(cordis_server::Bytes::from_static(b"chunk-two")), 2))
                                }
                                _ => None,
                            }
                        }
                    });
                    res.set_body_stream(Box::pin(s));
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let mut sock = TcpStream::connect(("127.0.0.1", server.port()))
        .await
        .unwrap();
    let req = format!(
        "GET /live-stream HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
        server.port()
    );
    sock.write_all(req.as_bytes()).await.unwrap();

    // Wait until the first chunk arrives BEFORE notifying the producer to emit chunk 2.
    let mut received = Vec::new();
    let mut buf = [0u8; 1024];
    let first_chunk_arrived = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let n = sock.read(&mut buf).await.unwrap();
            assert!(n > 0, "socket closed before first chunk arrived");
            received.extend_from_slice(&buf[..n]);
            if String::from_utf8_lossy(&received).contains("chunk-one-") {
                break;
            }
        }
    })
    .await;
    assert!(
        first_chunk_arrived.is_ok(),
        "first chunk did not arrive before producer closed"
    );
    assert!(
        !String::from_utf8_lossy(&received).contains("chunk-two"),
        "second chunk should not have been emitted yet"
    );

    // Release the second chunk and verify the complete response finishes.
    release_second.notify_one();
    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), sock.read_to_end(&mut rest))
        .await
        .expect("stream did not finish")
        .unwrap();
    received.extend_from_slice(&rest);
    let full = String::from_utf8_lossy(&received);
    assert!(full.contains("chunk-one-"));
    assert!(full.contains("chunk-two"));

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn head_unconditionally_strips_body_and_preserves_content_length() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    let (ctx, server) = setup(ServerConfig::default()).await;
    let stream_polls = Arc::new(AtomicUsize::new(0));
    let polls_for_route = Arc::clone(&stream_polls);

    server
        .all(
            &ctx,
            "/head-text",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.text("hello head text");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .all(
            &ctx,
            "/head-bytes",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.set_header("content-type", "application/octet-stream");
                    res.bytes(vec![0xAB; 42]);
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .all(
            &ctx,
            "/head-stream",
            Arc::new(move |_req, res, _next| {
                let polls = Arc::clone(&polls_for_route);
                Box::pin(async move {
                    res.set_header("content-type", "application/octet-stream");
                    res.set_header("content-length", "128");
                    let s = stream::unfold(0u8, move |step| {
                        let polls = Arc::clone(&polls);
                        async move {
                            polls.fetch_add(1, Ordering::SeqCst);
                            if step == 0 {
                                Some((Ok(cordis_server::Bytes::from(vec![1u8; 128])), 1))
                            } else {
                                None
                            }
                        }
                    });
                    res.set_body_stream(Box::pin(s));
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    async fn raw_head(port: u16, path: &str) -> (u16, String, Vec<u8>) {
        let mut sock = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let req = format!(
            "HEAD {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAccept-Encoding: br, gzip\r\nConnection: close\r\n\r\n"
        );
        sock.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        sock.read_to_end(&mut buf).await.unwrap();
        let pos = buf
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("missing CRLFCRLF");
        let head = String::from_utf8_lossy(&buf[..pos]).into_owned();
        let status = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse::<u16>().ok())
            .unwrap_or(0);
        let body = buf[pos + 4..].to_vec();
        (status, head, body)
    }

    let (s1, h1, b1) = raw_head(server.port(), "/head-text").await;
    assert_eq!(s1, 200);
    assert!(b1.is_empty(), "HEAD /head-text must transmit 0 body bytes");
    assert!(h1.to_ascii_lowercase().contains("content-length: 15"));
    assert!(!h1.to_ascii_lowercase().contains("content-encoding:"));

    let (s2, h2, b2) = raw_head(server.port(), "/head-bytes").await;
    assert_eq!(s2, 200);
    assert!(b2.is_empty(), "HEAD /head-bytes must transmit 0 body bytes");
    assert!(h2.to_ascii_lowercase().contains("content-length: 42"));

    let (s3, h3, b3) = raw_head(server.port(), "/head-stream").await;
    assert_eq!(s3, 200);
    assert!(
        b3.is_empty(),
        "HEAD /head-stream must transmit 0 body bytes"
    );
    assert!(h3.to_ascii_lowercase().contains("content-length: 128"));
    assert_eq!(
        stream_polls.load(Ordering::SeqCst),
        0,
        "unread stream must be dropped without polling on HEAD"
    );

    ctx.fiber().dispose().await.unwrap();
}

use super::harness::*;

#[tokio::test]
async fn early_content_length_rejection_before_route_middleware_and_handler() {
    let (ctx, server) = setup_default().await;
    let p = server.port();

    let route_mw_calls = Arc::new(AtomicUsize::new(0));
    let handler_calls = Arc::new(AtomicUsize::new(0));

    let mw_calls_clone = Arc::clone(&route_mw_calls);
    let _mw = ctx
        .events()
        .on_cascade_async::<ServerRouteRequestEvent, _>(
            move |_payload, next| {
                let calls = Arc::clone(&mw_calls_clone);
                Box::pin(async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    next().await
                })
            },
            EventOptions::default(),
        )
        .unwrap();

    let h_calls_clone = Arc::clone(&handler_calls);
    server
        .post(
            &ctx,
            "/limited",
            Arc::new(move |req, res, _next| {
                let calls = Arc::clone(&h_calls_clone);
                Box::pin(async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    let bytes = req.bytes().await?;
                    res.text(format!("len={}", bytes.len()));
                    Ok(None)
                })
            }),
            RouteOptions::new().with_body_limit(BodyLimit::Bytes(16)),
        )
        .unwrap();

    // 1. Oversized Content-Length -> rejected with 413 BEFORE ServerRouteRequestEvent or handler runs
    let oversized = vec![b'x'; 64];
    let r = http_request(p, "POST", "/limited", &[], Some(&oversized)).await;
    assert_eq!(r.status, 413);
    assert_eq!(route_mw_calls.load(Ordering::SeqCst), 0);
    assert_eq!(handler_calls.load(Ordering::SeqCst), 0);

    // 2. Within limit -> runs normally
    let ok = http_request(p, "POST", "/limited", &[], Some(b"hello")).await;
    assert_eq!(ok.status, 200);
    assert_eq!(ok.text(), "len=5");
    assert_eq!(route_mw_calls.load(Ordering::SeqCst), 1);
    assert_eq!(handler_calls.load(Ordering::SeqCst), 1);

    // 3. Chunked request without Content-Length exceeding limit -> still rejected with 413 during streaming
    let mut sock = TcpStream::connect(("127.0.0.1", p)).await.unwrap();
    sock.write_all(
        b"POST /limited HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n14\r\n01234567890123456789\r\n0\r\n\r\n",
    )
    .await
    .unwrap();
    let mut raw = Vec::new();
    sock.read_to_end(&mut raw).await.unwrap();
    let head = String::from_utf8_lossy(&raw);
    assert!(
        head.starts_with("HTTP/1.1 413"),
        "expected 413 for chunked overflow, got: {head}"
    );

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn ws_close_metadata_for_existing_and_late_listeners_and_heartbeat_cleanup() {
    let ctx = Context::new();
    let server = Server::start(
        &ctx,
        ServerConfig {
            heartbeat_interval_ms: Some(200),
            heartbeat_timeout_ms: Some(100),
            ..ServerConfig::new(0)
        },
    )
    .await
    .unwrap();
    let p = server.port();

    // 1. ServerWebSocket::close(Some(4001), Some("custom")) delivers exact metadata to BOTH
    //    existing and late-registered on_close listeners.
    let (early_tx, early_rx) = tokio::sync::oneshot::channel::<(Option<u16>, String)>();
    let (ws_tx, ws_rx) = tokio::sync::oneshot::channel::<ServerWebSocket>();
    let early_tx = Arc::new(Mutex::new(Some(early_tx)));
    let ws_tx = Arc::new(Mutex::new(Some(ws_tx)));

    server
        .ws(
            &ctx,
            "/ws-meta",
            Some(Arc::new(move |_req, accept| {
                let early_tx = Arc::clone(&early_tx);
                let ws_tx = Arc::clone(&ws_tx);
                Box::pin(async move {
                    let ws = accept().await?;
                    ws.on_close(move |code, reason| {
                        if let Some(tx) = early_tx.lock().unwrap().take() {
                            let _ = tx.send((code, reason));
                        }
                    });
                    if let Some(tx) = ws_tx.lock().unwrap().take() {
                        let _ = tx.send(ws.clone());
                    }
                    ws.close(Some(4001), Some("custom".to_owned()));
                    Ok(None)
                })
            })),
            RouteOptions::default(),
        )
        .unwrap();

    let mut client = WsClient::connect(p, "/ws-meta").await.unwrap();
    let ws_handle = ws_rx.await.unwrap();
    let early_meta = tokio::time::timeout(Duration::from_secs(2), early_rx)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(early_meta, (Some(4001), "custom".to_owned()));
    assert_eq!(client.wait_close_code().await, Some(4001));

    // Late-registered on_close listener must ALSO receive (Some(4001), "custom").
    let late_meta = Arc::new(Mutex::new(None::<(Option<u16>, String)>));
    let late_clone = Arc::clone(&late_meta);
    ws_handle.on_close(move |code, reason| {
        *late_clone.lock().unwrap() = Some((code, reason));
    });
    assert_eq!(
        *late_meta.lock().unwrap(),
        Some((Some(4001), "custom".to_owned()))
    );

    // 2. Heartbeat tasks are cleanly stopped on Server::close with zero leaked tasks.
    server
        .ws(&ctx, "/ws-hb-clean", None, RouteOptions::default())
        .unwrap();
    let _hb_client = WsClient::connect(p, "/ws-hb-clean").await.unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(
        server.active_heartbeat_tasks() >= 1,
        "expected active heartbeat task while client is connected"
    );

    server.close().await;
    assert_eq!(
        server.active_heartbeat_tasks(),
        0,
        "all heartbeat tasks must stop on Server::close"
    );

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn server_route_introspection_api() {
    let (ctx, server) = setup_default().await;

    // Empty server introspection
    assert!(server.routes().is_empty());
    assert!(server.http_routes().is_empty());
    assert!(server.ws_routes().is_empty());
    assert_eq!(server.print_routes(), "");
    assert!(!server.has_route("GET", "/anything"));
    assert!(!server.has_ws_route("/ws"));

    // Register a `server/route-check` listener to verify `has_route` / `has_ws_route` do NOT fire it
    let route_check_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&route_check_hits);
    let _rc = ctx
        .events()
        .on::<ServerRouteCheckEvent, _>(
            move |_payload| {
                hits_clone.fetch_add(1, Ordering::SeqCst);
                Ok(Some(true))
            },
            EventOptions::default(),
        )
        .unwrap();

    let noop: HttpMiddleware = Arc::new(|_req, res, _next| {
        Box::pin(async move {
            res.text("ok");
            Ok(None)
        })
    });

    server
        .get(&ctx, "/health", Arc::clone(&noop), RouteOptions::default())
        .unwrap();
    server
        .ws(&ctx, "/events", None, RouteOptions::default())
        .unwrap();

    let server_child = server.clone();
    let noop_child = Arc::clone(&noop);
    let plugin = ctx
        .use_component(Component::new(move |child| {
            let api_ctx = child.intercept::<Server>(ServerIntercept::with_path("/api"));
            server_child
                .post(
                    &api_ctx,
                    "/users/:id",
                    Arc::clone(&noop_child),
                    RouteOptions::default(),
                )
                .unwrap();
            server_child
                .all(
                    &api_ctx,
                    "/wildcard{/*rest}",
                    Arc::clone(&noop_child),
                    RouteOptions::default(),
                )
                .unwrap();
            server_child
                .ws(&api_ctx, "/stream/:room", None, RouteOptions::default())
                .unwrap();
            Ok(EffectOutput::default())
        }))
        .unwrap();
    ctx.flush().await;

    // Check descriptor listings & postcard serialization
    assert_eq!(server.http_routes().len(), 3);
    assert_eq!(server.ws_routes().len(), 2);
    let all = server.routes();
    assert_eq!(all.len(), 5);
    for pair in all.windows(2) {
        assert!(pair[0].id < pair[1].id, "routes() must be sorted by id");
    }
    for desc in &all {
        let bytes = desc.to_postcard().expect("RouteDescriptor postcard encode");
        assert_eq!(RouteDescriptor::from_postcard(&bytes).unwrap(), *desc);
    }

    // Check has_route (case-insensitive method, "all", query/fragment stripping)
    assert!(server.has_route("get", "/health"));
    assert!(server.has_route("GET", "/health?probe=1#top"));
    assert!(!server.has_route("POST", "/health"));
    assert!(server.has_route("POST", "/api/users/42?expand=true#section"));
    assert!(!server.has_route("GET", "/api/users/42"));
    assert!(server.has_route("DELETE", "/api/wildcard/a/b/c?x=1"));
    assert!(server.has_route("PATCH", "/api/wildcard#frag"));

    // Check has_ws_route (query/fragment stripping)
    assert!(server.has_ws_route("/events"));
    assert!(server.has_ws_route("/events?token=abc#hash"));
    assert!(server.has_ws_route("/api/stream/lobby?v=2"));
    assert!(!server.has_ws_route("/missing"));
    assert_eq!(
        route_check_hits.load(Ordering::SeqCst),
        0,
        "has_route and has_ws_route must not trigger server/route-check"
    );

    // Check print_routes formatting
    let printed = server.print_routes();
    assert_eq!(
        printed,
        [
            "GET /health",
            "WS /events",
            "POST /api/users/:id (prefix: /api)",
            "ALL /api/wildcard{/*rest} (prefix: /api)",
            "WS /api/stream/:room (prefix: /api)",
        ]
        .join("\n")
    );

    // Disposing child fiber immediately removes its routes from introspection
    plugin.dispose().await.unwrap();
    assert_eq!(server.http_routes().len(), 1);
    assert_eq!(server.ws_routes().len(), 1);
    assert_eq!(server.routes().len(), 2);
    assert!(!server.has_route("POST", "/api/users/42"));
    assert!(!server.has_ws_route("/api/stream/lobby"));
    assert_eq!(server.print_routes(), "GET /health\nWS /events");

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn multipart_file_content_type_sanitizes_crlf_and_control_bytes() {
    // 1. CRLF header injection attempt
    let mut fd = FormData::new();
    fd.append_file(
        "upload",
        "a.txt",
        "text/plain\r\nX-Injected: yes",
        b"hello".to_vec(),
    );
    let (_ct, body) = encode_form_data(&fd);
    let body_str = String::from_utf8_lossy(&body);
    assert!(!body_str.contains("\r\nX-Injected: yes\r\n"));
    assert!(body_str.contains("\r\nContent-Type: application/octet-stream\r\n\r\n"));

    // 2. MIME part body spoofing attempt
    let mut fd2 = FormData::new();
    fd2.append_file(
        "upload",
        "a.txt",
        "text/plain\r\n\r\nSPOOFED_PREFIX",
        b"real-body".to_vec(),
    );
    let (ct2, body2) = encode_form_data(&fd2);
    let parsed = parse_form_data(&ct2, &body2).unwrap();
    assert_eq!(
        parsed.get("upload"),
        Some(&FormEntry::File {
            filename: "a.txt".into(),
            content_type: "application/octet-stream".into(),
            bytes: b"real-body".to_vec(),
        })
    );

    // 3. Bare CR, bare LF, NUL, DEL, and whitespace-only values
    for bad in [
        "text/plain\rX-Bad: 1",
        "text/plain\nX-Bad: 1",
        "text/plain\0extra",
        "text/plain\x7fextra",
        "   ",
        "",
    ] {
        let mut f = FormData::new();
        f.append_file("f", "f.bin", bad, b"payload".to_vec());
        let (ct, encoded) = encode_form_data(&f);
        let roundtrip = parse_form_data(&ct, &encoded).unwrap();
        assert_eq!(
            roundtrip.get("f"),
            Some(&FormEntry::File {
                filename: "f.bin".into(),
                content_type: "application/octet-stream".into(),
                bytes: b"payload".to_vec(),
            }),
            "failed for input {bad:?}"
        );
    }

    // 4. Valid MIME types with parameters remain unchanged
    let mut valid = FormData::new();
    valid.append_file(
        "doc",
        "hello.txt",
        "text/plain; charset=utf-8",
        b"hi".to_vec(),
    );
    let (vct, vbody) = encode_form_data(&valid);
    let vparsed = parse_form_data(&vct, &vbody).unwrap();
    assert_eq!(
        vparsed.get("doc"),
        Some(&FormEntry::File {
            filename: "hello.txt".into(),
            content_type: "text/plain; charset=utf-8".into(),
            bytes: b"hi".to_vec(),
        })
    );
}

#[tokio::test]
async fn compression_offloads_large_bodies_and_coalesces_streams() {
    use cordis_server::CompressionEncoding;
    use cordis_server::compression::{compress_bytes_async, compress_stream};
    use futures_util::StreamExt;
    use std::io::Read;

    // 1. compress_bytes_async round-trips both small (inline) and large (>= 16 KiB, spawn_blocking) payloads
    let small = b"hello small payload".repeat(10);
    let large = b"{\"key\":\"value\",\"payload\":\"0123456789abcdef\"}\n".repeat(4000);
    assert!(small.len() < 16 * 1024);
    assert!(large.len() > 16 * 1024);

    for (enc, payload) in [
        (CompressionEncoding::Gzip, small.as_slice()),
        (CompressionEncoding::Br, small.as_slice()),
        (CompressionEncoding::Gzip, large.as_slice()),
        (CompressionEncoding::Br, large.as_slice()),
        (CompressionEncoding::Deflate, large.as_slice()),
    ] {
        let compressed = compress_bytes_async(enc, payload.to_vec()).await.unwrap();
        let mut decoded = Vec::new();
        match enc {
            CompressionEncoding::Gzip => {
                flate2::read::GzDecoder::new(compressed.as_slice())
                    .read_to_end(&mut decoded)
                    .unwrap();
            }
            CompressionEncoding::Deflate => {
                flate2::read::ZlibDecoder::new(compressed.as_slice())
                    .read_to_end(&mut decoded)
                    .unwrap();
            }
            CompressionEncoding::Br => {
                brotli::Decompressor::new(compressed.as_slice(), 4096)
                    .read_to_end(&mut decoded)
                    .unwrap();
            }
        }
        assert_eq!(decoded, payload);
    }

    // 2. Coalescing 1 KiB chunks in compress_stream produces far fewer flushes than input chunks
    //    and round-trips identically.
    let chunk_data = vec![b'a'; 1024];
    let total_chunks = 64usize; // 64 KiB
    let expected: Vec<u8> = chunk_data.repeat(total_chunks);
    let input_chunks: Vec<Result<cordis_server::Bytes, ServerError>> = (0..total_chunks)
        .map(|_| Ok(cordis_server::Bytes::from(chunk_data.clone())))
        .collect();
    let mut out_stream = compress_stream(
        CompressionEncoding::Br,
        Box::pin(stream::iter(input_chunks)),
    );
    let mut emitted_chunks = 0usize;
    let mut compressed_stream = Vec::new();
    while let Some(item) = out_stream.next().await {
        let bytes = item.unwrap();
        emitted_chunks += 1;
        compressed_stream.extend_from_slice(&bytes);
    }
    assert!(
        emitted_chunks <= 8,
        "expected coalesced flushes (<= 8), got {emitted_chunks}"
    );
    let mut decoded_stream = Vec::new();
    brotli::Decompressor::new(compressed_stream.as_slice(), 4096)
        .read_to_end(&mut decoded_stream)
        .unwrap();
    assert_eq!(decoded_stream, expected);

    // 3. Low-rate stream flushes immediately on Poll::Pending (fast TTFB).
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<cordis_server::Bytes, ServerError>>(4);
    let slow_input: cordis_server::BoxByteStream =
        Box::pin(stream::unfold(rx, |mut rx| async move {
            rx.recv().await.map(|item| (item, rx))
        }));
    let mut slow_out = compress_stream(CompressionEncoding::Gzip, slow_input);
    tx.send(Ok(cordis_server::Bytes::from_static(b"first-event\n")))
        .await
        .unwrap();
    let first_chunk = tokio::time::timeout(Duration::from_secs(2), slow_out.next())
        .await
        .expect("first compressed chunk must flush immediately on Poll::Pending")
        .unwrap()
        .unwrap();
    assert!(!first_chunk.is_empty());
    drop(tx);
    let mut all_slow = first_chunk.to_vec();
    while let Some(item) = slow_out.next().await {
        all_slow.extend_from_slice(&item.unwrap());
    }
    let mut decoded_slow = Vec::new();
    flate2::read::GzDecoder::new(all_slow.as_slice())
        .read_to_end(&mut decoded_slow)
        .unwrap();
    assert_eq!(decoded_slow, b"first-event\n");

    // 4. Single-worker HTTP server stays responsive on /health while compressing 1 MiB bodies
    let ctx = Context::new();
    let mut cfg = ServerConfig::new(0);
    cfg.workers = Some(1);
    let server = Server::start(&ctx, cfg).await.unwrap();
    let big_json = Arc::new(
        format!(
            "{{\"items\":[{}]}}",
            (0..20_000)
                .map(|i| format!("{{\"id\":{i},\"name\":\"item-{i:06}\"}}"))
                .collect::<Vec<_>>()
                .join(",")
        )
        .into_bytes(),
    );
    let big_for_route = Arc::clone(&big_json);
    server
        .get(
            &ctx,
            "/big",
            Arc::new(move |_req, res, _next| {
                let data = (*big_for_route).clone();
                Box::pin(async move {
                    res.set_header("content-type", "application/json");
                    res.bytes(data);
                    Ok(None)
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();
    server
        .get(
            &ctx,
            "/health",
            Arc::new(|_req, _res, _next| {
                Box::pin(async { Ok(Some(HttpResponseData::text(200, "ok"))) })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let port = server.port();
    let big_br = tokio::spawn(async move {
        http_request(port, "GET", "/big", &[("Accept-Encoding", "br")], None).await
    });
    let big_gz = tokio::spawn(async move {
        http_request(port, "GET", "/big", &[("Accept-Encoding", "gzip")], None).await
    });
    let health = http_request(port, "GET", "/health", &[], None).await;
    assert_eq!(health.status, 200);
    assert_eq!(health.text(), "ok");

    let br_res = big_br.await.unwrap();
    assert_eq!(br_res.status, 200);
    assert_eq!(br_res.header("content-encoding").as_deref(), Some("br"));
    let mut br_decoded = Vec::new();
    brotli::Decompressor::new(br_res.body.as_slice(), 4096)
        .read_to_end(&mut br_decoded)
        .unwrap();
    assert_eq!(br_decoded, *big_json);

    let gz_res = big_gz.await.unwrap();
    assert_eq!(gz_res.status, 200);
    assert_eq!(gz_res.header("content-encoding").as_deref(), Some("gzip"));
    let mut gz_decoded = Vec::new();
    flate2::read::GzDecoder::new(gz_res.body.as_slice())
        .read_to_end(&mut gz_decoded)
        .unwrap();
    assert_eq!(gz_decoded, *big_json);

    ctx.fiber().dispose().await.unwrap();
}

// ============================================================================
// Streaming SSR (cordis-ssr -> Response::set_html_stream)
// ============================================================================

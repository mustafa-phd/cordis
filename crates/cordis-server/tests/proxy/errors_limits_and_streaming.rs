use sonic_rs::{JsonContainerTrait, JsonValueTrait};

use super::harness::*;

#[tokio::test]
async fn proxy_30_error_handling_504_502_400_and_intercepted_http_headers() {
    let env = TestEnv::new().await;
    let upstream_url = env.upstream.public_url();

    // 504 on timeout
    env.upstream
        .get(
            &env.upstream_ctx,
            "/slow",
            Arc::new(|_, _, _| {
                Box::pin(async {
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    Ok(Some(HttpResponseData::text(200, "late")))
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();
    {
        let ctx = Context::new();
        let srv = Server::start(&ctx, ServerConfig::new(0)).await.unwrap();
        let http = Http::register(
            &ctx,
            HttpConfig {
                timeout: Some(50),
                ..HttpConfig::default()
            },
        )
        .unwrap();
        let _h = register(&ctx, ProxyConfig::new(format!("{upstream_url}/"))).unwrap();
        let res = http
            .request(
                &format!("{}/slow", srv.public_url()),
                RequestConfig {
                    config: HttpConfig {
                        timeout: Some(2_000),
                        ..HttpConfig::default()
                    },
                    ..RequestConfig::new()
                },
            )
            .await
            .unwrap();
        assert_eq!(res.status, 504);
        let body = res.text().await.unwrap();
        assert!(body.is_empty());
        assert!(!body.contains(&upstream_url));
        ctx.fiber().dispose().await.unwrap();
    }

    // 502 on unreachable upstream
    {
        let dead_ctx = Context::new();
        let dead_srv = Server::start(&dead_ctx, ServerConfig::new(0))
            .await
            .unwrap();
        let dead_url = dead_srv.public_url();
        dead_ctx.fiber().dispose().await.unwrap();

        let (ctx, srv, http, _h) = setup_scoped_proxy(format!("{dead_url}/"), |c| c).await;
        let res = http
            .request(
                &format!("{}/unreachable", srv.public_url()),
                RequestConfig::new(),
            )
            .await
            .unwrap();
        assert_eq!(res.status, 502);
        let body = res.text().await.unwrap();
        assert!(body.is_empty());
        assert!(!body.contains(&dead_url));
        ctx.fiber().dispose().await.unwrap();
    }

    // 400 for invalid WebSocket target
    {
        let (ctx, srv, _http, _h) = setup_scoped_proxy("", |c| c).await;
        let (status, _) = raw_upgrade(srv.port(), "/not-a-url").await;
        assert_eq!(status, 400);
        ctx.fiber().dispose().await.unwrap();
    }

    // 502 when WebSocket upstream handshake fails
    {
        let (status, body) = raw_upgrade(env.proxy.port(), "/missing-ws-endpoint").await;
        assert_eq!(status, 502);
        assert!(body.is_empty());
        assert!(!body.contains(&upstream_url));
    }

    // 502 without leaking upstream details on connection reset
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let reset_port = listener.local_addr().unwrap().port();
        let reset_url = format!("http://127.0.0.1:{reset_port}");
        let accept_task = tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await {
                drop(stream);
            }
        });
        let (ctx, srv, http, _h) = setup_scoped_proxy(format!("{reset_url}/"), |c| c).await;
        let res = http
            .request(&format!("{}/reset", srv.public_url()), RequestConfig::new())
            .await
            .unwrap();
        assert_eq!(res.status, 502);
        let body = res.text().await.unwrap();
        assert!(body.is_empty());
        assert!(!body.contains(&reset_url));
        let _ = accept_task.await;
        ctx.fiber().dispose().await.unwrap();
    }

    // Intercepted std:http default headers merged case-insensitively
    env.upstream
        .get(
            &env.upstream_ctx,
            "/merged-headers",
            Arc::new(|req, _, _| {
                Box::pin(async move {
                    let map: BTreeMap<String, String> = req
                        .headers()
                        .iter()
                        .map(|(k, v)| (k.to_owned(), v.to_owned()))
                        .collect();
                    Ok(Some(HttpResponseData::json(200, &map)?))
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();
    {
        let ctx = Context::new();
        let srv = Server::start(&ctx, ServerConfig::new(0)).await.unwrap();
        let http = Http::register(&ctx, HttpConfig::default()).unwrap();
        let authed = ctx.intercept::<Http>(HttpIntercept {
            headers: HeaderPatch::new()
                .set("Authorization", "Bearer proxy-default")
                .set("X-Proxy-Default", "yes"),
            ..HttpIntercept::default()
        });
        let _h = register(&authed, ProxyConfig::new(format!("{upstream_url}/"))).unwrap();

        let mut c1 = RequestConfig::new();
        c1.config.headers = HeaderPatch::new().set("X-Client", "1");
        let j1: BTreeMap<String, String> = http
            .request(&format!("{}/merged-headers", srv.public_url()), c1)
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            j1.get("authorization").map(String::as_str),
            Some("Bearer proxy-default")
        );
        assert_eq!(j1.get("x-proxy-default").map(String::as_str), Some("yes"));
        assert_eq!(j1.get("x-client").map(String::as_str), Some("1"));

        let mut c2 = RequestConfig::new();
        c2.config.headers = HeaderPatch::new().set("authorization", "Bearer client-override");
        let j2: BTreeMap<String, String> = http
            .request(&format!("{}/merged-headers", srv.public_url()), c2)
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            j2.get("authorization").map(String::as_str),
            Some("Bearer client-override")
        );
        assert_eq!(j2.get("x-proxy-default").map(String::as_str), Some("yes"));

        ctx.fiber().dispose().await.unwrap();
    }

    env.dispose().await;
}

#[tokio::test]
async fn proxy_31_body_limit_enforcement_413_fixed_chunked_and_per_route_overrides() {
    let env = TestEnv::new().await;
    let upstream_hits = Arc::new(AtomicUsize::new(0));
    let hits_cb = Arc::clone(&upstream_hits);
    env.upstream
        .post(
            &env.upstream_ctx,
            "/upload",
            Arc::new(move |req, _, _| {
                let hits = Arc::clone(&hits_cb);
                Box::pin(async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    let bytes = req.bytes().await?;
                    Ok(Some(HttpResponseData::text(200, bytes.len().to_string())))
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();
    env.upstream
        .post(
            &env.upstream_ctx,
            "/chunked",
            Arc::new(|req, _, _| {
                Box::pin(async move {
                    let text = req.text().await?;
                    Ok(Some(HttpResponseData::text(200, text)))
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let limited_ctx = Context::new();
    let limited_srv = Server::start(
        &limited_ctx,
        ServerConfig {
            body_limit: BodyLimit::Bytes(64),
            ..ServerConfig::new(0)
        },
    )
    .await
    .unwrap();
    let limited_http = Http::register(&limited_ctx, HttpConfig::default()).unwrap();
    let _h = register(
        &limited_ctx,
        ProxyConfig::new(format!("{}/", env.upstream.public_url())),
    )
    .unwrap();

    // Fixed-length POST exceeding bodyLimit -> 413 without hitting upstream
    let mut cfg = RequestConfig::new();
    cfg.method = Some("POST".to_owned());
    cfg.body = RequestBody::text("a".repeat(1024));
    let res = limited_http
        .request(&format!("{}/upload", limited_srv.public_url()), cfg)
        .await
        .unwrap();
    assert_eq!(res.status, 413);
    assert_eq!(
        res.json::<sonic_rs::Value>().await.unwrap(),
        sonic_rs::json!({
            "status": 413,
            "message": "Payload Too Large",
            "code": "PAYLOAD_TOO_LARGE",
        })
    );
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 0);

    // Chunked POST exceeding bodyLimit -> 413 (not 502)
    let chunk = "a".repeat(64);
    let chunks: Vec<&str> = vec![chunk.as_str(); 16];
    let chunked_res = send_chunked_post(limited_srv.port(), "/chunked", &chunks).await;
    assert_eq!(chunked_res.status, 413);
    assert_eq!(
        sonic_rs::from_str::<sonic_rs::Value>(&chunked_res.body).unwrap(),
        sonic_rs::json!({
            "status": 413,
            "message": "Payload Too Large",
            "code": "PAYLOAD_TOO_LARGE",
        })
    );

    // Per-route bodyLimit overrides (2048, 0/Unlimited, Unlimited)
    let override_ctx = Context::new();
    let override_srv = Server::start(
        &override_ctx,
        ServerConfig {
            body_limit: BodyLimit::Bytes(64),
            ..ServerConfig::new(0)
        },
    )
    .await
    .unwrap();
    let override_http = Http::register(&override_ctx, HttpConfig::default()).unwrap();

    for (prefix, limit) in [
        ("/limit-2048", BodyLimit::Bytes(2048)),
        ("/limit-zero", BodyLimit::from_bytes(0)),
        ("/limit-inf", BodyLimit::Unlimited),
    ] {
        let scoped = override_ctx.intercept::<Server>(
            ServerIntercept::with_path(prefix)
                .with_route("ALL {/*path}", RouteOptions::new().with_body_limit(limit)),
        );
        let _h = register(
            &scoped,
            ProxyConfig::new(format!("{}/", env.upstream.public_url())),
        )
        .unwrap();
    }

    let payload = "a".repeat(1024);
    for prefix in ["/limit-2048", "/limit-zero", "/limit-inf"] {
        let mut c = RequestConfig::new();
        c.method = Some("POST".to_owned());
        c.body = RequestBody::text(payload.clone());
        let r = override_http
            .request(&format!("{}{prefix}/upload", override_srv.public_url()), c)
            .await
            .unwrap();
        assert_eq!(r.status, 200);
        assert_eq!(r.text().await.unwrap(), "1024");
    }

    override_ctx.fiber().dispose().await.unwrap();
    limited_ctx.fiber().dispose().await.unwrap();
    env.dispose().await;
}

#[tokio::test]
async fn proxy_32_streams_upstream_chunks_before_upstream_eof() {
    use futures_util::stream;

    let env = TestEnv::new().await;
    let release_second = Arc::new(tokio::sync::Notify::new());
    let release_for_upstream = Arc::clone(&release_second);

    env.upstream
        .get(
            &env.upstream_ctx,
            "/live-proxy-stream",
            Arc::new(move |_req, res, _next| {
                let release = Arc::clone(&release_for_upstream);
                Box::pin(async move {
                    res.set_header("content-type", "text/plain");
                    let s = stream::unfold(0u8, move |step| {
                        let release = Arc::clone(&release);
                        async move {
                            match step {
                                0 => Some((
                                    Ok(cordis_server::Bytes::from_static(b"UPSTREAM-ONE-")),
                                    1,
                                )),
                                1 => {
                                    release.notified().await;
                                    Some((
                                        Ok(cordis_server::Bytes::from_static(b"UPSTREAM-TWO")),
                                        2,
                                    ))
                                }
                                _ => None,
                            }
                        }
                    });
                    res.set_body_stream(Box::pin(s));
                    Ok(None)
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let mut sock = TcpStream::connect(("127.0.0.1", env.proxy.port()))
        .await
        .unwrap();
    let req = format!(
        "GET /live-proxy-stream HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
        env.proxy.port()
    );
    sock.write_all(req.as_bytes()).await.unwrap();

    let mut received = Vec::new();
    let mut buf = [0u8; 512];
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let n = sock.read(&mut buf).await.unwrap();
            assert!(n > 0, "proxy closed before first upstream chunk arrived");
            received.extend_from_slice(&buf[..n]);
            if String::from_utf8_lossy(&received).contains("UPSTREAM-ONE-") {
                break;
            }
        }
    })
    .await
    .expect("first proxied chunk did not arrive before upstream EOF");
    assert!(!String::from_utf8_lossy(&received).contains("UPSTREAM-TWO"));

    release_second.notify_one();
    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), sock.read_to_end(&mut rest))
        .await
        .expect("proxied stream did not complete")
        .unwrap();
    received.extend_from_slice(&rest);
    let full = String::from_utf8_lossy(&received);
    assert!(full.contains("UPSTREAM-ONE-"));
    assert!(full.contains("UPSTREAM-TWO"));

    env.dispose().await;
}

#[tokio::test]
async fn proxy_33_preserves_multi_value_request_and_response_headers() {
    let env = TestEnv::new().await;

    // 1. Upstream echoes repeated request headers and returns two Set-Cookie headers.
    env.upstream
        .get(
            &env.upstream_ctx,
            "/multi-headers",
            Arc::new(|req, res, _next| {
                Box::pin(async move {
                    let cookies: Vec<String> = req
                        .headers()
                        .iter()
                        .filter(|(k, _)| *k == "cookie")
                        .map(|(_, v)| v.to_owned())
                        .collect();
                    let accepts: Vec<String> = req
                        .headers()
                        .iter()
                        .filter(|(k, _)| *k == "accept")
                        .map(|(_, v)| v.to_owned())
                        .collect();
                    res.append_header("set-cookie", "sid=one; Path=/");
                    res.append_header("set-cookie", "prefs=dark; HttpOnly");
                    let _ = res.json(&sonic_rs::json!({
                        "cookies": cookies,
                        "accepts": accepts,
                    }));
                    Ok(None)
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let resp = raw_request(
        env.proxy.port(),
        "GET",
        "/multi-headers",
        &[
            ("Cookie", "a=1"),
            ("Cookie", "b=2"),
            ("Accept", "text/html"),
            ("Accept", "application/json"),
        ],
        None,
    )
    .await;
    assert_eq!(resp.status, 200);
    let set_cookies: Vec<&str> = resp
        .headers
        .iter()
        .filter(|(k, _)| k == "set-cookie")
        .map(|(_, v)| v.as_str())
        .collect();
    assert_eq!(set_cookies, vec!["sid=one; Path=/", "prefs=dark; HttpOnly"]);

    let json: sonic_rs::Value = sonic_rs::from_str(&resp.body).unwrap();
    let cookie_joined = json["cookies"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect::<Vec<_>>()
        .join("; ");
    assert!(
        cookie_joined.contains("a=1") && cookie_joined.contains("b=2"),
        "expected both cookies upstream, got {json}"
    );
    let accept_joined = json["accepts"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    assert!(
        accept_joined.contains("text/html") && accept_joined.contains("application/json"),
        "expected both accept values upstream, got {json}"
    );

    // 2. With isolate_origin: true, Set-Cookie headers are stripped.
    let mut iso_cfg = ProxyConfig::new(format!("{}/", env.upstream.public_url()));
    iso_cfg.isolate_origin = true;
    env.handle.update(iso_cfg).unwrap();

    let iso_resp = raw_request(env.proxy.port(), "GET", "/multi-headers", &[], None).await;
    assert_eq!(iso_resp.status, 200);
    assert!(iso_resp.header("set-cookie").is_none());

    // Restore default config for WS test
    env.handle
        .update(ProxyConfig::new(format!("{}/", env.upstream.public_url())))
        .unwrap();

    // 3. Repeated headers on WebSocket handshake through proxy
    let seen_ws_headers = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
    let seen_clone = Arc::clone(&seen_ws_headers);
    env.upstream
        .ws(
            &env.upstream_ctx,
            "/ws-multi",
            Some(Arc::new(move |req, accept| {
                let seen = Arc::clone(&seen_clone);
                Box::pin(async move {
                    *seen.lock().unwrap() = req.headers().to_vec();
                    let _ws = accept().await?;
                    Ok(None)
                })
            })),
            RouteOptions::new(),
        )
        .unwrap();

    let mut sock = TcpStream::connect(("127.0.0.1", env.proxy.port()))
        .await
        .unwrap();
    let upgrade_req = format!(
        "GET /ws-multi HTTP/1.1\r\n\
         Host: 127.0.0.1:{}\r\n\
         Connection: Upgrade\r\n\
         Upgrade: websocket\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Version: 13\r\n\
         Cookie: w1=1\r\n\
         Cookie: w2=2\r\n\
         Accept: text/plain\r\n\
         Accept: application/octet-stream\r\n\r\n",
        env.proxy.port()
    );
    sock.write_all(upgrade_req.as_bytes()).await.unwrap();
    let mut head_buf = [0u8; 1024];
    let n = sock.read(&mut head_buf).await.unwrap();
    let head_str = String::from_utf8_lossy(&head_buf[..n]);
    assert!(
        head_str.starts_with("HTTP/1.1 101"),
        "expected 101 upgrade, got: {head_str}"
    );
    let captured = seen_ws_headers.lock().unwrap().clone();
    let ws_cookie: String = captured
        .iter()
        .filter(|(k, _)| k == "cookie")
        .map(|(_, v)| v.as_str())
        .collect::<Vec<_>>()
        .join("; ");
    let ws_accept: String = captured
        .iter()
        .filter(|(k, _)| k == "accept")
        .map(|(_, v)| v.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    assert!(
        ws_cookie.contains("w1=1") && ws_cookie.contains("w2=2"),
        "expected both WS cookies upstream, got {captured:?}"
    );
    assert!(
        ws_accept.contains("text/plain") && ws_accept.contains("application/octet-stream"),
        "expected both WS accept headers upstream, got {captured:?}"
    );
    drop(sock);

    env.dispose().await;
}

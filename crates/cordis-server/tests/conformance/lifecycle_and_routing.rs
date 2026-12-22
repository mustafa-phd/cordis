use super::harness::*;

#[tokio::test]
async fn lifecycle_start_and_listen_returns_404() {
    let (ctx, server) = setup_default().await;
    let res = http_request(server.port(), "GET", "/", &[], None).await;
    assert_eq!(res.status, 404);
    ctx.fiber().dispose().await.unwrap();
}

fn bind_adjacent_ephemeral_ports() -> (std::net::TcpListener, std::net::TcpListener, u16) {
    for _ in 0..64 {
        let first =
            std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind first ephemeral port");
        let port1 = first.local_addr().unwrap().port();
        if port1 == u16::MAX {
            continue;
        }
        if let Ok(second) = std::net::TcpListener::bind(("127.0.0.1", port1 + 1)) {
            return (first, second, port1);
        }
    }
    panic!("failed to bind two adjacent ephemeral ports after 64 attempts");
}

#[tokio::test]
async fn lifecycle_fallback_to_next_port_if_in_use() {
    let (ctx1, server1) = setup_default().await;
    let port1 = server1.port();
    let max_port = port1.saturating_add(64);

    let (ctx2, server2) = setup(ServerConfig {
        port: port1,
        max_port: Some(max_port),
        ..ServerConfig::default()
    })
    .await;
    assert!(
        server2.port() > port1 && server2.port() <= max_port,
        "expected fallback port in ({port1}, {max_port}], got {}",
        server2.port()
    );

    ctx2.fiber().dispose().await.unwrap();
    ctx1.fiber().dispose().await.unwrap();
}

#[test]
fn lifecycle_bind_port_range_with_sequential_fallback() {
    let mut attempted = Vec::new();
    let bound = bind_port_range_with("127.0.0.1", 40000, Some(40005), |_host, port| {
        attempted.push(port);
        match port {
            40000 => Err(io::Error::new(io::ErrorKind::AddrInUse, "in use")),
            40001 => Err(io::Error::new(io::ErrorKind::PermissionDenied, "denied")),
            40002 => Ok(port),
            _ => unreachable!("should stop once 40002 succeeds"),
        }
    })
    .expect("should fall back sequentially to 40002");
    assert_eq!(bound, 40002);
    assert_eq!(attempted, vec![40000, 40001, 40002]);

    // Non-retryable error stops immediately without advancing to port + 1.
    let mut non_retry_attempted = Vec::new();
    let err = bind_port_range_with::<(), _>("127.0.0.1", 41000, Some(41005), |_host, port| {
        non_retry_attempted.push(port);
        Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "not available",
        ))
    })
    .expect_err("non-retryable bind error should fail immediately");
    assert_eq!(non_retry_attempted, vec![41000]);
    assert_eq!(err.code(), "EADDRNOTAVAIL");
}

#[tokio::test]
async fn lifecycle_single_port_in_use_error_details() {
    let (ctx1, server1) = setup_default().await;
    let occupied = server1.port();

    let ctx2 = Context::new();
    let err = Server::start(&ctx2, ServerConfig::new(occupied))
        .await
        .err()
        .expect("should fail when single port is occupied");
    let msg = err.to_string();
    assert!(msg.contains("127.0.0.1"), "msg={msg}");
    assert!(msg.contains(&occupied.to_string()), "msg={msg}");
    assert!(msg.contains("EADDRINUSE"), "msg={msg}");

    ctx2.fiber().dispose().await.unwrap();
    ctx1.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn lifecycle_port_range_exhausted_error_details() {
    let (_listener1, _listener2, port1) = bind_adjacent_ephemeral_ports();

    let ctx3 = Context::new();
    let err = Server::start(
        &ctx3,
        ServerConfig {
            port: port1,
            max_port: Some(port1 + 1),
            ..ServerConfig::default()
        },
    )
    .await
    .err()
    .expect("should fail when port range is exhausted");
    let msg = err.to_string();
    assert!(msg.contains("127.0.0.1"), "msg={msg}");
    assert!(msg.contains(&format!("{port1}-{}", port1 + 1)), "msg={msg}");
    assert!(msg.contains("EADDRINUSE"), "msg={msg}");

    ctx3.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn lifecycle_eacces_permission_error_range() {
    let err = bind_port_range_with::<(), _>("0.0.0.0", 80, Some(81), |_, _| {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "permission denied",
        ))
    })
    .expect_err("should fail with EACCES");
    assert!(err.message.contains("0.0.0.0"));
    assert!(err.message.contains("80-81"));
    assert!(err.message.contains("EACCES"));
    assert_eq!(err.code(), "EACCES");
    assert_eq!(err.cause.kind(), io::ErrorKind::PermissionDenied);
}

// ============================================================================
// 2. HTTP routing
// ============================================================================

#[tokio::test]
async fn routing_get_post_response_params_decoding_wildcard_query_optional_all() {
    let (ctx, server) = setup_default().await;

    // GET
    server
        .get(
            &ctx,
            "/hello",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.text("world");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    // POST
    server
        .post(
            &ctx,
            "/echo",
            Arc::new(|req, res, _next| {
                Box::pin(async move {
                    let text = req.text().await?;
                    res.text(text);
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    // Returning HttpResponseData
    server
        .get(
            &ctx,
            "/response",
            Arc::new(|_req, _res, _next| {
                Box::pin(async move {
                    Ok(Some(HttpResponseData::json(
                        200,
                        &sonic_rs::json!({ "ok": true }),
                    )?))
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    // Path params
    server
        .get(
            &ctx,
            "/users/:id",
            Arc::new(|req, res, _next| {
                Box::pin(async move {
                    res.text(req.params().get("id").unwrap_or("").to_owned());
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    // Split percent-escape fallback + decodeURIComponent + plus sign preservation
    server
        .get(
            &ctx,
            "/files/:\"name\"9.txt",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.text("numbered file");
                    Ok(None)
                })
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

    // Query string
    server
        .get(
            &ctx,
            "/search",
            Arc::new(|req, res, _next| {
                Box::pin(async move {
                    res.text(req.query_get("q").unwrap_or("").to_owned());
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    // Optional group + quoted parameter route
    server
        .get(
            &ctx,
            "/items{/:category}/:\"item-id\"",
            Arc::new(|req, res, _next| {
                Box::pin(async move {
                    let cat = req.params().get("category").unwrap_or("none");
                    let id = req.params().get("item-id").unwrap_or("");
                    res.text(format!("{cat}:{id}"));
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    // all()
    server
        .all(
            &ctx,
            "/any",
            Arc::new(|req, res, _next| {
                Box::pin(async move {
                    res.text(req.method().to_owned());
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    // Wildcard path params
    server
        .get(
            &ctx,
            "{/*path}",
            Arc::new(|req, res, _next| {
                Box::pin(async move {
                    res.text(req.params().get("path").unwrap_or("").to_owned());
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let p = server.port();

    let r = http_request(p, "GET", "/hello", &[], None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.text(), "world");

    let r = http_request(p, "POST", "/echo", &[], Some(b"hello")).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.text(), "hello");

    let r = http_request(p, "GET", "/response", &[], None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json(), sonic_rs::json!({ "ok": true }));

    let r = http_request(p, "GET", "/users/42", &[], None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.text(), "42");

    let r = http_request(p, "GET", "/files/hello%20world", &[], None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.text(), "hello world");

    let r = http_request(p, "GET", "/files/a+b", &[], None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.text(), "a+b");

    // é is %C3%A9; capture boundary before `9.txt` splits `%C3%A` (invalid) -> falls back to `/files/:name`
    let r = http_request(p, "GET", "/files/caf%C3%A9.txt", &[], None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.text(), "café.txt");

    let r = http_request(p, "GET", "/search?q=/a?b=1", &[], None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.text(), "/a?b=1");

    let r = http_request(p, "GET", "/items/books/123", &[], None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.text(), "books:123");

    let r = http_request(p, "GET", "/items/123", &[], None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.text(), "none:123");

    let r = http_request(p, "GET", "/any", &[], None).await;
    assert_eq!(r.text(), "GET");
    let r = http_request(p, "POST", "/any", &[], None).await;
    assert_eq!(r.text(), "POST");

    let r = http_request(p, "GET", "/a/b/c", &[], None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.text(), "a/b/c");

    // Query string must not leak into path params
    let r = http_request(p, "GET", "/a/b?foo=bar", &[], None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.text(), "a/b");

    ctx.fiber().dispose().await.unwrap();
}

// ============================================================================
// 3. Status codes: 404, 405 Allow, OPTIONS 204, custom 201/302/204/404
// ============================================================================

#[tokio::test]
async fn status_codes_404_405_options_and_custom_statuses() {
    let (ctx, server) = setup_default().await;

    server
        .get(
            &ctx,
            "/only-get",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.text("ok");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .all(
            &ctx,
            "/any-pass",
            Arc::new(|_req, _res, next| Box::pin(async move { next().await })),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .all(
            &ctx,
            "/api{/*rest}",
            Arc::new(|_req, _res, next| Box::pin(async move { next().await })),
            RouteOptions::default(),
        )
        .unwrap();
    server
        .post(
            &ctx,
            "/api/items",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.text("created item");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/resource",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.text("ok");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();
    server
        .post(
            &ctx,
            "/resource",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.text("ok");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/created",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.set_status(201).text("created");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/redirect",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.set_status(302).set_header("location", "/new");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/no-content",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.set_status(204);
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/nf",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.set_status(404).text("custom not found");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let p = server.port();

    assert_eq!(
        http_request(p, "GET", "/nonexistent", &[], None)
            .await
            .status,
        404
    );

    let r = http_request(p, "POST", "/only-get", &[], None).await;
    assert_eq!(r.status, 405);
    assert_eq!(r.header("allow").as_deref(), Some("GET, HEAD"));

    let r = http_request(p, "OPTIONS", "/any-pass", &[], None).await;
    assert_eq!(r.status, 204);
    assert_eq!(r.header("allow").as_deref(), Some("*"));

    for method in ["GET", "POST", "HEAD"] {
        let r = http_request(p, method, "/any-pass", &[], None).await;
        assert_eq!(r.status, 404, "{method} /any-pass should return 404");
        assert_eq!(
            r.header("allow"),
            None,
            "{method} /any-pass should not set Allow header"
        );
    }

    let r = http_request(p, "GET", "/api/items", &[], None).await;
    assert_eq!(r.status, 405);
    assert_eq!(r.header("allow").as_deref(), Some("POST"));

    let r = http_request(p, "OPTIONS", "/api/items", &[], None).await;
    assert_eq!(r.status, 204);
    assert_eq!(r.header("allow").as_deref(), Some("*"));

    let r = http_request(p, "OPTIONS", "/resource", &[], None).await;
    assert_eq!(r.status, 204);
    assert_eq!(r.header("allow").as_deref(), Some("GET, HEAD, POST"));

    let r = http_request(p, "GET", "/created", &[], None).await;
    assert_eq!(r.status, 201);

    let r = http_request(p, "GET", "/redirect", &[], None).await;
    assert_eq!(r.status, 302);
    assert_eq!(r.header("location").as_deref(), Some("/new"));

    let r = http_request(p, "GET", "/no-content", &[], None).await;
    assert_eq!(r.status, 204);

    let r = http_request(p, "GET", "/nf", &[], None).await;
    assert_eq!(r.status, 404);
    assert_eq!(r.text(), "custom not found");

    ctx.fiber().dispose().await.unwrap();
}

// ============================================================================
// 4. Middleware (use) & catch-all next() forwarding
// ============================================================================

use super::harness::*;

#[tokio::test]
async fn intercept_prefix_route_options_route_request_check_and_pattern_separation() {
    let (ctx, server) = setup_default().await;
    let p = server.port();

    // Intercept path prefix + pattern separation
    let api_ctx = ctx.intercept::<Server>(ServerIntercept::with_path("/api"));
    let str_route = server
        .get(
            &api_ctx,
            "/data/:id",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.text("scoped");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();
    let opt_route = server
        .get(
            &api_ctx,
            RoutePath::from("/items{/:id}"),
            Arc::new(|req, res, _next| {
                Box::pin(async move {
                    res.text(req.params().get("id").unwrap_or("all").to_owned());
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    assert_eq!(
        str_route.pattern(),
        &RoutePatternDescriptor::Pattern {
            prefix: "/api".to_owned(),
            pattern: "/data/:id".to_owned(),
            full_pattern: "/api/data/:id".to_owned(),
        }
    );
    assert_eq!(opt_route.pattern().kind(), "pattern");
    assert_eq!(opt_route.pattern().prefix(), "/api");
    let encoded_pattern = opt_route.pattern().to_postcard().unwrap();
    assert_eq!(
        &RoutePatternDescriptor::from_postcard(&encoded_pattern).unwrap(),
        opt_route.pattern()
    );

    let r_opt_all = http_request(p, "GET", "/api/items", &[], None).await;
    assert_eq!(r_opt_all.status, 200);
    assert_eq!(r_opt_all.text(), "all");
    let r_opt_one = http_request(p, "GET", "/api/items/7", &[], None).await;
    assert_eq!(r_opt_one.status, 200);
    assert_eq!(r_opt_one.text(), "7");

    let r1 = http_request(p, "GET", "/api/data/1", &[], None).await;
    assert_eq!(r1.status, 200);
    assert_eq!(r1.text(), "scoped");
    assert_eq!(
        http_request(p, "GET", "/data/1", &[], None).await.status,
        404
    );

    // server/route-check bail rejecting match
    let bail_disp = ctx
        .events()
        .on::<ServerRouteCheckEvent, _>(
            |payload| {
                if payload.req.header("x-deny").as_deref() == Some("1") {
                    Ok(Some(true))
                } else {
                    Ok(None)
                }
            },
            EventOptions::default(),
        )
        .unwrap();
    assert_eq!(
        http_request(p, "GET", "/api/data/1", &[("x-deny", "1")], None)
            .await
            .status,
        404
    );
    bail_disp.dispose_sync().unwrap();

    // RouteOptions & intercept.routes merging + server/route-request
    let captured = Arc::new(Mutex::new(Vec::<(String, RouteOptions)>::new()));
    let cap_clone = Arc::clone(&captured);
    let rr_disp = ctx
        .events()
        .on_cascade_async::<ServerRouteRequestEvent, _>(
            move |payload, next| {
                let cap = Arc::clone(&cap_clone);
                Box::pin(async move {
                    let method = match &payload.route.kind {
                        RouteKind::Http { method } => method.clone(),
                        RouteKind::Ws => "ws".to_owned(),
                    };
                    cap.lock()
                        .unwrap()
                        .push((method, payload.route.options.clone()));
                    next().await
                })
            },
            EventOptions::default(),
        )
        .unwrap();

    let scoped = ctx.intercept::<Server>(
        ServerIntercept::default()
            .with_route(
                "GET /items",
                RouteOptions::new().with_meta(
                    "tags",
                    RouteOptionValue::Array(vec!["b".into(), "c".into()]),
                ),
            )
            .with_route(
                "GET /mix",
                RouteOptions::new()
                    .with_meta("b", 2i64)
                    .with_meta("mode", "strict"),
            )
            .with_route(
                "POST /same",
                RouteOptions::new().with_meta("kind", "post-only"),
            ),
    );

    server
        .get(
            &scoped,
            "/items",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.text("ok");
                    Ok(None)
                })
            }),
            RouteOptions::new().with_meta(
                "tags",
                RouteOptionValue::Array(vec!["a".into(), "b".into()]),
            ),
        )
        .unwrap();

    server
        .get(
            &scoped,
            "/mix",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.text("ok");
                    Ok(None)
                })
            }),
            RouteOptions::new()
                .with_meta("a", 1i64)
                .with_meta("mode", "lax"),
        )
        .unwrap();

    server
        .get(
            &scoped,
            "/same",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.text("g");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();
    server
        .post(
            &scoped,
            "/same",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.text("p");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    http_request(p, "GET", "/items", &[], None).await;
    http_request(p, "GET", "/mix", &[], None).await;
    http_request(p, "GET", "/same", &[], None).await;
    http_request(p, "POST", "/same", &[], None).await;

    let seen = captured.lock().unwrap().clone();
    assert_eq!(seen.len(), 4);
    assert_eq!(
        seen[0].1.metadata.get("tags"),
        Some(&RouteOptionValue::Array(vec!["b".into(), "c".into()]))
    );
    assert_eq!(seen[1].1.metadata.get("a"), Some(&RouteOptionValue::Int(1)));
    assert_eq!(seen[1].1.metadata.get("b"), Some(&RouteOptionValue::Int(2)));
    assert_eq!(
        seen[1].1.metadata.get("mode"),
        Some(&RouteOptionValue::String("strict".to_owned()))
    );
    assert_eq!(seen[2].0, "get");
    assert!(seen[2].1.metadata.is_empty());
    assert_eq!(seen[3].0, "post");
    assert_eq!(
        seen[3].1.metadata.get("kind"),
        Some(&RouteOptionValue::String("post-only".to_owned()))
    );
    rr_disp.dispose_sync().unwrap();

    // Short-circuit in server/route-request
    let reached = Arc::new(AtomicBool::new(false));
    let reached_cb = Arc::clone(&reached);
    let _sc_disp = ctx
        .events()
        .on_cascade_async::<ServerRouteRequestEvent, _>(
            |payload, _next| {
                Box::pin(async move {
                    payload.res.set_status(401).text("blocked");
                    Ok(Ok(None))
                })
            },
            EventOptions::default(),
        )
        .unwrap();
    server
        .get(
            &ctx,
            "/guard",
            Arc::new(move |_req, _res, _next| {
                let reached = Arc::clone(&reached_cb);
                Box::pin(async move {
                    reached.store(true, Ordering::SeqCst);
                    Ok(Some(HttpResponseData::text(200, "ok")))
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let r = http_request(p, "GET", "/guard", &[], None).await;
    assert_eq!(r.status, 401);
    assert_eq!(r.text(), "blocked");
    assert!(!reached.load(Ordering::SeqCst));

    ctx.fiber().dispose().await.unwrap();
}

// ============================================================================
// 16. Request.accepts() header-only negotiation
// ============================================================================

#[tokio::test]
async fn request_accepts_header_only_negotiation() {
    let (ctx, server) = setup_default().await;

    server
        .get(
            &ctx,
            "/negotiate",
            Arc::new(|req, res, _next| {
                Box::pin(async move {
                    res.json(&serde_json::json!({
                        "all": req.accepts_all(),
                        "jsonOrHtml": req.accepts(&["json", "html"]),
                        "arrayMatch": req.accepts(&["text/plain", "application/json"]),
                        "png": req.accepts(&["image/png"]),
                    }))?;
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/no-accept",
            Arc::new(|req, res, _next| {
                Box::pin(async move {
                    req.with_headers_mut(|h| h.delete("accept"));
                    res.json(&serde_json::json!({
                        "all": req.accepts_all(),
                        "first": req.accepts(&["json", "html"]),
                    }))?;
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let p = server.port();

    let r1 = http_request(
        p,
        "GET",
        "/negotiate",
        &[(
            "accept",
            "text/html;q=0.5, application/json;q=0.9, text/*;q=0.8",
        )],
        None,
    )
    .await;
    assert_eq!(
        r1.json(),
        serde_json::json!({
            "all": ["application/json", "text/*", "text/html"],
            "jsonOrHtml": "json",
            "arrayMatch": "application/json",
            "png": null,
        })
    );

    let r2 = http_request(
        p,
        "GET",
        "/negotiate",
        &[("accept", "text/html, application/json;q=0")],
        None,
    )
    .await;
    assert_eq!(
        r2.json(),
        serde_json::json!({
            "all": ["text/html"],
            "jsonOrHtml": "html",
            "arrayMatch": null,
            "png": null,
        })
    );

    let r3 = http_request(p, "GET", "/no-accept", &[], None).await;
    assert_eq!(
        r3.json(),
        serde_json::json!({
            "all": ["*/*"],
            "first": "json",
        })
    );

    ctx.fiber().dispose().await.unwrap();
}

// ============================================================================
// 18. bodyLimit enforcement (default 1 MiB, Content-Length, chunked, stream cancel,
//     all readers, per-route override, opt-out 0 / Unlimited)
// ============================================================================

#[tokio::test]
async fn body_limit_enforcement_all_cases() {
    assert_eq!(DEFAULT_BODY_LIMIT, 1_048_576);
    assert_eq!(
        ServerConfig::default().body_limit,
        BodyLimit::Bytes(1_048_576)
    );

    // Content-Length + chunked + all readers + per-route override
    let (ctx, server) = setup(ServerConfig {
        body_limit: BodyLimit::Bytes(16),
        ..ServerConfig::default()
    })
    .await;

    server
        .post(
            &ctx,
            "/limited",
            Arc::new(|req, res, _next| {
                Box::pin(async move {
                    res.text(req.text().await?);
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .post(
            &ctx,
            "/bytes",
            Arc::new(|req, res, _next| {
                Box::pin(async move {
                    res.text(req.bytes().await?.len().to_string());
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .post(
            &ctx,
            "/json",
            Arc::new(|req, res, _next| {
                Box::pin(async move {
                    let v = req.json_value().await?;
                    res.json(&v)?;
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .post(
            &ctx,
            "/formData",
            Arc::new(|req, res, _next| {
                Box::pin(async move {
                    let fd = req.form_data().await?;
                    res.text(format!("{:?}", fd.get("k")));
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .post(
            &ctx,
            "/large",
            Arc::new(|req, res, _next| {
                Box::pin(async move {
                    res.text(req.text().await?);
                    Ok(None)
                })
            }),
            RouteOptions::new().with_body_limit(BodyLimit::Bytes(64)),
        )
        .unwrap();

    server
        .post(
            &ctx,
            "/unlimited-route",
            Arc::new(|req, res, _next| {
                Box::pin(async move {
                    res.text(req.bytes().await?.len().to_string());
                    Ok(None)
                })
            }),
            RouteOptions::new().with_body_limit(BodyLimit::Unlimited),
        )
        .unwrap();

    let p = server.port();

    // Exact 16 bytes -> 200
    let ok = http_request(p, "POST", "/limited", &[], Some(b"0123456789abcdef")).await;
    assert_eq!(ok.status, 200);
    assert_eq!(ok.text(), "0123456789abcdef");

    // 17 bytes -> 413
    let too_large = http_request(p, "POST", "/limited", &[], Some(b"0123456789abcdef!")).await;
    assert_eq!(too_large.status, 413);
    assert_eq!(
        too_large.json(),
        serde_json::json!({
            "status": 413,
            "message": "Payload Too Large",
            "code": "PAYLOAD_TOO_LARGE",
        })
    );

    // Chunked streaming > 16 bytes -> 413
    let chunked = http_chunked(p, "/limited", &["12345678", "90123456", "overflow"]).await;
    assert_eq!(chunked.status, 413);
    assert_eq!(chunked.json()["code"], "PAYLOAD_TOO_LARGE");

    // Across bytes, json, formData
    let big = vec![b'x'; 32];
    assert_eq!(
        http_request(p, "POST", "/bytes", &[], Some(&big))
            .await
            .status,
        413
    );
    assert_eq!(
        http_request(
            p,
            "POST",
            "/json",
            &[("content-type", "application/json")],
            Some(br#"{"key":"value-exceeding-16-bytes"}"#),
        )
        .await
        .status,
        413
    );
    let mut fd = FormData::new();
    fd.append_text("k", "value-exceeding-16-bytes");
    let (ct, fd_body) = encode_form_data(&fd);
    assert_eq!(
        http_request(
            p,
            "POST",
            "/formData",
            &[("content-type", &ct)],
            Some(&fd_body)
        )
        .await
        .status,
        413
    );

    // Per-route override (64 bytes)
    let r_large = http_request(p, "POST", "/large", &[], Some(&big)).await;
    assert_eq!(r_large.status, 200);
    assert_eq!(r_large.body, big);

    // Per-route opt-out (Unlimited)
    let big_2k = vec![b'z'; 2048];
    let r_unlim = http_request(p, "POST", "/unlimited-route", &[], Some(&big_2k)).await;
    assert_eq!(r_unlim.status, 200);
    assert_eq!(r_unlim.text(), "2048");

    ctx.fiber().dispose().await.unwrap();

    // Server-level opt-out (BodyLimit::from_bytes(0) == Unlimited)
    let (ctx0, server0) = setup(ServerConfig {
        body_limit: BodyLimit::from_bytes(0),
        ..ServerConfig::default()
    })
    .await;
    server0
        .post(
            &ctx0,
            "/unlim0",
            Arc::new(|req, res, _next| {
                Box::pin(async move {
                    res.text(req.bytes().await?.len().to_string());
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();
    let r0 = http_request(server0.port(), "POST", "/unlim0", &[], Some(&big_2k)).await;
    assert_eq!(r0.status, 200);
    assert_eq!(r0.text(), "2048");
    ctx0.fiber().dispose().await.unwrap();

    // Direct stream cancellation test: remaining pulls aborted on bodyLimit
    let pulls = Arc::new(AtomicUsize::new(0));
    let pulls_clone = Arc::clone(&pulls);
    let limited_stream = stream::unfold(0usize, move |n| {
        let pulls = Arc::clone(&pulls_clone);
        async move {
            if n >= 10 {
                return None;
            }
            pulls.fetch_add(1, Ordering::SeqCst);
            Some((Ok(cordis_server::Bytes::from(vec![0u8; 8])), n + 1))
        }
    });
    let req = Request::from_stream(
        "POST",
        "/upload",
        Headers::new(),
        Box::pin(limited_stream),
        BodyLimit::Bytes(10),
    );
    let err = req.bytes().await.expect_err("should fail with 413");
    match err {
        ServerError::Http(http_err) => {
            assert_eq!(http_err.status, 413);
            assert_eq!(http_err.code.as_deref(), Some("PAYLOAD_TOO_LARGE"));
        }
        other => panic!("expected HttpError 413, got {other:?}"),
    }
    assert!(pulls.load(Ordering::SeqCst) < 10);
}

// ============================================================================
// 19. HttpError, JSON parse errors, logging, and server/error cascade
// ============================================================================

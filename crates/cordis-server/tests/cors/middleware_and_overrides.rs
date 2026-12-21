use super::harness::*;

#[ntex::test]
async fn ntex_middleware_preflight_actual_disallowed_vary_and_error_paths() {
    let cfg = CorsConfig::new()
        .with_origin(OriginPolicy::list(["https://app.example.com"]))
        .with_methods(["GET", "POST"])
        .with_exposed_headers(["X-Trace-Id"])
        .with_credentials(true)
        .with_max_age(120);

    let encoded = cfg.to_postcard().unwrap();
    let mw = CorsMiddleware::from_postcard(&encoded).unwrap();

    let app = ntex_test::init_service(
        App::new()
            .middleware(mw)
            .route(
                "/ok",
                web::get().to(|| async {
                    HttpResponse::Ok()
                        .header("Vary", "Accept-Encoding")
                        .body("hello")
                }),
            )
            .route(
                "/err",
                web::get().to(|| async {
                    Result::<HttpResponse, _>::Err(web::error::ErrorForbidden("denied"))
                }),
            ),
    )
    .await;

    // 1. Valid preflight -> 204 + headers + Vary
    let req = ntex_test::TestRequest::with_uri("/ok")
        .method(Method::OPTIONS)
        .header("Origin", "https://app.example.com")
        .header("Access-Control-Request-Method", "POST")
        .header("Access-Control-Request-Headers", "Authorization")
        .to_request();
    let res = ntex_test::call_service(&app, req).await;
    assert_eq!(res.status().as_u16(), 204);
    assert_eq!(
        res.headers()
            .get("access-control-allow-origin")
            .unwrap()
            .to_str()
            .unwrap(),
        "https://app.example.com"
    );
    assert_eq!(
        res.headers()
            .get("access-control-allow-credentials")
            .unwrap()
            .to_str()
            .unwrap(),
        "true"
    );
    assert_eq!(
        res.headers()
            .get("access-control-allow-methods")
            .unwrap()
            .to_str()
            .unwrap(),
        "GET, POST"
    );
    assert_eq!(
        res.headers()
            .get("access-control-allow-headers")
            .unwrap()
            .to_str()
            .unwrap(),
        "Authorization"
    );
    assert_eq!(
        res.headers()
            .get("access-control-max-age")
            .unwrap()
            .to_str()
            .unwrap(),
        "120"
    );
    assert_eq!(
        res.headers().get("vary").unwrap().to_str().unwrap(),
        "Origin, Access-Control-Request-Method, Access-Control-Request-Headers"
    );

    // 2. Disallowed origin on preflight -> no ACAO
    let req = ntex_test::TestRequest::with_uri("/ok")
        .method(Method::OPTIONS)
        .header("Origin", "https://evil.example.com")
        .header("Access-Control-Request-Method", "GET")
        .to_request();
    let res = ntex_test::call_service(&app, req).await;
    assert_eq!(res.status().as_u16(), 204);
    assert!(res.headers().get("access-control-allow-origin").is_none());

    // 3. Actual request merges Vary and exposes headers
    let req = ntex_test::TestRequest::get()
        .uri("/ok")
        .header("Origin", "https://app.example.com")
        .to_request();
    let res = ntex_test::call_service(&app, req).await;
    assert_eq!(res.status().as_u16(), 200);
    assert_eq!(
        res.headers()
            .get("access-control-allow-origin")
            .unwrap()
            .to_str()
            .unwrap(),
        "https://app.example.com"
    );
    assert_eq!(
        res.headers()
            .get("access-control-expose-headers")
            .unwrap()
            .to_str()
            .unwrap(),
        "X-Trace-Id"
    );
    assert_eq!(
        res.headers().get("vary").unwrap().to_str().unwrap(),
        "Accept-Encoding, Origin"
    );

    // 4. Error response preserves CORS headers
    let req = ntex_test::TestRequest::get()
        .uri("/err")
        .header("Origin", "https://app.example.com")
        .to_request();
    let res = ntex_test::call_service(&app, req).await;
    assert_eq!(res.status().as_u16(), 403);
    assert_eq!(
        res.headers()
            .get("access-control-allow-origin")
            .unwrap()
            .to_str()
            .unwrap(),
        "https://app.example.com"
    );
    assert_eq!(
        res.headers()
            .get("access-control-allow-credentials")
            .unwrap()
            .to_str()
            .unwrap(),
        "true"
    );
    assert_eq!(
        res.headers().get("vary").unwrap().to_str().unwrap(),
        "Origin"
    );
}

#[tokio::test]
async fn cordis_cors_standard_request_fires_route_check_once() {
    use cordis_core::EventOptions;
    use cordis_server::ServerRouteCheckEvent;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let (ctx, server) = setup(Some(CorsConfig::new())).await;
    let route_checks = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&route_checks);
    ctx.events()
        .on::<ServerRouteCheckEvent, _>(
            move |_payload| {
                counter.fetch_add(1, Ordering::SeqCst);
                Ok(None)
            },
            EventOptions::default(),
        )
        .unwrap();

    server
        .get(&ctx, "/items", text_handler("ok"), RouteOptions::new())
        .unwrap();

    let res = send_raw(
        server.port(),
        "GET",
        "/items",
        &[("Origin", "https://app.example.com")],
    )
    .await;
    assert_eq!(res.status, 200);
    assert_eq!(
        res.headers
            .get("access-control-allow-origin")
            .map(String::as_str),
        Some("*")
    );
    assert_eq!(
        route_checks.load(Ordering::SeqCst),
        1,
        "CORS must not re-run route matching on standard requests"
    );

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn cordis_cors_chained_routes_use_final_matched_route_override() {
    let (ctx, server) = setup(Some(CorsConfig::new())).await;

    // First route inherits default CORS but delegates via `next()`.
    server
        .get(
            &ctx,
            "/chained",
            Arc::new(|_req, _res, next| Box::pin(async move { next().await })),
            RouteOptions::new(),
        )
        .unwrap();
    // Second route disables CORS (`cors: false`).
    server
        .get(
            &ctx,
            "/chained",
            text_handler("final"),
            CorsRouteOverride::apply_to(RouteOptions::new(), CorsRouteOverride::Disabled),
        )
        .unwrap();

    let res = send_raw(
        server.port(),
        "GET",
        "/chained",
        &[("Origin", "https://app.example.com")],
    )
    .await;
    assert_eq!(res.status, 200);
    assert_eq!(res.body, "final");
    assert!(
        !res.headers.contains_key("access-control-allow-origin"),
        "final matched route's cors: false override must take effect"
    );

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn cordis_cors_concurrent_custom_override_requests_reuse_cached_policy() {
    let (ctx, server) = setup(Some(CorsConfig::new())).await;
    let custom = CorsConfig::new()
        .with_origin("https://partner.example.com")
        .with_credentials(true)
        .with_exposed_headers(["X-Partner-Id"]);
    server
        .get(
            &ctx,
            "/partner",
            text_handler("partner-ok"),
            CorsRouteOverride::apply_to(RouteOptions::new(), CorsRouteOverride::Custom(custom)),
        )
        .unwrap();

    let port = server.port();
    let mut handles = Vec::new();
    for _ in 0..16 {
        handles.push(tokio::spawn(async move {
            send_raw(
                port,
                "GET",
                "/partner",
                &[("Origin", "https://partner.example.com")],
            )
            .await
        }));
    }

    for h in handles {
        let res = h.await.unwrap();
        assert_eq!(res.status, 200);
        assert_eq!(
            res.headers
                .get("access-control-allow-origin")
                .map(String::as_str),
            Some("https://partner.example.com")
        );
        assert_eq!(
            res.headers
                .get("access-control-allow-credentials")
                .map(String::as_str),
            Some("true")
        );
        assert_eq!(
            res.headers
                .get("access-control-expose-headers")
                .map(String::as_str),
            Some("X-Partner-Id")
        );
    }

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn cordis_cors_pre_routing_middleware_error_honors_route_overrides() {
    let ctx = Context::new();
    let server = Server::start(&ctx, ServerConfig::new(0)).await.unwrap();

    // Register inner middleware BEFORE CORS so CORS wraps it (since `use_middleware` prepends).
    server
        .use_middleware(&ctx, |req, _res, next| {
            Box::pin(async move {
                if req.header("x-deny").is_some() {
                    return Err(HttpError::new(401, Some("Denied")).into());
                }
                next().await.map_err(ServerError::from)?
            })
        })
        .unwrap();

    register(&ctx, CorsConfig::new()).unwrap();

    // Route 1: cors disabled
    server
        .get(
            &ctx,
            "/no-cors",
            text_handler("secret"),
            CorsRouteOverride::apply_to(RouteOptions::new(), CorsRouteOverride::Disabled),
        )
        .unwrap();

    // Route 2: custom origin + credentials
    let custom = CorsConfig::new()
        .with_origin("https://partner.example.com")
        .with_credentials(true);
    server
        .get(
            &ctx,
            "/custom-cors",
            text_handler("secret"),
            CorsRouteOverride::apply_to(RouteOptions::new(), CorsRouteOverride::Custom(custom)),
        )
        .unwrap();

    let disabled_err = send_raw(
        server.port(),
        "GET",
        "/no-cors",
        &[("Origin", "https://app.example.com"), ("X-Deny", "1")],
    )
    .await;
    assert_eq!(disabled_err.status, 401);
    assert!(
        !disabled_err
            .headers
            .contains_key("access-control-allow-origin"),
        "pre-routing error on cors: false route must not emit CORS headers"
    );

    let custom_err = send_raw(
        server.port(),
        "GET",
        "/custom-cors",
        &[("Origin", "https://partner.example.com"), ("X-Deny", "1")],
    )
    .await;
    assert_eq!(custom_err.status, 401);
    assert_eq!(
        custom_err
            .headers
            .get("access-control-allow-origin")
            .map(String::as_str),
        Some("https://partner.example.com")
    );
    assert_eq!(
        custom_err
            .headers
            .get("access-control-allow-credentials")
            .map(String::as_str),
        Some("true")
    );

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn cordis_cors_propagates_invalid_route_override_on_preflight_and_actual_requests() {
    let (ctx, server) = setup(Some(CorsConfig::new())).await;

    // Invalid per-route CORS config: wildcard `*` combined with `credentials: true`.
    let invalid = CorsConfig::new().with_credentials(true);
    server
        .get(
            &ctx,
            "/invalid-cors",
            text_handler("should-not-succeed"),
            CorsRouteOverride::apply_to(RouteOptions::new(), CorsRouteOverride::Custom(invalid)),
        )
        .unwrap();

    // Preflight OPTIONS must surface a 500 error.
    let preflight = send_raw(
        server.port(),
        "OPTIONS",
        "/invalid-cors",
        &[
            ("Origin", "https://app.example.com"),
            ("Access-Control-Request-Method", "GET"),
        ],
    )
    .await;
    assert_eq!(preflight.status, 500);

    // Actual GET request must also propagate the error deterministically instead of swallowing it.
    let actual = send_raw(
        server.port(),
        "GET",
        "/invalid-cors",
        &[("Origin", "https://app.example.com")],
    )
    .await;
    assert_eq!(actual.status, 500);
    assert!(
        !actual.headers.contains_key("access-control-allow-origin"),
        "invalid CORS override must not emit Access-Control-Allow-Origin"
    );

    ctx.fiber().dispose().await.unwrap();
}

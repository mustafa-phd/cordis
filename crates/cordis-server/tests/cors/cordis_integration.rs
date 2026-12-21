use super::harness::*;

#[tokio::test]
async fn cordis_cors_preflight_default_wildcard_204() {
    let (ctx, server) = setup(Some(CorsConfig::new())).await;
    server
        .post(&ctx, "/items", text_handler("created"), RouteOptions::new())
        .unwrap();

    let res = send_raw(
        server.port(),
        "OPTIONS",
        "/items",
        &[
            ("Origin", "https://app.example.com"),
            ("Access-Control-Request-Method", "POST"),
            ("Access-Control-Request-Headers", "Content-Type, X-Custom"),
        ],
    )
    .await;

    assert_eq!(res.status, 204);
    assert_eq!(
        res.headers
            .get("access-control-allow-origin")
            .map(String::as_str),
        Some("*")
    );
    assert_eq!(
        res.headers
            .get("access-control-allow-methods")
            .map(String::as_str),
        Some("GET, HEAD, PUT, PATCH, POST, DELETE")
    );
    assert_eq!(
        res.headers
            .get("access-control-allow-headers")
            .map(String::as_str),
        Some("Content-Type, X-Custom")
    );
    assert_eq!(
        res.headers.get("vary").map(String::as_str),
        Some("Origin, Access-Control-Request-Method, Access-Control-Request-Headers")
    );

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn cordis_cors_explicit_config_and_disallowed_origin() {
    let cfg = CorsConfig::new()
        .with_origin(OriginPolicy::list(["https://allowed.example.com"]))
        .with_methods(["GET", "POST"])
        .with_allowed_headers(["Authorization", "Content-Type"])
        .with_exposed_headers(["X-Request-Id", "X-RateLimit-Remaining"])
        .with_credentials(true)
        .with_max_age(600);

    // Round-trip through postcard before registering.
    let encoded = cfg.to_postcard().unwrap();
    let decoded = CorsConfig::from_postcard(&encoded).unwrap();
    let (ctx, server) = setup(Some(decoded)).await;

    let vary_handler: HttpMiddleware = Arc::new(|_req, res, _next| {
        Box::pin(async move {
            res.set_header("vary", "Accept-Encoding");
            res.text("payload");
            Ok(None)
        })
    });
    server
        .get(&ctx, "/data", vary_handler, RouteOptions::new())
        .unwrap();

    // Allowed preflight
    let preflight_ok = send_raw(
        server.port(),
        "OPTIONS",
        "/data",
        &[
            ("Origin", "https://allowed.example.com"),
            ("Access-Control-Request-Method", "POST"),
        ],
    )
    .await;
    assert_eq!(preflight_ok.status, 204);
    assert_eq!(
        preflight_ok
            .headers
            .get("access-control-allow-origin")
            .map(String::as_str),
        Some("https://allowed.example.com")
    );
    assert_eq!(
        preflight_ok
            .headers
            .get("access-control-allow-credentials")
            .map(String::as_str),
        Some("true")
    );
    assert_eq!(
        preflight_ok
            .headers
            .get("access-control-allow-methods")
            .map(String::as_str),
        Some("GET, POST")
    );
    assert_eq!(
        preflight_ok
            .headers
            .get("access-control-allow-headers")
            .map(String::as_str),
        Some("Authorization, Content-Type")
    );
    assert_eq!(
        preflight_ok
            .headers
            .get("access-control-max-age")
            .map(String::as_str),
        Some("600")
    );
    assert_eq!(
        preflight_ok.headers.get("vary").map(String::as_str),
        Some("Origin, Access-Control-Request-Method")
    );

    // Disallowed preflight receives no Access-Control-Allow-Origin
    let preflight_bad = send_raw(
        server.port(),
        "OPTIONS",
        "/data",
        &[
            ("Origin", "https://evil.example.com"),
            ("Access-Control-Request-Method", "POST"),
        ],
    )
    .await;
    assert_eq!(preflight_bad.status, 204);
    assert!(
        !preflight_bad
            .headers
            .contains_key("access-control-allow-origin")
    );
    assert!(
        !preflight_bad
            .headers
            .contains_key("access-control-allow-credentials")
    );

    // Allowed actual request merges Vary
    let actual_ok = send_raw(
        server.port(),
        "GET",
        "/data",
        &[("Origin", "https://allowed.example.com")],
    )
    .await;
    assert_eq!(actual_ok.status, 200);
    assert_eq!(actual_ok.body, "payload");
    assert_eq!(
        actual_ok
            .headers
            .get("access-control-allow-origin")
            .map(String::as_str),
        Some("https://allowed.example.com")
    );
    assert_eq!(
        actual_ok
            .headers
            .get("access-control-allow-credentials")
            .map(String::as_str),
        Some("true")
    );
    assert_eq!(
        actual_ok
            .headers
            .get("access-control-expose-headers")
            .map(String::as_str),
        Some("X-Request-Id, X-RateLimit-Remaining")
    );
    assert_eq!(
        actual_ok.headers.get("vary").map(String::as_str),
        Some("Accept-Encoding, Origin")
    );

    // Disallowed actual request receives no Access-Control-Allow-Origin
    let actual_bad = send_raw(
        server.port(),
        "GET",
        "/data",
        &[("Origin", "https://evil.example.com")],
    )
    .await;
    assert_eq!(actual_bad.status, 200);
    assert!(
        !actual_bad
            .headers
            .contains_key("access-control-allow-origin")
    );
    assert_eq!(
        actual_bad.headers.get("vary").map(String::as_str),
        Some("Accept-Encoding, Origin")
    );

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn cordis_cors_per_route_overrides_and_intercepts() {
    let (ctx, server) = setup(Some(
        CorsConfig::new()
            .with_origin("https://default.example.com")
            .with_credentials(true),
    ))
    .await;

    server
        .get(
            &ctx,
            "/no-cors",
            text_handler("no-cors"),
            CorsRouteOverride::apply_to(RouteOptions::new(), false),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/public",
            text_handler("public"),
            CorsRouteOverride::apply_to(
                RouteOptions::new(),
                CorsConfig::new().with_origin("*").with_credentials(false),
            ),
        )
        .unwrap();

    let scoped = ctx.intercept::<Server>(
        ServerIntercept::default().with_route(
            "GET /scoped",
            CorsRouteOverride::apply_to(
                RouteOptions::new(),
                CorsConfig::new()
                    .with_origin("https://partner.example.com")
                    .with_credentials(true),
            ),
        ),
    );
    server
        .get(
            &scoped,
            "/scoped",
            text_handler("scoped"),
            RouteOptions::new(),
        )
        .unwrap();

    // cors: false route
    let no_cors = send_raw(
        server.port(),
        "GET",
        "/no-cors",
        &[("Origin", "https://default.example.com")],
    )
    .await;
    assert_eq!(no_cors.status, 200);
    assert!(!no_cors.headers.contains_key("access-control-allow-origin"));

    let no_cors_pre = send_raw(
        server.port(),
        "OPTIONS",
        "/no-cors",
        &[
            ("Origin", "https://default.example.com"),
            ("Access-Control-Request-Method", "GET"),
        ],
    )
    .await;
    assert_eq!(no_cors_pre.status, 204);
    assert!(
        !no_cors_pre
            .headers
            .contains_key("access-control-allow-origin")
    );
    assert_eq!(
        no_cors_pre.headers.get("allow").map(String::as_str),
        Some("GET, HEAD")
    );

    // Custom wildcard override
    let pub_res = send_raw(
        server.port(),
        "GET",
        "/public",
        &[("Origin", "https://anywhere.example.com")],
    )
    .await;
    assert_eq!(pub_res.status, 200);
    assert_eq!(
        pub_res
            .headers
            .get("access-control-allow-origin")
            .map(String::as_str),
        Some("*")
    );
    assert!(
        !pub_res
            .headers
            .contains_key("access-control-allow-credentials")
    );

    // Intercept override
    let scoped_res = send_raw(
        server.port(),
        "GET",
        "/scoped",
        &[("Origin", "https://partner.example.com")],
    )
    .await;
    assert_eq!(scoped_res.status, 200);
    assert_eq!(
        scoped_res
            .headers
            .get("access-control-allow-origin")
            .map(String::as_str),
        Some("https://partner.example.com")
    );
    assert_eq!(
        scoped_res
            .headers
            .get("access-control-allow-credentials")
            .map(String::as_str),
        Some("true")
    );

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn cordis_cors_preserves_headers_on_error_paths() {
    let (ctx, server) = setup(Some(
        CorsConfig::new()
            .with_origin("https://app.example.com")
            .with_credentials(true)
            .with_exposed_headers(["X-Request-Id"]),
    ))
    .await;

    let http_err: HttpMiddleware = Arc::new(|_req, _res, _next| {
        Box::pin(async move { Err(ServerError::Http(HttpError::new(403, Some("Forbidden")))) })
    });
    let boom_err: HttpMiddleware = Arc::new(|_req, _res, _next| {
        Box::pin(async move { Err(ServerError::internal("unexpected failure")) })
    });
    let validation_err: HttpMiddleware = Arc::new(|_req, _res, _next| {
        Box::pin(async move {
            Err(ServerError::Validation(ValidationError::new(vec![
                ValidationIssue {
                    message: "bad input".to_owned(),
                    path: Vec::new(),
                },
            ])))
        })
    });

    server
        .get(&ctx, "/http-error", http_err, RouteOptions::new())
        .unwrap();
    server
        .get(&ctx, "/boom", boom_err, RouteOptions::new())
        .unwrap();
    server
        .get(&ctx, "/invalid", validation_err, RouteOptions::new())
        .unwrap();

    for (path, expected_status) in [("/http-error", 403), ("/boom", 500), ("/invalid", 422)] {
        let res = send_raw(
            server.port(),
            "GET",
            path,
            &[("Origin", "https://app.example.com")],
        )
        .await;
        assert_eq!(res.status, expected_status);
        assert_eq!(
            res.headers
                .get("access-control-allow-origin")
                .map(String::as_str),
            Some("https://app.example.com")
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
            Some("X-Request-Id")
        );
        assert_eq!(res.headers.get("vary").map(String::as_str), Some("Origin"));
    }

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn cordis_cors_rejects_wildcard_with_credentials_on_register() {
    let (ctx, _server) = setup(None).await;
    let res = register(&ctx, CorsConfig::new().with_credentials(true));
    assert!(res.is_err());
    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn cordis_cors_preflight_continue_reaches_options_route() {
    let (ctx, server) = setup(Some(
        CorsConfig::new()
            .with_origin("https://app.example.com")
            .with_preflight_continue(true),
    ))
    .await;

    server
        .options(
            &ctx,
            "/custom",
            text_handler("custom-options"),
            RouteOptions::new(),
        )
        .unwrap();

    let res = send_raw(
        server.port(),
        "OPTIONS",
        "/custom",
        &[
            ("Origin", "https://app.example.com"),
            ("Access-Control-Request-Method", "POST"),
        ],
    )
    .await;
    assert_eq!(res.status, 200);
    assert_eq!(res.body, "custom-options");
    assert_eq!(
        res.headers
            .get("access-control-allow-origin")
            .map(String::as_str),
        Some("https://app.example.com")
    );

    ctx.fiber().dispose().await.unwrap();
}

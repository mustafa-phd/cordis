#![cfg(all(not(target_arch = "wasm32"), feature = "cors"))]

use std::collections::BTreeMap;
use std::sync::Arc;

use cordis_core::{Context, ValidationError, ValidationIssue};
use cordis_server::cors::{CorsConfig, CorsMiddleware, CorsRouteOverride, OriginPolicy, register};
use cordis_server::{
    HttpError, HttpMiddleware, HttpResponseData, RouteOptions, Server, ServerConfig, ServerError,
    ServerIntercept,
};
use ntex::http::Method;
use ntex::web::{self, App, HttpResponse, test as ntex_test};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

struct RawReply {
    status: u16,
    headers: BTreeMap<String, String>,
    body: String,
}

async fn send_raw(port: u16, method: &str, path: &str, headers: &[(&str, &str)]) -> RawReply {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let mut req =
        format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();

    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    let raw = String::from_utf8_lossy(&buf);
    let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let mut lines = head.lines();
    let status = lines
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0);
    let mut header_map = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_owned();
            header_map
                .entry(key)
                .and_modify(|existing: &mut String| {
                    existing.push_str(", ");
                    existing.push_str(&val);
                })
                .or_insert(val);
        }
    }
    RawReply {
        status,
        headers: header_map,
        body: body.to_owned(),
    }
}

fn text_handler(body: &'static str) -> HttpMiddleware {
    Arc::new(move |_req, _res, _next| {
        Box::pin(async move { Ok(Some(HttpResponseData::text(200, body))) })
    })
}

async fn setup(config: Option<CorsConfig>) -> (Context, Server) {
    let ctx = Context::new();
    let server = Server::start(&ctx, ServerConfig::new(0)).await.unwrap();
    if let Some(cfg) = config {
        register(&ctx, cfg).unwrap();
    }
    (ctx, server)
}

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

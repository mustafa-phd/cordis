use sonic_rs::JsonContainerTrait;

use super::harness::*;

#[cfg(feature = "rate-limit")]
#[tokio::test]
async fn rate_limit_global_per_route_allowlist_and_forwarded_proxy() {
    use cordis_server::forwarded::TrustProxyConfig;
    use cordis_server::rate_limit::{self, RateLimitConfig, RateLimitRouteOverride};

    let (ctx, server) = setup_default().await;

    let global_cfg = RateLimitConfig::new(2, 60_000)
        .with_trust_proxy(TrustProxyConfig::Hops(1))
        .with_allowlist(["10.99.0.0/16"]);
    let handle = rate_limit::register(&ctx, global_cfg).unwrap();

    // Global-limited route
    server
        .get(
            &ctx,
            "/api",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.text("ok");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    // Stricter per-route override (1 req / 60s)
    let strict_opts = RateLimitRouteOverride::apply_to(
        RouteOptions::default(),
        RateLimitRouteOverride::Custom(
            RateLimitConfig::new(1, 60_000).with_trust_proxy(TrustProxyConfig::Hops(1)),
        ),
    );
    server
        .get(
            &ctx,
            "/auth/login",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.text("login-ok");
                    Ok(None)
                })
            }),
            strict_opts,
        )
        .unwrap();

    // Exempt route (rateLimit: false)
    let exempt_opts =
        RateLimitRouteOverride::apply_to(RouteOptions::default(), RateLimitRouteOverride::Disabled);
    server
        .get(
            &ctx,
            "/health",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.text("healthy");
                    Ok(None)
                })
            }),
            exempt_opts,
        )
        .unwrap();

    let p = server.port();

    // Client A gets 2 global requests, 3rd returns 429 with Retry-After and X-RateLimit-* headers.
    let r1 = http_request(
        p,
        "GET",
        "/api",
        &[("x-forwarded-for", "203.0.113.10")],
        None,
    )
    .await;
    assert_eq!(r1.status, 200);
    assert_eq!(r1.header("x-ratelimit-limit").as_deref(), Some("2"));
    assert_eq!(r1.header("x-ratelimit-remaining").as_deref(), Some("1"));
    assert!(r1.header("x-ratelimit-reset").is_some());

    let r2 = http_request(
        p,
        "GET",
        "/api",
        &[("x-forwarded-for", "203.0.113.10")],
        None,
    )
    .await;
    assert_eq!(r2.status, 200);
    assert_eq!(r2.header("x-ratelimit-remaining").as_deref(), Some("0"));

    let r3 = http_request(
        p,
        "GET",
        "/api",
        &[("x-forwarded-for", "203.0.113.10")],
        None,
    )
    .await;
    assert_eq!(r3.status, 429);
    assert_eq!(r3.header("x-ratelimit-limit").as_deref(), Some("2"));
    assert_eq!(r3.header("x-ratelimit-remaining").as_deref(), Some("0"));
    assert!(r3.header("x-ratelimit-reset").is_some());
    assert!(r3.header("retry-after").is_some());

    // Distinct client B behind proxy is unaffected by client A's quota.
    let b1 = http_request(
        p,
        "GET",
        "/api",
        &[("x-forwarded-for", "203.0.113.11")],
        None,
    )
    .await;
    assert_eq!(b1.status, 200);

    // Allowlisted CIDR (10.99.0.0/16) bypasses limits indefinitely.
    for _ in 0..5 {
        let ok = http_request(p, "GET", "/api", &[("x-forwarded-for", "10.99.1.42")], None).await;
        assert_eq!(ok.status, 200);
    }

    // Per-route stricter override on /auth/login allows 1 request then 429.
    let l1 = http_request(
        p,
        "GET",
        "/auth/login",
        &[("x-forwarded-for", "198.51.100.7")],
        None,
    )
    .await;
    assert_eq!(l1.status, 200);
    assert_eq!(l1.header("x-ratelimit-limit").as_deref(), Some("1"));

    let l2 = http_request(
        p,
        "GET",
        "/auth/login",
        &[("x-forwarded-for", "198.51.100.7")],
        None,
    )
    .await;
    assert_eq!(l2.status, 429);
    assert!(l2.header("retry-after").is_some());

    // Disabled route /health never rate-limits even for exhausted client A.
    for _ in 0..4 {
        let h = http_request(
            p,
            "GET",
            "/health",
            &[("x-forwarded-for", "203.0.113.10")],
            None,
        )
        .await;
        assert_eq!(h.status, 200);
    }

    handle.dispose();
    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn route_schema_query_arrays_additional_properties_nested_body_and_invalid_json() {
    use cordis_server::{RouteSchema, SchemaType};

    let ctx = Context::new();
    let server = Server::start(&ctx, ServerConfig::new(0))
        .await
        .expect("start server");

    let schema = RouteSchema::new()
        .with_query(
            SchemaType::object()
                .required_property("mode", SchemaType::string().with_enum(["fast", "full"]))
                .property(
                    "tag",
                    SchemaType::array(SchemaType::string().with_min_length(2))
                        .with_min_items(1)
                        .with_max_items(3),
                )
                .with_additional_properties(false),
        )
        .with_body(
            SchemaType::object()
                .required_property(
                    "items",
                    SchemaType::array(
                        SchemaType::object()
                            .required_property("name", SchemaType::string().with_min_length(2))
                            .property("qty", SchemaType::integer().with_min_int(1))
                            .with_additional_properties(false),
                    )
                    .with_min_items(1),
                )
                .with_additional_properties(false),
        );

    #[derive(serde::Deserialize)]
    struct BatchItem {
        name: String,
    }
    #[derive(serde::Deserialize)]
    struct BatchBody {
        items: Vec<BatchItem>,
    }

    server
        .post(
            &ctx,
            "/batch",
            Arc::new(|req, res, _next| {
                Box::pin(async move {
                    let parsed: BatchBody = req.json().await?;
                    let tags: Vec<&str> = req
                        .query()
                        .iter()
                        .filter(|(k, _)| k == "tag")
                        .map(|(_, v)| v.as_str())
                        .collect();
                    res.json(&sonic_rs::json!({
                        "count": parsed.items.len(),
                        "first": parsed.items[0].name,
                        "tags": tags,
                    }))?;
                    Ok(None)
                })
            }),
            RouteOptions::default().with_schema(schema),
        )
        .unwrap();

    let p = server.port();

    // 1. Valid request with repeated query array values and nested JSON body succeeds.
    let ok = http_request(
        p,
        "POST",
        "/batch?mode=fast&tag=alpha&tag=beta",
        &[("content-type", "application/json")],
        Some(br#"{"items":[{"name":"widget","qty":2}]}"#),
    )
    .await;
    assert_eq!(ok.status, 200);
    let ok_json = ok.json();
    assert_eq!(ok_json["count"], 1);
    assert_eq!(ok_json["first"], "widget");
    assert_eq!(ok_json["tags"], sonic_rs::json!(["alpha", "beta"]));

    // 2. Repeated query array item violation + additional_properties: false on query -> 422.
    let bad_query = http_request(
        p,
        "POST",
        "/batch?mode=fast&tag=ok&tag=x&unexpected=1",
        &[("content-type", "application/json")],
        Some(br#"{"items":[{"name":"widget"}]}"#),
    )
    .await;
    assert_eq!(bad_query.status, 422);
    let q_body = bad_query.json();
    let q_issues = q_body["issues"].as_array().expect("validation issues");
    assert!(
        q_issues
            .iter()
            .any(|i| i["path"] == sonic_rs::json!(["query", "tag", "1"])),
        "expected query.tag.1 issue, got {q_issues:?}"
    );
    assert!(
        q_issues
            .iter()
            .any(|i| i["path"] == sonic_rs::json!(["query", "unexpected"])),
        "expected query.unexpected issue, got {q_issues:?}"
    );

    // 3. Nested body validation errors (deep array/object path + additional_properties: false) -> 422.
    let bad_body = http_request(
        p,
        "POST",
        "/batch?mode=full&tag=go",
        &[("content-type", "application/json")],
        Some(br#"{"items":[{"name":"a","qty":0,"rogue":true}],"extra":1}"#),
    )
    .await;
    assert_eq!(bad_body.status, 422);
    let b_body = bad_body.json();
    let b_issues = b_body["issues"].as_array().expect("validation issues");
    assert!(
        b_issues
            .iter()
            .any(|i| i["path"] == sonic_rs::json!(["body", "items", "0", "name"])),
        "expected body.items.0.name issue, got {b_issues:?}"
    );
    assert!(
        b_issues
            .iter()
            .any(|i| i["path"] == sonic_rs::json!(["body", "items", "0", "qty"])),
        "expected body.items.0.qty issue, got {b_issues:?}"
    );
    assert!(
        b_issues
            .iter()
            .any(|i| i["path"] == sonic_rs::json!(["body", "items", "0", "rogue"])),
        "expected body.items.0.rogue issue, got {b_issues:?}"
    );
    assert!(
        b_issues
            .iter()
            .any(|i| i["path"] == sonic_rs::json!(["body", "extra"])),
        "expected body.extra issue, got {b_issues:?}"
    );

    // 4. Malformed JSON body -> 400 INVALID_JSON.
    let invalid_json = http_request(
        p,
        "POST",
        "/batch?mode=fast&tag=rs",
        &[("content-type", "application/json")],
        Some(br#"{"items":[{"name":"broken""#),
    )
    .await;
    assert_eq!(invalid_json.status, 400);
    assert_eq!(invalid_json.json()["code"], "INVALID_JSON");

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn match_http_route_and_dispatch_share_single_route_check_pass() {
    let ctx = Context::new();
    let server = Server::start(&ctx, ServerConfig::new(0)).await.unwrap();
    let port = server.port();

    let route_check_calls = Arc::new(AtomicUsize::new(0));
    let route_check_counter = Arc::clone(&route_check_calls);
    let _check_guard = ctx
        .events()
        .on::<ServerRouteCheckEvent, _>(
            move |_| {
                route_check_counter.fetch_add(1, Ordering::SeqCst);
                Ok(None)
            },
            EventOptions::default(),
        )
        .unwrap();

    // Simulate global middleware (such as rate-limit) calling `server.match_http_route`
    // in `ServerRequestEvent` before the default route dispatcher runs.
    let srv_for_mw = server.clone();
    let _mw_guard = ctx
        .events()
        .on_cascade_async::<cordis_server::ServerRequestEvent, _>(
            move |payload, next| {
                let srv = srv_for_mw.clone();
                Box::pin(async move {
                    let matched = srv.match_http_route(&payload.req, payload.req.method());
                    assert!(matched.is_some(), "expected middleware route match");
                    next().await
                })
            },
            EventOptions::default(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/cached/:id",
            Arc::new(|req, _res, _next| {
                Box::pin(async move {
                    let id = req.params().get("id").unwrap_or("").to_owned();
                    Ok(Some(HttpResponseData::text(200, format!("id={id}"))))
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let resp = http_request(port, "GET", "/cached/99", &[], None).await;
    assert_eq!(resp.status, 200);
    assert_eq!(resp.text(), "id=99");
    assert_eq!(
        route_check_calls.load(Ordering::SeqCst),
        1,
        "expected ServerRouteCheckEvent to run once across match_http_route + dispatch"
    );

    ctx.fiber().dispose().await.unwrap();
}

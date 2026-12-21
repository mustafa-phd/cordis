use super::harness::*;

#[tokio::test]
async fn proxy_25_isolate_origin_and_default_origin_sharing() {
    let env = TestEnv::new().await;
    env.upstream
        .get(
            &env.upstream_ctx,
            "/hello",
            Arc::new(|req, _, _| {
                Box::pin(async move {
                    let cookie = req.header("cookie").unwrap_or_default();
                    Ok(Some(
                        HttpResponseData::text(200, cookie)
                            .with_header("set-cookie", "a=1")
                            .with_header("clear-site-data", "\"cookies\""),
                    ))
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    // Isolated
    let (iso_ctx, iso_srv, iso_http, _h1) =
        setup_scoped_proxy(format!("{}/", env.upstream.public_url()), |c| {
            c.with_isolate_origin(true)
        })
        .await;
    let mut cfg = RequestConfig::new();
    cfg.config.headers = cfg.config.headers.set("cookie", "session=1");
    let iso_res = iso_http
        .request(&format!("{}/hello", iso_srv.public_url()), cfg)
        .await
        .unwrap();
    assert_eq!(iso_res.headers.get("set-cookie"), None);
    assert_eq!(iso_res.headers.get("clear-site-data"), None);
    assert_eq!(
        iso_res.headers.get("content-security-policy"),
        Some("sandbox")
    );
    assert_eq!(
        iso_res.headers.get("x-content-type-options"),
        Some("nosniff")
    );
    assert_eq!(iso_res.text().await.unwrap(), "");
    iso_ctx.fiber().dispose().await.unwrap();

    // Shared (default)
    let mut cfg2 = RequestConfig::new();
    cfg2.config.headers = cfg2.config.headers.set("cookie", "session=1");
    let shared_res = env
        .client
        .request(&format!("{}/hello", env.proxy.public_url()), cfg2)
        .await
        .unwrap();
    assert_eq!(shared_res.headers.get("set-cookie"), Some("a=1"));
    assert_eq!(
        shared_res.headers.get("clear-site-data"),
        Some("\"cookies\"")
    );
    assert_eq!(shared_res.headers.get("content-security-policy"), None);
    assert_eq!(shared_res.text().await.unwrap(), "session=1");

    env.dispose().await;
}

#[tokio::test]
async fn proxy_26_request_headers_explicit_sources_and_rejection_at_load_time() {
    let env = TestEnv::new().await;
    env.upstream
        .get(
            &env.upstream_ctx,
            "/headers",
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

    let (scoped_ctx, scoped_srv, scoped_http, _h) = setup_scoped_proxy("", |c| {
        c.with_isolate_origin(true)
            .with_allow_private_targets(true)
            .with_request_header("Authorization", "X-Upstream-Auth")
            .with_request_header("cookie", "x-upstream-cookie")
    })
    .await;

    let url = format!(
        "{}/{}/headers",
        scoped_srv.public_url(),
        env.upstream.public_url()
    );
    let mut cfg_explicit = RequestConfig::new();
    cfg_explicit.config.headers = HeaderPatch::new()
        .set("authorization", "site")
        .set("cookie", "site=1")
        .set("x-other", "ok")
        .set("x-upstream-auth", "api")
        .set("X-Upstream-Cookie", "api=1");
    let explicit: BTreeMap<String, String> = scoped_http
        .request(&url, cfg_explicit)
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        explicit.get("authorization").map(String::as_str),
        Some("api")
    );
    assert_eq!(explicit.get("cookie").map(String::as_str), Some("api=1"));
    assert_eq!(explicit.get("x-other").map(String::as_str), Some("ok"));
    assert!(!explicit.contains_key("x-upstream-auth"));
    assert!(!explicit.contains_key("x-upstream-cookie"));

    let mut cfg_implicit = RequestConfig::new();
    cfg_implicit.config.headers = HeaderPatch::new()
        .set("authorization", "site")
        .set("cookie", "site=1")
        .set("x-other", "ok");
    let implicit: BTreeMap<String, String> = scoped_http
        .request(&url, cfg_implicit)
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!implicit.contains_key("authorization"));
    assert!(!implicit.contains_key("cookie"));

    // Load-time rejections
    for (name, source, iso, expected_substr) in [
        (
            "Proxy-Authorization",
            "X-Explicit",
            false,
            "proxy-authorization",
        ),
        (
            "X-Explicit",
            "Proxy-Authorization",
            false,
            "proxy-authorization",
        ),
        ("X-Explicit", "Cookie", true, "cookie"),
    ] {
        let err = Policy::new(
            &ProxyConfig::new("")
                .with_isolate_origin(iso)
                .with_request_header(name, source),
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .to_ascii_lowercase()
                .contains(expected_substr),
            "unexpected error: {err}"
        );
    }

    scoped_ctx.fiber().dispose().await.unwrap();
    env.dispose().await;
}

#[tokio::test]
async fn proxy_27_keeps_proxy_credentials_and_connection_fields_on_incoming_hop() {
    let env = TestEnv::new().await;
    env.upstream
        .get(
            &env.upstream_ctx,
            "/headers",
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

    let res = raw_request(
        env.proxy.port(),
        "GET",
        "/headers",
        &[
            ("Authorization", "api"),
            ("Proxy-Authorization", "proxy"),
            ("Connection", "X-Local"),
            ("X-Local", "local"),
        ],
        None,
    )
    .await;
    assert_eq!(res.status, 200);
    let headers: BTreeMap<String, String> = serde_json::from_str(&res.body).unwrap();
    assert_eq!(
        headers.get("authorization").map(String::as_str),
        Some("api")
    );
    assert!(!headers.contains_key("proxy-authorization"));
    assert!(!headers.contains_key("x-local"));
    env.dispose().await;
}

#[tokio::test]
async fn proxy_28_forwards_ws_credentials_default_isolated_and_mapped() {
    let env = TestEnv::new().await;
    let received: Arc<Mutex<BTreeMap<String, String>>> = Arc::new(Mutex::new(BTreeMap::new()));
    let received_cb = Arc::clone(&received);
    env.upstream
        .ws(
            &env.upstream_ctx,
            "/echo",
            Some(Arc::new(move |req, accept| {
                let received = Arc::clone(&received_cb);
                Box::pin(async move {
                    let map: BTreeMap<String, String> = req
                        .headers()
                        .iter()
                        .map(|(k, v)| (k.to_owned(), v.to_owned()))
                        .collect();
                    *received.lock().unwrap() = map;
                    let ws = accept().await?;
                    ws.send_text("ready");
                    Ok(None)
                })
            })),
            RouteOptions::new(),
        )
        .unwrap();

    let cases: Vec<(ProxyConfig, Option<&str>, Option<&str>)> = vec![
        (
            ProxyConfig::new(format!("{}/", env.upstream.public_url())),
            Some("site"),
            Some("site=1"),
        ),
        (
            ProxyConfig::new(format!("{}/", env.upstream.public_url())).with_isolate_origin(true),
            Some("site"),
            None,
        ),
        (
            ProxyConfig::new(format!("{}/", env.upstream.public_url()))
                .with_request_header("authorization", "x-auth")
                .with_request_header("cookie", "x-cookie"),
            Some("api"),
            Some("api=1"),
        ),
    ];

    for (cfg, expected_auth, expected_cookie) in cases {
        received.lock().unwrap().clear();
        let scoped_ctx = Context::new();
        let scoped_srv = Server::start(&scoped_ctx, ServerConfig::new(0))
            .await
            .unwrap();
        let scoped_http = Http::register(&scoped_ctx, HttpConfig::default()).unwrap();
        let _h = register(&scoped_ctx, cfg).unwrap();

        let ws_url = format!("{}/echo", scoped_srv.public_url().replacen("http", "ws", 1));
        let ws = scoped_http
            .ws(
                &ws_url,
                Some(HttpConfig {
                    headers: HeaderPatch::new()
                        .set("authorization", "site")
                        .set("cookie", "site=1")
                        .set("proxy-authorization", "proxy")
                        .set("x-auth", "api")
                        .set("x-cookie", "api=1"),
                    ..HttpConfig::default()
                }),
            )
            .unwrap();
        let _ = ws.recv().await;
        ws.close(1000, "");

        let got = received.lock().unwrap().clone();
        assert_eq!(got.get("authorization").map(String::as_str), expected_auth);
        assert_eq!(got.get("cookie").map(String::as_str), expected_cookie);
        assert!(!got.contains_key("proxy-authorization"));

        scoped_ctx.fiber().dispose().await.unwrap();
    }

    env.dispose().await;
}

#[tokio::test]
async fn proxy_29_passes_upstream_redirects_through_get_and_post() {
    let env = TestEnv::new().await;
    env.upstream
        .get(
            &env.upstream_ctx,
            "/old",
            Arc::new(|_, _, _| {
                Box::pin(async {
                    Ok(Some(
                        HttpResponseData::empty(302)
                            .with_status_text("Found")
                            .with_header("location", "/new"),
                    ))
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();
    env.upstream
        .post(
            &env.upstream_ctx,
            "/old",
            Arc::new(|_, _, _| {
                Box::pin(async {
                    Ok(Some(
                        HttpResponseData::empty(307)
                            .with_status_text("Temporary Redirect")
                            .with_header("location", "/new"),
                    ))
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let mut get_cfg = RequestConfig::new();
    get_cfg.redirect = RedirectMode::Manual;
    let r_get = env
        .client
        .request(&format!("{}/old", env.proxy.public_url()), get_cfg)
        .await
        .unwrap();
    assert_eq!(r_get.status, 302);
    assert_eq!(r_get.headers.get("location"), Some("/new"));
    assert_eq!(r_get.text().await.unwrap(), "");

    let mut post_cfg = RequestConfig::new();
    post_cfg.method = Some("POST".to_owned());
    post_cfg.body = RequestBody::text("payload");
    post_cfg.redirect = RedirectMode::Manual;
    let r_post = env
        .client
        .request(&format!("{}/old", env.proxy.public_url()), post_cfg)
        .await
        .unwrap();
    assert_eq!(r_post.status, 307);
    assert_eq!(r_post.headers.get("location"), Some("/new"));
    assert_eq!(r_post.text().await.unwrap(), "");

    env.dispose().await;
}

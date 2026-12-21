use super::harness::*;

#[test]
fn proxy_13_target_validation_accepts_and_rejects() {
    for target in [
        "",
        "http:",
        "HTTPS:",
        "https://example.com/",
        "https://example.com/api/v1/",
    ] {
        assert!(ProxyConfig::new(target).validate().is_ok());
    }
    for target in [
        "https://example.com",
        "https://example.com/api/v1",
        "https://example.com/?key=value",
        "https://example.com/#fragment",
        "https:///",
        "file:",
        "file:///",
    ] {
        assert!(ProxyConfig::new(target).validate().is_err());
    }
}

#[tokio::test]
async fn proxy_14_forwards_to_url_followed_by_path() {
    let env = TestEnv::new().await;
    env.upstream
        .get(
            &env.upstream_ctx,
            "{/*path}",
            Arc::new(|req, _, _| {
                Box::pin(async move { Ok(Some(HttpResponseData::text(200, req.url()))) })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let (scoped_ctx, scoped_srv, scoped_http, _h) =
        setup_scoped_proxy(format!("{}/api/v1/", env.upstream.public_url()), |c| c).await;

    let r1 = scoped_http
        .request(
            &format!("{}/users?key=value", scoped_srv.public_url()),
            RequestConfig::new(),
        )
        .await
        .unwrap();
    assert_eq!(r1.status, 200);
    assert_eq!(r1.text().await.unwrap(), "/api/v1/users?key=value");

    let r2 = scoped_http
        .request(
            &format!("{}/v10/secret", scoped_srv.public_url()),
            RequestConfig::new(),
        )
        .await
        .unwrap();
    assert_eq!(r2.status, 200);
    assert_eq!(r2.text().await.unwrap(), "/api/v1/v10/secret");

    scoped_ctx.fiber().dispose().await.unwrap();
    env.dispose().await;
}

#[tokio::test]
async fn proxy_15_forwards_encoded_separator_staying_under_url() {
    let env = TestEnv::new().await;
    env.upstream
        .get(
            &env.upstream_ctx,
            "{/*path}",
            Arc::new(|req, _, _| {
                Box::pin(async move { Ok(Some(HttpResponseData::text(200, req.path()))) })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let (scoped_ctx, scoped_srv, scoped_http, _h) =
        setup_scoped_proxy(format!("{}/api/v1/", env.upstream.public_url()), |c| c).await;

    let res = scoped_http
        .request(
            &format!("{}/group%2Fproject/..%2Fother", scoped_srv.public_url()),
            RequestConfig::new(),
        )
        .await
        .unwrap();
    assert_eq!(res.status, 200);
    assert_eq!(
        res.text().await.unwrap(),
        "/api/v1/group%2Fproject/..%2Fother"
    );

    scoped_ctx.fiber().dispose().await.unwrap();
    env.dispose().await;
}

#[tokio::test]
async fn proxy_16_forwards_to_url_with_encoded_separator() {
    let env = TestEnv::new().await;
    env.upstream
        .get(
            &env.upstream_ctx,
            "{/*path}",
            Arc::new(|req, _, _| {
                Box::pin(async move { Ok(Some(HttpResponseData::text(200, req.path()))) })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let (scoped_ctx, scoped_srv, scoped_http, _h) = setup_scoped_proxy(
        format!("{}/group%2Fproject/", env.upstream.public_url()),
        |c| c,
    )
    .await;

    let res = scoped_http
        .request(
            &format!("{}/items", scoped_srv.public_url()),
            RequestConfig::new(),
        )
        .await
        .unwrap();
    assert_eq!(res.status, 200);
    assert_eq!(res.text().await.unwrap(), "/group%2Fproject/items");

    scoped_ctx.fiber().dispose().await.unwrap();
    env.dispose().await;
}

#[tokio::test]
async fn proxy_17_rejects_encoded_separator_escaping_url_with_encoded_separator() {
    let env = TestEnv::new().await;
    let reached = Arc::new(AtomicBool::new(false));
    let reached_cb = Arc::clone(&reached);
    env.upstream
        .get(
            &env.upstream_ctx,
            "{/*path}",
            Arc::new(move |req, _, _| {
                let reached = Arc::clone(&reached_cb);
                Box::pin(async move {
                    reached.store(true, Ordering::SeqCst);
                    Ok(Some(HttpResponseData::text(200, req.path())))
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let (scoped_ctx, scoped_srv, scoped_http, _h) = setup_scoped_proxy(
        format!("{}/group%2Fproject/", env.upstream.public_url()),
        |c| c,
    )
    .await;

    let res = scoped_http
        .request(
            &format!("{}/..%2Fother", scoped_srv.public_url()),
            RequestConfig::new(),
        )
        .await
        .unwrap();
    assert_eq!(res.status, 400);
    assert!(!reached.load(Ordering::SeqCst));

    scoped_ctx.fiber().dispose().await.unwrap();
    env.dispose().await;
}

#[tokio::test]
async fn proxy_18_forwards_path_under_route_prefix() {
    let env = TestEnv::new().await;
    env.upstream
        .get(
            &env.upstream_ctx,
            "{/*path}",
            Arc::new(|req, _, _| {
                Box::pin(async move { Ok(Some(HttpResponseData::text(200, req.url()))) })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let scoped_ctx = Context::new();
    let scoped_srv = Server::start(&scoped_ctx, ServerConfig::new(0))
        .await
        .unwrap();
    let scoped_http = Http::register(&scoped_ctx, HttpConfig::default()).unwrap();
    let mounted = scoped_ctx.intercept::<Server>(ServerIntercept::with_path("/proxy"));
    let _h = register(
        &mounted,
        ProxyConfig::new(format!("{}/api/", env.upstream.public_url())),
    )
    .unwrap();

    let mounted_url = scoped_srv.public_url_for(&mounted);
    let r1 = scoped_http
        .request(
            &format!("{mounted_url}/users?key=value"),
            RequestConfig::new(),
        )
        .await
        .unwrap();
    assert_eq!(r1.text().await.unwrap(), "/api/users?key=value");

    let r2 = scoped_http
        .request(&mounted_url, RequestConfig::new())
        .await
        .unwrap();
    assert_eq!(r2.text().await.unwrap(), "/api/");

    scoped_ctx.fiber().dispose().await.unwrap();
    env.dispose().await;
}

#[tokio::test]
async fn proxy_19_forwards_path_without_decoding() {
    let env = TestEnv::new().await;
    env.upstream
        .get(
            &env.upstream_ctx,
            "{/*path}",
            Arc::new(|req, _, _| {
                Box::pin(async move { Ok(Some(HttpResponseData::text(200, req.path()))) })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let res = env
        .client
        .request(
            &format!("{}/a%3Fb%23c+d", env.proxy.public_url()),
            RequestConfig::new(),
        )
        .await
        .unwrap();
    assert_eq!(res.status, 200);
    assert_eq!(res.text().await.unwrap(), "/a%3Fb%23c+d");
    env.dispose().await;
}

#[tokio::test]
async fn proxy_20_rejects_traversal_and_encoded_separators_out_of_url() {
    let env = TestEnv::new().await;
    let reached = Arc::new(AtomicBool::new(false));
    let reached_cb = Arc::clone(&reached);
    env.upstream
        .get(
            &env.upstream_ctx,
            "{/*path}",
            Arc::new(move |req, _, _| {
                let reached = Arc::clone(&reached_cb);
                Box::pin(async move {
                    reached.store(true, Ordering::SeqCst);
                    Ok(Some(HttpResponseData::text(200, req.path())))
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let (scoped_ctx, scoped_srv, _http, _h) =
        setup_scoped_proxy(format!("{}/api/v1/", env.upstream.public_url()), |c| c).await;

    for bad_path in [
        "/%2E%2e/secret",
        "/..%2Fsecret",
        "/..%5csecret",
        "/a%2Fb%2Fc/../..%2F..%2Fsecret",
    ] {
        let res = raw_request(scoped_srv.port(), "GET", bad_path, &[], None).await;
        assert_eq!(res.status, 400, "path {bad_path} should be 400");
        assert!(!reached.load(Ordering::SeqCst));
    }

    scoped_ctx.fiber().dispose().await.unwrap();
    env.dispose().await;
}

#[tokio::test]
async fn proxy_21_forwards_to_scheme_followed_by_path() {
    let env = TestEnv::new().await;
    env.upstream
        .get(
            &env.upstream_ctx,
            "/hello",
            Arc::new(|req, _, _| {
                Box::pin(async move {
                    let v = req.query_get("key").unwrap_or("").to_owned();
                    Ok(Some(HttpResponseData::text(200, v)))
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let (scoped_ctx, scoped_srv, scoped_http, _h) =
        setup_scoped_proxy("http:", |c| c.with_allow_private_targets(true)).await;
    let authority = env.upstream.public_url();
    let authority_without_scheme = authority.strip_prefix("http://").unwrap();
    let res = scoped_http
        .request(
            &format!(
                "{}/{authority_without_scheme}/hello?key=value",
                scoped_srv.public_url()
            ),
            RequestConfig::new(),
        )
        .await
        .unwrap();
    assert_eq!(res.status, 200);
    assert_eq!(res.text().await.unwrap(), "value");

    scoped_ctx.fiber().dispose().await.unwrap();
    env.dispose().await;
}

#[tokio::test]
async fn proxy_22_forwards_to_url_in_path_for_empty_target() {
    let env = TestEnv::new().await;
    env.upstream
        .get(
            &env.upstream_ctx,
            "/hello",
            Arc::new(|req, _, _| {
                Box::pin(async move {
                    let v = req.query_get("key").unwrap_or("").to_owned();
                    Ok(Some(HttpResponseData::text(200, v)))
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let (scoped_ctx, scoped_srv, scoped_http, _h) =
        setup_scoped_proxy("", |c| c.with_allow_private_targets(true)).await;
    let res = scoped_http
        .request(
            &format!(
                "{}/{}/hello?key=value",
                scoped_srv.public_url(),
                env.upstream.public_url()
            ),
            RequestConfig::new(),
        )
        .await
        .unwrap();
    assert_eq!(res.status, 200);
    assert_eq!(res.text().await.unwrap(), "value");

    scoped_ctx.fiber().dispose().await.unwrap();
    env.dispose().await;
}

#[tokio::test]
async fn proxy_23_rejects_non_http_urls_for_empty_target() {
    let (scoped_ctx, scoped_srv, scoped_http, _h) = setup_scoped_proxy("", |c| c).await;
    for bad in ["file:///etc/hosts", "data:,secret", "not-a-url"] {
        let res = scoped_http
            .request(
                &format!("{}/{bad}", scoped_srv.public_url()),
                RequestConfig::new(),
            )
            .await
            .unwrap();
        assert_eq!(res.status, 400, "expected 400 for {bad}");
    }
    scoped_ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn proxy_24_forwards_ws_to_http_and_ws_url_for_empty_target() {
    let env = TestEnv::new().await;
    env.upstream
        .ws(
            &env.upstream_ctx,
            "/echo",
            Some(Arc::new(|_req, accept| {
                Box::pin(async move {
                    let ws = accept().await?;
                    let ws_send = ws.clone();
                    ws.on_message(move |msg| ws_send.send(msg));
                    Ok(None)
                })
            })),
            RouteOptions::new(),
        )
        .unwrap();

    let (scoped_ctx, scoped_srv, scoped_http, _h) =
        setup_scoped_proxy("", |c| c.with_allow_private_targets(true)).await;
    let base = scoped_srv.public_url().replacen("http", "ws", 1);

    for target_url in [
        env.upstream.public_url(),
        env.upstream.public_url().replacen("http", "ws", 1),
    ] {
        let ws = scoped_http
            .ws(&format!("{base}/{target_url}/echo"), None)
            .unwrap();
        ws.send(WsMessage::Text("hello".to_owned())).unwrap();
        assert_eq!(
            ws.recv().await.unwrap().unwrap(),
            WsMessage::Text("hello".to_owned())
        );
        ws.close(1000, "");
    }

    scoped_ctx.fiber().dispose().await.unwrap();
    env.dispose().await;
}

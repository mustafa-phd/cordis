use super::harness::*;

#[tokio::test]
async fn proxy_ssrf_and_encoded_dot_traversal_guards() {
    let env = TestEnv::new().await;
    env.upstream
        .get(
            &env.upstream_ctx,
            "/secret",
            Arc::new(|_, _, _| {
                Box::pin(async move { Ok(Some(HttpResponseData::text(200, "top-secret"))) })
            }),
            RouteOptions::new(),
        )
        .unwrap();
    env.upstream
        .get(
            &env.upstream_ctx,
            "/api/v1/ok",
            Arc::new(|_, _, _| {
                Box::pin(async move { Ok(Some(HttpResponseData::text(200, "prefix-ok"))) })
            }),
            RouteOptions::new(),
        )
        .unwrap();
    env.upstream
        .ws(
            &env.upstream_ctx,
            "/ws",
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

    // 1. Prefix proxy blocks encoded and double-encoded dot traversal with 400 Bad Request.
    {
        let (ctx, srv, _http, _h) =
            setup_scoped_proxy(format!("{}/api/v1/", env.upstream.public_url()), |c| c).await;
        for payload in [
            "/%2e%2e/%2e%2e/secret",
            "/%2E%2e/%2e%2E/secret",
            "/%2e%2e%2f%2e%2e%2fsecret",
            "/%252e%252e/%252e%252e/secret",
        ] {
            let res = raw_request(srv.port(), "GET", payload, &[], None).await;
            assert_eq!(res.status, 400, "expected 400 for traversal {payload}");
            assert!(
                res.body.is_empty(),
                "error response must not leak details: {:?}",
                res.body
            );
        }
        let ok_res = raw_request(srv.port(), "GET", "/ok", &[], None).await;
        assert_eq!(ok_res.status, 200);
        assert_eq!(ok_res.body, "prefix-ok");
        ctx.fiber().dispose().await.unwrap();
    }

    // 2. Open (`""`) and scheme (`"http:"`) modes block 127.0.0.1 and localhost by default
    //    for both HTTP and WebSocket, and allow them when `allow_private_targets: true`.
    let up_port = env.upstream.port();
    for target in ["", "http:"] {
        let http_127 = if target.is_empty() {
            format!("/http://127.0.0.1:{up_port}/secret")
        } else {
            format!("///127.0.0.1:{up_port}/secret")
        };
        let http_localhost = if target.is_empty() {
            format!("/http://localhost:{up_port}/secret")
        } else {
            format!("///localhost:{up_port}/secret")
        };
        let ws_127 = if target.is_empty() {
            format!("/http://127.0.0.1:{up_port}/ws")
        } else {
            format!("///127.0.0.1:{up_port}/ws")
        };
        let ws_localhost = if target.is_empty() {
            format!("/http://localhost:{up_port}/ws")
        } else {
            format!("///localhost:{up_port}/ws")
        };

        // Default (`allow_private_targets = false`) blocks HTTP and WS without leaking IP/URL.
        let (ctx, srv, _http, handle) = setup_scoped_proxy(target, |c| c).await;
        for path in [&http_127, &http_localhost] {
            let res = raw_request(srv.port(), "GET", path, &[], None).await;
            assert_eq!(
                res.status, 400,
                "expected 400 for blocked HTTP target {target:?} -> {path}"
            );
            assert!(res.body.is_empty());
            assert!(!res.body.contains("127.0.0.1"));
        }
        for path in [&ws_127, &ws_localhost] {
            let (status, body) = raw_upgrade(srv.port(), path).await;
            assert_eq!(
                status, 400,
                "expected 400 for blocked WS target {target:?} -> {path}"
            );
            assert!(body.is_empty());
            assert!(!body.contains("127.0.0.1"));
        }

        // Enabling `allow_private_targets = true` permits HTTP and WS forwarding.
        handle
            .update(ProxyConfig::new(target).with_allow_private_targets(true))
            .unwrap();
        for path in [&http_127, &http_localhost] {
            let res = raw_request(srv.port(), "GET", path, &[], None).await;
            assert_eq!(
                res.status, 200,
                "expected 200 when allow_private_targets=true for {target:?} -> {path}"
            );
            assert_eq!(res.body, "top-secret");
        }
        let ws_base = srv.public_url().replacen("http", "ws", 1);
        let ws = _http.ws(&format!("{ws_base}{ws_127}"), None).unwrap();
        ws.send(WsMessage::Text("ssrf-opt-in".to_owned())).unwrap();
        assert_eq!(
            ws.recv().await.unwrap().unwrap(),
            WsMessage::Text("ssrf-opt-in".to_owned())
        );
        ws.close(1000, "");

        ctx.fiber().dispose().await.unwrap();
    }

    env.dispose().await;
}

#[tokio::test]
async fn proxy_ssrf_fail_closed_reserved_ipv6_and_unresolvable_dns() {
    let blocked_targets = [
        "192.0.0.1:80",
        "198.18.0.1:80",
        "240.0.0.1:80",
        "[64:ff9b::127.0.0.1]:80",
        "[64:ff9b:1::1]:80",
        "[2002:7f00:1::1]:80",
        "[2001::1]:80",
        "[::ffff:0:127.0.0.1]:80",
        "[100::1]:80",
        "nonexistent.cordis.invalid:80",
    ];

    for target in ["", "http:"] {
        let (ctx, srv, _http, _handle) = setup_scoped_proxy(target, |c| c).await;
        for host in blocked_targets {
            let path = if target.is_empty() {
                format!("/http://{host}/probe")
            } else {
                format!("///{host}/probe")
            };

            let res = raw_request(srv.port(), "GET", &path, &[], None).await;
            assert_eq!(
                res.status, 400,
                "expected 400 Bad Request for blocked HTTP target {target:?} -> {path}"
            );
            assert!(res.body.is_empty());

            let (ws_status, ws_body) = raw_upgrade(srv.port(), &path).await;
            assert_eq!(
                ws_status, 400,
                "expected 400 Bad Request for blocked WS target {target:?} -> {path}"
            );
            assert!(ws_body.is_empty());
        }
        ctx.fiber().dispose().await.unwrap();
    }
}

#[tokio::test]
async fn pinned_https_dialing_preserves_tls_sni_and_certificate_verification() {
    use cordis_http::HttpTlsConfig;
    use cordis_server::ServerTlsConfig;

    let cert = rcgen::generate_simple_self_signed(vec!["pinned-tls.cordis.invalid".to_owned()])
        .expect("generate self-signed cert");
    let cert_pem = cert.cert.pem();
    let key_pem = cert.signing_key.serialize_pem();

    let upstream_ctx = Context::new();
    let upstream_cfg =
        ServerConfig::new(0).with_tls(ServerTlsConfig::from_pem(cert_pem.clone(), key_pem));
    let upstream = Server::start(&upstream_ctx, upstream_cfg).await.unwrap();
    upstream
        .get(
            &upstream_ctx,
            "/sni-check",
            Arc::new(|_req, _, _| {
                Box::pin(async move { Ok(Some(HttpResponseData::text(200, "tls-ok"))) })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let client_ctx = Context::new();
    let tls_cfg = HttpTlsConfig::new().with_custom_ca_pem(cert_pem);
    let http = Http::register(
        &client_ctx,
        HttpConfig {
            tls: Some(tls_cfg),
            ..HttpConfig::default()
        },
    )
    .unwrap();

    let up_addr: std::net::SocketAddr = format!("127.0.0.1:{}", upstream.port()).parse().unwrap();
    let url = format!(
        "https://pinned-tls.cordis.invalid:{}/sni-check",
        upstream.port()
    );
    let resp = http
        .request(&url, RequestConfig::new().pinned_addrs(vec![up_addr]))
        .await
        .expect("pinned HTTPS request with matching SNI cert must succeed without DNS");
    assert_eq!(resp.status, 200);
    assert_eq!(resp.text().await.unwrap(), "tls-ok");

    // Mismatched hostname against the same pinned TLS server must fail certificate verification.
    let bad_url = format!(
        "https://wrong-host.cordis.invalid:{}/sni-check",
        upstream.port()
    );
    let bad_res = http
        .request(&bad_url, RequestConfig::new().pinned_addrs(vec![up_addr]))
        .await;
    assert!(
        bad_res.is_err(),
        "pinned HTTPS request with mismatched SNI hostname must fail TLS verification"
    );

    client_ctx.fiber().dispose().await.unwrap();
    upstream_ctx.fiber().dispose().await.unwrap();
}

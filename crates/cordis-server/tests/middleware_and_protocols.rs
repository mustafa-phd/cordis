#![forbid(unsafe_code)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use cordis_core::Context;
use cordis_server::tls::build_ntex_tls_server_config;
use cordis_server::{
    HttpResponseData, InjectRequest, RouteOptions, Server, ServerConfig, ServerTlsConfig,
    WsAcceptOptions, WsMessage,
};

#[cfg(feature = "cors")]
#[tokio::test]
async fn cors_preflight_and_origin_policies() {
    use cordis_server::cors::{self, CorsConfig, OriginPolicy};

    let ctx = Context::new();
    // Wildcard + credentials must be rejected
    assert!(
        cors::register(
            &ctx,
            CorsConfig {
                origin: OriginPolicy::Any,
                credentials: true,
                ..CorsConfig::default()
            }
        )
        .is_err()
    );

    let server = Server::new_in_memory(&ctx, ServerConfig::default()).unwrap();
    cors::register(
        &ctx,
        CorsConfig {
            origin: OriginPolicy::Exact("https://app.example".into()),
            credentials: true,
            exposed_headers: vec!["x-custom".into()],
            max_age: Some(600),
            ..CorsConfig::default()
        },
    )
    .unwrap();
    server
        .get(
            &ctx,
            "/api",
            Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "ok"))) })),
            RouteOptions::new(),
        )
        .unwrap();

    // Preflight OPTIONS
    let pre = server
        .inject(
            InjectRequest::new("OPTIONS", "/api")
                .header("origin", "https://app.example")
                .header("access-control-request-method", "POST")
                .header("access-control-request-headers", "authorization"),
        )
        .await;
    assert_eq!(pre.status, 204);
    assert_eq!(
        pre.headers().get("access-control-allow-origin").as_deref(),
        Some("https://app.example")
    );
    assert_eq!(
        pre.headers()
            .get("access-control-allow-credentials")
            .as_deref(),
        Some("true")
    );
    assert_eq!(
        pre.headers().get("access-control-allow-headers").as_deref(),
        Some("authorization")
    );
    assert_eq!(
        pre.headers().get("access-control-max-age").as_deref(),
        Some("600")
    );

    // Disallowed origin gets no ACAO header
    let other = server
        .inject(InjectRequest::new("GET", "/api").header("origin", "https://evil.example"))
        .await;
    assert_eq!(other.status, 200);
    assert!(other.headers().get("access-control-allow-origin").is_none());

    ctx.fiber().dispose().await.unwrap();
}

#[cfg(feature = "acl")]
#[tokio::test]
async fn acl_host_allow_and_deny() {
    use cordis_server::acl::{self, AclConfig, AllowedHosts};

    let ctx = Context::new();
    let server = Server::new_in_memory(&ctx, ServerConfig::default()).unwrap();
    acl::register(
        &ctx,
        AclConfig {
            allowed_hosts: Some(AllowedHosts::List(vec!["*.example.com".into()])),
            deny_hosts: vec!["blocked.example.com".into()],
        },
    )
    .unwrap();
    server
        .get(
            &ctx,
            "/secret",
            Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "ok"))) })),
            RouteOptions::new(),
        )
        .unwrap();

    let ok = server
        .inject(InjectRequest::new("GET", "/secret").header("host", "api.example.com:8080"))
        .await;
    assert_eq!(ok.status, 200);

    let denied = server
        .inject(InjectRequest::new("GET", "/secret").header("host", "blocked.example.com"))
        .await;
    assert_eq!(denied.status, 404);

    let unlisted = server
        .inject(InjectRequest::new("GET", "/secret").header("host", "other.org"))
        .await;
    assert_eq!(unlisted.status, 404);

    ctx.fiber().dispose().await.unwrap();
}

#[cfg(feature = "forwarded")]
#[test]
fn forwarded_ip_range_and_trust_proxy() {
    use cordis_server::forwarded::{IpRange, TrustProxyConfig};
    use std::net::IpAddr;

    let r = IpRange::parse("10.0.0.0/8").unwrap();
    assert!(r.contains("10.1.2.3".parse::<IpAddr>().unwrap()));
    assert!(!r.contains("192.168.1.1".parse::<IpAddr>().unwrap()));
    assert!(r.contains("::ffff:10.0.0.5".parse::<IpAddr>().unwrap()));

    let cfg = TrustProxyConfig::Ranges(vec!["loopback".into(), "10.0.0.0/8".into()]);
    let resolved =
        cfg.resolve_client_ip("127.0.0.1".parse().unwrap(), Some("203.0.113.9, 10.0.0.2"));
    assert_eq!(resolved, "203.0.113.9".parse::<IpAddr>().unwrap());

    let untrusted =
        TrustProxyConfig::None.resolve_client_ip("127.0.0.1".parse().unwrap(), Some("203.0.113.9"));
    assert_eq!(untrusted, "127.0.0.1".parse::<IpAddr>().unwrap());
}

#[cfg(feature = "rate-limit")]
#[tokio::test]
async fn rate_limit_enforces_quota_and_headers() {
    use cordis_server::rate_limit::{self, RateLimitConfig};

    let ctx = Context::new();
    let server = Server::new_in_memory(&ctx, ServerConfig::default()).unwrap();
    rate_limit::register(
        &ctx,
        RateLimitConfig {
            max: 2,
            window_ms: 60_000,
            ..RateLimitConfig::default()
        },
    )
    .unwrap();
    server
        .get(
            &ctx,
            "/rl",
            Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "ok"))) })),
            RouteOptions::new(),
        )
        .unwrap();

    let r1 = server.inject(InjectRequest::new("GET", "/rl")).await;
    assert_eq!(r1.status, 200);
    assert_eq!(
        r1.headers().get("x-ratelimit-remaining").as_deref(),
        Some("1")
    );

    let r2 = server.inject(InjectRequest::new("GET", "/rl")).await;
    assert_eq!(r2.status, 200);
    assert_eq!(
        r2.headers().get("x-ratelimit-remaining").as_deref(),
        Some("0")
    );

    let r3 = server.inject(InjectRequest::new("GET", "/rl")).await;
    assert_eq!(r3.status, 429);
    assert!(r3.headers().has("retry-after"));

    ctx.fiber().dispose().await.unwrap();
}

#[cfg(feature = "static-files")]
#[tokio::test]
async fn static_files_etag_range_precompressed_spa_and_security() {
    use cordis_server::static_files::{self, DotfilesPolicy, StaticConfig};

    let dir = std::env::temp_dir().join(format!(
        "cordis-static-test-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("index.html"), b"<h1>home</h1>").unwrap();
    std::fs::write(dir.join("hello.txt"), b"0123456789").unwrap();
    std::fs::write(dir.join("hello.txt.gz"), b"fake-gz").unwrap();
    std::fs::write(dir.join(".env"), b"SECRET=1").unwrap();

    let ctx = Context::new();
    let fs = cordis_fs::Fs::new();
    let _mount = fs
        .mount("file:///", Arc::new(cordis_fs::LocalFs::new()))
        .unwrap();
    ctx.provide(Arc::new(fs)).unwrap();
    let server = Server::new_in_memory(&ctx, ServerConfig::default()).unwrap();
    static_files::register(
        &ctx,
        StaticConfig {
            root: dir.to_string_lossy().into_owned(),
            dotfiles: DotfilesPolicy::Deny,
            precompressed: true,
            spa_fallback: Some("index.html".into()),
            fallthrough: false,
            ..StaticConfig::default()
        },
    )
    .unwrap();

    // Basic serve + ETag -> 304
    let r = server.inject(InjectRequest::new("GET", "/hello.txt")).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.body, b"0123456789");
    let etag = r.headers().get("etag").unwrap();
    let r304 = server
        .inject(InjectRequest::new("GET", "/hello.txt").header("if-none-match", etag))
        .await;
    assert_eq!(r304.status, 304);

    // Byte range 206 & invalid range 416
    let r206 = server
        .inject(InjectRequest::new("GET", "/hello.txt").header("range", "bytes=2-5"))
        .await;
    assert_eq!(r206.status, 206);
    assert_eq!(r206.body, b"2345");
    let r416 = server
        .inject(InjectRequest::new("GET", "/hello.txt").header("range", "bytes=99-100"))
        .await;
    assert_eq!(r416.status, 416);

    // Precompressed .gz
    let rgz = server
        .inject(InjectRequest::new("GET", "/hello.txt").header("accept-encoding", "gzip"))
        .await;
    assert_eq!(rgz.status, 200);
    assert_eq!(
        rgz.headers().get("content-encoding").as_deref(),
        Some("gzip")
    );
    assert_eq!(rgz.body, b"fake-gz");

    // SPA fallback
    let spa = server.inject(InjectRequest::new("GET", "/app/route")).await;
    assert_eq!(spa.status, 200);
    assert_eq!(spa.body, b"<h1>home</h1>");

    // Dotfiles denied & path traversal blocked
    let dot = server.inject(InjectRequest::new("GET", "/.env")).await;
    assert_eq!(dot.status, 403);
    let trav = server
        .inject(InjectRequest::new("GET", "/../etc/passwd"))
        .await;
    assert_eq!(trav.status, 400);

    ctx.fiber().dispose().await.unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(feature = "proxy")]
#[tokio::test]
async fn proxy_ssrf_http_forwarding_and_websocket() {
    use cordis_server::proxy::{self, ProxyConfig, validate_target_url};
    use std::collections::BTreeMap;

    // SSRF protection blocks private/loopback targets by default
    assert!(validate_target_url("http://127.0.0.1:8080", false).is_none());
    assert!(validate_target_url("http://169.254.169.254/latest", false).is_none());
    assert!(validate_target_url("http://localhost:3000", false).is_none());
    assert!(validate_target_url("http://127.0.0.1:8080", true).is_some());

    // Upstream server
    let up_ctx = Context::new();
    let upstream = Server::start(&up_ctx, ServerConfig::new(0)).await.unwrap();
    upstream
        .get(
            &up_ctx,
            "/backend/hello",
            Arc::new(|req, _, _| {
                Box::pin(async move {
                    let xfh = req.header("x-forwarded-host").unwrap_or_default();
                    Ok(Some(
                        HttpResponseData::text(200, format!("upstream:{xfh}"))
                            .with_header("set-cookie", "secret=1"),
                    ))
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();
    upstream
        .ws_with_options(
            &up_ctx,
            "/backend/ws",
            Some(Arc::new(|_, accept| {
                Box::pin(async move {
                    let ws = accept(WsAcceptOptions::default()).await?;
                    tokio::spawn(async move {
                        while let Some(m) = ws.recv().await {
                            let _ = ws.send(m);
                        }
                    });
                    Ok(None)
                })
            })),
            RouteOptions::new(),
        )
        .unwrap();

    // Proxy server
    let px_ctx = Context::new();
    let http = cordis_http::Http::register(&px_ctx, Default::default()).unwrap();
    let proxy_srv = Server::start(&px_ctx, ServerConfig::new(0)).await.unwrap();
    let mut rewrite = BTreeMap::new();
    rewrite.insert("/api".into(), "/backend".into());
    proxy::register(
        &px_ctx,
        ProxyConfig {
            target: upstream.public_url(),
            path_rewrite: Some(rewrite),
            ws: true,
            xfwd: true,
            isolate_origin: true,
            allow_private_targets: true,
            ..ProxyConfig::default()
        },
    )
    .unwrap();

    // HTTP proxy + path rewrite + isolate_origin strips Set-Cookie
    let r = http
        .get(format!("{}/api/hello", proxy_srv.public_url()))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status, 200);
    assert!(r.headers.get("set-cookie").is_none());
    assert!(r.text().await.unwrap().starts_with("upstream:"));

    // WebSocket proxy roundtrip
    let ws_url = format!(
        "{}/api/ws",
        proxy_srv.public_url().replace("http://", "ws://")
    );
    let ws = http.ws(&ws_url, None).unwrap();
    ws.ready().await.unwrap();
    ws.send(cordis_http::WsMessage::Text("proxied".into()))
        .unwrap();
    assert_eq!(
        ws.recv().await.unwrap().unwrap(),
        cordis_http::WsMessage::Text("proxied".into())
    );
    ws.close(1000, "done");

    px_ctx.fiber().dispose().await.unwrap();
    up_ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn websocket_subprotocol_and_close_callback() {
    let ctx = Context::new();
    let server = Server::start(&ctx, ServerConfig::new(0)).await.unwrap();
    let closed = Arc::new(AtomicBool::new(false));
    let closed_c = Arc::clone(&closed);

    server
        .ws_with_options(
            &ctx,
            "/ws",
            Some(Arc::new(move |_, accept| {
                let closed_c = Arc::clone(&closed_c);
                Box::pin(async move {
                    let ws = accept(WsAcceptOptions {
                        protocol: Some("chat.v1".into()),
                        headers: vec![("x-ws-ok".into(), "1".into())],
                    })
                    .await?;
                    ws.on_close(move |_, _| {
                        closed_c.store(true, Ordering::SeqCst);
                    });
                    tokio::spawn(async move {
                        while let Some(msg) = ws.recv().await {
                            let _ = ws.send_async(msg).await;
                        }
                    });
                    Ok(None)
                })
            })),
            RouteOptions::new(),
        )
        .unwrap();

    let http = cordis_http::Http::register(&ctx, Default::default()).unwrap();
    let ws_url = format!("{}/ws", server.public_url().replace("http://", "ws://"));
    let init = cordis_http::WebSocketInit {
        protocols: vec!["chat.v1".into()],
        ..cordis_http::WebSocketInit::default()
    };
    let ws = http.ws_with_init(&ws_url, init, None).unwrap();
    let info = ws.ready().await.unwrap();
    assert_eq!(info.protocol.as_deref(), Some("chat.v1"));
    ws.send(cordis_http::WsMessage::Binary(vec![1, 2, 3]))
        .unwrap();
    assert_eq!(
        ws.recv().await.unwrap().unwrap(),
        cordis_http::WsMessage::Binary(vec![1, 2, 3])
    );
    ws.close(1000, "bye");

    // Wait briefly via yield loop for close callback
    for _ in 0..50 {
        if closed.load(Ordering::SeqCst) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(closed.load(Ordering::SeqCst));

    ctx.fiber().dispose().await.unwrap();
}

#[test]
fn tls_config_validation() {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cfg = ServerTlsConfig::from_pem(
        cert.cert.pem().into_bytes(),
        cert.signing_key.serialize_pem().into_bytes(),
    );
    assert!(build_ntex_tls_server_config(&cfg).is_ok());

    // require_client_cert without CA fails
    let mut bad_mtls = cfg.clone();
    bad_mtls.require_client_cert = true;
    assert!(build_ntex_tls_server_config(&bad_mtls).is_err());

    // Empty config fails
    assert!(build_ntex_tls_server_config(&ServerTlsConfig::default()).is_err());

    // Explicit WsMessage variant sanity
    assert_ne!(
        WsMessage::Text("a".into()),
        WsMessage::Binary(b"a".to_vec())
    );
}

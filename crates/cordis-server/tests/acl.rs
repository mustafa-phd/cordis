#![cfg(all(not(target_arch = "wasm32"), feature = "acl"))]

use std::sync::Arc;

use cordis_core::Context;
use cordis_server::acl::{register, AclConfig, AclRouteOptions, AllowedHosts};
use cordis_server::{
    HttpMiddleware, HttpResponseData, RouteOptions, Server, ServerConfig, ServerIntercept,
    WsHandler,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

struct HttpReply {
    status: u16,
    body: String,
}

async fn raw_get_with_host(port: u16, path: &str, host: &str) -> HttpReply {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let req = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    let raw = String::from_utf8_lossy(&buf);
    let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0);
    HttpReply {
        status,
        body: body.to_owned(),
    }
}

async fn try_ws_with_host(port: u16, path: &str, host: &str) -> &'static str {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let req = format!(
        "GET {path} HTTP/1.1\r\n\
         Host: {host}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Version: 13\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = [0u8; 512];
    let n = stream.read(&mut buf).await.unwrap_or(0);
    let head = String::from_utf8_lossy(&buf[..n]);
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0);
    if status == 101 {
        "open"
    } else {
        "denied"
    }
}

fn text_handler(body: &'static str) -> HttpMiddleware {
    Arc::new(move |_req, _res, _next| {
        Box::pin(async move { Ok(Some(HttpResponseData::text(200, body))) })
    })
}

fn ws_accept_handler(msg: Option<&'static str>) -> WsHandler {
    Arc::new(move |_req, accept| {
        Box::pin(async move {
            let ws = accept().await?;
            if let Some(m) = msg {
                ws.send_text(m);
            }
            Ok(None)
        })
    })
}

async fn setup(config: Option<AclConfig>) -> (Context, Server) {
    let ctx = Context::new();
    let server = Server::start(&ctx, ServerConfig::new(0)).await.unwrap();
    if let Some(cfg) = config {
        register(&ctx, cfg).unwrap();
    }
    (ctx, server)
}

// --- Component-level allowedHosts (6 tests) ---

#[tokio::test]
async fn acl_01_no_component_loaded_any_host_allowed() {
    let (ctx, server) = setup(None).await;
    server
        .get(&ctx, "/ping", text_handler("pong"), RouteOptions::new())
        .unwrap();

    let a = raw_get_with_host(server.port(), "/ping", "localhost").await;
    let b = raw_get_with_host(server.port(), "/ping", "public.example.com").await;
    assert_eq!(a.status, 200);
    assert_eq!(b.status, 200);
    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn acl_02_undefined_or_true_any_host_allowed() {
    let (ctx, server) = setup(Some(AclConfig::new())).await;
    server
        .get(&ctx, "/ping", text_handler("pong"), RouteOptions::new())
        .unwrap();

    let a = raw_get_with_host(server.port(), "/ping", "localhost").await;
    let b = raw_get_with_host(server.port(), "/ping", "public.example.com").await;
    assert_eq!(a.status, 200);
    assert_eq!(b.status, 200);
    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn acl_03_false_loopback_allowed_others_denied() {
    let (ctx, server) = setup(Some(AclConfig::with_allowed_hosts(false))).await;
    server
        .get(&ctx, "/ping", text_handler("pong"), RouteOptions::new())
        .unwrap();

    assert_eq!(
        raw_get_with_host(server.port(), "/ping", "127.0.0.1")
            .await
            .status,
        200
    );
    assert_eq!(
        raw_get_with_host(server.port(), "/ping", "localhost:3000")
            .await
            .status,
        200
    );
    assert_eq!(
        raw_get_with_host(server.port(), "/ping", "[::1]")
            .await
            .status,
        200
    );
    assert_eq!(
        raw_get_with_host(server.port(), "/ping", "public.example.com")
            .await
            .status,
        404
    );
    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn acl_04_list_allows_listed_plus_loopback() {
    let (ctx, server) = setup(Some(AclConfig::with_allowed_hosts(AllowedHosts::list([
        "public.example.com",
    ]))))
    .await;
    server
        .get(&ctx, "/ping", text_handler("pong"), RouteOptions::new())
        .unwrap();

    assert_eq!(
        raw_get_with_host(server.port(), "/ping", "public.example.com")
            .await
            .status,
        200
    );
    assert_eq!(
        raw_get_with_host(server.port(), "/ping", "localhost")
            .await
            .status,
        200
    );
    assert_eq!(
        raw_get_with_host(server.port(), "/ping", "other.example.com")
            .await
            .status,
        404
    );
    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn acl_05_subdomain_wildcard_dot_example_com() {
    let (ctx, server) = setup(Some(AclConfig::with_allowed_hosts(AllowedHosts::list([
        ".example.com",
    ]))))
    .await;
    server
        .get(&ctx, "/ping", text_handler("pong"), RouteOptions::new())
        .unwrap();

    assert_eq!(
        raw_get_with_host(server.port(), "/ping", "example.com")
            .await
            .status,
        200
    );
    assert_eq!(
        raw_get_with_host(server.port(), "/ping", "api.example.com")
            .await
            .status,
        200
    );
    assert_eq!(
        raw_get_with_host(server.port(), "/ping", "a.b.example.com")
            .await
            .status,
        200
    );
    assert_eq!(
        raw_get_with_host(server.port(), "/ping", "example.org")
            .await
            .status,
        404
    );
    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn acl_06_host_header_with_port_stripped_before_matching() {
    let (ctx, server) = setup(Some(AclConfig::with_allowed_hosts(AllowedHosts::list([
        "api.example.com",
    ]))))
    .await;
    server
        .get(&ctx, "/ping", text_handler("pong"), RouteOptions::new())
        .unwrap();

    let with_port = raw_get_with_host(server.port(), "/ping", "api.example.com:8443").await;
    assert_eq!(with_port.status, 200);
    ctx.fiber().dispose().await.unwrap();
}

// --- Route-level allowedHosts (3 tests) ---

#[tokio::test]
async fn acl_07_route_true_overrides_component_false() {
    let (ctx, server) = setup(Some(AclConfig::with_allowed_hosts(false))).await;
    server
        .get(&ctx, "/local", text_handler("local"), RouteOptions::new())
        .unwrap();
    server
        .get(
            &ctx,
            "/public",
            text_handler("public"),
            AclRouteOptions::apply_to(RouteOptions::new(), true),
        )
        .unwrap();

    assert_eq!(
        raw_get_with_host(server.port(), "/local", "foo.com")
            .await
            .status,
        404
    );
    assert_eq!(
        raw_get_with_host(server.port(), "/public", "foo.com")
            .await
            .status,
        200
    );
    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn acl_08_route_false_overrides_component_true() {
    let (ctx, server) = setup(Some(AclConfig::new())).await;
    server
        .get(&ctx, "/open", text_handler("open"), RouteOptions::new())
        .unwrap();
    server
        .get(
            &ctx,
            "/admin",
            text_handler("admin"),
            AclRouteOptions::apply_to(RouteOptions::new(), false),
        )
        .unwrap();

    assert_eq!(
        raw_get_with_host(server.port(), "/open", "foo.com")
            .await
            .status,
        200
    );
    assert_eq!(
        raw_get_with_host(server.port(), "/admin", "foo.com")
            .await
            .status,
        404
    );
    assert_eq!(
        raw_get_with_host(server.port(), "/admin", "localhost")
            .await
            .status,
        200
    );
    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn acl_09_route_list_overrides_component_behavior() {
    let (ctx, server) = setup(Some(AclConfig::with_allowed_hosts(false))).await;
    server
        .get(
            &ctx,
            "/partner",
            text_handler("partner"),
            AclRouteOptions::apply_to(RouteOptions::new(), AllowedHosts::list(["partner.com"])),
        )
        .unwrap();

    assert_eq!(
        raw_get_with_host(server.port(), "/partner", "partner.com")
            .await
            .status,
        200
    );
    assert_eq!(
        raw_get_with_host(server.port(), "/partner", "localhost")
            .await
            .status,
        200
    );
    assert_eq!(
        raw_get_with_host(server.port(), "/partner", "evil.com")
            .await
            .status,
        404
    );
    ctx.fiber().dispose().await.unwrap();
}

// --- Intercept route options (1 test) ---

#[tokio::test]
async fn acl_10_intercept_routes_merge_into_route_options() {
    let (ctx, server) = setup(Some(AclConfig::with_allowed_hosts(false))).await;
    let scoped = ctx.intercept::<Server>(ServerIntercept::default().with_route(
        "GET /scoped",
        AclRouteOptions::apply_to(RouteOptions::new(), true),
    ));
    server
        .get(
            &scoped,
            "/scoped",
            text_handler("scoped"),
            RouteOptions::new(),
        )
        .unwrap();

    let remote = raw_get_with_host(server.port(), "/scoped", "foo.com").await;
    assert_eq!(remote.status, 200);
    ctx.fiber().dispose().await.unwrap();
}

// --- WebSocket (2 tests) ---

#[tokio::test]
async fn acl_11_ws_component_false_denies_remote_allows_loopback() {
    let (ctx, server) = setup(Some(AclConfig::with_allowed_hosts(false))).await;
    server
        .ws(
            &ctx,
            "/events",
            Some(ws_accept_handler(None)),
            RouteOptions::new(),
        )
        .unwrap();

    assert_eq!(
        try_ws_with_host(server.port(), "/events", "localhost").await,
        "open"
    );
    assert_eq!(
        try_ws_with_host(server.port(), "/events", "evil.com").await,
        "denied"
    );
    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn acl_12_ws_route_level_allowed_hosts() {
    let (ctx, server) = setup(Some(AclConfig::with_allowed_hosts(false))).await;
    server
        .ws(
            &ctx,
            "/public-ws",
            Some(ws_accept_handler(None)),
            AclRouteOptions::apply_to(RouteOptions::new(), true),
        )
        .unwrap();

    assert_eq!(
        try_ws_with_host(server.port(), "/public-ws", "foo.com").await,
        "open"
    );
    ctx.fiber().dispose().await.unwrap();
}

// --- Fallthrough (3 tests) ---

#[tokio::test]
async fn acl_13_vetoed_route_falls_through_to_next_matching_route() {
    let (ctx, server) = setup(Some(AclConfig::new())).await;
    server
        .get(
            &ctx,
            "/both",
            text_handler("local"),
            AclRouteOptions::apply_to(RouteOptions::new(), false),
        )
        .unwrap();
    server
        .get(&ctx, "/both", text_handler("public"), RouteOptions::new())
        .unwrap();

    let remote = raw_get_with_host(server.port(), "/both", "evil.com").await;
    let local = raw_get_with_host(server.port(), "/both", "localhost").await;
    assert_eq!(remote.status, 200);
    assert_eq!(remote.body, "public");
    assert_eq!(local.status, 200);
    assert_eq!(local.body, "local");
    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn acl_14_vetoed_sole_route_yields_404_not_405() {
    let (ctx, server) = setup(Some(AclConfig::with_allowed_hosts(false))).await;
    server
        .get(&ctx, "/api", text_handler("ok"), RouteOptions::new())
        .unwrap();

    let remote = raw_get_with_host(server.port(), "/api", "evil.com").await;
    assert_eq!(remote.status, 404);
    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn acl_15_vetoed_ws_route_falls_through_to_next_matching_ws_route() {
    let (ctx, server) = setup(Some(AclConfig::new())).await;
    server
        .ws(
            &ctx,
            "/both",
            Some(ws_accept_handler(Some("local"))),
            AclRouteOptions::apply_to(RouteOptions::new(), false),
        )
        .unwrap();
    server
        .ws(
            &ctx,
            "/both",
            Some(ws_accept_handler(Some("public"))),
            RouteOptions::new(),
        )
        .unwrap();

    let remote = try_ws_with_host(server.port(), "/both", "evil.com").await;
    assert_eq!(remote, "open");
    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn acl_16_malformed_host_headers_rejected_under_loopback_only() {
    let (ctx, server) = setup(Some(AclConfig::with_allowed_hosts(
        AllowedHosts::LoopbackOnly,
    )))
    .await;
    server
        .get(
            &ctx,
            "/admin",
            text_handler("secret-admin-ok"),
            RouteOptions::new(),
        )
        .unwrap();

    for allowed_host in [
        "[::1]",
        "[::1]:8080",
        "::1",
        "localhost:3000",
        "127.0.0.1:80",
    ] {
        let reply = raw_get_with_host(server.port(), "/admin", allowed_host).await;
        assert_eq!(
            reply.status, 200,
            "valid loopback Host {allowed_host:?} should be allowed"
        );
    }

    for malformed_host in [
        "[::1]evil.com",
        "[::1]:notaport",
        "[::1]:99999",
        "[::1]:+80",
        "[::1]:",
        "[::1]@attacker.example",
        "[::1",
        "localhost:notaport",
        "localhost:",
    ] {
        let reply = raw_get_with_host(server.port(), "/admin", malformed_host).await;
        assert_ne!(
            reply.status, 200,
            "malformed Host {malformed_host:?} must not bypass LoopbackOnly (got 200)"
        );
        assert!(
            reply.status == 404 || reply.status == 400,
            "malformed Host {malformed_host:?} expected 404 or 400, got {}",
            reply.status
        );
    }

    ctx.fiber().dispose().await.unwrap();
}

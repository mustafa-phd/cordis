#![cfg(not(target_arch = "wasm32"))]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use cordis_core::Context;
use cordis_server::{
    evaluate_forwarded, evaluate_ntex, normalize_ip, parse_ip, sanitize_host, sanitize_protocol,
    Cidr, CompiledTrustProxy, HttpMiddleware, HttpResponseData, RouteOptions, Server, ServerConfig,
    TrustProxy, WsHandler,
};
use ntex::web::test::TestRequest;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[test]
fn ip_parsing_normalization_and_cidr_matching() {
    assert_eq!(
        parse_ip("::ffff:127.0.0.1"),
        Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)))
    );
    assert_eq!(
        parse_ip("[::ffff:192.0.2.5]:443"),
        Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 5)))
    );
    assert_eq!(
        parse_ip("[2001:db8::1]:8080"),
        Some(IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().unwrap()))
    );
    assert_eq!(
        parse_ip("fe80::1%eth0"),
        Some(IpAddr::V6("fe80::1".parse::<Ipv6Addr>().unwrap()))
    );
    assert_eq!(
        parse_ip("203.0.113.9:12345"),
        Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)))
    );
    assert_eq!(parse_ip("unknown"), None);
    assert_eq!(parse_ip("_hidden"), None);

    let mapped = IpAddr::V6("::ffff:10.1.2.3".parse().unwrap());
    assert_eq!(normalize_ip(mapped), IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)));

    let cidr_v4 = Cidr::parse("10.0.0.0/8").unwrap();
    assert!(cidr_v4.contains("10.255.0.1".parse().unwrap()));
    assert!(cidr_v4.contains("::ffff:10.1.2.3".parse().unwrap()));
    assert!(!cidr_v4.contains("11.0.0.1".parse().unwrap()));

    let mapped_cidr = Cidr::parse("::ffff:10.0.0.0/104").unwrap();
    assert!(mapped_cidr.contains("10.9.8.7".parse().unwrap()));

    let cidr_v6 = Cidr::parse("2001:db8::/32").unwrap();
    assert!(cidr_v6.contains("2001:db8:abcd::1".parse().unwrap()));
    assert!(!cidr_v6.contains("2001:db9::1".parse().unwrap()));
}

#[test]
fn trust_proxy_named_presets_hops_and_postcard_roundtrip() {
    let policy = TrustProxy::ranges(["loopback, linklocal", "uniquelocal"]);
    let bytes = policy.to_postcard().unwrap();
    let decoded = TrustProxy::from_postcard(&bytes).unwrap();
    assert_eq!(decoded, policy);

    let compiled = decoded.compile().unwrap();
    assert!(compiled.is_trusted("127.0.0.1".parse().unwrap(), 0));
    assert!(compiled.is_trusted("::1".parse().unwrap(), 0));
    assert!(compiled.is_trusted("169.254.1.5".parse().unwrap(), 0));
    assert!(compiled.is_trusted("fe80::1".parse().unwrap(), 0));
    assert!(compiled.is_trusted("10.0.0.5".parse().unwrap(), 0));
    assert!(compiled.is_trusted("172.16.4.1".parse().unwrap(), 0));
    assert!(compiled.is_trusted("192.168.1.1".parse().unwrap(), 0));
    assert!(compiled.is_trusted("fd00::1".parse().unwrap(), 0));
    assert!(!compiled.is_trusted("198.51.100.2".parse().unwrap(), 0));

    let hops = CompiledTrustProxy::compile(&TrustProxy::from(2usize)).unwrap();
    assert!(hops.is_trusted("198.51.100.1".parse().unwrap(), 0));
    assert!(hops.is_trusted("198.51.100.2".parse().unwrap(), 1));
    assert!(!hops.is_trusted("198.51.100.3".parse().unwrap(), 2));
}

#[test]
fn right_to_left_xff_and_rfc7239_forwarded_evaluation() {
    // Untrusted default (`TrustProxy::None`) ignores spoofed headers.
    let none_policy = CompiledTrustProxy::None;
    let res = evaluate_forwarded(
        &none_policy,
        Some("::ffff:198.51.100.10"),
        false,
        [
            ("host", "api.example.com:8443"),
            ("x-forwarded-for", "203.0.113.1, 10.0.0.1"),
            ("x-forwarded-proto", "https"),
            ("x-forwarded-host", "evil.example"),
        ],
    );
    assert_eq!(res.ip, "198.51.100.10");
    assert!(res.ips.is_empty());
    assert_eq!(res.protocol, "http");
    assert_eq!(res.hostname, "api.example.com");
    assert_eq!(
        res.outbound_x_forwarded_for.as_deref(),
        Some("198.51.100.10")
    );
    assert_eq!(
        res.outbound_x_forwarded_host.as_deref(),
        Some("api.example.com:8443")
    );
    assert_eq!(res.outbound_x_forwarded_proto, "http");

    // Trusted proxy stops at first untrusted hop (prevents client spoofing leftmost entries).
    let proxy_policy = TrustProxy::ranges(["loopback", "10.0.0.0/8"])
        .compile()
        .unwrap();
    let res = evaluate_forwarded(
        &proxy_policy,
        Some("127.0.0.1"),
        false,
        [
            ("host", "internal.local:3000"),
            ("x-forwarded-for", "1.2.3.4, 198.51.100.42, 10.1.2.3"),
            ("x-forwarded-proto", "http, https, https"),
            (
                "x-forwarded-host",
                "spoof.test, app.example.com:443, edge.internal:8443",
            ),
        ],
    );
    assert_eq!(res.ip, "198.51.100.42");
    assert_eq!(res.ips, vec!["127.0.0.1", "10.1.2.3", "198.51.100.42"]);
    assert_eq!(res.protocol, "https");
    assert_eq!(res.hostname, "app.example.com");
    assert_eq!(
        res.outbound_x_forwarded_for.as_deref(),
        Some("198.51.100.42, 10.1.2.3, 127.0.0.1")
    );
    assert_eq!(
        res.outbound_x_forwarded_host.as_deref(),
        Some("app.example.com:443")
    );

    // RFC 7239 Forwarded with quoted IPv6 and escapes.
    let res = evaluate_forwarded(
        &proxy_policy,
        Some("::1"),
        false,
        [
            ("host", "backend.local"),
            (
                "forwarded",
                r#"for="[2001:db8::cafe]:4711";proto=https;host="edge.example.com:8443""#,
            ),
        ],
    );
    assert_eq!(res.ip, "2001:db8::cafe");
    assert_eq!(res.ips, vec!["::1", "2001:db8::cafe"]);
    assert_eq!(res.protocol, "https");
    assert_eq!(res.hostname, "edge.example.com");
    assert_eq!(
        res.outbound_x_forwarded_for.as_deref(),
        Some("2001:db8::cafe, ::1")
    );
    assert_eq!(
        res.outbound_x_forwarded_host.as_deref(),
        Some("edge.example.com:8443")
    );
}

#[test]
fn protocol_and_host_sanitization_rejects_injection() {
    assert_eq!(sanitize_protocol("HTTPS"), Some("https"));
    assert_eq!(sanitize_protocol("http"), Some("http"));
    assert_eq!(sanitize_protocol("javascript"), None);
    assert_eq!(sanitize_protocol("https\r\nX-Inject: 1"), None);

    assert_eq!(
        sanitize_host("Example.COM:8080"),
        Some(("example.com".to_owned(), "example.com:8080".to_owned()))
    );
    assert_eq!(
        sanitize_host("[2001:DB8::1]:443"),
        Some(("[2001:db8::1]".to_owned(), "[2001:db8::1]:443".to_owned()))
    );
    assert_eq!(sanitize_host("evil.com/path"), None);
    assert_eq!(sanitize_host("user@evil.com"), None);
    assert_eq!(sanitize_host("evil.com:99999"), None);
}

#[test]
fn direct_ntex_header_evaluation() {
    let policy = TrustProxy::ranges(["loopback", "10.0.0.0/8"])
        .compile()
        .unwrap();
    let req = TestRequest::get()
        .uri("/hello")
        .peer_addr(SocketAddr::from(([127, 0, 0, 1], 54321)))
        .header("host", "internal.svc:8080")
        .header("x-forwarded-for", "203.0.113.55, 10.0.0.4")
        .header("x-forwarded-proto", "https")
        .header("x-forwarded-host", "public.example.org")
        .to_http_request();

    let eval = evaluate_ntex(&policy, &req, false);
    assert_eq!(eval.ip, "203.0.113.55");
    assert_eq!(eval.ips, vec!["127.0.0.1", "10.0.0.4", "203.0.113.55"]);
    assert_eq!(eval.protocol, "https");
    assert_eq!(eval.hostname, "public.example.org");
    assert_eq!(
        eval.outbound_x_forwarded_for.as_deref(),
        Some("203.0.113.55, 10.0.0.4, 127.0.0.1")
    );
}

async fn send_raw_http(port: u16, request: &str) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    String::from_utf8_lossy(&buf).into_owned()
}

#[tokio::test]
async fn server_http_and_ws_capture_peer_addr_and_respect_trust_proxy() {
    // 1. Default trust_proxy = None ignores spoofed headers.
    let ctx1 = Context::new();
    let srv1 = Server::start(&ctx1, ServerConfig::new(0)).await.unwrap();
    let handler: HttpMiddleware = Arc::new(|req, _res, _next| {
        Box::pin(async move {
            let body = serde_json::json!({
                "ip": req.ip(),
                "ips": req.ips(),
                "protocol": req.protocol(),
                "hostname": req.hostname(),
            });
            Ok(Some(HttpResponseData::json(200, &body)?))
        })
    });
    srv1.get(&ctx1, "/whoami", handler.clone(), RouteOptions::new())
        .unwrap();

    let raw1 = send_raw_http(
        srv1.port(),
        &format!(
            "GET /whoami HTTP/1.1\r\n\
             Host: 127.0.0.1:{}\r\n\
             X-Forwarded-For: 203.0.113.7\r\n\
             X-Forwarded-Proto: https\r\n\
             X-Forwarded-Host: spoof.example\r\n\
             Connection: close\r\n\r\n",
            srv1.port()
        ),
    )
    .await;
    let body1 = raw1.split_once("\r\n\r\n").unwrap().1;
    let json1: serde_json::Value = serde_json::from_str(body1).unwrap();
    assert_eq!(json1["ip"], "127.0.0.1");
    assert_eq!(json1["ips"], serde_json::json!([]));
    assert_eq!(json1["protocol"], "http");
    assert_eq!(json1["hostname"], "127.0.0.1");

    // 2. Trusted loopback proxy resolves X-Forwarded-* on HTTP and WebSocket upgrade.
    let ctx2 = Context::new();
    let srv2 = Server::start(
        &ctx2,
        ServerConfig::new(0).with_trust_proxy(TrustProxy::ranges(["loopback"])),
    )
    .await
    .unwrap();
    srv2.get(&ctx2, "/whoami", handler, RouteOptions::new())
        .unwrap();

    let ws_observed = Arc::new(std::sync::Mutex::new(None::<serde_json::Value>));
    let ws_observed_cb = Arc::clone(&ws_observed);
    let ws_handler: WsHandler = Arc::new(move |req, _accept| {
        let obs = Arc::clone(&ws_observed_cb);
        Box::pin(async move {
            *obs.lock().unwrap() = Some(serde_json::json!({
                "ip": req.ip(),
                "ips": req.ips(),
                "protocol": req.protocol(),
                "hostname": req.hostname(),
            }));
            Ok(Some(HttpResponseData::empty(403)))
        })
    });
    srv2.ws(&ctx2, "/ws", Some(ws_handler), RouteOptions::new())
        .unwrap();

    let raw2 = send_raw_http(
        srv2.port(),
        &format!(
            "GET /whoami HTTP/1.1\r\n\
             Host: 127.0.0.1:{}\r\n\
             X-Forwarded-For: 203.0.113.7\r\n\
             X-Forwarded-Proto: https\r\n\
             X-Forwarded-Host: edge.example.com:443\r\n\
             Connection: close\r\n\r\n",
            srv2.port()
        ),
    )
    .await;
    let body2 = raw2.split_once("\r\n\r\n").unwrap().1;
    let json2: serde_json::Value = serde_json::from_str(body2).unwrap();
    assert_eq!(json2["ip"], "203.0.113.7");
    assert_eq!(
        json2["ips"],
        serde_json::json!(["127.0.0.1", "203.0.113.7"])
    );
    assert_eq!(json2["protocol"], "https");
    assert_eq!(json2["hostname"], "edge.example.com");

    // WebSocket upgrade captures peer_addr and evaluates trust_proxy identically.
    let _ws_raw = send_raw_http(
        srv2.port(),
        &format!(
            "GET /ws HTTP/1.1\r\n\
             Host: 127.0.0.1:{}\r\n\
             Connection: Upgrade\r\n\
             Upgrade: websocket\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Version: 13\r\n\
             Forwarded: for=198.51.100.99;proto=https;host=ws.example.com\r\n\r\n",
            srv2.port()
        ),
    )
    .await;
    let ws_json = ws_observed.lock().unwrap().clone().expect("ws handler ran");
    assert_eq!(ws_json["ip"], "198.51.100.99");
    assert_eq!(
        ws_json["ips"],
        serde_json::json!(["127.0.0.1", "198.51.100.99"])
    );
    assert_eq!(ws_json["protocol"], "https");
    assert_eq!(ws_json["hostname"], "ws.example.com");

    ctx1.fiber().dispose().await.unwrap();
    ctx2.fiber().dispose().await.unwrap();
}

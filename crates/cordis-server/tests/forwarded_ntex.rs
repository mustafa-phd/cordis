#![cfg(all(not(target_arch = "wasm32"), feature = "forwarded"))]

use cordis_server::forwarded::{CompiledTrustProxy, TrustProxyConfig, evaluate};
use ntex::web::test::TestRequest;

#[tokio::test]
async fn evaluates_ntex_request_headers_directly_without_wasm() {
    let policy = CompiledTrustProxy::compile(&TrustProxyConfig::Ranges(vec![
        "loopback".to_string(),
        "10.0.0.0/8".to_string(),
    ]))
    .expect("policy should compile");

    let req = TestRequest::get()
        .uri("/hello")
        .header("host", "internal.local:8080")
        .header("x-forwarded-for", "198.51.100.99, 10.0.0.2")
        .header("x-forwarded-proto", "https")
        .header("x-forwarded-host", "public.example.com:443")
        .to_http_request();

    let result = evaluate(
        &policy,
        Some("::ffff:127.0.0.1"),
        false,
        req.headers()
            .iter()
            .filter_map(|(k, v)| v.to_str().ok().map(|val| (k.as_str(), val))),
    );

    assert_eq!(result.ip, "198.51.100.99");
    assert_eq!(result.ips, vec!["127.0.0.1", "10.0.0.2", "198.51.100.99"]);
    assert_eq!(result.protocol, "https");
    assert_eq!(result.hostname, "public.example.com");
    assert_eq!(
        result.outbound_x_forwarded_for.as_deref(),
        Some("198.51.100.99, 10.0.0.2, 127.0.0.1")
    );
    assert_eq!(
        result.outbound_x_forwarded_host.as_deref(),
        Some("public.example.com:443")
    );
    assert_eq!(result.outbound_x_forwarded_proto, "https");
}

#[tokio::test]
async fn ntex_untrusted_peer_ignores_spoofed_headers() {
    let policy = CompiledTrustProxy::compile(&TrustProxyConfig::Ranges(vec!["loopback".into()]))
        .expect("policy should compile");

    let req = TestRequest::get()
        .uri("/secure")
        .header("host", "api.example.com")
        .header("x-forwarded-for", "127.0.0.1")
        .header("x-forwarded-proto", "https")
        .header("x-forwarded-host", "spoofed.example.com")
        .to_http_request();

    let result = evaluate(
        &policy,
        Some("203.0.113.50"),
        false,
        req.headers()
            .iter()
            .filter_map(|(k, v)| v.to_str().ok().map(|val| (k.as_str(), val))),
    );

    assert_eq!(result.ip, "203.0.113.50");
    assert_eq!(result.ips, vec!["203.0.113.50"]);
    assert_eq!(result.protocol, "http");
    assert_eq!(result.hostname, "api.example.com");
    assert_eq!(
        result.outbound_x_forwarded_for.as_deref(),
        Some("203.0.113.50")
    );
    assert_eq!(
        result.outbound_x_forwarded_host.as_deref(),
        Some("api.example.com")
    );
    assert_eq!(result.outbound_x_forwarded_proto, "http");
}

use std::io;

use base64::Engine as _;
use cordis_http::{ParsedHttpProxy, parse_http_proxy_url};

#[test]
fn parse_http_proxy_url_explicit_ports() {
    let ipv4 = parse_http_proxy_url("http://127.0.0.1:8888").unwrap();
    assert_eq!(
        ipv4,
        ParsedHttpProxy {
            host: "127.0.0.1".to_owned(),
            port: 8888,
            is_tls: false,
            authorization: None,
        }
    );

    let ipv6 = parse_http_proxy_url("http://[::1]:3128").unwrap();
    assert_eq!(
        ipv6,
        ParsedHttpProxy {
            host: "[::1]".to_owned(),
            port: 3128,
            is_tls: false,
            authorization: None,
        }
    );
}

#[test]
fn parse_http_proxy_url_default_scheme_ports() {
    let http = parse_http_proxy_url("http://proxy.example.com").unwrap();
    assert_eq!(http.host, "proxy.example.com");
    assert_eq!(http.port, 80);
    assert_eq!(http.authorization, None);

    let https = parse_http_proxy_url("https://proxy.example.com").unwrap();
    assert_eq!(https.host, "proxy.example.com");
    assert_eq!(https.port, 443);
    assert_eq!(https.authorization, None);
}

#[test]
fn parse_http_proxy_url_percent_decoded_credentials() {
    let parsed =
        parse_http_proxy_url("http://alice%40example.com:p%3Ass%20word@127.0.0.1:8080").unwrap();
    assert_eq!(parsed.host, "127.0.0.1");
    assert_eq!(parsed.port, 8080);
    assert_eq!(
        parsed.authorization,
        Some(format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(b"alice@example.com:p:ss word")
        ))
    );
}

#[test]
fn parse_http_proxy_url_username_only_and_password_only_auth() {
    let user_only = parse_http_proxy_url("http://alice@127.0.0.1:8080").unwrap();
    assert_eq!(
        user_only.authorization,
        Some(format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(b"alice:")
        ))
    );

    let pass_only = parse_http_proxy_url("http://:secret@127.0.0.1:8080").unwrap();
    assert_eq!(
        pass_only.authorization,
        Some(format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(b":secret")
        ))
    );
}

#[test]
fn parse_http_proxy_url_missing_host_and_invalid_url() {
    let err = parse_http_proxy_url("mailto:user@example.com").unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

    let err = parse_http_proxy_url("not a valid url").unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
}

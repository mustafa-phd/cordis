use std::io;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use cordis_http::config::{SocksDnsMode, SocksProxyDescriptor, SocksVersion};
use cordis_http::socks::{
    ParsedHttpProxy, negotiate_http_connect, negotiate_socks4, negotiate_socks5,
    parse_http_proxy_url, socks4_reply_reason, socks5_reply_reason,
};

#[test]
fn parse_http_proxy_url_explicit_ports() {
    let ipv4 = parse_http_proxy_url("http://127.0.0.1:8888").unwrap();
    assert_eq!(
        ipv4,
        ParsedHttpProxy {
            host: "127.0.0.1".to_owned(),
            port: 8888,
            auth: None,
        }
    );

    let ipv6 = parse_http_proxy_url("http://[::1]:3128").unwrap();
    assert_eq!(
        ipv6,
        ParsedHttpProxy {
            host: "[::1]".to_owned(),
            port: 3128,
            auth: None,
        }
    );
}

#[test]
fn parse_http_proxy_url_default_scheme_ports() {
    let http = parse_http_proxy_url("http://proxy.example.com").unwrap();
    assert_eq!(http.host, "proxy.example.com");
    assert_eq!(http.port, 80);
    assert_eq!(http.auth, None);

    let https = parse_http_proxy_url("https://proxy.example.com").unwrap();
    assert_eq!(https.host, "proxy.example.com");
    assert_eq!(https.port, 443);
    assert_eq!(https.auth, None);
}

#[test]
fn parse_http_proxy_url_port_8080_fallback() {
    let unknown_scheme = parse_http_proxy_url("proxy://proxy.example.com").unwrap();
    assert_eq!(unknown_scheme.host, "proxy.example.com");
    assert_eq!(unknown_scheme.port, 8080);
    assert_eq!(unknown_scheme.auth, None);
}

#[test]
fn parse_http_proxy_url_percent_decoded_credentials() {
    let parsed =
        parse_http_proxy_url("http://alice%40example.com:p%3Ass%20word@127.0.0.1:8080").unwrap();
    assert_eq!(parsed.host, "127.0.0.1");
    assert_eq!(parsed.port, 8080);
    assert_eq!(
        parsed.auth,
        Some(format!(
            "Basic {}",
            cordis_http::protocol::encode_base64(b"alice@example.com:p:ss word")
        ))
    );
}

#[test]
fn parse_http_proxy_url_username_only_and_password_only_auth() {
    let user_only = parse_http_proxy_url("http://alice@127.0.0.1:8080").unwrap();
    assert_eq!(
        user_only.auth,
        Some(format!(
            "Basic {}",
            cordis_http::protocol::encode_base64(b"alice:")
        ))
    );

    let pass_only = parse_http_proxy_url("http://:secret@127.0.0.1:8080").unwrap();
    assert_eq!(
        pass_only.auth,
        Some(format!(
            "Basic {}",
            cordis_http::protocol::encode_base64(b":secret")
        ))
    );

    let empty_pass = parse_http_proxy_url("http://alice:@127.0.0.1:8080").unwrap();
    assert_eq!(
        empty_pass.auth,
        Some(format!(
            "Basic {}",
            cordis_http::protocol::encode_base64(b"alice:")
        ))
    );
}

#[test]
fn parse_http_proxy_url_missing_host_error() {
    let err = parse_http_proxy_url("mailto:user@example.com").unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(err.to_string(), "proxy URL missing host");
}

#[test]
fn parse_http_proxy_url_invalid_url_error() {
    let err = parse_http_proxy_url("not a valid url").unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    assert!(
        err.to_string().starts_with("invalid proxy URL: "),
        "unexpected error message: {err}"
    );
}

#[test]
fn socks4_and_socks5_reply_reasons_cover_standard_codes() {
    assert_eq!(socks4_reply_reason(0x5b), "request rejected or failed");
    assert!(socks4_reply_reason(0x5c).contains("identd"));
    assert!(socks4_reply_reason(0x5d).contains("user-ids"));
    assert_eq!(socks4_reply_reason(0x99), "unknown error");

    assert_eq!(socks5_reply_reason(0x01), "general SOCKS server failure");
    assert_eq!(
        socks5_reply_reason(0x02),
        "connection not allowed by ruleset"
    );
    assert_eq!(socks5_reply_reason(0x03), "network unreachable");
    assert_eq!(socks5_reply_reason(0x04), "host unreachable");
    assert_eq!(socks5_reply_reason(0x05), "connection refused");
    assert_eq!(socks5_reply_reason(0x06), "TTL expired");
    assert_eq!(socks5_reply_reason(0x07), "command not supported");
    assert_eq!(socks5_reply_reason(0x08), "address type not supported");
    assert_eq!(socks5_reply_reason(0xff), "unassigned error");
}

#[tokio::test]
async fn negotiate_socks4_and_socks5_include_hex_code_and_reason_text() {
    use tokio::net::TcpListener;

    // SOCKS4 rejection with 0x5b
    let listener4 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr4 = listener4.local_addr().unwrap();
    let server4 = tokio::spawn(async move {
        let (mut sock, _) = listener4.accept().await.unwrap();
        let mut buf = [0u8; 64];
        let _ = sock.read(&mut buf).await;
        let _ = sock
            .write_all(&[0x00, 0x5b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
            .await;
    });

    let desc4 = SocksProxyDescriptor {
        version: SocksVersion::V4,
        host: "127.0.0.1".to_owned(),
        port: addr4.port(),
        dns: SocksDnsMode::Remote,
        username: None,
        password: None,
        timeout: Some(2000),
    };
    let mut client4 = TcpStream::connect(addr4).await.unwrap();
    let err4 = negotiate_socks4(&mut client4, &desc4, "127.0.0.1", 80)
        .await
        .unwrap_err();
    assert_eq!(
        err4.to_string(),
        "SOCKS4 proxy rejected connection: 0x5b (request rejected or failed)"
    );
    server4.await.unwrap();

    // SOCKS5 rejection with 0x05 (connection refused)
    let listener5 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr5 = listener5.local_addr().unwrap();
    let server5 = tokio::spawn(async move {
        let (mut sock, _) = listener5.accept().await.unwrap();
        let mut greeting = [0u8; 3];
        sock.read_exact(&mut greeting).await.unwrap();
        sock.write_all(&[0x05, 0x00]).await.unwrap();
        let mut req = [0u8; 64];
        let _ = sock.read(&mut req).await;
        sock.write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
    });

    let desc5 = SocksProxyDescriptor {
        version: SocksVersion::V5,
        host: "127.0.0.1".to_owned(),
        port: addr5.port(),
        dns: SocksDnsMode::Remote,
        username: None,
        password: None,
        timeout: Some(2000),
    };
    let mut client5 = TcpStream::connect(addr5).await.unwrap();
    let err5 = negotiate_socks5(&mut client5, &desc5, "127.0.0.1", 80)
        .await
        .unwrap_err();
    assert_eq!(
        err5.to_string(),
        "SOCKS5 proxy rejected connection: 0x05 (connection refused)"
    );
    server5.await.unwrap();
}

#[tokio::test]
async fn negotiate_http_connect_preserves_pipelined_bytes_after_header_terminator() {
    use tokio::net::TcpListener;

    for (label, terminator) in [("CRLFCRLF", "\r\n\r\n"), ("LFLF", "\n\n")] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let pipelined_payload = b"PIPELINED-TLS-OR-BANNER-BYTES-0123456789";

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req_buf = Vec::new();
            let mut tmp = [0u8; 512];
            while !req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = sock.read(&mut tmp).await.unwrap();
                if n == 0 {
                    return;
                }
                req_buf.extend_from_slice(&tmp[..n]);
            }
            let mut combined = format!(
                "HTTP/1.1 200 Connection Established{sep}Proxy-Agent: cordis-test{terminator}",
                sep = if terminator == "\r\n\r\n" {
                    "\r\n"
                } else {
                    "\n"
                },
            )
            .into_bytes();
            combined.extend_from_slice(pipelined_payload);
            sock.write_all(&combined).await.unwrap();
            sock.flush().await.unwrap();
        });

        let stream = TcpStream::connect(addr).await.unwrap();
        let mut tunneled = negotiate_http_connect(stream, None, "example.invalid", 443)
            .await
            .unwrap_or_else(|e| panic!("CONNECT failed for {label}: {e}"));

        let mut received = vec![0u8; pipelined_payload.len()];
        tunneled
            .read_exact(&mut received)
            .await
            .unwrap_or_else(|e| panic!("failed reading pipelined bytes for {label}: {e}"));
        assert_eq!(
            received.as_slice(),
            pipelined_payload,
            "pipelined bytes after {label} must not be dropped"
        );

        server.await.unwrap();
    }
}

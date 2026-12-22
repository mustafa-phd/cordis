use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use cordis_core::lock::lock;
use cordis_http::body::RequestBody;
use cordis_http::config::{HttpHeaders, RedirectMode};
use cordis_http::error::HttpErrorCode;
use cordis_http::events::{FetchInit, WebSocketInit};
use cordis_http::ssrf::SSRF_BLOCKED_PREFIX;
use cordis_http::transport::{
    HttpTransport, INLINE_BUFFER_MAX_BYTES, NtexHttpTransport, PinnedTarget,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;

#[test]
fn pinned_target_matching_and_normalization() {
    let addr1: SocketAddr = "127.0.0.1:8080".parse().unwrap();
    let target = PinnedTarget::new("Example.COM", 443, vec![addr1]);

    assert!(target.matches("example.com", 443));
    assert!(target.matches("EXAMPLE.COM", 443));
    assert!(!target.matches("example.com", 80));
    assert!(!target.matches("other.com", 443));
    assert_eq!(target.addrs(), &[addr1]);

    let v6_addr: SocketAddr = "[::1]:8443".parse().unwrap();
    let v6_target = PinnedTarget::new("[::1]", 8443, vec![v6_addr]);
    assert!(v6_target.matches("::1", 8443));
    assert!(v6_target.matches("[::1]", 8443));
    assert!(!v6_target.matches("::1", 443));
    assert_eq!(v6_target.addrs(), &[v6_addr]);
}

async fn spawn_echo_host_server(
    body_prefix: &'static str,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => n,
                };
                let req = String::from_utf8_lossy(&buf[..n]);
                let host_header = req
                    .lines()
                    .find_map(|line| {
                        let (k, v) = line.split_once(':')?;
                        k.eq_ignore_ascii_case("host").then(|| v.trim().to_owned())
                    })
                    .unwrap_or_default();
                let body = format!("{body_prefix}|host={host_header}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    (addr, handle)
}

#[tokio::test]
async fn pinned_addrs_dials_target_directly_preserves_host_and_isolates_pool() {
    let (addr_a, handle_a) = spawn_echo_host_server("server-a").await;
    let (addr_b, handle_b) = spawn_echo_host_server("server-b").await;

    let transport = NtexHttpTransport::with_workers(1);
    let url = Url::parse(&format!(
        "http://rebind.cordis.invalid:{}/probe",
        addr_a.port()
    ))
    .unwrap();

    // Hop 1: dial unresolvable domain pinned to server A.
    let resp_a = transport
        .fetch(
            url.clone(),
            FetchInit {
                method: "GET".to_owned(),
                headers: HttpHeaders::new(),
                body: RequestBody::Empty,
                keep_alive: None,
                redirect: RedirectMode::Manual,
                max_redirects: None,
                connect_timeout: Some(2_000),
                headers_timeout: Some(2_000),
                body_timeout: None,
                signal: None,
                proxy: None,
                pinned_addrs: Some(vec![addr_a]),
                block_private_ips: false,
                allow_loopback: false,
                tls: None,
            },
            None,
        )
        .await
        .expect("pinned request to server A must succeed without DNS");
    let text_a = resp_a.text().await.unwrap();
    assert_eq!(
        text_a,
        format!("server-a|host=rebind.cordis.invalid:{}", addr_a.port())
    );

    // Hop 2: same URL but pinned to server B must NOT reuse any pooled socket from server A.
    let resp_b = transport
        .fetch(
            url.clone(),
            FetchInit {
                method: "GET".to_owned(),
                headers: HttpHeaders::new(),
                body: RequestBody::Empty,
                keep_alive: None,
                redirect: RedirectMode::Manual,
                max_redirects: None,
                connect_timeout: Some(2_000),
                headers_timeout: Some(2_000),
                body_timeout: None,
                signal: None,
                proxy: None,
                pinned_addrs: Some(vec![addr_b]),
                block_private_ips: false,
                allow_loopback: false,
                tls: None,
            },
            None,
        )
        .await
        .expect("pinned request to server B must dial server B directly");
    let text_b = resp_b.text().await.unwrap();
    assert_eq!(
        text_b,
        format!("server-b|host=rebind.cordis.invalid:{}", addr_a.port())
    );

    // Empty pinned_addrs must fail without falling back to DNS.
    let empty_err = transport
        .fetch(
            Url::parse(&format!("http://127.0.0.1:{}/empty", addr_a.port())).unwrap(),
            FetchInit {
                method: "GET".to_owned(),
                headers: HttpHeaders::new(),
                body: RequestBody::Empty,
                keep_alive: None,
                redirect: RedirectMode::Manual,
                max_redirects: None,
                connect_timeout: Some(2_000),
                headers_timeout: Some(2_000),
                body_timeout: None,
                signal: None,
                proxy: None,
                pinned_addrs: Some(Vec::new()),
                block_private_ips: false,
                allow_loopback: false,
                tls: None,
            },
            None,
        )
        .await;
    assert!(empty_err.is_err(), "empty pinned_addrs must fail");

    transport.close();
    handle_a.abort();
    handle_b.abort();
}

#[tokio::test]
async fn pinned_addrs_streams_large_response_without_premature_close() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let payload = vec![b'x'; INLINE_BUFFER_MAX_BYTES + 16 * 1024];
    let payload_len = payload.len();
    let server_payload = payload.clone();

    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 1024];
        let _ = sock.read(&mut buf).await;
        let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {payload_len}\r\nConnection: close\r\n\r\n"
        );
        sock.write_all(header.as_bytes()).await.unwrap();
        sock.write_all(&server_payload).await.unwrap();
        let _ = sock.shutdown().await;
    });

    let transport = NtexHttpTransport::with_workers(1);
    let resp = transport
        .fetch(
            Url::parse(&format!("http://stream.cordis.invalid:{}/big", addr.port())).unwrap(),
            FetchInit {
                method: "GET".to_owned(),
                headers: HttpHeaders::new(),
                body: RequestBody::Empty,
                keep_alive: None,
                redirect: RedirectMode::Manual,
                max_redirects: None,
                connect_timeout: Some(2_000),
                headers_timeout: Some(2_000),
                body_timeout: None,
                signal: None,
                proxy: None,
                pinned_addrs: Some(vec![addr]),
                block_private_ips: false,
                allow_loopback: false,
                tls: None,
            },
            None,
        )
        .await
        .unwrap();
    let bytes = resp.bytes().await.unwrap();
    assert_eq!(bytes.len(), payload.len());
    assert_eq!(bytes.as_ref(), payload.as_slice());

    transport.close();
    server.await.unwrap();
}

#[tokio::test]
async fn block_private_ips_isolates_pool_and_fails_closed() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                loop {
                    let n = match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    let _ = n;
                    let resp =
                        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok";
                    if sock.write_all(resp.as_bytes()).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    let transport = NtexHttpTransport::with_workers(1);
    let loopback_url = Url::parse(&format!("http://127.0.0.1:{}/probe", addr.port())).unwrap();

    // 1. Unguarded keep-alive request populates `default_client`'s pool.
    let ok_resp = transport
        .fetch(
            loopback_url.clone(),
            FetchInit {
                method: "GET".to_owned(),
                headers: HttpHeaders::new(),
                body: RequestBody::Empty,
                keep_alive: Some(true),
                redirect: RedirectMode::Manual,
                max_redirects: None,
                connect_timeout: Some(2_000),
                headers_timeout: Some(2_000),
                body_timeout: None,
                signal: None,
                proxy: None,
                pinned_addrs: None,
                block_private_ips: false,
                allow_loopback: false,
                tls: None,
            },
            None,
        )
        .await
        .expect("unguarded loopback request must succeed");
    assert_eq!(ok_resp.text().await.unwrap(), "ok");

    // 2. Guarded request to the exact same URL must NOT reuse the unguarded keep-alive socket.
    for blocked_url in [
        loopback_url.clone(),
        Url::parse(&format!("http://localhost:{}/probe", addr.port())).unwrap(),
        Url::parse(&format!(
            "http://nonexistent.cordis.invalid:{}/probe",
            addr.port()
        ))
        .unwrap(),
    ] {
        let err = transport
            .fetch(
                blocked_url.clone(),
                FetchInit {
                    method: "GET".to_owned(),
                    headers: HttpHeaders::new(),
                    body: RequestBody::Empty,
                    keep_alive: Some(true),
                    redirect: RedirectMode::Manual,
                    max_redirects: None,
                    connect_timeout: Some(2_000),
                    headers_timeout: Some(2_000),
                    body_timeout: None,
                    signal: None,
                    proxy: None,
                    pinned_addrs: None,
                    block_private_ips: true,
                    allow_loopback: false,
                    tls: None,
                },
                None,
            )
            .await
            .expect_err("guarded request must fail closed");
        assert_eq!(
            err.code(),
            Some(HttpErrorCode::ConfigError),
            "expected ConfigError for {blocked_url}, got {err:?}"
        );
        assert!(
            err.message().contains(SSRF_BLOCKED_PREFIX),
            "expected SSRF error message for {blocked_url}, got: {}",
            err.message()
        );
    }

    // 3. Defense-in-depth: pinned private addr with block_private_ips=true also fails closed.
    let pinned_err = transport
        .fetch(
            Url::parse(&format!("http://example.com:{}/probe", addr.port())).unwrap(),
            FetchInit {
                method: "GET".to_owned(),
                headers: HttpHeaders::new(),
                body: RequestBody::Empty,
                keep_alive: None,
                redirect: RedirectMode::Manual,
                max_redirects: None,
                connect_timeout: Some(2_000),
                headers_timeout: Some(2_000),
                body_timeout: None,
                signal: None,
                proxy: None,
                pinned_addrs: Some(vec![addr]),
                block_private_ips: true,
                allow_loopback: false,
                tls: None,
            },
            None,
        )
        .await
        .expect_err("pinned private addr with block_private_ips=true must fail closed");
    assert_eq!(pinned_err.code(), Some(HttpErrorCode::ConfigError));
    assert!(pinned_err.message().contains(SSRF_BLOCKED_PREFIX));

    transport.close();
    server.abort();
}

#[tokio::test]
async fn websocket_pinned_addrs_and_block_private_ips() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen_host = Arc::new(Mutex::new(String::new()));
    let seen_host_srv = Arc::clone(&seen_host);
    let server = tokio::spawn(async move {
        let Ok((mut sock, _)) = listener.accept().await else {
            return;
        };
        let mut buf = [0u8; 4096];
        let Ok(n) = sock.read(&mut buf).await else {
            return;
        };
        let req = String::from_utf8_lossy(&buf[..n]);
        for line in req.lines() {
            if let Some((k, v)) = line.split_once(':')
                && k.eq_ignore_ascii_case("host")
            {
                *lock(&seen_host_srv) = v.trim().to_owned();
            }
        }
        // Reject upgrade with 403 after recording Host header so we prove TCP dial + Host preservation.
        let _ = sock
            .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await;
        let _ = sock.shutdown().await;
    });

    let transport = NtexHttpTransport::with_workers(1);

    // 1. Pinned WebSocket dials `addr` directly without DNS and preserves original Host header.
    let ws = transport
        .open_websocket(
            Url::parse(&format!("ws://ws-pin.cordis.invalid:{}/ws", addr.port())).unwrap(),
            WebSocketInit {
                timeout: Some(2_000),
                pinned_addrs: Some(vec![addr]),
                ..WebSocketInit::default()
            },
            None,
        )
        .unwrap();
    let _ = ws.ready().await;
    server.await.unwrap();
    assert_eq!(
        *lock(&seen_host),
        format!("ws-pin.cordis.invalid:{}", addr.port())
    );

    // 2. Guarded WebSocket rejects loopback and unresolvable domains fail-closed.
    for blocked_url in [
        format!("ws://127.0.0.1:{}/ws", addr.port()),
        format!("ws://localhost:{}/ws", addr.port()),
        format!("ws://nonexistent.cordis.invalid:{}/ws", addr.port()),
    ] {
        let ws_blocked = transport
            .open_websocket(
                Url::parse(&blocked_url).unwrap(),
                WebSocketInit {
                    timeout: Some(2_000),
                    block_private_ips: true,
                    ..WebSocketInit::default()
                },
                None,
            )
            .unwrap();
        let err = ws_blocked
            .ready()
            .await
            .expect_err("guarded WS must fail closed");
        assert_eq!(
            err.code(),
            Some(HttpErrorCode::ConfigError),
            "expected ConfigError for {blocked_url}, got {err:?}"
        );
        assert!(err.message().contains(SSRF_BLOCKED_PREFIX));
    }

    transport.close();
}

#![cfg(not(target_arch = "wasm32"))]

use std::io::{Cursor, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use cordis_core::{Context, EventOptions};
use cordis_fs::Fs;
use cordis_http::{
    FetchInit, Http, HttpConfig, HttpErrorCode, HttpFetchEvent, HttpHeaders, HttpTlsConfig,
    HttpTransport, NtexHttpTransport, ProxyDescriptor, RedirectMode, RequestBody, RequestConfig,
    SocksDnsMode, SocksProxyDescriptor, SocksVersion, WebSocketInit,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use url::Url;

const SSRF_PREFIX: &str = "SSRF blocked:";

// Test CA + leaf ECDSA P-256 certs for `sni-test.cordis.invalid` (valid 2020-2120).
const TEST_CA_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBbzCCARWgAwIBAgIBATAKBggqhkjOPQQDAjAeMRwwGgYDVQQDDBNDb3JkaXMg
VGVzdCBSb290IENBMCAXDTIwMDEwMTAwMDAwMFoYDzIxMjAwMTAxMDAwMDAwWjAe
MRwwGgYDVQQDDBNDb3JkaXMgVGVzdCBSb290IENBMFkwEwYHKoZIzj0CAQYIKoZI
zj0DAQcDQgAEXNoHfAqSfJEyb2zzBgQh2ylFrMzTKKmu6nlNe7q2Y3qgY4lx89Ap
qzItR4JjYHYSO4u0QTlniw795Dh4S1MCGqNCMEAwDwYDVR0TAQH/BAUwAwEB/zAO
BgNVHQ8BAf8EBAMCAQYwHQYDVR0OBBYEFOpN/drIQRKTcGLW5Qe26wKuvDneMAoG
CCqGSM49BAMCA0gAMEUCIHICXwNWIEohcGb3Wi7Bc6Y652X9JTrjWN8ztDoij2cZ
AiEAuRAv/GDXoYBLMYB15tH8wIt2aNP/Z1YEhfO87I/GZCo=
-----END CERTIFICATE-----";

const TEST_SNI_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBzTCCAXKgAwIBAgIBAjAKBggqhkjOPQQDAjAeMRwwGgYDVQQDDBNDb3JkaXMg
VGVzdCBSb290IENBMCAXDTIwMDEwMTAwMDAwMFoYDzIxMjAwMTAxMDAwMDAwWjAi
MSAwHgYDVQQDDBdzbmktdGVzdC5jb3JkaXMuaW52YWxpZDBZMBMGByqGSM49AgEG
CCqGSM49AwEHA0IABAsFY2FkplWeaqfw2dHyo983vxU1zvGFVvciFA7jJ6WH4ASl
ZiVJE9hBBPp3tFkRRZF9Q9So/G2zUTbvIsF+5tijgZowgZcwDAYDVR0TAQH/BAIw
ADAOBgNVHQ8BAf8EBAMCB4AwEwYDVR0lBAwwCgYIKwYBBQUHAwEwIgYDVR0RBBsw
GYIXc25pLXRlc3QuY29yZGlzLmludmFsaWQwHQYDVR0OBBYEFA05iMZuRXwA7c/l
olXIxV6wB+tMMB8GA1UdIwQYMBaAFOpN/drIQRKTcGLW5Qe26wKuvDneMAoGCCqG
SM49BAMCA0kAMEYCIQC55gm2bogiSvQQlXmZFmRSnKQt+NIWs7JR9Xc9sS4/owIh
AOYIRKaK32CmX4xuKe9DyQ5aUk43Qx3xEKPaveLTlL0g
-----END CERTIFICATE-----";

const TEST_SNI_KEY_PEM: &str = "\
-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIPHO/dvEwlExDKDK4yRnKyofPyEDy/zZ6LbSodAEC0w/oAoGCCqGSM49
AwEHoUQDQgAECwVjYWSmVZ5qp/DZ0fKj3ze/FTXO8YVW9yIUDuMnpYfgBKVmJUkT
2EEE+ne0WRFFkX1D1Kj8bbNRNu8iwX7m2A==
-----END EC PRIVATE KEY-----";

fn fetch_init_with_proxy(
    proxy: ProxyDescriptor,
    block_private_ips: bool,
    pinned_addrs: Option<Vec<SocketAddr>>,
) -> FetchInit {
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
        proxy: Some(proxy),
        pinned_addrs,
        block_private_ips,
        allow_loopback: false,
        tls: None,
    }
}

async fn spawn_mock_http_forward_proxy() -> (
    SocketAddr,
    Arc<AtomicUsize>,
    Arc<Mutex<Vec<(String, String)>>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let recorded = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
    let hits_srv = Arc::clone(&hits);
    let recorded_srv = Arc::clone(&recorded);

    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let hits_c = Arc::clone(&hits_srv);
            let rec_c = Arc::clone(&recorded_srv);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    let n = match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    hits_c.fetch_add(1, Ordering::SeqCst);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("").to_owned();
                    let host_hdr = req
                        .lines()
                        .find_map(|line| {
                            let (k, v) = line.split_once(':')?;
                            k.eq_ignore_ascii_case("host").then(|| v.trim().to_owned())
                        })
                        .unwrap_or_default();
                    rec_c
                        .lock()
                        .unwrap()
                        .push((first_line.clone(), host_hdr.clone()));
                    let body = format!("fwd|{first_line}|host={host_hdr}");
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    if sock.write_all(resp.as_bytes()).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    (addr, hits, recorded, handle)
}

async fn spawn_mock_http_connect_proxy() -> (
    SocketAddr,
    Arc<AtomicUsize>,
    Arc<Mutex<Vec<String>>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let authorities = Arc::new(Mutex::new(Vec::<String>::new()));
    let hits_srv = Arc::clone(&hits);
    let auth_srv = Arc::clone(&authorities);

    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut client, _)) = listener.accept().await else {
                break;
            };
            let hits_c = Arc::clone(&hits_srv);
            let auth_c = Arc::clone(&auth_srv);
            tokio::spawn(async move {
                hits_c.fetch_add(1, Ordering::SeqCst);
                let mut req_bytes = Vec::new();
                let mut byte = [0u8; 1];
                while !req_bytes.ends_with(b"\r\n\r\n") && req_bytes.len() < 8192 {
                    match client.read_exact(&mut byte).await {
                        Ok(_) => req_bytes.push(byte[0]),
                        Err(_) => return,
                    }
                }
                let head = String::from_utf8_lossy(&req_bytes);
                let target = head
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("")
                    .to_owned();
                auth_c.lock().unwrap().push(target.clone());

                let Ok(mut upstream) = TcpStream::connect(&target).await else {
                    let _ = client
                        .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                        .await;
                    return;
                };
                if client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await
                    .is_err()
                {
                    return;
                }
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });

    (addr, hits, authorities, handle)
}

async fn spawn_mock_socks5_proxy() -> (
    SocketAddr,
    Arc<AtomicUsize>,
    Arc<Mutex<Vec<String>>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let targets = Arc::new(Mutex::new(Vec::<String>::new()));
    let hits_srv = Arc::clone(&hits);
    let targets_srv = Arc::clone(&targets);

    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut client, _)) = listener.accept().await else {
                break;
            };
            let hits_c = Arc::clone(&hits_srv);
            let targets_c = Arc::clone(&targets_srv);
            tokio::spawn(async move {
                hits_c.fetch_add(1, Ordering::SeqCst);
                let mut hdr = [0u8; 2];
                if client.read_exact(&mut hdr).await.is_err() || hdr[0] != 0x05 {
                    return;
                }
                let mut methods = vec![0u8; usize::from(hdr[1])];
                if client.read_exact(&mut methods).await.is_err() {
                    return;
                }
                if client.write_all(&[0x05, 0x00]).await.is_err() {
                    return;
                }
                let mut req_hdr = [0u8; 4];
                if client.read_exact(&mut req_hdr).await.is_err() {
                    return;
                }
                let target_host = match req_hdr[3] {
                    0x01 => {
                        let mut octets = [0u8; 4];
                        if client.read_exact(&mut octets).await.is_err() {
                            return;
                        }
                        IpAddr::V4(Ipv4Addr::from(octets)).to_string()
                    }
                    0x03 => {
                        let mut len_b = [0u8; 1];
                        if client.read_exact(&mut len_b).await.is_err() {
                            return;
                        }
                        let mut dom = vec![0u8; usize::from(len_b[0])];
                        if client.read_exact(&mut dom).await.is_err() {
                            return;
                        }
                        String::from_utf8_lossy(&dom).into_owned()
                    }
                    0x04 => {
                        let mut octets = [0u8; 16];
                        if client.read_exact(&mut octets).await.is_err() {
                            return;
                        }
                        IpAddr::V6(Ipv6Addr::from(octets)).to_string()
                    }
                    _ => return,
                };
                let mut port_b = [0u8; 2];
                if client.read_exact(&mut port_b).await.is_err() {
                    return;
                }
                let port = u16::from_be_bytes(port_b);
                let target_str = format!("{target_host}:{port}");
                targets_c.lock().unwrap().push(target_str.clone());

                let Ok(mut upstream) = TcpStream::connect(&target_str).await else {
                    let _ = client
                        .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                        .await;
                    return;
                };
                if client
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                    .await
                    .is_err()
                {
                    return;
                }
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });

    (addr, hits, targets, handle)
}

#[tokio::test]
async fn http_forward_proxy_blocks_private_ips_pins_target_and_isolates_pool() {
    let (proxy_addr, proxy_hits, recorded, proxy_handle) = spawn_mock_http_forward_proxy().await;
    let proxy = ProxyDescriptor::Http {
        url: format!(
            "http://proxy_user:supersecret@127.0.0.1:{}",
            proxy_addr.port()
        ),
    };
    let transport = NtexHttpTransport::with_workers(1);

    // 1. Unguarded keep-alive request populates the unguarded forward proxy idle pool.
    let ok_resp = transport
        .fetch(
            Url::parse("http://127.0.0.1:8080/unguarded").unwrap(),
            fetch_init_with_proxy(proxy.clone(), false, None),
            None,
        )
        .await
        .expect("unguarded forward proxy request must succeed");
    assert_eq!(ok_resp.status, 200);
    assert_eq!(proxy_hits.load(Ordering::SeqCst), 1);

    // 2. Guarded requests fail closed before touching the proxy or reusing its idle socket,
    //    and never leak proxy credentials or internal IPs in sanitized errors.
    for blocked_url in [
        "http://127.0.0.1:8080/secret",
        "http://localhost:8080/secret",
        "http://[::127.0.0.1]:8080/secret",
        "http://[fec0::1]:8080/secret",
        "http://nonexistent.cordis.invalid:8080/secret",
    ] {
        let err = transport
            .fetch(
                Url::parse(blocked_url).unwrap(),
                fetch_init_with_proxy(proxy.clone(), true, None),
                None,
            )
            .await
            .expect_err("guarded forward proxy request must fail closed");
        assert_eq!(
            err.code(),
            Some(HttpErrorCode::ConfigError),
            "expected ConfigError for {blocked_url}, got {err:?}"
        );
        assert!(
            err.message().contains(SSRF_PREFIX),
            "expected SSRF prefix for {blocked_url}, got: {}",
            err.message()
        );
        assert!(
            !err.message().contains("supersecret"),
            "error must not leak proxy credentials: {}",
            err.message()
        );
        assert!(
            !err.message().contains("127.0.0.1") && !err.message().contains("fec0::1"),
            "error must not leak internal IPs: {}",
            err.message()
        );
    }

    // 3. Blocked pinned_addrs with block_private_ips=true fails closed before proxy dial.
    let pinned_private: SocketAddr = "127.0.0.1:8080".parse().unwrap();
    let pinned_err = transport
        .fetch(
            Url::parse("http://example.com:8080/secret").unwrap(),
            fetch_init_with_proxy(proxy.clone(), true, Some(vec![pinned_private])),
            None,
        )
        .await
        .expect_err("private pinned_addrs must fail closed on forward proxy");
    assert_eq!(pinned_err.code(), Some(HttpErrorCode::ConfigError));
    assert!(pinned_err.message().contains(SSRF_PREFIX));
    assert_eq!(
        proxy_hits.load(Ordering::SeqCst),
        1,
        "none of the blocked guarded requests may contact the forward proxy"
    );

    // 4. Pinned forward proxy request rewrites request-target authority to pinned IP literal
    //    while preserving the original Host header.
    let pin_target: SocketAddr = "127.0.0.1:9091".parse().unwrap();
    let pin_resp = transport
        .fetch(
            Url::parse("http://forward-pin.cordis.invalid:8080/probe?x=1").unwrap(),
            fetch_init_with_proxy(proxy, false, Some(vec![pin_target])),
            None,
        )
        .await
        .expect("pinned forward proxy request must succeed");
    assert_eq!(
        pin_resp.url, "http://forward-pin.cordis.invalid:8080/probe?x=1",
        "response URL must keep logical request URL"
    );
    let body = pin_resp.text().await.unwrap();
    assert_eq!(
        body,
        "fwd|GET http://127.0.0.1:9091/probe?x=1 HTTP/1.1|host=forward-pin.cordis.invalid:8080"
    );
    assert_eq!(recorded.lock().unwrap().len(), 2);

    transport.close();
    proxy_handle.abort();
}

#[tokio::test]
async fn http_connect_and_socks5_fail_closed_on_private_ips_and_blocked_pinned_addrs() {
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let target_handle = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = target_listener.accept().await else {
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

    let (connect_addr, connect_hits, _connect_auths, connect_handle) =
        spawn_mock_http_connect_proxy().await;
    let (socks_addr, socks_hits, _socks_targets, socks_handle) = spawn_mock_socks5_proxy().await;

    let http_connect_proxy = ProxyDescriptor::Http {
        url: format!(
            "http://connect_user:topsecret@127.0.0.1:{}",
            connect_addr.port()
        ),
    };
    let socks5_proxy = ProxyDescriptor::Socks(SocksProxyDescriptor {
        version: SocksVersion::V5,
        host: "127.0.0.1".to_owned(),
        port: socks_addr.port(),
        dns: SocksDnsMode::Remote,
        username: None,
        password: None,
        timeout: Some(2_000),
    });

    let transport = NtexHttpTransport::with_workers(1);

    // 1. Populate unguarded SOCKS5 keep-alive pool with a loopback request.
    let loopback_http = Url::parse(&format!("http://127.0.0.1:{}/ok", target_addr.port())).unwrap();
    let ok_resp = transport
        .fetch(
            loopback_http.clone(),
            fetch_init_with_proxy(socks5_proxy.clone(), false, None),
            None,
        )
        .await
        .expect("unguarded SOCKS5 loopback request must succeed");
    assert_eq!(ok_resp.text().await.unwrap(), "ok");
    assert_eq!(socks_hits.load(Ordering::SeqCst), 1);

    // 2. Guarded requests over BOTH HTTP CONNECT (https://) and SOCKS5 (http://) must fail closed
    //    without reusing unguarded keep-alive sockets or contacting the proxy.
    for blocked_url in [
        format!("https://127.0.0.1:{}/secret", target_addr.port()),
        format!("https://localhost:{}/secret", target_addr.port()),
        format!("https://[::127.0.0.1]:{}/secret", target_addr.port()),
        format!("https://[fec0::1]:{}/secret", target_addr.port()),
        format!(
            "https://nonexistent.cordis.invalid:{}/secret",
            target_addr.port()
        ),
    ] {
        let err = transport
            .fetch(
                Url::parse(&blocked_url).unwrap(),
                fetch_init_with_proxy(http_connect_proxy.clone(), true, None),
                None,
            )
            .await
            .expect_err("guarded HTTP CONNECT must fail closed");
        assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
        assert!(err.message().contains(SSRF_PREFIX));
        assert!(!err.message().contains("topsecret"));
        assert!(!err.message().contains("127.0.0.1") && !err.message().contains("fec0::1"));
    }
    assert_eq!(
        connect_hits.load(Ordering::SeqCst),
        0,
        "HTTP CONNECT proxy must not be contacted for blocked targets"
    );

    // Guarded SOCKS5 to the exact same URL as step 1 must NOT reuse the unguarded keep-alive socket.
    for blocked_url in [
        loopback_http.to_string(),
        format!("http://localhost:{}/secret", target_addr.port()),
        format!("http://[::127.0.0.1]:{}/secret", target_addr.port()),
        format!("http://[fec0::1]:{}/secret", target_addr.port()),
        format!(
            "http://nonexistent.cordis.invalid:{}/secret",
            target_addr.port()
        ),
    ] {
        let err = transport
            .fetch(
                Url::parse(&blocked_url).unwrap(),
                fetch_init_with_proxy(socks5_proxy.clone(), true, None),
                None,
            )
            .await
            .expect_err("guarded SOCKS5 must fail closed");
        assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
        assert!(err.message().contains(SSRF_PREFIX));
    }

    // 3. Blocked private pinned_addrs over HTTP CONNECT and SOCKS5 fail closed before dialing proxy.
    for (proxy, url) in [
        (
            http_connect_proxy,
            format!("https://example.com:{}/secret", target_addr.port()),
        ),
        (
            socks5_proxy,
            format!("http://example.com:{}/secret", target_addr.port()),
        ),
    ] {
        let err = transport
            .fetch(
                Url::parse(&url).unwrap(),
                fetch_init_with_proxy(proxy, true, Some(vec![target_addr])),
                None,
            )
            .await
            .expect_err("private pinned_addrs must fail closed over tunnel proxy");
        assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
        assert!(err.message().contains(SSRF_PREFIX));
    }
    assert_eq!(connect_hits.load(Ordering::SeqCst), 0);
    assert_eq!(socks_hits.load(Ordering::SeqCst), 1);

    transport.close();
    target_handle.abort();
    connect_handle.abort();
    socks_handle.abort();
}

#[tokio::test]
async fn proxied_websocket_fails_closed_and_honors_pinned_addrs() {
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let seen_host = Arc::new(Mutex::new(String::new()));
    let seen_host_srv = Arc::clone(&seen_host);
    let target_handle = tokio::spawn(async move {
        let Ok((mut sock, _)) = target_listener.accept().await else {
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
                *seen_host_srv.lock().unwrap() = v.trim().to_owned();
            }
        }
        let _ = sock
            .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await;
    });

    let (proxy_addr, proxy_hits, authorities, proxy_handle) = spawn_mock_http_connect_proxy().await;
    let proxy = ProxyDescriptor::Http {
        url: format!("http://127.0.0.1:{}", proxy_addr.port()),
    };
    let transport = NtexHttpTransport::with_workers(1);

    // 1. Guarded proxied WebSocket fails closed on loopback, IPv6 private, unresolvable, and pinned private.
    for blocked_url in [
        format!("ws://127.0.0.1:{}/ws", target_addr.port()),
        format!("ws://localhost:{}/ws", target_addr.port()),
        format!("ws://[::127.0.0.1]:{}/ws", target_addr.port()),
        format!("ws://[fec0::1]:{}/ws", target_addr.port()),
        format!("ws://nonexistent.cordis.invalid:{}/ws", target_addr.port()),
    ] {
        let ws = transport
            .open_websocket(
                Url::parse(&blocked_url).unwrap(),
                WebSocketInit {
                    timeout: Some(2_000),
                    proxy: Some(proxy.clone()),
                    block_private_ips: true,
                    ..WebSocketInit::default()
                },
                None,
            )
            .unwrap();
        let err = ws
            .ready()
            .await
            .expect_err("guarded proxied WS must fail closed");
        assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
        assert!(err.message().contains(SSRF_PREFIX));
    }

    let ws_pinned_private = transport
        .open_websocket(
            Url::parse(&format!("ws://example.com:{}/ws", target_addr.port())).unwrap(),
            WebSocketInit {
                timeout: Some(2_000),
                proxy: Some(proxy.clone()),
                pinned_addrs: Some(vec![target_addr]),
                block_private_ips: true,
                ..WebSocketInit::default()
            },
            None,
        )
        .unwrap();
    let err = ws_pinned_private
        .ready()
        .await
        .expect_err("private pinned WS must fail closed");
    assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
    assert!(err.message().contains(SSRF_PREFIX));
    assert_eq!(
        proxy_hits.load(Ordering::SeqCst),
        0,
        "blocked proxied WebSockets must never dial the proxy"
    );

    // 2. Pinned proxied WebSocket tunnels to pinned IP literal while preserving original Host header.
    let ws_pinned = transport
        .open_websocket(
            Url::parse(&format!(
                "ws://ws-proxy-pin.cordis.invalid:{}/ws",
                target_addr.port()
            ))
            .unwrap(),
            WebSocketInit {
                timeout: Some(2_000),
                proxy: Some(proxy),
                pinned_addrs: Some(vec![target_addr]),
                block_private_ips: false,
                ..WebSocketInit::default()
            },
            None,
        )
        .unwrap();
    let _ = ws_pinned.ready().await;
    target_handle.await.unwrap();

    assert_eq!(
        authorities.lock().unwrap().as_slice(),
        &[format!("127.0.0.1:{}", target_addr.port())]
    );
    assert_eq!(
        *seen_host.lock().unwrap(),
        format!("ws-proxy-pin.cordis.invalid:{}", target_addr.port())
    );

    transport.close();
    proxy_handle.abort();
}

#[tokio::test]
async fn proxied_https_preserves_sni_and_host_while_tunneling_to_pinned_ip() {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
    let mut cert_reader = Cursor::new(TEST_SNI_CERT_PEM.as_bytes());
    let certs: Vec<_> = CertificateDer::pem_reader_iter(&mut cert_reader)
        .map(|r| r.unwrap())
        .collect();
    let mut key_reader = Cursor::new(TEST_SNI_KEY_PEM.as_bytes());
    let key = PrivateKeyDer::from_pem_reader(&mut key_reader).expect("valid test private key");
    let server_cfg = Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap(),
    );

    let tls_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_addr = tls_listener.local_addr().unwrap();
    let observed_sni = Arc::new(Mutex::new(String::new()));
    let observed_host = Arc::new(Mutex::new(String::new()));
    let sni_srv = Arc::clone(&observed_sni);
    let host_srv = Arc::clone(&observed_host);

    let tls_handle = tokio::spawn(async move {
        let (tcp, _) = tls_listener.accept().await.unwrap();
        let std_tcp = tcp.into_std().unwrap();
        std_tcp.set_nonblocking(false).unwrap();
        tokio::task::spawn_blocking(move || {
            let mut conn = rustls::ServerConnection::new(server_cfg).unwrap();
            let mut tcp_ref = &std_tcp;
            let mut stream = rustls::Stream::new(&mut conn, &mut tcp_ref);
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            let host = req
                .lines()
                .find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    k.eq_ignore_ascii_case("host").then(|| v.trim().to_owned())
                })
                .unwrap_or_default();
            let sni = stream.conn.server_name().unwrap_or("").to_owned();
            *sni_srv.lock().unwrap() = sni.clone();
            *host_srv.lock().unwrap() = host.clone();
            let body = format!("sni={sni}|host={host}");
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(resp.as_bytes()).unwrap();
            stream.flush().unwrap();
        })
        .await
        .unwrap();
    });

    let (proxy_addr, _hits, authorities, proxy_handle) = spawn_mock_http_connect_proxy().await;
    let tls_cfg = HttpTlsConfig::new()
        .with_webpki_roots(false)
        .with_custom_ca_pem(TEST_CA_CERT_PEM.as_bytes());
    let transport = NtexHttpTransport::with_workers_proxy_cache_and_tls(1, 8, tls_cfg).unwrap();

    let resp = transport
        .fetch(
            Url::parse(&format!(
                "https://sni-test.cordis.invalid:{}/tls-check",
                tls_addr.port()
            ))
            .unwrap(),
            fetch_init_with_proxy(
                ProxyDescriptor::Http {
                    url: format!("http://127.0.0.1:{}", proxy_addr.port()),
                },
                false,
                Some(vec![tls_addr]),
            ),
            None,
        )
        .await
        .expect("proxied HTTPS with pinned IP must succeed");
    let body = resp.text().await.unwrap();
    tls_handle.await.unwrap();

    assert_eq!(
        authorities.lock().unwrap().as_slice(),
        &[format!("127.0.0.1:{}", tls_addr.port())],
        "HTTP CONNECT tunnel must target the pinned IP literal"
    );
    assert_eq!(*observed_sni.lock().unwrap(), "sni-test.cordis.invalid");
    assert_eq!(
        *observed_host.lock().unwrap(),
        format!("sni-test.cordis.invalid:{}", tls_addr.port())
    );
    assert_eq!(
        body,
        format!(
            "sni=sni-test.cordis.invalid|host=sni-test.cordis.invalid:{}",
            tls_addr.port()
        )
    );

    transport.close();
    proxy_handle.abort();
}

#[tokio::test]
async fn all_three_redirect_loops_reject_non_http_schemes() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let Ok(n) = sock.read(&mut buf).await else {
                    return;
                };
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let location = if path == "/to-file" {
                    "file:///etc/passwd"
                } else {
                    "ws://example.com/socket"
                };
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let transport = Arc::new(NtexHttpTransport::with_workers(1));

    for path in ["/to-file", "/to-ws"] {
        let url_str = format!("http://127.0.0.1:{}{path}", addr.port());

        // Loop 1: transport/fetch.rs redirect loop.
        let err1 = transport
            .fetch(
                Url::parse(&url_str).unwrap(),
                FetchInit {
                    method: "GET".to_owned(),
                    headers: HttpHeaders::new(),
                    body: RequestBody::Empty,
                    keep_alive: Some(false),
                    redirect: RedirectMode::Follow,
                    max_redirects: Some(5),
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
            .expect_err("transport/fetch.rs must reject non-http redirect");
        assert_eq!(err1.code(), Some(HttpErrorCode::RedirectError));
        assert!(
            err1.message().contains("unsupported redirect scheme"),
            "unexpected error: {}",
            err1.message()
        );

        // Loop 2: service/request.rs direct-bypass redirect loop (no custom http/fetch listener).
        let transport_dyn: Arc<dyn HttpTransport> = transport.clone();
        let ctx_direct = Context::new();
        let fs = Arc::new(Fs::new());
        let http_direct = Http::register_with(
            &ctx_direct,
            HttpConfig::default(),
            fs.clone(),
            Arc::clone(&transport_dyn),
        )
        .unwrap();
        let mut cfg = RequestConfig::new();
        cfg.redirect = RedirectMode::Follow;
        let err2 = http_direct
            .request(&url_str, cfg)
            .await
            .expect_err("service/request.rs direct loop must reject non-http redirect");
        assert_eq!(err2.code(), Some(HttpErrorCode::RedirectError));
        assert!(err2.message().contains("unsupported redirect scheme"));

        // Loop 3: service/request.rs cascade redirect loop (with custom http/fetch listener).
        let ctx_cascade = Context::new();
        let http_cascade =
            Http::register_with(&ctx_cascade, HttpConfig::default(), fs, transport_dyn).unwrap();
        let _guard = ctx_cascade.events().on_cascade_async::<HttpFetchEvent, _>(
            |_payload, next| Box::pin(async move { next().await }),
            EventOptions::default(),
        );
        let mut cfg_cascade = RequestConfig::new();
        cfg_cascade.redirect = RedirectMode::Follow;
        let err3 = http_cascade
            .request(&url_str, cfg_cascade)
            .await
            .expect_err("service/request.rs cascade loop must reject non-http redirect");
        assert_eq!(err3.code(), Some(HttpErrorCode::RedirectError));
        assert!(err3.message().contains("unsupported redirect scheme"));
    }

    transport.close();
    server.abort();
}

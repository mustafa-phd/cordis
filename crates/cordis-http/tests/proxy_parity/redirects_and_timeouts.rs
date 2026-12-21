use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use crate::validation_and_limits::spawn_raw_response_proxy;
use cordis_core::Context;
use cordis_http::{
    Http, HttpConfig, HttpTransport, NtexHttpTransport, ProxyConnector, ProxyDescriptor,
    RequestConfig, SocksDnsMode, SocksProxyDescriptor, SocksVersion, negotiate_http_connect,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[tokio::test]
async fn redirect_re_evaluates_no_proxy_on_every_hop() {
    let proxy_seen = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let proxy_seen_srv = Arc::clone(&proxy_seen);
    let direct_seen = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let direct_seen_srv = Arc::clone(&direct_seen);

    // Direct origin server (listed in `no_proxy`).
    let direct_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let direct_port = direct_listener.local_addr().unwrap().port();
    let direct_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = direct_listener.accept().await else {
                break;
            };
            let direct_seen_srv = Arc::clone(&direct_seen_srv);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let header_end = loop {
                    match sock.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            buf.extend_from_slice(&tmp[..n]);
                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                break pos;
                            }
                        }
                    }
                };
                let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
                let req_line = head.split("\r\n").next().unwrap_or("").to_string();
                direct_seen_srv.lock().unwrap().push(req_line.clone());

                let resp = if req_line.contains("/to-external") {
                    "HTTP/1.1 302 Found\r\nLocation: http://external.invalid/final\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_string()
                } else {
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 13\r\nConnection: close\r\n\r\ndirect-target"
                        .to_string()
                };
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    // Forward proxy server (handles non-bypassed hosts).
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = proxy_listener.local_addr().unwrap().port();
    let proxy_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = proxy_listener.accept().await else {
                break;
            };
            let proxy_seen_srv = Arc::clone(&proxy_seen_srv);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let header_end = loop {
                    match sock.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            buf.extend_from_slice(&tmp[..n]);
                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                break pos;
                            }
                        }
                    }
                };
                let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
                let req_line = head.split("\r\n").next().unwrap_or("").to_string();
                proxy_seen_srv.lock().unwrap().push(req_line.clone());

                let resp = if req_line.contains("/to-internal") {
                    format!(
                        "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{direct_port}/internal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    )
                } else {
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 14\r\nConnection: close\r\n\r\nproxied-target"
                        .to_string()
                };
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let ctx = Context::new();
    let http = Http::register(
        &ctx,
        HttpConfig {
            proxy_agent: Some(format!("http://127.0.0.1:{proxy_port}")),
            no_proxy: Some(vec![format!("127.0.0.1:{direct_port}")]),
            ..HttpConfig::default()
        },
    )
    .unwrap();

    // 1. Proxied request redirecting to a `no_proxy` host must bypass the proxy on hop 2.
    let res1 = http
        .get(
            "http://external.invalid/to-internal",
            RequestConfig::default(),
        )
        .await
        .unwrap()
        .into_text()
        .unwrap();
    assert_eq!(res1, "direct-target");

    // 2. Direct (`no_proxy`) request redirecting to a non-bypassed host must use the proxy on hop 2.
    let res2 = http
        .get(
            &format!("http://127.0.0.1:{direct_port}/to-external"),
            RequestConfig::default(),
        )
        .await
        .unwrap()
        .into_text()
        .unwrap();
    assert_eq!(res2, "proxied-target");

    let p_log = proxy_seen.lock().unwrap();
    assert_eq!(p_log.len(), 2);
    assert!(p_log[0].contains("http://external.invalid/to-internal"));
    assert!(p_log[1].contains("http://external.invalid/final"));

    let d_log = direct_seen.lock().unwrap();
    assert_eq!(d_log.len(), 2);
    assert!(d_log[0].contains("/internal"));
    assert!(d_log[1].contains("/to-external"));

    proxy_task.abort();
    direct_task.abort();
}

#[tokio::test]
async fn http_connect_enforces_line_and_header_bounds_and_rejects_premature_eof() {
    // 1. Normal 200 responses with CRLF and LF line endings still succeed.
    for (label, raw) in [
        (
            "normal CRLF response",
            b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: test\r\n\r\n".to_vec(),
        ),
        (
            "normal LF response",
            b"HTTP/1.1 200 Connection Established\nProxy-Agent: test\n\n".to_vec(),
        ),
    ] {
        let (port, task) = spawn_raw_response_proxy(raw).await;
        let connector = ProxyConnector::http_connect(&format!("http://127.0.0.1:{port}")).unwrap();
        let stream = connector.connect_tcp("example.invalid", 443).await;
        assert!(
            stream.is_ok(),
            "expected {label} to succeed via ProxyConnector, got {stream:?}"
        );

        let raw_stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let negotiated = negotiate_http_connect(raw_stream, None, "example.invalid", 443).await;
        assert!(
            negotiated.is_ok(),
            "expected {label} to succeed via negotiate_http_connect, got {negotiated:?}"
        );
        task.abort();
    }

    // 2. Oversized status line (> 8 KiB) -> InvalidData.
    let mut oversized_status = b"HTTP/1.1 200 ".to_vec();
    oversized_status.extend(std::iter::repeat_n(b'A', 9 * 1024));
    oversized_status.extend_from_slice(b"\r\n\r\n");

    // 3. Oversized single header line (> 8 KiB) -> InvalidData.
    let mut oversized_header = b"HTTP/1.1 200 Connection Established\r\nX-Pad: ".to_vec();
    oversized_header.extend(std::iter::repeat_n(b'B', 9 * 1024));
    oversized_header.extend_from_slice(b"\r\n\r\n");

    // 4. Excessive header count (> 128 headers, well below 64 KiB total) -> InvalidData.
    let mut too_many_headers = b"HTTP/1.1 200 Connection Established\r\n".to_vec();
    for i in 0..129 {
        too_many_headers.extend_from_slice(format!("X-H-{i}: 1\r\n").as_bytes());
    }
    too_many_headers.extend_from_slice(b"\r\n");

    // 5. Excessive total header bytes (> 64 KiB across <= 128 headers, each <= 8 KiB) -> InvalidData.
    let mut oversized_header_block = b"HTTP/1.1 200 Connection Established\r\n".to_vec();
    let pad_4k = "C".repeat(4 * 1024);
    for i in 0..17 {
        oversized_header_block.extend_from_slice(format!("X-Block-{i}: {pad_4k}\r\n").as_bytes());
    }
    oversized_header_block.extend_from_slice(b"\r\n");

    for (label, raw) in [
        ("oversized status line", oversized_status),
        ("oversized header line", oversized_header),
        ("excessive header count", too_many_headers),
        ("excessive total header bytes", oversized_header_block),
    ] {
        let (port, task) = spawn_raw_response_proxy(raw).await;
        let connector = ProxyConnector::http_connect(&format!("http://127.0.0.1:{port}")).unwrap();
        let err = connector
            .connect_tcp("example.invalid", 443)
            .await
            .unwrap_err();
        assert_eq!(
            err.kind(),
            io::ErrorKind::InvalidData,
            "expected InvalidData for {label} via ProxyConnector, got {err:?}"
        );

        let raw_stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let err = negotiate_http_connect(raw_stream, None, "example.invalid", 443)
            .await
            .unwrap_err();
        assert_eq!(
            err.kind(),
            io::ErrorKind::InvalidData,
            "expected InvalidData for {label} via negotiate_http_connect, got {err:?}"
        );
        task.abort();
    }

    // 6. Premature EOF before the blank terminator line -> UnexpectedEof.
    for (label, raw) in [
        (
            "EOF immediately after status line",
            b"HTTP/1.1 200 Connection Established\r\n".to_vec(),
        ),
        (
            "EOF mid-headers without blank line",
            b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: test\r\n".to_vec(),
        ),
    ] {
        let (port, task) = spawn_raw_response_proxy(raw).await;
        let connector = ProxyConnector::http_connect(&format!("http://127.0.0.1:{port}")).unwrap();
        let err = connector
            .connect_tcp("example.invalid", 443)
            .await
            .unwrap_err();
        assert_eq!(
            err.kind(),
            io::ErrorKind::UnexpectedEof,
            "expected UnexpectedEof for {label} via ProxyConnector, got {err:?}"
        );

        let raw_stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let err = negotiate_http_connect(raw_stream, None, "example.invalid", 443)
            .await
            .unwrap_err();
        assert_eq!(
            err.kind(),
            io::ErrorKind::UnexpectedEof,
            "expected UnexpectedEof for {label} via negotiate_http_connect, got {err:?}"
        );
        task.abort();
    }
}

#[tokio::test]
async fn proxy_connect_headers_and_body_timeouts_enforce_without_rebuilding_pool() {
    use cordis_http::HttpErrorCode;

    // 1. Stalled SOCKS5 proxy handshake triggers connect_timeout (HttpErrorCode::Timeout)
    let socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks_port = socks_listener.local_addr().unwrap().port();
    let socks_task = tokio::spawn(async move {
        loop {
            let Ok((sock, _)) = socks_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                // Accept TCP and stall forever during SOCKS5 handshake
                let _keep_open = sock;
                tokio::time::sleep(Duration::from_secs(5)).await;
            });
        }
    });

    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();
    let _socks_reg = http
        .proxy(&["socks5"], |url| {
            ProxyDescriptor::Socks(SocksProxyDescriptor {
                version: SocksVersion::V5,
                host: url.host_str().unwrap_or("127.0.0.1").to_owned(),
                port: url.port().unwrap_or(1080),
                dns: SocksDnsMode::Remote,
                username: None,
                password: None,
                timeout: Some(5000),
            })
        })
        .unwrap();

    let start = std::time::Instant::now();
    let err = http
        .request(
            "http://example.invalid/test",
            RequestConfig::new()
                .proxy_agent(format!("socks5://127.0.0.1:{socks_port}"))
                .connect_timeout(80),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::Timeout));
    assert_eq!(err.timeout_ms(), Some(80));
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "SOCKS connect_timeout took too long: {:?}",
        start.elapsed()
    );

    // 2. HTTP/1.1 forward-proxy enforces headers_timeout and body_timeout independently
    let fwd_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fwd_port = fwd_listener.local_addr().unwrap().port();
    let fwd_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = fwd_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = match sock.read(&mut buf).await {
                    Ok(n) if n > 0 => n,
                    _ => return,
                };
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.contains("/stall-headers") {
                    tokio::time::sleep(Duration::from_secs(3)).await;
                } else if req.contains("/stall-body") {
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 10\r\nConnection: keep-alive\r\n\r\nhello",
                        )
                        .await;
                    let _ = sock.flush().await;
                    tokio::time::sleep(Duration::from_secs(3)).await;
                }
            });
        }
    });

    let proxy_url = format!("http://127.0.0.1:{fwd_port}");

    // Forward proxy headers_timeout
    let start = std::time::Instant::now();
    let err = http
        .request(
            "http://upstream.invalid/stall-headers",
            RequestConfig::new()
                .proxy_agent(proxy_url.clone())
                .headers_timeout(80),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::Timeout));
    assert_eq!(err.timeout_ms(), Some(80));
    assert!(start.elapsed() < Duration::from_secs(1));

    // Forward proxy body_timeout
    let start = std::time::Instant::now();
    let resp = http
        .request(
            "http://upstream.invalid/stall-body",
            RequestConfig::new().proxy_agent(proxy_url).body_timeout(80),
        )
        .await
        .unwrap();
    assert_eq!(resp.status, 200);
    let err = resp.text().await.unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::Timeout));
    assert_eq!(err.timeout_ms(), Some(80));
    assert!(start.elapsed() < Duration::from_secs(1));

    socks_task.abort();
    fwd_task.abort();
}

#[tokio::test]
async fn multi_worker_transport_dispatches_round_robin_evicts_all_workers_and_joins_on_close() {
    let conn_count = Arc::new(AtomicUsize::new(0));
    let conn_srv = Arc::clone(&conn_count);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            conn_srv.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 2048];
                loop {
                    let header_end = loop {
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos;
                        }
                        match sock.read(&mut tmp).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&tmp[..n]),
                        }
                    };
                    buf.drain(..header_end + 4);
                    let resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok";
                    if sock.write_all(resp.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });

    let transport = Arc::new(NtexHttpTransport::with_workers(4));
    assert_eq!(transport.worker_count(), 4);

    let ctx = Context::new();
    let http = Http::register_with(
        &ctx,
        HttpConfig {
            proxy_agent: Some(format!("http://127.0.0.1:{port}")),
            ..HttpConfig::default()
        },
        Arc::new(cordis_fs::Fs::new()),
        transport.clone(),
    )
    .unwrap();

    // 4 sequential requests round-robin across all 4 workers -> 4 distinct cached proxy connections.
    for i in 0..4 {
        let body = http
            .get(
                &format!("http://example.invalid/w-{i}"),
                RequestConfig::default(),
            )
            .await
            .unwrap()
            .into_text()
            .unwrap();
        assert_eq!(body, "ok");
    }
    assert_eq!(
        conn_count.load(Ordering::SeqCst),
        4,
        "4 requests on 4-worker pool should populate all 4 workers via round-robin"
    );

    // 4 more sequential requests reuse the 4 per-worker cached keep-alive connections.
    for i in 0..4 {
        let body = http
            .get(
                &format!("http://example.invalid/reuse-{i}"),
                RequestConfig::default(),
            )
            .await
            .unwrap()
            .into_text()
            .unwrap();
        assert_eq!(body, "ok");
    }
    assert_eq!(
        conn_count.load(Ordering::SeqCst),
        4,
        "reused requests should not open new connections before eviction"
    );

    // Evict proxy across all 4 workers by registering and disposing a custom proxy override.
    let reg = http
        .proxy(&["http"], move |url| ProxyDescriptor::Http {
            url: url.as_str().to_owned(),
        })
        .unwrap();
    // Populate the new registration scope across all 4 workers.
    for i in 0..4 {
        let body = http
            .get(
                &format!("http://example.invalid/scoped-{i}"),
                RequestConfig::default(),
            )
            .await
            .unwrap()
            .into_text()
            .unwrap();
        assert_eq!(body, "ok");
    }
    let before_evict = conn_count.load(Ordering::SeqCst);
    assert_eq!(before_evict, 8);

    // Disposing `reg` broadcasts EvictProxy to every worker.
    reg.dispose_sync().unwrap();
    // Re-register and issue 4 requests -> must open 4 fresh connections (evicted from all workers).
    let _reg2 = http
        .proxy(&["http"], move |url| ProxyDescriptor::Http {
            url: url.as_str().to_owned(),
        })
        .unwrap();
    for i in 0..4 {
        let body = http
            .get(
                &format!("http://example.invalid/after-evict-{i}"),
                RequestConfig::default(),
            )
            .await
            .unwrap()
            .into_text()
            .unwrap();
        assert_eq!(body, "ok");
    }
    assert_eq!(conn_count.load(Ordering::SeqCst), before_evict + 4);

    // Cleanly close and join all 4 worker threads.
    transport.close();
    task.abort();
}

#[tokio::test]
async fn proxy_handshake_honors_caller_http_config_timeout_below_10s() {
    use cordis_http::HttpErrorCode;

    let stalled_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stalled_port = stalled_listener.local_addr().unwrap().port();
    let stalled_task = tokio::spawn(async move {
        loop {
            let Ok((sock, _)) = stalled_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let _keep_open = sock;
                tokio::time::sleep(Duration::from_secs(5)).await;
            });
        }
    });

    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();
    let _socks_reg = http
        .proxy(&["socks5"], |url| {
            ProxyDescriptor::Socks(SocksProxyDescriptor {
                version: SocksVersion::V5,
                host: url.host_str().unwrap_or("127.0.0.1").to_owned(),
                port: url.port().unwrap_or(1080),
                dns: SocksDnsMode::Remote,
                username: None,
                password: None,
                timeout: None,
            })
        })
        .unwrap();

    // 1. Stalled SOCKS5 proxy with descriptor timeout=None honors caller HttpConfig.timeout (120ms).
    let start = std::time::Instant::now();
    let err = http
        .request(
            "http://example.invalid/socks-timeout",
            RequestConfig::new()
                .proxy_agent(format!("socks5://127.0.0.1:{stalled_port}"))
                .timeout(120),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::Timeout));
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "SOCKS handshake did not honor caller timeout: {:?}",
        start.elapsed()
    );

    // 2. Stalled HTTP CONNECT proxy (ws:// target through HTTP proxy) honors caller HttpConfig.timeout (120ms).
    let start = std::time::Instant::now();
    let ws = http
        .ws(
            "ws://example.invalid/connect-timeout",
            Some(HttpConfig {
                proxy_agent: Some(format!("http://127.0.0.1:{stalled_port}")),
                timeout: Some(120),
                ..HttpConfig::default()
            }),
        )
        .unwrap();
    let err = ws
        .recv()
        .await
        .expect("expected timeout error")
        .unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::Timeout));
    assert_eq!(err.timeout_ms(), Some(120));
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "HTTP CONNECT handshake did not honor caller timeout: {:?}",
        start.elapsed()
    );

    stalled_task.abort();
}

#[tokio::test]
async fn tunneled_socks_fetch_rejects_invalid_headers_and_honors_keep_alive_false() {
    use cordis_http::HttpErrorCode;

    // Minimal SOCKS5 server that tunnels to a local HTTP echo server.
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_port = origin_listener.local_addr().unwrap().port();
    let origin_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = origin_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 2048];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match sock.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&tmp[..n]),
                    }
                }
                let head = String::from_utf8_lossy(&buf).into_owned();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    head.len(),
                    head
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks_port = socks_listener.local_addr().unwrap().port();
    let socks_task = tokio::spawn(async move {
        loop {
            let Ok((mut client, _)) = socks_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut greet = [0u8; 3];
                if client.read_exact(&mut greet).await.is_err() {
                    return;
                }
                let _ = client.write_all(&[0x05, 0x00]).await;
                let mut hdr = [0u8; 4];
                if client.read_exact(&mut hdr).await.is_err() {
                    return;
                }
                match hdr[3] {
                    0x01 => {
                        let mut skip = [0u8; 6];
                        let _ = client.read_exact(&mut skip).await;
                    }
                    0x03 => {
                        let mut len = [0u8; 1];
                        let _ = client.read_exact(&mut len).await;
                        let mut skip = vec![0u8; usize::from(len[0]) + 2];
                        let _ = client.read_exact(&mut skip).await;
                    }
                    _ => return,
                }
                let _ = client
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                    .await;
                if let Ok(mut upstream) = TcpStream::connect(("127.0.0.1", origin_port)).await {
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                }
            });
        }
    });

    let ctx = Context::new();
    let http = Http::register(
        &ctx,
        HttpConfig {
            keep_alive: Some(false),
            ..HttpConfig::default()
        },
    )
    .unwrap();
    let _socks_reg = http
        .proxy(&["socks5"], |url| {
            ProxyDescriptor::Socks(SocksProxyDescriptor {
                version: SocksVersion::V5,
                host: url.host_str().unwrap_or("127.0.0.1").to_owned(),
                port: url.port().unwrap_or(1080),
                dns: SocksDnsMode::Remote,
                username: None,
                password: None,
                timeout: None,
            })
        })
        .unwrap();

    // 1. Invalid header rejected with ConfigError over SOCKS tunnel.
    let bad_err = http
        .request(
            "http://example.invalid/bad-hdr",
            RequestConfig::new()
                .proxy_agent(format!("socks5://127.0.0.1:{socks_port}"))
                .header("X-Bad", "line1\r\nline2"),
        )
        .await
        .unwrap_err();
    assert_eq!(bad_err.code(), Some(HttpErrorCode::ConfigError));

    // 2. keep_alive: Some(false) emits Connection: close over SOCKS tunnel.
    let echoed = http
        .get(
            "http://example.invalid/keep-alive-false",
            RequestConfig::new().proxy_agent(format!("socks5://127.0.0.1:{socks_port}")),
        )
        .await
        .unwrap()
        .into_text()
        .unwrap();
    assert!(
        echoed.to_ascii_lowercase().contains("connection: close"),
        "expected Connection: close over SOCKS tunnel, got:\n{echoed}"
    );

    socks_task.abort();
    origin_task.abort();
}

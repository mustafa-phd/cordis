use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use cordis_core::Context;
use cordis_http::{
    HeaderPatch, Http, HttpConfig, RequestConfig, negotiate_http_connect, open_http_connect_stream,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[tokio::test]
async fn http_forward_proxy_rejects_crlf_nul_in_headers_and_method_without_tainting_pool() {
    let seen_wire = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let seen_srv = Arc::clone(&seen_wire);

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = proxy_listener.local_addr().unwrap().port();
    let proxy_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = proxy_listener.accept().await else {
                break;
            };
            let seen_srv = Arc::clone(&seen_srv);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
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
                    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
                    buf.drain(..header_end + 4);
                    seen_srv.lock().unwrap().push(head);

                    let resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok";
                    if sock.write_all(resp.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });

    let ctx = Context::new();
    let http = Http::register(
        &ctx,
        HttpConfig {
            proxy_agent: Some(format!("http://127.0.0.1:{proxy_port}")),
            ..HttpConfig::default()
        },
    )
    .unwrap();

    // Prime the pooled keep-alive forward-proxy connection with a valid request.
    let first = http
        .get("http://example.invalid/first", RequestConfig::default())
        .await
        .unwrap()
        .into_text()
        .unwrap();
    assert_eq!(first, "ok");

    // 1. CRLF request-smuggling payload in header value must be rejected before writing.
    let mut smuggle_cfg = RequestConfig::default();
    smuggle_cfg.config.headers = HeaderPatch::new().set(
        "x-test",
        "ok\r\nX-Injected: marker\r\n\r\nGET http://example.invalid/smuggled HTTP/1.1\r\nHost: example.invalid",
    );
    assert!(
        http.request("http://example.invalid/ping", smuggle_cfg)
            .await
            .is_err()
    );

    // 2. NUL and control bytes in header value must be rejected.
    let nul_val_cfg = RequestConfig::default().header("x-nul", "bad\0value");
    assert!(
        http.request("http://example.invalid/ping", nul_val_cfg)
            .await
            .is_err()
    );

    // 3. CRLF, NUL, and invalid token characters in header name must be rejected.
    for bad_name in ["X-Bad\r\nInjected", "X-Bad\0Name", "X-Bad Name", ""] {
        let bad_name_cfg = RequestConfig::default().header(bad_name, "value");
        assert!(
            http.request("http://example.invalid/ping", bad_name_cfg)
                .await
                .is_err(),
            "expected invalid header name {bad_name:?} to fail"
        );
    }

    // 4. CRLF, NUL, and whitespace in HTTP method must be rejected.
    for bad_method in [
        "GET http://example.invalid/smuggled HTTP/1.1\r\nX-Injected: 1",
        "GET\r\nX-Injected: 1",
        "GET\0",
        "BAD METHOD",
        "",
    ] {
        let bad_method_cfg = RequestConfig::default().method(bad_method);
        assert!(
            http.request("http://example.invalid/ping", bad_method_cfg)
                .await
                .is_err(),
            "expected invalid method {bad_method:?} to fail"
        );
    }

    // 5. Invalid custom Host header value must be rejected.
    let bad_host_cfg = RequestConfig::default().header("Host", "example.invalid/path");
    assert!(
        http.request("http://example.invalid/ping", bad_host_cfg)
            .await
            .is_err()
    );

    // Subsequent valid request still succeeds cleanly over the untainted pool.
    let second = http
        .get("http://example.invalid/second", RequestConfig::default())
        .await
        .unwrap()
        .into_text()
        .unwrap();
    assert_eq!(second, "ok");

    let wire = seen_wire.lock().unwrap();
    assert_eq!(
        wire.len(),
        2,
        "only the two valid requests should reach proxy"
    );
    for req in wire.iter() {
        assert!(!req.contains("X-Injected"));
        assert!(!req.contains("/smuggled"));
    }

    proxy_task.abort();
}

#[tokio::test]
async fn http_forward_proxy_strips_url_userinfo_from_request_line() {
    let seen_wire = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let seen_srv = Arc::clone(&seen_wire);

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = proxy_listener.local_addr().unwrap().port();
    let proxy_task = tokio::spawn(async move {
        let (mut sock, _) = proxy_listener.accept().await.unwrap();
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let header_end = loop {
            let n = sock.read(&mut tmp).await.unwrap();
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
        };
        let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
        seen_srv.lock().unwrap().push(head);
        let resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
        let _ = sock.write_all(resp.as_bytes()).await;
    });

    let ctx = Context::new();
    let http = Http::register(
        &ctx,
        HttpConfig {
            proxy_agent: Some(format!("http://127.0.0.1:{proxy_port}")),
            ..HttpConfig::default()
        },
    )
    .unwrap();

    let text = http
        .get(
            "http://secret_user:secret_pass@example.invalid/private?k=v",
            RequestConfig::default(),
        )
        .await
        .unwrap()
        .into_text()
        .unwrap();
    assert_eq!(text, "ok");

    let wire = seen_wire.lock().unwrap();
    assert_eq!(wire.len(), 1);
    let req_line = wire[0].split("\r\n").next().unwrap_or("");
    assert_eq!(req_line, "GET http://example.invalid/private?k=v HTTP/1.1");
    assert!(!wire[0].contains("secret_user"));
    assert!(!wire[0].contains("secret_pass"));

    proxy_task.abort();
}

#[tokio::test]
async fn http_connect_rejects_invalid_dest_host_and_proxy_auth_before_writing() {
    let bytes_received = Arc::new(AtomicUsize::new(0));
    let bytes_srv = Arc::clone(&bytes_received);

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = proxy_listener.local_addr().unwrap().port();
    let proxy_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = proxy_listener.accept().await else {
                break;
            };
            let bytes_srv = Arc::clone(&bytes_srv);
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                if let Ok(n) = sock.read(&mut buf).await {
                    bytes_srv.fetch_add(n, Ordering::SeqCst);
                }
            });
        }
    });

    // Reject CRLF/NUL/control bytes in proxy_auth via negotiate_http_connect.
    for bad_auth in [
        "Basic dGVzdA==\r\nX-Connect-Injected: marker",
        "Basic dGVzdA==\nX-Connect-Injected: marker",
        "Basic dGVzdA==\0nul",
        "Basic dGVzdA==\x7f",
    ] {
        let stream = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
        let err = negotiate_http_connect(stream, Some(bad_auth), "example.invalid", 443)
            .await
            .unwrap_err();
        assert_eq!(
            err.kind(),
            io::ErrorKind::InvalidInput,
            "expected InvalidInput for proxy_auth {bad_auth:?}"
        );
    }

    // Reject CRLF/NUL/whitespace/delimiters/empty in dest_host via negotiate_http_connect.
    for bad_host in [
        "",
        "[]",
        "example.invalid\r\nX-Injected: marker",
        "example.invalid\nX-Injected: marker",
        "example.invalid\0",
        "example.invalid extra",
        "example.invalid/path",
        "example.invalid?q=1",
        "example.invalid#frag",
        "user@example.invalid",
    ] {
        let stream = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
        let err = negotiate_http_connect(stream, None, bad_host, 443)
            .await
            .unwrap_err();
        assert_eq!(
            err.kind(),
            io::ErrorKind::InvalidInput,
            "expected InvalidInput for dest_host {bad_host:?}"
        );
    }

    // Also verify open_http_connect_stream fails fast with InvalidInput before connecting.
    let err = open_http_connect_stream(
        "127.0.0.1",
        proxy_port,
        Some("Basic dGVzdA==\r\nX-Connect-Injected: marker"),
        "example.invalid",
        443,
        Duration::from_secs(5),
    )
    .await
    .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

    let err = open_http_connect_stream(
        "127.0.0.1",
        proxy_port,
        None,
        "example.invalid\r\nX-Injected: 1",
        443,
        Duration::from_secs(5),
    )
    .await
    .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

    // Yield briefly so mock proxy read tasks observe EOF on all closed sockets.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        bytes_received.load(Ordering::SeqCst),
        0,
        "mock CONNECT proxy must receive zero bytes for invalid inputs"
    );

    proxy_task.abort();
}

pub(crate) async fn spawn_raw_response_proxy(
    raw_response: Vec<u8>,
) -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let payload = raw_response.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
                    match sock.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            buf.extend_from_slice(&tmp[..n]);
                            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                    }
                }
                let _ = sock.write_all(&payload).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    (port, task)
}

#[tokio::test]
async fn http_forward_proxy_rejects_oversized_content_length_and_chunked_sizes_without_aborting() {
    let cases: &[(&str, Vec<u8>)] = &[
        (
            "oversized Content-Length (1 TiB)",
            b"HTTP/1.1 200 OK\r\nContent-Length: 1099511627776\r\n\r\n".to_vec(),
        ),
        (
            "oversized chunked size (0x10000000000)",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10000000000\r\n".to_vec(),
        ),
        (
            "cumulative chunked body exceeding 16 MiB",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10\r\n0123456789abcdef\r\n1000000\r\n"
                .to_vec(),
        ),
    ];

    for (label, raw) in cases {
        let (port, task) = spawn_raw_response_proxy(raw.clone()).await;
        let ctx = Context::new();
        let http = Http::register(
            &ctx,
            HttpConfig {
                proxy_agent: Some(format!("http://127.0.0.1:{port}")),
                ..HttpConfig::default()
            },
        )
        .unwrap();

        let res = async {
            let resp = http
                .request("http://example.invalid/test", RequestConfig::default())
                .await?;
            resp.bytes().await
        }
        .await;
        assert!(res.is_err(), "expected {label} to return Err(HttpError)");
        task.abort();
    }
}

#[tokio::test]
async fn http_forward_proxy_rejects_oversized_close_delimited_body() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        let Ok((mut sock, _)) = listener.accept().await else {
            return;
        };
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        loop {
            match sock.read(&mut tmp).await {
                Ok(0) | Err(_) => return,
                Ok(n) => {
                    buf.extend_from_slice(&tmp[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
            }
        }
        if sock
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\r\n")
            .await
            .is_err()
        {
            return;
        }
        let chunk = vec![b'a'; 64 * 1024];
        // Write 16 MiB + 64 KiB without Content-Length or Transfer-Encoding.
        for _ in 0..257 {
            if sock.write_all(&chunk).await.is_err() {
                break;
            }
        }
    });

    let ctx = Context::new();
    let http = Http::register(
        &ctx,
        HttpConfig {
            proxy_agent: Some(format!("http://127.0.0.1:{port}")),
            ..HttpConfig::default()
        },
    )
    .unwrap();

    let res = async {
        let resp = http
            .request("http://example.invalid/stream", RequestConfig::default())
            .await?;
        resp.bytes().await
    }
    .await;
    assert!(
        res.is_err(),
        "expected oversized close-delimited body to fail"
    );
    task.abort();
}

#[tokio::test]
async fn http_forward_proxy_rejects_conflicting_content_length_oversized_headers_and_truncation() {
    let oversized_header_line = format!(
        "HTTP/1.1 200 OK\r\nX-Big: {}\r\nContent-Length: 2\r\n\r\nok",
        "x".repeat(9 * 1024)
    )
    .into_bytes();

    let oversized_status_line = format!(
        "HTTP/1.1 200 {}\r\nContent-Length: 2\r\n\r\nok",
        "O".repeat(9 * 1024)
    )
    .into_bytes();

    let mut too_many_headers = String::from("HTTP/1.1 200 OK\r\n");
    for i in 0..129 {
        too_many_headers.push_str(&format!("X-H-{i}: v\r\n"));
    }
    too_many_headers.push_str("\r\n");

    let mut oversized_header_block = String::from("HTTP/1.1 200 OK\r\n");
    let val_5k = "v".repeat(5 * 1024);
    for i in 0..16 {
        oversized_header_block.push_str(&format!("X-Block-{i}: {val_5k}\r\n"));
    }
    oversized_header_block.push_str("\r\n");

    let cases: &[(&str, Vec<u8>)] = &[
        (
            "conflicting duplicate Content-Length headers",
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 5\r\n\r\nhello".to_vec(),
        ),
        (
            "conflicting comma-separated Content-Length header",
            b"HTTP/1.1 200 OK\r\nContent-Length: 2, 5\r\n\r\nhello".to_vec(),
        ),
        ("oversized header line", oversized_header_line),
        ("oversized status line", oversized_status_line),
        (
            "oversized header count (>128)",
            too_many_headers.into_bytes(),
        ),
        (
            "oversized total header block (>64 KiB)",
            oversized_header_block.into_bytes(),
        ),
        (
            "truncated Content-Length body",
            b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nshort".to_vec(),
        ),
        (
            "truncated chunked body",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10\r\nshort".to_vec(),
        ),
    ];

    for (label, raw) in cases {
        let (port, task) = spawn_raw_response_proxy(raw.clone()).await;
        let ctx = Context::new();
        let http = Http::register(
            &ctx,
            HttpConfig {
                proxy_agent: Some(format!("http://127.0.0.1:{port}")),
                ..HttpConfig::default()
            },
        )
        .unwrap();

        let res = async {
            let resp = http
                .request("http://example.invalid/check", RequestConfig::default())
                .await?;
            resp.bytes().await
        }
        .await;
        assert!(res.is_err(), "expected {label} to return Err(HttpError)");
        task.abort();
    }
}

#[tokio::test]
async fn http_forward_proxy_valid_chunked_and_pool_recovery_after_rejected_response() {
    let conn_count = Arc::new(AtomicUsize::new(0));
    let conn_srv = Arc::clone(&conn_count);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let idx = conn_srv.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let mut req_on_conn = 0usize;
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
                    req_on_conn += 1;

                    let resp: &[u8] = if idx == 0 && req_on_conn == 1 {
                        // First request: valid keep-alive chunked response with extension & trailer.
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nX-Trailer: done\r\n\r\n"
                    } else if idx == 0 && req_on_conn == 2 {
                        // Second request reuses connection 0 and receives a malicious oversized response.
                        b"HTTP/1.1 200 OK\r\nContent-Length: 1099511627776\r\nConnection: keep-alive\r\n\r\ngarbage"
                    } else {
                        // Third request must arrive on a fresh connection (idx >= 1).
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 9\r\nConnection: close\r\n\r\nrecovered"
                    };
                    if sock.write_all(resp).await.is_err() {
                        return;
                    }
                }
            });
        }
    });

    let ctx = Context::new();
    let http = Http::register_with(
        &ctx,
        HttpConfig {
            proxy_agent: Some(format!("http://127.0.0.1:{port}")),
            ..HttpConfig::default()
        },
        Arc::new(cordis_fs::Fs::new()),
        Arc::new(cordis_http::NtexHttpTransport::with_workers(1)),
    )
    .unwrap();

    let first = http
        .get("http://example.invalid/chunked", RequestConfig::default())
        .await
        .unwrap()
        .into_text()
        .unwrap();
    assert_eq!(first, "hello world");

    let second = http
        .get("http://example.invalid/bad", RequestConfig::default())
        .await;
    assert!(second.is_err());

    let third = http
        .get("http://example.invalid/good", RequestConfig::default())
        .await
        .unwrap()
        .into_text()
        .unwrap();
    assert_eq!(third, "recovered");
    assert_eq!(
        conn_count.load(Ordering::SeqCst),
        2,
        "rejected response must not return the desynchronized socket to fwd.idle"
    );

    task.abort();
}

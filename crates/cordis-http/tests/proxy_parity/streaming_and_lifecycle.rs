use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use cordis_core::Context;
use cordis_http::{
    AbortController, Http, HttpConfig, RequestBody, RequestConfig, SocksDnsMode,
    SocksProxyDescriptor, SocksVersion, negotiate_socks4, open_socks_stream,
};
use futures_util::stream::StreamExt;
use percent_encoding::percent_decode_str;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Barrier, oneshot};
use url::Url;

#[tokio::test]
async fn http_forward_proxy_honors_abort_signal_without_pooling_aborted_stream() {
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
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                if idx == 0 {
                    // Hang first connection until client aborts.
                    tokio::time::sleep(Duration::from_secs(30)).await;
                } else {
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                }
            });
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

    let controller = AbortController::new();
    let controller_clone = controller.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(30)).await;
        controller_clone.abort("user cancelled");
    });

    let err = http
        .get(
            "http://example.invalid/slow",
            RequestConfig::default().signal(controller.signal()),
        )
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("user cancelled"),
        "expected abort reason in error, got: {err}"
    );

    let ok = http
        .get("http://example.invalid/fast", RequestConfig::default())
        .await
        .unwrap()
        .into_text()
        .unwrap();
    assert_eq!(ok, "ok");
    assert_eq!(conn_count.load(Ordering::SeqCst), 2);

    task.abort();
}

#[tokio::test]
async fn socks4_and_socks4a_reject_embedded_nul_bytes_before_writing() {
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

    let descriptor_from_url = |raw_url: &str| {
        let parsed = Url::parse(raw_url).unwrap();
        let dns = match parsed.scheme() {
            "socks4" => SocksDnsMode::Local,
            "socks4a" => SocksDnsMode::Remote,
            other => panic!("unexpected scheme: {other}"),
        };
        let username = if parsed.username().is_empty() {
            None
        } else {
            Some(
                percent_decode_str(parsed.username())
                    .decode_utf8_lossy()
                    .into_owned(),
            )
        };
        SocksProxyDescriptor {
            version: SocksVersion::V4,
            host: parsed.host_str().unwrap().to_owned(),
            port: parsed.port().unwrap(),
            dns,
            username,
            password: None,
            timeout: None,
        }
    };

    // 1. SOCKS4a username with %00 NUL injection must fail with InvalidInput before writing.
    let socks4a_nul_user = descriptor_from_url(&format!(
        "socks4a://user%00injected.invalid@127.0.0.1:{proxy_port}"
    ));
    let err = open_socks_stream(
        &socks4a_nul_user,
        "intended.invalid",
        80,
        Duration::from_secs(3),
    )
    .await
    .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

    let mut stream = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
    let err = negotiate_socks4(&mut stream, &socks4a_nul_user, "intended.invalid", 80)
        .await
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

    // 2. SOCKS4 (local DNS) username with %00 trailing bytes must fail with InvalidInput before writing.
    let socks4_nul_user =
        descriptor_from_url(&format!("socks4://user%00trailing@127.0.0.1:{proxy_port}"));
    let err = open_socks_stream(&socks4_nul_user, "127.0.0.1", 80, Duration::from_secs(3))
        .await
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

    let mut stream = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
    let err = negotiate_socks4(&mut stream, &socks4_nul_user, "127.0.0.1", 80)
        .await
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

    // 3. NUL-containing dest_host must fail with InvalidInput for both SOCKS4 and SOCKS4a.
    for dns in [SocksDnsMode::Local, SocksDnsMode::Remote] {
        let clean_proxy = SocksProxyDescriptor {
            version: SocksVersion::V4,
            host: "127.0.0.1".into(),
            port: proxy_port,
            dns,
            username: Some("valid".into()),
            password: None,
            timeout: None,
        };
        for bad_host in ["intended.invalid\0injected", "127.0.0.1\0", "\0"] {
            let err = open_socks_stream(&clean_proxy, bad_host, 80, Duration::from_secs(3))
                .await
                .unwrap_err();
            assert_eq!(
                err.kind(),
                io::ErrorKind::InvalidInput,
                "expected InvalidInput for dest_host {bad_host:?} ({dns:?})"
            );

            let mut stream = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
            let err = negotiate_socks4(&mut stream, &clean_proxy, bad_host, 80)
                .await
                .unwrap_err();
            assert_eq!(
                err.kind(),
                io::ErrorKind::InvalidInput,
                "expected InvalidInput in negotiate_socks4 for dest_host {bad_host:?} ({dns:?})"
            );
        }
    }

    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        bytes_received.load(Ordering::SeqCst),
        0,
        "mock SOCKS4/4a proxy must receive zero bytes for NUL-containing inputs"
    );

    proxy_task.abort();
}

#[tokio::test]
async fn http_forward_proxy_streams_upload_chunks_incrementally_before_stream_ends() {
    let (first_chunk_seen_tx, first_chunk_seen_rx) = oneshot::channel::<()>();
    let first_chunk_seen_tx = Arc::new(std::sync::Mutex::new(Some(first_chunk_seen_tx)));
    let received_headers = Arc::new(std::sync::Mutex::new(String::new()));
    let received_body = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    let hdr_srv = Arc::clone(&received_headers);
    let body_srv = Arc::clone(&received_body);
    let gate_srv = Arc::clone(&first_chunk_seen_tx);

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
        *hdr_srv.lock().unwrap() = head;
        buf.drain(..header_end + 4);

        // Incrementally decode HTTP/1.1 chunked upload and signal after receiving the first chunk.
        let mut decoded = Vec::new();
        loop {
            while !buf.windows(2).any(|w| w == b"\r\n") {
                let n = sock.read(&mut tmp).await.unwrap();
                assert!(n > 0, "unexpected EOF before chunk size");
                buf.extend_from_slice(&tmp[..n]);
            }
            let line_end = buf.windows(2).position(|w| w == b"\r\n").unwrap();
            let size_hex = String::from_utf8_lossy(&buf[..line_end]).trim().to_string();
            buf.drain(..line_end + 2);
            let chunk_len = usize::from_str_radix(&size_hex, 16).unwrap();
            if chunk_len == 0 {
                while !buf.windows(2).any(|w| w == b"\r\n") {
                    let n = sock.read(&mut tmp).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                break;
            }
            while buf.len() < chunk_len + 2 {
                let n = sock.read(&mut tmp).await.unwrap();
                assert!(n > 0, "unexpected EOF in chunk data");
                buf.extend_from_slice(&tmp[..n]);
            }
            decoded.extend_from_slice(&buf[..chunk_len]);
            assert_eq!(&buf[chunk_len..chunk_len + 2], b"\r\n");
            buf.drain(..chunk_len + 2);

            if let Some(tx) = gate_srv.lock().unwrap().take() {
                let _ = tx.send(());
            }
        }

        *body_srv.lock().unwrap() = decoded.clone();
        let resp_body = format!("uploaded:{}", decoded.len());
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            resp_body.len(),
            resp_body
        );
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

    // Producer yields chunk 1 immediately, then waits until the proxy confirms receipt of chunk 1
    // before yielding chunk 2. If the client buffered the stream, this would deadlock/time out.
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, cordis_http::HttpError>>(4);
    tokio::spawn(async move {
        tx.send(Ok(Bytes::from_static(b"chunk-one-")))
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(3), first_chunk_seen_rx)
            .await
            .expect("proxy must receive first chunk before stream finishes")
            .unwrap();
        tx.send(Ok(Bytes::from_static(b"chunk-two"))).await.unwrap();
    });
    let body_stream =
        futures_util::stream::unfold(
            rx,
            |mut r| async move { r.recv().await.map(|item| (item, r)) },
        );

    let text = http
        .post(
            "http://example.invalid/upload",
            RequestBody::stream(body_stream),
            RequestConfig::default(),
        )
        .await
        .unwrap()
        .into_text()
        .unwrap();
    assert_eq!(text, "uploaded:19");
    assert_eq!(*received_body.lock().unwrap(), b"chunk-one-chunk-two");
    let hdr = received_headers.lock().unwrap();
    assert!(
        hdr.to_ascii_lowercase()
            .contains("transfer-encoding: chunked"),
        "expected chunked transfer encoding, got:\n{hdr}"
    );

    proxy_task.abort();
}

#[tokio::test]
async fn http_forward_proxy_pools_16_concurrent_keep_alive_sockets_across_waves() {
    const WAVE_SIZE: usize = 16;
    let conn_count = Arc::new(AtomicUsize::new(0));
    let conn_srv = Arc::clone(&conn_count);
    let wave1_barrier = Arc::new(Barrier::new(WAVE_SIZE));
    let barrier_srv = Arc::clone(&wave1_barrier);
    let req_counter = Arc::new(AtomicUsize::new(0));
    let req_srv = Arc::clone(&req_counter);

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = proxy_listener.local_addr().unwrap().port();
    let proxy_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = proxy_listener.accept().await else {
                break;
            };
            conn_srv.fetch_add(1, Ordering::SeqCst);
            let barrier_srv = Arc::clone(&barrier_srv);
            let req_srv = Arc::clone(&req_srv);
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
                    buf.drain(..header_end + 4);
                    let req_idx = req_srv.fetch_add(1, Ordering::SeqCst);
                    if req_idx < WAVE_SIZE {
                        // Hold all 16 wave-1 requests open simultaneously so 16 sockets are created.
                        barrier_srv.wait().await;
                    }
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

    // Wave 1: 16 concurrent requests open 16 keep-alive connections and return them to the pool.
    let mut wave1 = Vec::with_capacity(WAVE_SIZE);
    for i in 0..WAVE_SIZE {
        let h = http.clone();
        wave1.push(tokio::spawn(async move {
            h.get(
                &format!("http://example.invalid/w1/{i}"),
                RequestConfig::default(),
            )
            .await
            .unwrap()
            .into_text()
            .unwrap()
        }));
    }
    for task in wave1 {
        assert_eq!(task.await.unwrap(), "ok");
    }
    let conns_after_wave1 = conn_count.load(Ordering::SeqCst);
    assert_eq!(conns_after_wave1, WAVE_SIZE);

    // Wave 2: 16 concurrent requests must reuse all 16 pooled keep-alive sockets (0 new TCP connects).
    let mut wave2 = Vec::with_capacity(WAVE_SIZE);
    for i in 0..WAVE_SIZE {
        let h = http.clone();
        wave2.push(tokio::spawn(async move {
            h.get(
                &format!("http://example.invalid/w2/{i}"),
                RequestConfig::default(),
            )
            .await
            .unwrap()
            .into_text()
            .unwrap()
        }));
    }
    for task in wave2 {
        assert_eq!(task.await.unwrap(), "ok");
    }
    assert_eq!(
        conn_count.load(Ordering::SeqCst),
        conns_after_wave1,
        "wave 2 of 16 concurrent requests must open zero new TCP connections"
    );

    proxy_task.abort();
}

#[tokio::test]
async fn http_forward_proxy_streams_sse_incrementally_before_server_closes() {
    let (release_second_tx, release_second_rx) = oneshot::channel::<()>();
    let release_second_rx = Arc::new(tokio::sync::Mutex::new(Some(release_second_rx)));

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = proxy_listener.local_addr().unwrap().port();
    let proxy_task = tokio::spawn(async move {
        let (mut sock, _) = proxy_listener.accept().await.unwrap();
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        loop {
            let n = sock.read(&mut tmp).await.unwrap();
            buf.extend_from_slice(&tmp[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }

        // Send response headers + first SSE chunk, then wait until the client confirms receipt.
        let head_and_chunk1 = concat!(
            "HTTP/1.1 200 OK\r\n",
            "Content-Type: text/event-stream\r\n",
            "Transfer-Encoding: chunked\r\n",
            "Connection: keep-alive\r\n\r\n",
            "d\r\ndata: first\n\n\r\n"
        );
        sock.write_all(head_and_chunk1.as_bytes()).await.unwrap();
        sock.flush().await.unwrap();

        if let Some(rx) = release_second_rx.lock().await.take() {
            let _ = rx.await;
        }

        let chunk2_and_end = "e\r\ndata: second\n\n\r\n0\r\n\r\n";
        let _ = sock.write_all(chunk2_and_end.as_bytes()).await;
        let _ = sock.flush().await;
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

    // Headers must resolve immediately before the server sends the second chunk or closes.
    let resp = tokio::time::timeout(
        Duration::from_secs(3),
        http.request("http://example.invalid/events", RequestConfig::default()),
    )
    .await
    .expect("proxied SSE headers must resolve before body completes")
    .unwrap();
    assert_eq!(resp.status, 200);

    let mut events = resp.event_stream();
    let first = tokio::time::timeout(Duration::from_secs(3), events.next())
        .await
        .expect("first SSE event must arrive before server sends second chunk")
        .unwrap()
        .unwrap();
    assert_eq!(first.data, "first");

    // Now let the server emit the second SSE chunk and terminate the stream.
    let _ = release_second_tx.send(());

    let second = tokio::time::timeout(Duration::from_secs(3), events.next())
        .await
        .expect("second SSE event must arrive")
        .unwrap()
        .unwrap();
    assert_eq!(second.data, "second");
    assert!(events.next().await.is_none());

    proxy_task.abort();
}

#[tokio::test]
async fn http_forward_proxy_abort_and_early_drop_close_dirty_socket_without_pooling() {
    let conn_count = Arc::new(AtomicUsize::new(0));
    let conn_srv = Arc::clone(&conn_count);
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = proxy_listener.local_addr().unwrap().port();
    let proxy_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = proxy_listener.accept().await else {
                break;
            };
            let idx = conn_srv.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
                    let n = match sock.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&tmp[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                if idx < 2 {
                    // Send headers + 1 chunk, then stall indefinitely (mid-stream).
                    let partial = concat!(
                        "HTTP/1.1 200 OK\r\n",
                        "Content-Type: text/plain\r\n",
                        "Transfer-Encoding: chunked\r\n",
                        "Connection: keep-alive\r\n\r\n",
                        "5\r\nhello\r\n"
                    );
                    let _ = sock.write_all(partial.as_bytes()).await;
                    let _ = sock.flush().await;
                    tokio::time::sleep(Duration::from_secs(30)).await;
                } else {
                    let resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\nConnection: close\r\n\r\nclean";
                    let _ = sock.write_all(resp.as_bytes()).await;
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

    // Case 1: Abort mid-stream with no timeout configured (timeout_ms = None).
    let ctrl = AbortController::new();
    let resp1 = http
        .request(
            "http://example.invalid/stall-abort",
            RequestConfig::default().signal(ctrl.signal()),
        )
        .await
        .unwrap();
    let mut stream1 = resp1.stream();
    let c1 = stream1.next().await.unwrap().unwrap();
    assert_eq!(&c1[..], b"hello");

    let ctrl_bg = ctrl.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(25)).await;
        ctrl_bg.abort("stream aborted");
    });
    let err1 = tokio::time::timeout(Duration::from_secs(2), stream1.next())
        .await
        .expect("abort must unblock stalled proxied body read promptly")
        .unwrap()
        .unwrap_err();
    assert!(err1.to_string().contains("stream aborted"));

    // Case 2: Drop consumer stream mid-response -> socket must be closed, not pooled.
    let resp2 = http
        .request(
            "http://example.invalid/early-drop",
            RequestConfig::default().timeout(10_000),
        )
        .await
        .unwrap();
    {
        let mut stream2 = resp2.stream();
        let c2 = stream2.next().await.unwrap().unwrap();
        assert_eq!(&c2[..], b"hello");
        // Drop `stream2` before reading the rest of the chunked response.
    }

    // Subsequent request must open a fresh connection (idx == 2), not reuse dirty sockets.
    let ok = http
        .get("http://example.invalid/clean", RequestConfig::default())
        .await
        .unwrap()
        .into_text()
        .unwrap();
    assert_eq!(ok, "clean");
    assert_eq!(conn_count.load(Ordering::SeqCst), 3);

    proxy_task.abort();
}

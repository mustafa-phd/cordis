#![cfg(not(target_arch = "wasm32"))]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use cordis_core::Context;
use cordis_http::{AbortController, Http, HttpConfig, HttpErrorCode, RequestConfig, RetryConfig};
use futures_util::StreamExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn read_http_request_head(sock: &mut tokio::net::TcpStream) -> Option<String> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 2048];
    loop {
        let n = sock.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            return Some(String::from_utf8_lossy(&buf).into_owned());
        }
    }
}

#[tokio::test]
async fn repeated_http_requests_with_shared_signal_leave_zero_listeners() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let retry_hits = Arc::new(AtomicUsize::new(0));
    let retry_hits_server = Arc::clone(&retry_hits);

    let server = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let retry_hits_conn = Arc::clone(&retry_hits_server);
            tokio::spawn(async move {
                loop {
                    let Some(req) = read_http_request_head(&mut sock).await else {
                        return;
                    };
                    let first_line = req.lines().next().unwrap_or("");
                    let path = first_line.split_whitespace().nth(1).unwrap_or("/");
                    match path {
                        "/ok" => {
                            let body = b"ok";
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                                body.len()
                            );
                            let _ = sock.write_all(resp.as_bytes()).await;
                            let _ = sock.write_all(body).await;
                        }
                        "/retry" => {
                            let hit = retry_hits_conn.fetch_add(1, Ordering::SeqCst);
                            if hit < 2 {
                                let _ = sock
                                    .write_all(
                                        b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nretry",
                                    )
                                    .await;
                            } else {
                                let _ = sock
                                    .write_all(
                                        b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: keep-alive\r\n\r\nrecovered",
                                    )
                                    .await;
                            }
                        }
                        "/stream" => {
                            let _ = sock
                                .write_all(
                                    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\npart1\r\n5\r\npart2\r\n0\r\n\r\n",
                                )
                                .await;
                            return;
                        }
                        _ => {
                            let _ = sock
                                .write_all(
                                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                )
                                .await;
                            return;
                        }
                    }
                }
            });
        }
    });

    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();
    let shared_ctrl = AbortController::new();
    let shared_sig = shared_ctrl.signal();

    // 1. Repeated requests WITHOUT config.timeout reuse the caller signal directly (0 listeners).
    for _ in 0..20 {
        let resp = http
            .request(
                &format!("http://{addr}/ok"),
                RequestConfig {
                    signal: Some(shared_sig.clone()),
                    ..RequestConfig::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(resp.text().await.unwrap(), "ok");
        assert_eq!(shared_sig.listener_count(), 0);
    }

    // 2. Repeated requests WITH config.timeout register a scoped listener and clean up immediately.
    for _ in 0..20 {
        let resp = http
            .request(
                &format!("http://{addr}/ok"),
                RequestConfig {
                    signal: Some(shared_sig.clone()),
                    config: HttpConfig {
                        timeout: Some(5_000),
                        ..HttpConfig::default()
                    },
                    ..RequestConfig::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(resp.text().await.unwrap(), "ok");
        assert_eq!(shared_sig.listener_count(), 0);
    }

    // 3. Retried requests (503 -> 503 -> 200) with config.timeout leave 0 lingering listeners.
    let retry_resp = http
        .request(
            &format!("http://{addr}/retry"),
            RequestConfig {
                signal: Some(shared_sig.clone()),
                config: HttpConfig {
                    timeout: Some(5_000),
                    retry: Some(RetryConfig {
                        max_retries: Some(3),
                        delay: Some(1),
                        max_delay: Some(5),
                        backoff_factor: Some(1.0),
                        jitter: Some(false),
                        ..RetryConfig::default()
                    }),
                    ..HttpConfig::default()
                },
                ..RequestConfig::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(retry_resp.text().await.unwrap(), "recovered");
    assert_eq!(retry_hits.load(Ordering::SeqCst), 3);
    assert_eq!(shared_sig.listener_count(), 0);

    // 4. Streaming body with config.timeout holds the subscription until stream completion.
    let stream_resp = http
        .request(
            &format!("http://{addr}/stream"),
            RequestConfig {
                signal: Some(shared_sig.clone()),
                config: HttpConfig {
                    timeout: Some(5_000),
                    ..HttpConfig::default()
                },
                ..RequestConfig::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(shared_sig.listener_count(), 1);
    let body = stream_resp.text().await.unwrap();
    assert_eq!(body, "part1part2");
    assert_eq!(shared_sig.listener_count(), 0);

    // 5. Streaming body dropped/cancelled early unregisters immediately.
    let dropped_resp = http
        .request(
            &format!("http://{addr}/stream"),
            RequestConfig {
                signal: Some(shared_sig.clone()),
                config: HttpConfig {
                    timeout: Some(5_000),
                    ..HttpConfig::default()
                },
                ..RequestConfig::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(shared_sig.listener_count(), 1);
    dropped_resp.cancel();
    assert_eq!(shared_sig.listener_count(), 0);

    server.abort();
}

#[tokio::test]
async fn aborting_caller_signal_cancels_active_streaming_body_promptly() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let Some(_req) = read_http_request_head(&mut sock).await else {
                    return;
                };
                // Send headers + first chunk, then stall for 10s so abort must interrupt promptly.
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n7\r\nchunk-1\r\n",
                    )
                    .await;
                let _ = sock.flush().await;
                tokio::time::sleep(Duration::from_secs(10)).await;
            });
        }
    });

    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();

    for timeout in [None, Some(10_000)] {
        let ctrl = AbortController::new();
        let sig = ctrl.signal();

        let resp = http
            .request(
                &format!("http://{addr}/sse"),
                RequestConfig {
                    signal: Some(sig.clone()),
                    config: HttpConfig {
                        timeout,
                        ..HttpConfig::default()
                    },
                    ..RequestConfig::default()
                },
            )
            .await
            .unwrap();

        let expected_listeners = usize::from(timeout.is_some());
        assert_eq!(sig.listener_count(), expected_listeners);

        let mut stream = resp.stream();
        let first = stream.next().await.unwrap().unwrap();
        assert_eq!(&first[..], b"chunk-1");

        let ctrl_abort = ctrl.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            ctrl_abort.abort("stream-cancelled");
        });

        let started = Instant::now();
        let second = stream.next().await;
        let elapsed = started.elapsed();

        let err = second
            .expect("stream should yield abort error")
            .expect_err("second chunk must fail with abort");
        assert_eq!(err.code(), Some(HttpErrorCode::Aborted));
        assert!(
            elapsed < Duration::from_secs(2),
            "streaming abort should cancel promptly (timeout={timeout:?}, elapsed={elapsed:?})"
        );
        drop(stream);
        assert_eq!(sig.listener_count(), 0);
    }

    server.abort();
}

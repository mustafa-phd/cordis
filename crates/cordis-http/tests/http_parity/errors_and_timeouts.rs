use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use cordis_core::Context;
use cordis_http::{
    Http, HttpConfig, HttpErrorCode, HttpFetchEvent, ProxyDescriptor, RedirectMode, RequestConfig,
    ResponseType, RetryConfig,
};

use crate::harness::spawn_http_server;

#[tokio::test]
async fn deterministic_config_decode_and_redirect_errors_perform_zero_retries() {
    let server_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&server_hits);
    let (base, server) = spawn_http_server(move |_, path, _, _| {
        let hits = Arc::clone(&hits_clone);
        async move {
            hits.fetch_add(1, Ordering::SeqCst);
            if path == "/redirect-creds" {
                return (
                    302,
                    vec![(
                        "Location".into(),
                        "http://redir_user:redir_pass@example.com:8080/next".into(),
                    )],
                    Vec::new(),
                );
            }
            if path == "/redirect-invalid" {
                return (
                    302,
                    vec![(
                        "Location".into(),
                        "http://bad_user:bad_pass@bad host:99999/next".into(),
                    )],
                    Vec::new(),
                );
            }
            (
                200,
                vec![("Content-Type".into(), "application/json".into())],
                b"{not-valid-json".to_vec(),
            )
        }
    })
    .await;

    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();
    let retry_cfg = RetryConfig {
        max_retries: Some(3),
        delay: Some(10),
        backoff_factor: Some(1.0),
        max_delay: Some(50),
        jitter: None,
        status_codes: None,
        methods: None,
    };

    // Count `http/fetch` invocations to verify 0 retries at the transport boundary.
    let fetch_attempts = Arc::new(AtomicUsize::new(0));
    let attempts_clone = Arc::clone(&fetch_attempts);
    let _hook = ctx
        .events()
        .on_cascade_async::<HttpFetchEvent, _>(
            move |_payload, next| {
                let attempts = Arc::clone(&attempts_clone);
                Box::pin(async move {
                    attempts.fetch_add(1, Ordering::SeqCst);
                    next().await
                })
            },
            cordis_core::EventOptions::default(),
        )
        .unwrap();

    // 1. Invalid HTTP proxy descriptor -> ConfigError, 1 attempt (0 retries)
    let _bad_http_proxy = http
        .proxy(&["badhttp"], |_| ProxyDescriptor::Http {
            url: "not a valid proxy url".to_owned(),
        })
        .unwrap();
    fetch_attempts.store(0, Ordering::SeqCst);
    let err = http
        .request(
            &format!("{base}/ok"),
            RequestConfig::default()
                .proxy_agent("badhttp://127.0.0.1:8080")
                .retry(retry_cfg.clone()),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
    assert_eq!(fetch_attempts.load(Ordering::SeqCst), 1);

    // 2. Unsupported custom proxy descriptor -> ConfigError, 1 attempt (0 retries)
    let _custom_proxy = http
        .proxy(&["ftpproxy"], |_| ProxyDescriptor::Custom {
            kind: "ftp".to_owned(),
            fields: Default::default(),
        })
        .unwrap();
    fetch_attempts.store(0, Ordering::SeqCst);
    let err = http
        .request(
            &format!("{base}/ok"),
            RequestConfig::default()
                .proxy_agent("ftpproxy://127.0.0.1:2121")
                .retry(retry_cfg.clone()),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
    assert_eq!(fetch_attempts.load(Ordering::SeqCst), 1);

    // 3. Invalid HTTP method -> ConfigError, 1 attempt (0 retries)
    fetch_attempts.store(0, Ordering::SeqCst);
    let err = http
        .request(
            &format!("{base}/ok"),
            RequestConfig::default()
                .method("BAD METHOD")
                .retry(retry_cfg.clone()),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
    assert_eq!(fetch_attempts.load(Ordering::SeqCst), 1);

    // 4. RedirectMode::Error -> RedirectError, 1 attempt (0 retries), credentials redacted
    fetch_attempts.store(0, Ordering::SeqCst);
    server_hits.store(0, Ordering::SeqCst);
    let mut redir_err_cfg = RequestConfig::default().retry(retry_cfg.clone());
    redir_err_cfg.redirect = RedirectMode::Error;
    let err = http
        .request(&format!("{base}/redirect-creds"), redir_err_cfg)
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::RedirectError));
    assert_eq!(fetch_attempts.load(Ordering::SeqCst), 1);
    assert_eq!(server_hits.load(Ordering::SeqCst), 1);
    assert!(!err.to_string().contains("redir_user"));
    assert!(!err.to_string().contains("redir_pass"));
    assert!(err.to_string().contains("http://example.com:8080/next"));

    // 5. Invalid Location header in RedirectMode::Follow -> RedirectError, 1 attempt (0 retries), credentials redacted
    fetch_attempts.store(0, Ordering::SeqCst);
    server_hits.store(0, Ordering::SeqCst);
    let err = http
        .request(
            &format!("{base}/redirect-invalid"),
            RequestConfig::default().retry(retry_cfg.clone()),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::RedirectError));
    assert_eq!(fetch_attempts.load(Ordering::SeqCst), 1);
    assert_eq!(server_hits.load(Ordering::SeqCst), 1);
    assert!(!err.to_string().contains("bad_user"));
    assert!(!err.to_string().contains("bad_pass"));
    assert!(err.to_string().contains("http://bad host:99999/next"));

    // 6. JSON decode failure -> DecodeError, 1 attempt (0 retries)
    fetch_attempts.store(0, Ordering::SeqCst);
    server_hits.store(0, Ordering::SeqCst);
    let err = http
        .get(
            &format!("{base}/bad-json"),
            RequestConfig::default()
                .response_type(ResponseType::Json)
                .retry(retry_cfg.clone()),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::DecodeError));
    assert_eq!(fetch_attempts.load(Ordering::SeqCst), 1);
    assert_eq!(server_hits.load(Ordering::SeqCst), 1);
    assert!(err.meta().cause.is_some());

    // 7. Unknown custom responseType -> ConfigError, 1 attempt (0 retries)
    fetch_attempts.store(0, Ordering::SeqCst);
    server_hits.store(0, Ordering::SeqCst);
    let err = http
        .get(
            &format!("{base}/bad-json"),
            RequestConfig::default()
                .response_type(ResponseType::Custom("unknown_decoder".into()))
                .retry(retry_cfg),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
    assert_eq!(fetch_attempts.load(Ordering::SeqCst), 1);
    assert_eq!(server_hits.load(Ordering::SeqCst), 1);

    server.abort();
}

#[tokio::test]
async fn credential_redaction_in_proxy_errors_and_response_urls() {
    let (base, server) = spawn_http_server(|_, path, _, _| async move {
        if path == "/empty" {
            return (204, vec![], Vec::new());
        }
        (
            200,
            vec![("Content-Type".into(), "text/plain".into())],
            b"ok".to_vec(),
        )
    })
    .await;

    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();

    // 1. Malformed proxyAgent URL -> ConfigError with credentials stripped
    let err = http
        .request(
            &format!("{base}/ok"),
            RequestConfig::default().proxy_agent("http://proxy_u:proxy_p@bad host:99999"),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
    assert!(!err.to_string().contains("proxy_u"));
    assert!(!err.to_string().contains("proxy_p"));
    assert!(err.to_string().contains("http://bad host:99999"));

    // 2. Unregistered proxy scheme with credentials -> ConfigError with credentials stripped
    let err = http
        .request(
            &format!("{base}/ok"),
            RequestConfig::default().proxy_agent("unknown://proxy_u:proxy_p@127.0.0.1:8080"),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
    assert!(!err.to_string().contains("proxy_u"));
    assert!(!err.to_string().contains("proxy_p"));
    assert!(err.to_string().contains("unknown://127.0.0.1:8080"));

    // 3. Direct request HttpResponse.url must strip embedded URL credentials
    let direct_url_with_creds = base.replace("http://", "http://alice:direct_secret@") + "/ok";
    let resp = http
        .request(&direct_url_with_creds, RequestConfig::default())
        .await
        .unwrap();
    assert_eq!(resp.status, 200);
    assert!(!resp.url.contains("alice"));
    assert!(!resp.url.contains("direct_secret"));
    assert_eq!(resp.url, format!("{base}/ok"));

    // 4. HTTP forward-proxy HttpResponse.url (both body and empty 204 responses) must strip credentials
    let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let proxy_task = tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        for _ in 0..2 {
            let (mut sock, _) = proxy_listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let n = sock.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            if req.contains("/empty") {
                sock.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                    .await
                    .unwrap();
            } else {
                sock.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                )
                .await
                .unwrap();
            }
        }
    });

    let proxy_url = format!("http://puser:ppass@127.0.0.1:{}", proxy_addr.port());
    let fwd_body_resp = http
        .request(
            "http://bob:fwd_secret@example.test/data",
            RequestConfig::default().proxy_agent(proxy_url.clone()),
        )
        .await
        .unwrap();
    assert_eq!(fwd_body_resp.status, 200);
    assert!(!fwd_body_resp.url.contains("bob"));
    assert!(!fwd_body_resp.url.contains("fwd_secret"));
    assert_eq!(fwd_body_resp.url, "http://example.test/data");
    assert_eq!(fwd_body_resp.text().await.unwrap(), "ok");

    let fwd_empty_resp = http
        .request(
            "http://bob:fwd_secret@example.test/empty",
            RequestConfig::default().proxy_agent(proxy_url),
        )
        .await
        .unwrap();
    assert_eq!(fwd_empty_resp.status, 204);
    assert!(!fwd_empty_resp.url.contains("bob"));
    assert!(!fwd_empty_resp.url.contains("fwd_secret"));
    assert_eq!(fwd_empty_resp.url, "http://example.test/empty");

    proxy_task.await.unwrap();
    server.abort();
}

#[tokio::test]
async fn body_timeout_triggers_on_stalled_body_resets_on_chunks_and_can_be_disabled() {
    use futures_util::StreamExt;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = match sock.read(&mut buf).await {
                    Ok(n) if n > 0 => n,
                    _ => return,
                };
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");

                match path {
                    "/stall-body" => {
                        let _ = sock
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n",
                            )
                            .await;
                        let _ = sock.flush().await;
                        tokio::time::sleep(Duration::from_secs(3)).await;
                    }
                    "/active-chunks" => {
                        let _ = sock
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                        for part in ["a", "b", "c", "d"] {
                            tokio::time::sleep(Duration::from_millis(60)).await;
                            let frame = format!("{:x}\r\n{part}\r\n", part.len());
                            if sock.write_all(frame.as_bytes()).await.is_err() {
                                return;
                            }
                            let _ = sock.flush().await;
                        }
                        let _ = sock.write_all(b"0\r\n\r\n").await;
                        let _ = sock.flush().await;
                    }
                    "/slow-once" => {
                        let _ = sock
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                        let _ = sock.flush().await;
                        tokio::time::sleep(Duration::from_millis(160)).await;
                        let _ = sock.write_all(b"2\r\nok\r\n0\r\n\r\n").await;
                        let _ = sock.flush().await;
                    }
                    _ => {
                        let _ = sock
                            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                            .await;
                    }
                }
            });
        }
    });

    let base = format!("http://127.0.0.1:{}", addr.port());
    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();

    // 1. Stalled body triggers HttpErrorCode::Timeout on .text()
    let start = std::time::Instant::now();
    let resp = http
        .request(
            &format!("{base}/stall-body"),
            RequestConfig::new().body_timeout(80),
        )
        .await
        .unwrap();
    assert_eq!(resp.status, 200);
    let err = resp.text().await.unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::Timeout));
    assert_eq!(err.timeout_ms(), Some(80));
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "body_timeout took too long: {:?}",
        start.elapsed()
    );

    // 2. Stalled body triggers HttpErrorCode::Timeout on .bytes()
    let resp = http
        .request(
            &format!("{base}/stall-body"),
            RequestConfig::new().body_timeout(80),
        )
        .await
        .unwrap();
    let err = resp.bytes().await.unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::Timeout));
    assert_eq!(err.timeout_ms(), Some(80));

    // 3. Stalled body triggers HttpErrorCode::Timeout on streaming reads after first chunk
    let resp = http
        .request(
            &format!("{base}/stall-body"),
            RequestConfig::new().body_timeout(80),
        )
        .await
        .unwrap();
    let mut stream = resp.stream();
    let first = stream.next().await.unwrap().unwrap();
    assert_eq!(&first[..], b"hello");
    let second_err = stream.next().await.unwrap().unwrap_err();
    assert_eq!(second_err.code(), Some(HttpErrorCode::Timeout));
    assert_eq!(second_err.timeout_ms(), Some(80));

    // 4. Active chunk transfers reset the idle body_timeout timer (total ~240ms > 180ms timeout)
    let resp = http
        .request(
            &format!("{base}/active-chunks"),
            RequestConfig::new().body_timeout(180),
        )
        .await
        .unwrap();
    assert_eq!(resp.text().await.unwrap(), "abcd");

    // 5. body_timeout: Some(0) and None disable idle body timeouts
    let resp_zero = http
        .request(
            &format!("{base}/slow-once"),
            RequestConfig::new().body_timeout(0),
        )
        .await
        .unwrap();
    assert_eq!(resp_zero.text().await.unwrap(), "ok");

    let resp_none = http
        .request(&format!("{base}/slow-once"), RequestConfig::new())
        .await
        .unwrap();
    assert_eq!(resp_none.text().await.unwrap(), "ok");

    server.abort();
}

#[tokio::test]
async fn headers_timeout_and_connect_timeout_enforce_independently() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = match sock.read(&mut buf).await {
                    Ok(n) if n > 0 => n,
                    _ => return,
                };
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                if path == "/slow-headers" {
                    tokio::time::sleep(Duration::from_millis(140)).await;
                } else if path == "/stall-headers" {
                    tokio::time::sleep(Duration::from_secs(3)).await;
                }
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            });
        }
    });

    let base = format!("http://127.0.0.1:{}", addr.port());
    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();

    // 1. Stalled response headers trigger HttpErrorCode::Timeout within headers_timeout
    let start = std::time::Instant::now();
    let err = http
        .request(
            &format!("{base}/stall-headers"),
            RequestConfig::new()
                .connect_timeout(1000)
                .headers_timeout(80),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::Timeout));
    assert_eq!(err.timeout_ms(), Some(80));
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "headers_timeout took too long: {:?}",
        start.elapsed()
    );

    // 2. connect_timeout (60ms) does NOT prematurely abort headers that arrive in 140ms (< 1000ms headers_timeout)
    let resp = http
        .request(
            &format!("{base}/slow-headers"),
            RequestConfig::new()
                .connect_timeout(60)
                .headers_timeout(1000),
        )
        .await
        .unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(resp.text().await.unwrap(), "ok");

    server.abort();
}

#[tokio::test]
async fn configurable_redirect_mode_and_max_redirects_including_zero() {
    let (base, server) = spawn_http_server(|_, path, _, _| async move {
        match path.as_str() {
            "/hop0" => (302, vec![("Location".into(), "/hop1".into())], vec![]),
            "/hop1" => (302, vec![("Location".into(), "/hop2".into())], vec![]),
            "/hop2" => (302, vec![("Location".into(), "/final".into())], vec![]),
            "/final" => (
                200,
                vec![("Content-Type".into(), "text/plain".into())],
                b"reached-final".to_vec(),
            ),
            _ => (404, vec![], b"not found".to_vec()),
        }
    })
    .await;

    let ctx = Context::new();
    let http = Http::register(
        &ctx,
        HttpConfig {
            redirect: Some(RedirectMode::Manual),
            max_redirects: Some(2),
            ..HttpConfig::default()
        },
    )
    .unwrap();

    // 1. RequestConfig::new() inherits HttpConfig::redirect = Manual
    let manual_resp = http
        .request(&format!("{base}/hop0"), RequestConfig::new())
        .await
        .unwrap();
    assert_eq!(manual_resp.status, 302);
    assert_eq!(manual_resp.headers.get("location"), Some("/hop1"));

    // 2. RequestConfig::redirect(Follow) overrides client-wide Manual, but hits HttpConfig::max_redirects = 2 on 3-hop chain
    let too_many = http
        .request(
            &format!("{base}/hop0"),
            RequestConfig::new().redirect(RedirectMode::Follow),
        )
        .await
        .unwrap_err();
    assert_eq!(too_many.code(), Some(HttpErrorCode::RedirectError));

    // 3. 2-hop chain (/hop1 -> /hop2 -> /final) succeeds with HttpConfig::max_redirects = 2
    let two_hops = http
        .request(
            &format!("{base}/hop1"),
            RequestConfig::new().redirect(RedirectMode::Follow),
        )
        .await
        .unwrap();
    assert_eq!(two_hops.status, 200);
    assert_eq!(two_hops.text().await.unwrap(), "reached-final");

    // 4. RequestConfig::max_redirects(3) overrides client-wide limit of 2 and reaches /final
    let three_hops = http
        .request(
            &format!("{base}/hop0"),
            RequestConfig::new()
                .redirect(RedirectMode::Follow)
                .max_redirects(3),
        )
        .await
        .unwrap();
    assert_eq!(three_hops.status, 200);
    assert_eq!(three_hops.text().await.unwrap(), "reached-final");

    // 5. RequestConfig::max_redirects(0) rejects the very first redirect hop
    let zero_hops = http
        .request(
            &format!("{base}/hop2"),
            RequestConfig::new()
                .redirect(RedirectMode::Follow)
                .max_redirects(0),
        )
        .await
        .unwrap_err();
    assert_eq!(zero_hops.code(), Some(HttpErrorCode::RedirectError));

    // 6. RequestConfig::redirect(Error) overrides client-wide Manual
    let err_mode = http
        .request(
            &format!("{base}/hop0"),
            RequestConfig::new().redirect(RedirectMode::Error),
        )
        .await
        .unwrap_err();
    assert_eq!(err_mode.code(), Some(HttpErrorCode::RedirectError));

    server.abort();
}

#[tokio::test]
async fn cascade_redirect_clears_pinned_addrs_on_port_change_and_keeps_on_same_host_port() {
    use std::net::SocketAddr;

    let target_hits = Arc::new(AtomicUsize::new(0));
    let target_hits_clone = Arc::clone(&target_hits);
    let (target_base, target_server) = spawn_http_server(move |_, path, _, _| {
        let hits = Arc::clone(&target_hits_clone);
        async move {
            hits.fetch_add(1, Ordering::SeqCst);
            if path == "/target" {
                return (
                    200,
                    vec![("Content-Type".into(), "text/plain".into())],
                    b"from-target".to_vec(),
                );
            }
            (404, vec![], b"target-not-found".to_vec())
        }
    })
    .await;

    let origin_final_hits = Arc::new(AtomicUsize::new(0));
    let origin_final_hits_clone = Arc::clone(&origin_final_hits);
    let target_redirect_url = format!("{target_base}/target");
    let (origin_base, origin_server) = spawn_http_server(move |_, path, _, _| {
        let final_hits = Arc::clone(&origin_final_hits_clone);
        let redirect_url = target_redirect_url.clone();
        async move {
            match path.as_str() {
                "/to-target" => (302, vec![("Location".into(), redirect_url)], Vec::new()),
                "/same-origin" => (302, vec![("Location".into(), "/final".into())], Vec::new()),
                "/final" => {
                    final_hits.fetch_add(1, Ordering::SeqCst);
                    (
                        200,
                        vec![("Content-Type".into(), "text/plain".into())],
                        b"from-origin-final".to_vec(),
                    )
                }
                // If pinned_addrs is NOT cleared on the cross-port redirect, the second hop
                // would erroneously dial origin_server instead of target_server.
                "/target" => (
                    200,
                    vec![("Content-Type".into(), "text/plain".into())],
                    b"stale-origin-target".to_vec(),
                ),
                _ => (404, vec![], b"origin-not-found".to_vec()),
            }
        }
    })
    .await;

    let origin_addr: SocketAddr = origin_base
        .strip_prefix("http://")
        .expect("origin_base has http:// prefix")
        .parse()
        .expect("origin_base has valid SocketAddr");

    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();

    // Register a passthrough `HttpFetchEvent` cascade listener so requests take the
    // `http/fetch` cascade redirect loop rather than the direct-bypass fast path.
    let cascade_hits = Arc::new(AtomicUsize::new(0));
    let cascade_hits_clone = Arc::clone(&cascade_hits);
    let _hook = ctx
        .events()
        .on_cascade_async::<HttpFetchEvent, _>(
            move |_payload, next| {
                let hits = Arc::clone(&cascade_hits_clone);
                Box::pin(async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    next().await
                })
            },
            cordis_core::EventOptions::default(),
        )
        .unwrap();

    // 1. Cross-port redirect from a pinned request clears `pinned_addrs` and reaches target_server.
    let cross_port_resp = http
        .request(
            &format!("{origin_base}/to-target"),
            RequestConfig::new().pinned_addrs(vec![origin_addr]),
        )
        .await
        .unwrap();
    assert_eq!(cross_port_resp.status, 200);
    assert_eq!(cross_port_resp.url, format!("{target_base}/target"));
    assert_eq!(cross_port_resp.text().await.unwrap(), "from-target");
    assert_eq!(target_hits.load(Ordering::SeqCst), 1);

    // 2. Same-host, same-port redirect keeps `pinned_addrs` active (unresolvable hostname
    //    `pinned-origin.invalid` succeeds on both hop 0 and hop 1 only while pinned).
    let same_origin_url = format!(
        "http://pinned-origin.invalid:{}/same-origin",
        origin_addr.port()
    );
    let same_port_resp = http
        .request(
            &same_origin_url,
            RequestConfig::new().pinned_addrs(vec![origin_addr]),
        )
        .await
        .unwrap();
    assert_eq!(same_port_resp.status, 200);
    assert_eq!(
        same_port_resp.url,
        format!("http://pinned-origin.invalid:{}/final", origin_addr.port())
    );
    assert_eq!(same_port_resp.text().await.unwrap(), "from-origin-final");
    assert_eq!(origin_final_hits.load(Ordering::SeqCst), 1);

    assert_eq!(cascade_hits.load(Ordering::SeqCst), 2);

    origin_server.abort();
    target_server.abort();
}

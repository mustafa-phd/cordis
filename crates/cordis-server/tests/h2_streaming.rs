#![cfg(not(target_arch = "wasm32"))]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use cordis_core::Context;
use cordis_http::{HttpTlsConfig, build_rustls_client_config};
use cordis_server::sse::{SSE_CONTENT_TYPE, SseEvent};
use cordis_server::{
    BodyLimit, HttpResponseData, RouteOptions, Server, ServerConfig, ServerError, ServerTlsConfig,
};
use futures_util::{StreamExt, future::join_all, stream};
use ntex::SharedCfg;
use ntex::client::Client;
use ntex::http::{Method, Version};
use ntex::tls::rustls::TlsConnector;
use rcgen::{CertifiedKey, generate_simple_self_signed};
use tokio::sync::{Barrier, Notify, mpsc};

struct SelfSignedMaterial {
    cert_pem: Vec<u8>,
    key_pem: Vec<u8>,
}

fn generate_localhost_cert() -> SelfSignedMaterial {
    let CertifiedKey { cert, signing_key } =
        generate_simple_self_signed(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])
            .expect("generate self-signed cert");
    SelfSignedMaterial {
        cert_pem: cert.pem().into_bytes(),
        key_pem: signing_key.serialize_pem().into_bytes(),
    }
}

/// Runs an HTTP/2-only (ALPN `h2`) ntex client closure on a dedicated ntex System thread.
async fn run_h2_client<F, Fut, T>(cert_pem: Vec<u8>, f: F) -> T
where
    F: FnOnce(Client) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = T>,
    T: Send + 'static,
{
    let tls_cfg = HttpTlsConfig::new().with_custom_ca_pem(cert_pem);
    let rustls_cfg =
        build_rustls_client_config(&tls_cfg, vec![b"h2".to_vec()]).expect("build h2 client tls");

    tokio::task::spawn_blocking(move || {
        let sys = ntex::rt::System::new("h2-test-client", ntex::rt::DefaultRuntime);
        sys.block_on(async move {
            let client = Client::builder()
                .tls_connector(TlsConnector::from(rustls_cfg))
                .build(SharedCfg::new("h2-test-client"));
            f(client).await
        })
    })
    .await
    .expect("h2 client task panicked")
}

#[tokio::test]
async fn h2_streamed_post_and_put_without_content_length_deliver_all_chunks() {
    let mat = generate_localhost_cert();
    let ctx = Context::new();
    let tls_cfg = ServerTlsConfig::from_pem(mat.cert_pem.clone(), mat.key_pem.clone());
    let server = Server::start(&ctx, ServerConfig::new(0).with_tls(tls_cfg))
        .await
        .expect("start TLS server");
    let port = server.port();

    server
        .post(
            &ctx,
            "/echo-post",
            Arc::new(|req, _res, _next| {
                Box::pin(async move {
                    let has_cl = req.headers().has("content-length");
                    let body = req.bytes().await?;
                    Ok(Some(
                        HttpResponseData::new(200, body)
                            .with_header("content-type", "application/octet-stream")
                            .with_header("x-had-content-length", if has_cl { "1" } else { "0" }),
                    ))
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    server
        .put(
            &ctx,
            "/echo-put",
            Arc::new(|req, _res, _next| {
                Box::pin(async move {
                    let has_cl = req.headers().has("content-length");
                    let body = req.text().await?;
                    Ok(Some(HttpResponseData::text(200, body).with_header(
                        "x-had-content-length",
                        if has_cl { "1" } else { "0" },
                    )))
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let (post_ver, post_status, post_cl, post_body, put_ver, put_status, put_cl, put_body) =
        run_h2_client(mat.cert_pem.clone(), move |client| async move {
            let post_chunks: Vec<Result<ntex::util::Bytes, std::io::Error>> = vec![
                Ok(ntex::util::Bytes::from_static(b"chunk-one-")),
                Ok(ntex::util::Bytes::from_static(b"chunk-two-")),
                Ok(ntex::util::Bytes::from_static(b"chunk-three")),
            ];
            let post_resp = client
                .request(Method::POST, format!("https://localhost:{port}/echo-post"))
                .send_stream(stream::iter(post_chunks))
                .await
                .expect("h2 streamed POST");
            let post_ver = post_resp.version();
            let post_status = post_resp.status().as_u16();
            let post_cl = post_resp
                .headers()
                .get("x-had-content-length")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_owned();
            let post_body = post_resp.body().await.expect("read POST response").to_vec();

            let put_chunks: Vec<Result<ntex::util::Bytes, std::io::Error>> = vec![
                Ok(ntex::util::Bytes::from_static(b"alpha:")),
                Ok(ntex::util::Bytes::from_static(b"beta:")),
                Ok(ntex::util::Bytes::from_static(b"gamma")),
            ];
            let put_resp = client
                .request(Method::PUT, format!("https://localhost:{port}/echo-put"))
                .send_stream(stream::iter(put_chunks))
                .await
                .expect("h2 streamed PUT");
            let put_ver = put_resp.version();
            let put_status = put_resp.status().as_u16();
            let put_cl = put_resp
                .headers()
                .get("x-had-content-length")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_owned();
            let put_body = put_resp.body().await.expect("read PUT response").to_vec();

            (
                post_ver,
                post_status,
                post_cl,
                post_body,
                put_ver,
                put_status,
                put_cl,
                put_body,
            )
        })
        .await;

    assert_eq!(post_ver, Version::HTTP_2);
    assert_eq!(post_status, 200);
    assert_eq!(post_cl, "0", "POST should omit Content-Length");
    assert_eq!(post_body, b"chunk-one-chunk-two-chunk-three");

    assert_eq!(put_ver, Version::HTTP_2);
    assert_eq!(put_status, 200);
    assert_eq!(put_cl, "0", "PUT should omit Content-Length");
    assert_eq!(put_body, b"alpha:beta:gamma");

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn h2_streamed_body_exceeding_body_limit_returns_413_incrementally() {
    let mat = generate_localhost_cert();
    let ctx = Context::new();
    let tls_cfg = ServerTlsConfig::from_pem(mat.cert_pem.clone(), mat.key_pem.clone());
    let server = Server::start(&ctx, ServerConfig::new(0).with_tls(tls_cfg))
        .await
        .expect("start TLS server");
    let port = server.port();

    server
        .post(
            &ctx,
            "/limited",
            Arc::new(|req, _res, _next| {
                Box::pin(async move {
                    let body = req.bytes().await?;
                    Ok(Some(HttpResponseData::text(
                        200,
                        format!("len={}", body.len()),
                    )))
                })
            }),
            RouteOptions::new().with_body_limit(BodyLimit::Bytes(1024)),
        )
        .unwrap();

    let emitted_chunks = Arc::new(AtomicUsize::new(0));
    let emitted_for_client = Arc::clone(&emitted_chunks);

    let (version, status) = run_h2_client(mat.cert_pem.clone(), move |client| async move {
        // 64 chunks * 512 bytes = 32 KiB >> 1024 byte BodyLimit.
        let body_stream = Box::pin(stream::unfold(0usize, move |idx| {
            let counter = Arc::clone(&emitted_for_client);
            async move {
                if idx >= 64 {
                    return None;
                }
                counter.fetch_add(1, Ordering::SeqCst);
                let chunk = ntex::util::Bytes::from(vec![b'x'; 512]);
                Some((Ok::<_, std::io::Error>(chunk), idx + 1))
            }
        }));

        let resp = client
            .request(Method::POST, format!("https://localhost:{port}/limited"))
            .send_stream(body_stream)
            .await
            .expect("h2 oversized streamed POST should return HTTP 413 response");
        (resp.version(), resp.status().as_u16())
    })
    .await;

    assert_eq!(version, Version::HTTP_2);
    assert_eq!(status, 413);
    assert!(
        emitted_chunks.load(Ordering::SeqCst) >= 3,
        "at least 3 chunks (1536 bytes > 1024) must have been sent to trigger 413"
    );

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn h2_bodyless_get_with_end_stream_succeeds_cleanly() {
    let mat = generate_localhost_cert();
    let ctx = Context::new();
    let tls_cfg = ServerTlsConfig::from_pem(mat.cert_pem.clone(), mat.key_pem.clone());
    let server = Server::start(&ctx, ServerConfig::new(0).with_tls(tls_cfg))
        .await
        .expect("start TLS server");
    let port = server.port();

    server
        .get(
            &ctx,
            "/ping",
            Arc::new(|req, _res, _next| {
                Box::pin(async move {
                    let body = req.bytes().await?;
                    assert!(body.is_empty(), "bodyless H2 GET must have empty body");
                    Ok(Some(HttpResponseData::text(200, "pong-h2")))
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let (version, status, body) = run_h2_client(mat.cert_pem.clone(), move |client| async move {
        let resp = client
            .request(Method::GET, format!("https://localhost:{port}/ping"))
            .send()
            .await
            .expect("h2 GET");
        let ver = resp.version();
        let status = resp.status().as_u16();
        let body = resp.body().await.expect("read GET body").to_vec();
        (ver, status, body)
    })
    .await;

    assert_eq!(version, Version::HTTP_2);
    assert_eq!(status, 200);
    assert_eq!(body, b"pong-h2");

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn h2_concurrent_multiplexed_streams_over_single_connection() {
    const STREAM_COUNT: usize = 6;

    let mat = generate_localhost_cert();
    let ctx = Context::new();
    let tls_cfg = ServerTlsConfig::from_pem(mat.cert_pem.clone(), mat.key_pem.clone());
    let mut cfg = ServerConfig::new(0).with_tls(tls_cfg);
    // Restrict the server to a single TCP connection so all concurrent streams
    // must be multiplexed over one HTTP/2 connection.
    cfg.max_connections = 1;
    let server = Server::start(&ctx, cfg).await.expect("start TLS server");
    let port = server.port();

    server
        .get(
            &ctx,
            "/warmup",
            Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "ready"))) })),
            RouteOptions::new(),
        )
        .unwrap();

    // A barrier requiring all STREAM_COUNT handlers to be in-flight simultaneously
    // proves genuine HTTP/2 stream multiplexing (serialized requests would time out).
    let barrier = Arc::new(Barrier::new(STREAM_COUNT));
    let in_flight = Arc::new(AtomicUsize::new(0));
    let peak_in_flight = Arc::new(AtomicUsize::new(0));
    let b_route = Arc::clone(&barrier);
    let cur_route = Arc::clone(&in_flight);
    let peak_route = Arc::clone(&peak_in_flight);

    server
        .get(
            &ctx,
            "/mux/:id",
            Arc::new(move |req, _res, _next| {
                let barrier = Arc::clone(&b_route);
                let cur = Arc::clone(&cur_route);
                let peak = Arc::clone(&peak_route);
                Box::pin(async move {
                    let id = req.param("id").unwrap_or_default();
                    let active = cur.fetch_add(1, Ordering::AcqRel) + 1;
                    peak.fetch_max(active, Ordering::AcqRel);
                    tokio::time::timeout(Duration::from_secs(5), barrier.wait())
                        .await
                        .expect("all multiplexed H2 streams must arrive concurrently");
                    cur.fetch_sub(1, Ordering::AcqRel);
                    Ok(Some(HttpResponseData::text(200, format!("stream-{id}"))))
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let results = run_h2_client(mat.cert_pem.clone(), move |client| async move {
        // Warm up the single H2 connection in the client pool before fanning out.
        let warm = client
            .request(Method::GET, format!("https://localhost:{port}/warmup"))
            .send()
            .await
            .expect("warmup request");
        assert_eq!(warm.version(), Version::HTTP_2);
        assert_eq!(warm.status().as_u16(), 200);
        let _ = warm.body().await.expect("warmup body");

        let futs = (0..STREAM_COUNT).map(|i| {
            let client = client.clone();
            async move {
                let resp = client
                    .request(Method::GET, format!("https://localhost:{port}/mux/{i}"))
                    .send()
                    .await
                    .expect("multiplexed H2 request");
                let ver = resp.version();
                let status = resp.status().as_u16();
                let body = resp.body().await.expect("read multiplexed body").to_vec();
                (i, ver, status, body)
            }
        });
        join_all(futs).await
    })
    .await;

    assert_eq!(results.len(), STREAM_COUNT);
    for (i, ver, status, body) in results {
        assert_eq!(ver, Version::HTTP_2);
        assert_eq!(status, 200);
        assert_eq!(body, format!("stream-{i}").into_bytes());
    }
    assert_eq!(
        peak_in_flight.load(Ordering::Acquire),
        STREAM_COUNT,
        "all {STREAM_COUNT} streams should have been concurrently active on one H2 connection"
    );

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn h2_sse_streaming_delivers_incremental_events() {
    let mat = generate_localhost_cert();
    let ctx = Context::new();
    let tls_cfg = ServerTlsConfig::from_pem(mat.cert_pem.clone(), mat.key_pem.clone());
    let server = Server::start(&ctx, ServerConfig::new(0).with_tls(tls_cfg))
        .await
        .expect("start TLS server");
    let port = server.port();

    let (tx, rx) = mpsc::channel::<Result<SseEvent, ServerError>>(8);
    let rx_slot = Arc::new(std::sync::Mutex::new(Some(rx)));

    server
        .get(
            &ctx,
            "/events",
            Arc::new(move |_req, res, _next| {
                let rx = rx_slot
                    .lock()
                    .expect("rx slot")
                    .take()
                    .expect("SSE route called once");
                Box::pin(async move {
                    let event_stream =
                        stream::unfold(
                            rx,
                            |mut rx| async move { rx.recv().await.map(|ev| (ev, rx)) },
                        );
                    res.sse(event_stream);
                    Ok(None)
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    // Producer sends 3 incremental SSE events on demand as client drains them.
    let producer = tokio::spawn(async move {
        for i in 1..=3 {
            let ev = SseEvent::new()
                .event("tick")
                .unwrap()
                .id(i.to_string())
                .unwrap()
                .data(format!("payload-{i}"));
            tx.send(Ok(ev)).await.expect("send SSE event");
        }
    });

    let (version, status, content_type, cache_control, chunks) =
        run_h2_client(mat.cert_pem.clone(), move |client| async move {
            let mut resp = client
                .request(Method::GET, format!("https://localhost:{port}/events"))
                .send()
                .await
                .expect("h2 SSE request");
            let version = resp.version();
            let status = resp.status().as_u16();
            let content_type = resp
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_owned();
            let cache_control = resp
                .headers()
                .get("cache-control")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_owned();

            let mut collected = String::new();
            while let Some(chunk) = resp.next().await {
                let bytes = chunk.expect("read SSE chunk");
                collected.push_str(&String::from_utf8_lossy(&bytes));
            }
            (version, status, content_type, cache_control, collected)
        })
        .await;

    producer.await.expect("SSE producer task");

    assert_eq!(version, Version::HTTP_2);
    assert_eq!(status, 200);
    assert_eq!(content_type, SSE_CONTENT_TYPE);
    assert_eq!(cache_control, "no-cache");
    assert_eq!(
        chunks,
        "event: tick\nid: 1\ndata: payload-1\n\n\
         event: tick\nid: 2\ndata: payload-2\n\n\
         event: tick\nid: 3\ndata: payload-3\n\n"
    );

    ctx.fiber().dispose().await.unwrap();
}

struct StreamDropGuard {
    dropped: Arc<AtomicBool>,
    notify: Arc<Notify>,
}

impl Drop for StreamDropGuard {
    fn drop(&mut self) {
        self.dropped.store(true, Ordering::Release);
        self.notify.notify_waiters();
    }
}

#[tokio::test]
async fn h2_rst_stream_cancellation_cleans_up_without_breaking_siblings() {
    let mat = generate_localhost_cert();
    let ctx = Context::new();
    let tls_cfg = ServerTlsConfig::from_pem(mat.cert_pem.clone(), mat.key_pem.clone());
    let server = Server::start(&ctx, ServerConfig::new(0).with_tls(tls_cfg))
        .await
        .expect("start TLS server");
    let port = server.port();

    let dropped = Arc::new(AtomicBool::new(false));
    let drop_notify = Arc::new(Notify::new());
    let dropped_route = Arc::clone(&dropped);
    let notify_route = Arc::clone(&drop_notify);

    server
        .get(
            &ctx,
            "/stream/cancel",
            Arc::new(move |_req, res, _next| {
                let dropped = Arc::clone(&dropped_route);
                let notify = Arc::clone(&notify_route);
                Box::pin(async move {
                    let guard = StreamDropGuard { dropped, notify };
                    let s = stream::unfold((0u64, guard), |(seq, guard)| async move {
                        if seq > 0 {
                            tokio::time::sleep(Duration::from_millis(15)).await;
                        }
                        let chunk = Bytes::from(format!("chunk-{seq}\n"));
                        Some((Ok::<Bytes, ServerError>(chunk), (seq + 1, guard)))
                    });
                    res.set_header("content-type", "text/plain; charset=utf-8")
                        .stream(Box::pin(s));
                    Ok(None)
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/stream/sibling/:n",
            Arc::new(|req, _res, _next| {
                Box::pin(async move {
                    let n = req.param("n").unwrap_or_default();
                    Ok(Some(HttpResponseData::text(200, format!("sibling-ok-{n}"))))
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let (first_ver, first_chunk, sibling_results) =
        run_h2_client(mat.cert_pem.clone(), move |client| async move {
            // Establish the HTTP/2 connection and start the cancellable stream.
            let mut cancel_resp = client
                .request(
                    Method::GET,
                    format!("https://localhost:{port}/stream/cancel"),
                )
                .send()
                .await
                .expect("start cancellable H2 stream");
            let first_ver = cancel_resp.version();
            assert_eq!(cancel_resp.status().as_u16(), 200);

            let first_chunk = cancel_resp
                .next()
                .await
                .expect("first chunk present")
                .expect("read first chunk")
                .to_vec();

            // Drop the response stream mid-flight to trigger HTTP/2 RST_STREAM cancellation.
            drop(cancel_resp);

            // Sibling streams on the same H2 client connection must remain healthy.
            let siblings = join_all((0..4).map(|i| {
                let client = client.clone();
                async move {
                    let resp = client
                        .request(
                            Method::GET,
                            format!("https://localhost:{port}/stream/sibling/{i}"),
                        )
                        .send()
                        .await
                        .expect("sibling H2 request after RST_STREAM");
                    let ver = resp.version();
                    let status = resp.status().as_u16();
                    let body = resp.body().await.expect("read sibling body").to_vec();
                    (i, ver, status, body)
                }
            }))
            .await;

            (first_ver, first_chunk, siblings)
        })
        .await;

    assert_eq!(first_ver, Version::HTTP_2);
    assert_eq!(first_chunk, b"chunk-0\n");
    for (i, ver, status, body) in sibling_results {
        assert_eq!(ver, Version::HTTP_2);
        assert_eq!(status, 200);
        assert_eq!(body, format!("sibling-ok-{i}").into_bytes());
    }

    // Confirm the server-side stream was dropped and cleaned up without hanging.
    tokio::time::timeout(Duration::from_secs(5), async {
        while !dropped.load(Ordering::Acquire) {
            drop_notify.notified().await;
        }
    })
    .await
    .expect("server-side stream must be dropped promptly after RST_STREAM");

    tokio::time::timeout(Duration::from_secs(5), ctx.fiber().dispose())
        .await
        .expect("server shutdown must not hang after RST_STREAM cancellation")
        .unwrap();
}

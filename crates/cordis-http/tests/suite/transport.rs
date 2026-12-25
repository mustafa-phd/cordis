#[cfg(feature = "tls")]
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
#[cfg(feature = "tls")]
use std::sync::Barrier;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
#[cfg(feature = "tls")]
use std::thread::{self, JoinHandle};
use std::time::Duration;

use bytes::Bytes;
use cordis_core::{Context, EventOptions};
#[cfg(feature = "compression")]
use cordis_http::DEFAULT_MAX_DECOMPRESSION_RATIO;
use cordis_http::{
  AbortController, FetchInit, HeaderPatch, Http, HttpConfig, HttpError, HttpErrorCode, HttpErrorMeta, HttpFetchEvent, HttpResponse, HttpTransport, IpClass, NtexHttpTransport, NtexTransportConfig,
  RedirectAction, RedirectMode, RequestBody, RequestConfig, ResolvedProxy, RetryConfig, classify_ip, decode_percent_strict, from_postcard_bytes, to_postcard_bytes, validate_http_config,
};
#[cfg(feature = "tls")]
use cordis_http::{
  ClientIdentity, DEFAULT_VALIDATED_TLS_CACHE_CAPACITY, HttpTlsConfig, build_rustls_client_config, cached_http_rustls_client_config, pq_crypto_provider, validated_tls_cache_builds,
  validated_tls_cache_hits, validated_tls_cache_len,
};
use futures_util::future::BoxFuture;
use futures_util::{FutureExt, StreamExt, stream};
#[cfg(feature = "tls")]
use ntex::SharedCfg;
#[cfg(feature = "tls")]
use ntex::http::{HttpServiceConfig, StatusCode, Version};
#[cfg(feature = "tls")]
use ntex::tls::Rustls;
#[cfg(feature = "tls")]
use ntex::tls::server::TlsServerConfig;
#[cfg(feature = "tls")]
use ntex::tls::x509::Identity;
#[cfg(feature = "tls")]
use ntex::util::Bytes as NtexBytes;
#[cfg(feature = "tls")]
use ntex::web::{self, App, HttpRequest, HttpResponse as NtexHttpResponse};
#[cfg(feature = "tls")]
use rustls::crypto::aws_lc_rs::{self, kx_group};
#[cfg(feature = "tls")]
use rustls::pki_types::CertificateDer;
#[cfg(feature = "tls")]
use rustls::server::WebPkiClientVerifier;
#[cfg(feature = "tls")]
use rustls::{NamedGroup, ProtocolVersion, RootCertStore, ServerConfig};
#[cfg(all(feature = "compression", feature = "json"))]
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Notify, oneshot};
use url::Url;

#[cfg(feature = "compression")]
use crate::common::compression::{brotli_bytes, gzip_bytes, raw_deflate_bytes, zlib_bytes, zstd_bytes};
#[cfg(feature = "tls")]
use crate::common::tls_pki::{TEST_CA_CERT_PEM, TEST_SERVER_CERT_PEM, TEST_SERVER_KEY_PEM, pem_certs, pem_key, spawn_tls_raw_server, test_tls_config};
use crate::common::*;

http_test!(repeated_http_requests_with_shared_signal_leave_zero_listeners, {
  let retry_hits = Arc::new(AtomicUsize::new(0));
  let hits_s = Arc::clone(&retry_hits);
  let server = RouteServer::new()
    .route("/ok", |_| RouteAction::ok_typed("text/plain", b"ok", true))
    .route("/retry", move |_| if hits_s.fetch_add(1, Ordering::SeqCst) < 2 { RouteAction::status(503, b"retry", true) } else { RouteAction::ok(b"recovered") })
    .route("/stream", |_| RouteAction::chunked("text/plain", &[b"part1", b"part2"], false))
    .spawn()
    .await;
  let (_ctx, http) = http_default();
  let shared_sig = AbortController::new().signal();
  // Repeated requests without & with config.timeout leave 0 lingering listeners.
  for timeout in [None, Some(5_000)] {
    for _ in 0..20 {
      let mut cfg = req().signal(shared_sig.clone());
      if let Some(ms) = timeout {
        cfg = cfg.timeout(ms);
      }
      assert_eq!(req_text(&http, &server.url_for("/ok"), cfg).await, "ok");
      assert_eq!(shared_sig.listener_count(), 0);
    }
  }
  // Retried requests (503 -> 503 -> 200) with config.timeout leave 0 lingering listeners.
  let retry_cfg = RetryConfig::new().max_retries(3).delay(1).max_delay(5).backoff_factor(1.0).jitter(false);
  let retry_resp = http.request(&server.url_for("/retry"), req().signal(shared_sig.clone()).timeout(5_000).retry(retry_cfg)).await.unwrap();
  assert_eq!((retry_resp.text().await.unwrap().as_str(), retry_hits.load(Ordering::SeqCst), shared_sig.listener_count()), ("recovered", 3, 0));
  // Streaming body does not attach a synthetic abort listener and leaves 0 listeners after EOF or early cancel().
  let stream_resp = http.request(&server.url_for("/stream"), req().signal(shared_sig.clone()).timeout(5_000)).await.unwrap();
  assert_eq!(shared_sig.listener_count(), 0);
  assert_eq!((stream_resp.text().await.unwrap().as_str(), shared_sig.listener_count()), ("part1part2", 0));
  let dropped_resp = http.request(&server.url_for("/stream"), req().signal(shared_sig.clone()).timeout(5_000)).await.unwrap();
  assert_eq!(shared_sig.listener_count(), 0);
  dropped_resp.cancel();
  assert_eq!(shared_sig.listener_count(), 0);
});

http_test!(aborting_caller_signal_cancels_active_streaming_body_promptly, {
  let server = spawn_stalling_server(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n7\r\nchunk-1\r\n".to_vec(), None).await;
  let (_ctx, http) = http_default();
  for timeout in [None, Some(10_000)] {
    let ctrl = AbortController::new();
    let sig = ctrl.signal();
    let resp = http.request(&server.url_for("/sse"), RequestConfig { signal: Some(sig.clone()), config: HttpConfig { timeout, ..HttpConfig::default() }, ..RequestConfig::default() }).await.unwrap();
    assert_eq!(sig.listener_count(), 0);
    let mut stream = resp.stream();
    assert_eq!(&stream.next().await.unwrap().unwrap()[..], b"chunk-1");
    let mut next_fut = stream.next();
    assert!((&mut next_fut).now_or_never().is_none(), "second chunk should be pending before abort");
    ctrl.abort_with_reason("stream-cancelled");
    let err = timed(next_fut, "streaming abort should cancel promptly").await.expect("stream should yield abort error").expect_err("second chunk must fail with abort");
    assert_err_code(&err, HttpErrorCode::Aborted);
    drop(stream);
    assert_eq!(sig.listener_count(), 0);
  }
});

http_test!(inline_buffered_fast_path_handles_empty_small_boundary_timeout_abort_and_limits, {
  let abort_ready = Arc::new(Notify::new());
  let abort_s = Arc::clone(&abort_ready);
  let stall_prefix = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 10\r\nConnection: close\r\n\r\nhello";
  let server = RouteServer::new()
    .reply("/empty-204", b"HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\n\r\n".to_vec(), true)
    .ok("/empty-cl0", b"")
    .on("HEAD", "/head", |_| RouteAction::raw(b"HTTP/1.1 200 OK\r\nContent-Length: 1234\r\nConnection: keep-alive\r\n\r\n", true))
    .route("/small-json", |_| RouteAction::ok_typed("application/json", br#"{"ok":true,"n":42}"#, true))
    .route("/exact-64k", |_| {
      let body = vec![b'a'; 64 * 1024];
      let head = format!("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n", body.len()).into_bytes();
      RouteAction::parts(vec![head, body[..16 * 1024].to_vec(), body[16 * 1024..].to_vec()], true)
    })
    .route("/large-96k", |_| RouteAction::ok_typed("application/octet-stream", vec![b'z'; 96 * 1024], true))
    .route("/stall-bounded", move |_| RouteAction::stall(stall_prefix, None))
    .route("/stall-bounded-abort", move |_| RouteAction::stall(stall_prefix, Some(Arc::clone(&abort_s))))
    .route("/sse-small", |_| RouteAction::ok_typed("text/event-stream", b"event: ping\ndata: hi\n\n", false))
    .spawn()
    .await;
  let (_ctx, http) = http_with_base(server.url());
  for (method, path, expected_status) in [("GET", "/empty-204", 204), ("GET", "/empty-cl0", 200), ("HEAD", "/head", 200)] {
    let resp = http.request(path, req().method(method)).await.unwrap();
    assert_eq!((resp.status, resp.bytes().await.unwrap().is_empty()), (expected_status, true));
  }
  #[cfg(feature = "json")]
  {
    let rjson: serde_json::Value = http.request("/small-json", req()).await.unwrap().json().await.unwrap();
    assert_eq!((&rjson["ok"], &rjson["n"]), (&serde_json::json!(true), &serde_json::json!(42)));
  }
  for (path, expected_len) in [("/exact-64k", 64 * 1024), ("/large-96k", 96 * 1024)] {
    assert_eq!(http.request(path, req()).await.unwrap().bytes().await.unwrap().len(), expected_len);
  }
  expect_err_code(http.request("/exact-64k", req().max_body_bytes(1024)).await.unwrap().bytes().await, HttpErrorCode::DecodeError);
  let err_timeout = tokio::time::timeout(Duration::from_secs(5), async {
    let r = http.request("/stall-bounded", req().body_timeout(80)).await.unwrap();
    assert_eq!(r.status, 200);
    r.text().await.unwrap_err()
  })
  .await
  .expect("body_timeout should fire promptly");
  assert_timeout(&err_timeout, 80);
  let ctrl = AbortController::new();
  let ctrl_bg = ctrl.clone();
  let aborter = tokio::spawn(async move {
    timed(abort_ready.notified(), "server must signal abort_ready").await;
    ctrl_bg.abort_with_reason("inline-body-abort");
  });
  let err_abort = match http.request("/stall-bounded-abort", req().signal(ctrl.signal())).await {
    Ok(resp) => resp.text().await.unwrap_err(),
    Err(err) => err,
  };
  aborter.await.unwrap();
  assert_err_code(&err_abort, HttpErrorCode::Aborted);
  assert!(err_abort.to_string().contains("inline-body-abort"));
  let sse_text = http.request("/sse-small", req()).await.unwrap().text().await.unwrap();
  assert!(sse_text.contains("event: ping") && sse_text.contains("data: hi"));
});

http_test!(http_request_fast_path_without_and_with_external_fetch_listeners, {
  let server = RouteServer::new()
    .route("/echo", |r| {
      let body = format!("default={},hook={}", r.has_header("x-client-default", "preserved"), r.has_header("x-hook-injected", "yes"));
      RouteAction::ok_typed("text/plain", body.as_bytes(), false)
    })
    .route("/redir", |_| RouteAction::redirect(302, "/echo"))
    .spawn()
    .await;
  let (ctx, http) = http_client(HttpConfig { base_url: Some(server.url()), headers: HeaderPatch::new().set("X-Client-Default", "preserved"), ..HttpConfig::default() });
  // 1. Without external http/fetch listeners: fast path preserves default headers and skips hook wrapper
  assert_eq!(get_text(&http, "/echo").await, "default=true,hook=false");
  // 2. Without external listeners: RedirectMode::Follow with max_redirects == 0 errors on redirect
  expect_err_code(http.request("/redir", req().redirect(RedirectMode::Follow).max_redirects(0)).await, HttpErrorCode::RedirectError);
  // 3. Without external listeners: RedirectMode::Follow succeeds when hops allowed
  assert_eq!(get_text(&http, "/redir").await, "default=true,hook=false");
  // 4. Attaching an external http/fetch listener engages full cascade semantics
  let hook_calls = Arc::new(AtomicUsize::new(0));
  let hook_calls_inner = Arc::clone(&hook_calls);
  let guard = ctx
    .on_cascade_async::<HttpFetchEvent, _>(
      move |payload, next| {
        let calls = Arc::clone(&hook_calls_inner);
        Box::pin(async move {
          calls.fetch_add(1, Ordering::SeqCst);
          if payload.url.path() == "/short-circuit" {
            return Ok(Ok(HttpResponse::new(200, "OK", b"from-hook".as_slice()).with_header("content-type", "text/plain")));
          }
          payload.init.lock().unwrap().headers.set("X-Hook-Injected", "yes");
          next().await
        })
      },
      EventOptions::default(),
    )
    .unwrap();
  assert_eq!(get_text(&http, "/echo").await, "default=true,hook=true");
  assert_eq!(hook_calls.load(Ordering::SeqCst), 1);
  assert_eq!(get_text(&http, "/short-circuit").await, "from-hook");
  assert_eq!(hook_calls.load(Ordering::SeqCst), 2);
  // 6. Disposing the external listener returns to the zero-hook fast path
  guard.dispose().await.unwrap();
  assert_eq!(get_text(&http, "/echo").await, "default=true,hook=false");
  assert_eq!(hook_calls.load(Ordering::SeqCst), 2);
});

http_test!(overall_timeout_enforced_across_redirect_hops_and_cancelled_on_guard_drop, {
  let (hops_seen, stall_hop3) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicBool::new(true)));
  let (h1, h2, h3, s3) = (Arc::clone(&hops_seen), Arc::clone(&hops_seen), Arc::clone(&hops_seen), Arc::clone(&stall_hop3));
  let server = RouteServer::new()
    .route("/hop1", move |_| {
      h1.fetch_add(1, Ordering::SeqCst);
      RouteAction::redirect(302, "/hop2")
    })
    .route("/hop2", move |_| {
      h2.fetch_add(1, Ordering::SeqCst);
      RouteAction::redirect(302, "/hop3")
    })
    .route("/hop3", move |_| {
      h3.fetch_add(1, Ordering::SeqCst);
      if s3.load(Ordering::SeqCst) { RouteAction::stall(b"", None) } else { RouteAction::ok_close(b"done") }
    })
    .route("/fast-stream", |_| RouteAction::chunked("text/plain", &[b"hi"], false))
    .spawn()
    .await;
  let (_ctx, http) = http_default();
  // 1. Redirect chain stalls on hop 3; overall deadline must fire across hops.
  let err = expect_err_code(timed(http.request(&server.url_for("/hop1"), req().timeout(160)), "overall redirect timeout hung").await, HttpErrorCode::Timeout);
  assert_eq!(err.timeout_ms(), Some(160));
  assert!(hops_seen.load(Ordering::SeqCst) >= 2, "expected at least 2 hops before overall deadline expired");
  // 2. When hop 3 responds without stalling, the full 3-hop chain succeeds.
  stall_hop3.store(false, Ordering::SeqCst);
  let ok_resp = http.request(&server.url_for("/hop1"), req().timeout(1_500)).await.unwrap();
  assert_eq!(ok_resp.text().await.unwrap(), "done");
  // 3. Cancel cleanly drops the deadline stream without registering or aborting the caller signal.
  let ctrl = AbortController::new();
  let sig = ctrl.signal();
  let resp = http.request(&server.url_for("/fast-stream"), req().signal(sig.clone()).timeout(80)).await.unwrap();
  assert_eq!(sig.listener_count(), 0);
  resp.cancel();
  assert_eq!(sig.listener_count(), 0);
  assert!(!sig.is_aborted());
});

http_test!(slow_drip_body_exceeding_overall_body_timeout_fails_promptly, {
  let chunk_read = Arc::new(Notify::new());
  let chunk_read_srv = Arc::clone(&chunk_read);
  let server = spawn_raw_server(move |mut sock| {
    let chunk_read = Arc::clone(&chunk_read_srv);
    async move {
      let Some(_) = read_http_request_head(&mut sock).await else {
        return;
      };
      let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n").await;
      let _ = sock.flush().await;
      // Send two chunks deterministically via Notify, then stall so body_timeout fires.
      for i in 0..2u8 {
        let payload = format!("c{i}");
        let frame = format!("{:x}\r\n{payload}\r\n", payload.len());
        if sock.write_all(frame.as_bytes()).await.is_err() {
          return;
        }
        let _ = sock.flush().await;
        if i == 0 {
          timed(chunk_read.notified(), "client must read first drip chunk").await;
        }
      }
      std::future::pending::<()>().await;
    }
  })
  .await;
  let (_ctx, http) = http_default();
  let (chunks_read, final_err) = tokio::time::timeout(Duration::from_secs(5), async {
    let resp = http.request(&server.url_for("/drip"), req().body_timeout(150)).await.unwrap();
    let mut st = resp.stream();
    let mut chunks_read = 0usize;
    let mut final_err = None;
    while let Some(item) = st.next().await {
      match item {
        Ok(_) => {
          chunks_read += 1;
          if chunks_read == 1 {
            chunk_read.notify_one();
          }
        }
        Err(e) => {
          final_err = Some(e);
          break;
        }
      }
    }
    (chunks_read, final_err)
  })
  .await
  .expect("slow-drip body timeout hung");
  let err = final_err.expect("slow-drip stream should time out");
  assert_err_code(&err, HttpErrorCode::Timeout);
  assert_eq!(err.timeout_ms(), Some(150));
  assert!((1..12).contains(&chunks_read), "expected partial chunks before timeout, got {chunks_read}");
});

http_test!(dropping_streaming_response_without_body_timeout_closes_upstream_promptly, {
  let eof = Arc::new(Notify::new());
  let eof_s = Arc::clone(&eof);
  let head = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
  let server = RouteServer::new().fallback(move |_| RouteAction::wait_close(head, Arc::clone(&eof_s))).spawn().await;
  let (_ctx, http) = http_default();
  let resp = http.request(&server.url_for("/hold"), req()).await.unwrap();
  assert_eq!(resp.status, 200);
  drop(resp);
  timed(eof.notified(), "upstream socket did not observe EOF within 5s after dropping HttpResponse").await;
});

http_test!(backpressured_streaming_body_respects_body_timeout_and_abort, {
  let spawn_flood_server = || async {
    let (filled_tx, filled_rx) = oneshot::channel::<()>();
    let (closed_tx, closed_rx) = oneshot::channel::<()>();
    let filled_tx = Arc::new(tokio::sync::Mutex::new(Some(filled_tx)));
    let closed_tx = Arc::new(tokio::sync::Mutex::new(Some(closed_tx)));
    let server = spawn_raw_server(move |mut sock| {
      let (filled_tx, closed_tx) = (Arc::clone(&filled_tx), Arc::clone(&closed_tx));
      async move {
        let Some(_) = read_http_request_head(&mut sock).await else { return };
        let head = b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
        if sock.write_all(head).await.is_err() {
          return;
        }
        // Write enough distinct chunks to exceed INLINE_BODY_LIMIT (64 KiB) + 16-slot mpsc channel.
        let chunk = vec![b'x'; 8 * 1024];
        let frame_head = format!("{:x}\r\n", chunk.len());
        for i in 0..64 {
          if sock.write_all(frame_head.as_bytes()).await.is_err() || sock.write_all(&chunk).await.is_err() || sock.write_all(b"\r\n").await.is_err() {
            break;
          }
          if i == 32
            && let Some(tx) = filled_tx.lock().await.take()
          {
            let _ = tx.send(());
          }
        }
        if let Some(tx) = filled_tx.lock().await.take() {
          let _ = tx.send(());
        }
        let mut buf = [0u8; 64];
        while let Ok(n) = sock.read(&mut buf).await {
          if n == 0 {
            break;
          }
        }
        if let Some(tx) = closed_tx.lock().await.take() {
          let _ = tx.send(());
        }
      }
    })
    .await;
    (server, filled_rx, closed_rx)
  };
  let (_ctx, http) = http_default();
  // 1. Stalled receiver with body_timeout closes upstream promptly and surfaces Timeout error.
  let (srv_to, _filled_to, closed_to) = spawn_flood_server().await;
  let resp_to = http.get(srv_to.url_for("/flood-to")).body_timeout(80).send().await.unwrap();
  timed(closed_to, "backpressured streaming body_timeout must close upstream promptly").await.unwrap();
  let err_to = resp_to.bytes().await.expect_err("backpressured body_timeout must yield Timeout error");
  assert_timeout(&err_to, 80);
  // 2. Stalled receiver with AbortSignal closes upstream promptly and surfaces Aborted error.
  let (srv_ab, filled_ab, closed_ab) = spawn_flood_server().await;
  let ctrl = AbortController::new();
  let resp_ab = http.get(srv_ab.url_for("/flood-ab")).signal(ctrl.signal()).send().await.unwrap();
  let _ = timed(filled_ab, "flood server must fill channel").await;
  ctrl.abort_with_reason("backpressure-abort");
  timed(closed_ab, "backpressured streaming abort must close upstream promptly").await.unwrap();
  let err_ab = resp_ab.bytes().await.expect_err("backpressured abort must yield Aborted error");
  assert_err_code(&err_ab, HttpErrorCode::Aborted);
});

http_test!(ntex_transport_spawns_fallback_workers_lazily, {
  let srv = spawn_ok_server(b"lazy-ok").await;
  let transport = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(2)).unwrap());
  assert_eq!(transport.thread_count(), 0, "NtexHttpTransport::with_config must not eagerly spawn worker threads");
  // Inside an active ntex::rt::System, fetch uses the local system and spawns 0 fallback threads.
  let t_ntex = Arc::clone(&transport);
  let url_ntex = url::Url::parse(&srv.url_for("/in-ntex")).unwrap();
  let body_ntex = tokio::task::spawn_blocking(move || {
    ntex::rt::System::new("test-lazy-local", ntex::rt::DefaultRuntime).block_on(async move {
      let resp = cordis_http::HttpTransport::fetch(&*t_ntex, url_ntex, direct_fetch_init(None, false, false, Some(false))).await.unwrap();
      resp.text().await.unwrap()
    })
  })
  .await
  .unwrap();
  assert_eq!(body_ntex, "lazy-ok");
  assert_eq!(transport.thread_count(), 2, "unified worker pool spawns lazily on first fetch");
  let body_tokio = fetch_text(&transport, url::Url::parse(&srv.url_for("/in-tokio")).unwrap(), direct_fetch_init(None, false, false, Some(false))).await;
  assert_eq!(body_tokio, "lazy-ok");
  assert_eq!(transport.thread_count(), 2, "worker count stays bounded after initial lazy spawn");
  transport.close();
});

http_test!(retry_after_clamped_to_max_delay_and_edge_cases, {
  let server = RouteServer::new()
    .fallback(|r| {
      if r.hit.is_multiple_of(2) {
        let ra = match r.path.as_str() {
          "/u64-max" => "18446744073709551615",
          "/far-future" => "Wed, 21 Oct 2099 07:28:00 GMT",
          "/zero" => "0",
          "/past-date" => "Wed, 21 Oct 2015 07:28:00 GMT",
          _ => "86400",
        };
        RouteAction::raw(http_raw_response(503, &[("Retry-After", ra), ("Content-Length", "0"), ("Connection", "close")], b""), false)
      } else {
        RouteAction::ok_close(b"ok")
      }
    })
    .spawn()
    .await;
  let (_ctx, http) = http_client(HttpConfig {
    timeout: Some(500),
    allow_loopback: Some(true),
    retry: Some(RetryConfig { max_retries: Some(1), delay: Some(10), max_delay: Some(60), backoff_factor: Some(1.0), jitter: Some(false), ..RetryConfig::default() }),
    ..HttpConfig::default()
  });
  for path in ["/huge-secs", "/u64-max", "/far-future", "/zero", "/past-date"] {
    let resp = timed(http.get(server.url_for(path)).send(), "retry request hung past timeout").await.expect("clamped retry should succeed");
    assert_eq!(resp.status, 200);
    assert_eq!(resp.text().await.unwrap(), "ok");
  }
  // Edge case: max_delay = 0 clamps Retry-After cleanly to Duration::ZERO.
  let zero_max_http = http.extend(HttpConfig {
    retry: Some(RetryConfig { max_retries: Some(1), delay: Some(0), max_delay: Some(0), backoff_factor: Some(1.0), jitter: Some(false), ..RetryConfig::default() }),
    ..HttpConfig::default()
  });
  let resp = timed(zero_max_http.get(server.url_for("/huge-secs")).send(), "zero max_delay retry hung").await.unwrap();
  assert_eq!(resp.text().await.unwrap(), "ok");
});

http_test!(overall_timeout_enforced_across_retry_loop_and_backoff_sleep, {
  let attempts = Arc::new(AtomicUsize::new(0));
  let cnt = Arc::clone(&attempts);
  let server = RouteServer::new()
    .fallback(move |_| {
      cnt.fetch_add(1, Ordering::SeqCst);
      RouteAction::raw(http_raw_response(503, &[("Retry-After", "86400"), ("Content-Length", "0"), ("Connection", "close")], b""), false)
    })
    .spawn()
    .await;
  let (_ctx, http) = http_client(HttpConfig {
    timeout: Some(150),
    allow_loopback: Some(true),
    retry: Some(RetryConfig { max_retries: Some(3), delay: Some(120), max_delay: Some(2_000), backoff_factor: Some(1.0), jitter: Some(false), ..RetryConfig::default() }),
    ..HttpConfig::default()
  });
  let err = expect_err_code(timed(http.get(server.url_for("/always-503")).send(), "overall retry deadline hung").await, HttpErrorCode::Timeout);
  assert_eq!(err.timeout_ms(), Some(150));
  assert_eq!(attempts.load(Ordering::SeqCst), 1, "should time out during first clamped 2000ms retry sleep before attempt 2");
});

#[cfg(feature = "compression")]
http_test!(current_thread streaming_large_chunk_decompression_single_and_stacked_with_blocking_offload, {
  let plain = prng_bytes(0x9E37_79B9_7F4A_7C15, 48 * 1024, 0xFF);
  let (gz, zl, raw, br) = (gzip_bytes(&plain), zlib_bytes(&plain), raw_deflate_bytes(&plain), brotli_bytes(&plain));
  let stacked = brotli_bytes(&gz);
  assert!(gz.len() > 16 * 1024 && br.len() > 16 * 1024 && stacked.len() > 16 * 1024);
  let bomb = gzip_bytes(&vec![b'Z'; 512 * 1024]);
  let (gz_s, zl_s, raw_s, br_s, stacked_s, bomb_s) = (Arc::new(gz), Arc::new(zl), Arc::new(raw), Arc::new(br), Arc::new(stacked), Arc::new(bomb));
  let server = spawn_http_sync(move |req| match req.path.as_str() {
    "/gzip" => (200, vec![("Content-Encoding".into(), "gzip".into())], (*gz_s).clone()),
    "/deflate-zlib" => (200, vec![("Content-Encoding".into(), "deflate".into())], (*zl_s).clone()),
    "/deflate-raw" => (200, vec![("Content-Encoding".into(), "deflate".into())], (*raw_s).clone()),
    "/br" => (200, vec![("Content-Encoding".into(), "br".into())], (*br_s).clone()),
    "/stacked" => (200, vec![("Content-Encoding".into(), "gzip, br".into())], (*stacked_s).clone()),
    "/bomb" => (200, vec![("Content-Encoding".into(), "gzip".into())], (*bomb_s).clone()),
    _ => status_resp(404, Vec::new()),
  })
  .await;
  let (_ctx, http) = http_default();
  let (progressed_tx, mut progressed_rx) = oneshot::channel::<()>();
  let probe = tokio::spawn(async move {
    let _ = progressed_tx.send(());
  });
  for path in ["/gzip", "/deflate-zlib", "/deflate-raw", "/br", "/stacked"] {
    let got = http.request(&server.url_for(path), req()).await.unwrap().bytes().await.unwrap();
    assert_eq!(got.as_ref(), plain.as_slice(), "mismatch for {path}");
  }
  assert!(progressed_rx.try_recv().is_ok(), "expected concurrent task to make progress during decompression");
  probe.await.unwrap();
  let bomb_resp = http.request(&server.url_for("/bomb"), req().max_decompression_ratio(10)).await.unwrap();
  expect_err_code(bomb_resp.bytes().await, HttpErrorCode::DecodeError);
  let drop_resp = http.request(&server.url_for("/stacked"), req()).await.unwrap();
  let mut st = drop_resp.stream();
  assert!(!st.next().await.unwrap().unwrap().is_empty());
  drop(st);
});

http_test!(deterministic_config_decode_and_redirect_errors_perform_zero_retries, {
  let server_hits = Arc::new(AtomicUsize::new(0));
  let hits_clone = Arc::clone(&server_hits);
  let server = spawn_http_server(move |req| {
    let hits = Arc::clone(&hits_clone);
    async move {
      hits.fetch_add(1, Ordering::SeqCst);
      match req.path.as_str() {
        "/redirect-creds" => (302, vec![("Location".into(), "http://redir_user:redir_pass@example.com:8080/next".into())], Vec::new()),
        "/redirect-invalid" => (302, vec![("Location".into(), "http://bad_user:bad_pass@bad host:99999/next".into())], Vec::new()),
        _ => (200, vec![("Content-Type".into(), "application/json".into())], b"{not-valid-json".to_vec()),
      }
    }
  })
  .await;
  let (ctx, http) = http_default();
  let retry_cfg = RetryConfig { max_retries: Some(3), delay: Some(10), backoff_factor: Some(1.0), max_delay: Some(50), jitter: None, status_codes: None, methods: None, ..RetryConfig::default() };
  let fetch_attempts = Arc::new(AtomicUsize::new(0));
  let attempts_clone = Arc::clone(&fetch_attempts);
  let _hook = ctx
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
  // 1-3: request-level deterministic errors (invalid method, RedirectMode::Error, invalid Location)
  let req_cases = [
    ("/ok", RequestConfig::default().method("BAD METHOD").retry(retry_cfg.clone()), HttpErrorCode::ConfigError, None, &[][..], None),
    (
      "/redirect-creds",
      RequestConfig { redirect: RedirectMode::Error, ..RequestConfig::default().retry(retry_cfg.clone()) },
      HttpErrorCode::RedirectError,
      Some(1),
      &["redir_user", "redir_pass"][..],
      Some("http://example.com:8080/next"),
    ),
    ("/redirect-invalid", RequestConfig::default().retry(retry_cfg.clone()), HttpErrorCode::RedirectError, Some(1), &["bad_user", "bad_pass"][..], Some("http://bad host:99999/next")),
  ];
  for (path, cfg, expected_code, expected_hits, forbidden, required) in req_cases {
    fetch_attempts.store(0, Ordering::SeqCst);
    server_hits.store(0, Ordering::SeqCst);
    let err = http.request(&server.url_for(path), cfg).await.unwrap_err();
    assert_eq!((err.code(), fetch_attempts.load(Ordering::SeqCst)), (Some(expected_code), 1));
    if let Some(hits) = expected_hits {
      assert_eq!(server_hits.load(Ordering::SeqCst), hits);
    }
    let msg = err.to_string();
    for s in forbidden {
      assert!(!msg.contains(s), "leaked secret {s} in {msg}");
    }
    if let Some(req_sub) = required {
      assert!(msg.contains(req_sub), "expected {req_sub} in {msg}");
    }
  }
  // 4: decode-level deterministic error (invalid JSON) performs zero retries
  #[cfg(feature = "json")]
  {
    fetch_attempts.store(0, Ordering::SeqCst);
    server_hits.store(0, Ordering::SeqCst);
    let resp = http.get(server.url_for("/bad-json")).retry(retry_cfg.clone()).send().await.unwrap();
    let err = resp.json::<serde_json::Value>().await.unwrap_err();
    assert_eq!((err.code(), fetch_attempts.load(Ordering::SeqCst), server_hits.load(Ordering::SeqCst)), (Some(HttpErrorCode::DecodeError), 1, 1));
    assert!(!err.to_string().is_empty());
  }
});

http_test!(credential_redaction_in_response_urls, {
  let server = spawn_http_sync(|req| {
    if req.path == "/empty" {
      return status_resp(204, Vec::new());
    }
    ok_text(b"ok".to_vec())
  })
  .await;
  let (_ctx, http) = http_default();
  // Direct request HttpResponse.url must strip embedded URL credentials
  let direct_url_with_creds = server.url().replace("http://", "http://alice:direct_secret@") + "/ok";
  let resp = http.request(&direct_url_with_creds, RequestConfig::default()).await.unwrap();
  assert_eq!(resp.status, 200);
  assert!(!resp.url.contains("alice"));
  assert!(!resp.url.contains("direct_secret"));
  assert_eq!(resp.url, server.url_for("/ok"));
});

http_test!(body_timeout_triggers_on_stalled_body_resets_on_chunks_and_can_be_disabled, {
  let (active_ok_first_sent, active_ok_release) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
  let (slow_once_headers_sent, slow_once_release) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
  let (a_sent_s, a_rel_s, s_sent_s, s_rel_s) = (Arc::clone(&active_ok_first_sent), Arc::clone(&active_ok_release), Arc::clone(&slow_once_headers_sent), Arc::clone(&slow_once_release));
  let server = spawn_raw_server(move |mut sock| {
    let (a_sent, a_rel, s_sent, s_rel) = (Arc::clone(&a_sent_s), Arc::clone(&a_rel_s), Arc::clone(&s_sent_s), Arc::clone(&s_rel_s));
    async move {
      let Some(req) = read_http_request_head(&mut sock).await else { return };
      let path = req.lines().next().and_then(|l| l.split_whitespace().nth(1)).unwrap_or("/");
      let chunked_head = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
      match path {
        "/stall-body" => {
          let _ = (sock.write_all(chunked_head).await, sock.write_all(b"5\r\nhello\r\n").await, sock.flush().await);
          std::future::pending::<()>().await;
        }
        "/active-chunks-timeout" => {
          let _ = (sock.write_all(chunked_head).await, sock.write_all(b"1\r\na\r\n1\r\nb\r\n").await, sock.flush().await);
          std::future::pending::<()>().await;
        }
        "/active-chunks-ok" => {
          let _ = (sock.write_all(chunked_head).await, sock.write_all(b"1\r\na\r\n").await, sock.flush().await);
          a_sent.notify_one();
          timed(a_rel.notified(), "test must release /active-chunks-ok").await;
          let _ = (sock.write_all(b"1\r\nb\r\n1\r\nc\r\n1\r\nd\r\n0\r\n\r\n").await, sock.flush().await);
        }
        "/slow-once" => {
          let _ = (sock.write_all(chunked_head).await, sock.flush().await);
          s_sent.notify_one();
          timed(s_rel.notified(), "test must release /slow-once").await;
          let _ = (sock.write_all(b"2\r\nok\r\n0\r\n\r\n").await, sock.flush().await);
        }
        _ => {
          let _ = sock.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n").await;
        }
      }
    }
  })
  .await;
  let (_ctx, http) = http_default();
  // 1-4: stalled / active-timeout bodies fail with Timeout on text(), bytes(), and stream().
  let err_text = tokio::time::timeout(Duration::from_secs(5), async {
    let r = http.request(&server.url_for("/stall-body"), req().body_timeout(80)).await.unwrap();
    assert_eq!(r.status, 200);
    r.text().await.unwrap_err()
  })
  .await
  .expect("body_timeout should fire promptly");
  let err_bytes = http.request(&server.url_for("/stall-body"), req().body_timeout(80)).await.unwrap().bytes().await.unwrap_err();
  let err_active = http.request(&server.url_for("/active-chunks-timeout"), req().body_timeout(80)).await.unwrap().text().await.unwrap_err();
  let mut s = http.request(&server.url_for("/stall-body"), req().body_timeout(80)).await.unwrap().stream();
  assert_eq!(s.next().await.unwrap().unwrap().as_ref(), b"hello");
  let err_stream = s.next().await.unwrap().unwrap_err();
  for err in [err_text, err_bytes, err_active, err_stream] {
    assert_timeout(&err, 80);
  }
  // Gated multi-chunk delivery within body_timeout succeeds.
  let resp_ok = http.request(&server.url_for("/active-chunks-ok"), req().body_timeout(1_000)).await.unwrap();
  timed(active_ok_first_sent.notified(), "server must send first chunk for /active-chunks-ok").await;
  let text_task = tokio::spawn(async move { resp_ok.text().await });
  active_ok_release.notify_one();
  assert_eq!(text_task.await.unwrap().unwrap(), "abcd");
  // 5: control timeout (40ms) fails while server is gated; Some(0) and None wait for release and succeed.
  for (timeout_opt, expect_timeout) in [(Some(40), true), (Some(0), false), (None, false)] {
    let cfg = timeout_opt.map_or_else(RequestConfig::new, |ms| req().body_timeout(ms));
    let resp = http.request(&server.url_for("/slow-once"), cfg).await.unwrap();
    timed(slow_once_headers_sent.notified(), "server must send headers for /slow-once").await;
    if expect_timeout {
      let task = tokio::spawn(async move { resp.text().await });
      let err = timed(task, "control body_timeout must fire promptly").await.unwrap().unwrap_err();
      assert_eq!((err.code(), err.timeout_ms()), (Some(HttpErrorCode::Timeout), timeout_opt));
      slow_once_release.notify_one();
    } else {
      let body_fut = resp.text();
      tokio::pin!(body_fut);
      assert!((&mut body_fut).now_or_never().is_none(), "disabled body_timeout must wait for server body instead of failing early");
      slow_once_release.notify_one();
      assert_eq!(timed(body_fut, "disabled body_timeout must complete after server release").await.unwrap(), "ok");
    }
  }
});

http_test!(headers_timeout_and_connect_timeout_enforce_independently, {
  let slow_headers_received = Arc::new(Notify::new());
  let slow_headers_release = Arc::new(Notify::new());
  let slow_headers_received_srv = Arc::clone(&slow_headers_received);
  let slow_headers_release_srv = Arc::clone(&slow_headers_release);
  let server = spawn_raw_server(move |mut sock| {
    let slow_headers_received = Arc::clone(&slow_headers_received_srv);
    let slow_headers_release = Arc::clone(&slow_headers_release_srv);
    async move {
      let Some(req) = read_http_request_head(&mut sock).await else {
        return;
      };
      let path = req.lines().next().and_then(|l| l.split_whitespace().nth(1)).unwrap_or("/");
      if path == "/slow-headers" {
        slow_headers_received.notify_one();
        timed(slow_headers_release.notified(), "test must release /slow-headers").await;
      } else if path == "/stall-headers" {
        std::future::pending::<()>().await;
      }
      let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await;
    }
  })
  .await;
  let (_ctx, http) = http_default();
  // 1. Stalled response headers trigger HttpErrorCode::Timeout within headers_timeout
  let err = tokio::time::timeout(Duration::from_secs(5), http.request(&server.url_for("/stall-headers"), req().connect_timeout(1000).headers_timeout(80)))
    .await
    .expect("headers_timeout should fire promptly without hanging")
    .unwrap_err();
  assert_err_code(&err, HttpErrorCode::Timeout);
  assert_eq!(err.timeout_ms(), Some(80));
  // 2. connect_timeout (50ms) does NOT prematurely abort headers held past connect_timeout (< 5000ms headers_timeout)
  let slow_headers_url = server.url_for("/slow-headers");
  let stall_headers_url = server.url_for("/stall-headers");
  let req_fut = http.request(&slow_headers_url, req().connect_timeout(50).headers_timeout(5000));
  tokio::pin!(req_fut);
  tokio::select! {
    res = &mut req_fut => panic!("request finished before server released headers: {res:?}"),
    () = timed(slow_headers_received.notified(), "server must receive /slow-headers") => {}
  }
  let canary_err = tokio::select! {
    res = &mut req_fut => panic!("connect_timeout prematurely aborted pending response headers: {res:?}"),
    res = timed(http.request(&stall_headers_url, req().connect_timeout(1000).headers_timeout(80)), "canary headers_timeout should fire") => res.unwrap_err(),
  };
  assert_timeout(&canary_err, 80);
  slow_headers_release.notify_one();
  let resp = req_fut.await.unwrap();
  assert_eq!(resp.status, 200);
  assert_eq!(resp.text().await.unwrap(), "ok");
  // 3. connect_timeout without headers_timeout/timeout still does NOT abort pending response headers
  let req_no_hdr_to = http.request(&slow_headers_url, req().connect_timeout(50));
  tokio::pin!(req_no_hdr_to);
  tokio::select! {
    res = &mut req_no_hdr_to => panic!("request finished before server released headers: {res:?}"),
    () = timed(slow_headers_received.notified(), "server must receive /slow-headers (no headers_timeout)") => {}
  }
  let canary_err_no_hdr = tokio::select! {
    res = &mut req_no_hdr_to => panic!("connect_timeout alone prematurely aborted pending response headers: {res:?}"),
    res = timed(http.request(&stall_headers_url, req().connect_timeout(1000).headers_timeout(80)), "canary headers_timeout should fire") => res.unwrap_err(),
  };
  assert_timeout(&canary_err_no_hdr, 80);
  slow_headers_release.notify_one();
  let resp_no_hdr_to = req_no_hdr_to.await.unwrap();
  assert_eq!(resp_no_hdr_to.status, 200);
  assert_eq!(resp_no_hdr_to.text().await.unwrap(), "ok");
});

http_test!(
  #[cfg(feature = "tls")]
  connect_timeout_enforced_independently_during_stalled_tls_connect,
  {
    use std::time::Instant;

    // Raw TCP server that accepts connections and stalls before replying to TLS ClientHello.
    let stalled_tls = spawn_accept_stall_server().await;

    let (ctx, http) = http_default();
    let https_url = format!("https://127.0.0.1:{}/stall-tls", stalled_tls.port());

    // 1. Short connect_timeout vs total timeout, 2. vs headers_timeout, 3. fallback when connect_timeout is unset.
    for (label, cfg) in [
      ("connect_timeout before total timeout", req().connect_timeout(80).timeout(5_000)),
      ("connect_timeout before headers_timeout", req().connect_timeout(80).headers_timeout(5_000)),
      ("fallback timeout when connect_timeout unset", req().timeout(80)),
    ] {
      let start = Instant::now();
      let err = tokio::time::timeout(Duration::from_secs(3), http.request(&https_url, cfg)).await.expect(label).unwrap_err();
      assert_eq!(err.code(), Some(HttpErrorCode::Timeout), "{label}");
      assert_eq!(err.timeout_ms(), Some(80), "{label}");
      assert!(start.elapsed() < Duration::from_secs(2), "{label}: elapsed={:?}", start.elapsed());
    }

    ctx.fiber().dispose().await.unwrap();
  }
);

http_test!(configurable_redirect_mode_and_max_redirects_including_zero, {
  let server = spawn_http_sync(|req| match req.path.as_str() {
    "/hop0" => (302, vec![("Location".into(), "/hop1".into())], vec![]),
    "/hop1" => (302, vec![("Location".into(), "/hop2".into())], vec![]),
    "/hop2" => (302, vec![("Location".into(), "/final".into())], vec![]),
    "/final" => ok_text(b"reached-final".to_vec()),
    _ => status_resp(404, b"not found".to_vec()),
  })
  .await;
  let (_ctx, http) = http_client(HttpConfig { redirect: Some(RedirectMode::Manual), max_redirects: Some(2), ..HttpConfig::default() });
  // 1. req() inherits HttpConfig::redirect = Manual
  let manual_resp = http.request(&server.url_for("/hop0"), req()).await.unwrap();
  assert_eq!(manual_resp.status, 302);
  assert_eq!(manual_resp.headers.get("location"), Some("/hop1"));
  // 2. RequestConfig::redirect(Follow) overrides client-wide Manual, but hits HttpConfig::max_redirects = 2 on 3-hop chain
  expect_err_code(http.request(&server.url_for("/hop0"), req().redirect(RedirectMode::Follow)).await, HttpErrorCode::RedirectError);
  // 3. 2-hop chain (/hop1 -> /hop2 -> /final) succeeds with HttpConfig::max_redirects = 2
  let two_hops = http.request(&server.url_for("/hop1"), req().redirect(RedirectMode::Follow)).await.unwrap();
  assert_eq!(two_hops.status, 200);
  assert_eq!(two_hops.text().await.unwrap(), "reached-final");
  // 4. RequestConfig::max_redirects(3) overrides client-wide limit of 2 and reaches /final
  let three_hops = http.request(&server.url_for("/hop0"), req().redirect(RedirectMode::Follow).max_redirects(3)).await.unwrap();
  assert_eq!(three_hops.status, 200);
  assert_eq!(three_hops.text().await.unwrap(), "reached-final");
  // 5. RequestConfig::max_redirects(0) rejects the very first redirect hop
  expect_err_code(http.request(&server.url_for("/hop2"), req().redirect(RedirectMode::Follow).max_redirects(0)).await, HttpErrorCode::RedirectError);
  // 6. RequestConfig::redirect(Error) overrides client-wide Manual
  expect_err_code(http.request(&server.url_for("/hop0"), req().redirect(RedirectMode::Error)).await, HttpErrorCode::RedirectError);
});

http_test!(cascade_redirect_clears_pinned_addrs_on_port_change_and_keeps_on_same_host_port, {
  let target_hits = Arc::new(AtomicUsize::new(0));
  let target_hits_clone = Arc::clone(&target_hits);
  let target_server = spawn_http_sync(move |req| {
    let hits = Arc::clone(&target_hits_clone);
    hits.fetch_add(1, Ordering::SeqCst);
    if req.path == "/target" {
      return ok_text(b"from-target".to_vec());
    }
    status_resp(404, b"target-not-found".to_vec())
  })
  .await;
  let origin_final_hits = Arc::new(AtomicUsize::new(0));
  let origin_final_hits_clone = Arc::clone(&origin_final_hits);
  let target_redirect_url = target_server.url_for("/target");
  let origin_server = spawn_http_sync(move |req| {
    let final_hits = Arc::clone(&origin_final_hits_clone);
    let redirect_url = target_redirect_url.clone();
    match req.path.as_str() {
      "/to-target" => redirect_resp(302, redirect_url),
      "/same-origin" => (302, vec![("Location".into(), "/final".into())], Vec::new()),
      "/final" => {
        final_hits.fetch_add(1, Ordering::SeqCst);
        ok_text(b"from-origin-final".to_vec())
      }
      // If pinned_addrs is NOT cleared on the cross-port redirect, the second hop
      // would erroneously dial origin_server instead of target_server.
      "/target" => ok_text(b"stale-origin-target".to_vec()),
      _ => status_resp(404, b"origin-not-found".to_vec()),
    }
  })
  .await;
  let origin_addr = origin_server.addr();
  let (ctx, http) = http_default();
  // Register a passthrough `HttpFetchEvent` cascade listener so requests take the
  // `http/fetch` cascade redirect loop rather than the direct-bypass fast path.
  let cascade_hits = Arc::new(AtomicUsize::new(0));
  let cascade_hits_clone = Arc::clone(&cascade_hits);
  let _hook = ctx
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
  let cross_port_resp = http.request(&origin_server.url_for("/to-target"), req().pinned_addrs(vec![origin_addr])).await.unwrap();
  assert_eq!(cross_port_resp.status, 200);
  assert_eq!(cross_port_resp.url, target_server.url_for("/target"));
  assert_eq!(cross_port_resp.text().await.unwrap(), "from-target");
  assert_eq!(target_hits.load(Ordering::SeqCst), 1);
  // 2. Same-host, same-port redirect keeps `pinned_addrs` active (unresolvable hostname
  //    `pinned-origin.invalid` succeeds on both hop 0 and hop 1 only while pinned).
  let same_origin_url = format!("http://pinned-origin.invalid:{}/same-origin", origin_addr.port());
  let same_port_resp = http.request(&same_origin_url, req().pinned_addrs(vec![origin_addr])).await.unwrap();
  assert_eq!(same_port_resp.status, 200);
  assert_eq!(same_port_resp.url, format!("http://pinned-origin.invalid:{}/final", origin_addr.port()));
  assert_eq!(same_port_resp.text().await.unwrap(), "from-origin-final");
  assert_eq!(origin_final_hits.load(Ordering::SeqCst), 1);
  assert_eq!(cascade_hits.load(Ordering::SeqCst), 2);
});

http_test!(non_http_schemes_rejected_and_http_fetch_interceptor, {
  let (ctx, http) = http_default();
  for raw in ["file:///hello.txt", "data:text/plain,hello"] {
    let err = expect_err_code(http.get(raw).send().await, HttpErrorCode::ConfigError);
    assert!(err.message().contains("unsupported URL scheme"), "expected unsupported scheme error for {raw}, got: {}", err.message());
  }
  let _fetch_guard = ctx
    .on_cascade_async::<HttpFetchEvent, _>(
      |_payload, _next| Box::pin(async move { Ok(Ok(HttpResponse::new(200, "OK", b"21".as_slice()).with_header("content-type", "text/plain"))) }),
      EventOptions::prepend(),
    )
    .unwrap();
  let text = http.get("http://intercepted.local/num").send().await.unwrap().text().await.unwrap();
  assert_eq!(text, "21");
});

#[test]
fn config_validation_and_postcard_round_trips() {
  let valid_cfg = HttpConfig {
    base_url: Some("https://api.example.com".into()),
    timeout: Some(3000),
    keep_alive: Some(true),
    retry: Some(RetryConfig {
      max_retries: Some(2),
      delay: Some(100),
      backoff_factor: Some(2.0),
      max_delay: Some(1000),
      jitter: Some(true),
      status_codes: Some(vec![429, 503]),
      methods: Some(vec!["GET".into(), "HEAD".into()]),
      ..RetryConfig::default()
    }),
    headers: HeaderPatch::new().set("x-token", "abc").omit("x-drop"),
    ..HttpConfig::default()
  };
  validate_http_config(&valid_cfg).unwrap();
  let cfg_bytes = to_postcard_bytes(&valid_cfg).unwrap();
  let cfg_back: HttpConfig = from_postcard_bytes(&cfg_bytes).unwrap();
  assert_eq!(cfg_back, valid_cfg);
  let err_meta = HttpErrorMeta { code: Some(HttpErrorCode::StatusError), method: Some("GET".into()), url: Some("https://api.example.com/v1".into()), status: Some(503), timeout_ms: None };
  let em_bytes = to_postcard_bytes(&err_meta).unwrap();
  let em_back: HttpErrorMeta = from_postcard_bytes(&em_bytes).unwrap();
  assert_eq!(em_back, err_meta);
}

#[test]
fn request_body_stream_is_not_replayable() {
  let stream_body = RequestBody::stream(stream::iter([Ok(Bytes::from_static(b"hello"))]), None);
  assert!(stream_body.try_clone_replayable().is_none());
}

http_test!(direct_streaming_upload_delivers_first_chunk_before_stream_ends, {
  let (first_chunk_seen_tx, first_chunk_seen_rx) = tokio::sync::oneshot::channel::<()>();
  let first_chunk_seen_tx = Arc::new(std::sync::Mutex::new(Some(first_chunk_seen_tx)));
  let received_body = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
  let body_srv = Arc::clone(&received_body);
  let gate_srv = Arc::clone(&first_chunk_seen_tx);
  let server = spawn_raw_server(move |mut sock| {
    let body_srv = Arc::clone(&body_srv);
    let gate_srv = Arc::clone(&gate_srv);
    async move {
      let mut leftover = Vec::new();
      let Some(_) = read_http_head(&mut sock, &mut leftover).await else {
        return;
      };
      let mut decoded = Vec::new();
      while let Some(Some(chunk)) = read_chunked_wire_step(&mut sock, &mut leftover).await {
        decoded.extend_from_slice(&chunk);
        if let Some(tx) = gate_srv.lock().unwrap().take() {
          let _ = tx.send(());
        }
      }
      *body_srv.lock().unwrap() = decoded.clone();
      let resp_body = format!("direct:{}", decoded.len());
      let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", resp_body.len(), resp_body);
      let _ = sock.write_all(resp.as_bytes()).await;
    }
  })
  .await;
  let (_ctx, http) = http_default();
  let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, HttpError>>(4);
  tokio::spawn(async move {
    tx.send(Ok(Bytes::from_static(b"first-direct-"))).await.unwrap();
    tokio::time::timeout(Duration::from_secs(3), first_chunk_seen_rx).await.expect("direct server must receive first chunk before stream finishes").unwrap();
    tx.send(Ok(Bytes::from_static(b"second-direct"))).await.unwrap();
  });
  let body_stream = stream::unfold(rx, |mut r| async move { r.recv().await.map(|item| (item, r)) });
  let res = http.post(server.url_for("/stream-upload")).body(RequestBody::stream(body_stream, None)).send().await.unwrap().text().await.unwrap();
  assert_eq!(res, "direct:26");
  assert_eq!(*received_body.lock().unwrap(), b"first-direct-second-direct");
});

#[test]
fn classify_ip_covers_public_loopback_and_private_ranges() {
  for (ip, expected) in [
    (IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), IpClass::Public),
    (IpAddr::V4(Ipv4Addr::LOCALHOST), IpClass::Loopback),
    (IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), IpClass::Private),
    (IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)), IpClass::LinkLocal),
    (IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)), IpClass::CarrierGradeNat),
    (IpAddr::V6(Ipv6Addr::LOCALHOST), IpClass::Loopback),
    (IpAddr::V6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 1)), IpClass::Private),
    (IpAddr::V6(Ipv6Addr::new(0x2606, 0x2800, 0x220, 1, 0, 0, 0, 1)), IpClass::Public),
    (IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()), IpClass::Loopback),
    (IpAddr::V6(Ipv4Addr::new(192, 168, 1, 1).to_ipv6_mapped()), IpClass::Private),
  ] {
    assert_eq!(classify_ip(ip), expected, "ip={ip}");
  }
}

#[test]
fn zero_dep_percent_decoder_handles_valid_and_invalid_inputs() {
  for (input, expected) in [
    ("hello%20world%21", Ok("hello world!")),
    ("caf%C3%A9", Ok("café")),
    ("plain+text", Ok("plain+text")),
    ("bad%2", Err("malformed percent-encoding")),
    ("bad%ZZ", Err("malformed percent-encoding")),
    ("%FF%FE", Err("invalid UTF-8")),
    ("%FF%2", Err("malformed percent-encoding")),
  ] {
    assert_eq!(decode_percent_strict(input).as_deref(), expected.as_deref(), "input={input}");
  }
}

#[test]
fn proxy_url_percent_encoding_validation() {
  for (raw, expected_msg) in [
    ("http://user%2:pass@127.0.0.1:8080", "invalid proxy username encoding: malformed percent-encoding"),
    ("http://user:pass%ZZ@127.0.0.1:8080", "invalid proxy password encoding: malformed percent-encoding"),
    ("http://user%FF:pass@127.0.0.1:8080", "invalid proxy username encoding: invalid UTF-8"),
    ("http://user:pass%FF@127.0.0.1:8080", "invalid proxy password encoding: invalid UTF-8"),
  ] {
    let err = ResolvedProxy::from_url(raw).expect_err(raw);
    assert_eq!(err.code(), Some(HttpErrorCode::ConfigError), "proxy error code for {raw}");
    assert_eq!(err.message(), expected_msg, "proxy error message for {raw}");
  }
}

http_test!(http_fetch_event_init_mutations_apply_end_to_end, {
  let origin = spawn_http_sync(|req| match req.path.as_str() {
    "/hop1" => (302, vec![("location".into(), "/hop2".into())], b"".to_vec()),
    "/hop2" => (302, vec![("location".into(), "/final".into())], b"".to_vec()),
    "/final" => (200, vec![("content-type".into(), "text/plain".into())], b"0123456789".to_vec()),
    _ => status_resp(404, b"missing".to_vec()),
  })
  .await;
  let proxy = spawn_raw_server(|mut sock| async move {
    let req_line = read_http_head(&mut sock, &mut Vec::new()).await.map(|(line, _)| line).unwrap_or_default();
    let body = format!("via-proxy:{req_line}");
    let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
    let _ = sock.write_all(resp.as_bytes()).await;
  })
  .await;
  // 1. Hook mutates redirect mode (Follow -> Manual, Follow -> Error) and max_redirects (0 -> 2, 5 -> 0).
  let (ctx, http) = http_with_base(origin.url());
  let g_manual = ctx
    .on_cascade_async::<HttpFetchEvent, _>(
      |p, next| {
        p.init.lock().unwrap().redirect = RedirectMode::Manual;
        next()
      },
      Default::default(),
    )
    .unwrap();
  let manual_resp = http.get("/hop1").send().await.unwrap();
  assert_eq!(manual_resp.status, 302);
  assert_eq!(manual_resp.headers.get("location"), Some("/hop2"));
  g_manual.dispose().await.unwrap();
  let g_err = ctx
    .on_cascade_async::<HttpFetchEvent, _>(
      |p, next| {
        p.init.lock().unwrap().redirect = RedirectMode::Error;
        next()
      },
      Default::default(),
    )
    .unwrap();
  let redir_err = http.get("/hop1").send().await.expect_err("hook RedirectMode::Error must reject 302");
  assert_err_code(&redir_err, HttpErrorCode::RedirectError);
  g_err.dispose().await.unwrap();
  let g_max_zero = ctx
    .on_cascade_async::<HttpFetchEvent, _>(
      |p, next| {
        p.init.lock().unwrap().max_redirects = Some(0);
        next()
      },
      Default::default(),
    )
    .unwrap();
  let max0_err = http.get("/hop1").send().await.expect_err("hook max_redirects=0 must reject redirect");
  assert_err_code(&max0_err, HttpErrorCode::RedirectError);
  g_max_zero.dispose().await.unwrap();
  let g_max_two = ctx
    .on_cascade_async::<HttpFetchEvent, _>(
      |p, next| {
        p.init.lock().unwrap().max_redirects = Some(2);
        next()
      },
      Default::default(),
    )
    .unwrap();
  let followed = http.get("/hop1").max_redirects(0).send().await.unwrap();
  assert_eq!(followed.text().await.unwrap(), "0123456789");
  g_max_two.dispose().await.unwrap();
  // 2. Hook mutates max_body_bytes (tighten and loosen on HTTP, tighten on data: URL).
  let g_tight = ctx
    .on_cascade_async::<HttpFetchEvent, _>(
      |p, next| {
        p.init.lock().unwrap().max_body_bytes = Some(4);
        next()
      },
      Default::default(),
    )
    .unwrap();
  let tight_http = http.get("/final").send().await;
  let tight_http_err = match tight_http {
    Ok(r) => r.bytes().await.expect_err("hook max_body_bytes=4 must reject 10-byte HTTP body"),
    Err(e) => e,
  };
  assert_err_code(&tight_http_err, HttpErrorCode::DecodeError);
  g_tight.dispose().await.unwrap();
  let g_loose = ctx
    .on_cascade_async::<HttpFetchEvent, _>(
      |p, next| {
        p.init.lock().unwrap().max_body_bytes = Some(16);
        next()
      },
      Default::default(),
    )
    .unwrap();
  let loose_resp = http.get("/final").max_body_bytes(4).send().await.unwrap();
  assert_eq!(loose_resp.text().await.unwrap(), "0123456789");
  g_loose.dispose().await.unwrap();
  // 3. Hook injects a custom proxy.
  let custom_proxy = ResolvedProxy::from_url(&proxy.url()).unwrap();
  let g_proxy = ctx
    .on_cascade_async::<HttpFetchEvent, _>(
      move |p, next| {
        p.init.lock().unwrap().proxy = Some(custom_proxy.clone());
        next()
      },
      Default::default(),
    )
    .unwrap();
  let proxied = http.get("http://example.invalid/hook-proxied").send().await.unwrap().text().await.unwrap();
  assert!(proxied.starts_with("via-proxy:GET http://example.invalid/hook-proxied HTTP/1.1"), "unexpected proxied response: {proxied}");
  g_proxy.dispose().await.unwrap();
  // 4. Hook injects an aborted AbortSignal.
  let ctrl = cordis_http::AbortController::new();
  ctrl.abort_with_reason("hook-cancelled");
  let hook_sig = ctrl.signal();
  let g_sig = ctx
    .on_cascade_async::<HttpFetchEvent, _>(
      move |p, next| {
        p.init.lock().unwrap().signal = Some(hook_sig.clone());
        next()
      },
      Default::default(),
    )
    .unwrap();
  let abort_err = http.get("/final").send().await.expect_err("hook-injected aborted signal must cancel request");
  assert_err_code(&abort_err, HttpErrorCode::Aborted);
  g_sig.dispose().await.unwrap();
  ctx.fiber().dispose().await.unwrap();
});

http_test!(on_redirect_hook_observes_hops_and_can_block_or_pin, {
  let server = spawn_http_sync(|req| match req.path.as_str() {
    "/step1" => (302, vec![("Location".into(), "/step2".into())], Vec::new()),
    "/step2" => status_resp(200, b"reached".to_vec()),
    "/blocked" => (302, vec![("Location".into(), "/forbidden".into())], Vec::new()),
    _ => status_resp(404, Vec::new()),
  })
  .await;
  let addr = server.addr();
  let (_ctx, http) = http_with_base(server.url());
  let seen_hops = Arc::new(AtomicUsize::new(0));
  let seen_clone = Arc::clone(&seen_hops);
  let resp = http
    .get("/step1")
    .redirect(RedirectMode::Follow)
    .on_redirect(Arc::new(move |hop| {
      let seen = Arc::clone(&seen_clone);
      Box::pin(async move {
        seen.fetch_add(1, Ordering::SeqCst);
        assert_eq!(hop.status, 302);
        assert_eq!(hop.to.path(), "/step2");
        Ok(RedirectAction::follow_pinned(vec![addr]))
      })
    }))
    .send()
    .await
    .unwrap();
  assert_eq!(resp.status, 200);
  assert_eq!(resp.text().await.unwrap(), "reached");
  assert_eq!(seen_hops.load(Ordering::SeqCst), 1);
  let err = http
    .get("/blocked")
    .redirect(RedirectMode::Follow)
    .on_redirect(Arc::new(|hop| Box::pin(async move { if hop.to.path() == "/forbidden" { Err(HttpError::config_error("redirect blocked by hook")) } else { Ok(RedirectAction::follow()) } })))
    .send()
    .await
    .unwrap_err();
  assert_err_code(&err, HttpErrorCode::ConfigError);
  assert!(err.message().contains("redirect blocked by hook"));
});

http_test!(on_redirect_stop_returns_3xx_response_intact, {
  let hop3_hits = Arc::new(AtomicUsize::new(0));
  let hop3_hits_srv = Arc::clone(&hop3_hits);
  let server = spawn_http_sync(move |req| match req.path.as_str() {
    "/hop1" => (307, vec![("Location".into(), "/hop2".into())], Vec::new()),
    "/hop2" => (302, vec![("Location".into(), "/hop3".into()), ("X-Stop-Here".into(), "yes".into())], b"stop-body".to_vec()),
    "/hop3" => {
      hop3_hits_srv.fetch_add(1, Ordering::SeqCst);
      status_resp(200, b"should-not-reach".to_vec())
    }
    _ => status_resp(404, Vec::new()),
  })
  .await;
  let (_ctx, http) = http_with_base(server.url());
  let resp = http
    .post("/hop1")
    .body("payload")
    .redirect(RedirectMode::Follow)
    .on_redirect(Arc::new(|hop| Box::pin(async move { Ok(if hop.hop == 2 { RedirectAction::stop() } else { RedirectAction::follow() }) })))
    .send()
    .await
    .unwrap();
  assert_eq!(resp.status, 302);
  assert_eq!(resp.headers.get("location"), Some("/hop3"));
  assert_eq!(resp.headers.get("x-stop-here"), Some("yes"));
  let meta_err = resp.error_for_status_ref().unwrap_err();
  assert_eq!(meta_err.meta().method.as_deref(), Some("POST"));
  assert_eq!(meta_err.meta().url.as_deref(), Some(format!("{}/hop2", server.url()).as_str()));
  assert_eq!(resp.text().await.unwrap(), "stop-body");
  assert_eq!(hop3_hits.load(Ordering::SeqCst), 0);
});

http_test!(on_redirect_custom_scheme_rejects_before_hook_and_manual_returns_302, {
  let target = "myapp://callback?code=123";
  let server = spawn_http_sync(move |req| match req.path.as_str() {
    "/start" => (302, vec![("Location".into(), "/authorize".into())], Vec::new()),
    "/authorize" => (302, vec![("Location".into(), target.into())], b"oauth-callback".to_vec()),
    _ => status_resp(404, Vec::new()),
  })
  .await;
  let (_ctx, http) = http_with_base(server.url());
  let seen_hops = Arc::new(AtomicUsize::new(0));
  let seen_stop = Arc::clone(&seen_hops);
  let stop_err = http
    .get("/start")
    .redirect(RedirectMode::Follow)
    .on_redirect(Arc::new(move |hop| {
      let seen = Arc::clone(&seen_stop);
      Box::pin(async move {
        seen.fetch_add(1, Ordering::SeqCst);
        Ok(if matches!(hop.to.scheme(), "http" | "https") { RedirectAction::follow() } else { RedirectAction::stop() })
      })
    }))
    .send()
    .await
    .unwrap_err();
  assert_err_code(&stop_err, HttpErrorCode::RedirectError);
  assert!(stop_err.message().contains("disallowed redirect scheme"));
  assert_eq!(seen_hops.load(Ordering::SeqCst), 1, "hook must only run for /start -> /authorize, not for disallowed scheme");

  let follow_err = http.get("/start").redirect(RedirectMode::Follow).on_redirect(Arc::new(|_| Box::pin(async { Ok(RedirectAction::follow()) }))).send().await.unwrap_err();
  assert_err_code(&follow_err, HttpErrorCode::RedirectError);
  assert!(follow_err.message().contains("disallowed redirect scheme"));

  let no_hook_err = http.get("/start").redirect(RedirectMode::Follow).send().await.unwrap_err();
  assert_err_code(&no_hook_err, HttpErrorCode::RedirectError);
  assert!(no_hook_err.message().contains("disallowed redirect scheme"));

  let manual = http.get("/authorize").redirect(RedirectMode::Manual).send().await.unwrap();
  assert_eq!(manual.status, 302);
  assert_eq!(manual.headers.get("location"), Some(target));
  assert_eq!(manual.text().await.unwrap(), "oauth-callback");
});

http_test!(streaming_body_redirect_follow_stop_and_downgrade_boundaries, {
  let target_hits = Arc::new(AtomicUsize::new(0));
  let target_hits_srv = Arc::clone(&target_hits);
  let downgraded_seen = Arc::new(std::sync::Mutex::new(Vec::<(String, bool, bool, bool, usize)>::new()));
  let downgraded_srv = Arc::clone(&downgraded_seen);
  let server = spawn_http_sync(move |req| match req.path.as_str() {
    "/r307" => (307, vec![("Location".into(), "/never".into()), ("X-Hop".into(), "307".into())], b"stop-307".to_vec()),
    "/r308" => (308, vec![("Location".into(), "/never".into()), ("X-Hop".into(), "308".into())], b"stop-308".to_vec()),
    "/never" => {
      target_hits_srv.fetch_add(1, Ordering::SeqCst);
      status_resp(200, b"unreachable".to_vec())
    }
    "/r303" => {
      assert_eq!(req.body, b"stream-payload");
      (303, vec![("Location".into(), "/downgraded".into())], Vec::new())
    }
    "/r301" => {
      assert_eq!(req.body, b"stream-payload");
      (301, vec![("Location".into(), "/downgraded".into())], Vec::new())
    }
    "/r302" => {
      assert_eq!(req.body, b"stream-payload");
      (302, vec![("Location".into(), "/downgraded".into())], Vec::new())
    }
    "/downgraded" => {
      downgraded_srv.lock().unwrap().push((
        req.method.clone(),
        req.header("content-length").is_some(),
        req.header("content-type").is_some(),
        req.header("transfer-encoding").is_some(),
        req.body.len(),
      ));
      status_resp(200, b"reached-get".to_vec())
    }
    _ => status_resp(404, Vec::new()),
  })
  .await;
  let (_ctx, http) = http_with_base(server.url());
  let make_stream = || RequestBody::stream(stream::iter([Ok(Bytes::from_static(b"stream-")), Ok(Bytes::from_static(b"payload"))]), Some("text/plain".into()));

  // 1. 307 / 308 with RedirectMode::Follow cannot replay streaming body and never hit target.
  for path in ["/r307", "/r308"] {
    let err = http.post(path).body(make_stream()).redirect(RedirectMode::Follow).send().await.expect_err("streaming 307/308 follow must fail");
    assert_err_code_msg(&err, HttpErrorCode::RedirectError, "cannot replay streaming body across redirect");
  }
  assert_eq!(target_hits.load(Ordering::SeqCst), 0);

  // 2. 307 / 308 with on_redirect returning RedirectAction::stop() returns 3xx intact without hitting target.
  for (path, expected_status, expected_hdr, expected_body) in [("/r307", 307, "307", "stop-307"), ("/r308", 308, "308", "stop-308")] {
    let resp = http.post(path).body(make_stream()).redirect(RedirectMode::Follow).on_redirect(Arc::new(|_| Box::pin(async { Ok(RedirectAction::stop()) }))).send().await.unwrap();
    assert_eq!(resp.status, expected_status);
    assert_eq!(resp.headers.get("location"), Some("/never"));
    assert_eq!(resp.headers.get("x-hop"), Some(expected_hdr));
    let meta_err = resp.error_for_status_ref().unwrap_err();
    assert_eq!(meta_err.meta().method.as_deref(), Some("POST"));
    assert_eq!(meta_err.meta().url.as_deref(), Some(format!("{}{path}", server.url()).as_str()));
    assert_eq!(resp.text().await.unwrap(), expected_body);
  }
  assert_eq!(target_hits.load(Ordering::SeqCst), 0);

  // 3. POST with streaming body across 303 / 301 / 302 downgrades to GET and strips body + entity headers.
  for path in ["/r303", "/r301", "/r302"] {
    let resp = http.post(path).body(make_stream()).redirect(RedirectMode::Follow).send().await.unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(resp.text().await.unwrap(), "reached-get");
  }
  let seen = downgraded_seen.lock().unwrap();
  assert_eq!(seen.as_slice(), &[("GET".into(), false, false, false, 0), ("GET".into(), false, false, false, 0), ("GET".into(), false, false, false, 0)]);
});

http_test!(streaming_put_patch_redirect_301_302_boundaries, {
  let target_hits = Arc::new(AtomicUsize::new(0));
  let target_hits_srv = Arc::clone(&target_hits);
  let first_hop_seen = Arc::new(std::sync::Mutex::new(Vec::<(String, String, Vec<u8>)>::new()));
  let first_hop_srv = Arc::clone(&first_hop_seen);
  let downgraded_seen = Arc::new(std::sync::Mutex::new(Vec::<(String, bool, bool, bool, usize)>::new()));
  let downgraded_srv = Arc::clone(&downgraded_seen);
  let server = spawn_http_sync(move |req| match req.path.as_str() {
    "/r301" => {
      first_hop_srv.lock().unwrap().push((req.method.clone(), req.path.clone(), req.body.clone()));
      (301, vec![("Location".into(), "/never".into()), ("X-Hop".into(), "301".into())], b"stop-301".to_vec())
    }
    "/r302" => {
      first_hop_srv.lock().unwrap().push((req.method.clone(), req.path.clone(), req.body.clone()));
      (302, vec![("Location".into(), "/never".into()), ("X-Hop".into(), "302".into())], b"stop-302".to_vec())
    }
    "/r303" => {
      assert_eq!(req.body, b"stream-payload");
      (303, vec![("Location".into(), "/downgraded".into())], Vec::new())
    }
    "/never" => {
      target_hits_srv.fetch_add(1, Ordering::SeqCst);
      status_resp(200, b"unreachable".to_vec())
    }
    "/downgraded" => {
      downgraded_srv.lock().unwrap().push((
        req.method.clone(),
        req.header("content-length").is_some(),
        req.header("content-type").is_some(),
        req.header("transfer-encoding").is_some(),
        req.body.len(),
      ));
      status_resp(200, b"reached-get".to_vec())
    }
    _ => status_resp(404, Vec::new()),
  })
  .await;
  let (_ctx, http) = http_with_base(server.url());
  let make_stream = || RequestBody::stream(stream::iter([Ok(Bytes::from_static(b"stream-")), Ok(Bytes::from_static(b"payload"))]), Some("text/plain".into()));

  // 1. PUT and PATCH do not downgrade to GET on 301/302; RedirectMode::Follow cannot replay a streaming body.
  for method in ["PUT", "PATCH"] {
    for path in ["/r301", "/r302"] {
      let err = http.request_builder(method, path).body(make_stream()).redirect(RedirectMode::Follow).send().await.expect_err("streaming PUT/PATCH 301/302 follow must fail");
      assert_err_code_msg(&err, HttpErrorCode::RedirectError, "cannot replay streaming body across redirect");
    }
  }
  assert_eq!(target_hits.load(Ordering::SeqCst), 0);

  // 2. on_redirect returning RedirectAction::stop() returns 301/302 intact with preserved PUT/PATCH method metadata.
  for method in ["PUT", "PATCH"] {
    for (path, expected_status, expected_hdr, expected_body) in [("/r301", 301, "301", "stop-301"), ("/r302", 302, "302", "stop-302")] {
      let resp = http.request_builder(method, path).body(make_stream()).redirect(RedirectMode::Follow).on_redirect(Arc::new(|_| Box::pin(async { Ok(RedirectAction::stop()) }))).send().await.unwrap();
      assert_eq!(resp.status, expected_status);
      assert_eq!(resp.headers.get("location"), Some("/never"));
      assert_eq!(resp.headers.get("x-hop"), Some(expected_hdr));
      let meta_err = resp.error_for_status_ref().unwrap_err();
      assert_eq!(meta_err.meta().method.as_deref(), Some(method));
      assert_eq!(meta_err.meta().url.as_deref(), Some(format!("{}{path}", server.url()).as_str()));
      assert_eq!(resp.text().await.unwrap(), expected_body);
    }
  }
  assert_eq!(target_hits.load(Ordering::SeqCst), 0);

  // 3. RedirectMode::Manual returns 301/302 intact without hitting target.
  for method in ["PUT", "PATCH"] {
    for (path, expected_status) in [("/r301", 301), ("/r302", 302)] {
      let resp = http.request_builder(method, path).body(make_stream()).redirect(RedirectMode::Manual).send().await.unwrap();
      assert_eq!(resp.status, expected_status);
      assert_eq!(resp.headers.get("location"), Some("/never"));
    }
  }
  assert_eq!(target_hits.load(Ordering::SeqCst), 0);
  {
    let seen = first_hop_seen.lock().unwrap();
    assert_eq!(seen.len(), 12);
    assert!(seen.iter().all(|(_, _, body)| body == b"stream-payload"));
  }

  // 4. Contrast with 303: PUT and PATCH with streaming bodies downgrade to GET and strip body + entity headers.
  for method in ["PUT", "PATCH"] {
    let resp = http.request_builder(method, "/r303").body(make_stream()).redirect(RedirectMode::Follow).send().await.unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(resp.text().await.unwrap(), "reached-get");
  }
  let seen = downgraded_seen.lock().unwrap();
  assert_eq!(seen.as_slice(), &[("GET".into(), false, false, false, 0), ("GET".into(), false, false, false, 0)]);
});

http_test!(on_redirect_previous_tracks_history_and_detects_loops, {
  let server = spawn_http_sync(|req| match req.path.as_str() {
    "/a" => (302, vec![("Location".into(), "/b".into())], Vec::new()),
    "/b" => (302, vec![("Location".into(), "/c".into())], Vec::new()),
    "/c" => (302, vec![("Location".into(), "/a".into())], b"loop-stop".to_vec()),
    _ => status_resp(404, Vec::new()),
  })
  .await;
  let (_ctx, http) = http_with_base(server.url());
  let history = Arc::new(std::sync::Mutex::new(Vec::<Vec<String>>::new()));
  let history_hook = Arc::clone(&history);
  let resp = http
    .get("/a")
    .redirect(RedirectMode::Follow)
    .on_redirect(Arc::new(move |hop| {
      let history_hook = Arc::clone(&history_hook);
      Box::pin(async move {
        history_hook.lock().unwrap().push(hop.previous.iter().map(|u| u.path().to_owned()).collect());
        if hop.previous.contains(&hop.to) { Ok(RedirectAction::stop()) } else { Ok(RedirectAction::follow()) }
      })
    }))
    .send()
    .await
    .unwrap();
  assert_eq!(resp.status, 302);
  assert_eq!(resp.headers.get("location"), Some("/a"));
  assert_eq!(resp.text().await.unwrap(), "loop-stop");
  assert_eq!(*history.lock().unwrap(), vec![vec!["/a".to_owned()], vec!["/a".to_owned(), "/b".to_owned()], vec!["/a".to_owned(), "/b".to_owned(), "/c".to_owned()]]);

  let err = http
    .get("/a")
    .redirect(RedirectMode::Follow)
    .on_redirect(Arc::new(|hop| Box::pin(async move { if hop.previous.contains(&hop.to) { Err(HttpError::config_error("redirect loop detected")) } else { Ok(RedirectAction::follow()) } })))
    .send()
    .await
    .unwrap_err();
  assert_err_code(&err, HttpErrorCode::ConfigError);
  assert!(err.message().contains("redirect loop detected"));
});

http_test!(on_redirect_exposes_3xx_response_headers, {
  let server = spawn_http_sync(|req| match req.path.as_str() {
    "/start" => (301, vec![("Location".into(), "/next".into()), ("X-Redirect-Token".into(), "tok-123".into()), ("Set-Cookie".into(), "sid=abc".into())], Vec::new()),
    "/next" => status_resp(200, b"done".to_vec()),
    _ => status_resp(404, Vec::new()),
  })
  .await;
  let (_ctx, http) = http_with_base(server.url());
  let seen = Arc::new(AtomicUsize::new(0));
  let seen_hook = Arc::clone(&seen);
  let resp = http
    .get("/start")
    .redirect(RedirectMode::Follow)
    .on_redirect(Arc::new(move |hop| {
      let seen_hook = Arc::clone(&seen_hook);
      Box::pin(async move {
        seen_hook.fetch_add(1, Ordering::SeqCst);
        assert_eq!(hop.status, 301);
        assert_eq!(hop.headers.get("location"), Some("/next"));
        assert_eq!(hop.headers.get("x-redirect-token"), Some("tok-123"));
        assert_eq!(hop.headers.get("set-cookie"), Some("sid=abc"));
        Ok(RedirectAction::follow())
      })
    }))
    .send()
    .await
    .unwrap();
  assert_eq!(resp.status, 200);
  assert_eq!(resp.text().await.unwrap(), "done");
  assert_eq!(seen.load(Ordering::SeqCst), 1);
});

struct AsyncYieldTransport {
  close_started: Arc<Notify>,
  allow_finish: Arc<Notify>,
  close_async_calls: Arc<AtomicUsize>,
  sync_close_calls: Arc<AtomicUsize>,
}

impl HttpTransport for AsyncYieldTransport {
  fn fetch(&self, url: Url, init: FetchInit) -> BoxFuture<'static, Result<HttpResponse, HttpError>> {
    Box::pin(async move { Err(HttpError::network(init.method, url.as_str(), "test", None)) })
  }

  fn close(&self) {
    self.sync_close_calls.fetch_add(1, Ordering::SeqCst);
  }

  fn close_async(&self) -> BoxFuture<'static, ()> {
    self.close_async_calls.fetch_add(1, Ordering::SeqCst);
    let close_started = Arc::clone(&self.close_started);
    let allow_finish = Arc::clone(&self.allow_finish);
    Box::pin(async move {
      close_started.notify_one();
      timed(allow_finish.notified(), "test must release close_async").await;
    })
  }
}

http_test!(current_thread http_fiber_disposal_uses_async_disposer_without_stalling_current_thread_runtime, {
  let ctx = Context::new();
  let close_started = Arc::new(Notify::new());
  let allow_finish = Arc::new(Notify::new());
  let close_async_calls = Arc::new(AtomicUsize::new(0));
  let sync_close_calls = Arc::new(AtomicUsize::new(0));
  let transport = Arc::new(AsyncYieldTransport {
    close_started: Arc::clone(&close_started),
    allow_finish: Arc::clone(&allow_finish),
    close_async_calls: Arc::clone(&close_async_calls),
    sync_close_calls: Arc::clone(&sync_close_calls),
  });
  let _http = Http::register_with_transport(&ctx, HttpConfig::default(), transport).unwrap();
  // Concurrent tasks on the same single-threaded `current_thread` runtime wait until
  // `close_async` begins, complete a deterministic oneshot roundtrip, and then unblock it.
  let task_progressed = Arc::new(AtomicBool::new(false));
  let task_progressed_inner = Arc::clone(&task_progressed);
  let (ping_tx, ping_rx) = tokio::sync::oneshot::channel::<()>();
  let (pong_tx, pong_rx) = tokio::sync::oneshot::channel::<()>();
  let peer = tokio::spawn(async move {
    timed(ping_rx, "peer must receive ping").await.unwrap();
    let _ = pong_tx.send(());
  });
  let helper = tokio::spawn(async move {
    timed(close_started.notified(), "close_async must start").await;
    let _ = ping_tx.send(());
    timed(pong_rx, "helper must receive pong").await.unwrap();
    task_progressed_inner.store(true, Ordering::SeqCst);
    allow_finish.notify_one();
  });
  timed(ctx.fiber().dispose(), "fiber disposal should not stall current_thread runtime").await.unwrap();
  helper.await.unwrap();
  peer.await.unwrap();
  assert!(task_progressed.load(Ordering::SeqCst));
  assert_eq!(close_async_calls.load(Ordering::SeqCst), 1);
  assert_eq!(sync_close_calls.load(Ordering::SeqCst), 0);
});

http_test!(current_thread http_fiber_disposal_with_ntex_transport_completes_alongside_concurrent_timer, {
  let server = spawn_http_server(|_| async { ok_text(b"ok".to_vec()) }).await;
  let (ctx, http) = http_default();
  let url = server.url_for("/ping");
  // Verify the transport serves a real request before fiber disposal.
  let resp = http.get(&url).send().await.unwrap();
  assert_eq!(resp.status, 200);
  assert_eq!(resp.text().await.unwrap(), "ok");
  assert_eq!(server.accepted_conns(), 1);
  let (progressed_tx, mut progressed_rx) = tokio::sync::oneshot::channel::<()>();
  let probe = tokio::spawn(async move {
    let _ = progressed_tx.send(());
  });
  timed(ctx.fiber().dispose(), "Http fiber disposal with NtexHttpTransport timed out").await.unwrap();
  assert!(progressed_rx.try_recv().is_ok(), "expected concurrent task to make progress during fiber disposal");
  probe.await.unwrap();
  // After fiber disposal closes the transport, subsequent requests must fail cleanly
  // without opening a new connection to the still-running server.
  let post_close_err = expect_err_code(http.get(&url).send().await, HttpErrorCode::NetworkError);
  assert!(post_close_err.message().contains("transport closed"), "expected transport closed error, got: {}", post_close_err.message());
  assert_eq!(server.accepted_conns(), 1);
});

http_test!(current_thread dropping_unclosed_ntex_transport_on_current_thread_runtime_does_not_block, {
  let transport = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(4)).unwrap();
  let started = Arc::new(Notify::new());
  let started_inner = Arc::clone(&started);
  let proceed = Arc::new(Notify::new());
  let proceed_inner = Arc::clone(&proceed);
  let task_completed = Arc::new(AtomicBool::new(false));
  let task_completed_inner = Arc::clone(&task_completed);
  let concurrent = tokio::spawn(async move {
    started_inner.notify_one();
    timed(proceed_inner.notified(), "test must release concurrent task").await;
    task_completed_inner.store(true, Ordering::SeqCst);
  });
  // Dropping an unclosed transport on a `current_thread` Tokio worker thread must
  // offload OS thread joins via `Handle::try_current().spawn_blocking(...)` rather
  // than blocking or deadlocking the runtime thread.
  drop(transport);
  timed(started.notified(), "concurrent task failed to start after dropping NtexHttpTransport").await;
  proceed.notify_one();
  timed(concurrent, "concurrent task stalled after dropping NtexHttpTransport").await.unwrap();
  assert!(task_completed.load(Ordering::SeqCst));
});

#[test]
fn sync_close_and_sync_drop_work_outside_tokio_runtime() {
  let _tls_guard = tls_cache_read_guard_blocking();
  let transport = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(2)).unwrap();
  assert!(!transport.is_closed());
  transport.close();
  assert!(transport.is_closed());
  // Idempotent second synchronous close followed by Drop.
  transport.close();
  assert!(transport.is_closed());
  // Subsequent fetch on a closed transport must fail immediately with NetworkError.
  let err = expect_err_code(
    transport.fetch(Url::parse("http://127.0.0.1:9/after-close").unwrap(), FetchInit::default()).now_or_never().expect("closed transport fetch should resolve immediately"),
    HttpErrorCode::NetworkError,
  );
  assert!(err.message().contains("transport closed"), "expected transport closed error, got: {}", err.message());
  drop(transport);
  // Dropping an unclosed transport outside any Tokio runtime joins inline cleanly.
  let unclosed = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(2)).unwrap();
  assert!(!unclosed.is_closed());
  drop(unclosed);
}

#[cfg(all(feature = "compression", feature = "json"))]
#[derive(Debug, Deserialize, PartialEq, Eq)]
struct Payload {
  codec: String,
  ok: bool,
}

#[cfg(feature = "compression")]
#[test]
fn config_auto_decompress_and_ratio_defaults_merge_and_postcard_roundtrip() {
  let default_cfg = HttpConfig::default();
  assert!(default_cfg.effective_auto_decompress());
  assert_eq!(default_cfg.effective_max_decompression_ratio(), Some(DEFAULT_MAX_DECOMPRESSION_RATIO));
  let base = HttpConfig { auto_decompress: Some(false), max_decompression_ratio: Some(25), ..HttpConfig::default() };
  let ov = HttpConfig { auto_decompress: Some(true), max_decompression_ratio: Some(0), ..HttpConfig::default() };
  let merged = HttpConfig::merge_all([&base, &ov]);
  assert!(merged.effective_auto_decompress());
  assert_eq!(merged.effective_max_decompression_ratio(), None);
  let encoded = to_postcard_bytes(&base).unwrap();
  let decoded: HttpConfig = from_postcard_bytes(&encoded).unwrap();
  assert_eq!(decoded, base);
}

#[cfg(feature = "compression")]
http_test!(direct_transport_decompresses_gzip_deflate_br_and_stacked, {
  let server = spawn_http_sync(|req| {
    let path = req.path.split_once("://").and_then(|(_, rest)| rest.find('/').map(|i| &rest[i..])).unwrap_or(&req.path);
    let mk = |ct: &str, ce: &str, body: Vec<u8>| (200, vec![("Content-Type".to_owned(), ct.to_owned()), ("Content-Encoding".to_owned(), ce.to_owned())], body);
    match path {
      "/gzip" => {
        assert_eq!(req.header("accept-encoding").unwrap_or_default(), "gzip, deflate, br, zstd");
        mk("application/json", "gzip", gzip_bytes(br#"{"codec":"gzip","ok":true}"#))
      }
      "/x-gzip" => mk("text/plain", "x-gzip", gzip_bytes(b"hello x-gzip")),
      "/deflate-zlib" => mk("application/json", "deflate", zlib_bytes(br#"{"codec":"deflate-zlib","ok":true}"#)),
      "/deflate-raw" => mk("application/json", "deflate", raw_deflate_bytes(br#"{"codec":"deflate-raw","ok":true}"#)),
      "/br" => mk("application/json", "br", brotli_bytes(br#"{"codec":"br","ok":true}"#)),
      "/zstd" => mk("application/json", "zstd", zstd_bytes(br#"{"codec":"zstd","ok":true}"#)),
      "/zstd-multiframe" => {
        let mut combined = zstd_bytes(b"frame-one:");
        combined.extend_from_slice(&zstd_bytes(b"frame-two"));
        mk("text/plain", "zstd", combined)
      }
      "/stacked" => mk("application/json", "gzip, br", brotli_bytes(&gzip_bytes(br#"{"codec":"gzip+br","ok":true}"#))),
      "/stacked-zstd" => mk("application/json", "gzip, zstd", zstd_bytes(&gzip_bytes(br#"{"codec":"gzip+zstd","ok":true}"#))),
      "/too-deep" => (200, vec![("Content-Encoding".to_owned(), "gzip, deflate, br, gzip, br".to_owned())], gzip_bytes(b"deep")),
      "/multi-stacked" => (
        200,
        vec![("Content-Type".to_owned(), "application/json".to_owned()), ("Content-Encoding".to_owned(), "gzip".to_owned()), ("Content-Encoding".to_owned(), "br".to_owned())],
        brotli_bytes(&gzip_bytes(br#"{"codec":"multi-gzip+br","ok":true}"#)),
      ),
      "/multi-identity-gzip" => (
        200,
        vec![("Content-Type".to_owned(), "text/plain".to_owned()), ("Content-Encoding".to_owned(), "identity".to_owned()), ("Content-Encoding".to_owned(), "gzip".to_owned())],
        gzip_bytes(b"identity-then-gzip"),
      ),
      "/multi-trailing-unknown" => (
        200,
        vec![("Content-Type".to_owned(), "application/octet-stream".to_owned()), ("Content-Encoding".to_owned(), "gzip".to_owned()), ("Content-Encoding".to_owned(), "lz4".to_owned())],
        b"raw-unknown-body".to_vec(),
      ),
      "/multi-too-deep" => (
        200,
        vec![
          ("Content-Encoding".to_owned(), "gzip".to_owned()),
          ("Content-Encoding".to_owned(), "deflate".to_owned()),
          ("Content-Encoding".to_owned(), "br".to_owned()),
          ("Content-Encoding".to_owned(), "gzip".to_owned()),
          ("Content-Encoding".to_owned(), "br".to_owned()),
        ],
        gzip_bytes(b"deep"),
      ),
      _ => status_resp(404, Vec::new()),
    }
  })
  .await;
  let (_ctx, http) = http_default();
  for (path, codec) in [("/gzip", "gzip"), ("/deflate-raw", "deflate-raw")] {
    let resp = http.request(&server.url_for(path), req()).await.unwrap();
    assert!(!resp.headers.contains("content-encoding") && (path != "/gzip" || !resp.headers.contains("content-length")));
    #[cfg(feature = "json")]
    assert_eq!(resp.json::<Payload>().await.unwrap(), Payload { codec: codec.to_owned(), ok: true });
    #[cfg(not(feature = "json"))]
    assert_eq!(resp.text().await.unwrap(), format!(r#"{{"codec":"{codec}","ok":true}}"#));
  }
  let resp = http.request(&server.url_for("/x-gzip"), req()).await.unwrap();
  assert!(!resp.headers.contains("content-encoding") && resp.text().await.unwrap() == "hello x-gzip");
  let resp = http.request(&server.url_for("/deflate-zlib"), req()).await.unwrap();
  #[cfg(feature = "json")]
  assert!(!resp.headers.contains("content-encoding") && resp.json_bytes().await.unwrap().as_ref() == br#"{"codec":"deflate-zlib","ok":true}"#);
  #[cfg(not(feature = "json"))]
  assert!(!resp.headers.contains("content-encoding") && resp.bytes().await.unwrap().as_ref() == br#"{"codec":"deflate-zlib","ok":true}"#);
  let resp = http.request(&server.url_for("/br"), req()).await.unwrap();
  assert!(!resp.headers.contains("content-encoding"));
  let mut collected = Vec::new();
  let mut s = resp.stream();
  while let Some(chunk) = s.next().await {
    collected.extend_from_slice(&chunk.unwrap());
  }
  assert_eq!(collected, br#"{"codec":"br","ok":true}"#);
  let resp = http.request(&server.url_for("/stacked"), req()).await.unwrap();
  assert!(!resp.headers.contains("content-encoding") && resp.bytes().await.unwrap().as_ref() == br#"{"codec":"gzip+br","ok":true}"#);
  let resp = http.request(&server.url_for("/zstd"), req()).await.unwrap();
  #[cfg(feature = "json")]
  assert!(!resp.headers.contains("content-encoding") && resp.json::<Payload>().await.unwrap() == Payload { codec: "zstd".to_owned(), ok: true });
  #[cfg(not(feature = "json"))]
  assert!(!resp.headers.contains("content-encoding") && resp.bytes().await.unwrap().as_ref() == br#"{"codec":"zstd","ok":true}"#);
  let resp = http.request(&server.url_for("/zstd-multiframe"), req()).await.unwrap();
  assert!(!resp.headers.contains("content-encoding") && resp.text().await.unwrap() == "frame-one:frame-two");
  let resp = http.request(&server.url_for("/stacked-zstd"), req()).await.unwrap();
  #[cfg(feature = "json")]
  assert!(!resp.headers.contains("content-encoding") && resp.json::<Payload>().await.unwrap() == Payload { codec: "gzip+zstd".to_owned(), ok: true });
  #[cfg(not(feature = "json"))]
  assert!(!resp.headers.contains("content-encoding") && resp.bytes().await.unwrap().as_ref() == br#"{"codec":"gzip+zstd","ok":true}"#);
  expect_err_code(http.request(&server.url_for("/too-deep"), req()).await, HttpErrorCode::DecodeError);
  // Repeated Content-Encoding header lines (RFC 9110 section 5.3).
  let resp = http.request(&server.url_for("/multi-stacked"), req()).await.unwrap();
  assert!(!resp.headers.contains("content-encoding") && resp.bytes().await.unwrap().as_ref() == br#"{"codec":"multi-gzip+br","ok":true}"#);
  let resp = http.request(&server.url_for("/multi-identity-gzip"), req()).await.unwrap();
  assert!(!resp.headers.contains("content-encoding") && resp.text().await.unwrap() == "identity-then-gzip");
  let resp = http.request(&server.url_for("/multi-trailing-unknown"), req()).await.unwrap();
  assert_eq!(resp.headers.get_joined("content-encoding").as_deref(), Some("gzip, lz4"));
  assert_eq!(resp.bytes().await.unwrap().as_ref(), b"raw-unknown-body");
  expect_err_code(http.request(&server.url_for("/multi-too-deep"), req()).await, HttpErrorCode::DecodeError);
});

#[cfg(feature = "compression")]
http_test!(zstd_decompression_bomb_and_truncated_frame_rejected, {
  let bomb_plain = vec![b'A'; 512 * 1024];
  let bomb_zstd = zstd_bytes(&bomb_plain);
  assert!(bomb_zstd.len() < 4096, "zstd bomb should compress tightly");
  let truncated_zstd = bomb_zstd[..bomb_zstd.len() / 2].to_vec();

  // Direct codec checks for max_body_bytes, max_decompression_ratio, and truncated frames.
  let err_max = cordis_http::codec::decompress_bytes(cordis_http::CompressionEncoding::Zstd, &bomb_zstd, Some(16 * 1024), None).unwrap_err();
  assert_eq!(err_max.code(), Some(HttpErrorCode::DecodeError));
  let err_ratio = cordis_http::codec::decompress_bytes(cordis_http::CompressionEncoding::Zstd, &bomb_zstd, None, Some(10)).unwrap_err();
  assert_eq!(err_ratio.code(), Some(HttpErrorCode::DecodeError));
  let err_trunc = cordis_http::codec::decompress_bytes(cordis_http::CompressionEncoding::Zstd, &truncated_zstd, None, None).unwrap_err();
  assert_eq!(err_trunc.code(), Some(HttpErrorCode::DecodeError));

  // Live HTTP transport checks for zstd bomb and truncated frame.
  let bomb_srv = bomb_zstd.clone();
  let trunc_srv = truncated_zstd.clone();
  let server = spawn_http_sync(move |req| match req.path.as_str() {
    "/bomb" => (200, vec![("Content-Encoding".to_owned(), "zstd".to_owned())], bomb_srv.clone()),
    "/trunc" => (200, vec![("Content-Encoding".to_owned(), "zstd".to_owned())], trunc_srv.clone()),
    _ => status_resp(404, Vec::new()),
  })
  .await;
  let (_ctx, http) = http_client(HttpConfig { max_body_bytes: Some(128 * 1024), max_decompression_ratio: Some(10), ..HttpConfig::default() });
  let resp = http.get(server.url_for("/bomb")).send().await.unwrap();
  expect_err_code(resp.bytes().await, HttpErrorCode::DecodeError);
  let resp_t = http.get(server.url_for("/trunc")).send().await.unwrap();
  expect_err_code(resp_t.bytes().await, HttpErrorCode::DecodeError);
});

#[cfg(feature = "compression")]
#[tokio::test]
async fn streaming_raw_deflate_with_one_byte_first_chunk_falls_back_cleanly() {
  let plain = b"streaming raw-deflate payload with 1-byte first chunk fallback verification".repeat(8);
  let raw = raw_deflate_bytes(&plain);
  assert!(raw.len() > 2);
  // Real chunked HTTP server delivering 1 byte first (flushed), then remaining bytes.
  let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();
  let raw_srv = raw.clone();
  let srv_task = tokio::spawn(async move {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (mut sock, _) = listener.accept().await.unwrap();
    let mut req_buf = [0u8; 1024];
    let _ = sock.read(&mut req_buf).await;
    sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Encoding: deflate\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n").await.unwrap();
    sock.write_all(b"1\r\n").await.unwrap();
    sock.write_all(&raw_srv[..1]).await.unwrap();
    sock.write_all(b"\r\n").await.unwrap();
    sock.flush().await.unwrap();
    let rem = &raw_srv[1..];
    let hdr = format!("{:x}\r\n", rem.len());
    sock.write_all(hdr.as_bytes()).await.unwrap();
    sock.write_all(rem).await.unwrap();
    sock.write_all(b"\r\n0\r\n\r\n").await.unwrap();
    sock.flush().await.unwrap();
  });
  let (_ctx, http) = http_default();
  let resp = http.get(format!("http://{addr}/raw-1b")).send().await.unwrap();
  assert!(!resp.headers.contains("content-encoding"));
  assert_eq!(resp.bytes().await.unwrap().as_ref(), plain.as_slice());
  srv_task.await.unwrap();
}

#[cfg(feature = "compression")]
http_test!(opt_out_range_head_204_304_empty_and_identity_bypass_decompression, {
  let raw_gz = gzip_bytes(b"raw-compressed-payload");
  let raw_gz_for_srv = raw_gz.clone();
  let server = spawn_http_sync(move |req| {
    let raw_gz = raw_gz_for_srv.clone();
    let ae = req.header("accept-encoding").unwrap_or_default();
    match (req.method.as_str(), req.path.as_str()) {
      ("GET", "/opt-out") => {
        assert!(ae.is_empty(), "auto_decompress=false must not send Accept-Encoding, got: {ae}");
        (200, vec![("Content-Encoding".to_owned(), "gzip".to_owned())], raw_gz)
      }
      ("GET", "/explicit-ae") => {
        assert_eq!(ae, "gzip");
        (200, vec![("Content-Encoding".to_owned(), "gzip".to_owned())], raw_gz)
      }
      ("GET", "/range") => {
        assert!(ae.is_empty(), "Range request must not auto-inject Accept-Encoding, got: {ae}");
        (200, vec![("Content-Encoding".to_owned(), "gzip".to_owned())], raw_gz)
      }
      ("HEAD", "/head") => (200, vec![("Content-Encoding".to_owned(), "gzip".to_owned()), ("Content-Length".to_owned(), raw_gz.len().to_string())], Vec::new()),
      ("GET", "/204") => (204, vec![("Content-Encoding".to_owned(), "gzip".to_owned())], Vec::new()),
      ("GET", "/304") => (304, vec![("Content-Encoding".to_owned(), "gzip".to_owned())], Vec::new()),
      ("GET", "/empty") => (200, vec![("Content-Encoding".to_owned(), "gzip".to_owned()), ("Content-Length".to_owned(), "0".to_owned())], Vec::new()),
      ("GET", "/identity") => (200, vec![("Content-Encoding".to_owned(), "identity".to_owned())], b"plain-identity".to_vec()),
      _ => status_resp(404, Vec::new()),
    }
  })
  .await;
  let (_ctx, http) = http_default();
  // 1. auto_decompress = false preserves raw bytes and headers
  let resp = http.request(&server.url_for("/opt-out"), req().auto_decompress(false)).await.unwrap();
  assert_eq!(resp.headers.get("content-encoding"), Some("gzip"));
  assert!(resp.headers.contains("content-length"));
  assert_eq!(resp.bytes().await.unwrap().as_ref(), raw_gz.as_slice());
  // 2. Explicit caller Accept-Encoding preserves raw bytes and headers
  let resp = http.request(&server.url_for("/explicit-ae"), req().header("Accept-Encoding", "gzip")).await.unwrap();
  assert_eq!(resp.headers.get("content-encoding"), Some("gzip"));
  assert_eq!(resp.bytes().await.unwrap().as_ref(), raw_gz.as_slice());
  // 3. Range request omits Accept-Encoding and preserves raw bytes
  let resp = http.request(&server.url_for("/range"), req().header("Range", "bytes=0-15")).await.unwrap();
  assert_eq!(resp.headers.get("content-encoding"), Some("gzip"));
  assert_eq!(resp.bytes().await.unwrap().as_ref(), raw_gz.as_slice());
  // 4. HEAD, 204, 304, empty body, and identity bypass decompression cleanly
  let resp = http.request(&server.url_for("/head"), req().method("HEAD")).await.unwrap();
  assert_eq!(resp.headers.get("content-encoding"), Some("gzip"));
  assert!(resp.bytes().await.unwrap().is_empty());
  let resp = http.request(&server.url_for("/204"), req()).await.unwrap();
  assert_eq!(resp.status, 204);
  assert_eq!(resp.headers.get("content-encoding"), Some("gzip"));
  assert!(resp.bytes().await.unwrap().is_empty());
  let resp = http.request(&server.url_for("/304"), req()).await.unwrap();
  assert_eq!(resp.status, 304);
  assert_eq!(resp.headers.get("content-encoding"), Some("gzip"));
  assert!(resp.bytes().await.unwrap().is_empty());
  let resp = http.request(&server.url_for("/empty"), req()).await.unwrap();
  assert_eq!(resp.headers.get("content-encoding"), Some("gzip"));
  assert!(resp.bytes().await.unwrap().is_empty());
  let resp = http.request(&server.url_for("/identity"), req()).await.unwrap();
  assert_eq!(resp.headers.get("content-encoding"), Some("identity"));
  assert_eq!(resp.text().await.unwrap(), "plain-identity");
});

#[cfg(feature = "compression")]
http_test!(compressed_sse_delivers_events_incrementally_before_stream_closes, {
  let release_second = Arc::new(Notify::new());
  let release_second_srv = Arc::clone(&release_second);
  let server = spawn_raw_server(move |mut socket| {
    let release_second_srv = Arc::clone(&release_second_srv);
    async move {
      let _ = read_http_request_head(&mut socket).await;
      let head = concat!("HTTP/1.1 200 OK\r\n", "Content-Type: text/event-stream\r\n", "Content-Encoding: gzip\r\n", "Transfer-Encoding: chunked\r\n", "Connection: close\r\n\r\n");
      let _ = socket.write_all(head.as_bytes()).await;
      // Compress event 1 with a complete gzip member and send as first HTTP chunk.
      let chunk1 = gzip_bytes(b"data: first-event\n\n");
      let frame1 = format!("{:x}\r\n", chunk1.len());
      let _ = socket.write_all(frame1.as_bytes()).await;
      let _ = socket.write_all(&chunk1).await;
      let _ = socket.write_all(b"\r\n").await;
      let _ = socket.flush().await;
      // Wait until the client has already received event 1 before sending event 2.
      timed(release_second_srv.notified(), "client must release second SSE event").await;
      let chunk2 = gzip_bytes(b"data: second-event\n\n");
      let frame2 = format!("{:x}\r\n", chunk2.len());
      let _ = socket.write_all(frame2.as_bytes()).await;
      let _ = socket.write_all(&chunk2).await;
      let _ = socket.write_all(b"\r\n0\r\n\r\n").await;
      let _ = socket.flush().await;
    }
  })
  .await;
  let (_ctx, http) = http_default();
  let resp = http.request(&server.url_for("/events"), req()).await.unwrap();
  assert!(!resp.headers.contains("content-encoding"));
  let mut stream = resp.stream();
  let chunk1 = timed(stream.next(), "timed out waiting for incremental first decompressed chunk").await.expect("stream ended early").expect("chunk 1 ok");
  assert_eq!(chunk1.as_ref(), b"data: first-event\n\n");
  // Only now allow the server to send event 2 and close the response.
  release_second.notify_one();
  let mut rest = Vec::new();
  while let Some(item) = timed(stream.next(), "timed out waiting for second decompressed chunk").await {
    rest.extend_from_slice(&item.expect("chunk 2 ok"));
  }
  assert_eq!(rest.as_slice(), b"data: second-event\n\n");
});

#[cfg(feature = "compression")]
http_test!(bounded_layer_dec_enforces_byte_and_ratio_budgets_across_codecs, {
  // 32 MiB of zeros compresses to ~32 KiB in gzip/deflate and <1 KiB in brotli.
  let zeros_32m = vec![0u8; 32 * 1024 * 1024];
  let gz_bomb = gzip_bytes(&zeros_32m);
  let zlib_bomb = zlib_bytes(&zeros_32m);
  let raw_deflate_bomb = raw_deflate_bytes(&zeros_32m);
  let br_bomb = brotli_bytes(&zeros_32m);
  let stacked_gz_bomb = gzip_bytes(&gz_bomb);
  drop(zeros_32m);
  // Exact boundary payloads (64 KiB vs 64 KiB + 1 byte) and small ratio-floor payload.
  let exact_64k = gzip_bytes(&vec![b'a'; 64 * 1024]);
  let over_64k = gzip_bytes(&vec![b'a'; 64 * 1024 + 1]);
  let server = spawn_http_sync(move |req| {
    let (gz, zlib, raw, br, stacked, exact, over) = (gz_bomb.clone(), zlib_bomb.clone(), raw_deflate_bomb.clone(), br_bomb.clone(), stacked_gz_bomb.clone(), exact_64k.clone(), over_64k.clone());
    match req.path.as_str() {
      "/gz" => (200, vec![("Content-Encoding".into(), "gzip".into())], gz),
      "/zlib" => (200, vec![("Content-Encoding".into(), "deflate".into())], zlib),
      "/raw-deflate" => (200, vec![("Content-Encoding".into(), "deflate".into())], raw),
      "/br" => (200, vec![("Content-Encoding".into(), "br".into())], br),
      "/stacked" => (200, vec![("Content-Encoding".into(), "gzip, gzip".into())], stacked),
      "/exact-64k" => (200, vec![("Content-Encoding".into(), "gzip".into())], exact),
      "/over-64k" => (200, vec![("Content-Encoding".into(), "gzip".into())], over),
      _ => status_resp(404, b"not found".to_vec()),
    }
  })
  .await;
  let (_ctx, http) = http_default();
  // 1. Every codec and stacked encoding must fail with DecodeError under max_body_bytes(64 KiB).
  for path in ["/gz", "/zlib", "/raw-deflate", "/br", "/stacked"] {
    let resp = http.request(&server.url_for(path), req().max_body_bytes(64 * 1024).max_decompression_ratio(0)).await.unwrap();
    let err = resp.bytes().await.expect_err(&format!("{path} bomb must fail max_body_bytes"));
    assert_err_code(&err, HttpErrorCode::DecodeError);
    assert!(err.message().contains("max_body_bytes"), "expected max_body_bytes reason for {path}, got: {}", err.message());
  }
  // 2. Every codec and stacked encoding must fail with DecodeError under max_decompression_ratio(10).
  for path in ["/gz", "/zlib", "/raw-deflate", "/br", "/stacked"] {
    let resp = http.request(&server.url_for(path), req().max_body_bytes(64 * 1024 * 1024).max_decompression_ratio(10)).await.unwrap();
    let err = resp.bytes().await.expect_err(&format!("{path} bomb must fail max_decompression_ratio"));
    assert_err_code(&err, HttpErrorCode::DecodeError);
    assert!(err.message().contains("safety ratio"), "expected safety ratio reason for {path}, got: {}", err.message());
  }
  // 2b. Streaming consumption also aborts with DecodeError under max_decompression_ratio.
  let mut s = http.request(&server.url_for("/gz"), req().max_body_bytes(64 * 1024 * 1024).max_decompression_ratio(50)).await.unwrap().stream();
  let mut stream_err = None;
  while let Some(item) = s.next().await {
    if let Err(e) = item {
      stream_err = Some(e);
      break;
    }
  }
  assert_eq!(stream_err.expect("expected ratio decode error in stream()").code(), Some(HttpErrorCode::DecodeError));
  // 3. Exact 64 KiB payload succeeds (and stays within the 64 KiB ratio floor even with ratio=2);
  //    64 KiB + 1 byte fails max_body_bytes.
  let ok_resp = http.request(&server.url_for("/exact-64k"), req().max_body_bytes(64 * 1024).max_decompression_ratio(2)).await.unwrap();
  let ok_bytes = ok_resp.bytes().await.unwrap();
  assert_eq!(ok_bytes.len(), 64 * 1024);
  let over_resp = http.request(&server.url_for("/over-64k"), req().max_body_bytes(64 * 1024).max_decompression_ratio(0)).await.unwrap();
  let over_err = expect_err_code(over_resp.bytes().await, HttpErrorCode::DecodeError);
  assert!(over_err.message().contains("max_body_bytes"));
});

#[tokio::test]
async fn preflight_abort_preserves_user_aborts() {
  let transport = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1)).unwrap();
  // 1. Pre-aborted with user reason maps to HttpErrorCode::Aborted without leaking URL credentials.
  let user_ctrl = AbortController::new();
  user_ctrl.abort_with_reason("caller cancelled");
  let init_user = make_fetch_init(|i| {
    i.method = "POST".into();
    i.signal = Some(user_ctrl.signal());
  });
  let user_err = expect_err_code(transport.fetch(Url::parse("http://127.0.0.1:9/user-abort").unwrap(), init_user).await, HttpErrorCode::Aborted);
  assert!(user_err.is_aborted());
  assert!(!user_err.is_retryable());
  assert!(user_err.message().contains("caller cancelled"));
  // 2. Pre-aborted with no reason maps to HttpErrorCode::Aborted with fallback message.
  let bare_ctrl = AbortController::new();
  bare_ctrl.abort();
  let init_bare = make_fetch_init(|i| {
    i.method = "DELETE".into();
    i.signal = Some(bare_ctrl.signal());
  });
  let bare_err = expect_err_code(transport.fetch(Url::parse("http://127.0.0.1:9/bare-abort").unwrap(), init_bare).await, HttpErrorCode::Aborted);
  assert!(bare_err.message().contains("request aborted"));
}

http_test!(response_content_length_status_ref_and_chunk_end_to_end, {
  let server = RouteServer::new()
    .on("HEAD", "/head", |_| RouteAction::raw(b"HTTP/1.1 200 OK\r\nContent-Length: 1234\r\nConnection: close\r\n\r\n", false))
    .reply("/no-content", b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n".to_vec(), false)
    .route("/fixed", |_| RouteAction::ok_close(b"hello world"))
    .route("/chunked", |_| {
      RouteAction::parts(vec![b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nalpha\r\n".to_vec(), b"4\r\nbeta\r\n5\r\ngamma\r\n0\r\n\r\n".to_vec()], false)
    })
    .route("/err-404", |_| RouteAction::status(404, b"not-found-body", false))
    .route("/err-503", |_| RouteAction::status(503, b"unavailable-body", false))
    .fallback(|_| RouteAction::status(400, b"", false))
    .spawn()
    .await;
  let (_ctx, http) = http_with_base(server.url());
  for (method, path, expected_cl) in [("HEAD", "/head", Some(1234)), ("GET", "/no-content", None)] {
    let mut resp = http.request(path, req().method(method)).await.unwrap();
    assert_eq!((resp.content_length(), resp.is_success(), resp.chunk().await.unwrap()), (expected_cl, true, None));
  }
  let fixed = http.request("/fixed", req()).await.unwrap();
  assert_eq!((fixed.content_length(), fixed.text().await.unwrap().as_str()), (Some(11), "hello world"));
  let sig = AbortController::new().signal();
  let mut chunked = http.request("/chunked", req().signal(sig.clone()).timeout(5_000)).await.unwrap();
  assert_eq!((chunked.content_length(), sig.listener_count()), (None, 0));
  let mut collected = Vec::new();
  while let Some(c) = chunked.chunk().await.unwrap() {
    collected.extend_from_slice(&c);
  }
  assert_eq!((collected.as_slice(), sig.listener_count()), (b"alphabetagamma".as_slice(), 0));
  let mut limited = http.request("/chunked", req().max_body_bytes(6)).await.unwrap();
  let mut lim_err = None;
  while let Some(res) = limited.chunk().await.transpose() {
    if let Err(e) = res {
      lim_err = Some(e);
      break;
    }
  }
  assert_eq!(lim_err.expect("must exceed max_body_bytes").code(), Some(HttpErrorCode::DecodeError));
  // Streaming path (HttpResponse::stream()) enforces declared Content-Length and drops abort guards on overflow.
  let mut fixed_stream = http.request("/fixed", req().max_body_bytes(5).signal(sig.clone()).timeout(5_000)).await.unwrap().stream();
  assert_eq!(fixed_stream.next().await.unwrap().unwrap_err().code(), Some(HttpErrorCode::DecodeError));
  assert!(fixed_stream.next().await.is_none());
  assert_eq!(sig.listener_count(), 0, "abort guard must be released when declared Content-Length fails in stream()");
  let mut chunked_stream = http.request("/chunked", req().max_body_bytes(6).signal(sig.clone()).timeout(5_000)).await.unwrap().stream();
  assert_eq!(sig.listener_count(), 0);
  let mut stream_lim_err = None;
  while let Some(item) = chunked_stream.next().await {
    if let Err(e) = item {
      stream_lim_err = Some(e);
      break;
    }
  }
  assert_eq!(stream_lim_err.expect("stream() must enforce max_body_bytes").code(), Some(HttpErrorCode::DecodeError));
  assert_eq!(sig.listener_count(), 0, "abort guard must be released immediately after stream() overflow");
  assert!(chunked_stream.next().await.is_none(), "stream() must return None after overflow");
  let mut to_cancel = http.request("/chunked", req().signal(sig.clone()).timeout(5_000)).await.unwrap();
  assert_eq!(sig.listener_count(), 0);
  assert!(to_cancel.chunk().await.unwrap().is_some());
  to_cancel.cancel();
  assert_eq!((sig.listener_count(), to_cancel.chunk().await.unwrap()), (0, None));
  for (path, status, is_client, is_server, expected_body) in [("/err-404", 404, true, false, "not-found-body"), ("/err-503", 503, false, true, "unavailable-body")] {
    let resp = http.request(path, req()).await.unwrap();
    assert_eq!((resp.is_client_error(), resp.is_server_error()), (is_client, is_server));
    let err = resp.error_for_status_ref().unwrap_err();
    assert_eq!((err.code(), err.status(), err.response().is_none()), (Some(HttpErrorCode::StatusError), Some(status), true));
    assert_eq!(resp.text().await.unwrap(), expected_body);
  }
});

// ECDSA P-256 test PKI (valid 2020-01-01 to 2120-01-01)
#[cfg(feature = "tls")]
pub const PROP_CA_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBpzCCAU2gAwIBAgICEAAwCgYIKoZIzj0EAwIwKTEnMCUGA1UEAwweQ29yZGlz
IFRMUyBQcm9wYWdhdGlvbiBUZXN0IENBMCAXDTIwMDEwMTAwMDAwMFoYDzIxMjAw
MTAxMDAwMDAwWjApMScwJQYDVQQDDB5Db3JkaXMgVExTIFByb3BhZ2F0aW9uIFRl
c3QgQ0EwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAARkCdkSxR0x6pBAaVged9M4
7vN6U+RFubBV/FMJpebBpW3sQYdcDAe1RGt9+oU0F6IA3cEVDpcODeiqygjXv1Qh
o2MwYTAPBgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIBBjAdBgNVHQ4EFgQU
1Dmu1AE4ar6fLC5GEEAb4cyFOUQwHwYDVR0jBBgwFoAU1Dmu1AE4ar6fLC5GEEAb
4cyFOUQwCgYIKoZIzj0EAwIDSAAwRQIhALl9VJPglpxxd4wz8s4V9phlPB151ggC
8EFj6MVIfIibAiAk/f15I5cxHcuywBUoUijnQkzpHLGcg54yf7W8VjLPQw==
-----END CERTIFICATE-----
";

#[cfg(feature = "tls")]
const PROP_SERVER_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBwDCCAWWgAwIBAgICEAEwCgYIKoZIzj0EAwIwKTEnMCUGA1UEAwweQ29yZGlz
IFRMUyBQcm9wYWdhdGlvbiBUZXN0IENBMCAXDTIwMDEwMTAwMDAwMFoYDzIxMjAw
MTAxMDAwMDAwWjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwWTATBgcqhkjOPQIBBggq
hkjOPQMBBwNCAATQ96d0daOogeofcQf+N27Prj4cnpAeU9KSZbQ/PQI6gE/TQpLF
RjnaBEUo4c+9oBWxKrV1araHdxQA8YvGMCFlo4GPMIGMMAkGA1UdEwQCMAAwDgYD
VR0PAQH/BAQDAgeAMBMGA1UdJQQMMAoGCCsGAQUFBwMBMBoGA1UdEQQTMBGCCWxv
Y2FsaG9zdIcEfwAAATAdBgNVHQ4EFgQUXlTMi82Pjsg30kk+nN4qaLMPjTAwHwYD
VR0jBBgwFoAU1Dmu1AE4ar6fLC5GEEAb4cyFOUQwCgYIKoZIzj0EAwIDSQAwRgIh
AMONEsRhBzNJK99j5/Rs0q6HAKchfftJ4q2gJRL8KH0qAiEAwYSmWqtY3cicJ2DR
rY8rvfVPeoBrtDYESeCRGmZNGS4=
-----END CERTIFICATE-----
";

#[cfg(feature = "tls")]
const PROP_SERVER_KEY_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgqk511j6LItg8FgRN
QMp3qN+uZws0wHRs8BsfGLwpF4+hRANCAATQ96d0daOogeofcQf+N27Prj4cnpAe
U9KSZbQ/PQI6gE/TQpLFRjnaBEUo4c+9oBWxKrV1araHdxQA8YvGMCFl
-----END PRIVATE KEY-----
";

#[cfg(feature = "tls")]
pub const TEST_CLIENT_A_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBpzCCAU2gAwIBAgICEAIwCgYIKoZIzj0EAwIwKTEnMCUGA1UEAwweQ29yZGlz
IFRMUyBQcm9wYWdhdGlvbiBUZXN0IENBMCAXDTIwMDEwMTAwMDAwMFoYDzIxMjAw
MTAxMDAwMDAwWjAaMRgwFgYDVQQDDA9jb3JkaXMtY2xpZW50LWEwWTATBgcqhkjO
PQIBBggqhkjOPQMBBwNCAAQtEWjOnhKMxKiUoslwajN6RlxBndM+QAyacerU/H8m
0dWIPFzM8bis+eKCVJEDBksePXtP9/V8M3vSKKEOSycoo3IwcDAJBgNVHRMEAjAA
MA4GA1UdDwEB/wQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcDAjAdBgNVHQ4EFgQU
ve3gYgVv7I6pyS7Zp8w8TGgxfUUwHwYDVR0jBBgwFoAU1Dmu1AE4ar6fLC5GEEAb
4cyFOUQwCgYIKoZIzj0EAwIDSAAwRQIhANdiVRr6HmYKkj7+9lE52dUeKgETxm+T
tshlGEZ2NYkjAiB0OtKd6NkEkUuzDYNRQ9o5FwgS56mFy/9olkjEcRGkfQ==
-----END CERTIFICATE-----
";

#[cfg(feature = "tls")]
pub const TEST_CLIENT_A_KEY_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgcfkOmEp1Tzp3D3lA
Haa1KtrJD1q4u8R+BL5pbP8u526hRANCAAQtEWjOnhKMxKiUoslwajN6RlxBndM+
QAyacerU/H8m0dWIPFzM8bis+eKCVJEDBksePXtP9/V8M3vSKKEOSyco
-----END PRIVATE KEY-----
";

#[cfg(feature = "tls")]
pub const TEST_CLIENT_B_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBqDCCAU2gAwIBAgICEAMwCgYIKoZIzj0EAwIwKTEnMCUGA1UEAwweQ29yZGlz
IFRMUyBQcm9wYWdhdGlvbiBUZXN0IENBMCAXDTIwMDEwMTAwMDAwMFoYDzIxMjAw
MTAxMDAwMDAwWjAaMRgwFgYDVQQDDA9jb3JkaXMtY2xpZW50LWIwWTATBgcqhkjO
PQIBBggqhkjOPQMBBwNCAAQHi7qDpzIKaqsDdEnbf8SQxwUkav833JB+TiTKhkKd
9BvZCmxXPWe5Dnm5BIVFbSFiATvW28+yN73QSYJNYsyMo3IwcDAJBgNVHRMEAjAA
MA4GA1UdDwEB/wQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcDAjAdBgNVHQ4EFgQU
owohjGt/778VoW0APR/fg+W8Rx8wHwYDVR0jBBgwFoAU1Dmu1AE4ar6fLC5GEEAb
4cyFOUQwCgYIKoZIzj0EAwIDSQAwRgIhAMl9lYDvPhNwIv9VgrFa2+yJHZv03XSz
PhWrRJw4yrtPAiEAkK7IKg2UPsc9n6GsSznuPZ+lKL+ecTdmbqEL9H/WyWQ=
-----END CERTIFICATE-----
";

#[cfg(feature = "tls")]
pub const TEST_CLIENT_B_KEY_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgob+nsfuGik50Essh
9SJM75M/CPFR1nf+HNlyChh5RaahRANCAAQHi7qDpzIKaqsDdEnbf8SQxwUkav83
3JB+TiTKhkKd9BvZCmxXPWe5Dnm5BIVFbSFiATvW28+yN73QSYJNYsyM
-----END PRIVATE KEY-----
";

#[cfg(feature = "tls")]
pub fn cert_der(pem: &str) -> Vec<u8> {
  pem_certs(pem)[0].as_ref().to_vec()
}

#[cfg(feature = "tls")]
pub fn mtls_config_a() -> HttpTlsConfig {
  HttpTlsConfig::new().with_webpki_roots(false).with_custom_ca_pem(PROP_CA_CERT_PEM.as_bytes()).with_client_identity_pem(TEST_CLIENT_A_CERT_PEM.as_bytes(), TEST_CLIENT_A_KEY_PEM.as_bytes())
}

#[cfg(feature = "tls")]
pub fn mtls_config_b() -> HttpTlsConfig {
  HttpTlsConfig::new().with_webpki_roots(false).with_custom_ca_pem(PROP_CA_CERT_PEM.as_bytes()).with_client_identity_pem(TEST_CLIENT_B_CERT_PEM.as_bytes(), TEST_CLIENT_B_KEY_PEM.as_bytes())
}

#[cfg(feature = "tls")]
#[derive(Clone, Copy)]
pub enum ServerKexMode {
  Hybrid,
  PqOnly,
  ClassicalOnly,
}

#[cfg(feature = "tls")]
fn build_server_config(require_client_auth: bool, kex_mode: ServerKexMode) -> Arc<ServerConfig> {
  let provider = match kex_mode {
    ServerKexMode::Hybrid => pq_crypto_provider(false),
    ServerKexMode::PqOnly => pq_crypto_provider(true),
    ServerKexMode::ClassicalOnly => {
      let mut p = aws_lc_rs::default_provider();
      p.kx_groups = vec![kx_group::X25519, kx_group::SECP256R1];
      Arc::new(p)
    }
  };
  let (server_certs, server_key) = (pem_certs(PROP_SERVER_CERT_PEM), pem_key(PROP_SERVER_KEY_PEM));
  let versions: &[&'static rustls::SupportedProtocolVersion] = match kex_mode {
    ServerKexMode::PqOnly => &[&rustls::version::TLS13],
    ServerKexMode::Hybrid | ServerKexMode::ClassicalOnly => &[&rustls::version::TLS13, &rustls::version::TLS12],
  };
  let builder = ServerConfig::builder_with_provider(Arc::clone(&provider)).with_protocol_versions(versions).unwrap();
  let mut cfg = if require_client_auth {
    let mut client_roots = RootCertStore::empty();
    for cert in pem_certs(PROP_CA_CERT_PEM) {
      client_roots.add(cert).unwrap();
    }
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(client_roots), Arc::clone(&provider)).build().expect("build mTLS client verifier");
    builder.with_client_cert_verifier(verifier).with_single_cert(server_certs, server_key).unwrap()
  } else {
    builder.with_no_client_auth().with_single_cert(server_certs, server_key).unwrap()
  };
  cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
  Arc::new(cfg)
}

#[cfg(feature = "tls")]
fn identify_client_label(peer_certs: Option<&[CertificateDer<'_>]>) -> &'static str {
  let Some(first) = peer_certs.and_then(|c| c.first()) else {
    return "none";
  };
  if first.as_ref() == cert_der(TEST_CLIENT_A_CERT_PEM).as_slice() {
    "client-a"
  } else if first.as_ref() == cert_der(TEST_CLIENT_B_CERT_PEM).as_slice() {
    "client-b"
  } else {
    "unknown"
  }
}

#[cfg(feature = "tls")]
pub async fn spawn_tls_server(require_client_auth: bool, kex_mode: ServerKexMode) -> (TestServer, Arc<AtomicUsize>) {
  let server_cfg = build_server_config(require_client_auth, kex_mode);
  let conn_counter = Arc::new(AtomicUsize::new(0));
  let conn_counter_srv = Arc::clone(&conn_counter);
  let flaky_hits = Arc::new(AtomicUsize::new(0));
  let server = spawn_tls_raw_server(server_cfg, move |stream| {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let mut conn_id: Option<usize> = None;
    loop {
      let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
          break pos;
        }
        match stream.read(&mut tmp) {
          Ok(0) | Err(_) => return,
          Ok(n) => buf.extend_from_slice(&tmp[..n]),
        }
      };
      let id = *conn_id.get_or_insert_with(|| conn_counter_srv.fetch_add(1, Ordering::SeqCst) + 1);
      let client_label = identify_client_label(stream.conn.peer_certificates());
      let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
      buf.drain(..header_end + 4);
      let path = head.lines().next().and_then(|line| line.split_whitespace().nth(1)).unwrap_or("/").to_owned();
      let wants_close = head.lines().any(|line| line.split_once(':').is_some_and(|(k, v)| k.eq_ignore_ascii_case("connection") && v.to_ascii_lowercase().contains("close")));
      let resp = if path == "/redirect" {
        "HTTP/1.1 302 Found\r\nLocation: /final\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n".to_owned()
      } else if path == "/flaky" && flaky_hits.fetch_add(1, Ordering::SeqCst) == 0 {
        "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nretry".to_owned()
      } else {
        let body = format!("conn={id}:client={client_label}:path={path}");
        let conn_hdr = if wants_close { "close" } else { "keep-alive" };
        format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: {conn_hdr}\r\n\r\n{body}", body.len())
      };
      if stream.write_all(resp.as_bytes()).is_err() || stream.flush().is_err() {
        return;
      }
      if wants_close {
        return;
      }
    }
  })
  .await;
  (server, conn_counter)
}

#[cfg(feature = "tls")]
#[test]
fn pq_provider_orders_x25519mlkem768_first_and_strict_mode_is_exclusive() {
  let hybrid = pq_crypto_provider(false);
  assert_eq!(hybrid.kx_groups[0].name(), NamedGroup::X25519MLKEM768);
  assert!(hybrid.kx_groups.len() > 1);
  let strict = pq_crypto_provider(true);
  assert_eq!(strict.kx_groups.len(), 1);
  assert_eq!(strict.kx_groups[0].name(), NamedGroup::X25519MLKEM768);
}

#[cfg(feature = "tls")]
#[test]
fn default_client_config_builds_with_webpki_roots_and_postcard_roundtrips() {
  let cfg = HttpTlsConfig::default();
  assert!(cfg.client_identity().is_none());
  assert!(!cfg.require_pq_kex());
  assert!(cfg.use_webpki_roots());
  assert!(cfg.custom_ca_certs_pem().is_empty());
  assert!(cfg.custom_ca_certs_der().is_empty());
  let bytes = to_postcard_bytes(&cfg).unwrap();
  let decoded: HttpTlsConfig = from_postcard_bytes(&bytes).unwrap();
  assert_eq!(decoded, cfg);
  let rustls_cfg = build_rustls_client_config(&cfg, vec![b"http/1.1".to_vec()]).unwrap();
  assert_eq!(rustls_cfg.alpn_protocols, vec![b"http/1.1".to_vec()]);
}

#[cfg(feature = "tls")]
#[test]
fn digest_memoizes_across_clones_and_merges_and_invalidates_on_mutation() {
  let base = HttpTlsConfig::new().with_session_cache_capacity(111);
  let expected = base.digest();
  let cloned = base.clone();
  let merged = HttpConfig::default().with_tls(base.clone()).merge(&HttpConfig::default());
  let fresh = HttpTlsConfig::new().with_session_cache_capacity(111);
  for cfg in [&cloned, merged.tls.as_ref().unwrap(), &fresh] {
    assert_eq!(cfg, &base);
    assert_eq!(cfg.digest(), expected);
  }
  let mutated_pq = cloned.clone().with_require_pq_kex(true);
  for mutated in [
    &mutated_pq,
    &cloned.clone().with_webpki_roots(false),
    &cloned.clone().with_session_cache_capacity(222),
    &cloned.clone().with_custom_ca_pem(b"dummy-pem".to_vec()),
    &cloned.clone().with_custom_ca_der(vec![0x30, 0x82]),
    &cloned.clone().with_client_identity_pem(b"cert".to_vec(), b"key".to_vec()),
  ] {
    assert_ne!(mutated.digest(), expected);
    assert_ne!(mutated, &base);
  }
  assert_eq!((base.digest(), cloned.digest()), (expected, expected));
  let decoded: HttpTlsConfig = from_postcard_bytes(&to_postcard_bytes(&mutated_pq).unwrap()).unwrap();
  assert_eq!((decoded.clone(), decoded.digest()), (mutated_pq.clone(), mutated_pq.digest()));
}

#[cfg(feature = "tls")]
#[test]
fn pq_provider_and_validated_tls_cache_reuse_arcs_and_never_cache_invalid() {
  let _tls_guard = tls_cache_read_guard_blocking();
  assert!(Arc::ptr_eq(&pq_crypto_provider(false), &pq_crypto_provider(false)));
  assert!(Arc::ptr_eq(&pq_crypto_provider(true), &pq_crypto_provider(true)));
  assert!(!Arc::ptr_eq(&pq_crypto_provider(false), &pq_crypto_provider(true)));
  let tls_1 = HttpTlsConfig::new().with_session_cache_capacity(313);
  let tls_2 = HttpTlsConfig::new().with_session_cache_capacity(313);
  validate_http_config(&HttpConfig::default().with_tls(tls_1.clone())).unwrap();
  let arc_1 = cached_http_rustls_client_config(&tls_1).unwrap();
  let arc_2 = cached_http_rustls_client_config(&tls_2).unwrap();
  assert!(Arc::ptr_eq(&arc_1, &arc_2));
  assert_eq!(arc_1.alpn_protocols, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
  let invalid_pem = HttpConfig::default().with_tls(HttpTlsConfig::new().with_custom_ca_pem("bad"));
  let invalid_der = HttpConfig::default().with_tls(HttpTlsConfig::new().with_custom_ca_der(vec![0xFF, 0x00]));
  for cfg in [&invalid_pem, &invalid_der] {
    let e1 = validate_http_config(cfg).expect_err("first validation must fail");
    let e2 = validate_http_config(cfg).expect_err("second validation must also fail");
    assert_eq!(e1.path, "tls");
    assert_eq!(e2.path, "tls");
    assert_eq!(e1.message, e2.message);
  }
}

#[cfg(feature = "tls")]
fn distinct_tls_config(session_cap: usize) -> HttpTlsConfig {
  HttpTlsConfig::new().with_session_cache_capacity(session_cap)
}

#[cfg(feature = "tls")]
fn contended_cached_builds(threads: usize, cfg: &HttpTlsConfig) -> Vec<Arc<rustls::ClientConfig>> {
  let barrier = Arc::new(Barrier::new(threads));
  thread::scope(|s| {
    let handles: Vec<_> = (0..threads)
      .map(|_| {
        let (c, b) = (cfg.clone(), Arc::clone(&barrier));
        s.spawn(move || {
          b.wait();
          cached_http_rustls_client_config(&c).expect("concurrent TLS config build must succeed")
        })
      })
      .collect();
    handles.into_iter().map(|h| h.join().expect("worker thread must not panic")).collect()
  })
}

#[cfg(feature = "tls")]
#[test]
fn concurrent_cached_tls_config_contention_converges_on_single_arc() {
  let _guard = tls_cache_exclusive_guard();
  const THREADS: usize = 16;
  let cold_cfg = distinct_tls_config(100_001);
  let builds_before = validated_tls_cache_builds();
  let cold_results = contended_cached_builds(THREADS, &cold_cfg);
  let canonical = &cold_results[0];
  for arc in &cold_results[1..] {
    assert!(Arc::ptr_eq(canonical, arc), "all contending threads must converge on the same cached RustlsClientConfig Arc");
  }
  assert_eq!(canonical.alpn_protocols, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
  assert!(validated_tls_cache_builds() > builds_before);
  let (builds_warm_before, hits_warm_before) = (validated_tls_cache_builds(), validated_tls_cache_hits());
  let warm_results = contended_cached_builds(THREADS, &cold_cfg);
  assert_eq!(validated_tls_cache_builds(), builds_warm_before, "warm lookups must never trigger additional builds");
  assert!(validated_tls_cache_hits() >= hits_warm_before + THREADS as u64);
  for arc in &warm_results {
    assert!(Arc::ptr_eq(canonical, arc));
  }
  const CONFIG_COUNT: usize = 4;
  const PER_CONFIG_THREADS: usize = 4;
  let multi_barrier = Arc::new(Barrier::new(CONFIG_COUNT * PER_CONFIG_THREADS));
  let multi_cfgs: Vec<_> = (0..CONFIG_COUNT).map(|i| distinct_tls_config(100_010 + i)).collect();
  let grouped: Vec<(usize, _)> = thread::scope(|s| {
    let mut handles = Vec::with_capacity(CONFIG_COUNT * PER_CONFIG_THREADS);
    for (idx, cfg) in multi_cfgs.iter().enumerate() {
      for _ in 0..PER_CONFIG_THREADS {
        let c = cfg.clone();
        let b = Arc::clone(&multi_barrier);
        handles.push(s.spawn(move || {
          b.wait();
          (idx, cached_http_rustls_client_config(&c).expect("multi-config concurrent build must succeed"))
        }));
      }
    }
    handles.into_iter().map(|h| h.join().expect("worker thread must not panic")).collect()
  });
  let mut per_cfg_canonical = Vec::with_capacity(CONFIG_COUNT);
  for idx in 0..CONFIG_COUNT {
    let arcs: Vec<_> = grouped.iter().filter(|(i, _)| *i == idx).map(|(_, a)| a).collect();
    assert_eq!(arcs.len(), PER_CONFIG_THREADS);
    for arc in &arcs[1..] {
      assert!(Arc::ptr_eq(arcs[0], arc), "threads for config {idx} must share one Arc");
    }
    per_cfg_canonical.push(Arc::clone(arcs[0]));
  }
  for i in 0..CONFIG_COUNT {
    for j in (i + 1)..CONFIG_COUNT {
      assert!(!Arc::ptr_eq(&per_cfg_canonical[i], &per_cfg_canonical[j]), "distinct TLS configs must map to distinct Arcs");
    }
  }
}

#[cfg(feature = "tls")]
#[test]
fn cached_tls_config_enforces_lru_eviction_beyond_capacity_cap() {
  let _guard = tls_cache_exclusive_guard();
  let cap = DEFAULT_VALIDATED_TLS_CACHE_CAPACITY;
  assert_eq!(cap, 64);
  let base_id = 200_000usize;
  let mut initial_arcs = Vec::with_capacity(cap);
  for i in 0..cap {
    let cfg = distinct_tls_config(base_id + i);
    let arc = cached_http_rustls_client_config(&cfg).expect("initial TLS cache fill must succeed");
    initial_arcs.push(arc);
  }
  assert_eq!(validated_tls_cache_len(), cap);
  let builds_before_touch = validated_tls_cache_builds();
  let hits_before_touch = validated_tls_cache_hits();
  let touched_0 = cached_http_rustls_client_config(&distinct_tls_config(base_id)).unwrap();
  assert!(Arc::ptr_eq(&initial_arcs[0], &touched_0), "entry 0 must still be cached before overflow");
  assert_eq!(validated_tls_cache_builds(), builds_before_touch);
  assert_eq!(validated_tls_cache_hits(), hits_before_touch + 1);
  let overflow_cfg = distinct_tls_config(base_id + cap);
  let overflow_arc = cached_http_rustls_client_config(&overflow_cfg).unwrap();
  assert_eq!(overflow_arc.alpn_protocols, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
  assert_eq!(validated_tls_cache_len(), cap, "cache length must stay capped at {cap}");
  let builds_before_recheck_0 = validated_tls_cache_builds();
  let recheck_0 = cached_http_rustls_client_config(&distinct_tls_config(base_id)).unwrap();
  assert!(Arc::ptr_eq(&initial_arcs[0], &recheck_0), "promoted MRU entry 0 must survive eviction");
  assert_eq!(validated_tls_cache_builds(), builds_before_recheck_0);
  let builds_before_recheck_1 = validated_tls_cache_builds();
  let rebuilt_1 = cached_http_rustls_client_config(&distinct_tls_config(base_id + 1)).unwrap();
  assert_eq!(validated_tls_cache_builds(), builds_before_recheck_1 + 1, "evicted LRU entry 1 must trigger a rebuild");
  assert!(!Arc::ptr_eq(&initial_arcs[1], &rebuilt_1), "rebuilt entry 1 must be a new Arc allocation");
  assert_eq!(validated_tls_cache_len(), cap);
  const EXTRA_THREADS: usize = 8;
  const PER_THREAD_INSERTS: usize = 4;
  let barrier = Arc::new(Barrier::new(EXTRA_THREADS));
  thread::scope(|s| {
    let handles: Vec<_> = (0..EXTRA_THREADS)
      .map(|t| {
        let b = Arc::clone(&barrier);
        s.spawn(move || {
          b.wait();
          for k in 0..PER_THREAD_INSERTS {
            let cfg = distinct_tls_config(base_id + cap + 100 + t * PER_THREAD_INSERTS + k);
            let arc = cached_http_rustls_client_config(&cfg).expect("concurrent overflow insert must succeed");
            assert_eq!(arc.alpn_protocols, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
            assert!(validated_tls_cache_len() <= cap, "cache size must never exceed {cap}");
          }
        })
      })
      .collect();
    for h in handles {
      h.join().expect("overflow worker thread must not panic");
    }
  });
  assert_eq!(validated_tls_cache_len(), cap);
}

#[cfg(feature = "tls")]
const TEST_CLIENT_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBnzCCAUWgAwIBAgICEAIwCgYIKoZIzj0EAwIwHjEcMBoGA1UEAwwTQ29yZGlz
IFRlc3QgUm9vdCBDQTAgFw0yMDAxMDEwMDAwMDBaGA8yMTIwMDEwMTAwMDAwMFow
HTEbMBkGA1UEAwwSY29yZGlzLW10bHMtY2xpZW50MFkwEwYHKoZIzj0CAQYIKoZI
zj0DAQcDQgAEvkKKMwBJIHDqi4sd+CPTI8ulma+FeW8JzHTF9irhjwQfVnVNt+/Q
sq3FnTGpxI6HSu3N8QAmlb3kGdEKXE3D+KNyMHAwCQYDVR0TBAIwADAOBgNVHQ8B
Af8EBAMCB4AwEwYDVR0lBAwwCgYIKwYBBQUHAwIwHQYDVR0OBBYEFLvd5u099Jpe
RZr8nPtleqqhAb3SMB8GA1UdIwQYMBaAFJI+nS8OFEC2ZM7P8OTHQRrSw8OyMAoG
CCqGSM49BAMCA0gAMEUCIQCpjXYc5Rt9K3B7lpYIQHVqMLlVJEZ7yBh5p6/ryKAV
PQIgAnRUDPYiLIvvFKTZZ+ljj9uwjSH7exunGe69KYgKgAw=
-----END CERTIFICATE-----
";

#[cfg(feature = "tls")]
const TEST_CLIENT_KEY_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgC1wXYhbn7id+Xwvo
nGmZiEJoGx6gIwZ8chNFe3+3uDmhRANCAAS+QoozAEkgcOqLix34I9Mjy6WZr4V5
bwnMdMX2KuGPBB9WdU2379CyrcWdManEjodK7c3xACaVveQZ0QpcTcP4
-----END PRIVATE KEY-----
";

#[cfg(feature = "tls")]
const TEST_CLIENT_SEC1_KEY_PEM: &str = "\
-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIAtcF2IW5+4nfl8L6JxpmYhCaBseoCMGfHITRXt/t7g5oAoGCCqGSM49
AwEHoUQDQgAEvkKKMwBJIHDqi4sd+CPTI8ulma+FeW8JzHTF9irhjwQfVnVNt+/Q
sq3FnTGpxI6HSu3N8QAmlb3kGdEKXE3D+A==
-----END EC PRIVATE KEY-----
";

#[cfg(feature = "tls")]
const TEST_UNTRUSTED_CLIENT_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBpDCCAUqgAwIBAgICIAEwCgYIKoZIzj0EAwIwHjEcMBoGA1UEAwwTQ29yZGlz
IFVudHJ1c3RlZCBDQTAgFw0yMDAxMDEwMDAwMDBaGA8yMTIwMDEwMTAwMDAwMFow
IjEgMB4GA1UEAwwXY29yZGlzLXVudHJ1c3RlZC1jbGllbnQwWTATBgcqhkjOPQIB
BggqhkjOPQMBBwNCAARmPhegqCUOoswgywfMrk9HkCoM8Am9sxlsHs7YUQ7B/KwU
iydeuoi/buOSEfbpdhmVlKFH40HaIjcS/FAnHR9oo3IwcDAJBgNVHRMEAjAAMA4G
A1UdDwEB/wQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcDAjAdBgNVHQ4EFgQUGGua
Gr1z3kycQ7awpFdxFs7qWFgwHwYDVR0jBBgwFoAUGB6rt1Zc4+6+sqmFXgBgtfLL
W3YwCgYIKoZIzj0EAwIDSAAwRQIgNJknesUsNkUY9DFfgOvUQIvlF3lT9FWbYIrH
QEs4qDkCIQDYlvRzg/Jk/1z3BoL/0ug0R9Hz8BlusM8Bx5zW4xvFJA==
-----END CERTIFICATE-----
";

#[cfg(feature = "tls")]
const TEST_UNTRUSTED_CLIENT_KEY_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgdcC5e1rsj83QSA8q
moNEHtqgT2KACeEmmu5NmSgVbTKhRANCAARmPhegqCUOoswgywfMrk9HkCoM8Am9
sxlsHs7YUQ7B/KwUiydeuoi/buOSEfbpdhmVlKFH40HaIjcS/FAnHR9o
-----END PRIVATE KEY-----
";

#[cfg(feature = "tls")]
fn build_mtls_server_config(require_pq_kex: bool) -> Arc<ServerConfig> {
  let mut client_roots = RootCertStore::empty();
  for cert in pem_certs(TEST_CA_CERT_PEM) {
    client_roots.add(cert).unwrap();
  }
  let provider = pq_crypto_provider(require_pq_kex);
  let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(client_roots), Arc::clone(&provider)).build().expect("build mTLS client verifier");
  let versions: &[&'static rustls::SupportedProtocolVersion] = if require_pq_kex { &[&rustls::version::TLS13] } else { &[&rustls::version::TLS13, &rustls::version::TLS12] };
  let mut cfg = ServerConfig::builder_with_provider(provider)
    .with_protocol_versions(versions)
    .unwrap()
    .with_client_cert_verifier(verifier)
    .with_single_cert(pem_certs(TEST_SERVER_CERT_PEM), pem_key(TEST_SERVER_KEY_PEM))
    .unwrap();
  cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
  Arc::new(cfg)
}

#[cfg(feature = "tls")]
async fn spawn_mtls_server(require_pq_kex: bool) -> (TestServer, Arc<AtomicUsize>) {
  let authed_count = Arc::new(AtomicUsize::new(0));
  let authed_srv = Arc::clone(&authed_count);
  let server = spawn_tls_raw_server(build_mtls_server_config(require_pq_kex), move |stream| {
    let (mut buf, mut tmp) = (Vec::new(), [0u8; 4096]);
    while let Ok(n @ 1..) = stream.read(&mut tmp) {
      buf.extend_from_slice(&tmp[..n]);
      if buf.windows(4).any(|w| w == b"\r\n\r\n") {
        break;
      }
    }
    let peer_certs = stream.conn.peer_certificates().map_or(0, |c| c.len());
    if peer_certs == 0 {
      return;
    }
    authed_srv.fetch_add(1, Ordering::SeqCst);
    let body = format!("mtls-ok:certs={peer_certs}");
    let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
    let _ = (stream.write_all(resp.as_bytes()), stream.flush());
  })
  .await;
  (server, authed_count)
}

#[cfg(feature = "tls")]
fn client_cert_der_bytes() -> Vec<u8> {
  pem_certs(TEST_CLIENT_CERT_PEM)[0].as_ref().to_vec()
}
#[cfg(feature = "tls")]
fn client_pkcs8_key_der_bytes() -> Vec<u8> {
  pem_key(TEST_CLIENT_KEY_PEM).secret_der().to_vec()
}
#[cfg(feature = "tls")]
fn client_sec1_key_der_bytes() -> Vec<u8> {
  pem_key(TEST_CLIENT_SEC1_KEY_PEM).secret_der().to_vec()
}

#[cfg(feature = "tls")]
fn make_http_with_tls(ctx: &Context, tls: HttpTlsConfig) -> Http {
  let transport = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().tls(tls)).expect("build transport"));
  Http::register_with_transport(ctx, HttpConfig::default(), transport).unwrap()
}

#[cfg(feature = "tls")]
http_test!(mtls_https_succeeds_with_pem_bundle_and_der_identities, {
  let (srv, authed_count) = spawn_mtls_server(false).await;
  let port = srv.port();
  let combined_pem = [TEST_CLIENT_CERT_PEM.as_bytes(), TEST_CLIENT_KEY_PEM.as_bytes()].concat();
  let cases = [
    ("separate-pem", test_tls_config().with_client_identity_pem(TEST_CLIENT_CERT_PEM.as_bytes(), TEST_CLIENT_KEY_PEM.as_bytes())),
    ("pem-bundle", test_tls_config().with_client_identity_pem_bundle(combined_pem)),
    ("der-pkcs8", test_tls_config().with_client_identity_der(vec![client_cert_der_bytes()], client_pkcs8_key_der_bytes())),
    ("der-sec1", test_tls_config().with_client_identity_der(vec![client_cert_der_bytes()], client_sec1_key_der_bytes())),
  ];
  for (label, tls_cfg) in cases {
    let ctx = Context::new();
    let http = make_http_with_tls(&ctx, tls_cfg);
    let resp = http.request(&format!("https://localhost:{port}/mtls/{label}"), req()).await.unwrap_or_else(|e| panic!("HTTPS mTLS failed for {label}: {e}"));
    assert_eq!(resp.status, 200);
    assert_eq!(resp.text().await.unwrap(), "mtls-ok:certs=1");
    ctx.fiber().dispose().await.unwrap();
  }
  assert_eq!(authed_count.load(Ordering::SeqCst), 4);
});

#[cfg(feature = "tls")]
http_test!(mtls_server_rejects_missing_and_untrusted_client_identities, {
  let (srv, authed_count) = spawn_mtls_server(false).await;
  let port = srv.port();
  for (path, tls) in [("/no-id", test_tls_config()), ("/untrusted", test_tls_config().with_client_identity_pem(TEST_UNTRUSTED_CLIENT_CERT_PEM.as_bytes(), TEST_UNTRUSTED_CLIENT_KEY_PEM.as_bytes()))] {
    let ctx = Context::new();
    let http = make_http_with_tls(&ctx, tls);
    let err = http.request(&format!("https://localhost:{port}{path}"), req().timeout(3_000)).await.expect_err("invalid client cert must be rejected");
    assert_ne!(err.code(), Some(HttpErrorCode::ConfigError));
    ctx.fiber().dispose().await.unwrap();
  }
  assert_eq!(authed_count.load(Ordering::SeqCst), 0);
});

#[cfg(feature = "tls")]
http_test!(mtls_preserves_strict_pq_x25519mlkem768_key_exchange, {
  let (srv, authed_count) = spawn_mtls_server(true).await;
  let port = srv.port();
  let strict_mtls = HttpTlsConfig::new()
    .with_webpki_roots(false)
    .with_custom_ca_pem(TEST_CA_CERT_PEM.as_bytes())
    .with_require_pq_kex(true)
    .with_client_identity_pem(TEST_CLIENT_CERT_PEM.as_bytes(), TEST_CLIENT_KEY_PEM.as_bytes());
  let rustls_cfg = build_rustls_client_config(&strict_mtls, vec![b"http/1.1".to_vec()]).expect("client tls");
  let (proto, kex_name, _) = crate::common::tls_pki::probe_tls_handshake(port, rustls_cfg).await;
  assert_eq!((proto, kex_name), (Some(ProtocolVersion::TLSv1_3), Some(NamedGroup::X25519MLKEM768)));
  let (ctx, http) = http_with_ntex(HttpConfig::default(), NtexTransportConfig::new().tls(strict_mtls));
  let resp = http.request(&format!("https://localhost:{port}/pq-mtls"), req()).await.expect("strict PQ mTLS HTTPS GET");
  assert_eq!((resp.status, resp.text().await.unwrap().as_str()), (200, "mtls-ok:certs=1"));
  ctx.fiber().dispose().await.unwrap();
  assert!(authed_count.load(Ordering::SeqCst) >= 1);
});

#[cfg(feature = "tls")]
#[test]
fn mtls_validation_and_builder_reject_invalid_and_mismatched_credentials() {
  let _tls_guard = tls_cache_read_guard_blocking();
  let invalid_cases: Vec<(&str, ClientIdentity)> = vec![
    ("empty-pem-cert", ClientIdentity::from_pem(Vec::<u8>::new(), TEST_CLIENT_KEY_PEM.as_bytes())),
    ("empty-pem-key", ClientIdentity::from_pem(TEST_CLIENT_CERT_PEM.as_bytes(), Vec::<u8>::new())),
    ("invalid-pem-cert", ClientIdentity::from_pem(b"not-a-cert".to_vec(), TEST_CLIENT_KEY_PEM.as_bytes())),
    ("invalid-pem-key", ClientIdentity::from_pem(TEST_CLIENT_CERT_PEM.as_bytes(), b"not-a-key".to_vec())),
    ("empty-pem-bundle", ClientIdentity::from_pem_bundle(vec![])),
    ("pem-bundle-missing-key", ClientIdentity::from_pem_bundle(TEST_CLIENT_CERT_PEM.as_bytes())),
    ("pem-bundle-missing-cert", ClientIdentity::from_pem_bundle(TEST_CLIENT_KEY_PEM.as_bytes())),
    ("empty-der-chain", ClientIdentity::from_der(vec![], client_pkcs8_key_der_bytes())),
    ("empty-der-cert-entry", ClientIdentity::from_der(vec![vec![]], client_pkcs8_key_der_bytes())),
    ("empty-der-key", ClientIdentity::from_der(vec![client_cert_der_bytes()], vec![])),
    ("invalid-der-cert", ClientIdentity::from_der(vec![vec![0xFF, 0x00]], client_pkcs8_key_der_bytes())),
    ("invalid-der-key", ClientIdentity::from_der(vec![client_cert_der_bytes()], vec![0xFF, 0x00, 0x01])),
    ("mismatched-cert-and-key", ClientIdentity::from_pem(TEST_CLIENT_CERT_PEM.as_bytes(), TEST_UNTRUSTED_CLIENT_KEY_PEM.as_bytes())),
  ];
  for (label, identity) in invalid_cases {
    let tls_cfg = test_tls_config().with_client_identity(identity);
    let http_cfg = HttpConfig::default().with_tls(tls_cfg.clone());
    let val_err = validate_http_config(&http_cfg).expect_err(&format!("validate_http_config must reject {label}"));
    if label.starts_with("empty-") {
      assert_eq!(val_err.path, "tls.clientIdentity");
    }
    let err = build_rustls_client_config(&tls_cfg, vec![b"http/1.1".to_vec()]).expect_err(&format!("build_rustls_client_config must reject {label}"));
    assert_eq!(err.code(), Some(HttpErrorCode::ConfigError), "expected ConfigError for {label}, got: {err}");
    let transport_err = NtexHttpTransport::with_config(NtexTransportConfig::new().tls(tls_cfg.clone())).err().unwrap_or_else(|| panic!("with_config must reject {label}"));
    assert_err_code(&transport_err, HttpErrorCode::ConfigError);
    let ctx = Context::new();
    let reg_err = Http::register(&ctx, http_cfg).err().unwrap_or_else(|| panic!("Http::register must reject {label}"));
    assert!(!reg_err.to_string().is_empty(), "Http::register must return descriptive error for {label}");
  }
}

#[cfg(feature = "tls")]
#[test]
fn mtls_debug_redacts_real_private_keys_and_postcard_roundtrips() {
  let key_marker = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgC1wXYhbn7id+Xwvo";
  let bundle = [TEST_CLIENT_CERT_PEM.as_bytes(), TEST_CLIENT_KEY_PEM.as_bytes()].concat();
  let der_key = client_pkcs8_key_der_bytes();
  let der_prefix = format!("{}, {}, {}, {}", der_key[0], der_key[1], der_key[2], der_key[3]);
  for cfg in [
    HttpTlsConfig::new().with_client_identity_pem(TEST_CLIENT_CERT_PEM.as_bytes(), TEST_CLIENT_KEY_PEM.as_bytes()),
    HttpTlsConfig::new().with_client_identity_pem_bundle(bundle),
    HttpTlsConfig::new().with_client_identity_der(vec![client_cert_der_bytes()], der_key),
  ] {
    for dbg in [format!("{cfg:?}"), format!("{:?}", HttpConfig::default().with_tls(cfg.clone()))] {
      assert!(dbg.contains("[REDACTED]"), "missing [REDACTED]: {dbg}");
      assert!(!dbg.contains(key_marker) && !dbg.contains("BEGIN PRIVATE KEY") && !dbg.contains(&der_prefix), "private key material leaked in Debug output: {dbg}");
    }
    let decoded: HttpTlsConfig = from_postcard_bytes(&to_postcard_bytes(&cfg).unwrap()).unwrap();
    assert_eq!(decoded, cfg);
  }
}

#[cfg(feature = "tls")]
fn req_with_config(cfg: HttpConfig) -> RequestConfig {
  RequestConfig { config: cfg, ..req() }
}

#[cfg(feature = "tls")]
fn register_with_workers(workers: usize) -> (Context, Arc<NtexHttpTransport>, Http) {
  let ctx = Context::new();
  let transport = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(workers)).unwrap());
  let root = Http::register_with_transport(&ctx, HttpConfig::default(), Arc::clone(&transport) as Arc<dyn cordis_http::HttpTransport>).unwrap();
  (ctx, transport, root)
}

#[cfg(feature = "tls")]
http_test!(extended_client_custom_ca_and_mtls_succeeds_while_root_fails, {
  let (srv, _conns) = spawn_tls_server(true, ServerKexMode::Hybrid).await;
  let port = srv.port();
  let (ctx, transport, root) = register_with_workers(2);
  assert_eq!(transport.thread_count(), 0, "transport construction must not eagerly spawn worker threads");
  let root_err = root.request(&format!("https://localhost:{port}/root"), req().timeout(3_000)).await.expect_err("root client must fail verification against custom CA mTLS server");
  assert_ne!(root_err.code(), Some(HttpErrorCode::ConfigError));
  let after_root_threads = transport.thread_count();
  assert_eq!(after_root_threads, 2, "fallback workers spawn lazily on first request outside ntex System");
  let extended = root.extend(HttpConfig::default().with_tls(mtls_config_a()));
  let resp = extended.request(&format!("https://localhost:{port}/extended"), req()).await.expect("extended client HTTPS mTLS must succeed");
  assert_eq!(resp.status, 200);
  let body = resp.text().await.unwrap();
  assert!(body.contains("client=client-a:path=/extended"), "unexpected body: {body}");
  assert_eq!(transport.thread_count(), after_root_threads, "custom TLS overrides must not spawn additional ntex worker threads");
  ctx.fiber().dispose().await.unwrap();
});

#[cfg(feature = "tls")]
http_test!(context_intercept_and_per_request_override_enforce_pq_and_ca_for_http, {
  let (pq_srv, _) = spawn_tls_server(false, ServerKexMode::PqOnly).await;
  let (classical_srv, _) = spawn_tls_server(false, ServerKexMode::ClassicalOnly).await;
  let root_tls = HttpTlsConfig::new().with_webpki_roots(false).with_custom_ca_pem(PROP_CA_CERT_PEM.as_bytes()).with_require_pq_kex(false);
  let strict_pq_tls = HttpTlsConfig::new().with_webpki_roots(false).with_custom_ca_pem(PROP_CA_CERT_PEM.as_bytes()).with_require_pq_kex(true);
  let (ctx, root) = http_client(HttpConfig::default().with_tls(root_tls));
  let baseline = root.request(&format!("https://localhost:{}/baseline", classical_srv.port()), req()).await.expect("root client must connect to classical-only server");
  assert_eq!(baseline.status, 200);
  let child_ctx = ctx.extend().intercept::<Http>(HttpConfig::default().with_tls(strict_pq_tls.clone()));
  let intercepted_http = root.for_context(&child_ctx);
  let pq_resp = intercepted_http.request(&format!("https://localhost:{}/intercept-pq", pq_srv.port()), req()).await.expect("intercepted strict PQ HTTP must succeed against PQ server");
  assert_eq!(pq_resp.status, 200);
  let classical_err = intercepted_http
    .request(&format!("https://localhost:{}/intercept-classical", classical_srv.port()), req().timeout(3_000))
    .await
    .expect_err("intercepted strict PQ HTTP must reject classical-only server");
  assert_ne!(classical_err.code(), Some(HttpErrorCode::ConfigError));
  let req_pq_resp = root
    .request(&format!("https://localhost:{}/per-req-pq", pq_srv.port()), req_with_config(HttpConfig::default().with_tls(strict_pq_tls.clone())))
    .await
    .expect("per-request strict PQ HTTP must succeed against PQ server");
  assert_eq!(req_pq_resp.status, 200);
  let per_req_err = root
    .request(&format!("https://localhost:{}/per-req-classical", classical_srv.port()), req_with_config(HttpConfig::default().with_tls(strict_pq_tls)).timeout(3_000))
    .await
    .expect_err("per-request strict PQ HTTP must reject classical-only server");
  assert_err_code(&per_req_err, HttpErrorCode::NetworkError);
  ctx.fiber().dispose().await.unwrap();
});

#[cfg(feature = "tls")]
http_test!(distinct_mtls_identities_never_share_pooled_keep_alive_connections, {
  let (srv, conn_counter) = spawn_tls_server(true, ServerKexMode::Hybrid).await;
  let addr = srv.addr();
  let url = format!("https://localhost:{}/pool", srv.port());
  let (ctx, _transport, root) = register_with_workers(1);
  let client_a = root.extend(HttpConfig::default().with_tls(mtls_config_a()));
  let client_b = root.extend(HttpConfig::default().with_tls(mtls_config_b()));
  let a1 = client_a.request(&url, req()).await.unwrap().text().await.unwrap();
  let b1 = client_b.request(&url, req()).await.unwrap().text().await.unwrap();
  let a2 = client_a.request(&url, req()).await.unwrap().text().await.unwrap();
  let b2 = client_b.request(&url, req()).await.unwrap().text().await.unwrap();
  assert!(a1.contains("client=client-a"), "a1={a1}");
  assert!(b1.contains("client=client-b"), "b1={b1}");
  assert_eq!(a1, a2, "client-a should reuse its own keep-alive socket");
  assert_eq!(b1, b2, "client-b should reuse its own keep-alive socket");
  assert_ne!(a1.split(':').next(), b1.split(':').next(), "client-a and client-b must never share a keep-alive connection: a1={a1}, b1={b1}");
  assert_eq!(conn_counter.load(Ordering::SeqCst), 2);
  let timeout_cfg = HttpConfig { connect_timeout: Some(3_000), ..HttpConfig::default() };
  let a_to = client_a.request(&url, req_with_config(timeout_cfg.clone())).await.unwrap().text().await.unwrap();
  let b_to = client_b.request(&url, req_with_config(timeout_cfg)).await.unwrap().text().await.unwrap();
  assert!(a_to.contains("client=client-a"), "a_to={a_to}");
  assert!(b_to.contains("client=client-b"), "b_to={b_to}");
  assert_ne!(a_to.split(':').next(), b_to.split(':').next());
  let a_pin = client_a.request(&url, req().pinned_addrs(vec![addr])).await.unwrap().text().await.unwrap();
  let b_pin = client_b.request(&url, req().pinned_addrs(vec![addr])).await.unwrap().text().await.unwrap();
  assert!(a_pin.contains("client=client-a"), "a_pin={a_pin}");
  assert!(b_pin.contains("client=client-b"), "b_pin={b_pin}");
  assert_ne!(a_pin.split(':').next(), b_pin.split(':').next());
  ctx.fiber().dispose().await.unwrap();
});

#[cfg(feature = "tls")]
http_test!(invalid_tls_override_fails_closed_for_http, {
  let (ctx, root) = http_client(HttpConfig::default());
  let invalid_configs: Vec<(&str, HttpTlsConfig)> = vec![
    ("invalid-pem-ca", HttpTlsConfig::new().with_custom_ca_pem(b"not-a-pem-cert".to_vec())),
    ("invalid-pem-client-key", HttpTlsConfig::new().with_client_identity_pem(TEST_CLIENT_A_CERT_PEM.as_bytes(), b"not-a-private-key".to_vec())),
    ("invalid-der-client-key", HttpTlsConfig::new().with_client_identity(ClientIdentity::from_der(vec![cert_der(TEST_CLIENT_A_CERT_PEM)], vec![0xFF, 0x00, 0x01]))),
    ("mismatched-cert-and-key", HttpTlsConfig::new().with_client_identity_pem(TEST_CLIENT_A_CERT_PEM.as_bytes(), TEST_CLIENT_B_KEY_PEM.as_bytes())),
  ];
  for (label, bad_tls) in invalid_configs {
    let extended = root.extend(HttpConfig::default().with_tls(bad_tls));
    let http_err = extended.request("https://127.0.0.1:1/never-dialed", req()).await.expect_err(&format!("HTTP must fail closed for {label}"));
    assert_eq!(http_err.code(), Some(HttpErrorCode::ConfigError), "expected ConfigError for HTTP {label}, got: {http_err}");
  }
  ctx.fiber().dispose().await.unwrap();
});

#[cfg(feature = "tls")]
#[tokio::test]
async fn tls_config_cache_hits_on_repeated_overrides_and_bypasses_root_digest() {
  let _tls_guard = tls_cache_write_guard().await;
  let (srv, _) = spawn_tls_server(true, ServerKexMode::Hybrid).await;
  let port = srv.port();
  let (ctx, transport, root) = register_with_workers(2);
  let builds_0 = transport.tls_cache_builds();
  let root_err = root
    .request(&format!("https://localhost:{port}/root-match"), req_with_config(HttpConfig::default().with_tls(HttpTlsConfig::default())).timeout(2_000))
    .await
    .expect_err("default TLS roots must reject self-signed mTLS test server");
  assert_err_code(&root_err, HttpErrorCode::NetworkError);
  assert_eq!(transport.tls_cache_builds(), builds_0);
  let unique_a = mtls_config_a().with_session_cache_capacity(911);
  let builds_before_a = transport.tls_cache_builds();
  let hits_before_a = transport.tls_cache_hits();
  let client_a = root.extend(HttpConfig::default().with_tls(unique_a.clone()));
  for i in 0..4 {
    let resp = client_a.request(&format!("https://localhost:{port}/cached-a-{i}"), req()).await.expect("cached mTLS A request must succeed");
    assert_eq!(resp.status, 200);
  }
  for i in 0..3 {
    let resp =
      root.request(&format!("https://localhost:{port}/override-a-{i}"), req_with_config(HttpConfig::default().with_tls(unique_a.clone()))).await.expect("override mTLS A request must succeed");
    assert_eq!(resp.status, 200);
  }
  assert!(transport.tls_cache_len() >= 1);
  assert!(transport.tls_cache_builds() > builds_before_a);
  assert!(transport.tls_cache_hits() >= hits_before_a + 3);
  let unique_b = mtls_config_b().with_session_cache_capacity(912);
  let builds_before_b = transport.tls_cache_builds();
  let hits_before_b = transport.tls_cache_hits();
  let client_b = root.extend(HttpConfig::default().with_tls(unique_b.clone()));
  for i in 0..2 {
    let resp = client_b.request(&format!("https://localhost:{port}/cached-b-{i}"), req()).await.expect("cached mTLS B request must succeed");
    assert_eq!(resp.status, 200);
  }
  let resp = root.request(&format!("https://localhost:{port}/override-b"), req_with_config(HttpConfig::default().with_tls(unique_b))).await.expect("override mTLS B request must succeed");
  assert_eq!(resp.status, 200);
  assert!(transport.tls_cache_len() >= 2);
  assert!(transport.tls_cache_builds() > builds_before_b);
  assert!(transport.tls_cache_hits() > hits_before_b);
  ctx.fiber().dispose().await.unwrap();
}

#[cfg(feature = "tls")]
http_test!(redirects_and_retries_preserve_resolved_tls_override, {
  let (srv, _) = spawn_tls_server(true, ServerKexMode::Hybrid).await;
  let port = srv.port();
  let (ctx, root) = http_client(HttpConfig::default());
  let extended = root.extend(HttpConfig {
    tls: Some(mtls_config_a()),
    redirect: Some(RedirectMode::Follow),
    retry: Some(RetryConfig { max_retries: Some(2), delay: Some(10), ..RetryConfig::default() }),
    ..HttpConfig::default()
  });
  let redirect_resp = extended.request(&format!("https://localhost:{port}/redirect"), req()).await.expect("redirect with mTLS override must succeed");
  assert_eq!(redirect_resp.status, 200);
  let redirect_body = redirect_resp.text().await.unwrap();
  assert!(redirect_body.contains("client=client-a:path=/final"), "unexpected redirect body: {redirect_body}");
  let retry_resp = extended.request(&format!("https://localhost:{port}/flaky"), req()).await.expect("retry with mTLS override must succeed");
  assert_eq!(retry_resp.status, 200);
  let retry_body = retry_resp.text().await.unwrap();
  assert!(retry_body.contains("client=client-a:path=/flaky"), "unexpected retry body: {retry_body}");
  ctx.fiber().dispose().await.unwrap();
});

#[cfg(feature = "tls")]
#[tokio::test]
async fn shared_validated_tls_cache_builds_once_across_validation_and_requests() {
  let _tls_guard = tls_cache_write_guard().await;
  let (srv, _) = spawn_tls_server(true, ServerKexMode::Hybrid).await;
  let url = format!("https://localhost:{}/shared-cache", srv.port());
  let (ctx, transport, root) = register_with_workers(1);
  let make_unique_mtls = || mtls_config_a().with_session_cache_capacity(777);
  let tls_initial = make_unique_mtls();
  let builds_before = validated_tls_cache_builds();
  validate_http_config(&HttpConfig::default().with_tls(tls_initial.clone())).unwrap();
  let cached_after_validate = cached_http_rustls_client_config(&tls_initial).unwrap();
  let hits_before_reqs = transport.tls_cache_hits();
  let client = root.extend(HttpConfig::default().with_tls(tls_initial.clone()));
  for _ in 0..3 {
    let resp = client.request(&url, req()).await.unwrap();
    assert_eq!(resp.status, 200);
  }
  let fresh_tls = make_unique_mtls();
  assert_eq!(fresh_tls.digest(), tls_initial.digest());
  let cached_from_fresh = cached_http_rustls_client_config(&fresh_tls).unwrap();
  assert!(Arc::ptr_eq(&cached_after_validate, &cached_from_fresh));
  let fresh_resp = root.request(&url, req_with_config(HttpConfig::default().with_tls(fresh_tls))).await.unwrap();
  assert_eq!(fresh_resp.status, 200);
  assert_eq!(validated_tls_cache_builds(), builds_before + 1);
  assert!(transport.tls_cache_len() >= 1);
  assert!(transport.tls_cache_hits() >= hits_before_reqs + 3);
  ctx.fiber().dispose().await.unwrap();
}

#[cfg(feature = "tls")]
fn version_label(v: Version) -> &'static str {
  match v {
    Version::HTTP_2 => "HTTP/2.0",
    Version::HTTP_11 => "HTTP/1.1",
    Version::HTTP_10 => "HTTP/1.0",
    Version::HTTP_09 => "HTTP/0.9",
    Version::HTTP_3 => "HTTP/3.0",
    _ => "UNKNOWN",
  }
}

#[cfg(feature = "tls")]
struct ServerState {
  barrier: Arc<tokio::sync::Barrier>,
  in_flight: AtomicUsize,
  peak_in_flight: AtomicUsize,
  slow_started: Arc<Notify>,
  slow_release: Arc<Notify>,
  slow_released: std::sync::atomic::AtomicBool,
}

#[cfg(feature = "tls")]
struct TestTlsServer {
  port: u16,
  state: Arc<ServerState>,
  server: ntex::server::Server,
  system: ntex::rt::System,
  thread: Option<JoinHandle<()>>,
}

#[cfg(feature = "tls")]
impl TestTlsServer {
  fn spawn(alpn: Vec<Vec<u8>>, barrier_size: usize) -> Self {
    let listener = bind_std_loopback();
    let port = listener.local_addr().unwrap().port();
    let state = Arc::new(ServerState {
      barrier: Arc::new(tokio::sync::Barrier::new(barrier_size)),
      in_flight: AtomicUsize::new(0),
      peak_in_flight: AtomicUsize::new(0),
      slow_started: Arc::new(Notify::new()),
      slow_release: Arc::new(Notify::new()),
      slow_released: std::sync::atomic::AtomicBool::new(false),
    });
    let provider = pq_crypto_provider(false);
    let identity = Identity::from_pem_with_provider(TEST_SERVER_CERT_PEM.as_bytes(), TEST_SERVER_KEY_PEM.as_bytes(), Arc::clone(&provider)).expect("build server TLS identity");
    let tls_cfg = TlsServerConfig::new(identity).rustls_provider(provider).alpn(alpn);
    let (tx, rx) = std::sync::mpsc::channel();
    let st_srv = Arc::clone(&state);
    let thread = std::thread::Builder::new()
      .name("cordis-h2-test-server".into())
      .spawn(move || {
        ntex::rt::System::new("cordis-h2-test-server", ntex::rt::DefaultRuntime).block_on(async move {
          let scfg = SharedCfg::new("cordis-h2-test-server").add(HttpServiceConfig::new());
          let builder = web::HttpServer::new(async move |_| {
            let st = Arc::clone(&st_srv);
            App::new().default_service(web::to(move |req: HttpRequest, body: NtexBytes| handle_request(Arc::clone(&st), req, body)))
          })
          .workers(1)
          .disable_signals();
          let srv = builder.listen_tls(listener, &tls_cfg, Rustls, scfg).expect("listen_tls").run();
          let _ = tx.send((srv.clone(), ntex::rt::System::current()));
          let _ = srv.await;
        });
      })
      .expect("spawn test TLS server thread");
    let (server, system) = rx.recv_timeout(Duration::from_secs(10)).expect("receive server handle within 10s");
    Self { port, state, server, system, thread: Some(thread) }
  }

  async fn shutdown(mut self) {
    self.state.slow_released.store(true, Ordering::Release);
    self.state.slow_release.notify_waiters();
    let _ = self.server.stop(false).await;
    self.system.stop();
    if let Some(t) = self.thread.take() {
      let _ = tokio::task::spawn_blocking(move || {
        let _ = t.join();
      })
      .await;
    }
  }
}

#[cfg(feature = "tls")]
impl Drop for TestTlsServer {
  fn drop(&mut self) {
    self.state.slow_released.store(true, Ordering::Release);
    self.state.slow_release.notify_waiters();
    drop(self.server.stop(false));
    self.system.stop();
    if let Some(t) = self.thread.take() {
      let _ = t.join();
    }
  }
}

#[cfg(feature = "tls")]
async fn handle_request(state: Arc<ServerState>, req: HttpRequest, body: NtexBytes) -> NtexHttpResponse {
  let proto = version_label(req.version());
  match req.path() {
    "/version" => NtexHttpResponse::Ok().header("x-proto", proto).body(proto),
    "/echo" => {
      let client_hdr = req.headers().get("x-client-header").and_then(|v| v.to_str().ok()).unwrap_or("");
      let body_str = String::from_utf8_lossy(&body);
      NtexHttpResponse::Ok().header("x-proto", proto).body(format!("proto={proto};hdr={client_hdr};body={body_str}"))
    }
    "/barrier" => {
      let cur = state.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
      state.peak_in_flight.fetch_max(cur, Ordering::SeqCst);
      tokio::time::timeout(Duration::from_secs(10), state.barrier.wait()).await.expect("TestTlsServer /barrier timed out waiting for peers");
      let peak = state.peak_in_flight.load(Ordering::SeqCst);
      state.in_flight.fetch_sub(1, Ordering::SeqCst);
      let query = req.query_string();
      NtexHttpResponse::Ok().header("x-proto", proto).body(format!("proto={proto};query={query};peak={peak}"))
    }
    "/slow" => {
      let mut release = std::pin::pin!(state.slow_release.notified());
      release.as_mut().enable();
      state.slow_started.notify_one();
      if !state.slow_released.load(Ordering::Acquire) {
        tokio::time::timeout(Duration::from_secs(10), release).await.expect("TestTlsServer /slow handler was not released within 10s");
      }
      NtexHttpResponse::Ok().header("x-proto", proto).body("slow-done")
    }
    "/status/404" => NtexHttpResponse::builder(StatusCode::NOT_FOUND).header("x-proto", proto).body("missing"),
    "/status/500" => NtexHttpResponse::builder(StatusCode::INTERNAL_SERVER_ERROR).header("x-proto", proto).body("boom"),
    _ => NtexHttpResponse::NotFound().header("x-proto", proto).body("unknown"),
  }
}

#[cfg(feature = "tls")]
fn make_http(ctx: &Context, workers: usize, tls: HttpTlsConfig) -> Http {
  let transport = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(workers).pool_limit(16).tls(tls)).expect("build NtexHttpTransport"));
  Http::register_with_transport(ctx, HttpConfig::default(), transport).expect("register Http")
}

#[cfg(feature = "tls")]
async fn assert_version_and_echo(http: &Http, port: u16, proto: &str, hdr: &str, body: &str) {
  let get_resp = http.get(format!("https://127.0.0.1:{port}/version")).send().await.expect("GET /version");
  assert_eq!((get_resp.status, get_resp.headers.get("x-proto")), (200, Some(proto)));
  assert_eq!(get_resp.text().await.unwrap(), proto);
  let post_resp = http.post(format!("https://127.0.0.1:{port}/echo")).header("x-client-header", hdr).body(body.to_owned()).send().await.expect("POST /echo");
  assert_eq!((post_resp.status, post_resp.headers.get("x-proto")), (200, Some(proto)));
  assert_eq!(post_resp.text().await.unwrap(), format!("proto={proto};hdr={hdr};body={body}"));
}

#[cfg(feature = "tls")]
http_test!(h2_alpn_negotiation_and_request_response_roundtrip, {
  let srv = TestTlsServer::spawn(vec![b"h2".to_vec(), b"http/1.1".to_vec()], 1);
  let tls = test_tls_config();
  let rustls_cfg = build_rustls_client_config(&tls, vec![b"h2".to_vec(), b"http/1.1".to_vec()]).unwrap();
  let (_, _, negotiated_alpn) = crate::common::tls_pki::probe_tls_handshake(srv.port, rustls_cfg).await;
  assert_eq!(negotiated_alpn.as_deref(), Some(b"h2".as_slice()));
  let ctx = Context::new();
  let http = make_http(&ctx, 1, tls);
  assert_version_and_echo(&http, srv.port, "HTTP/2.0", "cordis-h2", "hello-http2-payload").await;
  ctx.fiber().dispose().await.unwrap();
  srv.shutdown().await;
});

#[cfg(feature = "tls")]
http_test!(h2_multiplexed_concurrent_requests_over_single_worker, {
  const CONCURRENCY: usize = 4;
  let srv = TestTlsServer::spawn(vec![b"h2".to_vec()], CONCURRENCY);
  let ctx = Context::new();
  let http = make_http(&ctx, 1, test_tls_config());
  let futs = (0..CONCURRENCY).map(|i| {
    let http = http.clone();
    let url = format!("https://127.0.0.1:{}/barrier?id={i}", srv.port);
    async move {
      let resp = http.get(url).timeout(5_000).send().await.unwrap_or_else(|e| panic!("H2 multiplexed request {i} failed: {e}"));
      assert_eq!((resp.status, resp.headers.get("x-proto")), (200, Some("HTTP/2.0")));
      (i, resp.text().await.unwrap())
    }
  });
  for (i, text) in futures_util::future::join_all(futs).await {
    assert!(text.starts_with(&format!("proto=HTTP/2.0;query=id={i};")), "unexpected H2 barrier response for {i}: {text}");
  }
  assert!(srv.state.peak_in_flight.load(Ordering::SeqCst) >= CONCURRENCY, "expected at least {CONCURRENCY} concurrent in-flight H2 streams");
  ctx.fiber().dispose().await.unwrap();
  srv.shutdown().await;
});

#[cfg(feature = "tls")]
http_test!(h2_error_handling_cancellation_and_timeout, {
  let srv = TestTlsServer::spawn(vec![b"h2".to_vec()], 1);
  let ctx = Context::new();
  let http = make_http(&ctx, 1, test_tls_config());
  for (path, status) in [("/status/404", 404), ("/status/500", 500)] {
    let err = http.get(format!("https://127.0.0.1:{}{path}", srv.port)).send().await.unwrap().error_for_status().expect_err("must produce StatusError");
    assert_status_err(&err, status);
  }
  let ctrl = AbortController::new();
  let sig = ctrl.signal();
  let started = Arc::clone(&srv.state.slow_started);
  let abort_task = tokio::spawn(async move {
    timed(started.notified(), "H2 slow handler must start before abort").await;
    ctrl.abort_with_reason("cancel-h2-stream");
  });
  let cancel_err = http.get(format!("https://127.0.0.1:{}/slow", srv.port)).signal(sig).send().await.expect_err("aborted H2 request must return Aborted");
  abort_task.await.unwrap();
  assert_err_code(&cancel_err, HttpErrorCode::Aborted);
  assert!(cancel_err.message().contains("cancel-h2-stream"));
  let after_cancel = http.get(format!("https://127.0.0.1:{}/version", srv.port)).send().await.expect("H2 client must recover after cancelled stream");
  assert_eq!((after_cancel.status, after_cancel.headers.get("x-proto")), (200, Some("HTTP/2.0")));
  assert_eq!(after_cancel.text().await.unwrap(), "HTTP/2.0");
  let timeout_err = http.get(format!("https://127.0.0.1:{}/slow", srv.port)).timeout(150).send().await.expect_err("slow H2 request must time out");
  assert_err_code(&timeout_err, HttpErrorCode::Timeout);
  ctx.fiber().dispose().await.unwrap();
  srv.shutdown().await;
});

#[cfg(feature = "tls")]
http_test!(h2_client_falls_back_to_http11_when_server_only_offers_http11, {
  let srv = TestTlsServer::spawn(vec![b"http/1.1".to_vec()], 1);
  let ctx = Context::new();
  let http = make_http(&ctx, 1, test_tls_config());
  assert_version_and_echo(&http, srv.port, "HTTP/1.1", "fallback-h1", "fallback-body").await;
  ctx.fiber().dispose().await.unwrap();
  srv.shutdown().await;
});

http_test!(#[cfg(feature = "compression")] current_thread compressed_response_streaming_does_not_block_concurrent_tokio_tasks, {
  let payload = prng_bytes(0x9e37_79b9_7f4a_7c15, 2 * 1024 * 1024, 0x3f);
  let gz = Arc::new(crate::common::compression::gzip_bytes(&payload));
  let br = Arc::new(crate::common::compression::brotli_bytes(&payload));
  let (gz_srv, br_srv) = (Arc::clone(&gz), Arc::clone(&br));
  let server = spawn_raw_server(move |mut sock| {
    let (gz_c, br_c) = (Arc::clone(&gz_srv), Arc::clone(&br_srv));
    async move {
      let mut leftover = Vec::new();
      let Some((req_line, _, _)) = read_http_request(&mut sock, &mut leftover).await else {
        return;
      };
      let (enc, data) = if req_line.contains("/br") { ("br", br_c) } else { ("gzip", gz_c) };
      let head = format!("HTTP/1.1 200 OK\r\nContent-Encoding: {enc}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n");
      let _ = sock.write_all(head.as_bytes()).await;
      for chunk in data.chunks(16 * 1024) {
        let frame_head = format!("{:x}\r\n", chunk.len());
        if sock.write_all(frame_head.as_bytes()).await.is_err() || sock.write_all(chunk).await.is_err() || sock.write_all(b"\r\n").await.is_err() {
          return;
        }
        let _ = sock.flush().await;
      }
      let _ = sock.write_all(b"0\r\n\r\n").await;
      let _ = sock.flush().await;
    }
  })
  .await;
  let (ctx, http) = http_default();
  for path in ["/gzip", "/br"] {
    let (progressed_tx, mut progressed_rx) = tokio::sync::oneshot::channel::<()>();
    let probe = tokio::spawn(async move {
      let _ = progressed_tx.send(());
    });
    let decoded = http.get(server.url_for(path)).send().await.unwrap().bytes().await.unwrap();
    assert!(progressed_rx.try_recv().is_ok(), "concurrent Tokio task must make progress during {path} decompression");
    probe.await.unwrap();
    assert_eq!(&decoded[..], &payload[..], "decompressed payload mismatch for {path}");
  }
  ctx.fiber().dispose().await.unwrap();
});

http_test!(
  #[cfg(feature = "compression")]
  compressed_stream_drops_upstream_and_abort_guard_on_limit_error,
  {
    let gz = Arc::new(crate::common::compression::gzip_bytes(&vec![b'A'; 4096]));
    let gz_srv = Arc::clone(&gz);
    let server_closed = Arc::new(tokio::sync::Notify::new());
    let server_closed_srv = Arc::clone(&server_closed);

    let server = spawn_raw_server(move |mut sock| {
      let (gz, closed) = (Arc::clone(&gz_srv), Arc::clone(&server_closed_srv));
      async move {
        let mut leftover = Vec::new();
        if read_http_request(&mut sock, &mut leftover).await.is_none() {
          return;
        }
        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n").await;
        let _ = sock.write_all(format!("{:x}\r\n", gz.len()).as_bytes()).await;
        let _ = sock.write_all(&gz).await;
        let _ = sock.write_all(b"\r\n").await;
        let _ = sock.flush().await;
        let mut buf = [0u8; 16];
        let _ = tokio::io::AsyncReadExt::read(&mut sock, &mut buf).await;
        closed.notify_one();
      }
    })
    .await;

    let (ctx, http) = http_default();
    let sig = cordis_core::AbortController::new().signal();
    let resp = http.request(&server.url_for("/gz-over"), req().max_body_bytes(256).signal(sig.clone()).timeout(5_000)).await.unwrap();
    assert_eq!(sig.listener_count(), 0);
    let mut s = resp.stream();
    let mut err = None;
    while let Some(item) = s.next().await {
      if let Err(e) = item {
        err = Some(e);
        break;
      }
    }
    assert_eq!(err.expect("compressed stream must enforce max_body_bytes").code(), Some(HttpErrorCode::DecodeError));
    assert_eq!(sig.listener_count(), 0, "abort guard must drop immediately on compressed stream error");
    assert!(s.next().await.is_none(), "compressed stream must return None after error");
    tokio::time::timeout(Duration::from_secs(2), server_closed.notified()).await.expect("upstream socket must close promptly after compressed stream error");
    ctx.fiber().dispose().await.unwrap();
  }
);

http_test!(#[cfg(feature = "compression")] current_thread coalesced_streaming_decompression_handles_many_small_chunks_across_codecs_and_limits, {
  use crate::common::compression::{brotli_bytes, gzip_bytes, raw_deflate_bytes, zlib_bytes, zstd_bytes};
  let payload = prng_bytes(0xd1b5_4a32_d192_ed03, 256 * 1024, 0x7f);
  let gz = gzip_bytes(&payload);
  let fixtures: Arc<[(&'static str, &'static str, Vec<u8>)]> = Arc::from([
    ("/br", "br", brotli_bytes(&payload)),
    ("/zl", "deflate", zlib_bytes(&payload)),
    ("/raw", "deflate", raw_deflate_bytes(&payload)),
    ("/zstd", "zstd", zstd_bytes(&payload)),
    ("/stacked", "gzip, br", brotli_bytes(&gz)),
    ("/bomb", "gzip", gzip_bytes(&vec![b'0'; 2 * 1024 * 1024])),
    ("/gzip", "gzip", gz),
  ]);
  let fixtures_srv = Arc::clone(&fixtures);
  let server = spawn_raw_server(move |mut sock| {
    let fixtures = Arc::clone(&fixtures_srv);
    async move {
      let mut leftover = Vec::new();
      let Some((req_line, _, _)) = read_http_request(&mut sock, &mut leftover).await else {
        return;
      };
      let (_, enc, data) = fixtures.iter().find(|(p, _, _)| req_line.contains(p)).unwrap_or_else(|| fixtures.last().unwrap());
      let head = format!("HTTP/1.1 200 OK\r\nContent-Encoding: {enc}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n");
      let _ = sock.write_all(head.as_bytes()).await;
      for chunk in data.chunks(512) {
        let frame_head = format!("{:x}\r\n", chunk.len());
        if sock.write_all(frame_head.as_bytes()).await.is_err() || sock.write_all(chunk).await.is_err() || sock.write_all(b"\r\n").await.is_err() {
          return;
        }
      }
      let _ = sock.write_all(b"0\r\n\r\n").await;
      let _ = sock.flush().await;
    }
  })
  .await;
  let (ctx, http) = http_default();
  for path in ["/gzip", "/br", "/zl", "/raw", "/zstd", "/stacked"] {
    let decoded = http.get(server.url_for(path)).send().await.unwrap().bytes().await.unwrap();
    assert_eq!(decoded.as_ref(), payload.as_slice(), "decompressed payload mismatch for {path}");
  }
  expect_err_code(http.request(&server.url_for("/bomb"), req().max_decompression_ratio(10)).await.unwrap().bytes().await, HttpErrorCode::DecodeError);
  ctx.fiber().dispose().await.unwrap();
});

http_test!(pinned_direct_distinct_ips_never_share_sockets, {
  use cordis_http::{FetchInit, HttpTransport, NtexHttpTransport, NtexTransportConfig};
  use std::net::{IpAddr, Ipv4Addr, SocketAddr};
  use tokio::net::TcpListener;
  use url::Url;
  let spawn_on_ip = |ip: Ipv4Addr, body: &'static [u8]| async move {
    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(ip), 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let conns = Arc::new(AtomicUsize::new(0));
    let reqs = Arc::new(AtomicUsize::new(0));
    let (conns_c, reqs_c) = (Arc::clone(&conns), Arc::clone(&reqs));
    let handle = tokio::spawn(async move {
      while let Ok((mut sock, _)) = listener.accept().await {
        conns_c.fetch_add(1, Ordering::SeqCst);
        let reqs_h = Arc::clone(&reqs_c);
        tokio::spawn(async move {
          let mut leftover = Vec::new();
          while read_http_request(&mut sock, &mut leftover).await.is_some() {
            reqs_h.fetch_add(1, Ordering::SeqCst);
            if write_http_ok(&mut sock, body, true).await.is_err() {
              break;
            }
          }
        });
      }
    });
    (addr, conns, reqs, handle)
  };
  let (addr_a, conns_a, reqs_a, h_a) = spawn_on_ip(Ipv4Addr::new(127, 0, 0, 1), b"ip-a").await;
  let (addr_b, conns_b, reqs_b, h_b) = spawn_on_ip(Ipv4Addr::new(127, 0, 0, 2), b"ip-b").await;
  let transport = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1)).unwrap();
  let url = Url::parse(&format!("http://pinned-ip.cordis.invalid:{}/probe", addr_a.port())).unwrap();
  for (addr, expected) in [(addr_a, "ip-a"), (addr_b, "ip-b"), (addr_a, "ip-a"), (addr_b, "ip-b")] {
    let resp = transport.fetch(url.clone(), FetchInit { method: "GET".into(), keep_alive: Some(true), pinned_addrs: Some(vec![addr]), ..FetchInit::default() }).await.unwrap();
    assert_eq!(resp.text().await.unwrap(), expected);
  }
  assert_eq!((conns_a.load(Ordering::SeqCst), reqs_a.load(Ordering::SeqCst)), (1, 2));
  assert_eq!((conns_b.load(Ordering::SeqCst), reqs_b.load(Ordering::SeqCst)), (1, 2));
  transport.close();
  h_a.abort();
  h_b.abort();
});

http_test!(external_ntex_worker_local_pools_evict_on_close_and_drop, {
  let server = RouteServer::new().fallback(|_| RouteAction::ok(b"ok")).spawn().await;
  let url = Url::parse(&server.url_for("/pool")).unwrap();
  tokio::task::spawn_blocking(move || {
    ntex::rt::System::new("ext-worker-evict", ntex::rt::DefaultRuntime).block_on(async move {
      assert_eq!(NtexHttpTransport::local_pool_count(), 0);
      let t1 = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1)).unwrap();
      let resp = t1.fetch(url.clone(), FetchInit { method: "GET".into(), ..FetchInit::default() }).await.unwrap();
      assert_eq!(resp.text().await.unwrap(), "ok");
      assert_eq!(NtexHttpTransport::local_pool_count(), 0, "unified worker pool must not allocate thread-local pools");
      t1.close();
      assert!(t1.is_closed());
      let t2 = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1)).unwrap();
      let resp = t2.fetch(url, FetchInit { method: "GET".into(), ..FetchInit::default() }).await.unwrap();
      assert_eq!(resp.text().await.unwrap(), "ok");
      drop(t2);
      assert_eq!(NtexHttpTransport::local_pool_count(), 0);
    });
  })
  .await
  .unwrap();
});

http_test!(shared_headers_timeout_bounds_multi_addr_and_stale_disconnect_retry, {
  use std::time::Instant;
  let req_idx = Arc::new(AtomicUsize::new(0));
  let idx = Arc::clone(&req_idx);
  let srv_stale_then_stall = RouteServer::new()
    .fallback(move |r| {
      idx.store(r.hit + 1, Ordering::SeqCst);
      match r.hit {
        0 => RouteAction::ok(b"warm"),
        1 => RouteAction::close(),
        _ => RouteAction::stall(b"", None),
      }
    })
    .spawn()
    .await;
  let srv_stall = spawn_stalling_server(Vec::new(), None).await;
  let transport = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1)).unwrap();
  let url = Url::parse(&srv_stale_then_stall.url_for("/budget")).unwrap();
  // Warm keep-alive socket on srv_stale_then_stall with the same connect_timeout so the next request reuses it.
  let warm = transport
    .fetch(url.clone(), FetchInit { method: "GET".into(), keep_alive: Some(true), connect_timeout: Some(150), pinned_addrs: Some(vec![srv_stale_then_stall.addr()]), ..FetchInit::default() })
    .await
    .unwrap();
  assert_eq!(warm.text().await.unwrap(), "warm");
  assert_eq!((srv_stale_then_stall.accepted_conns(), req_idx.load(Ordering::SeqCst), srv_stall.accepted_conns()), (1, 1, 0));
  // Second request hits stale disconnect -> retries -> stalls, with a second pinned addr also stalling.
  // Shared headers_timeout (150ms) must fire within one budget, not 3 * 150ms.
  let started = Instant::now();
  let err = transport
    .fetch(
      url,
      FetchInit {
        method: "GET".into(),
        keep_alive: Some(true),
        headers_timeout: Some(150),
        connect_timeout: Some(150),
        pinned_addrs: Some(vec![srv_stale_then_stall.addr(), srv_stall.addr()]),
        ..FetchInit::default()
      },
    )
    .await
    .expect_err("stalled retry must time out");
  let elapsed = started.elapsed();
  assert_timeout(&err, 150);
  assert_eq!(req_idx.load(Ordering::SeqCst), 3, "expected warm (0) -> stale disconnect (1) -> retried stall (2)");
  assert_eq!(srv_stale_then_stall.accepted_conns(), 2, "expected 1 warm keep-alive socket + 1 retry socket after stale disconnect");
  assert_eq!(srv_stall.accepted_conns(), 0, "second pinned address must not be dialed after headers_timeout expires");
  assert!(elapsed < Duration::from_millis(400), "shared headers_timeout must not reset per retry/address (elapsed={elapsed:?})");
  transport.close();
});

#[cfg(feature = "compression")]
#[tokio::test]
async fn chunked_compressed_response_with_zero_content_length_decompresses() {
  use cordis_http::{FetchFuture, HttpHeaders};
  struct ChunkedZeroClTransport(Vec<u8>);
  impl HttpTransport for ChunkedZeroClTransport {
    fn fetch(&self, url: Url, _init: FetchInit) -> FetchFuture {
      let gz = self.0.clone();
      Box::pin(async move {
        let mut headers = HttpHeaders::new();
        headers.set("content-encoding", "gzip");
        headers.set("content-length", "0");
        headers.set("transfer-encoding", "chunked");
        Ok(HttpResponse::new(200, "OK", gz).with_url(url.to_string()).with_headers(headers))
      })
    }
  }
  let payload = b"chunked-despite-zero-content-length";
  let (ctx, http) = http_with_transport(HttpConfig::default(), Arc::new(ChunkedZeroClTransport(gzip_bytes(payload))));
  assert_eq!(get_text(&http, "http://example.invalid/cl0-chunked").await, "chunked-despite-zero-content-length");
  ctx.fiber().dispose().await.unwrap();
}

http_test!(duration_timeout_helpers_and_aligned_auth_builders, {
  let retry = RetryConfig::new().delay_duration(Duration::from_millis(25)).max_delay_duration(Duration::from_secs(2));
  assert_eq!((retry.delay, retry.max_delay), (Some(25), Some(2000)));
  let hcfg = HttpConfig::new()
    .timeout_duration(Duration::from_secs(3))
    .connect_timeout_duration(Duration::from_millis(250))
    .headers_timeout_duration(Duration::from_secs(1))
    .body_timeout_duration(Duration::from_secs(2))
    .basic_auth("user", Some("pass"));
  assert_eq!((hcfg.timeout, hcfg.connect_timeout, hcfg.headers_timeout, hcfg.body_timeout), (Some(3000), Some(250), Some(1000), Some(2000)));
  let rcfg = req()
    .timeout_duration(Duration::from_secs(4))
    .connect_timeout_duration(Duration::from_millis(300))
    .headers_timeout_duration(Duration::from_millis(900))
    .body_timeout_duration(Duration::from_secs(5))
    .user_agent("req-cfg-ua")
    .bearer_auth("tok-123");
  assert_eq!((rcfg.config.timeout, rcfg.config.connect_timeout, rcfg.config.headers_timeout, rcfg.config.body_timeout), (Some(4000), Some(300), Some(900), Some(5000)));
  let server = RouteServer::new().fallback(|r| RouteAction::ok_close(format!("{}|{}", r.header("user-agent").unwrap_or(""), r.header("authorization").unwrap_or("")))).spawn().await;
  let (ctx, http) = http_default();
  let out = http
    .get(server.url_for("/echo-auth"))
    .user_agent("builder-ua")
    .basic_auth("alice", Some("secret"))
    .timeout_duration(Duration::from_secs(5))
    .connect_timeout_duration(Duration::from_secs(2))
    .headers_timeout_duration(Duration::from_secs(3))
    .body_timeout_duration(Duration::from_secs(4))
    .send()
    .await
    .unwrap()
    .text()
    .await
    .unwrap();
  assert_eq!(out, "builder-ua|Basic YWxpY2U6c2VjcmV0");
  ctx.fiber().dispose().await.unwrap();
});

http_test!(varying_connect_timeouts_across_128_values_reuse_single_keep_alive_connection, {
  let srv = spawn_keep_alive_server("ka-timeout-ok").await;
  let transport = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1)).unwrap();
  let url = Url::parse(&srv.url_for("/reuse")).unwrap();
  for i in 0..128u64 {
    let init = FetchInit { method: "GET".into(), keep_alive: Some(true), connect_timeout: Some(1_000 + i), headers_timeout: Some(5_000), ..FetchInit::default() };
    let body = fetch_text(&transport, url.clone(), init).await;
    assert_eq!(body, "ka-timeout-ok");
  }
  assert_eq!(srv.total_reqs.load(Ordering::SeqCst), 128);
  assert_eq!(srv.accepted_conns(), 1, "128 distinct connect_timeout values against one host must reuse 1 TCP connection");
  transport.close();
});

http_test!(dynamic_connect_timeout_enforces_exact_cold_timeout_preserves_warm_slow_headers_and_cleans_up_on_abort, {
  let slow_received = Arc::new(Notify::new());
  let slow_release = Arc::new(Notify::new());
  let (slow_rx_s, slow_rel_s) = (Arc::clone(&slow_received), Arc::clone(&slow_release));
  let server = spawn_raw_server(move |mut sock| {
    let (slow_rx, slow_rel) = (Arc::clone(&slow_rx_s), Arc::clone(&slow_rel_s));
    async move {
      let mut leftover = Vec::new();
      while let Some((req_line, _headers, _body)) = read_http_request(&mut sock, &mut leftover).await {
        if req_line.contains("/warm") {
          let _ = write_http_ok(&mut sock, b"warm", true).await;
        } else if req_line.contains("/slow") {
          slow_rx.notify_one();
          timed(slow_rel.notified(), "test must release /slow").await;
          let _ = write_http_ok(&mut sock, b"slow-ok", true).await;
        } else if req_line.contains("/stall") {
          std::future::pending::<()>().await;
        } else {
          let _ = write_http_ok(&mut sock, b"ok", true).await;
        }
        let _ = sock.flush().await;
      }
    }
  })
  .await;
  let (ctx, http) = single_worker_http(HttpConfig::default());
  // 1. Warm the keep-alive connection.
  assert_eq!(http.get(server.url_for("/warm")).connect_timeout(500).headers_timeout(5_000).send().await.unwrap().text().await.unwrap(), "warm");
  assert_eq!(server.accepted_conns(), 1);
  // 2. Warm keep-alive request with short connect_timeout (40ms) < headers_timeout (5000ms)
  //    must succeed even when headers arrive well after 40ms.
  let slow_fut = http.get(server.url_for("/slow")).connect_timeout(40).headers_timeout(5_000).send();
  tokio::pin!(slow_fut);
  tokio::select! {
    res = &mut slow_fut => panic!("slow request completed before server received it: {res:?}"),
    () = timed(slow_received.notified(), "server must receive /slow") => {}
  }
  let canary_err = tokio::select! {
    res = &mut slow_fut => panic!("connect_timeout prematurely aborted warm slow headers: {res:?}"),
    res = timed(http.get(server.url_for("/stall")).connect_timeout(1_000).headers_timeout(80).send(), "canary headers_timeout must fire") => res.unwrap_err(),
  };
  assert_timeout(&canary_err, 80);
  slow_release.notify_one();
  assert_eq!(slow_fut.await.unwrap().text().await.unwrap(), "slow-ok");
  // 3. Cold connect timeout enforces exact per-request connect_timeout across distinct values
  //    and cleans up worker-local deadlines when a request is aborted.
  #[cfg(feature = "tls")]
  {
    use std::time::Instant;
    let stalled_tls = spawn_accept_stall_server().await;
    let https_url = format!("https://127.0.0.1:{}/stall-tls", stalled_tls.port());
    let ctrl = AbortController::new();
    let aborted_fut = http.request(&https_url, req().connect_timeout(30).headers_timeout(5_000).signal(ctrl.signal()));
    ctrl.abort_with_reason("cancel-before-connect-timeout");
    let abort_err = aborted_fut.await.expect_err("aborted connect must fail with Aborted");
    assert_err_code(&abort_err, HttpErrorCode::Aborted);
    for ms in [60u64, 110u64] {
      let start = Instant::now();
      let err = timed(http.request(&https_url, req().connect_timeout(ms).headers_timeout(5_000)), "cold connect_timeout must fire").await.unwrap_err();
      assert_timeout(&err, ms);
      assert!(start.elapsed() < Duration::from_secs(2), "cold connect_timeout={ms}ms took too long: {:?}", start.elapsed());
    }
  }
  ctx.fiber().dispose().await.unwrap();
});

#[cfg(feature = "tls")]
http_test!(concurrent_warm_and_cold_connect_deadlines_are_isolated_per_request, {
  use crate::common::tls_pki::build_default_tls_server_config;
  use std::sync::mpsc;
  use std::time::Instant;

  let slow_received = Arc::new(Notify::new());
  let (slow_release_tx, slow_release_rx) = mpsc::channel::<()>();
  let slow_release_rx = Arc::new(std::sync::Mutex::new(Some(slow_release_rx)));
  let conn_seq = Arc::new(AtomicUsize::new(0));
  let tls_cfg = build_default_tls_server_config();
  let (slow_rx_s, slow_rel_s, seq_s) = (Arc::clone(&slow_received), Arc::clone(&slow_release_rx), Arc::clone(&conn_seq));

  let server = spawn_raw_server(move |tcp| {
    let (tls_cfg, slow_rx, slow_rel, seq) = (Arc::clone(&tls_cfg), Arc::clone(&slow_rx_s), Arc::clone(&slow_rel_s), Arc::clone(&seq_s));
    async move {
      let id = seq.fetch_add(1, Ordering::SeqCst);
      if id == 1 {
        // Second TCP connection stalls during TLS handshake so cold connect_timeout must fire.
        let _hold = tcp;
        std::future::pending::<()>().await;
        return;
      }
      let _ = tokio::task::spawn_blocking(move || {
        let Ok(std_tcp) = tcp.into_std() else { return };
        let _ = (std_tcp.set_nonblocking(false), std_tcp.set_read_timeout(Some(Duration::from_secs(5))), std_tcp.set_write_timeout(Some(Duration::from_secs(5))));
        let Ok(mut conn) = rustls::ServerConnection::new(tls_cfg) else { return };
        let mut tcp_ref = &std_tcp;
        let mut stream = rustls::Stream::new(&mut conn, &mut tcp_ref);
        let (mut buf, mut tmp) = (Vec::new(), [0u8; 4096]);
        loop {
          while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
            match stream.read(&mut tmp) {
              Ok(0) | Err(_) => return,
              Ok(n) => buf.extend_from_slice(&tmp[..n]),
            }
          }
          let head_end = buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
          let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
          buf.drain(..head_end);
          if head.starts_with("GET /slow-warm ") {
            slow_rx.notify_one();
            if let Some(rx) = slow_rel.lock().unwrap().take() {
              let _ = rx.recv();
            }
            if stream.write_all(&http_ok_response(b"slow-warm-ok", true)).is_err() || stream.flush().is_err() {
              return;
            }
          } else if stream.write_all(&http_ok_response(b"warm-ok", true)).is_err() || stream.flush().is_err() {
            return;
          }
        }
      })
      .await;
    }
  })
  .await;

  let transport = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1).tls(test_tls_config())).unwrap());
  let (ctx, http) = http_with_transport(HttpConfig::default(), transport);
  let base = format!("https://localhost:{}", server.port());

  // 1. Warm the single keep-alive TLS connection.
  assert_eq!(http.get(format!("{base}/warm")).connect_timeout(2_000).headers_timeout(5_000).send().await.unwrap().text().await.unwrap(), "warm-ok");
  assert_eq!(server.accepted_conns(), 1);

  // 2. Start a warm keep-alive request with NO connect_timeout that blocks waiting for headers.
  let warm_fut = http.get(format!("{base}/slow-warm")).headers_timeout(5_000).send();
  tokio::pin!(warm_fut);
  tokio::select! {
    res = &mut warm_fut => panic!("warm slow request completed before release: {res:?}"),
    () = timed(slow_received.notified(), "server must receive /slow-warm") => {}
  }

  // 3. While the warm request is active on the same worker and host, send a cold request
  //    with a 60ms connect_timeout. It must NOT steal the warm request's None deadline.
  let start = Instant::now();
  let cold_err = tokio::select! {
    res = &mut warm_fut => panic!("warm slow request should still be waiting: {res:?}"),
    res = timed(http.get(format!("{base}/cold")).connect_timeout(60).headers_timeout(5_000).send(), "cold connect_timeout must fire independently") => res.unwrap_err(),
  };
  assert_timeout(&cold_err, 60);
  assert!(start.elapsed() < Duration::from_secs(2), "cold connect_timeout took too long: {:?}", start.elapsed());

  // 4. Release the warm request and verify keep-alive reuse on connection #1.
  let _ = slow_release_tx.send(());
  assert_eq!(warm_fut.await.unwrap().text().await.unwrap(), "slow-warm-ok");
  assert_eq!(http.get(format!("{base}/warm-after")).connect_timeout(2_000).headers_timeout(5_000).send().await.unwrap().text().await.unwrap(), "warm-ok");
  assert_eq!(server.accepted_conns(), 2, "only the initial warm connection and the single timed-out cold attempt should have been accepted");
  ctx.fiber().dispose().await.unwrap();
});

#[cfg(feature = "tls")]
http_test!(concurrent_stalled_connect_deadlines_do_not_serialize_or_steal_across_requests, {
  use std::time::Instant;

  let first_accepted = Arc::new(Notify::new());
  let first_acc_s = Arc::clone(&first_accepted);
  let stalled_tls_a = spawn_raw_server(move |tcp| {
    let first_acc = Arc::clone(&first_acc_s);
    async move {
      first_acc.notify_one();
      let _hold = tcp;
      std::future::pending::<()>().await;
    }
  })
  .await;
  let stalled_tls_b = spawn_accept_stall_server().await;
  let cleanup_accepted = Arc::new(Notify::new());
  let cleanup_acc_s = Arc::clone(&cleanup_accepted);
  let stalled_tls_c = spawn_raw_server(move |tcp| {
    let acc = Arc::clone(&cleanup_acc_s);
    async move {
      acc.notify_one();
      let _hold = tcp;
      std::future::pending::<()>().await;
    }
  })
  .await;
  let fast_srv = spawn_keep_alive_server("fast-ok").await;

  let (ctx, http) = single_worker_http(HttpConfig::default());
  let stall_a_base = format!("https://127.0.0.1:{}", stalled_tls_a.port());
  let stall_b_base = format!("https://127.0.0.1:{}", stalled_tls_b.port());

  // 1. Start a long-deadline TLS connect that stalls in handshake on the single worker.
  let long_url = format!("{stall_a_base}/long");
  let short_b_url = format!("{stall_b_base}/short");
  let queued_first_url = format!("{stall_b_base}/queued-first");
  let queued_second_url = format!("{stall_b_base}/queued-second");
  let cleanup_url = format!("https://127.0.0.1:{}/cleanup", stalled_tls_c.port());
  let long_ctrl = AbortController::new();
  let long_fut = http.request(&long_url, req().connect_timeout(5_000).headers_timeout(10_000).signal(long_ctrl.signal()));
  tokio::pin!(long_fut);
  tokio::select! {
    res = &mut long_fut => panic!("long stalled TLS connect completed unexpectedly: {res:?}"),
    () = timed(first_accepted.notified(), "stalled TLS server must accept first connection") => {}
  }

  // 2. While stall_a is stalled for 5s on the single worker, a concurrent request to fast_srv
  //    must succeed immediately and a concurrent 60ms TLS connect to stall_b must fire in ~60ms
  //    without serializing behind stall_a or stealing stall_a's 5s deadline.
  let fast_fut = http.get(fast_srv.url_for("/fast")).connect_timeout(1_000).headers_timeout(5_000).send();
  let short_start = Instant::now();
  let short_fut = http.request(&short_b_url, req().connect_timeout(60).headers_timeout(5_000));
  let (fast_res, short_res) = tokio::join!(timed(fast_fut, "cross-authority request must not serialize behind stalled connect"), timed(short_fut, "other-authority short connect_timeout must fire"));
  assert_eq!(fast_res.unwrap().text().await.unwrap(), "fast-ok");
  assert_timeout(&short_res.unwrap_err(), 60);
  assert!(short_start.elapsed() < Duration::from_secs(2), "short connect_timeout was delayed: {:?}", short_start.elapsed());

  // 3. Concurrent requests to the same stalled TLS authority (200ms + 60ms) each preserve their
  //    own connect_timeout even when the second request queues behind the first in ntex's pool.
  let q_start = Instant::now();
  let q1 = http.request(&queued_first_url, req().connect_timeout(200).headers_timeout(5_000));
  let q2 = http.request(&queued_second_url, req().connect_timeout(60).headers_timeout(5_000));
  let (q1_res, q2_res) = tokio::join!(timed(q1, "first same-authority connect_timeout must fire"), timed(q2, "queued same-authority connect_timeout must fire"));
  assert_timeout(&q1_res.unwrap_err(), 200);
  assert_timeout(&q2_res.unwrap_err(), 60);
  assert!(q_start.elapsed() < Duration::from_secs(2), "same-authority concurrent connect_timeouts took too long: {:?}", q_start.elapsed());

  // 4. Cancel the long stalled connect and abort a 5s request on `/cleanup`;
  //    a follow-up request to `/cleanup` must still enforce its own 50ms connect_timeout.
  long_ctrl.abort_with_reason("cancel-long-stall");
  assert_err_code(&timed(long_fut, "aborted stalled connect must exit promptly").await.unwrap_err(), HttpErrorCode::Aborted);

  let cancel_ctrl = AbortController::new();
  let cancelled_fut = http.request(&cleanup_url, req().connect_timeout(5_000).headers_timeout(10_000).signal(cancel_ctrl.signal()));
  tokio::pin!(cancelled_fut);
  tokio::select! {
    res = &mut cancelled_fut => panic!("cancelled stalled TLS connect completed unexpectedly: {res:?}"),
    () = timed(cleanup_accepted.notified(), "stalled TLS server must accept cleanup connection") => {}
  }
  assert_eq!(stalled_tls_c.accepted_conns(), 1, "cancelled request must register deadline and reach accept barrier before abort");
  cancel_ctrl.abort_with_reason("cancel-cleanup-probe");
  assert_err_code(&timed(cancelled_fut, "aborted cleanup connect must exit promptly").await.unwrap_err(), HttpErrorCode::Aborted);

  let after_start = Instant::now();
  let after_err = timed(http.request(&cleanup_url, req().connect_timeout(50).headers_timeout(5_000)), "post-cancel connect_timeout must fire").await.unwrap_err();
  assert_timeout(&after_err, 50);
  assert!(after_start.elapsed() < Duration::from_secs(2), "post-cancel connect_timeout took too long: {:?}", after_start.elapsed());
  ctx.fiber().dispose().await.unwrap();
});

http_test!(expired_authority_pin_refreshes_on_ip_rotation_and_resumes_shared_pooling, {
  let (srv_a, srv_b) = (spawn_keep_alive_server("from-a").await, spawn_keep_alive_server("from-b").await);
  let stalling_srv = spawn_stalling_server(Vec::new(), None).await;
  let (ctx_canary, http_canary) = single_worker_http(HttpConfig::default());
  let (ctx, http) = http_with_ntex(HttpConfig::default(), NtexTransportConfig::new().workers(1).pool_limit(1).pin_ttl(Duration::from_secs(1)));

  let rotate_url = "http://rotate-pin.cordis.test:8080/probe";
  let anchor_url = "http://anchor-pin.cordis.test:8080/probe";

  // 1. Establish shared SSRF keep-alive sockets for both authorities pinned to srv_a.
  assert_eq!(http.get(rotate_url).block_private_ips(true).allow_loopback(true).pinned_addrs(vec![srv_a.addr()]).send().await.unwrap().text().await.unwrap(), "from-a");
  assert_eq!(http.get(anchor_url).block_private_ips(true).allow_loopback(true).pinned_addrs(vec![srv_a.addr()]).send().await.unwrap().text().await.unwrap(), "from-a");
  assert_eq!((srv_a.accepted_conns(), srv_b.accepted_conns()), (2, 0));

  // 2. Before pin_ttl expires, rotating rotate_url to srv_b must still isolate (evicting the 1-slot shared client).
  assert_eq!(http.get(rotate_url).block_private_ips(true).allow_loopback(true).pinned_addrs(vec![srv_b.addr()]).send().await.unwrap().text().await.unwrap(), "from-b");
  assert_eq!((srv_a.accepted_conns(), srv_b.accepted_conns()), (2, 1));

  // 3. Re-warm anchor_url on the shared client, then let rotate_url's 1s pin expire via a real canary headers_timeout.
  assert_eq!(http.get(anchor_url).block_private_ips(true).allow_loopback(true).pinned_addrs(vec![srv_a.addr()]).send().await.unwrap().text().await.unwrap(), "from-a");
  assert_eq!(srv_a.accepted_conns(), 3);
  let canary_err = timed(http_canary.get(stalling_srv.url_for("/wait-ttl")).headers_timeout(1_100).send(), "ttl canary timeout must fire").await.unwrap_err();
  assert_timeout(&canary_err, 1_100);

  // 4. Refresh anchor_url on the shared client, then rotate rotate_url to srv_b after its pin expired.
  //    rotate_url must refresh its expired pin in place and use the shared client instead of isolating and evicting anchor_url.
  assert_eq!(http.get(anchor_url).block_private_ips(true).allow_loopback(true).pinned_addrs(vec![srv_a.addr()]).send().await.unwrap().text().await.unwrap(), "from-a");
  let anchor_conns_before = srv_a.accepted_conns();
  assert_eq!(http.get(rotate_url).block_private_ips(true).allow_loopback(true).pinned_addrs(vec![srv_b.addr()]).send().await.unwrap().text().await.unwrap(), "from-b");
  assert_eq!(srv_b.accepted_conns(), 2);
  assert_eq!(http.get(anchor_url).block_private_ips(true).allow_loopback(true).pinned_addrs(vec![srv_a.addr()]).send().await.unwrap().text().await.unwrap(), "from-a");
  assert_eq!(srv_a.accepted_conns(), anchor_conns_before, "refreshed expired pin must use shared pool and not evict anchor_url");
  assert_eq!(http.get(rotate_url).block_private_ips(true).allow_loopback(true).pinned_addrs(vec![srv_b.addr()]).send().await.unwrap().text().await.unwrap(), "from-b");
  assert_eq!(srv_b.accepted_conns(), 2, "rotated authority must reuse its refreshed shared keep-alive socket");
  ctx.fiber().dispose().await.unwrap();
  ctx_canary.fiber().dispose().await.unwrap();
});

http_test!(refreshed_hot_authority_at_cap_does_not_block_eviction_of_expired_entries, {
  let srv_a = spawn_keep_alive_server("hot-ok").await;
  let stalling_srv = spawn_stalling_server(Vec::new(), None).await;
  let (ctx_canary, http_canary) = single_worker_http(HttpConfig::default());
  let closed_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
  let closed_addr = closed_listener.local_addr().unwrap();
  drop(closed_listener);

  let (ctx, http) = http_with_ntex(HttpConfig::default(), NtexTransportConfig::new().workers(1).pool_limit(1).pin_ttl(Duration::from_secs(1)));
  let hot_url = "http://hot-front.cordis.test:8080/probe";

  // 1. Insert hot_url first so it starts at the front of the SSRF authority chain.
  assert_eq!(http.get(hot_url).block_private_ips(true).allow_loopback(true).pinned_addrs(vec![srv_a.addr()]).send().await.unwrap().text().await.unwrap(), "hot-ok");
  assert_eq!(srv_a.accepted_conns(), 1);

  // 2. Fill the remaining 4095 authority slots up to AUTHORITY_TARGET_CAP (4096) using an immediately refused address.
  let mut batch = Vec::with_capacity(64);
  for i in 0..4095usize {
    let url = format!("http://fill-{i}.cordis.test:8080/probe");
    batch.push(http.get(url).block_private_ips(true).allow_loopback(true).pinned_addrs(vec![closed_addr]).send());
    if batch.len() == 64 || i == 4094 {
      let results = futures_util::future::join_all(std::mem::take(&mut batch)).await;
      for res in results {
        let err = res.expect_err("refused fill probe should fail");
        assert_err_code(&err, HttpErrorCode::NetworkError);
        let msg = err.message();
        assert!(!msg.contains(cordis_http::SSRF_BLOCKED_PREFIX), "refused fill probe must reach TCP dial (not SSRF block): {err}");
        assert!(msg.contains("refused") || msg.contains("connect") || msg.contains("Connect") || msg.contains("reset"), "unexpected fill probe network error: {err}");
      }
    }
  }

  // 3. Refresh hot_url so it moves to the back of the chain with a fresh 1s TTL,
  //    then wait 1.1s via canary timeout so all fill-* entries are expired while refreshing
  //    hot_url midway keeps it live and warms a fresh keep-alive socket on the 1-slot shared client.
  let c1 = timed(http_canary.get(stalling_srv.url_for("/wait-half")).headers_timeout(500).send(), "first half canary must fire").await.unwrap_err();
  assert_timeout(&c1, 500);
  assert_eq!(http.get(hot_url).block_private_ips(true).allow_loopback(true).pinned_addrs(vec![srv_a.addr()]).send().await.unwrap().text().await.unwrap(), "hot-ok");

  let c2 = timed(http_canary.get(stalling_srv.url_for("/wait-expire")).headers_timeout(650).send(), "second half canary must fire").await.unwrap_err();
  assert_timeout(&c2, 650);
  assert_eq!(http.get(hot_url).block_private_ips(true).allow_loopback(true).pinned_addrs(vec![srv_a.addr()]).send().await.unwrap().text().await.unwrap(), "hot-ok");
  let conns_before = srv_a.accepted_conns();

  // 4. A new authority at cap must evict an expired fill-* front and stay in the shared client
  //    rather than isolating and evicting hot_url's 1-slot shared client.
  let new_url = "http://after-cap.cordis.test:8080/probe";
  assert_eq!(http.get(new_url).block_private_ips(true).allow_loopback(true).pinned_addrs(vec![srv_a.addr()]).send().await.unwrap().text().await.unwrap(), "hot-ok");
  assert_eq!(srv_a.accepted_conns(), conns_before + 1);
  assert_eq!(http.get(hot_url).block_private_ips(true).allow_loopback(true).pinned_addrs(vec![srv_a.addr()]).send().await.unwrap().text().await.unwrap(), "hot-ok");
  assert_eq!(srv_a.accepted_conns(), conns_before + 1, "new authority must evict expired fill entry and share pool with hot_url");
  ctx.fiber().dispose().await.unwrap();
  ctx_canary.fiber().dispose().await.unwrap();
});

#[test]
fn connect_deadlines_insertion_cancellation_compaction_and_ordering() {
  use cordis_http::ConnectDeadlines;
  use std::cell::RefCell;
  use std::net::SocketAddr;
  use std::rc::Rc;
  use std::time::Instant;

  let deadlines = Rc::new(RefCell::new(ConnectDeadlines::default()));
  let now = Instant::now();
  let addr_a: SocketAddr = "127.0.0.1:8080".parse().unwrap();
  let addr_b: SocketAddr = "127.0.0.2:8080".parse().unwrap();
  let uri = "http://example.test:8080/api";

  // 1. FIFO insertion and pop ordering + isolation across URI and SocketAddr (zero-alloc &str pop).
  let g1 = ConnectDeadlines::register(&deadlines, uri, Some(addr_a), (now + Duration::from_millis(100), 100));
  let g2 = ConnectDeadlines::register(&deadlines, uri, Some(addr_a), (now + Duration::from_millis(200), 200));
  let g3 = ConnectDeadlines::register(&deadlines, uri, Some(addr_b), (now + Duration::from_millis(300), 300));
  let g4 = ConnectDeadlines::register(&deadlines, uri, None, (now + Duration::from_millis(400), 400));
  assert_eq!((deadlines.borrow().live_len(), deadlines.borrow().queued_len()), (4, 4));
  assert_eq!(deadlines.borrow_mut().pop(uri, Some(addr_a)), Some((now + Duration::from_millis(100), 100)));
  assert_eq!(deadlines.borrow_mut().pop(uri, Some(addr_b)), Some((now + Duration::from_millis(300), 300)));
  assert_eq!(deadlines.borrow_mut().pop(uri, None), Some((now + Duration::from_millis(400), 400)));
  assert_eq!(deadlines.borrow_mut().pop(uri, Some(addr_a)), Some((now + Duration::from_millis(200), 200)));
  assert_eq!(deadlines.borrow_mut().pop(uri, Some(addr_a)), None);
  assert_eq!((deadlines.borrow().live_len(), deadlines.borrow().queued_len()), (0, 0));
  drop((g1, g2, g3, g4));

  // 2. Cancellation via guard drop skips tombstones while preserving expiration order of live entries.
  let d_first = (now + Duration::from_millis(50), 50);
  let d_mid = (now + Duration::from_millis(150), 150);
  let d_last = (now + Duration::from_millis(250), 250);
  let g_first = ConnectDeadlines::register(&deadlines, uri, Some(addr_a), d_first);
  let g_mid = ConnectDeadlines::register(&deadlines, uri, Some(addr_a), d_mid);
  let g_last = ConnectDeadlines::register(&deadlines, uri, Some(addr_a), d_last);
  drop(g_mid);
  assert_eq!(deadlines.borrow().live_len(), 2);
  let p1 = deadlines.borrow_mut().pop(uri, Some(addr_a)).unwrap();
  let p2 = deadlines.borrow_mut().pop(uri, Some(addr_a)).unwrap();
  assert_eq!((p1, p2), (d_first, d_last));
  assert!(p1.0 < p2.0, "live deadlines must pop in registration/expiration order");
  assert_eq!(deadlines.borrow_mut().pop(uri, Some(addr_a)), None);
  drop((g_first, g_last));

  // 3. Amortized compaction prevents unbounded tombstone growth when many guards drop while one stays live.
  let keeper = ConnectDeadlines::register(&deadlines, "http://keeper.test/live", Some(addr_a), (now + Duration::from_millis(900), 900));
  for i in 0..200u64 {
    let transient = ConnectDeadlines::register(&deadlines, "http://churn.test/req", Some(addr_b), (now + Duration::from_millis(i + 1), i + 1));
    drop(transient);
  }
  assert_eq!(deadlines.borrow().live_len(), 1);
  assert!(deadlines.borrow().queued_len() <= 64, "compaction must bound tombstone queue length, got {}", deadlines.borrow().queued_len());
  assert_eq!(deadlines.borrow_mut().pop("http://churn.test/req", Some(addr_b)), None);
  assert_eq!(deadlines.borrow_mut().pop("http://keeper.test/live", Some(addr_a)), Some((now + Duration::from_millis(900), 900)));
  drop(keeper);

  // 4. Dropping the final live guard immediately clears all remaining tombstones.
  let g_only = ConnectDeadlines::register(&deadlines, uri, None, (now + Duration::from_millis(10), 10));
  assert_eq!((deadlines.borrow().live_len(), deadlines.borrow().queued_len()), (1, 1));
  drop(g_only);
  assert_eq!((deadlines.borrow().live_len(), deadlines.borrow().queued_len()), (0, 0));

  // 5. Tightest live deadline is always popped first on the same (uri, addr), preventing a cold request
  //    from stealing a looser deadline left by a concurrent warm keep-alive request.
  let d_warm = (now + Duration::from_millis(5_000), 5_000);
  let d_cold = (now + Duration::from_millis(50), 50);
  let g_warm = ConnectDeadlines::register(&deadlines, uri, Some(addr_a), d_warm);
  let g_cold = ConnectDeadlines::register(&deadlines, uri, Some(addr_a), d_cold);
  assert_eq!(deadlines.borrow_mut().pop(uri, Some(addr_a)), Some(d_cold));
  assert_eq!(deadlines.borrow().live_len(), 1);
  drop(g_cold);
  drop(g_warm);
  assert_eq!((deadlines.borrow().live_len(), deadlines.borrow().queued_len()), (0, 0));
}

#[cfg(feature = "tls")]
http_test!(same_uri_warm_keep_alive_does_not_let_concurrent_cold_request_steal_deadline, {
  use crate::common::tls_pki::{build_default_tls_server_config, test_tls_config};
  use std::time::Instant;

  let warm_in_flight = Arc::new(Notify::new());
  let warm_in_flight_s = Arc::clone(&warm_in_flight);
  let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
  let release_rx = Arc::new(std::sync::Mutex::new(Some(release_rx)));
  let conn_seq = Arc::new(AtomicUsize::new(0));
  let tls_cfg = build_default_tls_server_config();

  let srv = spawn_raw_server(move |tcp| {
    let idx = conn_seq.fetch_add(1, Ordering::SeqCst);
    let (cfg, in_flight, rel_rx) = (Arc::clone(&tls_cfg), Arc::clone(&warm_in_flight_s), Arc::clone(&release_rx));
    async move {
      if idx == 0 {
        let _ = tokio::task::spawn_blocking(move || {
          let Ok(std_tcp) = tcp.into_std() else { return };
          let _ = (std_tcp.set_nonblocking(false), std_tcp.set_read_timeout(Some(Duration::from_secs(10))), std_tcp.set_write_timeout(Some(Duration::from_secs(10))));
          let Ok(mut conn) = rustls::ServerConnection::new(cfg) else { return };
          let mut tcp_ref = &std_tcp;
          let mut stream = rustls::Stream::new(&mut conn, &mut tcp_ref);
          let (mut buf, mut tmp) = (Vec::new(), [0u8; 4096]);
          for req_idx in 0..2 {
            while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
              match stream.read(&mut tmp) {
                Ok(0) | Err(_) => return,
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
              }
            }
            let head_end = buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
            buf.drain(..head_end);
            if req_idx == 1 {
              in_flight.notify_one();
              if let Some(rx) = rel_rx.lock().unwrap().take() {
                let _ = rx.blocking_recv();
              }
            }
            let body: &[u8] = if req_idx == 0 { b"prime" } else { b"warm-ok" };
            if stream.write_all(&http_ok_response(body, true)).is_err() || stream.flush().is_err() {
              return;
            }
          }
        })
        .await;
      } else {
        // Stall TLS handshake on the second (cold) connection so its connect_timeout must fire.
        let _hold = tcp;
        std::future::pending::<()>().await;
      }
    }
  })
  .await;

  let (ctx, http) = http_with_ntex(HttpConfig::default(), NtexTransportConfig::new().workers(1).tls(test_tls_config()));
  let same_url = format!("https://localhost:{}/shared", srv.port());

  // 1. Prime a warm keep-alive TLS connection to `same_url`.
  assert_eq!(http.get(&same_url).connect_timeout(5_000).headers_timeout(5_000).send().await.unwrap().text().await.unwrap(), "prime");
  assert_eq!(srv.accepted_conns(), 1);

  // 2. Start a long-timeout request on `same_url` that reuses the warm socket and never calls TimeoutConnector::call.
  let warm_fut = http.get(&same_url).connect_timeout(5_000).headers_timeout(10_000).send();
  tokio::pin!(warm_fut);
  tokio::select! {
    res = &mut warm_fut => panic!("warm keep-alive request completed before release: {res:?}"),
    () = timed(warm_in_flight.notified(), "warm keep-alive request must reach server") => {}
  }

  // 3. Issue a concurrent short-timeout cold request to the exact same URI; it must enforce its 60ms connect_timeout
  //    rather than stealing the warm request's 5000ms deadline.
  let cold_start = Instant::now();
  let cold_err = timed(http.get(&same_url).connect_timeout(60).headers_timeout(5_000).send(), "cold request short connect_timeout must fire").await.unwrap_err();
  assert_timeout(&cold_err, 60);
  assert!(cold_start.elapsed() < Duration::from_secs(2), "cold connect_timeout stole warm deadline: {:?}", cold_start.elapsed());

  // 4. Release the warm request and verify it completes cleanly on the warm socket.
  let _ = release_tx.send(());
  assert_eq!(timed(warm_fut, "warm request must finish after release").await.unwrap().text().await.unwrap(), "warm-ok");
  assert_eq!(srv.accepted_conns(), 2);
  ctx.fiber().dispose().await.unwrap();
});

#[cfg(feature = "tls")]
http_test!(concurrent_connect_timeout_and_no_timeout_requests_do_not_steal_deadlines, {
  use crate::common::tls_pki::{build_default_tls_server_config, test_tls_config};
  use std::time::Instant;

  let no_to_ready = Arc::new(Notify::new());
  let no_to_ready_s = Arc::clone(&no_to_ready);
  let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
  let release_rx = Arc::new(std::sync::Mutex::new(Some(release_rx)));
  let conn_seq = Arc::new(AtomicUsize::new(0));
  let tls_cfg = build_default_tls_server_config();

  // Conn 0: delays TLS handshake until released (used by no-timeout request).
  // Conn 1: stalls TLS handshake forever (used by short connect_timeout request).
  let srv = spawn_raw_server(move |tcp| {
    let idx = conn_seq.fetch_add(1, Ordering::SeqCst);
    let (cfg, ready, rel_rx) = (Arc::clone(&tls_cfg), Arc::clone(&no_to_ready_s), Arc::clone(&release_rx));
    async move {
      if idx == 0 {
        ready.notify_one();
        let rx = rel_rx.lock().unwrap().take();
        if let Some(rx) = rx {
          timed(rx, "test must release TLS handshake").await.unwrap();
        }
        let _ = tokio::task::spawn_blocking(move || {
          let Ok(std_tcp) = tcp.into_std() else { return };
          let _ = (std_tcp.set_nonblocking(false), std_tcp.set_read_timeout(Some(Duration::from_secs(10))), std_tcp.set_write_timeout(Some(Duration::from_secs(10))));
          let Ok(mut conn) = rustls::ServerConnection::new(cfg) else { return };
          let mut tcp_ref = &std_tcp;
          let mut stream = rustls::Stream::new(&mut conn, &mut tcp_ref);
          let (mut buf, mut tmp) = (Vec::new(), [0u8; 4096]);
          while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
            match stream.read(&mut tmp) {
              Ok(0) | Err(_) => return,
              Ok(n) => buf.extend_from_slice(&tmp[..n]),
            }
          }
          let _ = (stream.write_all(&http_ok_response(b"no-timeout-ok", true)), stream.flush());
        })
        .await;
      } else {
        let _hold = tcp;
        std::future::pending::<()>().await;
      }
    }
  })
  .await;

  let (ctx, http) = http_with_ntex(HttpConfig::default(), NtexTransportConfig::new().workers(1).tls(test_tls_config()));
  let same_url = format!("https://localhost:{}/mixed-timeout", srv.port());

  // 1. Start a no-timeout request whose TLS handshake is held open until release.
  let no_to_fut = http.get(&same_url).send();
  tokio::pin!(no_to_fut);
  tokio::select! {
    res = &mut no_to_fut => panic!("no-timeout request completed before release: {res:?}"),
    () = timed(no_to_ready.notified(), "no-timeout request must reach TLS accept") => {}
  }

  // 2. Concurrently issue a short connect_timeout request to the exact same URI;
  //    it must time out promptly without stealing from or poisoning the no-timeout request.
  let t0 = Instant::now();
  let err = timed(http.get(&same_url).connect_timeout(60).send(), "short connect_timeout must fire promptly").await.unwrap_err();
  assert_timeout(&err, 60);
  assert!(t0.elapsed() < Duration::from_secs(2), "connect_timeout took too long: {:?}", t0.elapsed());

  // 3. Release the no-timeout request and confirm it completes cleanly.
  let _ = release_tx.send(());
  assert_eq!(timed(no_to_fut, "no-timeout request must complete after release").await.unwrap().text().await.unwrap(), "no-timeout-ok");
  assert_eq!(srv.accepted_conns(), 2);
  ctx.fiber().dispose().await.unwrap();
});

http_test!(native_request_body_variants_retries_and_native_stream_uploads, {
  // Verify constructors produce RequestBody::NativeBytes and RequestBody::NativeStream.
  let raw = ntex::util::Bytes::from_static(b"native-payload");
  let b_from = RequestBody::from(raw.clone());
  assert!(matches!(b_from, RequestBody::NativeBytes { .. }));
  assert!(b_from.is_replayable());
  assert_eq!(b_from.as_bytes(), Some(b"native-payload".as_slice()));
  assert_eq!(b_from.content_length(), Some(14));
  assert_eq!(b_from.default_content_type(), None);
  assert!(format!("{b_from:?}").contains("RequestBody::NativeBytes(14B"));

  let b_ct = RequestBody::native_bytes_with_content_type(raw.clone(), "application/octet-stream");
  assert!(matches!(b_ct, RequestBody::NativeBytes { .. }));
  assert_eq!(b_ct.default_content_type(), Some("application/octet-stream"));

  #[cfg(feature = "json")]
  {
    let b_json = RequestBody::json(&serde_json::json!({ "ok": true })).unwrap();
    assert!(matches!(b_json, RequestBody::NativeBytes { .. }));
    assert_eq!(b_json.default_content_type(), Some("application/json"));
    assert!(b_json.is_replayable());
  }

  let b_pc = RequestBody::postcard(&("cordis", 42u32)).unwrap();
  assert!(matches!(b_pc, RequestBody::NativeBytes { .. }));
  assert_eq!(b_pc.default_content_type(), Some("application/x-postcard"));
  assert!(b_pc.is_replayable());

  let b_form = RequestBody::form(&[("k", "v")]).unwrap();
  assert!(matches!(b_form, RequestBody::NativeBytes { .. }));
  assert_eq!(b_form.default_content_type(), Some("application/x-www-form-urlencoded"));
  assert_eq!(b_form.as_bytes(), Some(b"k=v".as_slice()));

  let b_pairs = RequestBody::form_pairs([("a", "1"), ("b", "2")]);
  assert!(matches!(b_pairs, RequestBody::NativeBytes { .. }));
  assert_eq!(b_pairs.default_content_type(), Some("application/x-www-form-urlencoded"));
  assert_eq!(b_pairs.as_bytes(), Some(b"a=1&b=2".as_slice()));

  let ns_check = RequestBody::native_stream_with_length(stream::iter([Ok(ntex::util::Bytes::from_static(b"hi"))]), Some("text/plain".into()), Some(2));
  assert!(matches!(ns_check, RequestBody::NativeStream { .. }));
  assert!(!ns_check.is_replayable());
  assert_eq!(ns_check.as_bytes(), None);
  assert_eq!(ns_check.content_length(), Some(2));
  assert_eq!(ns_check.default_content_type(), Some("text/plain"));
  assert!(format!("{ns_check:?}").contains("RequestBody::NativeStream"));

  // Real loopback server verifying NativeBytes retries, empty NativeBytes, and NativeStream uploads.
  let retry_hits = Arc::new(AtomicUsize::new(0));
  let retry_hits_s = Arc::clone(&retry_hits);
  let server = spawn_http_sync(move |req| match req.path.as_str() {
    "/retry-native" => {
      let attempt = retry_hits_s.fetch_add(1, Ordering::SeqCst);
      if attempt < 2 { (503, vec![("Content-Type".into(), "text/plain".into())], b"try-again".to_vec()) } else { (200, vec![("Content-Type".into(), "application/octet-stream".into())], req.body) }
    }
    "/echo" => {
      let cl = req.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("content-length")).and_then(|(_, v)| v.first().cloned()).unwrap_or_default();
      let ct = req.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("content-type")).and_then(|(_, v)| v.first().cloned()).unwrap_or_default();
      (200, vec![("X-Seen-CL".into(), cl), ("X-Seen-CT".into(), ct)], req.body)
    }
    _ => status_resp(404, Vec::new()),
  })
  .await;

  let (ctx, http) = http_with_base(server.url());

  // 1. Retried POST with RequestBody::NativeBytes replays payload identically across 3 attempts.
  let retry_cfg = RetryConfig::new().max_retries(2).delay(0).max_delay(0).backoff_factor(1.0).jitter(false).methods(["POST"]);
  let retried = http.post("/retry-native").body(RequestBody::native_bytes(raw.clone())).retry(retry_cfg).send().await.unwrap();
  assert_eq!((retried.status, retry_hits.load(Ordering::SeqCst)), (200, 3));
  assert_eq!(retried.bytes().await.unwrap().as_ref(), b"native-payload");

  // 2. Empty NativeBytes payload sends cleanly.
  let empty_resp = http.post("/echo").body(RequestBody::native_bytes(ntex::util::Bytes::new())).send().await.unwrap();
  assert_eq!(empty_resp.status, 200);
  assert!(empty_resp.bytes().await.unwrap().is_empty());

  // 3. Chunked NativeStream upload.
  let chunked = RequestBody::native_stream(
    stream::iter([Ok(ntex::util::Bytes::from_static(b"native-")), Ok(ntex::util::Bytes::from_static(b"stream-")), Ok(ntex::util::Bytes::from_static(b"body"))]),
    Some("text/plain".into()),
  );
  let r_chunked = http.post("/echo").body(chunked).send().await.unwrap();
  assert_eq!(r_chunked.status, 200);
  assert_eq!(r_chunked.headers.get("x-seen-ct"), Some("text/plain"));
  assert_eq!(r_chunked.text().await.unwrap(), "native-stream-body");

  // 4. Sized NativeStream upload sets Content-Length.
  let sized =
    RequestBody::native_stream_with_length(stream::iter([Ok(ntex::util::Bytes::from_static(b"abc")), Ok(ntex::util::Bytes::from_static(b"defg"))]), Some("application/octet-stream".into()), Some(7));
  let r_sized = http.post("/echo").body(sized).send().await.unwrap();
  assert_eq!(r_sized.status, 200);
  assert_eq!(r_sized.headers.get("x-seen-cl"), Some("7"));
  assert_eq!(r_sized.headers.get("x-seen-ct"), Some("application/octet-stream"));
  assert_eq!(r_sized.bytes().await.unwrap().as_ref(), b"abcdefg");

  ctx.fiber().dispose().await.unwrap();
});

#[cfg(feature = "compression")]
http_test!(zstd_window_bomb_and_concatenated_frames_regression, {
  use cordis_http::CompressionEncoding;
  use cordis_http::codec::{compress_bytes, decompress_bytes};

  // 1. Real 9-byte Zstd frame declaring windowLog=27 (128 MiB) must be rejected immediately by window_log_max=23 cap.
  let window_bomb: [u8; 9] = [0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x88, 0x01, 0x00, 0x00];
  let err = expect_err_code(decompress_bytes(CompressionEncoding::Zstd, &window_bomb, Some(64 * 1024 * 1024), Some(100)), HttpErrorCode::DecodeError);
  assert!(err.message().contains("decompress:"), "expected zstd decode error, got: {}", err.message());

  // 2. Concatenated Zstd frames (3 independent frames) decompress cleanly in both decompress_bytes and live streaming HTTP.
  let f1 = compress_bytes(CompressionEncoding::Zstd, b"alpha-frame-1;").unwrap();
  let f2 = compress_bytes(CompressionEncoding::Zstd, b"beta-frame-2;").unwrap();
  let f3 = compress_bytes(CompressionEncoding::Zstd, b"gamma-frame-3").unwrap();
  let mut concat_zstd = Vec::with_capacity(f1.len() + f2.len() + f3.len());
  concat_zstd.extend_from_slice(&f1);
  concat_zstd.extend_from_slice(&f2);
  concat_zstd.extend_from_slice(&f3);
  let decoded = decompress_bytes(CompressionEncoding::Zstd, &concat_zstd, Some(1024), Some(100)).unwrap();
  assert_eq!(decoded, b"alpha-frame-1;beta-frame-2;gamma-frame-3");

  // Budget enforced across concatenated Zstd frames (frame 1 fits in 20 bytes, frame 2 exceeds).
  expect_err_code(decompress_bytes(CompressionEncoding::Zstd, &concat_zstd, Some(20), Some(100)), HttpErrorCode::DecodeError);

  // 3. Concatenated Gzip members and corrupt/truncated gzip handling via flate2 (no hand-rolled header parser).
  let g1 = compress_bytes(CompressionEncoding::Gzip, b"gz-part-1:").unwrap();
  let g2 = compress_bytes(CompressionEncoding::Gzip, b"gz-part-2").unwrap();
  let mut concat_gz = Vec::with_capacity(g1.len() + g2.len());
  concat_gz.extend_from_slice(&g1);
  concat_gz.extend_from_slice(&g2);
  assert_eq!(decompress_bytes(CompressionEncoding::Gzip, &concat_gz, Some(1024), Some(100)).unwrap(), b"gz-part-1:gz-part-2");
  expect_err_code(decompress_bytes(CompressionEncoding::Gzip, &concat_gz, Some(12), Some(100)), HttpErrorCode::DecodeError);
  let mut corrupt_gz = g1.clone();
  let last = corrupt_gz.len() - 1;
  corrupt_gz[last] ^= 0xFF;
  expect_err_code(decompress_bytes(CompressionEncoding::Gzip, &corrupt_gz, Some(1024), Some(100)), HttpErrorCode::DecodeError);
  let mut trailing_garbage = g1.clone();
  trailing_garbage.extend_from_slice(b"not-gzip");
  expect_err_code(decompress_bytes(CompressionEncoding::Gzip, &trailing_garbage, Some(1024), Some(100)), HttpErrorCode::DecodeError);

  // 4. Live HTTP server serving window bomb and split concatenated Zstd frames.
  let (bomb_s, f1_s, f2_s, f3_s) = (window_bomb.to_vec(), f1.clone(), f2.clone(), f3.clone());
  let server = RouteServer::new()
    .route("/zstd-window-bomb", move |_| RouteAction::raw(http_raw_response(200, &[("Content-Encoding", "zstd"), ("Content-Length", &bomb_s.len().to_string())], &bomb_s), false))
    .route("/zstd-concat", move |_| {
      let wire = http_chunked_typed("text/plain", &[&f1_s, &f2_s, &f3_s], false);
      // Inject Content-Encoding: zstd header on chunked response.
      let mut out = b"HTTP/1.1 200 OK\r\nContent-Encoding: zstd\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
      let body_start = wire.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
      out.extend_from_slice(&wire[body_start..]);
      RouteAction::raw(out, false)
    })
    .spawn()
    .await;
  let (ctx, http) = http_with_base(server.url());
  let bomb_resp = http.get("/zstd-window-bomb").send().await.unwrap();
  expect_err_code(bomb_resp.bytes().await, HttpErrorCode::DecodeError);
  let concat_resp = http.get("/zstd-concat").send().await.unwrap();
  assert_eq!(concat_resp.text().await.unwrap(), "alpha-frame-1;beta-frame-2;gamma-frame-3");
  ctx.fiber().dispose().await.unwrap();
});

#[cfg(feature = "compression")]
http_test!(current_thread small_chunk_stacked_and_high_expansion_decompression_offloads, {
  use cordis_http::codec::compress_bytes;
  use cordis_http::CompressionEncoding;

  // Highly compressible 512 KiB payload compressed with stacked zstd -> gzip (< 8 KiB on the wire).
  let raw = vec![b'A'; 512 * 1024];
  let zstd_once = compress_bytes(CompressionEncoding::Zstd, &raw).unwrap();
  let stacked = compress_bytes(CompressionEncoding::Gzip, &zstd_once).unwrap();
  assert!(zstd_once.len() < 8 * 1024, "single-layer payload must be < 8 KiB");
  assert!(stacked.len() < 8 * 1024, "stacked payload must be < 8 KiB");

  let (stacked_s, single_s) = (stacked.clone(), zstd_once.clone());
  let server = RouteServer::new()
    .route("/stacked", move |_| {
      RouteAction::raw(http_raw_response(200, &[("Content-Encoding", "zstd, gzip"), ("Content-Length", &stacked_s.len().to_string())], &stacked_s), false)
    })
    .route("/high-exp", move |_| {
      RouteAction::raw(http_raw_response(200, &[("Content-Encoding", "zstd"), ("Content-Length", &single_s.len().to_string())], &single_s), false)
    })
    .spawn()
    .await;

  let (ctx, http) = http_with_base(server.url());
  let ticks = Arc::new(AtomicUsize::new(0));
  let ticks_bg = Arc::clone(&ticks);
  let ticker = tokio::spawn(async move {
    for _ in 0..8 {
      ticks_bg.fetch_add(1, Ordering::SeqCst);
      tokio::task::yield_now().await;
    }
  });

  // Both stacked (< 8 KiB wire) and high-expansion single-layer (< 8 KiB wire, ratio disabled) decompress cleanly on current_thread without starving concurrent tasks.
  let stacked_bytes = http.get("/stacked").max_decompression_ratio(0).send().await.unwrap().bytes().await.unwrap();
  assert_eq!(stacked_bytes.len(), raw.len());
  let high_exp_bytes = http.get("/high-exp").max_decompression_ratio(0).send().await.unwrap().bytes().await.unwrap();
  assert_eq!(high_exp_bytes.len(), raw.len());
  ticker.await.unwrap();
  assert_eq!(ticks.load(Ordering::SeqCst), 8);

  // Stacked decompression with tight ratio limit still rejects bombs cleanly.
  let bomb_resp = http.get("/stacked").max_decompression_ratio(10).send().await.unwrap();
  expect_err_code(bomb_resp.bytes().await, HttpErrorCode::DecodeError);

  ctx.fiber().dispose().await.unwrap();
});

http_test!(final_attempt_non_get_timeout_reports_actual_method, {
  // 1. Overall timeout on final attempt (both max_retries=0 and after exhausting retries) must report POST/PUT/DELETE/PATCH, never GET.
  let stall_srv = spawn_stalling_server(Vec::new(), None).await;
  let (ctx, http) = http_with_base(stall_srv.url());
  for method in ["POST", "PUT", "DELETE", "PATCH"] {
    let err = expect_err_code(http.request("/stall", req().method(method).body("payload").timeout(40)).await, HttpErrorCode::Timeout);
    assert_eq!(err.method(), Some(method), "final-attempt timeout misreported method: {err}");
    assert!(err.message().contains(method), "timeout message must mention {method}: {}", err.message());
  }

  // Also test when retries are configured and the FINAL attempt (attempt 1) times out.
  let attempts = Arc::new(AtomicUsize::new(0));
  let attempts_s = Arc::clone(&attempts);
  let retry_then_stall = RouteServer::new()
    .route("/flaky-stall", move |_| if attempts_s.fetch_add(1, Ordering::SeqCst) == 0 { RouteAction::status(503, b"retry", false) } else { RouteAction::stall(Vec::new(), None) })
    .spawn()
    .await;
  let err_retry = expect_err_code(
    http.put(retry_then_stall.url_for("/flaky-stall")).body("update").timeout(60).retry(RetryConfig::new().max_retries(1).delay(0).max_delay(0).jitter(false).methods(["PUT"])).send().await,
    HttpErrorCode::Timeout,
  );
  assert_eq!(err_retry.method(), Some("PUT"), "retried final-attempt timeout misreported method: {err_retry}");
  assert_eq!(attempts.load(Ordering::SeqCst), 2);

  // 2. Streaming body deadline timeout on a POST request must also report POST, not GET.
  let body_stall = spawn_stalling_server(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npart".to_vec(), None).await;
  let resp = http.post(body_stall.url_for("/stream-stall")).body("req").timeout(50).send().await.unwrap();
  let stream_err = expect_err_code(resp.bytes().await, HttpErrorCode::Timeout);
  assert_eq!(stream_err.method(), Some("POST"), "streaming body deadline misreported method: {stream_err}");

  ctx.fiber().dispose().await.unwrap();
});

http_test!(retry_budget_exhaustion_replenishment_and_host_isolation, {
  use cordis_http::RetryBudgetConfig;

  // Config validation and postcard round-trip for RetryBudgetConfig.
  let valid_budget = RetryBudgetConfig::new().ttl_ms(10_000).min_retries_per_sec(0).retry_ratio(0.5);
  let valid_retry = RetryConfig::new().max_retries(5).delay(0).max_delay(0).jitter(false).budget(valid_budget);
  validate_http_config(&HttpConfig::new().retry(valid_retry.clone())).unwrap();
  let cfg_bytes = to_postcard_bytes(&HttpConfig::new().retry(valid_retry.clone())).unwrap();
  let cfg_back: HttpConfig = from_postcard_bytes(&cfg_bytes).unwrap();
  assert_eq!(cfg_back.retry, Some(valid_retry.clone()));

  assert_eq!(validate_http_config(&HttpConfig::new().retry(RetryConfig::new().budget(RetryBudgetConfig::new().ttl_ms(0)))).unwrap_err().path, "retry.budget.ttl_ms");
  assert_eq!(validate_http_config(&HttpConfig::new().retry(RetryConfig::new().budget(RetryBudgetConfig::new().retry_ratio(-0.1)))).unwrap_err().path, "retry.budget.retry_ratio");
  assert_eq!(validate_http_config(&HttpConfig::new().retry(RetryConfig::new().budget(RetryBudgetConfig::new().retry_ratio(1.5)))).unwrap_err().path, "retry.budget.retry_ratio");
  assert_eq!(validate_http_config(&HttpConfig::new().retry(RetryConfig::new().budget(RetryBudgetConfig::new().retry_ratio(f64::NAN)))).unwrap_err().path, "retry.budget.retry_ratio");

  let hits_a = Arc::new(AtomicUsize::new(0));
  let hits_a_s = Arc::clone(&hits_a);
  let srv_a = RouteServer::new()
    .route("/fail", move |_| {
      hits_a_s.fetch_add(1, Ordering::SeqCst);
      RouteAction::status(503, b"down", true)
    })
    .ok("/ok", b"ok")
    .spawn()
    .await;

  let hits_b = Arc::new(AtomicUsize::new(0));
  let hits_b_s = Arc::clone(&hits_b);
  let srv_b =
    RouteServer::new().route("/flaky", move |_| if hits_b_s.fetch_add(1, Ordering::SeqCst) == 0 { RouteAction::status(503, b"once", true) } else { RouteAction::ok(b"recovered-b") }).spawn().await;

  // Budget: 0 min reserve, 0.5 retry_ratio -> every 2 initial requests fund 1 retry.
  let (ctx, http) = http_client(HttpConfig::new().retry(valid_retry));

  // Request 1 to srv_a: deposits 0.5 (< 1.0) -> 0 retries (1 total hit).
  let r1 = http.get(srv_a.url_for("/fail")).send().await.unwrap();
  assert_eq!((r1.status, hits_a.load(Ordering::SeqCst)), (503, 1));

  // Request 2 to srv_a: deposits 0.5 (total 1.0) -> withdraws 1.0 -> 1 retry (2 hits -> 3 cumulative), then stops despite max_retries=5!
  let r2 = http.get(srv_a.url_for("/fail")).send().await.unwrap();
  assert_eq!((r2.status, hits_a.load(Ordering::SeqCst)), (503, 3));

  // Replenish srv_a budget with 2 successful /ok requests (+1.0 tokens).
  assert_eq!(get_text(&http, &srv_a.url_for("/ok")).await, "ok");
  assert_eq!(get_text(&http, &srv_a.url_for("/ok")).await, "ok");

  // Request 3 to srv_a: deposits 0.5 (total 1.5) -> withdraws 1.0 -> 1 retry (2 hits -> 5 cumulative), remaining 0.5 blocks further retries.
  let r3 = http.get(srv_a.url_for("/fail")).send().await.unwrap();
  assert_eq!((r3.status, hits_a.load(Ordering::SeqCst)), (503, 5));

  // Per-authority isolation: srv_b (distinct port) has its own budget and is unaffected by srv_a exhaustion.
  let rb_cfg = RetryConfig::new().max_retries(2).delay(0).max_delay(0).jitter(false).budget(RetryBudgetConfig::new().ttl_ms(10_000).min_retries_per_sec(1).retry_ratio(0.0));
  let rb = http.get(srv_b.url_for("/flaky")).retry(rb_cfg).send().await.unwrap();
  assert_eq!((rb.status, rb.text().await.unwrap().as_str(), hits_b.load(Ordering::SeqCst)), (200, "recovered-b", 2));

  ctx.fiber().dispose().await.unwrap();
});

http_test!(retry_custom_classifier_overrides_and_falls_back, {
  use cordis_http::RetryDecision;

  let hits_418 = Arc::new(AtomicUsize::new(0));
  let hits_418_s = Arc::clone(&hits_418);
  let hits_503_no = Arc::new(AtomicUsize::new(0));
  let hits_503_no_s = Arc::clone(&hits_503_no);
  let hits_503_def = Arc::new(AtomicUsize::new(0));
  let hits_503_def_s = Arc::clone(&hits_503_def);

  let server = RouteServer::new()
    .route("/teapot", move |_| if hits_418_s.fetch_add(1, Ordering::SeqCst) == 0 { RouteAction::status(418, b"teapot", true) } else { RouteAction::ok(b"brewed") })
    .route("/no-retry-503", move |_| {
      hits_503_no_s.fetch_add(1, Ordering::SeqCst);
      RouteAction::raw(http_raw_response(503, &[("X-No-Retry", "1"), ("Content-Length", "4")], b"stop"), true)
    })
    .route("/default-503", move |_| if hits_503_def_s.fetch_add(1, Ordering::SeqCst) == 0 { RouteAction::status(503, b"retry", true) } else { RouteAction::ok(b"default-ok") })
    .spawn()
    .await;

  let base_retry = RetryConfig::new().max_retries(2).delay(0).max_delay(0).jitter(false).classify(|res| match res {
    Ok(resp) if resp.status == 418 => RetryDecision::Retry,
    Ok(resp) if resp.headers.get("x-no-retry") == Some("1") => RetryDecision::NoRetry,
    _ => RetryDecision::Default,
  });

  // Partial override merge preserves inherited classifier.
  let merged = base_retry.merge(&RetryConfig::new().max_retries(3));
  assert!(merged.classifier.is_some());
  assert_eq!(merged.max_retries, Some(3));

  let (ctx, http) = http_client(HttpConfig::new().base_url(server.url()).retry(merged));

  // 1. RetryDecision::Retry forces retry on 418 (not in default status_codes).
  let r1 = http.get("/teapot").send().await.unwrap();
  assert_eq!((r1.status, r1.text().await.unwrap().as_str(), hits_418.load(Ordering::SeqCst)), (200, "brewed", 2));

  // 2. RetryDecision::NoRetry suppresses retry on 503 with X-No-Retry: 1.
  let r2 = http.get("/no-retry-503").send().await.unwrap();
  assert_eq!((r2.status, hits_503_no.load(Ordering::SeqCst)), (503, 1));

  // 3. RetryDecision::Default delegates to standard 503 retry policy.
  let r3 = http.get("/default-503").send().await.unwrap();
  assert_eq!((r3.status, r3.text().await.unwrap().as_str(), hits_503_def.load(Ordering::SeqCst)), (200, "default-ok", 2));

  ctx.fiber().dispose().await.unwrap();
});

http_test!(response_exposes_http_version_remote_addr_and_options_verb, {
  use std::net::SocketAddr;

  use cordis_http::HttpVersion;

  let server = spawn_http_sync(|req| {
    if req.method == "OPTIONS" {
      return (204, vec![("Allow".into(), "GET, POST, OPTIONS".into())], Vec::new());
    }
    #[cfg(feature = "compression")]
    if req.path == "/gz" {
      let body = cordis_http::codec::compress_bytes(cordis_http::CompressionEncoding::Gzip, b"hello-gzip").unwrap();
      return (200, vec![("Content-Encoding".into(), "gzip".into())], body);
    }
    #[cfg(feature = "compression")]
    if req.path == "/zstd" {
      let body = cordis_http::codec::compress_bytes(cordis_http::CompressionEncoding::Zstd, b"hello-zstd").unwrap();
      return (200, vec![("Content-Encoding".into(), "zstd".into())], body);
    }
    status_resp(200, b"plain-ok".to_vec())
  })
  .await;
  let expected_addr = SocketAddr::from(([127, 0, 0, 1], server.port()));
  let (ctx, http) = http_with_base(server.url());

  // 1. Http::options verb + version + remote_addr.
  let opt = http.options("/cors").send().await.unwrap();
  assert_eq!(opt.status, 204);
  assert_eq!(opt.headers.get("allow"), Some("GET, POST, OPTIONS"));
  assert_eq!(opt.version(), Some(HttpVersion::Http11));
  assert_eq!(opt.remote_addr(), Some(expected_addr));

  // 2. Plain GET response exposes version + remote_addr.
  let plain = http.get("/plain").send().await.unwrap();
  assert_eq!(plain.version(), Some(HttpVersion::Http11));
  assert_eq!(plain.remote_addr(), Some(expected_addr));
  assert_eq!(plain.text().await.unwrap(), "plain-ok");

  // 3. Compressed responses preserve version + remote_addr through maybe_decompress_response.
  #[cfg(feature = "compression")]
  {
    let gz = http.get("/gz").send().await.unwrap();
    assert_eq!(gz.version(), Some(HttpVersion::Http11));
    assert_eq!(gz.remote_addr(), Some(expected_addr));
    assert_eq!(gz.text().await.unwrap(), "hello-gzip");

    let zs = http.get("/zstd").send().await.unwrap();
    assert_eq!(zs.version(), Some(HttpVersion::Http11));
    assert_eq!(zs.remote_addr(), Some(expected_addr));
    assert_eq!(zs.text().await.unwrap(), "hello-zstd");
  }

  ctx.fiber().dispose().await.unwrap();
});

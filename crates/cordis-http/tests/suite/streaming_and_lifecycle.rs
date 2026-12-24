mod abort_lifecycle {
  use std::sync::Arc;
  use std::sync::atomic::{AtomicUsize, Ordering};
  use std::time::Duration;

  use cordis_http::{AbortController, HttpConfig, HttpErrorCode, RequestConfig, RetryConfig};
  use futures_util::{FutureExt, StreamExt};
  use tokio::io::AsyncWriteExt;

  use crate::common::{http_default, read_http_request_head, spawn_raw_server, tls_cache_read_guard};

  #[tokio::test]
  async fn repeated_http_requests_with_shared_signal_leave_zero_listeners() {
    let _tls_guard = tls_cache_read_guard().await;
    let retry_hits = Arc::new(AtomicUsize::new(0));
    let retry_hits_server = Arc::clone(&retry_hits);

    let server = spawn_raw_server(move |mut sock| {
      let retry_hits_conn = Arc::clone(&retry_hits_server);
      async move {
        loop {
          let Some(req) = read_http_request_head(&mut sock).await else {
            return;
          };
          let first_line = req.lines().next().unwrap_or("");
          let path = first_line.split_whitespace().nth(1).unwrap_or("/");
          match path {
            "/ok" => {
              let body = b"ok";
              let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n", body.len());
              let _ = sock.write_all(resp.as_bytes()).await;
              let _ = sock.write_all(body).await;
            }
            "/retry" => {
              let hit = retry_hits_conn.fetch_add(1, Ordering::SeqCst);
              if hit < 2 {
                let _ = sock.write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nretry").await;
              } else {
                let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: keep-alive\r\n\r\nrecovered").await;
              }
            }
            "/stream" => {
              let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\npart1\r\n5\r\npart2\r\n0\r\n\r\n").await;
              return;
            }
            _ => {
              let _ = sock.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
              return;
            }
          }
        }
      }
    })
    .await;

    let (_ctx, http) = http_default();
    let shared_ctrl = AbortController::new();
    let shared_sig = shared_ctrl.signal();

    // 1. Repeated requests WITHOUT config.timeout reuse the caller signal directly (0 listeners).
    for _ in 0..20 {
      let resp = http.request(&server.url_for("/ok"), RequestConfig::new().signal(shared_sig.clone())).await.unwrap();
      assert_eq!(resp.text().await.unwrap(), "ok");
      assert_eq!(shared_sig.listener_count(), 0);
    }

    // 2. Repeated requests WITH config.timeout register a scoped listener and clean up immediately.
    for _ in 0..20 {
      let resp = http.request(&server.url_for("/ok"), RequestConfig::new().signal(shared_sig.clone()).timeout(5_000)).await.unwrap();
      assert_eq!(resp.text().await.unwrap(), "ok");
      assert_eq!(shared_sig.listener_count(), 0);
    }

    // 3. Retried requests (503 -> 503 -> 200) with config.timeout leave 0 lingering listeners.
    let retry_cfg = RetryConfig { max_retries: Some(3), delay: Some(1), max_delay: Some(5), backoff_factor: Some(1.0), jitter: Some(false), ..RetryConfig::default() };
    let retry_resp = http.request(&server.url_for("/retry"), RequestConfig::new().signal(shared_sig.clone()).timeout(5_000).retry(retry_cfg)).await.unwrap();
    assert_eq!(retry_resp.text().await.unwrap(), "recovered");
    assert_eq!(retry_hits.load(Ordering::SeqCst), 3);
    assert_eq!(shared_sig.listener_count(), 0);

    // 4. Streaming body with config.timeout holds the subscription until stream completion.
    let stream_resp = http.request(&server.url_for("/stream"), RequestConfig::new().signal(shared_sig.clone()).timeout(5_000)).await.unwrap();
    assert_eq!(shared_sig.listener_count(), 1);
    let body = stream_resp.text().await.unwrap();
    assert_eq!(body, "part1part2");
    assert_eq!(shared_sig.listener_count(), 0);

    // 5. Streaming body dropped/cancelled early unregisters immediately.
    let dropped_resp = http.request(&server.url_for("/stream"), RequestConfig::new().signal(shared_sig.clone()).timeout(5_000)).await.unwrap();
    assert_eq!(shared_sig.listener_count(), 1);
    dropped_resp.cancel();
    assert_eq!(shared_sig.listener_count(), 0);
  }

  #[tokio::test]
  async fn aborting_caller_signal_cancels_active_streaming_body_promptly() {
    let _tls_guard = tls_cache_read_guard().await;
    let server = spawn_raw_server(|mut sock| async move {
      let Some(_req) = read_http_request_head(&mut sock).await else {
        return;
      };
      // Send headers + first chunk, then stall indefinitely so abort must interrupt promptly.
      let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n7\r\nchunk-1\r\n").await;
      let _ = sock.flush().await;
      std::future::pending::<()>().await;
    })
    .await;

    let (_ctx, http) = http_default();

    for timeout in [None, Some(10_000)] {
      let ctrl = AbortController::new();
      let sig = ctrl.signal();

      let resp = http.request(&server.url_for("/sse"), RequestConfig { signal: Some(sig.clone()), config: HttpConfig { timeout, ..HttpConfig::default() }, ..RequestConfig::default() }).await.unwrap();

      let expected_listeners = usize::from(timeout.is_some());
      assert_eq!(sig.listener_count(), expected_listeners);

      let mut stream = resp.stream();
      let first = stream.next().await.unwrap().unwrap();
      assert_eq!(&first[..], b"chunk-1");

      let mut next_fut = stream.next();
      assert!((&mut next_fut).now_or_never().is_none(), "second chunk should be pending before abort");

      ctrl.abort_with_reason("stream-cancelled");
      let second = tokio::time::timeout(Duration::from_secs(5), next_fut).await.expect("streaming abort should cancel promptly");

      let err = second.expect("stream should yield abort error").expect_err("second chunk must fail with abort");
      assert_eq!(err.code(), Some(HttpErrorCode::Aborted));
      drop(stream);
      assert_eq!(sig.listener_count(), 0);
    }
  }
}

mod buffered_fast_path {
  use std::sync::Arc;
  use std::sync::atomic::{AtomicUsize, Ordering};
  use std::time::Duration;

  use cordis_core::EventOptions;
  use cordis_http::{AbortController, HeaderPatch, HttpConfig, HttpErrorCode, HttpFetchEvent, HttpResponse, RedirectMode, RequestConfig};
  use tokio::io::AsyncWriteExt;
  use tokio::sync::Notify;

  use crate::common::{http_client, http_with_base, read_http_request_head, spawn_raw_server, tls_cache_read_guard};

  #[tokio::test]
  async fn inline_buffered_fast_path_handles_empty_small_boundary_timeout_abort_and_limits() {
    let _tls_guard = tls_cache_read_guard().await;
    let abort_ready = Arc::new(Notify::new());
    let abort_ready_srv = Arc::clone(&abort_ready);

    let server = spawn_raw_server(move |mut sock| {
      let abort_ready_c = Arc::clone(&abort_ready_srv);
      async move {
        loop {
          let Some(req) = read_http_request_head(&mut sock).await else {
            return;
          };
          let first_line = req.lines().next().unwrap_or("");
          let mut parts = first_line.split_whitespace();
          let method = parts.next().unwrap_or("GET");
          let path = parts.next().unwrap_or("/");

          match (method, path) {
            ("GET", "/empty-204") => {
              let _ = sock.write_all(b"HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\n\r\n").await;
            }
            ("GET", "/empty-cl0") => {
              let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n").await;
            }
            ("HEAD", "/head") => {
              let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1234\r\nConnection: keep-alive\r\n\r\n").await;
            }
            ("GET", "/small-json") => {
              let body = br#"{"ok":true,"n":42}"#;
              let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n", body.len());
              let _ = sock.write_all(resp.as_bytes()).await;
              let _ = sock.write_all(body).await;
            }
            ("GET", "/exact-64k") => {
              let body = vec![b'a'; 64 * 1024];
              let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n", body.len());
              let _ = sock.write_all(resp.as_bytes()).await;
              // Deliver in two TCP writes to exercise multi-chunk inline buffering.
              let _ = sock.write_all(&body[..16 * 1024]).await;
              let _ = sock.flush().await;
              let _ = sock.write_all(&body[16 * 1024..]).await;
            }
            ("GET", "/large-96k") => {
              let body = vec![b'z'; 96 * 1024];
              let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n", body.len());
              let _ = sock.write_all(resp.as_bytes()).await;
              let _ = sock.write_all(&body).await;
            }
            ("GET", "/stall-bounded") => {
              let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 10\r\nConnection: close\r\n\r\nhello").await;
              let _ = sock.flush().await;
              std::future::pending::<()>().await;
            }
            ("GET", "/stall-bounded-abort") => {
              let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 10\r\nConnection: close\r\n\r\nhello").await;
              let _ = sock.flush().await;
              abort_ready_c.notify_one();
              std::future::pending::<()>().await;
            }
            ("GET", "/sse-small") => {
              let body = b"event: ping\ndata: hi\n\n";
              let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
              let _ = sock.write_all(resp.as_bytes()).await;
              let _ = sock.write_all(body).await;
              return;
            }
            _ => {
              let _ = sock.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n").await;
            }
          }
          let _ = sock.flush().await;
        }
      }
    })
    .await;

    let (_ctx, http) = http_with_base(server.url());

    // 1. Empty responses (204, Content-Length: 0, HEAD)
    let r204 = http.request("/empty-204", RequestConfig::new()).await.unwrap();
    assert_eq!(r204.status, 204);
    assert!(r204.bytes().await.unwrap().is_empty());

    let rcl0 = http.request("/empty-cl0", RequestConfig::new()).await.unwrap();
    assert_eq!(rcl0.status, 200);
    assert!(rcl0.bytes().await.unwrap().is_empty());

    let rhead = http.request("/head", RequestConfig::new().method("HEAD")).await.unwrap();
    assert_eq!(rhead.status, 200);
    assert!(rhead.bytes().await.unwrap().is_empty());

    // 2. Small bounded JSON response
    let rjson = http.request("/small-json", RequestConfig::new()).await.unwrap();
    assert_eq!(rjson.status, 200);
    let val: serde_json::Value = rjson.json().await.unwrap();
    assert_eq!(val["ok"], true);
    assert_eq!(val["n"], 42);

    // 3. Exact 64 KiB boundary (multi-chunk inline buffering) + max_body_bytes enforcement
    let r64k = http.request("/exact-64k", RequestConfig::new()).await.unwrap();
    assert_eq!(r64k.bytes().await.unwrap().len(), 64 * 1024);

    let err_limit = http.request("/exact-64k", RequestConfig::new().max_body_bytes(1024)).await.unwrap().bytes().await.unwrap_err();
    assert_eq!(err_limit.code(), Some(HttpErrorCode::DecodeError));

    // 4. Large (> 64 KiB) response falls back to streaming path seamlessly
    let r96k = http.request("/large-96k", RequestConfig::new()).await.unwrap();
    assert_eq!(r96k.bytes().await.unwrap().len(), 96 * 1024);

    // 5. Stalled bounded response honors body_timeout without hanging
    let err_timeout = tokio::time::timeout(Duration::from_secs(5), async {
      let r_timeout = http.request("/stall-bounded", RequestConfig::new().body_timeout(80)).await.unwrap();
      assert_eq!(r_timeout.status, 200);
      r_timeout.text().await.unwrap_err()
    })
    .await
    .expect("body_timeout should fire promptly without hanging");
    assert_eq!(err_timeout.code(), Some(HttpErrorCode::Timeout));
    assert_eq!(err_timeout.timeout_ms(), Some(80));

    // 6. Stalled bounded response honors AbortSignal
    let ctrl = AbortController::new();
    let ctrl_bg = ctrl.clone();
    let aborter = tokio::spawn(async move {
      abort_ready.notified().await;
      ctrl_bg.abort_with_reason("inline-body-abort");
    });
    let err_abort = match http.request("/stall-bounded-abort", RequestConfig::new().signal(ctrl.signal())).await {
      Ok(resp) => resp.text().await.unwrap_err(),
      Err(err) => err,
    };
    aborter.await.unwrap();
    assert_eq!(err_abort.code(), Some(HttpErrorCode::Aborted));
    assert!(err_abort.to_string().contains("inline-body-abort"));

    // 7. Small streamed response preserves body bytes
    let r_sse = http.request("/sse-small", RequestConfig::new()).await.unwrap();
    let sse_text = r_sse.text().await.unwrap();
    assert!(sse_text.contains("event: ping") && sse_text.contains("data: hi"));
  }

  #[tokio::test]
  async fn http_request_fast_path_without_and_with_external_fetch_listeners() {
    let _tls_guard = tls_cache_read_guard().await;
    let server = spawn_raw_server(|mut sock| async move {
      let Some(req) = read_http_request_head(&mut sock).await else {
        return;
      };
      let path = req.lines().next().and_then(|l| l.split_whitespace().nth(1)).unwrap_or("/");
      let has_default_hdr = req.lines().any(|l| l.eq_ignore_ascii_case("x-client-default: preserved"));
      let has_hook_hdr = req.lines().any(|l| l.eq_ignore_ascii_case("x-hook-injected: yes"));

      match path {
        "/echo" => {
          let body = format!("default={has_default_hdr},hook={has_hook_hdr}");
          let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body);
          let _ = sock.write_all(resp.as_bytes()).await;
        }
        "/redir" => {
          let _ = sock.write_all(b"HTTP/1.1 302 Found\r\nLocation: /echo\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
        }
        _ => {
          let _ = sock.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n").await;
        }
      }
    })
    .await;

    let (ctx, http) = http_client(HttpConfig { base_url: Some(server.url()), headers: HeaderPatch::new().set("X-Client-Default", "preserved"), ..HttpConfig::default() });

    // 1. Without external http/fetch listeners: fast path preserves default headers and skips hook wrapper
    let body = http.get("/echo").send().await.unwrap().text().await.unwrap();
    assert_eq!(body, "default=true,hook=false");

    // 2. Without external listeners: RedirectMode::Follow with max_redirects == 0 errors on redirect
    let err = http.request("/redir", RequestConfig::new().redirect(RedirectMode::Follow).max_redirects(0)).await.unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::RedirectError));

    // 3. Without external listeners: RedirectMode::Follow succeeds when hops allowed
    let redirected = http.get("/redir").send().await.unwrap().text().await.unwrap();
    assert_eq!(redirected, "default=true,hook=false");

    // 4. Built-in data: URL handler still works when no external listeners are registered
    let data_text = http.get("data:text/plain,fast-path-data").send().await.unwrap().text().await.unwrap();
    assert_eq!(data_text, "fast-path-data");

    // 5. Attaching an external http/fetch listener engages full cascade semantics
    let hook_calls = Arc::new(AtomicUsize::new(0));
    let hook_calls_inner = Arc::clone(&hook_calls);
    let guard = ctx
      .events()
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

    let body_with_hook = http.get("/echo").send().await.unwrap().text().await.unwrap();
    assert_eq!(body_with_hook, "default=true,hook=true");
    assert_eq!(hook_calls.load(Ordering::SeqCst), 1);

    let short_circuited = http.get("/short-circuit").send().await.unwrap().text().await.unwrap();
    assert_eq!(short_circuited, "from-hook");
    assert_eq!(hook_calls.load(Ordering::SeqCst), 2);

    // 6. Disposing the external listener returns to the zero-hook fast path
    guard.dispose().await.unwrap();
    let body_after_dispose = http.get("/echo").send().await.unwrap().text().await.unwrap();
    assert_eq!(body_after_dispose, "default=true,hook=false");
    assert_eq!(hook_calls.load(Ordering::SeqCst), 2);
  }
}

mod deadlines_and_streaming {
  use std::sync::Arc;
  use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
  use std::time::Duration;

  use cordis_http::{AbortController, HttpConfig, HttpErrorCode, RequestConfig, RetryConfig};
  use futures_util::StreamExt;
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::sync::{Notify, oneshot};

  use crate::common::{http_client, http_default, read_http_request_head, spawn_raw_server, tls_cache_read_guard};

  fn request_path(head: &str) -> &str {
    head.lines().next().and_then(|l| l.split_whitespace().nth(1)).unwrap_or("/")
  }

  #[tokio::test]
  async fn overall_timeout_enforced_across_redirect_hops_and_cancelled_on_guard_drop() {
    let _tls_guard = tls_cache_read_guard().await;
    let hops_seen = Arc::new(AtomicUsize::new(0));
    let hops_seen_srv = Arc::clone(&hops_seen);
    let stall_hop3 = Arc::new(AtomicBool::new(true));
    let stall_hop3_srv = Arc::clone(&stall_hop3);

    let server = spawn_raw_server(move |mut sock| {
      let hops = Arc::clone(&hops_seen_srv);
      let stall = Arc::clone(&stall_hop3_srv);
      async move {
        let Some(head) = read_http_request_head(&mut sock).await else {
          return;
        };
        match request_path(&head) {
          "/hop1" => {
            hops.fetch_add(1, Ordering::SeqCst);
            let _ = sock.write_all(b"HTTP/1.1 302 Found\r\nLocation: /hop2\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
          }
          "/hop2" => {
            hops.fetch_add(1, Ordering::SeqCst);
            let _ = sock.write_all(b"HTTP/1.1 302 Found\r\nLocation: /hop3\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
          }
          "/hop3" => {
            hops.fetch_add(1, Ordering::SeqCst);
            if stall.load(Ordering::SeqCst) {
              std::future::pending::<()>().await;
            }
            let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndone").await;
          }
          "/fast-stream" => {
            let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\nhi\r\n0\r\n\r\n").await;
          }
          _ => {
            let _ = sock.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
          }
        }
      }
    })
    .await;

    let (_ctx, http) = http_default();

    // 1. Redirect chain stalls on hop 3; overall deadline must fire across hops.
    let err = tokio::time::timeout(Duration::from_secs(5), http.request(&server.url_for("/hop1"), RequestConfig::new().timeout(160))).await.expect("overall redirect timeout hung").unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::Timeout));
    assert_eq!(err.timeout_ms(), Some(160));
    assert!(hops_seen.load(Ordering::SeqCst) >= 2, "expected at least 2 hops before overall deadline expired");

    // 2. When hop 3 responds without stalling, the full 3-hop chain succeeds.
    stall_hop3.store(false, Ordering::SeqCst);
    let ok_resp = http.request(&server.url_for("/hop1"), RequestConfig::new().timeout(1_500)).await.unwrap();
    assert_eq!(ok_resp.text().await.unwrap(), "done");

    // 3. Guard drop cleanly cancels the deadline timer and unregisters the caller listener.
    let ctrl = AbortController::new();
    let sig = ctrl.signal();
    let resp = http.request(&server.url_for("/fast-stream"), RequestConfig::new().signal(sig.clone()).timeout(80)).await.unwrap();
    assert_eq!(sig.listener_count(), 1);
    resp.cancel();
    assert_eq!(sig.listener_count(), 0);
    tokio::task::yield_now().await;
    assert!(!sig.is_aborted());
  }

  #[tokio::test]
  async fn slow_drip_body_exceeding_overall_body_timeout_fails_promptly() {
    let _tls_guard = tls_cache_read_guard().await;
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
            chunk_read.notified().await;
          }
        }
        std::future::pending::<()>().await;
      }
    })
    .await;

    let (_ctx, http) = http_default();

    let (chunks_read, final_err) = tokio::time::timeout(Duration::from_secs(5), async {
      let resp = http.request(&server.url_for("/drip"), RequestConfig::new().body_timeout(150)).await.unwrap();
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
    assert_eq!(err.code(), Some(HttpErrorCode::Timeout));
    assert_eq!(err.timeout_ms(), Some(150));
    assert!((1..12).contains(&chunks_read), "expected partial chunks before timeout, got {chunks_read}");
  }

  #[tokio::test]
  async fn dropping_streaming_response_without_body_timeout_closes_upstream_promptly() {
    let _tls_guard = tls_cache_read_guard().await;
    let (eof_tx, eof_rx) = oneshot::channel::<()>();
    let eof_tx = Arc::new(tokio::sync::Mutex::new(Some(eof_tx)));

    let server = spawn_raw_server(move |mut sock| {
      let eof_tx = Arc::clone(&eof_tx);
      async move {
        let Some(_) = read_http_request_head(&mut sock).await else {
          return;
        };
        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n").await;
        let _ = sock.flush().await;
        // Hold connection open without sending any body chunks and wait for client-side disconnect/EOF.
        let mut buf = [0u8; 64];
        loop {
          match sock.read(&mut buf).await {
            Ok(0) | Err(_) => {
              if let Some(tx) = eof_tx.lock().await.take() {
                let _ = tx.send(());
              }
              break;
            }
            Ok(_) => {}
          }
        }
      }
    })
    .await;

    let (_ctx, http) = http_default();

    let resp = http.request(&server.url_for("/hold"), RequestConfig::new()).await.unwrap();
    assert_eq!(resp.status, 200);
    drop(resp);

    tokio::time::timeout(Duration::from_secs(5), eof_rx).await.expect("upstream socket did not observe EOF within 5s after dropping HttpResponse").expect("eof channel dropped");
  }

  #[tokio::test]
  async fn retry_after_clamped_to_max_delay_and_edge_cases() {
    let _tls_guard = tls_cache_read_guard().await;
    let attempts = Arc::new(AtomicUsize::new(0));
    let attempts_srv = Arc::clone(&attempts);

    let server = spawn_raw_server(move |mut sock| {
      let cnt = Arc::clone(&attempts_srv);
      async move {
        let Some(head) = read_http_request_head(&mut sock).await else {
          return;
        };
        let path = request_path(&head);
        let n = cnt.fetch_add(1, Ordering::SeqCst);
        let resp = if n.is_multiple_of(2) {
          let ra = match path {
            "/huge-secs" => "86400",
            "/u64-max" => "18446744073709551615",
            "/far-future" => "Wed, 21 Oct 2099 07:28:00 GMT",
            "/zero" => "0",
            "/past-date" => "Wed, 21 Oct 2015 07:28:00 GMT",
            _ => "86400",
          };
          format!("HTTP/1.1 503 Service Unavailable\r\nRetry-After: {ra}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        } else {
          "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_owned()
        };
        let _ = sock.write_all(resp.as_bytes()).await;
      }
    })
    .await;

    let (_ctx, http) = http_client(HttpConfig {
      timeout: Some(500),
      allow_loopback: Some(true),
      retry: Some(RetryConfig { max_retries: Some(1), delay: Some(10), max_delay: Some(60), backoff_factor: Some(1.0), jitter: Some(false), ..RetryConfig::default() }),
      ..HttpConfig::default()
    });

    for path in ["/huge-secs", "/u64-max", "/far-future", "/zero", "/past-date"] {
      let resp = tokio::time::timeout(Duration::from_secs(5), http.get(server.url_for(path)).send()).await.expect("retry request hung past timeout").expect("clamped retry should succeed");
      assert_eq!(resp.status, 200);
      assert_eq!(resp.text().await.unwrap(), "ok");
    }

    // Edge case: max_delay = 0 clamps Retry-After cleanly to Duration::ZERO.
    let zero_max_http = http.extend(HttpConfig {
      retry: Some(RetryConfig { max_retries: Some(1), delay: Some(0), max_delay: Some(0), backoff_factor: Some(1.0), jitter: Some(false), ..RetryConfig::default() }),
      ..HttpConfig::default()
    });
    let resp = tokio::time::timeout(Duration::from_secs(5), zero_max_http.get(server.url_for("/huge-secs")).send()).await.expect("zero max_delay retry hung").unwrap();
    assert_eq!(resp.text().await.unwrap(), "ok");
  }

  #[tokio::test]
  async fn overall_timeout_enforced_across_retry_loop_and_backoff_sleep() {
    let _tls_guard = tls_cache_read_guard().await;
    let attempts = Arc::new(AtomicUsize::new(0));
    let attempts_srv = Arc::clone(&attempts);

    let server = spawn_raw_server(move |mut sock| {
      let cnt = Arc::clone(&attempts_srv);
      async move {
        let Some(_) = read_http_request_head(&mut sock).await else {
          return;
        };
        cnt.fetch_add(1, Ordering::SeqCst);
        let _ = sock.write_all(b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 86400\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
      }
    })
    .await;

    let (_ctx, http) = http_client(HttpConfig {
      timeout: Some(150),
      allow_loopback: Some(true),
      retry: Some(RetryConfig { max_retries: Some(3), delay: Some(120), max_delay: Some(2_000), backoff_factor: Some(1.0), jitter: Some(false), ..RetryConfig::default() }),
      ..HttpConfig::default()
    });

    let err = tokio::time::timeout(Duration::from_secs(5), http.get(server.url_for("/always-503")).send()).await.expect("overall retry deadline hung").unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::Timeout));
    assert_eq!(err.timeout_ms(), Some(150));
    assert_eq!(attempts.load(Ordering::SeqCst), 1, "should time out during first clamped 2000ms retry sleep before attempt 2");
  }

  #[cfg(feature = "compression")]
  mod compression_tests {
    use super::*;
    use crate::common::compression::{brotli_bytes, gzip_bytes, raw_deflate_bytes, zlib_bytes};
    use crate::common::spawn_http_server;

    fn pseudo_random_payload(len: usize) -> Vec<u8> {
      // Low-compressibility deterministic payload so compressed size exceeds the 8 KiB
      // inline decompression threshold and exercises spawn_blocking offload.
      let mut out = Vec::with_capacity(len);
      let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
      for _ in 0..len {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        out.push((state >> 56) as u8);
      }
      out
    }

    #[tokio::test(flavor = "current_thread")]
    async fn streaming_large_chunk_decompression_single_and_stacked_with_blocking_offload() {
      let _tls_guard = tls_cache_read_guard().await;
      let plain = pseudo_random_payload(48 * 1024);
      let gz = gzip_bytes(&plain);
      let zl = zlib_bytes(&plain);
      let raw = raw_deflate_bytes(&plain);
      let br = brotli_bytes(&plain);
      let stacked = brotli_bytes(&gzip_bytes(&plain));
      // Ensure compressed payloads exceed the 8 KiB inline threshold so spawn_blocking runs.
      assert!(gz.len() > 16 * 1024);
      assert!(br.len() > 16 * 1024);
      assert!(stacked.len() > 16 * 1024);

      let bomb = gzip_bytes(&vec![b'Z'; 512 * 1024]);
      let (gz_s, zl_s, raw_s, br_s, stacked_s, bomb_s) = (Arc::new(gz), Arc::new(zl), Arc::new(raw), Arc::new(br), Arc::new(stacked), Arc::new(bomb));

      let server = spawn_http_server(move |req| {
        let (gz_c, zl_c, raw_c, br_c, stacked_c, bomb_c) = (Arc::clone(&gz_s), Arc::clone(&zl_s), Arc::clone(&raw_s), Arc::clone(&br_s), Arc::clone(&stacked_s), Arc::clone(&bomb_s));
        async move {
          match req.path.as_str() {
            "/gzip" => (200, vec![("Content-Encoding".into(), "gzip".into())], (*gz_c).clone()),
            "/deflate-zlib" => (200, vec![("Content-Encoding".into(), "deflate".into())], (*zl_c).clone()),
            "/deflate-raw" => (200, vec![("Content-Encoding".into(), "deflate".into())], (*raw_c).clone()),
            "/br" => (200, vec![("Content-Encoding".into(), "br".into())], (*br_c).clone()),
            "/stacked" => (200, vec![("Content-Encoding".into(), "gzip, br".into())], (*stacked_c).clone()),
            "/bomb" => (200, vec![("Content-Encoding".into(), "gzip".into())], (*bomb_c).clone()),
            _ => (404, Vec::new(), Vec::new()),
          }
        }
      })
      .await;

      let (_ctx, http) = http_default();

      // Verify concurrent async task makes progress while large-chunk decompression runs.
      let ticks = Arc::new(AtomicUsize::new(0));
      let ticks_c = Arc::clone(&ticks);
      let stop = Arc::new(AtomicBool::new(false));
      let stop_c = Arc::clone(&stop);
      let ticker = tokio::spawn(async move {
        while !stop_c.load(Ordering::SeqCst) {
          ticks_c.fetch_add(1, Ordering::SeqCst);
          tokio::task::yield_now().await;
        }
      });

      for path in ["/gzip", "/deflate-zlib", "/deflate-raw", "/br", "/stacked"] {
        let resp = http.request(&server.url_for(path), RequestConfig::new()).await.unwrap();
        let got = resp.bytes().await.unwrap();
        assert_eq!(got.as_ref(), plain.as_slice(), "mismatch for {path}");
      }
      let ticks_during = ticks.load(Ordering::SeqCst);
      stop.store(true, Ordering::SeqCst);
      ticker.await.unwrap();
      assert!(ticks_during > 0, "expected concurrent task to make progress during decompression");

      // Verify decompression-bomb ratio limit is still enforced.
      let bomb_resp = http.request(&server.url_for("/bomb"), RequestConfig::new().max_decompression_ratio(10)).await.unwrap();
      let bomb_err = bomb_resp.bytes().await.unwrap_err();
      assert_eq!(bomb_err.code(), Some(HttpErrorCode::DecodeError));

      // Verify clean cancellation when dropping a large streaming compressed response early.
      let drop_resp = http.request(&server.url_for("/stacked"), RequestConfig::new()).await.unwrap();
      let mut st = drop_resp.stream();
      let first = st.next().await.unwrap().unwrap();
      assert!(!first.is_empty());
      drop(st);
    }
  }
}

mod errors_and_timeouts {
  use std::sync::Arc;
  use std::sync::atomic::{AtomicUsize, Ordering};
  use std::time::Duration;

  use cordis_http::{HttpConfig, HttpErrorCode, HttpFetchEvent, RedirectMode, RequestConfig, ResponseType, RetryConfig};
  use futures_util::StreamExt;
  use tokio::io::AsyncWriteExt;
  use tokio::sync::Notify;

  use crate::common::{http_client, http_default, read_http_request_head, spawn_http_server, spawn_raw_server, tls_cache_read_guard};

  #[tokio::test]
  async fn deterministic_config_decode_and_redirect_errors_perform_zero_retries() {
    let _tls_guard = tls_cache_read_guard().await;
    let server_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&server_hits);
    let server = spawn_http_server(move |req| {
      let hits = Arc::clone(&hits_clone);
      async move {
        hits.fetch_add(1, Ordering::SeqCst);
        if req.path == "/redirect-creds" {
          return (302, vec![("Location".into(), "http://redir_user:redir_pass@example.com:8080/next".into())], Vec::new());
        }
        if req.path == "/redirect-invalid" {
          return (302, vec![("Location".into(), "http://bad_user:bad_pass@bad host:99999/next".into())], Vec::new());
        }
        (200, vec![("Content-Type".into(), "application/json".into())], b"{not-valid-json".to_vec())
      }
    })
    .await;

    let (ctx, http) = http_default();
    let retry_cfg = RetryConfig { max_retries: Some(3), delay: Some(10), backoff_factor: Some(1.0), max_delay: Some(50), jitter: None, status_codes: None, methods: None };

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

    // 1. Invalid HTTP method -> ConfigError, 1 attempt (0 retries)
    fetch_attempts.store(0, Ordering::SeqCst);
    let err = http.request(&server.url_for("/ok"), RequestConfig::default().method("BAD METHOD").retry(retry_cfg.clone())).await.unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
    assert_eq!(fetch_attempts.load(Ordering::SeqCst), 1);

    // 2. RedirectMode::Error -> RedirectError, 1 attempt (0 retries), credentials redacted
    fetch_attempts.store(0, Ordering::SeqCst);
    server_hits.store(0, Ordering::SeqCst);
    let mut redir_err_cfg = RequestConfig::default().retry(retry_cfg.clone());
    redir_err_cfg.redirect = RedirectMode::Error;
    let err = http.request(&server.url_for("/redirect-creds"), redir_err_cfg).await.unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::RedirectError));
    assert_eq!(fetch_attempts.load(Ordering::SeqCst), 1);
    assert_eq!(server_hits.load(Ordering::SeqCst), 1);
    assert!(!err.to_string().contains("redir_user"));
    assert!(!err.to_string().contains("redir_pass"));
    assert!(err.to_string().contains("http://example.com:8080/next"));

    // 3. Invalid Location header in RedirectMode::Follow -> RedirectError, 1 attempt (0 retries), credentials redacted
    fetch_attempts.store(0, Ordering::SeqCst);
    server_hits.store(0, Ordering::SeqCst);
    let err = http.request(&server.url_for("/redirect-invalid"), RequestConfig::default().retry(retry_cfg.clone())).await.unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::RedirectError));
    assert_eq!(fetch_attempts.load(Ordering::SeqCst), 1);
    assert_eq!(server_hits.load(Ordering::SeqCst), 1);
    assert!(!err.to_string().contains("bad_user"));
    assert!(!err.to_string().contains("bad_pass"));
    assert!(err.to_string().contains("http://bad host:99999/next"));

    // 4. JSON decode failure -> DecodeError, 1 attempt (0 retries)
    fetch_attempts.store(0, Ordering::SeqCst);
    server_hits.store(0, Ordering::SeqCst);
    let err = http.get(server.url_for("/bad-json")).response_type(ResponseType::Json).retry(retry_cfg.clone()).send_decoded().await.unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::DecodeError));
    assert_eq!(fetch_attempts.load(Ordering::SeqCst), 1);
    assert_eq!(server_hits.load(Ordering::SeqCst), 1);
    assert!(!err.to_string().is_empty());

    // 5. Unknown custom responseType -> ConfigError, 1 attempt (0 retries)
    fetch_attempts.store(0, Ordering::SeqCst);
    server_hits.store(0, Ordering::SeqCst);
    let err = http.get(server.url_for("/bad-json")).response_type(ResponseType::Custom("unknown_decoder".into())).retry(retry_cfg).send_decoded().await.unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
    assert_eq!(fetch_attempts.load(Ordering::SeqCst), 1);
    assert_eq!(server_hits.load(Ordering::SeqCst), 1);
  }

  #[tokio::test]
  async fn credential_redaction_in_response_urls() {
    let _tls_guard = tls_cache_read_guard().await;
    let server = spawn_http_server(|req| async move {
      if req.path == "/empty" {
        return (204, vec![], Vec::new());
      }
      (200, vec![("Content-Type".into(), "text/plain".into())], b"ok".to_vec())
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
  }

  #[tokio::test]
  async fn body_timeout_triggers_on_stalled_body_resets_on_chunks_and_can_be_disabled() {
    let _tls_guard = tls_cache_read_guard().await;
    let active_ok_first_sent = Arc::new(Notify::new());
    let active_ok_release = Arc::new(Notify::new());
    let slow_once_headers_sent = Arc::new(Notify::new());
    let slow_once_release = Arc::new(Notify::new());

    let active_ok_first_sent_srv = Arc::clone(&active_ok_first_sent);
    let active_ok_release_srv = Arc::clone(&active_ok_release);
    let slow_once_headers_sent_srv = Arc::clone(&slow_once_headers_sent);
    let slow_once_release_srv = Arc::clone(&slow_once_release);

    let server = spawn_raw_server(move |mut sock| {
      let active_ok_first_sent = Arc::clone(&active_ok_first_sent_srv);
      let active_ok_release = Arc::clone(&active_ok_release_srv);
      let slow_once_headers_sent = Arc::clone(&slow_once_headers_sent_srv);
      let slow_once_release = Arc::clone(&slow_once_release_srv);
      async move {
        let Some(req) = read_http_request_head(&mut sock).await else {
          return;
        };
        let path = req.lines().next().and_then(|l| l.split_whitespace().nth(1)).unwrap_or("/");

        match path {
          "/stall-body" => {
            let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n").await;
            let _ = sock.flush().await;
            std::future::pending::<()>().await;
          }
          "/active-chunks-timeout" => {
            let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n").await;
            for part in ["a", "b"] {
              let frame = format!("{:x}\r\n{part}\r\n", part.len());
              if sock.write_all(frame.as_bytes()).await.is_err() {
                return;
              }
              let _ = sock.flush().await;
            }
            std::future::pending::<()>().await;
          }
          "/active-chunks-ok" => {
            let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n1\r\na\r\n").await;
            let _ = sock.flush().await;
            active_ok_first_sent.notify_one();
            active_ok_release.notified().await;
            for part in ["b", "c", "d"] {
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
            let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n").await;
            let _ = sock.flush().await;
            slow_once_headers_sent.notify_one();
            slow_once_release.notified().await;
            let _ = sock.write_all(b"2\r\nok\r\n0\r\n\r\n").await;
            let _ = sock.flush().await;
          }
          _ => {
            let _ = sock.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n").await;
          }
        }
      }
    })
    .await;

    let (_ctx, http) = http_default();

    // 1. Stalled body triggers HttpErrorCode::Timeout on .text()
    let err = tokio::time::timeout(Duration::from_secs(5), async {
      let resp = http.request(&server.url_for("/stall-body"), RequestConfig::new().body_timeout(80)).await.unwrap();
      assert_eq!(resp.status, 200);
      resp.text().await.unwrap_err()
    })
    .await
    .expect("body_timeout should fire promptly without hanging");
    assert_eq!(err.code(), Some(HttpErrorCode::Timeout));
    assert_eq!(err.timeout_ms(), Some(80));

    // 2. Stalled body triggers HttpErrorCode::Timeout on .bytes()
    let resp = http.request(&server.url_for("/stall-body"), RequestConfig::new().body_timeout(80)).await.unwrap();
    let err = resp.bytes().await.unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::Timeout));
    assert_eq!(err.timeout_ms(), Some(80));

    // 3. Stalled body triggers HttpErrorCode::Timeout on streaming reads after first chunk
    let resp = http.request(&server.url_for("/stall-body"), RequestConfig::new().body_timeout(80)).await.unwrap();
    let mut stream = resp.stream();
    let first = stream.next().await.unwrap().unwrap();
    assert_eq!(&first[..], b"hello");
    let second_err = stream.next().await.unwrap().unwrap_err();
    assert_eq!(second_err.code(), Some(HttpErrorCode::Timeout));
    assert_eq!(second_err.timeout_ms(), Some(80));

    // 4. Active chunked stream exceeding total body_timeout still times out,
    // while gated multi-chunk delivery completing within body_timeout succeeds.
    let resp = http.request(&server.url_for("/active-chunks-timeout"), RequestConfig::new().body_timeout(80)).await.unwrap();
    let slow_err = resp.text().await.unwrap_err();
    assert_eq!(slow_err.code(), Some(HttpErrorCode::Timeout));
    assert_eq!(slow_err.timeout_ms(), Some(80));

    let resp_ok = http.request(&server.url_for("/active-chunks-ok"), RequestConfig::new().body_timeout(1_000)).await.unwrap();
    active_ok_first_sent.notified().await;
    let release_active = Arc::clone(&active_ok_release);
    let text_task = tokio::spawn(async move { resp_ok.text().await });
    release_active.notify_one();
    assert_eq!(text_task.await.unwrap().unwrap(), "abcd");

    // 5. Prove a short non-zero control body_timeout fails under a real delay on /slow-once,
    // then hold /slow-once past that same delay for body_timeout: Some(0) and None.
    const CONTROL_BODY_TIMEOUT_MS: u64 = 40;
    let slow_delay = Duration::from_millis(120);

    let resp_control = http.request(&server.url_for("/slow-once"), RequestConfig::new().body_timeout(CONTROL_BODY_TIMEOUT_MS)).await.unwrap();
    slow_once_headers_sent.notified().await;
    let control_task = tokio::spawn(async move { resp_control.text().await });
    tokio::time::sleep(slow_delay).await;
    slow_once_release.notify_one();
    let control_err = control_task.await.unwrap().unwrap_err();
    assert_eq!(control_err.code(), Some(HttpErrorCode::Timeout));
    assert_eq!(control_err.timeout_ms(), Some(CONTROL_BODY_TIMEOUT_MS));

    let resp_zero = http.request(&server.url_for("/slow-once"), RequestConfig::new().body_timeout(0)).await.unwrap();
    slow_once_headers_sent.notified().await;
    let zero_task = tokio::spawn(async move { resp_zero.text().await });
    tokio::time::sleep(slow_delay).await;
    slow_once_release.notify_one();
    assert_eq!(zero_task.await.unwrap().unwrap(), "ok");

    let resp_none = http.request(&server.url_for("/slow-once"), RequestConfig::new()).await.unwrap();
    slow_once_headers_sent.notified().await;
    let none_task = tokio::spawn(async move { resp_none.text().await });
    tokio::time::sleep(slow_delay).await;
    slow_once_release.notify_one();
    assert_eq!(none_task.await.unwrap().unwrap(), "ok");
  }

  #[tokio::test]
  async fn headers_timeout_and_connect_timeout_enforce_independently() {
    let _tls_guard = tls_cache_read_guard().await;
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
          slow_headers_release.notified().await;
        } else if path == "/stall-headers" {
          std::future::pending::<()>().await;
        }
        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await;
      }
    })
    .await;

    let (_ctx, http) = http_default();

    // 1. Stalled response headers trigger HttpErrorCode::Timeout within headers_timeout
    let err = tokio::time::timeout(Duration::from_secs(5), http.request(&server.url_for("/stall-headers"), RequestConfig::new().connect_timeout(1000).headers_timeout(80)))
      .await
      .expect("headers_timeout should fire promptly without hanging")
      .unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::Timeout));
    assert_eq!(err.timeout_ms(), Some(80));

    // 2. connect_timeout (50ms) does NOT prematurely abort headers held past connect_timeout (< 5000ms headers_timeout)
    let slow_headers_url = server.url_for("/slow-headers");
    let req_fut = http.request(&slow_headers_url, RequestConfig::new().connect_timeout(50).headers_timeout(5000));
    tokio::pin!(req_fut);
    tokio::select! {
      res = &mut req_fut => panic!("request finished before server released headers: {res:?}"),
      () = slow_headers_received.notified() => {}
    }
    assert!(tokio::time::timeout(Duration::from_millis(120), &mut req_fut).await.is_err(), "connect_timeout should not prematurely abort pending response headers");
    slow_headers_release.notify_one();
    let resp = req_fut.await.unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(resp.text().await.unwrap(), "ok");

    // 3. connect_timeout without headers_timeout/timeout still does NOT abort pending response headers
    let req_no_hdr_to = http.request(&slow_headers_url, RequestConfig::new().connect_timeout(50));
    tokio::pin!(req_no_hdr_to);
    tokio::select! {
      res = &mut req_no_hdr_to => panic!("request finished before server released headers: {res:?}"),
      () = slow_headers_received.notified() => {}
    }
    assert!(tokio::time::timeout(Duration::from_millis(120), &mut req_no_hdr_to).await.is_err(), "connect_timeout alone must not abort response headers");
    slow_headers_release.notify_one();
    let resp_no_hdr_to = req_no_hdr_to.await.unwrap();
    assert_eq!(resp_no_hdr_to.status, 200);
    assert_eq!(resp_no_hdr_to.text().await.unwrap(), "ok");
  }

  #[cfg(feature = "tls")]
  #[tokio::test]
  async fn connect_timeout_enforced_independently_during_stalled_tls_connect() {
    use std::time::Instant;

    let _tls_guard = tls_cache_read_guard().await;
    // Raw TCP server that accepts connections and stalls before replying to TLS ClientHello.
    let stalled_tls = spawn_raw_server(|sock| async move {
      let _keep = sock;
      std::future::pending::<()>().await;
    })
    .await;

    let (ctx, http) = http_default();
    let https_url = format!("https://127.0.0.1:{}/stall-tls", stalled_tls.port());

    // 1. Short connect_timeout vs total timeout, 2. vs headers_timeout, 3. fallback when connect_timeout is unset.
    for (label, cfg) in [
      ("connect_timeout before total timeout", RequestConfig::new().connect_timeout(80).timeout(5_000)),
      ("connect_timeout before headers_timeout", RequestConfig::new().connect_timeout(80).headers_timeout(5_000)),
      ("fallback timeout when connect_timeout unset", RequestConfig::new().timeout(80)),
    ] {
      let start = Instant::now();
      let err = tokio::time::timeout(Duration::from_secs(3), http.request(&https_url, cfg)).await.expect(label).unwrap_err();
      assert_eq!(err.code(), Some(HttpErrorCode::Timeout), "{label}");
      assert_eq!(err.timeout_ms(), Some(80), "{label}");
      assert!(start.elapsed() < Duration::from_secs(2), "{label}: elapsed={:?}", start.elapsed());
    }

    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn configurable_redirect_mode_and_max_redirects_including_zero() {
    let _tls_guard = tls_cache_read_guard().await;
    let server = spawn_http_server(|req| async move {
      match req.path.as_str() {
        "/hop0" => (302, vec![("Location".into(), "/hop1".into())], vec![]),
        "/hop1" => (302, vec![("Location".into(), "/hop2".into())], vec![]),
        "/hop2" => (302, vec![("Location".into(), "/final".into())], vec![]),
        "/final" => (200, vec![("Content-Type".into(), "text/plain".into())], b"reached-final".to_vec()),
        _ => (404, vec![], b"not found".to_vec()),
      }
    })
    .await;

    let (_ctx, http) = http_client(HttpConfig { redirect: Some(RedirectMode::Manual), max_redirects: Some(2), ..HttpConfig::default() });

    // 1. RequestConfig::new() inherits HttpConfig::redirect = Manual
    let manual_resp = http.request(&server.url_for("/hop0"), RequestConfig::new()).await.unwrap();
    assert_eq!(manual_resp.status, 302);
    assert_eq!(manual_resp.headers.get("location"), Some("/hop1"));

    // 2. RequestConfig::redirect(Follow) overrides client-wide Manual, but hits HttpConfig::max_redirects = 2 on 3-hop chain
    let too_many = http.request(&server.url_for("/hop0"), RequestConfig::new().redirect(RedirectMode::Follow)).await.unwrap_err();
    assert_eq!(too_many.code(), Some(HttpErrorCode::RedirectError));

    // 3. 2-hop chain (/hop1 -> /hop2 -> /final) succeeds with HttpConfig::max_redirects = 2
    let two_hops = http.request(&server.url_for("/hop1"), RequestConfig::new().redirect(RedirectMode::Follow)).await.unwrap();
    assert_eq!(two_hops.status, 200);
    assert_eq!(two_hops.text().await.unwrap(), "reached-final");

    // 4. RequestConfig::max_redirects(3) overrides client-wide limit of 2 and reaches /final
    let three_hops = http.request(&server.url_for("/hop0"), RequestConfig::new().redirect(RedirectMode::Follow).max_redirects(3)).await.unwrap();
    assert_eq!(three_hops.status, 200);
    assert_eq!(three_hops.text().await.unwrap(), "reached-final");

    // 5. RequestConfig::max_redirects(0) rejects the very first redirect hop
    let zero_hops = http.request(&server.url_for("/hop2"), RequestConfig::new().redirect(RedirectMode::Follow).max_redirects(0)).await.unwrap_err();
    assert_eq!(zero_hops.code(), Some(HttpErrorCode::RedirectError));

    // 6. RequestConfig::redirect(Error) overrides client-wide Manual
    let err_mode = http.request(&server.url_for("/hop0"), RequestConfig::new().redirect(RedirectMode::Error)).await.unwrap_err();
    assert_eq!(err_mode.code(), Some(HttpErrorCode::RedirectError));
  }

  #[tokio::test]
  async fn cascade_redirect_clears_pinned_addrs_on_port_change_and_keeps_on_same_host_port() {
    let _tls_guard = tls_cache_read_guard().await;
    let target_hits = Arc::new(AtomicUsize::new(0));
    let target_hits_clone = Arc::clone(&target_hits);
    let target_server = spawn_http_server(move |req| {
      let hits = Arc::clone(&target_hits_clone);
      async move {
        hits.fetch_add(1, Ordering::SeqCst);
        if req.path == "/target" {
          return (200, vec![("Content-Type".into(), "text/plain".into())], b"from-target".to_vec());
        }
        (404, vec![], b"target-not-found".to_vec())
      }
    })
    .await;

    let origin_final_hits = Arc::new(AtomicUsize::new(0));
    let origin_final_hits_clone = Arc::clone(&origin_final_hits);
    let target_redirect_url = target_server.url_for("/target");
    let origin_server = spawn_http_server(move |req| {
      let final_hits = Arc::clone(&origin_final_hits_clone);
      let redirect_url = target_redirect_url.clone();
      async move {
        match req.path.as_str() {
          "/to-target" => (302, vec![("Location".into(), redirect_url)], Vec::new()),
          "/same-origin" => (302, vec![("Location".into(), "/final".into())], Vec::new()),
          "/final" => {
            final_hits.fetch_add(1, Ordering::SeqCst);
            (200, vec![("Content-Type".into(), "text/plain".into())], b"from-origin-final".to_vec())
          }
          // If pinned_addrs is NOT cleared on the cross-port redirect, the second hop
          // would erroneously dial origin_server instead of target_server.
          "/target" => (200, vec![("Content-Type".into(), "text/plain".into())], b"stale-origin-target".to_vec()),
          _ => (404, vec![], b"origin-not-found".to_vec()),
        }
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
    let cross_port_resp = http.request(&origin_server.url_for("/to-target"), RequestConfig::new().pinned_addrs(vec![origin_addr])).await.unwrap();
    assert_eq!(cross_port_resp.status, 200);
    assert_eq!(cross_port_resp.url, target_server.url_for("/target"));
    assert_eq!(cross_port_resp.text().await.unwrap(), "from-target");
    assert_eq!(target_hits.load(Ordering::SeqCst), 1);

    // 2. Same-host, same-port redirect keeps `pinned_addrs` active (unresolvable hostname
    //    `pinned-origin.invalid` succeeds on both hop 0 and hop 1 only while pinned).
    let same_origin_url = format!("http://pinned-origin.invalid:{}/same-origin", origin_addr.port());
    let same_port_resp = http.request(&same_origin_url, RequestConfig::new().pinned_addrs(vec![origin_addr])).await.unwrap();
    assert_eq!(same_port_resp.status, 200);
    assert_eq!(same_port_resp.url, format!("http://pinned-origin.invalid:{}/final", origin_addr.port()));
    assert_eq!(same_port_resp.text().await.unwrap(), "from-origin-final");
    assert_eq!(origin_final_hits.load(Ordering::SeqCst), 1);

    assert_eq!(cascade_hits.load(Ordering::SeqCst), 2);
  }
}

mod protocols_and_streaming {
  #[cfg(feature = "file-url")]
  use std::collections::BTreeMap;
  use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
  use std::sync::Arc;
  use std::sync::atomic::{AtomicUsize, Ordering};
  use std::time::Duration;

  use bytes::Bytes;
  use cordis_core::{Context, EventOptions};
  #[cfg(feature = "file-url")]
  use cordis_fs::Fs;
  #[cfg(feature = "file-url")]
  use cordis_fs::memory::{MemoryFs, MemoryTree};
  use cordis_http::{
    DecodedValue, HeaderPatch, Http, HttpConfig, HttpError, HttpErrorCode, HttpErrorMeta, HttpFetchEvent, HttpResponse, IpClass, RedirectAction, RedirectMode, RequestBody, ResolvedProxy,
    ResponseType, RetryConfig, classify_ip, decode_percent_strict, from_postcard_bytes, handle_data_url, to_postcard_bytes, validate_http_config,
  };
  #[cfg(feature = "file-url")]
  use cordis_http::{NtexHttpTransport, RequestConfig};
  use futures_util::stream;
  #[cfg(feature = "file-url")]
  use futures_util::stream::StreamExt;
  use tokio::io::AsyncWriteExt;
  use url::Url;

  #[cfg(feature = "file-url")]
  use crate::common::GatedReadFs;
  use crate::common::{http_default, http_with_base, make_fetch_init, read_chunked_wire_step, read_http_head, spawn_http_server, spawn_raw_server, tls_cache_read_guard};

  #[tokio::test]
  async fn data_url_and_file_url_protocols_via_cordis_fs() {
    let _tls_guard = tls_cache_read_guard().await;
    let ctx = Context::new();
    #[cfg(feature = "file-url")]
    let (http, _mount) = {
      let fs = Arc::new(Fs::new());
      let mem = Arc::new(MemoryFs::new());
      mem.populate("file:///", &BTreeMap::from([("hello.txt".to_string(), MemoryTree::text("from-memory-fs"))])).unwrap();
      let mount = fs.mount("file:", mem).unwrap();
      let transport = Arc::new(NtexHttpTransport::new());
      (Http::register_with(&ctx, HttpConfig::default(), fs, transport).unwrap(), mount)
    };
    #[cfg(not(feature = "file-url"))]
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();

    // data: base64
    let b64 = http.get("data:text/plain;base64,SGVsbG8gV29ybGQ=").send_decoded().await.unwrap().into_text().unwrap();
    assert_eq!(b64, "Hello World");

    // data: percent-encoded
    let pct = http.get("data:text/plain,hello%20cordis%21").send_decoded().await.unwrap().into_text().unwrap();
    assert_eq!(pct, "hello cordis!");

    // data: non-GET returns 405
    let err_405 = http.post("data:text/plain,hi").body(RequestBody::empty()).send_decoded().await.unwrap_err();
    assert_eq!(err_405.status(), Some(405));

    #[cfg(feature = "file-url")]
    {
      // file: via cordis-fs MemoryFs
      let file_text = http.get("file:///hello.txt").send_decoded().await.unwrap().into_text().unwrap();
      assert_eq!(file_text, "from-memory-fs");

      // file: missing -> 404
      let err_404 = http.get("file:///does-not-exist.txt").send_decoded().await.unwrap_err();
      assert_eq!(err_404.status(), Some(404));

      // file: non-GET -> 405
      let file_405 = http.post("file:///hello.txt").body(RequestBody::empty()).send_decoded().await.unwrap_err();
      assert_eq!(file_405.status(), Some(405));
    }
  }

  #[tokio::test]
  async fn custom_decoder_and_http_fetch_interceptor() {
    let _tls_guard = tls_cache_read_guard().await;
    let (ctx, http) = http_default();

    // Register custom http/fetch handler
    let _fetch_guard = ctx
      .events()
      .on_cascade_async::<HttpFetchEvent, _>(
        |_payload, _next| Box::pin(async move { Ok(Ok(HttpResponse::new(200, "OK", b"21".as_slice()).with_header("content-type", "text/plain"))) }),
        EventOptions::prepend(),
      )
      .unwrap();

    // Register custom decoder
    let decoder_guard = http
      .decoder("double", |resp| {
        Box::pin(async move {
          let text = resp.text().await?;
          let n: i64 = text.trim().parse().unwrap_or(0);
          DecodedValue::from_json(&(n * 2))
        })
      })
      .unwrap();

    let val: i64 = http.get("http://intercepted.local/num").response_type(ResponseType::Custom("double".into())).send_decoded().await.unwrap().into_json().unwrap();
    assert_eq!(val, 42);

    // Disposing decoder removes it
    decoder_guard.dispose().await.unwrap();
    let missing_err = http.get("http://intercepted.local/num").response_type(ResponseType::Custom("double".into())).send_decoded().await.unwrap_err();
    assert!(missing_err.to_string().contains("Unknown responseType"));
  }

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

  #[tokio::test]
  async fn direct_streaming_upload_delivers_first_chunk_before_stream_ends() {
    let _tls_guard = tls_cache_read_guard().await;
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
  }

  #[cfg(feature = "file-url")]
  #[tokio::test]
  async fn file_url_streams_incrementally_without_buffering_whole_file() {
    let _tls_guard = tls_cache_read_guard().await;
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    let fs = Arc::new(Fs::new());
    let provider = Arc::new(GatedReadFs::new(b"file-chunk-1-".as_slice(), b"file-chunk-2".as_slice(), release_rx));
    let _mount = fs.mount("file:", provider).unwrap();

    let ctx = Context::new();
    let transport = Arc::new(NtexHttpTransport::new());
    let http = Http::register_with(&ctx, HttpConfig::default(), fs, transport).unwrap();

    // `request()` must return 200 OK and yield chunk 1 BEFORE chunk 2 is released.
    let resp =
      tokio::time::timeout(Duration::from_secs(3), http.request("file:///streamed.txt", RequestConfig::default())).await.expect("file: URL response must resolve before whole file is read").unwrap();
    assert_eq!(resp.status, 200);

    let mut body = resp.stream();
    let c1 = tokio::time::timeout(Duration::from_secs(3), body.next()).await.expect("first file chunk must arrive before second chunk is released").unwrap().unwrap();
    assert_eq!(&c1[..], b"file-chunk-1-");

    let _ = release_tx.send(());

    let c2 = tokio::time::timeout(Duration::from_secs(3), body.next()).await.expect("second file chunk must arrive after release").unwrap().unwrap();
    assert_eq!(&c2[..], b"file-chunk-2");
    assert!(body.next().await.is_none());
  }

  #[test]
  fn classify_ip_covers_public_loopback_and_private_ranges() {
    assert_eq!(classify_ip(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))), IpClass::Public);
    assert_eq!(classify_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)), IpClass::Loopback);
    assert_eq!(classify_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))), IpClass::Private);
    assert_eq!(classify_ip(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))), IpClass::LinkLocal);
    assert_eq!(classify_ip(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))), IpClass::CarrierGradeNat);
    assert_eq!(classify_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)), IpClass::Loopback);
    assert_eq!(classify_ip(IpAddr::V6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 1))), IpClass::Private);
    assert_eq!(classify_ip(IpAddr::V6(Ipv6Addr::new(0x2606, 0x2800, 0x220, 1, 0, 0, 0, 1))), IpClass::Public);
    // IPv4-mapped IPv6 loopback -> Loopback, private -> Private
    assert_eq!(classify_ip(IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped())), IpClass::Loopback);
    assert_eq!(classify_ip(IpAddr::V6(Ipv4Addr::new(192, 168, 1, 1).to_ipv6_mapped())), IpClass::Private);
  }

  #[test]
  fn zero_dep_percent_decoder_handles_valid_and_invalid_inputs() {
    assert_eq!(decode_percent_strict("hello%20world%21").unwrap(), "hello world!");
    assert_eq!(decode_percent_strict("caf%C3%A9").unwrap(), "café");
    assert_eq!(decode_percent_strict("plain+text").unwrap(), "plain+text");
    assert_eq!(decode_percent_strict("bad%2"), Err("malformed percent-encoding"));
    assert_eq!(decode_percent_strict("bad%ZZ"), Err("malformed percent-encoding"));
    assert_eq!(decode_percent_strict("%FF%FE"), Err("invalid UTF-8"));
    assert_eq!(decode_percent_strict("%FF%2"), Err("malformed percent-encoding"));
  }

  #[tokio::test]
  async fn data_url_rejects_malformed_percent_escapes_and_invalid_utf8() {
    let _tls_guard = tls_cache_read_guard().await;
    let (ctx, http) = http_default();
    let get_init = make_fetch_init(|i| i.method = "GET".into());

    for (raw, expected_msg) in [
      ("data:text/plain,bad%2", "invalid percent-encoding: malformed percent-encoding"),
      ("data:text/plain,bad%ZZ", "invalid percent-encoding: malformed percent-encoding"),
      ("data:text/plain,%FF", "invalid percent-encoding: invalid UTF-8"),
    ] {
      let direct_err = handle_data_url(&Url::parse(raw).unwrap(), &get_init).expect_err(raw);
      assert_eq!(direct_err.code(), Some(HttpErrorCode::DecodeError), "direct error code for {raw}");
      assert_eq!(direct_err.message(), expected_msg, "direct error message for {raw}");

      let http_err = http.get(raw).send().await.expect_err(raw);
      assert_eq!(http_err.code(), Some(HttpErrorCode::DecodeError), "http error code for {raw}");
      assert_eq!(http_err.message(), expected_msg, "http error message for {raw}");
    }

    let ok_text = http.get("data:text/plain,caf%C3%A9%21").send().await.unwrap().text().await.unwrap();
    assert_eq!(ok_text, "café!");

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

    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn on_redirect_hook_observes_hops_and_can_block_or_pin() {
    let _tls_guard = tls_cache_read_guard().await;
    let server = spawn_http_server(|req| async move {
      match req.path.as_str() {
        "/step1" => (302, vec![("Location".into(), "/step2".into())], Vec::new()),
        "/step2" => (200, Vec::new(), b"reached".to_vec()),
        "/blocked" => (302, vec![("Location".into(), "/forbidden".into())], Vec::new()),
        _ => (404, Vec::new(), Vec::new()),
      }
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
          Ok(RedirectAction { pinned_addrs: Some(vec![addr]) })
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
      .on_redirect(Arc::new(|hop| {
        Box::pin(async move { if hop.to.path() == "/forbidden" { Err(HttpError::config_error("redirect blocked by hook")) } else { Ok(RedirectAction { pinned_addrs: None }) } })
      }))
      .send()
      .await
      .unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
    assert!(err.message().contains("redirect blocked by hook"));
  }
}

mod sse {
  use std::sync::Arc;

  use cordis_http::SseEvent;
  use futures_util::StreamExt;
  use tokio::io::AsyncWriteExt;
  use tokio::sync::Notify;

  use crate::common::{http_with_base, read_http_request_head, spawn_raw_server, tls_cache_read_guard};

  async fn write_sse_chunks(socket: &mut tokio::net::TcpStream, chunks: &[&[u8]]) {
    for chunk in chunks {
      if chunk.is_empty() {
        continue;
      }
      let header = format!("{:x}\r\n", chunk.len());
      let _ = socket.write_all(header.as_bytes()).await;
      let _ = socket.write_all(chunk).await;
      let _ = socket.write_all(b"\r\n").await;
      let _ = socket.flush().await;
      tokio::task::yield_now().await;
    }
  }

  async fn send_chunked_sse(socket: &mut tokio::net::TcpStream, chunks: &[&[u8]]) {
    let _ = socket.set_nodelay(true);
    let _ = read_http_request_head(socket).await;
    let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
    let _ = socket.write_all(head.as_bytes()).await;
    write_sse_chunks(socket, chunks).await;
    let _ = socket.write_all(b"0\r\n\r\n").await;
    let _ = socket.shutdown().await;
  }

  #[tokio::test]
  async fn sse_stream_parses_bom_split_chunks_multiline_comments_ids_retry_and_mixed_line_endings() {
    let _tls_guard = tls_cache_read_guard().await;
    let advance = Arc::new(Notify::new());
    let advance_srv = Arc::clone(&advance);
    let srv = spawn_raw_server(move |mut socket| {
      let advance = Arc::clone(&advance_srv);
      async move {
        let _ = socket.set_nodelay(true);
        let _ = read_http_request_head(&mut socket).await;
        let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
        let _ = socket.write_all(head.as_bytes()).await;
        // Stage 1: BOM + comment + ignored empty-data event + Event 1
        write_sse_chunks(
          &mut socket,
          &[
            &[0xEF, 0xBB],
            &[0xBF],
            b": keep-alive comment\r\nevent: ignored_without_data\n\n",
            b"event: update\r",
            b"\nid: 42\r",
            b"retry: 2500\ndata: first line\r\ndata:  leading-space-preserved\rdata:caf",
            &[0xC3],
            &[0xA9],
            b"\r",
            b"\n\r\n",
          ],
        )
        .await;
        advance.notified().await;
        // Stage 2: Event 2 (invalid retry ignored, NUL id ignored)
        write_sse_chunks(&mut socket, &[b"retry: 12ms\nretry: -5\nretry: \nid: bad\0id\ndata: {\"ok\":true}\n\n"]).await;
        advance.notified().await;
        // Stage 3: Event 3 (empty `data:`, empty `id:` clears last_event_id), Event 4, and dangling tail
        write_sse_chunks(&mut socket, &[b"id:\ndata:\n\n", b"data\n\n", b"event: dangling\nid: 999\ndata: never-dispatched"]).await;
        let _ = socket.write_all(b"0\r\n\r\n").await;
        let _ = socket.shutdown().await;
      }
    })
    .await;

    let (_ctx, http) = http_with_base(srv.url());
    let resp = http.get("/events").send().await.unwrap();
    let mut stream = resp.sse();

    let ev1 = stream.next().await.unwrap().unwrap();
    assert_eq!(ev1, SseEvent { event: "update".into(), data: "first line\n leading-space-preserved\ncafé".into(), id: Some("42".into()), retry: Some(2500) });
    assert_eq!(stream.last_event_id(), "42");
    assert_eq!(stream.retry_ms(), Some(2500));
    advance.notify_one();

    let ev2 = stream.next().await.unwrap().unwrap();
    assert_eq!(ev2.event, "message");
    assert_eq!(ev2.data, "{\"ok\":true}");
    assert_eq!(ev2.id.as_deref(), Some("42"), "id containing NUL must be ignored");
    assert_eq!(ev2.retry, None, "invalid retry values must be ignored");
    let parsed: serde_json::Value = ev2.json().unwrap();
    assert_eq!(parsed["ok"], serde_json::json!(true));
    assert_eq!(stream.last_event_id(), "42");
    assert_eq!(stream.retry_ms(), Some(2500));
    advance.notify_one();

    let ev3 = stream.next().await.unwrap().unwrap();
    assert_eq!(ev3, SseEvent { event: "message".into(), data: String::new(), id: None, retry: None });
    assert_eq!(stream.last_event_id(), "");

    let ev4 = stream.next().await.unwrap().unwrap();
    assert_eq!(ev4, SseEvent { event: "message".into(), data: String::new(), id: None, retry: None });

    assert!(stream.next().await.is_none(), "incomplete trailing event at EOF must be discarded");
    assert_eq!(stream.last_event_id(), "", "uncommitted id at EOF must not update last_event_id");
  }

  #[tokio::test]
  async fn sse_stream_handles_single_byte_chunks_over_real_http() {
    let _tls_guard = tls_cache_read_guard().await;
    let srv = spawn_raw_server(|mut socket| async move {
      let payload = b"\xEF\xBB\xBF:comment\r\nid: 1\r\ndata: hello\r\ndata: world\r\n\r\n";
      let byte_slices: Vec<&[u8]> = payload.chunks(1).collect();
      send_chunked_sse(&mut socket, &byte_slices).await;
    })
    .await;

    let (_ctx, http) = http_with_base(srv.url());
    let resp = http.get("/byte-by-byte").send().await.unwrap();
    let mut stream = resp.sse_stream();

    let ev = stream.next().await.unwrap().unwrap();
    assert_eq!(ev, SseEvent { event: "message".into(), data: "hello\nworld".into(), id: Some("1".into()), retry: None });
    assert_eq!(stream.last_event_id(), "1");
    assert!(stream.next().await.is_none());
  }
}

mod transport_async_close {
  use std::sync::Arc;
  use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
  use std::time::Duration;

  use cordis_core::Context;
  use cordis_http::{FetchInit, Http, HttpConfig, HttpError, HttpErrorCode, HttpResponse, HttpTransport, NtexHttpTransport, NtexTransportConfig};
  use futures_util::FutureExt;
  use futures_util::future::BoxFuture;
  use tokio::sync::Notify;
  use url::Url;

  use crate::common::{http_default, spawn_http_server, tls_cache_read_guard, tls_cache_read_guard_blocking};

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
        allow_finish.notified().await;
      })
    }
  }

  #[tokio::test(flavor = "current_thread")]
  async fn http_fiber_disposal_uses_async_disposer_without_stalling_current_thread_runtime() {
    let _tls_guard = tls_cache_read_guard().await;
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
      ping_rx.await.unwrap();
      let _ = pong_tx.send(());
    });
    let helper = tokio::spawn(async move {
      close_started.notified().await;
      let _ = ping_tx.send(());
      pong_rx.await.unwrap();
      task_progressed_inner.store(true, Ordering::SeqCst);
      allow_finish.notify_one();
    });

    tokio::time::timeout(Duration::from_secs(5), ctx.fiber().dispose()).await.expect("fiber disposal should not stall current_thread runtime").unwrap();
    helper.await.unwrap();
    peer.await.unwrap();

    assert!(task_progressed.load(Ordering::SeqCst));
    assert_eq!(close_async_calls.load(Ordering::SeqCst), 1);
    assert_eq!(sync_close_calls.load(Ordering::SeqCst), 0);
  }

  #[tokio::test(flavor = "current_thread")]
  async fn http_fiber_disposal_with_ntex_transport_completes_alongside_concurrent_timer() {
    let _tls_guard = tls_cache_read_guard().await;
    let server = spawn_http_server(|_| async { (200, vec![("Content-Type".into(), "text/plain".into())], b"ok".to_vec()) }).await;

    let (ctx, http) = http_default();
    let url = server.url_for("/ping");

    // Verify the transport serves a real request before fiber disposal.
    let resp = http.get(&url).send().await.unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(resp.text().await.unwrap(), "ok");
    assert_eq!(server.accepted_conns(), 1);

    let ticks = Arc::new(AtomicUsize::new(0));
    let ticks_task = Arc::clone(&ticks);
    let stop = Arc::new(AtomicBool::new(false));
    let stop_task = Arc::clone(&stop);

    let ticker = tokio::spawn(async move {
      while !stop_task.load(Ordering::SeqCst) {
        ticks_task.fetch_add(1, Ordering::SeqCst);
        tokio::task::yield_now().await;
      }
    });

    tokio::time::timeout(Duration::from_secs(5), ctx.fiber().dispose()).await.expect("Http fiber disposal with NtexHttpTransport timed out").unwrap();
    let ticks_during = ticks.load(Ordering::SeqCst);

    stop.store(true, Ordering::SeqCst);
    ticker.await.unwrap();
    assert!(ticks_during > 0, "expected concurrent task to make progress during fiber disposal");

    // After fiber disposal closes the transport, subsequent requests must fail cleanly
    // without opening a new connection to the still-running server.
    let post_close_err = http.get(&url).send().await.unwrap_err();
    assert_eq!(post_close_err.code(), Some(HttpErrorCode::NetworkError));
    assert!(post_close_err.message().contains("transport closed"), "expected transport closed error, got: {}", post_close_err.message());
    assert_eq!(server.accepted_conns(), 1);
  }

  #[tokio::test(flavor = "current_thread")]
  async fn dropping_unclosed_ntex_transport_on_current_thread_runtime_does_not_block() {
    let _tls_guard = tls_cache_read_guard().await;
    let transport = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(4)).unwrap();

    let started = Arc::new(Notify::new());
    let started_inner = Arc::clone(&started);
    let proceed = Arc::new(Notify::new());
    let proceed_inner = Arc::clone(&proceed);
    let task_completed = Arc::new(AtomicBool::new(false));
    let task_completed_inner = Arc::clone(&task_completed);
    let concurrent = tokio::spawn(async move {
      started_inner.notify_one();
      proceed_inner.notified().await;
      task_completed_inner.store(true, Ordering::SeqCst);
    });

    // Dropping an unclosed transport on a `current_thread` Tokio worker thread must
    // offload OS thread joins via `Handle::try_current().spawn_blocking(...)` rather
    // than blocking or deadlocking the runtime thread.
    drop(transport);

    tokio::time::timeout(Duration::from_secs(5), started.notified()).await.expect("concurrent task failed to start after dropping NtexHttpTransport");
    proceed.notify_one();

    tokio::time::timeout(Duration::from_secs(5), concurrent).await.expect("concurrent task stalled after dropping NtexHttpTransport").unwrap();
    assert!(task_completed.load(Ordering::SeqCst));
  }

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
    let err = transport.fetch(Url::parse("http://127.0.0.1:9/after-close").unwrap(), FetchInit::default()).now_or_never().expect("closed transport fetch should resolve immediately").unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::NetworkError));
    assert!(err.message().contains("transport closed"), "expected transport closed error, got: {}", err.message());
    drop(transport);

    // Dropping an unclosed transport outside any Tokio runtime joins inline cleanly.
    let unclosed = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(2)).unwrap();
    assert!(!unclosed.is_closed());
    drop(unclosed);
  }
}

#[cfg(feature = "compression")]
mod decompression_parity {
  use std::sync::Arc;
  use std::time::Duration;

  use cordis_http::{DEFAULT_MAX_DECOMPRESSION_RATIO, HttpConfig, HttpErrorCode, RequestConfig, from_postcard_bytes, to_postcard_bytes};
  use futures_util::StreamExt;
  use serde::Deserialize;
  use tokio::io::AsyncWriteExt;
  use tokio::sync::Notify;

  use crate::common::compression::{brotli_bytes, gzip_bytes, raw_deflate_bytes, zlib_bytes};
  use crate::common::{http_default, read_http_request_head, spawn_http_server, spawn_raw_server, tls_cache_read_guard};

  #[derive(Debug, Deserialize, PartialEq, Eq)]
  struct Payload {
    codec: String,
    ok: bool,
  }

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

  #[tokio::test]
  async fn direct_transport_decompresses_gzip_deflate_br_and_stacked() {
    let _tls_guard = tls_cache_read_guard().await;
    let server = spawn_http_server(|req| async move {
      let path = req.path.split_once("://").and_then(|(_, rest)| rest.find('/').map(|i| &rest[i..])).unwrap_or(&req.path);
      let ae = req.header("accept-encoding").unwrap_or_default();

      match path {
        "/gzip" => {
          assert_eq!(ae, "gzip, deflate, br");
          let body = gzip_bytes(br#"{"codec":"gzip","ok":true}"#);
          (200, vec![("Content-Type".to_owned(), "application/json".to_owned()), ("Content-Encoding".to_owned(), "gzip".to_owned())], body)
        }
        "/x-gzip" => {
          let body = gzip_bytes(b"hello x-gzip");
          (200, vec![("Content-Type".to_owned(), "text/plain".to_owned()), ("Content-Encoding".to_owned(), "x-gzip".to_owned())], body)
        }
        "/deflate-zlib" => {
          let body = zlib_bytes(br#"{"codec":"deflate-zlib","ok":true}"#);
          (200, vec![("Content-Type".to_owned(), "application/json".to_owned()), ("Content-Encoding".to_owned(), "deflate".to_owned())], body)
        }
        "/deflate-raw" => {
          let body = raw_deflate_bytes(br#"{"codec":"deflate-raw","ok":true}"#);
          (200, vec![("Content-Type".to_owned(), "application/json".to_owned()), ("Content-Encoding".to_owned(), "deflate".to_owned())], body)
        }
        "/br" => {
          let body = brotli_bytes(br#"{"codec":"br","ok":true}"#);
          (200, vec![("Content-Type".to_owned(), "application/json".to_owned()), ("Content-Encoding".to_owned(), "br".to_owned())], body)
        }
        "/stacked" => {
          let body = brotli_bytes(&gzip_bytes(br#"{"codec":"gzip+br","ok":true}"#));
          (200, vec![("Content-Type".to_owned(), "application/json".to_owned()), ("Content-Encoding".to_owned(), "gzip, br".to_owned())], body)
        }
        "/too-deep" => {
          let body = gzip_bytes(b"deep");
          (200, vec![("Content-Encoding".to_owned(), "gzip, deflate, br, gzip, br".to_owned())], body)
        }
        _ => (404, Vec::new(), Vec::new()),
      }
    })
    .await;

    let (_ctx, http) = http_default();

    // 1. gzip -> json(), Content-Encoding & Content-Length stripped
    let resp = http.request(&server.url_for("/gzip"), RequestConfig::new()).await.unwrap();
    assert!(!resp.headers.contains("content-encoding"));
    assert!(!resp.headers.contains("content-length"));
    let parsed: Payload = resp.json().await.unwrap();
    assert_eq!(parsed, Payload { codec: "gzip".to_owned(), ok: true });

    // 2. x-gzip -> text()
    let resp = http.request(&server.url_for("/x-gzip"), RequestConfig::new()).await.unwrap();
    assert!(!resp.headers.contains("content-encoding"));
    assert_eq!(resp.text().await.unwrap(), "hello x-gzip");

    // 3. deflate (zlib RFC 1950) -> json_bytes()
    let resp = http.request(&server.url_for("/deflate-zlib"), RequestConfig::new()).await.unwrap();
    assert!(!resp.headers.contains("content-encoding"));
    let jb = resp.json_bytes().await.unwrap();
    assert_eq!(jb.as_ref(), br#"{"codec":"deflate-zlib","ok":true}"#);

    // 4. deflate (raw RFC 1951 fallback) -> json()
    let resp = http.request(&server.url_for("/deflate-raw"), RequestConfig::new()).await.unwrap();
    assert!(!resp.headers.contains("content-encoding"));
    let parsed: Payload = resp.json().await.unwrap();
    assert_eq!(parsed, Payload { codec: "deflate-raw".to_owned(), ok: true });

    // 5. brotli -> stream()
    let resp = http.request(&server.url_for("/br"), RequestConfig::new()).await.unwrap();
    assert!(!resp.headers.contains("content-encoding"));
    let mut s = resp.stream();
    let mut collected = Vec::new();
    while let Some(chunk) = s.next().await {
      collected.extend_from_slice(&chunk.unwrap());
    }
    assert_eq!(collected, br#"{"codec":"br","ok":true}"#);

    // 6. stacked gzip, br -> bytes()
    let resp = http.request(&server.url_for("/stacked"), RequestConfig::new()).await.unwrap();
    assert!(!resp.headers.contains("content-encoding"));
    assert_eq!(resp.bytes().await.unwrap().as_ref(), br#"{"codec":"gzip+br","ok":true}"#);

    // 7. >4 stacked layers -> DecodeError
    let err = http.request(&server.url_for("/too-deep"), RequestConfig::new()).await.unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::DecodeError));
  }

  #[tokio::test]
  async fn opt_out_range_head_204_304_empty_and_identity_bypass_decompression() {
    let _tls_guard = tls_cache_read_guard().await;
    let raw_gz = gzip_bytes(b"raw-compressed-payload");
    let raw_gz_for_srv = raw_gz.clone();

    let server = spawn_http_server(move |req| {
      let raw_gz = raw_gz_for_srv.clone();
      async move {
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
          _ => (404, Vec::new(), Vec::new()),
        }
      }
    })
    .await;

    let (_ctx, http) = http_default();

    // 1. auto_decompress = false preserves raw bytes and headers
    let resp = http.request(&server.url_for("/opt-out"), RequestConfig::new().auto_decompress(false)).await.unwrap();
    assert_eq!(resp.headers.get("content-encoding"), Some("gzip"));
    assert!(resp.headers.contains("content-length"));
    assert_eq!(resp.bytes().await.unwrap().as_ref(), raw_gz.as_slice());

    // 2. Explicit caller Accept-Encoding preserves raw bytes and headers
    let resp = http.request(&server.url_for("/explicit-ae"), RequestConfig::new().header("Accept-Encoding", "gzip")).await.unwrap();
    assert_eq!(resp.headers.get("content-encoding"), Some("gzip"));
    assert_eq!(resp.bytes().await.unwrap().as_ref(), raw_gz.as_slice());

    // 3. Range request omits Accept-Encoding and preserves raw bytes
    let resp = http.request(&server.url_for("/range"), RequestConfig::new().header("Range", "bytes=0-15")).await.unwrap();
    assert_eq!(resp.headers.get("content-encoding"), Some("gzip"));
    assert_eq!(resp.bytes().await.unwrap().as_ref(), raw_gz.as_slice());

    // 4. HEAD, 204, 304, empty body, and identity bypass decompression cleanly
    let resp = http.request(&server.url_for("/head"), RequestConfig::new().method("HEAD")).await.unwrap();
    assert_eq!(resp.headers.get("content-encoding"), Some("gzip"));
    assert!(resp.bytes().await.unwrap().is_empty());

    let resp = http.request(&server.url_for("/204"), RequestConfig::new()).await.unwrap();
    assert_eq!(resp.status, 204);
    assert_eq!(resp.headers.get("content-encoding"), Some("gzip"));
    assert!(resp.bytes().await.unwrap().is_empty());

    let resp = http.request(&server.url_for("/304"), RequestConfig::new()).await.unwrap();
    assert_eq!(resp.status, 304);
    assert_eq!(resp.headers.get("content-encoding"), Some("gzip"));
    assert!(resp.bytes().await.unwrap().is_empty());

    let resp = http.request(&server.url_for("/empty"), RequestConfig::new()).await.unwrap();
    assert_eq!(resp.headers.get("content-encoding"), Some("gzip"));
    assert!(resp.bytes().await.unwrap().is_empty());

    let resp = http.request(&server.url_for("/identity"), RequestConfig::new()).await.unwrap();
    assert_eq!(resp.headers.get("content-encoding"), Some("identity"));
    assert_eq!(resp.text().await.unwrap(), "plain-identity");
  }

  #[tokio::test]
  async fn compressed_zip_bomb_aborts_read_all_and_stream_with_decode_error() {
    let _tls_guard = tls_cache_read_guard().await;
    // 512 KiB of zeros compresses to ~600 bytes in gzip (>800x expansion ratio).
    let bomb = gzip_bytes(&vec![0u8; 512 * 1024]);
    let server = spawn_http_server(move |_| {
      let bomb = bomb.clone();
      async move { (200, vec![("Content-Encoding".to_owned(), "gzip".to_owned())], bomb) }
    })
    .await;

    let (_ctx, http) = http_default();

    // 1. max_body_bytes cap fails fast in read_all()
    let resp = http.request(&server.url_for("/bomb"), RequestConfig::new().max_body_bytes(32 * 1024).max_decompression_ratio(0)).await.unwrap();
    let err = resp.bytes().await.unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::DecodeError));

    // 2. max_decompression_ratio cap fails fast in stream()
    let resp = http.request(&server.url_for("/bomb"), RequestConfig::new().max_body_bytes(10 * 1024 * 1024).max_decompression_ratio(50)).await.unwrap();
    let mut s = resp.stream();
    let mut got_err = None;
    while let Some(item) = s.next().await {
      if let Err(e) = item {
        got_err = Some(e);
        break;
      }
    }
    assert_eq!(got_err.expect("expected ratio decode error").code(), Some(HttpErrorCode::DecodeError));
  }

  #[tokio::test]
  async fn compressed_sse_delivers_events_incrementally_before_stream_closes() {
    let _tls_guard = tls_cache_read_guard().await;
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
        release_second_srv.notified().await;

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
    let resp = http.request(&server.url_for("/events"), RequestConfig::new()).await.unwrap();
    assert!(!resp.headers.contains("content-encoding"));

    let mut stream = resp.stream();
    let chunk1 =
      tokio::time::timeout(Duration::from_secs(5), stream.next()).await.expect("timed out waiting for incremental first decompressed chunk").expect("stream ended early").expect("chunk 1 ok");
    assert_eq!(chunk1.as_ref(), b"data: first-event\n\n");

    // Only now allow the server to send event 2 and close the response.
    release_second.notify_one();

    let mut rest = Vec::new();
    while let Some(item) = tokio::time::timeout(Duration::from_secs(5), stream.next()).await.expect("timed out waiting for second decompressed chunk") {
      rest.extend_from_slice(&item.expect("chunk 2 ok"));
    }
    assert_eq!(rest.as_slice(), b"data: second-event\n\n");
  }

  #[tokio::test]
  async fn bounded_layer_dec_enforces_byte_and_ratio_budgets_across_codecs() {
    let _tls_guard = tls_cache_read_guard().await;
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

    let server = spawn_http_server(move |req| {
      let (gz, zlib, raw, br, stacked, exact, over) = (gz_bomb.clone(), zlib_bomb.clone(), raw_deflate_bomb.clone(), br_bomb.clone(), stacked_gz_bomb.clone(), exact_64k.clone(), over_64k.clone());
      async move {
        match req.path.as_str() {
          "/gz" => (200, vec![("Content-Encoding".into(), "gzip".into())], gz),
          "/zlib" => (200, vec![("Content-Encoding".into(), "deflate".into())], zlib),
          "/raw-deflate" => (200, vec![("Content-Encoding".into(), "deflate".into())], raw),
          "/br" => (200, vec![("Content-Encoding".into(), "br".into())], br),
          "/stacked" => (200, vec![("Content-Encoding".into(), "gzip, gzip".into())], stacked),
          "/exact-64k" => (200, vec![("Content-Encoding".into(), "gzip".into())], exact),
          "/over-64k" => (200, vec![("Content-Encoding".into(), "gzip".into())], over),
          _ => (404, vec![], b"not found".to_vec()),
        }
      }
    })
    .await;

    let (_ctx, http) = http_default();

    // 1. Every codec and stacked encoding must fail with DecodeError under max_body_bytes(64 KiB).
    for path in ["/gz", "/zlib", "/raw-deflate", "/br", "/stacked"] {
      let resp = http.request(&server.url_for(path), RequestConfig::new().max_body_bytes(64 * 1024).max_decompression_ratio(0)).await.unwrap();
      let err = resp.bytes().await.expect_err(&format!("{path} bomb must fail max_body_bytes"));
      assert_eq!(err.code(), Some(HttpErrorCode::DecodeError));
      assert!(err.message().contains("max_body_bytes"), "expected max_body_bytes reason for {path}, got: {}", err.message());
    }

    // 2. Every codec and stacked encoding must fail with DecodeError under max_decompression_ratio(10).
    for path in ["/gz", "/zlib", "/raw-deflate", "/br", "/stacked"] {
      let resp = http.request(&server.url_for(path), RequestConfig::new().max_body_bytes(64 * 1024 * 1024).max_decompression_ratio(10)).await.unwrap();
      let err = resp.bytes().await.expect_err(&format!("{path} bomb must fail max_decompression_ratio"));
      assert_eq!(err.code(), Some(HttpErrorCode::DecodeError));
      assert!(err.message().contains("safety ratio"), "expected safety ratio reason for {path}, got: {}", err.message());
    }

    // 3. Exact 64 KiB payload succeeds (and stays within the 64 KiB ratio floor even with ratio=2);
    //    64 KiB + 1 byte fails max_body_bytes.
    let ok_resp = http.request(&server.url_for("/exact-64k"), RequestConfig::new().max_body_bytes(64 * 1024).max_decompression_ratio(2)).await.unwrap();
    let ok_bytes = ok_resp.bytes().await.unwrap();
    assert_eq!(ok_bytes.len(), 64 * 1024);

    let over_resp = http.request(&server.url_for("/over-64k"), RequestConfig::new().max_body_bytes(64 * 1024).max_decompression_ratio(0)).await.unwrap();
    let over_err = over_resp.bytes().await.unwrap_err();
    assert_eq!(over_err.code(), Some(HttpErrorCode::DecodeError));
    assert!(over_err.message().contains("max_body_bytes"));
  }
}

mod transport_preflight_abort {
  use cordis_http::{AbortController, HttpErrorCode, HttpTransport, NtexHttpTransport, NtexTransportConfig};
  use url::Url;

  use crate::common::make_fetch_init;

  #[tokio::test]
  async fn preflight_abort_translates_deadline_sentinel_to_timeout_and_preserves_user_aborts() {
    let transport = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1)).unwrap();

    // 1. Pre-aborted with internal deadline sentinel must map to HttpErrorCode::Timeout without leaking sentinel.
    let deadline_ctrl = AbortController::new();
    deadline_ctrl.abort_with_reason("\0cordis-http-deadline-timeout:250");
    let init = make_fetch_init(|i| {
      i.method = "GET".into();
      i.signal = Some(deadline_ctrl.signal());
    });
    let err = transport.fetch(Url::parse("https://alice:secret@127.0.0.1:9/timed-out").unwrap(), init).await.unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::Timeout));
    assert!(err.is_timeout());
    assert!(err.is_retryable());
    assert_eq!(err.timeout_ms(), Some(250));
    assert_eq!(err.method(), Some("GET"));
    assert_eq!(err.url(), Some("https://127.0.0.1:9/timed-out"));
    assert!(!err.message().contains('\0'), "internal deadline sentinel must not leak: {}", err.message());
    assert!(!err.message().contains("secret"), "URL credentials must not leak: {}", err.message());

    // 2. Pre-aborted with user reason maps to HttpErrorCode::Aborted.
    let user_ctrl = AbortController::new();
    user_ctrl.abort_with_reason("caller cancelled");
    let init_user = make_fetch_init(|i| {
      i.method = "POST".into();
      i.signal = Some(user_ctrl.signal());
    });
    let user_err = transport.fetch(Url::parse("http://127.0.0.1:9/user-abort").unwrap(), init_user).await.unwrap_err();
    assert_eq!(user_err.code(), Some(HttpErrorCode::Aborted));
    assert!(user_err.is_aborted());
    assert!(!user_err.is_retryable());
    assert!(user_err.message().contains("caller cancelled"));

    // 3. Pre-aborted with no reason maps to HttpErrorCode::Aborted with fallback message.
    let bare_ctrl = AbortController::new();
    bare_ctrl.abort();
    let init_bare = make_fetch_init(|i| {
      i.method = "DELETE".into();
      i.signal = Some(bare_ctrl.signal());
    });
    let bare_err = transport.fetch(Url::parse("http://127.0.0.1:9/bare-abort").unwrap(), init_bare).await.unwrap_err();
    assert_eq!(bare_err.code(), Some(HttpErrorCode::Aborted));
    assert!(bare_err.message().contains("request aborted"));
  }
}

mod response_helpers_e2e {
  use cordis_http::{AbortController, HttpErrorCode, RequestConfig};
  use tokio::io::AsyncWriteExt;

  use crate::common::{http_with_base, read_http_request_head, spawn_raw_server, tls_cache_read_guard};

  #[tokio::test]
  async fn response_content_length_status_ref_and_chunk_end_to_end() {
    let _tls_guard = tls_cache_read_guard().await;
    let server = spawn_raw_server(|mut sock| async move {
      let Some(req) = read_http_request_head(&mut sock).await else {
        return;
      };
      let first_line = req.lines().next().unwrap_or("");
      let mut parts = first_line.split_whitespace();
      let method = parts.next().unwrap_or("GET");
      let path = parts.next().unwrap_or("/");
      match (method, path) {
        ("HEAD", "/head") => {
          let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1234\r\nConnection: close\r\n\r\n").await;
        }
        ("GET", "/no-content") => {
          let _ = sock.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n").await;
        }
        ("GET", "/fixed") => {
          let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\nhello world").await;
        }
        ("GET", "/chunked") => {
          let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nalpha\r\n").await;
          let _ = sock.flush().await;
          let _ = sock.write_all(b"4\r\nbeta\r\n5\r\ngamma\r\n0\r\n\r\n").await;
        }
        ("GET", "/err-404") => {
          let _ = sock.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 14\r\nConnection: close\r\n\r\nnot-found-body").await;
        }
        ("GET", "/err-503") => {
          let _ = sock.write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 16\r\nConnection: close\r\n\r\nunavailable-body").await;
        }
        _ => {
          let _ = sock.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
        }
      }
      let _ = sock.flush().await;
    })
    .await;

    let (_ctx, http) = http_with_base(server.url());

    // 1. HEAD with Content-Length reports declared length and yields no chunks.
    let mut head_resp = http.request("/head", RequestConfig::new().method("HEAD")).await.unwrap();
    assert_eq!(head_resp.content_length(), Some(1234));
    assert!(head_resp.is_success());
    assert_eq!(head_resp.chunk().await.unwrap(), None);

    // 2. 204 No Content without Content-Length reports None (not Some(0)).
    let mut nc_resp = http.request("/no-content", RequestConfig::new()).await.unwrap();
    assert_eq!(nc_resp.content_length(), None);
    assert!(nc_resp.is_success());
    assert_eq!(nc_resp.chunk().await.unwrap(), None);

    // 3. Fixed Content-Length response reports exact length.
    let fixed_resp = http.request("/fixed", RequestConfig::new()).await.unwrap();
    assert_eq!(fixed_resp.content_length(), Some(11));
    assert_eq!(fixed_resp.text().await.unwrap(), "hello world");

    // 4. Chunked response reports content_length() == None, streams via chunk(), and drops AbortGuard on EOF.
    let ctrl = AbortController::new();
    let sig = ctrl.signal();
    let mut chunked = http.request("/chunked", RequestConfig::new().signal(sig.clone()).timeout(5_000)).await.unwrap();
    assert_eq!(chunked.content_length(), None);
    assert_eq!(sig.listener_count(), 1);
    let mut collected = Vec::new();
    while let Some(c) = chunked.chunk().await.unwrap() {
      collected.extend_from_slice(&c);
    }
    assert_eq!(collected, b"alphabetagamma");
    assert_eq!(sig.listener_count(), 0, "AbortGuard must release promptly once chunk() reaches EOF");

    // 5. Chunked response enforces max_body_bytes across chunks.
    let mut limited = http.request("/chunked", RequestConfig::new().max_body_bytes(6)).await.unwrap();
    let mut lim_err = None;
    while let Some(res) = limited.chunk().await.transpose() {
      if let Err(e) = res {
        lim_err = Some(e);
        break;
      }
    }
    assert_eq!(lim_err.expect("must exceed max_body_bytes").code(), Some(HttpErrorCode::DecodeError));

    // 6. Cancelling mid-stream via chunk() stops reading and releases AbortGuard promptly.
    let mut to_cancel = http.request("/chunked", RequestConfig::new().signal(sig.clone()).timeout(5_000)).await.unwrap();
    assert_eq!(sig.listener_count(), 1);
    assert!(to_cancel.chunk().await.unwrap().is_some());
    to_cancel.cancel();
    assert_eq!(sig.listener_count(), 0, "cancel() must release AbortGuard promptly");
    assert_eq!(to_cancel.chunk().await.unwrap(), None);

    // 7. error_for_status_ref() preserves body reads on 4xx and 5xx HTTP responses.
    let r404 = http.request("/err-404", RequestConfig::new()).await.unwrap();
    assert!(r404.is_client_error());
    assert!(!r404.is_server_error());
    let e404 = r404.error_for_status_ref().unwrap_err();
    assert_eq!(e404.code(), Some(HttpErrorCode::StatusError));
    assert_eq!(e404.status(), Some(404));
    assert!(e404.response().is_none());
    assert_eq!(r404.text().await.unwrap(), "not-found-body");

    let r503 = http.request("/err-503", RequestConfig::new()).await.unwrap();
    assert!(r503.is_server_error());
    assert!(!r503.is_client_error());
    let e503 = r503.error_for_status_ref().unwrap_err();
    assert_eq!(e503.code(), Some(HttpErrorCode::StatusError));
    assert_eq!(e503.status(), Some(503));
    assert!(e503.response().is_none());
    assert_eq!(r503.text().await.unwrap(), "unavailable-body");
  }
}

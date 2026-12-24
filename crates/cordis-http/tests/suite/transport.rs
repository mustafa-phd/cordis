mod streaming_and_lifecycle {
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
          while let Some(req) = read_http_request_head(&mut sock).await {
            let path = req.lines().next().and_then(|l| l.split_whitespace().nth(1)).unwrap_or("/");
            match path {
              "/ok" => {
                let _ = sock.write_all(&crate::common::http_ok_typed("text/plain", b"ok", true)).await;
              }
              "/retry" if retry_hits_conn.fetch_add(1, Ordering::SeqCst) < 2 => {
                let _ = sock.write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nretry").await;
              }
              "/retry" => {
                let _ = crate::common::write_http_ok(&mut sock, b"recovered", true).await;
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
      let shared_sig = AbortController::new().signal();

      // Repeated requests without & with config.timeout leave 0 lingering listeners.
      for timeout in [None, Some(5_000)] {
        for _ in 0..20 {
          let mut cfg = RequestConfig::new().signal(shared_sig.clone());
          if let Some(ms) = timeout {
            cfg = cfg.timeout(ms);
          }
          assert_eq!(http.request(&server.url_for("/ok"), cfg).await.unwrap().text().await.unwrap(), "ok");
          assert_eq!(shared_sig.listener_count(), 0);
        }
      }

      // Retried requests (503 -> 503 -> 200) with config.timeout leave 0 lingering listeners.
      let retry_cfg = RetryConfig { max_retries: Some(3), delay: Some(1), max_delay: Some(5), backoff_factor: Some(1.0), jitter: Some(false), ..RetryConfig::default() };
      let retry_resp = http.request(&server.url_for("/retry"), RequestConfig::new().signal(shared_sig.clone()).timeout(5_000).retry(retry_cfg)).await.unwrap();
      assert_eq!((retry_resp.text().await.unwrap().as_str(), retry_hits.load(Ordering::SeqCst), shared_sig.listener_count()), ("recovered", 3, 0));

      // Streaming body holds subscription until EOF or early cancel().
      let stream_resp = http.request(&server.url_for("/stream"), RequestConfig::new().signal(shared_sig.clone()).timeout(5_000)).await.unwrap();
      assert_eq!(shared_sig.listener_count(), 1);
      assert_eq!((stream_resp.text().await.unwrap().as_str(), shared_sig.listener_count()), ("part1part2", 0));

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

        let resp =
          http.request(&server.url_for("/sse"), RequestConfig { signal: Some(sig.clone()), config: HttpConfig { timeout, ..HttpConfig::default() }, ..RequestConfig::default() }).await.unwrap();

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
          while let Some(req) = read_http_request_head(&mut sock).await {
            let mut parts = req.lines().next().unwrap_or("").split_whitespace();
            let (method, path) = (parts.next().unwrap_or("GET"), parts.next().unwrap_or("/"));
            match (method, path) {
              ("GET", "/empty-204") => {
                let _ = sock.write_all(b"HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\n\r\n").await;
              }
              ("GET", "/empty-cl0") => {
                let _ = crate::common::write_http_ok(&mut sock, b"", true).await;
              }
              ("HEAD", "/head") => {
                let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1234\r\nConnection: keep-alive\r\n\r\n").await;
              }
              ("GET", "/small-json") => {
                let _ = sock.write_all(&crate::common::http_ok_typed("application/json", br#"{"ok":true,"n":42}"#, true)).await;
              }
              ("GET", "/exact-64k") => {
                let body = vec![b'a'; 64 * 1024];
                let head = format!("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n", body.len());
                let _ = (sock.write_all(head.as_bytes()).await, sock.write_all(&body[..16 * 1024]).await, sock.flush().await, sock.write_all(&body[16 * 1024..]).await);
              }
              ("GET", "/large-96k") => {
                let _ = sock.write_all(&crate::common::http_ok_typed("application/octet-stream", &vec![b'z'; 96 * 1024], true)).await;
              }
              ("GET", "/stall-bounded" | "/stall-bounded-abort") => {
                let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 10\r\nConnection: close\r\n\r\nhello").await;
                let _ = sock.flush().await;
                if path == "/stall-bounded-abort" {
                  abort_ready_c.notify_one();
                }
                std::future::pending::<()>().await;
              }
              ("GET", "/sse-small") => {
                let _ = sock.write_all(&crate::common::http_ok_typed("text/event-stream", b"event: ping\ndata: hi\n\n", false)).await;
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
      for (method, path, expected_status) in [("GET", "/empty-204", 204), ("GET", "/empty-cl0", 200), ("HEAD", "/head", 200)] {
        let resp = http.request(path, RequestConfig::new().method(method)).await.unwrap();
        assert_eq!((resp.status, resp.bytes().await.unwrap().is_empty()), (expected_status, true));
      }

      let rjson: serde_json::Value = http.request("/small-json", RequestConfig::new()).await.unwrap().json().await.unwrap();
      assert_eq!((&rjson["ok"], &rjson["n"]), (&serde_json::json!(true), &serde_json::json!(42)));

      for (path, expected_len) in [("/exact-64k", 64 * 1024), ("/large-96k", 96 * 1024)] {
        assert_eq!(http.request(path, RequestConfig::new()).await.unwrap().bytes().await.unwrap().len(), expected_len);
      }
      let err_limit = http.request("/exact-64k", RequestConfig::new().max_body_bytes(1024)).await.unwrap().bytes().await.unwrap_err();
      assert_eq!(err_limit.code(), Some(HttpErrorCode::DecodeError));

      let err_timeout = tokio::time::timeout(Duration::from_secs(5), async {
        let r = http.request("/stall-bounded", RequestConfig::new().body_timeout(80)).await.unwrap();
        assert_eq!(r.status, 200);
        r.text().await.unwrap_err()
      })
      .await
      .expect("body_timeout should fire promptly");
      assert_eq!((err_timeout.code(), err_timeout.timeout_ms()), (Some(HttpErrorCode::Timeout), Some(80)));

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

      let sse_text = http.request("/sse-small", RequestConfig::new()).await.unwrap().text().await.unwrap();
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
              let _ = crate::common::write_http_ok(&mut sock, b"done", false).await;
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
          match req.path.as_str() {
            "/redirect-creds" => (302, vec![("Location".into(), "http://redir_user:redir_pass@example.com:8080/next".into())], Vec::new()),
            "/redirect-invalid" => (302, vec![("Location".into(), "http://bad_user:bad_pass@bad host:99999/next".into())], Vec::new()),
            _ => (200, vec![("Content-Type".into(), "application/json".into())], b"{not-valid-json".to_vec()),
          }
        }
      })
      .await;

      let (ctx, http) = http_default();
      let retry_cfg = RetryConfig { max_retries: Some(3), delay: Some(10), backoff_factor: Some(1.0), max_delay: Some(50), jitter: None, status_codes: None, methods: None };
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

      // 4-5: decode-level deterministic errors (invalid JSON, unknown custom responseType)
      for (rt, expected_code) in [(ResponseType::Json, HttpErrorCode::DecodeError), (ResponseType::Custom("unknown_decoder".into()), HttpErrorCode::ConfigError)] {
        fetch_attempts.store(0, Ordering::SeqCst);
        server_hits.store(0, Ordering::SeqCst);
        let err = http.get(server.url_for("/bad-json")).response_type(rt).retry(retry_cfg.clone()).send_decoded().await.unwrap_err();
        assert_eq!((err.code(), fetch_attempts.load(Ordering::SeqCst), server_hits.load(Ordering::SeqCst)), (Some(expected_code), 1, 1));
        assert!(!err.to_string().is_empty());
      }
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
              a_rel.notified().await;
              let _ = (sock.write_all(b"1\r\nb\r\n1\r\nc\r\n1\r\nd\r\n0\r\n\r\n").await, sock.flush().await);
            }
            "/slow-once" => {
              let _ = (sock.write_all(chunked_head).await, sock.flush().await);
              s_sent.notify_one();
              s_rel.notified().await;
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
        let r = http.request(&server.url_for("/stall-body"), RequestConfig::new().body_timeout(80)).await.unwrap();
        assert_eq!(r.status, 200);
        r.text().await.unwrap_err()
      })
      .await
      .expect("body_timeout should fire promptly");
      let err_bytes = http.request(&server.url_for("/stall-body"), RequestConfig::new().body_timeout(80)).await.unwrap().bytes().await.unwrap_err();
      let err_active = http.request(&server.url_for("/active-chunks-timeout"), RequestConfig::new().body_timeout(80)).await.unwrap().text().await.unwrap_err();
      let mut s = http.request(&server.url_for("/stall-body"), RequestConfig::new().body_timeout(80)).await.unwrap().stream();
      assert_eq!(s.next().await.unwrap().unwrap().as_ref(), b"hello");
      let err_stream = s.next().await.unwrap().unwrap_err();
      for err in [err_text, err_bytes, err_active, err_stream] {
        assert_eq!((err.code(), err.timeout_ms()), (Some(HttpErrorCode::Timeout), Some(80)));
      }

      // Gated multi-chunk delivery within body_timeout succeeds.
      let resp_ok = http.request(&server.url_for("/active-chunks-ok"), RequestConfig::new().body_timeout(1_000)).await.unwrap();
      active_ok_first_sent.notified().await;
      let text_task = tokio::spawn(async move { resp_ok.text().await });
      active_ok_release.notify_one();
      assert_eq!(text_task.await.unwrap().unwrap(), "abcd");

      // 5: control timeout (40ms) fails while server is gated; Some(0) and None wait for release and succeed.
      for (timeout_opt, expect_timeout) in [(Some(40), true), (Some(0), false), (None, false)] {
        let cfg = timeout_opt.map_or_else(RequestConfig::new, |ms| RequestConfig::new().body_timeout(ms));
        let resp = http.request(&server.url_for("/slow-once"), cfg).await.unwrap();
        slow_once_headers_sent.notified().await;
        let task = tokio::spawn(async move { resp.text().await });
        if expect_timeout {
          let err = tokio::time::timeout(Duration::from_secs(5), task).await.expect("control body_timeout must fire promptly").unwrap().unwrap_err();
          assert_eq!((err.code(), err.timeout_ms()), (Some(HttpErrorCode::Timeout), timeout_opt));
          slow_once_release.notify_one();
        } else {
          tokio::task::yield_now().await;
          assert!(!task.is_finished(), "disabled body_timeout must wait for server body instead of failing early");
          slow_once_release.notify_one();
          assert_eq!(task.await.unwrap().unwrap(), "ok");
        }
      }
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
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use bytes::Bytes;
    use cordis_core::{Context, EventOptions};
    use cordis_http::{
      DecodedValue, HeaderPatch, Http, HttpConfig, HttpError, HttpErrorCode, HttpErrorMeta, HttpFetchEvent, HttpResponse, IpClass, RedirectAction, RedirectMode, RequestBody, ResolvedProxy,
      ResponseType, RetryConfig, classify_ip, decode_percent_strict, from_postcard_bytes, handle_data_url, to_postcard_bytes, validate_http_config,
    };
    use futures_util::stream;
    use tokio::io::AsyncWriteExt;
    use url::Url;

    use crate::common::{http_default, http_with_base, make_fetch_init, read_chunked_wire_step, read_http_head, spawn_http_server, spawn_raw_server, tls_cache_read_guard};

    #[tokio::test]
    async fn data_url_protocol_and_file_url_rejected() {
      let _tls_guard = tls_cache_read_guard().await;
      let ctx = Context::new();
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

      // file: is rejected as an unsupported scheme
      let file_err = http.get("file:///hello.txt").send_decoded().await.unwrap_err();
      assert_eq!(file_err.code(), Some(HttpErrorCode::ConfigError));
      assert!(file_err.message().contains("unsupported URL scheme"), "expected unsupported scheme error, got: {}", file_err.message());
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

    #[tokio::test]
    async fn data_url_percent_encoding_fragments_and_limits() {
      let _tls_guard = tls_cache_read_guard().await;
      let (ctx, http) = http_default();
      let get_init = make_fetch_init(|i| i.method = "GET".into());

      for (raw, expected_msg) in [("data:text/plain,bad%2", "invalid percent-encoding: malformed percent-encoding"), ("data:text/plain,bad%ZZ", "invalid percent-encoding: malformed percent-encoding")]
      {
        let direct_err = handle_data_url(&Url::parse(raw).unwrap(), &get_init).expect_err(raw);
        assert_eq!(direct_err.code(), Some(HttpErrorCode::DecodeError), "direct error code for {raw}");
        assert_eq!(direct_err.message(), expected_msg, "direct error message for {raw}");

        let http_err = http.get(raw).send().await.expect_err(raw);
        assert_eq!(http_err.code(), Some(HttpErrorCode::DecodeError), "http error code for {raw}");
        assert_eq!(http_err.message(), expected_msg, "http error message for {raw}");
      }

      // RFC 2397: percent-encoded data: URLs allow arbitrary non-UTF-8 octets on both GET and HEAD.
      for (raw, expected) in [("data:text/plain,%FF", b"\xFF".as_slice()), ("data:application/octet-stream,%80%00%FE%FF", b"\x80\x00\xFE\xFF".as_slice())] {
        let direct = handle_data_url(&Url::parse(raw).unwrap(), &get_init).unwrap().unwrap();
        assert_eq!(direct.bytes().await.unwrap().as_ref(), expected, "direct raw bytes for {raw}");

        let got = http.get(raw).send().await.unwrap();
        assert_eq!(got.status, 200);
        assert_eq!(got.bytes().await.unwrap().as_ref(), expected, "GET raw bytes for {raw}");

        let head = http.request(raw, cordis_http::RequestConfig::new().method("HEAD")).await.unwrap();
        assert_eq!(head.status, 200);
        assert!(head.bytes().await.unwrap().is_empty(), "HEAD raw bytes must be empty for {raw}");
      }

      // RFC 3986: strip #fragment before splitting on ','.
      assert_eq!(http.get("data:text/plain,hello#world").send().await.unwrap().text().await.unwrap(), "hello");
      assert_eq!(http.get("data:text/plain;base64,SGVsbG8=#frag").send().await.unwrap().text().await.unwrap(), "Hello");
      assert_eq!(http.get("data:text/plain,%23hash#frag").send().await.unwrap().text().await.unwrap(), "#hash");
      let frag_comma_err = http.get("data:text/plain#a,b").send().await.expect_err("comma inside fragment must not satisfy missing comma");
      assert_eq!(frag_comma_err.code(), Some(HttpErrorCode::ConfigError));
      assert!(frag_comma_err.message().contains("missing comma"), "unexpected message: {}", frag_comma_err.message());

      let ok_text = http.get("data:text/plain,caf%C3%A9%21").send().await.unwrap().text().await.unwrap();
      assert_eq!(ok_text, "café!");

      // Enforce max_body_bytes for both base64 and percent-encoded data: URLs (GET and HEAD).
      let b64_10 = "data:text/plain;base64,MDEyMzQ1Njc4OQ=="; // "0123456789" (10 bytes)
      let pct_10 = "data:text/plain,0123456789";
      let pct_esc_10 = "data:text/plain,%30%31%32%33%34%35%36%37%38%39";
      for raw in [b64_10, pct_10, pct_esc_10] {
        // Exactly at limit succeeds for GET and HEAD.
        let ok_get = http.get(raw).max_body_bytes(10).send().await.unwrap();
        assert_eq!(ok_get.text().await.unwrap(), "0123456789");
        let ok_head = http.request(raw, cordis_http::RequestConfig::new().method("HEAD").max_body_bytes(10)).await.unwrap();
        assert_eq!(ok_head.status, 200);
        assert!(ok_head.bytes().await.unwrap().is_empty(), "HEAD on data: URL must not retain decoded body");

        // Exceeding limit fails eagerly in send() and handle_data_url() for both GET and HEAD.
        let err_get = http.get(raw).max_body_bytes(9).send().await.expect_err("oversized GET data: URL must fail");
        assert_eq!(err_get.code(), Some(HttpErrorCode::DecodeError), "GET DecodeError for {raw}");
        let err_head = http.request(raw, cordis_http::RequestConfig::new().method("HEAD").max_body_bytes(9)).await.expect_err("oversized HEAD data: URL must fail");
        assert_eq!(err_head.code(), Some(HttpErrorCode::DecodeError), "HEAD DecodeError for {raw}");

        let direct_head = handle_data_url(
          &Url::parse(raw).unwrap(),
          &make_fetch_init(|i| {
            i.method = "HEAD".into();
            i.max_body_bytes = Some(9);
          }),
        )
        .expect_err("direct HEAD handle_data_url must enforce max_body_bytes");
        assert_eq!(direct_head.code(), Some(HttpErrorCode::DecodeError));
      }

      // HEAD still validates malformed base64 and malformed percent-encoding.
      for bad in ["data:text/plain;base64,not!valid", "data:text/plain,bad%2"] {
        let err = http.request(bad, cordis_http::RequestConfig::new().method("HEAD").max_body_bytes(100)).await.expect_err(bad);
        assert_eq!(err.code(), Some(HttpErrorCode::DecodeError), "HEAD malformed validation for {bad}");
      }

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
    async fn http_fetch_event_init_mutations_apply_end_to_end() {
      let _tls_guard = tls_cache_read_guard().await;
      let origin = spawn_http_server(|req| async move {
        match req.path.as_str() {
          "/hop1" => (302, vec![("location".into(), "/hop2".into())], b"".to_vec()),
          "/hop2" => (302, vec![("location".into(), "/final".into())], b"".to_vec()),
          "/final" => (200, vec![("content-type".into(), "text/plain".into())], b"0123456789".to_vec()),
          _ => (404, vec![], b"missing".to_vec()),
        }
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
        .events()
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
        .events()
        .on_cascade_async::<HttpFetchEvent, _>(
          |p, next| {
            p.init.lock().unwrap().redirect = RedirectMode::Error;
            next()
          },
          Default::default(),
        )
        .unwrap();
      let redir_err = http.get("/hop1").send().await.expect_err("hook RedirectMode::Error must reject 302");
      assert_eq!(redir_err.code(), Some(HttpErrorCode::RedirectError));
      g_err.dispose().await.unwrap();

      let g_max_zero = ctx
        .events()
        .on_cascade_async::<HttpFetchEvent, _>(
          |p, next| {
            p.init.lock().unwrap().max_redirects = Some(0);
            next()
          },
          Default::default(),
        )
        .unwrap();
      let max0_err = http.get("/hop1").send().await.expect_err("hook max_redirects=0 must reject redirect");
      assert_eq!(max0_err.code(), Some(HttpErrorCode::RedirectError));
      g_max_zero.dispose().await.unwrap();

      let g_max_two = ctx
        .events()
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
        .events()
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
      assert_eq!(tight_http_err.code(), Some(HttpErrorCode::DecodeError));
      let tight_data_err = http.get("data:text/plain,0123456789").send().await.expect_err("hook max_body_bytes=4 must reject 10-byte data: URL");
      assert_eq!(tight_data_err.code(), Some(HttpErrorCode::DecodeError));
      g_tight.dispose().await.unwrap();

      let g_loose = ctx
        .events()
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
        .events()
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
        .events()
        .on_cascade_async::<HttpFetchEvent, _>(
          move |p, next| {
            p.init.lock().unwrap().signal = Some(hook_sig.clone());
            next()
          },
          Default::default(),
        )
        .unwrap();
      let abort_err = http.get("/final").send().await.expect_err("hook-injected aborted signal must cancel request");
      assert_eq!(abort_err.code(), Some(HttpErrorCode::Aborted));
      g_sig.dispose().await.unwrap();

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
        let mk = |ct: &str, ce: &str, body: Vec<u8>| (200, vec![("Content-Type".to_owned(), ct.to_owned()), ("Content-Encoding".to_owned(), ce.to_owned())], body);
        match path {
          "/gzip" => {
            assert_eq!(req.header("accept-encoding").unwrap_or_default(), "gzip, deflate, br");
            mk("application/json", "gzip", gzip_bytes(br#"{"codec":"gzip","ok":true}"#))
          }
          "/x-gzip" => mk("text/plain", "x-gzip", gzip_bytes(b"hello x-gzip")),
          "/deflate-zlib" => mk("application/json", "deflate", zlib_bytes(br#"{"codec":"deflate-zlib","ok":true}"#)),
          "/deflate-raw" => mk("application/json", "deflate", raw_deflate_bytes(br#"{"codec":"deflate-raw","ok":true}"#)),
          "/br" => mk("application/json", "br", brotli_bytes(br#"{"codec":"br","ok":true}"#)),
          "/stacked" => mk("application/json", "gzip, br", brotli_bytes(&gzip_bytes(br#"{"codec":"gzip+br","ok":true}"#))),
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
            vec![("Content-Type".to_owned(), "application/octet-stream".to_owned()), ("Content-Encoding".to_owned(), "gzip".to_owned()), ("Content-Encoding".to_owned(), "zstd".to_owned())],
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
          _ => (404, Vec::new(), Vec::new()),
        }
      })
      .await;

      let (_ctx, http) = http_default();
      for (path, codec) in [("/gzip", "gzip"), ("/deflate-raw", "deflate-raw")] {
        let resp = http.request(&server.url_for(path), RequestConfig::new()).await.unwrap();
        assert!(!resp.headers.contains("content-encoding") && (path != "/gzip" || !resp.headers.contains("content-length")));
        assert_eq!(resp.json::<Payload>().await.unwrap(), Payload { codec: codec.to_owned(), ok: true });
      }
      let resp = http.request(&server.url_for("/x-gzip"), RequestConfig::new()).await.unwrap();
      assert!(!resp.headers.contains("content-encoding") && resp.text().await.unwrap() == "hello x-gzip");

      let resp = http.request(&server.url_for("/deflate-zlib"), RequestConfig::new()).await.unwrap();
      assert!(!resp.headers.contains("content-encoding") && resp.json_bytes().await.unwrap().as_ref() == br#"{"codec":"deflate-zlib","ok":true}"#);

      let resp = http.request(&server.url_for("/br"), RequestConfig::new()).await.unwrap();
      assert!(!resp.headers.contains("content-encoding"));
      let mut collected = Vec::new();
      let mut s = resp.stream();
      while let Some(chunk) = s.next().await {
        collected.extend_from_slice(&chunk.unwrap());
      }
      assert_eq!(collected, br#"{"codec":"br","ok":true}"#);

      let resp = http.request(&server.url_for("/stacked"), RequestConfig::new()).await.unwrap();
      assert!(!resp.headers.contains("content-encoding") && resp.bytes().await.unwrap().as_ref() == br#"{"codec":"gzip+br","ok":true}"#);

      let err = http.request(&server.url_for("/too-deep"), RequestConfig::new()).await.unwrap_err();
      assert_eq!(err.code(), Some(HttpErrorCode::DecodeError));

      // Repeated Content-Encoding header lines (RFC 9110 section 5.3).
      let resp = http.request(&server.url_for("/multi-stacked"), RequestConfig::new()).await.unwrap();
      assert!(!resp.headers.contains("content-encoding") && resp.bytes().await.unwrap().as_ref() == br#"{"codec":"multi-gzip+br","ok":true}"#);

      let resp = http.request(&server.url_for("/multi-identity-gzip"), RequestConfig::new()).await.unwrap();
      assert!(!resp.headers.contains("content-encoding") && resp.text().await.unwrap() == "identity-then-gzip");

      let resp = http.request(&server.url_for("/multi-trailing-unknown"), RequestConfig::new()).await.unwrap();
      assert_eq!(resp.headers.get_joined("content-encoding").as_deref(), Some("gzip, zstd"));
      assert_eq!(resp.bytes().await.unwrap().as_ref(), b"raw-unknown-body");

      let err = http.request(&server.url_for("/multi-too-deep"), RequestConfig::new()).await.unwrap_err();
      assert_eq!(err.code(), Some(HttpErrorCode::DecodeError));
    }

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

      // 2b. Streaming consumption also aborts with DecodeError under max_decompression_ratio.
      let mut s = http.request(&server.url_for("/gz"), RequestConfig::new().max_body_bytes(64 * 1024 * 1024).max_decompression_ratio(50)).await.unwrap().stream();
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
        let Some(req) = read_http_request_head(&mut sock).await else { return };
        let mut parts = req.lines().next().unwrap_or("").split_whitespace();
        let (method, path) = (parts.next().unwrap_or("GET"), parts.next().unwrap_or("/"));
        match (method, path) {
          ("HEAD", "/head") => {
            let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1234\r\nConnection: close\r\n\r\n").await;
          }
          ("GET", "/no-content") => {
            let _ = sock.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n").await;
          }
          ("GET", "/fixed") => {
            let _ = crate::common::write_http_ok(&mut sock, b"hello world", false).await;
          }
          ("GET", "/chunked") => {
            let _ = (
              sock.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nalpha\r\n").await,
              sock.flush().await,
              sock.write_all(b"4\r\nbeta\r\n5\r\ngamma\r\n0\r\n\r\n").await,
            );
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
      for (method, path, expected_cl) in [("HEAD", "/head", Some(1234)), ("GET", "/no-content", None)] {
        let mut resp = http.request(path, RequestConfig::new().method(method)).await.unwrap();
        assert_eq!((resp.content_length(), resp.is_success(), resp.chunk().await.unwrap()), (expected_cl, true, None));
      }

      let fixed = http.request("/fixed", RequestConfig::new()).await.unwrap();
      assert_eq!((fixed.content_length(), fixed.text().await.unwrap().as_str()), (Some(11), "hello world"));

      let sig = AbortController::new().signal();
      let mut chunked = http.request("/chunked", RequestConfig::new().signal(sig.clone()).timeout(5_000)).await.unwrap();
      assert_eq!((chunked.content_length(), sig.listener_count()), (None, 1));
      let mut collected = Vec::new();
      while let Some(c) = chunked.chunk().await.unwrap() {
        collected.extend_from_slice(&c);
      }
      assert_eq!((collected.as_slice(), sig.listener_count()), (b"alphabetagamma".as_slice(), 0));

      let mut limited = http.request("/chunked", RequestConfig::new().max_body_bytes(6)).await.unwrap();
      let mut lim_err = None;
      while let Some(res) = limited.chunk().await.transpose() {
        if let Err(e) = res {
          lim_err = Some(e);
          break;
        }
      }
      assert_eq!(lim_err.expect("must exceed max_body_bytes").code(), Some(HttpErrorCode::DecodeError));

      // Streaming paths (HttpResponse::stream(), HttpResponse::sse_stream(), ResponseType::Stream) enforce declared Content-Length and drop abort guards on overflow.
      use futures_util::StreamExt;
      let mut fixed_stream = http.request("/fixed", RequestConfig::new().max_body_bytes(5).signal(sig.clone()).timeout(5_000)).await.unwrap().stream();
      assert_eq!(fixed_stream.next().await.unwrap().unwrap_err().code(), Some(HttpErrorCode::DecodeError));
      assert!(fixed_stream.next().await.is_none());
      assert_eq!(sig.listener_count(), 0, "abort guard must be released when declared Content-Length fails in stream()");

      let mut fixed_sse = http.request("/fixed", RequestConfig::new().max_body_bytes(5)).await.unwrap().sse_stream();
      assert_eq!(fixed_sse.next().await.unwrap().unwrap_err().code(), Some(HttpErrorCode::DecodeError));
      assert!(fixed_sse.next().await.is_none());

      let mut rt_stream = http.get("/fixed").max_body_bytes(5).response_type(cordis_http::ResponseType::Stream).send_decoded().await.unwrap().into_stream().unwrap();
      assert_eq!(rt_stream.next().await.unwrap().unwrap_err().code(), Some(HttpErrorCode::DecodeError));
      assert!(rt_stream.next().await.is_none());

      let mut chunked_stream = http.request("/chunked", RequestConfig::new().max_body_bytes(6).signal(sig.clone()).timeout(5_000)).await.unwrap().stream();
      assert_eq!(sig.listener_count(), 1);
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

      let mut to_cancel = http.request("/chunked", RequestConfig::new().signal(sig.clone()).timeout(5_000)).await.unwrap();
      assert_eq!(sig.listener_count(), 1);
      assert!(to_cancel.chunk().await.unwrap().is_some());
      to_cancel.cancel();
      assert_eq!((sig.listener_count(), to_cancel.chunk().await.unwrap()), (0, None));

      for (path, status, is_client, is_server, expected_body) in [("/err-404", 404, true, false, "not-found-body"), ("/err-503", 503, false, true, "unavailable-body")] {
        let resp = http.request(path, RequestConfig::new()).await.unwrap();
        assert_eq!((resp.is_client_error(), resp.is_server_error()), (is_client, is_server));
        let err = resp.error_for_status_ref().unwrap_err();
        assert_eq!((err.code(), err.status(), err.response().is_none()), (Some(HttpErrorCode::StatusError), Some(status), true));
        assert_eq!(resp.text().await.unwrap(), expected_body);
      }
    }
  }
}

#[cfg(feature = "tls")]
pub mod tls_and_h2 {
  pub mod propagation_server {
    use std::io::{Read, Write};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use cordis_http::{HttpTlsConfig, pq_crypto_provider};
    use rustls::crypto::aws_lc_rs::{self, kx_group};
    use rustls::pki_types::CertificateDer;
    use rustls::server::WebPkiClientVerifier;
    use rustls::{RootCertStore, ServerConfig};

    use crate::common::TestServer;
    use crate::common::tls_pki::{pem_certs, pem_key, spawn_tls_raw_server};

    // ECDSA P-256 test PKI (valid 2020-01-01 to 2120-01-01)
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

    const PROP_SERVER_KEY_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgqk511j6LItg8FgRN
QMp3qN+uZws0wHRs8BsfGLwpF4+hRANCAATQ96d0daOogeofcQf+N27Prj4cnpAe
U9KSZbQ/PQI6gE/TQpLFRjnaBEUo4c+9oBWxKrV1araHdxQA8YvGMCFl
-----END PRIVATE KEY-----
";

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

    pub const TEST_CLIENT_A_KEY_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgcfkOmEp1Tzp3D3lA
Haa1KtrJD1q4u8R+BL5pbP8u526hRANCAAQtEWjOnhKMxKiUoslwajN6RlxBndM+
QAyacerU/H8m0dWIPFzM8bis+eKCVJEDBksePXtP9/V8M3vSKKEOSyco
-----END PRIVATE KEY-----
";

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

    pub const TEST_CLIENT_B_KEY_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgob+nsfuGik50Essh
9SJM75M/CPFR1nf+HNlyChh5RaahRANCAAQHi7qDpzIKaqsDdEnbf8SQxwUkav83
3JB+TiTKhkKd9BvZCmxXPWe5Dnm5BIVFbSFiATvW28+yN73QSYJNYsyM
-----END PRIVATE KEY-----
";

    pub fn cert_der(pem: &str) -> Vec<u8> {
      pem_certs(pem)[0].as_ref().to_vec()
    }

    pub fn mtls_config_a() -> HttpTlsConfig {
      HttpTlsConfig::new().with_webpki_roots(false).with_custom_ca_pem(PROP_CA_CERT_PEM.as_bytes()).with_client_identity_pem(TEST_CLIENT_A_CERT_PEM.as_bytes(), TEST_CLIENT_A_KEY_PEM.as_bytes())
    }

    pub fn mtls_config_b() -> HttpTlsConfig {
      HttpTlsConfig::new().with_webpki_roots(false).with_custom_ca_pem(PROP_CA_CERT_PEM.as_bytes()).with_client_identity_pem(TEST_CLIENT_B_CERT_PEM.as_bytes(), TEST_CLIENT_B_KEY_PEM.as_bytes())
    }

    #[derive(Clone, Copy)]
    pub enum ServerKexMode {
      Hybrid,
      PqOnly,
      ClassicalOnly,
    }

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
  }

  mod unit_tls {
    use std::sync::Arc;

    use cordis_http::{HttpConfig, HttpTlsConfig, build_rustls_client_config, cached_http_rustls_client_config, from_postcard_bytes, pq_crypto_provider, to_postcard_bytes, validate_http_config};
    use rustls::NamedGroup;

    #[test]
    fn pq_provider_orders_x25519mlkem768_first_and_strict_mode_is_exclusive() {
      let hybrid = pq_crypto_provider(false);
      assert_eq!(hybrid.kx_groups[0].name(), NamedGroup::X25519MLKEM768);
      assert!(hybrid.kx_groups.len() > 1);

      let strict = pq_crypto_provider(true);
      assert_eq!(strict.kx_groups.len(), 1);
      assert_eq!(strict.kx_groups[0].name(), NamedGroup::X25519MLKEM768);
    }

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

    #[test]
    fn pq_provider_and_validated_tls_cache_reuse_arcs_and_never_cache_invalid() {
      let _tls_guard = crate::common::tls_cache_read_guard_blocking();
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
  }

  mod tls_cache_concurrency {
    use std::sync::{Arc, Barrier};
    use std::thread;

    use cordis_http::{DEFAULT_VALIDATED_TLS_CACHE_CAPACITY, HttpTlsConfig, cached_http_rustls_client_config, validated_tls_cache_builds, validated_tls_cache_hits, validated_tls_cache_len};

    fn distinct_tls_config(session_cap: usize) -> HttpTlsConfig {
      HttpTlsConfig::new().with_session_cache_capacity(session_cap)
    }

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

    #[test]
    fn concurrent_cached_tls_config_contention_converges_on_single_arc() {
      let _guard = crate::common::tls_cache_exclusive_guard();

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

    #[test]
    fn cached_tls_config_enforces_lru_eviction_beyond_capacity_cap() {
      let _guard = crate::common::tls_cache_exclusive_guard();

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
  }

  mod mtls {
    use std::io::{Read, Write};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use cordis_core::Context;
    use cordis_http::{
      ClientIdentity, Http, HttpConfig, HttpErrorCode, HttpTlsConfig, NtexHttpTransport, NtexTransportConfig, RequestConfig, build_rustls_client_config, from_postcard_bytes, pq_crypto_provider,
      to_postcard_bytes, validate_http_config,
    };
    use rustls::pki_types::ServerName;
    use rustls::server::WebPkiClientVerifier;
    use rustls::{ClientConnection, NamedGroup, ProtocolVersion, RootCertStore, ServerConfig};

    use crate::common::TestServer;
    use crate::common::tls_pki::{TEST_CA_CERT_PEM, TEST_SERVER_CERT_PEM, TEST_SERVER_KEY_PEM, pem_certs, pem_key, spawn_tls_raw_server, test_tls_config};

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

    const TEST_CLIENT_KEY_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgC1wXYhbn7id+Xwvo
nGmZiEJoGx6gIwZ8chNFe3+3uDmhRANCAAS+QoozAEkgcOqLix34I9Mjy6WZr4V5
bwnMdMX2KuGPBB9WdU2379CyrcWdManEjodK7c3xACaVveQZ0QpcTcP4
-----END PRIVATE KEY-----
";

    const TEST_CLIENT_SEC1_KEY_PEM: &str = "\
-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIAtcF2IW5+4nfl8L6JxpmYhCaBseoCMGfHITRXt/t7g5oAoGCCqGSM49
AwEHoUQDQgAEvkKKMwBJIHDqi4sd+CPTI8ulma+FeW8JzHTF9irhjwQfVnVNt+/Q
sq3FnTGpxI6HSu3N8QAmlb3kGdEKXE3D+A==
-----END EC PRIVATE KEY-----
";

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

    const TEST_UNTRUSTED_CLIENT_KEY_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgdcC5e1rsj83QSA8q
moNEHtqgT2KACeEmmu5NmSgVbTKhRANCAARmPhegqCUOoswgywfMrk9HkCoM8Am9
sxlsHs7YUQ7B/KwUiydeuoi/buOSEfbpdhmVlKFH40HaIjcS/FAnHR9o
-----END PRIVATE KEY-----
";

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

    fn client_cert_der_bytes() -> Vec<u8> {
      pem_certs(TEST_CLIENT_CERT_PEM)[0].as_ref().to_vec()
    }
    fn client_pkcs8_key_der_bytes() -> Vec<u8> {
      pem_key(TEST_CLIENT_KEY_PEM).secret_der().to_vec()
    }
    fn client_sec1_key_der_bytes() -> Vec<u8> {
      pem_key(TEST_CLIENT_SEC1_KEY_PEM).secret_der().to_vec()
    }

    fn make_http_with_tls(ctx: &Context, tls: HttpTlsConfig) -> Http {
      let transport = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().tls(tls)).expect("build transport"));
      Http::register_with_transport(ctx, HttpConfig::default(), transport).unwrap()
    }

    #[tokio::test]
    async fn mtls_https_succeeds_with_pem_bundle_and_der_identities() {
      let _tls_guard = crate::common::tls_cache_read_guard().await;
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
        let resp = http.request(&format!("https://localhost:{port}/mtls/{label}"), RequestConfig::new()).await.unwrap_or_else(|e| panic!("HTTPS mTLS failed for {label}: {e}"));
        assert_eq!(resp.status, 200);
        assert_eq!(resp.text().await.unwrap(), "mtls-ok:certs=1");
        ctx.fiber().dispose().await.unwrap();
      }
      assert_eq!(authed_count.load(Ordering::SeqCst), 4);
    }

    #[tokio::test]
    async fn mtls_server_rejects_missing_and_untrusted_client_identities() {
      let _tls_guard = crate::common::tls_cache_read_guard().await;
      let (srv, authed_count) = spawn_mtls_server(false).await;
      let port = srv.port();

      for (path, tls) in
        [("/no-id", test_tls_config()), ("/untrusted", test_tls_config().with_client_identity_pem(TEST_UNTRUSTED_CLIENT_CERT_PEM.as_bytes(), TEST_UNTRUSTED_CLIENT_KEY_PEM.as_bytes()))]
      {
        let ctx = Context::new();
        let http = make_http_with_tls(&ctx, tls);
        let err = http.request(&format!("https://localhost:{port}{path}"), RequestConfig::new().timeout(3_000)).await.expect_err("invalid client cert must be rejected");
        assert_ne!(err.code(), Some(HttpErrorCode::ConfigError));
        ctx.fiber().dispose().await.unwrap();
      }
      assert_eq!(authed_count.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn mtls_preserves_strict_pq_x25519mlkem768_key_exchange() {
      let _tls_guard = crate::common::tls_cache_read_guard().await;
      let (srv, authed_count) = spawn_mtls_server(true).await;
      let port = srv.port();

      let strict_mtls = HttpTlsConfig::new()
        .with_webpki_roots(false)
        .with_custom_ca_pem(TEST_CA_CERT_PEM.as_bytes())
        .with_require_pq_kex(true)
        .with_client_identity_pem(TEST_CLIENT_CERT_PEM.as_bytes(), TEST_CLIENT_KEY_PEM.as_bytes());

      let rustls_cfg = build_rustls_client_config(&strict_mtls, vec![b"http/1.1".to_vec()]).expect("client tls");
      let (proto, kex_name) = tokio::task::spawn_blocking(move || {
        let server_name = ServerName::try_from("localhost").unwrap();
        let mut conn = ClientConnection::new(rustls_cfg, server_name).unwrap();
        let mut tcp = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        tcp.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
        conn.complete_io(&mut tcp).expect("PQ mTLS handshake");
        let proto = conn.protocol_version();
        let kex_name = conn.negotiated_key_exchange_group().expect("negotiated key exchange group").name();
        (proto, kex_name)
      })
      .await
      .unwrap();
      assert_eq!(proto, Some(ProtocolVersion::TLSv1_3));
      assert_eq!(kex_name, NamedGroup::X25519MLKEM768);

      let ctx = Context::new();
      let http = make_http_with_tls(&ctx, strict_mtls);

      let resp = http.request(&format!("https://localhost:{port}/pq-mtls"), RequestConfig::new()).await.expect("strict PQ mTLS HTTPS GET");
      assert_eq!(resp.status, 200);
      assert_eq!(resp.text().await.unwrap(), "mtls-ok:certs=1");

      ctx.fiber().dispose().await.unwrap();
      assert!(authed_count.load(Ordering::SeqCst) >= 1);
    }

    #[test]
    fn mtls_validation_and_builder_reject_invalid_and_mismatched_credentials() {
      let _tls_guard = crate::common::tls_cache_read_guard_blocking();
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
        assert_eq!(transport_err.code(), Some(HttpErrorCode::ConfigError));

        let ctx = Context::new();
        let reg_err = Http::register(&ctx, http_cfg).err().unwrap_or_else(|| panic!("Http::register must reject {label}"));
        assert!(!reg_err.to_string().is_empty(), "Http::register must return descriptive error for {label}");
      }
    }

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
  }

  mod tls_propagation {
    use std::sync::Arc;
    use std::sync::atomic::Ordering;

    use cordis_core::Context;
    use cordis_http::{
      ClientIdentity, Http, HttpConfig, HttpErrorCode, HttpTlsConfig, NtexHttpTransport, NtexTransportConfig, RedirectMode, RequestConfig, RetryConfig, cached_http_rustls_client_config,
      validate_http_config, validated_tls_cache_builds,
    };

    use super::propagation_server::{PROP_CA_CERT_PEM, ServerKexMode, TEST_CLIENT_A_CERT_PEM, TEST_CLIENT_B_KEY_PEM, cert_der, mtls_config_a, mtls_config_b, spawn_tls_server};

    fn req_with_config(cfg: HttpConfig) -> RequestConfig {
      RequestConfig { config: cfg, ..RequestConfig::new() }
    }

    fn register_with_workers(workers: usize) -> (Context, Arc<NtexHttpTransport>, Http) {
      let ctx = Context::new();
      let transport = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(workers)).unwrap());
      let root = Http::register_with_transport(&ctx, HttpConfig::default(), Arc::clone(&transport) as Arc<dyn cordis_http::HttpTransport>).unwrap();
      (ctx, transport, root)
    }

    #[tokio::test]
    async fn extended_client_custom_ca_and_mtls_succeeds_while_root_fails() {
      let _tls_guard = crate::common::tls_cache_read_guard().await;
      let (srv, _conns) = spawn_tls_server(true, ServerKexMode::Hybrid).await;
      let port = srv.port();

      let (ctx, transport, root) = register_with_workers(2);
      let initial_threads = transport.thread_count();

      let root_err = root.request(&format!("https://localhost:{port}/root"), RequestConfig::new().timeout(3_000)).await.expect_err("root client must fail verification against custom CA mTLS server");
      assert_ne!(root_err.code(), Some(HttpErrorCode::ConfigError));

      let extended = root.extend(HttpConfig::default().with_tls(mtls_config_a()));

      let resp = extended.request(&format!("https://localhost:{port}/extended"), RequestConfig::new()).await.expect("extended client HTTPS mTLS must succeed");
      assert_eq!(resp.status, 200);
      let body = resp.text().await.unwrap();
      assert!(body.contains("client=client-a:path=/extended"), "unexpected body: {body}");

      assert_eq!(transport.thread_count(), initial_threads, "custom TLS overrides must not spawn additional ntex worker threads");

      ctx.fiber().dispose().await.unwrap();
    }

    #[tokio::test]
    async fn context_intercept_and_per_request_override_enforce_pq_and_ca_for_http() {
      let _tls_guard = crate::common::tls_cache_read_guard().await;
      let (pq_srv, _) = spawn_tls_server(false, ServerKexMode::PqOnly).await;
      let (classical_srv, _) = spawn_tls_server(false, ServerKexMode::ClassicalOnly).await;

      let root_tls = HttpTlsConfig::new().with_webpki_roots(false).with_custom_ca_pem(PROP_CA_CERT_PEM.as_bytes()).with_require_pq_kex(false);
      let strict_pq_tls = HttpTlsConfig::new().with_webpki_roots(false).with_custom_ca_pem(PROP_CA_CERT_PEM.as_bytes()).with_require_pq_kex(true);

      let ctx = Context::new();
      let root = Http::register(&ctx, HttpConfig::default().with_tls(root_tls)).unwrap();

      let baseline = root.request(&format!("https://localhost:{}/baseline", classical_srv.port()), RequestConfig::new()).await.expect("root client must connect to classical-only server");
      assert_eq!(baseline.status, 200);

      let child_ctx = ctx.extend().intercept::<Http>(HttpConfig::default().with_tls(strict_pq_tls.clone()));
      let intercepted_http = root.for_context(&child_ctx);

      let pq_resp =
        intercepted_http.request(&format!("https://localhost:{}/intercept-pq", pq_srv.port()), RequestConfig::new()).await.expect("intercepted strict PQ HTTP must succeed against PQ server");
      assert_eq!(pq_resp.status, 200);

      let classical_err = intercepted_http
        .request(&format!("https://localhost:{}/intercept-classical", classical_srv.port()), RequestConfig::new().timeout(3_000))
        .await
        .expect_err("intercepted strict PQ HTTP must reject classical-only server");
      assert_ne!(classical_err.code(), Some(HttpErrorCode::ConfigError));

      let req_pq_resp = root
        .request(&format!("https://localhost:{}/per-req-pq", pq_srv.port()), req_with_config(HttpConfig::default().with_tls(strict_pq_tls.clone())))
        .await
        .expect("per-request strict PQ HTTP must succeed against PQ server");
      assert_eq!(req_pq_resp.status, 200);

      assert!(
        root.request(&format!("https://localhost:{}/per-req-classical", classical_srv.port()), req_with_config(HttpConfig::default().with_tls(strict_pq_tls)).timeout(3_000)).await.is_err(),
        "per-request strict PQ HTTP must reject classical-only server"
      );

      ctx.fiber().dispose().await.unwrap();
    }

    #[tokio::test]
    async fn distinct_mtls_identities_never_share_pooled_keep_alive_connections() {
      let _tls_guard = crate::common::tls_cache_read_guard().await;
      let (srv, conn_counter) = spawn_tls_server(true, ServerKexMode::Hybrid).await;
      let addr = srv.addr();
      let url = format!("https://localhost:{}/pool", srv.port());

      let (ctx, _transport, root) = register_with_workers(1);

      let client_a = root.extend(HttpConfig::default().with_tls(mtls_config_a()));
      let client_b = root.extend(HttpConfig::default().with_tls(mtls_config_b()));

      let a1 = client_a.request(&url, RequestConfig::new()).await.unwrap().text().await.unwrap();
      let b1 = client_b.request(&url, RequestConfig::new()).await.unwrap().text().await.unwrap();
      let a2 = client_a.request(&url, RequestConfig::new()).await.unwrap().text().await.unwrap();
      let b2 = client_b.request(&url, RequestConfig::new()).await.unwrap().text().await.unwrap();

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

      let a_pin = client_a.request(&url, RequestConfig::new().pinned_addrs(vec![addr])).await.unwrap().text().await.unwrap();
      let b_pin = client_b.request(&url, RequestConfig::new().pinned_addrs(vec![addr])).await.unwrap().text().await.unwrap();
      assert!(a_pin.contains("client=client-a"), "a_pin={a_pin}");
      assert!(b_pin.contains("client=client-b"), "b_pin={b_pin}");
      assert_ne!(a_pin.split(':').next(), b_pin.split(':').next());

      ctx.fiber().dispose().await.unwrap();
    }

    #[tokio::test]
    async fn invalid_tls_override_fails_closed_for_http() {
      let _tls_guard = crate::common::tls_cache_read_guard().await;
      let ctx = Context::new();
      let root = Http::register(&ctx, HttpConfig::default()).unwrap();

      let invalid_configs: Vec<(&str, HttpTlsConfig)> = vec![
        ("invalid-pem-ca", HttpTlsConfig::new().with_custom_ca_pem(b"not-a-pem-cert".to_vec())),
        ("invalid-pem-client-key", HttpTlsConfig::new().with_client_identity_pem(TEST_CLIENT_A_CERT_PEM.as_bytes(), b"not-a-private-key".to_vec())),
        ("invalid-der-client-key", HttpTlsConfig::new().with_client_identity(ClientIdentity::from_der(vec![cert_der(TEST_CLIENT_A_CERT_PEM)], vec![0xFF, 0x00, 0x01]))),
        ("mismatched-cert-and-key", HttpTlsConfig::new().with_client_identity_pem(TEST_CLIENT_A_CERT_PEM.as_bytes(), TEST_CLIENT_B_KEY_PEM.as_bytes())),
      ];

      for (label, bad_tls) in invalid_configs {
        let extended = root.extend(HttpConfig::default().with_tls(bad_tls));

        let http_err = extended.request("https://127.0.0.1:1/never-dialed", RequestConfig::new()).await.expect_err(&format!("HTTP must fail closed for {label}"));
        assert_eq!(http_err.code(), Some(HttpErrorCode::ConfigError), "expected ConfigError for HTTP {label}, got: {http_err}");
      }

      ctx.fiber().dispose().await.unwrap();
    }

    #[tokio::test]
    async fn tls_config_cache_hits_on_repeated_overrides_and_bypasses_root_digest() {
      let _tls_guard = crate::common::tls_cache_write_guard().await;
      let (srv, _) = spawn_tls_server(true, ServerKexMode::Hybrid).await;
      let port = srv.port();

      let (ctx, transport, root) = register_with_workers(2);

      let builds_0 = transport.tls_cache_builds();
      let _ = root.request(&format!("https://localhost:{port}/root-match"), req_with_config(HttpConfig::default().with_tls(HttpTlsConfig::default())).timeout(2_000)).await;
      assert_eq!(transport.tls_cache_builds(), builds_0);

      let unique_a = mtls_config_a().with_session_cache_capacity(911);
      let builds_before_a = transport.tls_cache_builds();
      let hits_before_a = transport.tls_cache_hits();
      let client_a = root.extend(HttpConfig::default().with_tls(unique_a.clone()));
      for i in 0..4 {
        let resp = client_a.request(&format!("https://localhost:{port}/cached-a-{i}"), RequestConfig::new()).await.expect("cached mTLS A request must succeed");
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
        let resp = client_b.request(&format!("https://localhost:{port}/cached-b-{i}"), RequestConfig::new()).await.expect("cached mTLS B request must succeed");
        assert_eq!(resp.status, 200);
      }
      let resp = root.request(&format!("https://localhost:{port}/override-b"), req_with_config(HttpConfig::default().with_tls(unique_b))).await.expect("override mTLS B request must succeed");
      assert_eq!(resp.status, 200);
      assert!(transport.tls_cache_len() >= 2);
      assert!(transport.tls_cache_builds() > builds_before_b);
      assert!(transport.tls_cache_hits() > hits_before_b);

      ctx.fiber().dispose().await.unwrap();
    }

    #[tokio::test]
    async fn redirects_and_retries_preserve_resolved_tls_override() {
      let _tls_guard = crate::common::tls_cache_read_guard().await;
      let (srv, _) = spawn_tls_server(true, ServerKexMode::Hybrid).await;
      let port = srv.port();

      let ctx = Context::new();
      let root = Http::register(&ctx, HttpConfig::default()).unwrap();
      let extended = root.extend(HttpConfig {
        tls: Some(mtls_config_a()),
        redirect: Some(RedirectMode::Follow),
        retry: Some(RetryConfig { max_retries: Some(2), delay: Some(10), ..RetryConfig::default() }),
        ..HttpConfig::default()
      });

      let redirect_resp = extended.request(&format!("https://localhost:{port}/redirect"), RequestConfig::new()).await.expect("redirect with mTLS override must succeed");
      assert_eq!(redirect_resp.status, 200);
      let redirect_body = redirect_resp.text().await.unwrap();
      assert!(redirect_body.contains("client=client-a:path=/final"), "unexpected redirect body: {redirect_body}");

      let retry_resp = extended.request(&format!("https://localhost:{port}/flaky"), RequestConfig::new()).await.expect("retry with mTLS override must succeed");
      assert_eq!(retry_resp.status, 200);
      let retry_body = retry_resp.text().await.unwrap();
      assert!(retry_body.contains("client=client-a:path=/flaky"), "unexpected retry body: {retry_body}");

      ctx.fiber().dispose().await.unwrap();
    }

    #[tokio::test]
    async fn shared_validated_tls_cache_builds_once_across_validation_and_requests() {
      let _tls_guard = crate::common::tls_cache_write_guard().await;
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
        let resp = client.request(&url, RequestConfig::new()).await.unwrap();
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
  }

  mod h2_client {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread::JoinHandle;
    use std::time::Duration;

    use cordis_core::Context;
    use cordis_http::{AbortController, Http, HttpConfig, HttpErrorCode, HttpTlsConfig, NtexHttpTransport, NtexTransportConfig, build_rustls_client_config, pq_crypto_provider};
    use ntex::SharedCfg;
    use ntex::http::{HttpServiceConfig, StatusCode, Version};
    use ntex::tls::Rustls;
    use ntex::tls::server::TlsServerConfig;
    use ntex::tls::x509::Identity;
    use ntex::util::Bytes as NtexBytes;
    use ntex::web::{self, App, HttpRequest, HttpResponse as NtexHttpResponse};
    use rustls::ClientConnection;
    use rustls::pki_types::ServerName;
    use tokio::sync::{Barrier, Notify};

    use crate::common::bind_std_loopback;
    use crate::common::tls_pki::{TEST_SERVER_CERT_PEM, TEST_SERVER_KEY_PEM, test_tls_config};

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

    struct ServerState {
      barrier: Arc<Barrier>,
      in_flight: AtomicUsize,
      peak_in_flight: AtomicUsize,
      slow_started: Arc<Notify>,
      slow_release: Arc<Notify>,
      slow_released: std::sync::atomic::AtomicBool,
    }

    struct TestTlsServer {
      port: u16,
      state: Arc<ServerState>,
      server: ntex::server::Server,
      system: ntex::rt::System,
      thread: Option<JoinHandle<()>>,
    }

    impl TestTlsServer {
      fn spawn(alpn: Vec<Vec<u8>>, barrier_size: usize) -> Self {
        let listener = bind_std_loopback();
        let port = listener.local_addr().unwrap().port();
        let state = Arc::new(ServerState {
          barrier: Arc::new(Barrier::new(barrier_size)),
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

        let (server, system) = rx.recv().expect("receive server handle");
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
          state.barrier.wait().await;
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
            let _ = tokio::time::timeout(Duration::from_secs(10), release).await;
          }
          NtexHttpResponse::Ok().header("x-proto", proto).body("slow-done")
        }
        "/status/404" => NtexHttpResponse::builder(StatusCode::NOT_FOUND).header("x-proto", proto).body("missing"),
        "/status/500" => NtexHttpResponse::builder(StatusCode::INTERNAL_SERVER_ERROR).header("x-proto", proto).body("boom"),
        _ => NtexHttpResponse::NotFound().header("x-proto", proto).body("unknown"),
      }
    }

    fn make_http(ctx: &Context, workers: usize, tls: HttpTlsConfig) -> Http {
      let transport = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(workers).pool_limit(16).tls(tls)).expect("build NtexHttpTransport"));
      Http::register_with_transport(ctx, HttpConfig::default(), transport).expect("register Http")
    }

    async fn assert_version_and_echo(http: &Http, port: u16, proto: &str, hdr: &str, body: &str) {
      let get_resp = http.get(format!("https://127.0.0.1:{port}/version")).send().await.expect("GET /version");
      assert_eq!((get_resp.status, get_resp.headers.get("x-proto")), (200, Some(proto)));
      assert_eq!(get_resp.text().await.unwrap(), proto);

      let post_resp = http.post(format!("https://127.0.0.1:{port}/echo")).header("x-client-header", hdr).body(body.to_owned()).send().await.expect("POST /echo");
      assert_eq!((post_resp.status, post_resp.headers.get("x-proto")), (200, Some(proto)));
      assert_eq!(post_resp.text().await.unwrap(), format!("proto={proto};hdr={hdr};body={body}"));
    }

    #[tokio::test]
    async fn h2_alpn_negotiation_and_request_response_roundtrip() {
      let _tls_guard = crate::common::tls_cache_read_guard().await;
      let srv = TestTlsServer::spawn(vec![b"h2".to_vec(), b"http/1.1".to_vec()], 1);
      let tls = test_tls_config();

      let rustls_cfg = build_rustls_client_config(&tls, vec![b"h2".to_vec(), b"http/1.1".to_vec()]).unwrap();
      let port = srv.port;
      let negotiated_alpn = tokio::task::spawn_blocking(move || {
        let server_name = ServerName::try_from("localhost").unwrap();
        let mut conn = ClientConnection::new(rustls_cfg, server_name).unwrap();
        let mut tcp = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        tcp.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
        conn.complete_io(&mut tcp).expect("TLS/H2 ALPN handshake");
        conn.alpn_protocol().map(|p| p.to_vec())
      })
      .await
      .unwrap();
      assert_eq!(negotiated_alpn.as_deref(), Some(b"h2".as_slice()));

      let ctx = Context::new();
      let http = make_http(&ctx, 1, tls);
      assert_version_and_echo(&http, srv.port, "HTTP/2.0", "cordis-h2", "hello-http2-payload").await;
      ctx.fiber().dispose().await.unwrap();
      srv.shutdown().await;
    }

    #[tokio::test]
    async fn h2_multiplexed_concurrent_requests_over_single_worker() {
      let _tls_guard = crate::common::tls_cache_read_guard().await;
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
    }

    #[tokio::test]
    async fn h2_error_handling_cancellation_and_timeout() {
      let _tls_guard = crate::common::tls_cache_read_guard().await;
      let srv = TestTlsServer::spawn(vec![b"h2".to_vec()], 1);
      let ctx = Context::new();
      let http = make_http(&ctx, 1, test_tls_config());

      for (path, status) in [("/status/404", 404), ("/status/500", 500)] {
        let err = http.get(format!("https://127.0.0.1:{}{path}", srv.port)).send().await.unwrap().error_for_status().expect_err("must produce StatusError");
        assert_eq!((err.code(), err.status()), (Some(HttpErrorCode::StatusError), Some(status)));
      }

      let ctrl = AbortController::new();
      let sig = ctrl.signal();
      let started = Arc::clone(&srv.state.slow_started);
      let abort_task = tokio::spawn(async move {
        started.notified().await;
        ctrl.abort_with_reason("cancel-h2-stream");
      });

      let cancel_err = http.get(format!("https://127.0.0.1:{}/slow", srv.port)).signal(sig).send().await.expect_err("aborted H2 request must return Aborted");
      abort_task.await.unwrap();
      assert_eq!(cancel_err.code(), Some(HttpErrorCode::Aborted));
      assert!(cancel_err.message().contains("cancel-h2-stream"));

      let after_cancel = http.get(format!("https://127.0.0.1:{}/version", srv.port)).send().await.expect("H2 client must recover after cancelled stream");
      assert_eq!((after_cancel.status, after_cancel.headers.get("x-proto")), (200, Some("HTTP/2.0")));
      assert_eq!(after_cancel.text().await.unwrap(), "HTTP/2.0");

      let timeout_err = http.get(format!("https://127.0.0.1:{}/slow", srv.port)).timeout(150).send().await.expect_err("slow H2 request must time out");
      assert_eq!(timeout_err.code(), Some(HttpErrorCode::Timeout));

      ctx.fiber().dispose().await.unwrap();
      srv.shutdown().await;
    }

    #[tokio::test]
    async fn h2_client_falls_back_to_http11_when_server_only_offers_http11() {
      let _tls_guard = crate::common::tls_cache_read_guard().await;
      let srv = TestTlsServer::spawn(vec![b"http/1.1".to_vec()], 1);
      let ctx = Context::new();
      let http = make_http(&ctx, 1, test_tls_config());
      assert_version_and_echo(&http, srv.port, "HTTP/1.1", "fallback-h1", "fallback-body").await;
      ctx.fiber().dispose().await.unwrap();
      srv.shutdown().await;
    }
  }
}

mod hardening_and_perf {
  #[cfg(feature = "compression")]
  use std::sync::Arc;
  #[cfg(feature = "compression")]
  use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
  #[cfg(feature = "compression")]
  use std::time::Duration;

  use cordis_http::{HttpErrorCode, SseLimits};
  use futures_util::StreamExt;
  use tokio::io::AsyncWriteExt;

  use crate::common::{http_default, read_http_request, spawn_raw_server, tls_cache_read_guard};

  #[tokio::test]
  async fn sse_enforces_line_data_field_and_pending_buffer_caps() {
    let _tls_guard = tls_cache_read_guard().await;
    let server = spawn_raw_server(|mut sock| async move {
      let mut leftover = Vec::new();
      let Some((req_line, _, _)) = read_http_request(&mut sock, &mut leftover).await else {
        return;
      };
      let path = req_line.split_whitespace().nth(1).unwrap_or("/");
      let body = match path {
        "/long-line" => format!("data: {}\n\n", "a".repeat(128)),
        "/long-line-unterminated" => format!("data: {}", "b".repeat(128)),
        "/long-data" => "data: 1234567890\ndata: 1234567890\ndata: 1234567890\n\n".to_owned(),
        "/long-event" => format!("event: {}\ndata: ok\n\n", "e".repeat(24)),
        "/long-id" => format!("id: {}\ndata: ok\n\n", "i".repeat(24)),
        "/many-events" => "data: 1\n\ndata: 2\n\ndata: 3\n\ndata: 4\n\n".to_owned(),
        _ => "data: ok\n\n".to_owned(),
      };
      let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
      let _ = sock.write_all(resp.as_bytes()).await;
      let _ = sock.flush().await;
    })
    .await;

    let (ctx, http) = http_default();
    let limits = SseLimits { max_line_bytes: 64, max_event_bytes: 24, max_field_bytes: 16, max_pending_events: 2 };

    for (path, expected_substr) in [
      ("/long-line", "max_line_bytes"),
      ("/long-line-unterminated", "max_line_bytes"),
      ("/long-data", "max_event_bytes"),
      ("/long-event", "max_field_bytes"),
      ("/long-id", "max_field_bytes"),
      ("/many-events", "max_pending_events"),
    ] {
      let mut sse = http.get(server.url_for(path)).send().await.unwrap().sse_with_limits(limits);
      let mut saw_err = None;
      while let Some(item) = sse.next().await {
        if let Err(err) = item {
          saw_err = Some(err);
          break;
        }
      }
      let err = saw_err.unwrap_or_else(|| panic!("expected DecodeError for {path}"));
      assert_eq!(err.code(), Some(HttpErrorCode::DecodeError), "path={path}, err={err}");
      assert!(err.message().contains(expected_substr), "path={path}, expected {expected_substr:?} in {err}");
      assert!(sse.next().await.is_none(), "SSE stream for {path} must clear buffers and terminate after limit error");
    }

    ctx.fiber().dispose().await.unwrap();
  }

  #[cfg(feature = "compression")]
  fn prng_bytes(mut state: u64, len: usize, mask: u8) -> Vec<u8> {
    (0..len)
      .map(|i| {
        if i % 4 == 0 {
          state ^= state << 13;
          state ^= state >> 7;
          state ^= state << 17;
        }
        ((state >> ((i % 4) * 8)) as u8) & mask
      })
      .collect()
  }

  #[cfg(feature = "compression")]
  #[tokio::test(flavor = "current_thread")]
  async fn compressed_response_streaming_does_not_block_concurrent_tokio_tasks() {
    let _tls_guard = tls_cache_read_guard().await;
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
          tokio::task::yield_now().await;
        }
        let _ = sock.write_all(b"0\r\n\r\n").await;
        let _ = sock.flush().await;
      }
    })
    .await;

    let (ctx, http) = http_default();
    for path in ["/gzip", "/br"] {
      let (stop, ticks) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicUsize::new(0)));
      let (stop_t, ticks_t) = (Arc::clone(&stop), Arc::clone(&ticks));
      let ticker = tokio::spawn(async move {
        while !stop_t.load(Ordering::Relaxed) {
          ticks_t.fetch_add(1, Ordering::Relaxed);
          tokio::task::yield_now().await;
        }
      });

      let decoded = http.get(server.url_for(path)).send().await.unwrap().bytes().await.unwrap();
      stop.store(true, Ordering::Relaxed);
      ticker.await.unwrap();

      assert_eq!(&decoded[..], &payload[..], "decompressed payload mismatch for {path}");
      assert!(ticks.load(Ordering::Relaxed) > 0, "concurrent Tokio task must make progress during {path} decompression");
    }

    ctx.fiber().dispose().await.unwrap();
  }

  #[cfg(feature = "compression")]
  #[tokio::test]
  async fn compressed_stream_drops_upstream_and_abort_guard_on_limit_error() {
    let _tls_guard = tls_cache_read_guard().await;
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
    let resp = http.request(&server.url_for("/gz-over"), cordis_http::RequestConfig::new().max_body_bytes(256).signal(sig.clone()).timeout(5_000)).await.unwrap();
    assert_eq!(sig.listener_count(), 1);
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

  #[cfg(feature = "compression")]
  #[tokio::test(flavor = "current_thread")]
  async fn coalesced_streaming_decompression_handles_many_small_chunks_across_codecs_and_limits() {
    use crate::common::compression::{brotli_bytes, gzip_bytes, raw_deflate_bytes, zlib_bytes};

    let _tls_guard = tls_cache_read_guard().await;
    let payload = prng_bytes(0xd1b5_4a32_d192_ed03, 256 * 1024, 0x7f);
    let gz = gzip_bytes(&payload);
    let fixtures: Arc<[(&'static str, &'static str, Vec<u8>)]> = Arc::from([
      ("/br", "br", brotli_bytes(&payload)),
      ("/zl", "deflate", zlib_bytes(&payload)),
      ("/raw", "deflate", raw_deflate_bytes(&payload)),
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
        let (_, enc, data) = fixtures.iter().find(|(p, _, _)| req_line.contains(p)).unwrap_or(&fixtures[5]);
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
    for path in ["/gzip", "/br", "/zl", "/raw", "/stacked"] {
      let decoded = http.get(server.url_for(path)).send().await.unwrap().bytes().await.unwrap();
      assert_eq!(decoded.as_ref(), payload.as_slice(), "decompressed payload mismatch for {path}");
    }

    let bomb_err = http.request(&server.url_for("/bomb"), cordis_http::RequestConfig::new().max_decompression_ratio(10)).await.unwrap().bytes().await.unwrap_err();
    assert_eq!(bomb_err.code(), Some(HttpErrorCode::DecodeError));

    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn pinned_direct_distinct_ips_never_share_sockets() {
    use cordis_http::{FetchInit, HttpTransport, NtexHttpTransport, NtexTransportConfig};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use tokio::net::TcpListener;
    use url::Url;

    let _tls_guard = tls_cache_read_guard().await;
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
              if crate::common::write_http_ok(&mut sock, body, true).await.is_err() {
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
  }

  #[tokio::test]
  async fn external_ntex_worker_local_pools_evict_on_close_and_drop() {
    use cordis_http::{FetchInit, HttpTransport, NtexHttpTransport, NtexTransportConfig};
    use url::Url;

    let _tls_guard = tls_cache_read_guard().await;
    let server = spawn_raw_server(|mut sock| async move {
      let mut leftover = Vec::new();
      while read_http_request(&mut sock, &mut leftover).await.is_some() {
        if crate::common::write_http_ok(&mut sock, b"ok", true).await.is_err() {
          break;
        }
      }
    })
    .await;
    let url = Url::parse(&server.url_for("/pool")).unwrap();

    tokio::task::spawn_blocking(move || {
      ntex::rt::System::new("ext-worker-evict", ntex::rt::DefaultRuntime).block_on(async move {
        assert_eq!(NtexHttpTransport::local_pool_count(), 0);

        let t1 = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1)).unwrap();
        let resp = t1.fetch(url.clone(), FetchInit { method: "GET".into(), ..FetchInit::default() }).await.unwrap();
        assert_eq!(resp.text().await.unwrap(), "ok");
        assert_eq!(NtexHttpTransport::local_pool_count(), 1);
        t1.close();
        assert_eq!(NtexHttpTransport::local_pool_count(), 0, "close() must evict external ntex worker pool immediately");

        let t2 = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1)).unwrap();
        let resp = t2.fetch(url.clone(), FetchInit { method: "GET".into(), ..FetchInit::default() }).await.unwrap();
        assert_eq!(resp.text().await.unwrap(), "ok");
        assert_eq!(NtexHttpTransport::local_pool_count(), 1);
        drop(t2);
        assert_eq!(NtexHttpTransport::local_pool_count(), 0, "drop() on external ntex worker must evict local pool immediately");

        let t3 = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1)).unwrap();
        let resp = t3.fetch(url.clone(), FetchInit { method: "GET".into(), ..FetchInit::default() }).await.unwrap();
        assert_eq!(resp.text().await.unwrap(), "ok");
        assert_eq!(NtexHttpTransport::local_pool_count(), 1);
        std::thread::spawn(move || drop(t3)).join().unwrap();

        let t4 = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1)).unwrap();
        let resp = t4.fetch(url, FetchInit { method: "GET".into(), ..FetchInit::default() }).await.unwrap();
        assert_eq!(resp.text().await.unwrap(), "ok");
        assert_eq!(NtexHttpTransport::local_pool_count(), 1, "cross-thread dropped transport must be evicted on next local_worker_env lookup");
        drop(t4);
        assert_eq!(NtexHttpTransport::local_pool_count(), 0);
      });
    })
    .await
    .unwrap();
  }

  #[tokio::test]
  async fn shared_headers_timeout_bounds_multi_addr_and_stale_disconnect_retry() {
    use cordis_http::{FetchInit, HttpTransport, NtexHttpTransport, NtexTransportConfig};
    use std::time::Instant;
    use url::Url;

    let _tls_guard = tls_cache_read_guard().await;
    let req_idx = Arc::new(AtomicUsize::new(0));
    let req_idx_srv = Arc::clone(&req_idx);
    let srv_stale_then_stall = spawn_raw_server(move |mut sock| {
      let idx = Arc::clone(&req_idx_srv);
      async move {
        let mut leftover = Vec::new();
        while read_http_request(&mut sock, &mut leftover).await.is_some() {
          match idx.fetch_add(1, Ordering::SeqCst) {
            0 => {
              let _ = crate::common::write_http_ok(&mut sock, b"warm", true).await;
            }
            1 => {
              // Close idle/in-flight keep-alive socket abruptly to trigger stale-disconnect retry.
              return;
            }
            _ => {
              std::future::pending::<()>().await;
            }
          }
        }
      }
    })
    .await;

    let srv_stall = spawn_raw_server(|mut sock| async move {
      let mut leftover = Vec::new();
      let _ = read_http_request(&mut sock, &mut leftover).await;
      std::future::pending::<()>().await;
    })
    .await;

    let transport = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1)).unwrap();
    let url = Url::parse(&srv_stale_then_stall.url_for("/budget")).unwrap();

    // Warm keep-alive socket on srv_stale_then_stall.
    let warm = transport.fetch(url.clone(), FetchInit { method: "GET".into(), keep_alive: Some(true), pinned_addrs: Some(vec![srv_stale_then_stall.addr()]), ..FetchInit::default() }).await.unwrap();
    assert_eq!(warm.text().await.unwrap(), "warm");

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
    assert_eq!(err.code(), Some(HttpErrorCode::Timeout));
    assert!(elapsed < Duration::from_millis(400), "shared headers_timeout must not reset per retry/address (elapsed={elapsed:?})");
    transport.close();
  }

  #[cfg(feature = "compression")]
  #[tokio::test]
  async fn chunked_compressed_response_with_zero_content_length_decompresses() {
    use crate::common::compression::gzip_bytes;
    use cordis_core::Context;
    use cordis_http::{FetchFuture, FetchInit, Http, HttpConfig, HttpHeaders, HttpResponse, HttpTransport};
    use url::Url;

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
    let ctx = Context::new();
    let http = Http::register_with_transport(&ctx, HttpConfig::default(), Arc::new(ChunkedZeroClTransport(gzip_bytes(payload)))).unwrap();
    let text = http.get("http://example.invalid/cl0-chunked").send().await.unwrap().text().await.unwrap();
    assert_eq!(text, "chunked-despite-zero-content-length");
    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn duration_timeout_helpers_and_aligned_auth_builders() {
    use cordis_http::{HttpConfig, RequestConfig, RetryConfig};

    let _tls_guard = tls_cache_read_guard().await;
    let retry = RetryConfig::new().delay_duration(Duration::from_millis(25)).max_delay_duration(Duration::from_secs(2));
    assert_eq!((retry.delay, retry.max_delay), (Some(25), Some(2000)));

    let hcfg = HttpConfig::new()
      .timeout_duration(Duration::from_secs(3))
      .connect_timeout_duration(Duration::from_millis(250))
      .headers_timeout_duration(Duration::from_secs(1))
      .body_timeout_duration(Duration::from_secs(2))
      .basic_auth("user", Some("pass"));
    assert_eq!((hcfg.timeout, hcfg.connect_timeout, hcfg.headers_timeout, hcfg.body_timeout), (Some(3000), Some(250), Some(1000), Some(2000)));

    let rcfg = RequestConfig::new()
      .timeout_duration(Duration::from_secs(4))
      .connect_timeout_duration(Duration::from_millis(300))
      .headers_timeout_duration(Duration::from_millis(900))
      .body_timeout_duration(Duration::from_secs(5))
      .user_agent("req-cfg-ua")
      .bearer_auth("tok-123");
    assert_eq!((rcfg.config.timeout, rcfg.config.connect_timeout, rcfg.config.headers_timeout, rcfg.config.body_timeout), (Some(4000), Some(300), Some(900), Some(5000)));

    let server = spawn_raw_server(|mut sock| async move {
      let mut leftover = Vec::new();
      if let Some((_, headers, _)) = read_http_request(&mut sock, &mut leftover).await {
        let ua = headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("user-agent")).map(|(_, v)| v.as_str()).unwrap_or("");
        let auth = headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("authorization")).map(|(_, v)| v.as_str()).unwrap_or("");
        let body = format!("{ua}|{auth}");
        let _ = crate::common::write_http_ok(&mut sock, body.as_bytes(), false).await;
      }
    })
    .await;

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
  }
}

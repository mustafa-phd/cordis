use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use cordis_core::Context;
use cordis_http::{AbortController, Http, HttpConfig, HttpErrorCode, RequestConfig, RetryConfig};
use futures_util::StreamExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{Notify, oneshot};

async fn read_request_path(sock: &mut tokio::net::TcpStream) -> Option<String> {
  let mut buf = Vec::new();
  let mut tmp = [0u8; 2048];
  loop {
    let n = sock.read(&mut tmp).await.ok()?;
    if n == 0 {
      return None;
    }
    buf.extend_from_slice(&tmp[..n]);
    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
      let text = String::from_utf8_lossy(&buf);
      let path = text.lines().next().and_then(|l| l.split_whitespace().nth(1)).unwrap_or("/").to_owned();
      return Some(path);
    }
  }
}

#[tokio::test]
async fn overall_timeout_enforced_across_redirect_hops_and_cancelled_on_guard_drop() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();
  let hops_seen = Arc::new(AtomicUsize::new(0));
  let hops_seen_srv = Arc::clone(&hops_seen);
  let stall_hop3 = Arc::new(AtomicBool::new(true));
  let stall_hop3_srv = Arc::clone(&stall_hop3);

  let server = tokio::spawn(async move {
    loop {
      let Ok((mut sock, _)) = listener.accept().await else {
        break;
      };
      let hops = Arc::clone(&hops_seen_srv);
      let stall = Arc::clone(&stall_hop3_srv);
      tokio::spawn(async move {
        let Some(path) = read_request_path(&mut sock).await else {
          return;
        };
        match path.as_str() {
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
      });
    }
  });

  let ctx = Context::new();
  let http = Http::register(&ctx, HttpConfig::default()).unwrap();
  let base = format!("http://{addr}");

  // 1. Redirect chain stalls on hop 3; overall deadline must fire across hops.
  let start = Instant::now();
  let err = http.request(&format!("{base}/hop1"), RequestConfig::new().timeout(160)).await.unwrap_err();
  let elapsed = start.elapsed();
  assert_eq!(err.code(), Some(HttpErrorCode::Timeout));
  assert_eq!(err.timeout_ms(), Some(160));
  assert!(elapsed < Duration::from_millis(400), "overall redirect timeout took too long: {elapsed:?}");
  assert!(hops_seen.load(Ordering::SeqCst) >= 2, "expected at least 2 hops before overall deadline expired");

  // 2. When hop 3 responds without stalling, the full 3-hop chain succeeds.
  stall_hop3.store(false, Ordering::SeqCst);
  let ok_resp = http.request(&format!("{base}/hop1"), RequestConfig::new().timeout(1_500)).await.unwrap();
  assert_eq!(ok_resp.text().await.unwrap(), "done");

  // 3. Guard drop cleanly cancels the deadline timer and unregisters the caller listener.
  let ctrl = AbortController::new();
  let sig = ctrl.signal();
  let resp = http
    .request(&format!("{base}/fast-stream"), RequestConfig { signal: Some(sig.clone()), config: HttpConfig { timeout: Some(80), ..HttpConfig::default() }, ..RequestConfig::default() })
    .await
    .unwrap();
  assert_eq!(sig.listener_count(), 1);
  resp.cancel();
  assert_eq!(sig.listener_count(), 0);
  tokio::task::yield_now().await;
  assert!(!sig.is_aborted());

  server.abort();
}

#[tokio::test]
async fn slow_drip_body_exceeding_overall_body_timeout_fails_promptly() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();
  let chunk_read = Arc::new(Notify::new());
  let chunk_read_srv = Arc::clone(&chunk_read);

  let server = tokio::spawn(async move {
    loop {
      let Ok((mut sock, _)) = listener.accept().await else {
        break;
      };
      let chunk_read = Arc::clone(&chunk_read_srv);
      tokio::spawn(async move {
        let Some(_) = read_request_path(&mut sock).await else {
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
      });
    }
  });

  let ctx = Context::new();
  let http = Http::register(&ctx, HttpConfig::default()).unwrap();

  let start = Instant::now();
  let resp = http.request(&format!("http://{addr}/drip"), RequestConfig::new().body_timeout(150)).await.unwrap();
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
  let elapsed = start.elapsed();
  let err = final_err.expect("slow-drip stream should time out");
  assert_eq!(err.code(), Some(HttpErrorCode::Timeout));
  assert_eq!(err.timeout_ms(), Some(150));
  assert!((1..12).contains(&chunks_read), "expected partial chunks before timeout, got {chunks_read}");
  assert!(elapsed < Duration::from_millis(400), "slow-drip body timeout took too long: {elapsed:?}");

  server.abort();
}

#[tokio::test]
async fn dropping_streaming_response_without_body_timeout_closes_upstream_promptly() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();
  let (eof_tx, eof_rx) = oneshot::channel::<Instant>();
  let eof_tx = Arc::new(tokio::sync::Mutex::new(Some(eof_tx)));

  let server = tokio::spawn(async move {
    let Ok((mut sock, _)) = listener.accept().await else {
      return;
    };
    let Some(_) = read_request_path(&mut sock).await else {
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
            let _ = tx.send(Instant::now());
          }
          break;
        }
        Ok(_) => {}
      }
    }
  });

  let ctx = Context::new();
  let http = Http::register(&ctx, HttpConfig::default()).unwrap();

  let resp = http.request(&format!("http://{addr}/hold"), RequestConfig::new()).await.unwrap();
  assert_eq!(resp.status, 200);
  let dropped_at = Instant::now();
  drop(resp);

  let eof_at = tokio::time::timeout(Duration::from_millis(250), eof_rx).await.expect("upstream socket did not observe EOF within 250ms after dropping HttpResponse").expect("eof channel dropped");
  let close_delay = eof_at.saturating_duration_since(dropped_at);
  assert!(close_delay < Duration::from_millis(250), "upstream EOF took too long: {close_delay:?}");

  server.abort();
}

#[tokio::test]
async fn retry_after_clamped_to_max_delay_and_edge_cases() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();
  let attempts = Arc::new(AtomicUsize::new(0));
  let attempts_srv = Arc::clone(&attempts);

  let server = tokio::spawn(async move {
    loop {
      let Ok((mut sock, _)) = listener.accept().await else {
        break;
      };
      let cnt = Arc::clone(&attempts_srv);
      tokio::spawn(async move {
        let Some(path) = read_request_path(&mut sock).await else {
          return;
        };
        let n = cnt.fetch_add(1, Ordering::SeqCst);
        let resp = if n.is_multiple_of(2) {
          let ra = match path.as_str() {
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
      });
    }
  });

  let ctx = Context::new();
  let http = Http::register(
    &ctx,
    HttpConfig {
      timeout: Some(500),
      allow_loopback: Some(true),
      retry: Some(RetryConfig { max_retries: Some(1), delay: Some(10), max_delay: Some(60), backoff_factor: Some(1.0), jitter: Some(false), ..RetryConfig::default() }),
      ..HttpConfig::default()
    },
  )
  .unwrap();

  for path in ["/huge-secs", "/u64-max", "/far-future", "/zero", "/past-date"] {
    let start = Instant::now();
    let resp = tokio::time::timeout(Duration::from_millis(600), http.get(format!("http://{addr}{path}")).send()).await.expect("retry request hung past timeout").expect("clamped retry should succeed");
    assert_eq!(resp.status, 200);
    assert_eq!(resp.text().await.unwrap(), "ok");
    assert!(start.elapsed() < Duration::from_millis(350), "clamped retry for {path} took too long: {:?}", start.elapsed());
  }

  // Edge case: max_delay = 0 clamps Retry-After cleanly to Duration::ZERO.
  let zero_max_http = http.extend(HttpConfig {
    retry: Some(RetryConfig { max_retries: Some(1), delay: Some(0), max_delay: Some(0), backoff_factor: Some(1.0), jitter: Some(false), ..RetryConfig::default() }),
    ..HttpConfig::default()
  });
  let start = Instant::now();
  let resp = zero_max_http.get(format!("http://{addr}/huge-secs")).send().await.unwrap();
  assert_eq!(resp.text().await.unwrap(), "ok");
  assert!(start.elapsed() < Duration::from_millis(200));

  server.abort();
}

#[tokio::test]
async fn overall_timeout_enforced_across_retry_loop_and_backoff_sleep() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();
  let attempts = Arc::new(AtomicUsize::new(0));
  let attempts_srv = Arc::clone(&attempts);

  let server = tokio::spawn(async move {
    loop {
      let Ok((mut sock, _)) = listener.accept().await else {
        break;
      };
      let cnt = Arc::clone(&attempts_srv);
      tokio::spawn(async move {
        let Some(_) = read_request_path(&mut sock).await else {
          return;
        };
        cnt.fetch_add(1, Ordering::SeqCst);
        let _ = sock.write_all(b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 86400\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
      });
    }
  });

  let ctx = Context::new();
  let http = Http::register(
    &ctx,
    HttpConfig {
      timeout: Some(180),
      allow_loopback: Some(true),
      retry: Some(RetryConfig { max_retries: Some(3), delay: Some(120), max_delay: Some(500), backoff_factor: Some(1.0), jitter: Some(false), ..RetryConfig::default() }),
      ..HttpConfig::default()
    },
  )
  .unwrap();

  let start = Instant::now();
  let err = tokio::time::timeout(Duration::from_millis(800), http.get(format!("http://{addr}/always-503")).send()).await.expect("overall retry deadline hung").unwrap_err();
  let elapsed = start.elapsed();
  assert_eq!(err.code(), Some(HttpErrorCode::Timeout));
  assert_eq!(err.timeout_ms(), Some(180));
  assert!(elapsed < Duration::from_millis(400), "overall retry timeout took too long: {elapsed:?}");
  assert_eq!(attempts.load(Ordering::SeqCst), 1, "should time out during first clamped 500ms retry sleep before attempt 2");

  server.abort();
}

#[cfg(feature = "compression")]
mod compression_tests {
  use super::*;
  use flate2::Compression;
  use flate2::write::{DeflateEncoder, GzEncoder, ZlibEncoder};
  use std::io::Write;

  fn gzip_bytes(data: &[u8]) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
  }

  fn zlib_bytes(data: &[u8]) -> Vec<u8> {
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
  }

  fn raw_deflate_bytes(data: &[u8]) -> Vec<u8> {
    let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
  }

  fn brotli_bytes(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    {
      let mut enc = brotli::CompressorWriter::new(&mut out, 4096, 4, 22);
      enc.write_all(data).unwrap();
    }
    out
  }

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
    let _tls_guard = crate::common::tls_cache_read_guard().await;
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

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let (gz_s, zl_s, raw_s, br_s, stacked_s, bomb_s) = (Arc::new(gz), Arc::new(zl), Arc::new(raw), Arc::new(br), Arc::new(stacked), Arc::new(bomb));

    let server = tokio::spawn(async move {
      loop {
        let Ok((mut sock, _)) = listener.accept().await else {
          break;
        };
        let (gz_c, zl_c, raw_c, br_c, stacked_c, bomb_c) = (Arc::clone(&gz_s), Arc::clone(&zl_s), Arc::clone(&raw_s), Arc::clone(&br_s), Arc::clone(&stacked_s), Arc::clone(&bomb_s));
        tokio::spawn(async move {
          let Some(path) = read_request_path(&mut sock).await else {
            return;
          };
          let (encoding, body): (&str, &[u8]) = match path.as_str() {
            "/gzip" => ("gzip", &gz_c),
            "/deflate-zlib" => ("deflate", &zl_c),
            "/deflate-raw" => ("deflate", &raw_c),
            "/br" => ("br", &br_c),
            "/stacked" => ("gzip, br", &stacked_c),
            "/bomb" => ("gzip", &bomb_c),
            _ => {
              let _ = sock.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n").await;
              return;
            }
          };
          let head = format!("HTTP/1.1 200 OK\r\nContent-Encoding: {encoding}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
          let _ = sock.write_all(head.as_bytes()).await;
          let _ = sock.write_all(body).await;
          let _ = sock.flush().await;
        });
      }
    });

    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();
    let base = format!("http://{addr}");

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
      let resp = http.request(&format!("{base}{path}"), RequestConfig::new()).await.unwrap();
      let got = resp.bytes().await.unwrap();
      assert_eq!(got.as_ref(), plain.as_slice(), "mismatch for {path}");
    }
    let ticks_during = ticks.load(Ordering::SeqCst);
    stop.store(true, Ordering::SeqCst);
    ticker.await.unwrap();
    assert!(ticks_during > 0, "expected concurrent task to make progress during decompression");

    // Verify decompression-bomb ratio limit is still enforced.
    let bomb_resp = http.request(&format!("{base}/bomb"), RequestConfig::new().max_decompression_ratio(10)).await.unwrap();
    let bomb_err = bomb_resp.bytes().await.unwrap_err();
    assert_eq!(bomb_err.code(), Some(HttpErrorCode::DecodeError));

    // Verify clean cancellation when dropping a large streaming compressed response early.
    let drop_resp = http.request(&format!("{base}/stacked"), RequestConfig::new()).await.unwrap();
    let mut st = drop_resp.stream();
    let first = st.next().await.unwrap().unwrap();
    assert!(!first.is_empty());
    drop(st);

    server.abort();
  }
}

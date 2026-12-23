use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use cordis_core::Context;
use cordis_http::{DEFAULT_MAX_BODY_BYTES, Http, HttpConfig, HttpErrorCode, RequestConfig, RetryConfig};
use tokio::io::AsyncWriteExt;

use crate::harness::{read_http_request_head, spawn_raw_server};

// ============================================================================
// 1. Consumer-Layer Body & SSE Limits
// ============================================================================

#[test]
fn config_limits_defaults_merge_and_disable() {
  let default_cfg = HttpConfig::default();
  assert_eq!(default_cfg.effective_max_body_bytes(), Some(DEFAULT_MAX_BODY_BYTES));

  let merged = HttpConfig::merge_all(&[
    HttpConfig { max_body_bytes: Some(1024), ..Default::default() },
    HttpConfig {
      max_body_bytes: Some(0), // disable body limit
      ..Default::default()
    },
  ]);
  assert_eq!(merged.max_body_bytes, Some(0));
  assert_eq!(merged.effective_max_body_bytes(), None);
}

#[tokio::test]
async fn consumer_body_limit_rejects_oversized_content_length_and_chunked_without_retrying() {
  let attempts = Arc::new(AtomicUsize::new(0));
  let attempts_srv = Arc::clone(&attempts);

  let (base, server) = spawn_raw_server(move |mut socket| {
    let attempts_srv = Arc::clone(&attempts_srv);
    async move {
      let head = read_http_request_head(&mut socket).await;
      attempts_srv.fetch_add(1, Ordering::SeqCst);
      if head.starts_with("GET /cl ") {
        let payload = vec![b'a'; 256];
        let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", payload.len());
        let _ = socket.write_all(resp.as_bytes()).await;
        let _ = socket.write_all(&payload).await;
      } else {
        // Chunked response with no Content-Length, streaming chunks exceeding 64 bytes
        let resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
        let _ = socket.write_all(resp.as_bytes()).await;
        for _ in 0..10 {
          let _ = socket.write_all(b"20\r\n0123456789abcdef0123456789abcdef\r\n").await;
        }
        let _ = socket.write_all(b"0\r\n\r\n").await;
      }
      let _ = socket.shutdown().await;
    }
  })
  .await;

  let ctx = Context::new();
  let http =
    Http::register(&ctx, HttpConfig { base_url: Some(base), max_body_bytes: Some(64), retry: Some(RetryConfig { max_retries: Some(3), delay: Some(1), ..Default::default() }), ..Default::default() })
      .unwrap();

  // 1. Content-Length oversized rejected via bytes(), text(), json(), json_bytes()
  let err = http.request("/cl", RequestConfig::default()).await.unwrap().bytes().await.unwrap_err();
  assert_eq!(err.code(), Some(HttpErrorCode::DecodeError));

  let err = http.request("/cl", RequestConfig::default()).await.unwrap().text().await.unwrap_err();
  assert_eq!(err.code(), Some(HttpErrorCode::DecodeError));

  let err = http.request("/cl", RequestConfig::default()).await.unwrap().json::<serde_json::Value>().await.unwrap_err();
  assert_eq!(err.code(), Some(HttpErrorCode::DecodeError));

  let err = http.request("/cl", RequestConfig::default()).await.unwrap().json_bytes().await.unwrap_err();
  assert_eq!(err.code(), Some(HttpErrorCode::DecodeError));

  // 2. Chunked response without Content-Length rejected mid-stream
  let err = http.request("/chunked", RequestConfig::default()).await.unwrap().text().await.unwrap_err();
  assert_eq!(err.code(), Some(HttpErrorCode::DecodeError));

  // Exactly 5 requests total (zero retries triggered)
  assert_eq!(attempts.load(Ordering::SeqCst), 5);

  // 3. Per-request override Some(0) disables the limit and succeeds
  let full = http.request("/cl", RequestConfig::new().max_body_bytes(0)).await.unwrap().bytes().await.unwrap();
  assert_eq!(full.len(), 256);

  // 4. Http::extend overrides the limit
  let extended = http.extend(HttpConfig { max_body_bytes: Some(512), ..Default::default() });
  let full = extended.request("/cl", RequestConfig::default()).await.unwrap().bytes().await.unwrap();
  assert_eq!(full.len(), 256);

  server.abort();
}

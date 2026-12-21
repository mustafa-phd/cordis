use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::Bytes;
use cordis_core::Context;
use cordis_http::{
    DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_SSE_EVENT_BYTES, Http, HttpConfig, HttpErrorCode,
    RequestConfig, RetryConfig, parse_event_stream_with_limit,
};
use futures_util::stream::{self, StreamExt};
use tokio::io::AsyncWriteExt;

use crate::harness::{read_http_request_head, spawn_raw_server};

// ============================================================================
// 1. Consumer-Layer Body & SSE Limits + Uncapped Forward-Proxy Streaming
// ============================================================================

#[test]
fn config_limits_defaults_merge_and_disable() {
    let default_cfg = HttpConfig::default();
    assert_eq!(
        default_cfg.effective_max_body_bytes(),
        Some(DEFAULT_MAX_BODY_BYTES)
    );
    assert_eq!(
        default_cfg.effective_max_sse_event_bytes(),
        Some(DEFAULT_MAX_SSE_EVENT_BYTES)
    );

    let merged = HttpConfig::merge_all(&[
        HttpConfig {
            max_body_bytes: Some(1024),
            max_sse_event_bytes: Some(2048),
            ..Default::default()
        },
        HttpConfig {
            max_body_bytes: Some(0), // disable body limit
            ..Default::default()
        },
    ]);
    assert_eq!(merged.max_body_bytes, Some(0));
    assert_eq!(merged.effective_max_body_bytes(), None);
    assert_eq!(merged.effective_max_sse_event_bytes(), Some(2048));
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
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    payload.len()
                );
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
    let http = Http::register(
        &ctx,
        HttpConfig {
            base_url: Some(base),
            max_body_bytes: Some(64),
            retry: Some(RetryConfig {
                max_retries: Some(3),
                delay: Some(1),
                ..Default::default()
            }),
            ..Default::default()
        },
    )
    .unwrap();

    // 1. Content-Length oversized rejected via bytes(), text(), json(), json_bytes()
    let err = http
        .request("/cl", RequestConfig::default())
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::DecodeError));

    let err = http
        .request("/cl", RequestConfig::default())
        .await
        .unwrap()
        .text()
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::DecodeError));

    let err = http
        .request("/cl", RequestConfig::default())
        .await
        .unwrap()
        .json::<serde_json::Value>()
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::DecodeError));

    let err = http
        .request("/cl", RequestConfig::default())
        .await
        .unwrap()
        .json_bytes()
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::DecodeError));

    // 2. Chunked response without Content-Length rejected mid-stream
    let err = http
        .request("/chunked", RequestConfig::default())
        .await
        .unwrap()
        .text()
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::DecodeError));

    // Exactly 5 requests total (zero retries triggered)
    assert_eq!(attempts.load(Ordering::SeqCst), 5);

    // 3. Per-request override Some(0) disables the limit and succeeds
    let full = http
        .request("/cl", RequestConfig::new().max_body_bytes(0))
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    assert_eq!(full.len(), 256);

    // 4. Http::extend overrides the limit
    let extended = http.extend(HttpConfig {
        max_body_bytes: Some(512),
        ..Default::default()
    });
    let full = extended
        .request("/cl", RequestConfig::default())
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    assert_eq!(full.len(), 256);

    server.abort();
}

#[tokio::test]
async fn sse_parser_enforces_max_event_bytes_across_all_fields() {
    // 1. Oversized unterminated line (pending_line)
    let mut s = parse_event_stream_with_limit(
        stream::iter(vec![Ok(Bytes::from(format!("data: {}", "x".repeat(64))))]),
        Some(32),
    );
    let err = s.next().await.unwrap().unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::DecodeError));
    assert!(s.next().await.is_none());

    // 2. Oversized multi-line data buffer
    let mut s = parse_event_stream_with_limit(
        stream::iter(vec![
            Ok(Bytes::from_static(b"data: 1234567890123456\n")),
            Ok(Bytes::from_static(b"data: 12345678901234567890\n")),
        ]),
        Some(32),
    );
    let err = s.next().await.unwrap().unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::DecodeError));
    assert!(s.next().await.is_none());

    // 3. Oversized event name
    let mut s = parse_event_stream_with_limit(
        stream::iter(vec![Ok(Bytes::from_static(
            b"event: very-long-event-name-exceeding-limit\n",
        ))]),
        Some(16),
    );
    let err = s.next().await.unwrap().unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::DecodeError));
    assert!(s.next().await.is_none());

    // 4. Oversized id field
    let mut s = parse_event_stream_with_limit(
        stream::iter(vec![Ok(Bytes::from_static(
            b"id: very-long-event-id-exceeding-limit\n",
        ))]),
        Some(16),
    );
    let err = s.next().await.unwrap().unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::DecodeError));
    assert!(s.next().await.is_none());

    // 5. Limit disabled (None) allows large events
    let mut s = parse_event_stream_with_limit(
        stream::iter(vec![Ok(Bytes::from(format!(
            "data: {}\n\n",
            "a".repeat(2048)
        )))]),
        None,
    );
    let ev = s.next().await.unwrap().unwrap();
    assert_eq!(ev.data.len(), 2048);
}

#[tokio::test]
async fn sse_stream_terminates_on_oversized_event_error() {
    let (base, server) = spawn_raw_server(|mut socket| async move {
        let _ = read_http_request_head(&mut socket).await;
        let header =
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n";
        let _ = socket.write_all(header.as_bytes()).await;
        let _ = socket.write_all(b"data: ok\n\n").await;
        let big = format!("data: {}\n\n", "z".repeat(256));
        let _ = socket.write_all(big.as_bytes()).await;
        let _ = socket.write_all(b"data: after\n\n").await;
        let _ = socket.shutdown().await;
    })
    .await;

    let ctx = Context::new();
    let http = Http::register(
        &ctx,
        HttpConfig {
            base_url: Some(base),
            max_sse_event_bytes: Some(64),
            ..Default::default()
        },
    )
    .unwrap();

    let mut stream = http
        .request("/sse", RequestConfig::default())
        .await
        .unwrap()
        .event_stream();
    let first = stream.next().await.unwrap().unwrap();
    assert_eq!(first.data, "ok");

    let second = stream.next().await.unwrap().unwrap_err();
    assert_eq!(second.code(), Some(HttpErrorCode::DecodeError));

    // Stream must terminate immediately after overflow error
    assert!(stream.next().await.is_none());

    server.abort();
}

#[tokio::test]
async fn forward_proxy_streams_over_16mib_raw_and_sse_without_truncation() {
    // 17 MiB > old 16 MiB transport cap
    const LARGE_LEN: usize = 17 * 1024 * 1024;
    const CHUNK_SIZE: usize = 256 * 1024;

    let (proxy_url, proxy_server) = spawn_raw_server(|mut socket| async move {
        let head = read_http_request_head(&mut socket).await;
        if head.contains("/large-cl") {
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {LARGE_LEN}\r\nConnection: close\r\n\r\n"
            );
            let _ = socket.write_all(header.as_bytes()).await;
            let block = vec![b'B'; CHUNK_SIZE];
            let mut remaining = LARGE_LEN;
            while remaining > 0 {
                let n = remaining.min(block.len());
                if socket.write_all(&block[..n]).await.is_err() {
                    break;
                }
                remaining -= n;
            }
        } else if head.contains("/large-chunked") {
            let header = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
            let _ = socket.write_all(header.as_bytes()).await;
            let block = vec![b'C'; CHUNK_SIZE];
            let chunk_prefix = format!("{:x}\r\n", block.len());
            let mut remaining = LARGE_LEN;
            while remaining > 0 {
                let n = remaining.min(block.len());
                let prefix = if n == block.len() {
                    chunk_prefix.clone()
                } else {
                    format!("{n:x}\r\n")
                };
                if socket.write_all(prefix.as_bytes()).await.is_err()
                    || socket.write_all(&block[..n]).await.is_err()
                    || socket.write_all(b"\r\n").await.is_err()
                {
                    break;
                }
                remaining -= n;
            }
            let _ = socket.write_all(b"0\r\n\r\n").await;
        } else if head.contains("/large-sse") {
            let header = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
            let _ = socket.write_all(header.as_bytes()).await;
            // Send 1800 events of ~10 KiB each (~18 MiB cumulative, each well under 1 MiB limit)
            let event_payload = format!("data: {}\n\n", "s".repeat(10 * 1024));
            let chunk_header = format!("{:x}\r\n", event_payload.len());
            for _ in 0..1800 {
                if socket.write_all(chunk_header.as_bytes()).await.is_err()
                    || socket.write_all(event_payload.as_bytes()).await.is_err()
                    || socket.write_all(b"\r\n").await.is_err()
                {
                    break;
                }
            }
            let _ = socket.write_all(b"0\r\n\r\n").await;
        }
        let _ = socket.shutdown().await;
    })
    .await;

    let ctx = Context::new();
    let http = Http::register(
        &ctx,
        HttpConfig {
            proxy_agent: Some(proxy_url),
            timeout: Some(30_000),
            ..Default::default()
        },
    )
    .unwrap();

    // 1. Raw .stream() > 16 MiB over forward proxy (Content-Length)
    let resp = http
        .request("http://example.test/large-cl", RequestConfig::default())
        .await
        .unwrap();
    let mut stream = resp.stream();
    let mut total = 0usize;
    while let Some(chunk) = stream.next().await {
        total += chunk.unwrap().len();
    }
    assert_eq!(total, LARGE_LEN);

    // 2. Raw .stream() > 16 MiB over forward proxy (Chunked)
    let resp = http
        .request(
            "http://example.test/large-chunked",
            RequestConfig::default(),
        )
        .await
        .unwrap();
    let mut stream = resp.stream();
    let mut total = 0usize;
    while let Some(chunk) = stream.next().await {
        total += chunk.unwrap().len();
    }
    assert_eq!(total, LARGE_LEN);

    // 3. Cumulative > 16 MiB SSE stream over forward proxy
    let resp = http
        .request("http://example.test/large-sse", RequestConfig::default())
        .await
        .unwrap();
    let mut sse = resp.event_stream();
    let mut count = 0usize;
    let mut total_data = 0usize;
    while let Some(ev) = sse.next().await {
        let ev = ev.unwrap();
        count += 1;
        total_data += ev.data.len();
    }
    assert_eq!(count, 1800);
    assert_eq!(total_data, 1800 * 10 * 1024);

    proxy_server.abort();
}

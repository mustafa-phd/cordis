#![forbid(unsafe_code)]
#![cfg(not(target_arch = "wasm32"))]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::Bytes;
use cordis_core::Context;
use cordis_http::{
    CookieStore, DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_SSE_EVENT_BYTES, Http, HttpConfig,
    HttpErrorCode, HttpTlsConfig, MemoryCookieJar, MultipartForm, MultipartPart, RedirectMode,
    RequestBody, RequestConfig, RetryConfig, from_postcard_bytes, parse_event_stream_with_limit,
    to_postcard_bytes, validate_http_config,
};
use futures_util::stream::{self, StreamExt};
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;

/// Spawns a lightweight local HTTP/1.1 test server that reads full request bodies
/// (supporting both `Content-Length` and `Transfer-Encoding: chunked`) and passes
/// `(method, path, headers, body)` to `handler`.
async fn spawn_http_server<F, Fut>(handler: F) -> (String, tokio::task::JoinHandle<()>)
where
    F: Fn(String, String, BTreeMap<String, String>, Vec<u8>) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = (u16, Vec<(String, String)>, Vec<u8>)> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handler = Arc::new(handler);

    let task = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let handler = Arc::clone(&handler);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 8192];
                let header_end = loop {
                    match socket.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            buf.extend_from_slice(&tmp[..n]);
                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                break pos;
                            }
                        }
                    }
                };
                let header_text = String::from_utf8_lossy(&buf[..header_end]).to_string();
                let mut lines = header_text.split("\r\n");
                let request_line = lines.next().unwrap_or("");
                let mut parts = request_line.split_whitespace();
                let method = parts.next().unwrap_or("GET").to_string();
                let path = parts.next().unwrap_or("/").to_string();
                let mut headers = BTreeMap::new();
                for line in lines {
                    if let Some((k, v)) = line.split_once(':') {
                        headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                    }
                }

                let is_chunked = headers
                    .get("transfer-encoding")
                    .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));

                let mut body = Vec::new();
                let mut remainder = buf[(header_end + 4)..].to_vec();
                if is_chunked {
                    // Decode HTTP/1.1 chunked request body
                    loop {
                        while !remainder.windows(2).any(|w| w == b"\r\n") {
                            match socket.read(&mut tmp).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) => remainder.extend_from_slice(&tmp[..n]),
                            }
                        }
                        let crlf = remainder.windows(2).position(|w| w == b"\r\n").unwrap();
                        let size_str = std::str::from_utf8(&remainder[..crlf])
                            .unwrap_or("0")
                            .split(';')
                            .next()
                            .unwrap_or("0")
                            .trim();
                        let chunk_size = usize::from_str_radix(size_str, 16).unwrap_or(0);
                        remainder.drain(..(crlf + 2));
                        if chunk_size == 0 {
                            break;
                        }
                        while remainder.len() < chunk_size + 2 {
                            match socket.read(&mut tmp).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) => remainder.extend_from_slice(&tmp[..n]),
                            }
                        }
                        body.extend_from_slice(&remainder[..chunk_size]);
                        remainder.drain(..(chunk_size + 2));
                    }
                } else {
                    let content_length: usize = headers
                        .get("content-length")
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0);
                    body = remainder;
                    while body.len() < content_length {
                        match socket.read(&mut tmp).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => body.extend_from_slice(&tmp[..n]),
                        }
                    }
                    body.truncate(content_length);
                }

                let (status, resp_headers, resp_body) = handler(method, path, headers, body).await;
                let reason = match status {
                    200 => "OK",
                    201 => "Created",
                    204 => "No Content",
                    301 => "Moved Permanently",
                    302 => "Found",
                    303 => "See Other",
                    307 => "Temporary Redirect",
                    308 => "Permanent Redirect",
                    400 => "Bad Request",
                    404 => "Not Found",
                    500 => "Internal Server Error",
                    503 => "Service Unavailable",
                    _ => "OK",
                };
                let mut out = format!("HTTP/1.1 {status} {reason}\r\n");
                let mut has_cl = false;
                for (k, v) in &resp_headers {
                    if k.eq_ignore_ascii_case("content-length") {
                        has_cl = true;
                    }
                    out.push_str(&format!("{k}: {v}\r\n"));
                }
                if !has_cl {
                    out.push_str(&format!("Content-Length: {}\r\n", resp_body.len()));
                }
                out.push_str("Connection: close\r\n\r\n");
                let _ = socket.write_all(out.as_bytes()).await;
                let _ = socket.write_all(&resp_body).await;
                let _ = socket.shutdown().await;
            });
        }
    });

    (format!("http://127.0.0.1:{}", addr.port()), task)
}

/// Spawns a raw HTTP/1.1 server that writes a custom response stream per connection.
async fn spawn_raw_server<F, Fut>(handler: F) -> (String, tokio::task::JoinHandle<()>)
where
    F: Fn(tokio::net::TcpStream) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handler = Arc::new(handler);

    let task = tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                break;
            };
            let handler = Arc::clone(&handler);
            tokio::spawn(async move {
                handler(socket).await;
            });
        }
    });

    (format!("http://127.0.0.1:{}", addr.port()), task)
}

async fn read_http_request_head(socket: &mut tokio::net::TcpStream) -> String {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        match socket.read(&mut tmp).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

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

// ============================================================================
// 2. Streaming MultipartForm & URL-Encoded RequestBody::form Builders
// ============================================================================

#[derive(Serialize)]
struct LoginForm {
    username: String,
    count: u32,
    remember: bool,
    optional_none: Option<String>,
    optional_some: Option<String>,
}

#[test]
fn request_body_form_encodes_structs_maps_and_pairs() {
    let body = RequestBody::form(&LoginForm {
        username: "alice smith".into(),
        count: 42,
        remember: true,
        optional_none: None,
        optional_some: Some("a&b=c".into()),
    })
    .unwrap();
    assert_eq!(
        body.default_content_type(),
        Some("application/x-www-form-urlencoded")
    );
    let extract_form = |b: RequestBody| match b {
        RequestBody::Bytes { data, .. } => String::from_utf8(data.to_vec()).unwrap(),
        other => panic!("expected RequestBody::Bytes, got {other:?}"),
    };

    assert_eq!(
        extract_form(body),
        "username=alice+smith&count=42&remember=true&optional_some=a%26b%3Dc"
    );

    let mut map = BTreeMap::new();
    map.insert("alpha", "1");
    map.insert("beta", "two words");
    let map_body = RequestBody::form(&map).unwrap();
    assert_eq!(extract_form(map_body), "alpha=1&beta=two+words");

    let pairs_body = RequestBody::form(&[("k", "v1"), ("k", "v2")]).unwrap();
    assert_eq!(extract_form(pairs_body), "k=v1&k=v2");

    let pairs_helper = RequestBody::form_pairs([("x", "hello world"), ("y", "1+2")]);
    assert_eq!(extract_form(pairs_helper), "x=hello+world&y=1%2B2");
}

#[tokio::test]
async fn multipart_file_streaming_form_headers_and_non_retryable() {
    let attempts = Arc::new(AtomicUsize::new(0));
    let attempts_srv = Arc::clone(&attempts);

    let (base, server) = spawn_http_server(move |_method, path, headers, body| {
        let attempts_srv = Arc::clone(&attempts_srv);
        async move {
            attempts_srv.fetch_add(1, Ordering::SeqCst);
            if path == "/fail-503" {
                return (503, vec![], b"unavailable".to_vec());
            }
            let ct = headers.get("content-type").cloned().unwrap_or_default();
            let resp = serde_json::json!({
                "content_type": ct,
                "body_len": body.len(),
                "body_text": String::from_utf8_lossy(&body),
            });
            (
                200,
                vec![("Content-Type".into(), "application/json".into())],
                serde_json::to_vec(&resp).unwrap(),
            )
        }
    })
    .await;

    let ctx = Context::new();
    let http = Http::register(
        &ctx,
        HttpConfig {
            base_url: Some(base),
            retry: Some(RetryConfig {
                max_retries: Some(2),
                delay: Some(1),
                ..Default::default()
            }),
            ..Default::default()
        },
    )
    .unwrap();

    // 1. Create a 2 MiB temp file and stream it via MultipartForm::file
    let tmp_path = std::env::temp_dir().join(format!(
        "cordis_http_wave1_upload_{}.bin",
        std::process::id()
    ));
    let file_size = 2 * 1024 * 1024;
    tokio::fs::write(&tmp_path, vec![b'F'; file_size])
        .await
        .unwrap();

    let form = MultipartForm::new()
        .text("note", "line1\nline2")
        .part(
            "badct",
            MultipartPart::bytes(Bytes::from_static(b"raw"))
                .file_name("a\"b\r\nc.bin")
                .content_type("text/plain\r\nX-Injected: yes"),
        )
        .file("upload", &tmp_path)
        .await
        .unwrap();
    let boundary = form.boundary().to_string();

    let body = RequestBody::from(form);
    assert!(body.is_stream());
    assert_eq!(
        body.default_content_type(),
        Some(format!("multipart/form-data; boundary={boundary}").as_str())
    );

    let resp: serde_json::Value = http
        .request("/upload", RequestConfig::new().method("POST").body(body))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let _ = tokio::fs::remove_file(&tmp_path).await;

    assert_eq!(
        resp["content_type"].as_str().unwrap(),
        format!("multipart/form-data; boundary={boundary}")
    );
    let body_text = resp["body_text"].as_str().unwrap();
    assert!(body_text.len() > file_size);
    // Linefeeds normalized in text part
    assert!(body_text.contains("line1\r\nline2"));
    // Filename RFC 7578 escaped
    assert!(body_text.contains("filename=\"a%22b%0D%0Ac.bin\""));
    // Sanitized Content-Type falls back to application/octet-stream (no CRLF injection)
    assert!(body_text.contains("Content-Type: application/octet-stream\r\n"));
    assert!(!body_text.contains("X-Injected"));

    // 2. Explicit Content-Type header is NOT overridden by RequestBody::form
    let resp: serde_json::Value = http
        .request(
            "/form",
            RequestConfig::new()
                .method("POST")
                .header("Content-Type", "application/x-custom-form")
                .form(&[("a", "1")])
                .unwrap(),
        )
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        resp["content_type"].as_str().unwrap(),
        "application/x-custom-form"
    );
    assert_eq!(resp["body_text"].as_str().unwrap(), "a=1");

    // 3. Streaming multipart body is NOT retried on 503
    let before = attempts.load(Ordering::SeqCst);
    let stream_form = MultipartForm::new().part(
        "s",
        MultipartPart::stream(stream::iter(vec![Ok(Bytes::from_static(b"hello"))])),
    );
    let resp = http
        .request(
            "/fail-503",
            RequestConfig::new().method("POST").multipart(stream_form),
        )
        .await
        .unwrap();
    assert_eq!(resp.status, 503);
    assert_eq!(attempts.load(Ordering::SeqCst), before + 1);

    server.abort();
}

// ============================================================================
// 3. Automatic RFC 6265 CookieStore & Domain-Indexed MemoryCookieJar
// ============================================================================

#[tokio::test]
async fn cookie_jar_persists_across_redirects_and_strips_cross_origin() {
    // Origin A: sets cookie on 302 -> /step2, checks cookie on /step2 -> 307 to /step3,
    // and also has /cross-origin redirecting to Origin B.
    let (origin_b_ip, server_b) = spawn_http_server(|_method, path, headers, _body| async move {
        let cookie = headers.get("cookie").cloned().unwrap_or_default();
        if path == "/seed-b" {
            return (
                200,
                vec![("Set-Cookie".into(), "b_tok=from_b; Path=/".into())],
                b"seeded".to_vec(),
            );
        }
        let body = serde_json::json!({ "origin": "B", "cookie": cookie });
        (
            200,
            vec![("Content-Type".into(), "application/json".into())],
            serde_json::to_vec(&body).unwrap(),
        )
    })
    .await;
    // Use `localhost` for Origin B so it has a distinct RFC 6265 host from `127.0.0.1`
    let origin_b = origin_b_ip.replace("127.0.0.1", "localhost");

    let origin_b_for_a = origin_b.clone();
    let (origin_a, server_a) = spawn_http_server(move |_method, path, headers, _body| {
        let origin_b_for_a = origin_b_for_a.clone();
        async move {
            let cookie = headers.get("cookie").cloned().unwrap_or_default();
            match path.as_str() {
                "/start" => (
                    302,
                    vec![
                        ("Location".into(), "/step2".into()),
                        ("Set-Cookie".into(), "a_sess=111; Path=/".into()),
                    ],
                    vec![],
                ),
                "/step2" => (
                    307,
                    vec![
                        ("Location".into(), "/final".into()),
                        ("Set-Cookie".into(), "a_step=222; Path=/".into()),
                    ],
                    vec![],
                ),
                "/final" => {
                    let body = serde_json::json!({ "origin": "A", "cookie": cookie });
                    (
                        200,
                        vec![("Content-Type".into(), "application/json".into())],
                        serde_json::to_vec(&body).unwrap(),
                    )
                }
                "/cross-origin" => (
                    302,
                    vec![
                        ("Location".into(), format!("{origin_b_for_a}/landing")),
                        ("Set-Cookie".into(), "a_secret=stay_on_a; Path=/".into()),
                    ],
                    vec![],
                ),
                "/manual-cookie" => (
                    302,
                    vec![
                        ("Location".into(), "/final".into()),
                        ("Set-Cookie".into(), "manual_c=ok; Path=/".into()),
                    ],
                    vec![],
                ),
                _ => (404, vec![], vec![]),
            }
        }
    })
    .await;

    let jar = Arc::new(MemoryCookieJar::new());
    let ctx = Context::new();
    let http = Http::register(
        &ctx,
        HttpConfig {
            cookie_store: Some(jar.clone()),
            ..Default::default()
        },
    )
    .unwrap();

    // 1. Multi-hop redirect chain accumulates Set-Cookie on each hop
    let resp: serde_json::Value = http
        .request(&format!("{origin_a}/start"), RequestConfig::default())
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let cookie_hdr = resp["cookie"].as_str().unwrap();
    assert!(cookie_hdr.contains("a_sess=111"));
    assert!(cookie_hdr.contains("a_step=222"));

    // 2. Explicit caller Cookie header is respected on initial request (not overwritten by jar)
    let resp: serde_json::Value = http
        .request(
            &format!("{origin_a}/final"),
            RequestConfig::new().header("Cookie", "explicit=yes"),
        )
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(resp["cookie"].as_str().unwrap(), "explicit=yes");

    // 3. Seed Origin B, then follow cross-origin redirect from A -> B with explicit Cookie on A.
    //    Origin B must NOT receive A's cookies or the explicit caller cookie, ONLY B's jar cookie!
    let _ = http
        .request(&format!("{origin_b}/seed-b"), RequestConfig::default())
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let resp: serde_json::Value = http
        .request(
            &format!("{origin_a}/cross-origin"),
            RequestConfig::new().header("Cookie", "caller_secret=nope"),
        )
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(resp["origin"].as_str().unwrap(), "B");
    assert_eq!(resp["cookie"].as_str().unwrap(), "b_tok=from_b");

    // 4. RedirectMode::Manual still persists Set-Cookie headers
    let manual_resp = http
        .request(
            &format!("{origin_a}/manual-cookie"),
            RequestConfig::new().redirect(RedirectMode::Manual),
        )
        .await
        .unwrap();
    assert_eq!(manual_resp.status, 302);
    let url_a = Url::parse(&format!("{origin_a}/final")).unwrap();
    let header_a = jar.cookie_header_for_url(&url_a).unwrap();
    assert!(header_a.contains("manual_c=ok"));

    // 5. Custom CookieStore via RequestConfig override
    struct StaticCookieStore;
    impl CookieStore for StaticCookieStore {
        fn cookie_header_for_url(&self, _url: &Url) -> Option<String> {
            Some("custom_store=42".to_string())
        }
        fn store_response_cookies(&self, _url: &Url, _set_cookie_headers: &[String]) {}
    }

    let resp: serde_json::Value = http
        .request(
            &format!("{origin_a}/final"),
            RequestConfig::new().cookie_store(Arc::new(StaticCookieStore)),
        )
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(resp["cookie"].as_str().unwrap(), "custom_store=42");

    // 6. postcard round-trip of HttpConfig ignores #[serde(skip)] cookie_store
    let cfg = HttpConfig {
        base_url: Some(origin_a.clone()),
        cookie_store: Some(jar),
        ..Default::default()
    };
    let encoded = to_postcard_bytes(&cfg).unwrap();
    let decoded: HttpConfig = from_postcard_bytes(&encoded).unwrap();
    assert_eq!(decoded.base_url, cfg.base_url);
    assert!(decoded.cookie_store.is_none());

    // 7. MemoryCookieJar postcard snapshot persists non-session cookies and skips session cookies
    let snap_jar = MemoryCookieJar::new();
    let snap_url = Url::parse("https://app.example.com/v1").unwrap();
    snap_jar.store_response_cookies(
        &snap_url,
        &[
            "persist=yes; Max-Age=3600; Path=/".to_string(),
            "session_only=no; Path=/".to_string(),
        ],
    );
    let snap_bytes = snap_jar.to_postcard_bytes().unwrap();
    let restored = MemoryCookieJar::from_postcard_bytes(&snap_bytes).unwrap();
    let restored_hdr = restored.cookie_header_for_url(&snap_url).unwrap();
    assert_eq!(restored_hdr, "persist=yes");

    server_a.abort();
    server_b.abort();
}

// ============================================================================
// 4. Outbound TLS Config Support in HttpConfig & Http::register
// ============================================================================

#[tokio::test]
async fn http_config_tls_validation_merge_postcard_and_register() {
    let tls_a = HttpTlsConfig {
        require_pq_kex: false,
        use_webpki_roots: true,
        custom_ca_certs_pem: vec![
            "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----".into(),
        ],
        custom_ca_certs_der: vec![],
        session_cache_capacity: 128,
    };
    let tls_b = HttpTlsConfig {
        require_pq_kex: true,
        use_webpki_roots: false,
        custom_ca_certs_pem: vec![],
        custom_ca_certs_der: vec![vec![0x30, 0x82]],
        session_cache_capacity: 256,
    };

    // PartialEq & merge_all
    assert_ne!(tls_a, tls_b);
    let merged = HttpConfig::merge_all(&[
        HttpConfig {
            tls: Some(tls_a.clone()),
            ..Default::default()
        },
        HttpConfig {
            tls: Some(tls_b.clone()),
            ..Default::default()
        },
    ]);
    assert_eq!(merged.tls, Some(tls_b.clone()));

    // postcard round-trip
    let encoded = to_postcard_bytes(&merged).unwrap();
    let decoded: HttpConfig = from_postcard_bytes(&encoded).unwrap();
    assert_eq!(decoded.tls, Some(tls_b));

    // validate_http_config accepts valid TLS config
    let valid_cfg = HttpConfig {
        tls: Some(HttpTlsConfig::default()),
        ..Default::default()
    };
    assert!(validate_http_config(&valid_cfg).is_ok());

    // validate_http_config rejects invalid PEM
    let bad_pem_cfg = HttpConfig {
        tls: Some(HttpTlsConfig {
            custom_ca_certs_pem: vec!["not-a-pem".into()],
            ..Default::default()
        }),
        ..Default::default()
    };
    assert!(validate_http_config(&bad_pem_cfg).is_err());

    // validate_http_config rejects empty DER
    let bad_der_cfg = HttpConfig {
        tls: Some(HttpTlsConfig {
            custom_ca_certs_der: vec![vec![]],
            ..Default::default()
        }),
        ..Default::default()
    };
    assert!(validate_http_config(&bad_der_cfg).is_err());

    // Http::register succeeds with valid HttpTlsConfig
    let ctx = Context::new();
    let http = Http::register(&ctx, valid_cfg);
    assert!(http.is_ok());

    // Http::register fails with invalid custom CA PEM
    let ctx2 = Context::new();
    assert!(Http::register(&ctx2, bad_pem_cfg).is_err());
}

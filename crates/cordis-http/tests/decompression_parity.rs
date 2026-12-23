#![forbid(unsafe_code)]
#![cfg(all(not(target_arch = "wasm32"), feature = "compression"))]

use std::collections::BTreeMap;
use std::io::Write;
use std::sync::Arc;
use std::time::Duration;

use cordis_core::Context;
use cordis_http::{
    DEFAULT_MAX_DECOMPRESSION_RATIO, Http, HttpConfig, HttpErrorCode, RequestConfig,
    from_postcard_bytes, to_postcard_bytes,
};
use flate2::Compression;
use flate2::write::{DeflateEncoder, GzEncoder, ZlibEncoder};
use futures_util::StreamExt;
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Notify;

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

async fn spawn_http1_server<F, Fut>(handler: F) -> (String, tokio::task::JoinHandle<()>)
where
    F: Fn(String, String, BTreeMap<String, String>) -> Fut + Send + Sync + 'static,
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
                let target = parts.next().unwrap_or("/").to_string();
                let mut headers = BTreeMap::new();
                for line in lines {
                    if let Some((k, v)) = line.split_once(':') {
                        headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                    }
                }

                let (status, resp_headers, body) = handler(method.clone(), target, headers).await;
                let reason = match status {
                    200 => "OK",
                    204 => "No Content",
                    304 => "Not Modified",
                    _ => "Status",
                };
                let mut head = format!("HTTP/1.1 {status} {reason}\r\nConnection: close\r\n");
                let has_cl = resp_headers
                    .iter()
                    .any(|(k, _)| k.eq_ignore_ascii_case("content-length"));
                let has_te = resp_headers
                    .iter()
                    .any(|(k, _)| k.eq_ignore_ascii_case("transfer-encoding"));
                for (k, v) in &resp_headers {
                    head.push_str(&format!("{k}: {v}\r\n"));
                }
                if !has_cl && !has_te && !matches!(status, 204 | 304) {
                    head.push_str(&format!("Content-Length: {}\r\n", body.len()));
                }
                head.push_str("\r\n");
                let _ = socket.write_all(head.as_bytes()).await;
                if !method.eq_ignore_ascii_case("HEAD") && !matches!(status, 204 | 304) {
                    let _ = socket.write_all(&body).await;
                }
                let _ = socket.flush().await;
            });
        }
    });

    (format!("http://127.0.0.1:{}", addr.port()), task)
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
struct Payload {
    codec: String,
    ok: bool,
}

#[test]
fn config_auto_decompress_and_ratio_defaults_merge_and_postcard_roundtrip() {
    let default_cfg = HttpConfig::default();
    assert!(default_cfg.effective_auto_decompress());
    assert_eq!(
        default_cfg.effective_max_decompression_ratio(),
        Some(DEFAULT_MAX_DECOMPRESSION_RATIO)
    );

    let base = HttpConfig {
        auto_decompress: Some(false),
        max_decompression_ratio: Some(25),
        ..HttpConfig::default()
    };
    let ov = HttpConfig {
        auto_decompress: Some(true),
        max_decompression_ratio: Some(0),
        ..HttpConfig::default()
    };
    let merged = HttpConfig::merge_all([&base, &ov]);
    assert!(merged.effective_auto_decompress());
    assert_eq!(merged.effective_max_decompression_ratio(), None);

    let encoded = to_postcard_bytes(&base).unwrap();
    let decoded: HttpConfig = from_postcard_bytes(&encoded).unwrap();
    assert_eq!(decoded, base);
}

#[tokio::test]
async fn direct_transport_decompresses_gzip_deflate_br_and_stacked() {
    let (base_url, server_task) = spawn_http1_server(|_method, target, headers| async move {
        let path = target
            .split_once("://")
            .and_then(|(_, rest)| rest.find('/').map(|i| &rest[i..]))
            .unwrap_or(&target);
        let ae = headers.get("accept-encoding").cloned().unwrap_or_default();

        match path {
            "/gzip" => {
                assert_eq!(ae, "gzip, deflate, br");
                let body = gzip_bytes(br#"{"codec":"gzip","ok":true}"#);
                (
                    200,
                    vec![
                        ("Content-Type".to_owned(), "application/json".to_owned()),
                        ("Content-Encoding".to_owned(), "gzip".to_owned()),
                    ],
                    body,
                )
            }
            "/x-gzip" => {
                let body = gzip_bytes(b"hello x-gzip");
                (
                    200,
                    vec![
                        ("Content-Type".to_owned(), "text/plain".to_owned()),
                        ("Content-Encoding".to_owned(), "x-gzip".to_owned()),
                    ],
                    body,
                )
            }
            "/deflate-zlib" => {
                let body = zlib_bytes(br#"{"codec":"deflate-zlib","ok":true}"#);
                (
                    200,
                    vec![
                        ("Content-Type".to_owned(), "application/json".to_owned()),
                        ("Content-Encoding".to_owned(), "deflate".to_owned()),
                    ],
                    body,
                )
            }
            "/deflate-raw" => {
                let body = raw_deflate_bytes(br#"{"codec":"deflate-raw","ok":true}"#);
                (
                    200,
                    vec![
                        ("Content-Type".to_owned(), "application/json".to_owned()),
                        ("Content-Encoding".to_owned(), "deflate".to_owned()),
                    ],
                    body,
                )
            }
            "/br" => {
                let body = brotli_bytes(br#"{"codec":"br","ok":true}"#);
                (
                    200,
                    vec![
                        ("Content-Type".to_owned(), "application/json".to_owned()),
                        ("Content-Encoding".to_owned(), "br".to_owned()),
                    ],
                    body,
                )
            }
            "/stacked" => {
                let body = brotli_bytes(&gzip_bytes(br#"{"codec":"gzip+br","ok":true}"#));
                (
                    200,
                    vec![
                        ("Content-Type".to_owned(), "application/json".to_owned()),
                        ("Content-Encoding".to_owned(), "gzip, br".to_owned()),
                    ],
                    body,
                )
            }
            "/too-deep" => {
                let body = gzip_bytes(b"deep");
                (
                    200,
                    vec![(
                        "Content-Encoding".to_owned(),
                        "gzip, deflate, br, gzip, br".to_owned(),
                    )],
                    body,
                )
            }
            _ => (404, Vec::new(), Vec::new()),
        }
    })
    .await;

    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();

    let url_for = |path: &str| format!("{base_url}{path}");

    // 1. gzip -> json(), Content-Encoding & Content-Length stripped
    let resp = http
        .request(&url_for("/gzip"), RequestConfig::new())
        .await
        .unwrap();
    assert!(!resp.headers.contains("content-encoding"));
    assert!(!resp.headers.contains("content-length"));
    let parsed: Payload = resp.json().await.unwrap();
    assert_eq!(
        parsed,
        Payload {
            codec: "gzip".to_owned(),
            ok: true,
        }
    );

    // 2. x-gzip -> text()
    let resp = http
        .request(&url_for("/x-gzip"), RequestConfig::new())
        .await
        .unwrap();
    assert!(!resp.headers.contains("content-encoding"));
    assert_eq!(resp.text().await.unwrap(), "hello x-gzip");

    // 3. deflate (zlib RFC 1950) -> json_bytes()
    let resp = http
        .request(&url_for("/deflate-zlib"), RequestConfig::new())
        .await
        .unwrap();
    assert!(!resp.headers.contains("content-encoding"));
    let jb = resp.json_bytes().await.unwrap();
    assert_eq!(jb.as_ref(), br#"{"codec":"deflate-zlib","ok":true}"#);

    // 4. deflate (raw RFC 1951 fallback) -> json()
    let resp = http
        .request(&url_for("/deflate-raw"), RequestConfig::new())
        .await
        .unwrap();
    assert!(!resp.headers.contains("content-encoding"));
    let parsed: Payload = resp.json().await.unwrap();
    assert_eq!(
        parsed,
        Payload {
            codec: "deflate-raw".to_owned(),
            ok: true,
        }
    );

    // 5. brotli -> stream()
    let resp = http
        .request(&url_for("/br"), RequestConfig::new())
        .await
        .unwrap();
    assert!(!resp.headers.contains("content-encoding"));
    let mut s = resp.stream();
    let mut collected = Vec::new();
    while let Some(chunk) = s.next().await {
        collected.extend_from_slice(&chunk.unwrap());
    }
    assert_eq!(collected, br#"{"codec":"br","ok":true}"#);

    // 6. stacked gzip, br -> bytes()
    let resp = http
        .request(&url_for("/stacked"), RequestConfig::new())
        .await
        .unwrap();
    assert!(!resp.headers.contains("content-encoding"));
    assert_eq!(
        resp.bytes().await.unwrap().as_ref(),
        br#"{"codec":"gzip+br","ok":true}"#
    );

    // 7. >4 stacked layers -> DecodeError
    let err = http
        .request(&url_for("/too-deep"), RequestConfig::new())
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::DecodeError));

    server_task.abort();
}

#[tokio::test]
async fn opt_out_range_head_204_304_empty_and_identity_bypass_decompression() {
    let raw_gz = gzip_bytes(b"raw-compressed-payload");
    let raw_gz_for_srv = raw_gz.clone();

    let (base_url, server_task) = spawn_http1_server(move |method, path, headers| {
        let raw_gz = raw_gz_for_srv.clone();
        async move {
            let ae = headers.get("accept-encoding").cloned().unwrap_or_default();
            match (method.as_str(), path.as_str()) {
                ("GET", "/opt-out") => {
                    assert!(
                        ae.is_empty(),
                        "auto_decompress=false must not send Accept-Encoding, got: {ae}"
                    );
                    (
                        200,
                        vec![("Content-Encoding".to_owned(), "gzip".to_owned())],
                        raw_gz,
                    )
                }
                ("GET", "/explicit-ae") => {
                    assert_eq!(ae, "gzip");
                    (
                        200,
                        vec![("Content-Encoding".to_owned(), "gzip".to_owned())],
                        raw_gz,
                    )
                }
                ("GET", "/range") => {
                    assert!(
                        ae.is_empty(),
                        "Range request must not auto-inject Accept-Encoding, got: {ae}"
                    );
                    (
                        200,
                        vec![("Content-Encoding".to_owned(), "gzip".to_owned())],
                        raw_gz,
                    )
                }
                ("HEAD", "/head") => (
                    200,
                    vec![
                        ("Content-Encoding".to_owned(), "gzip".to_owned()),
                        ("Content-Length".to_owned(), raw_gz.len().to_string()),
                    ],
                    Vec::new(),
                ),
                ("GET", "/204") => (
                    204,
                    vec![("Content-Encoding".to_owned(), "gzip".to_owned())],
                    Vec::new(),
                ),
                ("GET", "/304") => (
                    304,
                    vec![("Content-Encoding".to_owned(), "gzip".to_owned())],
                    Vec::new(),
                ),
                ("GET", "/empty") => (
                    200,
                    vec![
                        ("Content-Encoding".to_owned(), "gzip".to_owned()),
                        ("Content-Length".to_owned(), "0".to_owned()),
                    ],
                    Vec::new(),
                ),
                ("GET", "/identity") => (
                    200,
                    vec![("Content-Encoding".to_owned(), "identity".to_owned())],
                    b"plain-identity".to_vec(),
                ),
                _ => (404, Vec::new(), Vec::new()),
            }
        }
    })
    .await;

    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();

    // 1. auto_decompress = false preserves raw bytes and headers
    let resp = http
        .request(
            &format!("{base_url}/opt-out"),
            RequestConfig::new().auto_decompress(false),
        )
        .await
        .unwrap();
    assert_eq!(resp.headers.get("content-encoding"), Some("gzip"));
    assert!(resp.headers.contains("content-length"));
    assert_eq!(resp.bytes().await.unwrap().as_ref(), raw_gz.as_slice());

    // 2. Explicit caller Accept-Encoding preserves raw bytes and headers
    let resp = http
        .request(
            &format!("{base_url}/explicit-ae"),
            RequestConfig::new().header("Accept-Encoding", "gzip"),
        )
        .await
        .unwrap();
    assert_eq!(resp.headers.get("content-encoding"), Some("gzip"));
    assert_eq!(resp.bytes().await.unwrap().as_ref(), raw_gz.as_slice());

    // 3. Range request omits Accept-Encoding and preserves raw bytes
    let resp = http
        .request(
            &format!("{base_url}/range"),
            RequestConfig::new().header("Range", "bytes=0-15"),
        )
        .await
        .unwrap();
    assert_eq!(resp.headers.get("content-encoding"), Some("gzip"));
    assert_eq!(resp.bytes().await.unwrap().as_ref(), raw_gz.as_slice());

    // 4. HEAD, 204, 304, empty body, and identity bypass decompression cleanly
    let resp = http
        .request(
            &format!("{base_url}/head"),
            RequestConfig::new().method("HEAD"),
        )
        .await
        .unwrap();
    assert_eq!(resp.headers.get("content-encoding"), Some("gzip"));
    assert!(resp.bytes().await.unwrap().is_empty());

    let resp = http
        .request(&format!("{base_url}/204"), RequestConfig::new())
        .await
        .unwrap();
    assert_eq!(resp.status, 204);
    assert_eq!(resp.headers.get("content-encoding"), Some("gzip"));
    assert!(resp.bytes().await.unwrap().is_empty());

    let resp = http
        .request(&format!("{base_url}/304"), RequestConfig::new())
        .await
        .unwrap();
    assert_eq!(resp.status, 304);
    assert_eq!(resp.headers.get("content-encoding"), Some("gzip"));
    assert!(resp.bytes().await.unwrap().is_empty());

    let resp = http
        .request(&format!("{base_url}/empty"), RequestConfig::new())
        .await
        .unwrap();
    assert_eq!(resp.headers.get("content-encoding"), Some("gzip"));
    assert!(resp.bytes().await.unwrap().is_empty());

    let resp = http
        .request(&format!("{base_url}/identity"), RequestConfig::new())
        .await
        .unwrap();
    assert_eq!(resp.headers.get("content-encoding"), Some("identity"));
    assert_eq!(resp.text().await.unwrap(), "plain-identity");

    server_task.abort();
}

#[tokio::test]
async fn compressed_zip_bomb_aborts_read_all_and_stream_with_decode_error() {
    // 512 KiB of zeros compresses to ~600 bytes in gzip (>800x expansion ratio).
    let bomb = gzip_bytes(&vec![0u8; 512 * 1024]);
    let (base_url, server_task) = spawn_http1_server(move |_method, _path, _headers| {
        let bomb = bomb.clone();
        async move {
            (
                200,
                vec![("Content-Encoding".to_owned(), "gzip".to_owned())],
                bomb,
            )
        }
    })
    .await;

    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();

    // 1. max_body_bytes cap fails fast in read_all()
    let resp = http
        .request(
            &format!("{base_url}/bomb"),
            RequestConfig::new()
                .max_body_bytes(32 * 1024)
                .max_decompression_ratio(0),
        )
        .await
        .unwrap();
    let err = resp.bytes().await.unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::DecodeError));

    // 2. max_decompression_ratio cap fails fast in stream()
    let resp = http
        .request(
            &format!("{base_url}/bomb"),
            RequestConfig::new()
                .max_body_bytes(10 * 1024 * 1024)
                .max_decompression_ratio(50),
        )
        .await
        .unwrap();
    let mut s = resp.stream();
    let mut got_err = None;
    while let Some(item) = s.next().await {
        if let Err(e) = item {
            got_err = Some(e);
            break;
        }
    }
    assert_eq!(
        got_err.expect("expected ratio decode error").code(),
        Some(HttpErrorCode::DecodeError)
    );

    server_task.abort();
}

#[tokio::test]
async fn compressed_sse_delivers_events_incrementally_before_stream_closes() {
    let release_second = Arc::new(Notify::new());
    let release_second_srv = Arc::clone(&release_second);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server_task = tokio::spawn(async move {
        let Ok((mut socket, _)) = listener.accept().await else {
            return;
        };
        let mut buf = [0u8; 4096];
        let _ = socket.read(&mut buf).await;

        let head = concat!(
            "HTTP/1.1 200 OK\r\n",
            "Content-Type: text/event-stream\r\n",
            "Content-Encoding: gzip\r\n",
            "Transfer-Encoding: chunked\r\n",
            "Connection: close\r\n\r\n"
        );
        socket.write_all(head.as_bytes()).await.unwrap();

        // Compress event 1 with a complete gzip member and send as first HTTP chunk.
        let chunk1 = gzip_bytes(b"data: first-event\n\n");
        let frame1 = format!("{:x}\r\n", chunk1.len());
        socket.write_all(frame1.as_bytes()).await.unwrap();
        socket.write_all(&chunk1).await.unwrap();
        socket.write_all(b"\r\n").await.unwrap();
        socket.flush().await.unwrap();

        // Wait until the client has already received event 1 before sending event 2!
        release_second_srv.notified().await;

        let chunk2 = gzip_bytes(b"data: second-event\n\n");
        let frame2 = format!("{:x}\r\n", chunk2.len());
        socket.write_all(frame2.as_bytes()).await.unwrap();
        socket.write_all(&chunk2).await.unwrap();
        socket.write_all(b"\r\n0\r\n\r\n").await.unwrap();
        socket.flush().await.unwrap();
    });

    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();
    let resp = http
        .request(
            &format!("http://127.0.0.1:{}/events", addr.port()),
            RequestConfig::new(),
        )
        .await
        .unwrap();
    assert!(!resp.headers.contains("content-encoding"));

    let mut sse = resp.event_stream();
    let ev1 = tokio::time::timeout(Duration::from_secs(5), sse.next())
        .await
        .expect("timed out waiting for incremental first SSE event")
        .expect("stream ended early")
        .expect("SSE event 1 ok");
    assert_eq!(ev1.data, "first-event");

    // Only now allow the server to send event 2 and close the response.
    release_second.notify_one();

    let ev2 = tokio::time::timeout(Duration::from_secs(5), sse.next())
        .await
        .expect("timed out waiting for second SSE event")
        .expect("stream ended early")
        .expect("SSE event 2 ok");
    assert_eq!(ev2.data, "second-event");

    assert!(sse.next().await.is_none());
    server_task.abort();
}

#[tokio::test]
async fn bounded_layer_dec_enforces_byte_and_ratio_budgets_across_codecs() {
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

    let (base_url, server_task) = spawn_http1_server(move |_method, path, _headers| {
        let (gz, zlib, raw, br, stacked, exact, over) = (
            gz_bomb.clone(),
            zlib_bomb.clone(),
            raw_deflate_bomb.clone(),
            br_bomb.clone(),
            stacked_gz_bomb.clone(),
            exact_64k.clone(),
            over_64k.clone(),
        );
        async move {
            match path.as_str() {
                "/gz" => (200, vec![("Content-Encoding".into(), "gzip".into())], gz),
                "/zlib" => (
                    200,
                    vec![("Content-Encoding".into(), "deflate".into())],
                    zlib,
                ),
                "/raw-deflate" => (
                    200,
                    vec![("Content-Encoding".into(), "deflate".into())],
                    raw,
                ),
                "/br" => (200, vec![("Content-Encoding".into(), "br".into())], br),
                "/stacked" => (
                    200,
                    vec![("Content-Encoding".into(), "gzip, gzip".into())],
                    stacked,
                ),
                "/exact-64k" => (200, vec![("Content-Encoding".into(), "gzip".into())], exact),
                "/over-64k" => (200, vec![("Content-Encoding".into(), "gzip".into())], over),
                _ => (404, vec![], b"not found".to_vec()),
            }
        }
    })
    .await;

    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();

    // 1. Every codec and stacked encoding must fail with DecodeError under max_body_bytes(64 KiB).
    for path in ["/gz", "/zlib", "/raw-deflate", "/br", "/stacked"] {
        let resp = http
            .request(
                &format!("{base_url}{path}"),
                RequestConfig::new()
                    .max_body_bytes(64 * 1024)
                    .max_decompression_ratio(0),
            )
            .await
            .unwrap();
        let err = resp
            .bytes()
            .await
            .expect_err(&format!("{path} bomb must fail max_body_bytes"));
        assert_eq!(err.code(), Some(HttpErrorCode::DecodeError));
        assert!(
            err.message().contains("max_body_bytes"),
            "expected max_body_bytes reason for {path}, got: {}",
            err.message()
        );
    }

    // 2. Every codec and stacked encoding must fail with DecodeError under max_decompression_ratio(10).
    for path in ["/gz", "/zlib", "/raw-deflate", "/br", "/stacked"] {
        let resp = http
            .request(
                &format!("{base_url}{path}"),
                RequestConfig::new()
                    .max_body_bytes(64 * 1024 * 1024)
                    .max_decompression_ratio(10),
            )
            .await
            .unwrap();
        let err = resp
            .bytes()
            .await
            .expect_err(&format!("{path} bomb must fail max_decompression_ratio"));
        assert_eq!(err.code(), Some(HttpErrorCode::DecodeError));
        assert!(
            err.message().contains("safety ratio"),
            "expected safety ratio reason for {path}, got: {}",
            err.message()
        );
    }

    // 3. Exact 64 KiB payload succeeds (and stays within the 64 KiB ratio floor even with ratio=2);
    //    64 KiB + 1 byte fails max_body_bytes.
    let ok_resp = http
        .request(
            &format!("{base_url}/exact-64k"),
            RequestConfig::new()
                .max_body_bytes(64 * 1024)
                .max_decompression_ratio(2),
        )
        .await
        .unwrap();
    let ok_bytes = ok_resp.bytes().await.unwrap();
    assert_eq!(ok_bytes.len(), 64 * 1024);

    let over_resp = http
        .request(
            &format!("{base_url}/over-64k"),
            RequestConfig::new()
                .max_body_bytes(64 * 1024)
                .max_decompression_ratio(0),
        )
        .await
        .unwrap();
    let over_err = over_resp.bytes().await.unwrap_err();
    assert_eq!(over_err.code(), Some(HttpErrorCode::DecodeError));
    assert!(over_err.message().contains("max_body_bytes"));

    server_task.abort();
}

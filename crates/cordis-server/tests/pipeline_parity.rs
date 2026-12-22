#![cfg(not(target_arch = "wasm32"))]

use std::io::Read;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cordis_core::Context;
use cordis_server::{
    CompressionConfig, CompressionEncoding, HttpResponseData, InjectRequest, RouteHooks,
    RouteOptions, Server, ServerConfig, ServerError, ServerLogger,
};
use flate2::read::GzDecoder;
use futures_util::stream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[derive(Debug, Clone)]
struct RawHttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl RawHttpResponse {
    fn header(&self, name: &str) -> Option<String> {
        let lower = name.to_ascii_lowercase();
        let vals: Vec<&str> = self
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(&lower))
            .map(|(_, v)| v.as_str())
            .collect();
        if vals.is_empty() {
            None
        } else {
            Some(vals.join(", "))
        }
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

async fn live_http_request(
    port: u16,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: Option<&[u8]>,
) -> RawHttpResponse {
    let mut stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect tcp");
    let mut req =
        format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n");
    let mut has_cl = false;
    for (k, v) in extra_headers {
        if k.eq_ignore_ascii_case("content-length") {
            has_cl = true;
        }
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if let Some(b) = body
        && !has_cl
    {
        req.push_str(&format!("Content-Length: {}\r\n", b.len()));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.expect("write head");
    if let Some(b) = body {
        stream.write_all(b).await.expect("write body");
    }
    stream.flush().await.expect("flush");

    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw).await;
    parse_http_response(&raw)
}

fn parse_http_response(raw: &[u8]) -> RawHttpResponse {
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or_else(|| {
            panic!(
                "malformed HTTP response: {:?}",
                String::from_utf8_lossy(raw)
            )
        });
    let head_str = String::from_utf8_lossy(&raw[..header_end]);
    let mut lines = head_str.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);

    let mut headers = Vec::new();
    let mut chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_owned();
            if key == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked") {
                chunked = true;
            }
            headers.push((key, val));
        }
    }

    let raw_body = &raw[header_end + 4..];
    let body = if chunked {
        decode_chunked(raw_body)
    } else {
        raw_body.to_vec()
    };

    RawHttpResponse {
        status,
        headers,
        body,
    }
}

fn decode_chunked(mut input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(pos) = input.windows(2).position(|w| w == b"\r\n") {
        let len_str = std::str::from_utf8(&input[..pos]).unwrap_or("0");
        let len_hex = len_str.split(';').next().unwrap_or("0").trim();
        let Ok(len) = usize::from_str_radix(len_hex, 16) else {
            break;
        };
        input = &input[pos + 2..];
        if len == 0 {
            break;
        }
        let take = len.min(input.len());
        out.extend_from_slice(&input[..take]);
        input = &input[take..];
        if input.starts_with(b"\r\n") {
            input = &input[2..];
        }
    }
    out
}

fn test_server_config() -> ServerConfig {
    ServerConfig {
        host: "127.0.0.1".to_owned(),
        port: 0,
        max_port: None,
        workers: Some(1),
        ..ServerConfig::default()
    }
}

#[tokio::test]
async fn parity_431_header_limit_sets_connection_close() {
    let ctx = Context::new();
    let cfg = ServerConfig {
        max_header_bytes: 128,
        ..test_server_config()
    };
    let server = Server::start(&ctx, cfg).await.expect("start server");
    server
        .get(
            &ctx,
            "/ok",
            Arc::new(|_req, _res, _next| {
                Box::pin(async { Ok(Some(HttpResponseData::text(200, "ok"))) })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let big_val = "x".repeat(256);

    let inject_resp = server
        .inject(InjectRequest::get("/ok").header("x-big", big_val.as_str()))
        .await;
    let live_resp = live_http_request(
        server.port(),
        "GET",
        "/ok",
        &[("X-Big", big_val.as_str())],
        None,
    )
    .await;

    assert_eq!(inject_resp.status(), 431);
    assert_eq!(live_resp.status, 431);
    assert_eq!(
        inject_resp
            .header("connection")
            .map(|v| v.to_ascii_lowercase())
            .as_deref(),
        Some("close")
    );
    assert_eq!(
        live_resp
            .header("connection")
            .map(|v| v.to_ascii_lowercase())
            .as_deref(),
        Some("close")
    );
    assert!(
        inject_resp
            .text()
            .contains("REQUEST_HEADER_FIELDS_TOO_LARGE")
    );
    assert!(live_resp.text().contains("REQUEST_HEADER_FIELDS_TOO_LARGE"));

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn parity_health_probes_exclude_active_request_guard() {
    let ctx = Context::new();
    let server = Server::start(&ctx, test_server_config())
        .await
        .expect("start server");

    let observed_active = Arc::new(AtomicUsize::new(usize::MAX));
    let observed_ref = Arc::clone(&observed_active);
    let srv_ref = server.clone();
    server
        .register_health_indicator(&ctx, "active-check", move || {
            let observed = Arc::clone(&observed_ref);
            let srv = srv_ref.clone();
            Box::pin(async move {
                observed.store(srv.active_requests(), Ordering::SeqCst);
                Ok(())
            })
        })
        .unwrap();

    // Readiness probe via inject must NOT increment active_requests.
    let inject_ready = server.inject(InjectRequest::get("/readyz")).await;
    assert_eq!(inject_ready.status(), 200);
    assert_eq!(observed_active.load(Ordering::SeqCst), 0);

    // Readiness probe via live ntex must NOT increment active_requests.
    observed_active.store(usize::MAX, Ordering::SeqCst);
    let live_ready = live_http_request(server.port(), "GET", "/readyz", &[], None).await;
    assert_eq!(live_ready.status, 200);
    assert_eq!(observed_active.load(Ordering::SeqCst), 0);

    // Liveness probe 405 method check + security headers parity.
    let inject_mna = server.inject(InjectRequest::post("/healthz")).await;
    let live_mna = live_http_request(server.port(), "POST", "/healthz", &[], None).await;
    assert_eq!(inject_mna.status(), 405);
    assert_eq!(live_mna.status, 405);
    assert_eq!(inject_mna.header("allow").as_deref(), Some("GET, HEAD"));
    assert_eq!(live_mna.header("allow").as_deref(), Some("GET, HEAD"));

    // HEAD liveness probe parity.
    let inject_head = server.inject(InjectRequest::head("/healthz")).await;
    let live_head = live_http_request(server.port(), "HEAD", "/healthz", &[], None).await;
    assert_eq!(inject_head.status(), 200);
    assert_eq!(live_head.status, 200);
    assert!(inject_head.body().is_empty());
    assert!(live_head.body.is_empty());
    assert_eq!(
        inject_head.header("content-length"),
        live_head.header("content-length")
    );
    assert!(inject_head.header("content-length").is_some());

    // Draining readiness probe 503 + connection: close parity.
    server.set_closing(true);
    let inject_drain = server.inject(InjectRequest::get("/readyz")).await;
    let live_drain = live_http_request(server.port(), "GET", "/readyz", &[], None).await;
    assert_eq!(inject_drain.status(), 503);
    assert_eq!(live_drain.status, 503);
    assert_eq!(
        inject_drain
            .header("connection")
            .map(|v| v.to_ascii_lowercase())
            .as_deref(),
        Some("close")
    );
    assert_eq!(
        live_drain
            .header("connection")
            .map(|v| v.to_ascii_lowercase())
            .as_deref(),
        Some("close")
    );
    assert_eq!(inject_drain.text(), live_drain.text());

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn parity_503_closing_short_circuit() {
    let ctx = Context::new();
    let cfg = ServerConfig {
        return_503_on_closing: true,
        ..test_server_config()
    };
    let server = Server::start(&ctx, cfg).await.expect("start server");
    server
        .get(
            &ctx,
            "/hello",
            Arc::new(|_req, _res, _next| {
                Box::pin(async { Ok(Some(HttpResponseData::text(200, "hi"))) })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    server.set_closing(true);

    let inject_resp = server
        .inject(InjectRequest::get("/hello").header("x-request-id", "closing-1"))
        .await;
    let live_resp = live_http_request(
        server.port(),
        "GET",
        "/hello",
        &[("X-Request-Id", "closing-1")],
        None,
    )
    .await;

    assert_eq!(inject_resp.status(), 503);
    assert_eq!(live_resp.status, 503);
    assert_eq!(
        inject_resp
            .header("connection")
            .map(|v| v.to_ascii_lowercase())
            .as_deref(),
        Some("close")
    );
    assert_eq!(
        live_resp
            .header("connection")
            .map(|v| v.to_ascii_lowercase())
            .as_deref(),
        Some("close")
    );
    assert_eq!(
        inject_resp.header("x-request-id").as_deref(),
        Some("closing-1")
    );
    assert_eq!(
        live_resp.header("x-request-id").as_deref(),
        Some("closing-1")
    );

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn parity_504_request_timeout() {
    let ctx = Context::new();
    let cfg = ServerConfig {
        request_timeout_ms: 80,
        ..test_server_config()
    };
    let server = Server::start(&ctx, cfg).await.expect("start server");
    server
        .get(
            &ctx,
            "/slow",
            Arc::new(|_req, _res, _next| {
                Box::pin(async {
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    Ok(Some(HttpResponseData::text(200, "late")))
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let inject_resp = server.inject(InjectRequest::get("/slow")).await;
    let live_resp = live_http_request(server.port(), "GET", "/slow", &[], None).await;

    assert_eq!(inject_resp.status(), 504);
    assert_eq!(live_resp.status, 504);
    assert!(inject_resp.text().contains("GATEWAY_TIMEOUT"));
    assert!(live_resp.text().contains("GATEWAY_TIMEOUT"));

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn parity_head_content_length_and_compression() {
    let ctx = Context::new();
    let cfg = ServerConfig {
        compression: CompressionConfig {
            enabled: true,
            threshold: 32,
            encodings: vec![CompressionEncoding::Gzip],
            mime_types: None,
        },
        ..test_server_config()
    };
    let server = Server::start(&ctx, cfg).await.expect("start server");

    let payload = "cordis-shared-pipeline-parity-payload ".repeat(16);
    let expected_len = payload.len().to_string();
    let expected_text = payload.clone();
    server
        .get(
            &ctx,
            "/data",
            Arc::new(move |_req, _res, _next| {
                let body = payload.clone();
                Box::pin(async move { Ok(Some(HttpResponseData::text(200, body))) })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    // HEAD content-length parity.
    let inject_head = server.inject(InjectRequest::head("/data")).await;
    let live_head = live_http_request(server.port(), "HEAD", "/data", &[], None).await;
    assert_eq!(inject_head.status(), 200);
    assert_eq!(live_head.status, 200);
    assert!(inject_head.body().is_empty());
    assert!(live_head.body.is_empty());
    assert_eq!(
        inject_head.header("content-length").as_deref(),
        Some(expected_len.as_str())
    );
    assert_eq!(
        live_head.header("content-length").as_deref(),
        Some(expected_len.as_str())
    );

    // Gzip compression parity.
    let inject_gz = server
        .inject(InjectRequest::get("/data").header("accept-encoding", "gzip"))
        .await;
    let live_gz = live_http_request(
        server.port(),
        "GET",
        "/data",
        &[("Accept-Encoding", "gzip")],
        None,
    )
    .await;
    assert_eq!(inject_gz.status(), 200);
    assert_eq!(live_gz.status, 200);
    assert_eq!(
        inject_gz.header("content-encoding").as_deref(),
        Some("gzip")
    );
    assert_eq!(live_gz.header("content-encoding").as_deref(), Some("gzip"));

    let mut dec_inject = GzDecoder::new(inject_gz.body());
    let mut out_inject = String::new();
    dec_inject.read_to_string(&mut out_inject).unwrap();
    assert_eq!(out_inject, expected_text);

    let mut dec_live = GzDecoder::new(live_gz.body.as_slice());
    let mut out_live = String::new();
    dec_live.read_to_string(&mut out_live).unwrap();
    assert_eq!(out_live, expected_text);

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn parity_on_response_panic_handling_and_zero_byte_stream_error() {
    let ctx = Context::new();
    let logged_errors: Arc<Mutex<Vec<(u16, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let err_ref = Arc::clone(&logged_errors);
    let logger = ServerLogger::new(|_| {}).with_error_logger(move |entry| {
        err_ref
            .lock()
            .unwrap()
            .push((entry.status, entry.message.clone()));
    });
    ctx.provide_named("std:logger", Arc::new(logger)).unwrap();

    let server = Server::start(&ctx, test_server_config())
        .await
        .expect("start server");

    let hook_after_panic = Arc::new(AtomicUsize::new(0));
    let hook_after_ref = Arc::clone(&hook_after_panic);
    let hooks = RouteHooks::new()
        .on_response(|_info| {
            Box::pin(async move {
                panic!("on_response exploded");
            })
        })
        .on_response(move |_info| {
            let count = Arc::clone(&hook_after_ref);
            Box::pin(async move {
                count.fetch_add(1, Ordering::SeqCst);
            })
        });

    server
        .register_http_with_hooks(
            &ctx,
            "get",
            "/hook-panic",
            Arc::new(|_req, _res, _next| {
                Box::pin(async { Ok(Some(HttpResponseData::text(200, "ok"))) })
            }),
            RouteOptions::new(),
            hooks,
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/zero-stream-err",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.set_status(200);
                    res.set_header("content-length", "0");
                    res.set_body_stream(Box::pin(stream::once(async {
                        Err(ServerError::internal("zero-byte read failed"))
                    })));
                    Ok(None)
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    // 1. on_response panic is caught, logged, and subsequent hooks still run on both transports.
    let inject_panic = server.inject(InjectRequest::get("/hook-panic")).await;
    let live_panic = live_http_request(server.port(), "GET", "/hook-panic", &[], None).await;
    assert_eq!(inject_panic.status(), 200);
    assert_eq!(live_panic.status, 200);
    assert_eq!(inject_panic.text(), "ok");
    assert_eq!(live_panic.text(), "ok");
    assert_eq!(hook_after_panic.load(Ordering::SeqCst), 2);
    let panic_logs = logged_errors
        .lock()
        .unwrap()
        .iter()
        .filter(|(s, msg)| {
            *s == 200 && msg.contains("on_response hook panicked: on_response exploded")
        })
        .count();
    assert_eq!(panic_logs, 2);

    // 2. Zero-byte stream read error returns 500 Internal Server Error on both transports.
    let inject_stream_err = server.inject(InjectRequest::get("/zero-stream-err")).await;
    let live_stream_err =
        live_http_request(server.port(), "GET", "/zero-stream-err", &[], None).await;
    assert_eq!(inject_stream_err.status(), 500);
    assert_eq!(live_stream_err.status, 500);
    assert_eq!(inject_stream_err.text(), "Internal Server Error");
    assert_eq!(live_stream_err.text(), "Internal Server Error");

    ctx.fiber().dispose().await.unwrap();
}

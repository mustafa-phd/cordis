#![forbid(unsafe_code)]

//! Comprehensive conformance integration test suite for `crates/cordis-server`,
//! covering all behavioral scenarios from `packages/server/core/tests/index.spec.ts`,
//! plus `postcard` serialization round-trips and WASM-only plugin envelope routes.

use std::collections::BTreeMap;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures_util::stream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Notify, oneshot};

use cordis_core::{
    Component, Context, CoreError, EffectOutput, EventOptions, ValidationError, ValidationIssue,
};
use sonic_rs::JsonValueTrait;

use cordis_server::{
    BodyLimit, DEFAULT_BODY_LIMIT, DEFAULT_CLOSE_TIMEOUT_MS, ErrorEnvelope, ForceCloseConnections,
    FormData, FormEntry, Headers, HttpError, HttpMiddleware, HttpRequestEnvelope, HttpResponseData,
    HttpResponseEnvelope, Request, RouteDescriptor, RouteKind, RouteOptionValue, RouteOptions,
    RoutePath, RoutePatternDescriptor, Server, ServerConfig, ServerError, ServerErrorEvent,
    ServerIntercept, ServerLogger, ServerRouteCheckEvent, ServerRouteRequestEvent,
    ServerUpgradeEvent, ServerWebSocket, WasmRequestEnvelope, WasmResponseEnvelope,
    WsAcceptOptions, WsMessage, WsReadyState, bind_port_range_with, encode_form_data,
    parse_form_data, wrap_async_wasm_handler, wrap_wasm_handler,
};

// ============================================================================
// Wire-level HTTP/1.1 & RFC 6455 WebSocket test helpers (zero extra deps)
// ============================================================================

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

    fn headers_all(&self, name: &str) -> Vec<String> {
        let lower = name.to_ascii_lowercase();
        self.headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(&lower))
            .map(|(_, v)| v.clone())
            .collect()
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    fn json(&self) -> serde_json::Value {
        serde_json::from_slice(&self.body)
            .unwrap_or_else(|e| panic!("invalid JSON body {:?}: {e}", self.text()))
    }
}

async fn http_request(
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

async fn http_chunked(port: u16, path: &str, chunks: &[&str]) -> RawHttpResponse {
    let mut stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect tcp");
    let head = format!(
        "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
    );
    let _ = stream.write_all(head.as_bytes()).await;
    for chunk in chunks {
        let frame = format!("{:x}\r\n{}\r\n", chunk.len(), chunk);
        if stream.write_all(frame.as_bytes()).await.is_err() {
            break;
        }
    }
    let _ = stream.write_all(b"0\r\n\r\n").await;
    let _ = stream.flush().await;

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
    let status_line = lines.next().unwrap_or("").to_owned();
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
        decode_chunked_body(raw_body)
    } else {
        raw_body.to_vec()
    };

    RawHttpResponse {
        status,
        headers,
        body,
    }
}

fn decode_chunked_body(mut input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(crlf) = input.windows(2).position(|w| w == b"\r\n") {
        let size_str = std::str::from_utf8(&input[..crlf]).unwrap_or("0").trim();
        let size =
            usize::from_str_radix(size_str.split(';').next().unwrap_or("0"), 16).unwrap_or(0);
        input = &input[crlf + 2..];
        if size == 0 {
            break;
        }
        let take = size.min(input.len());
        out.extend_from_slice(&input[..take]);
        input = &input[take..];
        if input.starts_with(b"\r\n") {
            input = &input[2..];
        }
    }
    out
}

struct WsClient {
    stream: TcpStream,
    leftover: Vec<u8>,
}

impl WsClient {
    async fn connect(port: u16, path: &str) -> Result<Self, RawHttpResponse> {
        Self::connect_with_headers(port, path, &[])
            .await
            .map(|(client, _)| client)
    }

    async fn connect_with_headers(
        port: u16,
        path: &str,
        extra_headers: &[(&str, &str)],
    ) -> Result<(Self, RawHttpResponse), RawHttpResponse> {
        let mut stream = TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("connect ws tcp");
        let mut req = format!(
            "GET {path} HTTP/1.1\r\n\
             Host: 127.0.0.1:{port}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Version: 13\r\n"
        );
        for (k, v) in extra_headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");
        stream
            .write_all(req.as_bytes())
            .await
            .expect("write ws req");
        stream.flush().await.expect("flush ws req");

        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let header_end = loop {
            let n = stream.read(&mut tmp).await.expect("read ws resp");
            if n == 0 {
                break None;
            }
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break Some(pos);
            }
        };

        let Some(pos) = header_end else {
            return Err(RawHttpResponse {
                status: 0,
                headers: Vec::new(),
                body: buf,
            });
        };

        let resp_head = parse_http_response(&buf[..pos + 4]);
        if resp_head.status == 101 {
            let leftover = buf[pos + 4..].to_vec();
            Ok((Self { stream, leftover }, resp_head))
        } else {
            let mut rest = Vec::new();
            let _ = stream.read_to_end(&mut rest).await;
            buf.extend_from_slice(&rest);
            Err(parse_http_response(&buf))
        }
    }

    async fn send_raw_frame(&mut self, fin: bool, opcode: u8, payload: &[u8]) {
        let mask = [0x12u8, 0x34, 0x56, 0x78];
        let mut frame = Vec::new();
        frame.push((if fin { 0x80 } else { 0x00 }) | (opcode & 0x0f));
        if payload.len() < 126 {
            frame.push(0x80 | (payload.len() as u8));
        } else if payload.len() <= u16::MAX as usize {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        } else {
            frame.push(0x80 | 127);
            frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
        frame.extend_from_slice(&mask);
        for (i, b) in payload.iter().enumerate() {
            frame.push(b ^ mask[i % 4]);
        }
        let _ = self.stream.write_all(&frame).await;
        let _ = self.stream.flush().await;
    }

    async fn send_text(&mut self, text: &str) {
        self.send_raw_frame(true, 0x1, text.as_bytes()).await;
    }

    async fn send_pong(&mut self, payload: &[u8]) {
        self.send_raw_frame(true, 0xA, payload).await;
    }

    async fn send_close(&mut self) {
        self.send_raw_frame(true, 0x8, &[]).await;
    }

    async fn wait_close_code(&mut self) -> Option<u16> {
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                match self.read_frame().await {
                    None => return None,
                    Some((0x8, payload)) => {
                        if payload.len() >= 2 {
                            return Some(u16::from_be_bytes([payload[0], payload[1]]));
                        }
                        return None;
                    }
                    Some(_) => continue,
                }
            }
        })
        .await
        .ok()
        .flatten()
    }

    async fn read_frame(&mut self) -> Option<(u8, Vec<u8>)> {
        let mut buf = std::mem::take(&mut self.leftover);
        let mut tmp = [0u8; 1024];
        while buf.len() < 2 {
            let n = self.stream.read(&mut tmp).await.ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        let opcode = buf[0] & 0x0f;
        let masked = (buf[1] & 0x80) != 0;
        let mut len = (buf[1] & 0x7f) as usize;
        let mut offset = 2;
        if len == 126 {
            while buf.len() < 4 {
                let n = self.stream.read(&mut tmp).await.ok()?;
                if n == 0 {
                    return None;
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
            offset = 4;
        }
        let mask_len = if masked { 4 } else { 0 };
        let total = offset + mask_len + len;
        while buf.len() < total {
            let n = self.stream.read(&mut tmp).await.ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        let payload = buf[offset + mask_len..total].to_vec();
        self.leftover = buf[total..].to_vec();
        Some((opcode, payload))
    }

    async fn wait_closed(&mut self) -> bool {
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                match self.read_frame().await {
                    None => return true,
                    Some((0x8, _)) => return true,
                    Some(_) => continue,
                }
            }
        })
        .await
        .unwrap_or(false)
    }
}

async fn setup(config: ServerConfig) -> (Context, Server) {
    let ctx = Context::new();
    let server = Server::start(&ctx, config).await.expect("start server");
    (ctx, server)
}

async fn setup_default() -> (Context, Server) {
    setup(ServerConfig::default()).await
}

// ============================================================================
// 1. Basic server lifecycle & port-range TCP bind retry
// ============================================================================

#[tokio::test]
async fn lifecycle_start_and_listen_returns_404() {
    let (ctx, server) = setup_default().await;
    let res = http_request(server.port(), "GET", "/", &[], None).await;
    assert_eq!(res.status, 404);
    ctx.fiber().dispose().await.unwrap();
}

fn bind_adjacent_ephemeral_ports() -> (std::net::TcpListener, std::net::TcpListener, u16) {
    for _ in 0..64 {
        let first =
            std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind first ephemeral port");
        let port1 = first.local_addr().unwrap().port();
        if port1 == u16::MAX {
            continue;
        }
        if let Ok(second) = std::net::TcpListener::bind(("127.0.0.1", port1 + 1)) {
            return (first, second, port1);
        }
    }
    panic!("failed to bind two adjacent ephemeral ports after 64 attempts");
}

#[tokio::test]
async fn lifecycle_fallback_to_next_port_if_in_use() {
    let (ctx1, server1) = setup_default().await;
    let port1 = server1.port();
    let max_port = port1.saturating_add(64);

    let (ctx2, server2) = setup(ServerConfig {
        port: port1,
        max_port: Some(max_port),
        ..ServerConfig::default()
    })
    .await;
    assert!(
        server2.port() > port1 && server2.port() <= max_port,
        "expected fallback port in ({port1}, {max_port}], got {}",
        server2.port()
    );

    ctx2.fiber().dispose().await.unwrap();
    ctx1.fiber().dispose().await.unwrap();
}

#[test]
fn lifecycle_bind_port_range_with_sequential_fallback() {
    let mut attempted = Vec::new();
    let bound = bind_port_range_with("127.0.0.1", 40000, Some(40005), |_host, port| {
        attempted.push(port);
        match port {
            40000 => Err(io::Error::new(io::ErrorKind::AddrInUse, "in use")),
            40001 => Err(io::Error::new(io::ErrorKind::PermissionDenied, "denied")),
            40002 => Ok(port),
            _ => unreachable!("should stop once 40002 succeeds"),
        }
    })
    .expect("should fall back sequentially to 40002");
    assert_eq!(bound, 40002);
    assert_eq!(attempted, vec![40000, 40001, 40002]);

    // Non-retryable error stops immediately without advancing to port + 1.
    let mut non_retry_attempted = Vec::new();
    let err = bind_port_range_with::<(), _>("127.0.0.1", 41000, Some(41005), |_host, port| {
        non_retry_attempted.push(port);
        Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "not available",
        ))
    })
    .expect_err("non-retryable bind error should fail immediately");
    assert_eq!(non_retry_attempted, vec![41000]);
    assert_eq!(err.code(), "EADDRNOTAVAIL");
}

#[tokio::test]
async fn lifecycle_single_port_in_use_error_details() {
    let (ctx1, server1) = setup_default().await;
    let occupied = server1.port();

    let ctx2 = Context::new();
    let err = Server::start(&ctx2, ServerConfig::new(occupied))
        .await
        .err()
        .expect("should fail when single port is occupied");
    let msg = err.to_string();
    assert!(msg.contains("127.0.0.1"), "msg={msg}");
    assert!(msg.contains(&occupied.to_string()), "msg={msg}");
    assert!(msg.contains("EADDRINUSE"), "msg={msg}");

    ctx2.fiber().dispose().await.unwrap();
    ctx1.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn lifecycle_port_range_exhausted_error_details() {
    let (_listener1, _listener2, port1) = bind_adjacent_ephemeral_ports();

    let ctx3 = Context::new();
    let err = Server::start(
        &ctx3,
        ServerConfig {
            port: port1,
            max_port: Some(port1 + 1),
            ..ServerConfig::default()
        },
    )
    .await
    .err()
    .expect("should fail when port range is exhausted");
    let msg = err.to_string();
    assert!(msg.contains("127.0.0.1"), "msg={msg}");
    assert!(msg.contains(&format!("{port1}-{}", port1 + 1)), "msg={msg}");
    assert!(msg.contains("EADDRINUSE"), "msg={msg}");

    ctx3.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn lifecycle_eacces_permission_error_range() {
    let err = bind_port_range_with::<(), _>("0.0.0.0", 80, Some(81), |_, _| {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "permission denied",
        ))
    })
    .expect_err("should fail with EACCES");
    assert!(err.message.contains("0.0.0.0"));
    assert!(err.message.contains("80-81"));
    assert!(err.message.contains("EACCES"));
    assert_eq!(err.code(), "EACCES");
    assert_eq!(err.cause.kind(), io::ErrorKind::PermissionDenied);
}

// ============================================================================
// 2. HTTP routing
// ============================================================================

#[tokio::test]
async fn routing_get_post_response_params_decoding_wildcard_query_optional_all() {
    let (ctx, server) = setup_default().await;

    // GET
    server
        .get(
            &ctx,
            "/hello",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.text("world");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    // POST
    server
        .post(
            &ctx,
            "/echo",
            Arc::new(|req, res, _next| {
                Box::pin(async move {
                    let text = req.text().await?;
                    res.text(text);
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    // Returning HttpResponseData
    server
        .get(
            &ctx,
            "/response",
            Arc::new(|_req, _res, _next| {
                Box::pin(async move {
                    Ok(Some(HttpResponseData::json(
                        200,
                        &serde_json::json!({ "ok": true }),
                    )?))
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    // Path params
    server
        .get(
            &ctx,
            "/users/:id",
            Arc::new(|req, res, _next| {
                Box::pin(async move {
                    res.text(req.params().get("id").unwrap_or("").to_owned());
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    // Split percent-escape fallback + decodeURIComponent + plus sign preservation
    server
        .get(
            &ctx,
            "/files/:\"name\"9.txt",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.text("numbered file");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();
    server
        .get(
            &ctx,
            "/files/:name",
            Arc::new(|req, res, _next| {
                Box::pin(async move {
                    res.text(req.params().get("name").unwrap_or("").to_owned());
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    // Query string
    server
        .get(
            &ctx,
            "/search",
            Arc::new(|req, res, _next| {
                Box::pin(async move {
                    res.text(req.query_get("q").unwrap_or("").to_owned());
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    // Optional group + quoted parameter route
    server
        .get(
            &ctx,
            "/items{/:category}/:\"item-id\"",
            Arc::new(|req, res, _next| {
                Box::pin(async move {
                    let cat = req.params().get("category").unwrap_or("none");
                    let id = req.params().get("item-id").unwrap_or("");
                    res.text(format!("{cat}:{id}"));
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    // all()
    server
        .all(
            &ctx,
            "/any",
            Arc::new(|req, res, _next| {
                Box::pin(async move {
                    res.text(req.method().to_owned());
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    // Wildcard path params
    server
        .get(
            &ctx,
            "{/*path}",
            Arc::new(|req, res, _next| {
                Box::pin(async move {
                    res.text(req.params().get("path").unwrap_or("").to_owned());
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let p = server.port();

    let r = http_request(p, "GET", "/hello", &[], None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.text(), "world");

    let r = http_request(p, "POST", "/echo", &[], Some(b"hello")).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.text(), "hello");

    let r = http_request(p, "GET", "/response", &[], None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json(), serde_json::json!({ "ok": true }));

    let r = http_request(p, "GET", "/users/42", &[], None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.text(), "42");

    let r = http_request(p, "GET", "/files/hello%20world", &[], None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.text(), "hello world");

    let r = http_request(p, "GET", "/files/a+b", &[], None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.text(), "a+b");

    // é is %C3%A9; capture boundary before `9.txt` splits `%C3%A` (invalid) -> falls back to `/files/:name`
    let r = http_request(p, "GET", "/files/caf%C3%A9.txt", &[], None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.text(), "café.txt");

    let r = http_request(p, "GET", "/search?q=/a?b=1", &[], None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.text(), "/a?b=1");

    let r = http_request(p, "GET", "/items/books/123", &[], None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.text(), "books:123");

    let r = http_request(p, "GET", "/items/123", &[], None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.text(), "none:123");

    let r = http_request(p, "GET", "/any", &[], None).await;
    assert_eq!(r.text(), "GET");
    let r = http_request(p, "POST", "/any", &[], None).await;
    assert_eq!(r.text(), "POST");

    let r = http_request(p, "GET", "/a/b/c", &[], None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.text(), "a/b/c");

    // Query string must not leak into path params
    let r = http_request(p, "GET", "/a/b?foo=bar", &[], None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.text(), "a/b");

    ctx.fiber().dispose().await.unwrap();
}

// ============================================================================
// 3. Status codes: 404, 405 Allow, OPTIONS 204, custom 201/302/204/404
// ============================================================================

#[tokio::test]
async fn status_codes_404_405_options_and_custom_statuses() {
    let (ctx, server) = setup_default().await;

    server
        .get(
            &ctx,
            "/only-get",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.text("ok");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .all(
            &ctx,
            "/any-pass",
            Arc::new(|_req, _res, next| Box::pin(async move { next().await })),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/resource",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.text("ok");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();
    server
        .post(
            &ctx,
            "/resource",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.text("ok");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/created",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.set_status(201).text("created");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/redirect",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.set_status(302).set_header("location", "/new");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/no-content",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.set_status(204);
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/nf",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.set_status(404).text("custom not found");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let p = server.port();

    assert_eq!(
        http_request(p, "GET", "/nonexistent", &[], None)
            .await
            .status,
        404
    );

    let r = http_request(p, "POST", "/only-get", &[], None).await;
    assert_eq!(r.status, 405);
    assert_eq!(r.header("allow").as_deref(), Some("GET, HEAD"));

    let r = http_request(p, "OPTIONS", "/any-pass", &[], None).await;
    assert_eq!(r.status, 204);
    assert_eq!(r.header("allow").as_deref(), Some("*"));

    let r = http_request(p, "OPTIONS", "/resource", &[], None).await;
    assert_eq!(r.status, 204);
    assert_eq!(r.header("allow").as_deref(), Some("GET, HEAD, POST"));

    let r = http_request(p, "GET", "/created", &[], None).await;
    assert_eq!(r.status, 201);

    let r = http_request(p, "GET", "/redirect", &[], None).await;
    assert_eq!(r.status, 302);
    assert_eq!(r.header("location").as_deref(), Some("/new"));

    let r = http_request(p, "GET", "/no-content", &[], None).await;
    assert_eq!(r.status, 204);

    let r = http_request(p, "GET", "/nf", &[], None).await;
    assert_eq!(r.status, 404);
    assert_eq!(r.text(), "custom not found");

    ctx.fiber().dispose().await.unwrap();
}

// ============================================================================
// 4. Middleware (use) & catch-all next() forwarding
// ============================================================================

#[tokio::test]
async fn middleware_order_short_circuit_and_next_propagation() {
    let (ctx, server) = setup_default().await;
    let order = Arc::new(Mutex::new(Vec::<String>::new()));

    let order_mw = Arc::clone(&order);
    let mw_disp = server
        .use_middleware(&ctx, move |_req, _res, next| {
            let order = Arc::clone(&order_mw);
            Box::pin(async move {
                order.lock().unwrap().push("middleware".to_owned());

                next().await.map_err(ServerError::from)?
            })
        })
        .unwrap();

    let order_route = Arc::clone(&order);
    server
        .get(
            &ctx,
            "/test",
            Arc::new(move |_req, res, _next| {
                let order = Arc::clone(&order_route);
                Box::pin(async move {
                    order.lock().unwrap().push("route".to_owned());
                    res.text("ok");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let p = server.port();
    let r = http_request(p, "GET", "/test", &[], None).await;
    assert_eq!(r.status, 200);
    assert_eq!(*order.lock().unwrap(), vec!["middleware", "route"]);

    mw_disp.dispose_sync().unwrap();

    // Short-circuit
    let sc_disp = server
        .use_middleware(&ctx, |_req, res, _next| {
            Box::pin(async move {
                res.set_status(403).text("forbidden");
                Ok(())
            })
        })
        .unwrap();
    let r = http_request(p, "GET", "/test", &[], None).await;
    assert_eq!(r.status, 403);
    assert_eq!(r.text(), "forbidden");
    sc_disp.dispose_sync().unwrap();

    // Catch-all propagating Response returned via next()
    server
        .get(
            &ctx,
            "{/*path}",
            Arc::new(|_req, res, next| {
                Box::pin(async move {
                    let response = next().await?;
                    if response.is_some() || res.claimed() {
                        return Ok(response);
                    }
                    res.set_status(200)
                        .set_header("content-type", "text/html; charset=utf-8")
                        .text("<fallback/>");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/api/thing",
            Arc::new(|_req, _res, _next| {
                Box::pin(async move {
                    Ok(Some(HttpResponseData::json(
                        200,
                        &serde_json::json!({ "ok": true }),
                    )?))
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let r = http_request(p, "GET", "/api/thing", &[], None).await;
    assert_eq!(r.status, 200);
    assert!(
        r.header("content-type")
            .unwrap_or_default()
            .contains("application/json")
    );
    assert_eq!(r.json(), serde_json::json!({ "ok": true }));

    ctx.fiber().dispose().await.unwrap();
}

// ============================================================================
// 5 & 6. Request body parsing & validation (sync + async)
// ============================================================================

#[tokio::test]
async fn request_body_parsing_and_validation() {
    let (ctx, server) = setup_default().await;

    server
        .post(
            &ctx,
            "/json",
            Arc::new(|req, res, _next| {
                Box::pin(async move {
                    let data = req.json_value().await?;
                    res.json(&data)?;
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .post(
            &ctx,
            "/text",
            Arc::new(|req, res, _next| {
                Box::pin(async move {
                    let text = req.text().await?;
                    res.text(text.to_uppercase());
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    // Sync string validator
    server
        .post(
            &ctx,
            "/v",
            Arc::new(|req, res, _next| {
                Box::pin(async move {
                    let s: String = req
                        .json_validated(|val| {
                            Box::pin(async move {
                                match val.as_str() {
                                    Some(s) => Ok(s.to_owned()),
                                    None => Err(ValidationError::new(vec![ValidationIssue::new(
                                        "expected string",
                                    )])),
                                }
                            })
                        })
                        .await?;
                    res.text(s.to_uppercase());
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    // Async number validator
    server
        .post(
            &ctx,
            "/a",
            Arc::new(|req, res, _next| {
                Box::pin(async move {
                    let n: i64 = req
                        .json_validated(|val| {
                            Box::pin(async move {
                                tokio::time::sleep(Duration::from_millis(1)).await;
                                match val.as_i64() {
                                    Some(n) => Ok(n),
                                    None => Err(ValidationError::new(vec![ValidationIssue::new(
                                        "expected number",
                                    )])),
                                }
                            })
                        })
                        .await?;
                    res.text((n * 2).to_string());
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let p = server.port();

    let r = http_request(
        p,
        "POST",
        "/json",
        &[("content-type", "application/json")],
        Some(br#"{"foo":"bar"}"#),
    )
    .await;
    assert_eq!(r.json(), serde_json::json!({ "foo": "bar" }));

    let r = http_request(p, "POST", "/text", &[], Some(b"hello")).await;
    assert_eq!(r.text(), "HELLO");

    let r = http_request(
        p,
        "POST",
        "/v",
        &[("content-type", "application/json")],
        Some(br#""hello""#),
    )
    .await;
    assert_eq!(r.status, 200);
    assert_eq!(r.text(), "HELLO");

    let r = http_request(
        p,
        "POST",
        "/v",
        &[("content-type", "application/json")],
        Some(br#"{"not":"a string"}"#),
    )
    .await;
    assert_eq!(r.status, 422);
    assert!(
        r.header("content-type")
            .unwrap_or_default()
            .contains("application/json")
    );
    let body = r.json();
    assert_eq!(body["issues"][0]["message"], "expected string");

    let ok = http_request(
        p,
        "POST",
        "/a",
        &[("content-type", "application/json")],
        Some(b"21"),
    )
    .await;
    assert_eq!(ok.status, 200);
    assert_eq!(ok.text(), "42");

    let bad = http_request(
        p,
        "POST",
        "/a",
        &[("content-type", "application/json")],
        Some(br#""nope""#),
    )
    .await;
    assert_eq!(bad.status, 422);

    ctx.fiber().dispose().await.unwrap();
}

// ============================================================================
// 7. Response FormData (boundary, read-back, overwrite, bytes rewrite, empty filename)
// ============================================================================

#[tokio::test]
async fn response_form_data_all_cases() {
    let (ctx, server) = setup_default().await;
    let read_back_bytes = Arc::new(Mutex::new(Vec::<u8>::new()));

    server
        .get(
            &ctx,
            "/form-basic",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    let mut fd = FormData::new();
                    fd.append_text("name", "value");
                    res.form_data(&fd);
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let rb = Arc::clone(&read_back_bytes);
    server
        .get(
            &ctx,
            "/form-readback",
            Arc::new(move |_req, res, _next| {
                let rb = Arc::clone(&rb);
                Box::pin(async move {
                    let mut fd = FormData::new();
                    fd.append_text("name", "value");
                    res.form_data(&fd);
                    *rb.lock().unwrap() = res.read_bytes().await?;
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/form-second",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    let mut first = FormData::new();
                    first.append_text("name", "first");
                    res.form_data(&first);
                    let mut second = FormData::new();
                    second.append_text("name", "second");
                    res.form_data(&second);
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/form-bytes-rewrite",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    let mut fd = FormData::new();
                    fd.append_text("name", "value");
                    res.form_data(&fd);
                    let b = res.read_bytes().await?;
                    res.bytes(b);
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/form-empty-filename",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    let mut fd = FormData::new();
                    fd.append_file("file", "", "application/octet-stream", vec![0xff]);
                    res.form_data(&fd);
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let p = server.port();

    let r = http_request(p, "GET", "/form-basic", &[], None).await;
    assert_eq!(r.status, 200);
    let ct = r.header("content-type").unwrap();
    assert!(ct.starts_with("multipart/form-data; boundary="));
    let parsed = parse_form_data(&ct, &r.body).unwrap();
    assert_eq!(
        parsed.get("name"),
        Some(&FormEntry::Text("value".to_owned()))
    );

    let r = http_request(p, "GET", "/form-readback", &[], None).await;
    assert_eq!(r.body, *read_back_bytes.lock().unwrap());

    let r = http_request(p, "GET", "/form-second", &[], None).await;
    let parsed = parse_form_data(&r.header("content-type").unwrap(), &r.body).unwrap();
    assert_eq!(
        parsed.get("name"),
        Some(&FormEntry::Text("second".to_owned()))
    );

    let r = http_request(p, "GET", "/form-bytes-rewrite", &[], None).await;
    let parsed = parse_form_data(&r.header("content-type").unwrap(), &r.body).unwrap();
    assert_eq!(
        parsed.get("name"),
        Some(&FormEntry::Text("value".to_owned()))
    );

    let r = http_request(p, "GET", "/form-empty-filename", &[], None).await;
    let parsed = parse_form_data(&r.header("content-type").unwrap(), &r.body).unwrap();
    assert_eq!(
        parsed.get("file"),
        Some(&FormEntry::File {
            filename: String::new(),
            content_type: "application/octet-stream".to_owned(),
            bytes: vec![0xff],
        })
    );

    ctx.fiber().dispose().await.unwrap();
}

// ============================================================================
// 8. Response headers & multiple Set-Cookie headers
// ============================================================================

#[tokio::test]
async fn response_headers_and_multiple_set_cookie() {
    let (ctx, server) = setup_default().await;

    server
        .get(
            &ctx,
            "/headers",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.set_header("x-custom", "value").text("ok");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/t",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.text("hi");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/j",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.json(&serde_json::json!({ "a": 1 }))?;
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/ct-before",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.set_header("content-type", "text/html")
                        .text("<p>hi</p>");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/ct-after",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.text("<p>hi</p>")
                        .set_header("content-type", "text/html");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/overwrite",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.text("first").text("second");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/cookies",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.append_header("set-cookie", "session=abc; Path=/; HttpOnly")
                        .append_header("set-cookie", "csrf=xyz; Path=/; SameSite=Strict")
                        .text("ok");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/cookies-response",
            Arc::new(|_req, _res, _next| {
                Box::pin(async move {
                    let resp = HttpResponseData::text(200, "ok")
                        .with_header("set-cookie", "a=1; Path=/")
                        .with_header("set-cookie", "b=2; Path=/");
                    Ok(Some(resp))
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let p = server.port();

    assert_eq!(
        http_request(p, "GET", "/headers", &[], None)
            .await
            .header("x-custom")
            .as_deref(),
        Some("value")
    );

    let r = http_request(p, "GET", "/t", &[], None).await;
    assert!(r.header("content-type").unwrap().starts_with("text/plain"));
    assert_eq!(r.text(), "hi");

    let r = http_request(p, "GET", "/j", &[], None).await;
    assert!(
        r.header("content-type")
            .unwrap()
            .starts_with("application/json")
    );
    assert_eq!(r.json(), serde_json::json!({ "a": 1 }));

    let r = http_request(p, "GET", "/ct-before", &[], None).await;
    assert_eq!(r.header("content-type").as_deref(), Some("text/html"));
    assert_eq!(r.text(), "<p>hi</p>");

    let r = http_request(p, "GET", "/ct-after", &[], None).await;
    assert_eq!(r.header("content-type").as_deref(), Some("text/html"));
    assert_eq!(r.text(), "<p>hi</p>");

    assert_eq!(
        http_request(p, "GET", "/overwrite", &[], None).await.text(),
        "second"
    );

    let r = http_request(p, "GET", "/cookies", &[], None).await;
    assert_eq!(
        r.headers_all("set-cookie"),
        vec![
            "session=abc; Path=/; HttpOnly",
            "csrf=xyz; Path=/; SameSite=Strict",
        ]
    );

    let r = http_request(p, "GET", "/cookies-response", &[], None).await;
    assert_eq!(
        r.headers_all("set-cookie"),
        vec!["a=1; Path=/", "b=2; Path=/"]
    );

    ctx.fiber().dispose().await.unwrap();
}

// ============================================================================
// 9. Stream body concurrent reads (tee)
// ============================================================================

#[tokio::test]
async fn stream_body_concurrent_reads_and_flush() {
    let (ctx, server) = setup_default().await;
    let inspected = Arc::new(Mutex::new(String::new()));
    let concurrent_pair = Arc::new(Mutex::new((String::new(), String::new())));

    let insp = Arc::clone(&inspected);
    server
        .get(
            &ctx,
            "/stream1",
            Arc::new(move |_req, res, _next| {
                let insp = Arc::clone(&insp);
                Box::pin(async move {
                    let s = stream::iter(vec![
                        Ok(cordis_server::Bytes::from_static(b"hello")),
                        Ok(cordis_server::Bytes::from_static(b" ")),
                        Ok(cordis_server::Bytes::from_static(b"world")),
                    ]);
                    res.set_body_stream(Box::pin(s));
                    *insp.lock().unwrap() = res.read_text().await?;
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let pair = Arc::clone(&concurrent_pair);
    server
        .get(
            &ctx,
            "/stream2",
            Arc::new(move |_req, res, _next| {
                let pair = Arc::clone(&pair);
                Box::pin(async move {
                    let s = stream::iter(vec![
                        Ok(cordis_server::Bytes::from_static(b"foo")),
                        Ok(cordis_server::Bytes::from_static(b"bar")),
                    ]);
                    res.set_body_stream(Box::pin(s));
                    let (a, b) = tokio::join!(res.read_text(), res.read_text());
                    *pair.lock().unwrap() = (a?, b?);
                    res.text("done");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let p = server.port();

    let r = http_request(p, "GET", "/stream1", &[], None).await;
    assert_eq!(r.text(), "hello world");
    assert_eq!(*inspected.lock().unwrap(), "hello world");

    let r = http_request(p, "GET", "/stream2", &[], None).await;
    assert_eq!(r.text(), "done");
    assert_eq!(
        *concurrent_pair.lock().unwrap(),
        ("foobar".to_owned(), "foobar".to_owned())
    );

    ctx.fiber().dispose().await.unwrap();
}

// ============================================================================
// 10. Route disposal & fiber-scoped disposal
// ============================================================================

#[tokio::test]
async fn route_disposal_and_fiber_cleanup() {
    let (ctx, server) = setup_default().await;
    let route = server
        .get(
            &ctx,
            "/temp",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.text("exists");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let p = server.port();
    assert_eq!(http_request(p, "GET", "/temp", &[], None).await.status, 200);

    route.dispose();
    assert_eq!(http_request(p, "GET", "/temp", &[], None).await.status, 404);

    // Child fiber registration + automatic cleanup on fiber.dispose()
    let srv_clone = server.clone();
    let plugin = ctx
        .use_component(Component::new(move |sub_ctx| {
            srv_clone
                .get(
                    &sub_ctx,
                    "/plugin-route",
                    Arc::new(|_req, res, _next| {
                        Box::pin(async move {
                            res.text("from-plugin");
                            Ok(None)
                        })
                    }),
                    RouteOptions::default(),
                )
                .map_err(|e| CoreError::custom(e.to_string()))?;
            Ok(EffectOutput::None)
        }))
        .unwrap();
    ctx.flush().await;

    assert_eq!(
        http_request(p, "GET", "/plugin-route", &[], None)
            .await
            .status,
        200
    );

    plugin.dispose().await.unwrap();
    assert_eq!(
        http_request(p, "GET", "/plugin-route", &[], None)
            .await
            .status,
        404
    );

    ctx.fiber().dispose().await.unwrap();
}

// ============================================================================
// 11. publicUrl resolution
// ============================================================================

#[tokio::test]
async fn public_url_resolution_all_cases() {
    let (ctx, server) = setup_default().await;
    assert_eq!(
        server.public_url(),
        format!("http://127.0.0.1:{}", server.port())
    );

    // Wildcard host 0.0.0.0 -> 127.0.0.1
    server.set_host("0.0.0.0");
    assert_eq!(
        server.public_url(),
        format!("http://127.0.0.1:{}", server.port())
    );

    // IPv6 host bracketing
    server.set_host("::1");
    server.set_port(8080);
    assert_eq!(server.public_url(), "http://[::1]:8080");

    // Port 80 & 443 omission
    server.set_host("example.com");
    server.set_port(80);
    assert_eq!(server.public_url(), "http://example.com");
    server.set_port(443);
    assert_eq!(server.public_url(), "https://example.com");

    // Intercept path prefix appended to public_url
    let scoped = ctx.intercept::<Server>(ServerIntercept::with_path("/api"));
    assert_eq!(server.public_url_for(&scoped), "https://example.com/api");
    ctx.fiber().dispose().await.unwrap();

    // Explicit config.public_url with trailing slash trimmed
    let (ctx2, server2) = setup(ServerConfig {
        public_url: Some("https://example.com/".to_owned()),
        ..ServerConfig::default()
    })
    .await;
    assert_eq!(server2.public_url(), "https://example.com");
    ctx2.fiber().dispose().await.unwrap();
}

// ============================================================================
// 12. Error handling & malformed percent-encoded paths
// ============================================================================

#[tokio::test]
async fn error_handling_500_400_malformed_and_claimed_status() {
    let (ctx, server) = setup_default().await;

    server
        .get(
            &ctx,
            "/error",
            Arc::new(|_req, _res, _next| {
                Box::pin(async move { Err(ServerError::internal("test error")) })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/files/:name",
            Arc::new(|req, res, _next| {
                Box::pin(async move {
                    res.text(req.params().get("name").unwrap_or("").to_owned());
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/error-claimed",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.set_status(503);
                    Err(ServerError::internal("test error"))
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let p = server.port();

    assert_eq!(
        http_request(p, "GET", "/error", &[], None).await.status,
        500
    );
    assert_eq!(
        http_request(p, "GET", "/files/%", &[], None).await.status,
        400
    );
    assert_eq!(
        http_request(p, "GET", "/files/%zz", &[], None).await.status,
        400
    );
    assert_eq!(
        http_request(p, "GET", "/missing/%FF", &[], None)
            .await
            .status,
        400
    );
    assert_eq!(
        http_request(p, "GET", "/error-claimed", &[], None)
            .await
            .status,
        503
    );

    ctx.fiber().dispose().await.unwrap();
}

// ============================================================================
// 13. WebSocket routing (all 15 scenarios)
// ============================================================================

#[tokio::test]
async fn websocket_accept_404_400_client_tracking_and_dispose() {
    let (ctx, server) = setup_default().await;
    let route = server
        .ws(&ctx, "/ws", None, RouteOptions::default())
        .unwrap();
    let _param_route = server
        .ws(&ctx, "/ws/:name", None, RouteOptions::default())
        .unwrap();

    let p = server.port();

    // Unmatched -> 404
    let err = WsClient::connect(p, "/no-such-ws").await.err().unwrap();
    assert_eq!(err.status, 404);

    // Malformed percent-encoded upgrade -> 400
    assert_eq!(
        WsClient::connect(p, "/ws/%").await.err().unwrap().status,
        400
    );
    assert_eq!(
        WsClient::connect(p, "/ws/%zz").await.err().unwrap().status,
        400
    );

    // Accept and track clients
    let mut client = WsClient::connect(p, "/ws").await.expect("ws open");
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(route.client_count(), 1);
    assert_eq!(route.clients()[0].ready_state(), WsReadyState::Open);

    // Clean up on client close
    let closed_notify = Arc::new(Notify::new());
    let cn = Arc::clone(&closed_notify);
    route.clients()[0].on_close(move |_, _| cn.notify_one());
    client.send_close().await;
    let _ = tokio::time::timeout(Duration::from_secs(2), closed_notify.notified()).await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(route.client_count(), 0);

    // Close clients on route dispose
    let mut client2 = WsClient::connect(p, "/ws").await.expect("ws open 2");
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(route.client_count(), 1);
    route.dispose();
    assert!(client2.wait_closed().await);

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn websocket_handlers_rejections_and_upgrade_cascade() {
    let (ctx, server) = setup_default().await;
    let p = server.port();

    // Handler with accept & message
    let messages = Arc::new(Mutex::new(Vec::<String>::new()));
    let msgs = Arc::clone(&messages);
    server
        .ws(
            &ctx,
            "/ws-msg",
            Some(Arc::new(move |_req, accept| {
                let msgs = Arc::clone(&msgs);
                Box::pin(async move {
                    let ws = accept().await?;
                    ws.on_message(move |m| {
                        if let WsMessage::Text(t) = m {
                            msgs.lock().unwrap().push(t);
                        }
                    });
                    Ok(None)
                })
            })),
            RouteOptions::default(),
        )
        .unwrap();

    // Handler throws -> 500
    server
        .ws(
            &ctx,
            "/ws-throw",
            Some(Arc::new(|_req, _accept| {
                Box::pin(async move { Err(ServerError::internal("ws error")) })
            })),
            RouteOptions::default(),
        )
        .unwrap();

    // Handler does not accept or return Response -> 500
    server
        .ws(
            &ctx,
            "/ws-noop",
            Some(Arc::new(|_req, _accept| Box::pin(async move { Ok(None) }))),
            RouteOptions::default(),
        )
        .unwrap();

    // Handler returns Response with hop-by-hop headers stripped
    server
        .ws(
            &ctx,
            "/ws-reject",
            Some(Arc::new(|_req, _accept| {
                Box::pin(async move {
                    Ok(Some(
                        HttpResponseData::new(403, b"forbidden reason".to_vec())
                            .with_header("x-reason", "denied")
                            .with_header("keep-alive", "timeout=5")
                            .with_header("connection", "x-hop-only")
                            .with_header("x-hop-only", "secret"),
                    ))
                })
            })),
            RouteOptions::default(),
        )
        .unwrap();

    // Handler returns Response AFTER accept() -> ignored, socket stays functional
    server
        .ws(
            &ctx,
            "/ws-echo-after",
            Some(Arc::new(|_req, accept| {
                Box::pin(async move {
                    let ws = accept().await?;
                    let ws_echo = ws.clone();
                    ws.on_message(move |m| ws_echo.send(m));
                    Ok(Some(HttpResponseData::new(400, b"too late".to_vec())))
                })
            })),
            RouteOptions::default(),
        )
        .unwrap();

    let mut c = WsClient::connect(p, "/ws-msg").await.ok().unwrap();
    c.send_text("hello").await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(*messages.lock().unwrap(), vec!["hello"]);
    c.send_close().await;

    assert_eq!(
        WsClient::connect(p, "/ws-throw")
            .await
            .err()
            .unwrap()
            .status,
        500
    );
    assert_eq!(
        WsClient::connect(p, "/ws-noop").await.err().unwrap().status,
        500
    );

    let rej = WsClient::connect(p, "/ws-reject").await.err().unwrap();
    assert_eq!(rej.status, 403);
    assert_eq!(rej.header("x-reason").as_deref(), Some("denied"));
    assert_eq!(rej.header("keep-alive"), None);
    assert_eq!(rej.header("x-hop-only"), None);
    assert_eq!(rej.text(), "forbidden reason");

    let mut c_echo = WsClient::connect(p, "/ws-echo-after").await.ok().unwrap();
    c_echo.send_text("ping").await;
    let (opcode, payload) = c_echo.read_frame().await.expect("echo frame");
    assert_eq!(opcode, 0x1);
    assert_eq!(String::from_utf8_lossy(&payload), "ping");
    c_echo.send_close().await;

    // server/upgrade cascade: reject with 401
    let disp = ctx
        .events()
        .on_cascade_async::<ServerUpgradeEvent, _>(
            |_payload, _next| {
                Box::pin(async move {
                    Ok(Ok(Some(
                        HttpResponseData::new(401, b"unauthorized".to_vec())
                            .with_header("www-authenticate", "Bearer"),
                    )))
                })
            },
            EventOptions::default(),
        )
        .unwrap();
    let r = WsClient::connect(p, "/ws-msg").await.err().unwrap();
    assert_eq!(r.status, 401);
    assert_eq!(r.header("www-authenticate").as_deref(), Some("Bearer"));
    assert_eq!(r.text(), "unauthorized");
    disp.dispose_sync().unwrap();

    // server/upgrade throws unexpected -> 500
    let disp = ctx
        .events()
        .on_cascade_async::<ServerUpgradeEvent, _>(
            |_payload, _next| {
                Box::pin(async move { Ok(Err(ServerError::internal("upgrade fail"))) })
            },
            EventOptions::default(),
        )
        .unwrap();
    assert_eq!(
        WsClient::connect(p, "/ws-msg").await.err().unwrap().status,
        500
    );
    disp.dispose_sync().unwrap();

    // server/upgrade throws ValidationError -> 422 JSON
    let disp = ctx
        .events()
        .on_cascade_async::<ServerUpgradeEvent, _>(
            |_payload, _next| {
                Box::pin(async move {
                    Ok(Err(ServerError::Validation(ValidationError::new(vec![
                        ValidationIssue::new("invalid upgrade parameter"),
                    ]))))
                })
            },
            EventOptions::default(),
        )
        .unwrap();
    let r = WsClient::connect(p, "/ws-msg").await.err().unwrap();
    assert_eq!(r.status, 422);
    assert!(
        r.header("content-type")
            .unwrap_or_default()
            .contains("application/json")
    );
    assert_eq!(
        r.json()["issues"][0]["message"],
        "invalid upgrade parameter"
    );
    disp.dispose_sync().unwrap();

    // Legacy server/upgrade listener ignores next() return value -> preserves ws handler 418 Response
    server
        .ws(
            &ctx,
            "/ws-418",
            Some(Arc::new(|_req, _accept| {
                Box::pin(async move { Ok(Some(HttpResponseData::new(418, b"rejected".to_vec()))) })
            })),
            RouteOptions::default(),
        )
        .unwrap();
    let disp = ctx
        .events()
        .on_cascade_async::<ServerUpgradeEvent, _>(
            |_payload, next| {
                Box::pin(async move {
                    let _ = next().await?;
                    Ok(Ok(None))
                })
            },
            EventOptions::default(),
        )
        .unwrap();
    let r = WsClient::connect(p, "/ws-418").await.err().unwrap();
    assert_eq!(r.status, 418);
    assert_eq!(r.text(), "rejected");
    disp.dispose_sync().unwrap();

    ctx.fiber().dispose().await.unwrap();
}

// ============================================================================
// 14, 15, 17. Intercept path prefix, RouteOptions, server/route-request,
//             server/route-check bail, and Route.pattern separation
// ============================================================================

#[tokio::test]
async fn intercept_prefix_route_options_route_request_check_and_pattern_separation() {
    let (ctx, server) = setup_default().await;
    let p = server.port();

    // Intercept path prefix + pattern separation
    let api_ctx = ctx.intercept::<Server>(ServerIntercept::with_path("/api"));
    let str_route = server
        .get(
            &api_ctx,
            "/data/:id",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.text("scoped");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();
    let opt_route = server
        .get(
            &api_ctx,
            RoutePath::from("/items{/:id}"),
            Arc::new(|req, res, _next| {
                Box::pin(async move {
                    res.text(req.params().get("id").unwrap_or("all").to_owned());
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    assert_eq!(
        str_route.pattern(),
        &RoutePatternDescriptor::Pattern {
            prefix: "/api".to_owned(),
            pattern: "/data/:id".to_owned(),
            full_pattern: "/api/data/:id".to_owned(),
        }
    );
    assert_eq!(opt_route.pattern().kind(), "pattern");
    assert_eq!(opt_route.pattern().prefix(), "/api");
    let encoded_pattern = opt_route.pattern().to_postcard().unwrap();
    assert_eq!(
        &RoutePatternDescriptor::from_postcard(&encoded_pattern).unwrap(),
        opt_route.pattern()
    );

    let r_opt_all = http_request(p, "GET", "/api/items", &[], None).await;
    assert_eq!(r_opt_all.status, 200);
    assert_eq!(r_opt_all.text(), "all");
    let r_opt_one = http_request(p, "GET", "/api/items/7", &[], None).await;
    assert_eq!(r_opt_one.status, 200);
    assert_eq!(r_opt_one.text(), "7");

    let r1 = http_request(p, "GET", "/api/data/1", &[], None).await;
    assert_eq!(r1.status, 200);
    assert_eq!(r1.text(), "scoped");
    assert_eq!(
        http_request(p, "GET", "/data/1", &[], None).await.status,
        404
    );

    // server/route-check bail rejecting match
    let bail_disp = ctx
        .events()
        .on::<ServerRouteCheckEvent, _>(
            |payload| {
                if payload.req.header("x-deny").as_deref() == Some("1") {
                    Ok(Some(true))
                } else {
                    Ok(None)
                }
            },
            EventOptions::default(),
        )
        .unwrap();
    assert_eq!(
        http_request(p, "GET", "/api/data/1", &[("x-deny", "1")], None)
            .await
            .status,
        404
    );
    bail_disp.dispose_sync().unwrap();

    // RouteOptions & intercept.routes merging + server/route-request
    let captured = Arc::new(Mutex::new(Vec::<(String, RouteOptions)>::new()));
    let cap_clone = Arc::clone(&captured);
    let rr_disp = ctx
        .events()
        .on_cascade_async::<ServerRouteRequestEvent, _>(
            move |payload, next| {
                let cap = Arc::clone(&cap_clone);
                Box::pin(async move {
                    let method = match &payload.route.kind {
                        RouteKind::Http { method } => method.clone(),
                        RouteKind::Ws => "ws".to_owned(),
                    };
                    cap.lock()
                        .unwrap()
                        .push((method, payload.route.options.clone()));
                    next().await
                })
            },
            EventOptions::default(),
        )
        .unwrap();

    let scoped = ctx.intercept::<Server>(
        ServerIntercept::default()
            .with_route(
                "GET /items",
                RouteOptions::new().with_meta(
                    "tags",
                    RouteOptionValue::Array(vec!["b".into(), "c".into()]),
                ),
            )
            .with_route(
                "GET /mix",
                RouteOptions::new()
                    .with_meta("b", 2i64)
                    .with_meta("mode", "strict"),
            )
            .with_route(
                "POST /same",
                RouteOptions::new().with_meta("kind", "post-only"),
            ),
    );

    server
        .get(
            &scoped,
            "/items",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.text("ok");
                    Ok(None)
                })
            }),
            RouteOptions::new().with_meta(
                "tags",
                RouteOptionValue::Array(vec!["a".into(), "b".into()]),
            ),
        )
        .unwrap();

    server
        .get(
            &scoped,
            "/mix",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.text("ok");
                    Ok(None)
                })
            }),
            RouteOptions::new()
                .with_meta("a", 1i64)
                .with_meta("mode", "lax"),
        )
        .unwrap();

    server
        .get(
            &scoped,
            "/same",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.text("g");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();
    server
        .post(
            &scoped,
            "/same",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.text("p");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    http_request(p, "GET", "/items", &[], None).await;
    http_request(p, "GET", "/mix", &[], None).await;
    http_request(p, "GET", "/same", &[], None).await;
    http_request(p, "POST", "/same", &[], None).await;

    let seen = captured.lock().unwrap().clone();
    assert_eq!(seen.len(), 4);
    assert_eq!(
        seen[0].1.metadata.get("tags"),
        Some(&RouteOptionValue::Array(vec!["b".into(), "c".into()]))
    );
    assert_eq!(seen[1].1.metadata.get("a"), Some(&RouteOptionValue::Int(1)));
    assert_eq!(seen[1].1.metadata.get("b"), Some(&RouteOptionValue::Int(2)));
    assert_eq!(
        seen[1].1.metadata.get("mode"),
        Some(&RouteOptionValue::String("strict".to_owned()))
    );
    assert_eq!(seen[2].0, "get");
    assert!(seen[2].1.metadata.is_empty());
    assert_eq!(seen[3].0, "post");
    assert_eq!(
        seen[3].1.metadata.get("kind"),
        Some(&RouteOptionValue::String("post-only".to_owned()))
    );
    rr_disp.dispose_sync().unwrap();

    // Short-circuit in server/route-request
    let reached = Arc::new(AtomicBool::new(false));
    let reached_cb = Arc::clone(&reached);
    let _sc_disp = ctx
        .events()
        .on_cascade_async::<ServerRouteRequestEvent, _>(
            |payload, _next| {
                Box::pin(async move {
                    payload.res.set_status(401).text("blocked");
                    Ok(Ok(None))
                })
            },
            EventOptions::default(),
        )
        .unwrap();
    server
        .get(
            &ctx,
            "/guard",
            Arc::new(move |_req, _res, _next| {
                let reached = Arc::clone(&reached_cb);
                Box::pin(async move {
                    reached.store(true, Ordering::SeqCst);
                    Ok(Some(HttpResponseData::text(200, "ok")))
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let r = http_request(p, "GET", "/guard", &[], None).await;
    assert_eq!(r.status, 401);
    assert_eq!(r.text(), "blocked");
    assert!(!reached.load(Ordering::SeqCst));

    ctx.fiber().dispose().await.unwrap();
}

// ============================================================================
// 16. Request.accepts() header-only negotiation
// ============================================================================

#[tokio::test]
async fn request_accepts_header_only_negotiation() {
    let (ctx, server) = setup_default().await;

    server
        .get(
            &ctx,
            "/negotiate",
            Arc::new(|req, res, _next| {
                Box::pin(async move {
                    res.json(&serde_json::json!({
                        "all": req.accepts_all(),
                        "jsonOrHtml": req.accepts(&["json", "html"]),
                        "arrayMatch": req.accepts(&["text/plain", "application/json"]),
                        "png": req.accepts(&["image/png"]),
                    }))?;
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/no-accept",
            Arc::new(|req, res, _next| {
                Box::pin(async move {
                    req.with_headers_mut(|h| h.delete("accept"));
                    res.json(&serde_json::json!({
                        "all": req.accepts_all(),
                        "first": req.accepts(&["json", "html"]),
                    }))?;
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let p = server.port();

    let r1 = http_request(
        p,
        "GET",
        "/negotiate",
        &[(
            "accept",
            "text/html;q=0.5, application/json;q=0.9, text/*;q=0.8",
        )],
        None,
    )
    .await;
    assert_eq!(
        r1.json(),
        serde_json::json!({
            "all": ["application/json", "text/*", "text/html"],
            "jsonOrHtml": "json",
            "arrayMatch": "application/json",
            "png": null,
        })
    );

    let r2 = http_request(
        p,
        "GET",
        "/negotiate",
        &[("accept", "text/html, application/json;q=0")],
        None,
    )
    .await;
    assert_eq!(
        r2.json(),
        serde_json::json!({
            "all": ["text/html"],
            "jsonOrHtml": "html",
            "arrayMatch": null,
            "png": null,
        })
    );

    let r3 = http_request(p, "GET", "/no-accept", &[], None).await;
    assert_eq!(
        r3.json(),
        serde_json::json!({
            "all": ["*/*"],
            "first": "json",
        })
    );

    ctx.fiber().dispose().await.unwrap();
}

// ============================================================================
// 18. bodyLimit enforcement (default 1 MiB, Content-Length, chunked, stream cancel,
//     all readers, per-route override, opt-out 0 / Unlimited)
// ============================================================================

#[tokio::test]
async fn body_limit_enforcement_all_cases() {
    assert_eq!(DEFAULT_BODY_LIMIT, 1_048_576);
    assert_eq!(
        ServerConfig::default().body_limit,
        BodyLimit::Bytes(1_048_576)
    );

    // Content-Length + chunked + all readers + per-route override
    let (ctx, server) = setup(ServerConfig {
        body_limit: BodyLimit::Bytes(16),
        ..ServerConfig::default()
    })
    .await;

    server
        .post(
            &ctx,
            "/limited",
            Arc::new(|req, res, _next| {
                Box::pin(async move {
                    res.text(req.text().await?);
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .post(
            &ctx,
            "/bytes",
            Arc::new(|req, res, _next| {
                Box::pin(async move {
                    res.text(req.bytes().await?.len().to_string());
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .post(
            &ctx,
            "/json",
            Arc::new(|req, res, _next| {
                Box::pin(async move {
                    let v = req.json_value().await?;
                    res.json(&v)?;
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .post(
            &ctx,
            "/formData",
            Arc::new(|req, res, _next| {
                Box::pin(async move {
                    let fd = req.form_data().await?;
                    res.text(format!("{:?}", fd.get("k")));
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .post(
            &ctx,
            "/large",
            Arc::new(|req, res, _next| {
                Box::pin(async move {
                    res.text(req.text().await?);
                    Ok(None)
                })
            }),
            RouteOptions::new().with_body_limit(BodyLimit::Bytes(64)),
        )
        .unwrap();

    server
        .post(
            &ctx,
            "/unlimited-route",
            Arc::new(|req, res, _next| {
                Box::pin(async move {
                    res.text(req.bytes().await?.len().to_string());
                    Ok(None)
                })
            }),
            RouteOptions::new().with_body_limit(BodyLimit::Unlimited),
        )
        .unwrap();

    let p = server.port();

    // Exact 16 bytes -> 200
    let ok = http_request(p, "POST", "/limited", &[], Some(b"0123456789abcdef")).await;
    assert_eq!(ok.status, 200);
    assert_eq!(ok.text(), "0123456789abcdef");

    // 17 bytes -> 413
    let too_large = http_request(p, "POST", "/limited", &[], Some(b"0123456789abcdef!")).await;
    assert_eq!(too_large.status, 413);
    assert_eq!(
        too_large.json(),
        serde_json::json!({
            "status": 413,
            "message": "Payload Too Large",
            "code": "PAYLOAD_TOO_LARGE",
        })
    );

    // Chunked streaming > 16 bytes -> 413
    let chunked = http_chunked(p, "/limited", &["12345678", "90123456", "overflow"]).await;
    assert_eq!(chunked.status, 413);
    assert_eq!(chunked.json()["code"], "PAYLOAD_TOO_LARGE");

    // Across bytes, json, formData
    let big = vec![b'x'; 32];
    assert_eq!(
        http_request(p, "POST", "/bytes", &[], Some(&big))
            .await
            .status,
        413
    );
    assert_eq!(
        http_request(
            p,
            "POST",
            "/json",
            &[("content-type", "application/json")],
            Some(br#"{"key":"value-exceeding-16-bytes"}"#),
        )
        .await
        .status,
        413
    );
    let mut fd = FormData::new();
    fd.append_text("k", "value-exceeding-16-bytes");
    let (ct, fd_body) = encode_form_data(&fd);
    assert_eq!(
        http_request(
            p,
            "POST",
            "/formData",
            &[("content-type", &ct)],
            Some(&fd_body)
        )
        .await
        .status,
        413
    );

    // Per-route override (64 bytes)
    let r_large = http_request(p, "POST", "/large", &[], Some(&big)).await;
    assert_eq!(r_large.status, 200);
    assert_eq!(r_large.body, big);

    // Per-route opt-out (Unlimited)
    let big_2k = vec![b'z'; 2048];
    let r_unlim = http_request(p, "POST", "/unlimited-route", &[], Some(&big_2k)).await;
    assert_eq!(r_unlim.status, 200);
    assert_eq!(r_unlim.text(), "2048");

    ctx.fiber().dispose().await.unwrap();

    // Server-level opt-out (BodyLimit::from_bytes(0) == Unlimited)
    let (ctx0, server0) = setup(ServerConfig {
        body_limit: BodyLimit::from_bytes(0),
        ..ServerConfig::default()
    })
    .await;
    server0
        .post(
            &ctx0,
            "/unlim0",
            Arc::new(|req, res, _next| {
                Box::pin(async move {
                    res.text(req.bytes().await?.len().to_string());
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();
    let r0 = http_request(server0.port(), "POST", "/unlim0", &[], Some(&big_2k)).await;
    assert_eq!(r0.status, 200);
    assert_eq!(r0.text(), "2048");
    ctx0.fiber().dispose().await.unwrap();

    // Direct stream cancellation test: remaining pulls aborted on bodyLimit
    let pulls = Arc::new(AtomicUsize::new(0));
    let pulls_clone = Arc::clone(&pulls);
    let limited_stream = stream::unfold(0usize, move |n| {
        let pulls = Arc::clone(&pulls_clone);
        async move {
            if n >= 10 {
                return None;
            }
            pulls.fetch_add(1, Ordering::SeqCst);
            Some((Ok(cordis_server::Bytes::from(vec![0u8; 8])), n + 1))
        }
    });
    let req = Request::from_stream(
        "POST",
        "/upload",
        Headers::new(),
        Box::pin(limited_stream),
        BodyLimit::Bytes(10),
    );
    let err = req.bytes().await.expect_err("should fail with 413");
    match err {
        ServerError::Http(http_err) => {
            assert_eq!(http_err.status, 413);
            assert_eq!(http_err.code.as_deref(), Some("PAYLOAD_TOO_LARGE"));
        }
        other => panic!("expected HttpError 413, got {other:?}"),
    }
    assert!(pulls.load(Ordering::SeqCst) < 10);
}

// ============================================================================
// 19. HttpError, JSON parse errors, logging, and server/error cascade
// ============================================================================

#[tokio::test]
async fn http_error_json_parse_errors_logging_and_server_error_cascade() {
    let (ctx, server) = setup_default().await;
    let error_logs = Arc::new(Mutex::new(Vec::<String>::new()));
    let logs_clone = Arc::clone(&error_logs);
    ctx.provide_named(
        "std:logger",
        Arc::new(ServerLogger::new(move |msg| {
            logs_clone.lock().unwrap().push(msg.to_owned());
        })),
    )
    .unwrap();

    let validator_called = Arc::new(AtomicBool::new(false));
    let vc = Arc::clone(&validator_called);
    server
        .post(
            &ctx,
            "/parse",
            Arc::new(move |req, res, _next| {
                let vc = Arc::clone(&vc);
                Box::pin(async move {
                    let val: cordis_server::JsonValue = req
                        .json_validated(move |v| {
                            Box::pin(async move {
                                vc.store(true, Ordering::SeqCst);
                                Ok(v)
                            })
                        })
                        .await?;
                    res.json(&val)?;
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/not-found",
            Arc::new(|_req, _res, _next| {
                Box::pin(async move {
                    let mut details = BTreeMap::new();
                    details.insert("id".to_owned(), RouteOptionValue::String("42".to_owned()));
                    Err(HttpError::new(404, Some("User not found"))
                        .with_code("USER_NOT_FOUND")
                        .with_details(RouteOptionValue::Map(details))
                        .with_header("x-error-id", "err-42")
                        .into())
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/rate-limited",
            Arc::new(|_req, _res, _next| {
                Box::pin(async move {
                    Err(HttpError::new(429, None::<String>)
                        .with_header("retry-after", "60")
                        .into())
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/upstream-503",
            Arc::new(|_req, _res, _next| {
                Box::pin(async move { Err(HttpError::new(503, Some("Maintenance")).into()) })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/boom",
            Arc::new(|_req, _res, _next| {
                Box::pin(
                    async move { Err(ServerError::internal("secret database password leaked")) },
                )
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/claimed-http-error",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.set_status(202)
                        .set_header("x-preserved", "yes")
                        .text("already written");
                    Err(HttpError::new(400, Some("Too late")).into())
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let p = server.port();

    // Malformed & empty JSON -> 400 INVALID_JSON, validator not called, no error logs
    let r = http_request(
        p,
        "POST",
        "/parse",
        &[("content-type", "application/json")],
        Some(b"{invalid"),
    )
    .await;
    assert_eq!(r.status, 400);
    assert_eq!(
        r.json(),
        serde_json::json!({
            "status": 400,
            "message": "Invalid JSON body",
            "code": "INVALID_JSON",
        })
    );
    let r_empty = http_request(
        p,
        "POST",
        "/parse",
        &[("content-type", "application/json")],
        Some(b""),
    )
    .await;
    assert_eq!(r_empty.status, 400);
    assert_eq!(r_empty.json()["code"], "INVALID_JSON");
    assert!(!validator_called.load(Ordering::SeqCst));
    assert!(error_logs.lock().unwrap().is_empty());

    // 404 & 429 HttpError
    let r404 = http_request(p, "GET", "/not-found", &[], None).await;
    assert_eq!(r404.status, 404);
    assert_eq!(r404.header("x-error-id").as_deref(), Some("err-42"));
    assert_eq!(
        r404.json(),
        serde_json::json!({
            "status": 404,
            "message": "User not found",
            "code": "USER_NOT_FOUND",
            "details": { "id": "42" },
        })
    );

    let r429 = http_request(p, "GET", "/rate-limited", &[], None).await;
    assert_eq!(r429.status, 429);
    assert_eq!(r429.header("retry-after").as_deref(), Some("60"));
    assert_eq!(
        r429.json(),
        serde_json::json!({
            "status": 429,
            "message": "Too Many Requests",
        })
    );
    assert!(error_logs.lock().unwrap().is_empty());

    // 503 HttpError logs
    let r503 = http_request(p, "GET", "/upstream-503", &[], None).await;
    assert_eq!(r503.status, 503);
    assert_eq!(error_logs.lock().unwrap().len(), 1);

    // Unexpected 500 does not leak internal message
    let r500 = http_request(p, "GET", "/boom", &[], None).await;
    assert_eq!(r500.status, 500);
    assert!(!r500.text().contains("secret database password"));
    assert_eq!(
        r500.json(),
        serde_json::json!({
            "status": 500,
            "message": "Internal Server Error",
        })
    );
    assert_eq!(error_logs.lock().unwrap().len(), 2);

    // Claimed response preserved
    let r_claimed = http_request(p, "GET", "/claimed-http-error", &[], None).await;
    assert_eq!(r_claimed.status, 202);
    assert_eq!(r_claimed.header("x-preserved").as_deref(), Some("yes"));
    assert_eq!(r_claimed.text(), "already written");

    // server/error cascade listener + fiber disposal
    server
        .get(
            &ctx,
            "/fail",
            Arc::new(|_req, _res, _next| {
                Box::pin(async move {
                    Err(HttpError::new(403, Some("Denied"))
                        .with_code("DENIED")
                        .into())
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let plugin = ctx
        .use_component(Component::new(|sub_ctx| {
            sub_ctx.events().on_cascade_async::<ServerErrorEvent, _>(
                |payload, _next| {
                    Box::pin(async move {
                        let (status, code) = match &payload.error {
                            ServerError::Http(e) => (
                                e.status,
                                e.code.clone().unwrap_or_else(|| "UNKNOWN".to_owned()),
                            ),
                            _ => (500, "UNKNOWN".to_owned()),
                        };
                        payload
                            .res
                            .set_status(status)
                            .set_header("x-custom-error-handler", "true")
                            .json(&serde_json::json!({
                                "handledBy": "plugin",
                                "path": payload.req.path(),
                                "code": code,
                            }))
                            .map_err(|e| CoreError::custom(e.to_string()))?;
                        Ok(Ok(()))
                    })
                },
                EventOptions::default(),
            )?;
            Ok(EffectOutput::None)
        }))
        .unwrap();
    ctx.flush().await;

    let custom = http_request(p, "GET", "/fail", &[], None).await;
    assert_eq!(custom.status, 403);
    assert_eq!(
        custom.header("x-custom-error-handler").as_deref(),
        Some("true")
    );
    assert_eq!(custom.json()["handledBy"], "plugin");

    plugin.dispose().await.unwrap();
    let fallback = http_request(p, "GET", "/fail", &[], None).await;
    assert_eq!(fallback.status, 403);
    assert_eq!(fallback.header("x-custom-error-handler"), None);
    assert_eq!(fallback.json()["code"], "DENIED");

    // server/error observe and delegate to next()
    let observed = Arc::new(AtomicUsize::new(0));
    let obs = Arc::clone(&observed);
    ctx.events()
        .on_cascade_async::<ServerErrorEvent, _>(
            move |_payload, next| {
                let obs = Arc::clone(&obs);
                Box::pin(async move {
                    obs.fetch_add(1, Ordering::SeqCst);
                    next().await
                })
            },
            EventOptions::default(),
        )
        .unwrap();

    let r_obs = http_request(p, "GET", "/fail", &[], None).await;
    assert_eq!(r_obs.status, 403);
    assert_eq!(observed.load(Ordering::SeqCst), 1);

    ctx.fiber().dispose().await.unwrap();
}

// ============================================================================
// 21. Graceful shutdown and keep-alive drain
// ============================================================================

#[tokio::test]
async fn graceful_shutdown_defaults_and_idle_keepalive() {
    let defaults = ServerConfig::default();
    assert_eq!(
        defaults.force_close_connections,
        ForceCloseConnections::Idle
    );
    assert!(defaults.return_503_on_closing);
    assert_eq!(defaults.close_timeout_ms, Some(DEFAULT_CLOSE_TIMEOUT_MS));
    assert_eq!(DEFAULT_CLOSE_TIMEOUT_MS, 10_000);

    let (ctx, server) = setup_default().await;
    server
        .get(
            &ctx,
            "/ping",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.text("pong");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    // Hold an idle HTTP/1.1 keep-alive connection open
    let mut sock = TcpStream::connect(("127.0.0.1", server.port()))
        .await
        .unwrap();
    sock.write_all(b"GET /ping HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n")
        .await
        .unwrap();
    let mut buf = [0u8; 512];
    let n = sock.read(&mut buf).await.unwrap();
    assert!(String::from_utf8_lossy(&buf[..n]).contains("pong"));

    let started = Instant::now();
    ctx.fiber().dispose().await.unwrap();
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[tokio::test]
async fn graceful_shutdown_503_on_closing_and_ws_503_and_opt_out() {
    // Case A: return_503_on_closing = true (HTTP pipelined follow-up)
    let (ctx, server) = setup_default().await;
    let (started_tx, started_rx) = oneshot::channel::<()>();
    let started_tx = Arc::new(Mutex::new(Some(started_tx)));
    let (release_tx, release_rx) = oneshot::channel::<()>();
    let release_rx = Arc::new(tokio::sync::Mutex::new(Some(release_rx)));

    server
        .get(
            &ctx,
            "/slow",
            Arc::new(move |_req, res, _next| {
                let stx = Arc::clone(&started_tx);
                let rrx = Arc::clone(&release_rx);
                Box::pin(async move {
                    if let Some(tx) = stx.lock().unwrap().take() {
                        let _ = tx.send(());
                    }
                    if let Some(rx) = rrx.lock().await.take() {
                        let _ = rx.await;
                    }
                    res.text("completed");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();
    server
        .get(
            &ctx,
            "/fast",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.text("ok");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let mut sock = TcpStream::connect(("127.0.0.1", server.port()))
        .await
        .unwrap();
    sock.write_all(b"GET /slow HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n")
        .await
        .unwrap();
    started_rx.await.unwrap();

    let dispose_fut = ctx.fiber().dispose();
    tokio::pin!(dispose_fut);
    tokio::select! {
        _ = &mut dispose_fut => panic!("dispose should wait for /slow"),
        _ = tokio::time::sleep(Duration::from_millis(30)) => {}
    }
    assert!(server.closing());

    // Send follow-up request on same active keep-alive socket while closing
    sock.write_all(b"GET /fast HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n")
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    let _ = release_tx.send(());

    let mut raw = Vec::new();
    let (_, _) = tokio::join!(dispose_fut, sock.read_to_end(&mut raw));
    let raw_str = String::from_utf8_lossy(&raw);
    assert!(raw_str.contains("200 OK"), "raw={raw_str}");
    assert!(raw_str.contains("completed"), "raw={raw_str}");
    assert!(raw_str.contains("503 Service Unavailable"), "raw={raw_str}");
    assert!(
        raw_str.to_ascii_lowercase().contains("connection: close"),
        "raw={raw_str}"
    );

    // Case B: WebSocket upgrade arriving during closing -> 503 + Connection: close
    let (ctx2, server2) = setup_default().await;
    let (stx2, srx2) = oneshot::channel::<()>();
    let stx2 = Arc::new(Mutex::new(Some(stx2)));
    let (rtx2, rrx2) = oneshot::channel::<()>();
    let rrx2 = Arc::new(tokio::sync::Mutex::new(Some(rrx2)));

    server2
        .get(
            &ctx2,
            "/slow",
            Arc::new(move |_req, res, _next| {
                let stx = Arc::clone(&stx2);
                let rrx = Arc::clone(&rrx2);
                Box::pin(async move {
                    if let Some(tx) = stx.lock().unwrap().take() {
                        let _ = tx.send(());
                    }
                    if let Some(rx) = rrx.lock().await.take() {
                        let _ = rx.await;
                    }
                    res.text("done");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();
    server2
        .ws(&ctx2, "/ws", None, RouteOptions::default())
        .unwrap();

    let mut sock2 = TcpStream::connect(("127.0.0.1", server2.port()))
        .await
        .unwrap();
    sock2
        .write_all(b"GET /slow HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n")
        .await
        .unwrap();
    srx2.await.unwrap();

    let dispose2 = ctx2.fiber().dispose();
    tokio::pin!(dispose2);
    tokio::select! {
        _ = &mut dispose2 => panic!("dispose2 should wait for /slow"),
        _ = tokio::time::sleep(Duration::from_millis(30)) => {}
    }

    sock2
        .write_all(
            b"GET /ws HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    let _ = rtx2.send(());

    let mut raw2 = Vec::new();
    let (_, _) = tokio::join!(dispose2, sock2.read_to_end(&mut raw2));
    let raw2_str = String::from_utf8_lossy(&raw2);
    assert!(
        raw2_str.contains("503 Service Unavailable"),
        "raw2={raw2_str}"
    );
    assert!(
        raw2_str.to_ascii_lowercase().contains("connection: close"),
        "raw2={raw2_str}"
    );

    // Case C: return_503_on_closing = false allows requests during closing
    let (ctx3, server3) = setup(ServerConfig {
        return_503_on_closing: false,
        ..ServerConfig::default()
    })
    .await;
    let (stx3, srx3) = oneshot::channel::<()>();
    let stx3 = Arc::new(Mutex::new(Some(stx3)));
    let (rtx3, rrx3) = oneshot::channel::<()>();
    let rrx3 = Arc::new(tokio::sync::Mutex::new(Some(rrx3)));

    server3
        .get(
            &ctx3,
            "/slow",
            Arc::new(move |_req, res, _next| {
                let stx = Arc::clone(&stx3);
                let rrx = Arc::clone(&rrx3);
                Box::pin(async move {
                    if let Some(tx) = stx.lock().unwrap().take() {
                        let _ = tx.send(());
                    }
                    if let Some(rx) = rrx.lock().await.take() {
                        let _ = rx.await;
                    }
                    res.text("done");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();
    server3
        .get(
            &ctx3,
            "/fast",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.text("ok");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let mut sock3 = TcpStream::connect(("127.0.0.1", server3.port()))
        .await
        .unwrap();
    sock3
        .write_all(b"GET /slow HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n")
        .await
        .unwrap();
    srx3.await.unwrap();

    let dispose3 = ctx3.fiber().dispose();
    tokio::pin!(dispose3);
    tokio::select! {
        _ = &mut dispose3 => panic!("dispose3 should wait for /slow"),
        _ = tokio::time::sleep(Duration::from_millis(30)) => {}
    }

    sock3
        .write_all(b"GET /fast HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    let _ = rtx3.send(());

    let mut raw3 = Vec::new();
    let (_, _) = tokio::join!(dispose3, sock3.read_to_end(&mut raw3));
    let raw3_str = String::from_utf8_lossy(&raw3);
    assert!(raw3_str.contains("done"), "raw3={raw3_str}");
    assert_eq!(raw3_str.matches("200 OK").count(), 2, "raw3={raw3_str}");
    assert!(!raw3_str.contains("503"), "raw3={raw3_str}");
}

#[tokio::test]
async fn graceful_shutdown_close_timeout_escalation_and_force_close() {
    // Timeout escalation
    let (ctx, server) = setup(ServerConfig {
        close_timeout_ms: Some(100),
        ..ServerConfig::default()
    })
    .await;
    let (stx, srx) = oneshot::channel::<()>();
    let stx = Arc::new(Mutex::new(Some(stx)));
    server
        .get(
            &ctx,
            "/hang",
            Arc::new(move |_req, _res, _next| {
                let stx = Arc::clone(&stx);
                Box::pin(async move {
                    if let Some(tx) = stx.lock().unwrap().take() {
                        let _ = tx.send(());
                    }
                    std::future::pending::<()>().await;
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let port = server.port();
    let hang_task = tokio::spawn(async move {
        let mut sock = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let _ = sock
            .write_all(b"GET /hang HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await;
        let mut buf = Vec::new();
        let _ = sock.read_to_end(&mut buf).await;
        buf
    });
    srx.await.unwrap();

    let started = Instant::now();
    ctx.fiber().dispose().await.unwrap();
    let elapsed = started.elapsed();
    assert!(elapsed >= Duration::from_millis(80), "elapsed={elapsed:?}");
    assert!(elapsed < Duration::from_secs(3), "elapsed={elapsed:?}");
    let _ = tokio::time::timeout(Duration::from_secs(2), hang_task).await;

    // Immediate force close
    let (ctx2, server2) = setup(ServerConfig {
        force_close_connections: ForceCloseConnections::Force,
        close_timeout_ms: Some(10_000),
        ..ServerConfig::default()
    })
    .await;
    let (stx2, srx2) = oneshot::channel::<()>();
    let stx2 = Arc::new(Mutex::new(Some(stx2)));
    server2
        .get(
            &ctx2,
            "/hang",
            Arc::new(move |_req, _res, _next| {
                let stx = Arc::clone(&stx2);
                Box::pin(async move {
                    if let Some(tx) = stx.lock().unwrap().take() {
                        let _ = tx.send(());
                    }
                    std::future::pending::<()>().await;
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let port2 = server2.port();
    let hang_task2 = tokio::spawn(async move {
        let mut sock = TcpStream::connect(("127.0.0.1", port2)).await.unwrap();
        let _ = sock
            .write_all(b"GET /hang HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await;
        let mut buf = Vec::new();
        let _ = sock.read_to_end(&mut buf).await;
        buf
    });
    srx2.await.unwrap();

    let started2 = Instant::now();
    ctx2.fiber().dispose().await.unwrap();
    assert!(started2.elapsed() < Duration::from_secs(2));
    let _ = tokio::time::timeout(Duration::from_secs(2), hang_task2).await;
}

// ============================================================================
// 22. Postcard serialization round-trips & WASM-only plugin route registration
// ============================================================================

#[tokio::test]
async fn postcard_round_trips_and_wasm_plugin_route() {
    // ServerConfig round-trip
    let cfg = ServerConfig {
        host: "0.0.0.0".to_owned(),
        port: 8080,
        max_port: Some(8090),
        public_url: Some("https://cordis.example".to_owned()),
        body_limit: BodyLimit::Bytes(65536),
        force_close_connections: ForceCloseConnections::Idle,
        return_503_on_closing: true,
        close_timeout_ms: Some(5000),
        workers: Some(4),
        compression: cordis_server::CompressionConfig::default(),
        request_id_header: Some("x-correlation-id".to_owned()),
        max_payload: 2_097_152,
        heartbeat_interval_ms: Some(15_000),
        heartbeat_timeout_ms: Some(5_000),
        keep_alive_ms: 20_000,
        client_request_timeout_ms: 8_000,
        request_timeout_ms: 15_000,
        max_connections: 2048,
        max_header_bytes: 32_768,
        security_headers: cordis_server::SecurityHeadersConfig {
            enabled: true,
            x_content_type_options: Some("nosniff".to_owned()),
            x_frame_options: Some("SAMEORIGIN".to_owned()),
            referrer_policy: None,
            custom: vec![("x-custom-sec".to_owned(), "strict".to_owned())],
        },
        health: cordis_server::HealthProbeConfig {
            enabled: true,
            liveness_path: "/livez".to_owned(),
            readiness_path: "/ready".to_owned(),
            indicator_timeout_ms: 1_500,
        },
        error_format: cordis_server::ErrorFormat::ProblemDetails,
        tls: None,
    };
    let encoded_cfg = cfg.to_postcard().expect("encode config");
    assert_eq!(ServerConfig::from_postcard(&encoded_cfg).unwrap(), cfg);

    // Default ServerConfig postcard round-trip
    let default_cfg = ServerConfig::default();
    assert_eq!(
        ServerConfig::from_postcard(&default_cfg.to_postcard().unwrap()).unwrap(),
        default_cfg
    );

    // RouteDescriptor + RoutePatternDescriptor + RouteOptions round-trip
    let desc = RouteDescriptor {
        id: 7,
        kind: RouteKind::Http {
            method: "get".to_owned(),
        },
        pattern: RoutePatternDescriptor::Pattern {
            prefix: "/api".to_owned(),
            pattern: "/users/:id".to_owned(),
            full_pattern: "/api/users/:id".to_owned(),
        },
        options: RouteOptions::new()
            .with_body_limit(BodyLimit::Bytes(4096))
            .with_meta("role", "admin"),
    };
    let encoded_desc = desc.to_postcard().expect("encode route descriptor");
    assert_eq!(RouteDescriptor::from_postcard(&encoded_desc).unwrap(), desc);

    // ErrorEnvelope round-trip
    let err_env = HttpError::new(404, Some("Missing"))
        .with_code("NOT_FOUND")
        .with_details(RouteOptionValue::Int(42))
        .with_header("x-err", "1")
        .to_envelope();
    let encoded_err = err_env.to_postcard().expect("encode error envelope");
    assert_eq!(ErrorEnvelope::from_postcard(&encoded_err).unwrap(), err_env);

    // WasmRequestEnvelope & WasmResponseEnvelope round-trip
    let wasm_req = WasmRequestEnvelope {
        method: "POST".to_owned(),
        url: "/wasm/42?q=ok".to_owned(),
        path: "/wasm/42".to_owned(),
        query: vec![("q".to_owned(), "ok".to_owned())],
        headers: vec![("x-token".to_owned(), "abc".to_owned())],
        params: BTreeMap::from([("id".to_owned(), "42".to_owned())]),
        body: b"ping".to_vec(),
    };
    let req_bytes = wasm_req.to_postcard().unwrap();
    assert_eq!(
        WasmRequestEnvelope::from_postcard(&req_bytes).unwrap(),
        wasm_req
    );

    let wasm_res = WasmResponseEnvelope::text("pong");
    let res_bytes = wasm_res.to_postcard().unwrap();
    assert_eq!(
        WasmResponseEnvelope::from_postcard(&res_bytes).unwrap(),
        wasm_res
    );

    // Live WASM plugin route over postcard envelope
    let (ctx, server) = setup_default().await;
    let wasm_handler = wrap_wasm_handler(|req| {
        let id = req.params.get("id").cloned().unwrap_or_default();
        let body = String::from_utf8_lossy(&req.body).into_owned();
        let mut resp = WasmResponseEnvelope::text(format!("wasm:{id}:{body}"));
        resp.headers
            .push(("x-plugin-runtime".to_owned(), "wasm-postcard".to_owned()));
        Ok(resp)
    });

    server
        .register_wasm_route(
            &ctx,
            "post",
            "/wasm/:id",
            wasm_handler,
            RouteOptions::default(),
        )
        .unwrap();

    let r = http_request(server.port(), "POST", "/wasm/99", &[], Some(b"hello-wasm")).await;
    assert_eq!(r.status, 200);
    assert_eq!(
        r.header("x-plugin-runtime").as_deref(),
        Some("wasm-postcard")
    );
    assert_eq!(r.text(), "wasm:99:hello-wasm");

    // Async WASM plugin route using canonical HttpRequestEnvelope / HttpResponseEnvelope
    let async_wasm_handler = wrap_async_wasm_handler(|req: HttpRequestEnvelope| async move {
        tokio::task::yield_now().await;
        let id = req.params.get("id").cloned().unwrap_or_default();
        let mut resp =
            HttpResponseEnvelope::text(format!("async-wasm:{id}")).with_status_text("Async OK");
        resp.headers
            .push(("x-async-wasm".to_owned(), "true".to_owned()));
        Ok(resp)
    });
    server
        .register_wasm_route(
            &ctx,
            "get",
            "/wasm-async/:id",
            async_wasm_handler,
            RouteOptions::default(),
        )
        .unwrap();

    let r2 = http_request(server.port(), "GET", "/wasm-async/77", &[], None).await;
    assert_eq!(r2.status, 200);
    assert_eq!(r2.header("x-async-wasm").as_deref(), Some("true"));
    assert_eq!(r2.text(), "async-wasm:77");

    ctx.fiber().dispose().await.unwrap();
}

// ============================================================================
// 26. RouteIndex: 500-route dispatch, registration order, single-pass Allow,
//     fiber disposal snapshot swap, and MAX_COMBINATIONS rejection
// ============================================================================

#[tokio::test]
async fn route_index_500_routes_registration_order_allow_and_snapshot_swap() {
    let (ctx, server) = setup_default().await;

    // 1. Register 500 routes (400 static + 100 radix parameterized).
    for i in 0..400 {
        let path = format!("/bench/static-{i}");
        let label = format!("static-{i}");
        server
            .get(
                &ctx,
                path,
                Arc::new(move |_req, res, _next| {
                    let label = label.clone();
                    Box::pin(async move {
                        res.text(label);
                        Ok(None)
                    })
                }),
                RouteOptions::default(),
            )
            .unwrap();
    }
    for i in 0..100 {
        let path = format!("/bench/radix-{i}/:item");
        let group = format!("radix-{i}");
        server
            .get(
                &ctx,
                path,
                Arc::new(move |req, res, _next| {
                    let group = group.clone();
                    Box::pin(async move {
                        let item = req.params().get("item").unwrap_or("").to_owned();
                        res.text(format!("{group}:{item}"));
                        Ok(None)
                    })
                }),
                RouteOptions::default(),
            )
            .unwrap();
    }

    let p = server.port();

    // Verify O(1) static and O(segments) radix lookups on the last registered routes.
    let r = http_request(p, "GET", "/bench/static-399", &[], None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.text(), "static-399");

    // Case-insensitive path lookup on static route.
    let r = http_request(p, "GET", "/BENCH/Static-399/", &[], None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.text(), "static-399");

    let r = http_request(p, "GET", "/bench/radix-99/hello%20world", &[], None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.text(), "radix-99:hello world");

    // 405 & OPTIONS 204 Allow accuracy from single candidate pass.
    let r = http_request(p, "POST", "/bench/static-399", &[], None).await;
    assert_eq!(r.status, 405);
    assert_eq!(r.header("allow").as_deref(), Some("GET, HEAD"));

    let r = http_request(p, "OPTIONS", "/bench/radix-99/probe", &[], None).await;
    assert_eq!(r.status, 204);
    assert_eq!(r.header("allow").as_deref(), Some("GET, HEAD"));

    // 2. Registration-order preservation across wildcard (radix), complex, param (radix), and static routes.
    let order = Arc::new(Mutex::new(Vec::<String>::new()));

    let o0 = Arc::clone(&order);
    server
        .all(
            &ctx,
            "/ordered{/*rest}",
            Arc::new(move |_req, _res, next| {
                let o = Arc::clone(&o0);
                Box::pin(async move {
                    o.lock().unwrap().push("wildcard".to_owned());
                    next().await
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let o1 = Arc::clone(&order);
    server
        .get(
            &ctx,
            "/ordered/:name.json",
            Arc::new(move |req, _res, next| {
                let o = Arc::clone(&o1);
                Box::pin(async move {
                    let name = req.params().get("name").unwrap_or("").to_owned();
                    o.lock().unwrap().push(format!("complex:{name}"));
                    next().await
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let o2 = Arc::clone(&order);
    server
        .get(
            &ctx,
            "/ordered/:file",
            Arc::new(move |req, _res, next| {
                let o = Arc::clone(&o2);
                Box::pin(async move {
                    let file = req.params().get("file").unwrap_or("").to_owned();
                    o.lock().unwrap().push(format!("radix:{file}"));
                    next().await
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let o3 = Arc::clone(&order);
    server
        .get(
            &ctx,
            "/ordered/data.json",
            Arc::new(move |_req, res, _next| {
                let o = Arc::clone(&o3);
                Box::pin(async move {
                    o.lock().unwrap().push("static".to_owned());
                    res.text("done");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let r = http_request(p, "GET", "/ordered/data.json", &[], None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.text(), "done");
    assert_eq!(
        *order.lock().unwrap(),
        vec![
            "wildcard".to_owned(),
            "complex:data".to_owned(),
            "radix:data.json".to_owned(),
            "static".to_owned(),
        ]
    );

    // 3. Single-pass `server/route-check` invocation count & `Allow` accuracy.
    let check_calls = Arc::new(AtomicUsize::new(0));
    let check_calls_cb = Arc::clone(&check_calls);
    let _check_disp = ctx
        .events()
        .on::<ServerRouteCheckEvent, _>(
            move |payload| {
                if payload.req.path() == "/guarded" {
                    check_calls_cb.fetch_add(1, Ordering::SeqCst);
                    if payload.req.header("x-block").as_deref() == Some("1") {
                        return Ok(Some(true));
                    }
                }
                Ok(None)
            },
            EventOptions::default(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/guarded",
            Arc::new(|_req, _res, next| Box::pin(async move { next().await })),
            RouteOptions::default(),
        )
        .unwrap();
    server
        .post(
            &ctx,
            "/guarded",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.text("posted");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    // GET passes through via next() without claiming -> 405 with Allow: GET, HEAD, POST
    // and each of the 2 routes is checked at most once (not re-checked in 405 pass).
    check_calls.store(0, Ordering::SeqCst);
    let r = http_request(p, "GET", "/guarded", &[], None).await;
    assert_eq!(r.status, 405);
    assert_eq!(r.header("allow").as_deref(), Some("GET, HEAD, POST"));
    assert_eq!(check_calls.load(Ordering::SeqCst), 2);

    // Blocked by server/route-check -> 404.
    let r = http_request(p, "GET", "/guarded", &[("x-block", "1")], None).await;
    assert_eq!(r.status, 404);

    // 4. Fiber disposal snapshot swap.
    let srv_clone = server.clone();
    let plugin = ctx
        .use_component(Component::new(move |sub_ctx| {
            srv_clone
                .get(
                    &sub_ctx,
                    "/ephemeral/:id",
                    Arc::new(|req, res, _next| {
                        Box::pin(async move {
                            res.text(format!("live:{}", req.params().get("id").unwrap_or("")));
                            Ok(None)
                        })
                    }),
                    RouteOptions::default(),
                )
                .map_err(|e| CoreError::custom(e.to_string()))?;
            Ok(EffectOutput::None)
        }))
        .unwrap();
    ctx.flush().await;

    let r = http_request(p, "GET", "/ephemeral/42", &[], None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.text(), "live:42");

    plugin.dispose().await.unwrap();

    let r = http_request(p, "GET", "/ephemeral/42", &[], None).await;
    assert_eq!(r.status, 404);
    // Existing routes remain intact after snapshot swap.
    let r = http_request(p, "GET", "/bench/static-399", &[], None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.text(), "static-399");

    // 5. Optional-group MAX_COMBINATIONS (256) rejection at registration time.
    let too_many_groups = format!("/{}end", "{a}".repeat(9));
    let reg_err = server.get(
        &ctx,
        too_many_groups,
        Arc::new(|_req, res, _next| {
            Box::pin(async move {
                res.text("unreachable");
                Ok(None)
            })
        }),
        RouteOptions::default(),
    );
    assert!(reg_err.is_err());

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn streaming_ttfb_first_chunk_arrives_before_producer_closes() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    let (ctx, server) = setup(ServerConfig::default()).await;
    let release_second = Arc::new(tokio::sync::Notify::new());
    let release_for_route = Arc::clone(&release_second);

    server
        .get(
            &ctx,
            "/live-stream",
            Arc::new(move |_req, res, _next| {
                let release = Arc::clone(&release_for_route);
                Box::pin(async move {
                    res.set_header("content-type", "text/plain");
                    let s = stream::unfold(0u8, move |step| {
                        let release = Arc::clone(&release);
                        async move {
                            match step {
                                0 => {
                                    Some((Ok(cordis_server::Bytes::from_static(b"chunk-one-")), 1))
                                }
                                1 => {
                                    release.notified().await;
                                    Some((Ok(cordis_server::Bytes::from_static(b"chunk-two")), 2))
                                }
                                _ => None,
                            }
                        }
                    });
                    res.set_body_stream(Box::pin(s));
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let mut sock = TcpStream::connect(("127.0.0.1", server.port()))
        .await
        .unwrap();
    let req = format!(
        "GET /live-stream HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
        server.port()
    );
    sock.write_all(req.as_bytes()).await.unwrap();

    // Wait until the first chunk arrives BEFORE notifying the producer to emit chunk 2.
    let mut received = Vec::new();
    let mut buf = [0u8; 1024];
    let first_chunk_arrived = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let n = sock.read(&mut buf).await.unwrap();
            assert!(n > 0, "socket closed before first chunk arrived");
            received.extend_from_slice(&buf[..n]);
            if String::from_utf8_lossy(&received).contains("chunk-one-") {
                break;
            }
        }
    })
    .await;
    assert!(
        first_chunk_arrived.is_ok(),
        "first chunk did not arrive before producer closed"
    );
    assert!(
        !String::from_utf8_lossy(&received).contains("chunk-two"),
        "second chunk should not have been emitted yet"
    );

    // Release the second chunk and verify the complete response finishes.
    release_second.notify_one();
    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), sock.read_to_end(&mut rest))
        .await
        .expect("stream did not finish")
        .unwrap();
    received.extend_from_slice(&rest);
    let full = String::from_utf8_lossy(&received);
    assert!(full.contains("chunk-one-"));
    assert!(full.contains("chunk-two"));

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn head_unconditionally_strips_body_and_preserves_content_length() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    let (ctx, server) = setup(ServerConfig::default()).await;
    let stream_polls = Arc::new(AtomicUsize::new(0));
    let polls_for_route = Arc::clone(&stream_polls);

    server
        .all(
            &ctx,
            "/head-text",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.text("hello head text");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .all(
            &ctx,
            "/head-bytes",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.set_header("content-type", "application/octet-stream");
                    res.bytes(vec![0xAB; 42]);
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .all(
            &ctx,
            "/head-stream",
            Arc::new(move |_req, res, _next| {
                let polls = Arc::clone(&polls_for_route);
                Box::pin(async move {
                    res.set_header("content-type", "application/octet-stream");
                    res.set_header("content-length", "128");
                    let s = stream::unfold(0u8, move |step| {
                        let polls = Arc::clone(&polls);
                        async move {
                            polls.fetch_add(1, Ordering::SeqCst);
                            if step == 0 {
                                Some((Ok(cordis_server::Bytes::from(vec![1u8; 128])), 1))
                            } else {
                                None
                            }
                        }
                    });
                    res.set_body_stream(Box::pin(s));
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    async fn raw_head(port: u16, path: &str) -> (u16, String, Vec<u8>) {
        let mut sock = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let req = format!(
            "HEAD {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAccept-Encoding: br, gzip\r\nConnection: close\r\n\r\n"
        );
        sock.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        sock.read_to_end(&mut buf).await.unwrap();
        let pos = buf
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("missing CRLFCRLF");
        let head = String::from_utf8_lossy(&buf[..pos]).into_owned();
        let status = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse::<u16>().ok())
            .unwrap_or(0);
        let body = buf[pos + 4..].to_vec();
        (status, head, body)
    }

    let (s1, h1, b1) = raw_head(server.port(), "/head-text").await;
    assert_eq!(s1, 200);
    assert!(b1.is_empty(), "HEAD /head-text must transmit 0 body bytes");
    assert!(h1.to_ascii_lowercase().contains("content-length: 15"));
    assert!(!h1.to_ascii_lowercase().contains("content-encoding:"));

    let (s2, h2, b2) = raw_head(server.port(), "/head-bytes").await;
    assert_eq!(s2, 200);
    assert!(b2.is_empty(), "HEAD /head-bytes must transmit 0 body bytes");
    assert!(h2.to_ascii_lowercase().contains("content-length: 42"));

    let (s3, h3, b3) = raw_head(server.port(), "/head-stream").await;
    assert_eq!(s3, 200);
    assert!(
        b3.is_empty(),
        "HEAD /head-stream must transmit 0 body bytes"
    );
    assert!(h3.to_ascii_lowercase().contains("content-length: 128"));
    assert_eq!(
        stream_polls.load(Ordering::SeqCst),
        0,
        "unread stream must be dropped without polling on HEAD"
    );

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn dynamic_http_compression_parity_and_guards() {
    use std::io::Read;

    let (ctx, server) = setup(ServerConfig::default()).await;
    let payload = "cordis dynamic compression payload line\n".repeat(64); // > 1024 bytes

    let p_large = payload.clone();
    server
        .get(
            &ctx,
            "/large",
            Arc::new(move |_req, res, _next| {
                let body = p_large.clone();
                Box::pin(async move {
                    res.set_header("etag", "\"strong-123\"");
                    res.text(body);
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/small",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.set_header("etag", "\"small-1\"");
                    res.text("too small to compress");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let p_vary = payload.clone();
    server
        .get(
            &ctx,
            "/vary-origin",
            Arc::new(move |_req, res, _next| {
                let body = p_vary.clone();
                Box::pin(async move {
                    res.set_header("vary", "Origin");
                    res.text(body);
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let p_vary_dup = payload.clone();
    server
        .get(
            &ctx,
            "/vary-dup",
            Arc::new(move |_req, res, _next| {
                let body = p_vary_dup.clone();
                Box::pin(async move {
                    res.set_header("vary", "Origin, Accept-Encoding");
                    res.text(body);
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let p_vary_star = payload.clone();
    server
        .get(
            &ctx,
            "/vary-star",
            Arc::new(move |_req, res, _next| {
                let body = p_vary_star.clone();
                Box::pin(async move {
                    res.set_header("vary", "*");
                    res.text(body);
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let p_notrans = payload.clone();
    server
        .get(
            &ctx,
            "/no-transform",
            Arc::new(move |_req, res, _next| {
                let body = p_notrans.clone();
                Box::pin(async move {
                    res.set_header("cache-control", "public, no-transform, max-age=60");
                    res.text(body);
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let p_sse = payload.clone();
    server
        .get(
            &ctx,
            "/events",
            Arc::new(move |_req, res, _next| {
                let body = p_sse.clone();
                Box::pin(async move {
                    res.set_header("content-type", "text/event-stream");
                    res.bytes(body.into_bytes());
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let p_pre = payload.clone();
    server
        .get(
            &ctx,
            "/preencoded",
            Arc::new(move |_req, res, _next| {
                let body = p_pre.clone();
                Box::pin(async move {
                    res.set_header("content-encoding", "gzip");
                    res.text(body);
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let p_206 = payload.clone();
    server
        .get(
            &ctx,
            "/partial",
            Arc::new(move |_req, res, _next| {
                let body = p_206.clone();
                Box::pin(async move {
                    res.set_status(206);
                    res.text(body);
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let p_disabled = payload.clone();
    server
        .get(
            &ctx,
            "/no-comp-route",
            Arc::new(move |_req, res, _next| {
                let body = p_disabled.clone();
                Box::pin(async move {
                    res.text(body);
                    Ok(None)
                })
            }),
            RouteOptions::new().with_compression(cordis_server::CompressionOptions::disabled()),
        )
        .unwrap();

    let port = server.port();

    // 1. Default preference order: br > gzip > deflate
    let r_br = http_request(
        port,
        "GET",
        "/large",
        &[("Accept-Encoding", "gzip, deflate, br")],
        None,
    )
    .await;
    assert_eq!(r_br.status, 200);
    assert_eq!(r_br.header("content-encoding").as_deref(), Some("br"));
    assert_eq!(r_br.header("etag").as_deref(), Some("W/\"strong-123\""));
    assert_eq!(r_br.header("vary").as_deref(), Some("Accept-Encoding"));
    let mut decompressed_br = String::new();
    brotli::Decompressor::new(r_br.body.as_slice(), 4096)
        .read_to_string(&mut decompressed_br)
        .unwrap();
    assert_eq!(decompressed_br, payload);

    // 2. Gzip negotiation
    let r_gz = http_request(
        port,
        "GET",
        "/large",
        &[("Accept-Encoding", "gzip, deflate")],
        None,
    )
    .await;
    assert_eq!(r_gz.status, 200);
    assert_eq!(r_gz.header("content-encoding").as_deref(), Some("gzip"));
    let mut decompressed_gz = String::new();
    flate2::read::GzDecoder::new(r_gz.body.as_slice())
        .read_to_string(&mut decompressed_gz)
        .unwrap();
    assert_eq!(decompressed_gz, payload);

    // 3. Deflate negotiation
    let r_df = http_request(
        port,
        "GET",
        "/large",
        &[("Accept-Encoding", "deflate")],
        None,
    )
    .await;
    assert_eq!(r_df.status, 200);
    assert_eq!(r_df.header("content-encoding").as_deref(), Some("deflate"));
    let mut decompressed_df = String::new();
    flate2::read::ZlibDecoder::new(r_df.body.as_slice())
        .read_to_string(&mut decompressed_df)
        .unwrap();
    assert_eq!(decompressed_df, payload);

    // 4. Below 1024B threshold bypasses compression and keeps strong ETag
    let r_small = http_request(
        port,
        "GET",
        "/small",
        &[("Accept-Encoding", "br, gzip, deflate")],
        None,
    )
    .await;
    assert_eq!(r_small.header("content-encoding"), None);
    assert_eq!(r_small.header("etag").as_deref(), Some("\"small-1\""));
    assert_eq!(r_small.text(), "too small to compress");

    // 5. Vary handling: append, no duplicate, preserve Vary: *
    let r_v1 = http_request(
        port,
        "GET",
        "/vary-origin",
        &[("Accept-Encoding", "gzip")],
        None,
    )
    .await;
    assert_eq!(
        r_v1.header("vary").as_deref(),
        Some("Origin, Accept-Encoding")
    );

    let r_v2 = http_request(
        port,
        "GET",
        "/vary-dup",
        &[("Accept-Encoding", "gzip")],
        None,
    )
    .await;
    assert_eq!(
        r_v2.header("vary").as_deref(),
        Some("Origin, Accept-Encoding")
    );

    let r_v3 = http_request(
        port,
        "GET",
        "/vary-star",
        &[("Accept-Encoding", "gzip")],
        None,
    )
    .await;
    assert_eq!(r_v3.header("vary").as_deref(), Some("*"));

    // 6. Bypasses: Cache-Control: no-transform, text/event-stream, existing Content-Encoding, 206, per-route disable
    let r_nt = http_request(
        port,
        "GET",
        "/no-transform",
        &[("Accept-Encoding", "br, gzip")],
        None,
    )
    .await;
    assert_eq!(r_nt.header("content-encoding"), None);
    assert_eq!(r_nt.text(), payload);

    let r_sse = http_request(
        port,
        "GET",
        "/events",
        &[("Accept-Encoding", "br, gzip")],
        None,
    )
    .await;
    assert_eq!(r_sse.header("content-encoding"), None);
    assert_eq!(r_sse.text(), payload);

    let r_pre = http_request(
        port,
        "GET",
        "/preencoded",
        &[("Accept-Encoding", "br")],
        None,
    )
    .await;
    assert_eq!(r_pre.header("content-encoding").as_deref(), Some("gzip"));
    assert_eq!(r_pre.text(), payload);

    let r_206 = http_request(
        port,
        "GET",
        "/partial",
        &[("Accept-Encoding", "br, gzip")],
        None,
    )
    .await;
    assert_eq!(r_206.status, 206);
    assert_eq!(r_206.header("content-encoding"), None);

    let r_off = http_request(
        port,
        "GET",
        "/no-comp-route",
        &[("Accept-Encoding", "br, gzip")],
        None,
    )
    .await;
    assert_eq!(r_off.header("content-encoding"), None);
    assert_eq!(r_off.text(), payload);

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn workers_config_multi_worker_concurrency_disposal_and_override() {
    // 1. Default & resolution semantics
    assert_eq!(ServerConfig::default().workers, None);
    assert!(cordis_server::resolve_worker_count(None) >= 1);
    assert_eq!(cordis_server::resolve_worker_count(Some(0)), 1);
    assert_eq!(cordis_server::resolve_worker_count(Some(3)), 3);

    // 2. Postcard round-trip for workers & compression
    let cfg = ServerConfig {
        workers: Some(2),
        compression: cordis_server::CompressionConfig {
            enabled: true,
            threshold: 2048,
            encodings: vec![
                cordis_server::CompressionEncoding::Gzip,
                cordis_server::CompressionEncoding::Br,
            ],
            mime_types: Some(vec!["text/*".to_owned(), "+json".to_owned()]),
        },
        ..ServerConfig::default()
    };
    let bytes = cfg.to_postcard().unwrap();
    assert_eq!(ServerConfig::from_postcard(&bytes).unwrap(), cfg);

    // 3. Explicit workers: Some(1) override
    let (ctx1, srv1) = setup(ServerConfig {
        workers: Some(1),
        ..ServerConfig::default()
    })
    .await;
    assert_eq!(srv1.workers(), 1);
    srv1.get(
        &ctx1,
        "/one",
        Arc::new(|_req, res, _next| {
            Box::pin(async move {
                res.text("single-worker");
                Ok(None)
            })
        }),
        RouteOptions::default(),
    )
    .unwrap();
    let r1 = http_request(srv1.port(), "GET", "/one", &[], None).await;
    assert_eq!(r1.status, 200);
    assert_eq!(r1.text(), "single-worker");
    ctx1.fiber().dispose().await.unwrap();

    // 4. Default multi-worker concurrent handling + dynamic route disposal across workers
    let (ctx, server) = setup(ServerConfig::default()).await;
    assert_eq!(server.workers(), cordis_server::resolve_worker_count(None));

    let route = server
        .get(
            &ctx,
            "/concurrent/:id",
            Arc::new(|req, res, _next| {
                Box::pin(async move {
                    let id = req.params().get("id").unwrap_or("").to_owned();
                    res.text(format!("ok:{id}"));
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let port = server.port();
    let mut handles = Vec::new();
    for i in 0..24usize {
        handles.push(tokio::spawn(async move {
            let r = http_request(port, "GET", &format!("/concurrent/{i}"), &[], None).await;
            (i, r.status, r.text())
        }));
    }
    for h in handles {
        let (i, status, body) = h.await.unwrap();
        assert_eq!(status, 200);
        assert_eq!(body, format!("ok:{i}"));
    }

    // Dispose route and verify every worker immediately observes 404.
    route.dispose();
    for i in 0..12usize {
        let r = http_request(port, "GET", &format!("/concurrent/{i}"), &[], None).await;
        assert_eq!(r.status, 404);
    }

    // Unread POST body to unmatched route (lazy payload must cleanly return 404 without errors).
    let r_unread = http_request(
        port,
        "POST",
        "/does-not-exist",
        &[("Content-Type", "text/plain")],
        Some(b"unread payload body"),
    )
    .await;
    assert_eq!(r_unread.status, 404);

    ctx.fiber().dispose().await.unwrap();
}

// ============================================================================
// 26. Accept-Encoding negotiation on Request
// ============================================================================

#[test]
fn accept_encoding_negotiation_and_request_api() {
    let make_req = |ae: Option<&str>| {
        let mut headers = Headers::new();
        if let Some(v) = ae {
            headers.set("accept-encoding", v);
        }
        Request::new("GET", "/test", headers, None, BodyLimit::default())
    };

    // Absent header accepts only identity
    let req_none = make_req(None);
    assert_eq!(req_none.accepts_encodings(&["br", "gzip"]), None);
    assert_eq!(
        req_none.accepts_encodings(&["br", "identity"]),
        Some("identity")
    );
    assert_eq!(req_none.accepts_encodings_all(), vec!["identity"]);

    // Quality weights, x-gzip alias, server preference tie-breaking
    let req_q = make_req(Some("gzip;q=0.8, br;q=0.9, deflate;q=0.8"));
    assert_eq!(req_q.accepts_encodings(&["gzip", "br"]), Some("br"));
    assert_eq!(
        req_q.accepts_encodings(&["deflate", "gzip"]),
        Some("deflate")
    );
    assert_eq!(req_q.accepts_encodings(&["gzip", "deflate"]), Some("gzip"));
    assert_eq!(req_q.accepts_encodings_all(), vec!["br", "gzip", "deflate"]);

    // x-gzip matches gzip
    let req_xgzip = make_req(Some("x-gzip"));
    assert_eq!(req_xgzip.accepts_encodings(&["br", "gzip"]), Some("gzip"));

    // Explicit q=0 overrides wildcard
    let req_zero = make_req(Some("br;q=0, *;q=0.5"));
    assert_eq!(req_zero.accepts_encodings(&["br", "gzip"]), Some("gzip"));
    assert_eq!(req_zero.accepts_encodings(&["br"]), None);

    // Wildcard q=0 rejects identity too
    let req_reject_all = make_req(Some("*;q=0"));
    assert_eq!(
        req_reject_all.accepts_encodings(&["br", "gzip", "identity"]),
        None
    );

    // Invalid q-values are skipped without panicking
    let req_bad_q = make_req(Some("br;q=invalid, gzip;q=1.5, deflate;q=0.6"));
    assert_eq!(
        req_bad_q.accepts_encodings(&["br", "gzip", "deflate"]),
        Some("deflate")
    );
}

// ============================================================================
// 27. Request ID propagation, latency tracking, and structured error logging
// ============================================================================

#[tokio::test]
async fn request_id_propagation_latency_and_structured_error_logging() {
    let (ctx, server) = setup_default().await;

    let req_logs = Arc::new(Mutex::new(Vec::<cordis_server::RequestLogEntry>::new()));
    let err_logs = Arc::new(Mutex::new(Vec::<cordis_server::ErrorLogEntry>::new()));
    let plain_err_logs = Arc::new(Mutex::new(Vec::<String>::new()));

    let rl = Arc::clone(&req_logs);
    let el = Arc::clone(&err_logs);
    let pl = Arc::clone(&plain_err_logs);
    ctx.provide_named(
        "std:logger",
        Arc::new(
            ServerLogger::new(move |msg| {
                pl.lock().unwrap().push(msg.to_owned());
            })
            .with_request_logger(move |entry| {
                rl.lock().unwrap().push(entry.clone());
            })
            .with_error_logger(move |entry| {
                el.lock().unwrap().push(entry.clone());
            }),
        ),
    )
    .unwrap();

    server
        .get(
            &ctx,
            "/echo-id",
            Arc::new(|req, res, _next| {
                Box::pin(async move {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    res.text(req.id().to_owned());
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/fail-502",
            Arc::new(|_req, _res, _next| {
                Box::pin(async move { Err(HttpError::new(502, Some("Bad Gateway")).into()) })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/fail-500",
            Arc::new(|_req, _res, _next| {
                Box::pin(async move { Err(ServerError::internal("unexpected failure")) })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/fail-400",
            Arc::new(|_req, _res, _next| {
                Box::pin(async move { Err(HttpError::new(400, Some("Bad Request")).into()) })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let p = server.port();

    // 1. Propagated X-Request-Id matches Request::id() and response header
    let r1 = http_request(
        p,
        "GET",
        "/echo-id?foo=1",
        &[("X-Request-Id", "trace-abc-123")],
        None,
    )
    .await;
    assert_eq!(r1.status, 200);
    assert_eq!(r1.text(), "trace-abc-123");
    assert_eq!(r1.header("x-request-id").as_deref(), Some("trace-abc-123"));

    // 2. Generated X-Request-Id when absent
    let r2 = http_request(p, "GET", "/echo-id", &[], None).await;
    assert_eq!(r2.status, 200);
    let gen_id = r2.header("x-request-id").expect("generated x-request-id");
    assert!(!gen_id.is_empty());
    assert_eq!(r2.text(), gen_id);
    assert_ne!(gen_id, "trace-abc-123");

    // 3. 4xx does not emit structured error logs; 5xx and unexpected 500 do
    let r400 = http_request(p, "GET", "/fail-400", &[("X-Request-Id", "req-400")], None).await;
    assert_eq!(r400.status, 400);
    assert_eq!(r400.header("x-request-id").as_deref(), Some("req-400"));
    assert!(err_logs.lock().unwrap().is_empty());

    let r502 = http_request(p, "GET", "/fail-502", &[("X-Request-Id", "req-502")], None).await;
    assert_eq!(r502.status, 502);
    assert_eq!(r502.header("x-request-id").as_deref(), Some("req-502"));

    let r500 = http_request(p, "GET", "/fail-500", &[("X-Request-Id", "req-500")], None).await;
    assert_eq!(r500.status, 500);
    assert_eq!(r500.header("x-request-id").as_deref(), Some("req-500"));

    // Verify latency and request log entries
    {
        let rlogs = req_logs.lock().unwrap();
        assert_eq!(rlogs.len(), 5);
        assert_eq!(rlogs[0].req_id, "trace-abc-123");
        assert_eq!(rlogs[0].method, "GET");
        assert_eq!(rlogs[0].path, "/echo-id");
        assert_eq!(rlogs[0].status, 200);
        assert!(rlogs[0].latency >= Duration::from_millis(4));

        // Verify structured error logs
        let elogs = err_logs.lock().unwrap();
        assert_eq!(elogs.len(), 2);
        assert_eq!(elogs[0].req_id, "req-502");
        assert_eq!(elogs[0].method, "GET");
        assert_eq!(elogs[0].path, "/fail-502");
        assert_eq!(elogs[0].status, 502);
        assert_eq!(elogs[1].req_id, "req-500");
        assert_eq!(elogs[1].method, "GET");
        assert_eq!(elogs[1].path, "/fail-500");
        assert_eq!(elogs[1].status, 500);
        let plain = plain_err_logs.lock().unwrap();
        assert!(plain[1].contains("req-500"));
        assert!(plain[1].contains("/fail-500"));
    }

    ctx.fiber().dispose().await.unwrap();

    // 4. Custom request_id_header and disabled request_id_header: None
    let (ctx_custom, srv_custom) = setup(ServerConfig {
        request_id_header: Some("x-correlation-id".to_owned()),
        ..ServerConfig::default()
    })
    .await;
    srv_custom
        .get(
            &ctx_custom,
            "/id",
            Arc::new(|req, res, _next| {
                Box::pin(async move {
                    res.text(req.id().to_owned());
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();
    let rc = http_request(
        srv_custom.port(),
        "GET",
        "/id",
        &[("X-Correlation-Id", "corr-99")],
        None,
    )
    .await;
    assert_eq!(rc.text(), "corr-99");
    assert_eq!(rc.header("x-correlation-id").as_deref(), Some("corr-99"));
    assert_eq!(rc.header("x-request-id"), None);
    ctx_custom.fiber().dispose().await.unwrap();

    let (ctx_off, srv_off) = setup(ServerConfig {
        request_id_header: None,
        ..ServerConfig::default()
    })
    .await;
    srv_off
        .get(
            &ctx_off,
            "/id",
            Arc::new(|req, res, _next| {
                Box::pin(async move {
                    res.text(req.id().to_owned());
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();
    let roff = http_request(srv_off.port(), "GET", "/id", &[], None).await;
    assert!(!roff.text().is_empty());
    assert_eq!(roff.header("x-request-id"), None);
    ctx_off.fiber().dispose().await.unwrap();
}

// ============================================================================
// 28. WebSocket subprotocol negotiation & sanitized WsAcceptOptions headers
// ============================================================================

#[tokio::test]
async fn websocket_subprotocol_and_sanitized_accept_headers() {
    // Postcard round-trip for WsAcceptOptions
    let opts = cordis_server::WsAcceptOptions::new()
        .with_protocol("cordis.v1")
        .with_header("x-custom", "ok");
    let encoded = opts.to_postcard().unwrap();
    assert_eq!(
        cordis_server::WsAcceptOptions::from_postcard(&encoded).unwrap(),
        opts
    );

    // Header sanitization unit check
    let sanitized = cordis_server::sanitize_ws_accept_headers(&[
        ("X-Custom\r\n".to_owned(), "val\r\nInjected: bad".to_owned()),
        ("Connection".to_owned(), "keep-alive, x-strip-me".to_owned()),
        ("x-strip-me".to_owned(), "secret".to_owned()),
        ("Upgrade".to_owned(), "h2c".to_owned()),
        ("Transfer-Encoding".to_owned(), "chunked".to_owned()),
        ("Content-Length".to_owned(), "99".to_owned()),
        ("Sec-WebSocket-Accept".to_owned(), "forged".to_owned()),
        ("Sec-WebSocket-Protocol".to_owned(), "forged".to_owned()),
        ("Sec-WebSocket-Version".to_owned(), "99".to_owned()),
        ("X-Safe".to_owned(), "allowed".to_owned()),
    ]);
    assert_eq!(
        sanitized,
        vec![
            ("X-Custom".to_owned(), "valInjected: bad".to_owned()),
            ("X-Safe".to_owned(), "allowed".to_owned()),
        ]
    );

    let (ctx, server) = setup_default().await;
    let negotiated = Arc::new(Mutex::new(Option::<String>::None));
    let neg_clone = Arc::clone(&negotiated);
    server
        .ws_with_options(
            &ctx,
            "/ws-proto",
            Arc::new(move |_req, accept| {
                let neg = Arc::clone(&neg_clone);
                Box::pin(async move {
                    let ws = accept(
                        cordis_server::WsAcceptOptions::new()
                            .with_protocol("cordis.v1")
                            .with_header("x-ws-trace", "ok\r\nignored")
                            .with_header("sec-websocket-accept", "forged")
                            .with_header("transfer-encoding", "chunked"),
                    )
                    .await?;
                    *neg.lock().unwrap() = ws.protocol().map(str::to_owned);
                    let ws_echo = ws.clone();
                    ws.on_message(move |msg| ws_echo.send(msg));
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    // Offered matching subprotocol -> 101 with Sec-WebSocket-Protocol + sanitized custom header
    let (mut client, head) = WsClient::connect_with_headers(
        server.port(),
        "/ws-proto",
        &[("Sec-WebSocket-Protocol", "other, cordis.v1")],
    )
    .await
    .expect("ws connect with subprotocol");
    assert_eq!(head.status, 101);
    assert_eq!(
        head.header("sec-websocket-protocol").as_deref(),
        Some("cordis.v1")
    );
    assert_eq!(head.header("x-ws-trace").as_deref(), Some("okignored"));
    assert_eq!(head.header("transfer-encoding"), None);
    assert_eq!(negotiated.lock().unwrap().as_deref(), Some("cordis.v1"));

    client.send_text("hello-proto").await;
    let (op, payload) = client.read_frame().await.expect("echo frame");
    assert_eq!(op, 0x1);
    assert_eq!(payload, b"hello-proto");
    client.send_close().await;

    // Client did not offer required subprotocol -> rejected with 400
    let err_resp = WsClient::connect_with_headers(
        server.port(),
        "/ws-proto",
        &[("Sec-WebSocket-Protocol", "unsupported")],
    )
    .await
    .err()
    .expect("unoffered subprotocol should fail");
    assert_eq!(err_resp.status, 400);

    ctx.fiber().dispose().await.unwrap();
}

// ============================================================================
// 29. WebSocket max_payload (single + continuation frames) & reassembly
// ============================================================================

#[tokio::test]
async fn websocket_max_payload_single_and_continuation_frames() {
    let (ctx, server) = setup(ServerConfig {
        max_payload: 32,
        ..ServerConfig::default()
    })
    .await;

    let received = Arc::new(Mutex::new(Vec::<WsMessage>::new()));
    let rec_clone = Arc::clone(&received);
    server
        .ws(
            &ctx,
            "/ws-limit",
            Some(Arc::new(move |_req, accept| {
                let rec = Arc::clone(&rec_clone);
                Box::pin(async move {
                    let ws = accept().await?;
                    let ws_echo = ws.clone();
                    ws.on_message(move |msg| {
                        rec.lock().unwrap().push(msg.clone());
                        ws_echo.send(msg);
                    });
                    Ok(None)
                })
            })),
            RouteOptions::default(),
        )
        .unwrap();

    let p = server.port();

    // 1. Single frame within limit + continuation frames reassembled within limit
    let mut c1 = WsClient::connect(p, "/ws-limit").await.unwrap();
    c1.send_text("0123456789abcdef").await; // 16 bytes <= 32
    let (op, payload) = c1.read_frame().await.unwrap();
    assert_eq!(op, 0x1);
    assert_eq!(payload, b"0123456789abcdef");

    // Fragmented 30-byte text message (10 + 10 + 10 <= 32)
    c1.send_raw_frame(false, 0x1, b"aaaaaaaaaa").await;
    c1.send_raw_frame(false, 0x0, b"bbbbbbbbbb").await;
    c1.send_raw_frame(true, 0x0, b"cccccccccc").await;
    let (op2, payload2) = c1.read_frame().await.unwrap();
    assert_eq!(op2, 0x1);
    assert_eq!(payload2, b"aaaaaaaaaabbbbbbbbbbcccccccccc");
    c1.send_close().await;

    // 2. Single frame exceeding max_payload (33 bytes > 32) -> closed with 1009
    let mut c2 = WsClient::connect(p, "/ws-limit").await.unwrap();
    c2.send_text(&"x".repeat(33)).await;
    let close_code = c2.wait_close_code().await;
    assert_eq!(close_code, Some(1009));

    // 3. Continuation frames whose cumulative payload exceeds max_payload (20 + 20 = 40 > 32) -> closed with 1009
    let mut c3 = WsClient::connect(p, "/ws-limit").await.unwrap();
    c3.send_raw_frame(false, 0x2, &[1u8; 20]).await;
    c3.send_raw_frame(true, 0x0, &[2u8; 20]).await;
    let close_code3 = c3.wait_close_code().await;
    assert_eq!(close_code3, Some(1009));

    ctx.fiber().dispose().await.unwrap();
}

// ============================================================================
// 30. WebSocket server heartbeat ping/pong & unresponsive peer termination
// ============================================================================

#[tokio::test]
async fn websocket_heartbeat_ping_pong_and_timeout_termination() {
    let (ctx, server) = setup(ServerConfig {
        heartbeat_interval_ms: Some(40),
        heartbeat_timeout_ms: Some(80),
        ..ServerConfig::default()
    })
    .await;

    let closed_count = Arc::new(AtomicUsize::new(0));
    let cc = Arc::clone(&closed_count);
    server
        .ws(
            &ctx,
            "/ws-hb",
            Some(Arc::new(move |_req, accept| {
                let cc = Arc::clone(&cc);
                Box::pin(async move {
                    let ws = accept().await?;
                    let ws_echo = ws.clone();
                    ws.on_message(move |msg| ws_echo.send(msg));
                    ws.on_close(move |_, _| {
                        cc.fetch_add(1, Ordering::SeqCst);
                    });
                    Ok(None)
                })
            })),
            RouteOptions::default(),
        )
        .unwrap();

    let p = server.port();

    // 1. Responsive peer answers pings with pongs and stays open
    let mut good = WsClient::connect(p, "/ws-hb").await.unwrap();
    let mut pings_seen = 0usize;
    let deadline = Instant::now() + Duration::from_secs(2);
    while pings_seen < 2 && Instant::now() < deadline {
        if let Some((op, payload)) =
            tokio::time::timeout(Duration::from_millis(500), good.read_frame())
                .await
                .ok()
                .flatten()
            && op == 0x9
        {
            pings_seen += 1;
            good.send_pong(&payload).await;
        }
    }
    assert!(pings_seen >= 2, "expected at least 2 heartbeat pings");
    good.send_text("still-alive").await;
    let mut got_echo = false;
    for _ in 0..5 {
        if let Some((op, payload)) =
            tokio::time::timeout(Duration::from_millis(500), good.read_frame())
                .await
                .ok()
                .flatten()
        {
            if op == 0x9 {
                good.send_pong(&payload).await;
            } else if op == 0x1 && payload == b"still-alive" {
                got_echo = true;
                break;
            }
        }
    }
    assert!(got_echo, "responsive peer should remain open");
    good.send_close().await;

    // 2. Unresponsive peer ignores pings and is terminated after heartbeat_timeout_ms
    let mut silent = WsClient::connect(p, "/ws-hb").await.unwrap();
    let terminated = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match silent.read_frame().await {
                None => return true,
                Some((0x8, _)) => return true,
                Some((0x9, _)) => continue, // intentionally ignore ping
                Some(_) => continue,
            }
        }
    })
    .await
    .unwrap_or(false);
    assert!(
        terminated,
        "unresponsive peer should be terminated by heartbeat timeout"
    );

    ctx.fiber().dispose().await.unwrap();
}

// ============================================================================
// 31. WebSocket RFC 6455 close codes: 1001, 1008, and 1011
// ============================================================================

#[tokio::test]
async fn websocket_rfc6455_close_codes_1001_1008_1011() {
    let (ctx, server) = setup_default().await;
    let p = server.port();

    // 1. Route disposal -> 1001 Going Away
    let route_dispose = server
        .ws(&ctx, "/ws-dispose", None, RouteOptions::default())
        .unwrap();
    let mut c_dispose = WsClient::connect(p, "/ws-dispose").await.unwrap();
    route_dispose.dispose();
    assert_eq!(c_dispose.wait_close_code().await, Some(1001));

    // 2. Validation error after accept -> 1008 Policy Violation
    server
        .ws(
            &ctx,
            "/ws-validation",
            Some(Arc::new(|_req, accept| {
                Box::pin(async move {
                    let _ws = accept().await?;
                    Err(ServerError::Validation(ValidationError::new(vec![
                        ValidationIssue {
                            message: "invalid token".to_owned(),
                            path: vec!["token".to_owned()],
                        },
                    ])))
                })
            })),
            RouteOptions::default(),
        )
        .unwrap();
    let mut c_val = WsClient::connect(p, "/ws-validation").await.unwrap();
    assert_eq!(c_val.wait_close_code().await, Some(1008));

    // 3. Internal error after accept -> 1011 Internal Error
    server
        .ws(
            &ctx,
            "/ws-internal",
            Some(Arc::new(|_req, accept| {
                Box::pin(async move {
                    let _ws = accept().await?;
                    Err(ServerError::internal("ws handler boom"))
                })
            })),
            RouteOptions::default(),
        )
        .unwrap();
    let mut c_int = WsClient::connect(p, "/ws-internal").await.unwrap();
    assert_eq!(c_int.wait_close_code().await, Some(1011));

    // 4. Server shutdown -> 1001 Going Away
    let _route_shutdown = server
        .ws(&ctx, "/ws-shutdown", None, RouteOptions::default())
        .unwrap();
    let mut c_shut = WsClient::connect(p, "/ws-shutdown").await.unwrap();
    let dispose_task = tokio::spawn(async move {
        ctx.fiber().dispose().await.unwrap();
    });
    assert_eq!(c_shut.wait_close_code().await, Some(1001));
    dispose_task.await.unwrap();
}

// ============================================================================
// 32. WebSocket upgrade ServerError::Http parity, WS intercept overrides,
//     early Content-Length rejection, close metadata, heartbeat cleanup,
//     and Server route introspection API
// ============================================================================

#[tokio::test]
async fn ws_upgrade_http_error_parity_and_logging() {
    let ctx = Context::new();
    let logged_errors = Arc::new(Mutex::new(Vec::<String>::new()));
    let logged_clone = Arc::clone(&logged_errors);
    let logger = ServerLogger::new(move |msg| {
        logged_clone.lock().unwrap().push(msg.to_owned());
    });
    ctx.provide_named("std:logger", Arc::new(logger)).unwrap();

    let server = Server::start(&ctx, ServerConfig::new(0)).await.unwrap();
    let p = server.port();

    // 1. Pre-accept 403 HttpError -> exact status, headers, JSON body, NO error log
    server
        .ws(
            &ctx,
            "/ws-forbidden",
            Some(Arc::new(|_req, _accept| {
                Box::pin(async move {
                    Err(HttpError::new(403, Some("WS Forbidden"))
                        .with_code("WS_DENIED")
                        .with_header("x-auth-reason", "missing-token")
                        .into())
                })
            })),
            RouteOptions::default(),
        )
        .unwrap();

    let r403 = WsClient::connect(p, "/ws-forbidden").await.err().unwrap();
    assert_eq!(r403.status, 403);
    assert_eq!(
        r403.header("x-auth-reason").as_deref(),
        Some("missing-token")
    );
    let body403: serde_json::Value = serde_json::from_slice(&r403.body).unwrap();
    assert_eq!(body403["status"], 403);
    assert_eq!(body403["message"], "WS Forbidden");
    assert_eq!(body403["code"], "WS_DENIED");
    assert!(
        logged_errors.lock().unwrap().is_empty(),
        "4xx HttpError on WS upgrade should not log an error"
    );

    // 2. Pre-accept 503 HttpError -> exact status, JSON body, AND logs structured error
    server
        .ws(
            &ctx,
            "/ws-unavailable",
            Some(Arc::new(|_req, _accept| {
                Box::pin(async move {
                    Err(HttpError::new(503, Some("Overloaded"))
                        .with_header("retry-after", "30")
                        .into())
                })
            })),
            RouteOptions::default(),
        )
        .unwrap();

    let r503 = WsClient::connect(p, "/ws-unavailable").await.err().unwrap();
    assert_eq!(r503.status, 503);
    assert_eq!(r503.header("retry-after").as_deref(), Some("30"));
    let body503: serde_json::Value = serde_json::from_slice(&r503.body).unwrap();
    assert_eq!(body503["status"], 503);
    assert_eq!(body503["message"], "Overloaded");
    assert_eq!(logged_errors.lock().unwrap().len(), 1);

    // 3. Post-accept 403 HttpError -> closes accepted WebSocket with 1008
    server
        .ws(
            &ctx,
            "/ws-post-accept-403",
            Some(Arc::new(|_req, accept| {
                Box::pin(async move {
                    let _ws = accept().await?;
                    Err(HttpError::new(403, Some("Denied after accept")).into())
                })
            })),
            RouteOptions::default(),
        )
        .unwrap();
    let mut c_post = WsClient::connect(p, "/ws-post-accept-403").await.unwrap();
    assert_eq!(c_post.wait_close_code().await, Some(1008));

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn ws_route_merges_server_intercept_route_overrides() {
    let (ctx, server) = setup_default().await;

    let scoped = ctx.intercept::<Server>(
        ServerIntercept::with_path("/ws-scoped").with_route(
            "WS /chat",
            RouteOptions::new()
                .with_body_limit(BodyLimit::Bytes(256))
                .with_meta("allowedHosts", "chat.example.com"),
        ),
    );

    let ws_route = server
        .ws(
            &scoped,
            "/chat",
            None,
            RouteOptions::new().with_meta("k", "v"),
        )
        .unwrap();
    assert_eq!(
        ws_route.descriptor().options.body_limit,
        Some(BodyLimit::Bytes(256))
    );
    assert_eq!(
        ws_route.descriptor().options.metadata.get("allowedHosts"),
        Some(&RouteOptionValue::String("chat.example.com".to_owned()))
    );
    assert_eq!(
        ws_route.descriptor().options.metadata.get("k"),
        Some(&RouteOptionValue::String("v".to_owned()))
    );

    let ws_opt_route = server
        .ws_with_options(
            &scoped,
            "/chat",
            Arc::new(|_req, accept| {
                Box::pin(async move {
                    let _ws = accept(WsAcceptOptions::default()).await?;
                    Ok(None)
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();
    assert_eq!(
        ws_opt_route.descriptor().options.body_limit,
        Some(BodyLimit::Bytes(256))
    );

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn early_content_length_rejection_before_route_middleware_and_handler() {
    let (ctx, server) = setup_default().await;
    let p = server.port();

    let route_mw_calls = Arc::new(AtomicUsize::new(0));
    let handler_calls = Arc::new(AtomicUsize::new(0));

    let mw_calls_clone = Arc::clone(&route_mw_calls);
    let _mw = ctx
        .events()
        .on_cascade_async::<ServerRouteRequestEvent, _>(
            move |_payload, next| {
                let calls = Arc::clone(&mw_calls_clone);
                Box::pin(async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    next().await
                })
            },
            EventOptions::default(),
        )
        .unwrap();

    let h_calls_clone = Arc::clone(&handler_calls);
    server
        .post(
            &ctx,
            "/limited",
            Arc::new(move |req, res, _next| {
                let calls = Arc::clone(&h_calls_clone);
                Box::pin(async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    let bytes = req.bytes().await?;
                    res.text(format!("len={}", bytes.len()));
                    Ok(None)
                })
            }),
            RouteOptions::new().with_body_limit(BodyLimit::Bytes(16)),
        )
        .unwrap();

    // 1. Oversized Content-Length -> rejected with 413 BEFORE ServerRouteRequestEvent or handler runs
    let oversized = vec![b'x'; 64];
    let r = http_request(p, "POST", "/limited", &[], Some(&oversized)).await;
    assert_eq!(r.status, 413);
    assert_eq!(route_mw_calls.load(Ordering::SeqCst), 0);
    assert_eq!(handler_calls.load(Ordering::SeqCst), 0);

    // 2. Within limit -> runs normally
    let ok = http_request(p, "POST", "/limited", &[], Some(b"hello")).await;
    assert_eq!(ok.status, 200);
    assert_eq!(ok.text(), "len=5");
    assert_eq!(route_mw_calls.load(Ordering::SeqCst), 1);
    assert_eq!(handler_calls.load(Ordering::SeqCst), 1);

    // 3. Chunked request without Content-Length exceeding limit -> still rejected with 413 during streaming
    let mut sock = TcpStream::connect(("127.0.0.1", p)).await.unwrap();
    sock.write_all(
        b"POST /limited HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n14\r\n01234567890123456789\r\n0\r\n\r\n",
    )
    .await
    .unwrap();
    let mut raw = Vec::new();
    sock.read_to_end(&mut raw).await.unwrap();
    let head = String::from_utf8_lossy(&raw);
    assert!(
        head.starts_with("HTTP/1.1 413"),
        "expected 413 for chunked overflow, got: {head}"
    );

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn ws_close_metadata_for_existing_and_late_listeners_and_heartbeat_cleanup() {
    let ctx = Context::new();
    let server = Server::start(
        &ctx,
        ServerConfig {
            heartbeat_interval_ms: Some(200),
            heartbeat_timeout_ms: Some(100),
            ..ServerConfig::new(0)
        },
    )
    .await
    .unwrap();
    let p = server.port();

    // 1. ServerWebSocket::close(Some(4001), Some("custom")) delivers exact metadata to BOTH
    //    existing and late-registered on_close listeners.
    let (early_tx, early_rx) = tokio::sync::oneshot::channel::<(Option<u16>, String)>();
    let (ws_tx, ws_rx) = tokio::sync::oneshot::channel::<ServerWebSocket>();
    let early_tx = Arc::new(Mutex::new(Some(early_tx)));
    let ws_tx = Arc::new(Mutex::new(Some(ws_tx)));

    server
        .ws(
            &ctx,
            "/ws-meta",
            Some(Arc::new(move |_req, accept| {
                let early_tx = Arc::clone(&early_tx);
                let ws_tx = Arc::clone(&ws_tx);
                Box::pin(async move {
                    let ws = accept().await?;
                    ws.on_close(move |code, reason| {
                        if let Some(tx) = early_tx.lock().unwrap().take() {
                            let _ = tx.send((code, reason));
                        }
                    });
                    if let Some(tx) = ws_tx.lock().unwrap().take() {
                        let _ = tx.send(ws.clone());
                    }
                    ws.close(Some(4001), Some("custom".to_owned()));
                    Ok(None)
                })
            })),
            RouteOptions::default(),
        )
        .unwrap();

    let mut client = WsClient::connect(p, "/ws-meta").await.unwrap();
    let ws_handle = ws_rx.await.unwrap();
    let early_meta = tokio::time::timeout(Duration::from_secs(2), early_rx)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(early_meta, (Some(4001), "custom".to_owned()));
    assert_eq!(client.wait_close_code().await, Some(4001));

    // Late-registered on_close listener must ALSO receive (Some(4001), "custom").
    let late_meta = Arc::new(Mutex::new(None::<(Option<u16>, String)>));
    let late_clone = Arc::clone(&late_meta);
    ws_handle.on_close(move |code, reason| {
        *late_clone.lock().unwrap() = Some((code, reason));
    });
    assert_eq!(
        *late_meta.lock().unwrap(),
        Some((Some(4001), "custom".to_owned()))
    );

    // 2. Heartbeat tasks are cleanly stopped on Server::close with zero leaked tasks.
    server
        .ws(&ctx, "/ws-hb-clean", None, RouteOptions::default())
        .unwrap();
    let _hb_client = WsClient::connect(p, "/ws-hb-clean").await.unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(
        server.active_heartbeat_tasks() >= 1,
        "expected active heartbeat task while client is connected"
    );

    server.close().await;
    assert_eq!(
        server.active_heartbeat_tasks(),
        0,
        "all heartbeat tasks must stop on Server::close"
    );

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn server_route_introspection_api() {
    let (ctx, server) = setup_default().await;

    // Empty server introspection
    assert!(server.routes().is_empty());
    assert!(server.http_routes().is_empty());
    assert!(server.ws_routes().is_empty());
    assert_eq!(server.print_routes(), "");
    assert!(!server.has_route("GET", "/anything"));
    assert!(!server.has_ws_route("/ws"));

    // Register a `server/route-check` listener to verify `has_route` / `has_ws_route` do NOT fire it
    let route_check_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&route_check_hits);
    let _rc = ctx
        .events()
        .on::<ServerRouteCheckEvent, _>(
            move |_payload| {
                hits_clone.fetch_add(1, Ordering::SeqCst);
                Ok(Some(true))
            },
            EventOptions::default(),
        )
        .unwrap();

    let noop: HttpMiddleware = Arc::new(|_req, res, _next| {
        Box::pin(async move {
            res.text("ok");
            Ok(None)
        })
    });

    server
        .get(&ctx, "/health", Arc::clone(&noop), RouteOptions::default())
        .unwrap();
    server
        .ws(&ctx, "/events", None, RouteOptions::default())
        .unwrap();

    let server_child = server.clone();
    let noop_child = Arc::clone(&noop);
    let plugin = ctx
        .use_component(Component::new(move |child| {
            let api_ctx = child.intercept::<Server>(ServerIntercept::with_path("/api"));
            server_child
                .post(
                    &api_ctx,
                    "/users/:id",
                    Arc::clone(&noop_child),
                    RouteOptions::default(),
                )
                .unwrap();
            server_child
                .all(
                    &api_ctx,
                    "/wildcard{/*rest}",
                    Arc::clone(&noop_child),
                    RouteOptions::default(),
                )
                .unwrap();
            server_child
                .ws(&api_ctx, "/stream/:room", None, RouteOptions::default())
                .unwrap();
            Ok(EffectOutput::default())
        }))
        .unwrap();
    ctx.flush().await;

    // Check descriptor listings & postcard serialization
    assert_eq!(server.http_routes().len(), 3);
    assert_eq!(server.ws_routes().len(), 2);
    let all = server.routes();
    assert_eq!(all.len(), 5);
    for pair in all.windows(2) {
        assert!(pair[0].id < pair[1].id, "routes() must be sorted by id");
    }
    for desc in &all {
        let bytes = desc.to_postcard().expect("RouteDescriptor postcard encode");
        assert_eq!(RouteDescriptor::from_postcard(&bytes).unwrap(), *desc);
    }

    // Check has_route (case-insensitive method, "all", query/fragment stripping)
    assert!(server.has_route("get", "/health"));
    assert!(server.has_route("GET", "/health?probe=1#top"));
    assert!(!server.has_route("POST", "/health"));
    assert!(server.has_route("POST", "/api/users/42?expand=true#section"));
    assert!(!server.has_route("GET", "/api/users/42"));
    assert!(server.has_route("DELETE", "/api/wildcard/a/b/c?x=1"));
    assert!(server.has_route("PATCH", "/api/wildcard#frag"));

    // Check has_ws_route (query/fragment stripping)
    assert!(server.has_ws_route("/events"));
    assert!(server.has_ws_route("/events?token=abc#hash"));
    assert!(server.has_ws_route("/api/stream/lobby?v=2"));
    assert!(!server.has_ws_route("/missing"));
    assert_eq!(
        route_check_hits.load(Ordering::SeqCst),
        0,
        "has_route and has_ws_route must not trigger server/route-check"
    );

    // Check print_routes formatting
    let printed = server.print_routes();
    assert_eq!(
        printed,
        [
            "GET /health",
            "WS /events",
            "POST /api/users/:id (prefix: /api)",
            "ALL /api/wildcard{/*rest} (prefix: /api)",
            "WS /api/stream/:room (prefix: /api)",
        ]
        .join("\n")
    );

    // Disposing child fiber immediately removes its routes from introspection
    plugin.dispose().await.unwrap();
    assert_eq!(server.http_routes().len(), 1);
    assert_eq!(server.ws_routes().len(), 1);
    assert_eq!(server.routes().len(), 2);
    assert!(!server.has_route("POST", "/api/users/42"));
    assert!(!server.has_ws_route("/api/stream/lobby"));
    assert_eq!(server.print_routes(), "GET /health\nWS /events");

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn multipart_file_content_type_sanitizes_crlf_and_control_bytes() {
    // 1. CRLF header injection attempt
    let mut fd = FormData::new();
    fd.append_file(
        "upload",
        "a.txt",
        "text/plain\r\nX-Injected: yes",
        b"hello".to_vec(),
    );
    let (_ct, body) = encode_form_data(&fd);
    let body_str = String::from_utf8_lossy(&body);
    assert!(!body_str.contains("\r\nX-Injected: yes\r\n"));
    assert!(body_str.contains("\r\nContent-Type: application/octet-stream\r\n\r\n"));

    // 2. MIME part body spoofing attempt
    let mut fd2 = FormData::new();
    fd2.append_file(
        "upload",
        "a.txt",
        "text/plain\r\n\r\nSPOOFED_PREFIX",
        b"real-body".to_vec(),
    );
    let (ct2, body2) = encode_form_data(&fd2);
    let parsed = parse_form_data(&ct2, &body2).unwrap();
    assert_eq!(
        parsed.get("upload"),
        Some(&FormEntry::File {
            filename: "a.txt".into(),
            content_type: "application/octet-stream".into(),
            bytes: b"real-body".to_vec(),
        })
    );

    // 3. Bare CR, bare LF, NUL, DEL, and whitespace-only values
    for bad in [
        "text/plain\rX-Bad: 1",
        "text/plain\nX-Bad: 1",
        "text/plain\0extra",
        "text/plain\x7fextra",
        "   ",
        "",
    ] {
        let mut f = FormData::new();
        f.append_file("f", "f.bin", bad, b"payload".to_vec());
        let (ct, encoded) = encode_form_data(&f);
        let roundtrip = parse_form_data(&ct, &encoded).unwrap();
        assert_eq!(
            roundtrip.get("f"),
            Some(&FormEntry::File {
                filename: "f.bin".into(),
                content_type: "application/octet-stream".into(),
                bytes: b"payload".to_vec(),
            }),
            "failed for input {bad:?}"
        );
    }

    // 4. Valid MIME types with parameters remain unchanged
    let mut valid = FormData::new();
    valid.append_file(
        "doc",
        "hello.txt",
        "text/plain; charset=utf-8",
        b"hi".to_vec(),
    );
    let (vct, vbody) = encode_form_data(&valid);
    let vparsed = parse_form_data(&vct, &vbody).unwrap();
    assert_eq!(
        vparsed.get("doc"),
        Some(&FormEntry::File {
            filename: "hello.txt".into(),
            content_type: "text/plain; charset=utf-8".into(),
            bytes: b"hi".to_vec(),
        })
    );
}

#[tokio::test]
async fn compression_offloads_large_bodies_and_coalesces_streams() {
    use cordis_server::CompressionEncoding;
    use cordis_server::compression::{compress_bytes_async, compress_stream};
    use futures_util::StreamExt;
    use std::io::Read;

    // 1. compress_bytes_async round-trips both small (inline) and large (>= 16 KiB, spawn_blocking) payloads
    let small = b"hello small payload".repeat(10);
    let large = b"{\"key\":\"value\",\"payload\":\"0123456789abcdef\"}\n".repeat(4000);
    assert!(small.len() < 16 * 1024);
    assert!(large.len() > 16 * 1024);

    for (enc, payload) in [
        (CompressionEncoding::Gzip, small.as_slice()),
        (CompressionEncoding::Br, small.as_slice()),
        (CompressionEncoding::Gzip, large.as_slice()),
        (CompressionEncoding::Br, large.as_slice()),
        (CompressionEncoding::Deflate, large.as_slice()),
    ] {
        let compressed = compress_bytes_async(enc, payload.to_vec()).await.unwrap();
        let mut decoded = Vec::new();
        match enc {
            CompressionEncoding::Gzip => {
                flate2::read::GzDecoder::new(compressed.as_slice())
                    .read_to_end(&mut decoded)
                    .unwrap();
            }
            CompressionEncoding::Deflate => {
                flate2::read::ZlibDecoder::new(compressed.as_slice())
                    .read_to_end(&mut decoded)
                    .unwrap();
            }
            CompressionEncoding::Br => {
                brotli::Decompressor::new(compressed.as_slice(), 4096)
                    .read_to_end(&mut decoded)
                    .unwrap();
            }
        }
        assert_eq!(decoded, payload);
    }

    // 2. Coalescing 1 KiB chunks in compress_stream produces far fewer flushes than input chunks
    //    and round-trips identically.
    let chunk_data = vec![b'a'; 1024];
    let total_chunks = 64usize; // 64 KiB
    let expected: Vec<u8> = chunk_data.repeat(total_chunks);
    let input_chunks: Vec<Result<cordis_server::Bytes, ServerError>> = (0..total_chunks)
        .map(|_| Ok(cordis_server::Bytes::from(chunk_data.clone())))
        .collect();
    let mut out_stream = compress_stream(
        CompressionEncoding::Br,
        Box::pin(stream::iter(input_chunks)),
    );
    let mut emitted_chunks = 0usize;
    let mut compressed_stream = Vec::new();
    while let Some(item) = out_stream.next().await {
        let bytes = item.unwrap();
        emitted_chunks += 1;
        compressed_stream.extend_from_slice(&bytes);
    }
    assert!(
        emitted_chunks <= 8,
        "expected coalesced flushes (<= 8), got {emitted_chunks}"
    );
    let mut decoded_stream = Vec::new();
    brotli::Decompressor::new(compressed_stream.as_slice(), 4096)
        .read_to_end(&mut decoded_stream)
        .unwrap();
    assert_eq!(decoded_stream, expected);

    // 3. Low-rate stream flushes immediately on Poll::Pending (fast TTFB).
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<cordis_server::Bytes, ServerError>>(4);
    let slow_input: cordis_server::BoxByteStream =
        Box::pin(stream::unfold(rx, |mut rx| async move {
            rx.recv().await.map(|item| (item, rx))
        }));
    let mut slow_out = compress_stream(CompressionEncoding::Gzip, slow_input);
    tx.send(Ok(cordis_server::Bytes::from_static(b"first-event\n")))
        .await
        .unwrap();
    let first_chunk = tokio::time::timeout(Duration::from_secs(2), slow_out.next())
        .await
        .expect("first compressed chunk must flush immediately on Poll::Pending")
        .unwrap()
        .unwrap();
    assert!(!first_chunk.is_empty());
    drop(tx);
    let mut all_slow = first_chunk.to_vec();
    while let Some(item) = slow_out.next().await {
        all_slow.extend_from_slice(&item.unwrap());
    }
    let mut decoded_slow = Vec::new();
    flate2::read::GzDecoder::new(all_slow.as_slice())
        .read_to_end(&mut decoded_slow)
        .unwrap();
    assert_eq!(decoded_slow, b"first-event\n");

    // 4. Single-worker HTTP server stays responsive on /health while compressing 1 MiB bodies
    let ctx = Context::new();
    let mut cfg = ServerConfig::new(0);
    cfg.workers = Some(1);
    let server = Server::start(&ctx, cfg).await.unwrap();
    let big_json = Arc::new(
        format!(
            "{{\"items\":[{}]}}",
            (0..20_000)
                .map(|i| format!("{{\"id\":{i},\"name\":\"item-{i:06}\"}}"))
                .collect::<Vec<_>>()
                .join(",")
        )
        .into_bytes(),
    );
    let big_for_route = Arc::clone(&big_json);
    server
        .get(
            &ctx,
            "/big",
            Arc::new(move |_req, res, _next| {
                let data = (*big_for_route).clone();
                Box::pin(async move {
                    res.set_header("content-type", "application/json");
                    res.bytes(data);
                    Ok(None)
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();
    server
        .get(
            &ctx,
            "/health",
            Arc::new(|_req, _res, _next| {
                Box::pin(async { Ok(Some(HttpResponseData::text(200, "ok"))) })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let port = server.port();
    let big_br = tokio::spawn(async move {
        http_request(port, "GET", "/big", &[("Accept-Encoding", "br")], None).await
    });
    let big_gz = tokio::spawn(async move {
        http_request(port, "GET", "/big", &[("Accept-Encoding", "gzip")], None).await
    });
    let health = http_request(port, "GET", "/health", &[], None).await;
    assert_eq!(health.status, 200);
    assert_eq!(health.text(), "ok");

    let br_res = big_br.await.unwrap();
    assert_eq!(br_res.status, 200);
    assert_eq!(br_res.header("content-encoding").as_deref(), Some("br"));
    let mut br_decoded = Vec::new();
    brotli::Decompressor::new(br_res.body.as_slice(), 4096)
        .read_to_end(&mut br_decoded)
        .unwrap();
    assert_eq!(br_decoded, *big_json);

    let gz_res = big_gz.await.unwrap();
    assert_eq!(gz_res.status, 200);
    assert_eq!(gz_res.header("content-encoding").as_deref(), Some("gzip"));
    let mut gz_decoded = Vec::new();
    flate2::read::GzDecoder::new(gz_res.body.as_slice())
        .read_to_end(&mut gz_decoded)
        .unwrap();
    assert_eq!(gz_decoded, *big_json);

    ctx.fiber().dispose().await.unwrap();
}

// ============================================================================
// Streaming SSR (cordis-ssr -> Response::set_html_stream)
// ============================================================================

#[tokio::test]
async fn ssr_html_stream_out_of_order_suspense_and_strict_error_mapping() {
    use futures_util::StreamExt;

    let (ctx, server) = setup_default().await;

    // 1. Out-of-order Suspense streaming via Response::set_html_stream
    server
        .get(
            &ctx,
            "/ssr",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    let slow = cordis_ssr::suspense(
                        cordis_ssr::h("span").text("loading slow..."),
                        async {
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            cordis_ssr::h("p").text("SLOW_SECTION")
                        },
                    );
                    let fast = cordis_ssr::suspense(
                        cordis_ssr::h("span").text("loading fast..."),
                        async { cordis_ssr::h("p").text("FAST_SECTION") },
                    );
                    let doc = cordis_ssr::document(
                        "en",
                        cordis_ssr::h("head").child(cordis_ssr::h("title").text("Cordis SSR")),
                        cordis_ssr::h("body").child(slow).child(fast),
                    );
                    res.set_html_stream(doc);
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    // 2. Custom RenderOptions (CSP nonce) via Response::set_html_stream_with_options
    server
        .get(
            &ctx,
            "/ssr-nonce",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    let doc = cordis_ssr::document(
                        "en",
                        cordis_ssr::h("head"),
                        cordis_ssr::h("body").child(cordis_ssr::suspense("wait", async {
                            cordis_ssr::h("em").text("NONCED")
                        })),
                    );
                    res.set_html_stream_with_options(
                        doc,
                        cordis_ssr::RenderOptions::new().with_nonce("nonce-42"),
                    );
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let p = server.port();

    let ssr_resp = http_request(p, "GET", "/ssr", &[], None).await;
    assert_eq!(ssr_resp.status, 200);
    assert_eq!(
        ssr_resp.header("content-type").as_deref(),
        Some("text/html; charset=utf-8")
    );
    let body = ssr_resp.text();
    assert!(body.starts_with(
        "<!doctype html><html lang=\"en\"><head><title>Cordis SSR</title></head><body>"
    ));
    assert!(body.contains(
        "<template id=\"cordis-s-0\" data-cordis-s=\"0\"></template><span>loading slow...</span><!--/cordis-s-0-->"
    ));
    assert!(body.contains(
        "<template id=\"cordis-s-1\" data-cordis-s=\"1\"></template><span>loading fast...</span><!--/cordis-s-1-->"
    ));
    assert!(body.contains("<script>window.$cordisRC="));
    assert!(body.contains("document.getElementById('cordis-s-'+i)"));
    let fast_pos = body
        .find("<template id=\"cordis-c-1\" data-cordis-c=\"1\"><p>FAST_SECTION</p></template>")
        .expect("fast resolved template chunk");
    let slow_pos = body
        .find("<template id=\"cordis-c-0\" data-cordis-c=\"0\"><p>SLOW_SECTION</p></template>")
        .expect("slow resolved template chunk");
    assert!(
        fast_pos < slow_pos,
        "fast Suspense boundary must stream before slow boundary"
    );
    assert!(body.ends_with("</body></html>"));

    let nonce_resp = http_request(p, "GET", "/ssr-nonce", &[], None).await;
    assert_eq!(nonce_resp.status, 200);
    assert_eq!(
        nonce_resp.header("content-type").as_deref(),
        Some("text/html; charset=utf-8")
    );
    let nonce_body = nonce_resp.text();
    assert!(nonce_body.contains("<script nonce=\"nonce-42\">window.$cordisRC="));
    assert!(nonce_body.contains("<script nonce=\"nonce-42\">$cordisRC(0)</script>"));
    assert!(
        nonce_body
            .contains("<template id=\"cordis-c-0\" data-cordis-c=\"0\"><em>NONCED</em></template>")
    );
    assert!(nonce_body.ends_with("</body></html>"));

    // 3. Strict mode maps SsrError cleanly into ServerError::Internal after emitting
    //    terminal cleanup markup (no unclosed document or stuck placeholders).
    let strict_doc = cordis_ssr::document(
        "en",
        cordis_ssr::h("head"),
        cordis_ssr::h("body").child(cordis_ssr::try_suspense("loading...", async {
            Err::<cordis_ssr::Html, _>("upstream boom")
        })),
    );
    let strict_res = cordis_server::Response::new();
    strict_res.set_html_stream_with_options(
        strict_doc,
        cordis_ssr::RenderOptions::new().with_error_mode(cordis_ssr::ErrorMode::Strict),
    );
    assert_eq!(
        strict_res.headers().get("content-type").as_deref(),
        Some("text/html; charset=utf-8")
    );
    let (_, _, _, finalized, _) = strict_res.into_finalized_parts().await;
    let mut stream = match finalized {
        cordis_server::FinalizedBody::Stream(s) => s,
        _ => panic!("expected streaming finalized body"),
    };
    let mut ok_chunks = Vec::new();
    let mut mapped_err = None;
    while let Some(item) = stream.next().await {
        match item {
            Ok(bytes) => ok_chunks.push(String::from_utf8(bytes.to_vec()).expect("utf8")),
            Err(err) => {
                mapped_err = Some(err);
                break;
            }
        }
    }
    let joined = ok_chunks.concat();
    assert!(joined.contains(cordis_ssr::FALLBACK));
    assert!(joined.ends_with("</body></html>"));
    match mapped_err.expect("strict mode must yield mapped ServerError") {
        ServerError::Internal(message) => {
            assert!(
                message.contains("upstream boom"),
                "expected SsrError message in ServerError::Internal, got: {message}"
            );
        }
        other => panic!("expected ServerError::Internal, got: {other:?}"),
    }

    ctx.fiber().dispose().await.unwrap();
}

// ============================================================================
// Server Hardening: Header Limits (431), Request Timeout (504), Security Headers
// ============================================================================

#[tokio::test]
async fn server_rejects_oversized_headers_with_431() {
    let (ctx, server) = setup(ServerConfig {
        max_header_bytes: 256,
        ..ServerConfig::default()
    })
    .await;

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

    // Small headers succeed.
    let ok = http_request(server.port(), "GET", "/ok", &[("X-Small", "1")], None).await;
    assert_eq!(ok.status, 200);
    assert_eq!(ok.text(), "ok");

    // Oversized header triggers HTTP 431 Request Header Fields Too Large.
    let huge = "a".repeat(512);
    let rejected = http_request(server.port(), "GET", "/ok", &[("X-Huge", &huge)], None).await;
    assert_eq!(rejected.status, 431);
    assert_eq!(
        rejected.json()["code"].as_str(),
        Some("REQUEST_HEADER_FIELDS_TOO_LARGE")
    );

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn server_rejects_oversized_ws_upgrade_headers_with_431() {
    // 1. Legacy error format with max_header_bytes limit.
    let (ctx, server) = setup(ServerConfig {
        max_header_bytes: 256,
        ..ServerConfig::default()
    })
    .await;

    let handler_invocations = Arc::new(AtomicUsize::new(0));
    let invocations_clone = Arc::clone(&handler_invocations);
    server
        .ws(
            &ctx,
            "/ws",
            Some(Arc::new(move |_req, accept| {
                let invocations = Arc::clone(&invocations_clone);
                Box::pin(async move {
                    invocations.fetch_add(1, Ordering::SeqCst);
                    let _ws = accept().await?;
                    Ok(None)
                })
            })),
            RouteOptions::default(),
        )
        .unwrap();

    // Valid WebSocket upgrade within max_header_bytes succeeds.
    let (_ws, head) = WsClient::connect_with_headers(server.port(), "/ws", &[])
        .await
        .expect("valid ws upgrade within limit should succeed");
    assert_eq!(head.status, 101);
    assert_eq!(handler_invocations.load(Ordering::SeqCst), 1);

    // Oversized WebSocket upgrade is rejected with 431 without invoking the handler.
    let huge = "a".repeat(512);
    let rejected = WsClient::connect_with_headers(server.port(), "/ws", &[("X-Huge", &huge)])
        .await
        .err()
        .expect("oversized ws upgrade should be rejected with 431");
    assert_eq!(rejected.status, 431);
    assert_eq!(rejected.header("connection").as_deref(), Some("close"));
    assert_eq!(
        rejected.header("content-type").as_deref(),
        Some("application/json")
    );
    let body = rejected.json();
    assert_eq!(body["status"], 431);
    assert_eq!(
        body["code"].as_str(),
        Some("REQUEST_HEADER_FIELDS_TOO_LARGE")
    );
    assert_eq!(
        handler_invocations.load(Ordering::SeqCst),
        1,
        "oversized ws upgrade must not invoke ws route handler"
    );

    ctx.fiber().dispose().await.unwrap();

    // 2. ProblemDetails error format preserves application/problem+json on 431 upgrade rejection.
    let (ctx_pd, server_pd) = setup(ServerConfig {
        max_header_bytes: 256,
        error_format: cordis_server::ErrorFormat::ProblemDetails,
        ..ServerConfig::default()
    })
    .await;

    server_pd
        .ws(
            &ctx_pd,
            "/ws-pd",
            Some(Arc::new(|_req, accept| {
                Box::pin(async move {
                    let _ws = accept().await?;
                    Ok(None)
                })
            })),
            RouteOptions::default(),
        )
        .unwrap();

    let rejected_pd =
        WsClient::connect_with_headers(server_pd.port(), "/ws-pd", &[("X-Huge", &huge)])
            .await
            .err()
            .expect("oversized ws upgrade with ProblemDetails should be rejected with 431");
    assert_eq!(rejected_pd.status, 431);
    assert_eq!(rejected_pd.header("connection").as_deref(), Some("close"));
    assert_eq!(
        rejected_pd.header("content-type").as_deref(),
        Some("application/problem+json")
    );
    let pd_body = rejected_pd.json();
    assert_eq!(pd_body["status"], 431);
    assert_eq!(
        pd_body["code"].as_str(),
        Some("REQUEST_HEADER_FIELDS_TOO_LARGE")
    );
    assert_eq!(pd_body["instance"].as_str(), Some("/ws-pd"));

    ctx_pd.fiber().dispose().await.unwrap();

    // 3. max_header_bytes: 0 disables the header size limit on WebSocket upgrades.
    let (ctx_unlimited, server_unlimited) = setup(ServerConfig {
        max_header_bytes: 0,
        ..ServerConfig::default()
    })
    .await;

    server_unlimited
        .ws(
            &ctx_unlimited,
            "/ws-unlimited",
            Some(Arc::new(|_req, accept| {
                Box::pin(async move {
                    let _ws = accept().await?;
                    Ok(None)
                })
            })),
            RouteOptions::default(),
        )
        .unwrap();

    let (_ws_unlimited, head_unlimited) = WsClient::connect_with_headers(
        server_unlimited.port(),
        "/ws-unlimited",
        &[("X-Huge", &huge)],
    )
    .await
    .expect("ws upgrade with max_header_bytes: 0 should allow oversized headers");
    assert_eq!(head_unlimited.status, 101);

    ctx_unlimited.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn server_request_timeout_returns_504_and_releases_active_requests() {
    let (ctx, server) = setup(ServerConfig {
        request_timeout_ms: 80,
        ..ServerConfig::default()
    })
    .await;

    server
        .get(
            &ctx,
            "/slow",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    // Claim status early to verify timeout resets and overrides with 504.
                    res.set_status(200);
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    Ok(Some(HttpResponseData::text(200, "too-late")))
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/fast",
            Arc::new(|_req, _res, _next| {
                Box::pin(async { Ok(Some(HttpResponseData::text(200, "fast"))) })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let fast = http_request(server.port(), "GET", "/fast", &[], None).await;
    assert_eq!(fast.status, 200);
    assert_eq!(fast.text(), "fast");

    let timed_out = http_request(server.port(), "GET", "/slow", &[], None).await;
    assert_eq!(timed_out.status, 504);
    assert_eq!(timed_out.json()["code"].as_str(), Some("GATEWAY_TIMEOUT"));

    // Active requests counter must drop back to 0 cleanly after timeout.
    for _ in 0..20 {
        if server.active_requests() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(server.active_requests(), 0);

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn server_default_security_headers_override_and_disable() {
    // 1. Default security headers + per-route override preservation
    let (ctx, server) = setup(ServerConfig::default()).await;
    server
        .get(
            &ctx,
            "/default",
            Arc::new(|_req, _res, _next| {
                Box::pin(async { Ok(Some(HttpResponseData::text(200, "default"))) })
            }),
            RouteOptions::new(),
        )
        .unwrap();
    server
        .get(
            &ctx,
            "/override",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.set_header("x-frame-options", "SAMEORIGIN");
                    res.set_header("referrer-policy", "strict-origin");
                    Ok(Some(HttpResponseData::text(200, "override")))
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let def = http_request(server.port(), "GET", "/default", &[], None).await;
    assert_eq!(def.status, 200);
    assert_eq!(
        def.header("x-content-type-options").as_deref(),
        Some("nosniff")
    );
    assert_eq!(def.header("x-frame-options").as_deref(), Some("DENY"));
    assert_eq!(
        def.header("referrer-policy").as_deref(),
        Some("no-referrer")
    );

    let ov = http_request(server.port(), "GET", "/override", &[], None).await;
    assert_eq!(ov.status, 200);
    assert_eq!(
        ov.header("x-content-type-options").as_deref(),
        Some("nosniff")
    );
    assert_eq!(ov.header("x-frame-options").as_deref(), Some("SAMEORIGIN"));
    assert_eq!(
        ov.header("referrer-policy").as_deref(),
        Some("strict-origin")
    );

    ctx.fiber().dispose().await.unwrap();

    // 2. Disabled security headers omit all defaults
    let (ctx2, server2) = setup(ServerConfig {
        security_headers: cordis_server::SecurityHeadersConfig::disabled(),
        ..ServerConfig::default()
    })
    .await;
    server2
        .get(
            &ctx2,
            "/plain",
            Arc::new(|_req, _res, _next| {
                Box::pin(async { Ok(Some(HttpResponseData::text(200, "plain"))) })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let plain = http_request(server2.port(), "GET", "/plain", &[], None).await;
    assert_eq!(plain.status, 200);
    assert_eq!(plain.header("x-content-type-options"), None);
    assert_eq!(plain.header("x-frame-options"), None);
    assert_eq!(plain.header("referrer-policy"), None);

    ctx2.fiber().dispose().await.unwrap();
}

// ============================================================================
// Built-in /healthz & Drain-Aware /readyz Probes
// ============================================================================

#[tokio::test]
async fn server_healthz_and_readyz_probes_indicators_disposal_and_negotiation() {
    let (ctx, server) = setup(ServerConfig {
        health: cordis_server::HealthProbeConfig {
            indicator_timeout_ms: 100,
            ..cordis_server::HealthProbeConfig::default()
        },
        ..ServerConfig::default()
    })
    .await;

    // Register a middleware that would record hits if probes went through `server/request`.
    let mw_hits = Arc::new(AtomicUsize::new(0));
    let mw_hits_clone = Arc::clone(&mw_hits);
    server
        .use_middleware(&ctx, move |_req, _res, next| {
            let hits = Arc::clone(&mw_hits_clone);
            Box::pin(async move {
                hits.fetch_add(1, Ordering::SeqCst);
                next().await.map_err(ServerError::from)?
            })
        })
        .unwrap();

    // 1. GET /healthz returns 200 OK JSON and bypasses `server/request` middleware.
    let healthz = http_request(server.port(), "GET", "/healthz", &[], None).await;
    assert_eq!(healthz.status, 200);
    assert_eq!(
        healthz.header("content-type").as_deref(),
        Some("application/json")
    );
    assert_eq!(healthz.json()["status"].as_str(), Some("ok"));
    assert_eq!(mw_hits.load(Ordering::SeqCst), 0);

    // HEAD /healthz returns 200 with empty body.
    let head_healthz = http_request(server.port(), "HEAD", "/healthz", &[], None).await;
    assert_eq!(head_healthz.status, 200);
    assert!(head_healthz.body.is_empty());

    // POST /healthz returns 405 Method Not Allowed with Allow: GET, HEAD.
    let post_healthz = http_request(server.port(), "POST", "/healthz", &[], None).await;
    assert_eq!(post_healthz.status, 405);
    assert_eq!(post_healthz.header("allow").as_deref(), Some("GET, HEAD"));

    // 2. GET /readyz with no indicators returns 200 OK.
    let readyz = http_request(server.port(), "GET", "/readyz", &[], None).await;
    assert_eq!(readyz.status, 200);
    assert_eq!(readyz.json()["status"].as_str(), Some("ok"));

    // 3. Fiber-scoped healthy indicator + Accept: application/x-postcard content negotiation.
    let db_healthy = Arc::new(AtomicBool::new(true));
    let db_healthy_clone = Arc::clone(&db_healthy);
    let srv_for_plugin = server.clone();
    let plugin_fiber = ctx
        .use_component(Component::new(move |sub_ctx| {
            let db_flag = Arc::clone(&db_healthy_clone);
            srv_for_plugin.register_health_indicator(&sub_ctx, "database", move || {
                let ok = db_flag.load(Ordering::SeqCst);
                Box::pin(async move {
                    if ok {
                        Ok(())
                    } else {
                        Err("connection refused".to_owned())
                    }
                })
            })?;
            Ok(EffectOutput::None)
        }))
        .unwrap();
    ctx.flush().await;
    assert_eq!(server.health_indicator_count(), 1);

    let ready_pc = http_request(
        server.port(),
        "GET",
        "/readyz",
        &[("Accept", cordis_server::POSTCARD_CONTENT_TYPE)],
        None,
    )
    .await;
    assert_eq!(ready_pc.status, 200);
    assert_eq!(
        ready_pc.header("content-type").as_deref(),
        Some(cordis_server::POSTCARD_CONTENT_TYPE)
    );
    let report = cordis_server::HealthReport::from_postcard(&ready_pc.body)
        .expect("decode postcard HealthReport");
    assert_eq!(report.status, cordis_server::HealthStatus::Ok);
    assert_eq!(report.indicators.len(), 1);
    assert_eq!(report.indicators[0].name, "database");
    assert!(report.indicators[0].healthy);

    // 4. Unhealthy indicator flips /readyz to 503 Service Unavailable + Connection: close.
    db_healthy.store(false, Ordering::SeqCst);
    let ready_fail = http_request(server.port(), "GET", "/readyz", &[], None).await;
    assert_eq!(ready_fail.status, 503);
    assert_eq!(ready_fail.header("connection").as_deref(), Some("close"));
    let fail_json = ready_fail.json();
    assert_eq!(fail_json["status"].as_str(), Some("error"));
    assert_eq!(
        fail_json["indicators"][0]["name"].as_str(),
        Some("database")
    );
    assert_eq!(fail_json["indicators"][0]["healthy"].as_bool(), Some(false));

    // 5. Disposing the child fiber automatically unregisters the indicator.
    plugin_fiber.dispose().await.unwrap();
    assert_eq!(server.health_indicator_count(), 0);
    let ready_after_dispose = http_request(server.port(), "GET", "/readyz", &[], None).await;
    assert_eq!(ready_after_dispose.status, 200);
    assert_eq!(
        ready_after_dispose.json()["indicators"]
            .as_array()
            .unwrap()
            .len(),
        0
    );

    // 6. Indicator exceeding `indicator_timeout_ms` returns 503.
    let slow_disp = server
        .register_health_indicator(&ctx, "slow-dep", || {
            Box::pin(async {
                tokio::time::sleep(Duration::from_millis(500)).await;
                Ok(())
            })
        })
        .unwrap();
    let ready_timeout = http_request(server.port(), "GET", "/readyz", &[], None).await;
    assert_eq!(ready_timeout.status, 503);
    assert_eq!(ready_timeout.json()["status"].as_str(), Some("error"));
    slow_disp.dispose_sync().unwrap();

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn server_readyz_returns_503_draining_with_connection_close_during_shutdown() {
    let (ctx, server) = setup(ServerConfig {
        close_timeout_ms: Some(2_000),
        ..ServerConfig::default()
    })
    .await;

    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let started_clone = Arc::clone(&started);
    let release_clone = Arc::clone(&release);

    server
        .get(
            &ctx,
            "/hold",
            Arc::new(move |_req, _res, _next| {
                let s = Arc::clone(&started_clone);
                let r = Arc::clone(&release_clone);
                Box::pin(async move {
                    s.notify_one();
                    r.notified().await;
                    Ok(Some(HttpResponseData::text(200, "done")))
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let port = server.port();

    // Open a persistent keep-alive connection for probing BEFORE initiating shutdown.
    let mut probe_stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect probe stream");
    let warm_req = format!("GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    probe_stream.write_all(warm_req.as_bytes()).await.unwrap();
    let mut warm_buf = vec![0u8; 2048];
    let n = probe_stream.read(&mut warm_buf).await.unwrap();
    let warm_resp = parse_http_response(&warm_buf[..n]);
    assert_eq!(warm_resp.status, 200);

    // Start an in-flight request that holds the server in draining state.
    let inflight = tokio::spawn(async move { http_request(port, "GET", "/hold", &[], None).await });
    started.notified().await;

    // Begin graceful shutdown on a background task; server enters `closing = true` and drains.
    let server_close = server.clone();
    let close_task = tokio::spawn(async move {
        server_close.close().await;
    });

    // Wait until `closing` flips to `true`.
    for _ in 0..50 {
        if server.closing() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(server.closing());

    // Probe `/readyz` on the existing keep-alive connection while draining.
    let ready_req = format!("GET /readyz HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    probe_stream.write_all(ready_req.as_bytes()).await.unwrap();
    let mut ready_buf = Vec::new();
    let _ = probe_stream.read_to_end(&mut ready_buf).await;
    let draining_resp = parse_http_response(&ready_buf);
    assert_eq!(draining_resp.status, 503);
    assert_eq!(draining_resp.header("connection").as_deref(), Some("close"));
    assert_eq!(draining_resp.json()["status"].as_str(), Some("draining"));

    // Release in-flight request and finish shutdown cleanly.
    release.notify_one();
    let inflight_resp = inflight.await.unwrap();
    assert_eq!(inflight_resp.status, 200);
    close_task.await.unwrap();

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn server_health_probes_disabled_allows_user_defined_healthz() {
    let (ctx, server) = setup(ServerConfig {
        health: cordis_server::HealthProbeConfig::disabled(),
        ..ServerConfig::default()
    })
    .await;

    server
        .get(
            &ctx,
            "/healthz",
            Arc::new(|_req, _res, _next| {
                Box::pin(async { Ok(Some(HttpResponseData::text(200, "custom-healthz"))) })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let resp = http_request(server.port(), "GET", "/healthz", &[], None).await;
    assert_eq!(resp.status, 200);
    assert_eq!(resp.text(), "custom-healthz");

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn head_fallback_to_get_explicit_head_precedence_and_allow_headers() {
    let (ctx, server) = setup_default().await;

    // 1. GET-only route: HEAD falls back to GET, strips body, preserves Content-Length.
    server
        .get(
            &ctx,
            "/get-only",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.set_header("x-source", "get-handler");
                    res.text("hello-head-fallback");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    // 2. GET registered BEFORE explicit HEAD on same path: explicit HEAD takes precedence.
    server
        .get(
            &ctx,
            "/both",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.set_header("x-source", "get");
                    res.text("from-get");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();
    server
        .head(
            &ctx,
            "/both",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.set_header("x-source", "explicit-head");
                    res.set_header("content-length", "42");
                    res.set_status(200);
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    // 3. POST-only route: HEAD must NOT fall back and must return 405 with Allow: POST.
    server
        .post(
            &ctx,
            "/post-only",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.text("posted");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let p = server.port();

    // `has_route` and `match_http_route` parity for HEAD.
    assert!(server.has_route("HEAD", "/get-only"));
    assert!(server.has_route("HEAD", "/both"));
    assert!(!server.has_route("HEAD", "/post-only"));

    let req_get_only = Request::new(
        "HEAD",
        "/get-only",
        Headers::new(),
        None,
        BodyLimit::default(),
    );
    let matched_get_only = server
        .match_http_route(&req_get_only, "HEAD")
        .expect("HEAD should match GET route via fallback");
    assert_eq!(
        matched_get_only.kind,
        cordis_server::RouteKind::Http {
            method: "get".to_owned()
        }
    );

    let req_both = Request::new("HEAD", "/both", Headers::new(), None, BodyLimit::default());
    let matched_both = server
        .match_http_route(&req_both, "HEAD")
        .expect("HEAD should match explicit HEAD route");
    assert_eq!(
        matched_both.kind,
        cordis_server::RouteKind::Http {
            method: "head".to_owned()
        }
    );

    // HEAD /get-only falls back to GET, strips body, preserves Content-Length.
    let head_fallback = http_request(p, "HEAD", "/get-only", &[], None).await;
    assert_eq!(head_fallback.status, 200);
    assert_eq!(
        head_fallback.header("x-source").as_deref(),
        Some("get-handler")
    );
    assert_eq!(
        head_fallback.header("content-length").as_deref(),
        Some("19")
    );
    assert!(
        head_fallback.body.is_empty(),
        "HEAD response must have empty body"
    );

    // HEAD /both hits explicit HEAD even though GET was registered earlier.
    let head_explicit = http_request(p, "HEAD", "/both", &[], None).await;
    assert_eq!(head_explicit.status, 200);
    assert_eq!(
        head_explicit.header("x-source").as_deref(),
        Some("explicit-head")
    );
    assert_eq!(
        head_explicit.header("content-length").as_deref(),
        Some("42")
    );
    assert!(head_explicit.body.is_empty());

    // 405 and OPTIONS Allow include HEAD when GET is present, without duplicating HEAD.
    let mna_get_only = http_request(p, "DELETE", "/get-only", &[], None).await;
    assert_eq!(mna_get_only.status, 405);
    assert_eq!(mna_get_only.header("allow").as_deref(), Some("GET, HEAD"));

    let opt_both = http_request(p, "OPTIONS", "/both", &[], None).await;
    assert_eq!(opt_both.status, 204);
    assert_eq!(opt_both.header("allow").as_deref(), Some("GET, HEAD"));

    let head_post_only = http_request(p, "HEAD", "/post-only", &[], None).await;
    assert_eq!(head_post_only.status, 405);
    assert_eq!(head_post_only.header("allow").as_deref(), Some("POST"));

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn response_apply_overrides_non_set_cookie_and_preserves_set_cookie() {
    let (ctx, server) = setup_default().await;

    server
        .use_middleware(&ctx, |_req, res, next| {
            Box::pin(async move {
                res.set_header("content-type", "text/plain");
                res.set_header("x-custom", "from-middleware");
                res.set_header("x-keep", "kept");
                res.append_header("set-cookie", "mw=1; Path=/");
                next().await??;
                Ok(())
            })
        })
        .unwrap();

    server
        .get(
            &ctx,
            "/merge",
            Arc::new(|_req, _res, _next| {
                Box::pin(async move {
                    let mut data = HttpResponseData::json(200, &serde_json::json!({"ok": true}))?;
                    data.headers.append("x-custom", "handler-a");
                    data.headers.append("x-custom", "handler-b");
                    data.headers.append("set-cookie", "h1=a; HttpOnly");
                    data.headers.append("set-cookie", "h2=b; Secure");
                    Ok(Some(data))
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let r = http_request(server.port(), "GET", "/merge", &[], None).await;
    assert_eq!(r.status, 200);
    assert_eq!(
        r.header("content-type").as_deref(),
        Some("application/json")
    );
    assert_eq!(r.header("x-keep").as_deref(), Some("kept"));

    let custom_vals: Vec<&str> = r
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("x-custom"))
        .map(|(_, v)| v.as_str())
        .collect();
    assert_eq!(custom_vals, vec!["handler-a", "handler-b"]);

    let cookies: Vec<&str> = r
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
        .map(|(_, v)| v.as_str())
        .collect();
    assert_eq!(
        cookies,
        vec!["mw=1; Path=/", "h1=a; HttpOnly", "h2=b; Secure"]
    );

    ctx.fiber().dispose().await.unwrap();
}

// ============================================================================
// RFC 6265 Cookies & BLAKE3 Signing
// ============================================================================

#[tokio::test]
async fn cookies_request_parsing_signed_rotation_and_clear_cookie() {
    use cordis_server::{CookieOptions, CookieSigner, SameSite};

    let (ctx, server) = setup_default().await;
    let signer_v1 = Arc::new(CookieSigner::new("secret-v1").unwrap());
    let signer_v2 = Arc::new(CookieSigner::with_secrets(["secret-v2", "secret-v1"]).unwrap());

    let s1 = Arc::clone(&signer_v1);
    server
        .get(
            &ctx,
            "/login",
            Arc::new(move |_req, res, _next| {
                let signer = Arc::clone(&s1);
                Box::pin(async move {
                    res.set_signed_cookie(
                        "session",
                        "alice",
                        &CookieOptions::default().with_max_age(3600),
                        &signer,
                    )
                    .unwrap();
                    res.set_cookie(
                        "theme",
                        "dark",
                        &CookieOptions::new()
                            .with_http_only(false)
                            .with_same_site(SameSite::Strict),
                    )
                    .unwrap();
                    res.text("logged-in");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let s2 = Arc::clone(&signer_v2);
    server
        .get(
            &ctx,
            "/whoami",
            Arc::new(move |req, res, _next| {
                let signer = Arc::clone(&s2);
                Box::pin(async move {
                    let user = req
                        .signed_cookie("session", &signer)
                        .unwrap_or_else(|| "anon".to_owned());
                    let theme = req.cookie("theme").unwrap_or_else(|| "none".to_owned());
                    let count = req.cookies().len();
                    res.text(format!("{user}:{theme}:{count}"));
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/logout",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.clear_cookie("session", &CookieOptions::default())
                        .unwrap();
                    res.text("bye");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let p = server.port();

    // 1. Cookieless request returns anon and zero cookies.
    let anon = http_request(p, "GET", "/whoami", &[], None).await;
    assert_eq!(anon.status, 200);
    assert_eq!(anon.text(), "anon:none:0");

    // 2. Login emits multiple Set-Cookie headers with safe defaults.
    let login = http_request(p, "GET", "/login", &[], None).await;
    assert_eq!(login.status, 200);
    let set_cookies: Vec<&str> = login
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
        .map(|(_, v)| v.as_str())
        .collect();
    assert_eq!(set_cookies.len(), 2);
    assert!(set_cookies[0].starts_with("session=alice."));
    assert!(set_cookies[0].contains("HttpOnly"));
    assert!(set_cookies[0].contains("SameSite=Lax"));
    assert!(set_cookies[0].contains("Path=/"));
    assert!(set_cookies[1].starts_with("theme=dark"));
    assert!(set_cookies[1].contains("SameSite=Strict"));

    // 3. Send signed v1 cookie to rotated v2/v1 verifier.
    let session_pair = set_cookies[0].split(';').next().unwrap();
    let cookie_hdr = format!("{session_pair}; theme=\"dark\"");
    let who = http_request(p, "GET", "/whoami", &[("cookie", &cookie_hdr)], None).await;
    assert_eq!(who.status, 200);
    assert_eq!(who.text(), "alice:dark:2");

    // 4. Tampered cookie fails verification.
    let tampered = format!("{session_pair}X; theme=dark");
    let bad = http_request(p, "GET", "/whoami", &[("cookie", &tampered)], None).await;
    assert_eq!(bad.status, 200);
    assert_eq!(bad.text(), "anon:dark:2");

    // 5. Logout emits Max-Age=0 and Unix epoch Expires.
    let logout = http_request(p, "GET", "/logout", &[], None).await;
    assert_eq!(logout.status, 200);
    let clear_hdr = logout.header("set-cookie").unwrap();
    assert!(clear_hdr.starts_with("session=;"));
    assert!(clear_hdr.contains("Max-Age=0"));
    assert!(clear_hdr.contains("Expires=Thu, 01 Jan 1970 00:00:00 GMT"));

    ctx.fiber().dispose().await.unwrap();
}

// ============================================================================
// GCRA Rate-Limit Middleware
// ============================================================================

#[cfg(feature = "rate-limit")]
#[tokio::test]
async fn rate_limit_global_per_route_allowlist_and_forwarded_proxy() {
    use cordis_server::forwarded::TrustProxyConfig;
    use cordis_server::rate_limit::{self, RateLimitConfig, RateLimitRouteOverride};

    let (ctx, server) = setup_default().await;

    let global_cfg = RateLimitConfig::new(2, 60_000)
        .with_trust_proxy(TrustProxyConfig::Hops(1))
        .with_allowlist(["10.99.0.0/16"]);
    let handle = rate_limit::register(&ctx, global_cfg).unwrap();

    // Global-limited route
    server
        .get(
            &ctx,
            "/api",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.text("ok");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    // Stricter per-route override (1 req / 60s)
    let strict_opts = RateLimitRouteOverride::apply_to(
        RouteOptions::default(),
        RateLimitRouteOverride::Custom(
            RateLimitConfig::new(1, 60_000).with_trust_proxy(TrustProxyConfig::Hops(1)),
        ),
    );
    server
        .get(
            &ctx,
            "/auth/login",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.text("login-ok");
                    Ok(None)
                })
            }),
            strict_opts,
        )
        .unwrap();

    // Exempt route (rateLimit: false)
    let exempt_opts =
        RateLimitRouteOverride::apply_to(RouteOptions::default(), RateLimitRouteOverride::Disabled);
    server
        .get(
            &ctx,
            "/health",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.text("healthy");
                    Ok(None)
                })
            }),
            exempt_opts,
        )
        .unwrap();

    let p = server.port();

    // Client A gets 2 global requests, 3rd returns 429 with Retry-After and X-RateLimit-* headers.
    let r1 = http_request(
        p,
        "GET",
        "/api",
        &[("x-forwarded-for", "203.0.113.10")],
        None,
    )
    .await;
    assert_eq!(r1.status, 200);
    assert_eq!(r1.header("x-ratelimit-limit").as_deref(), Some("2"));
    assert_eq!(r1.header("x-ratelimit-remaining").as_deref(), Some("1"));
    assert!(r1.header("x-ratelimit-reset").is_some());

    let r2 = http_request(
        p,
        "GET",
        "/api",
        &[("x-forwarded-for", "203.0.113.10")],
        None,
    )
    .await;
    assert_eq!(r2.status, 200);
    assert_eq!(r2.header("x-ratelimit-remaining").as_deref(), Some("0"));

    let r3 = http_request(
        p,
        "GET",
        "/api",
        &[("x-forwarded-for", "203.0.113.10")],
        None,
    )
    .await;
    assert_eq!(r3.status, 429);
    assert_eq!(r3.header("x-ratelimit-limit").as_deref(), Some("2"));
    assert_eq!(r3.header("x-ratelimit-remaining").as_deref(), Some("0"));
    assert!(r3.header("x-ratelimit-reset").is_some());
    assert!(r3.header("retry-after").is_some());

    // Distinct client B behind proxy is unaffected by client A's quota.
    let b1 = http_request(
        p,
        "GET",
        "/api",
        &[("x-forwarded-for", "203.0.113.11")],
        None,
    )
    .await;
    assert_eq!(b1.status, 200);

    // Allowlisted CIDR (10.99.0.0/16) bypasses limits indefinitely.
    for _ in 0..5 {
        let ok = http_request(p, "GET", "/api", &[("x-forwarded-for", "10.99.1.42")], None).await;
        assert_eq!(ok.status, 200);
    }

    // Per-route stricter override on /auth/login allows 1 request then 429.
    let l1 = http_request(
        p,
        "GET",
        "/auth/login",
        &[("x-forwarded-for", "198.51.100.7")],
        None,
    )
    .await;
    assert_eq!(l1.status, 200);
    assert_eq!(l1.header("x-ratelimit-limit").as_deref(), Some("1"));

    let l2 = http_request(
        p,
        "GET",
        "/auth/login",
        &[("x-forwarded-for", "198.51.100.7")],
        None,
    )
    .await;
    assert_eq!(l2.status, 429);
    assert!(l2.header("retry-after").is_some());

    // Disabled route /health never rate-limits even for exhausted client A.
    for _ in 0..4 {
        let h = http_request(
            p,
            "GET",
            "/health",
            &[("x-forwarded-for", "203.0.113.10")],
            None,
        )
        .await;
        assert_eq!(h.status, 200);
    }

    handle.dispose();
    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn route_schema_query_arrays_additional_properties_nested_body_and_invalid_json() {
    use cordis_server::{RouteSchema, SchemaType};

    let ctx = Context::new();
    let server = Server::start(&ctx, ServerConfig::new(0))
        .await
        .expect("start server");

    let schema = RouteSchema::new()
        .with_query(
            SchemaType::object()
                .required_property("mode", SchemaType::string().with_enum(["fast", "full"]))
                .property(
                    "tag",
                    SchemaType::array(SchemaType::string().with_min_length(2))
                        .with_min_items(1)
                        .with_max_items(3),
                )
                .with_additional_properties(false),
        )
        .with_body(
            SchemaType::object()
                .required_property(
                    "items",
                    SchemaType::array(
                        SchemaType::object()
                            .required_property("name", SchemaType::string().with_min_length(2))
                            .property("qty", SchemaType::integer().with_min_int(1))
                            .with_additional_properties(false),
                    )
                    .with_min_items(1),
                )
                .with_additional_properties(false),
        );

    #[derive(serde::Deserialize)]
    struct BatchItem {
        name: String,
    }
    #[derive(serde::Deserialize)]
    struct BatchBody {
        items: Vec<BatchItem>,
    }

    server
        .post(
            &ctx,
            "/batch",
            Arc::new(|req, res, _next| {
                Box::pin(async move {
                    let parsed: BatchBody = req.json().await?;
                    let tags: Vec<&str> = req
                        .query()
                        .iter()
                        .filter(|(k, _)| k == "tag")
                        .map(|(_, v)| v.as_str())
                        .collect();
                    res.json(&serde_json::json!({
                        "count": parsed.items.len(),
                        "first": parsed.items[0].name,
                        "tags": tags,
                    }))?;
                    Ok(None)
                })
            }),
            RouteOptions::default().with_schema(schema),
        )
        .unwrap();

    let p = server.port();

    // 1. Valid request with repeated query array values and nested JSON body succeeds.
    let ok = http_request(
        p,
        "POST",
        "/batch?mode=fast&tag=alpha&tag=beta",
        &[("content-type", "application/json")],
        Some(br#"{"items":[{"name":"widget","qty":2}]}"#),
    )
    .await;
    assert_eq!(ok.status, 200);
    let ok_json = ok.json();
    assert_eq!(ok_json["count"], 1);
    assert_eq!(ok_json["first"], "widget");
    assert_eq!(ok_json["tags"], serde_json::json!(["alpha", "beta"]));

    // 2. Repeated query array item violation + additional_properties: false on query -> 422.
    let bad_query = http_request(
        p,
        "POST",
        "/batch?mode=fast&tag=ok&tag=x&unexpected=1",
        &[("content-type", "application/json")],
        Some(br#"{"items":[{"name":"widget"}]}"#),
    )
    .await;
    assert_eq!(bad_query.status, 422);
    let q_body = bad_query.json();
    let q_issues = q_body["issues"].as_array().expect("validation issues");
    assert!(
        q_issues
            .iter()
            .any(|i| i["path"] == serde_json::json!(["query", "tag", "1"])),
        "expected query.tag.1 issue, got {q_issues:?}"
    );
    assert!(
        q_issues
            .iter()
            .any(|i| i["path"] == serde_json::json!(["query", "unexpected"])),
        "expected query.unexpected issue, got {q_issues:?}"
    );

    // 3. Nested body validation errors (deep array/object path + additional_properties: false) -> 422.
    let bad_body = http_request(
        p,
        "POST",
        "/batch?mode=full&tag=go",
        &[("content-type", "application/json")],
        Some(br#"{"items":[{"name":"a","qty":0,"rogue":true}],"extra":1}"#),
    )
    .await;
    assert_eq!(bad_body.status, 422);
    let b_body = bad_body.json();
    let b_issues = b_body["issues"].as_array().expect("validation issues");
    assert!(
        b_issues
            .iter()
            .any(|i| i["path"] == serde_json::json!(["body", "items", "0", "name"])),
        "expected body.items.0.name issue, got {b_issues:?}"
    );
    assert!(
        b_issues
            .iter()
            .any(|i| i["path"] == serde_json::json!(["body", "items", "0", "qty"])),
        "expected body.items.0.qty issue, got {b_issues:?}"
    );
    assert!(
        b_issues
            .iter()
            .any(|i| i["path"] == serde_json::json!(["body", "items", "0", "rogue"])),
        "expected body.items.0.rogue issue, got {b_issues:?}"
    );
    assert!(
        b_issues
            .iter()
            .any(|i| i["path"] == serde_json::json!(["body", "extra"])),
        "expected body.extra issue, got {b_issues:?}"
    );

    // 4. Malformed JSON body -> 400 INVALID_JSON.
    let invalid_json = http_request(
        p,
        "POST",
        "/batch?mode=fast&tag=rs",
        &[("content-type", "application/json")],
        Some(br#"{"items":[{"name":"broken""#),
    )
    .await;
    assert_eq!(invalid_json.status, 400);
    assert_eq!(invalid_json.json()["code"], "INVALID_JSON");

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn match_http_route_and_dispatch_share_single_route_check_pass() {
    let ctx = Context::new();
    let server = Server::start(&ctx, ServerConfig::new(0)).await.unwrap();
    let port = server.port();

    let route_check_calls = Arc::new(AtomicUsize::new(0));
    let route_check_counter = Arc::clone(&route_check_calls);
    let _check_guard = ctx
        .events()
        .on::<ServerRouteCheckEvent, _>(
            move |_| {
                route_check_counter.fetch_add(1, Ordering::SeqCst);
                Ok(None)
            },
            EventOptions::default(),
        )
        .unwrap();

    // Simulate global middleware (such as rate-limit) calling `server.match_http_route`
    // in `ServerRequestEvent` before the default route dispatcher runs.
    let srv_for_mw = server.clone();
    let _mw_guard = ctx
        .events()
        .on_cascade_async::<cordis_server::ServerRequestEvent, _>(
            move |payload, next| {
                let srv = srv_for_mw.clone();
                Box::pin(async move {
                    let matched = srv.match_http_route(&payload.req, payload.req.method());
                    assert!(matched.is_some(), "expected middleware route match");
                    next().await
                })
            },
            EventOptions::default(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/cached/:id",
            Arc::new(|req, _res, _next| {
                Box::pin(async move {
                    let id = req.params().get("id").unwrap_or("").to_owned();
                    Ok(Some(HttpResponseData::text(200, format!("id={id}"))))
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let resp = http_request(port, "GET", "/cached/99", &[], None).await;
    assert_eq!(resp.status, 200);
    assert_eq!(resp.text(), "id=99");
    assert_eq!(
        route_check_calls.load(Ordering::SeqCst),
        1,
        "expected ServerRouteCheckEvent to run once across match_http_route + dispatch"
    );

    ctx.fiber().dispose().await.unwrap();
}

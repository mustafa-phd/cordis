pub(crate) use std::collections::BTreeMap;
pub(crate) use std::io;
pub(crate) use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
pub(crate) use std::sync::{Arc, Mutex};
pub(crate) use std::time::{Duration, Instant};

pub(crate) use futures_util::stream;
pub(crate) use tokio::io::{AsyncReadExt, AsyncWriteExt};
pub(crate) use tokio::net::TcpStream;
pub(crate) use tokio::sync::{Notify, oneshot};

pub(crate) use cordis_core::{
    Component, Context, CoreError, EffectOutput, EventOptions, ValidationError, ValidationIssue,
};
pub(crate) use sonic_rs::JsonValueTrait;

pub(crate) use cordis_server::{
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
pub(crate) struct RawHttpResponse {
    pub(crate) status: u16,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: Vec<u8>,
}

impl RawHttpResponse {
    pub(crate) fn header(&self, name: &str) -> Option<String> {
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

    pub(crate) fn headers_all(&self, name: &str) -> Vec<String> {
        let lower = name.to_ascii_lowercase();
        self.headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(&lower))
            .map(|(_, v)| v.clone())
            .collect()
    }

    pub(crate) fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    pub(crate) fn json(&self) -> serde_json::Value {
        serde_json::from_slice(&self.body)
            .unwrap_or_else(|e| panic!("invalid JSON body {:?}: {e}", self.text()))
    }
}

pub(crate) async fn http_request(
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

pub(crate) async fn http_chunked(port: u16, path: &str, chunks: &[&str]) -> RawHttpResponse {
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

pub(crate) fn parse_http_response(raw: &[u8]) -> RawHttpResponse {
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

pub(crate) fn decode_chunked_body(mut input: &[u8]) -> Vec<u8> {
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

pub(crate) struct WsClient {
    pub(crate) stream: TcpStream,
    pub(crate) leftover: Vec<u8>,
}

impl WsClient {
    pub(crate) async fn connect(port: u16, path: &str) -> Result<Self, RawHttpResponse> {
        Self::connect_with_headers(port, path, &[])
            .await
            .map(|(client, _)| client)
    }

    pub(crate) async fn connect_with_headers(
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

    pub(crate) async fn send_raw_frame(&mut self, fin: bool, opcode: u8, payload: &[u8]) {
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

    pub(crate) async fn send_text(&mut self, text: &str) {
        self.send_raw_frame(true, 0x1, text.as_bytes()).await;
    }

    pub(crate) async fn send_pong(&mut self, payload: &[u8]) {
        self.send_raw_frame(true, 0xA, payload).await;
    }

    pub(crate) async fn send_close(&mut self) {
        self.send_raw_frame(true, 0x8, &[]).await;
    }

    pub(crate) async fn wait_close_code(&mut self) -> Option<u16> {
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

    pub(crate) async fn read_frame(&mut self) -> Option<(u8, Vec<u8>)> {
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

    pub(crate) async fn wait_closed(&mut self) -> bool {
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

pub(crate) async fn setup(config: ServerConfig) -> (Context, Server) {
    let ctx = Context::new();
    let server = Server::start(&ctx, config).await.expect("start server");
    (ctx, server)
}

pub(crate) async fn setup_default() -> (Context, Server) {
    setup(ServerConfig::default()).await
}

// ============================================================================
// 1. Basic server lifecycle & port-range TCP bind retry
// ============================================================================

pub(crate) use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
pub(crate) use std::sync::{Arc, Mutex};

pub(crate) use tokio::io::{AsyncReadExt, AsyncWriteExt};
pub(crate) use tokio::net::TcpStream;

pub(crate) use cordis_core::{
    Component, Context, CoreError, EffectOutput, EventOptions, ValidationError, ValidationIssue,
};
pub(crate) use cordis_server::{
    BodyLimit, CompressionConfig, ErrorFormat, HttpError, HttpMiddleware, HttpResponseData,
    HttpResponseEnvelope, OpenApiInfo, ProblemDetails, ResponseSchema, RouteHooks, RouteOptions,
    RouteSchema, SchemaType, Server, ServerConfig, ServerError, ServerErrorEvent, ServerIntercept,
    ServerRequestEvent, ServerRouteCheckEvent, ServerRouteRequestEvent, wrap_wasm_handler,
};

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

pub(crate) fn parse_http_response(raw: &[u8]) -> RawHttpResponse {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or_else(|| {
            panic!(
                "missing HTTP header terminator in {:?}",
                String::from_utf8_lossy(raw)
            )
        });
    let head = std::str::from_utf8(&raw[..split]).expect("utf8 headers");
    let mut lines = head.split("\r\n");
    let status_line = lines.next().expect("status line");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse()
        .expect("numeric status");
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_owned(), v.trim().to_owned()));
        }
    }
    let body_raw = &raw[split + 4..];
    let is_chunked = headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("transfer-encoding") && v.contains("chunked"));
    let body = if is_chunked {
        decode_chunked(body_raw)
    } else {
        body_raw.to_vec()
    };
    RawHttpResponse {
        status,
        headers,
        body,
    }
}

pub(crate) fn decode_chunked(mut input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(pos) = input.windows(2).position(|w| w == b"\r\n") {
        let len_str = std::str::from_utf8(&input[..pos]).unwrap().trim();
        let len_hex = len_str.split(';').next().unwrap().trim();
        let len = usize::from_str_radix(len_hex, 16).unwrap_or(0);
        input = &input[pos + 2..];
        if len == 0 {
            break;
        }
        out.extend_from_slice(&input[..len.min(input.len())]);
        input = &input[(len + 2).min(input.len())..];
    }
    out
}

pub(crate) fn ok_text(msg: &'static str) -> HttpMiddleware {
    Arc::new(move |_req, res, _next| {
        Box::pin(async move {
            res.text(msg);
            Ok(None)
        })
    })
}

// ============================================================================
// 1. Custom Fallback (404 / 405), Error Handlers & RFC 9457 Problem Details
// ============================================================================

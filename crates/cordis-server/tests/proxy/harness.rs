pub(crate) use std::collections::BTreeMap;
pub(crate) use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
pub(crate) use std::sync::{Arc, Mutex};
pub(crate) use std::time::Duration;

pub(crate) use cordis_core::Context;
pub(crate) use cordis_http::{
    HeaderPatch, Http, HttpConfig, HttpIntercept, RedirectMode, RequestBody, RequestConfig,
    WsMessage,
};
pub(crate) use cordis_server::proxy::{Policy, ProxyConfig, ProxyHandle, register};
pub(crate) use cordis_server::{
    BodyLimit, HttpMiddleware, HttpResponseData, RouteOptions, Server, ServerConfig,
    ServerIntercept, WsHandler,
};
pub(crate) use tokio::io::{AsyncReadExt, AsyncWriteExt};
pub(crate) use tokio::net::{TcpListener, TcpStream};

pub(crate) struct RawHttpResponse {
    pub(crate) status: u16,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: String,
}

impl RawHttpResponse {
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

pub(crate) async fn raw_request(
    port: u16,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: Option<&[u8]>,
) -> RawHttpResponse {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n");
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if let Some(b) = body {
        req.push_str(&format!("Content-Length: {}\r\n", b.len()));
    }
    req.push_str("Connection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    if let Some(b) = body {
        stream.write_all(b).await.unwrap();
    }
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    let raw = String::from_utf8_lossy(&buf);
    let (head, resp_body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let mut lines = head.lines();
    let status = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_owned()));
        }
    }
    RawHttpResponse {
        status,
        headers,
        body: resp_body.to_owned(),
    }
}

pub(crate) async fn raw_upgrade(port: u16, path: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let req = format!(
        "GET {path} HTTP/1.1\r\n\
         Host: 127.0.0.1:{port}\r\n\
         Connection: Upgrade\r\n\
         Upgrade: websocket\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Version: 13\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_millis(500), stream.read_to_end(&mut buf)).await;
    let raw = String::from_utf8_lossy(&buf);
    let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    (status, body.to_owned())
}

pub(crate) async fn send_chunked_post(port: u16, path: &str, chunks: &[&str]) -> RawHttpResponse {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let head = format!(
        "POST {path} HTTP/1.1\r\n\
         Host: 127.0.0.1:{port}\r\n\
         Transfer-Encoding: chunked\r\n\
         Connection: close\r\n\r\n"
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    for chunk in chunks {
        let frame = format!("{:x}\r\n{}\r\n", chunk.len(), chunk);
        if stream.write_all(frame.as_bytes()).await.is_err() {
            break;
        }
    }
    let _ = stream.write_all(b"0\r\n\r\n").await;
    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf).await;
    let raw = String::from_utf8_lossy(&buf);
    let (h, b) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let status = h
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    RawHttpResponse {
        status,
        headers: Vec::new(),
        body: b.to_owned(),
    }
}

pub(crate) struct TestEnv {
    pub(crate) upstream_ctx: Context,
    pub(crate) upstream: Server,
    pub(crate) proxy_ctx: Context,
    pub(crate) proxy: Server,
    pub(crate) client: Http,
    pub(crate) handle: ProxyHandle,
}

impl TestEnv {
    pub(crate) async fn new() -> Self {
        let upstream_ctx = Context::new();
        let upstream = Server::start(&upstream_ctx, ServerConfig::new(0))
            .await
            .unwrap();

        let proxy_ctx = Context::new();
        let proxy = Server::start(&proxy_ctx, ServerConfig::new(0))
            .await
            .unwrap();
        let client = Http::register(&proxy_ctx, HttpConfig::default()).unwrap();
        let handle = register(
            &proxy_ctx,
            ProxyConfig::new(format!("{}/", upstream.public_url())),
        )
        .unwrap();

        Self {
            upstream_ctx,
            upstream,
            proxy_ctx,
            proxy,
            client,
            handle,
        }
    }

    pub(crate) async fn dispose(self) {
        self.proxy_ctx.fiber().dispose().await.unwrap();
        self.upstream_ctx.fiber().dispose().await.unwrap();
    }
}

pub(crate) async fn setup_scoped_proxy(
    target: impl Into<String>,
    configure: impl FnOnce(ProxyConfig) -> ProxyConfig,
) -> (Context, Server, Http, ProxyHandle) {
    let ctx = Context::new();
    let server = Server::start(&ctx, ServerConfig::new(0)).await.unwrap();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();
    let cfg = configure(ProxyConfig::new(target));
    let handle = register(&ctx, cfg).unwrap();
    (ctx, server, http, handle)
}

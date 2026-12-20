//! Runtime-neutral `HttpTransport` trait and native `ntex::client::Client` + `ntex::ws::WsClient`
//! transport implementation with 64-entry LRU proxy connector pooling.

use futures_util::future::BoxFuture;
use url::Url;

use crate::body::HttpResponse;
use crate::config::HttpProxyScope;
use crate::error::HttpError;
use crate::events::{ClientWebSocket, FetchInit, WebSocketInit};

/// Runtime-neutral HTTP and WebSocket client transport boundary.
pub trait HttpTransport: Send + Sync + 'static {
    /// Executes an outgoing HTTP request.
    fn fetch(
        &self,
        url: Url,
        init: FetchInit,
        proxy_scope: Option<HttpProxyScope>,
    ) -> BoxFuture<'static, Result<HttpResponse, HttpError>>;

    /// Opens an outgoing WebSocket connection.
    fn websocket(
        &self,
        url: Url,
        init: WebSocketInit,
        proxy_scope: Option<HttpProxyScope>,
    ) -> Result<ClientWebSocket, HttpError>;

    /// Evicts cached proxy connectors matching `registration_id` and optional `scheme`.
    fn evict_proxy(&self, _registration_id: u64, _scheme: Option<&str>) {}

    /// Closes all pooled connections and shuts down the transport.
    fn close(&self) {}
}

/// Stub transport used on `wasm32` targets when no custom transport is supplied.
#[cfg(target_arch = "wasm32")]
#[derive(Debug, Default)]
pub struct WasmStubTransport;

#[cfg(target_arch = "wasm32")]
impl HttpTransport for WasmStubTransport {
    fn fetch(
        &self,
        url: Url,
        init: FetchInit,
        _proxy_scope: Option<HttpProxyScope>,
    ) -> BoxFuture<'static, Result<HttpResponse, HttpError>> {
        Box::pin(async move { Err(HttpError::network(init.method, url.as_str(), None)) })
    }

    fn websocket(
        &self,
        _url: Url,
        _init: WebSocketInit,
        _proxy_scope: Option<HttpProxyScope>,
    ) -> Result<ClientWebSocket, HttpError> {
        Err(HttpError::invalid_url(
            "native ntex WebSocket transport is unavailable on wasm32",
        ))
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use std::cell::RefCell;
    use std::future::Future;
    use std::io;
    use std::pin::Pin;
    use std::rc::Rc;
    use std::str::FromStr;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
    use base64::Engine;
    use bytes::Bytes;
    use futures_util::future::BoxFuture;
    use futures_util::{stream, StreamExt};
    use ntex::client::{Client, ClientConfig};
    use ntex::http::header::{HeaderName, HeaderValue};
    use ntex::http::Method;
    use ntex::ws::{CloseCode, CloseReason, Frame, Message, WsClient, WsClientConfig, WsSink};
    use ntex::SharedCfg;
    use percent_encoding::percent_decode_str;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpStream;
    use tokio::sync::{mpsc, oneshot};
    use url::Url;

    use crate::body::HttpResponse;
    use crate::config::{sanitize_parsed_url, HttpHeaders, HttpProxyScope, ProxyDescriptor};
    use crate::error::HttpError;
    use crate::events::{ClientWebSocket, FetchInit, WebSocketInit, WsHandleBackend, WsMessage};
    use crate::proxy_pool::{LruProxyPool, PROXY_DISPATCHER_CACHE_LIMIT};
    use crate::socks::ProxyConnector;
    use crate::wire::{
        is_valid_http_field_value, is_valid_http_host, is_valid_http_token, is_valid_request_target,
    };

    use super::HttpTransport;

    enum WorkerCmd {
        Fetch {
            url: Url,
            init: FetchInit,
            scope: Option<HttpProxyScope>,
            reply: oneshot::Sender<Result<HttpResponse, HttpError>>,
        },
        WebSocket {
            url: Url,
            init: WebSocketInit,
            scope: Option<HttpProxyScope>,
            backend: Arc<NtexWsBackend>,
            cmd_rx: mpsc::UnboundedReceiver<WsOutCmd>,
        },
        EvictProxy {
            registration_id: u64,
            scheme: Option<String>,
        },
        Shutdown,
    }

    enum WsOutCmd {
        Send(WsMessage),
        Close(u16, String),
    }

    /// Pooled HTTP/1.1 forward-proxy connection for plain `http://` requests through an HTTP proxy.
    struct HttpForwardProxyConn {
        proxy_host: String,
        proxy_port: u16,
        proxy_auth: Option<String>,
        /// Kept-alive TCP stream for reuse across sequential requests to this HTTP proxy.
        idle: Rc<RefCell<Option<TcpStream>>>,
    }

    impl HttpForwardProxyConn {
        fn new(proxy_url: &str) -> Result<Self, io::Error> {
            let parsed = Url::parse(proxy_url).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid proxy URL: {e}"),
                )
            })?;
            let proxy_host = parsed
                .host_str()
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "proxy URL missing host")
                })?
                .to_owned();
            let proxy_port = parsed.port_or_known_default().unwrap_or(8080);
            let proxy_auth = if !parsed.username().is_empty() || parsed.password().is_some() {
                let user = percent_decode_str(parsed.username())
                    .decode_utf8_lossy()
                    .into_owned();
                let pass = parsed
                    .password()
                    .map(|p| percent_decode_str(p).decode_utf8_lossy().into_owned())
                    .unwrap_or_default();
                Some(format!(
                    "Basic {}",
                    BASE64_STANDARD.encode(format!("{user}:{pass}"))
                ))
            } else {
                None
            };
            Ok(Self {
                proxy_host,
                proxy_port,
                proxy_auth,
                idle: Rc::new(RefCell::new(None)),
            })
        }

        fn close(&self) {
            let _ = self.idle.borrow_mut().take();
        }
    }

    struct CachedProxyClient {
        client: Client,
        connector: ProxyConnector,
        http_forward: Option<Rc<HttpForwardProxyConn>>,
    }

    impl CachedProxyClient {
        fn close(self) {
            if let Some(fwd) = self.http_forward {
                fwd.close();
            }
            drop(self.client);
        }
    }

    /// Native HTTP and WebSocket transport backed by `ntex::client::Client` and `ntex::ws::WsClient`
    /// running on a dedicated `ntex::rt::System` worker thread with a 64-entry LRU proxy pool.
    pub struct NtexHttpTransport {
        tx: mpsc::UnboundedSender<WorkerCmd>,
        closed: AtomicBool,
        thread: Mutex<Option<std::thread::JoinHandle<()>>>,
    }

    impl NtexHttpTransport {
        /// Creates a new [`NtexHttpTransport`] with the default 64-entry LRU proxy cache.
        pub fn new() -> Self {
            Self::with_proxy_cache_limit(PROXY_DISPATCHER_CACHE_LIMIT)
        }

        /// Creates a new [`NtexHttpTransport`] with a custom LRU proxy cache capacity.
        pub fn with_proxy_cache_limit(max_proxy_entries: usize) -> Self {
            let (tx, mut rx) = mpsc::unbounded_channel::<WorkerCmd>();
            let handle = std::thread::Builder::new()
                .name("cordis-http-ntex".to_owned())
                .spawn(move || {
                    let sys = ntex::rt::System::new("cordis-http", ntex::rt::DefaultRuntime);
                    sys.block_on(async move {
                        let default_client = Client::builder().build(
                            SharedCfg::new("CORDIS-HTTP")
                                .add(ClientConfig::new())
                                .build(),
                        );
                        let pool = Rc::new(RefCell::new(
                            LruProxyPool::<CachedProxyClient>::with_capacity(max_proxy_entries),
                        ));

                        while let Some(cmd) = rx.recv().await {
                            match cmd {
                                WorkerCmd::Fetch {
                                    url,
                                    init,
                                    scope,
                                    reply,
                                } => {
                                    let default_client = default_client.clone();
                                    let pool = Rc::clone(&pool);
                                    ntex::rt::spawn(async move {
                                        let res =
                                            execute_fetch(&default_client, &pool, url, init, scope)
                                                .await;
                                        let _ = reply.send(res);
                                    });
                                }
                                WorkerCmd::WebSocket {
                                    url,
                                    init,
                                    scope,
                                    backend,
                                    cmd_rx,
                                } => {
                                    let pool = Rc::clone(&pool);
                                    ntex::rt::spawn(async move {
                                        execute_websocket(&pool, url, init, scope, backend, cmd_rx)
                                            .await;
                                    });
                                }
                                WorkerCmd::EvictProxy {
                                    registration_id,
                                    scheme,
                                } => {
                                    let evicted = pool
                                        .borrow_mut()
                                        .evict_scope(registration_id, scheme.as_deref());
                                    for entry in evicted {
                                        entry.close();
                                    }
                                }
                                WorkerCmd::Shutdown => {
                                    let all = pool.borrow_mut().drain_all();
                                    for entry in all {
                                        entry.close();
                                    }
                                    break;
                                }
                            }
                        }
                    });
                })
                .expect("failed to spawn cordis-http ntex worker thread");

            Self {
                tx,
                closed: AtomicBool::new(false),
                thread: Mutex::new(Some(handle)),
            }
        }
    }

    impl Default for NtexHttpTransport {
        fn default() -> Self {
            Self::new()
        }
    }

    impl Drop for NtexHttpTransport {
        fn drop(&mut self) {
            self.close();
        }
    }

    impl HttpTransport for NtexHttpTransport {
        fn fetch(
            &self,
            url: Url,
            init: FetchInit,
            proxy_scope: Option<HttpProxyScope>,
        ) -> BoxFuture<'static, Result<HttpResponse, HttpError>> {
            let tx = self.tx.clone();
            Box::pin(async move {
                let (reply_tx, reply_rx) = oneshot::channel();
                tx.send(WorkerCmd::Fetch {
                    url: url.clone(),
                    init: init.clone(),
                    scope: proxy_scope,
                    reply: reply_tx,
                })
                .map_err(|_| HttpError::network(&init.method, url.as_str(), None))?;

                reply_rx
                    .await
                    .map_err(|_| HttpError::network(&init.method, url.as_str(), None))?
            })
        }

        fn websocket(
            &self,
            url: Url,
            init: WebSocketInit,
            proxy_scope: Option<HttpProxyScope>,
        ) -> Result<ClientWebSocket, HttpError> {
            self.open_websocket(url, init, proxy_scope)
        }

        fn evict_proxy(&self, registration_id: u64, scheme: Option<&str>) {
            let _ = self.tx.send(WorkerCmd::EvictProxy {
                registration_id,
                scheme: scheme.map(str::to_owned),
            });
        }

        fn close(&self) {
            if !self.closed.swap(true, Ordering::SeqCst) {
                let _ = self.tx.send(WorkerCmd::Shutdown);
                if let Some(handle) = self.thread.lock().unwrap().take() {
                    let _ = handle.join();
                }
            }
        }
    }

    fn build_cached_proxy_client(proxy: &ProxyDescriptor) -> Result<CachedProxyClient, HttpError> {
        match proxy {
            ProxyDescriptor::Http { url } => {
                let connector = ProxyConnector::http_connect(url).map_err(|e| {
                    HttpError::invalid_url(format!("invalid HTTP proxy descriptor: {e}"))
                })?;
                let http_forward = HttpForwardProxyConn::new(url)
                    .map_err(|e| HttpError::invalid_url(format!("invalid HTTP proxy URL: {e}")))?;
                let cfg = SharedCfg::new("CORDIS-HTTP-PROXY")
                    .add(ClientConfig::new())
                    .build();
                let client = Client::builder().connector(connector.clone()).build(cfg);
                Ok(CachedProxyClient {
                    client,
                    connector,
                    http_forward: Some(Rc::new(http_forward)),
                })
            }
            ProxyDescriptor::Socks(socks) => {
                let connector = ProxyConnector::socks(socks.clone());
                let cfg = SharedCfg::new("CORDIS-SOCKS-PROXY")
                    .add(ClientConfig::new())
                    .build();
                let client = Client::builder().connector(connector.clone()).build(cfg);
                Ok(CachedProxyClient {
                    client,
                    connector,
                    http_forward: None,
                })
            }
            ProxyDescriptor::Custom { kind, .. } => Err(HttpError::invalid_url(format!(
                "Unsupported proxy type: {kind}"
            ))),
        }
    }

    async fn execute_fetch(
        default_client: &Client,
        pool: &Rc<RefCell<LruProxyPool<CachedProxyClient>>>,
        mut url: Url,
        mut init: FetchInit,
        scope: Option<HttpProxyScope>,
    ) -> Result<HttpResponse, HttpError> {
        const MAX_REDIRECTS: usize = 20;
        let mut hops = 0usize;

        loop {
            let response = execute_fetch_once(
                default_client,
                pool,
                url.clone(),
                init.clone(),
                scope.clone(),
            )
            .await?;

            let is_redirect = matches!(response.status, 301 | 302 | 303 | 307 | 308);
            let location = if is_redirect {
                response.headers.get("location").map(ToOwned::to_owned)
            } else {
                None
            };

            let Some(loc) = location else {
                return Ok(response);
            };

            match init.redirect {
                crate::config::RedirectMode::Manual => return Ok(response),
                crate::config::RedirectMode::Error => {
                    response.cancel();
                    return Err(HttpError::network(
                        &init.method,
                        url.as_str(),
                        Some(Arc::new(io::Error::other(format!(
                            "unexpected redirect ({}) to {loc}",
                            response.status
                        )))),
                    ));
                }
                crate::config::RedirectMode::Follow => {
                    response.cancel();
                    if hops >= MAX_REDIRECTS {
                        return Err(HttpError::network(
                            &init.method,
                            url.as_str(),
                            Some(Arc::new(io::Error::other("too many redirects"))),
                        ));
                    }
                    let next_url = url.join(&loc).map_err(|e| {
                        HttpError::network(
                            &init.method,
                            url.as_str(),
                            Some(Arc::new(io::Error::other(format!(
                                "invalid redirect location {loc}: {e}"
                            )))),
                        )
                    })?;
                    let cross_origin = next_url.origin() != url.origin();
                    if cross_origin {
                        init.headers.remove("authorization");
                        init.headers.remove("cookie");
                        init.headers.remove("proxy-authorization");
                    }
                    if response.status == 303
                        || ((response.status == 301 || response.status == 302)
                            && init.method == "POST")
                    {
                        init.method = "GET".to_owned();
                        init.body = crate::body::RequestBody::Empty;
                        init.headers.remove("content-length");
                        init.headers.remove("content-type");
                    }
                    url = next_url;
                    hops += 1;
                }
            }
        }
    }

    async fn execute_fetch_once(
        default_client: &Client,
        pool: &Rc<RefCell<LruProxyPool<CachedProxyClient>>>,
        url: Url,
        init: FetchInit,
        scope: Option<HttpProxyScope>,
    ) -> Result<HttpResponse, HttpError> {
        if let Some(ref sig) = init.signal {
            if sig.is_aborted() {
                return Err(HttpError::aborted(
                    sig.reason().unwrap_or_else(|| "aborted".to_owned()),
                ));
            }
        }

        // Plain HTTP through an HTTP forward proxy sends absolute-form request-target
        // with keep-alive connection reuse on the pooled proxy connection.
        if let Some(ProxyDescriptor::Http { .. }) = init.proxy.as_ref() {
            if url.scheme() == "http" {
                let fwd = {
                    let mut p = pool.borrow_mut();
                    let entry = p.get_or_insert_with(
                        init.proxy.as_ref().unwrap(),
                        scope.as_ref(),
                        || build_cached_proxy_client(init.proxy.as_ref().unwrap()),
                        |evicted| evicted.close(),
                    )?;
                    entry.http_forward.clone().unwrap()
                };
                return execute_http_forward_proxy(&fwd, &url, &init).await;
            }
        }

        let client = if let Some(ref proxy) = init.proxy {
            let mut p = pool.borrow_mut();
            let entry = p.get_or_insert_with(
                proxy,
                scope.as_ref(),
                || build_cached_proxy_client(proxy),
                |evicted| evicted.close(),
            )?;
            entry.client.clone()
        } else {
            default_client.clone()
        };

        let method = Method::from_str(&init.method).map_err(|e| {
            HttpError::invalid_url(format!("invalid HTTP method {}: {e}", init.method))
        })?;

        let mut req = client.request(method, url.as_str());
        for (k, v) in init.headers.iter() {
            if let (Ok(name), Ok(val)) = (HeaderName::from_str(k), HeaderValue::from_str(v)) {
                req = req.set_header(name, val);
            }
        }

        let method_for_body = init.method.clone();
        let url_for_body = url.to_string();
        let signal_for_body = init.signal.clone();
        let send_fut = async move {
            if init.body.is_stream() {
                let body_stream = init
                    .body
                    .take_stream()
                    .unwrap_or_else(|| Box::pin(stream::empty()));
                let mut collected = Vec::new();
                let mut pinned = body_stream;
                while let Some(item) = pinned.next().await {
                    let chunk = item?;
                    collected.extend_from_slice(&chunk);
                }
                req.send_body(ntex::util::Bytes::from(collected))
                    .await
                    .map_err(|e| {
                        HttpError::network(
                            &init.method,
                            url.as_str(),
                            Some(Arc::new(io::Error::other(e.to_string()))),
                        )
                    })
            } else {
                let (_, bytes) = init.body.encode_buffered()?;
                if bytes.is_empty() {
                    req.send().await.map_err(|e| {
                        HttpError::network(
                            &init.method,
                            url.as_str(),
                            Some(Arc::new(io::Error::other(e.to_string()))),
                        )
                    })
                } else {
                    req.send_body(ntex::util::Bytes::from(bytes.to_vec()))
                        .await
                        .map_err(|e| {
                            HttpError::network(
                                &init.method,
                                url.as_str(),
                                Some(Arc::new(io::Error::other(e.to_string()))),
                            )
                        })
                }
            }
        };

        let mut resp = if let Some(ref signal) = signal_for_body {
            tokio::select! {
                res = send_fut => res?,
                reason = signal.cancelled() => {
                    return Err(HttpError::aborted(reason));
                }
            }
        } else {
            send_fut.await?
        };

        let status = resp.status();
        let status_u16 = status.as_u16();
        let status_text = status.canonical_reason().unwrap_or("").to_owned();
        let mut headers = HttpHeaders::new();
        for (name, value) in resp.headers() {
            if let Ok(v) = value.to_str() {
                headers.set(name.as_str(), v);
            }
        }

        // Stream response chunks over a bounded channel so SSE / large responses deliver chunks
        // incrementally and dropping the consumer or firing AbortSignal closes the connection immediately.
        let (chunk_tx, chunk_rx) = mpsc::channel::<Result<Bytes, HttpError>>(16);
        let response_url = url_for_body.clone();

        ntex::rt::spawn(async move {
            loop {
                let next_chunk = if let Some(ref sig) = signal_for_body {
                    tokio::select! {
                        item = resp.next() => item,
                        reason = sig.cancelled() => {
                            let _ = chunk_tx.send(Err(HttpError::aborted(reason))).await;
                            break;
                        }
                    }
                } else {
                    resp.next().await
                };

                match next_chunk {
                    None => break,
                    Some(Ok(bytes)) => {
                        if chunk_tx
                            .send(Ok(Bytes::copy_from_slice(&bytes)))
                            .await
                            .is_err()
                        {
                            // Consumer dropped/cancelled the stream -> drop `resp` to close connection.
                            break;
                        }
                    }
                    Some(Err(err)) => {
                        let _ = chunk_tx
                            .send(Err(HttpError::network(
                                &method_for_body,
                                &url_for_body,
                                Some(Arc::new(io::Error::other(err.to_string()))),
                            )))
                            .await;
                        break;
                    }
                }
            }
        });

        let body_stream = stream::unfold(chunk_rx, |mut rx| async move {
            rx.recv().await.map(|item| (item, rx))
        });

        Ok(
            HttpResponse::streaming(status_u16, status_text, headers, body_stream)
                .with_url(response_url),
        )
    }

    async fn execute_http_forward_proxy(
        fwd: &Rc<HttpForwardProxyConn>,
        url: &Url,
        init: &FetchInit,
    ) -> Result<HttpResponse, HttpError> {
        if !is_valid_http_token(&init.method) {
            return Err(HttpError::invalid_url("invalid HTTP method"));
        }

        let host_header = match (url.host_str(), url.port()) {
            (Some(h), Some(p)) => format!("{h}:{p}"),
            (Some(h), None) => h.to_owned(),
            (None, _) => String::new(),
        };
        if !is_valid_http_host(&host_header) {
            return Err(HttpError::invalid_url("invalid HTTP Host header"));
        }

        let request_target = sanitize_parsed_url(url);
        if !is_valid_request_target(&request_target) {
            return Err(HttpError::invalid_url("invalid HTTP request-target"));
        }

        if let Some(ref auth) = fwd.proxy_auth {
            if !is_valid_http_field_value(auth) {
                return Err(HttpError::invalid_url(
                    "invalid Proxy-Authorization header value",
                ));
            }
        }

        for (k, v) in init.headers.iter() {
            if !is_valid_http_token(k) {
                return Err(HttpError::invalid_url("invalid HTTP header name"));
            }
            if !is_valid_http_field_value(v) {
                return Err(HttpError::invalid_url("invalid HTTP header value"));
            }
            if k.eq_ignore_ascii_case("host") && !is_valid_http_host(v) {
                return Err(HttpError::invalid_url("invalid HTTP Host header"));
            }
        }

        let (_, body_bytes) = init.body.encode_buffered()?;

        let mut raw_req = format!("{} {} HTTP/1.1\r\n", init.method, request_target);
        if !init.headers.contains("host") {
            raw_req.push_str(&format!("Host: {host_header}\r\n"));
        }
        if let Some(ref auth) = fwd.proxy_auth {
            if !init.headers.contains("proxy-authorization") {
                raw_req.push_str(&format!("Proxy-Authorization: {auth}\r\n"));
            }
        }
        if !init.headers.contains("connection") {
            raw_req.push_str("Connection: keep-alive\r\n");
        }
        for (k, v) in init.headers.iter() {
            raw_req.push_str(&format!("{k}: {v}\r\n"));
        }
        if !body_bytes.is_empty() && !init.headers.contains("content-length") {
            raw_req.push_str(&format!("Content-Length: {}\r\n", body_bytes.len()));
        }
        raw_req.push_str("\r\n");

        // Try reusing an idle pooled connection once; reconnect if stale.
        let mut reused = fwd.idle.borrow_mut().take();
        let mut attempt_fresh = reused.is_none();
        let (stream, status, status_text, headers, body, keep_alive) = loop {
            let mut tcp = match reused.take() {
                Some(s) => s,
                None => {
                    let addr = format!("{}:{}", fwd.proxy_host, fwd.proxy_port);
                    let s = TcpStream::connect(&addr).await.map_err(|e| {
                        HttpError::network(&init.method, url.as_str(), Some(Arc::new(e)))
                    })?;
                    let _ = s.set_nodelay(true);
                    s
                }
            };

            let write_res = async {
                tcp.write_all(raw_req.as_bytes()).await?;
                if !body_bytes.is_empty() {
                    tcp.write_all(&body_bytes).await?;
                }
                tcp.flush().await
            }
            .await;

            if let Err(err) = write_res {
                if !attempt_fresh {
                    attempt_fresh = true;
                    continue;
                }
                return Err(HttpError::network(
                    &init.method,
                    url.as_str(),
                    Some(Arc::new(err)),
                ));
            }

            match read_http1_response(tcp, &init.method).await {
                Ok(parsed) => break parsed,
                Err(err) if !attempt_fresh => {
                    attempt_fresh = true;
                    let _ = err;
                    continue;
                }
                Err(err) => {
                    return Err(HttpError::network(
                        &init.method,
                        url.as_str(),
                        Some(Arc::new(err)),
                    ));
                }
            }
        };

        if keep_alive {
            *fwd.idle.borrow_mut() = Some(stream);
        }

        Ok(HttpResponse::new(status, status_text, body)
            .with_url(url.as_str())
            .with_headers(headers))
    }

    async fn read_http1_response(
        tcp: TcpStream,
        method: &str,
    ) -> Result<(TcpStream, u16, String, HttpHeaders, Bytes, bool), io::Error> {
        let mut reader = BufReader::new(tcp);
        let mut status_line = String::new();
        let n = reader.read_line(&mut status_line).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "proxy closed connection before response",
            ));
        }

        let trimmed = status_line.trim_end_matches(&['\r', '\n'][..]);
        let mut parts = trimmed.splitn(3, ' ');
        let version = parts.next().unwrap_or("HTTP/1.1");
        let status: u16 = parts.next().and_then(|s| s.parse().ok()).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid HTTP status line")
        })?;
        let status_text = parts.next().unwrap_or("").to_owned();

        let mut headers = HttpHeaders::new();
        loop {
            let mut line = String::new();
            let r = reader.read_line(&mut line).await?;
            if r == 0 || line == "\r\n" || line == "\n" {
                break;
            }
            let line = line.trim_end_matches(&['\r', '\n'][..]);
            if let Some((k, v)) = line.split_once(':') {
                headers.set(k.trim(), v.trim());
            }
        }

        let conn_close = headers
            .get("connection")
            .is_some_and(|v| v.eq_ignore_ascii_case("close"));
        let keep_alive = !conn_close && version != "HTTP/1.0";

        let body = if method.eq_ignore_ascii_case("HEAD") || status == 204 || status == 304 {
            Bytes::new()
        } else if headers
            .get("transfer-encoding")
            .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
        {
            let mut out = Vec::new();
            loop {
                let mut size_line = String::new();
                if reader.read_line(&mut size_line).await? == 0 {
                    break;
                }
                let hex = size_line.trim().split(';').next().unwrap_or("0");
                let size = usize::from_str_radix(hex, 16).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "invalid chunk size")
                })?;
                if size == 0 {
                    // Consume trailing CRLF
                    let mut crlf = String::new();
                    let _ = reader.read_line(&mut crlf).await?;
                    break;
                }
                let mut chunk = vec![0u8; size];
                reader.read_exact(&mut chunk).await?;
                out.extend_from_slice(&chunk);
                let mut crlf = [0u8; 2];
                reader.read_exact(&mut crlf).await?;
            }
            Bytes::from(out)
        } else if let Some(len) = headers
            .get("content-length")
            .and_then(|v| v.parse::<usize>().ok())
        {
            let mut buf = vec![0u8; len];
            reader.read_exact(&mut buf).await?;
            Bytes::from(buf)
        } else {
            let mut buf = Vec::new();
            reader.read_to_end(&mut buf).await?;
            return Ok((
                reader.into_inner(),
                status,
                status_text,
                headers,
                Bytes::from(buf),
                false,
            ));
        };

        Ok((
            reader.into_inner(),
            status,
            status_text,
            headers,
            body,
            keep_alive,
        ))
    }

    struct NtexWsBackend {
        cmd_tx: mpsc::UnboundedSender<WsOutCmd>,
        in_tx: mpsc::UnboundedSender<Result<WsMessage, HttpError>>,
        closed: AtomicBool,
        close_info: Mutex<Option<(u16, String)>>,
    }

    impl WsHandleBackend for NtexWsBackend {
        fn send(&self, msg: WsMessage) -> Result<(), HttpError> {
            if self.closed.load(Ordering::SeqCst) {
                return Err(HttpError::invalid_url("WebSocket is closed"));
            }
            self.cmd_tx
                .send(WsOutCmd::Send(msg))
                .map_err(|_| HttpError::invalid_url("WebSocket is closed"))
        }

        fn close(&self, code: u16, reason: &str) {
            if !self.closed.swap(true, Ordering::SeqCst) {
                *self.close_info.lock().unwrap() = Some((code, reason.to_owned()));
                let _ = self.cmd_tx.send(WsOutCmd::Close(code, reason.to_owned()));
            }
        }

        fn is_closed(&self) -> bool {
            self.closed.load(Ordering::SeqCst)
        }

        fn close_info(&self) -> Option<(u16, String)> {
            self.close_info.lock().unwrap().clone()
        }

        fn recv_box(
            &self,
        ) -> Pin<Box<dyn Future<Output = Option<Result<WsMessage, HttpError>>> + Send>> {
            // SAFETY: We move an Arc clone of self? Wait - WsHandleBackend takes &self.
            // To return a 'static future without unsafe, we cannot borrow &self directly.
            // Instead we use a dedicated recv channel via Arc in ClientWebSocket or return None if locked.
            // Let's use `in_rx` via a helper on `NtexWsBackend`? No, we need `Arc<tokio::sync::Mutex<...>>`.
            // Actually we can store `Arc<tokio::sync::Mutex<...>>` inside `NtexWsBackend`!
            // Let's handle that cleanly below.
            let _ = self;
            Box::pin(async { None })
        }
    }

    /// Wrapper so `recv_box` can clone an `Arc` of the receiver cleanly.
    struct NtexWsHandle {
        inner: Arc<NtexWsBackend>,
        in_rx: Arc<tokio::sync::Mutex<mpsc::UnboundedReceiver<Result<WsMessage, HttpError>>>>,
    }

    impl WsHandleBackend for NtexWsHandle {
        fn send(&self, msg: WsMessage) -> Result<(), HttpError> {
            self.inner.send(msg)
        }

        fn close(&self, code: u16, reason: &str) {
            self.inner.close(code, reason);
        }

        fn is_closed(&self) -> bool {
            self.inner.is_closed()
        }

        fn close_info(&self) -> Option<(u16, String)> {
            self.inner.close_info()
        }

        fn recv_box(
            &self,
        ) -> Pin<Box<dyn Future<Output = Option<Result<WsMessage, HttpError>>> + Send>> {
            let rx = Arc::clone(&self.in_rx);
            Box::pin(async move {
                let mut guard = rx.lock().await;
                guard.recv().await
            })
        }
    }

    impl NtexHttpTransport {
        /// Opens a WebSocket with full bidirectional `send` + `recv` support.
        pub fn open_websocket(
            &self,
            url: Url,
            init: WebSocketInit,
            proxy_scope: Option<HttpProxyScope>,
        ) -> Result<ClientWebSocket, HttpError> {
            let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
            let (in_tx, in_rx) = mpsc::unbounded_channel();
            let backend = Arc::new(NtexWsBackend {
                cmd_tx,
                in_tx,
                closed: AtomicBool::new(false),
                close_info: Mutex::new(None),
            });
            let handle = Arc::new(NtexWsHandle {
                inner: Arc::clone(&backend),
                in_rx: Arc::new(tokio::sync::Mutex::new(in_rx)),
            });
            self.tx
                .send(WorkerCmd::WebSocket {
                    url,
                    init,
                    scope: proxy_scope,
                    backend,
                    cmd_rx,
                })
                .map_err(|_| HttpError::invalid_url("HTTP transport is closed"))?;
            Ok(ClientWebSocket::from_backend(handle))
        }
    }

    async fn execute_websocket(
        pool: &Rc<RefCell<LruProxyPool<CachedProxyClient>>>,
        url: Url,
        init: WebSocketInit,
        scope: Option<HttpProxyScope>,
        backend: Arc<NtexWsBackend>,
        mut cmd_rx: mpsc::UnboundedReceiver<WsOutCmd>,
    ) {
        let mut ws_cfg = WsClientConfig::new();
        for (k, v) in init.headers.iter() {
            if let (Ok(name), Ok(val)) = (HeaderName::from_str(k), HeaderValue::from_str(v)) {
                match ws_cfg.set_header(name, val) {
                    Ok(next_cfg) => ws_cfg = next_cfg,
                    Err(err) => {
                        backend.closed.store(true, Ordering::SeqCst);
                        let _ = backend
                            .in_tx
                            .send(Err(HttpError::invalid_url(err.to_string())));
                        return;
                    }
                }
            }
        }
        if !init.protocols.is_empty() {
            match ws_cfg.set_protocols(init.protocols.iter().map(String::as_str)) {
                Ok(next_cfg) => ws_cfg = next_cfg,
                Err(err) => {
                    backend.closed.store(true, Ordering::SeqCst);
                    let _ = backend
                        .in_tx
                        .send(Err(HttpError::invalid_url(err.to_string())));
                    return;
                }
            }
        }

        let shared_cfg = SharedCfg::new("CORDIS-WS").add(ws_cfg).build();

        let connect_result = if let Some(ref proxy) = init.proxy {
            let connector_res = {
                let mut p = pool.borrow_mut();
                p.get_or_insert_with(
                    proxy,
                    scope.as_ref(),
                    || build_cached_proxy_client(proxy),
                    |evicted| evicted.close(),
                )
                .map(|entry| entry.connector.clone())
            };
            match connector_res {
                Ok(connector) => {
                    let client = WsClient::new(url.as_str(), shared_cfg).connector(connector);
                    client.connect().await.map(|conn| conn.seal()).map_err(|e| {
                        HttpError::network(
                            "GET",
                            url.as_str(),
                            Some(Arc::new(io::Error::other(e.to_string()))),
                        )
                    })
                }
                Err(err) => Err(err),
            }
        } else {
            let client = WsClient::new(url.as_str(), shared_cfg);
            client.connect().await.map(|conn| conn.seal()).map_err(|e| {
                HttpError::network(
                    "GET",
                    url.as_str(),
                    Some(Arc::new(io::Error::other(e.to_string()))),
                )
            })
        };

        let conn = match connect_result {
            Ok(c) => c,
            Err(err) => {
                backend.closed.store(true, Ordering::SeqCst);
                let _ = backend.in_tx.send(Err(err));
                return;
            }
        };

        let sink: WsSink = conn.sink();
        let rx = conn.receiver();

        // Spawn outgoing command writer.
        let sink_out = sink.clone();
        ntex::rt::spawn(async move {
            while let Some(cmd) = cmd_rx.recv().await {
                match cmd {
                    WsOutCmd::Send(msg) => {
                        let wire = match msg {
                            WsMessage::Text(t) => Message::Text(t.into()),
                            WsMessage::Binary(b) => Message::Binary(ntex::util::Bytes::from(b)),
                            WsMessage::Ping(b) => Message::Ping(ntex::util::Bytes::from(b)),
                            WsMessage::Pong(b) => Message::Pong(ntex::util::Bytes::from(b)),
                            WsMessage::Close { code, reason } => {
                                Message::Close(Some(CloseReason {
                                    code: CloseCode::from(code),
                                    description: if reason.is_empty() {
                                        None
                                    } else {
                                        Some(reason)
                                    },
                                }))
                            }
                        };
                        if sink_out.send(wire).await.is_err() {
                            break;
                        }
                    }
                    WsOutCmd::Close(code, reason) => {
                        let _ = sink_out
                            .send(Message::Close(Some(CloseReason {
                                code: CloseCode::from(code),
                                description: if reason.is_empty() {
                                    None
                                } else {
                                    Some(reason)
                                },
                            })))
                            .await;
                        let _ = tokio::time::sleep(Duration::from_millis(10)).await;
                        break;
                    }
                }
            }
        });

        // Pump incoming frames to `backend.in_tx`.
        while let Some(item) = rx.recv().await {
            match item {
                Ok(Frame::Text(b)) => {
                    let text = String::from_utf8_lossy(&b).into_owned();
                    let _ = backend.in_tx.send(Ok(WsMessage::Text(text)));
                }
                Ok(Frame::Binary(b)) => {
                    let _ = backend.in_tx.send(Ok(WsMessage::Binary(b.to_vec())));
                }
                Ok(Frame::Ping(b)) => {
                    let _ = backend.in_tx.send(Ok(WsMessage::Ping(b.to_vec())));
                }
                Ok(Frame::Pong(b)) => {
                    let _ = backend.in_tx.send(Ok(WsMessage::Pong(b.to_vec())));
                }
                Ok(Frame::Close(reason)) => {
                    let (code, desc) = match reason {
                        Some(r) => (u16::from(r.code), r.description.unwrap_or_default()),
                        None => (1000, String::new()),
                    };
                    if !backend.closed.swap(true, Ordering::SeqCst) {
                        *backend.close_info.lock().unwrap() = Some((code, desc.clone()));
                    }
                    let _ = backend
                        .in_tx
                        .send(Ok(WsMessage::Close { code, reason: desc }));
                    break;
                }
                Ok(Frame::Continuation(_)) => {}
                Err(err) => {
                    backend.closed.store(true, Ordering::SeqCst);
                    let _ = backend.in_tx.send(Err(HttpError::network(
                        "GET",
                        url.as_str(),
                        Some(Arc::new(io::Error::other(err.to_string()))),
                    )));
                    break;
                }
            }
        }
        backend.closed.store(true, Ordering::SeqCst);
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub use native::NtexHttpTransport;

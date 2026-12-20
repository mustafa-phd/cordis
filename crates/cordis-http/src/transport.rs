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
        Err(HttpError::config_error(
            "native ntex WebSocket transport is unavailable on wasm32",
        ))
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::future::Future;
    use std::io;
    use std::pin::Pin;
    use std::rc::Rc;
    use std::str::FromStr;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use bytes::Bytes;
    use futures_util::future::BoxFuture;
    use futures_util::{stream, StreamExt};
    use ntex::client::error::{ClientError, ConnectError as NtexClientConnectError};
    use ntex::client::{Client, ClientConfig};
    use ntex::connect::{Connect, ConnectError};
    use ntex::http::header::{HeaderName, HeaderValue};
    use ntex::http::Method;
    use ntex::io::{Base, Io, IoConfig};
    use ntex::service::{Ctx, Service};
    use ntex::time::Millis;
    use ntex::ws::{CloseCode, CloseReason, Frame, Message, WsClient, WsClientConfig, WsSink};
    use ntex::{Error as NtexError, SharedCfg};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpStream;
    use tokio::sync::{mpsc, oneshot};
    use url::Url;

    use crate::body::HttpResponse;
    use crate::config::{
        sanitize_parsed_url, sanitize_url, HttpHeaders, HttpProxyScope, ProxyDescriptor,
    };
    use crate::error::HttpError;
    use crate::events::{
        AbortSignal, ClientWebSocket, FetchInit, WebSocketInit, WsHandleBackend, WsMessage,
    };
    use crate::proxy_pool::{LruProxyPool, PROXY_DISPATCHER_CACHE_LIMIT};
    use crate::socks::{
        ConnectTimeoutRegistry, ProxyConnector, DEFAULT_PROXY_HANDSHAKE_TIMEOUT_MS,
    };
    use crate::wire::{
        is_valid_http_field_value, is_valid_http_host, is_valid_http_token,
        is_valid_request_target, read_line_bounded, MAX_HTTP1_HEADERS, MAX_HTTP1_HEADER_BYTES,
        MAX_HTTP1_LINE_BYTES,
    };

    use super::HttpTransport;

    const DEFAULT_CONNECT_TIMEOUT_MS: u64 = DEFAULT_PROXY_HANDSHAKE_TIMEOUT_MS;
    const DEFAULT_HEADERS_TIMEOUT_MS: u64 = 300_000;
    const DEFAULT_MAX_REDIRECTS: usize = 20;

    fn millis_from_u64(ms: u64) -> Millis {
        Millis(ms.min(u32::MAX as u64) as u32)
    }

    fn build_shared_client_cfg(tag: &'static str) -> SharedCfg {
        SharedCfg::new(tag)
            .add(IoConfig::new().set_connect_timeout(millis_from_u64(DEFAULT_CONNECT_TIMEOUT_MS)))
            .add(
                ClientConfig::new()
                    .set_response_timeout(millis_from_u64(DEFAULT_HEADERS_TIMEOUT_MS)),
            )
            .build()
    }

    /// Direct TCP connector for the pooled default `ntex::client::Client` that enforces
    /// per-request `connect_timeout` overrides without rebuilding the pooled client.
    #[derive(Clone)]
    struct DirectConnector {
        connect_timeouts: ConnectTimeoutRegistry,
    }

    impl Service<SharedCfg, Connect<ntex::url::Url>> for DirectConnector {
        type Res = Io<Base>;
        type Error = NtexError<ConnectError>;

        async fn call(
            &self,
            req: Connect<ntex::url::Url>,
            ctx: Ctx<'_, Self, SharedCfg>,
        ) -> Result<Self::Res, Self::Error> {
            let host = req.host().to_owned();
            let port = req.port();
            let clean_host = host
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .unwrap_or(&host);
            let timeout_ms = self
                .connect_timeouts
                .lookup(&host, port)
                .unwrap_or(DEFAULT_CONNECT_TIMEOUT_MS);

            let stream = if timeout_ms == 0 {
                TcpStream::connect((clean_host, port))
                    .await
                    .map_err(|e| NtexError::from(ConnectError::Io(e)))?
            } else {
                tokio::time::timeout(
                    Duration::from_millis(timeout_ms),
                    TcpStream::connect((clean_host, port)),
                )
                .await
                .map_err(|_| {
                    NtexError::from(ConnectError::Io(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!("connect timed out after {timeout_ms}ms"),
                    )))
                })?
                .map_err(|e| NtexError::from(ConnectError::Io(e)))?
            };

            let _ = stream.set_nodelay(true);
            let std_stream = stream
                .into_std()
                .map_err(|e| NtexError::from(ConnectError::Io(e)))?;
            ntex::rt::from_tcp_stream(std_stream, ctx.st().clone())
                .map_err(|e| NtexError::from(ConnectError::Io(e)))
        }
    }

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

    /// Zero-copy owner adapter transferring `ntex::util::Bytes` into `bytes::Bytes`
    /// without per-chunk `Bytes::copy_from_slice` copies.
    struct NtexBytesOwner(ntex::util::Bytes);

    impl AsRef<[u8]> for NtexBytesOwner {
        #[inline]
        fn as_ref(&self) -> &[u8] {
            self.0.as_ref()
        }
    }

    /// Maximum number of idle keep-alive sockets pooled per HTTP forward proxy.
    const MAX_FORWARD_PROXY_IDLE_CONNS: usize = 32;
    /// Maximum age of an idle keep-alive forward-proxy socket before eviction.
    const FORWARD_PROXY_IDLE_TTL: Duration = Duration::from_secs(60);

    /// Pooled HTTP/1.1 forward-proxy connection for plain `http://` requests through an HTTP proxy.
    struct HttpForwardProxyConn {
        proxy_host: String,
        proxy_port: u16,
        proxy_auth: Option<String>,
        /// Bounded LIFO queue of kept-alive TCP streams for reuse across concurrent requests.
        idle: Rc<RefCell<VecDeque<(TcpStream, Instant)>>>,
    }

    impl HttpForwardProxyConn {
        fn new(proxy_url: &str) -> Result<Self, io::Error> {
            let parsed = crate::socks::parse_http_proxy_url(proxy_url)?;
            Ok(Self {
                proxy_host: parsed.host,
                proxy_port: parsed.port,
                proxy_auth: parsed.auth,
                idle: Rc::new(RefCell::new(VecDeque::new())),
            })
        }

        fn evict_stale(queue: &mut VecDeque<(TcpStream, Instant)>, now: Instant) {
            while let Some((_, ts)) = queue.front() {
                if now.duration_since(*ts) >= FORWARD_PROXY_IDLE_TTL {
                    queue.pop_front();
                } else {
                    break;
                }
            }
        }

        fn take_idle(&self) -> Option<TcpStream> {
            let now = Instant::now();
            let mut queue = self.idle.borrow_mut();
            Self::evict_stale(&mut queue, now);
            while let Some((stream, _)) = queue.pop_back() {
                let mut probe = [0u8; 1];
                match stream.try_read(&mut probe) {
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => return Some(stream),
                    _ => drop(stream),
                }
            }
            None
        }

        fn put_idle(&self, stream: TcpStream) {
            let now = Instant::now();
            let mut queue = self.idle.borrow_mut();
            Self::evict_stale(&mut queue, now);
            while queue.len() >= MAX_FORWARD_PROXY_IDLE_CONNS {
                queue.pop_front();
            }
            queue.push_back((stream, now));
        }

        fn close(&self) {
            self.idle.borrow_mut().clear();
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
                        let connect_timeouts = ConnectTimeoutRegistry::new();
                        let default_client = Client::builder()
                            .connector(DirectConnector {
                                connect_timeouts: connect_timeouts.clone(),
                            })
                            .build(build_shared_client_cfg("CORDIS-HTTP"));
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
                                    let connect_timeouts = connect_timeouts.clone();
                                    ntex::rt::spawn(async move {
                                        let res = execute_fetch(
                                            &default_client,
                                            &pool,
                                            &connect_timeouts,
                                            url,
                                            init,
                                            scope,
                                        )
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
                                    let connect_timeouts = connect_timeouts.clone();
                                    ntex::rt::spawn(async move {
                                        execute_websocket(
                                            &pool,
                                            &connect_timeouts,
                                            url,
                                            init,
                                            scope,
                                            backend,
                                            cmd_rx,
                                        )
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

    fn build_cached_proxy_client(
        proxy: &ProxyDescriptor,
        connect_timeouts: &ConnectTimeoutRegistry,
    ) -> Result<CachedProxyClient, HttpError> {
        match proxy {
            ProxyDescriptor::Http { url } => {
                let connector = ProxyConnector::http_connect(url)
                    .map_err(|e| {
                        HttpError::config_error(format!("invalid HTTP proxy descriptor: {e}"))
                            .with_cause(e)
                    })?
                    .with_connect_timeouts(connect_timeouts.clone());
                let http_forward = HttpForwardProxyConn::new(url).map_err(|e| {
                    HttpError::config_error(format!("invalid HTTP proxy URL: {e}")).with_cause(e)
                })?;
                let cfg = build_shared_client_cfg("CORDIS-HTTP-PROXY");
                let client = Client::builder().connector(connector.clone()).build(cfg);
                Ok(CachedProxyClient {
                    client,
                    connector,
                    http_forward: Some(Rc::new(http_forward)),
                })
            }
            ProxyDescriptor::Socks(socks) => {
                let connector = ProxyConnector::socks(socks.clone())
                    .with_connect_timeouts(connect_timeouts.clone());
                let cfg = build_shared_client_cfg("CORDIS-SOCKS-PROXY");
                let client = Client::builder().connector(connector.clone()).build(cfg);
                Ok(CachedProxyClient {
                    client,
                    connector,
                    http_forward: None,
                })
            }
            ProxyDescriptor::Custom { kind, .. } => Err(HttpError::config_error(format!(
                "Unsupported proxy type: {kind}"
            ))),
        }
    }

    async fn execute_fetch(
        default_client: &Client,
        pool: &Rc<RefCell<LruProxyPool<CachedProxyClient>>>,
        connect_timeouts: &ConnectTimeoutRegistry,
        mut url: Url,
        mut init: FetchInit,
        scope: Option<HttpProxyScope>,
    ) -> Result<HttpResponse, HttpError> {
        let max_redirects = init.max_redirects.unwrap_or(DEFAULT_MAX_REDIRECTS);
        let mut hops = 0usize;

        loop {
            let response = execute_fetch_once(
                default_client,
                pool,
                connect_timeouts,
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
                    return Err(HttpError::redirect_error(
                        &init.method,
                        url.as_str(),
                        format!(
                            "unexpected redirect ({}) to {}",
                            response.status,
                            sanitize_url(&loc)
                        ),
                    ));
                }
                crate::config::RedirectMode::Follow => {
                    response.cancel();
                    if hops >= max_redirects {
                        return Err(HttpError::redirect_error(
                            &init.method,
                            url.as_str(),
                            "too many redirects",
                        ));
                    }
                    let next_url = url.join(&loc).map_err(|e| {
                        HttpError::redirect_error(
                            &init.method,
                            url.as_str(),
                            format!("invalid redirect location {}: {e}", sanitize_url(&loc)),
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

    fn map_ntex_client_error(
        err: NtexError<ClientError>,
        method: &str,
        url: &str,
        connect_timeout_ms: u64,
        headers_timeout_ms: u64,
    ) -> HttpError {
        match &*err {
            ClientError::Timeout => HttpError::timeout(method, url, headers_timeout_ms),
            ClientError::Connect(NtexClientConnectError::Disconnected(Some(io_err)))
                if io_err.kind() == io::ErrorKind::TimedOut =>
            {
                HttpError::timeout(method, url, connect_timeout_ms)
            }
            _ => HttpError::network(
                method,
                url,
                Some(Arc::new(io::Error::other(err.to_string()))),
            ),
        }
    }

    async fn execute_fetch_once(
        default_client: &Client,
        pool: &Rc<RefCell<LruProxyPool<CachedProxyClient>>>,
        connect_timeouts: &ConnectTimeoutRegistry,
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
                        || {
                            build_cached_proxy_client(
                                init.proxy.as_ref().unwrap(),
                                connect_timeouts,
                            )
                        },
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
                || build_cached_proxy_client(proxy, connect_timeouts),
                |evicted| evicted.close(),
            )?;
            entry.client.clone()
        } else {
            default_client.clone()
        };

        let method = Method::from_str(&init.method).map_err(|e| {
            HttpError::config_error(format!("invalid HTTP method {}: {e}", init.method))
        })?;

        let mut req = client.request(method, url.as_str());
        for (k, v) in init.headers.iter() {
            if let (Ok(name), Ok(val)) = (HeaderName::from_str(k), HeaderValue::from_str(v)) {
                req = req.header(name, val);
            }
        }

        let effective_headers_timeout_ms =
            init.headers_timeout.unwrap_or(DEFAULT_HEADERS_TIMEOUT_MS);
        if let Some(headers_ms) = init.headers_timeout {
            if headers_ms == 0 {
                req = req.timeout(Millis::ZERO);
            } else {
                req = req.timeout(millis_from_u64(headers_ms));
            }
        }

        let default_connect_ms = match init.proxy.as_ref() {
            Some(ProxyDescriptor::Socks(desc)) => {
                desc.timeout.unwrap_or(DEFAULT_CONNECT_TIMEOUT_MS)
            }
            _ => DEFAULT_CONNECT_TIMEOUT_MS,
        };
        let effective_connect_timeout_ms = init.connect_timeout.unwrap_or(default_connect_ms);
        let _connect_timeout_guard = init.connect_timeout.and_then(|ms| {
            let host = url.host_str()?;
            let port = url.port_or_known_default()?;
            Some(connect_timeouts.register(host, port, ms))
        });

        let method_for_body = init.method.clone();
        let url_for_body = sanitize_parsed_url(&url);
        let signal_for_body = init.signal.clone();
        let body_timeout_ms = init.body_timeout.filter(|&ms| ms > 0);
        let send_fut = async move {
            if init.body.is_stream() {
                let body_stream = init
                    .body
                    .take_stream()
                    .unwrap_or_else(|| Box::pin(stream::empty()));
                let mapped = body_stream
                    .map(|item| item.map(|chunk| ntex::util::Bytes::from(Vec::from(chunk))));
                req.send_stream(mapped).await.map_err(|e| {
                    map_ntex_client_error(
                        e,
                        &init.method,
                        url.as_str(),
                        effective_connect_timeout_ms,
                        effective_headers_timeout_ms,
                    )
                })
            } else {
                let (_, bytes) = init.body.encode_buffered()?;
                if bytes.is_empty() {
                    req.send().await.map_err(|e| {
                        map_ntex_client_error(
                            e,
                            &init.method,
                            url.as_str(),
                            effective_connect_timeout_ms,
                            effective_headers_timeout_ms,
                        )
                    })
                } else {
                    req.send_body(ntex::util::Bytes::from(Vec::from(bytes)))
                        .await
                        .map_err(|e| {
                            map_ntex_client_error(
                                e,
                                &init.method,
                                url.as_str(),
                                effective_connect_timeout_ms,
                                effective_headers_timeout_ms,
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
                headers.append(name.as_str(), v);
            }
        }

        // Stream response chunks over a bounded channel so SSE / large responses deliver chunks
        // incrementally and dropping the consumer, firing AbortSignal, or exceeding body_timeout
        // closes the connection immediately.
        let (chunk_tx, chunk_rx) = mpsc::channel::<Result<Bytes, HttpError>>(16);
        let response_url = url_for_body.clone();

        ntex::rt::spawn(async move {
            loop {
                let next_chunk = match (signal_for_body.as_ref(), body_timeout_ms) {
                    (Some(sig), Some(ms)) => {
                        tokio::select! {
                            item = resp.next() => item,
                            _ = tokio::time::sleep(Duration::from_millis(ms)) => {
                                let _ = chunk_tx
                                    .send(Err(HttpError::timeout(&method_for_body, &url_for_body, ms)))
                                    .await;
                                break;
                            }
                            reason = sig.cancelled() => {
                                let _ = chunk_tx.send(Err(HttpError::aborted(reason))).await;
                                break;
                            }
                        }
                    }
                    (Some(sig), None) => {
                        tokio::select! {
                            item = resp.next() => item,
                            reason = sig.cancelled() => {
                                let _ = chunk_tx.send(Err(HttpError::aborted(reason))).await;
                                break;
                            }
                        }
                    }
                    (None, Some(ms)) => {
                        tokio::select! {
                            item = resp.next() => item,
                            _ = tokio::time::sleep(Duration::from_millis(ms)) => {
                                let _ = chunk_tx
                                    .send(Err(HttpError::timeout(&method_for_body, &url_for_body, ms)))
                                    .await;
                                break;
                            }
                        }
                    }
                    (None, None) => resp.next().await,
                };

                match next_chunk {
                    None => break,
                    Some(Ok(bytes)) => {
                        if chunk_tx
                            .send(Ok(Bytes::from_owner(NtexBytesOwner(bytes))))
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

    /// Maximum number of hex digits allowed in an HTTP/1.1 chunk-size line.
    const MAX_HTTP1_CHUNK_HEX_DIGITS: usize = 16;
    /// Maximum HTTP/1.1 forward proxy response body size (16 MiB).
    const MAX_HTTP1_BODY_BYTES: usize = 16 * 1024 * 1024;
    /// Fixed scratch slice size used for incremental body reads (16 KiB).
    const HTTP1_READ_SCRATCH_BYTES: usize = 16 * 1024;

    enum Http1BodyFraming {
        Empty,
        Chunked,
        ContentLength(usize),
        CloseDelimited,
    }

    struct Http1ResponseHead {
        reader: BufReader<TcpStream>,
        status: u16,
        status_text: String,
        headers: HttpHeaders,
        framing: Http1BodyFraming,
        keep_alive: bool,
    }

    async fn race_abort<T, F>(signal: Option<&AbortSignal>, fut: F) -> Result<T, HttpError>
    where
        F: Future<Output = Result<T, HttpError>>,
    {
        if let Some(sig) = signal {
            tokio::select! {
                res = fut => res,
                reason = sig.cancelled() => Err(HttpError::aborted(reason)),
            }
        } else {
            fut.await
        }
    }

    async fn execute_http_forward_proxy(
        fwd: &Rc<HttpForwardProxyConn>,
        url: &Url,
        init: &FetchInit,
    ) -> Result<HttpResponse, HttpError> {
        if !is_valid_http_token(&init.method) || Method::from_str(&init.method).is_err() {
            return Err(HttpError::config_error("invalid HTTP method"));
        }

        let host_header = match (url.host_str(), url.port()) {
            (Some(h), Some(p)) => format!("{h}:{p}"),
            (Some(h), None) => h.to_owned(),
            (None, _) => String::new(),
        };
        if !is_valid_http_host(&host_header) || HeaderValue::from_str(&host_header).is_err() {
            return Err(HttpError::config_error("invalid HTTP Host header"));
        }

        let request_target = sanitize_parsed_url(url);
        if !is_valid_request_target(&request_target) {
            return Err(HttpError::config_error("invalid HTTP request-target"));
        }

        if let Some(ref auth) = fwd.proxy_auth {
            if !is_valid_http_field_value(auth) || HeaderValue::from_str(auth).is_err() {
                return Err(HttpError::config_error(
                    "invalid Proxy-Authorization header value",
                ));
            }
        }

        for (k, v) in init.headers.iter() {
            if !is_valid_http_token(k) || HeaderName::from_str(k).is_err() {
                return Err(HttpError::config_error("invalid HTTP header name"));
            }
            if !is_valid_http_field_value(v) || HeaderValue::from_str(v).is_err() {
                return Err(HttpError::config_error("invalid HTTP header value"));
            }
            if k.eq_ignore_ascii_case("host") && !is_valid_http_host(v) {
                return Err(HttpError::config_error("invalid HTTP Host header"));
            }
        }

        let is_stream = init.body.is_stream();
        let (mut body_stream, body_bytes) = if is_stream {
            (
                Some(
                    init.body
                        .take_stream()
                        .unwrap_or_else(|| Box::pin(stream::empty())),
                ),
                Bytes::new(),
            )
        } else {
            let (_, bytes) = init.body.encode_buffered()?;
            (None, bytes)
        };

        let req_conn_close = init.keep_alive == Some(false)
            || init.headers.get_all("connection").iter().any(|v| {
                v.split(',')
                    .any(|token| token.trim().eq_ignore_ascii_case("close"))
            });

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
            if req_conn_close {
                raw_req.push_str("Connection: close\r\n");
            } else {
                raw_req.push_str("Connection: keep-alive\r\n");
            }
        }
        for (k, v) in init.headers.iter() {
            if is_stream && k.eq_ignore_ascii_case("content-length") {
                continue;
            }
            raw_req.push_str(&format!("{k}: {v}\r\n"));
        }
        if is_stream {
            if !init.headers.contains("transfer-encoding") {
                raw_req.push_str("Transfer-Encoding: chunked\r\n");
            }
        } else if !body_bytes.is_empty() && !init.headers.contains("content-length") {
            raw_req.push_str(&format!("Content-Length: {}\r\n", body_bytes.len()));
        }
        raw_req.push_str("\r\n");

        let connect_timeout_ms = init.connect_timeout.unwrap_or(DEFAULT_CONNECT_TIMEOUT_MS);
        let headers_timeout_ms = init.headers_timeout.unwrap_or(DEFAULT_HEADERS_TIMEOUT_MS);
        let body_timeout_ms = init.body_timeout.filter(|&ms| ms > 0);

        // Try reusing an idle pooled connection once; reconnect if stale (unless a single-use
        // streaming upload has already begun consuming/writing bytes).
        let io_fut = async {
            let mut reused = fwd.take_idle();
            let mut attempt_fresh = reused.is_none();
            let mut stream_started = false;
            loop {
                let mut tcp = match reused.take() {
                    Some(s) => s,
                    None => {
                        let addr = format!("{}:{}", fwd.proxy_host, fwd.proxy_port);
                        let s = if connect_timeout_ms == 0 {
                            TcpStream::connect(&addr).await.map_err(|e| {
                                HttpError::network(&init.method, url.as_str(), Some(Arc::new(e)))
                            })?
                        } else {
                            tokio::time::timeout(
                                Duration::from_millis(connect_timeout_ms),
                                TcpStream::connect(&addr),
                            )
                            .await
                            .map_err(|_| {
                                HttpError::timeout(&init.method, url.as_str(), connect_timeout_ms)
                            })?
                            .map_err(|e| {
                                HttpError::network(&init.method, url.as_str(), Some(Arc::new(e)))
                            })?
                        };
                        let _ = s.set_nodelay(true);
                        s
                    }
                };

                let head_write_res = async {
                    tcp.write_all(raw_req.as_bytes()).await?;
                    if !is_stream && !body_bytes.is_empty() {
                        tcp.write_all(&body_bytes).await?;
                    }
                    tcp.flush().await
                }
                .await;

                if let Err(err) = head_write_res {
                    if !attempt_fresh && !stream_started {
                        attempt_fresh = true;
                        continue;
                    }
                    return Err(HttpError::network(
                        &init.method,
                        url.as_str(),
                        Some(Arc::new(err)),
                    ));
                }

                if is_stream {
                    stream_started = true;
                    if let Some(mut stream_in) = body_stream.take() {
                        while let Some(item) = stream_in.next().await {
                            let chunk = item?;
                            if chunk.is_empty() {
                                continue;
                            }
                            let size_hdr = format!("{:x}\r\n", chunk.len());
                            let write_chunk_res = async {
                                tcp.write_all(size_hdr.as_bytes()).await?;
                                tcp.write_all(&chunk).await?;
                                tcp.write_all(b"\r\n").await?;
                                tcp.flush().await
                            }
                            .await;
                            if let Err(err) = write_chunk_res {
                                return Err(HttpError::network(
                                    &init.method,
                                    url.as_str(),
                                    Some(Arc::new(err)),
                                ));
                            }
                        }
                    }
                    let term_res = async {
                        tcp.write_all(b"0\r\n\r\n").await?;
                        tcp.flush().await
                    }
                    .await;
                    if let Err(err) = term_res {
                        return Err(HttpError::network(
                            &init.method,
                            url.as_str(),
                            Some(Arc::new(err)),
                        ));
                    }
                }

                let read_head_res = if headers_timeout_ms == 0 {
                    read_http1_response_head(tcp, &init.method, req_conn_close)
                        .await
                        .map_err(Ok)
                } else {
                    match tokio::time::timeout(
                        Duration::from_millis(headers_timeout_ms),
                        read_http1_response_head(tcp, &init.method, req_conn_close),
                    )
                    .await
                    {
                        Ok(Ok(head)) => Ok(head),
                        Ok(Err(err)) => Err(Ok(err)),
                        Err(_) => Err(Err(HttpError::timeout(
                            &init.method,
                            url.as_str(),
                            headers_timeout_ms,
                        ))),
                    }
                };

                match read_head_res {
                    Ok(head) => return Ok(head),
                    Err(Err(timeout_err)) => return Err(timeout_err),
                    Err(Ok(err))
                        if !attempt_fresh
                            && !stream_started
                            && err.kind() != io::ErrorKind::InvalidData =>
                    {
                        attempt_fresh = true;
                        continue;
                    }
                    Err(Ok(err)) => {
                        return Err(HttpError::network(
                            &init.method,
                            url.as_str(),
                            Some(Arc::new(err)),
                        ));
                    }
                }
            }
        };

        let head = race_abort(init.signal.as_ref(), io_fut).await?;

        if matches!(head.framing, Http1BodyFraming::Empty) {
            if head.keep_alive && head.reader.buffer().is_empty() {
                fwd.put_idle(head.reader.into_inner());
            }
            return Ok(HttpResponse::empty(head.status, head.status_text)
                .with_url(request_target)
                .with_headers(head.headers));
        }

        let (chunk_tx, chunk_rx) = mpsc::channel::<Result<Bytes, HttpError>>(16);
        let fwd_pool = Rc::clone(fwd);
        let signal_for_body = init.signal.clone();
        let method_for_body = init.method.clone();
        let url_for_body = request_target;
        let response_url = url_for_body.clone();

        ntex::rt::spawn(async move {
            let mut reader = head.reader;
            let completed = stream_http1_body(
                &mut reader,
                head.framing,
                signal_for_body.as_ref(),
                body_timeout_ms,
                &method_for_body,
                &url_for_body,
                &chunk_tx,
            )
            .await;

            // Return the socket to the idle pool ONLY after a clean keep-alive body completion
            // and BEFORE dropping `chunk_tx` so sequential callers immediately observe it.
            if completed && head.keep_alive && reader.buffer().is_empty() {
                fwd_pool.put_idle(reader.into_inner());
            }
        });

        let body_stream = stream::unfold(chunk_rx, |mut rx| async move {
            rx.recv().await.map(|item| (item, rx))
        });

        Ok(
            HttpResponse::streaming(head.status, head.status_text, head.headers, body_stream)
                .with_url(response_url),
        )
    }

    async fn read_http1_response_head(
        tcp: TcpStream,
        method: &str,
        req_conn_close: bool,
    ) -> Result<Http1ResponseHead, io::Error> {
        let mut reader = BufReader::new(tcp);
        let Some(status_line) = read_line_bounded(&mut reader, MAX_HTTP1_LINE_BYTES).await? else {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "proxy closed connection before response",
            ));
        };

        let trimmed = status_line.trim_end_matches(&['\r', '\n'][..]);
        let mut parts = trimmed.splitn(3, ' ');
        let version = parts.next().unwrap_or("");
        if !version.starts_with("HTTP/") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid HTTP status line",
            ));
        }
        let status: u16 = parts.next().and_then(|s| s.parse().ok()).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid HTTP status line")
        })?;
        let status_text = parts.next().unwrap_or("").to_owned();

        let mut headers = HttpHeaders::new();
        let mut header_count = 0usize;
        let mut total_header_bytes = 0usize;
        let mut content_length: Option<usize> = None;
        let mut is_chunked = false;
        let mut has_transfer_encoding = false;

        loop {
            let Some(line) = read_line_bounded(&mut reader, MAX_HTTP1_LINE_BYTES).await? else {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "proxy closed connection before end of headers",
                ));
            };
            total_header_bytes = total_header_bytes.saturating_add(line.len());
            if total_header_bytes > MAX_HTTP1_HEADER_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "HTTP/1.1 response headers exceed maximum size",
                ));
            }
            if line == "\r\n" || line == "\n" {
                break;
            }
            header_count += 1;
            if header_count > MAX_HTTP1_HEADERS {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "HTTP/1.1 response exceeds maximum header count",
                ));
            }
            let trimmed_line = line.trim_end_matches(&['\r', '\n'][..]);
            let Some((raw_k, raw_v)) = trimmed_line.split_once(':') else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "malformed HTTP/1.1 response header",
                ));
            };
            let k = raw_k.trim();
            let v = raw_v.trim();
            if k.eq_ignore_ascii_case("content-length") {
                for part in v.split(',') {
                    let digits = part.trim();
                    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid Content-Length header",
                        ));
                    }
                    let parsed = digits.parse::<usize>().map_err(|_| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "Content-Length header exceeds supported range",
                        )
                    })?;
                    if let Some(prev) = content_length {
                        if prev != parsed {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "conflicting Content-Length headers",
                            ));
                        }
                    } else {
                        content_length = Some(parsed);
                    }
                }
            } else if k.eq_ignore_ascii_case("transfer-encoding") {
                has_transfer_encoding = true;
                if v.to_ascii_lowercase().contains("chunked") {
                    is_chunked = true;
                }
            }
            headers.append(k, v);
        }

        let resp_conn_close = headers.get_all("connection").iter().any(|v| {
            v.split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("close"))
        });

        let framing = if method.eq_ignore_ascii_case("HEAD") || status == 204 || status == 304 {
            Http1BodyFraming::Empty
        } else if is_chunked {
            Http1BodyFraming::Chunked
        } else if let Some(len) = content_length {
            if len > MAX_HTTP1_BODY_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "response Content-Length exceeds maximum size",
                ));
            }
            if len == 0 {
                Http1BodyFraming::Empty
            } else {
                Http1BodyFraming::ContentLength(len)
            }
        } else {
            Http1BodyFraming::CloseDelimited
        };

        let keep_alive = !req_conn_close
            && !resp_conn_close
            && version != "HTTP/1.0"
            && !(has_transfer_encoding && content_length.is_some())
            && !matches!(framing, Http1BodyFraming::CloseDelimited);

        Ok(Http1ResponseHead {
            reader,
            status,
            status_text,
            headers,
            framing,
            keep_alive,
        })
    }

    enum Http1BodyReadErr {
        Aborted(String),
        TimedOut(u64),
        Io(io::Error),
    }

    async fn read_http1_io_with_abort<T, F>(
        signal: Option<&AbortSignal>,
        body_timeout_ms: Option<u64>,
        fut: F,
    ) -> Result<T, Http1BodyReadErr>
    where
        F: Future<Output = io::Result<T>>,
    {
        match (signal, body_timeout_ms) {
            (Some(sig), Some(ms)) => {
                tokio::select! {
                    res = fut => res.map_err(Http1BodyReadErr::Io),
                    _ = tokio::time::sleep(Duration::from_millis(ms)) => {
                        Err(Http1BodyReadErr::TimedOut(ms))
                    }
                    reason = sig.cancelled() => Err(Http1BodyReadErr::Aborted(reason)),
                }
            }
            (Some(sig), None) => {
                tokio::select! {
                    res = fut => res.map_err(Http1BodyReadErr::Io),
                    reason = sig.cancelled() => Err(Http1BodyReadErr::Aborted(reason)),
                }
            }
            (None, Some(ms)) => {
                tokio::select! {
                    res = fut => res.map_err(Http1BodyReadErr::Io),
                    _ = tokio::time::sleep(Duration::from_millis(ms)) => {
                        Err(Http1BodyReadErr::TimedOut(ms))
                    }
                }
            }
            (None, None) => fut.await.map_err(Http1BodyReadErr::Io),
        }
    }

    /// Streams an HTTP/1.1 response body into `chunk_tx`.
    /// Returns `true` ONLY when the framed body finished cleanly and the socket is reusable.
    async fn stream_http1_body(
        reader: &mut BufReader<TcpStream>,
        framing: Http1BodyFraming,
        signal: Option<&AbortSignal>,
        body_timeout_ms: Option<u64>,
        method: &str,
        url: &str,
        chunk_tx: &mpsc::Sender<Result<Bytes, HttpError>>,
    ) -> bool {
        let send_err = |err: Http1BodyReadErr| async move {
            let http_err = match err {
                Http1BodyReadErr::Aborted(reason) => HttpError::aborted(reason),
                Http1BodyReadErr::TimedOut(ms) => HttpError::timeout(method, url, ms),
                Http1BodyReadErr::Io(io_err) => {
                    HttpError::network(method, url, Some(Arc::new(io_err)))
                }
            };
            let _ = chunk_tx.send(Err(http_err)).await;
        };

        let mut scratch = [0u8; HTTP1_READ_SCRATCH_BYTES];
        let mut total_bytes = 0usize;

        match framing {
            Http1BodyFraming::Empty => true,
            Http1BodyFraming::Chunked => {
                loop {
                    let size_line = match read_http1_io_with_abort(
                        signal,
                        body_timeout_ms,
                        read_line_bounded(reader, MAX_HTTP1_LINE_BYTES),
                    )
                    .await
                    {
                        Ok(Some(line)) => line,
                        Ok(None) => {
                            send_err(Http1BodyReadErr::Io(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "unexpected EOF while reading chunk size",
                            )))
                            .await;
                            return false;
                        }
                        Err(e) => {
                            send_err(e).await;
                            return false;
                        }
                    };

                    let hex = size_line.trim().split(';').next().unwrap_or("").trim();
                    if hex.is_empty()
                        || hex.len() > MAX_HTTP1_CHUNK_HEX_DIGITS
                        || !hex.bytes().all(|b| b.is_ascii_hexdigit())
                    {
                        send_err(Http1BodyReadErr::Io(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid chunk size",
                        )))
                        .await;
                        return false;
                    }
                    let size = match usize::from_str_radix(hex, 16) {
                        Ok(s) => s,
                        Err(_) => {
                            send_err(Http1BodyReadErr::Io(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "invalid chunk size",
                            )))
                            .await;
                            return false;
                        }
                    };

                    if size == 0 {
                        // Consume optional trailer headers and terminating CRLF.
                        let mut trailer_count = 0usize;
                        let mut trailer_bytes = 0usize;
                        loop {
                            let trailer_line = match read_http1_io_with_abort(
                                signal,
                                body_timeout_ms,
                                read_line_bounded(reader, MAX_HTTP1_LINE_BYTES),
                            )
                            .await
                            {
                                Ok(Some(line)) => line,
                                Ok(None) => {
                                    send_err(Http1BodyReadErr::Io(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "unexpected EOF in chunked trailer",
                                    )))
                                    .await;
                                    return false;
                                }
                                Err(e) => {
                                    send_err(e).await;
                                    return false;
                                }
                            };
                            trailer_bytes = trailer_bytes.saturating_add(trailer_line.len());
                            if trailer_bytes > MAX_HTTP1_HEADER_BYTES {
                                send_err(Http1BodyReadErr::Io(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "chunked trailers exceed maximum size",
                                )))
                                .await;
                                return false;
                            }
                            if trailer_line == "\r\n" || trailer_line == "\n" {
                                return true;
                            }
                            trailer_count += 1;
                            if trailer_count > MAX_HTTP1_HEADERS {
                                send_err(Http1BodyReadErr::Io(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "chunked trailers exceed maximum count",
                                )))
                                .await;
                                return false;
                            }
                        }
                    }

                    let Some(next_total) = total_bytes.checked_add(size) else {
                        send_err(Http1BodyReadErr::Io(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "chunked response body exceeds maximum size",
                        )))
                        .await;
                        return false;
                    };
                    if next_total > MAX_HTTP1_BODY_BYTES {
                        send_err(Http1BodyReadErr::Io(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "chunked response body exceeds maximum size",
                        )))
                        .await;
                        return false;
                    }
                    total_bytes = next_total;

                    let mut remaining = size;
                    while remaining > 0 {
                        let to_read = remaining.min(scratch.len());
                        let n = match read_http1_io_with_abort(
                            signal,
                            body_timeout_ms,
                            reader.read(&mut scratch[..to_read]),
                        )
                        .await
                        {
                            Ok(0) => {
                                send_err(Http1BodyReadErr::Io(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "unexpected EOF while reading chunked response body",
                                )))
                                .await;
                                return false;
                            }
                            Ok(n) => n,
                            Err(e) => {
                                send_err(e).await;
                                return false;
                            }
                        };
                        remaining -= n;
                        if chunk_tx
                            .send(Ok(Bytes::copy_from_slice(&scratch[..n])))
                            .await
                            .is_err()
                        {
                            return false;
                        }
                    }

                    let mut crlf = [0u8; 2];
                    match read_http1_io_with_abort(
                        signal,
                        body_timeout_ms,
                        reader.read_exact(&mut crlf),
                    )
                    .await
                    {
                        Ok(_) if crlf == *b"\r\n" => {}
                        Ok(_) => {
                            send_err(Http1BodyReadErr::Io(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "missing CRLF after chunk data",
                            )))
                            .await;
                            return false;
                        }
                        Err(e) => {
                            send_err(e).await;
                            return false;
                        }
                    }
                }
            }
            Http1BodyFraming::ContentLength(mut remaining) => {
                while remaining > 0 {
                    let to_read = remaining.min(scratch.len());
                    let n = match read_http1_io_with_abort(
                        signal,
                        body_timeout_ms,
                        reader.read(&mut scratch[..to_read]),
                    )
                    .await
                    {
                        Ok(0) => {
                            send_err(Http1BodyReadErr::Io(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "unexpected EOF while reading HTTP/1.1 response body",
                            )))
                            .await;
                            return false;
                        }
                        Ok(n) => n,
                        Err(e) => {
                            send_err(e).await;
                            return false;
                        }
                    };
                    remaining -= n;
                    if chunk_tx
                        .send(Ok(Bytes::copy_from_slice(&scratch[..n])))
                        .await
                        .is_err()
                    {
                        return false;
                    }
                }
                true
            }
            Http1BodyFraming::CloseDelimited => loop {
                let n = match read_http1_io_with_abort(
                    signal,
                    body_timeout_ms,
                    reader.read(&mut scratch),
                )
                .await
                {
                    Ok(0) => return false,
                    Ok(n) => n,
                    Err(e) => {
                        send_err(e).await;
                        return false;
                    }
                };
                total_bytes = total_bytes.saturating_add(n);
                if total_bytes > MAX_HTTP1_BODY_BYTES {
                    send_err(Http1BodyReadErr::Io(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "close-delimited response body exceeds maximum size",
                    )))
                    .await;
                    return false;
                }
                if chunk_tx
                    .send(Ok(Bytes::copy_from_slice(&scratch[..n])))
                    .await
                    .is_err()
                {
                    return false;
                }
            },
        }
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
                return Err(HttpError::config_error("WebSocket is closed"));
            }
            self.cmd_tx
                .send(WsOutCmd::Send(msg))
                .map_err(|_| HttpError::config_error("WebSocket is closed"))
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
                .map_err(|_| HttpError::config_error("HTTP transport is closed"))?;
            Ok(ClientWebSocket::from_backend(handle))
        }
    }

    async fn execute_websocket(
        pool: &Rc<RefCell<LruProxyPool<CachedProxyClient>>>,
        connect_timeouts: &ConnectTimeoutRegistry,
        url: Url,
        init: WebSocketInit,
        scope: Option<HttpProxyScope>,
        backend: Arc<NtexWsBackend>,
        mut cmd_rx: mpsc::UnboundedReceiver<WsOutCmd>,
    ) {
        let mut ws_cfg = WsClientConfig::new();
        for (k, values) in init.headers.iter_grouped() {
            let joined = if values.len() == 1 {
                values[0].clone()
            } else if k.eq_ignore_ascii_case("cookie") {
                values.join("; ")
            } else {
                values.join(", ")
            };
            if let (Ok(name), Ok(val)) = (HeaderName::from_str(k), HeaderValue::from_str(&joined)) {
                match ws_cfg.set_header(name, val) {
                    Ok(next_cfg) => ws_cfg = next_cfg,
                    Err(err) => {
                        backend.closed.store(true, Ordering::SeqCst);
                        let _ = backend
                            .in_tx
                            .send(Err(HttpError::config_error(err.to_string())));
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
                        .send(Err(HttpError::config_error(err.to_string())));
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
                    || build_cached_proxy_client(proxy, connect_timeouts),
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

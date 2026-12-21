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
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use bytes::Bytes;
    use cordis_core::lock::lock;
    use futures_util::future::BoxFuture;
    use futures_util::{StreamExt, stream};
    use ntex::client::error::{ClientError, ConnectError as NtexClientConnectError};
    use ntex::client::{Client, ClientConfig};
    use ntex::connect::rustls::TlsConnector as RustlsTlsConnector;
    use ntex::connect::{Connect, ConnectError};
    use ntex::http::Method;
    use ntex::http::header::{HeaderName, HeaderValue, SEC_WEBSOCKET_PROTOCOL};
    use ntex::io::{Base, Io, IoConfig};
    use ntex::service::{Ctx, Service};
    use ntex::time::Millis;
    use ntex::ws::{
        CloseCode, CloseReason, Frame, Item as WsContinuationItem, Message, WsClient,
        WsClientConfig, WsSink,
        error::{ProtocolError, WsError},
    };
    use ntex::{Error as NtexError, SharedCfg};
    use rustls::ClientConfig as RustlsClientConfig;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpStream;
    use tokio::sync::{Notify, mpsc, oneshot};
    use url::Url;

    use crate::body::{BodyChunk, HttpResponse, parse_content_length_header};
    use crate::config::{
        HttpHeaders, HttpProxyScope, ProxyDescriptor, sanitize_parsed_url, sanitize_url,
    };
    use crate::error::{HttpError, HttpErrorCode};
    use crate::events::{
        AbortSignal, ClientWebSocket, FetchInit, WebSocketInit, WsHandleBackend, WsMessage,
        WsOpenInfo, WsReadyFuture,
    };
    use crate::proxy_pool::{LruProxyPool, PROXY_DISPATCHER_CACHE_LIMIT};
    use crate::socks::{
        ConnectTimeoutRegistry, DEFAULT_PROXY_HANDSHAKE_TIMEOUT_MS, ProxyConnector,
    };
    use crate::tls::{HttpTlsConfig, build_rustls_client_config};
    use crate::wire::{
        MAX_HTTP1_HEADER_BYTES, MAX_HTTP1_HEADERS, MAX_HTTP1_LINE_BYTES, is_valid_http_field_value,
        is_valid_http_host, is_valid_http_token, is_valid_request_target, read_line_bounded,
    };

    use super::HttpTransport;

    const DEFAULT_CONNECT_TIMEOUT_MS: u64 = DEFAULT_PROXY_HANDSHAKE_TIMEOUT_MS;
    const DEFAULT_HEADERS_TIMEOUT_MS: u64 = 300_000;
    const DEFAULT_MAX_REDIRECTS: usize = 20;
    const INLINE_BUFFER_MAX_BYTES: usize = 64 * 1024;
    const MIN_WORKERS: usize = 1;
    const MAX_WORKERS: usize = 16;
    const WS_CLOSE_HANDSHAKE_TIMEOUT_MS: u64 = 250;
    const MAX_WS_CONTINUATION_BYTES: usize = 16 * 1024 * 1024;
    const WS_INCOMING_CHANNEL_CAPACITY: usize = 64;
    const WS_OUTGOING_CHANNEL_CAPACITY: usize = 64;

    fn default_worker_count() -> usize {
        std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(MIN_WORKERS)
            .clamp(MIN_WORKERS, MAX_WORKERS)
    }

    /// Validates all outgoing request headers using RFC 9110 byte-level checks and `ntex`
    /// header parsers so direct, proxied, and WebSocket paths reject malformed headers
    /// consistently with `HttpError::config_error`.
    fn validate_request_headers(
        headers: &HttpHeaders,
    ) -> Result<Vec<(HeaderName, HeaderValue)>, HttpError> {
        let mut validated = Vec::new();
        for (k, v) in headers.iter() {
            if !is_valid_http_token(k) {
                return Err(HttpError::config_error("invalid HTTP header name"));
            }
            let name = HeaderName::from_str(k)
                .map_err(|_| HttpError::config_error("invalid HTTP header name"))?;
            if !is_valid_http_field_value(v) {
                return Err(HttpError::config_error("invalid HTTP header value"));
            }
            let val = HeaderValue::from_str(v)
                .map_err(|_| HttpError::config_error("invalid HTTP header value"))?;
            if k.eq_ignore_ascii_case("host") && !is_valid_http_host(v) {
                return Err(HttpError::config_error("invalid HTTP Host header"));
            }
            validated.push((name, val));
        }
        Ok(validated)
    }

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
            state: Arc<NtexWsState>,
            in_tx: mpsc::Sender<Result<WsMessage, HttpError>>,
            cmd_rx: mpsc::Receiver<WsOutCmd>,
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
    /// running on a sharded pool of `ntex::rt::System` worker threads, each with its own
    /// `Client`, `ConnectTimeoutRegistry`, and 64-entry LRU proxy pool sharing one pre-built
    /// `Arc<rustls::ClientConfig>` (preferring post-quantum hybrid `X25519MLKEM768`).
    pub struct NtexHttpTransport {
        workers: Vec<mpsc::UnboundedSender<WorkerCmd>>,
        next_worker: AtomicUsize,
        closed: AtomicBool,
        threads: Mutex<Vec<std::thread::JoinHandle<()>>>,
        http_tls: Arc<RustlsClientConfig>,
    }

    impl NtexHttpTransport {
        /// Creates a new [`NtexHttpTransport`] with the default worker count
        /// (`available_parallelism().clamp(1, 16)`), 64-entry per-worker LRU proxy cache,
        /// and default PQ-preferring TLS configuration.
        pub fn new() -> Self {
            Self::with_workers_and_proxy_cache_limit(
                default_worker_count(),
                PROXY_DISPATCHER_CACHE_LIMIT,
            )
        }

        /// Creates a new [`NtexHttpTransport`] with a custom [`HttpTlsConfig`].
        pub fn with_tls_config(tls: HttpTlsConfig) -> Result<Self, HttpError> {
            Self::with_workers_proxy_cache_and_tls(
                default_worker_count(),
                PROXY_DISPATCHER_CACHE_LIMIT,
                tls,
            )
        }

        /// Creates a new [`NtexHttpTransport`] with a custom per-worker LRU proxy cache capacity.
        pub fn with_proxy_cache_limit(max_proxy_entries: usize) -> Self {
            Self::with_workers_and_proxy_cache_limit(default_worker_count(), max_proxy_entries)
        }

        /// Creates a new [`NtexHttpTransport`] with an explicit worker thread count
        /// (clamped to `1..=16`) and the default 64-entry per-worker LRU proxy cache.
        pub fn with_workers(workers: usize) -> Self {
            Self::with_workers_and_proxy_cache_limit(workers, PROXY_DISPATCHER_CACHE_LIMIT)
        }

        /// Creates a new [`NtexHttpTransport`] with an explicit worker thread count
        /// (clamped to `1..=16`) and per-worker LRU proxy cache capacity.
        pub fn with_workers_and_proxy_cache_limit(
            worker_count: usize,
            max_proxy_entries: usize,
        ) -> Self {
            Self::with_workers_proxy_cache_and_tls(
                worker_count,
                max_proxy_entries,
                HttpTlsConfig::default(),
            )
            .expect("default HttpTlsConfig must build valid rustls ClientConfig")
        }

        /// Creates a new [`NtexHttpTransport`] with explicit worker count, per-worker LRU proxy
        /// cache capacity, and [`HttpTlsConfig`]. Constructs shared `Arc<rustls::ClientConfig>`
        /// instances once and reuses them across all workers and requests.
        pub fn with_workers_proxy_cache_and_tls(
            worker_count: usize,
            max_proxy_entries: usize,
            tls: HttpTlsConfig,
        ) -> Result<Self, HttpError> {
            let http_tls =
                build_rustls_client_config(&tls, vec![b"h2".to_vec(), b"http/1.1".to_vec()])?;
            let ws_tls = build_rustls_client_config(&tls, vec![b"http/1.1".to_vec()])?;
            let count = worker_count.clamp(MIN_WORKERS, MAX_WORKERS);
            let mut workers = Vec::with_capacity(count);
            let mut threads = Vec::with_capacity(count);

            for idx in 0..count {
                let (tx, mut rx) = mpsc::unbounded_channel::<WorkerCmd>();
                let worker_http_tls = Arc::clone(&http_tls);
                let worker_ws_tls = Arc::clone(&ws_tls);
                let handle = std::thread::Builder::new()
                    .name(format!("cordis-http-ntex-{idx}"))
                    .spawn(move || {
                        let sys = ntex::rt::System::new(
                            &format!("cordis-http-{idx}"),
                            ntex::rt::DefaultRuntime,
                        );
                        sys.block_on(async move {
                            let connect_timeouts = ConnectTimeoutRegistry::new();
                            let direct_connector = DirectConnector {
                                connect_timeouts: connect_timeouts.clone(),
                            };
                            let default_client = Client::builder()
                                .connector(direct_connector.clone())
                                .tls_connector(
                                    RustlsTlsConnector::from(Arc::clone(&worker_http_tls))
                                        .connector(direct_connector),
                                )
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
                                        let http_tls = Arc::clone(&worker_http_tls);
                                        ntex::rt::spawn(async move {
                                            let res = execute_fetch(
                                                &default_client,
                                                &pool,
                                                &connect_timeouts,
                                                &http_tls,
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
                                        state,
                                        in_tx,
                                        cmd_rx,
                                    } => {
                                        let pool = Rc::clone(&pool);
                                        let connect_timeouts = connect_timeouts.clone();
                                        let http_tls = Arc::clone(&worker_http_tls);
                                        let ws_tls = Arc::clone(&worker_ws_tls);
                                        ntex::rt::spawn(async move {
                                            execute_websocket(
                                                &pool,
                                                &connect_timeouts,
                                                &http_tls,
                                                &ws_tls,
                                                url,
                                                init,
                                                scope,
                                                state,
                                                in_tx,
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
                workers.push(tx);
                threads.push(handle);
            }

            Ok(Self {
                workers,
                next_worker: AtomicUsize::new(0),
                closed: AtomicBool::new(false),
                threads: Mutex::new(threads),
                http_tls,
            })
        }

        /// Returns the shared `Arc<rustls::ClientConfig>` used by this transport.
        #[inline]
        pub fn tls_client_config(&self) -> &Arc<RustlsClientConfig> {
            &self.http_tls
        }

        /// Returns the number of sharded `ntex` worker threads in this transport pool.
        #[inline]
        pub fn worker_count(&self) -> usize {
            self.workers.len()
        }

        #[inline]
        fn select_worker(&self) -> &mpsc::UnboundedSender<WorkerCmd> {
            let idx = self.next_worker.fetch_add(1, Ordering::Relaxed) % self.workers.len();
            &self.workers[idx]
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
            let tx = self.select_worker().clone();
            Box::pin(async move {
                let (reply_tx, reply_rx) = oneshot::channel();
                if let Err(mpsc::error::SendError(WorkerCmd::Fetch { url, init, .. })) =
                    tx.send(WorkerCmd::Fetch {
                        url,
                        init,
                        scope: proxy_scope,
                        reply: reply_tx,
                    })
                {
                    return Err(HttpError::network(&init.method, url.as_str(), None));
                }

                reply_rx
                    .await
                    .map_err(|_| HttpError::network("HTTP", "", None))?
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
            for tx in &self.workers {
                let _ = tx.send(WorkerCmd::EvictProxy {
                    registration_id,
                    scheme: scheme.map(str::to_owned),
                });
            }
        }

        fn close(&self) {
            if !self.closed.swap(true, Ordering::SeqCst) {
                for tx in &self.workers {
                    let _ = tx.send(WorkerCmd::Shutdown);
                }
                let handles = std::mem::take(&mut *lock(&self.threads));
                for handle in handles {
                    let _ = handle.join();
                }
            }
        }
    }

    fn build_cached_proxy_client(
        proxy: &ProxyDescriptor,
        connect_timeouts: &ConnectTimeoutRegistry,
        http_tls: &Arc<RustlsClientConfig>,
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
                let client = Client::builder()
                    .connector(connector.clone())
                    .tls_connector(
                        RustlsTlsConnector::from(Arc::clone(http_tls)).connector(connector.clone()),
                    )
                    .build(cfg);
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
                let client = Client::builder()
                    .connector(connector.clone())
                    .tls_connector(
                        RustlsTlsConnector::from(Arc::clone(http_tls)).connector(connector.clone()),
                    )
                    .build(cfg);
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
        http_tls: &Arc<RustlsClientConfig>,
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
                http_tls,
                &url,
                &init,
                scope.as_ref(),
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

    fn is_event_stream_headers(headers: &HttpHeaders) -> bool {
        headers.get("content-type").is_some_and(|ct| {
            ct.split(';')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case("text/event-stream")
        })
    }

    async fn read_ntex_next_chunk<S, E>(
        resp: &mut S,
        signal: Option<&AbortSignal>,
        body_timeout_ms: Option<u64>,
        method: &str,
        url: &str,
    ) -> Option<Result<ntex::util::Bytes, HttpError>>
    where
        S: futures_util::Stream<Item = Result<ntex::util::Bytes, E>> + Unpin,
        E: std::fmt::Display,
    {
        let next_chunk = match (signal, body_timeout_ms) {
            (Some(sig), Some(ms)) => {
                tokio::select! {
                    item = resp.next() => item,
                    _ = tokio::time::sleep(Duration::from_millis(ms)) => {
                        return Some(Err(HttpError::timeout(method, url, ms)));
                    }
                    reason = sig.cancelled() => {
                        return Some(Err(HttpError::aborted(reason)));
                    }
                }
            }
            (Some(sig), None) => {
                tokio::select! {
                    item = resp.next() => item,
                    reason = sig.cancelled() => {
                        return Some(Err(HttpError::aborted(reason)));
                    }
                }
            }
            (None, Some(ms)) => {
                tokio::select! {
                    item = resp.next() => item,
                    _ = tokio::time::sleep(Duration::from_millis(ms)) => {
                        return Some(Err(HttpError::timeout(method, url, ms)));
                    }
                }
            }
            (None, None) => resp.next().await,
        };

        next_chunk.map(|res| {
            res.map_err(|err| {
                HttpError::network(
                    method,
                    url,
                    Some(Arc::new(io::Error::other(err.to_string()))),
                )
            })
        })
    }

    async fn execute_fetch_once(
        default_client: &Client,
        pool: &Rc<RefCell<LruProxyPool<CachedProxyClient>>>,
        connect_timeouts: &ConnectTimeoutRegistry,
        http_tls: &Arc<RustlsClientConfig>,
        url: &Url,
        init: &FetchInit,
        scope: Option<&HttpProxyScope>,
    ) -> Result<HttpResponse, HttpError> {
        if let Some(ref sig) = init.signal
            && sig.is_aborted()
        {
            return Err(HttpError::aborted(
                sig.reason().unwrap_or_else(|| "aborted".to_owned()),
            ));
        }

        // Plain HTTP through an HTTP forward proxy sends absolute-form request-target
        // with keep-alive connection reuse on the pooled proxy connection.
        if let Some(ProxyDescriptor::Http { .. }) = init.proxy.as_ref()
            && url.scheme() == "http"
        {
            let fwd = {
                let mut p = pool.borrow_mut();
                let entry = p.get_or_insert_with(
                    init.proxy.as_ref().unwrap(),
                    scope,
                    || {
                        build_cached_proxy_client(
                            init.proxy.as_ref().unwrap(),
                            connect_timeouts,
                            http_tls,
                        )
                    },
                    |evicted| evicted.close(),
                )?;
                entry.http_forward.clone().unwrap()
            };
            return execute_http_forward_proxy(&fwd, url, init).await;
        }

        let client = if let Some(ref proxy) = init.proxy {
            let mut p = pool.borrow_mut();
            let entry = p.get_or_insert_with(
                proxy,
                scope,
                || build_cached_proxy_client(proxy, connect_timeouts, http_tls),
                |evicted| evicted.close(),
            )?;
            entry.client.clone()
        } else {
            default_client.clone()
        };

        let method = Method::from_str(&init.method).map_err(|e| {
            HttpError::config_error(format!("invalid HTTP method {}: {e}", init.method))
        })?;
        let validated_headers = validate_request_headers(&init.headers)?;

        let mut req = client.request(method, url.as_str());
        for (name, val) in validated_headers {
            req = req.header(name, val);
        }
        if init.keep_alive == Some(false) && !init.headers.contains("connection") {
            req = req.header(
                HeaderName::from_static("connection"),
                HeaderValue::from_static("close"),
            );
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

        let url_for_body = sanitize_parsed_url(url);
        let body_timeout_ms = init.body_timeout.filter(|&ms| ms > 0);
        let send_fut = async {
            if init.body.is_stream() {
                let mapped = init
                    .body
                    .take_ntex_stream()
                    .unwrap_or_else(|| Box::pin(stream::empty()));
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
                let (_, bytes) = init.body.encode_buffered_ntex()?;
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
                    req.send_body(bytes).await.map_err(|e| {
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

        let mut resp = if let Some(ref signal) = init.signal {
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

        let has_transfer_encoding = headers.contains("transfer-encoding");
        let has_content_encoding = headers.contains("content-encoding");
        let declared_content_length = parse_content_length_header(&headers);
        let is_empty_body = init.method.eq_ignore_ascii_case("HEAD")
            || status_u16 == 204
            || status_u16 == 304
            || (!has_transfer_encoding && declared_content_length == Some(0));

        // Fast path 1: empty responses finalize inline without spawning a task or allocating a channel.
        if is_empty_body {
            if let Some(Err(err)) = read_ntex_next_chunk(
                &mut resp,
                init.signal.as_ref(),
                body_timeout_ms,
                &init.method,
                &url_for_body,
            )
            .await
            {
                return Ok(HttpResponse::streaming(
                    status_u16,
                    status_text,
                    headers,
                    stream::once(async move { Err(err) }),
                )
                .with_url(url_for_body));
            }
            return Ok(HttpResponse::empty(status_u16, status_text)
                .with_headers(headers)
                .with_url(url_for_body));
        }

        // Fast path 2: small bounded non-SSE responses read inline on the calling task
        // without creating mpsc::channel(16) or spawning an ntex::rt::spawn pump task.
        if !has_transfer_encoding
            && !has_content_encoding
            && !is_event_stream_headers(&headers)
            && let Some(cl) = declared_content_length
            && cl <= INLINE_BUFFER_MAX_BYTES as u64
        {
            let expected_len = cl as usize;
            let mut single_chunk: Option<ntex::util::Bytes> = None;
            let mut multi_buf: Option<Vec<u8>> = None;
            let mut total_read = 0usize;

            while let Some(chunk) = read_ntex_next_chunk(
                &mut resp,
                init.signal.as_ref(),
                body_timeout_ms,
                &init.method,
                &url_for_body,
            )
            .await
            {
                match chunk {
                    Ok(bytes) => {
                        if bytes.is_empty() {
                            continue;
                        }
                        total_read = total_read.saturating_add(bytes.len());
                        if let Some(ref mut buf) = multi_buf {
                            buf.extend_from_slice(&bytes);
                        } else if let Some(first) = single_chunk.take() {
                            let mut buf = Vec::with_capacity(expected_len.max(total_read));
                            buf.extend_from_slice(&first);
                            buf.extend_from_slice(&bytes);
                            multi_buf = Some(buf);
                        } else {
                            single_chunk = Some(bytes);
                        }
                    }
                    Err(err) => {
                        return Ok(HttpResponse::streaming(
                            status_u16,
                            status_text,
                            headers,
                            stream::once(async move { Err(err) }),
                        )
                        .with_url(url_for_body));
                    }
                }
            }

            return match multi_buf {
                Some(buf) => Ok(HttpResponse::new(status_u16, status_text, Bytes::from(buf))
                    .with_headers(headers)
                    .with_url(url_for_body)),
                None => Ok(HttpResponse::from_ntex_bytes(
                    status_u16,
                    status_text,
                    single_chunk.unwrap_or_default(),
                )
                .with_headers(headers)
                .with_url(url_for_body)),
            };
        }

        // Stream response chunks over a bounded channel so SSE / large / chunked responses deliver
        // chunks incrementally and dropping the consumer, firing AbortSignal, or exceeding
        // body_timeout closes the connection immediately.
        let (chunk_tx, chunk_rx) = mpsc::channel::<Result<BodyChunk, HttpError>>(16);
        let method_for_body = init.method.clone();
        let signal_for_body = init.signal.clone();
        let response_url = url_for_body.clone();

        ntex::rt::spawn(async move {
            loop {
                let next_chunk = tokio::select! {
                    _ = chunk_tx.closed() => {
                        // Consumer dropped/cancelled the stream -> drop `resp` to close connection immediately.
                        break;
                    }
                    chunk = read_ntex_next_chunk(
                        &mut resp,
                        signal_for_body.as_ref(),
                        body_timeout_ms,
                        &method_for_body,
                        &url_for_body,
                    ) => chunk,
                };
                let Some(next_chunk) = next_chunk else {
                    break;
                };
                match next_chunk {
                    Ok(bytes) => {
                        if chunk_tx.send(Ok(BodyChunk::Ntex(bytes))).await.is_err() {
                            // Consumer dropped/cancelled the stream -> drop `resp` to close connection.
                            break;
                        }
                    }
                    Err(err) => {
                        let _ = chunk_tx.send(Err(err)).await;
                        break;
                    }
                }
            }
        });

        let body_stream = stream::unfold(chunk_rx, |mut rx| async move {
            rx.recv().await.map(|item| (item, rx))
        });

        Ok(
            HttpResponse::streaming_ntex(status_u16, status_text, headers, body_stream)
                .with_url(response_url),
        )
    }

    /// Maximum number of hex digits allowed in an HTTP/1.1 chunk-size line.
    const MAX_HTTP1_CHUNK_HEX_DIGITS: usize = 16;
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

        if let Some(ref auth) = fwd.proxy_auth
            && (!is_valid_http_field_value(auth) || HeaderValue::from_str(auth).is_err())
        {
            return Err(HttpError::config_error(
                "invalid Proxy-Authorization header value",
            ));
        }

        let _ = validate_request_headers(&init.headers)?;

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
        if let Some(ref auth) = fwd.proxy_auth
            && !init.headers.contains("proxy-authorization")
        {
            raw_req.push_str(&format!("Proxy-Authorization: {auth}\r\n"));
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

        if let Http1BodyFraming::ContentLength(len) = head.framing
            && len <= INLINE_BUFFER_MAX_BYTES
            && !is_event_stream_headers(&head.headers)
        {
            let mut reader = head.reader;
            let mut buf = vec![0u8; len];
            let mut offset = 0usize;
            let mut read_err: Option<HttpError> = None;

            while offset < len {
                match read_http1_io_with_abort(
                    init.signal.as_ref(),
                    body_timeout_ms,
                    reader.read(&mut buf[offset..]),
                )
                .await
                {
                    Ok(0) => {
                        read_err = Some(HttpError::network(
                            &init.method,
                            &request_target,
                            Some(Arc::new(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "unexpected EOF while reading HTTP/1.1 response body",
                            ))),
                        ));
                        break;
                    }
                    Ok(n) => offset += n,
                    Err(err) => {
                        read_err = Some(match err {
                            Http1BodyReadErr::Aborted(reason) => HttpError::aborted(reason),
                            Http1BodyReadErr::TimedOut(ms) => {
                                HttpError::timeout(&init.method, &request_target, ms)
                            }
                            Http1BodyReadErr::Io(io_err) => HttpError::network(
                                &init.method,
                                &request_target,
                                Some(Arc::new(io_err)),
                            ),
                        });
                        break;
                    }
                }
            }

            if let Some(err) = read_err {
                // Drop dirty socket without returning to idle pool.
                return Ok(HttpResponse::streaming(
                    head.status,
                    head.status_text,
                    head.headers,
                    stream::once(async move { Err(err) }),
                )
                .with_url(request_target));
            }

            if head.keep_alive && reader.buffer().is_empty() {
                fwd.put_idle(reader.into_inner());
            }
            return Ok(HttpResponse::new(head.status, head.status_text, buf)
                .with_headers(head.headers)
                .with_url(request_target));
        }

        let (chunk_tx, chunk_rx) = mpsc::channel::<Result<Bytes, HttpError>>(16);
        let fwd_pool = Rc::clone(fwd);
        let signal_for_body = init.signal.clone();
        let method_for_body = init.method.clone();
        let url_for_body = request_target;
        let response_url = url_for_body.clone();

        ntex::rt::spawn(async move {
            let mut reader = head.reader;
            let completed = tokio::select! {
                _ = chunk_tx.closed() => false,
                done = stream_http1_body(
                    &mut reader,
                    head.framing,
                    signal_for_body.as_ref(),
                    body_timeout_ms,
                    &method_for_body,
                    &url_for_body,
                    &chunk_tx,
                ) => done,
            };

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

    struct NtexWsState {
        closed: AtomicBool,
        close_info: Mutex<Option<(u16, String)>>,
        close_notify: Notify,
        ready_result: Mutex<Option<Result<WsOpenInfo, HttpError>>>,
        ready_notify: Notify,
    }

    impl NtexWsState {
        fn is_closed(&self) -> bool {
            self.closed.load(Ordering::SeqCst)
        }

        fn close_info(&self) -> Option<(u16, String)> {
            lock(&self.close_info).clone()
        }

        fn set_ready(&self, result: Result<WsOpenInfo, HttpError>) {
            let mut guard = lock(&self.ready_result);
            if guard.is_none() {
                *guard = Some(result);
                drop(guard);
                self.ready_notify.notify_waiters();
            }
        }
    }

    /// Client-owned WebSocket handle; dropping the last clone drops both `cmd_tx` and `in_rx`
    /// so `execute_websocket` promptly terminates its writer/reader loops and closes the socket.
    struct NtexWsHandle {
        state: Arc<NtexWsState>,
        cmd_tx: mpsc::Sender<WsOutCmd>,
        in_rx: Arc<tokio::sync::Mutex<mpsc::Receiver<Result<WsMessage, HttpError>>>>,
    }

    impl WsHandleBackend for NtexWsHandle {
        fn send(&self, msg: WsMessage) -> Result<(), HttpError> {
            if self.state.is_closed() {
                return Err(HttpError::config_error("WebSocket is closed"));
            }
            match self.cmd_tx.try_send(WsOutCmd::Send(msg)) {
                Ok(()) => Ok(()),
                Err(mpsc::error::TrySendError::Full(_)) => Err(HttpError::new(
                    "WebSocket send queue is full",
                    Some(HttpErrorCode::NetworkError),
                    None,
                    None,
                    None,
                    None,
                    None,
                )),
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    Err(HttpError::config_error("WebSocket is closed"))
                }
            }
        }

        fn close(&self, code: u16, reason: &str) {
            if !self.state.closed.swap(true, Ordering::SeqCst) {
                let reason_owned = reason.to_owned();
                *lock(&self.state.close_info) = Some((code, reason_owned.clone()));
                if let Err(mpsc::error::TrySendError::Full(_)) =
                    self.cmd_tx.try_send(WsOutCmd::Close(code, reason_owned))
                {
                    // Queue is full under backpressure: wake writer out-of-band so close is never dropped.
                    self.state.close_notify.notify_one();
                }
            }
        }

        fn is_closed(&self) -> bool {
            self.state.is_closed()
        }

        fn close_info(&self) -> Option<(u16, String)> {
            self.state.close_info()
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

        fn ready_box(&self) -> WsReadyFuture {
            let state = Arc::clone(&self.state);
            Box::pin(async move {
                loop {
                    let notified = state.ready_notify.notified();
                    if let Some(res) = lock(&state.ready_result).clone() {
                        return res;
                    }
                    if state.is_closed() {
                        return Err(HttpError::config_error("WebSocket closed before handshake"));
                    }
                    notified.await;
                }
            })
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum ContinuationKind {
        Text,
        Binary,
    }

    /// Bounded reassembler for RFC 6455 `Frame::Continuation` sequences.
    struct WsContinuationReassembler {
        max_bytes: usize,
        active: Option<(ContinuationKind, Vec<u8>)>,
    }

    impl WsContinuationReassembler {
        fn new(max_bytes: usize) -> Self {
            Self {
                max_bytes,
                active: None,
            }
        }

        fn push(&mut self, item: WsContinuationItem) -> Result<Option<WsMessage>, String> {
            match item {
                WsContinuationItem::FirstText(b) => {
                    if self.active.is_some() {
                        self.active = None;
                        return Err(
                            "unexpected WebSocket FirstText while continuation is in progress"
                                .to_owned(),
                        );
                    }
                    if b.len() > self.max_bytes {
                        return Err(format!(
                            "WebSocket fragmented message exceeds maximum size of {} bytes",
                            self.max_bytes
                        ));
                    }
                    self.active = Some((ContinuationKind::Text, b.to_vec()));
                    Ok(None)
                }
                WsContinuationItem::FirstBinary(b) => {
                    if self.active.is_some() {
                        self.active = None;
                        return Err(
                            "unexpected WebSocket FirstBinary while continuation is in progress"
                                .to_owned(),
                        );
                    }
                    if b.len() > self.max_bytes {
                        return Err(format!(
                            "WebSocket fragmented message exceeds maximum size of {} bytes",
                            self.max_bytes
                        ));
                    }
                    self.active = Some((ContinuationKind::Binary, b.to_vec()));
                    Ok(None)
                }
                WsContinuationItem::Continue(b) => {
                    let Some((_, ref mut buf)) = self.active else {
                        return Err("unexpected WebSocket continuation frame".to_owned());
                    };
                    if buf
                        .len()
                        .checked_add(b.len())
                        .is_none_or(|n| n > self.max_bytes)
                    {
                        self.active = None;
                        return Err(format!(
                            "WebSocket fragmented message exceeds maximum size of {} bytes",
                            self.max_bytes
                        ));
                    }
                    buf.extend_from_slice(&b);
                    Ok(None)
                }
                WsContinuationItem::Last(b) => {
                    let Some((kind, mut buf)) = self.active.take() else {
                        return Err("unexpected WebSocket final continuation frame".to_owned());
                    };
                    if buf
                        .len()
                        .checked_add(b.len())
                        .is_none_or(|n| n > self.max_bytes)
                    {
                        return Err(format!(
                            "WebSocket fragmented message exceeds maximum size of {} bytes",
                            self.max_bytes
                        ));
                    }
                    buf.extend_from_slice(&b);
                    match kind {
                        ContinuationKind::Text => String::from_utf8(buf)
                            .map(|text| Some(WsMessage::Text(text)))
                            .map_err(|_| {
                                "invalid UTF-8 in fragmented WebSocket text message".to_owned()
                            }),
                        ContinuationKind::Binary => Ok(Some(WsMessage::Binary(buf))),
                    }
                }
            }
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
            let _ = validate_request_headers(&init.headers)?;
            let out_cap = init
                .channel_capacity
                .filter(|&c| c > 0)
                .unwrap_or(WS_OUTGOING_CHANNEL_CAPACITY);
            let in_cap = init
                .channel_capacity
                .filter(|&c| c > 0)
                .unwrap_or(WS_INCOMING_CHANNEL_CAPACITY);
            let (cmd_tx, cmd_rx) = mpsc::channel(out_cap);
            let (in_tx, in_rx) = mpsc::channel(in_cap);
            let state = Arc::new(NtexWsState {
                closed: AtomicBool::new(false),
                close_info: Mutex::new(None),
                close_notify: Notify::new(),
                ready_result: Mutex::new(None),
                ready_notify: Notify::new(),
            });
            let handle = Arc::new(NtexWsHandle {
                state: Arc::clone(&state),
                cmd_tx,
                in_rx: Arc::new(tokio::sync::Mutex::new(in_rx)),
            });
            self.select_worker()
                .send(WorkerCmd::WebSocket {
                    url,
                    init,
                    scope: proxy_scope,
                    state,
                    in_tx,
                    cmd_rx,
                })
                .map_err(|_| HttpError::config_error("HTTP transport is closed"))?;
            Ok(ClientWebSocket::from_backend(handle))
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_websocket(
        pool: &Rc<RefCell<LruProxyPool<CachedProxyClient>>>,
        connect_timeouts: &ConnectTimeoutRegistry,
        http_tls: &Arc<RustlsClientConfig>,
        ws_tls: &Arc<RustlsClientConfig>,
        url: Url,
        init: WebSocketInit,
        scope: Option<HttpProxyScope>,
        state: Arc<NtexWsState>,
        in_tx: mpsc::Sender<Result<WsMessage, HttpError>>,
        mut cmd_rx: mpsc::Receiver<WsOutCmd>,
    ) {
        if in_tx.is_closed() && !state.is_closed() {
            state.closed.store(true, Ordering::SeqCst);
            state.set_ready(Err(HttpError::config_error(
                "WebSocket dropped before handshake",
            )));
            return;
        }
        if let Err(err) = validate_request_headers(&init.headers) {
            state.closed.store(true, Ordering::SeqCst);
            state.set_ready(Err(err.clone()));
            let _ = in_tx.send(Err(err)).await;
            return;
        }

        let effective_max_payload = match init.max_payload {
            Some(0) => usize::MAX,
            Some(limit) => limit,
            None => MAX_WS_CONTINUATION_BYTES,
        };
        let mut ws_cfg = WsClientConfig::new()
            .set_max_frame_size(effective_max_payload)
            .set_max_message_size(effective_max_payload)
            .set_close_timeout(millis_from_u64(WS_CLOSE_HANDSHAKE_TIMEOUT_MS));
        if init.timeout.is_some() {
            // Let `tokio::time::timeout` (and `connect_timeouts` for proxy handshakes)
            // be the single authoritative timeout when caller specifies `init.timeout`.
            ws_cfg = ws_cfg.set_handshake_timeout(Millis::ZERO);
        }
        for (k, values) in init.headers.iter_grouped() {
            let joined = if values.len() == 1 {
                values[0].clone()
            } else if k.eq_ignore_ascii_case("cookie") {
                values.join("; ")
            } else {
                values.join(", ")
            };
            let name = match HeaderName::from_str(k) {
                Ok(n) => n,
                Err(_) => {
                    let err = HttpError::config_error("invalid HTTP header name");
                    state.closed.store(true, Ordering::SeqCst);
                    state.set_ready(Err(err.clone()));
                    let _ = in_tx.send(Err(err)).await;
                    return;
                }
            };
            let val = match HeaderValue::from_str(&joined) {
                Ok(v) => v,
                Err(_) => {
                    let err = HttpError::config_error("invalid HTTP header value");
                    state.closed.store(true, Ordering::SeqCst);
                    state.set_ready(Err(err.clone()));
                    let _ = in_tx.send(Err(err)).await;
                    return;
                }
            };
            match ws_cfg.set_header(name, val) {
                Ok(next_cfg) => ws_cfg = next_cfg,
                Err(err) => {
                    let http_err = HttpError::config_error(err.to_string());
                    state.closed.store(true, Ordering::SeqCst);
                    state.set_ready(Err(http_err.clone()));
                    let _ = in_tx.send(Err(http_err)).await;
                    return;
                }
            }
        }
        if !init.protocols.is_empty() {
            match ws_cfg.set_protocols(init.protocols.iter().map(String::as_str)) {
                Ok(next_cfg) => ws_cfg = next_cfg,
                Err(err) => {
                    let http_err = HttpError::config_error(err.to_string());
                    state.closed.store(true, Ordering::SeqCst);
                    state.set_ready(Err(http_err.clone()));
                    let _ = in_tx.send(Err(http_err)).await;
                    return;
                }
            }
        }

        let shared_cfg = SharedCfg::new("CORDIS-WS").add(ws_cfg).build();
        let ws_timeout_ms = init.timeout.filter(|&ms| ms > 0);
        let _connect_timeout_guard = init.timeout.and_then(|ms| {
            let host = url.host_str()?;
            let port = url.port_or_known_default()?;
            Some(connect_timeouts.register(host, port, ms))
        });

        let map_ws_err = |e: NtexError<ntex::ws::error::WsClientError>| -> HttpError {
            let is_timeout = matches!(&*e, ntex::ws::error::WsClientError::Timeout)
                || matches!(
                    &*e,
                    ntex::ws::error::WsClientError::Connect(ConnectError::Io(io_err))
                        if io_err.kind() == io::ErrorKind::TimedOut
                )
                || matches!(
                    &*e,
                    ntex::ws::error::WsClientError::Disconnected(Some(io_err))
                        if io_err.kind() == io::ErrorKind::TimedOut
                );
            if is_timeout {
                HttpError::timeout(
                    "GET",
                    url.as_str(),
                    ws_timeout_ms.unwrap_or(DEFAULT_CONNECT_TIMEOUT_MS),
                )
            } else {
                HttpError::network(
                    "GET",
                    url.as_str(),
                    Some(Arc::new(io::Error::other(e.to_string()))),
                )
            }
        };

        let is_tls = matches!(url.scheme(), "wss" | "https");
        let connect_result = if let Some(ref proxy) = init.proxy {
            let connector_res = {
                let mut p = pool.borrow_mut();
                p.get_or_insert_with(
                    proxy,
                    scope.as_ref(),
                    || build_cached_proxy_client(proxy, connect_timeouts, http_tls),
                    |evicted| evicted.close(),
                )
                .map(|entry| entry.connector.clone())
            };
            match connector_res {
                Ok(connector) => {
                    if is_tls {
                        let tls_connector =
                            RustlsTlsConnector::from(Arc::clone(ws_tls)).connector(connector);
                        let client =
                            WsClient::new(url.as_str(), shared_cfg).connector(tls_connector);
                        let fut = client.connect();
                        match ws_timeout_ms {
                            Some(ms) => {
                                match tokio::time::timeout(Duration::from_millis(ms), fut).await {
                                    Ok(Ok(conn)) => Ok(conn.seal()),
                                    Ok(Err(e)) => Err(map_ws_err(e)),
                                    Err(_) => Err(HttpError::timeout("GET", url.as_str(), ms)),
                                }
                            }
                            None => fut.await.map(|conn| conn.seal()).map_err(map_ws_err),
                        }
                    } else {
                        let client = WsClient::new(url.as_str(), shared_cfg).connector(connector);
                        let fut = client.connect();
                        match ws_timeout_ms {
                            Some(ms) => {
                                match tokio::time::timeout(Duration::from_millis(ms), fut).await {
                                    Ok(Ok(conn)) => Ok(conn.seal()),
                                    Ok(Err(e)) => Err(map_ws_err(e)),
                                    Err(_) => Err(HttpError::timeout("GET", url.as_str(), ms)),
                                }
                            }
                            None => fut.await.map(|conn| conn.seal()).map_err(map_ws_err),
                        }
                    }
                }
                Err(err) => Err(err),
            }
        } else {
            let direct = DirectConnector {
                connect_timeouts: connect_timeouts.clone(),
            };
            if is_tls {
                let tls_connector = RustlsTlsConnector::from(Arc::clone(ws_tls)).connector(direct);
                let client = WsClient::new(url.as_str(), shared_cfg).connector(tls_connector);
                let fut = client.connect();
                match ws_timeout_ms {
                    Some(ms) => match tokio::time::timeout(Duration::from_millis(ms), fut).await {
                        Ok(Ok(conn)) => Ok(conn.seal()),
                        Ok(Err(e)) => Err(map_ws_err(e)),
                        Err(_) => Err(HttpError::timeout("GET", url.as_str(), ms)),
                    },
                    None => fut.await.map(|conn| conn.seal()).map_err(map_ws_err),
                }
            } else {
                let client = WsClient::new(url.as_str(), shared_cfg).connector(direct);
                let fut = client.connect();
                match ws_timeout_ms {
                    Some(ms) => match tokio::time::timeout(Duration::from_millis(ms), fut).await {
                        Ok(Ok(conn)) => Ok(conn.seal()),
                        Ok(Err(e)) => Err(map_ws_err(e)),
                        Err(_) => Err(HttpError::timeout("GET", url.as_str(), ms)),
                    },
                    None => fut.await.map(|conn| conn.seal()).map_err(map_ws_err),
                }
            }
        };

        let conn = match connect_result {
            Ok(c) => c,
            Err(err) => {
                state.closed.store(true, Ordering::SeqCst);
                state.set_ready(Err(err.clone()));
                let _ = in_tx.send(Err(err)).await;
                return;
            }
        };

        let negotiated_protocol = conn
            .response()
            .headers()
            .get(SEC_WEBSOCKET_PROTOCOL)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        state.set_ready(Ok(WsOpenInfo {
            protocol: negotiated_protocol,
        }));

        let sink: WsSink = conn.sink();
        let rx = conn.receiver();

        if state.is_closed() {
            if let Some((code, reason)) = state.close_info() {
                let _ = sink
                    .send(Message::Close(Some(CloseReason {
                        code: CloseCode::from(code),
                        description: if reason.is_empty() {
                            None
                        } else {
                            Some(reason)
                        },
                    })))
                    .await;
            }
            sink.io().close();
            return;
        }
        if in_tx.is_closed() {
            sink.io().close();
            state.closed.store(true, Ordering::SeqCst);
            return;
        }

        let (close_tx, close_rx) = oneshot::channel::<()>();

        // Spawn outgoing command writer.
        let sink_out = sink.clone();
        let state_out = Arc::clone(&state);
        ntex::rt::spawn(async move {
            let mut close_tx = Some(close_tx);
            let close_message = |code: u16, reason: String| {
                Message::Close(Some(CloseReason {
                    code: CloseCode::from(code),
                    description: if reason.is_empty() {
                        None
                    } else {
                        Some(reason)
                    },
                }))
            };
            loop {
                tokio::select! {
                    _ = state_out.close_notify.notified() => {
                        let (code, reason) = state_out
                            .close_info()
                            .unwrap_or_else(|| (1000, String::new()));
                        let _ = sink_out.send(close_message(code, reason)).await;
                        if let Some(tx) = close_tx.take() {
                            let _ = tx.send(());
                        }
                        break;
                    }
                    maybe_cmd = cmd_rx.recv() => {
                        let Some(cmd) = maybe_cmd else {
                            // All `ClientWebSocket` handles dropped without explicit close;
                            // dropping `close_tx` signals the reader loop to tear down.
                            break;
                        };
                        match cmd {
                            WsOutCmd::Send(msg) => {
                                let wire = match msg {
                                    WsMessage::Text(t) => Message::Text(t.into()),
                                    WsMessage::Binary(b) => Message::Binary(ntex::util::Bytes::from(b)),
                                    WsMessage::Ping(b) => Message::Ping(ntex::util::Bytes::from(b)),
                                    WsMessage::Pong(b) => Message::Pong(ntex::util::Bytes::from(b)),
                                    WsMessage::Close { code, reason } => close_message(code, reason),
                                };
                                if sink_out.send(wire).await.is_err() {
                                    break;
                                }
                            }
                            WsOutCmd::Close(code, reason) => {
                                let _ = sink_out.send(close_message(code, reason)).await;
                                if let Some(tx) = close_tx.take() {
                                    let _ = tx.send(());
                                }
                                break;
                            }
                        }
                    }
                }
            }
        });

        // Pump incoming frames to `in_tx`, coordinating close teardown via `close_rx` and
        // drop cancellation via `in_tx.closed()`, and reassembling `Frame::Continuation`
        // sequences up to `MAX_WS_CONTINUATION_BYTES`.
        let mut close_rx = Some(close_rx);
        let mut close_deadline: Option<Pin<Box<tokio::time::Sleep>>> = None;
        let mut reassembler = WsContinuationReassembler::new(effective_max_payload);

        loop {
            let next_item = if let Some(deadline) = close_deadline.as_mut() {
                tokio::select! {
                    item = rx.recv() => item,
                    _ = deadline.as_mut() => {
                        sink.io().close();
                        break;
                    }
                }
            } else if let Some(rx_close) = close_rx.as_mut() {
                tokio::select! {
                    item = rx.recv() => item,
                    res = rx_close => {
                        close_rx = None;
                        if res.is_ok() {
                            close_deadline = Some(Box::pin(tokio::time::sleep(
                                Duration::from_millis(WS_CLOSE_HANDSHAKE_TIMEOUT_MS),
                            )));
                            continue;
                        }
                        // Writer exited without sending an explicit close frame (e.g. handles dropped).
                        break;
                    }
                    _ = in_tx.closed(), if !state.is_closed() => {
                        break;
                    }
                }
            } else {
                tokio::select! {
                    item = rx.recv() => item,
                    _ = in_tx.closed(), if !state.is_closed() => {
                        break;
                    }
                }
            };

            let Some(item) = next_item else {
                break;
            };

            match item {
                Ok(Frame::Text(b)) => match std::str::from_utf8(&b) {
                    Ok(text) => {
                        if in_tx
                            .send(Ok(WsMessage::Text(text.to_owned())))
                            .await
                            .is_err()
                            && !state.is_closed()
                        {
                            break;
                        }
                    }
                    Err(_) => {
                        let reason = "invalid UTF-8 in WebSocket text frame";
                        if !state.closed.swap(true, Ordering::SeqCst) {
                            *lock(&state.close_info) = Some((1007, reason.to_owned()));
                        }
                        let _ = sink
                            .send(Message::Close(Some(CloseReason {
                                code: CloseCode::from(1007),
                                description: Some(reason.to_owned()),
                            })))
                            .await;
                        sink.io().close();
                        let _ = in_tx
                            .send(Err(HttpError::network(
                                "GET",
                                url.as_str(),
                                Some(Arc::new(io::Error::new(io::ErrorKind::InvalidData, reason))),
                            )))
                            .await;
                        break;
                    }
                },
                Ok(Frame::Binary(b)) => {
                    if in_tx.send(Ok(WsMessage::Binary(b.to_vec()))).await.is_err()
                        && !state.is_closed()
                    {
                        break;
                    }
                }
                Ok(Frame::Ping(b)) => {
                    // `WsConnection::receiver()` delegates to `WsConnection::start()`, which
                    // automatically replies with a single matching `Message::Pong` via
                    // `Codec::auto_reply()`. Forward `WsMessage::Ping` to callers without
                    // sending a duplicate Pong.
                    if in_tx.send(Ok(WsMessage::Ping(b.to_vec()))).await.is_err()
                        && !state.is_closed()
                    {
                        break;
                    }
                }
                Ok(Frame::Pong(b)) => {
                    if in_tx.send(Ok(WsMessage::Pong(b.to_vec()))).await.is_err()
                        && !state.is_closed()
                    {
                        break;
                    }
                }
                Ok(Frame::Close(reason)) => {
                    // `WsConnection::receiver()` already echoes a single `Message::Close`
                    // (matching the peer's close code) when the peer initiates closing, and
                    // suppresses the echo once this client has already sent a Close frame.
                    let (code, desc) = match reason {
                        Some(r) => (u16::from(r.code), r.description.unwrap_or_default()),
                        None => (1000, String::new()),
                    };
                    if !state.closed.swap(true, Ordering::SeqCst) {
                        *lock(&state.close_info) = Some((code, desc.clone()));
                    }
                    let _ = in_tx
                        .send(Ok(WsMessage::Close { code, reason: desc }))
                        .await;
                    break;
                }
                Ok(Frame::Continuation(cont)) => match reassembler.push(cont) {
                    Ok(Some(msg)) => {
                        if in_tx.send(Ok(msg)).await.is_err() && !state.is_closed() {
                            break;
                        }
                    }
                    Ok(None) => {}
                    Err(msg) => {
                        let is_size_limit = msg.contains("exceeds maximum size");
                        if is_size_limit {
                            if !state.closed.swap(true, Ordering::SeqCst) {
                                *lock(&state.close_info) =
                                    Some((1009, "Message too big".to_owned()));
                            }
                            let _ = sink
                                .send(Message::Close(Some(CloseReason {
                                    code: CloseCode::Size,
                                    description: Some("Message too big".to_owned()),
                                })))
                                .await;
                        } else {
                            state.closed.store(true, Ordering::SeqCst);
                        }
                        sink.io().close();
                        let _ = in_tx
                            .send(Err(HttpError::network(
                                "GET",
                                url.as_str(),
                                Some(Arc::new(io::Error::new(io::ErrorKind::InvalidData, msg))),
                            )))
                            .await;
                        break;
                    }
                },
                Err(WsError::Protocol(ProtocolError::Overflow)) => {
                    if !state.closed.swap(true, Ordering::SeqCst) {
                        *lock(&state.close_info) = Some((1009, "Message too big".to_owned()));
                    }
                    let _ = sink
                        .send(Message::Close(Some(CloseReason {
                            code: CloseCode::Size,
                            description: Some("Message too big".to_owned()),
                        })))
                        .await;
                    sink.io().close();
                    let _ = in_tx
                        .send(Err(HttpError::network(
                            "GET",
                            url.as_str(),
                            Some(Arc::new(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "Message too big",
                            ))),
                        )))
                        .await;
                    break;
                }
                Err(err) => {
                    state.closed.store(true, Ordering::SeqCst);
                    sink.io().close();
                    let _ = in_tx
                        .send(Err(HttpError::network(
                            "GET",
                            url.as_str(),
                            Some(Arc::new(io::Error::other(err.to_string()))),
                        )))
                        .await;
                    break;
                }
            }
        }
        sink.io().close();
        state.closed.store(true, Ordering::SeqCst);
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::body::RequestBody;
        use crate::config::RedirectMode;
        use crate::error::HttpErrorCode;

        #[test]
        fn ws_continuation_reassembler_handles_text_binary_utf8_and_caps() {
            // Valid text split across multi-byte UTF-8 boundary ("héllo 🚀").
            let text = "héllo 🚀";
            let bytes = text.as_bytes();
            let mut r = WsContinuationReassembler::new(64);
            assert_eq!(
                r.push(WsContinuationItem::FirstText(
                    ntex::util::Bytes::copy_from_slice(&bytes[..2])
                ))
                .unwrap(),
                None
            );
            assert_eq!(
                r.push(WsContinuationItem::Continue(
                    ntex::util::Bytes::copy_from_slice(&bytes[2..7])
                ))
                .unwrap(),
                None
            );
            assert_eq!(
                r.push(WsContinuationItem::Last(
                    ntex::util::Bytes::copy_from_slice(&bytes[7..])
                ))
                .unwrap(),
                Some(WsMessage::Text(text.to_owned()))
            );

            // Valid binary across 3 fragments.
            assert_eq!(
                r.push(WsContinuationItem::FirstBinary(
                    ntex::util::Bytes::from_static(&[1, 2])
                ))
                .unwrap(),
                None
            );
            assert_eq!(
                r.push(WsContinuationItem::Continue(
                    ntex::util::Bytes::from_static(&[3, 4])
                ))
                .unwrap(),
                None
            );
            assert_eq!(
                r.push(WsContinuationItem::Last(ntex::util::Bytes::from_static(&[
                    5, 6
                ])))
                .unwrap(),
                Some(WsMessage::Binary(vec![1, 2, 3, 4, 5, 6]))
            );

            // Unexpected Continue / Last without First fails cleanly.
            assert!(
                r.push(WsContinuationItem::Continue(
                    ntex::util::Bytes::from_static(b"x")
                ))
                .is_err()
            );
            assert!(
                r.push(WsContinuationItem::Last(ntex::util::Bytes::from_static(
                    b"x"
                )))
                .is_err()
            );

            // Nested First while active fails cleanly and resets state.
            assert_eq!(
                r.push(WsContinuationItem::FirstText(
                    ntex::util::Bytes::from_static(b"a")
                ))
                .unwrap(),
                None
            );
            assert!(
                r.push(WsContinuationItem::FirstBinary(
                    ntex::util::Bytes::from_static(b"b")
                ))
                .is_err()
            );

            // Invalid UTF-8 in fragmented text fails cleanly.
            assert_eq!(
                r.push(WsContinuationItem::FirstText(
                    ntex::util::Bytes::from_static(&[0xff])
                ))
                .unwrap(),
                None
            );
            assert!(
                r.push(WsContinuationItem::Last(ntex::util::Bytes::from_static(&[
                    0xfe
                ])))
                .is_err()
            );

            // Strict size cap enforced across fragments.
            let mut capped = WsContinuationReassembler::new(8);
            assert_eq!(
                capped
                    .push(WsContinuationItem::FirstBinary(
                        ntex::util::Bytes::from_static(b"1234")
                    ))
                    .unwrap(),
                None
            );
            assert_eq!(
                capped
                    .push(WsContinuationItem::Continue(
                        ntex::util::Bytes::from_static(b"5678")
                    ))
                    .unwrap(),
                None
            );
            let err = capped
                .push(WsContinuationItem::Last(ntex::util::Bytes::from_static(
                    b"9",
                )))
                .unwrap_err();
            assert!(
                err.contains("exceeds maximum size"),
                "unexpected err: {err}"
            );
        }

        #[test]
        fn worker_pool_clamps_counts_and_closes_cleanly() {
            let t0 = NtexHttpTransport::with_workers(0);
            assert_eq!(t0.worker_count(), MIN_WORKERS);
            t0.close();
            assert!(lock(&t0.threads).is_empty());

            let t4 = NtexHttpTransport::with_workers(4);
            assert_eq!(t4.worker_count(), 4);
            // Round-robin counter advances O(1) mod workers.len().
            let mut seen = Vec::new();
            for _ in 0..8 {
                let idx = t4.next_worker.fetch_add(1, Ordering::Relaxed) % t4.workers.len();
                seen.push(idx);
            }
            assert_eq!(seen, vec![0, 1, 2, 3, 0, 1, 2, 3]);
            t4.close();
            assert!(lock(&t4.threads).is_empty());
            // Idempotent close
            t4.close();

            let tmax = NtexHttpTransport::with_workers(64);
            assert_eq!(tmax.worker_count(), MAX_WORKERS);
            tmax.close();
            assert!(lock(&tmax.threads).is_empty());
        }

        #[tokio::test]
        async fn fetch_after_close_returns_network_error_without_panicking() {
            let transport = NtexHttpTransport::with_workers(2);
            transport.close();
            let err = transport
                .fetch(
                    Url::parse("http://127.0.0.1:1/closed").unwrap(),
                    FetchInit {
                        method: "GET".to_owned(),
                        headers: HttpHeaders::new(),
                        body: RequestBody::Empty,
                        keep_alive: None,
                        redirect: RedirectMode::Manual,
                        max_redirects: None,
                        connect_timeout: None,
                        headers_timeout: None,
                        body_timeout: None,
                        signal: None,
                        proxy: None,
                    },
                    None,
                )
                .await
                .unwrap_err();
            assert_eq!(err.code(), Some(HttpErrorCode::NetworkError));
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub use native::NtexHttpTransport;

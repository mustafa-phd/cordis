//! `HttpTransport` trait, `WasmStubTransport`, and native `NtexHttpTransport` (`httparse` forward proxy + WebSocket).

use std::future::Future;
use std::pin::Pin;
use url::Url;

use crate::body::HttpResponse;
use crate::config::HttpProxyScope;
use crate::types::{ClientWebSocket, FetchInit, HttpError, WebSocketInit};

macro_rules! fns { ($($it:item)*) => { $($it)* }; }

pub type FetchFuture = Pin<Box<dyn Future<Output = Result<HttpResponse, HttpError>> + Send>>;

pub trait HttpTransport: Send + Sync + 'static {
    fn fetch(&self, url: Url, init: FetchInit, scope: Option<HttpProxyScope>) -> FetchFuture;
    fn websocket(
        &self,
        url: Url,
        init: WebSocketInit,
        scope: Option<HttpProxyScope>,
    ) -> Result<ClientWebSocket, HttpError>;
    fn evict_proxy_scope(&self, _registration_id: u64, _scheme: Option<&str>) {}
    fn close(&self) {}
    fn close_async(&self) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        self.close();
        Box::pin(std::future::ready(()))
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct WasmStubTransport;
fns! {
    impl HttpTransport for WasmStubTransport {
        fn fetch(&self, url: Url, init: FetchInit, _: Option<HttpProxyScope>) -> FetchFuture { Box::pin(async move { Err(HttpError::network(init.method, url.as_str(), "unavailable on wasm32", None)) }) }
        fn websocket(&self, url: Url, _: WebSocketInit, _: Option<HttpProxyScope>) -> Result<ClientWebSocket, HttpError> { Err(HttpError::network("GET", url.as_str(), "unavailable on wasm32", None)) }
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use std::cell::RefCell;
    use std::future::Future;
    use std::io;
    use std::net::SocketAddr;
    use std::pin::Pin;
    use std::rc::Rc;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread::JoinHandle;
    use std::time::Duration;

    use futures_util::{StreamExt, future};
    use ntex::client::{Client, ClientConfig, error::ClientError};
    use ntex::connect::{Connect, ConnectError};
    use ntex::http::Method;
    use ntex::io::{Base, Io, IoConfig};
    use ntex::service::{Ctx, Service};
    use ntex::time::{Millis, timeout};
    use ntex::tls::rustls::TlsConnector;
    use ntex::util::{Bytes as NtexBytes, BytesMut};
    use ntex::ws::{
        CloseCode, CloseReason, Frame, Message, WsClient, WsClientConfig, WsConnection,
    };
    use ntex::{Error as NtexError, SharedCfg};
    use rustls::ClientConfig as RustlsClientConfig;
    use tokio::sync::{mpsc, oneshot, watch};
    use url::Url;

    use super::{FetchFuture, HttpTransport};
    use crate::LruCache;
    use crate::body::{BodyChunk, HttpResponse, RequestBody};
    use crate::config::{
        HttpHeaders, HttpProxyScope, ProxyDescriptor, RedirectMode, is_valid_http_field_value,
        is_valid_http_token, sanitize_parsed_url,
    };
    use crate::proxy::{
        LruProxyPool, PROXY_DISPATCHER_CACHE_LIMIT, ProxyConnector, connect_tcp,
        parse_http_proxy_url, resolve_addrs, write_all,
    };
    use crate::ssrf::{
        HttpTlsConfig, SSRF_BLOCKED_PREFIX, SsrfDnsCache, build_rustls_client_config, is_blocked_ip,
    };
    use crate::types::{
        ClientWebSocket, FetchInit, HttpError, WebSocketInit, WsHandleBackend, WsMessage,
        WsOpenInfo, WsReadyFuture, WsRecvFuture,
    };

    fns! {
        fn net_err(m: &str, u: &str, r: impl Into<String>) -> HttpError { HttpError::network(m, u, r, None) }
        fn build_ntex_client<C: Service<SharedCfg, Connect<ntex::url::Url>, Res = Io<Base>, Error = NtexError<ConnectError>> + Clone + 'static>(conn: C, tls: &Arc<RustlsClientConfig>, tag: &'static str) -> Client {
            let cfg = SharedCfg::new(tag).add(ClientConfig::new().set_response_timeout(Millis::ZERO)).add(IoConfig::new().set_connect_timeout(Millis::ZERO)).build();
            Client::builder().connector(conn.clone()).tls_connector(TlsConnector::from(Arc::clone(tls)).connector(conn)).build(cfg)
        }
        fn validate_request_headers(headers: &HttpHeaders) -> Result<Vec<(String, String)>, HttpError> {
            headers.iter().map(|(k, v)| (is_valid_http_token(k) && is_valid_http_field_value(v) && (!k.eq_ignore_ascii_case("host") || (!v.is_empty() && !v.bytes().any(|b| b <= 0x20 || b"/?#@".contains(&b))))).then(|| (k.to_owned(), v.to_owned())).ok_or_else(|| HttpError::config_error(format!("invalid HTTP header '{k}'")))).collect()
        }
        fn collect_ntex_headers(map: &ntex::http::HeaderMap) -> HttpHeaders {
            let mut h = HttpHeaders::new();
            for (k, v) in map.iter() { if let Ok(val) = v.to_str() { h.append(k.as_str().to_owned(), val.to_owned()); } }
            h
        }
    }

    #[derive(Clone)]
    struct DirectConnector {
        dns_cache: SsrfDnsCache,
        pinned: Option<Vec<SocketAddr>>,
        block_private: bool,
        allow_loopback: bool,
    }
    impl Service<SharedCfg, Connect<ntex::url::Url>> for DirectConnector {
        type Res = Io<Base>;
        type Error = NtexError<ConnectError>;
        async fn call(
            &self,
            req: Connect<ntex::url::Url>,
            ctx: Ctx<'_, Self, SharedCfg>,
        ) -> Result<Self::Res, Self::Error> {
            let io_e = |e: io::Error| NtexError::from(ConnectError::Io(e));
            let addrs = if let Some(p) = &self.pinned {
                p.clone()
            } else if self.block_private {
                self.dns_cache
                    .resolve_host_port_with_loopback(req.host(), req.port(), self.allow_loopback)
                    .await
                    .map_err(|e| {
                        io_e(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            format!("{SSRF_BLOCKED_PREFIX} {}", e.sanitized_reason()),
                        ))
                    })?
            } else {
                resolve_addrs(req.host(), req.port()).await.map_err(io_e)?
            };
            let mut last = None;
            for addr in addrs {
                match ntex::rt::tcp_connect(addr, ctx.st().clone()).await {
                    Ok(io) => return Ok(io),
                    Err(e) => last = Some(e),
                }
            }
            Err(io_e(last.unwrap_or_else(|| {
                io::Error::new(io::ErrorKind::AddrNotAvailable, "no addresses")
            })))
        }
    }

    #[derive(Clone)]
    struct TlsPair {
        http: Arc<RustlsClientConfig>,
        ws: Arc<RustlsClientConfig>,
    }
    impl TlsPair {
        fn build(tls: &HttpTlsConfig) -> Result<Self, HttpError> {
            Ok(Self {
                http: build_rustls_client_config(tls, vec![b"h2".to_vec(), b"http/1.1".to_vec()])?,
                ws: build_rustls_client_config(tls, vec![b"http/1.1".to_vec()])?,
            })
        }
    }

    enum WorkerCmd {
        Fetch(
            Url,
            FetchInit,
            Option<HttpProxyScope>,
            Arc<RustlsClientConfig>,
            Option<[u8; 32]>,
            oneshot::Sender<Result<HttpResponse, HttpError>>,
        ),
        WebSocket(
            Url,
            WebSocketInit,
            Arc<RustlsClientConfig>,
            mpsc::UnboundedReceiver<WsOutCmd>,
            mpsc::Sender<Result<WsMessage, HttpError>>,
            Arc<WsSharedState>,
        ),
        EvictScope(u64, Option<String>),
        Shutdown,
    }
    enum WsOutCmd {
        Send(WsMessage),
        Close(u16, String),
    }

    struct WsSharedState {
        closed: AtomicBool,
        close_info: Mutex<Option<(u16, String)>>,
        ready_tx: watch::Sender<Option<Result<WsOpenInfo, HttpError>>>,
        ready_rx: watch::Receiver<Option<Result<WsOpenInfo, HttpError>>>,
    }
    impl WsSharedState {
        fns! {
            fn new() -> Self { let (ready_tx, ready_rx) = watch::channel(None); Self { closed: AtomicBool::new(false), close_info: Mutex::new(None), ready_tx, ready_rx } }
            fn resolve_ready(&self, res: Result<WsOpenInfo, HttpError>) { let _ = self.ready_tx.send_if_modified(|c| c.is_none() && { *c = Some(res); true }); }
            fn mark_closed(&self, code: u16, reason: String) { self.closed.store(true, Ordering::SeqCst); if let Ok(mut g) = self.close_info.lock() && g.is_none() { *g = Some((code, reason)); } }
        }
    }

    struct NtexWsHandle {
        out_tx: mpsc::UnboundedSender<WsOutCmd>,
        in_rx: Arc<tokio::sync::Mutex<mpsc::Receiver<Result<WsMessage, HttpError>>>>,
        state: Arc<WsSharedState>,
    }
    fns! {
        impl WsHandleBackend for NtexWsHandle {
            fn send(&self, msg: WsMessage) -> Result<(), HttpError> { self.out_tx.send(WsOutCmd::Send(msg)).map_err(|_| net_err("GET", "ws", "WebSocket closed")) }
            fn close(&self, code: u16, reason: &str) { self.state.mark_closed(code, reason.to_owned()); let _ = self.out_tx.send(WsOutCmd::Close(code, reason.to_owned())); }
            fn is_closed(&self) -> bool { self.state.closed.load(Ordering::SeqCst) }
            fn close_info(&self) -> Option<(u16, String)> { self.state.close_info.lock().ok().and_then(|g| g.clone()) }
            fn recv_box(&self) -> WsRecvFuture { let rx = Arc::clone(&self.in_rx); Box::pin(async move { rx.lock().await.recv().await }) }
            fn ready_box(&self) -> WsReadyFuture {
                let mut rx = self.state.ready_rx.clone();
                Box::pin(async move {
                    loop {
                        if let Some(res) = rx.borrow().clone() { return res; }
                        if rx.changed().await.is_err() { return Err(net_err("GET", "ws", "handshake cancelled")); }
                    }
                })
            }
        }
    }

    pub struct NtexHttpTransport {
        workers: Vec<mpsc::UnboundedSender<WorkerCmd>>,
        handles: Mutex<Vec<JoinHandle<()>>>,
        next_worker: AtomicUsize,
        closed: AtomicBool,
        default_tls: TlsPair,
        default_tls_digest: [u8; 32],
        tls_cache: Mutex<LruCache<[u8; 32], TlsPair>>,
        tls_builds: AtomicU64,
        tls_hits: AtomicU64,
    }
    impl Default for NtexHttpTransport {
        fn default() -> Self {
            Self::new()
        }
    }
    macro_rules! transport_api {
        (ctors: [$($cf:ident ($($ca:ident : $ct:ty),*) -> $cr:ty : $cb:expr),*]; get: [$($f:ident (&$s:ident) -> $t:ty : $body:expr),*]) => {
            $(pub fn $cf($($ca: $ct),*) -> $cr { $cb })*
            $(pub fn $f(&$s) -> $t { $body })*
        };
    }
    impl NtexHttpTransport {
        transport_api!(
            ctors: [
                new() -> Self : Self::with_workers_and_proxy_cache_limit(2, PROXY_DISPATCHER_CACHE_LIMIT),
                with_tls_config(tls: HttpTlsConfig) -> Result<Self, HttpError> : Self::with_workers_proxy_cache_and_tls(2, PROXY_DISPATCHER_CACHE_LIMIT, tls),
                with_proxy_cache_limit(max: usize) -> Self : Self::with_workers_and_proxy_cache_limit(2, max),
                with_workers(w: usize) -> Self : Self::with_workers_and_proxy_cache_limit(w, PROXY_DISPATCHER_CACHE_LIMIT),
                with_workers_and_proxy_cache_limit(w: usize, max: usize) -> Self : Self::with_workers_proxy_cache_and_tls(w, max, HttpTlsConfig::default()).expect("default TLS")
            ];
            get: [
                tls_client_config(&self) -> &Arc<RustlsClientConfig> : &self.default_tls.http,
                worker_count(&self) -> usize : self.workers.len(),
                thread_count(&self) -> usize : self.workers.len(),
                is_closed(&self) -> bool : self.closed.load(Ordering::Acquire),
                next_worker_slot(&self) -> usize : self.next_worker.fetch_add(1, Ordering::Relaxed) % self.workers.len(),
                tls_cache_len(&self) -> usize : self.tls_cache.lock().map_or(0, |g| g.len()),
                tls_cache_builds(&self) -> u64 : self.tls_builds.load(Ordering::Relaxed),
                tls_cache_hits(&self) -> u64 : self.tls_hits.load(Ordering::Relaxed)
            ]
        );
        pub fn with_workers_proxy_cache_and_tls(
            w: usize,
            max: usize,
            tls: HttpTlsConfig,
        ) -> Result<Self, HttpError> {
            let default_tls_digest = tls.digest();
            let default_tls = TlsPair::build(&tls)?;
            let (dns_cache, count) = (SsrfDnsCache::new(), w.max(1));
            let (mut workers, mut handles) = (Vec::with_capacity(count), Vec::with_capacity(count));
            for i in 0..count {
                let (tx, rx) = mpsc::unbounded_channel();
                let (wtls, wdns) = (Arc::clone(&default_tls.http), dns_cache.clone());
                let h = std::thread::Builder::new()
                    .name(format!("cordis-http-{i}"))
                    .spawn(move || run_worker(rx, max, wtls, wdns))
                    .map_err(|e| HttpError::config_error(format!("spawn worker: {e}")))?;
                workers.push(tx);
                handles.push(h);
            }
            Ok(Self {
                workers,
                handles: Mutex::new(handles),
                next_worker: AtomicUsize::new(0),
                closed: AtomicBool::new(false),
                default_tls,
                default_tls_digest,
                tls_cache: Mutex::new(LruCache::with_capacity(32)),
                tls_builds: AtomicU64::new(0),
                tls_hits: AtomicU64::new(0),
            })
        }
        fns! {
            fn initiate_shutdown(&self) -> Vec<JoinHandle<()>> { if !self.closed.swap(true, Ordering::AcqRel) { for tx in &self.workers { let _ = tx.send(WorkerCmd::Shutdown); } } self.handles.lock().map_or_default(|mut g| std::mem::take(&mut *g)) }
            fn resolve_tls(&self, cfg: Option<&HttpTlsConfig>) -> Result<(TlsPair, Option<[u8; 32]>), HttpError> {
                let Some(cfg) = cfg else { return Ok((self.default_tls.clone(), None)) };
                let dig = cfg.digest();
                if dig == self.default_tls_digest { return Ok((self.default_tls.clone(), None)); }
                if let Ok(mut g) = self.tls_cache.lock() && let Some(hit) = g.get(&dig) { self.tls_hits.fetch_add(1, Ordering::Relaxed); return Ok((hit.clone(), Some(dig))); }
                let pair = TlsPair::build(cfg)?;
                self.tls_builds.fetch_add(1, Ordering::Relaxed);
                if let Ok(mut g) = self.tls_cache.lock() { g.insert(dig, pair.clone()); }
                Ok((pair, Some(dig)))
            }
        }
        pub fn open_websocket(
            &self,
            url: Url,
            init: WebSocketInit,
            _: Option<HttpProxyScope>,
        ) -> Result<ClientWebSocket, HttpError> {
            if self.is_closed() {
                return Err(net_err("GET", url.as_str(), "transport closed"));
            }
            let (out_tx, out_rx) = mpsc::unbounded_channel();
            let (in_tx, in_rx) = mpsc::channel(init.channel_capacity.unwrap_or(128));
            let state = Arc::new(WsSharedState::new());
            let tls_pair = match self.resolve_tls(init.tls.as_deref()) {
                Ok((p, _)) => p,
                Err(e) => {
                    state.resolve_ready(Err(e.clone()));
                    let _ = in_tx.try_send(Err(e));
                    return Ok(ClientWebSocket::from_backend(Arc::new(NtexWsHandle {
                        out_tx,
                        in_rx: Arc::new(tokio::sync::Mutex::new(in_rx)),
                        state,
                    })));
                }
            };
            self.workers[self.next_worker_slot()]
                .send(WorkerCmd::WebSocket(
                    url,
                    init,
                    tls_pair.ws,
                    out_rx,
                    in_tx,
                    Arc::clone(&state),
                ))
                .map_err(|_| net_err("GET", "ws", "worker unavailable"))?;
            Ok(ClientWebSocket::from_backend(Arc::new(NtexWsHandle {
                out_tx,
                in_rx: Arc::new(tokio::sync::Mutex::new(in_rx)),
                state,
            })))
        }
    }
    fns! {
        impl Drop for NtexHttpTransport { fn drop(&mut self) { let hs = self.initiate_shutdown(); if hs.is_empty() { return; }
        if let Ok(rt) = tokio::runtime::Handle::try_current() { rt.spawn_blocking(move || { for h in hs { let _ = h.join(); } }); } else { for h in hs { let _ = h.join(); } } } }
        impl HttpTransport for NtexHttpTransport {
            fn fetch(&self, url: Url, init: FetchInit, scope: Option<HttpProxyScope>) -> FetchFuture {
                if self.is_closed() { return Box::pin(async move { Err(net_err(&init.method, url.as_str(), "transport closed")) }); }
                let (tls, dig) = match self.resolve_tls(init.tls.as_deref()) { Ok(v) => v, Err(e) => return Box::pin(async move { Err(e) }) };
                let (tx, rx) = oneshot::channel();
                let ok = self.workers[self.next_worker_slot()].send(WorkerCmd::Fetch(url.clone(), init, scope, tls.http, dig, tx)).is_ok();
                Box::pin(async move { if !ok { return Err(net_err("GET", url.as_str(), "worker unavailable")); } rx.await.unwrap_or_else(|_| Err(net_err("GET", url.as_str(), "worker dropped reply"))) })
            }
            fn websocket(&self, url: Url, init: WebSocketInit, scope: Option<HttpProxyScope>) -> Result<ClientWebSocket, HttpError> { self.open_websocket(url, init, scope) }
            fn evict_proxy_scope(&self, id: u64, scheme: Option<&str>) { for tx in &self.workers { let _ = tx.send(WorkerCmd::EvictScope(id, scheme.map(str::to_owned))); } }
            fn close(&self) { for h in self.initiate_shutdown() { let _ = h.join(); } }
            fn close_async(&self) -> Pin<Box<dyn Future<Output = ()> + Send>> { let handles = self.initiate_shutdown(); Box::pin(async move { let _ = tokio::task::spawn_blocking(move || { for h in handles { let _ = h.join(); } }).await; }) }
        }
    }

    fn run_worker(
        mut rx: mpsc::UnboundedReceiver<WorkerCmd>,
        max_proxy: usize,
        default_tls: Arc<RustlsClientConfig>,
        dns: SsrfDnsCache,
    ) {
        ntex::rt::System::new("cordis-http", ntex::rt::DefaultRuntime).block_on(async move {
            let direct = build_ntex_client(
                DirectConnector {
                    dns_cache: dns.clone(),
                    pinned: None,
                    block_private: false,
                    allow_loopback: false,
                },
                &default_tls,
                "cordis-http-direct",
            );
            let pool = Rc::new(RefCell::new(LruProxyPool::<Client>::with_capacity(
                max_proxy,
            )));
            let pinned_pool = Rc::new(RefCell::new(
                LruCache::<PinnedDirectKey, Client>::with_capacity(max_proxy.max(1)),
            ));
            while let Some(cmd) = rx.recv().await {
                match cmd {
                    WorkerCmd::Fetch(url, init, scope, tls, dig, reply) => {
                        let (d, p, pp, dns) = (
                            direct.clone(),
                            Rc::clone(&pool),
                            Rc::clone(&pinned_pool),
                            dns.clone(),
                        );
                        ntex::rt::spawn(async move {
                            let _ = reply.send(
                                execute_fetch(d, p, pp, dns, url, init, scope, tls, dig).await,
                            );
                        });
                    }
                    WorkerCmd::WebSocket(url, init, tls, out_rx, in_tx, state) => {
                        let dns = dns.clone();
                        ntex::rt::spawn(async move {
                            execute_websocket(url, init, tls, dns, out_rx, in_tx, state).await;
                        });
                    }
                    WorkerCmd::EvictScope(id, sc) => {
                        pool.borrow_mut().evict_scope(id, sc.as_deref());
                    }
                    WorkerCmd::Shutdown => {
                        pool.borrow_mut().drain_all();
                        pinned_pool.borrow_mut().drain_all();
                        break;
                    }
                }
            }
        });
    }

    #[derive(Debug, Clone, PartialEq, Eq, Hash)]
    struct PinnedDirectKey {
        host: String,
        port: u16,
        addrs: Vec<SocketAddr>,
        block_private: bool,
        allow_loopback: bool,
        tls_digest: Option<[u8; 32]>,
    }

    async fn validate_ssrf_target(
        dns: &SsrfDnsCache,
        url: &Url,
        pinned: Option<&[SocketAddr]>,
        block_private: bool,
        allow_loopback: bool,
    ) -> Result<Option<Vec<SocketAddr>>, HttpError> {
        if !block_private {
            return Ok(pinned.map(<[SocketAddr]>::to_vec));
        }
        if let Some(addrs) = pinned {
            if addrs.is_empty() {
                return Err(HttpError::config_error(format!(
                    "{SSRF_BLOCKED_PREFIX} empty pinned address list"
                )));
            }
            for sa in addrs {
                if is_blocked_ip(sa.ip(), allow_loopback) {
                    return Err(HttpError::config_error(format!(
                        "{SSRF_BLOCKED_PREFIX} target resolves to a blocked IP address"
                    )));
                }
            }
            return Ok(Some(addrs.to_vec()));
        }
        let host = url.host_str().ok_or_else(|| {
            HttpError::config_error(format!("{SSRF_BLOCKED_PREFIX} missing target host"))
        })?;
        let port = url.port_or_known_default().unwrap_or(80);
        let addrs = dns
            .resolve_host_port_with_loopback(host, port, allow_loopback)
            .await
            .map_err(|e| {
                HttpError::config_error(format!("{SSRF_BLOCKED_PREFIX} {}", e.sanitized_reason()))
            })?;
        Ok(Some(addrs))
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_fetch(
        direct: Client,
        pool: Rc<RefCell<LruProxyPool<Client>>>,
        pinned_pool: Rc<RefCell<LruCache<PinnedDirectKey, Client>>>,
        dns: SsrfDnsCache,
        url: Url,
        init: FetchInit,
        scope: Option<HttpProxyScope>,
        tls: Arc<RustlsClientConfig>,
        dig: Option<[u8; 32]>,
    ) -> Result<HttpResponse, HttpError> {
        let url_str = sanitize_parsed_url(&url);
        if let Some(sig) = &init.signal
            && sig.is_aborted()
        {
            return Err(HttpError::aborted(
                sig.reason().unwrap_or_else(|| "request aborted".into()),
            ));
        }
        let resolved_pinned = validate_ssrf_target(
            &dns,
            &url,
            init.pinned_addrs.as_deref(),
            init.block_private_ips,
            init.allow_loopback,
        )
        .await?;
        if url.scheme() == "http"
            && let Some(ProxyDescriptor::Http { url: pu }) = init.proxy.clone()
        {
            return execute_http_forward_proxy(&url, &pu, init, resolved_pinned).await;
        }
        let validated = validate_request_headers(&init.headers)?;
        let method = Method::from_bytes(init.method.as_bytes()).map_err(|_| {
            HttpError::config_error(format!("invalid HTTP method: {}", init.method))
        })?;
        let client = select_client(
            &direct,
            &pool,
            &pinned_pool,
            &dns,
            &url,
            &init,
            resolved_pinned.as_deref(),
            scope.as_ref(),
            &tls,
            dig,
        )?;
        let mut req = client.request(method, url.as_str());
        for (k, v) in &validated {
            req = req.header(k.as_str(), v.as_str());
        }
        if init.keep_alive == Some(false)
            && !validated
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("connection"))
        {
            req = req.header("connection", "close");
        }
        let ct_dur = init
            .connect_timeout
            .filter(|&ms| ms > 0)
            .map(Duration::from_millis);
        let req_timeout = init
            .headers_timeout
            .or(init.connect_timeout)
            .filter(|&ms| ms > 0);
        let send_fut = WithConnectTimeout {
            ct: ct_dur,
            fut: Box::pin(async {
                match &init.body {
                    RequestBody::Empty => req.send().await,
                    RequestBody::Bytes { data, .. } => {
                        req.send_body(NtexBytes::copy_from_slice(data)).await
                    }
                    RequestBody::Stream { .. } => {
                        let s = init.body.take_chunk_stream().ok_or(ClientError::Timeout)?;
                        req.send_stream(s.map(|r| {
                            r.map(BodyChunk::into_ntex_bytes)
                                .map_err(|e| io::Error::other(e.to_string()))
                        }))
                        .await
                    }
                }
            }),
        };
        let mut resp = run_with_timeout_and_abort(
            send_fut,
            req_timeout,
            init.signal.as_ref(),
            &init.method,
            &url_str,
        )
        .await?
        .map_err(|e| match &*e {
            ClientError::Timeout => {
                HttpError::timeout(&init.method, &url_str, req_timeout.unwrap_or(0))
            }
            other if format!("{other:?}").contains("TimedOut") => {
                HttpError::timeout(&init.method, &url_str, init.connect_timeout.unwrap_or(0))
            }
            other => net_err(&init.method, &url_str, other.to_string()),
        })?;
        let (status, status_text, resp_headers) = (
            resp.status().as_u16(),
            resp.status().canonical_reason().unwrap_or("").to_owned(),
            collect_ntex_headers(resp.headers()),
        );
        if init.redirect == RedirectMode::Follow
            && matches!(status, 301 | 302 | 303 | 307 | 308)
            && let Some(loc) = resp_headers.get("location")
            && let Ok(next_url) = url.join(loc)
            && !matches!(next_url.scheme(), "http" | "https")
        {
            return Err(HttpError::redirect_error(
                &init.method,
                &url_str,
                format!("unsupported redirect scheme '{}'", next_url.scheme()),
            ));
        }
        let decl_len = resp_headers
            .get("content-length")
            .and_then(|v| v.trim().parse::<u64>().ok());
        let (tx, rx) = mpsc::channel::<Result<BodyChunk, HttpError>>(32);
        let (bt, sig, m_o, u_o) = (
            init.body_timeout.filter(|&ms| ms > 0),
            init.signal.clone(),
            init.method.clone(),
            url_str.clone(),
        );
        ntex::rt::spawn(async move {
            loop {
                match run_with_timeout_and_abort(resp.next(), bt, sig.as_ref(), &m_o, &u_o).await {
                    Ok(Some(Ok(b))) => {
                        if !b.is_empty() && tx.send(Ok(BodyChunk::Ntex(b))).await.is_err() {
                            break;
                        }
                    }
                    Ok(Some(Err(e))) => {
                        let _ = tx.send(Err(net_err(&m_o, &u_o, e.to_string()))).await;
                        break;
                    }
                    Ok(None) => break,
                    Err(e) => {
                        let _ = tx.send(Err(e)).await;
                        break;
                    }
                }
            }
        });
        let stream =
            futures_util::stream::unfold(
                rx,
                |mut rx| async move { rx.recv().await.map(|i| (i, rx)) },
            );
        let mut out = HttpResponse::streaming_ntex(status, status_text, stream)
            .with_url(url_str)
            .with_headers(resp_headers);
        out.body.set_declared_content_length(decl_len);
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    fn select_client(
        direct: &Client,
        pool: &Rc<RefCell<LruProxyPool<Client>>>,
        pinned_pool: &Rc<RefCell<LruCache<PinnedDirectKey, Client>>>,
        dns: &SsrfDnsCache,
        url: &Url,
        init: &FetchInit,
        resolved_pinned: Option<&[SocketAddr]>,
        scope: Option<&HttpProxyScope>,
        tls: &Arc<RustlsClientConfig>,
        dig: Option<[u8; 32]>,
    ) -> Result<Client, HttpError> {
        let proxy = init.proxy.as_ref().unwrap_or(&ProxyDescriptor::Direct);
        let dur = init
            .connect_timeout
            .filter(|&m| m > 0)
            .map(Duration::from_millis);
        if matches!(proxy, ProxyDescriptor::Direct) {
            if resolved_pinned.is_none() && !init.block_private_ips {
                if dig.is_none() {
                    return Ok(direct.clone());
                }
                return pool
                    .borrow_mut()
                    .get_or_insert_with_tls(
                        proxy,
                        None,
                        dig,
                        || {
                            Ok(build_ntex_client(
                                DirectConnector {
                                    dns_cache: dns.clone(),
                                    pinned: None,
                                    block_private: false,
                                    allow_loopback: init.allow_loopback,
                                },
                                tls,
                                "cordis-http-direct-tls",
                            ))
                        },
                        |_| {},
                    )
                    .cloned();
            }
            let pinned_vec = resolved_pinned.map(<[SocketAddr]>::to_vec);
            if init.keep_alive == Some(false) {
                return Ok(build_ntex_client(
                    DirectConnector {
                        dns_cache: dns.clone(),
                        pinned: pinned_vec,
                        block_private: init.block_private_ips,
                        allow_loopback: init.allow_loopback,
                    },
                    tls,
                    "cordis-http-direct-once",
                ));
            }
            let mut norm_addrs = pinned_vec.clone().unwrap_or_default();
            norm_addrs.sort_unstable();
            norm_addrs.dedup();
            let key = PinnedDirectKey {
                host: url.host_str().unwrap_or("").to_ascii_lowercase(),
                port: url.port_or_known_default().unwrap_or(80),
                addrs: norm_addrs,
                block_private: init.block_private_ips,
                allow_loopback: init.allow_loopback,
                tls_digest: dig,
            };
            let mut pp = pinned_pool.borrow_mut();
            if let Some(c) = pp.get(&key) {
                return Ok(c.clone());
            }
            let client = build_ntex_client(
                DirectConnector {
                    dns_cache: dns.clone(),
                    pinned: pinned_vec,
                    block_private: init.block_private_ips,
                    allow_loopback: init.allow_loopback,
                },
                tls,
                "cordis-http-direct-pinned",
            );
            pp.insert(key, client.clone());
            return Ok(client);
        }
        let pin_first = resolved_pinned.and_then(|a| a.first().copied());
        let mk_conn = || -> Result<ProxyConnector, HttpError> {
            Ok(match proxy {
                ProxyDescriptor::Http { url } => ProxyConnector::http_connect(url)
                    .map_err(|e| HttpError::config_error(e.to_string()))?,
                ProxyDescriptor::Socks(d) => ProxyConnector::socks(d.clone()),
                ProxyDescriptor::Direct => unreachable!(),
            }
            .with_timeout(dur)
            .with_pinned_target(pin_first))
        };
        if pin_first.is_some()
            || init.block_private_ips
            || (dur.is_some() && init.keep_alive == Some(false))
        {
            return Ok(build_ntex_client(mk_conn()?, tls, "cordis-http-proxy-once"));
        }
        pool.borrow_mut()
            .get_or_insert_with_tls(
                proxy,
                scope,
                dig,
                || Ok(build_ntex_client(mk_conn()?, tls, "cordis-http-proxy")),
                |_| {},
            )
            .cloned()
    }

    fns! { async fn execute_http_forward_proxy( target: &Url, proxy_url: &str, init: FetchInit, resolved_pinned: Option<Vec<SocketAddr>>, ) -> Result<HttpResponse, HttpError> { if !is_valid_http_token(&init.method) { return Err(HttpError::config_error(format!( "invalid HTTP method: {}", init.method ))); } let url_str = sanitize_parsed_url(target); let wire_target = if let Some(sa) = resolved_pinned.as_ref().and_then(|v| v.first()) { let mut u = target.clone(); let _ = u.set_ip_host(sa.ip()); let _ = u.set_port(Some(sa.port())); sanitize_parsed_url(&u) } else { url_str.clone() }; let ne = |msg: String| net_err(&init.method, &url_str, msg); let proxy = parse_http_proxy_url(proxy_url).map_err(|e| HttpError::config_error(e.to_string()))?; let validated = validate_request_headers(&init.headers)?; let is_stream = matches!(&init.body, RequestBody::Stream { .. }); let body_bytes = match &init.body { RequestBody::Bytes { data, .. } => data.to_vec(), _ => Vec::new(), }; let (ct_ms, ht_ms, bt_ms, sig) = ( init.connect_timeout.filter(|&m| m > 0), init.headers_timeout.filter(|&m| m > 0), init.body_timeout.filter(|&m| m > 0), init.signal.clone(), ); let io = run_with_timeout_and_abort( connect_tcp(&proxy.host, proxy.port, SharedCfg::default()), ct_ms, sig.as_ref(), &init.method, &url_str, ) .await? .map_err(|e| ne(e.to_string()))?; let mut req = format!("{} {} HTTP/1.1\r\n", init.method, wire_target); if !validated .iter() .any(|(k, _)| k.eq_ignore_ascii_case("host")) && let Some(h) = target.host_str() { match target.port() { Some(p) => req.push_str(&format!("Host: {h}:{p}\r\n")), None => req.push_str(&format!("Host: {h}\r\n")), } }
    if let Some(auth) = &proxy.authorization { req.push_str(&format!("Proxy-Authorization: {auth}\r\n")); } for (k, v) in &validated { if !k.eq_ignore_ascii_case("content-length") && !k.eq_ignore_ascii_case("transfer-encoding") && !k.eq_ignore_ascii_case("connection") && !k.eq_ignore_ascii_case("proxy-connection") { req.push_str(&format!("{k}: {v}\r\n")); } } if is_stream { req.push_str("Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"); write_all(&io, req.as_bytes()) .await .map_err(|e| ne(e.to_string()))?; let mut s = init .body .take_stream() .ok_or_else(|| HttpError::config_error("stream taken"))?; while let Some(c) = s.next().await { let bytes = c?; if !bytes.is_empty() { let mut frame = format!("{:x}\r\n", bytes.len()).into_bytes(); frame.extend_from_slice(&bytes); frame.extend_from_slice(b"\r\n"); write_all(&io, &frame).await.map_err(|e| ne(e.to_string()))?; } } write_all(&io, b"0\r\n\r\n") .await .map_err(|e| ne(e.to_string()))?; } else { if !body_bytes.is_empty() || matches!(init.method.as_str(), "POST" | "PUT" | "PATCH") { req.push_str(&format!("Content-Length: {}\r\n", body_bytes.len())); } req.push_str("Connection: close\r\n\r\n"); let mut wire = req.into_bytes(); wire.extend_from_slice(&body_bytes); write_all(&io, &wire).await.map_err(|e| ne(e.to_string()))?; } let mut raw = BytesMut::new(); let (status, status_text, resp_headers, head_len, decl_len, is_chunked) = loop { let head_slice = raw.windows(4).position(|w| w == b"\r\n\r\n").map_or(&raw[..], |p| &raw[..p + 4]); if head_slice.split(|&b| b == b'\n').any(|l| l.len() > 8192) { return Err(HttpError::decode_error("proxy response line exceeded 8 KiB")); } let mut headers = [httparse::EMPTY_HEADER; 128]; let mut parsed = httparse::Response::new(&mut headers); match parsed.parse(&raw) { Ok(httparse::Status::Complete(n)) => { if n > 64 * 1024 { return Err(HttpError::decode_error( "proxy response headers exceeded 64 KiB", )); } let (mut h, mut cls, mut has_te) = (HttpHeaders::new(), Vec::new(), false); for hdr in parsed.headers.iter() { let val = std::str::from_utf8(hdr.value) .map_err(|_| HttpError::decode_error("non-UTF8 proxy header"))? .trim(); if hdr.name.eq_ignore_ascii_case("content-length") { for p in val.split(',') { cls.push(p.trim()); } }
    if hdr.name.eq_ignore_ascii_case("transfer-encoding") { has_te = true; } h.append(hdr.name.to_owned(), val.to_owned()); } if (has_te && !cls.is_empty()) || (cls.len() > 1 && cls.windows(2).any(|w| w[0] != w[1])) { return Err(HttpError::decode_error("ambiguous proxy response framing")); } let decl = match cls.first() { Some(v) => Some( v.parse::<u64>() .map_err(|_| HttpError::decode_error("invalid Content-Length"))?, ), None => None, }; let chunked = h .get("transfer-encoding") .is_some_and(|v| v.to_ascii_lowercase().contains("chunked")); break ( parsed.code.unwrap_or(0), parsed.reason.unwrap_or("").to_owned(), h, n, decl, chunked, ); } Ok(httparse::Status::Partial) => { if raw.len() >= 64 * 1024 { return Err(HttpError::decode_error( "proxy response headers exceeded 64 KiB", )); } match run_with_timeout_and_abort( io.recv(&ntex::codec::BytesCodec), ht_ms, sig.as_ref(), &init.method, &url_str, ) .await? { Ok(Some(c)) if !c.is_empty() => raw.extend_from_slice(&c), _ => return Err(ne("proxy EOF".into())), } } Err(e) => { return Err(HttpError::decode_error(format!( "invalid proxy HTTP response: {e}" ))); } } }; if init.method.eq_ignore_ascii_case("HEAD") || matches!(status, 100..=199 | 204 | 304) || decl_len == Some(0) { let mut out = HttpResponse::new(status, status_text, bytes::Bytes::new()) .with_url(url_str) .with_headers(resp_headers); out.body.set_declared_content_length(decl_len); return Ok(out); } let leftover = BytesMut::from(&raw[head_len..]); let (tx, rx) = mpsc::channel::<Result<BodyChunk, HttpError>>(32); let (m_o, u_o) = (init.method.clone(), url_str.clone()); ntex::rt::spawn(async move { let mut buf = leftover; if is_chunked { loop { match httparse::parse_chunk_size(&buf) { Ok(httparse::Status::Complete((_, 0))) => break, Ok(httparse::Status::Complete((idx, sz))) => { let need = match (sz as usize).checked_add(idx + 2) { Some(v) => v, None => { let _ = tx.send(Err(HttpError::decode_error("chunk size overflow"))).await; break; } }; while buf.len() < need { match run_with_timeout_and_abort(io.recv(&ntex::codec::BytesCodec), bt_ms, sig.as_ref(), &m_o, &u_o).await { Ok(Ok(Some(c))) if !c.is_empty() => buf.extend_from_slice(&c), Ok(_) => { let _ = tx.send(Err(HttpError::decode_error("truncated chunk body"))).await; return; } Err(e) => { let _ = tx.send(Err(e)).await; return; } } } let _ = buf.split_to(idx); let chunk = buf.split_to(sz as usize); if &buf[..2] != b"\r\n" { let _ = tx.send(Err(HttpError::decode_error("invalid chunk CRLF"))).await; return; } let _ = buf.split_to(2); if !chunk.is_empty() && tx.send(Ok(BodyChunk::Ntex(chunk))).await.is_err() { return; } } Ok(httparse::Status::Partial) => { match run_with_timeout_and_abort(io.recv(&ntex::codec::BytesCodec), bt_ms, sig.as_ref(), &m_o, &u_o).await { Ok(Ok(Some(c))) if !c.is_empty() => buf.extend_from_slice(&c), Ok(_) => { let _ = tx.send(Err(HttpError::decode_error("truncated chunked response"))).await; return; } Err(e) => { let _ = tx.send(Err(e)).await; return; } } } Err(_) => { let _ = tx.send(Err(HttpError::decode_error("invalid chunk size"))).await; return; } } } } else if let Some(mut rem) = decl_len { if !buf.is_empty() { let take = (buf.len() as u64).min(rem) as usize; rem -= take as u64; if tx.send(Ok(BodyChunk::Ntex(buf.split_to(take)))).await.is_err() { return; } } while rem > 0 { match run_with_timeout_and_abort(io.recv(&ntex::codec::BytesCodec), bt_ms, sig.as_ref(), &m_o, &u_o).await { Ok(Ok(Some(c))) if !c.is_empty() => { let take = (c.len() as u64).min(rem) as usize; rem -= take as u64; if tx.send(Ok(BodyChunk::Ntex(c.slice(..take)))).await.is_err() { return; } } Ok(_) => { let _ = tx.send(Err(HttpError::decode_error("truncated proxy body"))).await; return; } Err(e) => { let _ = tx.send(Err(e)).await; return; } } } } else { if !buf.is_empty() && tx.send(Ok(BodyChunk::Ntex(buf.freeze()))).await.is_err() { return; } loop { match run_with_timeout_and_abort(io.recv(&ntex::codec::BytesCodec), bt_ms, sig.as_ref(), &m_o, &u_o).await { Ok(Ok(Some(c))) if !c.is_empty() => { if tx.send(Ok(BodyChunk::Ntex(c))).await.is_err() { return; } } Ok(_) => break, Err(e) => { let _ = tx.send(Err(e)).await; return; } } } } }); let stream = futures_util::stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|i| (i, rx)) }); let mut out = HttpResponse::streaming_ntex(status, status_text, stream) .with_url(url_str) .with_headers(resp_headers); out.body.set_declared_content_length(decl_len); Ok(out) } }

    struct WithConnectTimeout<F> {
        ct: Option<Duration>,
        fut: Pin<Box<F>>,
    }
    impl<F: Future> Future for WithConnectTimeout<F> {
        type Output = F::Output;
        fn poll(
            mut self: Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Self::Output> {
            let prev = crate::proxy::CONNECT_TIMEOUT_OVERRIDE.with(|c| c.replace(self.ct));
            let res = self.fut.as_mut().poll(cx);
            crate::proxy::CONNECT_TIMEOUT_OVERRIDE.with(|c| c.set(prev));
            res
        }
    }

    fns! {
        async fn run_with_timeout_and_abort<F: Future<Output = T>, T>(fut: F, timeout_ms: Option<u64>, sig: Option<&crate::types::AbortSignal>, m: &str, u: &str) -> Result<T, HttpError> {
            let timed = async { match timeout_ms { Some(ms) => timeout(Duration::from_millis(ms), fut).await.map_err(|_| HttpError::timeout(m, u, ms)), None => Ok(fut.await) } };
            if let Some(s) = sig {
                let ab = s.cancelled();
                futures_util::pin_mut!(timed, ab);
                match future::select(timed, ab).await { future::Either::Left((res, _)) => res, future::Either::Right((r, _)) => Err(HttpError::aborted(r)) }
            } else { timed.await }
        }
    }

    fns! { async fn open_ws_conn( url: &Url, url_str: &str, init: &WebSocketInit, ws_tls: Arc<RustlsClientConfig>, dns: SsrfDnsCache, ) -> Result<WsConnection<ntex::io::Sealed>, HttpError> { let resolved_pinned = validate_ssrf_target(&dns, url, init.pinned_addrs.as_deref(), init.block_private_ips, init.allow_loopback).await?; let pin_first = resolved_pinned.as_ref().and_then(|a| a.first().copied()); let is_tls = url.scheme().eq_ignore_ascii_case("wss"); let max_p = match init.max_payload { Some(0) => usize::MAX, Some(n) => n, None => 16 * 1024 * 1024, }; let mut ws_cfg = WsClientConfig::new() .set_max_frame_size(max_p) .set_max_message_size(max_p); for (k, v) in init.headers.iter() { let hn = ntex::http::header::HeaderName::try_from(k) .map_err(|_| HttpError::config_error("invalid WebSocket header"))?; let hv = ntex::http::header::HeaderValue::try_from(v) .map_err(|_| HttpError::config_error("invalid WebSocket header"))?; ws_cfg = ws_cfg .set_header(hn, hv) .map_err(|e| HttpError::config_error(e.to_string()))?; } if !init.protocols.is_empty() { ws_cfg = ws_cfg .set_protocols(init.protocols.iter().map(String::as_str)) .map_err(|e| HttpError::config_error(e.to_string()))?; } let cfg = SharedCfg::new("CORDIS-WS").add(ws_cfg).build(); macro_rules! dial_ws { ($conn:expr) => {{ let c = $conn; if is_tls { WsClient::new(url.as_str(), cfg) .connector(TlsConnector::from(ws_tls).connector(c)) .connect() .await .map(|w| w.seal()) } else { WsClient::new(url.as_str(), cfg) .connector(c) .connect() .await .map(|w| w.seal()) } }}; } let res = match &init.proxy { Some(ProxyDescriptor::Http { url: p }) => dial_ws!( ProxyConnector::http_connect(p) .map_err(|e| HttpError::config_error(e.to_string()))? .with_pinned_target(pin_first) ), Some(ProxyDescriptor::Socks(d)) => dial_ws!(ProxyConnector::socks(d.clone()).with_pinned_target(pin_first)), _ => dial_ws!(DirectConnector { dns_cache: dns, pinned: resolved_pinned, block_private: init.block_private_ips, allow_loopback: init.allow_loopback }), }; res.map_err(|e| net_err("GET", url_str, format!("{e:?}"))) } }

    fns! { async fn execute_websocket( url: Url, init: WebSocketInit, ws_tls: Arc<RustlsClientConfig>, dns: SsrfDnsCache, mut out_rx: mpsc::UnboundedReceiver<WsOutCmd>, in_tx: mpsc::Sender<Result<WsMessage, HttpError>>, state: Arc<WsSharedState>, ) { let url_str = sanitize_parsed_url(&url); let conn = match run_with_timeout_and_abort( open_ws_conn(&url, &url_str, &init, ws_tls, dns), init.timeout.filter(|&m| m > 0), None, "GET", &url_str, ) .await .and_then(|r| r) { Ok(c) => c, Err(e) => { state.mark_closed(1006, e.message().to_owned()); state.resolve_ready(Err(e.clone())); let _ = in_tx.send(Err(e)).await; return; } }; let headers = collect_ntex_headers(conn.response().headers()); state.resolve_ready(Ok(WsOpenInfo { protocol: headers.get("sec-websocket-protocol").map(str::to_owned), headers, })); let (sink, mut rx_stream, state_out) = (conn.sink(), conn.receiver(), Arc::clone(&state)); let (close_tx, mut close_rx) = tokio::sync::oneshot::channel::<bool>(); let sink_r = sink.clone(); ntex::rt::spawn(async move { let mut explicit = false; while let Some(cmd) = out_rx.recv().await { let msg = match cmd { WsOutCmd::Send(WsMessage::Text(t)) => Message::Text(t.into()), WsOutCmd::Send(WsMessage::Binary(b)) => Message::Binary(NtexBytes::from(b)), WsOutCmd::Send(WsMessage::Ping(b)) => Message::Ping(NtexBytes::from(b)), WsOutCmd::Send(WsMessage::Pong(b)) => Message::Pong(NtexBytes::from(b)), WsOutCmd::Send(WsMessage::Close { code, reason }) | WsOutCmd::Close(code, reason) => { explicit = true; state_out.mark_closed(code, reason.clone()); let _ = sink .send(Message::Close(Some(CloseReason { code: CloseCode::from(code), description: (!reason.is_empty()).then_some(reason), }))) .await; break; } }; if sink.send(msg).await.is_err() { break; } } let _ = close_tx.send(explicit); }); let mut frag: Option<(bool, Vec<u8>)> = None; let mut local_closing = false; loop { let next_item = if local_closing { match timeout(Duration::from_millis(150), rx_stream.next()).await { Ok(v) => v, Err(_) => break, } } else { let r = rx_stream.next(); futures_util::pin_mut!(r); match future::select(r, &mut close_rx).await { future::Either::Left((v, _)) => v, future::Either::Right((Ok(true), _)) => { local_closing = true; continue; } future::Either::Right(_) => break, } }; let Some(item) = next_item else { break }; let msg = match item { Ok(Frame::Text(b)) => match String::from_utf8(b.to_vec()) { Ok(s) => WsMessage::Text(s), Err(_) => { state.mark_closed(1007, "invalid UTF-8".into()); let _ = sink_r .send(Message::Close(Some(CloseReason { code: CloseCode::from(1007), description: Some("invalid UTF-8".into()), }))) .await; let _ = in_tx .send(Err(net_err("GET", &url_str, "invalid UTF-8 in WebSocket text"))) .await; break; } }, Ok(Frame::Binary(b)) => WsMessage::Binary(b.to_vec()), Ok(Frame::Ping(b)) => WsMessage::Ping(b.to_vec()), Ok(Frame::Pong(b)) => WsMessage::Pong(b.to_vec()), Ok(Frame::Close(r)) => { let (code, text) = r.map_or((1005, String::new()), |r| { (u16::from(r.code), r.description.unwrap_or_default()) }); state.mark_closed(code, text.clone()); let _ = in_tx .send(Ok(WsMessage::Close { code, reason: text })) .await; break; } Ok(Frame::Continuation(c)) => match c { ntex::ws::Item::FirstText(b) => { frag = Some((true, b.to_vec())); continue; } ntex::ws::Item::FirstBinary(b) => { frag = Some((false, b.to_vec())); continue; } ntex::ws::Item::Continue(b) => { if let Some((_, ref mut buf)) = frag { buf.extend_from_slice(&b); } continue; } ntex::ws::Item::Last(b) => { let Some((is_text, mut buf)) = frag.take() else { continue; }; buf.extend_from_slice(&b); if is_text { match String::from_utf8(buf) { Ok(s) => WsMessage::Text(s), Err(_) => { state.mark_closed(1007, "invalid UTF-8".into()); let _ = sink_r .send(Message::Close(Some(CloseReason { code: CloseCode::from(1007), description: Some("invalid UTF-8".into()), }))) .await; let _ = in_tx .send(Err(net_err( "GET", &url_str, "invalid UTF-8 in WebSocket text", ))) .await; break; } } } else { WsMessage::Binary(buf) } } }, Err(e) => { let _ = in_tx .send(Err(net_err("GET", &url_str, format!("{e:?}")))) .await; break; } }; if in_tx.send(Ok(msg)).await.is_err() { break; } } sink_r.io().close(); drop(rx_stream); drop(sink_r); state.mark_closed(1006, String::new()); } }
}

#[cfg(not(target_arch = "wasm32"))]
pub use native::NtexHttpTransport;

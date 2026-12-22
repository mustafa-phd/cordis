//! Runtime-neutral `HttpTransport` trait and native `ntex::client::Client` + `ntex::ws::WsClient`
//! transport implementation with 64-entry LRU proxy connector pooling.

use futures_util::future::BoxFuture;
use url::Url;

use crate::body::HttpResponse;
use crate::config::HttpProxyScope;
use crate::error::HttpError;
use crate::events::{ClientWebSocket, FetchInit, WebSocketInit};

#[cfg(not(target_arch = "wasm32"))]
mod fetch;
#[cfg(not(target_arch = "wasm32"))]
mod forward_proxy;
#[cfg(not(target_arch = "wasm32"))]
mod http1;
#[cfg(not(target_arch = "wasm32"))]
mod pool;
#[cfg(not(target_arch = "wasm32"))]
mod ws;

#[doc(hidden)]
#[cfg(not(target_arch = "wasm32"))]
pub use forward_proxy::{
    HttpForwardProxyConn, execute_http_forward_proxy, format_chunk_header,
    serialize_forward_proxy_request_head, write_all_vectored,
};
#[doc(hidden)]
#[cfg(not(target_arch = "wasm32"))]
pub use http1::{
    HTTP1_READ_CHUNK_BYTES, Http1BodyFraming, Http1ResponseHead, MAX_HTTP1_INTERIM_RESPONSES,
    read_http1_response_head, stream_http1_body,
};
#[doc(hidden)]
#[cfg(not(target_arch = "wasm32"))]
pub use pool::{INLINE_BUFFER_MAX_BYTES, LruClientCache, PinnedClientKey, PinnedTarget};
#[doc(hidden)]
#[cfg(not(target_arch = "wasm32"))]
pub use ws::{WsContinuationItem, WsContinuationReassembler};

/// Runtime-neutral HTTP and WebSocket client transport boundary.
pub trait HttpTransport: Send + Sync + 'static {
    fn fetch(
        &self,
        url: Url,
        init: FetchInit,
        proxy_scope: Option<HttpProxyScope>,
    ) -> BoxFuture<'static, Result<HttpResponse, HttpError>>;

    fn websocket(
        &self,
        url: Url,
        init: WebSocketInit,
        proxy_scope: Option<HttpProxyScope>,
    ) -> Result<ClientWebSocket, HttpError>;

    fn evict_proxy(&self, _registration_id: u64, _scheme: Option<&str>) {}

    fn close(&self) {}

    fn close_async(&self) -> BoxFuture<'static, ()> {
        self.close();
        Box::pin(std::future::ready(()))
    }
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
    use std::rc::Rc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use cordis_core::lock::lock;
    use futures_util::future::BoxFuture;
    use ntex::client::Client;
    use rustls::ClientConfig as RustlsClientConfig;
    use tokio::sync::{mpsc, oneshot};
    use url::Url;

    use crate::body::HttpResponse;
    use crate::config::HttpProxyScope;
    use crate::error::HttpError;
    use crate::events::{ClientWebSocket, FetchInit, WebSocketInit, WsMessage};
    use crate::proxy_pool::{LruProxyPool, PROXY_DISPATCHER_CACHE_LIMIT};
    use crate::ssrf::SsrfDnsCache;
    use crate::tls::{HttpTlsConfig, build_rustls_client_config};

    use super::HttpTransport;
    use super::fetch::execute_fetch;
    use super::pool::{
        CachedPinnedClient, CachedProxyClient, DirectConnector, DirectTlsClientKey, LruClientCache,
        PinnedClientKey, TimeoutClientKey, build_ntex_client, validate_request_headers,
    };
    use super::ws::{NtexWsState, WsOutCmd, execute_websocket, open_ws_channel_pair};

    pub const MIN_WORKERS: usize = 1;
    pub const MAX_WORKERS: usize = 16;
    const DEFAULT_TLS_CONFIG_CACHE_CAPACITY: usize = 64;

    type TlsConfigPair = (Arc<RustlsClientConfig>, Arc<RustlsClientConfig>);

    struct ResolvedTls {
        http_tls: Arc<RustlsClientConfig>,
        ws_tls: Arc<RustlsClientConfig>,
        digest: Option<[u8; 32]>,
    }

    struct TlsConfigCache {
        root_http_tls: Arc<RustlsClientConfig>,
        root_ws_tls: Arc<RustlsClientConfig>,
        root_digest: [u8; 32],
        entries: Mutex<LruClientCache<[u8; 32], TlsConfigPair>>,
        builds: AtomicUsize,
        hits: AtomicUsize,
    }

    impl TlsConfigCache {
        fn new(
            root_http_tls: Arc<RustlsClientConfig>,
            root_ws_tls: Arc<RustlsClientConfig>,
            root_digest: [u8; 32],
            capacity: usize,
        ) -> Self {
            Self {
                root_http_tls,
                root_ws_tls,
                root_digest,
                entries: Mutex::new(LruClientCache::with_capacity(capacity)),
                builds: AtomicUsize::new(0),
                hits: AtomicUsize::new(0),
            }
        }

        fn resolve(&self, override_tls: Option<&HttpTlsConfig>) -> Result<ResolvedTls, HttpError> {
            let Some(cfg) = override_tls else {
                return Ok(ResolvedTls {
                    http_tls: Arc::clone(&self.root_http_tls),
                    ws_tls: Arc::clone(&self.root_ws_tls),
                    digest: None,
                });
            };
            let digest = cfg.digest();
            if digest == self.root_digest {
                return Ok(ResolvedTls {
                    http_tls: Arc::clone(&self.root_http_tls),
                    ws_tls: Arc::clone(&self.root_ws_tls),
                    digest: None,
                });
            }
            if let Some((http_tls, ws_tls)) = lock(&self.entries).get(&digest) {
                self.hits.fetch_add(1, Ordering::Relaxed);
                return Ok(ResolvedTls {
                    http_tls,
                    ws_tls,
                    digest: Some(digest),
                });
            }
            let http_tls =
                build_rustls_client_config(cfg, vec![b"h2".to_vec(), b"http/1.1".to_vec()])?;
            let ws_tls = build_rustls_client_config(cfg, vec![b"http/1.1".to_vec()])?;
            let mut cache = lock(&self.entries);
            if let Some((http_tls, ws_tls)) = cache.get(&digest) {
                self.hits.fetch_add(1, Ordering::Relaxed);
                return Ok(ResolvedTls {
                    http_tls,
                    ws_tls,
                    digest: Some(digest),
                });
            }
            let (http_tls, ws_tls) = cache.get_or_insert_with(
                digest,
                |_| Ok::<TlsConfigPair, HttpError>((Arc::clone(&http_tls), Arc::clone(&ws_tls))),
                drop,
            )?;
            self.builds.fetch_add(1, Ordering::Relaxed);
            Ok(ResolvedTls {
                http_tls,
                ws_tls,
                digest: Some(digest),
            })
        }
    }

    fn default_worker_count() -> usize {
        std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(MIN_WORKERS)
            .clamp(MIN_WORKERS, MAX_WORKERS)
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

    /// Native HTTP and WebSocket transport backed by sharded `ntex` worker threads.
    pub struct NtexHttpTransport {
        workers: Vec<mpsc::UnboundedSender<WorkerCmd>>,
        next_worker: AtomicUsize,
        closed: AtomicBool,
        threads: Mutex<Vec<std::thread::JoinHandle<()>>>,
        tls_cache: Arc<TlsConfigCache>,
    }

    impl NtexHttpTransport {
        pub fn new() -> Self {
            Self::with_workers_and_proxy_cache_limit(
                default_worker_count(),
                PROXY_DISPATCHER_CACHE_LIMIT,
            )
        }

        pub fn with_tls_config(tls: HttpTlsConfig) -> Result<Self, HttpError> {
            Self::with_workers_proxy_cache_and_tls(
                default_worker_count(),
                PROXY_DISPATCHER_CACHE_LIMIT,
                tls,
            )
        }

        pub fn with_proxy_cache_limit(max_proxy_entries: usize) -> Self {
            Self::with_workers_and_proxy_cache_limit(default_worker_count(), max_proxy_entries)
        }

        pub fn with_workers(workers: usize) -> Self {
            Self::with_workers_and_proxy_cache_limit(workers, PROXY_DISPATCHER_CACHE_LIMIT)
        }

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

        pub fn with_workers_proxy_cache_and_tls(
            worker_count: usize,
            max_proxy_entries: usize,
            tls: HttpTlsConfig,
        ) -> Result<Self, HttpError> {
            let http_tls =
                build_rustls_client_config(&tls, vec![b"h2".to_vec(), b"http/1.1".to_vec()])?;
            let ws_tls = build_rustls_client_config(&tls, vec![b"http/1.1".to_vec()])?;
            let tls_cache = Arc::new(TlsConfigCache::new(
                Arc::clone(&http_tls),
                ws_tls,
                tls.digest(),
                DEFAULT_TLS_CONFIG_CACHE_CAPACITY,
            ));
            let count = worker_count.clamp(MIN_WORKERS, MAX_WORKERS);
            let mut workers = Vec::with_capacity(count);
            let mut threads = Vec::with_capacity(count);
            let shared_dns_cache = SsrfDnsCache::new();

            for idx in 0..count {
                let (tx, mut rx) = mpsc::unbounded_channel::<WorkerCmd>();
                let worker_http_tls = Arc::clone(&http_tls);
                let worker_tls_cache = Arc::clone(&tls_cache);
                let worker_dns_cache = shared_dns_cache.clone();
                let handle = std::thread::Builder::new()
                    .name(format!("cordis-http-ntex-{idx}"))
                    .spawn(move || {
                        let sys = ntex::rt::System::new(
                            &format!("cordis-http-{idx}"),
                            ntex::rt::DefaultRuntime,
                        );
                        sys.block_on(async move {
                            let default_client = build_ntex_client(
                                DirectConnector {
                                    connect_timeout_ms: None,
                                    pinned_target: None,
                                    block_private_ips: false,
                                    allow_loopback: false,
                                    dns_cache: None,
                                },
                                &worker_http_tls,
                                "CORDIS-HTTP",
                            );
                            let guarded_client = build_ntex_client(
                                DirectConnector {
                                    connect_timeout_ms: None,
                                    pinned_target: None,
                                    block_private_ips: true,
                                    allow_loopback: false,
                                    dns_cache: Some(worker_dns_cache.clone()),
                                },
                                &worker_http_tls,
                                "CORDIS-HTTP-GUARDED",
                            );
                            let pool = Rc::new(RefCell::new(
                                LruProxyPool::<CachedProxyClient>::with_capacity(max_proxy_entries),
                            ));
                            let guarded_pool = Rc::new(RefCell::new(LruProxyPool::<
                                CachedProxyClient,
                            >::with_capacity(
                                max_proxy_entries
                            )));
                            let pinned_pool = Rc::new(RefCell::new(LruClientCache::<
                                PinnedClientKey,
                                CachedPinnedClient,
                            >::with_capacity(
                                max_proxy_entries
                            )));
                            let timeout_client_pool = Rc::new(RefCell::new(LruClientCache::<
                                TimeoutClientKey,
                                Client,
                            >::with_capacity(
                                max_proxy_entries
                            )));
                            let direct_tls_client_pool = Rc::new(RefCell::new(LruClientCache::<
                                DirectTlsClientKey,
                                Client,
                            >::with_capacity(
                                max_proxy_entries
                            )));

                            while let Some(cmd) = rx.recv().await {
                                match cmd {
                                    WorkerCmd::Fetch {
                                        url,
                                        init,
                                        scope,
                                        reply,
                                    } => {
                                        let resolved =
                                            match worker_tls_cache.resolve(init.tls.as_deref()) {
                                                Ok(r) => r,
                                                Err(err) => {
                                                    let _ = reply.send(Err(err));
                                                    continue;
                                                }
                                            };
                                        let (dc, gc) =
                                            (default_client.clone(), guarded_client.clone());
                                        let (p, gp, pp) = (
                                            Rc::clone(&pool),
                                            Rc::clone(&guarded_pool),
                                            Rc::clone(&pinned_pool),
                                        );
                                        let (tp, dtp) = (
                                            Rc::clone(&timeout_client_pool),
                                            Rc::clone(&direct_tls_client_pool),
                                        );
                                        let dns = worker_dns_cache.clone();
                                        ntex::rt::spawn(async move {
                                            let res = execute_fetch(
                                                &dc,
                                                &gc,
                                                &p,
                                                &gp,
                                                &pp,
                                                &tp,
                                                &dtp,
                                                &resolved.http_tls,
                                                resolved.digest,
                                                &dns,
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
                                        let resolved =
                                            match worker_tls_cache.resolve(init.tls.as_deref()) {
                                                Ok(r) => r,
                                                Err(err) => {
                                                    state.closed.store(true, Ordering::SeqCst);
                                                    state.set_ready(Err(err.clone()));
                                                    let _ = in_tx.try_send(Err(err));
                                                    continue;
                                                }
                                            };
                                        let (p, gp) = (Rc::clone(&pool), Rc::clone(&guarded_pool));
                                        let dns = worker_dns_cache.clone();
                                        ntex::rt::spawn(async move {
                                            execute_websocket(
                                                &p,
                                                &gp,
                                                &resolved.http_tls,
                                                &resolved.ws_tls,
                                                resolved.digest,
                                                &dns,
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
                                        for entry in pool
                                            .borrow_mut()
                                            .evict_scope(registration_id, scheme.as_deref())
                                        {
                                            entry.close();
                                        }
                                        for entry in guarded_pool
                                            .borrow_mut()
                                            .evict_scope(registration_id, scheme.as_deref())
                                        {
                                            entry.close();
                                        }
                                        drop(timeout_client_pool.borrow_mut().evict_where(|k| {
                                            k.matches_proxy_scope(
                                                registration_id,
                                                scheme.as_deref(),
                                            )
                                        }));
                                    }
                                    WorkerCmd::Shutdown => {
                                        for entry in pool.borrow_mut().drain_all() {
                                            entry.close();
                                        }
                                        for entry in guarded_pool.borrow_mut().drain_all() {
                                            entry.close();
                                        }
                                        for entry in pinned_pool.borrow_mut().drain_all() {
                                            entry.close();
                                        }
                                        drop(timeout_client_pool.borrow_mut().drain_all());
                                        drop(direct_tls_client_pool.borrow_mut().drain_all());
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
                tls_cache,
            })
        }

        #[inline]
        pub fn tls_client_config(&self) -> &Arc<RustlsClientConfig> {
            &self.tls_cache.root_http_tls
        }

        #[doc(hidden)]
        #[inline]
        pub fn tls_cache_len(&self) -> usize {
            lock(&self.tls_cache.entries).len()
        }

        #[doc(hidden)]
        #[inline]
        pub fn tls_cache_builds(&self) -> usize {
            self.tls_cache.builds.load(Ordering::Relaxed)
        }

        #[doc(hidden)]
        #[inline]
        pub fn tls_cache_hits(&self) -> usize {
            self.tls_cache.hits.load(Ordering::Relaxed)
        }

        #[inline]
        pub fn worker_count(&self) -> usize {
            self.workers.len()
        }

        pub fn open_websocket(
            &self,
            url: Url,
            init: WebSocketInit,
            proxy_scope: Option<HttpProxyScope>,
        ) -> Result<ClientWebSocket, HttpError> {
            let _ = validate_request_headers(&init.headers)?;
            let (handle, state, in_tx, cmd_rx) = open_ws_channel_pair(init.channel_capacity);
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

        #[inline]
        fn select_worker(&self) -> &mpsc::UnboundedSender<WorkerCmd> {
            let idx = self.next_worker.fetch_add(1, Ordering::Relaxed) % self.workers.len();
            &self.workers[idx]
        }

        #[doc(hidden)]
        #[inline]
        pub fn thread_count(&self) -> usize {
            lock(&self.threads).len()
        }

        #[doc(hidden)]
        #[inline]
        pub fn is_closed(&self) -> bool {
            self.closed.load(Ordering::SeqCst)
        }

        #[doc(hidden)]
        #[inline]
        pub fn next_worker_slot(&self) -> usize {
            self.next_worker.fetch_add(1, Ordering::Relaxed) % self.workers.len()
        }

        fn initiate_shutdown(&self) -> Vec<std::thread::JoinHandle<()>> {
            if self.closed.swap(true, Ordering::SeqCst) {
                return Vec::new();
            }
            for tx in &self.workers {
                let _ = tx.send(WorkerCmd::Shutdown);
            }
            std::mem::take(&mut *lock(&self.threads))
        }
    }

    impl Default for NtexHttpTransport {
        fn default() -> Self {
            Self::new()
        }
    }

    impl Drop for NtexHttpTransport {
        fn drop(&mut self) {
            let handles = self.initiate_shutdown();
            if handles.is_empty() {
                return;
            }
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                drop(rt.spawn_blocking(move || {
                    for handle in handles {
                        let _ = handle.join();
                    }
                }));
            } else {
                for handle in handles {
                    let _ = handle.join();
                }
            }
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
            for handle in self.initiate_shutdown() {
                let _ = handle.join();
            }
        }

        fn close_async(&self) -> BoxFuture<'static, ()> {
            let handles = self.initiate_shutdown();
            if handles.is_empty() {
                return Box::pin(std::future::ready(()));
            }
            Box::pin(async move {
                if tokio::runtime::Handle::try_current().is_ok() {
                    let _ = tokio::task::spawn_blocking(move || {
                        for handle in handles {
                            let _ = handle.join();
                        }
                    })
                    .await;
                } else {
                    for handle in handles {
                        let _ = handle.join();
                    }
                }
            })
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub use native::NtexHttpTransport;
#[doc(hidden)]
#[cfg(not(target_arch = "wasm32"))]
pub use native::{MAX_WORKERS, MIN_WORKERS};

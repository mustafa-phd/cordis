use std::cell::RefCell;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use cordis_core::lock::lock;
use futures_util::future::BoxFuture;
use ntex::client::Client;
use ntex::connect::rustls::TlsConnector as RustlsTlsConnector;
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
use super::client_cache::{
    CachedPinnedClient, DirectTlsClientKey, LruClientCache, PinnedClientKey, TimeoutClientKey,
};
use super::connector::{
    CachedProxyClient, DirectConnector, build_shared_client_cfg, validate_request_headers,
};
use super::fetch::execute_fetch;
use super::tls_cache::{DEFAULT_TLS_CONFIG_CACHE_CAPACITY, TlsConfigCache};
use super::websocket::execute_websocket;
use super::ws_handle::{NtexWsState, WsOutCmd, open_ws_channel_pair};

pub const MIN_WORKERS: usize = 1;
pub const MAX_WORKERS: usize = 16;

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

/// Native HTTP and WebSocket transport backed by `ntex::client::Client` and `ntex::ws::WsClient`
/// running on a sharded pool of `ntex::rt::System` worker threads, each with its own
/// `Client`, bounded LRU custom-timeout client cache, and 64-entry LRU proxy pool sharing one
/// pre-built `Arc<rustls::ClientConfig>` (preferring post-quantum hybrid `X25519MLKEM768`).
pub struct NtexHttpTransport {
    workers: Vec<mpsc::UnboundedSender<WorkerCmd>>,
    next_worker: AtomicUsize,
    closed: AtomicBool,
    threads: Mutex<Vec<std::thread::JoinHandle<()>>>,
    tls_cache: Arc<TlsConfigCache>,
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
        let root_tls_digest = tls.digest();
        let tls_cache = Arc::new(TlsConfigCache::new(
            Arc::clone(&http_tls),
            ws_tls,
            root_tls_digest,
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
                        let direct_connector = DirectConnector {
                            connect_timeout_ms: None,
                            pinned_target: None,
                            block_private_ips: false,
                            allow_loopback: false,
                            dns_cache: None,
                        };
                        let default_client = Client::builder()
                            .connector(direct_connector.clone())
                            .tls_connector(
                                RustlsTlsConnector::from(Arc::clone(&worker_http_tls))
                                    .connector(direct_connector),
                            )
                            .build(build_shared_client_cfg("CORDIS-HTTP"));
                        let guarded_connector = DirectConnector {
                            connect_timeout_ms: None,
                            pinned_target: None,
                            block_private_ips: true,
                            allow_loopback: false,
                            dns_cache: Some(worker_dns_cache.clone()),
                        };
                        let guarded_client = Client::builder()
                            .connector(guarded_connector.clone())
                            .tls_connector(
                                RustlsTlsConnector::from(Arc::clone(&worker_http_tls))
                                    .connector(guarded_connector),
                            )
                            .build(build_shared_client_cfg("CORDIS-HTTP-GUARDED"));
                        let pool = Rc::new(RefCell::new(
                            LruProxyPool::<CachedProxyClient>::with_capacity(max_proxy_entries),
                        ));
                        let guarded_pool = Rc::new(RefCell::new(
                            LruProxyPool::<CachedProxyClient>::with_capacity(max_proxy_entries),
                        ));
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
                                    let resolved_tls =
                                        match worker_tls_cache.resolve(init.tls.as_deref()) {
                                            Ok(r) => r,
                                            Err(err) => {
                                                let _ = reply.send(Err(err));
                                                continue;
                                            }
                                        };
                                    let default_client = default_client.clone();
                                    let guarded_client = guarded_client.clone();
                                    let pool = Rc::clone(&pool);
                                    let guarded_pool = Rc::clone(&guarded_pool);
                                    let pinned_pool = Rc::clone(&pinned_pool);
                                    let timeout_client_pool = Rc::clone(&timeout_client_pool);
                                    let direct_tls_client_pool = Rc::clone(&direct_tls_client_pool);
                                    let http_tls = resolved_tls.http_tls;
                                    let tls_digest = resolved_tls.digest;
                                    let dns_cache = worker_dns_cache.clone();
                                    ntex::rt::spawn(async move {
                                        let res = execute_fetch(
                                            &default_client,
                                            &guarded_client,
                                            &pool,
                                            &guarded_pool,
                                            &pinned_pool,
                                            &timeout_client_pool,
                                            &direct_tls_client_pool,
                                            &http_tls,
                                            tls_digest,
                                            &dns_cache,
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
                                    let resolved_tls =
                                        match worker_tls_cache.resolve(init.tls.as_deref()) {
                                            Ok(r) => r,
                                            Err(err) => {
                                                state.closed.store(true, Ordering::SeqCst);
                                                state.set_ready(Err(err.clone()));
                                                let _ = in_tx.try_send(Err(err));
                                                continue;
                                            }
                                        };
                                    let pool = Rc::clone(&pool);
                                    let guarded_pool = Rc::clone(&guarded_pool);
                                    let http_tls = resolved_tls.http_tls;
                                    let ws_tls = resolved_tls.ws_tls;
                                    let tls_digest = resolved_tls.digest;
                                    let dns_cache = worker_dns_cache.clone();
                                    ntex::rt::spawn(async move {
                                        execute_websocket(
                                            &pool,
                                            &guarded_pool,
                                            &http_tls,
                                            &ws_tls,
                                            tls_digest,
                                            &dns_cache,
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
                                    let guarded_evicted = guarded_pool
                                        .borrow_mut()
                                        .evict_scope(registration_id, scheme.as_deref());
                                    for entry in guarded_evicted {
                                        entry.close();
                                    }
                                    let timeout_evicted =
                                        timeout_client_pool.borrow_mut().evict_where(|k| {
                                            k.matches_proxy_scope(
                                                registration_id,
                                                scheme.as_deref(),
                                            )
                                        });
                                    drop(timeout_evicted);
                                }
                                WorkerCmd::Shutdown => {
                                    let all = pool.borrow_mut().drain_all();
                                    for entry in all {
                                        entry.close();
                                    }
                                    let all_guarded = guarded_pool.borrow_mut().drain_all();
                                    for entry in all_guarded {
                                        entry.close();
                                    }
                                    let all_pinned = pinned_pool.borrow_mut().drain_all();
                                    for entry in all_pinned {
                                        entry.close();
                                    }
                                    let all_timeout = timeout_client_pool.borrow_mut().drain_all();
                                    drop(all_timeout);
                                    let all_direct_tls =
                                        direct_tls_client_pool.borrow_mut().drain_all();
                                    drop(all_direct_tls);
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

    /// Returns the shared `Arc<rustls::ClientConfig>` used by this transport.
    #[inline]
    pub fn tls_client_config(&self) -> &Arc<RustlsClientConfig> {
        self.tls_cache.root_http_tls()
    }

    #[doc(hidden)]
    #[inline]
    pub fn tls_cache_len(&self) -> usize {
        self.tls_cache.len()
    }

    #[doc(hidden)]
    #[inline]
    pub fn tls_cache_builds(&self) -> usize {
        self.tls_cache.builds()
    }

    #[doc(hidden)]
    #[inline]
    pub fn tls_cache_hits(&self) -> usize {
        self.tls_cache.hits()
    }

    /// Returns the number of sharded `ntex` worker threads in this transport pool.
    #[inline]
    pub fn worker_count(&self) -> usize {
        self.workers.len()
    }

    /// Opens a WebSocket with full bidirectional `send` + `recv` support.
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

    /// Atomically marks the transport closed, signals every worker thread to shut down,
    /// and takes ownership of the OS thread join handles.
    ///
    /// Subsequent calls perform an O(1) atomic check and return an empty `Vec`.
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

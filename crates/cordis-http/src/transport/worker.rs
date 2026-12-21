use std::cell::RefCell;
use std::collections::HashMap;
use std::hash::Hash;
use std::net::SocketAddr;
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
use crate::proxy_pool::{LruProxyPool, PROXY_DISPATCHER_CACHE_LIMIT, ProxyKey, ProxyScopeKey};
use crate::ssrf::SsrfDnsCache;
use crate::tls::{HttpTlsConfig, build_rustls_client_config};

use super::HttpTransport;
use super::connector::{
    CachedProxyClient, DirectConnector, build_shared_client_cfg, validate_request_headers,
};
use super::fetch::execute_fetch;
use super::websocket::execute_websocket;
use super::ws_handle::{NtexWsState, WsOutCmd, open_ws_channel_pair};

const MIN_WORKERS: usize = 1;
const MAX_WORKERS: usize = 16;

fn normalize_pinned_host(host: &str) -> String {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
        .to_ascii_lowercase()
}

/// Canonical cache key for pooled pinned direct clients, isolating by host, port,
/// sorted deduplicated `SocketAddr` list, `block_private_ips`, `allow_loopback`, and
/// optional explicit `connect_timeout_ms`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct PinnedClientKey {
    host: String,
    port: u16,
    addrs: Vec<SocketAddr>,
    block_private_ips: bool,
    allow_loopback: bool,
    connect_timeout_ms: Option<u64>,
}

impl PinnedClientKey {
    pub(super) fn new(
        host: &str,
        port: u16,
        addrs: &[SocketAddr],
        block_private_ips: bool,
        allow_loopback: bool,
        connect_timeout_ms: Option<u64>,
    ) -> Self {
        let mut canonical_addrs = addrs.to_vec();
        canonical_addrs.sort_unstable();
        canonical_addrs.dedup();
        Self {
            host: normalize_pinned_host(host),
            port,
            addrs: canonical_addrs,
            block_private_ips,
            allow_loopback,
            connect_timeout_ms,
        }
    }

    #[inline]
    pub(super) fn host(&self) -> &str {
        &self.host
    }

    #[inline]
    pub(super) fn port(&self) -> u16 {
        self.port
    }

    #[inline]
    pub(super) fn addrs(&self) -> &[SocketAddr] {
        &self.addrs
    }

    #[inline]
    pub(super) fn connect_timeout_ms(&self) -> Option<u64> {
        self.connect_timeout_ms
    }
}

/// Canonical cache key for per-worker HTTP clients with explicit `connect_timeout` overrides,
/// isolating by transport security mode, proxy descriptor/scope, and timeout value.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct TimeoutClientKey {
    block_private_ips: bool,
    proxy: Option<ProxyKey>,
    connect_timeout_ms: u64,
}

impl TimeoutClientKey {
    pub(super) fn direct(block_private_ips: bool, connect_timeout_ms: u64) -> Self {
        Self {
            block_private_ips,
            proxy: None,
            connect_timeout_ms,
        }
    }

    pub(super) fn proxied(
        block_private_ips: bool,
        proxy: ProxyKey,
        connect_timeout_ms: u64,
    ) -> Self {
        Self {
            block_private_ips,
            proxy: Some(proxy),
            connect_timeout_ms,
        }
    }

    fn matches_proxy_scope(&self, registration_id: u64, scheme: Option<&str>) -> bool {
        let Some(ref proxy_key) = self.proxy else {
            return false;
        };
        let scope = match proxy_key {
            ProxyKey::Http { scope, .. }
            | ProxyKey::Socks { scope, .. }
            | ProxyKey::Custom { scope, .. } => scope.as_ref(),
        };
        let Some(ProxyScopeKey {
            registration_id: reg_id,
            scheme: entry_scheme,
        }) = scope
        else {
            return false;
        };
        *reg_id == registration_id && scheme.is_none_or(|s| entry_scheme == s)
    }
}

/// Pooled pinned direct `ntex::client::Client` whose connector holds an immutable
/// `PinnedTarget` and optional `connect_timeout_ms`.
#[derive(Clone)]
pub(super) struct CachedPinnedClient {
    pub(super) client: Client,
}

impl CachedPinnedClient {
    pub(super) fn new(client: Client) -> Self {
        Self { client }
    }

    pub(super) fn close(self) {
        drop(self.client);
    }
}

struct LruCacheNode<K, V> {
    key: K,
    value: V,
    prev: Option<usize>,
    next: Option<usize>,
}

/// Bounded O(1) per-worker LRU client cache.
///
/// Uses a `HashMap` index paired with a `Vec`-backed doubly-linked list
/// (`head` = oldest / least recently used, `tail` = newest / most recently used)
/// under `#![forbid(unsafe_code)]`.
pub(super) struct LruClientCache<K, V> {
    max_entries: usize,
    index: HashMap<K, usize>,
    nodes: Vec<Option<LruCacheNode<K, V>>>,
    free_slots: Vec<usize>,
    head: Option<usize>,
    tail: Option<usize>,
}

impl<K, V> LruClientCache<K, V>
where
    K: Eq + Hash + Clone,
{
    pub(super) fn with_capacity(max_entries: usize) -> Self {
        let initial = max_entries.min(PROXY_DISPATCHER_CACHE_LIMIT);
        Self {
            max_entries,
            index: HashMap::with_capacity(initial),
            nodes: Vec::with_capacity(initial),
            free_slots: Vec::new(),
            head: None,
            tail: None,
        }
    }

    #[inline]
    pub(super) fn capacity(&self) -> usize {
        self.max_entries
    }

    #[cfg(test)]
    #[inline]
    pub(super) fn len(&self) -> usize {
        self.index.len()
    }

    #[cfg(test)]
    #[inline]
    pub(super) fn is_empty(&self) -> bool {
        self.index.is_empty()
    }

    #[inline]
    fn detach(&mut self, idx: usize) {
        let (prev, next) = {
            let node = self.nodes[idx].as_mut().expect("valid lru cache node");
            (node.prev.take(), node.next.take())
        };
        match prev {
            Some(p) => self.nodes[p].as_mut().expect("valid prev node").next = next,
            None => self.head = next,
        }
        match next {
            Some(n) => self.nodes[n].as_mut().expect("valid next node").prev = prev,
            None => self.tail = prev,
        }
    }

    #[inline]
    fn push_tail(&mut self, idx: usize) {
        let old_tail = self.tail;
        {
            let node = self.nodes[idx].as_mut().expect("valid lru cache node");
            node.prev = old_tail;
            node.next = None;
        }
        match old_tail {
            Some(t) => self.nodes[t].as_mut().expect("valid tail node").next = Some(idx),
            None => self.head = Some(idx),
        }
        self.tail = Some(idx);
    }

    #[inline]
    fn move_to_tail(&mut self, idx: usize) {
        if self.tail == Some(idx) {
            return;
        }
        self.detach(idx);
        self.push_tail(idx);
    }

    fn remove_node(&mut self, idx: usize) -> LruCacheNode<K, V> {
        self.detach(idx);
        let node = self.nodes[idx].take().expect("valid lru cache node");
        self.free_slots.push(idx);
        self.index.remove(&node.key);
        node
    }

    fn insert_node(&mut self, key: K, value: V) -> usize {
        let node = LruCacheNode {
            key: key.clone(),
            value,
            prev: None,
            next: None,
        };
        let idx = match self.free_slots.pop() {
            Some(slot) => {
                self.nodes[slot] = Some(node);
                slot
            }
            None => {
                let slot = self.nodes.len();
                self.nodes.push(Some(node));
                slot
            }
        };
        self.index.insert(key, idx);
        self.push_tail(idx);
        idx
    }

    pub(super) fn get_or_insert_with<F, E, C>(
        &mut self,
        key: K,
        create: F,
        mut on_evict: C,
    ) -> Result<V, E>
    where
        V: Clone,
        F: FnOnce(&K) -> Result<V, E>,
        C: FnMut(V),
    {
        if self.max_entries == 0 {
            return create(&key);
        }

        if let Some(&idx) = self.index.get(&key) {
            self.move_to_tail(idx);
            return Ok(self.nodes[idx]
                .as_ref()
                .expect("valid lru cache node")
                .value
                .clone());
        }

        let value = create(&key)?;
        let result = value.clone();
        self.insert_node(key, value);

        while self.index.len() > self.max_entries {
            if let Some(lru_idx) = self.head {
                let evicted = self.remove_node(lru_idx);
                on_evict(evicted.value);
            } else {
                break;
            }
        }

        Ok(result)
    }

    pub(super) fn evict_where(&mut self, predicate: impl Fn(&K) -> bool) -> Vec<V> {
        let mut evicted = Vec::new();
        let mut cur = self.head;
        while let Some(idx) = cur {
            let (next, should_evict) = match self.nodes[idx].as_ref() {
                Some(node) => (node.next, predicate(&node.key)),
                None => break,
            };
            if should_evict {
                evicted.push(self.remove_node(idx).value);
            }
            cur = next;
        }
        evicted
    }

    pub(super) fn drain_all(&mut self) -> Vec<V> {
        let mut values = Vec::with_capacity(self.index.len());
        let mut cur = self.head;
        while let Some(idx) = cur {
            if let Some(node) = self.nodes[idx].take() {
                cur = node.next;
                values.push(node.value);
            } else {
                break;
            }
        }
        self.index.clear();
        self.nodes.clear();
        self.free_slots.clear();
        self.head = None;
        self.tail = None;
        values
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

/// Native HTTP and WebSocket transport backed by `ntex::client::Client` and `ntex::ws::WsClient`
/// running on a sharded pool of `ntex::rt::System` worker threads, each with its own
/// `Client`, bounded LRU custom-timeout client cache, and 64-entry LRU proxy pool sharing one
/// pre-built `Arc<rustls::ClientConfig>` (preferring post-quantum hybrid `X25519MLKEM768`).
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
        let shared_dns_cache = SsrfDnsCache::new();

        for idx in 0..count {
            let (tx, mut rx) = mpsc::unbounded_channel::<WorkerCmd>();
            let worker_http_tls = Arc::clone(&http_tls);
            let worker_ws_tls = Arc::clone(&ws_tls);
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

                        while let Some(cmd) = rx.recv().await {
                            match cmd {
                                WorkerCmd::Fetch {
                                    url,
                                    init,
                                    scope,
                                    reply,
                                } => {
                                    let default_client = default_client.clone();
                                    let guarded_client = guarded_client.clone();
                                    let pool = Rc::clone(&pool);
                                    let guarded_pool = Rc::clone(&guarded_pool);
                                    let pinned_pool = Rc::clone(&pinned_pool);
                                    let timeout_client_pool = Rc::clone(&timeout_client_pool);
                                    let http_tls = Arc::clone(&worker_http_tls);
                                    let dns_cache = worker_dns_cache.clone();
                                    ntex::rt::spawn(async move {
                                        let res = execute_fetch(
                                            &default_client,
                                            &guarded_client,
                                            &pool,
                                            &guarded_pool,
                                            &pinned_pool,
                                            &timeout_client_pool,
                                            &http_tls,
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
                                    let pool = Rc::clone(&pool);
                                    let guarded_pool = Rc::clone(&guarded_pool);
                                    let http_tls = Arc::clone(&worker_http_tls);
                                    let ws_tls = Arc::clone(&worker_ws_tls);
                                    let dns_cache = worker_dns_cache.clone();
                                    ntex::rt::spawn(async move {
                                        execute_websocket(
                                            &pool,
                                            &guarded_pool,
                                            &http_tls,
                                            &ws_tls,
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::body::RequestBody;
    use crate::config::{HttpHeaders, RedirectMode};
    use crate::error::HttpErrorCode;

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

    #[tokio::test(flavor = "current_thread")]
    async fn close_async_is_idempotent_and_empties_threads() {
        let transport = NtexHttpTransport::with_workers(2);
        assert_eq!(lock(&transport.threads).len(), 2);

        transport.close_async().await;
        assert!(lock(&transport.threads).is_empty());
        assert!(transport.closed.load(Ordering::SeqCst));

        // Second close_async and subsequent Drop are O(1) no-ops.
        transport.close_async().await;
        assert!(lock(&transport.threads).is_empty());
        drop(transport);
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
                    pinned_addrs: None,
                    block_private_ips: false,
                    allow_loopback: false,
                },
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), Some(HttpErrorCode::NetworkError));
    }

    #[test]
    fn pinned_client_key_normalizes_host_and_canonicalizes_addrs() {
        let (a1, a2, v6): (SocketAddr, SocketAddr, SocketAddr) = (
            "127.0.0.1:8080".parse().unwrap(),
            "127.0.0.1:9090".parse().unwrap(),
            "[::1]:8443".parse().unwrap(),
        );
        let k1 = PinnedClientKey::new("Example.COM", 443, &[a2, a1, a2], true, false, None);
        let k2 = PinnedClientKey::new("example.com", 443, &[a1, a2], true, false, None);
        assert_eq!(
            (&k1, k1.host(), k1.addrs(), k1.connect_timeout_ms()),
            (&k2, "example.com", &[a1, a2][..], None)
        );
        assert_eq!(
            PinnedClientKey::new("[::1]", 8443, &[v6], false, false, Some(500)),
            PinnedClientKey::new("::1", 8443, &[v6], false, false, Some(500))
        );
        // Strict isolation across port, IP set, block_private_ips, allow_loopback, and connect_timeout_ms
        for other in [
            PinnedClientKey::new("example.com", 80, &[a1, a2], true, false, None),
            PinnedClientKey::new("example.com", 443, &[a1], true, false, None),
            PinnedClientKey::new("example.com", 443, &[a1, a2], false, false, None),
            PinnedClientKey::new("example.com", 443, &[a1, a2], true, true, None),
            PinnedClientKey::new("example.com", 443, &[a1, a2], true, false, Some(500)),
        ] {
            assert_ne!(k1, other);
        }
    }

    #[test]
    fn lru_pinned_client_pool_evicts_lru_and_drops_cleanly() {
        struct DropTrack(u32, Rc<RefCell<Vec<u32>>>);
        impl Drop for DropTrack {
            fn drop(&mut self) {
                self.1.borrow_mut().push(self.0);
            }
        }

        let dropped = Rc::new(RefCell::new(Vec::new()));
        let key = |host, port| {
            let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
            PinnedClientKey::new(host, 80, &[addr], false, false, None)
        };
        let mut pool: LruClientCache<PinnedClientKey, Rc<DropTrack>> =
            LruClientCache::with_capacity(2);
        let mut evicted = Vec::new();
        let get = |pool: &mut LruClientCache<PinnedClientKey, Rc<DropTrack>>,
                   evicted: &mut Vec<u32>,
                   k: PinnedClientKey,
                   id| {
            pool.get_or_insert_with(
                k,
                |_| Ok::<_, ()>(Rc::new(DropTrack(id, Rc::clone(&dropped)))),
                |v| evicted.push(v.0),
            )
            .unwrap()
            .0
        };

        assert!(pool.is_empty());
        let (k1, k2, k3, k4) = (
            key("a.example", 1001),
            key("b.example", 1002),
            key("c.example", 1003),
            key("d.example", 1004),
        );
        assert_eq!(get(&mut pool, &mut evicted, k1.clone(), 1), 1);
        assert_eq!(get(&mut pool, &mut evicted, k2, 2), 2);
        // Touch k1 (cache hit) so k2 becomes LRU.
        assert_eq!(get(&mut pool, &mut evicted, k1, 99), 1);
        assert_eq!(pool.len(), 2);
        assert!(dropped.borrow().is_empty());

        // Inserting k3 evicts k2 (LRU) and drops it immediately; k4 then evicts k1.
        assert_eq!(get(&mut pool, &mut evicted, k3.clone(), 3), 3);
        assert_eq!(
            (evicted.as_slice(), dropped.borrow().as_slice()),
            (&[2][..], &[2][..])
        );
        assert_eq!(get(&mut pool, &mut evicted, k4, 4), 4);
        assert_eq!(
            (evicted.as_slice(), dropped.borrow().as_slice()),
            (&[2, 1][..], &[2, 1][..])
        );

        // Drain returns remaining entries in LRU-to-MRU order (3, then 4).
        let remaining = pool.drain_all();
        assert!(pool.is_empty());
        assert_eq!(
            remaining.iter().map(|v| v.0).collect::<Vec<_>>(),
            vec![3, 4]
        );
        drop(remaining);
        assert_eq!(*dropped.borrow(), vec![2, 1, 3, 4]);

        // Zero-capacity pool never caches entries.
        let mut zero_pool: LruClientCache<PinnedClientKey, u32> = LruClientCache::with_capacity(0);
        let mut next_id = 0u32;
        let mut next = || {
            next_id += 1;
            Ok::<_, ()>(next_id)
        };
        let a = zero_pool
            .get_or_insert_with(k3.clone(), |_| next(), |_| {})
            .unwrap();
        let b = zero_pool
            .get_or_insert_with(k3, |_| next(), |_| {})
            .unwrap();
        assert_eq!((a, b), (1, 2));
        assert!(zero_pool.is_empty());
    }
}

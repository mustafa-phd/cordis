use std::collections::HashMap;
use std::hash::Hash;
use std::io;
use std::net::SocketAddr;
use std::rc::Rc;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use ntex::client::{Client, ClientConfig};
use ntex::connect::rustls::TlsConnector as RustlsTlsConnector;
use ntex::connect::{Connect, ConnectError};
use ntex::http::header::{HeaderName, HeaderValue};
use ntex::io::{Base, Io, IoConfig};
use ntex::service::{Ctx, Service};
use ntex::time::Millis;
use ntex::{Error as NtexError, SharedCfg};
use rustls::ClientConfig as RustlsClientConfig;
use tokio::net::TcpStream;

use crate::config::{HttpHeaders, ProxyDescriptor};
use crate::error::HttpError;
use crate::proxy_pool::{PROXY_DISPATCHER_CACHE_LIMIT, ProxyKey, ProxyScopeKey};
use crate::socks::{DEFAULT_PROXY_HANDSHAKE_TIMEOUT_MS, ProxyConnector};
pub(super) use crate::ssrf::SSRF_BLOCKED_PREFIX;
use crate::ssrf::{SsrfDnsCache, is_blocked_ip};
use crate::wire::{is_valid_http_field_value, is_valid_http_host, is_valid_http_token};

use super::forward_proxy::HttpForwardProxyConn;

pub(super) const DEFAULT_CONNECT_TIMEOUT_MS: u64 = DEFAULT_PROXY_HANDSHAKE_TIMEOUT_MS;
pub(super) const DEFAULT_HEADERS_TIMEOUT_MS: u64 = 300_000;
pub const INLINE_BUFFER_MAX_BYTES: usize = 64 * 1024;

#[inline]
fn strip_ipv6_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
}

pub(super) fn millis_from_u64(ms: u64) -> Millis {
    Millis(ms.min(u32::MAX as u64) as u32)
}

pub(super) fn build_shared_client_cfg(tag: &'static str) -> SharedCfg {
    SharedCfg::new(tag)
        .add(IoConfig::new().set_connect_timeout(millis_from_u64(DEFAULT_CONNECT_TIMEOUT_MS)))
        .add(ClientConfig::new().set_response_timeout(millis_from_u64(DEFAULT_HEADERS_TIMEOUT_MS)))
        .build()
}

pub(super) fn build_ntex_client<C>(
    connector: C,
    http_tls: &Arc<RustlsClientConfig>,
    tag: &'static str,
) -> Client
where
    C: Service<SharedCfg, Connect<ntex::url::Url>, Res = Io<Base>, Error = NtexError<ConnectError>>
        + Clone
        + 'static,
{
    Client::builder()
        .connector(connector.clone())
        .tls_connector(RustlsTlsConnector::from(Arc::clone(http_tls)).connector(connector))
        .build(build_shared_client_cfg(tag))
}

pub(super) fn is_event_stream_headers(headers: &HttpHeaders) -> bool {
    headers.get("content-type").is_some_and(|ct| {
        ct.split(';')
            .next()
            .unwrap_or("")
            .trim()
            .eq_ignore_ascii_case("text/event-stream")
    })
}

pub(super) fn validate_request_headers(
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

/// Immutable per-connector pinned socket address target for O(1), lock-free dialing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedTarget {
    host: String,
    port: u16,
    addrs: Arc<[SocketAddr]>,
}

impl PinnedTarget {
    pub fn new(host: &str, port: u16, addrs: impl Into<Arc<[SocketAddr]>>) -> Self {
        Self {
            host: strip_ipv6_brackets(host).to_ascii_lowercase(),
            port,
            addrs: addrs.into(),
        }
    }

    #[inline]
    pub fn matches(&self, host: &str, port: u16) -> bool {
        self.port == port && strip_ipv6_brackets(host).eq_ignore_ascii_case(&self.host)
    }

    #[inline]
    pub fn addrs(&self) -> &[SocketAddr] {
        &self.addrs
    }
}

/// Direct TCP connector for `ntex::client::Client` with optional connect timeout,
/// pinned `SocketAddr` dialing, and fail-closed SSRF IP filtering.
#[derive(Clone)]
pub(super) struct DirectConnector {
    pub(super) connect_timeout_ms: Option<u64>,
    pub(super) pinned_target: Option<PinnedTarget>,
    pub(super) block_private_ips: bool,
    pub(super) allow_loopback: bool,
    pub(super) dns_cache: Option<SsrfDnsCache>,
}

async fn connect_tcp_with_timeout<A: tokio::net::ToSocketAddrs>(
    addrs: A,
    timeout_ms: u64,
) -> Result<TcpStream, NtexError<ConnectError>> {
    if timeout_ms == 0 {
        TcpStream::connect(addrs)
            .await
            .map_err(|e| NtexError::from(ConnectError::Io(e)))
    } else {
        tokio::time::timeout(Duration::from_millis(timeout_ms), TcpStream::connect(addrs))
            .await
            .map_err(|_| {
                NtexError::from(ConnectError::Io(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("connect timed out after {timeout_ms}ms"),
                )))
            })?
            .map_err(|e| NtexError::from(ConnectError::Io(e)))
    }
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
        let clean_host = strip_ipv6_brackets(&host);
        let timeout_ms = self
            .connect_timeout_ms
            .unwrap_or(DEFAULT_CONNECT_TIMEOUT_MS);
        let pinned = self
            .pinned_target
            .as_ref()
            .filter(|t| t.matches(&host, port))
            .map(PinnedTarget::addrs);

        let stream = match pinned {
            Some(addrs) => {
                if addrs.is_empty() {
                    return Err(NtexError::from(ConnectError::Io(io::Error::new(
                        io::ErrorKind::AddrNotAvailable,
                        "pinned address list is empty",
                    ))));
                }
                if self.block_private_ips
                    && addrs
                        .iter()
                        .any(|a| is_blocked_ip(a.ip(), self.allow_loopback))
                {
                    return Err(NtexError::from(ConnectError::Io(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("{SSRF_BLOCKED_PREFIX} blocked IP address"),
                    ))));
                }
                connect_tcp_with_timeout(addrs, timeout_ms).await?
            }
            None if self.block_private_ips => {
                let cache = self.dns_cache.clone().unwrap_or_default();
                let validated = cache
                    .resolve_host_port_with_loopback(clean_host, port, self.allow_loopback)
                    .await
                    .map_err(|err| {
                        NtexError::from(ConnectError::Io(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            format!("{SSRF_BLOCKED_PREFIX} {}", err.sanitized_reason()),
                        )))
                    })?;
                connect_tcp_with_timeout(validated.as_ref(), timeout_ms).await?
            }
            None => connect_tcp_with_timeout((clean_host, port), timeout_ms).await?,
        };

        let _ = stream.set_nodelay(true);
        let std_stream = stream
            .into_std()
            .map_err(|e| NtexError::from(ConnectError::Io(e)))?;
        ntex::rt::from_tcp_stream(std_stream, ctx.st().clone())
            .map_err(|e| NtexError::from(ConnectError::Io(e)))
    }
}

pub(super) struct CachedProxyClient {
    pub(super) client: Client,
    pub(super) connector: ProxyConnector,
    pub(super) http_forward: Option<Rc<HttpForwardProxyConn>>,
}

impl CachedProxyClient {
    pub(super) fn close(self) {
        if let Some(fwd) = self.http_forward {
            fwd.close();
        }
        drop(self.client);
    }
}

pub(super) fn build_proxy_connector(
    proxy: &ProxyDescriptor,
    connect_timeout_ms: Option<u64>,
    pinned_target: Option<PinnedTarget>,
    block_private_ips: bool,
    allow_loopback: bool,
    dns_cache: Option<&SsrfDnsCache>,
) -> Result<ProxyConnector, HttpError> {
    let mut connector = match proxy {
        ProxyDescriptor::Http { url } => ProxyConnector::http_connect(url)
            .map_err(|e| {
                HttpError::config_error(format!("invalid HTTP proxy descriptor: {e}")).with_cause(e)
            })?
            .with_connect_timeout_ms(connect_timeout_ms),
        ProxyDescriptor::Socks(socks) => {
            ProxyConnector::socks(socks.clone()).with_connect_timeout_ms(connect_timeout_ms)
        }
        ProxyDescriptor::Custom { kind, .. } => {
            return Err(HttpError::config_error(format!(
                "Unsupported proxy type: {kind}"
            )));
        }
    };
    if let Some(pinned) = pinned_target {
        connector = connector.with_pinned_target(pinned);
    }
    if block_private_ips {
        connector = connector.with_block_private_ips(true);
    }
    if allow_loopback {
        connector = connector.with_allow_loopback(true);
    }
    if let Some(cache) = dns_cache {
        connector = connector.with_dns_cache(cache.clone());
    }
    Ok(connector)
}

pub(super) fn build_cached_proxy_client(
    proxy: &ProxyDescriptor,
    http_tls: &Arc<RustlsClientConfig>,
    block_private_ips: bool,
    dns_cache: Option<&SsrfDnsCache>,
) -> Result<CachedProxyClient, HttpError> {
    let connector = build_proxy_connector(proxy, None, None, block_private_ips, false, dns_cache)?;
    let (tag, http_forward) = match proxy {
        ProxyDescriptor::Http { url } => {
            let fwd = HttpForwardProxyConn::new(url).map_err(|e| {
                HttpError::config_error(format!("invalid HTTP proxy URL: {e}")).with_cause(e)
            })?;
            let tag = if block_private_ips {
                "CORDIS-HTTP-PROXY-GUARDED"
            } else {
                "CORDIS-HTTP-PROXY"
            };
            (tag, Some(Rc::new(fwd)))
        }
        ProxyDescriptor::Socks(_) => {
            let tag = if block_private_ips {
                "CORDIS-SOCKS-PROXY-GUARDED"
            } else {
                "CORDIS-SOCKS-PROXY"
            };
            (tag, None)
        }
        ProxyDescriptor::Custom { kind, .. } => {
            return Err(HttpError::config_error(format!(
                "Unsupported proxy type: {kind}"
            )));
        }
    };
    let client = build_ntex_client(connector.clone(), http_tls, tag);
    Ok(CachedProxyClient {
        client,
        connector,
        http_forward,
    })
}

// ---------------------------------------------------------------------------
// Per-worker LRU client cache keys and bounded O(1) LRU cache
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PinnedClientKey {
    host: String,
    port: u16,
    addrs: Vec<SocketAddr>,
    block_private_ips: bool,
    allow_loopback: bool,
    connect_timeout_ms: Option<u64>,
    tls_digest: Option<[u8; 32]>,
}

impl PinnedClientKey {
    pub fn new(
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
            host: strip_ipv6_brackets(host).to_ascii_lowercase(),
            port,
            addrs: canonical_addrs,
            block_private_ips,
            allow_loopback,
            connect_timeout_ms,
            tls_digest: None,
        }
    }

    #[inline]
    pub fn with_tls_digest(mut self, tls_digest: Option<[u8; 32]>) -> Self {
        self.tls_digest = tls_digest;
        self
    }

    #[inline]
    pub fn host(&self) -> &str {
        &self.host
    }

    #[inline]
    pub(super) fn port(&self) -> u16 {
        self.port
    }

    #[inline]
    pub fn addrs(&self) -> &[SocketAddr] {
        &self.addrs
    }

    #[inline]
    pub fn connect_timeout_ms(&self) -> Option<u64> {
        self.connect_timeout_ms
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct DirectTlsClientKey {
    pub(super) block_private_ips: bool,
    pub(super) tls_digest: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct TimeoutClientKey {
    block_private_ips: bool,
    proxy: Option<ProxyKey>,
    connect_timeout_ms: u64,
    tls_digest: Option<[u8; 32]>,
}

impl TimeoutClientKey {
    pub(super) fn direct(
        block_private_ips: bool,
        connect_timeout_ms: u64,
        tls_digest: Option<[u8; 32]>,
    ) -> Self {
        Self {
            block_private_ips,
            proxy: None,
            connect_timeout_ms,
            tls_digest,
        }
    }

    pub(super) fn proxied(
        block_private_ips: bool,
        proxy: ProxyKey,
        connect_timeout_ms: u64,
        tls_digest: Option<[u8; 32]>,
    ) -> Self {
        Self {
            block_private_ips,
            proxy: Some(proxy),
            connect_timeout_ms,
            tls_digest,
        }
    }

    pub(super) fn matches_proxy_scope(&self, registration_id: u64, scheme: Option<&str>) -> bool {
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
pub struct LruClientCache<K, V> {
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
    pub fn with_capacity(max_entries: usize) -> Self {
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

    #[inline]
    pub fn len(&self) -> usize {
        self.index.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.index.is_empty()
    }

    #[inline]
    fn detach(&mut self, idx: usize) {
        let (prev, next) = {
            let n = self.nodes[idx].as_mut().expect("valid lru cache node");
            (n.prev.take(), n.next.take())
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
            let n = self.nodes[idx].as_mut().expect("valid lru cache node");
            n.prev = old_tail;
            n.next = None;
        }
        match old_tail {
            Some(t) => self.nodes[t].as_mut().expect("valid tail node").next = Some(idx),
            None => self.head = Some(idx),
        }
        self.tail = Some(idx);
    }

    #[inline]
    fn move_to_tail(&mut self, idx: usize) {
        if self.tail != Some(idx) {
            self.detach(idx);
            self.push_tail(idx);
        }
    }

    fn remove_node(&mut self, idx: usize) -> LruCacheNode<K, V> {
        self.detach(idx);
        let node = self.nodes[idx].take().expect("valid lru cache node");
        self.free_slots.push(idx);
        self.index.remove(&node.key);
        node
    }

    pub(super) fn get(&mut self, key: &K) -> Option<V>
    where
        V: Clone,
    {
        let &idx = self.index.get(key)?;
        self.move_to_tail(idx);
        Some(
            self.nodes[idx]
                .as_ref()
                .expect("valid lru cache node")
                .value
                .clone(),
        )
    }

    pub fn get_or_insert_with<F, E, C>(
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
        while self.index.len() > self.max_entries {
            let Some(lru_idx) = self.head else { break };
            let evicted = self.remove_node(lru_idx);
            on_evict(evicted.value);
        }
        Ok(result)
    }

    pub(super) fn evict_where(&mut self, predicate: impl Fn(&K) -> bool) -> Vec<V> {
        let mut evicted = Vec::new();
        let mut cur = self.head;
        while let Some(idx) = cur {
            let Some(node) = self.nodes[idx].as_ref() else {
                break;
            };
            let (next, should_evict) = (node.next, predicate(&node.key));
            if should_evict {
                evicted.push(self.remove_node(idx).value);
            }
            cur = next;
        }
        evicted
    }

    pub fn drain_all(&mut self) -> Vec<V> {
        let mut values = Vec::with_capacity(self.index.len());
        let mut cur = self.head;
        while let Some(idx) = cur {
            let Some(node) = self.nodes[idx].take() else {
                break;
            };
            cur = node.next;
            values.push(node.value);
        }
        self.index.clear();
        self.nodes.clear();
        self.free_slots.clear();
        self.head = None;
        self.tail = None;
        values
    }
}

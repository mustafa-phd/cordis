use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use cordis_core::lock::lock;
use tokio::sync::watch;
use url::{Host, Url};

use super::{SsrfError, is_blocked_hostname, is_blocked_ip, normalize_hostname};

/// Default maximum number of cached `(host, port, allow_loopback)` entries in [`SsrfDnsCache`].
pub const DEFAULT_DNS_CACHE_CAPACITY: usize = 1024;
/// Default TTL for cached allowed DNS resolutions.
pub const DEFAULT_ALLOWED_TTL: Duration = Duration::from_secs(30);
/// Default TTL for cached blocked/negative DNS verdicts.
pub const DEFAULT_BLOCKED_TTL: Duration = Duration::from_secs(10);
/// Default timeout for a single upstream DNS lookup.
pub const DEFAULT_LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);

/// Configuration for [`SsrfDnsCache`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DnsCacheConfig {
    pub capacity: usize,
    pub allowed_ttl: Duration,
    pub blocked_ttl: Duration,
    pub lookup_timeout: Duration,
}

impl Default for DnsCacheConfig {
    fn default() -> Self {
        Self {
            capacity: DEFAULT_DNS_CACHE_CAPACITY,
            allowed_ttl: DEFAULT_ALLOWED_TTL,
            blocked_ttl: DEFAULT_BLOCKED_TTL,
            lookup_timeout: DEFAULT_LOOKUP_TIMEOUT,
        }
    }
}

type CacheKey = (String, u16, bool);
type LookupResult = Result<Arc<[SocketAddr]>, SsrfError>;
type InFlightRx = watch::Receiver<Option<LookupResult>>;

#[derive(Clone)]
enum CacheVerdict {
    Allowed(Arc<[SocketAddr]>),
    Blocked(SsrfError),
}

struct LruNode {
    key: CacheKey,
    verdict: CacheVerdict,
    expires_at: Instant,
    prev: Option<usize>,
    next: Option<usize>,
}

/// Strict O(1) bounded LRU table using an index-based doubly-linked list (safe Rust).
struct BoundedLru {
    capacity: usize,
    index: HashMap<CacheKey, usize>,
    nodes: Vec<Option<LruNode>>,
    free: Vec<usize>,
    head: Option<usize>, // Most recently used
    tail: Option<usize>, // Least recently used
}

impl BoundedLru {
    fn new(capacity: usize) -> Self {
        Self {
            capacity,
            index: HashMap::with_capacity(capacity.min(1024)),
            nodes: Vec::new(),
            free: Vec::new(),
            head: None,
            tail: None,
        }
    }

    #[inline]
    fn len(&self) -> usize {
        self.index.len()
    }

    fn clear(&mut self) {
        self.index.clear();
        self.nodes.clear();
        self.free.clear();
        self.head = None;
        self.tail = None;
    }

    fn detach(&mut self, idx: usize) {
        let (prev, next) = {
            let node = self.nodes[idx].as_ref().expect("valid LRU node");
            (node.prev, node.next)
        };
        if let Some(p) = prev {
            self.nodes[p].as_mut().expect("valid prev").next = next;
        } else {
            self.head = next;
        }
        if let Some(n) = next {
            self.nodes[n].as_mut().expect("valid next").prev = prev;
        } else {
            self.tail = prev;
        }
        let node = self.nodes[idx].as_mut().expect("valid LRU node");
        node.prev = None;
        node.next = None;
    }

    fn push_front(&mut self, idx: usize) {
        let old_head = self.head;
        {
            let node = self.nodes[idx].as_mut().expect("valid LRU node");
            node.prev = None;
            node.next = old_head;
        }
        if let Some(h) = old_head {
            self.nodes[h].as_mut().expect("valid head").prev = Some(idx);
        } else {
            self.tail = Some(idx);
        }
        self.head = Some(idx);
    }

    fn remove_idx(&mut self, idx: usize) {
        self.detach(idx);
        if let Some(node) = self.nodes[idx].take() {
            self.index.remove(&node.key);
            self.free.push(idx);
        }
    }

    fn get(&mut self, key: &CacheKey, now: Instant) -> Option<CacheVerdict> {
        let &idx = self.index.get(key)?;
        let expired = self.nodes[idx].as_ref().expect("valid LRU node").expires_at <= now;
        if expired {
            self.remove_idx(idx);
            return None;
        }
        if self.head != Some(idx) {
            self.detach(idx);
            self.push_front(idx);
        }
        self.nodes[idx].as_ref().map(|n| n.verdict.clone())
    }

    fn insert(&mut self, key: CacheKey, verdict: CacheVerdict, expires_at: Instant) {
        if self.capacity == 0 {
            return;
        }
        if let Some(&idx) = self.index.get(&key) {
            if let Some(node) = self.nodes[idx].as_mut() {
                node.verdict = verdict;
                node.expires_at = expires_at;
            }
            if self.head != Some(idx) {
                self.detach(idx);
                self.push_front(idx);
            }
            return;
        }
        if self.index.len() >= self.capacity
            && let Some(lru_idx) = self.tail
        {
            self.remove_idx(lru_idx);
        }
        let node = LruNode {
            key: key.clone(),
            verdict,
            expires_at,
            prev: None,
            next: None,
        };
        let idx = if let Some(slot) = self.free.pop() {
            self.nodes[slot] = Some(node);
            slot
        } else {
            let slot = self.nodes.len();
            self.nodes.push(Some(node));
            slot
        };
        self.index.insert(key, idx);
        self.push_front(idx);
    }
}

struct CacheState {
    lru: BoundedLru,
    in_flight: HashMap<CacheKey, (u64, InFlightRx)>,
    next_flight_id: u64,
}

struct InFlightGuard {
    state: Arc<Mutex<CacheState>>,
    key: CacheKey,
    flight_id: u64,
    completed: bool,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        if !self.completed {
            let mut guard = lock(&self.state);
            if guard
                .in_flight
                .get(&self.key)
                .is_some_and(|(id, _)| *id == self.flight_id)
            {
                guard.in_flight.remove(&self.key);
            }
        }
    }
}

/// Bounded O(1) TTL DNS cache with cancellation-safe single-flight miss coalescing
/// and fail-closed SSRF validation.
#[derive(Clone)]
pub struct SsrfDnsCache {
    state: Arc<Mutex<CacheState>>,
    config: DnsCacheConfig,
}

impl std::fmt::Debug for SsrfDnsCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SsrfDnsCache")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl Default for SsrfDnsCache {
    fn default() -> Self {
        Self::new()
    }
}

impl SsrfDnsCache {
    /// Creates a new [`SsrfDnsCache`] with default capacity (`1024`), TTLs (`30s` allowed /
    /// `10s` blocked), and lookup timeout (`5s`).
    pub fn new() -> Self {
        Self::with_config(DnsCacheConfig::default())
    }

    /// Creates a new [`SsrfDnsCache`] with explicit [`DnsCacheConfig`].
    pub fn with_config(config: DnsCacheConfig) -> Self {
        Self {
            state: Arc::new(Mutex::new(CacheState {
                lru: BoundedLru::new(config.capacity),
                in_flight: HashMap::new(),
                next_flight_id: 0,
            })),
            config,
        }
    }

    /// Returns the number of entries currently stored in the cache.
    pub fn len(&self) -> usize {
        lock(&self.state).lru.len()
    }

    /// Returns `true` if the cache has no stored entries.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Clears all cached DNS verdicts.
    pub fn clear(&self) {
        lock(&self.state).lru.clear();
    }

    /// Validates and resolves `url`, returning a non-empty `Arc<[SocketAddr]>` of public
    /// addresses or failing closed with [`SsrfError`].
    pub async fn resolve_url(&self, url: &Url) -> Result<Arc<[SocketAddr]>, SsrfError> {
        self.resolve_url_with_loopback(url, false).await
    }

    /// Validates and resolves `url` with optional native loopback opt-in, returning a non-empty
    /// `Arc<[SocketAddr]>` of allowed addresses or failing closed with [`SsrfError`].
    pub async fn resolve_url_with_loopback(
        &self,
        url: &Url,
        allow_loopback: bool,
    ) -> Result<Arc<[SocketAddr]>, SsrfError> {
        let port = url.port_or_known_default().ok_or(SsrfError::InvalidUrl)?;
        match url.host() {
            Some(Host::Ipv4(v4)) => {
                let ip = IpAddr::V4(v4);
                if is_blocked_ip(ip, allow_loopback) {
                    Err(SsrfError::BlockedIp(ip))
                } else {
                    Ok(Arc::from([SocketAddr::new(ip, port)]))
                }
            }
            Some(Host::Ipv6(v6)) => {
                let ip = IpAddr::V6(v6);
                if is_blocked_ip(ip, allow_loopback) {
                    Err(SsrfError::BlockedIp(ip))
                } else {
                    Ok(Arc::from([SocketAddr::new(ip, port)]))
                }
            }
            Some(Host::Domain(domain)) => {
                self.resolve_host_port_with_loopback(domain, port, allow_loopback)
                    .await
            }
            None => Err(SsrfError::InvalidUrl),
        }
    }

    /// Validates and resolves `(host, port)` using the bounded TTL cache and single-flight
    /// miss coalescing, failing closed on blocked hostnames, private/reserved IPs, lookup
    /// errors, timeouts, or empty results.
    pub async fn resolve_host_port(
        &self,
        host: &str,
        port: u16,
    ) -> Result<Arc<[SocketAddr]>, SsrfError> {
        self.resolve_host_port_with_loopback(host, port, false)
            .await
    }

    /// Same as [`Self::resolve_host_port`], with optional native loopback opt-in.
    pub async fn resolve_host_port_with_loopback(
        &self,
        host: &str,
        port: u16,
        allow_loopback: bool,
    ) -> Result<Arc<[SocketAddr]>, SsrfError> {
        self.resolve_host_port_with_options(
            host,
            port,
            allow_loopback,
            |norm_host, port| async move {
                tokio::net::lookup_host((norm_host.as_str(), port))
                    .await
                    .map(|iter| iter.collect::<Vec<_>>())
            },
        )
        .await
    }

    /// Same as [`Self::resolve_host_port`], but accepts a custom async lookup function
    /// (useful for deterministic testing without external DNS).
    pub async fn resolve_host_port_with<F, Fut>(
        &self,
        host: &str,
        port: u16,
        lookup: F,
    ) -> Result<Arc<[SocketAddr]>, SsrfError>
    where
        F: Fn(String, u16) -> Fut,
        Fut: Future<Output = std::io::Result<Vec<SocketAddr>>>,
    {
        self.resolve_host_port_with_options(host, port, false, lookup)
            .await
    }

    /// Same as [`Self::resolve_host_port_with`], with explicit `allow_loopback` isolation.
    pub async fn resolve_host_port_with_options<F, Fut>(
        &self,
        host: &str,
        port: u16,
        allow_loopback: bool,
        lookup: F,
    ) -> Result<Arc<[SocketAddr]>, SsrfError>
    where
        F: Fn(String, u16) -> Fut,
        Fut: Future<Output = std::io::Result<Vec<SocketAddr>>>,
    {
        let clean = host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host);
        if let Ok(ip) = clean.parse::<IpAddr>() {
            return if is_blocked_ip(ip, allow_loopback) {
                Err(SsrfError::BlockedIp(ip))
            } else {
                Ok(Arc::from([SocketAddr::new(ip, port)]))
            };
        }

        let normalized = normalize_hostname(host);
        if normalized.is_empty() {
            return Err(SsrfError::InvalidUrl);
        }
        if !allow_loopback && is_blocked_hostname(&normalized) {
            return Err(SsrfError::BlockedHostname);
        }

        let key = (normalized.clone(), port, allow_loopback);

        loop {
            enum Action {
                Hit(LookupResult),
                Wait(InFlightRx),
                Lead(u64, watch::Sender<Option<LookupResult>>),
            }

            let action = {
                let mut state = lock(&self.state);
                let now = Instant::now();
                if let Some(verdict) = state.lru.get(&key, now) {
                    match verdict {
                        CacheVerdict::Allowed(addrs) => Action::Hit(Ok(addrs)),
                        CacheVerdict::Blocked(err) => Action::Hit(Err(err)),
                    }
                } else if let Some((_, rx)) = state.in_flight.get(&key) {
                    Action::Wait(rx.clone())
                } else {
                    let flight_id = state.next_flight_id;
                    state.next_flight_id = state.next_flight_id.wrapping_add(1);
                    let (tx, rx) = watch::channel(None);
                    state.in_flight.insert(key.clone(), (flight_id, rx));
                    Action::Lead(flight_id, tx)
                }
            };

            match action {
                Action::Hit(res) => return res,
                Action::Wait(mut rx) => {
                    if let Ok(val) = rx.wait_for(|v| v.is_some()).await
                        && let Some(res) = val.clone()
                    {
                        return res;
                    }
                    // Leader was cancelled before publishing a result; retry loop.
                }
                Action::Lead(flight_id, tx) => {
                    let mut guard = InFlightGuard {
                        state: Arc::clone(&self.state),
                        key: key.clone(),
                        flight_id,
                        completed: false,
                    };

                    let lookup_fut = lookup(normalized.clone(), port);
                    let resolved: LookupResult =
                        match tokio::time::timeout(self.config.lookup_timeout, lookup_fut).await {
                            Err(_) => Err(SsrfError::LookupTimeout),
                            Ok(Err(_)) => Err(SsrfError::LookupFailed),
                            Ok(Ok(addrs)) if addrs.is_empty() => Err(SsrfError::EmptyAddresses),
                            Ok(Ok(addrs)) => {
                                if let Some(bad) = addrs
                                    .iter()
                                    .find(|addr| is_blocked_ip(addr.ip(), allow_loopback))
                                {
                                    Err(SsrfError::BlockedIp(bad.ip()))
                                } else {
                                    Ok(Arc::from(addrs))
                                }
                            }
                        };

                    let (verdict, ttl) = match &resolved {
                        Ok(addrs) => (
                            CacheVerdict::Allowed(Arc::clone(addrs)),
                            self.config.allowed_ttl,
                        ),
                        Err(err) => (CacheVerdict::Blocked(err.clone()), self.config.blocked_ttl),
                    };

                    {
                        let mut state = lock(&self.state);
                        if !ttl.is_zero() {
                            state.lru.insert(key.clone(), verdict, Instant::now() + ttl);
                        }
                        if state
                            .in_flight
                            .get(&key)
                            .is_some_and(|(id, _)| *id == flight_id)
                        {
                            state.in_flight.remove(&key);
                        }
                    }
                    guard.completed = true;
                    let _ = tx.send(Some(resolved.clone()));
                    return resolved;
                }
            }
        }
    }
}

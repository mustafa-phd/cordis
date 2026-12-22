//! Shared O(1) `const fn` SSRF IP/hostname blocklist and bounded O(1) TTL DNS cache
//! with single-flight miss coalescing.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[doc(hidden)]
#[cfg(not(target_arch = "wasm32"))]
pub const SSRF_BLOCKED_PREFIX: &str = "SSRF blocked:";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SsrfError {
    BlockedHostname,
    BlockedIp(IpAddr),
    LookupFailed,
    LookupTimeout,
    EmptyAddresses,
    InvalidUrl,
}

impl SsrfError {
    #[inline]
    pub const fn sanitized_reason(&self) -> &'static str {
        match self {
            Self::BlockedHostname => "blocked hostname",
            Self::BlockedIp(_) => "blocked IP address",
            Self::LookupFailed => "DNS lookup failed",
            Self::LookupTimeout => "DNS lookup timed out",
            Self::EmptyAddresses => "DNS lookup returned no addresses",
            Self::InvalidUrl => "invalid target URL",
        }
    }
}

impl fmt::Display for SsrfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BlockedIp(ip) => write!(f, "blocked IP address {ip}"),
            other => f.write_str(other.sanitized_reason()),
        }
    }
}

impl std::error::Error for SsrfError {}

#[inline]
pub const fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_ipv4(v4),
        IpAddr::V6(v6) => is_private_ipv6(v6),
    }
}

#[inline]
pub const fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => v6.is_loopback(),
    }
}

#[inline]
pub const fn is_blocked_ip(ip: IpAddr, allow_loopback: bool) -> bool {
    is_private_ip(ip) && !(allow_loopback && is_loopback_ip(ip))
}

#[inline]
pub const fn is_private_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    a == 0
        || a == 10
        || (a == 100 && (b & 0xc0) == 64)
        || a == 127
        || (a == 169 && b == 254)
        || (a == 172 && (b & 0xf0) == 16)
        || (a == 192 && b == 0 && c == 0)
        || (a == 192 && b == 168)
        || (a == 198 && (b & 0xfe) == 18)
        || a >= 224
}

#[inline]
pub const fn is_private_ipv6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    if s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 {
        if s[5] == 0 {
            if s[6] == 0 && s[7] <= 1 {
                return true;
            }
            return is_private_ipv4(Ipv4Addr::new(
                (s[6] >> 8) as u8,
                s[6] as u8,
                (s[7] >> 8) as u8,
                s[7] as u8,
            ));
        }
        if s[5] == 0xffff {
            return is_private_ipv4(Ipv4Addr::new(
                (s[6] >> 8) as u8,
                s[6] as u8,
                (s[7] >> 8) as u8,
                s[7] as u8,
            ));
        }
    }
    (s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0xffff && s[5] == 0)
        || (s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0)
        || (s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0)
        || (s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0x0001)
        || (s[0] == 0x2001 && s[1] == 0x0000)
        || s[0] == 0x2002
        || (s[0] & 0xfe00) == 0xfc00
        || (s[0] & 0xffc0) == 0xfe80
        || (s[0] & 0xffc0) == 0xfec0
        || (s[0] & 0xff00) == 0xff00
}

#[inline]
pub fn is_blocked_hostname(domain: &str) -> bool {
    let host = domain.trim_end_matches('.');
    host.eq_ignore_ascii_case("localhost")
        || (host.len() > 10 && host[host.len() - 10..].eq_ignore_ascii_case(".localhost"))
}

#[inline]
pub fn normalize_hostname(host: &str) -> String {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

#[cfg(not(target_arch = "wasm32"))]
mod dns_cache {
    use std::collections::HashMap;
    use std::future::Future;
    use std::net::{IpAddr, SocketAddr};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use cordis_core::lock::lock;
    use tokio::sync::watch;
    use url::{Host, Url};

    use super::{SsrfError, is_blocked_hostname, is_blocked_ip, normalize_hostname};

    pub const DEFAULT_DNS_CACHE_CAPACITY: usize = 1024;
    pub const DEFAULT_ALLOWED_TTL: Duration = Duration::from_secs(30);
    pub const DEFAULT_BLOCKED_TTL: Duration = Duration::from_secs(10);
    pub const DEFAULT_LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);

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

    struct LruNode {
        key: CacheKey,
        verdict: LookupResult,
        expires_at: Instant,
        prev: Option<usize>,
        next: Option<usize>,
    }

    struct BoundedLru {
        capacity: usize,
        index: HashMap<CacheKey, usize>,
        nodes: Vec<Option<LruNode>>,
        free: Vec<usize>,
        head: Option<usize>,
        tail: Option<usize>,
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

        fn clear(&mut self) {
            self.index.clear();
            self.nodes.clear();
            self.free.clear();
            self.head = None;
            self.tail = None;
        }

        fn detach(&mut self, idx: usize) {
            let (prev, next) = {
                let n = self.nodes[idx].as_mut().expect("lru node");
                (n.prev.take(), n.next.take())
            };
            match prev {
                Some(p) => self.nodes[p].as_mut().expect("prev").next = next,
                None => self.head = next,
            }
            match next {
                Some(n) => self.nodes[n].as_mut().expect("next").prev = prev,
                None => self.tail = prev,
            }
        }

        fn push_front(&mut self, idx: usize) {
            let old = self.head;
            let n = self.nodes[idx].as_mut().expect("lru node");
            n.prev = None;
            n.next = old;
            match old {
                Some(h) => self.nodes[h].as_mut().expect("head").prev = Some(idx),
                None => self.tail = Some(idx),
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

        fn get(&mut self, key: &CacheKey, now: Instant) -> Option<LookupResult> {
            let &idx = self.index.get(key)?;
            if self.nodes[idx].as_ref()?.expires_at <= now {
                self.remove_idx(idx);
                return None;
            }
            if self.head != Some(idx) {
                self.detach(idx);
                self.push_front(idx);
            }
            self.nodes[idx].as_ref().map(|n| n.verdict.clone())
        }

        fn insert(&mut self, key: CacheKey, verdict: LookupResult, expires_at: Instant) {
            if self.capacity == 0 {
                return;
            }
            if let Some(&idx) = self.index.get(&key) {
                if let Some(n) = self.nodes[idx].as_mut() {
                    n.verdict = verdict;
                    n.expires_at = expires_at;
                }
                if self.head != Some(idx) {
                    self.detach(idx);
                    self.push_front(idx);
                }
                return;
            }
            if self.index.len() >= self.capacity
                && let Some(lru) = self.tail
            {
                self.remove_idx(lru);
            }
            let node = LruNode {
                key: key.clone(),
                verdict,
                expires_at,
                prev: None,
                next: None,
            };
            let idx = match self.free.pop() {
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
                let mut g = lock(&self.state);
                if g.in_flight
                    .get(&self.key)
                    .is_some_and(|(id, _)| *id == self.flight_id)
                {
                    g.in_flight.remove(&self.key);
                }
            }
        }
    }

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
        pub fn new() -> Self {
            Self::with_config(DnsCacheConfig::default())
        }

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

        pub fn len(&self) -> usize {
            lock(&self.state).lru.index.len()
        }
        pub fn is_empty(&self) -> bool {
            self.len() == 0
        }
        pub fn clear(&self) {
            lock(&self.state).lru.clear();
        }

        pub async fn resolve_url(&self, url: &Url) -> LookupResult {
            self.resolve_url_with_loopback(url, false).await
        }

        pub async fn resolve_url_with_loopback(
            &self,
            url: &Url,
            allow_loopback: bool,
        ) -> LookupResult {
            let port = url.port_or_known_default().ok_or(SsrfError::InvalidUrl)?;
            match url.host() {
                Some(Host::Ipv4(v4)) => check_ip(IpAddr::V4(v4), port, allow_loopback),
                Some(Host::Ipv6(v6)) => check_ip(IpAddr::V6(v6), port, allow_loopback),
                Some(Host::Domain(d)) => {
                    self.resolve_host_port_with_loopback(d, port, allow_loopback)
                        .await
                }
                None => Err(SsrfError::InvalidUrl),
            }
        }

        pub async fn resolve_host_port(&self, host: &str, port: u16) -> LookupResult {
            self.resolve_host_port_with_loopback(host, port, false)
                .await
        }

        pub async fn resolve_host_port_with_loopback(
            &self,
            host: &str,
            port: u16,
            allow_loopback: bool,
        ) -> LookupResult {
            self.resolve_host_port_with_options(host, port, allow_loopback, |h, p| async move {
                tokio::net::lookup_host((h.as_str(), p))
                    .await
                    .map(|it| it.collect::<Vec<_>>())
            })
            .await
        }

        pub async fn resolve_host_port_with<F, Fut>(
            &self,
            host: &str,
            port: u16,
            lookup: F,
        ) -> LookupResult
        where
            F: Fn(String, u16) -> Fut,
            Fut: Future<Output = std::io::Result<Vec<SocketAddr>>>,
        {
            self.resolve_host_port_with_options(host, port, false, lookup)
                .await
        }

        pub async fn resolve_host_port_with_options<F, Fut>(
            &self,
            host: &str,
            port: u16,
            allow_loopback: bool,
            lookup: F,
        ) -> LookupResult
        where
            F: Fn(String, u16) -> Fut,
            Fut: Future<Output = std::io::Result<Vec<SocketAddr>>>,
        {
            let clean = host
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .unwrap_or(host);
            if let Ok(ip) = clean.parse::<IpAddr>() {
                return check_ip(ip, port, allow_loopback);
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
                    let mut st = lock(&self.state);
                    if let Some(res) = st.lru.get(&key, Instant::now()) {
                        Action::Hit(res)
                    } else if let Some((_, rx)) = st.in_flight.get(&key) {
                        Action::Wait(rx.clone())
                    } else {
                        let id = st.next_flight_id;
                        st.next_flight_id = id.wrapping_add(1);
                        let (tx, rx) = watch::channel(None);
                        st.in_flight.insert(key.clone(), (id, rx));
                        Action::Lead(id, tx)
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
                    }
                    Action::Lead(flight_id, tx) => {
                        let mut guard = InFlightGuard {
                            state: Arc::clone(&self.state),
                            key: key.clone(),
                            flight_id,
                            completed: false,
                        };
                        let resolved = match tokio::time::timeout(
                            self.config.lookup_timeout,
                            lookup(normalized.clone(), port),
                        )
                        .await
                        {
                            Err(_) => Err(SsrfError::LookupTimeout),
                            Ok(Err(_)) => Err(SsrfError::LookupFailed),
                            Ok(Ok(addrs)) if addrs.is_empty() => Err(SsrfError::EmptyAddresses),
                            Ok(Ok(addrs)) => match addrs
                                .iter()
                                .find(|a| is_blocked_ip(a.ip(), allow_loopback))
                                .map(|b| b.ip())
                            {
                                Some(ip) => Err(SsrfError::BlockedIp(ip)),
                                None => Ok(Arc::from(addrs)),
                            },
                        };
                        let ttl = if resolved.is_ok() {
                            self.config.allowed_ttl
                        } else {
                            self.config.blocked_ttl
                        };
                        {
                            let mut st = lock(&self.state);
                            if !ttl.is_zero() {
                                st.lru
                                    .insert(key.clone(), resolved.clone(), Instant::now() + ttl);
                            }
                            if st
                                .in_flight
                                .get(&key)
                                .is_some_and(|(id, _)| *id == flight_id)
                            {
                                st.in_flight.remove(&key);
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

    fn check_ip(ip: IpAddr, port: u16, allow_loopback: bool) -> LookupResult {
        if is_blocked_ip(ip, allow_loopback) {
            Err(SsrfError::BlockedIp(ip))
        } else {
            Ok(Arc::from([SocketAddr::new(ip, port)]))
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub use dns_cache::{
    DEFAULT_ALLOWED_TTL, DEFAULT_BLOCKED_TTL, DEFAULT_DNS_CACHE_CAPACITY, DEFAULT_LOOKUP_TIMEOUT,
    DnsCacheConfig, SsrfDnsCache,
};

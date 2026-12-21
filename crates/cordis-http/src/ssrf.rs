//! Shared O(1) `const fn` SSRF IP/hostname blocklist and bounded O(1) TTL DNS cache
//! with single-flight miss coalescing.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Reason an SSRF check rejected a target host or resolved IP address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SsrfError {
    /// Hostname is `localhost` or `*.localhost`.
    BlockedHostname,
    /// Target or resolved IP address falls inside a blocked private, reserved, or transition range.
    BlockedIp(IpAddr),
    /// DNS resolution failed (fail-closed).
    LookupFailed,
    /// DNS resolution exceeded the configured timeout (fail-closed).
    LookupTimeout,
    /// DNS resolution returned zero addresses (fail-closed).
    EmptyAddresses,
    /// Target URL has no valid host or port.
    InvalidUrl,
}

impl fmt::Display for SsrfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BlockedHostname => f.write_str("blocked hostname"),
            Self::BlockedIp(ip) => write!(f, "blocked IP address {ip}"),
            Self::LookupFailed => f.write_str("DNS lookup failed"),
            Self::LookupTimeout => f.write_str("DNS lookup timed out"),
            Self::EmptyAddresses => f.write_str("DNS lookup returned no addresses"),
            Self::InvalidUrl => f.write_str("invalid target URL"),
        }
    }
}

impl std::error::Error for SsrfError {}

/// Returns `true` if `ip` belongs to a private, loopback, link-local/metadata, CGNAT,
/// reserved, unspecified, multicast, broadcast, or IPv6 transition/discard range
/// (O(1) `const fn` bitmask classification).
#[inline]
pub const fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_ipv4(v4),
        IpAddr::V6(v6) => is_private_ipv6(v6),
    }
}

/// Returns `true` if `ip` is a blocked IPv4 SSRF target (O(1) `const fn` bitmask check):
/// - `0.0.0.0/8` (unspecified / "this network")
/// - `10.0.0.0/8` (RFC 1918)
/// - `100.64.0.0/10` (CGNAT, RFC 6598)
/// - `127.0.0.0/8` (loopback)
/// - `169.254.0.0/16` (link-local / cloud metadata)
/// - `172.16.0.0/12` (RFC 1918)
/// - `192.0.0.0/24` (IETF protocol assignments, RFC 6890)
/// - `192.168.0.0/16` (RFC 1918)
/// - `198.18.0.0/15` (benchmarking, RFC 2544)
/// - `224.0.0.0/4` (multicast)
/// - `240.0.0.0/4` (reserved for future use, including `255.255.255.255` broadcast)
#[inline]
pub const fn is_private_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _d] = ip.octets();
    // 0.0.0.0/8 (unspecified / "this network")
    a == 0
        // 10.0.0.0/8 (RFC 1918)
        || a == 10
        // 100.64.0.0/10 (CGNAT)
        || (a == 100 && (b & 0xc0) == 64)
        // 127.0.0.0/8 (loopback)
        || a == 127
        // 169.254.0.0/16 (link-local / cloud metadata)
        || (a == 169 && b == 254)
        // 172.16.0.0/12 (RFC 1918)
        || (a == 172 && (b & 0xf0) == 16)
        // 192.0.0.0/24 (IETF protocol assignments)
        || (a == 192 && b == 0 && c == 0)
        // 192.168.0.0/16 (RFC 1918)
        || (a == 192 && b == 168)
        // 198.18.0.0/15 (benchmarking)
        || (a == 198 && (b & 0xfe) == 18)
        // 224.0.0.0/4 (multicast) and 240.0.0.0/4 (reserved + broadcast 255.255.255.255)
        || a >= 224
}

/// Returns `true` if `ip` is a blocked IPv6 SSRF target (O(1) `const fn` bitmask check):
/// - `::` (unspecified) and `::1` (loopback)
/// - `::ffff:0:0/96` (IPv4-mapped IPv6, checking the embedded IPv4 against [`is_private_ipv4`])
/// - `::ffff:0:0:0/96` (IPv4-translated / SIIT, RFC 2765)
/// - `100::/64` (Discard-Only, RFC 6666)
/// - `64:ff9b::/96` (NAT64 well-known prefix, RFC 6052)
/// - `64:ff9b:1::/48` (NAT64 local-use prefix, RFC 8215)
/// - `2001::/32` (Teredo tunneling, RFC 4380)
/// - `2002::/16` (6to4 tunneling, RFC 3056)
/// - `fc00::/7` (Unique Local Addresses, RFC 4193)
/// - `fe80::/10` (link-local unicast)
/// - `ff00::/8` (multicast)
#[inline]
pub const fn is_private_ipv6(ip: Ipv6Addr) -> bool {
    let segs = ip.segments();
    // :: (unspecified) or ::1 (loopback)
    if segs[0] == 0
        && segs[1] == 0
        && segs[2] == 0
        && segs[3] == 0
        && segs[4] == 0
        && segs[5] == 0
        && segs[6] == 0
        && segs[7] <= 1
    {
        return true;
    }
    // ::ffff:0:0/96 (IPv4-mapped IPv6)
    if segs[0] == 0
        && segs[1] == 0
        && segs[2] == 0
        && segs[3] == 0
        && segs[4] == 0
        && segs[5] == 0xffff
    {
        let v4 = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            segs[6] as u8,
            (segs[7] >> 8) as u8,
            segs[7] as u8,
        );
        return is_private_ipv4(v4);
    }
    // ::ffff:0:0:0/96 (IPv4-translated / SIIT, RFC 2765)
    if segs[0] == 0
        && segs[1] == 0
        && segs[2] == 0
        && segs[3] == 0
        && segs[4] == 0xffff
        && segs[5] == 0
    {
        return true;
    }
    // 100::/64 (Discard-Only, RFC 6666)
    if segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 {
        return true;
    }
    // 64:ff9b::/96 (NAT64 well-known, RFC 6052)
    if segs[0] == 0x0064
        && segs[1] == 0xff9b
        && segs[2] == 0
        && segs[3] == 0
        && segs[4] == 0
        && segs[5] == 0
    {
        return true;
    }
    // 64:ff9b:1::/48 (NAT64 local-use, RFC 8215)
    if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001 {
        return true;
    }
    // 2001::/32 (Teredo, RFC 4380)
    if segs[0] == 0x2001 && segs[1] == 0x0000 {
        return true;
    }
    // 2002::/16 (6to4, RFC 3056)
    if segs[0] == 0x2002 {
        return true;
    }
    // fc00::/7 (unique local)
    if (segs[0] & 0xfe00) == 0xfc00 {
        return true;
    }
    // fe80::/10 (link-local)
    if (segs[0] & 0xffc0) == 0xfe80 {
        return true;
    }
    // ff00::/8 (multicast)
    (segs[0] & 0xff00) == 0xff00
}

/// Returns `true` if `domain` is `localhost` or a `*.localhost` subdomain
/// (case-insensitive, ignoring trailing dots).
#[inline]
pub fn is_blocked_hostname(domain: &str) -> bool {
    let host = domain.trim_end_matches('.');
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    const SUFFIX: &str = ".localhost";
    host.len() > SUFFIX.len() && host[host.len() - SUFFIX.len()..].eq_ignore_ascii_case(SUFFIX)
}

/// Normalizes a hostname by stripping optional IPv6 brackets (`[...]`), stripping
/// trailing dots, and lowercasing ASCII characters.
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

    use super::{SsrfError, is_blocked_hostname, is_private_ip, normalize_hostname};

    /// Default maximum number of cached `(host, port)` entries in [`SsrfDnsCache`].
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

    type CacheKey = (String, u16);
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
            let port = url.port_or_known_default().ok_or(SsrfError::InvalidUrl)?;
            match url.host() {
                Some(Host::Ipv4(v4)) => {
                    let ip = IpAddr::V4(v4);
                    if is_private_ip(ip) {
                        Err(SsrfError::BlockedIp(ip))
                    } else {
                        Ok(Arc::from([SocketAddr::new(ip, port)]))
                    }
                }
                Some(Host::Ipv6(v6)) => {
                    let ip = IpAddr::V6(v6);
                    if is_private_ip(ip) {
                        Err(SsrfError::BlockedIp(ip))
                    } else {
                        Ok(Arc::from([SocketAddr::new(ip, port)]))
                    }
                }
                Some(Host::Domain(domain)) => self.resolve_host_port(domain, port).await,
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
            self.resolve_host_port_with(host, port, |norm_host, port| async move {
                tokio::net::lookup_host((norm_host.as_str(), port))
                    .await
                    .map(|iter| iter.collect::<Vec<_>>())
            })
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
            let clean = host
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .unwrap_or(host);
            if let Ok(ip) = clean.parse::<IpAddr>() {
                return if is_private_ip(ip) {
                    Err(SsrfError::BlockedIp(ip))
                } else {
                    Ok(Arc::from([SocketAddr::new(ip, port)]))
                };
            }

            let normalized = normalize_hostname(host);
            if normalized.is_empty() {
                return Err(SsrfError::InvalidUrl);
            }
            if is_blocked_hostname(&normalized) {
                return Err(SsrfError::BlockedHostname);
            }

            let key = (normalized.clone(), port);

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
                        let resolved: LookupResult = match tokio::time::timeout(
                            self.config.lookup_timeout,
                            lookup_fut,
                        )
                        .await
                        {
                            Err(_) => Err(SsrfError::LookupTimeout),
                            Ok(Err(_)) => Err(SsrfError::LookupFailed),
                            Ok(Ok(addrs)) if addrs.is_empty() => Err(SsrfError::EmptyAddresses),
                            Ok(Ok(addrs)) => {
                                if let Some(bad) =
                                    addrs.iter().find(|addr| is_private_ip(addr.ip()))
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
                            Err(err) => {
                                (CacheVerdict::Blocked(err.clone()), self.config.blocked_ttl)
                            }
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
}

#[cfg(not(target_arch = "wasm32"))]
pub use dns_cache::{
    DEFAULT_ALLOWED_TTL, DEFAULT_BLOCKED_TTL, DEFAULT_DNS_CACHE_CAPACITY, DEFAULT_LOOKUP_TIMEOUT,
    DnsCacheConfig, SsrfDnsCache,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_blocklist_covers_all_private_and_reserved_ranges() {
        let blocked = [
            // 0.0.0.0/8
            Ipv4Addr::new(0, 0, 0, 0),
            Ipv4Addr::new(0, 255, 255, 255),
            // 10.0.0.0/8
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 255, 255, 254),
            // 100.64.0.0/10
            Ipv4Addr::new(100, 64, 0, 1),
            Ipv4Addr::new(100, 127, 255, 254),
            // 127.0.0.0/8
            Ipv4Addr::new(127, 0, 0, 1),
            Ipv4Addr::new(127, 255, 255, 254),
            // 169.254.0.0/16
            Ipv4Addr::new(169, 254, 169, 254),
            // 172.16.0.0/12
            Ipv4Addr::new(172, 16, 0, 1),
            Ipv4Addr::new(172, 31, 255, 254),
            // 192.0.0.0/24 (IETF protocol assignments)
            Ipv4Addr::new(192, 0, 0, 0),
            Ipv4Addr::new(192, 0, 0, 1),
            Ipv4Addr::new(192, 0, 0, 255),
            // 192.168.0.0/16
            Ipv4Addr::new(192, 168, 0, 1),
            Ipv4Addr::new(192, 168, 255, 254),
            // 198.18.0.0/15 (benchmarking)
            Ipv4Addr::new(198, 18, 0, 0),
            Ipv4Addr::new(198, 18, 0, 1),
            Ipv4Addr::new(198, 19, 255, 255),
            // 224.0.0.0/4 (multicast)
            Ipv4Addr::new(224, 0, 0, 1),
            Ipv4Addr::new(239, 255, 255, 255),
            // 240.0.0.0/4 (reserved + broadcast)
            Ipv4Addr::new(240, 0, 0, 0),
            Ipv4Addr::new(240, 0, 0, 1),
            Ipv4Addr::new(254, 1, 2, 3),
            Ipv4Addr::new(255, 255, 255, 255),
        ];
        for ip in blocked {
            assert!(is_private_ipv4(ip), "expected blocked IPv4: {ip}");
            assert!(is_private_ip(IpAddr::V4(ip)));
        }

        let public = [
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::new(8, 8, 8, 8),
            Ipv4Addr::new(93, 184, 216, 34),
            Ipv4Addr::new(100, 63, 255, 255),
            Ipv4Addr::new(100, 128, 0, 1),
            Ipv4Addr::new(172, 15, 255, 255),
            Ipv4Addr::new(172, 32, 0, 1),
            Ipv4Addr::new(192, 0, 1, 1),
            Ipv4Addr::new(192, 167, 255, 255),
            Ipv4Addr::new(198, 17, 255, 255),
            Ipv4Addr::new(198, 20, 0, 1),
            Ipv4Addr::new(223, 255, 255, 255),
        ];
        for ip in public {
            assert!(!is_private_ipv4(ip), "expected public IPv4: {ip}");
            assert!(!is_private_ip(IpAddr::V4(ip)));
        }
    }

    #[test]
    fn ipv6_blocklist_covers_transition_and_discard_prefixes() {
        let blocked = [
            "::",
            "::1",
            "fc00::1",
            "fd12:3456:789a::1",
            "fe80::1",
            "febf::1",
            "ff02::1",
            // IPv4-mapped IPv6 (including new reserved IPv4 blocks)
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:192.0.0.1",
            "::ffff:198.18.0.1",
            "::ffff:240.0.0.1",
            // IPv4-translated (::ffff:0:0:0/96)
            "::ffff:0:127.0.0.1",
            "::ffff:0:93.184.216.34",
            // Discard-only (100::/64)
            "100::",
            "100::1",
            "100::ffff:ffff:ffff:ffff",
            // NAT64 well-known (64:ff9b::/96)
            "64:ff9b::127.0.0.1",
            "64:ff9b::169.254.169.254",
            "64:ff9b::93.184.216.34",
            // NAT64 local-use (64:ff9b:1::/48)
            "64:ff9b:1::1",
            "64:ff9b:1:abcd::127.0.0.1",
            // 6to4 (2002::/16)
            "2002:7f00:0001::1",
            "2002:a9fe:a9fe::1",
            "2002:5db8:d822::1",
            // Teredo (2001::/32)
            "2001::1",
            "2001:0:4136:e378:8000:63bf:3fff:fdd2",
        ];
        for raw in blocked {
            let ip: Ipv6Addr = raw.parse().unwrap();
            assert!(is_private_ipv6(ip), "expected blocked IPv6: {ip}");
            assert!(is_private_ip(IpAddr::V6(ip)));
        }

        let public = [
            "2001:4860:4860::8888",
            "2606:2800:220:1:248:1893:25c8:1946",
            "::ffff:93.184.216.34",
            "100:0:0:1::1",
            "64:ff9b:2::1",
            "2001:1::1",
            "2003::1",
        ];
        for raw in public {
            let ip: Ipv6Addr = raw.parse().unwrap();
            assert!(!is_private_ipv6(ip), "expected public IPv6: {ip}");
            assert!(!is_private_ip(IpAddr::V6(ip)));
        }
    }

    #[test]
    fn blocked_hostname_and_normalization() {
        for blocked in [
            "localhost",
            "LOCALHOST",
            "localhost.",
            "LOCALHOST...",
            "sub.localhost",
            "a.b.LOCALHOST.",
        ] {
            assert!(
                is_blocked_hostname(blocked),
                "expected blocked hostname: {blocked}"
            );
        }
        for allowed in [
            "example.com",
            "localhost.example.com",
            "notlocalhost",
            ".localhost",
        ] {
            assert!(
                !is_blocked_hostname(allowed),
                "expected allowed hostname: {allowed}"
            );
        }
        assert_eq!(normalize_hostname("Example.COM."), "example.com");
        assert_eq!(normalize_hostname("[2001:DB8::1]"), "2001:db8::1");
    }

    #[cfg(not(target_arch = "wasm32"))]
    mod cache_tests {
        use std::io;
        use std::net::SocketAddr;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Duration;

        use super::*;

        #[tokio::test]
        async fn cache_hit_avoids_second_lookup_and_expires_after_ttl() {
            let cache = SsrfDnsCache::with_config(DnsCacheConfig {
                capacity: 16,
                allowed_ttl: Duration::from_millis(60),
                blocked_ttl: Duration::from_millis(40),
                lookup_timeout: Duration::from_secs(1),
            });
            let calls = Arc::new(AtomicUsize::new(0));
            let pub_addr: SocketAddr = "93.184.216.34:443".parse().unwrap();

            let lookup = {
                let calls = Arc::clone(&calls);
                move |_h: String, _p: u16| {
                    let calls = Arc::clone(&calls);
                    async move {
                        calls.fetch_add(1, Ordering::SeqCst);
                        Ok(vec![pub_addr])
                    }
                }
            };

            let r1 = cache
                .resolve_host_port_with("Example.COM.", 443, lookup.clone())
                .await
                .unwrap();
            let r2 = cache
                .resolve_host_port_with("example.com", 443, lookup.clone())
                .await
                .unwrap();
            assert_eq!(r1.as_ref(), &[pub_addr]);
            assert_eq!(r2.as_ref(), &[pub_addr]);
            assert_eq!(calls.load(Ordering::SeqCst), 1);

            tokio::time::sleep(Duration::from_millis(80)).await;
            let _r3 = cache
                .resolve_host_port_with("example.com", 443, lookup)
                .await
                .unwrap();
            assert_eq!(calls.load(Ordering::SeqCst), 2);
        }

        #[tokio::test]
        async fn single_flight_coalesces_concurrent_misses() {
            let cache = SsrfDnsCache::new();
            let calls = Arc::new(AtomicUsize::new(0));
            let pub_addr: SocketAddr = "93.184.216.34:80".parse().unwrap();

            let mut handles = Vec::new();
            for _ in 0..16 {
                let cache = cache.clone();
                let calls = Arc::clone(&calls);
                handles.push(tokio::spawn(async move {
                    cache
                        .resolve_host_port_with("coalesce.example", 80, move |_h, _p| {
                            let calls = Arc::clone(&calls);
                            async move {
                                calls.fetch_add(1, Ordering::SeqCst);
                                tokio::time::sleep(Duration::from_millis(30)).await;
                                Ok(vec![pub_addr])
                            }
                        })
                        .await
                }));
            }

            for h in handles {
                let addrs = h.await.unwrap().unwrap();
                assert_eq!(addrs.as_ref(), &[pub_addr]);
            }
            assert_eq!(
                calls.load(Ordering::SeqCst),
                1,
                "concurrent misses must coalesce into a single lookup"
            );
        }

        #[tokio::test]
        async fn bounded_capacity_evicts_lru_in_o1() {
            let cache = SsrfDnsCache::with_config(DnsCacheConfig {
                capacity: 3,
                allowed_ttl: Duration::from_secs(60),
                blocked_ttl: Duration::from_secs(60),
                lookup_timeout: Duration::from_secs(1),
            });
            let pub_addr: SocketAddr = "93.184.216.34:80".parse().unwrap();
            let calls = Arc::new(AtomicUsize::new(0));

            for host in ["a.test", "b.test", "c.test"] {
                let calls = Arc::clone(&calls);
                cache
                    .resolve_host_port_with(host, 80, move |_, _| {
                        let calls = Arc::clone(&calls);
                        async move {
                            calls.fetch_add(1, Ordering::SeqCst);
                            Ok(vec![pub_addr])
                        }
                    })
                    .await
                    .unwrap();
            }
            assert_eq!(cache.len(), 3);

            // Touch a.test so b.test becomes the LRU entry.
            let _ = cache
                .resolve_host_port_with("a.test", 80, |_, _| async { panic!("should hit cache") })
                .await
                .unwrap();

            // Insert d.test -> should evict b.test, keeping len == 3.
            let _ = cache
                .resolve_host_port_with("d.test", 80, move |_, _| async move { Ok(vec![pub_addr]) })
                .await
                .unwrap();
            assert_eq!(cache.len(), 3);

            // a.test is still cached; b.test was evicted and triggers a fresh lookup.
            let _ = cache
                .resolve_host_port_with("a.test", 80, |_, _| async { panic!("a.test must hit") })
                .await
                .unwrap();
            let b_calls = Arc::new(AtomicUsize::new(0));
            let b_calls_c = Arc::clone(&b_calls);
            let _ = cache
                .resolve_host_port_with("b.test", 80, move |_, _| {
                    let b_calls_c = Arc::clone(&b_calls_c);
                    async move {
                        b_calls_c.fetch_add(1, Ordering::SeqCst);
                        Ok(vec![pub_addr])
                    }
                })
                .await
                .unwrap();
            assert_eq!(b_calls.load(Ordering::SeqCst), 1);
            assert_eq!(cache.len(), 3);
        }

        #[tokio::test]
        async fn fails_closed_on_error_timeout_empty_and_mixed_private_ips() {
            let cache = SsrfDnsCache::with_config(DnsCacheConfig {
                capacity: 16,
                allowed_ttl: Duration::from_secs(10),
                blocked_ttl: Duration::from_secs(10),
                lookup_timeout: Duration::from_millis(30),
            });

            // Blocked hostname never calls lookup.
            let err = cache
                .resolve_host_port_with("sub.localhost.", 80, |_, _| async {
                    panic!("localhost must not invoke DNS")
                })
                .await
                .unwrap_err();
            assert_eq!(err, SsrfError::BlockedHostname);

            // Lookup error fails closed.
            let err = cache
                .resolve_host_port_with("err.invalid", 80, |_, _| async {
                    Err(io::Error::other("nxdomain"))
                })
                .await
                .unwrap_err();
            assert_eq!(err, SsrfError::LookupFailed);

            // Empty result fails closed.
            let err = cache
                .resolve_host_port_with("empty.invalid", 80, |_, _| async { Ok(Vec::new()) })
                .await
                .unwrap_err();
            assert_eq!(err, SsrfError::EmptyAddresses);

            // Timeout fails closed.
            let err = cache
                .resolve_host_port_with("slow.invalid", 80, |_, _| async {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    Ok(vec!["93.184.216.34:80".parse().unwrap()])
                })
                .await
                .unwrap_err();
            assert_eq!(err, SsrfError::LookupTimeout);

            // Mixed public + private IP list fails closed.
            let err = cache
                .resolve_host_port_with("rebind.invalid", 80, |_, _| async {
                    Ok(vec![
                        "93.184.216.34:80".parse().unwrap(),
                        "169.254.169.254:80".parse().unwrap(),
                    ])
                })
                .await
                .unwrap_err();
            assert_eq!(
                err,
                SsrfError::BlockedIp(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)))
            );
        }
    }
}

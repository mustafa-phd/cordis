use cordis_core::lock::{read, write};
use std::borrow::Borrow;
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

/// Default TTL for cached validated DNS lookups in [`WasmHttpPolicy`] (30 seconds).
pub const DEFAULT_DNS_CACHE_TTL: Duration = Duration::from_secs(30);

/// Default maximum number of `(host, port)` entries stored in [`WasmHttpPolicy`]'s DNS cache.
pub const DEFAULT_DNS_CACHE_MAX_ENTRIES: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
struct CacheKey {
    host: String,
    port: u16,
}

impl Hash for CacheKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.host.as_str().hash(state);
        self.port.hash(state);
    }
}

trait CacheKeyRef {
    fn host(&self) -> &str;
    fn port(&self) -> u16;
}

impl CacheKeyRef for CacheKey {
    fn host(&self) -> &str {
        &self.host
    }

    fn port(&self) -> u16 {
        self.port
    }
}

impl CacheKeyRef for (&str, u16) {
    fn host(&self) -> &str {
        self.0
    }

    fn port(&self) -> u16 {
        self.1
    }
}

impl<'a> Borrow<dyn CacheKeyRef + 'a> for CacheKey {
    fn borrow(&self) -> &(dyn CacheKeyRef + 'a) {
        self
    }
}

impl PartialEq for dyn CacheKeyRef + '_ {
    fn eq(&self, other: &Self) -> bool {
        self.port() == other.port() && self.host() == other.host()
    }
}

impl Eq for dyn CacheKeyRef + '_ {}

impl Hash for dyn CacheKeyRef + '_ {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.host().hash(state);
        self.port().hash(state);
    }
}

#[derive(Debug)]
struct DnsCacheNode {
    key: CacheKey,
    addrs: Arc<[SocketAddr]>,
    inserted_at: Instant,
    prev: Option<usize>,
    next: Option<usize>,
}

/// Strict O(1) bounded LRU table using an index-based doubly-linked list (safe Rust).
#[derive(Debug, Default)]
struct DnsCacheInner {
    index: HashMap<CacheKey, usize>,
    nodes: Vec<Option<DnsCacheNode>>,
    free: Vec<usize>,
    head: Option<usize>, // Most recently used
    tail: Option<usize>, // Least recently used
}

impl DnsCacheInner {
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
            if self.index.is_empty() {
                self.nodes.clear();
                self.free.clear();
            } else {
                self.free.push(idx);
            }
        }
    }

    fn evict_to_cap(&mut self, max_entries: usize) {
        while self.index.len() > max_entries {
            let Some(lru_idx) = self.tail else {
                break;
            };
            self.remove_idx(lru_idx);
        }
    }
}

#[derive(Debug, Default)]
pub(super) struct DnsCache {
    inner: RwLock<DnsCacheInner>,
}

impl DnsCache {
    pub(super) fn new() -> Self {
        Self::default()
    }

    pub(super) fn get(
        &self,
        host: &str,
        port: u16,
        now: Instant,
        ttl: Duration,
        max_entries: usize,
    ) -> Option<Arc<[SocketAddr]>> {
        if max_entries == 0 || ttl.is_zero() {
            let needs_clear = {
                let inner = read(&self.inner);
                !inner.index.is_empty() || !inner.nodes.is_empty()
            };
            if needs_clear {
                let mut inner = write(&self.inner);
                if !inner.index.is_empty() || !inner.nodes.is_empty() {
                    inner.clear();
                }
            }
            return None;
        }

        let lookup: (&str, u16) = (host, port);
        let lookup_ref: &dyn CacheKeyRef = &lookup;

        enum ReadOutcome {
            Hit(Arc<[SocketAddr]>),
            Miss,
            NeedsWrite,
        }

        let outcome = {
            let inner = read(&self.inner);
            if inner.index.len() > max_entries {
                ReadOutcome::NeedsWrite
            } else if let Some(&idx) = inner.index.get(lookup_ref) {
                let node = inner.nodes[idx].as_ref().expect("valid LRU node");
                if now.saturating_duration_since(node.inserted_at) >= ttl {
                    ReadOutcome::NeedsWrite
                } else {
                    ReadOutcome::Hit(Arc::clone(&node.addrs))
                }
            } else {
                ReadOutcome::Miss
            }
        };

        match outcome {
            ReadOutcome::Hit(addrs) => Some(addrs),
            ReadOutcome::Miss => None,
            ReadOutcome::NeedsWrite => {
                let mut inner = write(&self.inner);
                inner.evict_to_cap(max_entries);
                let &idx = inner.index.get(lookup_ref)?;
                let expired = {
                    let node = inner.nodes[idx].as_ref().expect("valid LRU node");
                    now.saturating_duration_since(node.inserted_at) >= ttl
                };
                if expired {
                    inner.remove_idx(idx);
                    return None;
                }
                inner.nodes[idx].as_ref().map(|n| Arc::clone(&n.addrs))
            }
        }
    }

    pub(super) fn insert(
        &self,
        host: String,
        port: u16,
        addrs: &[SocketAddr],
        now: Instant,
        ttl: Duration,
        max_entries: usize,
    ) {
        if max_entries == 0 || ttl.is_zero() {
            let needs_clear = {
                let inner = read(&self.inner);
                !inner.index.is_empty() || !inner.nodes.is_empty()
            };
            if needs_clear {
                let mut inner = write(&self.inner);
                if !inner.index.is_empty() || !inner.nodes.is_empty() {
                    inner.clear();
                }
            }
            return;
        }
        if addrs.is_empty() {
            return;
        }

        let mut inner = write(&self.inner);
        let key = CacheKey { host, port };
        if let Some(&idx) = inner.index.get(&key) {
            if let Some(node) = inner.nodes[idx].as_mut() {
                node.addrs = Arc::from(addrs);
                node.inserted_at = now;
            }
            if inner.head != Some(idx) {
                inner.detach(idx);
                inner.push_front(idx);
            }
            inner.evict_to_cap(max_entries);
            return;
        }

        inner.evict_to_cap(max_entries.saturating_sub(1));

        let node = DnsCacheNode {
            key: key.clone(),
            addrs: Arc::from(addrs),
            inserted_at: now,
            prev: None,
            next: None,
        };
        let idx = if let Some(slot) = inner.free.pop() {
            inner.nodes[slot] = Some(node);
            slot
        } else {
            let slot = inner.nodes.len();
            inner.nodes.push(Some(node));
            slot
        };
        inner.index.insert(key, idx);
        inner.push_front(idx);
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        read(&self.inner).index.len()
    }

    #[cfg(test)]
    pub(super) fn node_slots_len(&self) -> usize {
        read(&self.inner).nodes.len()
    }

    #[cfg(test)]
    pub(super) fn free_slots_len(&self) -> usize {
        read(&self.inner).free.len()
    }
}

#[cfg(test)]
mod tests {
    use super::DnsCache;
    use crate::bridges::http::policy::WasmHttpPolicy;
    use crate::host::WasmRpcCallerContext;
    use std::net::SocketAddr;
    use std::time::{Duration, Instant};

    #[test]
    fn dns_cache_repeated_overwrites_behind_live_front_stay_bounded() {
        let cache = DnsCache::new();
        let ttl = Duration::from_secs(30);
        let max_entries = 2;
        let base = Instant::now();
        let front_addr: SocketAddr = "93.184.216.34:443".parse().unwrap();
        let mut latest_hot_addr: SocketAddr = "1.1.1.1:443".parse().unwrap();

        // Insert a live front key and a second key that gets repeatedly overwritten.
        cache.insert(
            "front.example".to_owned(),
            443,
            &[front_addr],
            base,
            ttl,
            max_entries,
        );
        cache.insert(
            "hot.example".to_owned(),
            443,
            &[latest_hot_addr],
            base,
            ttl,
            max_entries,
        );

        for i in 1u16..=500 {
            latest_hot_addr = SocketAddr::from(([1, 1, (i >> 8) as u8, (i & 0xff) as u8], 443));
            cache.insert(
                "hot.example".to_owned(),
                443,
                &[latest_hot_addr],
                base + Duration::from_millis(u64::from(i)),
                ttl,
                max_entries,
            );
        }

        assert_eq!(cache.len(), 2);
        assert_eq!(cache.node_slots_len(), 2);
        assert_eq!(cache.free_slots_len(), 0);
        assert_eq!(
            cache
                .get(
                    "hot.example",
                    443,
                    base + Duration::from_secs(1),
                    ttl,
                    max_entries
                )
                .as_deref(),
            Some([latest_hot_addr].as_slice())
        );

        // Overwriting hot.example moved it to head, so front.example is LRU and evicted first.
        let third_addr: SocketAddr = "8.8.8.8:443".parse().unwrap();
        cache.insert(
            "third.example".to_owned(),
            443,
            &[third_addr],
            base + Duration::from_secs(2),
            ttl,
            max_entries,
        );
        assert_eq!(cache.len(), 2);
        assert_eq!(cache.node_slots_len(), 2);
        assert_eq!(cache.free_slots_len(), 0);
        assert_eq!(
            cache.get(
                "front.example",
                443,
                base + Duration::from_secs(2),
                ttl,
                max_entries
            ),
            None
        );
        assert_eq!(
            cache
                .get(
                    "hot.example",
                    443,
                    base + Duration::from_secs(2),
                    ttl,
                    max_entries
                )
                .as_deref(),
            Some([latest_hot_addr].as_slice())
        );
        assert_eq!(
            cache
                .get(
                    "third.example",
                    443,
                    base + Duration::from_secs(2),
                    ttl,
                    max_entries
                )
                .as_deref(),
            Some([third_addr].as_slice())
        );
    }

    #[tokio::test]
    async fn wasm_http_policy_direct_dns_cache_ttl_mutation_takes_effect_immediately() {
        let host_caller = WasmRpcCallerContext::host();
        let base = Instant::now();
        let addr: SocketAddr = "93.184.216.34:443".parse().unwrap();

        // Direct field mutation: shortening TTL immediately expires older entries on lookup.
        let mut policy = WasmHttpPolicy {
            allow_loopback: true,
            ..WasmHttpPolicy::default()
        };
        policy.dns_cache.insert(
            "ttl.example".to_owned(),
            443,
            &[addr],
            base,
            policy.dns_cache_ttl,
            policy.dns_cache_max_entries,
        );
        assert_eq!(
            policy
                .dns_cache
                .get(
                    "ttl.example",
                    443,
                    base + Duration::from_secs(5),
                    policy.dns_cache_ttl,
                    policy.dns_cache_max_entries,
                )
                .as_deref(),
            Some([addr].as_slice())
        );

        policy.dns_cache_ttl = Duration::from_secs(2);
        assert_eq!(
            policy.dns_cache.get(
                "ttl.example",
                443,
                base + Duration::from_secs(5),
                policy.dns_cache_ttl,
                policy.dns_cache_max_entries,
            ),
            None
        );
        assert_eq!(policy.dns_cache.len(), 0);

        // Populate via validate_and_resolve_url, then set dns_cache_ttl = Duration::ZERO directly.
        policy
            .validate_and_resolve_url("http://localhost:8081/ping", &host_caller)
            .await
            .expect("localhost should resolve when allow_loopback is true");
        assert_eq!(policy.dns_cache.len(), 1);

        policy.dns_cache_ttl = Duration::ZERO;
        policy
            .validate_and_resolve_url("http://localhost:8081/ping", &host_caller)
            .await
            .expect("localhost should still resolve when cache is disabled");
        assert_eq!(policy.dns_cache.len(), 0);
        assert_eq!(policy.dns_cache.node_slots_len(), 0);
        assert_eq!(policy.dns_cache.free_slots_len(), 0);

        // Struct literal with Duration::ZERO never caches entries.
        let disabled_literal = WasmHttpPolicy {
            allow_loopback: true,
            dns_cache_ttl: Duration::ZERO,
            ..WasmHttpPolicy::default()
        };
        disabled_literal
            .validate_and_resolve_url("http://localhost:8082/ping", &host_caller)
            .await
            .expect("localhost should resolve with zero TTL literal");
        assert_eq!(disabled_literal.dns_cache.len(), 0);
    }

    #[tokio::test]
    async fn wasm_http_policy_direct_dns_cache_max_entries_mutation_evicts_immediately() {
        let host_caller = WasmRpcCallerContext::host();
        let base = Instant::now();
        let a1: SocketAddr = "93.184.216.34:443".parse().unwrap();
        let a2: SocketAddr = "1.1.1.1:443".parse().unwrap();
        let a3: SocketAddr = "8.8.8.8:443".parse().unwrap();
        let a4: SocketAddr = "9.9.9.9:443".parse().unwrap();

        let mut policy = WasmHttpPolicy {
            allow_loopback: true,
            ..WasmHttpPolicy::default()
        };
        for (host, addr) in [
            ("one.example", a1),
            ("two.example", a2),
            ("three.example", a3),
            ("four.example", a4),
        ] {
            policy.dns_cache.insert(
                host.to_owned(),
                443,
                &[addr],
                base,
                policy.dns_cache_ttl,
                policy.dns_cache_max_entries,
            );
        }
        assert_eq!(policy.dns_cache.len(), 4);

        // Direct mutation shrinking max_entries below current count evicts LRU tail entries immediately.
        policy.dns_cache_max_entries = 2;
        assert_eq!(
            policy.dns_cache.get(
                "one.example",
                443,
                base + Duration::from_secs(1),
                policy.dns_cache_ttl,
                policy.dns_cache_max_entries,
            ),
            None
        );
        assert_eq!(policy.dns_cache.len(), 2);
        assert_eq!(
            policy.dns_cache.get(
                "two.example",
                443,
                base + Duration::from_secs(1),
                policy.dns_cache_ttl,
                policy.dns_cache_max_entries,
            ),
            None
        );
        assert_eq!(
            policy
                .dns_cache
                .get(
                    "three.example",
                    443,
                    base + Duration::from_secs(1),
                    policy.dns_cache_ttl,
                    policy.dns_cache_max_entries,
                )
                .as_deref(),
            Some([a3].as_slice())
        );
        assert_eq!(
            policy
                .dns_cache
                .get(
                    "four.example",
                    443,
                    base + Duration::from_secs(1),
                    policy.dns_cache_ttl,
                    policy.dns_cache_max_entries,
                )
                .as_deref(),
            Some([a4].as_slice())
        );

        // Shrinking max_entries to 0 clears the table and bypasses caching on validate_and_resolve_url.
        policy.dns_cache_max_entries = 0;
        policy
            .validate_and_resolve_url("http://localhost:8083/ping", &host_caller)
            .await
            .expect("localhost should resolve with max_entries = 0");
        assert_eq!(policy.dns_cache.len(), 0);
        assert_eq!(policy.dns_cache.node_slots_len(), 0);
        assert_eq!(policy.dns_cache.free_slots_len(), 0);

        // Builder helpers allocate a fresh Arc<DnsCache> so cloned policies remain isolated.
        let base_policy = WasmHttpPolicy::default().with_allow_loopback(true);
        base_policy
            .validate_and_resolve_url("http://localhost:8084/ping", &host_caller)
            .await
            .expect("localhost should resolve");
        assert_eq!(base_policy.dns_cache.len(), 1);

        let cloned_ttl = base_policy
            .clone()
            .with_dns_cache_ttl(Duration::from_secs(5));
        let cloned_cap = base_policy.clone().with_dns_cache_max_entries(4);
        assert_eq!(cloned_ttl.dns_cache.len(), 0);
        assert_eq!(cloned_cap.dns_cache.len(), 0);
        assert_eq!(base_policy.dns_cache.len(), 1);
    }

    #[test]
    fn dns_cache_concurrent_reads_share_arc_slice() {
        use std::sync::{Arc, Barrier};

        let cache = Arc::new(DnsCache::new());
        let ttl = Duration::from_secs(30);
        let max_entries = 16;
        let base = Instant::now();
        let addrs: [SocketAddr; 2] = [
            "93.184.216.34:443".parse().unwrap(),
            "1.1.1.1:443".parse().unwrap(),
        ];
        cache.insert(
            "shared.example".to_owned(),
            443,
            &addrs,
            base,
            ttl,
            max_entries,
        );

        let initial = cache
            .get(
                "shared.example",
                443,
                base + Duration::from_secs(1),
                ttl,
                max_entries,
            )
            .expect("cached entry");
        assert_eq!(&*initial, &addrs);

        let barrier = Arc::new(Barrier::new(4));
        let mut handles = Vec::new();
        for _ in 0..4 {
            let cache = Arc::clone(&cache);
            let barrier = Arc::clone(&barrier);
            let expected = Arc::clone(&initial);
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                for _ in 0..200 {
                    let got = cache
                        .get(
                            "shared.example",
                            443,
                            base + Duration::from_secs(2),
                            ttl,
                            max_entries,
                        )
                        .expect("cache hit");
                    assert!(
                        Arc::ptr_eq(&got, &expected),
                        "concurrent cache hits must share the same Arc<[SocketAddr]>"
                    );
                }
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }
    }
}

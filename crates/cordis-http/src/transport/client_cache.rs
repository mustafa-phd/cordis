use std::collections::HashMap;
use std::hash::Hash;
use std::net::SocketAddr;

use ntex::client::Client;

use crate::proxy_pool::{PROXY_DISPATCHER_CACHE_LIMIT, ProxyKey, ProxyScopeKey};

fn normalize_pinned_host(host: &str) -> String {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
        .to_ascii_lowercase()
}

/// Canonical cache key for pooled pinned direct clients, isolating by host, port,
/// sorted deduplicated `SocketAddr` list, `block_private_ips`, `allow_loopback`,
/// optional explicit `connect_timeout_ms`, and optional custom TLS digest.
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
            host: normalize_pinned_host(host),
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

/// Canonical cache key for per-worker direct HTTP clients with custom TLS overrides,
/// isolating by SSRF guard mode and 32-byte TLS configuration digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct DirectTlsClientKey {
    pub(super) block_private_ips: bool,
    pub(super) tls_digest: [u8; 32],
}

/// Canonical cache key for per-worker HTTP clients with explicit `connect_timeout` overrides,
/// isolating by transport security mode, proxy descriptor/scope, timeout value, and custom TLS digest.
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

    pub fn drain_all(&mut self) -> Vec<V> {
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

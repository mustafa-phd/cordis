use std::collections::HashMap;
use std::hash::{BuildHasher, Hasher};

use crate::config::{HttpProxyScope, ProxyDescriptor};

use super::key::{IndexKey, KeyBorrow, ProxyKey, ProxyKeyLookup};

/// Default maximum number of cached proxy connectors/clients (mirrors `PROXY_DISPATCHER_CACHE_LIMIT = 64`).
pub const PROXY_DISPATCHER_CACHE_LIMIT: usize = 64;

struct PoolNode<V> {
    key: ProxyKey,
    tls_digest: Option<[u8; 32]>,
    registration_id: Option<u64>,
    scheme: Option<String>,
    value: V,
    prev: Option<usize>,
    next: Option<usize>,
}

/// Lightweight fast non-cryptographic hasher for the bounded 64-entry internal proxy pool.
#[derive(Default, Clone, Copy)]
struct PoolBuildHasher;

#[derive(Default)]
struct PoolHasher(u64);

impl PoolHasher {
    const K: u64 = 0x517c_c1b7_2722_0a95;

    #[inline]
    fn add_word(&mut self, word: u64) {
        self.0 = (self.0.rotate_left(5) ^ word).wrapping_mul(Self::K);
    }
}

impl Hasher for PoolHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }

    #[inline]
    fn write(&mut self, mut bytes: &[u8]) {
        while bytes.len() >= 8 {
            let word = u64::from_ne_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ]);
            self.add_word(word);
            bytes = &bytes[8..];
        }
        if bytes.len() >= 4 {
            let word = u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as u64;
            self.add_word(word);
            bytes = &bytes[4..];
        }
        for &b in bytes {
            self.add_word(b as u64);
        }
    }

    #[inline]
    fn write_u8(&mut self, i: u8) {
        self.add_word(i as u64);
    }

    #[inline]
    fn write_u16(&mut self, i: u16) {
        self.add_word(i as u64);
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.add_word(i);
    }

    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.add_word(i as u64);
    }
}

impl BuildHasher for PoolBuildHasher {
    type Hasher = PoolHasher;

    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        PoolHasher(0)
    }
}

/// Bounded O(1) LRU pool of proxy connectors/dispatchers with scope-based eviction.
///
/// Uses a `HashMap` index paired with a `Vec`-backed index doubly-linked list (`head` = oldest /
/// least recently used, `tail` = newest / most recently used) under `#![forbid(unsafe_code)]`.
pub struct LruProxyPool<V> {
    max_entries: usize,
    index: HashMap<IndexKey, usize, PoolBuildHasher>,
    nodes: Vec<Option<PoolNode<V>>>,
    free_slots: Vec<usize>,
    head: Option<usize>,
    tail: Option<usize>,
}

impl<V> LruProxyPool<V> {
    /// Creates a new pool with the default 64-entry capacity.
    pub fn new() -> Self {
        Self::with_capacity(PROXY_DISPATCHER_CACHE_LIMIT)
    }

    /// Creates a new pool with a custom maximum capacity.
    pub fn with_capacity(max_entries: usize) -> Self {
        let initial = max_entries.min(PROXY_DISPATCHER_CACHE_LIMIT);
        Self {
            max_entries,
            index: HashMap::with_capacity_and_hasher(initial, PoolBuildHasher),
            nodes: Vec::with_capacity(initial),
            free_slots: Vec::new(),
            head: None,
            tail: None,
        }
    }

    /// Returns the number of currently cached entries.
    #[inline]
    pub fn len(&self) -> usize {
        self.index.len()
    }

    /// Returns `true` if the pool is empty.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.index.is_empty()
    }

    #[inline]
    fn detach(&mut self, idx: usize) {
        let (prev, next) = {
            let node = self.nodes[idx].as_mut().expect("valid pool node");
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
            let node = self.nodes[idx].as_mut().expect("valid pool node");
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

    fn remove_node(&mut self, idx: usize) -> PoolNode<V> {
        self.detach(idx);
        let node = self.nodes[idx].take().expect("valid pool node");
        self.free_slots.push(idx);
        let lookup = ProxyKeyLookup::from_owned(&node.key, node.tls_digest);
        self.index.remove(&lookup as &dyn KeyBorrow);
        node
    }

    fn insert_node(
        &mut self,
        key: ProxyKey,
        tls_digest: Option<[u8; 32]>,
        scope: Option<&HttpProxyScope>,
        value: V,
    ) -> usize {
        let node = PoolNode {
            key: key.clone(),
            tls_digest,
            registration_id: scope.map(|s| s.registration_id),
            scheme: scope.map(|s| s.scheme.clone()),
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
        self.index.insert(
            IndexKey {
                proxy: key,
                tls_digest,
            },
            idx,
        );
        self.push_tail(idx);
        idx
    }

    /// Looks up a cached value by `(proxy, scope)`, promoting it to most-recently-used on hit
    /// in O(1) time with zero allocations for pre-normalized descriptors.
    pub fn get(&mut self, proxy: &ProxyDescriptor, scope: Option<&HttpProxyScope>) -> Option<&V> {
        self.get_with_tls(proxy, scope, None)
    }

    /// Looks up a cached value by `(proxy, scope, tls_digest)`, promoting it to
    /// most-recently-used on hit in O(1) time.
    pub fn get_with_tls(
        &mut self,
        proxy: &ProxyDescriptor,
        scope: Option<&HttpProxyScope>,
        tls_digest: Option<[u8; 32]>,
    ) -> Option<&V> {
        let lookup = ProxyKeyLookup::from_descriptor(proxy, scope, tls_digest);
        let idx = *self.index.get(&lookup as &dyn KeyBorrow)?;
        self.move_to_tail(idx);
        self.nodes[idx].as_ref().map(|n| &n.value)
    }

    /// Looks up a cached value or creates and inserts one via `create` in O(1) time.
    ///
    /// If inserting exceeds `max_entries`, the least recently used entry is evicted and
    /// passed to `on_evict` exactly once.
    pub fn get_or_insert_with<F, E, C>(
        &mut self,
        proxy: &ProxyDescriptor,
        scope: Option<&HttpProxyScope>,
        create: F,
        on_evict: C,
    ) -> Result<&V, E>
    where
        F: FnOnce() -> Result<V, E>,
        C: FnMut(V),
    {
        self.get_or_insert_with_tls(proxy, scope, None, create, on_evict)
    }

    /// Looks up a cached value isolated by `(proxy, scope, tls_digest)` or creates and inserts
    /// one via `create` in O(1) time.
    ///
    /// If inserting exceeds `max_entries`, the least recently used entry is evicted and
    /// passed to `on_evict` exactly once.
    pub fn get_or_insert_with_tls<F, E, C>(
        &mut self,
        proxy: &ProxyDescriptor,
        scope: Option<&HttpProxyScope>,
        tls_digest: Option<[u8; 32]>,
        create: F,
        mut on_evict: C,
    ) -> Result<&V, E>
    where
        F: FnOnce() -> Result<V, E>,
        C: FnMut(V),
    {
        let lookup = ProxyKeyLookup::from_descriptor(proxy, scope, tls_digest);
        if let Some(&idx) = self.index.get(&lookup as &dyn KeyBorrow) {
            self.move_to_tail(idx);
            return Ok(&self.nodes[idx].as_ref().expect("valid pool node").value);
        }

        let value = create()?;
        let (owned_key, owned_tls_digest) = lookup.into_owned();
        let idx = self.insert_node(owned_key, owned_tls_digest, scope, value);

        if self.max_entries > 0 {
            while self.index.len() > self.max_entries {
                if let Some(lru_idx) = self.head {
                    let evicted = self.remove_node(lru_idx);
                    on_evict(evicted.value);
                } else {
                    break;
                }
            }
        }

        Ok(&self.nodes[idx].as_ref().expect("valid pool node").value)
    }

    /// Evicts all entries matching `registration_id` and optional `scheme`, returning them
    /// in LRU-to-MRU order so the caller can close/drop them safely.
    pub fn evict_scope(&mut self, registration_id: u64, scheme: Option<&str>) -> Vec<V> {
        let mut evicted = Vec::new();
        let mut cur = self.head;
        while let Some(idx) = cur {
            let (next, matches) = {
                let node = self.nodes[idx].as_ref().expect("valid pool node");
                let matches_reg = node.registration_id == Some(registration_id);
                let matches_scheme = match scheme {
                    Some(s) => node.scheme.as_deref() == Some(s),
                    None => true,
                };
                (node.next, matches_reg && matches_scheme)
            };
            if matches {
                let removed = self.remove_node(idx);
                evicted.push(removed.value);
            }
            cur = next;
        }
        evicted
    }

    /// Drains all entries from the pool in LRU-to-MRU order and returns them for shutdown cleanup.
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

impl<V> Default for LruProxyPool<V> {
    fn default() -> Self {
        Self::new()
    }
}

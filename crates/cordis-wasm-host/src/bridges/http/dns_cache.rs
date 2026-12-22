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
#[doc(hidden)]
pub struct DnsCache {
    inner: RwLock<DnsCacheInner>,
}

impl DnsCache {
    #[doc(hidden)]
    pub fn new() -> Self {
        Self::default()
    }

    #[doc(hidden)]
    pub fn get(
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

    #[doc(hidden)]
    pub fn insert(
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

    #[doc(hidden)]
    pub fn len(&self) -> usize {
        read(&self.inner).index.len()
    }

    #[doc(hidden)]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[doc(hidden)]
    pub fn node_slots_len(&self) -> usize {
        read(&self.inner).nodes.len()
    }

    #[doc(hidden)]
    pub fn free_slots_len(&self) -> usize {
        read(&self.inner).free.len()
    }
}

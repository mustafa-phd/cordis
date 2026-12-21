use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Default TTL for cached validated DNS lookups in [`WasmHttpPolicy`] (30 seconds).
pub const DEFAULT_DNS_CACHE_TTL: Duration = Duration::from_secs(30);

/// Default maximum number of `(host, port)` entries stored in [`WasmHttpPolicy`]'s DNS cache.
pub const DEFAULT_DNS_CACHE_MAX_ENTRIES: usize = 256;

#[derive(Debug, Clone)]
struct DnsCacheEntry {
    addrs: Arc<[SocketAddr]>,
    expires_at: Instant,
    generation: u64,
}

#[derive(Debug, Default)]
struct DnsCacheInner {
    entries: HashMap<(String, u16), DnsCacheEntry>,
    order: VecDeque<((String, u16), u64, Instant)>,
    next_gen: u64,
}

#[derive(Debug)]
pub(super) struct DnsCache {
    ttl: Duration,
    max_entries: usize,
    inner: Mutex<DnsCacheInner>,
}

impl DnsCache {
    pub(super) fn new(ttl: Duration, max_entries: usize) -> Self {
        Self {
            ttl,
            max_entries,
            inner: Mutex::new(DnsCacheInner::default()),
        }
    }

    pub(super) fn get(&self, host: &str, port: u16, now: Instant) -> Option<Vec<SocketAddr>> {
        if self.max_entries == 0 || self.ttl.is_zero() {
            return None;
        }
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let key = (host.to_owned(), port);
        if let Some(entry) = inner.entries.get(&key) {
            if entry.expires_at > now {
                return Some(entry.addrs.to_vec());
            }
            inner.entries.remove(&key);
        }
        None
    }

    pub(super) fn insert(&self, host: String, port: u16, addrs: &[SocketAddr], now: Instant) {
        if self.max_entries == 0 || self.ttl.is_zero() || addrs.is_empty() {
            return;
        }
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        // Evict expired entries from the front of the insertion queue (amortized O(1)).
        while let Some((_, _, front_exp)) = inner.order.front() {
            if *front_exp <= now {
                let Some((k, g, _)) = inner.order.pop_front() else {
                    break;
                };
                if inner.entries.get(&k).is_some_and(|e| e.generation == g) {
                    inner.entries.remove(&k);
                }
            } else {
                break;
            }
        }

        let key = (host, port);
        if !inner.entries.contains_key(&key) {
            while inner.entries.len() >= self.max_entries {
                let Some((k, g, _)) = inner.order.pop_front() else {
                    break;
                };
                if inner.entries.get(&k).is_some_and(|e| e.generation == g) {
                    inner.entries.remove(&k);
                }
            }
        }

        inner.next_gen = inner.next_gen.wrapping_add(1);
        let generation = inner.next_gen;
        let expires_at = now + self.ttl;
        inner.entries.insert(
            key.clone(),
            DnsCacheEntry {
                addrs: Arc::from(addrs),
                expires_at,
                generation,
            },
        );
        inner.order.push_back((key, generation, expires_at));

        // Prevent stale queue entries from growing unbounded on repeated overwrites of the same key.
        let max_queue_len = self.max_entries.saturating_mul(2).max(4);
        while inner.order.len() > max_queue_len {
            let Some((k, g, _)) = inner.order.front() else {
                break;
            };
            if inner.entries.get(k).is_some_and(|e| e.generation == *g) {
                break;
            }
            inner.order.pop_front();
        }
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .entries
            .len()
    }
}

//! 64-entry LRU proxy connector pool keyed by normalized proxy descriptor and registration scope,
//! with scope-based eviction on proxy override or disposer cleanup.

use std::collections::VecDeque;

use url::Url;

use crate::config::{HttpProxyScope, ProxyDescriptor, SocksDnsMode, SocksVersion};

/// Default maximum number of cached proxy connectors/clients (mirrors `PROXY_DISPATCHER_CACHE_LIMIT = 64`).
pub const PROXY_DISPATCHER_CACHE_LIMIT: usize = 64;

/// Computes a collision-free cache key for a [`ProxyDescriptor`] and optional [`HttpProxyScope`].
///
/// Mirrors `getProxyCacheKey()` in `packages/http/src/transport.ts:82-96`:
/// - HTTP proxy URLs are normalized via `Url::parse` (case-insensitive scheme/host, trailing slash).
/// - SOCKS descriptors use length-prefixed host/username/password fields so delimiters (`|`, `:`, `\n`, `-`)
///   and `None` vs `Some("")` never collide, and hostnames are compared case-insensitively.
pub fn proxy_cache_key(proxy: &ProxyDescriptor, scope: Option<&HttpProxyScope>) -> String {
    let prefix = match scope {
        Some(s) => format!("{}:{}:", s.registration_id, s.scheme),
        None => String::new(),
    };

    match proxy {
        ProxyDescriptor::Http { url } => {
            let normalized = Url::parse(url)
                .map(|u| u.to_string())
                .unwrap_or_else(|_| url.clone());
            format!("{prefix}http:{normalized}")
        }
        ProxyDescriptor::Socks(socks) => {
            let host = socks.host.to_ascii_lowercase();
            let ver = match socks.version {
                SocksVersion::V4 => 4,
                SocksVersion::V5 => 5,
            };
            let dns = match socks.dns {
                SocksDnsMode::Local => "local",
                SocksDnsMode::Remote => "remote",
            };
            let u = match &socks.username {
                None => "-".to_owned(),
                Some(s) => format!("{}:{s}", s.len()),
            };
            let p = match &socks.password {
                None => "-".to_owned(),
                Some(s) => format!("{}:{s}", s.len()),
            };
            let t = match socks.timeout {
                None => "-".to_owned(),
                Some(ms) => ms.to_string(),
            };
            format!(
                "{prefix}socks:{ver}|{}:{host}|{}|{dns}|{u}|{p}|{t}",
                host.len(),
                socks.port
            )
        }
        ProxyDescriptor::Custom { kind, fields } => {
            let mut key = format!("{prefix}custom:{}:{kind}", kind.len());
            for (k, v) in fields {
                key.push_str(&format!("|{}:{k}={}:{v}", k.len(), v.len()));
            }
            key
        }
    }
}

struct PoolEntry<V> {
    key: String,
    registration_id: Option<u64>,
    scheme: Option<String>,
    value: V,
}

/// Bounded LRU pool of proxy connectors/dispatchers with scope-based eviction.
///
/// The oldest (least recently used) entry is at the front of `entries`, and the most
/// recently used entry is at the back.
pub struct LruProxyPool<V> {
    max_entries: usize,
    entries: VecDeque<PoolEntry<V>>,
}

impl<V> LruProxyPool<V> {
    /// Creates a new pool with the default 64-entry capacity.
    pub fn new() -> Self {
        Self::with_capacity(PROXY_DISPATCHER_CACHE_LIMIT)
    }

    /// Creates a new pool with a custom maximum capacity.
    pub fn with_capacity(max_entries: usize) -> Self {
        Self {
            max_entries,
            entries: VecDeque::with_capacity(max_entries.min(64)),
        }
    }

    /// Returns the number of currently cached entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if the pool is empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Looks up a cached value by `(proxy, scope)`, promoting it to most-recently-used on hit.
    pub fn get(&mut self, proxy: &ProxyDescriptor, scope: Option<&HttpProxyScope>) -> Option<&V> {
        let key = proxy_cache_key(proxy, scope);
        let pos = self.entries.iter().position(|e| e.key == key)?;
        let entry = self.entries.remove(pos)?;
        self.entries.push_back(entry);
        self.entries.back().map(|e| &e.value)
    }

    /// Looks up a cached value or creates and inserts one via `create`.
    ///
    /// If inserting exceeds `max_entries`, the least recently used entry is evicted and
    /// passed to `on_evict` exactly once.
    pub fn get_or_insert_with<F, E, C>(
        &mut self,
        proxy: &ProxyDescriptor,
        scope: Option<&HttpProxyScope>,
        create: F,
        mut on_evict: C,
    ) -> Result<&V, E>
    where
        F: FnOnce() -> Result<V, E>,
        C: FnMut(V),
    {
        let key = proxy_cache_key(proxy, scope);
        if let Some(pos) = self.entries.iter().position(|e| e.key == key) {
            let entry = self.entries.remove(pos).unwrap();
            self.entries.push_back(entry);
            return Ok(&self.entries.back().unwrap().value);
        }

        let value = create()?;
        if self.max_entries == 0 {
            // Do not cache; caller cannot borrow from empty pool, so this branch is only
            // reachable if max_entries == 0. Keep one transient slot evicted immediately if needed,
            // or callers with max_entries == 0 should avoid pooling.
            self.entries.push_back(PoolEntry {
                key,
                registration_id: scope.map(|s| s.registration_id),
                scheme: scope.map(|s| s.scheme.clone()),
                value,
            });
            return Ok(&self.entries.back().unwrap().value);
        }

        self.entries.push_back(PoolEntry {
            key,
            registration_id: scope.map(|s| s.registration_id),
            scheme: scope.map(|s| s.scheme.clone()),
            value,
        });

        while self.entries.len() > self.max_entries {
            if let Some(evicted) = self.entries.pop_front() {
                on_evict(evicted.value);
            }
        }

        Ok(&self.entries.back().unwrap().value)
    }

    /// Evicts all entries matching `registration_id` and optional `scheme`, returning them
    /// so the caller can close/drop them safely.
    pub fn evict_scope(&mut self, registration_id: u64, scheme: Option<&str>) -> Vec<V> {
        let mut evicted = Vec::new();
        let mut remaining = VecDeque::with_capacity(self.entries.len());
        while let Some(entry) = self.entries.pop_front() {
            let matches_reg = entry.registration_id == Some(registration_id);
            let matches_scheme = match scheme {
                Some(s) => entry.scheme.as_deref() == Some(s),
                None => true,
            };
            if matches_reg && matches_scheme {
                evicted.push(entry.value);
            } else {
                remaining.push_back(entry);
            }
        }
        self.entries = remaining;
        evicted
    }

    /// Drains all entries from the pool and returns them for shutdown cleanup.
    pub fn drain_all(&mut self) -> Vec<V> {
        self.entries.drain(..).map(|e| e.value).collect()
    }
}

impl<V> Default for LruProxyPool<V> {
    fn default() -> Self {
        Self::new()
    }
}

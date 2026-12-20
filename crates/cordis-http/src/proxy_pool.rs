//! 64-entry LRU proxy connector pool keyed by structured normalized [`ProxyKey`] and registration
//! scope, backed by an O(1) `HashMap` + `Vec`-indexed doubly-linked list under
//! `#![forbid(unsafe_code)]`, with scope-based eviction on proxy override or disposer cleanup.

use std::borrow::{Borrow, Cow};
use std::collections::{BTreeMap, HashMap};
use std::hash::{BuildHasher, Hash, Hasher};

use url::Url;

use crate::config::{HttpProxyScope, ProxyDescriptor, SocksDnsMode, SocksVersion};

/// Default maximum number of cached proxy connectors/clients (mirrors `PROXY_DISPATCHER_CACHE_LIMIT = 64`).
pub const PROXY_DISPATCHER_CACHE_LIMIT: usize = 64;

/// Structured registration scope key used inside [`ProxyKey`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ProxyScopeKey {
    pub registration_id: u64,
    pub scheme: String,
}

impl From<&HttpProxyScope> for ProxyScopeKey {
    fn from(scope: &HttpProxyScope) -> Self {
        Self {
            registration_id: scope.registration_id,
            scheme: scope.scheme.clone(),
        }
    }
}

/// Collision-free structured lookup key for a [`ProxyDescriptor`] and optional [`HttpProxyScope`].
///
/// Preserves exact key semantics without string formatting:
/// - HTTP proxy URLs are normalized via `Url::parse` (skipping parsing when already canonical).
/// - SOCKS hostnames are compared ASCII case-insensitively while distinguishing `None` vs
///   `Some("")` credentials and arbitrary delimiter characters.
/// - Custom descriptors preserve their `kind` and ordered `fields`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ProxyKey {
    Http {
        scope: Option<ProxyScopeKey>,
        url: String,
    },
    Socks {
        scope: Option<ProxyScopeKey>,
        version: SocksVersion,
        host: String,
        port: u16,
        dns: SocksDnsMode,
        username: Option<String>,
        password: Option<String>,
        timeout: Option<u64>,
    },
    Custom {
        scope: Option<ProxyScopeKey>,
        kind: String,
        fields: BTreeMap<String, String>,
    },
}

impl ProxyKey {
    /// Builds a normalized [`ProxyKey`] from a [`ProxyDescriptor`] and optional [`HttpProxyScope`].
    pub fn from_descriptor(proxy: &ProxyDescriptor, scope: Option<&HttpProxyScope>) -> Self {
        let scope_key = scope.map(ProxyScopeKey::from);
        match proxy {
            ProxyDescriptor::Http { url } => Self::Http {
                scope: scope_key,
                url: normalize_http_url_cow(url).into_owned(),
            },
            ProxyDescriptor::Socks(socks) => Self::Socks {
                scope: scope_key,
                version: socks.version,
                host: socks.host.to_ascii_lowercase(),
                port: socks.port,
                dns: socks.dns,
                username: socks.username.clone(),
                password: socks.password.clone(),
                timeout: socks.timeout,
            },
            ProxyDescriptor::Custom { kind, fields } => Self::Custom {
                scope: scope_key,
                kind: kind.clone(),
                fields: fields.clone(),
            },
        }
    }
}

/// Fast zero-allocation check for whether an HTTP(S) proxy URL is already in canonical `url::Url`
/// string form (e.g. `http://127.0.0.1:8080/`, `https://user:pass@proxy.local:8443/`).
///
/// Conservative by design: returns `true` only when `Url::parse(url).map(|u| u.to_string())`
/// is guaranteed to return `url` unchanged; otherwise returns `false` and falls back to `Url::parse`.
fn is_normalized_http_url(url: &str) -> bool {
    let (is_https, rest) = if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else {
        return false;
    };

    let Some(authority) = rest.strip_suffix('/') else {
        return false;
    };
    if authority.is_empty() || authority.contains('/') {
        return false;
    }

    let (userinfo, host_port) = match authority.rfind('@') {
        Some(at) => (Some(&authority[..at]), &authority[at + 1..]),
        None => (None, authority),
    };

    if let Some(ui) = userinfo {
        if ui.is_empty() || ui.ends_with(':') {
            return false;
        }
        let mut colon_count = 0u8;
        for b in ui.bytes() {
            match b {
                b'a'..=b'z'
                | b'A'..=b'Z'
                | b'0'..=b'9'
                | b'-'
                | b'.'
                | b'_'
                | b'~'
                | b'!'
                | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'=' => {}
                b':' => {
                    colon_count = colon_count.saturating_add(1);
                    if colon_count > 1 {
                        return false;
                    }
                }
                _ => return false,
            }
        }
    }

    if host_port.is_empty() || host_port.starts_with('[') {
        return false;
    }

    let host = match host_port.as_bytes().iter().position(|&b| b == b':') {
        Some(colon) => {
            let h = &host_port[..colon];
            let p = &host_port.as_bytes()[colon + 1..];
            if p.is_empty() || p[0] == b'0' || p.len() > 5 {
                return false;
            }
            let mut port_num: u32 = 0;
            for &b in p {
                if !b.is_ascii_digit() {
                    return false;
                }
                port_num = port_num * 10 + (b - b'0') as u32;
            }
            if port_num > u16::MAX as u32 {
                return false;
            }
            if (!is_https && port_num == 80) || (is_https && port_num == 443) {
                return false;
            }
            h
        }
        None => host_port,
    };

    let host_bytes = host.as_bytes();
    if host_bytes.is_empty() || host_bytes[0] == b'.' {
        return false;
    }
    let mut prev_dot = false;
    let mut last_dot: Option<usize> = None;
    for (i, &b) in host_bytes.iter().enumerate() {
        if b == b'.' {
            if prev_dot {
                return false;
            }
            prev_dot = true;
            last_dot = Some(i);
        } else {
            prev_dot = false;
            if !matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-') {
                return false;
            }
        }
    }

    // WHATWG URL normalizes numeric/hex last labels as IPv4 (e.g. `127.1` -> `127.0.0.1`,
    // `0177.0.0.1` -> `127.0.0.1`), so require canonical 4-octet decimal IPv4 if last label is numeric.
    let last_label = match last_dot {
        Some(pos) => &host_bytes[pos + 1..],
        None => host_bytes,
    };
    if !last_label.is_empty()
        && (last_label.iter().all(u8::is_ascii_digit)
            || (last_label.len() >= 2 && last_label[0] == b'0' && last_label[1] == b'x'))
    {
        let mut count = 0u8;
        let mut octet_len = 0u8;
        let mut octet_val = 0u16;
        let mut octet_leading_zero = false;
        for &b in host_bytes {
            if b == b'.' {
                if octet_len == 0 || octet_val > 255 {
                    return false;
                }
                count = count.saturating_add(1);
                if count >= 4 {
                    return false;
                }
                octet_len = 0;
                octet_val = 0;
                octet_leading_zero = false;
            } else if b.is_ascii_digit() {
                if octet_len == 0 {
                    octet_leading_zero = b == b'0';
                } else if octet_leading_zero || octet_len >= 3 {
                    return false;
                }
                octet_val = octet_val * 10 + (b - b'0') as u16;
                octet_len += 1;
            } else {
                return false;
            }
        }
        if octet_len == 0 || octet_val > 255 || count != 3 {
            return false;
        }
    }

    true
}

#[inline]
fn normalize_http_url_cow(url: &str) -> Cow<'_, str> {
    if is_normalized_http_url(url) {
        Cow::Borrowed(url)
    } else {
        match Url::parse(url) {
            Ok(parsed) => Cow::Owned(parsed.into()),
            Err(_) => Cow::Borrowed(url),
        }
    }
}

/// Borrowed lookup view of a [`ProxyKey`] used for zero-allocation `HashMap` lookups on hits.
enum ProxyKeyRef<'a> {
    Http {
        scope: Option<(u64, &'a str)>,
        url: Cow<'a, str>,
    },
    Socks {
        scope: Option<(u64, &'a str)>,
        version: SocksVersion,
        host: &'a str,
        port: u16,
        dns: SocksDnsMode,
        username: Option<&'a str>,
        password: Option<&'a str>,
        timeout: Option<u64>,
    },
    Custom {
        scope: Option<(u64, &'a str)>,
        kind: &'a str,
        fields: &'a BTreeMap<String, String>,
    },
}

impl<'a> ProxyKeyRef<'a> {
    #[inline]
    fn from_descriptor(proxy: &'a ProxyDescriptor, scope: Option<&'a HttpProxyScope>) -> Self {
        let scope_ref = scope.map(|s| (s.registration_id, s.scheme.as_str()));
        match proxy {
            ProxyDescriptor::Http { url } => Self::Http {
                scope: scope_ref,
                url: normalize_http_url_cow(url),
            },
            ProxyDescriptor::Socks(socks) => Self::Socks {
                scope: scope_ref,
                version: socks.version,
                host: socks.host.as_str(),
                port: socks.port,
                dns: socks.dns,
                username: socks.username.as_deref(),
                password: socks.password.as_deref(),
                timeout: socks.timeout,
            },
            ProxyDescriptor::Custom { kind, fields } => Self::Custom {
                scope: scope_ref,
                kind: kind.as_str(),
                fields,
            },
        }
    }

    #[inline]
    fn from_owned(key: &'a ProxyKey) -> Self {
        match key {
            ProxyKey::Http { scope, url } => Self::Http {
                scope: scope
                    .as_ref()
                    .map(|s| (s.registration_id, s.scheme.as_str())),
                url: Cow::Borrowed(url.as_str()),
            },
            ProxyKey::Socks {
                scope,
                version,
                host,
                port,
                dns,
                username,
                password,
                timeout,
            } => Self::Socks {
                scope: scope
                    .as_ref()
                    .map(|s| (s.registration_id, s.scheme.as_str())),
                version: *version,
                host: host.as_str(),
                port: *port,
                dns: *dns,
                username: username.as_deref(),
                password: password.as_deref(),
                timeout: *timeout,
            },
            ProxyKey::Custom {
                scope,
                kind,
                fields,
            } => Self::Custom {
                scope: scope
                    .as_ref()
                    .map(|s| (s.registration_id, s.scheme.as_str())),
                kind: kind.as_str(),
                fields,
            },
        }
    }

    fn into_owned(self) -> ProxyKey {
        match self {
            Self::Http { scope, url } => ProxyKey::Http {
                scope: scope.map(|(registration_id, scheme)| ProxyScopeKey {
                    registration_id,
                    scheme: scheme.to_owned(),
                }),
                url: url.into_owned(),
            },
            Self::Socks {
                scope,
                version,
                host,
                port,
                dns,
                username,
                password,
                timeout,
            } => ProxyKey::Socks {
                scope: scope.map(|(registration_id, scheme)| ProxyScopeKey {
                    registration_id,
                    scheme: scheme.to_owned(),
                }),
                version,
                host: host.to_ascii_lowercase(),
                port,
                dns,
                username: username.map(str::to_owned),
                password: password.map(str::to_owned),
                timeout,
            },
            Self::Custom {
                scope,
                kind,
                fields,
            } => ProxyKey::Custom {
                scope: scope.map(|(registration_id, scheme)| ProxyScopeKey {
                    registration_id,
                    scheme: scheme.to_owned(),
                }),
                kind: kind.to_owned(),
                fields: fields.clone(),
            },
        }
    }
}

impl PartialEq for ProxyKeyRef<'_> {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Http { scope: s1, url: u1 }, Self::Http { scope: s2, url: u2 }) => {
                s1 == s2 && u1.as_ref() == u2.as_ref()
            }
            (
                Self::Socks {
                    scope: s1,
                    version: v1,
                    host: h1,
                    port: p1,
                    dns: d1,
                    username: u1,
                    password: pw1,
                    timeout: t1,
                },
                Self::Socks {
                    scope: s2,
                    version: v2,
                    host: h2,
                    port: p2,
                    dns: d2,
                    username: u2,
                    password: pw2,
                    timeout: t2,
                },
            ) => {
                s1 == s2
                    && v1 == v2
                    && p1 == p2
                    && d1 == d2
                    && t1 == t2
                    && u1 == u2
                    && pw1 == pw2
                    && h1.eq_ignore_ascii_case(h2)
            }
            (
                Self::Custom {
                    scope: s1,
                    kind: k1,
                    fields: f1,
                },
                Self::Custom {
                    scope: s2,
                    kind: k2,
                    fields: f2,
                },
            ) => s1 == s2 && k1 == k2 && f1 == f2,
            _ => false,
        }
    }
}

impl Eq for ProxyKeyRef<'_> {}

impl Hash for ProxyKeyRef<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        match self {
            Self::Http { scope, url } => {
                0u8.hash(state);
                scope.hash(state);
                url.as_ref().hash(state);
            }
            Self::Socks {
                scope,
                version,
                host,
                port,
                dns,
                username,
                password,
                timeout,
            } => {
                1u8.hash(state);
                scope.hash(state);
                version.hash(state);
                state.write_usize(host.len());
                for b in host.bytes() {
                    state.write_u8(b.to_ascii_lowercase());
                }
                port.hash(state);
                dns.hash(state);
                username.hash(state);
                password.hash(state);
                timeout.hash(state);
            }
            Self::Custom {
                scope,
                kind,
                fields,
            } => {
                2u8.hash(state);
                scope.hash(state);
                kind.hash(state);
                state.write_usize(fields.len());
                for (k, v) in *fields {
                    k.hash(state);
                    v.hash(state);
                }
            }
        }
    }
}

trait KeyBorrow {
    fn key_ref(&self) -> ProxyKeyRef<'_>;
}

impl KeyBorrow for ProxyKeyRef<'_> {
    #[inline]
    fn key_ref(&self) -> ProxyKeyRef<'_> {
        match self {
            Self::Http { scope, url } => ProxyKeyRef::Http {
                scope: *scope,
                url: Cow::Borrowed(url.as_ref()),
            },
            Self::Socks {
                scope,
                version,
                host,
                port,
                dns,
                username,
                password,
                timeout,
            } => ProxyKeyRef::Socks {
                scope: *scope,
                version: *version,
                host,
                port: *port,
                dns: *dns,
                username: *username,
                password: *password,
                timeout: *timeout,
            },
            Self::Custom {
                scope,
                kind,
                fields,
            } => ProxyKeyRef::Custom {
                scope: *scope,
                kind,
                fields,
            },
        }
    }
}

/// Owned `HashMap` key wrapper whose `Hash`/`Eq` match `dyn KeyBorrow` via `ProxyKeyRef`.
#[derive(Debug, Clone)]
struct IndexKey(ProxyKey);

impl KeyBorrow for IndexKey {
    #[inline]
    fn key_ref(&self) -> ProxyKeyRef<'_> {
        ProxyKeyRef::from_owned(&self.0)
    }
}

impl PartialEq for IndexKey {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.key_ref() == other.key_ref()
    }
}

impl Eq for IndexKey {}

impl Hash for IndexKey {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.key_ref().hash(state);
    }
}

impl PartialEq for dyn KeyBorrow + '_ {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.key_ref() == other.key_ref()
    }
}

impl Eq for dyn KeyBorrow + '_ {}

impl Hash for dyn KeyBorrow + '_ {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.key_ref().hash(state);
    }
}

impl<'a> Borrow<dyn KeyBorrow + 'a> for IndexKey {
    #[inline]
    fn borrow(&self) -> &(dyn KeyBorrow + 'a) {
        self
    }
}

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
            let normalized = normalize_http_url_cow(url);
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

struct PoolNode<V> {
    key: ProxyKey,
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
        let lookup = ProxyKeyRef::from_owned(&node.key);
        self.index.remove(&lookup as &dyn KeyBorrow);
        node
    }

    fn insert_node(&mut self, key: ProxyKey, scope: Option<&HttpProxyScope>, value: V) -> usize {
        let node = PoolNode {
            key: key.clone(),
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
        self.index.insert(IndexKey(key), idx);
        self.push_tail(idx);
        idx
    }

    /// Looks up a cached value by `(proxy, scope)`, promoting it to most-recently-used on hit
    /// in O(1) time with zero allocations for pre-normalized descriptors.
    pub fn get(&mut self, proxy: &ProxyDescriptor, scope: Option<&HttpProxyScope>) -> Option<&V> {
        let lookup = ProxyKeyRef::from_descriptor(proxy, scope);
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
        mut on_evict: C,
    ) -> Result<&V, E>
    where
        F: FnOnce() -> Result<V, E>,
        C: FnMut(V),
    {
        let lookup = ProxyKeyRef::from_descriptor(proxy, scope);
        if let Some(&idx) = self.index.get(&lookup as &dyn KeyBorrow) {
            self.move_to_tail(idx);
            return Ok(&self.nodes[idx].as_ref().expect("valid pool node").value);
        }

        let value = create()?;
        let owned_key = lookup.into_owned();
        let idx = self.insert_node(owned_key, scope, value);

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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::SocksProxyDescriptor;

    fn http_desc(url: &str) -> ProxyDescriptor {
        ProxyDescriptor::Http {
            url: url.to_owned(),
        }
    }

    #[test]
    fn is_normalized_http_url_matches_url_parse_invariance() {
        let cases = [
            ("http://127.0.0.1:8080/", true),
            ("https://proxy.example.com:8443/", true),
            ("http://user:pass@127.0.0.1:8080/", true),
            ("http://user@127.0.0.1:8080/", true),
            ("http://:pass@127.0.0.1:8080/", true),
            ("http://0.0.0.0:8080/", true),
            ("http://127.0.0.1:8080", false),
            ("HTTP://127.0.0.1:8080/", false),
            ("http://PROXY.LOCAL:8080/", false),
            ("http://127.0.0.1:80/", false),
            ("https://proxy.example.com:443/", false),
            ("http://127.1:8080/", false),
            ("http://0177.0.0.1:8080/", false),
            ("http://user:@127.0.0.1:8080/", false),
            ("http://:@127.0.0.1:8080/", false),
            ("http://[::1]:8080/", false),
        ];
        for (raw, expect_fast) in cases {
            assert_eq!(is_normalized_http_url(raw), expect_fast, "case: {raw}");
            if expect_fast {
                assert_eq!(
                    Url::parse(raw).unwrap().as_str(),
                    raw,
                    "not invariant: {raw}"
                );
            }
        }
    }

    #[test]
    fn proxy_key_collision_free_semantics() {
        // HTTP URL normalization equivalence
        assert_eq!(
            ProxyKey::from_descriptor(&http_desc("HTTP://PROXY.LOCAL:8080"), None),
            ProxyKey::from_descriptor(&http_desc("http://proxy.local:8080/"), None)
        );
        assert_eq!(
            ProxyKey::from_descriptor(&http_desc("http://proxy.local:80"), None),
            ProxyKey::from_descriptor(&http_desc("http://proxy.local/"), None)
        );

        // SOCKS case-insensitive host, None vs Some(""), and delimiters
        let socks_base = ProxyDescriptor::Socks(SocksProxyDescriptor {
            version: SocksVersion::V5,
            host: "PROXY.LOCAL".to_owned(),
            port: 1080,
            dns: SocksDnsMode::Remote,
            username: None,
            password: None,
            timeout: None,
        });
        let socks_lower = ProxyDescriptor::Socks(SocksProxyDescriptor {
            version: SocksVersion::V5,
            host: "proxy.local".to_owned(),
            port: 1080,
            dns: SocksDnsMode::Remote,
            username: None,
            password: None,
            timeout: None,
        });
        let socks_empty_user = ProxyDescriptor::Socks(SocksProxyDescriptor {
            version: SocksVersion::V5,
            host: "proxy.local".to_owned(),
            port: 1080,
            dns: SocksDnsMode::Remote,
            username: Some(String::new()),
            password: None,
            timeout: None,
        });
        assert_eq!(
            ProxyKey::from_descriptor(&socks_base, None),
            ProxyKey::from_descriptor(&socks_lower, None)
        );
        assert_ne!(
            ProxyKey::from_descriptor(&socks_lower, None),
            ProxyKey::from_descriptor(&socks_empty_user, None)
        );

        // Pool lookup matches uppercase SOCKS host against lowercase stored key
        let mut pool: LruProxyPool<u32> = LruProxyPool::new();
        pool.get_or_insert_with(&socks_lower, None, || Ok::<u32, ()>(42), |_| {})
            .unwrap();
        assert_eq!(pool.get(&socks_base, None), Some(&42));
        assert_eq!(pool.get(&socks_empty_user, None), None);

        // Custom descriptor field collision resistance
        let mut f1 = BTreeMap::new();
        f1.insert("a=b".to_owned(), "c".to_owned());
        let mut f2 = BTreeMap::new();
        f2.insert("a".to_owned(), "b=c".to_owned());
        assert_ne!(
            ProxyKey::from_descriptor(
                &ProxyDescriptor::Custom {
                    kind: "x".to_owned(),
                    fields: f1,
                },
                None
            ),
            ProxyKey::from_descriptor(
                &ProxyDescriptor::Custom {
                    kind: "x".to_owned(),
                    fields: f2,
                },
                None
            )
        );
    }

    #[test]
    fn lru_exact_eviction_order_promotion_and_scope_eviction() {
        let mut pool: LruProxyPool<usize> = LruProxyPool::with_capacity(3);
        let scope1 = HttpProxyScope {
            registration_id: 1,
            scheme: "http".to_owned(),
        };
        let scope2 = HttpProxyScope {
            registration_id: 2,
            scheme: "https".to_owned(),
        };

        let d = |n: usize| http_desc(&format!("http://127.0.0.1:{}/", 8000 + n));

        // Insert 1, 2, 3 -> order: [1, 2, 3]
        for i in 1..=3 {
            pool.get_or_insert_with(&d(i), Some(&scope1), || Ok::<usize, ()>(i), |_| {})
                .unwrap();
        }
        // Promote head (1) via `get` -> order: [2, 3, 1]
        assert_eq!(pool.get(&d(1), Some(&scope1)), Some(&1));
        // Promote middle (3) via `get_or_insert_with` -> order: [2, 1, 3]
        assert_eq!(
            *pool
                .get_or_insert_with(&d(3), Some(&scope1), || Ok::<usize, ()>(99), |_| {})
                .unwrap(),
            3
        );
        // Promote tail (3) (no-op) -> order: [2, 1, 3]
        assert_eq!(pool.get(&d(3), Some(&scope1)), Some(&3));

        // Insert 4 under scope2 -> must evict 2 -> order: [1, 3, 4]
        let mut evicted = Vec::new();
        pool.get_or_insert_with(
            &d(4),
            Some(&scope2),
            || Ok::<usize, ()>(4),
            |v| evicted.push(v),
        )
        .unwrap();
        assert_eq!(evicted, vec![2]);
        assert_eq!(pool.get(&d(2), Some(&scope1)), None);

        // Insert 5 under scope1 -> must evict 1 -> order: [3, 4, 5]
        pool.get_or_insert_with(
            &d(5),
            Some(&scope1),
            || Ok::<usize, ()>(5),
            |v| evicted.push(v),
        )
        .unwrap();
        assert_eq!(evicted, vec![2, 1]);

        // Evict scope1 -> returns [3, 5] in LRU-to-MRU order, leaving [4]
        let scope_evicted = pool.evict_scope(1, Some("http"));
        assert_eq!(scope_evicted, vec![3, 5]);
        assert_eq!(pool.len(), 1);
        assert_eq!(pool.get(&d(4), Some(&scope2)), Some(&4));

        // Drain all -> returns [4] and pool is empty and reusable
        assert_eq!(pool.drain_all(), vec![4]);
        assert!(pool.is_empty());
        pool.get_or_insert_with(&d(6), Some(&scope2), || Ok::<usize, ()>(6), |_| {})
            .unwrap();
        assert_eq!(pool.len(), 1);
        assert_eq!(pool.get(&d(6), Some(&scope2)), Some(&6));
    }
}

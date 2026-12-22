//! Bounded 64-entry O(1) LRU proxy connector pool with registration-scope eviction.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};

use url::Url;

use crate::config::{HttpProxyScope, ProxyDescriptor, SocksDnsMode, SocksVersion};

pub const PROXY_DISPATCHER_CACHE_LIMIT: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ProxyScopeKey {
    pub registration_id: u64,
    pub scheme: String,
}

impl From<&HttpProxyScope> for ProxyScopeKey {
    fn from(s: &HttpProxyScope) -> Self {
        Self {
            registration_id: s.registration_id,
            scheme: s.scheme.clone(),
        }
    }
}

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
    pub fn from_descriptor(proxy: &ProxyDescriptor, scope: Option<&HttpProxyScope>) -> Self {
        let scope = scope.map(ProxyScopeKey::from);
        match proxy {
            ProxyDescriptor::Http { url } => Self::Http {
                scope,
                url: normalize_http_url_cow(url).into_owned(),
            },
            ProxyDescriptor::Socks(s) => Self::Socks {
                scope,
                version: s.version,
                host: s.host.to_ascii_lowercase(),
                port: s.port,
                dns: s.dns,
                username: s.username.clone(),
                password: s.password.clone(),
                timeout: s.timeout,
            },
            ProxyDescriptor::Custom { kind, fields } => Self::Custom {
                scope,
                kind: kind.clone(),
                fields: fields.clone(),
            },
        }
    }
}

#[doc(hidden)]
pub fn is_normalized_http_url(url: &str) -> bool {
    let (is_https, rest) = match url.strip_prefix("http://") {
        Some(r) => (false, r),
        None => match url.strip_prefix("https://") {
            Some(r) => (true, r),
            None => return false,
        },
    };
    let Some(authority) = rest
        .strip_suffix('/')
        .filter(|a| !a.is_empty() && !a.contains('/'))
    else {
        return false;
    };
    let (userinfo, host_port) = match authority.rfind('@') {
        Some(at) => (Some(&authority[..at]), &authority[at + 1..]),
        None => (None, authority),
    };
    if let Some(ui) = userinfo
        && (ui.is_empty()
            || ui.ends_with(':')
            || ui.bytes().filter(|&b| b == b':').count() > 1
            || !ui
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:".contains(&b)))
    {
        return false;
    }
    if host_port.is_empty() || host_port.starts_with('[') {
        return false;
    }
    let host = match host_port.split_once(':') {
        Some((h, p)) => {
            if p.is_empty()
                || p.starts_with('0')
                || p.len() > 5
                || !p.bytes().all(|b| b.is_ascii_digit())
            {
                return false;
            }
            let Ok(port) = p.parse::<u16>() else {
                return false;
            };
            if (!is_https && port == 80) || (is_https && port == 443) {
                return false;
            }
            h
        }
        None => host_port,
    };
    if host.is_empty()
        || host.starts_with('.')
        || host.contains("..")
        || !host
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.'))
    {
        return false;
    }
    let last_label = host.rsplit('.').next().unwrap_or(host);
    if !last_label.is_empty()
        && (last_label.bytes().all(|b| b.is_ascii_digit()) || last_label.starts_with("0x"))
    {
        let mut octets = host.split('.');
        let valid_v4 = (0..4).all(|_| {
            octets.next().is_some_and(|o| {
                !o.is_empty() && (o.len() == 1 || !o.starts_with('0')) && o.parse::<u8>().is_ok()
            })
        }) && octets.next().is_none();
        if !valid_v4 {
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
        Url::parse(url).map_or(Cow::Borrowed(url), |u| Cow::Owned(u.into()))
    }
}

pub fn proxy_cache_key(proxy: &ProxyDescriptor, scope: Option<&HttpProxyScope>) -> String {
    let prefix = scope.map_or_else(String::new, |s| {
        format!("{}:{}:", s.registration_id, s.scheme)
    });
    match proxy {
        ProxyDescriptor::Http { url } => format!("{prefix}http:{}", normalize_http_url_cow(url)),
        ProxyDescriptor::Socks(s) => {
            let host = s.host.to_ascii_lowercase();
            let ver = if s.version == SocksVersion::V4 { 4 } else { 5 };
            let dns = if s.dns == SocksDnsMode::Local {
                "local"
            } else {
                "remote"
            };
            let fmt_opt = |o: &Option<String>| {
                o.as_ref()
                    .map_or_else(|| "-".to_owned(), |v| format!("{}:{v}", v.len()))
            };
            let t = s
                .timeout
                .map_or_else(|| "-".to_owned(), |ms| ms.to_string());
            format!(
                "{prefix}socks:{ver}|{}:{host}|{}|{dns}|{}|{}|{t}",
                host.len(),
                s.port,
                fmt_opt(&s.username),
                fmt_opt(&s.password),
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

type IndexKey = (ProxyKey, Option<[u8; 32]>);

struct PoolNode<V> {
    index_key: IndexKey,
    registration_id: Option<u64>,
    scheme: Option<String>,
    value: V,
    prev: Option<usize>,
    next: Option<usize>,
}

pub struct LruProxyPool<V> {
    max_entries: usize,
    index: HashMap<IndexKey, usize>,
    nodes: Vec<Option<PoolNode<V>>>,
    free_slots: Vec<usize>,
    head: Option<usize>,
    tail: Option<usize>,
}

impl<V> LruProxyPool<V> {
    pub fn new() -> Self {
        Self::with_capacity(PROXY_DISPATCHER_CACHE_LIMIT)
    }

    pub fn with_capacity(max_entries: usize) -> Self {
        let cap = max_entries.min(PROXY_DISPATCHER_CACHE_LIMIT);
        Self {
            max_entries,
            index: HashMap::with_capacity(cap),
            nodes: Vec::with_capacity(cap),
            free_slots: Vec::new(),
            head: None,
            tail: None,
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.index.len()
    }
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.index.is_empty()
    }

    fn detach(&mut self, idx: usize) {
        let (prev, next) = {
            let n = self.nodes[idx].as_mut().expect("pool node");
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

    fn push_tail(&mut self, idx: usize) {
        let old = self.tail;
        let n = self.nodes[idx].as_mut().expect("pool node");
        n.prev = old;
        n.next = None;
        match old {
            Some(t) => self.nodes[t].as_mut().expect("tail").next = Some(idx),
            None => self.head = Some(idx),
        }
        self.tail = Some(idx);
    }

    fn move_to_tail(&mut self, idx: usize) {
        if self.tail != Some(idx) {
            self.detach(idx);
            self.push_tail(idx);
        }
    }

    fn remove_node(&mut self, idx: usize) -> PoolNode<V> {
        self.detach(idx);
        let node = self.nodes[idx].take().expect("pool node");
        self.free_slots.push(idx);
        self.index.remove(&node.index_key);
        node
    }

    pub fn get(&mut self, proxy: &ProxyDescriptor, scope: Option<&HttpProxyScope>) -> Option<&V> {
        self.get_with_tls(proxy, scope, None)
    }

    pub fn get_with_tls(
        &mut self,
        proxy: &ProxyDescriptor,
        scope: Option<&HttpProxyScope>,
        tls_digest: Option<[u8; 32]>,
    ) -> Option<&V> {
        let key = (ProxyKey::from_descriptor(proxy, scope), tls_digest);
        let idx = *self.index.get(&key)?;
        self.move_to_tail(idx);
        self.nodes[idx].as_ref().map(|n| &n.value)
    }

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
        let key = (ProxyKey::from_descriptor(proxy, scope), tls_digest);
        if let Some(&idx) = self.index.get(&key) {
            self.move_to_tail(idx);
            return Ok(&self.nodes[idx].as_ref().expect("pool node").value);
        }
        let value = create()?;
        let node = PoolNode {
            index_key: key.clone(),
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
        self.index.insert(key, idx);
        self.push_tail(idx);

        if self.max_entries > 0 {
            while self.index.len() > self.max_entries {
                if let Some(lru) = self.head {
                    let evicted = self.remove_node(lru);
                    on_evict(evicted.value);
                } else {
                    break;
                }
            }
        }
        Ok(&self.nodes[idx].as_ref().expect("pool node").value)
    }

    pub fn evict_scope(&mut self, registration_id: u64, scheme: Option<&str>) -> Vec<V> {
        let mut evicted = Vec::new();
        let mut cur = self.head;
        while let Some(idx) = cur {
            let (next, hit) = {
                let n = self.nodes[idx].as_ref().expect("pool node");
                (
                    n.next,
                    n.registration_id == Some(registration_id)
                        && scheme.is_none_or(|s| n.scheme.as_deref() == Some(s)),
                )
            };
            if hit {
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

impl<V> Default for LruProxyPool<V> {
    fn default() -> Self {
        Self::new()
    }
}

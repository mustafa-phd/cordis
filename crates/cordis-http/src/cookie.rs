//! RFC 6265 cookie jar, `Set-Cookie` parser, and `postcard` persistence for `cordis-http`.

mod parse;

use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap, HashMap};
use std::net::IpAddr;
use std::sync::RwLock;

use cordis_core::lock::{read, write};
use serde::{Deserialize, Serialize};
use url::Url;

pub use parse::parse_set_cookie;
use parse::parse_set_cookie_for_origin;

pub const DEFAULT_MAX_COOKIES: usize = 4096;
pub const DEFAULT_MAX_COOKIES_PER_DOMAIN: usize = 128;

pub trait CookieStore: Send + Sync + 'static {
    fn store_response_cookies(&self, url: &Url, set_cookie_headers: &[String]);
    fn cookie_header_for_url(&self, url: &Url) -> Option<String>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SameSite {
    Strict,
    Lax,
    None,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredCookie {
    pub name: String,
    pub value: String,
    pub domain: String,
    pub host_only: bool,
    pub path: String,
    pub secure: bool,
    pub http_only: bool,
    pub same_site: Option<SameSite>,
    pub expires_at_unix_secs: Option<i64>,
    pub created_seq: u64,
}

impl StoredCookie {
    fn is_expired(&self, now_unix_secs: i64) -> bool {
        self.expires_at_unix_secs
            .is_some_and(|exp| exp <= now_unix_secs)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CookieJarSnapshot {
    pub cookies: Vec<StoredCookie>,
}

pub(crate) fn now_unix_secs() -> i64 {
    #[cfg(not(target_arch = "wasm32"))]
    {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64)
    }
    #[cfg(target_arch = "wasm32")]
    {
        0
    }
}

fn normalized_request_host(url: &Url) -> Option<String> {
    let raw = url.host_str()?.trim_end_matches('.');
    (!raw.is_empty()).then(|| raw.to_ascii_lowercase())
}

fn is_ip_literal(host: &str) -> bool {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
        .parse::<IpAddr>()
        .is_ok()
}

pub(crate) fn default_cookie_path(req_path: &str) -> String {
    if !req_path.starts_with('/') {
        return "/".to_owned();
    }
    match req_path.rfind('/') {
        Some(0) | None => "/".to_owned(),
        Some(idx) => req_path[..idx].to_owned(),
    }
}

pub(crate) fn path_matches(request_path: &str, cookie_path: &str) -> bool {
    let req = if request_path.is_empty() {
        "/"
    } else {
        request_path
    };
    req == cookie_path
        || (req.starts_with(cookie_path)
            && (cookie_path.ends_with('/') || req.as_bytes().get(cookie_path.len()) == Some(&b'/')))
}

fn domain_matches(req_host: &str, attr_domain: &str) -> bool {
    req_host == attr_domain
        || (!is_ip_literal(req_host)
            && req_host.len() > attr_domain.len()
            && req_host.ends_with(attr_domain)
            && req_host.as_bytes()[req_host.len() - attr_domain.len() - 1] == b'.')
}

fn is_valid_cookie_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b > 0x20 && b < 0x7f && !matches!(b, b';' | b'=' | b','))
}

fn is_valid_cookie_value(value: &str) -> bool {
    value.bytes().all(|b| b >= 0x20 && b != 0x7f && b != b';')
}

fn is_valid_cookie_path(path: &str) -> bool {
    path.starts_with('/') && !path.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn starts_with_ci(s: &str, prefix: &str) -> bool {
    s.len() >= prefix.len() && s.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

fn has_valid_cookie_prefix(
    name: &str,
    is_secure_origin: bool,
    secure: bool,
    host_only: bool,
    path: &str,
) -> bool {
    if starts_with_ci(name, "__secure-") {
        is_secure_origin && secure
    } else if starts_with_ci(name, "__host-") {
        is_secure_origin && secure && host_only && path == "/"
    } else {
        true
    }
}

fn normalize_snapshot_domain(raw: &str, host_only: bool) -> Option<String> {
    let t = raw.strip_prefix('.').unwrap_or(raw);
    let t = t.strip_suffix('.').unwrap_or(t);
    if t.is_empty()
        || t.starts_with('.')
        || t.ends_with('.')
        || t.contains("..")
        || !t
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b':' | b'[' | b']'))
    {
        return None;
    }
    let norm = t.to_ascii_lowercase();
    if (norm.contains(':') || norm.contains('[') || norm.contains(']')) && !is_ip_literal(&norm) {
        return None;
    }
    if !host_only && (is_ip_literal(&norm) || !norm.contains('.')) {
        return None;
    }
    Some(norm)
}

macro_rules! unlink_intrusive {
    ($nodes:expr, $prev:expr, $next:expr, $head:expr, $tail:expr, $pfield:ident, $nfield:ident) => {
        match $prev {
            Some(p) => {
                if let Some(pn) = $nodes[p].as_mut() {
                    pn.$nfield = $next;
                }
            }
            None => $head = $next,
        }
        match $next {
            Some(n) => {
                if let Some(nn) = $nodes[n].as_mut() {
                    nn.$pfield = $prev;
                }
            }
            None => $tail = $prev,
        }
    };
}

#[derive(Debug)]
struct CookieNode {
    cookie: StoredCookie,
    global_prev: Option<usize>,
    global_next: Option<usize>,
    domain_prev: Option<usize>,
    domain_next: Option<usize>,
    path_prev: Option<usize>,
    path_next: Option<usize>,
}

#[derive(Debug, Default)]
struct PathLengthBucket {
    head: Option<usize>,
    tail: Option<usize>,
    len: usize,
}

#[derive(Debug, Default)]
struct DomainBucket {
    fifo_head: Option<usize>,
    fifo_tail: Option<usize>,
    count: usize,
    by_path_len: BTreeMap<Reverse<usize>, PathLengthBucket>,
}

#[derive(Debug)]
struct CookieJarInner {
    nodes: Vec<Option<CookieNode>>,
    free_slots: Vec<usize>,
    by_key: HashMap<(String, String, String), usize>,
    by_domain: HashMap<String, DomainBucket>,
    global_head: Option<usize>,
    global_tail: Option<usize>,
    expiry_heap: BinaryHeap<Reverse<(i64, usize, u64)>>,
    total_cookies: usize,
    max_cookies: usize,
    max_cookies_per_domain: usize,
    next_seq: u64,
}

impl CookieJarInner {
    fn new(max_cookies: usize, max_cookies_per_domain: usize) -> Self {
        Self {
            nodes: Vec::new(),
            free_slots: Vec::new(),
            by_key: HashMap::new(),
            by_domain: HashMap::new(),
            global_head: None,
            global_tail: None,
            expiry_heap: BinaryHeap::new(),
            total_cookies: 0,
            max_cookies,
            max_cookies_per_domain,
            next_seq: 1,
        }
    }

    fn clear(&mut self) {
        self.nodes.clear();
        self.free_slots.clear();
        self.by_key.clear();
        self.by_domain.clear();
        self.global_head = None;
        self.global_tail = None;
        self.expiry_heap.clear();
        self.total_cookies = 0;
    }

    fn stats(&self) -> CookieJarDebugStats {
        CookieJarDebugStats {
            nodes_len: self.nodes.len(),
            free_slots_is_empty: self.free_slots.is_empty(),
            by_key_len: self.by_key.len(),
            by_domain_is_empty: self.by_domain.is_empty(),
            global_head_is_none: self.global_head.is_none(),
            global_tail_is_none: self.global_tail.is_none(),
            expiry_heap_len: self.expiry_heap.len(),
            total_cookies: self.total_cookies,
            next_seq: self.next_seq,
        }
    }

    fn remove_slot(&mut self, slot: usize) {
        let Some(node) = self.nodes[slot].take() else {
            return;
        };
        unlink_intrusive!(
            self.nodes,
            node.global_prev,
            node.global_next,
            self.global_head,
            self.global_tail,
            global_prev,
            global_next
        );
        let path_len = node.cookie.path.len();
        let remove_domain = if let Some(db) = self.by_domain.get_mut(&node.cookie.domain) {
            unlink_intrusive!(
                self.nodes,
                node.domain_prev,
                node.domain_next,
                db.fifo_head,
                db.fifo_tail,
                domain_prev,
                domain_next
            );
            db.count = db.count.saturating_sub(1);
            let remove_pb = if let Some(pb) = db.by_path_len.get_mut(&Reverse(path_len)) {
                unlink_intrusive!(
                    self.nodes,
                    node.path_prev,
                    node.path_next,
                    pb.head,
                    pb.tail,
                    path_prev,
                    path_next
                );
                pb.len = pb.len.saturating_sub(1);
                pb.len == 0
            } else {
                false
            };
            if remove_pb {
                db.by_path_len.remove(&Reverse(path_len));
            }
            db.count == 0
        } else {
            false
        };
        if remove_domain {
            self.by_domain.remove(&node.cookie.domain);
        }
        self.by_key
            .remove(&(node.cookie.domain, node.cookie.path, node.cookie.name));
        self.total_cookies = self.total_cookies.saturating_sub(1);
        self.free_slots.push(slot);
    }

    fn purge_expired(&mut self, now: i64) {
        while let Some(&Reverse((exp, slot, seq))) = self.expiry_heap.peek() {
            if exp > now {
                break;
            }
            self.expiry_heap.pop();
            if self
                .nodes
                .get(slot)
                .and_then(Option::as_ref)
                .is_some_and(|n| n.cookie.created_seq == seq)
            {
                self.remove_slot(slot);
            }
        }
    }

    fn upsert_cookie(&mut self, mut cookie: StoredCookie, now: i64, is_secure_origin: bool) {
        let key = (
            cookie.domain.clone(),
            cookie.path.clone(),
            cookie.name.clone(),
        );
        if let Some(&slot) = self.by_key.get(&key) {
            if self.nodes[slot]
                .as_ref()
                .is_some_and(|e| e.cookie.secure && !is_secure_origin)
            {
                return;
            }
            self.remove_slot(slot);
        }
        if cookie.is_expired(now) || self.max_cookies == 0 || self.max_cookies_per_domain == 0 {
            return;
        }
        if self
            .by_domain
            .get(&cookie.domain)
            .is_some_and(|b| b.count >= self.max_cookies_per_domain)
            || self.total_cookies >= self.max_cookies
        {
            self.purge_expired(now);
        }
        while self
            .by_domain
            .get(&cookie.domain)
            .is_some_and(|b| b.count >= self.max_cookies_per_domain)
        {
            let Some(s) = self.by_domain.get(&cookie.domain).and_then(|b| b.fifo_head) else {
                break;
            };
            self.remove_slot(s);
        }
        while self.total_cookies >= self.max_cookies {
            let Some(s) = self.global_head else { break };
            self.remove_slot(s);
        }

        cookie.created_seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        let (seq, exp, dom, path_len) = (
            cookie.created_seq,
            cookie.expires_at_unix_secs,
            cookie.domain.clone(),
            cookie.path.len(),
        );
        let global_prev = self.global_tail;
        let domain_prev = self.by_domain.get(&dom).and_then(|b| b.fifo_tail);
        let path_prev = self
            .by_domain
            .get(&dom)
            .and_then(|b| b.by_path_len.get(&Reverse(path_len)))
            .and_then(|pb| pb.tail);
        let node = CookieNode {
            cookie,
            global_prev,
            global_next: None,
            domain_prev,
            domain_next: None,
            path_prev,
            path_next: None,
        };
        let slot = match self.free_slots.pop() {
            Some(s) => {
                self.nodes[s] = Some(node);
                s
            }
            None => {
                let s = self.nodes.len();
                self.nodes.push(Some(node));
                s
            }
        };
        if let Some(p) = global_prev {
            if let Some(pn) = self.nodes[p].as_mut() {
                pn.global_next = Some(slot);
            }
        } else {
            self.global_head = Some(slot);
        }
        self.global_tail = Some(slot);
        if let Some(p) = domain_prev
            && let Some(pn) = self.nodes[p].as_mut()
        {
            pn.domain_next = Some(slot);
        }
        if let Some(p) = path_prev
            && let Some(pn) = self.nodes[p].as_mut()
        {
            pn.path_next = Some(slot);
        }
        let db = self.by_domain.entry(dom).or_default();
        if domain_prev.is_none() {
            db.fifo_head = Some(slot);
        }
        db.fifo_tail = Some(slot);
        db.count += 1;
        let pb = db.by_path_len.entry(Reverse(path_len)).or_default();
        if path_prev.is_none() {
            pb.head = Some(slot);
        }
        pb.tail = Some(slot);
        pb.len += 1;
        self.by_key.insert(key, slot);
        self.total_cookies += 1;
        if let Some(exp) = exp {
            self.expiry_heap.push(Reverse((exp, slot, seq)));
            if self.expiry_heap.len() > self.max_cookies.saturating_mul(2).max(64) {
                let nodes = &self.nodes;
                self.expiry_heap.retain(|&Reverse((_, s, sq))| {
                    nodes
                        .get(s)
                        .and_then(Option::as_ref)
                        .is_some_and(|n| n.cookie.created_seq == sq)
                });
            }
        }
    }
}

struct DomainCursor<'a> {
    nodes: &'a [Option<CookieNode>],
    buckets: std::collections::btree_map::Iter<'a, Reverse<usize>, PathLengthBucket>,
    next_slot: Option<usize>,
    exact: bool,
    is_secure: bool,
    now: i64,
    req_path: &'a str,
    current: Option<&'a StoredCookie>,
}

impl<'a> DomainCursor<'a> {
    fn new(
        nodes: &'a [Option<CookieNode>],
        db: &'a DomainBucket,
        exact: bool,
        is_secure: bool,
        now: i64,
        req_path: &'a str,
    ) -> Option<Self> {
        let mut c = Self {
            nodes,
            buckets: db.by_path_len.iter(),
            next_slot: None,
            exact,
            is_secure,
            now,
            req_path,
            current: None,
        };
        c.advance()?;
        Some(c)
    }

    fn advance(&mut self) -> Option<&'a StoredCookie> {
        loop {
            while let Some(slot) = self.next_slot {
                let Some(node) = self.nodes[slot].as_ref() else {
                    self.next_slot = None;
                    break;
                };
                self.next_slot = node.path_next;
                let c = &node.cookie;
                if (!self.exact && c.host_only)
                    || (c.secure && !self.is_secure)
                    || c.is_expired(self.now)
                    || !path_matches(self.req_path, &c.path)
                {
                    continue;
                }
                self.current = Some(c);
                return Some(c);
            }
            let Some((_, pb)) = self.buckets.next() else {
                self.current = None;
                return None;
            };
            self.next_slot = pb.head;
        }
    }
}

#[derive(Debug)]
pub struct MemoryCookieJar {
    inner: RwLock<CookieJarInner>,
}

impl Default for MemoryCookieJar {
    fn default() -> Self {
        Self::new()
    }
}

#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CookieJarDebugStats {
    pub nodes_len: usize,
    pub free_slots_is_empty: bool,
    pub by_key_len: usize,
    pub by_domain_is_empty: bool,
    pub global_head_is_none: bool,
    pub global_tail_is_none: bool,
    pub expiry_heap_len: usize,
    pub total_cookies: usize,
    pub next_seq: u64,
}

impl MemoryCookieJar {
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_MAX_COOKIES, DEFAULT_MAX_COOKIES_PER_DOMAIN)
    }

    pub fn with_capacity(max_cookies: usize, max_cookies_per_domain: usize) -> Self {
        Self {
            inner: RwLock::new(CookieJarInner::new(max_cookies, max_cookies_per_domain)),
        }
    }

    #[doc(hidden)]
    pub fn debug_stats(&self) -> CookieJarDebugStats {
        read(&self.inner).stats()
    }

    #[doc(hidden)]
    pub fn with_read_lock<R>(&self, f: impl FnOnce(CookieJarDebugStats) -> R) -> R {
        let inner = read(&self.inner);
        f(inner.stats())
    }

    pub fn len(&self) -> usize {
        read(&self.inner).total_cookies
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    pub fn clear(&self) {
        write(&self.inner).clear();
    }

    pub fn store_response_cookies_at(
        &self,
        url: &Url,
        set_cookie_headers: &[String],
        now_unix_secs: i64,
    ) {
        if set_cookie_headers.is_empty() {
            return;
        }
        let is_secure_origin = match url.scheme() {
            "https" | "wss" => true,
            "http" | "ws" => false,
            _ => return,
        };
        let Some(req_host) = normalized_request_host(url) else {
            return;
        };
        let parsed: Vec<_> = set_cookie_headers
            .iter()
            .filter_map(|raw| {
                parse_set_cookie_for_origin(
                    raw,
                    &req_host,
                    url.path(),
                    now_unix_secs,
                    is_secure_origin,
                )
            })
            .collect();
        if parsed.is_empty() {
            return;
        }
        let mut g = write(&self.inner);
        for c in parsed {
            g.upsert_cookie(c, now_unix_secs, is_secure_origin);
        }
    }

    pub fn cookie_header_for_url_at(&self, url: &Url, now_unix_secs: i64) -> Option<String> {
        let is_secure = match url.scheme() {
            "https" | "wss" => true,
            "http" | "ws" => false,
            _ => return None,
        };
        let req_host = normalized_request_host(url)?;
        let g = read(&self.inner);
        if g.total_cookies == 0 {
            return None;
        }
        let mut cursors = Vec::new();
        let is_ip = is_ip_literal(&req_host);
        let (mut probe, mut exact) = (req_host.as_str(), true);
        loop {
            if let Some(db) = g.by_domain.get(probe)
                && let Some(c) =
                    DomainCursor::new(&g.nodes, db, exact, is_secure, now_unix_secs, url.path())
            {
                cursors.push(c);
            }
            if is_ip {
                break;
            }
            let Some(dot) = probe.find('.') else { break };
            probe = &probe[dot + 1..];
            if !probe.contains('.') {
                break;
            }
            exact = false;
        }
        if cursors.is_empty() {
            return None;
        }
        let mut out = String::new();
        let append = |out: &mut String, c: &StoredCookie| {
            if !out.is_empty() {
                out.push_str("; ");
            }
            out.push_str(&c.name);
            out.push('=');
            out.push_str(&c.value);
        };
        if cursors.len() == 1 {
            let cur = &mut cursors[0];
            while let Some(c) = cur.current {
                append(&mut out, c);
                cur.advance();
            }
        } else {
            while !cursors.is_empty() {
                let mut best = 0;
                for i in 1..cursors.len() {
                    let (b, c) = (cursors[best].current.unwrap(), cursors[i].current.unwrap());
                    if c.path.len() > b.path.len()
                        || (c.path.len() == b.path.len() && c.created_seq < b.created_seq)
                    {
                        best = i;
                    }
                }
                append(&mut out, cursors[best].current.unwrap());
                if cursors[best].advance().is_none() {
                    cursors.swap_remove(best);
                }
            }
        }
        (!out.is_empty()).then_some(out)
    }

    pub fn to_postcard_bytes(&self) -> Result<Vec<u8>, postcard::Error> {
        self.to_postcard_bytes_at(now_unix_secs())
    }

    pub fn to_postcard_bytes_at(&self, now_unix_secs: i64) -> Result<Vec<u8>, postcard::Error> {
        let g = read(&self.inner);
        let mut cookies = Vec::new();
        let mut cur = g.global_head;
        while let Some(slot) = cur {
            let Some(node) = g.nodes[slot].as_ref() else {
                break;
            };
            if node.cookie.expires_at_unix_secs.is_some() && !node.cookie.is_expired(now_unix_secs)
            {
                cookies.push(node.cookie.clone());
            }
            cur = node.global_next;
        }
        crate::config::to_postcard_bytes(&CookieJarSnapshot { cookies })
    }

    pub fn from_postcard_bytes(bytes: &[u8]) -> Result<Self, postcard::Error> {
        Self::from_postcard_bytes_at(bytes, now_unix_secs())
    }

    pub fn from_postcard_bytes_at(
        bytes: &[u8],
        now_unix_secs: i64,
    ) -> Result<Self, postcard::Error> {
        let jar = Self::new();
        jar.load_postcard_bytes_at(bytes, now_unix_secs)?;
        Ok(jar)
    }

    pub fn load_postcard_bytes(&self, bytes: &[u8]) -> Result<(), postcard::Error> {
        self.load_postcard_bytes_at(bytes, now_unix_secs())
    }

    pub fn load_postcard_bytes_at(
        &self,
        bytes: &[u8],
        now_unix_secs: i64,
    ) -> Result<(), postcard::Error> {
        let snapshot: CookieJarSnapshot = crate::config::from_postcard_bytes(bytes)?;
        let mut g = write(&self.inner);
        for mut c in snapshot.cookies {
            if c.expires_at_unix_secs.is_none()
                || c.is_expired(now_unix_secs)
                || !is_valid_cookie_name(&c.name)
                || !is_valid_cookie_value(&c.value)
                || !is_valid_cookie_path(&c.path)
            {
                continue;
            }
            let Some(dom) = normalize_snapshot_domain(&c.domain, c.host_only) else {
                continue;
            };
            if !has_valid_cookie_prefix(&c.name, c.secure, c.secure, c.host_only, &c.path) {
                continue;
            }
            c.domain = dom;
            let secure = c.secure;
            g.upsert_cookie(c, now_unix_secs, secure);
        }
        Ok(())
    }
}

impl CookieStore for MemoryCookieJar {
    fn store_response_cookies(&self, url: &Url, set_cookie_headers: &[String]) {
        self.store_response_cookies_at(url, set_cookie_headers, now_unix_secs());
    }
    fn cookie_header_for_url(&self, url: &Url) -> Option<String> {
        self.cookie_header_for_url_at(url, now_unix_secs())
    }
}

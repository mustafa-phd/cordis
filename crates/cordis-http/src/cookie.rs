//! RFC 6265 cookie storage (`CookieStore` trait), zero-regex `Set-Cookie` parsing,
//! domain-indexed [`MemoryCookieJar`], and `postcard` snapshot persistence.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap, HashMap};
use std::net::IpAddr;
use std::sync::RwLock;

use cordis_core::lock::{read, write};
use serde::{Deserialize, Serialize};
use url::Url;

/// Default maximum total cookies retained in a [`MemoryCookieJar`].
pub const DEFAULT_MAX_COOKIES: usize = 4096;

/// Default maximum cookies retained per domain bucket in a [`MemoryCookieJar`].
pub const DEFAULT_MAX_COOKIES_PER_DOMAIN: usize = 128;

/// `Send + Sync` cookie store interface for automatic `Set-Cookie` capture and `Cookie`
/// header injection across HTTP requests and redirect chains.
pub trait CookieStore: Send + Sync + 'static {
    /// Parses and stores one or more `Set-Cookie` response header values for `url`.
    fn store_response_cookies(&self, url: &Url, set_cookie_headers: &[String]);

    /// Formats the `Cookie` request header value (e.g. `"a=1; b=2"`) matching `url`,
    /// or returns `None` when no cookies match.
    fn cookie_header_for_url(&self, url: &Url) -> Option<String>;
}

/// Optional `SameSite` attribute value parsed from a `Set-Cookie` header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SameSite {
    Strict,
    Lax,
    None,
}

/// A parsed and stored RFC 6265 cookie entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredCookie {
    pub name: String,
    pub value: String,
    /// Lowercase normalized domain (without leading or trailing dot).
    pub domain: String,
    /// When `true`, cookie matches only the exact `domain`, never subdomains.
    pub host_only: bool,
    pub path: String,
    pub secure: bool,
    pub http_only: bool,
    pub same_site: Option<SameSite>,
    /// Unix timestamp in seconds when this cookie expires (`None` = session cookie).
    pub expires_at_unix_secs: Option<i64>,
    /// Monotonic sequence number for deterministic RFC 6265 ordering and eviction.
    pub created_seq: u64,
}

impl StoredCookie {
    fn is_expired(&self, now_unix_secs: i64) -> bool {
        self.expires_at_unix_secs
            .is_some_and(|exp| exp <= now_unix_secs)
    }
}

/// `postcard`-serializable snapshot of persistent (non-session) cookies in a [`MemoryCookieJar`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct CookieJarSnapshot {
    cookies: Vec<StoredCookie>,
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
    /// Pre-sorted by descending `path.len()`; each bucket's intrusive list is ordered by
    /// ascending `created_seq`.
    by_path_len: BTreeMap<Reverse<usize>, PathLengthBucket>,
}

#[derive(Debug)]
struct CookieJarInner {
    /// Arena slab storing live cookies; freed indices are recycled via `free_slots`.
    nodes: Vec<Option<CookieNode>>,
    free_slots: Vec<usize>,
    /// Exact `(domain, path, name)` key index for O(1) duplicate replacement and deletion.
    by_key: HashMap<(String, String, String), usize>,
    /// Keyed by lowercase domain (no leading/trailing dot) for O(1) lookup per DNS label.
    by_domain: HashMap<String, DomainBucket>,
    /// Global intrusive FIFO list ordered by ascending `created_seq`.
    global_head: Option<usize>,
    global_tail: Option<usize>,
    /// Compact global expiry min-heap storing `(expires_at_unix_secs, slot_idx, created_seq)`.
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

    fn remove_slot(&mut self, slot: usize) {
        let Some(node) = self.nodes[slot].take() else {
            return;
        };

        // 1. Unlink from global FIFO list.
        match node.global_prev {
            Some(prev) => {
                if let Some(prev_node) = self.nodes[prev].as_mut() {
                    prev_node.global_next = node.global_next;
                }
            }
            None => self.global_head = node.global_next,
        }
        match node.global_next {
            Some(next) => {
                if let Some(next_node) = self.nodes[next].as_mut() {
                    next_node.global_prev = node.global_prev;
                }
            }
            None => self.global_tail = node.global_prev,
        }

        // 2. Unlink from per-domain FIFO list and pre-sorted path-length bucket.
        let path_len = node.cookie.path.len();
        let remove_domain = if let Some(domain_bucket) = self.by_domain.get_mut(&node.cookie.domain)
        {
            match node.domain_prev {
                Some(prev) => {
                    if let Some(prev_node) = self.nodes[prev].as_mut() {
                        prev_node.domain_next = node.domain_next;
                    }
                }
                None => domain_bucket.fifo_head = node.domain_next,
            }
            match node.domain_next {
                Some(next) => {
                    if let Some(next_node) = self.nodes[next].as_mut() {
                        next_node.domain_prev = node.domain_prev;
                    }
                }
                None => domain_bucket.fifo_tail = node.domain_prev,
            }
            domain_bucket.count = domain_bucket.count.saturating_sub(1);

            let remove_path_bucket =
                if let Some(path_bucket) = domain_bucket.by_path_len.get_mut(&Reverse(path_len)) {
                    match node.path_prev {
                        Some(prev) => {
                            if let Some(prev_node) = self.nodes[prev].as_mut() {
                                prev_node.path_next = node.path_next;
                            }
                        }
                        None => path_bucket.head = node.path_next,
                    }
                    match node.path_next {
                        Some(next) => {
                            if let Some(next_node) = self.nodes[next].as_mut() {
                                next_node.path_prev = node.path_prev;
                            }
                        }
                        None => path_bucket.tail = node.path_prev,
                    }
                    path_bucket.len = path_bucket.len.saturating_sub(1);
                    path_bucket.len == 0
                } else {
                    false
                };
            if remove_path_bucket {
                domain_bucket.by_path_len.remove(&Reverse(path_len));
            }
            domain_bucket.count == 0
        } else {
            false
        };
        if remove_domain {
            self.by_domain.remove(&node.cookie.domain);
        }

        // 3. Remove exact key index entry and recycle the slab slot.
        self.by_key
            .remove(&(node.cookie.domain, node.cookie.path, node.cookie.name));
        self.total_cookies = self.total_cookies.saturating_sub(1);
        self.free_slots.push(slot);
    }

    fn purge_expired_from_heap(&mut self, now_unix_secs: i64) {
        while let Some(&Reverse((exp, slot, seq))) = self.expiry_heap.peek() {
            if exp > now_unix_secs {
                break;
            }
            self.expiry_heap.pop();
            let is_live = self
                .nodes
                .get(slot)
                .and_then(Option::as_ref)
                .is_some_and(|node| node.cookie.created_seq == seq);
            if is_live {
                self.remove_slot(slot);
            }
        }
    }

    fn compact_expiry_heap(&mut self) {
        let nodes = &self.nodes;
        self.expiry_heap.retain(|&Reverse((_, slot, seq))| {
            nodes
                .get(slot)
                .and_then(Option::as_ref)
                .is_some_and(|node| node.cookie.created_seq == seq)
        });
    }

    /// Unified O(1) insert/replace/evict path shared by `store_response_cookies_at` and
    /// `load_postcard_bytes_at`.
    fn upsert_cookie(&mut self, mut cookie: StoredCookie, now_unix_secs: i64) {
        let key = (
            cookie.domain.clone(),
            cookie.path.clone(),
            cookie.name.clone(),
        );
        if let Some(&existing_slot) = self.by_key.get(&key) {
            self.remove_slot(existing_slot);
        }

        // Expired / Max-Age<=0 cookies only delete any existing matching cookie.
        if cookie.is_expired(now_unix_secs)
            || self.max_cookies == 0
            || self.max_cookies_per_domain == 0
        {
            return;
        }

        // Purge any expired cookies across the jar via the min-heap before enforcing
        // per-domain or global capacity bounds so expired cookies are always reclaimed
        // ahead of live entries.
        let domain_at_cap = self
            .by_domain
            .get(&cookie.domain)
            .is_some_and(|bucket| bucket.count >= self.max_cookies_per_domain);
        if domain_at_cap || self.total_cookies >= self.max_cookies {
            self.purge_expired_from_heap(now_unix_secs);
        }

        // Enforce per-domain capacity bound in O(1) by evicting the oldest domain entry.
        while self
            .by_domain
            .get(&cookie.domain)
            .is_some_and(|bucket| bucket.count >= self.max_cookies_per_domain)
        {
            let Some(oldest_domain_slot) = self
                .by_domain
                .get(&cookie.domain)
                .and_then(|bucket| bucket.fifo_head)
            else {
                break;
            };
            self.remove_slot(oldest_domain_slot);
        }

        // Enforce global capacity bound in O(1) by evicting the globally oldest entry.
        while self.total_cookies >= self.max_cookies {
            let Some(oldest_global_slot) = self.global_head else {
                break;
            };
            self.remove_slot(oldest_global_slot);
        }

        cookie.created_seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        let created_seq = cookie.created_seq;
        let expires_at_unix_secs = cookie.expires_at_unix_secs;

        let domain_key = cookie.domain.clone();
        let path_len = cookie.path.len();

        let global_prev = self.global_tail;
        let domain_prev = self
            .by_domain
            .get(&domain_key)
            .and_then(|bucket| bucket.fifo_tail);
        let path_prev = self
            .by_domain
            .get(&domain_key)
            .and_then(|bucket| bucket.by_path_len.get(&Reverse(path_len)))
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

        let slot = if let Some(reused) = self.free_slots.pop() {
            self.nodes[reused] = Some(node);
            reused
        } else {
            let idx = self.nodes.len();
            self.nodes.push(Some(node));
            idx
        };

        // Link into global FIFO tail.
        match global_prev {
            Some(prev) => {
                if let Some(prev_node) = self.nodes[prev].as_mut() {
                    prev_node.global_next = Some(slot);
                }
            }
            None => self.global_head = Some(slot),
        }
        self.global_tail = Some(slot);

        // Link into per-domain FIFO tail and path-length bucket tail.
        if let Some(prev) = domain_prev
            && let Some(prev_node) = self.nodes[prev].as_mut()
        {
            prev_node.domain_next = Some(slot);
        }
        if let Some(prev) = path_prev
            && let Some(prev_node) = self.nodes[prev].as_mut()
        {
            prev_node.path_next = Some(slot);
        }

        let domain_bucket = self.by_domain.entry(domain_key).or_default();
        if domain_prev.is_none() {
            domain_bucket.fifo_head = Some(slot);
        }
        domain_bucket.fifo_tail = Some(slot);
        domain_bucket.count += 1;

        let path_bucket = domain_bucket
            .by_path_len
            .entry(Reverse(path_len))
            .or_default();
        if path_prev.is_none() {
            path_bucket.head = Some(slot);
        }
        path_bucket.tail = Some(slot);
        path_bucket.len += 1;

        self.by_key.insert(key, slot);
        self.total_cookies += 1;

        if let Some(exp) = expires_at_unix_secs {
            self.expiry_heap.push(Reverse((exp, slot, created_seq)));
            if self.expiry_heap.len() > self.max_cookies.saturating_mul(2).max(64) {
                self.compact_expiry_heap();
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
    now_unix_secs: i64,
    req_path: &'a str,
    current: Option<&'a StoredCookie>,
}

impl<'a> DomainCursor<'a> {
    fn new(
        nodes: &'a [Option<CookieNode>],
        domain_bucket: &'a DomainBucket,
        exact: bool,
        is_secure: bool,
        now_unix_secs: i64,
        req_path: &'a str,
    ) -> Option<Self> {
        let mut cursor = Self {
            nodes,
            buckets: domain_bucket.by_path_len.iter(),
            next_slot: None,
            exact,
            is_secure,
            now_unix_secs,
            req_path,
            current: None,
        };
        cursor.advance()?;
        Some(cursor)
    }

    fn advance(&mut self) -> Option<&'a StoredCookie> {
        loop {
            while let Some(slot) = self.next_slot {
                let Some(node) = self.nodes[slot].as_ref() else {
                    self.next_slot = None;
                    break;
                };
                self.next_slot = node.path_next;
                let cookie = &node.cookie;
                if !self.exact && cookie.host_only {
                    continue;
                }
                if cookie.secure && !self.is_secure {
                    continue;
                }
                if cookie.is_expired(self.now_unix_secs) {
                    continue;
                }
                if !path_matches(self.req_path, &cookie.path) {
                    continue;
                }
                self.current = Some(cookie);
                return Some(cookie);
            }
            let (_, path_bucket) = match self.buckets.next() {
                Some(entry) => entry,
                None => {
                    self.current = None;
                    return None;
                }
            };
            self.next_slot = path_bucket.head;
        }
    }
}

/// Thread-safe, domain-indexed in-memory RFC 6265 cookie jar.
///
/// Cookies are indexed by lowercase domain in a `HashMap`, so [`CookieStore::cookie_header_for_url`]
/// probes only the request host and its parent domain suffixes (O(1) per DNS label) without
/// scanning unrelated domains.
#[derive(Debug)]
pub struct MemoryCookieJar {
    inner: RwLock<CookieJarInner>,
}

impl Default for MemoryCookieJar {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryCookieJar {
    /// Creates an empty [`MemoryCookieJar`] with default capacity limits
    /// (`4096` total cookies, `128` per domain).
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_MAX_COOKIES, DEFAULT_MAX_COOKIES_PER_DOMAIN)
    }

    /// Creates an empty [`MemoryCookieJar`] with explicit global and per-domain capacity bounds.
    pub fn with_capacity(max_cookies: usize, max_cookies_per_domain: usize) -> Self {
        Self {
            inner: RwLock::new(CookieJarInner::new(max_cookies, max_cookies_per_domain)),
        }
    }

    /// Returns the total number of cookies currently stored (including any not yet pruned).
    pub fn len(&self) -> usize {
        read(&self.inner).total_cookies
    }

    /// Returns `true` if no cookies are stored.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Removes all stored cookies.
    pub fn clear(&self) {
        write(&self.inner).clear();
    }

    /// Stores response cookies using an explicit current Unix timestamp (seconds since epoch).
    pub fn store_response_cookies_at(
        &self,
        url: &Url,
        set_cookie_headers: &[String],
        now_unix_secs: i64,
    ) {
        if set_cookie_headers.is_empty() {
            return;
        }
        let Some(req_host) = normalized_request_host(url) else {
            return;
        };
        let req_path = url.path();

        let mut parsed = Vec::with_capacity(set_cookie_headers.len());
        for raw in set_cookie_headers {
            if let Some(cookie) = parse_set_cookie(raw, &req_host, req_path, now_unix_secs) {
                parsed.push(cookie);
            }
        }
        if parsed.is_empty() {
            return;
        }

        let mut guard = write(&self.inner);
        for cookie in parsed {
            guard.upsert_cookie(cookie, now_unix_secs);
        }
    }

    /// Formats matching cookies for `url` at an explicit Unix timestamp (seconds since epoch).
    pub fn cookie_header_for_url_at(&self, url: &Url, now_unix_secs: i64) -> Option<String> {
        let scheme = url.scheme();
        let is_secure = match scheme {
            "https" | "wss" => true,
            "http" | "ws" => false,
            _ => return None,
        };
        let req_host = normalized_request_host(url)?;
        let req_path = url.path();

        let guard = read(&self.inner);
        if guard.total_cookies == 0 {
            return None;
        }

        let mut cursors: Vec<DomainCursor<'_>> = Vec::new();
        let is_ip = is_ip_literal(&req_host);

        // Probe exact host first (matches both host_only and domain cookies), then each parent
        // domain suffix (O(1) HashMap lookup per DNS label, skipping unrelated domains).
        let mut probe = req_host.as_str();
        let mut exact = true;
        loop {
            if let Some(bucket) = guard.by_domain.get(probe)
                && let Some(cursor) = DomainCursor::new(
                    &guard.nodes,
                    bucket,
                    exact,
                    is_secure,
                    now_unix_secs,
                    req_path,
                )
            {
                cursors.push(cursor);
            }
            if is_ip {
                break;
            }
            let Some(dot) = probe.find('.') else {
                break;
            };
            probe = &probe[dot + 1..];
            // Never probe single-label TLDs (RFC 6265).
            if !probe.contains('.') {
                break;
            }
            exact = false;
        }

        if cursors.is_empty() {
            return None;
        }

        let mut out = String::new();
        let mut emitted = false;

        // Fast path: single matched domain — already pre-ordered by descending path.len(),
        // then ascending created_seq.
        if cursors.len() == 1 {
            let cursor = &mut cursors[0];
            while let Some(cookie) = cursor.current {
                if emitted {
                    out.push_str("; ");
                }
                out.push_str(&cookie.name);
                out.push('=');
                out.push_str(&cookie.value);
                emitted = true;
                cursor.advance();
            }
            return if emitted { Some(out) } else { None };
        }

        // General path: k-way merge across matched domain cursors in RFC 6265 Section 5.4 order
        // (longer path first, then earlier creation order) without sorting.
        while !cursors.is_empty() {
            let mut best_idx = 0usize;
            for idx in 1..cursors.len() {
                let best = cursors[best_idx].current.expect("active cursor has item");
                let cand = cursors[idx].current.expect("active cursor has item");
                let is_better = cand.path.len() > best.path.len()
                    || (cand.path.len() == best.path.len() && cand.created_seq < best.created_seq);
                if is_better {
                    best_idx = idx;
                }
            }
            let cookie = cursors[best_idx].current.expect("active cursor has item");
            if emitted {
                out.push_str("; ");
            }
            out.push_str(&cookie.name);
            out.push('=');
            out.push_str(&cookie.value);
            emitted = true;
            if cursors[best_idx].advance().is_none() {
                cursors.swap_remove(best_idx);
            }
        }

        if emitted { Some(out) } else { None }
    }

    /// Serializes all non-session, non-expired cookies in compact binary `postcard` format.
    pub fn to_postcard_bytes(&self) -> Result<Vec<u8>, postcard::Error> {
        self.to_postcard_bytes_at(now_unix_secs())
    }

    /// Serializes all non-session, non-expired cookies at `now_unix_secs` in `postcard` format.
    pub fn to_postcard_bytes_at(&self, now_unix_secs: i64) -> Result<Vec<u8>, postcard::Error> {
        let guard = read(&self.inner);
        let mut cookies = Vec::new();
        let mut cur = guard.global_head;
        while let Some(slot) = cur {
            let Some(node) = guard.nodes[slot].as_ref() else {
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

    /// Restores a [`MemoryCookieJar`] from a `postcard` snapshot, discarding any cookies that
    /// have expired by the current time.
    pub fn from_postcard_bytes(bytes: &[u8]) -> Result<Self, postcard::Error> {
        Self::from_postcard_bytes_at(bytes, now_unix_secs())
    }

    /// Restores a [`MemoryCookieJar`] from a `postcard` snapshot at `now_unix_secs`.
    pub fn from_postcard_bytes_at(
        bytes: &[u8],
        now_unix_secs: i64,
    ) -> Result<Self, postcard::Error> {
        let jar = Self::new();
        jar.load_postcard_bytes_at(bytes, now_unix_secs)?;
        Ok(jar)
    }

    /// Merges non-expired cookies from a `postcard` snapshot into this jar.
    pub fn load_postcard_bytes(&self, bytes: &[u8]) -> Result<(), postcard::Error> {
        self.load_postcard_bytes_at(bytes, now_unix_secs())
    }

    /// Merges non-expired cookies from a `postcard` snapshot into this jar at `now_unix_secs`.
    pub fn load_postcard_bytes_at(
        &self,
        bytes: &[u8],
        now_unix_secs: i64,
    ) -> Result<(), postcard::Error> {
        let snapshot: CookieJarSnapshot = crate::config::from_postcard_bytes(bytes)?;
        let mut guard = write(&self.inner);
        for mut cookie in snapshot.cookies {
            if cookie.expires_at_unix_secs.is_none() || cookie.is_expired(now_unix_secs) {
                continue;
            }
            if cookie.name.is_empty() || cookie.domain.is_empty() || !cookie.path.starts_with('/') {
                continue;
            }
            cookie.domain = cookie.domain.to_ascii_lowercase();
            guard.upsert_cookie(cookie, now_unix_secs);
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

/// Returns the current Unix timestamp in seconds (`0` on `wasm32` where `SystemTime::now` panics).
pub(crate) fn now_unix_secs() -> i64 {
    #[cfg(not(target_arch = "wasm32"))]
    {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    }
    #[cfg(target_arch = "wasm32")]
    {
        0
    }
}

fn normalized_request_host(url: &Url) -> Option<String> {
    let raw = url.host_str()?;
    let trimmed = raw.strip_suffix('.').unwrap_or(raw);
    if trimmed.is_empty() {
        return None;
    }
    Some(trimmed.to_ascii_lowercase())
}

fn is_ip_literal(host: &str) -> bool {
    let unbracketed = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    unbracketed.parse::<IpAddr>().is_ok()
}

/// Computes the RFC 6265 §5.1.4 default cookie path for a request URI path.
pub(crate) fn default_cookie_path(request_path: &str) -> String {
    if request_path.is_empty() || !request_path.starts_with('/') {
        return "/".to_owned();
    }
    match request_path.rfind('/') {
        Some(0) | None => "/".to_owned(),
        Some(idx) => request_path[..idx].to_owned(),
    }
}

/// Checks RFC 6265 §5.1.4 path-matching rules.
pub(crate) fn path_matches(request_path: &str, cookie_path: &str) -> bool {
    let req = if request_path.is_empty() {
        "/"
    } else {
        request_path
    };
    if req == cookie_path {
        return true;
    }
    if !req.starts_with(cookie_path) {
        return false;
    }
    cookie_path.ends_with('/') || req.as_bytes().get(cookie_path.len()) == Some(&b'/')
}

/// Checks RFC 6265 §5.1.3 domain-matching rules (both `host` and `domain` are lowercase,
/// without leading or trailing dots).
fn domain_matches(req_host: &str, attr_domain: &str) -> bool {
    if req_host == attr_domain {
        return true;
    }
    if is_ip_literal(req_host) {
        return false;
    }
    req_host.len() > attr_domain.len()
        && req_host.ends_with(attr_domain)
        && req_host.as_bytes()[req_host.len() - attr_domain.len() - 1] == b'.'
}

fn is_valid_cookie_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b > 0x20 && b < 0x7f && !matches!(b, b';' | b'=' | b','))
}

fn is_valid_cookie_value(value: &str) -> bool {
    value
        .bytes()
        .all(|b| (0x20..0x7f).contains(&b) || b >= 0x80)
        && !value.bytes().any(|b| matches!(b, b';' | b'\r' | b'\n'))
}

fn trim_ows(s: &str) -> &str {
    s.trim_matches(|c: char| c == ' ' || c == '\t')
}

/// Parses an HTTP `Expires` attribute value using `httpdate`, also handling hyphenated
/// 4-digit-year dates common in cookies (e.g. `Wed, 21-Oct-2035 07:28:00 GMT`).
fn parse_cookie_expires(raw: &str) -> Option<i64> {
    let trimmed = trim_ows(raw);
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(st) = httpdate::parse_http_date(trimmed) {
        return system_time_to_unix_secs(st);
    }
    // Normalize `DD-Mon-YYYY` to `DD Mon YYYY` without regex.
    let normalized = normalize_hyphenated_cookie_date(trimmed)?;
    let st = httpdate::parse_http_date(&normalized).ok()?;
    system_time_to_unix_secs(st)
}

fn normalize_hyphenated_cookie_date(s: &str) -> Option<String> {
    // Look for `, DD-Mon-YYYY ` pattern and replace the two hyphens with spaces.
    let comma = s.find(',')?;
    let after_comma = s[comma + 1..].trim_start();
    let (date_part, rest) = after_comma.split_once(' ')?;
    let mut dmy = date_part.split('-');
    let day = dmy.next()?;
    let mon = dmy.next()?;
    let year = dmy.next()?;
    if dmy.next().is_some() || year.len() != 4 {
        return None;
    }
    Some(format!("{}, {day} {mon} {year} {rest}", &s[..comma]))
}

fn system_time_to_unix_secs(st: std::time::SystemTime) -> Option<i64> {
    match st.duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_secs()).ok(),
        Err(e) => i64::try_from(e.duration().as_secs()).ok().map(|s| -s),
    }
}

/// Zero-regex byte-level RFC 6265 `Set-Cookie` header parser.
pub fn parse_set_cookie(
    header: &str,
    req_host: &str,
    req_path: &str,
    now_unix_secs: i64,
) -> Option<StoredCookie> {
    let mut segments = header.split(';');
    let name_value = segments.next()?;
    let (raw_name, raw_value) = name_value.split_once('=')?;
    let name = trim_ows(raw_name);
    let value = trim_ows(raw_value);

    if !is_valid_cookie_name(name) || !is_valid_cookie_value(value) {
        return None;
    }

    let mut domain_attr: Option<String> = None;
    let mut path_attr: Option<String> = None;
    let mut max_age: Option<i64> = None;
    let mut expires: Option<i64> = None;
    let mut secure = false;
    let mut http_only = false;
    let mut same_site: Option<SameSite> = None;

    for raw_attr in segments {
        let attr = trim_ows(raw_attr);
        if attr.is_empty() {
            continue;
        }
        let (attr_name, attr_val) = match attr.split_once('=') {
            Some((k, v)) => (trim_ows(k), trim_ows(v)),
            None => (attr, ""),
        };

        if attr_name.eq_ignore_ascii_case("max-age") {
            if let Some(delta) = parse_max_age(attr_val) {
                max_age = Some(delta);
            }
        } else if attr_name.eq_ignore_ascii_case("expires") {
            if let Some(ts) = parse_cookie_expires(attr_val) {
                expires = Some(ts);
            }
        } else if attr_name.eq_ignore_ascii_case("domain") {
            let stripped = attr_val.strip_prefix('.').unwrap_or(attr_val);
            let stripped = stripped.strip_suffix('.').unwrap_or(stripped);
            if !stripped.is_empty() {
                domain_attr = Some(stripped.to_ascii_lowercase());
            }
        } else if attr_name.eq_ignore_ascii_case("path") {
            if attr_val.starts_with('/') && !attr_val.bytes().any(|b| b < 0x20 || b == 0x7f) {
                path_attr = Some(attr_val.to_owned());
            }
        } else if attr_name.eq_ignore_ascii_case("secure") {
            secure = true;
        } else if attr_name.eq_ignore_ascii_case("httponly") {
            http_only = true;
        } else if attr_name.eq_ignore_ascii_case("samesite") {
            if attr_val.eq_ignore_ascii_case("strict") {
                same_site = Some(SameSite::Strict);
            } else if attr_val.eq_ignore_ascii_case("lax") {
                same_site = Some(SameSite::Lax);
            } else if attr_val.eq_ignore_ascii_case("none") {
                same_site = Some(SameSite::None);
            }
        }
    }

    let (domain, host_only) = match domain_attr {
        Some(attr_dom) => {
            // Reject IP literal Domain attributes and single-label top-level Domain attributes.
            if is_ip_literal(&attr_dom) || !attr_dom.contains('.') {
                return None;
            }
            if !domain_matches(req_host, &attr_dom) {
                return None;
            }
            (attr_dom, false)
        }
        None => (req_host.to_owned(), true),
    };

    let path = path_attr.unwrap_or_else(|| default_cookie_path(req_path));

    // RFC 6265 §5.3: Max-Age takes precedence over Expires.
    let expires_at_unix_secs = match max_age {
        Some(delta) if delta <= 0 => Some(i64::MIN),
        Some(delta) => Some(now_unix_secs.saturating_add(delta)),
        None => expires,
    };

    Some(StoredCookie {
        name: name.to_owned(),
        value: value.to_owned(),
        domain,
        host_only,
        path,
        secure,
        http_only,
        same_site,
        expires_at_unix_secs,
        created_seq: 0,
    })
}

fn parse_max_age(val: &str) -> Option<i64> {
    let bytes = val.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    let digits = if bytes[0] == b'-' {
        if bytes.len() == 1 {
            return None;
        }
        &bytes[1..]
    } else {
        bytes
    };
    if !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    val.parse::<i64>().ok().or_else(|| {
        if bytes[0] == b'-' {
            Some(i64::MIN)
        } else {
            Some(i64::MAX)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_suffix_boundary_and_host_only_matching() {
        let jar = MemoryCookieJar::new();
        let now = 1_700_000_000;

        let api_url = Url::parse("https://api.example.com/v1/items").unwrap();
        jar.store_response_cookies_at(
            &api_url,
            &[
                "host_tok=abc".to_owned(),
                "dom_tok=xyz; Domain=.example.com; Path=/".to_owned(),
                // Invalid domain attributes must be ignored:
                "bad_tld=1; Domain=com".to_owned(),
                "bad_cross=2; Domain=other.com".to_owned(),
                "bad_ip=3; Domain=127.0.0.1".to_owned(),
            ],
            now,
        );

        // Exact host receives both host_only and domain cookies (longer path first: /v1 before /).
        assert_eq!(
            jar.cookie_header_for_url_at(&api_url, now).as_deref(),
            Some("host_tok=abc; dom_tok=xyz")
        );

        // Sibling subdomain receives only the domain cookie.
        let sub_url = Url::parse("https://cdn.example.com/assets").unwrap();
        assert_eq!(
            jar.cookie_header_for_url_at(&sub_url, now).as_deref(),
            Some("dom_tok=xyz")
        );

        // Apex domain receives the domain cookie.
        let apex_url = Url::parse("https://example.com/").unwrap();
        assert_eq!(
            jar.cookie_header_for_url_at(&apex_url, now).as_deref(),
            Some("dom_tok=xyz")
        );

        // Suffix-collision host must NOT match `.example.com`.
        let evil_url = Url::parse("https://notexample.com/").unwrap();
        assert_eq!(jar.cookie_header_for_url_at(&evil_url, now), None);

        // Unrelated domain must NOT match.
        let other_url = Url::parse("https://other.com/").unwrap();
        assert_eq!(jar.cookie_header_for_url_at(&other_url, now), None);
    }

    #[test]
    fn path_matching_and_precedence() {
        let jar = MemoryCookieJar::new();
        let now = 1_700_000_000;
        let url = Url::parse("https://example.com/app/v1/users").unwrap();

        jar.store_response_cookies_at(
            &url,
            &[
                "root=1; Path=/".to_owned(),
                "app=2; Path=/app".to_owned(),
                "v1=3; Path=/app/v1".to_owned(),
            ],
            now,
        );

        assert_eq!(
            jar.cookie_header_for_url_at(&url, now).as_deref(),
            Some("v1=3; app=2; root=1")
        );
        // `/apple` must NOT match `Path=/app`.
        let apple = Url::parse("https://example.com/apple").unwrap();
        assert_eq!(
            jar.cookie_header_for_url_at(&apple, now).as_deref(),
            Some("root=1")
        );
    }

    #[test]
    fn secure_flag_max_age_and_expires_eviction() {
        let jar = MemoryCookieJar::new();
        let now = 1_700_000_000;
        let https_url = Url::parse("https://example.com/").unwrap();
        let http_url = Url::parse("http://example.com/").unwrap();

        jar.store_response_cookies_at(
            &https_url,
            &[
                "sec=1; Secure; Path=/".to_owned(),
                "plain=2; Max-Age=60; Path=/".to_owned(),
                "exp=3; Expires=Wed, 21 Oct 2015 07:28:00 GMT; Path=/".to_owned(),
            ],
            now,
        );

        // Expired cookie was never stored; Secure cookie hidden on http://.
        assert_eq!(
            jar.cookie_header_for_url_at(&https_url, now).as_deref(),
            Some("sec=1; plain=2")
        );
        assert_eq!(
            jar.cookie_header_for_url_at(&http_url, now).as_deref(),
            Some("plain=2")
        );

        // Max-Age=0 evicts immediately.
        jar.store_response_cookies_at(
            &https_url,
            &["plain=gone; Max-Age=0; Path=/".to_owned()],
            now,
        );
        assert_eq!(jar.cookie_header_for_url_at(&http_url, now), None);
        assert_eq!(
            jar.cookie_header_for_url_at(&https_url, now).as_deref(),
            Some("sec=1")
        );
    }

    #[test]
    fn capacity_bounds_evict_oldest_cookies() {
        let jar = MemoryCookieJar::with_capacity(3, 2);
        let now = 1_700_000_000;
        let a = Url::parse("https://a.example.com/").unwrap();
        let b = Url::parse("https://b.example.com/").unwrap();

        jar.store_response_cookies_at(
            &a,
            &["c1=1".to_owned(), "c2=2".to_owned(), "c3=3".to_owned()],
            now,
        );
        // Per-domain cap = 2 -> c1 evicted, c2 and c3 remain.
        assert_eq!(jar.len(), 2);
        assert_eq!(
            jar.cookie_header_for_url_at(&a, now).as_deref(),
            Some("c2=2; c3=3")
        );

        // Global cap = 3 -> adding two on b.example.com evicts oldest globally (c2).
        jar.store_response_cookies_at(&b, &["b1=1".to_owned(), "b2=2".to_owned()], now);
        assert_eq!(jar.len(), 3);
        assert_eq!(
            jar.cookie_header_for_url_at(&a, now).as_deref(),
            Some("c3=3")
        );
        assert_eq!(
            jar.cookie_header_for_url_at(&b, now).as_deref(),
            Some("b1=1; b2=2")
        );
    }

    #[test]
    fn postcard_snapshot_persists_only_non_session_non_expired_cookies() {
        let jar = MemoryCookieJar::new();
        let now = 1_700_000_000;
        let url = Url::parse("https://example.com/api").unwrap();

        jar.store_response_cookies_at(
            &url,
            &[
                "session_only=abc; Path=/".to_owned(),
                "persistent=xyz; Max-Age=3600; Path=/".to_owned(),
                "short_lived=soon; Max-Age=10; Path=/".to_owned(),
            ],
            now,
        );

        let snapshot = jar.to_postcard_bytes_at(now).unwrap();

        // Restoring at now + 5 keeps both persistent and short_lived, drops session_only.
        let restored = MemoryCookieJar::from_postcard_bytes_at(&snapshot, now + 5).unwrap();
        assert_eq!(
            restored.cookie_header_for_url_at(&url, now + 5).as_deref(),
            Some("persistent=xyz; short_lived=soon")
        );

        // Restoring at now + 20 drops short_lived as expired.
        let restored_later = MemoryCookieJar::from_postcard_bytes_at(&snapshot, now + 20).unwrap();
        assert_eq!(
            restored_later
                .cookie_header_for_url_at(&url, now + 20)
                .as_deref(),
            Some("persistent=xyz")
        );
    }

    #[test]
    fn slab_slot_reuse_and_exact_replacement_preserve_bounds() {
        let jar = MemoryCookieJar::with_capacity(4, 4);
        let now = 1_700_000_000;
        let url = Url::parse("https://example.com/app").unwrap();

        // Insert 4 cookies, then replace and evict repeatedly — slab length must stay bounded.
        for i in 0..20 {
            jar.store_response_cookies_at(&url, &[format!("k{}=v{i}; Path=/app", i % 4)], now);
        }
        assert_eq!(jar.len(), 4);
        let inner = read(&jar.inner);
        assert!(
            inner.nodes.len() <= 5,
            "expected slab slot reuse, got nodes.len() = {}",
            inner.nodes.len()
        );
        assert_eq!(inner.by_key.len(), 4);
        drop(inner);

        // Replacing k0 updates its value and moves its created_seq to the newest position.
        jar.store_response_cookies_at(&url, &["k0=updated; Path=/app".to_owned()], now);
        assert_eq!(jar.len(), 4);
        assert_eq!(
            jar.cookie_header_for_url_at(&url, now).as_deref(),
            Some("k1=v17; k2=v18; k3=v19; k0=updated")
        );
    }

    #[test]
    fn multi_subdomain_kway_merge_preserves_rfc6265_ordering() {
        let jar = MemoryCookieJar::new();
        let now = 1_700_000_000;
        let deep_url = Url::parse("https://v2.api.example.com/a/b/c").unwrap();

        // Interleave path lengths and creation sequences across 3 domain levels:
        // example.com, api.example.com, v2.api.example.com.
        jar.store_response_cookies_at(
            &deep_url,
            &[
                "apex_root=1; Domain=example.com; Path=/".to_owned(),
                "api_ab=2; Domain=api.example.com; Path=/a/b".to_owned(),
                "host_a=3; Path=/a".to_owned(),
                "apex_ab=4; Domain=example.com; Path=/a/b".to_owned(),
                "host_abc=5; Path=/a/b/c".to_owned(),
                "api_root=6; Domain=api.example.com; Path=/".to_owned(),
                "host_root=7; Path=/".to_owned(),
                // Non-matching sibling path of equal length must be filtered out:
                "other_ab=8; Domain=example.com; Path=/x/y".to_owned(),
            ],
            now,
        );

        // Expected RFC 6265 §5.4 order:
        // len 6 (/a/b/c): host_abc (seq 5)
        // len 4 (/a/b):   api_ab (seq 2), apex_ab (seq 4)
        // len 2 (/a):     host_a (seq 3)
        // len 1 (/):      apex_root (seq 1), api_root (seq 6), host_root (seq 7)
        assert_eq!(
            jar.cookie_header_for_url_at(&deep_url, now).as_deref(),
            Some("host_abc=5; api_ab=2; apex_ab=4; host_a=3; apex_root=1; api_root=6; host_root=7")
        );
    }

    #[test]
    fn expired_head_reclaimed_before_live_eviction_and_snapshot_fifo_order() {
        let jar = MemoryCookieJar::with_capacity(2, 2);
        let now = 1_700_000_000;
        let a = Url::parse("https://a.example.com/").unwrap();
        let b = Url::parse("https://b.example.com/").unwrap();

        jar.store_response_cookies_at(
            &a,
            &[
                "short=1; Max-Age=5; Path=/".to_owned(),
                "long=2; Max-Age=3600; Path=/".to_owned(),
            ],
            now,
        );
        assert_eq!(jar.len(), 2);

        // At now + 10, `short` is at the global & domain FIFO head and expired; inserting
        // on `b` reclaims `short` without evicting `long`.
        jar.store_response_cookies_at(&b, &["b1=3; Max-Age=3600; Path=/".to_owned()], now + 10);
        assert_eq!(jar.len(), 2);
        assert_eq!(
            jar.cookie_header_for_url_at(&a, now + 10).as_deref(),
            Some("long=2")
        );
        assert_eq!(
            jar.cookie_header_for_url_at(&b, now + 10).as_deref(),
            Some("b1=3")
        );

        // Snapshot emits cookies in global FIFO order without sorting, and load_postcard_bytes_at
        // enforces capacity via the unified upsert path.
        let bytes = jar.to_postcard_bytes_at(now + 10).unwrap();
        let small = MemoryCookieJar::with_capacity(1, 1);
        small.load_postcard_bytes_at(&bytes, now + 10).unwrap();
        assert_eq!(small.len(), 1);
        // `long` was inserted first, `b1` second -> global cap 1 keeps `b1`.
        assert_eq!(small.cookie_header_for_url_at(&a, now + 10), None);
        assert_eq!(
            small.cookie_header_for_url_at(&b, now + 10).as_deref(),
            Some("b1=3")
        );
    }

    #[test]
    fn expired_non_head_cookie_reclaimed_before_live_eviction() {
        // Global eviction: session cookie at global_head, long-lived second, short-lived third.
        let jar = MemoryCookieJar::with_capacity(3, 3);
        let now = 1_700_000_000;
        let a = Url::parse("https://a.example.com/").unwrap();
        let b = Url::parse("https://b.example.com/").unwrap();

        jar.store_response_cookies_at(
            &a,
            &[
                "sess=1; Path=/".to_owned(),
                "long=2; Max-Age=3600; Path=/".to_owned(),
                "short=3; Max-Age=5; Path=/".to_owned(),
            ],
            now,
        );
        assert_eq!(jar.len(), 3);

        // At now + 10, `sess` is at global_head (live), `long` is live, and `short` (tail) is expired.
        // Inserting on `b` must reclaim `short` from expiry_heap instead of evicting `sess`.
        jar.store_response_cookies_at(&b, &["b1=4; Max-Age=3600; Path=/".to_owned()], now + 10);
        assert_eq!(jar.len(), 3);
        assert_eq!(
            jar.cookie_header_for_url_at(&a, now + 10).as_deref(),
            Some("sess=1; long=2")
        );
        assert_eq!(
            jar.cookie_header_for_url_at(&b, now + 10).as_deref(),
            Some("b1=4")
        );

        // Per-domain eviction: session cookie at domain fifo_head, newer short-lived cookie expired.
        let domain_jar = MemoryCookieJar::with_capacity(10, 2);
        domain_jar.store_response_cookies_at(
            &a,
            &[
                "sess=1; Path=/".to_owned(),
                "ephemeral=2; Max-Age=5; Path=/".to_owned(),
            ],
            now,
        );
        domain_jar.store_response_cookies_at(
            &a,
            &["fresh=3; Max-Age=3600; Path=/".to_owned()],
            now + 10,
        );
        assert_eq!(domain_jar.len(), 2);
        assert_eq!(
            domain_jar.cookie_header_for_url_at(&a, now + 10).as_deref(),
            Some("sess=1; fresh=3")
        );
    }

    #[test]
    fn expiry_heap_skips_tombstones_and_compacts_under_repeated_overwrites() {
        let jar = MemoryCookieJar::with_capacity(4, 4);
        let now = 1_700_000_000;
        let url = Url::parse("https://example.com/").unwrap();

        // Insert a short-lived cookie and overwrite it with a long-lived one so a stale
        // tombstone `(now + 5, slot, old_seq)` remains in expiry_heap.
        jar.store_response_cookies_at(&url, &["k0=old; Max-Age=5; Path=/".to_owned()], now);
        jar.store_response_cookies_at(&url, &["k0=new; Max-Age=3600; Path=/".to_owned()], now);
        jar.store_response_cookies_at(
            &url,
            &[
                "k1=1; Max-Age=3600; Path=/".to_owned(),
                "k2=2; Max-Age=3600; Path=/".to_owned(),
                "k3=3; Max-Age=5; Path=/".to_owned(),
            ],
            now,
        );

        // At now + 10, the stale tombstone for `k0` is popped and skipped, while live expired
        // `k3` is reclaimed, keeping `k0=new`, `k1=1`, `k2=2`, and `k4=4`.
        jar.store_response_cookies_at(&url, &["k4=4; Max-Age=3600; Path=/".to_owned()], now + 10);
        assert_eq!(jar.len(), 4);
        assert_eq!(
            jar.cookie_header_for_url_at(&url, now + 10).as_deref(),
            Some("k0=new; k1=1; k2=2; k4=4")
        );

        // Repeatedly overwrite expiring cookies well past the compaction threshold (64)
        // and verify expiry_heap stays bounded.
        let threshold = 4usize.saturating_mul(2).max(64);
        for i in 0..200 {
            jar.store_response_cookies_at(
                &url,
                &[format!("k{}=v{i}; Max-Age=3600; Path=/", i % 4)],
                now + 10,
            );
            let inner = read(&jar.inner);
            assert!(
                inner.expiry_heap.len() <= threshold,
                "expiry_heap grew beyond compaction bound: {} > {}",
                inner.expiry_heap.len(),
                threshold
            );
        }
        assert_eq!(jar.len(), 4);
    }

    #[test]
    fn capacity_zero_and_one_edge_cases_and_clear_resets_expiry_heap() {
        let now = 1_700_000_000;
        let a = Url::parse("https://a.example.com/").unwrap();
        let b = Url::parse("https://b.example.com/").unwrap();

        // Capacity 0 (global or per-domain) stores nothing and keeps expiry_heap empty.
        for jar in [
            MemoryCookieJar::with_capacity(0, 4),
            MemoryCookieJar::with_capacity(4, 0),
        ] {
            jar.store_response_cookies_at(&a, &["k=1; Max-Age=60; Path=/".to_owned()], now);
            assert!(jar.is_empty());
            assert_eq!(jar.cookie_header_for_url_at(&a, now), None);
            let inner = read(&jar.inner);
            assert!(inner.expiry_heap.is_empty());
            assert!(inner.nodes.is_empty());
        }

        // Capacity 1 handles overwrite, live eviction, and clear().
        let jar1 = MemoryCookieJar::with_capacity(1, 1);
        jar1.store_response_cookies_at(&a, &["k1=1; Max-Age=60; Path=/".to_owned()], now);
        assert_eq!(jar1.len(), 1);
        assert_eq!(
            jar1.cookie_header_for_url_at(&a, now).as_deref(),
            Some("k1=1")
        );

        // Overwrite same key.
        jar1.store_response_cookies_at(&a, &["k1=2; Max-Age=120; Path=/".to_owned()], now);
        assert_eq!(jar1.len(), 1);
        assert_eq!(
            jar1.cookie_header_for_url_at(&a, now).as_deref(),
            Some("k1=2")
        );

        // Insert on another domain evicts k1.
        jar1.store_response_cookies_at(&b, &["k2=3; Max-Age=120; Path=/".to_owned()], now);
        assert_eq!(jar1.len(), 1);
        assert_eq!(jar1.cookie_header_for_url_at(&a, now), None);
        assert_eq!(
            jar1.cookie_header_for_url_at(&b, now).as_deref(),
            Some("k2=3")
        );

        // clear() resets all internal structures including expiry_heap.
        jar1.clear();
        assert!(jar1.is_empty());
        let inner = read(&jar1.inner);
        assert!(inner.nodes.is_empty());
        assert!(inner.free_slots.is_empty());
        assert!(inner.by_key.is_empty());
        assert!(inner.by_domain.is_empty());
        assert!(inner.global_head.is_none());
        assert!(inner.global_tail.is_none());
        assert!(inner.expiry_heap.is_empty());
        assert_eq!(inner.total_cookies, 0);
    }

    #[test]
    fn invalid_only_set_cookie_headers_do_not_modify_jar_or_acquire_write_lock() {
        let jar = MemoryCookieJar::new();
        let now = 1_700_000_000;
        let url = Url::parse("https://api.example.com/v1").unwrap();

        jar.store_response_cookies_at(&url, &["valid=1; Max-Age=60; Path=/".to_owned()], now);
        let seq_before = read(&jar.inner).next_seq;

        // Hold a read lock on the same thread; because invalid-only headers return before
        // acquiring the write lock, this call completes without blocking or modifying state.
        let _reader = read(&jar.inner);
        jar.store_response_cookies_at(
            &url,
            &[
                "not-a-cookie".to_owned(),
                "=missing_name".to_owned(),
                "bad_tld=1; Domain=com".to_owned(),
                "bad_cross=2; Domain=other.com".to_owned(),
                "bad_ip=3; Domain=127.0.0.1".to_owned(),
            ],
            now,
        );
        assert_eq!(_reader.total_cookies, 1);
        assert_eq!(_reader.next_seq, seq_before);
        drop(_reader);

        assert_eq!(jar.len(), 1);
        assert_eq!(
            jar.cookie_header_for_url_at(&url, now).as_deref(),
            Some("valid=1")
        );
    }
}

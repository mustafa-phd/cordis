use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap, HashMap};
use std::sync::RwLock;

use cordis_core::lock::{read, write};
use url::Url;

use super::parse::{
    has_valid_cookie_prefix, is_ip_literal, is_valid_cookie_name, is_valid_cookie_path,
    is_valid_cookie_value, normalize_snapshot_domain, normalized_request_host, now_unix_secs,
    parse_set_cookie_for_origin, path_matches,
};
use super::types::{
    CookieJarSnapshot, CookieStore, DEFAULT_MAX_COOKIES, DEFAULT_MAX_COOKIES_PER_DOMAIN,
    StoredCookie,
};

#[derive(Debug)]
pub(super) struct CookieNode {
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
    pub(super) len: usize,
}

#[derive(Debug, Default)]
pub(super) struct DomainBucket {
    fifo_head: Option<usize>,
    fifo_tail: Option<usize>,
    count: usize,
    /// Pre-sorted by descending `path.len()`; each bucket's intrusive list is ordered by
    /// ascending `created_seq`.
    by_path_len: BTreeMap<Reverse<usize>, PathLengthBucket>,
}

#[derive(Debug)]
pub(super) struct CookieJarInner {
    /// Arena slab storing live cookies; freed indices are recycled via `free_slots`.
    pub(super) nodes: Vec<Option<CookieNode>>,
    pub(super) free_slots: Vec<usize>,
    /// Exact `(domain, path, name)` key index for O(1) duplicate replacement and deletion.
    pub(super) by_key: HashMap<(String, String, String), usize>,
    /// Keyed by lowercase domain (no leading/trailing dot) for O(1) lookup per DNS label.
    pub(super) by_domain: HashMap<String, DomainBucket>,
    /// Global intrusive FIFO list ordered by ascending `created_seq`.
    pub(super) global_head: Option<usize>,
    pub(super) global_tail: Option<usize>,
    /// Compact global expiry min-heap storing `(expires_at_unix_secs, slot_idx, created_seq)`.
    pub(super) expiry_heap: BinaryHeap<Reverse<(i64, usize, u64)>>,
    pub(super) total_cookies: usize,
    max_cookies: usize,
    max_cookies_per_domain: usize,
    pub(super) next_seq: u64,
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
    fn upsert_cookie(
        &mut self,
        mut cookie: StoredCookie,
        now_unix_secs: i64,
        is_secure_origin: bool,
    ) {
        let key = (
            cookie.domain.clone(),
            cookie.path.clone(),
            cookie.name.clone(),
        );
        if let Some(&existing_slot) = self.by_key.get(&key) {
            if let Some(existing) = self.nodes[existing_slot].as_ref()
                && existing.cookie.secure
                && !is_secure_origin
            {
                return;
            }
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
    pub(super) inner: RwLock<CookieJarInner>,
}

impl Default for MemoryCookieJar {
    fn default() -> Self {
        Self::new()
    }
}

/// Internal structural statistics for testing [`MemoryCookieJar`] invariants.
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
    /// Creates an empty [`MemoryCookieJar`] with default capacity limits
    /// (`4096` total cookies, `128` per domain).
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_MAX_COOKIES, DEFAULT_MAX_COOKIES_PER_DOMAIN)
    }

    #[doc(hidden)]
    pub fn debug_stats(&self) -> CookieJarDebugStats {
        let inner = read(&self.inner);
        CookieJarDebugStats {
            nodes_len: inner.nodes.len(),
            free_slots_is_empty: inner.free_slots.is_empty(),
            by_key_len: inner.by_key.len(),
            by_domain_is_empty: inner.by_domain.is_empty(),
            global_head_is_none: inner.global_head.is_none(),
            global_tail_is_none: inner.global_tail.is_none(),
            expiry_heap_len: inner.expiry_heap.len(),
            total_cookies: inner.total_cookies,
            next_seq: inner.next_seq,
        }
    }

    #[doc(hidden)]
    pub fn with_read_lock<R>(&self, f: impl FnOnce(CookieJarDebugStats) -> R) -> R {
        let inner = read(&self.inner);
        let stats = CookieJarDebugStats {
            nodes_len: inner.nodes.len(),
            free_slots_is_empty: inner.free_slots.is_empty(),
            by_key_len: inner.by_key.len(),
            by_domain_is_empty: inner.by_domain.is_empty(),
            global_head_is_none: inner.global_head.is_none(),
            global_tail_is_none: inner.global_tail.is_none(),
            expiry_heap_len: inner.expiry_heap.len(),
            total_cookies: inner.total_cookies,
            next_seq: inner.next_seq,
        };
        let res = f(stats);
        drop(inner);
        res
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
        let is_secure_origin = match url.scheme() {
            "https" | "wss" => true,
            "http" | "ws" => false,
            _ => return,
        };
        let Some(req_host) = normalized_request_host(url) else {
            return;
        };
        let req_path = url.path();

        let mut parsed = Vec::with_capacity(set_cookie_headers.len());
        for raw in set_cookie_headers {
            if let Some(cookie) = parse_set_cookie_for_origin(
                raw,
                &req_host,
                req_path,
                now_unix_secs,
                is_secure_origin,
            ) {
                parsed.push(cookie);
            }
        }
        if parsed.is_empty() {
            return;
        }

        let mut guard = write(&self.inner);
        for cookie in parsed {
            guard.upsert_cookie(cookie, now_unix_secs, is_secure_origin);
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
            if !is_valid_cookie_name(&cookie.name)
                || !is_valid_cookie_value(&cookie.value)
                || !is_valid_cookie_path(&cookie.path)
            {
                continue;
            }
            let Some(normalized_domain) =
                normalize_snapshot_domain(&cookie.domain, cookie.host_only)
            else {
                continue;
            };
            if !has_valid_cookie_prefix(
                &cookie.name,
                cookie.secure,
                cookie.secure,
                cookie.host_only,
                &cookie.path,
            ) {
                continue;
            }
            cookie.domain = normalized_domain;
            let allow_secure_replace = cookie.secure;
            guard.upsert_cookie(cookie, now_unix_secs, allow_secure_replace);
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

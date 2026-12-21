//! RFC 6265 cookie storage (`CookieStore` trait), zero-regex `Set-Cookie` parsing,
//! domain-indexed [`MemoryCookieJar`], and `postcard` snapshot persistence.

use std::collections::HashMap;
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
struct CookieJarInner {
    /// Keyed by lowercase domain (no leading/trailing dot) for O(1) lookup per DNS label.
    by_domain: HashMap<String, Vec<StoredCookie>>,
    total_cookies: usize,
    max_cookies: usize,
    max_cookies_per_domain: usize,
    next_seq: u64,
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
            inner: RwLock::new(CookieJarInner {
                by_domain: HashMap::new(),
                total_cookies: 0,
                max_cookies,
                max_cookies_per_domain,
                next_seq: 1,
            }),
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
        let mut guard = write(&self.inner);
        guard.by_domain.clear();
        guard.total_cookies = 0;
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

        let mut guard = write(&self.inner);
        for raw in set_cookie_headers {
            let Some(mut cookie) = parse_set_cookie(raw, &req_host, req_path, now_unix_secs) else {
                continue;
            };
            let expired = cookie.is_expired(now_unix_secs);
            let domain_key = cookie.domain.clone();

            // Remove existing cookie with same (domain, path, name), and prune expired entries
            // in this domain bucket.
            let mut removed_count = 0usize;
            if let Some(bucket) = guard.by_domain.get_mut(&domain_key) {
                let before = bucket.len();
                bucket.retain(|c| {
                    if c.is_expired(now_unix_secs) {
                        return false;
                    }
                    !(c.name == cookie.name && c.path == cookie.path)
                });
                removed_count = before - bucket.len();
                if bucket.is_empty() {
                    guard.by_domain.remove(&domain_key);
                }
            }
            guard.total_cookies = guard.total_cookies.saturating_sub(removed_count);

            // Expired / Max-Age<=0 cookies only evict any existing matching cookie.
            if expired || guard.max_cookies == 0 || guard.max_cookies_per_domain == 0 {
                continue;
            }

            cookie.created_seq = guard.next_seq;
            guard.next_seq = guard.next_seq.wrapping_add(1);

            // Enforce per-domain capacity bound before inserting.
            let max_per_domain = guard.max_cookies_per_domain;
            let mut evicted = 0usize;
            if let Some(bucket) = guard.by_domain.get_mut(&domain_key) {
                while bucket.len() >= max_per_domain {
                    if let Some((oldest_idx, _)) =
                        bucket.iter().enumerate().min_by_key(|(_, c)| c.created_seq)
                    {
                        bucket.remove(oldest_idx);
                        evicted += 1;
                    } else {
                        break;
                    }
                }
            }
            guard.total_cookies = guard.total_cookies.saturating_sub(evicted);

            // Enforce global capacity bound before inserting.
            while guard.total_cookies >= guard.max_cookies {
                if !evict_oldest_cookie(&mut guard, now_unix_secs) {
                    break;
                }
            }

            guard.by_domain.entry(domain_key).or_default().push(cookie);
            guard.total_cookies += 1;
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

        let mut matched: Vec<(&str, &str, usize, u64)> = Vec::new();
        let is_ip = is_ip_literal(&req_host);

        // Probe exact host first (matches both host_only and domain cookies), then each parent
        // domain suffix (O(1) HashMap lookup per DNS label, skipping unrelated domains).
        let mut probe = req_host.as_str();
        let mut exact = true;
        loop {
            if let Some(bucket) = guard.by_domain.get(probe) {
                for cookie in bucket {
                    if !exact && cookie.host_only {
                        continue;
                    }
                    if cookie.secure && !is_secure {
                        continue;
                    }
                    if cookie.is_expired(now_unix_secs) {
                        continue;
                    }
                    if !path_matches(req_path, &cookie.path) {
                        continue;
                    }
                    matched.push((
                        cookie.name.as_str(),
                        cookie.value.as_str(),
                        cookie.path.len(),
                        cookie.created_seq,
                    ));
                }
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

        if matched.is_empty() {
            return None;
        }

        // RFC 6265 Section 5.4: longer path first, then earlier creation order.
        matched.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.3.cmp(&b.3)));

        let mut out = String::new();
        for (i, (name, value, _, _)) in matched.iter().enumerate() {
            if i > 0 {
                out.push_str("; ");
            }
            out.push_str(name);
            out.push('=');
            out.push_str(value);
        }
        Some(out)
    }

    /// Serializes all non-session, non-expired cookies in compact binary `postcard` format.
    pub fn to_postcard_bytes(&self) -> Result<Vec<u8>, postcard::Error> {
        self.to_postcard_bytes_at(now_unix_secs())
    }

    /// Serializes all non-session, non-expired cookies at `now_unix_secs` in `postcard` format.
    pub fn to_postcard_bytes_at(&self, now_unix_secs: i64) -> Result<Vec<u8>, postcard::Error> {
        let guard = read(&self.inner);
        let mut cookies = Vec::new();
        for bucket in guard.by_domain.values() {
            for cookie in bucket {
                if cookie.expires_at_unix_secs.is_some() && !cookie.is_expired(now_unix_secs) {
                    cookies.push(cookie.clone());
                }
            }
        }
        cookies.sort_by_key(|c| c.created_seq);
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
            let domain_key = cookie.domain.clone();

            let mut removed = 0usize;
            if let Some(bucket) = guard.by_domain.get_mut(&domain_key) {
                let before = bucket.len();
                bucket.retain(|c| !(c.name == cookie.name && c.path == cookie.path));
                removed = before - bucket.len();
            }
            guard.total_cookies = guard.total_cookies.saturating_sub(removed);

            if guard.max_cookies == 0 || guard.max_cookies_per_domain == 0 {
                continue;
            }

            cookie.created_seq = guard.next_seq;
            guard.next_seq = guard.next_seq.wrapping_add(1);

            let max_per_domain = guard.max_cookies_per_domain;
            let mut evicted = 0usize;
            if let Some(bucket) = guard.by_domain.get_mut(&domain_key) {
                while bucket.len() >= max_per_domain {
                    if let Some((oldest_idx, _)) =
                        bucket.iter().enumerate().min_by_key(|(_, c)| c.created_seq)
                    {
                        bucket.remove(oldest_idx);
                        evicted += 1;
                    } else {
                        break;
                    }
                }
            }
            guard.total_cookies = guard.total_cookies.saturating_sub(evicted);

            while guard.total_cookies >= guard.max_cookies {
                if !evict_oldest_cookie(&mut guard, now_unix_secs) {
                    break;
                }
            }

            guard.by_domain.entry(domain_key).or_default().push(cookie);
            guard.total_cookies += 1;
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

fn evict_oldest_cookie(guard: &mut CookieJarInner, now_unix_secs: i64) -> bool {
    // First try purging any expired cookies across buckets.
    let mut purged = 0usize;
    guard.by_domain.retain(|_, bucket| {
        let before = bucket.len();
        bucket.retain(|c| !c.is_expired(now_unix_secs));
        purged += before - bucket.len();
        !bucket.is_empty()
    });
    if purged > 0 {
        guard.total_cookies = guard.total_cookies.saturating_sub(purged);
        return true;
    }

    // Otherwise evict the single cookie with the smallest `created_seq`.
    let mut oldest: Option<(String, usize, u64)> = None;
    for (domain, bucket) in &guard.by_domain {
        for (idx, c) in bucket.iter().enumerate() {
            let replace = match &oldest {
                None => true,
                Some((_, _, best_seq)) => c.created_seq < *best_seq,
            };
            if replace {
                oldest = Some((domain.clone(), idx, c.created_seq));
            }
        }
    }
    let Some((domain, idx, _)) = oldest else {
        return false;
    };
    if let Some(bucket) = guard.by_domain.get_mut(&domain) {
        bucket.remove(idx);
        if bucket.is_empty() {
            guard.by_domain.remove(&domain);
        }
        guard.total_cookies = guard.total_cookies.saturating_sub(1);
        return true;
    }
    false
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
}

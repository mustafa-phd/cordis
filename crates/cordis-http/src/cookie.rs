//! RFC 6265 cookie jar (HashMap-backed, O(1) lookup, `httpdate` for `Expires`).

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use url::Url;

use crate::types::HttpError;

macro_rules! fns { ($($it:item)*) => { $($it)* }; }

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
    pub creation_order: u64,
    pub last_access_order: u64,
}
impl StoredCookie {
    fns! {
        fn is_expired(&self, now: i64) -> bool { self.expires_at_unix_secs.is_some_and(|e| e <= now) }
        fn matches(&self, host: &str, path: &str, https: bool) -> bool {
            (!self.secure || https) && if self.host_only { host == self.domain } else { domain_matches(host, &self.domain) }
                && (path == self.path || path.strip_prefix(&self.path).is_some_and(|r| self.path.ends_with('/') || r.starts_with('/')))
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CookieJarSnapshot {
    #[serde(default = "snap_v1")]
    pub version: u32,
    pub cookies: Vec<StoredCookie>,
}
fns! {
    fn snap_v1() -> u32 { 1 }
    fn now_secs() -> i64 { SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64) }
    fn default_path(p: &str) -> String { if !p.starts_with('/') { return "/".into(); } match p.rfind('/') { Some(0) | None => "/".into(), Some(i) => p[..i].to_owned() } }
    fn domain_matches(host: &str, dom: &str) -> bool { host == dom || (host.parse::<IpAddr>().is_err() && host.len() > dom.len() && host.ends_with(dom) && host.as_bytes()[host.len() - dom.len() - 1] == b'.') }
}

pub fn parse_set_cookie(header: &str, url: &Url, now: i64) -> Option<StoredCookie> {
    let scheme = url.scheme().to_ascii_lowercase();
    if !matches!(scheme.as_str(), "http" | "https" | "ws" | "wss") {
        return None;
    }
    let host = url.host_str()?.trim_end_matches('.').to_ascii_lowercase();
    let https = matches!(scheme.as_str(), "https" | "wss");
    let mut parts = header.split(';');
    let (rn, rv) = parts.next()?.split_once('=')?;
    let name = rn.trim();
    if name.is_empty() || name.bytes().any(|b| b <= 0x20 || b == 0x7F) {
        return None;
    }
    let (mut domain, mut host_only, mut path) = (host.clone(), true, default_path(url.path()));
    let (mut secure, mut http_only, mut same_site, mut max_age, mut expires) =
        (false, false, None, None, None);
    for attr in parts.map(str::trim).filter(|a| !a.is_empty()) {
        let (k, v) = attr
            .split_once('=')
            .map_or((attr, ""), |(k, v)| (k.trim(), v.trim()));
        match k.to_ascii_lowercase().as_str() {
            "domain" => {
                let d = v.trim_start_matches('.').to_ascii_lowercase();
                if d.is_empty() || !d.contains('.') || !domain_matches(&host, &d) {
                    return None;
                }
                (domain, host_only) = (d, false);
            }
            "path" => {
                path = if v.starts_with('/') {
                    v.to_owned()
                } else {
                    default_path(url.path())
                }
            }
            "secure" => secure = true,
            "httponly" => http_only = true,
            "samesite" => {
                same_site = match v.to_ascii_lowercase().as_str() {
                    "strict" => Some(SameSite::Strict),
                    "lax" => Some(SameSite::Lax),
                    "none" => Some(SameSite::None),
                    _ => None,
                }
            }
            "max-age" => {
                if let Ok(s) = v.parse::<i64>() {
                    max_age = Some(if s <= 0 {
                        i64::MIN / 2
                    } else {
                        now.saturating_add(s)
                    });
                }
            }
            "expires" => {
                if let Ok(st) = httpdate::parse_http_date(v) {
                    expires =
                        Some(st.duration_since(UNIX_EPOCH).map_or_else(
                            |e| -(e.duration().as_secs() as i64),
                            |d| d.as_secs() as i64,
                        ));
                }
            }
            _ => {}
        }
    }
    if secure && !https {
        return None;
    }
    let name_lower = name.to_ascii_lowercase();
    if (name_lower.starts_with("__secure-") && (!secure || !https))
        || (name_lower.starts_with("__host-") && (!secure || !https || !host_only || path != "/"))
    {
        return None;
    }
    Some(StoredCookie {
        name: name.to_owned(),
        value: rv.trim().to_owned(),
        domain,
        host_only,
        path,
        secure,
        http_only,
        same_site,
        expires_at_unix_secs: max_age.or(expires),
        creation_order: 0,
        last_access_order: 0,
    })
}

type CookieKey = (String, String, String);
struct JarInner {
    cookies: HashMap<CookieKey, StoredCookie>,
    seq: u64,
    max_cookies: usize,
    max_per_domain: usize,
}

impl JarInner {
    fns! {
        fn next_seq(&mut self) -> u64 { self.seq = self.seq.wrapping_add(1); self.seq }
        fn evict(&mut self, mut keys: Vec<(u64, CookieKey)>, limit: usize) { if limit == 0 || keys.len() <= limit { return; } let excess = keys.len() - limit; keys.sort_by_key(|(o, _)| *o); for (_, k) in keys.into_iter().take(excess) { self.cookies.remove(&k); } }
    }
    fn insert(&mut self, mut c: StoredCookie, now: i64, secure_origin: bool) {
        let key = (c.domain.clone(), c.path.clone(), c.name.clone());
        if !secure_origin && self.cookies.get(&key).is_some_and(|e| e.secure) {
            return;
        }
        if c.is_expired(now) {
            self.cookies.remove(&key);
            return;
        }
        let seq = self.next_seq();
        c.last_access_order = seq;
        c.creation_order = self.cookies.get(&key).map_or(seq, |e| e.creation_order);
        let dom = c.domain.clone();
        self.cookies.insert(key, c);
        self.cookies.retain(|_, v| !v.is_expired(now));
        let dk = self
            .cookies
            .iter()
            .filter(|(_, v)| v.domain == dom)
            .map(|(k, v)| (v.last_access_order, k.clone()))
            .collect();
        self.evict(dk, self.max_per_domain);
        let all = self
            .cookies
            .iter()
            .map(|(k, v)| (v.last_access_order, k.clone()))
            .collect();
        self.evict(all, self.max_cookies);
    }
    fn cookie_header(&mut self, url: &Url, now: i64) -> Option<String> {
        let host = url.host_str()?.trim_end_matches('.').to_ascii_lowercase();
        let (path, https) = (url.path(), url.scheme().eq_ignore_ascii_case("https"));
        let mut matched: Vec<_> = self
            .cookies
            .iter()
            .filter(|(_, c)| !c.is_expired(now) && c.matches(&host, path, https))
            .map(|(k, c)| (c.path.len(), c.creation_order, k.clone()))
            .collect();
        if matched.is_empty() {
            return None;
        }
        matched.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        let mut out = String::new();
        for (_, _, key) in matched {
            let seq = self.next_seq();
            if let Some(c) = self.cookies.get_mut(&key) {
                c.last_access_order = seq;
                if !out.is_empty() {
                    out.push_str("; ");
                }
                out.push_str(&c.name);
                out.push('=');
                out.push_str(&c.value);
            }
        }
        Some(out)
    }
}

pub struct MemoryCookieJar {
    inner: Mutex<JarInner>,
}
impl Default for MemoryCookieJar {
    fn default() -> Self {
        Self::new()
    }
}
impl MemoryCookieJar {
    fns! {
        pub fn new() -> Self { Self::with_limits(DEFAULT_MAX_COOKIES, DEFAULT_MAX_COOKIES_PER_DOMAIN) }
        pub fn with_limits(max_cookies: usize, max_per_domain: usize) -> Self { Self { inner: Mutex::new(JarInner { cookies: HashMap::new(), seq: 0, max_cookies, max_per_domain }) } }
        pub fn len(&self) -> usize { self.inner.lock().map_or(0, |g| g.cookies.len()) }
        pub fn is_empty(&self) -> bool { self.len() == 0 }
        pub fn clear(&self) { if let Ok(mut g) = self.inner.lock() { g.cookies.clear(); } }
        pub fn store_response_cookies_at(&self, url: &Url, headers: &[String], now: i64) { let sec = url.scheme().eq_ignore_ascii_case("https") || url.scheme().eq_ignore_ascii_case("wss"); if let Ok(mut g) = self.inner.lock() { for h in headers { if let Some(c) = parse_set_cookie(h, url, now) { g.insert(c, now, sec); } } } }
        pub fn cookie_header_for_url_at(&self, url: &Url, now: i64) -> Option<String> { self.inner.lock().ok().and_then(|mut g| g.cookie_header(url, now)) }
        pub fn snapshot(&self) -> CookieJarSnapshot { let now = now_secs(); let mut cookies: Vec<_> = self.inner.lock().map_or_default(|g| g.cookies.values().filter(|c| c.expires_at_unix_secs.is_some() && !c.is_expired(now)).cloned().collect()); cookies.sort_by_key(|c| c.creation_order); CookieJarSnapshot { version: 1, cookies } }
        pub fn to_postcard_bytes(&self) -> Result<Vec<u8>, HttpError> { crate::config::to_postcard_bytes(&self.snapshot()) }
        pub fn from_postcard_bytes(bytes: &[u8]) -> Result<Self, HttpError> {
            let snap: CookieJarSnapshot = crate::config::from_postcard_bytes(bytes)?;
            let (jar, now) = (Self::new(), now_secs());
            if let Ok(mut g) = jar.inner.lock() {
                for c in snap.cookies.into_iter().filter(|c| !c.is_expired(now)) {
                    g.seq = g.seq.max(c.creation_order).max(c.last_access_order);
                    g.cookies.insert((c.domain.clone(), c.path.clone(), c.name.clone()), c);
                }
            }
            Ok(jar)
        }
    }
}
fns! {
    impl CookieStore for MemoryCookieJar {
        fn store_response_cookies(&self, url: &Url, hdrs: &[String]) { self.store_response_cookies_at(url, hdrs, now_secs()); }
        fn cookie_header_for_url(&self, url: &Url) -> Option<String> { self.cookie_header_for_url_at(url, now_secs()) }
    }
}

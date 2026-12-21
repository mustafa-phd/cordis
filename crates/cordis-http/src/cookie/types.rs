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
    pub(super) fn is_expired(&self, now_unix_secs: i64) -> bool {
        self.expires_at_unix_secs
            .is_some_and(|exp| exp <= now_unix_secs)
    }
}

/// `postcard`-serializable snapshot of persistent (non-session) cookies in a [`MemoryCookieJar`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct CookieJarSnapshot {
    pub(super) cookies: Vec<StoredCookie>,
}

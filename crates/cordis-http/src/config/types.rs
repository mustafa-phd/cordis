use std::fmt;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use url::Url;

use crate::cookie::CookieStore;
use crate::error::HttpError;
use crate::tls::HttpTlsConfig;

use super::headers::{HeaderPatch, merge_headers};
use super::url_proxy::{CompiledNoProxy, bypass_proxy, compile_no_proxy};

/// Default maximum buffered response body size in bytes (16 MiB) for `bytes`/`text`/`json`/`json_bytes`.
pub const DEFAULT_MAX_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Default maximum buffered SSE line/event size in bytes (1 MiB) for `event_stream`.
pub const DEFAULT_MAX_SSE_EVENT_BYTES: usize = 1024 * 1024;

/// Default maximum decompressed-to-compressed expansion ratio (100x) enforced by streaming
/// response decompression to guard against zip bombs.
pub const DEFAULT_MAX_DECOMPRESSION_RATIO: usize = 100;

/// Serializes any internal Cordis HTTP type to compact binary `postcard` bytes.
pub fn to_postcard_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, postcard::Error> {
    cordis_core::encode_postcard(value)
}

/// Deserializes any internal Cordis HTTP type from binary `postcard` bytes.
pub fn from_postcard_bytes<T: for<'de> Deserialize<'de>>(
    bytes: &[u8],
) -> Result<T, postcard::Error> {
    cordis_core::decode_postcard_lenient(bytes)
}

/// Opt-in retry policy for transient HTTP failures, timeouts, and retryable status codes.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RetryConfig {
    /// Maximum number of retry attempts after the initial request (0 disables retries).
    pub max_retries: Option<u32>,
    /// Initial backoff delay in milliseconds before the first retry (default `200`).
    pub delay: Option<u64>,
    /// Maximum backoff delay in milliseconds (also caps `Retry-After` waits, default `10_000`).
    pub max_delay: Option<u64>,
    /// Exponential backoff multiplier applied per retry attempt (default `2.0`).
    pub backoff_factor: Option<f64>,
    /// Whether to apply decorrelated jitter to retry backoff delays (default `true`).
    pub jitter: Option<bool>,
    /// HTTP methods eligible for automatic retry (default `GET, HEAD, OPTIONS, PUT, DELETE`).
    pub methods: Option<Vec<String>>,
    /// HTTP status codes eligible for automatic retry (default `408, 429, 500, 502, 503, 504`).
    pub status_codes: Option<Vec<u16>>,
}

impl RetryConfig {
    /// Merges `override_cfg` over `self`, preserving unset fields from `self`.
    pub fn merge(&self, override_cfg: &RetryConfig) -> RetryConfig {
        RetryConfig {
            max_retries: override_cfg.max_retries.or(self.max_retries),
            delay: override_cfg.delay.or(self.delay),
            max_delay: override_cfg.max_delay.or(self.max_delay),
            backoff_factor: override_cfg.backoff_factor.or(self.backoff_factor),
            jitter: override_cfg.jitter.or(self.jitter),
            methods: override_cfg
                .methods
                .clone()
                .or_else(|| self.methods.clone()),
            status_codes: override_cfg
                .status_codes
                .clone()
                .or_else(|| self.status_codes.clone()),
        }
    }
}

/// Redirect handling mode for outgoing HTTP requests.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RedirectMode {
    #[default]
    Follow,
    Manual,
    Error,
}

/// Cached precompiled `no_proxy` matcher paired with the rule snapshot it was compiled from.
#[doc(hidden)]
#[derive(Debug, Clone)]
pub struct CachedNoProxy {
    source: Vec<String>,
    compiled: Arc<CompiledNoProxy>,
}

impl CachedNoProxy {
    fn compile(entries: &[String]) -> Self {
        Self {
            source: entries.to_vec(),
            compiled: Arc::new(compile_no_proxy(entries)),
        }
    }

    #[inline]
    fn matches_source(&self, entries: &[String]) -> bool {
        self.source.as_slice() == entries
    }

    #[inline]
    fn compiled(&self) -> &Arc<CompiledNoProxy> {
        &self.compiled
    }
}

/// Shared HTTP client configuration and `std:http` intercept metadata.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct HttpConfig {
    /// Base URL against which relative request URLs are resolved.
    pub base_url: Option<String>,
    /// Default request headers merged into outgoing requests.
    pub headers: HeaderPatch,
    /// Overall request-start timeout in milliseconds before aborting with `HttpError(Timeout)`.
    pub timeout: Option<u64>,
    /// TCP/proxy connection handshake timeout in milliseconds (`Some(0)` disables).
    pub connect_timeout: Option<u64>,
    /// Response headers timeout in milliseconds (`Some(0)` disables).
    pub headers_timeout: Option<u64>,
    /// Idle response body read timeout per chunk in milliseconds (`None` or `Some(0)` disables).
    pub body_timeout: Option<u64>,
    /// Default redirect handling mode (`follow`, `manual`, `error`).
    pub redirect: Option<RedirectMode>,
    /// Maximum number of redirect hops when following redirects (defaults to `20`).
    pub max_redirects: Option<usize>,
    /// Maximum buffered response body size in bytes (`None` defaults to 16 MiB, `Some(0)` disables).
    pub max_body_bytes: Option<usize>,
    /// Maximum buffered SSE line/event size in bytes (`None` defaults to 1 MiB, `Some(0)` disables).
    pub max_sse_event_bytes: Option<usize>,
    /// Automatically negotiate `Accept-Encoding: gzip, deflate, br` and transparently decompress
    /// responses (`None` defaults to `true`, `Some(false)` disables).
    pub auto_decompress: Option<bool>,
    /// Maximum allowed decompressed-to-compressed byte ratio (`None` defaults to
    /// [`DEFAULT_MAX_DECOMPRESSION_RATIO`], `Some(0)` disables).
    pub max_decompression_ratio: Option<usize>,
    /// Keep-alive hint for outgoing requests.
    pub keep_alive: Option<bool>,
    /// Proxy server URL whose scheme is resolved via `Http::proxy()`.
    pub proxy_agent: Option<String>,
    /// Host patterns that bypass `proxy_agent`.
    pub no_proxy: Option<Vec<String>>,
    /// Opt-in retry policy for transient HTTP failures.
    pub retry: Option<RetryConfig>,
    /// Optional outbound TLS configuration (`postcard`-serializable, used by `Http::register` on native targets).
    pub tls: Option<HttpTlsConfig>,
    /// Optional automatic RFC 6265 cookie store (excluded from `serde`/`postcard`).
    #[serde(skip)]
    pub cookie_store: Option<Arc<dyn CookieStore>>,
    /// Optional precompiled `no_proxy` matcher cache (excluded from `serde`/`postcard`).
    #[doc(hidden)]
    #[serde(skip)]
    pub compiled_no_proxy: Option<Arc<CachedNoProxy>>,
}

impl fmt::Debug for HttpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpConfig")
            .field("base_url", &self.base_url)
            .field("headers", &self.headers)
            .field("timeout", &self.timeout)
            .field("connect_timeout", &self.connect_timeout)
            .field("headers_timeout", &self.headers_timeout)
            .field("body_timeout", &self.body_timeout)
            .field("redirect", &self.redirect)
            .field("max_redirects", &self.max_redirects)
            .field("max_body_bytes", &self.max_body_bytes)
            .field("max_sse_event_bytes", &self.max_sse_event_bytes)
            .field("auto_decompress", &self.auto_decompress)
            .field("max_decompression_ratio", &self.max_decompression_ratio)
            .field("keep_alive", &self.keep_alive)
            .field("proxy_agent", &self.proxy_agent)
            .field("no_proxy", &self.no_proxy)
            .field("retry", &self.retry)
            .field("tls", &self.tls)
            .field("has_cookie_store", &self.cookie_store.is_some())
            .field("compiled_no_proxy", &self.compiled_no_proxy)
            .finish()
    }
}

impl PartialEq for HttpConfig {
    fn eq(&self, other: &Self) -> bool {
        self.base_url == other.base_url
            && self.headers == other.headers
            && self.timeout == other.timeout
            && self.connect_timeout == other.connect_timeout
            && self.headers_timeout == other.headers_timeout
            && self.body_timeout == other.body_timeout
            && self.redirect == other.redirect
            && self.max_redirects == other.max_redirects
            && self.max_body_bytes == other.max_body_bytes
            && self.max_sse_event_bytes == other.max_sse_event_bytes
            && self.auto_decompress == other.auto_decompress
            && self.max_decompression_ratio == other.max_decompression_ratio
            && self.keep_alive == other.keep_alive
            && self.proxy_agent == other.proxy_agent
            && self.no_proxy == other.no_proxy
            && self.retry == other.retry
            && self.tls == other.tls
    }
}

/// Alias for `std:http` intercept metadata.
pub type HttpIntercept = HttpConfig;

impl HttpConfig {
    /// Precompiles and caches `self.no_proxy` if present and not already up to date.
    pub fn precompile_no_proxy(&mut self) {
        match self.no_proxy.as_deref() {
            Some(entries) => {
                let is_fresh = self
                    .compiled_no_proxy
                    .as_ref()
                    .is_some_and(|cached| cached.matches_source(entries));
                if !is_fresh {
                    self.compiled_no_proxy = Some(Arc::new(CachedNoProxy::compile(entries)));
                }
            }
            None => {
                self.compiled_no_proxy = None;
            }
        }
    }

    /// Returns the precompiled [`CompiledNoProxy`] matcher if present and matching `self.no_proxy`.
    pub fn compiled_no_proxy(&self) -> Option<Arc<CompiledNoProxy>> {
        let entries = self.no_proxy.as_deref()?;
        let cached = self.compiled_no_proxy.as_ref()?;
        if cached.matches_source(entries) {
            Some(Arc::clone(cached.compiled()))
        } else {
            None
        }
    }

    /// Returns `true` if `url` matches `self.no_proxy` and should bypass `proxy_agent`.
    ///
    /// Uses the precompiled matcher with zero heap allocations when `compiled_no_proxy` is
    /// populated and matches `self.no_proxy`, falling back to streaming rule evaluation if
    /// `no_proxy` was populated or mutated directly.
    #[inline]
    pub fn bypass_proxy(&self, url: &Url) -> bool {
        let Some(entries) = self.no_proxy.as_deref() else {
            return false;
        };
        if entries.is_empty() {
            return false;
        }
        if let Some(ref cached) = self.compiled_no_proxy
            && cached.matches_source(entries)
        {
            return cached.compiled().matches(url);
        }
        bypass_proxy(url, Some(entries))
    }

    /// Resolves the effective buffered response body limit (`None` defaults to
    /// [`DEFAULT_MAX_BODY_BYTES`]; `Some(0)` disables the limit and returns `None`).
    pub fn effective_max_body_bytes(&self) -> Option<usize> {
        match self.max_body_bytes {
            None => Some(DEFAULT_MAX_BODY_BYTES),
            Some(0) => None,
            Some(limit) => Some(limit),
        }
    }

    /// Resolves the effective SSE event/line buffer limit (`None` defaults to
    /// [`DEFAULT_MAX_SSE_EVENT_BYTES`]; `Some(0)` disables the limit and returns `None`).
    pub fn effective_max_sse_event_bytes(&self) -> Option<usize> {
        match self.max_sse_event_bytes {
            None => Some(DEFAULT_MAX_SSE_EVENT_BYTES),
            Some(0) => None,
            Some(limit) => Some(limit),
        }
    }

    /// Resolves whether automatic `Accept-Encoding` negotiation and response decompression
    /// is enabled (`None` defaults to `true`).
    pub fn effective_auto_decompress(&self) -> bool {
        self.auto_decompress.unwrap_or(true)
    }

    /// Resolves the effective maximum decompression expansion ratio (`None` defaults to
    /// [`DEFAULT_MAX_DECOMPRESSION_RATIO`]; `Some(0)` disables the ratio guard).
    pub fn effective_max_decompression_ratio(&self) -> Option<usize> {
        match self.max_decompression_ratio {
            None => Some(DEFAULT_MAX_DECOMPRESSION_RATIO),
            Some(0) => None,
            Some(ratio) => Some(ratio),
        }
    }

    /// Builder-style helper to attach an automatic [`CookieStore`] to this [`HttpConfig`].
    pub fn with_cookie_store(mut self, store: Arc<dyn CookieStore>) -> Self {
        self.cookie_store = Some(store);
        self
    }

    /// Builder-style helper to attach outbound [`HttpTlsConfig`] to this [`HttpConfig`].
    pub fn with_tls(mut self, tls: HttpTlsConfig) -> Self {
        self.tls = Some(tls);
        self
    }

    /// Builder-style helper to set an `Authorization: Bearer <token>` header on this [`HttpConfig`].
    ///
    /// Rejects tokens containing CR, LF, NUL, or disallowed control bytes via
    /// [`HttpError::config_error`] without echoing the raw token.
    pub fn bearer_auth(mut self, token: impl AsRef<str>) -> Result<Self, HttpError> {
        let token = token.as_ref();
        let mut value = String::with_capacity("Bearer ".len() + token.len());
        value.push_str("Bearer ");
        value.push_str(token);
        if !crate::wire::is_valid_http_field_value(&value) {
            return Err(HttpError::config_error(
                "invalid Authorization bearer token: contains disallowed control characters",
            ));
        }
        self.headers.insert("Authorization", Some(value));
        Ok(self)
    }

    /// Builder-style helper to set an `Authorization: Basic <base64>` header on this [`HttpConfig`]
    /// per RFC 7617.
    ///
    /// Encodes `{username}:{password}` (or `{username}:` when `password` is `None`) using RFC 4648
    /// base64. Rejects usernames containing `:` and credentials containing CR, LF, NUL, or
    /// disallowed control bytes via [`HttpError::config_error`] without echoing raw credentials.
    pub fn basic_auth<U, P>(mut self, username: U, password: Option<P>) -> Result<Self, HttpError>
    where
        U: AsRef<str>,
        P: AsRef<str>,
    {
        let username = username.as_ref();
        if username.as_bytes().contains(&b':') {
            return Err(HttpError::config_error(
                "invalid Basic auth username: must not contain ':'",
            ));
        }
        let password = password.as_ref().map(AsRef::as_ref).unwrap_or("");
        if !crate::wire::is_valid_http_field_value(username)
            || !crate::wire::is_valid_http_field_value(password)
        {
            return Err(HttpError::config_error(
                "invalid Basic auth credentials: contains disallowed control characters",
            ));
        }
        let mut raw = String::with_capacity(username.len() + 1 + password.len());
        raw.push_str(username);
        raw.push(':');
        raw.push_str(password);
        let encoded = crate::protocol::encode_base64(raw.as_bytes());
        let mut value = String::with_capacity("Basic ".len() + encoded.len());
        value.push_str("Basic ");
        value.push_str(&encoded);
        if !crate::wire::is_valid_http_field_value(&value) {
            return Err(HttpError::config_error(
                "invalid Basic auth header value: contains disallowed control characters",
            ));
        }
        self.headers.insert("Authorization", Some(value));
        Ok(self)
    }

    /// Returns `true` when no configuration fields or header patches are set.
    pub(crate) fn is_empty(&self) -> bool {
        self.base_url.is_none()
            && self.headers.is_empty()
            && self.timeout.is_none()
            && self.connect_timeout.is_none()
            && self.headers_timeout.is_none()
            && self.body_timeout.is_none()
            && self.redirect.is_none()
            && self.max_redirects.is_none()
            && self.max_body_bytes.is_none()
            && self.max_sse_event_bytes.is_none()
            && self.auto_decompress.is_none()
            && self.max_decompression_ratio.is_none()
            && self.keep_alive.is_none()
            && self.proxy_agent.is_none()
            && self.no_proxy.is_none()
            && self.retry.is_none()
            && self.tls.is_none()
            && self.cookie_store.is_none()
    }

    /// Applies overrides from `ov` onto `self` in place, skipping header merging/cloning
    /// when `ov.headers` is empty.
    pub(crate) fn apply_override(&mut self, ov: &HttpConfig) {
        if ov.base_url.is_some() {
            self.base_url = ov.base_url.clone();
        }
        if ov.timeout.is_some() {
            self.timeout = ov.timeout;
        }
        if ov.connect_timeout.is_some() {
            self.connect_timeout = ov.connect_timeout;
        }
        if ov.headers_timeout.is_some() {
            self.headers_timeout = ov.headers_timeout;
        }
        if ov.body_timeout.is_some() {
            self.body_timeout = ov.body_timeout;
        }
        if ov.redirect.is_some() {
            self.redirect = ov.redirect;
        }
        if ov.max_redirects.is_some() {
            self.max_redirects = ov.max_redirects;
        }
        if ov.max_body_bytes.is_some() {
            self.max_body_bytes = ov.max_body_bytes;
        }
        if ov.max_sse_event_bytes.is_some() {
            self.max_sse_event_bytes = ov.max_sse_event_bytes;
        }
        if ov.auto_decompress.is_some() {
            self.auto_decompress = ov.auto_decompress;
        }
        if ov.max_decompression_ratio.is_some() {
            self.max_decompression_ratio = ov.max_decompression_ratio;
        }
        if ov.keep_alive.is_some() {
            self.keep_alive = ov.keep_alive;
        }
        if ov.proxy_agent.is_some() {
            self.proxy_agent = ov.proxy_agent.clone();
        }
        if let Some(ref entries) = ov.no_proxy {
            self.no_proxy = Some(entries.clone());
            self.compiled_no_proxy = Some(match ov.compiled_no_proxy.as_ref() {
                Some(c) if c.matches_source(entries) => Arc::clone(c),
                _ => Arc::new(CachedNoProxy::compile(entries)),
            });
        }
        if !ov.headers.is_empty() {
            self.headers = merge_headers([&self.headers, &ov.headers]).to_patch();
        }
        if let Some(ref r) = ov.retry {
            self.retry = Some(match self.retry.take() {
                None => r.clone(),
                Some(prev) => prev.merge(r),
            });
        }
        if ov.tls.is_some() {
            self.tls = ov.tls.clone();
        }
        if ov.cookie_store.is_some() {
            self.cookie_store = ov.cookie_store.clone();
        }
    }

    /// Merges `configs` from lowest to highest precedence.
    pub fn merge_all<'a>(configs: impl IntoIterator<Item = &'a HttpConfig>) -> HttpConfig {
        let list: Vec<&'a HttpConfig> = configs.into_iter().collect();
        let mut merged = HttpConfig::default();
        let mut header_sources: Vec<&'a HeaderPatch> = Vec::new();
        let mut retry: Option<RetryConfig> = None;
        let mut winning_no_proxy: Option<(&'a [String], Option<&'a Arc<CachedNoProxy>>)> = None;

        for cfg in &list {
            if cfg.base_url.is_some() {
                merged.base_url = cfg.base_url.clone();
            }
            if cfg.timeout.is_some() {
                merged.timeout = cfg.timeout;
            }
            if cfg.connect_timeout.is_some() {
                merged.connect_timeout = cfg.connect_timeout;
            }
            if cfg.headers_timeout.is_some() {
                merged.headers_timeout = cfg.headers_timeout;
            }
            if cfg.body_timeout.is_some() {
                merged.body_timeout = cfg.body_timeout;
            }
            if cfg.redirect.is_some() {
                merged.redirect = cfg.redirect;
            }
            if cfg.max_redirects.is_some() {
                merged.max_redirects = cfg.max_redirects;
            }
            if cfg.max_body_bytes.is_some() {
                merged.max_body_bytes = cfg.max_body_bytes;
            }
            if cfg.max_sse_event_bytes.is_some() {
                merged.max_sse_event_bytes = cfg.max_sse_event_bytes;
            }
            if cfg.auto_decompress.is_some() {
                merged.auto_decompress = cfg.auto_decompress;
            }
            if cfg.max_decompression_ratio.is_some() {
                merged.max_decompression_ratio = cfg.max_decompression_ratio;
            }
            if cfg.keep_alive.is_some() {
                merged.keep_alive = cfg.keep_alive;
            }
            if cfg.proxy_agent.is_some() {
                merged.proxy_agent = cfg.proxy_agent.clone();
            }
            if let Some(ref entries) = cfg.no_proxy {
                winning_no_proxy = Some((entries.as_slice(), cfg.compiled_no_proxy.as_ref()));
            }
            if !cfg.headers.is_empty() {
                header_sources.push(&cfg.headers);
            }
            if let Some(r) = &cfg.retry {
                retry = Some(match retry {
                    None => r.clone(),
                    Some(prev) => prev.merge(r),
                });
            }
            if cfg.tls.is_some() {
                merged.tls = cfg.tls.clone();
            }
            if cfg.cookie_store.is_some() {
                merged.cookie_store = cfg.cookie_store.clone();
            }
        }

        if let Some((entries, cached)) = winning_no_proxy {
            merged.no_proxy = Some(entries.to_vec());
            merged.compiled_no_proxy = Some(match cached {
                Some(c) if c.matches_source(entries) => Arc::clone(c),
                _ => Arc::new(CachedNoProxy::compile(entries)),
            });
        }

        if !header_sources.is_empty() {
            merged.headers = merge_headers(header_sources).to_patch();
        }
        merged.retry = retry;
        merged
    }
}

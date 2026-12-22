use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use url::Url;

use crate::body::{RequestBody, encode_query_pairs};
use crate::cookie::CookieStore;
use crate::error::HttpError;
use crate::events::AbortSignal;
use crate::multipart::MultipartForm;

use super::headers::HeaderPatch;
use super::types::{HttpConfig, RedirectMode, RetryConfig};

/// Built-in response type selector for shorthand HTTP methods.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ResponseType {
    Json,
    Text,
    Bytes,
    Stream,
    EventStream,
    Headers,
    Custom(String),
}

/// Predicate deciding whether a status code is considered successful.
pub type StatusValidator = Arc<dyn Fn(u16) -> bool + Send + Sync + 'static>;

/// Default status validator used by shorthand methods (`status < 400`).
pub fn default_validate_status(status: u16) -> bool {
    status < 400
}

/// Per-request configuration passed to `Http::request` and shorthand methods.
#[derive(Clone, Default)]
pub struct RequestConfig {
    /// Inherited/overridden base configuration (`baseUrl`, `headers`, `timeout`, `proxyAgent`, `noProxy`, `retry`).
    pub config: HttpConfig,
    /// HTTP method name (defaults to `"GET"`).
    pub method: Option<String>,
    /// Query parameters appended to the resolved request URL.
    pub params: Vec<(String, Option<String>)>,
    /// Optional request body payload.
    pub body: RequestBody,
    /// Redirect handling mode.
    pub redirect: RedirectMode,
    /// Optional per-request buffered response body size limit (`Some(0)` disables).
    pub max_body_bytes: Option<usize>,
    /// Optional per-request SSE line/event buffer size limit (`Some(0)` disables).
    pub max_sse_event_bytes: Option<usize>,
    /// Optional per-request automatic RFC 6265 cookie store override.
    pub cookie_store: Option<Arc<dyn CookieStore>>,
    /// Caller abort signal for cancelling the outgoing request or retry backoff.
    pub signal: Option<AbortSignal>,
    /// Requested response decoder.
    pub response_type: Option<ResponseType>,
    /// Optional status predicate; when returning `false`, decoding fails with `HttpError(StatusError)`.
    pub validate_status: Option<StatusValidator>,
    /// Optional pre-resolved socket addresses to dial directly (bypassing a second DNS lookup)
    /// while preserving the request URL hostname for the HTTP `Host` header and TLS SNI.
    pub pinned_addrs: Option<Vec<SocketAddr>>,
    /// When `true`, reject private, loopback, link-local, reserved, and IPv6 transition targets
    /// (and fail closed on DNS errors/timeouts/empty results) using an isolated connection pool.
    pub block_private_ips: bool,
    /// When `true` alongside `block_private_ips`, permit native loopback targets
    /// (`127.0.0.0/8` and `::1`) while keeping all other private, link-local,
    /// reserved, and IPv6 transition ranges blocked.
    pub allow_loopback: bool,
}

impl RequestConfig {
    /// Creates a default [`RequestConfig`].
    pub fn new() -> Self {
        Self::default()
    }

    pub fn method(mut self, method: impl Into<String>) -> Self {
        self.method = Some(method.into());
        self
    }

    pub fn base_url(mut self, base_url: impl Into<String>) -> Self {
        self.config.base_url = Some(base_url.into());
        self
    }

    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.config.headers.insert(name.into(), Some(value.into()));
        self
    }

    pub fn append_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.config.headers.push_append(name, value);
        self
    }

    pub fn omit_header(mut self, name: impl Into<String>) -> Self {
        self.config.headers.insert(name.into(), None);
        self
    }

    pub fn headers(mut self, patch: HeaderPatch) -> Self {
        self.config.headers = patch;
        self
    }

    /// Sets an `Authorization: Bearer <token>` header on this request, rejecting tokens
    /// containing CR, LF, NUL, or disallowed control bytes without echoing the raw token.
    pub fn bearer_auth(mut self, token: impl AsRef<str>) -> Result<Self, HttpError> {
        self.config = self.config.bearer_auth(token)?;
        Ok(self)
    }

    /// Sets an `Authorization: Basic <base64>` header on this request per RFC 7617,
    /// encoding `None` passwords as `{username}:` and rejecting `:` in usernames or
    /// disallowed control bytes without echoing raw credentials.
    pub fn basic_auth<U, P>(mut self, username: U, password: Option<P>) -> Result<Self, HttpError>
    where
        U: AsRef<str>,
        P: AsRef<str>,
    {
        self.config = self.config.basic_auth(username, password)?;
        Ok(self)
    }

    pub fn param(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.params.push((key.into(), Some(value.into())));
        self
    }

    /// Appends an iterator of `(key, value)` query parameters to the request URL.
    pub fn params<I, K, V>(mut self, pairs: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        self.params
            .extend(pairs.into_iter().map(|(k, v)| (k.into(), Some(v.into()))));
        self
    }

    /// Serializes a `serde::Serialize` struct, map, or sequence of `(key, value)` pairs
    /// and appends the resulting query parameters to the request URL.
    pub fn query<T: Serialize + ?Sized>(mut self, value: &T) -> Result<Self, HttpError> {
        encode_query_pairs(value, &mut self.params)?;
        Ok(self)
    }

    pub fn timeout(mut self, timeout_ms: u64) -> Self {
        self.config.timeout = Some(timeout_ms);
        self
    }

    pub fn connect_timeout(mut self, timeout_ms: u64) -> Self {
        self.config.connect_timeout = Some(timeout_ms);
        self
    }

    pub fn headers_timeout(mut self, timeout_ms: u64) -> Self {
        self.config.headers_timeout = Some(timeout_ms);
        self
    }

    pub fn body_timeout(mut self, timeout_ms: u64) -> Self {
        self.config.body_timeout = Some(timeout_ms);
        self
    }

    pub fn pinned_addrs(mut self, addrs: Vec<SocketAddr>) -> Self {
        self.pinned_addrs = Some(addrs);
        self
    }

    pub fn block_private_ips(mut self, block: bool) -> Self {
        self.block_private_ips = block;
        self
    }

    pub fn allow_loopback(mut self, allow: bool) -> Self {
        self.allow_loopback = allow;
        self
    }

    pub fn redirect(mut self, mode: RedirectMode) -> Self {
        self.config.redirect = Some(mode);
        self.redirect = mode;
        self
    }

    pub fn max_redirects(mut self, max_redirects: usize) -> Self {
        self.config.max_redirects = Some(max_redirects);
        self
    }

    pub fn max_body_bytes(mut self, max_bytes: usize) -> Self {
        self.config.max_body_bytes = Some(max_bytes);
        self.max_body_bytes = Some(max_bytes);
        self
    }

    pub fn max_sse_event_bytes(mut self, max_bytes: usize) -> Self {
        self.config.max_sse_event_bytes = Some(max_bytes);
        self.max_sse_event_bytes = Some(max_bytes);
        self
    }

    pub fn auto_decompress(mut self, enabled: bool) -> Self {
        self.config.auto_decompress = Some(enabled);
        self
    }

    pub fn max_decompression_ratio(mut self, ratio: usize) -> Self {
        self.config.max_decompression_ratio = Some(ratio);
        self
    }

    pub fn cookie_store(mut self, store: Arc<dyn CookieStore>) -> Self {
        self.config.cookie_store = Some(Arc::clone(&store));
        self.cookie_store = Some(store);
        self
    }

    /// Sets the request body to a streaming [`MultipartForm`].
    pub fn multipart(mut self, form: MultipartForm) -> Self {
        self.body = form.into();
        self
    }

    /// Sets the request body to an `application/json` payload serialized from `value`.
    pub fn json<T: Serialize + ?Sized>(mut self, value: &T) -> Result<Self, HttpError> {
        self.body = RequestBody::json(value)?;
        Ok(self)
    }

    /// Sets the request body to an `application/x-www-form-urlencoded` payload serialized from `value`.
    pub fn form<T: Serialize + ?Sized>(mut self, value: &T) -> Result<Self, HttpError> {
        self.body = RequestBody::form(value)?;
        Ok(self)
    }

    /// Sets the request body to an `application/x-www-form-urlencoded` payload from `(key, value)` pairs.
    pub fn form_pairs<I, K, V>(mut self, pairs: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<str>,
        V: AsRef<str>,
    {
        self.body = RequestBody::form_pairs(pairs);
        self
    }

    /// Resolves the effective [`RedirectMode`] by preferring an explicit per-request override
    /// (via `.redirect(...)`, `self.config.redirect`, or direct assignment to `self.redirect`)
    /// and otherwise inheriting `resolved_config.redirect` (defaulting to [`RedirectMode::Follow`]).
    pub fn effective_redirect(&self, resolved_config: &HttpConfig) -> RedirectMode {
        if let Some(explicit) = self.config.redirect {
            return explicit;
        }
        if self.redirect != RedirectMode::default() {
            return self.redirect;
        }
        resolved_config.redirect.unwrap_or(RedirectMode::Follow)
    }

    pub fn proxy_agent(mut self, proxy: impl Into<String>) -> Self {
        self.config.proxy_agent = Some(proxy.into());
        self
    }

    pub fn no_proxy(mut self, entries: Vec<String>) -> Self {
        self.config.no_proxy = Some(entries);
        self.config.precompile_no_proxy();
        self
    }

    pub fn retry(mut self, retry: RetryConfig) -> Self {
        self.config.retry = Some(retry);
        self
    }

    pub fn body(mut self, body: RequestBody) -> Self {
        self.body = body;
        self
    }

    pub fn signal(mut self, signal: AbortSignal) -> Self {
        self.signal = Some(signal);
        self
    }

    pub fn response_type(mut self, response_type: ResponseType) -> Self {
        self.response_type = Some(response_type);
        self
    }

    pub fn validate_status<F>(mut self, f: F) -> Self
    where
        F: Fn(u16) -> bool + Send + Sync + 'static,
    {
        self.validate_status = Some(Arc::new(f));
        self
    }
}

/// SOCKS protocol version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SocksVersion {
    V4 = 4,
    V5 = 5,
}

/// DNS resolution mode for SOCKS proxies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SocksDnsMode {
    Local,
    Remote,
}

/// Declarative SOCKS4/4a/5/5h proxy descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SocksProxyDescriptor {
    pub version: SocksVersion,
    pub host: String,
    pub port: u16,
    pub dns: SocksDnsMode,
    pub username: Option<String>,
    pub password: Option<String>,
    pub timeout: Option<u64>,
}

/// Declarative proxy descriptor resolved from `proxyAgent` and `noProxy`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProxyDescriptor {
    Http {
        url: String,
    },
    Socks(SocksProxyDescriptor),
    Custom {
        kind: String,
        #[serde(default)]
        fields: BTreeMap<String, String>,
    },
}

/// Registration scope identifying which `Http::proxy()` registration and scheme produced a descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct HttpProxyScope {
    pub registration_id: u64,
    pub scheme: String,
}

/// Resolver function converting a proxy URL into a declarative [`ProxyDescriptor`].
pub type ProxyResolver = Arc<dyn Fn(&Url) -> ProxyDescriptor + Send + Sync + 'static>;

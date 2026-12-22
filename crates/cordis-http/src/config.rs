//! Configuration, header merging, URL resolution, credential sanitization,
//! `noProxy` matching, declarative `ProxyDescriptor` types, and binary `postcard` helpers.

mod headers;
mod url_validation;

use std::collections::BTreeMap;
use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use url::Url;

use crate::body::{RequestBody, encode_query_pairs};
use crate::cookie::CookieStore;
use crate::error::HttpError;
use crate::events::AbortSignal;
use crate::multipart::MultipartForm;
use crate::tls::HttpTlsConfig;

#[doc(hidden)]
pub use headers::STACK_HEADER_KEY_LEN;
pub(crate) use headers::apply_header_patch;
pub use headers::{HeaderPatch, HeaderPatchOp, HttpHeaders, merge_headers};
pub use url_validation::{
    CompiledNoProxy, CompiledNoProxyRule, ConfigValidationError, bypass_proxy, compile_no_proxy,
    default_port, http_config_schema, normalize_method, resolve_url, sanitize_parsed_url,
    sanitize_text, sanitize_url, validate_http_config, validate_raw_config_json,
};
#[doc(hidden)]
pub use url_validation::{NO_PROXY_INDEX_THRESHOLD, redirect_changes_host_or_port};

// ---------------------------------------------------------------------------
// Core Config Types
// ---------------------------------------------------------------------------

pub const DEFAULT_MAX_BODY_BYTES: usize = 16 * 1024 * 1024;
pub const DEFAULT_MAX_SSE_EVENT_BYTES: usize = 1024 * 1024;
pub const DEFAULT_MAX_DECOMPRESSION_RATIO: usize = 100;

pub fn to_postcard_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, postcard::Error> {
    cordis_core::encode_postcard(value)
}

pub fn from_postcard_bytes<T: for<'de> Deserialize<'de>>(
    bytes: &[u8],
) -> Result<T, postcard::Error> {
    cordis_core::decode_postcard_lenient(bytes)
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RetryConfig {
    pub max_retries: Option<u32>,
    pub delay: Option<u64>,
    pub max_delay: Option<u64>,
    pub backoff_factor: Option<f64>,
    pub jitter: Option<bool>,
    pub methods: Option<Vec<String>>,
    pub status_codes: Option<Vec<u16>>,
}

impl RetryConfig {
    pub fn merge(&self, ov: &RetryConfig) -> RetryConfig {
        RetryConfig {
            max_retries: ov.max_retries.or(self.max_retries),
            delay: ov.delay.or(self.delay),
            max_delay: ov.max_delay.or(self.max_delay),
            backoff_factor: ov.backoff_factor.or(self.backoff_factor),
            jitter: ov.jitter.or(self.jitter),
            methods: ov.methods.clone().or_else(|| self.methods.clone()),
            status_codes: ov
                .status_codes
                .clone()
                .or_else(|| self.status_codes.clone()),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RedirectMode {
    #[default]
    Follow,
    Manual,
    Error,
}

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
}

/// Shared HTTP client configuration and `std:http` intercept metadata.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct HttpConfig {
    pub base_url: Option<String>,
    pub headers: HeaderPatch,
    pub timeout: Option<u64>,
    pub connect_timeout: Option<u64>,
    pub headers_timeout: Option<u64>,
    pub body_timeout: Option<u64>,
    pub redirect: Option<RedirectMode>,
    pub max_redirects: Option<usize>,
    pub max_body_bytes: Option<usize>,
    pub max_sse_event_bytes: Option<usize>,
    pub auto_decompress: Option<bool>,
    pub max_decompression_ratio: Option<usize>,
    pub keep_alive: Option<bool>,
    pub proxy_agent: Option<String>,
    pub no_proxy: Option<Vec<String>>,
    pub retry: Option<RetryConfig>,
    pub tls: Option<HttpTlsConfig>,
    #[serde(skip)]
    pub cookie_store: Option<Arc<dyn CookieStore>>,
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
    fn eq(&self, o: &Self) -> bool {
        self.base_url == o.base_url
            && self.headers == o.headers
            && self.timeout == o.timeout
            && self.connect_timeout == o.connect_timeout
            && self.headers_timeout == o.headers_timeout
            && self.body_timeout == o.body_timeout
            && self.redirect == o.redirect
            && self.max_redirects == o.max_redirects
            && self.max_body_bytes == o.max_body_bytes
            && self.max_sse_event_bytes == o.max_sse_event_bytes
            && self.auto_decompress == o.auto_decompress
            && self.max_decompression_ratio == o.max_decompression_ratio
            && self.keep_alive == o.keep_alive
            && self.proxy_agent == o.proxy_agent
            && self.no_proxy == o.no_proxy
            && self.retry == o.retry
            && self.tls == o.tls
    }
}

pub type HttpIntercept = HttpConfig;

fn resolve_limit(opt: Option<usize>, default: usize) -> Option<usize> {
    match opt {
        None => Some(default),
        Some(0) => None,
        Some(v) => Some(v),
    }
}

macro_rules! override_scalar_fields {
    ($dst:expr, $src:expr) => {
        if $src.base_url.is_some() {
            $dst.base_url = $src.base_url.clone();
        }
        if $src.timeout.is_some() {
            $dst.timeout = $src.timeout;
        }
        if $src.connect_timeout.is_some() {
            $dst.connect_timeout = $src.connect_timeout;
        }
        if $src.headers_timeout.is_some() {
            $dst.headers_timeout = $src.headers_timeout;
        }
        if $src.body_timeout.is_some() {
            $dst.body_timeout = $src.body_timeout;
        }
        if $src.redirect.is_some() {
            $dst.redirect = $src.redirect;
        }
        if $src.max_redirects.is_some() {
            $dst.max_redirects = $src.max_redirects;
        }
        if $src.max_body_bytes.is_some() {
            $dst.max_body_bytes = $src.max_body_bytes;
        }
        if $src.max_sse_event_bytes.is_some() {
            $dst.max_sse_event_bytes = $src.max_sse_event_bytes;
        }
        if $src.auto_decompress.is_some() {
            $dst.auto_decompress = $src.auto_decompress;
        }
        if $src.max_decompression_ratio.is_some() {
            $dst.max_decompression_ratio = $src.max_decompression_ratio;
        }
        if $src.keep_alive.is_some() {
            $dst.keep_alive = $src.keep_alive;
        }
        if $src.proxy_agent.is_some() {
            $dst.proxy_agent = $src.proxy_agent.clone();
        }
        if $src.tls.is_some() {
            $dst.tls = $src.tls.clone();
        }
        if $src.cookie_store.is_some() {
            $dst.cookie_store = $src.cookie_store.clone();
        }
    };
}

impl HttpConfig {
    pub fn precompile_no_proxy(&mut self) {
        match self.no_proxy.as_deref() {
            Some(entries) => {
                if !self
                    .compiled_no_proxy
                    .as_ref()
                    .is_some_and(|c| c.matches_source(entries))
                {
                    self.compiled_no_proxy = Some(Arc::new(CachedNoProxy::compile(entries)));
                }
            }
            None => self.compiled_no_proxy = None,
        }
    }

    pub fn compiled_no_proxy(&self) -> Option<Arc<CompiledNoProxy>> {
        let entries = self.no_proxy.as_deref()?;
        self.compiled_no_proxy
            .as_ref()
            .filter(|c| c.matches_source(entries))
            .map(|c| Arc::clone(&c.compiled))
    }

    #[inline]
    pub fn bypass_proxy(&self, url: &Url) -> bool {
        let Some(entries) = self.no_proxy.as_deref().filter(|e| !e.is_empty()) else {
            return false;
        };
        if let Some(ref c) = self.compiled_no_proxy
            && c.matches_source(entries)
        {
            return c.compiled.matches(url);
        }
        bypass_proxy(url, Some(entries))
    }

    pub fn effective_max_body_bytes(&self) -> Option<usize> {
        resolve_limit(self.max_body_bytes, DEFAULT_MAX_BODY_BYTES)
    }

    pub fn effective_max_sse_event_bytes(&self) -> Option<usize> {
        resolve_limit(self.max_sse_event_bytes, DEFAULT_MAX_SSE_EVENT_BYTES)
    }

    pub fn effective_auto_decompress(&self) -> bool {
        self.auto_decompress.unwrap_or(true)
    }

    pub fn effective_max_decompression_ratio(&self) -> Option<usize> {
        resolve_limit(
            self.max_decompression_ratio,
            DEFAULT_MAX_DECOMPRESSION_RATIO,
        )
    }

    pub fn with_cookie_store(mut self, store: Arc<dyn CookieStore>) -> Self {
        self.cookie_store = Some(store);
        self
    }

    pub fn with_tls(mut self, tls: HttpTlsConfig) -> Self {
        self.tls = Some(tls);
        self
    }

    pub fn bearer_auth(mut self, token: impl AsRef<str>) -> Result<Self, HttpError> {
        let value = format!("Bearer {}", token.as_ref());
        if !crate::wire::is_valid_http_field_value(&value) {
            return Err(HttpError::config_error(
                "invalid Authorization bearer token: contains disallowed control characters",
            ));
        }
        self.headers.insert("Authorization", Some(value));
        Ok(self)
    }

    pub fn basic_auth<U: AsRef<str>, P: AsRef<str>>(
        mut self,
        username: U,
        password: Option<P>,
    ) -> Result<Self, HttpError> {
        let (username, password) = (
            username.as_ref(),
            password.as_ref().map_or("", AsRef::as_ref),
        );
        if username.as_bytes().contains(&b':') {
            return Err(HttpError::config_error(
                "invalid Basic auth username: must not contain ':'",
            ));
        }
        if !crate::wire::is_valid_http_field_value(username)
            || !crate::wire::is_valid_http_field_value(password)
        {
            return Err(HttpError::config_error(
                "invalid Basic auth credentials: contains disallowed control characters",
            ));
        }
        let encoded = crate::protocol::encode_base64(format!("{username}:{password}").as_bytes());
        let value = format!("Basic {encoded}");
        if !crate::wire::is_valid_http_field_value(&value) {
            return Err(HttpError::config_error(
                "invalid Basic auth header value: contains disallowed control characters",
            ));
        }
        self.headers.insert("Authorization", Some(value));
        Ok(self)
    }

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

    pub(crate) fn apply_override(&mut self, ov: &HttpConfig) {
        override_scalar_fields!(self, ov);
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
            self.retry = Some(self.retry.take().map_or_else(|| r.clone(), |p| p.merge(r)));
        }
    }

    pub fn merge_all<'a>(configs: impl IntoIterator<Item = &'a HttpConfig>) -> HttpConfig {
        let mut merged = HttpConfig::default();
        let mut header_sources = Vec::new();
        let mut winning_no_proxy: Option<(&'a [String], Option<&'a Arc<CachedNoProxy>>)> = None;
        for cfg in configs {
            override_scalar_fields!(merged, cfg);
            if let Some(ref entries) = cfg.no_proxy {
                winning_no_proxy = Some((entries.as_slice(), cfg.compiled_no_proxy.as_ref()));
            }
            if !cfg.headers.is_empty() {
                header_sources.push(&cfg.headers);
            }
            if let Some(ref r) = cfg.retry {
                merged.retry = Some(
                    merged
                        .retry
                        .take()
                        .map_or_else(|| r.clone(), |p| p.merge(r)),
                );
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
        merged
    }
}

// ---------------------------------------------------------------------------
// RequestConfig & Proxy Descriptors
// ---------------------------------------------------------------------------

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

pub type StatusValidator = Arc<dyn Fn(u16) -> bool + Send + Sync + 'static>;

pub fn default_validate_status(status: u16) -> bool {
    status < 400
}

#[derive(Clone, Default)]
pub struct RequestConfig {
    pub config: HttpConfig,
    pub method: Option<String>,
    pub params: Vec<(String, Option<String>)>,
    pub body: RequestBody,
    pub redirect: RedirectMode,
    pub max_body_bytes: Option<usize>,
    pub max_sse_event_bytes: Option<usize>,
    pub cookie_store: Option<Arc<dyn CookieStore>>,
    pub signal: Option<AbortSignal>,
    pub response_type: Option<ResponseType>,
    pub validate_status: Option<StatusValidator>,
    pub pinned_addrs: Option<Vec<SocketAddr>>,
    pub block_private_ips: bool,
    pub allow_loopback: bool,
}

impl RequestConfig {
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
        self.config.headers.insert(name, Some(value.into()));
        self
    }
    pub fn append_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.config.headers.push_append(name, value);
        self
    }
    pub fn omit_header(mut self, name: impl Into<String>) -> Self {
        self.config.headers.insert(name, None);
        self
    }
    pub fn headers(mut self, patch: HeaderPatch) -> Self {
        self.config.headers = patch;
        self
    }
    pub fn bearer_auth(mut self, token: impl AsRef<str>) -> Result<Self, HttpError> {
        self.config = self.config.bearer_auth(token)?;
        Ok(self)
    }
    pub fn basic_auth<U: AsRef<str>, P: AsRef<str>>(
        mut self,
        username: U,
        password: Option<P>,
    ) -> Result<Self, HttpError> {
        self.config = self.config.basic_auth(username, password)?;
        Ok(self)
    }
    pub fn param(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.params.push((key.into(), Some(value.into())));
        self
    }
    pub fn params<I: IntoIterator<Item = (K, V)>, K: Into<String>, V: Into<String>>(
        mut self,
        pairs: I,
    ) -> Self {
        self.params
            .extend(pairs.into_iter().map(|(k, v)| (k.into(), Some(v.into()))));
        self
    }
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
    pub fn multipart(mut self, form: MultipartForm) -> Self {
        self.body = form.into();
        self
    }
    pub fn json<T: Serialize + ?Sized>(mut self, value: &T) -> Result<Self, HttpError> {
        self.body = RequestBody::json(value)?;
        Ok(self)
    }
    pub fn form<T: Serialize + ?Sized>(mut self, value: &T) -> Result<Self, HttpError> {
        self.body = RequestBody::form(value)?;
        Ok(self)
    }
    pub fn form_pairs<I: IntoIterator<Item = (K, V)>, K: AsRef<str>, V: AsRef<str>>(
        mut self,
        pairs: I,
    ) -> Self {
        self.body = RequestBody::form_pairs(pairs);
        self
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
    pub fn validate_status<F: Fn(u16) -> bool + Send + Sync + 'static>(mut self, f: F) -> Self {
        self.validate_status = Some(Arc::new(f));
        self
    }

    pub fn effective_redirect(&self, resolved_config: &HttpConfig) -> RedirectMode {
        self.config.redirect.unwrap_or_else(|| {
            if self.redirect != RedirectMode::default() {
                self.redirect
            } else {
                resolved_config.redirect.unwrap_or(RedirectMode::Follow)
            }
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SocksVersion {
    V4 = 4,
    V5 = 5,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SocksDnsMode {
    Local,
    Remote,
}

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

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct HttpProxyScope {
    pub registration_id: u64,
    pub scheme: String,
}

pub type ProxyResolver = Arc<dyn Fn(&Url) -> ProxyDescriptor + Send + Sync + 'static>;

//! Configuration, header merging, URL resolution, credential sanitization,
//! `noProxy` matching, declarative `ProxyDescriptor` types, and binary `postcard` helpers.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;

use cordis_config_core::{ConfigValue, SchemaError, SchemaType};
use serde::ser::SerializeMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use url::Url;

use crate::body::RequestBody;
use crate::cookie::CookieStore;
use crate::error::HttpError;
use crate::events::AbortSignal;
use crate::multipart::MultipartForm;
use crate::tls::HttpTlsConfig;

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

/// Single operation in a [`HeaderPatch`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HeaderPatchOp {
    /// Replaces all existing values for this header name with a single value.
    Set(String),
    /// Appends a value without removing existing values for this header name.
    Append(String),
    /// Marks a header for removal/omission during merging (mirrors `null`/`undefined` in JS).
    Omit,
}

/// Ordered, case-insensitive HTTP header collection supporting set, append, and explicit
/// omission during config/intercept merging.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeaderPatch {
    entries: Vec<(String, HeaderPatchOp)>,
}

impl HeaderPatch {
    /// Creates an empty header patch.
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Inserts or overrides a header value, replacing any previous values for `name`.
    pub fn set(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.entries
            .push((name.into(), HeaderPatchOp::Set(value.into())));
        self
    }

    /// Appends a header value without removing existing values for `name`.
    pub fn append(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.entries
            .push((name.into(), HeaderPatchOp::Append(value.into())));
        self
    }

    /// Marks a header for removal/omission during merging (mirrors `null`/`undefined` in JS).
    pub fn omit(mut self, name: impl Into<String>) -> Self {
        self.entries.push((name.into(), HeaderPatchOp::Omit));
        self
    }

    /// Inserts an optional header value (`Some` sets, `None` omits).
    pub fn insert(&mut self, name: impl Into<String>, value: Option<String>) {
        let op = match value {
            Some(v) => HeaderPatchOp::Set(v),
            None => HeaderPatchOp::Omit,
        };
        self.entries.push((name.into(), op));
    }

    /// Appends a header value in place without removing existing values for `name`.
    pub fn push_append(&mut self, name: impl Into<String>, value: impl Into<String>) {
        self.entries
            .push((name.into(), HeaderPatchOp::Append(value.into())));
    }

    /// Returns true if no entries are present.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the raw patch entries in insertion order.
    pub fn entries(&self) -> &[(String, HeaderPatchOp)] {
        &self.entries
    }
}

impl<K, V> FromIterator<(K, V)> for HeaderPatch
where
    K: Into<String>,
    V: Into<Option<String>>,
{
    fn from_iter<T: IntoIterator<Item = (K, V)>>(iter: T) -> Self {
        Self {
            entries: iter
                .into_iter()
                .map(|(k, v)| {
                    let op = match v.into() {
                        Some(val) => HeaderPatchOp::Set(val),
                        None => HeaderPatchOp::Omit,
                    };
                    (k.into(), op)
                })
                .collect(),
        }
    }
}

const STACK_HEADER_KEY_LEN: usize = 64;

#[inline]
fn with_lower_header_key<R>(name: &str, f: impl FnOnce(&str) -> R) -> R {
    if !name.bytes().any(|b| b.is_ascii_uppercase()) {
        return f(name);
    }
    let bytes = name.as_bytes();
    if bytes.len() <= STACK_HEADER_KEY_LEN {
        let mut buf = [0u8; STACK_HEADER_KEY_LEN];
        for (dst, &src) in buf[..bytes.len()].iter_mut().zip(bytes) {
            *dst = src.to_ascii_lowercase();
        }
        let lower =
            std::str::from_utf8(&buf[..bytes.len()]).expect("ASCII lowercasing preserves UTF-8");
        f(lower)
    } else {
        let lower = name.to_ascii_lowercase();
        f(&lower)
    }
}

type HeaderEntries = HashMap<String, (String, Vec<String>)>;

fn serialize_header_entries<S>(entries: &HeaderEntries, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    let mut sorted: Vec<(&String, &(String, Vec<String>))> = entries.iter().collect();
    sorted.sort_unstable_by(|a, b| a.0.cmp(b.0));
    let mut map = serializer.serialize_map(Some(sorted.len()))?;
    for (k, v) in sorted {
        map.serialize_entry(k, v)?;
    }
    map.end()
}

fn deserialize_header_entries<'de, D>(deserializer: D) -> Result<HeaderEntries, D::Error>
where
    D: Deserializer<'de>,
{
    HeaderEntries::deserialize(deserializer)
}

/// Resolved case-insensitive multi-value HTTP header map preserving insertion order
/// per header name and original casing.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpHeaders {
    /// Keyed by lowercase header name -> `(original_name, values)` (values is always non-empty).
    #[serde(
        serialize_with = "serialize_header_entries",
        deserialize_with = "deserialize_header_entries"
    )]
    entries: HeaderEntries,
}

impl HttpHeaders {
    /// Creates an empty header map.
    pub fn new() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }

    /// Sets a header (case-insensitively replacing any previous values for `name`).
    pub fn set(&mut self, name: impl Into<String>, value: impl Into<String>) {
        let name = name.into();
        let value = value.into();
        let updated = with_lower_header_key(&name, |lower| {
            if let Some((orig, values)) = self.entries.get_mut(lower) {
                *orig = name.clone();
                values.clear();
                values.push(value.clone());
                true
            } else {
                false
            }
        });
        if !updated {
            let lower = name.to_ascii_lowercase();
            self.entries.insert(lower, (name, vec![value]));
        }
    }

    /// Appends a header value without removing existing values for `name`.
    pub fn append(&mut self, name: impl Into<String>, value: impl Into<String>) {
        let name = name.into();
        let value = value.into();
        let appended = with_lower_header_key(&name, |lower| {
            if let Some((_, values)) = self.entries.get_mut(lower) {
                values.push(value.clone());
                true
            } else {
                false
            }
        });
        if !appended {
            let lower = name.to_ascii_lowercase();
            self.entries.insert(lower, (name, vec![value]));
        }
    }

    /// Builder-style header setter (replaces any previous values for `name`).
    pub fn with(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.set(name, value);
        self
    }

    /// Builder-style header appender (preserves any previous values for `name`).
    pub fn with_append(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.append(name, value);
        self
    }

    /// Removes all values for `name` case-insensitively, returning the first removed value if present.
    pub fn remove(&mut self, name: &str) -> Option<String> {
        with_lower_header_key(name, |lower| {
            self.entries
                .remove(lower)
                .and_then(|(_, values)| values.into_iter().next())
        })
    }

    /// Looks up the first header value case-insensitively in O(1) time.
    pub fn get(&self, name: &str) -> Option<&str> {
        with_lower_header_key(name, |lower| {
            self.entries
                .get(lower)
                .and_then(|(_, values)| values.first().map(String::as_str))
        })
    }

    /// Looks up all header values case-insensitively in O(1) time.
    pub fn get_all(&self, name: &str) -> &[String] {
        with_lower_header_key(name, |lower| {
            self.entries
                .get(lower)
                .map_or(&[][..], |(_, values)| values.as_slice())
        })
    }

    /// Returns true if a header exists (case-insensitive) in O(1) time.
    pub fn contains(&self, name: &str) -> bool {
        with_lower_header_key(name, |lower| self.entries.contains_key(lower))
    }

    /// Returns true if no headers are stored.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the number of distinct header names stored.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Iterates over all `(original_name, value)` pairs, yielding repeated headers in order.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.entries
            .values()
            .flat_map(|(k, values)| values.iter().map(move |v| (k.as_str(), v.as_str())))
    }

    /// Iterates over `(original_name, values)` groups per distinct header name.
    pub fn iter_grouped(&self) -> impl Iterator<Item = (&str, &[String])> {
        self.entries
            .values()
            .map(|(k, values)| (k.as_str(), values.as_slice()))
    }

    /// Converts into a [`HeaderPatch`], emitting `Set` for the first value and `Append`
    /// for subsequent values of each header name in deterministic sorted key order.
    pub fn to_patch(&self) -> HeaderPatch {
        let mut keys: Vec<&String> = self.entries.keys().collect();
        keys.sort_unstable();
        let mut patch = HeaderPatch::new();
        for key in keys {
            if let Some((k, values)) = self.entries.get(key) {
                let mut iter = values.iter();
                if let Some(first) = iter.next() {
                    patch.insert(k.clone(), Some(first.clone()));
                    for extra in iter {
                        patch.push_append(k.clone(), extra.clone());
                    }
                }
            }
        }
        patch
    }
}

/// Applies a single [`HeaderPatch`] onto `headers` in place.
pub(crate) fn apply_header_patch(headers: &mut HttpHeaders, patch: &HeaderPatch) {
    for (key, op) in &patch.entries {
        match op {
            HeaderPatchOp::Set(v) => headers.set(key.clone(), v.clone()),
            HeaderPatchOp::Append(v) => headers.append(key.clone(), v.clone()),
            HeaderPatchOp::Omit => {
                headers.remove(key);
            }
        }
    }
}

/// Merges a sequence of [`HeaderPatch`] sources case-insensitively from lowest to highest
/// precedence, honoring `Set`, `Append`, and `Omit` operations and fast-pathing 0 and 1 sources.
pub fn merge_headers<'a>(sources: impl IntoIterator<Item = &'a HeaderPatch>) -> HttpHeaders {
    let mut non_empty: Vec<&'a HeaderPatch> = Vec::new();
    for src in sources {
        if !src.is_empty() {
            non_empty.push(src);
        }
    }

    if non_empty.is_empty() {
        return HttpHeaders::new();
    }

    if non_empty.len() == 1 {
        let single = non_empty[0];
        if single.entries.len() == 1 {
            let mut result = HttpHeaders::new();
            let (ref k, ref op) = single.entries[0];
            match op {
                HeaderPatchOp::Set(val) => result.set(k.clone(), val.clone()),
                HeaderPatchOp::Append(val) => result.append(k.clone(), val.clone()),
                HeaderPatchOp::Omit => {}
            }
            return result;
        }
    }

    let mut result = HttpHeaders::new();
    for src in non_empty {
        for (key, op) in &src.entries {
            match op {
                HeaderPatchOp::Set(v) => result.set(key.clone(), v.clone()),
                HeaderPatchOp::Append(v) => result.append(key.clone(), v.clone()),
                HeaderPatchOp::Omit => {
                    result.remove(key);
                }
            }
        }
    }
    result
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
    /// populated and matches `self.no_proxy`, falling back to lazy compilation if `no_proxy`
    /// was populated or mutated directly.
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
        compile_no_proxy(entries).matches(url)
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

/// Schema validation error for [`HttpConfig`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigValidationError {
    pub field: String,
    pub message: String,
}

impl fmt::Display for ConfigValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid config field `{}`: {}", self.field, self.message)
    }
}

impl std::error::Error for ConfigValidationError {}

/// Validates an [`HttpConfig`] against the static/instance schema constraints.
pub fn validate_http_config(config: &HttpConfig) -> Result<(), ConfigValidationError> {
    if let Some(ref retry) = config.retry
        && let Some(factor) = retry.backoff_factor
        && (!factor.is_finite() || factor < 1.0)
    {
        return Err(ConfigValidationError {
            field: "retry.backoffFactor".to_owned(),
            message: "backoffFactor must be a finite number >= 1".to_owned(),
        });
    }
    if let Some(ref no_proxy) = config.no_proxy {
        for entry in no_proxy {
            if entry.is_empty() {
                return Err(ConfigValidationError {
                    field: "noProxy".to_owned(),
                    message: "noProxy entries must be non-empty strings".to_owned(),
                });
            }
        }
    }
    if let Some(ref tls) = config.tls {
        for pem in &tls.custom_ca_certs_pem {
            if pem.is_empty() {
                return Err(ConfigValidationError {
                    field: "tls".to_owned(),
                    message: "custom CA PEM entry must not be empty".to_owned(),
                });
            }
        }
        for der in &tls.custom_ca_certs_der {
            if der.is_empty() {
                return Err(ConfigValidationError {
                    field: "tls".to_owned(),
                    message: "custom CA DER entry must not be empty".to_owned(),
                });
            }
        }
        #[cfg(not(target_arch = "wasm32"))]
        crate::tls::build_rustls_client_config(tls, vec![b"http/1.1".to_vec()]).map_err(|e| {
            ConfigValidationError {
                field: "tls".to_owned(),
                message: e.to_string(),
            }
        })?;
    }
    Ok(())
}

/// Returns the declarative [`SchemaType`] describing [`HttpConfig`] (matching
/// `Http.Config` and `ctx.std.http.Config` schemas).
pub fn http_config_schema(allow_base_url: bool) -> SchemaType {
    let string_schema = || SchemaType::String {
        min_len: None,
        max_len: None,
        one_of: None,
    };
    let non_empty_string_schema = || SchemaType::String {
        min_len: Some(1),
        max_len: None,
        one_of: None,
    };
    let natural_u64_schema = || SchemaType::Number {
        min: Some(0.0),
        max: Some(u64::MAX as f64),
        integer: true,
    };

    let retry_schema = SchemaType::object()
        .field(
            "maxRetries",
            SchemaType::Number {
                min: Some(0.0),
                max: Some(u32::MAX as f64),
                integer: true,
            },
            false,
        )
        .field("delay", natural_u64_schema(), false)
        .field("maxDelay", natural_u64_schema(), false)
        .field(
            "backoffFactor",
            SchemaType::Number {
                min: Some(1.0),
                max: None,
                integer: false,
            },
            false,
        )
        .field("jitter", SchemaType::Boolean, false)
        .field(
            "methods",
            SchemaType::Array {
                items: Box::new(string_schema()),
                max_items: None,
            },
            false,
        )
        .field(
            "statusCodes",
            SchemaType::Array {
                items: Box::new(SchemaType::Number {
                    min: Some(0.0),
                    max: Some(u16::MAX as f64),
                    integer: true,
                }),
                max_items: None,
            },
            false,
        )
        .lenient()
        .build();

    let mut builder = SchemaType::object();
    if allow_base_url {
        builder = builder.field("baseUrl", string_schema(), false);
    }
    builder
        .field(
            "headers",
            SchemaType::Map {
                values: Box::new(string_schema()),
            },
            false,
        )
        .field("timeout", natural_u64_schema(), false)
        .field("connectTimeout", natural_u64_schema(), false)
        .field("headersTimeout", natural_u64_schema(), false)
        .field("bodyTimeout", natural_u64_schema(), false)
        .field(
            "redirect",
            SchemaType::String {
                min_len: None,
                max_len: None,
                one_of: Some(vec![
                    "follow".to_owned(),
                    "manual".to_owned(),
                    "error".to_owned(),
                ]),
            },
            false,
        )
        .field(
            "maxRedirects",
            SchemaType::Number {
                min: Some(0.0),
                max: Some(usize::MAX as f64),
                integer: true,
            },
            false,
        )
        .field(
            "maxBodyBytes",
            SchemaType::Number {
                min: Some(0.0),
                max: Some(usize::MAX as f64),
                integer: true,
            },
            false,
        )
        .field(
            "maxSseEventBytes",
            SchemaType::Number {
                min: Some(0.0),
                max: Some(usize::MAX as f64),
                integer: true,
            },
            false,
        )
        .field("autoDecompress", SchemaType::Boolean, false)
        .field(
            "maxDecompressionRatio",
            SchemaType::Number {
                min: Some(0.0),
                max: Some(usize::MAX as f64),
                integer: true,
            },
            false,
        )
        .field("keepAlive", SchemaType::Boolean, false)
        .field("proxyAgent", string_schema(), false)
        .field(
            "noProxy",
            SchemaType::Array {
                items: Box::new(non_empty_string_schema()),
                max_items: None,
            },
            false,
        )
        .field(
            "retry",
            SchemaType::Optional {
                inner: Box::new(retry_schema),
            },
            false,
        )
        .lenient()
        .build()
}

fn schema_error_to_config_error(err: SchemaError) -> ConfigValidationError {
    let field = if err.path == "$" {
        "<root>".to_owned()
    } else {
        err.path.strip_prefix("$.").unwrap_or(&err.path).to_owned()
    };
    ConfigValidationError {
        field,
        message: err.message,
    }
}

/// Validates raw config values (matching `Http.Config` and `ctx.std.http.Config` schemas)
/// against [`http_config_schema`] and materializes an [`HttpConfig`].
pub fn validate_raw_config_json(
    value: &ConfigValue,
    allow_base_url: bool,
) -> Result<HttpConfig, ConfigValidationError> {
    http_config_schema(allow_base_url)
        .validate(value)
        .map_err(schema_error_to_config_error)?;

    let mut cfg = HttpConfig::default();

    if allow_base_url && let Some(s) = value.get("baseUrl").and_then(ConfigValue::as_str) {
        cfg.base_url = Some(s.to_owned());
    }

    if let Some(entries) = value.get("headers").and_then(ConfigValue::as_object) {
        for (k, val) in entries {
            if let Some(s) = val.as_str() {
                cfg.headers.insert(k.clone(), Some(s.to_owned()));
            }
        }
    }

    if let Some(v) = value.get("timeout") {
        cfg.timeout = Some(parse_natural_u64(v, "timeout")?);
    }

    if let Some(v) = value.get("connectTimeout") {
        cfg.connect_timeout = Some(parse_natural_u64(v, "connectTimeout")?);
    }

    if let Some(v) = value.get("headersTimeout") {
        cfg.headers_timeout = Some(parse_natural_u64(v, "headersTimeout")?);
    }

    if let Some(v) = value.get("bodyTimeout") {
        cfg.body_timeout = Some(parse_natural_u64(v, "bodyTimeout")?);
    }

    if let Some(v) = value.get("redirect") {
        let mode = match v.as_str() {
            Some("follow") => RedirectMode::Follow,
            Some("manual") => RedirectMode::Manual,
            Some("error") => RedirectMode::Error,
            _ => {
                return Err(ConfigValidationError {
                    field: "redirect".to_owned(),
                    message: "expected one of \"follow\", \"manual\", \"error\"".to_owned(),
                });
            }
        };
        cfg.redirect = Some(mode);
    }

    if let Some(v) = value.get("maxRedirects") {
        let raw = parse_natural_u64(v, "maxRedirects")?;
        let max_redirects = usize::try_from(raw).map_err(|_| ConfigValidationError {
            field: "maxRedirects".to_owned(),
            message: "maxRedirects exceeds supported range".to_owned(),
        })?;
        cfg.max_redirects = Some(max_redirects);
    }

    if let Some(v) = value.get("maxBodyBytes") {
        let raw = parse_natural_u64(v, "maxBodyBytes")?;
        let max_body_bytes = usize::try_from(raw).map_err(|_| ConfigValidationError {
            field: "maxBodyBytes".to_owned(),
            message: "maxBodyBytes exceeds supported range".to_owned(),
        })?;
        cfg.max_body_bytes = Some(max_body_bytes);
    }

    if let Some(v) = value.get("maxSseEventBytes") {
        let raw = parse_natural_u64(v, "maxSseEventBytes")?;
        let max_sse_event_bytes = usize::try_from(raw).map_err(|_| ConfigValidationError {
            field: "maxSseEventBytes".to_owned(),
            message: "maxSseEventBytes exceeds supported range".to_owned(),
        })?;
        cfg.max_sse_event_bytes = Some(max_sse_event_bytes);
    }

    if let Some(ConfigValue::Bool(b)) = value.get("autoDecompress") {
        cfg.auto_decompress = Some(*b);
    }

    if let Some(v) = value.get("maxDecompressionRatio") {
        let raw = parse_natural_u64(v, "maxDecompressionRatio")?;
        let max_ratio = usize::try_from(raw).map_err(|_| ConfigValidationError {
            field: "maxDecompressionRatio".to_owned(),
            message: "maxDecompressionRatio exceeds supported range".to_owned(),
        })?;
        cfg.max_decompression_ratio = Some(max_ratio);
    }

    if let Some(ConfigValue::Bool(b)) = value.get("keepAlive") {
        cfg.keep_alive = Some(*b);
    }

    if let Some(s) = value.get("proxyAgent").and_then(ConfigValue::as_str) {
        cfg.proxy_agent = Some(s.to_owned());
    }

    if let Some(arr) = value.get("noProxy").and_then(ConfigValue::as_array) {
        let out = arr
            .iter()
            .filter_map(|item| item.as_str().map(str::to_owned))
            .collect();
        cfg.no_proxy = Some(out);
        cfg.precompile_no_proxy();
    }

    if let Some(v) = value.get("retry")
        && !matches!(v, ConfigValue::Null)
    {
        let mut retry = RetryConfig::default();
        if let Some(mr) = v.get("maxRetries") {
            retry.max_retries = Some(parse_natural_u64(mr, "retry.maxRetries")? as u32);
        }
        if let Some(d) = v.get("delay") {
            retry.delay = Some(parse_natural_u64(d, "retry.delay")?);
        }
        if let Some(md) = v.get("maxDelay") {
            retry.max_delay = Some(parse_natural_u64(md, "retry.maxDelay")?);
        }
        if let Some(bf) = v.get("backoffFactor") {
            retry.backoff_factor = Some(parse_finite_f64(bf, "retry.backoffFactor")?);
        }
        if let Some(ConfigValue::Bool(j)) = v.get("jitter") {
            retry.jitter = Some(*j);
        }
        if let Some(arr) = v.get("methods").and_then(ConfigValue::as_array) {
            retry.methods = Some(
                arr.iter()
                    .filter_map(|item| item.as_str().map(str::to_owned))
                    .collect(),
            );
        }
        if let Some(arr) = v.get("statusCodes").and_then(ConfigValue::as_array) {
            let mut codes = Vec::with_capacity(arr.len());
            for item in arr {
                codes.push(parse_natural_u64(item, "retry.statusCodes")? as u16);
            }
            retry.status_codes = Some(codes);
        }
        cfg.retry = Some(retry);
    }

    validate_http_config(&cfg)?;
    Ok(cfg)
}

fn parse_natural_u64(v: &ConfigValue, field: &str) -> Result<u64, ConfigValidationError> {
    match v {
        ConfigValue::Int(i) if *i >= 0 => Ok(*i as u64),
        ConfigValue::Float(f)
            if f.is_finite() && *f >= 0.0 && f.fract() == 0.0 && *f <= u64::MAX as f64 =>
        {
            Ok(*f as u64)
        }
        _ => Err(ConfigValidationError {
            field: field.to_owned(),
            message: "expected non-negative integer".to_owned(),
        }),
    }
}

fn parse_finite_f64(v: &ConfigValue, field: &str) -> Result<f64, ConfigValidationError> {
    match v {
        ConfigValue::Int(i) => Ok(*i as f64),
        ConfigValue::Float(f) if f.is_finite() => Ok(*f),
        _ => Err(ConfigValidationError {
            field: field.to_owned(),
            message: "expected finite number".to_owned(),
        }),
    }
}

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

    pub fn param(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.params.push((key.into(), Some(value.into())));
        self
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

/// Normalizes standard HTTP methods per Fetch spec (`DELETE`, `GET`, `HEAD`, `OPTIONS`, `POST`, `PUT`).
pub fn normalize_method(method: &str) -> String {
    let upper = method.to_ascii_uppercase();
    match upper.as_str() {
        "DELETE" | "GET" | "HEAD" | "OPTIONS" | "POST" | "PUT" => upper,
        _ => method.to_owned(),
    }
}

/// Strips embedded username and password credentials from a URL string for safe diagnostics.
///
/// Uses a zero-regex fallback when `url` cannot be parsed by [`Url::parse`] so malformed URLs
/// still have authority userinfo before `@` redacted.
pub fn sanitize_url(url: &str) -> String {
    match Url::parse(url) {
        Ok(parsed) => sanitize_parsed_url(&parsed),
        Err(_) => sanitize_unparseable_url(url),
    }
}

fn sanitize_unparseable_url(url: &str) -> String {
    let authority_start = if let Some(idx) = url.find("://") {
        idx + 3
    } else if url.starts_with("//") {
        2
    } else {
        return url.to_owned();
    };

    let rest = &url[authority_start..];
    let authority_end = rest.find(['/', '\\', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];

    let Some(at_pos) = authority.rfind('@') else {
        return url.to_owned();
    };

    let mut out = String::with_capacity(url.len().saturating_sub(at_pos + 1));
    out.push_str(&url[..authority_start]);
    out.push_str(&rest[at_pos + 1..]);
    out
}

/// Redacts embedded URL credentials (`scheme://user:pass@host`) inside arbitrary diagnostic text
/// without using regular expressions.
pub fn sanitize_text(text: &str) -> String {
    let mut out: Option<String> = None;
    let mut cursor = 0usize;

    while let Some(rel_sep) = text[cursor..].find("://") {
        let scheme_end = cursor + rel_sep + 3;
        let rest = &text[scheme_end..];
        let authority_end = rest
            .find(|c: char| {
                matches!(
                    c,
                    '/' | '\\'
                        | '?'
                        | '#'
                        | ' '
                        | '\t'
                        | '\r'
                        | '\n'
                        | '"'
                        | '\''
                        | ')'
                        | '>'
                        | ','
                )
            })
            .unwrap_or(rest.len());
        let authority = &rest[..authority_end];
        if let Some(at_pos) = authority.rfind('@') {
            let buf = out.get_or_insert_with(|| String::with_capacity(text.len()));
            buf.push_str(&text[cursor..scheme_end]);
            cursor = scheme_end + at_pos + 1;
        } else {
            if let Some(buf) = out.as_mut() {
                buf.push_str(&text[cursor..scheme_end + authority_end]);
            }
            cursor = scheme_end + authority_end;
        }
    }

    match out {
        Some(mut buf) => {
            buf.push_str(&text[cursor..]);
            buf
        }
        None => text.to_owned(),
    }
}

/// Strips embedded username and password credentials from a parsed [`Url`].
pub fn sanitize_parsed_url(url: &Url) -> String {
    if url.username().is_empty() && url.password().is_none() {
        return url.as_str().to_owned();
    }
    let mut sanitized = url.clone();
    let _ = sanitized.set_username("");
    let _ = sanitized.set_password(None);
    sanitized.into()
}

/// Resolves a target URL against optional `base_url`, rewrites `http(s)` to `ws(s)` for WebSockets,
/// and appends non-null query parameters.
pub fn resolve_url(
    raw: &str,
    base_url: Option<&str>,
    params: &[(String, Option<String>)],
    is_websocket: bool,
) -> Result<Url, HttpError> {
    let mut url = match base_url {
        Some(base) => {
            let base_parsed = Url::parse(base).map_err(|_| {
                HttpError::invalid_url(format!("Invalid base URL: {}", sanitize_url(base)))
            })?;
            base_parsed.join(raw).map_err(|_| {
                HttpError::invalid_url(format!("Invalid URL: {}", sanitize_url(raw)))
            })?
        }
        None => Url::parse(raw)
            .map_err(|_| HttpError::invalid_url(format!("Invalid URL: {}", sanitize_url(raw))))?,
    };

    if is_websocket {
        match url.scheme() {
            "http" => {
                let _ = url.set_scheme("ws");
            }
            "https" => {
                let _ = url.set_scheme("wss");
            }
            _ => {}
        }
    }

    if !params.is_empty() {
        let mut pairs = url.query_pairs_mut();
        for (key, value) in params {
            if let Some(val) = value {
                pairs.append_pair(key, val);
            }
        }
    }

    Ok(url)
}

/// Default port for a URL scheme.
pub fn default_port(scheme: &str) -> Option<u16> {
    match scheme {
        "http" | "ws" => Some(80),
        "https" | "wss" => Some(443),
        _ => None,
    }
}

/// Compiled `noProxy` rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledNoProxyRule {
    pub domain: String,
    pub dot_domain: String,
    pub port: Option<u16>,
}

/// Compiled `noProxy` rule set.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CompiledNoProxy {
    pub has_wildcard: bool,
    pub rules: Vec<CompiledNoProxyRule>,
}

impl CompiledNoProxy {
    /// Returns `true` if `url` matches this compiled `noProxy` rule set and should bypass
    /// `proxy_agent`. Performs zero heap allocations on the hot path.
    #[inline]
    pub fn matches(&self, url: &Url) -> bool {
        if self.has_wildcard {
            return true;
        }
        if self.rules.is_empty() {
            return false;
        }
        let Some(raw_host) = url.host_str() else {
            return false;
        };
        let hostname = raw_host.strip_suffix('.').unwrap_or(raw_host).as_bytes();
        let host_len = hostname.len();
        if host_len == 0 {
            return false;
        }
        let host_last = hostname[host_len - 1];
        let mut port: Option<Option<u16>> = None;

        for rule in &self.rules {
            let domain = rule.domain.as_bytes();
            let Some(&domain_last) = domain.last() else {
                continue;
            };
            let domain_len = domain.len();
            if host_len < domain_len || host_last != domain_last {
                continue;
            }
            let prefix_len = host_len - domain_len;
            if prefix_len > 0 && hostname[prefix_len - 1] != b'.' {
                continue;
            }
            if &hostname[prefix_len..] != domain {
                continue;
            }
            if let Some(rule_port) = rule.port {
                let resolved_port =
                    *port.get_or_insert_with(|| url.port().or_else(|| default_port(url.scheme())));
                if resolved_port != Some(rule_port) {
                    continue;
                }
            }
            return true;
        }
        false
    }
}

/// Compiles `noProxy` host/port patterns into a [`CompiledNoProxy`] matcher.
pub fn compile_no_proxy(entries: &[String]) -> CompiledNoProxy {
    let mut rules = Vec::new();
    let mut has_wildcard = false;

    for raw in entries {
        if raw == "*" {
            has_wildcard = true;
            break;
        }
        let owned;
        let entry = if raw.find(':') != raw.rfind(':') && !raw.starts_with('[') {
            owned = format!("[{raw}]");
            owned.as_str()
        } else {
            raw.as_str()
        };

        let Some((host_part, port)) = split_no_proxy_entry(entry) else {
            continue;
        };

        let Ok(parsed) = Url::parse(&format!("http://{host_part}")) else {
            continue;
        };
        let Some(hostname) = parsed.host_str() else {
            continue;
        };
        let domain = hostname
            .strip_prefix("*.")
            .or_else(|| hostname.strip_prefix('.'))
            .unwrap_or(hostname);
        let domain = domain.strip_suffix('.').unwrap_or(domain).to_owned();
        if domain.is_empty() {
            continue;
        }

        rules.push(CompiledNoProxyRule {
            dot_domain: format!(".{domain}"),
            domain,
            port,
        });
    }

    CompiledNoProxy {
        has_wildcard,
        rules,
    }
}

fn split_no_proxy_entry(entry: &str) -> Option<(&str, Option<u16>)> {
    if entry.is_empty() {
        return None;
    }

    if entry.starts_with('[') {
        let close = entry.find(']')?;
        let host = &entry[..=close];
        let inner = &entry[1..close];
        if inner.is_empty()
            || !inner
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
        {
            return None;
        }
        let rest = &entry[close + 1..];
        if rest.is_empty() {
            return Some((host, None));
        }
        let port_str = rest.strip_prefix(':')?;
        if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let port = port_str.parse::<u16>().ok()?;
        return Some((host, Some(port)));
    }

    let (host, port_opt) = match entry.rfind(':') {
        Some(idx) => {
            let port_str = &entry[idx + 1..];
            if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let port = port_str.parse::<u16>().ok()?;
            (&entry[..idx], Some(port))
        }
        None => (entry, None),
    };

    if host.is_empty() {
        return None;
    }
    let valid_host = host.chars().all(|c| {
        c.is_ascii_alphanumeric()
            || matches!(c, '_' | '.' | '*' | '-')
            || ('\u{0080}'..='\u{ffff}').contains(&c)
    });
    if !valid_host {
        return None;
    }

    Some((host, port_opt))
}

/// Returns `true` if `url` matches any entry in `no_proxy` and should bypass `proxy_agent`.
pub fn bypass_proxy(url: &Url, no_proxy: Option<&[String]>) -> bool {
    let Some(entries) = no_proxy else {
        return false;
    };
    if entries.is_empty() {
        return false;
    }
    compile_no_proxy(entries).matches(url)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiled_no_proxy_matches_all_rules() {
        let rules = vec![
            "example.com".to_owned(),
            ".corp.local".to_owned(),
            "*.wild.internal".to_owned(),
            "port-only.test:8080".to_owned(),
            "default-http.test:80".to_owned(),
            "default-https.test:443".to_owned(),
            "[::1]".to_owned(),
            "[2001:db8::1]:9443".to_owned(),
        ];
        let compiled = compile_no_proxy(&rules);

        let cases = [
            ("http://example.com/a", true),
            ("https://sub.example.com./a", true),
            ("https://notexample.com/a", false),
            ("http://corp.local/", true),
            ("http://a.b.corp.local/", true),
            ("https://svc.wild.internal/", true),
            ("http://port-only.test:8080/", true),
            ("http://port-only.test:9090/", false),
            ("http://default-http.test/", true),
            ("ws://default-http.test/ws", true),
            ("https://default-http.test/", false),
            ("https://default-https.test/", true),
            ("wss://default-https.test/ws", true),
            ("http://[::1]:3000/", true),
            ("https://[2001:db8::1]:9443/", true),
            ("https://[2001:db8::1]:443/", false),
        ];

        for (raw, expected) in cases {
            let url = Url::parse(raw).unwrap();
            assert_eq!(
                compiled.matches(&url),
                expected,
                "compiled mismatch for {raw}"
            );
            assert_eq!(
                bypass_proxy(&url, Some(&rules)),
                expected,
                "bypass_proxy mismatch for {raw}"
            );
        }

        let wild = compile_no_proxy(&["*".to_owned()]);
        assert!(wild.matches(&Url::parse("https://anything.invalid/").unwrap()));
    }

    #[test]
    fn http_config_direct_no_proxy_mutation_invalidates_cache() {
        let mut cfg = RequestConfig::new()
            .no_proxy(vec!["internal.local".to_owned()])
            .config;
        assert!(cfg.compiled_no_proxy().is_some());

        let internal = Url::parse("https://api.internal.local/v1").unwrap();
        let added = Url::parse("https://added.local/v1").unwrap();
        assert!(cfg.bypass_proxy(&internal));
        assert!(!cfg.bypass_proxy(&added));

        // Direct in-place push invalidates the precompiled snapshot.
        cfg.no_proxy
            .as_mut()
            .unwrap()
            .push("added.local".to_owned());
        assert!(cfg.compiled_no_proxy().is_none());
        assert!(cfg.bypass_proxy(&internal));
        assert!(cfg.bypass_proxy(&added));

        // Direct in-place replacement invalidates the precompiled snapshot.
        cfg.no_proxy.as_mut().unwrap()[0] = "other.local".to_owned();
        assert!(!cfg.bypass_proxy(&internal));
        assert!(cfg.bypass_proxy(&Url::parse("https://other.local/").unwrap()));

        // Direct mutation to empty or None disables bypass.
        cfg.no_proxy.as_mut().unwrap().clear();
        assert!(!cfg.bypass_proxy(&added));
        cfg.no_proxy = None;
        assert!(!cfg.bypass_proxy(&added));
    }

    #[test]
    fn http_config_merge_all_reuses_fresh_cache_and_recompiles_stale() {
        let base = RequestConfig::new()
            .no_proxy(vec!["internal.local".to_owned()])
            .config;
        let base_arc = base
            .compiled_no_proxy()
            .expect("base should be precompiled");

        let merged = HttpConfig::merge_all([&base, &HttpConfig::default()]);
        let merged_arc = merged
            .compiled_no_proxy()
            .expect("merged should reuse precompiled cache");
        assert!(Arc::ptr_eq(&base_arc, &merged_arc));

        // Mutating `base.no_proxy` directly causes `merge_all` to recompile cleanly.
        let mut mutated = base.clone();
        mutated
            .no_proxy
            .as_mut()
            .unwrap()
            .push("extra.local".to_owned());
        let remerged = HttpConfig::merge_all([&mutated]);
        let remerged_arc = remerged
            .compiled_no_proxy()
            .expect("remerged should compile mutated rules");
        assert!(!Arc::ptr_eq(&base_arc, &remerged_arc));
        assert!(remerged.bypass_proxy(&Url::parse("https://extra.local/").unwrap()));
    }

    #[test]
    fn http_config_postcard_round_trip_identical_with_precompiled_cache() {
        let raw = HttpConfig {
            base_url: Some("https://api.example.com".to_owned()),
            timeout: Some(1500),
            keep_alive: Some(true),
            proxy_agent: Some("http://127.0.0.1:8080".to_owned()),
            no_proxy: Some(vec!["localhost".to_owned(), ".corp.local".to_owned()]),
            headers: HeaderPatch::new().set("x-a", "1"),
            retry: Some(RetryConfig {
                max_retries: Some(3),
                ..RetryConfig::default()
            }),
            ..HttpConfig::default()
        };
        let mut precompiled = raw.clone();
        precompiled.precompile_no_proxy();
        assert!(raw.compiled_no_proxy().is_none());
        assert!(precompiled.compiled_no_proxy().is_some());
        assert_eq!(raw, precompiled);

        let raw_bytes = to_postcard_bytes(&raw).unwrap();
        let precompiled_bytes = to_postcard_bytes(&precompiled).unwrap();
        assert_eq!(raw_bytes, precompiled_bytes);

        let decoded: HttpConfig = from_postcard_bytes(&precompiled_bytes).unwrap();
        assert_eq!(decoded, precompiled);
        assert!(decoded.compiled_no_proxy().is_none());
        assert!(decoded.bypass_proxy(&Url::parse("http://svc.corp.local/").unwrap()));
    }

    #[test]
    fn sanitize_url_strips_credentials_from_valid_and_malformed_urls() {
        assert_eq!(
            sanitize_url("https://alice:secret@example.com:8443/v1?email=a@b"),
            "https://example.com:8443/v1?email=a@b"
        );
        // Unparseable port
        assert_eq!(
            sanitize_url("http://alice:secret@127.0.0.1:99999/path?k=1@2"),
            "http://127.0.0.1:99999/path?k=1@2"
        );
        // Unparseable host with spaces
        assert_eq!(
            sanitize_url("http://alice:secret@bad host/path?a=b@c"),
            "http://bad host/path?a=b@c"
        );
        // Multiple `@` in authority (unencoded `@` in password)
        assert_eq!(
            sanitize_url("http://alice:p@ss@bad host/x"),
            "http://bad host/x"
        );
        // Broken IPv6 bracket
        assert_eq!(
            sanitize_url("socks5://alice:secret@[::1:bad/x"),
            "socks5://[::1:bad/x"
        );
        // Scheme-relative malformed URL
        assert_eq!(
            sanitize_url("//alice:secret@bad host/path"),
            "//bad host/path"
        );
        // No userinfo in authority; `@` in query must stay intact
        assert_eq!(
            sanitize_url("http://example.com:99999/path?email=alice@example.com"),
            "http://example.com:99999/path?email=alice@example.com"
        );
        // Plain non-URL string unchanged
        assert_eq!(sanitize_url("alice@example.com"), "alice@example.com");
    }

    #[test]
    fn sanitize_text_redacts_embedded_urls_without_touching_plain_emails() {
        let input =
            "dial http://u:p@proxy.local:8080/a and https://a:b@bad:99999/b for user@corp.test";
        assert_eq!(
            sanitize_text(input),
            "dial http://proxy.local:8080/a and https://bad:99999/b for user@corp.test"
        );
    }

    #[test]
    fn resolve_url_redacts_credentials_in_parse_errors() {
        let err =
            resolve_url("http://alice:secret@127.0.0.1:99999/x", None, &[], false).unwrap_err();
        assert_eq!(err.code(), Some(crate::error::HttpErrorCode::ConfigError));
        assert!(!err.to_string().contains("alice"));
        assert!(!err.to_string().contains("secret"));
        assert!(err.to_string().contains("http://127.0.0.1:99999/x"));

        let base_err =
            resolve_url("/v1", Some("http://bob:pw@bad host:99999"), &[], false).unwrap_err();
        assert_eq!(
            base_err.code(),
            Some(crate::error::HttpErrorCode::ConfigError)
        );
        assert!(!base_err.to_string().contains("bob"));
        assert!(!base_err.to_string().contains("pw"));
        assert!(base_err.to_string().contains("http://bad host:99999"));
    }

    #[test]
    fn merge_all_and_validate_raw_config_json_handle_split_timeouts_redirects_and_jitter() {
        let base = HttpConfig {
            timeout: Some(5000),
            connect_timeout: Some(1000),
            headers_timeout: Some(2000),
            body_timeout: Some(3000),
            redirect: Some(RedirectMode::Manual),
            max_redirects: Some(5),
            retry: Some(RetryConfig {
                max_retries: Some(3),
                jitter: Some(true),
                ..RetryConfig::default()
            }),
            ..HttpConfig::default()
        };
        let child = HttpConfig {
            headers_timeout: Some(2500),
            body_timeout: Some(0),
            redirect: Some(RedirectMode::Error),
            max_redirects: Some(0),
            retry: Some(RetryConfig {
                jitter: Some(false),
                ..RetryConfig::default()
            }),
            ..HttpConfig::default()
        };

        let merged = HttpConfig::merge_all([&base, &child]);
        assert_eq!(merged.timeout, Some(5000));
        assert_eq!(merged.connect_timeout, Some(1000));
        assert_eq!(merged.headers_timeout, Some(2500));
        assert_eq!(merged.body_timeout, Some(0));
        assert_eq!(merged.redirect, Some(RedirectMode::Error));
        assert_eq!(merged.max_redirects, Some(0));
        assert_eq!(merged.retry.as_ref().unwrap().max_retries, Some(3));
        assert_eq!(merged.retry.as_ref().unwrap().jitter, Some(false));

        // RequestConfig builder + effective_redirect inheritance
        let default_req = RequestConfig::new();
        assert_eq!(default_req.effective_redirect(&base), RedirectMode::Manual);
        assert_eq!(
            RequestConfig::new()
                .redirect(RedirectMode::Follow)
                .effective_redirect(&base),
            RedirectMode::Follow
        );
        let built = RequestConfig::new()
            .connect_timeout(150)
            .headers_timeout(250)
            .body_timeout(350)
            .redirect(RedirectMode::Manual)
            .max_redirects(2);
        assert_eq!(built.config.connect_timeout, Some(150));
        assert_eq!(built.config.headers_timeout, Some(250));
        assert_eq!(built.config.body_timeout, Some(350));
        assert_eq!(built.config.redirect, Some(RedirectMode::Manual));
        assert_eq!(built.redirect, RedirectMode::Manual);
        assert_eq!(built.config.max_redirects, Some(2));

        // Valid camelCase ConfigValue parsing
        let raw_valid = ConfigValue::object(vec![
            ("connectTimeout".into(), ConfigValue::Int(1200)),
            ("headersTimeout".into(), ConfigValue::Int(2400)),
            ("bodyTimeout".into(), ConfigValue::Int(0)),
            ("redirect".into(), ConfigValue::String("manual".into())),
            ("maxRedirects".into(), ConfigValue::Int(0)),
            (
                "retry".into(),
                ConfigValue::object(vec![
                    ("maxRetries".into(), ConfigValue::Int(2)),
                    ("jitter".into(), ConfigValue::Bool(false)),
                ]),
            ),
        ]);
        let parsed = validate_raw_config_json(&raw_valid, true).unwrap();
        assert_eq!(parsed.connect_timeout, Some(1200));
        assert_eq!(parsed.headers_timeout, Some(2400));
        assert_eq!(parsed.body_timeout, Some(0));
        assert_eq!(parsed.redirect, Some(RedirectMode::Manual));
        assert_eq!(parsed.max_redirects, Some(0));
        assert_eq!(parsed.retry.as_ref().unwrap().jitter, Some(false));

        // Postcard round-trip preserves all new fields
        let bytes = to_postcard_bytes(&parsed).unwrap();
        let decoded: HttpConfig = from_postcard_bytes(&bytes).unwrap();
        assert_eq!(decoded, parsed);

        // Invalid camelCase values are rejected with matching field names
        let invalid_cases: Vec<(&str, ConfigValue)> = vec![
            (
                "connectTimeout",
                ConfigValue::object(vec![("connectTimeout".into(), ConfigValue::Int(-1))]),
            ),
            (
                "headersTimeout",
                ConfigValue::object(vec![("headersTimeout".into(), ConfigValue::Float(12.5))]),
            ),
            (
                "bodyTimeout",
                ConfigValue::object(vec![(
                    "bodyTimeout".into(),
                    ConfigValue::String("100".into()),
                )]),
            ),
            (
                "redirect",
                ConfigValue::object(vec![(
                    "redirect".into(),
                    ConfigValue::String("auto".into()),
                )]),
            ),
            (
                "maxRedirects",
                ConfigValue::object(vec![("maxRedirects".into(), ConfigValue::Int(-5))]),
            ),
            (
                "retry.jitter",
                ConfigValue::object(vec![(
                    "retry".into(),
                    ConfigValue::object(vec![("jitter".into(), ConfigValue::String("yes".into()))]),
                )]),
            ),
        ];

        for (expected_field, raw) in invalid_cases {
            let err = validate_raw_config_json(&raw, true).unwrap_err();
            assert_eq!(err.field, expected_field, "unexpected error field: {err:?}");
        }
    }

    #[test]
    fn http_config_schema_validates_headers_map_declaratively() {
        let schema = http_config_schema(true);

        // Verify `headers` is declared as a SchemaType::Map of strings
        let SchemaType::Object { ref fields, .. } = schema else {
            panic!("expected Object schema for HttpConfig");
        };
        assert!(
            matches!(
                fields.get("headers").map(|f| &f.schema),
                Some(SchemaType::Map { .. })
            ),
            "expected headers field to use SchemaType::Map"
        );

        let invalid = ConfigValue::object(vec![(
            "headers".into(),
            ConfigValue::object(vec![
                ("x-valid".into(), ConfigValue::String("ok".into())),
                ("x-count".into(), ConfigValue::Int(42)),
                ("x-flag".into(), ConfigValue::Bool(true)),
            ]),
        )]);

        let errs = schema.validate_all(&invalid).unwrap_err();
        assert_eq!(errs.len(), 2);
        assert_eq!(errs[0].path, "$.headers.x-count");
        assert_eq!(errs[0].message, "expected string, got number");
        assert_eq!(errs[1].path, "$.headers.x-flag");
        assert_eq!(errs[1].message, "expected string, got boolean");

        let cfg_err = validate_raw_config_json(&invalid, true).unwrap_err();
        assert_eq!(cfg_err.field, "headers.x-count");
        assert_eq!(cfg_err.message, "expected string, got number");
    }

    #[test]
    fn http_headers_case_insensitive_o1_lookups_long_keys_and_deterministic_serde() {
        let mut h1 = HttpHeaders::new();
        h1.set("X-Custom-Header", "first");
        h1.append("x-custom-header", "second");
        h1.set("Content-Type", "application/json");
        h1.set("Accept", "*/*");

        // Header name exceeding the 64-byte stack buffer exercises the heap fallback path.
        let long_name = format!("X-{}", "Very-Long-Header-Segment-".repeat(4));
        assert!(long_name.len() > STACK_HEADER_KEY_LEN);
        h1.set(long_name.clone(), "long-val");

        assert_eq!(h1.get("x-custom-header"), Some("first"));
        assert_eq!(h1.get("X-CUSTOM-HEADER"), Some("first"));
        assert_eq!(
            h1.get_all("X-Custom-Header"),
            &["first".to_owned(), "second".to_owned()]
        );
        assert!(h1.contains("CONTENT-TYPE"));
        assert!(h1.contains("content-type"));
        assert!(h1.contains(&long_name.to_ascii_lowercase()));
        assert_eq!(h1.get(&long_name.to_ascii_uppercase()), Some("long-val"));

        // Overwriting an existing key in place updates original casing and replaces values.
        h1.set("CONTENT-TYPE", "text/plain");
        assert_eq!(h1.get("content-type"), Some("text/plain"));
        assert_eq!(h1.get_all("content-type"), &["text/plain".to_owned()]);

        // Insert the exact same headers in a different order and verify identical postcard,
        // JSON, and `to_patch()` output.
        let mut h2 = HttpHeaders::new();
        h2.set("Accept", "*/*");
        h2.set(long_name.clone(), "long-val");
        h2.set("CONTENT-TYPE", "text/plain");
        h2.set("X-Custom-Header", "first");
        h2.append("X-CUSTOM-HEADER", "second");

        assert_eq!(h1, h2);
        assert_eq!(h1.to_patch(), h2.to_patch());

        let bytes1 = to_postcard_bytes(&h1).expect("postcard encode h1");
        let bytes2 = to_postcard_bytes(&h2).expect("postcard encode h2");
        assert_eq!(bytes1, bytes2, "postcard output must be deterministic");

        let decoded: HttpHeaders = from_postcard_bytes(&bytes1).expect("postcard decode");
        assert_eq!(decoded, h1);

        let json1 = serde_json::to_string(&h1).expect("json encode h1");
        let json2 = serde_json::to_string(&h2).expect("json encode h2");
        assert_eq!(json1, json2, "JSON output must be deterministic");

        let decoded_json: HttpHeaders = serde_json::from_str(&json1).expect("json decode");
        assert_eq!(decoded_json, h1);

        // Case-insensitive remove works for both standard and >64-byte names.
        assert_eq!(h1.remove("x-custom-header"), Some("first".to_owned()));
        assert!(!h1.contains("X-Custom-Header"));
        assert_eq!(
            h1.remove(&long_name.to_ascii_lowercase()),
            Some("long-val".to_owned())
        );
        assert!(!h1.contains(&long_name));
    }
}

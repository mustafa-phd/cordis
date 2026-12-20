//! Configuration, header merging, URL resolution, credential sanitization,
//! `noProxy` matching, declarative `ProxyDescriptor` types, and binary `postcard` helpers.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use cordis_config_core::{ConfigValue, SchemaError, SchemaType};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::body::RequestBody;
use crate::error::HttpError;
use crate::events::AbortSignal;

/// Serializes any internal Cordis HTTP type to compact binary `postcard` bytes.
pub fn to_postcard_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, postcard::Error> {
    postcard::to_allocvec(value)
}

/// Deserializes any internal Cordis HTTP type from binary `postcard` bytes.
pub fn from_postcard_bytes<T: for<'de> Deserialize<'de>>(
    bytes: &[u8],
) -> Result<T, postcard::Error> {
    postcard::from_bytes(bytes)
}

/// Ordered, case-insensitive HTTP header collection supporting explicit `None` entries
/// for nullable omission during config/intercept merging.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeaderPatch {
    entries: Vec<(String, Option<String>)>,
}

impl HeaderPatch {
    /// Creates an empty header patch.
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Inserts or overrides a header value.
    pub fn set(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.entries.push((name.into(), Some(value.into())));
        self
    }

    /// Marks a header for removal/omission during merging (mirrors `null`/`undefined` in JS).
    pub fn omit(mut self, name: impl Into<String>) -> Self {
        self.entries.push((name.into(), None));
        self
    }

    /// Inserts an optional header value (`Some` sets, `None` omits).
    pub fn insert(&mut self, name: impl Into<String>, value: Option<String>) {
        self.entries.push((name.into(), value));
    }

    /// Returns true if no entries are present.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the raw patch entries in insertion order.
    pub fn entries(&self) -> &[(String, Option<String>)] {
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
                .map(|(k, v)| (k.into(), v.into()))
                .collect(),
        }
    }
}

/// Resolved case-insensitive HTTP header map preserving original casing of the last writer.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpHeaders {
    /// Keyed by lowercase header name -> `(original_name, value)`.
    entries: BTreeMap<String, (String, String)>,
}

impl HttpHeaders {
    /// Creates an empty header map.
    pub fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    /// Sets a header (case-insensitively replacing any previous key).
    pub fn set(&mut self, name: impl Into<String>, value: impl Into<String>) {
        let name = name.into();
        let lower = name.to_ascii_lowercase();
        self.entries.insert(lower, (name, value.into()));
    }

    /// Builder-style header setter.
    pub fn with(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.set(name, value);
        self
    }

    /// Removes a header case-insensitively.
    pub fn remove(&mut self, name: &str) -> Option<String> {
        self.entries
            .remove(&name.to_ascii_lowercase())
            .map(|(_, v)| v)
    }

    /// Looks up a header value case-insensitively.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.entries
            .get(&name.to_ascii_lowercase())
            .map(|(_, v)| v.as_str())
    }

    /// Returns true if a header exists (case-insensitive).
    pub fn contains(&self, name: &str) -> bool {
        self.entries.contains_key(&name.to_ascii_lowercase())
    }

    /// Returns true if no headers are stored.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the number of headers.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Iterates over `(original_name, value)` pairs.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.entries.values().map(|(k, v)| (k.as_str(), v.as_str()))
    }

    /// Converts into a [`HeaderPatch`].
    pub fn to_patch(&self) -> HeaderPatch {
        let mut patch = HeaderPatch::new();
        for (k, v) in self.entries.values() {
            patch.insert(k.clone(), Some(v.clone()));
        }
        patch
    }
}

/// Merges a sequence of [`HeaderPatch`] sources case-insensitively from lowest to highest
/// precedence, honoring `None` entries as omissions and fast-pathing 0 and 1 sources.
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
            let (ref k, ref v) = single.entries[0];
            if let Some(val) = v {
                result.set(k.clone(), val.clone());
            }
            return result;
        }
    }

    let mut result = HttpHeaders::new();
    for src in non_empty {
        for (key, value) in &src.entries {
            match value {
                Some(v) => result.set(key.clone(), v.clone()),
                None => {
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

/// Shared HTTP client configuration and `std:http` intercept metadata.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct HttpConfig {
    /// Base URL against which relative request URLs are resolved.
    pub base_url: Option<String>,
    /// Default request headers merged into outgoing requests.
    pub headers: HeaderPatch,
    /// Request timeout in milliseconds before aborting with `HttpError(Timeout)`.
    pub timeout: Option<u64>,
    /// Keep-alive hint for outgoing requests.
    pub keep_alive: Option<bool>,
    /// Proxy server URL whose scheme is resolved via `Http::proxy()`.
    pub proxy_agent: Option<String>,
    /// Host patterns that bypass `proxy_agent`.
    pub no_proxy: Option<Vec<String>>,
    /// Opt-in retry policy for transient HTTP failures.
    pub retry: Option<RetryConfig>,
}

/// Alias for `std:http` intercept metadata.
pub type HttpIntercept = HttpConfig;

impl HttpConfig {
    /// Merges `configs` from lowest to highest precedence.
    pub fn merge_all<'a>(configs: impl IntoIterator<Item = &'a HttpConfig>) -> HttpConfig {
        let list: Vec<&'a HttpConfig> = configs.into_iter().collect();
        let mut merged = HttpConfig::default();
        let mut header_sources: Vec<&'a HeaderPatch> = Vec::new();
        let mut retry: Option<RetryConfig> = None;

        for cfg in &list {
            if cfg.base_url.is_some() {
                merged.base_url = cfg.base_url.clone();
            }
            if cfg.timeout.is_some() {
                merged.timeout = cfg.timeout;
            }
            if cfg.keep_alive.is_some() {
                merged.keep_alive = cfg.keep_alive;
            }
            if cfg.proxy_agent.is_some() {
                merged.proxy_agent = cfg.proxy_agent.clone();
            }
            if cfg.no_proxy.is_some() {
                merged.no_proxy = cfg.no_proxy.clone();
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
        }

        merged.headers = merge_headers(header_sources).to_patch();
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
    if let Some(ref retry) = config.retry {
        if let Some(factor) = retry.backoff_factor {
            if !factor.is_finite() || factor < 1.0 {
                return Err(ConfigValidationError {
                    field: "retry.backoffFactor".to_owned(),
                    message: "backoffFactor must be a finite number >= 1".to_owned(),
                });
            }
        }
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
            SchemaType::Object {
                fields: BTreeMap::new(),
                strict: false,
            },
            false,
        )
        .field("timeout", natural_u64_schema(), false)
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

    if allow_base_url {
        if let Some(s) = value.get("baseUrl").and_then(ConfigValue::as_str) {
            cfg.base_url = Some(s.to_owned());
        }
    }

    if let Some(entries) = value.get("headers").and_then(ConfigValue::as_object) {
        let header_value_schema = SchemaType::String {
            min_len: None,
            max_len: None,
            one_of: None,
        };
        for (k, val) in entries {
            header_value_schema
                .validate_at(val, &format!("$.headers.{k}"))
                .map_err(schema_error_to_config_error)?;
            if let Some(s) = val.as_str() {
                cfg.headers.insert(k.clone(), Some(s.to_owned()));
            }
        }
    }

    if let Some(v) = value.get("timeout") {
        cfg.timeout = Some(parse_natural_u64(v, "timeout")?);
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
    }

    if let Some(v) = value.get("retry") {
        if !matches!(v, ConfigValue::Null) {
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
    /// Caller abort signal for cancelling the outgoing request or retry backoff.
    pub signal: Option<AbortSignal>,
    /// Requested response decoder.
    pub response_type: Option<ResponseType>,
    /// Optional status predicate; when returning `false`, decoding fails with `HttpError(StatusError)`.
    pub validate_status: Option<StatusValidator>,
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

    pub fn proxy_agent(mut self, proxy: impl Into<String>) -> Self {
        self.config.proxy_agent = Some(proxy.into());
        self
    }

    pub fn no_proxy(mut self, entries: Vec<String>) -> Self {
        self.config.no_proxy = Some(entries);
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
pub fn sanitize_url(url: &str) -> String {
    match Url::parse(url) {
        Ok(parsed) => sanitize_parsed_url(&parsed),
        Err(_) => url.to_owned(),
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
            let base_parsed = Url::parse(base)
                .map_err(|_| HttpError::invalid_url(format!("Invalid base URL: {base}")))?;
            base_parsed
                .join(raw)
                .map_err(|_| HttpError::invalid_url(format!("Invalid URL: {raw}")))?
        }
        None => {
            Url::parse(raw).map_err(|_| HttpError::invalid_url(format!("Invalid URL: {raw}")))?
        }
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
    let compiled = compile_no_proxy(entries);
    if compiled.has_wildcard {
        return true;
    }
    let Some(raw_host) = url.host_str() else {
        return false;
    };
    let hostname = raw_host.strip_suffix('.').unwrap_or(raw_host);
    let port = url.port().or_else(|| default_port(url.scheme()));

    for rule in &compiled.rules {
        if let Some(rule_port) = rule.port {
            if port != Some(rule_port) {
                continue;
            }
        }
        if hostname == rule.domain || hostname.ends_with(&rule.dot_domain) {
            return true;
        }
    }
    false
}

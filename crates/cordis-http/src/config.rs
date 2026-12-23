//! HTTP headers, configuration, URL helpers, validation, retry policy, and cookies.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use url::Url;

use crate::body::{MultipartForm, RequestBody};
use crate::ssrf::HttpTlsConfig;
use crate::types::{AbortSignal, HttpError};
use cookie::CookieStore;

pub const DEFAULT_MAX_BODY_BYTES: usize = 64 * 1024 * 1024;
pub const DEFAULT_MAX_SSE_EVENT_BYTES: usize = 4 * 1024 * 1024;
pub const DEFAULT_MAX_DECOMPRESSION_RATIO: usize = 100;

pub(crate) fn is_valid_http_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}
pub(crate) fn is_valid_http_field_value(s: &str) -> bool {
    s.bytes()
        .all(|b| b == b'\t' || (0x20..=0x7E).contains(&b) || b >= 0x80)
}
pub(crate) fn decode_percent_strict(input: &str) -> Result<String, &'static str> {
    let b = input.as_bytes();
    if b.iter().enumerate().any(|(i, &c)| {
        c == b'%'
            && (i + 2 >= b.len() || !b[i + 1].is_ascii_hexdigit() || !b[i + 2].is_ascii_hexdigit())
    }) {
        return Err("malformed percent-encoding");
    }
    percent_encoding::percent_decode_str(input)
        .decode_utf8()
        .map(|c| c.into_owned())
        .map_err(|_| "invalid UTF-8")
}
pub fn normalize_method(method: &str) -> Result<String, HttpError> {
    let m = method.trim().to_ascii_uppercase();
    is_valid_http_token(&m)
        .then_some(m)
        .ok_or_else(|| HttpError::config_error(format!("invalid HTTP method: {method:?}")))
}
pub fn default_port(scheme: &str) -> Option<u16> {
    match scheme.to_ascii_lowercase().as_str() {
        "http" => Some(80),
        "https" => Some(443),
        _ => None,
    }
}
pub fn sanitize_url(raw: &str) -> String {
    Url::parse(raw).map_or_else(
        |_| {
            if let Some(s) = raw.find("://") {
                let rest = &raw[s + 3..];
                let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
                if let Some(at) = rest[..end].rfind('@') {
                    return format!("{}{}", &raw[..s + 3], &rest[at + 1..]);
                }
            }
            raw.to_owned()
        },
        |u| sanitize_parsed_url(&u),
    )
}
pub fn sanitize_parsed_url(url: &Url) -> String {
    if url.username().is_empty() && url.password().is_none() {
        return url.as_str().to_owned();
    }
    let mut c = url.clone();
    let _ = (c.set_username(""), c.set_password(None));
    c.into()
}
pub(crate) fn redirect_changes_host_or_port(a: &Url, b: &Url) -> bool {
    a.host_str().map(str::to_ascii_lowercase) != b.host_str().map(str::to_ascii_lowercase)
        || a.port_or_known_default() != b.port_or_known_default()
        || !a.scheme().eq_ignore_ascii_case(b.scheme())
}
pub fn to_postcard_bytes<T: Serialize + ?Sized>(v: &T) -> Result<Vec<u8>, HttpError> {
    cordis_core::codec::encode_postcard(v)
        .map_err(|e| HttpError::decode_error(format!("postcard serialize: {e}")))
}
pub fn from_postcard_bytes<T: DeserializeOwned>(b: &[u8]) -> Result<T, HttpError> {
    cordis_core::codec::decode_postcard(b)
        .map_err(|e| HttpError::decode_error(format!("postcard deserialize: {e}")))
}
pub fn resolve_url(
    raw: &str,
    base_url: Option<&str>,
    params: &[(String, String)],
) -> Result<Url, HttpError> {
    let mut url = Url::parse(raw).or_else(|e1| match base_url {
        Some(base) => Url::parse(base)
            .map_err(|e| HttpError::invalid_url(format!("invalid base_url: {e}")))?
            .join(raw)
            .map_err(|e| HttpError::invalid_url(format!("invalid relative URL: {e}"))),
        None => Err(HttpError::invalid_url(format!("invalid URL '{raw}': {e1}"))),
    })?;
    if !params.is_empty() {
        url.query_pairs_mut()
            .extend_pairs(params.iter().map(|(k, v)| (k.as_str(), v.as_str())));
    }
    Ok(url)
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpHeaders {
    entries: HashMap<String, Vec<String>>,
}
impl HttpHeaders {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn set(&mut self, k: impl Into<String>, v: impl Into<String>) {
        self.entries
            .insert(k.into().to_ascii_lowercase(), vec![v.into()]);
    }
    pub fn with(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
        self.set(k, v);
        self
    }
    pub fn append(&mut self, k: impl Into<String>, v: impl Into<String>) {
        self.entries
            .entry(k.into().to_ascii_lowercase())
            .or_default()
            .push(v.into());
    }
    pub fn remove(&mut self, k: &str) -> Option<Vec<String>> {
        self.entries.remove(&k.to_ascii_lowercase())
    }
    pub fn contains(&self, k: &str) -> bool {
        self.entries.contains_key(&k.to_ascii_lowercase())
    }
    pub fn get(&self, k: &str) -> Option<&str> {
        self.entries
            .get(&k.to_ascii_lowercase())
            .and_then(|v| v.first())
            .map(String::as_str)
    }
    pub fn get_all(&self, k: &str) -> &[String] {
        self.entries
            .get(&k.to_ascii_lowercase())
            .map_or(&[], Vec::as_slice)
    }
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.entries
            .iter()
            .flat_map(|(k, vs)| vs.iter().map(move |v| (k.as_str(), v.as_str())))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HeaderPatchOp {
    Set(String),
    Append(String),
    Omit,
}
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeaderPatch {
    ops: Vec<(String, HeaderPatchOp)>,
}
macro_rules! patch_ops {
    ($($bfn:ident / $pfn:ident ($($a:ident),*) => $op:expr),*) => {
        $(
            pub fn $bfn(mut self, k: impl Into<String>, $($a: impl Into<String>),*) -> Self { self.$pfn(k, $($a),*); self }
            pub fn $pfn(&mut self, k: impl Into<String>, $($a: impl Into<String>),*) { self.ops.push((k.into().to_ascii_lowercase(), $op)); }
        )*
    };
}
impl HeaderPatch {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }
    pub fn entries(&self) -> &[(String, HeaderPatchOp)] {
        &self.ops
    }
    pub fn extend_from(&mut self, other: &Self) {
        self.ops.extend(other.ops.iter().cloned());
    }
    pub fn insert(&mut self, k: impl Into<String>, v: Option<String>) {
        if let Some(v) = v {
            self.push_set(k, v);
        } else {
            self.push_omit(k);
        }
    }
    pub fn apply_to(&self, target: &mut HttpHeaders) {
        for (k, op) in &self.ops {
            match op {
                HeaderPatchOp::Set(v) => target.set(k.clone(), v.clone()),
                HeaderPatchOp::Append(v) => target.append(k.clone(), v.clone()),
                HeaderPatchOp::Omit => {
                    target.remove(k);
                }
            }
        }
    }
    patch_ops!(set / push_set (v) => HeaderPatchOp::Set(v.into()), append / push_append (v) => HeaderPatchOp::Append(v.into()), omit / push_omit () => HeaderPatchOp::Omit);
}
pub fn merge_headers<'a, I: IntoIterator<Item = &'a HeaderPatch>>(patches: I) -> HttpHeaders {
    patches.into_iter().fold(HttpHeaders::new(), |mut out, p| {
        p.apply_to(&mut out);
        out
    })
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RedirectMode {
    #[default]
    Follow,
    Manual,
    Error,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ResponseType {
    Json,
    Text,
    ArrayBuffer,
    Blob,
    Stream,
    EventStream,
    Headers,
    Custom(String),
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
    pub fn merge(&self, ov: &Self) -> Self {
        Self {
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
#[derive(Debug, Clone)]
pub struct ResolvedRetryPolicy {
    pub max_retries: u32,
    pub delay: Duration,
    pub max_delay: Duration,
    pub backoff_factor: f64,
    pub jitter: bool,
    pub methods: HashSet<String>,
    pub status_codes: HashSet<u16>,
}
impl ResolvedRetryPolicy {
    pub fn allows_method(&self, m: &str) -> bool {
        self.methods.contains(&m.to_ascii_uppercase())
    }
    pub fn allows_status(&self, s: u16) -> bool {
        self.status_codes.contains(&s)
    }
}
pub fn resolve_retry_policy(cfg: &RetryConfig) -> ResolvedRetryPolicy {
    ResolvedRetryPolicy {
        max_retries: cfg.max_retries.unwrap_or(0),
        delay: Duration::from_millis(cfg.delay.unwrap_or(500)),
        max_delay: Duration::from_millis(cfg.max_delay.unwrap_or(30_000)),
        backoff_factor: cfg.backoff_factor.unwrap_or(2.0).max(1.0),
        jitter: cfg.jitter.unwrap_or(true),
        methods: cfg.methods.as_ref().map_or_else(
            || {
                ["GET", "HEAD", "OPTIONS", "PUT", "DELETE"]
                    .into_iter()
                    .map(str::to_owned)
                    .collect()
            },
            |m| m.iter().map(|s| s.to_ascii_uppercase()).collect(),
        ),
        status_codes: cfg.status_codes.as_ref().map_or_else(
            || [408, 429, 500, 502, 503, 504].into_iter().collect(),
            |s| s.iter().copied().collect(),
        ),
    }
}
pub fn parse_retry_after_at(value: &str, now: SystemTime) -> Option<Duration> {
    let t = value.trim();
    t.parse::<u64>().ok().map(Duration::from_secs).or_else(|| {
        Some(
            httpdate::parse_http_date(t)
                .ok()?
                .duration_since(now)
                .unwrap_or(Duration::ZERO),
        )
    })
}
pub fn parse_retry_after(value: &str) -> Option<Duration> {
    parse_retry_after_at(value, SystemTime::now())
}
pub fn compute_backoff_delay_with_random(
    p: &ResolvedRetryPolicy,
    attempt: u32,
    rand: f64,
) -> Duration {
    let raw = (p.delay.as_millis() as f64 * p.backoff_factor.powi(attempt.min(30) as i32))
        .min(p.max_delay.as_millis() as f64);
    let ms = if p.jitter {
        raw * (0.5 + 0.5 * rand.clamp(0.0, 1.0))
    } else {
        raw
    };
    Duration::from_millis(ms.max(0.0) as u64)
}
pub fn compute_backoff_delay(p: &ResolvedRetryPolicy, attempt: u32) -> Duration {
    let r = crate::next_entropy_bytes();
    let bits = u64::from_le_bytes([r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7]]);
    compute_backoff_delay_with_random(p, attempt, (bits >> 11) as f64 / ((1u64 << 53) as f64))
}
pub fn default_validate_status(status: u16) -> bool {
    (200..300).contains(&status)
}

pub type StatusValidator = Arc<dyn Fn(u16) -> bool + Send + Sync>;

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct HttpConfig {
    pub base_url: Option<String>,
    #[serde(default)]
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
    pub retry: Option<RetryConfig>,
    pub tls: Option<HttpTlsConfig>,
    pub block_private_ips: Option<bool>,
    pub allow_loopback: Option<bool>,
    #[serde(skip)]
    pub cookie_store: Option<Arc<dyn CookieStore>>,
}
pub type HttpIntercept = HttpConfig;

macro_rules! cfg_eq_merge {
    (copy: [$($c:ident),*]; clone: [$($l:ident),*]; eff: [$($ef:ident(&$es:ident) -> $et:ty : $eb:expr),*]) => {
        impl PartialEq for HttpConfig {
            fn eq(&self, o: &Self) -> bool { self.headers == o.headers $(&& self.$c == o.$c)* $(&& self.$l == o.$l)* }
        }
        impl HttpConfig {
            pub fn merge(&self, ov: &Self) -> Self {
                let mut headers = self.headers.clone();
                headers.extend_from(&ov.headers);
                Self { headers, $($c: ov.$c.or(self.$c),)* $($l: ov.$l.clone().or_else(|| self.$l.clone()),)* cookie_store: ov.cookie_store.clone().or_else(|| self.cookie_store.clone()) }
            }
            $(pub fn $ef(&$es) -> $et { $eb })*
        }
    };
}
fn opt_limit(v: Option<usize>, d: usize) -> Option<usize> {
    match v {
        Some(0) => None,
        Some(n) => Some(n),
        None => Some(d),
    }
}
cfg_eq_merge!(
    copy: [timeout, connect_timeout, headers_timeout, body_timeout, redirect, max_redirects, max_body_bytes, max_sse_event_bytes, auto_decompress, max_decompression_ratio, keep_alive, block_private_ips, allow_loopback];
    clone: [base_url, retry, tls];
    eff: [
        effective_keep_alive(&self) -> bool : self.keep_alive.unwrap_or(true),
        effective_auto_decompress(&self) -> bool : self.auto_decompress.unwrap_or(true),
        effective_max_body_bytes(&self) -> Option<usize> : opt_limit(self.max_body_bytes, DEFAULT_MAX_BODY_BYTES),
        effective_max_sse_event_bytes(&self) -> Option<usize> : opt_limit(self.max_sse_event_bytes, DEFAULT_MAX_SSE_EVENT_BYTES),
        effective_max_decompression_ratio(&self) -> Option<usize> : opt_limit(self.max_decompression_ratio, DEFAULT_MAX_DECOMPRESSION_RATIO)
    ]
);
impl fmt::Debug for HttpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpConfig")
            .field("base_url", &self.base_url)
            .field("timeout", &self.timeout)
            .field("tls", &self.tls)
            .finish()
    }
}
impl HttpConfig {
    pub fn merge_all<'a>(configs: impl IntoIterator<Item = &'a Self>) -> Self {
        configs.into_iter().fold(Self::default(), |a, c| a.merge(c))
    }
    pub fn with_tls(mut self, tls: HttpTlsConfig) -> Self {
        self.tls = Some(tls);
        self
    }
    pub fn with_cookie_store(mut self, s: Arc<dyn CookieStore>) -> Self {
        self.cookie_store = Some(s);
        self
    }
}

#[derive(Default)]
pub struct RequestConfig {
    pub method: Option<String>,
    pub body: RequestBody,
    pub redirect: RedirectMode,
    pub block_private_ips: bool,
    pub allow_loopback: bool,
    pub config: HttpConfig,
    pub params: Vec<(String, String)>,
    pub signal: Option<AbortSignal>,
    pub pinned_addrs: Option<Vec<SocketAddr>>,
    pub response_type: Option<ResponseType>,
    pub validate_status: Option<StatusValidator>,
}
macro_rules! req_setters {
    (cfg: [$($f:ident : $t:ty),*]; top: [$($tf:ident : $tt:ty),*]; into_cfg: [$($ic:ident),*]; both: [$($bf:ident : $bt:ty),*]; custom: [$($cf:ident ($($ca:ident : $ct:ty),*) => |$cs:ident| $cb:expr),*]) => {
        $(pub fn $f(mut self, v: $t) -> Self { self.config.$f = Some(v); self })*
        $(pub fn $tf(mut self, v: $tt) -> Self { self.$tf = Some(v); self })*
        $(pub fn $ic(mut self, v: impl Into<String>) -> Self { self.config.$ic = Some(v.into()); self })*
        $(pub fn $bf(mut self, v: $bt) -> Self { self.$bf = v; self.config.$bf = Some(v); self })*
        $(pub fn $cf(mut $cs, $($ca: $ct),*) -> Self { $cb; $cs })*
    };
}
impl RequestConfig {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn try_clone(&self) -> Option<Self> {
        Some(Self {
            method: self.method.clone(),
            body: self.body.try_clone_replayable()?,
            redirect: self.redirect,
            block_private_ips: self.block_private_ips,
            allow_loopback: self.allow_loopback,
            config: self.config.clone(),
            params: self.params.clone(),
            signal: self.signal.clone(),
            pinned_addrs: self.pinned_addrs.clone(),
            response_type: self.response_type.clone(),
            validate_status: self.validate_status.clone(),
        })
    }
    req_setters!(
        cfg: [timeout: u64, connect_timeout: u64, headers_timeout: u64, body_timeout: u64, max_redirects: usize, max_body_bytes: usize, max_sse_event_bytes: usize, auto_decompress: bool, max_decompression_ratio: usize, cookie_store: Arc<dyn CookieStore>, retry: RetryConfig];
        top: [signal: AbortSignal, pinned_addrs: Vec<SocketAddr>, response_type: ResponseType];
        into_cfg: [base_url];
        both: [redirect: RedirectMode, block_private_ips: bool, allow_loopback: bool];
        custom: [
            method(m: impl Into<String>) => |self| self.method = Some(m.into()),
            header(k: impl Into<String>, v: impl Into<String>) => |self| self.config.headers.push_set(k, v),
            append_header(k: impl Into<String>, v: impl Into<String>) => |self| self.config.headers.push_append(k, v),
            omit_header(k: impl Into<String>) => |self| self.config.headers.push_omit(k),
            headers(p: HeaderPatch) => |self| self.config.headers.extend_from(&p),
            param(k: impl Into<String>, v: impl Into<String>) => |self| self.params.push((k.into(), v.into())),
            body(b: impl Into<RequestBody>) => |self| self.body = b.into(),
            multipart(f: MultipartForm) => |self| self.body = f.into_body()
        ]
    );
    pub fn params<I: IntoIterator<Item = (K, V)>, K: Into<String>, V: Into<String>>(
        mut self,
        ps: I,
    ) -> Self {
        self.params
            .extend(ps.into_iter().map(|(k, v)| (k.into(), v.into())));
        self
    }
    pub fn query<T: Serialize + ?Sized>(mut self, v: &T) -> Result<Self, HttpError> {
        let qs = serde_urlencoded::to_string(v)
            .map_err(|e| HttpError::config_error(format!("query encode: {e}")))?;
        self.params.extend(
            url::form_urlencoded::parse(qs.as_bytes())
                .map(|(k, v)| (k.into_owned(), v.into_owned())),
        );
        Ok(self)
    }
    pub fn json<T: Serialize + ?Sized>(mut self, v: &T) -> Result<Self, HttpError> {
        self.body = RequestBody::json(v)?;
        Ok(self)
    }
    pub fn form<T: Serialize + ?Sized>(mut self, v: &T) -> Result<Self, HttpError> {
        self.body = RequestBody::form(v)?;
        Ok(self)
    }
    pub fn form_pairs<I: IntoIterator<Item = (K, V)>, K: AsRef<str>, V: AsRef<str>>(
        mut self,
        p: I,
    ) -> Self {
        self.body = RequestBody::form_pairs(p);
        self
    }
    pub fn validate_status<F: Fn(u16) -> bool + Send + Sync + 'static>(mut self, f: F) -> Self {
        self.validate_status = Some(Arc::new(f));
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigValidationError {
    pub path: String,
    pub message: String,
}
impl fmt::Display for ConfigValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.path, self.message)
    }
}
impl std::error::Error for ConfigValidationError {}
pub fn validate_http_config(config: &HttpConfig) -> Result<(), ConfigValidationError> {
    let err = |p: &str, m: &str| {
        Err(ConfigValidationError {
            path: p.into(),
            message: m.into(),
        })
    };
    if let Some(base) = &config.base_url
        && !Url::parse(base).is_ok_and(|u| matches!(u.scheme(), "http" | "https"))
    {
        return err("base_url", "must be a valid http/https URL");
    }
    for (name, op) in config.headers.entries() {
        if !is_valid_http_token(name) {
            return err(&format!("headers.{name}"), "invalid HTTP header name");
        }
        if let HeaderPatchOp::Set(v) | HeaderPatchOp::Append(v) = op
            && !is_valid_http_field_value(v)
        {
            return err(&format!("headers.{name}"), "invalid HTTP header value");
        }
    }
    if let Some(r) = &config.retry {
        if r.backoff_factor.is_some_and(|f| !f.is_finite() || f < 1.0) {
            return err("retry.backoff_factor", "must be finite and >= 1.0");
        }
        if let (Some(d), Some(m)) = (r.delay, r.max_delay)
            && m < d
        {
            return err("retry.max_delay", "must be >= retry.delay");
        }
    }
    if let Some(tls) = &config.tls {
        if let Some(id) = tls.client_identity() {
            let empty = match id {
                crate::ssrf::ClientIdentity::Pem {
                    cert_chain_pem,
                    private_key_pem,
                } => cert_chain_pem.is_empty() || private_key_pem.is_empty(),
                crate::ssrf::ClientIdentity::PemBundle(b) => b.is_empty(),
                crate::ssrf::ClientIdentity::Der {
                    cert_chain_der,
                    private_key_der,
                } => {
                    cert_chain_der.is_empty()
                        || cert_chain_der.iter().any(Vec::is_empty)
                        || private_key_der.is_empty()
                }
            };
            if empty {
                return err(
                    "tls.clientIdentity",
                    "client identity buffers must not be empty",
                );
            }
        }
        #[cfg(all(not(target_arch = "wasm32"), feature = "tls"))]
        crate::ssrf::cached_http_rustls_client_config(tls).map_err(|e| ConfigValidationError {
            path: "tls".into(),
            message: e.message().to_owned(),
        })?;
        #[cfg(all(not(target_arch = "wasm32"), not(feature = "tls")))]
        return err("tls", "TLS configuration requires the `tls` feature");
    }
    Ok(())
}

pub mod cookie {
    use std::collections::{BTreeMap, HashMap};
    use std::net::IpAddr;
    use std::sync::Mutex;
    use std::time::{SystemTime, UNIX_EPOCH};

    use serde::{Deserialize, Serialize};
    use url::Url;

    use crate::types::HttpError;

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
        fn is_expired(&self, now: i64) -> bool {
            self.expires_at_unix_secs.is_some_and(|e| e <= now)
        }
        fn matches(&self, host: &str, path: &str, https: bool) -> bool {
            (!self.secure || https)
                && if self.host_only {
                    host == self.domain
                } else {
                    domain_matches(host, &self.domain)
                }
                && (path == self.path
                    || path
                        .strip_prefix(&self.path)
                        .is_some_and(|r| self.path.ends_with('/') || r.starts_with('/')))
        }
    }
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct CookieJarSnapshot {
        #[serde(default = "snap_v1")]
        pub version: u32,
        pub cookies: Vec<StoredCookie>,
    }
    fn snap_v1() -> u32 {
        1
    }
    fn now_secs() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64)
    }
    fn default_path(p: &str) -> String {
        if !p.starts_with('/') {
            return "/".into();
        }
        match p.rfind('/') {
            Some(0) | None => "/".into(),
            Some(i) => p[..i].to_owned(),
        }
    }
    fn is_ip_host(host: &str) -> bool {
        let bare = host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host);
        bare.parse::<IpAddr>().is_ok()
    }
    fn domain_matches(host: &str, dom: &str) -> bool {
        host == dom
            || (!is_ip_host(host)
                && host.len() > dom.len()
                && host.ends_with(dom)
                && host.as_bytes()[host.len() - dom.len() - 1] == b'.')
    }
    pub fn parse_set_cookie(header: &str, url: &Url, now: i64) -> Option<StoredCookie> {
        let scheme = url.scheme().to_ascii_lowercase();
        if !matches!(scheme.as_str(), "http" | "https") {
            return None;
        }
        let (host, https) = (
            url.host_str()?.trim_end_matches('.').to_ascii_lowercase(),
            scheme == "https",
        );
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
                        expires = Some(st.duration_since(UNIX_EPOCH).map_or_else(
                            |e| -(e.duration().as_secs() as i64),
                            |d| d.as_secs() as i64,
                        ));
                    }
                }
                _ => {}
            }
        }
        let nl = name.to_ascii_lowercase();
        if (secure && !https)
            || (nl.starts_with("__secure-") && (!secure || !https))
            || (nl.starts_with("__host-") && (!secure || !https || !host_only || path != "/"))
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
    type DomainCookieKey = (String, String);
    struct JarInner {
        by_domain: HashMap<String, HashMap<DomainCookieKey, StoredCookie>>,
        access_index: BTreeMap<u64, CookieKey>,
        total: usize,
        seq: u64,
        max_cookies: usize,
        max_per_domain: usize,
    }
    impl JarInner {
        fn next_seq(&mut self) -> u64 {
            self.seq = self.seq.wrapping_add(1);
            self.seq
        }
        fn remove_cookie(&mut self, domain: &str, subkey: &DomainCookieKey) {
            let mut empty = false;
            if let Some(bucket) = self.by_domain.get_mut(domain) {
                if let Some(removed) = bucket.remove(subkey) {
                    self.access_index.remove(&removed.last_access_order);
                    self.total = self.total.saturating_sub(1);
                }
                empty = bucket.is_empty();
            }
            if empty {
                self.by_domain.remove(domain);
            }
        }
        fn prune_expired_in_domain(&mut self, domain: &str, now: i64) {
            let mut empty = false;
            if let Some(bucket) = self.by_domain.get_mut(domain) {
                bucket.retain(|_, c| {
                    if c.is_expired(now) {
                        self.access_index.remove(&c.last_access_order);
                        self.total = self.total.saturating_sub(1);
                        false
                    } else {
                        true
                    }
                });
                empty = bucket.is_empty();
            }
            if empty {
                self.by_domain.remove(domain);
            }
        }
        fn insert(&mut self, mut c: StoredCookie, now: i64, secure_origin: bool) {
            let dom = c.domain.clone();
            let subkey = (c.path.clone(), c.name.clone());
            if !secure_origin
                && self
                    .by_domain
                    .get(&dom)
                    .and_then(|b| b.get(&subkey))
                    .is_some_and(|e| e.secure)
            {
                return;
            }
            if c.is_expired(now) {
                self.remove_cookie(&dom, &subkey);
                return;
            }
            let seq = self.next_seq();
            c.last_access_order = seq;
            let bucket = self.by_domain.entry(dom.clone()).or_default();
            if let Some(existing) = bucket.get(&subkey) {
                c.creation_order = existing.creation_order;
                self.access_index.remove(&existing.last_access_order);
                bucket.insert(subkey.clone(), c);
            } else {
                c.creation_order = seq;
                bucket.insert(subkey.clone(), c);
                self.total += 1;
            }
            self.access_index
                .insert(seq, (dom.clone(), subkey.0, subkey.1));

            if self.max_per_domain > 0
                && self
                    .by_domain
                    .get(&dom)
                    .is_some_and(|b| b.len() > self.max_per_domain)
            {
                self.prune_expired_in_domain(&dom, now);
                while self
                    .by_domain
                    .get(&dom)
                    .is_some_and(|b| b.len() > self.max_per_domain)
                {
                    let victim = self
                        .by_domain
                        .get(&dom)
                        .and_then(|b| b.iter().min_by_key(|(_, v)| v.last_access_order))
                        .map(|(k, _)| k.clone());
                    let Some(vk) = victim else {
                        break;
                    };
                    self.remove_cookie(&dom, &vk);
                }
            }

            if self.max_cookies > 0 && self.total > self.max_cookies {
                while self.total > self.max_cookies {
                    let Some((_, (vdom, vpath, vname))) = self.access_index.pop_first() else {
                        break;
                    };
                    let mut empty = false;
                    if let Some(bucket) = self.by_domain.get_mut(&vdom) {
                        if bucket.remove(&(vpath, vname)).is_some() {
                            self.total = self.total.saturating_sub(1);
                        }
                        empty = bucket.is_empty();
                    }
                    if empty {
                        self.by_domain.remove(&vdom);
                    }
                }
            }
        }
        fn cookie_header(&mut self, url: &Url, now: i64) -> Option<String> {
            let host = url.host_str()?.trim_end_matches('.').to_ascii_lowercase();
            let (path, https) = (url.path(), url.scheme().eq_ignore_ascii_case("https"));
            let is_ip = is_ip_host(&host);
            let mut matched = Vec::new();
            let mut cur = Some(host.as_str());
            while let Some(dom) = cur {
                if self.by_domain.contains_key(dom) {
                    self.prune_expired_in_domain(dom, now);
                    if let Some(bucket) = self.by_domain.get(dom) {
                        for ((cpath, cname), c) in bucket {
                            if c.matches(&host, path, https) {
                                matched.push((
                                    c.path.len(),
                                    c.creation_order,
                                    (dom.to_owned(), cpath.clone(), cname.clone()),
                                ));
                            }
                        }
                    }
                }
                cur = if is_ip {
                    None
                } else {
                    dom.split_once('.')
                        .map(|(_, rest)| rest)
                        .filter(|rest| !rest.is_empty())
                };
            }
            if matched.is_empty() {
                return None;
            }
            matched.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
            let mut out = String::new();
            for (_, _, (dom, cpath, cname)) in matched {
                let seq = self.next_seq();
                let subkey = (cpath.clone(), cname.clone());
                if let Some(c) = self
                    .by_domain
                    .get_mut(&dom)
                    .and_then(|b| b.get_mut(&subkey))
                {
                    let old_seq = c.last_access_order;
                    c.last_access_order = seq;
                    self.access_index.remove(&old_seq);
                    self.access_index.insert(seq, (dom, cpath, cname));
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
        pub fn new() -> Self {
            Self::with_limits(DEFAULT_MAX_COOKIES, DEFAULT_MAX_COOKIES_PER_DOMAIN)
        }
        pub fn with_limits(max_cookies: usize, max_per_domain: usize) -> Self {
            Self {
                inner: Mutex::new(JarInner {
                    by_domain: HashMap::new(),
                    access_index: BTreeMap::new(),
                    total: 0,
                    seq: 0,
                    max_cookies,
                    max_per_domain,
                }),
            }
        }
        pub fn len(&self) -> usize {
            self.inner.lock().map_or(0, |g| g.total)
        }
        pub fn is_empty(&self) -> bool {
            self.len() == 0
        }
        pub fn clear(&self) {
            if let Ok(mut g) = self.inner.lock() {
                g.by_domain.clear();
                g.access_index.clear();
                g.total = 0;
            }
        }
        pub fn store_response_cookies_at(&self, url: &Url, headers: &[String], now: i64) {
            let sec = url.scheme().eq_ignore_ascii_case("https");
            if let Ok(mut g) = self.inner.lock() {
                for h in headers {
                    if let Some(c) = parse_set_cookie(h, url, now) {
                        g.insert(c, now, sec);
                    }
                }
            }
        }
        pub fn cookie_header_for_url_at(&self, url: &Url, now: i64) -> Option<String> {
            self.inner
                .lock()
                .ok()
                .and_then(|mut g| g.cookie_header(url, now))
        }
        pub fn snapshot(&self) -> CookieJarSnapshot {
            let now = now_secs();
            let mut cookies: Vec<_> = self.inner.lock().map_or_default(|g| {
                g.by_domain
                    .values()
                    .flat_map(HashMap::values)
                    .filter(|c| c.expires_at_unix_secs.is_some() && !c.is_expired(now))
                    .cloned()
                    .collect()
            });
            cookies.sort_by_key(|c| c.creation_order);
            CookieJarSnapshot {
                version: 1,
                cookies,
            }
        }
        pub fn to_postcard_bytes(&self) -> Result<Vec<u8>, HttpError> {
            super::to_postcard_bytes(&self.snapshot())
        }
        pub fn from_postcard_bytes(bytes: &[u8]) -> Result<Self, HttpError> {
            let snap: CookieJarSnapshot = super::from_postcard_bytes(bytes)?;
            let (jar, now) = (Self::new(), now_secs());
            if let Ok(mut g) = jar.inner.lock() {
                let live: Vec<_> = snap
                    .cookies
                    .into_iter()
                    .filter(|c| !c.is_expired(now))
                    .collect();
                for c in &live {
                    g.seq = g.seq.max(c.creation_order).max(c.last_access_order);
                }
                for mut c in live {
                    if g.access_index.contains_key(&c.last_access_order) {
                        c.last_access_order = g.next_seq();
                    }
                    let dom = c.domain.clone();
                    let subkey = (c.path.clone(), c.name.clone());
                    let access_order = c.last_access_order;
                    let bucket = g.by_domain.entry(dom.clone()).or_default();
                    if let Some(prev) = bucket.insert(subkey.clone(), c) {
                        g.access_index.remove(&prev.last_access_order);
                    } else {
                        g.total += 1;
                    }
                    g.access_index
                        .insert(access_order, (dom, subkey.0, subkey.1));
                }
            }
            Ok(jar)
        }
    }
    impl CookieStore for MemoryCookieJar {
        fn store_response_cookies(&self, url: &Url, hdrs: &[String]) {
            self.store_response_cookies_at(url, hdrs, now_secs());
        }
        fn cookie_header_for_url(&self, url: &Url) -> Option<String> {
            self.cookie_header_for_url_at(url, now_secs())
        }
    }
}

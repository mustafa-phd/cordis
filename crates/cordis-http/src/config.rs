//! HTTP headers, configuration, URL/proxy helpers, `NO_PROXY`, validation, and retry policy.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

#[cfg(not(target_arch = "wasm32"))]
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use url::Url;

use crate::body::{MultipartForm, RequestBody};
use crate::cookie::CookieStore;
use crate::ssrf::HttpTlsConfig;
use crate::types::{AbortSignal, HttpError};

pub const DEFAULT_MAX_BODY_BYTES: usize = 64 * 1024 * 1024;
pub const DEFAULT_MAX_SSE_EVENT_BYTES: usize = 4 * 1024 * 1024;
pub const DEFAULT_MAX_DECOMPRESSION_RATIO: usize = 100;

macro_rules! pub_fns { ($($it:item)*) => { $($it)* }; }

pub_fns! {
    pub(crate) fn is_valid_http_token(s: &str) -> bool { !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)) }
    pub(crate) fn is_valid_http_field_value(s: &str) -> bool { s.bytes().all(|b| b == b'\t' || (0x20..=0x7E).contains(&b) || b >= 0x80) }
    pub(crate) fn decode_percent_lossy(input: &str) -> String { percent_encoding::percent_decode_str(input).decode_utf8_lossy().into_owned() }
    pub fn normalize_method(method: &str) -> Result<String, HttpError> { let m = method.trim().to_ascii_uppercase(); is_valid_http_token(&m).then_some(m).ok_or_else(|| HttpError::config_error(format!("invalid HTTP method: {method:?}"))) }
    pub fn default_port(scheme: &str) -> Option<u16> { match scheme.to_ascii_lowercase().as_str() { "http" | "ws" => Some(80), "https" | "wss" => Some(443), _ => None } }
    pub fn sanitize_url(raw: &str) -> String { Url::parse(raw).map_or_else(|_| { if let Some(s) = raw.find("://") { let rest = &raw[s + 3..]; let end = rest.find(['/', '?', '#']).unwrap_or(rest.len()); if let Some(at) = rest[..end].rfind('@') { return format!("{}{}", &raw[..s + 3], &rest[at + 1..]); } } raw.to_owned() }, |u| sanitize_parsed_url(&u)) }
    pub(crate) fn redirect_changes_host_or_port(a: &Url, b: &Url) -> bool { a.host_str().map(str::to_ascii_lowercase) != b.host_str().map(str::to_ascii_lowercase) || a.port_or_known_default() != b.port_or_known_default() || !a.scheme().eq_ignore_ascii_case(b.scheme()) }
    pub fn to_postcard_bytes<T: Serialize + ?Sized>(v: &T) -> Result<Vec<u8>, HttpError> { postcard::to_allocvec(v).map_err(|e| HttpError::decode_error(format!("postcard serialize: {e}"))) }
    pub fn from_postcard_bytes<T: DeserializeOwned>(b: &[u8]) -> Result<T, HttpError> { let (v, rest) = postcard::take_from_bytes(b).map_err(|e| HttpError::decode_error(format!("postcard deserialize: {e}")))?; if !rest.is_empty() { return Err(HttpError::decode_error("postcard trailing bytes")); } Ok(v) }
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
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn encode_basic_auth(u: &str, p: &str) -> String {
    format!(
        "Basic {}",
        BASE64_STANDARD.encode(format!("{u}:{p}").as_bytes())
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
    pub_fns! {
        pub fn new() -> Self { Self::default() }
        pub fn is_empty(&self) -> bool { self.entries.is_empty() }
        pub fn len(&self) -> usize { self.entries.len() }
        pub fn set(&mut self, k: impl Into<String>, v: impl Into<String>) { self.entries.insert(k.into().to_ascii_lowercase(), vec![v.into()]); }
        pub fn with(mut self, k: impl Into<String>, v: impl Into<String>) -> Self { self.set(k, v); self }
        pub fn append(&mut self, k: impl Into<String>, v: impl Into<String>) { self.entries.entry(k.into().to_ascii_lowercase()).or_default().push(v.into()); }
        pub fn remove(&mut self, k: &str) -> Option<Vec<String>> { self.entries.remove(&k.to_ascii_lowercase()) }
        pub fn contains(&self, k: &str) -> bool { self.entries.contains_key(&k.to_ascii_lowercase()) }
        pub fn get(&self, k: &str) -> Option<&str> { self.entries.get(&k.to_ascii_lowercase()).and_then(|v| v.first()).map(String::as_str) }
        pub fn get_all(&self, k: &str) -> &[String] { self.entries.get(&k.to_ascii_lowercase()).map_or(&[], Vec::as_slice) }
        pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> { self.entries.iter().flat_map(|(k, vs)| vs.iter().map(move |v| (k.as_str(), v.as_str()))) }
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
    pub_fns! {
        pub fn new() -> Self { Self::default() }
        pub fn is_empty(&self) -> bool { self.ops.is_empty() }
        pub fn entries(&self) -> &[(String, HeaderPatchOp)] { &self.ops }
        pub fn extend_from(&mut self, other: &Self) { self.ops.extend(other.ops.iter().cloned()); }
        pub fn insert(&mut self, k: impl Into<String>, v: Option<String>) { if let Some(v) = v { self.push_set(k, v); } else { self.push_omit(k); } }
    }
    patch_ops!(set / push_set (v) => HeaderPatchOp::Set(v.into()), append / push_append (v) => HeaderPatchOp::Append(v.into()), omit / push_omit () => HeaderPatchOp::Omit);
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
}
pub fn merge_headers<'a, I: IntoIterator<Item = &'a HeaderPatch>>(patches: I) -> HttpHeaders {
    patches.into_iter().fold(HttpHeaders::new(), |mut out, p| {
        p.apply_to(&mut out);
        out
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SocksVersion {
    V4,
    V5,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SocksDnsMode {
    Local,
    Remote,
}

#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SocksProxyDescriptor {
    pub version: SocksVersion,
    pub host: String,
    pub port: u16,
    pub dns: SocksDnsMode,
    pub username: Option<String>,
    pub password: Option<String>,
    pub timeout: Option<u64>,
}
impl fmt::Debug for SocksProxyDescriptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SocksProxyDescriptor")
            .field("version", &self.version)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("dns", &self.dns)
            .field(
                "has_auth",
                &(self.username.is_some() || self.password.is_some()),
            )
            .finish()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ProxyDescriptor {
    #[default]
    Direct,
    Http {
        url: String,
    },
    Socks(SocksProxyDescriptor),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct HttpProxyScope {
    pub registration_id: u64,
    pub scheme: String,
}
pub type ProxyResolver = Arc<dyn Fn(&Url) -> ProxyDescriptor + Send + Sync>;

#[derive(Debug, Clone, Default)]
pub struct CompiledNoProxy {
    wildcard: bool,
    exact: HashMap<String, Vec<Option<u16>>>,
    suffixes: HashMap<String, Vec<Option<u16>>>,
    cidrs: Vec<(IpAddr, u8, Option<u16>)>,
}
impl CompiledNoProxy {
    pub fn compile(entries: &[String]) -> Self {
        let mut out = Self::default();
        for t in entries
            .iter()
            .flat_map(|r| r.split(','))
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if t == "*" {
                out.wildcard = true;
                continue;
            }
            if let Some((ip_s, pref_s)) = t.split_once('/') {
                let (ps, port) = split_port_opt(pref_s);
                if let (Ok(ip), Ok(p)) = (ip_s.parse::<IpAddr>(), ps.parse::<u8>())
                    && p <= if ip.is_ipv4() { 32 } else { 128 }
                {
                    out.cidrs.push((ip, p, port));
                    continue;
                }
            }
            let (hp, port) = split_host_port_opt(t);
            let norm = hp.trim_end_matches('.').to_ascii_lowercase();
            if let Some(suf) = norm.strip_prefix("*.").or_else(|| norm.strip_prefix('.')) {
                if !suf.is_empty() {
                    out.exact.entry(suf.to_owned()).or_default().push(port);
                    out.suffixes.entry(suf.to_owned()).or_default().push(port);
                }
            } else if !norm.is_empty() {
                out.exact.entry(norm.clone()).or_default().push(port);
                if norm.parse::<IpAddr>().is_err() {
                    out.suffixes.entry(norm).or_default().push(port);
                }
            }
        }
        out
    }
    pub fn matches(&self, target: &Url) -> bool {
        if self.wildcard {
            return true;
        }
        let Some(raw) = target.host_str() else {
            return false;
        };
        let host = raw
            .trim_matches(|c| c == '[' || c == ']')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let port = target.port_or_known_default();
        let ok = |ps: &[Option<u16>]| ps.iter().any(|p| p.is_none() || *p == port);
        if self.exact.get(&host).is_some_and(|ps| ok(ps)) {
            return true;
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            return self
                .cidrs
                .iter()
                .any(|&(net, pref, p)| (p.is_none() || p == port) && ip_in_cidr(ip, net, pref));
        }
        let mut rest = host.as_str();
        while let Some((_, tail)) = rest.split_once('.') {
            if self.suffixes.get(tail).is_some_and(|ps| ok(ps)) {
                return true;
            }
            rest = tail;
        }
        false
    }
}
pub_fns! {
    fn split_port_opt(s: &str) -> (&str, Option<u16>) { s.rsplit_once(':').and_then(|(a, b)| b.parse().ok().map(|p| (a, Some(p)))).unwrap_or((s, None)) }
    fn split_host_port_opt(s: &str) -> (&str, Option<u16>) { if let Some(r) = s.strip_prefix('[') { r.split_once(']').map_or((s, None), |(ip, a)| (ip, a.strip_prefix(':').and_then(|p| p.parse().ok()))) } else if s.matches(':').count() == 1 { split_port_opt(s) } else { (s, None) } }
    fn ip_in_cidr(ip: IpAddr, net: IpAddr, p: u8) -> bool { match (ip, net) { (IpAddr::V4(a), IpAddr::V4(b)) => p == 0 || (u32::from(a) & (u32::MAX << (32 - p))) == (u32::from(b) & (u32::MAX << (32 - p))), (IpAddr::V6(a), IpAddr::V6(b)) => p == 0 || (u128::from(a) & (u128::MAX << (128 - p))) == (u128::from(b) & (u128::MAX << (128 - p))), _ => false } }
    pub fn bypass_proxy(target: &Url, no_proxy: &[String]) -> bool { !no_proxy.is_empty() && CompiledNoProxy::compile(no_proxy).matches(target) }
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
    pub_fns! {
        pub fn allows_method(&self, m: &str) -> bool { self.methods.contains(&m.to_ascii_uppercase()) }
        pub fn allows_status(&self, s: u16) -> bool { self.status_codes.contains(&s) }
    }
}
pub fn resolve_retry_policy(cfg: &RetryConfig) -> ResolvedRetryPolicy {
    let delay = cfg.delay.unwrap_or(500);
    ResolvedRetryPolicy {
        max_retries: cfg.max_retries.unwrap_or(0),
        delay: Duration::from_millis(delay),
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
pub_fns! {
    pub fn parse_retry_after_at(value: &str, now: SystemTime) -> Option<Duration> { let t = value.trim(); t.parse::<u64>().ok().map(Duration::from_secs).or_else(|| Some(httpdate::parse_http_date(t).ok()?.duration_since(now).unwrap_or(Duration::ZERO))) }
    pub fn parse_retry_after(value: &str) -> Option<Duration> { parse_retry_after_at(value, SystemTime::now()) }
    pub fn compute_backoff_delay_with_random(p: &ResolvedRetryPolicy, attempt: u32, rand: f64) -> Duration { let raw = (p.delay.as_millis() as f64 * p.backoff_factor.powi(attempt.min(30) as i32)).min(p.max_delay.as_millis() as f64); let ms = if p.jitter { raw * (0.5 + 0.5 * rand.clamp(0.0, 1.0)) } else { raw }; Duration::from_millis(ms.max(0.0) as u64) }
    pub fn default_validate_status(status: u16) -> bool { (200..300).contains(&status) }
}
pub fn compute_backoff_delay(p: &ResolvedRetryPolicy, attempt: u32) -> Duration {
    #[cfg(any(not(target_arch = "wasm32"), target_os = "wasi"))]
    let u = {
        let mut b = [0u8; 8];
        let _ = getrandom::fill(&mut b);
        (u64::from_le_bytes(b) >> 11) as f64 / ((1u64 << 53) as f64)
    };
    #[cfg(all(target_arch = "wasm32", not(target_os = "wasi")))]
    let u = {
        use std::sync::atomic::{AtomicU64, Ordering};
        static S: AtomicU64 = AtomicU64::new(0x9e37_79b9_7f4a_7c15);
        let z = S.fetch_add(0x9e37_79b9_7f4a_7c15, Ordering::Relaxed);
        ((z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9) >> 11) as f64 / ((1u64 << 53) as f64)
    };
    compute_backoff_delay_with_random(p, attempt, u)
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
    pub proxy_agent: Option<String>,
    pub no_proxy: Option<Vec<String>>,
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
    clone: [base_url, proxy_agent, no_proxy, retry, tls];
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
            .field(
                "proxy_agent",
                &self.proxy_agent.as_deref().map(sanitize_url),
            )
            .field("tls", &self.tls)
            .finish()
    }
}
impl HttpConfig {
    pub_fns! {
        pub fn merge_all<'a>(configs: impl IntoIterator<Item = &'a Self>) -> Self { configs.into_iter().fold(Self::default(), |a, c| a.merge(c)) }
        pub fn with_tls(mut self, tls: HttpTlsConfig) -> Self { self.tls = Some(tls); self }
        pub fn with_cookie_store(mut self, s: Arc<dyn CookieStore>) -> Self { self.cookie_store = Some(s); self }
        pub fn effective_no_proxy(&self) -> Option<Vec<String>> { self.no_proxy.clone().or_else(|| std::env::var("NO_PROXY").or_else(|_| std::env::var("no_proxy")).ok().map(|s| s.split(',').map(|x| x.trim().to_owned()).filter(|x| !x.is_empty()).collect())) }
        pub fn bypass_proxy(&self, url: &Url) -> bool { self.effective_no_proxy().is_some_and(|np| bypass_proxy(url, &np)) }
    }
}

#[derive(Clone, Default)]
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
    req_setters!(
        cfg: [timeout: u64, connect_timeout: u64, headers_timeout: u64, body_timeout: u64, max_redirects: usize, max_body_bytes: usize, max_sse_event_bytes: usize, auto_decompress: bool, max_decompression_ratio: usize, cookie_store: Arc<dyn CookieStore>, no_proxy: Vec<String>, retry: RetryConfig];
        top: [signal: AbortSignal, pinned_addrs: Vec<SocketAddr>, response_type: ResponseType];
        into_cfg: [base_url, proxy_agent];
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
    pub_fns! {
        pub fn params<I: IntoIterator<Item = (K, V)>, K: Into<String>, V: Into<String>>(mut self, ps: I) -> Self { self.params.extend(ps.into_iter().map(|(k, v)| (k.into(), v.into()))); self }
        pub fn query<T: Serialize + ?Sized>(mut self, v: &T) -> Result<Self, HttpError> { let qs = serde_urlencoded::to_string(v).map_err(|e| HttpError::config_error(format!("query encode: {e}")))?; self.params.extend(url::form_urlencoded::parse(qs.as_bytes()).map(|(k, v)| (k.into_owned(), v.into_owned()))); Ok(self) }
        pub fn json<T: Serialize + ?Sized>(mut self, v: &T) -> Result<Self, HttpError> { self.body = RequestBody::json(v)?; Ok(self) }
        pub fn form<T: Serialize + ?Sized>(mut self, v: &T) -> Result<Self, HttpError> { self.body = RequestBody::form(v)?; Ok(self) }
        pub fn form_pairs<I: IntoIterator<Item = (K, V)>, K: AsRef<str>, V: AsRef<str>>(mut self, p: I) -> Self { self.body = RequestBody::form_pairs(p); self }
        pub fn validate_status<F: Fn(u16) -> bool + Send + Sync + 'static>(mut self, f: F) -> Self { self.validate_status = Some(Arc::new(f)); self }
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
        && !Url::parse(base).is_ok_and(|u| matches!(u.scheme(), "http" | "https" | "ws" | "wss"))
    {
        return err("base_url", "must be a valid http/https/ws/wss URL");
    }
    if let Some(p) = &config.proxy_agent
        && Url::parse(p).is_err()
    {
        return err(
            "proxy_agent",
            &format!("must be a valid proxy URL: {}", sanitize_url(p)),
        );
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
        if let Some(id) = &tls.client_identity {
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
        #[cfg(not(target_arch = "wasm32"))]
        crate::ssrf::build_rustls_client_config(tls, vec![b"http/1.1".to_vec()]).map_err(|e| {
            ConfigValidationError {
                path: "tls".into(),
                message: e.message().to_owned(),
            }
        })?;
    }
    Ok(())
}

//! HTTP headers, configuration, URL helpers, validation, retry policy, and cookies.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use url::Url;

use crate::body::RequestBody;
use crate::service::{AbortSignal, HttpError};
use crate::ssrf::HttpTlsConfig;
pub use cookie::{CookieJar, CookieStore};

pub const DEFAULT_MAX_BODY_BYTES: usize = 64 * 1024 * 1024;
pub const DEFAULT_MAX_DECOMPRESSION_RATIO: usize = 100;

pub(crate) fn is_valid_http_token(s: &str) -> bool {
  !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}
pub(crate) fn is_valid_http_field_value(s: &str) -> bool {
  s.bytes().all(|b| b == b'\t' || (0x20..=0x7E).contains(&b) || b >= 0x80)
}
pub fn decode_percent_strict(input: &str) -> Result<String, &'static str> {
  let b = input.as_bytes();
  let mut i = 0;
  while let Some(pos) = memchr::memchr(b'%', &b[i..]) {
    let p = i + pos;
    if b.get(p + 1).copied().and_then(cordis_core::hex_nibble).is_none() || b.get(p + 2).copied().and_then(cordis_core::hex_nibble).is_none() {
      return Err("malformed percent-encoding");
    }
    i = p + 3;
  }
  cordis_fs::decode_percent_strict(input).ok_or("invalid UTF-8")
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
pub fn to_postcard_bytes<T: Serialize + ?Sized>(v: &T) -> Result<Vec<u8>, HttpError> {
  cordis_core::codec::encode_postcard(v).map_err(|e| HttpError::decode_error(format!("postcard serialize: {e}")))
}
pub fn from_postcard_bytes<T: DeserializeOwned>(b: &[u8]) -> Result<T, HttpError> {
  cordis_core::codec::decode_postcard(b).map_err(|e| HttpError::decode_error(format!("postcard deserialize: {e}")))
}
pub fn resolve_url(raw: &str, base_url: Option<&str>, params: &[(String, String)]) -> Result<Url, HttpError> {
  let mut url = Url::parse(raw).or_else(|e1| match base_url {
    Some(base) => Url::parse(base).map_err(|e| HttpError::invalid_url(format!("invalid base_url: {e}")))?.join(raw).map_err(|e| HttpError::invalid_url(format!("invalid relative URL: {e}"))),
    None => Err(HttpError::invalid_url(format!("invalid URL '{raw}': {e1}"))),
  })?;
  if !params.is_empty() {
    url.query_pairs_mut().extend_pairs(params.iter().map(|(k, v)| (k.as_str(), v.as_str())));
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
    self.entries.insert(k.into().to_ascii_lowercase(), vec![v.into()]);
  }
  pub fn with(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
    self.set(k, v);
    self
  }
  pub fn append(&mut self, k: impl Into<String>, v: impl Into<String>) {
    self.entries.entry(k.into().to_ascii_lowercase()).or_default().push(v.into());
  }
  pub fn remove(&mut self, k: &str) -> Option<Vec<String>> {
    self.entries.remove(&k.to_ascii_lowercase())
  }
  pub fn contains(&self, k: &str) -> bool {
    self.entries.contains_key(&k.to_ascii_lowercase())
  }
  pub fn get(&self, k: &str) -> Option<&str> {
    self.entries.get(&k.to_ascii_lowercase()).and_then(|v| v.first()).map(String::as_str)
  }
  pub fn get_all(&self, k: &str) -> &[String] {
    self.entries.get(&k.to_ascii_lowercase()).map_or(&[], Vec::as_slice)
  }
  pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
    self.entries.iter().flat_map(|(k, vs)| vs.iter().map(move |v| (k.as_str(), v.as_str())))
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
      status_codes: ov.status_codes.clone().or_else(|| self.status_codes.clone()),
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
    methods: cfg.methods.as_ref().map_or_else(|| ["GET", "HEAD", "OPTIONS", "PUT", "DELETE"].into_iter().map(str::to_owned).collect(), |m| m.iter().map(|s| s.to_ascii_uppercase()).collect()),
    status_codes: cfg.status_codes.as_ref().map_or_else(|| [408, 429, 500, 502, 503, 504].into_iter().collect(), |s| s.iter().copied().collect()),
  }
}
pub fn parse_retry_after_at(value: &str, now: SystemTime) -> Option<Duration> {
  let t = value.trim();
  t.parse::<u64>().ok().map(Duration::from_secs).or_else(|| Some(httpdate::parse_http_date(t).ok()?.duration_since(now).unwrap_or(Duration::ZERO)))
}
pub fn parse_retry_after(value: &str) -> Option<Duration> {
  parse_retry_after_at(value, SystemTime::now())
}
pub fn compute_backoff_delay_with_random(p: &ResolvedRetryPolicy, attempt: u32, rand: f64) -> Duration {
  let raw = (p.delay.as_millis() as f64 * p.backoff_factor.powi(attempt.min(30) as i32)).min(p.max_delay.as_millis() as f64);
  let ms = if p.jitter { raw * (0.5 + 0.5 * rand.clamp(0.0, 1.0)) } else { raw };
  Duration::from_millis(ms.max(0.0) as u64)
}
fn next_entropy_bytes() -> [u8; 16] {
  use std::sync::atomic::{AtomicU64, Ordering};
  static COUNTER: AtomicU64 = AtomicU64::new(1);
  let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
  const DOMAIN: &[u8; 22] = b"cordis-http:entropy:v1";
  let mut buf = [0u8; 22 + 8 + 16 + 4 + 8];
  buf[..22].copy_from_slice(DOMAIN);
  buf[22..30].copy_from_slice(&seq.to_le_bytes());
  #[cfg(any(not(target_arch = "wasm32"), target_os = "wasi"))]
  if let Ok(d) = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH) {
    buf[30..46].copy_from_slice(&d.as_nanos().to_le_bytes());
  }
  #[cfg(not(target_arch = "wasm32"))]
  buf[46..50].copy_from_slice(&std::process::id().to_le_bytes());
  buf[50..58].copy_from_slice(&(std::ptr::from_ref(&seq) as usize as u64).to_le_bytes());
  let hash = blake3::hash(&buf);
  let mut out = [0u8; 16];
  out.copy_from_slice(&hash.as_bytes()[..16]);
  out
}

pub fn compute_backoff_delay(p: &ResolvedRetryPolicy, attempt: u32) -> Duration {
  let r = next_entropy_bytes();
  let bits = u64::from_le_bytes([r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7]]);
  compute_backoff_delay_with_random(p, attempt, (bits >> 11) as f64 / ((1u64 << 53) as f64))
}
pub fn default_validate_status(status: u16) -> bool {
  (200..300).contains(&status)
}

pub type StatusValidator = Arc<dyn Fn(u16) -> bool + Send + Sync>;

#[derive(Debug, Clone)]
pub struct RedirectHop {
  pub status: u16,
  pub hop: usize,
  pub from: Url,
  pub to: Url,
}

#[derive(Debug, Clone, Default)]
pub struct RedirectAction {
  pub pinned_addrs: Option<Vec<SocketAddr>>,
}

pub type RedirectHook = Arc<dyn Fn(RedirectHop) -> Pin<Box<dyn Future<Output = Result<RedirectAction, HttpError>> + Send>> + Send + Sync>;

#[derive(Debug, Default)]
struct CompiledNoProxy {
  rules: Vec<String>,
  wildcard: bool,
  domains: HashSet<String>,
  domain_ports: HashMap<String, Vec<u16>>,
  ips: HashSet<IpAddr>,
  ip_ports: HashSet<(IpAddr, u16)>,
  v4_cidrs: HashMap<u32, HashSet<u32>>,
  v6_cidrs: HashMap<u128, HashSet<u128>>,
  first_error: Option<(usize, &'static str)>,
}

fn parse_nonzero_port(s: &str) -> Result<u16, &'static str> {
  match s.parse::<u16>() {
    Ok(0) => Err("port must be non-zero"),
    Ok(p) => Ok(p),
    Err(_) => Err("invalid port number"),
  }
}

impl CompiledNoProxy {
  fn compile(rules: Vec<String>) -> Self {
    let mut out = Self::default();
    for (i, raw) in rules.iter().enumerate() {
      if let Err(msg) = out.add_rule(raw.trim())
        && out.first_error.is_none()
      {
        out.first_error = Some((i, msg));
      }
    }
    out.rules = rules;
    out
  }

  fn add_rule(&mut self, s: &str) -> Result<(), &'static str> {
    if s.is_empty() {
      return Err("empty NO_PROXY rule");
    }
    if s == "*" {
      self.wildcard = true;
      return Ok(());
    }
    if let Some((addr_part, p_str)) = s.split_once('/') {
      let ip = addr_part.strip_prefix('[').and_then(|v| v.strip_suffix(']')).unwrap_or(addr_part).parse::<IpAddr>().map_err(|_| "invalid CIDR IP address")?;
      let prefix = p_str.parse::<u8>().map_err(|_| "invalid CIDR prefix length")?;
      match ip {
        IpAddr::V4(v4) if prefix <= 32 => {
          let mask = if prefix == 0 { 0u32 } else { !0u32 << (32 - prefix) };
          self.v4_cidrs.entry(mask).or_default().insert(u32::from(v4) & mask);
          return Ok(());
        }
        IpAddr::V6(v6) if prefix <= 128 => {
          let mask = if prefix == 0 { 0u128 } else { !0u128 << (128 - prefix) };
          self.v6_cidrs.entry(mask).or_default().insert(u128::from(v6) & mask);
          return Ok(());
        }
        _ => return Err("CIDR prefix length out of range"),
      }
    }
    let (host, port) = if let Some(rest) = s.strip_prefix('[') {
      let (inside, after) = rest.split_once(']').ok_or("unclosed IPv6 bracket")?;
      let ip = IpAddr::V6(inside.parse::<Ipv6Addr>().map_err(|_| "invalid IPv6 address")?);
      let port = if after.is_empty() { None } else { Some(parse_nonzero_port(after.strip_prefix(':').ok_or("invalid trailing characters after IPv6 address")?)?) };
      if let Some(p) = port {
        self.ip_ports.insert((ip, p));
      } else {
        self.ips.insert(ip);
      }
      return Ok(());
    } else if let Ok(v6) = s.parse::<Ipv6Addr>() {
      self.ips.insert(IpAddr::V6(v6));
      return Ok(());
    } else if let Some((h, p_str)) = s.rsplit_once(':') {
      if h.contains(':') {
        return Err("invalid IPv6 address");
      }
      (h, Some(parse_nonzero_port(p_str)?))
    } else {
      (s, None)
    };
    if let Ok(v4) = host.parse::<Ipv4Addr>() {
      if let Some(p) = port {
        self.ip_ports.insert((IpAddr::V4(v4), p));
      } else {
        self.ips.insert(IpAddr::V4(v4));
      }
      return Ok(());
    }
    let domain = host.trim_start_matches('.').trim_end_matches('.');
    if domain.is_empty() || domain.bytes().any(|b| b <= 0x20 || b"/\\@*?[]".contains(&b)) {
      return Err("invalid hostname in NO_PROXY rule");
    }
    let lower = domain.to_ascii_lowercase();
    if let Some(p) = port {
      let ports = self.domain_ports.entry(lower).or_default();
      if !ports.contains(&p) {
        ports.push(p);
      }
    } else {
      self.domains.insert(lower);
    }
    Ok(())
  }
}

#[derive(Clone)]
pub struct NoProxy {
  compiled: Arc<CompiledNoProxy>,
}
impl Default for NoProxy {
  fn default() -> Self {
    Self { compiled: Arc::new(CompiledNoProxy::default()) }
  }
}
impl PartialEq for NoProxy {
  fn eq(&self, other: &Self) -> bool {
    Arc::ptr_eq(&self.compiled, &other.compiled) || self.compiled.rules == other.compiled.rules
  }
}
impl Eq for NoProxy {}
impl fmt::Debug for NoProxy {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("NoProxy").field("rules", &self.compiled.rules).finish()
  }
}
impl Serialize for NoProxy {
  fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct NoProxyRef<'a> {
      rules: &'a [String],
    }
    NoProxyRef { rules: &self.compiled.rules }.serialize(serializer)
  }
}
impl<'de> Deserialize<'de> for NoProxy {
  fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
    #[derive(Deserialize)]
    struct NoProxyWire {
      #[serde(default)]
      rules: Vec<String>,
    }
    Ok(Self::from_vec(NoProxyWire::deserialize(deserializer)?.rules))
  }
}

impl NoProxy {
  fn from_vec(rules: Vec<String>) -> Self {
    Self { compiled: Arc::new(CompiledNoProxy::compile(rules)) }
  }
  pub fn new() -> Self {
    Self::default()
  }
  pub fn from_string(raw: &str) -> Self {
    Self::from_vec(raw.split(',').map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned).collect())
  }
  pub fn from_rules<I: IntoIterator<Item = S>, S: Into<String>>(rules: I) -> Self {
    Self::from_vec(rules.into_iter().map(Into::into).collect())
  }
  pub fn from_env() -> Self {
    #[cfg(not(target_arch = "wasm32"))]
    return Self::from_env_with(|k| std::env::var(k).ok());
    #[cfg(target_arch = "wasm32")]
    Self::default()
  }
  pub fn from_env_with<F: Fn(&str) -> Option<String>>(lookup: F) -> Self {
    lookup("NO_PROXY").filter(|v| !v.trim().is_empty()).or_else(|| lookup("no_proxy").filter(|v| !v.trim().is_empty())).map_or_else(Self::default, |v| Self::from_string(&v))
  }
  pub fn is_empty(&self) -> bool {
    self.compiled.rules.is_empty()
  }
  pub fn rules(&self) -> &[String] {
    &self.compiled.rules
  }
  pub fn validate(&self) -> Result<(), ConfigValidationError> {
    if let Some((i, msg)) = self.compiled.first_error {
      return Err(ConfigValidationError { path: format!("proxy.no_proxy[{i}]"), message: msg.into() });
    }
    Ok(())
  }
  pub fn matches(&self, host: &str, port: Option<u16>) -> bool {
    let c = &self.compiled;
    if c.rules.is_empty() {
      return false;
    }
    let clean = host.trim().strip_prefix('[').and_then(|v| v.strip_suffix(']')).unwrap_or(host.trim()).trim_end_matches('.');
    if clean.is_empty() {
      return false;
    }
    if c.wildcard {
      return true;
    }
    if let Ok(ip) = clean.parse::<IpAddr>() {
      return c.ips.contains(&ip)
        || port.is_some_and(|p| c.ip_ports.contains(&(ip, p)))
        || match ip {
          IpAddr::V4(v4) => c.v4_cidrs.iter().any(|(&mask, nets)| nets.contains(&(u32::from(v4) & mask))),
          IpAddr::V6(v6) => c.v6_cidrs.iter().any(|(&mask, nets)| nets.contains(&(u128::from(v6) & mask))),
        };
    }
    if !c.domains.is_empty() || (port.is_some() && !c.domain_ports.is_empty()) {
      let lower: std::borrow::Cow<'_, str> = if clean.bytes().any(|b| b.is_ascii_uppercase()) { std::borrow::Cow::Owned(clean.to_ascii_lowercase()) } else { std::borrow::Cow::Borrowed(clean) };
      let mut cand = lower.as_ref();
      loop {
        if c.domains.contains(cand) || port.is_some_and(|p| c.domain_ports.get(cand).is_some_and(|ps| ps.contains(&p))) {
          return true;
        }
        let Some((_, rest)) = cand.split_once('.') else {
          break;
        };
        cand = rest;
      }
    }
    false
  }
  pub fn matches_url(&self, url: &Url) -> bool {
    url.host_str().is_some_and(|h| self.matches(h, url.port_or_known_default()))
  }
}

#[derive(Clone, PartialEq, Eq)]
pub struct ResolvedProxy {
  pub host: String,
  pub port: u16,
  pub authorization: Option<String>,
  pub sanitized_url: String,
}
impl fmt::Debug for ResolvedProxy {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("ResolvedProxy")
      .field("host", &self.host)
      .field("port", &self.port)
      .field("authorization", &self.authorization.as_ref().map(|_| "[REDACTED]"))
      .field("sanitized_url", &self.sanitized_url)
      .finish()
  }
}
impl ResolvedProxy {
  pub fn from_url(raw: &str) -> Result<Self, HttpError> {
    let parsed = Url::parse(raw.trim()).map_err(|_| HttpError::config_error(format!("invalid proxy URL '{}'", sanitize_url(raw))))?;
    if !parsed.scheme().eq_ignore_ascii_case("http") {
      return Err(HttpError::config_error(format!("unsupported proxy scheme '{}' (only http is supported)", parsed.scheme())));
    }
    let raw_host = parsed.host_str().filter(|h| !h.is_empty()).ok_or_else(|| HttpError::config_error("proxy URL missing host"))?;
    let host = raw_host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(raw_host).to_owned();
    let port = parsed.port_or_known_default().unwrap_or(80);
    let authorization = if !parsed.username().is_empty() || parsed.password().is_some() {
      let user = decode_percent_strict(parsed.username()).map_err(|e| HttpError::config_error(format!("invalid proxy username encoding: {e}")))?;
      let pass = parsed.password().map(decode_percent_strict).transpose().map_err(|e| HttpError::config_error(format!("invalid proxy password encoding: {e}")))?.unwrap_or_default();
      Some(format!("Basic {}", BASE64_STANDARD.encode(format!("{user}:{pass}").as_bytes())))
    } else {
      None
    };
    Ok(Self { host, port, authorization, sanitized_url: sanitize_parsed_url(&parsed) })
  }
  pub fn auth_digest(&self) -> Option<[u8; 32]> {
    self.authorization.as_deref().map(|a| *blake3::hash(a.as_bytes()).as_bytes())
  }
}

#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyConfig {
  pub http_proxy: Option<String>,
  pub https_proxy: Option<String>,
  pub all_proxy: Option<String>,
  #[serde(default)]
  pub no_proxy: NoProxy,
}
impl fmt::Debug for ProxyConfig {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("ProxyConfig")
      .field("http_proxy", &self.http_proxy.as_deref().map(sanitize_url))
      .field("https_proxy", &self.https_proxy.as_deref().map(sanitize_url))
      .field("all_proxy", &self.all_proxy.as_deref().map(sanitize_url))
      .field("no_proxy", &self.no_proxy)
      .finish()
  }
}
impl ProxyConfig {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn http(url: impl Into<String>) -> Self {
    Self { http_proxy: Some(url.into()), ..Self::default() }
  }
  pub fn https(url: impl Into<String>) -> Self {
    Self { https_proxy: Some(url.into()), ..Self::default() }
  }
  pub fn all(url: impl Into<String>) -> Self {
    Self { all_proxy: Some(url.into()), ..Self::default() }
  }
  pub fn with_https_proxy(mut self, url: impl Into<String>) -> Self {
    self.https_proxy = Some(url.into());
    self
  }
  pub fn with_no_proxy(mut self, no_proxy: NoProxy) -> Self {
    self.no_proxy = no_proxy;
    self
  }
  pub fn from_env() -> Self {
    #[cfg(not(target_arch = "wasm32"))]
    {
      Self::from_env_with(|k| std::env::var(k).ok())
    }
    #[cfg(target_arch = "wasm32")]
    {
      Self::default()
    }
  }
  pub fn from_env_with<F: Fn(&str) -> Option<String>>(lookup: F) -> Self {
    let pick = |upper: &str, lower: &str| lookup(upper).map(|v| v.trim().to_owned()).filter(|v| !v.is_empty()).or_else(|| lookup(lower).map(|v| v.trim().to_owned()).filter(|v| !v.is_empty()));
    Self { http_proxy: pick("HTTP_PROXY", "http_proxy"), https_proxy: pick("HTTPS_PROXY", "https_proxy"), all_proxy: pick("ALL_PROXY", "all_proxy"), no_proxy: NoProxy::from_env_with(&lookup) }
  }
  pub fn resolve_for(&self, url: &Url) -> Result<Option<ResolvedProxy>, HttpError> {
    if !matches!(url.scheme(), "http" | "https") || self.no_proxy.matches_url(url) {
      return Ok(None);
    }
    let selected = match url.scheme() {
      "http" => self.http_proxy.as_deref().or(self.all_proxy.as_deref()),
      "https" => self.https_proxy.as_deref().or(self.all_proxy.as_deref()),
      _ => None,
    };
    selected.map(ResolvedProxy::from_url).transpose()
  }
}

#[derive(Clone, Debug)]
struct CompiledProxy {
  http: Option<Arc<ResolvedProxy>>,
  https: Option<Arc<ResolvedProxy>>,
  no_proxy: NoProxy,
}

impl CompiledProxy {
  fn compile(cfg: &ProxyConfig) -> Result<Self, ConfigValidationError> {
    let parse_opt = |path: &str, raw_opt: &Option<String>| -> Result<Option<Arc<ResolvedProxy>>, ConfigValidationError> {
      raw_opt.as_deref().map(|raw| ResolvedProxy::from_url(raw).map(Arc::new).map_err(|e| ConfigValidationError { path: path.into(), message: e.message().to_owned() })).transpose()
    };
    let http_proxy = parse_opt("proxy.http_proxy", &cfg.http_proxy)?;
    let https_proxy = parse_opt("proxy.https_proxy", &cfg.https_proxy)?;
    let all_proxy = parse_opt("proxy.all_proxy", &cfg.all_proxy)?;
    cfg.no_proxy.validate()?;
    Ok(Self { http: http_proxy.or_else(|| all_proxy.clone()), https: https_proxy.or(all_proxy), no_proxy: cfg.no_proxy.clone() })
  }
  fn resolve_for(&self, url: &Url) -> Option<ResolvedProxy> {
    if !matches!(url.scheme(), "http" | "https") || self.no_proxy.matches_url(url) {
      return None;
    }
    match url.scheme() {
      "http" => self.http.as_deref().cloned(),
      "https" => self.https.as_deref().cloned(),
      _ => None,
    }
  }
}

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
  pub auto_decompress: Option<bool>,
  pub max_decompression_ratio: Option<usize>,
  pub keep_alive: Option<bool>,
  pub retry: Option<RetryConfig>,
  pub tls: Option<HttpTlsConfig>,
  pub proxy: Option<ProxyConfig>,
  pub block_private_ips: Option<bool>,
  pub allow_loopback: Option<bool>,
  #[serde(skip)]
  pub cookie_store: Option<Arc<dyn CookieStore>>,
}
pub type HttpIntercept = HttpConfig;

macro_rules! cfg_eq_merge {
    (copy: [$($c:ident),*]; clone: [$($l:ident),*]; eff: [$($ef:ident(&$es:ident) -> $et:ty : $eb:expr),*]) => {
        impl PartialEq for HttpConfig {
            fn eq(&self, o: &Self) -> bool {
                self.headers == o.headers
                    $(&& self.$c == o.$c)*
                    $(&& self.$l == o.$l)*
                    && match (&self.cookie_store, &o.cookie_store) {
                        (Some(a), Some(b)) => std::ptr::addr_eq(Arc::as_ptr(a), Arc::as_ptr(b)),
                        (None, None) => true,
                        _ => false,
                    }
            }
        }
        impl HttpConfig {
            pub fn is_empty(&self) -> bool {
                self.headers.is_empty() $(&& self.$c.is_none())* $(&& self.$l.is_none())* && self.cookie_store.is_none()
            }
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
    copy: [timeout, connect_timeout, headers_timeout, body_timeout, redirect, max_redirects, max_body_bytes, auto_decompress, max_decompression_ratio, keep_alive, block_private_ips, allow_loopback];
    clone: [base_url, retry, tls, proxy];
    eff: [
        effective_keep_alive(&self) -> bool : self.keep_alive.unwrap_or(true),
        effective_auto_decompress(&self) -> bool : self.auto_decompress.unwrap_or(true),
        effective_max_body_bytes(&self) -> Option<usize> : opt_limit(self.max_body_bytes, DEFAULT_MAX_BODY_BYTES),
        effective_max_decompression_ratio(&self) -> Option<usize> : opt_limit(self.max_decompression_ratio, DEFAULT_MAX_DECOMPRESSION_RATIO)
    ]
);
impl fmt::Debug for HttpConfig {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("HttpConfig").field("base_url", &self.base_url).field("timeout", &self.timeout).field("tls", &self.tls).field("proxy", &self.proxy).finish()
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
  pub fn with_proxy(mut self, proxy: ProxyConfig) -> Self {
    self.proxy = Some(proxy);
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
  pub on_redirect: Option<RedirectHook>,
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
      on_redirect: self.on_redirect.clone(),
    })
  }
  req_setters!(
      cfg: [timeout: u64, connect_timeout: u64, headers_timeout: u64, body_timeout: u64, max_redirects: usize, max_body_bytes: usize, auto_decompress: bool, max_decompression_ratio: usize, cookie_store: Arc<dyn CookieStore>, retry: RetryConfig, proxy: ProxyConfig];
      top: [signal: AbortSignal, pinned_addrs: Vec<SocketAddr>, response_type: ResponseType, on_redirect: RedirectHook];
      into_cfg: [base_url];
      both: [redirect: RedirectMode, block_private_ips: bool, allow_loopback: bool];
      custom: [
          method(m: impl Into<String>) => |self| self.method = Some(m.into()),
          header(k: impl Into<String>, v: impl Into<String>) => |self| self.config.headers.push_set(k, v),
          append_header(k: impl Into<String>, v: impl Into<String>) => |self| self.config.headers.push_append(k, v),
          omit_header(k: impl Into<String>) => |self| self.config.headers.push_omit(k),
          headers(p: HeaderPatch) => |self| self.config.headers.extend_from(&p),
          param(k: impl Into<String>, v: impl Into<String>) => |self| self.params.push((k.into(), v.into())),
          body(b: impl Into<RequestBody>) => |self| self.body = b.into()
      ]
  );
  pub fn params<I: IntoIterator<Item = (K, V)>, K: Into<String>, V: Into<String>>(mut self, ps: I) -> Self {
    self.params.extend(ps.into_iter().map(|(k, v)| (k.into(), v.into())));
    self
  }
  pub fn query<T: Serialize + ?Sized>(mut self, v: &T) -> Result<Self, HttpError> {
    let qs = serde_urlencoded::to_string(v).map_err(|e| HttpError::config_error(format!("query encode: {e}")))?;
    self.params.extend(url::form_urlencoded::parse(qs.as_bytes()).map(|(k, v)| (k.into_owned(), v.into_owned())));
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
  pub fn form_pairs<I: IntoIterator<Item = (K, V)>, K: AsRef<str>, V: AsRef<str>>(mut self, p: I) -> Self {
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
fn validate_base_url(base: &str) -> Result<(), ConfigValidationError> {
  if !Url::parse(base).is_ok_and(|u| matches!(u.scheme(), "http" | "https")) {
    return Err(ConfigValidationError { path: "base_url".into(), message: "must be a valid http/https URL".into() });
  }
  Ok(())
}

fn validate_header_patch(headers: &HeaderPatch) -> Result<(), ConfigValidationError> {
  for (name, op) in headers.entries() {
    if !is_valid_http_token(name) {
      return Err(ConfigValidationError { path: format!("headers.{name}"), message: "invalid HTTP header name".into() });
    }
    if let HeaderPatchOp::Set(v) | HeaderPatchOp::Append(v) = op
      && !is_valid_http_field_value(v)
    {
      return Err(ConfigValidationError { path: format!("headers.{name}"), message: "invalid HTTP header value".into() });
    }
  }
  Ok(())
}

fn validate_retry_config(r: &RetryConfig) -> Result<(), ConfigValidationError> {
  if r.backoff_factor.is_some_and(|f| !f.is_finite() || f < 1.0) {
    return Err(ConfigValidationError { path: "retry.backoff_factor".into(), message: "must be finite and >= 1.0".into() });
  }
  if let (Some(d), Some(m)) = (r.delay, r.max_delay)
    && m < d
  {
    return Err(ConfigValidationError { path: "retry.max_delay".into(), message: "must be >= retry.delay".into() });
  }
  Ok(())
}

fn validate_tls_client_identity(tls: &HttpTlsConfig) -> Result<(), ConfigValidationError> {
  if let Some(id) = tls.client_identity() {
    let empty = match id {
      crate::ssrf::ClientIdentity::Pem { cert_chain_pem, private_key_pem } => cert_chain_pem.is_empty() || private_key_pem.is_empty(),
      crate::ssrf::ClientIdentity::PemBundle(b) => b.is_empty(),
      crate::ssrf::ClientIdentity::Der { cert_chain_der, private_key_der } => cert_chain_der.is_empty() || cert_chain_der.iter().any(Vec::is_empty) || private_key_der.is_empty(),
    };
    if empty {
      return Err(ConfigValidationError { path: "tls.clientIdentity".into(), message: "client identity buffers must not be empty".into() });
    }
  }
  Ok(())
}

#[cfg(all(not(target_arch = "wasm32"), feature = "tls"))]
fn validate_tls_config(tls: &HttpTlsConfig) -> Result<([u8; 32], Arc<rustls::ClientConfig>), ConfigValidationError> {
  validate_tls_client_identity(tls)?;
  let cfg = crate::ssrf::cached_http_rustls_client_config(tls).map_err(|e| ConfigValidationError { path: "tls".into(), message: e.message().to_owned() })?;
  Ok((tls.digest(), cfg))
}

#[cfg(not(all(not(target_arch = "wasm32"), feature = "tls")))]
fn validate_tls_config(tls: &HttpTlsConfig) -> Result<(), ConfigValidationError> {
  validate_tls_client_identity(tls)?;
  #[cfg(all(not(target_arch = "wasm32"), not(feature = "tls")))]
  return Err(ConfigValidationError { path: "tls".into(), message: "TLS configuration requires the `tls` feature".into() });
  #[cfg(target_arch = "wasm32")]
  Ok(())
}

pub fn validate_http_config(config: &HttpConfig) -> Result<(), ConfigValidationError> {
  if let Some(base) = &config.base_url {
    validate_base_url(base)?;
  }
  validate_header_patch(&config.headers)?;
  if let Some(r) = &config.retry {
    validate_retry_config(r)?;
  }
  if let Some(p) = &config.proxy {
    CompiledProxy::compile(p)?;
  }
  if let Some(tls) = &config.tls {
    validate_tls_config(tls).map(|_| ())?;
  }
  Ok(())
}

pub(crate) struct CompiledHttpConfig {
  pub(crate) config: HttpConfig,
  pub(crate) headers: Arc<HttpHeaders>,
  proxy: Option<Arc<CompiledProxy>>,
  pub(crate) retry: Option<Arc<ResolvedRetryPolicy>>,
  #[cfg(all(not(target_arch = "wasm32"), feature = "tls"))]
  pub(crate) resolved_tls: Option<([u8; 32], Arc<rustls::ClientConfig>)>,
}

impl CompiledHttpConfig {
  pub(crate) fn compile(config: HttpConfig) -> Result<Arc<Self>, ConfigValidationError> {
    if let Some(base) = &config.base_url {
      validate_base_url(base)?;
    }
    validate_header_patch(&config.headers)?;
    if let Some(r) = &config.retry {
      validate_retry_config(r)?;
    }
    let proxy = config.proxy.as_ref().map(CompiledProxy::compile).transpose()?.map(Arc::new);
    #[cfg(all(not(target_arch = "wasm32"), feature = "tls"))]
    let resolved_tls = config.tls.as_ref().map(validate_tls_config).transpose()?;
    #[cfg(not(all(not(target_arch = "wasm32"), feature = "tls")))]
    if let Some(tls) = &config.tls {
      validate_tls_config(tls)?;
    }
    let headers = Arc::new(merge_headers([&config.headers]));
    let retry = config.retry.as_ref().map(|r| Arc::new(resolve_retry_policy(r)));
    Ok(Arc::new(Self {
      config,
      headers,
      proxy,
      retry,
      #[cfg(all(not(target_arch = "wasm32"), feature = "tls"))]
      resolved_tls,
    }))
  }

  pub(crate) fn with_override(&self, ov: &HttpConfig) -> Result<Arc<Self>, ConfigValidationError> {
    if let Some(base) = &ov.base_url {
      validate_base_url(base)?;
    }
    let headers = if ov.headers.is_empty() {
      Arc::clone(&self.headers)
    } else {
      validate_header_patch(&ov.headers)?;
      let mut merged = (*self.headers).clone();
      ov.headers.apply_to(&mut merged);
      Arc::new(merged)
    };
    let retry = if let Some(r) = &ov.retry {
      validate_retry_config(r)?;
      Some(Arc::new(resolve_retry_policy(r)))
    } else {
      self.retry.as_ref().map(Arc::clone)
    };
    let proxy = if let Some(p) = &ov.proxy { Some(Arc::new(CompiledProxy::compile(p)?)) } else { self.proxy.as_ref().map(Arc::clone) };
    #[cfg(all(not(target_arch = "wasm32"), feature = "tls"))]
    let resolved_tls = if let Some(tls) = &ov.tls {
      let dig = tls.digest();
      if let Some((base_dig, base_cfg)) = &self.resolved_tls
        && *base_dig == dig
      {
        Some((*base_dig, Arc::clone(base_cfg)))
      } else {
        Some(validate_tls_config(tls)?)
      }
    } else {
      self.resolved_tls.as_ref().map(|(d, c)| (*d, Arc::clone(c)))
    };
    #[cfg(not(all(not(target_arch = "wasm32"), feature = "tls")))]
    if let Some(tls) = &ov.tls {
      validate_tls_config(tls)?;
    }
    let config = self.config.merge(ov);
    Ok(Arc::new(Self {
      config,
      headers,
      proxy,
      retry,
      #[cfg(all(not(target_arch = "wasm32"), feature = "tls"))]
      resolved_tls,
    }))
  }

  pub(crate) fn resolve_proxy(&self, url: &Url) -> Option<ResolvedProxy> {
    self.proxy.as_ref().and_then(|p| p.resolve_for(url))
  }
}

pub mod cookie {
  //! Cookie storage trait (`CookieStore`) and in-memory RFC 6265 `CookieJar`.

  use std::borrow::Cow;
  use std::collections::HashMap;
  use std::fmt;
  use std::net::IpAddr;
  use std::sync::{Arc, RwLock};
  use std::time::{Duration, SystemTime};

  use url::Url;

  pub trait CookieStore: Send + Sync + 'static {
    fn store_response_cookies(&self, url: &Url, set_cookie_headers: &[String]);
    fn cookie_header_for_url(&self, url: &Url) -> Option<String>;
  }

  const MAX_COOKIE_BYTES: usize = 4_096;
  const MAX_COOKIES_PER_DOMAIN: usize = 50;
  const MAX_COOKIES_TOTAL: usize = 3_000;

  type CookieKey = (String, String);

  #[derive(Debug, Clone)]
  struct StoredCookie {
    value: String,
    host_only: bool,
    expires: Option<SystemTime>,
    secure: bool,
    created_seq: u64,
  }

  #[derive(Debug, Default)]
  struct JarInner {
    buckets: HashMap<String, HashMap<CookieKey, StoredCookie>>,
    total: usize,
    next_seq: u64,
  }

  impl JarInner {
    fn prune_expired_in_domain(&mut self, domain: &str, now: Option<SystemTime>) {
      if now.is_none() {
        return;
      }
      let empty = if let Some(bucket) = self.buckets.get_mut(domain) {
        let before = bucket.len();
        bucket.retain(|_, c| !is_expired(c, now));
        self.total = self.total.saturating_sub(before - bucket.len());
        bucket.is_empty()
      } else {
        false
      };
      if empty {
        self.buckets.remove(domain);
      }
    }

    fn prune_expired_all(&mut self, now: Option<SystemTime>) {
      if now.is_none() {
        return;
      }
      let mut removed = 0usize;
      self.buckets.retain(|_, bucket| {
        let before = bucket.len();
        bucket.retain(|_, c| !is_expired(c, now));
        removed += before - bucket.len();
        !bucket.is_empty()
      });
      self.total = self.total.saturating_sub(removed);
    }

    fn evict_oldest_in_domain(&mut self, domain: &str) -> bool {
      let Some(bucket) = self.buckets.get_mut(domain) else {
        return false;
      };
      let Some(oldest_key) = bucket.iter().min_by_key(|(_, c)| c.created_seq).map(|(k, _)| k.clone()) else {
        return false;
      };
      bucket.remove(&oldest_key);
      self.total = self.total.saturating_sub(1);
      if bucket.is_empty() {
        self.buckets.remove(domain);
      }
      true
    }

    fn evict_oldest_global(&mut self) -> bool {
      let mut oldest: Option<(u64, &str, &CookieKey)> = None;
      for (domain, bucket) in &self.buckets {
        for (key, cookie) in bucket {
          if oldest.is_none_or(|(seq, _, _)| cookie.created_seq < seq) {
            oldest = Some((cookie.created_seq, domain.as_str(), key));
          }
        }
      }
      let Some((_, domain, key)) = oldest else {
        return false;
      };
      let (domain, key) = (domain.to_owned(), key.clone());
      if let Some(bucket) = self.buckets.get_mut(&domain) {
        if bucket.remove(&key).is_some() {
          self.total = self.total.saturating_sub(1);
        }
        if bucket.is_empty() {
          self.buckets.remove(&domain);
        }
        true
      } else {
        false
      }
    }
  }

  #[derive(Clone, Default)]
  pub struct CookieJar {
    inner: Arc<RwLock<JarInner>>,
  }

  impl fmt::Debug for CookieJar {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      let count = self.inner.read().map_or(0, |g| g.total);
      f.debug_struct("CookieJar").field("count", &count).finish()
    }
  }

  fn current_time() -> Option<SystemTime> {
    #[cfg(any(not(target_arch = "wasm32"), target_os = "wasi"))]
    {
      Some(SystemTime::now())
    }
    #[cfg(all(target_arch = "wasm32", not(target_os = "wasi")))]
    {
      None
    }
  }

  fn trim_ows(s: &str) -> &str {
    s.trim_matches([' ', '\t'])
  }

  fn is_valid_cookie_value(s: &str) -> bool {
    s.bytes().all(|b| b >= 0x20 && b != 0x7f && b != b';')
  }

  fn is_valid_domain_attr(s: &str) -> bool {
    s.bytes().all(|b| b > 0x20 && b != 0x7f)
  }

  fn is_public_suffix(domain: &str) -> bool {
    matches!(
      domain,
      "co.uk"
        | "org.uk"
        | "gov.uk"
        | "ac.uk"
        | "me.uk"
        | "net.uk"
        | "com.au"
        | "org.au"
        | "net.au"
        | "gov.au"
        | "edu.au"
        | "co.jp"
        | "ne.jp"
        | "or.jp"
        | "ac.jp"
        | "go.jp"
        | "com.br"
        | "org.br"
        | "net.br"
        | "gov.br"
        | "com.cn"
        | "org.cn"
        | "net.cn"
        | "gov.cn"
        | "edu.cn"
        | "co.nz"
        | "org.nz"
        | "net.nz"
        | "govt.nz"
        | "co.in"
        | "co.kr"
        | "co.za"
        | "com.mx"
        | "com.tw"
        | "com.hk"
        | "com.sg"
        | "github.io"
        | "gitlab.io"
        | "pages.dev"
        | "workers.dev"
        | "vercel.app"
        | "netlify.app"
        | "herokuapp.com"
        | "appspot.com"
        | "web.app"
        | "firebaseapp.com"
        | "cloudfront.net"
        | "amazonaws.com"
        | "s3.amazonaws.com"
        | "azurewebsites.net"
        | "fly.dev"
        | "onrender.com"
    )
  }

  fn is_ip_host(host: &str) -> bool {
    host.trim_matches(['[', ']']).parse::<IpAddr>().is_ok()
  }

  fn domain_matches(host: &str, domain: &str) -> bool {
    if host == domain {
      return true;
    }
    host.len() > domain.len() && host.ends_with(domain) && host.as_bytes()[host.len() - domain.len() - 1] == b'.'
  }

  fn default_path(url: &Url) -> String {
    let path = url.path();
    if !path.starts_with('/') {
      return "/".to_owned();
    }
    match path.rfind('/') {
      Some(0) | None => "/".to_owned(),
      Some(idx) => path[..idx].to_owned(),
    }
  }

  fn path_matches(req_path: &str, cookie_path: &str) -> bool {
    if req_path == cookie_path {
      return true;
    }
    req_path.starts_with(cookie_path) && (cookie_path.ends_with('/') || req_path.as_bytes().get(cookie_path.len()) == Some(&b'/'))
  }

  fn parse_expires(val: &str) -> Option<SystemTime> {
    httpdate::parse_http_date(val).ok().or_else(|| val.contains('-').then(|| httpdate::parse_http_date(&val.replace('-', " ")).ok()).flatten())
  }

  fn normalize_req_host(host: &str) -> Cow<'_, str> {
    if host.bytes().any(|b| b.is_ascii_uppercase()) { Cow::Owned(host.to_ascii_lowercase()) } else { Cow::Borrowed(host) }
  }

  fn visit_domain_candidates(req_host: &str, is_ip: bool, mut visit: impl FnMut(&str, bool)) {
    visit(req_host, true);
    if is_ip {
      return;
    }
    let mut suffix = req_host;
    while let Some((_, parent)) = suffix.split_once('.') {
      if parent.is_empty() {
        break;
      }
      visit(parent, false);
      suffix = parent;
    }
  }

  impl CookieJar {
    pub fn new() -> Self {
      Self::default()
    }

    pub fn add_cookie_str(&self, cookie: &str, url: &Url) {
      self.store_response_cookies(url, &[cookie.to_owned()]);
    }

    pub fn store_response_cookies_at(&self, url: &Url, set_cookie_headers: &[String], now: SystemTime) {
      self.store_response_cookies_inner(url, set_cookie_headers, Some(now));
    }

    pub fn cookie_header_for_url_at(&self, url: &Url, now: SystemTime) -> Option<String> {
      self.cookie_header_for_url_inner(url, Some(now))
    }

    pub fn clear(&self) {
      if let Ok(mut guard) = self.inner.write() {
        guard.buckets.clear();
        guard.total = 0;
      }
    }

    pub fn len(&self) -> usize {
      let now = current_time();
      self.inner.read().map_or(0, |g| g.buckets.values().flat_map(HashMap::values).filter(|c| !is_expired(c, now)).count())
    }

    #[doc(hidden)]
    pub fn raw_stored_count(&self) -> usize {
      self.inner.read().map_or(0, |g| g.total)
    }

    pub fn is_empty(&self) -> bool {
      self.len() == 0
    }

    fn store_response_cookies_inner(&self, url: &Url, set_cookie_headers: &[String], now: Option<SystemTime>) {
      if set_cookie_headers.is_empty() {
        return;
      }
      let is_https = url.scheme().eq_ignore_ascii_case("https");
      let Ok(mut guard) = self.inner.write() else {
        return;
      };
      for raw in set_cookie_headers {
        let Some((domain, key, mut cookie, expired_now)) = parse_set_cookie(raw, url, now) else {
          continue;
        };
        if expired_now {
          let inner = &mut *guard;
          if let Some(bucket) = inner.buckets.get_mut(&domain) {
            if let Some(existing) = bucket.get(&key)
              && (!existing.secure || is_https)
            {
              bucket.remove(&key);
              inner.total = inner.total.saturating_sub(1);
            }
            if bucket.is_empty() {
              inner.buckets.remove(&domain);
            }
          }
          continue;
        }
        if let Some(bucket) = guard.buckets.get_mut(&domain)
          && let Some(existing) = bucket.get_mut(&key)
        {
          if existing.secure && !is_https {
            continue;
          }
          cookie.created_seq = existing.created_seq;
          *existing = cookie;
          continue;
        }
        if guard.buckets.get(&domain).is_some_and(|b| b.len() >= MAX_COOKIES_PER_DOMAIN) {
          guard.prune_expired_in_domain(&domain, now);
          while guard.buckets.get(&domain).is_some_and(|b| b.len() >= MAX_COOKIES_PER_DOMAIN) && guard.evict_oldest_in_domain(&domain) {}
        }
        if guard.total >= MAX_COOKIES_TOTAL {
          guard.prune_expired_all(now);
          while guard.total >= MAX_COOKIES_TOTAL && guard.evict_oldest_global() {}
        }
        cookie.created_seq = guard.next_seq;
        guard.next_seq = guard.next_seq.wrapping_add(1);
        guard.buckets.entry(domain).or_default().insert(key, cookie);
        guard.total += 1;
      }
    }

    fn cookie_header_for_url_inner(&self, url: &Url, now: Option<SystemTime>) -> Option<String> {
      let req_host = normalize_req_host(url.host_str()?);
      let req_path = url.path();
      let is_https = url.scheme().eq_ignore_ascii_case("https");
      let is_ip = is_ip_host(&req_host);

      let mut saw_expired = false;
      let out = {
        let guard = self.inner.read().ok()?;
        let mut matched: Vec<(&str, &str, &StoredCookie)> = Vec::new();
        visit_domain_candidates(&req_host, is_ip, |candidate, is_exact| {
          let Some(bucket) = guard.buckets.get(candidate) else {
            return;
          };
          for ((path, name), c) in bucket {
            if is_expired(c, now) {
              saw_expired = true;
              continue;
            }
            if (!is_exact && c.host_only) || (c.secure && !is_https) || !path_matches(req_path, path) {
              continue;
            }
            matched.push((path.as_str(), name.as_str(), c));
          }
        });
        if matched.is_empty() {
          None
        } else {
          matched.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.2.created_seq.cmp(&b.2.created_seq)));
          let mut out = String::new();
          for (i, (_, name, c)) in matched.iter().enumerate() {
            if i > 0 {
              out.push_str("; ");
            }
            out.push_str(name);
            out.push('=');
            out.push_str(&c.value);
          }
          Some(out)
        }
      };

      if saw_expired && let Ok(mut guard) = self.inner.write() {
        visit_domain_candidates(&req_host, is_ip, |candidate, _| {
          guard.prune_expired_in_domain(candidate, now);
        });
      }

      out
    }
  }

  fn is_expired(cookie: &StoredCookie, now: Option<SystemTime>) -> bool {
    match (cookie.expires, now) {
      (Some(exp), Some(n)) => exp <= n,
      _ => false,
    }
  }

  fn parse_set_cookie(raw: &str, url: &Url, now: Option<SystemTime>) -> Option<(String, CookieKey, StoredCookie, bool)> {
    let req_host = url.host_str()?.to_ascii_lowercase();
    let is_https = url.scheme().eq_ignore_ascii_case("https");
    let mut parts = raw.split(';');
    let (name_raw, val_raw) = parts.next()?.split_once('=')?;
    let name = trim_ows(name_raw);
    let value = trim_ows(val_raw);
    if !super::is_valid_http_token(name) || !is_valid_cookie_value(value) || name.len().saturating_add(value.len()) > MAX_COOKIE_BYTES {
      return None;
    }

    let mut attr_domain: Option<String> = None;
    let mut attr_path: Option<String> = None;
    let mut max_age: Option<i64> = None;
    let mut expires_at: Option<SystemTime> = None;
    let mut secure = false;

    for attr in parts {
      let attr = trim_ows(attr);
      if attr.is_empty() {
        continue;
      }
      let (k, v) = attr.split_once('=').map_or((attr, ""), |(k, v)| (trim_ows(k), trim_ows(v)));
      if k.eq_ignore_ascii_case("domain") {
        if !is_valid_domain_attr(v) {
          return None;
        }
        if !v.is_empty() {
          let norm = v.trim_start_matches('.').trim_end_matches('.').to_ascii_lowercase();
          if norm.is_empty() {
            return None;
          }
          attr_domain = Some(norm);
        }
      } else if k.eq_ignore_ascii_case("path") {
        if !is_valid_cookie_value(v) {
          return None;
        }
        if v.starts_with('/') {
          attr_path = Some(v.to_owned());
        }
      } else if k.eq_ignore_ascii_case("max-age") {
        if let Ok(secs) = v.parse::<i64>() {
          max_age = Some(secs);
        }
      } else if k.eq_ignore_ascii_case("expires") {
        if let Some(ts) = parse_expires(v) {
          expires_at = Some(ts);
        }
      } else if k.eq_ignore_ascii_case("secure") {
        secure = true;
      }
    }

    if secure && !is_https {
      return None;
    }

    let (domain, host_only) = if let Some(d) = attr_domain {
      if is_ip_host(&req_host) || is_ip_host(&d) || !d.contains('.') || d.split('.').any(str::is_empty) || is_public_suffix(&d) || !domain_matches(&req_host, &d) {
        return None;
      }
      (d, false)
    } else {
      (req_host, true)
    };

    let path = attr_path.unwrap_or_else(|| default_path(url));
    let (expires, expired_now) = match max_age {
      Some(secs) if secs <= 0 => (Some(SystemTime::UNIX_EPOCH), true),
      Some(secs) => (now.and_then(|n| n.checked_add(Duration::from_secs(secs as u64))), false),
      None => {
        let expired = match (expires_at, now) {
          (Some(exp), Some(n)) => exp <= n,
          _ => false,
        };
        (expires_at, expired)
      }
    };

    Some((domain, (path, name.to_owned()), StoredCookie { value: value.to_owned(), host_only, expires, secure, created_seq: 0 }, expired_now))
  }

  impl CookieStore for CookieJar {
    fn store_response_cookies(&self, url: &Url, set_cookie_headers: &[String]) {
      self.store_response_cookies_inner(url, set_cookie_headers, current_time());
    }

    fn cookie_header_for_url(&self, url: &Url) -> Option<String> {
      self.cookie_header_for_url_inner(url, current_time())
    }
  }
}

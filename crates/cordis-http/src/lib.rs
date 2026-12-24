#![forbid(unsafe_code)]
//! Pure-Rust HTTP and SSE client service (`std:http`) built on `ntex`.

pub use self as client;
pub use self as config;
pub use bytes::Bytes;
#[cfg(not(target_arch = "wasm32"))]
pub use cordis_core::LruCache;
pub use security as ssrf;
pub use security::*;

use std::any::Any;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, SystemTime};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
pub use cordis_core::{AbortController, AbortSignal, AbortSubscription};
use cordis_core::{AsyncCascadeMode, Context, CoreError, Disposable, EffectOutput, EventKey};
use cordis_fs::Fs;
use futures_util::stream::{self, Stream, StreamExt};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use url::Url;

pub const DEFAULT_MAX_BODY_BYTES: usize = 64 * 1024 * 1024;
pub const DEFAULT_MAX_DECOMPRESSION_RATIO: usize = 100;
const DEFAULT_MAX_REDIRECTS: usize = 20;
#[cfg(feature = "compression")]
const AUTO_ACCEPT_ENCODING: &str = "gzip, deflate, br";
#[cfg(not(feature = "compression"))]
const AUTO_ACCEPT_ENCODING: &str = "identity";
#[cfg(not(target_arch = "wasm32"))]
const DEADLINE_TIMEOUT_PREFIX: &str = "\0cordis-http-deadline-timeout:";

pub use cordis_package_wasm::wire::services::http::is_valid_http_token;
pub fn is_valid_http_field_value(s: &str) -> bool {
  s.bytes().all(|b| b == b'\t' || (0x20..=0x7E).contains(&b) || b >= 0x80)
}
pub fn mime_type_for_path(path: &str) -> &'static str {
  let ext = path.rsplit('.').next().unwrap_or("");
  if ext.len() > 5 || !ext.is_ascii() {
    return "application/octet-stream";
  }
  let mut buf = [0u8; 5];
  for (dst, &b) in buf.iter_mut().zip(ext.as_bytes()) {
    *dst = b.to_ascii_lowercase();
  }
  match &buf[..ext.len()] {
    b"html" | b"htm" => "text/html; charset=utf-8",
    b"css" => "text/css; charset=utf-8",
    b"js" | b"mjs" => "text/javascript; charset=utf-8",
    b"json" => "application/json; charset=utf-8",
    b"txt" | b"md" | b"csv" | b"log" => "text/plain; charset=utf-8",
    b"xml" => "application/xml; charset=utf-8",
    b"svg" => "image/svg+xml",
    b"png" => "image/png",
    b"jpg" | b"jpeg" => "image/jpeg",
    b"gif" => "image/gif",
    b"webp" => "image/webp",
    b"ico" => "image/x-icon",
    b"woff2" => "font/woff2",
    b"wasm" => "application/wasm",
    b"pdf" => "application/pdf",
    _ => "application/octet-stream",
  }
}
pub fn decode_percent_strict(input: &str) -> Result<String, &'static str> {
  cordis_fs::decode_percent_strict_result(input)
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
  cordis_integrity::codec::encode_postcard(v).map_err(|e| HttpError::decode_error(format!("postcard serialize: {e}")))
}
pub fn from_postcard_bytes<T: DeserializeOwned>(b: &[u8]) -> Result<T, HttpError> {
  cordis_integrity::codec::decode_postcard(b).map_err(|e| HttpError::decode_error(format!("postcard deserialize: {e}")))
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

fn lower_key<'a>(k: &'a str, buf: &'a mut [u8; 64]) -> Cow<'a, str> {
  if !k.bytes().any(|b| b.is_ascii_uppercase()) {
    Cow::Borrowed(k)
  } else if k.len() <= buf.len() {
    for (d, s) in buf.iter_mut().zip(k.bytes()) {
      *d = s.to_ascii_lowercase();
    }
    Cow::Borrowed(std::str::from_utf8(&buf[..k.len()]).unwrap_or(k))
  } else {
    Cow::Owned(k.to_ascii_lowercase())
  }
}

fn into_lower(mut s: String) -> String {
  if s.bytes().any(|b| b.is_ascii_uppercase()) {
    s.make_ascii_lowercase();
  }
  s
}

#[derive(Debug, Clone, Default)]
pub struct HttpHeaders {
  entries: Arc<HashMap<String, Vec<String>>>,
  #[allow(clippy::box_collection)]
  delta: Option<Box<HashMap<String, Option<Vec<String>>>>>,
}
impl PartialEq for HttpHeaders {
  fn eq(&self, other: &Self) -> bool {
    if self.delta.is_none() && other.delta.is_none() {
      return Arc::ptr_eq(&self.entries, &other.entries) || self.entries == other.entries;
    }
    if self.len() != other.len() {
      return false;
    }
    self.live_entries().all(|(k, vs)| other.get_raw(k) == Some(vs))
  }
}
impl Eq for HttpHeaders {}
impl Serialize for HttpHeaders {
  fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
    use serde::ser::{SerializeMap, SerializeStruct};
    struct Entries<'a>(&'a HttpHeaders);
    impl Serialize for Entries<'_> {
      fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut m = s.serialize_map(Some(self.0.len()))?;
        for (k, vs) in self.0.live_entries() {
          m.serialize_entry(k, vs)?;
        }
        m.end()
      }
    }
    let mut st = s.serialize_struct("W", 1)?;
    st.serialize_field("entries", &Entries(self))?;
    st.end()
  }
}
impl<'de> Deserialize<'de> for HttpHeaders {
  fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    #[derive(Deserialize)]
    struct W {
      #[serde(default)]
      entries: HashMap<String, Vec<String>>,
    }
    Ok(Self { entries: Arc::new(W::deserialize(d)?.entries), delta: None })
  }
}
impl HttpHeaders {
  pub fn new() -> Self {
    Self::default()
  }
  fn get_raw(&self, lower_k: &str) -> Option<&[String]> {
    if let Some(delta) = &self.delta
      && let Some(entry) = delta.get(lower_k)
    {
      return entry.as_deref();
    }
    self.entries.get(lower_k).map(Vec::as_slice)
  }
  fn live_entries(&self) -> impl Iterator<Item = (&str, &[String])> {
    let base = self.entries.iter().filter(|(k, _)| self.delta.as_ref().is_none_or(|d| !d.contains_key(k.as_str()))).map(|(k, vs)| (k.as_str(), vs.as_slice()));
    let overlay = self.delta.iter().flat_map(|d| d.iter()).filter_map(|(k, opt)| opt.as_deref().map(|vs| (k.as_str(), vs)));
    base.chain(overlay)
  }
  pub fn is_empty(&self) -> bool {
    self.len() == 0
  }
  pub fn len(&self) -> usize {
    let Some(delta) = &self.delta else {
      return self.entries.len();
    };
    let mut n = self.entries.len();
    for (k, opt) in delta.iter() {
      match (self.entries.contains_key(k), opt.is_some()) {
        (false, true) => n += 1,
        (true, false) => n -= 1,
        _ => {}
      }
    }
    n
  }
  fn set_lower(&mut self, k: String, v: String) {
    if self.delta.is_none()
      && let Some(map) = Arc::get_mut(&mut self.entries)
    {
      map.insert(k, vec![v]);
    } else {
      self.delta.get_or_insert_with(Default::default).insert(k, Some(vec![v]));
    }
  }
  pub fn set(&mut self, k: impl Into<String>, v: impl Into<String>) {
    self.set_lower(into_lower(k.into()), v.into());
  }
  pub fn with(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
    self.set(k, v);
    self
  }
  fn append_lower(&mut self, k: impl Into<String>, v: impl Into<String>) {
    let (k, v) = (k.into(), v.into());
    if self.delta.is_none()
      && let Some(map) = Arc::get_mut(&mut self.entries)
    {
      map.entry(k).or_default().push(v);
      return;
    }
    let delta = self.delta.get_or_insert_with(Default::default);
    if let Some(slot) = delta.get_mut(&k) {
      match slot {
        Some(vs) => vs.push(v),
        None => *slot = Some(vec![v]),
      }
    } else {
      let mut vs = self.entries.get(&k).cloned().unwrap_or_default();
      vs.push(v);
      delta.insert(k, Some(vs));
    }
  }
  pub fn append(&mut self, k: impl Into<String>, v: impl Into<String>) {
    self.append_lower(into_lower(k.into()), v);
  }
  pub fn remove(&mut self, k: &str) -> Option<Vec<String>> {
    let mut b = [0u8; 64];
    let lk = lower_key(k, &mut b);
    if self.delta.is_none()
      && let Some(map) = Arc::get_mut(&mut self.entries)
    {
      return map.remove(lk.as_ref());
    }
    if let Some(delta) = &mut self.delta
      && let Some(slot) = delta.get_mut(lk.as_ref())
    {
      return if self.entries.contains_key(lk.as_ref()) { slot.take() } else { delta.remove(lk.as_ref()).flatten() };
    }
    let prev = self.entries.get(lk.as_ref())?.clone();
    self.delta.get_or_insert_with(Default::default).insert(lk.into_owned(), None);
    Some(prev)
  }
  fn lookup(&self, k: &str) -> Option<&[String]> {
    let mut b = [0u8; 64];
    self.get_raw(lower_key(k, &mut b).as_ref())
  }
  pub fn contains(&self, k: &str) -> bool {
    self.lookup(k).is_some()
  }
  pub fn get(&self, k: &str) -> Option<&str> {
    self.lookup(k).and_then(|v| v.first()).map(String::as_str)
  }
  pub fn get_all(&self, k: &str) -> &[String] {
    self.lookup(k).unwrap_or(&[])
  }
  pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
    self.live_entries().flat_map(|(k, vs)| vs.iter().map(move |v| (k, v.as_str())))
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
    match v {
      Some(v) => self.push_set(k, v),
      None => self.push_omit(k),
    }
  }
  pub fn push_set(&mut self, k: impl Into<String>, v: impl Into<String>) {
    self.ops.push((into_lower(k.into()), HeaderPatchOp::Set(v.into())));
  }
  pub fn push_append(&mut self, k: impl Into<String>, v: impl Into<String>) {
    self.ops.push((into_lower(k.into()), HeaderPatchOp::Append(v.into())));
  }
  pub fn push_omit(&mut self, k: impl Into<String>) {
    self.ops.push((into_lower(k.into()), HeaderPatchOp::Omit));
  }
  pub fn set(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
    self.push_set(k, v);
    self
  }
  pub fn append(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
    self.push_append(k, v);
    self
  }
  pub fn omit(mut self, k: impl Into<String>) -> Self {
    self.push_omit(k);
    self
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
  Duration::from_millis((if p.jitter { raw * (0.5 + 0.5 * rand.clamp(0.0, 1.0)) } else { raw }).max(0.0) as u64)
}
fn next_entropy_hash() -> blake3::Hash {
  static SEQ: AtomicU64 = AtomicU64::new(1);
  let mut h = blake3::Hasher::new();
  h.update(b"cordis-http:entropy:v1").update(&SEQ.fetch_add(1, Ordering::Relaxed).to_le_bytes());
  #[cfg(any(not(target_arch = "wasm32"), target_os = "wasi"))]
  if let Ok(d) = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH) {
    h.update(&d.as_nanos().to_le_bytes());
  }
  #[cfg(not(target_arch = "wasm32"))]
  h.update(&std::process::id().to_le_bytes());
  h.finalize()
}
pub fn compute_backoff_delay(p: &ResolvedRetryPolicy, attempt: u32) -> Duration {
  let bits = u64::from_le_bytes(next_entropy_hash().as_bytes()[..8].try_into().unwrap_or([0; 8]));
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
    let host = normalize_hostname(raw_host);
    let authorization = if !parsed.username().is_empty() || parsed.password().is_some() {
      let user = decode_percent_strict(parsed.username()).map_err(|e| HttpError::config_error(format!("invalid proxy username encoding: {e}")))?;
      let pass = parsed.password().map(decode_percent_strict).transpose().map_err(|e| HttpError::config_error(format!("invalid proxy password encoding: {e}")))?.unwrap_or_default();
      Some(format!("Basic {}", BASE64_STANDARD.encode(format!("{user}:{pass}").as_bytes())))
    } else {
      None
    };
    Ok(Self { host, port: parsed.port_or_known_default().unwrap_or(80), authorization, sanitized_url: sanitize_parsed_url(&parsed) })
  }
  pub fn auth_digest(&self) -> Option<[u8; 32]> {
    self.authorization.as_deref().map(|a| *blake3::hash(a.as_bytes()).as_bytes())
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpRange(IpAddr, u8);
impl IpRange {
  pub const fn new(network: IpAddr, prefix: u8) -> Self {
    Self(network, prefix)
  }
  pub const fn parts(self) -> (IpAddr, u8) {
    (self.0, self.1)
  }
  pub const fn mask_v4(prefix: u8) -> u32 {
    if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) }
  }
  pub const fn mask_v6(prefix: u8) -> u128 {
    if prefix == 0 { 0 } else { u128::MAX << (128 - prefix) }
  }
  pub fn parse(cidr: &str) -> Option<Self> {
    let t = cidr.trim();
    let (raw_ip, pfx) = t.split_once('/').map_or((t, None), |(i, p)| (i, Some(p)));
    let ip: IpAddr = raw_ip.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(raw_ip).parse().ok()?;
    let max = if ip.is_ipv4() { 32u8 } else { 128u8 };
    let p = match pfx {
      Some(v) => v.parse::<u8>().ok()?,
      None => max,
    };
    if p > max {
      return None;
    }
    if let IpAddr::V6(v6) = ip
      && let Some(v4) = v6.to_ipv4_mapped()
    {
      return Some(if p >= 96 { Self(IpAddr::V4(v4), p - 96) } else { Self(IpAddr::V6(Ipv6Addr::from(u128::from(v6) & Self::mask_v6(p))), p) });
    }
    Some(Self(ip, p))
  }
  pub fn contains(self, ip: IpAddr) -> bool {
    match (self.0, ip) {
      (IpAddr::V6(a), IpAddr::V6(b)) => (u128::from(a) & Self::mask_v6(self.1)) == (u128::from(b) & Self::mask_v6(self.1)),
      (IpAddr::V4(a), _) => match normalize_ip(ip) {
        IpAddr::V4(b) => (u32::from(a) & Self::mask_v4(self.1)) == (u32::from(b) & Self::mask_v4(self.1)),
        IpAddr::V6(_) => false,
      },
      _ => false,
    }
  }
}

pub fn parse_bracketed_ipv6(s: &str) -> Option<(Ipv6Addr, Option<u16>)> {
  let (inner, after) = s.strip_prefix('[')?.split_once(']')?;
  let port = if after.is_empty() {
    None
  } else {
    let p = after.strip_prefix(':')?;
    Some(p.bytes().all(|b| b.is_ascii_digit()).then(|| p.parse::<u16>().ok()).flatten()?)
  };
  Some((inner.parse().ok()?, port))
}

pub fn split_host_port(s: &str) -> Option<(&str, Option<u16>)> {
  match s.rsplit_once(':') {
    Some((h, p)) if !h.contains(':') && p.bytes().all(|b| b.is_ascii_digit()) => Some((h, Some(p.parse::<u16>().ok()?))),
    Some(_) => None,
    None => Some((s, None)),
  }
}

#[derive(Clone)]
enum NoProxyRule {
  Wildcard,
  Cidr(IpRange),
  Ip(IpAddr, Option<u16>),
  Domain(String, Option<u16>),
}
fn parse_no_proxy_entry(entry: &str) -> Result<NoProxyRule, String> {
  if entry == "*" {
    return Ok(NoProxyRule::Wildcard);
  }
  if entry.contains('/') {
    return IpRange::parse(entry).map(NoProxyRule::Cidr).ok_or_else(|| format!("invalid CIDR in no_proxy entry '{entry}'"));
  }
  if entry.starts_with('[') {
    let (ip, port) = parse_bracketed_ipv6(entry).filter(|(_, p)| p.is_none_or(|n| n > 0)).ok_or_else(|| format!("invalid IPv6 in no_proxy entry '{entry}'"))?;
    return Ok(NoProxyRule::Ip(normalize_ip(IpAddr::V6(ip)), port));
  }
  if let Ok(ip) = entry.parse::<Ipv6Addr>() {
    return Ok(NoProxyRule::Ip(normalize_ip(IpAddr::V6(ip)), None));
  }
  let (host_part, port) = split_host_port(entry).filter(|(_, p)| p.is_none_or(|n| n > 0)).ok_or_else(|| format!("invalid host or port in no_proxy entry '{entry}'"))?;
  if let Ok(ip) = host_part.parse::<Ipv4Addr>() {
    return Ok(NoProxyRule::Ip(IpAddr::V4(ip), port));
  }
  let stripped = host_part.strip_prefix("*.").unwrap_or(host_part);
  let domain = stripped.trim_start_matches('.').trim_end_matches('.');
  if domain.is_empty() || domain.contains('*') || domain.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control()) {
    return Err(format!("invalid host in no_proxy entry '{entry}'"));
  }
  Ok(NoProxyRule::Domain(domain.to_ascii_lowercase(), port))
}
fn parse_no_proxy_rules(rules: &str) -> Result<Arc<[NoProxyRule]>, String> {
  rules.split(',').map(str::trim).filter(|s| !s.is_empty()).map(parse_no_proxy_entry).collect::<Result<Vec<_>, _>>().map(Arc::from)
}
fn host_matches_domain(host: &str, domain: &str) -> bool {
  host.eq_ignore_ascii_case(domain) || (host.len() > domain.len() && host.as_bytes()[host.len() - domain.len() - 1] == b'.' && host[host.len() - domain.len()..].eq_ignore_ascii_case(domain))
}
fn matches_no_proxy_rules(rules: &[NoProxyRule], url: &Url) -> bool {
  let Some(raw_host) = url.host_str() else {
    return false;
  };
  let host = normalize_hostname(raw_host);
  let target_port = url.port_or_known_default();
  let target_ip = host.parse::<IpAddr>().ok().map(normalize_ip);
  rules.iter().any(|rule| match rule {
    NoProxyRule::Wildcard => true,
    NoProxyRule::Cidr(range) => target_ip.is_some_and(|ip| range.contains(ip)),
    NoProxyRule::Ip(ip, port) => port.is_none_or(|p| Some(p) == target_port) && target_ip == Some(*ip),
    NoProxyRule::Domain(dom, port) => port.is_none_or(|p| Some(p) == target_port) && host_matches_domain(&host, dom),
  })
}

#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyConfig {
  pub http_proxy: Option<String>,
  pub https_proxy: Option<String>,
  pub all_proxy: Option<String>,
  #[serde(default)]
  pub no_proxy: Option<String>,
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
  pub fn with_no_proxy(mut self, rules: impl Into<String>) -> Self {
    self.no_proxy = Some(rules.into());
    self
  }
  pub fn from_env() -> Self {
    #[cfg(not(target_arch = "wasm32"))]
    return Self::from_env_with(|k| std::env::var(k).ok());
    #[cfg(target_arch = "wasm32")]
    Self::default()
  }
  pub fn from_env_with<F: Fn(&str) -> Option<String>>(lookup: F) -> Self {
    let pick = |u: &str, l: &str| lookup(u).or_else(|| lookup(l)).map(|v| v.trim().to_owned()).filter(|v| !v.is_empty());
    Self { http_proxy: pick("HTTP_PROXY", "http_proxy"), https_proxy: pick("HTTPS_PROXY", "https_proxy"), all_proxy: pick("ALL_PROXY", "all_proxy"), no_proxy: pick("NO_PROXY", "no_proxy") }
  }
  pub fn resolve_for(&self, url: &Url) -> Result<Option<ResolvedProxy>, HttpError> {
    let parsed = self.no_proxy.as_deref().map(parse_no_proxy_rules).transpose().map_err(HttpError::config_error)?;
    self.resolve_for_with_rules(url, parsed.as_deref())
  }
  fn resolve_for_with_rules(&self, url: &Url, no_proxy: Option<&[NoProxyRule]>) -> Result<Option<ResolvedProxy>, HttpError> {
    if no_proxy.is_some_and(|rules| matches_no_proxy_rules(rules, url)) {
      return Ok(None);
    }
    let sel = match url.scheme() {
      "http" => self.http_proxy.as_deref().or(self.all_proxy.as_deref()),
      "https" => self.https_proxy.as_deref().or(self.all_proxy.as_deref()),
      _ => None,
    };
    sel.map(ResolvedProxy::from_url).transpose()
  }
}

#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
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
}
pub type HttpIntercept = HttpConfig;
impl fmt::Debug for HttpConfig {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("HttpConfig").field("base_url", &self.base_url).field("timeout", &self.timeout).field("tls", &self.tls).field("proxy", &self.proxy).finish()
  }
}
macro_rules! http_cfg_methods {
  (copy: [$($cf:ident),*]; clone: [$($lf:ident),*]) => {
    pub fn is_empty(&self) -> bool { self.headers.is_empty() $(&& self.$cf.is_none())* $(&& self.$lf.is_none())* }
    pub fn merge(&self, ov: &Self) -> Self {
      let mut headers = self.headers.clone(); headers.extend_from(&ov.headers);
      Self { headers, $($cf: ov.$cf.or(self.$cf),)* $($lf: ov.$lf.clone().or_else(|| self.$lf.clone()),)* }
    }
    pub fn merge_all<'a>(configs: impl IntoIterator<Item = &'a Self>) -> Self { configs.into_iter().fold(Self::default(), |a, c| a.merge(c)) }
    pub fn with_tls(mut self, tls: HttpTlsConfig) -> Self { self.tls = Some(tls); self }
    pub fn with_proxy(mut self, proxy: ProxyConfig) -> Self { self.proxy = Some(proxy); self }
    pub fn effective_keep_alive(&self) -> bool { self.keep_alive.unwrap_or(true) }
    pub fn effective_auto_decompress(&self) -> bool { self.auto_decompress.unwrap_or(true) }
    pub fn effective_max_body_bytes(&self) -> Option<usize> { match self.max_body_bytes { Some(0) => None, Some(n) => Some(n), None => Some(DEFAULT_MAX_BODY_BYTES) } }
    pub fn effective_max_decompression_ratio(&self) -> Option<usize> { match self.max_decompression_ratio { Some(0) => None, Some(n) => Some(n), None => Some(DEFAULT_MAX_DECOMPRESSION_RATIO) } }
  };
}
impl HttpConfig {
  http_cfg_methods!(
    copy: [timeout, connect_timeout, headers_timeout, body_timeout, redirect, max_redirects, max_body_bytes, auto_decompress, max_decompression_ratio, keep_alive, block_private_ips, allow_loopback];
    clone: [base_url, retry, tls, proxy]
  );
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
macro_rules! req_cfg_methods {
  (cfg: [$($f:ident : $t:ty),*]; top: [$($tf:ident : $tt:ty),*]; both: [$($bf:ident : $bt:ty),*]) => {
    pub fn new() -> Self { Self::default() }
    pub fn try_clone(&self) -> Option<Self> {
      Some(Self {
        method: self.method.clone(), body: self.body.try_clone_replayable()?, redirect: self.redirect, block_private_ips: self.block_private_ips, allow_loopback: self.allow_loopback,
        config: self.config.clone(), params: self.params.clone(), signal: self.signal.clone(), pinned_addrs: self.pinned_addrs.clone(), response_type: self.response_type.clone(),
        validate_status: self.validate_status.clone(), on_redirect: self.on_redirect.clone(),
      })
    }
    $(pub fn $f(mut self, v: $t) -> Self { self.config.$f = Some(v); self })*
    $(pub fn $tf(mut self, v: $tt) -> Self { self.$tf = Some(v); self })*
    $(pub fn $bf(mut self, v: $bt) -> Self { self.$bf = v; self.config.$bf = Some(v); self })*
    pub fn base_url(mut self, v: impl Into<String>) -> Self { self.config.base_url = Some(v.into()); self }
    pub fn method(mut self, m: impl Into<String>) -> Self { self.method = Some(m.into()); self }
    pub fn header(mut self, k: impl Into<String>, v: impl Into<String>) -> Self { self.config.headers.push_set(k, v); self }
    pub fn append_header(mut self, k: impl Into<String>, v: impl Into<String>) -> Self { self.config.headers.push_append(k, v); self }
    pub fn omit_header(mut self, k: impl Into<String>) -> Self { self.config.headers.push_omit(k); self }
    pub fn headers(mut self, p: HeaderPatch) -> Self { self.config.headers.extend_from(&p); self }
    pub fn param(mut self, k: impl Into<String>, v: impl Into<String>) -> Self { self.params.push((k.into(), v.into())); self }
    pub fn body(mut self, b: impl Into<RequestBody>) -> Self { self.body = b.into(); self }
    pub fn params<I: IntoIterator<Item = (K, V)>, K: Into<String>, V: Into<String>>(mut self, ps: I) -> Self { self.params.extend(ps.into_iter().map(|(k, v)| (k.into(), v.into()))); self }
    pub fn query<T: Serialize + ?Sized>(mut self, v: &T) -> Result<Self, HttpError> {
      let qs = serde_urlencoded::to_string(v).map_err(|e| HttpError::config_error(format!("query encode: {e}")))?;
      self.params.extend(url::form_urlencoded::parse(qs.as_bytes()).map(|(k, v)| (k.into_owned(), v.into_owned())));
      Ok(self)
    }
    pub fn json<T: Serialize + ?Sized>(mut self, v: &T) -> Result<Self, HttpError> { self.body = RequestBody::json(v)?; Ok(self) }
    pub fn form<T: Serialize + ?Sized>(mut self, v: &T) -> Result<Self, HttpError> { self.body = RequestBody::form(v)?; Ok(self) }
    pub fn form_pairs<I: IntoIterator<Item = (K, V)>, K: AsRef<str>, V: AsRef<str>>(mut self, p: I) -> Self { self.body = RequestBody::form_pairs(p); self }
    pub fn multipart(mut self, form: MultipartForm) -> Result<Self, HttpError> { self.body = RequestBody::multipart(form)?; Ok(self) }
    pub fn validate_status<F: Fn(u16) -> bool + Send + Sync + 'static>(mut self, f: F) -> Self { self.validate_status = Some(Arc::new(f)); self }
  };
}
impl RequestConfig {
  req_cfg_methods!(
    cfg: [timeout: u64, connect_timeout: u64, headers_timeout: u64, body_timeout: u64, max_redirects: usize, max_body_bytes: usize, auto_decompress: bool, max_decompression_ratio: usize, retry: RetryConfig, proxy: ProxyConfig];
    top: [signal: AbortSignal, pinned_addrs: Vec<SocketAddr>, response_type: ResponseType, on_redirect: RedirectHook];
    both: [redirect: RedirectMode, block_private_ips: bool, allow_loopback: bool]
  );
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

fn validate_tls(tls: &HttpTlsConfig) -> Result<(), ConfigValidationError> {
  if let Some(id) = tls.client_identity() {
    let empty = match id {
      ClientIdentity::Pem { cert_chain_pem: c, private_key_pem: k } => c.is_empty() || k.is_empty(),
      ClientIdentity::PemBundle(b) => b.is_empty(),
      ClientIdentity::Der { cert_chain_der: c, private_key_der: k } => c.is_empty() || c.iter().any(Vec::is_empty) || k.is_empty(),
    };
    if empty {
      return Err(ConfigValidationError { path: "tls.clientIdentity".into(), message: "client identity buffers must not be empty".into() });
    }
  }
  #[cfg(all(not(target_arch = "wasm32"), feature = "tls"))]
  {
    cached_http_rustls_client_config(tls).map_err(|e| ConfigValidationError { path: "tls".into(), message: e.message().to_owned() })?;
    Ok(())
  }
  #[cfg(all(not(target_arch = "wasm32"), not(feature = "tls")))]
  {
    Err(ConfigValidationError { path: "tls".into(), message: "TLS configuration requires the `tls` feature".into() })
  }
  #[cfg(target_arch = "wasm32")]
  {
    Ok(())
  }
}
fn validate_http_config_non_tls(config: &HttpConfig) -> Result<Option<Arc<[NoProxyRule]>>, ConfigValidationError> {
  let ve = |path: String, message: &str| Err(ConfigValidationError { path, message: message.into() });
  if let Some(base) = &config.base_url
    && !Url::parse(base).is_ok_and(|u| matches!(u.scheme(), "http" | "https"))
  {
    return ve("base_url".into(), "must be a valid http/https URL");
  }
  for (name, op) in config.headers.entries() {
    if !is_valid_http_token(name) {
      return ve(format!("headers.{name}"), "invalid HTTP header name");
    }
    if let HeaderPatchOp::Set(v) | HeaderPatchOp::Append(v) = op
      && !is_valid_http_field_value(v)
    {
      return ve(format!("headers.{name}"), "invalid HTTP header value");
    }
  }
  if let Some(r) = &config.retry {
    if r.backoff_factor.is_some_and(|f| !f.is_finite() || f < 1.0) {
      return ve("retry.backoff_factor".into(), "must be finite and >= 1.0");
    }
    if let (Some(d), Some(m)) = (r.delay, r.max_delay)
      && m < d
    {
      return ve("retry.max_delay".into(), "must be >= retry.delay");
    }
  }
  let mut no_proxy = None;
  if let Some(p) = &config.proxy {
    for (path, raw) in [("proxy.http_proxy", &p.http_proxy), ("proxy.https_proxy", &p.https_proxy), ("proxy.all_proxy", &p.all_proxy)] {
      if let Some(s) = raw {
        ResolvedProxy::from_url(s).map_err(|e| ConfigValidationError { path: path.into(), message: e.message().to_owned() })?;
      }
    }
    if let Some(np) = &p.no_proxy {
      no_proxy = Some(parse_no_proxy_rules(np).map_err(|message| ConfigValidationError { path: "proxy.no_proxy".into(), message })?);
    }
  }
  Ok(no_proxy)
}
pub fn validate_http_config(config: &HttpConfig) -> Result<(), ConfigValidationError> {
  validate_http_config_non_tls(config)?;
  if let Some(tls) = &config.tls {
    validate_tls(tls)?;
  }
  Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum HttpErrorCode {
  Timeout,
  StatusError,
  NetworkError,
  ConfigError,
  DecodeError,
  RedirectError,
  Aborted,
}
impl HttpErrorCode {
  pub fn as_str(self) -> &'static str {
    match self {
      Self::Timeout => "TIMEOUT",
      Self::StatusError => "STATUS_ERROR",
      Self::NetworkError => "NETWORK_ERROR",
      Self::ConfigError => "CONFIG_ERROR",
      Self::DecodeError => "DECODE_ERROR",
      Self::RedirectError => "REDIRECT_ERROR",
      Self::Aborted => "ABORTED",
    }
  }
  pub fn is_retryable(self) -> bool {
    matches!(self, Self::Timeout | Self::NetworkError)
  }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpErrorMeta {
  pub code: Option<HttpErrorCode>,
  pub method: Option<String>,
  pub url: Option<String>,
  pub status: Option<u16>,
  pub timeout_ms: Option<u64>,
}
#[derive(Clone)]
pub struct HttpError {
  message: String,
  meta: Box<HttpErrorMeta>,
  response: Option<Box<HttpResponse>>,
  cause: Option<Arc<dyn std::error::Error + Send + Sync + 'static>>,
}
impl fmt::Debug for HttpError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("HttpError").field("message", &self.message).field("code", &self.meta.code).field("status", &self.meta.status).finish()
  }
}
impl fmt::Display for HttpError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(&self.message)
  }
}
impl std::error::Error for HttpError {
  fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
    self.cause.as_deref().map(|e| e as &(dyn std::error::Error + 'static))
  }
}
macro_rules! err_fns {
  (simple: [$($sf:ident => $sc:ident),*]; pred: [$($pf:ident => $pc:ident),*]; get: [$($gf:ident (&$gs:ident) -> $gt:ty : $gb:expr),*]) => {
    $(pub fn $sf(msg: impl Into<String>) -> Self { Self::simple(HttpErrorCode::$sc, msg) })*
    $(pub fn $pf(&self) -> bool { self.meta.code == Some(HttpErrorCode::$pc) })*
    $(pub fn $gf(&$gs) -> $gt { $gb })*
  };
}
impl HttpError {
  err_fns!(
    simple: [config_error => ConfigError, decode_error => DecodeError, invalid_url => ConfigError, aborted => Aborted];
    pred: [is_timeout => Timeout, is_status => StatusError, is_redirect => RedirectError, is_decode => DecodeError, is_network => NetworkError, is_config => ConfigError, is_aborted => Aborted];
    get: [
      code(&self) -> Option<HttpErrorCode> : self.meta.code, status(&self) -> Option<u16> : self.meta.status, timeout_ms(&self) -> Option<u64> : self.meta.timeout_ms,
      method(&self) -> Option<&str> : self.meta.method.as_deref(), url(&self) -> Option<&str> : self.meta.url.as_deref(), meta(&self) -> &HttpErrorMeta : &self.meta,
      message(&self) -> &str : &self.message, response(&self) -> Option<&HttpResponse> : self.response.as_deref(),
      cause(&self) -> Option<&(dyn std::error::Error + Send + Sync + 'static)> : self.cause.as_deref(),
      is_retryable(&self) -> bool : self.meta.code.is_some_and(HttpErrorCode::is_retryable)
    ]
  );
  pub fn new(
    message: impl Into<String>, code: Option<HttpErrorCode>, response: Option<HttpResponse>, method: Option<String>, url: Option<String>, status: Option<u16>, timeout_ms: Option<u64>,
  ) -> Self {
    let resolved_url = url.map(|u| sanitize_url(&u)).or_else(|| response.as_ref().filter(|r| !r.url.is_empty()).map(|r| sanitize_url(&r.url)));
    let resolved_status = status.or_else(|| response.as_ref().map(|r| r.status));
    Self { message: message.into(), meta: Box::new(HttpErrorMeta { code, method, url: resolved_url, status: resolved_status, timeout_ms }), response: response.map(Box::new), cause: None }
  }
  fn simple(code: HttpErrorCode, msg: impl Into<String>) -> Self {
    Self::new(msg, Some(code), None, None, None, None, None)
  }
  pub fn status_error(method: impl Into<String>, url: &str, status: u16, txt: &str, resp: Option<HttpResponse>) -> Self {
    let (m, clean) = (method.into(), sanitize_url(url));
    let msg = if txt.is_empty() { format!("HTTP {status} for {m} {clean}") } else { format!("HTTP {status} {txt} for {m} {clean}") };
    Self::new(msg, Some(HttpErrorCode::StatusError), resp, Some(m), Some(clean), Some(status), None)
  }
  pub fn timeout(method: impl Into<String>, url: &str, ms: u64) -> Self {
    let (m, clean) = (method.into(), sanitize_url(url));
    Self::new(format!("HTTP request timed out after {ms}ms: {m} {clean}"), Some(HttpErrorCode::Timeout), None, Some(m), Some(clean), None, Some(ms))
  }
  pub fn network(method: impl Into<String>, url: &str, reason: impl Into<String>, cause: Option<Arc<dyn std::error::Error + Send + Sync + 'static>>) -> Self {
    let (m, clean, r) = (method.into(), sanitize_url(url), reason.into());
    let mut e = Self::new(format!("HTTP network error for {m} {clean}: {r}"), Some(HttpErrorCode::NetworkError), None, Some(m), Some(clean), None, None);
    e.cause = cause;
    e
  }
  pub fn redirect_error(method: impl Into<String>, url: &str, reason: impl Into<String>) -> Self {
    let (m, clean, r) = (method.into(), sanitize_url(url), reason.into());
    Self::new(format!("HTTP redirect error for {m} {clean}: {r}"), Some(HttpErrorCode::RedirectError), None, Some(m), Some(clean), None, None)
  }
  pub fn with_cause<E: std::error::Error + Send + Sync + 'static>(mut self, err: E) -> Self {
    self.cause = Some(Arc::new(err));
    self
  }
}

fn abort_reason_to_error(reason: String, method: &str, url: &str) -> HttpError {
  #[cfg(not(target_arch = "wasm32"))]
  if let Some(ms_str) = reason.strip_prefix(DEADLINE_TIMEOUT_PREFIX)
    && let Ok(ms) = ms_str.parse::<u64>()
  {
    return HttpError::timeout(method, url, ms);
  }
  let _ = (method, url);
  HttpError::aborted(reason)
}

pub type BoxByteStream = Pin<Box<dyn Stream<Item = Result<Bytes, HttpError>> + Send>>;
fn json_to_vec<T: Serialize + ?Sized>(v: &T) -> Result<Vec<u8>, HttpError> {
  serde_json::to_vec(v).map_err(|e| HttpError::decode_error(format!("JSON encode: {e}")))
}
fn decode_json_bytes<T: DeserializeOwned>(b: &[u8]) -> Result<T, HttpError> {
  serde_json::from_slice(b).map_err(|e| HttpError::decode_error(format!("JSON decode: {e}")))
}

fn generate_multipart_boundary() -> String {
  next_entropy_hash().to_hex()[..32].to_owned()
}
fn is_valid_multipart_boundary(s: &str) -> bool {
  (1..=70).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+' | b'\''))
}
fn push_escaped_param(buf: &mut Vec<u8>, s: &str) {
  for b in s.bytes() {
    if b == b'"' || b == b'\\' {
      buf.push(b'\\');
    }
    buf.push(b);
  }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultipartPart {
  body: Bytes,
  file_name: Option<String>,
  mime_str: Option<String>,
  headers: Vec<(String, String)>,
}
impl MultipartPart {
  pub fn text(value: impl Into<String>) -> Self {
    Self::bytes(Bytes::from(value.into()))
  }
  pub fn bytes(value: impl Into<Bytes>) -> Self {
    Self { body: value.into(), file_name: None, mime_str: None, headers: Vec::new() }
  }
  pub fn file_name(mut self, filename: impl Into<String>) -> Self {
    self.file_name = Some(filename.into());
    self
  }
  pub fn mime_str(mut self, mime: impl Into<String>) -> Self {
    self.mime_str = Some(mime.into());
    self
  }
  pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
    self.headers.push((name.into(), value.into()));
    self
  }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultipartForm {
  boundary: String,
  parts: Vec<(String, MultipartPart)>,
}
impl Default for MultipartForm {
  fn default() -> Self {
    Self::new()
  }
}
impl MultipartForm {
  pub fn new() -> Self {
    Self { boundary: generate_multipart_boundary(), parts: Vec::new() }
  }
  pub fn with_boundary(boundary: impl Into<String>) -> Self {
    Self { boundary: boundary.into(), parts: Vec::new() }
  }
  pub fn boundary(&self) -> &str {
    &self.boundary
  }
  pub fn text(self, name: impl Into<String>, value: impl Into<String>) -> Self {
    self.part(name, MultipartPart::text(value))
  }
  pub fn bytes(self, name: impl Into<String>, value: impl Into<Bytes>) -> Self {
    self.part(name, MultipartPart::bytes(value))
  }
  pub fn part(mut self, name: impl Into<String>, part: MultipartPart) -> Self {
    self.parts.push((name.into(), part));
    self
  }
  pub fn encode(&self) -> Result<(String, Bytes), HttpError> {
    if !is_valid_multipart_boundary(&self.boundary) {
      return Err(HttpError::config_error("invalid multipart boundary"));
    }
    let est = self.parts.iter().fold(self.boundary.len() + 8, |acc, (_, p)| acc.saturating_add(p.body.len()).saturating_add(128));
    let mut buf = Vec::with_capacity(est);
    let boundary = self.boundary.as_bytes();
    let push = |buf: &mut Vec<u8>, parts: &[&[u8]]| parts.iter().for_each(|s| buf.extend_from_slice(s));
    for (name, part) in &self.parts {
      if !is_valid_http_field_value(name) {
        return Err(HttpError::config_error("invalid multipart part name"));
      }
      push(&mut buf, &[b"--", boundary, b"\r\nContent-Disposition: form-data; name=\""]);
      push_escaped_param(&mut buf, name);
      buf.push(b'"');
      if let Some(filename) = &part.file_name {
        if !is_valid_http_field_value(filename) {
          return Err(HttpError::config_error("invalid multipart filename"));
        }
        buf.extend_from_slice(b"; filename=\"");
        push_escaped_param(&mut buf, filename);
        buf.push(b'"');
      }
      buf.extend_from_slice(b"\r\n");
      if let Some(mime) = &part.mime_str {
        if mime.is_empty() || !is_valid_http_field_value(mime) {
          return Err(HttpError::config_error("invalid multipart part Content-Type"));
        }
        push(&mut buf, &[b"Content-Type: ", mime.as_bytes(), b"\r\n"]);
      }
      for (hk, hv) in &part.headers {
        if !is_valid_http_token(hk) {
          return Err(HttpError::config_error("invalid multipart part header name"));
        }
        if !is_valid_http_field_value(hv) {
          return Err(HttpError::config_error("invalid multipart part header value"));
        }
        push(&mut buf, &[hk.as_bytes(), b": ", hv.as_bytes(), b"\r\n"]);
      }
      push(&mut buf, &[b"\r\n", &part.body, b"\r\n"]);
    }
    push(&mut buf, &[b"--", boundary, b"--\r\n"]);
    Ok((format!("multipart/form-data; boundary={}", self.boundary), Bytes::from(buf)))
  }
}

#[derive(Clone, Default)]
pub enum RequestBody {
  #[default]
  Empty,
  Bytes {
    data: Bytes,
    content_type: Option<String>,
  },
  Stream {
    stream: Arc<Mutex<Option<BoxByteStream>>>,
    content_type: Option<String>,
  },
}
impl fmt::Debug for RequestBody {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Empty => f.write_str("RequestBody::Empty"),
      Self::Bytes { data, content_type } => write!(f, "RequestBody::Bytes({}B, ct={content_type:?})", data.len()),
      Self::Stream { content_type, .. } => write!(f, "RequestBody::Stream(ct={content_type:?})"),
    }
  }
}
macro_rules! req_body_from {
  ($($t:ty => $f:ident),*) => { $(impl From<$t> for RequestBody { fn from(v: $t) -> Self { Self::$f(v) } })* };
}
req_body_from!(&str => text, String => text, Bytes => bytes, Vec<u8> => bytes);
impl RequestBody {
  pub fn empty() -> Self {
    Self::Empty
  }
  pub fn text(s: impl Into<String>) -> Self {
    Self::bytes_with_content_type(Bytes::from(s.into()), "text/plain; charset=utf-8")
  }
  pub fn bytes(data: impl Into<Bytes>) -> Self {
    Self::Bytes { data: data.into(), content_type: None }
  }
  pub fn bytes_with_content_type(data: impl Into<Bytes>, ct: impl Into<String>) -> Self {
    Self::Bytes { data: data.into(), content_type: Some(ct.into()) }
  }
  pub fn json<T: Serialize + ?Sized>(v: &T) -> Result<Self, HttpError> {
    Ok(Self::bytes_with_content_type(Bytes::from(json_to_vec(v).map_err(|e| HttpError::config_error(e.message()))?), "application/json"))
  }
  pub fn postcard<T: Serialize + ?Sized>(v: &T) -> Result<Self, HttpError> {
    Ok(Self::bytes_with_content_type(Bytes::from(to_postcard_bytes(v).map_err(|e| HttpError::config_error(e.message()))?), "application/x-postcard"))
  }
  pub fn form<T: Serialize + ?Sized>(v: &T) -> Result<Self, HttpError> {
    let s = serde_urlencoded::to_string(v).map_err(|e| HttpError::config_error(format!("form encode: {e}")))?;
    Ok(Self::bytes_with_content_type(Bytes::from(s), "application/x-www-form-urlencoded"))
  }
  pub fn form_pairs<I: IntoIterator<Item = (K, V)>, K: AsRef<str>, V: AsRef<str>>(pairs: I) -> Self {
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in pairs {
      ser.append_pair(k.as_ref(), v.as_ref());
    }
    Self::bytes_with_content_type(Bytes::from(ser.finish()), "application/x-www-form-urlencoded")
  }
  pub fn multipart(form: MultipartForm) -> Result<Self, HttpError> {
    let (ct, data) = form.encode()?;
    Ok(Self::bytes_with_content_type(data, ct))
  }
  pub fn is_empty(&self) -> bool {
    matches!(self, Self::Empty)
  }
  pub fn is_replayable(&self) -> bool {
    !matches!(self, Self::Stream { .. })
  }
  pub fn try_clone_replayable(&self) -> Option<Self> {
    self.is_replayable().then(|| self.clone())
  }
  pub fn default_content_type(&self) -> Option<&str> {
    match self {
      Self::Empty => None,
      Self::Bytes { content_type, .. } | Self::Stream { content_type, .. } => content_type.as_deref(),
    }
  }
  pub fn stream<S: Stream<Item = Result<Bytes, HttpError>> + Send + 'static>(s: S, content_type: Option<String>) -> Self {
    Self::Stream { stream: Arc::new(Mutex::new(Some(Box::pin(s)))), content_type }
  }
  pub fn take_stream(&self) -> Option<BoxByteStream> {
    match self {
      Self::Stream { stream, .. } => stream.lock().ok().and_then(|mut g| g.take()),
      _ => None,
    }
  }
}

#[derive(Debug, Clone, Default)]
pub struct HttpRequestMeta {
  pub method: String,
  pub url: String,
}
enum BodyInner {
  Empty,
  Buffered(Bytes),
  Stream(BoxByteStream),
  ReadyStream(BoxByteStream),
}
type AbortGuard = Arc<dyn Any + Send + Sync>;

#[derive(Clone)]
pub struct ResponseBody {
  inner: Arc<Mutex<Option<BodyInner>>>,
  guard: Arc<Mutex<Option<AbortGuard>>>,
  cancelled: Arc<AtomicBool>,
  max_body_bytes: Option<usize>,
  declared_len: Option<u64>,
}
impl fmt::Debug for ResponseBody {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("ResponseBody").field("max_body_bytes", &self.max_body_bytes).finish()
  }
}
impl Default for ResponseBody {
  fn default() -> Self {
    Self::empty()
  }
}
impl ResponseBody {
  fn wrap(inner: BodyInner) -> Self {
    Self { inner: Arc::new(Mutex::new(Some(inner))), guard: Arc::new(Mutex::new(None)), cancelled: Arc::new(AtomicBool::new(false)), max_body_bytes: None, declared_len: None }
  }
  pub fn empty() -> Self {
    Self::wrap(BodyInner::Empty)
  }
  pub fn from_stream<S: Stream<Item = Result<Bytes, HttpError>> + Send + 'static>(s: S) -> Self {
    Self::wrap(BodyInner::Stream(Box::pin(s)))
  }
  pub fn from_bytes(bytes: impl Into<Bytes>) -> Self {
    let b = bytes.into();
    let len = b.len() as u64;
    let mut body = if b.is_empty() { Self::empty() } else { Self::wrap(BodyInner::Buffered(b)) };
    body.declared_len = Some(len);
    body
  }
  pub fn with_max_body_bytes(mut self, max: Option<usize>) -> Self {
    self.max_body_bytes = max;
    self
  }
  pub fn set_max_body_bytes(&mut self, max: Option<usize>) {
    self.max_body_bytes = max;
  }
  pub fn set_declared_content_length(&mut self, len: Option<u64>) {
    self.declared_len = len;
  }
  pub fn content_length(&self) -> Option<u64> {
    self.declared_len
  }
  pub fn max_body_bytes(&self) -> Option<usize> {
    self.max_body_bytes
  }
  fn set_abort_guard(&self, g: AbortGuard) {
    if let Ok(mut slot) = self.guard.lock() {
      *slot = Some(g);
    }
  }
  fn take_abort_guard(&self) -> Option<AbortGuard> {
    self.guard.lock().ok().and_then(|mut g| g.take())
  }
  pub fn cancel(&self) {
    self.cancelled.store(true, Ordering::Release);
    if let Ok(mut g) = self.inner.lock() {
      *g = None;
    }
    if let Ok(mut g) = self.guard.lock() {
      *g = None;
    }
  }

  fn check_declared_len(&self) -> Result<(), HttpError> {
    if let (Some(max), Some(decl)) = (self.max_body_bytes, self.declared_len)
      && decl > max as u64
    {
      self.cancel();
      return Err(HttpError::decode_error(format!("response Content-Length ({decl}) exceeds max_body_bytes ({max})")));
    }
    Ok(())
  }

  pub fn into_stream(&self) -> BoxByteStream {
    let (max, cancelled, guard) = (self.max_body_bytes, Arc::clone(&self.cancelled), self.take_abort_guard());
    match self.inner.lock().ok().and_then(|mut g| g.take()) {
      None | Some(BodyInner::Empty) => Box::pin(stream::empty()),
      Some(BodyInner::ReadyStream(s)) => s,
      Some(BodyInner::Buffered(c)) => {
        Box::pin(stream::once(async move { if max.is_some_and(|m| c.len() > m) { Err(HttpError::decode_error("response body exceeded max_body_bytes")) } else { Ok(c) } }))
      }
      Some(BodyInner::Stream(inner)) => Box::pin(stream::unfold((inner, cancelled, guard, 0usize), move |(mut s, c, g, mut seen)| async move {
        if c.load(Ordering::Acquire) {
          return None;
        }
        match s.next().await? {
          Ok(chunk) => {
            seen = seen.saturating_add(chunk.len());
            let res = if max.is_some_and(|m| seen > m) { Err(HttpError::decode_error("response body exceeded max_body_bytes")) } else { Ok(chunk) };
            Some((res, (s, c, g, seen)))
          }
          Err(e) => Some((Err(e), (s, c, g, seen))),
        }
      })),
    }
  }
  pub async fn chunk(&mut self) -> Result<Option<Bytes>, HttpError> {
    self.check_declared_len()?;
    if self.cancelled.load(Ordering::Acquire) {
      return Ok(None);
    }
    let mut stream = self.into_stream();
    match stream.next().await {
      Some(Ok(chunk)) => {
        if !self.cancelled.load(Ordering::Acquire)
          && let Ok(mut g) = self.inner.lock()
          && !self.cancelled.load(Ordering::Acquire)
        {
          *g = Some(BodyInner::ReadyStream(stream));
        }
        Ok(Some(chunk))
      }
      Some(Err(e)) => Err(e),
      None => Ok(None),
    }
  }
  pub async fn bytes(&self) -> Result<Bytes, HttpError> {
    self.check_declared_len()?;
    let mut s = self.into_stream();
    let Some(first) = s.next().await.transpose()? else {
      return Ok(Bytes::new());
    };
    let Some(second) = s.next().await.transpose()? else {
      return Ok(first);
    };
    let cap =
      self.declared_len.and_then(|d| usize::try_from(d).ok()).map(|d| d.min(self.max_body_bytes.unwrap_or(usize::MAX)).min(4 * 1024 * 1024)).unwrap_or(0).max(first.len().saturating_add(second.len()));
    let mut buf = Vec::with_capacity(cap);
    buf.extend_from_slice(&first);
    buf.extend_from_slice(&second);
    while let Some(c) = s.next().await {
      buf.extend_from_slice(&c?);
    }
    Ok(Bytes::from(buf))
  }
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
  pub status: u16,
  pub status_text: String,
  pub headers: HttpHeaders,
  pub url: String,
  pub body: ResponseBody,
  meta: Option<HttpRequestMeta>,
}
impl HttpResponse {
  fn with_body(status: u16, status_text: impl Into<String>, body: ResponseBody) -> Self {
    Self { status, status_text: status_text.into(), headers: HttpHeaders::new(), url: String::new(), body, meta: None }
  }
  pub fn new(s: u16, t: impl Into<String>, b: impl Into<Bytes>) -> Self {
    Self::with_body(s, t, ResponseBody::from_bytes(b))
  }
  pub fn empty(s: u16, t: impl Into<String>) -> Self {
    Self::with_body(s, t, ResponseBody::empty())
  }
  pub fn streaming<S: Stream<Item = Result<Bytes, HttpError>> + Send + 'static>(s: u16, t: impl Into<String>, st: S) -> Self {
    Self::with_body(s, t, ResponseBody::from_stream(st))
  }
  pub fn with_max_body_bytes(mut self, m: Option<usize>) -> Self {
    self.body.set_max_body_bytes(m);
    self
  }
  pub fn with_header(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
    self.headers.append(k, v);
    self
  }
  pub fn with_url(mut self, u: impl Into<String>) -> Self {
    self.url = u.into();
    self
  }
  pub fn with_meta(mut self, m: HttpRequestMeta) -> Self {
    self.meta = Some(m);
    self
  }
  pub fn with_headers(mut self, h: HttpHeaders) -> Self {
    self.headers = h;
    self
  }
  pub fn content_length(&self) -> Option<u64> {
    self.body.content_length()
  }
  pub fn is_informational(&self) -> bool {
    (100..200).contains(&self.status)
  }
  pub fn is_success(&self) -> bool {
    (200..300).contains(&self.status)
  }
  pub fn is_redirection(&self) -> bool {
    (300..400).contains(&self.status)
  }
  pub fn is_client_error(&self) -> bool {
    (400..500).contains(&self.status)
  }
  pub fn is_server_error(&self) -> bool {
    (500..600).contains(&self.status)
  }
  pub fn stream(&self) -> BoxByteStream {
    self.body.into_stream()
  }
  pub fn sse_stream(&self) -> SseStream {
    SseStream::new(self.stream())
  }
  pub fn sse(self) -> SseStream {
    self.sse_stream()
  }
  pub fn cancel(&self) {
    self.body.cancel()
  }
  fn status_error_parts(&self) -> (String, String, u16, String) {
    let m = self.meta.as_ref().map_or("GET", |x| x.method.as_str()).to_owned();
    let u = self.meta.as_ref().map_or(self.url.as_str(), |x| x.url.as_str()).to_owned();
    (m, u, self.status, self.status_text.clone())
  }
  pub fn error_for_status(self) -> Result<Self, HttpError> {
    if self.is_success() {
      return Ok(self);
    }
    let (m, u, st, txt) = self.status_error_parts();
    Err(HttpError::status_error(m, &u, st, &txt, Some(self)))
  }
  pub fn error_for_status_ref(&self) -> Result<&Self, HttpError> {
    if self.is_success() {
      return Ok(self);
    }
    let (m, u, st, txt) = self.status_error_parts();
    Err(HttpError::status_error(m, &u, st, &txt, None))
  }
  pub async fn chunk(&mut self) -> Result<Option<Bytes>, HttpError> {
    self.body.chunk().await
  }
  pub async fn bytes(&self) -> Result<Bytes, HttpError> {
    self.body.bytes().await
  }
  pub async fn text(&self) -> Result<String, HttpError> {
    Ok(String::from_utf8_lossy(&self.bytes().await?).into_owned())
  }
  pub async fn json<T: DeserializeOwned>(&self) -> Result<T, HttpError> {
    decode_json_bytes(&self.bytes().await?)
  }
  pub async fn postcard<T: DeserializeOwned>(&self) -> Result<T, HttpError> {
    from_postcard_bytes(&self.bytes().await?)
  }
  pub async fn json_bytes(&self) -> Result<Bytes, HttpError> {
    let b = self.bytes().await?;
    let _: serde::de::IgnoredAny = decode_json_bytes(&b)?;
    Ok(b)
  }
}

pub enum DecodedValue {
  Text(String),
  JsonBytes(Bytes),
  Bytes(Bytes),
  Headers(HttpHeaders),
  Stream(BoxByteStream),
}
impl fmt::Debug for DecodedValue {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Text(s) => write!(f, "DecodedValue::Text({s:?})"),
      Self::JsonBytes(b) => write!(f, "DecodedValue::JsonBytes({}B)", b.len()),
      Self::Bytes(b) => write!(f, "DecodedValue::Bytes({}B)", b.len()),
      Self::Headers(h) => write!(f, "DecodedValue::Headers({h:?})"),
      Self::Stream(_) => f.write_str("DecodedValue::Stream(..)"),
    }
  }
}
macro_rules! decoded_into {
  ($($f:ident => $v:ident ($t:ty),)*) => { $(pub fn $f(self) -> Result<$t, HttpError> { match self { Self::$v(x) => Ok(x), _ => Err(HttpError::decode_error(concat!("expected ", stringify!($v)))) } })* };
}
impl DecodedValue {
  pub fn from_json<T: Serialize + ?Sized>(v: &T) -> Result<Self, HttpError> {
    Ok(Self::JsonBytes(Bytes::from(json_to_vec(v)?)))
  }
  pub fn into_json<T: DeserializeOwned>(self) -> Result<T, HttpError> {
    decode_json_bytes(&self.into_json_bytes()?)
  }
  decoded_into!(into_text => Text(String), into_json_bytes => JsonBytes(Bytes), into_bytes => Bytes(Bytes), into_headers => Headers(HttpHeaders), into_stream => Stream(BoxByteStream),);
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseEvent {
  pub event: String,
  pub data: String,
  pub id: Option<String>,
  pub retry: Option<u64>,
}
impl SseEvent {
  pub fn json<T: DeserializeOwned>(&self) -> Result<T, HttpError> {
    decode_json_bytes(self.data.as_bytes())
  }
}
#[derive(Default)]
struct SseState {
  buf: Vec<u8>,
  pending: VecDeque<SseEvent>,
  bom_checked: bool,
  pending_cr: bool,
  eof: bool,
  event_type: String,
  data: String,
  last_id_buf: String,
  last_id: String,
  retry_ms: Option<u64>,
  pending_retry: Option<u64>,
}
pub struct SseStream {
  inner: BoxByteStream,
  st: SseState,
}
impl SseStream {
  pub fn new(inner: BoxByteStream) -> Self {
    Self { inner, st: SseState::default() }
  }
  pub fn last_event_id(&self) -> &str {
    &self.st.last_id
  }
  pub fn retry_ms(&self) -> Option<u64> {
    self.st.retry_ms
  }
  fn push_bytes(&mut self, chunk: &[u8]) {
    let st = &mut self.st;
    if chunk.is_empty() {
      return;
    }
    st.buf.extend_from_slice(chunk);
    if !st.bom_checked {
      if st.buf.len() >= 3 {
        if st.buf.starts_with(&[0xEF, 0xBB, 0xBF]) {
          st.buf.drain(..3);
        }
        st.bom_checked = true;
      } else if st.buf[0] != 0xEF || (st.buf.len() == 2 && st.buf[1] != 0xBB) {
        st.bom_checked = true;
      } else {
        return;
      }
    }
    let mut start = usize::from(std::mem::take(&mut st.pending_cr) && st.buf.first() == Some(&b'\n'));
    while let Some(rel) = memchr::memchr2(b'\n', b'\r', &st.buf[start..]) {
      let end = start + rel;
      let line = String::from_utf8_lossy(&st.buf[start..end]).into_owned();
      if st.buf[end] == b'\r' {
        if end + 1 < st.buf.len() {
          start = end + 1 + usize::from(st.buf[end + 1] == b'\n');
        } else {
          st.pending_cr = true;
          start = end + 1;
        }
      } else {
        start = end + 1;
      }
      st.process_line(&line);
    }
    if start > 0 {
      st.buf.drain(..start);
    }
  }
}
impl SseState {
  fn process_line(&mut self, line: &str) {
    if line.is_empty() {
      self.last_id.clone_from(&self.last_id_buf);
      let retry = self.pending_retry.take();
      if self.data.is_empty() {
        self.event_type.clear();
        return;
      }
      if self.data.ends_with('\n') {
        self.data.pop();
      }
      let event = if self.event_type.is_empty() { "message".to_owned() } else { std::mem::take(&mut self.event_type) };
      self.pending.push_back(SseEvent { event, data: std::mem::take(&mut self.data), id: (!self.last_id.is_empty()).then(|| self.last_id.clone()), retry });
      return;
    }
    if line.starts_with(':') {
      return;
    }
    let (field, val) = line.split_once(':').map_or((line, ""), |(f, v)| (f, v.strip_prefix(' ').unwrap_or(v)));
    match field {
      "event" => {
        self.event_type.clear();
        self.event_type.push_str(val);
      }
      "data" => {
        self.data.push_str(val);
        self.data.push('\n');
      }
      "id" if !val.contains('\0') => {
        self.last_id_buf.clear();
        self.last_id_buf.push_str(val);
      }
      "retry" if !val.is_empty() && val.bytes().all(|b| b.is_ascii_digit()) => {
        if let Ok(ms) = val.parse::<u64>() {
          (self.retry_ms, self.pending_retry) = (Some(ms), Some(ms));
        }
      }
      _ => {}
    }
  }
}
impl Stream for SseStream {
  type Item = Result<SseEvent, HttpError>;
  fn poll_next(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Option<Self::Item>> {
    let this = self.get_mut();
    loop {
      if let Some(ev) = this.st.pending.pop_front() {
        return Poll::Ready(Some(Ok(ev)));
      }
      if this.st.eof {
        return Poll::Ready(None);
      }
      match this.inner.as_mut().poll_next(cx) {
        Poll::Ready(Some(Ok(chunk))) => this.push_bytes(&chunk),
        Poll::Ready(Some(Err(err))) => {
          this.st.eof = true;
          return Poll::Ready(Some(Err(err)));
        }
        Poll::Ready(None) => {
          this.st.eof = true;
          this.st.buf.clear();
          return Poll::Ready(None);
        }
        Poll::Pending => return Poll::Pending,
      }
    }
  }
}

#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
mod decompress {
  use crate::{HttpError, HttpResponse, ResponseBody};
  use bytes::Bytes;
  use futures_util::stream::{self, StreamExt};
  use std::io::{self, Write};

  #[derive(Clone, Copy)]
  struct Budget(Option<usize>, &'static str);
  impl Budget {
    fn compute(max_body: Option<usize>, max_ratio: Option<usize>, comp_in: usize, dec_out: usize) -> Result<Self, HttpError> {
      let rc = max_ratio.map(|r| comp_in.max(1).saturating_mul(r).max(64 * 1024));
      let (cap, reason) = match (max_body, rc) {
        (Some(m), Some(r)) if m <= r => (Some(m), "decompressed body exceeded max_body_bytes"),
        (Some(_), Some(r)) | (None, Some(r)) => (Some(r), "decompressed body exceeded safety ratio"),
        (Some(m), None) => (Some(m), "decompressed body exceeded max_body_bytes"),
        (None, None) => (None, ""),
      };
      match cap {
        Some(c) if dec_out > c => Err(HttpError::decode_error(reason)),
        Some(c) => Ok(Self(Some(c - dec_out), reason)),
        None => Ok(Self(None, reason)),
      }
    }
    fn consume(self, n: usize) -> Result<Self, HttpError> {
      match self.0 {
        Some(rem) if n > rem => Err(HttpError::decode_error(self.1)),
        Some(rem) => Ok(Self(Some(rem - n), self.1)),
        None => Ok(self),
      }
    }
  }

  #[derive(Default)]
  struct LimWriter {
    buf: Vec<u8>,
    rem: Option<usize>,
    reason: &'static str,
    exceeded: Option<&'static str>,
  }
  impl LimWriter {
    fn set(&mut self, b: Budget) {
      (self.rem, self.reason, self.exceeded) = (b.0, b.1, None);
    }
    fn map_err(&self, e: io::Error) -> HttpError {
      self.exceeded.map_or_else(|| HttpError::decode_error(format!("decompress: {e}")), HttpError::decode_error)
    }
  }
  impl Write for LimWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
      if let Some(rem) = self.rem {
        if data.len() > rem {
          self.exceeded = Some(self.reason);
          return Err(io::Error::other(self.reason));
        }
        self.rem = Some(rem - data.len());
      }
      self.buf.extend_from_slice(data);
      Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
      Ok(())
    }
  }

  enum Dec {
    Gz(flate2::write::GzDecoder<LimWriter>),
    DeflateInit,
    Zlib(flate2::write::ZlibDecoder<LimWriter>),
    Raw(flate2::write::DeflateDecoder<LimWriter>),
    Br(Box<brotli::DecompressorWriter<LimWriter>>),
  }
  impl Dec {
    fn new(enc: &str) -> Self {
      match enc {
        "gzip" | "x-gzip" => Self::Gz(flate2::write::GzDecoder::new(LimWriter::default())),
        "deflate" => Self::DeflateInit,
        _ => Self::Br(Box::new(brotli::DecompressorWriter::new(LimWriter::default(), 4096))),
      }
    }
    fn map_fin(e: io::Error, b: Budget) -> HttpError {
      if e.kind() == io::ErrorKind::Other && !b.1.is_empty() && e.to_string() == b.1 { HttpError::decode_error(b.1) } else { HttpError::decode_error(format!("decompress: {e}")) }
    }
    fn wf<W: Write>(w: &mut W, input: &[u8], b: Budget, inner: fn(&mut W) -> &mut LimWriter) -> Result<Vec<u8>, HttpError> {
      inner(w).set(b);
      if let Err(e) = w.write_all(input).and_then(|()| w.flush()) {
        return Err(inner(w).map_err(e));
      }
      Ok(std::mem::take(&mut inner(w).buf))
    }
    fn push(&mut self, mut input: &[u8], b: Budget) -> Result<Vec<u8>, HttpError> {
      if input.is_empty() {
        return Ok(Vec::new());
      }
      match self {
        Self::Gz(d) => {
          d.get_mut().set(b);
          while !input.is_empty() {
            let n = d.write(input).map_err(|e| d.get_ref().map_err(e))?;
            if n == 0 {
              let w = std::mem::replace(d, flate2::write::GzDecoder::new(LimWriter::default())).finish().map_err(|e| Self::map_fin(e, b))?;
              *d = flate2::write::GzDecoder::new(w);
              let n2 = d.write(input).map_err(|e| d.get_ref().map_err(e))?;
              if n2 == 0 {
                return Err(HttpError::decode_error("decompress: stalled gzip stream"));
              }
              input = &input[n2..];
            } else {
              input = &input[n..];
            }
          }
          d.flush().map_err(|e| d.get_ref().map_err(e))?;
          Ok(std::mem::take(&mut d.get_mut().buf))
        }
        Self::DeflateInit => {
          let mut z = flate2::write::ZlibDecoder::new(LimWriter::default());
          if let Ok(out) = Self::wf(&mut z, input, b, flate2::write::ZlibDecoder::get_mut) {
            *self = Self::Zlib(z);
            return Ok(out);
          }
          if let Some(reason) = z.get_ref().exceeded {
            return Err(HttpError::decode_error(reason));
          }
          let mut r = flate2::write::DeflateDecoder::new(LimWriter::default());
          let out = Self::wf(&mut r, input, b, flate2::write::DeflateDecoder::get_mut)?;
          *self = Self::Raw(r);
          Ok(out)
        }
        Self::Zlib(d) => Self::wf(d, input, b, flate2::write::ZlibDecoder::get_mut),
        Self::Raw(d) => Self::wf(d, input, b, flate2::write::DeflateDecoder::get_mut),
        Self::Br(d) => Self::wf(d.as_mut(), input, b, brotli::DecompressorWriter::get_mut),
      }
    }
    fn finish(self, b: Budget) -> Result<Vec<u8>, HttpError> {
      macro_rules! fin {
        ($d:ident) => {{
          $d.get_mut().set(b);
          $d.finish().map(|w| w.buf).map_err(|e| Self::map_fin(e, b))
        }};
      }
      match self {
        Self::DeflateInit => Ok(Vec::new()),
        Self::Gz(mut d) => fin!(d),
        Self::Zlib(mut d) => fin!(d),
        Self::Raw(mut d) => fin!(d),
        Self::Br(mut d) => {
          d.get_mut().set(b);
          d.into_inner().map(|w| w.buf).map_err(|w| HttpError::decode_error(w.exceeded.unwrap_or("decompress: brotli truncated")))
        }
      }
    }
  }

  pub(super) fn wrap(mut resp: HttpResponse, encs: &[String], max_body: Option<usize>, max_ratio: Option<usize>) -> Result<HttpResponse, HttpError> {
    if encs.len() > 4 {
      return Err(HttpError::decode_error("too many stacked content-encoding layers"));
    }
    let (guard, raw) = (resp.body.take_abort_guard(), resp.body.into_stream());
    let layers: Vec<Dec> = encs.iter().rev().map(|e| Dec::new(e)).collect();
    let decoded = stream::unfold((raw, Some(layers), 0usize, 0usize, false), move |(mut raw, mut ls_opt, mut comp_in, mut dec_out, mut seen)| async move {
      ls_opt.as_ref()?;
      let step: Result<Option<Bytes>, HttpError> = async {
        loop {
          match raw.next().await {
            Some(Ok(c)) if c.is_empty() => continue,
            Some(Ok(c)) => {
              seen = true;
              comp_in = comp_in.saturating_add(c.len());
              if max_body.is_some_and(|m| comp_in > m) {
                return Err(HttpError::decode_error("compressed body exceeded max_body_bytes"));
              }
              let b = Budget::compute(max_body, max_ratio, comp_in, dec_out)?;
              let ls = ls_opt.as_mut().expect("present");
              let mut cur = ls[0].push(&c, b)?;
              for dec in &mut ls[1..] {
                cur = dec.push(&cur, b)?;
              }
              if !cur.is_empty() {
                dec_out = dec_out.saturating_add(cur.len());
                Budget::compute(max_body, max_ratio, comp_in, dec_out)?;
                return Ok(Some(Bytes::from(cur)));
              }
            }
            Some(Err(e)) => return Err(e),
            None => {
              let fin = ls_opt.take().unwrap_or_default();
              if !seen {
                return Ok(None);
              }
              let b = Budget::compute(max_body, max_ratio, comp_in, dec_out)?;
              let mut cur = Vec::new();
              for mut dec in fin {
                let mut next = if cur.is_empty() { Vec::new() } else { dec.push(&cur, b)? };
                next.extend_from_slice(&dec.finish(b.consume(next.len())?)?);
                cur = next;
              }
              if cur.is_empty() {
                return Ok(None);
              }
              dec_out = dec_out.saturating_add(cur.len());
              Budget::compute(max_body, max_ratio, comp_in, dec_out)?;
              return Ok(Some(Bytes::from(cur)));
            }
          }
        }
      }
      .await;
      match step {
        Ok(Some(b)) => Some((Ok(b), (raw, ls_opt, comp_in, dec_out, seen))),
        Ok(None) => None,
        Err(e) => Some((Err(e), (raw, None, comp_in, dec_out, seen))),
      }
    });
    resp.headers.remove("content-encoding");
    resp.headers.remove("content-length");
    resp.body = ResponseBody::from_stream(decoded).with_max_body_bytes(max_body);
    if let Some(g) = guard {
      resp.body.set_abort_guard(g);
    }
    Ok(resp)
  }
}

fn maybe_decompress_response(resp: HttpResponse, max_body: Option<usize>, max_ratio: Option<usize>) -> Result<HttpResponse, HttpError> {
  #[cfg(target_arch = "wasm32")]
  {
    let _ = (max_body, max_ratio);
    Ok(resp)
  }
  #[cfg(not(target_arch = "wasm32"))]
  {
    if matches!(resp.status, 100..=199 | 204 | 304) || resp.meta.as_ref().is_some_and(|m| m.method.eq_ignore_ascii_case("HEAD")) || resp.headers.get("content-length").is_some_and(|v| v.trim() == "0")
    {
      return Ok(resp);
    }
    let Some(ce) = resp.headers.get("content-encoding") else {
      return Ok(resp);
    };
    let encs: Vec<String> = ce.split(',').map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty() && s != "identity").collect();
    if encs.is_empty() || !encs.iter().all(|e| matches!(e.as_str(), "gzip" | "x-gzip" | "deflate" | "br")) {
      return Ok(resp);
    }
    #[cfg(not(feature = "compression"))]
    {
      let _ = (max_body, max_ratio);
      let ce_owned = ce.to_owned();
      resp.cancel();
      Err(HttpError::decode_error(format!("compressed response ('{ce_owned}') requires the `compression` feature")))
    }
    #[cfg(feature = "compression")]
    decompress::wrap(resp, &encs, max_body, max_ratio)
  }
}

#[derive(Clone, Default)]
pub struct FetchInit {
  pub method: String,
  pub headers: HttpHeaders,
  pub body: RequestBody,
  pub keep_alive: Option<bool>,
  pub redirect: RedirectMode,
  pub max_redirects: Option<usize>,
  pub connect_timeout: Option<u64>,
  pub headers_timeout: Option<u64>,
  pub body_timeout: Option<u64>,
  pub max_body_bytes: Option<usize>,
  pub signal: Option<AbortSignal>,
  pub pinned_addrs: Option<Vec<SocketAddr>>,
  pub block_private_ips: bool,
  pub allow_loopback: bool,
  pub tls: Option<Arc<HttpTlsConfig>>,
  pub proxy: Option<ResolvedProxy>,
  #[cfg(all(not(target_arch = "wasm32"), feature = "tls"))]
  resolved_tls: Option<([u8; 32], Arc<rustls::ClientConfig>)>,
}
pub struct HttpFetchPayload {
  pub url: Url,
  pub init: Mutex<FetchInit>,
  pub config: HttpConfig,
}
impl HttpFetchPayload {
  pub fn init(&self) -> FetchInit {
    self.init.lock().map(|g| g.clone()).unwrap_or_default()
  }
  pub fn take_init(&self) -> FetchInit {
    self.init.lock().map(|mut g| std::mem::take(&mut *g)).unwrap_or_default()
  }
}
pub struct HttpFetchEvent;
impl EventKey for HttpFetchEvent {
  const NAME: &'static str = "http/fetch";
  type Mode = AsyncCascadeMode;
  type Payload = HttpFetchPayload;
  type Output = Result<HttpResponse, HttpError>;
}

pub fn handle_data_url(url: &Url, init: &FetchInit) -> Result<Option<HttpResponse>, HttpError> {
  if url.scheme() != "data" {
    return Ok(None);
  }
  if init.block_private_ips {
    return Err(HttpError::config_error(format!("{SSRF_BLOCKED_PREFIX} disallowed scheme 'data'")));
  }
  if !matches!(init.method.as_str(), "GET" | "HEAD") {
    return Ok(Some(HttpResponse::empty(405, "Method Not Allowed").with_url(url.as_str())));
  }
  let (meta, data) = url.as_str().strip_prefix("data:").unwrap_or("").split_once(',').ok_or_else(|| HttpError::invalid_url("invalid data: URL (missing comma)"))?;
  let (mut b64, mut media) = (false, Vec::new());
  for p in meta.split(';') {
    if p.eq_ignore_ascii_case("base64") {
      b64 = true;
    } else if !p.is_empty() {
      media.push(p);
    }
  }
  let ct = match media.first() {
    None => "text/plain;charset=US-ASCII".into(),
    Some(f) if f.contains('=') => format!("text/plain;{}", media.join(";")),
    _ => media.join(";"),
  };
  let bytes = if b64 {
    let cleaned: String = data.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    BASE64_STANDARD.decode(cleaned.as_bytes()).map_err(|e| HttpError::decode_error(format!("invalid base64: {e}")))?
  } else {
    decode_percent_strict(data).map_err(|e| HttpError::decode_error(format!("invalid percent-encoding: {e}")))?.into_bytes()
  };
  let body = if init.method.eq_ignore_ascii_case("HEAD") { Bytes::new() } else { Bytes::from(bytes) };
  Ok(Some(HttpResponse::new(200, "OK", body).with_url(url.as_str()).with_header("content-type", ct)))
}

pub async fn handle_file_url(url: &Url, init: &FetchInit, fs: &Fs) -> Result<Option<HttpResponse>, HttpError> {
  if url.scheme() != "file" {
    return Ok(None);
  }
  if init.block_private_ips {
    return Err(HttpError::config_error(format!("{SSRF_BLOCKED_PREFIX} disallowed scheme 'file'")));
  }
  let href = url.as_str();
  if !matches!(init.method.as_str(), "GET" | "HEAD") {
    return Ok(Some(HttpResponse::empty(405, "Method Not Allowed").with_url(href)));
  }
  let Ok(file) = fs.file(href) else {
    return Ok(Some(HttpResponse::empty(400, "Bad Request").with_url(href)));
  };
  let fs_err = |err: &dyn fmt::Display| {
    let msg = err.to_string();
    Ok(Some(HttpResponse::empty(if msg.contains("NotFound") || msg.contains("not found") { 404 } else { 500 }, msg).with_url(href)))
  };
  let mut stream = match file.stream(None) {
    Ok(s) => s,
    Err(err) => return fs_err(&err),
  };
  let ct = mime_type_for_path(url.path());
  let first = match stream.next().await {
    Some(Ok(b)) => Some(Bytes::from(b)),
    Some(Err(err)) => return fs_err(&err),
    None => None,
  };
  if init.method == "HEAD" {
    return Ok(Some(HttpResponse::empty(200, "OK").with_url(href).with_header("content-type", ct)));
  }
  let (m_o, u_o) = (init.method.clone(), href.to_owned());
  let rest = stream.map(move |c| c.map(Bytes::from).map_err(|e| HttpError::network(&m_o, &u_o, e.to_string(), None)));
  Ok(Some(HttpResponse::streaming(200, "OK", stream::iter(first.into_iter().map(Ok)).chain(rest)).with_url(href).with_header("content-type", ct)))
}

pub type DecoderFn = Arc<dyn Fn(HttpResponse) -> Pin<Box<dyn Future<Output = Result<DecodedValue, HttpError>> + Send>> + Send + Sync>;
pub fn default_transport() -> Arc<dyn HttpTransport> {
  #[cfg(not(target_arch = "wasm32"))]
  return Arc::new(NtexHttpTransport::new());
  #[cfg(target_arch = "wasm32")]
  return Arc::new(WasmStubTransport);
}

#[cfg(all(not(target_arch = "wasm32"), feature = "tls"))]
type ResolvedTls = Option<([u8; 32], Arc<rustls::ClientConfig>)>;

#[cfg(all(not(target_arch = "wasm32"), feature = "tls"))]
fn resolve_tls_config(tls: Option<&HttpTlsConfig>, base: Option<&CachedConfig>) -> Result<ResolvedTls, ConfigValidationError> {
  let Some(t) = tls else { return Ok(None) };
  let dig = t.digest();
  if let Some((bd, bc)) = base.and_then(|b| b.resolved_tls.as_ref())
    && *bd == dig
  {
    return Ok(Some((dig, Arc::clone(bc))));
  }
  validate_tls(t)?;
  Ok(Some((dig, cached_http_rustls_client_config(t).map_err(|e| ConfigValidationError { path: "tls".into(), message: e.message().to_owned() })?)))
}

fn check_redirect_scheme(method: &str, from_url: &str, next_url: &Url) -> Result<(), HttpError> {
  if matches!(next_url.scheme(), "http" | "https") { Ok(()) } else { Err(HttpError::redirect_error(method, from_url, format!("disallowed redirect scheme: {}", next_url.scheme()))) }
}

struct CachedConfig {
  config: HttpConfig,
  headers: HttpHeaders,
  headers_auto_dec: Option<HttpHeaders>,
  retry: Option<Arc<ResolvedRetryPolicy>>,
  no_proxy: Option<Arc<[NoProxyRule]>>,
  #[cfg(all(not(target_arch = "wasm32"), feature = "tls"))]
  resolved_tls: ResolvedTls,
}
impl CachedConfig {
  fn compile(config: HttpConfig, base: Option<&Self>) -> Result<Arc<Self>, ConfigValidationError> {
    let no_proxy = validate_http_config_non_tls(&config)?;
    #[cfg(all(not(target_arch = "wasm32"), feature = "tls"))]
    let resolved_tls = resolve_tls_config(config.tls.as_ref(), base)?;
    #[cfg(not(all(not(target_arch = "wasm32"), feature = "tls")))]
    {
      let _ = base;
      if let Some(t) = config.tls.as_ref() {
        validate_tls(t)?;
      }
    }
    let headers = merge_headers([&config.headers]);
    let headers_auto_dec = (config.effective_auto_decompress() && !headers.contains("accept-encoding") && !headers.contains("range")).then(|| {
      let mut entries = (*headers.entries).clone();
      entries.insert("accept-encoding".to_owned(), vec![AUTO_ACCEPT_ENCODING.to_owned()]);
      HttpHeaders { entries: Arc::new(entries), delta: None }
    });
    let retry = config.retry.as_ref().map(|r| Arc::new(resolve_retry_policy(r)));
    Ok(Arc::new(Self {
      config,
      headers,
      headers_auto_dec,
      retry,
      no_proxy,
      #[cfg(all(not(target_arch = "wasm32"), feature = "tls"))]
      resolved_tls,
    }))
  }
}

struct ResolvedRequestConfig<'a> {
  base: &'a CachedConfig,
  ov: Option<&'a HttpConfig>,
  retry_override: Option<Arc<ResolvedRetryPolicy>>,
  no_proxy_override: Option<Arc<[NoProxyRule]>>,
  #[cfg(all(not(target_arch = "wasm32"), feature = "tls"))]
  tls_override: ResolvedTls,
}
macro_rules! resolve_getters {
  (copy $($n:ident: $ty:ty),*) => { $(fn $n(&self) -> Option<$ty> { self.ov.and_then(|o| o.$n).or(self.base.config.$n) })* };
  (default $($n:ident => $f:ident: $ty:ty = $d:expr),*) => { $(fn $n(&self) -> $ty { self.ov.and_then(|o| o.$f).or(self.base.config.$f).unwrap_or($d) })* };
  (limit $($n:ident => $f:ident = $d:expr),*) => { $(fn $n(&self) -> Option<usize> { match self.ov.and_then(|o| o.$f).or(self.base.config.$f) { Some(0) => None, Some(n) => Some(n), None => Some($d) } })* };
  (ref $($n:ident: $ty:ty),*) => { $(fn $n(&self) -> Option<&$ty> { self.ov.and_then(|o| o.$n.as_ref()).or(self.base.config.$n.as_ref()) })* };
}
impl<'a> ResolvedRequestConfig<'a> {
  fn resolve(base: &'a CachedConfig, ov: Option<&'a HttpConfig>) -> Result<Self, ConfigValidationError> {
    let no_proxy_override = ov.map(validate_http_config_non_tls).transpose()?.flatten();
    let retry_override = ov.and_then(|o| o.retry.as_ref()).map(|r| Arc::new(resolve_retry_policy(r)));
    #[cfg(all(not(target_arch = "wasm32"), feature = "tls"))]
    let tls_override = resolve_tls_config(ov.and_then(|o| o.tls.as_ref()), Some(base))?;
    #[cfg(not(all(not(target_arch = "wasm32"), feature = "tls")))]
    if let Some(t) = ov.and_then(|o| o.tls.as_ref()) {
      validate_tls(t)?;
    }
    Ok(Self {
      base,
      ov,
      retry_override,
      no_proxy_override,
      #[cfg(all(not(target_arch = "wasm32"), feature = "tls"))]
      tls_override,
    })
  }
  fn base_url(&self) -> Option<&str> {
    self.ov.and_then(|o| o.base_url.as_deref()).or(self.base.config.base_url.as_deref())
  }
  resolve_getters!(copy timeout: u64, connect_timeout: u64, headers_timeout: u64, body_timeout: u64);
  resolve_getters!(default redirect => redirect: RedirectMode = RedirectMode::Follow, max_redirects => max_redirects: usize = DEFAULT_MAX_REDIRECTS, effective_keep_alive => keep_alive: bool = true, effective_auto_decompress => auto_decompress: bool = true, block_private_ips => block_private_ips: bool = false, allow_loopback => allow_loopback: bool = false);
  resolve_getters!(limit effective_max_body_bytes => max_body_bytes = DEFAULT_MAX_BODY_BYTES, effective_max_decompression_ratio => max_decompression_ratio = DEFAULT_MAX_DECOMPRESSION_RATIO);
  resolve_getters!(ref tls: HttpTlsConfig, proxy: ProxyConfig);
  fn retry(&self) -> Option<&ResolvedRetryPolicy> {
    self.retry_override.as_deref().or(self.base.retry.as_deref())
  }
  fn no_proxy(&self) -> Option<&Arc<[NoProxyRule]>> {
    if self.ov.and_then(|o| o.proxy.as_ref()).is_some() { self.no_proxy_override.as_ref() } else { self.base.no_proxy.as_ref() }
  }
  #[cfg(all(not(target_arch = "wasm32"), feature = "tls"))]
  fn resolved_tls(&self) -> Option<([u8; 32], Arc<rustls::ClientConfig>)> {
    self.tls_override.as_ref().or(self.base.resolved_tls.as_ref()).cloned()
  }
  fn build_headers(&self, default_ct: Option<&str>) -> (HttpHeaders, bool) {
    let eff_auto_dec = self.effective_auto_decompress();
    let ov_headers = self.ov.map(|o| &o.headers).filter(|h| !h.is_empty());
    let (mut cur_headers, auto_dec) = match (ov_headers, eff_auto_dec, &self.base.headers_auto_dec) {
      (None, true, Some(h)) => (h.clone(), true),
      (patch, _, _) => {
        let mut h = self.base.headers.clone();
        if let Some(p) = patch {
          p.apply_to(&mut h);
        }
        let auto_dec = eff_auto_dec && !h.contains("accept-encoding") && !h.contains("range");
        if auto_dec {
          h.set_lower("accept-encoding".to_owned(), AUTO_ACCEPT_ENCODING.to_owned());
        }
        (h, auto_dec)
      }
    };
    if let Some(ct) = default_ct
      && !cur_headers.contains("content-type")
    {
      cur_headers.set_lower("content-type".to_owned(), ct.to_owned());
    }
    (cur_headers, auto_dec)
  }
  fn materialize_config(&self) -> HttpConfig {
    match self.ov {
      Some(o) => self.base.config.merge(o),
      None => self.base.config.clone(),
    }
  }
}

struct HttpShared {
  transport: Arc<dyn HttpTransport>,
  fs: Option<Fs>,
  decoders: RwLock<HashMap<String, DecoderFn>>,
}
#[derive(Clone)]
pub struct Http {
  ctx: Context,
  config: HttpConfig,
  cached: Result<Arc<CachedConfig>, ConfigValidationError>,
  shared: Arc<HttpShared>,
}
impl fmt::Debug for Http {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Http").field("config", &self.config).finish()
  }
}
impl cordis_core::Service for Http {
  const NAME: &'static str = "std:http";
  type Metadata = HttpIntercept;
  fn merge_intercept(&self, values: &[Self::Metadata]) -> Self::Metadata {
    values.iter().fold(self.config.clone(), |acc, v| acc.merge(v))
  }
}

#[derive(Clone, Copy)]
struct HopPolicy {
  redirect_mode: RedirectMode,
  max_redirects: usize,
  max_body: Option<usize>,
  max_ratio: Option<usize>,
  auto_dec: bool,
}

macro_rules! http_methods { ($($f:ident => $m:literal),*) => { $(pub fn $f(&self, url: impl Into<String>) -> RequestBuilder<'_> { self.request_builder($m, url) })* }; }
impl Http {
  pub fn register(ctx: &Context, config: HttpConfig) -> Result<Self, CoreError> {
    Self::register_inner(ctx, config, ctx.get_named::<Fs>(<Fs as cordis_core::Service>::NAME).map(|s| (*s).clone()), default_transport())
  }
  pub fn register_with(ctx: &Context, config: HttpConfig, fs: Arc<Fs>, transport: Arc<dyn HttpTransport>) -> Result<Self, CoreError> {
    Self::register_inner(ctx, config, Some((*fs).clone()), transport)
  }
  pub fn config(&self) -> &HttpConfig {
    &self.config
  }
  fn compile_with(ctx: Context, config: HttpConfig, shared: Arc<HttpShared>) -> Self {
    let mut out = Self { ctx, config, cached: Err(ConfigValidationError { path: String::new(), message: String::new() }), shared };
    out.cached = CachedConfig::compile(cordis_core::Service::resolve_intercept(&out, &out.ctx), None);
    out
  }
  pub fn for_context(&self, ctx: &Context) -> Self {
    Self::compile_with(ctx.use_site(), self.config.clone(), Arc::clone(&self.shared))
  }
  fn register_inner(ctx: &Context, config: HttpConfig, fs: Option<Fs>, transport: Arc<dyn HttpTransport>) -> Result<Self, CoreError> {
    let shared = Arc::new(HttpShared { transport: Arc::clone(&transport), fs, decoders: RwLock::new(HashMap::new()) });
    let svc = Self::compile_with(ctx.use_site(), config, shared);
    if let Err(e) = &svc.cached {
      return Err(CoreError::custom(e.to_string()));
    }
    ctx.provide_named(<Self as cordis_core::Service>::NAME, Arc::new(svc.clone()))?;
    ctx.fiber().effect(
      move || {
        let t = Arc::clone(&transport);
        Ok(EffectOutput::async_disposer(move || {
          let t = Arc::clone(&t);
          Box::pin(async move {
            t.close_async().await;
            Ok(())
          })
        }))
      },
      Some("ctx.std.http.transport"),
    )?;
    Ok(svc)
  }
  pub fn extend(&self, overrides: HttpConfig) -> Self {
    Self::compile_with(self.ctx.clone(), self.config.merge(&overrides), Arc::clone(&self.shared))
  }
  pub fn resolve_config(&self, ov: Option<&HttpConfig>) -> HttpConfig {
    let merged = cordis_core::Service::resolve_intercept(self, &self.ctx);
    ov.map_or(merged.clone(), |o| merged.merge(o))
  }
  pub fn request_builder(&self, method: impl Into<String>, url: impl Into<String>) -> RequestBuilder<'_> {
    RequestBuilder { http: self, method: method.into().trim().to_ascii_uppercase(), url: url.into(), req: RequestConfig::default(), build_err: None }
  }
  pub fn decoder<F: Fn(HttpResponse) -> Pin<Box<dyn Future<Output = Result<DecodedValue, HttpError>> + Send>> + Send + Sync + 'static>(
    &self, name: impl Into<String>, decoder: F,
  ) -> Result<Disposable, CoreError> {
    let (key, shared, dec): (_, _, DecoderFn) = (name.into(), Arc::clone(&self.shared), Arc::new(decoder));
    self.ctx.fiber().effect(
      move || {
        if let Ok(mut m) = shared.decoders.write() {
          m.insert(key.clone(), Arc::clone(&dec));
        }
        let (sd, kd) = (Arc::clone(&shared), key.clone());
        Ok(EffectOutput::sync(move || {
          if let Ok(mut m) = sd.decoders.write() {
            m.remove(&kd);
          }
          Ok(())
        }))
      },
      Some("ctx.std.http.decoder()"),
    )
  }
  pub async fn request(&self, url: &str, mut req_cfg: RequestConfig) -> Result<HttpResponse, HttpError> {
    let method = req_cfg.method.as_deref().unwrap_or("GET").trim().to_ascii_uppercase();
    let body = std::mem::take(&mut req_cfg.body);
    if req_cfg.config.redirect.is_none() && req_cfg.redirect != RedirectMode::Follow {
      req_cfg.config.redirect = Some(req_cfg.redirect);
    }
    if req_cfg.block_private_ips && req_cfg.config.block_private_ips.is_none() {
      req_cfg.config.block_private_ips = Some(true);
    }
    if req_cfg.allow_loopback && req_cfg.config.allow_loopback.is_none() {
      req_cfg.config.allow_loopback = Some(true);
    }
    let fallback_compiled;
    let resolved = match &self.cached {
      Ok(cached) if req_cfg.config.is_empty() => ResolvedRequestConfig::resolve(cached, None).map_err(|e| HttpError::config_error(e.to_string()))?,
      Ok(cached) => ResolvedRequestConfig::resolve(cached, Some(&req_cfg.config)).map_err(|e| HttpError::config_error(e.to_string()))?,
      Err(err) if req_cfg.config.is_empty() => return Err(HttpError::config_error(err.to_string())),
      Err(_) => {
        fallback_compiled = CachedConfig::compile(cordis_core::Service::resolve_intercept(self, &self.ctx).merge(&req_cfg.config), None).map_err(|e| HttpError::config_error(e.to_string()))?;
        ResolvedRequestConfig::resolve(&fallback_compiled, None).map_err(|e| HttpError::config_error(e.to_string()))?
      }
    };
    let target = resolve_url(url, resolved.base_url(), &req_cfg.params)?;
    check_abort(req_cfg.signal.as_ref(), &method, target.as_str())?;
    let (overall_sig, mut overall_guard) = compose_signal(resolved.timeout(), req_cfg.signal.as_ref());
    let policy = resolved.retry();
    let max_retries = policy.filter(|p| p.allows_method(&method) && body.is_replayable()).map_or(0, |p| p.max_retries);
    let mut attempt = 0u32;
    loop {
      check_abort(overall_sig.as_ref(), &method, target.as_str())?;
      let attempt_body = if attempt == 0 {
        body.try_clone_replayable().unwrap_or_else(|| body.clone())
      } else {
        body.try_clone_replayable().ok_or_else(|| HttpError::config_error("cannot replay non-buffered body on retry"))?
      };
      let res = self.fetch_single_attempt(&method, &target, attempt_body, &resolved, &req_cfg, overall_sig.as_ref()).await;
      let Some(p) = policy.filter(|_| attempt < max_retries) else {
        return attach_guard(res, overall_guard.take());
      };
      let wait = match &res {
        Ok(resp) if p.allows_status(resp.status) => {
          let ra = resp.headers.get("retry-after").and_then(parse_retry_after).map(|d| d.min(p.max_delay));
          resp.cancel();
          ra.unwrap_or_else(|| compute_backoff_delay(p, attempt))
        }
        Err(e) if e.is_retryable() => compute_backoff_delay(p, attempt),
        _ => return attach_guard(res, overall_guard.take()),
      };
      check_abort(overall_sig.as_ref(), &method, target.as_str())?;
      sleep_with_abort(wait, overall_sig.as_ref(), &method, target.as_str()).await?;
      attempt += 1;
    }
  }
  async fn fetch_single_attempt(
    &self, method: &str, initial_url: &Url, initial_body: RequestBody, resolved: &ResolvedRequestConfig<'_>, req_cfg: &RequestConfig, overall_sig: Option<&AbortSignal>,
  ) -> Result<HttpResponse, HttpError> {
    let (cur_headers, auto_dec) = resolved.build_headers(initial_body.default_content_type());
    let (redirect_mode, max_redirects) = (resolved.redirect(), resolved.max_redirects());
    let (max_body, max_ratio) = (resolved.effective_max_body_bytes(), resolved.effective_max_decompression_ratio());
    let timeout = resolved.timeout();
    let base_init = FetchInit {
      method: method.to_owned(),
      headers: cur_headers,
      body: initial_body,
      keep_alive: Some(resolved.effective_keep_alive()),
      redirect: redirect_mode,
      max_redirects: Some(max_redirects),
      connect_timeout: resolved.connect_timeout().or(timeout),
      headers_timeout: resolved.headers_timeout().or(timeout),
      body_timeout: resolved.body_timeout().or(timeout),
      max_body_bytes: max_body,
      signal: overall_sig.cloned(),
      pinned_addrs: req_cfg.pinned_addrs.clone(),
      block_private_ips: resolved.block_private_ips(),
      allow_loopback: resolved.allow_loopback(),
      tls: resolved.tls().cloned().map(Arc::new),
      proxy: None,
      #[cfg(all(not(target_arch = "wasm32"), feature = "tls"))]
      resolved_tls: resolved.resolved_tls(),
    };
    let policy = HopPolicy { redirect_mode, max_redirects, max_body, max_ratio, auto_dec };
    if !self.ctx.has_hooks_of::<HttpFetchEvent>() {
      return self.run_fetch_hops(initial_url.clone(), base_init, resolved.proxy(), resolved.no_proxy().map(Arc::as_ref), overall_sig, req_cfg.on_redirect.as_ref(), policy).await;
    }
    let payload = Arc::new(HttpFetchPayload { url: initial_url.clone(), init: Mutex::new(base_init), config: resolved.materialize_config() });
    let (p_in, http, proxy_c, no_proxy_c, req_sig, on_redirect) =
      (Arc::clone(&payload), self.clone(), resolved.proxy().cloned(), resolved.no_proxy().cloned(), overall_sig.cloned(), req_cfg.on_redirect.clone());
    self
      .ctx
      .events()
      .cascade_async::<HttpFetchEvent, _>(payload, move || {
        Box::pin(async move { Ok(http.run_fetch_hops(p_in.url.clone(), p_in.take_init(), proxy_c.as_ref(), no_proxy_c.as_deref(), req_sig.as_ref(), on_redirect.as_ref(), policy).await) })
      })
      .await
      .map_err(|e| HttpError::simple(HttpErrorCode::NetworkError, e.to_string()))?
  }
  #[allow(clippy::too_many_arguments)]
  async fn run_fetch_hops(
    &self, mut cur_url: Url, mut init: FetchInit, proxy: Option<&ProxyConfig>, no_proxy: Option<&[NoProxyRule]>, req_sig: Option<&AbortSignal>, on_redirect: Option<&RedirectHook>, p: HopPolicy,
  ) -> Result<HttpResponse, HttpError> {
    let finalize = |mut resp: HttpResponse, method: String, url: &Url| {
      resp.body.set_max_body_bytes(p.max_body);
      resp = resp.with_meta(HttpRequestMeta { method, url: sanitize_parsed_url(url) });
      if p.auto_dec { maybe_decompress_response(resp, p.max_body, p.max_ratio) } else { Ok(resp) }
    };
    let mut hops = 0usize;
    loop {
      check_abort(req_sig, &init.method, cur_url.as_str())?;
      let follow = p.redirect_mode == RedirectMode::Follow;
      let body_backup = if follow { init.body.try_clone_replayable() } else { None };
      init.signal = req_sig.cloned();
      init.proxy = proxy.and_then(|pr| pr.resolve_for_with_rules(&cur_url, no_proxy).ok().flatten());
      if init.block_private_ips && !matches!(cur_url.scheme(), "http" | "https") {
        return Err(HttpError::config_error(format!("{SSRF_BLOCKED_PREFIX} disallowed scheme '{}'", cur_url.scheme())));
      }
      if let Some(r) = handle_data_url(&cur_url, &init)? {
        return Ok(r.with_max_body_bytes(p.max_body));
      }
      if cur_url.scheme() == "file" {
        let fs = self
          .shared
          .fs
          .clone()
          .or_else(|| self.ctx.get_named::<Fs>(<Fs as cordis_core::Service>::NAME).map(|s| (*s).clone()))
          .ok_or_else(|| HttpError::config_error("file: URL requires std:fs service"))?;
        if let Some(r) = handle_file_url(&cur_url, &init, &fs).await? {
          return Ok(r.with_max_body_bytes(p.max_body));
        }
      }
      let hop_init = if follow { FetchInit { body: std::mem::take(&mut init.body), ..init.clone() } } else { std::mem::take(&mut init) };
      let method = if follow { init.method.clone() } else { hop_init.method.clone() };
      let resp = self.shared.transport.fetch(cur_url.clone(), hop_init).await?;
      if matches!(resp.status, 301 | 302 | 303 | 307 | 308) && resp.headers.contains("location") {
        if p.redirect_mode == RedirectMode::Error {
          let (st, loc) = (resp.status, sanitize_url(resp.headers.get("location").unwrap_or_default()));
          resp.cancel();
          return Err(HttpError::redirect_error(&method, cur_url.as_str(), format!("redirect blocked (status {st}, location {loc})")));
        }
        if follow {
          let rerr = |m: String| HttpError::redirect_error(&init.method, cur_url.as_str(), m);
          if hops >= p.max_redirects {
            resp.cancel();
            return Err(rerr(format!("exceeded maximum redirects ({})", p.max_redirects)));
          }
          let raw_loc = resp.headers.get("location").unwrap_or_default();
          let next_url = cur_url.join(raw_loc).map_err(|e| {
            resp.cancel();
            rerr(format!("invalid Location '{}': {e}", sanitize_url(raw_loc)))
          })?;
          if let Err(e) = check_redirect_scheme(&init.method, cur_url.as_str(), &next_url) {
            resp.cancel();
            return Err(e);
          }
          if cur_url.host_str().map(str::to_ascii_lowercase) != next_url.host_str().map(str::to_ascii_lowercase)
            || cur_url.port_or_known_default() != next_url.port_or_known_default()
            || !cur_url.scheme().eq_ignore_ascii_case(next_url.scheme())
          {
            init.pinned_addrs = None;
            for h in ["authorization", "proxy-authorization", "cookie", "host"] {
              init.headers.remove(h);
            }
          }
          if let Some(hook) = on_redirect {
            match hook(RedirectHop { status: resp.status, hop: hops + 1, from: cur_url.clone(), to: next_url.clone() }).await {
              Ok(action) => {
                if action.pinned_addrs.is_some() {
                  init.pinned_addrs = action.pinned_addrs;
                }
              }
              Err(e) => {
                resp.cancel();
                return Err(e);
              }
            }
          }
          let downgrade = (resp.status == 303 && init.method != "HEAD") || (matches!(resp.status, 301 | 302) && init.method == "POST");
          let strip_body = downgrade || resp.status == 303;
          resp.cancel();
          if strip_body {
            if downgrade {
              init.method = "GET".into();
            }
            init.body = RequestBody::Empty;
            for h in ["content-length", "content-type", "transfer-encoding"] {
              init.headers.remove(h);
            }
          } else {
            init.body = body_backup.ok_or_else(|| rerr("cannot replay streaming body across redirect".into()))?;
          }
          (cur_url, hops) = (next_url, hops + 1);
          continue;
        }
      }
      return finalize(resp, method, &cur_url);
    }
  }
  async fn decode_response(&self, resp: HttpResponse, rt: ResponseType) -> Result<DecodedValue, HttpError> {
    match rt {
      ResponseType::Json => Ok(DecodedValue::JsonBytes(resp.json_bytes().await?)),
      ResponseType::Text => Ok(DecodedValue::Text(resp.text().await?)),
      ResponseType::ArrayBuffer | ResponseType::Blob => Ok(DecodedValue::Bytes(resp.bytes().await?)),
      ResponseType::Stream => Ok(DecodedValue::Stream(resp.stream())),
      ResponseType::Headers => {
        let h = resp.headers.clone();
        resp.cancel();
        Ok(DecodedValue::Headers(h))
      }
      ResponseType::Custom(name) => {
        let dec = self.shared.decoders.read().ok().and_then(|m| m.get(&name).cloned()).ok_or_else(|| HttpError::config_error(format!("Unknown responseType: {name}")))?;
        dec(resp).await
      }
    }
  }
  http_methods!(get => "GET", delete => "DELETE", post => "POST", put => "PUT", patch => "PATCH", head => "HEAD");
}

struct ComposedSignalGuard {
  _sub: Option<AbortSubscription>,
  #[cfg(not(target_arch = "wasm32"))]
  timer: Option<tokio::task::JoinHandle<()>>,
}
impl Drop for ComposedSignalGuard {
  fn drop(&mut self) {
    #[cfg(not(target_arch = "wasm32"))]
    if let Some(h) = self.timer.take() {
      h.abort();
    }
  }
}
fn compose_signal(timeout: Option<u64>, caller: Option<&AbortSignal>) -> (Option<AbortSignal>, Option<ComposedSignalGuard>) {
  let Some(ms) = timeout.filter(|&ms| ms > 0) else {
    return (caller.cloned(), None);
  };
  #[cfg(target_arch = "wasm32")]
  {
    let _ = ms;
    (caller.cloned(), None)
  }
  #[cfg(not(target_arch = "wasm32"))]
  {
    let ctrl = AbortController::new();
    let sub = caller.map(|sig| {
      let c2 = ctrl.clone();
      sig.on_abort_with_reason_scoped(move |r| c2.abort_with_reason(r))
    });
    let timer = tokio::runtime::Handle::try_current().ok().map(|h| {
      let ct = ctrl.clone();
      h.spawn(async move {
        tokio::time::sleep(Duration::from_millis(ms)).await;
        ct.abort_with_reason(format!("{DEADLINE_TIMEOUT_PREFIX}{ms}"));
      })
    });
    (Some(ctrl.signal()), Some(ComposedSignalGuard { _sub: sub, timer }))
  }
}
fn attach_guard(res: Result<HttpResponse, HttpError>, guard: Option<ComposedSignalGuard>) -> Result<HttpResponse, HttpError> {
  if let (Ok(resp), Some(g)) = (&res, guard) {
    resp.body.set_abort_guard(Arc::new(g));
  }
  res
}
fn check_abort(sig: Option<&AbortSignal>, method: &str, url: &str) -> Result<(), HttpError> {
  if let Some(s) = sig
    && s.is_aborted()
  {
    return Err(abort_reason_to_error(s.reason().unwrap_or_else(|| "aborted".into()), method, url));
  }
  Ok(())
}
async fn sleep_with_abort(dur: Duration, sig: Option<&AbortSignal>, method: &str, url: &str) -> Result<(), HttpError> {
  if dur.is_zero() {
    return Ok(());
  }
  #[cfg(not(target_arch = "wasm32"))]
  if let Some(s) = sig {
    let (fut, timer) = (s.aborted_with_reason(), tokio::time::sleep(dur));
    futures_util::pin_mut!(fut, timer);
    match futures_util::future::select(timer, fut).await {
      futures_util::future::Either::Left(_) => Ok(()),
      futures_util::future::Either::Right((r, _)) => Err(abort_reason_to_error(r, method, url)),
    }
  } else {
    tokio::time::sleep(dur).await;
    Ok(())
  }
  #[cfg(target_arch = "wasm32")]
  {
    let _ = (dur, sig, method, url);
    Ok(())
  }
}

pub struct RequestBuilder<'a> {
  http: &'a Http,
  method: String,
  url: String,
  req: RequestConfig,
  build_err: Option<HttpError>,
}
macro_rules! delegate_builder {
  ($($f:ident ($($a:ident : $t:ty),*)),* $(,)?) => { $(pub fn $f(mut self, $($a: $t),*) -> Self { self.req = self.req.$f($($a),*); self })* };
}
impl<'a> RequestBuilder<'a> {
  delegate_builder!(
    header(k: impl Into<String>, v: impl Into<String>),
    append_header(k: impl Into<String>, v: impl Into<String>),
    omit_header(k: impl Into<String>),
    headers(patch: HeaderPatch),
    param(k: impl Into<String>, v: impl Into<String>),
    body(b: impl Into<RequestBody>),
    timeout(v: u64),
    connect_timeout(v: u64),
    headers_timeout(v: u64),
    body_timeout(v: u64),
    redirect(v: RedirectMode),
    max_redirects(v: usize),
    max_body_bytes(v: usize),
    auto_decompress(v: bool),
    max_decompression_ratio(v: usize),
    retry(v: RetryConfig),
    proxy(v: ProxyConfig),
    block_private_ips(v: bool),
    allow_loopback(v: bool),
    signal(v: AbortSignal),
    pinned_addrs(v: Vec<SocketAddr>),
    response_type(v: ResponseType),
    on_redirect(v: RedirectHook),
  );

  pub fn try_clone(&self) -> Option<Self> {
    Some(Self { http: self.http, method: self.method.clone(), url: self.url.clone(), req: self.req.try_clone()?, build_err: self.build_err.clone() })
  }
  pub fn bearer_auth(mut self, tok: impl AsRef<str>) -> Self {
    if !is_valid_http_field_value(tok.as_ref()) {
      self.build_err.get_or_insert_with(|| HttpError::config_error("invalid bearer token"));
      return self;
    }
    self.header("authorization", format!("Bearer {}", tok.as_ref()))
  }
  pub fn basic_auth<U: AsRef<str>, P: AsRef<str>>(mut self, u: U, p: Option<P>) -> Self {
    if u.as_ref().contains(':') {
      self.build_err.get_or_insert_with(|| HttpError::config_error("basic auth username must not contain ':'"));
      return self;
    }
    self.header("authorization", format!("Basic {}", BASE64_STANDARD.encode(format!("{}:{}", u.as_ref(), p.as_ref().map_or("", AsRef::as_ref)).as_bytes())))
  }
  pub fn params<I: IntoIterator<Item = (K, V)>, K: Into<String>, V: Into<String>>(mut self, pairs: I) -> Self {
    self.req = self.req.params(pairs);
    self
  }
  pub fn form_pairs<I: IntoIterator<Item = (K, V)>, K: AsRef<str>, V: AsRef<str>>(mut self, p: I) -> Self {
    self.req = self.req.form_pairs(p);
    self
  }
  pub fn validate_status<F: Fn(u16) -> bool + Send + Sync + 'static>(mut self, f: F) -> Self {
    self.req = self.req.validate_status(f);
    self
  }
  pub fn query<T: Serialize + ?Sized>(mut self, v: &T) -> Self {
    match self.req.query(v) {
      Ok(r) => self.req = r,
      Err(e) => {
        self.req = RequestConfig::default();
        self.build_err.get_or_insert(e);
      }
    }
    self
  }
  fn set_body_res(mut self, res: Result<RequestBody, HttpError>) -> Self {
    match res {
      Ok(b) => self.req.body = b,
      Err(e) => {
        self.build_err.get_or_insert(e);
      }
    }
    self
  }
  pub fn json<T: Serialize + ?Sized>(self, v: &T) -> Self {
    self.set_body_res(RequestBody::json(v))
  }
  pub fn postcard<T: Serialize + ?Sized>(self, v: &T) -> Self {
    self.set_body_res(RequestBody::postcard(v))
  }
  pub fn form<T: Serialize + ?Sized>(self, v: &T) -> Self {
    self.set_body_res(RequestBody::form(v))
  }
  pub fn multipart(self, form: MultipartForm) -> Self {
    self.set_body_res(RequestBody::multipart(form))
  }
  pub async fn send(mut self) -> Result<HttpResponse, HttpError> {
    if let Some(err) = self.build_err.take() {
      return Err(err);
    }
    self.req.method = Some(self.method);
    self.http.request(&self.url, self.req).await
  }

  pub async fn send_decoded(mut self) -> Result<DecodedValue, HttpError> {
    let (explicit_rt, is_head, validator, http) = (self.req.response_type.take(), self.method.eq_ignore_ascii_case("HEAD"), self.req.validate_status.take(), self.http);
    let resp = self.send().await?;
    let resp = if validator.as_ref().map_or_else(|| default_validate_status(resp.status), |f| f(resp.status)) { resp } else { resp.error_for_status()? };
    let rt = explicit_rt.unwrap_or_else(|| {
      if is_head {
        ResponseType::Headers
      } else {
        match resp.headers.get("content-type").map(|c| c.split(';').next().unwrap_or("").trim().to_ascii_lowercase()).as_deref() {
          None | Some("application/json") => ResponseType::Json,
          Some(ct) if ct.ends_with("+json") => ResponseType::Json,
          Some(ct) if ct.starts_with("text/") => ResponseType::Text,
          Some(_) => ResponseType::ArrayBuffer,
        }
      }
    });
    http.decode_response(resp, rt).await
  }
}

pub mod security {
  //! SSRF IP/hostname filtering, DNS pinning cache, and rustls TLS configuration.

  use std::borrow::Cow;
  use std::fmt;
  use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
  use std::sync::{Arc, OnceLock};

  use serde::{Deserialize, Serialize};

  pub const SSRF_BLOCKED_PREFIX: &str = "SSRF blocked:";
  pub const DEFAULT_TLS_SESSION_CACHE_CAPACITY: usize = 256;

  #[derive(Debug, Clone, PartialEq, Eq)]
  pub enum SsrfError {
    InvalidUrl,
    BlockedHostname { host: String },
    BlockedIp { host: String, ip: IpAddr },
    DnsResolutionFailed { host: String, reason: String },
  }
  impl fmt::Display for SsrfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      match self {
        Self::InvalidUrl => write!(f, "{SSRF_BLOCKED_PREFIX} invalid URL"),
        Self::BlockedHostname { host } => write!(f, "{SSRF_BLOCKED_PREFIX} hostname '{host}'"),
        Self::BlockedIp { host, ip } => write!(f, "{SSRF_BLOCKED_PREFIX} host '{host}' resolved to {ip}"),
        Self::DnsResolutionFailed { host, reason } => write!(f, "DNS resolution failed for '{host}': {reason}"),
      }
    }
  }
  impl std::error::Error for SsrfError {}
  impl SsrfError {
    pub fn sanitized_reason(&self) -> String {
      match self {
        Self::InvalidUrl => "invalid target URL".into(),
        Self::BlockedHostname { .. } => "target hostname is not allowed".into(),
        Self::BlockedIp { .. } => "target IP address is not allowed".into(),
        Self::DnsResolutionFailed { reason, .. } => format!("DNS resolution failed: {reason}"),
      }
    }
  }

  #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
  pub enum IpClass {
    Public,
    Loopback,
    Private,
    LinkLocal,
    Unspecified,
    Multicast,
    Broadcast,
    Discard,
    Documentation,
    CarrierGradeNat,
    Benchmarking,
    Reserved,
  }
  impl IpClass {
    pub const fn is_public(self) -> bool {
      matches!(self, Self::Public)
    }
    pub const fn reason(self) -> &'static str {
      match self {
        Self::Public => "public",
        Self::Loopback => "loopback",
        Self::Private => "private",
        Self::LinkLocal => "link-local",
        Self::Unspecified => "unspecified",
        Self::Multicast => "multicast",
        Self::Broadcast => "broadcast",
        Self::Discard => "discard",
        Self::Documentation => "documentation",
        Self::CarrierGradeNat => "cgnat",
        Self::Benchmarking => "benchmarking",
        Self::Reserved => "reserved",
      }
    }
  }

  const fn ipv4_pair(hi: u16, lo: u16) -> Ipv4Addr {
    Ipv4Addr::new((hi >> 8) as u8, hi as u8, (lo >> 8) as u8, lo as u8)
  }
  pub const fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
      IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
        Some(v4) => IpAddr::V4(v4),
        None => ip,
      },
      v4 => v4,
    }
  }
  pub const fn classify_ipv4(ip: Ipv4Addr) -> IpClass {
    match ip.octets() {
      [0, _, _, _] => IpClass::Unspecified,
      [10, _, _, _] | [172, 16..=31, _, _] | [192, 168, _, _] => IpClass::Private,
      [100, 64..=127, _, _] => IpClass::CarrierGradeNat,
      [127, _, _, _] => IpClass::Loopback,
      [169, 254, _, _] => IpClass::LinkLocal,
      [192, 0, 2, _] | [198, 51, 100, _] | [203, 0, 113, _] => IpClass::Documentation,
      [198, 18 | 19, _, _] => IpClass::Benchmarking,
      [224..=239, _, _, _] => IpClass::Multicast,
      [255, 255, 255, 255] => IpClass::Broadcast,
      [192, 0, 0, _] | [240..=255, _, _, _] => IpClass::Reserved,
      _ => IpClass::Public,
    }
  }
  pub const fn classify_ipv6(ip: Ipv6Addr) -> IpClass {
    if let Some(v4) = ip.to_ipv4_mapped() {
      return classify_ipv4(v4);
    }
    let s = ip.segments();
    match s {
      [0, 0, 0, 0, 0, 0, 0, 0] => IpClass::Unspecified,
      [0, 0, 0, 0, 0, 0, 0, 1] => IpClass::Loopback,
      [0, 0, 0, 0, 0, 0, hi, lo] => classify_ipv4(ipv4_pair(hi, lo)),
      [0x0100, 0, 0, 0, _, _, _, _] => IpClass::Discard,
      [0x2001, 0x0db8, _, _, _, _, _, _] => IpClass::Documentation,
      [0x0064, 0xff9b, 0, 0, 0, 0, hi, lo] | [0x2002, hi, lo, _, _, _, _, _] => match classify_ipv4(ipv4_pair(hi, lo)) {
        IpClass::Public => IpClass::Reserved,
        o => o,
      },
      [0x2001, 0, _, _, _, _, hi, lo] => match classify_ipv4(ipv4_pair(!hi, !lo)) {
        IpClass::Public => IpClass::Reserved,
        o => o,
      },
      [0, 0, 0, 0, 0xffff, 0, _, _] => IpClass::Reserved,
      [0x0064, 0xff9b, 1, _, _, _, _, _] => IpClass::Private,
      _ if (s[0] & 0xfe00) == 0xfc00 || (s[0] & 0xffc0) == 0xfec0 => IpClass::Private,
      _ if (s[0] & 0xffc0) == 0xfe80 => IpClass::LinkLocal,
      _ if (s[0] & 0xff00) == 0xff00 => IpClass::Multicast,
      _ => IpClass::Public,
    }
  }
  pub const fn classify_ip(ip: IpAddr) -> IpClass {
    match ip {
      IpAddr::V4(v4) => classify_ipv4(v4),
      IpAddr::V6(v6) => classify_ipv6(v6),
    }
  }
  pub const fn is_private_ip(ip: IpAddr) -> bool {
    !classify_ip(ip).is_public()
  }
  pub const fn is_loopback_ip(ip: IpAddr) -> bool {
    ip.is_loopback()
  }
  pub const fn is_blocked_ip(ip: IpAddr, allow_loopback: bool) -> bool {
    !(allow_loopback && is_loopback_ip(ip)) && is_private_ip(ip)
  }
  pub const fn is_private_ipv4(ip: Ipv4Addr) -> bool {
    !classify_ipv4(ip).is_public()
  }
  pub const fn is_private_ipv6(ip: Ipv6Addr) -> bool {
    !classify_ipv6(ip).is_public()
  }
  fn normalize_hostname_cow(host: &str) -> Cow<'_, str> {
    let t = host.trim().trim_matches(|c| c == '[' || c == ']').trim_end_matches('.');
    if t.bytes().any(|b| b.is_ascii_uppercase()) { Cow::Owned(t.to_ascii_lowercase()) } else { Cow::Borrowed(t) }
  }
  pub fn normalize_hostname(host: &str) -> String {
    normalize_hostname_cow(host).into_owned()
  }
  fn is_blocked_hostname_norm(h: &str, allow_loopback: bool) -> bool {
    if h.is_empty() {
      return true;
    }
    if let Ok(ip) = h.parse::<IpAddr>() {
      return is_blocked_ip(ip, allow_loopback);
    }
    if h == "metadata.google.internal" || [".internal", ".local"].iter().any(|s| h.strip_suffix(s).is_some_and(|p| !p.is_empty())) {
      return true;
    }
    !allow_loopback && (h == "localhost" || h.strip_suffix(".localhost").is_some_and(|p| !p.is_empty()))
  }
  pub fn is_blocked_hostname(domain: &str) -> bool {
    is_blocked_hostname_norm(&normalize_hostname_cow(domain), false)
  }

  #[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub enum ClientIdentity {
    Pem { cert_chain_pem: Vec<u8>, private_key_pem: Vec<u8> },
    PemBundle(Vec<u8>),
    Der { cert_chain_der: Vec<Vec<u8>>, private_key_der: Vec<u8> },
  }
  impl fmt::Debug for ClientIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      match self {
        Self::Pem { cert_chain_pem: c, .. } => write!(f, "ClientIdentity::Pem({}B, [REDACTED])", c.len()),
        Self::PemBundle(b) => write!(f, "ClientIdentity::PemBundle({}B, [REDACTED])", b.len()),
        Self::Der { cert_chain_der: c, .. } => write!(f, "ClientIdentity::Der({} certs, [REDACTED])", c.len()),
      }
    }
  }
  impl ClientIdentity {
    pub fn from_pem(c: impl Into<Vec<u8>>, k: impl Into<Vec<u8>>) -> Self {
      Self::Pem { cert_chain_pem: c.into(), private_key_pem: k.into() }
    }
    pub fn from_pem_bundle(p: impl Into<Vec<u8>>) -> Self {
      Self::PemBundle(p.into())
    }
    pub fn from_der(c: Vec<Vec<u8>>, k: impl Into<Vec<u8>>) -> Self {
      Self::Der { cert_chain_der: c, private_key_der: k.into() }
    }
  }

  #[derive(Clone, Serialize, Deserialize)]
  pub struct HttpTlsConfig {
    require_pq_kex: bool,
    custom_ca_certs_pem: Vec<Vec<u8>>,
    custom_ca_certs_der: Vec<Vec<u8>>,
    use_webpki_roots: bool,
    session_cache_capacity: usize,
    client_identity: Option<ClientIdentity>,
    #[serde(skip)]
    digest_cache: Arc<OnceLock<[u8; 32]>>,
  }
  impl PartialEq for HttpTlsConfig {
    fn eq(&self, o: &Self) -> bool {
      (self.require_pq_kex, &self.custom_ca_certs_pem, &self.custom_ca_certs_der, self.use_webpki_roots, self.session_cache_capacity, &self.client_identity)
        == (o.require_pq_kex, &o.custom_ca_certs_pem, &o.custom_ca_certs_der, o.use_webpki_roots, o.session_cache_capacity, &o.client_identity)
    }
  }
  impl Eq for HttpTlsConfig {}
  impl fmt::Debug for HttpTlsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      f.debug_struct("HttpTlsConfig")
        .field("require_pq_kex", &self.require_pq_kex)
        .field("custom_ca_certs_pem", &self.custom_ca_certs_pem)
        .field("custom_ca_certs_der", &self.custom_ca_certs_der)
        .field("use_webpki_roots", &self.use_webpki_roots)
        .field("session_cache_capacity", &self.session_cache_capacity)
        .field("client_identity", &self.client_identity)
        .finish()
    }
  }
  impl Default for HttpTlsConfig {
    fn default() -> Self {
      Self {
        require_pq_kex: false,
        custom_ca_certs_pem: Vec::new(),
        custom_ca_certs_der: Vec::new(),
        use_webpki_roots: true,
        session_cache_capacity: DEFAULT_TLS_SESSION_CACHE_CAPACITY,
        client_identity: None,
        digest_cache: Arc::new(OnceLock::new()),
      }
    }
  }
  macro_rules! tls_cfg_accessors {
    (copy: [$($gc:ident -> $gct:ty),*]; slice: [$($gs:ident -> $gst:ty),*]; set: [$($s:ident => $sf:ident : $st:ty),*]; push: [$($p:ident => $pf:ident),*]) => {
      $(pub fn $gc(&self) -> $gct { self.$gc })*
      $(pub fn $gs(&self) -> &[$gst] { &self.$gs })*
      $(pub fn $s(mut self, v: $st) -> Self { self.$sf = v; self.reset_digest() })*
      $(pub fn $p(mut self, v: impl Into<Vec<u8>>) -> Self { self.$pf.push(v.into()); self.reset_digest() })*
    };
  }
  impl HttpTlsConfig {
    pub fn new() -> Self {
      Self::default()
    }
    pub fn digest(&self) -> [u8; 32] {
      *self.digest_cache.get_or_init(|| cordis_integrity::codec::encode_postcard(self).map(|b| *blake3::hash(&b).as_bytes()).unwrap_or_else(|_| *blake3::hash(&[]).as_bytes()))
    }
    fn reset_digest(mut self) -> Self {
      self.digest_cache = Arc::new(OnceLock::new());
      self
    }
    tls_cfg_accessors!(
      copy: [require_pq_kex -> bool, use_webpki_roots -> bool, session_cache_capacity -> usize];
      slice: [custom_ca_certs_pem -> Vec<u8>, custom_ca_certs_der -> Vec<u8>];
      set: [
        with_require_pq_kex => require_pq_kex : bool,
        with_webpki_roots => use_webpki_roots : bool,
        with_session_cache_capacity => session_cache_capacity : usize
      ];
      push: [
        with_custom_ca_pem => custom_ca_certs_pem,
        with_custom_ca_der => custom_ca_certs_der
      ]
    );
    pub fn client_identity(&self) -> Option<&ClientIdentity> {
      self.client_identity.as_ref()
    }
    pub fn with_client_identity(mut self, id: ClientIdentity) -> Self {
      self.client_identity = Some(id);
      self.reset_digest()
    }
    pub fn with_client_identity_pem(self, c: impl Into<Vec<u8>>, k: impl Into<Vec<u8>>) -> Self {
      self.with_client_identity(ClientIdentity::from_pem(c, k))
    }
    pub fn with_client_identity_pem_bundle(self, p: impl Into<Vec<u8>>) -> Self {
      self.with_client_identity(ClientIdentity::from_pem_bundle(p))
    }
    pub fn with_client_identity_der(self, c: Vec<Vec<u8>>, k: impl Into<Vec<u8>>) -> Self {
      self.with_client_identity(ClientIdentity::from_der(c, k))
    }
  }

  #[cfg(not(target_arch = "wasm32"))]
  mod native {
    use std::collections::HashMap;
    use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use tokio::sync::watch;

    use super::{SsrfError, is_blocked_hostname_norm, is_blocked_ip, normalize_hostname_cow};
    use crate::LruCache;

    pub const DEFAULT_DNS_CACHE_CAPACITY: usize = 512;
    pub const DEFAULT_DNS_CACHE_TTL_MS: u64 = 30_000;

    #[derive(Debug, Clone, Copy)]
    pub struct DnsCacheConfig {
      pub capacity: usize,
      pub ttl: Duration,
    }
    impl Default for DnsCacheConfig {
      fn default() -> Self {
        Self { capacity: DEFAULT_DNS_CACHE_CAPACITY, ttl: Duration::from_millis(DEFAULT_DNS_CACHE_TTL_MS) }
      }
    }

    type DnsResult = Result<Arc<[IpAddr]>, String>;
    pub type DnsResolverFn = Arc<dyn Fn(&str, u16) -> Result<Vec<IpAddr>, String> + Send + Sync>;
    struct DnsState {
      cache: LruCache<String, (Arc<[IpAddr]>, Instant)>,
      in_flight: HashMap<String, watch::Receiver<Option<DnsResult>>>,
    }
    struct CleanupGuard(Arc<Mutex<DnsState>>, String, bool);
    impl Drop for CleanupGuard {
      fn drop(&mut self) {
        if self.2
          && let Ok(mut g) = self.0.lock()
        {
          g.in_flight.remove(&self.1);
        }
      }
    }

    #[derive(Clone)]
    pub struct SsrfDnsCache {
      state: Arc<Mutex<DnsState>>,
      ttl: Duration,
      resolver: Option<DnsResolverFn>,
    }
    impl Default for SsrfDnsCache {
      fn default() -> Self {
        Self::new()
      }
    }
    impl SsrfDnsCache {
      fn build(cfg: DnsCacheConfig, resolver: Option<DnsResolverFn>) -> Self {
        Self { state: Arc::new(Mutex::new(DnsState { cache: LruCache::with_capacity(cfg.capacity), in_flight: HashMap::new() })), ttl: cfg.ttl, resolver }
      }
      pub fn new() -> Self {
        Self::with_config(DnsCacheConfig::default())
      }
      pub fn with_config(cfg: DnsCacheConfig) -> Self {
        Self::build(cfg, None)
      }
      pub fn with_config_and_resolver<F: Fn(&str, u16) -> Result<Vec<IpAddr>, String> + Send + Sync + 'static>(cfg: DnsCacheConfig, r: F) -> Self {
        Self::build(cfg, Some(Arc::new(r)))
      }
      pub fn len(&self) -> usize {
        self.state.lock().map_or(0, |g| g.cache.len())
      }
      pub fn is_empty(&self) -> bool {
        self.len() == 0
      }
      pub fn clear(&self) {
        if let Ok(mut g) = self.state.lock() {
          g.cache.clear();
        }
      }
      pub async fn resolve_url(&self, url: &url::Url) -> Result<Vec<SocketAddr>, SsrfError> {
        self.resolve_url_with_loopback(url, false).await
      }
      pub async fn resolve_url_with_loopback(&self, url: &url::Url, lb: bool) -> Result<Vec<SocketAddr>, SsrfError> {
        self.resolve_and_validate(url.host_str().ok_or(SsrfError::InvalidUrl)?, url.port_or_known_default().ok_or(SsrfError::InvalidUrl)?, lb).await
      }
      pub async fn resolve_host_port_with_loopback(&self, host: &str, port: u16, lb: bool) -> Result<Vec<SocketAddr>, SsrfError> {
        self.resolve_and_validate(host, port, lb).await
      }
      pub async fn resolve_and_validate(&self, host: &str, port: u16, lb: bool) -> Result<Vec<SocketAddr>, SsrfError> {
        let norm = normalize_hostname_cow(host);
        let check = |ips: &[IpAddr]| {
          if let Some(&ip) = ips.iter().find(|&&ip| is_blocked_ip(ip, lb)) {
            return Err(SsrfError::BlockedIp { host: norm.as_ref().to_owned(), ip });
          }
          Ok(ips.iter().map(|&ip| SocketAddr::new(ip, port)).collect())
        };
        if let Ok(ip) = norm.parse::<IpAddr>() {
          return check(&[ip]);
        }
        if is_blocked_hostname_norm(&norm, lb) {
          return Err(SsrfError::BlockedHostname { host: norm.into_owned() });
        }
        let (mut rx, lead_tx) = {
          let mut g = self.state.lock().map_err(|_| SsrfError::DnsResolutionFailed { host: norm.as_ref().to_owned(), reason: "DNS cache lock poisoned".into() })?;
          if let Some((addrs, exp)) = g.cache.get(norm.as_ref())
            && *exp > Instant::now()
          {
            return check(&Arc::clone(addrs));
          }
          if let Some(rx) = g.in_flight.get(norm.as_ref()) {
            (rx.clone(), None)
          } else {
            let (tx, rx) = watch::channel(None);
            g.in_flight.insert(norm.as_ref().to_owned(), rx.clone());
            (rx, Some(tx))
          }
        };
        if let Some(tx) = lead_tx {
          let (key, state, custom, ttl) = (norm.as_ref().to_owned(), Arc::clone(&self.state), self.resolver.clone(), self.ttl);
          drop(tokio::task::spawn_blocking(move || {
            let mut guard = CleanupGuard(Arc::clone(&state), key.clone(), true);
            let raw = match custom {
              Some(res) => res(&key, port),
              None => (key.as_str(), port).to_socket_addrs().map(|it| it.map(|sa| sa.ip()).collect::<Vec<_>>()).map_err(|e| e.to_string()),
            };
            let result: DnsResult = raw.and_then(|ips| if ips.is_empty() { Err("no addresses returned".into()) } else { Ok(Arc::<[IpAddr]>::from(ips)) });
            if let Ok(mut g) = state.lock() {
              g.in_flight.remove(&key);
              guard.2 = false;
              if let Ok(addrs) = &result
                && !addrs.iter().any(|&ip| is_blocked_ip(ip, lb))
              {
                g.cache.insert(key, (Arc::clone(addrs), Instant::now() + ttl));
              }
            }
            let _ = tx.send(Some(result));
          }));
        }
        let resolved = rx
          .wait_for(Option::is_some)
          .await
          .map_err(|e| SsrfError::DnsResolutionFailed { host: norm.as_ref().to_owned(), reason: e.to_string() })?
          .as_ref()
          .cloned()
          .ok_or_else(|| SsrfError::DnsResolutionFailed { host: norm.as_ref().to_owned(), reason: "DNS lookup cancelled".into() })?
          .map_err(|reason| SsrfError::DnsResolutionFailed { host: norm.as_ref().to_owned(), reason })?;
        check(&resolved)
      }
    }

    #[cfg(feature = "tls")]
    pub mod tls {
      use std::sync::atomic::{AtomicU64, Ordering};
      use std::sync::{Arc, Mutex, OnceLock};

      use rustls::client::{ClientConfig as RustlsClientConfig, ClientSessionMemoryCache};
      use rustls::crypto::CryptoProvider;
      use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
      use rustls::{ClientConfig, NamedGroup, RootCertStore};

      use super::super::{ClientIdentity, HttpTlsConfig};
      use crate::{HttpError, LruCache};

      pub const DEFAULT_VALIDATED_TLS_CACHE_CAPACITY: usize = 64;
      static BUILDS: AtomicU64 = AtomicU64::new(0);
      static HITS: AtomicU64 = AtomicU64::new(0);

      fn cache() -> &'static Mutex<LruCache<[u8; 32], Arc<RustlsClientConfig>>> {
        static C: OnceLock<Mutex<LruCache<[u8; 32], Arc<RustlsClientConfig>>>> = OnceLock::new();
        C.get_or_init(|| Mutex::new(LruCache::with_capacity(DEFAULT_VALIDATED_TLS_CACHE_CAPACITY)))
      }
      pub fn validated_tls_cache_builds() -> u64 {
        BUILDS.load(Ordering::Relaxed)
      }
      pub fn validated_tls_cache_hits() -> u64 {
        HITS.load(Ordering::Relaxed)
      }
      pub fn validated_tls_cache_len() -> usize {
        cache().lock().map_or(0, |g| g.len())
      }
      fn webpki_roots() -> &'static Arc<RootCertStore> {
        static R: OnceLock<Arc<RootCertStore>> = OnceLock::new();
        R.get_or_init(|| {
          let mut r = RootCertStore::empty();
          r.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
          Arc::new(r)
        })
      }
      pub fn pq_crypto_provider(require_pq_kex: bool) -> Arc<CryptoProvider> {
        static DEF: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
        static PQ: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
        if require_pq_kex {
          Arc::clone(PQ.get_or_init(|| {
            let mut p = rustls::crypto::aws_lc_rs::default_provider();
            p.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
            Arc::new(p)
          }))
        } else {
          Arc::clone(DEF.get_or_init(|| {
            let mut p = rustls::crypto::aws_lc_rs::default_provider();
            p.kx_groups.sort_by_key(|g| g.name() != NamedGroup::X25519MLKEM768);
            Arc::new(p)
          }))
        }
      }
      pub fn cached_http_rustls_client_config(tls: &HttpTlsConfig) -> Result<Arc<RustlsClientConfig>, HttpError> {
        let dig = tls.digest();
        if let Ok(mut g) = cache().lock()
          && let Some(hit) = g.get(&dig)
        {
          HITS.fetch_add(1, Ordering::Relaxed);
          return Ok(Arc::clone(hit));
        }
        let built = build_rustls_client_config(tls, vec![b"h2".to_vec(), b"http/1.1".to_vec()])?;
        BUILDS.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut g) = cache().lock() {
          if let Some(existing) = g.get(&dig) {
            return Ok(Arc::clone(existing));
          }
          g.insert(dig, Arc::clone(&built));
        }
        Ok(built)
      }
      pub fn build_rustls_client_config(tls: &HttpTlsConfig, alpn: Vec<Vec<u8>>) -> Result<Arc<RustlsClientConfig>, HttpError> {
        let ce = |m: &str, e: &dyn std::fmt::Display| HttpError::config_error(format!("{m}: {e}"));
        let has_ca = !tls.custom_ca_certs_pem.is_empty() || !tls.custom_ca_certs_der.is_empty();
        let roots = if tls.use_webpki_roots && !has_ca {
          Arc::clone(webpki_roots())
        } else {
          let mut r = if tls.use_webpki_roots { (**webpki_roots()).clone() } else { RootCertStore::empty() };
          for pem in &tls.custom_ca_certs_pem {
            for c in parse_pem_certs(pem)? {
              r.add(c).map_err(|e| ce("invalid CA cert", &e))?;
            }
          }
          for der in &tls.custom_ca_certs_der {
            r.add(CertificateDer::from(der.clone())).map_err(|e| ce("invalid CA DER", &e))?;
          }
          Arc::new(r)
        };
        let b =
          ClientConfig::builder_with_provider(pq_crypto_provider(tls.require_pq_kex)).with_safe_default_protocol_versions().map_err(|e| ce("TLS protocol error", &e))?.with_root_certificates(roots);
        let mut cfg = match &tls.client_identity {
          Some(id) => {
            let (c, k) = parse_id(id)?;
            b.with_client_auth_cert(c, k).map_err(|e| ce("invalid client identity", &e))?
          }
          None => b.with_no_client_auth(),
        };
        cfg.alpn_protocols = alpn;
        cfg.resumption = rustls::client::Resumption::store(Arc::new(ClientSessionMemoryCache::new(tls.session_cache_capacity)));
        Ok(Arc::new(cfg))
      }
      fn parse_id(id: &ClientIdentity) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), HttpError> {
        match id {
          ClientIdentity::Pem { cert_chain_pem: c, private_key_pem: k } => Ok((parse_pem_certs(c)?, parse_pem_private_key(k)?)),
          ClientIdentity::PemBundle(p) => Ok((parse_pem_certs(p)?, parse_pem_private_key(p)?)),
          ClientIdentity::Der { cert_chain_der: cs, private_key_der: k } => {
            let certs: Vec<_> = cs.iter().cloned().map(CertificateDer::from).collect();
            if certs.is_empty() {
              return Err(HttpError::config_error("client identity DER cert chain is empty"));
            }
            Ok((certs, PrivateKeyDer::try_from(k.clone()).map_err(|e| HttpError::config_error(format!("invalid client key DER: {e}")))?))
          }
        }
      }
      pub fn parse_pem_private_key(pem: &[u8]) -> Result<PrivateKeyDer<'static>, HttpError> {
        PrivateKeyDer::from_pem_slice(pem).map_err(|e| HttpError::config_error(format!("invalid key PEM: {e}")))
      }
      pub fn parse_pem_certs(mut pem: &[u8]) -> Result<Vec<CertificateDer<'static>>, HttpError> {
        let certs: Vec<_> = CertificateDer::pem_reader_iter(&mut pem).collect::<Result<_, _>>().map_err(|e| HttpError::config_error(format!("invalid cert PEM: {e}")))?;
        (!certs.is_empty()).then_some(certs).ok_or_else(|| HttpError::config_error("PEM contained no certificates"))
      }
    }
  }

  #[cfg(all(not(target_arch = "wasm32"), feature = "tls"))]
  pub use native::tls::{
    DEFAULT_VALIDATED_TLS_CACHE_CAPACITY, build_rustls_client_config, cached_http_rustls_client_config, parse_pem_certs, parse_pem_private_key, pq_crypto_provider, validated_tls_cache_builds,
    validated_tls_cache_hits, validated_tls_cache_len,
  };
  #[cfg(not(target_arch = "wasm32"))]
  pub use native::{DEFAULT_DNS_CACHE_CAPACITY, DEFAULT_DNS_CACHE_TTL_MS, DnsCacheConfig, DnsResolverFn, SsrfDnsCache};
}

pub type FetchFuture = Pin<Box<dyn Future<Output = Result<HttpResponse, HttpError>> + Send>>;

pub trait HttpTransport: Send + Sync + 'static {
  fn fetch(&self, url: Url, init: FetchInit) -> FetchFuture;
  fn close(&self) {}
  fn close_async(&self) -> Pin<Box<dyn Future<Output = ()> + Send>> {
    self.close();
    Box::pin(std::future::ready(()))
  }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct WasmStubTransport;
impl HttpTransport for WasmStubTransport {
  fn fetch(&self, url: Url, init: FetchInit) -> FetchFuture {
    Box::pin(async move { Err(HttpError::network(init.method, url.as_str(), "unavailable on wasm32", None)) })
  }
}

#[cfg(not(target_arch = "wasm32"))]
mod transport_native {
  use std::cell::{Cell, RefCell};
  use std::collections::HashMap;
  use std::future::Future;
  use std::io;
  use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
  use std::pin::Pin;
  use std::rc::Rc;
  #[cfg(feature = "tls")]
  use std::sync::Arc;
  use std::sync::Mutex;
  use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
  use std::thread::JoinHandle;
  use std::time::{Duration, Instant};

  use bytes::Bytes;
  use futures_util::{StreamExt, future};
  use ntex::client::{Client, ClientConfig, error::ClientError};
  use ntex::codec::Decoder;
  use ntex::connect::{Connect, ConnectError};
  use ntex::http::header::{HeaderName, HeaderValue, TRANSFER_ENCODING};
  use ntex::http::{Method, StatusCode};
  use ntex::io::{Base, FilterBuf, FilterLayer, Io, IoConfig, Layer};
  use ntex::service::{Ctx, Service};
  use ntex::time::{Millis, Seconds, timeout};
  #[cfg(feature = "tls")]
  use ntex::tls::rustls::TlsConnector;
  use ntex::util::{Bytes as NtexBytes, BytesMut as NtexBytesMut};
  use ntex::{Error as NtexError, SharedCfg};
  #[cfg(feature = "tls")]
  use rustls::ClientConfig as RustlsClientConfig;
  use tokio::sync::{mpsc, oneshot};
  use url::Url;

  use super::{
    AbortSignal, FetchFuture, FetchInit, HttpError, HttpHeaders, HttpResponse, HttpTransport, LruCache, RedirectMode, RequestBody, abort_reason_to_error, check_redirect_scheme,
    is_valid_http_field_value, is_valid_http_token, normalize_hostname, sanitize_parsed_url,
  };
  use crate::security::{HttpTlsConfig, SSRF_BLOCKED_PREFIX, SsrfDnsCache, is_blocked_ip};
  #[cfg(feature = "tls")]
  use crate::security::{cached_http_rustls_client_config, validated_tls_cache_builds, validated_tls_cache_hits, validated_tls_cache_len};

  #[cfg(feature = "tls")]
  type TlsArg = Arc<RustlsClientConfig>;
  #[cfg(not(feature = "tls"))]
  type TlsArg = ();

  fn net_err(m: &str, u: &str, r: impl Into<String>) -> HttpError {
    HttpError::network(m, u, r, None)
  }
  fn bytes_to_ntex(data: Bytes) -> NtexBytes {
    if data.is_empty() { NtexBytes::new() } else { NtexBytes::from(Vec::from(data)) }
  }
  fn ntex_bytes_to_bytes(b: NtexBytes) -> Bytes {
    if b.is_empty() { Bytes::new() } else { Bytes::from_owner(b) }
  }
  fn io_err(e: io::Error) -> NtexError<ConnectError> {
    NtexError::from(ConnectError::Io(e))
  }
  fn conn_err(kind: io::ErrorKind, msg: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> NtexError<ConnectError> {
    io_err(io::Error::new(kind, msg))
  }
  fn join_handles(hs: Vec<JoinHandle<()>>) {
    for h in hs {
      let _ = h.join();
    }
  }

  struct ActiveGuard<K: Eq + std::hash::Hash, V>(Rc<RefCell<HashMap<K, (V, usize)>>>, K);
  impl<K: Eq + std::hash::Hash, V> Drop for ActiveGuard<K, V> {
    fn drop(&mut self) {
      let mut m = self.0.borrow_mut();
      if let Some(e) = m.get_mut(&self.1) {
        e.1 = e.1.saturating_sub(1);
        if e.1 == 0 {
          m.remove(&self.1);
        }
      }
    }
  }
  struct ActiveTable<K, V>(Rc<RefCell<HashMap<K, (V, usize)>>>);
  impl<K, V> Clone for ActiveTable<K, V> {
    fn clone(&self) -> Self {
      Self(Rc::clone(&self.0))
    }
  }
  impl<K: Eq + std::hash::Hash + Clone, V> ActiveTable<K, V> {
    fn new() -> Self {
      Self(Rc::new(RefCell::new(HashMap::new())))
    }
    fn acquire(&self, key: K, val: V, eq: impl FnOnce(&V, &V) -> bool) -> Option<ActiveGuard<K, V>> {
      let mut m = self.0.borrow_mut();
      if let Some((cur, active)) = m.get_mut(&key) {
        if !eq(cur, &val) {
          return None;
        }
        *active += 1;
      } else {
        m.insert(key.clone(), (val, 1));
      }
      Some(ActiveGuard(Rc::clone(&self.0), key))
    }
    fn get_map<R>(&self, key: &K, f: impl FnOnce(&V) -> R) -> Option<R> {
      self.0.borrow().get(key).map(|(v, _)| f(v))
    }
    fn clear(&self) {
      self.0.borrow_mut().clear();
    }
  }

  #[derive(Debug, Clone, PartialEq, Eq, Hash)]
  struct PinKey(String, u16, bool, bool, bool);
  impl PinKey {
    fn new(host: &str, port: u16, bp: bool, lb: bool, is_proxy: bool) -> Self {
      Self(normalize_hostname(host), port, bp, bp && lb, is_proxy)
    }
  }
  #[derive(Clone, PartialEq, Eq)]
  enum PinBinding {
    Unpinned,
    Pinned(Vec<SocketAddr>),
  }
  const H1_KEEP_ALIVE_SECS: u64 = 60;

  type PinGuard = ActiveGuard<PinKey, (Option<Vec<SocketAddr>>, PinBinding)>;
  #[derive(Clone)]
  struct WorkerPinTable {
    active: ActiveTable<PinKey, (Option<Vec<SocketAddr>>, PinBinding)>,
    bound: Rc<RefCell<LruCache<PinKey, (PinBinding, Instant)>>>,
    ttl: Duration,
  }
  impl WorkerPinTable {
    fn new(ttl: Duration) -> Self {
      Self { active: ActiveTable::new(), bound: Rc::new(RefCell::new(LruCache::with_capacity(4096))), ttl }
    }
    fn acquire_binding(&self, key: PinKey, binding: PinBinding, addrs: Option<Vec<SocketAddr>>, track_ka: bool) -> Option<PinGuard> {
      if self.active.get_map(&key, |(_, b)| *b != binding).unwrap_or(false) {
        return None;
      }
      if track_ka {
        let now = Instant::now();
        let can_bind = matches!(&binding, PinBinding::Unpinned) || matches!(&binding, PinBinding::Pinned(norm) if !norm.is_empty());
        let mut b = self.bound.borrow_mut();
        if let Some((prev, last_used)) = b.get_mut(&key) {
          if *prev == binding {
            *last_used = now;
          } else if now.saturating_duration_since(*last_used) >= self.ttl && can_bind {
            *prev = binding.clone();
            *last_used = now;
          } else {
            return None;
          }
        } else if can_bind {
          b.insert(key.clone(), (binding.clone(), now));
        }
      }
      self.active.acquire(key, (addrs, binding), |a, b| a.1 == b.1)
    }
    fn acquire(&self, key: PinKey, addrs: Vec<SocketAddr>, track_ka: bool) -> Option<PinGuard> {
      let mut norm = addrs.clone();
      norm.sort_unstable();
      norm.dedup();
      self.acquire_binding(key, PinBinding::Pinned(norm), Some(addrs), track_ka)
    }
    fn acquire_unpinned(&self, key: PinKey, track_ka: bool) -> Option<PinGuard> {
      self.acquire_binding(key, PinBinding::Unpinned, None, track_ka)
    }
    fn lookup(&self, host: &str, port: u16, bp: bool, lb: bool, is_proxy: bool) -> Option<Vec<SocketAddr>> {
      self.active.get_map(&PinKey::new(host, port, bp, lb, is_proxy), |(a, _)| a.clone()).flatten()
    }
    fn clear(&self) {
      self.active.clear();
      self.bound.borrow_mut().drain_all();
    }
  }

  #[derive(Debug, Clone, PartialEq, Eq, Hash)]
  struct TimeoutKey(String, u16);
  impl TimeoutKey {
    fn new(host: &str, port: u16) -> Self {
      Self(normalize_hostname(host), port)
    }
  }
  type WorkerTimeoutTable = ActiveTable<TimeoutKey, Option<u64>>;

  #[derive(Clone)]
  struct TimeoutConnector<S> {
    inner: S,
    fixed_ms: Option<u64>,
    timeouts: Option<WorkerTimeoutTable>,
  }
  impl<S> Service<SharedCfg, Connect<ntex::url::Url>> for TimeoutConnector<S>
  where
    S: Service<SharedCfg, Connect<ntex::url::Url>, Error = NtexError<ConnectError>>,
  {
    type Res = S::Res;
    type Error = NtexError<ConnectError>;

    async fn call(&self, req: Connect<ntex::url::Url>, ctx: Ctx<'_, Self, SharedCfg>) -> Result<Self::Res, Self::Error> {
      let to_ms = self.fixed_ms.or_else(|| self.timeouts.as_ref().and_then(|t| t.get_map(&TimeoutKey::new(req.host(), req.port()), |&ms| ms).flatten()));
      let fut = ctx.call(&self.inner, req);
      match to_ms {
        Some(ms) if ms > 0 => timeout(Duration::from_millis(ms), fut).await.map_err(|_| conn_err(io::ErrorKind::TimedOut, format!("connect timeout after {ms}ms")))?,
        _ => fut.await,
      }
    }
  }

  #[derive(Clone)]
  struct PinCtx {
    pins: Option<WorkerPinTable>,
    pinned: Option<Vec<SocketAddr>>,
    proxy_pinned: Option<Vec<SocketAddr>>,
    bp: bool,
    lb: bool,
  }
  impl PinCtx {
    fn first_addr(&self, host: &str, port: u16, ctx_msg: &str) -> Result<SocketAddr, NtexError<ConnectError>> {
      self
        .pinned
        .as_deref()
        .and_then(|a| a.first().copied())
        .or_else(|| self.pins.as_ref().and_then(|t| t.lookup(host, port, self.bp, self.lb, false)).and_then(|a| a.into_iter().next()))
        .ok_or_else(|| conn_err(io::ErrorKind::PermissionDenied, format!("{SSRF_BLOCKED_PREFIX} {ctx_msg}")))
    }
    async fn resolve_target(&self, host: &str, port: u16, is_proxy: bool, missing_msg: &str) -> Result<Vec<SocketAddr>, NtexError<ConnectError>> {
      let pinned = if is_proxy { &self.proxy_pinned } else { &self.pinned };
      if let Some(p) = pinned {
        return Ok(p.clone());
      }
      if let Some(p) = self.pins.as_ref().and_then(|t| t.lookup(host, port, self.bp, self.lb, is_proxy)) {
        return Ok(p);
      }
      if self.bp {
        return Err(conn_err(io::ErrorKind::PermissionDenied, format!("{SSRF_BLOCKED_PREFIX} {missing_msg}")));
      }
      resolve_addrs(host, port).await.map_err(io_err)
    }
  }

  async fn resolve_addrs(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    let host = normalize_hostname(host);
    if let Ok(ip) = host.parse::<IpAddr>() {
      return Ok(vec![SocketAddr::new(ip, port)]);
    }
    ntex::rt::spawn_blocking(move || (host.as_str(), port).to_socket_addrs().map(Iterator::collect)).await.map_err(|e| io::Error::other(e.to_string()))?
  }
  async fn connect_any(addrs: Vec<SocketAddr>, cfg: SharedCfg) -> io::Result<Io<Base>> {
    let mut last = None;
    for addr in addrs {
      match ntex::rt::tcp_connect(addr, cfg.clone()).await {
        Ok(io) => return Ok(io),
        Err(e) => last = Some(e),
      }
    }
    Err(last.unwrap_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "no addresses")))
  }
  fn client_shared_cfg(tag: &'static str, no_ka: bool) -> SharedCfg {
    SharedCfg::new(tag)
      .add(ClientConfig::new().set_response_timeout(Millis::ZERO).set_h1_keepalive(if no_ka { Seconds::ZERO } else { Seconds(H1_KEEP_ALIVE_SECS as u16) }))
      .add(IoConfig::new().set_connect_timeout(Millis::ZERO))
      .build()
  }
  fn build_ntex_client<C: Service<SharedCfg, Connect<ntex::url::Url>, Res = Io<Base>, Error = NtexError<ConnectError>> + Clone + 'static>(
    conn: C, tls: &TlsArg, tag: &'static str, no_ka: bool, fixed_to: Option<u64>, timeouts: Option<WorkerTimeoutTable>,
  ) -> Client {
    let b = Client::builder().connector(TimeoutConnector { inner: conn.clone(), fixed_ms: fixed_to, timeouts: timeouts.clone() });
    #[cfg(feature = "tls")]
    let b = b.tls_connector(TimeoutConnector { inner: TlsConnector::from(Arc::clone(tls)).connector(conn), fixed_ms: fixed_to, timeouts });
    #[cfg(not(feature = "tls"))]
    let _ = (tls, fixed_to, timeouts);
    b.build(client_shared_cfg(tag, no_ka))
  }

  #[derive(Clone)]
  struct DirectConnector(PinCtx);
  impl Service<SharedCfg, Connect<ntex::url::Url>> for DirectConnector {
    type Res = Io<Base>;
    type Error = NtexError<ConnectError>;
    async fn call(&self, req: Connect<ntex::url::Url>, ctx: Ctx<'_, Self, SharedCfg>) -> Result<Self::Res, Self::Error> {
      let addrs = self.0.resolve_target(req.host(), req.port(), false, "missing validated address for direct request").await?;
      connect_any(addrs, ctx.st().clone()).await.map_err(io_err)
    }
  }

  /// Minimal forward-proxy filter that prefixes `origin` onto ntex's origin-form request line
  /// once per request-response cycle without parsing HTTP headers or bodies.
  #[derive(Debug)]
  struct ProxyOriginPrefix {
    origin: String,
    at_req_line: Cell<bool>,
  }
  impl FilterLayer for ProxyOriginPrefix {
    fn process_read_buf(&self, buf: &FilterBuf<'_>) -> io::Result<()> {
      buf.with_read_buffers(|src, dst| {
        if let Some(b) = src.take()
          && !b.is_empty()
        {
          self.at_req_line.set(true);
          dst.extend_from_slice(&b);
        }
      });
      Ok(())
    }
    fn process_write_buf(&self, buf: &FilterBuf<'_>) -> io::Result<()> {
      buf.with_write_buffers(|src, dst| {
        if src.is_empty() {
          return;
        }
        let bytes = src.freeze();
        let data = bytes.as_ref();
        if self.at_req_line.get()
          && let Some(eol) = memchr::memchr(b'\n', data)
          && let line = &data[..=eol]
          && let Some(sp) = memchr::memchr(b' ', line)
          && line.get(sp + 1) == Some(&b'/')
          && (line.ends_with(b" HTTP/1.1\r\n") || line.ends_with(b" HTTP/1.0\r\n"))
          && std::str::from_utf8(&line[..sp]).is_ok_and(is_valid_http_token)
        {
          self.at_req_line.set(false);
          dst.put_slices(&[&line[..=sp], self.origin.as_bytes(), &data[sp + 1..]]);
          return;
        }
        dst.extend_from_slice(data);
      });
      Ok(())
    }
  }

  struct ConnectCodec;
  impl Decoder for ConnectCodec {
    type Item = (u16, String);
    type Error = io::Error;
    fn decode(&self, src: &mut NtexBytesMut) -> Result<Option<Self::Item>, Self::Error> {
      let inv = |m: &'static str| io::Error::new(io::ErrorKind::InvalidData, m);
      let Some(pos) = src.windows(4).position(|w| w == b"\r\n\r\n") else {
        return if src.len() > 16 * 1024 { Err(inv("proxy CONNECT response header too large")) } else { Ok(None) };
      };
      if pos + 4 > 16 * 1024 {
        return Err(inv("proxy CONNECT response header too large"));
      }
      let head = src.split_to(pos + 4);
      let mut lines = std::str::from_utf8(&head[..pos]).map_err(|_| inv("invalid UTF-8 in proxy CONNECT response"))?.split("\r\n");
      let (ver, rest) = lines.next().unwrap_or("").split_once(' ').ok_or_else(|| inv("malformed proxy CONNECT status line"))?;
      if ver != "HTTP/1.1" && ver != "HTTP/1.0" {
        return Err(inv("invalid HTTP version in proxy CONNECT response"));
      }
      let (code_s, reason) = rest.split_once(' ').unwrap_or((rest, ""));
      let status = StatusCode::from_bytes(code_s.as_bytes()).map_err(|_| inv("invalid HTTP status code in proxy CONNECT response"))?;
      for line in lines {
        let (k, v) = line.split_once(':').ok_or_else(|| inv("malformed header line in proxy CONNECT response"))?;
        HeaderName::from_bytes(k.as_bytes()).map_err(|_| inv("invalid header in proxy CONNECT response"))?;
        HeaderValue::from_str(v.trim()).map_err(|_| inv("invalid header in proxy CONNECT response"))?;
      }
      Ok(Some((status.as_u16(), reason.trim().to_owned())))
    }
  }

  fn fmt_host(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') { format!("[{host}]") } else { host.to_owned() }
  }

  #[derive(Clone)]
  struct HttpProxyConnector(String, u16, PinCtx);
  impl Service<SharedCfg, Connect<ntex::url::Url>> for HttpProxyConnector {
    type Res = Io<Layer<ProxyOriginPrefix, Base>>;
    type Error = NtexError<ConnectError>;
    async fn call(&self, req: Connect<ntex::url::Url>, ctx: Ctx<'_, Self, SharedCfg>) -> Result<Self::Res, Self::Error> {
      let (h, p) = if self.2.bp {
        let a = self.2.first_addr(req.host(), req.port(), "missing pinned address for proxied request")?;
        (a.ip().to_string(), a.port())
      } else {
        (req.host().to_owned(), req.port())
      };
      let origin = if p == 80 { format!("http://{}", fmt_host(&h)) } else { format!("http://{}:{p}", fmt_host(&h)) };
      let io = connect_any(self.2.resolve_target(&self.0, self.1, true, "missing validated address for proxy").await?, ctx.st().clone()).await.map_err(io_err)?;
      Ok(io.add_filter(ProxyOriginPrefix { origin, at_req_line: Cell::new(true) }))
    }
  }

  #[derive(Clone)]
  struct ProxyConnectConnector(String, u16, Option<String>, String, PinCtx);
  impl Service<SharedCfg, Connect<ntex::url::Url>> for ProxyConnectConnector {
    type Res = Io<Base>;
    type Error = NtexError<ConnectError>;
    async fn call(&self, req: Connect<ntex::url::Url>, ctx: Ctx<'_, Self, SharedCfg>) -> Result<Self::Res, Self::Error> {
      let authority = if self.4.bp {
        let a = self.4.first_addr(req.host(), req.port(), "missing pinned address for proxied CONNECT")?;
        format!("{}:{}", fmt_host(&a.ip().to_string()), a.port())
      } else {
        format!("{}:{}", fmt_host(req.host()), req.port())
      };
      let io = connect_any(self.4.resolve_target(&self.0, self.1, true, "missing validated address for proxy").await?, ctx.st().clone()).await.map_err(io_err)?;
      let auth_hdr = self.2.as_deref().map_or(String::new(), |a| format!("Proxy-Authorization: {a}\r\n"));
      let wire = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n{auth_hdr}\r\n");
      io.encode_slice(wire.as_bytes()).map_err(io_err)?;
      io.flush(true).await.map_err(io_err)?;
      let (status, reason) = io
        .recv(&ConnectCodec)
        .await
        .map_err(|e| conn_err(io::ErrorKind::InvalidData, e.to_string()))?
        .ok_or_else(|| conn_err(io::ErrorKind::UnexpectedEof, "unexpected EOF reading proxy CONNECT response"))?;
      if status != 200 {
        return Err(io_err(io::Error::other(format!("proxy CONNECT to {authority} via {} failed with HTTP {status} {reason}", self.3))));
      }
      Ok(io)
    }
  }

  fn hash_lower(h: &mut blake3::Hasher, s: &str) {
    let mut buf = [0u8; 64];
    for c in s.as_bytes().chunks(buf.len()) {
      for (d, &b) in buf.iter_mut().zip(c) {
        *d = b.to_ascii_lowercase();
      }
      h.update(&buf[..c.len()]);
    }
  }

  enum WorkerCmd {
    Fetch { url: Url, init: Box<FetchInit>, tls: TlsArg, tls_digest: Option<[u8; 32]>, reply: oneshot::Sender<Result<HttpResponse, HttpError>> },
    Shutdown,
  }

  #[derive(Clone)]
  pub struct NtexTransportConfig {
    pub workers: usize,
    pub pool_limit: usize,
    pub tls: Option<HttpTlsConfig>,
    pub dns_cache: Option<SsrfDnsCache>,
    pub pin_ttl: Duration,
  }
  impl Default for NtexTransportConfig {
    fn default() -> Self {
      Self { workers: 2, pool_limit: 64, tls: None, dns_cache: None, pin_ttl: Duration::from_secs(H1_KEEP_ALIVE_SECS) }
    }
  }
  impl NtexTransportConfig {
    pub fn new() -> Self {
      Self::default()
    }
    pub fn workers(mut self, w: usize) -> Self {
      self.workers = w;
      self
    }
    pub fn pool_limit(mut self, max: usize) -> Self {
      self.pool_limit = max;
      self
    }
    pub fn tls(mut self, tls: HttpTlsConfig) -> Self {
      self.tls = Some(tls);
      self
    }
    pub fn dns_cache(mut self, dns_cache: SsrfDnsCache) -> Self {
      self.dns_cache = Some(dns_cache);
      self
    }
    pub fn pin_ttl(mut self, ttl: Duration) -> Self {
      self.pin_ttl = ttl;
      self
    }
  }

  pub struct NtexHttpTransport {
    workers: Vec<mpsc::UnboundedSender<WorkerCmd>>,
    handles: Mutex<Vec<JoinHandle<()>>>,
    next_worker: AtomicUsize,
    closed: AtomicBool,
    #[cfg(feature = "tls")]
    default_tls: Arc<RustlsClientConfig>,
    #[cfg(feature = "tls")]
    default_tls_digest: [u8; 32],
  }
  impl Default for NtexHttpTransport {
    fn default() -> Self {
      Self::new()
    }
  }
  macro_rules! tls_cache_stat {
    ($($m:ident -> $r:ty = $f:ident),* $(,)?) => {
      $(pub fn $m(&self) -> $r { #[cfg(feature = "tls")] return $f(); #[cfg(not(feature = "tls"))] 0 })*
    };
  }
  impl NtexHttpTransport {
    pub fn new() -> Self {
      Self::with_config(NtexTransportConfig::default()).expect("default NtexHttpTransport")
    }
    pub fn thread_count(&self) -> usize {
      self.workers.len()
    }
    pub fn is_closed(&self) -> bool {
      self.closed.load(Ordering::Acquire)
    }
    pub fn next_worker_slot(&self) -> usize {
      self.next_worker.fetch_add(1, Ordering::Relaxed) % self.workers.len()
    }
    tls_cache_stat!(tls_cache_len -> usize = validated_tls_cache_len, tls_cache_builds -> u64 = validated_tls_cache_builds, tls_cache_hits -> u64 = validated_tls_cache_hits);

    pub fn with_config(cfg: NtexTransportConfig) -> Result<Self, HttpError> {
      #[cfg(not(feature = "tls"))]
      if cfg.tls.is_some() {
        return Err(HttpError::config_error("TLS support is disabled; enable the `tls` feature"));
      }
      #[cfg(feature = "tls")]
      let (default_tls, default_tls_digest) = {
        let tc = cfg.tls.unwrap_or_default();
        (cached_http_rustls_client_config(&tc)?, tc.digest())
      };
      let (dns, count, max_pool, pin_ttl) = (cfg.dns_cache.unwrap_or_default(), cfg.workers.max(1), cfg.pool_limit, cfg.pin_ttl);
      let (mut workers, mut handles) = (Vec::with_capacity(count), Vec::with_capacity(count));
      for i in 0..count {
        let (tx, rx) = mpsc::unbounded_channel();
        let wdns = dns.clone();
        #[cfg(feature = "tls")]
        let wtls: TlsArg = Arc::clone(&default_tls);
        #[cfg(not(feature = "tls"))]
        let wtls: TlsArg = ();
        handles.push(
          std::thread::Builder::new()
            .name(format!("cordis-http-{i}"))
            .spawn(move || run_worker(rx, max_pool, wtls, wdns, pin_ttl))
            .map_err(|e| HttpError::config_error(format!("spawn worker: {e}")))?,
        );
        workers.push(tx);
      }
      Ok(Self {
        workers,
        handles: Mutex::new(handles),
        next_worker: AtomicUsize::new(0),
        closed: AtomicBool::new(false),
        #[cfg(feature = "tls")]
        default_tls,
        #[cfg(feature = "tls")]
        default_tls_digest,
      })
    }
    fn worker_slot_for(&self, url: &Url, init: &FetchInit) -> usize {
      let n = self.workers.len();
      if n <= 1 {
        return 0;
      }
      let mut h = blake3::Hasher::new();
      if let Some(p) = &init.proxy {
        h.update(b"proxy\xff");
        hash_lower(&mut h, &p.host);
        h.update(&p.port.to_le_bytes());
      } else if url.host_str().is_none() {
        return self.next_worker_slot();
      }
      hash_lower(&mut h, url.scheme());
      h.update(&[0xff]);
      if let Some(host) = url.host_str() {
        hash_lower(&mut h, host);
      }
      h.update(&url.port_or_known_default().unwrap_or(0).to_le_bytes());
      (u64::from_le_bytes(h.finalize().as_bytes()[..8].try_into().unwrap_or([0; 8])) as usize) % n
    }
    fn initiate_shutdown(&self) -> Vec<JoinHandle<()>> {
      if !self.closed.swap(true, Ordering::AcqRel) {
        for tx in &self.workers {
          let _ = tx.send(WorkerCmd::Shutdown);
        }
      }
      self.handles.lock().map_or_default(|mut g| std::mem::take(&mut *g))
    }
    #[cfg(feature = "tls")]
    fn resolve_tls(&self, cfg: Option<&HttpTlsConfig>, pre: Option<&([u8; 32], Arc<RustlsClientConfig>)>) -> Result<(Arc<RustlsClientConfig>, Option<[u8; 32]>), HttpError> {
      let Some(cfg) = cfg else {
        return Ok((Arc::clone(&self.default_tls), None));
      };
      let dig = cfg.digest();
      if dig == self.default_tls_digest {
        return Ok((Arc::clone(&self.default_tls), None));
      }
      if let Some((pd, pc)) = pre
        && *pd == dig
      {
        return Ok((Arc::clone(pc), Some(dig)));
      }
      Ok((cached_http_rustls_client_config(cfg)?, Some(dig)))
    }
  }
  impl Drop for NtexHttpTransport {
    fn drop(&mut self) {
      let hs = self.initiate_shutdown();
      if hs.is_empty() {
        return;
      }
      if let Ok(rt) = tokio::runtime::Handle::try_current() {
        rt.spawn_blocking(move || join_handles(hs));
      } else {
        join_handles(hs);
      }
    }
  }
  impl HttpTransport for NtexHttpTransport {
    fn fetch(&self, url: Url, init: FetchInit) -> FetchFuture {
      if self.is_closed() {
        return Box::pin(async move { Err(net_err(&init.method, url.as_str(), "transport closed")) });
      }
      if let Some(sig) = &init.signal
        && sig.is_aborted()
      {
        let err = abort_reason_to_error(sig.reason().unwrap_or_else(|| "request aborted".into()), &init.method, url.as_str());
        return Box::pin(async move { Err(err) });
      }
      #[cfg(feature = "tls")]
      let (tls, tls_digest): (TlsArg, Option<[u8; 32]>) = match self.resolve_tls(init.tls.as_deref(), init.resolved_tls.as_ref()) {
        Ok(v) => v,
        Err(e) => return Box::pin(async move { Err(e) }),
      };
      #[cfg(not(feature = "tls"))]
      let (tls, tls_digest): (TlsArg, Option<[u8; 32]>) = {
        if url.scheme().eq_ignore_ascii_case("https") {
          return Box::pin(async move { Err(HttpError::config_error("HTTPS requests require the `tls` feature")) });
        }
        if init.tls.is_some() {
          return Box::pin(async move { Err(HttpError::config_error("custom TLS configuration requires the `tls` feature")) });
        }
        ((), None)
      };
      let (tx, rx) = oneshot::channel();
      let ok = self.workers[self.worker_slot_for(&url, &init)].send(WorkerCmd::Fetch { url: url.clone(), init: Box::new(init), tls, tls_digest, reply: tx }).is_ok();
      Box::pin(async move {
        if !ok {
          return Err(net_err("GET", url.as_str(), "worker unavailable"));
        }
        rx.await.unwrap_or_else(|_| Err(net_err("GET", url.as_str(), "worker dropped reply")))
      })
    }
    fn close(&self) {
      join_handles(self.initiate_shutdown());
    }
    fn close_async(&self) -> Pin<Box<dyn Future<Output = ()> + Send>> {
      let hs = self.initiate_shutdown();
      Box::pin(async move {
        let _ = tokio::task::spawn_blocking(move || join_handles(hs)).await;
      })
    }
  }

  #[derive(Debug, Clone, PartialEq, Eq, Hash)]
  enum ClientPoolKey {
    DirectTls([u8; 32], bool, bool, bool),
    Proxy(bool, String, u16, Option<[u8; 32]>, bool, bool, bool, Option<[u8; 32]>),
  }

  #[derive(Clone)]
  struct WorkerEnv {
    direct: [Client; 6],
    pool: Rc<RefCell<LruCache<ClientPoolKey, Client>>>,
    pins: WorkerPinTable,
    timeouts: WorkerTimeoutTable,
    dns: SsrfDnsCache,
  }

  fn run_worker(mut rx: mpsc::UnboundedReceiver<WorkerCmd>, max_pool: usize, default_tls: TlsArg, dns: SsrfDnsCache, pin_ttl: Duration) {
    ntex::rt::System::new("cordis-http", ntex::rt::DefaultRuntime).block_on(async move {
      let pins = WorkerPinTable::new(pin_ttl);
      let timeouts = WorkerTimeoutTable::new();
      let mk =
        |bp, lb, no_ka, tag| build_ntex_client(DirectConnector(PinCtx { pins: Some(pins.clone()), pinned: None, proxy_pinned: None, bp, lb }), &default_tls, tag, no_ka, None, Some(timeouts.clone()));
      let env = WorkerEnv {
        direct: [
          mk(false, false, false, "cordis-http-direct"),
          mk(false, false, true, "cordis-http-direct-noka"),
          mk(true, false, false, "cordis-http-direct-ssrf"),
          mk(true, false, true, "cordis-http-direct-ssrf-noka"),
          mk(true, true, false, "cordis-http-direct-ssrf-lb"),
          mk(true, true, true, "cordis-http-direct-ssrf-lb-noka"),
        ],
        pool: Rc::new(RefCell::new(LruCache::with_capacity(max_pool.max(1)))),
        pins,
        timeouts,
        dns,
      };
      while let Some(cmd) = rx.recv().await {
        match cmd {
          WorkerCmd::Fetch { url, init, tls, tls_digest, reply } => {
            let env = env.clone();
            ntex::rt::spawn(async move { execute_fetch(env, url, *init, tls, tls_digest, reply).await });
          }
          WorkerCmd::Shutdown => {
            env.pool.borrow_mut().drain_all();
            env.pins.clear();
            env.timeouts.clear();
            break;
          }
        }
      }
    });
  }

  fn validate_request_headers(headers: &HttpHeaders) -> Result<(), HttpError> {
    let (mut saw_te, mut saw_cl) = (false, false);
    for (k, v) in headers.iter() {
      if !is_valid_http_token(k) || !is_valid_http_field_value(v) || (k == "host" && (v.is_empty() || v.bytes().any(|b| b <= 0x20 || b"/?#@".contains(&b)))) {
        return Err(HttpError::config_error(format!("invalid HTTP header '{k}'")));
      }
      if k == "transfer-encoding" {
        let mut chunked = false;
        for tok in v.split(',').map(str::trim) {
          if tok.eq_ignore_ascii_case("chunked") && !chunked && !saw_te {
            chunked = true;
          } else {
            return Err(HttpError::config_error("unsupported Transfer-Encoding request header"));
          }
        }
        if !chunked {
          return Err(HttpError::config_error("invalid Transfer-Encoding request header"));
        }
        saw_te = true;
      } else if k == "content-length" {
        saw_cl = true;
      }
    }
    if saw_te && saw_cl {
      return Err(HttpError::config_error("conflicting Transfer-Encoding and Content-Length request headers"));
    }
    Ok(())
  }

  async fn validate_ssrf_target(dns: &SsrfDnsCache, url: &Url, pinned: Option<&[SocketAddr]>, bp: bool, lb: bool) -> Result<Option<Vec<SocketAddr>>, HttpError> {
    let ssrf_err = |m: &str| HttpError::config_error(format!("{SSRF_BLOCKED_PREFIX} {m}"));
    if !bp {
      return Ok(pinned.map(<[SocketAddr]>::to_vec));
    }
    if !matches!(url.scheme(), "http" | "https") {
      return Err(ssrf_err("disallowed target scheme"));
    }
    if let Some(addrs) = pinned {
      if addrs.is_empty() {
        return Err(ssrf_err("empty pinned address list"));
      }
      if addrs.iter().any(|sa| is_blocked_ip(sa.ip(), lb)) {
        return Err(ssrf_err("target resolves to a blocked IP address"));
      }
      return Ok(Some(addrs.to_vec()));
    }
    let host = url.host_str().ok_or_else(|| ssrf_err("missing target host"))?;
    dns.resolve_host_port_with_loopback(host, url.port_or_known_default().unwrap_or(80), lb).await.map(Some).map_err(|e| ssrf_err(&e.sanitized_reason()))
  }

  fn map_client_err(e: &ClientError, init: &FetchInit, url_str: &str, req_to: Option<u64>, connect_to: Option<u64>) -> HttpError {
    match e {
      ClientError::Timeout => HttpError::timeout(&init.method, url_str, req_to.unwrap_or(0)),
      ClientError::Connect(ntex::client::error::ConnectError::Disconnected(Some(io_e)) | ntex::client::error::ConnectError::Resolver(io_e)) => {
        if io_e.kind() == io::ErrorKind::TimedOut {
          HttpError::timeout(&init.method, url_str, connect_to.unwrap_or(0))
        } else if io_e.to_string().starts_with(SSRF_BLOCKED_PREFIX) {
          HttpError::config_error(io_e.to_string())
        } else {
          net_err(&init.method, url_str, io_e.to_string())
        }
      }
      other if format!("{other:?}").contains("TimedOut") => HttpError::timeout(&init.method, url_str, connect_to.unwrap_or(0)),
      other => net_err(&init.method, url_str, other.to_string()),
    }
  }
  fn is_stale_disconnect(e: &ClientError) -> bool {
    match e {
      ClientError::Connect(ntex::client::error::ConnectError::Disconnected(None)) => true,
      ClientError::Connect(ntex::client::error::ConnectError::Disconnected(Some(io_e))) | ClientError::Send(io_e) => {
        matches!(io_e.kind(), io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionAborted)
      }
      _ => false,
    }
  }

  struct ClientSelect<'a> {
    url: &'a Url,
    init: &'a FetchInit,
    no_ka: bool,
    pin_conflict: bool,
    timeout_conflict: bool,
    connect_timeout: Option<u64>,
    resolved_pinned: Option<&'a [SocketAddr]>,
    resolved_proxy_pinned: Option<&'a [SocketAddr]>,
    tls: &'a TlsArg,
    tls_digest: Option<[u8; 32]>,
  }

  async fn execute_fetch(env: WorkerEnv, url: Url, mut init: FetchInit, tls: TlsArg, tls_digest: Option<[u8; 32]>, reply: oneshot::Sender<Result<HttpResponse, HttpError>>) {
    let url_str = sanitize_parsed_url(&url);
    let head_res: Result<_, HttpError> = async {
      if let Some(sig) = &init.signal
        && sig.is_aborted()
      {
        return Err(abort_reason_to_error(sig.reason().unwrap_or_else(|| "request aborted".into()), &init.method, &url_str));
      }
      let resolved_pinned = validate_ssrf_target(&env.dns, &url, init.pinned_addrs.as_deref(), init.block_private_ips, init.allow_loopback).await?;
      let resolved_proxy_pinned = if init.block_private_ips
        && let Some(proxy) = &init.proxy
      {
        Some(
          env
            .dns
            .resolve_host_port_with_loopback(&proxy.host, proxy.port, init.allow_loopback)
            .await
            .map_err(|e| HttpError::config_error(format!("{SSRF_BLOCKED_PREFIX} proxy {}", e.sanitized_reason())))?,
        )
      } else {
        None
      };
      validate_request_headers(&init.headers)?;
      let method = Method::from_bytes(init.method.as_bytes()).map_err(|_| HttpError::config_error(format!("invalid HTTP method: {}", init.method)))?;
      let wants_close = init.keep_alive == Some(false) || init.headers.get_all("connection").iter().any(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case("close")));
      let is_https = url.scheme().eq_ignore_ascii_case("https");
      let no_ka = wants_close || (init.proxy.is_some() && !is_https && !init.body.is_replayable());
      let target_port = url.port_or_known_default().unwrap_or(if is_https { 443 } else { 80 });
      let (_pin_guard, pin_conflict) = if (init.proxy.is_none() || init.block_private_ips)
        && let Some(host) = url.host_str()
      {
        let key = PinKey::new(host, target_port, init.block_private_ips, init.allow_loopback, false);
        match resolved_pinned.as_ref() {
          Some(addrs) => env.pins.acquire(key, addrs.clone(), !no_ka).map_or((None, true), |g| (Some(g), false)),
          None => env.pins.acquire_unpinned(key, !no_ka).map_or((None, true), |g| (Some(g), false)),
        }
      } else {
        (None, false)
      };
      let (_proxy_pin_guard, proxy_pin_conflict) = if let (Some(proxy), Some(addrs)) = (init.proxy.as_ref(), resolved_proxy_pinned.as_ref()) {
        let key = PinKey::new(&proxy.host, proxy.port, init.block_private_ips, init.allow_loopback, true);
        env.pins.acquire(key, addrs.clone(), !no_ka).map_or((None, true), |g| (Some(g), false))
      } else {
        (None, false)
      };
      let connect_timeout = init.connect_timeout.filter(|&ms| ms > 0).or_else(|| init.headers_timeout.filter(|&ms| ms > 0));
      let (timeout_guard, timeout_conflict) = if let Some(host) = url.host_str() {
        env.timeouts.acquire(TimeoutKey::new(host, target_port), connect_timeout, PartialEq::eq).map_or((None, true), |g| (Some(g), false))
      } else {
        (None, false)
      };
      let (client, pool_key) = select_client(
        &env,
        &ClientSelect {
          url: &url,
          init: &init,
          no_ka,
          pin_conflict: pin_conflict || proxy_pin_conflict,
          timeout_conflict,
          connect_timeout,
          resolved_pinned: resolved_pinned.as_deref(),
          resolved_proxy_pinned: resolved_proxy_pinned.as_deref(),
          tls: &tls,
          tls_digest,
        },
      );
      let proxy_auth = init.proxy.as_ref().filter(|_| !is_https && !init.headers.contains("proxy-authorization")).and_then(|p| p.authorization.clone());
      let req_timeout = init.headers_timeout.filter(|&ms| ms > 0);
      let can_retry_stale = matches!(method, Method::GET | Method::HEAD | Method::PUT | Method::DELETE | Method::OPTIONS | Method::TRACE) && init.body.is_replayable() && !wants_close && !is_https;
      let add_close = init.keep_alive == Some(false) && !init.headers.contains("connection");

      let send_once = |body: RequestBody| {
        let mut req = client.request(method.clone(), url.as_str());
        for (k, v) in init.headers.iter() {
          req = req.header(k, v);
        }
        if let Some(auth) = &proxy_auth {
          req = req.header("proxy-authorization", auth.as_str());
        }
        if add_close {
          req = req.header("connection", "close");
        }
        async move {
          match body {
            RequestBody::Empty => req.send().await,
            RequestBody::Bytes { data, .. } => req.send_body(bytes_to_ntex(data)).await,
            RequestBody::Stream { .. } => {
              let s = body.take_stream().ok_or(ClientError::Timeout)?;
              req.send_stream(s.map(|r| r.map(bytes_to_ntex).map_err(|e| io::Error::other(e.to_string())))).await
            }
          }
        }
      };

      let first_body = if can_retry_stale { init.body.clone() } else { std::mem::take(&mut init.body) };
      let to_spec = req_timeout.map(|ms| (Duration::from_millis(ms), ms));
      let send_res = match run_with_timeout_and_abort(send_once(first_body), to_spec, init.signal.as_ref(), &init.method, &url_str).await {
        Ok(Err(e)) if can_retry_stale && is_stale_disconnect(&e) => run_with_timeout_and_abort(send_once(std::mem::take(&mut init.body)), to_spec, init.signal.as_ref(), &init.method, &url_str).await,
        other => other,
      };
      let resp = send_res?.map_err(|e| map_client_err(&e, &init, &url_str, req_timeout, connect_timeout))?;
      drop(timeout_guard);

      if resp.headers().get_all(TRANSFER_ENCODING).any(|v| !v.to_str().is_ok_and(|s| s.trim().eq_ignore_ascii_case("chunked"))) {
        return Err(net_err(&init.method, &url_str, "unsupported Transfer-Encoding header"));
      }
      let mut resp_headers = HttpHeaders::new();
      for (k, v) in resp.headers().iter() {
        if let Ok(val) = v.to_str() {
          resp_headers.append_lower(k.as_str(), val);
        }
      }
      let (status, status_text) = (resp.status().as_u16(), resp.status().canonical_reason().unwrap_or("").to_owned());
      if (status == 101 || resp_headers.get_all("connection").iter().any(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case("upgrade"))))
        && let Some(key) = pool_key
      {
        env.pool.borrow_mut().remove(&key);
      }
      if init.redirect == RedirectMode::Follow
        && matches!(status, 301 | 302 | 303 | 307 | 308)
        && let Some(loc) = resp_headers.get("location")
        && let Ok(next_url) = url.join(loc)
      {
        check_redirect_scheme(&init.method, &url_str, &next_url)?;
      }
      let decl_len = resp_headers.get("content-length").and_then(|v| v.trim().parse::<u64>().ok());
      let is_empty = method == Method::HEAD || matches!(status, 204 | 304) || (decl_len == Some(0) && !resp_headers.contains("transfer-encoding"));
      Ok((resp, status, status_text, resp_headers, decl_len, is_empty))
    }
    .await;

    let (mut resp, status, status_text, resp_headers, decl_len, is_empty) = match head_res {
      Ok(v) => v,
      Err(e) => {
        let _ = reply.send(Err(e));
        return;
      }
    };
    if is_empty {
      let mut out = HttpResponse::empty(status, status_text).with_url(url_str).with_headers(resp_headers);
      out.body.set_declared_content_length(decl_len);
      let _ = reply.send(Ok(out));
      return;
    }
    let (tx, rx) = mpsc::channel::<Result<NtexBytes, HttpError>>(16);
    let stream = futures_util::stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|item| (item.map(ntex_bytes_to_bytes), rx)) });
    let mut out = HttpResponse::streaming(status, status_text, stream).with_url(url_str.clone()).with_headers(resp_headers);
    out.body.set_declared_content_length(decl_len);
    if reply.send(Ok(out)).is_err() {
      return;
    }
    let bt = init.body_timeout.filter(|&ms| ms > 0);
    let body_dl = bt.and_then(|ms| Instant::now().checked_add(Duration::from_millis(ms)));
    loop {
      let to = match body_dl {
        Some(d) => match d.checked_duration_since(Instant::now()) {
          Some(rem) if !rem.is_zero() => Some((rem, bt.unwrap_or(0))),
          _ => {
            let _ = tx.send(Err(HttpError::timeout(&init.method, &url_str, bt.unwrap_or(0)))).await;
            break;
          }
        },
        None => None,
      };
      let next_chunk = run_with_timeout_and_abort(resp.next(), to, init.signal.as_ref(), &init.method, &url_str);
      let closed = tx.closed();
      futures_util::pin_mut!(next_chunk, closed);
      let chunk_res = match future::select(next_chunk, closed).await {
        future::Either::Left((res, _)) => res,
        future::Either::Right(_) => break,
      };
      match chunk_res {
        Ok(Some(Ok(b))) => {
          if !b.is_empty() && tx.send(Ok(b)).await.is_err() {
            break;
          }
        }
        Ok(Some(Err(e))) => {
          let _ = tx.send(Err(net_err(&init.method, &url_str, e.to_string()))).await;
          break;
        }
        Err(e) => {
          let _ = tx.send(Err(e)).await;
          break;
        }
        _ => break,
      }
    }
  }

  fn select_client(env: &WorkerEnv, s: &ClientSelect<'_>) -> (Client, Option<ClientPoolKey>) {
    let (bp, lb) = (s.init.block_private_ips, s.init.block_private_ips && s.init.allow_loopback);
    let pool_get = |key: ClientPoolKey, build: &mut dyn FnMut() -> Client| -> (Client, Option<ClientPoolKey>) {
      let mut p = env.pool.borrow_mut();
      if let Some(c) = p.get(&key) {
        return (c.clone(), Some(key));
      }
      let c = build();
      p.insert(key.clone(), c.clone());
      (c, Some(key))
    };
    if let Some(proxy) = &s.init.proxy {
      let is_https = s.url.scheme().eq_ignore_ascii_case("https");
      let mk = |table, pinned, proxy_pinned, tag, fixed_to, to_table: Option<WorkerTimeoutTable>| {
        let pctx = PinCtx { pins: table, pinned, proxy_pinned, bp, lb };
        if is_https {
          build_ntex_client(ProxyConnectConnector(proxy.host.clone(), proxy.port, proxy.authorization.clone(), proxy.sanitized_url.clone(), pctx), s.tls, tag, s.no_ka, fixed_to, to_table)
        } else {
          Client::builder()
            .connector(TimeoutConnector { inner: HttpProxyConnector(proxy.host.clone(), proxy.port, pctx), fixed_ms: fixed_to, timeouts: to_table })
            .build(client_shared_cfg(tag, s.no_ka))
        }
      };
      if (s.pin_conflict && bp) || s.timeout_conflict {
        return (mk(None, s.resolved_pinned.map(<[SocketAddr]>::to_vec), s.resolved_proxy_pinned.map(<[SocketAddr]>::to_vec), "cordis-http-proxy-conflict", s.connect_timeout, None), None);
      }
      let key = ClientPoolKey::Proxy(is_https, proxy.host.to_ascii_lowercase(), proxy.port, proxy.auth_digest(), bp, lb, s.no_ka, is_https.then_some(s.tls_digest).flatten());
      let tag = match (is_https, s.no_ka) {
        (true, false) => "cordis-http-proxy-connect",
        (true, true) => "cordis-http-proxy-connect-noka",
        (false, false) => "cordis-http-proxy-http",
        (false, true) => "cordis-http-proxy-http-noka",
      };
      return pool_get(key, &mut || mk(Some(env.pins.clone()), None, None, tag, None, Some(env.timeouts.clone())));
    }
    if s.pin_conflict || s.timeout_conflict {
      return (
        build_ntex_client(
          DirectConnector(PinCtx { pins: None, pinned: s.resolved_pinned.map(<[SocketAddr]>::to_vec), proxy_pinned: None, bp, lb }),
          s.tls,
          "cordis-http-direct-conflict",
          s.no_ka,
          s.connect_timeout,
          None,
        ),
        None,
      );
    }
    let Some(digest) = s.tls_digest else {
      let idx = if !bp { s.no_ka as usize } else { 2 + (lb as usize) * 2 + s.no_ka as usize };
      return (env.direct[idx].clone(), None);
    };
    let tag = if s.no_ka { "cordis-http-direct-tls-noka" } else { "cordis-http-direct-tls" };
    pool_get(ClientPoolKey::DirectTls(digest, bp, lb, s.no_ka), &mut || {
      build_ntex_client(DirectConnector(PinCtx { pins: Some(env.pins.clone()), pinned: None, proxy_pinned: None, bp, lb }), s.tls, tag, s.no_ka, None, Some(env.timeouts.clone()))
    })
  }

  async fn run_with_timeout_and_abort<F: Future<Output = T>, T>(fut: F, to_spec: Option<(Duration, u64)>, sig: Option<&AbortSignal>, m: &str, u: &str) -> Result<T, HttpError> {
    let timed = async {
      match to_spec {
        Some((dur, ms)) => timeout(dur, fut).await.map_err(|_| HttpError::timeout(m, u, ms)),
        None => Ok(fut.await),
      }
    };
    if let Some(s) = sig {
      let ab = s.aborted_with_reason();
      futures_util::pin_mut!(timed, ab);
      match future::select(timed, ab).await {
        future::Either::Left((res, _)) => res,
        future::Either::Right((r, _)) => Err(abort_reason_to_error(r, m, u)),
      }
    } else {
      timed.await
    }
  }
}

#[cfg(not(target_arch = "wasm32"))]
pub use transport_native::{NtexHttpTransport, NtexTransportConfig};

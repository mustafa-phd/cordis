#![forbid(unsafe_code)]
//! Pure-Rust HTTP and SSE client service (`std:http`) built on `ntex`.

pub use self as config;
pub use bytes::Bytes;
pub use security as ssrf;
pub use security::*;

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
pub use cordis_core::{AbortController, AbortSignal, AbortSubscription};
use cordis_core::{AsyncCascadeMode, Context, CoreError, EffectOutput, EventKey};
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

/// Returns `true` if `s` is a valid non-empty RFC 9110 HTTP token (`1*tchar`).
#[inline]
pub fn is_valid_http_token(s: &str) -> bool {
  !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'))
}

/// Returns `true` if `value` is a valid RFC 9110 HTTP field value (`*( HTAB / SP / VCHAR / obs-text )`).
#[inline]
pub fn is_valid_http_field_value(value: &str) -> bool {
  value.bytes().all(|b| b == b'\t' || (0x20..=0x7E).contains(&b) || b >= 0x80)
}

/// Returns `true` if `s` is a valid RFC 9110 HTTP header value.
#[inline]
pub fn is_valid_http_header_value(s: &str) -> bool {
  is_valid_http_field_value(s)
}

/// Validates all `(name, value)` HTTP headers in O(n) with zero heap allocations,
/// rejecting invalid RFC 9110 header names, C0 control bytes, and DEL (`0x7F`).
#[inline]
pub fn validate_http_headers(headers: &[(String, String)]) -> Result<(), &'static str> {
  for (name, value) in headers {
    if !is_valid_http_token(name) {
      return Err("invalid HTTP header name");
    }
    if !is_valid_http_header_value(value) {
      return Err("invalid HTTP header value");
    }
  }
  Ok(())
}
pub fn sanitize_header_value(v: &str) -> Cow<'_, str> {
  if is_valid_http_field_value(v) {
    return Cow::Borrowed(v);
  }
  Cow::Owned(v.chars().filter(|&c| !matches!(c, '\x00'..='\x08' | '\x0A'..='\x1F' | '\x7F')).collect())
}
#[cfg(not(target_arch = "wasm32"))]
pub fn bytes_to_native(data: Bytes) -> ntex::util::Bytes {
  if data.is_empty() { ntex::util::Bytes::new() } else { ntex::util::Bytes::copy_from_slice(&data) }
}
#[cfg(not(target_arch = "wasm32"))]
pub fn native_to_bytes(b: ntex::util::Bytes) -> Bytes {
  if b.is_empty() { Bytes::new() } else { Bytes::from_owner(b) }
}
#[cfg(not(target_arch = "wasm32"))]
#[derive(Default)]
pub struct NativeBytesWriter(pub ntex::util::BytesMut);
#[cfg(not(target_arch = "wasm32"))]
impl std::io::Write for NativeBytesWriter {
  fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
    self.0.extend_from_slice(buf);
    Ok(buf.len())
  }
  fn flush(&mut self) -> std::io::Result<()> {
    Ok(())
  }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CompressionEncoding {
  Br,
  Gzip,
  Deflate,
}
impl CompressionEncoding {
  pub const fn as_str(self) -> &'static str {
    match self {
      Self::Br => "br",
      Self::Gzip => "gzip",
      Self::Deflate => "deflate",
    }
  }
  pub fn parse(t: &str) -> Option<Self> {
    if t.eq_ignore_ascii_case("br") {
      Some(Self::Br)
    } else if t.eq_ignore_ascii_case("gzip") || t.eq_ignore_ascii_case("x-gzip") {
      Some(Self::Gzip)
    } else if t.eq_ignore_ascii_case("deflate") {
      Some(Self::Deflate)
    } else {
      None
    }
  }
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
pub fn decode_percent_lenient(input: &str) -> Cow<'_, str> {
  percent_encoding::percent_decode_str(input).decode_utf8_lossy()
}
pub fn decode_percent_strict(input: &str) -> Result<String, &'static str> {
  let b = input.as_bytes();
  let (mut i, mut saw) = (0usize, false);
  while let Some(rel) = memchr::memchr(b'%', &b[i..]) {
    let p = i + rel;
    if !b.get(p + 1).is_some_and(u8::is_ascii_hexdigit) || !b.get(p + 2).is_some_and(u8::is_ascii_hexdigit) {
      return Err("malformed percent-encoding");
    }
    saw = true;
    i = p + 3;
  }
  if !saw {
    return Ok(input.to_owned());
  }
  percent_encoding::percent_decode_str(input).decode_utf8().map(Cow::into_owned).map_err(|_| "invalid UTF-8")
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
fn resolve_url_with_base(raw: &str, base: Option<&Url>, params: &[(String, String)]) -> Result<Url, HttpError> {
  let mut url = if let Some(b) = base
    && matches!(raw.as_bytes().first(), Some(b'/' | b'?' | b'#'))
  {
    b.join(raw).map_err(|e| HttpError::invalid_url(format!("invalid relative URL: {e}")))?
  } else {
    Url::parse(raw).or_else(|e1| match base {
      Some(b) => b.join(raw).map_err(|e| HttpError::invalid_url(format!("invalid relative URL: {e}"))),
      None => Err(HttpError::invalid_url(format!("invalid URL '{raw}': {e1}"))),
    })?
  };
  if !params.is_empty() {
    url.query_pairs_mut().extend_pairs(params.iter().map(|(k, v)| (k.as_str(), v.as_str())));
  }
  Ok(url)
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

fn normalize_method(mut s: String) -> String {
  let trimmed = s.trim();
  if trimmed.len() == s.len() {
    if s.bytes().any(|b| b.is_ascii_lowercase()) {
      s.make_ascii_uppercase();
    }
    s
  } else {
    trimmed.to_ascii_uppercase()
  }
}

fn into_lower(mut s: String) -> String {
  if s.bytes().any(|b| b.is_ascii_uppercase()) {
    s.make_ascii_lowercase();
  }
  s
}

#[cfg(not(target_arch = "wasm32"))]
type HeaderMapInner = ntex::http::HeaderMap;
#[cfg(target_arch = "wasm32")]
type HeaderMapInner = HashMap<String, Vec<String>>;

static EMPTY_HEADERS: LazyLock<Arc<HeaderMapInner>> = LazyLock::new(|| Arc::new(HeaderMapInner::default()));

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpHeaders {
  map: Arc<HeaderMapInner>,
}
impl Default for HttpHeaders {
  fn default() -> Self {
    Self { map: Arc::clone(&EMPTY_HEADERS) }
  }
}
impl Serialize for HttpHeaders {
  fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct W<'a> {
      entries: HashMap<&'a str, Vec<&'a str>>,
    }
    let mut entries: HashMap<&str, Vec<&str>> = HashMap::with_capacity(self.map.len());
    for (k, v) in self.iter() {
      entries.entry(k).or_default().push(v);
    }
    W { entries }.serialize(s)
  }
}
impl<'de> Deserialize<'de> for HttpHeaders {
  fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    #[derive(Deserialize)]
    struct W {
      #[serde(default)]
      entries: HashMap<String, Vec<String>>,
    }
    let mut out = Self::new();
    for (k, vs) in W::deserialize(d)?.entries {
      for v in vs {
        out.append(&k, v);
      }
    }
    Ok(out)
  }
}
fn join_header_vals<'a>(mut it: impl Iterator<Item = &'a str>) -> Option<Cow<'a, str>> {
  let first = it.next()?;
  let Some(second) = it.next() else { return Some(Cow::Borrowed(first)) };
  let mut joined = String::with_capacity(first.len() + 2 + second.len());
  joined.push_str(first);
  for v in std::iter::once(second).chain(it) {
    joined.push_str(", ");
    joined.push_str(v);
  }
  Some(Cow::Owned(joined))
}
#[cfg(target_arch = "wasm32")]
fn lower_key(k: &str) -> Cow<'_, str> {
  if k.bytes().any(|b| b.is_ascii_uppercase()) { Cow::Owned(k.to_ascii_lowercase()) } else { Cow::Borrowed(k) }
}
macro_rules! fwd_methods {
  ($($sig:item)*) => { $($sig)* };
}
impl HttpHeaders {
  fwd_methods! {
    pub fn new() -> Self { Self::default() }
    pub fn is_empty(&self) -> bool { self.map.is_empty() }
    pub fn len(&self) -> usize { self.map.len() }
    pub fn with(mut self, k: impl AsRef<str>, v: impl Into<String>) -> Self { self.set(k, v); self }
    pub fn set_sanitized(&mut self, k: &str, v: &str) { if is_valid_http_token(k) { self.set_str(k, sanitize_header_value(v).as_ref()); } }
    pub fn append_sanitized(&mut self, k: &str, v: &str) { if is_valid_http_token(k) { self.append_str(k, sanitize_header_value(v).as_ref()); } }
    pub fn has(&self, k: &str) -> bool { self.contains(k) }
    pub fn delete(&mut self, k: &str) { self.remove_discard(k); }
    pub fn get_first(&self, k: &str) -> Option<&str> { self.get(k) }
    pub fn get_all(&self, k: &str) -> Vec<&str> { self.get_all_iter(k).collect() }
    pub fn get_joined(&self, k: &str) -> Option<Cow<'_, str>> { join_header_vals(self.get_all_iter(k)) }
  }
}
#[cfg(not(target_arch = "wasm32"))]
impl HttpHeaders {
  fn mutate_pair(&mut self, k: &str, hv: Result<ntex::http::header::HeaderValue, impl std::fmt::Debug>, append: bool) {
    if let Ok(n) = ntex::http::header::HeaderName::from_bytes(k.as_bytes())
      && let Ok(hv) = hv
    {
      let map = Arc::make_mut(&mut self.map);
      if append {
        map.append(n, hv);
      } else {
        map.insert(n, hv);
      }
    }
  }
  fwd_methods! {
    pub fn set_str(&mut self, k: &str, v: &str) { self.mutate_pair(k, ntex::http::header::HeaderValue::from_bytes(v.as_bytes()), false); }
    pub fn append_str(&mut self, k: &str, v: &str) { self.mutate_pair(k, ntex::http::header::HeaderValue::from_bytes(v.as_bytes()), true); }
    pub fn remove_discard(&mut self, k: &str) { if self.map.contains_key(k) { Arc::make_mut(&mut self.map).remove(k); } }
    pub fn set(&mut self, k: impl AsRef<str>, v: impl Into<String>) { self.mutate_pair(k.as_ref(), ntex::http::header::HeaderValue::from_shared(v.into()), false); }
    pub fn append(&mut self, k: impl AsRef<str>, v: impl Into<String>) { self.mutate_pair(k.as_ref(), ntex::http::header::HeaderValue::from_shared(v.into()), true); }
    pub fn contains(&self, k: &str) -> bool { self.map.contains_key(k) }
    pub fn get(&self, k: &str) -> Option<&str> { self.map.get(k).and_then(|v| v.to_str().ok()) }
    pub fn get_all_iter<'a>(&'a self, k: &str) -> impl Iterator<Item = &'a str> { self.map.get_all(k).filter_map(|v| v.to_str().ok()) }
    pub fn set_ntex_header(&mut self, name: ntex::http::header::HeaderName, value: ntex::http::header::HeaderValue) { Arc::make_mut(&mut self.map).insert(name, value); }
    pub fn set_ntex_if_absent(&mut self, name: &ntex::http::header::HeaderName, value: &ntex::http::header::HeaderValue) { if !self.map.contains_key(name) { Arc::make_mut(&mut self.map).insert(name.clone(), value.clone()); } }
    pub fn get_ntex_joined(&self, name: &ntex::http::header::HeaderName) -> Option<Cow<'_, str>> { join_header_vals(self.map.get_all(name).filter_map(|v| v.to_str().ok())) }
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> { self.map.iter().filter_map(|(k, v)| v.to_str().ok().map(|s| (k.as_str(), s))) }
    pub fn from_ntex(map: &ntex::http::HeaderMap) -> Self { if map.is_empty() { Self::new() } else { Self { map: Arc::new(map.clone()) } } }
    pub fn from_ntex_owned(map: ntex::http::HeaderMap) -> Self { if map.is_empty() { Self::new() } else { Self { map: Arc::new(map) } } }
    pub fn into_ntex(self) -> ntex::http::HeaderMap { Arc::unwrap_or_clone(self.map) }
  }
  pub fn remove(&mut self, k: &str) -> Option<Vec<String>> {
    if !self.map.contains_key(k) {
      return None;
    }
    let prev = self.map.get_all(k).filter_map(|v| v.to_str().ok().map(str::to_owned)).collect();
    Arc::make_mut(&mut self.map).remove(k);
    Some(prev)
  }
  pub fn extend_from(&mut self, other: &Self) {
    if other.is_empty() {
      return;
    }
    if self.is_empty() {
      self.map = Arc::clone(&other.map);
      return;
    }
    let map = Arc::make_mut(&mut self.map);
    other.map.iter().for_each(|(k, v)| {
      map.append(k.clone(), v.clone());
    });
  }
  pub fn retain_keys(&mut self, mut keep: impl FnMut(&str) -> bool) {
    let drop_keys: Vec<_> = self.map.keys().filter(|k| !keep(k.as_str())).cloned().collect();
    if !drop_keys.is_empty() {
      let map = Arc::make_mut(&mut self.map);
      drop_keys.into_iter().for_each(|k| {
        map.remove(k);
      });
    }
  }
  pub fn write_to_ntex(&self, out: &mut ntex::http::HeaderMap) {
    if self.map.is_empty() {
      return;
    }
    if out.is_empty() {
      *out = (*self.map).clone();
      return;
    }
    out.reserve(self.map.len());
    self.map.iter().for_each(|(k, v)| {
      out.append(k.clone(), v.clone());
    });
  }
}
#[cfg(target_arch = "wasm32")]
impl HttpHeaders {
  fwd_methods! {
    pub fn set_str(&mut self, k: &str, v: &str) { self.set(k, v); }
    pub fn append_str(&mut self, k: &str, v: &str) { self.append(k, v); }
    pub fn remove_discard(&mut self, k: &str) { let lk = lower_key(k); if self.map.contains_key(lk.as_ref()) { Arc::make_mut(&mut self.map).remove(lk.as_ref()); } }
    pub fn set(&mut self, k: impl AsRef<str>, v: impl Into<String>) { if is_valid_http_token(k.as_ref()) { Arc::make_mut(&mut self.map).insert(k.as_ref().to_ascii_lowercase(), vec![v.into()]); } }
    pub fn append(&mut self, k: impl AsRef<str>, v: impl Into<String>) { if is_valid_http_token(k.as_ref()) { Arc::make_mut(&mut self.map).entry(k.as_ref().to_ascii_lowercase()).or_default().push(v.into()); } }
    pub fn remove(&mut self, k: &str) -> Option<Vec<String>> { let lk = lower_key(k); self.map.contains_key(lk.as_ref()).then(|| Arc::make_mut(&mut self.map).remove(lk.as_ref())).flatten() }
    pub fn contains(&self, k: &str) -> bool { self.map.contains_key(lower_key(k).as_ref()) }
    pub fn get(&self, k: &str) -> Option<&str> { self.map.get(lower_key(k).as_ref()).and_then(|v| v.first()).map(String::as_str) }
    pub fn get_all_iter<'a>(&'a self, k: &str) -> impl Iterator<Item = &'a str> { self.map.get(lower_key(k).as_ref()).into_iter().flat_map(|v| v.iter().map(String::as_str)) }
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> { self.map.iter().flat_map(|(k, vs)| vs.iter().map(move |v| (k.as_str(), v.as_str()))) }
    pub fn retain_keys(&mut self, mut keep: impl FnMut(&str) -> bool) { if !self.map.keys().all(|k| keep(k.as_str())) { Arc::make_mut(&mut self.map).retain(|k, _| keep(k.as_str())); } }
  }
  pub fn extend_from(&mut self, other: &Self) {
    if other.is_empty() {
      return;
    }
    if self.is_empty() {
      self.map = Arc::clone(&other.map);
      return;
    }
    let map = Arc::make_mut(&mut self.map);
    other.map.iter().for_each(|(k, vs)| map.entry(k.clone()).or_default().extend(vs.iter().cloned()));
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
  fwd_methods! {
    pub fn new() -> Self { Self::default() }
    pub fn is_empty(&self) -> bool { self.ops.is_empty() }
    pub fn entries(&self) -> &[(String, HeaderPatchOp)] { &self.ops }
    pub fn extend_from(&mut self, other: &Self) { self.ops.extend(other.ops.iter().cloned()); }
    pub fn push_set(&mut self, k: impl Into<String>, v: impl Into<String>) { self.ops.push((into_lower(k.into()), HeaderPatchOp::Set(v.into()))); }
    pub fn push_append(&mut self, k: impl Into<String>, v: impl Into<String>) { self.ops.push((into_lower(k.into()), HeaderPatchOp::Append(v.into()))); }
    pub fn push_omit(&mut self, k: impl Into<String>) { self.ops.push((into_lower(k.into()), HeaderPatchOp::Omit)); }
    pub fn set(mut self, k: impl Into<String>, v: impl Into<String>) -> Self { self.push_set(k, v); self }
    pub fn append(mut self, k: impl Into<String>, v: impl Into<String>) -> Self { self.push_append(k, v); self }
    pub fn omit(mut self, k: impl Into<String>) -> Self { self.push_omit(k); self }
  }
  pub fn apply_to(&self, target: &mut HttpHeaders) {
    for (k, op) in &self.ops {
      match op {
        HeaderPatchOp::Set(v) => target.set_str(k, v),
        HeaderPatchOp::Append(v) => target.append_str(k, v),
        HeaderPatchOp::Omit => target.remove_discard(k),
      }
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

macro_rules! option_setters {
  ($($f:ident: $t:ty),* $(,)?) => {
    $(pub fn $f(mut self, v: $t) -> Self { self.$f = Some(v); self })*
  };
}

fn duration_to_ms(d: Duration) -> u64 {
  d.as_millis().min(u64::MAX as u128) as u64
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
  pub fn new() -> Self {
    Self::default()
  }
  option_setters!(max_retries: u32, delay: u64, max_delay: u64, backoff_factor: f64, jitter: bool);
  pub fn delay_duration(self, d: Duration) -> Self {
    self.delay(duration_to_ms(d))
  }
  pub fn max_delay_duration(self, d: Duration) -> Self {
    self.max_delay(duration_to_ms(d))
  }
  pub fn methods(mut self, v: impl IntoIterator<Item = impl Into<String>>) -> Self {
    self.methods = Some(v.into_iter().map(Into::into).collect());
    self
  }
  pub fn status_codes(mut self, v: impl IntoIterator<Item = u16>) -> Self {
    self.status_codes = Some(v.into_iter().collect());
    self
  }
  pub fn merge(&self, ov: &Self) -> Self {
    Self {
      max_retries: ov.max_retries.or(self.max_retries),
      delay: ov.delay.or(self.delay),
      max_delay: ov.max_delay.or(self.max_delay),
      backoff_factor: ov.backoff_factor.or(self.backoff_factor),
      jitter: ov.jitter.or(self.jitter),
      methods: ov.methods.as_ref().or(self.methods.as_ref()).cloned(),
      status_codes: ov.status_codes.as_ref().or(self.status_codes.as_ref()).cloned(),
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
    if !m.bytes().any(|b| b.is_ascii_lowercase()) { self.methods.contains(m) } else { self.methods.iter().any(|a| a.eq_ignore_ascii_case(m)) }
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
pub fn parse_retry_after(value: &str) -> Option<Duration> {
  value.trim().parse::<u64>().ok().map(Duration::from_secs)
}
pub fn compute_backoff_delay_with_random(p: &ResolvedRetryPolicy, attempt: u32, rand: f64) -> Duration {
  let raw = (p.delay.as_millis() as f64 * p.backoff_factor.powi(attempt.min(30) as i32)).min(p.max_delay.as_millis() as f64);
  Duration::from_millis((if p.jitter { raw * (0.5 + 0.5 * rand.clamp(0.0, 1.0)) } else { raw }).max(0.0) as u64)
}
fn next_entropy_hash() -> cordis_integrity::Blake3Hash {
  static SEQ: AtomicU64 = AtomicU64::new(1);
  let mut h = cordis_integrity::Blake3Hasher::new();
  h.update(b"cordis-http:entropy:v1").update(&SEQ.fetch_add(1, Ordering::Relaxed).to_le_bytes());
  #[cfg(any(not(target_arch = "wasm32"), target_os = "wasi"))]
  if let Ok(d) = std::time::SystemTime::now().duration_since(std::time::SystemTime::UNIX_EPOCH) {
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
    let authorization = if !parsed.username().is_empty() || parsed.password().is_some() {
      let user = decode_percent_strict(parsed.username()).map_err(|e| HttpError::config_error(format!("invalid proxy username encoding: {e}")))?;
      let pass = parsed.password().map(decode_percent_strict).transpose().map_err(|e| HttpError::config_error(format!("invalid proxy password encoding: {e}")))?.unwrap_or_default();
      Some(format!("Basic {}", BASE64_STANDARD.encode(format!("{user}:{pass}").as_bytes())))
    } else {
      None
    };
    Ok(Self { host: normalize_hostname(raw_host), port: parsed.port_or_known_default().unwrap_or(80), authorization, sanitized_url: sanitize_parsed_url(&parsed) })
  }
  pub fn auth_digest(&self) -> Option<[u8; 32]> {
    self.authorization.as_deref().map(|a| *cordis_integrity::blake3_hash(a.as_bytes()).as_bytes())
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
    let p = pfx.map_or(Some(max), |v| v.parse::<u8>().ok()).filter(|&p| p <= max)?;
    Some(match ip {
      IpAddr::V4(v4) => Self(IpAddr::V4(Ipv4Addr::from(u32::from(v4) & Self::mask_v4(p))), p),
      IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
        Some(v4) if p >= 96 => Self(IpAddr::V4(Ipv4Addr::from(u32::from(v4) & Self::mask_v4(p - 96))), p - 96),
        _ => Self(IpAddr::V6(Ipv6Addr::from(u128::from(v6) & Self::mask_v6(p))), p),
      },
    })
  }
  pub fn contains(self, ip: IpAddr) -> bool {
    match (self.0, normalize_ip(ip)) {
      (IpAddr::V4(a), IpAddr::V4(b)) => (u32::from(a) & Self::mask_v4(self.1)) == (u32::from(b) & Self::mask_v4(self.1)),
      (IpAddr::V6(a), IpAddr::V6(b)) => (u128::from(a) & Self::mask_v6(self.1)) == (u128::from(b) & Self::mask_v6(self.1)),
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

#[derive(Debug, Clone, Default)]
pub struct HostPatternSet {
  wildcard: bool,
  ips: HashMap<IpAddr, Option<Vec<u16>>>,
  exact: HashMap<String, Option<Vec<u16>>>,
  suffixes: HashMap<String, Option<Vec<u16>>>,
  cidrs: Box<[IpRange]>,
}
enum ParsedHost<'a> {
  Ip(IpAddr),
  Domain(Cow<'a, str>),
}
impl HostPatternSet {
  fn insert_port<K: Eq + std::hash::Hash>(map: &mut HashMap<K, Option<Vec<u16>>>, key: K, port: Option<u16>) {
    match (map.entry(key), port) {
      (std::collections::hash_map::Entry::Occupied(mut e), None) => *e.get_mut() = None,
      (std::collections::hash_map::Entry::Occupied(mut e), Some(p)) => {
        if let Some(ps) = e.get_mut()
          && !ps.contains(&p)
        {
          ps.push(p);
        }
      }
      (std::collections::hash_map::Entry::Vacant(e), port) => {
        e.insert(port.map(|p| vec![p]));
      }
    }
  }
  fn port_ok(pm: &Option<Vec<u16>>, port: Option<u16>) -> bool {
    pm.as_ref().is_none_or(|ps| port.is_some_and(|p| ps.contains(&p)))
  }
  fn parse_host_token(raw: &str) -> Option<ParsedHost<'_>> {
    let s = raw.trim();
    if s.is_empty() || s.bytes().any(|b| b == b',' || b.is_ascii_whitespace() || b.is_ascii_control()) {
      return None;
    }
    if s.starts_with('[') {
      return parse_bracketed_ipv6(s).map(|(ip, _)| ParsedHost::Ip(normalize_ip(IpAddr::V6(ip))));
    }
    if let Ok(ip) = s.parse::<Ipv6Addr>() {
      return Some(ParsedHost::Ip(normalize_ip(IpAddr::V6(ip))));
    }
    let (h, _) = split_host_port(s)?;
    if let Ok(ip) = h.parse::<Ipv4Addr>() {
      return Some(ParsedHost::Ip(IpAddr::V4(ip)));
    }
    let norm = security::normalize_hostname_cow(h);
    (!norm.is_empty()).then_some(ParsedHost::Domain(norm))
  }
  pub fn is_empty(&self) -> bool {
    !self.wildcard && self.ips.is_empty() && self.exact.is_empty() && self.suffixes.is_empty() && self.cidrs.is_empty()
  }
  fn matches_ip(&self, ip: IpAddr, port: Option<u16>) -> bool {
    self.ips.get(&ip).is_some_and(|pm| Self::port_ok(pm, port)) || self.cidrs.iter().any(|r| r.contains(ip))
  }
  fn matches_domain(&self, norm: &str, port: Option<u16>) -> bool {
    if self.exact.get(norm).is_some_and(|pm| Self::port_ok(pm, port)) {
      return true;
    }
    let mut rest = norm;
    while !self.suffixes.is_empty()
      && let Some((_, suffix)) = rest.split_once('.')
    {
      if self.suffixes.get(suffix).is_some_and(|pm| Self::port_ok(pm, port)) {
        return true;
      }
      rest = suffix;
    }
    false
  }
  pub fn from_acl_patterns(patterns: &[String]) -> Self {
    let mut out = Self::default();
    for raw in patterns {
      if raw.trim() == "*" {
        out.wildcard = true;
      } else if let Some(tok) = Self::parse_host_token(raw) {
        match tok {
          ParsedHost::Ip(ip) => Self::insert_port(&mut out.ips, ip, None),
          ParsedHost::Domain(host) => {
            if let Some(suf) = host.strip_prefix("*.") {
              if !suf.is_empty() {
                Self::insert_port(&mut out.suffixes, suf.to_owned(), None);
              }
            } else {
              Self::insert_port(&mut out.exact, host.into_owned(), None);
            }
          }
        }
      }
    }
    out
  }
  pub fn matches_host(&self, raw: &str) -> bool {
    let Some(tok) = Self::parse_host_token(raw) else { return false };
    if self.wildcard {
      return true;
    }
    match tok {
      ParsedHost::Ip(ip) => self.matches_ip(ip, None),
      ParsedHost::Domain(norm) => self.matches_domain(norm.as_ref(), None),
    }
  }
  pub fn matches_url(&self, url: &Url) -> bool {
    let Some(host) = url.host() else { return false };
    if self.wildcard {
      return true;
    }
    let port = url.port_or_known_default();
    match host {
      url::Host::Ipv4(v4) => self.matches_ip(IpAddr::V4(v4), port),
      url::Host::Ipv6(v6) => self.matches_ip(normalize_ip(IpAddr::V6(v6)), port),
      url::Host::Domain(raw) => self.matches_domain(security::normalize_hostname_cow(raw).as_ref(), port),
    }
  }
}

fn parse_no_proxy_matcher(rules: &str) -> Result<Option<Arc<HostPatternSet>>, String> {
  static CACHE: LazyLock<Mutex<cordis_core::LruCache<String, Arc<HostPatternSet>>>> = LazyLock::new(|| Mutex::new(cordis_core::LruCache::with_capacity(64)));
  let trimmed = rules.trim();
  if trimmed.is_empty() {
    return Ok(None);
  }
  if let Ok(mut guard) = CACHE.lock()
    && let Some(hit) = guard.get(trimmed)
  {
    return Ok(Some(Arc::clone(hit)));
  }
  let (mut set, mut cidrs) = (HostPatternSet::default(), Vec::new());
  for entry in trimmed.split(',').map(str::trim).filter(|s| !s.is_empty()) {
    if entry == "*" {
      set.wildcard = true;
    } else if entry.contains('/') {
      cidrs.push(IpRange::parse(entry).ok_or_else(|| format!("invalid CIDR in no_proxy entry '{entry}'"))?);
    } else if entry.starts_with('[') {
      let (ip, port) = parse_bracketed_ipv6(entry).filter(|(_, p)| p.is_none_or(|n| n > 0)).ok_or_else(|| format!("invalid IPv6 in no_proxy entry '{entry}'"))?;
      HostPatternSet::insert_port(&mut set.ips, normalize_ip(IpAddr::V6(ip)), port);
    } else if let Ok(ip) = entry.parse::<Ipv6Addr>() {
      HostPatternSet::insert_port(&mut set.ips, normalize_ip(IpAddr::V6(ip)), None);
    } else {
      let (host_part, port) = split_host_port(entry).filter(|(_, p)| p.is_none_or(|n| n > 0)).ok_or_else(|| format!("invalid host or port in no_proxy entry '{entry}'"))?;
      if let Ok(ip) = host_part.parse::<Ipv4Addr>() {
        HostPatternSet::insert_port(&mut set.ips, IpAddr::V4(ip), port);
      } else {
        let domain = host_part.strip_prefix("*.").unwrap_or(host_part).trim_start_matches('.').trim_end_matches('.');
        if domain.is_empty() || domain.contains('*') || domain.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control()) {
          return Err(format!("invalid host in no_proxy entry '{entry}'"));
        }
        let low = domain.to_ascii_lowercase();
        HostPatternSet::insert_port(&mut set.exact, low.clone(), port);
        HostPatternSet::insert_port(&mut set.suffixes, low, port);
      }
    }
  }
  set.cidrs = cidrs.into_boxed_slice();
  if set.is_empty() {
    return Ok(None);
  }
  let arc = Arc::new(set);
  if let Ok(mut guard) = CACHE.lock() {
    guard.insert(trimmed.to_owned(), Arc::clone(&arc));
  }
  Ok(Some(arc))
}

struct CompiledProxy {
  http: Option<ResolvedProxy>,
  https: Option<ResolvedProxy>,
  no_proxy: Option<Arc<HostPatternSet>>,
}
impl CompiledProxy {
  fn resolve_for(&self, url: &Url) -> Option<ResolvedProxy> {
    if self.no_proxy.as_deref().is_some_and(|m| m.matches_url(url)) {
      return None;
    }
    match url.scheme() {
      "http" => self.http.clone(),
      "https" => self.https.clone(),
      _ => None,
    }
  }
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
macro_rules! proxy_builders {
  (ctor: [$($c:ident => $cf:ident),*]; with: [$($w:ident => $wf:ident),*]) => {
    $(pub fn $c(v: impl Into<String>) -> Self { Self { $cf: Some(v.into()), ..Self::default() } })*
    $(pub fn $w(mut self, v: impl Into<String>) -> Self { self.$wf = Some(v.into()); self })*
  };
}
impl ProxyConfig {
  pub fn new() -> Self {
    Self::default()
  }
  proxy_builders!(ctor: [http => http_proxy, https => https_proxy, all => all_proxy]; with: [with_https_proxy => https_proxy, with_no_proxy => no_proxy]);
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
    if let Some(np) = self.no_proxy.as_deref()
      && let Some(matcher) = parse_no_proxy_matcher(np).map_err(HttpError::config_error)?
      && matcher.matches_url(url)
    {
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
impl fmt::Debug for HttpConfig {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("HttpConfig").field("base_url", &self.base_url).field("timeout", &self.timeout).field("tls", &self.tls).field("proxy", &self.proxy).finish()
  }
}
macro_rules! header_patch_builders {
  ($($path:tt)+) => {
    pub fn header(mut self, k: impl Into<String>, v: impl Into<String>) -> Self { self.$($path)+.push_set(k, v); self }
    pub fn append_header(mut self, k: impl Into<String>, v: impl Into<String>) -> Self { self.$($path)+.push_append(k, v); self }
    pub fn omit_header(mut self, k: impl Into<String>) -> Self { self.$($path)+.push_omit(k); self }
    pub fn headers(mut self, p: HeaderPatch) -> Self { self.$($path)+.extend_from(&p); self }
    pub fn user_agent(self, v: impl Into<String>) -> Self { self.header("user-agent", v) }
    pub fn bearer_auth(self, tok: impl AsRef<str>) -> Self { self.header("authorization", format!("Bearer {}", tok.as_ref())) }
    pub fn basic_auth<U: AsRef<str>, P: AsRef<str>>(self, u: U, p: Option<P>) -> Self {
      self.header("authorization", format!("Basic {}", BASE64_STANDARD.encode(format!("{}:{}", u.as_ref(), p.as_ref().map_or("", AsRef::as_ref)).as_bytes())))
    }
    pub fn timeout_duration(self, d: Duration) -> Self { self.timeout(duration_to_ms(d)) }
    pub fn connect_timeout_duration(self, d: Duration) -> Self { self.connect_timeout(duration_to_ms(d)) }
    pub fn headers_timeout_duration(self, d: Duration) -> Self { self.headers_timeout(duration_to_ms(d)) }
    pub fn body_timeout_duration(self, d: Duration) -> Self { self.body_timeout(duration_to_ms(d)) }
  };
}

impl HttpConfig {
  pub fn new() -> Self {
    Self::default()
  }
  option_setters!(
    timeout: u64,
    connect_timeout: u64,
    headers_timeout: u64,
    body_timeout: u64,
    redirect: RedirectMode,
    max_redirects: usize,
    max_body_bytes: usize,
    auto_decompress: bool,
    max_decompression_ratio: usize,
    keep_alive: bool,
    retry: RetryConfig,
    tls: HttpTlsConfig,
    proxy: ProxyConfig,
    block_private_ips: bool,
    allow_loopback: bool,
  );
  header_patch_builders!(headers);
  pub fn base_url(mut self, v: impl Into<String>) -> Self {
    self.base_url = Some(v.into());
    self
  }
  pub fn with_tls(self, tls: HttpTlsConfig) -> Self {
    self.tls(tls)
  }
  pub fn with_proxy(self, proxy: ProxyConfig) -> Self {
    self.proxy(proxy)
  }
  pub fn is_empty(&self) -> bool {
    *self == Self::default()
  }
  pub fn merge(&self, ov: &Self) -> Self {
    macro_rules! pick { ($($f:ident),*) => { ($(ov.$f.or(self.$f)),*) }; }
    let mut headers = self.headers.clone();
    headers.extend_from(&ov.headers);
    let (timeout, connect_timeout, headers_timeout, body_timeout, redirect, max_redirects, max_body_bytes, auto_decompress, max_decompression_ratio, keep_alive, block_private_ips, allow_loopback) =
      pick!(timeout, connect_timeout, headers_timeout, body_timeout, redirect, max_redirects, max_body_bytes, auto_decompress, max_decompression_ratio, keep_alive, block_private_ips, allow_loopback);
    let retry = match (self.retry.as_ref(), ov.retry.as_ref()) {
      (Some(b), Some(o)) => Some(b.merge(o)),
      (a, b) => b.or(a).cloned(),
    };
    Self {
      base_url: ov.base_url.as_ref().or(self.base_url.as_ref()).cloned(),
      headers,
      timeout,
      connect_timeout,
      headers_timeout,
      body_timeout,
      redirect,
      max_redirects,
      max_body_bytes,
      auto_decompress,
      max_decompression_ratio,
      keep_alive,
      retry,
      tls: ov.tls.as_ref().or(self.tls.as_ref()).cloned(),
      proxy: ov.proxy.as_ref().or(self.proxy.as_ref()).cloned(),
      block_private_ips,
      allow_loopback,
    }
  }
  pub fn merge_all<'a>(configs: impl IntoIterator<Item = &'a Self>) -> Self {
    configs.into_iter().fold(Self::default(), |a, c| a.merge(c))
  }
  pub fn effective_keep_alive(&self) -> bool {
    self.keep_alive.unwrap_or(true)
  }
  pub fn effective_auto_decompress(&self) -> bool {
    self.auto_decompress.unwrap_or(true)
  }
  pub fn effective_max_body_bytes(&self) -> Option<usize> {
    self.max_body_bytes.map_or(Some(DEFAULT_MAX_BODY_BYTES), |n| (n > 0).then_some(n))
  }
  pub fn effective_max_decompression_ratio(&self) -> Option<usize> {
    self.max_decompression_ratio.map_or(Some(DEFAULT_MAX_DECOMPRESSION_RATIO), |n| (n > 0).then_some(n))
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
  pub on_redirect: Option<RedirectHook>,
}
macro_rules! req_cfg_setters {
  (cfg: [$($cf:ident: $ct:ty),*]; own: [$($of:ident: $ot:ty),*]; dual: [$($df:ident: $dt:ty),*]) => {
    $(pub fn $cf(mut self, v: $ct) -> Self { self.config.$cf = Some(v); self })*
    $(pub fn $of(mut self, v: $ot) -> Self { self.$of = Some(v); self })*
    $(pub fn $df(mut self, v: $dt) -> Self { self.$df = v; self.config.$df = Some(v); self })*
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
      on_redirect: self.on_redirect.clone(),
    })
  }
  req_cfg_setters!(
    cfg: [timeout: u64, connect_timeout: u64, headers_timeout: u64, body_timeout: u64, max_redirects: usize, max_body_bytes: usize, auto_decompress: bool, max_decompression_ratio: usize, retry: RetryConfig, proxy: ProxyConfig];
    own: [signal: AbortSignal, pinned_addrs: Vec<SocketAddr>, on_redirect: RedirectHook];
    dual: [redirect: RedirectMode, block_private_ips: bool, allow_loopback: bool]
  );
  header_patch_builders!(config.headers);
  pub fn base_url(mut self, v: impl Into<String>) -> Self {
    self.config.base_url = Some(v.into());
    self
  }
  pub fn method(mut self, m: impl Into<String>) -> Self {
    self.method = Some(m.into());
    self
  }
  pub fn param(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
    self.params.push((k.into(), v.into()));
    self
  }
  pub fn body(mut self, b: impl Into<RequestBody>) -> Self {
    self.body = b.into();
    self
  }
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
fn validate_http_config_non_tls(config: &HttpConfig) -> Result<(Option<Url>, Option<Arc<CompiledProxy>>), ConfigValidationError> {
  let ve = |path: String, message: &str| Err(ConfigValidationError { path, message: message.into() });
  let mut parsed_base_url = None;
  if let Some(base) = &config.base_url {
    match Url::parse(base) {
      Ok(u) if matches!(u.scheme(), "http" | "https") => parsed_base_url = Some(u),
      _ => return ve("base_url".into(), "must be a valid http/https URL"),
    }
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
    validate_retry_config(r)?;
  }
  let mut compiled_proxy = None;
  if let Some(p) = &config.proxy {
    let parse_p = |path: &str, raw: &Option<String>| -> Result<Option<ResolvedProxy>, ConfigValidationError> {
      raw.as_deref().map(|s| ResolvedProxy::from_url(s).map_err(|e| ConfigValidationError { path: path.into(), message: e.message().to_owned() })).transpose()
    };
    let http_p = parse_p("proxy.http_proxy", &p.http_proxy)?;
    let https_p = parse_p("proxy.https_proxy", &p.https_proxy)?;
    let all_p = parse_p("proxy.all_proxy", &p.all_proxy)?;
    let no_proxy = match &p.no_proxy {
      Some(np) => parse_no_proxy_matcher(np).map_err(|message| ConfigValidationError { path: "proxy.no_proxy".into(), message })?,
      None => None,
    };
    compiled_proxy = Some(Arc::new(CompiledProxy { http: http_p.or_else(|| all_p.clone()), https: https_p.or(all_p), no_proxy }));
  }
  Ok((parsed_base_url, compiled_proxy))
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

#[cfg(not(target_arch = "wasm32"))]
const DEADLINE_TIMEOUT_PREFIX: &str = "\0cordis-http-deadline-timeout:";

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
fn decode_json_bytes<T: DeserializeOwned>(b: &[u8]) -> Result<T, HttpError> {
  serde_json::from_slice(b).map_err(|e| HttpError::decode_error(format!("JSON decode: {e}")))
}

#[derive(Clone, Default)]
pub enum RequestBody {
  #[default]
  Empty,
  Bytes {
    data: Bytes,
    content_type: Option<String>,
  },
  #[cfg(not(target_arch = "wasm32"))]
  NativeBytes {
    data: ntex::util::Bytes,
    content_type: Option<String>,
  },
  Stream {
    stream: Arc<Mutex<Option<BoxByteStream>>>,
    content_type: Option<String>,
    content_length: Option<u64>,
  },
}
impl fmt::Debug for RequestBody {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Empty => f.write_str("RequestBody::Empty"),
      Self::Bytes { data, content_type } => write!(f, "RequestBody::Bytes({}B, ct={content_type:?})", data.len()),
      #[cfg(not(target_arch = "wasm32"))]
      Self::NativeBytes { data, content_type } => write!(f, "RequestBody::NativeBytes({}B, ct={content_type:?})", data.len()),
      Self::Stream { content_type, content_length, .. } => write!(f, "RequestBody::Stream(ct={content_type:?}, len={content_length:?})"),
    }
  }
}
macro_rules! req_body_from {
  ($($t:ty => $f:ident),*) => { $(impl From<$t> for RequestBody { fn from(v: $t) -> Self { Self::$f(v) } })* };
}
req_body_from!(&str => text, String => text, Bytes => bytes);
impl From<Vec<u8>> for RequestBody {
  fn from(v: Vec<u8>) -> Self {
    #[cfg(not(target_arch = "wasm32"))]
    return Self::native_bytes(v);
    #[cfg(target_arch = "wasm32")]
    Self::bytes(v)
  }
}
#[cfg(not(target_arch = "wasm32"))]
impl From<ntex::util::Bytes> for RequestBody {
  fn from(v: ntex::util::Bytes) -> Self {
    Self::native_bytes(v)
  }
}
impl RequestBody {
  pub fn empty() -> Self {
    Self::Empty
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub fn native_bytes(data: impl Into<ntex::util::Bytes>) -> Self {
    Self::NativeBytes { data: data.into(), content_type: None }
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub fn native_bytes_with_content_type(data: impl Into<ntex::util::Bytes>, ct: impl Into<String>) -> Self {
    Self::NativeBytes { data: data.into(), content_type: Some(ct.into()) }
  }
  fn from_vec_with_ct(data: Vec<u8>, ct: impl Into<String>) -> Self {
    #[cfg(not(target_arch = "wasm32"))]
    return Self::native_bytes_with_content_type(ntex::util::Bytes::from(data), ct);
    #[cfg(target_arch = "wasm32")]
    Self::bytes_with_content_type(Bytes::from(data), ct)
  }
  pub fn text(s: impl Into<String>) -> Self {
    Self::from_vec_with_ct(s.into().into_bytes(), "text/plain; charset=utf-8")
  }
  pub fn bytes(data: impl Into<Bytes>) -> Self {
    Self::Bytes { data: data.into(), content_type: None }
  }
  pub fn bytes_with_content_type(data: impl Into<Bytes>, ct: impl Into<String>) -> Self {
    Self::Bytes { data: data.into(), content_type: Some(ct.into()) }
  }
  fn encoded(res: Result<Vec<u8>, HttpError>, ct: &'static str) -> Result<Self, HttpError> {
    Ok(Self::from_vec_with_ct(res.map_err(|e| HttpError::config_error(e.message()))?, ct))
  }
  pub fn json<T: Serialize + ?Sized>(v: &T) -> Result<Self, HttpError> {
    #[cfg(not(target_arch = "wasm32"))]
    {
      let mut w = NativeBytesWriter(ntex::util::BytesMut::new());
      serde_json::to_writer(&mut w, v).map_err(|e| HttpError::config_error(format!("JSON encode: {e}")))?;
      Ok(Self::native_bytes_with_content_type(w.0.freeze(), "application/json"))
    }
    #[cfg(target_arch = "wasm32")]
    Self::encoded(serde_json::to_vec(v).map_err(|e| HttpError::decode_error(format!("JSON encode: {e}"))), "application/json")
  }
  pub fn postcard<T: Serialize + ?Sized>(v: &T) -> Result<Self, HttpError> {
    Self::encoded(to_postcard_bytes(v), "application/x-postcard")
  }
  pub fn form<T: Serialize + ?Sized>(v: &T) -> Result<Self, HttpError> {
    let s = serde_urlencoded::to_string(v).map_err(|e| HttpError::config_error(format!("form encode: {e}")))?;
    Ok(Self::from_vec_with_ct(s.into_bytes(), "application/x-www-form-urlencoded"))
  }
  pub fn form_pairs<I: IntoIterator<Item = (K, V)>, K: AsRef<str>, V: AsRef<str>>(pairs: I) -> Self {
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in pairs {
      ser.append_pair(k.as_ref(), v.as_ref());
    }
    Self::from_vec_with_ct(ser.finish().into_bytes(), "application/x-www-form-urlencoded")
  }
  pub fn as_bytes(&self) -> Option<&[u8]> {
    match self {
      Self::Empty => Some(&[]),
      Self::Bytes { data, .. } => Some(data.as_ref()),
      #[cfg(not(target_arch = "wasm32"))]
      Self::NativeBytes { data, .. } => Some(data.as_ref()),
      Self::Stream { .. } => None,
    }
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
      #[cfg(not(target_arch = "wasm32"))]
      Self::NativeBytes { content_type, .. } => content_type.as_deref(),
    }
  }
  pub fn content_length(&self) -> Option<u64> {
    match self {
      Self::Empty => Some(0),
      Self::Bytes { data, .. } => Some(data.len() as u64),
      #[cfg(not(target_arch = "wasm32"))]
      Self::NativeBytes { data, .. } => Some(data.len() as u64),
      Self::Stream { content_length, .. } => *content_length,
    }
  }
  pub fn stream<S: Stream<Item = Result<Bytes, HttpError>> + Send + 'static>(s: S, content_type: Option<String>) -> Self {
    Self::stream_with_length(s, content_type, None)
  }
  pub fn stream_with_length<S: Stream<Item = Result<Bytes, HttpError>> + Send + 'static>(s: S, content_type: Option<String>, content_length: Option<u64>) -> Self {
    Self::Stream { stream: Arc::new(Mutex::new(Some(Box::pin(s)))), content_type, content_length }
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
struct ResponseBodyState {
  slot: Mutex<Option<BodyInner>>,
  cancelled: AtomicBool,
}

#[derive(Clone)]
pub struct ResponseBody {
  state: Arc<ResponseBodyState>,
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
    Self { state: Arc::new(ResponseBodyState { slot: Mutex::new(Some(inner)), cancelled: AtomicBool::new(false) }), max_body_bytes: None, declared_len: None }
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
  pub fn cancel(&self) {
    self.state.cancelled.store(true, Ordering::Release);
    let dropped = self.state.slot.lock().ok().and_then(|mut s| s.take());
    drop(dropped);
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
    if self.state.cancelled.load(Ordering::Acquire) {
      return Box::pin(stream::empty());
    }
    if let Err(err) = self.check_declared_len() {
      return Box::pin(stream::once(async move { Err(err) }));
    }
    let max = self.max_body_bytes;
    let inner = self.state.slot.lock().ok().and_then(|mut s| s.take());
    match inner {
      None | Some(BodyInner::Empty) => Box::pin(stream::empty()),
      Some(BodyInner::ReadyStream(s)) => s,
      Some(BodyInner::Buffered(c)) => {
        let state = Arc::clone(&self.state);
        Box::pin(stream::once(async move {
          if max.is_some_and(|m| c.len() > m) {
            state.cancelled.store(true, Ordering::Release);
            Err(HttpError::decode_error("response body exceeded max_body_bytes"))
          } else {
            Ok(c)
          }
        }))
      }
      Some(BodyInner::Stream(inner)) => {
        let state = Arc::clone(&self.state);
        Box::pin(stream::unfold(Some((inner, state, 0usize)), move |st| async move {
          let (mut s, state, mut seen) = st?;
          if state.cancelled.load(Ordering::Acquire) {
            return None;
          }
          match s.next().await? {
            Ok(chunk) => {
              seen = seen.saturating_add(chunk.len());
              if max.is_some_and(|m| seen > m) {
                state.cancelled.store(true, Ordering::Release);
                drop(s);
                Some((Err(HttpError::decode_error("response body exceeded max_body_bytes")), None))
              } else {
                Some((Ok(chunk), Some((s, state, seen))))
              }
            }
            Err(e) => {
              state.cancelled.store(true, Ordering::Release);
              drop(s);
              Some((Err(e), None))
            }
          }
        }))
      }
    }
  }
  pub async fn chunk(&mut self) -> Result<Option<Bytes>, HttpError> {
    self.check_declared_len()?;
    if self.state.cancelled.load(Ordering::Acquire) {
      return Ok(None);
    }
    let mut stream = self.into_stream();
    match stream.next().await {
      Some(Ok(chunk)) => {
        if !self.state.cancelled.load(Ordering::Acquire)
          && let Ok(mut s) = self.state.slot.lock()
          && !self.state.cancelled.load(Ordering::Acquire)
        {
          *s = Some(BodyInner::ReadyStream(stream));
        }
        Ok(Some(chunk))
      }
      Some(Err(e)) => Err(e),
      None => Ok(None),
    }
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn wrap_deadline(&self, dl: tokio::time::Instant, ms: u64, method: String, url: String) {
    if let Ok(mut slot) = self.state.slot.lock() {
      let (s, ready) = match slot.take() {
        Some(BodyInner::Stream(s)) => (s, false),
        Some(BodyInner::ReadyStream(s)) => (s, true),
        other => {
          *slot = other;
          return;
        }
      };
      let sleep = Box::pin(tokio::time::sleep_until(dl));
      let timed: BoxByteStream = Box::pin(stream::unfold(Some((s, sleep, method, url)), move |state| async move {
        let (mut s, mut sleep, m, u) = state?;
        let next = s.next();
        futures_util::pin_mut!(next);
        match futures_util::future::select(next, sleep.as_mut()).await {
          futures_util::future::Either::Left((Some(item), _)) => Some((item, Some((s, sleep, m, u)))),
          futures_util::future::Either::Left((None, _)) => None,
          futures_util::future::Either::Right(_) => {
            drop(s);
            Some((Err(HttpError::timeout(&m, &u, ms)), None))
          }
        }
      }));
      *slot = Some(if ready { BodyInner::ReadyStream(timed) } else { BodyInner::Stream(timed) });
    }
  }
  pub async fn bytes(&self) -> Result<Bytes, HttpError> {
    self.check_declared_len()?;
    if let Ok(mut slot) = self.state.slot.lock() {
      match slot.take() {
        None | Some(BodyInner::Empty) => return Ok(Bytes::new()),
        Some(BodyInner::Buffered(c)) => {
          return if self.max_body_bytes.is_some_and(|m| c.len() > m) { Err(HttpError::decode_error("response body exceeded max_body_bytes")) } else { Ok(c) };
        }
        other => *slot = other,
      }
    }
    let mut s = self.into_stream();
    let Some(first) = s.next().await.transpose()? else { return Ok(Bytes::new()) };
    let Some(second) = s.next().await.transpose()? else { return Ok(first) };
    let cap =
      self.declared_len.and_then(|d| usize::try_from(d).ok()).map(|d| d.min(self.max_body_bytes.unwrap_or(usize::MAX)).min(4 * 1024 * 1024)).unwrap_or(0).max(first.len().saturating_add(second.len()));
    let mut buf = bytes::BytesMut::with_capacity(cap);
    buf.extend_from_slice(&first);
    buf.extend_from_slice(&second);
    while let Some(c) = s.next().await {
      buf.extend_from_slice(&c?);
    }
    Ok(buf.freeze())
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
macro_rules! status_preds {
  ($($f:ident => $lo:literal .. $hi:literal),*) => { $(pub fn $f(&self) -> bool { ($lo..$hi).contains(&self.status) })* };
}
impl HttpResponse {
  fwd_methods! {
    fn with_body(status: u16, status_text: impl Into<String>, body: ResponseBody) -> Self { Self { status, status_text: status_text.into(), headers: HttpHeaders::new(), url: String::new(), body, meta: None } }
    pub fn new(s: u16, t: impl Into<String>, b: impl Into<Bytes>) -> Self { Self::with_body(s, t, ResponseBody::from_bytes(b)) }
    pub fn empty(s: u16, t: impl Into<String>) -> Self { Self::with_body(s, t, ResponseBody::empty()) }
    pub fn streaming<S: Stream<Item = Result<Bytes, HttpError>> + Send + 'static>(s: u16, t: impl Into<String>, st: S) -> Self { Self::with_body(s, t, ResponseBody::from_stream(st)) }
    pub fn with_max_body_bytes(mut self, m: Option<usize>) -> Self { self.body.set_max_body_bytes(m); self }
    pub fn with_header(mut self, k: impl AsRef<str>, v: impl Into<String>) -> Self { self.headers.append(k, v); self }
    pub fn with_url(mut self, u: impl Into<String>) -> Self { self.url = u.into(); self }
    pub fn with_meta(mut self, m: HttpRequestMeta) -> Self { self.meta = Some(m); self }
    pub fn with_headers(mut self, h: HttpHeaders) -> Self { self.headers = h; self }
    pub fn content_length(&self) -> Option<u64> { self.body.content_length() }
    pub fn stream(&self) -> BoxByteStream { self.body.into_stream() }
    pub fn cancel(&self) { self.body.cancel() }
    pub async fn chunk(&mut self) -> Result<Option<Bytes>, HttpError> { self.body.chunk().await }
    pub async fn bytes(&self) -> Result<Bytes, HttpError> { self.body.bytes().await }
    pub async fn json<T: DeserializeOwned>(&self) -> Result<T, HttpError> { decode_json_bytes(&self.bytes().await?) }
    pub async fn postcard<T: DeserializeOwned>(&self) -> Result<T, HttpError> { from_postcard_bytes(&self.bytes().await?) }
  }
  status_preds!(is_informational => 100..200, is_success => 200..300, is_redirection => 300..400, is_client_error => 400..500, is_server_error => 500..600);
  fn status_error_parts(&self) -> (&str, &str, u16, &str) {
    (self.meta.as_ref().map_or("GET", |x| x.method.as_str()), self.meta.as_ref().map_or(self.url.as_str(), |x| x.url.as_str()), self.status, &self.status_text)
  }
  pub fn error_for_status(self) -> Result<Self, HttpError> {
    if self.is_success() {
      return Ok(self);
    }
    let (m, u, st, txt) = self.status_error_parts();
    let (m, u, txt) = (m.to_owned(), u.to_owned(), txt.to_owned());
    Err(HttpError::status_error(m, &u, st, &txt, Some(self)))
  }
  pub fn error_for_status_ref(&self) -> Result<&Self, HttpError> {
    if self.is_success() {
      return Ok(self);
    }
    let (m, u, st, txt) = self.status_error_parts();
    Err(HttpError::status_error(m, u, st, txt, None))
  }
  pub async fn text(&self) -> Result<String, HttpError> {
    let b = self.bytes().await?;
    match String::from_utf8(b.into()) {
      Ok(s) => Ok(s),
      Err(e) => Ok(String::from_utf8_lossy(e.as_bytes()).into_owned()),
    }
  }
  pub async fn json_bytes(&self) -> Result<Bytes, HttpError> {
    let b = self.bytes().await?;
    let _: serde::de::IgnoredAny = decode_json_bytes(&b)?;
    Ok(b)
  }
}

#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
pub mod codec {
  use crate::{CompressionEncoding, HttpError, HttpResponse, ResponseBody};
  use bytes::Bytes;
  use futures_util::stream::{self, Stream, StreamExt};
  use std::io::{self, Write};
  use std::pin::Pin;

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

  enum StreamDecoder {
    Gz(flate2::write::GzDecoder<LimWriter>),
    DeflateInit(Option<u8>),
    Zlib(flate2::write::ZlibDecoder<LimWriter>),
    Raw(flate2::write::DeflateDecoder<LimWriter>),
    Br(Box<brotli::DecompressorWriter<LimWriter>>),
  }
  impl StreamDecoder {
    fn new(enc: CompressionEncoding) -> Self {
      match enc {
        CompressionEncoding::Gzip => Self::Gz(flate2::write::GzDecoder::new(LimWriter::default())),
        CompressionEncoding::Deflate => Self::DeflateInit(None),
        CompressionEncoding::Br => Self::Br(Box::new(brotli::DecompressorWriter::new(LimWriter::default(), 4096))),
      }
    }
    fn map_fin(e: io::Error, b: Budget) -> HttpError {
      if e.kind() == io::ErrorKind::Other && !b.1.is_empty() && e.to_string() == b.1 { HttpError::decode_error(b.1) } else { HttpError::decode_error(format!("decompress: {e}")) }
    }
    fn wf_pair<W: Write>(w: &mut W, first: Option<u8>, input: &[u8], b: Budget, inner: fn(&mut W) -> &mut LimWriter, flush: bool) -> Result<Vec<u8>, HttpError> {
      inner(w).set(b);
      let mut res = first.map_or(Ok(()), |byte| w.write_all(&[byte]));
      if res.is_ok() {
        res = if flush { w.write_all(input).and_then(|()| w.flush()) } else { w.write_all(input) };
      }
      if let Err(e) = res {
        return Err(inner(w).map_err(e));
      }
      Ok(std::mem::take(&mut inner(w).buf))
    }
    fn push(&mut self, mut input: &[u8], b: Budget, flush: bool) -> Result<Vec<u8>, HttpError> {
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
          if flush {
            d.flush().map_err(|e| d.get_ref().map_err(e))?;
          }
          Ok(std::mem::take(&mut d.get_mut().buf))
        }
        Self::DeflateInit(first) => {
          if first.is_none() && input.len() == 1 {
            *first = Some(input[0]);
            return Ok(Vec::new());
          }
          let prev = *first;
          let mut z = flate2::write::ZlibDecoder::new(LimWriter::default());
          if let Ok(out) = Self::wf_pair(&mut z, prev, input, b, flate2::write::ZlibDecoder::get_mut, flush) {
            *self = Self::Zlib(z);
            return Ok(out);
          }
          if let Some(reason) = z.get_ref().exceeded {
            return Err(HttpError::decode_error(reason));
          }
          let mut r = flate2::write::DeflateDecoder::new(LimWriter::default());
          let out = Self::wf_pair(&mut r, prev, input, b, flate2::write::DeflateDecoder::get_mut, flush)?;
          *self = Self::Raw(r);
          Ok(out)
        }
        Self::Zlib(d) => Self::wf_pair(d, None, input, b, flate2::write::ZlibDecoder::get_mut, flush),
        Self::Raw(d) => Self::wf_pair(d, None, input, b, flate2::write::DeflateDecoder::get_mut, flush),
        Self::Br(d) => Self::wf_pair(d.as_mut(), None, input, b, brotli::DecompressorWriter::get_mut, flush),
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
        Self::DeflateInit(None) => Ok(Vec::new()),
        Self::DeflateInit(Some(byte)) => {
          let mut z = flate2::write::ZlibDecoder::new(LimWriter::default());
          if Self::wf_pair(&mut z, Some(byte), &[], b, flate2::write::ZlibDecoder::get_mut, false).is_ok()
            && let Ok(w) = z.finish()
          {
            return Ok(w.buf);
          }
          let mut r = flate2::write::DeflateDecoder::new(LimWriter::default());
          Self::wf_pair(&mut r, Some(byte), &[], b, flate2::write::DeflateDecoder::get_mut, false)?;
          fin!(r)
        }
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

  fn append_fin(mut out: Vec<u8>, fin: Vec<u8>) -> Vec<u8> {
    if out.is_empty() {
      return fin;
    }
    out.extend_from_slice(&fin);
    out
  }
  fn push_and_finish(mut dec: StreamDecoder, inp: &[u8], b: Budget) -> Result<Vec<u8>, HttpError> {
    let out = if inp.is_empty() { Vec::new() } else { dec.push(inp, b, false)? };
    let fin = dec.finish(b.consume(out.len())?)?;
    Ok(append_fin(out, fin))
  }

  pub fn decompress_bytes(enc: CompressionEncoding, data: &[u8], max_body: Option<usize>, max_ratio: Option<usize>) -> Result<Vec<u8>, HttpError> {
    if data.is_empty() {
      return Ok(Vec::new());
    }
    if max_body.is_some_and(|m| data.len() > m) {
      return Err(HttpError::decode_error("compressed body exceeded max_body_bytes"));
    }
    let b = Budget::compute(max_body, max_ratio, data.len(), 0)?;
    let mut dec = StreamDecoder::new(enc);
    if let StreamDecoder::Gz(ref mut d) = dec {
      d.get_mut().buf.reserve(data.len().min(max_body.unwrap_or(usize::MAX)));
    }
    let out = push_and_finish(dec, data, b)?;
    Budget::compute(max_body, max_ratio, data.len(), out.len())?;
    Ok(out)
  }

  const DECOMPRESS_OFFLOAD_THRESHOLD: usize = 8 * 1024;

  async fn run_layers(layers: Vec<StreamDecoder>, chunk: Bytes, b: Budget, eof: bool, offload: bool) -> Result<(Vec<StreamDecoder>, Vec<u8>), HttpError> {
    maybe_offload(offload, move || {
      if eof {
        let r = layers.into_iter().enumerate().try_fold(Vec::new(), |acc, (i, dec)| push_and_finish(dec, if i == 0 { chunk.as_ref() } else { acc.as_slice() }, b));
        (Vec::new(), r)
      } else {
        let mut ls = layers;
        let r = ls.iter_mut().enumerate().try_fold(Vec::new(), |acc, (i, dec)| dec.push(if i == 0 { chunk.as_ref() } else { acc.as_slice() }, b, true));
        (ls, r)
      }
    })
    .await
    .map_err(|e| HttpError::decode_error(format!("decompress task failed: {e}")))
    .and_then(|(ls, r)| r.map(|out| (ls, out)))
  }

  macro_rules! try_unfold {
    ($expr:expr) => {
      match $expr {
        Ok(v) => v,
        Err(e) => return Some((Err(e), None)),
      }
    };
  }

  pub(super) fn wrap_response(mut resp: HttpResponse, encs: &[CompressionEncoding], max_body: Option<usize>, max_ratio: Option<usize>) -> Result<HttpResponse, HttpError> {
    if encs.len() > 4 {
      return Err(HttpError::decode_error("too many stacked content-encoding layers"));
    }
    let raw = resp.body.into_stream();
    let layers: Vec<StreamDecoder> = encs.iter().rev().copied().map(StreamDecoder::new).collect();
    let decoded = stream::unfold(Some((raw, layers, 0usize, 0usize)), move |state| async move {
      let (mut raw, mut layers, mut comp_in, mut dec_out) = state?;
      loop {
        let (chunk, eof) = match raw.next().await {
          Some(Ok(c)) if c.is_empty() => continue,
          Some(Ok(c)) => {
            comp_in = comp_in.saturating_add(c.len());
            if max_body.is_some_and(|m| comp_in > m) {
              return Some((Err(HttpError::decode_error("compressed body exceeded max_body_bytes")), None));
            }
            (c, false)
          }
          Some(Err(e)) => return Some((Err(e), None)),
          None => (Bytes::new(), true),
        };
        if eof && comp_in == 0 {
          return None;
        }
        let b = try_unfold!(Budget::compute(max_body, max_ratio, comp_in, dec_out));
        let offload = chunk.len() >= DECOMPRESS_OFFLOAD_THRESHOLD || (eof && comp_in >= DECOMPRESS_OFFLOAD_THRESHOLD);
        let (next_ls, cur) = try_unfold!(run_layers(layers, chunk, b, eof, offload).await);
        layers = next_ls;
        if cur.is_empty() {
          if eof {
            return None;
          }
          continue;
        }
        dec_out = dec_out.saturating_add(cur.len());
        try_unfold!(Budget::compute(max_body, max_ratio, comp_in, dec_out));
        return Some((Ok(Bytes::from(cur)), (!eof).then_some((raw, layers, comp_in, dec_out))));
      }
    });
    resp.headers.remove_discard("content-encoding");
    resp.headers.remove_discard("content-length");
    resp.body = ResponseBody::from_stream(decoded).with_max_body_bytes(max_body);
    Ok(resp)
  }

  enum StreamEncoder {
    Gzip(flate2::write::GzEncoder<super::NativeBytesWriter>),
    Deflate(flate2::write::ZlibEncoder<super::NativeBytesWriter>),
    Br(Box<brotli::CompressorWriter<super::NativeBytesWriter>>),
  }
  macro_rules! enc_map {
    ($self:expr, $x:ident => $body:expr) => {
      match $self {
        Self::Gzip($x) => $body,
        Self::Deflate($x) => $body,
        Self::Br($x) => $body,
      }
    };
  }
  impl StreamEncoder {
    fn new(enc: CompressionEncoding) -> Self {
      match enc {
        CompressionEncoding::Gzip => Self::Gzip(flate2::write::GzEncoder::new(super::NativeBytesWriter::default(), Default::default())),
        CompressionEncoding::Deflate => Self::Deflate(flate2::write::ZlibEncoder::new(super::NativeBytesWriter::default(), Default::default())),
        CompressionEncoding::Br => Self::Br(Box::new(brotli::CompressorWriter::new(super::NativeBytesWriter::default(), 4096, 4, 18))),
      }
    }
    fn write_all(&mut self, d: &[u8]) -> io::Result<()> {
      enc_map!(self, x => x.write_all(d))
    }
    fn push(&mut self, d: &[u8]) -> io::Result<ntex::util::Bytes> {
      self.write_all(d)?;
      Ok(enc_map!(self, x => x.get_mut().0.take()))
    }
    fn finish(self) -> io::Result<ntex::util::Bytes> {
      match self {
        Self::Gzip(x) => x.finish().map(|w| w.0.freeze()),
        Self::Deflate(x) => x.finish().map(|w| w.0.freeze()),
        Self::Br(x) => Ok(x.into_inner().0.freeze()),
      }
    }
  }

  async fn maybe_offload<T: Send + 'static>(offload: bool, f: impl FnOnce() -> T + Send + 'static) -> io::Result<T> {
    if offload && let Ok(handle) = tokio::runtime::Handle::try_current() {
      return handle.spawn_blocking(f).await.map_err(io::Error::other);
    }
    Ok(f())
  }

  pub fn compress_bytes_native(enc: CompressionEncoding, input: &[u8]) -> io::Result<ntex::util::Bytes> {
    let mut e = StreamEncoder::new(enc);
    if !input.is_empty() {
      e.write_all(input)?;
    }
    e.finish()
  }

  pub fn compress_bytes(enc: CompressionEncoding, input: &[u8]) -> io::Result<Vec<u8>> {
    compress_bytes_native(enc, input).map(|b| b.to_vec())
  }

  pub async fn compress_bytes_native_async<B: AsRef<[u8]> + Send + 'static>(enc: CompressionEncoding, input: B, offload_threshold: usize) -> io::Result<ntex::util::Bytes> {
    maybe_offload(input.as_ref().len() >= offload_threshold, move || compress_bytes_native(enc, input.as_ref())).await?
  }

  pub async fn compress_bytes_async(enc: CompressionEncoding, input: Bytes, offload_threshold: usize) -> io::Result<Bytes> {
    compress_bytes_native_async(enc, input, offload_threshold).await.map(super::native_to_bytes)
  }

  fn compress_batch(enc: CompressionEncoding, state: Option<StreamEncoder>, buf: &[u8], finish: bool) -> (Option<StreamEncoder>, io::Result<ntex::util::Bytes>) {
    let mut e = state.unwrap_or_else(|| StreamEncoder::new(enc));
    if finish {
      let res = if !buf.is_empty() { e.write_all(buf).and_then(|()| e.finish()) } else { e.finish() };
      return (None, res);
    }
    if buf.is_empty() {
      return (Some(e), Ok(ntex::util::Bytes::new()));
    }
    match e.push(buf) {
      Ok(v) => (Some(e), Ok(v)),
      Err(err) => (None, Err(err)),
    }
  }

  pub fn compress_stream_native<B, E, S>(enc: CompressionEncoding, inp: S, offload_threshold: usize, map_err: fn(io::Error) -> E) -> Pin<Box<dyn Stream<Item = Result<ntex::util::Bytes, E>> + Send>>
  where
    B: AsRef<[u8]> + Default + Send + 'static,
    E: Send + 'static,
    S: Stream<Item = Result<B, E>> + Send + Unpin + 'static,
  {
    Box::pin(stream::unfold(Some((inp, None::<StreamEncoder>, 0usize)), move |st| async move {
      let (mut inp, mut enc_state, mut total_in) = st?;
      loop {
        let mut buf = Vec::new();
        let mut eof = false;
        match inp.next().await {
          Some(Ok(c)) if c.as_ref().is_empty() => continue,
          Some(Ok(c)) => {
            buf.extend_from_slice(c.as_ref());
            while buf.len() < offload_threshold {
              match futures_util::FutureExt::now_or_never(inp.next()) {
                Some(Some(Ok(m))) => buf.extend_from_slice(m.as_ref()),
                Some(Some(Err(e))) => return Some((Err(e), None)),
                Some(None) => {
                  eof = true;
                  break;
                }
                None => break,
              }
            }
            total_in = total_in.saturating_add(buf.len());
          }
          Some(Err(e)) => return Some((Err(e), None)),
          None => eof = true,
        }
        let offload = buf.len() >= offload_threshold || (eof && total_in >= offload_threshold);
        let (next_state, res) = try_unfold!(maybe_offload(offload, move || compress_batch(enc, enc_state, &buf, eof)).await.map_err(map_err));
        enc_state = next_state;
        match res {
          Ok(v) if eof => return (!v.is_empty()).then(|| (Ok(v), None)),
          Ok(v) if !v.is_empty() => return Some((Ok(v), Some((inp, enc_state, total_in)))),
          Ok(_) => {}
          Err(err) => return Some((Err(map_err(err)), None)),
        }
      }
    }))
  }

  pub fn compress_stream<E, S>(enc: CompressionEncoding, inp: S, offload_threshold: usize, map_err: fn(io::Error) -> E) -> Pin<Box<dyn Stream<Item = Result<Bytes, E>> + Send>>
  where
    E: Send + 'static,
    S: Stream<Item = Result<Bytes, E>> + Send + Unpin + 'static,
  {
    Box::pin(compress_stream_native(enc, inp, offload_threshold, map_err).map(|r| r.map(super::native_to_bytes)))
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
    if matches!(resp.status, 100..=199 | 204 | 304)
      || resp.meta.as_ref().is_some_and(|m| m.method.eq_ignore_ascii_case("HEAD"))
      || (resp.headers.get("content-length").is_some_and(|v| v.trim() == "0") && !resp.headers.contains("transfer-encoding"))
    {
      return Ok(resp);
    }
    let Some(ce) = resp.headers.get_ntex_joined(&ntex::http::header::CONTENT_ENCODING) else { return Ok(resp) };
    let mut encs = [CompressionEncoding::Gzip; 4];
    let mut enc_len = 0usize;
    for tok in ce.split(',').map(str::trim).filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("identity")) {
      let Some(enc) = CompressionEncoding::parse(tok) else { return Ok(resp) };
      if enc_len < encs.len() {
        encs[enc_len] = enc;
      }
      enc_len += 1;
    }
    if enc_len == 0 {
      return Ok(resp);
    }
    if enc_len > encs.len() {
      resp.cancel();
      return Err(HttpError::decode_error("too many stacked content-encoding layers"));
    }
    #[cfg(not(feature = "compression"))]
    {
      let _ = (max_body, max_ratio);
      let ce_owned = ce.into_owned();
      resp.cancel();
      Err(HttpError::decode_error(format!("compressed response ('{ce_owned}') requires the `compression` feature")))
    }
    #[cfg(feature = "compression")]
    {
      drop(ce);
      codec::wrap_response(resp, &encs[..enc_len], max_body, max_ratio)
    }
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

pub fn default_transport() -> Arc<dyn HttpTransport> {
  #[cfg(not(target_arch = "wasm32"))]
  return Arc::new(NtexHttpTransport::new());
  #[cfg(target_arch = "wasm32")]
  return Arc::new(WasmStubTransport);
}

fn check_redirect_scheme(method: &str, from_url: &str, next_url: &Url) -> Result<(), HttpError> {
  if matches!(next_url.scheme(), "http" | "https") { Ok(()) } else { Err(HttpError::redirect_error(method, from_url, format!("disallowed redirect scheme: {}", next_url.scheme()))) }
}

struct EffectiveRequest<'a> {
  config: Cow<'a, HttpConfig>,
  base_url: Option<Cow<'a, Url>>,
  headers: HttpHeaders,
  auto_dec: bool,
  retry_policy: Option<Arc<ResolvedRetryPolicy>>,
  tls: Option<Arc<HttpTlsConfig>>,
  proxy: Option<Arc<CompiledProxy>>,
}

struct CompiledConfig {
  config: HttpConfig,
  parsed_base_url: Option<Url>,
  headers: HttpHeaders,
  headers_auto_dec: HttpHeaders,
  auto_dec: bool,
  retry_policy: Option<Arc<ResolvedRetryPolicy>>,
  tls: Option<Arc<HttpTlsConfig>>,
  proxy: Option<Arc<CompiledProxy>>,
}
impl CompiledConfig {
  fn compile_raw(config: HttpConfig) -> Result<Self, ConfigValidationError> {
    let (parsed_base_url, proxy) = validate_http_config_non_tls(&config)?;
    if let Some(t) = config.tls.as_ref() {
      validate_tls(t)?;
    }
    let mut headers = HttpHeaders::new();
    config.headers.apply_to(&mut headers);
    let auto_dec = config.effective_auto_decompress() && !headers.contains("accept-encoding") && !headers.contains("range");
    let headers_auto_dec = if auto_dec {
      let mut h = headers.clone();
      h.set_str("accept-encoding", AUTO_ACCEPT_ENCODING);
      h
    } else {
      headers.clone()
    };
    let retry_policy = config.retry.as_ref().filter(|r| r.max_retries.unwrap_or(0) > 0).map(|r| Arc::new(resolve_retry_policy(r)));
    let tls = config.tls.clone().map(Arc::new);
    Ok(Self { config, parsed_base_url, headers, headers_auto_dec, auto_dec, retry_policy, tls, proxy })
  }
  fn compile(config: HttpConfig) -> Result<Arc<Self>, ConfigValidationError> {
    Self::compile_raw(config).map(Arc::new)
  }
}

struct HttpShared {
  transport: Arc<dyn HttpTransport>,
}
#[derive(Clone)]
pub struct Http {
  ctx: Context,
  config: HttpConfig,
  compiled: Result<Arc<CompiledConfig>, ConfigValidationError>,
  shared: Arc<HttpShared>,
}
impl fmt::Debug for Http {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Http").field("config", &self.config).finish()
  }
}
impl cordis_core::Service for Http {
  const NAME: &'static str = "std:http";
  type Metadata = HttpConfig;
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

struct HopCtx {
  proxy: Option<Arc<CompiledProxy>>,
  on_redirect: Option<RedirectHook>,
  policy: HopPolicy,
}

macro_rules! http_verbs {
  ($($f:ident => $m:literal),*) => { $(pub fn $f(&self, url: impl Into<String>) -> RequestBuilder<'_> { self.request_builder($m, url) })* };
}
impl Http {
  pub fn register(ctx: &Context, config: HttpConfig) -> Result<Self, CoreError> {
    Self::register_with_transport(ctx, config, default_transport())
  }
  pub fn register_with_transport(ctx: &Context, config: HttpConfig, transport: Arc<dyn HttpTransport>) -> Result<Self, CoreError> {
    Self::register_inner(ctx, config, transport)
  }
  pub fn config(&self) -> &HttpConfig {
    &self.config
  }
  fn compile_with(ctx: Context, config: HttpConfig, shared: Arc<HttpShared>) -> Self {
    let mut out = Self { ctx, config, compiled: Err(ConfigValidationError { path: String::new(), message: String::new() }), shared };
    out.compiled = CompiledConfig::compile(cordis_core::Service::resolve_intercept(&out, &out.ctx));
    out
  }
  pub fn for_context(&self, ctx: &Context) -> Self {
    Self::compile_with(ctx.use_site(), self.config.clone(), Arc::clone(&self.shared))
  }
  fn register_inner(ctx: &Context, config: HttpConfig, transport: Arc<dyn HttpTransport>) -> Result<Self, CoreError> {
    let shared = Arc::new(HttpShared { transport: Arc::clone(&transport) });
    let svc = Self::compile_with(ctx.use_site(), config, shared);
    if let Err(e) = &svc.compiled {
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
    match ov {
      Some(o) => merged.merge(o),
      None => merged,
    }
  }
  pub fn request_builder(&self, method: impl Into<String>, url: impl Into<String>) -> RequestBuilder<'_> {
    RequestBuilder { http: self, method: normalize_method(method.into()), url: url.into(), req: RequestConfig::default(), build_err: None }
  }
  fn resolve_request_effective<'a>(&'a self, ov: HttpConfig) -> Result<EffectiveRequest<'a>, HttpError> {
    let from_compiled = |c: CompiledConfig| EffectiveRequest {
      config: Cow::Owned(c.config),
      base_url: c.parsed_base_url.map(Cow::Owned),
      headers: c.headers_auto_dec,
      auto_dec: c.auto_dec,
      retry_policy: c.retry_policy,
      tls: c.tls,
      proxy: c.proxy,
    };
    match &self.compiled {
      Ok(base) if ov.is_empty() => Ok(EffectiveRequest {
        config: Cow::Borrowed(&base.config),
        base_url: base.parsed_base_url.as_ref().map(Cow::Borrowed),
        headers: base.headers_auto_dec.clone(),
        auto_dec: base.auto_dec,
        retry_policy: base.retry_policy.clone(),
        tls: base.tls.clone(),
        proxy: base.proxy.clone(),
      }),
      Ok(base) => {
        let (ov_base, ov_proxy) = validate_http_config_non_tls(&ov).map_err(|e| HttpError::config_error(e.to_string()))?;
        let (has_retry, has_proxy, has_hdrs, has_ad) = (ov.retry.is_some(), ov.proxy.is_some(), !ov.headers.is_empty(), ov.auto_decompress.is_some());
        let tls = match ov.tls.clone() {
          Some(t) => {
            validate_tls(&t).map_err(|e| HttpError::config_error(e.to_string()))?;
            Some(Arc::new(t))
          }
          None => base.tls.clone(),
        };
        let merged = base.config.merge(&ov);
        if base.config.retry.is_some()
          && has_retry
          && let Some(r) = merged.retry.as_ref()
        {
          validate_retry_config(r).map_err(|e| HttpError::config_error(e.to_string()))?;
        }
        let retry_policy = if has_retry { merged.retry.as_ref().filter(|r| r.max_retries.unwrap_or(0) > 0).map(|r| Arc::new(resolve_retry_policy(r))) } else { base.retry_policy.clone() };
        let (headers, auto_dec) = if !has_hdrs && !has_ad {
          (base.headers_auto_dec.clone(), base.auto_dec)
        } else {
          let mut h = base.headers.clone();
          ov.headers.apply_to(&mut h);
          let ad = merged.effective_auto_decompress() && !h.contains("accept-encoding") && !h.contains("range");
          if ad {
            h.set_str("accept-encoding", AUTO_ACCEPT_ENCODING);
          }
          (h, ad)
        };
        Ok(EffectiveRequest {
          config: Cow::Owned(merged),
          base_url: ov_base.map(Cow::Owned).or_else(|| base.parsed_base_url.as_ref().map(Cow::Borrowed)),
          headers,
          auto_dec,
          retry_policy,
          tls,
          proxy: if has_proxy { ov_proxy } else { base.proxy.clone() },
        })
      }
      Err(err) if ov.is_empty() => Err(HttpError::config_error(err.to_string())),
      Err(_) => CompiledConfig::compile_raw(cordis_core::Service::resolve_intercept(self, &self.ctx).merge(&ov)).map(from_compiled).map_err(|e| HttpError::config_error(e.to_string())),
    }
  }
  pub async fn request(&self, url: &str, mut req_cfg: RequestConfig) -> Result<HttpResponse, HttpError> {
    let method = match req_cfg.method.take() {
      Some(m) => normalize_method(m),
      None => "GET".to_owned(),
    };
    let mut body = std::mem::take(&mut req_cfg.body);
    if req_cfg.config.redirect.is_none() && req_cfg.redirect != RedirectMode::Follow {
      req_cfg.config.redirect = Some(req_cfg.redirect);
    }
    if req_cfg.block_private_ips && req_cfg.config.block_private_ips.is_none() {
      req_cfg.config.block_private_ips = Some(true);
    }
    if req_cfg.allow_loopback && req_cfg.config.allow_loopback.is_none() {
      req_cfg.config.allow_loopback = Some(true);
    }
    let EffectiveRequest { config: eff, base_url, headers: mut base_headers, auto_dec, retry_policy, tls, proxy } = self.resolve_request_effective(req_cfg.config)?;
    let target = resolve_url_with_base(url, base_url.as_deref(), &req_cfg.params)?;
    check_abort(req_cfg.signal.as_ref(), &method, target.as_str())?;
    if let Some(ct) = body.default_content_type()
      && !base_headers.contains("content-type")
    {
      base_headers.set_str("content-type", ct);
    }
    if let RequestBody::Stream { content_length: Some(len), .. } = &body
      && !base_headers.contains("content-length")
      && !base_headers.contains("transfer-encoding")
    {
      base_headers.set("content-length", len.to_string());
    }
    let policy = HopPolicy {
      redirect_mode: eff.redirect.unwrap_or(RedirectMode::Follow),
      max_redirects: eff.max_redirects.unwrap_or(DEFAULT_MAX_REDIRECTS),
      max_body: eff.effective_max_body_bytes(),
      max_ratio: eff.effective_max_decompression_ratio(),
      auto_dec,
    };
    let max_retries = retry_policy.as_ref().filter(|p| p.allows_method(&method) && body.is_replayable()).map_or(0, |p| p.max_retries);
    let active_sig: Option<&AbortSignal> = req_cfg.signal.as_ref();
    #[cfg(not(target_arch = "wasm32"))]
    let deadline = eff.timeout.filter(|&ms| ms > 0).map(|ms| (tokio::time::Instant::now() + Duration::from_millis(ms), ms));
    let mut base_init = Some(FetchInit {
      method: method.clone(),
      headers: base_headers,
      body: RequestBody::Empty,
      keep_alive: Some(eff.effective_keep_alive()),
      redirect: policy.redirect_mode,
      max_redirects: Some(policy.max_redirects),
      connect_timeout: eff.connect_timeout.or(eff.timeout),
      headers_timeout: eff.headers_timeout.or(eff.timeout),
      body_timeout: eff.body_timeout.or(eff.timeout),
      max_body_bytes: policy.max_body,
      signal: active_sig.cloned(),
      pinned_addrs: req_cfg.pinned_addrs.take(),
      block_private_ips: eff.block_private_ips.unwrap_or(false),
      allow_loopback: eff.allow_loopback.unwrap_or(false),
      tls,
      proxy: None,
    });
    let hop_ctx = Arc::new(HopCtx { proxy, on_redirect: req_cfg.on_redirect.take(), policy });
    let eff_ref = eff.as_ref();
    let run_attempts = async {
      let mut attempt = 0u32;
      loop {
        check_abort(active_sig, &method, target.as_str())?;
        let is_last = attempt >= max_retries;
        let attempt_body = if is_last { std::mem::take(&mut body) } else { body.try_clone_replayable().ok_or_else(|| HttpError::config_error("cannot replay non-buffered body on retry"))? };
        let mut init = if is_last { base_init.take() } else { base_init.clone() }.ok_or_else(|| HttpError::config_error("request state exhausted"))?;
        init.body = attempt_body;
        let res = self.fetch_single_attempt(&target, init, eff_ref, &hop_ctx).await;
        let Some(p) = retry_policy.as_ref().filter(|_| !is_last) else { return res };
        let wait = match &res {
          Ok(resp) if p.allows_status(resp.status) => {
            let ra = resp.headers.get("retry-after").and_then(parse_retry_after).map(|d| d.min(p.max_delay));
            resp.cancel();
            ra.unwrap_or_else(|| compute_backoff_delay(p, attempt))
          }
          Err(e) if e.is_retryable() => compute_backoff_delay(p, attempt),
          _ => return res,
        };
        check_abort(active_sig, &method, target.as_str())?;
        sleep_with_abort(wait, active_sig, &method, target.as_str()).await?;
        attempt += 1;
      }
    };
    #[cfg(not(target_arch = "wasm32"))]
    if let Some((dl, ms)) = deadline {
      let resp = tokio::time::timeout_at(dl, run_attempts).await.map_err(|_| HttpError::timeout(&method, target.as_str(), ms))??;
      resp.body.wrap_deadline(dl, ms, method, sanitize_parsed_url(&target));
      return Ok(resp);
    }
    run_attempts.await
  }
  async fn fetch_single_attempt(&self, initial_url: &Url, base_init: FetchInit, eff: &HttpConfig, hop_ctx: &Arc<HopCtx>) -> Result<HttpResponse, HttpError> {
    if !self.ctx.has_hooks_of::<HttpFetchEvent>() {
      return self.run_fetch_hops(initial_url.clone(), base_init, Arc::clone(hop_ctx)).await;
    }
    let payload = Arc::new(HttpFetchPayload { url: initial_url.clone(), init: Mutex::new(base_init), config: eff.clone() });
    let (p_in, http, ctx_c) = (Arc::clone(&payload), self.clone(), Arc::clone(hop_ctx));
    self
      .ctx
      .events()
      .cascade_async::<HttpFetchEvent, _>(payload, move || Box::pin(async move { Ok(http.run_fetch_hops(p_in.url.clone(), p_in.take_init(), ctx_c).await) }))
      .await
      .map_err(|e| HttpError::simple(HttpErrorCode::NetworkError, e.to_string()))?
  }
  async fn run_fetch_hops(&self, mut cur_url: Url, mut init: FetchInit, hop_ctx: Arc<HopCtx>) -> Result<HttpResponse, HttpError> {
    let p = hop_ctx.policy;
    let hop_sig = init.signal.take();
    let custom_proxy = init.proxy.take();
    let redirect_mode = init.redirect;
    let max_redirects = init.max_redirects.unwrap_or(p.max_redirects);
    let max_body = init.max_body_bytes;
    let mut hops = 0usize;
    loop {
      check_abort(hop_sig.as_ref(), &init.method, cur_url.as_str())?;
      let follow = redirect_mode == RedirectMode::Follow;
      let can_follow = follow && hops < max_redirects;
      let body_backup = if can_follow { init.body.try_clone_replayable() } else { None };
      if init.block_private_ips && !matches!(cur_url.scheme(), "http" | "https") {
        return Err(HttpError::config_error(format!("{SSRF_BLOCKED_PREFIX} disallowed scheme '{}'", cur_url.scheme())));
      }
      if !matches!(cur_url.scheme(), "http" | "https") {
        return Err(HttpError::config_error(format!("unsupported URL scheme '{}'", cur_url.scheme())));
      }
      let saved_method = if can_follow { String::new() } else { init.method.clone() };
      let mut hop_init = if can_follow { FetchInit { body: std::mem::take(&mut init.body), ..init.clone() } } else { std::mem::take(&mut init) };
      hop_init.signal = hop_sig.clone();
      hop_init.proxy = custom_proxy.clone().or_else(|| hop_ctx.proxy.as_deref().and_then(|pr| pr.resolve_for(&cur_url)));
      let resp = self.shared.transport.fetch(cur_url.clone(), hop_init).await?;
      if matches!(resp.status, 301 | 302 | 303 | 307 | 308) && resp.headers.contains("location") {
        if redirect_mode == RedirectMode::Error {
          let (st, loc) = (resp.status, sanitize_url(resp.headers.get("location").unwrap_or_default()));
          resp.cancel();
          return Err(HttpError::redirect_error(&saved_method, cur_url.as_str(), format!("redirect blocked (status {st}, location {loc})")));
        }
        if follow {
          let method_ref = if can_follow { init.method.as_str() } else { saved_method.as_str() };
          let rerr = |m: String| HttpError::redirect_error(method_ref, cur_url.as_str(), m);
          if hops >= max_redirects {
            resp.cancel();
            return Err(rerr(format!("exceeded maximum redirects ({max_redirects})")));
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
          let same_host = match (cur_url.host_str(), next_url.host_str()) {
            (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
            (None, None) => true,
            _ => false,
          };
          if !same_host || cur_url.port_or_known_default() != next_url.port_or_known_default() || !cur_url.scheme().eq_ignore_ascii_case(next_url.scheme()) {
            init.pinned_addrs = None;
            for h in ["authorization", "proxy-authorization", "cookie", "host"] {
              init.headers.remove_discard(h);
            }
          }
          if let Some(hook) = hop_ctx.on_redirect.as_ref() {
            match hook(RedirectHop { status: resp.status, hop: hops + 1, from: cur_url.clone(), to: next_url.clone() }).await {
              Ok(action) if action.pinned_addrs.is_some() => init.pinned_addrs = action.pinned_addrs,
              Ok(_) => {}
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
              init.headers.remove_discard(h);
            }
          } else {
            init.body = body_backup.ok_or_else(|| rerr("cannot replay streaming body across redirect".into()))?;
          }
          (cur_url, hops) = (next_url, hops + 1);
          continue;
        }
      }
      let mut resp = resp.with_meta(HttpRequestMeta { method: if can_follow { init.method } else { saved_method }, url: sanitize_parsed_url(&cur_url) });
      resp.body.set_max_body_bytes(max_body);
      return if p.auto_dec { maybe_decompress_response(resp, max_body, p.max_ratio) } else { Ok(resp) };
    }
  }
  http_verbs!(get => "GET", delete => "DELETE", post => "POST", put => "PUT", patch => "PATCH", head => "HEAD");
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
macro_rules! forward_req {
  (one: [$($f:ident: $t:ty),*]; two: [$($f2:ident),*]) => {
    $(pub fn $f(mut self, v: $t) -> Self { self.req = self.req.$f(v); self })*
    $(pub fn $f2(mut self, k: impl Into<String>, v: impl Into<String>) -> Self { self.req = self.req.$f2(k, v); self })*
  };
}
impl<'a> RequestBuilder<'a> {
  forward_req!(
    one: [
      omit_header: impl Into<String>, headers: HeaderPatch, body: impl Into<RequestBody>,
      user_agent: impl Into<String>,
      timeout: u64, connect_timeout: u64, headers_timeout: u64, body_timeout: u64,
      timeout_duration: Duration, connect_timeout_duration: Duration, headers_timeout_duration: Duration, body_timeout_duration: Duration,
      redirect: RedirectMode, max_redirects: usize, max_body_bytes: usize, auto_decompress: bool,
      max_decompression_ratio: usize, retry: RetryConfig, proxy: ProxyConfig,
      block_private_ips: bool, allow_loopback: bool, signal: AbortSignal,
      pinned_addrs: Vec<SocketAddr>, on_redirect: RedirectHook
    ];
    two: [header, append_header, param]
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
  pub async fn send(mut self) -> Result<HttpResponse, HttpError> {
    if let Some(err) = self.build_err.take() {
      return Err(err);
    }
    self.req.method = Some(self.method);
    self.http.request(&self.url, self.req).await
  }
}

pub mod security {
  //! SSRF IP/hostname filtering, DNS pinning cache, and rustls TLS configuration.

  use std::borrow::Cow;
  use std::fmt;
  use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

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
    normalize_ip(ip).is_loopback()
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
  pub(super) fn normalize_hostname_cow(host: &str) -> Cow<'_, str> {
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

  #[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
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

  #[derive(Debug, Default)]
  struct DigestCache(std::sync::OnceLock<[u8; 32]>);
  impl Clone for DigestCache {
    fn clone(&self) -> Self {
      let out = std::sync::OnceLock::new();
      if let Some(&d) = self.0.get() {
        let _ = out.set(d);
      }
      Self(out)
    }
  }
  impl PartialEq for DigestCache {
    fn eq(&self, _: &Self) -> bool {
      true
    }
  }
  impl Eq for DigestCache {}
  impl std::hash::Hash for DigestCache {
    fn hash<H: std::hash::Hasher>(&self, _: &mut H) {}
  }

  #[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
  pub struct HttpTlsConfig {
    require_pq_kex: bool,
    custom_ca_certs_pem: Vec<Vec<u8>>,
    custom_ca_certs_der: Vec<Vec<u8>>,
    use_webpki_roots: bool,
    session_cache_capacity: usize,
    client_identity: Option<ClientIdentity>,
    #[serde(skip)]
    cached_digest: DigestCache,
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
        cached_digest: DigestCache::default(),
      }
    }
  }
  macro_rules! tls_accessors {
    (copy: [$($cf:ident: $ct:ty => $cw:ident),*]; slice: [$($sf:ident => $sw:ident),*]) => {
      $(pub fn $cf(&self) -> $ct { self.$cf } pub fn $cw(mut self, v: $ct) -> Self { self.$cf = v; self.cached_digest = DigestCache::default(); self })*
      $(pub fn $sf(&self) -> &[Vec<u8>] { &self.$sf } pub fn $sw(mut self, v: impl Into<Vec<u8>>) -> Self { self.$sf.push(v.into()); self.cached_digest = DigestCache::default(); self })*
    };
  }
  impl HttpTlsConfig {
    pub fn new() -> Self {
      Self::default()
    }
    pub fn digest(&self) -> [u8; 32] {
      *self
        .cached_digest
        .0
        .get_or_init(|| cordis_integrity::codec::encode_postcard(self).map(|b| *cordis_integrity::blake3_hash(&b).as_bytes()).unwrap_or_else(|_| *cordis_integrity::blake3_hash(&[]).as_bytes()))
    }
    tls_accessors!(
      copy: [require_pq_kex: bool => with_require_pq_kex, use_webpki_roots: bool => with_webpki_roots, session_cache_capacity: usize => with_session_cache_capacity];
      slice: [custom_ca_certs_pem => with_custom_ca_pem, custom_ca_certs_der => with_custom_ca_der]
    );
    pub fn client_identity(&self) -> Option<&ClientIdentity> {
      self.client_identity.as_ref()
    }
    pub fn with_client_identity(mut self, id: ClientIdentity) -> Self {
      self.client_identity = Some(id);
      self.cached_digest = DigestCache::default();
      self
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
    use std::collections::{HashMap, hash_map::RandomState};
    use std::hash::BuildHasher;
    use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use tokio::sync::watch;

    use super::{SsrfError, is_blocked_hostname_norm, is_blocked_ip, normalize_hostname_cow};
    use cordis_core::LruCache;

    pub const DEFAULT_DNS_CACHE_CAPACITY: usize = 512;
    pub const DEFAULT_DNS_CACHE_TTL_MS: u64 = 30_000;
    const DNS_SHARDS: usize = 16;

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
      cache: LruCache<Arc<str>, (Arc<[IpAddr]>, Instant)>,
      in_flight: HashMap<Arc<str>, watch::Receiver<Option<DnsResult>>>,
    }
    struct CleanupGuard(Arc<[Mutex<DnsState>; DNS_SHARDS]>, usize, Arc<str>, bool);
    impl Drop for CleanupGuard {
      fn drop(&mut self) {
        if self.3
          && let Ok(mut g) = self.0[self.1].lock()
        {
          g.in_flight.remove(self.2.as_ref());
        }
      }
    }

    #[derive(Clone)]
    pub struct SsrfDnsCache {
      shards: Arc<[Mutex<DnsState>; DNS_SHARDS]>,
      hasher: RandomState,
      generation: Arc<AtomicU64>,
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
        let cap = cfg.capacity.max(1);
        let shards = Arc::new(std::array::from_fn(|i| {
          let shard_cap = (cap / DNS_SHARDS + usize::from(i < cap % DNS_SHARDS)).max(1);
          Mutex::new(DnsState { cache: LruCache::with_capacity(shard_cap), in_flight: HashMap::new() })
        }));
        Self { shards, hasher: RandomState::new(), generation: Arc::new(AtomicU64::new(0)), ttl: cfg.ttl, resolver }
      }
      fn shard_idx(&self, host: &str) -> usize {
        (self.hasher.hash_one(host) as usize) & (DNS_SHARDS - 1)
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
      pub fn ttl(&self) -> Duration {
        self.ttl
      }
      pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
      }
      pub fn len(&self) -> usize {
        self.shards.iter().map(|s| s.lock().map_or(0, |g| g.cache.len())).sum()
      }
      pub fn is_empty(&self) -> bool {
        self.shards.iter().all(|s| s.lock().is_ok_and(|g| g.cache.is_empty()))
      }
      pub fn clear(&self) {
        for s in self.shards.iter() {
          if let Ok(mut g) = s.lock() {
            g.cache.clear();
          }
        }
        self.generation.fetch_add(1, Ordering::AcqRel);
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
        let sidx = self.shard_idx(norm.as_ref());
        let (cached, rx_and_lead) = {
          let mut g = self.shards[sidx].lock().map_err(|_| SsrfError::DnsResolutionFailed { host: norm.as_ref().to_owned(), reason: "DNS cache lock poisoned".into() })?;
          if let Some((addrs, exp)) = g.cache.get(norm.as_ref())
            && *exp > Instant::now()
          {
            (Some(Arc::clone(addrs)), None)
          } else if let Some(rx) = g.in_flight.get(norm.as_ref()) {
            (None, Some((rx.clone(), None)))
          } else {
            let key: Arc<str> = Arc::from(norm.as_ref());
            let (tx, rx) = watch::channel(None);
            g.in_flight.insert(Arc::clone(&key), rx.clone());
            (None, Some((rx, Some((key, tx)))))
          }
        };
        if let Some(addrs) = cached {
          return check(&addrs);
        }
        let Some((mut rx, lead)) = rx_and_lead else {
          return Err(SsrfError::DnsResolutionFailed { host: norm.as_ref().to_owned(), reason: "DNS lookup state missing".into() });
        };
        if let Some((key, tx)) = lead {
          let (shards, custom, ttl) = (Arc::clone(&self.shards), self.resolver.as_ref().map(Arc::clone), self.ttl);
          drop(tokio::task::spawn_blocking(move || {
            let mut guard = CleanupGuard(Arc::clone(&shards), sidx, Arc::clone(&key), true);
            let raw = match custom {
              Some(res) => res(&key, port),
              None => (key.as_ref(), port).to_socket_addrs().map(|it| it.map(|sa| sa.ip()).collect::<Vec<_>>()).map_err(|e| e.to_string()),
            };
            let result: DnsResult = raw.and_then(|ips| if ips.is_empty() { Err("no addresses returned".into()) } else { Ok(Arc::<[IpAddr]>::from(ips)) });
            if let Ok(mut g) = shards[sidx].lock() {
              g.in_flight.remove(key.as_ref());
              guard.3 = false;
              if let Ok(addrs) = &result
                && !addrs.iter().any(|&ip| is_blocked_ip(ip, lb))
              {
                g.cache.insert(Arc::clone(&key), (Arc::clone(addrs), Instant::now() + ttl));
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
      use std::sync::{Arc, LazyLock, Mutex};

      use rustls::client::{ClientConfig as RustlsClientConfig, ClientSessionMemoryCache};
      use rustls::crypto::CryptoProvider;
      use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
      use rustls::{ClientConfig, NamedGroup, RootCertStore};

      use super::super::{ClientIdentity, HttpTlsConfig};
      use crate::HttpError;
      use cordis_core::LruCache;

      pub const DEFAULT_VALIDATED_TLS_CACHE_CAPACITY: usize = 64;
      static BUILDS: AtomicU64 = AtomicU64::new(0);
      static HITS: AtomicU64 = AtomicU64::new(0);

      fn cache() -> &'static Mutex<LruCache<[u8; 32], Arc<RustlsClientConfig>>> {
        static C: LazyLock<Mutex<LruCache<[u8; 32], Arc<RustlsClientConfig>>>> = LazyLock::new(|| Mutex::new(LruCache::with_capacity(DEFAULT_VALIDATED_TLS_CACHE_CAPACITY)));
        &C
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
        static R: LazyLock<Arc<RootCertStore>> = LazyLock::new(|| {
          let mut r = RootCertStore::empty();
          r.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
          Arc::new(r)
        });
        &R
      }
      pub fn pq_crypto_provider(require_pq_kex: bool) -> Arc<CryptoProvider> {
        static DEF: LazyLock<Arc<CryptoProvider>> = LazyLock::new(|| {
          let mut p = rustls::crypto::aws_lc_rs::default_provider();
          p.kx_groups.sort_by_key(|g| g.name() != NamedGroup::X25519MLKEM768);
          Arc::new(p)
        });
        static PQ: LazyLock<Arc<CryptoProvider>> = LazyLock::new(|| {
          let mut p = rustls::crypto::aws_lc_rs::default_provider();
          p.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
          Arc::new(p)
        });
        Arc::clone(if require_pq_kex { &PQ } else { &DEF })
      }
      pub fn cached_http_rustls_client_config_with_digest(tls: &HttpTlsConfig) -> Result<(Arc<RustlsClientConfig>, [u8; 32]), HttpError> {
        let dig = tls.digest();
        if let Ok(mut g) = cache().lock()
          && let Some(hit) = g.get(&dig)
        {
          HITS.fetch_add(1, Ordering::Relaxed);
          return Ok((Arc::clone(hit), dig));
        }
        let built = build_rustls_client_config(tls, vec![b"h2".to_vec(), b"http/1.1".to_vec()])?;
        BUILDS.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut g) = cache().lock() {
          if let Some(existing) = g.get(&dig) {
            return Ok((Arc::clone(existing), dig));
          }
          g.insert(dig, Arc::clone(&built));
        }
        Ok((built, dig))
      }
      pub fn cached_http_rustls_client_config(tls: &HttpTlsConfig) -> Result<Arc<RustlsClientConfig>, HttpError> {
        cached_http_rustls_client_config_with_digest(tls).map(|(cfg, _)| cfg)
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
    DEFAULT_VALIDATED_TLS_CACHE_CAPACITY, build_rustls_client_config, cached_http_rustls_client_config, cached_http_rustls_client_config_with_digest, parse_pem_certs, parse_pem_private_key,
    pq_crypto_provider, validated_tls_cache_builds, validated_tls_cache_hits, validated_tls_cache_len,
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
  use std::cell::RefCell;
  use std::collections::hash_map::DefaultHasher;
  use std::future::Future;
  use std::hash::{Hash, Hasher};
  use std::io;
  use std::net::{IpAddr, SocketAddr};
  use std::pin::Pin;
  use std::rc::Rc;
  use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
  use std::sync::{Arc, Mutex};
  use std::thread::JoinHandle;
  use std::time::{Duration, Instant};

  use futures_util::{FutureExt, StreamExt, future, stream};
  use ntex::client::{Client, ClientConfig, error::ClientError};
  use ntex::codec::Decoder;
  use ntex::connect::{Connect, ConnectError, Connector as TcpConnector};
  use ntex::http::header::{CONNECTION, CONTENT_LENGTH, HOST, HeaderName, HeaderValue, PROXY_AUTHORIZATION, TRANSFER_ENCODING};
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
    AbortSignal, FetchFuture, FetchInit, HttpError, HttpHeaders, HttpResponse, HttpTransport, RedirectMode, RequestBody, abort_reason_to_error, check_redirect_scheme, is_valid_http_token,
    sanitize_parsed_url,
  };
  use crate::security::{DEFAULT_DNS_CACHE_TTL_MS, DnsCacheConfig, HttpTlsConfig, SSRF_BLOCKED_PREFIX, SsrfDnsCache, is_blocked_ip};
  #[cfg(feature = "tls")]
  use crate::security::{cached_http_rustls_client_config, validated_tls_cache_builds, validated_tls_cache_hits, validated_tls_cache_len};
  use cordis_core::LruCache;

  #[cfg(feature = "tls")]
  type TlsArg = Arc<RustlsClientConfig>;
  #[cfg(not(feature = "tls"))]
  type TlsArg = ();

  const H1_KEEP_ALIVE_SECS: u64 = 60;

  fn net_err(m: &str, u: &str, r: impl Into<String>) -> HttpError {
    HttpError::network(m, u, r, None)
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
  fn fmt_host(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') { format!("[{host}]") } else { host.to_owned() }
  }
  fn hash_ascii_lower(s: &str, h: &mut impl Hasher) {
    for b in s.bytes() {
      b.to_ascii_lowercase().hash(h);
    }
  }
  fn proxy_target(req: &Connect<ntex::url::Url>, bp: bool, msg: &str) -> Result<(String, u16), NtexError<ConnectError>> {
    if let Some(a) = req.addrs().next() {
      Ok((a.ip().to_string(), a.port()))
    } else if bp {
      Err(conn_err(io::ErrorKind::PermissionDenied, format!("{SSRF_BLOCKED_PREFIX} {msg}")))
    } else {
      Ok((req.host().to_owned(), req.port()))
    }
  }

  #[derive(Clone)]
  struct TimeoutConnector<S> {
    inner: S,
    timeout_ms: Option<u64>,
  }
  impl<S> Service<SharedCfg, Connect<ntex::url::Url>> for TimeoutConnector<S>
  where
    S: Service<SharedCfg, Connect<ntex::url::Url>, Error = NtexError<ConnectError>>,
  {
    type Res = S::Res;
    type Error = NtexError<ConnectError>;

    async fn call(&self, req: Connect<ntex::url::Url>, ctx: Ctx<'_, Self, SharedCfg>) -> Result<Self::Res, Self::Error> {
      let fut = ctx.call(&self.inner, req);
      match self.timeout_ms {
        Some(ms) if ms > 0 => timeout(Duration::from_millis(ms), fut).await.map_err(|_| conn_err(io::ErrorKind::TimedOut, format!("connect timeout after {ms}ms")))?,
        _ => fut.await,
      }
    }
  }

  #[derive(Clone)]
  struct SsrfDirectConnector {
    tcp: TcpConnector<ntex::url::Url>,
    lb: bool,
  }
  impl Service<SharedCfg, Connect<ntex::url::Url>> for SsrfDirectConnector {
    type Res = Io<Base>;
    type Error = NtexError<ConnectError>;

    async fn call(&self, req: Connect<ntex::url::Url>, ctx: Ctx<'_, Self, SharedCfg>) -> Result<Self::Res, Self::Error> {
      let mut saw_addr = false;
      for addr in req.addrs() {
        saw_addr = true;
        if is_blocked_ip(addr.ip(), self.lb) {
          return Err(conn_err(io::ErrorKind::PermissionDenied, format!("{SSRF_BLOCKED_PREFIX} target resolves to a blocked IP address")));
        }
      }
      if !saw_addr {
        return Err(conn_err(io::ErrorKind::PermissionDenied, format!("{SSRF_BLOCKED_PREFIX} missing pinned address for SSRF direct request")));
      }
      ctx.call(&self.tcp, req).await
    }
  }

  fn client_shared_cfg(tag: &'static str, no_ka: bool, lifetime_secs: Option<u16>) -> SharedCfg {
    let mut cfg = ClientConfig::new().set_response_timeout(Millis::ZERO);
    if no_ka {
      cfg = cfg.set_h1_keepalive(Seconds::ZERO);
    } else if let Some(lt) = lifetime_secs {
      cfg = cfg.set_h1_keepalive(Seconds((H1_KEEP_ALIVE_SECS as u16).min(lt))).set_h1_lifetime(Seconds(lt)).set_h2_lifetime(Seconds(lt));
    } else {
      cfg = cfg.set_h1_keepalive(Seconds(H1_KEEP_ALIVE_SECS as u16));
    }
    SharedCfg::new(tag).add(cfg).add(IoConfig::new().set_connect_timeout(Millis::ZERO)).build()
  }
  fn build_ntex_client<C: Service<SharedCfg, Connect<ntex::url::Url>, Res = Io<Base>, Error = NtexError<ConnectError>> + Clone + 'static>(
    conn: C, tls: &TlsArg, tag: &'static str, no_ka: bool, lifetime_secs: Option<u16>, timeout_ms: Option<u64>,
  ) -> Client {
    let b = Client::builder().connector(TimeoutConnector { inner: conn.clone(), timeout_ms });
    #[cfg(feature = "tls")]
    let b = b.tls_connector(TimeoutConnector { inner: TlsConnector::from(Arc::clone(tls)).connector(conn), timeout_ms });
    #[cfg(not(feature = "tls"))]
    let _ = tls;
    b.build(client_shared_cfg(tag, no_ka, lifetime_secs))
  }

  const MAX_PROXY_LINE_BYTES: usize = 8 * 1024;
  const MAX_CONNECT_HEAD_BYTES: usize = 16 * 1024;
  const INLINE_BODY_LIMIT: usize = 64 * 1024;

  #[derive(Debug)]
  enum ProxyWritePhase {
    RequestLine,
    Headers { content_length: Option<u64>, chunked: bool },
    Body { rem: u64, next_chunked: bool },
    ChunkSize,
    ChunkCrLf,
    ChunkTrailers,
    Failed,
  }
  #[derive(Debug)]
  struct ProxyOriginPrefix {
    origin: String,
    state: RefCell<(ProxyWritePhase, Vec<u8>)>,
  }
  impl ProxyOriginPrefix {
    fn new(origin: String) -> Self {
      Self { origin, state: RefCell::new((ProxyWritePhase::RequestLine, Vec::new())) }
    }
    fn fail(phase: &mut ProxyWritePhase, msg: &'static str) -> io::Result<()> {
      *phase = ProxyWritePhase::Failed;
      Err(io::Error::new(io::ErrorKind::InvalidData, msg))
    }
    fn handle_line(&self, phase: &mut ProxyWritePhase, line: &[u8], dst: &mut ntex::util::BytePages) -> io::Result<()> {
      let trimmed = line.strip_suffix(b"\r\n").or_else(|| line.strip_suffix(b"\n")).unwrap_or(line);
      match phase {
        ProxyWritePhase::RequestLine => {
          if let Some(sp) = memchr::memchr(b' ', line)
            && line.get(sp + 1) == Some(&b'/')
            && (line.ends_with(b" HTTP/1.1\r\n") || line.ends_with(b" HTTP/1.0\r\n"))
            && std::str::from_utf8(&line[..sp]).is_ok_and(is_valid_http_token)
          {
            dst.put_slices(&[&line[..=sp], self.origin.as_bytes(), &line[sp + 1..]]);
          } else {
            dst.extend_from_slice(line);
          }
          *phase = ProxyWritePhase::Headers { content_length: None, chunked: false };
        }
        ProxyWritePhase::Headers { content_length, chunked } => {
          dst.extend_from_slice(line);
          if trimmed.is_empty() {
            *phase = if *chunked {
              ProxyWritePhase::ChunkSize
            } else if let Some(rem) = content_length.filter(|&n| n > 0) {
              ProxyWritePhase::Body { rem, next_chunked: false }
            } else {
              ProxyWritePhase::RequestLine
            };
          } else if let Some(colon) = memchr::memchr(b':', trimmed)
            && let (Ok(name), Ok(val)) = (std::str::from_utf8(&trimmed[..colon]), std::str::from_utf8(&trimmed[colon + 1..]))
          {
            let name = name.trim();
            if name.eq_ignore_ascii_case("content-length") {
              if let Ok(n) = val.trim().parse::<u64>() {
                *content_length = Some(n);
              }
            } else if name.eq_ignore_ascii_case("transfer-encoding") && val.split(',').any(|t| t.trim().eq_ignore_ascii_case("chunked")) {
              *chunked = true;
            }
          }
        }
        ProxyWritePhase::ChunkSize => {
          let size_part = memchr::memchr(b';', trimmed).map_or(trimmed, |i| &trimmed[..i]);
          let Some(sz) = std::str::from_utf8(size_part).ok().map(str::trim).filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit())).and_then(|s| u64::from_str_radix(s, 16).ok()) else {
            return Self::fail(phase, "invalid HTTP chunk size in proxy request");
          };
          if sz > u64::MAX - 2 {
            return Self::fail(phase, "HTTP chunk size overflow in proxy request");
          }
          dst.extend_from_slice(line);
          *phase = if sz == 0 { ProxyWritePhase::ChunkTrailers } else { ProxyWritePhase::Body { rem: sz, next_chunked: true } };
        }
        ProxyWritePhase::ChunkCrLf => {
          if line != b"\r\n" {
            return Self::fail(phase, "invalid HTTP chunk terminator in proxy request");
          }
          dst.extend_from_slice(line);
          *phase = ProxyWritePhase::ChunkSize;
        }
        ProxyWritePhase::ChunkTrailers => {
          dst.extend_from_slice(line);
          if trimmed.is_empty() {
            *phase = ProxyWritePhase::RequestLine;
          }
        }
        ProxyWritePhase::Body { .. } => dst.extend_from_slice(line),
        ProxyWritePhase::Failed => return Self::fail(phase, "proxy request stream closed after invalid framing"),
      }
      Ok(())
    }
    fn process_write_pages(&self, src: &mut ntex::util::BytePages, dst: &mut ntex::util::BytePages) -> io::Result<()> {
      let mut guard = self.state.borrow_mut();
      let (phase, line_buf) = &mut *guard;
      while !src.is_empty() {
        match phase {
          ProxyWritePhase::Failed => {
            src.clear();
            line_buf.clear();
            return Self::fail(phase, "proxy request stream closed after invalid framing");
          }
          ProxyWritePhase::Body { rem, next_chunked } => {
            let take = usize::try_from(*rem).unwrap_or(usize::MAX).min(src.len());
            if take == src.len() {
              src.move_to(dst);
            } else {
              src.split_into(take, dst);
            }
            *rem -= take as u64;
            if *rem == 0 {
              *phase = if *next_chunked { ProxyWritePhase::ChunkCrLf } else { ProxyWritePhase::RequestLine };
            }
          }
          _ => {
            let max_line = if matches!(phase, ProxyWritePhase::ChunkCrLf) { 2 } else { MAX_PROXY_LINE_BYTES };
            let mut offset = 0usize;
            let lf = src.iter().find_map(|s| {
              let found = memchr::memchr(b'\n', s).map(|r| offset + r);
              offset += s.len();
              found
            });
            let take = lf.map_or(src.len(), |i| i + 1);
            if line_buf.len().saturating_add(take) > max_line {
              src.clear();
              line_buf.clear();
              return Self::fail(phase, "proxy request line too large");
            }
            if lf.is_some() {
              src.split_to(take).iter().for_each(|s| line_buf.extend_from_slice(s));
              let res = self.handle_line(phase, line_buf, dst);
              line_buf.clear();
              if res.is_err() {
                src.clear();
                return res;
              }
            } else {
              src.iter().for_each(|s| line_buf.extend_from_slice(s));
              src.clear();
            }
          }
        }
      }
      Ok(())
    }
  }
  #[doc(hidden)]
  pub fn proxy_origin_prefix_rewrite(origin: &str, chunks: &[&[u8]]) -> io::Result<Vec<u8>> {
    let layer = ProxyOriginPrefix::new(origin.to_owned());
    let (mut src, mut dst) = (ntex::util::BytePages::default(), ntex::util::BytePages::default());
    for chunk in chunks {
      src.extend_from_slice(chunk);
      layer.process_write_pages(&mut src, &mut dst)?;
    }
    Ok(ntex::util::Bytes::from(dst).to_vec())
  }
  impl FilterLayer for ProxyOriginPrefix {
    fn process_read_buf(&self, buf: &FilterBuf<'_>) -> io::Result<()> {
      buf.with_read_buffers(|src, dst| {
        if let Some(b) = src.take()
          && !b.is_empty()
        {
          if dst.is_empty() {
            *dst = b;
          } else {
            dst.extend_from_slice(&b);
          }
        }
      });
      Ok(())
    }
    fn process_write_buf(&self, buf: &FilterBuf<'_>) -> io::Result<()> {
      let mut res = Ok(());
      buf.with_write_buffers(|src, dst| res = self.process_write_pages(src, dst));
      res
    }
  }

  struct ConnectCodec;
  impl Decoder for ConnectCodec {
    type Item = (u16, String);
    type Error = io::Error;
    fn decode(&self, src: &mut NtexBytesMut) -> Result<Option<Self::Item>, Self::Error> {
      let inv = |m: &'static str| io::Error::new(io::ErrorKind::InvalidData, m);
      let scan = &src[..src.len().min(MAX_CONNECT_HEAD_BYTES)];
      let Some(end) = scan.windows(4).position(|w| w == b"\r\n\r\n") else {
        return if src.len() > MAX_CONNECT_HEAD_BYTES { Err(inv("proxy CONNECT response header too large")) } else { Ok(None) };
      };
      let head = src.split_to(end + 4);
      let mut lines = head[..end + 2].split_inclusive(|&b| b == b'\n');
      let status_line = lines.next().and_then(|l| l.strip_suffix(b"\r\n")).ok_or_else(|| inv("malformed proxy CONNECT response"))?;
      let rest = status_line.strip_prefix(b"HTTP/1.1 ").or_else(|| status_line.strip_prefix(b"HTTP/1.0 ")).ok_or_else(|| inv("invalid HTTP version in proxy CONNECT response"))?;
      if rest.len() < 3 || !rest[..3].iter().all(u8::is_ascii_digit) || matches!(rest.get(3), Some(&b) if b != b' ') {
        return Err(inv("invalid HTTP status code in proxy CONNECT response"));
      }
      let code =
        std::str::from_utf8(&rest[..3]).ok().and_then(|s| s.parse::<u16>().ok()).and_then(|c| StatusCode::from_u16(c).ok()).ok_or_else(|| inv("invalid HTTP status code in proxy CONNECT response"))?;
      let reason = std::str::from_utf8(rest.get(4..).unwrap_or(&[])).ok().filter(|s| super::is_valid_http_field_value(s)).ok_or_else(|| inv("malformed proxy CONNECT response"))?.trim().to_owned();
      for (i, raw) in lines.enumerate() {
        let line = (i < 64).then(|| raw.strip_suffix(b"\r\n")).flatten().ok_or_else(|| inv("malformed proxy CONNECT response"))?;
        let Some(colon) = memchr::memchr(b':', line) else { return Err(inv("invalid header in proxy CONNECT response")) };
        let (name, val) = (&line[..colon], line[colon + 1..].trim_ascii());
        if name.is_empty() || name.iter().any(|&b| b == b' ' || b == b'\t') || HeaderName::from_bytes(name).is_err() || HeaderValue::from_bytes(val).is_err() {
          return Err(inv("invalid header in proxy CONNECT response"));
        }
      }
      Ok(Some((code.as_u16(), reason)))
    }
  }

  #[derive(Clone)]
  struct ProxyBase {
    host: String,
    port: u16,
    proxy_addr: Option<SocketAddr>,
    bp: bool,
    tcp: TcpConnector<String>,
  }
  impl ProxyBase {
    fn new(host: String, port: u16, proxy_addr: Option<SocketAddr>, bp: bool) -> Self {
      Self { host, port, proxy_addr, bp, tcp: TcpConnector::new() }
    }
    fn connect_req(&self) -> Connect<String> {
      Connect::new(format!("{}:{}", fmt_host(&self.host), self.port)).set_addr(self.proxy_addr)
    }
  }

  #[derive(Clone)]
  struct HttpProxyConnector(ProxyBase);
  impl Service<SharedCfg, Connect<ntex::url::Url>> for HttpProxyConnector {
    type Res = Io<Layer<ProxyOriginPrefix, Base>>;
    type Error = NtexError<ConnectError>;
    async fn call(&self, req: Connect<ntex::url::Url>, ctx: Ctx<'_, Self, SharedCfg>) -> Result<Self::Res, Self::Error> {
      let (h, p) = proxy_target(&req, self.0.bp, "missing pinned address for proxied request")?;
      let origin = if p == 80 { format!("http://{}", fmt_host(&h)) } else { format!("http://{}:{p}", fmt_host(&h)) };
      let io = ctx.call(&self.0.tcp, self.0.connect_req()).await?;
      Ok(io.add_filter(ProxyOriginPrefix::new(origin)))
    }
  }

  #[derive(Clone)]
  struct ProxyConnectConnector {
    base: ProxyBase,
    auth: Option<String>,
    sanitized: String,
  }
  impl Service<SharedCfg, Connect<ntex::url::Url>> for ProxyConnectConnector {
    type Res = Io<Base>;
    type Error = NtexError<ConnectError>;
    async fn call(&self, req: Connect<ntex::url::Url>, ctx: Ctx<'_, Self, SharedCfg>) -> Result<Self::Res, Self::Error> {
      let (h, p) = proxy_target(&req, self.base.bp, "missing pinned address for proxied CONNECT")?;
      let authority = format!("{}:{p}", fmt_host(&h));
      let io = ctx.call(&self.base.tcp, self.base.connect_req()).await?;
      let auth_hdr = self.auth.as_deref().map_or(String::new(), |a| format!("Proxy-Authorization: {a}\r\n"));
      let wire = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n{auth_hdr}\r\n");
      io.encode_slice(wire.as_bytes()).map_err(io_err)?;
      io.flush(true).await.map_err(io_err)?;
      let (status, reason) = io
        .recv(&ConnectCodec)
        .await
        .map_err(|e| conn_err(io::ErrorKind::InvalidData, e.to_string()))?
        .ok_or_else(|| conn_err(io::ErrorKind::UnexpectedEof, "unexpected EOF reading proxy CONNECT response"))?;
      if status != 200 {
        return Err(io_err(io::Error::other(format!("proxy CONNECT to {authority} via {} failed with HTTP {status} {reason}", self.sanitized))));
      }
      Ok(io)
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
      Self { workers: 2, pool_limit: 64, tls: None, dns_cache: None, pin_ttl: Duration::from_millis(DEFAULT_DNS_CACHE_TTL_MS) }
    }
  }
  macro_rules! ntex_cfg_setters {
    (val: [$($vf:ident: $vt:ty),*]; opt: [$($of:ident: $ot:ty),*]) => {
      $(pub fn $vf(mut self, v: $vt) -> Self { self.$vf = v; self })*
      $(pub fn $of(mut self, v: $ot) -> Self { self.$of = Some(v); self })*
    };
  }
  impl NtexTransportConfig {
    pub fn new() -> Self {
      Self::default()
    }
    ntex_cfg_setters!(val: [workers: usize, pool_limit: usize, pin_ttl: Duration]; opt: [tls: HttpTlsConfig, dns_cache: SsrfDnsCache]);
  }

  type ClientPool = Rc<RefCell<LruCache<ClientPoolKey, Client>>>;
  static NEXT_TRANSPORT_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
  const LOCAL_CLIENT_POOLS_CAP: usize = 16;

  thread_local! {
    static LOCAL_CLIENT_POOLS: RefCell<Vec<(u64, ClientPool, Arc<AtomicBool>)>> = RefCell::new(Vec::with_capacity(LOCAL_CLIENT_POOLS_CAP));
  }
  fn drain_pool(pool: ClientPool) {
    if let Ok(mut g) = pool.try_borrow_mut() {
      g.drain_all();
    }
  }
  fn retain_live(list: &mut Vec<(u64, ClientPool, Arc<AtomicBool>)>, drop_id: Option<u64>) {
    let mut i = 0;
    while i < list.len() {
      if drop_id == Some(list[i].0) || list[i].2.load(Ordering::Acquire) {
        drain_pool(list.remove(i).1);
      } else {
        i += 1;
      }
    }
  }
  fn evict_local_pool(id: u64) {
    let _ = LOCAL_CLIENT_POOLS.try_with(|cell| {
      if let Ok(mut list) = cell.try_borrow_mut() {
        retain_live(&mut list, Some(id));
      }
    });
  }
  fn local_worker_env(id: u64, max_pool: usize, closed: &Arc<AtomicBool>, dns: SsrfDnsCache, pin_ttl: Duration) -> WorkerEnv {
    let pool = LOCAL_CLIENT_POOLS.with(|cell| {
      let mut list = cell.borrow_mut();
      retain_live(&mut list, None);
      if let Some(pos) = list.iter().position(|(eid, _, _)| *eid == id) {
        let entry = list.remove(pos);
        let p = Rc::clone(&entry.1);
        list.push(entry);
        return p;
      }
      if list.len() >= LOCAL_CLIENT_POOLS_CAP {
        drain_pool(list.remove(0).1);
      }
      let p = Rc::new(RefCell::new(LruCache::with_capacity(max_pool.max(1))));
      list.push((id, Rc::clone(&p), Arc::clone(closed)));
      p
    });
    WorkerEnv { pool, dns, pin_ttl }
  }

  pub struct NtexHttpTransport {
    id: u64,
    workers: Vec<mpsc::UnboundedSender<WorkerCmd>>,
    handles: Mutex<Vec<JoinHandle<()>>>,
    next_worker: AtomicUsize,
    closed: Arc<AtomicBool>,
    dns: SsrfDnsCache,
    pin_ttl: Duration,
    pool_limit: usize,
    #[cfg(feature = "tls")]
    default_tls: Option<Arc<RustlsClientConfig>>,
  }
  impl Default for NtexHttpTransport {
    fn default() -> Self {
      Self::new()
    }
  }
  macro_rules! tls_stat {
    ($($m:ident => $f:ident : $t:ty),*) => {
      $(
        #[cfg(feature = "tls")]
        pub fn $m(&self) -> $t { $f() }
        #[cfg(not(feature = "tls"))]
        pub fn $m(&self) -> $t { 0 }
      )*
    };
  }
  impl NtexHttpTransport {
    pub fn new() -> Self {
      Self::with_config(NtexTransportConfig::default()).unwrap_or_else(|_| Self {
        id: NEXT_TRANSPORT_ID.fetch_add(1, Ordering::Relaxed),
        workers: Vec::new(),
        handles: Mutex::new(Vec::new()),
        next_worker: AtomicUsize::new(0),
        closed: Arc::new(AtomicBool::new(true)),
        dns: SsrfDnsCache::new(),
        pin_ttl: Duration::from_millis(DEFAULT_DNS_CACHE_TTL_MS),
        pool_limit: 64,
        #[cfg(feature = "tls")]
        default_tls: None,
      })
    }
    pub fn thread_count(&self) -> usize {
      self.workers.len()
    }
    pub fn is_closed(&self) -> bool {
      self.closed.load(Ordering::Acquire)
    }
    #[doc(hidden)]
    pub fn local_pool_count() -> usize {
      LOCAL_CLIENT_POOLS.try_with(|cell| cell.borrow().len()).unwrap_or(0)
    }
    fn next_worker_slot(&self) -> usize {
      if self.workers.is_empty() { 0 } else { self.next_worker.fetch_add(1, Ordering::Relaxed) % self.workers.len() }
    }
    tls_stat!(tls_cache_len => validated_tls_cache_len: usize, tls_cache_builds => validated_tls_cache_builds: u64, tls_cache_hits => validated_tls_cache_hits: u64);

    pub fn with_config(cfg: NtexTransportConfig) -> Result<Self, HttpError> {
      #[cfg(not(feature = "tls"))]
      if cfg.tls.is_some() {
        return Err(HttpError::config_error("TLS support is disabled; enable the `tls` feature"));
      }
      #[cfg(feature = "tls")]
      let default_tls = Some(cached_http_rustls_client_config(&cfg.tls.unwrap_or_default())?);
      let (dns, pin_ttl) = match cfg.dns_cache {
        Some(dns) => {
          let effective_pin_ttl = cfg.pin_ttl.min(dns.ttl());
          (dns, effective_pin_ttl)
        }
        None => {
          let dns = SsrfDnsCache::with_config(DnsCacheConfig { ttl: cfg.pin_ttl, ..DnsCacheConfig::default() });
          (dns, cfg.pin_ttl)
        }
      };
      let (count, max_pool) = (cfg.workers.max(1), cfg.pool_limit);
      let (mut workers, mut handles) = (Vec::with_capacity(count), Vec::with_capacity(count));
      for i in 0..count {
        let (tx, rx) = mpsc::unbounded_channel();
        let wdns = dns.clone();
        handles.push(
          std::thread::Builder::new().name(format!("cordis-http-{i}")).spawn(move || run_worker(rx, max_pool, wdns, pin_ttl)).map_err(|e| HttpError::config_error(format!("spawn worker: {e}")))?,
        );
        workers.push(tx);
      }
      Ok(Self {
        id: NEXT_TRANSPORT_ID.fetch_add(1, Ordering::Relaxed),
        workers,
        handles: Mutex::new(handles),
        next_worker: AtomicUsize::new(0),
        closed: Arc::new(AtomicBool::new(false)),
        dns,
        pin_ttl,
        pool_limit: max_pool,
        #[cfg(feature = "tls")]
        default_tls,
      })
    }
    fn worker_slot_for(&self, url: &Url, init: &FetchInit) -> usize {
      let n = self.workers.len();
      if n <= 1 {
        return 0;
      }
      if init.proxy.is_none() && url.host_str().is_none() {
        return self.next_worker_slot();
      }
      let mut h = DefaultHasher::new();
      if let Some(p) = &init.proxy {
        hash_ascii_lower(&p.host, &mut h);
        p.port.hash(&mut h);
      }
      hash_ascii_lower(url.scheme(), &mut h);
      if let Some(host) = url.host_str() {
        hash_ascii_lower(host, &mut h);
      }
      url.port_or_known_default().unwrap_or(0).hash(&mut h);
      (h.finish() as usize) % n
    }
    fn initiate_shutdown(&self) -> Vec<JoinHandle<()>> {
      if !self.closed.swap(true, Ordering::AcqRel) {
        for tx in &self.workers {
          let _ = tx.send(WorkerCmd::Shutdown);
        }
      }
      evict_local_pool(self.id);
      self.handles.lock().map_or_default(|mut g| std::mem::take(&mut *g))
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
      if self.is_closed() || self.workers.is_empty() {
        return Box::pin(async move { Err(net_err(&init.method, url.as_str(), "transport closed")) });
      }
      if let Some(sig) = &init.signal
        && sig.is_aborted()
      {
        let err = abort_reason_to_error(sig.reason().unwrap_or_else(|| "request aborted".into()), &init.method, url.as_str());
        return Box::pin(async move { Err(err) });
      }
      #[cfg(feature = "tls")]
      let (tls, tls_digest): (TlsArg, Option<[u8; 32]>) = match init.tls.as_deref() {
        None => match self.default_tls.as_ref() {
          Some(t) => (Arc::clone(t), None),
          None => return Box::pin(async move { Err(net_err(&init.method, url.as_str(), "transport closed")) }),
        },
        Some(cfg) => match super::security::cached_http_rustls_client_config_with_digest(cfg) {
          Ok((built, dig)) => (built, Some(dig)),
          Err(e) => return Box::pin(async move { Err(e) }),
        },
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
      if ntex::rt::System::try_current().is_some() {
        let env = local_worker_env(self.id, self.pool_limit, &self.closed, self.dns.clone(), self.pin_ttl);
        ntex::rt::spawn(async move { execute_fetch(env, url, init, tls, tls_digest, tx).await });
      } else {
        let slot = self.worker_slot_for(&url, &init);
        if let Err(mpsc::error::SendError(WorkerCmd::Fetch { url, init, .. })) = self.workers[slot].send(WorkerCmd::Fetch { url, init: Box::new(init), tls, tls_digest, reply: tx }) {
          return Box::pin(async move { Err(net_err(&init.method, url.as_str(), "worker unavailable")) });
        }
      }
      Box::pin(async move { rx.await.unwrap_or_else(|_| Err(net_err("GET", "", "worker dropped reply"))) })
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

  #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
  struct PoolKeyBase {
    tls: Option<[u8; 32]>,
    no_ka: bool,
    connect_to: Option<u64>,
    bp: bool,
    lb: bool,
    dns_gen: u64,
  }
  #[derive(Debug, Clone, PartialEq, Eq, Hash)]
  enum PoolKeyTarget {
    Direct { target_ip: Option<IpAddr> },
    Proxy { is_https: bool, host: String, port: u16, proxy_addr: Option<SocketAddr>, target_addr: Option<SocketAddr>, auth: Option<[u8; 32]> },
  }
  #[derive(Debug, Clone, PartialEq, Eq, Hash)]
  struct ClientPoolKey {
    base: PoolKeyBase,
    target: PoolKeyTarget,
  }

  #[derive(Clone)]
  struct WorkerEnv {
    pool: Rc<RefCell<LruCache<ClientPoolKey, Client>>>,
    dns: SsrfDnsCache,
    pin_ttl: Duration,
  }

  fn run_worker(mut rx: mpsc::UnboundedReceiver<WorkerCmd>, max_pool: usize, dns: SsrfDnsCache, pin_ttl: Duration) {
    ntex::rt::System::new("cordis-http", ntex::rt::DefaultRuntime).block_on(async move {
      let env = WorkerEnv { pool: Rc::new(RefCell::new(LruCache::with_capacity(max_pool.max(1)))), dns, pin_ttl };
      while let Some(cmd) = rx.recv().await {
        match cmd {
          WorkerCmd::Fetch { url, init, tls, tls_digest, reply } => {
            let env = env.clone();
            ntex::rt::spawn(async move { execute_fetch(env, url, *init, tls, tls_digest, reply).await });
          }
          WorkerCmd::Shutdown => {
            env.pool.borrow_mut().drain_all();
            break;
          }
        }
      }
    });
  }

  fn validate_request_headers(headers: &HttpHeaders) -> Result<(), HttpError> {
    if headers.map.get_all(&HOST).any(|v| v.is_empty() || v.as_bytes().iter().any(|&b| b <= 0x20 || b"/?#@".contains(&b))) {
      return Err(HttpError::config_error("invalid HTTP header 'host'"));
    }
    let (mut te_count, mut cl_count) = (0usize, 0usize);
    for v in headers.map.get_all(&TRANSFER_ENCODING) {
      let s = v.to_str().map_err(|_| HttpError::config_error("invalid Transfer-Encoding request header"))?;
      let toks: Vec<&str> = s.split(',').map(str::trim).collect();
      if te_count > 0 || toks != ["chunked"] && !toks.iter().all(|t| t.eq_ignore_ascii_case("chunked")) || toks.len() != 1 {
        return Err(HttpError::config_error("unsupported Transfer-Encoding request header"));
      }
      te_count += 1;
    }
    for v in headers.map.get_all(&CONTENT_LENGTH) {
      if cl_count > 0 {
        return Err(HttpError::config_error("duplicate Content-Length request header"));
      }
      let s = v.to_str().map_err(|_| HttpError::config_error("invalid Content-Length request header"))?;
      if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || s.parse::<u64>().is_err() {
        return Err(HttpError::config_error("invalid Content-Length request header"));
      }
      cl_count += 1;
    }
    if te_count > 0 && cl_count > 0 {
      return Err(HttpError::config_error("conflicting Transfer-Encoding and Content-Length request headers"));
    }
    Ok(())
  }

  async fn validate_ssrf_target(dns: &SsrfDnsCache, url: &Url, pinned: Option<Vec<SocketAddr>>, bp: bool, lb: bool) -> Result<Option<Vec<SocketAddr>>, HttpError> {
    let ssrf_err = |m: &str| HttpError::config_error(format!("{SSRF_BLOCKED_PREFIX} {m}"));
    if !bp {
      return Ok(pinned);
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
      return Ok(Some(addrs));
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

  fn get_or_build_client(env: &WorkerEnv, init: &FetchInit, key: &ClientPoolKey, tls: &TlsArg) -> Client {
    let mut pool = env.pool.borrow_mut();
    if let Some(client) = pool.get(key) {
      return client.clone();
    }
    let PoolKeyBase { no_ka, connect_to, bp, lb, .. } = key.base;
    let lifetime_secs = (bp && !no_ka && !env.pin_ttl.is_zero()).then(|| env.pin_ttl.as_secs().clamp(1, u16::MAX as u64) as u16);
    let client = match (&key.target, &init.proxy) {
      (PoolKeyTarget::Proxy { is_https: true, proxy_addr, .. }, Some(proxy)) => build_ntex_client(
        ProxyConnectConnector { base: ProxyBase::new(proxy.host.clone(), proxy.port, *proxy_addr, bp), auth: proxy.authorization.clone(), sanitized: proxy.sanitized_url.clone() },
        tls,
        if no_ka { "cordis-http-proxy-connect-noka" } else { "cordis-http-proxy-connect" },
        no_ka,
        lifetime_secs,
        connect_to,
      ),
      (PoolKeyTarget::Proxy { is_https: false, proxy_addr, .. }, Some(proxy)) => Client::builder()
        .connector(TimeoutConnector { inner: HttpProxyConnector(ProxyBase::new(proxy.host.clone(), proxy.port, *proxy_addr, bp)), timeout_ms: connect_to })
        .build(client_shared_cfg(if no_ka { "cordis-http-proxy-http-noka" } else { "cordis-http-proxy-http" }, no_ka, lifetime_secs)),
      _ if bp => {
        build_ntex_client(SsrfDirectConnector { tcp: TcpConnector::new(), lb }, tls, if no_ka { "cordis-http-direct-ssrf-noka" } else { "cordis-http-direct-ssrf" }, no_ka, lifetime_secs, connect_to)
      }
      _ => build_ntex_client(TcpConnector::new(), tls, if no_ka { "cordis-http-direct-noka" } else { "cordis-http-direct" }, no_ka, lifetime_secs, connect_to),
    };
    pool.insert(key.clone(), client.clone());
    client
  }

  async fn execute_fetch(env: WorkerEnv, url: Url, mut init: FetchInit, tls: TlsArg, tls_digest: Option<[u8; 32]>, mut reply: oneshot::Sender<Result<HttpResponse, HttpError>>) {
    let url_str = sanitize_parsed_url(&url);
    let head_fut = async {
      if let Some(sig) = &init.signal
        && sig.is_aborted()
      {
        return Err(abort_reason_to_error(sig.reason().unwrap_or_else(|| "request aborted".into()), &init.method, &url_str));
      }
      let resolved_pinned = validate_ssrf_target(&env.dns, &url, init.pinned_addrs.take(), init.block_private_ips, init.allow_loopback).await?;
      if !matches!(url.scheme(), "http" | "https") {
        return Err(HttpError::config_error(format!("unsupported URL scheme '{}'", url.scheme())));
      }
      if resolved_pinned.as_ref().is_some_and(Vec::is_empty) {
        return Err(net_err(&init.method, &url_str, "no addresses"));
      }
      let resolved_proxy_addr = if init.block_private_ips
        && let Some(proxy) = &init.proxy
      {
        env
          .dns
          .resolve_host_port_with_loopback(&proxy.host, proxy.port, init.allow_loopback)
          .await
          .map_err(|e| HttpError::config_error(format!("{SSRF_BLOCKED_PREFIX} proxy {}", e.sanitized_reason())))?
          .into_iter()
          .next()
      } else {
        None
      };
      validate_request_headers(&init.headers)?;
      let method = Method::from_bytes(init.method.as_bytes()).map_err(|_| HttpError::config_error(format!("invalid HTTP method: {}", init.method)))?;
      let wants_close = init.keep_alive == Some(false) || init.headers.get_all_iter("connection").any(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case("close")));
      let is_https = url.scheme().eq_ignore_ascii_case("https");
      let zero_pin_ttl = init.block_private_ips && env.pin_ttl.is_zero();
      let no_ka = wants_close || zero_pin_ttl || (init.proxy.is_some() && !is_https && !init.body.is_replayable());
      let connect_timeout = init.connect_timeout.filter(|&ms| ms > 0).or_else(|| init.headers_timeout.filter(|&ms| ms > 0));
      let dns_gen = if init.block_private_ips { env.dns.generation() } else { 0 };
      let base_key =
        PoolKeyBase { tls: if init.proxy.is_some() && !is_https { None } else { tls_digest }, no_ka, connect_to: connect_timeout, bp: init.block_private_ips, lb: init.allow_loopback, dns_gen };
      let proxy_auth_digest = init.proxy.as_ref().and_then(|p| p.auth_digest());
      let make_pool_key = |target_addr: Option<SocketAddr>| ClientPoolKey {
        base: base_key,
        target: match &init.proxy {
          Some(proxy) => PoolKeyTarget::Proxy { is_https, host: proxy.host.to_ascii_lowercase(), port: proxy.port, proxy_addr: resolved_proxy_addr, target_addr, auth: proxy_auth_digest },
          None => PoolKeyTarget::Direct { target_ip: target_addr.map(|a| a.ip()) },
        },
      };
      let proxy_auth = init.proxy.as_ref().filter(|_| !is_https && !init.headers.map.contains_key(&PROXY_AUTHORIZATION)).and_then(|p| p.authorization.as_deref());
      let req_timeout = init.headers_timeout.filter(|&ms| ms > 0);
      let can_retry_stale = matches!(method, Method::GET | Method::HEAD | Method::PUT | Method::DELETE | Method::OPTIONS | Method::TRACE) && init.body.is_replayable() && !wants_close && !is_https;
      let add_close = init.keep_alive == Some(false) && !init.headers.map.contains_key(&CONNECTION);

      let send_once = |client: &Client, body: RequestBody, addr: Option<SocketAddr>| {
        let mut req = client.request(method.clone(), url.as_str());
        if zero_pin_ttl {
          req = req.force_close();
        }
        if let Some(a) = addr {
          req = req.address(a);
        }
        init.headers.write_to_ntex(req.headers_mut());
        if let Some(auth) = proxy_auth
          && let Ok(hv) = HeaderValue::from_bytes(auth.as_bytes())
        {
          req.headers_mut().append(PROXY_AUTHORIZATION, hv);
        }
        if add_close {
          req.headers_mut().append(CONNECTION, HeaderValue::from_static("close"));
        }
        async move {
          match body {
            RequestBody::Empty => req.send().await,
            RequestBody::Bytes { data, .. } => req.send_body(super::bytes_to_native(data)).await,
            RequestBody::NativeBytes { data, .. } => req.send_body(data).await,
            RequestBody::Stream { .. } => {
              let s = body.take_stream().ok_or(ClientError::Timeout)?;
              req.send_stream(s.map(|r| r.map(super::bytes_to_native).map_err(|e| io::Error::other(e.to_string())))).await
            }
          }
        }
      };

      let addr_count = resolved_pinned.as_ref().map_or(1, Vec::len);
      let headers_dl = req_timeout.and_then(|ms| Instant::now().checked_add(Duration::from_millis(ms)));
      let remaining_to = || -> Result<Option<(Duration, u64)>, HttpError> {
        match (headers_dl, req_timeout) {
          (Some(dl), Some(ms)) => match dl.checked_duration_since(Instant::now()) {
            Some(rem) if !rem.is_zero() => Ok(Some((rem, ms))),
            _ => Err(HttpError::timeout(&init.method, &url_str, ms)),
          },
          _ => Ok(None),
        }
      };
      let mut last_res = None;
      let mut used_pool_key = None;
      for idx in 0..addr_count {
        let attempt_to = remaining_to()?;
        let addr = resolved_pinned.as_ref().map(|v| v[idx]);
        let pool_key = make_pool_key(addr);
        let client = get_or_build_client(&env, &init, &pool_key, &tls);
        used_pool_key = Some(pool_key);
        let is_last = idx + 1 == addr_count;
        let attempt_body = if !is_last || can_retry_stale { init.body.try_clone_replayable().unwrap_or_else(|| std::mem::take(&mut init.body)) } else { std::mem::take(&mut init.body) };
        let res = match run_with_timeout_and_abort(send_once(&client, attempt_body, addr), attempt_to, init.signal.as_ref(), &init.method, &url_str).await {
          Ok(Err(e)) if can_retry_stale && is_stale_disconnect(&e) => {
            let retry_to = remaining_to()?;
            let retry_body = init.body.try_clone_replayable().unwrap_or_else(|| std::mem::take(&mut init.body));
            run_with_timeout_and_abort(send_once(&client, retry_body, addr), retry_to, init.signal.as_ref(), &init.method, &url_str).await
          }
          other => other,
        };
        let try_next = !is_last && init.body.is_replayable() && matches!(&res, Ok(Err(e)) if matches!(&**e, ClientError::Connect(_)));
        last_res = Some(res);
        if !try_next {
          break;
        }
      }
      let mut resp = last_res.ok_or_else(|| net_err(&init.method, &url_str, "no target addresses attempted"))??.map_err(|e| map_client_err(&e, &init, &url_str, req_timeout, connect_timeout))?;

      if resp.headers().get_all(&TRANSFER_ENCODING).any(|v| !v.to_str().is_ok_and(|s| s.trim().eq_ignore_ascii_case("chunked"))) {
        return Err(net_err(&init.method, &url_str, "unsupported Transfer-Encoding header"));
      }
      let (status, status_text) = (resp.status().as_u16(), resp.status().canonical_reason().unwrap_or("").to_owned());
      let resp_headers = HttpHeaders::from_ntex_owned(std::mem::take(resp.headers_mut()));
      if (status == 101 || resp_headers.get_all_iter("connection").any(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case("upgrade"))))
        && let Some(ref pk) = used_pool_key
      {
        env.pool.borrow_mut().remove(pk);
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
    };
    let head_res: Result<_, HttpError> = {
      let closed = reply.closed();
      futures_util::pin_mut!(head_fut, closed);
      match future::select(head_fut, closed).await {
        future::Either::Left((res, _)) => res,
        future::Either::Right(_) => return,
      }
    };

    let (mut resp, status, status_text, resp_headers, decl_len, is_empty) = match head_res {
      Ok(v) => v,
      Err(e) => {
        let _ = reply.send(Err(e));
        return;
      }
    };
    let finish_resp = |mut out: HttpResponse, u: String| {
      out = out.with_url(u).with_headers(resp_headers);
      out.body.set_declared_content_length(decl_len);
      out
    };
    if is_empty {
      let _ = reply.send(Ok(finish_resp(HttpResponse::empty(status, status_text), url_str)));
      return;
    }
    let inline_cap = init.max_body_bytes.map_or(INLINE_BODY_LIMIT, |m| m.min(INLINE_BODY_LIMIT));
    let (mut chunks, mut buffered_len, mut eof, mut immediate_err) = (Vec::<NtexBytes>::new(), 0usize, false, None);
    loop {
      match resp.next().now_or_never() {
        None => break,
        Some(None) => {
          eof = true;
          break;
        }
        Some(Some(Ok(c))) if !c.is_empty() => {
          buffered_len = buffered_len.saturating_add(c.len());
          chunks.push(c);
          if buffered_len > inline_cap {
            break;
          }
        }
        Some(Some(Ok(_))) => {}
        Some(Some(Err(e))) => {
          immediate_err = Some(net_err(&init.method, &url_str, e.to_string()));
          break;
        }
      }
    }
    if eof && immediate_err.is_none() {
      let out = match chunks.len() {
        0 => HttpResponse::empty(status, status_text),
        1 => HttpResponse::new(status, status_text, super::native_to_bytes(chunks.pop().unwrap_or_default())),
        _ => {
          let mut flat = bytes::BytesMut::with_capacity(buffered_len);
          chunks.into_iter().for_each(|c| flat.extend_from_slice(&c));
          HttpResponse::new(status, status_text, flat.freeze())
        }
      };
      let _ = reply.send(Ok(finish_resp(out, url_str)));
      return;
    }
    let buf_stream = |cs: Vec<NtexBytes>| stream::iter(cs.into_iter().map(|b| Ok(super::native_to_bytes(b))));
    if let Some(err) = immediate_err {
      let _ = reply.send(Ok(finish_resp(HttpResponse::streaming(status, status_text, buf_stream(chunks).chain(stream::once(async move { Err(err) }))), url_str)));
      return;
    }
    let (tx, rx) = mpsc::channel::<Result<NtexBytes, HttpError>>(16);
    let rx_stream = stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|item| (item.map(super::native_to_bytes), rx)) });
    let out = if chunks.is_empty() { HttpResponse::streaming(status, status_text, rx_stream) } else { HttpResponse::streaming(status, status_text, buf_stream(chunks).chain(rx_stream)) };
    if reply.send(Ok(finish_resp(out, url_str.clone()))).is_err() {
      return;
    }
    let bt = init.body_timeout.filter(|&ms| ms > 0);
    let mut body_sleep = bt.map(|ms| Box::pin(tokio::time::sleep(Duration::from_millis(ms))));
    let mut abort_fut = init.signal.as_ref().map(|s| Box::pin(s.aborted_with_reason()));
    let closed = tx.closed();
    futures_util::pin_mut!(closed);
    loop {
      let chunk_res = future::poll_fn(|cx| {
        if closed.as_mut().poll(cx).is_ready() {
          return std::task::Poll::Ready(None);
        }
        if let Some(ab) = abort_fut.as_mut()
          && let std::task::Poll::Ready(reason) = ab.as_mut().poll(cx)
        {
          return std::task::Poll::Ready(Some(Err(abort_reason_to_error(reason, &init.method, &url_str))));
        }
        if let Some(sl) = body_sleep.as_mut()
          && sl.as_mut().poll(cx).is_ready()
        {
          return std::task::Poll::Ready(Some(Err(HttpError::timeout(&init.method, &url_str, bt.unwrap_or(0)))));
        }
        match futures_util::Stream::poll_next(Pin::new(&mut resp), cx) {
          std::task::Poll::Ready(item) => std::task::Poll::Ready(Some(Ok(item))),
          std::task::Poll::Pending => std::task::Poll::Pending,
        }
      })
      .await;
      let Some(chunk_res) = chunk_res else { break };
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
#[doc(hidden)]
pub use transport_native::proxy_origin_prefix_rewrite;
#[cfg(not(target_arch = "wasm32"))]
pub use transport_native::{NtexHttpTransport, NtexTransportConfig};

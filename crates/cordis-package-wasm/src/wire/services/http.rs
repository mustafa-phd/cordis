use super::server::POSTCARD_CONTENT_TYPE;
use crate::wire::codec::GuestError;
use alloc::{
  collections::BTreeMap,
  string::{String, ToString},
  vec::Vec,
};
pub use cordis_integrity::{is_valid_http_field_value, is_valid_http_field_value_bytes, is_valid_http_header_value, is_valid_http_token, validate_http_headers};
use core::{fmt, str::Utf8Error};
use serde::{
  de::{SeqAccess, Visitor},
  ser::SerializeSeq,
  {Deserialize, Deserializer, Serialize, Serializer, de::DeserializeOwned},
};
pub const MAX_HTTP_HEADERS: usize = 256;
pub const MAX_HTTP_HEADER_NAME_BYTES: usize = 256;
pub const MAX_HTTP_HEADER_VALUE_BYTES: usize = 8 * 1024;
pub const MAX_HTTP_TOTAL_HEADER_BYTES: usize = 64 * 1024;
pub const MAX_HTTP_METHOD_BYTES: usize = 64;
const INLINE_HEADER_THRESHOLD: usize = 8;
#[inline]
pub(crate) fn with_ascii_lower<R>(name: &str, f: impl FnOnce(&str) -> R) -> R {
  if !name.bytes().any(|b| b.is_ascii_uppercase()) {
    return f(name);
  }
  if name.len() <= MAX_HTTP_HEADER_NAME_BYTES {
    let mut stack = [0u8; MAX_HTTP_HEADER_NAME_BYTES];
    for (dst, &src) in stack.iter_mut().zip(name.as_bytes()) {
      *dst = src.to_ascii_lowercase();
    }
    if let Ok(s) = core::str::from_utf8(&stack[..name.len()]) {
      return f(s);
    }
  }
  let owned = name.to_ascii_lowercase();
  f(&owned)
}
#[derive(Debug, Clone)]
enum HttpHeadersStorage {
  Inline(Vec<(String, String)>),
  Indexed(BTreeMap<String, Vec<String>>),
}
/// `#![no_std]` HTTP header map that stays inline for small header sets (`<= 8`) and promotes to
/// a case-insensitive `BTreeMap` index for larger sets, while serializing as a `(String, String)`
/// sequence for full postcard wire compatibility.
#[derive(Debug, Clone)]
pub struct HttpHeaders {
  storage: HttpHeadersStorage,
  len: usize,
}
fn inline_eq_indexed(entries: &[(String, String)], map: &BTreeMap<String, Vec<String>>) -> bool {
  for (idx, (k, _)) in entries.iter().enumerate() {
    if entries[..idx].iter().any(|(prev_k, _)| prev_k.eq_ignore_ascii_case(k)) {
      continue;
    }
    let Some(map_vals) = with_ascii_lower(k, |lower| map.get(lower)) else {
      return false;
    };
    if !entries[idx..].iter().filter(|(ek, _)| ek.eq_ignore_ascii_case(k)).map(|(_, v)| v.as_str()).eq(map_vals.iter().map(String::as_str)) {
      return false;
    }
  }
  true
}
fn inline_eq_inline(a: &[(String, String)], b: &[(String, String)]) -> bool {
  for (idx, (k, _)) in a.iter().enumerate() {
    if a[..idx].iter().any(|(prev_k, _)| prev_k.eq_ignore_ascii_case(k)) {
      continue;
    }
    if !a[idx..].iter().filter(|(ak, _)| ak.eq_ignore_ascii_case(k)).map(|(_, v)| v.as_str()).eq(b.iter().filter(|(bk, _)| bk.eq_ignore_ascii_case(k)).map(|(_, v)| v.as_str())) {
      return false;
    }
  }
  true
}
impl PartialEq for HttpHeaders {
  fn eq(&self, other: &Self) -> bool {
    if self.len != other.len {
      return false;
    }
    if self.len == 0 {
      return true;
    }
    match (&self.storage, &other.storage) {
      (HttpHeadersStorage::Indexed(a), HttpHeadersStorage::Indexed(b)) => a == b,
      (HttpHeadersStorage::Inline(a), HttpHeadersStorage::Indexed(b)) | (HttpHeadersStorage::Indexed(b), HttpHeadersStorage::Inline(a)) => inline_eq_indexed(a, b),
      (HttpHeadersStorage::Inline(a), HttpHeadersStorage::Inline(b)) => inline_eq_inline(a, b),
    }
  }
}
impl Eq for HttpHeaders {}
impl Default for HttpHeaders {
  fn default() -> Self {
    Self::new()
  }
}
impl HttpHeaders {
  pub const fn new() -> Self {
    Self { storage: HttpHeadersStorage::Inline(Vec::new()), len: 0 }
  }
  pub fn from_pairs(pairs: impl IntoIterator<Item = (String, String)>) -> Self {
    let mut out = Self::new();
    for (k, v) in pairs {
      out.append(k, v);
    }
    out
  }
  #[inline]
  pub const fn len(&self) -> usize {
    self.len
  }
  #[inline]
  pub const fn is_empty(&self) -> bool {
    self.len == 0
  }
  fn promote_if_needed(&mut self) {
    let HttpHeadersStorage::Inline(entries) = &mut self.storage else {
      return;
    };
    if entries.len() < INLINE_HEADER_THRESHOLD {
      return;
    }
    let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (k, v) in entries.drain(..) {
      map.entry(if k.bytes().any(|b| b.is_ascii_uppercase()) { k.to_ascii_lowercase() } else { k }).or_default().push(v);
    }
    self.storage = HttpHeadersStorage::Indexed(map);
  }
  pub fn append(&mut self, name: impl Into<String>, value: impl Into<String>) {
    self.promote_if_needed();
    let (name, value) = (name.into(), value.into());
    match &mut self.storage {
      HttpHeadersStorage::Inline(entries) => entries.push((name, value)),
      HttpHeadersStorage::Indexed(map) => map.entry(if name.bytes().any(|b| b.is_ascii_uppercase()) { name.to_ascii_lowercase() } else { name }).or_default().push(value),
    }
    self.len += 1;
  }
  pub fn set(&mut self, name: impl Into<String>, value: impl Into<String>) {
    let name = name.into();
    self.remove(&name);
    self.append(name, value);
  }
  pub fn remove(&mut self, name: &str) {
    match &mut self.storage {
      HttpHeadersStorage::Inline(entries) => {
        let before = entries.len();
        entries.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
        self.len = self.len.saturating_sub(before - entries.len());
      }
      HttpHeadersStorage::Indexed(map) => {
        if let Some(vals) = with_ascii_lower(name, |lower| map.remove(lower)) {
          self.len = self.len.saturating_sub(vals.len());
        }
      }
    }
  }
  pub fn get(&self, name: &str) -> Option<&str> {
    match &self.storage {
      HttpHeadersStorage::Inline(entries) => entries.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str()),
      HttpHeadersStorage::Indexed(map) => with_ascii_lower(name, |lower| map.get(lower).and_then(|vals| vals.first()).map(String::as_str)),
    }
  }
  pub fn contains_key(&self, name: &str) -> bool {
    self.get(name).is_some()
  }
  pub fn iter(&self) -> HttpHeadersIter<'_> {
    match &self.storage {
      HttpHeadersStorage::Inline(entries) => HttpHeadersIter::Inline(entries.iter()),
      HttpHeadersStorage::Indexed(map) => HttpHeadersIter::Indexed { outer: map.iter(), current_key: None, inner: [].iter() },
    }
  }
  pub fn to_vec(&self) -> Vec<(String, String)> {
    self.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
  }
  pub fn into_vec(self) -> Vec<(String, String)> {
    match self.storage {
      HttpHeadersStorage::Inline(entries) => entries,
      HttpHeadersStorage::Indexed(map) => {
        let mut out = Vec::with_capacity(self.len);
        for (k, vals) in map {
          let (mut it, mut key) = (vals.into_iter().peekable(), Some(k));
          while let Some(v) = it.next() {
            if let Some(k_owned) = if it.peek().is_some() { key.clone() } else { key.take() } {
              out.push((k_owned, v));
            }
          }
        }
        out
      }
    }
  }
  pub fn validate(&self) -> Result<(), &'static str> {
    for (k, v) in self.iter() {
      if !is_valid_http_token(k) {
        return Err("invalid HTTP header name");
      }
      if !is_valid_http_header_value(v) {
        return Err("invalid HTTP header value");
      }
    }
    Ok(())
  }
  pub fn values<'a>(&'a self, name: &'a str) -> HttpHeaderValues<'a> {
    match &self.storage {
      HttpHeadersStorage::Inline(entries) => HttpHeaderValues::Inline { iter: entries.iter(), name },
      HttpHeadersStorage::Indexed(map) => HttpHeaderValues::Indexed(with_ascii_lower(name, |lower| map.get(lower).map(Vec::as_slice)).unwrap_or(&[]).iter()),
    }
  }
}
pub enum HttpHeaderValues<'a> {
  Inline { iter: core::slice::Iter<'a, (String, String)>, name: &'a str },
  Indexed(core::slice::Iter<'a, String>),
}
pub enum HttpHeadersIter<'a> {
  Inline(core::slice::Iter<'a, (String, String)>),
  Indexed { outer: alloc::collections::btree_map::Iter<'a, String, Vec<String>>, current_key: Option<&'a str>, inner: core::slice::Iter<'a, String> },
}
impl<'a> Iterator for HttpHeaderValues<'a> {
  type Item = &'a str;
  fn next(&mut self) -> Option<Self::Item> {
    match self {
      Self::Inline { iter, name } => iter.find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str()),
      Self::Indexed(iter) => iter.next().map(String::as_str),
    }
  }
}
impl<'a> Iterator for HttpHeadersIter<'a> {
  type Item = (&'a str, &'a str);
  fn next(&mut self) -> Option<Self::Item> {
    match self {
      Self::Inline(iter) => iter.next().map(|(k, v)| (k.as_str(), v.as_str())),
      Self::Indexed { outer, current_key, inner } => loop {
        if let (Some(v), Some(k)) = (inner.next(), *current_key) {
          return Some((k, v.as_str()));
        }
        let (k, vals) = outer.next()?;
        *current_key = Some(k.as_str());
        *inner = vals.iter();
      },
    }
  }
}
impl From<Vec<(String, String)>> for HttpHeaders {
  fn from(pairs: Vec<(String, String)>) -> Self {
    if pairs.len() <= INLINE_HEADER_THRESHOLD {
      let len = pairs.len();
      Self { storage: HttpHeadersStorage::Inline(pairs), len }
    } else {
      Self::from_pairs(pairs)
    }
  }
}
impl From<HttpHeaders> for Vec<(String, String)> {
  fn from(headers: HttpHeaders) -> Self {
    headers.into_vec()
  }
}
impl Serialize for HttpHeaders {
  fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
    let mut seq = serializer.serialize_seq(Some(self.len))?;
    for (k, v) in self.iter() {
      seq.serialize_element(&(k, v))?;
    }
    seq.end()
  }
}
impl<'de> Deserialize<'de> for HttpHeaders {
  fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
    struct HeadersVisitor;
    impl<'de> Visitor<'de> for HeadersVisitor {
      type Value = HttpHeaders;
      fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a sequence of HTTP header (name, value) pairs")
      }
      fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut headers = HttpHeaders::new();
        while let Some((k, v)) = seq.next_element::<(String, String)>()? {
          headers.append(k, v);
        }
        Ok(headers)
      }
    }
    deserializer.deserialize_seq(HeadersVisitor)
  }
}
#[inline]
pub fn is_forbidden_http_header(name: &str) -> bool {
  match name.len() {
    2 => name.eq_ignore_ascii_case("te"),
    4 => name.eq_ignore_ascii_case("host"),
    7 => name.eq_ignore_ascii_case("upgrade") || name.eq_ignore_ascii_case("trailer"),
    10 => name.eq_ignore_ascii_case("connection") || name.eq_ignore_ascii_case("keep-alive"),
    14 => name.eq_ignore_ascii_case("content-length"),
    16 => name.eq_ignore_ascii_case("proxy-connection"),
    17 => name.eq_ignore_ascii_case("transfer-encoding"),
    18 => name.eq_ignore_ascii_case("proxy-authenticate"),
    19 => name.eq_ignore_ascii_case("proxy-authorization"),
    _ => false,
  }
}
/// Returns `true` if `name` is forbidden in HTTP trailer sections per RFC 9110 §6.5.1
/// (message framing, routing, authentication, caching, content metadata, and hop-by-hop fields).
#[inline]
pub fn is_forbidden_http_trailer(name: &str) -> bool {
  if is_forbidden_http_header(name) {
    return true;
  }
  match name.len() {
    3 => name.eq_ignore_ascii_case("age"),
    4 => ["vary", "date", "etag"].iter().any(|h| name.eq_ignore_ascii_case(h)),
    5 => name.eq_ignore_ascii_case("range"),
    6 => ["cookie", "expect", "pragma"].iter().any(|h| name.eq_ignore_ascii_case(h)),
    7 => name.eq_ignore_ascii_case("expires") || name.eq_ignore_ascii_case("warning"),
    8 => ["location", "if-match", "if-range"].iter().any(|h| name.eq_ignore_ascii_case(h)),
    10 => name.eq_ignore_ascii_case("set-cookie"),
    11 => name.eq_ignore_ascii_case("content-md5") || name.eq_ignore_ascii_case("retry-after"),
    12 => name.eq_ignore_ascii_case("content-type") || name.eq_ignore_ascii_case("max-forwards"),
    13 => ["authorization", "cache-control", "content-range", "if-none-match", "last-modified"].iter().any(|h| name.eq_ignore_ascii_case(h)),
    16 => ["content-encoding", "content-location", "www-authenticate"].iter().any(|h| name.eq_ignore_ascii_case(h)),
    17 => name.eq_ignore_ascii_case("if-modified-since"),
    19 => name.eq_ignore_ascii_case("if-unmodified-since"),
    _ => false,
  }
}
#[cfg(all(not(target_arch = "wasm32"), feature = "bridge-server"))]
pub(crate) fn validate_http_status(status: u16) -> Result<u16, String> {
  if !(100..=599).contains(&status) {
    return Err(alloc::format!("invalid HTTP status code {status} (expected 100..=599)"));
  }
  Ok(status)
}
#[cfg(all(not(target_arch = "wasm32"), feature = "bridge-http"))]
pub(crate) fn validate_outbound_http_method(method: &str) -> Result<&str, String> {
  if method.is_empty() || method.len() > MAX_HTTP_METHOD_BYTES || !is_valid_http_token(method) {
    return Err(alloc::format!("invalid HTTP method {method:?}"));
  }
  if method.eq_ignore_ascii_case("CONNECT") || method.eq_ignore_ascii_case("TRACE") {
    return Err(alloc::format!("forbidden outbound HTTP method {method:?}"));
  }
  Ok(method)
}
#[cfg(all(not(target_arch = "wasm32"), any(feature = "bridge-http", feature = "bridge-server", feature = "wasi-http")))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HeaderValidationError {
  InvalidSyntax,
  Forbidden,
  ValueTooLarge,
}
#[cfg(all(not(target_arch = "wasm32"), any(feature = "bridge-http", feature = "bridge-server", feature = "wasi-http")))]
#[inline]
pub(crate) fn validate_http_header_name(name: &str) -> Result<(), HeaderValidationError> {
  if name.is_empty() || name.len() > MAX_HTTP_HEADER_NAME_BYTES || !is_valid_http_token(name) {
    return Err(HeaderValidationError::InvalidSyntax);
  }
  if is_forbidden_http_header(name) {
    return Err(HeaderValidationError::Forbidden);
  }
  Ok(())
}
#[cfg(all(not(target_arch = "wasm32"), any(feature = "bridge-http", feature = "bridge-server", feature = "wasi-http")))]
#[inline]
pub(crate) fn validate_http_header_value_bytes(value: &[u8]) -> Result<(), HeaderValidationError> {
  if value.len() > MAX_HTTP_HEADER_VALUE_BYTES {
    return Err(HeaderValidationError::ValueTooLarge);
  }
  if !is_valid_http_field_value_bytes(value) {
    return Err(HeaderValidationError::InvalidSyntax);
  }
  Ok(())
}
#[cfg(all(not(target_arch = "wasm32"), any(feature = "bridge-http", feature = "bridge-server", feature = "wasi-http")))]
#[inline]
pub(crate) fn check_http_header_section_limits(count: usize, total_bytes: usize) -> Result<(), String> {
  if count > MAX_HTTP_HEADERS {
    return Err(alloc::format!("HTTP header count exceeds limit ({MAX_HTTP_HEADERS})"));
  }
  if total_bytes > MAX_HTTP_TOTAL_HEADER_BYTES {
    return Err(alloc::format!("HTTP header section exceeds limit ({MAX_HTTP_TOTAL_HEADER_BYTES} bytes)"));
  }
  Ok(())
}
#[cfg(all(not(target_arch = "wasm32"), any(feature = "bridge-http", feature = "bridge-server")))]
pub(crate) fn validate_http_headers_bounded<'a>(headers: impl IntoIterator<Item = (&'a str, &'a [u8])>) -> Result<(), String> {
  let (mut count, mut total_bytes) = (0usize, 0usize);
  for (name, value) in headers {
    count += 1;
    check_http_header_section_limits(count, total_bytes)?;
    match validate_http_header_name(name) {
      Ok(()) => {}
      Err(HeaderValidationError::Forbidden) => return Err(alloc::format!("forbidden HTTP header {name:?}")),
      Err(HeaderValidationError::InvalidSyntax | HeaderValidationError::ValueTooLarge) => return Err(alloc::format!("invalid HTTP header name {name:?}")),
    }
    if validate_http_header_value_bytes(value).is_err() {
      return Err(alloc::format!("invalid HTTP header value for {name:?}"));
    }
    total_bytes = total_bytes.saturating_add(name.len()).saturating_add(value.len());
    check_http_header_section_limits(count, total_bytes)?;
  }
  Ok(())
}
pub fn push_http_header(headers: &mut Vec<(String, String)>, name: impl Into<String>, value: impl Into<String>) {
  headers.push((name.into(), value.into()));
}
pub fn set_http_header(headers: &mut Vec<(String, String)>, name: impl Into<String>, value: impl Into<String>) {
  let n = name.into();
  headers.retain(|(k, _)| !k.eq_ignore_ascii_case(&n));
  headers.push((n, value.into()));
}
pub fn remove_http_header(headers: &mut Vec<(String, String)>, name: &str) {
  headers.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
}
pub fn find_http_header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
  headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
}
pub fn http_header_values<'a>(headers: &'a [(String, String)], name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
  headers.iter().filter(move |(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
}
wire_dto! {
  HttpRequest { method: String, url: String, headers: Vec<(String, String)>, body: Vec<u8>, timeout_ms: Option<u64> };
  HttpResponse { status: u16, headers: Vec<(String, String)>, body: Vec<u8> };
  HttpStreamOpenResponse { stream_id: u64, status: u16, headers: Vec<(String, String)> };
  HttpStreamReadResponse { chunk: Vec<u8>, eof: bool };
  HttpStreamRequestOpenRequest { method: String, url: String, headers: Vec<(String, String)>, timeout_ms: Option<u64> };
  HttpStreamWriteRequest { stream_id: u64, chunk: Vec<u8> };
}
wire_dto! {
  copy HttpStreamReadRequest { stream_id: u64, max_bytes: Option<u32> };
  copy HttpStreamCloseRequest { stream_id: u64 };
  copy HttpStreamCloseResponse { closed: bool };
  copy HttpStreamWriteResponse { written: u32 };
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HttpStreamReadOutcome {
  Chunk(HttpStreamReadResponse),
  Closed { message: String },
}
pub type HttpStreamOpenRequest = HttpRequest;
pub type HttpStreamRequestOpenResponse = HttpStreamCloseRequest;
pub type HttpStreamFinishRequest = HttpStreamCloseRequest;
macro_rules! http_verb_constructors {
  ($($fn:ident => $method:literal),+ $(,)?) => {
    $(pub fn $fn(url: impl Into<String>) -> Self { Self::new($method, url) })+
  };
}
macro_rules! http_request_builders {
  () => {
    http_verb_constructors!(get => "GET", post => "POST", put => "PUT", patch => "PATCH", delete => "DELETE", head => "HEAD");
    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self { push_http_header(&mut self.headers, name, value); self }
pub fn set_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self { set_http_header(&mut self.headers, name, value); self }
pub fn remove_header(mut self, name: &str) -> Self { remove_http_header(&mut self.headers, name); self }
pub fn timeout_ms(mut self, timeout_ms: u64) -> Self { self.timeout_ms = Some(timeout_ms); self }
#[inline] pub fn validate_headers(&self) -> Result<(), &'static str> { validate_http_headers(&self.headers) }
    pub fn headers<I: IntoIterator<Item = (K, V)>, K: Into<String>, V: Into<String>>(mut self, headers: I) -> Self {
      self.headers.extend(headers.into_iter().map(|(k, v)| (k.into(), v.into())));
      self
    }
  };
}
impl HttpRequest {
  pub fn new(method: impl Into<String>, url: impl Into<String>) -> Self {
    Self { method: method.into(), url: url.into(), headers: Vec::new(), body: Vec::new(), timeout_ms: None }
  }
  pub fn body(mut self, body: impl Into<Vec<u8>>) -> Self {
    self.body = body.into();
    self
  }
  pub fn body_text(mut self, body: impl Into<String>) -> Self {
    self.body = body.into().into_bytes();
    self
  }
  http_request_builders!();
  pub fn body_postcard<T: Serialize + ?Sized>(mut self, value: &T) -> Result<Self, GuestError> {
    self.body = crate::wire::codec::encode(value)?;
    if !self.headers.iter().any(|(name, _)| name.eq_ignore_ascii_case("content-type")) {
      self.headers.push(("content-type".to_string(), POSTCARD_CONTENT_TYPE.to_string()));
    }
    Ok(self)
  }
}
impl HttpResponse {
  pub const fn is_success(&self) -> bool {
    self.status >= 200 && self.status < 300
  }
  pub const fn is_client_error(&self) -> bool {
    self.status >= 400 && self.status < 500
  }
  pub const fn is_server_error(&self) -> bool {
    self.status >= 500 && self.status < 600
  }
  pub fn header(&self, name: &str) -> Option<&str> {
    find_http_header(&self.headers, name)
  }
  pub fn text(&self) -> Result<&str, Utf8Error> {
    core::str::from_utf8(&self.body)
  }
  #[inline]
  pub fn validate_headers(&self) -> Result<(), &'static str> {
    validate_http_headers(&self.headers)
  }
  pub fn header_values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
    http_header_values(&self.headers, name)
  }
  pub fn postcard<T: DeserializeOwned>(&self) -> Result<T, GuestError> {
    crate::wire::codec::decode(&self.body)
  }
}
impl HttpStreamRequestOpenRequest {
  pub fn new(method: impl Into<String>, url: impl Into<String>) -> Self {
    Self { method: method.into(), url: url.into(), headers: Vec::new(), timeout_ms: None }
  }
  http_request_builders!();
}

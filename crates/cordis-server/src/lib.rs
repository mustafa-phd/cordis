#![forbid(unsafe_code)]
//! `std:server` HTTP service for Cordis.

use bytes::{Buf, Bytes, BytesMut};
use cordis_core::lock::{lock, read, write};
use cordis_integrity::codec::{PostcardDecodeError, decode_postcard_bounded};
use futures_util::{Stream, StreamExt, stream};
#[cfg(not(target_arch = "wasm32"))]
use ntex::http::header::{HeaderMap, HeaderName, HeaderValue};
use serde::{Serialize, de::DeserializeOwned};
use std::{
  any::{Any, TypeId},
  borrow::Cow,
  collections::HashMap,
  fmt::Display,
  pin::Pin,
  str::FromStr,
  sync::{Arc, LazyLock, Mutex, OnceLock, RwLock},
};

type Res<T> = Result<T, ServerError>;
pub type BoxByteStream = Pin<Box<dyn Stream<Item = Res<Bytes>> + Send>>;
#[cfg(not(target_arch = "wasm32"))]
pub use ntex::util::Bytes as NativeBytes;
#[cfg(not(target_arch = "wasm32"))]
pub type BoxNativeByteStream = Pin<Box<dyn Stream<Item = Res<NativeBytes>> + Send>>;
#[cfg(not(target_arch = "wasm32"))]
type InnerBytes = ntex::util::Bytes;
#[cfg(target_arch = "wasm32")]
type InnerBytes = Bytes;

#[cfg(not(target_arch = "wasm32"))]
fn bytes_to_native(b: Bytes) -> ntex::util::Bytes {
  if b.is_empty() { ntex::util::Bytes::new() } else { ntex::util::Bytes::from(Vec::from(b)) }
}

fn herr(s: u16, m: impl Into<String>) -> ServerError {
  HttpError::new(s, Some(m)).into()
}

fn herr_code(s: u16, m: impl Into<String>, code: &str) -> ServerError {
  HttpError::new(s, Some(m)).with_code(code).into()
}

fn payload_too_large() -> ServerError {
  herr_code(413, "Payload Too Large", "PAYLOAD_TOO_LARGE")
}

use cordis_http::is_valid_http_token;

fn is_valid_request_target(method: &str, target: &str) -> bool {
  let bytes = target.as_bytes();
  if bytes.is_empty() {
    return false;
  }
  let mut i = 0;
  while i < bytes.len() {
    let b = bytes[i];
    if b <= 0x20 || b >= 0x7f || matches!(b, b'#' | b'"' | b'<' | b'>' | b'\\' | b'^' | b'`' | b'{' | b'|' | b'}') {
      return false;
    }
    if b == b'%' {
      if i + 2 >= bytes.len() || cordis_core::hex_nibble(bytes[i + 1]).is_none() || cordis_core::hex_nibble(bytes[i + 2]).is_none() {
        return false;
      }
      i += 3;
      continue;
    }
    i += 1;
  }
  if target == "*" {
    return method.eq_ignore_ascii_case("OPTIONS");
  }
  if method.eq_ignore_ascii_case("CONNECT") {
    return !target.contains('/') && !target.contains('?') && !target.contains('@') && target.rsplit_once(':').is_some_and(|(host, port)| !host.is_empty() && port.parse::<u16>().is_ok());
  }
  if target.starts_with('/') {
    return true;
  }
  if let Some((scheme, rest)) = target.split_once("://") {
    let valid_scheme = scheme.as_bytes().first().is_some_and(u8::is_ascii_alphabetic) && scheme.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
    let authority = rest.split(['/', '?']).next().unwrap_or("");
    return valid_scheme && !authority.is_empty() && !authority.contains('@');
  }
  false
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Headers {
  #[cfg(not(target_arch = "wasm32"))]
  inner: HeaderMap,
  #[cfg(target_arch = "wasm32")]
  inner: HashMap<String, Vec<String>>,
}
impl Headers {
  pub fn new() -> Self {
    Self::default()
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn parse_pair(k: &str, v: &str) -> Option<(HeaderName, HeaderValue)> {
    Some((HeaderName::from_bytes(k.as_bytes()).ok()?, HeaderValue::from_str(&http::sanitize_header_value(v)).ok()?))
  }
  fn set_str(&mut self, k: &str, v: &str) {
    #[cfg(not(target_arch = "wasm32"))]
    if let Some((n, val)) = Self::parse_pair(k, v) {
      self.inner.insert(n, val);
    }
    #[cfg(target_arch = "wasm32")]
    if is_valid_http_token(k) {
      let val = http::sanitize_header_value(v).into_owned();
      self.inner.insert(k.to_ascii_lowercase(), vec![val]);
    }
  }
  pub fn set(&mut self, k: impl AsRef<str>, v: impl Into<String>) {
    self.set_str(k.as_ref(), &v.into());
  }
  fn append_str(&mut self, k: &str, v: &str) {
    #[cfg(not(target_arch = "wasm32"))]
    if let Some((n, val)) = Self::parse_pair(k, v) {
      self.inner.append(n, val);
    }
    #[cfg(target_arch = "wasm32")]
    if is_valid_http_token(k) {
      let val = http::sanitize_header_value(v).into_owned();
      self.inner.entry(k.to_ascii_lowercase()).or_default().push(val);
    }
  }
  pub fn append(&mut self, k: impl AsRef<str>, v: impl Into<String>) {
    self.append_str(k.as_ref(), &v.into());
  }
  pub fn delete(&mut self, k: &str) {
    #[cfg(not(target_arch = "wasm32"))]
    self.inner.remove(k);
    #[cfg(target_arch = "wasm32")]
    self.inner.remove(&k.to_ascii_lowercase());
  }
  pub fn retain_keys(&mut self, mut keep: impl FnMut(&str) -> bool) {
    #[cfg(not(target_arch = "wasm32"))]
    {
      let drop_keys: Vec<HeaderName> = self.inner.keys().filter(|k| !keep(k.as_str())).cloned().collect();
      for k in drop_keys {
        self.inner.remove(&k);
      }
    }
    #[cfg(target_arch = "wasm32")]
    {
      self.inner.retain(|k, _| keep(k));
    }
  }
  pub fn get_all(&self, k: &str) -> Vec<&str> {
    #[cfg(not(target_arch = "wasm32"))]
    {
      self.inner.get_all(k).filter_map(|v| v.to_str().ok()).collect()
    }
    #[cfg(target_arch = "wasm32")]
    {
      self.inner.get(&k.to_ascii_lowercase()).map(|v| v.iter().map(String::as_str).collect()).unwrap_or_default()
    }
  }
  pub fn has(&self, k: &str) -> bool {
    #[cfg(not(target_arch = "wasm32"))]
    {
      self.inner.contains_key(k)
    }
    #[cfg(target_arch = "wasm32")]
    {
      self.inner.contains_key(&k.to_ascii_lowercase())
    }
  }
  pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
    #[cfg(not(target_arch = "wasm32"))]
    {
      self.inner.iter().filter_map(|(k, v)| Some((k.as_str(), v.to_str().ok()?)))
    }
    #[cfg(target_arch = "wasm32")]
    {
      self.inner.iter().flat_map(|(k, vs)| vs.iter().map(move |v| (k.as_str(), v.as_str())))
    }
  }
  pub fn get_first(&self, k: &str) -> Option<&str> {
    #[cfg(not(target_arch = "wasm32"))]
    {
      self.inner.get_all(k).find_map(|v| v.to_str().ok())
    }
    #[cfg(target_arch = "wasm32")]
    {
      self.inner.get(&k.to_ascii_lowercase()).and_then(|v| v.first()).map(String::as_str)
    }
  }
  fn get_cow(&self, k: &str) -> Option<Cow<'_, str>> {
    #[cfg(not(target_arch = "wasm32"))]
    {
      let mut it = self.inner.get_all(k).filter_map(|v| v.to_str().ok());
      let first = it.next()?;
      let Some(second) = it.next() else {
        return Some(Cow::Borrowed(first));
      };
      let mut out = String::with_capacity(first.len() + 2 + second.len());
      out.push_str(first);
      out.push_str(", ");
      out.push_str(second);
      for v in it {
        out.push_str(", ");
        out.push_str(v);
      }
      Some(Cow::Owned(out))
    }
    #[cfg(target_arch = "wasm32")]
    {
      let vals = self.inner.get(&k.to_ascii_lowercase())?;
      match vals.as_slice() {
        [] => None,
        [only] => Some(Cow::Borrowed(only.as_str())),
        many => Some(Cow::Owned(many.join(", "))),
      }
    }
  }
  pub fn get(&self, k: &str) -> Option<String> {
    self.get_cow(k).map(Cow::into_owned)
  }
  #[cfg(all(not(target_arch = "wasm32"), any(feature = "static-files", feature = "compression")))]
  fn append_vary_accept_encoding(&mut self) {
    let has_ae = self.inner.get_all("vary").filter_map(|v| v.to_str().ok()).any(|v| v.split(',').any(|p| p.trim() == "*" || p.trim().eq_ignore_ascii_case("accept-encoding")));
    if !has_ae {
      self.append_str("vary", "Accept-Encoding");
    }
  }
}

enum IncomingBody {
  Empty,
  Buffered(InnerBytes),
  #[cfg(not(target_arch = "wasm32"))]
  NativeStream(BoxNativeByteStream),
  Consumed,
}

pub enum FinalizedBody {
  Empty,
  Head { content_length: Option<u64> },
  Bytes(Bytes),
  Stream { stream: Mutex<BoxByteStream>, content_length: Option<u64> },
}
impl FinalizedBody {
  fn from_bytes(b: Bytes) -> Self {
    if b.is_empty() { Self::Empty } else { Self::Bytes(b) }
  }
}

pub struct HttpResponseData {
  pub status: u16,
  pub status_text: Option<String>,
  pub headers: Headers,
  pub body: FinalizedBody,
  pub force_close: bool,
}
impl HttpResponseData {
  pub fn new(status: u16, body: impl Into<Bytes>) -> Self {
    Self { status, status_text: None, headers: Headers::new(), body: FinalizedBody::from_bytes(body.into()), force_close: false }
  }
  pub fn text(status: u16, text: impl Into<String>) -> Self {
    Self::new(status, text.into().into_bytes()).with_header("content-type", "text/plain; charset=utf-8")
  }
  pub fn with_header(mut self, k: impl AsRef<str>, v: impl Into<String>) -> Self {
    self.headers.set(k, v);
    self
  }
}

#[derive(Default)]
struct Extensions(RwLock<Option<HashMap<TypeId, Arc<dyn Any + Send + Sync>>>>);

fn canonical_method(m: &str) -> Cow<'static, str> {
  match m {
    "GET" => Cow::Borrowed("GET"),
    "POST" => Cow::Borrowed("POST"),
    "PUT" => Cow::Borrowed("PUT"),
    "PATCH" => Cow::Borrowed("PATCH"),
    "DELETE" => Cow::Borrowed("DELETE"),
    "HEAD" => Cow::Borrowed("HEAD"),
    "OPTIONS" => Cow::Borrowed("OPTIONS"),
    "TRACE" => Cow::Borrowed("TRACE"),
    "CONNECT" => Cow::Borrowed("CONNECT"),
    _ => Cow::Owned(m.to_ascii_uppercase()),
  }
}

fn empty_params() -> Arc<RouteParams> {
  static EMPTY: LazyLock<Arc<RouteParams>> = LazyLock::new(Arc::default);
  Arc::clone(&EMPTY)
}

struct RequestInner {
  method: Cow<'static, str>,
  url: String,
  path_len: usize,
  query: OnceLock<Vec<(String, String)>>,
  headers: Headers,
  body: Mutex<IncomingBody>,
  body_limit: Mutex<BodyLimit>,
  remote_ip: Option<std::net::IpAddr>,
  remote_addr: OnceLock<String>,
  cookies: OnceLock<HashMap<String, String>>,
  extensions: Extensions,
  valid_target: bool,
}

#[derive(Clone)]
pub struct Request {
  inner: Arc<RequestInner>,
  params: Arc<RouteParams>,
}
impl Request {
  pub fn new(m: impl Into<String>, u: impl Into<String>, h: Headers, b: Option<Vec<u8>>, lim: BodyLimit) -> Self {
    let inc = b.filter(|x| !x.is_empty()).map_or(IncomingBody::Empty, |x| IncomingBody::Buffered(x.into()));
    let method = canonical_method(&m.into());
    let url = u.into();
    let valid_target = is_valid_request_target(&method, &url);
    Self::build(method, url, h, inc, lim, None, valid_target)
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn from_ntex(m: &str, url: String, h: Headers, body: IncomingBody, lim: BodyLimit, remote_ip: Option<std::net::IpAddr>) -> Self {
    Self::build(canonical_method(m), url, h, body, lim, remote_ip, true)
  }
  fn build(method: Cow<'static, str>, url: String, headers: Headers, body: IncomingBody, lim: BodyLimit, remote_ip: Option<std::net::IpAddr>, valid_target: bool) -> Self {
    let path_len = url.find('?').unwrap_or(url.len());
    let inner = RequestInner {
      method,
      url,
      path_len,
      query: OnceLock::new(),
      headers,
      body: Mutex::new(body),
      body_limit: Mutex::new(lim),
      remote_ip,
      remote_addr: OnceLock::new(),
      cookies: OnceLock::new(),
      extensions: Extensions::default(),
      valid_target,
    };
    Self { inner: Arc::new(inner), params: empty_params() }
  }
  pub fn has_valid_target(&self) -> bool {
    self.inner.valid_target
  }
  pub fn method(&self) -> &str {
    &self.inner.method
  }
  pub fn url(&self) -> &str {
    &self.inner.url
  }
  pub fn path(&self) -> &str {
    &self.inner.url[..self.inner.path_len]
  }
  pub fn query(&self) -> &[(String, String)] {
    if self.inner.path_len == self.inner.url.len() {
      return &[];
    }
    self.inner.query.get_or_init(|| url::form_urlencoded::parse(&self.inner.url.as_bytes()[self.inner.path_len + 1..]).into_owned().collect()).as_slice()
  }
  pub fn query_param(&self, key: &str) -> Option<&str> {
    self.query().iter().find_map(|(k, v)| (k == key).then_some(v.as_str()))
  }
  pub fn query_as<T: DeserializeOwned>(&self) -> Res<T> {
    let raw = if self.inner.path_len == self.inner.url.len() { "" } else { &self.inner.url[self.inner.path_len + 1..] };
    serde_urlencoded::from_str(raw).map_err(|e| herr_code(400, e.to_string(), "INVALID_QUERY"))
  }
  pub fn remote_addr(&self) -> Option<&str> {
    self.inner.remote_ip.map(|ip| self.inner.remote_addr.get_or_init(|| ip.to_string()).as_str())
  }
  #[cfg(all(not(target_arch = "wasm32"), feature = "rate-limit"))]
  fn remote_ip(&self) -> Option<std::net::IpAddr> {
    self.inner.remote_ip
  }
  pub fn headers(&self) -> &Headers {
    &self.inner.headers
  }
  pub fn header(&self, k: &str) -> Option<String> {
    self.inner.headers.get(k)
  }
  pub fn accepts<'a>(&self, offered: &'a [&'a str]) -> Option<&'a str> {
    let accept = self.inner.headers.get_cow("accept");
    http::accept::negotiate_media_type(accept.as_deref(), offered)
  }
  pub fn params(&self) -> &RouteParams {
    &self.params
  }
  pub fn param(&self, k: &str) -> Option<String> {
    self.params.get(k).map(str::to_owned)
  }
  pub fn param_as<T: FromStr>(&self, key: &str) -> Res<T>
  where
    T::Err: Display,
  {
    let val = self.params.get(key).ok_or_else(|| herr_code(400, format!("missing route parameter: {key}"), "INVALID_PARAM"))?;
    val.parse::<T>().map_err(|e| herr_code(400, format!("invalid route parameter '{key}': {e}"), "INVALID_PARAM"))
  }
  pub fn params_as<T: DeserializeOwned>(&self) -> Res<T> {
    let encoded = serde_urlencoded::to_string(&self.params.named).map_err(|e| herr_code(400, e.to_string(), "INVALID_PARAM"))?;
    serde_urlencoded::from_str(&encoded).map_err(|e| herr_code(400, e.to_string(), "INVALID_PARAM"))
  }
  pub fn insert_ext<T: Send + Sync + 'static>(&self, value: T) -> Option<Arc<T>> {
    let mut g = write(&self.inner.extensions.0);
    g.get_or_insert_with(HashMap::new).insert(TypeId::of::<T>(), Arc::new(value)).and_then(|prev| prev.downcast::<T>().ok())
  }
  pub fn ext<T: Send + Sync + 'static>(&self) -> Option<Arc<T>> {
    let g = read(&self.inner.extensions.0);
    g.as_ref().and_then(|m| m.get(&TypeId::of::<T>())).and_then(|v| Arc::clone(v).downcast::<T>().ok())
  }
  pub fn remove_ext<T: Send + Sync + 'static>(&self) -> Option<Arc<T>> {
    let mut g = write(&self.inner.extensions.0);
    g.as_mut().and_then(|m| m.remove(&TypeId::of::<T>())).and_then(|v| v.downcast::<T>().ok())
  }
  pub fn has_ext<T: 'static>(&self) -> bool {
    let g = read(&self.inner.extensions.0);
    g.as_ref().is_some_and(|m| m.contains_key(&TypeId::of::<T>()))
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn with_params(&self, p: RouteParams) -> Self {
    Self { inner: Arc::clone(&self.inner), params: Arc::new(p) }
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn set_body_limit(&self, lim: BodyLimit) {
    *lock(&self.inner.body_limit) = lim;
  }
  pub fn cookies(&self) -> &HashMap<String, String> {
    self.inner.cookies.get_or_init(|| {
      let mut m = HashMap::new();
      for v in self.inner.headers.get_all("cookie") {
        http::cookie::parse_cookie_header_into(v, &mut m);
      }
      m
    })
  }
  pub fn cookie(&self, name: &str) -> Option<&str> {
    self.cookies().get(name).map(String::as_str)
  }
  fn effective_body_limit(&self) -> Option<usize> {
    match *lock(&self.inner.body_limit) {
      BodyLimit::Bytes(n) if n > 0 => Some(n),
      _ => None,
    }
  }
  pub async fn stream(&self) -> Res<BoxByteStream> {
    let lim = self.effective_body_limit();
    match std::mem::replace(&mut *lock(&self.inner.body), IncomingBody::Consumed) {
      IncomingBody::Empty => Ok(Box::pin(stream::empty())),
      IncomingBody::Buffered(b) if lim.is_some_and(|m| b.len() > m) => Err(payload_too_large()),
      IncomingBody::Buffered(b) => {
        #[cfg(not(target_arch = "wasm32"))]
        let b = Bytes::from_owner(b);
        Ok(Box::pin(stream::once(async move { Ok(b) })))
      }
      #[cfg(not(target_arch = "wasm32"))]
      IncomingBody::NativeStream(s) => {
        let Some(max) = lim else {
          return Ok(Box::pin(s.map(|item| item.map(Bytes::from_owner))));
        };
        Ok(Box::pin(stream::unfold((Some(s), 0usize), move |(s, mut seen)| async move {
          let mut s = s?;
          match s.next().await? {
            Ok(c) if seen.saturating_add(c.len()) > max => Some((Err(payload_too_large()), (None, seen))),
            Ok(c) => {
              seen += c.len();
              Some((Ok(Bytes::from_owner(c)), (Some(s), seen)))
            }
            Err(e) => Some((Err(e), (None, seen))),
          }
        })))
      }
      IncomingBody::Consumed => Err(ServerError::internal("request body already consumed")),
    }
  }
  pub async fn bytes(&self) -> Res<Vec<u8>> {
    let lim = self.effective_body_limit();
    let body = std::mem::replace(&mut *lock(&self.inner.body), IncomingBody::Consumed);
    match body {
      IncomingBody::Empty => Ok(Vec::new()),
      IncomingBody::Buffered(b) if lim.is_some_and(|m| b.len() > m) => Err(payload_too_large()),
      IncomingBody::Buffered(b) => {
        #[cfg(not(target_arch = "wasm32"))]
        {
          Ok(b.to_vec())
        }
        #[cfg(target_arch = "wasm32")]
        {
          Ok(b.into())
        }
      }
      #[cfg(not(target_arch = "wasm32"))]
      IncomingBody::NativeStream(mut s) => {
        let mut out = Vec::new();
        while let Some(c) = s.next().await {
          let chunk = c?;
          if lim.is_some_and(|max| out.len().saturating_add(chunk.len()) > max) {
            return Err(payload_too_large());
          }
          out.extend_from_slice(&chunk);
        }
        Ok(out)
      }
      IncomingBody::Consumed => Err(ServerError::internal("request body already consumed")),
    }
  }
  pub async fn text(&self) -> Res<String> {
    String::from_utf8(self.bytes().await?).map_err(|e| herr(400, format!("invalid UTF-8: {e}")))
  }
  pub async fn json<T: DeserializeOwned>(&self) -> Res<T> {
    http::from_json_slice(&self.bytes().await?).map_err(|e| herr_code(400, e, "INVALID_JSON"))
  }
  pub async fn postcard<T: DeserializeOwned>(&self) -> Res<T> {
    decode_postcard_bounded(&self.bytes().await?).map_err(|e| match e {
      PostcardDecodeError::PayloadTooLarge { .. } => payload_too_large(),
      other => herr_code(400, other.to_string(), "INVALID_POSTCARD"),
    })
  }
  fn check_form_content_type(&self) -> Res<()> {
    let Some(ct) = self.inner.headers.get_first("content-type") else {
      return Ok(());
    };
    let m = ct.split(';').next().unwrap_or("").trim();
    if !m.is_empty() && !m.eq_ignore_ascii_case("application/x-www-form-urlencoded") {
      return Err(herr(415, "Unsupported Media Type"));
    }
    Ok(())
  }
  pub async fn form(&self) -> Res<Vec<(String, String)>> {
    self.check_form_content_type()?;
    Ok(url::form_urlencoded::parse(&self.bytes().await?).into_owned().collect())
  }
  pub async fn form_as<T: DeserializeOwned>(&self) -> Res<T> {
    self.check_form_content_type()?;
    let bytes = self.bytes().await?;
    serde_urlencoded::from_bytes(&bytes).map_err(|e| herr_code(400, e.to_string(), "INVALID_FORM"))
  }
  pub async fn multipart(&self) -> Res<Multipart> {
    self.multipart_with_limits(MultipartLimits::default()).await
  }
  pub async fn multipart_with_limits(&self, limits: MultipartLimits) -> Res<Multipart> {
    let boundary = parse_multipart_boundary(self.inner.headers.get_first("content-type"))?;
    let stream = self.stream().await?;
    Ok(Multipart::from_stream(stream, boundary, limits))
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MultipartLimits {
  pub max_fields: usize,
  pub max_header_bytes: usize,
  pub max_field_bytes: Option<usize>,
}
impl Default for MultipartLimits {
  fn default() -> Self {
    Self { max_fields: 128, max_header_bytes: 16_384, max_field_bytes: None }
  }
}
impl MultipartLimits {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn with_max_fields(mut self, n: usize) -> Self {
    self.max_fields = n;
    self
  }
  pub fn with_max_header_bytes(mut self, n: usize) -> Self {
    self.max_header_bytes = n;
    self
  }
  pub fn with_max_field_bytes(mut self, n: usize) -> Self {
    self.max_field_bytes = Some(n);
    self
  }
}

fn bad_multipart(msg: &str) -> ServerError {
  herr_code(400, msg, "INVALID_MULTIPART")
}

fn split_unquoted(s: &str, delim: u8) -> impl Iterator<Item = &str> {
  let bytes = s.as_bytes();
  let (mut pos, mut done) = (0usize, false);
  std::iter::from_fn(move || {
    if done {
      return None;
    }
    let start = pos;
    let (mut in_quotes, mut escaped) = (false, false);
    while pos < bytes.len() {
      let b = bytes[pos];
      if in_quotes {
        if escaped {
          escaped = false;
        } else if b == b'\\' {
          escaped = true;
        } else if b == b'"' {
          in_quotes = false;
        }
      } else if b == b'"' {
        in_quotes = true;
      } else if b == delim {
        let part = &s[start..pos];
        pos += 1;
        return Some(part);
      }
      pos += 1;
    }
    done = true;
    Some(&s[start..])
  })
}

fn unquote_param_strict(v: &str) -> Result<Cow<'_, str>, &'static str> {
  let Some(rest) = v.strip_prefix('"') else {
    return Ok(Cow::Borrowed(v));
  };
  let mut buf = String::new();
  let mut chars = rest.char_indices();
  while let Some((i, ch)) = chars.next() {
    match ch {
      '\\' => {
        let Some((_, esc)) = chars.next() else {
          return Err("unterminated escape in header parameter");
        };
        if buf.is_empty() {
          buf.push_str(&rest[..i]);
        }
        buf.push(esc);
      }
      '"' => {
        if chars.next().is_some() {
          return Err("trailing characters after quoted header parameter");
        }
        return Ok(if buf.is_empty() { Cow::Borrowed(&rest[..i]) } else { Cow::Owned(buf) });
      }
      _ if !buf.is_empty() => buf.push(ch),
      _ => {}
    }
  }
  Err("unterminated quoted header parameter")
}

fn parse_header_params(s: &str) -> Res<Vec<(String, String)>> {
  let mut out = Vec::new();
  for part in split_unquoted(s, b';') {
    let part = part.trim_matches([' ', '\t']);
    let Some((key, val)) = part.split_once('=') else {
      continue;
    };
    let key = key.trim();
    let val = unquote_param_strict(val.trim_matches([' ', '\t'])).map_err(bad_multipart)?;
    if !key.is_empty() {
      out.push((key.to_ascii_lowercase(), val.into_owned()));
    }
  }
  Ok(out)
}

fn parse_multipart_boundary(content_type: Option<&str>) -> Res<String> {
  let ct = content_type.ok_or_else(|| herr(415, "Unsupported Media Type"))?;
  let (media, rest) = ct.split_once(';').unwrap_or((ct, ""));
  if !media.trim().eq_ignore_ascii_case("multipart/form-data") {
    return Err(herr(415, "Unsupported Media Type"));
  }
  let params = parse_header_params(rest)?;
  let boundary = params.into_iter().find_map(|(k, v)| (k == "boundary").then_some(v)).ok_or_else(|| bad_multipart("missing multipart boundary"))?;
  if boundary.is_empty() || boundary.len() > 70 || boundary.ends_with(' ') || !boundary.bytes().all(|b| (0x21..=0x7e).contains(&b) || b == b' ') {
    return Err(bad_multipart("invalid multipart boundary"));
  }
  Ok(boundary)
}

fn parse_content_disposition(val: &str) -> Res<(Option<String>, Option<String>)> {
  let (_, rest) = val.split_once(';').unwrap_or((val, ""));
  let (mut name, mut file_name) = (None, None);
  for (k, v) in parse_header_params(rest)? {
    if k == "name" && name.is_none() {
      name = Some(v);
    } else if k == "filename" && file_name.is_none() {
      file_name = Some(v);
    }
  }
  Ok((name, file_name))
}

enum MultipartState {
  Preamble { discarded: bool },
  AfterBoundary,
  InField { read_bytes: usize },
  Finished,
}

pub struct Multipart {
  stream: BoxByteStream,
  buf: BytesMut,
  eof: bool,
  limits: MultipartLimits,
  fields_seen: usize,
  dash_len: usize,
  crlf_len: usize,
  dash_finder: memchr::memmem::Finder<'static>,
  crlf_finder: memchr::memmem::Finder<'static>,
  state: MultipartState,
}

impl Multipart {
  fn from_stream(stream: BoxByteStream, boundary: String, limits: MultipartLimits) -> Self {
    let dash = format!("--{boundary}");
    let crlf = format!("\r\n--{boundary}");
    let (dash_len, crlf_len) = (dash.len(), crlf.len());
    let dash_finder = memchr::memmem::Finder::new(dash.as_bytes()).into_owned();
    let crlf_finder = memchr::memmem::Finder::new(crlf.as_bytes()).into_owned();
    Self { stream, buf: BytesMut::new(), eof: false, limits, fields_seen: 0, dash_len, crlf_len, dash_finder, crlf_finder, state: MultipartState::Preamble { discarded: false } }
  }

  async fn fill_buf(&mut self) -> Res<bool> {
    if self.eof {
      return Ok(false);
    }
    loop {
      match self.stream.next().await {
        Some(Ok(chunk)) if chunk.is_empty() => continue,
        Some(Ok(chunk)) => {
          self.buf.extend_from_slice(&chunk);
          return Ok(true);
        }
        Some(Err(e)) => return Err(e),
        None => {
          self.eof = true;
          return Ok(false);
        }
      }
    }
  }

  async fn fill_or_eof(&mut self, eof_msg: &str) -> Res<()> {
    if self.fill_buf().await? { Ok(()) } else { Err(bad_multipart(eof_msg)) }
  }

  fn check_field_limit(&self, read_bytes: usize, add: usize) -> Res<()> {
    if self.limits.max_field_bytes.is_some_and(|m| read_bytes.saturating_add(add) > m) {
      return Err(payload_too_large());
    }
    Ok(())
  }

  async fn consume_preamble(&mut self) -> Res<()> {
    let mut discarded = match self.state {
      MultipartState::Preamble { discarded } => discarded,
      _ => return Ok(()),
    };
    loop {
      if let Some(pos) = self.dash_finder.find(&self.buf) {
        if (pos == 0 && !discarded) || (pos >= 2 && &self.buf[pos - 2..pos] == b"\r\n") {
          self.buf.advance(pos + self.dash_len);
          self.state = MultipartState::AfterBoundary;
          return Ok(());
        }
        self.buf.advance(pos + 1);
        discarded = true;
        continue;
      }
      let keep = self.dash_len + 1;
      if self.buf.len() > keep {
        self.buf.advance(self.buf.len() - keep);
        discarded = true;
      }
      self.state = MultipartState::Preamble { discarded };
      self.fill_or_eof("unexpected EOF before opening boundary").await?;
    }
  }

  async fn consume_after_boundary(&mut self) -> Res<bool> {
    let mut ws = 0usize;
    loop {
      while self.buf.first().is_some_and(|&b| b == b' ' || b == b'\t') {
        if ws >= self.limits.max_header_bytes {
          return Err(payload_too_large());
        }
        self.buf.advance(1);
        ws += 1;
      }
      if self.buf.len() >= 2 {
        if ws == 0 && self.buf.starts_with(b"--") {
          self.buf.advance(2);
          self.state = MultipartState::Finished;
          return Ok(false);
        }
        if self.buf.starts_with(b"\r\n") {
          self.buf.advance(2);
          return Ok(true);
        }
        return Err(bad_multipart("malformed multipart boundary delimiter"));
      }
      self.fill_or_eof("unexpected EOF after boundary").await?;
    }
  }

  async fn read_part_headers(&mut self) -> Res<(Option<String>, Option<String>, Option<String>, Headers)> {
    while self.buf.len() < 2 {
      self.fill_or_eof("unexpected EOF in part headers").await?;
    }
    if self.buf.starts_with(b"\r\n") {
      self.buf.advance(2);
      return Ok((None, None, None, Headers::new()));
    }
    let mut scan_offset = 0usize;
    let idx = loop {
      if let Some(rel) = memchr::memmem::find(&self.buf[scan_offset..], b"\r\n\r\n") {
        let pos = scan_offset + rel;
        if pos > self.limits.max_header_bytes {
          return Err(payload_too_large());
        }
        break pos;
      }
      if self.buf.len() > self.limits.max_header_bytes {
        return Err(payload_too_large());
      }
      scan_offset = self.buf.len().saturating_sub(3);
      self.fill_or_eof("unexpected EOF in part headers").await?;
    };
    let raw = self.buf.split_to(idx);
    self.buf.advance(4);
    let text = std::str::from_utf8(&raw).map_err(|_| bad_multipart("non-UTF-8 multipart part headers"))?;
    let mut headers = Headers::new();
    let (mut name, mut file_name, mut content_type) = (None, None, None);
    for line in text.split("\r\n") {
      let Some((k, v)) = line.split_once(':') else {
        return Err(bad_multipart("malformed multipart part header"));
      };
      let (k, v) = (k.trim(), v.trim());
      if !is_valid_http_token(k) {
        return Err(bad_multipart("invalid multipart part header name"));
      }
      headers.append(k, v);
      if k.eq_ignore_ascii_case("content-disposition") {
        let (n, f) = parse_content_disposition(v)?;
        name = n;
        file_name = f;
      } else if k.eq_ignore_ascii_case("content-type") && content_type.is_none() {
        content_type = Some(v.to_owned());
      }
    }
    Ok((name, file_name, content_type, headers))
  }

  async fn next_field_chunk(&mut self) -> Res<Option<Bytes>> {
    loop {
      let MultipartState::InField { mut read_bytes } = self.state else {
        return Ok(None);
      };
      if let Some(pos) = self.crlf_finder.find(&self.buf) {
        if pos == 0 {
          self.buf.advance(self.crlf_len);
          self.state = MultipartState::AfterBoundary;
          return Ok(None);
        }
        self.check_field_limit(read_bytes, pos)?;
        let chunk = self.buf.split_to(pos).freeze();
        self.buf.advance(self.crlf_len);
        self.state = MultipartState::AfterBoundary;
        return Ok(Some(chunk));
      }
      let safe = self.buf.len().saturating_sub(self.crlf_len - 1);
      if safe > 0 {
        self.check_field_limit(read_bytes, safe)?;
        read_bytes += safe;
        self.state = MultipartState::InField { read_bytes };
        return Ok(Some(self.buf.split_to(safe).freeze()));
      }
      self.fill_or_eof("unexpected EOF before closing boundary").await?;
    }
  }

  pub async fn next_field(&mut self) -> Res<Option<MultipartField<'_>>> {
    if matches!(self.state, MultipartState::InField { .. }) {
      while self.next_field_chunk().await?.is_some() {}
    }
    match self.state {
      MultipartState::Finished => return Ok(None),
      MultipartState::Preamble { .. } => self.consume_preamble().await?,
      MultipartState::AfterBoundary | MultipartState::InField { .. } => {}
    }
    if !self.consume_after_boundary().await? {
      return Ok(None);
    }
    if self.fields_seen >= self.limits.max_fields {
      return Err(payload_too_large());
    }
    self.fields_seen += 1;
    let (name, file_name, content_type, headers) = self.read_part_headers().await?;
    self.state = MultipartState::InField { read_bytes: 0 };
    Ok(Some(MultipartField { multipart: self, name, file_name, content_type, headers }))
  }
}

pub struct MultipartField<'a> {
  multipart: &'a mut Multipart,
  name: Option<String>,
  file_name: Option<String>,
  content_type: Option<String>,
  headers: Headers,
}

impl MultipartField<'_> {
  pub fn name(&self) -> Option<&str> {
    self.name.as_deref()
  }
  pub fn file_name(&self) -> Option<&str> {
    self.file_name.as_deref()
  }
  pub fn content_type(&self) -> Option<&str> {
    self.content_type.as_deref()
  }
  pub fn headers(&self) -> &Headers {
    &self.headers
  }
  pub async fn chunk(&mut self) -> Res<Option<Bytes>> {
    self.multipart.next_field_chunk().await
  }
  pub async fn bytes(mut self) -> Res<Bytes> {
    let mut out = BytesMut::new();
    while let Some(c) = self.chunk().await? {
      out.extend_from_slice(&c);
    }
    Ok(out.freeze())
  }
  pub async fn text(self) -> Res<String> {
    let b = self.bytes().await?;
    String::from_utf8(b.to_vec()).map_err(|e| herr(400, format!("invalid UTF-8: {e}")))
  }
}

#[derive(Clone)]
pub struct Response {
  inner: Arc<Mutex<(HttpResponseData, bool)>>,
}
impl Default for Response {
  fn default() -> Self {
    Self::new()
  }
}
impl Response {
  pub fn new() -> Self {
    Self { inner: Arc::new(Mutex::new((HttpResponseData::new(200, Bytes::new()), false))) }
  }
  pub fn status(&self, s: u16) -> &Self {
    lock(&self.inner).0.status = s;
    self
  }
  pub fn status_code(&self) -> u16 {
    lock(&self.inner).0.status
  }
  pub fn status_text(&self) -> String {
    let g = lock(&self.inner);
    g.0.status_text.clone().unwrap_or_else(|| crate::protocol::default_status_message(g.0.status).to_owned())
  }
  pub fn header(&self, name: impl AsRef<str>) -> Option<String> {
    lock(&self.inner).0.headers.get(name.as_ref())
  }
  pub fn has_header(&self, name: impl AsRef<str>) -> bool {
    lock(&self.inner).0.headers.has(name.as_ref())
  }
  pub fn remove_header(&self, name: impl AsRef<str>) -> &Self {
    lock(&self.inner).0.headers.delete(name.as_ref());
    self
  }
  fn set_header_str(&self, n: &str, v: &str) -> &Self {
    lock(&self.inner).0.headers.set_str(n, v);
    self
  }
  pub fn set_header(&self, n: impl AsRef<str>, v: impl Into<String>) -> &Self {
    lock(&self.inner).0.headers.set(n, v);
    self
  }
  pub fn append_header(&self, n: impl AsRef<str>, v: impl Into<String>) -> &Self {
    lock(&self.inner).0.headers.append(n, v);
    self
  }
  #[cfg(all(not(target_arch = "wasm32"), feature = "static-files"))]
  fn append_vary_accept_encoding(&self) {
    lock(&self.inner).0.headers.append_vary_accept_encoding();
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn reset_for_error(&self) {
    let mut g = lock(&self.inner);
    g.1 = false;
    g.0.status = 200;
    g.0.status_text = None;
    g.0.body = FinalizedBody::Empty;
    g.0.headers.retain_keys(|k| {
      matches!(
        k,
        "access-control-allow-origin"
          | "access-control-allow-credentials"
          | "access-control-expose-headers"
          | "access-control-allow-methods"
          | "access-control-allow-headers"
          | "access-control-max-age"
          | "vary"
      )
    });
  }
  pub fn is_finalized(&self) -> bool {
    lock(&self.inner).1
  }
  fn set_defaults(&self, pairs: &[(&str, &str)]) {
    let mut g = lock(&self.inner);
    for &(k, v) in pairs {
      if !g.0.headers.has(k) {
        g.0.headers.set_str(k, v);
      }
    }
  }
  fn finish(&self, body: FinalizedBody) -> &Self {
    let mut g = lock(&self.inner);
    (g.0.body, g.1) = (body, true);
    self
  }
  pub fn bytes(&self, d: impl Into<Bytes>) -> &Self {
    self.finish(FinalizedBody::from_bytes(d.into()))
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub fn native_bytes(&self, d: impl Into<NativeBytes>) -> &Self {
    self.bytes(Bytes::from_owner(d.into()))
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub fn native_stream(&self, s: BoxNativeByteStream) -> &Self {
    self.stream(Box::pin(s.map(|r| r.map(Bytes::from_owner))))
  }
  pub fn text(&self, text: impl Into<String>) -> &Self {
    self.set_defaults(&[("content-type", "text/plain; charset=utf-8")]);
    self.bytes(text.into().into_bytes())
  }
  pub fn json<T: Serialize>(&self, v: &T) -> Res<&Self> {
    let b = http::to_json_vec(v).map_err(ServerError::internal)?;
    self.set_header_str("content-type", "application/json").bytes(b);
    Ok(self)
  }
  pub fn postcard<T: Serialize>(&self, value: &T) -> Res<&Self> {
    let b = postcard::to_allocvec(value)?;
    self.set_header_str("content-type", crate::protocol::POSTCARD_CONTENT_TYPE).bytes(b);
    Ok(self)
  }
  /// Appends a formatted `Set-Cookie` header using `http::cookie::format_set_cookie`.
  pub fn set_cookie(&self, name: &str, value: &str, options: &http::cookie::CookieOptions) -> Res<&Self> {
    let header = http::cookie::format_set_cookie(name, value, options)?;
    Ok(self.append_header("set-cookie", header))
  }
  /// Appends a `Set-Cookie` header expiring `name` (`Max-Age=0`) while preserving scope attributes from `options`.
  pub fn clear_cookie(&self, name: &str, options: &http::cookie::CookieOptions) -> Res<&Self> {
    let mut clear_opts = options.clone();
    clear_opts.max_age = Some(0);
    self.set_cookie(name, "", &clear_opts)
  }
  /// Sends a `204 No Content` response, clearing `content-type` and `content-length` and finalizing an empty body.
  pub fn no_content(&self) -> &Self {
    let mut g = lock(&self.inner);
    g.0.status = 204;
    g.0.headers.delete("content-type");
    g.0.headers.delete("content-length");
    (g.0.body, g.1) = (FinalizedBody::Empty, true);
    self
  }
  /// Sends a `303 See Other` redirect to `location`, finalizing the response with an empty body.
  pub fn redirect(&self, location: impl AsRef<str>) -> Res<&Self> {
    self.redirect_with_status(303, location)
  }
  /// Sends a `307 Temporary Redirect` to `location`, preserving the HTTP method and body.
  pub fn redirect_temporary(&self, location: impl AsRef<str>) -> Res<&Self> {
    self.redirect_with_status(307, location)
  }
  /// Sends a `308 Permanent Redirect` to `location`, preserving the HTTP method and body.
  pub fn redirect_permanent(&self, location: impl AsRef<str>) -> Res<&Self> {
    self.redirect_with_status(308, location)
  }
  /// Sends a redirect with an explicit 3xx HTTP `status` and `Location` header.
  /// Rejects non-3xx statuses, empty locations, and ASCII control characters (including CR/LF).
  pub fn redirect_with_status(&self, status: u16, location: impl AsRef<str>) -> Res<&Self> {
    if !(300..=399).contains(&status) {
      return Err(ServerError::internal("invalid redirect status"));
    }
    let loc = location.as_ref();
    if loc.is_empty() || loc.bytes().any(|b| b < 0x20 || b == 0x7f) {
      return Err(ServerError::internal("invalid redirect location"));
    }
    Ok(self.status(status).set_header_str("location", loc).finish(FinalizedBody::Empty))
  }
  pub fn stream(&self, s: BoxByteStream) -> &Self {
    self.finish(FinalizedBody::Stream { stream: Mutex::new(s), content_length: None })
  }
  fn html_headers(&self) {
    self.set_defaults(&[("content-type", "text/html; charset=utf-8"), ("x-content-type-options", "nosniff"), ("cache-control", "no-store")]);
  }
  pub fn set_html(&self, html: impl Into<String>) -> &Self {
    self.html_headers();
    self.bytes(html.into().into_bytes())
  }
  #[cfg(feature = "ssr")]
  fn apply_ssr_options(&self, opts: &cordis_ssr::RenderOptions) {
    if let Some(status) = opts.response.status() {
      self.status(status);
    }
    opts.response.apply_headers(
      |k, v| {
        self.set_header(k, v);
      },
      |k, v| {
        self.append_header(k, v);
      },
    );
    opts.response.seal();
    if let Some(nonce) = opts.nonce.as_deref().filter(|n| !n.is_empty() && n.bytes().all(|b| !b.is_ascii_control() && !b.is_ascii_whitespace() && b != b'\'' && b != b';')) {
      let csp = format!("script-src 'nonce-{nonce}'");
      self.set_defaults(&[("content-security-policy", &csp)]);
    }
    self.html_headers();
  }
  #[cfg(feature = "ssr")]
  pub fn set_html_with_options(&self, html: impl Into<String>, opts: &cordis_ssr::RenderOptions) -> &Self {
    self.apply_ssr_options(opts);
    self.bytes(html.into().into_bytes())
  }
  #[cfg(feature = "ssr")]
  pub fn set_html_stream_with_options(&self, html: cordis_ssr::Html, opts: cordis_ssr::RenderOptions) -> &Self {
    self.apply_ssr_options(&opts);
    self.stream(cordis_ssr::into_box_byte_stream(html, opts, |e| ServerError::internal(e.to_string())))
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn apply_data(&self, d: HttpResponseData) {
    let mut g = lock(&self.inner);
    g.0.status = d.status;
    g.0.status_text = d.status_text.or_else(|| g.0.status_text.take());
    for (k, v) in &d.headers.inner {
      g.0.headers.inner.append(k.clone(), v.clone());
    }
    (g.0.body, g.1) = (d.body, true);
  }
  pub fn finalize(&self) -> HttpResponseData {
    let mut g = lock(&self.inner);
    g.1 = true;
    let st = g.0.status;
    std::mem::replace(&mut g.0, HttpResponseData::new(st, Bytes::new()))
  }
}

use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RoutePath(String);
impl RoutePath {
  pub fn new(raw: impl AsRef<str>) -> Self {
    let t = raw.as_ref().trim().trim_matches('/');
    Self(if t.is_empty() { "/".into() } else { format!("/{t}") })
  }
  pub fn as_str(&self) -> &str {
    &self.0
  }
}
impl From<&str> for RoutePath {
  fn from(s: &str) -> Self {
    Self::new(s)
  }
}
impl From<String> for RoutePath {
  fn from(s: String) -> Self {
    Self::new(s)
  }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RouteParams {
  pub named: BTreeMap<String, String>,
  pub wildcard: Option<String>,
}
impl RouteParams {
  pub fn get(&self, key: &str) -> Option<&str> {
    self.named.get(key).map(String::as_str)
  }
}

fn parse_qvalue(s: &str) -> Option<f32> {
  match s {
    "0" => Some(0.0),
    "1" => Some(1.0),
    _ if let Some(f) = s.strip_prefix("0.") => (f.len() <= 3 && f.bytes().all(|b| b.is_ascii_digit())).then(|| s.parse().ok()).flatten(),
    _ if let Some(f) = s.strip_prefix("1.") => (f.len() <= 3 && f.bytes().all(|b| b == b'0')).then_some(1.0),
    _ => None,
  }
}

fn parse_encoding_items(h: &str) -> impl Iterator<Item = (&str, f32)> {
  h.split(',').filter_map(|item| {
    let (k, r) = item.split_once(';').unwrap_or((item, ""));
    let k = k.trim();
    if k.is_empty() {
      return None;
    }
    let q = match r.split(';').find_map(|p| {
      let (pk, pv) = p.trim().split_once('=')?;
      pk.trim().eq_ignore_ascii_case("q").then(|| parse_qvalue(pv.trim()))
    }) {
      Some(v) => v?,
      None => 1.0,
    };
    Some((k, q))
  })
}

#[cfg(not(target_arch = "wasm32"))]
mod native_rt {
  use super::{BoxByteStream, RouteParams, RoutePath, ServerError, http, parse_encoding_items, protocol};
  use bytes::Bytes;
  use futures_util::{Stream, StreamExt, stream};
  use std::borrow::Cow;
  use std::collections::{BTreeMap, BTreeSet, HashMap};
  use std::pin::Pin;

  const M_GET: u16 = 1 << 0;
  const M_HEAD: u16 = 1 << 1;
  const M_POST: u16 = 1 << 2;
  const M_PUT: u16 = 1 << 3;
  const M_PATCH: u16 = 1 << 4;
  const M_DELETE: u16 = 1 << 5;
  const M_OPTIONS: u16 = 1 << 6;
  const M_TRACE: u16 = 1 << 7;
  const M_CONNECT: u16 = 1 << 8;
  const M_ALL: u16 = 1 << 9;
  const M_CUSTOM: u16 = 1 << 10;

  fn next_seg(s: &str) -> Option<(&str, &str)> {
    let s = s.trim_start_matches('/');
    if s.is_empty() {
      return None;
    }
    Some(s.split_once('/').map_or((s, ""), |(h, r)| (h, r.trim_start_matches('/'))))
  }

  fn path_segs(raw: &str) -> Vec<&str> {
    let t = raw.trim().trim_matches('/');
    if t.is_empty() { Vec::new() } else { t.split('/').filter(|s| !s.is_empty()).collect() }
  }

  fn normalize_rel_path(path: &str) -> Cow<'_, str> {
    let trimmed = path.trim().trim_matches('/');
    if trimmed.contains("//") { Cow::Owned(path_segs(trimmed).join("/")) } else { Cow::Borrowed(trimmed) }
  }

  fn decode_wildcard(remaining: &str) -> Cow<'_, str> {
    match normalize_rel_path(remaining) {
      Cow::Borrowed(s) => http::decode_percent_lenient(s),
      Cow::Owned(s) => Cow::Owned(http::decode_percent_lenient(&s).into_owned()),
    }
  }

  fn method_bit(m: &str) -> u16 {
    match m {
      "get" => M_GET,
      "head" => M_HEAD,
      "post" => M_POST,
      "put" => M_PUT,
      "patch" => M_PATCH,
      "delete" => M_DELETE,
      "options" => M_OPTIONS,
      "trace" => M_TRACE,
      "connect" => M_CONNECT,
      "all" => M_ALL,
      _ => M_CUSTOM,
    }
  }

  fn request_match_mask(m: &str) -> u16 {
    match m {
      "head" => M_HEAD | M_GET | M_ALL,
      "all" => M_ALL,
      other => method_bit(other) | M_ALL,
    }
  }

  fn method_matches(entry_mask: u16, entry_method: &str, req_mask: u16, req_method: &str) -> bool {
    (entry_mask & req_mask) != 0 && (entry_mask != M_CUSTOM || entry_method == req_method)
  }

  fn format_allow_header_from_mask(mut mask: u16) -> String {
    if (mask & M_GET) != 0 {
      mask |= M_HEAD;
    }
    const ORDERED: [(u16, &str); 9] =
      [(M_CONNECT, "CONNECT"), (M_DELETE, "DELETE"), (M_GET, "GET"), (M_HEAD, "HEAD"), (M_OPTIONS, "OPTIONS"), (M_PATCH, "PATCH"), (M_POST, "POST"), (M_PUT, "PUT"), (M_TRACE, "TRACE")];
    ORDERED.into_iter().filter_map(|(bit, name)| ((mask & bit) != 0).then_some(name)).collect::<Vec<_>>().join(", ")
  }

  fn build_route_params(pnames: &[String], wname: Option<&str>, vals: &[&str], wc: Option<Cow<'_, str>>) -> RouteParams {
    let wc = wc.map(Cow::into_owned);
    if pnames.is_empty() && wname.is_none() {
      return RouteParams { named: BTreeMap::new(), wildcard: wc };
    }
    let mut named: BTreeMap<_, _> = pnames.iter().zip(vals.iter()).map(|(k, v)| (k.clone(), http::decode_percent_lenient(v).into_owned())).collect();
    if let (Some(wn), Some(wv)) = (wname, &wc) {
      named.insert(wn.to_owned(), wv.clone());
    }
    RouteParams { named, wildcard: wc }
  }

  struct CompiledRoute<E> {
    id: u64,
    method_mask: u16,
    method: String,
    params: Vec<String>,
    wildcard: Option<String>,
    entry: E,
  }

  struct ExactPathEntry<E> {
    method_mask: u16,
    routes: Vec<CompiledRoute<E>>,
  }

  struct DynamicRadixNode<E> {
    subtree_mask: u16,
    stat: hashbrown::HashMap<String, DynamicRadixNode<E>>,
    param: Option<Box<DynamicRadixNode<E>>>,
    wc: Vec<CompiledRoute<E>>,
    ids: Vec<CompiledRoute<E>>,
  }

  impl<E> Default for DynamicRadixNode<E> {
    fn default() -> Self {
      Self { subtree_mask: 0, stat: hashbrown::HashMap::new(), param: None, wc: Vec::new(), ids: Vec::new() }
    }
  }

  impl<E: Clone> DynamicRadixNode<E> {
    fn insert(&mut self, segs: &[&str], route: CompiledRoute<E>) {
      self.subtree_mask |= route.method_mask;
      let Some((&h, rest)) = segs.split_first() else {
        self.ids.push(route);
        return;
      };
      if h.starts_with('*') {
        self.wc.push(route);
      } else if h.starts_with(':') {
        self.param.get_or_insert_with(Box::default).insert(rest, route);
      } else {
        self.stat.entry(h.to_owned()).or_default().insert(rest, route);
      }
    }

    fn visit<'a>(&self, path: &'a str, mask_filter: u16, cap: &mut Vec<&'a str>, on_route: &mut impl FnMut(&CompiledRoute<E>, &[&'a str], Option<&'a str>)) {
      if (self.subtree_mask & mask_filter) == 0 {
        return;
      }
      let Some((h, rest)) = next_seg(path) else {
        for r in &self.ids {
          on_route(r, cap, None);
        }
        for r in &self.wc {
          on_route(r, cap, Some(""));
        }
        return;
      };
      if let Some(c) = self.stat.get(h) {
        c.visit(rest, mask_filter, cap, on_route);
      }
      if let Some(ref c) = self.param {
        cap.push(h);
        c.visit(rest, mask_filter, cap, on_route);
        cap.pop();
      }
      for r in &self.wc {
        on_route(r, cap, Some(path));
      }
    }
  }

  pub enum RouteLookup<E> {
    Matched(Vec<(E, RouteParams)>),
    MethodNotAllowed(String),
    OtherMethods(Vec<(E, RouteParams)>),
    NotFound,
  }

  pub struct RouteSnapshot<E> {
    exact: hashbrown::HashMap<String, ExactPathEntry<E>>,
    dynamic_root: DynamicRadixNode<E>,
    has_dynamic: bool,
    pub descriptors: Vec<protocol::RouteDescriptor>,
  }

  impl<E> Default for RouteSnapshot<E> {
    fn default() -> Self {
      Self { exact: hashbrown::HashMap::new(), dynamic_root: DynamicRadixNode::default(), has_dynamic: false, descriptors: Vec::new() }
    }
  }

  impl<E: Clone> RouteSnapshot<E> {
    pub fn build(mut items: Vec<(u64, String, String, protocol::RouteDescriptor, E)>) -> Self {
      items.sort_by_key(|(id, _, _, _, _)| *id);
      let mut exact: hashbrown::HashMap<String, ExactPathEntry<E>> = hashbrown::HashMap::new();
      let mut dynamic_root = DynamicRadixNode::default();
      let mut has_dynamic = false;
      let mut descriptors = Vec::with_capacity(items.len());
      for (id, method, pattern, desc, entry) in items {
        descriptors.push(desc);
        let norm = RoutePath::new(&pattern).0;
        let segs = path_segs(&norm);
        let method_mask = method_bit(&method);
        let (mut params, mut wildcard, mut is_dynamic) = (Vec::new(), None, false);
        for &s in &segs {
          if let Some(w) = s.strip_prefix('*') {
            is_dynamic = true;
            wildcard = (!w.is_empty()).then(|| w.to_owned());
            break;
          }
          if let Some(p) = s.strip_prefix(':') {
            is_dynamic = true;
            params.push(p.to_owned());
          }
        }
        let compiled = CompiledRoute { id, method_mask, method, params, wildcard, entry };
        if is_dynamic {
          has_dynamic = true;
          dynamic_root.insert(&segs, compiled);
        } else {
          let slot = exact.entry(segs.join("/")).or_insert_with(|| ExactPathEntry { method_mask: 0, routes: Vec::new() });
          slot.method_mask |= method_mask;
          slot.routes.push(compiled);
        }
      }
      Self { exact, dynamic_root, has_dynamic, descriptors }
    }

    pub fn lookup(&self, method: &str, path: &str, has_route_check: bool) -> RouteLookup<E> {
      let trimmed = path.trim().trim_matches('/');
      let exact_key = normalize_rel_path(trimmed);
      let req_mask = request_match_mask(method);
      let exact_hit = self.exact.get(exact_key.as_ref());
      if !self.has_dynamic && exact_hit.is_none() {
        return RouteLookup::NotFound;
      }

      let mut raw: Vec<(u64, E, RouteParams)> = Vec::new();
      if let Some(ex) = exact_hit
        && (ex.method_mask & req_mask) != 0
      {
        for r in &ex.routes {
          if method_matches(r.method_mask, &r.method, req_mask, method) {
            raw.push((r.id, r.entry.clone(), RouteParams::default()));
          }
        }
      }
      let mut cap = Vec::new();
      if self.has_dynamic {
        self.dynamic_root.visit(trimmed, req_mask, &mut cap, &mut |r, cap, wc| {
          if method_matches(r.method_mask, &r.method, req_mask, method) {
            raw.push((r.id, r.entry.clone(), build_route_params(&r.params, r.wildcard.as_deref(), cap, wc.map(decode_wildcard))));
          }
        });
      }
      if !raw.is_empty() {
        if raw.len() > 1 && !raw.is_sorted_by_key(|x| x.0) {
          raw.sort_by_key(|x| x.0);
        }
        return RouteLookup::Matched(raw.into_iter().map(|(_, e, p)| (e, p)).collect());
      }

      let mut other_mask = exact_hit.map_or(0, |ex| ex.method_mask & !M_ALL);
      if self.has_dynamic {
        cap.clear();
        self.dynamic_root.visit(trimmed, !M_ALL, &mut cap, &mut |r, _, _| other_mask |= r.method_mask & !M_ALL);
      }
      if other_mask == 0 {
        return RouteLookup::NotFound;
      }
      if !has_route_check && (other_mask & M_CUSTOM) == 0 {
        return RouteLookup::MethodNotAllowed(format_allow_header_from_mask(other_mask));
      }
      let mut others = Vec::new();
      let is_other = |r: &CompiledRoute<E>| r.method_mask != M_ALL && !method_matches(r.method_mask, &r.method, req_mask, method);
      if let Some(ex) = exact_hit {
        others.extend(ex.routes.iter().filter(|r| is_other(r)).map(|r| (r.entry.clone(), RouteParams::default())));
      }
      if self.has_dynamic {
        cap.clear();
        self.dynamic_root.visit(trimmed, !M_ALL, &mut cap, &mut |r, cap, wc| {
          if is_other(r) {
            others.push((r.entry.clone(), build_route_params(&r.params, r.wildcard.as_deref(), cap, wc.map(decode_wildcard))));
          }
        });
      }
      if others.is_empty() { RouteLookup::NotFound } else { RouteLookup::OtherMethods(others) }
    }
  }

  #[derive(Default)]
  pub struct PrefixIndex {
    by_prefix: HashMap<String, BTreeSet<u64>>,
    entries: HashMap<u64, String>,
  }
  impl PrefixIndex {
    pub fn insert(&mut self, id: u64, prefix: &str) {
      let key = path_segs(&RoutePath::new(prefix).0).join("/");
      self.by_prefix.entry(key.clone()).or_default().insert(id);
      self.entries.insert(id, key);
    }
    pub fn remove(&mut self, id: u64) {
      if let Some(key) = self.entries.remove(&id)
        && let Some(ids) = self.by_prefix.get_mut(&key)
      {
        ids.remove(&id);
        if ids.is_empty() {
          self.by_prefix.remove(&key);
        }
      }
    }
    pub fn match_longest_first(&self, path: &str) -> Vec<u64> {
      let norm = normalize_rel_path(path);
      let mut out = Vec::new();
      let mut cur: &str = &norm;
      loop {
        if let Some(ids) = self.by_prefix.get(cur) {
          out.extend(ids.iter().rev().copied());
        }
        if cur.is_empty() {
          break;
        }
        cur = cur.rsplit_once('/').map_or("", |(parent, _)| parent);
      }
      out
    }
  }

  #[cfg(feature = "static-files")]
  pub fn negotiate_precompressed(header: &str) -> &'static [(&'static str, &'static str)] {
    let (mut br, mut gzip, mut wc) = (None::<f32>, None::<f32>, 0.0f32);
    for (k, q) in parse_encoding_items(header) {
      if k == "*" {
        wc = wc.max(q);
      } else if k.eq_ignore_ascii_case("br") {
        br = Some(br.map_or(q, |p| p.max(q)));
      } else if k.eq_ignore_ascii_case("gzip") || k.eq_ignore_ascii_case("x-gzip") {
        gzip = Some(gzip.map_or(q, |p| p.max(q)));
      }
    }
    match (br.unwrap_or(wc), gzip.unwrap_or(wc)) {
      (qb, qg) if qb > 0.0 && qg > 0.0 => {
        if qg > qb {
          &[("gzip", ".gz"), ("br", ".br")]
        } else {
          &[("br", ".br"), ("gzip", ".gz")]
        }
      }
      (qb, _) if qb > 0.0 => &[("br", ".br")],
      (_, qg) if qg > 0.0 => &[("gzip", ".gz")],
      _ => &[],
    }
  }

  pub fn prefix_from_path(raw: impl AsRef<str>) -> String {
    let rp = RoutePath::new(raw);
    if rp.as_str() == "/" { String::new() } else { rp.as_str().to_owned() }
  }

  #[cfg(feature = "compression")]
  enum CompressionEnc {
    Gzip(flate2::write::GzEncoder<Vec<u8>>),
    Deflate(flate2::write::ZlibEncoder<Vec<u8>>),
    Br(Box<brotli::CompressorWriter<Vec<u8>>>),
  }

  #[cfg(feature = "compression")]
  impl CompressionEnc {
    fn new(e: protocol::CompressionEncoding) -> Self {
      match e {
        protocol::CompressionEncoding::Gzip => Self::Gzip(flate2::write::GzEncoder::new(vec![], Default::default())),
        protocol::CompressionEncoding::Deflate => Self::Deflate(flate2::write::ZlibEncoder::new(vec![], Default::default())),
        protocol::CompressionEncoding::Br => Self::Br(Box::new(brotli::CompressorWriter::new(vec![], 4096, 4, 18))),
      }
    }
    fn write_all(&mut self, d: &[u8]) -> std::io::Result<()> {
      use std::io::Write;
      match self {
        Self::Gzip(x) => x.write_all(d),
        Self::Deflate(x) => x.write_all(d),
        Self::Br(x) => x.write_all(d),
      }
    }
    fn push(&mut self, d: &[u8]) -> std::io::Result<Vec<u8>> {
      const MAX_RETAINED_OUT_CAP: usize = http::compression::BUFFERED_COMPRESSION_OFFLOAD_THRESHOLD * 2;
      self.write_all(d)?;
      let inner = match self {
        Self::Gzip(x) => x.get_mut(),
        Self::Deflate(x) => x.get_mut(),
        Self::Br(x) => x.get_mut(),
      };
      if inner.is_empty() {
        return Ok(Vec::new());
      }
      let out = inner.to_vec();
      inner.clear();
      if inner.capacity() > MAX_RETAINED_OUT_CAP {
        inner.shrink_to(MAX_RETAINED_OUT_CAP);
      }
      Ok(out)
    }
    fn finish(self) -> std::io::Result<Vec<u8>> {
      match self {
        Self::Gzip(x) => x.finish(),
        Self::Deflate(x) => x.finish(),
        Self::Br(x) => Ok(x.into_inner()),
      }
    }
  }

  #[cfg(feature = "compression")]
  async fn maybe_offload<T: Send + 'static>(offload: bool, f: impl FnOnce() -> T + Send + 'static) -> std::io::Result<T> {
    if offload && let Ok(handle) = tokio::runtime::Handle::try_current() {
      return handle.spawn_blocking(f).await.map_err(std::io::Error::other);
    }
    Ok(f())
  }

  #[cfg(feature = "compression")]
  pub fn compress_bytes_impl(enc: protocol::CompressionEncoding, input: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut e = CompressionEnc::new(enc);
    if !input.is_empty() {
      e.write_all(input)?;
    }
    e.finish()
  }

  #[cfg(feature = "compression")]
  pub async fn compress_bytes_inner(enc: protocol::CompressionEncoding, input: Bytes) -> std::io::Result<Bytes> {
    let offload = input.len() >= http::compression::BUFFERED_COMPRESSION_OFFLOAD_THRESHOLD;
    maybe_offload(offload, move || compress_bytes_impl(enc, &input)).await?.map(Bytes::from)
  }

  #[cfg(feature = "compression")]
  fn compress_batch(enc: protocol::CompressionEncoding, state: Option<CompressionEnc>, buf: &[u8], finish: bool) -> (Option<CompressionEnc>, std::io::Result<Vec<u8>>) {
    let mut e = state.unwrap_or_else(|| CompressionEnc::new(enc));
    if finish {
      if !buf.is_empty()
        && let Err(err) = e.write_all(buf)
      {
        return (None, Err(err));
      }
      return (None, e.finish());
    }
    if buf.is_empty() {
      return (Some(e), Ok(Vec::new()));
    }
    match e.push(buf) {
      Ok(v) => (Some(e), Ok(v)),
      Err(err) => (None, Err(err)),
    }
  }

  #[cfg(feature = "compression")]
  pub fn compress_stream_inner(enc: protocol::CompressionEncoding, inp: BoxByteStream) -> BoxByteStream {
    use futures_util::future::poll_fn;
    use std::task::Poll;
    const THRESHOLD: usize = http::compression::BUFFERED_COMPRESSION_OFFLOAD_THRESHOLD;
    Box::pin(stream::unfold(Some((inp, None::<CompressionEnc>, Vec::<u8>::new(), 0usize)), move |st| async move {
      let (mut inp, mut enc_state, mut buf, mut total_in) = st?;
      loop {
        buf.clear();
        let mut eof = false;
        loop {
          match inp.next().await {
            Some(Ok(c)) if c.is_empty() => continue,
            Some(Ok(c)) => {
              buf.extend_from_slice(&c);
              break;
            }
            Some(Err(err)) => return Some((Err(err), None)),
            None => {
              eof = true;
              break;
            }
          }
        }
        while !eof && buf.len() < THRESHOLD {
          match poll_fn(|cx| match Pin::new(&mut inp).poll_next(cx) {
            Poll::Ready(item) => Poll::Ready(Some(item)),
            Poll::Pending => Poll::Ready(None),
          })
          .await
          {
            Some(Some(Ok(c))) if !c.is_empty() => buf.extend_from_slice(&c),
            Some(Some(Ok(_))) => {}
            Some(Some(Err(err))) => return Some((Err(err), None)),
            Some(None) => eof = true,
            None => break,
          }
        }
        total_in = total_in.saturating_add(buf.len());
        let res = match maybe_offload(total_in >= THRESHOLD, move || {
          let pair = compress_batch(enc, enc_state, &buf, eof);
          (buf, pair)
        })
        .await
        {
          Ok((returned_buf, (next_state, r))) => {
            buf = returned_buf;
            enc_state = next_state;
            r
          }
          Err(err) => return Some((Err(ServerError::internal(err.to_string())), None)),
        };
        if !eof {
          buf.clear();
          if buf.capacity() > THRESHOLD * 4 {
            buf.shrink_to(THRESHOLD * 2);
          }
        }
        match res {
          Ok(v) if eof => return (!v.is_empty()).then(|| (Ok(Bytes::from(v)), None)),
          Ok(v) if !v.is_empty() => return Some((Ok(Bytes::from(v)), Some((inp, enc_state, buf, total_in)))),
          Ok(_) => {}
          Err(err) => return Some((Err(ServerError::internal(err.to_string())), None)),
        }
      }
    }))
  }
}

pub mod route {
  pub use super::{RouteParams, RoutePath};
}

pub mod http {
  pub use super::{BoxByteStream, FinalizedBody, Headers, HttpResponseData, Multipart, MultipartField, MultipartLimits, Request, Response};
  #[cfg(not(target_arch = "wasm32"))]
  pub use super::{BoxNativeByteStream, NativeBytes};
  use super::{Res, is_valid_http_token};
  use serde::{Serialize, de::DeserializeOwned};
  use std::borrow::Cow;

  pub fn sanitize_header_value(v: &str) -> Cow<'_, str> {
    if cordis_http::is_valid_http_field_value(v) {
      return Cow::Borrowed(v);
    }
    Cow::Owned(v.chars().filter(|&c| !matches!(c, '\x00'..='\x08' | '\x0A'..='\x1F' | '\x7F')).collect())
  }

  pub fn decode_percent_lenient(s: &str) -> Cow<'_, str> {
    percent_encoding::percent_decode_str(s).decode_utf8_lossy()
  }

  pub fn format_http_date(s: u64) -> Option<String> {
    const MAX_HTTP_DATE_SECS: u64 = 253_402_300_799; // 9999-12-31T23:59:59Z
    if s > MAX_HTTP_DATE_SECS {
      return None;
    }
    let time = std::time::UNIX_EPOCH.checked_add(std::time::Duration::from_secs(s))?;
    Some(httpdate::fmt_http_date(time))
  }

  pub fn is_fresh(h: &Headers, etag: Option<&str>, mtime_ms: Option<i64>) -> bool {
    fn strip(s: &str) -> &str {
      s.trim().strip_prefix("W/").unwrap_or(s.trim())
    }
    if let Some(inm) = h.get_cow("if-none-match") {
      let t = inm.trim();
      return t == "*" || etag.is_some_and(|e| t.split(',').any(|x| strip(x) == strip(e)));
    }
    let Some(ims) = h.get_cow("if-modified-since") else {
      return false;
    };
    let Some(res_time) = mtime_ms.filter(|&m| m >= 0).and_then(|m| std::time::UNIX_EPOCH.checked_add(std::time::Duration::from_secs((m / 1000) as u64))) else {
      return false;
    };
    httpdate::parse_http_date(ims.trim()).is_ok_and(|ims_time| res_time <= ims_time)
  }

  pub fn to_json_vec<T: Serialize>(v: &T) -> Result<Vec<u8>, String> {
    serde_json::to_vec(v).map_err(|e| e.to_string())
  }

  pub fn from_json_slice<T: DeserializeOwned>(b: &[u8]) -> Result<T, String> {
    serde_json::from_slice(b).map_err(|e| e.to_string())
  }

  pub mod body {
    pub use super::{BoxByteStream, FinalizedBody, Headers, HttpResponseData, Multipart, MultipartField, MultipartLimits, Request, Response};
    #[cfg(not(target_arch = "wasm32"))]
    pub use super::{BoxNativeByteStream, NativeBytes};
  }

  pub mod accept {
    use super::super::{parse_encoding_items, parse_qvalue, split_unquoted, unquote_param_strict};
    use std::borrow::Cow;

    struct MediaRange<'a> {
      ty: &'a str,
      sub: &'a str,
      params: Vec<(&'a str, Cow<'a, str>)>,
      q: f32,
    }

    fn unquote_param(v: &str) -> Option<Cow<'_, str>> {
      if v.starts_with('"') {
        if v.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
          return None;
        }
        unquote_param_strict(v).ok()
      } else if super::is_valid_http_token(v) {
        Some(Cow::Borrowed(v))
      } else {
        None
      }
    }

    fn parse_media_type(item: &str, allow_wildcard: bool) -> Option<MediaRange<'_>> {
      let mut parts = split_unquoted(item, b';');
      let (ty, sub) = parts.next()?.trim().split_once('/')?;
      if ty.is_empty() || sub.is_empty() || !super::is_valid_http_token(ty) || !super::is_valid_http_token(sub) {
        return None;
      }
      if allow_wildcard {
        if ty == "*" && sub != "*" {
          return None;
        }
      } else if ty == "*" || sub == "*" {
        return None;
      }
      let mut params: Vec<(&str, Cow<'_, str>)> = Vec::new();
      let mut q = 1.0f32;
      for part in parts {
        let part = part.trim();
        if part.is_empty() {
          continue;
        }
        let (pk, pv) = part.split_once('=')?;
        let (pk, pv) = (pk.trim(), pv.trim());
        if pk.is_empty() || pv.is_empty() || !super::is_valid_http_token(pk) {
          return None;
        }
        if allow_wildcard && pk.eq_ignore_ascii_case("q") {
          q = parse_qvalue(pv)?;
          break;
        }
        let val = unquote_param(pv)?;
        if let Some((_, existing)) = params.iter_mut().find(|(k, _)| k.eq_ignore_ascii_case(pk)) {
          *existing = val;
        } else {
          params.push((pk, val));
        }
      }
      Some(MediaRange { ty, sub, params, q })
    }

    pub fn negotiate_media_type<'a>(header: Option<&str>, offered: &'a [&'a str]) -> Option<&'a str> {
      if offered.is_empty() {
        return None;
      }
      let Some(raw) = header else {
        return offered.first().copied();
      };
      if split_unquoted(raw, b',').all(|item| item.trim().is_empty()) {
        return offered.first().copied();
      }
      let ranges: Vec<MediaRange<'_>> = split_unquoted(raw, b',').filter_map(|item| parse_media_type(item.trim(), true)).collect();
      if ranges.is_empty() {
        return None;
      }
      let mut best: Option<(&'a str, f32, (u8, usize))> = None;
      for &cand in offered {
        let Some(c) = parse_media_type(cand, false) else {
          continue;
        };
        let mut matched: Option<((u8, usize), f32)> = None;
        for r in &ranges {
          let base_spec = if r.ty == "*" && r.sub == "*" {
            0u8
          } else if r.ty.eq_ignore_ascii_case(c.ty) && r.sub == "*" {
            1u8
          } else if r.ty.eq_ignore_ascii_case(c.ty) && r.sub.eq_ignore_ascii_case(c.sub) {
            2u8
          } else {
            continue;
          };
          if !r.params.iter().all(|(rk, rv)| c.params.iter().any(|(ck, cv)| ck.eq_ignore_ascii_case(rk) && cv == rv)) {
            continue;
          }
          let spec = (base_spec, r.params.len());
          match matched {
            Some((ms, mq)) if spec < ms || (spec == ms && r.q <= mq) => {}
            _ => matched = Some((spec, r.q)),
          }
        }
        let Some((spec, q)) = matched else {
          continue;
        };
        if q == 0.0 {
          continue;
        }
        if best.is_none_or(|(_, bq, bs)| q > bq || (q == bq && spec > bs)) {
          best = Some((cand, q, spec));
        }
      }
      best.map(|(cand, _, _)| cand)
    }

    pub fn negotiate_encodings<'a>(header: Option<&str>, encodings: &'a [&'a str]) -> Option<&'a str> {
      fn norm(s: &str) -> &str {
        if s.eq_ignore_ascii_case("x-gzip") { "gzip" } else { s }
      }
      let specs: Vec<_> = parse_encoding_items(header?).collect();
      let wc = specs.iter().filter_map(|&(c, q)| (c == "*").then_some(q)).reduce(f32::max).unwrap_or(0.0);
      encodings
        .iter()
        .copied()
        .filter_map(|c| {
          let q = specs.iter().filter_map(|&(k, q)| norm(k).eq_ignore_ascii_case(norm(c)).then_some(q)).reduce(f32::max).unwrap_or(wc);
          (q > 0.0).then_some((c, q))
        })
        .reduce(|a, b| if b.1 > a.1 { b } else { a })
        .map(|x| x.0)
    }
  }

  pub mod cookie {
    use super::Res;
    use crate::protocol::ServerError;
    use serde::{Deserialize, Serialize};
    use std::{collections::HashMap, fmt::Write};

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    pub enum SameSite {
      Strict,
      Lax,
      None,
    }
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct CookieOptions {
      pub path: Option<String>,
      pub domain: Option<String>,
      pub max_age: Option<i64>,
      pub http_only: bool,
      pub secure: bool,
      pub same_site: Option<SameSite>,
    }
    impl Default for CookieOptions {
      fn default() -> Self {
        Self { path: Some("/".into()), domain: None, max_age: None, http_only: true, secure: false, same_site: Some(SameSite::Lax) }
      }
    }
    impl CookieOptions {
      pub fn new() -> Self {
        Self::default()
      }
      pub fn with_path(mut self, p: impl Into<String>) -> Self {
        self.path = Some(p.into());
        self
      }
      pub fn with_domain(mut self, d: impl Into<String>) -> Self {
        self.domain = Some(d.into());
        self
      }
      pub fn with_max_age(mut self, secs: i64) -> Self {
        self.max_age = Some(secs);
        self
      }
      pub fn with_http_only(mut self, http_only: bool) -> Self {
        self.http_only = http_only;
        self
      }
      pub fn with_secure(mut self, secure: bool) -> Self {
        self.secure = secure;
        self
      }
      pub fn with_same_site(mut self, ss: SameSite) -> Self {
        self.same_site = Some(ss);
        self
      }
    }
    pub fn parse_cookie_header_into(header: &str, out: &mut HashMap<String, String>) {
      for (k, v) in header.split(';').filter_map(|p| p.split_once('=')) {
        let n = k.trim();
        if !n.is_empty() && !out.contains_key(n) {
          out.insert(n.to_owned(), v.trim().trim_matches('"').to_owned());
        }
      }
    }
    pub fn format_set_cookie(name: &str, value: &str, opt: &CookieOptions) -> Res<String> {
      let inner = value.strip_prefix('"').and_then(|s| s.strip_suffix('"')).unwrap_or(value);
      let ok_n = super::is_valid_http_token(name);
      let ok_v = inner.bytes().all(|b| matches!(b, 0x21 | 0x23..=0x2B | 0x2D..=0x3A | 0x3C..=0x5B | 0x5D..=0x7E));
      if !ok_n || !ok_v || (opt.same_site == Some(SameSite::None) && !opt.secure) {
        return Err(ServerError::internal("invalid cookie"));
      }
      let mut out = format!("{name}={value}");
      if let Some(ma) = opt.max_age {
        let _ = write!(out, "; Max-Age={ma}");
      }
      for (l, val) in [("Domain", &opt.domain), ("Path", &opt.path)] {
        if let Some(v) = val {
          if v.is_empty() || !v.bytes().all(|b| (0x20..=0x7E).contains(&b) && b != b';') {
            return Err(ServerError::internal("invalid cookie attribute"));
          }
          let _ = write!(out, "; {l}={v}");
        }
      }
      if opt.http_only {
        out.push_str("; HttpOnly");
      }
      if opt.secure {
        out.push_str("; Secure");
      }
      if let Some(ss) = opt.same_site {
        let _ = write!(out, "; SameSite={ss:?}");
      }
      Ok(out)
    }
  }

  pub mod sse {
    use super::Res;
    use crate::protocol::ServerError;
    use bytes::{Bytes, BytesMut};
    use std::time::Duration;
    pub const SSE_CONTENT_TYPE: &str = "text/event-stream";
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct SseEvent {
      buf: BytesMut,
    }
    impl SseEvent {
      pub fn new() -> Self {
        Self::default()
      }
      fn field(mut self, pfx: &[u8], val: &str, nul: bool) -> Res<Self> {
        let b = val.as_bytes();
        let bad = if nul { memchr::memchr3(b'\r', b'\n', b'\0', b) } else { memchr::memchr2(b'\r', b'\n', b) };
        if bad.is_some() {
          return Err(ServerError::internal("invalid SSE field"));
        }
        self.buf.extend_from_slice(pfx);
        self.buf.extend_from_slice(b);
        self.buf.extend_from_slice(b"\n");
        Ok(self)
      }
      pub fn event(self, name: impl AsRef<str>) -> Res<Self> {
        self.field(b"event: ", name.as_ref(), false)
      }
      pub fn id(self, id: impl AsRef<str>) -> Res<Self> {
        self.field(b"id: ", id.as_ref(), true)
      }
      pub fn retry(mut self, duration: Duration) -> Self {
        self.buf.extend_from_slice(format!("retry: {}\n", duration.as_millis()).as_bytes());
        self
      }
      pub fn comment(self, text: impl AsRef<str>) -> Res<Self> {
        self.field(b":", text.as_ref(), false)
      }
      pub fn data(mut self, data: impl AsRef<str>) -> Self {
        let bytes = data.as_ref().as_bytes();
        let mut start = 0;
        while let Some(rel) = memchr::memchr2(b'\r', b'\n', &bytes[start..]) {
          let end = start + rel;
          self.buf.extend_from_slice(b"data: ");
          self.buf.extend_from_slice(&bytes[start..end]);
          self.buf.extend_from_slice(b"\n");
          start = if bytes[end] == b'\r' && bytes.get(end + 1) == Some(&b'\n') { end + 2 } else { end + 1 };
        }
        self.buf.extend_from_slice(b"data: ");
        self.buf.extend_from_slice(&bytes[start..]);
        self.buf.extend_from_slice(b"\n");
        self
      }
      pub fn into_bytes(mut self) -> Bytes {
        self.buf.extend_from_slice(b"\n");
        self.buf.freeze()
      }
    }
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct SseKeepAlive {
      interval: Duration,
      frame: Bytes,
    }
    impl Default for SseKeepAlive {
      fn default() -> Self {
        Self { interval: Duration::from_secs(15), frame: Bytes::from_static(b":\n\n") }
      }
    }
    impl SseKeepAlive {
      pub fn new() -> Self {
        Self::default()
      }
      pub fn interval(mut self, interval: Duration) -> Self {
        self.interval = interval;
        self
      }
      pub fn text(mut self, text: impl AsRef<str>) -> Res<Self> {
        self.frame = SseEvent::new().comment(text)?.into_bytes();
        Ok(self)
      }
      pub fn event(mut self, event: SseEvent) -> Self {
        self.frame = event.into_bytes();
        self
      }
    }
    #[cfg(not(target_arch = "wasm32"))]
    impl crate::Response {
      pub fn sse<S: futures_util::Stream<Item = Result<SseEvent, E>> + Send + 'static, E: Into<ServerError> + 'static>(&self, events: S) -> &Self {
        use futures_util::StreamExt;
        let s = Box::pin(events.map(|r| r.map(SseEvent::into_bytes).map_err(Into::into)));
        self.set_header("content-type", SSE_CONTENT_TYPE).set_header("cache-control", "no-cache").stream(s)
      }
      pub fn sse_with_keepalive<S: futures_util::Stream<Item = Result<SseEvent, E>> + Send + 'static, E: Into<ServerError> + 'static>(&self, events: S, keep_alive: SseKeepAlive) -> &Self {
        use futures_util::stream;
        use std::task::Poll;
        let SseKeepAlive { interval: period, frame } = keep_alive;
        if period.is_zero() {
          return self.sse(events);
        }
        let mut events = Box::pin(events);
        let mut ticker = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let s: super::BoxByteStream = Box::pin(stream::poll_fn(move |cx| {
          match events.as_mut().poll_next(cx) {
            Poll::Ready(Some(item)) => {
              ticker.reset();
              return Poll::Ready(Some(item.map(SseEvent::into_bytes).map_err(Into::into)));
            }
            Poll::Ready(None) => return Poll::Ready(None),
            Poll::Pending => {}
          }
          match ticker.poll_tick(cx) {
            Poll::Ready(_) => Poll::Ready(Some(Ok(frame.clone()))),
            Poll::Pending => Poll::Pending,
          }
        }));
        self.set_header("content-type", SSE_CONTENT_TYPE).set_header("cache-control", "no-cache").stream(s)
      }
    }
  }

  #[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
  pub mod compression {
    use super::Headers;
    use crate::protocol::{CompressionConfig, CompressionEncoding};

    pub const BUFFERED_COMPRESSION_OFFLOAD_THRESHOLD: usize = 16 * 1024;

    pub fn select_compression(cfg: &CompressionConfig, status: u16, ae: Option<&str>, h: &Headers, len: Option<u64>) -> Option<CompressionEncoding> {
      let ce = h.inner.get_all("content-encoding").any(|v| v.to_str().is_ok_and(|s| !s.trim().is_empty()));
      let nt = h.inner.get_all("cache-control").any(|v| v.to_str().is_ok_and(|c| c.to_ascii_lowercase().contains("no-transform")));
      if !cfg.enabled || cfg.encodings.is_empty() || status < 200 || matches!(status, 204 | 206 | 304) || ce || nt || len.is_some_and(|l| l < cfg.threshold as u64) {
        return None;
      }
      let m = h.get_first("content-type")?.split(';').next()?.trim().to_ascii_lowercase();
      let def_ok =
        m.starts_with("text/") || m.ends_with("+json") || m.ends_with("+xml") || matches!(m.as_str(), "application/json" | "application/javascript" | "application/xml" | "application/wasm");
      let ok = !m.is_empty() && m != "text/event-stream" && cfg.mime_types.as_ref().map_or(def_ok, |r| r.iter().any(|x| x == "*" || x == "*/*" || m.eq_ignore_ascii_case(x)));
      if !ok {
        return None;
      }
      let mut names = [""; 3];
      let n = cfg.encodings.len().min(3);
      for (dst, enc) in names.iter_mut().zip(cfg.encodings.iter()) {
        *dst = enc.as_str();
      }
      super::accept::negotiate_encodings(ae, &names[..n]).and_then(CompressionEncoding::parse)
    }

    pub fn apply_compression_headers(h: &mut Headers, enc: CompressionEncoding) {
      h.delete("content-length");
      h.set_str("content-encoding", enc.as_str());
      if let Some(weak) = h.get_first("etag").and_then(|e| {
        let t = e.trim();
        t.starts_with('"').then(|| format!("W/{t}"))
      }) {
        h.set_str("etag", &weak);
      }
      h.append_vary_accept_encoding();
    }
  }
}

#[cfg(not(target_arch = "wasm32"))]
pub mod server {
  use super::native_rt::{PrefixIndex, RouteLookup, RouteSnapshot, prefix_from_path};
  #[cfg(feature = "compression")]
  use super::native_rt::{compress_bytes_inner, compress_stream_inner};
  use super::{FinalizedBody, Headers, HttpResponseData, IncomingBody, Request, Response, RouteParams, RoutePath, bytes_to_native};
  use crate::events::*;
  #[cfg(feature = "compression")]
  use crate::http::compression::{apply_compression_headers, select_compression};
  use crate::http::to_json_vec;
  use crate::protocol::*;
  #[cfg(feature = "tls")]
  use crate::tls::build_ntex_tls_server_config;
  use crate::wasm::*;
  use arc_swap::ArcSwap;
  use bytes::Bytes;
  use cordis_core::lock::{into_inner, lock, read, write};
  use cordis_core::{Context, EffectOutput, Service};
  use futures_util::{FutureExt, Stream, StreamExt, future::BoxFuture};
  use ntex::http::header::{CONNECTION, CONTENT_LENGTH};
  use ntex::http::{ConnectionType, HttpServiceConfig, KeepAlive, StatusCode};
  use ntex::web::{self, HttpResponse};
  use ntex::{SharedCfg, time::Seconds};
  use std::borrow::Cow;
  use std::collections::{BTreeSet, HashMap};
  use std::panic::AssertUnwindSafe;
  use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
  use std::sync::{Arc, LazyLock, Mutex, RwLock};
  use std::time::Duration;
  use tokio::sync::{Notify, mpsc, oneshot};

  type Res<T = ()> = Result<T, ServerError>;
  type RouteRes = Res<Arc<HttpRoute>>;
  type RouteOut = BoxFuture<'static, Res<Option<HttpResponseData>>>;
  type OnSendOut = BoxFuture<'static, Res>;
  type RouteEntry = (Arc<RouteDescriptor>, HttpMiddleware);
  type FallbackEntry = (Arc<RouteDescriptor>, HttpMiddleware);
  type NtexRuntime = (ntex::server::Server, ntex::rt::System, Option<std::thread::JoinHandle<()>>);
  type PreHook = Arc<dyn Fn(Request, Response) -> RouteOut + Send + Sync + 'static>;
  type OnSendHook = Arc<dyn Fn(Request, Response) -> OnSendOut + Send + Sync + 'static>;
  type ChainCtx = Arc<(Arc<ServerState>, Request, Response, Vec<(Arc<RouteEntry>, RouteParams)>)>;
  pub type RouteNext = Arc<dyn Fn() -> RouteOut + Send + Sync + 'static>;
  pub type HttpMiddleware = Arc<dyn Fn(Request, Response, RouteNext) -> RouteOut + Send + Sync + 'static>;

  /// Wraps a plain async `(Request, Response) -> Result<(), ServerError>` function or closure into an `HttpMiddleware`.
  pub fn async_handler<F, Fut>(f: F) -> HttpMiddleware
  where
    F: Fn(Request, Response) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Res> + Send + 'static,
  {
    let f = Arc::new(f);
    Arc::new(move |req, res, _next| {
      let f = Arc::clone(&f);
      Box::pin(async move {
        f(req, res).await?;
        Ok(None)
      })
    })
  }

  /// Wraps an async `(Request, Response, RouteNext) -> Result<Option<HttpResponseData>, ServerError>` function or closure into an `HttpMiddleware`.
  pub fn async_middleware<F, Fut>(f: F) -> HttpMiddleware
  where
    F: Fn(Request, Response, RouteNext) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Res<Option<HttpResponseData>>> + Send + 'static,
  {
    let f = Arc::new(f);
    Arc::new(move |req, res, next| {
      let f = Arc::clone(&f);
      Box::pin(async move { f(req, res, next).await })
    })
  }

  #[derive(Default)]
  struct RouteRegistry {
    entries: HashMap<u64, (String, String, Arc<RouteEntry>)>,
  }
  impl RouteRegistry {
    fn snapshot(&self) -> RouteSnapshot<Arc<RouteEntry>> {
      let items = self.entries.iter().map(|(&id, (method, full, entry))| (id, method.clone(), full.clone(), (*entry.0).clone(), Arc::clone(entry))).collect();
      RouteSnapshot::build(items)
    }
  }

  #[derive(Default)]
  struct FallbackTable {
    index: PrefixIndex,
    fallbacks: HashMap<u64, Arc<FallbackEntry>>,
  }

  struct ServerState {
    ctx: Context,
    config: ServerConfig,
    bound_port: u16,
    closing: AtomicBool,
    active: AtomicUsize,
    drain: Notify,
    next_route_id: AtomicU64,
    next_fallback_id: AtomicU64,
    next_req_id: AtomicU64,
    routes_mu: Mutex<RouteRegistry>,
    routes: ArcSwap<RouteSnapshot<Arc<RouteEntry>>>,
    fallbacks: RwLock<FallbackTable>,
    runtime: Mutex<Option<NtexRuntime>>,
  }

  struct ActiveGuard(Arc<ServerState>);
  impl Drop for ActiveGuard {
    fn drop(&mut self) {
      if self.0.active.fetch_sub(1, Ordering::AcqRel) == 1 {
        self.0.drain.notify_waiters();
      }
    }
  }

  pub struct RouteHandle {
    id: u64,
    state: Arc<ServerState>,
    disposed: AtomicBool,
  }
  impl RouteHandle {
    pub fn dispose(&self) {
      if !self.disposed.swap(true, Ordering::AcqRel) {
        let mut reg = lock(&self.state.routes_mu);
        if reg.entries.remove(&self.id).is_some() {
          self.state.routes.store(Arc::new(reg.snapshot()));
        }
      }
    }
  }
  pub type HttpRoute = RouteHandle;

  pub struct FallbackHandle {
    id: u64,
    state: Arc<ServerState>,
    disposed: AtomicBool,
  }
  impl FallbackHandle {
    pub fn dispose(&self) {
      if !self.disposed.swap(true, Ordering::AcqRel) {
        let mut table = write(&self.state.fallbacks);
        table.fallbacks.remove(&self.id);
        table.index.remove(self.id);
      }
    }
  }

  macro_rules! impl_route_methods {
    (server) => {
      impl_route_methods!(@common (ctx: &Context,) (ctx,) register_route fallback);
    };
    (group) => {
      impl_route_methods!(@common () () register_http fallback);
    };
    (@common ($($ctx_arg:ident: $ctx_ty:ty,)?) ($($ctx_pass:ident,)?) $reg:ident $fb:ident) => {
      pub fn on<F, Fut>(&self, $($ctx_arg: $ctx_ty,)? m: &str, p: impl Into<RoutePath>, h: F) -> RouteRes
      where
        F: Fn(Request, Response) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = Res> + Send + 'static,
      {
        self.on_with_options($($ctx_pass,)? m, p, RouteOptions::new(), h)
      }
      pub fn on_with_options<F, Fut>(&self, $($ctx_arg: $ctx_ty,)? m: &str, p: impl Into<RoutePath>, o: RouteOptions, h: F) -> RouteRes
      where
        F: Fn(Request, Response) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = Res> + Send + 'static,
      {
        self.$reg($($ctx_pass,)? m, p, async_handler(h), o)
      }
      impl_route_methods!(@verbs ($($ctx_arg: $ctx_ty,)?) ($($ctx_pass,)?) $reg:
        get / get_async => "GET", post / post_async => "POST", put / put_async => "PUT", patch / patch_async => "PATCH",
        delete / delete_async => "DELETE", head / head_async => "HEAD", options / options_async => "OPTIONS", all / all_async => "ALL"
      );
      pub fn register_wasm_route(&self, $($ctx_arg: $ctx_ty,)? m: &str, p: impl Into<RoutePath>, h: WasmPluginHandler, o: RouteOptions) -> RouteRes {
        self.register_typed_wasm_route($($ctx_pass,)? m, p, wasm_plugin_to_http(h), o)
      }
      pub fn register_typed_wasm_route(&self, $($ctx_arg: $ctx_ty,)? m: &str, p: impl Into<RoutePath>, h: WasmHttpHandler, o: RouteOptions) -> RouteRes {
        self.$reg($($ctx_pass,)? m, p, typed_wasm_middleware(h), o)
      }
      pub fn fallback_async<F, Fut>(&self, $($ctx_arg: $ctx_ty,)? h: F) -> Res<Arc<FallbackHandle>>
      where
        F: Fn(Request, Response) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = Res> + Send + 'static,
      {
        self.$fb($($ctx_pass,)? async_handler(h))
      }
      pub fn fallback_typed_wasm(&self, $($ctx_arg: $ctx_ty,)? h: WasmHttpHandler) -> Res<Arc<FallbackHandle>> {
        self.$fb($($ctx_pass,)? typed_wasm_middleware(h))
      }
      pub fn fallback_wasm(&self, $($ctx_arg: $ctx_ty,)? h: WasmPluginHandler) -> Res<Arc<FallbackHandle>> {
        self.fallback_typed_wasm($($ctx_pass,)? wasm_plugin_to_http(h))
      }
    };
    (@verbs $ca:tt $cp:tt $reg:ident: $($f:ident / $fa:ident => $m:literal),*) => {
      $(impl_route_methods!(@verb $ca $cp $reg $f / $fa => $m);)*
    };
    (@verb ($($ctx_arg:ident: $ctx_ty:ty,)?) ($($ctx_pass:ident,)?) $reg:ident $f:ident / $fa:ident => $m:literal) => {
      pub fn $f(&self, $($ctx_arg: $ctx_ty,)? p: impl Into<RoutePath>, h: HttpMiddleware, o: RouteOptions) -> RouteRes {
        self.$reg($($ctx_pass,)? $m, p, h, o)
      }
      pub fn $fa<F, Fut>(&self, $($ctx_arg: $ctx_ty,)? p: impl Into<RoutePath>, h: F) -> RouteRes
      where
        F: Fn(Request, Response) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = Res> + Send + 'static,
      {
        self.on($($ctx_pass,)? $m, p, h)
      }
    };
  }

  #[derive(Clone)]
  pub struct Server {
    state: Arc<ServerState>,
  }
  impl Service for Server {
    const NAME: &'static str = "std:server";
    type Metadata = ServerIntercept;
    fn merge_intercept(&self, v: &[Self::Metadata]) -> Self::Metadata {
      let mut acc = String::new();
      for item in v {
        if let Some(ref p) = item.path {
          let norm = RoutePath::new(p);
          if norm.as_str() != "/" {
            acc = join_prefix(&acc, norm.as_str());
          }
        }
      }
      ServerIntercept { path: (!acc.is_empty()).then_some(acc) }
    }
  }

  fn on_dispose(ctx: &Context, name: &'static str, f: impl Fn() + Send + Sync + 'static) -> Res {
    let f = Arc::new(f);
    ctx.effect(
      move || {
        let f = Arc::clone(&f);
        Ok(EffectOutput::sync(move || {
          f();
          Ok(())
        }))
      },
      Some(name),
    )?;
    Ok(())
  }

  fn run_ntex(
    st: Arc<ServerState>, listener: std::net::TcpListener, #[cfg(feature = "tls")] tls: Option<ntex::tls::server::TlsServerConfig>, workers: usize,
    rtx: oneshot::Sender<Result<(ntex::server::Server, ntex::rt::System), String>>,
  ) {
    ntex::rt::System::new("cordis-server", ntex::rt::DefaultRuntime).block_on(async move {
      let secs = |ms: u64| Seconds(ms.div_ceil(1000).min(u16::MAX as u64) as u16);
      let ka = match st.config.keep_alive_ms {
        0 => KeepAlive::Disabled,
        ms => KeepAlive::Timeout(secs(ms)),
      };
      let mut hcfg =
        HttpServiceConfig::new().set_request_target_validation(true).set_request_target_normalization(false).set_keepalive(ka).set_client_timeout(secs(st.config.client_request_timeout_ms));
      if st.config.max_header_bytes > 65_535 {
        hcfg = hcfg.set_max_buf_size(st.config.max_header_bytes.saturating_add(4096));
      }
      let (scfg, sf) = (SharedCfg::new("cordis-server").add(hcfg), Arc::clone(&st));
      let mut b = web::HttpServer::new(async move |_| {
        let s = Arc::clone(&sf);
        ntex::service::fn_service(move |r: ntex::http::Request| {
          let s = Arc::clone(&s);
          async move { Ok::<_, ntex::http::error::HttpError>(handle_ntex_request(s, r).await) }
        })
      })
      .workers(workers)
      .disable_signals();
      if st.config.max_connections > 0 {
        b = b.max_connections(st.config.max_connections);
      }
      #[cfg(feature = "tls")]
      let res = match tls.as_ref() {
        Some(t) => b.listen_tls(listener, t, ntex::tls::Rustls, scfg),
        None => b.listen(listener, scfg),
      };
      #[cfg(not(feature = "tls"))]
      let res = b.listen(listener, scfg);
      match res {
        Ok(b) => {
          let srv = b.run();
          let _ = rtx.send(Ok((srv.clone(), ntex::rt::System::current())));
          let _ = srv.await;
        }
        Err(e) => {
          let _ = rtx.send(Err(e.to_string()));
        }
      }
    });
  }

  impl Server {
    fn create(ctx: &Context, config: ServerConfig, bound_port: u16) -> Res<Self> {
      let state = Arc::new(ServerState {
        ctx: ctx.clone(),
        config,
        bound_port,
        closing: AtomicBool::new(false),
        active: AtomicUsize::new(0),
        drain: Notify::new(),
        next_route_id: AtomicU64::new(1),
        next_fallback_id: AtomicU64::new(1),
        next_req_id: AtomicU64::new(1),
        routes_mu: Mutex::default(),
        routes: ArcSwap::from_pointee(RouteSnapshot::default()),
        fallbacks: RwLock::default(),
        runtime: Mutex::new(None),
      });
      let server = Self { state };
      ctx.provide_named("std:server", Arc::new(server.clone()))?;
      let srv = server.clone();
      ctx.effect(
        move || {
          let srv = srv.clone();
          Ok(EffectOutput::async_disposer(move || {
            let srv = srv.clone();
            Box::pin(async move {
              srv.close().await;
              Ok(())
            })
          }))
        },
        Some("server.close"),
      )?;
      Ok(server)
    }
    pub fn new_in_memory(ctx: &Context, cfg: ServerConfig) -> Res<Self> {
      let p = cfg.port;
      Self::create(ctx, cfg, p)
    }
    pub async fn start(ctx: &Context, cfg: ServerConfig) -> Res<Self> {
      #[cfg(feature = "tls")]
      let tls = cfg.tls.as_ref().map(build_ntex_tls_server_config).transpose()?;
      #[cfg(not(feature = "tls"))]
      if cfg.tls.is_some() {
        return Err(ServerError::internal("TLS support requires the `tls` feature"));
      }
      let end = cfg.max_port.unwrap_or(cfg.port);
      let (port, listener) = (cfg.port..=end)
        .find_map(|p| {
          let l = std::net::TcpListener::bind((cfg.host.as_str(), p)).ok()?;
          Some((l.local_addr().map_or(p, |a| a.port()), l))
        })
        .ok_or_else(|| ServerError::internal(format!("bind {}:{}-{end}: no port", cfg.host, cfg.port)))?;
      let workers = cfg.workers.unwrap_or(1).max(1);
      let server = Self::create(ctx, cfg, port)?;
      let (st, (rtx, rrx)) = (Arc::clone(&server.state), oneshot::channel());
      let th = std::thread::Builder::new()
        .name(format!("cordis-server-{port}"))
        .spawn(move || {
          #[cfg(feature = "tls")]
          run_ntex(st, listener, tls, workers, rtx);
          #[cfg(not(feature = "tls"))]
          run_ntex(st, listener, workers, rtx);
        })
        .map_err(|e| ServerError::internal(format!("spawn server thread: {e}")))?;
      let (srv, sys) = rrx.await.map_err(|_| ServerError::internal("server thread stopped"))?.map_err(ServerError::internal)?;
      *lock(&server.state.runtime) = Some((srv, sys, Some(th)));
      Ok(server)
    }
    pub fn port(&self) -> u16 {
      self.state.bound_port
    }
    pub fn public_url(&self) -> String {
      if let Some(ref u) = self.state.config.public_url {
        return u.trim_end_matches('/').to_owned();
      }
      let sch = if self.state.config.tls.is_some() { "https" } else { "http" };
      let host = match self.state.config.host.as_str() {
        "0.0.0.0" | "::" => "127.0.0.1",
        h => h,
      };
      format!("{sch}://{host}:{}", self.state.bound_port)
    }
    pub fn http_routes(&self) -> Vec<RouteDescriptor> {
      self.routes()
    }
    pub fn routes(&self) -> Vec<RouteDescriptor> {
      self.state.routes.load().descriptors.clone()
    }
    fn resolve_prefix(&self, ctx: &Context) -> String {
      self.resolve_intercept(ctx).path.map(prefix_from_path).unwrap_or_default()
    }
    pub fn register_route(&self, ctx: &Context, m: &str, p: impl Into<RoutePath>, h: HttpMiddleware, options: RouteOptions) -> RouteRes {
      let pattern = p.into().as_str().to_owned();
      let prefix = self.resolve_prefix(ctx);
      let full = join_prefix(&prefix, &pattern);
      let id = self.state.next_route_id.fetch_add(1, Ordering::Relaxed);
      let method = m.to_ascii_lowercase();
      let desc = Arc::new(RouteDescriptor { id, kind: RouteKind::Http { method: method.clone() }, options, pattern: RoutePatternDescriptor::Pattern { prefix, pattern, full_pattern: full.clone() } });
      let handle = Arc::new(RouteHandle { id, state: Arc::clone(&self.state), disposed: AtomicBool::new(false) });
      let rd = Arc::clone(&handle);
      on_dispose(ctx, "server.http_route", move || rd.dispose())?;
      let mut reg = lock(&self.state.routes_mu);
      reg.entries.insert(id, (method, full, Arc::new((desc, h))));
      self.state.routes.store(Arc::new(reg.snapshot()));
      Ok(handle)
    }
    impl_route_methods!(server);
    pub fn fallback(&self, ctx: &Context, h: HttpMiddleware) -> Res<Arc<FallbackHandle>> {
      self.prefix_fallback(ctx, "/", h, RouteOptions::new())
    }
    pub fn prefix_fallback(&self, ctx: &Context, prefix: impl Into<RoutePath>, h: HttpMiddleware, options: RouteOptions) -> Res<Arc<FallbackHandle>> {
      let base = self.resolve_prefix(ctx);
      let pattern = prefix.into().as_str().to_owned();
      let full_prefix = join_prefix(&base, &pattern);
      let id = self.state.next_fallback_id.fetch_add(1, Ordering::Relaxed);
      let desc = Arc::new(RouteDescriptor {
        id,
        kind: RouteKind::Http { method: "all".into() },
        options,
        pattern: RoutePatternDescriptor::Pattern { prefix: base, pattern, full_pattern: full_prefix.clone() },
      });
      let handle = Arc::new(FallbackHandle { id, state: Arc::clone(&self.state), disposed: AtomicBool::new(false) });
      let fd = Arc::clone(&handle);
      on_dispose(ctx, "server.fallback", move || fd.dispose())?;
      let mut table = write(&self.state.fallbacks);
      table.fallbacks.insert(id, Arc::new((desc, h)));
      table.index.insert(id, &full_prefix);
      Ok(handle)
    }
    pub fn group(&self, ctx: &Context, prefix: impl Into<String>) -> RouteGroup {
      RouteGroup { server: self.clone(), ctx: ctx.clone(), prefix: prefix_from_path(prefix.into()), options: RouteOptions::new(), hooks: RouteHooks::new() }
    }
    pub async fn inject(&self, req: Request) -> HttpResponseData {
      let hbytes = req.headers().iter().fold(0usize, |acc, (k, v)| acc.saturating_add(k.len() + v.len() + 4));
      execute_http_pipeline(Arc::clone(&self.state), req, hbytes).await
    }
    pub async fn close(&self) {
      if self.state.closing.swap(true, Ordering::AcqRel) {
        return;
      }
      let ms = self.state.config.close_timeout_ms.unwrap_or(10_000);
      if self.state.active.load(Ordering::Acquire) > 0 && ms > 0 {
        let _ = tokio::time::timeout(Duration::from_millis(ms), async {
          while self.state.active.load(Ordering::Acquire) > 0 {
            self.state.drain.notified().await;
          }
        })
        .await;
      }
      let rt = lock(&self.state.runtime).take();
      if let Some((srv, sys, th)) = rt {
        let graceful = self.state.config.force_close_connections != ForceCloseConnections::Force;
        let _ = tokio::time::timeout(Duration::from_millis(ms.max(100)), srv.stop(graceful)).await;
        sys.stop();
        if let Some(h) = th {
          let _ = tokio::task::spawn_blocking(move || h.join()).await;
        }
      }
    }
  }

  fn wasm_plugin_to_http(h: WasmPluginHandler) -> WasmHttpHandler {
    Arc::new(move |env| {
      let h = Arc::clone(&h);
      Box::pin(async move { Ok(HttpResponseEnvelope::from_postcard(&h(env.to_postcard()?).await?)?) })
    })
  }

  fn typed_wasm_middleware(h: WasmHttpHandler) -> HttpMiddleware {
    Arc::new(move |req, _, _| {
      let h = Arc::clone(&h);
      Box::pin(async move {
        let headers = req.headers().iter().map(|(k, v)| (k.to_owned(), v.to_owned())).collect();
        let env = HttpRequestEnvelope {
          method: req.method().to_owned(),
          url: req.url().to_owned(),
          path: req.path().to_owned(),
          query: req.query().to_vec(),
          headers,
          params: req.params().named.clone(),
          body: req.bytes().await?,
        };
        let out = h(env).await?;
        let mut res = HttpResponseData::new(out.status, out.body);
        res.status_text = (!out.status_text.is_empty()).then_some(out.status_text);
        out.headers.into_iter().for_each(|(k, v)| res.headers.append(k, v));
        Ok(Some(res))
      })
    })
  }

  fn join_prefix(prefix: &str, path: &str) -> String {
    match (prefix.is_empty(), RoutePath::new(path).as_str()) {
      (true, s) => s.to_owned(),
      (false, "/") => prefix.to_owned(),
      (false, s) => format!("{prefix}{s}"),
    }
  }

  #[derive(Clone, Default)]
  pub struct RouteHooks {
    pre_handlers: Vec<PreHook>,
    middlewares: Vec<HttpMiddleware>,
    on_send: Vec<OnSendHook>,
  }
  impl RouteHooks {
    pub fn new() -> Self {
      Self::default()
    }
    pub fn pre_handler<F: Fn(Request, Response) -> RouteOut + Send + Sync + 'static>(mut self, h: F) -> Self {
      self.pre_handlers.push(Arc::new(h));
      self
    }
    pub fn middleware(mut self, mw: HttpMiddleware) -> Self {
      self.middlewares.push(mw);
      self
    }
    pub fn wrap<F, Fut>(mut self, f: F) -> Self
    where
      F: Fn(Request, Response, RouteNext) -> Fut + Send + Sync + 'static,
      Fut: std::future::Future<Output = Res<Option<HttpResponseData>>> + Send + 'static,
    {
      self.middlewares.push(async_middleware(f));
      self
    }
    pub fn on_send<F: Fn(Request, Response) -> OnSendOut + Send + Sync + 'static>(mut self, h: F) -> Self {
      self.on_send.push(Arc::new(h));
      self
    }
    pub fn extend_from(&mut self, other: &Self) {
      self.pre_handlers.extend(other.pre_handlers.iter().cloned());
      self.middlewares.extend(other.middlewares.iter().cloned());
      self.on_send.extend(other.on_send.iter().cloned());
    }
  }

  struct RouteChain {
    pre_handlers: Arc<[PreHook]>,
    middlewares: Arc<[HttpMiddleware]>,
    on_send: Arc<[OnSendHook]>,
    handler: HttpMiddleware,
  }

  struct MiddlewareCallCtx {
    chain: Arc<RouteChain>,
    req: Request,
    res: Response,
    outer_next: RouteNext,
  }

  fn run_route_middlewares(ctx: Arc<MiddlewareCallCtx>, idx: usize) -> RouteOut {
    if let Some(mw) = ctx.chain.middlewares.get(idx) {
      let next_ctx = Arc::clone(&ctx);
      let next: RouteNext = Arc::new(move || run_route_middlewares(Arc::clone(&next_ctx), idx + 1));
      mw(ctx.req.clone(), ctx.res.clone(), next)
    } else {
      (ctx.chain.handler)(ctx.req.clone(), ctx.res.clone(), Arc::clone(&ctx.outer_next))
    }
  }

  fn wrap_with_hooks(cb: HttpMiddleware, hooks: RouteHooks) -> HttpMiddleware {
    if hooks.pre_handlers.is_empty() && hooks.middlewares.is_empty() && hooks.on_send.is_empty() {
      return cb;
    }
    let chain = Arc::new(RouteChain { pre_handlers: Arc::from(hooks.pre_handlers), middlewares: Arc::from(hooks.middlewares), on_send: Arc::from(hooks.on_send), handler: cb });
    if chain.pre_handlers.is_empty() && chain.on_send.is_empty() {
      return Arc::new(move |req, res, outer_next| {
        let ctx = Arc::new(MiddlewareCallCtx { chain: Arc::clone(&chain), req, res, outer_next });
        run_route_middlewares(ctx, 0)
      });
    }
    Arc::new(move |req, res, outer_next| {
      let chain = Arc::clone(&chain);
      Box::pin(async move {
        for h in &*chain.pre_handlers {
          if let Some(r) = h(req.clone(), res.clone()).await? {
            res.apply_data(r);
            break;
          }
          if res.is_finalized() {
            break;
          }
        }
        if !res.is_finalized() {
          let out = if chain.middlewares.is_empty() {
            (chain.handler)(req.clone(), res.clone(), outer_next).await?
          } else {
            let ctx = Arc::new(MiddlewareCallCtx { chain: Arc::clone(&chain), req: req.clone(), res: res.clone(), outer_next });
            run_route_middlewares(ctx, 0).await?
          };
          if let Some(d) = out {
            res.apply_data(d);
          }
        }
        for h in &*chain.on_send {
          h(req.clone(), res.clone()).await?;
        }
        Ok(None)
      })
    })
  }

  #[derive(Clone)]
  pub struct RouteGroup {
    server: Server,
    ctx: Context,
    prefix: String,
    options: RouteOptions,
    hooks: RouteHooks,
  }
  impl RouteGroup {
    pub fn prefix(&self) -> &str {
      &self.prefix
    }
    pub fn group(&self, sub: impl Into<String>) -> Self {
      Self { prefix: join_prefix(&self.prefix, &sub.into()), ..self.clone() }
    }
    pub fn with_options(mut self, o: RouteOptions) -> Self {
      self.options.merge_overrides(&o);
      self
    }
    pub fn pre_handler<F: Fn(Request, Response) -> RouteOut + Send + Sync + 'static>(mut self, h: F) -> Self {
      self.hooks = self.hooks.pre_handler(h);
      self
    }
    pub fn middleware(mut self, mw: HttpMiddleware) -> Self {
      self.hooks = self.hooks.middleware(mw);
      self
    }
    pub fn wrap<F, Fut>(mut self, f: F) -> Self
    where
      F: Fn(Request, Response, RouteNext) -> Fut + Send + Sync + 'static,
      Fut: std::future::Future<Output = Res<Option<HttpResponseData>>> + Send + 'static,
    {
      self.hooks = self.hooks.wrap(f);
      self
    }
    pub fn on_send<F: Fn(Request, Response) -> OnSendOut + Send + Sync + 'static>(mut self, h: F) -> Self {
      self.hooks = self.hooks.on_send(h);
      self
    }
    pub fn register_http(&self, m: &str, p: impl Into<RoutePath>, cb: HttpMiddleware, o: RouteOptions) -> RouteRes {
      self.register_http_with_hooks(m, p, cb, o, RouteHooks::new())
    }
    pub fn register_http_with_hooks(&self, m: &str, p: impl Into<RoutePath>, cb: HttpMiddleware, o: RouteOptions, rh: RouteHooks) -> RouteRes {
      let (mut opts, mut hooks) = (self.options.clone(), self.hooks.clone());
      opts.merge_overrides(&o);
      hooks.extend_from(&rh);
      let full = join_prefix(&self.prefix, p.into().as_str());
      self.server.register_route(&self.ctx, m, full, wrap_with_hooks(cb, hooks), opts)
    }
    impl_route_methods!(group);
    pub fn fallback(&self, h: HttpMiddleware) -> Res<Arc<FallbackHandle>> {
      let wrapped = wrap_with_hooks(h, self.hooks.clone());
      self.server.prefix_fallback(&self.ctx, self.prefix.as_str(), wrapped, self.options.clone())
    }
  }

  async fn execute_http_pipeline(state: Arc<ServerState>, req: Request, hbytes: usize) -> HttpResponseData {
    state.active.fetch_add(1, Ordering::AcqRel);
    let _guard = ActiveGuard(Arc::clone(&state));
    let early = |s, body: &'static [u8], close_hdr: bool| {
      let mut r = HttpResponseData::new(s, Bytes::from_static(body));
      if close_hdr {
        r.headers.set("connection", "close");
      }
      r.force_close = true;
      r
    };
    if state.closing.load(Ordering::Acquire) && state.config.return_503_on_closing {
      return early(503, b"Service Unavailable", true);
    }
    if !req.has_valid_target() {
      return early(400, b"Bad Request", true);
    }
    if state.config.max_header_bytes > 0 && hbytes > state.config.max_header_bytes {
      return early(431, b"Request Header Fields Too Large", false);
    }
    let req_id: Option<Cow<'_, str>> =
      state.config.request_id_header.as_deref().map(|h| req.headers().get_cow(h).unwrap_or_else(|| Cow::Owned(format!("req-{:016x}", state.next_req_id.fetch_add(1, Ordering::Relaxed)))));
    #[cfg(feature = "compression")]
    let ae = req.headers().get_cow("accept-encoding");
    let (is_head, res) = (req.method().eq_ignore_ascii_case("HEAD"), Response::new());
    let err = match AssertUnwindSafe(dispatch_http_request(&state, &req, &res)).catch_unwind().await {
      Ok(Ok(())) => None,
      Ok(Err(e)) => Some(e),
      Err(payload) => {
        let msg = payload.downcast_ref::<&str>().copied().or_else(|| payload.downcast_ref::<String>().map(String::as_str)).unwrap_or("unknown panic");
        Some(ServerError::internal(format!("handler panicked: {msg}")))
      }
    };
    if let Some(e) = err {
      handle_error(&state, &req, &res, e).await;
    }
    let mut data = res.finalize();
    if let (Some(h), Some(id)) = (state.config.request_id_header.as_deref(), req_id.as_deref())
      && !data.headers.has(h)
    {
      data.headers.set_str(h, id);
    }
    if state.config.security_headers.enabled {
      let sh = &state.config.security_headers;
      let defs = [("x-content-type-options", sh.x_content_type_options.as_deref()), ("x-frame-options", sh.x_frame_options.as_deref()), ("referrer-policy", sh.referrer_policy.as_deref())];
      for (k, v) in defs.into_iter().filter_map(|(k, v)| v.map(|v| (k, v))).chain(sh.custom.iter().map(|(k, v)| (k.as_str(), v.as_str()))) {
        if !data.headers.has(k) {
          data.headers.set_str(k, v);
        }
      }
    }
    let hdr_cl = data.headers.inner.get(CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|s| s.parse().ok());
    if is_head {
      let content_length = match &data.body {
        FinalizedBody::Bytes(b) => Some(b.len() as u64),
        FinalizedBody::Stream { content_length, .. } | FinalizedBody::Head { content_length } => content_length.or(hdr_cl),
        FinalizedBody::Empty => hdr_cl,
      };
      data.body = FinalizedBody::Head { content_length };
    } else {
      #[cfg(feature = "compression")]
      {
        let comp = &state.config.compression;
        data.body = match data.body {
          FinalizedBody::Bytes(b) => {
            if let Some(e) = select_compression(comp, data.status, ae.as_deref(), &data.headers, Some(b.len() as u64))
              && let Ok(c) = compress_bytes_inner(e, b.clone()).await
            {
              apply_compression_headers(&mut data.headers, e);
              FinalizedBody::Bytes(c)
            } else {
              FinalizedBody::Bytes(b)
            }
          }
          FinalizedBody::Stream { stream, content_length } => {
            let len = content_length.or(hdr_cl);
            match select_compression(comp, data.status, ae.as_deref(), &data.headers, len) {
              Some(e) => {
                apply_compression_headers(&mut data.headers, e);
                FinalizedBody::Stream { stream: Mutex::new(compress_stream_inner(e, into_inner(stream))), content_length: None }
              }
              None => FinalizedBody::Stream { stream, content_length: len },
            }
          }
          other => other,
        };
      }
      #[cfg(not(feature = "compression"))]
      {
        if let FinalizedBody::Stream { stream, content_length } = data.body {
          data.body = FinalizedBody::Stream { stream, content_length: content_length.or(hdr_cl) };
        }
      }
    }
    data
  }

  async fn with_timeout<T>(ms: u64, fut: impl std::future::Future<Output = Res<T>>) -> Res<T> {
    if ms == 0 { fut.await } else { tokio::time::timeout(Duration::from_millis(ms), fut).await.unwrap_or_else(|_| Err(HttpError::new(408, Some("Request Timeout")).into())) }
  }

  fn noop_next() -> RouteNext {
    static NOOP: LazyLock<RouteNext> = LazyLock::new(|| Arc::new(|| Box::pin(async { Ok(None) })));
    Arc::clone(&NOOP)
  }

  async fn run_fallbacks(state: &Arc<ServerState>, req: &Request, res: &Response) -> Res<bool> {
    let candidates: Vec<_> = {
      let table = read(&state.fallbacks);
      table.index.match_longest_first(req.path()).into_iter().filter_map(|id| table.fallbacks.get(&id).cloned()).collect()
    };
    let has_route_check = state.ctx.has_hooks_of::<ServerRouteCheckEvent>();
    for entry in candidates {
      if has_route_check {
        let check = ServerRouteCheckPayload { req: req.clone(), route: Arc::clone(&entry.0) };
        if state.ctx.events().bail::<ServerRouteCheckEvent, bool>(&check).ok() == Some(Some(true)) {
          continue;
        }
      }
      req.set_body_limit(entry.0.options.body_limit.unwrap_or(state.config.body_limit));
      res.status(404);
      let timeout_ms = entry.0.options.timeout_ms.unwrap_or(state.config.request_timeout_ms);
      let out = with_timeout(timeout_ms, (entry.1)(req.clone(), res.clone(), noop_next())).await?;
      if let Some(data) = out {
        res.apply_data(data);
        return Ok(true);
      }
      if res.is_finalized() {
        return Ok(true);
      }
    }
    Ok(false)
  }

  fn lowercase_method(m: &str) -> Cow<'static, str> {
    match m {
      "GET" | "get" => Cow::Borrowed("get"),
      "POST" | "post" => Cow::Borrowed("post"),
      "PUT" | "put" => Cow::Borrowed("put"),
      "PATCH" | "patch" => Cow::Borrowed("patch"),
      "DELETE" | "delete" => Cow::Borrowed("delete"),
      "HEAD" | "head" => Cow::Borrowed("head"),
      "OPTIONS" | "options" => Cow::Borrowed("options"),
      _ => Cow::Owned(m.to_ascii_lowercase()),
    }
  }

  async fn invoke_route_entry(state: &Arc<ServerState>, entry: &Arc<RouteEntry>, req: Request, res: &Response, next: RouteNext) -> Res<Option<HttpResponseData>> {
    let timeout_ms = entry.0.options.timeout_ms.unwrap_or(state.config.request_timeout_ms);
    if !state.ctx.has_hooks_of::<ServerRouteRequestEvent>() {
      return with_timeout(timeout_ms, (entry.1)(req, res.clone(), next)).await;
    }
    with_timeout(timeout_ms, async {
      let (h, rc, rsc) = (Arc::clone(&entry.1), req.clone(), res.clone());
      let p = Arc::new(ServerRouteRequestPayload { req, res: res.clone(), route: Arc::clone(&entry.0) });
      let cb = move || Box::pin(async move { Ok(h(rc, rsc, next).await) }) as BoxFuture<'static, _>;
      state.ctx.events().cascade_async::<ServerRouteRequestEvent, _>(p, cb).await.map_err(ServerError::from)?
    })
    .await
  }

  async fn dispatch_http_request(state: &Arc<ServerState>, req: &Request, res: &Response) -> Res {
    if state.ctx.has_hooks_of::<ServerRequestEvent>() {
      let payload = Arc::new(ServerRequestPayload { req: req.clone(), res: res.clone() });
      with_timeout(state.config.request_timeout_ms, async { state.ctx.events().cascade_async::<ServerRequestEvent, _>(payload, || Box::pin(async { Ok(Ok(())) })).await.map_err(ServerError::from)? })
        .await?;
      if res.is_finalized() {
        return Ok(());
      }
    }
    let method = lowercase_method(req.method());
    let has_route_check = state.ctx.has_hooks_of::<ServerRouteCheckEvent>();
    let matched = match state.routes.load().lookup(&method, req.path(), has_route_check) {
      RouteLookup::Matched(m) => Some(m),
      RouteLookup::MethodNotAllowed(allow_hdr) => return Err(HttpError::new(405, Some("Method Not Allowed")).with_header("allow", allow_hdr).into()),
      RouteLookup::OtherMethods(other_methods) => {
        let mut allowed = BTreeSet::new();
        for (entry, params) in other_methods {
          if has_route_check && state.ctx.events().bail::<ServerRouteCheckEvent, bool>(&ServerRouteCheckPayload { req: req.with_params(params), route: Arc::clone(&entry.0) }).ok() == Some(Some(true))
          {
            continue;
          }
          let RouteKind::Http { method: ref rm } = entry.0.kind;
          let up = rm.to_ascii_uppercase();
          if up == "GET" {
            allowed.insert("HEAD".to_owned());
          }
          allowed.insert(up);
        }
        if !allowed.is_empty() {
          return Err(HttpError::new(405, Some("Method Not Allowed")).with_header("allow", allowed.into_iter().collect::<Vec<_>>().join(", ")).into());
        }
        None
      }
      RouteLookup::NotFound => None,
    };
    if let Some(matched) = matched
      && let Some(data) = run_chain(Arc::new((Arc::clone(state), req.clone(), res.clone(), matched)), 0).await?
    {
      res.apply_data(data);
      return Ok(());
    }
    if !res.is_finalized() && !run_fallbacks(state, req, res).await? {
      return Err(HttpError::new(404, Some("Not Found")).into());
    }
    Ok(())
  }

  fn run_chain(ctx: ChainCtx, idx: usize) -> RouteOut {
    Box::pin(async move {
      let Some((entry, params)) = ctx.3.get(idx) else {
        return Ok(None);
      };
      let (state, res) = (&ctx.0, &ctx.2);
      let req = if params.named.is_empty() && params.wildcard.is_none() { ctx.1.clone() } else { ctx.1.with_params(params.clone()) };
      req.set_body_limit(entry.0.options.body_limit.unwrap_or(state.config.body_limit));
      if state.ctx.has_hooks_of::<ServerRouteCheckEvent>() {
        let check = ServerRouteCheckPayload { req: req.clone(), route: Arc::clone(&entry.0) };
        if state.ctx.events().bail::<ServerRouteCheckEvent, bool>(&check).ok() == Some(Some(true)) {
          return run_chain(ctx, idx + 1).await;
        }
      }
      let next: RouteNext = if idx + 1 >= ctx.3.len() {
        noop_next()
      } else {
        let next_ctx = Arc::clone(&ctx);
        Arc::new(move || run_chain(Arc::clone(&next_ctx), idx + 1))
      };
      invoke_route_entry(state, entry, req, res, next).await
    })
  }

  #[derive(serde::Serialize)]
  struct ProblemErrorBody<'a> {
    r#type: &'static str,
    title: &'static str,
    status: u16,
    detail: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<&'a str>,
  }

  #[derive(serde::Serialize)]
  struct LegacyErrorBody<'a> {
    status: u16,
    message: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<&'a str>,
  }

  async fn handle_error(state: &Arc<ServerState>, req: &Request, res: &Response, err: ServerError) {
    res.reset_for_error();
    if state.ctx.has_hooks_of::<ServerErrorEvent>() {
      let p = Arc::new(ServerErrorPayload { error: err.clone(), req: req.clone(), res: res.clone() });
      let _ = state.ctx.events().cascade_async::<ServerErrorEvent, _>(p, || Box::pin(async { Ok(Ok(())) })).await;
      if res.is_finalized() {
        return;
      }
    }
    let (status, msg, code, extra) = match err {
      ServerError::Http(e) => (e.status, e.message, e.code, e.headers),
      ServerError::Internal(_) | ServerError::Core(_) => {
        let detail = if state.config.expose_internal_errors { err.to_string() } else { default_status_message(500).into() };
        (500, detail, Some("INTERNAL_ERROR".into()), vec![])
      }
    };
    res.status(status);
    for (k, v) in extra {
      res.append_header(k, v);
    }
    let (ct, body) = match state.config.error_format {
      ErrorFormat::ProblemDetails => {
        ("application/problem+json", to_json_vec(&ProblemErrorBody { r#type: "about:blank", title: default_status_message(status), status, detail: &msg, code: code.as_deref() }).unwrap_or_default())
      }
      ErrorFormat::Legacy => ("application/json", to_json_vec(&LegacyErrorBody { status, message: &msg, code: code.as_deref() }).unwrap_or_default()),
    };
    res.set_header_str("content-type", ct).bytes(body);
  }

  fn extract_ntex_body(mut payload: ntex::http::Payload) -> IncomingBody {
    const EAGER_BODY_CAP: usize = 64 * 1024;
    if matches!(payload, ntex::http::Payload::None) {
      return IncomingBody::Empty;
    }
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    let mut first: Option<ntex::util::Bytes> = None;
    let mut buf: Option<ntex::util::BytesMut> = None;
    let mut total = 0usize;
    loop {
      match std::pin::Pin::new(&mut payload).poll_next(&mut cx) {
        std::task::Poll::Ready(None) => {
          return match (buf, first) {
            (Some(b), _) => IncomingBody::Buffered(b.freeze()),
            (None, Some(c)) => IncomingBody::Buffered(c),
            (None, None) => IncomingBody::Empty,
          };
        }
        std::task::Poll::Ready(Some(Err(e))) => {
          let err = ServerError::internal(format!("payload read: {e}"));
          let head = buf.map(ntex::util::BytesMut::freeze).or(first);
          return match head {
            Some(c) => IncomingBody::NativeStream(Box::pin(futures_util::stream::iter([Ok(c), Err(err)]))),
            None => IncomingBody::NativeStream(Box::pin(futures_util::stream::once(async move { Err(err) }))),
          };
        }
        std::task::Poll::Ready(Some(Ok(chunk))) => {
          if chunk.is_empty() {
            continue;
          }
          total = total.saturating_add(chunk.len());
          if let Some(b) = buf.as_mut() {
            b.extend_from_slice(&chunk);
          } else if let Some(prev) = first.take() {
            let mut b = ntex::util::BytesMut::with_capacity(prev.len().saturating_add(chunk.len()));
            b.extend_from_slice(&prev);
            b.extend_from_slice(&chunk);
            buf = Some(b);
          } else {
            first = Some(chunk);
          }
          if total >= EAGER_BODY_CAP {
            break;
          }
        }
        std::task::Poll::Pending => break,
      }
    }
    let pre = buf.map(ntex::util::BytesMut::freeze).or(first);
    let (tx, mut rx) = mpsc::channel::<Res<ntex::util::Bytes>>(4);
    ntex::rt::spawn(async move {
      if let Some(c) = pre
        && tx.send(Ok(c)).await.is_err()
      {
        return;
      }
      while let Some(c) = payload.next().await {
        if tx.send(c.map_err(|e| ServerError::internal(format!("payload read: {e}")))).await.is_err() {
          break;
        }
      }
    });
    IncomingBody::NativeStream(Box::pin(futures_util::stream::poll_fn(move |cx| rx.poll_recv(cx))))
  }

  async fn handle_ntex_request(state: Arc<ServerState>, mut nreq: ntex::http::Request) -> HttpResponse {
    let hbytes = if state.config.max_header_bytes > 0 { nreq.headers().iter().fold(0usize, |acc, (k, v)| acc.saturating_add(k.as_str().len() + v.as_bytes().len() + 4)) } else { 0 };
    let peer_ip = nreq.peer_addr().map(|a| a.ip());
    let inc = extract_ntex_body(nreq.take_payload());
    let uri = nreq.uri().path_and_query().as_str().to_owned();
    let headers = Headers { inner: std::mem::take(nreq.headers_mut()) };
    let req = Request::from_ntex(nreq.method().as_str(), uri, headers, inc, state.config.body_limit, peer_ip);
    encode_ntex_response(execute_http_pipeline(state, req, hbytes).await)
  }

  fn encode_ntex_response(resp: HttpResponseData) -> HttpResponse {
    use ntex::{
      http::body::{Body, SizedStream},
      util::Bytes as NB,
    };
    type BoxErr = std::rc::Rc<dyn std::error::Error>;
    let code = StatusCode::from_u16(resp.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut b = HttpResponse::builder(code);
    let close = resp.force_close || resp.headers.inner.get_all(CONNECTION).any(|v| v.as_bytes().eq_ignore_ascii_case(b"close"));
    let mut r = match resp.body {
      FinalizedBody::Empty => b.build(),
      FinalizedBody::Head { content_length: Some(len) } => b.body(Body::from_message(SizedStream::new(len, futures_util::stream::empty::<Result<NB, BoxErr>>()))),
      FinalizedBody::Head { content_length: None } => b.body(Body::None),
      FinalizedBody::Bytes(d) => b.body(bytes_to_native(d)),
      FinalizedBody::Stream { stream, content_length } => {
        let mapped = into_inner(stream).map(|x| x.map(bytes_to_native).map_err(|e| std::io::Error::other(e.to_string())));
        match content_length {
          Some(len) => b.body(Body::from_message(SizedStream::new(len, mapped.map(|x| x.map_err(|e| std::rc::Rc::new(e) as BoxErr))))),
          None => b.streaming(mapped),
        }
      }
    };
    *r.headers_mut() = resp.headers.inner;
    if close {
      r.head_mut().set_connection_type(ConnectionType::Close);
    }
    r
  }
}

pub mod protocol {
  //! Portable `wasm32`-compatible protocol, configuration, error, and route descriptor types.

  use cordis_core::CoreError;
  use serde::{Deserialize, Serialize};
  use std::{collections::BTreeMap, fmt};

  pub use cordis_package_wasm::wire::services::server::{HttpRequestEnvelope, HttpResponseEnvelope, POSTCARD_CONTENT_TYPE};

  macro_rules! cfg_disabled {
      ($($t:ty),*) => { $(impl $t { pub fn disabled() -> Self { Self { enabled: false, ..Self::default() } } })* };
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
      match t.to_ascii_lowercase().as_str() {
        "br" => Some(Self::Br),
        "gzip" | "x-gzip" => Some(Self::Gzip),
        "deflate" => Some(Self::Deflate),
        _ => None,
      }
    }
  }

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct CompressionConfig {
    pub enabled: bool,
    pub threshold: usize,
    pub encodings: Vec<CompressionEncoding>,
    pub mime_types: Option<Vec<String>>,
  }
  impl Default for CompressionConfig {
    fn default() -> Self {
      use CompressionEncoding::*;
      Self { enabled: true, threshold: 1024, encodings: vec![Br, Gzip, Deflate], mime_types: None }
    }
  }

  #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
  pub enum BodyLimit {
    Bytes(usize),
    Unlimited,
  }
  impl Default for BodyLimit {
    fn default() -> Self {
      Self::Bytes(1_048_576)
    }
  }
  impl BodyLimit {
    pub const fn from_bytes(b: usize) -> Self {
      if b == 0 { Self::Unlimited } else { Self::Bytes(b) }
    }
  }

  #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
  pub enum ForceCloseConnections {
    #[default]
    Idle,
    Force,
    Wait,
  }

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  #[serde(default)]
  pub struct SecurityHeadersConfig {
    pub enabled: bool,
    pub x_content_type_options: Option<String>,
    pub x_frame_options: Option<String>,
    pub referrer_policy: Option<String>,
    pub custom: Vec<(String, String)>,
  }
  impl Default for SecurityHeadersConfig {
    fn default() -> Self {
      Self { enabled: true, x_content_type_options: Some("nosniff".into()), x_frame_options: Some("DENY".into()), referrer_policy: Some("no-referrer".into()), custom: Vec::new() }
    }
  }

  cfg_disabled!(CompressionConfig, SecurityHeadersConfig);

  #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
  #[serde(default)]
  pub struct ServerTlsConfig {
    pub cert_chain_pem: Option<Vec<u8>>,
    pub private_key_pem: Option<Vec<u8>>,
    pub cert_chain_der: Vec<Vec<u8>>,
    pub private_key_der: Option<Vec<u8>>,
    pub client_ca_pem: Vec<Vec<u8>>,
    pub client_ca_der: Vec<Vec<u8>>,
    pub require_client_cert: bool,
    pub alpn_protocols: Vec<Vec<u8>>,
    pub require_pq_kex: bool,
  }
  impl ServerTlsConfig {
    pub fn from_pem(c: impl Into<Vec<u8>>, k: impl Into<Vec<u8>>) -> Self {
      Self { cert_chain_pem: Some(c.into()), private_key_pem: Some(k.into()), ..Self::default() }
    }
  }

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  #[serde(default)]
  pub struct ServerConfig {
    pub host: String,
    pub port: u16,
    pub max_port: Option<u16>,
    pub public_url: Option<String>,
    pub body_limit: BodyLimit,
    pub force_close_connections: ForceCloseConnections,
    pub return_503_on_closing: bool,
    pub close_timeout_ms: Option<u64>,
    pub workers: Option<usize>,
    pub compression: CompressionConfig,
    pub request_id_header: Option<String>,
    pub keep_alive_ms: u64,
    pub client_request_timeout_ms: u64,
    pub request_timeout_ms: u64,
    pub max_connections: usize,
    pub max_header_bytes: usize,
    pub security_headers: SecurityHeadersConfig,
    pub error_format: ErrorFormat,
    pub expose_internal_errors: bool,
    pub tls: Option<ServerTlsConfig>,
  }
  impl Default for ServerConfig {
    fn default() -> Self {
      Self {
        host: "127.0.0.1".into(),
        port: 0,
        max_port: None,
        public_url: None,
        body_limit: Default::default(),
        force_close_connections: Default::default(),
        return_503_on_closing: true,
        close_timeout_ms: Some(10_000),
        workers: None,
        compression: Default::default(),
        request_id_header: Some("x-request-id".into()),
        keep_alive_ms: 15_000,
        client_request_timeout_ms: 10_000,
        request_timeout_ms: 30_000,
        max_connections: 1024,
        max_header_bytes: 16_384,
        security_headers: Default::default(),
        error_format: Default::default(),
        expose_internal_errors: false,
        tls: None,
      }
    }
  }
  impl ServerConfig {
    pub fn new(port: u16) -> Self {
      Self { port, ..Self::default() }
    }
    pub fn with_tls(mut self, tls: ServerTlsConfig) -> Self {
      self.tls = Some(tls);
      self
    }
  }

  #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
  pub enum ErrorFormat {
    #[default]
    Legacy,
    ProblemDetails,
  }

  #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
  pub enum RouteOptionValue {
    Bool(bool),
    Int(i64),
    String(String),
  }
  impl From<&str> for RouteOptionValue {
    fn from(s: &str) -> Self {
      Self::String(s.to_owned())
    }
  }

  #[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
  pub struct RouteOptions {
    pub body_limit: Option<BodyLimit>,
    pub metadata: BTreeMap<String, RouteOptionValue>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
  }
  impl RouteOptions {
    pub fn new() -> Self {
      Self::default()
    }
    pub fn with_body_limit(mut self, l: BodyLimit) -> Self {
      self.body_limit = Some(l);
      self
    }
    pub fn with_timeout_ms(mut self, timeout_ms: u64) -> Self {
      self.timeout_ms = Some(timeout_ms);
      self
    }
    pub fn with_meta(mut self, k: impl Into<String>, v: impl Into<RouteOptionValue>) -> Self {
      self.metadata.insert(k.into(), v.into());
      self
    }
    pub fn merge_overrides(&mut self, o: &Self) {
      self.body_limit = o.body_limit.or(self.body_limit);
      self.timeout_ms = o.timeout_ms.or(self.timeout_ms);
      self.metadata.extend(o.metadata.clone());
    }
  }

  #[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
  pub struct ServerIntercept {
    pub path: Option<String>,
  }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub enum RoutePatternDescriptor {
    Pattern { prefix: String, pattern: String, full_pattern: String },
  }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub enum RouteKind {
    Http { method: String },
  }
  #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
  pub struct RouteDescriptor {
    pub id: u64,
    pub kind: RouteKind,
    pub pattern: RoutePatternDescriptor,
    pub options: RouteOptions,
  }

  pub fn default_status_message(status: u16) -> &'static str {
    #[cfg(not(target_arch = "wasm32"))]
    {
      ntex::http::StatusCode::from_u16(status).ok().and_then(|s| s.canonical_reason()).unwrap_or("HTTP Error")
    }
    #[cfg(target_arch = "wasm32")]
    {
      match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        304 => "Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        413 => "Payload Too Large",
        415 => "Unsupported Media Type",
        416 => "Range Not Satisfiable",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "HTTP Error",
      }
    }
  }

  #[derive(Debug, Clone, PartialEq)]
  pub struct HttpError {
    pub status: u16,
    pub message: String,
    pub code: Option<String>,
    pub headers: Vec<(String, String)>,
  }
  impl HttpError {
    pub fn new(status: u16, msg: Option<impl Into<String>>) -> Self {
      let message = msg.map(Into::into).unwrap_or_else(|| default_status_message(status).to_owned());
      Self { status, message, code: None, headers: Vec::new() }
    }
    pub fn with_code(mut self, code: impl Into<String>) -> Self {
      self.code = Some(code.into());
      self
    }
    pub fn with_header(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
      self.headers.push((k.into(), v.into()));
      self
    }
  }
  impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      f.write_str(&self.message)
    }
  }
  impl std::error::Error for HttpError {}

  #[derive(Debug, Clone)]
  pub enum ServerError {
    Http(HttpError),
    Internal(String),
    Core(CoreError),
  }
  impl ServerError {
    pub fn internal(m: impl Into<String>) -> Self {
      Self::Internal(m.into())
    }
  }
  impl From<HttpError> for ServerError {
    fn from(e: HttpError) -> Self {
      Self::Http(e)
    }
  }
  impl From<postcard::Error> for ServerError {
    fn from(e: postcard::Error) -> Self {
      Self::Internal(format!("postcard error: {e}"))
    }
  }
  impl From<CoreError> for ServerError {
    fn from(v: CoreError) -> Self {
      match v.into_kind() {
        cordis_core::CoreErrorKind::Panic(m) => Self::Internal(m),
        o => Self::Core(o.into()),
      }
    }
  }
  impl From<std::convert::Infallible> for ServerError {
    fn from(v: std::convert::Infallible) -> Self {
      match v {}
    }
  }
  impl fmt::Display for ServerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      match self {
        Self::Http(e) => e.fmt(f),
        Self::Internal(m) => f.write_str(m),
        Self::Core(e) => e.fmt(f),
      }
    }
  }
  impl std::error::Error for ServerError {}
}

pub mod events {
  use crate::{HttpResponseData, Request, Response, RouteDescriptor, ServerError};
  use cordis_core::{AsyncCascadeMode, EventKey, SyncMode};
  use std::sync::Arc;
  macro_rules! ev {
        ($e:ident, $n:literal, $m:ty, $o:ty, $p:ident { $($f:ident: $t:ty),* }) => {
            #[derive(Clone)] pub struct $p { $(pub $f: $t),* }
            pub struct $e;
            impl EventKey for $e { const NAME: &'static str = $n; type Mode = $m; type Payload = $p; type Output = $o; }
        };
    }
  ev!(ServerRequestEvent, "server/request", AsyncCascadeMode, Result<(), ServerError>, ServerRequestPayload { req: Request, res: Response });
  ev!(ServerRouteCheckEvent, "server/route-check", SyncMode, Option<bool>, ServerRouteCheckPayload { req: Request, route: Arc<RouteDescriptor> });
  ev!(
    ServerRouteRequestEvent,
    "server/route-request",
    AsyncCascadeMode,
    Result<Option<HttpResponseData>, ServerError>,
    ServerRouteRequestPayload { req: Request, res: Response, route: Arc<RouteDescriptor> }
  );
  ev!(ServerErrorEvent, "server/error", AsyncCascadeMode, Result<(), ServerError>, ServerErrorPayload { error: ServerError, req: Request, res: Response });
}

pub mod wasm {
  use crate::{HttpRequestEnvelope, HttpResponseEnvelope, ServerError};
  use futures_util::future::BoxFuture;
  use std::sync::Arc;
  pub type WasmPluginHandler = Arc<dyn Fn(Vec<u8>) -> BoxFuture<'static, Result<Vec<u8>, ServerError>> + Send + Sync + 'static>;
  pub type WasmHttpHandler = Arc<dyn Fn(HttpRequestEnvelope) -> BoxFuture<'static, Result<HttpResponseEnvelope, ServerError>> + Send + Sync + 'static>;
}

#[cfg(all(not(target_arch = "wasm32"), feature = "tls"))]
pub mod tls {
  use crate::{ServerError, ServerTlsConfig};
  use ntex::tls::{
    TlsVersion,
    server::{ClientAuth, TlsServerConfig},
    x509::{Certificate, Identity},
  };
  use std::sync::Arc;
  pub fn build_ntex_tls_server_config(cfg: &ServerTlsConfig) -> Result<TlsServerConfig, ServerError> {
    fn tls_err(e: impl std::fmt::Display) -> ServerError {
      ServerError::internal(e.to_string())
    }
    let prov = cordis_http::pq_crypto_provider(cfg.require_pq_kex);
    let id = match (&cfg.cert_chain_pem, &cfg.private_key_pem, &cfg.private_key_der) {
      (Some(c), Some(k), _) => Identity::from_pem_with_provider(c, k, Arc::clone(&prov)).map_err(tls_err)?,
      (None, None, Some(k)) if !cfg.cert_chain_der.is_empty() => {
        let s: Vec<_> = cfg.cert_chain_der.iter().map(Vec::as_slice).collect();
        Identity::from_der_with_provider(&s, k, Arc::clone(&prov)).map_err(tls_err)?
      }
      _ => return Err(ServerError::internal("TLS requires PEM or DER cert/key")),
    };
    let alpn = if cfg.alpn_protocols.is_empty() { vec![b"h2".to_vec(), b"http/1.1".to_vec()] } else { cfg.alpn_protocols.clone() };
    let mut tc = TlsServerConfig::new(id).rustls_provider(prov).alpn(alpn);
    if cfg.require_pq_kex {
      tc = tc.min_version(TlsVersion::Tls13);
    }
    let mut cas = Vec::new();
    for pem in &cfg.client_ca_pem {
      for cert in cordis_http::parse_pem_certs(pem).map_err(tls_err)? {
        cas.push(Certificate::from_der(cert.to_vec()).map_err(tls_err)?);
      }
    }
    for der in &cfg.client_ca_der {
      cas.push(Certificate::from_der(der.clone()).map_err(tls_err)?);
    }
    match (!cas.is_empty(), cfg.require_client_cert) {
      (true, true) => tc = tc.client_auth(ClientAuth::Required(cas)),
      (true, false) => tc = tc.client_auth(ClientAuth::Optional(cas)),
      (false, true) => return Err(ServerError::internal("client CA required")),
      (false, false) => {}
    }
    Ok(tc)
  }
}

pub mod middleware {
  //! Feature-gated server middlewares: `acl`, `cors`, `forwarded`, `rate_limit`, `static_files`.

  #[cfg(feature = "acl")]
  pub mod acl {
    use cordis_http::{normalize_hostname, normalize_ip, parse_bracketed_ipv6, split_host_port};
    use serde::{Deserialize, Serialize};
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "snake_case")]
    pub enum AllowedHosts {
      Any,
      List(Vec<String>),
    }
    #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(default)]
    pub struct AclConfig {
      pub allowed_hosts: Option<AllowedHosts>,
      pub deny_hosts: Vec<String>,
    }
    fn norm(raw: &str) -> Option<String> {
      let s = raw.trim();
      if s.is_empty() {
        return None;
      }
      if s.starts_with('[') {
        return parse_bracketed_ipv6(s).map(|(ip, _)| normalize_ip(std::net::IpAddr::V6(ip)).to_string());
      }
      if let Ok(ip) = s.parse::<std::net::Ipv6Addr>() {
        return Some(normalize_ip(std::net::IpAddr::V6(ip)).to_string());
      }
      let (host, _) = split_host_port(s)?;
      let host = normalize_hostname(host);
      (!host.is_empty()).then_some(host)
    }
    #[derive(Debug, Clone, Default)]
    struct CompiledHostSet {
      any: bool,
      exact: std::collections::HashSet<String>,
      suffixes: std::collections::HashSet<String>,
    }
    impl CompiledHostSet {
      fn from_patterns(patterns: &[String]) -> Self {
        let mut out = Self::default();
        for pat in patterns {
          let Some(p) = norm(pat) else { continue };
          if p == "*" {
            out.any = true;
          } else if let Some(s) = p.strip_prefix("*.") {
            if !s.is_empty() {
              out.suffixes.insert(s.to_owned());
            }
          } else {
            out.exact.insert(p);
          }
        }
        out
      }
      fn matches(&self, normalized_host: &str) -> bool {
        if self.any || self.exact.contains(normalized_host) {
          return true;
        }
        if self.suffixes.is_empty() {
          return false;
        }
        let mut rest = normalized_host;
        while let Some((_, suffix)) = rest.split_once('.') {
          if self.suffixes.contains(suffix) {
            return true;
          }
          rest = suffix;
        }
        false
      }
    }
    #[derive(Debug, Clone)]
    pub struct AclMatcher {
      allow_all: bool,
      allow: CompiledHostSet,
      deny: CompiledHostSet,
    }
    impl AclMatcher {
      pub fn new(cfg: &AclConfig) -> Self {
        let (allow_all, allow) = match &cfg.allowed_hosts {
          None | Some(AllowedHosts::Any) => (true, CompiledHostSet::default()),
          Some(AllowedHosts::List(l)) => (false, CompiledHostSet::from_patterns(l)),
        };
        Self { allow_all, allow, deny: CompiledHostSet::from_patterns(&cfg.deny_hosts) }
      }
      pub fn allows_host(&self, raw: &str) -> bool {
        let Some(h) = norm(raw) else { return false };
        (self.allow_all || self.allow.matches(&h)) && !self.deny.matches(&h)
      }
    }
    impl AclConfig {
      pub fn compile(&self) -> AclMatcher {
        AclMatcher::new(self)
      }
      pub fn allows_host(&self, raw: &str) -> bool {
        self.compile().allows_host(raw)
      }
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub fn register(ctx: &cordis_core::Context, cfg: AclConfig) -> Result<cordis_core::Disposable, cordis_core::CoreError> {
      let matcher = std::sync::Arc::new(cfg.compile());
      ctx.events().on_cascade_async::<crate::ServerRequestEvent, _>(
        move |p, next| {
          let matcher = std::sync::Arc::clone(&matcher);
          Box::pin(async move {
            let host = p.req.headers().get_cow("host");
            if !matcher.allows_host(host.as_deref().unwrap_or("")) {
              return Ok(Err(crate::HttpError::new(404, Some("Not Found")).into()));
            }
            next().await
          })
        },
        Default::default(),
      )
    }
  }

  #[cfg(feature = "cors")]
  pub mod cors {
    use serde::{Deserialize, Serialize};
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "snake_case")]
    pub enum OriginPolicy {
      Any,
      Reflect,
      Exact(String),
      List(Vec<String>),
    }
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(default)]
    pub struct CorsConfig {
      pub origin: OriginPolicy,
      pub methods: Vec<String>,
      pub allowed_headers: Option<Vec<String>>,
      pub exposed_headers: Vec<String>,
      pub credentials: bool,
      pub max_age: Option<u32>,
      pub preflight_continue: bool,
      pub options_success_status: u16,
    }
    impl Default for CorsConfig {
      fn default() -> Self {
        let methods = ["GET", "HEAD", "PUT", "PATCH", "POST", "DELETE"].map(Into::into).to_vec();
        Self { origin: OriginPolicy::Any, methods, allowed_headers: None, exposed_headers: vec![], credentials: false, max_age: None, preflight_continue: false, options_success_status: 204 }
      }
    }
    #[cfg(not(target_arch = "wasm32"))]
    enum CompiledOrigin {
      Any,
      Reflect,
      Exact(String),
      Set(std::collections::HashSet<String>),
    }
    #[cfg(not(target_arch = "wasm32"))]
    struct CompiledCors {
      origin: CompiledOrigin,
      methods: String,
      allowed_headers: Option<String>,
      exposed_headers: Option<String>,
      credentials: bool,
      max_age: Option<String>,
      preflight_continue: bool,
      options_success_status: u16,
    }
    #[cfg(not(target_arch = "wasm32"))]
    impl CompiledCors {
      fn new(cfg: CorsConfig) -> Self {
        let origin = match cfg.origin {
          OriginPolicy::Any => CompiledOrigin::Any,
          OriginPolicy::Reflect => CompiledOrigin::Reflect,
          OriginPolicy::Exact(e) => CompiledOrigin::Exact(e),
          OriginPolicy::List(l) => CompiledOrigin::Set(l.into_iter().collect()),
        };
        Self {
          origin,
          methods: cfg.methods.join(", "),
          allowed_headers: cfg.allowed_headers.map(|a| a.join(", ")),
          exposed_headers: (!cfg.exposed_headers.is_empty()).then(|| cfg.exposed_headers.join(", ")),
          credentials: cfg.credentials,
          max_age: cfg.max_age.map(|m| m.to_string()),
          preflight_continue: cfg.preflight_continue,
          options_success_status: cfg.options_success_status,
        }
      }
      fn varies_by_origin(&self) -> bool {
        !matches!(self.origin, CompiledOrigin::Any)
      }
      fn match_origin<'a>(&self, origin: &'a str) -> Option<&'a str> {
        match &self.origin {
          CompiledOrigin::Any => Some("*"),
          CompiledOrigin::Reflect => Some(origin),
          CompiledOrigin::Exact(e) => (e == origin).then_some(origin),
          CompiledOrigin::Set(s) => s.contains(origin).then_some(origin),
        }
      }
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub fn register(ctx: &cordis_core::Context, cfg: CorsConfig) -> Result<cordis_core::Disposable, crate::ServerError> {
      if cfg.credentials && matches!(cfg.origin, OriginPolicy::Any) {
        return Err(crate::ServerError::internal("CORS credentials cannot be combined with wildcard origin '*'"));
      }
      let cfg = std::sync::Arc::new(CompiledCors::new(cfg));
      ctx
        .events()
        .on_cascade_async::<crate::ServerRequestEvent, _>(
          move |p, next| {
            let cfg = std::sync::Arc::clone(&cfg);
            Box::pin(async move {
              if cfg.varies_by_origin() {
                p.res.append_header("vary", "Origin");
              }
              let origin = p.req.headers().get_cow("origin");
              let Some(o) = origin.as_deref().and_then(|o| cfg.match_origin(o)) else {
                return next().await;
              };
              p.res.set_header_str("access-control-allow-origin", o);
              if cfg.credentials {
                p.res.set_header_str("access-control-allow-credentials", "true");
              }
              if let Some(ref exposed) = cfg.exposed_headers {
                p.res.set_header_str("access-control-expose-headers", exposed.as_str());
              }
              if p.req.method() == "OPTIONS" && p.req.headers().get_first("access-control-request-method").is_some() {
                p.res.set_header_str("access-control-allow-methods", cfg.methods.as_str());
                if let Some(ref ah) = cfg.allowed_headers {
                  p.res.set_header_str("access-control-allow-headers", ah.as_str());
                } else {
                  p.res.append_header("vary", "Access-Control-Request-Headers");
                  if let Some(h) = p.req.headers().get_cow("access-control-request-headers") {
                    if !cordis_http::is_valid_http_field_value(&h) || !h.is_ascii() || h.contains('\t') {
                      return Ok(Err(crate::HttpError::new(400, Some("Invalid Access-Control-Request-Headers")).into()));
                    }
                    p.res.set_header_str("access-control-allow-headers", &h);
                  }
                }
                if let Some(ref ma) = cfg.max_age {
                  p.res.set_header_str("access-control-max-age", ma.as_str());
                }
                if !cfg.preflight_continue {
                  p.res.status(cfg.options_success_status).bytes(Vec::new());
                  return Ok(Ok(()));
                }
              }
              next().await
            })
          },
          Default::default(),
        )
        .map_err(Into::into)
    }
  }

  #[cfg(feature = "forwarded")]
  pub mod forwarded {
    pub use cordis_http::{IpRange, normalize_ip};
    use cordis_http::{parse_bracketed_ipv6, split_host_port};
    use serde::{Deserialize, Serialize};
    use std::{
      collections::{BTreeMap, HashSet},
      net::{IpAddr, Ipv4Addr, Ipv6Addr},
    };

    pub fn parse_ip(raw: &str) -> Option<IpAddr> {
      let s = raw.trim().trim_matches('"');
      if s.starts_with('[') {
        return parse_bracketed_ipv6(s).map(|(v, _)| normalize_ip(IpAddr::V6(v)));
      }
      if let Ok(ip) = s.parse::<IpAddr>() {
        return Some(normalize_ip(ip));
      }
      split_host_port(s)?.0.parse::<Ipv4Addr>().ok().map(IpAddr::V4)
    }
    #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "snake_case")]
    pub enum TrustProxyConfig {
      #[default]
      None,
      All(bool),
      Hops(usize),
      Ranges(Vec<String>),
    }
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    struct CompiledRanges {
      any_v4: bool,
      any_v6: bool,
      v4: Vec<(u32, HashSet<u32>)>,
      v6: Vec<(u128, HashSet<u128>)>,
    }
    impl CompiledRanges {
      fn from_ranges(ranges: impl IntoIterator<Item = IpRange>) -> Self {
        let (mut any_v4, mut any_v6) = (false, false);
        let (mut m4, mut m6): (BTreeMap<u8, HashSet<u32>>, BTreeMap<u8, HashSet<u128>>) = Default::default();
        for range in ranges {
          match range.parts() {
            (IpAddr::V4(_), 0) => any_v4 = true,
            (IpAddr::V4(ip), p) if p <= 32 => {
              m4.entry(p).or_default().insert(u32::from(ip) & IpRange::mask_v4(p));
            }
            (IpAddr::V6(_), 0) => any_v6 = true,
            (IpAddr::V6(ip), p) if p <= 128 => {
              m6.entry(p).or_default().insert(u128::from(ip) & IpRange::mask_v6(p));
            }
            _ => {}
          }
        }
        let v4 = if any_v4 { Vec::new() } else { m4.into_iter().rev().map(|(p, s)| (IpRange::mask_v4(p), s)).collect() };
        let v6 = if any_v6 { Vec::new() } else { m6.into_iter().rev().map(|(p, s)| (IpRange::mask_v6(p), s)).collect() };
        Self { any_v4, any_v6, v4, v6 }
      }
      fn contains(&self, ip: IpAddr) -> bool {
        match normalize_ip(ip) {
          IpAddr::V4(a) => self.any_v4 || self.v4.iter().any(|(m, s)| s.contains(&(u32::from(a) & m))),
          IpAddr::V6(a) => self.any_v6 || self.v6.iter().any(|(m, s)| s.contains(&(u128::from(a) & m))),
        }
      }
    }
    #[derive(Debug, Clone, PartialEq, Eq)]
    enum CompiledTrustProxy {
      None,
      All,
      Hops(usize),
      Ranges(CompiledRanges),
    }
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct TrustProxyMatcher(CompiledTrustProxy);
    impl TrustProxyMatcher {
      pub fn new(cfg: &TrustProxyConfig) -> Self {
        let inner = match cfg {
          TrustProxyConfig::None | TrustProxyConfig::All(false) => CompiledTrustProxy::None,
          TrustProxyConfig::All(true) => CompiledTrustProxy::All,
          TrustProxyConfig::Hops(n) => CompiledTrustProxy::Hops(*n),
          TrustProxyConfig::Ranges(list) => {
            let mut ranges = Vec::with_capacity(list.len());
            for e in list {
              let t = e.trim();
              if t.eq_ignore_ascii_case("loopback") {
                ranges.extend([IpRange::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 0)), 8), IpRange::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 128)]);
              } else if t.eq_ignore_ascii_case("linklocal") {
                ranges.extend([IpRange::new(IpAddr::V4(Ipv4Addr::new(169, 254, 0, 0)), 16), IpRange::new(IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0)), 10)]);
              } else if t.eq_ignore_ascii_case("uniquelocal") {
                ranges.extend([
                  IpRange::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 8),
                  IpRange::new(IpAddr::V4(Ipv4Addr::new(172, 16, 0, 0)), 12),
                  IpRange::new(IpAddr::V4(Ipv4Addr::new(192, 168, 0, 0)), 16),
                  IpRange::new(IpAddr::V6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0)), 7),
                ]);
              } else if let Some(r) = IpRange::parse(t) {
                ranges.push(r);
              }
            }
            CompiledTrustProxy::Ranges(CompiledRanges::from_ranges(ranges))
          }
        };
        Self(inner)
      }
      fn is_trusted(&self, ip: IpAddr, hop: usize) -> bool {
        match &self.0 {
          CompiledTrustProxy::None => false,
          CompiledTrustProxy::All => true,
          CompiledTrustProxy::Hops(n) => hop < *n,
          CompiledTrustProxy::Ranges(ranges) => ranges.contains(ip),
        }
      }
      pub fn resolve_client_ip(&self, peer_ip: IpAddr, xff: Option<&str>) -> IpAddr {
        let mut client = normalize_ip(peer_ip);
        if self.is_trusted(client, 0)
          && let Some(xff) = xff
        {
          for (i, token) in xff.rsplit(',').enumerate() {
            let Some(ip) = parse_ip(token) else {
              break;
            };
            client = ip;
            if !self.is_trusted(ip, i + 1) {
              break;
            }
          }
        }
        client
      }
    }
    impl TrustProxyConfig {
      pub fn compile(&self) -> TrustProxyMatcher {
        TrustProxyMatcher::new(self)
      }
      pub fn resolve_client_ip(&self, peer_ip: IpAddr, xff: Option<&str>) -> IpAddr {
        self.compile().resolve_client_ip(peer_ip, xff)
      }
    }
  }

  #[cfg(feature = "rate-limit")]
  pub mod rate_limit {
    use super::forwarded::TrustProxyConfig;
    use cordis_core::lock::lock;
    use serde::{Deserialize, Serialize};
    use std::collections::{HashMap, VecDeque, hash_map::RandomState};
    use std::{
      hash::BuildHasher,
      sync::Mutex,
      time::{Duration, Instant},
    };

    const SHARDS: usize = 16;
    struct Shard {
      cap: usize,
      seq: u64,
      map: HashMap<String, (u64, Instant, u64)>,
      order: VecDeque<(String, u64)>,
    }
    impl Shard {
      fn check(&mut self, key: &str, now: Instant, max: u64, win: Duration) -> RateLimitResult {
        while let Some((old, g)) = self.order.front() {
          match self.map.get(old) {
            Some(x) if x.2 == *g && now < x.1 => break,
            Some(x) if x.2 == *g => {
              let (old, _) = self.order.pop_front().expect("front");
              self.map.remove(&old);
            }
            _ => {
              self.order.pop_front();
            }
          }
        }
        let expired = self.map.get(key).is_some_and(|e| now >= e.1);
        if expired || !self.map.contains_key(key) {
          while !expired
            && self.map.len() >= self.cap
            && let Some((old, g)) = self.order.pop_front()
          {
            if self.map.get(&old).is_some_and(|x| x.2 == g) {
              self.map.remove(&old);
            }
          }
          self.seq += 1;
          self.order.push_back((key.to_owned(), self.seq));
          self.map.insert(key.to_owned(), (0, now + win, self.seq));
        }
        let (cnt, exp, _) = self.map.get_mut(key).expect("present");
        let allowed = *cnt < max;
        *cnt += u64::from(allowed);
        let reset_secs = exp.saturating_duration_since(now).as_secs().max(1);
        RateLimitResult { allowed, limit: max, remaining: max.saturating_sub(*cnt), reset_secs }
      }
    }
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(default)]
    pub struct RateLimitConfig {
      pub max: u64,
      pub window_ms: u64,
      pub max_keys: usize,
      pub add_headers: bool,
      pub error_message: String,
      pub trust_proxy: TrustProxyConfig,
    }
    impl Default for RateLimitConfig {
      fn default() -> Self {
        Self { max: 100, window_ms: 60_000, max_keys: 10_000, add_headers: true, error_message: "Too Many Requests".into(), trust_proxy: TrustProxyConfig::None }
      }
    }
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct RateLimitResult {
      pub allowed: bool,
      pub limit: u64,
      pub remaining: u64,
      pub reset_secs: u64,
    }
    pub struct RateLimitStore {
      max: u64,
      window: Duration,
      hasher: RandomState,
      shards: [Mutex<Shard>; SHARDS],
    }
    impl RateLimitStore {
      pub fn new(cfg: &RateLimitConfig) -> Self {
        let t = cfg.max_keys.max(1);
        let shards = std::array::from_fn(|i| Mutex::new(Shard { cap: (t / SHARDS + usize::from(i < t % SHARDS)).max(1), seq: 0, map: HashMap::new(), order: VecDeque::new() }));
        Self { max: cfg.max, window: Duration::from_millis(cfg.window_ms.max(1)), hasher: RandomState::new(), shards }
      }
      pub fn check_at(&self, key: &str, now: Instant) -> RateLimitResult {
        let i = (self.hasher.hash_one(key) as usize) & (SHARDS - 1);
        lock(&self.shards[i]).check(key, now, self.max, self.window)
      }
      pub fn check(&self, key: &str) -> RateLimitResult {
        self.check_at(key, Instant::now())
      }
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub fn register(ctx: &cordis_core::Context, cfg: RateLimitConfig) -> Result<cordis_core::Disposable, crate::ServerError> {
      let trust_proxy = cfg.trust_proxy.compile();
      let st = std::sync::Arc::new((RateLimitStore::new(&cfg), trust_proxy, cfg));
      ctx
        .events()
        .on_cascade_async::<crate::ServerRequestEvent, _>(
          move |p, next| {
            let st = std::sync::Arc::clone(&st);
            Box::pin(async move {
              if st.2.max == 0 {
                return next().await;
              }
              let xff = p.req.headers().get_cow("x-forwarded-for");
              let key = p.req.remote_ip().map_or_else(|| "unknown".into(), |ip| st.1.resolve_client_ip(ip, xff.as_deref()).to_string());
              let r = st.0.check(&key);
              if r.allowed {
                if st.2.add_headers {
                  p.res.set_header("x-ratelimit-limit", r.limit.to_string()).set_header("x-ratelimit-remaining", r.remaining.to_string()).set_header("x-ratelimit-reset", r.reset_secs.to_string());
                }
                return next().await;
              }
              let mut err = crate::HttpError::new(429, Some(st.2.error_message.clone())).with_code("RATE_LIMITED");
              if st.2.add_headers {
                err.headers.extend([("x-ratelimit-limit".into(), r.limit.to_string()), ("x-ratelimit-remaining".into(), "0".into()), ("retry-after".into(), r.reset_secs.to_string())]);
              }
              Ok(Err(err.into()))
            })
          },
          Default::default(),
        )
        .map_err(Into::into)
    }
  }

  #[cfg(feature = "static-files")]
  pub mod static_files {
    pub use cordis_http::mime_type_for_path;
    use serde::{Deserialize, Serialize};
    use std::collections::BTreeMap;
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
    #[serde(rename_all = "lowercase")]
    pub enum DotfilesPolicy {
      #[default]
      Ignore,
      Deny,
      Allow,
    }
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(default)]
    pub struct StaticConfig {
      pub root: String,
      pub index: Vec<String>,
      pub extensions: Vec<String>,
      pub dotfiles: DotfilesPolicy,
      pub etag: bool,
      pub last_modified: bool,
      pub max_age: u64,
      pub immutable: bool,
      pub cache_control: bool,
      pub redirect: bool,
      pub precompressed: bool,
      pub fallthrough: bool,
      pub accept_ranges: bool,
      pub spa_fallback: Option<String>,
      pub exclude: Vec<String>,
      pub headers: BTreeMap<String, String>,
    }
    impl Default for StaticConfig {
      fn default() -> Self {
        Self {
          root: String::new(),
          index: vec!["index.html".into()],
          extensions: vec![],
          dotfiles: DotfilesPolicy::Ignore,
          etag: true,
          last_modified: true,
          max_age: 0,
          immutable: false,
          cache_control: true,
          redirect: true,
          precompressed: false,
          fallthrough: true,
          accept_ranges: true,
          spa_fallback: None,
          exclude: vec![],
          headers: BTreeMap::new(),
        }
      }
    }
    impl StaticConfig {
      pub fn new(root: impl Into<String>) -> Self {
        Self { root: root.into(), ..Self::default() }
      }
    }
    pub fn parse_single_byte_range(hdr: &str, total: u64) -> Result<Option<(u64, u64)>, &'static str> {
      let Some(spec) = hdr.trim().strip_prefix("bytes=") else {
        return Ok(None);
      };
      let (s, e) = spec.split_once('-').filter(|_| !spec.contains(',') && total > 0).ok_or("range")?;
      let (s, e) = (s.trim(), e.trim());
      let (a, b) = if s.is_empty() {
        (total.saturating_sub(e.parse::<u64>().ok().filter(|&n| n > 0).ok_or("range")?), total - 1)
      } else {
        let a = s.parse::<u64>().map_err(|_| "range")?;
        let b = if e.is_empty() { total - 1 } else { e.parse::<u64>().map_err(|_| "range")?.min(total - 1) };
        (a, b)
      };
      (a < total && b >= a).then_some(Some((a, b))).ok_or("range")
    }
    #[cfg(not(target_arch = "wasm32"))]
    mod native {
      use super::{DotfilesPolicy, StaticConfig, mime_type_for_path, parse_single_byte_range};
      use crate::http::{format_http_date, is_fresh};
      use crate::native_rt::{negotiate_precompressed, prefix_from_path};
      use crate::{HttpResponseData, HttpRoute, Request, Response, RouteNext, RouteOptions, Server, ServerError};
      use bytes::Bytes;
      use cordis_core::Context;
      use cordis_fs::{EntryType, Fs, FsError, FsErrorCode, FsIntercept, FsPermissionSet, ResolveAndStatResult, StatOptions, Stats, glob::GlobMatcher};
      use futures_util::StreamExt;
      use std::sync::Arc;
      use tokio::sync::OnceCell;
      use url::Url;

      struct CachedRoot {
        root: Url,
        confined_fs: Fs,
      }
      struct State {
        fs: Fs,
        root: Url,
        cached_root: OnceCell<CachedRoot>,
        prefix: String,
        cfg: StaticConfig,
        excludes: GlobMatcher,
      }
      pub fn register(ctx: &Context, cfg: StaticConfig) -> Result<Arc<HttpRoute>, ServerError> {
        let srv = ctx.get_named::<Server>("std:server").ok_or_else(|| ServerError::internal("std:server not registered"))?;
        let fs = ctx.get_named::<Fs>("std:fs").ok_or_else(|| ServerError::internal("std:fs not registered"))?;
        let fs = fs.with_intercept(fs.resolve_intercept()).map_err(|e| ServerError::internal(e.to_string()))?;
        let raw = if cfg.root.contains("://") {
          Url::parse(&cfg.root).map_err(|e| ServerError::internal(e.to_string()))?
        } else {
          let p = std::path::PathBuf::from(&cfg.root);
          let abs = if p.is_absolute() { p } else { std::env::current_dir().unwrap_or_default().join(p) };
          Url::from_directory_path(&abs).map_err(|_| ServerError::internal(format!("invalid root: {}", cfg.root)))?
        };
        let root = Url::parse(&format!("{}/", raw.as_str().trim_end_matches('/'))).map_err(|e| ServerError::internal(e.to_string()))?;
        let prefix = srv.resolve_intercept().path.map(prefix_from_path).unwrap_or_default();
        let st = Arc::new(State { fs, root, cached_root: OnceCell::new(), prefix, excludes: GlobMatcher::new(&cfg.exclude), cfg });
        srv.all(
          ctx,
          "/*path",
          Arc::new(move |req, res, next| {
            let st = Arc::clone(&st);
            Box::pin(async move { serve(&st, req, res, next).await })
          }),
          RouteOptions::new(),
        )
      }
      fn push_segments(base: &Url, segs: &[&str]) -> Result<Url, FsError> {
        let mut u = base.clone();
        if !segs.is_empty() {
          let mut ps = u.path_segments_mut().map_err(|()| FsError::new(FsErrorCode::InvalidPath, None, "cannot modify URL path"))?;
          ps.pop_if_empty();
          for &seg in segs {
            if !seg.is_empty() {
              ps.push(seg);
            }
          }
        }
        Ok(u)
      }
      fn append_ext(url: &Url, ext: &str) -> Option<Url> {
        let mut u = url.clone();
        let last = u.path_segments()?.next_back()?.to_owned();
        if last.is_empty() {
          return None;
        }
        let dec = cordis_fs::decode_percent_strict(&last)?;
        let mut ps = u.path_segments_mut().ok()?;
        ps.pop();
        ps.push(&format!("{dec}{ext}"));
        drop(ps);
        Some(u)
      }
      async fn cached_root(st: &State) -> Result<&CachedRoot, FsError> {
        st.cached_root
          .get_or_try_init(|| async {
            let croot = st.fs.realpath(st.root.clone()).await?;
            let pfx = format!("{}/", croot.as_str().trim_end_matches('/'));
            let root = Url::parse(&pfx).map_err(|e| FsError::new(FsErrorCode::InvalidPath, None, e.to_string()))?;
            let confined_fs = st.fs.with_intercept(FsIntercept::allow(pfx.as_str(), FsPermissionSet::READ))?;
            Ok(CachedRoot { root, confined_fs })
          })
          .await
      }
      struct ResolvedFile {
        logical: Url,
        canonical: Url,
        stats: Stats,
        precompressed: Option<&'static str>,
      }
      enum ResolveOutcome {
        File(Box<ResolvedFile>),
        RedirectDir,
      }
      fn apply_common_headers(res: &Response, cfg: &StaticConfig, etag: Option<&str>, last_mod: Option<&str>, pre: Option<&'static str>) {
        if let Some(e) = etag {
          res.set_header_str("etag", e);
        }
        if let Some(d) = last_mod {
          res.set_header_str("last-modified", d);
        }
        if cfg.cache_control {
          let imm = if cfg.immutable { ", immutable" } else { "" };
          res.set_header("cache-control", format!("public, max-age={}{imm}", cfg.max_age));
        }
        for (k, v) in &cfg.headers {
          res.set_header_str(k, v);
        }
        if let Some(enc) = pre {
          res.set_header_str("content-encoding", enc);
        }
        if cfg.precompressed {
          res.append_vary_accept_encoding();
        }
      }
      async fn map_fs_error(code: FsErrorCode, fallthrough: bool, next: RouteNext) -> Result<Option<HttpResponseData>, ServerError> {
        match code {
          FsErrorCode::NotFound if fallthrough => next().await,
          FsErrorCode::NotFound => Ok(Some(HttpResponseData::new(404, Bytes::new()))),
          FsErrorCode::PermissionDenied | FsErrorCode::InterceptDenied | FsErrorCode::NotSupported | FsErrorCode::CrossesDevices => Ok(Some(HttpResponseData::new(403, Bytes::new()))),
          FsErrorCode::InvalidPath => Ok(Some(HttpResponseData::new(400, Bytes::new()))),
          _ => Ok(Some(HttpResponseData::new(500, Bytes::new()))),
        }
      }
      async fn serve(st: &State, req: Request, res: Response, next: RouteNext) -> Result<Option<HttpResponseData>, ServerError> {
        if !matches!(req.method(), "GET" | "HEAD") {
          return next().await;
        }
        let empty = |s| Ok(Some(HttpResponseData::new(s, Bytes::new())));
        let reject = |s, next: RouteNext| async move { if st.cfg.fallthrough { next().await } else { empty(s) } };
        let raw_path = req.path();
        let sub_path = if st.prefix.is_empty() {
          raw_path
        } else if raw_path == st.prefix {
          ""
        } else if let Some(rest) = raw_path.strip_prefix(&st.prefix)
          && rest.starts_with('/')
        {
          rest
        } else {
          return next().await;
        };
        let Some(dec) = cordis_fs::decode_percent_strict(sub_path) else {
          return reject(400, next).await;
        };
        let rel = dec.trim_start_matches('/');
        if rel.split('/').any(|s| s == ".." || s.contains('\\') || s.contains('\0')) {
          return reject(400, next).await;
        }
        let segs: Vec<&str> = rel.split('/').filter(|s| !s.is_empty() && *s != ".").collect();
        if let Err(e) = check_segments_access(&segs, &st.excludes, st.cfg.dotfiles) {
          return if e.code == FsErrorCode::PermissionDenied { empty(403) } else { reject(404, next).await };
        }
        let Ok(cached) = cached_root(st).await else {
          return empty(500);
        };
        let pre_encs: &[(&'static str, &'static str)] = if st.cfg.precompressed
          && let Some(ae) = req.headers().get_cow("accept-encoding")
        {
          negotiate_precompressed(&ae)
        } else {
          &[]
        };
        let rctx = ResolveCtx { st, cached, pre_encs };
        let mut attempt = 0u8;
        let (logical, s, pre, etag, last_mod, range, opened) = loop {
          let target = rctx.resolve(&segs, raw_path.ends_with('/'), st.cfg.redirect && !raw_path.ends_with('/')).await;
          let (logical, url, s, pre) = match target {
            Ok(ResolveOutcome::RedirectDir) => {
              let mut loc = format!("/{}/", raw_path.trim_start_matches('/'));
              if let Some((_, q)) = req.url().split_once('?') {
                loc.push('?');
                loc.push_str(q);
              }
              res.status(301).set_header("location", loc).bytes(Vec::new());
              return Ok(None);
            }
            Ok(ResolveOutcome::File(f)) => (f.logical, f.canonical, f.stats, f.precompressed),
            Err(e) if matches!(e.code, FsErrorCode::Unknown | FsErrorCode::Busy) && attempt < 4 => {
              attempt += 1;
              continue;
            }
            Err(e) => return map_fs_error(e.code, st.cfg.fallthrough, next).await,
          };
          let etag = st.cfg.etag.then(|| match pre {
            Some(enc) => format!("W/\"{:x}-{:x}-{enc}\"", s.size, s.mtime_ms.max(0) as u64),
            None => format!("W/\"{:x}-{:x}\"", s.size, s.mtime_ms.max(0) as u64),
          });
          let last_mod = (st.cfg.last_modified && s.mtime_ms >= 0).then(|| format_http_date((s.mtime_ms / 1000) as u64)).flatten();
          if is_fresh(req.headers(), etag.as_deref(), Some(s.mtime_ms)) {
            apply_common_headers(&res, &st.cfg, etag.as_deref(), last_mod.as_deref(), pre);
            res.status(304).bytes(Vec::new());
            return Ok(None);
          }
          let range = match (st.cfg.accept_ranges, req.headers().get_cow("range")) {
            (true, Some(rh)) => match parse_single_byte_range(&rh, s.size) {
              Ok(r) => r,
              Err(_) => {
                res.status(416).set_header("content-range", format!("bytes */{}", s.size)).bytes(Vec::new());
                return Ok(None);
              }
            },
            _ => None,
          };
          let open_res = if req.method() == "HEAD" {
            Ok(None)
          } else {
            match cached.confined_fs.file(url).and_then(|mut file| {
              if let Some((a, b)) = range {
                file = file.slice(Some(a as i64), Some((b + 1) as i64));
              }
              file.stream(None)
            }) {
              Ok(mut strm) => match strm.next().await {
                Some(Ok(first)) => Ok(Some((Bytes::from(first), strm))),
                Some(Err(e)) => Err(e),
                None => Ok(None),
              },
              Err(e) => Err(e),
            }
          };
          match open_res {
            Ok(opened) => break (logical, s, pre, etag, last_mod, range, opened),
            Err(e) if matches!(e.code, FsErrorCode::Unknown | FsErrorCode::Busy) && attempt < 4 => {
              attempt += 1;
              continue;
            }
            Err(e) => return map_fs_error(e.code, st.cfg.fallthrough, next).await,
          }
        };
        apply_common_headers(&res, &st.cfg, etag.as_deref(), last_mod.as_deref(), pre);
        res.set_header_str("content-type", mime_type_for_path(logical.path()));
        if st.cfg.accept_ranges {
          res.set_header_str("accept-ranges", "bytes");
        }
        if let Some((a, b)) = range {
          res.status(206).set_header("content-range", format!("bytes {a}-{b}/{}", s.size)).set_header("content-length", (b - a + 1).to_string());
        } else {
          res.set_header("content-length", s.size.to_string());
        }
        if let Some((first, rest)) = opened {
          let rest = rest.map(|r| r.map(Bytes::from).map_err(|e| ServerError::internal(e.to_string())));
          res.stream(Box::pin(futures_util::stream::once(async move { Ok(first) }).chain(rest)));
        } else {
          res.bytes(Vec::new());
        }
        Ok(None)
      }
      struct FileCandidate {
        url: Url,
        logical: Url,
        precompressed: Option<&'static str>,
      }
      fn push_file_variants(out: &mut Vec<FileCandidate>, logical: Url, pre_encs: &[(&'static str, &'static str)]) {
        for &(enc, ext) in pre_encs {
          if let Some(url) = append_ext(&logical, ext) {
            out.push(FileCandidate { url, logical: logical.clone(), precompressed: Some(enc) });
          }
        }
        out.push(FileCandidate { url: logical.clone(), logical, precompressed: None });
      }
      fn check_segments_access<S: AsRef<str>>(segs: &[S], excludes: &GlobMatcher, dotfiles: DotfilesPolicy) -> Result<(), FsError> {
        if segs.iter().any(|s| s.as_ref().starts_with('.')) {
          match dotfiles {
            DotfilesPolicy::Deny => return Err(FsError::new(FsErrorCode::PermissionDenied, None, "dotfile denied")),
            DotfilesPolicy::Ignore => return Err(FsError::new(FsErrorCode::NotFound, None, "dotfile ignored")),
            DotfilesPolicy::Allow => {}
          }
        }
        let joined: Vec<&str> = segs.iter().map(AsRef::as_ref).collect();
        if excludes.is_match(&joined.join("/")) {
          return Err(FsError::new(FsErrorCode::NotFound, None, "excluded"));
        }
        Ok(())
      }
      struct ResolveCtx<'a> {
        st: &'a State,
        cached: &'a CachedRoot,
        pre_encs: &'a [(&'static str, &'static str)],
      }
      impl ResolveCtx<'_> {
        fn check_url_access(&self, logical: &Url, canonical: &Url) -> Result<(), FsError> {
          let root_str = self.cached.root.as_str();
          let check_one = |url: &Url| {
            let url_str = url.as_str();
            let segs: Vec<String> = if let Some(encoded_rel) = url_str.strip_prefix(root_str) {
              let decoded = cordis_fs::decode_percent_strict(encoded_rel).ok_or_else(|| FsError::new(FsErrorCode::NotFound, None, "excluded"))?;
              decoded.split('/').filter(|s| !s.is_empty() && *s != ".").map(str::to_owned).collect()
            } else if url_str == root_str.trim_end_matches('/') {
              Vec::new()
            } else {
              return Err(FsError::new(FsErrorCode::NotFound, None, "excluded"));
            };
            check_segments_access(&segs, &self.st.excludes, self.st.cfg.dotfiles)
          };
          check_one(logical)?;
          check_one(canonical)
        }
        async fn eval_candidates(&self, list: &[FileCandidate], results: &[Result<ResolveAndStatResult, FsError>]) -> Result<Option<ResolveOutcome>, FsError> {
          let mut extra: Option<(usize, Vec<Result<ResolveAndStatResult, FsError>>)> = None;
          for (pos, cand) in list.iter().enumerate() {
            let res = if pos < results.len() {
              results.get(pos)
            } else {
              if extra.is_none() {
                let rem: Vec<Url> = list[pos..].iter().map(|c| c.url.clone()).collect();
                extra = Some((pos, self.cached.confined_fs.resolve_and_stat_batch(&rem, StatOptions::default()).await?));
              }
              let (base, fb) = extra.as_ref().unwrap();
              fb.get(pos - base)
            };
            match res {
              Some(Ok(r)) if r.stats.entry_type == EntryType::File => match self.check_url_access(&cand.logical, &r.url) {
                Ok(()) => {
                  return Ok(Some(ResolveOutcome::File(Box::new(ResolvedFile { logical: cand.logical.clone(), canonical: r.url.clone(), stats: r.stats.clone(), precompressed: cand.precompressed }))));
                }
                Err(e) if e.code == FsErrorCode::PermissionDenied => return Err(e),
                Err(_) => continue,
              },
              Some(Err(e)) if cand.precompressed.is_none() && matches!(e.code, FsErrorCode::PermissionDenied | FsErrorCode::InterceptDenied | FsErrorCode::NotSupported) => return Err(e.clone()),
              _ => {}
            }
          }
          Ok(None)
        }
        async fn probe_candidates(&self, list: &[FileCandidate]) -> Result<Option<ResolveOutcome>, FsError> {
          if list.is_empty() {
            return Ok(None);
          }
          let urls: Vec<Url> = list.iter().map(|c| c.url.clone()).collect();
          let results = self.cached.confined_fs.resolve_and_stat_batch(&urls, StatOptions::default()).await?;
          self.eval_candidates(list, &results).await
        }
        async fn resolve_phase(&self, segs: &[&str], ends_with_slash: bool, allow_redirect: bool, probe_index: bool, probe_extensions: bool) -> Result<ResolveOutcome, FsError> {
          let (fs, root, cfg) = (&self.cached.confined_fs, &self.cached.root, &self.st.cfg);
          let t = push_segments(root, segs)?;
          let mut cands = Vec::with_capacity(self.pre_encs.len() + 1);
          if !segs.is_empty() && !ends_with_slash {
            push_file_variants(&mut cands, t.clone(), self.pre_encs);
          } else {
            cands.push(FileCandidate { url: t.clone(), logical: t.clone(), precompressed: None });
          }
          let urls: Vec<Url> = cands.iter().map(|c| c.url.clone()).collect();
          let results = fs.resolve_and_stat_batch(&urls, StatOptions::default()).await?;
          let direct_idx = cands.len() - 1;
          if let Some(found) = self.eval_candidates(&cands[..direct_idx], &results).await? {
            return Ok(found);
          }
          let direct_res = match results.get(direct_idx) {
            Some(r) => r.clone(),
            None => {
              fs.resolve_and_stat_batch(std::slice::from_ref(&urls[direct_idx]), StatOptions::default()).await?.pop().unwrap_or_else(|| Err(FsError::new(FsErrorCode::NotFound, None, "not found")))
            }
          };
          match direct_res {
            Ok(r) if r.stats.entry_type == EntryType::File => {
              self.check_url_access(&t, &r.url)?;
              Ok(ResolveOutcome::File(Box::new(ResolvedFile { logical: t, canonical: r.url, stats: r.stats, precompressed: None })))
            }
            Ok(r) if r.stats.entry_type == EntryType::Directory => {
              self.check_url_access(&t, &r.url)?;
              if allow_redirect {
                return Ok(ResolveOutcome::RedirectDir);
              }
              if probe_index && !cfg.index.is_empty() {
                let mut idx_cands = Vec::new();
                for i in &cfg.index {
                  let idx_segs: Vec<&str> = i.split('/').filter(|s| !s.is_empty()).collect();
                  if let Ok(u) = push_segments(&t, &idx_segs) {
                    push_file_variants(&mut idx_cands, u, self.pre_encs);
                  }
                }
                if let Some(found) = self.probe_candidates(&idx_cands).await? {
                  return Ok(found);
                }
              }
              Err(FsError::new(FsErrorCode::NotFound, None, "index not found"))
            }
            Err(e) => {
              if e.code == FsErrorCode::NotFound
                && probe_extensions
                && !cfg.extensions.is_empty()
                && let Some((last, init)) = segs.split_last()
              {
                let mut ext_cands = Vec::new();
                for x in &cfg.extensions {
                  let with_ext = format!("{last}.{}", x.trim_start_matches('.'));
                  let mut ext_segs = init.to_vec();
                  ext_segs.push(&with_ext);
                  if let Ok(u) = push_segments(root, &ext_segs) {
                    push_file_variants(&mut ext_cands, u, self.pre_encs);
                  }
                }
                if let Some(found) = self.probe_candidates(&ext_cands).await? {
                  return Ok(found);
                }
              }
              Err(e)
            }
            Ok(_) => Err(FsError::new(FsErrorCode::NotFound, None, "not a file")),
          }
        }
        async fn resolve(&self, segs: &[&str], ends_with_slash: bool, allow_redirect: bool) -> Result<ResolveOutcome, FsError> {
          match self.resolve_phase(segs, ends_with_slash, allow_redirect, !allow_redirect, true).await {
            Err(e) if e.code == FsErrorCode::NotFound => {
              if let Some(ref fallback) = self.st.cfg.spa_fallback {
                let spa_segs: Vec<&str> = fallback.trim_start_matches('/').split('/').filter(|s| !s.is_empty() && *s != ".").collect();
                self.resolve_phase(&spa_segs, fallback.ends_with('/'), false, true, false).await
              } else {
                Err(e)
              }
            }
            other => other,
          }
        }
      }
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub use native::register;
  }
}

pub use events::*;
#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
pub use http::compression;
pub use http::{accept, body, cookie, sse};
#[cfg(feature = "acl")]
pub use middleware::acl;
#[cfg(feature = "cors")]
pub use middleware::cors;
#[cfg(feature = "forwarded")]
pub use middleware::forwarded;
#[cfg(feature = "rate-limit")]
pub use middleware::rate_limit;
#[cfg(feature = "static-files")]
pub use middleware::static_files;
pub use protocol::*;
#[cfg(not(target_arch = "wasm32"))]
pub use server::{FallbackHandle, HttpMiddleware, HttpRoute, RouteGroup, RouteHooks, RouteNext, Server, async_handler, async_middleware};
pub use wasm::{WasmHttpHandler, WasmPluginHandler};

//! Consolidated routing, HTTP utilities, and native `ntex` server runtime.

use crate::protocol::{BodyLimit, HttpError, ServerError};
use bytes::{Buf, Bytes, BytesMut};
use cordis_core::lock::{lock, read, write};
use cordis_integrity::codec::{PostcardDecodeError, decode_postcard_bounded};
use futures_util::{Stream, StreamExt, stream};
#[cfg(not(target_arch = "wasm32"))]
use http::sse::{SSE_CONTENT_TYPE, SseEvent, SseKeepAlive};
#[cfg(not(target_arch = "wasm32"))]
use ntex::http::header::{HeaderMap, HeaderName, HeaderValue};
use serde::{Serialize, de::DeserializeOwned};
#[cfg(not(target_arch = "wasm32"))]
use std::task::Poll;
use std::{
  any::{Any, TypeId},
  borrow::Cow,
  collections::HashMap,
  fmt::Display,
  pin::Pin,
  str::FromStr,
  sync::{Arc, Mutex, OnceLock, RwLock},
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

fn herr(s: u16, m: &str) -> ServerError {
  HttpError::new(s, Some(m)).into()
}

fn payload_too_large() -> ServerError {
  HttpError::new(413, Some("Payload Too Large")).with_code("PAYLOAD_TOO_LARGE").into()
}

pub fn sanitize_header_value(v: &str) -> Cow<'_, str> {
  if cordis_http::is_valid_http_field_value(v) {
    return Cow::Borrowed(v);
  }
  Cow::Owned(v.chars().filter(|&c| !matches!(c, '\x00'..='\x08' | '\x0A'..='\x1F' | '\x7F')).collect())
}

use cordis_http::is_valid_http_token;

pub fn decode_percent_lenient(s: &str) -> Cow<'_, str> {
  percent_encoding::percent_decode_str(s).decode_utf8_lossy()
}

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
    Some((HeaderName::from_bytes(k.as_bytes()).ok()?, HeaderValue::from_str(&sanitize_header_value(v)).ok()?))
  }
  fn set_str(&mut self, k: &str, v: &str) {
    #[cfg(not(target_arch = "wasm32"))]
    if let Some((n, val)) = Self::parse_pair(k, v) {
      self.inner.insert(n, val);
    }
    #[cfg(target_arch = "wasm32")]
    if is_valid_http_token(k) {
      let val = sanitize_header_value(v).into_owned();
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
      let val = sanitize_header_value(v).into_owned();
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
  pub(crate) fn get_cow(&self, k: &str) -> Option<Cow<'_, str>> {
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
  Head {
    content_length: Option<u64>,
  },
  Bytes(Bytes),
  Stream {
    stream: Mutex<BoxByteStream>,
    content_length: Option<u64>,
  },
  #[cfg(not(target_arch = "wasm32"))]
  #[doc(hidden)]
  NativeBytes(ntex::util::Bytes),
  #[cfg(not(target_arch = "wasm32"))]
  #[doc(hidden)]
  NativeStream {
    stream: Mutex<BoxNativeByteStream>,
    content_length: Option<u64>,
  },
}
impl FinalizedBody {
  fn from_bytes(b: Bytes) -> Self {
    if b.is_empty() {
      return Self::Empty;
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
      Self::NativeBytes(bytes_to_native(b))
    }
    #[cfg(target_arch = "wasm32")]
    {
      Self::Bytes(b)
    }
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn from_native_bytes(b: ntex::util::Bytes) -> Self {
    if b.is_empty() { Self::Empty } else { Self::NativeBytes(b) }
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
    let body = FinalizedBody::from_bytes(body.into());
    Self { status, status_text: None, headers: Headers::new(), body, force_close: false }
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn from_native_bytes(status: u16, body: ntex::util::Bytes) -> Self {
    Self { status, status_text: None, headers: Headers::new(), body: FinalizedBody::from_native_bytes(body), force_close: false }
  }
  pub fn text(status: u16, text: impl Into<String>) -> Self {
    #[cfg(not(target_arch = "wasm32"))]
    {
      Self::from_native_bytes(status, ntex::util::Bytes::from(text.into())).with_header("content-type", "text/plain; charset=utf-8")
    }
    #[cfg(target_arch = "wasm32")]
    {
      Self::new(status, text.into().into_bytes()).with_header("content-type", "text/plain; charset=utf-8")
    }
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
  static EMPTY: OnceLock<Arc<RouteParams>> = OnceLock::new();
  Arc::clone(EMPTY.get_or_init(Arc::default))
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
    serde_urlencoded::from_str(raw).map_err(|e| HttpError::new(400, Some(e.to_string())).with_code("INVALID_QUERY").into())
  }
  pub fn remote_addr(&self) -> Option<&str> {
    self.inner.remote_ip.map(|ip| self.inner.remote_addr.get_or_init(|| ip.to_string()).as_str())
  }
  #[cfg(all(not(target_arch = "wasm32"), feature = "rate-limit"))]
  pub(crate) fn remote_ip(&self) -> Option<std::net::IpAddr> {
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
    let val = self.params.get(key).ok_or_else(|| HttpError::new(400, Some(format!("missing route parameter: {key}"))).with_code("INVALID_PARAM"))?;
    val.parse::<T>().map_err(|e| HttpError::new(400, Some(format!("invalid route parameter '{key}': {e}"))).with_code("INVALID_PARAM").into())
  }
  pub fn params_as<T: DeserializeOwned>(&self) -> Res<T> {
    let encoded = serde_urlencoded::to_string(&self.params.named).map_err(|e| HttpError::new(400, Some(e.to_string())).with_code("INVALID_PARAM"))?;
    serde_urlencoded::from_str(&encoded).map_err(|e| HttpError::new(400, Some(e.to_string())).with_code("INVALID_PARAM").into())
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
    String::from_utf8(self.bytes().await?).map_err(|e| herr(400, &format!("invalid UTF-8: {e}")))
  }
  pub async fn json<T: DeserializeOwned>(&self) -> Res<T> {
    from_json_slice(&self.bytes().await?).map_err(|e| HttpError::new(400, Some(e)).with_code("INVALID_JSON").into())
  }
  pub async fn postcard<T: DeserializeOwned>(&self) -> Res<T> {
    decode_postcard_bounded(&self.bytes().await?).map_err(|e| match e {
      PostcardDecodeError::PayloadTooLarge { .. } => payload_too_large(),
      other => HttpError::new(400, Some(other.to_string())).with_code("INVALID_POSTCARD").into(),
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
    serde_urlencoded::from_bytes(&bytes).map_err(|e| HttpError::new(400, Some(e.to_string())).with_code("INVALID_FORM").into())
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
  HttpError::new(400, Some(msg)).with_code("INVALID_MULTIPART").into()
}

fn parse_header_params(mut s: &str) -> Res<Vec<(String, String)>> {
  let mut out = Vec::new();
  while !s.is_empty() {
    s = s.trim_start_matches([' ', '\t', ';']);
    if s.is_empty() {
      break;
    }
    let eq = s.find(['=', ';']);
    let Some(pos) = eq else {
      break;
    };
    if s.as_bytes()[pos] == b';' {
      s = &s[pos + 1..];
      continue;
    }
    let key = s[..pos].trim();
    s = s[pos + 1..].trim_start_matches([' ', '\t']);
    let val = if let Some(rest) = s.strip_prefix('"') {
      let mut buf = String::new();
      let mut chars = rest.char_indices();
      let mut end = None;
      while let Some((i, ch)) = chars.next() {
        match ch {
          '\\' => {
            let Some((_, esc)) = chars.next() else {
              return Err(bad_multipart("unterminated escape in header parameter"));
            };
            buf.push(esc);
          }
          '"' => {
            end = Some(i + 1);
            break;
          }
          _ => buf.push(ch),
        }
      }
      let Some(end_idx) = end else {
        return Err(bad_multipart("unterminated quoted header parameter"));
      };
      s = &rest[end_idx..];
      if let Some(semi) = s.find(';') {
        s = &s[semi + 1..];
      } else {
        s = "";
      }
      buf
    } else if let Some(semi) = s.find(';') {
      let v = s[..semi].trim_end_matches([' ', '\t']).to_owned();
      s = &s[semi + 1..];
      v
    } else {
      let v = s.trim_end_matches([' ', '\t']).to_owned();
      s = "";
      v
    };
    if !key.is_empty() {
      out.push((key.to_ascii_lowercase(), val));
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
    String::from_utf8(b.to_vec()).map_err(|e| herr(400, &format!("invalid UTF-8: {e}")))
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
  pub fn status_text(&self) -> String {
    let g = lock(&self.inner);
    g.0.status_text.clone().unwrap_or_else(|| crate::protocol::default_status_message(g.0.status).to_owned())
  }
  pub(crate) fn set_header_str(&self, n: &str, v: &str) -> &Self {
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
  pub(crate) fn append_vary_accept_encoding(&self) {
    let mut g = lock(&self.inner);
    let has_ae = g.0.headers.inner.get_all("vary").filter_map(|v| v.to_str().ok()).any(|v| v.split(',').any(|p| p.trim() == "*" || p.trim().eq_ignore_ascii_case("accept-encoding")));
    if !has_ae {
      g.0.headers.append_str("vary", "Accept-Encoding");
    }
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn reset_for_error(&self) {
    let mut g = lock(&self.inner);
    g.1 = false;
    g.0.status = 200;
    g.0.status_text = None;
    g.0.body = FinalizedBody::Empty;
    for h in ["content-type", "content-length", "content-encoding", "content-range", "etag", "last-modified"] {
      g.0.headers.delete(h);
    }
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
    self.finish(FinalizedBody::from_native_bytes(d.into()))
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub fn native_stream(&self, s: BoxNativeByteStream) -> &Self {
    self.finish(FinalizedBody::NativeStream { stream: Mutex::new(s), content_length: None })
  }
  fn finish_vec(&self, b: Vec<u8>) -> &Self {
    #[cfg(not(target_arch = "wasm32"))]
    {
      self.native_bytes(ntex::util::Bytes::from(b))
    }
    #[cfg(target_arch = "wasm32")]
    {
      self.bytes(b)
    }
  }
  pub fn text(&self, text: impl Into<String>) -> &Self {
    self.set_defaults(&[("content-type", "text/plain; charset=utf-8")]);
    self.finish_vec(text.into().into_bytes())
  }
  pub fn json<T: Serialize>(&self, v: &T) -> Res<&Self> {
    let b = to_json_vec(v).map_err(ServerError::internal)?;
    self.set_header_str("content-type", "application/json").finish_vec(b);
    Ok(self)
  }
  pub fn postcard<T: Serialize>(&self, value: &T) -> Res<&Self> {
    let b = postcard::to_allocvec(value)?;
    self.set_header_str("content-type", crate::protocol::POSTCARD_CONTENT_TYPE).finish_vec(b);
    Ok(self)
  }
  /// Appends a formatted `Set-Cookie` header using `http::cookie::format_set_cookie`.
  pub fn set_cookie(&self, name: &str, value: &str, options: &http::cookie::CookieOptions) -> Res<&Self> {
    let header = http::cookie::format_set_cookie(name, value, options)?;
    Ok(self.append_header("set-cookie", header))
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
  #[cfg(not(target_arch = "wasm32"))]
  pub fn sse<S: Stream<Item = Result<SseEvent, E>> + Send + 'static, E: Into<ServerError> + 'static>(&self, events: S) -> &Self {
    let s = Box::pin(events.map(|r| r.map(SseEvent::into_native_bytes).map_err(Into::into)));
    self.set_header("content-type", SSE_CONTENT_TYPE).set_header("cache-control", "no-cache").native_stream(s)
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub fn sse_with_keepalive<S: Stream<Item = Result<SseEvent, E>> + Send + 'static, E: Into<ServerError> + 'static>(&self, events: S, keep_alive: SseKeepAlive) -> &Self {
    let (period, frame) = keep_alive.into_parts();
    if period.is_zero() {
      return self.sse(events);
    }
    let mut events = Box::pin(events);
    let mut ticker = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let s: BoxNativeByteStream = Box::pin(stream::poll_fn(move |cx| {
      match events.as_mut().poll_next(cx) {
        Poll::Ready(Some(item)) => {
          ticker.reset();
          return Poll::Ready(Some(item.map(SseEvent::into_native_bytes).map_err(Into::into)));
        }
        Poll::Ready(None) => return Poll::Ready(None),
        Poll::Pending => {}
      }
      match ticker.poll_tick(cx) {
        Poll::Ready(_) => Poll::Ready(Some(Ok(frame.clone()))),
        Poll::Pending => Poll::Pending,
      }
    }));
    self.set_header("content-type", SSE_CONTENT_TYPE).set_header("cache-control", "no-cache").native_stream(s)
  }
  fn html_headers(&self) {
    self.set_defaults(&[("content-type", "text/html; charset=utf-8"), ("x-content-type-options", "nosniff"), ("cache-control", "no-store")]);
  }
  pub fn set_html(&self, html: impl Into<String>) -> &Self {
    self.html_headers();
    self.finish_vec(html.into().into_bytes())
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
    self.finish_vec(html.into().into_bytes())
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
#[cfg(not(target_arch = "wasm32"))]
use std::collections::BTreeSet;

#[cfg(not(target_arch = "wasm32"))]
fn next_seg(s: &str) -> Option<(&str, &str)> {
  let s = s.trim_start_matches('/');
  if s.is_empty() {
    return None;
  }
  match s.split_once('/') {
    Some((head, rest)) => Some((head, rest.trim_start_matches('/'))),
    None => Some((s, "")),
  }
}

#[cfg(not(target_arch = "wasm32"))]
fn decode_wildcard(remaining: &str) -> Cow<'_, str> {
  if !remaining.contains("//") {
    return decode_percent_lenient(remaining);
  }
  let mut joined = String::with_capacity(remaining.len());
  for seg in remaining.split('/').filter(|s| !s.is_empty()) {
    if !joined.is_empty() {
      joined.push('/');
    }
    joined.push_str(seg);
  }
  Cow::Owned(decode_percent_lenient(&joined).into_owned())
}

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

#[cfg(not(target_arch = "wasm32"))]
const M_GET: u16 = 1 << 0;
#[cfg(not(target_arch = "wasm32"))]
const M_HEAD: u16 = 1 << 1;
#[cfg(not(target_arch = "wasm32"))]
const M_POST: u16 = 1 << 2;
#[cfg(not(target_arch = "wasm32"))]
const M_PUT: u16 = 1 << 3;
#[cfg(not(target_arch = "wasm32"))]
const M_PATCH: u16 = 1 << 4;
#[cfg(not(target_arch = "wasm32"))]
const M_DELETE: u16 = 1 << 5;
#[cfg(not(target_arch = "wasm32"))]
const M_OPTIONS: u16 = 1 << 6;
#[cfg(not(target_arch = "wasm32"))]
const M_TRACE: u16 = 1 << 7;
#[cfg(not(target_arch = "wasm32"))]
const M_CONNECT: u16 = 1 << 8;
#[cfg(not(target_arch = "wasm32"))]
const M_ALL: u16 = 1 << 9;
#[cfg(not(target_arch = "wasm32"))]
const M_CUSTOM: u16 = 1 << 10;

#[cfg(not(target_arch = "wasm32"))]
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

#[cfg(not(target_arch = "wasm32"))]
fn request_match_mask(m: &str) -> u16 {
  match m {
    "head" => M_HEAD | M_GET | M_ALL,
    "all" => M_ALL,
    other => method_bit(other) | M_ALL,
  }
}

#[cfg(not(target_arch = "wasm32"))]
fn method_matches(entry_mask: u16, entry_method: &str, req_mask: u16, req_method: &str) -> bool {
  (entry_mask & req_mask) != 0 && (entry_mask != M_CUSTOM || entry_method == req_method)
}

#[cfg(not(target_arch = "wasm32"))]
fn format_allow_header_from_mask(mut mask: u16) -> String {
  if (mask & M_GET) != 0 {
    mask |= M_HEAD;
  }
  const ORDERED: [(u16, &str); 9] =
    [(M_CONNECT, "CONNECT"), (M_DELETE, "DELETE"), (M_GET, "GET"), (M_HEAD, "HEAD"), (M_OPTIONS, "OPTIONS"), (M_PATCH, "PATCH"), (M_POST, "POST"), (M_PUT, "PUT"), (M_TRACE, "TRACE")];
  let mut out = String::new();
  for (bit, name) in ORDERED {
    if (mask & bit) != 0 {
      if !out.is_empty() {
        out.push_str(", ");
      }
      out.push_str(name);
    }
  }
  out
}

#[cfg(not(target_arch = "wasm32"))]
fn path_segs(raw: &str) -> Vec<&str> {
  let t = raw.trim().trim_matches('/');
  if t.is_empty() { Vec::new() } else { t.split('/').filter(|s| !s.is_empty()).collect() }
}

#[cfg(not(target_arch = "wasm32"))]
fn build_route_params(pnames: &[String], wname: Option<&str>, vals: &[&str], wc: Option<Cow<'_, str>>) -> RouteParams {
  let wc = wc.map(Cow::into_owned);
  if pnames.is_empty() && wname.is_none() {
    return RouteParams { named: BTreeMap::new(), wildcard: wc };
  }
  let mut named: BTreeMap<_, _> = pnames.iter().zip(vals.iter()).map(|(k, v)| (k.clone(), decode_percent_lenient(v).into_owned())).collect();
  if let (Some(wn), Some(wv)) = (wname, &wc) {
    named.insert(wn.to_owned(), wv.clone());
  }
  RouteParams { named, wildcard: wc }
}

#[cfg(not(target_arch = "wasm32"))]
struct CompiledRoute<E> {
  id: u64,
  method_mask: u16,
  method: String,
  params: Vec<String>,
  wildcard: Option<String>,
  entry: E,
}

#[cfg(not(target_arch = "wasm32"))]
struct ExactPathEntry<E> {
  method_mask: u16,
  routes: Vec<CompiledRoute<E>>,
}

#[cfg(not(target_arch = "wasm32"))]
struct DynamicRadixNode<E> {
  subtree_mask: u16,
  stat: hashbrown::HashMap<String, DynamicRadixNode<E>>,
  param: Option<Box<DynamicRadixNode<E>>>,
  wc: Vec<CompiledRoute<E>>,
  ids: Vec<CompiledRoute<E>>,
}

#[cfg(not(target_arch = "wasm32"))]
impl<E> Default for DynamicRadixNode<E> {
  fn default() -> Self {
    Self { subtree_mask: 0, stat: hashbrown::HashMap::new(), param: None, wc: Vec::new(), ids: Vec::new() }
  }
}

#[cfg(not(target_arch = "wasm32"))]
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

  fn match_into<'a>(&self, path: &'a str, req_mask: u16, req_method: &str, cap: &mut Vec<&'a str>, out: &mut Vec<(u64, E, RouteParams)>) {
    if (self.subtree_mask & req_mask) == 0 {
      return;
    }
    let Some((h, rest)) = next_seg(path) else {
      for r in &self.ids {
        if method_matches(r.method_mask, &r.method, req_mask, req_method) {
          out.push((r.id, r.entry.clone(), build_route_params(&r.params, r.wildcard.as_deref(), cap, None)));
        }
      }
      for r in &self.wc {
        if method_matches(r.method_mask, &r.method, req_mask, req_method) {
          out.push((r.id, r.entry.clone(), build_route_params(&r.params, r.wildcard.as_deref(), cap, Some(Cow::Borrowed("")))));
        }
      }
      return;
    };
    if let Some(c) = self.stat.get(h) {
      c.match_into(rest, req_mask, req_method, cap, out);
    }
    if let Some(ref c) = self.param {
      cap.push(h);
      c.match_into(rest, req_mask, req_method, cap, out);
      cap.pop();
    }
    if !self.wc.is_empty() {
      let mut decoded: Option<Cow<'a, str>> = None;
      for r in &self.wc {
        if method_matches(r.method_mask, &r.method, req_mask, req_method) {
          let v = decoded.get_or_insert_with(|| decode_wildcard(path));
          out.push((r.id, r.entry.clone(), build_route_params(&r.params, r.wildcard.as_deref(), cap, Some(v.clone()))));
        }
      }
    }
  }

  fn collect_other_mask(&self, path: &str, mask: &mut u16) {
    if (self.subtree_mask & !M_ALL) == 0 {
      return;
    }
    let Some((h, rest)) = next_seg(path) else {
      for r in &self.ids {
        *mask |= r.method_mask & !M_ALL;
      }
      for r in &self.wc {
        *mask |= r.method_mask & !M_ALL;
      }
      return;
    };
    if let Some(c) = self.stat.get(h) {
      c.collect_other_mask(rest, mask);
    }
    if let Some(ref c) = self.param {
      c.collect_other_mask(rest, mask);
    }
    for r in &self.wc {
      *mask |= r.method_mask & !M_ALL;
    }
  }

  fn collect_other_entries<'a>(&self, path: &'a str, req_mask: u16, req_method: &str, cap: &mut Vec<&'a str>, out: &mut Vec<(E, RouteParams)>) {
    if (self.subtree_mask & !M_ALL) == 0 {
      return;
    }
    let Some((h, rest)) = next_seg(path) else {
      for r in &self.ids {
        if r.method_mask != M_ALL && !method_matches(r.method_mask, &r.method, req_mask, req_method) {
          out.push((r.entry.clone(), build_route_params(&r.params, r.wildcard.as_deref(), cap, None)));
        }
      }
      for r in &self.wc {
        if r.method_mask != M_ALL && !method_matches(r.method_mask, &r.method, req_mask, req_method) {
          out.push((r.entry.clone(), build_route_params(&r.params, r.wildcard.as_deref(), cap, Some(Cow::Borrowed("")))));
        }
      }
      return;
    };
    if let Some(c) = self.stat.get(h) {
      c.collect_other_entries(rest, req_mask, req_method, cap, out);
    }
    if let Some(ref c) = self.param {
      cap.push(h);
      c.collect_other_entries(rest, req_mask, req_method, cap, out);
      cap.pop();
    }
    if !self.wc.is_empty() {
      let mut decoded: Option<Cow<'a, str>> = None;
      for r in &self.wc {
        if r.method_mask != M_ALL && !method_matches(r.method_mask, &r.method, req_mask, req_method) {
          let v = decoded.get_or_insert_with(|| decode_wildcard(path));
          out.push((r.entry.clone(), build_route_params(&r.params, r.wildcard.as_deref(), cap, Some(v.clone()))));
        }
      }
    }
  }
}

#[cfg(not(target_arch = "wasm32"))]
enum RouteLookup<E> {
  Matched(Vec<(E, RouteParams)>),
  MethodNotAllowed(String),
  OtherMethods(Vec<(E, RouteParams)>),
  NotFound,
}

#[cfg(not(target_arch = "wasm32"))]
struct RouteSnapshot<E> {
  exact: hashbrown::HashMap<String, ExactPathEntry<E>>,
  dynamic_root: DynamicRadixNode<E>,
  has_dynamic: bool,
  descriptors: Vec<crate::protocol::RouteDescriptor>,
}

#[cfg(not(target_arch = "wasm32"))]
impl<E> Default for RouteSnapshot<E> {
  fn default() -> Self {
    Self { exact: hashbrown::HashMap::new(), dynamic_root: DynamicRadixNode::default(), has_dynamic: false, descriptors: Vec::new() }
  }
}

#[cfg(not(target_arch = "wasm32"))]
impl<E: Clone> RouteSnapshot<E> {
  fn build(mut items: Vec<(u64, String, String, crate::protocol::RouteDescriptor, E)>) -> Self {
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
      let mut params = Vec::new();
      let mut wildcard = None;
      let mut is_dynamic = false;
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
        let key = segs.join("/");
        let slot = exact.entry(key).or_insert_with(|| ExactPathEntry { method_mask: 0, routes: Vec::new() });
        slot.method_mask |= method_mask;
        slot.routes.push(compiled);
      }
    }
    Self { exact, dynamic_root, has_dynamic, descriptors }
  }

  fn lookup(&self, method: &str, path: &str, has_route_check: bool) -> RouteLookup<E> {
    let trimmed = path.trim().trim_matches('/');
    let exact_key: Cow<'_, str> = if trimmed.contains("//") { Cow::Owned(path_segs(trimmed).join("/")) } else { Cow::Borrowed(trimmed) };
    let req_mask = request_match_mask(method);
    let exact_hit = self.exact.get(exact_key.as_ref());

    if !self.has_dynamic {
      let Some(ex) = exact_hit else {
        return RouteLookup::NotFound;
      };
      if (ex.method_mask & req_mask) != 0 {
        let matched: Vec<_> = ex.routes.iter().filter(|r| method_matches(r.method_mask, &r.method, req_mask, method)).map(|r| (r.entry.clone(), RouteParams::default())).collect();
        if !matched.is_empty() {
          return RouteLookup::Matched(matched);
        }
      }
      let other_mask = ex.method_mask & !M_ALL;
      if other_mask == 0 {
        return RouteLookup::NotFound;
      }
      if !has_route_check && (other_mask & M_CUSTOM) == 0 {
        return RouteLookup::MethodNotAllowed(format_allow_header_from_mask(other_mask));
      }
      let others: Vec<_> =
        ex.routes.iter().filter(|r| r.method_mask != M_ALL && !method_matches(r.method_mask, &r.method, req_mask, method)).map(|r| (r.entry.clone(), RouteParams::default())).collect();
      return if others.is_empty() { RouteLookup::NotFound } else { RouteLookup::OtherMethods(others) };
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
    self.dynamic_root.match_into(trimmed, req_mask, method, &mut cap, &mut raw);
    if !raw.is_empty() {
      if raw.len() > 1 && !raw.is_sorted_by_key(|x| x.0) {
        raw.sort_by_key(|x| x.0);
      }
      return RouteLookup::Matched(raw.into_iter().map(|(_, e, p)| (e, p)).collect());
    }

    let mut other_mask = exact_hit.map_or(0, |ex| ex.method_mask & !M_ALL);
    self.dynamic_root.collect_other_mask(trimmed, &mut other_mask);
    if other_mask == 0 {
      return RouteLookup::NotFound;
    }
    if !has_route_check && (other_mask & M_CUSTOM) == 0 {
      return RouteLookup::MethodNotAllowed(format_allow_header_from_mask(other_mask));
    }
    let mut others = Vec::new();
    if let Some(ex) = exact_hit {
      for r in &ex.routes {
        if r.method_mask != M_ALL && !method_matches(r.method_mask, &r.method, req_mask, method) {
          others.push((r.entry.clone(), RouteParams::default()));
        }
      }
    }
    cap.clear();
    self.dynamic_root.collect_other_entries(trimmed, req_mask, method, &mut cap, &mut others);
    if others.is_empty() { RouteLookup::NotFound } else { RouteLookup::OtherMethods(others) }
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Default)]
struct PrefixIndex {
  by_prefix: HashMap<String, BTreeSet<u64>>,
  entries: HashMap<u64, String>,
}
#[cfg(not(target_arch = "wasm32"))]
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
    let trimmed = path.trim().trim_matches('/');
    let norm: Cow<'_, str> = if trimmed.contains("//") { Cow::Owned(path_segs(trimmed).join("/")) } else { Cow::Borrowed(trimmed) };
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

pub mod route {
  pub use super::{RouteParams, RoutePath};
}

pub mod http {
  pub use super::{
    BoxByteStream, FinalizedBody, Headers, HttpResponseData, Multipart, MultipartField, MultipartLimits, Request, Response, decode_percent_lenient, format_http_date, from_json_slice, is_fresh,
    sanitize_header_value, to_json_vec,
  };
  #[cfg(not(target_arch = "wasm32"))]
  pub use super::{BoxNativeByteStream, NativeBytes};
  use super::{Res, is_valid_http_token};

  pub mod body {
    pub use super::{BoxByteStream, FinalizedBody, Headers, HttpResponseData, Multipart, MultipartField, MultipartLimits, Request, Response};
    #[cfg(not(target_arch = "wasm32"))]
    pub use super::{BoxNativeByteStream, NativeBytes};
  }

  pub mod accept {
    use std::borrow::Cow;

    struct MediaRange<'a> {
      ty: &'a str,
      sub: &'a str,
      params: Vec<(&'a str, Cow<'a, str>)>,
      q: f32,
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

    fn unquote_param(v: &str) -> Cow<'_, str> {
      let Some(inner) = v.strip_prefix('"').and_then(|s| s.strip_suffix('"')) else {
        return Cow::Borrowed(v);
      };
      if !inner.contains('\\') {
        return Cow::Borrowed(inner);
      }
      let mut out = String::with_capacity(inner.len());
      let mut chars = inner.chars();
      while let Some(c) = chars.next() {
        if c == '\\' {
          if let Some(next) = chars.next() {
            out.push(next);
          }
        } else {
          out.push(c);
        }
      }
      Cow::Owned(out)
    }

    fn parse_qvalue(s: &str) -> Option<f32> {
      if s == "0" {
        return Some(0.0);
      }
      if s == "1" {
        return Some(1.0);
      }
      if let Some(frac) = s.strip_prefix("0.") {
        return (frac.len() <= 3 && frac.bytes().all(|b| b.is_ascii_digit())).then(|| s.parse::<f32>().ok()).flatten();
      }
      if let Some(frac) = s.strip_prefix("1.") {
        return (frac.len() <= 3 && frac.bytes().all(|b| b == b'0')).then_some(1.0);
      }
      None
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
      let mut params = Vec::new();
      let mut q = 1.0f32;
      for part in parts {
        let part = part.trim();
        if part.is_empty() {
          continue;
        }
        let (pk, pv) = part.split_once('=')?;
        let (pk, pv) = (pk.trim(), pv.trim());
        if pk.is_empty() || pv.is_empty() {
          return None;
        }
        if allow_wildcard && pk.eq_ignore_ascii_case("q") {
          q = parse_qvalue(pv)?;
          break;
        }
        params.push((pk, unquote_param(pv)));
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

    fn parse_items(h: &str) -> Vec<(&str, f32)> {
      h.split(',')
        .filter_map(|item| {
          let (k, r) = item.split_once(';').unwrap_or((item, ""));
          let k = k.trim();
          if k.is_empty() {
            return None;
          }
          let q = match r.split(';').find_map(|p| {
            let (pk, pv) = p.trim().split_once('=')?;
            pk.trim().eq_ignore_ascii_case("q").then(|| pv.trim().parse::<f32>().ok().filter(|v| v.is_finite() && (0.0..=1.0).contains(v)))
          }) {
            Some(v) => v?,
            None => 1.0,
          };
          Some((k, q))
        })
        .collect()
    }
    pub fn negotiate_encodings<'a>(header: Option<&str>, encodings: &'a [&'a str]) -> Option<&'a str> {
      fn norm(s: &str) -> &str {
        if s.eq_ignore_ascii_case("x-gzip") { "gzip" } else { s }
      }
      let specs = parse_items(header?);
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
    #[cfg(all(not(target_arch = "wasm32"), feature = "static-files"))]
    pub(crate) fn negotiate_precompressed(header: &str) -> &'static [(&'static str, &'static str)] {
      let (mut br, mut gzip, mut wc) = (None::<f32>, None::<f32>, 0.0f32);
      for item in header.split(',') {
        let (k, r) = item.split_once(';').unwrap_or((item, ""));
        let k = k.trim();
        if k.is_empty() {
          continue;
        }
        let q = match r.split(';').find_map(|p| {
          let (pk, pv) = p.trim().split_once('=')?;
          pk.trim().eq_ignore_ascii_case("q").then(|| pv.trim().parse::<f32>().ok().filter(|v| v.is_finite() && (0.0..=1.0).contains(v)))
        }) {
          Some(Some(v)) => v,
          Some(None) => continue,
          None => 1.0,
        };
        if k == "*" {
          wc = wc.max(q);
        } else if k.eq_ignore_ascii_case("br") {
          br = Some(br.map_or(q, |prev| prev.max(q)));
        } else if k.eq_ignore_ascii_case("gzip") || k.eq_ignore_ascii_case("x-gzip") {
          gzip = Some(gzip.map_or(q, |prev| prev.max(q)));
        }
      }
      let (qb, qg) = (br.unwrap_or(wc), gzip.unwrap_or(wc));
      match (qb > 0.0, qg > 0.0) {
        (true, true) => {
          if qg > qb {
            &[("gzip", ".gz"), ("br", ".br")]
          } else {
            &[("br", ".br"), ("gzip", ".gz")]
          }
        }
        (true, false) => &[("br", ".br")],
        (false, true) => &[("gzip", ".gz")],
        (false, false) => &[],
      }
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
    use bytes::Bytes;
    #[cfg(target_arch = "wasm32")]
    use bytes::{Bytes as Frame, BytesMut as Buf};
    #[cfg(not(target_arch = "wasm32"))]
    use ntex::util::{Bytes as Frame, BytesMut as Buf};
    use std::time::Duration;
    pub const SSE_CONTENT_TYPE: &str = "text/event-stream";
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct SseEvent {
      buf: Buf,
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
      fn into_frame(mut self) -> Frame {
        self.buf.extend_from_slice(b"\n");
        self.buf.freeze()
      }
      #[cfg(not(target_arch = "wasm32"))]
      pub(in crate::runtime) fn into_native_bytes(self) -> Frame {
        self.into_frame()
      }
      pub fn into_bytes(self) -> Bytes {
        let frame = self.into_frame();
        #[cfg(not(target_arch = "wasm32"))]
        {
          Bytes::from_owner(frame)
        }
        #[cfg(target_arch = "wasm32")]
        {
          frame
        }
      }
    }
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct SseKeepAlive {
      interval: Duration,
      frame: Frame,
    }
    impl Default for SseKeepAlive {
      fn default() -> Self {
        Self { interval: Duration::from_secs(15), frame: Frame::from_static(b":\n\n") }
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
        self.frame = SseEvent::new().comment(text)?.into_frame();
        Ok(self)
      }
      pub fn event(mut self, event: SseEvent) -> Self {
        self.frame = event.into_frame();
        self
      }
      #[cfg(not(target_arch = "wasm32"))]
      pub(in crate::runtime) fn into_parts(self) -> (Duration, Frame) {
        (self.interval, self.frame)
      }
    }
  }

  #[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
  pub mod compression {
    use super::{BoxByteStream, BoxNativeByteStream, Headers};
    use crate::protocol::{CompressionConfig, CompressionEncoding, ServerError};
    use bytes::Bytes;
    use flate2::write::{GzEncoder, ZlibEncoder};
    use futures_util::{Stream, StreamExt, future::poll_fn, stream};
    use std::io::Write;
    use std::pin::Pin;
    use std::task::Poll;
    use tokio::runtime::Handle;

    enum Enc {
      Gzip(GzEncoder<Vec<u8>>),
      Deflate(ZlibEncoder<Vec<u8>>),
      Br(Box<brotli::CompressorWriter<Vec<u8>>>),
    }
    impl Enc {
      fn new(e: CompressionEncoding) -> Self {
        match e {
          CompressionEncoding::Gzip => Self::Gzip(GzEncoder::new(vec![], Default::default())),
          CompressionEncoding::Deflate => Self::Deflate(ZlibEncoder::new(vec![], Default::default())),
          CompressionEncoding::Br => Self::Br(Box::new(brotli::CompressorWriter::new(vec![], 4096, 4, 18))),
        }
      }
      fn write_all(&mut self, d: &[u8]) -> std::io::Result<()> {
        match self {
          Self::Gzip(x) => x.write_all(d),
          Self::Deflate(x) => x.write_all(d),
          Self::Br(x) => x.write_all(d),
        }
      }
      fn push(&mut self, d: &[u8]) -> std::io::Result<Vec<u8>> {
        const MAX_RETAINED_OUT_CAP: usize = BUFFERED_COMPRESSION_OFFLOAD_THRESHOLD * 2;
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
      let has_ae = h.inner.get_all("vary").filter_map(|v| v.to_str().ok()).any(|v| v.split(',').any(|p| p.trim() == "*" || p.trim().eq_ignore_ascii_case("accept-encoding")));
      if !has_ae {
        h.append_str("vary", "Accept-Encoding");
      }
    }

    pub const BUFFERED_COMPRESSION_OFFLOAD_THRESHOLD: usize = 16 * 1024;

    pub fn compress_bytes(enc: CompressionEncoding, input: &[u8]) -> std::io::Result<Vec<u8>> {
      let mut e = Enc::new(enc);
      if !input.is_empty() {
        e.write_all(input)?;
      }
      e.finish()
    }

    pub async fn compress_bytes_async(enc: CompressionEncoding, input: Bytes) -> std::io::Result<Bytes> {
      compress_slice_async(enc, input).await.map(Bytes::from)
    }

    pub(in crate::runtime) async fn compress_bytes_native_async<B: AsRef<[u8]> + Send + 'static>(enc: CompressionEncoding, input: B) -> std::io::Result<ntex::util::Bytes> {
      compress_slice_async(enc, input).await.map(ntex::util::Bytes::from)
    }

    async fn compress_slice_async<B: AsRef<[u8]> + Send + 'static>(enc: CompressionEncoding, input: B) -> std::io::Result<Vec<u8>> {
      if input.as_ref().len() < BUFFERED_COMPRESSION_OFFLOAD_THRESHOLD {
        return compress_bytes(enc, input.as_ref());
      }
      match Handle::try_current() {
        Ok(handle) => handle.spawn_blocking(move || compress_bytes(enc, input.as_ref())).await.map_err(std::io::Error::other)?,
        Err(_) => compress_bytes(enc, input.as_ref()),
      }
    }

    fn compress_batch(enc: CompressionEncoding, state: Option<Enc>, buf: &[u8], finish: bool) -> (Option<Enc>, std::io::Result<Vec<u8>>) {
      let mut e = state.unwrap_or_else(|| Enc::new(enc));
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

    fn compress_stream_generic<B, O, S>(enc: CompressionEncoding, inp: S, wrap: fn(Vec<u8>) -> O) -> impl Stream<Item = Result<O, ServerError>> + Send
    where
      B: AsRef<[u8]> + Send + 'static,
      O: Send + 'static,
      S: Stream<Item = Result<B, ServerError>> + Unpin + Send + 'static,
    {
      stream::unfold(Some((inp, None::<Enc>, Vec::<u8>::new(), 0usize)), move |st| async move {
        let (mut inp, mut enc_state, mut buf, mut total_in) = st?;
        loop {
          buf.clear();
          let mut eof = false;
          loop {
            match inp.next().await {
              Some(Ok(c)) if c.as_ref().is_empty() => continue,
              Some(Ok(c)) => {
                buf.extend_from_slice(c.as_ref());
                break;
              }
              Some(Err(err)) => return Some((Err(err), None)),
              None => {
                eof = true;
                break;
              }
            }
          }
          while !eof && buf.len() < BUFFERED_COMPRESSION_OFFLOAD_THRESHOLD {
            let ready = poll_fn(|cx| match Pin::new(&mut inp).poll_next(cx) {
              Poll::Ready(item) => Poll::Ready(Some(item)),
              Poll::Pending => Poll::Ready(None),
            })
            .await;
            match ready {
              Some(Some(Ok(c))) => {
                if !c.as_ref().is_empty() {
                  buf.extend_from_slice(c.as_ref());
                }
              }
              Some(Some(Err(err))) => return Some((Err(err), None)),
              Some(None) => eof = true,
              None => break,
            }
          }
          total_in = total_in.saturating_add(buf.len());
          let offload = total_in >= BUFFERED_COMPRESSION_OFFLOAD_THRESHOLD;
          let (next_state, res) = if !offload {
            compress_batch(enc, enc_state, &buf, eof)
          } else {
            match Handle::try_current() {
              Ok(handle) => match handle
                .spawn_blocking(move || {
                  let pair = compress_batch(enc, enc_state, &buf, eof);
                  (buf, pair)
                })
                .await
              {
                Ok((returned_buf, pair)) => {
                  buf = returned_buf;
                  pair
                }
                Err(err) => return Some((Err(ServerError::internal(err.to_string())), None)),
              },
              Err(_) => compress_batch(enc, enc_state, &buf, eof),
            }
          };
          enc_state = next_state;
          if !eof {
            buf.clear();
            if buf.capacity() > BUFFERED_COMPRESSION_OFFLOAD_THRESHOLD * 4 {
              buf.shrink_to(BUFFERED_COMPRESSION_OFFLOAD_THRESHOLD * 2);
            }
          }
          match res {
            Ok(v) if eof => {
              return if v.is_empty() { None } else { Some((Ok(wrap(v)), None)) };
            }
            Ok(v) if !v.is_empty() => {
              return Some((Ok(wrap(v)), Some((inp, enc_state, buf, total_in))));
            }
            Ok(_) => {}
            Err(err) => return Some((Err(ServerError::internal(err.to_string())), None)),
          }
        }
      })
    }

    pub fn compress_stream(enc: CompressionEncoding, inp: BoxByteStream) -> BoxByteStream {
      Box::pin(compress_stream_generic(enc, inp, Bytes::from))
    }

    pub(in crate::runtime) fn compress_stream_to_native<B, S>(enc: CompressionEncoding, inp: S) -> BoxNativeByteStream
    where
      B: AsRef<[u8]> + Send + 'static,
      S: Stream<Item = Result<B, ServerError>> + Unpin + Send + 'static,
    {
      Box::pin(compress_stream_generic(enc, inp, ntex::util::Bytes::from))
    }
  }
}

#[cfg(not(target_arch = "wasm32"))]
pub mod server {
  use super::{FinalizedBody, Headers, HttpResponseData, IncomingBody, PrefixIndex, Request, Response, RouteLookup, RouteParams, RoutePath, RouteSnapshot, bytes_to_native, to_json_vec};
  use crate::events::*;
  #[cfg(feature = "compression")]
  use crate::http::compression::{apply_compression_headers, compress_bytes_native_async, compress_stream_to_native, select_compression};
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
  use std::sync::{Arc, Mutex, OnceLock, RwLock};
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
      let mut data = execute_http_pipeline(Arc::clone(&self.state), req, hbytes).await;
      data.body = match data.body {
        FinalizedBody::NativeBytes(nb) => FinalizedBody::Bytes(Bytes::from_owner(nb)),
        FinalizedBody::NativeStream { stream, content_length } => FinalizedBody::Stream { stream: Mutex::new(Box::pin(into_inner(stream).map(|r| r.map(Bytes::from_owner)))), content_length },
        other => other,
      };
      data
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
        let mut res = HttpResponseData::from_native_bytes(out.status, ntex::util::Bytes::from(out.body));
        res.status_text = (!out.status_text.is_empty()).then_some(out.status_text);
        out.headers.into_iter().for_each(|(k, v)| res.headers.append(k, v));
        Ok(Some(res))
      })
    })
  }

  fn prefix_from_path(raw: impl AsRef<str>) -> String {
    let rp = RoutePath::new(raw);
    if rp.as_str() == "/" { String::new() } else { rp.as_str().to_owned() }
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
      let mut r = HttpResponseData::from_native_bytes(s, ntex::util::Bytes::from_static(body));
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
        FinalizedBody::NativeBytes(b) => Some(b.len() as u64),
        FinalizedBody::Stream { content_length, .. } | FinalizedBody::NativeStream { content_length, .. } | FinalizedBody::Head { content_length } => content_length.or(hdr_cl),
        FinalizedBody::Empty => hdr_cl,
      };
      data.body = FinalizedBody::Head { content_length };
    } else {
      #[cfg(feature = "compression")]
      {
        let comp = &state.config.compression;
        data.body = match data.body {
          FinalizedBody::Bytes(b) => maybe_compress_bytes(comp, data.status, ae.as_deref(), &mut data.headers, b, FinalizedBody::Bytes).await,
          FinalizedBody::NativeBytes(b) => maybe_compress_bytes(comp, data.status, ae.as_deref(), &mut data.headers, b, FinalizedBody::NativeBytes).await,
          FinalizedBody::Stream { stream, content_length } => {
            maybe_compress_stream(comp, data.status, ae.as_deref(), &mut data.headers, stream, content_length, hdr_cl, |stream, content_length| FinalizedBody::Stream { stream, content_length })
          }
          FinalizedBody::NativeStream { stream, content_length } => {
            maybe_compress_stream(comp, data.status, ae.as_deref(), &mut data.headers, stream, content_length, hdr_cl, |stream, content_length| FinalizedBody::NativeStream { stream, content_length })
          }
          other => other,
        };
      }
      #[cfg(not(feature = "compression"))]
      {
        data.body = match data.body {
          FinalizedBody::Stream { stream, content_length } => FinalizedBody::Stream { stream, content_length: content_length.or(hdr_cl) },
          FinalizedBody::NativeStream { stream, content_length } => FinalizedBody::NativeStream { stream, content_length: content_length.or(hdr_cl) },
          other => other,
        };
      }
    }
    data
  }

  #[cfg(feature = "compression")]
  async fn maybe_compress_bytes<B: AsRef<[u8]> + Clone + Send + 'static>(
    comp: &CompressionConfig, status: u16, ae: Option<&str>, headers: &mut Headers, body: B, wrap: fn(B) -> FinalizedBody,
  ) -> FinalizedBody {
    if let Some(e) = select_compression(comp, status, ae, headers, Some(body.as_ref().len() as u64))
      && let Ok(c) = compress_bytes_native_async(e, body.clone()).await
    {
      apply_compression_headers(headers, e);
      FinalizedBody::NativeBytes(c)
    } else {
      wrap(body)
    }
  }

  #[cfg(feature = "compression")]
  #[allow(clippy::too_many_arguments)]
  fn maybe_compress_stream<B, S>(
    comp: &CompressionConfig, status: u16, ae: Option<&str>, headers: &mut Headers, stream: Mutex<S>, content_length: Option<u64>, hdr_cl: Option<u64>,
    wrap: fn(Mutex<S>, Option<u64>) -> FinalizedBody,
  ) -> FinalizedBody
  where
    B: AsRef<[u8]> + Send + 'static,
    S: futures_util::Stream<Item = Res<B>> + Unpin + Send + 'static,
  {
    let len = content_length.or(hdr_cl);
    match select_compression(comp, status, ae, headers, len) {
      Some(e) => {
        apply_compression_headers(headers, e);
        FinalizedBody::NativeStream { stream: Mutex::new(compress_stream_to_native(e, into_inner(stream))), content_length: None }
      }
      None => wrap(stream, len),
    }
  }

  async fn with_timeout<T>(ms: u64, fut: impl std::future::Future<Output = Res<T>>) -> Res<T> {
    if ms == 0 { fut.await } else { tokio::time::timeout(Duration::from_millis(ms), fut).await.unwrap_or_else(|_| Err(HttpError::new(408, Some("Request Timeout")).into())) }
  }

  fn noop_next() -> RouteNext {
    static NOOP: OnceLock<RouteNext> = OnceLock::new();
    Arc::clone(NOOP.get_or_init(|| Arc::new(|| Box::pin(async { Ok(None) }))))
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
    let mut matched = match state.routes.load().lookup(&method, req.path(), has_route_check) {
      RouteLookup::Matched(m) => m,
      RouteLookup::MethodNotAllowed(allow_hdr) => {
        return Err(HttpError::new(405, Some("Method Not Allowed")).with_header("allow", allow_hdr).into());
      }
      RouteLookup::OtherMethods(other_methods) => {
        let mut allowed = BTreeSet::new();
        for (entry, params) in other_methods {
          if has_route_check {
            let check = ServerRouteCheckPayload { req: req.with_params(params), route: Arc::clone(&entry.0) };
            if state.ctx.events().bail::<ServerRouteCheckEvent, bool>(&check).ok() == Some(Some(true)) {
              continue;
            }
          }
          let RouteKind::Http { method: ref rm } = entry.0.kind;
          let up = rm.to_ascii_uppercase();
          if up == "GET" {
            allowed.insert("HEAD".to_owned());
          }
          allowed.insert(up);
        }
        if !allowed.is_empty() {
          let allow_hdr = allowed.into_iter().collect::<Vec<_>>().join(", ");
          return Err(HttpError::new(405, Some("Method Not Allowed")).with_header("allow", allow_hdr).into());
        }
        if !run_fallbacks(state, req, res).await? {
          return Err(HttpError::new(404, Some("Not Found")).into());
        }
        return Ok(());
      }
      RouteLookup::NotFound => {
        if !run_fallbacks(state, req, res).await? {
          return Err(HttpError::new(404, Some("Not Found")).into());
        }
        return Ok(());
      }
    };
    let out = if matched.len() == 1 {
      let (entry, params) = matched.pop().expect("len == 1");
      let route_req = if params.named.is_empty() && params.wildcard.is_none() { req.clone() } else { req.with_params(params) };
      if let Some(lim) = entry.0.options.body_limit {
        route_req.set_body_limit(lim);
      }
      let skipped = if state.ctx.has_hooks_of::<ServerRouteCheckEvent>() {
        let check = ServerRouteCheckPayload { req: route_req.clone(), route: Arc::clone(&entry.0) };
        state.ctx.events().bail::<ServerRouteCheckEvent, bool>(&check).ok() == Some(Some(true))
      } else {
        false
      };
      if skipped { None } else { invoke_route_entry(state, &entry, route_req, res, noop_next()).await? }
    } else {
      let ctx = Arc::new((Arc::clone(state), req.clone(), res.clone(), matched));
      run_chain(ctx, 0).await?
    };
    if let Some(data) = out {
      res.apply_data(data);
    } else if !res.is_finalized() && !run_fallbacks(state, req, res).await? {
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
    res.set_header_str("content-type", ct).native_bytes(ntex::util::Bytes::from(body));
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
    fn finish_stream<B, S>(mut b: ntex::http::ResponseBuilder, s: Mutex<S>, content_length: Option<u64>, to_nb: fn(B) -> NB) -> HttpResponse
    where
      B: 'static,
      S: futures_util::Stream<Item = Res<B>> + Unpin + 'static,
    {
      let mapped = into_inner(s).map(move |x| x.map(to_nb).map_err(|e| std::io::Error::other(e.to_string())));
      match content_length {
        Some(len) => b.body(Body::from_message(SizedStream::new(len, mapped.map(|x| x.map_err(|e| std::rc::Rc::new(e) as BoxErr))))),
        None => b.streaming(mapped),
      }
    }
    let code = StatusCode::from_u16(resp.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut b = HttpResponse::builder(code);
    let close = resp.force_close || resp.headers.inner.get_all(CONNECTION).any(|v| v.as_bytes().eq_ignore_ascii_case(b"close"));
    let mut r = match resp.body {
      FinalizedBody::Empty => b.build(),
      FinalizedBody::Head { content_length: Some(len) } => b.body(Body::from_message(SizedStream::new(len, futures_util::stream::empty::<Result<NB, BoxErr>>()))),
      FinalizedBody::Head { content_length: None } => b.body(Body::None),
      FinalizedBody::NativeBytes(d) => b.body(d),
      FinalizedBody::Bytes(d) => b.body(bytes_to_native(d)),
      FinalizedBody::NativeStream { stream, content_length } => finish_stream(b, stream, content_length, std::convert::identity),
      FinalizedBody::Stream { stream, content_length } => finish_stream(b, stream, content_length, bytes_to_native),
    };
    *r.headers_mut() = resp.headers.inner;
    if close {
      r.head_mut().set_connection_type(ConnectionType::Close);
    }
    r
  }
}

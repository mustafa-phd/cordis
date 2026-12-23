//! HTTP utilities, `body`, `accept`, `cookie`, `sse`, and `compression`.

use crate::protocol::{BodyLimit, HttpError, ServerError};
use crate::route::RouteParams;
use bytes::Bytes;
use cordis_core::lock::{lock, read, write};
#[cfg(not(target_arch = "wasm32"))]
use futures_util::StreamExt;
use futures_util::{Stream, stream};
#[cfg(not(target_arch = "wasm32"))]
use ntex::http::header::{HeaderMap, HeaderName, HeaderValue};
use serde::{Serialize, de::DeserializeOwned};
#[cfg(not(target_arch = "wasm32"))]
use sse::{SSE_CONTENT_TYPE, SseEvent, SseKeepAlive};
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
pub type BoxNativeByteStream = Pin<Box<dyn Stream<Item = Res<ntex::util::Bytes>> + Send>>;

pub mod body {
  #[cfg(not(target_arch = "wasm32"))]
  pub(crate) use super::IncomingBody;
  pub use super::{BoxByteStream, FinalizedBody, Headers, HttpResponseData, Request, Response};
}

fn herr(s: u16, m: &str) -> ServerError {
  HttpError::new(s, Some(m)).into()
}

fn payload_too_large() -> ServerError {
  HttpError::new(413, Some("Payload Too Large")).with_code("PAYLOAD_TOO_LARGE").into()
}

pub fn sanitize_header_value(v: &str) -> Cow<'_, str> {
  if !v.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
    return Cow::Borrowed(v);
  }
  Cow::Owned(v.chars().filter(|&c| !matches!(c, '\x00'..='\x08' | '\x0A'..='\x1F' | '\x7F')).collect())
}

fn is_http_token(s: &str) -> bool {
  !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

pub fn decode_percent_lenient(s: &str) -> Cow<'_, str> {
  percent_encoding::percent_decode_str(s).decode_utf8_lossy()
}

pub(crate) fn is_valid_request_target(method: &str, target: &str) -> bool {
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
  if let Some(inm) = h.get("if-none-match") {
    let t = inm.trim();
    return t == "*" || etag.is_some_and(|e| t.split(',').any(|x| strip(x) == strip(e)));
  }
  let Some(ims) = h.get("if-modified-since") else {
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
  pub(crate) inner: HeaderMap,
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
  pub fn set(&mut self, k: impl AsRef<str>, v: impl Into<String>) {
    #[cfg(not(target_arch = "wasm32"))]
    if let Some((n, val)) = Self::parse_pair(k.as_ref(), &v.into()) {
      self.inner.insert(n, val);
    }
    #[cfg(target_arch = "wasm32")]
    if is_http_token(k.as_ref()) {
      let val = sanitize_header_value(&v.into()).into_owned();
      self.inner.insert(k.as_ref().to_ascii_lowercase(), vec![val]);
    }
  }
  pub fn append(&mut self, k: impl AsRef<str>, v: impl Into<String>) {
    #[cfg(not(target_arch = "wasm32"))]
    if let Some((n, val)) = Self::parse_pair(k.as_ref(), &v.into()) {
      self.inner.append(n, val);
    }
    #[cfg(target_arch = "wasm32")]
    if is_http_token(k.as_ref()) {
      let val = sanitize_header_value(&v.into()).into_owned();
      self.inner.entry(k.as_ref().to_ascii_lowercase()).or_default().push(val);
    }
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
  pub fn get(&self, k: &str) -> Option<String> {
    let v = self.get_all(k);
    (!v.is_empty()).then(|| v.join(", "))
  }
  #[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
  pub(crate) fn get_first(&self, k: &str) -> Option<&str> {
    self.inner.get(k)?.to_str().ok()
  }
}

pub(crate) enum IncomingBody {
  Empty,
  Buffered(Bytes),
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
    if b.is_empty() { Self::Empty } else { Self::Bytes(b) }
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub(crate) fn from_native_bytes(b: ntex::util::Bytes) -> Self {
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
  pub(crate) fn from_native_bytes(status: u16, body: ntex::util::Bytes) -> Self {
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

struct RequestInner {
  method: String,
  url: String,
  path: String,
  query: Vec<(String, String)>,
  headers: Headers,
  body: Mutex<IncomingBody>,
  body_limit: Mutex<BodyLimit>,
  remote_addr: Option<String>,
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
    Self::from_incoming(m, u, h, inc, lim)
  }
  pub(crate) fn from_incoming(m: impl Into<String>, u: impl Into<String>, h: Headers, body: IncomingBody, lim: BodyLimit) -> Self {
    let mut method = m.into();
    method.make_ascii_uppercase();
    let url = u.into();
    let valid_target = is_valid_request_target(&method, &url);
    let (path, query) = match url.split_once('?') {
      Some((p, q)) => (p.to_owned(), url::form_urlencoded::parse(q.as_bytes()).into_owned().collect()),
      None => (url.clone(), Vec::new()),
    };
    let inner = RequestInner {
      method,
      url,
      path,
      query,
      headers: h,
      body: Mutex::new(body),
      body_limit: Mutex::new(lim),
      remote_addr: None,
      cookies: OnceLock::new(),
      extensions: Extensions::default(),
      valid_target,
    };
    Self { inner: Arc::new(inner), params: Arc::default() }
  }
  pub fn has_valid_target(&self) -> bool {
    self.inner.valid_target
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub(crate) fn with_remote_addr(mut self, addr: String) -> Self {
    if let Some(i) = Arc::get_mut(&mut self.inner) {
      i.remote_addr = Some(addr);
    }
    self
  }
  pub fn method(&self) -> &str {
    &self.inner.method
  }
  pub fn url(&self) -> &str {
    &self.inner.url
  }
  pub fn path(&self) -> &str {
    &self.inner.path
  }
  pub fn query(&self) -> &[(String, String)] {
    &self.inner.query
  }
  pub fn query_param(&self, key: &str) -> Option<&str> {
    self.inner.query.iter().find_map(|(k, v)| (k == key).then_some(v.as_str()))
  }
  pub fn query_as<T: DeserializeOwned>(&self) -> Res<T> {
    let raw = self.inner.url.split_once('?').map_or("", |(_, q)| q);
    serde_urlencoded::from_str(raw).map_err(|e| HttpError::new(400, Some(e.to_string())).with_code("INVALID_QUERY").into())
  }
  pub fn remote_addr(&self) -> Option<&str> {
    self.inner.remote_addr.as_deref()
  }
  pub fn headers(&self) -> &Headers {
    &self.inner.headers
  }
  pub fn header(&self, k: &str) -> Option<String> {
    self.inner.headers.get(k)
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
  pub(crate) fn with_params(&self, p: RouteParams) -> Self {
    Self { inner: Arc::clone(&self.inner), params: Arc::new(p) }
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub(crate) fn set_body_limit(&self, lim: BodyLimit) {
    *lock(&self.inner.body_limit) = lim;
  }
  pub fn cookies(&self) -> &HashMap<String, String> {
    self.inner.cookies.get_or_init(|| {
      let mut m = HashMap::new();
      for v in self.inner.headers.get_all("cookie") {
        cookie::parse_cookie_header_into(v, &mut m);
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
      IncomingBody::Buffered(b) => Ok(Box::pin(stream::once(async move { Ok(b) }))),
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
      IncomingBody::Buffered(b) => Ok(b.into()),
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
    postcard::from_bytes(&self.bytes().await?).map_err(|e| HttpError::new(400, Some(e.to_string())).with_code("INVALID_POSTCARD").into())
  }
  fn check_form_content_type(&self) -> Res<()> {
    let ct = self.header("content-type").unwrap_or_default();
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
  pub fn set_header(&self, n: impl AsRef<str>, v: impl Into<String>) -> &Self {
    lock(&self.inner).0.headers.set(n, v);
    self
  }
  pub fn append_header(&self, n: impl AsRef<str>, v: impl Into<String>) -> &Self {
    lock(&self.inner).0.headers.append(n, v);
    self
  }
  pub fn is_finalized(&self) -> bool {
    lock(&self.inner).1
  }
  fn set_defaults(&self, pairs: &[(&str, &str)]) {
    let mut g = lock(&self.inner);
    for &(k, v) in pairs {
      if !g.0.headers.has(k) {
        g.0.headers.set(k, v);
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
  pub(crate) fn native_bytes(&self, d: ntex::util::Bytes) -> &Self {
    self.finish(FinalizedBody::from_native_bytes(d))
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub(crate) fn native_stream(&self, s: BoxNativeByteStream) -> &Self {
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
    self.set_header("content-type", "application/json").finish_vec(b);
    Ok(self)
  }
  pub fn postcard<T: Serialize>(&self, value: &T) -> Res<&Self> {
    let b = postcard::to_allocvec(value)?;
    self.set_header("content-type", crate::protocol::POSTCARD_CONTENT_TYPE).finish_vec(b);
    Ok(self)
  }
  /// Appends a formatted `Set-Cookie` header using `cookie::format_set_cookie`.
  pub fn set_cookie(&self, name: &str, value: &str, options: &cookie::CookieOptions) -> Res<&Self> {
    let header = cookie::format_set_cookie(name, value, options)?;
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
    Ok(self.status(status).set_header("location", loc).bytes(Vec::new()))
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
  pub fn set_html_stream_with_options(&self, html: cordis_ssr::Html, opts: cordis_ssr::RenderOptions) -> &Self {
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
    self.html_headers();
    self.stream(cordis_ssr::into_box_byte_stream(html, opts, |e| ServerError::internal(e.to_string())))
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub(crate) fn apply_data(&self, d: HttpResponseData) {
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

pub mod accept {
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
    let ok_n = super::is_http_token(name);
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
  use bytes::BytesMut as Buf;
  #[cfg(not(target_arch = "wasm32"))]
  use ntex::util::{Bytes as NativeBytes, BytesMut as Buf};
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
      for l in data.as_ref().split('\n') {
        self.buf.extend_from_slice(b"data: ");
        self.buf.extend_from_slice(l.strip_suffix('\r').unwrap_or(l).as_bytes());
        self.buf.extend_from_slice(b"\n");
      }
      self
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn into_native_bytes(mut self) -> NativeBytes {
      self.buf.extend_from_slice(b"\n");
      self.buf.freeze()
    }
    pub fn into_bytes(mut self) -> Bytes {
      self.buf.extend_from_slice(b"\n");
      #[cfg(not(target_arch = "wasm32"))]
      {
        Bytes::from_owner(self.buf.freeze())
      }
      #[cfg(target_arch = "wasm32")]
      {
        self.buf.freeze()
      }
    }
  }
  #[derive(Debug, Clone, PartialEq, Eq)]
  pub struct SseKeepAlive {
    interval: Duration,
    #[cfg(not(target_arch = "wasm32"))]
    frame: NativeBytes,
    #[cfg(target_arch = "wasm32")]
    frame: Bytes,
  }
  impl Default for SseKeepAlive {
    fn default() -> Self {
      #[cfg(not(target_arch = "wasm32"))]
      let frame = NativeBytes::from_static(b":\n\n");
      #[cfg(target_arch = "wasm32")]
      let frame = Bytes::from_static(b":\n\n");
      Self { interval: Duration::from_secs(15), frame }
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
      let ev = SseEvent::new().comment(text)?;
      #[cfg(not(target_arch = "wasm32"))]
      {
        self.frame = ev.into_native_bytes();
      }
      #[cfg(target_arch = "wasm32")]
      {
        self.frame = ev.into_bytes();
      }
      Ok(self)
    }
    pub fn event(mut self, event: SseEvent) -> Self {
      #[cfg(not(target_arch = "wasm32"))]
      {
        self.frame = event.into_native_bytes();
      }
      #[cfg(target_arch = "wasm32")]
      {
        self.frame = event.into_bytes();
      }
      self
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn into_parts(self) -> (Duration, NativeBytes) {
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
    fn push(&mut self, d: &[u8]) -> std::io::Result<Vec<u8>> {
      macro_rules! w {
        ($x:expr) => {{
          $x.write_all(d)?;
          Ok(std::mem::take($x.get_mut()))
        }};
      }
      match self {
        Self::Gzip(x) => w!(x),
        Self::Deflate(x) => w!(x),
        Self::Br(x) => w!(x),
      }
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
    let def_ok = m.starts_with("text/") || m.ends_with("+json") || m.ends_with("+xml") || matches!(m.as_str(), "application/json" | "application/javascript" | "application/xml" | "application/wasm");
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
    h.set("content-encoding", enc.as_str());
    if let Some(e) = h.get("etag").filter(|e| e.trim().starts_with('"')) {
      h.set("etag", format!("W/{}", e.trim()));
    }
    let v = h.get("vary").unwrap_or_default();
    if !v.split(',').any(|p| p.trim() == "*" || p.trim().eq_ignore_ascii_case("accept-encoding")) {
      h.append("vary", "Accept-Encoding");
    }
  }

  pub const BUFFERED_COMPRESSION_OFFLOAD_THRESHOLD: usize = 16 * 1024;

  pub fn compress_bytes(enc: CompressionEncoding, input: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut e = Enc::new(enc);
    let mut out = e.push(input)?;
    out.extend_from_slice(&e.finish()?);
    Ok(out)
  }

  pub async fn compress_bytes_async(enc: CompressionEncoding, input: Bytes) -> std::io::Result<Bytes> {
    compress_slice_async(enc, input).await.map(Bytes::from)
  }

  pub(crate) async fn compress_bytes_native_async<B: AsRef<[u8]> + Send + 'static>(enc: CompressionEncoding, input: B) -> std::io::Result<ntex::util::Bytes> {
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
    let mut out = if buf.is_empty() {
      Vec::new()
    } else {
      match e.push(buf) {
        Ok(v) => v,
        Err(err) => return (None, Err(err)),
      }
    };
    if finish {
      match e.finish() {
        Ok(tail) => {
          out.extend_from_slice(&tail);
          (None, Ok(out))
        }
        Err(err) => (None, Err(err)),
      }
    } else {
      (Some(e), Ok(out))
    }
  }

  fn compress_stream_generic<B, O, S>(enc: CompressionEncoding, inp: S, wrap: fn(Vec<u8>) -> O) -> impl Stream<Item = Result<O, ServerError>> + Send
  where
    B: AsRef<[u8]> + Send + 'static,
    O: Send + 'static,
    S: Stream<Item = Result<B, ServerError>> + Unpin + Send + 'static,
  {
    stream::unfold(Some((inp, None::<Enc>)), move |st| async move {
      let (mut inp, mut enc_state) = st?;
      loop {
        let mut buf = Vec::new();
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
        let (next_state, res) = match Handle::try_current() {
          Ok(handle) => match handle.spawn_blocking(move || compress_batch(enc, enc_state, &buf, eof)).await {
            Ok(pair) => pair,
            Err(err) => return Some((Err(ServerError::internal(err.to_string())), None)),
          },
          Err(_) => compress_batch(enc, enc_state, &buf, eof),
        };
        enc_state = next_state;
        match res {
          Ok(v) if eof => {
            return if v.is_empty() { None } else { Some((Ok(wrap(v)), None)) };
          }
          Ok(v) if !v.is_empty() => {
            return Some((Ok(wrap(v)), Some((inp, enc_state))));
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

  pub(crate) fn compress_stream_to_native<B, S>(enc: CompressionEncoding, inp: S) -> BoxNativeByteStream
  where
    B: AsRef<[u8]> + Send + 'static,
    S: Stream<Item = Result<B, ServerError>> + Unpin + Send + 'static,
  {
    Box::pin(compress_stream_generic(enc, inp, ntex::util::Bytes::from))
  }
}

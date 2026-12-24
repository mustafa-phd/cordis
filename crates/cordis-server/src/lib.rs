#![forbid(unsafe_code)]
//! `std:server` HTTP service for Cordis.

use bytes::Bytes;
use cordis_core::lock::{lock, read, write};
use cordis_http::{HttpHeaders, is_valid_http_token};
use cordis_integrity::codec::{DEFAULT_MAX_POSTCARD_DEPTH, PostcardDecodeError, decode_postcard_with_limits};
use futures_util::{Stream, StreamExt, stream};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
  any::{Any, TypeId},
  borrow::Cow,
  collections::{BTreeMap, HashMap},
  fmt::Display,
  pin::Pin,
  str::FromStr,
  sync::{
    Arc, LazyLock, Mutex, OnceLock, RwLock,
    atomic::{AtomicUsize, Ordering},
  },
};

type Res<T> = Result<T, ServerError>;
pub type BoxByteStream = Pin<Box<dyn Stream<Item = Res<Bytes>> + Send>>;
#[cfg(not(target_arch = "wasm32"))]
pub use ntex::util::Bytes as NativeBytes;
#[cfg(not(target_arch = "wasm32"))]
pub type BoxNativeByteStream = Pin<Box<dyn Stream<Item = Res<NativeBytes>> + Send>>;
#[cfg(not(target_arch = "wasm32"))]
type InnerBytes = NativeBytes;
#[cfg(target_arch = "wasm32")]
type InnerBytes = Bytes;

macro_rules! impl_from {
  ($($src:ty => $dst:ty : |$v:ident| $body:expr);* $(;)?) => {
    $(impl From<$src> for $dst { fn from($v: $src) -> Self { $body } })*
  };
}
macro_rules! impl_delegators {
  ($($(#[$m:meta])* $vis:vis fn $name:ident $([$($g:tt)*])? ($($args:tt)*) $(-> $ret:ty)? $(where [$($w:tt)*])? => $body:expr;)*) => {
    $($(#[$m])* $vis fn $name $(<$($g)*>)? ($($args)*) $(-> $ret)? $(where $($w)*)? { $body })*
  };
}
macro_rules! impl_async_delegators {
  ($($(#[$m:meta])* $vis:vis fn $name:ident $([$($g:tt)*])? ($($args:tt)*) $(-> $ret:ty)? => $body:expr;)*) => {
    $($(#[$m])* $vis async fn $name $(<$($g)*>)? ($($args)*) $(-> $ret)? { $body })*
  };
}

fn payload_too_large() -> ServerError {
  ServerError::payload_too_large("Payload Too Large").with_code("PAYLOAD_TOO_LARGE")
}
fn downcast_arc<T: Send + Sync + 'static>(map: &HashMap<TypeId, Arc<dyn Any + Send + Sync>>) -> Option<Arc<T>> {
  map.get(&TypeId::of::<T>()).and_then(|v| Arc::clone(v).downcast::<T>().ok())
}
#[cfg(not(target_arch = "wasm32"))]
fn fmt_stack<const N: usize>(val: impl Display, buf: &mut [u8; N]) -> &[u8] {
  use std::io::Write;
  let mut cur = std::io::Cursor::new(&mut buf[..]);
  let _ = write!(cur, "{val}");
  let len = cur.position() as usize;
  &buf[..len]
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Headers(HttpHeaders);

impl_from!(HttpHeaders => Headers : |h| Self(h));

#[cfg(not(target_arch = "wasm32"))]
fn extend_ntex_headers(dst: &mut ntex::http::HeaderMap, src: ntex::http::HeaderMap) {
  if dst.is_empty() {
    *dst = src;
    return;
  }
  for (k, v) in src.iter() {
    dst.append(k.clone(), v.clone());
  }
}

impl Headers {
  impl_delegators! {
    pub fn new() -> Self => Self::default();
    pub fn set(&mut self, k: impl AsRef<str>, v: impl Into<String>) => self.set_str(k.as_ref(), &v.into());
    pub fn append(&mut self, k: impl AsRef<str>, v: impl Into<String>) => self.append_str(k.as_ref(), &v.into());
    pub fn delete(&mut self, k: &str) => { self.0.remove(k); };
    pub fn get(&self, k: &str) -> Option<String> => self.get_cow(k).map(Cow::into_owned);
    fn set_str(&mut self, k: &str, v: &str) => self.0.set_sanitized(k, v);
    fn append_str(&mut self, k: &str, v: &str) => self.0.append_sanitized(k, v);
    pub fn retain_keys(&mut self, keep: impl FnMut(&str) -> bool) => self.0.retain_keys(keep);
    pub fn get_all(&self, k: &str) -> Vec<&str> => self.0.get_all(k);
    pub fn get_all_iter['a](&'a self, k: &str) -> impl Iterator<Item = &'a str> => self.0.get_all_iter(k);
    pub fn has(&self, k: &str) -> bool => self.0.contains(k);
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> => self.0.iter();
    pub fn get_first(&self, k: &str) -> Option<&str> => self.0.get(k);
    fn get_cow(&self, k: &str) -> Option<Cow<'_, str>> => self.0.get_joined(k);
    #[cfg(all(not(target_arch = "wasm32"), feature = "rate-limit"))]
    fn set_ntex_header(&mut self, name: ntex::http::header::HeaderName, value: ntex::http::header::HeaderValue) => self.0.set_ntex_header(name, value);
    #[cfg(not(target_arch = "wasm32"))]
    fn set_ntex_if_absent(&mut self, name: &ntex::http::header::HeaderName, value: &ntex::http::header::HeaderValue) => self.0.set_ntex_if_absent(name, value);
    #[cfg(not(target_arch = "wasm32"))]
    fn get_ntex_joined(&self, name: &ntex::http::header::HeaderName) -> Option<Cow<'_, str>> => self.0.get_ntex_joined(name);
    #[cfg(not(target_arch = "wasm32"))]
    fn from_ntex(map: ntex::http::HeaderMap) -> Self => Self(HttpHeaders::from_ntex_owned(map));
    #[cfg(not(target_arch = "wasm32"))]
    fn into_ntex(self) -> ntex::http::HeaderMap => self.0.into_ntex();
    fn extend_from(&mut self, other: Self) => self.0.extend_from(&other.0);
  }
  #[cfg(all(not(target_arch = "wasm32"), any(feature = "static-files", feature = "compression")))]
  fn append_vary_accept_encoding(&mut self) {
    if !self.0.get_all_iter("vary").any(|v| v.split(',').any(|p| p.trim() == "*" || p.trim().eq_ignore_ascii_case("accept-encoding"))) {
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

#[cfg(not(target_arch = "wasm32"))]
#[derive(Default)]
struct NativeChunkAcc {
  first: Option<NativeBytes>,
  buf: Option<ntex::util::BytesMut>,
  total: usize,
}
#[cfg(not(target_arch = "wasm32"))]
impl NativeChunkAcc {
  fn push(&mut self, chunk: NativeBytes) {
    if chunk.is_empty() {
      return;
    }
    self.total = self.total.saturating_add(chunk.len());
    if let Some(b) = self.buf.as_mut() {
      b.extend_from_slice(&chunk);
    } else if let Some(prev) = self.first.take() {
      let mut b = ntex::util::BytesMut::with_capacity(prev.len().saturating_add(chunk.len()));
      b.extend_from_slice(&prev);
      b.extend_from_slice(&chunk);
      self.buf = Some(b);
    } else {
      self.first = Some(chunk);
    }
  }
  fn finish(self) -> Option<NativeBytes> {
    self.buf.map(ntex::util::BytesMut::freeze).or(self.first)
  }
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
  pub fn as_bytes(&self) -> Option<&[u8]> {
    match self {
      Self::Empty | Self::Head { .. } => Some(&[]),
      Self::Bytes(b) => Some(b.as_ref()),
      Self::Stream { .. } => None,
    }
  }
  pub async fn into_bytes(self) -> Res<Bytes> {
    match self {
      Self::Empty | Self::Head { .. } => Ok(Bytes::new()),
      Self::Bytes(b) => Ok(b),
      Self::Stream { stream, .. } => {
        let mut s = cordis_core::lock::into_inner(stream);
        let mut first: Option<Bytes> = None;
        let mut buf: Option<bytes::BytesMut> = None;
        while let Some(chunk) = s.next().await {
          let chunk = chunk?;
          if chunk.is_empty() {
            continue;
          }
          if let Some(ref mut b) = buf {
            b.extend_from_slice(&chunk);
          } else if let Some(prev) = first.take() {
            let mut b = bytes::BytesMut::with_capacity(prev.len() + chunk.len());
            b.extend_from_slice(&prev);
            b.extend_from_slice(&chunk);
            buf = Some(b);
          } else {
            first = Some(chunk);
          }
        }
        Ok(buf.map(bytes::BytesMut::freeze).or(first).unwrap_or_default())
      }
    }
  }
  pub async fn into_text(self) -> Res<String> {
    let b = self.into_bytes().await?;
    String::from_utf8(b.to_vec()).map_err(|e| ServerError::internal(format!("invalid UTF-8 response body: {e}")))
  }
  pub async fn into_json<T: DeserializeOwned>(self) -> Res<T> {
    let b = self.into_bytes().await?;
    serde_json::from_slice(&b).map_err(|e| ServerError::internal(format!("invalid JSON response body: {e}")))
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
  impl_delegators! {
    pub fn new(status: u16, body: impl Into<Bytes>) -> Self => Self { status, status_text: None, headers: Headers::new(), body: FinalizedBody::from_bytes(body.into()), force_close: false };
    pub fn text(status: u16, text: impl Into<String>) -> Self => Self::new(status, text.into().into_bytes()).with_header("content-type", "text/plain; charset=utf-8");
    pub fn json[T: Serialize + ?Sized](status: u16, value: &T) -> Res<Self> => Ok(Self::new(status, serde_json::to_vec(value).map_err(|e| ServerError::internal(e.to_string()))?).with_header("content-type", "application/json"));
    pub fn with_header(mut self, k: impl AsRef<str>, v: impl Into<String>) -> Self => { self.headers.set(k, v); self };
    pub fn body_bytes(&self) -> Option<&[u8]> => self.body.as_bytes();
    #[cfg(not(target_arch = "wasm32"))]
    pub fn status_code(&self) -> ntex::http::StatusCode => ntex::http::StatusCode::from_u16(self.status).unwrap_or(ntex::http::StatusCode::INTERNAL_SERVER_ERROR);
  }
  pub async fn bytes(self) -> Res<Bytes> {
    self.body.into_bytes().await
  }
  pub async fn into_text(self) -> Res<String> {
    self.body.into_text().await
  }
  pub async fn into_json<T: DeserializeOwned>(self) -> Res<T> {
    self.body.into_json().await
  }
  fn set_status(&mut self, status: u16) {
    if self.status != status {
      self.status_text = None;
    }
    self.status = status;
  }
}

pub trait IntoResponse {
  fn into_response(self) -> HttpResponseData;
}
impl IntoResponse for HttpResponseData {
  fn into_response(self) -> HttpResponseData {
    self
  }
}
impl IntoResponse for String {
  fn into_response(self) -> HttpResponseData {
    HttpResponseData::text(200, self)
  }
}
impl IntoResponse for &'static str {
  fn into_response(self) -> HttpResponseData {
    HttpResponseData::new(200, Bytes::from_static(self.as_bytes())).with_header("content-type", "text/plain; charset=utf-8")
  }
}
impl IntoResponse for Bytes {
  fn into_response(self) -> HttpResponseData {
    HttpResponseData::new(200, self)
  }
}
impl IntoResponse for Vec<u8> {
  fn into_response(self) -> HttpResponseData {
    HttpResponseData::new(200, self)
  }
}
impl IntoResponse for &'static [u8] {
  fn into_response(self) -> HttpResponseData {
    HttpResponseData::new(200, Bytes::from_static(self))
  }
}
impl IntoResponse for () {
  fn into_response(self) -> HttpResponseData {
    HttpResponseData::new(204, Bytes::new())
  }
}
impl<R: IntoResponse> IntoResponse for (u16, R) {
  fn into_response(self) -> HttpResponseData {
    let mut data = self.1.into_response();
    data.set_status(self.0);
    data
  }
}

#[derive(Default)]
struct Extensions(RwLock<Option<HashMap<TypeId, Arc<dyn Any + Send + Sync>>>>);

fn canonical_method(m: &str) -> Cow<'static, str> {
  match m {
    "GET" => Cow::Borrowed("GET"),
    "POST" => Cow::Borrowed("POST"),
    "PUT" => Cow::Borrowed("PUT"),
    "DELETE" => Cow::Borrowed("DELETE"),
    "HEAD" => Cow::Borrowed("HEAD"),
    "OPTIONS" => Cow::Borrowed("OPTIONS"),
    "PATCH" => Cow::Borrowed("PATCH"),
    "CONNECT" => Cow::Borrowed("CONNECT"),
    "TRACE" => Cow::Borrowed("TRACE"),
    _ => Cow::Owned(m.to_ascii_uppercase()),
  }
}
fn empty_params_ref() -> &'static RouteParams {
  static EMPTY: LazyLock<RouteParams> = LazyLock::new(RouteParams::default);
  &EMPTY
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Default)]
struct NativeBytesWriter(ntex::util::BytesMut);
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

#[cfg(not(target_arch = "wasm32"))]
const INLINE_PARAMS: usize = 4;

#[cfg(not(target_arch = "wasm32"))]
#[derive(Default)]
enum ParamVal {
  #[default]
  Empty,
  Slice(u32, u32),
  Owned(String),
}
#[cfg(not(target_arch = "wasm32"))]
impl ParamVal {
  fn as_str<'a>(&'a self, path: &'a str) -> &'a str {
    match self {
      Self::Empty => "",
      Self::Slice(s, e) => &path[*s as usize..*e as usize],
      Self::Owned(s) => s.as_str(),
    }
  }
}

#[cfg(not(target_arch = "wasm32"))]
struct MatchedParams {
  names: Arc<[Arc<str>]>,
  wildcard_name: Option<Arc<str>>,
  inline: [ParamVal; INLINE_PARAMS],
  inline_len: u8,
  overflow: Vec<ParamVal>,
  wildcard: Option<ParamVal>,
  materialized: OnceLock<RouteParams>,
}
#[cfg(not(target_arch = "wasm32"))]
impl MatchedParams {
  fn val_at(&self, idx: usize) -> Option<&ParamVal> {
    let n = self.inline_len as usize;
    if idx < n { self.inline.get(idx) } else { self.overflow.get(idx - n) }
  }
  fn get<'a>(&'a self, key: &str, path: &'a str) -> Option<&'a str> {
    if self.wildcard_name.as_deref() == Some(key)
      && let Some(w) = &self.wildcard
    {
      return Some(w.as_str(path));
    }
    for (i, name) in self.names.iter().enumerate().rev() {
      if name.as_ref() == key {
        return self.val_at(i).map(|v| v.as_str(path));
      }
    }
    None
  }
  fn for_each_named<'a>(&'a self, path: &'a str, mut f: impl FnMut(&'a str, &'a str)) {
    let wn = self.wildcard_name.as_deref();
    for (i, name) in self.names.iter().enumerate() {
      let k = name.as_ref();
      if wn == Some(k) && self.wildcard.is_some() {
        continue;
      }
      if self.names[i + 1..].iter().any(|later| later.as_ref() == k) {
        continue;
      }
      if let Some(v) = self.val_at(i) {
        f(k, v.as_str(path));
      }
    }
    if let (Some(k), Some(w)) = (wn, &self.wildcard) {
      f(k, w.as_str(path));
    }
  }
  fn to_route_params(&self, path: &str) -> RouteParams {
    let mut named = BTreeMap::new();
    for (i, name) in self.names.iter().enumerate() {
      if let Some(v) = self.val_at(i) {
        named.insert(name.to_string(), v.as_str(path).to_owned());
      }
    }
    let wildcard = self.wildcard.as_ref().map(|w| w.as_str(path).to_owned());
    if let (Some(wn), Some(wv)) = (&self.wildcard_name, &wildcard) {
      named.insert(wn.to_string(), wv.clone());
    }
    RouteParams { named, wildcard }
  }
}

type AppStateMap = HashMap<TypeId, Arc<dyn Any + Send + Sync>>;

struct RequestInner {
  method: Cow<'static, str>,
  url: String,
  path_len: usize,
  query: OnceLock<Vec<(String, String)>>,
  query_index: OnceLock<HashMap<String, usize>>,
  headers: Headers,
  body: Mutex<IncomingBody>,
  body_limit: AtomicUsize,
  remote_ip: Option<std::net::IpAddr>,
  remote_addr: OnceLock<String>,
  cookies: OnceLock<HashMap<String, String>>,
  extensions: Extensions,
  app_state: OnceLock<Arc<AppStateMap>>,
}

#[derive(Clone)]
pub struct Request {
  inner: Arc<RequestInner>,
  #[cfg(not(target_arch = "wasm32"))]
  params: Option<Arc<MatchedParams>>,
}
impl Request {
  pub fn new(m: impl Into<String>, u: impl Into<String>, h: Headers, b: Option<Vec<u8>>, lim: BodyLimit) -> Self {
    let inc = b.filter(|x| !x.is_empty()).map_or(IncomingBody::Empty, |x| IncomingBody::Buffered(x.into()));
    Self::build(canonical_method(&m.into()), u.into(), h, inc, lim, None)
  }
  impl_delegators! {
    pub fn method_url(m: impl AsRef<str>, u: impl Into<String>) -> Self => Self::build(canonical_method(m.as_ref()), u.into(), Headers::new(), IncomingBody::Empty, BodyLimit::default(), None);
    pub fn get(u: impl Into<String>) -> Self => Self::build(Cow::Borrowed("GET"), u.into(), Headers::new(), IncomingBody::Empty, BodyLimit::default(), None);
    pub fn post(u: impl Into<String>) -> Self => Self::build(Cow::Borrowed("POST"), u.into(), Headers::new(), IncomingBody::Empty, BodyLimit::default(), None);
    pub fn put(u: impl Into<String>) -> Self => Self::build(Cow::Borrowed("PUT"), u.into(), Headers::new(), IncomingBody::Empty, BodyLimit::default(), None);
    pub fn patch(u: impl Into<String>) -> Self => Self::build(Cow::Borrowed("PATCH"), u.into(), Headers::new(), IncomingBody::Empty, BodyLimit::default(), None);
    pub fn delete(u: impl Into<String>) -> Self => Self::build(Cow::Borrowed("DELETE"), u.into(), Headers::new(), IncomingBody::Empty, BodyLimit::default(), None);
    pub fn head(u: impl Into<String>) -> Self => Self::build(Cow::Borrowed("HEAD"), u.into(), Headers::new(), IncomingBody::Empty, BodyLimit::default(), None);
    pub fn options(u: impl Into<String>) -> Self => Self::build(Cow::Borrowed("OPTIONS"), u.into(), Headers::new(), IncomingBody::Empty, BodyLimit::default(), None);
  }
  fn inner_mut(&mut self) -> &mut RequestInner {
    if Arc::strong_count(&self.inner) > 1 {
      let body = match &*lock(&self.inner.body) {
        IncomingBody::Buffered(b) => IncomingBody::Buffered(b.clone()),
        _ => IncomingBody::Empty,
      };
      let cloned = RequestInner {
        method: self.inner.method.clone(),
        url: self.inner.url.clone(),
        path_len: self.inner.path_len,
        query: OnceLock::new(),
        query_index: OnceLock::new(),
        headers: self.inner.headers.clone(),
        body: Mutex::new(body),
        body_limit: AtomicUsize::new(self.inner.body_limit.load(Ordering::Acquire)),
        remote_ip: self.inner.remote_ip,
        remote_addr: OnceLock::new(),
        cookies: OnceLock::new(),
        extensions: Extensions::default(),
        app_state: OnceLock::new(),
      };
      self.inner = Arc::new(cloned);
    }
    Arc::get_mut(&mut self.inner).expect("unique RequestInner")
  }
  pub fn with_header(mut self, k: impl AsRef<str>, v: impl Into<String>) -> Self {
    self.inner_mut().headers.set(k, v);
    self
  }
  pub fn with_append_header(mut self, k: impl AsRef<str>, v: impl Into<String>) -> Self {
    self.inner_mut().headers.append(k, v);
    self
  }
  pub fn with_headers(mut self, headers: Headers) -> Self {
    self.inner_mut().headers.extend_from(headers);
    self
  }
  pub fn with_body(mut self, body: impl Into<Vec<u8>>) -> Self {
    let b = body.into();
    let inc = if b.is_empty() { IncomingBody::Empty } else { IncomingBody::Buffered(b.into()) };
    *lock(&self.inner_mut().body) = inc;
    self
  }
  pub fn with_text(mut self, text: impl Into<String>) -> Self {
    if !self.inner.headers.has("content-type") {
      self.inner_mut().headers.set_str("content-type", "text/plain; charset=utf-8");
    }
    self.with_body(text.into().into_bytes())
  }
  pub fn with_json<T: Serialize + ?Sized>(self, value: &T) -> Res<Self> {
    let bytes = serde_json::to_vec(value).map_err(|e| ServerError::internal(e.to_string()))?;
    Ok(self.with_header("content-type", "application/json").with_body(bytes))
  }
  pub fn with_body_limit(mut self, lim: BodyLimit) -> Self {
    self.inner_mut().body_limit.store(Self::limit_to_usize(lim), Ordering::Release);
    self
  }
  pub fn with_remote_ip(mut self, ip: std::net::IpAddr) -> Self {
    let inner = self.inner_mut();
    inner.remote_ip = Some(ip);
    inner.remote_addr = OnceLock::new();
    self
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn from_ntex(m: &str, url: String, h: Headers, body: IncomingBody, lim: BodyLimit, remote_ip: Option<std::net::IpAddr>) -> Self {
    Self::build(canonical_method(m), url, h, body, lim, remote_ip)
  }
  fn limit_to_usize(lim: BodyLimit) -> usize {
    match lim {
      BodyLimit::Bytes(n) => n,
      BodyLimit::Unlimited => 0,
    }
  }
  fn build(method: Cow<'static, str>, url: String, headers: Headers, body: IncomingBody, lim: BodyLimit, remote_ip: Option<std::net::IpAddr>) -> Self {
    let path_len = memchr::memchr(b'?', url.as_bytes()).unwrap_or(url.len());
    let inner = RequestInner {
      method,
      url,
      path_len,
      headers,
      remote_ip,
      body: Mutex::new(body),
      body_limit: AtomicUsize::new(Self::limit_to_usize(lim)),
      query: OnceLock::new(),
      query_index: OnceLock::new(),
      remote_addr: OnceLock::new(),
      cookies: OnceLock::new(),
      extensions: Extensions::default(),
      app_state: OnceLock::new(),
    };
    Self {
      inner: Arc::new(inner),
      #[cfg(not(target_arch = "wasm32"))]
      params: None,
    }
  }
  pub fn has_valid_target(&self) -> bool {
    let (m, t) = (self.method(), self.url());
    let b = t.as_bytes();
    if b.is_empty()
      || b.iter().enumerate().any(|(i, &c)| {
        c <= 0x20
          || c >= 0x7f
          || matches!(c, b'#' | b'"' | b'<' | b'>' | b'\\' | b'^' | b'`' | b'{' | b'|' | b'}')
          || (c == b'%' && (i + 2 >= b.len() || cordis_integrity::hex_nibble(b[i + 1]).is_none() || cordis_integrity::hex_nibble(b[i + 2]).is_none()))
      })
    {
      return false;
    }
    if t == "*" {
      return m.eq_ignore_ascii_case("OPTIONS");
    }
    if m.eq_ignore_ascii_case("CONNECT") {
      return !t.contains(['/', '?', '@']) && t.rsplit_once(':').is_some_and(|(h, p)| !h.is_empty() && p.parse::<u16>().is_ok());
    }
    t.starts_with('/')
      || t.split_once("://").is_some_and(|(s, r)| {
        let auth = r.split(['/', '?']).next().unwrap_or("");
        s.as_bytes().first().is_some_and(u8::is_ascii_alphabetic) && s.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.')) && !auth.is_empty() && !auth.contains('@')
      })
  }
  impl_delegators! {
    pub fn method(&self) -> &str => &self.inner.method;
    pub fn url(&self) -> &str => &self.inner.url;
    pub fn path(&self) -> &str => &self.inner.url[..self.inner.path_len];
    pub fn query_param(&self, key: &str) -> Option<&str> => {
      if self.inner.path_len == self.inner.url.len() { return None; }
      let q = self.query();
      let idx = self.inner.query_index.get_or_init(|| {
        let mut m = HashMap::with_capacity(q.len());
        for (i, (k, _)) in q.iter().enumerate() { m.entry(k.clone()).or_insert(i); }
        m
      });
      idx.get(key).and_then(|&i| q.get(i)).map(|(_, v)| v.as_str())
    };
    pub fn query_as[T: DeserializeOwned](&self) -> Res<T> => serde_urlencoded::from_str(if self.inner.path_len == self.inner.url.len() { "" } else { &self.inner.url[self.inner.path_len + 1..] }).map_err(|e| ServerError::bad_request(e.to_string()).with_code("INVALID_QUERY"));
    pub fn remote_addr(&self) -> Option<&str> => self.inner.remote_ip.map(|ip| self.inner.remote_addr.get_or_init(|| ip.to_string()).as_str());
    #[cfg(all(not(target_arch = "wasm32"), feature = "rate-limit"))]
    fn remote_ip(&self) -> Option<std::net::IpAddr> => self.inner.remote_ip;
    pub fn headers(&self) -> &Headers => &self.inner.headers;
    pub fn header(&self, k: &str) -> Option<Cow<'_, str>> => self.inner.headers.get_cow(k);
    pub fn header_first(&self, k: &str) -> Option<&str> => self.inner.headers.get_first(k);
    pub fn accepts['a](&self, offered: &'a [&'a str]) -> Option<&'a str> => http::accept::negotiate_media_type(self.inner.headers.get_cow("accept").as_deref(), offered);
    #[cfg(not(target_arch = "wasm32"))]
    pub fn params(&self) -> &RouteParams => match self.params.as_deref() { Some(p) => p.materialized.get_or_init(|| p.to_route_params(self.path())), None => empty_params_ref() };
    #[cfg(target_arch = "wasm32")]
    pub fn params(&self) -> &RouteParams => empty_params_ref();
    #[cfg(not(target_arch = "wasm32"))]
    pub fn param(&self, k: &str) -> Option<&str> => self.params.as_deref().and_then(|p| p.get(k, self.path()));
    #[cfg(target_arch = "wasm32")]
    pub fn param(&self, _k: &str) -> Option<&str> => None;
    pub fn param_as[T: FromStr](&self, key: &str) -> Res<T> where [T::Err: Display] => self.param(key).ok_or_else(|| ServerError::bad_request(format!("missing route parameter: {key}")).with_code("INVALID_PARAM"))?.parse::<T>().map_err(|e| ServerError::bad_request(format!("invalid route parameter '{key}': {e}")).with_code("INVALID_PARAM"));
    #[cfg(not(target_arch = "wasm32"))]
    pub fn params_as[T: DeserializeOwned](&self) -> Res<T> => {
      let mut ser = url::form_urlencoded::Serializer::new(String::new());
      if let Some(p) = self.params.as_deref() {
        p.for_each_named(self.path(), |k, v| { ser.append_pair(k, v); });
      }
      serde_urlencoded::from_str(&ser.finish()).map_err(|e| ServerError::bad_request(e.to_string()).with_code("INVALID_PARAM"))
    };
    #[cfg(target_arch = "wasm32")]
    pub fn params_as[T: DeserializeOwned](&self) -> Res<T> => serde_urlencoded::from_str("").map_err(|e| ServerError::bad_request(e.to_string()).with_code("INVALID_PARAM"));
    pub fn insert_ext[T: Send + Sync + 'static](&self, value: T) -> Option<Arc<T>> => write(&self.inner.extensions.0).get_or_insert_with(HashMap::new).insert(TypeId::of::<T>(), Arc::new(value)).and_then(|p| p.downcast::<T>().ok());
    pub fn ext[T: Send + Sync + 'static](&self) -> Option<Arc<T>> => read(&self.inner.extensions.0).as_ref().and_then(downcast_arc);
    pub fn remove_ext[T: Send + Sync + 'static](&self) -> Option<Arc<T>> => write(&self.inner.extensions.0).as_mut().and_then(|m| m.remove(&TypeId::of::<T>())).and_then(|v| v.downcast::<T>().ok());
    pub fn has_ext[T: 'static](&self) -> bool => read(&self.inner.extensions.0).as_ref().is_some_and(|m| m.contains_key(&TypeId::of::<T>()));
    pub fn state[T: Send + Sync + 'static](&self) -> Option<Arc<T>> => self.inner.app_state.get().and_then(|m| downcast_arc(m));
    pub fn has_state[T: 'static](&self) -> bool => self.inner.app_state.get().is_some_and(|m| m.contains_key(&TypeId::of::<T>()));
    #[cfg(not(target_arch = "wasm32"))]
    fn attach_app_state(&self, state: Arc<AppStateMap>) => { let _ = self.inner.app_state.set(state); };
    #[cfg(not(target_arch = "wasm32"))]
    fn with_params_arc(&self, params: Arc<MatchedParams>) -> Self => Self { inner: Arc::clone(&self.inner), params: Some(params) };
    #[cfg(not(target_arch = "wasm32"))]
    fn set_body_limit(&self, lim: BodyLimit) => { self.inner.body_limit.store(Self::limit_to_usize(lim), Ordering::Release); };
    pub fn cookie(&self, name: &str) -> Option<&str> => self.cookies().get(name).map(String::as_str);
    fn effective_body_limit(&self) -> Option<usize> => { let n = self.inner.body_limit.load(Ordering::Acquire); (n > 0).then_some(n) };
    fn take_body(&self) -> IncomingBody => std::mem::replace(&mut *lock(&self.inner.body), IncomingBody::Consumed);
  }
  pub fn query(&self) -> &[(String, String)] {
    if self.inner.path_len == self.inner.url.len() {
      return &[];
    }
    self.inner.query.get_or_init(|| url::form_urlencoded::parse(&self.inner.url.as_bytes()[self.inner.path_len + 1..]).into_owned().collect())
  }
  pub fn cookies(&self) -> &HashMap<String, String> {
    self.inner.cookies.get_or_init(|| {
      let mut m = HashMap::new();
      for v in self.inner.headers.get_all_iter("cookie") {
        http::cookie::parse_cookie_header_into(v, &mut m);
      }
      m
    })
  }
  fn inner_to_bytes(b: InnerBytes) -> Bytes {
    #[cfg(not(target_arch = "wasm32"))]
    {
      Bytes::from_owner(b)
    }
    #[cfg(target_arch = "wasm32")]
    {
      b
    }
  }
  pub async fn stream(&self) -> Res<BoxByteStream> {
    let lim = self.effective_body_limit();
    match self.take_body() {
      IncomingBody::Empty => Ok(Box::pin(stream::empty())),
      IncomingBody::Buffered(b) if lim.is_some_and(|m| b.len() > m) => Err(payload_too_large()),
      IncomingBody::Buffered(b) => Ok(Box::pin(stream::once(std::future::ready(Ok(Self::inner_to_bytes(b)))))),
      #[cfg(not(target_arch = "wasm32"))]
      IncomingBody::NativeStream(s) => {
        let Some(max) = lim else { return Ok(Box::pin(s.map(|item| item.map(Bytes::from_owner)))) };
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
  pub async fn body_bytes(&self) -> Res<Bytes> {
    let lim = self.effective_body_limit();
    match self.take_body() {
      IncomingBody::Empty => Ok(Bytes::new()),
      IncomingBody::Buffered(b) if lim.is_some_and(|m| b.len() > m) => Err(payload_too_large()),
      IncomingBody::Buffered(b) => Ok(Self::inner_to_bytes(b)),
      #[cfg(not(target_arch = "wasm32"))]
      IncomingBody::NativeStream(mut s) => {
        let mut acc = NativeChunkAcc::default();
        while let Some(c) = s.next().await {
          acc.push(c?);
          if lim.is_some_and(|max| acc.total > max) {
            return Err(payload_too_large());
          }
        }
        Ok(acc.finish().map_or_else(Bytes::new, Bytes::from_owner))
      }
      IncomingBody::Consumed => Err(ServerError::internal("request body already consumed")),
    }
  }
  fn check_form_content_type(&self) -> Res<()> {
    let bad =
      self.inner.headers.get_first("content-type").and_then(|ct| ct.split(';').next()).map(str::trim).is_some_and(|m| !m.is_empty() && !m.eq_ignore_ascii_case("application/x-www-form-urlencoded"));
    if bad { Err(ServerError::unsupported_media_type("Unsupported Media Type")) } else { Ok(()) }
  }
  impl_async_delegators! {
    pub fn bytes(&self) -> Res<Vec<u8>> => Ok(Vec::from(self.body_bytes().await?));
    pub fn text(&self) -> Res<String> => std::str::from_utf8(&self.body_bytes().await?).map(str::to_owned).map_err(|e| ServerError::bad_request(format!("invalid UTF-8: {e}")));
    pub fn json[T: DeserializeOwned](&self) -> Res<T> => serde_json::from_slice(&self.body_bytes().await?).map_err(|e| ServerError::bad_request(e.to_string()).with_code("INVALID_JSON"));
    pub fn form(&self) -> Res<Vec<(String, String)>> => { self.check_form_content_type()?; Ok(url::form_urlencoded::parse(&self.body_bytes().await?).into_owned().collect()) };
    pub fn form_as[T: DeserializeOwned](&self) -> Res<T> => { self.check_form_content_type()?; serde_urlencoded::from_bytes(&self.body_bytes().await?).map_err(|e| ServerError::bad_request(e.to_string()).with_code("INVALID_FORM")) };
  }
  pub async fn postcard<T: DeserializeOwned>(&self) -> Res<T> {
    let bytes = self.body_bytes().await?;
    decode_postcard_with_limits(&bytes, self.effective_body_limit().unwrap_or(usize::MAX), DEFAULT_MAX_POSTCARD_DEPTH).map_err(|e| match e {
      PostcardDecodeError::PayloadTooLarge { .. } => payload_too_large(),
      other => ServerError::bad_request(other.to_string()).with_code("INVALID_POSTCARD"),
    })
  }
}

fn sanitize_status_text(raw: String) -> Option<String> {
  let val = match cordis_http::sanitize_header_value(&raw) {
    Cow::Borrowed(_) => raw,
    Cow::Owned(s) => s,
  };
  (!val.is_empty()).then_some(val)
}

#[cfg(not(target_arch = "wasm32"))]
enum NativeBody {
  Bytes(NativeBytes),
  Stream(BoxNativeByteStream),
}
#[cfg(not(target_arch = "wasm32"))]
impl NativeBody {
  fn into_finalized(self, content_length: Option<u64>) -> FinalizedBody {
    match self {
      Self::Bytes(b) => FinalizedBody::from_bytes(Bytes::from_owner(b)),
      Self::Stream(s) => FinalizedBody::Stream { stream: Mutex::new(Box::pin(s.map(|r| r.map(Bytes::from_owner)))), content_length },
    }
  }
}

struct ResponseInner {
  data: HttpResponseData,
  finalized: bool,
  #[cfg(not(target_arch = "wasm32"))]
  native: Option<NativeBody>,
}
impl ResponseInner {
  fn set_vec(&mut self, b: Vec<u8>) {
    #[cfg(not(target_arch = "wasm32"))]
    {
      self.data.body = FinalizedBody::Empty;
      self.native = (!b.is_empty()).then(|| NativeBody::Bytes(NativeBytes::from(b)));
    }
    #[cfg(target_arch = "wasm32")]
    {
      self.data.body = FinalizedBody::from_bytes(Bytes::from(b));
    }
    self.finalized = true;
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn set_native(&mut self, nb: Option<NativeBody>) {
    self.data.body = FinalizedBody::Empty;
    self.native = nb;
    self.finalized = true;
  }
}

#[derive(Clone)]
pub struct Response {
  inner: Arc<Mutex<ResponseInner>>,
}
impl Default for Response {
  fn default() -> Self {
    Self::new()
  }
}
impl Response {
  impl_delegators! {
    pub fn new() -> Self => Self { inner: Arc::new(Mutex::new(ResponseInner { data: HttpResponseData::new(200, Bytes::new()), finalized: false, #[cfg(not(target_arch = "wasm32"))] native: None })) };
    pub fn status(&self, s: u16) -> &Self => { lock(&self.inner).data.set_status(s); self };
    pub fn status_code(&self) -> u16 => lock(&self.inner).data.status;
    pub fn status_text(&self) -> String => { let g = lock(&self.inner); g.data.status_text.as_deref().unwrap_or_else(|| crate::protocol::default_status_message(g.data.status)).to_owned() };
    /// Sets a custom HTTP reason phrase (sanitized to strip CR/LF and control bytes).
    pub fn set_status_text(&self, text: impl Into<String>) -> &Self => { lock(&self.inner).data.status_text = sanitize_status_text(text.into()); self };
    pub fn header(&self, name: impl AsRef<str>) -> Option<String> => lock(&self.inner).data.headers.get(name.as_ref());
    pub fn has_header(&self, name: impl AsRef<str>) -> bool => lock(&self.inner).data.headers.has(name.as_ref());
    pub fn remove_header(&self, name: impl AsRef<str>) -> &Self => { lock(&self.inner).data.headers.delete(name.as_ref()); self };
    pub fn set_header(&self, n: impl AsRef<str>, v: impl Into<String>) -> &Self => { lock(&self.inner).data.headers.set(n, v); self };
    pub fn append_header(&self, n: impl AsRef<str>, v: impl Into<String>) -> &Self => { lock(&self.inner).data.headers.append(n, v); self };
    pub fn with_headers(&self, f: impl FnOnce(&mut Headers)) -> &Self => { f(&mut lock(&self.inner).data.headers); self };
    fn with_data(&self, f: impl FnOnce(&mut HttpResponseData, &mut bool)) -> &Self => {
      let mut g = lock(&self.inner);
      #[cfg(not(target_arch = "wasm32"))]
      { g.native = None; }
      let ResponseInner { data, finalized, .. } = &mut *g;
      f(data, finalized);
      self
    };
    pub fn is_finalized(&self) -> bool => lock(&self.inner).finalized;
    fn finish(&self, body: FinalizedBody) -> &Self => self.with_data(|d, fin| (d.body, *fin) = (body, true));
    fn finish_with_ct(&self, ct: &str, overwrite_ct: bool, b: Vec<u8>) -> &Self => {
      let mut g = lock(&self.inner);
      if overwrite_ct || !g.data.headers.has("content-type") { g.data.headers.set_str("content-type", ct); }
      g.set_vec(b);
      self
    };
    fn finish_empty(&self, status: u16, f: impl FnOnce(&mut Headers)) -> &Self => self.with_data(|d, fin| { d.set_status(status); f(&mut d.headers); (d.body, *fin) = (FinalizedBody::Empty, true); });
    pub fn bytes(&self, d: impl Into<Bytes>) -> &Self => self.finish(FinalizedBody::from_bytes(d.into()));
    #[cfg(not(target_arch = "wasm32"))]
    pub fn native_bytes(&self, d: impl Into<NativeBytes>) -> &Self => { let d = d.into(); lock(&self.inner).set_native((!d.is_empty()).then_some(NativeBody::Bytes(d))); self };
    #[cfg(not(target_arch = "wasm32"))]
    pub fn native_stream(&self, s: BoxNativeByteStream) -> &Self => { lock(&self.inner).set_native(Some(NativeBody::Stream(s))); self };
    pub fn text(&self, text: impl Into<String>) -> &Self => self.finish_with_ct("text/plain; charset=utf-8", false, text.into().into_bytes());
    pub fn html(&self, html: impl Into<String>) -> &Self => self.finish_with_ct("text/html; charset=utf-8", false, html.into().into_bytes());
    pub fn json[T: Serialize](&self, v: &T) -> Res<&Self> => {
      #[cfg(not(target_arch = "wasm32"))]
      {
        let mut w = NativeBytesWriter::default();
        serde_json::to_writer(&mut w, v).map_err(|e| ServerError::internal(e.to_string()))?;
        let mut g = lock(&self.inner);
        g.data.headers.set_str("content-type", "application/json");
        let b = w.0.freeze();
        g.set_native((!b.is_empty()).then_some(NativeBody::Bytes(b)));
        Ok(self)
      }
      #[cfg(target_arch = "wasm32")]
      Ok(self.finish_with_ct("application/json", true, serde_json::to_vec(v).map_err(|e| ServerError::internal(e.to_string()))?))
    };
    pub fn postcard[T: Serialize](&self, value: &T) -> Res<&Self> => Ok(self.finish_with_ct(crate::protocol::POSTCARD_CONTENT_TYPE, true, postcard::to_allocvec(value)?));
    /// Appends a formatted `Set-Cookie` header using `http::cookie::format_set_cookie`.
    pub fn set_cookie(&self, name: &str, value: &str, options: &http::cookie::CookieOptions) -> Res<&Self> => Ok(self.append_header("set-cookie", http::cookie::format_set_cookie(name, value, options)?));
    /// Appends a `Set-Cookie` header expiring `name` (`Max-Age=0`) while preserving scope attributes from `options`.
    pub fn clear_cookie(&self, name: &str, options: &http::cookie::CookieOptions) -> Res<&Self> => Ok(self.append_header("set-cookie", http::cookie::format_set_cookie(name, "", &http::cookie::CookieOptions { max_age: Some(0), ..options.clone() })?));
    /// Sends a `204 No Content` response, clearing `content-type` and `content-length` and finalizing an empty body.
    pub fn no_content(&self) -> &Self => self.finish_empty(204, |h| { h.delete("content-type"); h.delete("content-length"); });
    pub fn redirect(&self, location: impl AsRef<str>) -> Res<&Self> => self.redirect_with_status(303, location);
    pub fn redirect_temporary(&self, location: impl AsRef<str>) -> Res<&Self> => self.redirect_with_status(307, location);
    pub fn redirect_permanent(&self, location: impl AsRef<str>) -> Res<&Self> => self.redirect_with_status(308, location);
    pub fn stream(&self, s: BoxByteStream) -> &Self => self.finish(FinalizedBody::Stream { stream: Mutex::new(s), content_length: None });
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn reset_for_error(&self) {
    const KEEP: &[&str] = &[
      "access-control-allow-origin", "access-control-allow-credentials", "access-control-expose-headers", "access-control-allow-methods", "access-control-allow-headers", "access-control-max-age",
      "vary",
    ];
    self.with_data(|d, fin| {
      *fin = false;
      (d.status, d.status_text, d.body) = (200, None, FinalizedBody::Empty);
      d.headers.retain_keys(|k| KEEP.contains(&k));
    });
  }
  pub fn redirect_with_status(&self, status: u16, location: impl AsRef<str>) -> Res<&Self> {
    let loc = location.as_ref();
    if !(300..=399).contains(&status) {
      return Err(ServerError::internal("invalid redirect status"));
    }
    if loc.is_empty() || loc.bytes().any(|b| b < 0x20 || b == 0x7f) {
      return Err(ServerError::internal("invalid redirect location"));
    }
    Ok(self.finish_empty(status, |h| h.set_str("location", loc)))
  }
  #[cfg(feature = "ssr")]
  fn apply_ssr_options_inner(d: &mut HttpResponseData, opts: &cordis_ssr::RenderOptions) {
    if let Some(status) = opts.response.status() {
      d.set_status(status);
    }
    let headers = std::cell::RefCell::new(&mut d.headers);
    opts.response.apply_headers(|k, v| headers.borrow_mut().set(k, v), |k, v| headers.borrow_mut().append(k, v));
    opts.response.seal();
    if let Some(nonce) = opts.nonce.as_deref().filter(|n| !n.is_empty() && n.bytes().all(|b| !b.is_ascii_control() && !b.is_ascii_whitespace() && b != b'\'' && b != b';'))
      && !d.headers.has("content-security-policy")
    {
      d.headers.set("content-security-policy", format!("script-src 'nonce-{nonce}'"));
    }
    for (k, v) in [("content-type", "text/html; charset=utf-8"), ("x-content-type-options", "nosniff"), ("cache-control", "no-store")] {
      if !d.headers.has(k) {
        d.headers.set_str(k, v);
      }
    }
  }
  #[cfg(feature = "ssr")]
  pub fn set_html_with_options(&self, html: impl Into<String>, opts: &cordis_ssr::RenderOptions) -> &Self {
    let mut g = lock(&self.inner);
    Self::apply_ssr_options_inner(&mut g.data, opts);
    g.set_vec(html.into().into_bytes());
    self
  }
  #[cfg(feature = "ssr")]
  pub fn set_html_stream_with_options(&self, html: cordis_ssr::Html, mut opts: cordis_ssr::RenderOptions) -> &Self {
    #[cfg(not(target_arch = "wasm32"))]
    if opts.nonce.is_none() && opts.nonce_policy == cordis_ssr::NoncePolicy::PerRequest {
      match cordis_ssr::try_generate_csp_nonce() {
        Ok(nonce) => opts.nonce = Some(nonce),
        Err(e) => {
          opts.response.seal();
          return self.with_data(|d, fin| {
            d.set_status(500);
            d.headers.set_str("content-type", "text/plain; charset=utf-8");
            (d.body, *fin) = (FinalizedBody::from_bytes(Bytes::from(format!("SSR nonce generation failed: {e}"))), true);
          });
        }
      }
    }
    #[cfg(target_arch = "wasm32")]
    let _ = &mut opts;
    self.with_data(|d, fin| {
      Self::apply_ssr_options_inner(d, &opts);
      let s = cordis_ssr::into_box_byte_stream(html, opts, |e| ServerError::internal(e.to_string()));
      (d.body, *fin) = (FinalizedBody::Stream { stream: Mutex::new(s), content_length: None }, true);
    })
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn apply_data(&self, d: HttpResponseData) {
    self.with_data(|dst, fin| {
      dst.set_status(d.status);
      if d.status_text.is_some() {
        dst.status_text = d.status_text;
      }
      dst.headers.extend_from(d.headers);
      (dst.body, *fin) = (d.body, true);
    });
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn finalize_native(&self) -> (HttpResponseData, Option<NativeBody>) {
    let mut g = lock(&self.inner);
    g.finalized = true;
    let st = g.data.status;
    (std::mem::replace(&mut g.data, HttpResponseData::new(st, Bytes::new())), g.native.take())
  }
  pub fn finalize(&self) -> HttpResponseData {
    #[cfg(not(target_arch = "wasm32"))]
    {
      let (mut data, native) = self.finalize_native();
      if let Some(nb) = native {
        data.body = nb.into_finalized(None);
      }
      data
    }
    #[cfg(target_arch = "wasm32")]
    {
      let mut g = lock(&self.inner);
      g.finalized = true;
      let st = g.data.status;
      std::mem::replace(&mut g.data, HttpResponseData::new(st, Bytes::new()))
    }
  }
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
impl_from!(&str => RoutePath : |s| Self::new(s); String => RoutePath : |s| Self::new(s));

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
mod native_rt {
  #[cfg(feature = "compression")]
  use super::{BoxNativeByteStream, NativeBytes, ServerError};
  use super::{INLINE_PARAMS, MatchedParams, ParamVal, RoutePath, http, protocol};
  use std::borrow::Cow;
  use std::collections::{BTreeMap, BTreeSet, HashMap};
  use std::sync::{Arc, OnceLock};

  const M_GET: u16 = 1 << 0;
  const M_HEAD: u16 = 1 << 1;
  const M_ALL: u16 = 1 << 9;
  const M_CUSTOM: u16 = 1 << 10;

  fn next_seg(s: &str) -> Option<(&str, &str)> {
    let s = s.trim_start_matches('/');
    (!s.is_empty()).then(|| s.split_once('/').map_or((s, ""), |(h, r)| (h, r.trim_start_matches('/'))))
  }
  fn path_segs(raw: &str) -> Vec<&str> {
    raw.trim().trim_matches('/').split('/').filter(|s| !s.is_empty()).collect()
  }
  fn normalize_trimmed(t: &str) -> Cow<'_, str> {
    if t.contains("//") { Cow::Owned(path_segs(t).join("/")) } else { Cow::Borrowed(t) }
  }
  fn normalize_rel_path(path: &str) -> Cow<'_, str> {
    normalize_trimmed(path.trim().trim_matches('/'))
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
      "post" => 1 << 2,
      "put" => 1 << 3,
      "patch" => 1 << 4,
      "delete" => 1 << 5,
      "options" => 1 << 6,
      "trace" => 1 << 7,
      "connect" => 1 << 8,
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
  fn method_matches(em: u16, entry_m: &str, rm: u16, req_m: &str) -> bool {
    (em & rm) != 0 && (em != M_CUSTOM || entry_m == req_m)
  }
  fn format_allow_header_from_mask(mut mask: u16) -> String {
    const ALLOW_METHODS: [(&str, u16); 9] =
      [("CONNECT", 1 << 8), ("DELETE", 1 << 5), ("GET", 1 << 0), ("HEAD", 1 << 1), ("OPTIONS", 1 << 6), ("PATCH", 1 << 4), ("POST", 1 << 2), ("PUT", 1 << 3), ("TRACE", 1 << 7)];
    if (mask & M_GET) != 0 {
      mask |= M_HEAD;
    }
    ALLOW_METHODS.into_iter().filter_map(|(name, bit)| ((mask & bit) != 0).then_some(name)).collect::<Vec<_>>().join(", ")
  }
  fn cow_to_param_val(full_path: &str, s: Cow<'_, str>) -> ParamVal {
    match s {
      Cow::Borrowed("") => ParamVal::Empty,
      Cow::Borrowed(sub) => {
        let base = full_path.as_ptr() as usize;
        let ptr = sub.as_ptr() as usize;
        let end = ptr.saturating_add(sub.len());
        if ptr >= base
          && end <= base.saturating_add(full_path.len())
          && let (Ok(st), Ok(en)) = (u32::try_from(ptr - base), u32::try_from(end - base))
        {
          return ParamVal::Slice(st, en);
        }
        ParamVal::Owned(sub.to_owned())
      }
      Cow::Owned(owned) => ParamVal::Owned(owned),
    }
  }
  fn build_route_params(full_path: &str, pnames: &Arc<[Arc<str>]>, wname: Option<&Arc<str>>, vals: &[&str], wc: Option<Cow<'_, str>>) -> Option<Arc<MatchedParams>> {
    let wc = wc.map(|w| cow_to_param_val(full_path, w));
    if pnames.is_empty() && wname.is_none() {
      return wc.map(|w| {
        Arc::new(MatchedParams { names: Arc::clone(pnames), wildcard_name: None, inline: Default::default(), inline_len: 0, overflow: Vec::new(), wildcard: Some(w), materialized: OnceLock::new() })
      });
    }
    let mut inline: [ParamVal; INLINE_PARAMS] = Default::default();
    let mut inline_len = 0u8;
    let mut overflow = Vec::new();
    for &v in vals.iter().take(pnames.len()) {
      let pv = cow_to_param_val(full_path, http::decode_percent_lenient(v));
      if (inline_len as usize) < INLINE_PARAMS {
        inline[inline_len as usize] = pv;
        inline_len += 1;
      } else {
        overflow.push(pv);
      }
    }
    Some(Arc::new(MatchedParams { names: Arc::clone(pnames), wildcard_name: wname.cloned(), inline, inline_len, overflow, wildcard: wc, materialized: OnceLock::new() }))
  }

  #[derive(Clone)]
  struct CompiledRoute<E> {
    id: u64,
    method_mask: u16,
    method: String,
    params: Arc<[Arc<str>]>,
    wildcard: Option<Arc<str>>,
    entry: E,
  }
  #[derive(Clone, Default)]
  struct MaskCounts {
    mask: u16,
    counts: [u32; 11],
  }
  impl MaskCounts {
    fn add(&mut self, bit: u16) {
      let i = bit.trailing_zeros() as usize;
      if let Some(c) = self.counts.get_mut(i) {
        *c += 1;
        self.mask |= bit;
      }
    }
    fn sub(&mut self, bit: u16) {
      let i = bit.trailing_zeros() as usize;
      if let Some(c) = self.counts.get_mut(i) {
        *c = c.saturating_sub(1);
        if *c == 0 {
          self.mask &= !bit;
        }
      }
    }
  }
  #[derive(Clone)]
  struct ExactPathEntry<E> {
    bits: MaskCounts,
    routes: BTreeMap<u64, CompiledRoute<E>>,
  }
  #[derive(Clone)]
  struct DynamicRadixNode<E> {
    bits: MaskCounts,
    stat: HashMap<String, DynamicRadixNode<E>>,
    param: Option<Box<DynamicRadixNode<E>>>,
    wc: BTreeMap<u64, CompiledRoute<E>>,
    ids: BTreeMap<u64, CompiledRoute<E>>,
  }
  impl<E> Default for DynamicRadixNode<E> {
    fn default() -> Self {
      Self { bits: MaskCounts::default(), stat: HashMap::new(), param: None, wc: BTreeMap::new(), ids: BTreeMap::new() }
    }
  }
  impl<E: Clone> DynamicRadixNode<E> {
    fn is_empty(&self) -> bool {
      self.ids.is_empty() && self.wc.is_empty() && self.param.is_none() && self.stat.is_empty()
    }
    fn insert(&mut self, segs: &[&str], route: CompiledRoute<E>) {
      self.bits.add(route.method_mask);
      match segs.split_first() {
        None => {
          self.ids.insert(route.id, route);
        }
        Some((&h, _)) if h.starts_with('*') => {
          self.wc.insert(route.id, route);
        }
        Some((&h, rest)) if h.starts_with(':') => self.param.get_or_insert_with(Box::default).insert(rest, route),
        Some((&h, rest)) => self.stat.entry(h.to_owned()).or_default().insert(rest, route),
      }
    }
    fn remove(&mut self, segs: &[&str], id: u64) -> Option<u16> {
      let removed = match segs.split_first() {
        None => self.ids.remove(&id).map(|r| r.method_mask),
        Some((&h, _)) if h.starts_with('*') => self.wc.remove(&id).map(|r| r.method_mask),
        Some((&h, rest)) if h.starts_with(':') => {
          let r = self.param.as_mut().and_then(|p| p.remove(rest, id));
          if r.is_some() && self.param.as_ref().is_some_and(|p| p.is_empty()) {
            self.param = None;
          }
          r
        }
        Some((&h, rest)) => {
          let r = self.stat.get_mut(h).and_then(|c| c.remove(rest, id));
          if r.is_some() && self.stat.get(h).is_some_and(|c| c.is_empty()) {
            self.stat.remove(h);
          }
          r
        }
      };
      if let Some(bit) = removed {
        self.bits.sub(bit);
      }
      removed
    }
    fn visit<'a>(&self, path: &'a str, mask: u16, cap: &mut ParamBuf<'a>, on_route: &mut impl FnMut(&CompiledRoute<E>, &[&'a str], Option<&'a str>)) {
      if (self.bits.mask & mask) == 0 {
        return;
      }
      let Some((h, rest)) = next_seg(path) else {
        let slice = cap.as_slice();
        for r in self.ids.values() {
          on_route(r, slice, None);
        }
        for r in self.wc.values() {
          on_route(r, slice, Some(""));
        }
        return;
      };
      if let Some(c) = self.stat.get(h) {
        c.visit(rest, mask, cap, on_route);
      }
      if let Some(ref c) = self.param {
        cap.push(h);
        c.visit(rest, mask, cap, on_route);
        cap.pop();
      }
      if !self.wc.is_empty() {
        let slice = cap.as_slice();
        for r in self.wc.values() {
          on_route(r, slice, Some(path));
        }
      }
    }
  }

  struct ParamBuf<'a> {
    inline: [&'a str; 8],
    len: usize,
    overflow: Vec<&'a str>,
  }
  impl<'a> ParamBuf<'a> {
    fn new() -> Self {
      Self { inline: [""; 8], len: 0, overflow: Vec::new() }
    }
    fn clear(&mut self) {
      self.len = 0;
      self.overflow.clear();
    }
    fn push(&mut self, s: &'a str) {
      if self.overflow.is_empty() && self.len < self.inline.len() {
        self.inline[self.len] = s;
        self.len += 1;
      } else {
        if self.overflow.is_empty() {
          self.overflow.reserve(self.len + 4);
          self.overflow.extend_from_slice(&self.inline[..self.len]);
        }
        self.overflow.push(s);
      }
    }
    fn pop(&mut self) {
      if !self.overflow.is_empty() {
        self.overflow.pop();
        if self.overflow.len() <= self.inline.len() {
          self.len = self.overflow.len();
          self.inline[..self.len].copy_from_slice(&self.overflow);
          self.overflow.clear();
        }
      } else {
        self.len = self.len.saturating_sub(1);
      }
    }
    fn as_slice(&self) -> &[&'a str] {
      if self.overflow.is_empty() { &self.inline[..self.len] } else { &self.overflow }
    }
  }

  #[derive(Clone)]
  enum RouteLocation {
    Exact(String),
    Dynamic(String),
  }
  pub enum RouteLookup<E> {
    Single(E, Option<Arc<MatchedParams>>),
    Matched(Vec<(u64, E, Option<Arc<MatchedParams>>)>),
    MethodNotAllowed(String),
    OtherMethods(Vec<(u64, E, Option<Arc<MatchedParams>>)>),
    NotFound,
  }
  #[derive(Clone)]
  pub struct RouteTable<E> {
    exact: HashMap<String, ExactPathEntry<E>>,
    dynamic_root: DynamicRadixNode<E>,
    dynamic_count: usize,
    index: HashMap<u64, RouteLocation>,
    descriptors: BTreeMap<u64, Arc<protocol::RouteDescriptor>>,
  }
  impl<E> Default for RouteTable<E> {
    fn default() -> Self {
      Self { exact: HashMap::new(), dynamic_root: DynamicRadixNode::default(), dynamic_count: 0, index: HashMap::new(), descriptors: BTreeMap::new() }
    }
  }
  impl<E: Clone> RouteTable<E> {
    pub fn insert(&mut self, id: u64, method: String, pattern: &str, desc: Arc<protocol::RouteDescriptor>, entry: E) {
      let norm = RoutePath::new(pattern).0;
      let segs = path_segs(&norm);
      let method_mask = method_bit(&method);
      let (mut params, mut wildcard, mut is_dynamic) = (Vec::<Arc<str>>::new(), None::<Arc<str>>, false);
      for &s in &segs {
        if let Some(w) = s.strip_prefix('*') {
          is_dynamic = true;
          wildcard = (!w.is_empty()).then(|| Arc::from(w));
          break;
        }
        if let Some(p) = s.strip_prefix(':') {
          is_dynamic = true;
          params.push(Arc::from(p));
        }
      }
      let compiled = CompiledRoute { id, method_mask, method, params: Arc::from(params), wildcard, entry };
      if is_dynamic {
        self.dynamic_root.insert(&segs, compiled);
        self.dynamic_count += 1;
        self.index.insert(id, RouteLocation::Dynamic(norm));
      } else {
        let key = segs.join("/");
        let slot = if let Some(s) = self.exact.get_mut(&key) { s } else { self.exact.entry(key.clone()).or_insert(ExactPathEntry { bits: MaskCounts::default(), routes: BTreeMap::new() }) };
        slot.bits.add(method_mask);
        slot.routes.insert(id, compiled);
        self.index.insert(id, RouteLocation::Exact(key));
      }
      self.descriptors.insert(id, desc);
    }
    pub fn remove(&mut self, id: u64) -> bool {
      let Some(loc) = self.index.remove(&id) else { return false };
      self.descriptors.remove(&id);
      match loc {
        RouteLocation::Exact(key) => {
          if let Some(slot) = self.exact.get_mut(&key) {
            if let Some(removed) = slot.routes.remove(&id) {
              slot.bits.sub(removed.method_mask);
            }
            if slot.routes.is_empty() {
              self.exact.remove(&key);
            }
          }
        }
        RouteLocation::Dynamic(norm) => {
          if self.dynamic_root.remove(&path_segs(&norm), id).is_some() {
            self.dynamic_count = self.dynamic_count.saturating_sub(1);
          }
        }
      }
      true
    }
    pub fn descriptors(&self) -> Vec<protocol::RouteDescriptor> {
      self.descriptors.values().map(|d| (**d).clone()).collect()
    }
    fn visit_matching<'a>(
      &self, exact_hit: Option<&ExactPathEntry<E>>, paths: (&'a str, &'a str), mask: u16, cap: &mut ParamBuf<'a>, pred: impl Fn(&CompiledRoute<E>) -> bool,
      mut on_hit: impl FnMut(u64, E, Option<Arc<MatchedParams>>),
    ) {
      let (full_path, trimmed) = paths;
      if let Some(ex) = exact_hit
        && (ex.bits.mask & mask) != 0
      {
        for r in ex.routes.values() {
          if pred(r) {
            on_hit(r.id, r.entry.clone(), None);
          }
        }
      }
      if self.dynamic_count > 0 {
        cap.clear();
        self.dynamic_root.visit(trimmed, mask, cap, &mut |r, cap, wc| {
          if pred(r) {
            on_hit(r.id, r.entry.clone(), build_route_params(full_path, &r.params, r.wildcard.as_ref(), cap, wc.map(decode_wildcard)));
          }
        });
      }
    }
    fn collect_matching<'a>(
      &self, exact_hit: Option<&ExactPathEntry<E>>, paths: (&'a str, &'a str), mask: u16, cap: &mut ParamBuf<'a>, pred: impl Fn(&CompiledRoute<E>) -> bool,
    ) -> Vec<(u64, E, Option<Arc<MatchedParams>>)> {
      let mut out = Vec::new();
      self.visit_matching(exact_hit, paths, mask, cap, pred, |id, e, p| out.push((id, e, p)));
      out
    }
    fn finish_other_methods(&self, other_mask: u16, has_route_check: bool, others: impl FnOnce() -> Vec<(u64, E, Option<Arc<MatchedParams>>)>) -> RouteLookup<E> {
      if other_mask == 0 {
        RouteLookup::NotFound
      } else if !has_route_check && (other_mask & M_CUSTOM) == 0 {
        RouteLookup::MethodNotAllowed(format_allow_header_from_mask(other_mask))
      } else {
        let list = others();
        if list.is_empty() { RouteLookup::NotFound } else { RouteLookup::OtherMethods(list) }
      }
    }
    pub fn lookup(&self, method: &str, path: &str, has_route_check: bool) -> RouteLookup<E> {
      let trimmed = path.trim().trim_matches('/');
      let exact_key = normalize_trimmed(trimmed);
      let req_mask = request_match_mask(method);
      let exact_hit = self.exact.get(exact_key.as_ref());
      if self.dynamic_count == 0 {
        let Some(ex) = exact_hit else { return RouteLookup::NotFound };
        if (ex.bits.mask & req_mask) != 0 {
          let mut it = ex.routes.values().filter(|r| method_matches(r.method_mask, &r.method, req_mask, method));
          if let Some(first) = it.next() {
            return match it.next() {
              None => RouteLookup::Single(first.entry.clone(), None),
              Some(second) => {
                let mut out = Vec::with_capacity(ex.routes.len());
                out.extend([(first.id, first.entry.clone(), None), (second.id, second.entry.clone(), None)]);
                out.extend(it.map(|r| (r.id, r.entry.clone(), None)));
                RouteLookup::Matched(out)
              }
            };
          }
        }
        return self.finish_other_methods(ex.bits.mask & !M_ALL, has_route_check, || {
          ex.routes.values().filter(|r| r.method_mask != M_ALL && !method_matches(r.method_mask, &r.method, req_mask, method)).map(|r| (r.id, r.entry.clone(), None)).collect()
        });
      }
      let mut cap = ParamBuf::new();
      let mut first: Option<(u64, E, Option<Arc<MatchedParams>>)> = None;
      let mut multi: Vec<(u64, E, Option<Arc<MatchedParams>>)> = Vec::new();
      self.visit_matching(
        exact_hit,
        (path, trimmed),
        req_mask,
        &mut cap,
        |r| method_matches(r.method_mask, &r.method, req_mask, method),
        |id, e, p| {
          if !multi.is_empty() {
            multi.push((id, e, p));
          } else if let Some(prev) = first.take() {
            multi.reserve(4);
            multi.push(prev);
            multi.push((id, e, p));
          } else {
            first = Some((id, e, p));
          }
        },
      );
      if !multi.is_empty() {
        if !multi.is_sorted_by_key(|x| x.0) {
          multi.sort_by_key(|x| x.0);
        }
        return RouteLookup::Matched(multi);
      }
      if let Some((_, e, p)) = first {
        return RouteLookup::Single(e, p);
      }
      let mut other_mask = exact_hit.map_or(0, |ex| ex.bits.mask & !M_ALL);
      cap.clear();
      self.dynamic_root.visit(trimmed, !M_ALL, &mut cap, &mut |r, _, _| other_mask |= r.method_mask & !M_ALL);
      self.finish_other_methods(other_mask, has_route_check, || {
        self.collect_matching(exact_hit, (path, trimmed), !M_ALL, &mut cap, |r| r.method_mask != M_ALL && !method_matches(r.method_mask, &r.method, req_mask, method))
      })
    }
  }

  #[derive(Clone, Default)]
  pub(super) struct PrefixIndex {
    by_prefix: HashMap<String, BTreeSet<u64>>,
    entries: HashMap<u64, String>,
  }
  impl PrefixIndex {
    pub(super) fn insert(&mut self, id: u64, prefix: &str) {
      let key = path_segs(&RoutePath::new(prefix).0).join("/");
      if let Some(set) = self.by_prefix.get_mut(&key) {
        set.insert(id);
      } else {
        self.by_prefix.entry(key.clone()).or_default().insert(id);
      }
      self.entries.insert(id, key);
    }
    pub(super) fn remove(&mut self, id: u64) {
      if let Some(key) = self.entries.remove(&id)
        && let Some(ids) = self.by_prefix.get_mut(&key)
      {
        ids.remove(&id);
        if ids.is_empty() {
          self.by_prefix.remove(&key);
        }
      }
    }
    pub(super) fn match_longest_first(&self, path: &str) -> Vec<u64> {
      let norm = normalize_rel_path(path);
      let (mut out, mut cur) = (Vec::new(), norm.as_ref());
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

  pub fn prefix_from_path(raw: impl AsRef<str>) -> String {
    let rp = RoutePath::new(raw);
    if rp.as_str() == "/" { String::new() } else { rp.0 }
  }
  #[cfg(feature = "compression")]
  pub async fn compress_bytes_native_inner<B: AsRef<[u8]> + Send + 'static>(enc: protocol::CompressionEncoding, input: B) -> std::io::Result<NativeBytes> {
    cordis_http::codec::compress_bytes_native_async(enc, input, http::compression::BUFFERED_COMPRESSION_OFFLOAD_THRESHOLD).await
  }
  #[cfg(feature = "compression")]
  pub fn compress_stream_native_inner<B, S>(enc: protocol::CompressionEncoding, inp: S) -> BoxNativeByteStream
  where
    B: AsRef<[u8]> + Default + Send + 'static,
    S: futures_util::Stream<Item = Result<B, ServerError>> + Send + Unpin + 'static,
  {
    cordis_http::codec::compress_stream_native(enc, inp, http::compression::BUFFERED_COMPRESSION_OFFLOAD_THRESHOLD, |e| ServerError::internal(e.to_string()))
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
#[cfg(all(not(target_arch = "wasm32"), any(feature = "compression", feature = "static-files")))]
fn norm_enc(e: &str) -> &str {
  if e.eq_ignore_ascii_case("x-gzip") { "gzip" } else { e }
}
#[cfg(all(not(target_arch = "wasm32"), any(feature = "compression", feature = "static-files")))]
fn parse_encoding_items(header: &str, mut on_item: impl FnMut(&str, f32)) {
  for item in header.split(',') {
    let (k, r) = item.split_once(';').unwrap_or((item, ""));
    let k = k.trim();
    if k.is_empty() {
      continue;
    }
    let q = match r.split(';').find_map(|p| {
      let (pk, pv) = p.trim().split_once('=')?;
      pk.trim().eq_ignore_ascii_case("q").then(|| parse_qvalue(pv.trim()))
    }) {
      Some(Some(v)) => v,
      Some(None) => continue,
      None => 1.0,
    };
    on_item(norm_enc(k), q);
  }
}
#[cfg(all(not(target_arch = "wasm32"), feature = "static-files"))]
fn encoding_q_pair(header: &str, a: &str, b: &str) -> (f32, f32) {
  let (mut qa, mut qb, mut wc) = (None::<f32>, None::<f32>, 0.0f32);
  parse_encoding_items(header, |k, q| {
    if k == "*" {
      wc = wc.max(q);
    } else if k.eq_ignore_ascii_case(a) {
      qa = Some(qa.map_or(q, |m| m.max(q)));
    } else if k.eq_ignore_ascii_case(b) {
      qb = Some(qb.map_or(q, |m| m.max(q)));
    }
  });
  (qa.unwrap_or(wc), qb.unwrap_or(wc))
}

pub mod http {
  #[cfg(not(target_arch = "wasm32"))]
  use super::{BoxByteStream, FinalizedBody};
  use super::{Headers, Res, is_valid_http_token};
  use std::borrow::Cow;

  pub fn decode_percent_lenient(s: &str) -> Cow<'_, str> {
    percent_encoding::percent_decode_str(s).decode_utf8_lossy()
  }
  pub fn format_http_date(s: u64) -> Option<String> {
    (s <= 253_402_300_799).then(|| std::time::UNIX_EPOCH.checked_add(std::time::Duration::from_secs(s)).map(httpdate::fmt_http_date)).flatten()
  }
  fn mtime_to_system_time(mtime_ms: Option<i64>) -> Option<std::time::SystemTime> {
    mtime_ms.filter(|&m| m >= 0).and_then(|m| std::time::UNIX_EPOCH.checked_add(std::time::Duration::from_secs((m / 1000) as u64)))
  }
  pub fn is_fresh(h: &Headers, etag: Option<&str>, mtime_ms: Option<i64>) -> bool {
    fn strip(s: &str) -> &str {
      let t = s.trim();
      t.strip_prefix("W/").unwrap_or(t)
    }
    if let Some(inm) = h.get_cow("if-none-match") {
      let t = inm.trim();
      return t == "*" || etag.is_some_and(|e| t.split(',').any(|x| strip(x) == strip(e)));
    }
    let (Some(ims), Some(res_time)) = (h.get_cow("if-modified-since"), mtime_to_system_time(mtime_ms)) else { return false };
    httpdate::parse_http_date(ims.trim()).is_ok_and(|ims_time| res_time <= ims_time)
  }
  /// Evaluates an `If-Range` precondition per RFC 9110 §13.1.5.
  pub fn if_range_matches(h: &Headers, etag: Option<&str>, mtime_ms: Option<i64>) -> bool {
    let Some(ir) = h.get_cow("if-range") else { return true };
    let val = ir.trim();
    if val.is_empty() || val.starts_with("W/") || val.starts_with("w/") {
      return false;
    }
    if val.starts_with('"') {
      return val.len() >= 2 && val.ends_with('"') && etag.is_some_and(|e| !e.starts_with("W/") && !e.starts_with("w/") && e == val);
    }
    mtime_to_system_time(mtime_ms).is_some_and(|res_time| httpdate::parse_http_date(val).is_ok_and(|ir_time| res_time == ir_time))
  }

  pub mod accept {
    use crate::parse_qvalue;
    #[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
    use crate::{norm_enc, parse_encoding_items};
    use std::borrow::Cow;

    fn split_unquoted(s: &str, delim: u8) -> impl Iterator<Item = &str> {
      let (bytes, mut pos, mut done) = (s.as_bytes(), 0usize, false);
      std::iter::from_fn(move || {
        if done {
          return None;
        }
        let (start, mut in_q, mut esc) = (pos, false, false);
        while pos < bytes.len() {
          match (in_q, esc, bytes[pos]) {
            (true, true, _) => esc = false,
            (true, false, b'\\') => esc = true,
            (true, false, b'"') => in_q = false,
            (false, _, b'"') => in_q = true,
            (false, _, b) if b == delim => {
              let part = &s[start..pos];
              pos += 1;
              return Some(part);
            }
            _ => {}
          }
          pos += 1;
        }
        done = true;
        Some(&s[start..])
      })
    }
    fn unquote_param(v: &str) -> Option<Cow<'_, str>> {
      let Some(rest) = v.strip_prefix('"') else { return super::is_valid_http_token(v).then_some(Cow::Borrowed(v)) };
      if !cordis_http::is_valid_http_field_value(v) {
        return None;
      }
      let (mut buf, mut chars) = (String::new(), rest.char_indices());
      while let Some((i, ch)) = chars.next() {
        match ch {
          '\\' => {
            let (_, esc) = chars.next()?;
            if buf.is_empty() {
              buf.push_str(&rest[..i]);
            }
            buf.push(esc);
          }
          '"' => return chars.next().is_none().then(|| if buf.is_empty() { Cow::Borrowed(&rest[..i]) } else { Cow::Owned(buf) }),
          _ if !buf.is_empty() => buf.push(ch),
          _ => {}
        }
      }
      None
    }
    struct MediaRange<'a> {
      ty: Cow<'a, str>,
      sub: Cow<'a, str>,
      params: Vec<(Cow<'a, str>, Cow<'a, str>)>,
      q: f32,
    }
    const MAX_ACCEPT_RANGES: usize = 64;
    const MAX_MEDIA_PARAMS: usize = 16;

    fn ascii_lower_cow(s: &str) -> Cow<'_, str> {
      if s.bytes().any(|b| b.is_ascii_uppercase()) { Cow::Owned(s.to_ascii_lowercase()) } else { Cow::Borrowed(s) }
    }
    fn params_subset_sorted(need: &[(Cow<'_, str>, Cow<'_, str>)], have: &[(Cow<'_, str>, Cow<'_, str>)]) -> bool {
      let mut j = 0usize;
      for (rk, rv) in need {
        while j < have.len() && have[j].0.as_ref() < rk.as_ref() {
          j += 1;
        }
        if j >= have.len() || have[j].0.as_ref() != rk.as_ref() || have[j].1.as_ref() != rv.as_ref() {
          return false;
        }
        j += 1;
      }
      true
    }
    fn parse_media_type(item: &str, allow_wc: bool) -> Option<MediaRange<'_>> {
      fn check_type_sub(raw: &str, allow_wc: bool) -> Option<(&str, &str)> {
        let (ty, sub) = raw.trim().split_once('/')?;
        if ty.is_empty() || sub.is_empty() || !super::is_valid_http_token(ty) || !super::is_valid_http_token(sub) || (allow_wc && ty == "*" && sub != "*") || (!allow_wc && (ty == "*" || sub == "*")) {
          return None;
        }
        Some((ty, sub))
      }
      if !item.contains(';') {
        let (ty, sub) = check_type_sub(item, allow_wc)?;
        return Some(MediaRange { ty: ascii_lower_cow(ty), sub: ascii_lower_cow(sub), params: Vec::new(), q: 1.0 });
      }
      let mut parts = split_unquoted(item, b';');
      let (ty, sub) = check_type_sub(parts.next()?, allow_wc)?;
      let (mut params, mut q) = (Vec::<(Cow<'_, str>, Cow<'_, str>)>::new(), 1.0f32);
      for part in parts.map(str::trim).filter(|p| !p.is_empty()) {
        let (pk, pv) = part.split_once('=')?;
        let (pk, pv) = (pk.trim(), pv.trim());
        if pk.is_empty() || pv.is_empty() || !super::is_valid_http_token(pk) {
          return None;
        }
        if allow_wc && pk.eq_ignore_ascii_case("q") {
          q = parse_qvalue(pv)?;
          break;
        }
        let (key, val) = (ascii_lower_cow(pk), unquote_param(pv)?);
        if let Some((_, existing)) = params.iter_mut().find(|(k, _)| k.as_ref() == key.as_ref()) {
          *existing = val;
        } else if params.len() < MAX_MEDIA_PARAMS {
          params.push((key, val));
        } else {
          return None;
        }
      }
      params.sort_unstable_by(|a, b| a.0.as_ref().cmp(b.0.as_ref()));
      Some(MediaRange { ty: ascii_lower_cow(ty), sub: ascii_lower_cow(sub), params, q })
    }
    fn consider_range(r: &MediaRange<'_>, c: &MediaRange<'_>, base: u8, matched: &mut Option<((u8, usize), f32)>) {
      if matched.is_some_and(|((ms, _), _)| ms > base) || (!r.params.is_empty() && !params_subset_sorted(&r.params, &c.params)) {
        return;
      }
      let spec = (base, r.params.len());
      if matched.is_none_or(|(ms, mq)| spec > ms || (spec == ms && r.q > mq)) {
        *matched = Some((spec, r.q));
      }
    }
    pub fn negotiate_media_type<'a>(header: Option<&str>, offered: &'a [&'a str]) -> Option<&'a str> {
      let first = *offered.first()?;
      let Some(raw) = header else { return Some(first) };
      let (mut saw_non_empty, mut ranges) = (false, Vec::new());
      for t in split_unquoted(raw, b',').map(str::trim).filter(|t| !t.is_empty()) {
        saw_non_empty = true;
        if ranges.len() < MAX_ACCEPT_RANGES
          && let Some(r) = parse_media_type(t, true)
        {
          ranges.push(r);
        }
      }
      if !saw_non_empty {
        return Some(first);
      }
      if ranges.is_empty() {
        return None;
      }
      let indexed = (ranges.len() > 8).then(|| {
        let (mut exact, mut type_wc, mut any_wc) = (std::collections::HashMap::<(&str, &str), Vec<usize>>::new(), std::collections::HashMap::<&str, Vec<usize>>::new(), Vec::new());
        for (idx, r) in ranges.iter().enumerate() {
          match (r.ty.as_ref(), r.sub.as_ref()) {
            ("*", "*") => any_wc.push(idx),
            (ty, "*") => type_wc.entry(ty).or_default().push(idx),
            (ty, sub) => exact.entry((ty, sub)).or_default().push(idx),
          }
        }
        (exact, type_wc, any_wc)
      });
      let mut best: Option<(&'a str, f32, (u8, usize))> = None;
      for &cand in offered {
        let Some(c) = parse_media_type(cand, false) else { continue };
        let mut matched: Option<((u8, usize), f32)> = None;
        if let Some((exact, type_wc, any_wc)) = &indexed {
          for (base, bucket) in
            [(2u8, exact.get(&(c.ty.as_ref(), c.sub.as_ref())).map(Vec::as_slice)), (1u8, type_wc.get(c.ty.as_ref()).map(Vec::as_slice)), (0u8, (!any_wc.is_empty()).then_some(any_wc.as_slice()))]
          {
            if matched.is_some_and(|((ms, _), _)| ms > base) {
              break;
            }
            for &idx in bucket.into_iter().flatten() {
              consider_range(&ranges[idx], &c, base, &mut matched);
            }
          }
        } else {
          for r in &ranges {
            let base = if r.ty == "*" {
              0u8
            } else if r.ty.as_ref() != c.ty.as_ref() {
              continue;
            } else if r.sub == "*" {
              1u8
            } else if r.sub.as_ref() == c.sub.as_ref() {
              2u8
            } else {
              continue;
            };
            consider_range(r, &c, base, &mut matched);
          }
        }
        if let Some((spec, q)) = matched
          && q > 0.0
          && best.is_none_or(|(_, bq, bs)| q > bq || (q == bq && spec > bs))
        {
          best = Some((cand, q, spec));
        }
      }
      best.map(|(cand, _, _)| cand)
    }
    #[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
    pub(super) fn negotiate_encodings<'a>(header: Option<&str>, encodings: &'a [&'a str]) -> Option<&'a str> {
      let raw = header.filter(|_| !encodings.is_empty())?;
      let (mut stack, mut heap) = ([None::<f32>; 8], Vec::new());
      let matched: &mut [Option<f32>] = if encodings.len() <= stack.len() {
        &mut stack[..encodings.len()]
      } else {
        heap.resize(encodings.len(), None);
        &mut heap
      };
      let mut wc = 0.0f32;
      parse_encoding_items(raw, |k, q| {
        if k == "*" {
          wc = wc.max(q);
        } else {
          for (i, &c) in encodings.iter().enumerate() {
            if k.eq_ignore_ascii_case(norm_enc(c)) {
              matched[i] = Some(matched[i].map_or(q, |m| m.max(q)));
            }
          }
        }
      });
      encodings
        .iter()
        .copied()
        .zip(matched.iter().copied())
        .filter_map(|(c, m)| {
          let q = m.unwrap_or(wc);
          (q > 0.0).then_some((c, q))
        })
        .reduce(|a, b| if b.1 > a.1 { b } else { a })
        .map(|x| x.0)
    }
  }

  pub mod cookie {
    use super::Res;
    use serde::{Deserialize, Serialize};
    use std::collections::HashMap;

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
      impl_delegators! {
        pub fn new() -> Self => Self::default();
        pub fn with_path(mut self, p: impl Into<String>) -> Self => { self.path = Some(p.into()); self };
        pub fn with_domain(mut self, d: impl Into<String>) -> Self => { self.domain = Some(d.into()); self };
        pub fn with_max_age(mut self, secs: i64) -> Self => { self.max_age = Some(secs); self };
        pub fn with_http_only(mut self, http_only: bool) -> Self => { self.http_only = http_only; self };
        pub fn with_secure(mut self, secure: bool) -> Self => { self.secure = secure; self };
        pub fn with_same_site(mut self, ss: SameSite) -> Self => { self.same_site = Some(ss); self };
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
      use std::fmt::Write as _;
      let inner = value.strip_prefix('"').and_then(|s| s.strip_suffix('"')).unwrap_or(value);
      let ok_v = inner.bytes().all(|b| matches!(b, 0x21 | 0x23..=0x2B | 0x2D..=0x3A | 0x3C..=0x5B | 0x5D..=0x7E));
      if !cordis_http::is_valid_http_token(name) || !ok_v || (opt.same_site == Some(SameSite::None) && !opt.secure) {
        return Err(crate::ServerError::internal("invalid cookie"));
      }
      let mut out = String::with_capacity(name.len() + value.len() + 64);
      out.push_str(name);
      out.push('=');
      out.push_str(value);
      if let Some(ma) = opt.max_age {
        let _ = write!(out, "; Max-Age={ma}");
      }
      for (l, val) in [("Domain", &opt.domain), ("Path", &opt.path)] {
        if let Some(v) = val {
          if v.is_empty() || !v.bytes().all(|b| (0x20..=0x7E).contains(&b) && b != b';') {
            return Err(crate::ServerError::internal("invalid cookie attribute"));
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
      fn field(mut self, pfx: &[u8], val: &str, nul: bool) -> Res<Self> {
        let b = val.as_bytes();
        if (if nul { memchr::memchr3(b'\r', b'\n', b'\0', b) } else { memchr::memchr2(b'\r', b'\n', b) }).is_some() {
          return Err(ServerError::internal("invalid SSE field"));
        }
        self.buf.reserve(pfx.len() + b.len() + 1);
        self.buf.extend_from_slice(pfx);
        self.buf.extend_from_slice(b);
        self.buf.extend_from_slice(b"\n");
        Ok(self)
      }
      impl_delegators! {
        pub fn new() -> Self => Self::default();
        pub fn event(self, name: impl AsRef<str>) -> Res<Self> => self.field(b"event: ", name.as_ref(), false);
        pub fn id(self, id: impl AsRef<str>) -> Res<Self> => self.field(b"id: ", id.as_ref(), true);
        pub fn retry(mut self, duration: Duration) -> Self => { use std::fmt::Write; let _ = writeln!(self.buf, "retry: {}", duration.as_millis()); self };
        pub fn comment(self, text: impl AsRef<str>) -> Res<Self> => self.field(b":", text.as_ref(), false);
        pub fn into_bytes(mut self) -> Bytes => { self.buf.extend_from_slice(b"\n"); self.buf.freeze() };
      }
      pub fn data(mut self, data: impl AsRef<str>) -> Self {
        let mut rem = data.as_ref().as_bytes();
        self.buf.reserve(rem.len() + 7);
        loop {
          let (line, next) = match memchr::memchr2(b'\r', b'\n', rem) {
            Some(i) => (&rem[..i], Some(&rem[i + 1 + usize::from(rem[i] == b'\r' && rem.get(i + 1) == Some(&b'\n'))..])),
            None => (rem, None),
          };
          self.buf.extend_from_slice(b"data: ");
          self.buf.extend_from_slice(line);
          self.buf.extend_from_slice(b"\n");
          match next {
            Some(r) => rem = r,
            None => return self,
          }
        }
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
      impl_delegators! {
        pub fn new() -> Self => Self::default();
        pub fn interval(mut self, interval: Duration) -> Self => { self.interval = interval; self };
        pub fn text(mut self, text: impl AsRef<str>) -> Res<Self> => { self.frame = SseEvent::new().comment(text)?.into_bytes(); Ok(self) };
        pub fn event(mut self, event: SseEvent) -> Self => { self.frame = event.into_bytes(); self };
      }
    }
    #[cfg(not(target_arch = "wasm32"))]
    impl crate::Response {
      fn sse_stream(&self, s: super::BoxByteStream) -> &Self {
        self.with_data(|d, fin| {
          d.headers.set_str("content-type", SSE_CONTENT_TYPE);
          d.headers.set_str("cache-control", "no-cache");
          (d.body, *fin) = (super::FinalizedBody::Stream { stream: std::sync::Mutex::new(s), content_length: None }, true);
        })
      }
      pub fn sse<S: futures_util::Stream<Item = Result<SseEvent, E>> + Send + 'static, E: Into<ServerError> + 'static>(&self, events: S) -> &Self {
        use futures_util::StreamExt;
        self.sse_stream(Box::pin(events.map(|r| r.map(SseEvent::into_bytes).map_err(Into::into))))
      }
      pub fn sse_with_keepalive<S: futures_util::Stream<Item = Result<SseEvent, E>> + Send + 'static, E: Into<ServerError> + 'static>(&self, events: S, keep_alive: SseKeepAlive) -> &Self {
        use std::task::Poll;
        let SseKeepAlive { interval: period, frame } = keep_alive;
        if period.is_zero() {
          return self.sse(events);
        }
        let mut events = Box::pin(events);
        let mut ticker = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        self.sse_stream(Box::pin(futures_util::stream::poll_fn(move |cx| match events.as_mut().poll_next(cx) {
          Poll::Ready(Some(item)) => {
            ticker.reset();
            Poll::Ready(Some(item.map(SseEvent::into_bytes).map_err(Into::into)))
          }
          Poll::Ready(None) => Poll::Ready(None),
          Poll::Pending => ticker.poll_tick(cx).map(|_| Some(Ok(Bytes::clone(&frame)))),
        })))
      }
    }
  }

  #[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
  pub mod compression {
    use super::Headers;
    use crate::protocol::{CompressionConfig, CompressionEncoding};

    pub const BUFFERED_COMPRESSION_OFFLOAD_THRESHOLD: usize = 16 * 1024;

    pub fn select_compression(cfg: &CompressionConfig, status: u16, ae: Option<&str>, h: &Headers, len: Option<u64>) -> Option<CompressionEncoding> {
      if !cfg.enabled
        || cfg.encodings.is_empty()
        || status < 200
        || matches!(status, 204 | 206 | 304)
        || len.is_some_and(|l| l < cfg.threshold as u64)
        || h.get_all_iter("content-encoding").any(|s| !s.trim().is_empty())
        || h.get_all_iter("cache-control").any(|c| c.as_bytes().windows(12).any(|w| w.eq_ignore_ascii_case(b"no-transform")))
      {
        return None;
      }
      let m = h.get_first("content-type")?.split(';').next()?.trim();
      if m.is_empty() || m.eq_ignore_ascii_case("text/event-stream") {
        return None;
      }
      let b = m.as_bytes();
      let ok = match cfg.mime_types.as_ref() {
        Some(r) => r.iter().any(|x| x == "*" || x == "*/*" || m.eq_ignore_ascii_case(x)),
        None => {
          b.get(..5).is_some_and(|p| p.eq_ignore_ascii_case(b"text/"))
            || b.len().checked_sub(5).is_some_and(|i| b[i..].eq_ignore_ascii_case(b"+json"))
            || b.len().checked_sub(4).is_some_and(|i| b[i..].eq_ignore_ascii_case(b"+xml"))
            || ["application/json", "application/javascript", "application/xml", "application/wasm"].iter().any(|&t| m.eq_ignore_ascii_case(t))
        }
      };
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
      if let Some(weak) = h.get_first("etag").and_then(|e| e.trim().starts_with('"').then(|| format!("W/{}", e.trim()))) {
        h.set_str("etag", &weak);
      }
      h.append_vary_accept_encoding();
    }
  }
}

#[cfg(not(target_arch = "wasm32"))]
pub mod server {
  use super::native_rt::{PrefixIndex, RouteLookup, RouteTable, prefix_from_path};
  #[cfg(feature = "compression")]
  use super::native_rt::{compress_bytes_native_inner, compress_stream_native_inner};
  use super::{
    AppStateMap, FinalizedBody, Headers, HttpResponseData, IncomingBody, IntoResponse, MatchedParams, NativeBody, NativeBytes, NativeBytesWriter, NativeChunkAcc, Request, Response, RoutePath,
    extend_ntex_headers,
  };
  use crate::events::*;
  #[cfg(feature = "compression")]
  use crate::http::compression::{apply_compression_headers, select_compression};
  use crate::protocol::*;
  #[cfg(feature = "tls")]
  use crate::tls::build_ntex_tls_server_config;
  use crate::wasm::*;
  use bytes::Bytes;
  use cordis_core::lock::{into_inner, lock, read, write};
  use cordis_core::{Context, EffectOutput, Service};
  use cordis_http::bytes_to_native;
  use futures_util::{FutureExt, Stream, StreamExt, future::BoxFuture};
  use ntex::http::{ConnectionType, HttpServiceConfig, KeepAlive};
  use ntex::web::{self, HttpResponse};
  use ntex::{SharedCfg, time::Seconds};
  use std::any::TypeId;
  use std::borrow::Cow;
  use std::collections::{BTreeSet, HashMap};
  use std::future::Future;
  use std::panic::AssertUnwindSafe;
  use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
  use std::sync::{Arc, LazyLock, Mutex, RwLock};
  use std::time::Duration;
  use tokio::sync::{Notify, mpsc, oneshot, watch};

  type Res<T = ()> = Result<T, ServerError>;
  type RouteRes = Res<Arc<HttpRoute>>;
  type RouteOut = BoxFuture<'static, Res<Option<HttpResponseData>>>;
  type OnSendOut = BoxFuture<'static, Res>;
  type RouteEntry = (Arc<RouteDescriptor>, HttpMiddleware);
  type FallbackEntry = (Arc<RouteDescriptor>, HttpMiddleware);
  type NtexRuntime = (ntex::server::Server, ntex::rt::System, Option<std::thread::JoinHandle<()>>);
  type PreHook = Arc<dyn Fn(Request, Response) -> RouteOut + Send + Sync + 'static>;
  type OnSendHook = Arc<dyn Fn(Request, Response) -> OnSendOut + Send + Sync + 'static>;
  type OnErrorHook = Arc<dyn Fn(ServerError, Request, Response) -> OnSendOut + Send + Sync + 'static>;
  type ChainCtx = Arc<(Arc<ServerState>, Request, Response, Vec<(u64, Arc<RouteEntry>, Option<Arc<MatchedParams>>)>, RequestDeadline)>;
  pub type RouteNext = Arc<dyn Fn() -> RouteOut + Send + Sync + 'static>;
  pub type HttpMiddleware = Arc<dyn Fn(Request, Response, RouteNext) -> RouteOut + Send + Sync + 'static>;

  /// Wraps a plain async `(Request, Response) -> Result<(), ServerError>` function or closure into an `HttpMiddleware`.
  pub fn async_handler<F, Fut>(f: F) -> HttpMiddleware
  where
    F: Fn(Request, Response) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Res> + Send + 'static,
  {
    let f = Arc::new(f);
    Arc::new(move |req, res, _| {
      let f = Arc::clone(&f);
      Box::pin(async move { f(req, res).await.map(|()| None) })
    })
  }

  /// Wraps an async `(Request) -> Result<R, ServerError>` handler whose return type implements `IntoResponse`.
  pub fn typed_handler<F, Fut, R>(f: F) -> HttpMiddleware
  where
    F: Fn(Request) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Res<R>> + Send + 'static,
    R: IntoResponse,
  {
    let f = Arc::new(f);
    Arc::new(move |req, _, _| {
      let f = Arc::clone(&f);
      Box::pin(async move { f(req).await.map(|r| Some(r.into_response())) })
    })
  }

  /// Wraps an async `(Request, Response, RouteNext) -> Result<Option<HttpResponseData>, ServerError>` function or closure into an `HttpMiddleware`.
  pub fn async_middleware<F, Fut>(f: F) -> HttpMiddleware
  where
    F: Fn(Request, Response, RouteNext) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Res<Option<HttpResponseData>>> + Send + 'static,
  {
    let f = Arc::new(f);
    Arc::new(move |req, res, next| {
      let f = Arc::clone(&f);
      Box::pin(async move { f(req, res, next).await })
    })
  }

  struct MwChain<F> {
    mws: Arc<[HttpMiddleware]>,
    req: Request,
    res: Response,
    terminal: F,
  }
  fn run_mw_step<F>(ctx: Arc<MwChain<F>>, idx: usize) -> RouteOut
  where
    F: Fn(Request, Response) -> RouteOut + Send + Sync + 'static,
  {
    if let Some(mw) = ctx.mws.get(idx) {
      let next_ctx = Arc::clone(&ctx);
      mw(ctx.req.clone(), ctx.res.clone(), Arc::new(move || run_mw_step(Arc::clone(&next_ctx), idx + 1)))
    } else {
      (ctx.terminal)(ctx.req.clone(), ctx.res.clone())
    }
  }
  fn run_mw_chain<F>(mws: Arc<[HttpMiddleware]>, req: Request, res: Response, terminal: F) -> RouteOut
  where
    F: Fn(Request, Response) -> RouteOut + Send + Sync + 'static,
  {
    run_mw_step(Arc::new(MwChain { mws, req, res, terminal }), 0)
  }

  #[derive(Clone, Default)]
  struct FallbackTable {
    index: PrefixIndex,
    fallbacks: HashMap<u64, Arc<FallbackEntry>>,
  }

  #[derive(Default)]
  struct GlobalHookSnapshot {
    pre_handlers: Arc<[PreHook]>,
    middlewares: Arc<[HttpMiddleware]>,
    on_send: Arc<[OnSendHook]>,
    on_error: Arc<[OnErrorHook]>,
  }

  #[derive(Default)]
  struct GlobalHooks {
    pre_handlers: Vec<(u64, PreHook)>,
    middlewares: Vec<(u64, HttpMiddleware)>,
    on_send: Vec<(u64, OnSendHook)>,
    on_error: Vec<(u64, OnErrorHook)>,
  }
  impl GlobalHooks {
    fn build_snapshot(&self) -> Arc<GlobalHookSnapshot> {
      Arc::new(GlobalHookSnapshot {
        pre_handlers: self.pre_handlers.iter().map(|(_, h)| Arc::clone(h)).collect(),
        middlewares: self.middlewares.iter().map(|(_, h)| Arc::clone(h)).collect(),
        on_send: self.on_send.iter().map(|(_, h)| Arc::clone(h)).collect(),
        on_error: self.on_error.iter().map(|(_, h)| Arc::clone(h)).collect(),
      })
    }
  }

  #[derive(Clone, Default)]
  struct DispatchSnapshot {
    routes: Arc<RouteTable<Arc<RouteEntry>>>,
    global_hooks: Arc<GlobalHookSnapshot>,
    app_state: Arc<AppStateMap>,
    fallbacks: Arc<FallbackTable>,
  }

  struct WorkerDispatch(Arc<DispatchSnapshot>);

  #[derive(Default)]
  struct DispatchMutable {
    routes: RouteTable<Arc<RouteEntry>>,
    global_hooks: GlobalHooks,
    app_state: Arc<AppStateMap>,
    fallbacks: FallbackTable,
  }

  struct ServerState {
    ctx: Context,
    config: ServerConfig,
    request_id_header: Option<ntex::http::header::HeaderName>,
    security_headers: Vec<(ntex::http::header::HeaderName, ntex::http::header::HeaderValue)>,
    bound_port: u16,
    closing: AtomicBool,
    active: AtomicUsize,
    drain: Notify,
    next_route_id: AtomicU64,
    next_fallback_id: AtomicU64,
    next_hook_id: AtomicU64,
    next_req_id: AtomicU64,
    has_app_state: AtomicBool,
    has_global_hooks: AtomicBool,
    has_error_hooks: AtomicBool,
    has_fallbacks: AtomicBool,
    dispatch_ver: AtomicU64,
    dispatch_pub: RwLock<Arc<DispatchSnapshot>>,
    dispatch_write: Mutex<DispatchMutable>,
    runtime: Mutex<Option<NtexRuntime>>,
  }
  impl ServerState {
    fn load_dispatch(&self) -> Arc<DispatchSnapshot> {
      Arc::clone(&read(&self.dispatch_pub))
    }
    fn update_dispatch<R>(&self, f: impl FnOnce(&mut DispatchMutable, &mut DispatchSnapshot) -> R) -> R {
      let mut m = lock(&self.dispatch_write);
      let mut next = (**read(&self.dispatch_pub)).clone();
      let out = f(&mut m, &mut next);
      *write(&self.dispatch_pub) = Arc::new(next);
      self.dispatch_ver.fetch_add(1, Ordering::Release);
      out
    }
    fn sync_hook_flags(&self, hooks: &GlobalHooks, next: &mut DispatchSnapshot) {
      next.global_hooks = hooks.build_snapshot();
      self.has_global_hooks.store(!hooks.pre_handlers.is_empty() || !hooks.middlewares.is_empty() || !hooks.on_send.is_empty(), Ordering::Release);
      self.has_error_hooks.store(!hooks.on_error.is_empty(), Ordering::Release);
    }
    fn remove_global_hook(&self, id: u64) {
      self.update_dispatch(|m, next| {
        m.global_hooks.pre_handlers.retain(|(hid, _)| *hid != id);
        m.global_hooks.middlewares.retain(|(hid, _)| *hid != id);
        m.global_hooks.on_send.retain(|(hid, _)| *hid != id);
        m.global_hooks.on_error.retain(|(hid, _)| *hid != id);
        self.sync_hook_flags(&m.global_hooks, next);
      });
    }
  }

  struct ActiveGuard<'a>(&'a ServerState);
  impl Drop for ActiveGuard<'_> {
    fn drop(&mut self) {
      if self.0.active.fetch_sub(1, Ordering::AcqRel) == 1 {
        self.0.drain.notify_waiters();
      }
    }
  }

  macro_rules! dispose_handle {
    ($name:ident, |$st:ident, $id:ident| $body:block) => {
      pub struct $name {
        id: u64,
        state: Arc<ServerState>,
        disposed: AtomicBool,
      }
      impl $name {
        fn register(ctx: &Context, name: &'static str, id: u64, state: &Arc<ServerState>) -> Res<Arc<Self>> {
          let handle = Arc::new(Self { id, state: Arc::clone(state), disposed: AtomicBool::new(false) });
          let hd = Arc::clone(&handle);
          on_dispose(ctx, name, move || hd.dispose())?;
          Ok(handle)
        }
        pub fn dispose(&self) {
          if !self.disposed.swap(true, Ordering::AcqRel) {
            let ($st, $id) = (&self.state, self.id);
            $body
          }
        }
      }
    };
  }
  dispose_handle!(HttpRoute, |st, id| {
    st.update_dispatch(|m, next| {
      if m.routes.remove(id) {
        next.routes = Arc::new(m.routes.clone());
      }
    });
  });
  dispose_handle!(FallbackHandle, |st, id| {
    st.update_dispatch(|m, next| {
      m.fallbacks.fallbacks.remove(&id);
      m.fallbacks.index.remove(id);
      next.fallbacks = Arc::new(m.fallbacks.clone());
      st.has_fallbacks.store(!m.fallbacks.fallbacks.is_empty(), Ordering::Release);
    });
  });
  dispose_handle!(ServerHookHandle, |st, id| {
    st.remove_global_hook(id);
  });

  macro_rules! impl_route_methods {
    (server) => { impl_route_methods!(@emit (ctx: &Context,) (ctx,) register_route register_route_with_hooks fallback); };
    (group) => { impl_route_methods!(@emit () () register_http register_http_with_hooks fallback); };
    (@emit ($($ca:ident: $ct:ty,)?) ($($cp:ident,)?) $reg:ident $regh:ident $fb:ident) => {
      pub fn on<F, Fut>(&self, $($ca: $ct,)? m: &str, p: impl Into<RoutePath>, h: F) -> RouteRes
      where F: Fn(Request, Response) -> Fut + Send + Sync + 'static, Fut: Future<Output = Res> + Send + 'static {
        self.on_with_options($($cp,)? m, p, RouteOptions::new(), h)
      }
      pub fn on_with_options<F, Fut>(&self, $($ca: $ct,)? m: &str, p: impl Into<RoutePath>, o: RouteOptions, h: F) -> RouteRes
      where F: Fn(Request, Response) -> Fut + Send + Sync + 'static, Fut: Future<Output = Res> + Send + 'static {
        self.$reg($($cp,)? m, p, async_handler(h), o)
      }
      pub fn on_with_hooks<F, Fut>(&self, $($ca: $ct,)? m: &str, p: impl Into<RoutePath>, o: RouteOptions, hooks: RouteHooks, h: F) -> RouteRes
      where F: Fn(Request, Response) -> Fut + Send + Sync + 'static, Fut: Future<Output = Res> + Send + 'static {
        self.$regh($($cp,)? m, p, async_handler(h), o, hooks)
      }
      pub fn on_typed<F, Fut, R>(&self, $($ca: $ct,)? m: &str, p: impl Into<RoutePath>, h: F) -> RouteRes
      where F: Fn(Request) -> Fut + Send + Sync + 'static, Fut: Future<Output = Res<R>> + Send + 'static, R: IntoResponse {
        self.$reg($($cp,)? m, p, typed_handler(h), RouteOptions::new())
      }
      pub fn on_typed_with<F, Fut, R>(&self, $($ca: $ct,)? m: &str, p: impl Into<RoutePath>, o: RouteOptions, hooks: RouteHooks, h: F) -> RouteRes
      where F: Fn(Request) -> Fut + Send + Sync + 'static, Fut: Future<Output = Res<R>> + Send + 'static, R: IntoResponse {
        self.$regh($($cp,)? m, p, typed_handler(h), o, hooks)
      }
      impl_route_methods!(@verbs ($($ca: $ct,)?) ($($cp,)?) $reg:
        get/get_async=>"GET", post/post_async=>"POST", put/put_async=>"PUT", patch/patch_async=>"PATCH",
        delete/delete_async=>"DELETE", head/head_async=>"HEAD", options/options_async=>"OPTIONS", all/all_async=>"ALL"
      );
      pub fn register_wasm_route(&self, $($ca: $ct,)? m: &str, p: impl Into<RoutePath>, h: WasmPluginHandler, o: RouteOptions) -> RouteRes {
        self.register_typed_wasm_route($($cp,)? m, p, wasm_plugin_to_http(h), o)
      }
      pub fn register_typed_wasm_route(&self, $($ca: $ct,)? m: &str, p: impl Into<RoutePath>, h: WasmHttpHandler, o: RouteOptions) -> RouteRes {
        self.$reg($($cp,)? m, p, typed_wasm_middleware(h), o)
      }
      pub fn fallback_async<F, Fut>(&self, $($ca: $ct,)? h: F) -> Res<Arc<FallbackHandle>>
      where F: Fn(Request, Response) -> Fut + Send + Sync + 'static, Fut: Future<Output = Res> + Send + 'static {
        self.$fb($($cp,)? async_handler(h))
      }
      pub fn fallback_typed_wasm(&self, $($ca: $ct,)? h: WasmHttpHandler) -> Res<Arc<FallbackHandle>> {
        self.$fb($($cp,)? typed_wasm_middleware(h))
      }
    };
    (@verbs $ca:tt $cp:tt $reg:ident: $($f:ident/$fa:ident=>$m:literal),*) => { $(impl_route_methods!(@v $ca $cp $reg $f/$fa=>$m);)* };
    (@v ($($ca:ident: $ct:ty,)?) ($($cp:ident,)?) $reg:ident $f:ident/$fa:ident=>$m:literal) => {
      pub fn $f(&self, $($ca: $ct,)? p: impl Into<RoutePath>, h: HttpMiddleware, o: RouteOptions) -> RouteRes { self.$reg($($cp,)? $m, p, h, o) }
      pub fn $fa<F, Fut>(&self, $($ca: $ct,)? p: impl Into<RoutePath>, h: F) -> RouteRes
      where F: Fn(Request, Response) -> Fut + Send + Sync + 'static, Fut: Future<Output = Res> + Send + 'static { self.on($($cp,)? $m, p, h) }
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
      for p in v.iter().filter_map(|item| item.path.as_deref()) {
        let norm = RoutePath::new(p);
        if norm.as_str() != "/" {
          acc = join_prefix(&acc, norm.as_str());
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
      let ka = if st.config.keep_alive_ms == 0 { KeepAlive::Disabled } else { KeepAlive::Timeout(secs(st.config.keep_alive_ms)) };
      let mut hcfg =
        HttpServiceConfig::new().set_request_target_validation(true).set_request_target_normalization(false).set_keepalive(ka).set_client_timeout(secs(st.config.client_request_timeout_ms));
      if st.config.max_header_bytes > 65_535 {
        hcfg = hcfg.set_max_buf_size(st.config.max_header_bytes.saturating_add(4096));
      }
      let (scfg, sf) = (SharedCfg::new("cordis-server").add(hcfg), Arc::clone(&st));
      let mut b = web::HttpServer::new(async move |_| {
        let s = Arc::clone(&sf);
        let cache = std::rc::Rc::new(std::cell::RefCell::new((0u64, std::rc::Rc::new(WorkerDispatch(s.load_dispatch())))));
        ntex::service::fn_service(move |r: ntex::http::Request| {
          let s = Arc::clone(&s);
          let ver = s.dispatch_ver.load(Ordering::Acquire);
          let snap = {
            let mut c = cache.borrow_mut();
            if c.0 != ver {
              c.1 = std::rc::Rc::new(WorkerDispatch(s.load_dispatch()));
              c.0 = ver;
            }
            std::rc::Rc::clone(&c.1)
          };
          async move { Ok::<_, ntex::http::error::HttpError>(handle_ntex_request(s, snap, r).await) }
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
      let request_id_header = config.request_id_header.as_deref().filter(|k| crate::is_valid_http_token(k)).and_then(|k| ntex::http::header::HeaderName::from_bytes(k.as_bytes()).ok());
      let mut security_headers = Vec::new();
      if config.security_headers.enabled {
        let sh = &config.security_headers;
        let defs = [("x-content-type-options", sh.x_content_type_options.as_deref()), ("x-frame-options", sh.x_frame_options.as_deref()), ("referrer-policy", sh.referrer_policy.as_deref())];
        for (k, v) in defs.into_iter().filter_map(|(k, v)| v.map(|v| (k, v))).chain(sh.custom.iter().map(|(k, v)| (k.as_str(), v.as_str()))) {
          if crate::is_valid_http_token(k)
            && let Ok(name) = ntex::http::header::HeaderName::from_bytes(k.as_bytes())
            && let Ok(val) = ntex::http::header::HeaderValue::from_bytes(cordis_http::sanitize_header_value(v).as_bytes())
          {
            security_headers.push((name, val));
          }
        }
      }
      let state = Arc::new(ServerState {
        ctx: ctx.clone(),
        config,
        request_id_header,
        security_headers,
        bound_port,
        closing: AtomicBool::new(false),
        active: AtomicUsize::new(0),
        drain: Notify::new(),
        next_route_id: AtomicU64::new(1),
        next_fallback_id: AtomicU64::new(1),
        next_hook_id: AtomicU64::new(1),
        next_req_id: AtomicU64::new(1),
        has_app_state: AtomicBool::new(false),
        has_global_hooks: AtomicBool::new(false),
        has_error_hooks: AtomicBool::new(false),
        has_fallbacks: AtomicBool::new(false),
        dispatch_ver: AtomicU64::new(1),
        dispatch_pub: RwLock::new(Arc::new(DispatchSnapshot::default())),
        dispatch_write: Mutex::new(DispatchMutable::default()),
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
    impl_delegators! {
      pub fn port(&self) -> u16 => self.state.bound_port;
      pub fn routes(&self) -> Vec<RouteDescriptor> => read(&self.state.dispatch_pub).routes.descriptors();
      pub fn fallback(&self, ctx: &Context, h: HttpMiddleware) -> Res<Arc<FallbackHandle>> => self.prefix_fallback(ctx, "/", h, RouteOptions::new());
      pub fn group(&self, ctx: &Context, prefix: impl Into<String>) -> RouteGroup => RouteGroup { server: self.clone(), ctx: ctx.clone(), prefix: prefix_from_path(prefix.into()), options: RouteOptions::new(), hooks: RouteHooks::new() };
      pub fn with_state[T: Send + Sync + 'static](&self, value: T) -> &Self => { let _ = self.set_state(value); self };
      pub fn state[T: Send + Sync + 'static](&self) -> Option<Arc<T>> => self.state.has_app_state.load(Ordering::Acquire).then(|| super::downcast_arc(&read(&self.state.dispatch_pub).app_state)).flatten();
      pub fn has_state[T: 'static](&self) -> bool => self.state.has_app_state.load(Ordering::Acquire) && read(&self.state.dispatch_pub).app_state.contains_key(&TypeId::of::<T>());
      pub fn pre_handler[F, Fut](&self, ctx: &Context, h: F) -> Res<Arc<ServerHookHandle>> where [F: Fn(Request, Response) -> Fut + Send + Sync + 'static, Fut: Future<Output = Res<Option<HttpResponseData>>> + Send + 'static] => self.register_global_hook(ctx, "server.pre_handler", |hooks, id| hooks.pre_handlers.push((id, Arc::new(move |req, res| Box::pin(h(req, res))))));
      pub fn middleware(&self, ctx: &Context, mw: HttpMiddleware) -> Res<Arc<ServerHookHandle>> => self.register_global_hook(ctx, "server.middleware", |hooks, id| hooks.middlewares.push((id, mw)));
      pub fn wrap[F, Fut](&self, ctx: &Context, f: F) -> Res<Arc<ServerHookHandle>> where [F: Fn(Request, Response, RouteNext) -> Fut + Send + Sync + 'static, Fut: Future<Output = Res<Option<HttpResponseData>>> + Send + 'static] => self.middleware(ctx, async_middleware(f));
      pub fn on_send[F, Fut](&self, ctx: &Context, h: F) -> Res<Arc<ServerHookHandle>> where [F: Fn(Request, Response) -> Fut + Send + Sync + 'static, Fut: Future<Output = Res> + Send + 'static] => self.register_global_hook(ctx, "server.on_send", |hooks, id| hooks.on_send.push((id, Arc::new(move |req, res| Box::pin(h(req, res))))));
      pub fn on_error[F, Fut](&self, ctx: &Context, h: F) -> Res<Arc<ServerHookHandle>> where [F: Fn(ServerError, Request, Response) -> Fut + Send + Sync + 'static, Fut: Future<Output = Res> + Send + 'static] => self.register_global_hook(ctx, "server.on_error", |hooks, id| hooks.on_error.push((id, Arc::new(move |err, req, res| Box::pin(h(err, req, res))))));
    }
    pub fn set_state<T: Send + Sync + 'static>(&self, value: T) -> Option<Arc<T>> {
      let prev = self.state.update_dispatch(|m, next| {
        let mut map = (*m.app_state).clone();
        let prev = map.insert(TypeId::of::<T>(), Arc::new(value));
        m.app_state = Arc::new(map);
        next.app_state = Arc::clone(&m.app_state);
        self.state.has_app_state.store(true, Ordering::Release);
        prev
      });
      prev.and_then(|p| p.downcast::<T>().ok())
    }
    pub fn remove_state<T: Send + Sync + 'static>(&self) -> Option<Arc<T>> {
      if !self.state.has_app_state.load(Ordering::Acquire) {
        return None;
      }
      let prev = self.state.update_dispatch(|m, next| {
        if !m.app_state.contains_key(&TypeId::of::<T>()) {
          return None;
        }
        let mut map = (*m.app_state).clone();
        let prev = map.remove(&TypeId::of::<T>());
        self.state.has_app_state.store(!map.is_empty(), Ordering::Release);
        m.app_state = Arc::new(map);
        next.app_state = Arc::clone(&m.app_state);
        prev
      });
      prev.and_then(|p| p.downcast::<T>().ok())
    }
    fn register_global_hook(&self, ctx: &Context, name: &'static str, insert: impl FnOnce(&mut GlobalHooks, u64)) -> Res<Arc<ServerHookHandle>> {
      let id = self.state.next_hook_id.fetch_add(1, Ordering::Relaxed);
      let handle = ServerHookHandle::register(ctx, name, id, &self.state)?;
      self.state.update_dispatch(|m, next| {
        insert(&mut m.global_hooks, id);
        self.state.sync_hook_flags(&m.global_hooks, next);
      });
      Ok(handle)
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
    fn make_descriptor(&self, ctx: &Context, id: u64, method: String, p: impl Into<RoutePath>, options: RouteOptions) -> (String, Arc<RouteDescriptor>) {
      let prefix = self.resolve_intercept(ctx).path.map(prefix_from_path).unwrap_or_default();
      let pattern = p.into().0;
      let full = join_prefix(&prefix, &pattern);
      let desc = Arc::new(RouteDescriptor { id, kind: RouteKind::Http { method }, options, pattern: RoutePatternDescriptor::Pattern { prefix, pattern, full_pattern: full.clone() } });
      (full, desc)
    }
    pub fn register_route(&self, ctx: &Context, m: &str, p: impl Into<RoutePath>, h: HttpMiddleware, options: RouteOptions) -> RouteRes {
      let (id, method) = (self.state.next_route_id.fetch_add(1, Ordering::Relaxed), m.to_ascii_lowercase());
      let (full, desc) = self.make_descriptor(ctx, id, method.clone(), p, options);
      let handle = HttpRoute::register(ctx, "server.http_route", id, &self.state)?;
      self.state.update_dispatch(|m, next| {
        m.routes.insert(id, method, &full, Arc::clone(&desc), Arc::new((desc, h)));
        next.routes = Arc::new(m.routes.clone());
      });
      Ok(handle)
    }
    pub fn register_route_with_hooks(&self, ctx: &Context, m: &str, p: impl Into<RoutePath>, h: HttpMiddleware, options: RouteOptions, hooks: RouteHooks) -> RouteRes {
      self.register_route(ctx, m, p, wrap_with_hooks(h, hooks), options)
    }
    impl_route_methods!(server);
    pub fn prefix_fallback(&self, ctx: &Context, prefix: impl Into<RoutePath>, h: HttpMiddleware, options: RouteOptions) -> Res<Arc<FallbackHandle>> {
      let id = self.state.next_fallback_id.fetch_add(1, Ordering::Relaxed);
      let (full_prefix, desc) = self.make_descriptor(ctx, id, "all".into(), prefix, options);
      let handle = FallbackHandle::register(ctx, "server.fallback", id, &self.state)?;
      self.state.update_dispatch(|m, next| {
        m.fallbacks.fallbacks.insert(id, Arc::new((desc, h)));
        m.fallbacks.index.insert(id, &full_prefix);
        next.fallbacks = Arc::new(m.fallbacks.clone());
        self.state.has_fallbacks.store(true, Ordering::Release);
      });
      Ok(handle)
    }
    pub async fn inject(&self, req: Request) -> HttpResponseData {
      if !req.has_valid_target() {
        return early_response(400, b"Bad Request", true);
      }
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
          loop {
            let mut notified = std::pin::pin!(self.state.drain.notified());
            notified.as_mut().enable();
            if self.state.active.load(Ordering::Acquire) == 0 {
              break;
            }
            notified.await;
          }
        })
        .await;
      }
      let runtime = lock(&self.state.runtime).take();
      if let Some((srv, sys, th)) = runtime {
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
        let env = HttpRequestEnvelope {
          method: req.method().to_owned(),
          url: req.url().to_owned(),
          path: req.path().to_owned(),
          query: req.query().to_vec(),
          headers: req.headers().iter().map(|(k, v)| (k.to_owned(), v.to_owned())).collect(),
          params: req.params().named.clone(),
          body: req.bytes().await?,
        };
        let out = h(env).await?;
        out.validate_headers().map_err(ServerError::internal)?;
        let mut res = HttpResponseData::new(out.status, out.body);
        res.status_text = super::sanitize_status_text(out.status_text);
        for (k, v) in out.headers {
          res.headers.append(k, v);
        }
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
    impl_delegators! {
      pub fn new() -> Self => Self::default();
      pub fn pre_handler[F, Fut](mut self, h: F) -> Self where [F: Fn(Request, Response) -> Fut + Send + Sync + 'static, Fut: Future<Output = Res<Option<HttpResponseData>>> + Send + 'static] => { self.pre_handlers.push(Arc::new(move |req, res| Box::pin(h(req, res)))); self };
      pub fn middleware(mut self, mw: HttpMiddleware) -> Self => { self.middlewares.push(mw); self };
      pub fn wrap[F, Fut](mut self, f: F) -> Self where [F: Fn(Request, Response, RouteNext) -> Fut + Send + Sync + 'static, Fut: Future<Output = Res<Option<HttpResponseData>>> + Send + 'static] => { self.middlewares.push(async_middleware(f)); self };
      pub fn on_send[F, Fut](mut self, h: F) -> Self where [F: Fn(Request, Response) -> Fut + Send + Sync + 'static, Fut: Future<Output = Res<()>> + Send + 'static] => { self.on_send.push(Arc::new(move |req, res| Box::pin(h(req, res)))); self };
      pub fn extend_from(&mut self, other: &Self) => { self.pre_handlers.extend(other.pre_handlers.iter().cloned()); self.middlewares.extend(other.middlewares.iter().cloned()); self.on_send.extend(other.on_send.iter().cloned()); };
    }
  }

  struct RouteChain {
    pre_handlers: Arc<[PreHook]>,
    middlewares: Arc<[HttpMiddleware]>,
    on_send: Arc<[OnSendHook]>,
    handler: HttpMiddleware,
  }
  async fn run_pre_handlers(pre_handlers: &[PreHook], req: &Request, res: &Response) -> Res {
    for h in pre_handlers {
      if let Some(data) = h(req.clone(), res.clone()).await? {
        res.apply_data(data);
        break;
      }
      if res.is_finalized() {
        break;
      }
    }
    Ok(())
  }
  async fn run_on_send_hooks(on_send: &[OnSendHook], req: &Request, res: &Response) -> Res {
    for h in on_send {
      h(req.clone(), res.clone()).await?;
    }
    Ok(())
  }
  fn wrap_with_hooks(cb: HttpMiddleware, hooks: RouteHooks) -> HttpMiddleware {
    if hooks.pre_handlers.is_empty() && hooks.middlewares.is_empty() && hooks.on_send.is_empty() {
      return cb;
    }
    let chain = Arc::new(RouteChain { pre_handlers: hooks.pre_handlers.into(), middlewares: hooks.middlewares.into(), on_send: hooks.on_send.into(), handler: cb });
    if chain.pre_handlers.is_empty() && chain.on_send.is_empty() {
      return Arc::new(move |req, res, outer_next| {
        let handler = Arc::clone(&chain.handler);
        run_mw_chain(Arc::clone(&chain.middlewares), req, res, move |r, rs| handler(r, rs, Arc::clone(&outer_next)))
      });
    }
    Arc::new(move |req, res, outer_next| {
      let chain = Arc::clone(&chain);
      Box::pin(async move {
        run_pre_handlers(&chain.pre_handlers, &req, &res).await?;
        if !res.is_finalized() {
          let out = if chain.middlewares.is_empty() {
            (chain.handler)(req.clone(), res.clone(), outer_next).await?
          } else {
            let handler = Arc::clone(&chain.handler);
            run_mw_chain(Arc::clone(&chain.middlewares), req.clone(), res.clone(), move |r, rs| handler(r, rs, Arc::clone(&outer_next))).await?
          };
          if let Some(d) = out {
            res.apply_data(d);
          }
        }
        run_on_send_hooks(&chain.on_send, &req, &res).await?;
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
    impl_delegators! {
      pub fn prefix(&self) -> &str => &self.prefix;
      pub fn group(&self, sub: impl Into<String>) -> Self => Self { prefix: join_prefix(&self.prefix, &sub.into()), ..self.clone() };
      pub fn with_options(mut self, o: RouteOptions) -> Self => { self.options.merge_overrides(&o); self };
      pub fn pre_handler[F, Fut](mut self, h: F) -> Self where [F: Fn(Request, Response) -> Fut + Send + Sync + 'static, Fut: Future<Output = Res<Option<HttpResponseData>>> + Send + 'static] => { self.hooks = self.hooks.pre_handler(h); self };
      pub fn middleware(mut self, mw: HttpMiddleware) -> Self => { self.hooks = self.hooks.middleware(mw); self };
      pub fn wrap[F, Fut](mut self, f: F) -> Self where [F: Fn(Request, Response, RouteNext) -> Fut + Send + Sync + 'static, Fut: Future<Output = Res<Option<HttpResponseData>>> + Send + 'static] => { self.hooks = self.hooks.wrap(f); self };
      pub fn on_send[F, Fut](mut self, h: F) -> Self where [F: Fn(Request, Response) -> Fut + Send + Sync + 'static, Fut: Future<Output = Res<()>> + Send + 'static] => { self.hooks = self.hooks.on_send(h); self };
      pub fn fallback(&self, h: HttpMiddleware) -> Res<Arc<FallbackHandle>> => self.server.prefix_fallback(&self.ctx, self.prefix.as_str(), wrap_with_hooks(h, self.hooks.clone()), self.options.clone());
    }
    fn register_http(&self, m: &str, p: impl Into<RoutePath>, cb: HttpMiddleware, o: RouteOptions) -> RouteRes {
      self.register_http_with_hooks(m, p, cb, o, RouteHooks::new())
    }
    pub fn register_http_with_hooks(&self, m: &str, p: impl Into<RoutePath>, cb: HttpMiddleware, o: RouteOptions, rh: RouteHooks) -> RouteRes {
      let (mut opts, mut hooks) = (self.options.clone(), self.hooks.clone());
      opts.merge_overrides(&o);
      hooks.extend_from(&rh);
      self.server.register_route(&self.ctx, m, join_prefix(&self.prefix, p.into().as_str()), wrap_with_hooks(cb, hooks), opts)
    }
    impl_route_methods!(group);
  }

  fn early_response_native(status: u16, body: &'static [u8], close_hdr: bool) -> (HttpResponseData, Option<NativeBody>) {
    let mut r = HttpResponseData::new(status, Bytes::new());
    if close_hdr {
      r.headers.set_str("connection", "close");
    }
    r.force_close = true;
    (r, (!body.is_empty()).then(|| NativeBody::Bytes(NativeBytes::from_static(body))))
  }
  fn early_response(status: u16, body: &'static [u8], close_hdr: bool) -> HttpResponseData {
    let (mut r, native) = early_response_native(status, body, close_hdr);
    if let Some(nb) = native {
      r.body = nb.into_finalized(None);
    }
    r
  }
  fn check_early_reject_native(state: &ServerState, hbytes: usize) -> Option<(HttpResponseData, Option<NativeBody>)> {
    if state.closing.load(Ordering::Acquire) && state.config.return_503_on_closing {
      return Some(early_response_native(503, b"Service Unavailable", true));
    }
    if state.config.max_header_bytes > 0 && hbytes > state.config.max_header_bytes {
      return Some(early_response_native(431, b"Request Header Fields Too Large", false));
    }
    None
  }

  fn single_content_length(headers: &Headers) -> Option<u64> {
    let mut it = headers.get_all_iter("content-length");
    it.next().filter(|_| it.next().is_none())?.parse::<u64>().ok()
  }

  async fn execute_http_pipeline(state: Arc<ServerState>, req: Request, hbytes: usize) -> HttpResponseData {
    let snap = state.load_dispatch();
    let (mut data, native) = execute_http_pipeline_native(&state, &snap, req, hbytes).await;
    if let Some(nb) = native {
      let cl = matches!(nb, NativeBody::Stream(_)).then(|| single_content_length(&data.headers)).flatten();
      data.body = nb.into_finalized(cl);
    }
    data
  }

  async fn execute_http_pipeline_native(state: &Arc<ServerState>, snap: &Arc<DispatchSnapshot>, req: Request, hbytes: usize) -> (HttpResponseData, Option<NativeBody>) {
    state.active.fetch_add(1, Ordering::AcqRel);
    let _guard = ActiveGuard(state);
    if let Some(early) = check_early_reject_native(state, hbytes) {
      return early;
    }
    if state.has_app_state.load(Ordering::Acquire) {
      req.attach_app_state(Arc::clone(&snap.app_state));
    }
    let req_id_val: Option<ntex::http::header::HeaderValue> = state.request_id_header.as_ref().and_then(|h| {
      if let Some(existing) = req.headers().get_ntex_joined(h) {
        ntex::http::header::HeaderValue::from_bytes(cordis_http::sanitize_header_value(&existing).as_bytes()).ok()
      } else {
        let mut buf = [0u8; 20];
        ntex::http::header::HeaderValue::from_bytes(super::fmt_stack(format_args!("req-{:016x}", state.next_req_id.fetch_add(1, Ordering::Relaxed)), &mut buf)).ok()
      }
    });
    #[cfg(feature = "compression")]
    let ae = if state.config.compression.enabled { req.headers().get_cow("accept-encoding") } else { None };
    let (is_head, res, mut on_send_ran) = (req.method().eq_ignore_ascii_case("HEAD"), Response::new(), false);
    let err = match AssertUnwindSafe(dispatch_http_request(state, snap, &req, &res, &mut on_send_ran)).catch_unwind().await {
      Ok(Ok(())) => None,
      Ok(Err(e)) => Some(e),
      Err(payload) => {
        let msg = payload.downcast_ref::<&str>().copied().or_else(|| payload.downcast_ref::<String>().map(String::as_str)).unwrap_or("unknown panic");
        Some(ServerError::internal(format!("handler panicked: {msg}")))
      }
    };
    if let Some(e) = err {
      handle_error(state, snap, &req, &res, e).await;
      if !on_send_ran && state.has_global_hooks.load(Ordering::Acquire) {
        for h in snap.global_hooks.on_send.iter() {
          let _ = AssertUnwindSafe(h(req.clone(), res.clone())).catch_unwind().await;
        }
      }
    }
    let (mut data, mut native) = res.finalize_native();
    if let (Some(h), Some(id)) = (state.request_id_header.as_ref(), req_id_val.as_ref()) {
      data.headers.set_ntex_if_absent(h, id);
    }
    for (k, v) in &state.security_headers {
      data.headers.set_ntex_if_absent(k, v);
    }
    if is_head {
      let content_length = match native.take() {
        Some(NativeBody::Bytes(b)) => Some(b.len() as u64),
        Some(NativeBody::Stream(_)) => single_content_length(&data.headers),
        None => match &data.body {
          FinalizedBody::Bytes(b) => Some(b.len() as u64),
          FinalizedBody::Stream { content_length, .. } | FinalizedBody::Head { content_length } => content_length.or_else(|| single_content_length(&data.headers)),
          FinalizedBody::Empty => single_content_length(&data.headers),
        },
      };
      data.body = FinalizedBody::Head { content_length };
    } else {
      #[cfg(feature = "compression")]
      {
        let comp = &state.config.compression;
        let hdr_cl = || single_content_length(&data.headers);
        match native.take() {
          Some(NativeBody::Bytes(nb)) => {
            if let Some(c) = try_compress_bytes_native(comp, data.status, &mut data.headers, ae.as_deref(), nb.clone()).await {
              native = Some(NativeBody::Bytes(c));
            } else {
              native = Some(NativeBody::Bytes(nb));
            }
          }
          Some(NativeBody::Stream(ns)) => {
            if let Some(e) = select_compression(comp, data.status, ae.as_deref(), &data.headers, hdr_cl()) {
              apply_compression_headers(&mut data.headers, e);
              native = Some(NativeBody::Stream(compress_stream_native_inner(e, ns)));
            } else {
              native = Some(NativeBody::Stream(ns));
            }
          }
          None => {
            data.body = match data.body {
              FinalizedBody::Bytes(b) => {
                if let Some(c) = try_compress_bytes_native(comp, data.status, &mut data.headers, ae.as_deref(), Bytes::clone(&b)).await {
                  native = Some(NativeBody::Bytes(c));
                  FinalizedBody::Empty
                } else {
                  FinalizedBody::Bytes(b)
                }
              }
              FinalizedBody::Stream { stream, content_length } => {
                let len = content_length.or_else(hdr_cl);
                match select_compression(comp, data.status, ae.as_deref(), &data.headers, len) {
                  Some(e) => {
                    apply_compression_headers(&mut data.headers, e);
                    native = Some(NativeBody::Stream(compress_stream_native_inner(e, into_inner(stream))));
                    FinalizedBody::Empty
                  }
                  None => FinalizedBody::Stream { stream, content_length: len },
                }
              }
              other => other,
            };
          }
        }
      }
      #[cfg(not(feature = "compression"))]
      if native.is_none()
        && let FinalizedBody::Stream { stream, content_length } = data.body
      {
        let len = content_length.or_else(|| single_content_length(&data.headers));
        data.body = FinalizedBody::Stream { stream, content_length: len };
      }
    }
    (data, native)
  }

  #[cfg(feature = "compression")]
  async fn try_compress_bytes_native<B: AsRef<[u8]> + Send + 'static>(comp: &CompressionConfig, status: u16, headers: &mut Headers, ae: Option<&str>, bytes: B) -> Option<NativeBytes> {
    let e = select_compression(comp, status, ae, headers, Some(bytes.as_ref().len() as u64))?;
    let c = compress_bytes_native_inner(e, bytes).await.ok()?;
    apply_compression_headers(headers, e);
    Some(c)
  }

  #[derive(Clone, Default)]
  struct RequestDeadline {
    base: Option<tokio::time::Instant>,
    extra_ns: Option<Arc<AtomicU64>>,
    pause: Option<watch::Sender<bool>>,
  }
  impl RequestDeadline {
    fn from_ms(ms: u64, track_extra: bool) -> Self {
      if ms == 0 { Self::default() } else { Self { base: Some(tokio::time::Instant::now() + Duration::from_millis(ms)), extra_ns: track_extra.then(|| Arc::new(AtomicU64::new(0))), pause: None } }
    }
    fn effective(&self) -> Option<tokio::time::Instant> {
      let base = self.base?;
      let extra = self.extra_ns.as_ref().map_or(0, |a| a.load(Ordering::Acquire));
      Some(if extra == 0 { base } else { base + Duration::from_nanos(extra) })
    }
    fn with_pause(&self, tx: watch::Sender<bool>) -> Self {
      Self { base: self.base, extra_ns: self.extra_ns.clone(), pause: Some(tx) }
    }
  }

  async fn with_timeout<T>(ms: u64, fut: impl Future<Output = Res<T>>) -> Res<T> {
    if ms == 0 { fut.await } else { tokio::time::timeout(Duration::from_millis(ms), fut).await.unwrap_or_else(|_| Err(HttpError::new(408, Some("Request Timeout")).into())) }
  }
  async fn with_deadline<T>(deadline: Option<tokio::time::Instant>, fut: impl Future<Output = Res<T>>) -> Res<T> {
    match deadline {
      None => fut.await,
      Some(dl) => {
        if tokio::time::Instant::now() >= dl {
          return Err(HttpError::new(408, Some("Request Timeout")).into());
        }
        tokio::time::timeout_at(dl, fut).await.unwrap_or_else(|_| Err(HttpError::new(408, Some("Request Timeout")).into()))
      }
    }
  }
  async fn with_route_timeout<T>(override_ms: Option<u64>, dl: &RequestDeadline, fut: impl Future<Output = Res<T>>) -> Res<T> {
    let Some(ms) = override_ms else {
      return with_deadline(dl.effective(), fut).await;
    };
    struct PauseGuard<'a>(&'a RequestDeadline, Option<tokio::time::Instant>);
    impl Drop for PauseGuard<'_> {
      fn drop(&mut self) {
        if let Some(start) = self.1
          && let Some(extra) = &self.0.extra_ns
        {
          let ns = start.elapsed().as_nanos().min(u64::MAX as u128) as u64;
          extra.fetch_add(ns, Ordering::AcqRel);
        }
        if let Some(tx) = &self.0.pause {
          let _ = tx.send(false);
        }
      }
    }
    let started = dl.base.map(|_| {
      if let Some(tx) = &dl.pause {
        let _ = tx.send(true);
      }
      tokio::time::Instant::now()
    });
    let _guard = PauseGuard(dl, started);
    with_timeout(ms, fut).await
  }
  async fn with_pausable_deadline<T>(mut dl: tokio::time::Instant, pause_rx: &mut watch::Receiver<bool>, fut: impl Future<Output = Res<T>>) -> Res<T> {
    let timer = async move {
      loop {
        if *pause_rx.borrow() {
          let rem = dl.saturating_duration_since(tokio::time::Instant::now());
          while *pause_rx.borrow() {
            if pause_rx.changed().await.is_err() {
              std::future::pending::<()>().await;
            }
          }
          dl = tokio::time::Instant::now() + rem;
          continue;
        }
        if tokio::time::Instant::now() >= dl {
          return;
        }
        tokio::select! {
          biased;
          _ = tokio::time::sleep_until(dl) => {
            if !*pause_rx.borrow() {
              return;
            }
          }
          res = pause_rx.changed() => {
            if res.is_err() {
              tokio::time::sleep_until(dl).await;
              return;
            }
          }
        }
      }
    };
    tokio::select! {
      biased;
      res = fut => res,
      _ = timer => Err(HttpError::new(408, Some("Request Timeout")).into()),
    }
  }
  fn noop_next() -> RouteNext {
    static NOOP: LazyLock<RouteNext> = LazyLock::new(|| Arc::new(|| Box::pin(async { Ok(None) })));
    Arc::clone(&NOOP)
  }
  fn route_bailed(state: &ServerState, req: Request, route: &Arc<RouteDescriptor>) -> bool {
    state.ctx.events().bail::<ServerRouteCheckEvent, bool>(&ServerRouteCheckPayload { req, route: Arc::clone(route) }).ok() == Some(Some(true))
  }
  fn lowercase_method(m: &str) -> Cow<'static, str> {
    match m {
      "GET" | "get" => Cow::Borrowed("get"),
      "POST" | "post" => Cow::Borrowed("post"),
      "PUT" | "put" => Cow::Borrowed("put"),
      "DELETE" | "delete" => Cow::Borrowed("delete"),
      "HEAD" | "head" => Cow::Borrowed("head"),
      "OPTIONS" | "options" => Cow::Borrowed("options"),
      "PATCH" | "patch" => Cow::Borrowed("patch"),
      "CONNECT" | "connect" => Cow::Borrowed("connect"),
      "TRACE" | "trace" => Cow::Borrowed("trace"),
      _ => Cow::Owned(m.to_ascii_lowercase()),
    }
  }

  async fn run_fallbacks(state: &Arc<ServerState>, snap: &DispatchSnapshot, req: &Request, res: &Response, dl: &RequestDeadline) -> Res<bool> {
    if !state.has_fallbacks.load(Ordering::Acquire) {
      return Ok(false);
    }
    let table = &snap.fallbacks;
    let has_route_check = state.ctx.has_hooks_of::<ServerRouteCheckEvent>();
    for id in table.index.match_longest_first(req.path()) {
      let Some(entry) = table.fallbacks.get(&id) else { continue };
      if has_route_check && route_bailed(state, req.clone(), &entry.0) {
        continue;
      }
      req.set_body_limit(entry.0.options.body_limit.unwrap_or(state.config.body_limit));
      res.status(404);
      if let Some(data) = with_route_timeout(entry.0.options.timeout_ms, dl, (entry.1)(req.clone(), res.clone(), noop_next())).await? {
        res.apply_data(data);
        return Ok(true);
      }
      if res.is_finalized() {
        return Ok(true);
      }
    }
    Ok(false)
  }

  async fn invoke_route_entry(state: &Arc<ServerState>, entry: &Arc<RouteEntry>, req: Request, res: &Response, next: RouteNext, dl: &RequestDeadline) -> Res<Option<HttpResponseData>> {
    if !state.ctx.has_hooks_of::<ServerRouteRequestEvent>() {
      return with_route_timeout(entry.0.options.timeout_ms, dl, (entry.1)(req, res.clone(), next)).await;
    }
    with_route_timeout(entry.0.options.timeout_ms, dl, async {
      let (h, rc, rsc) = (Arc::clone(&entry.1), req.clone(), res.clone());
      let p = Arc::new(ServerRouteRequestPayload { req, res: res.clone(), route: Arc::clone(&entry.0) });
      let cb = move || Box::pin(async move { Ok(h(rc, rsc, next).await) }) as BoxFuture<'static, _>;
      state.ctx.events().cascade_async::<ServerRouteRequestEvent, _>(p, cb).await.map_err(ServerError::from)?
    })
    .await
  }

  async fn dispatch_route_and_fallbacks(state: &Arc<ServerState>, snap: &DispatchSnapshot, req: &Request, res: &Response, dl: &RequestDeadline) -> Res<Option<HttpResponseData>> {
    let method = lowercase_method(req.method());
    let has_route_check = state.ctx.has_hooks_of::<ServerRouteCheckEvent>();
    let lookup = snap.routes.lookup(&method, req.path(), has_route_check);
    let out = match lookup {
      RouteLookup::Single(entry, params) => {
        let req = params.map_or_else(|| req.clone(), |p| req.with_params_arc(p));
        req.set_body_limit(entry.0.options.body_limit.unwrap_or(state.config.body_limit));
        if has_route_check && route_bailed(state, req.clone(), &entry.0) { None } else { invoke_route_entry(state, &entry, req, res, noop_next(), dl).await? }
      }
      RouteLookup::Matched(matched) => run_chain(Arc::new((Arc::clone(state), req.clone(), res.clone(), matched, dl.clone())), 0).await?,
      RouteLookup::MethodNotAllowed(allow_hdr) => return Err(HttpError::new(405, Some("Method Not Allowed")).with_header("allow", allow_hdr).into()),
      RouteLookup::OtherMethods(other_methods) => {
        let mut allowed = BTreeSet::new();
        for (_, entry, params) in other_methods {
          if has_route_check && route_bailed(state, params.map_or_else(|| req.clone(), |p| req.with_params_arc(p)), &entry.0) {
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
    if let Some(data) = out {
      return Ok(Some(data));
    }
    if !res.is_finalized() && !run_fallbacks(state, snap, req, res, dl).await? {
      return Err(HttpError::new(404, Some("Not Found")).into());
    }
    Ok(None)
  }

  async fn dispatch_http_request(state: &Arc<ServerState>, snap: &Arc<DispatchSnapshot>, req: &Request, res: &Response, on_send_ran: &mut bool) -> Res {
    let has_global = state.has_global_hooks.load(Ordering::Acquire);
    let dl = RequestDeadline::from_ms(state.config.request_timeout_ms, has_global);
    if state.ctx.has_hooks_of::<ServerRequestEvent>() {
      let payload = Arc::new(ServerRequestPayload { req: req.clone(), res: res.clone() });
      with_deadline(dl.effective(), async { state.ctx.events().cascade_async::<ServerRequestEvent, _>(payload, || Box::pin(async { Ok(Ok(())) })).await.map_err(ServerError::from)? }).await?;
      if res.is_finalized() {
        if has_global {
          *on_send_ran = true;
          with_deadline(dl.effective(), run_on_send_hooks(&snap.global_hooks.on_send, req, res)).await?;
        }
        return Ok(());
      }
    }
    if !has_global {
      if let Some(data) = dispatch_route_and_fallbacks(state, snap, req, res, &dl).await? {
        res.apply_data(data);
      }
      return Ok(());
    }
    let hooks = &snap.global_hooks;
    with_deadline(dl.effective(), run_pre_handlers(&hooks.pre_handlers, req, res)).await?;
    if !res.is_finalized() {
      let out = if hooks.middlewares.is_empty() {
        dispatch_route_and_fallbacks(state, snap, req, res, &dl).await?
      } else if let Some(cur_dl) = dl.effective() {
        let (pause_tx, mut pause_rx) = watch::channel(false);
        let mw_dl = dl.with_pause(pause_tx);
        let (st, sn) = (Arc::clone(state), Arc::clone(snap));
        with_pausable_deadline(
          cur_dl,
          &mut pause_rx,
          run_mw_chain(Arc::clone(&hooks.middlewares), req.clone(), res.clone(), move |r, rs| {
            let (st, sn, mw_dl) = (Arc::clone(&st), Arc::clone(&sn), mw_dl.clone());
            Box::pin(async move { dispatch_route_and_fallbacks(&st, &sn, &r, &rs, &mw_dl).await }) as RouteOut
          }),
        )
        .await?
      } else {
        let (st, sn, mw_dl) = (Arc::clone(state), Arc::clone(snap), dl.clone());
        run_mw_chain(Arc::clone(&hooks.middlewares), req.clone(), res.clone(), move |r, rs| {
          let (st, sn, mw_dl) = (Arc::clone(&st), Arc::clone(&sn), mw_dl.clone());
          Box::pin(async move { dispatch_route_and_fallbacks(&st, &sn, &r, &rs, &mw_dl).await }) as RouteOut
        })
        .await?
      };
      if let Some(data) = out {
        res.apply_data(data);
      }
    }
    *on_send_ran = true;
    with_deadline(dl.effective(), run_on_send_hooks(&hooks.on_send, req, res)).await?;
    Ok(())
  }

  fn run_chain(ctx: ChainCtx, idx: usize) -> RouteOut {
    Box::pin(async move {
      let Some((_, entry, params)) = ctx.3.get(idx) else { return Ok(None) };
      let (state, res, dl) = (&ctx.0, &ctx.2, &ctx.4);
      let req = params.as_ref().map_or_else(|| ctx.1.clone(), |p| ctx.1.with_params_arc(Arc::clone(p)));
      req.set_body_limit(entry.0.options.body_limit.unwrap_or(state.config.body_limit));
      if state.ctx.has_hooks_of::<ServerRouteCheckEvent>() && route_bailed(state, req.clone(), &entry.0) {
        return run_chain(ctx, idx + 1).await;
      }
      let next: RouteNext = if idx + 1 >= ctx.3.len() {
        noop_next()
      } else {
        let n = Arc::clone(&ctx);
        Arc::new(move || run_chain(Arc::clone(&n), idx + 1))
      };
      invoke_route_entry(state, entry, req, res, next, dl).await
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

  async fn handle_error(state: &Arc<ServerState>, snap: &DispatchSnapshot, req: &Request, res: &Response, mut err: ServerError) {
    res.reset_for_error();
    if state.has_error_hooks.load(Ordering::Acquire) {
      for h in snap.global_hooks.on_error.iter() {
        if let Ok(Err(next_err)) = AssertUnwindSafe(h(err.clone(), req.clone(), res.clone())).catch_unwind().await
          && !res.is_finalized()
        {
          err = next_err;
        }
        if res.is_finalized() {
          return;
        }
      }
    }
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
        (500, if state.config.expose_internal_errors { err.to_string() } else { default_status_message(500).into() }, Some("INTERNAL_ERROR".into()), vec![])
      }
    };
    let mut w = NativeBytesWriter::default();
    let ct = match state.config.error_format {
      ErrorFormat::ProblemDetails => {
        let _ = serde_json::to_writer(&mut w, &ProblemErrorBody { r#type: "about:blank", title: default_status_message(status), status, detail: &msg, code: code.as_deref() });
        "application/problem+json"
      }
      ErrorFormat::Legacy => {
        let _ = serde_json::to_writer(&mut w, &LegacyErrorBody { status, message: &msg, code: code.as_deref() });
        "application/json"
      }
    };
    let body = w.0.freeze();
    let mut g = lock(&res.inner);
    g.data.set_status(status);
    for (k, v) in extra {
      g.data.headers.append(k, v);
    }
    g.data.headers.set_str("content-type", ct);
    g.set_native((!body.is_empty()).then_some(NativeBody::Bytes(body)));
  }

  fn poll_ntex_body_eager(mut payload: ntex::http::Payload) -> Result<IncomingBody, (Option<NativeBytes>, ntex::http::Payload)> {
    const EAGER_BODY_CAP: usize = 64 * 1024;
    if matches!(payload, ntex::http::Payload::None) {
      return Ok(IncomingBody::Empty);
    }
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    let mut acc = NativeChunkAcc::default();
    loop {
      match std::pin::Pin::new(&mut payload).poll_next(&mut cx) {
        std::task::Poll::Ready(None) => return Ok(acc.finish().map_or(IncomingBody::Empty, IncomingBody::Buffered)),
        std::task::Poll::Ready(Some(Err(e))) => {
          let err = ServerError::internal(format!("payload read: {e}"));
          return Ok(match acc.finish() {
            Some(c) => IncomingBody::NativeStream(Box::pin(futures_util::stream::iter([Ok(c), Err(err)]))),
            None => IncomingBody::NativeStream(Box::pin(futures_util::stream::once(async move { Err(err) }))),
          });
        }
        std::task::Poll::Ready(Some(Ok(chunk))) => {
          acc.push(chunk);
          if acc.total >= EAGER_BODY_CAP {
            return Err((acc.finish(), payload));
          }
        }
        std::task::Poll::Pending => return Err((acc.finish(), payload)),
      }
    }
  }

  fn spawn_ntex_body_stream(pre: Option<NativeBytes>, mut payload: ntex::http::Payload) -> IncomingBody {
    let (tx, mut rx) = mpsc::channel::<Res<ntex::util::Bytes>>(4);
    ntex::rt::spawn(async move {
      if let Some(c) = pre
        && tx.send(Ok(c)).await.is_err()
      {
        return;
      }
      while let Ok(permit) = tx.reserve().await {
        let next = payload.next();
        let closed = tx.closed();
        futures_util::pin_mut!(next, closed);
        let Some(c) = (match futures_util::future::select(next, closed).await {
          futures_util::future::Either::Left((item, _)) => item,
          futures_util::future::Either::Right(_) => break,
        }) else {
          break;
        };
        permit.send(c.map_err(|e| ServerError::internal(format!("payload read: {e}"))));
      }
    });
    IncomingBody::NativeStream(Box::pin(futures_util::stream::poll_fn(move |cx| rx.poll_recv(cx))))
  }

  async fn handle_ntex_request(state: Arc<ServerState>, snap: std::rc::Rc<WorkerDispatch>, mut nreq: ntex::http::Request) -> HttpResponse {
    let hbytes = if state.config.max_header_bytes > 0 { nreq.headers().iter().fold(0usize, |acc, (k, v)| acc.saturating_add(k.as_str().len() + v.as_bytes().len() + 4)) } else { 0 };
    if let Some((early, native)) = check_early_reject_native(&state, hbytes) {
      return encode_ntex_response(early, native);
    }
    let peer_ip = nreq.peer_addr().map(|a| a.ip());
    let inc = match poll_ntex_body_eager(nreq.take_payload()) {
      Ok(ready) => ready,
      Err((pre, payload)) => spawn_ntex_body_stream(pre, payload),
    };
    let uri = nreq.uri().path_and_query().as_str().to_owned();
    let headers = Headers::from_ntex(std::mem::take(nreq.headers_mut()));
    let req = Request::from_ntex(nreq.method().as_str(), uri, headers, inc, state.config.body_limit, peer_ip);
    let (resp, native) = execute_http_pipeline_native(&state, &snap.0, req, hbytes).await;
    encode_ntex_response(resp, native)
  }

  fn static_reason_phrase(text: &str) -> Option<&'static str> {
    static REASONS: LazyLock<std::collections::HashSet<&'static str>> =
      LazyLock::new(|| (100..=599).filter_map(|code| ntex::http::StatusCode::from_u16(code).ok().and_then(|s| s.canonical_reason())).collect());
    REASONS.get(text).copied()
  }

  type NtexBoxErr = std::rc::Rc<dyn std::error::Error>;

  fn encode_ntex_stream<S>(mut b: ntex::http::ResponseBuilder, stream: S, content_length: Option<u64>) -> HttpResponse
  where
    S: Stream<Item = Result<ntex::util::Bytes, std::io::Error>> + Unpin + 'static,
  {
    use ntex::http::body::{Body, SizedStream};
    match content_length {
      Some(len) => b.body(Body::from_message(SizedStream::new(len, stream.map(|x| x.map_err(|e| std::rc::Rc::new(e) as NtexBoxErr))))),
      None => b.streaming(stream),
    }
  }

  fn encode_ntex_response(resp: HttpResponseData, native: Option<NativeBody>) -> HttpResponse {
    use ntex::{
      http::body::{Body, SizedStream},
      util::Bytes as NB,
    };
    let status_code = resp.status_code();
    let mut b = HttpResponse::builder(status_code);
    if let Some(text) = resp.status_text.as_deref()
      && status_code.canonical_reason() != Some(text)
      && let Some(reason) = static_reason_phrase(text)
    {
      b.reason(reason);
    }
    let mut hdrs = resp.headers.into_ntex();
    let close = resp.force_close || hdrs.get_all(ntex::http::header::CONNECTION).any(|v| v.as_bytes().eq_ignore_ascii_case(b"close"));
    let (native_stream_cl, keep_zero_cl) = {
      let mut vals = hdrs.get_all(ntex::http::header::CONTENT_LENGTH);
      let single = vals.next().filter(|_| vals.next().is_none()).map(|v| v.as_bytes());
      let stream_cl = matches!(native, Some(NativeBody::Stream(_))).then(|| single.and_then(|b| std::str::from_utf8(b).ok()?.parse::<u64>().ok())).flatten();
      let keep_zero = native.is_none() && matches!(resp.body, FinalizedBody::Empty) && single == Some(b"0");
      (stream_cl, keep_zero)
    };
    if !keep_zero_cl {
      hdrs.remove(ntex::http::header::CONTENT_LENGTH);
    }
    let mut r = match native {
      Some(NativeBody::Bytes(nb)) => b.body(nb),
      Some(NativeBody::Stream(ns)) => encode_ntex_stream(b, ns.map(|x| x.map_err(|e| std::io::Error::other(e.to_string()))), native_stream_cl),
      None => match resp.body {
        FinalizedBody::Empty => b.build(),
        FinalizedBody::Head { content_length: Some(len) } => b.body(Body::from_message(SizedStream::new(len, futures_util::stream::empty::<Result<NB, NtexBoxErr>>()))),
        FinalizedBody::Head { content_length: None } => b.body(Body::None),
        FinalizedBody::Bytes(d) => b.body(bytes_to_native(d)),
        FinalizedBody::Stream { stream, content_length } => encode_ntex_stream(b, into_inner(stream).map(|x| x.map(bytes_to_native).map_err(|e| std::io::Error::other(e.to_string()))), content_length),
      },
    };
    extend_ntex_headers(r.headers_mut(), hdrs);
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

  pub const POSTCARD_CONTENT_TYPE: &str = "application/x-postcard";

  fn encode_envelope<T: Serialize + ?Sized>(value: &T, valid: Result<(), &'static str>) -> Result<Vec<u8>, postcard::Error> {
    valid.map_err(|_| postcard::Error::SerdeSerCustom)?;
    cordis_integrity::codec::encode_postcard(value)
  }
  fn decode_envelope<T: serde::de::DeserializeOwned>(bytes: &[u8], validate: impl FnOnce(&T) -> Result<(), &'static str>) -> Result<T, postcard::Error> {
    let value: T = cordis_integrity::codec::decode_postcard_bounded(bytes).map_err(|err| match err {
      cordis_integrity::codec::PostcardDecodeError::Postcard(e) => e,
      _ => postcard::Error::DeserializeBadEncoding,
    })?;
    validate(&value).map_err(|_| postcard::Error::DeserializeBadEncoding)?;
    Ok(value)
  }

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct HttpRequestEnvelope {
    pub method: String,
    pub url: String,
    pub path: String,
    pub query: Vec<(String, String)>,
    pub headers: Vec<(String, String)>,
    pub params: BTreeMap<String, String>,
    pub body: Vec<u8>,
  }
  impl HttpRequestEnvelope {
    impl_delegators! {
      pub fn header(&self, name: &str) -> Option<&str> => self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str());
      pub fn query_param(&self, name: &str) -> Option<&str> => self.query.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str());
      pub fn param(&self, name: &str) -> Option<&str> => self.params.get(name).map(String::as_str);
      pub fn text(&self) -> Result<&str, std::str::Utf8Error> => std::str::from_utf8(&self.body);
      pub fn postcard[T: serde::de::DeserializeOwned](&self) -> Result<T, cordis_integrity::codec::PostcardDecodeError> => cordis_integrity::codec::decode_postcard_bounded(&self.body);
      #[inline]
      pub fn validate_headers(&self) -> Result<(), &'static str> => cordis_http::validate_http_headers(&self.headers);
      pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> => encode_envelope(self, self.validate_headers());
      pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> => decode_envelope(bytes, Self::validate_headers);
    }
  }

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct HttpResponseEnvelope {
    pub status: u16,
    pub status_text: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
  }
  impl HttpResponseEnvelope {
    impl_delegators! {
      pub fn new(status: u16, body: Vec<u8>) -> Self => Self { status, status_text: String::new(), headers: vec![("content-type".into(), POSTCARD_CONTENT_TYPE.into())], body };
      pub fn ok(body: impl Into<Vec<u8>>) -> Self => Self::new(200, body.into());
      pub fn created(body: impl Into<Vec<u8>>) -> Self => Self::new(201, body.into());
      pub fn no_content() -> Self => Self { status: 204, status_text: String::new(), headers: Vec::new(), body: Vec::new() };
      pub fn bad_request(message: impl Into<String>) -> Self => Self::text(message).status(400);
      pub fn not_found(message: impl Into<String>) -> Self => Self::text(message).status(404);
      pub fn internal_error(message: impl Into<String>) -> Self => Self::text(message).status(500);
      pub fn status(mut self, status: u16) -> Self => { self.status = status; self };
      pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self => { self.headers.push((name.into(), value.into())); self };
      pub fn ok_postcard[T: Serialize + ?Sized](value: &T) -> Result<Self, postcard::Error> => Ok(Self::new(200, cordis_integrity::codec::encode_postcard(value)?));
      pub fn text(body: impl Into<String>) -> Self => Self { status: 200, status_text: String::new(), headers: vec![("content-type".into(), "text/plain;charset=UTF-8".into())], body: body.into().into_bytes() };
      #[inline]
      pub fn validate_headers(&self) -> Result<(), &'static str> => { if !cordis_http::is_valid_http_header_value(&self.status_text) { return Err("invalid HTTP status text"); } cordis_http::validate_http_headers(&self.headers) };
      pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> => encode_envelope(self, self.validate_headers());
      pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> => decode_envelope(bytes, Self::validate_headers);
    }
  }

  macro_rules! cfg_disabled {
    ($($t:ty),*) => { $(impl $t { pub fn disabled() -> Self { Self { enabled: false, ..Self::default() } } })* };
  }

  pub use cordis_http::CompressionEncoding;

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
    impl_delegators! {
      pub fn new(port: u16) -> Self => Self { port, ..Self::default() };
      pub fn with_tls(mut self, tls: ServerTlsConfig) -> Self => { self.tls = Some(tls); self };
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
  impl_from!(&str => RouteOptionValue : |s| Self::String(s.to_owned()));

  #[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
  pub struct RouteOptions {
    pub body_limit: Option<BodyLimit>,
    pub metadata: BTreeMap<String, RouteOptionValue>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
  }
  impl RouteOptions {
    impl_delegators! {
      pub fn new() -> Self => Self::default();
      pub fn with_body_limit(mut self, l: BodyLimit) -> Self => { self.body_limit = Some(l); self };
      pub fn with_timeout_ms(mut self, timeout_ms: u64) -> Self => { self.timeout_ms = Some(timeout_ms); self };
      pub fn with_meta(mut self, k: impl Into<String>, v: impl Into<RouteOptionValue>) -> Self => { self.metadata.insert(k.into(), v.into()); self };
      pub fn merge_overrides(&mut self, o: &Self) => { self.body_limit = o.body_limit.or(self.body_limit); self.timeout_ms = o.timeout_ms.or(self.timeout_ms); for (k, v) in &o.metadata { self.metadata.insert(k.clone(), v.clone()); } };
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
    impl_delegators! {
      pub fn new(status: u16, msg: Option<impl Into<String>>) -> Self => Self { status, message: msg.map(Into::into).unwrap_or_else(|| default_status_message(status).to_owned()), code: None, headers: Vec::new() };
      pub fn with_code(mut self, code: impl Into<String>) -> Self => { self.code = Some(code.into()); self };
      pub fn with_header(mut self, k: impl Into<String>, v: impl Into<String>) -> Self => { self.headers.push((k.into(), v.into())); self };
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
  macro_rules! server_error_ctors {
    ($($name:ident => $status:literal),* $(,)?) => {
      $(pub fn $name(msg: impl Into<String>) -> Self { Self::http($status, msg) })*
    };
  }
  impl ServerError {
    pub fn internal(m: impl Into<String>) -> Self {
      Self::Internal(m.into())
    }
    pub fn http(status: u16, msg: impl Into<String>) -> Self {
      Self::Http(HttpError::new(status, Some(msg)))
    }
    server_error_ctors!(
      bad_request => 400,
      unauthorized => 401,
      forbidden => 403,
      not_found => 404,
      method_not_allowed => 405,
      request_timeout => 408,
      conflict => 409,
      payload_too_large => 413,
      unsupported_media_type => 415,
      unprocessable_entity => 422,
      too_many_requests => 429,
      bad_gateway => 502,
      service_unavailable => 503,
      gateway_timeout => 504,
    );
    pub fn with_code(mut self, code: impl Into<String>) -> Self {
      if let Self::Http(ref mut e) = self {
        e.code = Some(code.into());
      }
      self
    }
    pub fn with_header(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
      if let Self::Http(ref mut e) = self {
        e.headers.push((k.into(), v.into()));
      }
      self
    }
  }
  impl_from!(
    HttpError => ServerError : |e| Self::Http(e);
    postcard::Error => ServerError : |e| Self::Internal(format!("postcard error: {e}"));
    CoreError => ServerError : |v| match v { CoreError::Panic(m) => Self::Internal(m), o => Self::Core(o) };
    std::convert::Infallible => ServerError : |v| match v {}
  );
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
  ev!(ServerRouteRequestEvent, "server/route-request", AsyncCascadeMode, Result<Option<HttpResponseData>, ServerError>, ServerRouteRequestPayload { req: Request, res: Response, route: Arc<RouteDescriptor> });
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
    let tls_err = |e: &dyn std::fmt::Display| ServerError::internal(e.to_string());
    let prov = cordis_http::pq_crypto_provider(cfg.require_pq_kex);
    let id = match (&cfg.cert_chain_pem, &cfg.private_key_pem, &cfg.private_key_der) {
      (Some(c), Some(k), _) => Identity::from_pem_with_provider(c, k, Arc::clone(&prov)).map_err(|e| tls_err(&e))?,
      (None, None, Some(k)) if !cfg.cert_chain_der.is_empty() => {
        let s: Vec<_> = cfg.cert_chain_der.iter().map(Vec::as_slice).collect();
        Identity::from_der_with_provider(&s, k, Arc::clone(&prov)).map_err(|e| tls_err(&e))?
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
      for cert in cordis_http::parse_pem_certs(pem).map_err(|e| tls_err(&e))? {
        cas.push(Certificate::from_der(cert.to_vec()).map_err(|e| tls_err(&e))?);
      }
    }
    for der in &cfg.client_ca_der {
      cas.push(Certificate::from_der(der.clone()).map_err(|e| tls_err(&e))?);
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

  #[cfg(all(not(target_arch = "wasm32"), any(feature = "acl", feature = "cors", feature = "rate-limit")))]
  macro_rules! on_request {
    ($ctx:expr, $f:expr) => {
      $ctx.events().on_cascade_async::<crate::ServerRequestEvent, _>($f, Default::default())
    };
  }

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
      if s.is_empty() || s.bytes().any(|b| b == b',' || b.is_ascii_whitespace() || b.is_ascii_control()) {
        return None;
      }
      if s.starts_with('[') {
        return parse_bracketed_ipv6(s).map(|(ip, _)| normalize_ip(std::net::IpAddr::V6(ip)).to_string());
      }
      if let Ok(ip) = s.parse::<std::net::Ipv6Addr>() {
        return Some(normalize_ip(std::net::IpAddr::V6(ip)).to_string());
      }
      let host = normalize_hostname(split_host_port(s)?.0);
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
      fn matches(&self, host: &str) -> bool {
        if self.any || self.exact.contains(host) {
          return true;
        }
        if self.suffixes.is_empty() {
          return false;
        }
        let mut rest = host;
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
        norm(raw).is_some_and(|h| (self.allow_all || self.allow.matches(&h)) && !self.deny.matches(&h))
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
      let matcher = cfg.compile();
      on_request!(ctx, move |p, next| {
        let mut hosts = p.req.headers().get_all_iter("host");
        if hosts.next().is_some_and(|h| hosts.next().is_none() && matcher.allows_host(h)) { next() } else { Box::pin(std::future::ready(Ok(Err(crate::ServerError::not_found("Not Found"))))) }
      })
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
        Self {
          origin: OriginPolicy::Any,
          methods: ["GET", "HEAD", "PUT", "PATCH", "POST", "DELETE"].map(Into::into).to_vec(),
          allowed_headers: None,
          exposed_headers: vec![],
          credentials: false,
          max_age: None,
          preflight_continue: false,
          options_success_status: 204,
        }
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
      fn is_valid_reflect_origin(origin: &str) -> bool {
        if origin.is_empty() || origin.bytes().any(|b| b <= 0x20 || b >= 0x7f || matches!(b, b',' | b'\\' | b'@' | b'?' | b'#')) {
          return false;
        }
        let Some(authority) = origin.strip_prefix("https://").or_else(|| origin.strip_prefix("http://")) else {
          return false;
        };
        if authority.is_empty() || authority.contains('/') {
          return false;
        }
        url::Url::parse(origin).is_ok_and(|u| {
          matches!(u.scheme(), "http" | "https") && u.has_host() && u.username().is_empty() && u.password().is_none() && u.path() == "/" && u.query().is_none() && u.fragment().is_none()
        })
      }
      fn match_origin<'a>(&self, origin: &'a str) -> Option<&'a str> {
        match &self.origin {
          CompiledOrigin::Any => Some("*"),
          CompiledOrigin::Reflect => Self::is_valid_reflect_origin(origin).then_some(origin),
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
      let cfg = CompiledCors::new(cfg);
      on_request!(ctx, move |p, next| {
        let origin = p.req.headers().get_cow("origin");
        let matched_origin = origin.as_deref().and_then(|o| cfg.match_origin(o));
        let is_preflight = matched_origin.is_some() && p.req.method() == "OPTIONS" && p.req.headers().get_first("access-control-request-method").is_some();
        let req_hdrs = if is_preflight && cfg.allowed_headers.is_none() { p.req.headers().get_cow("access-control-request-headers") } else { None };
        if let Some(ref h) = req_hdrs
          && (!cordis_http::is_valid_http_field_value(h) || !h.is_ascii() || h.contains('\t'))
        {
          if cfg.varies_by_origin() {
            p.res.append_header("vary", "Origin");
          }
          return Box::pin(std::future::ready(Ok(Err(crate::HttpError::new(400, Some("Invalid Access-Control-Request-Headers")).into()))));
        }
        let mut short_circuit = false;
        if cfg.varies_by_origin() || matched_origin.is_some() {
          p.res.with_data(|d, fin| {
            if cfg.varies_by_origin() {
              d.headers.append_str("vary", "Origin");
            }
            let Some(o) = matched_origin else {
              return;
            };
            d.headers.set_str("access-control-allow-origin", o);
            if cfg.credentials {
              d.headers.set_str("access-control-allow-credentials", "true");
            }
            if let Some(ref exposed) = cfg.exposed_headers {
              d.headers.set_str("access-control-expose-headers", exposed);
            }
            if is_preflight {
              d.headers.set_str("access-control-allow-methods", &cfg.methods);
              if let Some(ref ah) = cfg.allowed_headers {
                d.headers.set_str("access-control-allow-headers", ah);
              } else {
                d.headers.append_str("vary", "Access-Control-Request-Headers");
                if let Some(ref h) = req_hdrs {
                  d.headers.set_str("access-control-allow-headers", h);
                }
              }
              if let Some(ref ma) = cfg.max_age {
                d.headers.set_str("access-control-max-age", ma);
              }
              if !cfg.preflight_continue {
                d.set_status(cfg.options_success_status);
                (d.body, *fin) = (crate::FinalizedBody::Empty, true);
                short_circuit = true;
              }
            }
          });
        }
        if short_circuit { Box::pin(std::future::ready(Ok(Ok(())))) } else { next() }
      })
      .map_err(Into::into)
    }
  }

  #[cfg(feature = "forwarded")]
  pub mod forwarded {
    pub use cordis_http::IpRange;
    use cordis_http::{normalize_ip, parse_bracketed_ipv6, split_host_port};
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
            let v4 = |a, b, c, d, p| IpRange::new(IpAddr::V4(Ipv4Addr::new(a, b, c, d)), p);
            let v6 = |ip, p| IpRange::new(IpAddr::V6(ip), p);
            let mut ranges = Vec::with_capacity(list.len());
            for e in list {
              match e.trim().to_ascii_lowercase().as_str() {
                "loopback" => ranges.extend([v4(127, 0, 0, 0, 8), v6(Ipv6Addr::LOCALHOST, 128)]),
                "linklocal" => ranges.extend([v4(169, 254, 0, 0, 16), v6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10)]),
                "uniquelocal" => ranges.extend([v4(10, 0, 0, 0, 8), v4(172, 16, 0, 0, 12), v4(192, 168, 0, 0, 16), v6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7)]),
                other => ranges.extend(IpRange::parse(other)),
              }
            }
            CompiledTrustProxy::Ranges(CompiledRanges::from_ranges(ranges))
          }
        };
        Self(inner)
      }
      #[cfg(all(not(target_arch = "wasm32"), feature = "rate-limit"))]
      pub(super) fn needs_xff(&self) -> bool {
        !matches!(self.0, CompiledTrustProxy::None)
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
            let Some(ip) = parse_ip(token) else { break };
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
    use std::collections::{HashMap, hash_map::RandomState};
    use std::{
      hash::BuildHasher,
      sync::{Arc, Mutex},
      time::{Duration, Instant},
    };

    const SHARDS: usize = 16;
    const MAX_EXPIRED_POPS_PER_CHECK: usize = 4;
    const NONE: u32 = u32::MAX;
    struct Entry {
      key: Arc<str>,
      cnt: u64,
      exp: Instant,
      prev: u32,
      next: u32,
      exp_prev: u32,
      exp_next: u32,
      throttled: bool,
    }
    #[derive(Clone, Copy)]
    struct IntrusiveList {
      head: u32,
      tail: u32,
    }
    impl Default for IntrusiveList {
      fn default() -> Self {
        Self { head: NONE, tail: NONE }
      }
    }
    struct Shard {
      cap: usize,
      index: HashMap<Arc<str>, u32>,
      entries: Vec<Option<Entry>>,
      free: Vec<u32>,
      active: IntrusiveList,
      throttled: IntrusiveList,
      by_exp: IntrusiveList,
    }
    #[derive(Clone, Copy)]
    enum ListKind {
      Active,
      Throttled,
      ByExp,
    }
    impl Entry {
      fn links_mut(&mut self, kind: ListKind) -> (&mut u32, &mut u32) {
        match kind {
          ListKind::ByExp => (&mut self.exp_prev, &mut self.exp_next),
          ListKind::Active | ListKind::Throttled => (&mut self.prev, &mut self.next),
        }
      }
    }
    impl Shard {
      fn new(cap: usize) -> Self {
        Self {
          cap: cap.min(u32::MAX as usize - 1),
          index: HashMap::new(),
          entries: Vec::new(),
          free: Vec::new(),
          active: IntrusiveList::default(),
          throttled: IntrusiveList::default(),
          by_exp: IntrusiveList::default(),
        }
      }
      fn list_mut(&mut self, kind: ListKind) -> &mut IntrusiveList {
        match kind {
          ListKind::Active => &mut self.active,
          ListKind::Throttled => &mut self.throttled,
          ListKind::ByExp => &mut self.by_exp,
        }
      }
      fn push_back(&mut self, kind: ListKind, slot: u32) {
        let prev = self.list_mut(kind).tail;
        if let Some(e) = self.entries[slot as usize].as_mut() {
          if !matches!(kind, ListKind::ByExp) {
            e.throttled = matches!(kind, ListKind::Throttled);
          }
          let (ep, en) = e.links_mut(kind);
          (*ep, *en) = (prev, NONE);
        }
        if prev != NONE {
          if let Some(pe) = self.entries[prev as usize].as_mut() {
            *pe.links_mut(kind).1 = slot;
          }
        } else {
          self.list_mut(kind).head = slot;
        }
        self.list_mut(kind).tail = slot;
      }
      fn unlink(&mut self, kind: ListKind, slot: u32) {
        let Some((kind, prev, next)) = self.entries[slot as usize].as_mut().map(|e| {
          let resolved = match kind {
            ListKind::ByExp => ListKind::ByExp,
            _ if e.throttled => ListKind::Throttled,
            _ => ListKind::Active,
          };
          let (ep, en) = e.links_mut(resolved);
          let out = (resolved, *ep, *en);
          (*ep, *en) = (NONE, NONE);
          out
        }) else {
          return;
        };
        if prev != NONE {
          if let Some(pe) = self.entries[prev as usize].as_mut() {
            *pe.links_mut(kind).1 = next;
          }
        } else {
          self.list_mut(kind).head = next;
        }
        if next != NONE {
          if let Some(ne) = self.entries[next as usize].as_mut() {
            *ne.links_mut(kind).0 = prev;
          }
        } else {
          self.list_mut(kind).tail = prev;
        }
      }
      fn remove_slot(&mut self, slot: u32) {
        self.unlink(ListKind::Active, slot);
        self.unlink(ListKind::ByExp, slot);
        if let Some(entry) = self.entries[slot as usize].take() {
          self.index.remove(&entry.key);
          self.free.push(slot);
        }
      }
      fn pop_expired(&mut self, now: Instant) {
        for _ in 0..MAX_EXPIRED_POPS_PER_CHECK {
          let slot = self.by_exp.head;
          if slot == NONE || self.entries[slot as usize].as_ref().is_some_and(|e| now < e.exp) {
            break;
          }
          self.remove_slot(slot);
        }
      }
      fn evict_one(&mut self, throttled: bool) -> bool {
        let slot = if throttled { self.throttled.head } else { self.active.head };
        if slot == NONE {
          return false;
        }
        self.remove_slot(slot);
        true
      }
      fn init_window(&mut self, slot: u32, now: Instant, max: u64, win: Duration) -> RateLimitResult {
        let (exp, allowed) = (now + win, max > 0);
        let init_cnt = u64::from(allowed);
        if let Some(e) = self.entries[slot as usize].as_mut() {
          (e.cnt, e.exp) = (init_cnt, exp);
        }
        self.push_back(if init_cnt >= max { ListKind::Throttled } else { ListKind::Active }, slot);
        self.push_back(ListKind::ByExp, slot);
        RateLimitResult { allowed, limit: max, remaining: max.saturating_sub(init_cnt), reset_secs: exp.saturating_duration_since(now).as_secs().max(1) }
      }
      fn check(&mut self, key: &str, now: Instant, max: u64, win: Duration) -> RateLimitResult {
        self.pop_expired(now);
        if let Some(&slot) = self.index.get(key) {
          if let Some(e) = self.entries[slot as usize].as_mut()
            && now < e.exp
          {
            let allowed = e.cnt < max;
            e.cnt += u64::from(allowed);
            let moved = allowed && e.cnt == max && !e.throttled;
            let res = RateLimitResult { allowed, limit: max, remaining: max.saturating_sub(e.cnt), reset_secs: e.exp.saturating_duration_since(now).as_secs().max(1) };
            if moved {
              self.unlink(ListKind::Active, slot);
              self.push_back(ListKind::Throttled, slot);
            }
            return res;
          }
          self.unlink(ListKind::Active, slot);
          self.unlink(ListKind::ByExp, slot);
          return self.init_window(slot, now, max, win);
        }
        if self.index.len() >= self.cap && !self.evict_one(false) {
          self.evict_one(true);
        }
        let owned: Arc<str> = Arc::from(key);
        let entry = Entry { key: Arc::clone(&owned), cnt: 0, exp: now, prev: NONE, next: NONE, exp_prev: NONE, exp_next: NONE, throttled: false };
        let slot = if let Some(s) = self.free.pop() {
          self.entries[s as usize] = Some(entry);
          s
        } else {
          let s = self.entries.len() as u32;
          self.entries.push(Some(entry));
          s
        };
        self.index.insert(owned, slot);
        self.init_window(slot, now, max, win)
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
        let shards = std::array::from_fn(|i| Mutex::new(Shard::new((t / SHARDS + usize::from(i < t % SHARDS)).max(1))));
        Self { max: cfg.max, window: Duration::from_millis(cfg.window_ms.max(1)), hasher: RandomState::new(), shards }
      }
      pub fn check_at(&self, key: &str, now: Instant) -> RateLimitResult {
        if self.max == 0 {
          return RateLimitResult { allowed: false, limit: 0, remaining: 0, reset_secs: self.window.as_secs().max(1) };
        }
        let i = (self.hasher.hash_one(key) as usize) & (SHARDS - 1);
        lock(&self.shards[i]).check(key, now, self.max, self.window)
      }
      pub fn check(&self, key: &str) -> RateLimitResult {
        self.check_at(key, Instant::now())
      }
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub fn register(ctx: &cordis_core::Context, cfg: RateLimitConfig) -> Result<cordis_core::Disposable, crate::ServerError> {
      use ntex::http::header::{HeaderName, HeaderValue};
      let trust_proxy = cfg.trust_proxy.compile();
      let limit_str = cfg.max.to_string();
      let limit_val = HeaderValue::from_bytes(limit_str.as_bytes()).unwrap_or_else(|_| HeaderValue::from_static("0"));
      let (h_limit, h_remaining, h_reset) = (HeaderName::from_static("x-ratelimit-limit"), HeaderName::from_static("x-ratelimit-remaining"), HeaderName::from_static("x-ratelimit-reset"));
      let st = Arc::new((RateLimitStore::new(&cfg), trust_proxy, cfg, h_limit, h_remaining, h_reset, limit_val, limit_str));
      on_request!(ctx, move |p, next| {
        let mut ip_buf = [0u8; 45];
        let key = match p.req.remote_ip() {
          Some(ip) => {
            let xff = st.1.needs_xff().then(|| p.req.headers().get_cow("x-forwarded-for")).flatten();
            std::str::from_utf8(crate::fmt_stack(st.1.resolve_client_ip(ip, xff.as_deref()), &mut ip_buf)).unwrap_or("unknown")
          }
          None => "unknown",
        };
        let r = st.0.check(key);
        if r.allowed {
          if st.2.add_headers {
            let (mut rem_buf, mut rst_buf) = ([0u8; 20], [0u8; 20]);
            let rem_val = HeaderValue::from_bytes(crate::fmt_stack(r.remaining, &mut rem_buf)).unwrap_or_else(|_| HeaderValue::from_static("0"));
            let rst_val = HeaderValue::from_bytes(crate::fmt_stack(r.reset_secs, &mut rst_buf)).unwrap_or_else(|_| HeaderValue::from_static("1"));
            p.res.with_headers(|h| {
              h.set_ntex_header(st.3.clone(), st.6.clone());
              h.set_ntex_header(st.4.clone(), rem_val);
              h.set_ntex_header(st.5.clone(), rst_val);
            });
          }
          return next();
        }
        let mut err = crate::HttpError::new(429, Some(st.2.error_message.clone())).with_code("RATE_LIMITED");
        if st.2.add_headers {
          err.headers.extend([("x-ratelimit-limit".into(), st.7.clone()), ("x-ratelimit-remaining".into(), "0".into()), ("retry-after".into(), r.reset_secs.to_string())]);
        }
        Box::pin(std::future::ready(Ok(Err(err.into()))))
      })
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
      let Some(spec) = hdr.trim().strip_prefix("bytes=") else { return Ok(None) };
      if spec.contains(',') {
        return Ok(None);
      }
      let (s, e) = spec.split_once('-').filter(|_| total > 0).ok_or("range")?;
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
      use crate::http::{format_http_date, if_range_matches, is_fresh};
      use crate::native_rt::prefix_from_path;
      use crate::{HttpResponseData, HttpRoute, Request, Response, RouteNext, RouteOptions, Server, ServerError};
      use bytes::Bytes;
      use cordis_core::Context;
      use cordis_fs::{EntryType, Fs, FsError, FsErrorCode, FsIntercept, FsPermissionSet, ResolveAndStatResult, StatOptions, Stats, glob::GlobMatcher};
      use futures_util::StreamExt;
      use std::{borrow::Cow, sync::Arc};
      use tokio::sync::OnceCell;
      use url::Url;

      const INLINE_STATIC_LIMIT: u64 = 64 * 1024;

      fn negotiate_precompressed(header: &str) -> &'static [(&'static str, &'static str)] {
        let (br, gzip) = crate::encoding_q_pair(header, "br", "gzip");
        match (br > 0.0, gzip > 0.0) {
          (true, true) if gzip > br => &[("gzip", ".gz"), ("br", ".br")],
          (true, true) => &[("br", ".br"), ("gzip", ".gz")],
          (true, false) => &[("br", ".br")],
          (false, true) => &[("gzip", ".gz")],
          (false, false) => &[],
        }
      }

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
        cache_control_val: Option<String>,
        excludes: GlobMatcher,
        has_excludes: bool,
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
        let has_excludes = !cfg.exclude.is_empty();
        let cache_control_val = cfg.cache_control.then(|| {
          let imm = if cfg.immutable { ", immutable" } else { "" };
          format!("public, max-age={}{imm}", cfg.max_age)
        });
        let st = Arc::new(State { fs, root, cached_root: OnceCell::new(), prefix, excludes: GlobMatcher::new(&cfg.exclude), has_excludes, cache_control_val, cfg });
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
      enum OpenedStatic {
        Empty,
        Inline(crate::NativeBytes),
        Stream(crate::NativeBytes, cordis_fs::ByteStream),
      }
      fn apply_common_headers(h: &mut crate::Headers, st: &State, etag: Option<&str>, last_mod: Option<&str>, pre: Option<&'static str>) {
        if let Some(e) = etag {
          h.set_str("etag", e);
        }
        if let Some(d) = last_mod {
          h.set_str("last-modified", d);
        }
        if let Some(ref cc) = st.cache_control_val {
          h.set_str("cache-control", cc);
        }
        for (k, v) in &st.cfg.headers {
          h.set_str(k, v);
        }
        if let Some(enc) = pre {
          h.set_str("content-encoding", enc);
        }
        if st.cfg.precompressed {
          h.append_vary_accept_encoding();
        }
      }
      async fn map_fs_error(code: FsErrorCode, fallthrough: bool, next: RouteNext) -> Result<Option<HttpResponseData>, ServerError> {
        let status = match code {
          FsErrorCode::NotFound if fallthrough => return next().await,
          FsErrorCode::NotFound => 404,
          FsErrorCode::PermissionDenied | FsErrorCode::InterceptDenied | FsErrorCode::NotSupported | FsErrorCode::CrossesDevices => 403,
          FsErrorCode::InvalidPath => 400,
          _ => 500,
        };
        Ok(Some(HttpResponseData::new(status, Bytes::new())))
      }
      async fn open_static_body(fs: &Fs, url: Url, range: Option<(u64, u64)>, expected_len: u64, is_head: bool, version: Option<String>) -> Result<OpenedStatic, FsError> {
        if is_head || expected_len == 0 {
          return Ok(OpenedStatic::Empty);
        }
        let ver_err = |msg| FsError::new(FsErrorCode::VersionMismatch, None, msg);
        let mut strm = fs.file(url).and_then(|mut f| {
          if let Some((a, b)) = range {
            f = f.slice(Some(a as i64), Some((b + 1) as i64));
          }
          f.stream_with(version)
        })?;
        match strm.next().await {
          Some(Ok(first)) if first.len() as u64 > expected_len => Err(ver_err("static file grew during read")),
          Some(Ok(first)) if first.len() as u64 == expected_len => {
            while let Some(item) = strm.next().await {
              if !item?.is_empty() {
                return Err(ver_err("static file grew during read"));
              }
            }
            Ok(OpenedStatic::Inline(crate::NativeBytes::from(first)))
          }
          Some(Ok(first)) if expected_len <= INLINE_STATIC_LIMIT => {
            let mut buf = ntex::util::BytesMut::with_capacity(expected_len as usize);
            buf.extend_from_slice(&first);
            while let Some(item) = strm.next().await {
              let chunk = item?;
              if (buf.len() as u64).saturating_add(chunk.len() as u64) > expected_len {
                return Err(ver_err("static file grew during read"));
              }
              buf.extend_from_slice(&chunk);
            }
            if buf.len() as u64 != expected_len {
              return Err(ver_err("static file shrank during read"));
            }
            Ok(OpenedStatic::Inline(buf.freeze()))
          }
          Some(Ok(first)) => Ok(OpenedStatic::Stream(crate::NativeBytes::from(first), strm)),
          Some(Err(e)) => Err(e),
          None => Err(ver_err("static file truncated during read")),
        }
      }
      fn exact_length_stream(first: crate::NativeBytes, rest: cordis_fs::ByteStream, expected_len: u64) -> crate::BoxNativeByteStream {
        let remaining = expected_len.saturating_sub(first.len() as u64);
        Box::pin(futures_util::stream::unfold((Some(first), Some(rest), remaining), |(first, rest, mut rem)| async move {
          if let Some(chunk) = first {
            return Some((Ok(chunk), (None, rest, rem)));
          }
          let mut strm = rest?;
          loop {
            match strm.next().await {
              Some(Ok(chunk)) if chunk.is_empty() => continue,
              Some(Ok(chunk)) if chunk.len() as u64 > rem => {
                return Some((Err(ServerError::internal("static file grew during transfer")), (None, None, 0)));
              }
              Some(Ok(chunk)) => {
                rem -= chunk.len() as u64;
                let next_strm = (rem > 0).then_some(strm);
                return Some((Ok(crate::NativeBytes::from(chunk)), (None, next_strm, rem)));
              }
              Some(Err(e)) => return Some((Err(ServerError::internal(e.to_string())), (None, None, 0))),
              None if rem > 0 => return Some((Err(ServerError::internal("static file truncated during transfer")), (None, None, 0))),
              None => return None,
            }
          }
        }))
      }
      fn decode_rel<'a>(s: &'a str) -> Option<Cow<'a, str>> {
        if s.contains('%') { cordis_fs::decode_percent_strict(s).map(Cow::Owned) } else { Some(Cow::Borrowed(s)) }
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
        let Some(dec) = decode_rel(sub_path) else {
          return reject(400, next).await;
        };
        let rel = dec.trim_start_matches('/');
        if rel.split('/').any(|s| s == ".." || s.contains('\\') || s.contains('\0')) {
          return reject(400, next).await;
        }
        let segs: Vec<&str> = rel.split('/').filter(|s| !s.is_empty() && *s != ".").collect();
        if let Err(e) = check_segments_access(&segs, &st.excludes, st.has_excludes, st.cfg.dotfiles) {
          return if e.code == FsErrorCode::PermissionDenied { empty(403) } else { reject(404, next).await };
        }
        let Ok(cached) = cached_root(st).await else { return empty(500) };
        let pre_encs = if st.cfg.precompressed
          && let Some(ae) = req.headers().get_cow("accept-encoding")
        {
          negotiate_precompressed(&ae)
        } else {
          &[]
        };
        let rctx = ResolveCtx { st, cached, pre_encs };
        let mut attempt = 0u8;
        let mut etag_buf = [0u8; 64];
        let (logical, s, pre, etag_len, last_mod, range, opened) = loop {
          let target = rctx.resolve(&segs, raw_path.ends_with('/'), st.cfg.redirect && !raw_path.ends_with('/')).await;
          let (logical, url, mut s, pre) = match target {
            Ok(ResolveOutcome::RedirectDir) => {
              let mut loc = format!("/{}/", raw_path.trim_start_matches('/'));
              if let Some((_, q)) = req.url().split_once('?') {
                loc.push('?');
                loc.push_str(q);
              }
              res.finish_empty(301, |h| h.set("location", loc));
              return Ok(None);
            }
            Ok(ResolveOutcome::File(f)) => (f.logical, f.canonical, f.stats, f.precompressed),
            Err(e) if matches!(e.code, FsErrorCode::Unknown | FsErrorCode::Busy) && attempt < 4 => {
              attempt += 1;
              continue;
            }
            Err(e) => return map_fs_error(e.code, st.cfg.fallthrough, next).await,
          };
          let etag_len = st.cfg.etag.then(|| {
            let mtime = s.mtime_ms.max(0) as u64;
            match pre {
              Some(enc) => crate::fmt_stack(format_args!("W/\"{:x}-{mtime:x}-{enc}\"", s.size), &mut etag_buf).len(),
              None => crate::fmt_stack(format_args!("W/\"{:x}-{mtime:x}\"", s.size), &mut etag_buf).len(),
            }
          });
          let etag = etag_len.and_then(|n| std::str::from_utf8(&etag_buf[..n]).ok());
          let last_mod = (st.cfg.last_modified && s.mtime_ms >= 0).then(|| format_http_date((s.mtime_ms / 1000) as u64)).flatten();
          if is_fresh(req.headers(), etag, if st.cfg.last_modified { Some(s.mtime_ms) } else { None }) {
            res.finish_empty(304, |h| apply_common_headers(h, st, etag, last_mod.as_deref(), pre));
            return Ok(None);
          }
          let range = match (st.cfg.accept_ranges, req.headers().get_cow("range")) {
            (true, Some(rh)) if if_range_matches(req.headers(), etag, last_mod.is_some().then_some(s.mtime_ms)) => match parse_single_byte_range(&rh, s.size) {
              Ok(r) => r,
              Err(_) => {
                let mut cr_buf = [0u8; 32];
                let cr = std::str::from_utf8(crate::fmt_stack(format_args!("bytes */{}", s.size), &mut cr_buf)).unwrap_or("bytes */0");
                res.finish_empty(416, |h| h.set_str("content-range", cr));
                return Ok(None);
              }
            },
            _ => None,
          };
          let expected_len = range.map_or(s.size, |(a, b)| b - a + 1);
          match open_static_body(&cached.confined_fs, url, range, expected_len, req.method() == "HEAD", s.version.take()).await {
            Ok(opened) => break (logical, s, pre, etag_len, last_mod, range, opened),
            Err(e) if matches!(e.code, FsErrorCode::Unknown | FsErrorCode::Busy | FsErrorCode::VersionMismatch) && attempt < 4 => {
              attempt += 1;
              continue;
            }
            Err(e) => return map_fs_error(e.code, st.cfg.fallthrough, next).await,
          }
        };
        let etag = etag_len.and_then(|n| std::str::from_utf8(&etag_buf[..n]).ok());
        let expected_len = range.map_or(s.size, |(a, b)| b - a + 1);
        let (mut cl_buf, mut cr_buf) = ([0u8; 20], [0u8; 72]);
        let cl_str = std::str::from_utf8(crate::fmt_stack(expected_len, &mut cl_buf)).unwrap_or("0");
        let native_body = match opened {
          OpenedStatic::Empty => None,
          OpenedStatic::Inline(b) => (!b.is_empty()).then_some(crate::NativeBody::Bytes(b)),
          OpenedStatic::Stream(first, rest) => Some(crate::NativeBody::Stream(exact_length_stream(first, rest, expected_len))),
        };
        {
          let mut g = cordis_core::lock::lock(&res.inner);
          let d = &mut g.data;
          apply_common_headers(&mut d.headers, st, etag, last_mod.as_deref(), pre);
          d.headers.set_str("content-type", mime_type_for_path(logical.path()));
          if st.cfg.accept_ranges {
            d.headers.set_str("accept-ranges", "bytes");
          }
          if let Some((a, b)) = range {
            d.set_status(206);
            if let Ok(cr) = std::str::from_utf8(crate::fmt_stack(format_args!("bytes {a}-{b}/{}", s.size), &mut cr_buf)) {
              d.headers.set_str("content-range", cr);
            }
          }
          d.headers.set_str("content-length", cl_str);
          g.set_native(native_body);
        }
        Ok(None)
      }
      struct FileCandidate {
        url: Url,
        logical: Option<Url>,
        precompressed: Option<&'static str>,
      }
      impl FileCandidate {
        fn logical_url(&self) -> &Url {
          self.logical.as_ref().unwrap_or(&self.url)
        }
        fn into_logical(self) -> Url {
          self.logical.unwrap_or(self.url)
        }
      }
      fn push_file_variants(out: &mut Vec<FileCandidate>, logical: Url, pre_encs: &[(&'static str, &'static str)]) {
        for &(enc, ext) in pre_encs {
          if let Some(url) = append_ext(&logical, ext) {
            out.push(FileCandidate { url, logical: Some(logical.clone()), precompressed: Some(enc) });
          }
        }
        out.push(FileCandidate { url: logical, logical: None, precompressed: None });
      }
      fn check_segments_access(segs: &[&str], excludes: &GlobMatcher, has_excludes: bool, dotfiles: DotfilesPolicy) -> Result<(), FsError> {
        if dotfiles != DotfilesPolicy::Allow {
          for &s in segs {
            if s.starts_with('.') {
              return Err(FsError::new(if dotfiles == DotfilesPolicy::Deny { FsErrorCode::PermissionDenied } else { FsErrorCode::NotFound }, None, "dotfile"));
            }
          }
        }
        if has_excludes
          && match segs {
            [] => excludes.is_match(""),
            [only] => excludes.is_match(only),
            _ => excludes.is_match(&segs.join("/")),
          }
        {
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
          let (root_str, root_trimmed) = (self.cached.root.as_str(), self.cached.root.as_str().trim_end_matches('/'));
          let check_one = |url: &Url| {
            let url_str = url.as_str();
            let encoded_rel = if let Some(rel) = url_str.strip_prefix(root_str) {
              rel
            } else if url_str == root_trimmed {
              return check_segments_access(&[], &self.st.excludes, self.st.has_excludes, self.st.cfg.dotfiles);
            } else {
              return Err(FsError::new(FsErrorCode::NotFound, None, "excluded"));
            };
            let decoded = decode_rel(encoded_rel).ok_or_else(|| FsError::new(FsErrorCode::NotFound, None, "excluded"))?;
            let segs: Vec<&str> = decoded.split('/').filter(|s| !s.is_empty() && *s != ".").collect();
            check_segments_access(&segs, &self.st.excludes, self.st.has_excludes, self.st.cfg.dotfiles)
          };
          check_one(logical)?;
          if canonical.as_str() != logical.as_str() {
            check_one(canonical)?;
          }
          Ok(())
        }
        async fn eval_candidates(&self, list: Vec<FileCandidate>, results: Vec<Result<ResolveAndStatResult, FsError>>) -> Result<Option<ResolveOutcome>, FsError> {
          let mut extra: Option<std::vec::IntoIter<Result<ResolveAndStatResult, FsError>>> = None;
          let mut results_it = results.into_iter();
          let mut list_it = list.into_iter();
          while let Some(cand) = list_it.next() {
            let res = if let Some(r) = results_it.next() {
              Some(r)
            } else {
              if extra.is_none() {
                let mut rem = Vec::with_capacity(list_it.len() + 1);
                rem.push(cand.url.clone());
                rem.extend(list_it.as_slice().iter().map(|c| c.url.clone()));
                extra = Some(self.cached.confined_fs.resolve_and_stat_batch(&rem, StatOptions::default()).await?.into_iter());
              }
              extra.as_mut().and_then(Iterator::next)
            };
            match res {
              Some(Ok(r)) if r.stats.entry_type == EntryType::File => match self.check_url_access(cand.logical_url(), &r.url) {
                Ok(()) => {
                  let precompressed = cand.precompressed;
                  return Ok(Some(ResolveOutcome::File(Box::new(ResolvedFile { logical: cand.into_logical(), canonical: r.url, stats: r.stats, precompressed }))));
                }
                Err(e) if e.code == FsErrorCode::PermissionDenied => return Err(e),
                Err(_) => continue,
              },
              Some(Err(e)) if cand.precompressed.is_none() && matches!(e.code, FsErrorCode::PermissionDenied | FsErrorCode::InterceptDenied | FsErrorCode::NotSupported) => return Err(e),
              _ => {}
            }
          }
          Ok(None)
        }
        async fn stat_one(&self, url: &Url) -> Result<Result<ResolveAndStatResult, FsError>, FsError> {
          Ok(
            self
              .cached
              .confined_fs
              .resolve_and_stat_batch(std::slice::from_ref(url), StatOptions::default())
              .await?
              .pop()
              .unwrap_or_else(|| Err(FsError::new(FsErrorCode::NotFound, None, "not found"))),
          )
        }
        async fn probe_candidates(&self, list: Vec<FileCandidate>) -> Result<Option<ResolveOutcome>, FsError> {
          if list.is_empty() {
            return Ok(None);
          }
          let urls: Vec<Url> = list.iter().map(|c| c.url.clone()).collect();
          let results = self.cached.confined_fs.resolve_and_stat_batch(&urls, StatOptions::default()).await?;
          self.eval_candidates(list, results).await
        }
        async fn resolve_phase(&self, segs: &[&str], ends_with_slash: bool, allow_redirect: bool, probe_index: bool, probe_extensions: bool) -> Result<ResolveOutcome, FsError> {
          let (fs, root, cfg) = (&self.cached.confined_fs, &self.cached.root, &self.st.cfg);
          let t = push_segments(root, segs)?;
          let direct_res = if !self.pre_encs.is_empty() && !segs.is_empty() && !ends_with_slash {
            let mut cands = Vec::with_capacity(self.pre_encs.len() + 1);
            push_file_variants(&mut cands, t.clone(), self.pre_encs);
            let urls: Vec<Url> = cands.iter().map(|c| c.url.clone()).collect();
            let mut results = fs.resolve_and_stat_batch(&urls, StatOptions::default()).await?;
            let direct_res = (results.len() >= cands.len()).then(|| results.swap_remove(cands.len() - 1));
            cands.pop();
            if let Some(found) = self.eval_candidates(cands, results).await? {
              return Ok(found);
            }
            match direct_res {
              Some(r) => r,
              None => self.stat_one(&t).await?,
            }
          } else {
            self.stat_one(&t).await?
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
                if let Some(found) = self.probe_candidates(idx_cands).await? {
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
                if let Some(found) = self.probe_candidates(ext_cands).await? {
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
pub use http::{accept, cookie, sse};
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
pub use server::{FallbackHandle, HttpMiddleware, HttpRoute, RouteGroup, RouteHooks, RouteNext, Server, ServerHookHandle, async_handler, async_middleware, typed_handler};
pub use wasm::{WasmHttpHandler, WasmPluginHandler};

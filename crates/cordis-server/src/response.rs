use crate::{BodyLimit, BoxByteStream, Headers, Res, ServerError, http};
#[cfg(not(target_arch = "wasm32"))]
use crate::{BoxNativeByteStream, NativeBytes};
use bytes::Bytes;
use cordis_core::lock::lock;
#[cfg(all(not(target_arch = "wasm32"), feature = "json"))]
use cordis_http::NativeBytesWriter;
use futures_util::StreamExt;
use serde::Serialize;
#[cfg(feature = "json")]
use serde::de::DeserializeOwned;
use std::borrow::Cow;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
#[cfg(not(target_arch = "wasm32"))]
type StaticCt = ntex::http::header::HeaderValue;
#[cfg(target_arch = "wasm32")]
type StaticCt = &'static str;
const fn static_ct(s: &'static str) -> StaticCt {
  #[cfg(not(target_arch = "wasm32"))]
  return ntex::http::header::HeaderValue::from_static(s);
  #[cfg(target_arch = "wasm32")]
  s
}
const CT_TEXT_PLAIN: StaticCt = static_ct("text/plain; charset=utf-8");
const CT_TEXT_HTML: StaticCt = static_ct("text/html; charset=utf-8");
#[cfg(feature = "json")]
const CT_JSON: StaticCt = static_ct("application/json");
const CT_POSTCARD: StaticCt = static_ct(crate::protocol::POSTCARD_CONTENT_TYPE);
fn set_static_ct(h: &mut Headers, ct: StaticCt, overwrite: bool) {
  #[cfg(not(target_arch = "wasm32"))]
  (overwrite || !h.contains_ntex(&ntex::http::header::CONTENT_TYPE)).then(|| h.set_ntex_header(ntex::http::header::CONTENT_TYPE, ct));
  #[cfg(target_arch = "wasm32")]
  (overwrite || !h.has("content-type")).then(|| h.set_str("content-type", ct));
}
pub(crate) fn sanitize_status_text(raw: String) -> Option<String> {
  let val = match cordis_http::sanitize_header_value(&raw) {
    Cow::Borrowed(_) => raw,
    Cow::Owned(s) => s,
  };
  (!val.is_empty()).then_some(val)
}
#[cfg(not(target_arch = "wasm32"))]
pub(crate) type BodyBytes = NativeBytes;
#[cfg(target_arch = "wasm32")]
pub(crate) type BodyBytes = Bytes;
pub enum FinalizedBody {
  Empty,
  Head {
    content_length: Option<u64>,
  },
  Bytes(BodyBytes),
  Stream {
    stream: BoxByteStream,
    content_length: Option<u64>,
  },
  #[cfg(not(target_arch = "wasm32"))]
  NativeStream {
    stream: BoxNativeByteStream,
    content_length: Option<u64>,
  },
}
async fn collect_limited_stream<B: AsRef<[u8]>>(
  mut s: std::pin::Pin<Box<dyn futures_util::Stream<Item = Res<B>> + Send>>, content_length: Option<u64>, max: Option<usize>, too_large: impl Fn(usize) -> ServerError,
) -> Res<Bytes> {
  if let Some(m) = max {
    ensure!(content_length.is_none_or(|cl| cl <= m as u64), too_large(m));
  }
  let mut out = bytes::BytesMut::new();
  while let Some(chunk) = s.next().await.transpose()? {
    let chunk = chunk.as_ref();
    let total = out.len().checked_add(chunk.len()).ok_or_else(|| ServerError::payload_too_large("response body size overflow").with_code("PAYLOAD_TOO_LARGE"))?;
    if let Some(m) = max {
      ensure!(total <= m, too_large(m));
    }
    out.extend_from_slice(chunk);
  }
  Ok(out.freeze())
}
impl FinalizedBody {
  pub(crate) fn from_bytes(b: Bytes) -> Self {
    if b.is_empty() {
      Self::Empty
    } else {
      #[cfg(not(target_arch = "wasm32"))]
      return Self::Bytes(cordis_http::bytes_to_native(b));
      #[cfg(target_arch = "wasm32")]
      Self::Bytes(b)
    }
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub(crate) fn from_native_bytes(b: NativeBytes) -> Self {
    if b.is_empty() { Self::Empty } else { Self::Bytes(b) }
  }
  pub(crate) fn from_vec(b: Vec<u8>) -> Self {
    if b.is_empty() { Self::Empty } else { Self::Bytes(BodyBytes::from(b)) }
  }
  pub(crate) fn from_static(b: &'static [u8]) -> Self {
    if b.is_empty() { Self::Empty } else { Self::Bytes(BodyBytes::from_static(b)) }
  }
  pub fn as_bytes(&self) -> Option<&[u8]> {
    match self {
      Self::Empty | Self::Head { .. } => Some(&[]),
      Self::Bytes(b) => Some(b.as_ref()),
      Self::Stream { .. } => None,
      #[cfg(not(target_arch = "wasm32"))]
      Self::NativeStream { .. } => None,
    }
  }
  pub fn into_stream(self) -> Option<BoxByteStream> {
    match self {
      Self::Stream { stream, .. } => Some(stream),
      #[cfg(not(target_arch = "wasm32"))]
      Self::NativeStream { stream, .. } => Some(Box::pin(stream.map(|r| r.map(cordis_http::native_to_bytes)))),
      _ => None,
    }
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub fn into_native_stream(self) -> Option<BoxNativeByteStream> {
    match self {
      Self::NativeStream { stream, .. } => Some(stream),
      Self::Stream { stream, .. } => Some(Box::pin(stream.map(|r| r.map(cordis_http::bytes_to_native)))),
      _ => None,
    }
  }

  pub async fn into_bytes(self) -> Res<Bytes> {
    self.into_bytes_with_limit(BodyLimit::default()).await
  }
  pub async fn into_text(self) -> Res<String> {
    self.into_text_with_limit(BodyLimit::default()).await
  }
  pub async fn into_text_with_limit(self, limit: BodyLimit) -> Res<String> {
    String::from_utf8(self.into_bytes_with_limit(limit).await?.to_vec()).map_err(|e| ServerError::internal(format!("invalid UTF-8 response body: {e}")))
  }
  #[cfg(feature = "json")]
  pub async fn into_json<T: DeserializeOwned>(self) -> Res<T> {
    self.into_json_with_limit(BodyLimit::default()).await
  }
  #[cfg(feature = "json")]
  pub async fn into_json_with_limit<T: DeserializeOwned>(self, limit: BodyLimit) -> Res<T> {
    serde_json::from_slice(&self.into_bytes_with_limit(limit).await?).map_err(|e| ServerError::internal(format!("invalid JSON response body: {e}")))
  }

  pub async fn into_bytes_with_limit(self, limit: BodyLimit) -> Res<Bytes> {
    let max = limit.as_option();
    let too_large = |m: usize| ServerError::payload_too_large(format!("response body exceeds limit of {m} bytes")).with_code("PAYLOAD_TOO_LARGE");
    match self {
      Self::Empty | Self::Head { .. } => Ok(Bytes::new()),
      Self::Bytes(b) => max.filter(|&m| b.len() > m).map_or_else(
        || {
          #[cfg(not(target_arch = "wasm32"))]
          return Ok(cordis_http::native_to_bytes(b));
          #[cfg(target_arch = "wasm32")]
          Ok(b)
        },
        |m| Err(too_large(m)),
      ),
      Self::Stream { stream, content_length } => collect_limited_stream(stream, content_length, max, too_large).await,
      #[cfg(not(target_arch = "wasm32"))]
      Self::NativeStream { stream, content_length } => collect_limited_stream(stream, content_length, max, too_large).await,
    }
  }
}
fn is_forbidden_trailer_name(name: &str) -> bool {
  const FORBIDDEN: &[&str] = &[
    "te", "age", "date", "host", "vary", "range", "cookie", "expect", "pragma", "expires", "trailer", "upgrade", "warning", "if-match", "if-range", "location", "connection", "keep-alive",
    "set-cookie", "retry-after", "content-type", "max-forwards", "authorization", "cache-control", "content-range", "if-none-match", "content-length", "content-encoding", "proxy-connection",
    "www-authenticate", "if-modified-since", "transfer-encoding", "proxy-authenticate", "if-unmodified-since", "proxy-authorization",
  ];
  (2..=19).contains(&name.len()) && FORBIDDEN.iter().any(|s| s.len() == name.len() && name.eq_ignore_ascii_case(s))
}

fn filter_valid_trailers(mut trailers: Headers) -> Option<Headers> {
  trailers.retain_keys(|k| cordis_http::is_valid_http_token(k) && !is_forbidden_trailer_name(k));
  if trailers.iter().any(|(_, v)| !cordis_http::is_valid_http_field_value(v)) {
    let mut clean = Headers::new();
    trailers.iter().filter(|(_, v)| cordis_http::is_valid_http_field_value(v)).for_each(|(k, v)| clean.append_str(k, v));
    trailers = clean;
  }
  (!trailers.is_empty()).then_some(trailers)
}

#[derive(Clone, Default)]
pub struct ResponseTrailers {
  inner: Arc<Mutex<Option<Headers>>>,
}
impl ResponseTrailers {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn set(&self, trailers: Headers) {
    *lock(&self.inner) = filter_valid_trailers(trailers);
  }
  pub fn get(&self) -> Option<Headers> {
    lock(&self.inner).clone()
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub(crate) fn with_headers<R>(&self, f: impl FnOnce(Option<&Headers>) -> R) -> R {
    f(lock(&self.inner).as_ref())
  }
}
#[derive(Debug, Clone)]
pub struct ResponseInfo {
  status: u16,
  latency: std::time::Duration,
  request_id: Option<Arc<str>>,
  matched_route: Option<Arc<str>>,
  path: Arc<str>,
  headers: Arc<Headers>,
}
impl ResponseInfo {
  #[cfg(not(target_arch = "wasm32"))]
  pub(crate) fn new(status: u16, latency: std::time::Duration, request_id: Option<Arc<str>>, matched_route: Option<Arc<str>>, path: Arc<str>, headers: Arc<Headers>) -> Self {
    Self { status, latency, request_id, matched_route, path, headers }
  }
  #[inline]
  pub fn status(&self) -> u16 {
    self.status
  }
  #[cfg(not(target_arch = "wasm32"))]
  #[inline]
  pub fn status_code(&self) -> ntex::http::StatusCode {
    ntex::http::StatusCode::from_u16(self.status).unwrap_or(ntex::http::StatusCode::INTERNAL_SERVER_ERROR)
  }
  #[inline]
  pub fn latency(&self) -> std::time::Duration {
    self.latency
  }
  #[inline]
  pub fn request_id(&self) -> Option<&str> {
    self.request_id.as_deref()
  }
  #[inline]
  pub fn matched_route(&self) -> Option<&str> {
    self.matched_route.as_deref()
  }
  #[inline]
  pub fn path(&self) -> &str {
    &self.path
  }
  #[inline]
  pub fn headers(&self) -> &Headers {
    &self.headers
  }
  #[inline]
  pub fn header(&self, name: &str) -> Option<Cow<'_, str>> {
    self.headers.get_joined(name)
  }
}
#[derive(Debug, Clone, Copy)]
pub struct ResponseRef<'a> {
  status: u16,
  latency: std::time::Duration,
  request_id: Option<&'a str>,
  matched_route: Option<&'a str>,
  path: &'a str,
  headers: &'a Headers,
}
impl<'a> ResponseRef<'a> {
  #[cfg(not(target_arch = "wasm32"))]
  #[inline]
  pub(crate) fn new(status: u16, latency: std::time::Duration, request_id: Option<&'a str>, matched_route: Option<&'a str>, path: &'a str, headers: &'a Headers) -> Self {
    Self { status, latency, request_id, matched_route, path, headers }
  }
  #[inline]
  pub fn status(&self) -> u16 {
    self.status
  }
  #[cfg(not(target_arch = "wasm32"))]
  #[inline]
  pub fn status_code(&self) -> ntex::http::StatusCode {
    ntex::http::StatusCode::from_u16(self.status).unwrap_or(ntex::http::StatusCode::INTERNAL_SERVER_ERROR)
  }
  #[inline]
  pub fn latency(&self) -> std::time::Duration {
    self.latency
  }
  #[inline]
  pub fn request_id(&self) -> Option<&'a str> {
    self.request_id
  }
  #[inline]
  pub fn matched_route(&self) -> Option<&'a str> {
    self.matched_route
  }
  #[inline]
  pub fn path(&self) -> &'a str {
    self.path
  }
  #[inline]
  pub fn headers(&self) -> &'a Headers {
    self.headers
  }
  #[inline]
  pub fn header(&self, name: &str) -> Option<Cow<'a, str>> {
    self.headers.get_joined(name)
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub fn to_owned_info(&self) -> ResponseInfo {
    ResponseInfo::new(self.status, self.latency, self.request_id.map(Arc::<str>::from), self.matched_route.map(Arc::<str>::from), Arc::<str>::from(self.path), Arc::new(self.headers.clone()))
  }
}
pub struct HttpResponseData {
  pub status: u16,
  pub status_text: Option<String>,
  pub headers: Headers,
  pub body: FinalizedBody,
  pub force_close: bool,
  pub trailers: Option<ResponseTrailers>,
}
macro_rules! fwd_body {
  ($($(#[$m:meta])* $fn:ident $(<$g:ident: $b:path>)? ($($arg:ident: $aty:ty),*) -> $ret:ty => $mth:ident);* $(;)?) => {
    $($(#[$m])* pub async fn $fn $(<$g: $b>)? (self $(, $arg: $aty)*) -> Res<$ret> { self.body.$mth($($arg),*).await })*
  };
}
impl HttpResponseData {
  #[inline]
  pub fn new(status: u16, body: impl Into<Bytes>) -> Self {
    Self { status, status_text: None, headers: Headers::new(), body: FinalizedBody::from_bytes(body.into()), force_close: false, trailers: None }
  }
  pub fn trailers(&self) -> Option<Headers> {
    self.trailers.as_ref().and_then(ResponseTrailers::get)
  }
  pub fn text(status: u16, text: impl Into<String>) -> Self {
    let mut r = Self::new(status, text.into().into_bytes());
    set_static_ct(&mut r.headers, CT_TEXT_PLAIN, true);
    r
  }
  #[cfg(feature = "json")]
  pub fn json<T: Serialize + ?Sized>(status: u16, value: &T) -> Res<Self> {
    let mut r = Self::new(status, serde_json::to_vec(value).map_err(|e| ServerError::internal(e.to_string()))?);
    set_static_ct(&mut r.headers, CT_JSON, true);
    Ok(r)
  }
  pub fn with_header(mut self, k: impl AsRef<str>, v: impl Into<String>) -> Self {
    self.headers.set_sanitized(k.as_ref(), &v.into());
    self
  }
  pub fn body_bytes(&self) -> Option<&[u8]> {
    self.body.as_bytes()
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub fn status_code(&self) -> ntex::http::StatusCode {
    ntex::http::StatusCode::from_u16(self.status).unwrap_or(ntex::http::StatusCode::INTERNAL_SERVER_ERROR)
  }
  pub(crate) fn set_status(&mut self, status: u16) {
    (self.status != status).then(|| self.status_text = None);
    self.status = status;
  }
  fwd_body!(
    bytes() -> Bytes => into_bytes;
    bytes_with_limit(limit: BodyLimit) -> Bytes => into_bytes_with_limit;
    into_text() -> String => into_text;
    into_text_with_limit(limit: BodyLimit) -> String => into_text_with_limit;
    #[cfg(feature = "json")] into_json<T: DeserializeOwned>() -> T => into_json;
    #[cfg(feature = "json")] into_json_with_limit<T: DeserializeOwned>(limit: BodyLimit) -> T => into_json_with_limit;
  );
}
struct ResponseInner {
  data: HttpResponseData,
}
impl ResponseInner {
  fn set_body(&mut self, body: FinalizedBody) {
    (self.data.body, self.data.trailers) = (body, None);
  }
  fn take_data(&mut self) -> HttpResponseData {
    let st = self.data.status;
    std::mem::replace(&mut self.data, HttpResponseData::new(st, Bytes::new()))
  }
}
struct ResponseSlot {
  finalized: AtomicBool,
  inner: Mutex<ResponseInner>,
}
impl ResponseSlot {
  fn take_finalized(&self) -> HttpResponseData {
    let mut g = lock(&self.inner);
    self.finalized.store(true, Ordering::Release);
    g.take_data()
  }
}
pub struct ResponseBatch<'a> {
  inner: &'a mut ResponseInner,
  finalized: &'a AtomicBool,
}
impl ResponseBatch<'_> {
  pub fn status(&mut self, s: u16) -> &mut Self {
    self.inner.data.set_status(s);
    self
  }
  pub fn set_status_text(&mut self, text: impl Into<String>) -> &mut Self {
    self.inner.data.status_text = sanitize_status_text(text.into());
    self
  }
  pub fn headers(&self) -> &Headers {
    &self.inner.data.headers
  }
  pub fn headers_mut(&mut self) -> &mut Headers {
    &mut self.inner.data.headers
  }
  pub fn set_header(&mut self, n: impl AsRef<str>, v: impl Into<String>) -> &mut Self {
    self.inner.data.headers.set_sanitized(n.as_ref(), &v.into());
    self
  }
  pub fn append_header(&mut self, n: impl AsRef<str>, v: impl Into<String>) -> &mut Self {
    self.inner.data.headers.append_sanitized(n.as_ref(), &v.into());
    self
  }
  pub fn remove_header(&mut self, name: impl AsRef<str>) -> &mut Self {
    self.inner.data.headers.delete(name.as_ref());
    self
  }
  #[inline]
  pub fn is_finalized(&self) -> bool {
    self.finalized.load(Ordering::Acquire)
  }
  pub fn bytes(&mut self, d: impl Into<Bytes>) -> &mut Self {
    self.inner.set_body(FinalizedBody::from_bytes(d.into()));
    self.finalized.store(true, Ordering::Release);
    self
  }
  pub fn text(&mut self, text: impl Into<String>) -> &mut Self {
    set_static_ct(&mut self.inner.data.headers, CT_TEXT_PLAIN, false);
    self.inner.set_body(FinalizedBody::from_vec(text.into().into_bytes()));
    self.finalized.store(true, Ordering::Release);
    self
  }
  pub fn html(&mut self, html: impl Into<String>) -> &mut Self {
    set_static_ct(&mut self.inner.data.headers, CT_TEXT_HTML, false);
    self.inner.set_body(FinalizedBody::from_vec(html.into().into_bytes()));
    self.finalized.store(true, Ordering::Release);
    self
  }
  pub fn no_content(&mut self) -> &mut Self {
    self.inner.data.set_status(204);
    ["content-type", "content-length"].into_iter().for_each(|k| self.inner.data.headers.delete(k));
    self.inner.set_body(FinalizedBody::Empty);
    self.finalized.store(true, Ordering::Release);
    self
  }
}
#[derive(Clone)]
pub struct Response {
  slot: Arc<ResponseSlot>,
}
impl Default for Response {
  fn default() -> Self {
    Self::new()
  }
}
macro_rules! redirect_ctors {
  (res: $($fn:ident => $st:literal),*) => { $(pub fn $fn(&self, location: impl AsRef<str>) -> Res<&Self> { self.redirect_with_status($st, location) })* };
  ($($fn:ident => $st:literal),*) => { $(pub fn $fn(location: impl Into<String>) -> Self { Self::with_status($st, location) })* };
}
macro_rules! fwd_batch {
  ($($(#[$m:meta])* $fn:ident($($arg:ident: $ty:ty),*)),* $(,)?) => {
    $($(#[$m])* pub fn $fn(&self, $($arg: $ty),*) -> &Self { self.batch(|b| { b.$fn($($arg),*); }); self })*
  };
}
impl Response {
  #[inline]
  pub fn new() -> Self {
    Self { slot: Arc::new(ResponseSlot { finalized: AtomicBool::new(false), inner: Mutex::new(ResponseInner { data: HttpResponseData::new(200, Bytes::new()) }) }) }
  }

  pub fn batch<R>(&self, f: impl FnOnce(&mut ResponseBatch<'_>) -> R) -> R {
    let mut g = lock(&self.slot.inner);
    let mut batch = ResponseBatch { inner: &mut g, finalized: &self.slot.finalized };
    f(&mut batch)
  }
  fwd_batch!(
    status(s: u16),
    set_status_text(text: impl Into<String>),
    remove_header(name: impl AsRef<str>),
    set_header(n: impl AsRef<str>, v: impl Into<String>),
    append_header(n: impl AsRef<str>, v: impl Into<String>),
    bytes(d: impl Into<Bytes>),
    #[inline] text(text: impl Into<String>),
    html(html: impl Into<String>),
    no_content(),
  );
  pub fn status_code(&self) -> u16 {
    lock(&self.slot.inner).data.status
  }
  pub fn status_text(&self) -> String {
    let g = lock(&self.slot.inner);
    g.data.status_text.as_deref().unwrap_or_else(|| crate::protocol::default_status_message(g.data.status)).to_owned()
  }
  pub fn header(&self, name: impl AsRef<str>) -> Option<String> {
    lock(&self.slot.inner).data.headers.get_joined(name.as_ref()).map(Cow::into_owned)
  }
  pub fn has_header(&self, name: impl AsRef<str>) -> bool {
    lock(&self.slot.inner).data.headers.has(name.as_ref())
  }
  pub fn with_headers(&self, f: impl FnOnce(&mut Headers)) -> &Self {
    f(&mut lock(&self.slot.inner).data.headers);
    self
  }
  #[inline]
  pub fn is_finalized(&self) -> bool {
    self.slot.finalized.load(Ordering::Acquire)
  }
  #[inline]
  fn finish_with_ct(&self, ct: StaticCt, overwrite_ct: bool, b: Vec<u8>) -> &Self {
    let mut g = lock(&self.slot.inner);
    set_static_ct(&mut g.data.headers, ct, overwrite_ct);
    g.set_body(FinalizedBody::from_vec(b));
    self.slot.finalized.store(true, Ordering::Release);
    self
  }
  pub(crate) fn finish_with(&self, f: impl FnOnce(&mut HttpResponseData), body: FinalizedBody) -> &Self {
    self.with_data(|d, fin| {
      f(d);
      (d.body, d.trailers, *fin) = (body, None, true);
    })
  }
  pub fn postcard<T: Serialize>(&self, value: &T) -> Res<&Self> {
    Ok(self.finish_with_ct(CT_POSTCARD, true, cordis_integrity::codec::encode_postcard(value).map_err(|e| ServerError::internal(format!("postcard error: {e}")))?))
  }
  pub fn set_cookie(&self, name: &str, value: &str, options: &http::cookie::CookieOptions) -> Res<&Self> {
    Ok(self.append_header("set-cookie", http::cookie::format_set_cookie(name, value, options)?))
  }
  pub fn set_signed_cookie(&self, name: &str, value: &str, options: &http::cookie::CookieOptions, ring: &http::cookie::CookieKeyRing) -> Res<&Self> {
    self.set_cookie(name, &http::cookie::sign_cookie_value(name, value, ring), options)
  }
  pub fn clear_cookie(&self, name: &str, options: &http::cookie::CookieOptions) -> Res<&Self> {
    self.set_cookie(name, "", &http::cookie::CookieOptions { max_age: Some(0), expires: Some(0), ..options.clone() })
  }
  redirect_ctors!(res: redirect => 303, redirect_temporary => 307, redirect_permanent => 308);
  pub fn stream(&self, s: BoxByteStream) -> &Self {
    self.with_data(|d, fin| (d.body, d.trailers, *fin) = (FinalizedBody::Stream { stream: s, content_length: None }, None, true))
  }
  pub fn stream_with_trailers(&self, s: BoxByteStream, trailers: ResponseTrailers) -> &Self {
    self.with_data(|d, fin| (d.body, d.trailers, *fin) = (FinalizedBody::Stream { stream: s, content_length: None }, Some(trailers), true))
  }
  pub fn send(&self, value: impl IntoResponse) -> Res<&Self> {
    value.into_response(self)?;
    Ok(self)
  }

  fn with_data(&self, f: impl FnOnce(&mut HttpResponseData, &mut bool)) -> &Self {
    let mut g = lock(&self.slot.inner);
    let mut finalized = self.slot.finalized.load(Ordering::Acquire);
    f(&mut g.data, &mut finalized);
    self.slot.finalized.store(finalized, Ordering::Release);
    self
  }
  #[cfg(feature = "json")]
  pub fn json<T: Serialize>(&self, v: &T) -> Res<&Self> {
    #[cfg(not(target_arch = "wasm32"))]
    {
      let mut w = NativeBytesWriter(ntex::util::BytesMut::with_capacity(128));
      serde_json::to_writer(&mut w, v).map_err(|e| ServerError::internal(e.to_string()))?;
      Ok(self.finish_with(|d| set_static_ct(&mut d.headers, CT_JSON, true), FinalizedBody::from_native_bytes(w.0.freeze())))
    }
    #[cfg(target_arch = "wasm32")]
    Ok(self.finish_with_ct(CT_JSON, true, serde_json::to_vec(v).map_err(|e| ServerError::internal(e.to_string()))?))
  }
  pub fn redirect_with_status(&self, status: u16, location: impl AsRef<str>) -> Res<&Self> {
    let loc = location.as_ref();
    ensure!(
      (300..=399).contains(&status) && !loc.is_empty() && !loc.bytes().any(|b| b < 0x20 || b == 0x7f),
      ServerError::internal(if !(300..=399).contains(&status) { "invalid redirect status" } else { "invalid redirect location" })
    );
    Ok(self.finish_with(
      |d| {
        d.set_status(status);
        d.headers.set_str("location", loc);
      },
      FinalizedBody::Empty,
    ))
  }
  pub(crate) fn apply_data(&self, d: HttpResponseData) {
    self.with_data(|dst, fin| {
      dst.set_status(d.status);
      dst.status_text = d.status_text.or_else(|| dst.status_text.take());
      dst.headers.extend_from(&d.headers);
      dst.force_close |= d.force_close;
      (dst.body, dst.trailers, *fin) = (d.body, d.trailers, true);
    });
  }
  pub fn finalize(&self) -> HttpResponseData {
    self.slot.take_finalized()
  }
}
#[cfg(not(target_arch = "wasm32"))]
impl Response {
  pub fn native_bytes(&self, d: impl Into<NativeBytes>) -> &Self {
    lock(&self.slot.inner).set_body(FinalizedBody::from_native_bytes(d.into()));
    self.slot.finalized.store(true, Ordering::Release);
    self
  }
  pub fn native_stream(&self, s: BoxNativeByteStream) -> &Self {
    lock(&self.slot.inner).set_body(FinalizedBody::NativeStream { stream: s, content_length: None });
    self.slot.finalized.store(true, Ordering::Release);
    self
  }
  pub(crate) fn reset_for_error(&self) {
    const KEEP: &[&str] = &[
      "access-control-allow-origin", "access-control-allow-credentials", "access-control-expose-headers", "access-control-allow-methods", "access-control-allow-headers", "access-control-max-age",
      "vary",
    ];
    self.with_data(|d, fin| {
      (*fin, d.status, d.status_text, d.body, d.trailers) = (false, 200, None, FinalizedBody::Empty, None);
      (!d.headers.is_empty()).then(|| d.headers.retain_keys(|k| KEEP.contains(&k)));
    });
  }
  #[inline]
  pub(crate) fn into_data(self) -> HttpResponseData {
    Arc::try_unwrap(self.slot).map_or_else(
      |a| {
        let mut g = lock(&a.inner);
        a.finalized.store(true, Ordering::Release);
        g.take_data()
      },
      |slot| cordis_core::lock::into_inner(slot.inner).data,
    )
  }
}
#[cfg(feature = "ssr")]
impl Response {
  fn apply_ssr_options_inner(d: &mut HttpResponseData, opts: &cordis_ssr::RenderOptions) {
    let data = std::cell::RefCell::new(d);
    opts.apply_response_headers(
      |s| data.borrow_mut().set_status(s),
      |k| data.borrow().headers.has(k),
      |k, v| data.borrow_mut().headers.set_sanitized(k, v),
      |k, v| data.borrow_mut().headers.append_sanitized(k, v),
    );
  }
  pub fn set_html_with_options(&self, html: impl Into<String>, opts: &cordis_ssr::RenderOptions) -> &Self {
    let mut g = lock(&self.slot.inner);
    Self::apply_ssr_options_inner(&mut g.data, opts);
    g.set_body(FinalizedBody::from_vec(html.into().into_bytes()));
    self.slot.finalized.store(true, Ordering::Release);
    self
  }
  fn resolve_ssr_nonce(#[cfg_attr(target_arch = "wasm32", allow(unused_variables))] opts: &mut cordis_ssr::RenderOptions) -> Res<()> {
    #[cfg(not(target_arch = "wasm32"))]
    if opts.nonce.is_none() && opts.nonce_policy == cordis_ssr::NoncePolicy::PerRequest {
      opts.nonce = Some(cordis_ssr::try_generate_csp_nonce().map_err(|e| ServerError::internal(format!("SSR nonce generation failed: {e}")))?);
    }
    Ok(())
  }
  fn finish_ssr_stream(&self, opts: &cordis_ssr::RenderOptions, s: BoxByteStream) -> &Self {
    self.with_data(|d, fin| {
      Self::apply_ssr_options_inner(d, opts);
      (d.body, d.trailers, *fin) = (FinalizedBody::Stream { stream: s, content_length: None }, None, true);
    })
  }
  pub fn set_prepared_stream(&self, prepared: cordis_ssr::PreparedStream) -> &Self {
    let opts = prepared.options().clone();
    self.finish_ssr_stream(&opts, prepared.into_byte_stream(|e| ServerError::internal(e.to_string())))
  }
  pub async fn set_html_stream_prepared(&self, html: cordis_ssr::Html, mut opts: cordis_ssr::RenderOptions) -> Res<&Self> {
    Self::resolve_ssr_nonce(&mut opts)?;
    Ok(self.set_prepared_stream(cordis_ssr::prepare_stream_with_options(html, opts).await.map_err(|e| ServerError::internal(e.to_string()))?))
  }
  pub fn set_html_stream_with_options(&self, html: cordis_ssr::Html, mut opts: cordis_ssr::RenderOptions) -> &Self {
    if let Err(e) = Self::resolve_ssr_nonce(&mut opts) {
      opts.response.seal();
      return self.finish_with(
        |d| {
          d.set_status(500);
          set_static_ct(&mut d.headers, CT_TEXT_PLAIN, true);
        },
        FinalizedBody::from_bytes(Bytes::from(e.to_string().into_bytes())),
      );
    }
    let opts_ref = opts.clone();
    self.finish_ssr_stream(&opts_ref, cordis_ssr::into_box_byte_stream(html, opts, |e| ServerError::internal(e.to_string())))
  }
}
pub trait IntoResponse: Sized {
  fn into_response(self, res: &Response) -> Res<()>;
  fn to_response_data(self) -> Res<HttpResponseData> {
    let res = Response::new();
    self.into_response(&res)?;
    Ok(res.finalize())
  }
}
macro_rules! def_resp_wrappers { ($($(#[$m:meta])* $ty:ident),* $(,)?) => { $($(#[$m])* #[derive(Debug, Clone, Copy, PartialEq, Eq)] pub struct $ty<T>(pub T);)* }; }
def_resp_wrappers!(
  #[cfg(feature = "json")]
  Json, Html, Text, Postcard
);
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Redirect {
  status: u16,
  location: String,
}
impl Redirect {
  redirect_ctors!(to => 303, temporary => 307, permanent => 308);
  pub fn with_status(status: u16, location: impl Into<String>) -> Self {
    Self { status, location: location.into() }
  }
}
macro_rules! impl_into_resp {
  ($($(#[$m:meta])* impl[$($g:tt)*] $t:ty => |$s:ident, $r:ident| $b:expr;)*) => {
    $($(#[$m])* impl<$($g)*> IntoResponse for $t { fn into_response($s, $r: &Response) -> Res<()> { $b } })*
  };
}
impl_into_resp! {
  impl[] () => |self, r| {
    if !r.is_finalized() {
      let mut g = lock(&r.slot.inner);
      if !r.slot.finalized.load(Ordering::Acquire) {
        g.set_body(FinalizedBody::Empty);
        r.slot.finalized.store(true, Ordering::Release);
      }
    }
    Ok(())
  };
  impl[] String => |self, r| { r.text(self); Ok(()) };
  impl[] &'static str => |self, r| {
    let mut g = lock(&r.slot.inner);
    set_static_ct(&mut g.data.headers, CT_TEXT_PLAIN, false);
    g.set_body(FinalizedBody::from_static(self.as_bytes()));
    r.slot.finalized.store(true, Ordering::Release);
    Ok(())
  };
  impl[] Bytes => |self, r| { r.bytes(self); Ok(()) };
  #[cfg(not(target_arch = "wasm32"))] impl[] NativeBytes => |self, r| { r.native_bytes(self); Ok(()) };
  impl[] Vec<u8> => |self, r| { lock(&r.slot.inner).set_body(FinalizedBody::from_vec(self)); r.slot.finalized.store(true, Ordering::Release); Ok(()) };
  impl[] &'static [u8] => |self, r| { lock(&r.slot.inner).set_body(FinalizedBody::from_static(self)); r.slot.finalized.store(true, Ordering::Release); Ok(()) };
  impl[] HttpResponseData => |self, r| { r.apply_data(self); Ok(()) };
  #[cfg(feature = "json")] impl[T: Serialize] Json<T> => |self, r| { r.json(&self.0)?; Ok(()) };
  impl[T: Serialize] Postcard<T> => |self, r| { r.postcard(&self.0)?; Ok(()) };
  impl[T: Into<String>] Html<T> => |self, r| { r.html(self.0); Ok(()) };
  impl[T: Into<String>] Text<T> => |self, r| { r.text(self.0); Ok(()) };
  impl[] Redirect => |self, r| { r.redirect_with_status(self.status, &self.location)?; Ok(()) };
  #[cfg(feature = "ssr")] impl[] cordis_ssr::PreparedStream => |self, r| { r.set_prepared_stream(self); Ok(()) };
  impl[T: IntoResponse] (u16, T) => |self, r| { self.1.into_response(r)?; r.status(self.0); Ok(()) };
  #[cfg(not(target_arch = "wasm32"))] impl[] ntex::http::StatusCode => |self, r| { r.finish_with(|d| d.set_status(self.as_u16()), FinalizedBody::Empty); Ok(()) };
  #[cfg(not(target_arch = "wasm32"))] impl[T: IntoResponse] (ntex::http::StatusCode, T) => |self, r| { self.1.into_response(r)?; r.status(self.0.as_u16()); Ok(()) };
  impl[T: IntoResponse] (Headers, T) => |self, r| { self.1.into_response(r)?; r.with_headers(|h| h.override_from(&self.0)); Ok(()) };
  impl[T: IntoResponse, E: Into<ServerError>] Result<T, E> => |self, r| match self { Ok(v) => v.into_response(r), Err(e) => Err(e.into()) };
}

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
use std::ops::{Deref, DerefMut};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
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
#[repr(transparent)]
pub struct OwnedByteStream(BoxByteStream);
impl OwnedByteStream {
  #[inline]
  pub fn new(stream: BoxByteStream) -> Self {
    Self(stream)
  }
  #[inline]
  pub fn into_stream(self) -> BoxByteStream {
    self.0
  }
  #[inline]
  pub fn into_inner(self) -> Result<BoxByteStream, std::convert::Infallible> {
    Ok(self.0)
  }
}
impl From<BoxByteStream> for OwnedByteStream {
  #[inline]
  fn from(stream: BoxByteStream) -> Self {
    Self(stream)
  }
}
impl Deref for OwnedByteStream {
  type Target = BoxByteStream;
  #[inline]
  fn deref(&self) -> &Self::Target {
    &self.0
  }
}
impl DerefMut for OwnedByteStream {
  #[inline]
  fn deref_mut(&mut self) -> &mut Self::Target {
    &mut self.0
  }
}
impl futures_util::Stream for OwnedByteStream {
  type Item = Res<Bytes>;
  #[inline]
  fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
    self.0.as_mut().poll_next(cx)
  }
}
pub enum FinalizedBody {
  Empty,
  Head { content_length: Option<u64> },
  Bytes(Bytes),
  Stream { stream: OwnedByteStream, content_length: Option<u64> },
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
      Self::Bytes(b) => max.filter(|&m| b.len() > m).map_or(Ok(b), |m| Err(too_large(m))),
      Self::Stream { stream, content_length } => {
        ensure!(max.is_none_or(|m| content_length.is_none_or(|cl| cl <= m as u64)), too_large(max.unwrap()));
        let (mut s, mut out) = (stream.into_stream(), bytes::BytesMut::new());
        while let Some(chunk) = s.next().await.transpose()? {
          let total = out.len().checked_add(chunk.len()).ok_or_else(|| ServerError::payload_too_large("response body size overflow").with_code("PAYLOAD_TOO_LARGE"))?;
          ensure!(max.is_none_or(|m| total <= m), too_large(max.unwrap()));
          out.extend_from_slice(&chunk);
        }
        Ok(out.freeze())
      }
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
#[cfg(not(target_arch = "wasm32"))]
pub(crate) enum NativeBody {
  Bytes(NativeBytes),
  Stream(BoxNativeByteStream),
}
#[cfg(not(target_arch = "wasm32"))]
impl NativeBody {
  pub(crate) fn into_finalized(self, content_length: Option<u64>) -> FinalizedBody {
    match self {
      Self::Bytes(b) => FinalizedBody::from_bytes(cordis_http::native_to_bytes(b)),
      Self::Stream(s) => FinalizedBody::Stream { stream: OwnedByteStream::new(Box::pin(s.map(|r| r.map(cordis_http::native_to_bytes)))), content_length },
    }
  }
}
struct ResponseInner {
  data: HttpResponseData,
  #[cfg(not(target_arch = "wasm32"))]
  native: Option<NativeBody>,
}
impl ResponseInner {
  fn set_vec(&mut self, b: Vec<u8>) {
    #[cfg(not(target_arch = "wasm32"))]
    {
      (self.data.body, self.native) = (FinalizedBody::Empty, (!b.is_empty()).then(|| NativeBody::Bytes(NativeBytes::from(b))));
    }
    #[cfg(target_arch = "wasm32")]
    {
      self.data.body = FinalizedBody::from_bytes(Bytes::from(b));
    }
    self.data.trailers = None;
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn set_native(&mut self, nb: Option<NativeBody>) {
    (self.data.body, self.data.trailers, self.native) = (FinalizedBody::Empty, None, nb);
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
    #[cfg(not(target_arch = "wasm32"))]
    {
      self.inner.native = None;
    }
    (self.inner.data.body, self.inner.data.trailers) = (FinalizedBody::from_bytes(d.into()), None);
    self.finalized.store(true, Ordering::Release);
    self
  }
  pub fn text(&mut self, text: impl Into<String>) -> &mut Self {
    set_static_ct(&mut self.inner.data.headers, CT_TEXT_PLAIN, false);
    self.inner.set_vec(text.into().into_bytes());
    self.finalized.store(true, Ordering::Release);
    self
  }
  pub fn html(&mut self, html: impl Into<String>) -> &mut Self {
    set_static_ct(&mut self.inner.data.headers, CT_TEXT_HTML, false);
    self.inner.set_vec(html.into().into_bytes());
    self.finalized.store(true, Ordering::Release);
    self
  }
  pub fn no_content(&mut self) -> &mut Self {
    self.inner.data.set_status(204);
    ["content-type", "content-length"].into_iter().for_each(|k| self.inner.data.headers.delete(k));
    #[cfg(not(target_arch = "wasm32"))]
    {
      self.inner.native = None;
    }
    (self.inner.data.body, self.inner.data.trailers) = (FinalizedBody::Empty, None);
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
impl Response {
  #[inline]
  pub fn new() -> Self {
    Self {
      slot: Arc::new(ResponseSlot {
        finalized: AtomicBool::new(false),
        inner: Mutex::new(ResponseInner {
          data: HttpResponseData::new(200, Bytes::new()),
          #[cfg(not(target_arch = "wasm32"))]
          native: None,
        }),
      }),
    }
  }

  pub fn batch<R>(&self, f: impl FnOnce(&mut ResponseBatch<'_>) -> R) -> R {
    let mut g = lock(&self.slot.inner);
    let mut batch = ResponseBatch { inner: &mut g, finalized: &self.slot.finalized };
    f(&mut batch)
  }
  pub fn status(&self, s: u16) -> &Self {
    lock(&self.slot.inner).data.set_status(s);
    self
  }
  pub fn status_code(&self) -> u16 {
    lock(&self.slot.inner).data.status
  }
  pub fn status_text(&self) -> String {
    let g = lock(&self.slot.inner);
    g.data.status_text.as_deref().unwrap_or_else(|| crate::protocol::default_status_message(g.data.status)).to_owned()
  }
  pub fn set_status_text(&self, text: impl Into<String>) -> &Self {
    lock(&self.slot.inner).data.status_text = sanitize_status_text(text.into());
    self
  }
  pub fn header(&self, name: impl AsRef<str>) -> Option<String> {
    lock(&self.slot.inner).data.headers.get_joined(name.as_ref()).map(Cow::into_owned)
  }
  pub fn has_header(&self, name: impl AsRef<str>) -> bool {
    lock(&self.slot.inner).data.headers.has(name.as_ref())
  }
  pub fn remove_header(&self, name: impl AsRef<str>) -> &Self {
    lock(&self.slot.inner).data.headers.delete(name.as_ref());
    self
  }
  pub fn set_header(&self, n: impl AsRef<str>, v: impl Into<String>) -> &Self {
    lock(&self.slot.inner).data.headers.set_sanitized(n.as_ref(), &v.into());
    self
  }
  pub fn append_header(&self, n: impl AsRef<str>, v: impl Into<String>) -> &Self {
    lock(&self.slot.inner).data.headers.append_sanitized(n.as_ref(), &v.into());
    self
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
    g.set_vec(b);
    self.slot.finalized.store(true, Ordering::Release);
    self
  }
  pub(crate) fn finish_empty(&self, status: u16, f: impl FnOnce(&mut Headers)) -> &Self {
    self.with_data(|d, fin| {
      d.set_status(status);
      f(&mut d.headers);
      (d.body, d.trailers, *fin) = (FinalizedBody::Empty, None, true);
    })
  }
  pub fn bytes(&self, d: impl Into<Bytes>) -> &Self {
    self.with_data(|data, fin| (data.body, data.trailers, *fin) = (FinalizedBody::from_bytes(d.into()), None, true))
  }
  #[inline]
  pub fn text(&self, text: impl Into<String>) -> &Self {
    self.finish_with_ct(CT_TEXT_PLAIN, false, text.into().into_bytes())
  }
  pub fn html(&self, html: impl Into<String>) -> &Self {
    self.finish_with_ct(CT_TEXT_HTML, false, html.into().into_bytes())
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
  pub fn no_content(&self) -> &Self {
    self.finish_empty(204, |h| ["content-type", "content-length"].into_iter().for_each(|k| h.delete(k)))
  }
  redirect_ctors!(res: redirect => 303, redirect_temporary => 307, redirect_permanent => 308);
  pub fn stream(&self, s: BoxByteStream) -> &Self {
    self.with_data(|d, fin| (d.body, d.trailers, *fin) = (FinalizedBody::Stream { stream: OwnedByteStream::new(s), content_length: None }, None, true))
  }
  pub fn stream_with_trailers(&self, s: BoxByteStream, trailers: ResponseTrailers) -> &Self {
    self.with_data(|d, fin| (d.body, d.trailers, *fin) = (FinalizedBody::Stream { stream: OwnedByteStream::new(s), content_length: None }, Some(trailers), true))
  }
  pub fn send(&self, value: impl IntoResponse) -> Res<&Self> {
    value.into_response(self)?;
    Ok(self)
  }

  fn with_data(&self, f: impl FnOnce(&mut HttpResponseData, &mut bool)) -> &Self {
    let mut g = lock(&self.slot.inner);
    #[cfg(not(target_arch = "wasm32"))]
    {
      g.native = None;
    }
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
      let b = w.0.freeze();
      Ok(self.finish_native_with(|d| set_static_ct(&mut d.headers, CT_JSON, true), (!b.is_empty()).then_some(NativeBody::Bytes(b))))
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
    Ok(self.finish_empty(status, |h| h.set_str("location", loc)))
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
    let mut g = lock(&self.slot.inner);
    self.slot.finalized.store(true, Ordering::Release);
    #[cfg_attr(target_arch = "wasm32", allow(unused_mut))]
    let mut data = g.take_data();
    #[cfg(not(target_arch = "wasm32"))]
    if let Some(nb) = g.native.take() {
      data.body = nb.into_finalized(None);
    }
    data
  }
}
#[cfg(not(target_arch = "wasm32"))]
impl Response {
  pub(crate) fn finish_native_with(&self, f: impl FnOnce(&mut HttpResponseData), nb: Option<NativeBody>) -> &Self {
    let mut g = lock(&self.slot.inner);
    f(&mut g.data);
    g.set_native(nb);
    self.slot.finalized.store(true, Ordering::Release);
    self
  }
  pub fn native_bytes(&self, d: impl Into<NativeBytes>) -> &Self {
    let d = d.into();
    lock(&self.slot.inner).set_native((!d.is_empty()).then_some(NativeBody::Bytes(d)));
    self.slot.finalized.store(true, Ordering::Release);
    self
  }
  pub fn native_stream(&self, s: BoxNativeByteStream) -> &Self {
    lock(&self.slot.inner).set_native(Some(NativeBody::Stream(s)));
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
  pub(crate) fn into_native(self) -> (HttpResponseData, Option<NativeBody>) {
    Arc::try_unwrap(self.slot).map_or_else(
      |a| {
        let mut g = lock(&a.inner);
        a.finalized.store(true, Ordering::Release);
        (g.take_data(), g.native.take())
      },
      |slot| {
        let i = cordis_core::lock::into_inner(slot.inner);
        (i.data, i.native)
      },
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
    g.set_vec(html.into().into_bytes());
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
      (d.body, d.trailers, *fin) = (FinalizedBody::Stream { stream: OwnedByteStream::new(s), content_length: None }, None, true);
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
      let mut g = lock(&self.slot.inner);
      g.data.set_status(500);
      set_static_ct(&mut g.data.headers, CT_TEXT_PLAIN, true);
      g.set_vec(e.to_string().into_bytes());
      self.slot.finalized.store(true, Ordering::Release);
      return self;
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
        #[cfg(not(target_arch = "wasm32"))]
        g.set_native(None);
        #[cfg(target_arch = "wasm32")]
        { (g.data.body, g.data.trailers) = (FinalizedBody::Empty, None); }
        r.slot.finalized.store(true, Ordering::Release);
      }
    }
    Ok(())
  };
  impl[] String => |self, r| { r.text(self); Ok(()) };
  impl[] &'static str => |self, r| {
    let mut g = lock(&r.slot.inner);
    set_static_ct(&mut g.data.headers, CT_TEXT_PLAIN, false);
    #[cfg(not(target_arch = "wasm32"))]
    g.set_native((!self.is_empty()).then(|| NativeBody::Bytes(NativeBytes::from_static(self.as_bytes()))));
    #[cfg(target_arch = "wasm32")]
    { (g.data.body, g.data.trailers) = (FinalizedBody::from_bytes(Bytes::from_static(self.as_bytes())), None); }
    r.slot.finalized.store(true, Ordering::Release);
    Ok(())
  };
  impl[] Bytes => |self, r| { r.bytes(self); Ok(()) };
  #[cfg(not(target_arch = "wasm32"))] impl[] NativeBytes => |self, r| { r.native_bytes(self); Ok(()) };
  impl[] Vec<u8> => |self, r| { lock(&r.slot.inner).set_vec(self); r.slot.finalized.store(true, Ordering::Release); Ok(()) };
  impl[] &'static [u8] => |self, r| { #[cfg(not(target_arch = "wasm32"))] r.native_bytes(NativeBytes::from_static(self)); #[cfg(target_arch = "wasm32")] r.bytes(Bytes::from_static(self)); Ok(()) };
  impl[] HttpResponseData => |self, r| { r.apply_data(self); Ok(()) };
  #[cfg(feature = "json")] impl[T: Serialize] Json<T> => |self, r| { r.json(&self.0)?; Ok(()) };
  impl[T: Serialize] Postcard<T> => |self, r| { r.postcard(&self.0)?; Ok(()) };
  impl[T: Into<String>] Html<T> => |self, r| { r.html(self.0); Ok(()) };
  impl[T: Into<String>] Text<T> => |self, r| { r.text(self.0); Ok(()) };
  impl[] Redirect => |self, r| { r.redirect_with_status(self.status, &self.location)?; Ok(()) };
  #[cfg(feature = "ssr")] impl[] cordis_ssr::PreparedStream => |self, r| { r.set_prepared_stream(self); Ok(()) };
  impl[T: IntoResponse] (u16, T) => |self, r| { self.1.into_response(r)?; r.status(self.0); Ok(()) };
  #[cfg(not(target_arch = "wasm32"))] impl[] ntex::http::StatusCode => |self, r| { r.finish_empty(self.as_u16(), |_| {}); Ok(()) };
  #[cfg(not(target_arch = "wasm32"))] impl[T: IntoResponse] (ntex::http::StatusCode, T) => |self, r| { self.1.into_response(r)?; r.status(self.0.as_u16()); Ok(()) };
  impl[T: IntoResponse] (Headers, T) => |self, r| { self.1.into_response(r)?; r.with_headers(|h| h.override_from(&self.0)); Ok(()) };
  impl[T: IntoResponse, E: Into<ServerError>] Result<T, E> => |self, r| match self { Ok(v) => v.into_response(r), Err(e) => Err(e.into()) };
}

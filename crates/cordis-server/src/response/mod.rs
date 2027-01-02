mod body;
mod file;
#[cfg(all(not(target_arch = "wasm32"), feature = "static-files"))]
mod file_serving;
mod into;

#[cfg(not(target_arch = "wasm32"))]
pub(in crate::runtime) use body::ExactLengthStream;
pub use body::{FinalizedBody, ResponseInfo, ResponseRef, ResponseTrailers};
#[cfg(feature = "static-files")]
pub use file::SendFileOptions;
#[cfg(all(not(target_arch = "wasm32"), feature = "static-files"))]
pub use file::native::NamedFile;
pub use file::{ContentDisposition, DispositionType};
#[cfg(all(not(target_arch = "wasm32"), feature = "static-files"))]
pub(crate) use file_serving::StaticFileService;
#[cfg(feature = "json")]
pub use into::Json;
pub use into::{AppendHeaders, Html, IntoResponse, IntoResponseParts, Postcard, Redirect, ResponseParts, Text};

use crate::{BodyLimit, BoxByteStream, Headers, Res, ServerError, http};
#[cfg(not(target_arch = "wasm32"))]
use crate::{BoxNativeByteStream, NativeBytes};
use bytes::Bytes;
use cordis_core::lock::lock;
#[cfg(all(not(target_arch = "wasm32"), feature = "json"))]
use cordis_http::NativeBytesWriter;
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
  if overwrite || !h.contains_ntex(&ntex::http::header::CONTENT_TYPE) {
    h.set_ntex_header(ntex::http::header::CONTENT_TYPE, ct);
  }
  #[cfg(target_arch = "wasm32")]
  if overwrite || !h.contains("content-type") {
    h.set_str("content-type", ct);
  }
}

pub(in crate::runtime) fn sanitize_status_text(raw: String) -> Option<String> {
  let val = match cordis_http::sanitize_header_value(&raw) {
    Cow::Borrowed(_) => raw,
    Cow::Owned(s) => s,
  };
  (!val.is_empty()).then_some(val)
}

const MAX_EARLY_HINTS_FLUSHES: usize = 8;
const MAX_EARLY_HINTS_BYTES: usize = 16 * 1024;

#[inline]
fn is_forbidden_early_hint_header(name: &str) -> bool {
  let b = name.as_bytes();
  if b.is_empty() || b.len() > 24 {
    return false;
  }
  let mut low = [0u8; 24];
  for (d, &c) in low.iter_mut().zip(b) {
    *d = c.to_ascii_lowercase();
  }
  matches!(
    &low[..b.len()],
    b"content-length" | b"transfer-encoding" | b"set-cookie" | b"connection" | b"keep-alive" | b"proxy-authenticate" | b"proxy-authorization" | b"proxy-connection" | b"te" | b"trailer" | b"upgrade"
  )
}

pub struct HttpResponseData {
  pub status: u16,
  pub status_text: Option<String>,
  pub headers: Headers,
  pub body: FinalizedBody,
  pub force_close: bool,
  pub trailers: Option<ResponseTrailers>,
  pub early_hints: Vec<Headers>,
}

macro_rules! fwd_body {
  ($($(#[$m:meta])* $fn:ident $(<$g:ident: $b:path>)? ($($arg:ident: $aty:ty),*) -> $ret:ty => $mth:ident);* $(;)?) => {
    $($(#[$m])* pub async fn $fn $(<$g: $b>)? (self $(, $arg: $aty)*) -> Res<$ret> { self.body.$mth($($arg),*).await })*
  };
}

impl HttpResponseData {
  #[inline]
  pub fn new(status: u16, body: impl Into<Bytes>) -> Self {
    Self { status, status_text: None, headers: Headers::new(), body: FinalizedBody::from_bytes(body.into()), force_close: false, trailers: None, early_hints: Vec::new() }
  }

  #[inline]
  pub fn early_hints(&self) -> &[Headers] {
    &self.early_hints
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

  pub(in crate::runtime) fn set_status(&mut self, status: u16) {
    if self.status != status {
      self.status_text = None;
    }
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
  early_hints_bytes: usize,
  pending_early_hints_flushes: usize,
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
  #[cfg(not(target_arch = "wasm32"))]
  early_hints_sink: Option<crate::runtime::server::EarlyHintsSink>,
}

impl ResponseSlot {
  fn take_finalized(&self) -> HttpResponseData {
    let mut g = lock(&self.inner);
    self.finalized.store(true, Ordering::Release);
    g.take_data()
  }
}

struct EarlyHintsReservation<'a> {
  slot: &'a ResponseSlot,
  block_bytes: usize,
  active: bool,
}

impl EarlyHintsReservation<'_> {
  fn commit(mut self, block: Headers) {
    self.active = false;
    let mut g = lock(&self.slot.inner);
    g.pending_early_hints_flushes = g.pending_early_hints_flushes.saturating_sub(1);
    g.data.early_hints.push(block);
  }

  fn rollback(mut self) {
    self.active = false;
    self.release_budget();
  }

  fn release_budget(&self) {
    let mut g = lock(&self.slot.inner);
    g.pending_early_hints_flushes = g.pending_early_hints_flushes.saturating_sub(1);
    g.early_hints_bytes = g.early_hints_bytes.saturating_sub(self.block_bytes);
  }
}

impl Drop for EarlyHintsReservation<'_> {
  fn drop(&mut self) {
    if self.active {
      self.release_budget();
    }
  }
}

fn build_early_hints_block<I, K, V>(headers: I) -> Res<Option<(Headers, usize)>>
where
  I: IntoIterator<Item = (K, V)>,
  K: AsRef<str>,
  V: AsRef<str>,
{
  let mut block = Headers::new();
  let mut block_bytes = 0usize;
  let mut count = 0usize;
  for (k, v) in headers {
    let name = k.as_ref();
    let raw_val = v.as_ref();
    ensure!(cordis_integrity::is_valid_http_token(name), ServerError::internal("invalid early-hints header name"));
    ensure!(!is_forbidden_early_hint_header(name), ServerError::internal("forbidden early-hints header"));
    ensure!(cordis_integrity::is_valid_http_field_value(raw_val), ServerError::internal("invalid early-hints header value"));
    let val = cordis_http::sanitize_header_value(raw_val);
    let trimmed = val.trim_matches(|c| c == ' ' || c == '\t');
    block_bytes = block_bytes.saturating_add(name.len() + trimmed.len() + 4);
    ensure!(block_bytes <= MAX_EARLY_HINTS_BYTES, ServerError::internal("early-hints byte limit exceeded"));
    block.append(name, trimmed);
    count += 1;
  }
  Ok((count > 0).then_some((block, block_bytes)))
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
    self.inner.data.headers.remove_discard(name.as_ref());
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
    ["content-type", "content-length"].into_iter().for_each(|k| self.inner.data.headers.remove_discard(k));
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

macro_rules! fwd_batch {
  ($($(#[$m:meta])* $fn:ident($($arg:ident: $ty:ty),*)),* $(,)?) => {
    $($(#[$m])* pub fn $fn(&self, $($arg: $ty),*) -> &Self { self.batch(|b| { b.$fn($($arg),*); }); self })*
  };
}

impl Response {
  #[inline]
  pub fn new() -> Self {
    Self {
      slot: Arc::new(ResponseSlot {
        finalized: AtomicBool::new(false),
        inner: Mutex::new(ResponseInner { data: HttpResponseData::new(200, Bytes::new()), early_hints_bytes: 0, pending_early_hints_flushes: 0 }),
        #[cfg(not(target_arch = "wasm32"))]
        early_hints_sink: None,
      }),
    }
  }

  #[cfg(not(target_arch = "wasm32"))]
  #[inline]
  pub(in crate::runtime) fn new_with_early_hints(early_hints_sink: Option<crate::runtime::server::EarlyHintsSink>) -> Self {
    Self {
      slot: Arc::new(ResponseSlot {
        finalized: AtomicBool::new(false),
        inner: Mutex::new(ResponseInner { data: HttpResponseData::new(200, Bytes::new()), early_hints_bytes: 0, pending_early_hints_flushes: 0 }),
        early_hints_sink,
      }),
    }
  }

  fn reserve_early_hints(&self, block_bytes: usize) -> Res<EarlyHintsReservation<'_>> {
    let mut g = lock(&self.slot.inner);
    ensure!(!self.slot.finalized.load(Ordering::Acquire), ServerError::internal("cannot write early hints after response is finalized"));
    let total_flushes = g.data.early_hints.len().saturating_add(g.pending_early_hints_flushes);
    ensure!(total_flushes < MAX_EARLY_HINTS_FLUSHES, ServerError::internal("early-hints flush limit exceeded"));
    let new_total = g.early_hints_bytes.saturating_add(block_bytes);
    ensure!(new_total <= MAX_EARLY_HINTS_BYTES, ServerError::internal("early-hints byte limit exceeded"));
    g.pending_early_hints_flushes += 1;
    g.early_hints_bytes = new_total;
    Ok(EarlyHintsReservation { slot: &self.slot, block_bytes, active: true })
  }

  fn prepare_early_hints<I, K, V>(&self, headers: I) -> Res<Option<(Headers, EarlyHintsReservation<'_>)>>
  where
    I: IntoIterator<Item = (K, V)>,
    K: AsRef<str>,
    V: AsRef<str>,
  {
    ensure!(!self.is_finalized(), ServerError::internal("cannot write early hints after response is finalized"));
    let Some((block, block_bytes)) = build_early_hints_block(headers)? else {
      return Ok(None);
    };
    let reservation = self.reserve_early_hints(block_bytes)?;
    Ok(Some((block, reservation)))
  }

  #[inline]
  fn finish_early_hints(reservation: EarlyHintsReservation<'_>, block: Headers, delivered: bool) {
    if delivered {
      reservation.commit(block);
    } else {
      reservation.rollback();
    }
  }

  /// Validates, records, and immediately flushes an RFC 8297 HTTP `103 Early Hints` interim response block.
  pub fn write_early_hints<I, K, V>(&self, headers: I) -> Res<&Self>
  where
    I: IntoIterator<Item = (K, V)>,
    K: AsRef<str>,
    V: AsRef<str>,
  {
    let Some((block, reservation)) = self.prepare_early_hints(headers)? else {
      return Ok(self);
    };
    #[cfg(not(target_arch = "wasm32"))]
    let delivered = self.slot.early_hints_sink.as_ref().map_or(Ok(true), |sink| sink.flush(&block))?;
    #[cfg(target_arch = "wasm32")]
    let delivered = true;
    Self::finish_early_hints(reservation, block, delivered);
    Ok(self)
  }

  /// Validates, records, and asynchronously flushes an RFC 8297 HTTP `103 Early Hints` interim response block.
  pub async fn write_early_hints_async<I, K, V>(&self, headers: I) -> Res<&Self>
  where
    I: IntoIterator<Item = (K, V)>,
    K: AsRef<str>,
    V: AsRef<str>,
  {
    let Some((block, reservation)) = self.prepare_early_hints(headers)? else {
      return Ok(self);
    };
    #[cfg(not(target_arch = "wasm32"))]
    let delivered = match self.slot.early_hints_sink.as_ref() {
      Some(sink) => sink.flush_async(&block).await?,
      None => true,
    };
    #[cfg(target_arch = "wasm32")]
    let delivered = true;
    Self::finish_early_hints(reservation, block, delivered);
    Ok(self)
  }

  /// Validates, records, and flushes an RFC 8297 HTTP `103 Early Hints` block containing `Link` headers.
  pub fn write_early_hints_links<I, S>(&self, links: I) -> Res<&Self>
  where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
  {
    self.write_early_hints(links.into_iter().map(|v| ("link", v)))
  }

  /// Validates, records, and asynchronously flushes an RFC 8297 HTTP `103 Early Hints` block containing `Link` headers.
  pub async fn write_early_hints_links_async<I, S>(&self, links: I) -> Res<&Self>
  where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
  {
    self.write_early_hints_async(links.into_iter().map(|v| ("link", v))).await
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
    lock(&self.slot.inner).data.headers.contains(name.as_ref())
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

  pub fn set_private_cookie(&self, name: &str, value: &str, options: &http::cookie::CookieOptions, ring: &http::cookie::CookieKeyRing) -> Res<&Self> {
    self.set_cookie(name, &http::cookie::encrypt_cookie_value(name, value, ring)?, options)
  }

  pub fn clear_cookie(&self, name: &str, options: &http::cookie::CookieOptions) -> Res<&Self> {
    self.set_cookie(name, "", &http::cookie::CookieOptions { max_age: Some(0), expires: Some(0), ..options.clone() })
  }

  pub fn redirect(&self, location: impl AsRef<str>) -> Res<&Self> {
    self.redirect_with_status(303, location)
  }

  pub fn redirect_temporary(&self, location: impl AsRef<str>) -> Res<&Self> {
    self.redirect_with_status(307, location)
  }

  pub fn redirect_permanent(&self, location: impl AsRef<str>) -> Res<&Self> {
    self.redirect_with_status(308, location)
  }

  #[inline]
  pub(super) fn set_final_body(&self, body: FinalizedBody) -> &Self {
    lock(&self.slot.inner).set_body(body);
    self.slot.finalized.store(true, Ordering::Release);
    self
  }

  pub fn stream(&self, s: BoxByteStream) -> &Self {
    self.set_final_body(FinalizedBody::Stream { stream: s, content_length: None })
  }

  pub fn stream_with_trailers(&self, s: BoxByteStream, trailers: ResponseTrailers) -> &Self {
    self.with_data(|d, fin| (d.body, d.trailers, *fin) = (FinalizedBody::Stream { stream: s, content_length: None }, Some(trailers), true))
  }

  pub fn send(&self, value: impl IntoResponse) -> Res<&Self> {
    value.into_response(self)?;
    Ok(self)
  }

  pub(crate) fn with_data(&self, f: impl FnOnce(&mut HttpResponseData, &mut bool)) -> &Self {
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

  pub(in crate::runtime) fn apply_data(&self, d: HttpResponseData) {
    self.with_data(|dst, fin| {
      dst.set_status(d.status);
      dst.status_text = d.status_text.or_else(|| dst.status_text.take());
      dst.headers.extend_from(&d.headers);
      dst.early_hints.extend(d.early_hints);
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
    self.set_final_body(FinalizedBody::from_native_bytes(d.into()))
  }

  pub fn native_stream(&self, s: BoxNativeByteStream) -> &Self {
    self.set_final_body(FinalizedBody::NativeStream { stream: s, content_length: None })
  }

  pub(in crate::runtime) fn reset_for_error(&self) {
    const KEEP: &[&str] = &[
      "access-control-allow-origin", "access-control-allow-credentials", "access-control-expose-headers", "access-control-allow-methods", "access-control-allow-headers", "access-control-max-age",
      "vary",
    ];
    self.with_data(|d, fin| {
      (*fin, d.status, d.status_text, d.body, d.trailers) = (false, 200, None, FinalizedBody::Empty, None);
      if !d.headers.is_empty() {
        d.headers.retain_keys(|k| KEEP.contains(&k));
      }
    });
  }

  #[inline]
  pub(in crate::runtime) fn into_data(self) -> HttpResponseData {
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

#[cfg(all(not(target_arch = "wasm32"), feature = "static-files"))]
impl Response {
  pub async fn send_file(&self, req: &crate::Request, fs: &cordis_fs::Fs, path: impl AsRef<str>, options: &SendFileOptions) -> Res<&Self> {
    file::native::serve_single_file(req, self, fs, path.as_ref(), options).await?;
    Ok(self)
  }

  pub async fn download(&self, req: &crate::Request, fs: &cordis_fs::Fs, path: impl AsRef<str>, filename: impl Into<String>, options: &SendFileOptions) -> Res<&Self> {
    let mut opts = options.clone();
    opts.disposition = Some(ContentDisposition::attachment_filename(filename)?);
    file::native::serve_single_file(req, self, fs, path.as_ref(), &opts).await?;
    Ok(self)
  }
}

#[cfg(feature = "ssr")]
impl cordis_ssr::SsrHeaderSink for HttpResponseData {
  fn set_status(&mut self, status: u16) {
    self.set_status(status);
  }
  fn has_header(&self, name: &str) -> bool {
    self.headers.contains(name)
  }
  fn set_header(&mut self, name: &str, value: &str) {
    self.headers.set_sanitized(name, value);
  }
  fn append_header(&mut self, name: &str, value: &str) {
    self.headers.append_sanitized(name, value);
  }
}

#[cfg(feature = "ssr")]
fn early_hints_has_link(early_hints: &[Headers], link: &str) -> bool {
  early_hints.iter().any(|h| h.get_all_iter("link").any(|v| v == link))
}

#[cfg(feature = "ssr")]
struct DedupSsrHeaderSink<'a>(&'a mut HttpResponseData);

#[cfg(feature = "ssr")]
impl cordis_ssr::SsrHeaderSink for DedupSsrHeaderSink<'_> {
  fn set_status(&mut self, status: u16) {
    self.0.set_status(status);
  }
  fn has_header(&self, name: &str) -> bool {
    self.0.headers.contains(name)
  }
  fn set_header(&mut self, name: &str, value: &str) {
    if name.eq_ignore_ascii_case("link") && early_hints_has_link(&self.0.early_hints, value) {
      return;
    }
    self.0.headers.set_sanitized(name, value);
  }
  fn append_header(&mut self, name: &str, value: &str) {
    if name.eq_ignore_ascii_case("link") && early_hints_has_link(&self.0.early_hints, value) {
      return;
    }
    self.0.headers.append_sanitized(name, value);
  }
}

#[cfg(feature = "ssr")]
fn collect_ssr_early_hint_links(opts: &cordis_ssr::RenderOptions, extra_links: &[String]) -> Vec<String> {
  let mut out = Vec::new();
  let mut push_unique = |hdr: String| {
    if !hdr.is_empty() && !out.iter().any(|existing: &String| existing == &hdr) {
      out.push(hdr);
    }
  };
  if opts.emit_link_headers {
    for s in &opts.bootstrap_scripts {
      if let Some(hdr) = cordis_ssr::format_link_header(&s.src, "preload", Some("script"), s.crossorigin.as_deref()) {
        push_unique(hdr);
      }
    }
    for m in &opts.bootstrap_modules {
      if let Some(hdr) = cordis_ssr::format_link_header(&m.src, "modulepreload", None, m.crossorigin.as_deref()) {
        push_unique(hdr);
      }
    }
  }
  for l in extra_links {
    push_unique(l.clone());
  }
  out
}

#[cfg(feature = "ssr")]
impl Response {
  fn apply_ssr_options_inner(d: &mut HttpResponseData, opts: &cordis_ssr::RenderOptions) {
    if d.early_hints.is_empty() {
      opts.apply_response_headers_to(d);
    } else {
      opts.apply_response_headers_to(&mut DedupSsrHeaderSink(d));
    }
  }

  /// Flushes validated `Link` preload headers derived from `RenderOptions` as HTTP `103 Early Hints`.
  pub fn write_early_hints_ssr_options(&self, opts: &cordis_ssr::RenderOptions) -> Res<&Self> {
    let links = collect_ssr_early_hint_links(opts, &[]);
    self.write_early_hints_links(&links)
  }

  pub fn set_html_with_options(&self, html: impl Into<String>, opts: &cordis_ssr::RenderOptions) -> &Self {
    self.finish_with(|d| Self::apply_ssr_options_inner(d, opts), FinalizedBody::from_vec(html.into().into_bytes()))
  }

  pub fn set_html_with_nonce_and_links(&self, html: impl Into<String>, nonce: Option<&str>, nonce_policy: cordis_ssr::NoncePolicy, link_headers: &[String]) -> &Self {
    self.finish_with(
      |d| {
        for hdr in link_headers {
          if d.early_hints.is_empty() || !early_hints_has_link(&d.early_hints, hdr) {
            cordis_ssr::SsrHeaderSink::append_header(d, "link", hdr);
          }
        }
        cordis_ssr::apply_html_security_headers_to(d, nonce, nonce_policy);
      },
      FinalizedBody::from_vec(html.into().into_bytes()),
    )
  }

  fn resolve_ssr_nonce(opts: &mut cordis_ssr::RenderOptions) -> Res<()> {
    if opts.nonce.is_none() {
      opts.nonce = opts.try_resolve_nonce().map_err(|e| ServerError::internal(format!("SSR nonce generation failed: {e}")))?;
    }
    Ok(())
  }

  fn finish_ssr_stream(&self, opts: &cordis_ssr::RenderOptions, s: BoxByteStream) -> &Self {
    self.finish_with(|d| Self::apply_ssr_options_inner(d, opts), FinalizedBody::Stream { stream: s, content_length: None })
  }

  pub fn set_prepared_stream_with(&self, prepared: cordis_ssr::PreparedStream, wrap: impl FnOnce(cordis_ssr::HtmlStream) -> BoxByteStream) -> &Self {
    let (opts, stream) = prepared.into_parts();
    self.finish_ssr_stream(&opts, wrap(stream))
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub fn set_prepared_native_stream_with(&self, prepared: cordis_ssr::PreparedStream, wrap: impl FnOnce(cordis_ssr::HtmlStream) -> BoxNativeByteStream) -> &Self {
    let (opts, stream) = prepared.into_parts();
    self.finish_with(|d| Self::apply_ssr_options_inner(d, &opts), FinalizedBody::NativeStream { stream: wrap(stream), content_length: None })
  }

  fn ssr_byte_stream(stream: cordis_ssr::HtmlStream) -> BoxByteStream {
    Box::pin(futures_util::StreamExt::map(stream, |r| r.map(Bytes::from).map_err(|e| ServerError::internal(e.to_string()))))
  }

  pub fn set_prepared_stream(&self, prepared: cordis_ssr::PreparedStream) -> &Self {
    let (opts, stream) = prepared.into_parts();
    self.finish_ssr_stream(&opts, Self::ssr_byte_stream(stream))
  }

  pub async fn set_html_stream_prepared(&self, html: cordis_ssr::Html, mut opts: cordis_ssr::RenderOptions) -> Res<&Self> {
    Self::resolve_ssr_nonce(&mut opts)?;
    Ok(self.set_prepared_stream(cordis_ssr::prepare_stream_with_options(html, opts).await.map_err(|e| ServerError::internal(e.to_string()))?))
  }

  /// Flushes validated preload `Link` headers as HTTP `103 Early Hints` before awaiting
  /// `cordis_ssr::prepare_stream_with_options`, avoiding duplicate `Link` headers on the final response
  /// and attaching any undelivered `Link` headers to the final response when `103 Early Hints` are unsupported.
  pub async fn set_html_stream_prepared_with_early_hints(&self, html: cordis_ssr::Html, mut opts: cordis_ssr::RenderOptions, link_headers: &[String]) -> Res<&Self> {
    Self::resolve_ssr_nonce(&mut opts)?;
    let links = collect_ssr_early_hint_links(&opts, link_headers);
    self.write_early_hints_links_async(&links).await?;
    let prepared = cordis_ssr::prepare_stream_with_options(html, opts).await.map_err(|e| ServerError::internal(e.to_string()))?;
    let (opts, stream) = prepared.into_parts();
    Ok(self.finish_with(
      |d| {
        Self::apply_ssr_options_inner(d, &opts);
        for hdr in &links {
          let trimmed = hdr.trim_matches(|c| c == ' ' || c == '\t');
          if !trimmed.is_empty() && !early_hints_has_link(&d.early_hints, trimmed) && !d.headers.get_all_iter("link").any(|v| v == trimmed) {
            cordis_ssr::SsrHeaderSink::append_header(d, "link", trimmed);
          }
        }
      },
      FinalizedBody::Stream { stream: Self::ssr_byte_stream(stream), content_length: None },
    ))
  }

  pub fn set_html_stream_with_options(&self, html: cordis_ssr::Html, mut opts: cordis_ssr::RenderOptions) -> &Self {
    if opts.nonce.as_deref().is_some_and(|n| !cordis_ssr::is_valid_csp_nonce(n)) || Self::resolve_ssr_nonce(&mut opts).is_err() {
      opts.response.seal();
      return self.finish_with(
        |d| {
          d.set_status(500);
          set_static_ct(&mut d.headers, CT_TEXT_PLAIN, true);
          d.headers.set_str("x-content-type-options", "nosniff");
        },
        FinalizedBody::from_static(b"Internal Server Error"),
      );
    }
    let opts_ref = opts.clone();
    let stream = cordis_ssr::into_box_byte_stream(html, opts, |e| ServerError::internal(e.to_string()));
    self.finish_ssr_stream(&opts_ref, stream)
  }
}

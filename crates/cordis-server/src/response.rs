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
use std::{
  borrow::Cow,
  sync::{Arc, Mutex},
};

#[cfg(not(target_arch = "wasm32"))]
type StaticCt = ntex::http::header::HeaderValue;
#[cfg(target_arch = "wasm32")]
type StaticCt = &'static str;

macro_rules! static_ct {
  ($s:expr) => {{
    #[cfg(not(target_arch = "wasm32"))]
    {
      ntex::http::header::HeaderValue::from_static($s)
    }
    #[cfg(target_arch = "wasm32")]
    {
      $s
    }
  }};
}
const CT_TEXT_PLAIN: StaticCt = static_ct!("text/plain; charset=utf-8");
const CT_TEXT_HTML: StaticCt = static_ct!("text/html; charset=utf-8");
#[cfg(feature = "json")]
const CT_JSON: StaticCt = static_ct!("application/json");
const CT_POSTCARD: StaticCt = static_ct!(crate::protocol::POSTCARD_CONTENT_TYPE);

#[inline]
fn set_static_ct(h: &mut Headers, ct: StaticCt, overwrite: bool) {
  #[cfg(not(target_arch = "wasm32"))]
  if overwrite || !h.contains_ntex(&ntex::http::header::CONTENT_TYPE) {
    h.set_ntex_header(ntex::http::header::CONTENT_TYPE, ct);
  }
  #[cfg(target_arch = "wasm32")]
  if overwrite || !h.has("content-type") {
    h.set_str("content-type", ct);
  }
}

pub(crate) fn sanitize_status_text(raw: String) -> Option<String> {
  let val = match cordis_http::sanitize_header_value(&raw) {
    Cow::Borrowed(_) => raw,
    Cow::Owned(s) => s,
  };
  (!val.is_empty()).then_some(val)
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
    self.into_bytes_with_limit(BodyLimit::default()).await
  }

  pub async fn into_bytes_with_limit(self, limit: BodyLimit) -> Res<Bytes> {
    let too_large = |max: usize| ServerError::payload_too_large(format!("response body exceeds limit of {max} bytes")).with_code("PAYLOAD_TOO_LARGE");
    match self {
      Self::Empty | Self::Head { .. } => Ok(Bytes::new()),
      Self::Bytes(b) => {
        if let BodyLimit::Bytes(max) = limit
          && b.len() > max
        {
          return Err(too_large(max));
        }
        Ok(b)
      }
      Self::Stream { stream, content_length } => {
        if let BodyLimit::Bytes(max) = limit
          && content_length.is_some_and(|cl| cl > max as u64)
        {
          return Err(too_large(max));
        }
        let mut s = cordis_core::lock::into_inner(stream);
        let mut out = bytes::BytesMut::new();
        let mut total = 0usize;
        while let Some(c) = s.next().await {
          let chunk = c?;
          total = total.checked_add(chunk.len()).ok_or_else(|| ServerError::payload_too_large("response body size overflow").with_code("PAYLOAD_TOO_LARGE"))?;
          if let BodyLimit::Bytes(max) = limit
            && total > max
          {
            return Err(too_large(max));
          }
          out.extend_from_slice(&chunk);
        }
        Ok(out.freeze())
      }
    }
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
}

/// RFC 9110 Section 6.5.1 forbidden trailer field names (framing, routing,
/// request modifiers/conditionals, authentication, response controls, and
/// representation framing).
const FORBIDDEN_TRAILER_NAMES: &[&str] = &[
  "age", "authorization", "cache-control", "connection", "content-encoding", "content-length", "content-range", "content-type", "cookie", "date", "expect", "expires", "host", "if-match",
  "if-modified-since", "if-none-match", "if-range", "if-unmodified-since", "keep-alive", "location", "max-forwards", "pragma", "proxy-authenticate", "proxy-authorization", "proxy-connection",
  "range", "retry-after", "set-cookie", "te", "trailer", "transfer-encoding", "upgrade", "vary", "warning", "www-authenticate",
];

#[inline]
fn is_forbidden_trailer_name(name: &str) -> bool {
  FORBIDDEN_TRAILER_NAMES.iter().any(|&f| name.eq_ignore_ascii_case(f))
}

/// Returns `true` if `(name, value)` is a valid RFC 9110 Section 6.5.1 trailer field.
#[inline]
pub(crate) fn is_valid_trailer_field(name: &str, value: &str) -> bool {
  cordis_http::is_valid_http_token(name) && cordis_http::is_valid_http_field_value(value) && !is_forbidden_trailer_name(name)
}

fn filter_valid_trailers(mut trailers: Headers) -> Option<Headers> {
  if trailers.is_empty() {
    return None;
  }
  trailers.retain_keys(|k| cordis_http::is_valid_http_token(k) && !is_forbidden_trailer_name(k));
  if trailers.iter().any(|(_, v)| !cordis_http::is_valid_http_field_value(v)) {
    let mut clean = Headers::new();
    for (k, v) in trailers.iter() {
      if is_valid_trailer_field(k, v) {
        clean.append_str(k, v);
      }
    }
    trailers = clean;
  }
  (!trailers.is_empty()).then_some(trailers)
}

/// Shared slot for streaming response trailers populated when a response body stream finishes.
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
}

pub struct HttpResponseData {
  pub status: u16,
  pub status_text: Option<String>,
  pub headers: Headers,
  pub body: FinalizedBody,
  pub force_close: bool,
  pub trailers: Option<ResponseTrailers>,
}
impl HttpResponseData {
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
    if self.status != status {
      self.status_text = None;
    }
    self.status = status;
  }

  pub async fn bytes(self) -> Res<Bytes> {
    self.body.into_bytes().await
  }

  pub async fn bytes_with_limit(self, limit: BodyLimit) -> Res<Bytes> {
    self.body.into_bytes_with_limit(limit).await
  }

  pub async fn into_text(self) -> Res<String> {
    self.body.into_text().await
  }

  pub async fn into_text_with_limit(self, limit: BodyLimit) -> Res<String> {
    self.body.into_text_with_limit(limit).await
  }

  #[cfg(feature = "json")]
  pub async fn into_json<T: DeserializeOwned>(self) -> Res<T> {
    self.body.into_json().await
  }

  #[cfg(feature = "json")]
  pub async fn into_json_with_limit<T: DeserializeOwned>(self, limit: BodyLimit) -> Res<T> {
    self.body.into_json_with_limit(limit).await
  }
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
      Self::Stream(s) => FinalizedBody::Stream { stream: Mutex::new(Box::pin(s.map(|r| r.map(cordis_http::native_to_bytes)))), content_length },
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
  #[inline]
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
    self.data.trailers = None;
    self.finalized = true;
  }

  #[cfg(not(target_arch = "wasm32"))]
  #[inline]
  fn set_native(&mut self, nb: Option<NativeBody>) {
    self.data.body = FinalizedBody::Empty;
    self.data.trailers = None;
    self.native = nb;
    self.finalized = true;
  }

  fn take_data(&mut self) -> HttpResponseData {
    self.finalized = true;
    let st = self.data.status;
    std::mem::replace(&mut self.data, HttpResponseData::new(st, Bytes::new()))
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
  #[inline]
  pub fn new() -> Self {
    Self {
      inner: Arc::new(Mutex::new(ResponseInner {
        data: HttpResponseData::new(200, Bytes::new()),
        finalized: false,
        #[cfg(not(target_arch = "wasm32"))]
        native: None,
      })),
    }
  }

  pub fn status(&self, s: u16) -> &Self {
    lock(&self.inner).data.set_status(s);
    self
  }

  pub fn status_code(&self) -> u16 {
    lock(&self.inner).data.status
  }

  pub fn status_text(&self) -> String {
    let g = lock(&self.inner);
    g.data.status_text.as_deref().unwrap_or_else(|| crate::protocol::default_status_message(g.data.status)).to_owned()
  }

  pub fn set_status_text(&self, text: impl Into<String>) -> &Self {
    lock(&self.inner).data.status_text = sanitize_status_text(text.into());
    self
  }

  pub fn header(&self, name: impl AsRef<str>) -> Option<String> {
    lock(&self.inner).data.headers.get_joined(name.as_ref()).map(Cow::into_owned)
  }

  pub fn has_header(&self, name: impl AsRef<str>) -> bool {
    lock(&self.inner).data.headers.has(name.as_ref())
  }

  pub fn remove_header(&self, name: impl AsRef<str>) -> &Self {
    lock(&self.inner).data.headers.delete(name.as_ref());
    self
  }

  pub fn set_header(&self, n: impl AsRef<str>, v: impl Into<String>) -> &Self {
    lock(&self.inner).data.headers.set_sanitized(n.as_ref(), &v.into());
    self
  }

  pub fn append_header(&self, n: impl AsRef<str>, v: impl Into<String>) -> &Self {
    lock(&self.inner).data.headers.append_sanitized(n.as_ref(), &v.into());
    self
  }

  pub fn with_headers(&self, f: impl FnOnce(&mut Headers)) -> &Self {
    f(&mut lock(&self.inner).data.headers);
    self
  }

  fn with_data(&self, f: impl FnOnce(&mut HttpResponseData, &mut bool)) -> &Self {
    let mut g = lock(&self.inner);
    #[cfg(not(target_arch = "wasm32"))]
    {
      g.native = None;
    }
    let ResponseInner { data, finalized, .. } = &mut *g;
    f(data, finalized);
    self
  }

  pub fn is_finalized(&self) -> bool {
    lock(&self.inner).finalized
  }

  fn finish(&self, body: FinalizedBody) -> &Self {
    self.with_data(|d, fin| {
      d.body = body;
      d.trailers = None;
      *fin = true;
    })
  }

  #[inline]
  fn finish_with_ct(&self, ct: StaticCt, overwrite_ct: bool, b: Vec<u8>) -> &Self {
    let mut g = lock(&self.inner);
    set_static_ct(&mut g.data.headers, ct, overwrite_ct);
    g.set_vec(b);
    self
  }

  pub(crate) fn finish_empty(&self, status: u16, f: impl FnOnce(&mut Headers)) -> &Self {
    self.with_data(|d, fin| {
      d.set_status(status);
      f(&mut d.headers);
      d.body = FinalizedBody::Empty;
      d.trailers = None;
      *fin = true;
    })
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub(crate) fn finish_native_with(&self, f: impl FnOnce(&mut HttpResponseData), nb: Option<NativeBody>) -> &Self {
    let mut g = lock(&self.inner);
    f(&mut g.data);
    g.set_native(nb);
    self
  }

  pub fn bytes(&self, d: impl Into<Bytes>) -> &Self {
    self.finish(FinalizedBody::from_bytes(d.into()))
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub fn native_bytes(&self, d: impl Into<NativeBytes>) -> &Self {
    let d = d.into();
    lock(&self.inner).set_native((!d.is_empty()).then_some(NativeBody::Bytes(d)));
    self
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub fn native_stream(&self, s: BoxNativeByteStream) -> &Self {
    lock(&self.inner).set_native(Some(NativeBody::Stream(s)));
    self
  }

  #[inline]
  pub fn text(&self, text: impl Into<String>) -> &Self {
    self.finish_with_ct(CT_TEXT_PLAIN, false, text.into().into_bytes())
  }

  pub fn html(&self, html: impl Into<String>) -> &Self {
    self.finish_with_ct(CT_TEXT_HTML, false, html.into().into_bytes())
  }

  #[cfg(feature = "json")]
  pub fn json<T: Serialize>(&self, v: &T) -> Res<&Self> {
    #[cfg(not(target_arch = "wasm32"))]
    {
      let mut w = NativeBytesWriter(ntex::util::BytesMut::with_capacity(128));
      serde_json::to_writer(&mut w, v).map_err(|e| ServerError::internal(e.to_string()))?;
      let mut g = lock(&self.inner);
      set_static_ct(&mut g.data.headers, CT_JSON, true);
      let b = w.0.freeze();
      g.set_native((!b.is_empty()).then_some(NativeBody::Bytes(b)));
      Ok(self)
    }
    #[cfg(target_arch = "wasm32")]
    Ok(self.finish_with_ct(CT_JSON, true, serde_json::to_vec(v).map_err(|e| ServerError::internal(e.to_string()))?))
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
    Ok(self.append_header("set-cookie", http::cookie::format_set_cookie(name, "", &http::cookie::CookieOptions { max_age: Some(0), expires: Some(0), ..options.clone() })?))
  }

  pub fn no_content(&self) -> &Self {
    self.finish_empty(204, |h| {
      h.delete("content-type");
      h.delete("content-length");
    })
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

  pub fn stream(&self, s: BoxByteStream) -> &Self {
    self.finish(FinalizedBody::Stream { stream: Mutex::new(s), content_length: None })
  }

  pub fn stream_with_trailers(&self, s: BoxByteStream, trailers: ResponseTrailers) -> &Self {
    self.with_data(|d, fin| {
      d.body = FinalizedBody::Stream { stream: Mutex::new(s), content_length: None };
      d.trailers = Some(trailers);
      *fin = true;
    })
  }

  pub fn send(&self, value: impl IntoResponse) -> Res<&Self> {
    value.into_response(self)?;
    Ok(self)
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub(crate) fn reset_for_error(&self) {
    const KEEP: &[&str] = &[
      "access-control-allow-origin", "access-control-allow-credentials", "access-control-expose-headers", "access-control-allow-methods", "access-control-allow-headers", "access-control-max-age",
      "vary",
    ];
    self.with_data(|d, fin| {
      *fin = false;
      d.status = 200;
      d.status_text = None;
      d.body = FinalizedBody::Empty;
      d.trailers = None;
      if !d.headers.is_empty() {
        d.headers.retain_keys(|k| KEEP.contains(&k));
      }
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
    let data = std::cell::RefCell::new(d);
    opts.apply_response_headers(
      |s| data.borrow_mut().set_status(s),
      |k| data.borrow().headers.has(k),
      |k, v| data.borrow_mut().headers.set_sanitized(k, v),
      |k, v| data.borrow_mut().headers.append_sanitized(k, v),
    );
  }

  #[cfg(feature = "ssr")]
  pub fn set_html_with_options(&self, html: impl Into<String>, opts: &cordis_ssr::RenderOptions) -> &Self {
    let mut g = lock(&self.inner);
    Self::apply_ssr_options_inner(&mut g.data, opts);
    g.set_vec(html.into().into_bytes());
    self
  }

  #[cfg(feature = "ssr")]
  fn resolve_ssr_nonce(opts: &mut cordis_ssr::RenderOptions) -> Res<()> {
    #[cfg(not(target_arch = "wasm32"))]
    if opts.nonce.is_none() && opts.nonce_policy == cordis_ssr::NoncePolicy::PerRequest {
      opts.nonce = Some(cordis_ssr::try_generate_csp_nonce().map_err(|e| ServerError::internal(format!("SSR nonce generation failed: {e}")))?);
    }
    #[cfg(target_arch = "wasm32")]
    let _ = opts;
    Ok(())
  }

  #[cfg(feature = "ssr")]
  fn finish_ssr_stream(&self, f: impl FnOnce(&mut HttpResponseData) -> BoxByteStream) -> &Self {
    self.with_data(|d, fin| {
      let s = f(d);
      d.body = FinalizedBody::Stream { stream: Mutex::new(s), content_length: None };
      d.trailers = None;
      *fin = true;
    })
  }

  #[cfg(feature = "ssr")]
  pub fn set_html_stream_with_options(&self, html: cordis_ssr::Html, mut opts: cordis_ssr::RenderOptions) -> &Self {
    if let Err(e) = Self::resolve_ssr_nonce(&mut opts) {
      opts.response.seal();
      return self.with_data(|d, fin| {
        d.set_status(500);
        d.headers.set_str("content-type", "text/plain; charset=utf-8");
        d.body = FinalizedBody::from_bytes(Bytes::from(e.to_string()));
        d.trailers = None;
        *fin = true;
      });
    }
    self.finish_ssr_stream(|d| {
      Self::apply_ssr_options_inner(d, &opts);
      cordis_ssr::into_box_byte_stream(html, opts, |e| ServerError::internal(e.to_string()))
    })
  }

  #[cfg(feature = "ssr")]
  pub fn set_prepared_stream(&self, prepared: cordis_ssr::PreparedStream) -> &Self {
    self.finish_ssr_stream(|d| {
      Self::apply_ssr_options_inner(d, prepared.options());
      prepared.into_byte_stream(|e| ServerError::internal(e.to_string()))
    })
  }

  #[cfg(feature = "ssr")]
  pub async fn set_html_stream_prepared(&self, html: cordis_ssr::Html, mut opts: cordis_ssr::RenderOptions) -> Res<&Self> {
    Self::resolve_ssr_nonce(&mut opts)?;
    Ok(self.set_prepared_stream(cordis_ssr::prepare_stream_with_options(html, opts).await.map_err(|e| ServerError::internal(e.to_string()))?))
  }

  pub(crate) fn apply_data(&self, d: HttpResponseData) {
    self.with_data(|dst, fin| {
      dst.set_status(d.status);
      if d.status_text.is_some() {
        dst.status_text = d.status_text;
      }
      dst.headers.extend_from(&d.headers);
      dst.force_close |= d.force_close;
      dst.body = d.body;
      dst.trailers = d.trailers;
      *fin = true;
    });
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub(crate) fn into_native(self) -> (HttpResponseData, Option<NativeBody>) {
    match Arc::try_unwrap(self.inner) {
      Ok(m) => {
        let i = cordis_core::lock::into_inner(m);
        (i.data, i.native)
      }
      Err(a) => {
        let mut g = lock(&a);
        (g.take_data(), g.native.take())
      }
    }
  }

  pub fn finalize(&self) -> HttpResponseData {
    let mut g = lock(&self.inner);
    #[cfg_attr(target_arch = "wasm32", allow(unused_mut))]
    let mut data = g.take_data();
    #[cfg(not(target_arch = "wasm32"))]
    if let Some(nb) = g.native.take() {
      data.body = nb.into_finalized(None);
    }
    data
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
  pub fn to(location: impl Into<String>) -> Self {
    Self { status: 303, location: location.into() }
  }

  pub fn temporary(location: impl Into<String>) -> Self {
    Self { status: 307, location: location.into() }
  }

  pub fn permanent(location: impl Into<String>) -> Self {
    Self { status: 308, location: location.into() }
  }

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
    let mut g = lock(&r.inner);
    if !g.finalized {
      #[cfg(not(target_arch = "wasm32"))]
      {
        g.native = None;
      }
      g.data.body = FinalizedBody::Empty;
      g.data.trailers = None;
      g.finalized = true;
    }
    Ok(())
  };
  impl[] String => |self, r| { r.text(self); Ok(()) };
  impl[] &'static str => |self, r| {
    let mut g = lock(&r.inner);
    set_static_ct(&mut g.data.headers, CT_TEXT_PLAIN, false);
    #[cfg(not(target_arch = "wasm32"))] g.set_native((!self.is_empty()).then(|| NativeBody::Bytes(NativeBytes::from_static(self.as_bytes()))));
    #[cfg(target_arch = "wasm32")] { g.data.body = FinalizedBody::from_bytes(Bytes::from_static(self.as_bytes())); g.data.trailers = None; g.finalized = true; }
    Ok(())
  };
  impl[] Bytes => |self, r| { r.bytes(self); Ok(()) };
  #[cfg(not(target_arch = "wasm32"))] impl[] NativeBytes => |self, r| { r.native_bytes(self); Ok(()) };
  impl[] Vec<u8> => |self, r| { lock(&r.inner).set_vec(self); Ok(()) };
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

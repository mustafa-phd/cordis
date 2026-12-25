use crate::{BoxByteStream, Headers, Res, ServerError, http};
#[cfg(not(target_arch = "wasm32"))]
use crate::{BoxNativeByteStream, NativeBytes};
use bytes::Bytes;
use cordis_core::lock::lock;
#[cfg(not(target_arch = "wasm32"))]
use cordis_http::NativeBytesWriter;
use futures_util::StreamExt;
use serde::{Serialize, de::DeserializeOwned};
use std::{
  borrow::Cow,
  sync::{Arc, Mutex},
};

#[cfg(not(target_arch = "wasm32"))]
const CT_TEXT_PLAIN: ntex::http::header::HeaderValue = ntex::http::header::HeaderValue::from_static("text/plain; charset=utf-8");
#[cfg(not(target_arch = "wasm32"))]
const CT_TEXT_HTML: ntex::http::header::HeaderValue = ntex::http::header::HeaderValue::from_static("text/html; charset=utf-8");
#[cfg(not(target_arch = "wasm32"))]
const CT_JSON: ntex::http::header::HeaderValue = ntex::http::header::HeaderValue::from_static("application/json");
#[cfg(not(target_arch = "wasm32"))]
const CT_POSTCARD: ntex::http::header::HeaderValue = ntex::http::header::HeaderValue::from_static(crate::protocol::POSTCARD_CONTENT_TYPE);

pub enum FinalizedBody {
  Empty,
  Head { content_length: Option<u64> },
  Bytes(Bytes),
  Stream { stream: Mutex<BoxByteStream>, content_length: Option<u64> },
}
impl FinalizedBody {
  impl_delegators! {
    fn from_bytes(b: Bytes) -> Self => if b.is_empty() { Self::Empty } else { Self::Bytes(b) };
    pub fn as_bytes(&self) -> Option<&[u8]> => match self { Self::Empty | Self::Head { .. } => Some(&[]), Self::Bytes(b) => Some(b.as_ref()), Self::Stream { .. } => None };
  }
  pub async fn into_bytes(self) -> Res<Bytes> {
    match self {
      Self::Empty | Self::Head { .. } => Ok(Bytes::new()),
      Self::Bytes(b) => Ok(b),
      Self::Stream { stream, .. } => {
        let (mut s, mut out) = (cordis_core::lock::into_inner(stream), bytes::BytesMut::new());
        while let Some(c) = s.next().await {
          out.extend_from_slice(&c?);
        }
        Ok(out.freeze())
      }
    }
  }
  impl_async_delegators! {
    pub fn into_text(self) -> Res<String> => String::from_utf8(self.into_bytes().await?.to_vec()).map_err(|e| ServerError::internal(format!("invalid UTF-8 response body: {e}")));
    pub fn into_json[T: DeserializeOwned](self) -> Res<T> => serde_json::from_slice(&self.into_bytes().await?).map_err(|e| ServerError::internal(format!("invalid JSON response body: {e}")));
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
    pub fn text(status: u16, text: impl Into<String>) -> Self => {
      let mut r = Self::new(status, text.into().into_bytes());
      #[cfg(not(target_arch = "wasm32"))]
      r.headers.set_ntex_header(ntex::http::header::CONTENT_TYPE, ntex::http::header::HeaderValue::from_static("text/plain; charset=utf-8"));
      #[cfg(target_arch = "wasm32")]
      r.headers.set_str("content-type", "text/plain; charset=utf-8");
      r
    };
    pub fn json[T: Serialize + ?Sized](status: u16, value: &T) -> Res<Self> => {
      let mut r = Self::new(status, serde_json::to_vec(value).map_err(|e| ServerError::internal(e.to_string()))?);
      #[cfg(not(target_arch = "wasm32"))]
      r.headers.set_ntex_header(ntex::http::header::CONTENT_TYPE, ntex::http::header::HeaderValue::from_static("application/json"));
      #[cfg(target_arch = "wasm32")]
      r.headers.set_str("content-type", "application/json");
      Ok(r)
    };
    pub fn with_header(mut self, k: impl AsRef<str>, v: impl Into<String>) -> Self => { self.headers.set_sanitized(k.as_ref(), &v.into()); self };
    pub fn body_bytes(&self) -> Option<&[u8]> => self.body.as_bytes();
    #[cfg(not(target_arch = "wasm32"))]
    pub fn status_code(&self) -> ntex::http::StatusCode => ntex::http::StatusCode::from_u16(self.status).unwrap_or(ntex::http::StatusCode::INTERNAL_SERVER_ERROR);
    pub(crate) fn set_status(&mut self, status: u16) => { if self.status != status { self.status_text = None; } self.status = status; };
  }
  impl_async_delegators! {
    pub fn bytes(self) -> Res<Bytes> => self.body.into_bytes().await;
    pub fn into_text(self) -> Res<String> => self.body.into_text().await;
    pub fn into_json[T: DeserializeOwned](self) -> Res<T> => self.body.into_json().await;
  }
}

pub(crate) fn sanitize_status_text(raw: String) -> Option<String> {
  let val = match cordis_http::sanitize_header_value(&raw) {
    Cow::Borrowed(_) => raw,
    Cow::Owned(s) => s,
  };
  (!val.is_empty()).then_some(val)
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
    pub fn header(&self, name: impl AsRef<str>) -> Option<String> => lock(&self.inner).data.headers.get_joined(name.as_ref()).map(Cow::into_owned);
    pub fn has_header(&self, name: impl AsRef<str>) -> bool => lock(&self.inner).data.headers.has(name.as_ref());
    pub fn remove_header(&self, name: impl AsRef<str>) -> &Self => { lock(&self.inner).data.headers.delete(name.as_ref()); self };
    pub fn set_header(&self, n: impl AsRef<str>, v: impl Into<String>) -> &Self => { lock(&self.inner).data.headers.set_sanitized(n.as_ref(), &v.into()); self };
    pub fn append_header(&self, n: impl AsRef<str>, v: impl Into<String>) -> &Self => { lock(&self.inner).data.headers.append_sanitized(n.as_ref(), &v.into()); self };
    pub fn with_headers(&self, f: impl FnOnce(&mut Headers)) -> &Self => { f(&mut lock(&self.inner).data.headers); self };
    pub(crate) fn with_data(&self, f: impl FnOnce(&mut HttpResponseData, &mut bool)) -> &Self => {
      let mut g = lock(&self.inner);
      #[cfg(not(target_arch = "wasm32"))]
      { g.native = None; }
      let ResponseInner { data, finalized, .. } = &mut *g;
      f(data, finalized);
      self
    };
    pub fn is_finalized(&self) -> bool => lock(&self.inner).finalized;
    fn finish(&self, body: FinalizedBody) -> &Self => self.with_data(|d, fin| (d.body, *fin) = (body, true));
    #[cfg(not(target_arch = "wasm32"))]
    fn finish_with_static_ct(&self, ct: ntex::http::header::HeaderValue, overwrite_ct: bool, b: Vec<u8>) -> &Self => {
      let mut g = lock(&self.inner);
      if overwrite_ct || !g.data.headers.contains_ntex(&ntex::http::header::CONTENT_TYPE) {
        g.data.headers.set_ntex_header(ntex::http::header::CONTENT_TYPE, ct);
      }
      g.set_vec(b);
      self
    };
    #[cfg(target_arch = "wasm32")]
    fn finish_with_ct(&self, ct: &str, overwrite_ct: bool, b: Vec<u8>) -> &Self => {
      let mut g = lock(&self.inner);
      if overwrite_ct || !g.data.headers.has("content-type") {
        g.data.headers.set_str("content-type", ct);
      }
      g.set_vec(b);
      self
    };
    pub(crate) fn finish_empty(&self, status: u16, f: impl FnOnce(&mut Headers)) -> &Self => self.with_data(|d, fin| { d.set_status(status); f(&mut d.headers); (d.body, *fin) = (FinalizedBody::Empty, true); });
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn finish_native_with(&self, f: impl FnOnce(&mut HttpResponseData), nb: Option<NativeBody>) -> &Self => { let mut g = lock(&self.inner); f(&mut g.data); g.set_native(nb); self };
    pub fn bytes(&self, d: impl Into<Bytes>) -> &Self => self.finish(FinalizedBody::from_bytes(d.into()));
    #[cfg(not(target_arch = "wasm32"))]
    pub fn native_bytes(&self, d: impl Into<NativeBytes>) -> &Self => { let d = d.into(); lock(&self.inner).set_native((!d.is_empty()).then_some(NativeBody::Bytes(d))); self };
    #[cfg(not(target_arch = "wasm32"))]
    pub fn native_stream(&self, s: BoxNativeByteStream) -> &Self => { lock(&self.inner).set_native(Some(NativeBody::Stream(s))); self };
    pub fn text(&self, text: impl Into<String>) -> &Self => {
      #[cfg(not(target_arch = "wasm32"))]
      { self.finish_with_static_ct(CT_TEXT_PLAIN, false, text.into().into_bytes()) }
      #[cfg(target_arch = "wasm32")]
      { self.finish_with_ct("text/plain; charset=utf-8", false, text.into().into_bytes()) }
    };
    pub fn html(&self, html: impl Into<String>) -> &Self => {
      #[cfg(not(target_arch = "wasm32"))]
      { self.finish_with_static_ct(CT_TEXT_HTML, false, html.into().into_bytes()) }
      #[cfg(target_arch = "wasm32")]
      { self.finish_with_ct("text/html; charset=utf-8", false, html.into().into_bytes()) }
    };
    pub fn json[T: Serialize](&self, v: &T) -> Res<&Self> => {
      #[cfg(not(target_arch = "wasm32"))]
      {
        let mut w = NativeBytesWriter(ntex::util::BytesMut::with_capacity(128));
        serde_json::to_writer(&mut w, v).map_err(|e| ServerError::internal(e.to_string()))?;
        let mut g = lock(&self.inner);
        g.data.headers.set_ntex_header(ntex::http::header::CONTENT_TYPE, CT_JSON);
        let b = w.0.freeze();
        g.set_native((!b.is_empty()).then_some(NativeBody::Bytes(b)));
        Ok(self)
      }
      #[cfg(target_arch = "wasm32")]
      Ok(self.finish_with_ct("application/json", true, serde_json::to_vec(v).map_err(|e| ServerError::internal(e.to_string()))?))
    };
    pub fn postcard[T: Serialize](&self, value: &T) -> Res<&Self> => {
      let bytes = cordis_integrity::codec::encode_postcard(value).map_err(|e| ServerError::internal(format!("postcard error: {e}")))?;
      #[cfg(not(target_arch = "wasm32"))]
      { Ok(self.finish_with_static_ct(CT_POSTCARD, true, bytes)) }
      #[cfg(target_arch = "wasm32")]
      { Ok(self.finish_with_ct(crate::protocol::POSTCARD_CONTENT_TYPE, true, bytes)) }
    };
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
    pub fn send(&self, value: impl IntoResponse) -> Res<&Self> => { value.into_response(self)?; Ok(self) };
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub(crate) fn reset_for_error(&self) {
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
  #[cfg(feature = "ssr")]
  pub fn set_prepared_stream(&self, prepared: cordis_ssr::PreparedStream) -> &Self {
    self.with_data(|d, fin| {
      Self::apply_ssr_options_inner(d, prepared.options());
      let s = prepared.into_byte_stream(|e| ServerError::internal(e.to_string()));
      (d.body, *fin) = (FinalizedBody::Stream { stream: Mutex::new(s), content_length: None }, true);
    })
  }
  #[cfg(feature = "ssr")]
  pub async fn set_html_stream_prepared(&self, html: cordis_ssr::Html, mut opts: cordis_ssr::RenderOptions) -> Res<&Self> {
    #[cfg(not(target_arch = "wasm32"))]
    if opts.nonce.is_none() && opts.nonce_policy == cordis_ssr::NoncePolicy::PerRequest {
      opts.nonce = Some(cordis_ssr::try_generate_csp_nonce().map_err(|e| ServerError::internal(format!("SSR nonce generation failed: {e}")))?);
    }
    #[cfg(target_arch = "wasm32")]
    let _ = &mut opts;
    let prepared = cordis_ssr::prepare_stream_with_options(html, opts).await.map_err(|e| ServerError::internal(e.to_string()))?;
    Ok(self.set_prepared_stream(prepared))
  }
  pub(crate) fn apply_data(&self, d: HttpResponseData) {
    self.with_data(|dst, fin| {
      dst.set_status(d.status);
      if d.status_text.is_some() {
        dst.status_text = d.status_text;
      }
      dst.headers.extend_from(&d.headers);
      dst.force_close |= d.force_close;
      (dst.body, *fin) = (d.body, true);
    });
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub(crate) fn finalize_native(&self) -> (HttpResponseData, Option<NativeBody>) {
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

/// Converts a typed return value into an HTTP response on [`Response`].
pub trait IntoResponse: Sized {
  fn into_response(self, res: &Response) -> Res<()>;
  fn to_response_data(self) -> Res<HttpResponseData> {
    let res = Response::new();
    self.into_response(&res)?;
    Ok(res.finalize())
  }
}

/// JSON response wrapper (`Content-Type: application/json`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Json<T>(pub T);

/// HTML response wrapper (`Content-Type: text/html; charset=utf-8`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Html<T>(pub T);

/// Plain-text response wrapper (`Content-Type: text/plain; charset=utf-8`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Text<T>(pub T);

/// Postcard binary response wrapper (`Content-Type: application/x-cordis-postcard`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Postcard<T>(pub T);

/// HTTP redirect response wrapper delegating to [`Response::redirect_with_status`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Redirect {
  status: u16,
  location: String,
}
impl Redirect {
  impl_delegators! {
    pub fn to(location: impl Into<String>) -> Self => Self { status: 303, location: location.into() };
    pub fn temporary(location: impl Into<String>) -> Self => Self { status: 307, location: location.into() };
    pub fn permanent(location: impl Into<String>) -> Self => Self { status: 308, location: location.into() };
    pub fn with_status(status: u16, location: impl Into<String>) -> Self => Self { status, location: location.into() };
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
      { g.native = None; }
      (g.data.body, g.finalized) = (FinalizedBody::Empty, true);
    }
    Ok(())
  };
  impl[] String => |self, r| { r.text(self); Ok(()) };
  impl[] &'static str => |self, r| {
    let mut g = lock(&r.inner);
    if !g.data.headers.has("content-type") { g.data.headers.set_str("content-type", "text/plain; charset=utf-8"); }
    #[cfg(not(target_arch = "wasm32"))]
    g.set_native((!self.is_empty()).then(|| NativeBody::Bytes(NativeBytes::from_static(self.as_bytes()))));
    #[cfg(target_arch = "wasm32")]
    {
      g.data.body = FinalizedBody::from_bytes(Bytes::from_static(self.as_bytes()));
      g.finalized = true;
    }
    Ok(())
  };
  impl[] Bytes => |self, r| { r.bytes(self); Ok(()) };
  impl[] Vec<u8> => |self, r| { lock(&r.inner).set_vec(self); Ok(()) };
  impl[] &'static [u8] => |self, r| {
    #[cfg(not(target_arch = "wasm32"))]
    r.native_bytes(NativeBytes::from_static(self));
    #[cfg(target_arch = "wasm32")]
    r.bytes(Bytes::from_static(self));
    Ok(())
  };
  impl[] HttpResponseData => |self, r| { r.apply_data(self); Ok(()) };
  impl[T: Serialize] Json<T> => |self, r| { r.json(&self.0)?; Ok(()) };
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

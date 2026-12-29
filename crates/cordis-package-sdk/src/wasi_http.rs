//! Ergonomic WASI HTTP (`wasi:http@0.2.0`) guest request/response wrappers, streaming bodies, traits, and macros.
#[path = "wasi_extract.rs"]
mod wasi_extract;
#[path = "wasi_router.rs"]
mod wasi_router;
use alloc::{borrow::Cow, boxed::Box, collections::BTreeMap, format, rc::Rc, string::String, string::ToString, vec::Vec};
use cordis_integrity::HEX_NIBBLE_LUT;
use cordis_package_wasm::wire::codec::{GuestError, decode, encode};
pub use cordis_package_wasm::wire::services::http::HttpHeaders;
use cordis_package_wasm::wire::services::http::{HttpHeaderValues, HttpHeadersIter, is_forbidden_http_header, is_forbidden_http_trailer};
use cordis_package_wasm::wire::services::server::POSTCARD_CONTENT_TYPE;
use core::{
  any::{Any, TypeId},
  cell::RefCell,
  fmt,
  str::Utf8Error,
};
use serde::{Serialize, de::DeserializeOwned};
pub use wasi_extract::{Extension, ExtractionRejection, FromRequest, FromRequestParts, Handler, Headers, Path, Postcard, RequestParts, State, typed};
#[cfg(feature = "std")]
pub use wasi_extract::{Form, Query};
pub use wasi_router::{
  RouteHandler, RouteMiddleware, RouteNext, RouteParams, Router, StatefulRouteHandler, StatefulRouteMiddleware, StatefulRouteNext, StatefulStreamingRouteHandler, StatefulStreamingRouteMiddleware,
  StatefulStreamingRouteNext, StreamingRouteHandler, StreamingRouteMiddleware, StreamingRouteNext, StreamingRouter,
};
pub const DEFAULT_MAX_HTTP_BODY_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_URLENCODED_BYTES: usize = 256 * 1024;
pub const MAX_URLENCODED_PAIRS: usize = 1_024;
pub const TEXT_CONTENT_TYPE: &str = "text/plain; charset=utf-8";
const URLENCODED_HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";
fn decode_urlencoded_component(input: &[u8]) -> Cow<'_, str> {
  if !input.iter().any(|&b| b == b'+' || b == b'%') {
    return match core::str::from_utf8(input) {
      Ok(s) => Cow::Borrowed(s),
      Err(_) => String::from_utf8_lossy(input),
    };
  }
  let (mut out, mut i) = (Vec::with_capacity(input.len()), 0usize);
  while i < input.len() {
    match input[i] {
      b'+' => {
        out.push(b' ');
        i += 1;
      }
      b'%' if i + 2 < input.len() => {
        let (hi, lo) = (HEX_NIBBLE_LUT[input[i + 1] as usize], HEX_NIBBLE_LUT[input[i + 2] as usize]);
        if (hi | lo) < 16 {
          out.push((hi << 4) | lo);
          i += 3;
        } else {
          out.push(b'%');
          i += 1;
        }
      }
      b => {
        out.push(b);
        i += 1;
      }
    }
  }
  match String::from_utf8(out) {
    Ok(s) => Cow::Owned(s),
    Err(e) => Cow::Owned(String::from_utf8_lossy(e.as_bytes()).into_owned()),
  }
}
fn parse_urlencoded_pairs(input: &[u8]) -> impl Iterator<Item = (Cow<'_, str>, Cow<'_, str>)> {
  let bounded = &input[..input.len().min(MAX_URLENCODED_BYTES)];
  bounded.split(|&b| b == b'&').filter(|seg| !seg.is_empty()).take(MAX_URLENCODED_PAIRS).map(|seg| match seg.iter().position(|&b| b == b'=') {
    Some(eq) => (decode_urlencoded_component(&seg[..eq]), decode_urlencoded_component(&seg[eq + 1..])),
    None => (decode_urlencoded_component(seg), Cow::Borrowed("")),
  })
}
fn encode_urlencoded_component(s: &str, out: &mut String) {
  for &b in s.as_bytes() {
    match b {
      b' ' => out.push('+'),
      b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z' | b'*' | b'-' | b'.' | b'_' => out.push(b as char),
      _ => {
        out.push('%');
        out.push(URLENCODED_HEX_UPPER[(b >> 4) as usize] as char);
        out.push(URLENCODED_HEX_UPPER[(b & 0x0F) as usize] as char);
      }
    }
  }
}
fn encode_urlencoded_pairs<I, K, V>(pairs: I) -> String
where
  I: IntoIterator<Item = (K, V)>,
  K: AsRef<str>,
  V: AsRef<str>,
{
  let mut out = String::new();
  for (k, v) in pairs {
    if !out.is_empty() {
      out.push('&');
    }
    encode_urlencoded_component(k.as_ref(), &mut out);
    out.push('=');
    encode_urlencoded_component(v.as_ref(), &mut out);
  }
  out
}
#[cfg(feature = "std")]
fn validate_urlencoded_input(bytes: &[u8]) -> Result<(), HttpError> {
  if bytes.len() > MAX_URLENCODED_BYTES {
    return Err(HttpError::UrlEncoded(format!("URL-encoded payload ({} bytes) exceeds maximum allowed ({MAX_URLENCODED_BYTES} bytes)", bytes.len())));
  }
  let pairs = bytes.split(|&b| b == b'&').filter(|seg| !seg.is_empty()).take(MAX_URLENCODED_PAIRS + 1).count();
  if pairs > MAX_URLENCODED_PAIRS {
    return Err(HttpError::UrlEncoded(format!("URL-encoded pair count exceeds maximum allowed ({MAX_URLENCODED_PAIRS})")));
  }
  Ok(())
}
pub const HTML_CONTENT_TYPE: &str = "text/html; charset=utf-8";
pub const JSON_CONTENT_TYPE: &str = "application/json";
pub const FORM_CONTENT_TYPE: &str = "application/x-www-form-urlencoded";
pub const BYTES_CONTENT_TYPE: &str = "application/octet-stream";
#[cfg(all(target_arch = "wasm32", feature = "wasi-http"))]
#[doc(hidden)]
#[allow(unsafe_code)]
pub mod wit {
  wit_bindgen::generate!({ path: "../cordis-package-wasm/wit/wasi-http", world: "proxy", generate_all, pub_export_macro: true, export_macro_name: "export_wasi_http_proxy" });
}
macro_rules! http_str_enum {
  ($name:ident; $($var:ident => $label:literal),+ $(,)?) => {
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum $name { $($var,)+ Other(String) }
    impl $name { pub fn as_str(&self) -> &str { match self { $(Self::$var => $label,)+ Self::Other(s) => s.as_str() } } }
    impl fmt::Display for $name { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(self.as_str()) } }
  };
}
http_str_enum!(Method; Get => "GET", Head => "HEAD", Post => "POST", Put => "PUT", Delete => "DELETE", Connect => "CONNECT", Options => "OPTIONS", Trace => "TRACE", Patch => "PATCH");
http_str_enum!(Scheme; Http => "http", Https => "https");
impl Method {
  #[inline]
  pub fn parse(method: &str) -> Self {
    let (p4, p8) = (u32::from_le_bytes, u64::from_le_bytes);
    match method.as_bytes() {
      [a, b, c] if p4([*a, *b, *c, 0]) & 0x00DF_DFDF == p4(*b"GET\0") => Self::Get,
      [a, b, c] if p4([*a, *b, *c, 0]) & 0x00DF_DFDF == p4(*b"PUT\0") => Self::Put,
      [a, b, c, d] if p4([*a, *b, *c, *d]) & 0xDFDF_DFDF == p4(*b"POST") => Self::Post,
      [a, b, c, d] if p4([*a, *b, *c, *d]) & 0xDFDF_DFDF == p4(*b"HEAD") => Self::Head,
      [a, b, c, d, e] if p8([*a, *b, *c, *d, *e, 0, 0, 0]) & 0x0000_00DF_DFDF_DFDF == p8(*b"PATCH\0\0\0") => Self::Patch,
      [a, b, c, d, e] if p8([*a, *b, *c, *d, *e, 0, 0, 0]) & 0x0000_00DF_DFDF_DFDF == p8(*b"TRACE\0\0\0") => Self::Trace,
      [a, b, c, d, e, f] if p8([*a, *b, *c, *d, *e, *f, 0, 0]) & 0x0000_DFDF_DFDF_DFDF == p8(*b"DELETE\0\0") => Self::Delete,
      [a, b, c, d, e, f, g] if p8([*a, *b, *c, *d, *e, *f, *g, 0]) & 0x00DF_DFDF_DFDF_DFDF == p8(*b"OPTIONS\0") => Self::Options,
      [a, b, c, d, e, f, g] if p8([*a, *b, *c, *d, *e, *f, *g, 0]) & 0x00DF_DFDF_DFDF_DFDF == p8(*b"CONNECT\0") => Self::Connect,
      _ => Self::Other(String::from(method)),
    }
  }
}
impl From<&str> for Method {
  fn from(value: &str) -> Self {
    Self::parse(value)
  }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsErrorPayload {
  pub rcode: Option<String>,
  pub info_code: Option<u16>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsAlertReceivedPayload {
  pub alert_id: Option<u8>,
  pub alert_message: Option<String>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldSizePayload {
  pub field_name: Option<String>,
  pub field_size: Option<u32>,
}
fn write_opt_bytes(f: &mut fmt::Formatter<'_>, label: &str, n: Option<u64>) -> fmt::Result {
  match n {
    Some(n) => write!(f, "{label} ({n} bytes)"),
    None => f.write_str(label),
  }
}
fn write_opt_paren(f: &mut fmt::Formatter<'_>, label: &str, val: Option<&str>) -> fmt::Result {
  match val {
    Some(v) => write!(f, "{label} ({v})"),
    None => f.write_str(label),
  }
}
macro_rules! define_wasi_error_code {
  (
    unit { $($u_var:ident => $u_msg:literal),* $(,)? }
    opt_bytes { $($b_var:ident($b_ty:ty) => $b_msg:literal),* $(,)? }
    opt_bytes_custom { $($bc_var:ident($bc_ty:ty) => $bc_msg:literal),* $(,)? }
    opt_paren { $($p_var:ident => $p_msg:literal),* $(,)? }
    field_size { $($f_var:ident => $f_msg:literal),* $(,)? }
  ) => {
    /// Structured `wasi:http/types@0.2.0` error code.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum ErrorCode {
      $($u_var,)*
      $($b_var(Option<$b_ty>),)*
      $($bc_var(Option<$bc_ty>),)*
      $($p_var(Option<String>),)*
      $($f_var(FieldSizePayload),)*
      HttpRequestHeaderSize(Option<FieldSizePayload>),
      DnsError(DnsErrorPayload),
      TlsAlertReceived(TlsAlertReceivedPayload),
      InternalError(Option<String>),
    }
    impl fmt::Display for ErrorCode {
      fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
          $(Self::$u_var => f.write_str($u_msg),)*
          $(Self::$b_var(n) => write_opt_bytes(f, $b_msg, n.map(u64::from)),)*
          $(Self::$bc_var(n) => write_opt_bytes(f, $bc_msg, n.map(u64::from)),)*
          $(Self::$p_var(v) => write_opt_paren(f, $p_msg, v.as_deref()),)*
          $(Self::$f_var(p) => write_field_size(f, $f_msg, p),)*
          Self::HttpRequestHeaderSize(Some(p)) => write_field_size(f, "HTTP request header size limit exceeded", p),
          Self::HttpRequestHeaderSize(None) => f.write_str("HTTP request header size limit exceeded"),
          Self::DnsError(p) => match (&p.rcode, p.info_code) {
            (Some(rc), Some(code)) => write!(f, "DNS error ({rc}, code {code})"),
            (Some(rc), None) => write!(f, "DNS error ({rc})"),
            (None, Some(code)) => write!(f, "DNS error (code {code})"),
            (None, None) => f.write_str("DNS error"),
          },
          Self::TlsAlertReceived(p) => match (p.alert_id, &p.alert_message) {
            (Some(id), Some(msg)) => write!(f, "TLS alert received ({id}: {msg})"),
            (Some(id), None) => write!(f, "TLS alert received ({id})"),
            (None, Some(msg)) => write!(f, "TLS alert received ({msg})"),
            (None, None) => f.write_str("TLS alert received"),
          },
          Self::InternalError(Some(m)) => write!(f, "HTTP internal error: {m}"),
          Self::InternalError(None) => f.write_str("HTTP internal error"),
        }
      }
    }
    #[cfg(all(target_arch = "wasm32", feature = "wasi-http"))]
    fn map_wit_error_code(code: &crate::wasi_http::wit::wasi::http::types::ErrorCode) -> HttpError {
      use crate::wasi_http::wit::wasi::http::types::{ErrorCode as E, FieldSizePayload as WitFieldSize};
      let map_fs = |p: &WitFieldSize| FieldSizePayload { field_name: p.field_name.clone(), field_size: p.field_size };
      let lim = |l: u64| usize::try_from(l).unwrap_or(usize::MAX);
      match code {
        E::HttpRequestBodySize(Some(l)) => HttpError::RequestBodyTooLarge { size: lim(*l).saturating_add(1), limit: lim(*l) },
        E::HttpRequestBodySize(None) => HttpError::PayloadTooLarge,
        E::HttpResponseBodySize(l) => HttpError::BodyTooLarge { size: l.map_or(0, |v| lim(v).saturating_add(1)), limit: l.map_or(0, lim) },
        $(E::$u_var => HttpError::Wasi(ErrorCode::$u_var),)*
        $(E::$b_var(n) => HttpError::Wasi(ErrorCode::$b_var(*n)),)*
        $(E::$p_var(s) => HttpError::Wasi(ErrorCode::$p_var(s.clone())),)*
        $(E::$f_var(p) => HttpError::Wasi(ErrorCode::$f_var(map_fs(p))),)*
        E::HttpRequestHeaderSize(p) => HttpError::Wasi(ErrorCode::HttpRequestHeaderSize(p.as_ref().map(map_fs))),
        E::DnsError(p) => HttpError::Wasi(ErrorCode::DnsError(DnsErrorPayload { rcode: p.rcode.clone(), info_code: p.info_code })),
        E::TlsAlertReceived(p) => HttpError::Wasi(ErrorCode::TlsAlertReceived(TlsAlertReceivedPayload { alert_id: p.alert_id, alert_message: p.alert_message.clone() })),
        E::InternalError(s) => HttpError::Wasi(ErrorCode::InternalError(s.clone())),
      }
    }
  };
}
define_wasi_error_code! {
  unit {
    DnsTimeout => "DNS timeout",
    DestinationNotFound => "destination not found",
    DestinationUnavailable => "destination unavailable",
    DestinationIpProhibited => "destination IP prohibited",
    DestinationIpUnroutable => "destination IP unroutable",
    ConnectionRefused => "connection refused",
    ConnectionTerminated => "connection terminated",
    ConnectionTimeout => "connection timeout",
    ConnectionReadTimeout => "connection read timeout",
    ConnectionWriteTimeout => "connection write timeout",
    ConnectionLimitReached => "connection limit reached",
    TlsProtocolError => "TLS protocol error",
    TlsCertificateError => "TLS certificate error",
    HttpRequestDenied => "HTTP request denied",
    HttpRequestLengthRequired => "HTTP request length required",
    HttpRequestMethodInvalid => "HTTP request method invalid",
    HttpRequestUriInvalid => "HTTP request URI invalid",
    HttpRequestUriTooLong => "HTTP request URI too long",
    HttpResponseIncomplete => "HTTP response incomplete",
    HttpResponseTimeout => "HTTP response timeout",
    HttpUpgradeFailed => "HTTP upgrade failed",
    HttpProtocolError => "HTTP protocol error",
    LoopDetected => "HTTP redirect loop detected",
    ConfigurationError => "HTTP configuration error",
  }
  opt_bytes {
    HttpRequestHeaderSectionSize(u32) => "HTTP request header section size limit exceeded",
    HttpRequestTrailerSectionSize(u32) => "HTTP request trailer section size limit exceeded",
    HttpResponseHeaderSectionSize(u32) => "HTTP response header section size limit exceeded",
    HttpResponseTrailerSectionSize(u32) => "HTTP response trailer section size limit exceeded",
  }
  opt_bytes_custom {
    HttpRequestBodySize(u64) => "HTTP request body size limit exceeded",
    HttpResponseBodySize(u64) => "HTTP response body size limit exceeded",
  }
  opt_paren {
    HttpResponseTransferCoding => "HTTP response transfer coding error",
    HttpResponseContentCoding => "HTTP response content coding error",
  }
  field_size {
    HttpRequestTrailerSize => "HTTP request trailer size limit exceeded",
    HttpResponseHeaderSize => "HTTP response header size limit exceeded",
    HttpResponseTrailerSize => "HTTP response trailer size limit exceeded",
  }
}
impl ErrorCode {
  pub const fn is_timeout(&self) -> bool {
    matches!(self, Self::DnsTimeout | Self::ConnectionTimeout | Self::ConnectionReadTimeout | Self::ConnectionWriteTimeout | Self::HttpResponseTimeout)
  }
  pub const fn is_policy_denied(&self) -> bool {
    matches!(self, Self::HttpRequestDenied | Self::DestinationIpProhibited)
  }
  pub const fn is_retryable(&self) -> bool {
    matches!(
      self,
      Self::DnsTimeout
        | Self::DestinationUnavailable
        | Self::ConnectionRefused
        | Self::ConnectionTerminated
        | Self::ConnectionTimeout
        | Self::ConnectionReadTimeout
        | Self::ConnectionWriteTimeout
        | Self::ConnectionLimitReached
        | Self::HttpResponseIncomplete
        | Self::HttpResponseTimeout
    )
  }
}
fn write_field_size(f: &mut fmt::Formatter<'_>, label: &str, p: &FieldSizePayload) -> fmt::Result {
  match (&p.field_name, p.field_size) {
    (Some(name), Some(size)) => write!(f, "{label} ({name}: {size} bytes)"),
    (Some(name), None) => write!(f, "{label} ({name})"),
    (None, Some(size)) => write!(f, "{label} ({size} bytes)"),
    (None, None) => f.write_str(label),
  }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpError {
  InvalidHeader(String),
  InvalidStatus(u16),
  BodyTooLarge {
    size: usize,
    limit: usize,
  },
  RequestBodyTooLarge {
    size: usize,
    limit: usize,
  },
  PayloadTooLarge,
  Codec(GuestError),
  #[cfg(feature = "json")]
  Json(String),
  UrlEncoded(String),
  Utf8(String),
  Wasi(ErrorCode),
  Transport(String),
  Unsupported(&'static str),
  Other(String),
}
impl HttpError {
  pub const fn error_code(&self) -> Option<&ErrorCode> {
    match self {
      Self::Wasi(code) => Some(code),
      _ => None,
    }
  }
  pub const fn is_timeout(&self) -> bool {
    matches!(self, Self::Wasi(code) if code.is_timeout())
  }
  pub const fn is_policy_denied(&self) -> bool {
    matches!(self, Self::Wasi(code) if code.is_policy_denied())
  }
  pub const fn is_retryable(&self) -> bool {
    matches!(self, Self::Wasi(code) if code.is_retryable())
  }
  pub fn to_response(&self) -> Response {
    match self {
      Self::RequestBodyTooLarge { limit, .. } if *limit > 0 => Response::payload_too_large(format!("HTTP request body exceeds limit of {limit} bytes")),
      Self::RequestBodyTooLarge { .. } | Self::PayloadTooLarge => Response::payload_too_large("HTTP request body exceeds maximum allowed size"),
      Self::BodyTooLarge { limit, .. } if *limit > 0 => Response::bad_gateway(format!("upstream HTTP response body exceeds limit of {limit} bytes")),
      Self::BodyTooLarge { .. } => Response::bad_gateway("upstream HTTP response body exceeds maximum allowed size"),
      Self::UrlEncoded(_) => Response::bad_request("invalid URL-encoded request data"),
      Self::Wasi(code) if code.is_timeout() => Response::gateway_timeout("upstream HTTP request timed out"),
      Self::Wasi(code) if code.is_policy_denied() => Response::forbidden("outbound HTTP request denied"),
      Self::Wasi(ErrorCode::ConfigurationError | ErrorCode::InternalError(_)) => Response::internal_error("internal HTTP request error"),
      Self::Wasi(_) => Response::bad_gateway("upstream HTTP request failed"),
      _ => Response::internal_error("internal HTTP request error"),
    }
  }
}
impl fmt::Display for HttpError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::InvalidHeader(m) => write!(f, "invalid HTTP header: {m}"),
      Self::InvalidStatus(c) => write!(f, "invalid HTTP status code: {c}"),
      Self::BodyTooLarge { size, limit } => write!(f, "HTTP body size {size} bytes exceeds limit of {limit} bytes"),
      Self::RequestBodyTooLarge { size, limit } => write!(f, "HTTP request body size {size} bytes exceeds limit of {limit} bytes"),
      Self::PayloadTooLarge => f.write_str("HTTP request body exceeds maximum allowed size"),
      Self::Codec(e) => write!(f, "HTTP codec error: {e}"),
      #[cfg(feature = "json")]
      Self::Json(m) => write!(f, "HTTP JSON error: {m}"),
      Self::UrlEncoded(m) => write!(f, "HTTP URL-encoded error: {m}"),
      Self::Utf8(m) => write!(f, "invalid UTF-8 in HTTP body: {m}"),
      Self::Wasi(code) => write!(f, "WASI HTTP error: {code}"),
      Self::Transport(m) => write!(f, "HTTP transport error: {m}"),
      Self::Unsupported(m) => f.write_str(m),
      Self::Other(m) => f.write_str(m),
    }
  }
}
impl core::error::Error for HttpError {}
macro_rules! impl_http_errors {
  ($($ty:ty => |$e:ident| $body:expr;)*) => {
    impl IntoErrorResponse for HttpError { fn into_error_response(self) -> Response { self.to_response() } }
    $(impl From<$ty> for HttpError { fn from($e: $ty) -> Self { $body } } impl IntoErrorResponse for $ty { fn into_error_response(self) -> Response { HttpError::from(self).to_response() } })*
  };
}
impl_http_errors! { ErrorCode => |e| Self::Wasi(e); GuestError => |e| Self::Codec(e); Utf8Error => |e| Self::Utf8(e.to_string()); String => |e| Self::Other(e); &str => |e| Self::Other(String::from(e)); }
#[cfg(feature = "json")]
impl From<serde_json::Error> for HttpError {
  fn from(e: serde_json::Error) -> Self {
    Self::Json(e.to_string())
  }
}
#[cfg(feature = "json")]
impl IntoErrorResponse for serde_json::Error {
  fn into_error_response(self) -> Response {
    HttpError::from(self).to_response()
  }
}
fn transport_err(msg: &str) -> HttpError {
  HttpError::Transport(String::from(msg))
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RequestOptions {
  pub connect_timeout_ns: Option<u64>,
  pub first_byte_timeout_ns: Option<u64>,
  pub between_bytes_timeout_ns: Option<u64>,
}
macro_rules! impl_timeout_ms {
  ($($fn:ident => $field:ident;)*) => {
    impl RequestOptions {
      pub const fn new() -> Self { Self { connect_timeout_ns: None, first_byte_timeout_ns: None, between_bytes_timeout_ns: None } }
      $(pub const fn $fn(mut self, ms: u64) -> Self { self.$field = Some(ms.saturating_mul(1_000_000)); self })*
    }
  };
}
impl_timeout_ms! { connect_timeout_ms => connect_timeout_ns; first_byte_timeout_ms => first_byte_timeout_ns; between_bytes_timeout_ms => between_bytes_timeout_ns; }
macro_rules! impl_http_header_methods {
  () => {
    impl_http_header_methods!(@mut
      header => append(name: impl Into<String>, value: impl Into<String>);
      set_header => set(name: impl Into<String>, value: impl Into<String>);
      remove_header => remove(name: &str);
    );
    impl_http_header_methods!(@ref
      headers_iter() -> HttpHeadersIter<'_> => iter();
      header_value(name: &str) -> Option<&str> => get(name);
      validate_headers() -> Result<(), &'static str> => validate();
    );
    pub fn headers<I: IntoIterator<Item = (K, V)>, K: Into<String>, V: Into<String>>(mut self, headers: I) -> Self { for (k, v) in headers { self.headers.append(k, v); } self }
    pub fn header_values<'a>(&'a self, name: &'a str) -> HttpHeaderValues<'a> { self.headers.values(name) }
  };
  (@mut $($fn:ident => $op:ident($($a:ident : $t:ty),*);)*) => { $(#[inline] pub fn $fn(mut self, $($a: $t),*) -> Self { self.headers.$op($($a),*); self })* };
  (@ref $($fn:ident($($a:ident : $t:ty),*) -> $ret:ty => $op:ident($($c:expr),*);)*) => { $(pub fn $fn(&self, $($a: $t),*) -> $ret { self.headers.$op($($c),*) })* };
}
macro_rules! impl_http_body_methods {
  ($text_fn:ident, $postcard_fn:ident, $json_fn:ident) => {
    pub fn body(mut self, body: impl Into<Vec<u8>>) -> Self {
      self.body = body.into();
      self
    }
    pub fn body_bytes(&self) -> &[u8] {
      &self.body
    }
    pub fn into_body(self) -> Vec<u8> {
      self.body
    }
    pub fn $text_fn(&self) -> Result<&str, Utf8Error> {
      core::str::from_utf8(&self.body)
    }
    pub fn $postcard_fn<T: DeserializeOwned>(&self) -> Result<T, HttpError> {
      decode(&self.body).map_err(HttpError::Codec)
    }
    #[cfg(feature = "json")]
    pub fn $json_fn<T: DeserializeOwned>(&self) -> Result<T, HttpError> {
      serde_json::from_slice(&self.body).map_err(HttpError::from)
    }
  };
}
trait AnyClone: Any + Send + Sync {
  fn clone_box(&self) -> Box<dyn AnyClone>;
  fn as_any(&self) -> &dyn Any;
  fn as_any_mut(&mut self) -> &mut dyn Any;
  fn into_any(self: Box<Self>) -> Box<dyn Any>;
}
impl<T: Clone + Send + Sync + 'static> AnyClone for T {
  fn clone_box(&self) -> Box<dyn AnyClone> {
    Box::new(self.clone())
  }
  fn as_any(&self) -> &dyn Any {
    self
  }
  fn as_any_mut(&mut self) -> &mut dyn Any {
    self
  }
  fn into_any(self: Box<Self>) -> Box<dyn Any> {
    self
  }
}
/// Type-erased per-request extensions map keyed by [`TypeId`].
///
/// Allocates lazily on first insertion so empty requests incur zero heap overhead.
#[derive(Default)]
pub struct Extensions {
  map: BTreeMap<TypeId, Box<dyn AnyClone>>,
}
impl Extensions {
  #[inline]
  pub const fn new() -> Self {
    Self { map: BTreeMap::new() }
  }
  pub fn insert<T: Clone + Send + Sync + 'static>(&mut self, val: T) -> Option<T> {
    self.map.insert(TypeId::of::<T>(), Box::new(val)).and_then(|prev| prev.into_any().downcast::<T>().ok().map(|b| *b))
  }
  #[inline]
  pub fn get<T: Send + Sync + 'static>(&self) -> Option<&T> {
    self.map.get(&TypeId::of::<T>())?.as_ref().as_any().downcast_ref::<T>()
  }
  #[inline]
  pub fn get_mut<T: Send + Sync + 'static>(&mut self) -> Option<&mut T> {
    self.map.get_mut(&TypeId::of::<T>())?.as_mut().as_any_mut().downcast_mut::<T>()
  }
  pub fn remove<T: Send + Sync + 'static>(&mut self) -> Option<T> {
    self.map.remove(&TypeId::of::<T>()).and_then(|v| v.into_any().downcast::<T>().ok().map(|b| *b))
  }
  #[inline]
  pub fn contains<T: Send + Sync + 'static>(&self) -> bool {
    self.map.contains_key(&TypeId::of::<T>())
  }
  #[inline]
  pub fn len(&self) -> usize {
    self.map.len()
  }
  #[inline]
  pub fn is_empty(&self) -> bool {
    self.map.is_empty()
  }
  pub fn clear(&mut self) {
    self.map.clear();
  }
}
impl Clone for Extensions {
  fn clone(&self) -> Self {
    Self { map: self.map.iter().map(|(&id, v)| (id, v.as_ref().clone_box())).collect() }
  }
}
impl fmt::Debug for Extensions {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Extensions").field("len", &self.len()).finish()
  }
}
#[derive(Debug, Clone)]
pub struct Request<B = Vec<u8>> {
  pub method: Method,
  pub path_with_query: String,
  pub scheme: Option<Scheme>,
  pub authority: Option<String>,
  pub headers: HttpHeaders,
  pub body: B,
  pub extensions: Extensions,
}
impl<B: PartialEq> PartialEq for Request<B> {
  fn eq(&self, other: &Self) -> bool {
    self.method == other.method
      && self.path_with_query == other.path_with_query
      && self.scheme == other.scheme
      && self.authority == other.authority
      && self.headers == other.headers
      && self.body == other.body
  }
}
impl<B: Eq> Eq for Request<B> {}
pub type StreamingRequest = Request<IncomingBodyStream>;
#[cold]
fn parse_request_target_slow(input: String) -> (Option<Scheme>, Option<String>, String) {
  let Some((s, rest)) = input.split_once("://") else { return (None, None, input) };
  let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
  if auth_end == 0 || !s.as_bytes()[1..].iter().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')) {
    return (None, None, input);
  }
  let scheme = match () {
    _ if s.eq_ignore_ascii_case("http") => Scheme::Http,
    _ if s.eq_ignore_ascii_case("https") => Scheme::Https,
    _ => Scheme::Other(s.to_ascii_lowercase()),
  };
  let rem = rest[auth_end..].split_once('#').map_or(&rest[auth_end..], |(b, _)| b);
  let pq = match rem {
    "" => String::from("/"),
    r if r.starts_with('?') => format!("/{r}"),
    r => String::from(r),
  };
  (Some(scheme), Some(String::from(&rest[..auth_end])), pq)
}
impl<B> Request<B> {
  #[inline]
  pub fn with_body(method: Method, path_with_query: impl Into<String>, body: B) -> Self {
    let input = path_with_query.into();
    let (scheme, authority, path_with_query) = if input.as_bytes().first().is_some_and(u8::is_ascii_alphabetic) { parse_request_target_slow(input) } else { (None, None, input) };
    Self { method, path_with_query, scheme, authority, headers: HttpHeaders::new(), body, extensions: Extensions::new() }
  }
  pub fn map_body<B2>(self, f: impl FnOnce(B) -> B2) -> Request<B2> {
    Request { method: self.method, path_with_query: self.path_with_query, scheme: self.scheme, authority: self.authority, headers: self.headers, body: f(self.body), extensions: self.extensions }
  }
  #[inline]
  pub fn extensions(&self) -> &Extensions {
    &self.extensions
  }
  #[inline]
  pub fn extensions_mut(&mut self) -> &mut Extensions {
    &mut self.extensions
  }
  pub fn insert_extension<T: Clone + Send + Sync + 'static>(&mut self, value: T) -> Option<T> {
    self.extensions.insert(value)
  }
  pub fn with_extension<T: Clone + Send + Sync + 'static>(mut self, value: T) -> Self {
    self.extensions.insert(value);
    self
  }
  #[inline]
  pub fn extension<T: Send + Sync + 'static>(&self) -> Option<&T> {
    self.extensions.get::<T>()
  }
  #[inline]
  pub fn extension_mut<T: Send + Sync + 'static>(&mut self) -> Option<&mut T> {
    self.extensions.get_mut::<T>()
  }
  pub fn remove_extension<T: Send + Sync + 'static>(&mut self) -> Option<T> {
    self.extensions.remove::<T>()
  }
  pub fn scheme(mut self, scheme: Scheme) -> Self {
    self.scheme = Some(scheme);
    self
  }
  pub fn authority(mut self, authority: impl Into<String>) -> Self {
    self.authority = Some(authority.into());
    self
  }
  pub fn method(&self) -> &Method {
    &self.method
  }
  pub fn path_with_query(&self) -> &str {
    &self.path_with_query
  }
  #[inline]
  pub fn path(&self) -> &str {
    self.path_with_query.split_once('?').map_or(self.path_with_query.as_str(), |(p, _)| p)
  }
  #[inline]
  pub fn query(&self) -> Option<&str> {
    self.path_with_query.split_once('?').map(|(_, q)| q)
  }
  pub fn scheme_ref(&self) -> Option<&Scheme> {
    self.scheme.as_ref()
  }
  pub fn authority_str(&self) -> Option<&str> {
    self.authority.as_deref()
  }
  impl_http_header_methods!();
  #[inline]
  pub fn query_param(&self, name: &str) -> Option<&str> {
    let query = self.query()?;
    let (nb, nlen, qb, mut pos) = (name.as_bytes(), name.len(), query.as_bytes(), 0usize);
    while pos < qb.len() {
      let rem = &qb[pos..];
      if rem[0] != b'&' && rem.len() >= nlen && (nlen == 0 || rem[0] == nb[0]) && &rem[..nlen] == nb {
        if rem.len() == nlen || rem[nlen] == b'&' {
          return Some("");
        }
        if rem[nlen] == b'=' {
          let vs = pos + nlen + 1;
          let ve = qb[vs..].iter().position(|&b| b == b'&').map_or(qb.len(), |r| vs + r);
          return Some(&query[vs..ve]);
        }
      }
      pos += qb[pos..].iter().position(|&b| b == b'&')? + 1;
    }
    None
  }
  pub fn query_pairs(&self) -> impl Iterator<Item = (Cow<'_, str>, Cow<'_, str>)> {
    parse_urlencoded_pairs(self.query().unwrap_or("").as_bytes())
  }
  pub fn query_param_decoded(&self, key: &str) -> Option<Cow<'_, str>> {
    self.query_pairs().find_map(|(k, v)| (k == key).then_some(v))
  }
  pub fn query_params<'a>(&'a self, key: &'a str) -> impl Iterator<Item = Cow<'a, str>> {
    self.query_pairs().filter_map(move |(k, v)| (k == key).then_some(v))
  }
  #[cfg(feature = "std")]
  pub fn query_as<T: DeserializeOwned>(&self) -> Result<T, HttpError> {
    let raw = self.query().unwrap_or("");
    validate_urlencoded_input(raw.as_bytes())?;
    serde_urlencoded::from_str(raw).map_err(|e| HttpError::UrlEncoded(e.to_string()))
  }
}
impl<B: AsRef<[u8]>> Request<B> {
  pub fn form_pairs(&self) -> impl Iterator<Item = (Cow<'_, str>, Cow<'_, str>)> {
    parse_urlencoded_pairs(self.body.as_ref())
  }
  #[cfg(feature = "std")]
  pub fn form<T: DeserializeOwned>(&self) -> Result<T, HttpError> {
    let raw = self.body.as_ref();
    validate_urlencoded_input(raw)?;
    serde_urlencoded::from_bytes(raw).map_err(|e| HttpError::UrlEncoded(e.to_string()))
  }
}
macro_rules! impl_method_constructors {
  ($($fn:ident => $variant:ident),+ $(,)?) => { $(#[inline] pub fn $fn(path_with_query: impl Into<String>) -> Self { Self::new(Method::$variant, path_with_query) })+ };
}
impl Request {
  #[inline]
  pub fn new(method: Method, path_with_query: impl Into<String>) -> Self {
    Self::with_body(method, path_with_query, Vec::new())
  }
  fn body_with_ct(mut self, ct: &'static str, body: Vec<u8>) -> Self {
    if !self.headers.contains_key("content-type") {
      self.headers.append("content-type", ct);
    }
    self.body = body;
    self
  }
  pub fn body_text(self, body: impl Into<String>) -> Self {
    self.body_with_ct(TEXT_CONTENT_TYPE, body.into().into_bytes())
  }
  pub fn body_json(self, json: impl Into<String>) -> Self {
    self.body_with_ct(JSON_CONTENT_TYPE, json.into().into_bytes())
  }
  #[cfg(feature = "json")]
  pub fn body_json_value<T: Serialize + ?Sized>(self, value: &T) -> Result<Self, HttpError> {
    Ok(self.body_with_ct(JSON_CONTENT_TYPE, serde_json::to_vec(value)?))
  }
  pub fn body_postcard<T: Serialize + ?Sized>(self, value: &T) -> Result<Self, HttpError> {
    Ok(self.body_with_ct(POSTCARD_CONTENT_TYPE, encode(value)?))
  }
  pub fn body_form_pairs<I, K, V>(self, pairs: I) -> Self
  where
    I: IntoIterator<Item = (K, V)>,
    K: AsRef<str>,
    V: AsRef<str>,
  {
    self.body_with_ct(FORM_CONTENT_TYPE, encode_urlencoded_pairs(pairs).into_bytes())
  }
  #[cfg(feature = "std")]
  pub fn body_form<T: Serialize + ?Sized>(self, value: &T) -> Result<Self, HttpError> {
    let encoded = serde_urlencoded::to_string(value).map_err(|e| HttpError::UrlEncoded(e.to_string()))?;
    validate_urlencoded_input(encoded.as_bytes())?;
    Ok(self.body_with_ct(FORM_CONTENT_TYPE, encoded.into_bytes()))
  }
  impl_method_constructors!(get => Get, head => Head, post => Post, put => Put, patch => Patch, delete => Delete, options => Options);
  impl_http_body_methods!(text, postcard, json);
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response<B = Vec<u8>> {
  pub status: u16,
  pub headers: HttpHeaders,
  pub body: B,
  pub trailers: Option<HttpHeaders>,
}
pub type StreamingResponse = Response<IncomingBodyStream>;
impl<B> Response<B> {
  pub fn status(mut self, status: u16) -> Self {
    self.status = status;
    self
  }
  pub const fn status_code(&self) -> u16 {
    self.status
  }
  impl_status_predicates!(status);
  impl_http_header_methods!();
}
macro_rules! impl_response_builders {
  (raw $($rfn:ident => $rcode:literal),+; status $($st_fn:ident => $st_code:literal),+; str $($sfn:ident => $sct:ident),+; bytes $($bfn:ident => $bct:ident),+) => {
    impl Response {
      pub fn no_content() -> Self { Self::new(204, Vec::new()) }
      pub fn redirect(status: u16, location: impl Into<String>) -> Self { Self::new(status, Vec::new()).header("location", location) }
      $(#[inline] pub fn $rfn(body: impl Into<Vec<u8>>) -> Self { Self::new($rcode, body) })+
      $(pub fn $st_fn(message: impl Into<String>) -> Self { Self::text(message).status($st_code) })+
      $(#[inline] pub fn $sfn(body: impl Into<String>) -> Self { Self::new(200, body.into().into_bytes()).header("content-type", $sct) })+
      $(#[inline] pub fn $bfn(body: impl Into<Vec<u8>>) -> Self { Self::new(200, body).header("content-type", $bct) })+
    }
  };
}
impl Response {
  #[inline]
  pub fn new(status: u16, body: impl Into<Vec<u8>>) -> Self {
    Self { status, headers: HttpHeaders::new(), body: body.into(), trailers: None }
  }
  pub fn with_trailers(mut self, trailers: impl Into<HttpHeaders>) -> Self {
    self.trailers = Some(trailers.into()).filter(|t| !t.is_empty());
    self
  }
  pub fn trailers(&self) -> Option<&HttpHeaders> {
    self.trailers.as_ref()
  }
  pub fn postcard<T: Serialize + ?Sized>(status: u16, value: &T) -> Result<Self, HttpError> {
    Ok(Self::new(status, encode(value)?).header("content-type", POSTCARD_CONTENT_TYPE))
  }
  pub fn ok_postcard<T: Serialize + ?Sized>(value: &T) -> Result<Self, HttpError> {
    Self::postcard(200, value)
  }
  #[cfg(feature = "json")]
  pub fn json_value<T: Serialize + ?Sized>(status: u16, value: &T) -> Result<Self, HttpError> {
    Ok(Self::new(status, serde_json::to_vec(value)?).header("content-type", JSON_CONTENT_TYPE))
  }
  #[cfg(feature = "json")]
  pub fn ok_json<T: Serialize + ?Sized>(value: &T) -> Result<Self, HttpError> {
    Self::json_value(200, value)
  }
  impl_http_body_methods!(body_text, body_postcard, body_json);
}
impl_response_builders!(
  raw ok => 200, created => 201;
  status bad_request => 400, unauthorized => 401, forbidden => 403, not_found => 404, method_not_allowed => 405, payload_too_large => 413, unsupported_media_type => 415, unprocessable_entity => 422, internal_error => 500, bad_gateway => 502, gateway_timeout => 504;
  str text => TEXT_CONTENT_TYPE, html => HTML_CONTENT_TYPE, json => JSON_CONTENT_TYPE;
  bytes json_bytes => JSON_CONTENT_TYPE, bytes => BYTES_CONTENT_TYPE
);
pub trait IntoResponse {
  fn into_response(self) -> Response;
}
/// Converts a handler error into an HTTP error [`Response`].
///
/// Custom implementations must sanitize internal failure messages before writing
/// response bodies so sensitive internal details are not exposed to callers.
pub trait IntoErrorResponse {
  fn into_error_response(self) -> Response;
}
macro_rules! impl_into_response {
  ($($ty:ty => |$v:ident| $body:expr;)*) => { $(impl IntoResponse for $ty { #[inline] fn into_response(self) -> Response { let $v = self; $body } })* };
}
impl_into_response! {
  Response => |r| r; HttpError => |e| e.to_response(); String => |s| Response::text(s); &'static str => |s| Response::text(s);
  Vec<u8> => |b| Response::bytes(b); &'static [u8] => |b| Response::bytes(b); () => |_u| Response::no_content();
}
impl<R: IntoResponse> IntoResponse for (u16, R) {
  fn into_response(self) -> Response {
    self.1.into_response().status(self.0)
  }
}
impl<T: IntoResponse, E: IntoErrorResponse> IntoResponse for Result<T, E> {
  fn into_response(self) -> Response {
    self.map_or_else(IntoErrorResponse::into_error_response, IntoResponse::into_response)
  }
}
#[cfg(feature = "json")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Json<T>(pub T);
#[cfg(feature = "json")]
impl<T: Serialize> IntoResponse for Json<T> {
  fn into_response(self) -> Response {
    Response::ok_json(&self.0).unwrap_or_else(|e| e.to_response())
  }
}
pub trait HttpHandler {
  type Response: IntoResponse;
  fn handle(request: Request) -> Self::Response;
  fn max_request_body_bytes() -> usize {
    DEFAULT_MAX_HTTP_BODY_BYTES
  }
}
pub trait StreamingHttpHandler {
  fn handle(request: StreamingRequest, response: ResponseWriter) -> Result<(), HttpError>;
}
fn finalize_response(mut resp: Response, is_head: bool) -> Response {
  let res = resp.trailers.as_ref().filter(|t| !t.is_empty()).map(|t| validate_headers(t, true)).transpose().and_then(|_| validate_head(resp.status, &resp.headers));
  if let Err(err) = res {
    resp = err.to_response();
  }
  if is_head {
    resp.body.clear();
    resp.trailers = None;
  }
  resp
}
pub fn dispatch_handler<H: HttpHandler>(request: Request) -> Response {
  let (is_head, limit) = (request.method == Method::Head, H::max_request_body_bytes());
  let resp = if request.body.len() > limit { HttpError::RequestBodyTooLarge { size: request.body.len(), limit }.to_response() } else { H::handle(request).into_response() };
  finalize_response(resp, is_head)
}
fn validate_headers(headers: &HttpHeaders, is_trailer: bool) -> Result<(), HttpError> {
  headers.validate().map_err(|m| HttpError::InvalidHeader(String::from(m)))?;
  headers.iter().try_for_each(|(n, _)| match () {
    _ if is_forbidden_http_header(n) => Err(HttpError::InvalidHeader(format!("forbidden HTTP header `{n}`"))),
    _ if is_trailer && is_forbidden_http_trailer(n) => Err(HttpError::InvalidHeader(format!("forbidden HTTP trailer `{n}`"))),
    _ => Ok(()),
  })
}
fn validate_head(status: u16, headers: &HttpHeaders) -> Result<(), HttpError> {
  if !(100..=599).contains(&status) { Err(HttpError::InvalidStatus(status)) } else { validate_headers(headers, false) }
}
#[cfg(all(target_arch = "wasm32", feature = "wasi-http"))]
pub struct IncomingBodyStream {
  is_request: bool,
  stream: Option<wit::wasi::io::streams::InputStream>,
  body: Option<wit::wasi::http::types::IncomingBody>,
  future_trailers: Option<wit::wasi::http::types::FutureTrailers>,
  trailers: Option<Result<Option<HttpHeaders>, HttpError>>,
}
#[cfg(not(all(target_arch = "wasm32", feature = "wasi-http")))]
pub struct IncomingBodyStream {
  is_request: bool,
  data: Vec<u8>,
  offset: usize,
  eof: bool,
  stream_open: bool,
  body_open: bool,
  drop_trace: Option<Rc<RefCell<Vec<&'static str>>>>,
  trailers: Option<HttpHeaders>,
}
impl IncomingBodyStream {
  pub fn read_to_end(&mut self, max_bytes: usize) -> Result<Vec<u8>, HttpError> {
    let mut out = Vec::new();
    while let Some(chunk) = self.next_chunk(65_536)? {
      let next = out.len().saturating_add(chunk.len());
      if next > max_bytes {
        return Err(if self.is_request { HttpError::RequestBodyTooLarge { size: next, limit: max_bytes } } else { HttpError::BodyTooLarge { size: next, limit: max_bytes } });
      }
      if out.is_empty() { out = chunk } else { out.extend_from_slice(&chunk) }
    }
    Ok(out)
  }
}
#[cfg(not(all(target_arch = "wasm32", feature = "wasi-http")))]
enum NativeResponseSlot {
  Unstarted,
  Streaming(Response),
  Finished(Response),
  Aborted,
}
pub struct OutgoingBodyWriter {
  suppress_body: bool,
  #[cfg(all(target_arch = "wasm32", feature = "wasi-http"))]
  stream: Option<wit::wasi::io::streams::OutputStream>,
  #[cfg(all(target_arch = "wasm32", feature = "wasi-http"))]
  body: Option<wit::wasi::http::types::OutgoingBody>,
  #[cfg(not(all(target_arch = "wasm32", feature = "wasi-http")))]
  slot: Rc<RefCell<NativeResponseSlot>>,
}
impl OutgoingBodyWriter {
  pub fn write_str(&mut self, text: &str) -> Result<(), HttpError> {
    self.write_chunk(text.as_bytes())
  }
  pub fn finish(self) -> Result<(), HttpError> {
    self.finish_validated(None)
  }
  pub fn finish_with_trailers(self, trailers: impl Into<HttpHeaders>) -> Result<(), HttpError> {
    let trailers = trailers.into();
    validate_headers(&trailers, true)?;
    let trailers = (!self.suppress_body && !trailers.is_empty()).then_some(trailers);
    self.finish_validated(trailers)
  }
}
pub struct ResponseWriter {
  suppress_body: bool,
  #[cfg(all(target_arch = "wasm32", feature = "wasi-http"))]
  outparam: Rc<RefCell<Option<wit::wasi::http::types::ResponseOutparam>>>,
  #[cfg(not(all(target_arch = "wasm32", feature = "wasi-http")))]
  slot: Rc<RefCell<NativeResponseSlot>>,
}
impl ResponseWriter {
  fn suppress_body(mut self) -> Self {
    self.suppress_body = true;
    self
  }
  pub fn start(self, status: u16, headers: impl Into<HttpHeaders>) -> Result<OutgoingBodyWriter, HttpError> {
    let headers = headers.into();
    validate_head(status, &headers)?;
    self.start_validated(status, headers)
  }
  pub fn send(self, response: Response) -> Result<(), HttpError> {
    let trailers = response.trailers.filter(|t| !t.is_empty());
    trailers.as_ref().map(|t| validate_headers(t, true)).transpose()?;
    let trailers = (!self.suppress_body).then_some(trailers).flatten();
    let mut writer = self.start(response.status, response.headers)?;
    writer.write_chunk(&response.body)?;
    writer.finish_validated(trailers)
  }
}
macro_rules! delegate_body {
  ($($fn:ident($($a:ident : $t:ty),*) -> $ret:ty => $op:ident($($c:expr),*);)*) => { $(pub fn $fn(&mut self, $($a: $t),*) -> $ret { self.body.$op($($c),*) })* };
}
impl StreamingResponse {
  delegate_body! {
    next_chunk(max_bytes: usize) -> Result<Option<Vec<u8>>, HttpError> => next_chunk(max_bytes);
    read_body_to_end(max_bytes: usize) -> Result<Vec<u8>, HttpError> => read_to_end(max_bytes);
    trailers() -> Result<Option<HttpHeaders>, HttpError> => trailers();
  }
}
pub struct PendingOutgoingResponse {
  #[cfg(all(target_arch = "wasm32", feature = "wasi-http"))]
  future: Option<wit::wasi::http::types::FutureIncomingResponse>,
}
pub type OutgoingResponseResult = Result<StreamingResponse, HttpError>;
pub fn start_request(request: &Request) -> Result<PendingOutgoingResponse, HttpError> {
  start_request_with_options(request, None)
}
pub fn send_streaming_with_options(request: &Request, options: Option<&RequestOptions>) -> Result<StreamingResponse, HttpError> {
  start_request_with_options(request, options)?.wait()
}
pub fn send_streaming(request: &Request) -> Result<StreamingResponse, HttpError> {
  send_streaming_with_options(request, None)
}
pub fn send_with_options(request: &Request, options: Option<&RequestOptions>, max_response_bytes: usize) -> Result<Response, HttpError> {
  let mut s = send_streaming_with_options(request, options)?;
  let (body, trailers) = (s.read_body_to_end(max_response_bytes)?, s.trailers()?);
  Ok(Response { status: s.status, headers: s.headers, body, trailers })
}
pub fn send(request: &Request) -> Result<Response, HttpError> {
  send_with_options(request, None, DEFAULT_MAX_HTTP_BODY_BYTES)
}
const NO_RESPONSE_ERR: &str = "streaming HTTP handler returned without starting a response";
const TRAILERS_BEFORE_EOF_ERR: &str = "cannot read HTTP trailers before body stream reaches EOF";
const STREAM_FINISHED_ERR: &str = "outgoing HTTP body stream already finished";
pub fn wait_any(pending: &mut Vec<PendingOutgoingResponse>) -> Result<Option<(usize, OutgoingResponseResult)>, HttpError> {
  if pending.is_empty() {
    return Ok(None);
  }
  let idx = *poll_ready(pending)?.first().ok_or_else(|| transport_err("wasi:io/poll returned no ready responses"))?;
  Ok(Some((idx, pending.remove(idx).wait())))
}
pub fn wait_all(mut pending: Vec<PendingOutgoingResponse>) -> Vec<OutgoingResponseResult> {
  let (mut indices, mut results): (Vec<usize>, Vec<Option<OutgoingResponseResult>>) = ((0..pending.len()).collect(), (0..pending.len()).map(|_| None).collect());
  while let Some(step) = wait_any(&mut pending).transpose() {
    match step {
      Ok((idx, res)) => results[indices.remove(idx)] = Some(res),
      Err(err) => {
        indices.drain(..).for_each(|i| results[i] = Some(Err(err.clone())));
        break;
      }
    }
  }
  results.into_iter().map(|o| o.unwrap_or_else(|| Err(transport_err("pending outgoing HTTP response missing result")))).collect()
}
#[cfg(all(target_arch = "wasm32", feature = "wasi-http"))]
mod imp {
  use super::*;
  use crate::wasi_http::wit::wasi::http::{outgoing_handler, types};
  use crate::wasi_http::wit::wasi::io::{poll, streams::StreamError};
  const WASI_CHUNK_BYTES: usize = 65_536;
  const AWAITED: &str = "pending outgoing HTTP response already awaited";
  macro_rules! wit_enum_conv {
    ($from_fn:ident, $to_fn:ident, $wit_ty:path, $sdk_ty:path; $($u:ident),+; other $o:ident) => {
      fn $from_fn(v: $wit_ty) -> $sdk_ty { use {$sdk_ty as S, $wit_ty as W}; match v { $(W::$u => S::$u,)+ W::$o(s) => S::$o(s) } }
      fn $to_fn(v: &$sdk_ty) -> $wit_ty { use {$sdk_ty as S, $wit_ty as W}; match v { $(S::$u => W::$u,)+ S::$o(s) => W::$o(s.clone()) } }
    };
  }
  wit_enum_conv!(from_wit_method, to_wit_method, types::Method, Method; Get, Head, Post, Put, Delete, Connect, Options, Trace, Patch; other Other);
  wit_enum_conv!(from_wit_scheme, to_wit_scheme, types::Scheme, Scheme; Http, Https; other Other);
  fn wit_ok<T>(r: Result<T, ()>, msg: &str) -> Result<T, HttpError> {
    r.map_err(|()| transport_err(msg))
  }
  fn set_opt<T>(v: Option<T>, f: impl FnOnce(T) -> Result<(), ()>, msg: &str) -> Result<(), HttpError> {
    v.map(|x| wit_ok(f(x), msg)).transpose().map(|_| ())
  }
  fn decode_headers(fields: &types::Fields) -> HttpHeaders {
    HttpHeaders::from_pairs(fields.entries().into_iter().map(|(k, v)| (k, String::from_utf8_lossy(&v).into_owned())))
  }
  fn encode_headers(headers: &HttpHeaders) -> Result<types::Fields, HttpError> {
    let entries: Vec<(String, Vec<u8>)> = headers.iter().map(|(k, v)| (String::from(k), v.as_bytes().to_vec())).collect();
    types::Fields::from_list(&entries).map_err(|e| HttpError::InvalidHeader(format!("{e:?}")))
  }
  fn map_error_code(code: &types::ErrorCode) -> HttpError {
    super::map_wit_error_code(code)
  }
  impl IncomingBodyStream {
    fn from_wit(is_request: bool, b: types::IncomingBody, err_msg: &str) -> Result<Self, HttpError> {
      Ok(Self { is_request, stream: Some(wit_ok(b.stream(), err_msg)?), body: Some(b), future_trailers: None, trailers: None })
    }
    pub fn next_chunk(&mut self, max_bytes: usize) -> Result<Option<Vec<u8>>, HttpError> {
      let Some(st) = self.stream.as_ref() else { return Ok(None) };
      loop {
        match st.blocking_read(max_bytes.clamp(1, WASI_CHUNK_BYTES) as u64) {
          Ok(c) if c.is_empty() => continue,
          Ok(c) => return Ok(Some(c)),
          Err(StreamError::Closed) => {
            if let Some(stream) = self.stream.take() {
              drop(stream);
            }
            self.future_trailers = self.body.take().map(types::IncomingBody::finish);
            return Ok(None);
          }
          Err(StreamError::LastOperationFailed(err)) => return Err(types::http_error_code(&err).map_or_else(|| transport_err("HTTP stream operation failed"), |c| map_error_code(&c))),
        }
      }
    }
    pub fn trailers(&mut self) -> Result<Option<HttpHeaders>, HttpError> {
      if self.stream.is_some() || self.body.is_some() {
        return Err(transport_err(TRAILERS_BEFORE_EOF_ERR));
      }
      let Some(fut) = self.future_trailers.take() else { return self.trailers.clone().unwrap_or(Ok(None)) };
      fut.subscribe().block();
      let res = fut.get().ok_or_else(|| transport_err("incoming HTTP trailers not ready after block"))?.map_err(|()| transport_err("incoming HTTP trailers already consumed"));
      let out = res.and_then(|r| r.map_err(|e| map_error_code(&e))).map(|f| f.map(|f| decode_headers(&f)).filter(|h| !h.is_empty()));
      self.trailers = Some(out.clone());
      out
    }
  }
  impl Drop for IncomingBodyStream {
    fn drop(&mut self) {
      if let Some(stream) = self.stream.take() {
        drop(stream);
      }
      drop(self.future_trailers.take());
      drop(self.body.take().map(types::IncomingBody::finish));
    }
  }
  impl OutgoingBodyWriter {
    pub fn write_chunk(&mut self, mut rem: &[u8]) -> Result<(), HttpError> {
      if rem.is_empty() || self.suppress_body {
        return Ok(());
      }
      let st = self.stream.as_ref().ok_or_else(|| transport_err(STREAM_FINISHED_ERR))?;
      let werr = |e: StreamError| match e {
        StreamError::Closed => transport_err("outgoing HTTP body stream closed unexpectedly"),
        StreamError::LastOperationFailed(e) => types::http_error_code(&e).map_or_else(|| transport_err("HTTP stream operation failed"), |c| map_error_code(&c)),
      };
      while !rem.is_empty() {
        match usize::try_from(st.check_write().map_err(werr)?).unwrap_or(usize::MAX) {
          0 => st.subscribe().block(),
          avail => {
            let n = avail.min(WASI_CHUNK_BYTES).min(rem.len());
            st.write(&rem[..n]).map_err(werr)?;
            rem = &rem[n..];
          }
        }
      }
      st.blocking_flush().map_err(werr)
    }
    pub(super) fn finish_validated(mut self, trailers: Option<HttpHeaders>) -> Result<(), HttpError> {
      let encoded = trailers.as_ref().map(encode_headers).transpose()?;
      self.stream = None;
      self.body.take().map(|b| types::OutgoingBody::finish(b, encoded).map_err(|e| map_error_code(&e))).transpose().map(|_| ())
    }
  }
  impl ResponseWriter {
    fn from_out(out: types::ResponseOutparam, suppress_body: bool) -> (Rc<RefCell<Option<types::ResponseOutparam>>>, Self) {
      let slot = Rc::new(RefCell::new(Some(out)));
      (Rc::clone(&slot), Self { suppress_body, outparam: slot })
    }
    pub(super) fn start_validated(self, status: u16, headers: HttpHeaders) -> Result<OutgoingBodyWriter, HttpError> {
      const CONSUMED: &str = "response-outparam already consumed";
      if self.outparam.borrow().is_none() {
        return Err(transport_err(CONSUMED));
      }
      let out_resp = types::OutgoingResponse::new(encode_headers(&headers)?);
      out_resp.set_status_code(status).map_err(|()| HttpError::InvalidStatus(status))?;
      let body = wit_ok(out_resp.body(), "failed to acquire outgoing HTTP response body")?;
      let stream = wit_ok(body.write(), "failed to open outgoing HTTP response stream")?;
      types::ResponseOutparam::set(self.outparam.borrow_mut().take().ok_or_else(|| transport_err(CONSUMED))?, Ok(out_resp));
      Ok(OutgoingBodyWriter { suppress_body: self.suppress_body, body: Some(body), stream: Some(stream) })
    }
  }
  fn write_response_out(response_out: types::ResponseOutparam, resp: Response, suppress_body: bool) {
    let (slot, writer) = ResponseWriter::from_out(response_out, suppress_body);
    if let Err(err) = writer.send(resp)
      && let Some(out) = slot.borrow_mut().take()
    {
      let _ = ResponseWriter::from_out(out, suppress_body).1.send(err.to_response());
    }
  }
  fn dispatch_incoming(r: types::IncomingRequest, response_out: types::ResponseOutparam, run: impl FnOnce(StreamingRequest, types::ResponseOutparam, bool)) {
    let (method, path_with_query, scheme, authority, headers) =
      (from_wit_method(r.method()), r.path_with_query().unwrap_or_else(|| String::from("/")), r.scheme().map(from_wit_scheme), r.authority(), decode_headers(&r.headers()));
    let is_head = method == Method::Head;
    match wit_ok(r.consume(), "failed to consume incoming HTTP request body").and_then(|b| IncomingBodyStream::from_wit(true, b, "failed to open incoming HTTP body stream")) {
      Ok(body) => run(StreamingRequest { method, path_with_query, scheme, authority, headers, body, extensions: Extensions::new() }, response_out, is_head),
      Err(err) => write_response_out(response_out, err.to_response(), is_head),
    }
  }
  pub fn handle_incoming<H: HttpHandler>(request: types::IncomingRequest, response_out: types::ResponseOutparam) {
    dispatch_incoming(request, response_out, |mut req, out, is_head| {
      let resp = req.body.read_to_end(H::max_request_body_bytes()).map_or_else(|e| e.to_response(), |body| H::handle(req.map_body(|_| body)).into_response());
      write_response_out(out, resp, is_head);
    });
  }
  pub fn handle_streaming_incoming<H: StreamingHttpHandler>(request: types::IncomingRequest, response_out: types::ResponseOutparam) {
    dispatch_incoming(request, response_out, |req, out, is_head| {
      let (slot, writer) = ResponseWriter::from_out(out, is_head);
      let res = H::handle(req, writer);
      if let Some(out) = slot.borrow_mut().take() {
        write_response_out(out, res.err().map_or_else(|| Response::internal_error(NO_RESPONSE_ERR), |e| e.to_response()), is_head);
      }
    });
  }
  fn build_outgoing_request(request: &Request, options: Option<&RequestOptions>) -> Result<(types::OutgoingRequest, Option<types::RequestOptions>), HttpError> {
    let out_req = types::OutgoingRequest::new(encode_headers(&request.headers)?);
    wit_ok(out_req.set_method(&to_wit_method(&request.method)), "invalid outgoing HTTP method")?;
    wit_ok(out_req.set_path_with_query(Some(&request.path_with_query)), "invalid outgoing HTTP path")?;
    set_opt(request.scheme.as_ref(), |s| out_req.set_scheme(Some(&to_wit_scheme(s))), "invalid outgoing HTTP scheme")?;
    set_opt(request.authority.as_deref(), |a| out_req.set_authority(Some(a)), "invalid outgoing HTTP authority")?;
    let Some(opts) = options else { return Ok((out_req, None)) };
    let o = types::RequestOptions::new();
    set_opt(opts.connect_timeout_ns, |d| o.set_connect_timeout(Some(d)), "failed to set connect timeout")?;
    set_opt(opts.first_byte_timeout_ns, |d| o.set_first_byte_timeout(Some(d)), "failed to set first-byte timeout")?;
    set_opt(opts.between_bytes_timeout_ns, |d| o.set_between_bytes_timeout(Some(d)), "failed to set between-bytes timeout")?;
    Ok((out_req, Some(o)))
  }
  impl PendingOutgoingResponse {
    pub fn is_ready(&self) -> Result<bool, HttpError> {
      Ok(self.future.as_ref().is_some_and(|fut| fut.subscribe().ready()))
    }
    pub fn try_take(&mut self) -> Result<Option<StreamingResponse>, HttpError> {
      let Some(fut) = self.future.as_ref() else { return Err(transport_err(AWAITED)) };
      let Some(res) = fut.get() else { return Ok(None) };
      self.future = None;
      let resp = res.map_err(|()| transport_err("outgoing HTTP response already consumed"))?.map_err(|e| map_error_code(&e))?;
      let (status, headers) = (resp.status(), decode_headers(&resp.headers()));
      let body = IncomingBodyStream::from_wit(false, wit_ok(resp.consume(), "failed to consume incoming HTTP response body")?, "failed to open incoming HTTP response body stream")?;
      Ok(Some(StreamingResponse { status, headers, body, trailers: None }))
    }
    pub fn wait(mut self) -> Result<StreamingResponse, HttpError> {
      self.future.as_ref().ok_or_else(|| transport_err(AWAITED))?.subscribe().block();
      self.try_take()?.ok_or_else(|| transport_err("outgoing HTTP response not ready after block"))
    }
  }
  pub(super) fn poll_ready_impl(pending: &[PendingOutgoingResponse]) -> Result<Vec<usize>, HttpError> {
    let pollables: Vec<_> = pending.iter().map(|i| i.future.as_ref().ok_or_else(|| transport_err(AWAITED)).map(|f| f.subscribe())).collect::<Result<_, _>>()?;
    let ready = poll::poll(&pollables.iter().collect::<Vec<_>>());
    Ok(ready.into_iter().map(|i| i as usize).filter(|&i| i < pending.len()).collect())
  }
  pub(super) fn start_request_impl(request: &Request, options: Option<&RequestOptions>) -> Result<PendingOutgoingResponse, HttpError> {
    if request.body.is_empty() {
      let (out_req, wit_opts) = build_outgoing_request(request, options)?;
      return Ok(PendingOutgoingResponse { future: Some(outgoing_handler::handle(out_req, wit_opts).map_err(|e| map_error_code(&e))?) });
    }
    let (mut writer, pending) = start_streaming_impl(request, options)?;
    writer.write_chunk(&request.body)?;
    writer.finish().map(|()| pending)
  }
  pub(super) fn start_streaming_impl(request: &Request, options: Option<&RequestOptions>) -> Result<(OutgoingBodyWriter, PendingOutgoingResponse), HttpError> {
    let (out_req, wit_opts) = build_outgoing_request(request, options)?;
    let out_body = wit_ok(out_req.body(), "failed to acquire outgoing HTTP request body")?;
    let stream = wit_ok(out_body.write(), "failed to open outgoing HTTP request stream")?;
    let future = Some(outgoing_handler::handle(out_req, wit_opts).map_err(|e| map_error_code(&e))?);
    Ok((OutgoingBodyWriter { suppress_body: false, stream: Some(stream), body: Some(out_body) }, PendingOutgoingResponse { future }))
  }
}
#[cfg(not(all(target_arch = "wasm32", feature = "wasi-http")))]
mod imp {
  use super::*;
  impl IncomingBodyStream {
    pub fn from_request_bytes(data: impl Into<Vec<u8>>) -> Self {
      Self { is_request: true, data: data.into(), offset: 0, eof: false, stream_open: true, body_open: true, drop_trace: None, trailers: None }
    }
    pub fn from_response_bytes(data: impl Into<Vec<u8>>) -> Self {
      Self { is_request: false, data: data.into(), offset: 0, eof: false, stream_open: true, body_open: true, drop_trace: None, trailers: None }
    }
    pub fn with_trailers(mut self, trailers: impl Into<HttpHeaders>) -> Self {
      self.trailers = Some(trailers.into()).filter(|t| !t.is_empty());
      self
    }
    #[doc(hidden)]
    pub fn with_drop_trace(mut self, trace: Rc<RefCell<Vec<&'static str>>>) -> Self {
      self.drop_trace = Some(trace);
      self
    }
    fn close_handles(&mut self) {
      if self.stream_open {
        self.stream_open = false;
        if let Some(trace) = &self.drop_trace {
          trace.borrow_mut().push("stream");
        }
      }
      if self.body_open {
        debug_assert!(!self.stream_open, "child stream must be dropped before parent body");
        self.body_open = false;
        if let Some(trace) = &self.drop_trace {
          trace.borrow_mut().push("body");
        }
      }
    }
    pub fn next_chunk(&mut self, max_bytes: usize) -> Result<Option<Vec<u8>>, HttpError> {
      if self.offset >= self.data.len() {
        self.eof = true;
        self.close_handles();
        return Ok(None);
      }
      let n = (self.data.len() - self.offset).min(max_bytes.max(1));
      if self.offset == 0 && n == self.data.len() {
        return Ok(Some(core::mem::take(&mut self.data)));
      }
      self.offset += n;
      Ok(Some(self.data[self.offset - n..self.offset].to_vec()))
    }
    pub fn trailers(&mut self) -> Result<Option<HttpHeaders>, HttpError> {
      if !self.eof { Err(transport_err(TRAILERS_BEFORE_EOF_ERR)) } else { Ok(self.trailers.clone()) }
    }
  }
  impl Drop for IncomingBodyStream {
    fn drop(&mut self) {
      self.close_handles();
    }
  }
  const STREAM_ABORTED_ERR: &str = "outgoing HTTP body stream dropped without finishing";
  impl OutgoingBodyWriter {
    pub fn write_chunk(&mut self, chunk: &[u8]) -> Result<(), HttpError> {
      if !chunk.is_empty() && !self.suppress_body {
        match &mut *self.slot.borrow_mut() {
          NativeResponseSlot::Streaming(resp) => resp.body.extend_from_slice(chunk),
          _ => return Err(transport_err(STREAM_FINISHED_ERR)),
        }
      }
      Ok(())
    }
    pub(super) fn finish_validated(self, trailers: Option<HttpHeaders>) -> Result<(), HttpError> {
      let mut slot = self.slot.borrow_mut();
      match core::mem::replace(&mut *slot, NativeResponseSlot::Aborted) {
        NativeResponseSlot::Streaming(mut resp) => {
          resp.trailers = trailers;
          *slot = NativeResponseSlot::Finished(resp);
          Ok(())
        }
        other => {
          *slot = other;
          Err(transport_err(STREAM_FINISHED_ERR))
        }
      }
    }
  }
  impl Drop for OutgoingBodyWriter {
    fn drop(&mut self) {
      let mut slot = self.slot.borrow_mut();
      if matches!(*slot, NativeResponseSlot::Streaming(_)) {
        *slot = NativeResponseSlot::Aborted;
      }
    }
  }
  impl ResponseWriter {
    pub(super) fn start_validated(self, status: u16, headers: HttpHeaders) -> Result<OutgoingBodyWriter, HttpError> {
      *self.slot.borrow_mut() = NativeResponseSlot::Streaming(Response { status, headers, body: Vec::new(), trailers: None });
      Ok(OutgoingBodyWriter { suppress_body: self.suppress_body, slot: self.slot })
    }
  }
  macro_rules! unsup_outgoing {
    ($($vis:vis fn $name:ident ($($args:tt)*) -> $ret:ty;)*) => {
      $($vis fn $name($($args)*) -> Result<$ret, HttpError> {
        Err(HttpError::Unsupported("wasi:http/outgoing-handler@0.2.0 requires wasm32 with the `wasi-http` feature"))
      })*
    };
  }
  impl PendingOutgoingResponse {
    unsup_outgoing! { pub fn is_ready(&self) -> bool; pub fn try_take(&mut self) -> Option<StreamingResponse>; pub fn wait(self) -> StreamingResponse; }
  }
  unsup_outgoing! {
    pub(super) fn poll_ready_impl(_p: &[PendingOutgoingResponse]) -> Vec<usize>;
    pub(super) fn start_request_impl(_r: &Request, _o: Option<&RequestOptions>) -> PendingOutgoingResponse;
    pub(super) fn start_streaming_impl(_r: &Request, _o: Option<&RequestOptions>) -> (OutgoingBodyWriter, PendingOutgoingResponse);
  }
  pub(super) fn run_in_memory_streaming(r: Request, run: impl FnOnce(StreamingRequest, ResponseWriter) -> Result<(), HttpError>) -> Result<Response, HttpError> {
    let is_head = r.method == Method::Head;
    let slot = Rc::new(RefCell::new(NativeResponseSlot::Unstarted));
    run(r.map_body(IncomingBodyStream::from_request_bytes), ResponseWriter { suppress_body: is_head, slot: Rc::clone(&slot) })?;
    match core::mem::replace(&mut *slot.borrow_mut(), NativeResponseSlot::Aborted) {
      NativeResponseSlot::Finished(resp) => Ok(resp),
      NativeResponseSlot::Unstarted => Err(transport_err(NO_RESPONSE_ERR)),
      NativeResponseSlot::Streaming(_) | NativeResponseSlot::Aborted => Err(transport_err(STREAM_ABORTED_ERR)),
    }
  }
  pub fn dispatch_streaming_handler<H: StreamingHttpHandler>(request: Request) -> Result<Response, HttpError> {
    run_in_memory_streaming(request, H::handle)
  }
}
pub fn poll_ready(pending: &[PendingOutgoingResponse]) -> Result<Vec<usize>, HttpError> {
  if pending.is_empty() { Ok(Vec::new()) } else { imp::poll_ready_impl(pending) }
}
pub fn start_request_with_options(request: &Request, options: Option<&RequestOptions>) -> Result<PendingOutgoingResponse, HttpError> {
  validate_headers(&request.headers, false)?;
  imp::start_request_impl(request, options)
}
pub fn start_streaming_request(request: &Request, options: Option<&RequestOptions>) -> Result<(OutgoingBodyWriter, PendingOutgoingResponse), HttpError> {
  validate_headers(&request.headers, false)?;
  imp::start_streaming_impl(request, options)
}
#[cfg(not(all(target_arch = "wasm32", feature = "wasi-http")))]
pub use imp::dispatch_streaming_handler;
#[cfg(all(target_arch = "wasm32", feature = "wasi-http"))]
#[doc(hidden)]
pub use imp::{handle_incoming as __handle_wasi_incoming, handle_streaming_incoming as __handle_wasi_streaming_incoming};
#[cfg(feature = "wasi-http")]
#[doc(hidden)]
#[macro_export]
macro_rules! __export_wasi_http_guest {
  ($mod_name:ident, $guest_ty:ident, $bridge_fn:ident, $handler:ty, $_macro:literal) => {
    #[cfg(target_arch = "wasm32")]
    mod $mod_name {
      use super::*;
      struct $guest_ty;
      impl $crate::wasi_http::wit::exports::wasi::http::incoming_handler::Guest for $guest_ty {
        fn handle(req: $crate::wasi_http::wit::wasi::http::types::IncomingRequest, out: $crate::wasi_http::wit::wasi::http::types::ResponseOutparam) {
          $crate::wasi_http::$bridge_fn::<$handler>(req, out);
        }
      }
      $crate::wasi_http::wit::export_wasi_http_proxy!($guest_ty with_types_in $crate::wasi_http::wit);
    }
  };
}
#[cfg(not(feature = "wasi-http"))]
#[doc(hidden)]
#[macro_export]
macro_rules! __export_wasi_http_guest {
  ($mod_name:ident, $guest_ty:ident, $bridge_fn:ident, $handler:ty, $macro:literal) => {
    #[cfg(target_arch = "wasm32")]
    compile_error!(concat!("`", $macro, "` requires enabling the `wasi-http` feature on `cordis-package-sdk`"));
  };
}
#[macro_export]
macro_rules! export_http_handler {
  ($h:ty) => {
    $crate::__export_wasi_http_guest!(__cordis_wasi_http_export, __CordisWasiHttpGuest, __handle_wasi_incoming, $h, "export_http_handler!");
  };
}
#[macro_export]
macro_rules! export_streaming_http_handler {
  ($h:ty) => {
    $crate::__export_wasi_http_guest!(__cordis_wasi_http_streaming_export, __CordisWasiHttpStreamingGuest, __handle_wasi_streaming_incoming, $h, "export_streaming_http_handler!");
  };
}
#[macro_export]
macro_rules! http_handler {
  ($handler:expr $(,)?) => { $crate::http_handler!(__CordisFnHttpHandler, max_body: $crate::wasi_http::DEFAULT_MAX_HTTP_BODY_BYTES, $handler); };
  ($name:ident, $handler:expr $(,)?) => { $crate::http_handler!($name, max_body: $crate::wasi_http::DEFAULT_MAX_HTTP_BODY_BYTES, $handler); };
  ($name:ident, max_body: $max_body:expr, $handler:expr $(,)?) => {
    struct $name;
    impl $crate::wasi_http::HttpHandler for $name {
      type Response = $crate::wasi_http::Response;
      fn handle(request: $crate::wasi_http::Request) -> $crate::wasi_http::Response { $crate::wasi_http::IntoResponse::into_response(($handler)(request)) }
      fn max_request_body_bytes() -> usize { $max_body }
    }
    $crate::export_http_handler!($name);
  };
}
#[macro_export]
macro_rules! streaming_http_handler {
  ($handler:expr $(,)?) => {
    $crate::streaming_http_handler!(__CordisFnStreamingHttpHandler, $handler);
  };
  ($name:ident, $handler:expr $(,)?) => {
    struct $name;
    impl $crate::wasi_http::StreamingHttpHandler for $name {
      fn handle(req: $crate::wasi_http::StreamingRequest, resp: $crate::wasi_http::ResponseWriter) -> Result<(), $crate::wasi_http::HttpError> {
        ($handler)(req, resp)
      }
    }
    $crate::export_streaming_http_handler!($name);
  };
}

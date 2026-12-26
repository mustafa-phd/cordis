//! Ergonomic WASI HTTP (`wasi:http@0.2.0`) guest request/response wrappers, streaming bodies, traits, and macros.
//!
//! Core types (`Request`, `Response`, `StreamingRequest`, `ResponseWriter`, `IncomingBodyStream`,
//! `OutgoingBodyWriter`, `Method`, `Scheme`, `IntoResponse`, `HttpHandler`, `StreamingHttpHandler`,
//! `HttpError`) work in `#![no_std]` + `alloc` environments and on native hosts.
//! Enable the `wasi-http` feature on `wasm32` targets to bind `wasi:http/proxy@0.2.0`
//! via `wit-bindgen`.
pub use crate::wasi_router::{RouteHandler, RouteMiddleware, RouteNext, RouteParams, Router, StreamingRouteHandler, StreamingRouteMiddleware, StreamingRouteNext, StreamingRouter};
use alloc::format;
use alloc::rc::Rc;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use cordis_package_wasm::wire::codec::{GuestError, decode, encode};
pub use cordis_package_wasm::wire::services::http::HttpHeaders;
use cordis_package_wasm::wire::services::http::{HttpHeaderValues, HttpHeadersIter, is_forbidden_http_header};
use cordis_package_wasm::wire::services::server::POSTCARD_CONTENT_TYPE;
use core::cell::RefCell;
use core::fmt;
use core::str::Utf8Error;
use serde::{Serialize, de::DeserializeOwned};
/// Default maximum HTTP request/response body size enforced by WASI HTTP wrappers (4 MiB).
pub const DEFAULT_MAX_HTTP_BODY_BYTES: usize = 4 * 1024 * 1024;
/// Standard `text/plain` UTF-8 content type.
pub const TEXT_CONTENT_TYPE: &str = "text/plain; charset=utf-8";
/// Standard `text/html` UTF-8 content type.
pub const HTML_CONTENT_TYPE: &str = "text/html; charset=utf-8";
/// Standard `application/json` content type.
pub const JSON_CONTENT_TYPE: &str = "application/json";
/// Standard `application/octet-stream` content type.
pub const BYTES_CONTENT_TYPE: &str = "application/octet-stream";
#[cfg(all(target_arch = "wasm32", feature = "wasi-http"))]
#[doc(hidden)]
#[allow(unsafe_code)]
pub mod wit {
  wit_bindgen::generate!({
    path: "../cordis-package-wasm/wit/wasi-http",
    world: "proxy",
    generate_all,
    pub_export_macro: true,
    export_macro_name: "export_wasi_http_proxy",
  });
}
/// HTTP method matching `wasi:http/types@0.2.0`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Method {
  Get,
  Head,
  Post,
  Put,
  Delete,
  Connect,
  Options,
  Trace,
  Patch,
  Other(String),
}
impl Method {
  /// Returns the uppercase wire method name (or inner string for [`Method::Other`]).
  pub fn as_str(&self) -> &str {
    match self {
      Self::Get => "GET",
      Self::Head => "HEAD",
      Self::Post => "POST",
      Self::Put => "PUT",
      Self::Delete => "DELETE",
      Self::Connect => "CONNECT",
      Self::Options => "OPTIONS",
      Self::Trace => "TRACE",
      Self::Patch => "PATCH",
      Self::Other(s) => s.as_str(),
    }
  }
  #[inline]
  pub fn parse(method: &str) -> Self {
    const fn p4(b: [u8; 4]) -> u32 {
      u32::from_le_bytes(b)
    }
    const fn p8(b: [u8; 8]) -> u64 {
      u64::from_le_bytes(b)
    }
    match method.as_bytes() {
      [a, b, c] => match p4([*a, *b, *c, 0]) & 0x00DF_DFDF {
        v if v == p4([b'G', b'E', b'T', 0]) => return Self::Get,
        v if v == p4([b'P', b'U', b'T', 0]) => return Self::Put,
        _ => {}
      },
      [a, b, c, d] => match p4([*a, *b, *c, *d]) & 0xDFDF_DFDF {
        v if v == p4(*b"POST") => return Self::Post,
        v if v == p4(*b"HEAD") => return Self::Head,
        _ => {}
      },
      [a, b, c, d, e] => match p8([*a, *b, *c, *d, *e, 0, 0, 0]) & 0x0000_00DF_DFDF_DFDF {
        v if v == p8([b'P', b'A', b'T', b'C', b'H', 0, 0, 0]) => return Self::Patch,
        v if v == p8([b'T', b'R', b'A', b'C', b'E', 0, 0, 0]) => return Self::Trace,
        _ => {}
      },
      [a, b, c, d, e, f] if (p8([*a, *b, *c, *d, *e, *f, 0, 0]) & 0x0000_DFDF_DFDF_DFDF) == p8([b'D', b'E', b'L', b'E', b'T', b'E', 0, 0]) => return Self::Delete,
      [a, b, c, d, e, f, g] => match p8([*a, *b, *c, *d, *e, *f, *g, 0]) & 0x00DF_DFDF_DFDF_DFDF {
        v if v == p8([b'O', b'P', b'T', b'I', b'O', b'N', b'S', 0]) => return Self::Options,
        v if v == p8([b'C', b'O', b'N', b'N', b'E', b'C', b'T', 0]) => return Self::Connect,
        _ => {}
      },
      _ => {}
    }
    Self::Other(String::from(method))
  }
}
impl From<&str> for Method {
  fn from(value: &str) -> Self {
    Self::parse(value)
  }
}
impl fmt::Display for Method {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(self.as_str())
  }
}
/// URI scheme matching `wasi:http/types@0.2.0`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scheme {
  Http,
  Https,
  Other(String),
}
impl Scheme {
  pub fn as_str(&self) -> &str {
    match self {
      Self::Http => "http",
      Self::Https => "https",
      Self::Other(s) => s.as_str(),
    }
  }
}
impl fmt::Display for Scheme {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(self.as_str())
  }
}
/// Errors produced by WASI HTTP request/response encoding, validation, or transport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpError {
  InvalidHeader(String),
  InvalidStatus(u16),
  BodyTooLarge { size: usize, limit: usize },
  RequestBodyTooLarge { size: usize, limit: usize },
  PayloadTooLarge,
  Codec(GuestError),
  Utf8(String),
  Transport(String),
  Unsupported(&'static str),
  Other(String),
}
impl HttpError {
  /// Maps an [`HttpError`] to an HTTP [`Response`], distinguishing incoming client request
  /// payload overflows (`413 Payload Too Large`) from upstream outgoing response overflows
  /// (`502 Bad Gateway`).
  pub fn to_response(&self) -> Response {
    match self {
      Self::RequestBodyTooLarge { limit, .. } if *limit > 0 => Response::payload_too_large(format!("HTTP request body exceeds limit of {limit} bytes")),
      Self::RequestBodyTooLarge { .. } | Self::PayloadTooLarge => Response::payload_too_large("HTTP request body exceeds maximum allowed size"),
      Self::BodyTooLarge { limit, .. } if *limit > 0 => Response::bad_gateway(format!("upstream HTTP response body exceeds limit of {limit} bytes")),
      Self::BodyTooLarge { .. } => Response::bad_gateway("upstream HTTP response body exceeds maximum allowed size"),
      _ => Response::internal_error("internal HTTP request error"),
    }
  }
}
impl fmt::Display for HttpError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::InvalidHeader(msg) => write!(f, "invalid HTTP header: {msg}"),
      Self::InvalidStatus(code) => write!(f, "invalid HTTP status code: {code}"),
      Self::BodyTooLarge { size, limit } => write!(f, "HTTP body size {size} bytes exceeds limit of {limit} bytes"),
      Self::RequestBodyTooLarge { size, limit } => write!(f, "HTTP request body size {size} bytes exceeds limit of {limit} bytes"),
      Self::PayloadTooLarge => f.write_str("HTTP request body exceeds maximum allowed size"),
      Self::Codec(err) => write!(f, "HTTP codec error: {err}"),
      Self::Utf8(msg) => write!(f, "invalid UTF-8 in HTTP body: {msg}"),
      Self::Transport(msg) => write!(f, "HTTP transport error: {msg}"),
      Self::Unsupported(msg) => f.write_str(msg),
      Self::Other(msg) => f.write_str(msg),
    }
  }
}
impl core::error::Error for HttpError {}
macro_rules! impl_http_err_from {
  ($($ty:ty => |$e:ident| $body:expr;)*) => { $(impl From<$ty> for HttpError { fn from($e: $ty) -> Self { $body } })* };
}
impl_http_err_from! {
  GuestError => |e| Self::Codec(e);
  Utf8Error => |e| Self::Utf8(e.to_string());
  String => |e| Self::Other(e);
  &str => |e| Self::Other(String::from(e));
}
/// Timeout options for outgoing WASI HTTP requests (`wasi:http/types.request-options`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RequestOptions {
  pub connect_timeout_ns: Option<u64>,
  pub first_byte_timeout_ns: Option<u64>,
  pub between_bytes_timeout_ns: Option<u64>,
}
impl RequestOptions {
  pub const fn new() -> Self {
    Self { connect_timeout_ns: None, first_byte_timeout_ns: None, between_bytes_timeout_ns: None }
  }
}
macro_rules! impl_timeout_ms {
  ($($fn:ident => $field:ident;)*) => { impl RequestOptions { $(pub const fn $fn(mut self, ms: u64) -> Self { self.$field = Some(ms.saturating_mul(1_000_000)); self })* } };
}
impl_timeout_ms! { connect_timeout_ms => connect_timeout_ns; first_byte_timeout_ms => first_byte_timeout_ns; between_bytes_timeout_ms => between_bytes_timeout_ns; }
macro_rules! impl_http_header_methods {
  () => {
    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
      self.headers.append(name, value);
      self
    }
    pub fn set_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
      self.headers.set(name, value);
      self
    }
    pub fn remove_header(mut self, name: &str) -> Self {
      self.headers.remove(name);
      self
    }
    pub fn headers<I: IntoIterator<Item = (K, V)>, K: Into<String>, V: Into<String>>(mut self, headers: I) -> Self {
      for (k, v) in headers {
        self.headers.append(k, v);
      }
      self
    }
    pub fn headers_iter(&self) -> HttpHeadersIter<'_> {
      self.headers.iter()
    }
    pub fn header_value(&self, name: &str) -> Option<&str> {
      self.headers.get(name)
    }
    pub fn header_values<'a>(&'a self, name: &'a str) -> HttpHeaderValues<'a> {
      self.headers.values(name)
    }
    pub fn validate_headers(&self) -> Result<(), &'static str> {
      self.headers.validate()
    }
  };
}
macro_rules! impl_http_status_methods {
  () => {
    pub const fn status_code(&self) -> u16 {
      self.status
    }
    pub const fn is_success(&self) -> bool {
      self.status >= 200 && self.status < 300
    }
    pub const fn is_client_error(&self) -> bool {
      self.status >= 400 && self.status < 500
    }
    pub const fn is_server_error(&self) -> bool {
      self.status >= 500 && self.status < 600
    }
  };
}
macro_rules! define_wasi_inner {
  ($name:ident { $($field:ident : $ty:ty),+ $(,)? }) => {
    #[cfg(all(target_arch = "wasm32", feature = "wasi-http"))]
    struct $name { $($field: $ty),+ }
    #[cfg(not(all(target_arch = "wasm32", feature = "wasi-http")))]
    struct $name;
  };
  ($name:ident ( $ty:ty )) => {
    #[cfg(all(target_arch = "wasm32", feature = "wasi-http"))]
    struct $name($ty);
    #[cfg(not(all(target_arch = "wasm32", feature = "wasi-http")))]
    struct $name;
  };
}
macro_rules! impl_request_meta_accessors {
  () => {
    pub fn method(&self) -> &Method {
      &self.method
    }
    pub fn path_with_query(&self) -> &str {
      &self.path_with_query
    }
    pub fn path(&self) -> &str {
      self.path_with_query.split_once('?').map_or(self.path_with_query.as_str(), |(p, _)| p)
    }
    pub fn query(&self) -> Option<&str> {
      self.path_with_query.split_once('?').map(|(_, q)| q)
    }
    #[inline]
    pub fn query_param(&self, name: &str) -> Option<&str> {
      let query = self.query()?;
      let (nb, nlen, qb, mut pos) = (name.as_bytes(), name.len(), query.as_bytes(), 0usize);
      while pos < qb.len() {
        let rem = &qb[pos..];
        let seg_len = rem.iter().position(|&b| b == b'&').unwrap_or(rem.len());
        if seg_len > 0 && seg_len >= nlen && (nlen == 0 || rem[0] == nb[0]) && rem[..nlen] == *nb {
          if seg_len == nlen {
            return Some("");
          }
          if rem[nlen] == b'=' {
            return Some(&query[pos + nlen + 1..pos + seg_len]);
          }
        }
        pos += seg_len + 1;
      }
      None
    }
    pub fn scheme_ref(&self) -> Option<&Scheme> {
      self.scheme.as_ref()
    }
    pub fn authority_str(&self) -> Option<&str> {
      self.authority.as_deref()
    }
  };
}
macro_rules! impl_method_constructors {
  ($($fn:ident => $variant:ident),+ $(,)?) => { $(pub fn $fn(path_with_query: impl Into<String>) -> Self { Self::new(Method::$variant, path_with_query) })+ };
}
macro_rules! impl_status_responses {
  ($($fn:ident => $code:literal),+ $(,)?) => { $(pub fn $fn(message: impl Into<String>) -> Self { Self::text(message).status($code) })+ };
}
/// Ergonomic HTTP request representation for both incoming handlers and outgoing calls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
  pub method: Method,
  pub path_with_query: String,
  pub scheme: Option<Scheme>,
  pub authority: Option<String>,
  pub headers: HttpHeaders,
  pub body: Vec<u8>,
}
macro_rules! impl_http_body_methods {
  ($text_fn:ident, $postcard_fn:ident) => {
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
  };
}
macro_rules! wasi_http_cfg {
  ($wasm:expr, $native_used:expr, $msg:expr) => {{
    #[cfg(all(target_arch = "wasm32", feature = "wasi-http"))]
    {
      $wasm
    }
    #[cfg(not(all(target_arch = "wasm32", feature = "wasi-http")))]
    {
      let _ = $native_used;
      Err(HttpError::Unsupported($msg))
    }
  }};
}
fn parse_request_target(input: String) -> (Option<Scheme>, Option<String>, String) {
  let Some((scheme_str, rest)) = input.split_once("://") else {
    return (None, None, input);
  };
  let sb = scheme_str.as_bytes();
  bail_if!(sb.is_empty() || !sb[0].is_ascii_alphabetic() || !sb[1..].iter().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')), (None, None, input));
  let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
  bail_if!(auth_end == 0, (None, None, input));
  let scheme = if scheme_str.eq_ignore_ascii_case("http") {
    Scheme::Http
  } else if scheme_str.eq_ignore_ascii_case("https") {
    Scheme::Https
  } else {
    Scheme::Other(scheme_str.to_ascii_lowercase())
  };
  let authority = String::from(&rest[..auth_end]);
  let rem = rest[auth_end..].split_once('#').map_or(&rest[auth_end..], |(before, _)| before);
  let path_with_query = if rem.is_empty() {
    String::from("/")
  } else if rem.starts_with('?') {
    format!("/{rem}")
  } else {
    String::from(rem)
  };
  (Some(scheme), Some(authority), path_with_query)
}
impl Request {
  pub fn new(method: Method, path_with_query: impl Into<String>) -> Self {
    let (scheme, authority, path_with_query) = parse_request_target(path_with_query.into());
    Self { method, path_with_query, scheme, authority, headers: HttpHeaders::new(), body: Vec::new() }
  }
  impl_method_constructors!(get => Get, head => Head, post => Post, put => Put, patch => Patch, delete => Delete, options => Options);
  pub fn scheme(mut self, scheme: Scheme) -> Self {
    self.scheme = Some(scheme);
    self
  }
  pub fn authority(mut self, authority: impl Into<String>) -> Self {
    self.authority = Some(authority.into());
    self
  }
  impl_http_header_methods!();
  impl_request_meta_accessors!();
  impl_http_body_methods!(text, postcard);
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
  pub fn body_postcard<T: Serialize + ?Sized>(self, value: &T) -> Result<Self, HttpError> {
    Ok(self.body_with_ct(POSTCARD_CONTENT_TYPE, encode(value)?))
  }
}
/// Ergonomic HTTP response representation for incoming handlers and outgoing responses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
  pub status: u16,
  pub headers: HttpHeaders,
  pub body: Vec<u8>,
}
impl Response {
  pub fn new(status: u16, body: impl Into<Vec<u8>>) -> Self {
    Self { status, headers: HttpHeaders::new(), body: body.into() }
  }
  pub fn ok(body: impl Into<Vec<u8>>) -> Self {
    Self::new(200, body)
  }
  pub fn created(body: impl Into<Vec<u8>>) -> Self {
    Self::new(201, body)
  }
  pub fn no_content() -> Self {
    Self::new(204, Vec::new())
  }
  pub fn postcard<T: Serialize + ?Sized>(status: u16, value: &T) -> Result<Self, HttpError> {
    Ok(Self::new(status, encode(value)?).header("content-type", POSTCARD_CONTENT_TYPE))
  }
  pub fn ok_postcard<T: Serialize + ?Sized>(value: &T) -> Result<Self, HttpError> {
    Self::postcard(200, value)
  }
  pub fn redirect(status: u16, location: impl Into<String>) -> Self {
    Self::new(status, Vec::new()).header("location", location)
  }
  impl_status_responses!(bad_request => 400, unauthorized => 401, forbidden => 403, not_found => 404, method_not_allowed => 405, payload_too_large => 413, internal_error => 500, bad_gateway => 502);
  pub fn status(mut self, status: u16) -> Self {
    self.status = status;
    self
  }
  impl_http_header_methods!();
  impl_http_status_methods!();
  impl_http_body_methods!(body_text, body_postcard);
}
macro_rules! impl_response_ct {
  (str $($sfn:ident => $sct:ident),+; bytes $($bfn:ident => $bct:ident),+) => {
    impl Response {
      $(pub fn $sfn(body: impl Into<String>) -> Self { Self::new(200, body.into().into_bytes()).header("content-type", $sct) })+
      $(pub fn $bfn(body: impl Into<Vec<u8>>) -> Self { Self::new(200, body).header("content-type", $bct) })+
    }
  };
}
impl_response_ct!(str text => TEXT_CONTENT_TYPE, html => HTML_CONTENT_TYPE, json => JSON_CONTENT_TYPE; bytes json_bytes => JSON_CONTENT_TYPE, bytes => BYTES_CONTENT_TYPE);
/// Converts a handler return value into an HTTP [`Response`].
pub trait IntoResponse {
  fn into_response(self) -> Response;
}
macro_rules! impl_into_response {
  ($($ty:ty => |$v:ident| $body:expr;)*) => { $(impl IntoResponse for $ty { fn into_response(self) -> Response { let $v = self; $body } })* };
}
impl_into_response! {
  Response => |r| r;
  String => |s| Response::text(s);
  &'static str => |s| Response::text(s);
  Vec<u8> => |b| Response::bytes(b);
  &'static [u8] => |b| Response::bytes(b);
  () => |_u| Response::no_content();
}
impl<R: IntoResponse> IntoResponse for (u16, R) {
  fn into_response(self) -> Response {
    self.1.into_response().status(self.0)
  }
}
impl<T: IntoResponse, E: fmt::Display> IntoResponse for Result<T, E> {
  fn into_response(self) -> Response {
    match self {
      Ok(ok) => ok.into_response(),
      Err(err) => Response::internal_error(err.to_string()),
    }
  }
}
/// Trait implemented by WASI HTTP (`wasi:http/incoming-handler@0.2.0`) guest handlers.
pub trait HttpHandler {
  type Response: IntoResponse;
  fn handle(request: Request) -> Self::Response;
  /// Maximum incoming request body size in bytes (defaults to [`DEFAULT_MAX_HTTP_BODY_BYTES`]).
  fn max_request_body_bytes() -> usize {
    DEFAULT_MAX_HTTP_BODY_BYTES
  }
}
/// Dispatches an incoming [`Request`] to `H`, enforcing [`HttpHandler::max_request_body_bytes`].
///
/// Useful for native unit testing of [`HttpHandler`] implementations and macro-generated handlers.
pub fn dispatch_handler<H: HttpHandler>(request: Request) -> Response {
  let limit = H::max_request_body_bytes();
  bail_if!(request.body.len() > limit, Response::payload_too_large(format!("HTTP request body size {} bytes exceeds limit of {limit} bytes", request.body.len())));
  H::handle(request).into_response()
}
// --- Streaming HTTP request & response bodies ---
#[cfg(all(target_arch = "wasm32", feature = "wasi-http"))]
struct IncomingBodyInner {
  body: Option<wit::wasi::http::types::IncomingBody>,
  stream: Option<wit::wasi::io::streams::InputStream>,
}
#[cfg(not(all(target_arch = "wasm32", feature = "wasi-http")))]
struct IncomingBodyInner {
  data: Option<Vec<u8>>,
  offset: usize,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum IncomingBodyKind {
  Request,
  Response,
}
/// Incremental incoming HTTP body reader backed by a WASI `input-stream` on `wasm32`.
pub struct IncomingBodyStream {
  inner: IncomingBodyInner,
  kind: IncomingBodyKind,
}
impl IncomingBodyStream {
  #[cfg(not(all(target_arch = "wasm32", feature = "wasi-http")))]
  pub fn from_request_bytes(data: impl Into<Vec<u8>>) -> Self {
    Self { inner: IncomingBodyInner { data: Some(data.into()), offset: 0 }, kind: IncomingBodyKind::Request }
  }
  #[cfg(not(all(target_arch = "wasm32", feature = "wasi-http")))]
  pub fn from_response_bytes(data: impl Into<Vec<u8>>) -> Self {
    Self { inner: IncomingBodyInner { data: Some(data.into()), offset: 0 }, kind: IncomingBodyKind::Response }
  }
  pub fn next_chunk(&mut self, max_bytes: usize) -> Result<Option<Vec<u8>>, HttpError> {
    #[cfg(all(target_arch = "wasm32", feature = "wasi-http"))]
    {
      imp::next_incoming_chunk(&mut self.inner.body, &mut self.inner.stream, max_bytes.max(1))
    }
    #[cfg(not(all(target_arch = "wasm32", feature = "wasi-http")))]
    {
      let Some(data) = self.inner.data.as_ref() else {
        return Err(HttpError::Unsupported("wasi:http streaming bodies require wasm32 with the `wasi-http` feature"));
      };
      bail_if!(self.inner.offset >= data.len(), Ok(None));
      let take = (data.len() - self.inner.offset).min(max_bytes.max(1));
      let chunk = data[self.inner.offset..self.inner.offset + take].to_vec();
      self.inner.offset += take;
      Ok(Some(chunk))
    }
  }
  /// Drains the entire stream into a `Vec<u8>`, returning [`HttpError::RequestBodyTooLarge`] for
  /// incoming request streams or [`HttpError::BodyTooLarge`] for upstream response streams if
  /// `max_bytes` is exceeded.
  pub fn read_to_end(&mut self, max_bytes: usize) -> Result<Vec<u8>, HttpError> {
    let mut out = Vec::new();
    while let Some(chunk) = self.next_chunk(65_536)? {
      let next = out.len().saturating_add(chunk.len());
      if next > max_bytes {
        return Err(match self.kind {
          IncomingBodyKind::Request => HttpError::RequestBodyTooLarge { size: next, limit: max_bytes },
          IncomingBodyKind::Response => HttpError::BodyTooLarge { size: next, limit: max_bytes },
        });
      }
      if out.is_empty() {
        out = chunk;
      } else {
        out.extend_from_slice(&chunk);
      }
    }
    Ok(out)
  }
}
impl Drop for IncomingBodyStream {
  fn drop(&mut self) {
    #[cfg(all(target_arch = "wasm32", feature = "wasi-http"))]
    {
      let _ = self.inner.stream.take();
      if let Some(b) = self.inner.body.take() {
        let _ = wit::wasi::http::types::IncomingBody::finish(b);
      }
    }
  }
}
#[cfg(all(target_arch = "wasm32", feature = "wasi-http"))]
struct OutgoingBodyInner {
  body: Option<wit::wasi::http::types::OutgoingBody>,
  stream: Option<wit::wasi::io::streams::OutputStream>,
}
#[cfg(not(all(target_arch = "wasm32", feature = "wasi-http")))]
struct OutgoingBodyInner {
  slot: Option<Rc<RefCell<Option<Response>>>>,
}
/// Incremental outgoing HTTP body writer that flushes chunks as they are written.
pub struct OutgoingBodyWriter {
  inner: OutgoingBodyInner,
  suppress_body: bool,
}
impl OutgoingBodyWriter {
  pub fn write_chunk(&mut self, chunk: &[u8]) -> Result<(), HttpError> {
    bail_if!(chunk.is_empty() || self.suppress_body, Ok(()));
    #[cfg(all(target_arch = "wasm32", feature = "wasi-http"))]
    {
      imp::write_stream_chunk(self.inner.stream.as_ref(), chunk)
    }
    #[cfg(not(all(target_arch = "wasm32", feature = "wasi-http")))]
    {
      let Some(slot) = self.inner.slot.as_ref() else {
        return Err(HttpError::Unsupported("wasi:http streaming bodies require wasm32 with the `wasi-http` feature"));
      };
      if let Some(resp) = slot.borrow_mut().as_mut() {
        resp.body.extend_from_slice(chunk);
        Ok(())
      } else {
        Err(HttpError::Transport(String::from("outgoing HTTP body stream already finished")))
      }
    }
  }
  pub fn write_str(&mut self, text: &str) -> Result<(), HttpError> {
    self.write_chunk(text.as_bytes())
  }
  pub fn finish(mut self) -> Result<(), HttpError> {
    #[cfg(all(target_arch = "wasm32", feature = "wasi-http"))]
    {
      let _ = self.inner.stream.take();
      if let Some(b) = self.inner.body.take() {
        wit::wasi::http::types::OutgoingBody::finish(b, None).map_err(|e| imp::map_error_code(&e))?;
      }
      Ok(())
    }
    #[cfg(not(all(target_arch = "wasm32", feature = "wasi-http")))]
    {
      if self.inner.slot.take().is_some() { Ok(()) } else { Err(HttpError::Unsupported("wasi:http streaming bodies require wasm32 with the `wasi-http` feature")) }
    }
  }
}
impl Drop for OutgoingBodyWriter {
  fn drop(&mut self) {
    #[cfg(all(target_arch = "wasm32", feature = "wasi-http"))]
    {
      let _ = self.inner.stream.take();
      let _ = self.inner.body.take();
    }
  }
}
/// Incoming HTTP request with an incremental [`IncomingBodyStream`] body.
pub struct StreamingRequest {
  pub method: Method,
  pub path_with_query: String,
  pub scheme: Option<Scheme>,
  pub authority: Option<String>,
  pub headers: HttpHeaders,
  pub body: IncomingBodyStream,
}
impl StreamingRequest {
  pub fn new(method: Method, path_with_query: impl Into<String>, body: IncomingBodyStream) -> Self {
    let (scheme, authority, path_with_query) = parse_request_target(path_with_query.into());
    Self { method, path_with_query, scheme, authority, headers: HttpHeaders::new(), body }
  }
  impl_http_header_methods!();
  impl_request_meta_accessors!();
}
#[cfg(all(target_arch = "wasm32", feature = "wasi-http"))]
struct ResponseWriterInner {
  outparam: Rc<RefCell<Option<wit::wasi::http::types::ResponseOutparam>>>,
  send_fallback_on_drop: bool,
}
#[cfg(not(all(target_arch = "wasm32", feature = "wasi-http")))]
struct ResponseWriterInner {
  slot: Option<Rc<RefCell<Option<Response>>>>,
}
/// Commits HTTP response status and headers and yields an [`OutgoingBodyWriter`] for streaming chunks.
pub struct ResponseWriter {
  inner: ResponseWriterInner,
  suppress_body: bool,
}
impl ResponseWriter {
  #[inline]
  pub(crate) fn suppress_body(mut self) -> Self {
    self.suppress_body = true;
    self
  }
  pub fn start(self, status: u16, headers: impl Into<HttpHeaders>) -> Result<OutgoingBodyWriter, HttpError> {
    let headers = headers.into();
    bail_if!(!(100..=599).contains(&status), Err(HttpError::InvalidStatus(status)));
    if let Err(msg) = headers.validate() {
      return Err(HttpError::InvalidHeader(String::from(msg)));
    }
    if let Some((name, _)) = headers.iter().find(|(k, _)| is_forbidden_http_header(k)) {
      return Err(HttpError::InvalidHeader(format!("forbidden HTTP header `{name}`")));
    }
    #[cfg(all(target_arch = "wasm32", feature = "wasi-http"))]
    {
      imp::start_streaming_response(&self.inner.outparam, status, &headers, self.suppress_body)
    }
    #[cfg(not(all(target_arch = "wasm32", feature = "wasi-http")))]
    {
      let Some(slot) = self.inner.slot.clone() else {
        return Err(HttpError::Unsupported("wasi:http streaming responses require wasm32 with the `wasi-http` feature"));
      };
      *slot.borrow_mut() = Some(Response { status, headers, body: Vec::new() });
      Ok(OutgoingBodyWriter { inner: OutgoingBodyInner { slot: Some(slot) }, suppress_body: self.suppress_body })
    }
  }
  pub fn send(self, response: Response) -> Result<(), HttpError> {
    let suppress = self.suppress_body;
    let mut writer = self.start(response.status, response.headers)?;
    if !suppress {
      writer.write_chunk(&response.body)?;
    }
    writer.finish()
  }
}
impl Drop for ResponseWriter {
  fn drop(&mut self) {
    #[cfg(all(target_arch = "wasm32", feature = "wasi-http"))]
    if self.inner.send_fallback_on_drop
      && let Some(out) = self.inner.outparam.borrow_mut().take()
    {
      imp::write_response_out(out, Response::internal_error("streaming HTTP response writer dropped without starting a response"));
    }
  }
}
#[cfg(not(all(target_arch = "wasm32", feature = "wasi-http")))]
pub(crate) fn into_in_memory_streaming(request: Request) -> (StreamingRequest, ResponseWriter, Rc<RefCell<Option<Response>>>) {
  let req = StreamingRequest {
    method: request.method,
    path_with_query: request.path_with_query,
    scheme: request.scheme,
    authority: request.authority,
    headers: request.headers,
    body: IncomingBodyStream { inner: IncomingBodyInner { data: Some(request.body), offset: 0 }, kind: IncomingBodyKind::Request },
  };
  let slot = Rc::new(RefCell::new(None));
  let writer = ResponseWriter { inner: ResponseWriterInner { slot: Some(Rc::clone(&slot)) }, suppress_body: false };
  (req, writer, slot)
}
/// Dispatches a buffered [`Request`] through a [`StreamingHttpHandler`] on non-wasm32 targets
/// for native unit/integration testing.
#[cfg(not(all(target_arch = "wasm32", feature = "wasi-http")))]
pub fn dispatch_streaming_handler<H: StreamingHttpHandler>(request: Request) -> Result<Response, HttpError> {
  let (req, writer, slot) = into_in_memory_streaming(request);
  H::handle(req, writer)?;
  slot.borrow_mut().take().ok_or_else(|| HttpError::Transport(String::from("streaming HTTP handler returned without starting a response")))
}
pub trait StreamingHttpHandler {
  fn handle(request: StreamingRequest, response: ResponseWriter) -> Result<(), HttpError>;
}
pub struct StreamingResponse {
  pub status: u16,
  pub headers: HttpHeaders,
  pub body: IncomingBodyStream,
}
impl StreamingResponse {
  impl_http_header_methods!();
  impl_http_status_methods!();
  pub fn next_chunk(&mut self, max_bytes: usize) -> Result<Option<Vec<u8>>, HttpError> {
    self.body.next_chunk(max_bytes)
  }
  pub fn read_body_to_end(&mut self, max_bytes: usize) -> Result<Vec<u8>, HttpError> {
    self.body.read_to_end(max_bytes)
  }
}
define_wasi_inner!(PendingOutgoingResponseInner(Option<wit::wasi::http::types::FutureIncomingResponse>));
pub struct PendingOutgoingResponse {
  inner: PendingOutgoingResponseInner,
}
impl PendingOutgoingResponse {
  pub fn is_ready(&self) -> Result<bool, HttpError> {
    wasi_http_cfg!(
      {
        let Some(fut) = self.inner.0.as_ref() else { return Ok(false) };
        let pollable = fut.subscribe();
        let ready = pollable.ready();
        drop(pollable);
        Ok(ready)
      },
      &self.inner,
      "wasi:http/outgoing-handler@0.2.0 requires wasm32 with the `wasi-http` feature"
    )
  }
  pub fn try_take(&mut self) -> Result<Option<StreamingResponse>, HttpError> {
    wasi_http_cfg!(imp::try_take_streaming_response(&mut self.inner.0), &mut self.inner, "wasi:http/outgoing-handler@0.2.0 requires wasm32 with the `wasi-http` feature")
  }
  pub fn wait(mut self) -> Result<StreamingResponse, HttpError> {
    wasi_http_cfg!(
      {
        let fut = self.inner.0.take().ok_or_else(|| HttpError::Transport(String::from("pending outgoing HTTP response already awaited")))?;
        imp::wait_streaming_response(fut)
      },
      &mut self.inner,
      "wasi:http/outgoing-handler@0.2.0 requires wasm32 with the `wasi-http` feature"
    )
  }
}
fn validate_req(request: &Request) -> Result<(), HttpError> {
  request.validate_headers().map_err(|msg| HttpError::InvalidHeader(String::from(msg)))
}
macro_rules! outgoing_fns {
  ($($fn:ident($($arg:ident: $ty:ty),*) -> $ret:ty => $imp:ident($($call:expr),*);)*) => {
    $(pub fn $fn(request: &Request, $($arg: $ty),*) -> Result<$ret, HttpError> { validate_req(request)?; imp::$imp(request, $($call),*) })*
  };
}
outgoing_fns! {
  send() -> Response => send_outgoing(None, DEFAULT_MAX_HTTP_BODY_BYTES);
  send_with_options(options: Option<&RequestOptions>, max_response_bytes: usize) -> Response => send_outgoing(options, max_response_bytes);
  send_streaming() -> StreamingResponse => send_outgoing_streaming(None);
  send_streaming_with_options(options: Option<&RequestOptions>) -> StreamingResponse => send_outgoing_streaming(options);
  start_request() -> PendingOutgoingResponse => start_outgoing_request(None);
  start_request_with_options(options: Option<&RequestOptions>) -> PendingOutgoingResponse => start_outgoing_request(options);
  start_streaming_request(options: Option<&RequestOptions>) -> (OutgoingBodyWriter, PendingOutgoingResponse) => start_outgoing_streaming(options);
}
/// Blocks in a single `wasi:io/poll::poll` host call until one or more handles in `pending` are ready,
/// returning their indices in `pending`.
///
/// Returns `Ok(Vec::new())` immediately if `pending` is empty (avoiding the WASI 0.2 trap on empty poll lists).
pub fn poll_ready(pending: &[PendingOutgoingResponse]) -> Result<Vec<usize>, HttpError> {
  bail_if!(pending.is_empty(), Ok(Vec::new()));
  imp::poll_ready_responses(pending)
}
/// Resolved outcome of a single pending outgoing HTTP response.
pub type OutgoingResponseResult = Result<StreamingResponse, HttpError>;
/// Waits until any handle in `pending` becomes ready, removes and resolves it, and returns
/// `Ok(Some((index, result)))`. Returns `Ok(None)` if `pending` is empty.
pub fn wait_any(pending: &mut Vec<PendingOutgoingResponse>) -> Result<Option<(usize, OutgoingResponseResult)>, HttpError> {
  bail_if!(pending.is_empty(), Ok(None));
  let ready = poll_ready(pending)?;
  let Some(&idx) = ready.first() else {
    return Err(HttpError::Transport(String::from("wasi:io/poll returned no ready responses")));
  };
  let handle = pending.remove(idx);
  Ok(Some((idx, handle.wait())))
}
/// Waits concurrently for all handles in `pending` using batched `wasi:io/poll::poll` calls and
/// returns their resolved results in the original input order.
pub fn wait_all(mut pending: Vec<PendingOutgoingResponse>) -> Vec<OutgoingResponseResult> {
  let total = pending.len();
  bail_if!(total == 0, Vec::new());
  let mut indices: Vec<usize> = (0..total).collect();
  let mut results: Vec<Option<Result<StreamingResponse, HttpError>>> = (0..total).map(|_| None).collect();
  while !pending.is_empty() {
    match poll_ready(&pending) {
      Ok(mut ready) => {
        if ready.is_empty() {
          for orig in indices.drain(..) {
            results[orig] = Some(Err(HttpError::Transport(String::from("wasi:io/poll returned no ready responses"))));
          }
          break;
        }
        ready.sort_unstable_by(|a, b| b.cmp(a));
        ready.dedup();
        for idx in ready {
          if idx < pending.len() {
            let orig = indices.remove(idx);
            let handle = pending.remove(idx);
            results[orig] = Some(handle.wait());
          }
        }
      }
      Err(err) => {
        for orig in indices.drain(..) {
          results[orig] = Some(Err(err.clone()));
        }
        break;
      }
    }
  }
  results.into_iter().map(|opt| opt.unwrap_or_else(|| Err(HttpError::Transport(String::from("pending outgoing HTTP response missing result"))))).collect()
}
#[cfg(all(target_arch = "wasm32", feature = "wasi-http"))]
mod imp {
  use super::*;
  use crate::wasi_http::wit::wasi::http::{outgoing_handler, types};
  use crate::wasi_http::wit::wasi::io::poll;
  use crate::wasi_http::wit::wasi::io::streams::{InputStream, OutputStream, StreamError};
  const WASI_BLOCKING_WRITE_MAX_BYTES: usize = 4096;
  const WASI_WRITE_CHUNK_BYTES: usize = 65_536;
  const WASI_READ_CHUNK_BYTES: usize = 65_536;
  macro_rules! wit_enum_conv {
    ($from_fn:ident, $to_fn:ident, $wit_ty:path, $sdk_ty:path; $($unit:ident),+ $(,)? ; other $other:ident) => {
      fn $from_fn(v: $wit_ty) -> $sdk_ty {
        use $wit_ty as Wit;
        use $sdk_ty as Sdk;
        match v {
          $(Wit::$unit => Sdk::$unit,)+
          Wit::$other(s) => Sdk::$other(s),
        }
      }
      fn $to_fn(v: &$sdk_ty) -> $wit_ty {
        use $wit_ty as Wit;
        use $sdk_ty as Sdk;
        match v {
          $(Sdk::$unit => Wit::$unit,)+
          Sdk::$other(s) => Wit::$other(s.clone()),
        }
      }
    };
  }
  wit_enum_conv!(from_wit_method, to_wit_method, types::Method, Method; Get, Head, Post, Put, Delete, Connect, Options, Trace, Patch; other Other);
  wit_enum_conv!(from_wit_scheme, to_wit_scheme, types::Scheme, Scheme; Http, Https; other Other);
  fn transport(msg: &str) -> HttpError {
    HttpError::Transport(String::from(msg))
  }
  fn incoming_meta(r: &types::IncomingRequest) -> (Method, String, Option<Scheme>, Option<String>, HttpHeaders) {
    (from_wit_method(r.method()), r.path_with_query().unwrap_or_else(|| String::from("/")), r.scheme().map(from_wit_scheme), r.authority(), decode_headers(&r.headers()))
  }
  pub(super) fn map_error_code(code: &types::ErrorCode) -> HttpError {
    use types::ErrorCode as E;
    match code {
      E::HttpRequestBodySize(Some(limit)) => {
        let max = usize::try_from(*limit).unwrap_or(usize::MAX);
        HttpError::RequestBodyTooLarge { size: max.saturating_add(1), limit: max }
      }
      E::HttpRequestBodySize(None) => HttpError::PayloadTooLarge,
      E::HttpResponseBodySize(Some(limit)) => {
        let max = usize::try_from(*limit).unwrap_or(usize::MAX);
        HttpError::BodyTooLarge { size: max.saturating_add(1), limit: max }
      }
      E::HttpResponseBodySize(None) => HttpError::BodyTooLarge { size: 0, limit: 0 },
      E::ConnectionReadTimeout | E::HttpResponseTimeout | E::ConnectionTimeout => transport("HTTP stream timed out"),
      E::HttpProtocolError => transport("HTTP stream protocol error"),
      E::HttpResponseIncomplete => transport("HTTP stream incomplete"),
      E::ConnectionTerminated | E::ConnectionRefused => transport("HTTP connection error"),
      other => HttpError::Transport(format!("{other:?}")),
    }
  }
  fn map_io_error(err: &crate::wasi_http::wit::wasi::io::error::Error) -> HttpError {
    match types::http_error_code(err) {
      Some(code) => map_error_code(&code),
      None => transport("HTTP stream operation failed"),
    }
  }
  fn error_to_response(err: HttpError) -> Response {
    err.to_response()
  }
  fn decode_headers(fields: &types::Fields) -> HttpHeaders {
    HttpHeaders::from_pairs(fields.entries().into_iter().map(|(k, v)| (k, String::from_utf8_lossy(&v).into_owned())))
  }
  fn encode_headers(headers: &HttpHeaders) -> Result<types::Fields, HttpError> {
    let entries: Vec<(String, Vec<u8>)> = headers.iter().map(|(k, v)| (String::from(k), v.as_bytes().to_vec())).collect();
    types::Fields::from_list(&entries).map_err(|e| HttpError::InvalidHeader(format!("{e:?}")))
  }
  pub(super) fn next_incoming_chunk(body: &mut Option<types::IncomingBody>, stream: &mut Option<InputStream>, max_bytes: usize) -> Result<Option<Vec<u8>>, HttpError> {
    let Some(st) = stream.as_ref() else {
      return Ok(None);
    };
    let to_read = max_bytes.min(WASI_READ_CHUNK_BYTES) as u64;
    loop {
      match st.blocking_read(to_read) {
        Ok(chunk) if chunk.is_empty() => continue,
        Ok(chunk) => return Ok(Some(chunk)),
        Err(StreamError::Closed) => {
          let _ = stream.take();
          if let Some(b) = body.take() {
            let _ = types::IncomingBody::finish(b);
          }
          return Ok(None);
        }
        Err(StreamError::LastOperationFailed(err)) => return Err(map_io_error(&err)),
      }
    }
  }
  fn map_write_stream_error(err: StreamError) -> HttpError {
    match err {
      StreamError::Closed => HttpError::Transport(String::from("outgoing HTTP body stream closed unexpectedly")),
      StreamError::LastOperationFailed(io_err) => map_io_error(&io_err),
    }
  }
  pub(super) fn write_stream_chunk(stream: Option<&OutputStream>, payload: &[u8]) -> Result<(), HttpError> {
    let Some(st) = stream else {
      return Err(transport("outgoing HTTP body stream already finished"));
    };
    bail_if!(payload.is_empty(), Ok(()));
    bail_if!(payload.len() <= WASI_BLOCKING_WRITE_MAX_BYTES, st.blocking_write_and_flush(payload).map_err(map_write_stream_error));
    let mut rem = payload;
    while !rem.is_empty() {
      let avail = st.check_write().map_err(map_write_stream_error)?;
      if avail == 0 {
        let pollable = st.subscribe();
        pollable.block();
        drop(pollable);
        continue;
      }
      let n = usize::try_from(avail).unwrap_or(usize::MAX).min(WASI_WRITE_CHUNK_BYTES).min(rem.len());
      st.write(&rem[..n]).map_err(map_write_stream_error)?;
      rem = &rem[n..];
    }
    st.blocking_flush().map_err(map_write_stream_error)
  }
  pub(super) fn start_streaming_response(outparam: &Rc<RefCell<Option<types::ResponseOutparam>>>, status: u16, headers: &HttpHeaders, suppress_body: bool) -> Result<OutgoingBodyWriter, HttpError> {
    bail_if!(outparam.borrow().is_none(), Err(transport("response-outparam already consumed")));
    let out_resp = types::OutgoingResponse::new(encode_headers(headers)?);
    out_resp.set_status_code(status).map_err(|()| HttpError::InvalidStatus(status))?;
    let body = out_resp.body().map_err(|()| transport("failed to acquire outgoing HTTP response body"))?;
    let stream = body.write().map_err(|()| transport("failed to open outgoing HTTP response stream"))?;
    let response_out = outparam.borrow_mut().take().ok_or_else(|| transport("response-outparam already consumed"))?;
    types::ResponseOutparam::set(response_out, Ok(out_resp));
    Ok(OutgoingBodyWriter { inner: OutgoingBodyInner { body: Some(body), stream: Some(stream) }, suppress_body })
  }
  fn read_incoming_body(body: types::IncomingBody, max_bytes: usize) -> Result<Vec<u8>, HttpError> {
    let stream = body.stream().map_err(|()| transport("failed to open incoming HTTP body stream"))?;
    IncomingBodyStream { inner: IncomingBodyInner { body: Some(body), stream: Some(stream) }, kind: IncomingBodyKind::Request }.read_to_end(max_bytes)
  }
  fn write_outgoing_body(body: types::OutgoingBody, payload: &[u8]) -> Result<(), HttpError> {
    if !payload.is_empty() {
      let stream = body.write().map_err(|()| transport("failed to open outgoing HTTP body stream"))?;
      write_stream_chunk(Some(&stream), payload)?;
      drop(stream);
    }
    types::OutgoingBody::finish(body, None).map_err(|e| map_error_code(&e))
  }
  pub(super) fn write_response_out(response_out: types::ResponseOutparam, resp: Response) {
    let (fields, status, payload) = match encode_headers(&resp.headers) {
      Ok(f) => (f, resp.status, resp.body),
      Err(err) => {
        let fb = Response::internal_error(err.to_string());
        (encode_headers(&fb.headers).unwrap_or_else(|_| types::Fields::new()), 500, fb.body)
      }
    };
    let out_resp = types::OutgoingResponse::new(fields);
    if out_resp.set_status_code(status).is_err() {
      let _ = out_resp.set_status_code(500);
    }
    let body = out_resp.body().ok();
    types::ResponseOutparam::set(response_out, Ok(out_resp));
    if let Some(body) = body {
      let _ = write_outgoing_body(body, &payload);
    }
  }
  pub(super) fn handle_incoming<H: HttpHandler>(request: types::IncomingRequest, response_out: types::ResponseOutparam) {
    let (method, path_with_query, scheme, authority, headers) = incoming_meta(&request);
    let body = match request.consume() {
      Ok(b) => match read_incoming_body(b, H::max_request_body_bytes()) {
        Ok(bytes) => bytes,
        Err(err) => return write_response_out(response_out, error_to_response(err)),
      },
      Err(()) => return write_response_out(response_out, Response::internal_error("failed to consume incoming HTTP request body")),
    };
    write_response_out(response_out, H::handle(Request { method, path_with_query, scheme, authority, headers, body }).into_response());
  }
  pub(super) fn handle_streaming_incoming<H: StreamingHttpHandler>(request: types::IncomingRequest, response_out: types::ResponseOutparam) {
    let (method, path_with_query, scheme, authority, headers) = incoming_meta(&request);
    let (b, s) = match request.consume().map_err(|()| "failed to consume incoming HTTP request body").and_then(|b| b.stream().map(|s| (b, s)).map_err(|()| "failed to open incoming HTTP body stream"))
    {
      Ok(pair) => pair,
      Err(msg) => return write_response_out(response_out, Response::internal_error(msg)),
    };
    let req = StreamingRequest {
      method,
      path_with_query,
      scheme,
      authority,
      headers,
      body: IncomingBodyStream { inner: IncomingBodyInner { body: Some(b), stream: Some(s) }, kind: IncomingBodyKind::Request },
    };
    let slot = Rc::new(RefCell::new(Some(response_out)));
    let res = H::handle(req, ResponseWriter { inner: ResponseWriterInner { outparam: Rc::clone(&slot), send_fallback_on_drop: false }, suppress_body: false });
    if let Some(out) = slot.borrow_mut().take() {
      write_response_out(out, res.err().map_or_else(|| Response::internal_error("streaming HTTP handler returned without starting a response"), error_to_response));
    }
  }
  fn build_outgoing_request(request: &Request, options: Option<&RequestOptions>) -> Result<(types::OutgoingRequest, Option<types::RequestOptions>), HttpError> {
    let out_req = types::OutgoingRequest::new(encode_headers(&request.headers)?);
    out_req.set_method(&to_wit_method(&request.method)).map_err(|()| transport("invalid outgoing HTTP method"))?;
    out_req.set_path_with_query(Some(&request.path_with_query)).map_err(|()| transport("invalid outgoing HTTP path"))?;
    if let Some(scheme) = &request.scheme {
      out_req.set_scheme(Some(&to_wit_scheme(scheme))).map_err(|()| transport("invalid outgoing HTTP scheme"))?;
    }
    if let Some(authority) = &request.authority {
      out_req.set_authority(Some(authority)).map_err(|()| transport("invalid outgoing HTTP authority"))?;
    }
    let wit_opts = options
      .map(|opts| -> Result<_, HttpError> {
        let o = types::RequestOptions::new();
        for (val, setter, msg) in [
          (opts.connect_timeout_ns, types::RequestOptions::set_connect_timeout as fn(&types::RequestOptions, Option<u64>) -> Result<(), ()>, "failed to set connect timeout"),
          (opts.first_byte_timeout_ns, types::RequestOptions::set_first_byte_timeout, "failed to set first-byte timeout"),
          (opts.between_bytes_timeout_ns, types::RequestOptions::set_between_bytes_timeout, "failed to set between-bytes timeout"),
        ] {
          if let Some(d) = val {
            setter(&o, Some(d)).map_err(|()| transport(msg))?;
          }
        }
        Ok(o)
      })
      .transpose()?;
    Ok((out_req, wit_opts))
  }
  fn consume_incoming_response(incoming_resp: types::IncomingResponse) -> Result<StreamingResponse, HttpError> {
    let (status, headers) = (incoming_resp.status(), decode_headers(&incoming_resp.headers()));
    let incoming_body = incoming_resp.consume().map_err(|()| transport("failed to consume incoming HTTP response body"))?;
    let stream = incoming_body.stream().map_err(|()| transport("failed to open incoming HTTP response body stream"))?;
    Ok(StreamingResponse { status, headers, body: IncomingBodyStream { inner: IncomingBodyInner { body: Some(incoming_body), stream: Some(stream) }, kind: IncomingBodyKind::Response } })
  }
  fn finish_future_result(res: Result<Result<types::IncomingResponse, types::ErrorCode>, ()>) -> Result<StreamingResponse, HttpError> {
    match res {
      Ok(Ok(resp)) => consume_incoming_response(resp),
      Ok(Err(err)) => Err(map_error_code(&err)),
      Err(()) => Err(transport("outgoing HTTP response already consumed")),
    }
  }
  pub(super) fn try_take_streaming_response(future: &mut Option<types::FutureIncomingResponse>) -> Result<Option<StreamingResponse>, HttpError> {
    let Some(fut) = future.as_ref() else {
      return Err(transport("pending outgoing HTTP response already awaited"));
    };
    let Some(res) = fut.get() else {
      return Ok(None);
    };
    let _ = future.take();
    finish_future_result(res).map(Some)
  }
  pub(super) fn wait_streaming_response(future: types::FutureIncomingResponse) -> Result<StreamingResponse, HttpError> {
    let pollable = future.subscribe();
    pollable.block();
    drop(pollable);
    finish_future_result(future.get().ok_or_else(|| transport("outgoing HTTP response not ready after block"))?)
  }
  pub(super) fn poll_ready_responses(pending: &[PendingOutgoingResponse]) -> Result<Vec<usize>, HttpError> {
    let mut pollables = Vec::with_capacity(pending.len());
    for item in pending {
      let Some(fut) = item.inner.0.as_ref() else {
        return Err(transport("pending outgoing HTTP response already awaited"));
      };
      pollables.push(fut.subscribe());
    }
    let ready = poll::poll(&pollables.iter().collect::<Vec<_>>());
    drop(pollables);
    Ok(ready.into_iter().map(|i| i as usize).filter(|&i| i < pending.len()).collect())
  }
  pub(super) fn start_outgoing_request(request: &Request, options: Option<&RequestOptions>) -> Result<PendingOutgoingResponse, HttpError> {
    let (out_req, wit_opts) = build_outgoing_request(request, options)?;
    let out_body = (!request.body.is_empty()).then(|| out_req.body().map_err(|()| transport("failed to acquire outgoing HTTP request body"))).transpose()?;
    let future = outgoing_handler::handle(out_req, wit_opts).map_err(|e| map_error_code(&e))?;
    if let Some(body) = out_body {
      write_outgoing_body(body, &request.body)?;
    }
    Ok(PendingOutgoingResponse { inner: PendingOutgoingResponseInner(Some(future)) })
  }
  pub(super) fn send_outgoing_streaming(request: &Request, options: Option<&RequestOptions>) -> Result<StreamingResponse, HttpError> {
    start_outgoing_request(request, options)?.wait()
  }
  pub(super) fn start_outgoing_streaming(request: &Request, options: Option<&RequestOptions>) -> Result<(OutgoingBodyWriter, PendingOutgoingResponse), HttpError> {
    let (out_req, wit_opts) = build_outgoing_request(request, options)?;
    let out_body = out_req.body().map_err(|()| transport("failed to acquire outgoing HTTP request body"))?;
    let stream = out_body.write().map_err(|()| transport("failed to open outgoing HTTP request stream"))?;
    let future = outgoing_handler::handle(out_req, wit_opts).map_err(|e| map_error_code(&e))?;
    Ok((
      OutgoingBodyWriter { inner: OutgoingBodyInner { body: Some(out_body), stream: Some(stream) }, suppress_body: false },
      PendingOutgoingResponse { inner: PendingOutgoingResponseInner(Some(future)) },
    ))
  }
  pub(super) fn send_outgoing(request: &Request, options: Option<&RequestOptions>, max_response_bytes: usize) -> Result<Response, HttpError> {
    let mut streaming = send_outgoing_streaming(request, options)?;
    let body = streaming.read_body_to_end(max_response_bytes)?;
    Ok(Response { status: streaming.status, headers: streaming.headers, body })
  }
}
#[cfg(not(all(target_arch = "wasm32", feature = "wasi-http")))]
mod imp {
  use super::*;
  const UNSUPPORTED_MSG: &str = "wasi:http/outgoing-handler@0.2.0 requires wasm32 with the `wasi-http` feature";
  macro_rules! unsupported_http_stubs {
    ($($fn:ident($($arg:ident: $ty:ty),*) -> $ret:ty;)*) => {
      $(pub(super) fn $fn($($arg: $ty),*) -> Result<$ret, HttpError> { Err(HttpError::Unsupported(UNSUPPORTED_MSG)) })*
    };
  }
  unsupported_http_stubs! {
    send_outgoing(_r: &Request, _o: Option<&RequestOptions>, _m: usize) -> Response;
    send_outgoing_streaming(_r: &Request, _o: Option<&RequestOptions>) -> StreamingResponse;
    start_outgoing_request(_r: &Request, _o: Option<&RequestOptions>) -> PendingOutgoingResponse;
    start_outgoing_streaming(_r: &Request, _o: Option<&RequestOptions>) -> (OutgoingBodyWriter, PendingOutgoingResponse);
    poll_ready_responses(_p: &[PendingOutgoingResponse]) -> Vec<usize>;
  }
}
/// Internal bridge invoked by [`crate::export_http_handler!`].
#[cfg(all(target_arch = "wasm32", feature = "wasi-http"))]
#[doc(hidden)]
pub fn __handle_wasi_incoming<H: HttpHandler>(request: wit::wasi::http::types::IncomingRequest, response_out: wit::wasi::http::types::ResponseOutparam) {
  imp::handle_incoming::<H>(request, response_out);
}
/// Internal bridge invoked by [`crate::export_streaming_http_handler!`].
#[cfg(all(target_arch = "wasm32", feature = "wasi-http"))]
#[doc(hidden)]
pub fn __handle_wasi_streaming_incoming<H: StreamingHttpHandler>(request: wit::wasi::http::types::IncomingRequest, response_out: wit::wasi::http::types::ResponseOutparam) {
  imp::handle_streaming_incoming::<H>(request, response_out);
}
#[cfg(feature = "wasi-http")]
#[doc(hidden)]
#[macro_export]
macro_rules! __export_wasi_http_guest {
  ($mod_name:ident, $guest_ty:ident, $bridge_fn:ident, $handler:ty, $_err:literal) => {
    #[cfg(target_arch = "wasm32")]
    mod $mod_name {
      use super::*;
      struct $guest_ty;
      impl $crate::wasi_http::wit::exports::wasi::http::incoming_handler::Guest for $guest_ty {
        fn handle(request: $crate::wasi_http::wit::wasi::http::types::IncomingRequest, response_out: $crate::wasi_http::wit::wasi::http::types::ResponseOutparam) {
          $crate::wasi_http::$bridge_fn::<$handler>(request, response_out);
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
  ($mod_name:ident, $guest_ty:ident, $bridge_fn:ident, $handler:ty, $err:literal) => {
    #[cfg(target_arch = "wasm32")]
    compile_error!($err);
  };
}
/// Exports an [`HttpHandler`] implementation for `wasi:http/incoming-handler@0.2.0`.
#[macro_export]
macro_rules! export_http_handler {
  ($handler:ty) => {
    $crate::__export_wasi_http_guest!(
      __cordis_wasi_http_export, __CordisWasiHttpGuest, __handle_wasi_incoming, $handler, "`export_http_handler!` requires enabling the `wasi-http` feature on `cordis-package-sdk`"
    );
  };
}
/// Exports a [`StreamingHttpHandler`] implementation for `wasi:http/incoming-handler@0.2.0`.
#[macro_export]
macro_rules! export_streaming_http_handler {
  ($handler:ty) => {
    $crate::__export_wasi_http_guest!(
      __cordis_wasi_http_streaming_export, __CordisWasiHttpStreamingGuest, __handle_wasi_streaming_incoming, $handler,
      "`export_streaming_http_handler!` requires enabling the `wasi-http` feature on `cordis-package-sdk`"
    );
  };
}
/// Declares and exports a function-based WASI HTTP (`wasi:http/incoming-handler@0.2.0`) handler.
#[macro_export]
macro_rules! http_handler {
  ($handler:expr $(,)?) => {
    $crate::http_handler!(__CordisFnHttpHandler, max_body: $crate::wasi_http::DEFAULT_MAX_HTTP_BODY_BYTES, $handler);
  };
  ($name:ident, $handler:expr $(,)?) => {
    $crate::http_handler!($name, max_body: $crate::wasi_http::DEFAULT_MAX_HTTP_BODY_BYTES, $handler);
  };
  ($name:ident, max_body: $max_body:expr, $handler:expr $(,)?) => {
    struct $name;
    impl $crate::wasi_http::HttpHandler for $name {
      type Response = $crate::wasi_http::Response;
      fn handle(request: $crate::wasi_http::Request) -> $crate::wasi_http::Response {
        let f = $handler;
        $crate::wasi_http::IntoResponse::into_response(f(request))
      }
      fn max_request_body_bytes() -> usize {
        $max_body
      }
    }
    $crate::export_http_handler!($name);
  };
}
/// Declares and exports a function-based streaming WASI HTTP (`wasi:http/incoming-handler@0.2.0`) handler.
#[macro_export]
macro_rules! streaming_http_handler {
  ($handler:expr $(,)?) => {
    $crate::streaming_http_handler!(__CordisFnStreamingHttpHandler, $handler);
  };
  ($name:ident, $handler:expr $(,)?) => {
    struct $name;
    impl $crate::wasi_http::StreamingHttpHandler for $name {
      fn handle(request: $crate::wasi_http::StreamingRequest, response: $crate::wasi_http::ResponseWriter) -> Result<(), $crate::wasi_http::HttpError> {
        let f = $handler;
        f(request, response)
      }
    }
    $crate::export_streaming_http_handler!($name);
  };
}

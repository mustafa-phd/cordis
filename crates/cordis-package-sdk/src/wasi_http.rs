//! Ergonomic WASI HTTP (`wasi:http@0.2.0`) guest request/response wrappers, streaming bodies, traits, and macros.
pub use crate::wasi_router::{RouteHandler, RouteMiddleware, RouteNext, RouteParams, Router, StreamingRouteHandler, StreamingRouteMiddleware, StreamingRouteNext, StreamingRouter};
use alloc::{
  format,
  rc::Rc,
  string::{String, ToString},
  vec::Vec,
};
use cordis_package_wasm::wire::codec::{GuestError, decode, encode};
pub use cordis_package_wasm::wire::services::http::HttpHeaders;
use cordis_package_wasm::wire::services::http::{HttpHeaderValues, HttpHeadersIter, is_forbidden_http_header, is_forbidden_http_trailer};
use cordis_package_wasm::wire::services::server::POSTCARD_CONTENT_TYPE;
use core::{cell::RefCell, fmt, str::Utf8Error};
use serde::{Serialize, de::DeserializeOwned};

pub const DEFAULT_MAX_HTTP_BODY_BYTES: usize = 4 * 1024 * 1024;
pub const TEXT_CONTENT_TYPE: &str = "text/plain; charset=utf-8";
pub const HTML_CONTENT_TYPE: &str = "text/html; charset=utf-8";
pub const JSON_CONTENT_TYPE: &str = "application/json";
pub const BYTES_CONTENT_TYPE: &str = "application/octet-stream";
#[cfg(not(all(target_arch = "wasm32", feature = "wasi-http")))]
const UNSUPPORTED_OUTGOING: &str = "wasi:http/outgoing-handler@0.2.0 requires wasm32 with the `wasi-http` feature";

#[cfg(all(target_arch = "wasm32", feature = "wasi-http"))]
#[doc(hidden)]
#[allow(unsafe_code)]
pub mod wit {
  wit_bindgen::generate!({ path: "../cordis-package-wasm/wit/wasi-http", world: "proxy", generate_all, pub_export_macro: true, export_macro_name: "export_wasi_http_proxy" });
}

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
  #[inline]
  fn from(value: &str) -> Self {
    Self::parse(value)
  }
}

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
macro_rules! impl_display_as_str {
  ($($ty:ty),+) => { $(impl fmt::Display for $ty { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(self.as_str()) } })+ };
}
impl_display_as_str!(Method, Scheme);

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
      Self::InvalidHeader(m) => write!(f, "invalid HTTP header: {m}"),
      Self::InvalidStatus(c) => write!(f, "invalid HTTP status code: {c}"),
      Self::BodyTooLarge { size, limit } => write!(f, "HTTP body size {size} bytes exceeds limit of {limit} bytes"),
      Self::RequestBodyTooLarge { size, limit } => write!(f, "HTTP request body size {size} bytes exceeds limit of {limit} bytes"),
      Self::PayloadTooLarge => f.write_str("HTTP request body exceeds maximum allowed size"),
      Self::Codec(e) => write!(f, "HTTP codec error: {e}"),
      Self::Utf8(m) => write!(f, "invalid UTF-8 in HTTP body: {m}"),
      Self::Transport(m) => write!(f, "HTTP transport error: {m}"),
      Self::Unsupported(m) => f.write_str(m),
      Self::Other(m) => f.write_str(m),
    }
  }
}
impl core::error::Error for HttpError {}
macro_rules! impl_from {
  ($dst:ty; $($ty:ty => |$e:ident| $body:expr;)*) => { $(impl From<$ty> for $dst { fn from($e: $ty) -> Self { $body } })* };
}
impl_from! { HttpError;
  GuestError => |e| Self::Codec(e);
  Utf8Error => |e| Self::Utf8(e.to_string());
  String => |e| Self::Other(e);
  &str => |e| Self::Other(String::from(e));
}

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
  ($($fn:ident => $field:ident;)*) => {
    impl RequestOptions {
      $(
        pub const fn $fn(mut self, ms: u64) -> Self {
          self.$field = Some(ms.saturating_mul(1_000_000));
          self
        }
      )*
    }
  };
}
impl_timeout_ms! {
  connect_timeout_ms => connect_timeout_ns;
  first_byte_timeout_ms => first_byte_timeout_ns;
  between_bytes_timeout_ms => between_bytes_timeout_ns;
}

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

    pub fn headers_iter(&self) -> HttpHeadersIter<'_> {
      self.headers.iter()
    }

    pub fn header_value(&self, name: &str) -> Option<&str> {
      self.headers.get(name)
    }

    pub fn validate_headers(&self) -> Result<(), &'static str> {
      self.headers.validate()
    }

    pub fn headers<I: IntoIterator<Item = (K, V)>, K: Into<String>, V: Into<String>>(mut self, headers: I) -> Self {
      for (k, v) in headers {
        self.headers.append(k, v);
      }
      self
    }

    pub fn header_values<'a>(&'a self, name: &'a str) -> HttpHeaderValues<'a> {
      self.headers.values(name)
    }
  };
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request<B = Vec<u8>> {
  pub method: Method,
  pub path_with_query: String,
  pub scheme: Option<Scheme>,
  pub authority: Option<String>,
  pub headers: HttpHeaders,
  pub body: B,
}
pub type StreamingRequest = Request<IncomingBodyStream>;

#[inline]
fn parse_request_target(input: String) -> (Option<Scheme>, Option<String>, String) {
  if !input.as_bytes().first().is_some_and(u8::is_ascii_alphabetic) {
    return (None, None, input);
  }
  parse_request_target_slow(input)
}
#[cold]
fn parse_request_target_slow(input: String) -> (Option<Scheme>, Option<String>, String) {
  let Some((scheme_str, rest)) = input.split_once("://") else { return (None, None, input) };
  if !scheme_str.as_bytes()[1..].iter().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')) {
    return (None, None, input);
  }
  let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
  if auth_end == 0 {
    return (None, None, input);
  }
  let scheme = if scheme_str.eq_ignore_ascii_case("http") {
    Scheme::Http
  } else if scheme_str.eq_ignore_ascii_case("https") {
    Scheme::Https
  } else {
    Scheme::Other(scheme_str.to_ascii_lowercase())
  };
  let authority = String::from(&rest[..auth_end]);
  let rem = rest[auth_end..].split_once('#').map_or(&rest[auth_end..], |(b, _)| b);
  let path_with_query = if rem.is_empty() {
    String::from("/")
  } else if rem.starts_with('?') {
    format!("/{rem}")
  } else {
    String::from(rem)
  };
  (Some(scheme), Some(authority), path_with_query)
}

impl<B> Request<B> {
  #[inline]
  pub fn with_body(method: Method, path_with_query: impl Into<String>, body: B) -> Self {
    let (scheme, authority, path_with_query) = parse_request_target(path_with_query.into());
    Self { method, path_with_query, scheme, authority, headers: HttpHeaders::new(), body }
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
      let seg_len = rem.iter().position(|&b| b == b'&').unwrap_or(rem.len());
      if seg_len > 0 && seg_len >= nlen && (nlen == 0 || rem[0] == nb[0]) && &rem[..nlen] == nb {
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

  pub fn body_postcard<T: Serialize + ?Sized>(self, value: &T) -> Result<Self, HttpError> {
    Ok(self.body_with_ct(POSTCARD_CONTENT_TYPE, encode(value)?))
  }
  impl_method_constructors!(get => Get, head => Head, post => Post, put => Put, patch => Patch, delete => Delete, options => Options);
  impl_http_body_methods!(text, postcard);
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

  impl_http_header_methods!();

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
}
macro_rules! impl_status_responses {
  ($($fn:ident => $code:literal),+ $(,)?) => { $(pub fn $fn(message: impl Into<String>) -> Self { Self::text(message).status($code) })+ };
}
macro_rules! impl_response_ct {
  (str $($sfn:ident => $sct:ident),+; bytes $($bfn:ident => $bct:ident),+) => {
    impl Response {
      $(pub fn $sfn(body: impl Into<String>) -> Self { Self::new(200, body.into().into_bytes()).header("content-type", $sct) })+
      $(pub fn $bfn(body: impl Into<Vec<u8>>) -> Self { Self::new(200, body).header("content-type", $bct) })+
    }
  };
}
impl Response {
  pub fn new(status: u16, body: impl Into<Vec<u8>>) -> Self {
    Self { status, headers: HttpHeaders::new(), body: body.into(), trailers: None }
  }

  pub fn with_trailers(mut self, trailers: impl Into<HttpHeaders>) -> Self {
    let trailers = trailers.into();
    self.trailers = (!trailers.is_empty()).then_some(trailers);
    self
  }

  pub fn trailers(&self) -> Option<&HttpHeaders> {
    self.trailers.as_ref()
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

  pub fn redirect(status: u16, location: impl Into<String>) -> Self {
    Self::new(status, Vec::new()).header("location", location)
  }

  pub fn postcard<T: Serialize + ?Sized>(status: u16, value: &T) -> Result<Self, HttpError> {
    Ok(Self::new(status, encode(value)?).header("content-type", POSTCARD_CONTENT_TYPE))
  }

  pub fn ok_postcard<T: Serialize + ?Sized>(value: &T) -> Result<Self, HttpError> {
    Self::postcard(200, value)
  }
  impl_status_responses!(bad_request => 400, unauthorized => 401, forbidden => 403, not_found => 404, method_not_allowed => 405, payload_too_large => 413, internal_error => 500, bad_gateway => 502);
  impl_http_body_methods!(body_text, body_postcard);
}
impl_response_ct!(str text => TEXT_CONTENT_TYPE, html => HTML_CONTENT_TYPE, json => JSON_CONTENT_TYPE; bytes json_bytes => JSON_CONTENT_TYPE, bytes => BYTES_CONTENT_TYPE);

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
  ($($ty:ty => |$v:ident| $body:expr;)*) => {
    $(
      impl IntoResponse for $ty {
        #[inline]
        fn into_response(self) -> Response {
          let $v = self;
          $body
        }
      }
    )*
  };
}
impl_into_response! {
  Response => |r| r;
  HttpError => |e| e.to_response();
  String => |s| Response::text(s);
  &'static str => |s| Response::text(s);
  Vec<u8> => |b| Response::bytes(b);
  &'static [u8] => |b| Response::bytes(b);
  () => |_u| Response::no_content();
}
impl IntoErrorResponse for HttpError {
  fn into_error_response(self) -> Response {
    self.to_response()
  }
}
macro_rules! impl_into_error_via_http_error {
  ($($ty:ty),+ $(,)?) => {
    $(impl IntoErrorResponse for $ty {
      fn into_error_response(self) -> Response {
        HttpError::from(self).to_response()
      }
    })+
  };
}
impl_into_error_via_http_error!(GuestError, Utf8Error, String, &str);

impl<R: IntoResponse> IntoResponse for (u16, R) {
  fn into_response(self) -> Response {
    self.1.into_response().status(self.0)
  }
}
impl<T: IntoResponse, E: IntoErrorResponse> IntoResponse for Result<T, E> {
  fn into_response(self) -> Response {
    match self {
      Ok(ok) => ok.into_response(),
      Err(err) => err.into_error_response(),
    }
  }
}

pub trait HttpHandler {
  type Response: IntoResponse;
  fn handle(request: Request) -> Self::Response;
  fn max_request_body_bytes() -> usize {
    DEFAULT_MAX_HTTP_BODY_BYTES
  }
}

pub fn dispatch_handler<H: HttpHandler>(request: Request) -> Response {
  let limit = H::max_request_body_bytes();
  if request.body.len() > limit {
    return HttpError::RequestBodyTooLarge { size: request.body.len(), limit }.to_response();
  }
  H::handle(request).into_response()
}

// --- Streaming HTTP request & response bodies ---
#[derive(Clone, Copy, PartialEq, Eq)]
enum IncomingBodyKind {
  Request,
  Response,
}
pub struct IncomingBodyStream {
  inner: imp::IncomingBodyInner,
  kind: IncomingBodyKind,
}
impl IncomingBodyStream {
  #[cfg(not(all(target_arch = "wasm32", feature = "wasi-http")))]
  pub fn from_request_bytes(data: impl Into<Vec<u8>>) -> Self {
    Self { inner: imp::IncomingBodyInner::from_bytes(data.into()), kind: IncomingBodyKind::Request }
  }

  #[cfg(not(all(target_arch = "wasm32", feature = "wasi-http")))]
  pub fn from_response_bytes(data: impl Into<Vec<u8>>) -> Self {
    Self { inner: imp::IncomingBodyInner::from_bytes(data.into()), kind: IncomingBodyKind::Response }
  }

  #[cfg(not(all(target_arch = "wasm32", feature = "wasi-http")))]
  pub fn with_trailers(mut self, trailers: impl Into<HttpHeaders>) -> Self {
    self.inner.set_trailers(trailers.into());
    self
  }

  pub fn next_chunk(&mut self, max_bytes: usize) -> Result<Option<Vec<u8>>, HttpError> {
    self.inner.next_chunk(max_bytes.max(1))
  }

  pub fn trailers(&mut self) -> Result<Option<HttpHeaders>, HttpError> {
    self.inner.trailers()
  }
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

fn validate_outgoing_headers(headers: &HttpHeaders) -> Result<(), HttpError> {
  headers.validate().map_err(|msg| HttpError::InvalidHeader(String::from(msg)))?;
  if let Some((name, _)) = headers.iter().find(|(k, _)| is_forbidden_http_header(k)) {
    return Err(HttpError::InvalidHeader(format!("forbidden HTTP header `{name}`")));
  }
  Ok(())
}

fn validate_outgoing_trailers(trailers: &HttpHeaders) -> Result<(), HttpError> {
  validate_outgoing_headers(trailers)?;
  if let Some((name, _)) = trailers.iter().find(|(k, _)| is_forbidden_http_trailer(k)) {
    return Err(HttpError::InvalidHeader(format!("forbidden HTTP trailer `{name}`")));
  }
  Ok(())
}

pub struct OutgoingBodyWriter {
  inner: imp::OutgoingBodyInner,
  suppress_body: bool,
}
impl OutgoingBodyWriter {
  pub fn write_chunk(&mut self, chunk: &[u8]) -> Result<(), HttpError> {
    if chunk.is_empty() || self.suppress_body {
      return Ok(());
    }
    self.inner.write_chunk(chunk)
  }

  pub fn write_str(&mut self, text: &str) -> Result<(), HttpError> {
    self.write_chunk(text.as_bytes())
  }

  pub fn finish(mut self) -> Result<(), HttpError> {
    self.inner.finish()
  }

  pub fn finish_with_trailers(mut self, trailers: impl Into<HttpHeaders>) -> Result<(), HttpError> {
    let trailers = trailers.into();
    validate_outgoing_trailers(&trailers)?;
    let trailers = (!self.suppress_body && !trailers.is_empty()).then_some(trailers);
    self.inner.finish_with_trailers(trailers)
  }
}

pub struct ResponseWriter {
  inner: imp::ResponseWriterInner,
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
    if !(100..=599).contains(&status) {
      return Err(HttpError::InvalidStatus(status));
    }
    validate_outgoing_headers(&headers)?;
    self.inner.start(status, headers, self.suppress_body)
  }
  pub fn send(self, response: Response) -> Result<(), HttpError> {
    let trailers = response.trailers.filter(|t| !t.is_empty());
    if let Some(trailers) = trailers.as_ref() {
      validate_outgoing_trailers(trailers)?;
    }
    let suppress = self.suppress_body;
    let encoded_trailers = imp::encode_trailers(trailers, suppress)?;
    let mut writer = self.start(response.status, response.headers)?;
    if !suppress {
      writer.write_chunk(&response.body)?;
    }
    writer.inner.finish_with_encoded_trailers(encoded_trailers)
  }
}

#[cfg(not(all(target_arch = "wasm32", feature = "wasi-http")))]
pub(crate) fn into_in_memory_streaming(r: Request) -> (StreamingRequest, ResponseWriter, Rc<RefCell<Option<Response>>>) {
  let req =
    StreamingRequest { method: r.method, path_with_query: r.path_with_query, scheme: r.scheme, authority: r.authority, headers: r.headers, body: IncomingBodyStream::from_request_bytes(r.body) };
  let slot = Rc::new(RefCell::new(None));
  (req, ResponseWriter { inner: imp::ResponseWriterInner { slot: Some(Rc::clone(&slot)) }, suppress_body: false }, slot)
}

#[cfg(not(all(target_arch = "wasm32", feature = "wasi-http")))]
pub fn dispatch_streaming_handler<H: StreamingHttpHandler>(request: Request) -> Result<Response, HttpError> {
  let (req, writer, slot) = into_in_memory_streaming(request);
  H::handle(req, writer)?;
  slot.borrow_mut().take().ok_or_else(|| HttpError::Transport(String::from("streaming HTTP handler returned without starting a response")))
}

pub trait StreamingHttpHandler {
  fn handle(request: StreamingRequest, response: ResponseWriter) -> Result<(), HttpError>;
}
impl StreamingResponse {
  pub fn next_chunk(&mut self, max_bytes: usize) -> Result<Option<Vec<u8>>, HttpError> {
    self.body.next_chunk(max_bytes)
  }

  pub fn read_body_to_end(&mut self, max_bytes: usize) -> Result<Vec<u8>, HttpError> {
    self.body.read_to_end(max_bytes)
  }

  pub fn trailers(&mut self) -> Result<Option<HttpHeaders>, HttpError> {
    self.body.trailers()
  }
}

pub struct PendingOutgoingResponse {
  inner: imp::PendingOutgoingResponseInner,
}
impl PendingOutgoingResponse {
  pub fn is_ready(&self) -> Result<bool, HttpError> {
    self.inner.is_ready()
  }

  pub fn try_take(&mut self) -> Result<Option<StreamingResponse>, HttpError> {
    self.inner.try_take()
  }

  pub fn wait(self) -> Result<StreamingResponse, HttpError> {
    self.inner.wait()
  }
}

fn validate_req(request: &Request) -> Result<(), HttpError> {
  request.validate_headers().map_err(|msg| HttpError::InvalidHeader(String::from(msg)))
}

pub fn poll_ready(pending: &[PendingOutgoingResponse]) -> Result<Vec<usize>, HttpError> {
  if pending.is_empty() {
    return Ok(Vec::new());
  }
  imp::poll_ready_responses(pending)
}

pub fn wait_any(pending: &mut Vec<PendingOutgoingResponse>) -> Result<Option<(usize, OutgoingResponseResult)>, HttpError> {
  if pending.is_empty() {
    return Ok(None);
  }
  let ready = poll_ready(pending)?;
  let Some(&idx) = ready.first() else {
    return Err(HttpError::Transport(String::from("wasi:io/poll returned no ready responses")));
  };
  Ok(Some((idx, pending.remove(idx).wait())))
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
pub type OutgoingResponseResult = Result<StreamingResponse, HttpError>;
pub fn wait_all(mut pending: Vec<PendingOutgoingResponse>) -> Vec<OutgoingResponseResult> {
  let total = pending.len();
  if total == 0 {
    return Vec::new();
  }
  let (mut indices, mut results): (Vec<usize>, Vec<Option<OutgoingResponseResult>>) = ((0..total).collect(), (0..total).map(|_| None).collect());
  while !pending.is_empty() {
    match poll_ready(&pending) {
      Ok(mut ready) if !ready.is_empty() => {
        ready.sort_unstable_by(|a, b| b.cmp(a));
        ready.dedup();
        for idx in ready {
          if idx < pending.len() {
            results[indices.remove(idx)] = Some(pending.remove(idx).wait());
          }
        }
      }
      Ok(_) => {
        for orig in indices.drain(..) {
          results[orig] = Some(Err(HttpError::Transport(String::from("wasi:io/poll returned no ready responses"))));
        }
        break;
      }
      Err(err) => {
        for orig in indices.drain(..) {
          results[orig] = Some(Err(err.clone()));
        }
        break;
      }
    }
  }
  results.into_iter().map(|o| o.unwrap_or_else(|| Err(HttpError::Transport(String::from("pending outgoing HTTP response missing result"))))).collect()
}

#[cfg(all(target_arch = "wasm32", feature = "wasi-http"))]
mod imp {
  use super::*;
  use crate::wasi_http::wit::wasi::http::{outgoing_handler, types};
  use crate::wasi_http::wit::wasi::io::{
    poll,
    streams::{InputStream, OutputStream, StreamError},
  };
  const WASI_BLOCKING_WRITE_MAX_BYTES: usize = 4096;
  const WASI_CHUNK_BYTES: usize = 65_536;
  macro_rules! wit_enum_conv {
    ($from_fn:ident, $to_fn:ident, $wit_ty:path, $sdk_ty:path; $($u:ident),+; other $o:ident) => {
      fn $from_fn(v: $wit_ty) -> $sdk_ty { use {$sdk_ty as S, $wit_ty as W}; match v { $(W::$u => S::$u,)+ W::$o(s) => S::$o(s) } }
      fn $to_fn(v: &$sdk_ty) -> $wit_ty { use {$sdk_ty as S, $wit_ty as W}; match v { $(S::$u => W::$u,)+ S::$o(s) => W::$o(s.clone()) } }
    };
  }
  wit_enum_conv!(from_wit_method, to_wit_method, types::Method, Method; Get, Head, Post, Put, Delete, Connect, Options, Trace, Patch; other Other);
  wit_enum_conv!(from_wit_scheme, to_wit_scheme, types::Scheme, Scheme; Http, Https; other Other);
  fn transport(msg: &str) -> HttpError {
    HttpError::Transport(String::from(msg))
  }

  fn wit_ok<T>(r: Result<T, ()>, msg: &str) -> Result<T, HttpError> {
    r.map_err(|()| transport(msg))
  }

  fn incoming_meta(r: &types::IncomingRequest) -> (Method, String, Option<Scheme>, Option<String>, HttpHeaders) {
    (from_wit_method(r.method()), r.path_with_query().unwrap_or_else(|| String::from("/")), r.scheme().map(from_wit_scheme), r.authority(), decode_headers(&r.headers()))
  }

  fn map_io_error(err: &crate::wasi_http::wit::wasi::io::error::Error) -> HttpError {
    types::http_error_code(err).map_or_else(|| transport("HTTP stream operation failed"), |c| map_error_code(&c))
  }

  fn decode_headers(fields: &types::Fields) -> HttpHeaders {
    HttpHeaders::from_pairs(fields.entries().into_iter().map(|(k, v)| (k, String::from_utf8_lossy(&v).into_owned())))
  }

  fn encode_headers(headers: &HttpHeaders) -> Result<types::Fields, HttpError> {
    let entries: Vec<(String, Vec<u8>)> = headers.iter().map(|(k, v)| (String::from(k), v.as_bytes().to_vec())).collect();
    types::Fields::from_list(&entries).map_err(|e| HttpError::InvalidHeader(format!("{e:?}")))
  }
  fn map_error_code(code: &types::ErrorCode) -> HttpError {
    use types::ErrorCode as E;
    match code {
      E::HttpRequestBodySize(Some(l)) => {
        let m = usize::try_from(*l).unwrap_or(usize::MAX);
        HttpError::RequestBodyTooLarge { size: m.saturating_add(1), limit: m }
      }
      E::HttpRequestBodySize(None) => HttpError::PayloadTooLarge,
      E::HttpResponseBodySize(Some(l)) => {
        let m = usize::try_from(*l).unwrap_or(usize::MAX);
        HttpError::BodyTooLarge { size: m.saturating_add(1), limit: m }
      }
      E::HttpResponseBodySize(None) => HttpError::BodyTooLarge { size: 0, limit: 0 },
      E::ConnectionReadTimeout | E::HttpResponseTimeout | E::ConnectionTimeout => transport("HTTP stream timed out"),
      E::HttpProtocolError => transport("HTTP stream protocol error"),
      E::HttpResponseIncomplete => transport("HTTP stream incomplete"),
      E::ConnectionTerminated | E::ConnectionRefused => transport("HTTP connection error"),
      other => HttpError::Transport(format!("{other:?}")),
    }
  }
  pub(super) struct IncomingBodyInner {
    body: Option<types::IncomingBody>,
    stream: Option<InputStream>,
    future_trailers: Option<types::FutureTrailers>,
    trailers: Option<Result<Option<HttpHeaders>, HttpError>>,
  }
  impl IncomingBodyInner {
    fn new(body: types::IncomingBody, stream: InputStream) -> Self {
      Self { body: Some(body), stream: Some(stream), future_trailers: None, trailers: None }
    }

    pub(super) fn next_chunk(&mut self, max_bytes: usize) -> Result<Option<Vec<u8>>, HttpError> {
      let Some(st) = self.stream.as_ref() else { return Ok(None) };
      let to_read = max_bytes.min(WASI_CHUNK_BYTES) as u64;
      loop {
        match st.blocking_read(to_read) {
          Ok(c) if c.is_empty() => continue,
          Ok(c) => return Ok(Some(c)),
          Err(StreamError::Closed) => {
            let _ = self.stream.take();
            if let Some(b) = self.body.take() {
              self.future_trailers = Some(types::IncomingBody::finish(b));
            }
            return Ok(None);
          }
          Err(StreamError::LastOperationFailed(err)) => return Err(map_io_error(&err)),
        }
      }
    }

    pub(super) fn trailers(&mut self) -> Result<Option<HttpHeaders>, HttpError> {
      if self.stream.is_some() || self.body.is_some() {
        return Err(transport("cannot read HTTP trailers before body stream reaches EOF"));
      }
      if let Some(cached) = &self.trailers {
        return cached.clone();
      }
      if let Some(fut) = self.future_trailers.as_ref() {
        let pollable = fut.subscribe();
        pollable.block();
        drop(pollable);
        let outcome = match fut.get() {
          None => return Err(transport("incoming HTTP trailers not ready after block")),
          Some(Err(())) => Err(transport("incoming HTTP trailers already consumed")),
          Some(Ok(Err(err))) => Err(map_error_code(&err)),
          Some(Ok(Ok(None))) => Ok(None),
          Some(Ok(Ok(Some(fields)))) => {
            let decoded = decode_headers(&fields);
            Ok((!decoded.is_empty()).then_some(decoded))
          }
        };
        let _ = self.future_trailers.take();
        self.trailers = Some(outcome.clone());
        return outcome;
      }
      Ok(None)
    }
  }
  impl Drop for IncomingBodyInner {
    fn drop(&mut self) {
      let _ = self.stream.take();
      let _ = self.future_trailers.take();
      if let Some(b) = self.body.take() {
        let _ = types::IncomingBody::finish(b);
      }
    }
  }
  fn map_write_err(err: StreamError) -> HttpError {
    match err {
      StreamError::Closed => transport("outgoing HTTP body stream closed unexpectedly"),
      StreamError::LastOperationFailed(e) => map_io_error(&e),
    }
  }
  fn write_stream_chunk(stream: Option<&OutputStream>, payload: &[u8]) -> Result<(), HttpError> {
    let Some(st) = stream else { return Err(transport("outgoing HTTP body stream already finished")) };
    if payload.is_empty() {
      return Ok(());
    }
    if payload.len() <= WASI_BLOCKING_WRITE_MAX_BYTES {
      return st.blocking_write_and_flush(payload).map_err(map_write_err);
    }
    let mut rem = payload;
    while !rem.is_empty() {
      let avail = st.check_write().map_err(map_write_err)?;
      if avail == 0 {
        let p = st.subscribe();
        p.block();
        drop(p);
        continue;
      }
      let n = usize::try_from(avail).unwrap_or(usize::MAX).min(WASI_CHUNK_BYTES).min(rem.len());
      st.write(&rem[..n]).map_err(map_write_err)?;
      rem = &rem[n..];
    }
    st.blocking_flush().map_err(map_write_err)
  }
  pub(super) type EncodedTrailers = Option<types::Fields>;
  pub(super) fn encode_trailers(trailers: Option<HttpHeaders>, suppress_body: bool) -> Result<EncodedTrailers, HttpError> {
    if suppress_body {
      return Ok(None);
    }
    encode_outgoing_trailers(trailers.as_ref())
  }
  pub(super) struct OutgoingBodyInner {
    body: Option<types::OutgoingBody>,
    stream: Option<OutputStream>,
  }
  impl OutgoingBodyInner {
    pub(super) fn write_chunk(&mut self, chunk: &[u8]) -> Result<(), HttpError> {
      write_stream_chunk(self.stream.as_ref(), chunk)
    }

    pub(super) fn finish(&mut self) -> Result<(), HttpError> {
      self.finish_with_encoded_trailers(None)
    }

    pub(super) fn finish_with_trailers(&mut self, trailers: Option<HttpHeaders>) -> Result<(), HttpError> {
      let encoded = trailers.as_ref().map(encode_headers).transpose()?;
      self.finish_with_encoded_trailers(encoded)
    }

    pub(super) fn finish_with_encoded_trailers(&mut self, encoded: EncodedTrailers) -> Result<(), HttpError> {
      let _ = self.stream.take();
      if let Some(b) = self.body.take() {
        types::OutgoingBody::finish(b, encoded).map_err(|e| map_error_code(&e))?;
      }
      Ok(())
    }
  }
  impl Drop for OutgoingBodyInner {
    fn drop(&mut self) {
      let _ = self.stream.take();
      let _ = self.body.take();
    }
  }
  pub(super) struct ResponseWriterInner {
    outparam: Rc<RefCell<Option<types::ResponseOutparam>>>,
    send_fallback_on_drop: bool,
  }
  impl ResponseWriterInner {
    pub(super) fn start(self, status: u16, headers: HttpHeaders, suppress_body: bool) -> Result<OutgoingBodyWriter, HttpError> {
      if self.outparam.borrow().is_none() {
        return Err(transport("response-outparam already consumed"));
      }
      let out_resp = types::OutgoingResponse::new(encode_headers(&headers)?);
      out_resp.set_status_code(status).map_err(|()| HttpError::InvalidStatus(status))?;
      let body = wit_ok(out_resp.body(), "failed to acquire outgoing HTTP response body")?;
      let stream = wit_ok(body.write(), "failed to open outgoing HTTP response stream")?;
      let response_out = self.outparam.borrow_mut().take().ok_or_else(|| transport("response-outparam already consumed"))?;
      types::ResponseOutparam::set(response_out, Ok(out_resp));
      Ok(OutgoingBodyWriter { inner: OutgoingBodyInner { body: Some(body), stream: Some(stream) }, suppress_body })
    }
  }
  impl Drop for ResponseWriterInner {
    fn drop(&mut self) {
      if self.send_fallback_on_drop
        && let Some(out) = self.outparam.borrow_mut().take()
      {
        write_response_out(out, Response::internal_error("streaming HTTP response writer dropped without starting a response"), false);
      }
    }
  }
  fn encode_outgoing_trailers(trailers: Option<&HttpHeaders>) -> Result<Option<types::Fields>, HttpError> {
    let Some(trailers) = trailers.filter(|t| !t.is_empty()) else {
      return Ok(None);
    };
    validate_outgoing_trailers(trailers)?;
    encode_headers(trailers).map(Some)
  }
  fn write_outgoing_body(body: types::OutgoingBody, payload: &[u8], trailers: Option<types::Fields>) -> Result<(), HttpError> {
    if !payload.is_empty() {
      let stream = wit_ok(body.write(), "failed to open outgoing HTTP body stream")?;
      write_stream_chunk(Some(&stream), payload)?;
      drop(stream);
    }
    types::OutgoingBody::finish(body, trailers).map_err(|e| map_error_code(&e))
  }
  fn write_response_out(response_out: types::ResponseOutparam, mut resp: Response, suppress_body: bool) {
    if suppress_body {
      resp.body.clear();
      resp.trailers = None;
    }
    let (fields, status, mut payload, trailers) = match (encode_headers(&resp.headers), encode_outgoing_trailers(resp.trailers.as_ref())) {
      (Ok(f), Ok(t)) => (f, resp.status, resp.body, t),
      (Err(err), _) | (_, Err(err)) => {
        let fb = Response::internal_error(err.to_string());
        (encode_headers(&fb.headers).unwrap_or_else(|_| types::Fields::new()), 500, fb.body, None)
      }
    };
    if suppress_body {
      payload.clear();
    }
    let out_resp = types::OutgoingResponse::new(fields);
    if out_resp.set_status_code(status).is_err() {
      let _ = out_resp.set_status_code(500);
    }
    let body = out_resp.body().ok();
    types::ResponseOutparam::set(response_out, Ok(out_resp));
    if let Some(body) = body {
      let _ = write_outgoing_body(body, &payload, trailers);
    }
  }
  fn open_incoming_body(request: types::IncomingRequest) -> Result<IncomingBodyStream, &'static str> {
    let b = request.consume().map_err(|()| "failed to consume incoming HTTP request body")?;
    let s = b.stream().map_err(|()| "failed to open incoming HTTP body stream")?;
    Ok(IncomingBodyStream { inner: IncomingBodyInner::new(b, s), kind: IncomingBodyKind::Request })
  }
  pub(super) fn handle_incoming<H: HttpHandler>(request: types::IncomingRequest, response_out: types::ResponseOutparam) {
    let (method, path_with_query, scheme, authority, headers) = incoming_meta(&request);
    let is_head = method == Method::Head;
    let body = match open_incoming_body(request) {
      Ok(mut stream) => match stream.read_to_end(H::max_request_body_bytes()) {
        Ok(bytes) => bytes,
        Err(err) => return write_response_out(response_out, err.to_response(), is_head),
      },
      Err(msg) => return write_response_out(response_out, Response::internal_error(msg), is_head),
    };
    write_response_out(response_out, H::handle(Request { method, path_with_query, scheme, authority, headers, body }).into_response(), is_head);
  }
  pub(super) fn handle_streaming_incoming<H: StreamingHttpHandler>(request: types::IncomingRequest, response_out: types::ResponseOutparam) {
    let (method, path_with_query, scheme, authority, headers) = incoming_meta(&request);
    let is_head = method == Method::Head;
    let body = match open_incoming_body(request) {
      Ok(b) => b,
      Err(msg) => return write_response_out(response_out, Response::internal_error(msg), is_head),
    };
    let slot = Rc::new(RefCell::new(Some(response_out)));
    let res = H::handle(
      StreamingRequest { method, path_with_query, scheme, authority, headers, body },
      ResponseWriter { inner: ResponseWriterInner { outparam: Rc::clone(&slot), send_fallback_on_drop: false }, suppress_body: false },
    );
    if let Some(out) = slot.borrow_mut().take() {
      write_response_out(out, res.err().map_or_else(|| Response::internal_error("streaming HTTP handler returned without starting a response"), |e| e.to_response()), is_head);
    }
  }
  fn build_outgoing_request(request: &Request, options: Option<&RequestOptions>) -> Result<(types::OutgoingRequest, Option<types::RequestOptions>), HttpError> {
    let out_req = types::OutgoingRequest::new(encode_headers(&request.headers)?);
    wit_ok(out_req.set_method(&to_wit_method(&request.method)), "invalid outgoing HTTP method")?;
    wit_ok(out_req.set_path_with_query(Some(&request.path_with_query)), "invalid outgoing HTTP path")?;
    if let Some(s) = &request.scheme {
      wit_ok(out_req.set_scheme(Some(&to_wit_scheme(s))), "invalid outgoing HTTP scheme")?;
    }
    if let Some(a) = &request.authority {
      wit_ok(out_req.set_authority(Some(a)), "invalid outgoing HTTP authority")?;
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
            wit_ok(setter(&o, Some(d)), msg)?;
          }
        }
        Ok(o)
      })
      .transpose()?;
    Ok((out_req, wit_opts))
  }
  fn finish_future(res: Result<Result<types::IncomingResponse, types::ErrorCode>, ()>) -> Result<StreamingResponse, HttpError> {
    let resp = match res {
      Ok(Ok(r)) => r,
      Ok(Err(e)) => return Err(map_error_code(&e)),
      Err(()) => return Err(transport("outgoing HTTP response already consumed")),
    };
    let (status, headers) = (resp.status(), decode_headers(&resp.headers()));
    let b = wit_ok(resp.consume(), "failed to consume incoming HTTP response body")?;
    let s = wit_ok(b.stream(), "failed to open incoming HTTP response body stream")?;
    Ok(StreamingResponse { status, headers, body: IncomingBodyStream { inner: IncomingBodyInner::new(b, s), kind: IncomingBodyKind::Response }, trailers: None })
  }
  pub(super) struct PendingOutgoingResponseInner(Option<types::FutureIncomingResponse>);
  impl PendingOutgoingResponseInner {
    pub(super) fn is_ready(&self) -> Result<bool, HttpError> {
      let Some(fut) = self.0.as_ref() else { return Ok(false) };
      let p = fut.subscribe();
      let ready = p.ready();
      drop(p);
      Ok(ready)
    }
    pub(super) fn try_take(&mut self) -> Result<Option<StreamingResponse>, HttpError> {
      let Some(fut) = self.0.as_ref() else { return Err(transport("pending outgoing HTTP response already awaited")) };
      let Some(res) = fut.get() else { return Ok(None) };
      let _ = self.0.take();
      finish_future(res).map(Some)
    }
    pub(super) fn wait(mut self) -> Result<StreamingResponse, HttpError> {
      let fut = self.0.take().ok_or_else(|| transport("pending outgoing HTTP response already awaited"))?;
      let p = fut.subscribe();
      p.block();
      drop(p);
      finish_future(fut.get().ok_or_else(|| transport("outgoing HTTP response not ready after block"))?)
    }
  }
  pub(super) fn poll_ready_responses(pending: &[PendingOutgoingResponse]) -> Result<Vec<usize>, HttpError> {
    let mut pollables = Vec::with_capacity(pending.len());
    for item in pending {
      pollables.push(item.inner.0.as_ref().ok_or_else(|| transport("pending outgoing HTTP response already awaited"))?.subscribe());
    }
    let ready = poll::poll(&pollables.iter().collect::<Vec<_>>());
    drop(pollables);
    Ok(ready.into_iter().map(|i| i as usize).filter(|&i| i < pending.len()).collect())
  }
  pub(super) fn start_outgoing_request(request: &Request, options: Option<&RequestOptions>) -> Result<PendingOutgoingResponse, HttpError> {
    let (out_req, wit_opts) = build_outgoing_request(request, options)?;
    let out_body = (!request.body.is_empty()).then(|| wit_ok(out_req.body(), "failed to acquire outgoing HTTP request body")).transpose()?;
    let future = outgoing_handler::handle(out_req, wit_opts).map_err(|e| map_error_code(&e))?;
    if let Some(body) = out_body {
      write_outgoing_body(body, &request.body, None)?;
    }
    Ok(PendingOutgoingResponse { inner: PendingOutgoingResponseInner(Some(future)) })
  }
  pub(super) fn send_outgoing_streaming(request: &Request, options: Option<&RequestOptions>) -> Result<StreamingResponse, HttpError> {
    start_outgoing_request(request, options)?.wait()
  }

  pub(super) fn send_outgoing(request: &Request, options: Option<&RequestOptions>, max_response_bytes: usize) -> Result<Response, HttpError> {
    let mut s = send_outgoing_streaming(request, options)?;
    let body = s.read_body_to_end(max_response_bytes)?;
    let trailers = s.trailers()?;
    Ok(Response { status: s.status, headers: s.headers, body, trailers })
  }
  pub(super) fn start_outgoing_streaming(request: &Request, options: Option<&RequestOptions>) -> Result<(OutgoingBodyWriter, PendingOutgoingResponse), HttpError> {
    let (out_req, wit_opts) = build_outgoing_request(request, options)?;
    let out_body = wit_ok(out_req.body(), "failed to acquire outgoing HTTP request body")?;
    let stream = wit_ok(out_body.write(), "failed to open outgoing HTTP request stream")?;
    let future = outgoing_handler::handle(out_req, wit_opts).map_err(|e| map_error_code(&e))?;
    Ok((
      OutgoingBodyWriter { inner: OutgoingBodyInner { body: Some(out_body), stream: Some(stream) }, suppress_body: false },
      PendingOutgoingResponse { inner: PendingOutgoingResponseInner(Some(future)) },
    ))
  }
}

#[cfg(not(all(target_arch = "wasm32", feature = "wasi-http")))]
mod imp {
  use super::*;
  const UNSUPPORTED_STREAM: &str = "wasi:http streaming bodies require wasm32 with the `wasi-http` feature";
  pub(super) struct IncomingBodyInner {
    data: Option<Vec<u8>>,
    offset: usize,
    eof: bool,
    trailers: Option<HttpHeaders>,
  }
  impl IncomingBodyInner {
    pub(super) fn from_bytes(data: Vec<u8>) -> Self {
      Self { data: Some(data), offset: 0, eof: false, trailers: None }
    }

    pub(super) fn set_trailers(&mut self, trailers: HttpHeaders) {
      self.trailers = (!trailers.is_empty()).then_some(trailers);
    }

    pub(super) fn next_chunk(&mut self, max_bytes: usize) -> Result<Option<Vec<u8>>, HttpError> {
      let Some(d) = self.data.as_ref() else {
        return Err(HttpError::Unsupported(UNSUPPORTED_STREAM));
      };
      if self.offset >= d.len() {
        self.eof = true;
        return Ok(None);
      }
      let n = (d.len() - self.offset).min(max_bytes);
      let c = d[self.offset..self.offset + n].to_vec();
      self.offset += n;
      Ok(Some(c))
    }

    pub(super) fn trailers(&mut self) -> Result<Option<HttpHeaders>, HttpError> {
      if self.data.is_none() {
        return Err(HttpError::Unsupported(UNSUPPORTED_STREAM));
      }
      if !self.eof {
        return Err(HttpError::Transport(String::from("cannot read HTTP trailers before body stream reaches EOF")));
      }
      Ok(self.trailers.clone())
    }
  }
  pub(super) type EncodedTrailers = Option<HttpHeaders>;
  pub(super) fn encode_trailers(trailers: Option<HttpHeaders>, suppress_body: bool) -> Result<EncodedTrailers, HttpError> {
    Ok((!suppress_body).then_some(trailers).flatten().filter(|t| !t.is_empty()))
  }
  pub(super) struct OutgoingBodyInner {
    slot: Option<Rc<RefCell<Option<Response>>>>,
  }
  impl OutgoingBodyInner {
    pub(super) fn write_chunk(&mut self, chunk: &[u8]) -> Result<(), HttpError> {
      let Some(s) = self.slot.as_ref() else {
        return Err(HttpError::Unsupported(UNSUPPORTED_STREAM));
      };
      if let Some(r) = s.borrow_mut().as_mut() {
        r.body.extend_from_slice(chunk);
        Ok(())
      } else {
        Err(HttpError::Transport(String::from("outgoing HTTP body stream already finished")))
      }
    }

    pub(super) fn finish(&mut self) -> Result<(), HttpError> {
      if self.slot.take().is_some() { Ok(()) } else { Err(HttpError::Unsupported(UNSUPPORTED_STREAM)) }
    }

    pub(super) fn finish_with_trailers(&mut self, trailers: Option<HttpHeaders>) -> Result<(), HttpError> {
      let Some(slot) = self.slot.take() else {
        return Err(HttpError::Unsupported(UNSUPPORTED_STREAM));
      };
      if let Some(resp) = slot.borrow_mut().as_mut() {
        resp.trailers = trailers.filter(|t| !t.is_empty());
      }
      Ok(())
    }

    pub(super) fn finish_with_encoded_trailers(&mut self, trailers: EncodedTrailers) -> Result<(), HttpError> {
      self.finish_with_trailers(trailers)
    }
  }
  pub(super) struct ResponseWriterInner {
    pub(super) slot: Option<Rc<RefCell<Option<Response>>>>,
  }
  impl ResponseWriterInner {
    pub(super) fn start(self, status: u16, headers: HttpHeaders, suppress_body: bool) -> Result<OutgoingBodyWriter, HttpError> {
      let Some(slot) = self.slot else {
        return Err(HttpError::Unsupported("wasi:http streaming responses require wasm32 with the `wasi-http` feature"));
      };
      *slot.borrow_mut() = Some(Response { status, headers, body: Vec::new(), trailers: None });
      Ok(OutgoingBodyWriter { inner: OutgoingBodyInner { slot: Some(slot) }, suppress_body })
    }
  }
  macro_rules! unsupported_http_stubs {
    ($($fn:ident($($sig:tt)*) -> $ret:ty;)*) => {
      $(pub(super) fn $fn($($sig)*) -> Result<$ret, HttpError> { Err(HttpError::Unsupported(UNSUPPORTED_OUTGOING)) })*
    };
  }
  pub(super) struct PendingOutgoingResponseInner;
  impl PendingOutgoingResponseInner {
    unsupported_http_stubs! {
      is_ready(&self) -> bool;
      try_take(&mut self) -> Option<StreamingResponse>;
      wait(self) -> StreamingResponse;
    }
  }
  unsupported_http_stubs! {
    send_outgoing(_r: &Request, _o: Option<&RequestOptions>, _m: usize) -> Response;
    send_outgoing_streaming(_r: &Request, _o: Option<&RequestOptions>) -> StreamingResponse;
    start_outgoing_request(_r: &Request, _o: Option<&RequestOptions>) -> PendingOutgoingResponse;
    start_outgoing_streaming(_r: &Request, _o: Option<&RequestOptions>) -> (OutgoingBodyWriter, PendingOutgoingResponse);
    poll_ready_responses(_p: &[PendingOutgoingResponse]) -> Vec<usize>;
  }
}

#[cfg(all(target_arch = "wasm32", feature = "wasi-http"))]
#[doc(hidden)]
pub fn __handle_wasi_incoming<H: HttpHandler>(request: wit::wasi::http::types::IncomingRequest, response_out: wit::wasi::http::types::ResponseOutparam) {
  imp::handle_incoming::<H>(request, response_out);
}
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
#[macro_export]
macro_rules! export_http_handler {
  ($handler:ty) => {
    $crate::__export_wasi_http_guest!(
      __cordis_wasi_http_export, __CordisWasiHttpGuest, __handle_wasi_incoming, $handler, "`export_http_handler!` requires enabling the `wasi-http` feature on `cordis-package-sdk`"
    );
  };
}
#[macro_export]
macro_rules! export_streaming_http_handler {
  ($handler:ty) => {
    $crate::__export_wasi_http_guest!(
      __cordis_wasi_http_streaming_export, __CordisWasiHttpStreamingGuest, __handle_wasi_streaming_incoming, $handler,
      "`export_streaming_http_handler!` requires enabling the `wasi-http` feature on `cordis-package-sdk`"
    );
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
      fn handle(request: $crate::wasi_http::StreamingRequest, response: $crate::wasi_http::ResponseWriter) -> Result<(), $crate::wasi_http::HttpError> {
        ($handler)(request, response)
      }
    }
    $crate::export_streaming_http_handler!($name);
  };
}

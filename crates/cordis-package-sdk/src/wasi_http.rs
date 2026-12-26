//! Ergonomic WASI HTTP (`wasi:http@0.2.0`) guest request/response wrappers, streaming bodies, traits, and macros.
//!
//! Core types (`Request`, `Response`, `StreamingRequest`, `ResponseWriter`, `IncomingBodyStream`,
//! `OutgoingBodyWriter`, `Method`, `Scheme`, `IntoResponse`, `HttpHandler`, `StreamingHttpHandler`,
//! `HttpError`) work in `#![no_std]` + `alloc` environments and on native hosts.
//! Enable the `wasi-http` feature on `wasm32` targets to bind `wasi:http/proxy@0.2.0`
//! via `wit-bindgen`.

use alloc::format;
#[cfg(all(target_arch = "wasm32", feature = "wasi-http"))]
use alloc::rc::Rc;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
#[cfg(all(target_arch = "wasm32", feature = "wasi-http"))]
use core::cell::RefCell;
use core::fmt;
use core::str::Utf8Error;

pub use crate::wasi_router::{RouteHandler, RouteParams, Router, StreamingRouteHandler, StreamingRouter};

use cordis_package_wasm::wire::codec::{GuestError, decode, encode};
pub use cordis_package_wasm::wire::services::http::HttpHeaders;
use cordis_package_wasm::wire::services::http::{HttpHeaderValues, HttpHeadersIter, is_forbidden_http_header};
use cordis_package_wasm::wire::services::server::POSTCARD_CONTENT_TYPE;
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

  /// Parses an HTTP method string into a [`Method`] variant.
  #[inline]
  pub fn parse(method: &str) -> Self {
    const M3: u32 = 0x00DF_DFDF;
    const M4: u32 = 0xDFDF_DFDF;
    const M5: u64 = 0x0000_00DF_DFDF_DFDF;
    const M6: u64 = 0x0000_DFDF_DFDF_DFDF;
    const M7: u64 = 0x00DF_DFDF_DFDF_DFDF;
    const GET: u32 = u32::from_le_bytes([b'G', b'E', b'T', 0]);
    const PUT: u32 = u32::from_le_bytes([b'P', b'U', b'T', 0]);
    const POST: u32 = u32::from_le_bytes(*b"POST");
    const HEAD: u32 = u32::from_le_bytes(*b"HEAD");
    const PATCH: u64 = u64::from_le_bytes([b'P', b'A', b'T', b'C', b'H', 0, 0, 0]);
    const TRACE: u64 = u64::from_le_bytes([b'T', b'R', b'A', b'C', b'E', 0, 0, 0]);
    const DELETE: u64 = u64::from_le_bytes([b'D', b'E', b'L', b'E', b'T', b'E', 0, 0]);
    const OPTIONS: u64 = u64::from_le_bytes([b'O', b'P', b'T', b'I', b'O', b'N', b'S', 0]);
    const CONNECT: u64 = u64::from_le_bytes([b'C', b'O', b'N', b'N', b'E', b'C', b'T', 0]);
    match method.as_bytes() {
      [a, b, c] => match u32::from_le_bytes([*a, *b, *c, 0]) & M3 {
        GET => return Self::Get,
        PUT => return Self::Put,
        _ => {}
      },
      [a, b, c, d] => match u32::from_le_bytes([*a, *b, *c, *d]) & M4 {
        POST => return Self::Post,
        HEAD => return Self::Head,
        _ => {}
      },
      [a, b, c, d, e] => match u64::from_le_bytes([*a, *b, *c, *d, *e, 0, 0, 0]) & M5 {
        PATCH => return Self::Patch,
        TRACE => return Self::Trace,
        _ => {}
      },
      [a, b, c, d, e, f] if (u64::from_le_bytes([*a, *b, *c, *d, *e, *f, 0, 0]) & M6) == DELETE => return Self::Delete,
      [a, b, c, d, e, f, g] => match u64::from_le_bytes([*a, *b, *c, *d, *e, *f, *g, 0]) & M7 {
        OPTIONS => return Self::Options,
        CONNECT => return Self::Connect,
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
  /// Returns the lowercase scheme string.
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
  PayloadTooLarge,
  Codec(GuestError),
  Utf8(String),
  Transport(String),
  Unsupported(&'static str),
  Other(String),
}

impl fmt::Display for HttpError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::InvalidHeader(msg) => write!(f, "invalid HTTP header: {msg}"),
      Self::InvalidStatus(code) => write!(f, "invalid HTTP status code: {code}"),
      Self::BodyTooLarge { size, limit } => write!(f, "HTTP body size {size} bytes exceeds limit of {limit} bytes"),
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

impl From<GuestError> for HttpError {
  fn from(err: GuestError) -> Self {
    Self::Codec(err)
  }
}

impl From<Utf8Error> for HttpError {
  fn from(err: Utf8Error) -> Self {
    Self::Utf8(err.to_string())
  }
}

impl From<String> for HttpError {
  fn from(msg: String) -> Self {
    Self::Other(msg)
  }
}

impl From<&str> for HttpError {
  fn from(msg: &str) -> Self {
    Self::Other(String::from(msg))
  }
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

  pub const fn connect_timeout_ms(mut self, ms: u64) -> Self {
    self.connect_timeout_ns = Some(ms.saturating_mul(1_000_000));
    self
  }

  pub const fn first_byte_timeout_ms(mut self, ms: u64) -> Self {
    self.first_byte_timeout_ns = Some(ms.saturating_mul(1_000_000));
    self
  }

  pub const fn between_bytes_timeout_ms(mut self, ms: u64) -> Self {
    self.between_bytes_timeout_ns = Some(ms.saturating_mul(1_000_000));
    self
  }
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

    pub fn headers<I, K, V>(mut self, headers: I) -> Self
    where
      I: IntoIterator<Item = (K, V)>,
      K: Into<String>,
      V: Into<String>,
    {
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
    enum $name {
      #[cfg(all(target_arch = "wasm32", feature = "wasi-http"))]
      Wasi { $($field: $ty),+ },
      #[cfg(not(all(target_arch = "wasm32", feature = "wasi-http")))]
      #[allow(dead_code)]
      Unsupported,
    }
  };
  ($name:ident ( $ty:ty )) => {
    enum $name {
      #[cfg(all(target_arch = "wasm32", feature = "wasi-http"))]
      Wasi($ty),
      #[cfg(not(all(target_arch = "wasm32", feature = "wasi-http")))]
      #[allow(dead_code)]
      Unsupported,
    }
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

    /// Returns the path component before any `?` query string.
    pub fn path(&self) -> &str {
      self.path_with_query.split_once('?').map_or(self.path_with_query.as_str(), |(p, _)| p)
    }

    /// Returns the raw query string after `?`, if present.
    pub fn query(&self) -> Option<&str> {
      self.path_with_query.split_once('?').map(|(_, q)| q)
    }

    /// Looks up the first raw query parameter value matching `name`.
    #[inline]
    pub fn query_param(&self, name: &str) -> Option<&str> {
      let query = self.query()?;
      let nb = name.as_bytes();
      let nlen = nb.len();
      let qb = query.as_bytes();
      let mut pos = 0usize;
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
  ($($fn:ident => $variant:ident),+ $(,)?) => {
    $(
      pub fn $fn(path_with_query: impl Into<String>) -> Self {
        Self::new(Method::$variant, path_with_query)
      }
    )+
  };
}

macro_rules! impl_status_responses {
  ($($fn:ident => $code:literal),+ $(,)?) => {
    $(
      pub fn $fn(message: impl Into<String>) -> Self {
        Self::text(message).status($code)
      }
    )+
  };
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

/// Single-pass O(N) `#![no_std]` URL parser splitting absolute URLs into `(scheme, authority, path_with_query)`.
/// Returns `(None, None, input)` in O(1) when `input` is empty or starts with `/`.
/// Leaves malformed URLs (invalid scheme or empty authority) unparsed so host validation rejects them.
fn parse_request_target(input: String) -> (Option<Scheme>, Option<String>, String) {
  let bytes = input.as_bytes();
  if bytes.is_empty() || bytes[0] == b'/' || !bytes[0].is_ascii_alphabetic() {
    return (None, None, input);
  }
  let mut i = 1usize;
  while i < bytes.len() {
    let b = bytes[i];
    if b == b':' {
      break;
    }
    if !(b.is_ascii_alphanumeric() || b == b'+' || b == b'-' || b == b'.') {
      return (None, None, input);
    }
    i += 1;
  }
  if i + 2 >= bytes.len() || bytes[i] != b':' || bytes[i + 1] != b'/' || bytes[i + 2] != b'/' {
    return (None, None, input);
  }
  let scheme_str = &input[..i];
  let auth_start = i + 3;
  let mut j = auth_start;
  while j < bytes.len() {
    let b = bytes[j];
    if b == b'/' || b == b'?' || b == b'#' {
      break;
    }
    j += 1;
  }
  if j == auth_start {
    return (None, None, input);
  }
  let scheme = if scheme_str.eq_ignore_ascii_case("http") {
    Scheme::Http
  } else if scheme_str.eq_ignore_ascii_case("https") {
    Scheme::Https
  } else {
    Scheme::Other(scheme_str.to_ascii_lowercase())
  };
  let authority = String::from(&input[auth_start..j]);
  let mut end = j;
  while end < bytes.len() && bytes[end] != b'#' {
    end += 1;
  }
  let rem = &input[j..end];
  let path_with_query = if rem.is_empty() {
    String::from("/")
  } else if rem.as_bytes()[0] == b'?' {
    let mut s = String::with_capacity(rem.len() + 1);
    s.push('/');
    s.push_str(rem);
    s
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

  pub fn body(mut self, body: impl Into<Vec<u8>>) -> Self {
    self.body = body.into();
    self
  }

  pub fn body_text(mut self, body: impl Into<String>) -> Self {
    if !self.headers.contains_key("content-type") {
      self.headers.append("content-type", TEXT_CONTENT_TYPE);
    }
    self.body = body.into().into_bytes();
    self
  }

  pub fn body_json(mut self, json: impl Into<String>) -> Self {
    if !self.headers.contains_key("content-type") {
      self.headers.append("content-type", JSON_CONTENT_TYPE);
    }
    self.body = json.into().into_bytes();
    self
  }

  pub fn body_postcard<T: Serialize + ?Sized>(mut self, value: &T) -> Result<Self, HttpError> {
    let encoded = encode(value)?;
    if !self.headers.contains_key("content-type") {
      self.headers.append("content-type", POSTCARD_CONTENT_TYPE);
    }
    self.body = encoded;
    Ok(self)
  }

  pub fn body_bytes(&self) -> &[u8] {
    &self.body
  }

  pub fn into_body(self) -> Vec<u8> {
    self.body
  }

  pub fn text(&self) -> Result<&str, Utf8Error> {
    core::str::from_utf8(&self.body)
  }

  pub fn postcard<T: DeserializeOwned>(&self) -> Result<T, HttpError> {
    decode(&self.body).map_err(HttpError::Codec)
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
    Self { status: 204, headers: HttpHeaders::new(), body: Vec::new() }
  }

  pub fn text(body: impl Into<String>) -> Self {
    Self::new(200, body.into().into_bytes()).header("content-type", TEXT_CONTENT_TYPE)
  }

  pub fn html(body: impl Into<String>) -> Self {
    Self::new(200, body.into().into_bytes()).header("content-type", HTML_CONTENT_TYPE)
  }

  pub fn json(body: impl Into<String>) -> Self {
    Self::new(200, body.into().into_bytes()).header("content-type", JSON_CONTENT_TYPE)
  }

  pub fn json_bytes(body: impl Into<Vec<u8>>) -> Self {
    Self::new(200, body).header("content-type", JSON_CONTENT_TYPE)
  }

  pub fn bytes(body: impl Into<Vec<u8>>) -> Self {
    Self::new(200, body).header("content-type", BYTES_CONTENT_TYPE)
  }

  pub fn postcard<T: Serialize + ?Sized>(status: u16, value: &T) -> Result<Self, HttpError> {
    let encoded = encode(value)?;
    Ok(Self::new(status, encoded).header("content-type", POSTCARD_CONTENT_TYPE))
  }

  pub fn ok_postcard<T: Serialize + ?Sized>(value: &T) -> Result<Self, HttpError> {
    Self::postcard(200, value)
  }

  pub fn redirect(status: u16, location: impl Into<String>) -> Self {
    Self::new(status, Vec::new()).header("location", location)
  }

  impl_status_responses!(
    bad_request => 400,
    unauthorized => 401,
    forbidden => 403,
    not_found => 404,
    method_not_allowed => 405,
    payload_too_large => 413,
    internal_error => 500,
  );

  pub fn status(mut self, status: u16) -> Self {
    self.status = status;
    self
  }

  impl_http_header_methods!();
  impl_http_status_methods!();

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

  pub fn body_text(&self) -> Result<&str, Utf8Error> {
    core::str::from_utf8(&self.body)
  }

  pub fn body_postcard<T: DeserializeOwned>(&self) -> Result<T, HttpError> {
    decode(&self.body).map_err(HttpError::Codec)
  }
}

/// Converts a handler return value into an HTTP [`Response`].
pub trait IntoResponse {
  fn into_response(self) -> Response;
}

impl IntoResponse for Response {
  fn into_response(self) -> Response {
    self
  }
}

impl IntoResponse for String {
  fn into_response(self) -> Response {
    Response::text(self)
  }
}

impl IntoResponse for &'static str {
  fn into_response(self) -> Response {
    Response::text(self)
  }
}

impl IntoResponse for Vec<u8> {
  fn into_response(self) -> Response {
    Response::bytes(self)
  }
}

impl IntoResponse for &'static [u8] {
  fn into_response(self) -> Response {
    Response::bytes(self)
  }
}

impl IntoResponse for () {
  fn into_response(self) -> Response {
    Response::no_content()
  }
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
  if request.body.len() > limit {
    return Response::payload_too_large(format!("HTTP request body size {} bytes exceeds limit of {limit} bytes", request.body.len()));
  }
  H::handle(request).into_response()
}

// --- Streaming HTTP request & response bodies ---

define_wasi_inner!(IncomingBodyInner {
  body: Option<wit::wasi::http::types::IncomingBody>,
  stream: Option<wit::wasi::io::streams::InputStream>,
});

/// Incremental incoming HTTP body reader backed by a WASI `input-stream` on `wasm32`.
pub struct IncomingBodyStream {
  inner: IncomingBodyInner,
}

impl IncomingBodyStream {
  /// Reads the next non-empty chunk up to `max_bytes`, returning `Ok(None)` at EOF.
  pub fn next_chunk(&mut self, max_bytes: usize) -> Result<Option<Vec<u8>>, HttpError> {
    let cap = max_bytes.max(1);
    match &mut self.inner {
      #[cfg(all(target_arch = "wasm32", feature = "wasi-http"))]
      IncomingBodyInner::Wasi { body, stream } => imp::next_incoming_chunk(body, stream, cap),
      #[cfg(not(all(target_arch = "wasm32", feature = "wasi-http")))]
      IncomingBodyInner::Unsupported => {
        let _ = cap;
        Err(HttpError::Unsupported("wasi:http streaming bodies require wasm32 with the `wasi-http` feature"))
      }
    }
  }

  /// Drains the entire stream into a `Vec<u8>`, returning [`HttpError::BodyTooLarge`] if `max_bytes` is exceeded.
  pub fn read_to_end(&mut self, max_bytes: usize) -> Result<Vec<u8>, HttpError> {
    let mut out = Vec::new();
    while let Some(chunk) = self.next_chunk(65_536)? {
      let next = out.len().saturating_add(chunk.len());
      if next > max_bytes {
        return Err(HttpError::BodyTooLarge { size: next, limit: max_bytes });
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
      let IncomingBodyInner::Wasi { body, stream } = &mut self.inner;
      // WASI requires dropping the child input-stream before the parent incoming-body.
      let _ = stream.take();
      if let Some(b) = body.take() {
        let _ = wit::wasi::http::types::IncomingBody::finish(b);
      }
    }
  }
}

define_wasi_inner!(OutgoingBodyInner {
  body: Option<wit::wasi::http::types::OutgoingBody>,
  stream: Option<wit::wasi::io::streams::OutputStream>,
});

/// Incremental outgoing HTTP body writer that flushes chunks as they are written
/// (suitable for SSE, large file downloads, streaming uploads, and proxy responses).
pub struct OutgoingBodyWriter {
  inner: OutgoingBodyInner,
}

impl OutgoingBodyWriter {
  /// Writes and flushes a chunk of bytes to the outgoing HTTP stream.
  pub fn write_chunk(&mut self, chunk: &[u8]) -> Result<(), HttpError> {
    if chunk.is_empty() {
      return Ok(());
    }
    match &mut self.inner {
      #[cfg(all(target_arch = "wasm32", feature = "wasi-http"))]
      OutgoingBodyInner::Wasi { stream, .. } => imp::write_stream_chunk(stream.as_ref(), chunk),
      #[cfg(not(all(target_arch = "wasm32", feature = "wasi-http")))]
      OutgoingBodyInner::Unsupported => Err(HttpError::Unsupported("wasi:http streaming bodies require wasm32 with the `wasi-http` feature")),
    }
  }

  /// Convenience helper to write a UTF-8 string chunk (e.g. an SSE frame).
  pub fn write_str(&mut self, text: &str) -> Result<(), HttpError> {
    self.write_chunk(text.as_bytes())
  }

  /// Finishes the outgoing HTTP body stream cleanly (sending EOF to the peer).
  pub fn finish(mut self) -> Result<(), HttpError> {
    match &mut self.inner {
      #[cfg(all(target_arch = "wasm32", feature = "wasi-http"))]
      OutgoingBodyInner::Wasi { body, stream } => {
        let _ = stream.take();
        if let Some(b) = body.take() {
          wit::wasi::http::types::OutgoingBody::finish(b, None).map_err(|e| HttpError::Transport(format!("{e:?}")))?;
        }
        Ok(())
      }
      #[cfg(not(all(target_arch = "wasm32", feature = "wasi-http")))]
      OutgoingBodyInner::Unsupported => Err(HttpError::Unsupported("wasi:http streaming bodies require wasm32 with the `wasi-http` feature")),
    }
  }
}

impl Drop for OutgoingBodyWriter {
  fn drop(&mut self) {
    #[cfg(all(target_arch = "wasm32", feature = "wasi-http"))]
    {
      let OutgoingBodyInner::Wasi { body, stream } = &mut self.inner;
      let _ = stream.take();
      let _ = body.take();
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
  /// Constructs a [`StreamingRequest`] from metadata and an [`IncomingBodyStream`].
  pub fn new(method: Method, path_with_query: impl Into<String>, body: IncomingBodyStream) -> Self {
    let (scheme, authority, path_with_query) = parse_request_target(path_with_query.into());
    Self { method, path_with_query, scheme, authority, headers: HttpHeaders::new(), body }
  }

  impl_http_header_methods!();
  impl_request_meta_accessors!();
}

define_wasi_inner!(ResponseWriterInner {
  outparam: Rc<RefCell<Option<wit::wasi::http::types::ResponseOutparam>>>,
  send_fallback_on_drop: bool,
});

/// Commits HTTP response status and headers and yields an [`OutgoingBodyWriter`] for streaming chunks.
///
/// If dropped without calling [`ResponseWriter::start`] or [`ResponseWriter::send`], a fallback
/// `500 Internal Server Error` response is written to the underlying WASI `response-outparam`
/// (unless owned by the streaming incoming adapter, which writes a typed 413/500 error response).
pub struct ResponseWriter {
  inner: ResponseWriterInner,
}

impl ResponseWriter {
  /// Sends response status and headers immediately, returning an [`OutgoingBodyWriter`] for incremental streaming.
  pub fn start(mut self, status: u16, headers: impl Into<HttpHeaders>) -> Result<OutgoingBodyWriter, HttpError> {
    let headers = headers.into();
    if !(100..=599).contains(&status) {
      return Err(HttpError::InvalidStatus(status));
    }
    if let Err(msg) = headers.validate() {
      return Err(HttpError::InvalidHeader(String::from(msg)));
    }
    if let Some((name, _)) = headers.iter().find(|(k, _)| is_forbidden_http_header(k)) {
      return Err(HttpError::InvalidHeader(format!("forbidden HTTP header `{name}`")));
    }
    match &mut self.inner {
      #[cfg(all(target_arch = "wasm32", feature = "wasi-http"))]
      ResponseWriterInner::Wasi { outparam, .. } => imp::start_streaming_response(outparam, status, &headers),
      #[cfg(not(all(target_arch = "wasm32", feature = "wasi-http")))]
      ResponseWriterInner::Unsupported => Err(HttpError::Unsupported("wasi:http streaming responses require wasm32 with the `wasi-http` feature")),
    }
  }

  /// Convenience helper to write a complete buffered [`Response`] through a [`ResponseWriter`].
  pub fn send(self, response: Response) -> Result<(), HttpError> {
    let mut writer = self.start(response.status, response.headers)?;
    writer.write_chunk(&response.body)?;
    writer.finish()
  }
}

impl Drop for ResponseWriter {
  fn drop(&mut self) {
    #[cfg(all(target_arch = "wasm32", feature = "wasi-http"))]
    {
      let ResponseWriterInner::Wasi { outparam, send_fallback_on_drop } = &mut self.inner;
      if *send_fallback_on_drop && let Some(out) = outparam.borrow_mut().take() {
        imp::write_response_out(out, Response::internal_error("streaming HTTP response writer dropped without starting a response"));
      }
    }
  }
}

/// Streaming WASI HTTP (`wasi:http/incoming-handler@0.2.0`) handler trait that reads request
/// chunks and writes response chunks incrementally without buffering full bodies in memory.
pub trait StreamingHttpHandler {
  fn handle(request: StreamingRequest, response: ResponseWriter) -> Result<(), HttpError>;
}

/// Outgoing HTTP response with an incremental [`IncomingBodyStream`] body.
pub struct StreamingResponse {
  pub status: u16,
  pub headers: HttpHeaders,
  pub body: IncomingBodyStream,
}

impl StreamingResponse {
  impl_http_header_methods!();
  impl_http_status_methods!();

  /// Reads the next response body chunk up to `max_bytes`, returning `Ok(None)` at EOF.
  pub fn next_chunk(&mut self, max_bytes: usize) -> Result<Option<Vec<u8>>, HttpError> {
    self.body.next_chunk(max_bytes)
  }

  /// Drains the entire response body into a `Vec<u8>`, returning [`HttpError::BodyTooLarge`] if `max_bytes` is exceeded.
  pub fn read_body_to_end(&mut self, max_bytes: usize) -> Result<Vec<u8>, HttpError> {
    self.body.read_to_end(max_bytes)
  }
}

define_wasi_inner!(PendingOutgoingResponseInner(Option<wit::wasi::http::types::FutureIncomingResponse>));

/// Handle to an in-flight outgoing WASI HTTP response started via [`start_request`],
/// [`start_request_with_options`], or [`start_streaming_request`].
pub struct PendingOutgoingResponse {
  inner: PendingOutgoingResponseInner,
}

impl PendingOutgoingResponse {
  /// Non-blocking readiness check returning `Ok(true)` if the response head or error is ready.
  pub fn is_ready(&self) -> Result<bool, HttpError> {
    match &self.inner {
      #[cfg(all(target_arch = "wasm32", feature = "wasi-http"))]
      PendingOutgoingResponseInner::Wasi(future) => {
        let Some(fut) = future.as_ref() else {
          return Ok(false);
        };
        let pollable = fut.subscribe();
        let ready = pollable.ready();
        drop(pollable);
        Ok(ready)
      }
      #[cfg(not(all(target_arch = "wasm32", feature = "wasi-http")))]
      PendingOutgoingResponseInner::Unsupported => Err(HttpError::Unsupported("wasi:http/outgoing-handler@0.2.0 requires wasm32 with the `wasi-http` feature")),
    }
  }

  /// Non-blocking attempt to consume a ready response head into a [`StreamingResponse`].
  /// Returns `Ok(None)` if the response is not yet ready.
  pub fn try_take(&mut self) -> Result<Option<StreamingResponse>, HttpError> {
    match &mut self.inner {
      #[cfg(all(target_arch = "wasm32", feature = "wasi-http"))]
      PendingOutgoingResponseInner::Wasi(future) => imp::try_take_streaming_response(future),
      #[cfg(not(all(target_arch = "wasm32", feature = "wasi-http")))]
      PendingOutgoingResponseInner::Unsupported => Err(HttpError::Unsupported("wasi:http/outgoing-handler@0.2.0 requires wasm32 with the `wasi-http` feature")),
    }
  }

  /// Blocks until the response head arrives and returns a [`StreamingResponse`].
  pub fn wait(mut self) -> Result<StreamingResponse, HttpError> {
    match &mut self.inner {
      #[cfg(all(target_arch = "wasm32", feature = "wasi-http"))]
      PendingOutgoingResponseInner::Wasi(future) => {
        let fut = future.take().ok_or_else(|| HttpError::Transport(String::from("pending outgoing HTTP response already awaited")))?;
        imp::wait_streaming_response(fut)
      }
      #[cfg(not(all(target_arch = "wasm32", feature = "wasi-http")))]
      PendingOutgoingResponseInner::Unsupported => Err(HttpError::Unsupported("wasi:http/outgoing-handler@0.2.0 requires wasm32 with the `wasi-http` feature")),
    }
  }
}

/// Sends an outgoing HTTP request using WASI `wasi:http/outgoing-handler@0.2.0`.
pub fn send(request: &Request) -> Result<Response, HttpError> {
  send_with_options(request, None, DEFAULT_MAX_HTTP_BODY_BYTES)
}

/// Sends an outgoing HTTP request with explicit timeout options and response body limit.
pub fn send_with_options(request: &Request, options: Option<&RequestOptions>, max_response_bytes: usize) -> Result<Response, HttpError> {
  if let Err(msg) = request.validate_headers() {
    return Err(HttpError::InvalidHeader(String::from(msg)));
  }
  imp::send_outgoing(request, options, max_response_bytes)
}

/// Sends an outgoing HTTP request and returns a [`StreamingResponse`] whose body can be read incrementally.
pub fn send_streaming(request: &Request) -> Result<StreamingResponse, HttpError> {
  send_streaming_with_options(request, None)
}

/// Sends an outgoing HTTP request with explicit timeout options and returns a [`StreamingResponse`].
pub fn send_streaming_with_options(request: &Request, options: Option<&RequestOptions>) -> Result<StreamingResponse, HttpError> {
  if let Err(msg) = request.validate_headers() {
    return Err(HttpError::InvalidHeader(String::from(msg)));
  }
  imp::send_outgoing_streaming(request, options)
}

/// Starts an outgoing HTTP request asynchronously and returns a [`PendingOutgoingResponse`] handle
/// suitable for concurrent multi-request polling via [`poll_ready`], [`wait_any`], or [`wait_all`].
pub fn start_request(request: &Request) -> Result<PendingOutgoingResponse, HttpError> {
  start_request_with_options(request, None)
}

/// Starts an outgoing HTTP request with explicit timeout options asynchronously and returns a
/// [`PendingOutgoingResponse`] handle for concurrent polling.
pub fn start_request_with_options(request: &Request, options: Option<&RequestOptions>) -> Result<PendingOutgoingResponse, HttpError> {
  if let Err(msg) = request.validate_headers() {
    return Err(HttpError::InvalidHeader(String::from(msg)));
  }
  imp::start_outgoing_request(request, options)
}

/// Starts an outgoing HTTP request with a streaming request body and returns an [`OutgoingBodyWriter`]
/// paired with a [`PendingOutgoingResponse`] handle.
///
/// Write request chunks to the returned [`OutgoingBodyWriter`], call [`OutgoingBodyWriter::finish`],
/// and then call [`PendingOutgoingResponse::wait`] (or [`poll_ready`]/[`wait_any`]/[`wait_all`])
/// to stream the response.
pub fn start_streaming_request(request: &Request, options: Option<&RequestOptions>) -> Result<(OutgoingBodyWriter, PendingOutgoingResponse), HttpError> {
  if let Err(msg) = request.validate_headers() {
    return Err(HttpError::InvalidHeader(String::from(msg)));
  }
  imp::start_outgoing_streaming(request, options)
}

/// Blocks in a single `wasi:io/poll::poll` host call until one or more handles in `pending` are ready,
/// returning their indices in `pending`.
///
/// Returns `Ok(Vec::new())` immediately if `pending` is empty (avoiding the WASI 0.2 trap on empty poll lists).
pub fn poll_ready(pending: &[PendingOutgoingResponse]) -> Result<Vec<usize>, HttpError> {
  if pending.is_empty() {
    return Ok(Vec::new());
  }
  imp::poll_ready_responses(pending)
}

/// Resolved outcome of a single pending outgoing HTTP response.
pub type OutgoingResponseResult = Result<StreamingResponse, HttpError>;

/// Waits until any handle in `pending` becomes ready, removes and resolves it, and returns
/// `Ok(Some((index, result)))`. Returns `Ok(None)` if `pending` is empty.
pub fn wait_any(pending: &mut Vec<PendingOutgoingResponse>) -> Result<Option<(usize, OutgoingResponseResult)>, HttpError> {
  if pending.is_empty() {
    return Ok(None);
  }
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
  if total == 0 {
    return Vec::new();
  }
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

  struct IncomingMeta {
    method: Method,
    path_with_query: String,
    scheme: Option<Scheme>,
    authority: Option<String>,
    headers: HttpHeaders,
  }

  fn extract_incoming_meta(request: &types::IncomingRequest) -> IncomingMeta {
    IncomingMeta {
      method: from_wit_method(request.method()),
      path_with_query: request.path_with_query().unwrap_or_else(|| String::from("/")),
      scheme: request.scheme().map(from_wit_scheme),
      authority: request.authority(),
      headers: decode_headers(&request.headers()),
    }
  }

  fn map_io_error(err: &crate::wasi_http::wit::wasi::io::error::Error) -> HttpError {
    match types::http_error_code(err) {
      Some(types::ErrorCode::HttpRequestBodySize(_)) | Some(types::ErrorCode::HttpResponseBodySize(None)) => HttpError::PayloadTooLarge,
      Some(types::ErrorCode::HttpResponseBodySize(Some(limit))) => {
        let max = usize::try_from(limit).unwrap_or(usize::MAX);
        HttpError::BodyTooLarge { size: max.saturating_add(1), limit: max }
      }
      Some(types::ErrorCode::ConnectionReadTimeout | types::ErrorCode::HttpResponseTimeout | types::ErrorCode::ConnectionTimeout) => HttpError::Transport(String::from("HTTP stream timed out")),
      Some(types::ErrorCode::HttpProtocolError) => HttpError::Transport(String::from("HTTP stream protocol error")),
      Some(types::ErrorCode::HttpResponseIncomplete) => HttpError::Transport(String::from("HTTP stream incomplete")),
      Some(types::ErrorCode::ConnectionTerminated | types::ErrorCode::ConnectionRefused) => HttpError::Transport(String::from("HTTP connection error")),
      Some(_) => HttpError::Transport(String::from("HTTP stream error")),
      None => HttpError::Transport(String::from("HTTP stream operation failed")),
    }
  }

  fn error_to_response(err: HttpError) -> Response {
    match err {
      HttpError::BodyTooLarge { limit, .. } if limit > 0 => Response::payload_too_large(format!("HTTP request body exceeds limit of {limit} bytes")),
      HttpError::BodyTooLarge { .. } | HttpError::PayloadTooLarge => Response::payload_too_large("HTTP request body exceeds maximum allowed size"),
      _ => Response::internal_error("internal HTTP request error"),
    }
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
      return Err(HttpError::Transport(String::from("outgoing HTTP body stream already finished")));
    };
    if payload.is_empty() {
      return Ok(());
    }
    if payload.len() <= WASI_BLOCKING_WRITE_MAX_BYTES {
      return st.blocking_write_and_flush(payload).map_err(map_write_stream_error);
    }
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

  pub(super) fn start_streaming_response(outparam: &Rc<RefCell<Option<types::ResponseOutparam>>>, status: u16, headers: &HttpHeaders) -> Result<OutgoingBodyWriter, HttpError> {
    if outparam.borrow().is_none() {
      return Err(HttpError::Transport(String::from("response-outparam already consumed")));
    }
    let fields = encode_headers(headers)?;
    let out_resp = types::OutgoingResponse::new(fields);
    out_resp.set_status_code(status).map_err(|()| HttpError::InvalidStatus(status))?;
    let body = out_resp.body().map_err(|()| HttpError::Transport(String::from("failed to acquire outgoing HTTP response body")))?;
    let stream = body.write().map_err(|()| HttpError::Transport(String::from("failed to open outgoing HTTP response stream")))?;
    let response_out = outparam.borrow_mut().take().ok_or_else(|| HttpError::Transport(String::from("response-outparam already consumed")))?;
    types::ResponseOutparam::set(response_out, Ok(out_resp));
    Ok(OutgoingBodyWriter { inner: OutgoingBodyInner::Wasi { body: Some(body), stream: Some(stream) } })
  }

  fn read_incoming_body(body: types::IncomingBody, max_bytes: usize) -> Result<Vec<u8>, HttpError> {
    let stream = body.stream().map_err(|()| HttpError::Transport(String::from("failed to open incoming HTTP body stream")))?;
    let mut reader = IncomingBodyStream { inner: IncomingBodyInner::Wasi { body: Some(body), stream: Some(stream) } };
    reader.read_to_end(max_bytes)
  }

  fn write_outgoing_body(body: types::OutgoingBody, payload: &[u8]) -> Result<(), HttpError> {
    if !payload.is_empty() {
      let stream = body.write().map_err(|()| HttpError::Transport(String::from("failed to open outgoing HTTP body stream")))?;
      write_stream_chunk(Some(&stream), payload)?;
      drop(stream);
    }
    types::OutgoingBody::finish(body, None).map_err(|e| HttpError::Transport(format!("{e:?}")))
  }

  pub(super) fn write_response_out(response_out: types::ResponseOutparam, resp: Response) {
    let fields = match encode_headers(&resp.headers) {
      Ok(f) => f,
      Err(err) => {
        let fallback = Response::internal_error(err.to_string());
        let fallback_fields = encode_headers(&fallback.headers).unwrap_or_else(|_| types::Fields::new());
        let out_resp = types::OutgoingResponse::new(fallback_fields);
        let _ = out_resp.set_status_code(500);
        let body = out_resp.body().ok();
        types::ResponseOutparam::set(response_out, Ok(out_resp));
        if let Some(body) = body {
          let _ = write_outgoing_body(body, &fallback.body);
        }
        return;
      }
    };
    let out_resp = types::OutgoingResponse::new(fields);
    if out_resp.set_status_code(resp.status).is_err() {
      let _ = out_resp.set_status_code(500);
    }
    let body = out_resp.body().ok();
    types::ResponseOutparam::set(response_out, Ok(out_resp));
    if let Some(body) = body {
      let _ = write_outgoing_body(body, &resp.body);
    }
  }

  pub(super) fn handle_incoming<H: HttpHandler>(request: types::IncomingRequest, response_out: types::ResponseOutparam) {
    let meta = extract_incoming_meta(&request);
    let max_body = H::max_request_body_bytes();

    let body = match request.consume() {
      Ok(incoming_body) => match read_incoming_body(incoming_body, max_body) {
        Ok(bytes) => bytes,
        Err(err) => {
          write_response_out(response_out, error_to_response(err));
          return;
        }
      },
      Err(()) => {
        write_response_out(response_out, Response::internal_error("failed to consume incoming HTTP request body"));
        return;
      }
    };

    let req = Request { method: meta.method, path_with_query: meta.path_with_query, scheme: meta.scheme, authority: meta.authority, headers: meta.headers, body };
    let resp = H::handle(req).into_response();
    write_response_out(response_out, resp);
  }

  pub(super) fn handle_streaming_incoming<H: StreamingHttpHandler>(request: types::IncomingRequest, response_out: types::ResponseOutparam) {
    let meta = extract_incoming_meta(&request);

    let (incoming_body, incoming_stream) = match request.consume() {
      Ok(b) => match b.stream() {
        Ok(s) => (b, s),
        Err(()) => {
          write_response_out(response_out, Response::internal_error("failed to open incoming HTTP body stream"));
          return;
        }
      },
      Err(()) => {
        write_response_out(response_out, Response::internal_error("failed to consume incoming HTTP request body"));
        return;
      }
    };

    let req = StreamingRequest {
      method: meta.method,
      path_with_query: meta.path_with_query,
      scheme: meta.scheme,
      authority: meta.authority,
      headers: meta.headers,
      body: IncomingBodyStream { inner: IncomingBodyInner::Wasi { body: Some(incoming_body), stream: Some(incoming_stream) } },
    };
    let slot = Rc::new(RefCell::new(Some(response_out)));
    let writer = ResponseWriter { inner: ResponseWriterInner::Wasi { outparam: Rc::clone(&slot), send_fallback_on_drop: false } };
    let res = H::handle(req, writer);
    if let Some(out) = slot.borrow_mut().take() {
      let fallback = match res {
        Err(err) => error_to_response(err),
        Ok(()) => Response::internal_error("streaming HTTP handler returned without starting a response"),
      };
      write_response_out(out, fallback);
    }
  }

  fn build_outgoing_request(request: &Request, options: Option<&RequestOptions>) -> Result<(types::OutgoingRequest, Option<types::RequestOptions>), HttpError> {
    let fields = encode_headers(&request.headers)?;
    let out_req = types::OutgoingRequest::new(fields);
    out_req.set_method(&to_wit_method(&request.method)).map_err(|()| HttpError::Transport(String::from("invalid outgoing HTTP method")))?;
    out_req.set_path_with_query(Some(&request.path_with_query)).map_err(|()| HttpError::Transport(String::from("invalid outgoing HTTP path")))?;
    if let Some(scheme) = &request.scheme {
      out_req.set_scheme(Some(&to_wit_scheme(scheme))).map_err(|()| HttpError::Transport(String::from("invalid outgoing HTTP scheme")))?;
    }
    if let Some(authority) = &request.authority {
      out_req.set_authority(Some(authority)).map_err(|()| HttpError::Transport(String::from("invalid outgoing HTTP authority")))?;
    }
    let wit_opts = if let Some(opts) = options {
      let o = types::RequestOptions::new();
      if let Some(d) = opts.connect_timeout_ns {
        o.set_connect_timeout(Some(d)).map_err(|()| HttpError::Transport(String::from("failed to set connect timeout")))?;
      }
      if let Some(d) = opts.first_byte_timeout_ns {
        o.set_first_byte_timeout(Some(d)).map_err(|()| HttpError::Transport(String::from("failed to set first-byte timeout")))?;
      }
      if let Some(d) = opts.between_bytes_timeout_ns {
        o.set_between_bytes_timeout(Some(d)).map_err(|()| HttpError::Transport(String::from("failed to set between-bytes timeout")))?;
      }
      Some(o)
    } else {
      None
    };
    Ok((out_req, wit_opts))
  }

  fn consume_incoming_response(incoming_resp: types::IncomingResponse) -> Result<StreamingResponse, HttpError> {
    let status = incoming_resp.status();
    let headers = decode_headers(&incoming_resp.headers());
    let incoming_body = incoming_resp.consume().map_err(|()| HttpError::Transport(String::from("failed to consume incoming HTTP response body")))?;
    let stream = incoming_body.stream().map_err(|()| HttpError::Transport(String::from("failed to open incoming HTTP response body stream")))?;
    Ok(StreamingResponse { status, headers, body: IncomingBodyStream { inner: IncomingBodyInner::Wasi { body: Some(incoming_body), stream: Some(stream) } } })
  }

  pub(super) fn try_take_streaming_response(future: &mut Option<types::FutureIncomingResponse>) -> Result<Option<StreamingResponse>, HttpError> {
    let Some(fut) = future.as_ref() else {
      return Err(HttpError::Transport(String::from("pending outgoing HTTP response already awaited")));
    };
    let Some(res) = fut.get() else {
      return Ok(None);
    };
    let _ = future.take();
    match res {
      Ok(Ok(resp)) => consume_incoming_response(resp).map(Some),
      Ok(Err(err)) => Err(HttpError::Transport(format!("{err:?}"))),
      Err(()) => Err(HttpError::Transport(String::from("outgoing HTTP response already consumed"))),
    }
  }

  pub(super) fn wait_streaming_response(future: types::FutureIncomingResponse) -> Result<StreamingResponse, HttpError> {
    let pollable = future.subscribe();
    pollable.block();
    drop(pollable);

    let incoming_resp = match future.get() {
      Some(Ok(Ok(resp))) => resp,
      Some(Ok(Err(err))) => return Err(HttpError::Transport(format!("{err:?}"))),
      Some(Err(())) => return Err(HttpError::Transport(String::from("outgoing HTTP response already consumed"))),
      None => return Err(HttpError::Transport(String::from("outgoing HTTP response not ready after block"))),
    };
    consume_incoming_response(incoming_resp)
  }

  pub(super) fn poll_ready_responses(pending: &[PendingOutgoingResponse]) -> Result<Vec<usize>, HttpError> {
    let mut pollables = Vec::with_capacity(pending.len());
    let mut index_map = Vec::with_capacity(pending.len());
    for (idx, item) in pending.iter().enumerate() {
      let PendingOutgoingResponseInner::Wasi(Some(fut)) = &item.inner else {
        return Err(HttpError::Transport(String::from("pending outgoing HTTP response already awaited")));
      };
      pollables.push(fut.subscribe());
      index_map.push(idx);
    }
    let ready = {
      let refs: Vec<&poll::Pollable> = pollables.iter().collect();
      poll::poll(&refs)
    };
    // Drop all borrowed child Pollable handles before returning so callers can immediately call
    // `future.get()` or drop `FutureIncomingResponse` without violating WASI child-resource rules.
    drop(pollables);
    let mut out = Vec::with_capacity(ready.len());
    for raw_idx in ready {
      if let Some(&orig) = index_map.get(raw_idx as usize) {
        out.push(orig);
      }
    }
    Ok(out)
  }

  pub(super) fn start_outgoing_request(request: &Request, options: Option<&RequestOptions>) -> Result<PendingOutgoingResponse, HttpError> {
    let (out_req, wit_opts) = build_outgoing_request(request, options)?;
    let out_body = if request.body.is_empty() { None } else { Some(out_req.body().map_err(|()| HttpError::Transport(String::from("failed to acquire outgoing HTTP request body")))?) };
    // Start the host outgoing HTTP request BEFORE streaming body chunks so the host consumes concurrently
    // without deadlocking on bounded chunk channels for bodies > 16 KiB.
    let future = outgoing_handler::handle(out_req, wit_opts).map_err(|e| HttpError::Transport(format!("{e:?}")))?;
    if let Some(body) = out_body {
      write_outgoing_body(body, &request.body)?;
    }
    Ok(PendingOutgoingResponse { inner: PendingOutgoingResponseInner::Wasi(Some(future)) })
  }

  pub(super) fn send_outgoing_streaming(request: &Request, options: Option<&RequestOptions>) -> Result<StreamingResponse, HttpError> {
    start_outgoing_request(request, options)?.wait()
  }

  pub(super) fn start_outgoing_streaming(request: &Request, options: Option<&RequestOptions>) -> Result<(OutgoingBodyWriter, PendingOutgoingResponse), HttpError> {
    let (out_req, wit_opts) = build_outgoing_request(request, options)?;
    let out_body = out_req.body().map_err(|()| HttpError::Transport(String::from("failed to acquire outgoing HTTP request body")))?;
    let stream = out_body.write().map_err(|()| HttpError::Transport(String::from("failed to open outgoing HTTP request stream")))?;
    let future = outgoing_handler::handle(out_req, wit_opts).map_err(|e| HttpError::Transport(format!("{e:?}")))?;
    let writer = OutgoingBodyWriter { inner: OutgoingBodyInner::Wasi { body: Some(out_body), stream: Some(stream) } };
    let pending = PendingOutgoingResponse { inner: PendingOutgoingResponseInner::Wasi(Some(future)) };
    Ok((writer, pending))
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

  pub(super) fn send_outgoing(_request: &Request, _options: Option<&RequestOptions>, _max_response_bytes: usize) -> Result<Response, HttpError> {
    Err(HttpError::Unsupported(UNSUPPORTED_MSG))
  }

  pub(super) fn send_outgoing_streaming(_request: &Request, _options: Option<&RequestOptions>) -> Result<StreamingResponse, HttpError> {
    Err(HttpError::Unsupported(UNSUPPORTED_MSG))
  }

  pub(super) fn start_outgoing_request(_request: &Request, _options: Option<&RequestOptions>) -> Result<PendingOutgoingResponse, HttpError> {
    Err(HttpError::Unsupported(UNSUPPORTED_MSG))
  }

  pub(super) fn start_outgoing_streaming(_request: &Request, _options: Option<&RequestOptions>) -> Result<(OutgoingBodyWriter, PendingOutgoingResponse), HttpError> {
    Err(HttpError::Unsupported(UNSUPPORTED_MSG))
  }

  pub(super) fn poll_ready_responses(_pending: &[PendingOutgoingResponse]) -> Result<Vec<usize>, HttpError> {
    Err(HttpError::Unsupported(UNSUPPORTED_MSG))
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
  ($mod_name:ident, $guest_ty:ident, $bridge_fn:ident, $handler:ty) => {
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

/// Exports an [`HttpHandler`] implementation for `wasi:http/incoming-handler@0.2.0`.
#[cfg(feature = "wasi-http")]
#[macro_export]
macro_rules! export_http_handler {
  ($handler:ty) => {
    $crate::__export_wasi_http_guest!(__cordis_wasi_http_export, __CordisWasiHttpGuest, __handle_wasi_incoming, $handler);
  };
}

/// Exports an [`HttpHandler`] implementation for `wasi:http/incoming-handler@0.2.0`.
#[cfg(not(feature = "wasi-http"))]
#[macro_export]
macro_rules! export_http_handler {
  ($handler:ty) => {
    #[cfg(target_arch = "wasm32")]
    compile_error!("`export_http_handler!` requires enabling the `wasi-http` feature on `cordis-package-sdk`");
  };
}

/// Exports a [`StreamingHttpHandler`] implementation for `wasi:http/incoming-handler@0.2.0`.
#[cfg(feature = "wasi-http")]
#[macro_export]
macro_rules! export_streaming_http_handler {
  ($handler:ty) => {
    $crate::__export_wasi_http_guest!(__cordis_wasi_http_streaming_export, __CordisWasiHttpStreamingGuest, __handle_wasi_streaming_incoming, $handler);
  };
}

/// Exports a [`StreamingHttpHandler`] implementation for `wasi:http/incoming-handler@0.2.0`.
#[cfg(not(feature = "wasi-http"))]
#[macro_export]
macro_rules! export_streaming_http_handler {
  ($handler:ty) => {
    #[cfg(target_arch = "wasm32")]
    compile_error!("`export_streaming_http_handler!` requires enabling the `wasi-http` feature on `cordis-package-sdk`");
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

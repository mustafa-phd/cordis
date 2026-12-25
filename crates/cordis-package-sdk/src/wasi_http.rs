//! Ergonomic WASI HTTP (`wasi:http@0.2.0`) guest request/response wrappers, traits, and macros.
//!
//! Core types (`Request`, `Response`, `Method`, `Scheme`, `IntoResponse`, `HttpHandler`,
//! `HttpError`) work in `#![no_std]` + `alloc` environments and on native hosts.
//! Enable the `wasi-http` feature on `wasm32` targets to bind `wasi:http/proxy@0.2.0`
//! via `wit-bindgen`.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::str::Utf8Error;

use cordis_package_wasm::wire::codec::{GuestError, decode, encode};
use cordis_package_wasm::wire::services::http::{find_http_header, http_header_values, push_http_header, remove_http_header, set_http_header, validate_http_headers};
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
  pub fn parse(method: &str) -> Self {
    if method.eq_ignore_ascii_case("GET") {
      Self::Get
    } else if method.eq_ignore_ascii_case("HEAD") {
      Self::Head
    } else if method.eq_ignore_ascii_case("POST") {
      Self::Post
    } else if method.eq_ignore_ascii_case("PUT") {
      Self::Put
    } else if method.eq_ignore_ascii_case("DELETE") {
      Self::Delete
    } else if method.eq_ignore_ascii_case("CONNECT") {
      Self::Connect
    } else if method.eq_ignore_ascii_case("OPTIONS") {
      Self::Options
    } else if method.eq_ignore_ascii_case("TRACE") {
      Self::Trace
    } else if method.eq_ignore_ascii_case("PATCH") {
      Self::Patch
    } else {
      Self::Other(String::from(method))
    }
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

/// Ergonomic HTTP request representation for both incoming handlers and outgoing calls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
  pub method: Method,
  pub path_with_query: String,
  pub scheme: Option<Scheme>,
  pub authority: Option<String>,
  pub headers: Vec<(String, String)>,
  pub body: Vec<u8>,
}

impl Request {
  pub fn new(method: Method, path_with_query: impl Into<String>) -> Self {
    Self { method, path_with_query: path_with_query.into(), scheme: None, authority: None, headers: Vec::new(), body: Vec::new() }
  }

  pub fn get(path_with_query: impl Into<String>) -> Self {
    Self::new(Method::Get, path_with_query)
  }

  pub fn head(path_with_query: impl Into<String>) -> Self {
    Self::new(Method::Head, path_with_query)
  }

  pub fn post(path_with_query: impl Into<String>) -> Self {
    Self::new(Method::Post, path_with_query)
  }

  pub fn put(path_with_query: impl Into<String>) -> Self {
    Self::new(Method::Put, path_with_query)
  }

  pub fn patch(path_with_query: impl Into<String>) -> Self {
    Self::new(Method::Patch, path_with_query)
  }

  pub fn delete(path_with_query: impl Into<String>) -> Self {
    Self::new(Method::Delete, path_with_query)
  }

  pub fn options(path_with_query: impl Into<String>) -> Self {
    Self::new(Method::Options, path_with_query)
  }

  pub fn scheme(mut self, scheme: Scheme) -> Self {
    self.scheme = Some(scheme);
    self
  }

  pub fn authority(mut self, authority: impl Into<String>) -> Self {
    self.authority = Some(authority.into());
    self
  }

  pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
    push_http_header(&mut self.headers, name, value);
    self
  }

  pub fn set_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
    set_http_header(&mut self.headers, name, value);
    self
  }

  pub fn remove_header(mut self, name: &str) -> Self {
    remove_http_header(&mut self.headers, name);
    self
  }

  pub fn headers<I, K, V>(mut self, headers: I) -> Self
  where
    I: IntoIterator<Item = (K, V)>,
    K: Into<String>,
    V: Into<String>,
  {
    for (k, v) in headers {
      push_http_header(&mut self.headers, k, v);
    }
    self
  }

  pub fn body(mut self, body: impl Into<Vec<u8>>) -> Self {
    self.body = body.into();
    self
  }

  pub fn body_text(mut self, body: impl Into<String>) -> Self {
    if find_http_header(&self.headers, "content-type").is_none() {
      push_http_header(&mut self.headers, "content-type", TEXT_CONTENT_TYPE);
    }
    self.body = body.into().into_bytes();
    self
  }

  pub fn body_json(mut self, json: impl Into<String>) -> Self {
    if find_http_header(&self.headers, "content-type").is_none() {
      push_http_header(&mut self.headers, "content-type", JSON_CONTENT_TYPE);
    }
    self.body = json.into().into_bytes();
    self
  }

  pub fn body_postcard<T: Serialize + ?Sized>(mut self, value: &T) -> Result<Self, HttpError> {
    let encoded = encode(value)?;
    if find_http_header(&self.headers, "content-type").is_none() {
      push_http_header(&mut self.headers, "content-type", POSTCARD_CONTENT_TYPE);
    }
    self.body = encoded;
    Ok(self)
  }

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
  pub fn query_param(&self, name: &str) -> Option<&str> {
    let query = self.query()?;
    for pair in query.split('&') {
      if pair.is_empty() {
        continue;
      }
      let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
      if k == name {
        return Some(v);
      }
    }
    None
  }

  pub fn scheme_ref(&self) -> Option<&Scheme> {
    self.scheme.as_ref()
  }

  pub fn authority_str(&self) -> Option<&str> {
    self.authority.as_deref()
  }

  pub fn headers_slice(&self) -> &[(String, String)] {
    &self.headers
  }

  pub fn header_value(&self, name: &str) -> Option<&str> {
    find_http_header(&self.headers, name)
  }

  pub fn header_values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
    http_header_values(&self.headers, name)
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

  pub fn validate_headers(&self) -> Result<(), &'static str> {
    validate_http_headers(&self.headers)
  }
}

/// Ergonomic HTTP response representation for incoming handlers and outgoing responses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
  pub status: u16,
  pub headers: Vec<(String, String)>,
  pub body: Vec<u8>,
}

impl Response {
  pub fn new(status: u16, body: impl Into<Vec<u8>>) -> Self {
    Self { status, headers: Vec::new(), body: body.into() }
  }

  pub fn ok(body: impl Into<Vec<u8>>) -> Self {
    Self::new(200, body)
  }

  pub fn created(body: impl Into<Vec<u8>>) -> Self {
    Self::new(201, body)
  }

  pub fn no_content() -> Self {
    Self { status: 204, headers: Vec::new(), body: Vec::new() }
  }

  pub fn text(body: impl Into<String>) -> Self {
    Self { status: 200, headers: vec![(String::from("content-type"), String::from(TEXT_CONTENT_TYPE))], body: body.into().into_bytes() }
  }

  pub fn html(body: impl Into<String>) -> Self {
    Self { status: 200, headers: vec![(String::from("content-type"), String::from(HTML_CONTENT_TYPE))], body: body.into().into_bytes() }
  }

  pub fn json(body: impl Into<String>) -> Self {
    Self { status: 200, headers: vec![(String::from("content-type"), String::from(JSON_CONTENT_TYPE))], body: body.into().into_bytes() }
  }

  pub fn json_bytes(body: impl Into<Vec<u8>>) -> Self {
    Self { status: 200, headers: vec![(String::from("content-type"), String::from(JSON_CONTENT_TYPE))], body: body.into() }
  }

  pub fn bytes(body: impl Into<Vec<u8>>) -> Self {
    Self { status: 200, headers: vec![(String::from("content-type"), String::from(BYTES_CONTENT_TYPE))], body: body.into() }
  }

  pub fn postcard<T: Serialize + ?Sized>(status: u16, value: &T) -> Result<Self, HttpError> {
    let encoded = encode(value)?;
    Ok(Self { status, headers: vec![(String::from("content-type"), String::from(POSTCARD_CONTENT_TYPE))], body: encoded })
  }

  pub fn ok_postcard<T: Serialize + ?Sized>(value: &T) -> Result<Self, HttpError> {
    Self::postcard(200, value)
  }

  pub fn redirect(status: u16, location: impl Into<String>) -> Self {
    Self { status, headers: vec![(String::from("location"), location.into())], body: Vec::new() }
  }

  pub fn bad_request(message: impl Into<String>) -> Self {
    Self::text(message).status(400)
  }

  pub fn unauthorized(message: impl Into<String>) -> Self {
    Self::text(message).status(401)
  }

  pub fn forbidden(message: impl Into<String>) -> Self {
    Self::text(message).status(403)
  }

  pub fn not_found(message: impl Into<String>) -> Self {
    Self::text(message).status(404)
  }

  pub fn method_not_allowed(message: impl Into<String>) -> Self {
    Self::text(message).status(405)
  }

  pub fn payload_too_large(message: impl Into<String>) -> Self {
    Self::text(message).status(413)
  }

  pub fn internal_error(message: impl Into<String>) -> Self {
    Self::text(message).status(500)
  }

  pub fn status(mut self, status: u16) -> Self {
    self.status = status;
    self
  }

  pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
    push_http_header(&mut self.headers, name, value);
    self
  }

  pub fn set_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
    set_http_header(&mut self.headers, name, value);
    self
  }

  pub fn remove_header(mut self, name: &str) -> Self {
    remove_http_header(&mut self.headers, name);
    self
  }

  pub fn headers<I, K, V>(mut self, headers: I) -> Self
  where
    I: IntoIterator<Item = (K, V)>,
    K: Into<String>,
    V: Into<String>,
  {
    for (k, v) in headers {
      push_http_header(&mut self.headers, k, v);
    }
    self
  }

  pub fn body(mut self, body: impl Into<Vec<u8>>) -> Self {
    self.body = body.into();
    self
  }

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

  pub fn headers_slice(&self) -> &[(String, String)] {
    &self.headers
  }

  pub fn header_value(&self, name: &str) -> Option<&str> {
    find_http_header(&self.headers, name)
  }

  pub fn header_values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
    http_header_values(&self.headers, name)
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

  pub fn validate_headers(&self) -> Result<(), &'static str> {
    validate_http_headers(&self.headers)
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

/// Sends an outgoing HTTP request using WASI `wasi:http/outgoing-handler@0.2.0` (or the native test hook).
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

#[cfg(all(target_arch = "wasm32", feature = "wasi-http"))]
mod imp {
  use super::*;
  use crate::wasi_http::wit::wasi::http::{outgoing_handler, types};
  use crate::wasi_http::wit::wasi::io::streams::{InputStream, StreamError};

  const WASI_WRITE_CHUNK_BYTES: usize = 4096;
  const WASI_READ_CHUNK_BYTES: usize = 65_536;

  fn from_wit_method(m: types::Method) -> Method {
    match m {
      types::Method::Get => Method::Get,
      types::Method::Head => Method::Head,
      types::Method::Post => Method::Post,
      types::Method::Put => Method::Put,
      types::Method::Delete => Method::Delete,
      types::Method::Connect => Method::Connect,
      types::Method::Options => Method::Options,
      types::Method::Trace => Method::Trace,
      types::Method::Patch => Method::Patch,
      types::Method::Other(s) => Method::Other(s),
    }
  }

  fn to_wit_method(m: &Method) -> types::Method {
    match m {
      Method::Get => types::Method::Get,
      Method::Head => types::Method::Head,
      Method::Post => types::Method::Post,
      Method::Put => types::Method::Put,
      Method::Delete => types::Method::Delete,
      Method::Connect => types::Method::Connect,
      Method::Options => types::Method::Options,
      Method::Trace => types::Method::Trace,
      Method::Patch => types::Method::Patch,
      Method::Other(s) => types::Method::Other(s.clone()),
    }
  }

  fn from_wit_scheme(s: types::Scheme) -> Scheme {
    match s {
      types::Scheme::Http => Scheme::Http,
      types::Scheme::Https => Scheme::Https,
      types::Scheme::Other(other) => Scheme::Other(other),
    }
  }

  fn to_wit_scheme(s: &Scheme) -> types::Scheme {
    match s {
      Scheme::Http => types::Scheme::Http,
      Scheme::Https => types::Scheme::Https,
      Scheme::Other(other) => types::Scheme::Other(other.clone()),
    }
  }

  fn decode_headers(fields: &types::Fields) -> Vec<(String, String)> {
    fields.entries().into_iter().map(|(k, v)| (k, String::from_utf8_lossy(&v).into_owned())).collect()
  }

  fn encode_headers(headers: &[(String, String)]) -> Result<types::Fields, HttpError> {
    let entries: Vec<(String, Vec<u8>)> = headers.iter().map(|(k, v)| (k.clone(), v.as_bytes().to_vec())).collect();
    types::Fields::from_list(&entries).map_err(|e| HttpError::InvalidHeader(format!("{e:?}")))
  }

  fn read_bounded_stream(stream: &InputStream, max_bytes: usize) -> Result<Vec<u8>, HttpError> {
    let mut out = Vec::new();
    loop {
      let remaining = max_bytes.saturating_sub(out.len());
      let to_read = remaining.saturating_add(1).min(WASI_READ_CHUNK_BYTES) as u64;
      match stream.blocking_read(to_read) {
        Ok(chunk) => {
          if chunk.is_empty() {
            continue;
          }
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
        Err(StreamError::Closed) => return Ok(out),
        Err(StreamError::LastOperationFailed(err)) => return Err(HttpError::Transport(err.to_debug_string())),
      }
    }
  }

  fn read_incoming_body(body: types::IncomingBody, max_bytes: usize) -> Result<Vec<u8>, HttpError> {
    let stream = body.stream().map_err(|()| HttpError::Transport(String::from("failed to open incoming HTTP body stream")))?;
    let bytes = read_bounded_stream(&stream, max_bytes);
    drop(stream);
    let _trailers = types::IncomingBody::finish(body);
    bytes
  }

  fn write_outgoing_body(body: types::OutgoingBody, payload: &[u8]) -> Result<(), HttpError> {
    if !payload.is_empty() {
      let stream = body.write().map_err(|()| HttpError::Transport(String::from("failed to open outgoing HTTP body stream")))?;
      for chunk in payload.chunks(WASI_WRITE_CHUNK_BYTES) {
        stream.blocking_write_and_flush(chunk).map_err(|e| match e {
          StreamError::Closed => HttpError::Transport(String::from("outgoing HTTP body stream closed unexpectedly")),
          StreamError::LastOperationFailed(err) => HttpError::Transport(err.to_debug_string()),
        })?;
      }
      drop(stream);
    }
    types::OutgoingBody::finish(body, None).map_err(|e| HttpError::Transport(format!("{e:?}")))
  }

  fn write_response_out(response_out: types::ResponseOutparam, resp: Response) {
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

  pub(crate) fn handle_incoming<H: HttpHandler>(request: types::IncomingRequest, response_out: types::ResponseOutparam) {
    let method = from_wit_method(request.method());
    let path_with_query = request.path_with_query().unwrap_or_else(|| String::from("/"));
    let scheme = request.scheme().map(from_wit_scheme);
    let authority = request.authority();
    let headers = decode_headers(&request.headers());
    let max_body = H::max_request_body_bytes();

    let body = match request.consume() {
      Ok(incoming_body) => match read_incoming_body(incoming_body, max_body) {
        Ok(bytes) => bytes,
        Err(HttpError::BodyTooLarge { size, limit }) => {
          write_response_out(response_out, Response::payload_too_large(format!("HTTP request body size {size} bytes exceeds limit of {limit} bytes")));
          return;
        }
        Err(err) => {
          write_response_out(response_out, Response::internal_error(err.to_string()));
          return;
        }
      },
      Err(()) => {
        write_response_out(response_out, Response::internal_error("failed to consume incoming HTTP request body"));
        return;
      }
    };

    let req = Request { method, path_with_query, scheme, authority, headers, body };
    let resp = H::handle(req).into_response();
    write_response_out(response_out, resp);
  }

  pub(crate) fn send_outgoing(request: &Request, options: Option<&RequestOptions>, max_response_bytes: usize) -> Result<Response, HttpError> {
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

    let out_body = out_req.body().map_err(|()| HttpError::Transport(String::from("failed to acquire outgoing HTTP request body")))?;
    write_outgoing_body(out_body, &request.body)?;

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

    let future = outgoing_handler::handle(out_req, wit_opts).map_err(|e| HttpError::Transport(format!("{e:?}")))?;
    let pollable = future.subscribe();
    pollable.block();
    drop(pollable);

    let incoming_resp = match future.get() {
      Some(Ok(Ok(resp))) => resp,
      Some(Ok(Err(err))) => return Err(HttpError::Transport(format!("{err:?}"))),
      Some(Err(())) => return Err(HttpError::Transport(String::from("outgoing HTTP response already consumed"))),
      None => return Err(HttpError::Transport(String::from("outgoing HTTP response not ready after block"))),
    };

    let status = incoming_resp.status();
    let headers = decode_headers(&incoming_resp.headers());
    let incoming_body = incoming_resp.consume().map_err(|()| HttpError::Transport(String::from("failed to consume incoming HTTP response body")))?;
    let body = read_incoming_body(incoming_body, max_response_bytes)?;
    Ok(Response { status, headers, body })
  }
}

#[cfg(all(not(target_arch = "wasm32"), feature = "std"))]
mod imp {
  use super::*;
  use alloc::boxed::Box;
  use core::cell::Cell;

  type OutgoingHandler = Box<dyn FnMut(&Request, Option<&RequestOptions>) -> Result<Response, HttpError>>;

  std::thread_local! {
    static OUTGOING_HANDLER: Cell<Option<OutgoingHandler>> = const { Cell::new(None) };
  }

  struct RestoreOutgoingHandler(Option<OutgoingHandler>);
  impl Drop for RestoreOutgoingHandler {
    fn drop(&mut self) {
      OUTGOING_HANDLER.with(|cell| cell.set(self.0.take()));
    }
  }

  /// Installs a thread-local native outgoing HTTP handler for the duration of `f`.
  pub fn with_outgoing_handler<F, R>(handler: F, f: impl FnOnce() -> R) -> R
  where
    F: FnMut(&Request, Option<&RequestOptions>) -> Result<Response, HttpError> + 'static,
  {
    let prev = OUTGOING_HANDLER.with(|cell| cell.replace(Some(Box::new(handler))));
    let _guard = RestoreOutgoingHandler(prev);
    f()
  }

  pub(crate) fn send_outgoing(request: &Request, options: Option<&RequestOptions>, max_response_bytes: usize) -> Result<Response, HttpError> {
    let Some(mut handler) = OUTGOING_HANDLER.with(Cell::take) else {
      return Err(HttpError::Unsupported("wasi:http/outgoing-handler@0.2.0 is only available on wasm32 targets with the `wasi-http` feature"));
    };
    let result = handler(request, options);
    OUTGOING_HANDLER.with(|cell| {
      if let Some(existing) = cell.replace(Some(handler)) {
        cell.set(Some(existing));
      }
    });
    let resp = result?;
    if resp.body.len() > max_response_bytes {
      return Err(HttpError::BodyTooLarge { size: resp.body.len(), limit: max_response_bytes });
    }
    Ok(resp)
  }
}

#[cfg(not(any(all(target_arch = "wasm32", feature = "wasi-http"), all(not(target_arch = "wasm32"), feature = "std"))))]
mod imp {
  use super::*;

  pub(crate) fn send_outgoing(_request: &Request, _options: Option<&RequestOptions>, _max_response_bytes: usize) -> Result<Response, HttpError> {
    Err(HttpError::Unsupported("wasi:http/outgoing-handler@0.2.0 requires wasm32 with the `wasi-http` feature"))
  }
}

#[cfg(all(not(target_arch = "wasm32"), feature = "std"))]
pub use imp::with_outgoing_handler;

/// Internal bridge invoked by [`crate::export_http_handler!`].
#[cfg(all(target_arch = "wasm32", feature = "wasi-http"))]
#[doc(hidden)]
pub fn __handle_wasi_incoming<H: HttpHandler>(request: wit::wasi::http::types::IncomingRequest, response_out: wit::wasi::http::types::ResponseOutparam) {
  imp::handle_incoming::<H>(request, response_out);
}

/// Exports an [`HttpHandler`] implementation for `wasi:http/incoming-handler@0.2.0`.
///
/// On `wasm32` targets with the `wasi-http` feature enabled, generates the WASI HTTP
/// component export wiring incoming request decoding, bounded body reads, outgoing
/// headers/status, chunked body writing, and error-to-500/413 conversion.
#[macro_export]
macro_rules! export_http_handler {
  ($handler:ty) => {
    #[cfg(all(target_arch = "wasm32", feature = "wasi-http"))]
    mod __cordis_wasi_http_export {
      use super::*;
      struct __CordisWasiHttpGuest;
      impl $crate::wasi_http::wit::exports::wasi::http::incoming_handler::Guest for __CordisWasiHttpGuest {
        fn handle(request: $crate::wasi_http::wit::wasi::http::types::IncomingRequest, response_out: $crate::wasi_http::wit::wasi::http::types::ResponseOutparam) {
          $crate::wasi_http::__handle_wasi_incoming::<$handler>(request, response_out);
        }
      }
      $crate::wasi_http::wit::export_wasi_http_proxy!(__CordisWasiHttpGuest with_types_in $crate::wasi_http::wit);
    }
  };
}

/// Declares and exports a function-based WASI HTTP (`wasi:http/incoming-handler@0.2.0`) handler.
///
/// Supports three concise forms:
/// - `http_handler!(|req| { ... });` (anonymous handler returning any [`IntoResponse`])
/// - `http_handler!(MyHandler, |req| { ... });` (named handler testable via `dispatch_handler::<MyHandler>`)
/// - `http_handler!(MyHandler, max_body: 65_536, |req| { ... });` (named handler with custom body cap)
#[macro_export]
macro_rules! http_handler {
  ($handler:expr $(,)?) => {
    $crate::http_handler!(__CordisFnHttpHandler, $handler);
  };
  ($name:ident, $handler:expr $(,)?) => {
    struct $name;
    impl $crate::wasi_http::HttpHandler for $name {
      type Response = $crate::wasi_http::Response;
      fn handle(request: $crate::wasi_http::Request) -> $crate::wasi_http::Response {
        let f = $handler;
        $crate::wasi_http::IntoResponse::into_response(f(request))
      }
    }
    $crate::export_http_handler!($name);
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

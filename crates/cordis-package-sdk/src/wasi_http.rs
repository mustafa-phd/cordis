//! Ergonomic WASI HTTP (`wasi:http@0.2.0`) guest request/response wrappers, streaming bodies, traits, and macros.
pub use crate::wasi_router::{RouteHandler, RouteMiddleware, RouteNext, RouteParams, Router, StreamingRouteHandler, StreamingRouteMiddleware, StreamingRouteNext, StreamingRouter};
use alloc::{format, rc::Rc, string::String, string::ToString, vec::Vec};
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
impl_from! { HttpError; GuestError => |e| Self::Codec(e); Utf8Error => |e| Self::Utf8(e.to_string()); String => |e| Self::Other(e); &str => |e| Self::Other(String::from(e)); }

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
    impl_http_header_methods!(@mut header => append(name: impl Into<String>, value: impl Into<String>); set_header => set(name: impl Into<String>, value: impl Into<String>); remove_header => remove(name: &str););
    impl_http_header_methods!(@ref headers_iter() -> HttpHeadersIter<'_> => iter(); header_value(name: &str) -> Option<&str> => get(name); validate_headers() -> Result<(), &'static str> => validate(););
    pub fn headers<I: IntoIterator<Item = (K, V)>, K: Into<String>, V: Into<String>>(mut self, headers: I) -> Self { for (k, v) in headers { self.headers.append(k, v); } self }
    pub fn header_values<'a>(&'a self, name: &'a str) -> HttpHeaderValues<'a> { self.headers.values(name) }
  };
  (@mut $($fn:ident => $op:ident($($a:ident : $t:ty),*);)*) => { $(#[inline] pub fn $fn(mut self, $($a: $t),*) -> Self { self.headers.$op($($a),*); self })* };
  (@ref $($fn:ident($($a:ident : $t:ty),*) -> $ret:ty => $op:ident($($c:expr),*);)*) => { $(pub fn $fn(&self, $($a: $t),*) -> $ret { self.headers.$op($($c),*) })* };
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

macro_rules! impl_status_predicates {
  ($status_fn:ident) => {
    pub const fn $status_fn(&self) -> u16 {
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
#[cfg(feature = "runtime")]
pub(crate) use impl_status_predicates;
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
  let pq = if rem.is_empty() {
    String::from("/")
  } else if rem.starts_with('?') {
    format!("/{rem}")
  } else {
    String::from(rem)
  };
  (Some(scheme), Some(String::from(&rest[..auth_end])), pq)
}

impl<B> Request<B> {
  #[inline]
  pub fn with_body(method: Method, path_with_query: impl Into<String>, body: B) -> Self {
    let input = path_with_query.into();
    let (scheme, authority, path_with_query) = if input.as_bytes().first().is_some_and(u8::is_ascii_alphabetic) { parse_request_target_slow(input) } else { (None, None, input) };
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
  impl_status_predicates!(status_code);
}
macro_rules! impl_response_builders {
  (raw $($rfn:ident => $rcode:literal),+; status $($st_fn:ident => $st_code:literal),+; str $($sfn:ident => $sct:ident),+; bytes $($bfn:ident => $bct:ident),+) => {
    impl Response {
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
  impl_http_body_methods!(body_text, body_postcard);
}
impl_response_builders!(
  raw ok => 200, created => 201;
  status bad_request => 400, unauthorized => 401, forbidden => 403, not_found => 404, method_not_allowed => 405, payload_too_large => 413, internal_error => 500, bad_gateway => 502;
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
macro_rules! impl_into_error_via_http_error {
  ($($ty:ty),+ $(,)?) => { $(impl IntoErrorResponse for $ty { fn into_error_response(self) -> Response { HttpError::from(self).to_response() } })+ };
}
impl_into_error_via_http_error!(HttpError, GuestError, Utf8Error, String, &str);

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
pub fn dispatch_handler<H: HttpHandler>(request: Request) -> Response {
  let limit = H::max_request_body_bytes();
  if request.body.len() > limit {
    return HttpError::RequestBodyTooLarge { size: request.body.len(), limit }.to_response();
  }
  H::handle(request).into_response()
}

fn validate_headers(headers: &HttpHeaders, is_trailer: bool) -> Result<(), HttpError> {
  headers.validate().map_err(|m| HttpError::InvalidHeader(String::from(m)))?;
  for (n, _) in headers.iter() {
    if is_forbidden_http_header(n) {
      return Err(HttpError::InvalidHeader(format!("forbidden HTTP header `{n}`")));
    }
    if is_trailer && is_forbidden_http_trailer(n) {
      return Err(HttpError::InvalidHeader(format!("forbidden HTTP trailer `{n}`")));
    }
  }
  Ok(())
}
fn validate_head(status: u16, headers: &HttpHeaders) -> Result<(), HttpError> {
  if !(100..=599).contains(&status) {
    return Err(HttpError::InvalidStatus(status));
  }
  validate_headers(headers, false)
}

// --- Streaming HTTP request & response bodies ---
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
      if out.is_empty() {
        out = chunk;
      } else {
        out.extend_from_slice(&chunk);
      }
    }
    Ok(out)
  }
}

#[cfg(all(target_arch = "wasm32", feature = "wasi-http"))]
pub struct OutgoingBodyWriter {
  suppress_body: bool,
  stream: Option<wit::wasi::io::streams::OutputStream>,
  body: Option<wit::wasi::http::types::OutgoingBody>,
}
#[cfg(not(all(target_arch = "wasm32", feature = "wasi-http")))]
pub struct OutgoingBodyWriter {
  suppress_body: bool,
  slot: Rc<RefCell<Option<Response>>>,
}
impl OutgoingBodyWriter {
  pub fn write_str(&mut self, text: &str) -> Result<(), HttpError> {
    self.write_chunk(text.as_bytes())
  }
}

#[cfg(all(target_arch = "wasm32", feature = "wasi-http"))]
pub struct ResponseWriter {
  suppress_body: bool,
  outparam: Rc<RefCell<Option<wit::wasi::http::types::ResponseOutparam>>>,
}
#[cfg(not(all(target_arch = "wasm32", feature = "wasi-http")))]
pub struct ResponseWriter {
  suppress_body: bool,
  slot: Rc<RefCell<Option<Response>>>,
}
impl ResponseWriter {
  #[inline]
  pub(crate) fn suppress_body(mut self) -> Self {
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
    validate_head(response.status, &response.headers)?;
    self.send_validated(response.status, response.headers, response.body, trailers)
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

pub fn wait_any(pending: &mut Vec<PendingOutgoingResponse>) -> Result<Option<(usize, OutgoingResponseResult)>, HttpError> {
  if pending.is_empty() {
    return Ok(None);
  }
  let idx = *poll_ready(pending)?.first().ok_or_else(|| HttpError::Transport(String::from("wasi:io/poll returned no ready responses")))?;
  Ok(Some((idx, pending.remove(idx).wait())))
}
pub fn wait_all(mut pending: Vec<PendingOutgoingResponse>) -> Vec<OutgoingResponseResult> {
  let (mut indices, mut results): (Vec<usize>, Vec<Option<OutgoingResponseResult>>) = ((0..pending.len()).collect(), (0..pending.len()).map(|_| None).collect());
  while !pending.is_empty() {
    match poll_ready(&pending) {
      Ok(mut ready) if !ready.is_empty() => {
        ready.sort_unstable_by(|a, b| b.cmp(a));
        ready.dedup();
        let len = pending.len();
        for idx in ready.into_iter().filter(|&i| i < len) {
          results[indices.remove(idx)] = Some(pending.remove(idx).wait());
        }
      }
      outcome => {
        let err = outcome.err().unwrap_or_else(|| HttpError::Transport(String::from("wasi:io/poll returned no ready responses")));
        indices.drain(..).for_each(|i| results[i] = Some(Err(err.clone())));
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
  use crate::wasi_http::wit::wasi::io::{poll, streams::StreamError};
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
  fn set_opt<T>(v: Option<T>, f: impl FnOnce(T) -> Result<(), ()>, msg: &str) -> Result<(), HttpError> {
    v.map(|x| wit_ok(f(x), msg)).transpose().map(|_| ())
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
    let lim = |l: u64| usize::try_from(l).unwrap_or(usize::MAX);
    match code {
      E::HttpRequestBodySize(Some(l)) => HttpError::RequestBodyTooLarge { size: lim(*l).saturating_add(1), limit: lim(*l) },
      E::HttpRequestBodySize(None) => HttpError::PayloadTooLarge,
      E::HttpResponseBodySize(Some(l)) => HttpError::BodyTooLarge { size: lim(*l).saturating_add(1), limit: lim(*l) },
      E::HttpResponseBodySize(None) => HttpError::BodyTooLarge { size: 0, limit: 0 },
      E::ConnectionReadTimeout | E::HttpResponseTimeout | E::ConnectionTimeout => transport("HTTP stream timed out"),
      E::HttpProtocolError => transport("HTTP stream protocol error"),
      E::HttpResponseIncomplete => transport("HTTP stream incomplete"),
      E::ConnectionTerminated | E::ConnectionRefused => transport("HTTP connection error"),
      other => HttpError::Transport(format!("{other:?}")),
    }
  }
  impl IncomingBodyStream {
    pub fn next_chunk(&mut self, max_bytes: usize) -> Result<Option<Vec<u8>>, HttpError> {
      let Some(st) = self.stream.as_ref() else { return Ok(None) };
      loop {
        match st.blocking_read(max_bytes.clamp(1, WASI_CHUNK_BYTES) as u64) {
          Ok(c) if c.is_empty() => continue,
          Ok(c) => return Ok(Some(c)),
          Err(StreamError::Closed) => {
            self.stream = None;
            self.future_trailers = self.body.take().map(types::IncomingBody::finish);
            return Ok(None);
          }
          Err(StreamError::LastOperationFailed(err)) => return Err(map_io_error(&err)),
        }
      }
    }
    pub fn trailers(&mut self) -> Result<Option<HttpHeaders>, HttpError> {
      if self.stream.is_some() || self.body.is_some() {
        return Err(transport("cannot read HTTP trailers before body stream reaches EOF"));
      }
      if let Some(cached) = &self.trailers {
        return cached.clone();
      }
      let Some(fut) = self.future_trailers.as_ref() else { return Ok(None) };
      fut.subscribe().block();
      let outcome = fut
        .get()
        .ok_or_else(|| transport("incoming HTTP trailers not ready after block"))?
        .map_err(|()| transport("incoming HTTP trailers already consumed"))
        .and_then(|r| r.map_err(|e| map_error_code(&e)))
        .map(|f| f.map(|f| decode_headers(&f)).filter(|h| !h.is_empty()));
      self.future_trailers = None;
      self.trailers = Some(outcome.clone());
      outcome
    }
  }
  impl Drop for IncomingBodyStream {
    fn drop(&mut self) {
      let _ = (self.stream.take(), self.future_trailers.take(), self.body.take().map(types::IncomingBody::finish));
    }
  }

  impl OutgoingBodyWriter {
    pub fn write_chunk(&mut self, mut rem: &[u8]) -> Result<(), HttpError> {
      if rem.is_empty() || self.suppress_body {
        return Ok(());
      }
      let st = self.stream.as_ref().ok_or_else(|| transport("outgoing HTTP body stream already finished"))?;
      let werr = |e: StreamError| match e {
        StreamError::Closed => transport("outgoing HTTP body stream closed unexpectedly"),
        StreamError::LastOperationFailed(e) => map_io_error(&e),
      };
      while !rem.is_empty() {
        let avail = st.check_write().map_err(werr)?;
        if avail == 0 {
          st.subscribe().block();
        } else {
          let n = usize::try_from(avail).unwrap_or(usize::MAX).min(WASI_CHUNK_BYTES).min(rem.len());
          st.write(&rem[..n]).map_err(werr)?;
          rem = &rem[n..];
        }
      }
      st.blocking_flush().map_err(werr)
    }
    pub fn finish(mut self) -> Result<(), HttpError> {
      self.finish_encoded(None)
    }
    pub fn finish_with_trailers(mut self, trailers: impl Into<HttpHeaders>) -> Result<(), HttpError> {
      let trailers = trailers.into();
      validate_headers(&trailers, true)?;
      let encoded = (!self.suppress_body && !trailers.is_empty()).then(|| encode_headers(&trailers)).transpose()?;
      self.finish_encoded(encoded)
    }
    fn finish_encoded(&mut self, encoded: Option<types::Fields>) -> Result<(), HttpError> {
      self.stream = None;
      self.body.take().map(|b| types::OutgoingBody::finish(b, encoded).map_err(|e| map_error_code(&e))).transpose().map(|_| ())
    }
  }

  impl ResponseWriter {
    pub(super) fn start_validated(self, status: u16, headers: HttpHeaders) -> Result<OutgoingBodyWriter, HttpError> {
      const CONSUMED: &str = "response-outparam already consumed";
      if self.outparam.borrow().is_none() {
        return Err(transport(CONSUMED));
      }
      let out_resp = types::OutgoingResponse::new(encode_headers(&headers)?);
      out_resp.set_status_code(status).map_err(|()| HttpError::InvalidStatus(status))?;
      let body = wit_ok(out_resp.body(), "failed to acquire outgoing HTTP response body")?;
      let stream = wit_ok(body.write(), "failed to open outgoing HTTP response stream")?;
      types::ResponseOutparam::set(self.outparam.borrow_mut().take().ok_or_else(|| transport(CONSUMED))?, Ok(out_resp));
      Ok(OutgoingBodyWriter { suppress_body: self.suppress_body, body: Some(body), stream: Some(stream) })
    }
    pub(super) fn send_validated(self, status: u16, headers: HttpHeaders, body: Vec<u8>, trailers: Option<HttpHeaders>) -> Result<(), HttpError> {
      let encoded = (!self.suppress_body).then_some(trailers).flatten().as_ref().map(encode_headers).transpose()?;
      let mut writer = self.start_validated(status, headers)?;
      writer.write_chunk(&body)?;
      writer.finish_encoded(encoded)
    }
  }

  fn write_response_out(response_out: types::ResponseOutparam, resp: Response, suppress_body: bool) {
    let slot = Rc::new(RefCell::new(Some(response_out)));
    if let Err(err) = (ResponseWriter { suppress_body, outparam: Rc::clone(&slot) }).send(resp)
      && let Some(out) = slot.borrow_mut().take()
    {
      let _ = (ResponseWriter { suppress_body, outparam: Rc::new(RefCell::new(Some(out))) }).send(Response::internal_error(err.to_string()));
    }
  }
  fn dispatch_incoming(r: types::IncomingRequest, response_out: types::ResponseOutparam, run: impl FnOnce(StreamingRequest, types::ResponseOutparam, bool)) {
    let (method, path_with_query, scheme, authority, headers) =
      (from_wit_method(r.method()), r.path_with_query().unwrap_or_else(|| String::from("/")), r.scheme().map(from_wit_scheme), r.authority(), decode_headers(&r.headers()));
    let is_head = method == Method::Head;
    let body = match r.consume().map_err(|()| "failed to consume incoming HTTP request body").and_then(|b| {
      b.stream().map(|s| IncomingBodyStream { is_request: true, stream: Some(s), body: Some(b), future_trailers: None, trailers: None }).map_err(|()| "failed to open incoming HTTP body stream")
    }) {
      Ok(b) => b,
      Err(msg) => return write_response_out(response_out, Response::internal_error(msg), is_head),
    };
    run(StreamingRequest { method, path_with_query, scheme, authority, headers, body }, response_out, is_head);
  }
  pub fn handle_incoming<H: HttpHandler>(request: types::IncomingRequest, response_out: types::ResponseOutparam) {
    dispatch_incoming(request, response_out, |mut req, out, is_head| {
      let resp = req.body.read_to_end(H::max_request_body_bytes()).map_or_else(
        |e| e.to_response(),
        |body| H::handle(Request { method: req.method, path_with_query: req.path_with_query, scheme: req.scheme, authority: req.authority, headers: req.headers, body }).into_response(),
      );
      write_response_out(out, resp, is_head);
    });
  }
  pub fn handle_streaming_incoming<H: StreamingHttpHandler>(request: types::IncomingRequest, response_out: types::ResponseOutparam) {
    dispatch_incoming(request, response_out, |req, out, is_head| {
      let slot = Rc::new(RefCell::new(Some(out)));
      let res = H::handle(req, ResponseWriter { suppress_body: false, outparam: Rc::clone(&slot) });
      if let Some(out) = slot.borrow_mut().take() {
        write_response_out(out, res.err().map_or_else(|| Response::internal_error("streaming HTTP handler returned without starting a response"), |e| e.to_response()), is_head);
      }
    });
  }
  fn build_outgoing_request(request: &Request, options: Option<&RequestOptions>) -> Result<(types::OutgoingRequest, Option<types::RequestOptions>), HttpError> {
    let out_req = types::OutgoingRequest::new(encode_headers(&request.headers)?);
    wit_ok(out_req.set_method(&to_wit_method(&request.method)), "invalid outgoing HTTP method")?;
    wit_ok(out_req.set_path_with_query(Some(&request.path_with_query)), "invalid outgoing HTTP path")?;
    set_opt(request.scheme.as_ref(), |s| out_req.set_scheme(Some(&to_wit_scheme(s))), "invalid outgoing HTTP scheme")?;
    set_opt(request.authority.as_deref(), |a| out_req.set_authority(Some(a)), "invalid outgoing HTTP authority")?;
    let wit_opts = options
      .map(|opts| {
        let o = types::RequestOptions::new();
        set_opt(opts.connect_timeout_ns, |d| o.set_connect_timeout(Some(d)), "failed to set connect timeout")?;
        set_opt(opts.first_byte_timeout_ns, |d| o.set_first_byte_timeout(Some(d)), "failed to set first-byte timeout")?;
        set_opt(opts.between_bytes_timeout_ns, |d| o.set_between_bytes_timeout(Some(d)), "failed to set between-bytes timeout")?;
        Ok::<_, HttpError>(o)
      })
      .transpose()?;
    Ok((out_req, wit_opts))
  }
  const AWAITED: &str = "pending outgoing HTTP response already awaited";
  impl PendingOutgoingResponse {
    pub fn is_ready(&self) -> Result<bool, HttpError> {
      Ok(self.future.as_ref().is_some_and(|fut| fut.subscribe().ready()))
    }
    pub fn try_take(&mut self) -> Result<Option<StreamingResponse>, HttpError> {
      let Some(fut) = self.future.as_ref() else { return Err(transport(AWAITED)) };
      let Some(res) = fut.get() else { return Ok(None) };
      self.future = None;
      let resp = res.map_err(|()| transport("outgoing HTTP response already consumed"))?.map_err(|e| map_error_code(&e))?;
      let (status, headers) = (resp.status(), decode_headers(&resp.headers()));
      let b = wit_ok(resp.consume(), "failed to consume incoming HTTP response body")?;
      let s = wit_ok(b.stream(), "failed to open incoming HTTP response body stream")?;
      Ok(Some(StreamingResponse { status, headers, body: IncomingBodyStream { is_request: false, stream: Some(s), body: Some(b), future_trailers: None, trailers: None }, trailers: None }))
    }
    pub fn wait(mut self) -> Result<StreamingResponse, HttpError> {
      self.future.as_ref().ok_or_else(|| transport(AWAITED))?.subscribe().block();
      self.try_take()?.ok_or_else(|| transport("outgoing HTTP response not ready after block"))
    }
  }
  pub(super) fn poll_ready_impl(pending: &[PendingOutgoingResponse]) -> Result<Vec<usize>, HttpError> {
    let pollables: Vec<_> = pending.iter().map(|i| i.future.as_ref().ok_or_else(|| transport(AWAITED)).map(|f| f.subscribe())).collect::<Result<_, _>>()?;
    let ready = poll::poll(&pollables.iter().collect::<Vec<_>>());
    drop(pollables);
    Ok(ready.into_iter().map(|i| i as usize).filter(|&i| i < pending.len()).collect())
  }
  pub(super) fn start_request_impl(request: &Request, options: Option<&RequestOptions>) -> Result<PendingOutgoingResponse, HttpError> {
    if !request.body.is_empty() {
      let (mut writer, pending) = start_streaming_impl(request, options)?;
      writer.write_chunk(&request.body)?;
      return writer.finish().map(|()| pending);
    }
    let (out_req, wit_opts) = build_outgoing_request(request, options)?;
    Ok(PendingOutgoingResponse { future: Some(outgoing_handler::handle(out_req, wit_opts).map_err(|e| map_error_code(&e))?) })
  }
  pub(super) fn start_streaming_impl(request: &Request, options: Option<&RequestOptions>) -> Result<(OutgoingBodyWriter, PendingOutgoingResponse), HttpError> {
    let (out_req, wit_opts) = build_outgoing_request(request, options)?;
    let out_body = wit_ok(out_req.body(), "failed to acquire outgoing HTTP request body")?;
    let stream = wit_ok(out_body.write(), "failed to open outgoing HTTP request stream")?;
    let future = outgoing_handler::handle(out_req, wit_opts).map_err(|e| map_error_code(&e))?;
    Ok((OutgoingBodyWriter { suppress_body: false, stream: Some(stream), body: Some(out_body) }, PendingOutgoingResponse { future: Some(future) }))
  }
}

#[cfg(not(all(target_arch = "wasm32", feature = "wasi-http")))]
mod imp {
  use super::*;
  impl IncomingBodyStream {
    pub fn from_request_bytes(data: impl Into<Vec<u8>>) -> Self {
      Self { is_request: true, data: data.into(), offset: 0, eof: false, trailers: None }
    }
    pub fn from_response_bytes(data: impl Into<Vec<u8>>) -> Self {
      Self { is_request: false, data: data.into(), offset: 0, eof: false, trailers: None }
    }
    pub fn with_trailers(mut self, trailers: impl Into<HttpHeaders>) -> Self {
      self.trailers = Some(trailers.into()).filter(|t| !t.is_empty());
      self
    }
    pub fn next_chunk(&mut self, max_bytes: usize) -> Result<Option<Vec<u8>>, HttpError> {
      if self.offset >= self.data.len() {
        self.eof = true;
        return Ok(None);
      }
      let max_bytes = max_bytes.max(1);
      if self.offset == 0 && max_bytes >= self.data.len() {
        return Ok(Some(core::mem::take(&mut self.data)));
      }
      let n = (self.data.len() - self.offset).min(max_bytes);
      self.offset += n;
      Ok(Some(self.data[self.offset - n..self.offset].to_vec()))
    }
    pub fn trailers(&mut self) -> Result<Option<HttpHeaders>, HttpError> {
      if !self.eof {
        return Err(HttpError::Transport(String::from("cannot read HTTP trailers before body stream reaches EOF")));
      }
      Ok(self.trailers.clone())
    }
  }
  impl OutgoingBodyWriter {
    pub fn write_chunk(&mut self, chunk: &[u8]) -> Result<(), HttpError> {
      if !chunk.is_empty() && !self.suppress_body {
        self.slot.borrow_mut().as_mut().ok_or_else(|| HttpError::Transport(String::from("outgoing HTTP body stream already finished")))?.body.extend_from_slice(chunk);
      }
      Ok(())
    }
    pub fn finish(self) -> Result<(), HttpError> {
      Ok(())
    }
    pub fn finish_with_trailers(self, trailers: impl Into<HttpHeaders>) -> Result<(), HttpError> {
      let trailers = trailers.into();
      validate_headers(&trailers, true)?;
      if let Some(resp) = self.slot.borrow_mut().as_mut() {
        resp.trailers = (!self.suppress_body && !trailers.is_empty()).then_some(trailers);
      }
      Ok(())
    }
  }
  impl ResponseWriter {
    pub(super) fn start_validated(self, status: u16, headers: HttpHeaders) -> Result<OutgoingBodyWriter, HttpError> {
      *self.slot.borrow_mut() = Some(Response { status, headers, body: Vec::new(), trailers: None });
      Ok(OutgoingBodyWriter { suppress_body: self.suppress_body, slot: self.slot })
    }
    pub(super) fn send_validated(self, status: u16, headers: HttpHeaders, body: Vec<u8>, trailers: Option<HttpHeaders>) -> Result<(), HttpError> {
      *self.slot.borrow_mut() =
        Some(Response { status, headers, body: if self.suppress_body { Vec::new() } else { body }, trailers: (!self.suppress_body).then_some(trailers).flatten().filter(|t| !t.is_empty()) });
      Ok(())
    }
  }
  macro_rules! unsup_outgoing {
    ($($vis:vis fn $name:ident ($($args:tt)*) -> $ret:ty;)*) => { $($vis fn $name($($args)*) -> Result<$ret, HttpError> { Err(HttpError::Unsupported(UNSUPPORTED_OUTGOING)) })* };
  }
  impl PendingOutgoingResponse {
    unsup_outgoing! {
      pub fn is_ready(&self) -> bool;
      pub fn try_take(&mut self) -> Option<StreamingResponse>;
      pub fn wait(self) -> StreamingResponse;
    }
  }
  unsup_outgoing! {
    pub(super) fn poll_ready_impl(_p: &[PendingOutgoingResponse]) -> Vec<usize>;
    pub(super) fn start_request_impl(_r: &Request, _o: Option<&RequestOptions>) -> PendingOutgoingResponse;
    pub(super) fn start_streaming_impl(_r: &Request, _o: Option<&RequestOptions>) -> (OutgoingBodyWriter, PendingOutgoingResponse);
  }
}

pub fn poll_ready(pending: &[PendingOutgoingResponse]) -> Result<Vec<usize>, HttpError> {
  if pending.is_empty() { Ok(Vec::new()) } else { imp::poll_ready_impl(pending) }
}
pub fn start_request_with_options(request: &Request, options: Option<&RequestOptions>) -> Result<PendingOutgoingResponse, HttpError> {
  request.validate_headers().map_err(|m| HttpError::InvalidHeader(String::from(m)))?;
  imp::start_request_impl(request, options)
}
pub fn start_streaming_request(request: &Request, options: Option<&RequestOptions>) -> Result<(OutgoingBodyWriter, PendingOutgoingResponse), HttpError> {
  request.validate_headers().map_err(|m| HttpError::InvalidHeader(String::from(m)))?;
  imp::start_streaming_impl(request, options)
}

#[cfg(not(all(target_arch = "wasm32", feature = "wasi-http")))]
pub(crate) fn run_in_memory_streaming(r: Request, run: impl FnOnce(StreamingRequest, ResponseWriter) -> Result<(), HttpError>) -> Result<Response, HttpError> {
  let req =
    StreamingRequest { method: r.method, path_with_query: r.path_with_query, scheme: r.scheme, authority: r.authority, headers: r.headers, body: IncomingBodyStream::from_request_bytes(r.body) };
  let slot = Rc::new(RefCell::new(None));
  run(req, ResponseWriter { suppress_body: false, slot: Rc::clone(&slot) })?;
  slot.borrow_mut().take().ok_or_else(|| HttpError::Transport(String::from("streaming HTTP handler returned without starting a response")))
}
#[cfg(not(all(target_arch = "wasm32", feature = "wasi-http")))]
pub fn dispatch_streaming_handler<H: StreamingHttpHandler>(request: Request) -> Result<Response, HttpError> {
  run_in_memory_streaming(request, H::handle)
}

#[cfg(all(target_arch = "wasm32", feature = "wasi-http"))]
#[doc(hidden)]
pub use imp::{handle_incoming as __handle_wasi_incoming, handle_streaming_incoming as __handle_wasi_streaming_incoming};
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
        fn handle(req: $crate::wasi_http::wit::wasi::http::types::IncomingRequest, out: $crate::wasi_http::wit::wasi::http::types::ResponseOutparam) { $crate::wasi_http::$bridge_fn::<$handler>(req, out); }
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
  ($h:ty) => {
    $crate::__export_wasi_http_guest!(
      __cordis_wasi_http_export, __CordisWasiHttpGuest, __handle_wasi_incoming, $h, "`export_http_handler!` requires enabling the `wasi-http` feature on `cordis-package-sdk`"
    );
  };
}
#[macro_export]
macro_rules! export_streaming_http_handler {
  ($h:ty) => {
    $crate::__export_wasi_http_guest!(
      __cordis_wasi_http_streaming_export, __CordisWasiHttpStreamingGuest, __handle_wasi_streaming_incoming, $h,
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
      fn handle(req: $crate::wasi_http::StreamingRequest, resp: $crate::wasi_http::ResponseWriter) -> Result<(), $crate::wasi_http::HttpError> {
        ($handler)(req, resp)
      }
    }
    $crate::export_streaming_http_handler!($name);
  };
}

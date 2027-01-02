//! Ergonomic WASI HTTP (`wasi:http@0.2.0`) guest request/response wrappers, streaming bodies, traits, and macros.
mod error;
mod extensions;
mod extract;
#[cfg(feature = "http")]
mod http_interop;
mod router;
mod transport;
#[cfg(feature = "http")]
pub use ::http;
use alloc::{format, string::String, vec::Vec};
use cordis_package_wasm::wire::codec::{decode, encode};
pub use cordis_package_wasm::wire::services::http::HttpHeaders;
use cordis_package_wasm::wire::services::http::{HttpHeaderValues, HttpHeadersIter};
use cordis_package_wasm::wire::services::server::POSTCARD_CONTENT_TYPE;
use core::{fmt, str::Utf8Error};
#[cfg(all(target_arch = "wasm32", feature = "wasi-http"))]
use error::map_wit_error_code;
use error::transport_err;
pub use error::{DnsErrorPayload, ErrorCode, FieldSizePayload, HttpError, TlsAlertReceivedPayload};
pub use extensions::Extensions;
#[cfg(feature = "json")]
pub use extract::DEFAULT_MAX_JSON_BODY_BYTES;
pub use extract::{DEFAULT_MAX_POSTCARD_BODY_BYTES, Extension, ExtractError, FromRef, FromRequest, Handler, Headers, Path, Postcard, Query, State};
#[cfg(feature = "http")]
pub use http_interop::{headers_from_http_map, headers_to_http_map};
pub use router::{Body, EVENT_STREAM_CONTENT_TYPE, Event, Next, Params, Router, Sse, SseWriter};
use serde::{Serialize, de::DeserializeOwned};
#[cfg(not(all(target_arch = "wasm32", feature = "wasi-http")))]
pub use transport::dispatch_streaming_handler;
#[doc(hidden)]
pub use transport::{__IncomingBodyState, __StreamReadOutcome, __wait_all_with};
#[cfg(all(target_arch = "wasm32", feature = "wasi-http"))]
#[doc(hidden)]
pub use transport::{__handle_wasi_incoming, __handle_wasi_streaming_incoming};
pub use transport::{
  IncomingBodyStream, OutgoingBodyWriter, OutgoingResponseResult, PendingOutgoingResponse, ResponseWriter, poll_ready, send, send_streaming, send_streaming_with_options, send_with_options,
  start_request, start_request_with_options, start_streaming_request, wait_all, wait_any,
};
use transport::{validate_head, validate_headers};
pub const DEFAULT_MAX_HTTP_BODY_BYTES: usize = 4 * 1024 * 1024;
pub const TEXT_CONTENT_TYPE: &str = "text/plain; charset=utf-8";
pub const HTML_CONTENT_TYPE: &str = "text/html; charset=utf-8";
pub const JSON_CONTENT_TYPE: &str = "application/json";
pub const BYTES_CONTENT_TYPE: &str = "application/octet-stream";
#[cfg(all(target_arch = "wasm32", feature = "wasi-http"))]
#[doc(hidden)]
#[allow(unsafe_code)]
pub mod wit {
  // `duplicate_if_necessary: false` works around a wit-bindgen 0.61.1 codegen bug where
  // `ResponseOutparam::set` emits `ErrorCodeResult` in its signature but matches `ErrorCodeParam`.
  wit_bindgen::generate!({
    path: "../cordis-package-wasm/wit/wasi-http",
    world: "proxy",
    generate_all,
    ownership: Borrowing { duplicate_if_necessary: false },
    pub_export_macro: true,
    export_macro_name: "export_wasi_http_proxy",
  });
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
    let without_frag = self.path_with_query.split_once('#').map_or(self.path_with_query.as_str(), |(p, _)| p);
    without_frag.split_once('?').map_or(without_frag, |(p, _)| p)
  }
  #[inline]
  pub fn query(&self) -> Option<&str> {
    let without_frag = self.path_with_query.split_once('#').map_or(self.path_with_query.as_str(), |(p, _)| p);
    without_frag.split_once('?').map(|(_, q)| q)
  }
  /// Returns all percent-decoded `(key, value)` query parameters (`+` decoded as space).
  pub fn query_params(&self) -> Vec<(String, String)> {
    self.query_pairs().map(|(k, v)| (router::percent_decode(k, true), router::percent_decode(v, true))).collect()
  }
  /// Returns the first percent-decoded query parameter value matching `key`.
  pub fn query_param(&self, key: &str) -> Option<String> {
    self.query_pairs().find_map(|(k, v)| (router::percent_decode(k, true) == key).then(|| router::percent_decode(v, true)))
  }
  fn query_pairs(&self) -> impl Iterator<Item = (&str, &str)> {
    let raw = self.query().map_or("", |q| q.split('#').next().unwrap_or(q));
    raw.split('&').filter(|pair| !pair.is_empty()).map(|pair| pair.split_once('=').unwrap_or((pair, "")))
  }
  pub fn scheme_ref(&self) -> Option<&Scheme> {
    self.scheme.as_ref()
  }
  pub fn authority_str(&self) -> Option<&str> {
    self.authority.as_deref()
  }
  impl_http_header_methods!();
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
  /// Extracts a typed value implementing [`FromRequest`] from this request and matched [`Params`].
  #[inline]
  pub fn extract<T: FromRequest>(&self, params: &Params) -> Result<T, T::Error> {
    T::from_request(self, params, &())
  }
  /// Extracts a typed value implementing [`FromRequest`], taking ownership of the request and [`Params`]
  /// to avoid cloning request bodies or route parameters.
  #[inline]
  pub fn into_extract<T: FromRequest>(self, params: Params) -> Result<T, T::Error> {
    T::from_request_owned(self, params, &())
  }
  /// Deserializes the JSON request body, rejecting payloads larger than `max_bytes` with [`HttpError::RequestBodyTooLarge`].
  #[cfg(feature = "json")]
  pub fn json_bounded<T: DeserializeOwned>(&self, max_bytes: usize) -> Result<T, HttpError> {
    if self.body.len() > max_bytes {
      return Err(HttpError::RequestBodyTooLarge { size: self.body.len(), limit: max_bytes });
    }
    serde_json::from_slice(&self.body).map_err(HttpError::from)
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
pub(super) fn merge_headers_replace(dst: &mut HttpHeaders, src: HttpHeaders) {
  if src.is_empty() {
    return;
  }
  if dst.is_empty() {
    *dst = src;
    return;
  }
  let pairs = src.into_vec();
  for (k, _) in &pairs {
    if !k.eq_ignore_ascii_case("set-cookie") {
      dst.remove(k);
    }
  }
  for (k, v) in pairs {
    dst.append(k, v);
  }
}
pub trait IntoResponse {
  fn into_response(self) -> Response;
}
/// Parts of a [`Response`] that can be modified by [`IntoResponseParts`] implementations.
#[derive(Debug)]
pub struct ResponseParts {
  resp: Response,
}
impl ResponseParts {
  #[inline]
  pub(super) fn new(resp: Response) -> Self {
    Self { resp }
  }
  #[inline]
  pub(super) fn into_response(self) -> Response {
    self.resp
  }
  #[inline]
  pub fn headers(&self) -> &HttpHeaders {
    &self.resp.headers
  }
  #[inline]
  pub fn headers_mut(&mut self) -> &mut HttpHeaders {
    &mut self.resp.headers
  }
  #[inline]
  pub fn trailers(&self) -> Option<&HttpHeaders> {
    self.resp.trailers.as_ref()
  }
  #[inline]
  pub fn trailers_mut(&mut self) -> &mut Option<HttpHeaders> {
    &mut self.resp.trailers
  }
}
/// Trait for adding headers or trailers to an existing [`Response`] in response tuples.
pub trait IntoResponseParts {
  type Error: IntoResponse;
  fn into_response_parts(self, res: ResponseParts) -> Result<ResponseParts, Self::Error>;
}
impl IntoResponse for core::convert::Infallible {
  #[inline]
  fn into_response(self) -> Response {
    match self {}
  }
}
impl IntoResponseParts for HttpHeaders {
  type Error = core::convert::Infallible;
  #[inline]
  fn into_response_parts(self, mut res: ResponseParts) -> Result<ResponseParts, Self::Error> {
    merge_headers_replace(res.headers_mut(), self);
    Ok(res)
  }
}
impl<K: Into<String>, V: Into<String>, const N: usize> IntoResponseParts for [(K, V); N] {
  type Error = core::convert::Infallible;
  fn into_response_parts(self, mut res: ResponseParts) -> Result<ResponseParts, Self::Error> {
    for (k, v) in self {
      res.headers_mut().set(k, v);
    }
    Ok(res)
  }
}
impl<K: Into<String>, V: Into<String>, const N: usize> IntoResponse for [(K, V); N] {
  fn into_response(self) -> Response {
    let mut headers = HttpHeaders::with_capacity(N);
    for (k, v) in self {
      headers.set(k, v);
    }
    Response { status: 200, headers, body: Vec::new(), trailers: None }
  }
}
/// Appends header pairs to a response without overwriting existing headers with the same name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppendHeaders<I>(pub I);
impl<I, K, V> IntoResponseParts for AppendHeaders<I>
where
  I: IntoIterator<Item = (K, V)>,
  K: Into<String>,
  V: Into<String>,
{
  type Error = core::convert::Infallible;
  fn into_response_parts(self, mut res: ResponseParts) -> Result<ResponseParts, Self::Error> {
    for (k, v) in self.0 {
      res.headers_mut().append(k, v);
    }
    Ok(res)
  }
}
impl<I, K, V> IntoResponse for AppendHeaders<I>
where
  I: IntoIterator<Item = (K, V)>,
  K: Into<String>,
  V: Into<String>,
{
  fn into_response(self) -> Response {
    Response { status: 200, headers: HttpHeaders::from_pairs(self.0), body: Vec::new(), trailers: None }
  }
}
impl<T: IntoResponseParts> IntoResponseParts for Option<T> {
  type Error = T::Error;
  #[inline]
  fn into_response_parts(self, res: ResponseParts) -> Result<ResponseParts, Self::Error> {
    match self {
      Some(parts) => parts.into_response_parts(res),
      None => Ok(res),
    }
  }
}
impl<T: IntoResponseParts, E: IntoResponse> IntoResponseParts for Result<T, E> {
  type Error = Response;
  #[inline]
  fn into_response_parts(self, res: ResponseParts) -> Result<ResponseParts, Self::Error> {
    match self {
      Ok(parts) => parts.into_response_parts(res).map_err(IntoResponse::into_response),
      Err(err) => Err(err.into_response()),
    }
  }
}
/// HTML response wrapper setting `content-type: text/html; charset=utf-8`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Html<T>(pub T);
impl<T> From<T> for Html<T> {
  #[inline]
  fn from(inner: T) -> Self {
    Self(inner)
  }
}
impl<T: Into<Vec<u8>>> IntoResponse for Html<T> {
  #[inline]
  fn into_response(self) -> Response {
    Response::new(200, self.0).header("content-type", HTML_CONTENT_TYPE)
  }
}
/// HTTP redirect response helper (`303`, `307`, `308`, `302`, `301`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Redirect {
  status: u16,
  location: String,
}
impl Redirect {
  /// Creates a `303 See Other` redirect to `uri`.
  #[inline]
  pub fn to(uri: impl Into<String>) -> Self {
    Self { status: 303, location: uri.into() }
  }
  /// Creates a `307 Temporary Redirect` to `uri`.
  #[inline]
  pub fn temporary(uri: impl Into<String>) -> Self {
    Self { status: 307, location: uri.into() }
  }
  /// Creates a `308 Permanent Redirect` to `uri`.
  #[inline]
  pub fn permanent(uri: impl Into<String>) -> Self {
    Self { status: 308, location: uri.into() }
  }
  /// Creates a `302 Found` redirect to `uri`.
  #[inline]
  pub fn found(uri: impl Into<String>) -> Self {
    Self { status: 302, location: uri.into() }
  }
  /// Creates a `301 Moved Permanently` redirect to `uri`.
  #[inline]
  pub fn moved_permanently(uri: impl Into<String>) -> Self {
    Self { status: 301, location: uri.into() }
  }
  #[inline]
  pub const fn status_code(&self) -> u16 {
    self.status
  }
  #[inline]
  pub fn location(&self) -> &str {
    &self.location
  }
}
impl IntoResponse for Redirect {
  #[inline]
  fn into_response(self) -> Response {
    Response::redirect(self.status, self.location)
  }
}
/// Converts a handler error into an HTTP error [`Response`].
///
/// Custom implementations must sanitize internal failure messages before writing
/// response bodies so sensitive internal details are not exposed to callers.
pub trait IntoErrorResponse {
  fn into_error_response(self) -> Response;
}
impl IntoErrorResponse for Response {
  #[inline]
  fn into_error_response(self) -> Response {
    self
  }
}
macro_rules! impl_into_response {
  ($($ty:ty => |$v:ident| $body:expr;)*) => { $(impl IntoResponse for $ty { #[inline] fn into_response(self) -> Response { let $v = self; $body } })* };
}
impl_into_response! {
  Response => |r| r; HttpError => |e| e.to_response(); u16 => |s| Response::new(s, Vec::new());
  HttpHeaders => |h| Response { status: 200, headers: h, body: Vec::new(), trailers: None };
  String => |s| Response::text(s); &'static str => |s| Response::text(s);
  Vec<u8> => |b| Response::bytes(b); &'static [u8] => |b| Response::bytes(b); () => |_u| Response::no_content();
}
impl<R: IntoResponse> IntoResponse for (u16, R) {
  #[inline]
  fn into_response(self) -> Response {
    self.1.into_response().status(self.0)
  }
}
macro_rules! impl_into_response_tuples {
  ($($($ty:ident => $var:ident),+);+ $(;)?) => {
    $(
      impl<$($ty: IntoResponseParts,)+ R: IntoResponse> IntoResponse for ($($ty,)+ R) {
        fn into_response(self) -> Response {
          let ($($var,)+ res) = self;
          let parts = ResponseParts::new(res.into_response());
          $(let parts = match $var.into_response_parts(parts) {
            Ok(p) => p,
            Err(err) => return err.into_response(),
          };)+
          parts.into_response()
        }
      }
      impl<$($ty: IntoResponseParts,)+ R: IntoResponse> IntoResponse for (u16, $($ty,)+ R) {
        fn into_response(self) -> Response {
          let (status, $($var,)+ res) = self;
          let parts = ResponseParts::new(res.into_response());
          $(let parts = match $var.into_response_parts(parts) {
            Ok(p) => p,
            Err(err) => return err.into_response(),
          };)+
          parts.into_response().status(status)
        }
      }
    )+
  };
}
impl_into_response_tuples!(
  T1 => t1;
  T1 => t1, T2 => t2;
  T1 => t1, T2 => t2, T3 => t3;
  T1 => t1, T2 => t2, T3 => t3, T4 => t4;
);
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

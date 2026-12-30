//! Ergonomic WASI HTTP (`wasi:http@0.2.0`) guest request/response wrappers, streaming bodies, traits, and macros.
mod error;
mod extensions;
mod extract;
mod router;
mod transport;
mod urlencoded;
use alloc::{borrow::Cow, format, string::String, vec::Vec};
use cordis_package_wasm::wire::codec::{decode, encode};
pub use cordis_package_wasm::wire::services::http::HttpHeaders;
use cordis_package_wasm::wire::services::http::{HttpHeaderValues, HttpHeadersIter};
use cordis_package_wasm::wire::services::server::POSTCARD_CONTENT_TYPE;
use core::{convert::Infallible, fmt, str::Utf8Error};
#[cfg(all(target_arch = "wasm32", feature = "wasi-http"))]
use error::map_wit_error_code;
use error::transport_err;
pub use error::{DnsErrorPayload, ErrorCode, FieldSizePayload, HttpError, TlsAlertReceivedPayload};
pub use extensions::Extensions;
pub use extract::{
  Extension, ExtractionRejection, Form, FromRef, FromRequest, FromRequestParts, Handler, Headers, MiddlewareFn, Path, Postcard, Query, RequestParts, State, StreamingHandler, from_fn_with_state, typed,
};
pub use router::{
  RouteHandler, RouteMiddleware, RouteNext, RouteParams, Router, StatefulRouteHandler, StatefulRouteMiddleware, StatefulRouteNext, StatefulStreamingRouteHandler, StatefulStreamingRouteMiddleware,
  StatefulStreamingRouteNext, StreamingRouteHandler, StreamingRouteMiddleware, StreamingRouteNext, StreamingRouter,
};
use serde::{Serialize, de::DeserializeOwned};
#[cfg(not(all(target_arch = "wasm32", feature = "wasi-http")))]
pub use transport::dispatch_streaming_handler;
#[cfg(not(all(target_arch = "wasm32", feature = "wasi-http")))]
use transport::imp;
#[cfg(all(target_arch = "wasm32", feature = "wasi-http"))]
#[doc(hidden)]
pub use transport::{__handle_wasi_incoming, __handle_wasi_streaming_incoming};
pub use transport::{
  IncomingBodyStream, OutgoingBodyWriter, OutgoingResponseResult, PendingOutgoingResponse, ResponseWriter, poll_ready, send, send_streaming, send_streaming_with_options, send_with_options,
  start_request, start_request_with_options, start_streaming_request, wait_all, wait_any,
};
use transport::{validate_head, validate_headers};
pub use urlencoded::{MAX_URLENCODED_BYTES, MAX_URLENCODED_PAIRS};
use urlencoded::{encode_urlencoded_pairs, from_urlencoded_bytes, parse_urlencoded_pairs, to_urlencoded_string};
pub const DEFAULT_MAX_HTTP_BODY_BYTES: usize = 4 * 1024 * 1024;
pub const TEXT_CONTENT_TYPE: &str = "text/plain; charset=utf-8";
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
  pub fn query_param(&self, key: &str) -> Result<Option<Cow<'_, str>>, HttpError> {
    Ok(self.query_pairs()?.find_map(|(k, v)| (k == key).then_some(v)))
  }
  pub fn query_pairs(&self) -> Result<impl Iterator<Item = (Cow<'_, str>, Cow<'_, str>)>, HttpError> {
    parse_urlencoded_pairs(self.query().unwrap_or("").as_bytes())
  }
  pub fn query_params<'a>(&'a self, key: &'a str) -> Result<impl Iterator<Item = Cow<'a, str>>, HttpError> {
    Ok(self.query_pairs()?.filter_map(move |(k, v)| (k == key).then_some(v)))
  }
  pub fn query_as<T: DeserializeOwned>(&self) -> Result<T, HttpError> {
    from_urlencoded_bytes(self.query().unwrap_or("").as_bytes())
  }
}
impl<B: AsRef<[u8]>> Request<B> {
  pub fn form_pairs(&self) -> Result<impl Iterator<Item = (Cow<'_, str>, Cow<'_, str>)>, HttpError> {
    parse_urlencoded_pairs(self.body.as_ref())
  }
  pub fn form<T: DeserializeOwned>(&self) -> Result<T, HttpError> {
    from_urlencoded_bytes(self.body.as_ref())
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
  pub fn body_form_pairs<I, K, V>(self, pairs: I) -> Result<Self, HttpError>
  where
    I: IntoIterator<Item = (K, V)>,
    K: AsRef<str>,
    V: AsRef<str>,
  {
    Ok(self.body_with_ct(FORM_CONTENT_TYPE, encode_urlencoded_pairs(pairs)?.into_bytes()))
  }
  pub fn body_form<T: Serialize + ?Sized>(self, value: &T) -> Result<Self, HttpError> {
    Ok(self.body_with_ct(FORM_CONTENT_TYPE, to_urlencoded_string(value)?.into_bytes()))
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
/// Mutable view of a [`Response`]'s headers and trailers used by [`IntoResponseParts`].
#[derive(Debug)]
pub struct ResponseParts {
  res: Response,
}
impl ResponseParts {
  #[inline]
  pub fn headers(&self) -> &HttpHeaders {
    &self.res.headers
  }
  #[inline]
  pub fn headers_mut(&mut self) -> &mut HttpHeaders {
    &mut self.res.headers
  }
  #[inline]
  pub fn trailers(&self) -> Option<&HttpHeaders> {
    self.res.trailers.as_ref()
  }
  #[inline]
  pub fn trailers_mut(&mut self) -> &mut Option<HttpHeaders> {
    &mut self.res.trailers
  }
}
/// Modifies a [`Response`]'s headers or trailers when composed in a response tuple.
pub trait IntoResponseParts {
  type Error: IntoResponse;
  fn into_response_parts(self, res: ResponseParts) -> Result<ResponseParts, Self::Error>;
}
impl IntoResponseParts for () {
  type Error = Infallible;
  #[inline]
  fn into_response_parts(self, res: ResponseParts) -> Result<ResponseParts, Self::Error> {
    Ok(res)
  }
}
impl IntoResponseParts for HttpHeaders {
  type Error = Infallible;
  #[inline]
  fn into_response_parts(self, mut res: ResponseParts) -> Result<ResponseParts, Self::Error> {
    if res.res.headers.is_empty() {
      res.res.headers = self;
    } else {
      for (k, v) in self.iter() {
        res.res.headers.append(k, v);
      }
    }
    Ok(res)
  }
}
impl IntoResponseParts for Headers {
  type Error = Infallible;
  #[inline]
  fn into_response_parts(self, res: ResponseParts) -> Result<ResponseParts, Self::Error> {
    self.0.into_response_parts(res)
  }
}
impl<K: Into<String>, V: Into<String>, const N: usize> IntoResponseParts for [(K, V); N] {
  type Error = Infallible;
  #[inline]
  fn into_response_parts(self, mut res: ResponseParts) -> Result<ResponseParts, Self::Error> {
    for (k, v) in self {
      res.res.headers.append(k, v);
    }
    Ok(res)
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
  Response => |r| r; HttpError => |e| e.to_response(); u16 => |s| Response::new(s, Vec::new());
  HttpHeaders => |h| Response { status: 200, headers: h, body: Vec::new(), trailers: None }; Headers => |h| h.0.into_response();
  String => |s| Response::text(s); &'static str => |s| Response::text(s);
  Vec<u8> => |b| Response::bytes(b); &'static [u8] => |b| Response::bytes(b); () => |_u| Response::no_content();
}
impl<K: Into<String>, V: Into<String>, const N: usize> IntoResponse for [(K, V); N] {
  #[inline]
  fn into_response(self) -> Response {
    Response::new(200, Vec::new()).headers(self)
  }
}
impl<R: IntoResponse> IntoResponse for (u16, R) {
  #[inline]
  fn into_response(self) -> Response {
    self.1.into_response().status(self.0)
  }
}
macro_rules! impl_into_response_tuples {
  () => {};
  ($head:ident : $H:ident $(, $rest:ident : $R:ident)*) => {
    impl_into_response_tuples!($($rest : $R),*);
    impl<$H, $($R,)* B> IntoResponse for ($H, $($R,)* B)
    where
      $H: IntoResponseParts,
      $($R: IntoResponseParts,)*
      B: IntoResponse,
    {
      #[inline]
      fn into_response(self) -> Response {
        let ($head, $($rest,)* body) = self;
        let parts = ResponseParts { res: body.into_response() };
        let parts = match $head.into_response_parts(parts) {
          Ok(p) => p,
          Err(err) => return err.into_response(),
        };
        $(
          let parts = match $rest.into_response_parts(parts) {
            Ok(p) => p,
            Err(err) => return err.into_response(),
          };
        )*
        parts.res
      }
    }
    impl<$H, $($R,)* B> IntoResponse for (u16, $H, $($R,)* B)
    where
      $H: IntoResponseParts,
      $($R: IntoResponseParts,)*
      B: IntoResponse,
    {
      #[inline]
      fn into_response(self) -> Response {
        let (status, $head, $($rest,)* body) = self;
        let parts = ResponseParts { res: body.into_response() };
        let parts = match $head.into_response_parts(parts) {
          Ok(p) => p,
          Err(err) => return err.into_response(),
        };
        $(
          let parts = match $rest.into_response_parts(parts) {
            Ok(p) => p,
            Err(err) => return err.into_response(),
          };
        )*
        parts.res.status(status)
      }
    }
  };
}
impl_into_response_tuples!(p1: P1, p2: P2, p3: P3, p4: P4);
impl<T: IntoResponse, E: IntoErrorResponse> IntoResponse for Result<T, E> {
  fn into_response(self) -> Response {
    self.map_or_else(IntoErrorResponse::into_error_response, IntoResponse::into_response)
  }
}
/// HTML response wrapper setting `content-type: text/html; charset=utf-8`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
/// Typed HTTP redirect response carrying a status code and `location` header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Redirect {
  status: u16,
  location: String,
}
impl Redirect {
  /// `303 See Other` redirect (matches `axum::response::Redirect::to`).
  #[inline]
  pub fn to(uri: impl Into<String>) -> Self {
    Self::see_other(uri)
  }
  /// `303 See Other` redirect.
  #[inline]
  pub fn see_other(uri: impl Into<String>) -> Self {
    Self { status: 303, location: uri.into() }
  }
  /// `307 Temporary Redirect`.
  #[inline]
  pub fn temporary(uri: impl Into<String>) -> Self {
    Self { status: 307, location: uri.into() }
  }
  /// `308 Permanent Redirect`.
  #[inline]
  pub fn permanent(uri: impl Into<String>) -> Self {
    Self { status: 308, location: uri.into() }
  }
  /// `302 Found` redirect.
  #[inline]
  pub fn found(uri: impl Into<String>) -> Self {
    Self { status: 302, location: uri.into() }
  }
  /// `301 Moved Permanently` redirect.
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

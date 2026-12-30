//! Ergonomic WASI HTTP (`wasi:http@0.2.0`) guest request/response wrappers, streaming bodies, traits, and macros.
mod error;
mod transport;
#[path = "../wasi_extract.rs"]
mod wasi_extract;
#[path = "../wasi_router.rs"]
mod wasi_router;
use alloc::{borrow::Cow, boxed::Box, collections::BTreeMap, format, string::String, vec::Vec};
use cordis_integrity::HEX_NIBBLE_LUT;
use cordis_package_wasm::wire::codec::{decode, encode};
pub use cordis_package_wasm::wire::services::http::HttpHeaders;
use cordis_package_wasm::wire::services::http::{HttpHeaderValues, HttpHeadersIter};
use cordis_package_wasm::wire::services::server::POSTCARD_CONTENT_TYPE;
use core::{
  any::{Any, TypeId},
  fmt,
  str::Utf8Error,
};
#[cfg(all(target_arch = "wasm32", feature = "wasi-http"))]
use error::map_wit_error_code;
use error::transport_err;
pub use error::{DnsErrorPayload, ErrorCode, FieldSizePayload, HttpError, TlsAlertReceivedPayload};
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

//! Declarative, `#![no_std]` + `alloc` typed request extractors and `Handler<T, S>` adapters for [`Router`](super::Router).
#[cfg(feature = "json")]
use super::Json;
use super::{Extensions, HttpHeaders, IntoErrorResponse, IntoResponse, Method, Request, Response, RouteParams, Scheme};
#[cfg(feature = "std")]
use super::{FORM_CONTENT_TYPE, validate_urlencoded_input};
use alloc::{string::String, vec::Vec};
use cordis_package_wasm::wire::{codec::decode, services::server::POSTCARD_CONTENT_TYPE};
use core::{convert::Infallible, fmt, ops::Deref};
use serde::{
  Serialize,
  de::{self, DeserializeOwned, DeserializeSeed, IntoDeserializer, MapAccess, SeqAccess, Visitor},
};

/// Non-body metadata and matched route parameters split from an incoming [`Request`].
#[derive(Debug, Clone)]
pub struct RequestParts {
  pub method: Method,
  pub path_with_query: String,
  pub scheme: Option<Scheme>,
  pub authority: Option<String>,
  pub headers: HttpHeaders,
  pub extensions: Extensions,
  pub params: RouteParams,
}

impl RequestParts {
  /// Splits a [`Request`] and its matched [`RouteParams`] into `(RequestParts, Vec<u8>)` without copying.
  #[inline]
  pub fn from_request(req: Request, params: RouteParams) -> (Self, Vec<u8>) {
    (Self { method: req.method, path_with_query: req.path_with_query, scheme: req.scheme, authority: req.authority, headers: req.headers, extensions: req.extensions, params }, req.body)
  }

  /// Reassembles a [`Request`] from these parts and the unconsumed body without copying.
  #[inline]
  pub fn into_request(self, body: Vec<u8>) -> Request {
    Request { method: self.method, path_with_query: self.path_with_query, scheme: self.scheme, authority: self.authority, headers: self.headers, body, extensions: self.extensions }
  }

  #[inline]
  pub fn method(&self) -> &Method {
    &self.method
  }

  #[inline]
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

  #[inline]
  pub fn scheme(&self) -> Option<&Scheme> {
    self.scheme.as_ref()
  }

  #[inline]
  pub fn authority(&self) -> Option<&str> {
    self.authority.as_deref()
  }

  #[inline]
  pub fn headers(&self) -> &HttpHeaders {
    &self.headers
  }

  #[inline]
  pub fn header_value(&self, name: &str) -> Option<&str> {
    self.headers.get(name)
  }

  #[inline]
  pub fn extensions(&self) -> &Extensions {
    &self.extensions
  }

  #[inline]
  pub fn extensions_mut(&mut self) -> &mut Extensions {
    &mut self.extensions
  }

  #[inline]
  pub fn params(&self) -> &RouteParams {
    &self.params
  }
}

/// Sanitized HTTP rejection returned when a built-in request extractor fails.
///
/// Messages are static and never include internal parser details or caller-controlled data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtractionRejection {
  InvalidPathParams,
  InvalidQuery,
  InvalidForm,
  UnprocessableForm,
  InvalidJsonSyntax,
  UnprocessableJson,
  InvalidPostcard,
  InvalidUtf8Body,
  UnsupportedMediaType,
  MissingExtension,
}

impl ExtractionRejection {
  #[inline]
  pub const fn status_code(self) -> u16 {
    match self {
      Self::InvalidPathParams | Self::InvalidQuery | Self::InvalidForm | Self::InvalidJsonSyntax | Self::InvalidPostcard | Self::InvalidUtf8Body => 400,
      Self::UnsupportedMediaType => 415,
      Self::UnprocessableForm | Self::UnprocessableJson => 422,
      Self::MissingExtension => 500,
    }
  }

  #[inline]
  pub const fn message(self) -> &'static str {
    match self {
      Self::InvalidPathParams => "invalid path parameters",
      Self::InvalidQuery => "invalid query parameters",
      Self::InvalidForm => "invalid form payload",
      Self::UnprocessableForm => "unprocessable form payload",
      Self::InvalidJsonSyntax => "invalid JSON syntax",
      Self::UnprocessableJson => "unprocessable JSON payload",
      Self::InvalidPostcard => "invalid postcard payload",
      Self::InvalidUtf8Body => "invalid UTF-8 request body",
      Self::UnsupportedMediaType => "unsupported media type",
      Self::MissingExtension => "missing request extension",
    }
  }
}

impl fmt::Display for ExtractionRejection {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(self.message())
  }
}

impl core::error::Error for ExtractionRejection {}

impl IntoResponse for ExtractionRejection {
  #[inline]
  fn into_response(self) -> Response {
    Response::text(self.message()).status(self.status_code())
  }
}

impl IntoErrorResponse for ExtractionRejection {
  #[inline]
  fn into_error_response(self) -> Response {
    self.into_response()
  }
}

impl IntoResponse for Infallible {
  #[inline]
  fn into_response(self) -> Response {
    match self {}
  }
}

/// Extracts a typed value from non-body [`RequestParts`] and shared router state `S`.
pub trait FromRequestParts<S>: Sized {
  type Rejection: IntoResponse;
  fn from_request_parts(parts: &mut RequestParts, state: &S) -> Result<Self, Self::Rejection>;
}

/// Extracts a typed value by consuming the incoming [`Request`] (including its body).
///
/// At most one `FromRequest<S>` extractor may appear in a typed handler signature, and it must be
/// the final parameter.
pub trait FromRequest<S>: Sized {
  type Rejection: IntoResponse;
  fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection>;
}

impl<S, T: FromRequestParts<S>> FromRequestParts<S> for Option<T> {
  type Rejection = Infallible;
  #[inline]
  fn from_request_parts(parts: &mut RequestParts, state: &S) -> Result<Self, Self::Rejection> {
    Ok(T::from_request_parts(parts, state).ok())
  }
}

impl<S, T: FromRequest<S>> FromRequest<S> for Option<T> {
  type Rejection = Infallible;
  #[inline]
  fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
    Ok(T::from_request(req, state).ok())
  }
}

impl<S, T: FromRequestParts<S>> FromRequestParts<S> for Result<T, T::Rejection> {
  type Rejection = Infallible;
  #[inline]
  fn from_request_parts(parts: &mut RequestParts, state: &S) -> Result<Self, Self::Rejection> {
    Ok(T::from_request_parts(parts, state))
  }
}

impl<S, T: FromRequest<S>> FromRequest<S> for Result<T, T::Rejection> {
  type Rejection = Infallible;
  #[inline]
  fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
    Ok(T::from_request(req, state))
  }
}

impl<S> FromRequestParts<S> for Method {
  type Rejection = Infallible;
  #[inline]
  fn from_request_parts(parts: &mut RequestParts, _state: &S) -> Result<Self, Self::Rejection> {
    Ok(parts.method.clone())
  }
}

impl<S> FromRequestParts<S> for RouteParams {
  type Rejection = Infallible;
  #[inline]
  fn from_request_parts(parts: &mut RequestParts, _state: &S) -> Result<Self, Self::Rejection> {
    Ok(parts.params.clone())
  }
}

impl<S> FromRequest<S> for Request {
  type Rejection = Infallible;
  #[inline]
  fn from_request(req: Request, _state: &S) -> Result<Self, Self::Rejection> {
    Ok(req)
  }
}

impl<S> FromRequest<S> for Vec<u8> {
  type Rejection = Infallible;
  #[inline]
  fn from_request(req: Request, _state: &S) -> Result<Self, Self::Rejection> {
    Ok(req.body)
  }
}

impl<S> FromRequest<S> for String {
  type Rejection = ExtractionRejection;
  #[inline]
  fn from_request(req: Request, _state: &S) -> Result<Self, Self::Rejection> {
    String::from_utf8(req.body).map_err(|_| ExtractionRejection::InvalidUtf8Body)
  }
}

/// Extracts typed path parameters directly from [`RouteParams`] inline storage (single value, tuple, or struct).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Path<T>(pub T);

/// Extracts typed URL query parameters using `serde_urlencoded`.
#[cfg(feature = "std")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Query<T>(pub T);

/// Extracts typed `application/x-www-form-urlencoded` request bodies using `serde_urlencoded`.
#[cfg(feature = "std")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Form<T>(pub T);

/// Extracts and encodes typed binary `postcard` payloads via `cordis-package-wasm::wire::codec`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Postcard<T>(pub T);

/// Extracts cloned request [`HttpHeaders`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Headers(pub HttpHeaders);

/// Extracts cloned router state `S`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct State<S>(pub S);

/// Extracts a cloned value of type `T` from [`Request::extensions`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Extension<T>(pub T);

impl Deref for Headers {
  type Target = HttpHeaders;
  #[inline]
  fn deref(&self) -> &Self::Target {
    &self.0
  }
}

impl<T: Serialize> IntoResponse for Postcard<T> {
  #[inline]
  fn into_response(self) -> Response {
    Response::ok_postcard(&self.0).unwrap_or_else(|e| e.to_response())
  }
}

#[inline]
fn media_type(headers: &HttpHeaders) -> Option<&str> {
  let raw = headers.get("content-type")?;
  Some(raw.split_once(';').map_or(raw, |(mt, _)| mt).trim())
}

#[cfg(feature = "json")]
#[inline]
fn is_json_content_type(headers: &HttpHeaders) -> bool {
  let Some(mt) = media_type(headers) else { return false };
  mt.eq_ignore_ascii_case("application/json")
    || (mt.len() > "application/+json".len() && mt.as_bytes()[..12].eq_ignore_ascii_case(b"application/") && mt.as_bytes()[mt.len() - 5..].eq_ignore_ascii_case(b"+json"))
}

impl<S> FromRequestParts<S> for Headers {
  type Rejection = Infallible;
  #[inline]
  fn from_request_parts(parts: &mut RequestParts, _state: &S) -> Result<Self, Self::Rejection> {
    Ok(Self(parts.headers.clone()))
  }
}

impl<S: Clone> FromRequestParts<S> for State<S> {
  type Rejection = Infallible;
  #[inline]
  fn from_request_parts(_parts: &mut RequestParts, state: &S) -> Result<Self, Self::Rejection> {
    Ok(Self(state.clone()))
  }
}

impl<S, T: Clone + Send + Sync + 'static> FromRequestParts<S> for Extension<T> {
  type Rejection = ExtractionRejection;
  #[inline]
  fn from_request_parts(parts: &mut RequestParts, _state: &S) -> Result<Self, Self::Rejection> {
    parts.extensions.get::<T>().cloned().map(Self).ok_or(ExtractionRejection::MissingExtension)
  }
}

#[cfg(feature = "std")]
impl<S, T: DeserializeOwned> FromRequestParts<S> for Query<T> {
  type Rejection = ExtractionRejection;
  #[inline]
  fn from_request_parts(parts: &mut RequestParts, _state: &S) -> Result<Self, Self::Rejection> {
    let raw = parts.query().unwrap_or("");
    validate_urlencoded_input(raw.as_bytes()).map_err(|_| ExtractionRejection::InvalidQuery)?;
    serde_urlencoded::from_str(raw).map(Self).map_err(|_| ExtractionRejection::InvalidQuery)
  }
}

#[cfg(feature = "std")]
impl<S, T: DeserializeOwned> FromRequest<S> for Form<T> {
  type Rejection = ExtractionRejection;
  #[inline]
  fn from_request(req: Request, _state: &S) -> Result<Self, Self::Rejection> {
    if !media_type(&req.headers).is_some_and(|mt| mt.eq_ignore_ascii_case(FORM_CONTENT_TYPE)) {
      return Err(ExtractionRejection::UnsupportedMediaType);
    }
    validate_urlencoded_input(&req.body).map_err(|_| ExtractionRejection::InvalidForm)?;
    serde_urlencoded::from_bytes(&req.body).map(Self).map_err(|_| ExtractionRejection::UnprocessableForm)
  }
}

#[cfg(feature = "json")]
impl<S, T: DeserializeOwned> FromRequest<S> for Json<T> {
  type Rejection = ExtractionRejection;
  #[inline]
  fn from_request(req: Request, _state: &S) -> Result<Self, Self::Rejection> {
    if !is_json_content_type(&req.headers) {
      return Err(ExtractionRejection::UnsupportedMediaType);
    }
    serde_json::from_slice(&req.body).map(Self).map_err(|e| if e.is_data() { ExtractionRejection::UnprocessableJson } else { ExtractionRejection::InvalidJsonSyntax })
  }
}

impl<S, T: DeserializeOwned> FromRequest<S> for Postcard<T> {
  type Rejection = ExtractionRejection;
  #[inline]
  fn from_request(req: Request, _state: &S) -> Result<Self, Self::Rejection> {
    if !media_type(&req.headers).is_some_and(|mt| mt.eq_ignore_ascii_case(POSTCARD_CONTENT_TYPE)) {
      return Err(ExtractionRejection::UnsupportedMediaType);
    }
    decode(&req.body).map(Self).map_err(|_| ExtractionRejection::InvalidPostcard)
  }
}

impl<S, T: DeserializeOwned> FromRequestParts<S> for Path<T> {
  type Rejection = ExtractionRejection;
  #[inline]
  fn from_request_parts(parts: &mut RequestParts, _state: &S) -> Result<Self, Self::Rejection> {
    T::deserialize(PathDeserializer { params: &parts.params }).map(Self).map_err(|_| ExtractionRejection::InvalidPathParams)
  }
}

#[derive(Debug)]
struct PathDeError;

impl fmt::Display for PathDeError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("invalid path parameter")
  }
}

impl core::error::Error for PathDeError {}

impl de::Error for PathDeError {
  fn custom<T: fmt::Display>(_msg: T) -> Self {
    Self
  }
}

macro_rules! path_parse_primitives {
  ($self:ident, $raw:expr; $($de_fn:ident => $visit_fn:ident($ty:ty)),+ $(,)?) => {
    $(
      fn $de_fn<V: Visitor<'de>>($self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.$visit_fn($raw?.parse::<$ty>().map_err(|_| PathDeError)?)
      }
    )+
  };
}

struct PathValueDeserializer<'a>(&'a str);

impl<'de> de::Deserializer<'de> for PathValueDeserializer<'de> {
  type Error = PathDeError;

  fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    visitor.visit_borrowed_str(self.0)
  }

  path_parse_primitives!(self, Ok::<&str, PathDeError>(self.0);
    deserialize_bool => visit_bool(bool),
    deserialize_i8 => visit_i8(i8),
    deserialize_i16 => visit_i16(i16),
    deserialize_i32 => visit_i32(i32),
    deserialize_i64 => visit_i64(i64),
    deserialize_i128 => visit_i128(i128),
    deserialize_u8 => visit_u8(u8),
    deserialize_u16 => visit_u16(u16),
    deserialize_u32 => visit_u32(u32),
    deserialize_u64 => visit_u64(u64),
    deserialize_u128 => visit_u128(u128),
    deserialize_f32 => visit_f32(f32),
    deserialize_f64 => visit_f64(f64),
    deserialize_char => visit_char(char),
  );

  fn deserialize_str<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    visitor.visit_borrowed_str(self.0)
  }

  fn deserialize_string<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    visitor.visit_borrowed_str(self.0)
  }

  fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    visitor.visit_some(self)
  }

  fn deserialize_newtype_struct<V: Visitor<'de>>(self, _name: &'static str, visitor: V) -> Result<V::Value, Self::Error> {
    visitor.visit_newtype_struct(self)
  }

  fn deserialize_enum<V: Visitor<'de>>(self, _name: &'static str, _variants: &'static [&'static str], visitor: V) -> Result<V::Value, Self::Error> {
    visitor.visit_enum(self.0.into_deserializer())
  }

  serde::forward_to_deserialize_any! {
    bytes byte_buf unit unit_struct seq tuple tuple_struct map struct identifier ignored_any
  }
}

struct PathDeserializer<'a> {
  params: &'a RouteParams,
}

impl<'a> PathDeserializer<'a> {
  #[inline]
  fn single(&self) -> Result<&'a str, PathDeError> {
    if self.params.len() == 1 { self.params.get_index(0).ok_or(PathDeError) } else { Err(PathDeError) }
  }
}

impl<'de> de::Deserializer<'de> for PathDeserializer<'de> {
  type Error = PathDeError;

  fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    visitor.visit_borrowed_str(self.single()?)
  }

  path_parse_primitives!(self, self.single();
    deserialize_bool => visit_bool(bool),
    deserialize_i8 => visit_i8(i8),
    deserialize_i16 => visit_i16(i16),
    deserialize_i32 => visit_i32(i32),
    deserialize_i64 => visit_i64(i64),
    deserialize_i128 => visit_i128(i128),
    deserialize_u8 => visit_u8(u8),
    deserialize_u16 => visit_u16(u16),
    deserialize_u32 => visit_u32(u32),
    deserialize_u64 => visit_u64(u64),
    deserialize_u128 => visit_u128(u128),
    deserialize_f32 => visit_f32(f32),
    deserialize_f64 => visit_f64(f64),
    deserialize_char => visit_char(char),
  );

  fn deserialize_str<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    visitor.visit_borrowed_str(self.single()?)
  }

  fn deserialize_string<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    visitor.visit_borrowed_str(self.single()?)
  }

  fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    match self.params.len() {
      0 => visitor.visit_none(),
      1 => visitor.visit_some(PathValueDeserializer(self.params.get_index(0).ok_or(PathDeError)?)),
      _ => Err(PathDeError),
    }
  }

  fn deserialize_newtype_struct<V: Visitor<'de>>(self, _name: &'static str, visitor: V) -> Result<V::Value, Self::Error> {
    visitor.visit_newtype_struct(PathValueDeserializer(self.single()?))
  }

  fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    visitor.visit_seq(PathSeqAccess { params: self.params, idx: 0 })
  }

  fn deserialize_tuple<V: Visitor<'de>>(self, len: usize, visitor: V) -> Result<V::Value, Self::Error> {
    if self.params.len() != len {
      return Err(PathDeError);
    }
    visitor.visit_seq(PathSeqAccess { params: self.params, idx: 0 })
  }

  fn deserialize_tuple_struct<V: Visitor<'de>>(self, _name: &'static str, len: usize, visitor: V) -> Result<V::Value, Self::Error> {
    self.deserialize_tuple(len, visitor)
  }

  fn deserialize_map<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    visitor.visit_map(PathMapAccess { params: self.params, idx: 0, cur_val: None })
  }

  fn deserialize_struct<V: Visitor<'de>>(self, _name: &'static str, _fields: &'static [&'static str], visitor: V) -> Result<V::Value, Self::Error> {
    self.deserialize_map(visitor)
  }

  fn deserialize_enum<V: Visitor<'de>>(self, _name: &'static str, _variants: &'static [&'static str], visitor: V) -> Result<V::Value, Self::Error> {
    visitor.visit_enum(self.single()?.into_deserializer())
  }

  serde::forward_to_deserialize_any! {
    bytes byte_buf unit unit_struct identifier ignored_any
  }
}

struct PathSeqAccess<'a> {
  params: &'a RouteParams,
  idx: usize,
}

impl<'de> SeqAccess<'de> for PathSeqAccess<'de> {
  type Error = PathDeError;
  fn next_element_seed<T: DeserializeSeed<'de>>(&mut self, seed: T) -> Result<Option<T::Value>, Self::Error> {
    let Some(raw) = self.params.get_index(self.idx) else { return Ok(None) };
    self.idx += 1;
    seed.deserialize(PathValueDeserializer(raw)).map(Some)
  }
}

struct PathMapAccess<'a> {
  params: &'a RouteParams,
  idx: usize,
  cur_val: Option<&'a str>,
}

impl<'de> MapAccess<'de> for PathMapAccess<'de> {
  type Error = PathDeError;
  fn next_key_seed<K: DeserializeSeed<'de>>(&mut self, seed: K) -> Result<Option<K::Value>, Self::Error> {
    let Some((k, v)) = self.params.get_pair(self.idx) else { return Ok(None) };
    self.idx += 1;
    self.cur_val = Some(v);
    seed.deserialize(k.into_deserializer()).map(Some)
  }
  fn next_value_seed<V: DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value, Self::Error> {
    let raw = self.cur_val.take().ok_or(PathDeError)?;
    seed.deserialize(PathValueDeserializer(raw))
  }
}

#[doc(hidden)]
pub struct ViaParts;

#[doc(hidden)]
pub struct ViaRequest;

/// Typed HTTP handler erased in O(1) into a [`Router`](super::Router) route slot.
///
/// Supports plain functions and closures with 0 to 8 extractors returning any `R: IntoResponse`.
/// Non-consuming extractors ([`FromRequestParts`]) may appear in any position, while at most one
/// body-consuming extractor ([`FromRequest`]) may appear as the final argument:
///
/// ```compile_fail
/// use cordis_package_sdk::wasi_http::{Path, Postcard, Router};
///
/// fn invalid_order(_body: Postcard<u32>, _id: Path<u64>) -> &'static str {
///   "unreachable"
/// }
///
/// let mut router = Router::new();
/// router.post_typed("/items/:id", invalid_order);
/// ```
pub trait Handler<T, S>: Sized + 'static {
  fn call(&self, req: Request, params: RouteParams, state: &S) -> Response;
}

impl<F, R, S> Handler<((),), S> for F
where
  F: Fn() -> R + 'static,
  R: IntoResponse,
{
  #[inline]
  fn call(&self, _req: Request, _params: RouteParams, _state: &S) -> Response {
    (self)().into_response()
  }
}

macro_rules! impl_handler {
  ([$($p:ident : $P:ident),*], $last:ident : $L:ident) => {
    impl<F, R, S, $($P,)* $L> Handler<(ViaParts, $($P,)* $L), S> for F
    where
      F: Fn($($P,)* $L) -> R + 'static,
      R: IntoResponse,
      $($P: FromRequestParts<S>,)*
      $L: FromRequestParts<S>,
    {
      #[inline]
      fn call(&self, req: Request, params: RouteParams, state: &S) -> Response {
        let (mut parts, _body) = RequestParts::from_request(req, params);
        $(
          let $p = match $P::from_request_parts(&mut parts, state) {
            Ok(v) => v,
            Err(rej) => return rej.into_response(),
          };
        )*
        let $last = match $L::from_request_parts(&mut parts, state) {
          Ok(v) => v,
          Err(rej) => return rej.into_response(),
        };
        (self)($($p,)* $last).into_response()
      }
    }

    impl<F, R, S, $($P,)* $L> Handler<(ViaRequest, $($P,)* $L), S> for F
    where
      F: Fn($($P,)* $L) -> R + 'static,
      R: IntoResponse,
      $($P: FromRequestParts<S>,)*
      $L: FromRequest<S>,
    {
      #[inline]
      fn call(&self, req: Request, params: RouteParams, state: &S) -> Response {
        #[allow(unused_mut)]
        let (mut parts, body) = RequestParts::from_request(req, params);
        $(
          let $p = match $P::from_request_parts(&mut parts, state) {
            Ok(v) => v,
            Err(rej) => return rej.into_response(),
          };
        )*
        let req = parts.into_request(body);
        let $last = match $L::from_request(req, state) {
          Ok(v) => v,
          Err(rej) => return rej.into_response(),
        };
        (self)($($p,)* $last).into_response()
      }
    }
  };
}

impl_handler!([], t1: T1);
impl_handler!([t1: T1], t2: T2);
impl_handler!([t1: T1, t2: T2], t3: T3);
impl_handler!([t1: T1, t2: T2, t3: T3], t4: T4);
impl_handler!([t1: T1, t2: T2, t3: T3, t4: T4], t5: T5);
impl_handler!([t1: T1, t2: T2, t3: T3, t4: T4, t5: T5], t6: T6);
impl_handler!([t1: T1, t2: T2, t3: T3, t4: T4, t5: T5, t6: T6], t7: T7);
impl_handler!([t1: T1, t2: T2, t3: T3, t4: T4, t5: T5, t6: T6, t7: T7], t8: T8);

/// Adapts a typed [`Handler<T, S>`] into a positional stateful route closure compatible with
/// [`Router::route_with_state`](super::Router::route_with_state) and its HTTP verb helpers.
#[inline]
pub fn typed<T, S, H>(handler: H) -> impl Fn(Request, RouteParams, &S) -> Response + 'static
where
  H: Handler<T, S>,
{
  move |req, params, state| handler.call(req, params, state)
}

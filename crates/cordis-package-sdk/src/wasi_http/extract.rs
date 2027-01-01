//! Minimal `#![no_std]` + `alloc` typed request extractors for [`Router`](super::Router) and [`Request`].

#[cfg(feature = "json")]
use super::Json;
use super::{IntoErrorResponse, IntoResponse, Params, Request, Response};
use alloc::{format, string::String, vec::Vec};
use core::fmt;
use serde::{
  Serialize,
  de::{
    self, DeserializeOwned, IntoDeserializer, Visitor,
    value::{Error as ValueDeError, MapDeserializer, SeqDeserializer},
  },
};

/// Default maximum `postcard` request body size accepted by the [`Postcard`] [`FromRequest`] extractor (1 MiB).
pub const DEFAULT_MAX_POSTCARD_BODY_BYTES: usize = 1024 * 1024;

/// Default maximum JSON request body size accepted by the [`Json`] [`FromRequest`] extractor (1 MiB).
#[cfg(feature = "json")]
pub const DEFAULT_MAX_JSON_BODY_BYTES: usize = 1024 * 1024;

/// Error returned by [`FromRequest`] extractors when incoming request data is missing or invalid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractError {
  pub status: u16,
  pub message: String,
}

impl ExtractError {
  #[inline]
  pub fn new(status: u16, message: impl Into<String>) -> Self {
    Self { status, message: message.into() }
  }

  #[inline]
  pub fn bad_request(message: impl Into<String>) -> Self {
    Self::new(400, message)
  }

  #[inline]
  pub fn unprocessable(message: impl Into<String>) -> Self {
    Self::new(422, message)
  }
}

impl fmt::Display for ExtractError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(&self.message)
  }
}

impl core::error::Error for ExtractError {}

impl IntoErrorResponse for ExtractError {
  #[inline]
  fn into_error_response(self) -> Response {
    Response::text(self.message).status(self.status)
  }
}

/// Typed `postcard` payload wrapper supporting both [`FromRequest`] extraction and [`IntoResponse`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Postcard<T>(pub T);

/// Typed URL query-string extractor backed by `serde` (`?key=value&...`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Query<T>(pub T);

/// Typed route path-parameter extractor backed by `serde` (`:param` / `*wildcard`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Path<T>(pub T);

impl<T: Serialize> IntoResponse for Postcard<T> {
  fn into_response(self) -> Response {
    Response::ok_postcard(&self.0).unwrap_or_else(|e| e.to_response())
  }
}

/// Extracts a typed value from an incoming [`Request`] and matched route [`Params`].
pub trait FromRequest: Sized {
  type Error: IntoErrorResponse;

  fn from_request(req: &Request, params: &Params) -> Result<Self, Self::Error>;

  /// Extracts a typed value taking ownership of `req` and `params` to avoid cloning
  /// request bodies or route parameters.
  #[inline]
  fn from_request_owned(req: Request, params: Params) -> Result<Self, Self::Error> {
    Self::from_request(&req, &params)
  }
}

impl FromRequest for () {
  type Error = ExtractError;

  #[inline]
  fn from_request(_req: &Request, _params: &Params) -> Result<Self, Self::Error> {
    Ok(())
  }
}

impl FromRequest for Params {
  type Error = ExtractError;

  #[inline]
  fn from_request(_req: &Request, params: &Params) -> Result<Self, Self::Error> {
    Ok(params.clone())
  }

  #[inline]
  fn from_request_owned(_req: Request, params: Params) -> Result<Self, Self::Error> {
    Ok(params)
  }
}

impl FromRequest for Request {
  type Error = ExtractError;

  #[inline]
  fn from_request(req: &Request, _params: &Params) -> Result<Self, Self::Error> {
    Ok(req.clone())
  }

  #[inline]
  fn from_request_owned(req: Request, _params: Params) -> Result<Self, Self::Error> {
    Ok(req)
  }
}

impl FromRequest for Vec<u8> {
  type Error = ExtractError;

  #[inline]
  fn from_request(req: &Request, _params: &Params) -> Result<Self, Self::Error> {
    Ok(req.body.clone())
  }

  #[inline]
  fn from_request_owned(req: Request, _params: Params) -> Result<Self, Self::Error> {
    Ok(req.body)
  }
}

impl FromRequest for String {
  type Error = ExtractError;

  fn from_request(req: &Request, _params: &Params) -> Result<Self, Self::Error> {
    req.text().map(String::from).map_err(|_| ExtractError::bad_request("invalid UTF-8 request body"))
  }

  fn from_request_owned(req: Request, _params: Params) -> Result<Self, Self::Error> {
    String::from_utf8(req.body).map_err(|_| ExtractError::bad_request("invalid UTF-8 request body"))
  }
}

impl<T: DeserializeOwned> FromRequest for Postcard<T> {
  type Error = ExtractError;

  fn from_request(req: &Request, _params: &Params) -> Result<Self, Self::Error> {
    if req.body.len() > DEFAULT_MAX_POSTCARD_BODY_BYTES {
      return Err(ExtractError::new(413, format!("postcard request body exceeds limit of {DEFAULT_MAX_POSTCARD_BODY_BYTES} bytes")));
    }
    req.postcard().map(Self).map_err(|_| ExtractError::bad_request("invalid postcard request body"))
  }
}

impl<T: DeserializeOwned> FromRequest for Query<T> {
  type Error = ExtractError;

  fn from_request(req: &Request, _params: &Params) -> Result<Self, Self::Error> {
    let pairs = req.query_params();
    T::deserialize(QueryDeserializer(&pairs)).map(Self).map_err(|e| ExtractError::bad_request(format!("invalid query parameters: {e}")))
  }
}

impl<T: DeserializeOwned> FromRequest for Path<T> {
  type Error = ExtractError;

  fn from_request(_req: &Request, params: &Params) -> Result<Self, Self::Error> {
    T::deserialize(PathDeserializer(params)).map(Self).map_err(|e| ExtractError::bad_request(format!("invalid path parameters: {e}")))
  }
}

#[derive(Clone, Copy)]
struct StrValueDeserializer<'de>(&'de str);

impl<'de> IntoDeserializer<'de, ValueDeError> for StrValueDeserializer<'de> {
  type Deserializer = Self;

  #[inline]
  fn into_deserializer(self) -> Self::Deserializer {
    self
  }
}

macro_rules! impl_str_de_helpers {
  (common) => {
    fn deserialize_unit_struct<V: Visitor<'de>>(self, _: &'static str, v: V) -> Result<V::Value, Self::Error> {
      self.deserialize_unit(v)
    }
    fn deserialize_newtype_struct<V: Visitor<'de>>(self, _: &'static str, v: V) -> Result<V::Value, Self::Error> {
      v.visit_newtype_struct(self)
    }
    fn deserialize_ignored_any<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
      v.visit_unit()
    }
  };
  (parse: $($fn_name:ident => $ty:ty, $visit:ident);* $(;)?) => {
    $(fn $fn_name<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
      v.$visit(self.0.parse::<$ty>().map_err(|e| de::Error::custom(format!("invalid value '{}': {e}", self.0)))?)
    })*
  };
  (forward_single: $($fn_name:ident);* $(;)?) => {
    $(fn $fn_name<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
      StrValueDeserializer(self.single_value()?).$fn_name(v)
    })*
  };
}

impl<'de> de::Deserializer<'de> for StrValueDeserializer<'de> {
  type Error = ValueDeError;
  serde::forward_to_deserialize_any! { str string identifier seq tuple tuple_struct map struct }

  #[inline]
  fn deserialize_any<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
    v.visit_borrowed_str(self.0)
  }

  fn deserialize_bytes<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
    v.visit_borrowed_bytes(self.0.as_bytes())
  }

  fn deserialize_byte_buf<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
    self.deserialize_bytes(v)
  }

  fn deserialize_option<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
    v.visit_some(self)
  }

  fn deserialize_unit<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
    if self.0.is_empty() { v.visit_unit() } else { Err(de::Error::custom(format!("expected empty unit value, got '{}'", self.0))) }
  }

  fn deserialize_enum<V: Visitor<'de>>(self, _: &'static str, _: &'static [&'static str], v: V) -> Result<V::Value, Self::Error> {
    v.visit_enum(self.0.into_deserializer())
  }

  impl_str_de_helpers!(common);
  impl_str_de_helpers!(
    parse:
      deserialize_bool => bool, visit_bool; deserialize_char => char, visit_char;
      deserialize_i8 => i8, visit_i8; deserialize_i16 => i16, visit_i16; deserialize_i32 => i32, visit_i32; deserialize_i64 => i64, visit_i64; deserialize_i128 => i128, visit_i128;
      deserialize_u8 => u8, visit_u8; deserialize_u16 => u16, visit_u16; deserialize_u32 => u32, visit_u32; deserialize_u64 => u64, visit_u64; deserialize_u128 => u128, visit_u128;
      deserialize_f32 => f32, visit_f32; deserialize_f64 => f64, visit_f64
  );
}

struct QueryDeserializer<'de>(&'de [(String, String)]);

impl<'de> de::Deserializer<'de> for QueryDeserializer<'de> {
  type Error = ValueDeError;
  serde::forward_to_deserialize_any! {
    bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
    bytes byte_buf option seq tuple tuple_struct map struct enum identifier
  }

  fn deserialize_any<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
    v.visit_map(MapDeserializer::new(self.0.iter().map(|(k, val)| (k.as_str(), StrValueDeserializer(val.as_str())))))
  }

  fn deserialize_unit<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
    if self.0.is_empty() { v.visit_unit() } else { Err(de::Error::custom(format!("expected 0 query parameters, found {}", self.0.len()))) }
  }

  impl_str_de_helpers!(common);
}

#[derive(Clone, Copy)]
struct PathDeserializer<'de>(&'de Params);

impl<'de> PathDeserializer<'de> {
  fn single_value(self) -> Result<&'de str, ValueDeError> {
    match self.0.len() {
      1 => Ok(self.0.iter().next().map_or("", |(_, v)| v)),
      n => Err(de::Error::custom(format!("expected 1 path parameter, found {n}"))),
    }
  }

  fn seq_de(self) -> SeqDeserializer<impl Iterator<Item = StrValueDeserializer<'de>>, ValueDeError> {
    SeqDeserializer::new(self.0.iter().map(|(_, v)| StrValueDeserializer(v)))
  }
}

impl<'de> de::Deserializer<'de> for PathDeserializer<'de> {
  type Error = ValueDeError;
  serde::forward_to_deserialize_any! { map struct }

  fn deserialize_any<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
    v.visit_map(MapDeserializer::new(self.0.iter().map(|(k, val)| (k, StrValueDeserializer(val)))))
  }

  fn deserialize_seq<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
    v.visit_seq(self.seq_de())
  }

  fn deserialize_tuple<V: Visitor<'de>>(self, len: usize, v: V) -> Result<V::Value, Self::Error> {
    let count = self.0.len();
    if count != len { Err(de::Error::custom(format!("expected {len} path parameters, found {count}"))) } else { v.visit_seq(self.seq_de()) }
  }

  fn deserialize_tuple_struct<V: Visitor<'de>>(self, _: &'static str, len: usize, v: V) -> Result<V::Value, Self::Error> {
    self.deserialize_tuple(len, v)
  }

  fn deserialize_option<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
    match self.0.len() {
      0 => v.visit_none(),
      1 => v.visit_some(StrValueDeserializer(self.single_value()?)),
      n => Err(de::Error::custom(format!("expected at most 1 path parameter, found {n}"))),
    }
  }

  fn deserialize_unit<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
    let n = self.0.len();
    if n == 0 { v.visit_unit() } else { Err(de::Error::custom(format!("expected 0 path parameters, found {n}"))) }
  }

  fn deserialize_enum<V: Visitor<'de>>(self, name: &'static str, variants: &'static [&'static str], v: V) -> Result<V::Value, Self::Error> {
    StrValueDeserializer(self.single_value()?).deserialize_enum(name, variants, v)
  }

  impl_str_de_helpers!(common);
  impl_str_de_helpers!(
    forward_single:
      deserialize_bool; deserialize_i8; deserialize_i16; deserialize_i32; deserialize_i64; deserialize_i128;
      deserialize_u8; deserialize_u16; deserialize_u32; deserialize_u64; deserialize_u128;
      deserialize_f32; deserialize_f64; deserialize_char; deserialize_str; deserialize_string;
      deserialize_bytes; deserialize_byte_buf; deserialize_identifier
  );
}

#[cfg(feature = "json")]
impl<T: DeserializeOwned> FromRequest for Json<T> {
  type Error = ExtractError;

  fn from_request(req: &Request, _params: &Params) -> Result<Self, Self::Error> {
    if req.body.len() > DEFAULT_MAX_JSON_BODY_BYTES {
      return Err(ExtractError::new(413, format!("JSON request body exceeds limit of {DEFAULT_MAX_JSON_BODY_BYTES} bytes")));
    }
    req.json().map(Self).map_err(|_| ExtractError::bad_request("invalid JSON request body"))
  }
}

impl<T: FromRequest> FromRequest for Option<T> {
  type Error = ExtractError;

  #[inline]
  fn from_request(req: &Request, params: &Params) -> Result<Self, Self::Error> {
    Ok(T::from_request(req, params).ok())
  }

  #[inline]
  fn from_request_owned(req: Request, params: Params) -> Result<Self, Self::Error> {
    Ok(T::from_request_owned(req, params).ok())
  }
}

impl<A: FromRequest, B: FromRequest> FromRequest for (A, B) {
  type Error = Response;

  fn from_request(req: &Request, params: &Params) -> Result<Self, Self::Error> {
    let a = A::from_request(req, params).map_err(IntoErrorResponse::into_error_response)?;
    let b = B::from_request(req, params).map_err(IntoErrorResponse::into_error_response)?;
    Ok((a, b))
  }

  fn from_request_owned(req: Request, params: Params) -> Result<Self, Self::Error> {
    let a = A::from_request(&req, &params).map_err(IntoErrorResponse::into_error_response)?;
    let b = B::from_request_owned(req, params).map_err(IntoErrorResponse::into_error_response)?;
    Ok((a, b))
  }
}

impl<A: FromRequest, B: FromRequest, C: FromRequest> FromRequest for (A, B, C) {
  type Error = Response;

  fn from_request(req: &Request, params: &Params) -> Result<Self, Self::Error> {
    let a = A::from_request(req, params).map_err(IntoErrorResponse::into_error_response)?;
    let b = B::from_request(req, params).map_err(IntoErrorResponse::into_error_response)?;
    let c = C::from_request(req, params).map_err(IntoErrorResponse::into_error_response)?;
    Ok((a, b, c))
  }

  fn from_request_owned(req: Request, params: Params) -> Result<Self, Self::Error> {
    let a = A::from_request(&req, &params).map_err(IntoErrorResponse::into_error_response)?;
    let b = B::from_request(&req, &params).map_err(IntoErrorResponse::into_error_response)?;
    let c = C::from_request_owned(req, params).map_err(IntoErrorResponse::into_error_response)?;
    Ok((a, b, c))
  }
}

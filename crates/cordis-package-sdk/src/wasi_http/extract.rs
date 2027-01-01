//! Minimal `#![no_std]` + `alloc` typed request extractors for [`Router`](super::Router) and [`Request`].

#[cfg(feature = "json")]
use super::Json;
use super::{IntoErrorResponse, IntoResponse, Params, Request, Response};
use alloc::{string::String, vec::Vec};
use core::fmt;
use serde::{Serialize, de::DeserializeOwned};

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

impl<T: Serialize> IntoResponse for Postcard<T> {
  fn into_response(self) -> Response {
    Response::ok_postcard(&self.0).unwrap_or_else(|e| e.to_response())
  }
}

/// Extracts a typed value from an incoming [`Request`] and matched route [`Params`].
pub trait FromRequest: Sized {
  type Error: IntoErrorResponse;

  fn from_request(req: &Request, params: &Params) -> Result<Self, Self::Error>;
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
}

impl FromRequest for Request {
  type Error = ExtractError;

  #[inline]
  fn from_request(req: &Request, _params: &Params) -> Result<Self, Self::Error> {
    Ok(req.clone())
  }
}

impl FromRequest for Vec<u8> {
  type Error = ExtractError;

  #[inline]
  fn from_request(req: &Request, _params: &Params) -> Result<Self, Self::Error> {
    Ok(req.body.clone())
  }
}

impl FromRequest for String {
  type Error = ExtractError;

  fn from_request(req: &Request, _params: &Params) -> Result<Self, Self::Error> {
    req.text().map(String::from).map_err(|_| ExtractError::bad_request("invalid UTF-8 request body"))
  }
}

impl<T: DeserializeOwned> FromRequest for Postcard<T> {
  type Error = ExtractError;

  fn from_request(req: &Request, _params: &Params) -> Result<Self, Self::Error> {
    req.postcard().map(Self).map_err(|_| ExtractError::bad_request("invalid postcard request body"))
  }
}

#[cfg(feature = "json")]
impl<T: DeserializeOwned> FromRequest for Json<T> {
  type Error = ExtractError;

  fn from_request(req: &Request, _params: &Params) -> Result<Self, Self::Error> {
    req.json().map(Self).map_err(|_| ExtractError::bad_request("invalid JSON request body"))
  }
}

impl<T: FromRequest> FromRequest for Option<T> {
  type Error = ExtractError;

  #[inline]
  fn from_request(req: &Request, params: &Params) -> Result<Self, Self::Error> {
    Ok(T::from_request(req, params).ok())
  }
}

macro_rules! impl_tuple_from_request {
  ($($ty:ident),+ $(,)?) => {
    impl<$($ty: FromRequest),+> FromRequest for ($($ty,)+) {
      type Error = Response;

      fn from_request(req: &Request, params: &Params) -> Result<Self, Self::Error> {
        Ok(($($ty::from_request(req, params).map_err(IntoErrorResponse::into_error_response)?,)+))
      }
    }
  };
}

impl_tuple_from_request!(A, B);
impl_tuple_from_request!(A, B, C);

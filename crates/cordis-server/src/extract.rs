use crate::protocol::RouteDescriptor;
use crate::request::descriptor_full_pattern;
#[cfg(feature = "json")]
use crate::response::Json;
use crate::response::Postcard;
#[cfg(not(target_arch = "wasm32"))]
use crate::response::{HttpResponseData, IntoResponse, Response};
use crate::{Headers, Request, Res, ServerError};
use bytes::Bytes;
#[cfg(not(target_arch = "wasm32"))]
use futures_util::future::BoxFuture;
use serde::de::DeserializeOwned;
use std::fmt;
use std::future::Future;
use std::ops::{Deref, DerefMut};
use std::sync::Arc;

/// Synchronous extractor for request parts that do not consume the body.
pub trait FromRequestParts: Sized {
  fn from_request_parts(req: &Request) -> Res<Self>;
}

/// Asynchronous extractor that may consume the request body.
pub trait FromRequest: Sized {
  fn from_request(req: Request) -> impl Future<Output = Res<Self>> + Send;
}

/// Deserialized route path parameters (`Request::params_as`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Path<T>(pub T);

/// Deserialized URL query parameters (`Request::query_as`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Query<T>(pub T);

/// Shared application state registered on [`crate::Server`] (`Request::state`).
#[derive(Debug)]
pub struct State<T>(pub Arc<T>);

/// Per-request extension inserted by middleware or hooks (`Request::ext`).
#[derive(Debug)]
pub struct Extension<T>(pub Arc<T>);

/// Deserialized `application/x-www-form-urlencoded` request body (`Request::form_as`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Form<T>(pub T);

/// Matched router pattern for the current request (`Request::matched_route`).
#[derive(Clone)]
pub struct MatchedPath(Arc<RouteDescriptor>);

impl MatchedPath {
  #[inline]
  pub fn as_str(&self) -> &str {
    descriptor_full_pattern(&self.0)
  }
}

impl Deref for MatchedPath {
  type Target = str;
  #[inline]
  fn deref(&self) -> &Self::Target {
    self.as_str()
  }
}

impl AsRef<str> for MatchedPath {
  #[inline]
  fn as_ref(&self) -> &str {
    self.as_str()
  }
}

impl fmt::Debug for MatchedPath {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_tuple("MatchedPath").field(&self.as_str()).finish()
  }
}

impl fmt::Display for MatchedPath {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(self.as_str())
  }
}

impl PartialEq for MatchedPath {
  #[inline]
  fn eq(&self, other: &Self) -> bool {
    self.as_str() == other.as_str()
  }
}

impl Eq for MatchedPath {}

macro_rules! impl_wrapper_deref {
  ($($ty:ident),* $(,)?) => {
    $(
      impl<T> Deref for $ty<T> {
        type Target = T;
        #[inline]
        fn deref(&self) -> &Self::Target {
          &self.0
        }
      }
      impl<T> DerefMut for $ty<T> {
        #[inline]
        fn deref_mut(&mut self) -> &mut Self::Target {
          &mut self.0
        }
      }
    )*
  };
}
impl_wrapper_deref!(Path, Query, Form);

macro_rules! impl_arc_wrapper {
  ($($ty:ident),* $(,)?) => {
    $(
      impl<T> Clone for $ty<T> {
        #[inline]
        fn clone(&self) -> Self {
          Self(Arc::clone(&self.0))
        }
      }
      impl<T> Deref for $ty<T> {
        type Target = T;
        #[inline]
        fn deref(&self) -> &Self::Target {
          &self.0
        }
      }
    )*
  };
}
impl_arc_wrapper!(State, Extension);

impl<T: DeserializeOwned> FromRequestParts for Path<T> {
  #[inline]
  fn from_request_parts(req: &Request) -> Res<Self> {
    req.params_as().map(Self)
  }
}

impl<T: DeserializeOwned> FromRequestParts for Query<T> {
  #[inline]
  fn from_request_parts(req: &Request) -> Res<Self> {
    req.query_as().map(Self)
  }
}

impl<T: Send + Sync + 'static> FromRequestParts for State<T> {
  #[inline]
  fn from_request_parts(req: &Request) -> Res<Self> {
    req.state::<T>().map(Self).ok_or_else(|| ServerError::internal(format!("missing application state: {}", std::any::type_name::<T>())))
  }
}

impl<T: Send + Sync + 'static> FromRequestParts for Extension<T> {
  #[inline]
  fn from_request_parts(req: &Request) -> Res<Self> {
    req.ext::<T>().map(Self).ok_or_else(|| ServerError::internal(format!("missing request extension: {}", std::any::type_name::<T>())))
  }
}

impl FromRequestParts for Headers {
  #[inline]
  fn from_request_parts(req: &Request) -> Res<Self> {
    Ok(req.headers().clone())
  }
}

impl FromRequestParts for MatchedPath {
  #[inline]
  fn from_request_parts(req: &Request) -> Res<Self> {
    req.matched_route_descriptor().map(Self).ok_or_else(|| ServerError::internal("missing matched route path"))
  }
}

impl<T: FromRequestParts> FromRequestParts for Option<T> {
  #[inline]
  fn from_request_parts(req: &Request) -> Res<Self> {
    Ok(T::from_request_parts(req).ok())
  }
}

impl<T: FromRequestParts> FromRequestParts for Result<T, ServerError> {
  #[inline]
  fn from_request_parts(req: &Request) -> Res<Self> {
    Ok(T::from_request_parts(req))
  }
}

impl<T: FromRequestParts + Send> FromRequest for T {
  #[inline]
  fn from_request(req: Request) -> impl Future<Output = Res<Self>> + Send {
    std::future::ready(T::from_request_parts(&req))
  }
}

impl FromRequest for Request {
  #[inline]
  fn from_request(req: Request) -> impl Future<Output = Res<Self>> + Send {
    std::future::ready(Ok(req))
  }
}

impl FromRequest for Bytes {
  #[inline]
  async fn from_request(req: Request) -> Res<Self> {
    req.body_bytes().await
  }
}

impl FromRequest for String {
  #[inline]
  async fn from_request(req: Request) -> Res<Self> {
    req.text().await
  }
}

impl<T: DeserializeOwned + Send> FromRequest for Form<T> {
  #[inline]
  async fn from_request(req: Request) -> Res<Self> {
    req.form_as().await.map(Self)
  }
}

impl<T: DeserializeOwned + Send> FromRequest for Postcard<T> {
  #[inline]
  async fn from_request(req: Request) -> Res<Self> {
    req.postcard().await.map(Self)
  }
}

#[cfg(feature = "json")]
impl<T: DeserializeOwned + Send> FromRequest for Json<T> {
  #[inline]
  async fn from_request(req: Request) -> Res<Self> {
    req.json().await.map(Self)
  }
}

/// Zero-cost monomorphized handler trait supporting 0 to 8 typed extractors.
///
/// Preceding arguments must implement [`FromRequestParts`] and the final argument
/// implements [`FromRequest`], preventing double body consumption at compile time.
#[cfg(not(target_arch = "wasm32"))]
pub trait Handler<T>: Send + Sync + 'static {
  fn call(self: Arc<Self>, req: Request, res: Response) -> BoxFuture<'static, Res<Option<HttpResponseData>>>;
}

#[cfg(not(target_arch = "wasm32"))]
impl<F, Fut, R> Handler<()> for F
where
  F: Fn() -> Fut + Send + Sync + 'static,
  Fut: Future<Output = R> + Send + 'static,
  R: IntoResponse,
{
  fn call(self: Arc<Self>, _req: Request, res: Response) -> BoxFuture<'static, Res<Option<HttpResponseData>>> {
    let fut = (self)();
    Box::pin(async move {
      fut.await.into_response(&res)?;
      Ok(None)
    })
  }
}

#[cfg(not(target_arch = "wasm32"))]
macro_rules! impl_handler {
  ([$($p:ident),*], $last:ident) => {
    #[allow(non_snake_case)]
    impl<F, Fut, R, $($p,)* $last> Handler<($($p,)* $last,)> for F
    where
      F: Fn($($p,)* $last) -> Fut + Send + Sync + 'static,
      Fut: Future<Output = R> + Send + 'static,
      R: IntoResponse,
      $($p: FromRequestParts + Send,)*
      $last: FromRequest + Send,
    {
      fn call(self: Arc<Self>, req: Request, res: Response) -> BoxFuture<'static, Res<Option<HttpResponseData>>> {
        Box::pin(async move {
          $(let $p = $p::from_request_parts(&req)?;)*
          let $last = $last::from_request(req).await?;
          (self)($($p,)* $last).await.into_response(&res)?;
          Ok(None)
        })
      }
    }
  };
}

#[cfg(not(target_arch = "wasm32"))]
impl_handler!([], T1);
#[cfg(not(target_arch = "wasm32"))]
impl_handler!([T1], T2);
#[cfg(not(target_arch = "wasm32"))]
impl_handler!([T1, T2], T3);
#[cfg(not(target_arch = "wasm32"))]
impl_handler!([T1, T2, T3], T4);
#[cfg(not(target_arch = "wasm32"))]
impl_handler!([T1, T2, T3, T4], T5);
#[cfg(not(target_arch = "wasm32"))]
impl_handler!([T1, T2, T3, T4, T5], T6);
#[cfg(not(target_arch = "wasm32"))]
impl_handler!([T1, T2, T3, T4, T5, T6], T7);
#[cfg(not(target_arch = "wasm32"))]
impl_handler!([T1, T2, T3, T4, T5, T6, T7], T8);

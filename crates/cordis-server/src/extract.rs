#[cfg(feature = "json")]
use crate::Json;
use crate::http::cookie::{CookieJar, CookieKeyRing, PrivateCookieJar, SignedCookieJar};
#[cfg(not(target_arch = "wasm32"))]
use crate::server::RouteNext;
use crate::{Headers, Postcard, Request, Res, ServerError, protocol::RouteDescriptor};
#[cfg(not(target_arch = "wasm32"))]
use crate::{HttpResponseData, IntoResponse, Response};
use bytes::Bytes;
#[cfg(not(target_arch = "wasm32"))]
use futures_util::future::BoxFuture;
use serde::de::DeserializeOwned;
use std::borrow::Cow;
use std::net::IpAddr;
use std::ops::{Deref, DerefMut};
use std::{fmt, future::Future, sync::Arc};
pub trait FromRef<T> {
  fn from_ref(input: &T) -> Self;
}
impl<T: Clone> FromRef<T> for T {
  #[inline]
  fn from_ref(input: &T) -> Self {
    input.clone()
  }
}
pub trait FromRequestParts: Sized {
  #[inline]
  fn try_from_request_parts_sync(_req: &Request) -> Option<Res<Self>> {
    None
  }
  fn from_request_parts(req: &Request) -> impl Future<Output = Res<Self>> + Send;
}
pub trait FromRequest: Sized {
  #[inline]
  fn try_from_request_sync(_req: &Request) -> Option<Res<Self>> {
    None
  }
  fn from_request(req: Request) -> impl Future<Output = Res<Self>> + Send;
}
macro_rules! def_wrappers {
  (val: $($ty:ident),*) => {
    $(
      #[derive(Debug, Clone, Copy, PartialEq, Eq)]
      pub struct $ty<T>(pub T);
      impl<T> Deref for $ty<T> { type Target = T; #[inline] fn deref(&self) -> &T { &self.0 } }
      impl<T> DerefMut for $ty<T> { #[inline] fn deref_mut(&mut self) -> &mut T { &mut self.0 } }
    )*
  };
  (arc: $($ty:ident),*) => {
    $(
      #[derive(Debug)]
      pub struct $ty<T>(pub Arc<T>);
      impl<T> Clone for $ty<T> { #[inline] fn clone(&self) -> Self { Self(Arc::clone(&self.0)) } }
      impl<T> Deref for $ty<T> { type Target = T; #[inline] fn deref(&self) -> &T { &self.0 } }
    )*
  };
  (str: $($(#[$m:meta])* $ty:ident($inner:ty)),* $(,)?) => {
    $(
      $(#[$m])*
      #[derive(Debug, Clone, PartialEq, Eq, Hash)]
      pub struct $ty(pub $inner);
      impl $ty { #[inline] pub fn as_str(&self) -> &str { &self.0 } }
      impl Deref for $ty { type Target = str; #[inline] fn deref(&self) -> &str { &self.0 } }
      impl AsRef<str> for $ty { #[inline] fn as_ref(&self) -> &str { &self.0 } }
      impl fmt::Display for $ty { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(&self.0) } }
    )*
  };
  (meta: $($(#[$m:meta])* $ty:ident($inner:ty)),* $(,)?) => {
    $(
      $(#[$m])*
      #[derive(Debug, Clone, PartialEq, Eq, Hash)]
      pub struct $ty(pub $inner);
      impl Deref for $ty { type Target = $inner; #[inline] fn deref(&self) -> &$inner { &self.0 } }
      impl AsRef<$inner> for $ty { #[inline] fn as_ref(&self) -> &$inner { &self.0 } }
    )*
  };
}
def_wrappers!(val: Path, Query, Form);
def_wrappers!(arc: State, Extension);
def_wrappers!(str: Method(Cow<'static, str>), Uri(String), Host(String), #[derive(Copy)] Scheme(&'static str));
def_wrappers!(meta: RawQuery(Option<String>), #[derive(Copy)] ClientIp(IpAddr));
impl fmt::Display for ClientIp {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    fmt::Display::fmt(&self.0, f)
  }
}
#[derive(Clone)]
pub struct MatchedPath(Arc<RouteDescriptor>);
impl MatchedPath {
  #[inline]
  pub fn as_str(&self) -> &str {
    self.0.pattern.full_pattern()
  }
}
impl Deref for MatchedPath {
  type Target = str;
  fn deref(&self) -> &str {
    self.as_str()
  }
}
impl AsRef<str> for MatchedPath {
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
  fn eq(&self, other: &Self) -> bool {
    self.as_str() == other.as_str()
  }
}
impl Eq for MatchedPath {}
macro_rules! impl_extract {
  (parts: $($(#[$m:meta])* impl[$($g:tt)*] $ty:ty => |$req:ident| $body:expr;)*) => {
    $(
      $(#[$m])*
      impl<$($g)*> FromRequestParts for $ty {
        #[inline]
        fn try_from_request_parts_sync($req: &Request) -> Option<Res<Self>> {
          Some($body)
        }
        #[inline]
        fn from_request_parts($req: &Request) -> impl Future<Output = Res<Self>> + Send {
          std::future::ready($body)
        }
      }
    )*
  };
  (async: $($(#[$m:meta])* impl[$($g:tt)*] $ty:ty => |$req:ident| $body:expr;)*) => {
    $($(#[$m])* impl<$($g)*> FromRequest for $ty { #[inline] async fn from_request($req: Request) -> Res<Self> { $body } })*
  };
}
impl_extract! {
  parts:
  impl[T: DeserializeOwned + Send] Path<T> => |req| req.params_as().map(Self);
  impl[T: DeserializeOwned + Send] Query<T> => |req| req.query_as().map(Self);
  impl[T: Send + Sync + 'static] State<T> => |req| req.state::<T>().map(Self).ok_or_else(|| ServerError::internal(format!("missing application state: {}", std::any::type_name::<T>())));
  impl[T: Send + Sync + 'static] Extension<T> => |req| req.ext::<T>().map(Self).ok_or_else(|| ServerError::internal(format!("missing request extension: {}", std::any::type_name::<T>())));
  impl[] Headers => |req| Ok(req.headers().clone());
  impl[] Method => |req| Ok(Self(req.method_cow()));
  impl[] Uri => |req| Ok(Self(req.url().to_owned()));
  impl[] RawQuery => |req| Ok(Self(req.raw_query().map(str::to_owned)));
  impl[] Host => |req| req.host().map(|h| Self(h.to_owned())).ok_or_else(|| ServerError::bad_request("missing host header").with_code("MISSING_HOST"));
  impl[] Scheme => |req| Ok(Self(req.scheme()));
  impl[] ClientIp => |req| req.client_ip().map(Self).ok_or_else(|| ServerError::bad_request("missing client IP").with_code("MISSING_CLIENT_IP"));
  impl[] MatchedPath => |req| req.matched_route_descriptor().map(Self).ok_or_else(|| ServerError::internal("missing matched route path"));
  impl[] Request => |req| Ok(req.clone());
  impl[] CookieJar => |req| Ok(CookieJar::from_cookies(req.cookies().clone()));
}
macro_rules! impl_keyed_cookie_jar_extract {
  ($($ty:ident),* $(,)?) => {
    $(
      impl FromRequestParts for $ty {
        #[inline]
        fn try_from_request_parts_sync(req: &Request) -> Option<Res<Self>> {
          Some(
            req
              .state::<CookieKeyRing>()
              .map(|ring| Self::from_jar(CookieJar::from_cookies(req.cookies().clone()), ring))
              .ok_or_else(|| ServerError::internal(format!("missing application state: {}", std::any::type_name::<CookieKeyRing>()))),
          )
        }
        #[inline]
        fn from_request_parts(req: &Request) -> impl Future<Output = Res<Self>> + Send {
          std::future::ready(Self::try_from_request_parts_sync(req).unwrap())
        }
      }
    )*
  };
}
impl_keyed_cookie_jar_extract!(SignedCookieJar, PrivateCookieJar);
impl<T: FromRequestParts + Send> FromRequestParts for Option<T> {
  #[inline]
  fn try_from_request_parts_sync(req: &Request) -> Option<Res<Self>> {
    T::try_from_request_parts_sync(req).map(|r| Ok(r.ok()))
  }
  #[inline]
  async fn from_request_parts(req: &Request) -> Res<Self> {
    Ok(T::from_request_parts(req).await.ok())
  }
}
impl<T: FromRequestParts + Send> FromRequestParts for Result<T, ServerError> {
  #[inline]
  fn try_from_request_parts_sync(req: &Request) -> Option<Res<Self>> {
    T::try_from_request_parts_sync(req).map(Ok)
  }
  #[inline]
  async fn from_request_parts(req: &Request) -> Res<Self> {
    Ok(T::from_request_parts(req).await)
  }
}
impl<T: FromRequestParts + Send> FromRequest for T {
  #[inline]
  fn try_from_request_sync(req: &Request) -> Option<Res<Self>> {
    T::try_from_request_parts_sync(req)
  }
  #[inline]
  async fn from_request(req: Request) -> Res<Self> {
    T::from_request_parts(&req).await
  }
}
impl_extract! {
  async:
  impl[] Bytes => |req| req.body_bytes().await;
  impl[] String => |req| req.text().await;
  impl[T: DeserializeOwned + Send] Form<T> => |req| req.form_as().await.map(Self);
  impl[T: DeserializeOwned + Send] Postcard<T> => |req| req.postcard().await.map(Self);
  #[cfg(feature = "json")]
  impl[T: DeserializeOwned + Send] Json<T> => |req| req.json().await.map(Self);
}
#[cfg(not(target_arch = "wasm32"))]
pub trait Handler<T>: Send + Sync + 'static {
  fn call(self: &Arc<Self>, req: Request, res: Response) -> BoxFuture<'static, Res<Option<HttpResponseData>>>;
}
#[cfg(not(target_arch = "wasm32"))]
impl<F: Fn() -> Fut + Send + Sync + 'static, Fut: Future<Output = R> + Send + 'static, R: IntoResponse> Handler<()> for F {
  fn call(self: &Arc<Self>, _req: Request, res: Response) -> BoxFuture<'static, Res<Option<HttpResponseData>>> {
    let fut = (self)();
    Box::pin(async move {
      fut.await.into_response(&res)?;
      Ok(None)
    })
  }
}
#[cfg(not(target_arch = "wasm32"))]
macro_rules! extract_parts_sync {
  ($req:ident, $all_sync:ident, $($p:ident),*) => {
    let mut $all_sync = true;
    $(
      let $p = if $all_sync {
        match $p::try_from_request_parts_sync(&$req) {
          Some(Ok(v)) => Some(v),
          Some(Err(e)) => return Box::pin(std::future::ready(Err(e))),
          None => {
            $all_sync = false;
            None
          }
        }
      } else {
        None
      };
    )*
  };
}
#[cfg(not(target_arch = "wasm32"))]
macro_rules! impl_handlers {
  ($(([$($p:ident),*], $last:ident)),* $(,)?) => {
    $(
      #[allow(non_snake_case, unused_mut)]
      impl<F, Fut, R, $($p,)* $last> Handler<($($p,)* $last,)> for F
      where F: Fn($($p,)* $last) -> Fut + Send + Sync + 'static, Fut: Future<Output = R> + Send + 'static, R: IntoResponse, $($p: FromRequestParts + Send + 'static,)* $last: FromRequest + Send {
        fn call(self: &Arc<Self>, req: Request, res: Response) -> BoxFuture<'static, Res<Option<HttpResponseData>>> {
          extract_parts_sync!(req, all_sync, $($p),*);
          if all_sync {
            match $last::try_from_request_sync(&req) {
              Some(Ok($last)) => {
                #[allow(irrefutable_let_patterns)]
                if let ($(Some($p),)*) = ($($p,)*) {
                  drop(req);
                  let fut = (self)($($p,)* $last);
                  return Box::pin(async move {
                    fut.await.into_response(&res)?;
                    Ok(None)
                  });
                }
                unreachable!()
              }
              Some(Err(e)) => return Box::pin(std::future::ready(Err(e))),
              None => {}
            }
          }
          let this = Arc::clone(self);
          Box::pin(async move {
            $(
              let $p = match $p {
                Some(v) => v,
                None => $p::from_request_parts(&req).await?,
              };
            )*
            let $last = $last::from_request(req).await?;
            (this)($($p,)* $last).await.into_response(&res)?;
            Ok(None)
          })
        }
      }
    )*
  };
}
#[cfg(not(target_arch = "wasm32"))]
impl_handlers!(([], T1), ([T1], T2), ([T1, T2], T3), ([T1, T2, T3], T4), ([T1, T2, T3, T4], T5), ([T1, T2, T3, T4, T5], T6), ([T1, T2, T3, T4, T5, T6], T7), ([T1, T2, T3, T4, T5, T6, T7], T8),);
#[cfg(not(target_arch = "wasm32"))]
pub trait MiddlewareHandler<T>: Send + Sync + 'static {
  fn call(self: &Arc<Self>, req: Request, res: Response, next: RouteNext) -> BoxFuture<'static, Res<Option<HttpResponseData>>>;
}
#[cfg(not(target_arch = "wasm32"))]
impl<F: Fn(RouteNext) -> Fut + Send + Sync + 'static, Fut: Future<Output = R> + Send + 'static, R: IntoResponse> MiddlewareHandler<()> for F {
  fn call(self: &Arc<Self>, _req: Request, res: Response, next: RouteNext) -> BoxFuture<'static, Res<Option<HttpResponseData>>> {
    let fut = (self)(next);
    Box::pin(async move {
      fut.await.into_response(&res)?;
      Ok(None)
    })
  }
}
#[cfg(not(target_arch = "wasm32"))]
macro_rules! impl_middleware_handlers {
  ($([$($p:ident),+]),* $(,)?) => {
    $(
      #[allow(non_snake_case)]
      impl<F, Fut, R, $($p,)+> MiddlewareHandler<($($p,)+)> for F
      where F: Fn($($p,)+ RouteNext) -> Fut + Send + Sync + 'static, Fut: Future<Output = R> + Send + 'static, R: IntoResponse, $($p: FromRequestParts + Send + 'static,)+ {
        fn call(self: &Arc<Self>, req: Request, res: Response, next: RouteNext) -> BoxFuture<'static, Res<Option<HttpResponseData>>> {
          extract_parts_sync!(req, all_sync, $($p),+);
          if all_sync {
            if let ($(Some($p),)+) = ($($p,)+) {
              drop(req);
              let fut = (self)($($p,)+ next);
              return Box::pin(async move {
                fut.await.into_response(&res)?;
                Ok(None)
              });
            }
            unreachable!()
          }
          let this = Arc::clone(self);
          Box::pin(async move {
            $(
              let $p = match $p {
                Some(v) => v,
                None => $p::from_request_parts(&req).await?,
              };
            )+
            drop(req);
            (this)($($p,)+ next).await.into_response(&res)?;
            Ok(None)
          })
        }
      }
    )*
  };
}
#[cfg(not(target_arch = "wasm32"))]
impl_middleware_handlers!([T1], [T1, T2], [T1, T2, T3], [T1, T2, T3, T4], [T1, T2, T3, T4, T5], [T1, T2, T3, T4, T5, T6], [T1, T2, T3, T4, T5, T6, T7], [T1, T2, T3, T4, T5, T6, T7, T8]);

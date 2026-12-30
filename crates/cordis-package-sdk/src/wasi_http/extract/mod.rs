//! Declarative, `#![no_std]` + `alloc` typed request extractors and `Handler<T, S>` adapters for [`Router`](super::Router).
mod path_de;

#[cfg(feature = "json")]
use super::Json;
use super::{
  Extensions, FORM_CONTENT_TYPE, HttpError, HttpHeaders, IntoErrorResponse, IntoResponse, Method, Request, Response, ResponseWriter, RouteParams, Scheme, StatefulRouteNext, StreamingRequest,
  urlencoded::{from_urlencoded_bytes, from_urlencoded_bytes_unchecked, validate_urlencoded_input},
};
use alloc::{string::String, sync::Arc, vec::Vec};
use cordis_package_wasm::wire::{codec::decode, services::server::POSTCARD_CONTENT_TYPE};
use core::{convert::Infallible, fmt, ops::Deref};
use path_de::PathDeserializer;
use serde::{Serialize, de::DeserializeOwned};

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
  /// Splits a [`Request`] and its matched [`RouteParams`] into `(RequestParts, B)` without copying.
  #[inline]
  pub fn from_request<B>(req: Request<B>, params: RouteParams) -> (Self, B) {
    (Self { method: req.method, path_with_query: req.path_with_query, scheme: req.scheme, authority: req.authority, headers: req.headers, extensions: req.extensions, params }, req.body)
  }

  /// Reassembles a [`Request`] from these parts and the unconsumed body without copying.
  #[inline]
  pub fn into_request<B>(self, body: B) -> Request<B> {
    Request { method: self.method, path_with_query: self.path_with_query, scheme: self.scheme, authority: self.authority, headers: self.headers, body, extensions: self.extensions }
  }

  /// Reassembles a [`Request`] and its [`RouteParams`] from these parts without copying.
  #[inline]
  fn into_request_and_params<B>(self, body: B) -> (Request<B>, RouteParams) {
    (Request { method: self.method, path_with_query: self.path_with_query, scheme: self.scheme, authority: self.authority, headers: self.headers, body, extensions: self.extensions }, self.params)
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
  pub fn header_value(&self, name: &str) -> Option<&str> {
    self.headers.get(name)
  }

  #[inline]
  pub fn matched_path(&self) -> Option<&str> {
    self.params.matched_path()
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
  MissingMatchedPath,
}

impl ExtractionRejection {
  #[inline]
  pub const fn status_code(self) -> u16 {
    match self {
      Self::InvalidPathParams | Self::InvalidQuery | Self::InvalidForm | Self::InvalidJsonSyntax | Self::InvalidPostcard | Self::InvalidUtf8Body => 400,
      Self::UnsupportedMediaType => 415,
      Self::UnprocessableForm | Self::UnprocessableJson => 422,
      Self::MissingExtension | Self::MissingMatchedPath => 500,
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
      Self::MissingMatchedPath => "missing matched path",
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

/// Extracts the normalized matched route template (e.g. `"/users/:id"`) from [`RouteParams`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct MatchedPath(Arc<str>);

impl MatchedPath {
  #[inline]
  pub fn as_str(&self) -> &str {
    &self.0
  }
}

impl Deref for MatchedPath {
  type Target = str;
  #[inline]
  fn deref(&self) -> &Self::Target {
    &self.0
  }
}

impl AsRef<str> for MatchedPath {
  #[inline]
  fn as_ref(&self) -> &str {
    &self.0
  }
}

impl fmt::Display for MatchedPath {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(&self.0)
  }
}

impl<S> FromRequestParts<S> for MatchedPath {
  type Rejection = ExtractionRejection;
  #[inline]
  fn from_request_parts(parts: &mut RequestParts, _state: &S) -> Result<Self, Self::Rejection> {
    parts.params.matched_path_arc().map(Self).ok_or(ExtractionRejection::MissingMatchedPath)
  }
}

/// Extracts typed path parameters directly from [`RouteParams`] inline storage (single value, tuple, or struct).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Path<T>(pub T);

/// Extracts typed URL query parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Query<T>(pub T);

/// Extracts typed `application/x-www-form-urlencoded` request bodies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Form<T>(pub T);

/// Extracts and encodes typed binary `postcard` payloads via `cordis-package-wasm::wire::codec`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Postcard<T>(pub T);

/// Extracts cloned request [`HttpHeaders`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Headers(pub HttpHeaders);

/// Extracts a sub-state value from a reference to an outer router state `T`.
pub trait FromRef<T> {
  fn from_ref(input: &T) -> Self;
}

impl<T: Clone> FromRef<T> for T {
  #[inline]
  fn from_ref(input: &T) -> Self {
    input.clone()
  }
}

/// Extracts router state `S` (or a sub-state via [`FromRef`]).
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

impl<Outer, Inner> FromRequestParts<Outer> for State<Inner>
where
  Inner: FromRef<Outer>,
{
  type Rejection = Infallible;
  #[inline]
  fn from_request_parts(_parts: &mut RequestParts, state: &Outer) -> Result<Self, Self::Rejection> {
    Ok(Self(Inner::from_ref(state)))
  }
}

impl<S, T: Clone + Send + Sync + 'static> FromRequestParts<S> for Extension<T> {
  type Rejection = ExtractionRejection;
  #[inline]
  fn from_request_parts(parts: &mut RequestParts, _state: &S) -> Result<Self, Self::Rejection> {
    parts.extensions.get::<T>().cloned().map(Self).ok_or(ExtractionRejection::MissingExtension)
  }
}

impl<S, T: DeserializeOwned> FromRequestParts<S> for Query<T> {
  type Rejection = ExtractionRejection;
  #[inline]
  fn from_request_parts(parts: &mut RequestParts, _state: &S) -> Result<Self, Self::Rejection> {
    let raw = parts.query().unwrap_or("");
    from_urlencoded_bytes(raw.as_bytes()).map(Self).map_err(|_| ExtractionRejection::InvalidQuery)
  }
}

impl<S, T: DeserializeOwned> FromRequest<S> for Form<T> {
  type Rejection = ExtractionRejection;
  #[inline]
  fn from_request(req: Request, _state: &S) -> Result<Self, Self::Rejection> {
    if !media_type(&req.headers).is_some_and(|mt| mt.eq_ignore_ascii_case(FORM_CONTENT_TYPE)) {
      return Err(ExtractionRejection::UnsupportedMediaType);
    }
    validate_urlencoded_input(&req.body).map_err(|_| ExtractionRejection::InvalidForm)?;
    from_urlencoded_bytes_unchecked(&req.body).map(Self).map_err(|_| ExtractionRejection::UnprocessableForm)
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

macro_rules! for_each_arity {
  ($mac:ident; [$($acc:ident : $A:ident),*];) => {};
  ($mac:ident; [$($acc:ident : $A:ident),*]; $head:ident : $H:ident $(, $rest:ident : $R:ident)*) => {
    $mac!([$($acc : $A),*], $head : $H);
    for_each_arity!($mac; [$($acc : $A,)* $head : $H]; $($rest : $R),*);
  };
}

for_each_arity!(impl_handler; []; t1: T1, t2: T2, t3: T3, t4: T4, t5: T5, t6: T6, t7: T7, t8: T8);

/// Adapts a typed [`Handler<T, S>`] into a positional stateful route closure compatible with
/// [`Router::route_with_state`](super::Router::route_with_state) and its HTTP verb helpers.
#[inline]
pub fn typed<T, S, H>(handler: H) -> impl Fn(Request, RouteParams, &S) -> Response + 'static
where
  H: Handler<T, S>,
{
  move |req, params, state| handler.call(req, params, state)
}

/// Typed streaming HTTP handler erased in O(1) into a [`StreamingRouter`](super::StreamingRouter) route slot.
///
/// Supports plain functions and closures with 0 to 8 [`FromRequestParts`] extractors followed by
/// `(StreamingRequest, ResponseWriter)` without buffering the request body.
pub trait StreamingHandler<T, S>: Sized + 'static {
  fn call(&self, req: StreamingRequest, params: RouteParams, writer: ResponseWriter, state: &S) -> Result<(), HttpError>;
}

impl<F, S> StreamingHandler<(), S> for F
where
  F: Fn(StreamingRequest, ResponseWriter) -> Result<(), HttpError> + 'static,
{
  #[inline]
  fn call(&self, req: StreamingRequest, _params: RouteParams, writer: ResponseWriter, _state: &S) -> Result<(), HttpError> {
    (self)(req, writer)
  }
}

macro_rules! impl_streaming_handler {
  ([$($p:ident : $P:ident),*], $last:ident : $L:ident) => {
    impl<F, S, $($P,)* $L> StreamingHandler<($($P,)* $L,), S> for F
    where
      F: Fn($($P,)* $L, StreamingRequest, ResponseWriter) -> Result<(), HttpError> + 'static,
      $($P: FromRequestParts<S>,)*
      $L: FromRequestParts<S>,
    {
      #[inline]
      fn call(&self, req: StreamingRequest, params: RouteParams, writer: ResponseWriter, state: &S) -> Result<(), HttpError> {
        let (mut parts, body) = RequestParts::from_request(req, params);
        $(
          let $p = match $P::from_request_parts(&mut parts, state) {
            Ok(v) => v,
            Err(rej) => return writer.send(rej.into_response()),
          };
        )*
        let $last = match $L::from_request_parts(&mut parts, state) {
          Ok(v) => v,
          Err(rej) => return writer.send(rej.into_response()),
        };
        let req = parts.into_request(body);
        (self)($($p,)* $last, req, writer)
      }
    }
  };
}

for_each_arity!(impl_streaming_handler; []; t1: T1, t2: T2, t3: T3, t4: T4, t5: T5, t6: T6, t7: T7, t8: T8);

/// Typed middleware function supporting 0 to 8 [`FromRequestParts`] extractors before `(Request, next)`.
pub trait MiddlewareFn<T, S>: Sized + 'static {
  fn call(&self, req: Request, params: RouteParams, state: &S, next: StatefulRouteNext<'_, S>) -> Response;
}

impl<F, R, S> MiddlewareFn<(), S> for F
where
  F: Fn(Request, &dyn Fn(Request) -> Response) -> R + 'static,
  R: IntoResponse,
{
  #[inline]
  fn call(&self, req: Request, params: RouteParams, state: &S, next: StatefulRouteNext<'_, S>) -> Response {
    (self)(req, &|req| next(req, params.clone(), state)).into_response()
  }
}

macro_rules! impl_middleware_fn {
  ([$($p:ident : $P:ident),*], $last:ident : $L:ident) => {
    impl<F, R, S, $($P,)* $L> MiddlewareFn<($($P,)* $L,), S> for F
    where
      F: Fn($($P,)* $L, Request, &dyn Fn(Request) -> Response) -> R + 'static,
      R: IntoResponse,
      $($P: FromRequestParts<S>,)*
      $L: FromRequestParts<S>,
    {
      #[inline]
      fn call(&self, req: Request, params: RouteParams, state: &S, next: StatefulRouteNext<'_, S>) -> Response {
        let (mut parts, body) = RequestParts::from_request(req, params);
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
        let (req, params) = parts.into_request_and_params(body);
        (self)($($p,)* $last, req, &|req| next(req, params.clone(), state)).into_response()
      }
    }
  };
}

for_each_arity!(impl_middleware_fn; []; t1: T1, t2: T2, t3: T3, t4: T4, t5: T5, t6: T6, t7: T7, t8: T8);

/// Adapts a typed [`MiddlewareFn<T, S>`] accepting [`FromRequestParts`] extractors into a stateful
/// middleware closure compatible with [`Router::route_layer_with_state`](super::Router::route_layer_with_state),
/// [`Router::layer_with_state`](super::Router::layer_with_state), and [`Router::middleware_with_state`](super::Router::middleware_with_state).
#[inline]
pub fn from_fn_with_state<T, S, M>(mw: M) -> impl Fn(Request, RouteParams, &S, StatefulRouteNext<'_, S>) -> Response + 'static
where
  M: MiddlewareFn<T, S>,
{
  move |req, params, state, next| mw.call(req, params, state, next)
}

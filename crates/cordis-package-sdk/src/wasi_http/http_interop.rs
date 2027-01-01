//! Bidirectional conversions and [`IntoResponse`] implementations for the standard `http` crate.

use super::{HttpError, HttpHeaders, IntoResponse, Method, Request, Response, Scheme};
use alloc::{format, string::String, vec::Vec};

impl From<&::http::Method> for Method {
  fn from(method: &::http::Method) -> Self {
    match *method {
      ::http::Method::GET => Self::Get,
      ::http::Method::HEAD => Self::Head,
      ::http::Method::POST => Self::Post,
      ::http::Method::PUT => Self::Put,
      ::http::Method::DELETE => Self::Delete,
      ::http::Method::CONNECT => Self::Connect,
      ::http::Method::OPTIONS => Self::Options,
      ::http::Method::TRACE => Self::Trace,
      ::http::Method::PATCH => Self::Patch,
      _ => Self::Other(String::from(method.as_str())),
    }
  }
}

impl From<::http::Method> for Method {
  #[inline]
  fn from(method: ::http::Method) -> Self {
    Self::from(&method)
  }
}

impl TryFrom<&Method> for ::http::Method {
  type Error = HttpError;

  fn try_from(method: &Method) -> Result<Self, Self::Error> {
    Ok(match method {
      Method::Get => Self::GET,
      Method::Head => Self::HEAD,
      Method::Post => Self::POST,
      Method::Put => Self::PUT,
      Method::Delete => Self::DELETE,
      Method::Connect => Self::CONNECT,
      Method::Options => Self::OPTIONS,
      Method::Trace => Self::TRACE,
      Method::Patch => Self::PATCH,
      Method::Other(s) => Self::from_bytes(s.as_bytes()).map_err(|e| HttpError::Other(format!("invalid HTTP method: {e}")))?,
    })
  }
}

impl TryFrom<Method> for ::http::Method {
  type Error = HttpError;

  #[inline]
  fn try_from(method: Method) -> Result<Self, Self::Error> {
    Self::try_from(&method)
  }
}

impl From<&::http::uri::Scheme> for Scheme {
  fn from(scheme: &::http::uri::Scheme) -> Self {
    if *scheme == ::http::uri::Scheme::HTTP {
      Self::Http
    } else if *scheme == ::http::uri::Scheme::HTTPS {
      Self::Https
    } else {
      Self::Other(String::from(scheme.as_str()))
    }
  }
}

impl From<::http::uri::Scheme> for Scheme {
  #[inline]
  fn from(scheme: ::http::uri::Scheme) -> Self {
    Self::from(&scheme)
  }
}

impl TryFrom<&Scheme> for ::http::uri::Scheme {
  type Error = HttpError;

  fn try_from(scheme: &Scheme) -> Result<Self, Self::Error> {
    Ok(match scheme {
      Scheme::Http => Self::HTTP,
      Scheme::Https => Self::HTTPS,
      Scheme::Other(s) if s.is_empty() => return Err(HttpError::Other(String::from("invalid URI scheme: empty"))),
      Scheme::Other(s) => Self::try_from(s.as_str()).map_err(|e| HttpError::Other(format!("invalid URI scheme: {e}")))?,
    })
  }
}

impl TryFrom<Scheme> for ::http::uri::Scheme {
  type Error = HttpError;

  #[inline]
  fn try_from(scheme: Scheme) -> Result<Self, Self::Error> {
    Self::try_from(&scheme)
  }
}

/// Converts a standard [`::http::HeaderMap`] into [`HttpHeaders`], preserving multi-value headers
/// and rejecting non-UTF-8 header values with [`HttpError::InvalidHeader`].
pub fn headers_from_http_map(headers: &::http::HeaderMap) -> Result<HttpHeaders, HttpError> {
  let mut out = HttpHeaders::with_capacity(headers.len());
  for (name, value) in headers {
    let val = core::str::from_utf8(value.as_bytes()).map_err(|e| HttpError::InvalidHeader(format!("non-UTF-8 header value for `{name}`: {e}")))?;
    out.append(name.as_str(), val);
  }
  Ok(out)
}

/// Converts [`HttpHeaders`] into a standard [`::http::HeaderMap`], preserving multi-value headers
/// via [`::http::HeaderMap::append`].
pub fn headers_to_http_map(headers: &HttpHeaders) -> Result<::http::HeaderMap, HttpError> {
  let mut out = ::http::HeaderMap::with_capacity(headers.len());
  for (name, value) in headers.iter() {
    let header_name = ::http::header::HeaderName::from_bytes(name.as_bytes()).map_err(|e| HttpError::InvalidHeader(format!("invalid header name `{name}`: {e}")))?;
    let header_value = ::http::header::HeaderValue::from_str(value).map_err(|e| HttpError::InvalidHeader(format!("invalid header value for `{name}`: {e}")))?;
    out.append(header_name, header_value);
  }
  Ok(out)
}

impl<B> TryFrom<::http::Request<B>> for Request<B> {
  type Error = HttpError;

  fn try_from(req: ::http::Request<B>) -> Result<Self, Self::Error> {
    let (parts, body) = req.into_parts();
    let method = Method::from(&parts.method);
    let scheme = parts.uri.scheme().map(Scheme::from);
    let authority = parts.uri.authority().map(|a| String::from(a.as_str()));
    let path_with_query = parts.uri.path_and_query().map_or_else(|| String::from("/"), |pq| String::from(pq.as_str()));
    let headers = headers_from_http_map(&parts.headers)?;
    Ok(Self { method, path_with_query, scheme, authority, headers, body })
  }
}

impl<B> TryFrom<Request<B>> for ::http::Request<B> {
  type Error = HttpError;

  fn try_from(req: Request<B>) -> Result<Self, Self::Error> {
    let method = ::http::Method::try_from(&req.method)?;
    let mut uri_parts = ::http::uri::Parts::default();
    if let Some(scheme) = &req.scheme {
      uri_parts.scheme = Some(::http::uri::Scheme::try_from(scheme)?);
    }
    if let Some(authority) = &req.authority {
      uri_parts.authority = Some(authority.parse().map_err(|e| HttpError::Other(format!("invalid URI authority: {e}")))?);
    }
    let pq = if req.path_with_query.is_empty() { "/" } else { req.path_with_query.as_str() };
    uri_parts.path_and_query = Some(pq.parse().map_err(|e| HttpError::Other(format!("invalid URI path/query: {e}")))?);
    let uri = ::http::Uri::from_parts(uri_parts).map_err(|e| HttpError::Other(format!("invalid HTTP URI: {e}")))?;
    let headers = headers_to_http_map(&req.headers)?;
    let mut out = Self::new(req.body);
    *out.method_mut() = method;
    *out.uri_mut() = uri;
    *out.headers_mut() = headers;
    Ok(out)
  }
}

impl<B> TryFrom<::http::Response<B>> for Response<B> {
  type Error = HttpError;

  fn try_from(resp: ::http::Response<B>) -> Result<Self, Self::Error> {
    let (parts, body) = resp.into_parts();
    let headers = headers_from_http_map(&parts.headers)?;
    Ok(Self { status: parts.status.as_u16(), headers, body, trailers: None })
  }
}

/// Converts a [`Response`] into a standard [`::http::Response`].
///
/// Note that [`Response::trailers`] are not represented on [`::http::Response`] and are omitted
/// during conversion.
impl<B> TryFrom<Response<B>> for ::http::Response<B> {
  type Error = HttpError;

  fn try_from(resp: Response<B>) -> Result<Self, Self::Error> {
    let status = ::http::StatusCode::from_u16(resp.status).map_err(|_| HttpError::InvalidStatus(resp.status))?;
    let headers = headers_to_http_map(&resp.headers)?;
    let mut out = Self::new(resp.body);
    *out.status_mut() = status;
    *out.headers_mut() = headers;
    Ok(out)
  }
}

impl IntoResponse for ::http::StatusCode {
  #[inline]
  fn into_response(self) -> Response {
    Response::new(self.as_u16(), Vec::new())
  }
}

impl<R: IntoResponse> IntoResponse for (::http::StatusCode, R) {
  #[inline]
  fn into_response(self) -> Response {
    self.1.into_response().status(self.0.as_u16())
  }
}

impl<B: Into<Vec<u8>>> IntoResponse for ::http::Response<B> {
  fn into_response(self) -> Response {
    match Response::try_from(self) {
      Ok(resp) => Response { status: resp.status, headers: resp.headers, body: resp.body.into(), trailers: resp.trailers },
      Err(err) => err.to_response(),
    }
  }
}

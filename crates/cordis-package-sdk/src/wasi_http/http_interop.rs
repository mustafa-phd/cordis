//! Bidirectional conversions and [`IntoResponse`] implementations for the standard `http` crate.

use super::{Extensions, HttpError, HttpHeaders, IntoResponse, IntoResponseParts, Method, Request, Response, ResponseParts, Scheme, merge_headers_replace};
use alloc::{format, string::String, vec::Vec};

macro_rules! map_http_enum {
  ($local:ident, $ext:ty, [$($lv:ident <=> $ev:path),+ $(,)?], $parse_other:expr) => {
    impl From<&$ext> for $local {
      fn from(v: &$ext) -> Self {
        $(if *v == $ev { return Self::$lv; })+
        Self::Other(String::from(v.as_str()))
      }
    }
    impl From<$ext> for $local {
      #[inline]
      fn from(v: $ext) -> Self { Self::from(&v) }
    }
    impl TryFrom<&$local> for $ext {
      type Error = HttpError;
      fn try_from(v: &$local) -> Result<Self, Self::Error> {
        Ok(match v {
          $($local::$lv => $ev,)+
          $local::Other(s) => ($parse_other)(s)?,
        })
      }
    }
    impl TryFrom<$local> for $ext {
      type Error = HttpError;
      #[inline]
      fn try_from(v: $local) -> Result<Self, Self::Error> { Self::try_from(&v) }
    }
  };
}

map_http_enum!(
  Method,
  ::http::Method,
  [Get <=> ::http::Method::GET, Head <=> ::http::Method::HEAD, Post <=> ::http::Method::POST, Put <=> ::http::Method::PUT, Delete <=> ::http::Method::DELETE, Connect <=> ::http::Method::CONNECT, Options <=> ::http::Method::OPTIONS, Trace <=> ::http::Method::TRACE, Patch <=> ::http::Method::PATCH],
  |s: &String| ::http::Method::from_bytes(s.as_bytes()).map_err(|e| HttpError::Other(format!("invalid HTTP method: {e}")))
);

map_http_enum!(
  Scheme,
  ::http::uri::Scheme,
  [Http <=> ::http::uri::Scheme::HTTP, Https <=> ::http::uri::Scheme::HTTPS],
  |s: &String| {
    if s.is_empty() {
      return Err(HttpError::Other(String::from("invalid URI scheme: empty")));
    }
    ::http::uri::Scheme::try_from(s.as_str()).map_err(|e| HttpError::Other(format!("invalid URI scheme: {e}")))
  }
);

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
    let header_value = ::http::header::HeaderValue::from_bytes(value.as_bytes()).map_err(|e| HttpError::InvalidHeader(format!("invalid header value for `{name}`: {e}")))?;
    out.append(header_name, header_value);
  }
  Ok(out)
}

impl<B> TryFrom<::http::Request<B>> for Request<B> {
  type Error = HttpError;

  fn try_from(req: ::http::Request<B>) -> Result<Self, Self::Error> {
    let (parts, body) = req.into_parts();
    let method = Method::from(&parts.method);
    let scheme = parts.uri.scheme().or_else(|| parts.extensions.get::<::http::uri::Scheme>()).map(Scheme::from);
    let authority = parts.uri.authority().map(|a| String::from(a.as_str()));
    let path_with_query = match parts.uri.path_and_query() {
      Some(pq) if authority.is_some() && pq.as_str().starts_with('?') => format!("/{}", pq.as_str()),
      Some(pq) => String::from(pq.as_str()),
      None if scheme.is_none() && authority.is_some() => String::new(),
      None => String::from("/"),
    };
    let headers = headers_from_http_map(&parts.headers)?;
    Ok(Self { method, path_with_query, scheme, authority, headers, body, extensions: Extensions::new() })
  }
}

impl<B> TryFrom<Request<B>> for ::http::Request<B> {
  type Error = HttpError;

  fn try_from(req: Request<B>) -> Result<Self, Self::Error> {
    let method = ::http::Method::try_from(&req.method)?;
    let mut validated_scheme = req.scheme.as_ref().map(::http::uri::Scheme::try_from).transpose()?;
    let mut uri_parts = ::http::uri::Parts::default();
    let mut host_fallback: Option<::http::uri::Authority> = None;
    if let Some(authority) = &req.authority {
      let parse_authority = || authority.parse::<::http::uri::Authority>().map_err(|e| HttpError::Other(format!("invalid URI authority: {e}")));
      if req.method == Method::Options && req.path_with_query == "*" {
        host_fallback = Some(parse_authority()?);
      } else if let Some(scheme) = validated_scheme.take() {
        uri_parts.scheme = Some(scheme);
        uri_parts.authority = Some(parse_authority()?);
      } else if req.path_with_query.is_empty() {
        uri_parts.authority = Some(parse_authority()?);
      } else {
        return Err(HttpError::Other(String::from("missing URI scheme for request with authority and path")));
      }
    }
    if !(req.scheme.is_none() && uri_parts.authority.is_some() && req.path_with_query.is_empty()) {
      let pq_owned;
      let pq = if req.path_with_query.is_empty() {
        "/"
      } else if uri_parts.authority.is_some() && req.path_with_query.starts_with('?') {
        pq_owned = format!("/{}", req.path_with_query);
        pq_owned.as_str()
      } else {
        req.path_with_query.as_str()
      };
      uri_parts.path_and_query = Some(pq.parse().map_err(|e| HttpError::Other(format!("invalid URI path/query: {e}")))?);
    }
    let uri = ::http::Uri::from_parts(uri_parts).map_err(|e| HttpError::Other(format!("invalid HTTP URI: {e}")))?;
    let mut headers = headers_to_http_map(&req.headers)?;
    if let Some(auth) = host_fallback
      && !headers.contains_key(::http::header::HOST)
    {
      let host_val = ::http::header::HeaderValue::from_str(auth.as_str()).map_err(|e| HttpError::InvalidHeader(format!("invalid host header: {e}")))?;
      headers.insert(::http::header::HOST, host_val);
    }
    let mut out = Self::new(req.body);
    *out.method_mut() = method;
    *out.uri_mut() = uri;
    *out.headers_mut() = headers;
    if let Some(scheme) = validated_scheme {
      out.extensions_mut().insert(scheme);
    }
    Ok(out)
  }
}

impl<B> TryFrom<::http::Response<B>> for Response<B> {
  type Error = HttpError;

  fn try_from(resp: ::http::Response<B>) -> Result<Self, Self::Error> {
    let (parts, body) = resp.into_parts();
    let status = parts.status.as_u16();
    if !(100..=599).contains(&status) {
      return Err(HttpError::InvalidStatus(status));
    }
    let headers = headers_from_http_map(&parts.headers)?;
    Ok(Self { status, headers, body, trailers: None })
  }
}

/// Converts a [`Response`] into a standard [`::http::Response`].
///
/// Note that [`Response::trailers`] are not represented on [`::http::Response`] and are omitted
/// during conversion.
impl<B> TryFrom<Response<B>> for ::http::Response<B> {
  type Error = HttpError;

  fn try_from(resp: Response<B>) -> Result<Self, Self::Error> {
    if !(100..=599).contains(&resp.status) {
      return Err(HttpError::InvalidStatus(resp.status));
    }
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

impl IntoResponseParts for ::http::HeaderMap {
  type Error = HttpError;

  fn into_response_parts(self, mut res: ResponseParts) -> Result<ResponseParts, Self::Error> {
    let headers = headers_from_http_map(&self)?;
    merge_headers_replace(res.headers_mut(), headers);
    Ok(res)
  }
}

impl IntoResponse for ::http::HeaderMap {
  fn into_response(self) -> Response {
    match headers_from_http_map(&self) {
      Ok(headers) => Response { status: 200, headers, body: Vec::new(), trailers: None },
      Err(err) => err.to_response(),
    }
  }
}

macro_rules! impl_http_status_response_tuples {
  ($($($ty:ident => $var:ident),+);+ $(;)?) => {
    $(
      impl<$($ty: IntoResponseParts,)+ R: IntoResponse> IntoResponse for (::http::StatusCode, $($ty,)+ R) {
        fn into_response(self) -> Response {
          let (status, $($var,)+ res) = self;
          let parts = ResponseParts::new(res.into_response());
          $(let parts = match $var.into_response_parts(parts) {
            Ok(p) => p,
            Err(err) => return err.into_response(),
          };)+
          parts.into_response().status(status.as_u16())
        }
      }
    )+
  };
}

impl_http_status_response_tuples!(
  T1 => t1;
  T1 => t1, T2 => t2;
  T1 => t1, T2 => t2, T3 => t3;
  T1 => t1, T2 => t2, T3 => t3, T4 => t4;
);

impl<B: Into<Vec<u8>>> IntoResponse for ::http::Response<B> {
  fn into_response(self) -> Response {
    match Response::try_from(self) {
      Ok(resp) => Response { status: resp.status, headers: resp.headers, body: resp.body.into(), trailers: resp.trailers },
      Err(err) => err.to_response(),
    }
  }
}

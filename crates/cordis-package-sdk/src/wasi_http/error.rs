use super::{IntoErrorResponse, Response};
use alloc::{
  format,
  string::{String, ToString},
};
use cordis_package_wasm::wire::codec::GuestError;
use core::{fmt, str::Utf8Error};
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsErrorPayload {
  pub rcode: Option<String>,
  pub info_code: Option<u16>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsAlertReceivedPayload {
  pub alert_id: Option<u8>,
  pub alert_message: Option<String>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldSizePayload {
  pub field_name: Option<String>,
  pub field_size: Option<u32>,
}
fn write_opt_bytes(f: &mut fmt::Formatter<'_>, label: &str, n: Option<u64>) -> fmt::Result {
  match n {
    Some(n) => write!(f, "{label} ({n} bytes)"),
    None => f.write_str(label),
  }
}
fn write_opt_paren(f: &mut fmt::Formatter<'_>, label: &str, val: Option<&str>) -> fmt::Result {
  match val {
    Some(v) => write!(f, "{label} ({v})"),
    None => f.write_str(label),
  }
}
macro_rules! define_wasi_error_code {
  (
    unit { $($u_var:ident => $u_msg:literal),* $(,)? }
    opt_bytes { $($b_var:ident($b_ty:ty) => $b_msg:literal),* $(,)? }
    opt_bytes_custom { $($bc_var:ident($bc_ty:ty) => $bc_msg:literal),* $(,)? }
    opt_paren { $($p_var:ident => $p_msg:literal),* $(,)? }
    field_size { $($f_var:ident => $f_msg:literal),* $(,)? }
  ) => {
    /// Structured `wasi:http/types@0.2.0` error code.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum ErrorCode {
      $($u_var,)*
      $($b_var(Option<$b_ty>),)*
      $($bc_var(Option<$bc_ty>),)*
      $($p_var(Option<String>),)*
      $($f_var(FieldSizePayload),)*
      HttpRequestHeaderSize(Option<FieldSizePayload>),
      DnsError(DnsErrorPayload),
      TlsAlertReceived(TlsAlertReceivedPayload),
      InternalError(Option<String>),
    }
    impl fmt::Display for ErrorCode {
      fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
          $(Self::$u_var => f.write_str($u_msg),)*
          $(Self::$b_var(n) => write_opt_bytes(f, $b_msg, n.map(u64::from)),)*
          $(Self::$bc_var(n) => write_opt_bytes(f, $bc_msg, n.map(u64::from)),)*
          $(Self::$p_var(v) => write_opt_paren(f, $p_msg, v.as_deref()),)*
          $(Self::$f_var(p) => write_field_size(f, $f_msg, p),)*
          Self::HttpRequestHeaderSize(Some(p)) => write_field_size(f, "HTTP request header size limit exceeded", p),
          Self::HttpRequestHeaderSize(None) => f.write_str("HTTP request header size limit exceeded"),
          Self::DnsError(p) => match (&p.rcode, p.info_code) {
            (Some(rc), Some(code)) => write!(f, "DNS error ({rc}, code {code})"),
            (Some(rc), None) => write!(f, "DNS error ({rc})"),
            (None, Some(code)) => write!(f, "DNS error (code {code})"),
            (None, None) => f.write_str("DNS error"),
          },
          Self::TlsAlertReceived(p) => match (p.alert_id, &p.alert_message) {
            (Some(id), Some(msg)) => write!(f, "TLS alert received ({id}: {msg})"),
            (Some(id), None) => write!(f, "TLS alert received ({id})"),
            (None, Some(msg)) => write!(f, "TLS alert received ({msg})"),
            (None, None) => f.write_str("TLS alert received"),
          },
          Self::InternalError(Some(m)) => write!(f, "HTTP internal error: {m}"),
          Self::InternalError(None) => f.write_str("HTTP internal error"),
        }
      }
    }
    #[cfg(all(target_arch = "wasm32", feature = "wasi-http"))]
    pub(super) fn map_wit_error_code(code: &crate::wasi_http::wit::wasi::http::types::ErrorCode) -> HttpError {
      use crate::wasi_http::wit::wasi::http::types::{ErrorCode as E, FieldSizePayload as WitFieldSize};
      let map_fs = |p: &WitFieldSize| FieldSizePayload { field_name: p.field_name.clone(), field_size: p.field_size };
      let lim = |l: u64| usize::try_from(l).unwrap_or(usize::MAX);
      match code {
        E::HttpRequestBodySize(Some(l)) => HttpError::RequestBodyTooLarge { size: lim(*l).saturating_add(1), limit: lim(*l) },
        E::HttpRequestBodySize(None) => HttpError::PayloadTooLarge,
        E::HttpResponseBodySize(l) => HttpError::BodyTooLarge { size: l.map_or(0, |v| lim(v).saturating_add(1)), limit: l.map_or(0, lim) },
        $(E::$u_var => HttpError::Wasi(ErrorCode::$u_var),)*
        $(E::$b_var(n) => HttpError::Wasi(ErrorCode::$b_var(*n)),)*
        $(E::$p_var(s) => HttpError::Wasi(ErrorCode::$p_var(s.clone())),)*
        $(E::$f_var(p) => HttpError::Wasi(ErrorCode::$f_var(map_fs(p))),)*
        E::HttpRequestHeaderSize(p) => HttpError::Wasi(ErrorCode::HttpRequestHeaderSize(p.as_ref().map(map_fs))),
        E::DnsError(p) => HttpError::Wasi(ErrorCode::DnsError(DnsErrorPayload { rcode: p.rcode.clone(), info_code: p.info_code })),
        E::TlsAlertReceived(p) => HttpError::Wasi(ErrorCode::TlsAlertReceived(TlsAlertReceivedPayload { alert_id: p.alert_id, alert_message: p.alert_message.clone() })),
        E::InternalError(s) => HttpError::Wasi(ErrorCode::InternalError(s.clone())),
      }
    }
  };
}
define_wasi_error_code! {
  unit {
    DnsTimeout => "DNS timeout",
    DestinationNotFound => "destination not found",
    DestinationUnavailable => "destination unavailable",
    DestinationIpProhibited => "destination IP prohibited",
    DestinationIpUnroutable => "destination IP unroutable",
    ConnectionRefused => "connection refused",
    ConnectionTerminated => "connection terminated",
    ConnectionTimeout => "connection timeout",
    ConnectionReadTimeout => "connection read timeout",
    ConnectionWriteTimeout => "connection write timeout",
    ConnectionLimitReached => "connection limit reached",
    TlsProtocolError => "TLS protocol error",
    TlsCertificateError => "TLS certificate error",
    HttpRequestDenied => "HTTP request denied",
    HttpRequestLengthRequired => "HTTP request length required",
    HttpRequestMethodInvalid => "HTTP request method invalid",
    HttpRequestUriInvalid => "HTTP request URI invalid",
    HttpRequestUriTooLong => "HTTP request URI too long",
    HttpResponseIncomplete => "HTTP response incomplete",
    HttpResponseTimeout => "HTTP response timeout",
    HttpUpgradeFailed => "HTTP upgrade failed",
    HttpProtocolError => "HTTP protocol error",
    LoopDetected => "HTTP redirect loop detected",
    ConfigurationError => "HTTP configuration error",
  }
  opt_bytes {
    HttpRequestHeaderSectionSize(u32) => "HTTP request header section size limit exceeded",
    HttpRequestTrailerSectionSize(u32) => "HTTP request trailer section size limit exceeded",
    HttpResponseHeaderSectionSize(u32) => "HTTP response header section size limit exceeded",
    HttpResponseTrailerSectionSize(u32) => "HTTP response trailer section size limit exceeded",
  }
  opt_bytes_custom {
    HttpRequestBodySize(u64) => "HTTP request body size limit exceeded",
    HttpResponseBodySize(u64) => "HTTP response body size limit exceeded",
  }
  opt_paren {
    HttpResponseTransferCoding => "HTTP response transfer coding error",
    HttpResponseContentCoding => "HTTP response content coding error",
  }
  field_size {
    HttpRequestTrailerSize => "HTTP request trailer size limit exceeded",
    HttpResponseHeaderSize => "HTTP response header size limit exceeded",
    HttpResponseTrailerSize => "HTTP response trailer size limit exceeded",
  }
}
impl ErrorCode {
  pub const fn is_timeout(&self) -> bool {
    matches!(self, Self::DnsTimeout | Self::ConnectionTimeout | Self::ConnectionReadTimeout | Self::ConnectionWriteTimeout | Self::HttpResponseTimeout)
  }
  pub const fn is_policy_denied(&self) -> bool {
    matches!(self, Self::HttpRequestDenied | Self::DestinationIpProhibited)
  }
  pub const fn is_retryable(&self) -> bool {
    matches!(
      self,
      Self::DnsTimeout
        | Self::DestinationUnavailable
        | Self::ConnectionRefused
        | Self::ConnectionTerminated
        | Self::ConnectionTimeout
        | Self::ConnectionReadTimeout
        | Self::ConnectionWriteTimeout
        | Self::ConnectionLimitReached
        | Self::HttpResponseIncomplete
        | Self::HttpResponseTimeout
    )
  }
}
fn write_field_size(f: &mut fmt::Formatter<'_>, label: &str, p: &FieldSizePayload) -> fmt::Result {
  match (&p.field_name, p.field_size) {
    (Some(name), Some(size)) => write!(f, "{label} ({name}: {size} bytes)"),
    (Some(name), None) => write!(f, "{label} ({name})"),
    (None, Some(size)) => write!(f, "{label} ({size} bytes)"),
    (None, None) => f.write_str(label),
  }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpError {
  InvalidHeader(String),
  InvalidStatus(u16),
  BodyTooLarge {
    size: usize,
    limit: usize,
  },
  RequestBodyTooLarge {
    size: usize,
    limit: usize,
  },
  PayloadTooLarge,
  Codec(GuestError),
  #[cfg(feature = "json")]
  Json(String),
  UrlEncoded(String),
  Utf8(String),
  Wasi(ErrorCode),
  Transport(String),
  Unsupported(&'static str),
  Other(String),
}
impl HttpError {
  pub const fn error_code(&self) -> Option<&ErrorCode> {
    match self {
      Self::Wasi(code) => Some(code),
      _ => None,
    }
  }
  pub const fn is_timeout(&self) -> bool {
    matches!(self, Self::Wasi(code) if code.is_timeout())
  }
  pub const fn is_policy_denied(&self) -> bool {
    matches!(self, Self::Wasi(code) if code.is_policy_denied())
  }
  pub const fn is_retryable(&self) -> bool {
    matches!(self, Self::Wasi(code) if code.is_retryable())
  }
  pub fn to_response(&self) -> Response {
    match self {
      Self::RequestBodyTooLarge { limit, .. } if *limit > 0 => Response::payload_too_large(format!("HTTP request body exceeds limit of {limit} bytes")),
      Self::RequestBodyTooLarge { .. } | Self::PayloadTooLarge => Response::payload_too_large("HTTP request body exceeds maximum allowed size"),
      Self::BodyTooLarge { limit, .. } if *limit > 0 => Response::bad_gateway(format!("upstream HTTP response body exceeds limit of {limit} bytes")),
      Self::BodyTooLarge { .. } => Response::bad_gateway("upstream HTTP response body exceeds maximum allowed size"),
      Self::UrlEncoded(_) => Response::bad_request("invalid URL-encoded request data"),
      Self::Wasi(code) if code.is_timeout() => Response::gateway_timeout("upstream HTTP request timed out"),
      Self::Wasi(code) if code.is_policy_denied() => Response::forbidden("outbound HTTP request denied"),
      Self::Wasi(ErrorCode::ConfigurationError | ErrorCode::InternalError(_)) => Response::internal_error("internal HTTP request error"),
      Self::Wasi(_) => Response::bad_gateway("upstream HTTP request failed"),
      _ => Response::internal_error("internal HTTP request error"),
    }
  }
}
impl fmt::Display for HttpError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::InvalidHeader(m) => write!(f, "invalid HTTP header: {m}"),
      Self::InvalidStatus(c) => write!(f, "invalid HTTP status code: {c}"),
      Self::BodyTooLarge { size, limit } => write!(f, "HTTP body size {size} bytes exceeds limit of {limit} bytes"),
      Self::RequestBodyTooLarge { size, limit } => write!(f, "HTTP request body size {size} bytes exceeds limit of {limit} bytes"),
      Self::PayloadTooLarge => f.write_str("HTTP request body exceeds maximum allowed size"),
      Self::Codec(e) => write!(f, "HTTP codec error: {e}"),
      #[cfg(feature = "json")]
      Self::Json(m) => write!(f, "HTTP JSON error: {m}"),
      Self::UrlEncoded(m) => write!(f, "HTTP URL-encoded error: {m}"),
      Self::Utf8(m) => write!(f, "invalid UTF-8 in HTTP body: {m}"),
      Self::Wasi(code) => write!(f, "WASI HTTP error: {code}"),
      Self::Transport(m) => write!(f, "HTTP transport error: {m}"),
      Self::Unsupported(m) => f.write_str(m),
      Self::Other(m) => f.write_str(m),
    }
  }
}
impl core::error::Error for HttpError {}
macro_rules! impl_http_errors {
  ($($(#[$meta:meta])* $ty:ty => |$e:ident| $body:expr;)*) => {
    impl IntoErrorResponse for HttpError { fn into_error_response(self) -> Response { self.to_response() } }
    $(
      $(#[$meta])*
      impl From<$ty> for HttpError { fn from($e: $ty) -> Self { $body } }
      $(#[$meta])*
      impl IntoErrorResponse for $ty { fn into_error_response(self) -> Response { HttpError::from(self).to_response() } }
    )*
  };
}
impl_http_errors! {
  ErrorCode => |e| Self::Wasi(e);
  GuestError => |e| Self::Codec(e);
  Utf8Error => |e| Self::Utf8(e.to_string());
  String => |e| Self::Other(e);
  &str => |e| Self::Other(String::from(e));
  #[cfg(feature = "json")]
  serde_json::Error => |e| Self::Json(e.to_string());
}
pub(super) fn transport_err(msg: &str) -> HttpError {
  HttpError::Transport(String::from(msg))
}

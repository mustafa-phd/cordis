use crate::{body::HttpResponse, url::sanitize_url};
use serde::{Deserialize, Serialize};
use std::{fmt, sync::Arc};
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigValidationError {
  pub path: String,
  pub message: String,
}
impl fmt::Display for ConfigValidationError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "{}: {}", self.path, self.message)
  }
}
impl std::error::Error for ConfigValidationError {}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum HttpErrorCode {
  Timeout,
  StatusError,
  NetworkError,
  ConfigError,
  DecodeError,
  RedirectError,
  Aborted,
  PolicyDenied,
  DnsError,
  ConnectionRefused,
  TlsCertificateError,
  TlsProtocolError,
  RequestBodyTooLarge,
  ResponseBodyTooLarge,
  HeaderSectionTooLarge,
  ProtocolError,
  IoError,
}
impl HttpErrorCode {
  pub fn as_str(self) -> &'static str {
    [
      "TIMEOUT", "STATUS_ERROR", "NETWORK_ERROR", "CONFIG_ERROR", "DECODE_ERROR", "REDIRECT_ERROR", "ABORTED", "POLICY_DENIED", "DNS_ERROR", "CONNECTION_REFUSED", "TLS_CERTIFICATE_ERROR",
      "TLS_PROTOCOL_ERROR", "REQUEST_BODY_TOO_LARGE", "RESPONSE_BODY_TOO_LARGE", "HEADER_SECTION_TOO_LARGE", "PROTOCOL_ERROR", "IO_ERROR",
    ][self as usize]
  }
  pub fn is_retryable(self) -> bool {
    matches!(self, Self::Timeout | Self::NetworkError | Self::DnsError | Self::ConnectionRefused)
  }
}
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpErrorMeta {
  pub code: Option<HttpErrorCode>,
  pub method: Option<String>,
  pub url: Option<String>,
  pub status: Option<u16>,
  pub timeout_ms: Option<u64>,
}
#[derive(Clone)]
pub struct HttpError {
  message: String,
  meta: Box<HttpErrorMeta>,
  response: Option<Box<HttpResponse>>,
  cause: Option<Arc<dyn std::error::Error + Send + Sync + 'static>>,
}
impl fmt::Debug for HttpError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("HttpError").field("message", &self.message).field("code", &self.meta.code).field("status", &self.meta.status).finish()
  }
}
impl fmt::Display for HttpError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(&self.message)
  }
}
impl std::error::Error for HttpError {
  fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
    self.cause.as_deref().map(|e| e as &(dyn std::error::Error + 'static))
  }
}
macro_rules! err_fns {
  (simple: [$($sf:ident => $sc:ident),*]; pred: [$($pf:ident => $pc:ident),*]; meta_copy: [$($mf:ident: $mt:ty),*]; meta_str: [$($ms:ident),*]) => {
    $(pub fn $sf(msg: impl Into<String>) -> Self { Self::simple(HttpErrorCode::$sc, msg) })*
    $(pub fn $pf(&self) -> bool { self.meta.code == Some(HttpErrorCode::$pc) })*
    $(pub fn $mf(&self) -> $mt { self.meta.$mf })*
    $(pub fn $ms(&self) -> Option<&str> { self.meta.$ms.as_deref() })*
  };
}
impl HttpError {
  err_fns!(
    simple: [
      config_error => ConfigError,
      decode_error => DecodeError,
      invalid_url => ConfigError,
      aborted => Aborted,
      policy_denied => PolicyDenied,
      request_body_too_large => RequestBodyTooLarge,
      response_body_too_large => ResponseBodyTooLarge,
      header_section_too_large => HeaderSectionTooLarge,
      protocol_error => ProtocolError,
      io_error => IoError
    ];
    pred: [
      is_timeout => Timeout,
      is_status => StatusError,
      is_redirect => RedirectError,
      is_decode => DecodeError,
      is_network => NetworkError,
      is_config => ConfigError,
      is_aborted => Aborted,
      is_policy_denied => PolicyDenied,
      is_dns => DnsError,
      is_connection_refused => ConnectionRefused,
      is_tls_certificate => TlsCertificateError,
      is_tls_protocol => TlsProtocolError,
      is_request_body_too_large => RequestBodyTooLarge,
      is_response_body_too_large => ResponseBodyTooLarge,
      is_header_section_too_large => HeaderSectionTooLarge,
      is_protocol => ProtocolError,
      is_io => IoError
    ];
    meta_copy: [code: Option<HttpErrorCode>, status: Option<u16>, timeout_ms: Option<u64>];
    meta_str: [method, url]
  );
  pub fn meta(&self) -> &HttpErrorMeta {
    &self.meta
  }
  pub fn message(&self) -> &str {
    &self.message
  }
  pub fn response(&self) -> Option<&HttpResponse> {
    self.response.as_deref()
  }
  pub fn cause(&self) -> Option<&(dyn std::error::Error + Send + Sync + 'static)> {
    self.cause.as_deref()
  }
  pub fn is_retryable(&self) -> bool {
    self.meta.code.is_some_and(HttpErrorCode::is_retryable)
  }
  pub fn new(
    message: impl Into<String>, code: Option<HttpErrorCode>, response: Option<HttpResponse>, method: Option<String>, url: Option<String>, status: Option<u16>, timeout_ms: Option<u64>,
  ) -> Self {
    let resolved_url = url.map(|u| sanitize_url(&u)).or_else(|| response.as_ref().filter(|r| !r.url.is_empty()).map(|r| sanitize_url(&r.url)));
    let resolved_status = status.or_else(|| response.as_ref().map(|r| r.status));
    Self { message: message.into(), meta: Box::new(HttpErrorMeta { code, method, url: resolved_url, status: resolved_status, timeout_ms }), response: response.map(Box::new), cause: None }
  }
  fn simple(code: HttpErrorCode, msg: impl Into<String>) -> Self {
    Self::new(msg, Some(code), None, None, None, None, None)
  }
  pub fn timeout(method: impl Into<String>, url: &str, ms: u64) -> Self {
    let (m, c) = (method.into(), sanitize_url(url));
    Self::new(format!("HTTP request timed out after {ms}ms: {m} {c}"), Some(HttpErrorCode::Timeout), None, Some(m), Some(c), None, Some(ms))
  }
  pub fn with_code(code: HttpErrorCode, method: impl Into<String>, url: &str, reason: impl Into<String>, cause: Option<Arc<dyn std::error::Error + Send + Sync + 'static>>) -> Self {
    let (m, c, r) = (method.into(), sanitize_url(url), reason.into());
    Self { cause, ..Self::new(format!("HTTP network error for {m} {c}: {r}"), Some(code), None, Some(m), Some(c), None, None) }
  }
  pub fn network(method: impl Into<String>, url: &str, reason: impl Into<String>, cause: Option<Arc<dyn std::error::Error + Send + Sync + 'static>>) -> Self {
    Self::with_code(HttpErrorCode::NetworkError, method, url, reason, cause)
  }
  pub fn redirect_error(method: impl Into<String>, url: &str, reason: impl Into<String>) -> Self {
    let (m, c, r) = (method.into(), sanitize_url(url), reason.into());
    Self::new(format!("HTTP redirect error for {m} {c}: {r}"), Some(HttpErrorCode::RedirectError), None, Some(m), Some(c), None, None)
  }
  pub fn with_cause<E: std::error::Error + Send + Sync + 'static>(mut self, err: E) -> Self {
    (self.cause = Some(Arc::new(err)), self).1
  }
  pub fn status_error(method: impl Into<String>, url: &str, status: u16, txt: &str, resp: Option<HttpResponse>) -> Self {
    let (m, c) = (method.into(), sanitize_url(url));
    let msg = if txt.is_empty() { format!("HTTP {status} for {m} {c}") } else { format!("HTTP {status} {txt} for {m} {c}") };
    Self::new(msg, Some(HttpErrorCode::StatusError), resp, Some(m), Some(c), Some(status), None)
  }
}

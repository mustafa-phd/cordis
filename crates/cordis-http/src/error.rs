use std::fmt;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::body::HttpResponse;
use crate::url::sanitize_url;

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
}
impl HttpErrorCode {
  pub fn as_str(self) -> &'static str {
    match self {
      Self::Timeout => "TIMEOUT",
      Self::StatusError => "STATUS_ERROR",
      Self::NetworkError => "NETWORK_ERROR",
      Self::ConfigError => "CONFIG_ERROR",
      Self::DecodeError => "DECODE_ERROR",
      Self::RedirectError => "REDIRECT_ERROR",
      Self::Aborted => "ABORTED",
    }
  }
  pub fn is_retryable(self) -> bool {
    matches!(self, Self::Timeout | Self::NetworkError)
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
  (simple: [$($sf:ident => $sc:ident),*]; pred: [$($pf:ident => $pc:ident),*]; get: [$($gf:ident (&$gs:ident) -> $gt:ty : $gb:expr),*]) => {
    $(pub fn $sf(msg: impl Into<String>) -> Self { Self::simple(HttpErrorCode::$sc, msg) })*
    $(pub fn $pf(&self) -> bool { self.meta.code == Some(HttpErrorCode::$pc) })*
    $(pub fn $gf(&$gs) -> $gt { $gb })*
  };
}
impl HttpError {
  err_fns!(
    simple: [config_error => ConfigError, decode_error => DecodeError, invalid_url => ConfigError, aborted => Aborted];
    pred: [is_timeout => Timeout, is_status => StatusError, is_redirect => RedirectError, is_decode => DecodeError, is_network => NetworkError, is_config => ConfigError, is_aborted => Aborted];
    get: [
      code(&self) -> Option<HttpErrorCode> : self.meta.code, status(&self) -> Option<u16> : self.meta.status, timeout_ms(&self) -> Option<u64> : self.meta.timeout_ms,
      method(&self) -> Option<&str> : self.meta.method.as_deref(), url(&self) -> Option<&str> : self.meta.url.as_deref(), meta(&self) -> &HttpErrorMeta : &self.meta,
      message(&self) -> &str : &self.message, response(&self) -> Option<&HttpResponse> : self.response.as_deref(),
      cause(&self) -> Option<&(dyn std::error::Error + Send + Sync + 'static)> : self.cause.as_deref(),
      is_retryable(&self) -> bool : self.meta.code.is_some_and(HttpErrorCode::is_retryable)
    ]
  );
  pub fn new(
    message: impl Into<String>, code: Option<HttpErrorCode>, response: Option<HttpResponse>, method: Option<String>, url: Option<String>, status: Option<u16>, timeout_ms: Option<u64>,
  ) -> Self {
    let resolved_url = url.map(|u| sanitize_url(&u)).or_else(|| response.as_ref().filter(|r| !r.url.is_empty()).map(|r| sanitize_url(&r.url)));
    let resolved_status = status.or_else(|| response.as_ref().map(|r| r.status));
    Self { message: message.into(), meta: Box::new(HttpErrorMeta { code, method, url: resolved_url, status: resolved_status, timeout_ms }), response: response.map(Box::new), cause: None }
  }
  pub(crate) fn simple(code: HttpErrorCode, msg: impl Into<String>) -> Self {
    Self::new(msg, Some(code), None, None, None, None, None)
  }
  pub fn status_error(method: impl Into<String>, url: &str, status: u16, txt: &str, resp: Option<HttpResponse>) -> Self {
    let (m, clean) = (method.into(), sanitize_url(url));
    let msg = if txt.is_empty() { format!("HTTP {status} for {m} {clean}") } else { format!("HTTP {status} {txt} for {m} {clean}") };
    Self::new(msg, Some(HttpErrorCode::StatusError), resp, Some(m), Some(clean), Some(status), None)
  }
  pub fn timeout(method: impl Into<String>, url: &str, ms: u64) -> Self {
    let (m, clean) = (method.into(), sanitize_url(url));
    Self::new(format!("HTTP request timed out after {ms}ms: {m} {clean}"), Some(HttpErrorCode::Timeout), None, Some(m), Some(clean), None, Some(ms))
  }
  pub fn network(method: impl Into<String>, url: &str, reason: impl Into<String>, cause: Option<Arc<dyn std::error::Error + Send + Sync + 'static>>) -> Self {
    let (m, clean, r) = (method.into(), sanitize_url(url), reason.into());
    let mut e = Self::new(format!("HTTP network error for {m} {clean}: {r}"), Some(HttpErrorCode::NetworkError), None, Some(m), Some(clean), None, None);
    e.cause = cause;
    e
  }
  pub fn redirect_error(method: impl Into<String>, url: &str, reason: impl Into<String>) -> Self {
    let (m, clean, r) = (method.into(), sanitize_url(url), reason.into());
    Self::new(format!("HTTP redirect error for {m} {clean}: {r}"), Some(HttpErrorCode::RedirectError), None, Some(m), Some(clean), None, None)
  }
  pub fn with_cause<E: std::error::Error + Send + Sync + 'static>(mut self, err: E) -> Self {
    self.cause = Some(Arc::new(err));
    self
  }
}

#[cfg(not(target_arch = "wasm32"))]
const DEADLINE_TIMEOUT_PREFIX: &str = "\0cordis-http-deadline-timeout:";

pub(crate) fn abort_reason_to_error(reason: String, method: &str, url: &str) -> HttpError {
  #[cfg(not(target_arch = "wasm32"))]
  if let Some(ms_str) = reason.strip_prefix(DEADLINE_TIMEOUT_PREFIX)
    && let Ok(ms) = ms_str.parse::<u64>()
  {
    return HttpError::timeout(method, url, ms);
  }
  let _ = (method, url);
  HttpError::aborted(reason)
}

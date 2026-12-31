use cordis_core::CoreError;
use std::fmt;

pub fn default_status_message(status: u16) -> &'static str {
  #[cfg(not(target_arch = "wasm32"))]
  return ntex::http::StatusCode::from_u16(status).ok().and_then(|s| s.canonical_reason()).unwrap_or("HTTP Error");
  #[cfg(target_arch = "wasm32")]
  {
    const S: &[(u16, &str)] = &[
      (200, "OK"),
      (201, "Created"),
      (204, "No Content"),
      (304, "Not Modified"),
      (400, "Bad Request"),
      (401, "Unauthorized"),
      (403, "Forbidden"),
      (404, "Not Found"),
      (405, "Method Not Allowed"),
      (408, "Request Timeout"),
      (409, "Conflict"),
      (413, "Payload Too Large"),
      (415, "Unsupported Media Type"),
      (416, "Range Not Satisfiable"),
      (422, "Unprocessable Entity"),
      (429, "Too Many Requests"),
      (431, "Request Header Fields Too Large"),
      (500, "Internal Server Error"),
      (502, "Bad Gateway"),
      (503, "Service Unavailable"),
      (504, "Gateway Timeout"),
    ];
    S.iter().find_map(|&(c, m)| (c == status).then_some(m)).unwrap_or("HTTP Error")
  }
}
#[derive(Debug, Clone, PartialEq)]
pub struct HttpError {
  pub status: u16,
  pub message: String,
  pub code: Option<String>,
  pub headers: Vec<(String, String)>,
}
impl HttpError {
  pub fn new(status: u16, msg: Option<impl Into<String>>) -> Self {
    Self { status, message: msg.map_or_else(|| default_status_message(status).to_owned(), Into::into), code: None, headers: Vec::new() }
  }
  pub fn with_code(mut self, code: impl Into<String>) -> Self {
    self.code = Some(code.into());
    self
  }
  pub fn with_header(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
    self.headers.push((k.into(), v.into()));
    self
  }
}
impl fmt::Display for HttpError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(&self.message)
  }
}
impl std::error::Error for HttpError {}
#[derive(Debug, Clone)]
pub enum ServerError {
  Http(HttpError),
  Internal(String),
  Core(CoreError),
}
macro_rules! server_error_ctors { ($($name:ident => $status:literal),* $(,)?) => { $(pub fn $name(msg: impl Into<String>) -> Self { Self::http($status, msg) })* }; }
impl ServerError {
  pub fn internal(m: impl Into<String>) -> Self {
    Self::Internal(m.into())
  }
  pub fn http(status: u16, msg: impl Into<String>) -> Self {
    Self::Http(HttpError::new(status, Some(msg)))
  }
  pub fn with_code(mut self, code: impl Into<String>) -> Self {
    if let Self::Http(ref mut e) = self {
      e.code = Some(code.into());
    }
    self
  }
  pub fn with_header(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
    if let Self::Http(ref mut e) = self {
      e.headers.push((k.into(), v.into()));
    }
    self
  }

  server_error_ctors!(
    bad_request => 400, unauthorized => 401, forbidden => 403, not_found => 404, method_not_allowed => 405, request_timeout => 408, conflict => 409,
    payload_too_large => 413, unsupported_media_type => 415, unprocessable_entity => 422, too_many_requests => 429, bad_gateway => 502, service_unavailable => 503, gateway_timeout => 504,
  );
}
impl_from!(
  HttpError => ServerError : |e| Self::Http(e);
  CoreError => ServerError : |v| match v { CoreError::Panic(m) => Self::Internal(m), o => Self::Core(o) };
  cordis_integrity::PostcardError => ServerError : |e| Self::internal(format!("postcard error: {e}"));
  cordis_integrity::PostcardDecodeError => ServerError : |e| Self::internal(format!("postcard error: {e}"));
  std::convert::Infallible => ServerError : |v| match v {}
);
impl fmt::Display for ServerError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Http(e) => e.fmt(f),
      Self::Internal(m) => f.write_str(m),
      Self::Core(e) => e.fmt(f),
    }
  }
}
impl std::error::Error for ServerError {}

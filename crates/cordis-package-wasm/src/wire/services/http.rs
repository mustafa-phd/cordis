use super::server::POSTCARD_CONTENT_TYPE;
use crate::wire::codec::GuestError;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::str::Utf8Error;
use serde::{Deserialize, Serialize, de::DeserializeOwned};

pub use cordis_integrity::{is_valid_http_field_value, is_valid_http_field_value_bytes, is_valid_http_header_value, is_valid_http_token, validate_http_headers};

pub const MAX_HTTP_HEADERS: usize = 256;
pub const MAX_HTTP_HEADER_NAME_BYTES: usize = 256;
pub const MAX_HTTP_HEADER_VALUE_BYTES: usize = 8 * 1024;
pub const MAX_HTTP_TOTAL_HEADER_BYTES: usize = 64 * 1024;
pub const MAX_HTTP_METHOD_BYTES: usize = 64;

#[cfg(all(not(target_arch = "wasm32"), any(feature = "wasi-http", feature = "bridge-http", feature = "bridge-server")))]
#[inline]
pub(crate) fn is_forbidden_http_header(name: &str) -> bool {
  match name.len() {
    2 => name.eq_ignore_ascii_case("te"),
    4 => name.eq_ignore_ascii_case("host"),
    7 => name.eq_ignore_ascii_case("upgrade") || name.eq_ignore_ascii_case("trailer"),
    10 => name.eq_ignore_ascii_case("connection") || name.eq_ignore_ascii_case("keep-alive"),
    14 => name.eq_ignore_ascii_case("content-length"),
    16 => name.eq_ignore_ascii_case("proxy-connection"),
    17 => name.eq_ignore_ascii_case("transfer-encoding"),
    18 => name.eq_ignore_ascii_case("proxy-authenticate"),
    19 => name.eq_ignore_ascii_case("proxy-authorization"),
    _ => false,
  }
}

#[cfg(all(not(target_arch = "wasm32"), feature = "bridge-server"))]
pub(crate) fn validate_http_status(status: u16) -> Result<u16, String> {
  if !(100..=599).contains(&status) {
    return Err(alloc::format!("invalid HTTP status code {status} (expected 100..=599)"));
  }
  Ok(status)
}

#[cfg(all(not(target_arch = "wasm32"), feature = "bridge-http"))]
pub(crate) fn validate_outbound_http_method(method: &str) -> Result<&str, String> {
  if method.is_empty() || method.len() > MAX_HTTP_METHOD_BYTES || !is_valid_http_token(method) {
    return Err(alloc::format!("invalid HTTP method {method:?}"));
  }
  if method.eq_ignore_ascii_case("CONNECT") || method.eq_ignore_ascii_case("TRACE") {
    return Err(alloc::format!("forbidden outbound HTTP method {method:?}"));
  }
  Ok(method)
}

#[cfg(all(not(target_arch = "wasm32"), any(feature = "bridge-http", feature = "bridge-server")))]
pub(crate) fn validate_http_headers_bounded<'a>(headers: impl IntoIterator<Item = (&'a str, &'a [u8])>) -> Result<(), String> {
  let mut count = 0usize;
  let mut total_bytes = 0usize;
  for (name, value) in headers {
    count += 1;
    if count > MAX_HTTP_HEADERS {
      return Err(alloc::format!("HTTP header count exceeds limit ({MAX_HTTP_HEADERS})"));
    }
    if name.len() > MAX_HTTP_HEADER_NAME_BYTES || !is_valid_http_token(name) {
      return Err(alloc::format!("invalid HTTP header name {name:?}"));
    }
    if value.len() > MAX_HTTP_HEADER_VALUE_BYTES || !is_valid_http_field_value_bytes(value) {
      return Err(alloc::format!("invalid HTTP header value for {name:?}"));
    }
    if is_forbidden_http_header(name) {
      return Err(alloc::format!("forbidden HTTP header {name:?}"));
    }
    total_bytes = total_bytes.saturating_add(name.len()).saturating_add(value.len());
    if total_bytes > MAX_HTTP_TOTAL_HEADER_BYTES {
      return Err(alloc::format!("HTTP headers total size exceeds limit ({MAX_HTTP_TOTAL_HEADER_BYTES} bytes)"));
    }
  }
  Ok(())
}

pub fn push_http_header(headers: &mut Vec<(String, String)>, name: impl Into<String>, value: impl Into<String>) {
  headers.push((name.into(), value.into()));
}

pub fn set_http_header(headers: &mut Vec<(String, String)>, name: impl Into<String>, value: impl Into<String>) {
  let name = name.into();
  headers.retain(|(k, _)| !k.eq_ignore_ascii_case(&name));
  headers.push((name, value.into()));
}

pub fn remove_http_header(headers: &mut Vec<(String, String)>, name: &str) {
  headers.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
}

pub fn find_http_header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
  headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
}

pub fn http_header_values<'a>(headers: &'a [(String, String)], name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
  headers.iter().filter(move |(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
}

wire_dto! {
  HttpRequest { method: String, url: String, headers: Vec<(String, String)>, body: Vec<u8>, timeout_ms: Option<u64> };
  HttpResponse { status: u16, headers: Vec<(String, String)>, body: Vec<u8> };
  HttpStreamOpenResponse { stream_id: u64, status: u16, headers: Vec<(String, String)> };
  HttpStreamReadResponse { chunk: Vec<u8>, eof: bool };
  HttpStreamRequestOpenRequest { method: String, url: String, headers: Vec<(String, String)>, timeout_ms: Option<u64> };
  HttpStreamWriteRequest { stream_id: u64, chunk: Vec<u8> };
}
wire_dto! {
  copy HttpStreamReadRequest { stream_id: u64, max_bytes: Option<u32> };
  copy HttpStreamCloseRequest { stream_id: u64 };
  copy HttpStreamCloseResponse { closed: bool };
  copy HttpStreamWriteResponse { written: u32 };
}

pub type HttpStreamOpenRequest = HttpRequest;
pub type HttpStreamRequestOpenResponse = HttpStreamCloseRequest;
pub type HttpStreamFinishRequest = HttpStreamCloseRequest;

macro_rules! http_request_builders {
  () => {
    pub fn get(url: impl Into<String>) -> Self {
      Self::new("GET", url)
    }
    pub fn post(url: impl Into<String>) -> Self {
      Self::new("POST", url)
    }
    pub fn put(url: impl Into<String>) -> Self {
      Self::new("PUT", url)
    }
    pub fn patch(url: impl Into<String>) -> Self {
      Self::new("PATCH", url)
    }
    pub fn delete(url: impl Into<String>) -> Self {
      Self::new("DELETE", url)
    }
    pub fn head(url: impl Into<String>) -> Self {
      Self::new("HEAD", url)
    }
    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
      push_http_header(&mut self.headers, name, value);
      self
    }
    pub fn set_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
      set_http_header(&mut self.headers, name, value);
      self
    }
    pub fn remove_header(mut self, name: &str) -> Self {
      remove_http_header(&mut self.headers, name);
      self
    }
    pub fn headers<I: IntoIterator<Item = (K, V)>, K: Into<String>, V: Into<String>>(mut self, headers: I) -> Self {
      self.headers.extend(headers.into_iter().map(|(k, v)| (k.into(), v.into())));
      self
    }
    pub fn timeout_ms(mut self, timeout_ms: u64) -> Self {
      self.timeout_ms = Some(timeout_ms);
      self
    }
    #[inline]
    pub fn validate_headers(&self) -> Result<(), &'static str> {
      validate_http_headers(&self.headers)
    }
  };
}

impl HttpRequest {
  pub fn new(method: impl Into<String>, url: impl Into<String>) -> Self {
    Self { method: method.into(), url: url.into(), headers: Vec::new(), body: Vec::new(), timeout_ms: None }
  }
  http_request_builders!();
  pub fn body(mut self, body: impl Into<Vec<u8>>) -> Self {
    self.body = body.into();
    self
  }
  pub fn body_text(mut self, body: impl Into<String>) -> Self {
    self.body = body.into().into_bytes();
    self
  }
  pub fn body_postcard<T: Serialize + ?Sized>(mut self, value: &T) -> Result<Self, GuestError> {
    self.body = crate::wire::codec::encode(value)?;
    if !self.headers.iter().any(|(name, _)| name.eq_ignore_ascii_case("content-type")) {
      self.headers.push(("content-type".to_string(), POSTCARD_CONTENT_TYPE.to_string()));
    }
    Ok(self)
  }
}

impl HttpResponse {
  pub const fn is_success(&self) -> bool {
    self.status >= 200 && self.status < 300
  }
  pub const fn is_client_error(&self) -> bool {
    self.status >= 400 && self.status < 500
  }
  pub const fn is_server_error(&self) -> bool {
    self.status >= 500 && self.status < 600
  }
  pub fn header(&self, name: &str) -> Option<&str> {
    find_http_header(&self.headers, name)
  }
  pub fn header_values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
    http_header_values(&self.headers, name)
  }
  pub fn text(&self) -> Result<&str, Utf8Error> {
    core::str::from_utf8(&self.body)
  }
  pub fn postcard<T: DeserializeOwned>(&self) -> Result<T, GuestError> {
    crate::wire::codec::decode(&self.body)
  }
  #[inline]
  pub fn validate_headers(&self) -> Result<(), &'static str> {
    validate_http_headers(&self.headers)
  }
}

impl HttpStreamRequestOpenRequest {
  pub fn new(method: impl Into<String>, url: impl Into<String>) -> Self {
    Self { method: method.into(), url: url.into(), headers: Vec::new(), timeout_ms: None }
  }
  http_request_builders!();
}

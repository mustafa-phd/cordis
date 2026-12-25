use super::server::POSTCARD_CONTENT_TYPE;
use crate::wire::codec::GuestError;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::str::Utf8Error;
use serde::{Deserialize, Serialize, de::DeserializeOwned};

const HTTP_TCHAR_TABLE: [bool; 256] = {
  let mut t = [false; 256];
  let mut i = 0usize;
  while i < 256 {
    let b = i as u8;
    t[i] = b.is_ascii_alphanumeric() || matches!(b, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~');
    i += 1;
  }
  t
};

const HTTP_FIELD_VALUE_TABLE: [bool; 256] = {
  let mut t = [false; 256];
  let mut i = 0usize;
  while i < 256 {
    let b = i as u8;
    t[i] = b == b'\t' || (b >= 0x20 && b != 0x7F);
    i += 1;
  }
  t
};

/// Returns `true` if `s` is a valid non-empty RFC 9110 HTTP token (`1*tchar`).
#[inline]
pub fn is_valid_http_token(s: &str) -> bool {
  !s.is_empty() && s.bytes().all(|b| HTTP_TCHAR_TABLE[b as usize])
}

/// Returns `true` if `bytes` is a valid RFC 9110 HTTP field value (`*( HTAB / SP / VCHAR / obs-text )`).
#[inline]
pub fn is_valid_http_field_value_bytes(bytes: &[u8]) -> bool {
  bytes.iter().all(|&b| HTTP_FIELD_VALUE_TABLE[b as usize])
}

/// Returns `true` if `value` is a valid RFC 9110 HTTP field value (`*( HTAB / SP / VCHAR / obs-text )`).
#[inline]
pub fn is_valid_http_field_value(value: &str) -> bool {
  is_valid_http_field_value_bytes(value.as_bytes())
}

/// Returns `true` if `s` is a valid RFC 9110 HTTP header value.
#[inline]
pub fn is_valid_http_header_value(s: &str) -> bool {
  is_valid_http_field_value(s)
}

#[cfg(all(not(target_arch = "wasm32"), any(feature = "wasi-http", feature = "bridge-http")))]
#[inline]
pub(crate) fn is_forbidden_http_header(name: &str) -> bool {
  match name.len() {
    2 => name.eq_ignore_ascii_case("te"),
    4 => name.eq_ignore_ascii_case("host"),
    7 => name.eq_ignore_ascii_case("upgrade") || name.eq_ignore_ascii_case("trailer"),
    10 => name.eq_ignore_ascii_case("connection") || name.eq_ignore_ascii_case("keep-alive"),
    16 => name.eq_ignore_ascii_case("proxy-connection"),
    17 => name.eq_ignore_ascii_case("transfer-encoding"),
    18 => name.eq_ignore_ascii_case("proxy-authenticate"),
    19 => name.eq_ignore_ascii_case("proxy-authorization"),
    _ => false,
  }
}

/// Validates all `(name, value)` HTTP headers in O(n) with zero heap allocations.
#[inline]
pub fn validate_http_headers(headers: &[(String, String)]) -> Result<(), &'static str> {
  for (name, value) in headers {
    if !is_valid_http_token(name) {
      return Err("invalid HTTP header name");
    }
    if !is_valid_http_header_value(value) {
      return Err("invalid HTTP header value");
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

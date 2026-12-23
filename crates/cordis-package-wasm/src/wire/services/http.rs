//! Shared `postcard` wire DTO types for the `http` host service.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::str::Utf8Error;
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use super::server::POSTCARD_CONTENT_TYPE;
use crate::wire::codec::GuestError;

/// Outbound HTTP request envelope sent over `cordis:plugin@1.0.0` `host.call` (`http::request`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpRequest {
  /// HTTP method (e.g. `"GET"`, `"POST"`).
  pub method: String,
  /// Target URL.
  pub url: String,
  /// Request headers as `(name, value)` pairs.
  pub headers: Vec<(String, String)>,
  /// Raw request body bytes.
  pub body: Vec<u8>,
  /// Optional request timeout in milliseconds.
  pub timeout_ms: Option<u64>,
}

macro_rules! http_method_ctors {
  ($($fn_name:ident => $method:literal),* $(,)?) => {
    $(
      #[doc = concat!("Creates an outbound HTTP `", $method, "` request.")]
      pub fn $fn_name(url: impl Into<String>) -> Self {
        Self::new($method, url)
      }
    )*
  };
}

impl HttpRequest {
  /// Creates an outbound HTTP request with the given `method` and `url`.
  pub fn new(method: impl Into<String>, url: impl Into<String>) -> Self {
    Self { method: method.into(), url: url.into(), headers: Vec::new(), body: Vec::new(), timeout_ms: None }
  }

  http_method_ctors!(get => "GET", post => "POST", put => "PUT", patch => "PATCH", delete => "DELETE", head => "HEAD");

  /// Appends a single `(name, value)` header pair to this request.
  pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
    self.headers.push((name.into(), value.into()));
    self
  }

  /// Appends multiple `(name, value)` header pairs to this request.
  pub fn headers<I, K, V>(mut self, headers: I) -> Self
  where
    I: IntoIterator<Item = (K, V)>,
    K: Into<String>,
    V: Into<String>,
  {
    self.headers.extend(headers.into_iter().map(|(k, v)| (k.into(), v.into())));
    self
  }

  /// Sets the raw request body bytes.
  pub fn body(mut self, body: impl Into<Vec<u8>>) -> Self {
    self.body = body.into();
    self
  }

  /// Sets the request body from a UTF-8 string.
  pub fn body_text(mut self, body: impl Into<String>) -> Self {
    self.body = body.into().into_bytes();
    self
  }

  /// Encodes `value` with bounded `postcard` framing as the request body and sets
  /// `content-type: application/x-postcard` if no `content-type` header is already present.
  pub fn body_postcard<T: Serialize + ?Sized>(mut self, value: &T) -> Result<Self, GuestError> {
    self.body = crate::wire::codec::encode(value)?;
    if !self.headers.iter().any(|(name, _)| name.eq_ignore_ascii_case("content-type")) {
      self.headers.push(("content-type".to_string(), POSTCARD_CONTENT_TYPE.to_string()));
    }
    Ok(self)
  }

  /// Sets the request timeout in milliseconds.
  pub fn timeout_ms(mut self, timeout_ms: u64) -> Self {
    self.timeout_ms = Some(timeout_ms);
    self
  }
}

/// Outbound HTTP response envelope returned by `http::request`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpResponse {
  /// HTTP status code.
  pub status: u16,
  /// Response headers as `(name, value)` pairs.
  pub headers: Vec<(String, String)>,
  /// Raw response body bytes.
  pub body: Vec<u8>,
}

impl HttpResponse {
  /// Returns `true` if the HTTP status code is in the `2xx` success range (`200..300`).
  pub const fn is_success(&self) -> bool {
    self.status >= 200 && self.status < 300
  }

  /// Returns `true` if the HTTP status code is in the `4xx` client error range (`400..500`).
  pub const fn is_client_error(&self) -> bool {
    self.status >= 400 && self.status < 500
  }

  /// Returns `true` if the HTTP status code is in the `5xx` server error range (`500..600`).
  pub const fn is_server_error(&self) -> bool {
    self.status >= 500 && self.status < 600
  }

  /// Looks up the first response header matching `name` using ASCII case-insensitive comparison.
  pub fn header(&self, name: &str) -> Option<&str> {
    self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
  }

  /// Decodes the response body bytes as a UTF-8 string slice without allocating.
  pub fn text(&self) -> Result<&str, Utf8Error> {
    core::str::from_utf8(&self.body)
  }

  /// Decodes the response body as a bounded `postcard` binary value, rejecting trailing bytes.
  pub fn postcard<T: DeserializeOwned>(&self) -> Result<T, GuestError> {
    crate::wire::codec::decode(&self.body)
  }
}

/// Request to open an outbound streaming HTTP download (`http::stream_open`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpStreamOpenRequest {
  /// HTTP method (e.g. `"GET"`, `"POST"`).
  pub method: String,
  /// Target URL.
  pub url: String,
  /// Request headers as `(name, value)` pairs.
  pub headers: Vec<(String, String)>,
  /// Optional buffered request body bytes (bounded by `max_payload_bytes`).
  pub body: Vec<u8>,
  /// Optional overall request + stream timeout in milliseconds (clamped by host policy and resource limits).
  pub timeout_ms: Option<u64>,
}

impl HttpStreamOpenRequest {
  /// Creates a streaming HTTP open request with the given `method` and `url`.
  pub fn new(method: impl Into<String>, url: impl Into<String>) -> Self {
    Self { method: method.into(), url: url.into(), headers: Vec::new(), body: Vec::new(), timeout_ms: None }
  }

  http_method_ctors!(get => "GET", post => "POST", put => "PUT", patch => "PATCH", delete => "DELETE", head => "HEAD");

  /// Appends a single `(name, value)` header pair.
  pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
    self.headers.push((name.into(), value.into()));
    self
  }

  /// Sets the buffered request body bytes.
  pub fn body(mut self, body: impl Into<Vec<u8>>) -> Self {
    self.body = body.into();
    self
  }

  /// Sets the overall timeout in milliseconds.
  pub fn timeout_ms(mut self, timeout_ms: u64) -> Self {
    self.timeout_ms = Some(timeout_ms);
    self
  }
}

/// Response returned by `http::stream_open` and `http::stream_finish`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpStreamOpenResponse {
  /// Host-assigned stream handle ID for subsequent `stream_read` / `stream_close` calls.
  pub stream_id: u64,
  /// HTTP status code.
  pub status: u16,
  /// Response headers as `(name, value)` pairs.
  pub headers: Vec<(String, String)>,
}

/// Request to read the next bounded chunk from an open outbound HTTP response stream (`http::stream_read`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpStreamReadRequest {
  /// Stream handle ID returned by `http::stream_open` or `http::stream_finish`.
  pub stream_id: u64,
  /// Optional maximum bytes to read in this chunk (clamped to host payload budget).
  pub max_bytes: Option<usize>,
}

/// Response returned by `http::stream_read`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpStreamReadResponse {
  /// Next bounded chunk of response body bytes.
  pub chunk: Vec<u8>,
  /// `true` when the response stream has reached EOF and has been automatically closed.
  pub eof: bool,
}

/// Request to close and cancel an open outbound HTTP stream (`http::stream_close`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpStreamCloseRequest {
  /// Stream handle ID to close.
  pub stream_id: u64,
}

/// Response returned by `http::stream_close`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpStreamCloseResponse {
  /// `true` if the stream existed, belonged to the caller, and was closed.
  pub closed: bool,
}

/// Request to open an outbound streaming HTTP upload (`http::stream_request_open`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpStreamRequestOpenRequest {
  /// HTTP method (e.g. `"POST"`, `"PUT"`).
  pub method: String,
  /// Target URL.
  pub url: String,
  /// Request headers as `(name, value)` pairs.
  pub headers: Vec<(String, String)>,
  /// Optional overall request + response timeout in milliseconds.
  pub timeout_ms: Option<u64>,
}

/// Response returned by `http::stream_request_open`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpStreamRequestOpenResponse {
  /// Host-assigned upload stream handle ID for `stream_write` / `stream_finish` / `stream_close`.
  pub stream_id: u64,
}

/// Request to write a bounded body chunk to an open outbound HTTP upload (`http::stream_write`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpStreamWriteRequest {
  /// Upload stream handle ID returned by `http::stream_request_open`.
  pub stream_id: u64,
  /// Chunk bytes to send (bounded by `max_payload_bytes`).
  pub chunk: Vec<u8>,
}

/// Response returned by `http::stream_write`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpStreamWriteResponse {
  /// Number of bytes accepted into the upload stream.
  pub written: usize,
}

/// Request to finish an outbound HTTP upload and await response headers (`http::stream_finish`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpStreamFinishRequest {
  /// Upload stream handle ID returned by `http::stream_request_open`.
  pub stream_id: u64,
}

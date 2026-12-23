//! Shared `postcard` wire DTO types for the `server` host service.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

/// Request to register an HTTP route routed to a guest handler (`server::register_route`,
/// `server::register_streaming_route`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterRouteRequest {
  /// HTTP method (e.g. `"GET"`, `"POST"`).
  pub method: String,
  /// Route path (e.g. `"/api/v1/hello"`).
  pub path: String,
  /// Handler method name invoked on `guest.on-call("server", event_name, ...)` when the route matches.
  pub event_name: String,
}

/// Response returned after registering an HTTP route.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterRouteResponse {
  /// Host-assigned route ID.
  pub route_id: u64,
}

/// Request to unregister a previously registered HTTP route (`server::unregister_route`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnregisterRouteRequest {
  /// Route ID returned by `server::register_route` or `server::register_streaming_route`.
  pub route_id: u64,
}

/// Response returned after unregistering a route.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnregisterRouteResponse {
  /// `true` if the route existed and was removed.
  pub removed: bool,
}

/// Canonical MIME content type for `postcard`-encoded binary envelopes.
pub const POSTCARD_CONTENT_TYPE: &str = "application/x-postcard";

/// Canonical `postcard`-encoded HTTP request envelope exchanged between
/// `cordis-server` and sandboxed WASM plugin route handlers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpRequestEnvelope {
  /// HTTP method (e.g. `"GET"`, `"POST"`).
  pub method: String,
  /// Full request target URL (path + optional `?query`).
  pub url: String,
  /// Request path (e.g. `"/api/v1/echo"`).
  pub path: String,
  /// Parsed query string `(key, value)` pairs.
  pub query: Vec<(String, String)>,
  /// Request headers as `(name, value)` pairs.
  pub headers: Vec<(String, String)>,
  /// Named route parameters extracted by the router.
  pub params: alloc::collections::BTreeMap<String, String>,
  /// Raw or `postcard`-encoded request body bytes.
  pub body: Vec<u8>,
}

impl HttpRequestEnvelope {
  /// Serializes this request envelope to binary `postcard` bytes.
  pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
    postcard::to_allocvec(self)
  }

  /// Deserializes an [`HttpRequestEnvelope`] from binary `postcard` bytes,
  /// rejecting any trailing unconsumed bytes.
  pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
    let (value, trailing) = postcard::take_from_bytes(bytes)?;
    if !trailing.is_empty() {
      return Err(postcard::Error::DeserializeBadEncoding);
    }
    Ok(value)
  }
}

/// Canonical `postcard`-encoded HTTP response envelope returned by sandboxed
/// WASM plugin route handlers to `cordis-server`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpResponseEnvelope {
  /// HTTP status code (e.g. `200`, `404`, `500`).
  pub status: u16,
  /// Optional HTTP reason phrase (empty string uses the default reason phrase).
  pub status_text: String,
  /// Response headers as `(name, value)` pairs.
  pub headers: Vec<(String, String)>,
  /// Raw or `postcard`-encoded response body bytes.
  pub body: Vec<u8>,
}

impl HttpResponseEnvelope {
  /// Constructs a response with an explicit status code, `application/x-postcard`
  /// content type, and raw body bytes.
  pub fn new(status: u16, body: Vec<u8>) -> Self {
    Self { status, status_text: String::new(), headers: alloc::vec![("content-type".to_string(), POSTCARD_CONTENT_TYPE.to_string(),)], body }
  }

  /// Constructs a `200 OK` response carrying a `postcard`-encoded value.
  pub fn ok_postcard<T: Serialize + ?Sized>(value: &T) -> Result<Self, postcard::Error> {
    Ok(Self { status: 200, status_text: String::new(), headers: alloc::vec![("content-type".to_string(), POSTCARD_CONTENT_TYPE.to_string(),)], body: postcard::to_allocvec(value)? })
  }

  /// Creates a `200 OK` UTF-8 text response envelope.
  pub fn text(body: impl Into<String>) -> Self {
    Self { status: 200, status_text: String::new(), headers: alloc::vec![("content-type".to_string(), "text/plain;charset=UTF-8".to_string(),)], body: body.into().into_bytes() }
  }

  /// Creates a response envelope with the given status and raw body bytes (without default headers).
  pub fn with_status(status: u16, body: Vec<u8>) -> Self {
    Self { status, status_text: String::new(), headers: Vec::new(), body }
  }

  /// Sets the HTTP status reason phrase on this response envelope.
  pub fn with_status_text(mut self, status_text: impl Into<String>) -> Self {
    self.status_text = status_text.into();
    self
  }

  /// Serializes this response envelope to binary `postcard` bytes.
  pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
    postcard::to_allocvec(self)
  }

  /// Deserializes an [`HttpResponseEnvelope`] from binary `postcard` bytes,
  /// rejecting any trailing unconsumed bytes.
  pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
    let (value, trailing) = postcard::take_from_bytes(bytes)?;
    if !trailing.is_empty() {
      return Err(postcard::Error::DeserializeBadEncoding);
    }
    Ok(value)
  }
}

/// Initial response envelope returned by a guest streaming route handler registered via
/// `server::register_streaming_route`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpStreamRouteResponse {
  /// HTTP status code (e.g. `200`).
  pub status: u16,
  /// Optional HTTP reason phrase (empty string uses the default reason phrase).
  pub status_text: String,
  /// Response headers as `(name, value)` pairs.
  pub headers: Vec<(String, String)>,
  /// Guest-assigned stream identifier passed to subsequent `server::stream_chunk` / `server::stream_close` calls.
  pub stream_id: u64,
  /// Optional initial body chunk bytes (bounded by `max_payload_bytes`).
  pub initial_chunk: Vec<u8>,
  /// `true` if `initial_chunk` is the entire body and no further chunks need to be pulled.
  pub eof: bool,
}

/// Pull request sent by the host to `guest.on-call("server", "stream_chunk", ...)` for
/// streaming route responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpStreamChunkRequest {
  /// Guest-assigned stream identifier from [`HttpStreamRouteResponse`].
  pub stream_id: u64,
  /// Optional host-suggested maximum chunk size in bytes.
  pub max_bytes: Option<usize>,
}

/// Response returned by `guest.on-call("server", "stream_chunk", ...)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpStreamChunkResponse {
  /// Next response body chunk bytes (must fit within `max_payload_bytes`).
  pub chunk: Vec<u8>,
  /// `true` when no further chunks remain.
  pub eof: bool,
}

/// Best-effort cancellation notice sent by the host to `guest.on-call("server", "stream_close", ...)`
/// when a streaming HTTP client disconnects before EOF.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpStreamRouteCloseRequest {
  /// Guest-assigned stream identifier to release.
  pub stream_id: u64,
}

/// Response returned by `guest.on-call("server", "stream_close", ...)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpStreamRouteCloseResponse {
  /// `true` if the guest stream existed and was closed.
  pub closed: bool,
}

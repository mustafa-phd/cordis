//! Shared `postcard` wire DTO types and `SERVICE_*` constants for built-in Cordis host services.
//!
//! Every request and response type matches the binary `postcard` wire envelopes
//! used by Cordis host RPC services over `cordis:plugin@1.0.0`.
//! For typed runtime host calls on `cordis:plugin@1.0.0`, use [`crate::rpc`].

/// Canonical host RPC service name for sandboxed virtual filesystem operations.
pub const SERVICE_FS: &str = "fs";
/// Canonical host RPC service name for outbound HTTP requests.
pub const SERVICE_HTTP: &str = "http";
/// Canonical host RPC service name for scoped timers.
pub const SERVICE_TIMER: &str = "timer";
/// Canonical host RPC service name for structured logging.
pub const SERVICE_LOGGER: &str = "logger";
/// Canonical host RPC service name for allowlisted environment reads.
pub const SERVICE_ENV: &str = "env";
/// Canonical host RPC service name for HTTP server route registration.
pub const SERVICE_SERVER: &str = "server";
/// Canonical host RPC service name for server-side rendering hooks and fragments.
pub const SERVICE_SSR: &str = "ssr";
/// Canonical host RPC service name for isolated key-value storage.
pub const SERVICE_KV: &str = "kv";
/// Canonical host RPC service name for per-plugin runtime variables.
pub const SERVICE_VARIABLES: &str = "variables";

/// Shared `postcard` wire DTO types for the allowlisted `env` host service.
pub mod env {
  use alloc::string::String;
  use alloc::vec::Vec;
  use serde::{Deserialize, Serialize};

  /// Request to read a single allowlisted environment variable.
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct EnvGetRequest {
    /// Environment variable name.
    pub key: String,
  }

  /// Response containing the environment variable value if set.
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct EnvGetResponse {
    /// Variable value if present in the host environment.
    pub value: Option<String>,
  }

  /// Response listing all allowlisted environment variable names.
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct EnvListResponse {
    /// Sorted list of allowlisted environment variable keys.
    pub keys: Vec<String>,
  }
}

/// Shared `postcard` wire DTO types for the `http` host service.
pub mod http {
  use alloc::string::{String, ToString};
  use alloc::vec::Vec;
  use core::str::Utf8Error;
  use serde::{Deserialize, Serialize, de::DeserializeOwned};

  use super::server::POSTCARD_CONTENT_TYPE;
  use crate::codec::GuestError;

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
      self.body = crate::codec::encode(value)?;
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
      crate::codec::decode(&self.body)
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
}

/// Shared `postcard` wire DTO types for the isolated `kv` host service.
pub mod kv {
  use alloc::string::String;
  use alloc::vec::Vec;
  use serde::{Deserialize, Serialize};

  /// Request to read a binary value from a named KV store (`kv::get`).
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct KvGetRequest {
    /// Logical store name (e.g. `"default"` or a manifest-declared store).
    pub store: String,
    /// Key to read.
    pub key: String,
  }

  /// Response returned by `kv::get`.
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct KvGetResponse {
    /// Raw value bytes if the key exists.
    pub value: Option<Vec<u8>>,
  }

  /// Request to write a binary value into a named KV store (`kv::set`).
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct KvSetRequest {
    /// Logical store name.
    pub store: String,
    /// Key to write.
    pub key: String,
    /// Raw value bytes to store.
    pub value: Vec<u8>,
  }

  /// Request to delete a key from a named KV store (`kv::delete`).
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct KvDeleteRequest {
    /// Logical store name.
    pub store: String,
    /// Key to delete.
    pub key: String,
  }

  /// Response returned by `kv::delete`.
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
  pub struct KvDeleteResponse {
    /// `true` if the key existed and was removed.
    pub deleted: bool,
  }

  /// Request to check whether a key exists in a named KV store (`kv::exists`).
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct KvExistsRequest {
    /// Logical store name.
    pub store: String,
    /// Key to check.
    pub key: String,
  }

  /// Response returned by `kv::exists`.
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
  pub struct KvExistsResponse {
    /// `true` if the key exists.
    pub exists: bool,
  }

  /// Request to list keys in a named KV store (`kv::list_keys`).
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct KvListKeysRequest {
    /// Logical store name.
    pub store: String,
  }

  /// Request to list keys matching a prefix in a named KV store (`kv::list_keys_prefix`).
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct KvListKeysPrefixRequest {
    /// Logical store name.
    pub store: String,
    /// Key prefix filter (empty string lists all keys in the store).
    pub prefix: String,
  }

  /// Response returned by `kv::list_keys` and `kv::list_keys_prefix`.
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct KvListKeysResponse {
    /// Sorted list of keys currently stored in the named KV store.
    pub keys: Vec<String>,
  }

  /// Request to write a binary value with a TTL in milliseconds (`kv::set_with_ttl`).
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct KvSetWithTtlRequest {
    /// Logical store name.
    pub store: String,
    /// Key to write.
    pub key: String,
    /// Raw value bytes to store.
    pub value: Vec<u8>,
    /// Time-to-live in milliseconds from the host UTC clock.
    pub ttl_ms: u64,
  }

  /// Request to atomically increment an integer key (`kv::increment`).
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct KvIncrementRequest {
    /// Logical store name.
    pub store: String,
    /// Counter key to increment.
    pub key: String,
    /// Signed delta to add atomically.
    pub delta: i64,
    /// Optional TTL in milliseconds applied to the counter key.
    pub ttl_ms: Option<u64>,
  }

  /// Response returned by `kv::increment`.
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
  pub struct KvIncrementResponse {
    /// Updated counter value after applying `delta`.
    pub value: i64,
  }
}

/// Shared `postcard` wire DTO types for the `logger` host service.
pub mod logger {
  use alloc::string::String;
  use alloc::vec::Vec;
  use serde::{Deserialize, Serialize};

  /// Log severity level matching `cordis_logger::LoggerLevel`.
  #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
  #[repr(u8)]
  pub enum LogLevel {
    /// Error severity.
    Error = 0,
    /// Warning severity.
    Warn = 1,
    /// Informational severity.
    Info = 2,
    /// Debug severity.
    Debug = 3,
  }

  /// Structured log entry sent to the host `logger` RPC bridge.
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct LogEntry {
    /// Severity level.
    pub level: LogLevel,
    /// Logger name / target.
    pub target: String,
    /// Log message text.
    pub message: String,
    /// Optional structured key/value fields.
    pub fields: Vec<(String, String)>,
  }
}

/// Shared `postcard` wire DTO types for the `server` host service.
pub mod server {
  use alloc::string::{String, ToString};
  use alloc::vec::Vec;
  use serde::{Deserialize, Serialize};

  /// Request to register an HTTP route routed to a guest event name.
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct RegisterRouteRequest {
    /// HTTP method (e.g. `"GET"`, `"POST"`).
    pub method: String,
    /// Route path (e.g. `"/api/v1/hello"`).
    pub path: String,
    /// Event name delivered to `guest.on-event` when the route matches.
    pub event_name: String,
  }

  /// Response returned after registering an HTTP route.
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
  pub struct RegisterRouteResponse {
    /// Host-assigned route ID.
    pub route_id: u64,
  }

  /// Request to unregister a previously registered HTTP route.
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
  pub struct UnregisterRouteRequest {
    /// Route ID returned by `crate::rpc::server::register_route`.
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
}

/// Shared `postcard` wire DTO types for the `ssr` host service.
pub mod ssr {
  use alloc::borrow::ToOwned;
  use alloc::collections::BTreeMap;
  use alloc::string::String;
  use alloc::vec::Vec;
  use serde::{Deserialize, Serialize};

  /// Escaped head element contributed by a WASM plugin (wire-compatible with `cordis_ssr::HeadElement`).
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub enum HeadElement {
    /// `<meta name="..." content="...">`
    Meta {
      /// Meta `name` attribute.
      name: String,
      /// Meta `content` attribute.
      content: String,
    },
    /// `<link rel="..." href="...">`
    Link {
      /// Link `rel` attribute.
      rel: String,
      /// Link `href` attribute.
      href: String,
    },
    /// `<style>...</style>` CSS text.
    Style(String),
  }

  /// Fragment body payload returned by SSR fragment renderers (wire-compatible with `cordis_ssr::FragmentBody`).
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub enum FragmentBody {
    /// Plain text to be HTML-escaped by the host.
    Text(String),
    /// Pre-escaped HTML markup.
    Markup(String),
    /// Render error message.
    Error(String),
  }

  /// Deferred SSR fragment request envelope (wire-compatible with `cordis_ssr::FragmentRequest`).
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct FragmentRequest {
    /// Suspense slot identifier assigned by the host renderer.
    pub slot_id: u64,
    /// Target WASM plugin name.
    pub plugin: String,
    /// Named fragment entrypoint exported by the plugin.
    pub fragment: String,
    /// Request path being rendered.
    pub path: String,
    /// Opaque binary `postcard`-encoded props payload.
    pub props: Vec<u8>,
  }

  /// Deferred SSR fragment response envelope (wire-compatible with `cordis_ssr::FragmentResponse`).
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct FragmentResponse {
    /// Matching suspense slot identifier.
    pub slot_id: u64,
    /// Optional head elements contributed by the guest.
    pub head: Vec<HeadElement>,
    /// Fragment body or error.
    pub body: FragmentBody,
  }

  /// Request to render a named SSR fragment through the host `ssr` service (`ssr::render_fragment`).
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct RenderFragmentRequest {
    /// Named fragment identifier.
    pub fragment: String,
    /// Request path being rendered.
    pub path: String,
    /// `postcard`-encoded props payload.
    pub props: Vec<u8>,
  }

  /// Response returned by `ssr::render_fragment`.
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct RenderFragmentResponse {
    /// Head elements emitted while rendering the fragment.
    pub head: Vec<HeadElement>,
    /// Rendered fragment body or error.
    pub body: FragmentBody,
  }

  /// Request to register a `<head>` rendering hook dispatched via `guest.on-call` (`on-call`) on service `"ssr"` (`ssr::register_head_hook`).
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct RegisterHeadHookRequest {
    /// Method name invoked by the host through `guest.on-call` (`on-call`) on service `"ssr"` (not `on-event`) when rendering `<head>`.
    pub event_name: String,
    /// Ordering priority (lower values execute earlier).
    pub priority: i32,
  }

  /// Response returned by `ssr::register_head_hook`.
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
  pub struct RegisterHeadHookResponse {
    /// Host-assigned head hook handle ID.
    pub hook_id: u64,
  }

  /// Request to unregister a previously registered `<head>` hook (`ssr::unregister_head_hook`).
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
  pub struct UnregisterHeadHookRequest {
    /// Hook ID returned by `crate::rpc::ssr::register_head_hook`.
    pub hook_id: u64,
  }

  /// Response returned by `ssr::unregister_head_hook`.
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
  pub struct UnregisterHeadHookResponse {
    /// `true` if the hook existed and was removed.
    pub removed: bool,
  }

  /// Dynamic template prop value wire-compatible via `postcard` with
  /// `cordis_template::TemplateValue`.
  ///
  /// Uses `BTreeMap<String, TemplateValue>` for `#![no_std]` + `alloc` compatibility
  /// while matching the exact 7-variant enum order of `cordis_template::TemplateValue`.
  #[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
  pub enum TemplateValue {
    /// Null / absent value.
    #[default]
    Null,
    /// Boolean value.
    Bool(bool),
    /// 64-bit signed integer.
    Int(i64),
    /// 64-bit floating-point number.
    Float(f64),
    /// UTF-8 string.
    String(String),
    /// Ordered list of values.
    List(Vec<TemplateValue>),
    /// Key-value map.
    Map(BTreeMap<String, TemplateValue>),
  }

  macro_rules! impl_from_template_value {
    ($($src:ty => |$v:ident| $body:expr),* $(,)?) => {
      $(
        impl From<$src> for TemplateValue {
          fn from($v: $src) -> Self {
            $body
          }
        }
      )*
    };
  }

  impl_from_template_value!(
    bool => |v| Self::Bool(v),
    i64 => |v| Self::Int(v),
    i32 => |v| Self::Int(i64::from(v)),
    f64 => |v| Self::Float(v),
    String => |v| Self::String(v),
    &str => |v| Self::String(v.to_owned()),
    Vec<TemplateValue> => |v| Self::List(v),
    BTreeMap<String, TemplateValue> => |v| Self::Map(v),
  );

  /// Request to render a host-registered template through the `ssr` service (`ssr::render_template`).
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct RenderTemplateRequest {
    /// Logical template identifier or path registered on the host.
    pub template_id: String,
    /// Opaque binary `postcard`-encoded props payload.
    pub props: Vec<u8>,
  }

  /// Response returned by `ssr::render_template`.
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct RenderTemplateResponse {
    /// Rendered and host-bounded HTML output.
    pub html: String,
  }

  /// Untrusted content source contributed by a WASM plugin to a named layout slot.
  ///
  /// All guest slot output is escaped on the host with `cordis_ssr::escape_text`
  /// and bounded by `MAX_OUTPUT` — external WASM plugins never receive raw HTML bypasses.
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub enum SlotProviderSource {
    /// Static untrusted text contribution (HTML-escaped on the host).
    Text(String),
    /// Dynamic guest callback method name dispatched by the host through `guest.on-call` (`on-call`) on service `"ssr"` (not `on-event`; output HTML-escaped on the host).
    Event(String),
  }

  /// Request to register a named layout slot provider (`ssr::register_slot_provider`).
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct RegisterSlotProviderRequest {
    /// Target named layout slot (e.g. `"sidebar"`, `"footer"`).
    pub slot_name: String,
    /// Static text or dynamic guest callback source invoked via `guest.on-call` on service `"ssr"` (always escaped on the host).
    pub source: SlotProviderSource,
    /// Ordering priority within the slot (lower values render earlier).
    pub priority: i32,
  }

  /// Response returned by `ssr::register_slot_provider`.
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
  pub struct RegisterSlotProviderResponse {
    /// Host-assigned slot provider handle ID.
    pub slot_id: u64,
  }

  /// Request to unregister a previously registered layout slot provider (`ssr::unregister_slot_provider`).
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
  pub struct UnregisterSlotProviderRequest {
    /// Slot provider ID returned by `ssr::register_slot_provider`.
    pub slot_id: u64,
  }

  /// Response returned by `ssr::unregister_slot_provider`.
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
  pub struct UnregisterSlotProviderResponse {
    /// `true` if the slot provider existed and was removed.
    pub removed: bool,
  }
}

/// Shared `postcard` wire DTO types for the `timer` host service.
pub mod timer {
  use alloc::string::String;
  use alloc::vec::Vec;
  use serde::{Deserialize, Serialize};

  /// Request to schedule a fiber-scoped timeout or repeating interval.
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct ScheduleTimerRequest {
    /// Delay (or interval period) in milliseconds.
    pub delay_ms: u64,
    /// Logical event name emitted on `WasmEvent` when the timer fires.
    pub event_name: String,
    /// `postcard`-encoded event payload delivered when the timer fires.
    pub payload: Vec<u8>,
    /// When `true`, repeats every `delay_ms`; when `false`, fires once.
    pub repeat: bool,
  }

  /// Response returned when a timer is scheduled.
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
  pub struct ScheduleTimerResponse {
    /// Host-assigned timer handle ID.
    pub timer_id: u64,
  }

  /// Request to cancel a previously scheduled timer.
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
  pub struct CancelTimerRequest {
    /// Timer ID returned by `crate::rpc::timer::schedule`.
    pub timer_id: u64,
  }

  /// Response returned when cancelling a timer.
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
  pub struct CancelTimerResponse {
    /// `true` if the timer existed and was cancelled.
    pub cancelled: bool,
  }

  /// Policy controlling how the host handles scheduling a named timer when a timer with the same
  /// name is already active for the calling plugin.
  #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
  pub enum ConflictPolicy {
    /// Reject registration if a named timer with the same name already exists for this plugin.
    #[default]
    Reject,
    /// Cancel and replace the existing named timer for this plugin in O(1) time.
    Replace,
  }

  /// Classification and schedule parameters for a named timer.
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub enum NamedTimerKind {
    /// One-shot timeout firing after `delay_ms` milliseconds.
    Timeout {
      /// Delay in milliseconds before firing once.
      delay_ms: u64,
    },
    /// Recurring interval firing every `delay_ms` milliseconds.
    Interval {
      /// Interval period in milliseconds.
      delay_ms: u64,
    },
    /// Recurring calendar cron job defined by `expression` and fixed `utc_offset_secs`.
    Cron {
      /// 5-field, 6-field, or `@` preset cron expression.
      expression: String,
      /// Fixed UTC offset in seconds (`0` for UTC, valid range `-43200..=50400`).
      utc_offset_secs: i32,
    },
  }

  /// Serializable metadata snapshot for an active plugin-scoped named timer.
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct NamedTimerInfo {
    /// Plugin-scoped timer name.
    pub name: String,
    /// Host-assigned timer handle ID.
    pub timer_id: u64,
    /// Schedule classification and parameters.
    pub kind: NamedTimerKind,
    /// Next scheduled UTC execution time as Unix epoch milliseconds, if upcoming.
    pub next_run_utc_ms: Option<i64>,
    /// Whether this named timer is currently paused.
    pub paused: bool,
    /// Most recent UTC execution start time as Unix epoch milliseconds, if the timer has run.
    pub last_run_utc_ms: Option<i64>,
    /// Total number of executions started for this named timer.
    pub run_count: u64,
    /// Number of ticks skipped while an execution was in flight.
    pub skipped_count: u64,
    /// Whether at least one execution is currently in progress.
    pub running: bool,
  }

  /// Request to schedule an unnamed fiber-scoped cron timer (`timer::schedule_cron`).
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct ScheduleCronRequest {
    /// 5-field, 6-field, or `@` preset cron expression.
    pub expression: String,
    /// Fixed UTC offset in seconds (`0` for UTC, valid range `-43200..=50400`).
    pub utc_offset_secs: i32,
    /// Logical event name emitted on `WasmEvent` when the cron timer fires.
    pub event_name: String,
    /// `postcard`-encoded event payload delivered when the cron timer fires.
    pub payload: Vec<u8>,
  }

  /// Request to schedule a plugin-scoped named timer (`timer::schedule_named`).
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct ScheduleNamedTimerRequest {
    /// Plugin-scoped unique timer name (must be non-empty).
    pub name: String,
    /// Schedule definition (one-shot timeout, repeating interval, or cron).
    pub kind: NamedTimerKind,
    /// Conflict resolution policy when `name` already exists for this plugin.
    pub policy: ConflictPolicy,
    /// Logical event name emitted on `WasmEvent` when the timer fires.
    pub event_name: String,
    /// `postcard`-encoded event payload delivered when the timer fires.
    pub payload: Vec<u8>,
  }

  /// Request identifying a plugin-scoped named timer by name (`pause_named`, `resume_named`,
  /// `cancel_named`, `get_named`).
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct NamedTimerRequest {
    /// Plugin-scoped timer name.
    pub name: String,
  }

  /// Response returned by `timer::pause_named`.
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
  pub struct PauseNamedTimerResponse {
    /// `true` if the named timer existed for the caller and was paused.
    pub paused: bool,
  }

  /// Response returned by `timer::resume_named`.
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
  pub struct ResumeNamedTimerResponse {
    /// `true` if the named timer existed for the caller and was resumed.
    pub resumed: bool,
  }

  /// Response returned by `timer::get_named`.
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct GetNamedTimerResponse {
    /// Metadata snapshot if an active named timer with the requested name exists for the caller.
    pub info: Option<NamedTimerInfo>,
  }

  /// Response returned by `timer::list_named`.
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct ListNamedTimersResponse {
    /// Sorted list of active named timers owned by the calling plugin.
    pub timers: Vec<NamedTimerInfo>,
  }
}

/// Shared `postcard` wire DTO types for the per-plugin `variables` host service.
pub mod variables {
  use alloc::string::String;
  use alloc::vec::Vec;
  use serde::{Deserialize, Serialize};

  /// Request to read a scoped runtime variable (`variables::get`).
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct VariableGetRequest {
    /// Variable name.
    pub key: String,
  }

  /// Response returned by `variables::get`.
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct VariableGetResponse {
    /// Variable value if present.
    pub value: Option<String>,
  }

  /// Response returned by `variables::list_keys`.
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct VariableListKeysResponse {
    /// Sorted list of variable keys permitted for the calling plugin.
    pub keys: Vec<String>,
  }
}

//! Portable, `wasm32-unknown-unknown`-compatible protocol, configuration,
//! route descriptor, and WASM plugin envelope types serialized with `postcard`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Default maximum incoming request body size in bytes (1 MiB).
pub const DEFAULT_BODY_LIMIT: usize = 1_048_576;

/// Default maximum time in milliseconds to wait for active HTTP connections to
/// drain before forcefully closing them.
pub const DEFAULT_CLOSE_TIMEOUT_MS: u64 = 10_000;

/// Default minimum response body size in bytes before dynamic compression is applied.
pub const DEFAULT_COMPRESSION_THRESHOLD: usize = 1024;

/// Default HTTP header used to read and propagate request IDs.
pub const DEFAULT_REQUEST_ID_HEADER: &str = "x-request-id";

/// Default maximum incoming WebSocket message payload size in bytes (1 MiB).
pub const DEFAULT_WS_MAX_PAYLOAD: usize = 1_048_576;

/// Supported HTTP `Content-Encoding` algorithms for dynamic response compression.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CompressionEncoding {
    /// Brotli (`br`).
    Br,
    /// Gzip (`gzip`).
    Gzip,
    /// Zlib-wrapped Deflate (`deflate`).
    Deflate,
}

impl CompressionEncoding {
    /// Returns the HTTP `Content-Encoding` / `Accept-Encoding` token.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Br => "br",
            Self::Gzip => "gzip",
            Self::Deflate => "deflate",
        }
    }

    /// Parses an ASCII case-insensitive HTTP encoding token.
    pub fn parse(token: &str) -> Option<Self> {
        if token.eq_ignore_ascii_case("br") {
            Some(Self::Br)
        } else if token.eq_ignore_ascii_case("gzip") || token.eq_ignore_ascii_case("x-gzip") {
            Some(Self::Gzip)
        } else if token.eq_ignore_ascii_case("deflate") {
            Some(Self::Deflate)
        } else {
            None
        }
    }
}

/// Server-wide dynamic HTTP response compression configuration, serializable via `postcard`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompressionConfig {
    /// Whether dynamic HTTP response compression is enabled. Defaults to `true`.
    pub enabled: bool,
    /// Minimum response body size in bytes to compress. Defaults to `1024`.
    pub threshold: usize,
    /// Server preference order of supported encodings. Defaults to `[Br, Gzip, Deflate]`.
    pub encodings: Vec<CompressionEncoding>,
    /// Optional custom MIME type filter rules (e.g. `"text/*"`, `"application/json"`, `"+json"`).
    /// When `None`, the built-in default compressible MIME types are used.
    pub mime_types: Option<Vec<String>>,
}

impl Default for CompressionConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            threshold: DEFAULT_COMPRESSION_THRESHOLD,
            encodings: vec![
                CompressionEncoding::Br,
                CompressionEncoding::Gzip,
                CompressionEncoding::Deflate,
            ],
            mime_types: None,
        }
    }
}

impl CompressionConfig {
    /// Returns a [`CompressionConfig`] with dynamic compression disabled.
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            ..Self::default()
        }
    }

    /// Resolves effective compression settings by applying an optional per-route override.
    pub fn resolve(&self, overrides: Option<&CompressionOptions>) -> Self {
        let Some(ov) = overrides else {
            return self.clone();
        };
        Self {
            enabled: ov.enabled.unwrap_or(self.enabled),
            threshold: ov.threshold.unwrap_or(self.threshold),
            encodings: ov
                .encodings
                .clone()
                .unwrap_or_else(|| self.encodings.clone()),
            mime_types: ov.mime_types.clone().or_else(|| self.mime_types.clone()),
        }
    }
}

/// Per-route dynamic compression override merged on top of [`ServerConfig::compression`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompressionOptions {
    /// Override whether compression is enabled for this route.
    pub enabled: Option<bool>,
    /// Override minimum response size threshold in bytes for this route.
    pub threshold: Option<usize>,
    /// Override preferred encodings for this route.
    pub encodings: Option<Vec<CompressionEncoding>>,
    /// Override custom compressible MIME type filters for this route.
    pub mime_types: Option<Vec<String>>,
}

impl CompressionOptions {
    /// Disables dynamic compression for a route.
    pub fn disabled() -> Self {
        Self {
            enabled: Some(false),
            ..Self::default()
        }
    }

    /// Explicitly enables dynamic compression for a route.
    pub fn enabled() -> Self {
        Self {
            enabled: Some(true),
            ..Self::default()
        }
    }

    /// Merges `other` on top of `self`.
    pub fn merge_overrides(&mut self, other: &Self) {
        if let Some(enabled) = other.enabled {
            self.enabled = Some(enabled);
        }
        if let Some(threshold) = other.threshold {
            self.threshold = Some(threshold);
        }
        if let Some(ref encodings) = other.encodings {
            self.encodings = Some(encodings.clone());
        }
        if let Some(ref mime_types) = other.mime_types {
            self.mime_types = Some(mime_types.clone());
        }
    }
}

/// Incoming request body size limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BodyLimit {
    /// Maximum body size in bytes.
    Bytes(usize),
    /// No body size limit (equivalent to `0` or `Infinity` in JS).
    Unlimited,
}

impl BodyLimit {
    /// Creates a [`BodyLimit`] from a raw byte count where `0` means unlimited.
    pub const fn from_bytes(bytes: usize) -> Self {
        if bytes == 0 {
            Self::Unlimited
        } else {
            Self::Bytes(bytes)
        }
    }

    /// Returns the effective byte limit, or `None` when unlimited.
    pub const fn effective_bytes(self) -> Option<usize> {
        match self {
            Self::Bytes(0) | Self::Unlimited => None,
            Self::Bytes(n) => Some(n),
        }
    }
}

impl Default for BodyLimit {
    fn default() -> Self {
        Self::Bytes(DEFAULT_BODY_LIMIT)
    }
}

/// Strategy for closing open HTTP keep-alive connections during server shutdown.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ForceCloseConnections {
    /// Close idle keep-alive connections immediately while letting in-flight requests finish.
    #[default]
    Idle,
    /// Forcefully close all connections immediately (`true` in JS).
    Force,
    /// Wait for connections to close naturally until `close_timeout_ms` elapses (`false` in JS).
    Wait,
}

/// Configuration for [`crate::Server`], serializable via `postcard`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerConfig {
    /// IP address or hostname to bind to (default `"127.0.0.1"`).
    pub host: String,
    /// Initial TCP port to attempt listening on (`0` for ephemeral OS-assigned port).
    pub port: u16,
    /// Maximum TCP port to try when `port` is in use or denied. Defaults to `port`.
    pub max_port: Option<u16>,
    /// External base URL exposed by `public_url()`. Defaults to the bound listen address.
    pub public_url: Option<String>,
    /// Maximum incoming request body size. Defaults to `1_048_576` bytes (1 MiB).
    pub body_limit: BodyLimit,
    /// Strategy for closing open keep-alive connections on shutdown. Defaults to [`ForceCloseConnections::Idle`].
    pub force_close_connections: ForceCloseConnections,
    /// Reject new HTTP requests and WebSocket upgrades arriving while closing with `503 Service Unavailable` and `Connection: close`. Defaults to `true`.
    pub return_503_on_closing: bool,
    /// Maximum time in milliseconds to wait for active connections to drain before forcefully closing them.
    /// `None` or `Some(0)` disables forced escalation. Defaults to `Some(10_000)`.
    pub close_timeout_ms: Option<u64>,
    /// Number of `ntex` worker threads to spawn.
    /// `None` defaults to `std::thread::available_parallelism()` (fallback `1`); `Some(0)` clamps to `1`.
    pub workers: Option<usize>,
    /// Dynamic HTTP response compression configuration.
    pub compression: CompressionConfig,
    /// HTTP header name used to read and propagate request IDs.
    /// Defaults to `Some("x-request-id")`. Set to `None` to disable header propagation.
    pub request_id_header: Option<String>,
    /// Maximum incoming WebSocket message payload size in bytes across single and continuation frames.
    /// Defaults to `1_048_576` (1 MiB). `0` disables the limit.
    pub max_payload: usize,
    /// Optional server-side WebSocket heartbeat ping interval in milliseconds.
    /// `None` or `Some(0)` disables server heartbeat pings.
    pub heartbeat_interval_ms: Option<u64>,
    /// Optional maximum time in milliseconds to wait for a WebSocket pong before terminating the peer.
    /// When `None` and `heartbeat_interval_ms` is active, defaults to `heartbeat_interval_ms`.
    pub heartbeat_timeout_ms: Option<u64>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".to_owned(),
            port: 0,
            max_port: None,
            public_url: None,
            body_limit: BodyLimit::default(),
            force_close_connections: ForceCloseConnections::Idle,
            return_503_on_closing: true,
            close_timeout_ms: Some(DEFAULT_CLOSE_TIMEOUT_MS),
            workers: None,
            compression: CompressionConfig::default(),
            request_id_header: Some(DEFAULT_REQUEST_ID_HEADER.to_owned()),
            max_payload: DEFAULT_WS_MAX_PAYLOAD,
            heartbeat_interval_ms: None,
            heartbeat_timeout_ms: None,
        }
    }
}

/// Options passed when accepting a WebSocket upgrade handshake.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WsAcceptOptions {
    /// Optional subprotocol to negotiate via `Sec-WebSocket-Protocol`.
    pub protocol: Option<String>,
    /// Optional extra HTTP response headers to include on the `101 Switching Protocols` response.
    /// CR/LF characters are stripped and hop-by-hop or reserved WebSocket handshake headers are blocked.
    pub headers: Vec<(String, String)>,
}

impl WsAcceptOptions {
    /// Creates empty [`WsAcceptOptions`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the `Sec-WebSocket-Protocol` subprotocol to negotiate.
    pub fn with_protocol(mut self, protocol: impl Into<String>) -> Self {
        self.protocol = Some(protocol.into());
        self
    }

    /// Appends a custom handshake response header (sanitized during upgrade).
    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    /// Serializes these WebSocket accept options to binary `postcard` format.
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        postcard::to_allocvec(self)
    }

    /// Deserializes [`WsAcceptOptions`] from binary `postcard` bytes.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        postcard::from_bytes(bytes)
    }
}

impl ServerConfig {
    /// Creates a new [`ServerConfig`] listening on `127.0.0.1:port` with default options.
    pub fn new(port: u16) -> Self {
        Self {
            port,
            ..Self::default()
        }
    }

    /// Serializes this config to binary `postcard` format.
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        postcard::to_allocvec(self)
    }

    /// Deserializes a [`ServerConfig`] from binary `postcard` bytes.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        postcard::from_bytes(bytes)
    }
}

/// Extensible structured metadata value for route options and error details.
///
/// Serializes cleanly with both binary `postcard` (internal IPC) and JSON (external HTTP payloads).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum RouteOptionValue {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    String(String),
    Array(Vec<RouteOptionValue>),
    Map(BTreeMap<String, RouteOptionValue>),
}

impl RouteOptionValue {
    /// Converts this value into a [`serde_json::Value`] for external HTTP JSON responses.
    pub fn to_json_value(&self) -> serde_json::Value {
        match self {
            Self::Null => serde_json::Value::Null,
            Self::Bool(b) => serde_json::Value::Bool(*b),
            Self::Int(i) => serde_json::Value::Number((*i).into()),
            Self::Float(f) => serde_json::Number::from_f64(*f)
                .map(serde_json::Value::Number)
                .unwrap_or(serde_json::Value::Null),
            Self::String(s) => serde_json::Value::String(s.clone()),
            Self::Array(items) => {
                serde_json::Value::Array(items.iter().map(Self::to_json_value).collect())
            }
            Self::Map(map) => {
                let mut obj = serde_json::Map::new();
                for (k, v) in map {
                    obj.insert(k.clone(), v.to_json_value());
                }
                serde_json::Value::Object(obj)
            }
        }
    }
}

impl From<&str> for RouteOptionValue {
    fn from(value: &str) -> Self {
        Self::String(value.to_owned())
    }
}

impl From<String> for RouteOptionValue {
    fn from(value: String) -> Self {
        Self::String(value)
    }
}

impl From<i64> for RouteOptionValue {
    fn from(value: i64) -> Self {
        Self::Int(value)
    }
}

impl From<bool> for RouteOptionValue {
    fn from(value: bool) -> Self {
        Self::Bool(value)
    }
}

/// Per-route options merged with matching `std:server` intercept overrides.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RouteOptions {
    /// Optional per-route body size limit overriding `ServerConfig::body_limit`.
    pub body_limit: Option<BodyLimit>,
    /// Optional per-route dynamic compression override.
    pub compression: Option<CompressionOptions>,
    /// Extensible route metadata exposed to `server/route-request` and `server/route-check` listeners.
    pub metadata: BTreeMap<String, RouteOptionValue>,
}

impl RouteOptions {
    /// Creates empty [`RouteOptions`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets a per-route body limit.
    pub fn with_body_limit(mut self, limit: BodyLimit) -> Self {
        self.body_limit = Some(limit);
        self
    }

    /// Sets a per-route compression override.
    pub fn with_compression(mut self, compression: CompressionOptions) -> Self {
        self.compression = Some(compression);
        self
    }

    /// Inserts a custom metadata key-value entry.
    pub fn with_meta(mut self, key: impl Into<String>, value: impl Into<RouteOptionValue>) -> Self {
        self.metadata.insert(key.into(), value.into());
        self
    }

    /// Merges `overrides` on top of `self` (keys in `overrides` replace keys in `self`,
    /// while keys absent from `overrides` are preserved).
    pub fn merge_overrides(&mut self, overrides: &RouteOptions) {
        if let Some(limit) = overrides.body_limit {
            self.body_limit = Some(limit);
        }
        if let Some(ref comp) = overrides.compression {
            match &mut self.compression {
                Some(existing) => existing.merge_overrides(comp),
                None => self.compression = Some(comp.clone()),
            }
        }
        for (k, v) in &overrides.metadata {
            self.metadata.insert(k.clone(), v.clone());
        }
    }

    /// Serializes these route options to binary `postcard` format.
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        postcard::to_allocvec(self)
    }

    /// Deserializes [`RouteOptions`] from binary `postcard` bytes.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        postcard::from_bytes(bytes)
    }
}

/// Interception metadata for `std:server`, scoped via `Context::intercept`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ServerIntercept {
    /// Path prefix prepended to routes registered in the intercepted context and appended to `public_url`.
    pub path: Option<String>,
    /// Per-route option overrides keyed by `"<METHOD> <path>"` (e.g. `"GET /items"`).
    pub routes: BTreeMap<String, RouteOptions>,
}

impl ServerIntercept {
    /// Creates an intercept setting a path prefix.
    pub fn with_path(path: impl Into<String>) -> Self {
        Self {
            path: Some(path.into()),
            routes: BTreeMap::new(),
        }
    }

    /// Adds a per-route option override for key `"<METHOD> <path>"`.
    pub fn with_route(mut self, key: impl Into<String>, options: RouteOptions) -> Self {
        self.routes.insert(key.into(), options);
        self
    }

    /// Serializes this intercept config to binary `postcard` format.
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        postcard::to_allocvec(self)
    }

    /// Deserializes a [`ServerIntercept`] from binary `postcard` bytes.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        postcard::from_bytes(bytes)
    }
}

/// Serializable portable route pattern descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RoutePatternDescriptor {
    /// Portable string route pattern compiled with `path-to-regexp` semantics.
    Pattern {
        prefix: String,
        pattern: String,
        full_pattern: String,
    },
}

impl RoutePatternDescriptor {
    /// Returns the prefix associated with this pattern.
    pub fn prefix(&self) -> &str {
        match self {
            Self::Pattern { prefix, .. } => prefix,
        }
    }

    /// Returns `"pattern"`.
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Pattern { .. } => "pattern",
        }
    }

    /// Serializes this pattern descriptor to binary `postcard` format.
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        postcard::to_allocvec(self)
    }

    /// Deserializes a [`RoutePatternDescriptor`] from binary `postcard` bytes.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        postcard::from_bytes(bytes)
    }
}

/// Kind of registered server route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RouteKind {
    /// HTTP route bound to a lowercase method (or `"all"`).
    Http { method: String },
    /// WebSocket route.
    Ws,
}

/// Serializable descriptor for a registered HTTP or WebSocket route.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RouteDescriptor {
    pub id: u64,
    pub kind: RouteKind,
    pub pattern: RoutePatternDescriptor,
    pub options: RouteOptions,
}

impl RouteDescriptor {
    /// Serializes this route descriptor to binary `postcard` format.
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        postcard::to_allocvec(self)
    }

    /// Deserializes a [`RouteDescriptor`] from binary `postcard` bytes.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        postcard::from_bytes(bytes)
    }
}

/// Serializable error envelope for internal IPC via `postcard`,
/// convertible to JSON strictly for external HTTP `application/json` responses.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ErrorEnvelope {
    pub status: u16,
    pub message: String,
    pub code: Option<String>,
    pub details: Option<RouteOptionValue>,
    pub headers: Vec<(String, String)>,
}

impl ErrorEnvelope {
    /// Serializes this error envelope to binary `postcard` format.
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        postcard::to_allocvec(self)
    }

    /// Deserializes an [`ErrorEnvelope`] from binary `postcard` bytes.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        postcard::from_bytes(bytes)
    }

    /// Converts this envelope to an external HTTP JSON payload (`{ status, message, [code], [details] }`).
    pub fn to_json_value(&self) -> serde_json::Value {
        let mut obj = serde_json::Map::new();
        obj.insert("status".to_owned(), serde_json::Value::from(self.status));
        obj.insert(
            "message".to_owned(),
            serde_json::Value::String(self.message.clone()),
        );
        if let Some(code) = &self.code {
            obj.insert("code".to_owned(), serde_json::Value::String(code.clone()));
        }
        if let Some(details) = &self.details {
            obj.insert("details".to_owned(), details.to_json_value());
        }
        serde_json::Value::Object(obj)
    }
}

/// `postcard`-encoded HTTP request envelope passed into WASM plugins.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmRequestEnvelope {
    pub method: String,
    pub url: String,
    pub path: String,
    pub query: Vec<(String, String)>,
    pub headers: Vec<(String, String)>,
    pub params: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

impl WasmRequestEnvelope {
    /// Serializes this request envelope to binary `postcard` bytes.
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        postcard::to_allocvec(self)
    }

    /// Deserializes a [`WasmRequestEnvelope`] from binary `postcard` bytes.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        postcard::from_bytes(bytes)
    }
}

/// `postcard`-encoded HTTP response envelope returned from WASM plugins.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmResponseEnvelope {
    pub status: u16,
    pub status_text: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl WasmResponseEnvelope {
    /// Creates a `200 OK` UTF-8 text response envelope.
    pub fn text(body: impl Into<String>) -> Self {
        Self {
            status: 200,
            status_text: String::new(),
            headers: vec![(
                "content-type".to_owned(),
                "text/plain;charset=UTF-8".to_owned(),
            )],
            body: body.into().into_bytes(),
        }
    }

    /// Creates a response envelope with the given status and raw body bytes.
    pub fn with_status(status: u16, body: Vec<u8>) -> Self {
        Self {
            status,
            status_text: String::new(),
            headers: Vec::new(),
            body,
        }
    }

    /// Serializes this response envelope to binary `postcard` bytes.
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        postcard::to_allocvec(self)
    }

    /// Deserializes a [`WasmResponseEnvelope`] from binary `postcard` bytes.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        postcard::from_bytes(bytes)
    }
}

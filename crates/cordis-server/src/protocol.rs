//! Portable, `wasm32-unknown-unknown`-compatible protocol, configuration,
//! route descriptor, and WASM plugin envelope types serialized with `postcard`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::forwarded::TrustProxy;

/// Default maximum incoming request body size in bytes (1 MiB).
pub const DEFAULT_BODY_LIMIT: usize = 1_048_576;

/// Default maximum time in milliseconds to wait for active HTTP connections to
/// drain before forcefully closing them.
pub const DEFAULT_CLOSE_TIMEOUT_MS: u64 = 10_000;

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
    /// Reverse-proxy trust policy controlling `X-Forwarded-*` and RFC 7239 `Forwarded` evaluation.
    /// Defaults to [`TrustProxy::None`] (equivalent to `false`).
    pub trust_proxy: TrustProxy,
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
            trust_proxy: TrustProxy::None,
        }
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

    /// Configures the reverse-proxy trust policy (`TrustProxy`).
    pub fn with_trust_proxy(mut self, trust_proxy: impl Into<TrustProxy>) -> Self {
        self.trust_proxy = trust_proxy.into();
        self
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

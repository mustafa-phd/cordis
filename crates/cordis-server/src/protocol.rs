//! Portable, `wasm32-unknown-unknown`-compatible protocol, configuration,
//! route descriptor, and WASM plugin envelope types serialized with `postcard`.

use std::borrow::Cow;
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

/// Default HTTP keep-alive idle timeout in milliseconds (15 seconds).
pub const DEFAULT_KEEP_ALIVE_MS: u64 = 15_000;

/// Default HTTP client request head timeout in milliseconds (10 seconds).
pub const DEFAULT_CLIENT_REQUEST_TIMEOUT_MS: u64 = 10_000;

/// Default HTTP request handler timeout in milliseconds (30 seconds; `0` disables).
pub const DEFAULT_REQUEST_TIMEOUT_MS: u64 = 30_000;

/// Default maximum concurrent connections per worker (`1024`).
pub const DEFAULT_MAX_CONNECTIONS: usize = 1024;

/// Default maximum total incoming HTTP request header bytes (`16 KiB`; `0` disables).
pub const DEFAULT_MAX_HEADER_BYTES: usize = 16_384;

/// Default `X-Content-Type-Options` security header value.
pub const DEFAULT_X_CONTENT_TYPE_OPTIONS: &str = "nosniff";

/// Default `X-Frame-Options` security header value.
pub const DEFAULT_X_FRAME_OPTIONS: &str = "DENY";

/// Default `Referrer-Policy` security header value.
pub const DEFAULT_REFERRER_POLICY: &str = "no-referrer";

/// Default HTTP path for the built-in liveness probe endpoint.
pub const DEFAULT_HEALTH_LIVENESS_PATH: &str = "/healthz";

/// Default HTTP path for the built-in readiness probe endpoint.
pub const DEFAULT_HEALTH_READINESS_PATH: &str = "/readyz";

/// Default per-indicator timeout in milliseconds for readiness checks (2 seconds).
pub const DEFAULT_HEALTH_INDICATOR_TIMEOUT_MS: u64 = 2_000;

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

    /// Resolves effective compression settings by applying an optional per-route override,
    /// borrowing `self` without allocation when `overrides` is `None`.
    pub fn resolve_cow(&self, overrides: Option<&CompressionOptions>) -> Cow<'_, Self> {
        let Some(ov) = overrides else {
            return Cow::Borrowed(self);
        };
        Cow::Owned(Self {
            enabled: ov.enabled.unwrap_or(self.enabled),
            threshold: ov.threshold.unwrap_or(self.threshold),
            encodings: ov
                .encodings
                .clone()
                .unwrap_or_else(|| self.encodings.clone()),
            mime_types: ov.mime_types.clone().or_else(|| self.mime_types.clone()),
        })
    }

    /// Resolves effective compression settings by applying an optional per-route override.
    pub fn resolve(&self, overrides: Option<&CompressionOptions>) -> Self {
        self.resolve_cow(overrides).into_owned()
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

/// Default HTTP browser security headers configuration, serializable via `postcard`.
///
/// Configured headers are applied during HTTP response finalization only when not already
/// present on the response, so route handlers and middlewares can always override them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SecurityHeadersConfig {
    /// Whether default security headers are applied to HTTP responses. Defaults to `true`.
    pub enabled: bool,
    /// Value for `x-content-type-options` (default `Some("nosniff")`). Set to `None` to omit.
    pub x_content_type_options: Option<String>,
    /// Value for `x-frame-options` (default `Some("DENY")`). Set to `None` to omit.
    pub x_frame_options: Option<String>,
    /// Value for `referrer-policy` (default `Some("no-referrer")`). Set to `None` to omit.
    pub referrer_policy: Option<String>,
    /// Optional additional custom default security headers `(name, value)`.
    pub custom: Vec<(String, String)>,
}

impl Default for SecurityHeadersConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            x_content_type_options: Some(DEFAULT_X_CONTENT_TYPE_OPTIONS.to_owned()),
            x_frame_options: Some(DEFAULT_X_FRAME_OPTIONS.to_owned()),
            referrer_policy: Some(DEFAULT_REFERRER_POLICY.to_owned()),
            custom: Vec::new(),
        }
    }
}

impl SecurityHeadersConfig {
    /// Returns a [`SecurityHeadersConfig`] with all default security headers disabled.
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            ..Self::default()
        }
    }

    /// Serializes this config to binary `postcard` format.
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        cordis_core::encode_postcard(self)
    }

    /// Deserializes a [`SecurityHeadersConfig`] from binary `postcard` bytes.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        cordis_core::decode_postcard(bytes)
    }
}

/// Configuration for built-in `/healthz` liveness and drain-aware `/readyz` readiness probes,
/// serializable via `postcard`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HealthProbeConfig {
    /// Whether built-in liveness and readiness probe routes are enabled. Defaults to `true`.
    pub enabled: bool,
    /// Exact HTTP path for the liveness probe. Defaults to `"/healthz"`.
    pub liveness_path: String,
    /// Exact HTTP path for the readiness probe. Defaults to `"/readyz"`.
    pub readiness_path: String,
    /// Maximum time in milliseconds to wait for each registered readiness indicator (`0` disables).
    /// Defaults to `2_000`.
    pub indicator_timeout_ms: u64,
}

impl Default for HealthProbeConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            liveness_path: DEFAULT_HEALTH_LIVENESS_PATH.to_owned(),
            readiness_path: DEFAULT_HEALTH_READINESS_PATH.to_owned(),
            indicator_timeout_ms: DEFAULT_HEALTH_INDICATOR_TIMEOUT_MS,
        }
    }
}

impl HealthProbeConfig {
    /// Returns a [`HealthProbeConfig`] with built-in probe endpoints disabled.
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            ..Self::default()
        }
    }

    /// Serializes this config to binary `postcard` format.
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        cordis_core::encode_postcard(self)
    }

    /// Deserializes a [`HealthProbeConfig`] from binary `postcard` bytes.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        cordis_core::decode_postcard(bytes)
    }
}

/// Overall health status returned by built-in `/healthz` and `/readyz` endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HealthStatus {
    /// Server and all evaluated indicators are healthy.
    Ok,
    /// Server is gracefully shutting down / draining active traffic.
    Draining,
    /// One or more readiness indicators failed or timed out.
    Error,
}

/// Individual readiness indicator result included in a [`HealthReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndicatorReport {
    /// Registered indicator name.
    pub name: String,
    /// Whether the indicator passed.
    pub healthy: bool,
    /// Optional status or failure reason (never include credentials or internal stack traces).
    pub message: Option<String>,
    /// Elapsed check execution duration in milliseconds.
    pub duration_ms: u64,
}

/// Structured health probe payload serializable to both binary `postcard` and JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthReport {
    /// Overall probe status (`"ok"`, `"draining"`, or `"error"`).
    pub status: HealthStatus,
    /// Evaluated readiness indicators (empty for `/healthz` or when draining).
    pub indicators: Vec<IndicatorReport>,
}

impl HealthReport {
    /// Serializes this report to binary `postcard` format.
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        cordis_core::encode_postcard(self)
    }

    /// Deserializes a [`HealthReport`] from binary `postcard` bytes.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        cordis_core::decode_postcard(bytes)
    }
}

/// Wire error payload format emitted by default server error handlers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ErrorFormat {
    /// Legacy Cordis JSON error envelope (`{ status, message, [code], [details] }` or `{ issues }`).
    #[default]
    Legacy,
    /// RFC 9457 Problem Details (`application/problem+json`).
    ProblemDetails,
}

/// RFC 9457 Problem Details payload, serializable with both binary `postcard` and JSON.
///
/// Use [`Self::to_json_bytes`] (or [`crate::HttpResponseData::problem_json`] /
/// [`crate::Response::problem_json`]) to emit external `application/problem+json`
/// responses with `None` optional fields omitted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProblemDetails {
    /// URI reference identifying the problem type (defaults to `"about:blank"`).
    #[serde(rename = "type")]
    pub problem_type: String,
    /// Short, human-readable summary of the problem type.
    pub title: String,
    /// HTTP status code generated by the origin server for this occurrence.
    pub status: u16,
    /// Human-readable explanation specific to this occurrence of the problem.
    pub detail: Option<String>,
    /// URI reference identifying the specific occurrence of the problem (e.g. request path).
    pub instance: Option<String>,
    /// Optional machine-readable error code extension member.
    pub code: Option<String>,
    /// Optional structured validation issues extension member.
    pub issues: Option<Vec<cordis_core::ValidationIssue>>,
}

#[derive(Serialize)]
struct ProblemDetailsJson<'a> {
    #[serde(rename = "type")]
    problem_type: &'a str,
    title: &'a str,
    status: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    instance: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    issues: Option<&'a [cordis_core::ValidationIssue]>,
}

impl ProblemDetails {
    /// Creates a new [`ProblemDetails`] with `type = "about:blank"`, `status`, and `title`.
    pub fn new(status: u16, title: impl Into<String>) -> Self {
        Self {
            problem_type: "about:blank".to_owned(),
            title: title.into(),
            status,
            detail: None,
            instance: None,
            code: None,
            issues: None,
        }
    }

    /// Overrides the RFC 9457 `type` URI reference.
    pub fn with_type(mut self, problem_type: impl Into<String>) -> Self {
        self.problem_type = problem_type.into();
        self
    }

    /// Sets the RFC 9457 `detail` explanation.
    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    /// Sets the RFC 9457 `instance` URI reference.
    pub fn with_instance(mut self, instance: impl Into<String>) -> Self {
        self.instance = Some(instance.into());
        self
    }

    /// Sets the optional machine-readable `code` extension field.
    pub fn with_code(mut self, code: impl Into<String>) -> Self {
        self.code = Some(code.into());
        self
    }

    /// Sets the optional `issues` validation extension field.
    pub fn with_issues(mut self, issues: Vec<cordis_core::ValidationIssue>) -> Self {
        self.issues = Some(issues);
        self
    }

    /// Serializes this problem payload directly to RFC 9457 JSON bytes via
    /// [`crate::http_util::to_json_vec`] (`sonic-rs` on native, `serde_json` on `wasm32`),
    /// omitting unset optional fields.
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, String> {
        let view = ProblemDetailsJson {
            problem_type: &self.problem_type,
            title: &self.title,
            status: self.status,
            detail: self.detail.as_deref(),
            instance: self.instance.as_deref(),
            code: self.code.as_deref(),
            issues: self.issues.as_deref(),
        };
        crate::http_util::to_json_vec(&view)
    }

    /// Serializes this problem payload to binary `postcard` format.
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        cordis_core::encode_postcard(self)
    }

    /// Deserializes a [`ProblemDetails`] from binary `postcard` bytes.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        cordis_core::decode_postcard(bytes)
    }
}

/// Inbound TLS configuration for [`crate::Server`], serializable via `postcard`.
///
/// Defaults to post-quantum hybrid key exchange (`X25519MLKEM768`) with classical fallback
/// (`X25519`, `secp256r1`, `secp384r1`) via `rustls` + `aws-lc-rs`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerTlsConfig {
    /// PEM-encoded leaf certificate followed by any intermediate CA certificates.
    pub cert_chain_pem: Option<Vec<u8>>,
    /// PEM-encoded private key (PKCS#8, PKCS#1 RSA, or SEC1 EC).
    pub private_key_pem: Option<Vec<u8>>,
    /// DER-encoded certificate chain (leaf first), used when `cert_chain_pem` is `None`.
    pub cert_chain_der: Vec<Vec<u8>>,
    /// DER-encoded private key (PKCS#8, PKCS#1, or SEC1), used when `private_key_pem` is `None`.
    pub private_key_der: Option<Vec<u8>>,
    /// Optional PEM-encoded CA certificates for verifying client certificates (mTLS).
    pub client_ca_pem: Vec<Vec<u8>>,
    /// Optional DER-encoded CA certificates for verifying client certificates (mTLS).
    pub client_ca_der: Vec<Vec<u8>>,
    /// Whether to require a valid client certificate when client CAs are configured.
    /// Defaults to `false` (optional client auth if `client_ca_*` is non-empty).
    pub require_client_cert: bool,
    /// ALPN protocol identifiers advertised by the server.
    /// Empty defaults to `["h2", "http/1.1"]`.
    pub alpn_protocols: Vec<Vec<u8>>,
    /// When `true`, restricts TLS handshakes to TLS 1.3 with post-quantum hybrid key exchange
    /// (`X25519MLKEM768`) only, rejecting classical-only clients. Defaults to `false`.
    pub require_pq_kex: bool,
}

impl ServerTlsConfig {
    /// Creates a [`ServerTlsConfig`] from PEM-encoded certificate chain and private key bytes.
    pub fn from_pem(
        cert_chain_pem: impl Into<Vec<u8>>,
        private_key_pem: impl Into<Vec<u8>>,
    ) -> Self {
        Self {
            cert_chain_pem: Some(cert_chain_pem.into()),
            private_key_pem: Some(private_key_pem.into()),
            ..Self::default()
        }
    }

    /// Creates a [`ServerTlsConfig`] from DER-encoded certificate chain and private key bytes.
    pub fn from_der(cert_chain_der: Vec<Vec<u8>>, private_key_der: impl Into<Vec<u8>>) -> Self {
        Self {
            cert_chain_der,
            private_key_der: Some(private_key_der.into()),
            ..Self::default()
        }
    }

    /// Appends a PEM-encoded client CA certificate for mTLS verification.
    pub fn with_client_ca_pem(mut self, pem: impl Into<Vec<u8>>) -> Self {
        self.client_ca_pem.push(pem.into());
        self
    }

    /// Appends a DER-encoded client CA certificate for mTLS verification.
    pub fn with_client_ca_der(mut self, der: impl Into<Vec<u8>>) -> Self {
        self.client_ca_der.push(der.into());
        self
    }

    /// Sets whether a client certificate is mandatory when client CAs are configured.
    pub fn with_require_client_cert(mut self, require: bool) -> Self {
        self.require_client_cert = require;
        self
    }

    /// Overrides advertised ALPN protocols (e.g. `[b"http/1.1".to_vec()]`).
    pub fn with_alpn_protocols(mut self, protocols: Vec<Vec<u8>>) -> Self {
        self.alpn_protocols = protocols;
        self
    }

    /// Enables or disables strict post-quantum key exchange (`X25519MLKEM768` + TLS 1.3 only).
    pub fn with_require_pq_kex(mut self, require: bool) -> Self {
        self.require_pq_kex = require;
        self
    }

    /// Serializes this TLS config to binary `postcard` format.
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        cordis_core::encode_postcard(self)
    }

    /// Deserializes a [`ServerTlsConfig`] from binary `postcard` bytes.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        cordis_core::decode_postcard(bytes)
    }
}

/// Configuration for [`crate::Server`], serializable via `postcard`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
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
    /// HTTP keep-alive idle timeout in milliseconds (`0` disables keep-alive). Defaults to `15_000`.
    pub keep_alive_ms: u64,
    /// HTTP client request head timeout in milliseconds (`0` disables). Defaults to `10_000`.
    pub client_request_timeout_ms: u64,
    /// HTTP route handler execution timeout in milliseconds (`0` disables). Defaults to `30_000`.
    pub request_timeout_ms: u64,
    /// Maximum concurrent connections per worker (`0` leaves `ntex` default). Defaults to `1024`.
    pub max_connections: usize,
    /// Maximum total incoming HTTP request header bytes (`0` disables). Defaults to `16_384`.
    pub max_header_bytes: usize,
    /// Default browser security headers applied during HTTP response finalization.
    pub security_headers: SecurityHeadersConfig,
    /// Built-in liveness (`/healthz`) and drain-aware readiness (`/readyz`) probe configuration.
    pub health: HealthProbeConfig,
    /// Wire error response format (`Legacy` default, or RFC 9457 `ProblemDetails`).
    pub error_format: ErrorFormat,
    /// Optional inbound TLS configuration (enables HTTPS and WSS with post-quantum hybrid key exchange).
    pub tls: Option<ServerTlsConfig>,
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
            keep_alive_ms: DEFAULT_KEEP_ALIVE_MS,
            client_request_timeout_ms: DEFAULT_CLIENT_REQUEST_TIMEOUT_MS,
            request_timeout_ms: DEFAULT_REQUEST_TIMEOUT_MS,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            max_header_bytes: DEFAULT_MAX_HEADER_BYTES,
            security_headers: SecurityHeadersConfig::default(),
            health: HealthProbeConfig::default(),
            error_format: ErrorFormat::Legacy,
            tls: None,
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
        cordis_core::encode_postcard(self)
    }

    /// Deserializes [`WsAcceptOptions`] from binary `postcard` bytes.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        cordis_core::decode_postcard(bytes)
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

    /// Configures the wire error response format (`Legacy` or RFC 9457 `ProblemDetails`).
    pub fn with_error_format(mut self, format: ErrorFormat) -> Self {
        self.error_format = format;
        self
    }

    /// Configures inbound TLS for HTTPS and WSS connections.
    pub fn with_tls(mut self, tls: ServerTlsConfig) -> Self {
        self.tls = Some(tls);
        self
    }

    /// Serializes this config to binary `postcard` format.
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        cordis_core::encode_postcard(self)
    }

    /// Deserializes a [`ServerConfig`] from binary `postcard` bytes.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        cordis_core::decode_postcard(bytes)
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

/// Zero-allocation untagged JSON serializer for [`RouteOptionValue`] without building a JSON DOM.
pub(crate) struct UntaggedRouteOptionValue<'a>(pub(crate) &'a RouteOptionValue);

impl Serialize for UntaggedRouteOptionValue<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            RouteOptionValue::Null => serializer.serialize_unit(),
            RouteOptionValue::Bool(b) => serializer.serialize_bool(*b),
            RouteOptionValue::Int(i) => serializer.serialize_i64(*i),
            RouteOptionValue::Float(f) => {
                if f.is_finite() {
                    serializer.serialize_f64(*f)
                } else {
                    serializer.serialize_unit()
                }
            }
            RouteOptionValue::String(s) => serializer.serialize_str(s),
            RouteOptionValue::Array(items) => {
                use serde::ser::SerializeSeq;
                let mut seq = serializer.serialize_seq(Some(items.len()))?;
                for item in items {
                    seq.serialize_element(&UntaggedRouteOptionValue(item))?;
                }
                seq.end()
            }
            RouteOptionValue::Map(map) => {
                use serde::ser::SerializeMap;
                let mut m = serializer.serialize_map(Some(map.len()))?;
                for (k, v) in map {
                    m.serialize_entry(k, &UntaggedRouteOptionValue(v))?;
                }
                m.end()
            }
        }
    }
}

#[derive(Serialize)]
struct HttpErrorJsonBody<'a> {
    status: u16,
    message: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    details: Option<UntaggedRouteOptionValue<'a>>,
}

/// Serializes HTTP error fields directly to JSON bytes without intermediate DOM allocations.
pub(crate) fn serialize_error_json(
    status: u16,
    message: &str,
    code: Option<&str>,
    details: Option<&RouteOptionValue>,
) -> Result<Vec<u8>, String> {
    let body = HttpErrorJsonBody {
        status,
        message,
        code,
        details: details.map(UntaggedRouteOptionValue),
    };
    crate::http_util::to_json_vec(&body)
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
    /// Optional declarative request/response schema and OpenAPI 3.1 metadata.
    #[serde(default)]
    pub schema: Option<crate::schema::RouteSchema>,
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

    /// Attaches a declarative [`crate::schema::RouteSchema`] for pre-handler validation
    /// and OpenAPI 3.1 generation.
    pub fn with_schema(mut self, schema: crate::schema::RouteSchema) -> Self {
        self.schema = Some(schema);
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
        if let Some(ref schema) = overrides.schema {
            self.schema = Some(schema.clone());
        }
    }

    /// Serializes these route options to binary `postcard` format.
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        cordis_core::encode_postcard(self)
    }

    /// Deserializes [`RouteOptions`] from binary `postcard` bytes.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        cordis_core::decode_postcard(bytes)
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
        cordis_core::encode_postcard(self)
    }

    /// Deserializes a [`ServerIntercept`] from binary `postcard` bytes.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        cordis_core::decode_postcard(bytes)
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
        cordis_core::encode_postcard(self)
    }

    /// Deserializes a [`RoutePatternDescriptor`] from binary `postcard` bytes.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        cordis_core::decode_postcard(bytes)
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
        cordis_core::encode_postcard(self)
    }

    /// Deserializes a [`RouteDescriptor`] from binary `postcard` bytes.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        cordis_core::decode_postcard(bytes)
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
        cordis_core::encode_postcard(self)
    }

    /// Deserializes an [`ErrorEnvelope`] from binary `postcard` bytes.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        cordis_core::decode_postcard(bytes)
    }

    /// Serializes this envelope directly to external HTTP JSON bytes without intermediate
    /// `serde_json::Value` DOM allocations.
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, String> {
        serialize_error_json(
            self.status,
            &self.message,
            self.code.as_deref(),
            self.details.as_ref(),
        )
    }
}

pub use cordis_core::http_envelope::{
    HttpRequestEnvelope, HttpResponseEnvelope, POSTCARD_CONTENT_TYPE,
};

/// Backwards-compatible alias for the canonical [`HttpRequestEnvelope`].
pub type WasmRequestEnvelope = HttpRequestEnvelope;

/// Backwards-compatible alias for the canonical [`HttpResponseEnvelope`].
pub type WasmResponseEnvelope = HttpResponseEnvelope;

#[cfg(test)]
mod compression_config_tests {
    use super::*;

    #[test]
    fn resolve_cow_borrows_self_without_cloning_when_no_override() {
        let cfg = CompressionConfig {
            enabled: true,
            threshold: 512,
            encodings: vec![CompressionEncoding::Gzip, CompressionEncoding::Br],
            mime_types: Some(vec![
                "application/json".to_owned(),
                "text/plain".to_owned(),
                "text/html".to_owned(),
                "+json".to_owned(),
                "image/svg+xml".to_owned(),
            ]),
        };

        let resolved = cfg.resolve_cow(None);
        assert!(
            matches!(resolved, Cow::Borrowed(_)),
            "expected Cow::Borrowed when overrides is None"
        );
        assert!(
            std::ptr::eq(resolved.as_ref(), &cfg),
            "expected borrowed reference to point directly to self"
        );
        assert_eq!(cfg.resolve(None), cfg);
    }

    #[test]
    fn resolve_cow_merges_overrides_into_owned_config() {
        let cfg = CompressionConfig {
            enabled: true,
            threshold: 1024,
            encodings: vec![CompressionEncoding::Br, CompressionEncoding::Gzip],
            mime_types: Some(vec!["application/json".to_owned()]),
        };
        let overrides = CompressionOptions {
            enabled: Some(false),
            threshold: Some(256),
            encodings: None,
            mime_types: Some(vec!["text/*".to_owned()]),
        };

        let resolved = cfg.resolve_cow(Some(&overrides));
        assert!(
            matches!(resolved, Cow::Owned(_)),
            "expected Cow::Owned when overrides is Some"
        );
        assert!(!resolved.enabled);
        assert_eq!(resolved.threshold, 256);
        assert_eq!(
            resolved.encodings,
            vec![CompressionEncoding::Br, CompressionEncoding::Gzip]
        );
        assert_eq!(resolved.mime_types, Some(vec!["text/*".to_owned()]));
        assert_eq!(cfg.resolve(Some(&overrides)), resolved.into_owned());
    }
}

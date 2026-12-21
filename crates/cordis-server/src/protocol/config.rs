use std::borrow::Cow;

use serde::{Deserialize, Serialize};

use super::error::ErrorFormat;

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

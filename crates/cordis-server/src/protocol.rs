//! Portable `wasm32`-compatible protocol, configuration, error, and route descriptor types.

use std::collections::BTreeMap;
use std::fmt;

use cordis_core::{CoreError, ValidationError};
use serde::{Deserialize, Serialize};

pub use cordis_package_sdk::services::server::{
    HttpRequestEnvelope, HttpResponseEnvelope, POSTCARD_CONTENT_TYPE,
};

macro_rules! cfg_disabled {
    ($($t:ty),*) => { $(impl $t { pub fn disabled() -> Self { Self { enabled: false, ..Self::default() } } })* };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CompressionEncoding {
    Br,
    Gzip,
    Deflate,
}
impl CompressionEncoding {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Br => "br",
            Self::Gzip => "gzip",
            Self::Deflate => "deflate",
        }
    }
    pub fn parse(t: &str) -> Option<Self> {
        match t.to_ascii_lowercase().as_str() {
            "br" => Some(Self::Br),
            "gzip" | "x-gzip" => Some(Self::Gzip),
            "deflate" => Some(Self::Deflate),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompressionConfig {
    pub enabled: bool,
    pub threshold: usize,
    pub encodings: Vec<CompressionEncoding>,
    pub mime_types: Option<Vec<String>>,
}
impl Default for CompressionConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            threshold: 1024,
            encodings: vec![
                CompressionEncoding::Br,
                CompressionEncoding::Gzip,
                CompressionEncoding::Deflate,
            ],
            mime_types: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BodyLimit {
    Bytes(usize),
    Unlimited,
}
impl Default for BodyLimit {
    fn default() -> Self {
        Self::Bytes(1_048_576)
    }
}
impl BodyLimit {
    pub const fn from_bytes(b: usize) -> Self {
        if b == 0 {
            Self::Unlimited
        } else {
            Self::Bytes(b)
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ForceCloseConnections {
    #[default]
    Idle,
    Force,
    Wait,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SecurityHeadersConfig {
    pub enabled: bool,
    pub x_content_type_options: Option<String>,
    pub x_frame_options: Option<String>,
    pub referrer_policy: Option<String>,
    pub custom: Vec<(String, String)>,
}
impl Default for SecurityHeadersConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            x_content_type_options: Some("nosniff".into()),
            x_frame_options: Some("DENY".into()),
            referrer_policy: Some("no-referrer".into()),
            custom: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HealthProbeConfig {
    pub enabled: bool,
    pub liveness_path: String,
    pub readiness_path: String,
    pub indicator_timeout_ms: u64,
}
impl Default for HealthProbeConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            liveness_path: "/healthz".into(),
            readiness_path: "/readyz".into(),
            indicator_timeout_ms: 2_000,
        }
    }
}

cfg_disabled!(CompressionConfig, SecurityHeadersConfig, HealthProbeConfig);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HealthStatus {
    Ok,
    Draining,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndicatorReport {
    pub name: String,
    pub healthy: bool,
    pub message: Option<String>,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthReport {
    pub status: HealthStatus,
    pub indicators: Vec<IndicatorReport>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerTlsConfig {
    pub cert_chain_pem: Option<Vec<u8>>,
    pub private_key_pem: Option<Vec<u8>>,
    pub cert_chain_der: Vec<Vec<u8>>,
    pub private_key_der: Option<Vec<u8>>,
    pub client_ca_pem: Vec<Vec<u8>>,
    pub client_ca_der: Vec<Vec<u8>>,
    pub require_client_cert: bool,
    pub alpn_protocols: Vec<Vec<u8>>,
    pub require_pq_kex: bool,
}
impl ServerTlsConfig {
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
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerConfig {
    pub host: String,
    pub port: u16,
    pub max_port: Option<u16>,
    pub public_url: Option<String>,
    pub body_limit: BodyLimit,
    pub force_close_connections: ForceCloseConnections,
    pub return_503_on_closing: bool,
    pub close_timeout_ms: Option<u64>,
    pub workers: Option<usize>,
    pub compression: CompressionConfig,
    pub request_id_header: Option<String>,
    pub max_payload: usize,
    pub heartbeat_interval_ms: Option<u64>,
    pub heartbeat_timeout_ms: Option<u64>,
    pub keep_alive_ms: u64,
    pub client_request_timeout_ms: u64,
    pub request_timeout_ms: u64,
    pub max_connections: usize,
    pub max_header_bytes: usize,
    pub security_headers: SecurityHeadersConfig,
    pub health: HealthProbeConfig,
    pub error_format: ErrorFormat,
    pub tls: Option<ServerTlsConfig>,
}
impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".into(),
            port: 0,
            max_port: None,
            public_url: None,
            body_limit: BodyLimit::default(),
            force_close_connections: ForceCloseConnections::Idle,
            return_503_on_closing: true,
            close_timeout_ms: Some(10_000),
            workers: None,
            compression: CompressionConfig::default(),
            request_id_header: Some("x-request-id".into()),
            max_payload: 1_048_576,
            heartbeat_interval_ms: None,
            heartbeat_timeout_ms: None,
            keep_alive_ms: 15_000,
            client_request_timeout_ms: 10_000,
            request_timeout_ms: 30_000,
            max_connections: 1024,
            max_header_bytes: 16_384,
            security_headers: SecurityHeadersConfig::default(),
            health: HealthProbeConfig::default(),
            error_format: ErrorFormat::Legacy,
            tls: None,
        }
    }
}
impl ServerConfig {
    pub fn new(port: u16) -> Self {
        Self {
            port,
            ..Self::default()
        }
    }
    pub fn with_tls(mut self, tls: ServerTlsConfig) -> Self {
        self.tls = Some(tls);
        self
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WsAcceptOptions {
    pub protocol: Option<String>,
    pub headers: Vec<(String, String)>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ErrorFormat {
    #[default]
    Legacy,
    ProblemDetails,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum RouteOptionValue {
    Bool(bool),
    Int(i64),
    String(String),
}
impl From<&str> for RouteOptionValue {
    fn from(s: &str) -> Self {
        Self::String(s.to_owned())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RouteOptions {
    pub body_limit: Option<BodyLimit>,
    pub metadata: BTreeMap<String, RouteOptionValue>,
    #[serde(default)]
    pub schema: Option<crate::route::RouteSchema>,
}
impl RouteOptions {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn with_body_limit(mut self, limit: BodyLimit) -> Self {
        self.body_limit = Some(limit);
        self
    }
    pub fn with_meta(mut self, key: impl Into<String>, value: impl Into<RouteOptionValue>) -> Self {
        self.metadata.insert(key.into(), value.into());
        self
    }
    pub fn merge_overrides(&mut self, overrides: &Self) {
        if overrides.body_limit.is_some() {
            self.body_limit = overrides.body_limit;
        }
        for (k, v) in &overrides.metadata {
            self.metadata.insert(k.clone(), v.clone());
        }
        if overrides.schema.is_some() {
            self.schema = overrides.schema.clone();
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ServerIntercept {
    pub path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RoutePatternDescriptor {
    Pattern {
        prefix: String,
        pattern: String,
        full_pattern: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RouteKind {
    Http { method: String },
    Ws,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RouteDescriptor {
    pub id: u64,
    pub kind: RouteKind,
    pub pattern: RoutePatternDescriptor,
    pub options: RouteOptions,
}

pub fn default_status_message(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        304 => "Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        413 => "Payload Too Large",
        415 => "Unsupported Media Type",
        416 => "Range Not Satisfiable",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "HTTP Error",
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
    pub fn new(status: u16, message: Option<impl Into<String>>) -> Self {
        Self {
            status,
            message: message
                .map(Into::into)
                .unwrap_or_else(|| default_status_message(status).to_owned()),
            code: None,
            headers: Vec::new(),
        }
    }
    pub fn with_code(mut self, code: impl Into<String>) -> Self {
        self.code = Some(code.into());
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
    Validation(ValidationError),
    Internal(String),
    Core(CoreError),
}
impl ServerError {
    pub fn internal(message: impl Into<String>) -> Self {
        Self::Internal(message.into())
    }
}
macro_rules! from_err {
    ($($t:ty => $v:ident),*) => { $(impl From<$t> for ServerError { fn from(e: $t) -> Self { Self::$v(e) } })* };
}
from_err!(HttpError => Http, ValidationError => Validation);
impl From<postcard::Error> for ServerError {
    fn from(e: postcard::Error) -> Self {
        Self::Internal(format!("postcard error: {e}"))
    }
}
impl From<CoreError> for ServerError {
    fn from(v: CoreError) -> Self {
        match v.into_kind() {
            cordis_core::CoreErrorKind::Validation(e) => Self::Validation(e),
            cordis_core::CoreErrorKind::Panic(m) => Self::Internal(m),
            o => Self::Core(o.into()),
        }
    }
}
impl From<std::convert::Infallible> for ServerError {
    fn from(v: std::convert::Infallible) -> Self {
        match v {}
    }
}
impl fmt::Display for ServerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Http(e) => e.fmt(f),
            Self::Validation(e) => e.fmt(f),
            Self::Internal(m) => f.write_str(m),
            Self::Core(e) => e.fmt(f),
        }
    }
}
impl std::error::Error for ServerError {}

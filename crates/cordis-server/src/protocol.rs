//! Portable, `wasm32-unknown-unknown`-compatible protocol, configuration,
//! route descriptor, and WASM plugin envelope types serialized with `postcard`.

use std::borrow::Cow;
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

pub use cordis_package_sdk::services::server::{
    HttpRequestEnvelope, HttpResponseEnvelope, POSTCARD_CONTENT_TYPE,
};

macro_rules! impl_postcard {
    ($($ty:ty),* $(,)?) => {
        $(
            impl $ty {
                pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
                    cordis_core::encode_postcard(self)
                }
                pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
                    cordis_core::decode_postcard(bytes)
                }
            }
        )*
    };
}

pub const DEFAULT_BODY_LIMIT: usize = 1_048_576;
pub const DEFAULT_CLOSE_TIMEOUT_MS: u64 = 10_000;
pub const DEFAULT_COMPRESSION_THRESHOLD: usize = 1024;
pub const DEFAULT_REQUEST_ID_HEADER: &str = "x-request-id";
pub const DEFAULT_WS_MAX_PAYLOAD: usize = 1_048_576;
pub const DEFAULT_KEEP_ALIVE_MS: u64 = 15_000;
pub const DEFAULT_CLIENT_REQUEST_TIMEOUT_MS: u64 = 10_000;
pub const DEFAULT_REQUEST_TIMEOUT_MS: u64 = 30_000;
pub const DEFAULT_MAX_CONNECTIONS: usize = 1024;
pub const DEFAULT_MAX_HEADER_BYTES: usize = 16_384;
pub const DEFAULT_X_CONTENT_TYPE_OPTIONS: &str = "nosniff";
pub const DEFAULT_X_FRAME_OPTIONS: &str = "DENY";
pub const DEFAULT_REFERRER_POLICY: &str = "no-referrer";
pub const DEFAULT_HEALTH_LIVENESS_PATH: &str = "/healthz";
pub const DEFAULT_HEALTH_READINESS_PATH: &str = "/readyz";
pub const DEFAULT_HEALTH_INDICATOR_TIMEOUT_MS: u64 = 2_000;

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
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            ..Self::default()
        }
    }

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

    pub fn resolve(&self, overrides: Option<&CompressionOptions>) -> Self {
        self.resolve_cow(overrides).into_owned()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompressionOptions {
    pub enabled: Option<bool>,
    pub threshold: Option<usize>,
    pub encodings: Option<Vec<CompressionEncoding>>,
    pub mime_types: Option<Vec<String>>,
}

impl CompressionOptions {
    pub fn disabled() -> Self {
        Self {
            enabled: Some(false),
            ..Self::default()
        }
    }
    pub fn enabled() -> Self {
        Self {
            enabled: Some(true),
            ..Self::default()
        }
    }
    pub fn merge_overrides(&mut self, other: &Self) {
        if let Some(v) = other.enabled {
            self.enabled = Some(v);
        }
        if let Some(v) = other.threshold {
            self.threshold = Some(v);
        }
        if let Some(ref v) = other.encodings {
            self.encodings = Some(v.clone());
        }
        if let Some(ref v) = other.mime_types {
            self.mime_types = Some(v.clone());
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BodyLimit {
    Bytes(usize),
    Unlimited,
}

impl BodyLimit {
    pub const fn from_bytes(bytes: usize) -> Self {
        if bytes == 0 {
            Self::Unlimited
        } else {
            Self::Bytes(bytes)
        }
    }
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
            x_content_type_options: Some(DEFAULT_X_CONTENT_TYPE_OPTIONS.to_owned()),
            x_frame_options: Some(DEFAULT_X_FRAME_OPTIONS.to_owned()),
            referrer_policy: Some(DEFAULT_REFERRER_POLICY.to_owned()),
            custom: Vec::new(),
        }
    }
}

impl SecurityHeadersConfig {
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            ..Self::default()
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
            liveness_path: DEFAULT_HEALTH_LIVENESS_PATH.to_owned(),
            readiness_path: DEFAULT_HEALTH_READINESS_PATH.to_owned(),
            indicator_timeout_ms: DEFAULT_HEALTH_INDICATOR_TIMEOUT_MS,
        }
    }
}

impl HealthProbeConfig {
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            ..Self::default()
        }
    }
}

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
    pub fn from_pem(cert: impl Into<Vec<u8>>, key: impl Into<Vec<u8>>) -> Self {
        Self {
            cert_chain_pem: Some(cert.into()),
            private_key_pem: Some(key.into()),
            ..Self::default()
        }
    }
    pub fn from_der(cert_chain_der: Vec<Vec<u8>>, key: impl Into<Vec<u8>>) -> Self {
        Self {
            cert_chain_der,
            private_key_der: Some(key.into()),
            ..Self::default()
        }
    }
    pub fn with_client_ca_pem(mut self, pem: impl Into<Vec<u8>>) -> Self {
        self.client_ca_pem.push(pem.into());
        self
    }
    pub fn with_client_ca_der(mut self, der: impl Into<Vec<u8>>) -> Self {
        self.client_ca_der.push(der.into());
        self
    }
    pub fn with_require_client_cert(mut self, require: bool) -> Self {
        self.require_client_cert = require;
        self
    }
    pub fn with_alpn_protocols(mut self, protocols: Vec<Vec<u8>>) -> Self {
        self.alpn_protocols = protocols;
        self
    }
    pub fn with_require_pq_kex(mut self, require: bool) -> Self {
        self.require_pq_kex = require;
        self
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

impl ServerConfig {
    pub fn new(port: u16) -> Self {
        Self {
            port,
            ..Self::default()
        }
    }
    pub fn with_error_format(mut self, format: ErrorFormat) -> Self {
        self.error_format = format;
        self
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

impl WsAcceptOptions {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn with_protocol(mut self, protocol: impl Into<String>) -> Self {
        self.protocol = Some(protocol.into());
        self
    }
    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ErrorFormat {
    #[default]
    Legacy,
    ProblemDetails,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProblemDetails {
    #[serde(rename = "type")]
    pub problem_type: String,
    pub title: String,
    pub status: u16,
    pub detail: Option<String>,
    pub instance: Option<String>,
    pub code: Option<String>,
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
    pub fn with_type(mut self, problem_type: impl Into<String>) -> Self {
        self.problem_type = problem_type.into();
        self
    }
    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }
    pub fn with_instance(mut self, instance: impl Into<String>) -> Self {
        self.instance = Some(instance.into());
        self
    }
    pub fn with_code(mut self, code: impl Into<String>) -> Self {
        self.code = Some(code.into());
        self
    }
    pub fn with_issues(mut self, issues: Vec<cordis_core::ValidationIssue>) -> Self {
        self.issues = Some(issues);
        self
    }
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, String> {
        crate::http_util::to_json_vec(&ProblemDetailsJson {
            problem_type: &self.problem_type,
            title: &self.title,
            status: self.status,
            detail: self.detail.as_deref(),
            instance: self.instance.as_deref(),
            code: self.code.as_deref(),
            issues: self.issues.as_deref(),
        })
    }
}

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

impl From<&str> for RouteOptionValue {
    fn from(v: &str) -> Self {
        Self::String(v.to_owned())
    }
}
impl From<String> for RouteOptionValue {
    fn from(v: String) -> Self {
        Self::String(v)
    }
}
impl From<i64> for RouteOptionValue {
    fn from(v: i64) -> Self {
        Self::Int(v)
    }
}
impl From<bool> for RouteOptionValue {
    fn from(v: bool) -> Self {
        Self::Bool(v)
    }
}

pub(crate) struct UntaggedRouteOptionValue<'a>(pub(crate) &'a RouteOptionValue);

impl Serialize for UntaggedRouteOptionValue<'_> {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            RouteOptionValue::Null => s.serialize_unit(),
            RouteOptionValue::Bool(b) => s.serialize_bool(*b),
            RouteOptionValue::Int(i) => s.serialize_i64(*i),
            RouteOptionValue::Float(f) if f.is_finite() => s.serialize_f64(*f),
            RouteOptionValue::Float(_) => s.serialize_unit(),
            RouteOptionValue::String(v) => s.serialize_str(v),
            RouteOptionValue::Array(items) => {
                use serde::ser::SerializeSeq;
                let mut seq = s.serialize_seq(Some(items.len()))?;
                for item in items {
                    seq.serialize_element(&UntaggedRouteOptionValue(item))?;
                }
                seq.end()
            }
            RouteOptionValue::Map(map) => {
                use serde::ser::SerializeMap;
                let mut m = s.serialize_map(Some(map.len()))?;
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

pub(crate) fn serialize_error_json(
    status: u16,
    message: &str,
    code: Option<&str>,
    details: Option<&RouteOptionValue>,
) -> Result<Vec<u8>, String> {
    crate::http_util::to_json_vec(&HttpErrorJsonBody {
        status,
        message,
        code,
        details: details.map(UntaggedRouteOptionValue),
    })
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ErrorEnvelope {
    pub status: u16,
    pub message: String,
    pub code: Option<String>,
    pub details: Option<RouteOptionValue>,
    pub headers: Vec<(String, String)>,
}

impl ErrorEnvelope {
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, String> {
        serialize_error_json(
            self.status,
            &self.message,
            self.code.as_deref(),
            self.details.as_ref(),
        )
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RouteOptions {
    pub body_limit: Option<BodyLimit>,
    pub compression: Option<CompressionOptions>,
    pub metadata: BTreeMap<String, RouteOptionValue>,
    #[serde(default)]
    pub schema: Option<crate::schema::RouteSchema>,
}

impl RouteOptions {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn with_body_limit(mut self, limit: BodyLimit) -> Self {
        self.body_limit = Some(limit);
        self
    }
    pub fn with_compression(mut self, compression: CompressionOptions) -> Self {
        self.compression = Some(compression);
        self
    }
    pub fn with_meta(mut self, key: impl Into<String>, value: impl Into<RouteOptionValue>) -> Self {
        self.metadata.insert(key.into(), value.into());
        self
    }
    pub fn with_schema(mut self, schema: crate::schema::RouteSchema) -> Self {
        self.schema = Some(schema);
        self
    }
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
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ServerIntercept {
    pub path: Option<String>,
    pub routes: BTreeMap<String, RouteOptions>,
}

impl ServerIntercept {
    pub fn with_path(path: impl Into<String>) -> Self {
        Self {
            path: Some(path.into()),
            routes: BTreeMap::new(),
        }
    }
    pub fn with_route(mut self, key: impl Into<String>, options: RouteOptions) -> Self {
        self.routes.insert(key.into(), options);
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RoutePatternDescriptor {
    Pattern {
        prefix: String,
        pattern: String,
        full_pattern: String,
    },
}

impl RoutePatternDescriptor {
    pub fn prefix(&self) -> &str {
        match self {
            Self::Pattern { prefix, .. } => prefix,
        }
    }
    pub const fn kind(&self) -> &'static str {
        "pattern"
    }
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

impl_postcard!(
    SecurityHeadersConfig,
    HealthProbeConfig,
    HealthReport,
    ServerTlsConfig,
    ServerConfig,
    WsAcceptOptions,
    ProblemDetails,
    ErrorEnvelope,
    RouteOptions,
    ServerIntercept,
    RoutePatternDescriptor,
    RouteDescriptor,
);

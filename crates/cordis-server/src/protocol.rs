//! Portable `wasm32`-compatible protocol, configuration, error, and route descriptor types.

pub use crate::error::{HttpError, ServerError, default_status_message};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const POSTCARD_CONTENT_TYPE: &str = "application/x-postcard";

impl_delegators! {
  fn encode_envelope[T: Serialize + ?Sized](value: &T, valid: Result<(), &'static str>) -> Result<Vec<u8>, ServerError> => { valid.map_err(ServerError::internal)?; cordis_integrity::codec::encode_postcard(value).map_err(|e| ServerError::internal(format!("postcard error: {e}"))) };
  fn decode_envelope[T: serde::de::DeserializeOwned](bytes: &[u8], validate: impl FnOnce(&T) -> Result<(), &'static str>) -> Result<T, ServerError> => { let value: T = cordis_integrity::codec::decode_postcard_bounded(bytes).map_err(|e| ServerError::internal(format!("postcard error: {e}")))?; validate(&value).map_err(ServerError::internal)?; Ok(value) };
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpRequestEnvelope {
  pub method: String,
  pub url: String,
  pub path: String,
  pub query: Vec<(String, String)>,
  pub headers: Vec<(String, String)>,
  pub params: BTreeMap<String, String>,
  pub body: Vec<u8>,
}
impl HttpRequestEnvelope {
  impl_delegators! {
    pub fn header(&self, name: &str) -> Option<&str> => self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str());
    pub fn query_param(&self, name: &str) -> Option<&str> => self.query.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str());
    pub fn param(&self, name: &str) -> Option<&str> => self.params.get(name).map(String::as_str);
    pub fn text(&self) -> Result<&str, std::str::Utf8Error> => std::str::from_utf8(&self.body);
    pub fn postcard[T: serde::de::DeserializeOwned](&self) -> Result<T, cordis_integrity::codec::PostcardDecodeError> => cordis_integrity::codec::decode_postcard_bounded(&self.body);
    #[inline]
    pub fn validate_headers(&self) -> Result<(), &'static str> => cordis_http::validate_http_headers(&self.headers);
    pub fn to_postcard(&self) -> Result<Vec<u8>, ServerError> => encode_envelope(self, self.validate_headers());
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, ServerError> => decode_envelope(bytes, Self::validate_headers);
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpResponseEnvelope {
  pub status: u16,
  pub status_text: String,
  pub headers: Vec<(String, String)>,
  pub body: Vec<u8>,
}
impl HttpResponseEnvelope {
  impl_delegators! {
    pub fn new(status: u16, body: Vec<u8>) -> Self => Self { status, status_text: String::new(), headers: vec![("content-type".into(), POSTCARD_CONTENT_TYPE.into())], body };
    pub fn ok(body: impl Into<Vec<u8>>) -> Self => Self::new(200, body.into());
    pub fn created(body: impl Into<Vec<u8>>) -> Self => Self::new(201, body.into());
    pub fn no_content() -> Self => Self { status: 204, status_text: String::new(), headers: Vec::new(), body: Vec::new() };
    pub fn bad_request(message: impl Into<String>) -> Self => Self::text(message).status(400);
    pub fn not_found(message: impl Into<String>) -> Self => Self::text(message).status(404);
    pub fn internal_error(message: impl Into<String>) -> Self => Self::text(message).status(500);
    pub fn status(mut self, status: u16) -> Self => { self.status = status; self };
    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self => { self.headers.push((name.into(), value.into())); self };
    pub fn ok_postcard[T: Serialize + ?Sized](value: &T) -> Result<Self, ServerError> => Ok(Self::new(200, cordis_integrity::codec::encode_postcard(value).map_err(|e| ServerError::internal(format!("postcard error: {e}")))?));
    pub fn text(body: impl Into<String>) -> Self => Self { status: 200, status_text: String::new(), headers: vec![("content-type".into(), "text/plain;charset=UTF-8".into())], body: body.into().into_bytes() };
    #[inline]
    pub fn validate_headers(&self) -> Result<(), &'static str> => { if !cordis_http::is_valid_http_header_value(&self.status_text) { return Err("invalid HTTP status text"); } cordis_http::validate_http_headers(&self.headers) };
    pub fn to_postcard(&self) -> Result<Vec<u8>, ServerError> => encode_envelope(self, self.validate_headers());
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, ServerError> => decode_envelope(bytes, Self::validate_headers);
  }
}

macro_rules! cfg_disabled {
  ($($t:ty),*) => { $(impl $t { pub fn disabled() -> Self { Self { enabled: false, ..Self::default() } } })* };
}

pub use cordis_http::CompressionEncoding;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompressionConfig {
  pub enabled: bool,
  pub threshold: usize,
  pub encodings: Vec<CompressionEncoding>,
  pub mime_types: Option<Vec<String>>,
}
impl Default for CompressionConfig {
  fn default() -> Self {
    use CompressionEncoding::*;
    Self { enabled: true, threshold: 1024, encodings: vec![Zstd, Br, Gzip, Deflate], mime_types: None }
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
    if b == 0 { Self::Unlimited } else { Self::Bytes(b) }
  }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ForceCloseConnections {
  #[default]
  Idle,
  Force,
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
    Self { enabled: true, x_content_type_options: Some("nosniff".into()), x_frame_options: Some("DENY".into()), referrer_policy: Some("no-referrer".into()), custom: Vec::new() }
  }
}
cfg_disabled!(CompressionConfig, SecurityHeadersConfig);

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
  pub fn from_pem(c: impl Into<Vec<u8>>, k: impl Into<Vec<u8>>) -> Self {
    Self { cert_chain_pem: Some(c.into()), private_key_pem: Some(k.into()), ..Self::default() }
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
  pub keep_alive_ms: u64,
  pub client_request_timeout_ms: u64,
  pub request_timeout_ms: u64,
  pub max_connections: usize,
  pub max_header_bytes: usize,
  pub security_headers: SecurityHeadersConfig,
  pub error_format: ErrorFormat,
  pub expose_internal_errors: bool,
  pub tls: Option<ServerTlsConfig>,
}
impl Default for ServerConfig {
  fn default() -> Self {
    Self {
      host: "127.0.0.1".into(),
      port: 0,
      max_port: None,
      public_url: None,
      body_limit: Default::default(),
      force_close_connections: Default::default(),
      return_503_on_closing: true,
      close_timeout_ms: Some(10_000),
      workers: None,
      compression: Default::default(),
      request_id_header: Some("x-request-id".into()),
      keep_alive_ms: 15_000,
      client_request_timeout_ms: 10_000,
      request_timeout_ms: 30_000,
      max_connections: 1024,
      max_header_bytes: 16_384,
      security_headers: Default::default(),
      error_format: Default::default(),
      expose_internal_errors: false,
      tls: None,
    }
  }
}
impl ServerConfig {
  impl_delegators! {
    pub fn new(port: u16) -> Self => Self { port, ..Self::default() };
    pub fn with_tls(mut self, tls: ServerTlsConfig) -> Self => { self.tls = Some(tls); self };
  }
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
impl_from!(&str => RouteOptionValue : |s| Self::String(s.to_owned()));

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RouteOptions {
  pub body_limit: Option<BodyLimit>,
  pub metadata: BTreeMap<String, RouteOptionValue>,
  #[serde(default)]
  pub timeout_ms: Option<u64>,
}
impl RouteOptions {
  impl_delegators! {
    pub fn new() -> Self => Self::default();
    pub fn with_body_limit(mut self, l: BodyLimit) -> Self => { self.body_limit = Some(l); self };
    pub fn with_timeout_ms(mut self, timeout_ms: u64) -> Self => { self.timeout_ms = Some(timeout_ms); self };
    pub fn with_meta(mut self, k: impl Into<String>, v: impl Into<RouteOptionValue>) -> Self => { self.metadata.insert(k.into(), v.into()); self };
    pub fn merge_overrides(&mut self, o: &Self) => { self.body_limit = o.body_limit.or(self.body_limit); self.timeout_ms = o.timeout_ms.or(self.timeout_ms); for (k, v) in &o.metadata { self.metadata.insert(k.clone(), v.clone()); } };
  }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ServerIntercept {
  pub path: Option<String>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RoutePatternDescriptor {
  Pattern { prefix: String, pattern: String, full_pattern: String },
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RouteKind {
  Http { method: String },
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RouteDescriptor {
  pub id: u64,
  pub kind: RouteKind,
  pub pattern: RoutePatternDescriptor,
  pub options: RouteOptions,
}

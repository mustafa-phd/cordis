//! `std:server` HTTP service for Cordis.

pub mod middleware;
mod runtime;

#[cfg(not(target_arch = "wasm32"))]
pub use runtime::server;
pub use runtime::{http, route};

pub mod protocol {
  //! Portable `wasm32`-compatible protocol, configuration, error, and route descriptor types.

  use cordis_core::CoreError;
  use serde::{Deserialize, Serialize};
  use std::{collections::BTreeMap, fmt};

  pub use cordis_package_wasm::wire::services::server::{HttpRequestEnvelope, HttpResponseEnvelope, POSTCARD_CONTENT_TYPE};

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
      use CompressionEncoding::*;
      Self { enabled: true, threshold: 1024, encodings: vec![Br, Gzip, Deflate], mime_types: None }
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
    pub fn new(port: u16) -> Self {
      Self { port, ..Self::default() }
    }
    pub fn with_tls(mut self, tls: ServerTlsConfig) -> Self {
      self.tls = Some(tls);
      self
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
    pub timeout_ms: Option<u64>,
  }
  impl RouteOptions {
    pub fn new() -> Self {
      Self::default()
    }
    pub fn with_body_limit(mut self, l: BodyLimit) -> Self {
      self.body_limit = Some(l);
      self
    }
    pub fn with_timeout_ms(mut self, timeout_ms: u64) -> Self {
      self.timeout_ms = Some(timeout_ms);
      self
    }
    pub fn with_meta(mut self, k: impl Into<String>, v: impl Into<RouteOptionValue>) -> Self {
      self.metadata.insert(k.into(), v.into());
      self
    }
    pub fn merge_overrides(&mut self, o: &Self) {
      self.body_limit = o.body_limit.or(self.body_limit);
      self.timeout_ms = o.timeout_ms.or(self.timeout_ms);
      self.metadata.extend(o.metadata.clone());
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

  pub fn default_status_message(status: u16) -> &'static str {
    #[cfg(not(target_arch = "wasm32"))]
    {
      ntex::http::StatusCode::from_u16(status).ok().and_then(|s| s.canonical_reason()).unwrap_or("HTTP Error")
    }
    #[cfg(target_arch = "wasm32")]
    {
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
  }

  #[derive(Debug, Clone, PartialEq)]
  pub struct HttpError {
    pub status: u16,
    pub message: String,
    pub code: Option<String>,
    pub headers: Vec<(String, String)>,
  }
  impl HttpError {
    pub fn new(status: u16, msg: Option<impl Into<String>>) -> Self {
      let message = msg.map(Into::into).unwrap_or_else(|| default_status_message(status).to_owned());
      Self { status, message, code: None, headers: Vec::new() }
    }
    pub fn with_code(mut self, code: impl Into<String>) -> Self {
      self.code = Some(code.into());
      self
    }
    pub fn with_header(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
      self.headers.push((k.into(), v.into()));
      self
    }
  }
  impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      f.write_str(&self.message)
    }
  }
  impl std::error::Error for HttpError {}

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct ValidationIssue {
    pub message: String,
    pub path: Vec<String>,
  }

  impl ValidationIssue {
    pub fn new(message: impl Into<String>) -> Self {
      Self { message: message.into(), path: Vec::new() }
    }

    pub fn with_path(message: impl Into<String>, path: Vec<String>) -> Self {
      Self { message: message.into(), path }
    }
  }

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct ValidationError {
    pub issues: Vec<ValidationIssue>,
    pub message: String,
  }

  impl ValidationError {
    pub fn new(issues: Vec<ValidationIssue>) -> Self {
      Self::with_prefix(issues, "invalid config")
    }

    pub fn with_prefix(issues: Vec<ValidationIssue>, prefix: &str) -> Self {
      let lines: Vec<String> = issues.iter().map(|i| if i.path.is_empty() { format!("  - {}", i.message) } else { format!("  - {} (at {})", i.message, i.path.join(".")) }).collect();
      Self { message: format!("{prefix}:\n{}", lines.join("\n")), issues }
    }
  }

  impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      f.write_str(&self.message)
    }
  }

  impl std::error::Error for ValidationError {}

  #[derive(Debug, Clone)]
  pub enum ServerError {
    Http(HttpError),
    Validation(ValidationError),
    Internal(String),
    Core(CoreError),
  }
  impl ServerError {
    pub fn internal(m: impl Into<String>) -> Self {
      Self::Internal(m.into())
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
}

pub mod events {
  use crate::{HttpResponseData, Request, Response, RouteDescriptor, ServerError};
  use cordis_core::{AsyncCascadeMode, EventKey, SyncMode};
  use std::sync::Arc;
  macro_rules! ev {
        ($e:ident, $n:literal, $m:ty, $o:ty, $p:ident { $($f:ident: $t:ty),* }) => {
            #[derive(Clone)] pub struct $p { $(pub $f: $t),* }
            pub struct $e;
            impl EventKey for $e { const NAME: &'static str = $n; type Mode = $m; type Payload = $p; type Output = $o; }
        };
    }
  ev!(ServerRequestEvent, "server/request", AsyncCascadeMode, Result<(), ServerError>, ServerRequestPayload { req: Request, res: Response });
  ev!(ServerRouteCheckEvent, "server/route-check", SyncMode, Option<bool>, ServerRouteCheckPayload { req: Request, route: Arc<RouteDescriptor> });
  ev!(ServerRouteRequestEvent, "server/route-request", AsyncCascadeMode, Result<Option<HttpResponseData>, ServerError>, ServerRouteRequestPayload { req: Request, res: Response, route: Arc<RouteDescriptor> });
  ev!(ServerErrorEvent, "server/error", AsyncCascadeMode, Result<(), ServerError>, ServerErrorPayload { error: ServerError, req: Request, res: Response });
}

pub mod wasm {
  use crate::{HttpRequestEnvelope, HttpResponseEnvelope, ServerError};
  use futures_util::future::BoxFuture;
  use std::sync::Arc;
  pub type WasmPluginHandler = Arc<dyn Fn(Vec<u8>) -> BoxFuture<'static, Result<Vec<u8>, ServerError>> + Send + Sync + 'static>;
  pub type WasmHttpHandler = Arc<dyn Fn(HttpRequestEnvelope) -> BoxFuture<'static, Result<HttpResponseEnvelope, ServerError>> + Send + Sync + 'static>;
}

#[cfg(all(not(target_arch = "wasm32"), feature = "tls"))]
pub mod tls {
  use crate::{ServerError, ServerTlsConfig};
  use ntex::tls::{
    TlsVersion,
    server::{ClientAuth, TlsServerConfig},
    x509::{Certificate, Identity},
  };
  use rustls::{NamedGroup, crypto::aws_lc_rs};
  use std::sync::Arc;
  pub fn build_ntex_tls_server_config(cfg: &ServerTlsConfig) -> Result<TlsServerConfig, ServerError> {
    let mut p = aws_lc_rs::default_provider();
    if cfg.require_pq_kex {
      p.kx_groups.retain(|g| g.name() == NamedGroup::X25519MLKEM768);
    } else {
      p.kx_groups.sort_by_key(|g| g.name() != NamedGroup::X25519MLKEM768);
    }
    let (prov, err) = (Arc::new(p), |e: &dyn std::fmt::Display| ServerError::internal(e.to_string()));
    let id = match (&cfg.cert_chain_pem, &cfg.private_key_pem) {
      (Some(c), Some(k)) => Identity::from_pem_with_provider(c, k, Arc::clone(&prov)).map_err(|e| err(&e))?,
      (None, None) if !cfg.cert_chain_der.is_empty() && cfg.private_key_der.is_some() => {
        let s: Vec<_> = cfg.cert_chain_der.iter().map(Vec::as_slice).collect();
        let k = cfg.private_key_der.as_deref().unwrap_or_default();
        Identity::from_der_with_provider(&s, k, Arc::clone(&prov)).map_err(|e| err(&e))?
      }
      _ => return Err(ServerError::internal("TLS requires PEM or DER cert/key")),
    };
    let alpn = if cfg.alpn_protocols.is_empty() { vec![b"h2".to_vec(), b"http/1.1".to_vec()] } else { cfg.alpn_protocols.clone() };
    let mut tc = TlsServerConfig::new(id).rustls_provider(prov).alpn(alpn);
    if cfg.require_pq_kex {
      tc = tc.min_version(TlsVersion::Tls13);
    }
    let mut cas = Vec::new();
    for pem in &cfg.client_ca_pem {
      cas.extend(Certificate::from_pem_multi(pem).map_err(|e| err(&e))?);
    }
    for der in &cfg.client_ca_der {
      cas.push(Certificate::from_der(der.clone()).map_err(|e| err(&e))?);
    }
    match (!cas.is_empty(), cfg.require_client_cert) {
      (true, true) => tc = tc.client_auth(ClientAuth::Required(cas)),
      (true, false) => tc = tc.client_auth(ClientAuth::Optional(cas)),
      (false, true) => return Err(ServerError::internal("client CA required")),
      (false, false) => {}
    }
    Ok(tc)
  }
}

pub use events::*;
#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
pub use http::compression;
pub use http::{accept, body, body::*, cookie, sse};
#[cfg(feature = "acl")]
pub use middleware::acl;
#[cfg(feature = "cors")]
pub use middleware::cors;
#[cfg(feature = "forwarded")]
pub use middleware::forwarded;
#[cfg(feature = "rate-limit")]
pub use middleware::rate_limit;
#[cfg(feature = "static-files")]
pub use middleware::static_files;
pub use protocol::*;
pub use route::{RouteParams, RoutePath};
#[cfg(not(target_arch = "wasm32"))]
pub use server::{FallbackHandle, HttpMiddleware, HttpRoute, RouteGroup, RouteHooks, RouteNext, Server, async_handler, async_middleware};
pub use wasm::{WasmHttpHandler, WasmPluginHandler};

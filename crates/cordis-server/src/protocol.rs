//! Portable `wasm32`-compatible protocol, configuration, error, and route descriptor types.

pub use crate::error::{HttpError, ServerError, default_status_message};
pub use cordis_http::{CompressionEncoding, TlsVersion};
pub use cordis_integrity::{HttpRequestEnvelope, HttpResponseEnvelope, POSTCARD_CONTENT_TYPE};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

macro_rules! cfg_disabled { ($($t:ty),*) => { $(impl $t { pub fn disabled() -> Self { Self { enabled: false, ..Self::default() } } })* }; }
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RequestDecompressionConfig {
  pub enabled: bool,
  pub encodings: Vec<CompressionEncoding>,
  pub max_decompression_ratio: usize,
  pub max_layers: usize,
}
impl Default for RequestDecompressionConfig {
  fn default() -> Self {
    use CompressionEncoding::*;
    Self { enabled: true, encodings: vec![Gzip, Deflate, Br, Zstd], max_decompression_ratio: 100, max_layers: 4 }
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
  #[inline]
  pub(crate) const fn as_option(self) -> Option<usize> {
    match self {
      Self::Bytes(n) => Some(n),
      Self::Unlimited => None,
    }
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
cfg_disabled!(CompressionConfig, RequestDecompressionConfig, SecurityHeadersConfig);
#[inline]
fn ct_eq_opt_bytes(a: Option<&[u8]>, b: Option<&[u8]>) -> bool {
  match (a, b) {
    (Some(a), Some(b)) => cordis_integrity::constant_time_eq_bytes(a, b),
    (None, None) => true,
    _ => false,
  }
}
/// Per-hostname SNI TLS certificate and private key configuration.
#[derive(Clone, Default, Eq, Serialize, Deserialize)]
pub struct SniCertConfig {
  /// Exact DNS hostname (e.g. `"api.example.com"`) or single-label wildcard (e.g. `"*.example.com"`).
  pub server_name: String,
  #[serde(default)]
  pub cert_chain_pem: Option<Vec<u8>>,
  #[serde(default)]
  pub private_key_pem: Option<Vec<u8>>,
  #[serde(default)]
  pub cert_chain_der: Vec<Vec<u8>>,
  #[serde(default)]
  pub private_key_der: Option<Vec<u8>>,
}
impl PartialEq for SniCertConfig {
  fn eq(&self, other: &Self) -> bool {
    let Self { server_name, cert_chain_pem, private_key_pem, cert_chain_der, private_key_der } = self;
    *server_name == other.server_name
      && *cert_chain_pem == other.cert_chain_pem
      && ct_eq_opt_bytes(private_key_pem.as_deref(), other.private_key_pem.as_deref())
      && *cert_chain_der == other.cert_chain_der
      && ct_eq_opt_bytes(private_key_der.as_deref(), other.private_key_der.as_deref())
  }
}
impl std::fmt::Debug for SniCertConfig {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("SniCertConfig")
      .field("server_name", &self.server_name)
      .field("cert_chain_pem", &self.cert_chain_pem.as_ref().map(Vec::len))
      .field("private_key_pem", &self.private_key_pem.as_ref().map(|_| "[REDACTED]"))
      .field("cert_chain_der", &self.cert_chain_der.len())
      .field("private_key_der", &self.private_key_der.as_ref().map(|_| "[REDACTED]"))
      .finish()
  }
}
impl_zeroize_on_drop!(SniCertConfig, |s| {
  if let Some(ref mut k) = s.private_key_pem {
    k.zeroize();
  }
  if let Some(ref mut k) = s.private_key_der {
    k.zeroize();
  }
});
impl SniCertConfig {
  pub fn from_pem(server_name: impl Into<String>, c: impl Into<Vec<u8>>, k: impl Into<Vec<u8>>) -> Self {
    Self { server_name: server_name.into(), cert_chain_pem: Some(c.into()), private_key_pem: Some(k.into()), cert_chain_der: Vec::new(), private_key_der: None }
  }
  pub fn from_der(server_name: impl Into<String>, c: Vec<Vec<u8>>, k: impl Into<Vec<u8>>) -> Self {
    Self { server_name: server_name.into(), cert_chain_pem: None, private_key_pem: None, cert_chain_der: c, private_key_der: Some(k.into()) }
  }
}

#[derive(Clone, Default, Eq, Serialize, Deserialize)]
pub struct ServerTlsConfig {
  #[serde(default)]
  pub cert_chain_pem: Option<Vec<u8>>,
  #[serde(default)]
  pub private_key_pem: Option<Vec<u8>>,
  #[serde(default)]
  pub cert_chain_der: Vec<Vec<u8>>,
  #[serde(default)]
  pub private_key_der: Option<Vec<u8>>,
  #[serde(default)]
  pub sni_certs: Vec<SniCertConfig>,
  #[serde(default)]
  pub client_ca_pem: Vec<Vec<u8>>,
  #[serde(default)]
  pub client_ca_der: Vec<Vec<u8>>,
  #[serde(default)]
  pub require_client_cert: bool,
  #[serde(default)]
  pub alpn_protocols: Vec<Vec<u8>>,
  #[serde(default)]
  pub require_pq_kex: bool,
  #[serde(default)]
  pub min_tls_version: Option<TlsVersion>,
  #[serde(default)]
  pub max_tls_version: Option<TlsVersion>,
}
impl PartialEq for ServerTlsConfig {
  fn eq(&self, other: &Self) -> bool {
    let Self {
      cert_chain_pem,
      private_key_pem,
      cert_chain_der,
      private_key_der,
      sni_certs,
      client_ca_pem,
      client_ca_der,
      require_client_cert,
      alpn_protocols,
      require_pq_kex,
      min_tls_version,
      max_tls_version,
    } = self;
    *cert_chain_pem == other.cert_chain_pem
      && ct_eq_opt_bytes(private_key_pem.as_deref(), other.private_key_pem.as_deref())
      && *cert_chain_der == other.cert_chain_der
      && ct_eq_opt_bytes(private_key_der.as_deref(), other.private_key_der.as_deref())
      && *sni_certs == other.sni_certs
      && *client_ca_pem == other.client_ca_pem
      && *client_ca_der == other.client_ca_der
      && *require_client_cert == other.require_client_cert
      && *alpn_protocols == other.alpn_protocols
      && *require_pq_kex == other.require_pq_kex
      && *min_tls_version == other.min_tls_version
      && *max_tls_version == other.max_tls_version
  }
}
impl std::fmt::Debug for ServerTlsConfig {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("ServerTlsConfig")
      .field("cert_chain_pem", &self.cert_chain_pem.as_ref().map(Vec::len))
      .field("private_key_pem", &self.private_key_pem.as_ref().map(|_| "[REDACTED]"))
      .field("cert_chain_der", &self.cert_chain_der.len())
      .field("private_key_der", &self.private_key_der.as_ref().map(|_| "[REDACTED]"))
      .field("sni_certs", &self.sni_certs)
      .field("client_ca_pem", &self.client_ca_pem.len())
      .field("client_ca_der", &self.client_ca_der.len())
      .field("require_client_cert", &self.require_client_cert)
      .field("alpn_protocols", &self.alpn_protocols)
      .field("require_pq_kex", &self.require_pq_kex)
      .field("min_tls_version", &self.min_tls_version)
      .field("max_tls_version", &self.max_tls_version)
      .finish()
  }
}
impl_zeroize_on_drop!(ServerTlsConfig, |s| {
  if let Some(ref mut k) = s.private_key_pem {
    k.zeroize();
  }
  if let Some(ref mut k) = s.private_key_der {
    k.zeroize();
  }
  for c in &mut s.sni_certs {
    c.zeroize();
  }
});
impl ServerTlsConfig {
  pub fn from_pem(c: impl Into<Vec<u8>>, k: impl Into<Vec<u8>>) -> Self {
    let mut cfg = Self::default();
    (cfg.cert_chain_pem, cfg.private_key_pem) = (Some(c.into()), Some(k.into()));
    cfg
  }
  pub fn from_der(c: Vec<Vec<u8>>, k: impl Into<Vec<u8>>) -> Self {
    let mut cfg = Self::default();
    (cfg.cert_chain_der, cfg.private_key_der) = (c, Some(k.into()));
    cfg
  }
  pub fn with_sni_cert(mut self, cert: SniCertConfig) -> Self {
    self.sni_certs.push(cert);
    self
  }
  pub fn validate_version_bounds(&self) -> Result<(), ServerError> {
    TlsVersion::validate_bounds(self.min_tls_version, self.max_tls_version, self.require_pq_kex).map_err(ServerError::internal)
  }
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrailingSlashPolicy {
  #[default]
  #[serde(alias = "Ignore")]
  Ignore,
  #[serde(alias = "Strict")]
  Strict,
  #[serde(alias = "Redirect")]
  Redirect,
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
  pub request_decompression: RequestDecompressionConfig,
  pub request_id_header: Option<String>,
  pub keep_alive_ms: u64,
  pub client_request_timeout_ms: u64,
  pub request_timeout_ms: u64,
  pub max_connections: usize,
  #[serde(default)]
  pub max_concurrent_requests: usize,
  pub max_header_bytes: usize,
  pub security_headers: SecurityHeadersConfig,
  pub error_format: ErrorFormat,
  pub expose_internal_errors: bool,
  #[serde(default)]
  pub trailing_slash: TrailingSlashPolicy,
  pub tls: Option<ServerTlsConfig>,
  #[serde(default)]
  pub unix_socket: Option<String>,
  #[serde(default)]
  pub unix_socket_mode: Option<u32>,
  #[cfg(feature = "forwarded")]
  #[serde(default)]
  pub trust_proxy: crate::middleware::forwarded::TrustProxyConfig,
  #[cfg(feature = "forwarded")]
  #[serde(default)]
  pub forwarded_headers: crate::middleware::forwarded::ForwardedHeaderPolicy,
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
      request_decompression: Default::default(),
      request_id_header: Some("x-request-id".into()),
      keep_alive_ms: 15_000,
      client_request_timeout_ms: 10_000,
      request_timeout_ms: 30_000,
      max_connections: 1024,
      max_concurrent_requests: 0,
      max_header_bytes: 16_384,
      security_headers: Default::default(),
      error_format: Default::default(),
      expose_internal_errors: false,
      trailing_slash: TrailingSlashPolicy::default(),
      tls: None,
      unix_socket: None,
      unix_socket_mode: None,
      #[cfg(feature = "forwarded")]
      trust_proxy: Default::default(),
      #[cfg(feature = "forwarded")]
      forwarded_headers: Default::default(),
    }
  }
}
impl ServerConfig {
  pub fn new(port: u16) -> Self {
    Self { port, ..Self::default() }
  }
  pub fn with_tls(mut self, tls: ServerTlsConfig) -> Self {
    (self.tls = Some(tls), self).1
  }
  #[cfg(feature = "forwarded")]
  pub fn with_trust_proxy(mut self, trust_proxy: crate::middleware::forwarded::TrustProxyConfig) -> Self {
    (self.trust_proxy = trust_proxy, self).1
  }
  #[cfg(feature = "forwarded")]
  pub fn with_forwarded_headers(mut self, policy: crate::middleware::forwarded::ForwardedHeaderPolicy) -> Self {
    (self.forwarded_headers = policy, self).1
  }
  pub fn with_trailing_slash(mut self, policy: TrailingSlashPolicy) -> Self {
    (self.trailing_slash = policy, self).1
  }
  pub fn with_unix_socket(mut self, path: impl Into<String>) -> Self {
    (self.unix_socket = Some(path.into()), self).1
  }
  pub fn with_unix_socket_mode(mut self, mode: u32) -> Self {
    (self.unix_socket_mode = Some(mode), self).1
  }
  pub fn with_max_concurrent_requests(mut self, max: usize) -> Self {
    (self.max_concurrent_requests = max, self).1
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
impl_from!(
  bool => RouteOptionValue : |b| Self::Bool(b);
  i64 => RouteOptionValue : |n| Self::Int(n);
  String => RouteOptionValue : |s| Self::String(s);
  &str => RouteOptionValue : |s| Self::String(s.to_owned());
);
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RouteOptions {
  pub body_limit: Option<BodyLimit>,
  pub metadata: BTreeMap<String, RouteOptionValue>,
  #[serde(default)]
  pub timeout_ms: Option<u64>,
  #[serde(default)]
  pub request_decompression: Option<bool>,
  #[serde(default)]
  pub name: Option<String>,
  #[cfg(feature = "acl")]
  #[serde(default)]
  pub allowed_hosts: Option<crate::middleware::acl::AllowedHosts>,
}
macro_rules! route_opt_setters { ($($fn:ident($arg:ident: $ty:ty) => $field:ident);* $(;)?) => { $(pub fn $fn(mut self, $arg: $ty) -> Self { self.$field = Some($arg); self })* }; }
impl RouteOptions {
  route_opt_setters!(with_body_limit(l: BodyLimit) => body_limit; with_timeout_ms(timeout_ms: u64) => timeout_ms; with_request_decompression(enabled: bool) => request_decompression);

  pub fn new() -> Self {
    Self::default()
  }
  #[cfg(feature = "acl")]
  pub fn with_allowed_hosts(mut self, allowed_hosts: crate::middleware::acl::AllowedHosts) -> Self {
    self.allowed_hosts = Some(allowed_hosts);
    self
  }
  pub fn name(mut self, name: impl Into<String>) -> Self {
    self.name = Some(name.into()).filter(|n| !n.is_empty()).or(self.name);
    self
  }
  pub fn with_meta(mut self, k: impl Into<String>, v: impl Into<RouteOptionValue>) -> Self {
    self.metadata.insert(k.into(), v.into());
    self
  }
  pub fn merge_overrides(&mut self, o: &Self) {
    (self.body_limit, self.timeout_ms, self.request_decompression) = (o.body_limit.or(self.body_limit), o.timeout_ms.or(self.timeout_ms), o.request_decompression.or(self.request_decompression));
    #[cfg(feature = "acl")]
    if let Some(ref allowed_hosts) = o.allowed_hosts {
      self.allowed_hosts = Some(allowed_hosts.clone());
    }
    self.metadata.extend(o.metadata.iter().map(|(k, v)| (k.clone(), v.clone())));
  }
}
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ServerIntercept {
  pub path: Option<String>,
  #[serde(default)]
  pub routes: BTreeMap<String, RouteOptions>,
}
impl ServerIntercept {
  pub fn with_path(mut self, path: impl Into<String>) -> Self {
    self.path = Some(path.into());
    self
  }
  pub fn with_route(mut self, key: impl Into<String>, options: RouteOptions) -> Self {
    self.routes.insert(key.into(), options);
    self
  }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RoutePatternDescriptor {
  Pattern { prefix: String, pattern: String, full_pattern: String },
}
impl RoutePatternDescriptor {
  #[inline]
  pub fn full_pattern(&self) -> &str {
    let Self::Pattern { full_pattern, .. } = self;
    full_pattern.as_str()
  }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RouteKind {
  Http { method: String },
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteDescriptor {
  pub id: u64,
  pub kind: RouteKind,
  pub pattern: RoutePatternDescriptor,
  pub options: RouteOptions,
  #[cfg(all(feature = "acl", not(target_arch = "wasm32")))]
  #[serde(skip)]
  compiled_allowed_hosts: std::sync::OnceLock<std::sync::Arc<cordis_http::HostPatternSet>>,
}
impl PartialEq for RouteDescriptor {
  fn eq(&self, other: &Self) -> bool {
    self.id == other.id && self.kind == other.kind && self.pattern == other.pattern && self.options == other.options
  }
}
impl RouteDescriptor {
  #[cfg(not(target_arch = "wasm32"))]
  pub(crate) fn new(id: u64, kind: RouteKind, pattern: RoutePatternDescriptor, options: RouteOptions) -> Self {
    Self {
      id,
      kind,
      pattern,
      options,
      #[cfg(feature = "acl")]
      compiled_allowed_hosts: std::sync::OnceLock::new(),
    }
  }

  pub fn name(&self) -> Option<&str> {
    self.options.name.as_deref()
  }

  #[cfg(all(feature = "acl", not(target_arch = "wasm32")))]
  #[inline]
  pub(crate) fn compiled_allowed_hosts(&self) -> Option<&cordis_http::HostPatternSet> {
    let allowed = self.options.allowed_hosts.as_ref()?;
    Some(self.compiled_allowed_hosts.get_or_init(|| std::sync::Arc::new(crate::middleware::acl::compile_allowed_hosts(allowed))))
  }
}

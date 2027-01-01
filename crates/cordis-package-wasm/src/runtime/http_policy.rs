use super::{capability::OutboundHostMatcher, rpc::WasmRpcCallerContext};
use crate::error::WasmHostError;
#[cfg(feature = "bridge-http")]
use crate::wire::services::http::{validate_http_headers_bounded, validate_outbound_http_method};
pub use cordis_http::{ClientIdentity, HttpTlsConfig};
use cordis_http::{HttpError, HttpResponse, RedirectAction, RedirectMode, RequestConfig, is_blocked_hostname_for_policy, is_blocked_ip_for_policy};
#[cfg(feature = "wasi-http")]
use std::time::Duration;
use std::{collections::HashSet, net::IpAddr, sync::Arc};
use url::Url;
#[derive(Debug, Clone)]
pub struct WasmHttpPolicy {
  pub block_private_ips: bool,
  pub allow_loopback: bool,
  pub max_redirects: usize,
  pub default_timeout_ms: u64,
  pub max_timeout_ms: u64,
}
impl Default for WasmHttpPolicy {
  fn default() -> Self {
    Self { block_private_ips: true, allow_loopback: false, max_redirects: 5, default_timeout_ms: 10_000, max_timeout_ms: 60_000 }
  }
}
impl WasmHttpPolicy {
  opt_builders! {
    with_allow_loopback(allow: bool) => allow_loopback = allow;
    with_block_private_ips(block: bool) => block_private_ips = block;
    with_default_timeout_ms(ms: u64) => default_timeout_ms = ms;
    with_max_timeout_ms(ms: u64) => max_timeout_ms = ms;
  }
}
/// Spin-style outbound client TLS rule matching target hosts (and optional plugin names)
/// with custom CA root certificates and/or mTLS client identity.
#[derive(Debug, Clone)]
pub struct WasmOutboundTlsConfig {
  pub hosts: OutboundHostMatcher,
  pub plugins: HashSet<String>,
  pub tls: HttpTlsConfig,
}
impl WasmOutboundTlsConfig {
  pub fn new<I: IntoIterator<Item = S>, S: AsRef<str>>(hosts: I) -> Result<Self, WasmHostError> {
    let pats: Vec<S> = hosts.into_iter().collect();
    let matcher = OutboundHostMatcher::compile(pats.iter().map(AsRef::as_ref))?;
    Ok(Self { hosts: matcher, plugins: HashSet::new(), tls: HttpTlsConfig::default() })
  }
  pub fn with_plugins<I: IntoIterator<Item = S>, S: Into<String>>(mut self, plugins: I) -> Self {
    self.plugins.extend(plugins.into_iter().map(Into::into));
    self
  }
  pub fn with_tls(mut self, tls: HttpTlsConfig) -> Self {
    self.tls = tls;
    self
  }
  pub fn with_ca_cert_pem(mut self, pem: impl Into<Vec<u8>>) -> Self {
    self.tls = self.tls.with_custom_ca_pem(pem);
    self
  }
  pub fn with_ca_cert_der(mut self, der: impl Into<Vec<u8>>) -> Self {
    self.tls = self.tls.with_custom_ca_der(der);
    self
  }
  pub fn with_use_webpki_roots(mut self, use_webpki: bool) -> Self {
    self.tls = self.tls.with_webpki_roots(use_webpki);
    self
  }
  pub fn with_use_native_roots(mut self, use_native: bool) -> Self {
    self.tls = self.tls.with_native_roots(use_native);
    self
  }
  pub fn with_client_identity(mut self, identity: ClientIdentity) -> Self {
    self.tls = self.tls.with_client_identity(identity);
    self
  }
  pub fn with_client_identity_pem(mut self, cert_chain_pem: impl Into<Vec<u8>>, private_key_pem: impl Into<Vec<u8>>) -> Self {
    self.tls = self.tls.with_client_identity_pem(cert_chain_pem, private_key_pem);
    self
  }
  pub fn with_client_identity_pem_bundle(mut self, bundle_pem: impl Into<Vec<u8>>) -> Self {
    self.tls = self.tls.with_client_identity_pem_bundle(bundle_pem);
    self
  }
  pub fn with_client_identity_der(mut self, cert_chain_der: Vec<Vec<u8>>, private_key_der: impl Into<Vec<u8>>) -> Self {
    self.tls = self.tls.with_client_identity_der(cert_chain_der, private_key_der);
    self
  }
  #[inline]
  pub fn matches(&self, plugin_name: Option<&str>, url: &Url) -> bool {
    (self.plugins.is_empty() || plugin_name.is_some_and(|p| self.plugins.contains(p))) && self.hosts.is_allowed(url)
  }
}
/// Outbound client TLS policy combining optional host/plugin-scoped rules and a fallback default TLS config.
#[derive(Debug, Clone, Default)]
pub struct WasmOutboundTlsPolicy {
  pub default_tls: Option<HttpTlsConfig>,
  pub rules: Vec<WasmOutboundTlsConfig>,
}
impl WasmOutboundTlsPolicy {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn with_default_tls(mut self, tls: HttpTlsConfig) -> Self {
    self.default_tls = Some(tls);
    self
  }
  pub fn with_rule(mut self, rule: WasmOutboundTlsConfig) -> Self {
    self.rules.push(rule);
    self
  }
  pub fn with_rules(mut self, rules: impl IntoIterator<Item = WasmOutboundTlsConfig>) -> Self {
    self.rules.extend(rules);
    self
  }
  #[inline]
  pub fn is_empty(&self) -> bool {
    self.default_tls.is_none() && self.rules.is_empty()
  }
  pub fn resolve_tls(&self, plugin_name: Option<&str>, url: &Url) -> Option<&HttpTlsConfig> {
    if url.scheme() != "https" {
      return None;
    }
    self.rules.iter().find(|r| r.matches(plugin_name, url)).map(|r| &r.tls).or(self.default_tls.as_ref())
  }
}
#[derive(Debug, Clone)]
pub(super) enum UrlPolicyError {
  InvalidScheme { kind: &'static str, scheme: String },
  UserinfoNotAllowed { kind: &'static str },
  MissingHost { kind: &'static str },
  HostDenied(String),
  BlockedAddress { kind: &'static str },
}
impl UrlPolicyError {
  pub(super) fn into_message(self) -> String {
    match self {
      Self::InvalidScheme { kind, scheme } => format!("unsupported {kind} scheme {scheme:?}"),
      Self::UserinfoNotAllowed { kind } => format!("{kind} URL userinfo is not allowed"),
      Self::MissingHost { kind } => format!("{kind} URL is missing a host"),
      Self::HostDenied(msg) => msg,
      Self::BlockedAddress { kind } => format!("{kind} target host denied by IP/loopback policy"),
    }
  }
}
fn is_blocked_host_for_policy(host: &str, allow_loopback: bool, block_private_ips: bool) -> bool {
  let trimmed = host.trim_start_matches('[').trim_end_matches(']').trim_end_matches('.');
  if trimmed.is_empty() {
    return true;
  }
  if let Ok(ip) = trimmed.parse::<IpAddr>() {
    return is_blocked_ip_for_policy(ip, allow_loopback, block_private_ips);
  }
  is_blocked_hostname_for_policy(trimmed, allow_loopback, block_private_ips)
}
fn check_target_url_policy(url: &Url, caller: &WasmRpcCallerContext, policy: &WasmHttpPolicy, kind: &'static str) -> Result<(), UrlPolicyError> {
  check_target_url_policy_with_local(url, caller, policy, kind, false)
}
pub(super) fn check_target_url_policy_with_local(url: &Url, caller: &WasmRpcCallerContext, policy: &WasmHttpPolicy, kind: &'static str, allow_local_service: bool) -> Result<(), UrlPolicyError> {
  if url.scheme() != "http" && url.scheme() != "https" {
    return Err(UrlPolicyError::InvalidScheme { kind, scheme: url.scheme().to_owned() });
  }
  if !url.username().is_empty() || url.password().is_some() {
    return Err(UrlPolicyError::UserinfoNotAllowed { kind });
  }
  caller.check_outbound_host(url).map_err(UrlPolicyError::HostDenied)?;
  let host = url.host_str().ok_or(UrlPolicyError::MissingHost { kind })?;
  if !allow_local_service && is_blocked_host_for_policy(host, policy.allow_loopback, policy.block_private_ips) {
    return Err(UrlPolicyError::BlockedAddress { kind });
  }
  Ok(())
}
#[derive(Debug, Clone, Copy)]
pub(super) struct OutboundHttpTimeouts {
  overall_ms: u64,
  connect_ms: Option<u64>,
  first_byte_ms: Option<u64>,
  between_bytes_ms: Option<u64>,
}
impl OutboundHttpTimeouts {
  #[cfg(feature = "bridge-http")]
  fn from_overall(overall_ms: u64) -> Self {
    Self { overall_ms, connect_ms: None, first_byte_ms: None, between_bytes_ms: None }
  }
  #[cfg(feature = "wasi-http")]
  pub(super) fn from_wasi_ns(default_base_ms: u64, host_cap_ms: u64, connect_ns: Option<u64>, first_byte_ns: Option<u64>, between_bytes_ns: Option<u64>) -> (Self, Duration) {
    let clamp_ns = |ns: Option<u64>| ns.map(|n| (n / 1_000_000).max(1).min(host_cap_ms));
    let default_ms = default_base_ms.clamp(1, host_cap_ms);
    let (c, fb, bb) = (clamp_ns(connect_ns), clamp_ns(first_byte_ns), clamp_ns(between_bytes_ns));
    let (overall, connect_ms) = match (c, fb) {
      (Some(c), Some(fb)) => (c.saturating_add(fb), Some(c)),
      (Some(c), None) => (c.saturating_add(default_ms), Some(c)),
      (None, Some(fb)) => (default_ms.saturating_add(fb), Some(default_ms)),
      (None, None) => (default_ms, None),
    };
    let timeouts = Self { overall_ms: overall.clamp(1, host_cap_ms), connect_ms, first_byte_ms: fb, between_bytes_ms: bb };
    (timeouts, Duration::from_millis(bb.unwrap_or(default_ms)))
  }
  #[cfg(feature = "wasi-http")]
  pub(super) fn overall(self) -> Duration {
    Duration::from_millis(self.overall_ms)
  }
}
#[cfg(feature = "bridge-http")]
pub(crate) fn resolve_timeout_ms(policy: &WasmHttpPolicy, caller: &WasmRpcCallerContext, requested: Option<u64>) -> u64 {
  let host_cap = policy.max_timeout_ms.min(caller.max_outbound_http_timeout_ms()).max(1);
  requested.unwrap_or(policy.default_timeout_ms.clamp(1, host_cap)).clamp(1, host_cap)
}
pub(super) fn build_outbound_request_config(
  method: String, target_url: &Url, policy: &WasmHttpPolicy, tls_policy: &WasmOutboundTlsPolicy, caller: &Arc<WasmRpcCallerContext>, timeouts: OutboundHttpTimeouts, max_body_bytes: Option<usize>,
) -> RequestConfig {
  let mut cfg = RequestConfig::new()
    .method(method)
    .redirect(if policy.max_redirects > 0 { RedirectMode::Follow } else { RedirectMode::Manual })
    .max_redirects(policy.max_redirects)
    .block_private_ips(policy.block_private_ips)
    .allow_loopback(policy.allow_loopback)
    .timeout(timeouts.overall_ms);
  let resolved_tls = tls_policy.resolve_tls(caller.plugin_name(), target_url).cloned();
  let initial_tls_digest = resolved_tls.as_ref().map(HttpTlsConfig::digest);
  if let Some(tls) = resolved_tls {
    cfg = cfg.tls(tls);
  }
  if let Some(max) = max_body_bytes {
    cfg = cfg.max_body_bytes(max.max(1));
  }
  if let Some(ms) = timeouts.connect_ms {
    cfg = cfg.connect_timeout(ms);
  }
  if let Some(ms) = timeouts.first_byte_ms {
    cfg = cfg.headers_timeout(ms);
  }
  if let Some(ms) = timeouts.between_bytes_ms {
    cfg = cfg.body_timeout(ms);
  }
  let (redirect_caller, redirect_policy, redirect_tls) = (Arc::clone(caller), policy.clone(), tls_policy.clone());
  cfg.on_redirect = Some(Arc::new(move |hop| {
    let (rc, rp, rt) = (Arc::clone(&redirect_caller), redirect_policy.clone(), redirect_tls.clone());
    Box::pin(async move {
      check_target_url_policy(&hop.to, &rc, &rp, "redirect").map_err(|err| HttpError::policy_denied(err.into_message()))?;
      if !rt.is_empty() && rt.resolve_tls(rc.plugin_name(), &hop.to).map(HttpTlsConfig::digest) != initial_tls_digest {
        return Err(HttpError::policy_denied("redirect crosses outbound TLS configuration boundary"));
      }
      Ok(RedirectAction::default())
    })
  }));
  cfg
}
#[cfg(feature = "bridge-http")]
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_validated_request_config(
  url: &str, method: String, mut headers: crate::wire::services::http::HttpHeaders, timeout_ms: u64, max_body_bytes: Option<usize>, policy: &WasmHttpPolicy, tls_policy: &WasmOutboundTlsPolicy,
  caller: &Arc<WasmRpcCallerContext>,
) -> Result<RequestConfig, String> {
  validate_outbound_http_method(&method)?;
  validate_http_headers_bounded(headers.iter().map(|(k, v)| (k, v.as_bytes())))?;
  let parsed = Url::parse(url).map_err(|e| format!("invalid URL {url:?}: {e}"))?;
  check_target_url_policy(&parsed, caller, policy, "HTTP").map_err(UrlPolicyError::into_message)?;
  if let Some(trace_ctx) = super::trace::current_trace_context() {
    trace_ctx.child().inject_into_http_headers(&mut headers);
  }
  let mut cfg = build_outbound_request_config(method, &parsed, policy, tls_policy, caller, OutboundHttpTimeouts::from_overall(timeout_ms), max_body_bytes);
  for (k, v) in headers {
    cfg.config.headers.push_append(k, v);
  }
  Ok(cfg)
}
pub(crate) fn check_response_content_length(resp: &HttpResponse, max_bytes: usize) -> Result<(), usize> {
  if resp.content_length().is_some_and(|len| len > max_bytes as u64) {
    resp.cancel();
    return Err(max_bytes);
  }
  Ok(())
}

use super::rpc::WasmRpcCallerContext;
#[cfg(feature = "bridge-http")]
use crate::wire::services::http::{validate_http_headers_bounded, validate_outbound_http_method};
use cordis_http::{HttpError, HttpResponse, RedirectAction, RedirectMode, RequestConfig, is_blocked_hostname_for_policy, is_blocked_ip_for_policy};
#[cfg(feature = "wasi-http")]
use std::time::Duration;
use std::{net::IpAddr, sync::Arc};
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
  pub(super) overall_ms: u64,
  pub(super) connect_ms: Option<u64>,
  pub(super) first_byte_ms: Option<u64>,
  pub(super) between_bytes_ms: Option<u64>,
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
  method: String, policy: &WasmHttpPolicy, caller: &Arc<WasmRpcCallerContext>, timeouts: OutboundHttpTimeouts, max_body_bytes: Option<usize>,
) -> RequestConfig {
  let redirect_method = method.clone();
  let mut cfg = RequestConfig::new()
    .method(method)
    .redirect(if policy.max_redirects > 0 { RedirectMode::Follow } else { RedirectMode::Manual })
    .block_private_ips(policy.block_private_ips)
    .allow_loopback(policy.allow_loopback)
    .timeout(timeouts.overall_ms);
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
  let (redirect_caller, redirect_policy) = (Arc::clone(caller), policy.clone());
  cfg.on_redirect = Some(Arc::new(move |hop| {
    let (rc, rp, rm) = (Arc::clone(&redirect_caller), redirect_policy.clone(), redirect_method.clone());
    Box::pin(async move {
      if hop.hop > rp.max_redirects {
        return Err(HttpError::redirect_error(rm, hop.to.as_str(), format!("redirect limit exceeded ({})", rp.max_redirects)));
      }
      check_target_url_policy(&hop.to, &rc, &rp, "redirect").map_err(|err| HttpError::policy_denied(err.into_message()))?;
      Ok(RedirectAction::default())
    })
  }));
  cfg
}
#[cfg(feature = "bridge-http")]
pub(crate) fn build_validated_request_config(
  url: &str, method: String, mut headers: crate::wire::services::http::HttpHeaders, timeout_ms: u64, max_body_bytes: Option<usize>, policy: &WasmHttpPolicy, caller: &Arc<WasmRpcCallerContext>,
) -> Result<RequestConfig, String> {
  validate_outbound_http_method(&method)?;
  validate_http_headers_bounded(headers.iter().map(|(k, v)| (k, v.as_bytes())))?;
  let parsed = Url::parse(url).map_err(|e| format!("invalid URL {url:?}: {e}"))?;
  check_target_url_policy(&parsed, caller, policy, "HTTP").map_err(UrlPolicyError::into_message)?;
  if let Some(trace_ctx) = super::trace::current_trace_context() {
    trace_ctx.child().inject_into_http_headers(&mut headers);
  }
  let mut cfg = build_outbound_request_config(method, policy, caller, OutboundHttpTimeouts::from_overall(timeout_ms), max_body_bytes);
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

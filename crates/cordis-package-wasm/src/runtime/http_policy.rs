use super::rpc::WasmRpcCallerContext;
use cordis_http::{HttpError, RedirectAction, RedirectMode, RequestConfig, is_blocked_hostname_for_policy, is_blocked_ip_for_policy};
use std::{net::IpAddr, sync::Arc};
use url::Url;
#[derive(Debug, Clone)]
#[cfg_attr(not(feature = "bridge-http"), allow(dead_code))]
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
#[cfg_attr(not(feature = "bridge-http"), allow(dead_code))]
impl WasmHttpPolicy {
  opt_builders! {
    with_allow_loopback(allow: bool) => allow_loopback = allow;
    with_block_private_ips(block: bool) => block_private_ips = block;
    with_default_timeout_ms(ms: u64) => default_timeout_ms = ms;
    with_max_timeout_ms(ms: u64) => max_timeout_ms = ms;
  }
}
#[derive(Debug, Clone)]
pub(crate) enum UrlPolicyError {
  InvalidScheme { kind: &'static str, scheme: String },
  UserinfoNotAllowed { kind: &'static str },
  MissingHost { kind: &'static str },
  HostDenied(String),
  BlockedAddress { kind: &'static str },
}
impl UrlPolicyError {
  pub(crate) fn into_message(self) -> String {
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
pub(crate) fn check_target_url_policy(url: &Url, caller: &WasmRpcCallerContext, policy: &WasmHttpPolicy, kind: &'static str) -> Result<(), UrlPolicyError> {
  check_target_url_policy_with_local(url, caller, policy, kind, false)
}
pub(crate) fn check_target_url_policy_with_local(url: &Url, caller: &WasmRpcCallerContext, policy: &WasmHttpPolicy, kind: &'static str, allow_local_service: bool) -> Result<(), UrlPolicyError> {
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
#[cfg(feature = "bridge-http")]
pub(crate) fn resolve_timeout_ms(policy: &WasmHttpPolicy, caller: &WasmRpcCallerContext, requested: Option<u64>) -> u64 {
  let host_cap = policy.max_timeout_ms.min(caller.max_outbound_http_timeout_ms()).max(1);
  requested.unwrap_or(policy.default_timeout_ms.clamp(1, host_cap)).clamp(1, host_cap)
}
pub(crate) fn build_outbound_request_config(method: String, policy: &WasmHttpPolicy, caller: &Arc<WasmRpcCallerContext>, timeout_ms: u64) -> RequestConfig {
  let redirect_method = method.clone();
  let mut cfg = RequestConfig::new()
    .method(method)
    .redirect(if policy.max_redirects > 0 { RedirectMode::Follow } else { RedirectMode::Manual })
    .block_private_ips(policy.block_private_ips)
    .allow_loopback(policy.allow_loopback)
    .timeout(timeout_ms);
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

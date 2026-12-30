use std::net::IpAddr;
use std::{borrow::Cow, fmt};

pub use cordis_integrity::ssrf::{
  IpClass, SsrfIpPolicy, classify_ip, classify_ipv4, classify_ipv6, is_blocked_ip, is_blocked_ip_for_policy, is_loopback_ip, is_private_ip, is_private_ipv4, is_private_ipv6, normalize_ip,
};

pub const SSRF_BLOCKED_PREFIX: &str = "SSRF blocked:";
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SsrfError {
  InvalidUrl,
  BlockedHostname { host: String },
  BlockedIp { host: String, ip: IpAddr },
  DnsResolutionFailed { host: String, reason: String },
}
impl fmt::Display for SsrfError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::InvalidUrl => write!(f, "{SSRF_BLOCKED_PREFIX} invalid URL"),
      Self::BlockedHostname { host } => write!(f, "{SSRF_BLOCKED_PREFIX} hostname '{host}'"),
      Self::BlockedIp { host, ip } => write!(f, "{SSRF_BLOCKED_PREFIX} host '{host}' resolved to {ip}"),
      Self::DnsResolutionFailed { host, reason } => write!(f, "DNS resolution failed for '{host}': {reason}"),
    }
  }
}
impl std::error::Error for SsrfError {}
impl SsrfError {
  pub fn sanitized_reason(&self) -> String {
    match self {
      Self::InvalidUrl => "invalid target URL".into(),
      Self::BlockedHostname { .. } => "target hostname is not allowed".into(),
      Self::BlockedIp { .. } => "target IP address is not allowed".into(),
      Self::DnsResolutionFailed { reason, .. } => format!("DNS resolution failed: {reason}"),
    }
  }
}
pub fn normalize_hostname(host: &str) -> String {
  normalize_hostname_cow(host).into_owned()
}
pub fn is_blocked_hostname(domain: &str) -> bool {
  is_blocked_hostname_for_policy(domain, false, true)
}
pub(super) fn is_blocked_hostname_norm(h: &str, allow_loopback: bool, block_private_ips: bool) -> bool {
  h.is_empty() || is_blocked_hostname_ascii_trimmed(h, allow_loopback, block_private_ips)
}
#[inline]
pub fn is_blocked_hostname_for_policy(domain: &str, allow_loopback: bool, block_private_ips: bool) -> bool {
  let bytes = domain.as_bytes();
  bail_if!(bytes.is_empty(), true);
  let (b0, last) = (bytes[0], bytes[bytes.len() - 1]);
  bail_if!(
    (0x21..0x7F).contains(&b0) && (0x21..0x7F).contains(&last) && !matches!(b0, b'[' | b']') && !matches!(last, b'[' | b']' | b'.'),
    is_blocked_hostname_ascii_trimmed(domain, allow_loopback, block_private_ips)
  );
  is_blocked_hostname_norm(&normalize_hostname_cow(domain), allow_loopback, block_private_ips)
}
#[inline]
fn is_blocked_hostname_ascii_trimmed(h: &str, allow_loopback: bool, block_private_ips: bool) -> bool {
  let (bytes, len) = (h.as_bytes(), h.len());
  let b0 = bytes[0];
  if b0.is_ascii_digit()
    && let Some(ip) = crate::addr::parse_ipv4(bytes)
  {
    return is_blocked_ip_for_policy(IpAddr::V4(ip), allow_loopback, block_private_ips);
  }
  if len <= 45
    && (b0 == b':' || b0.is_ascii_hexdigit())
    && (b0.is_ascii_digit() || bytes.get(1).is_some_and(|&b1| b1 == b':' || b1.is_ascii_hexdigit()))
    && memchr::memchr(b':', bytes).is_some()
    && let Some(ip) = crate::addr::parse_ipv6(h)
  {
    return is_blocked_ip_for_policy(IpAddr::V6(ip), allow_loopback, block_private_ips);
  }
  match bytes[len - 1] | 0x20 {
    b'l' if block_private_ips => (len > 6 && bytes[len - 6..].eq_ignore_ascii_case(b".local")) || (len > 9 && bytes[len - 9..].eq_ignore_ascii_case(b".internal")),
    b't' if !allow_loopback => (len == 9 && bytes.eq_ignore_ascii_case(b"localhost")) || (len > 10 && bytes[len - 10..].eq_ignore_ascii_case(b".localhost")),
    _ => false,
  }
}
#[inline]
pub(crate) fn normalize_hostname_cow(host: &str) -> Cow<'_, str> {
  let b = host.as_bytes();
  let needs_trim = b.first().is_some_and(|&c| !c.is_ascii() || c.is_ascii_whitespace() || c == b'[' || c == b']')
    || b.last().is_some_and(|&c| !c.is_ascii() || c.is_ascii_whitespace() || c == b'[' || c == b']' || c == b'.');
  let trimmed = if needs_trim { host.trim().trim_end_matches('.').trim().trim_matches(|c| c == '[' || c == ']').trim().trim_end_matches('.') } else { host };
  if trimmed.bytes().any(|c| c.is_ascii_uppercase()) { Cow::Owned(trimmed.to_ascii_lowercase()) } else { Cow::Borrowed(trimmed) }
}

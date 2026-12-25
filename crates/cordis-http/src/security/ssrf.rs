use std::borrow::Cow;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IpClass {
  Public,
  Loopback,
  Private,
  LinkLocal,
  Unspecified,
  Multicast,
  Broadcast,
  Discard,
  Documentation,
  CarrierGradeNat,
  Benchmarking,
  Reserved,
}
impl IpClass {
  pub const fn is_public(self) -> bool {
    matches!(self, Self::Public)
  }
  pub const fn reason(self) -> &'static str {
    match self {
      Self::Public => "public",
      Self::Loopback => "loopback",
      Self::Private => "private",
      Self::LinkLocal => "link-local",
      Self::Unspecified => "unspecified",
      Self::Multicast => "multicast",
      Self::Broadcast => "broadcast",
      Self::Discard => "discard",
      Self::Documentation => "documentation",
      Self::CarrierGradeNat => "cgnat",
      Self::Benchmarking => "benchmarking",
      Self::Reserved => "reserved",
    }
  }
}

const fn ipv4_pair(hi: u16, lo: u16) -> Ipv4Addr {
  Ipv4Addr::new((hi >> 8) as u8, hi as u8, (lo >> 8) as u8, lo as u8)
}

pub const fn normalize_ip(ip: IpAddr) -> IpAddr {
  match ip {
    IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
      Some(v4) => IpAddr::V4(v4),
      None => ip,
    },
    v4 => v4,
  }
}

pub const fn classify_ipv4(ip: Ipv4Addr) -> IpClass {
  match ip.octets() {
    [0, _, _, _] => IpClass::Unspecified,
    [10, _, _, _] | [172, 16..=31, _, _] | [192, 168, _, _] => IpClass::Private,
    [100, 64..=127, _, _] => IpClass::CarrierGradeNat,
    [127, _, _, _] => IpClass::Loopback,
    [169, 254, _, _] => IpClass::LinkLocal,
    [192, 0, 2, _] | [198, 51, 100, _] | [203, 0, 113, _] => IpClass::Documentation,
    [198, 18 | 19, _, _] => IpClass::Benchmarking,
    [224..=239, _, _, _] => IpClass::Multicast,
    [255, 255, 255, 255] => IpClass::Broadcast,
    [192, 0, 0, _] | [240..=255, _, _, _] => IpClass::Reserved,
    _ => IpClass::Public,
  }
}

pub const fn classify_ipv6(ip: Ipv6Addr) -> IpClass {
  if let Some(v4) = ip.to_ipv4_mapped() {
    return classify_ipv4(v4);
  }
  let s = ip.segments();
  match s {
    [0, 0, 0, 0, 0, 0, 0, 0] => IpClass::Unspecified,
    [0, 0, 0, 0, 0, 0, 0, 1] => IpClass::Loopback,
    [0, 0, 0, 0, 0, 0, hi, lo] => classify_ipv4(ipv4_pair(hi, lo)),
    [0x0100, 0, 0, 0, _, _, _, _] => IpClass::Discard,
    [0x2001, 0x0db8, _, _, _, _, _, _] => IpClass::Documentation,
    [0x0064, 0xff9b, 0, 0, 0, 0, hi, lo] | [0x2002, hi, lo, _, _, _, _, _] => match classify_ipv4(ipv4_pair(hi, lo)) {
      IpClass::Public => IpClass::Reserved,
      o => o,
    },
    [0x2001, 0, _, _, _, _, hi, lo] => match classify_ipv4(ipv4_pair(!hi, !lo)) {
      IpClass::Public => IpClass::Reserved,
      o => o,
    },
    [0, 0, 0, 0, 0xffff, 0, _, _] => IpClass::Reserved,
    [0x0064, 0xff9b, 1, _, _, _, _, _] => IpClass::Private,
    _ if (s[0] & 0xfe00) == 0xfc00 || (s[0] & 0xffc0) == 0xfec0 => IpClass::Private,
    _ if (s[0] & 0xffc0) == 0xfe80 => IpClass::LinkLocal,
    _ if (s[0] & 0xff00) == 0xff00 => IpClass::Multicast,
    _ => IpClass::Public,
  }
}

crate::fwd_methods! {
  pub const fn classify_ip(ip: IpAddr) -> IpClass { match ip { IpAddr::V4(v4) => classify_ipv4(v4), IpAddr::V6(v6) => classify_ipv6(v6) } }
  pub const fn is_private_ip(ip: IpAddr) -> bool { !classify_ip(ip).is_public() }
  pub const fn is_loopback_ip(ip: IpAddr) -> bool { normalize_ip(ip).is_loopback() }
  pub const fn is_blocked_ip_for_policy(ip: IpAddr, allow_loopback: bool, block_private_ips: bool) -> bool {
    if is_loopback_ip(ip) {
      return !allow_loopback;
    }
    match classify_ip(ip) {
      IpClass::Unspecified => true,
      IpClass::Loopback => !allow_loopback || block_private_ips,
      IpClass::Public => false,
      _ => block_private_ips,
    }
  }
  pub const fn is_blocked_ip(ip: IpAddr, allow_loopback: bool) -> bool { is_blocked_ip_for_policy(ip, allow_loopback, true) }
  pub const fn is_private_ipv4(ip: Ipv4Addr) -> bool { !classify_ipv4(ip).is_public() }
  pub const fn is_private_ipv6(ip: Ipv6Addr) -> bool { !classify_ipv6(ip).is_public() }
  #[inline]
  pub(crate) fn normalize_hostname_cow(host: &str) -> Cow<'_, str> {
    let b = host.as_bytes();
    let trimmed = if b.first().is_some_and(|&c| !c.is_ascii() || c.is_ascii_whitespace() || c == b'[' || c == b']')
      || b.last().is_some_and(|&c| !c.is_ascii() || c.is_ascii_whitespace() || c == b'[' || c == b']' || c == b'.')
    {
      host.trim().trim_end_matches('.').trim().trim_matches(|c| c == '[' || c == ']').trim().trim_end_matches('.')
    } else {
      host
    };
    if trimmed.bytes().any(|c| c.is_ascii_uppercase()) { Cow::Owned(trimmed.to_ascii_lowercase()) } else { Cow::Borrowed(trimmed) }
  }
  pub fn normalize_hostname(host: &str) -> String { normalize_hostname_cow(host).into_owned() }
  pub fn is_blocked_hostname_for_policy(domain: &str, allow_loopback: bool, block_private_ips: bool) -> bool { is_blocked_hostname_norm(&normalize_hostname_cow(domain), allow_loopback, block_private_ips) }
  pub fn is_blocked_hostname(domain: &str) -> bool { is_blocked_hostname_for_policy(domain, false, true) }
}

pub(super) fn is_blocked_hostname_norm(h: &str, allow_loopback: bool, block_private_ips: bool) -> bool {
  let bytes = h.as_bytes();
  if bytes.is_empty() {
    return true;
  }
  if (bytes[0].is_ascii_digit() || memchr::memchr(b':', bytes).is_some())
    && let Ok(ip) = h.parse::<IpAddr>()
  {
    return is_blocked_ip_for_policy(ip, allow_loopback, block_private_ips);
  }
  if block_private_ips && (h == "metadata.google.internal" || h.strip_suffix(".internal").is_some_and(|p| !p.is_empty()) || h.strip_suffix(".local").is_some_and(|p| !p.is_empty())) {
    return true;
  }
  !allow_loopback && (h == "localhost" || h.strip_suffix(".localhost").is_some_and(|p| !p.is_empty()))
}

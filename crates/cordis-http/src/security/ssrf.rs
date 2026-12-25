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

const IPV4_FIRST_OCTET: [u8; 256] = {
  let mut t = [0u8; 256];
  t[0] = 1; // Unspecified
  t[10] = 2; // Private
  t[127] = 3; // Loopback
  let mut i = 224usize;
  while i <= 239 {
    t[i] = 4; // Multicast
    i += 1;
  }
  while i <= 254 {
    t[i] = 5; // Reserved
    i += 1;
  }
  t[100] = 6; // CGNAT check
  t[169] = 7; // LinkLocal check
  t[172] = 8; // Private check
  t[192] = 9; // Private / Doc / Reserved check
  t[198] = 10; // Benchmarking / Doc check
  t[203] = 11; // Doc check
  t[255] = 12; // Broadcast / Reserved check
  t
};

pub const fn normalize_ip(ip: IpAddr) -> IpAddr {
  match ip {
    IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
      Some(v4) => IpAddr::V4(v4),
      None => ip,
    },
    v4 => v4,
  }
}

#[inline]
pub const fn classify_ipv4(ip: Ipv4Addr) -> IpClass {
  let o = ip.octets();
  match IPV4_FIRST_OCTET[o[0] as usize] {
    0 => IpClass::Public,
    1 => IpClass::Unspecified,
    2 => IpClass::Private,
    3 => IpClass::Loopback,
    4 => IpClass::Multicast,
    5 => IpClass::Reserved,
    6 => {
      if (o[1] & 0xC0) == 64 {
        IpClass::CarrierGradeNat
      } else {
        IpClass::Public
      }
    }
    7 => {
      if o[1] == 254 {
        IpClass::LinkLocal
      } else {
        IpClass::Public
      }
    }
    8 => {
      if (o[1] & 0xF0) == 16 {
        IpClass::Private
      } else {
        IpClass::Public
      }
    }
    9 => match o[1] {
      168 => IpClass::Private,
      0 => match o[2] {
        0 => IpClass::Reserved,
        2 => IpClass::Documentation,
        _ => IpClass::Public,
      },
      _ => IpClass::Public,
    },
    10 => {
      if (o[1] & 0xFE) == 18 {
        IpClass::Benchmarking
      } else if o[1] == 51 && o[2] == 100 {
        IpClass::Documentation
      } else {
        IpClass::Public
      }
    }
    11 => {
      if o[1] == 0 && o[2] == 113 {
        IpClass::Documentation
      } else {
        IpClass::Public
      }
    }
    _ => {
      if o[1] == 255 && o[2] == 255 && o[3] == 255 {
        IpClass::Broadcast
      } else {
        IpClass::Reserved
      }
    }
  }
}

#[inline]
const fn classify_embedded_ipv4(v4_bits: u32) -> IpClass {
  match classify_ipv4(Ipv4Addr::from_bits(v4_bits)) {
    IpClass::Public => IpClass::Reserved,
    other => other,
  }
}

#[inline]
pub const fn classify_ipv6(ip: Ipv6Addr) -> IpClass {
  let octets = ip.octets();
  let s0 = u16::from_be_bytes([octets[0], octets[1]]);
  if s0 >= 0x2003 && s0 < 0xfc00 {
    return IpClass::Public;
  }
  if s0 >= 0xfc00 {
    if (s0 & 0xff00) == 0xff00 {
      return IpClass::Multicast;
    }
    if (s0 & 0xffc0) == 0xfe80 {
      return IpClass::LinkLocal;
    }
    if (s0 & 0xfe00) == 0xfc00 || (s0 & 0xffc0) == 0xfec0 {
      return IpClass::Private;
    }
    return IpClass::Public;
  }
  let bits = ip.to_bits();
  match s0 {
    0 => {
      let hi64 = (bits >> 64) as u64;
      if hi64 != 0 {
        return IpClass::Public;
      }
      let lo64 = bits as u64;
      if lo64 == 0 {
        return IpClass::Unspecified;
      }
      if lo64 == 1 {
        return IpClass::Loopback;
      }
      let mid = (lo64 >> 32) as u32;
      if mid == 0xffff || mid == 0 {
        return classify_ipv4(Ipv4Addr::from_bits(lo64 as u32));
      }
      if mid == 0xffff_0000 {
        return IpClass::Reserved;
      }
      IpClass::Public
    }
    0x0100 => {
      if (bits >> 64) == 0x0100_0000_0000_0000 {
        IpClass::Discard
      } else {
        IpClass::Public
      }
    }
    0x0064 => {
      let s1 = ((bits >> 96) & 0xffff) as u16;
      if s1 == 0xff9b {
        let s2 = ((bits >> 80) & 0xffff) as u16;
        if s2 == 0 && ((bits >> 32) & 0xffff_ffff_ffff) == 0 {
          return classify_embedded_ipv4(bits as u32);
        }
        if s2 == 1 {
          return IpClass::Private;
        }
      }
      IpClass::Public
    }
    0x2001 => {
      let s1 = ((bits >> 96) & 0xffff) as u16;
      if s1 == 0x0db8 {
        IpClass::Documentation
      } else if s1 == 0 {
        classify_embedded_ipv4(!(bits as u32))
      } else {
        IpClass::Public
      }
    }
    0x2002 => classify_embedded_ipv4(((bits >> 80) & 0xffff_ffff) as u32),
    _ => IpClass::Public,
  }
}

crate::fwd_methods! {
  #[inline]
  pub const fn classify_ip(ip: IpAddr) -> IpClass { match ip { IpAddr::V4(v4) => classify_ipv4(v4), IpAddr::V6(v6) => classify_ipv6(v6) } }
  #[inline]
  pub const fn is_private_ip(ip: IpAddr) -> bool { !classify_ip(ip).is_public() }
  #[inline]
  pub const fn is_loopback_ip(ip: IpAddr) -> bool { normalize_ip(ip).is_loopback() }
  #[inline]
  pub const fn is_blocked_ip_for_policy(ip: IpAddr, allow_loopback: bool, block_private_ips: bool) -> bool {
    match ip {
      IpAddr::V4(v4) => match classify_ipv4(v4) {
        IpClass::Public => false,
        IpClass::Loopback => !allow_loopback,
        IpClass::Unspecified => true,
        _ => block_private_ips,
      },
      IpAddr::V6(v6) => {
        let octets = v6.octets();
        let s0 = u16::from_be_bytes([octets[0], octets[1]]);
        if s0 >= 0x2003 && s0 < 0xfc00 {
          return false;
        }
        if s0 >= 0xfc00 {
          return match classify_ipv6(v6) {
            IpClass::Public => false,
            _ => block_private_ips,
          };
        }
        let bits = v6.to_bits();
        if bits == 1 {
          return !allow_loopback;
        }
        if (bits >> 32) == 0xffff {
          return match classify_ipv4(Ipv4Addr::from_bits(bits as u32)) {
            IpClass::Public => false,
            IpClass::Loopback => !allow_loopback,
            IpClass::Unspecified => true,
            _ => block_private_ips,
          };
        }
        match classify_ipv6(v6) {
          IpClass::Public => false,
          IpClass::Unspecified => true,
          IpClass::Loopback => !allow_loopback || block_private_ips,
          _ => block_private_ips,
        }
      }
    }
  }
  #[inline]
  pub const fn is_blocked_ip(ip: IpAddr, allow_loopback: bool) -> bool { is_blocked_ip_for_policy(ip, allow_loopback, true) }
  #[inline]
  pub const fn is_private_ipv4(ip: Ipv4Addr) -> bool { !classify_ipv4(ip).is_public() }
  #[inline]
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
  #[inline]
  pub fn is_blocked_hostname_for_policy(domain: &str, allow_loopback: bool, block_private_ips: bool) -> bool { is_blocked_hostname_norm(&normalize_hostname_cow(domain), allow_loopback, block_private_ips) }
  #[inline]
  pub fn is_blocked_hostname(domain: &str) -> bool { is_blocked_hostname_for_policy(domain, false, true) }
}

#[inline]
pub(super) fn is_blocked_hostname_norm(h: &str, allow_loopback: bool, block_private_ips: bool) -> bool {
  let bytes = h.as_bytes();
  let len = bytes.len();
  if len == 0 {
    return true;
  }
  let b0 = bytes[0];
  if b0.is_ascii_digit() {
    if let Ok(ip) = h.parse::<Ipv4Addr>() {
      return is_blocked_ip_for_policy(IpAddr::V4(ip), allow_loopback, block_private_ips);
    }
    if len <= 45
      && memchr::memchr(b':', bytes).is_some()
      && let Ok(ip) = h.parse::<Ipv6Addr>()
    {
      return is_blocked_ip_for_policy(IpAddr::V6(ip), allow_loopback, block_private_ips);
    }
  } else if len <= 45
    && (b0 == b':' || b0.is_ascii_hexdigit())
    && bytes.get(1).is_some_and(|&b1| b1 == b':' || b1.is_ascii_hexdigit())
    && memchr::memchr(b':', bytes).is_some()
    && let Ok(ip) = h.parse::<Ipv6Addr>()
  {
    return is_blocked_ip_for_policy(IpAddr::V6(ip), allow_loopback, block_private_ips);
  }
  match bytes[len - 1] {
    b'l' if block_private_ips => (len > 6 && bytes.ends_with(b".local")) || (len > 9 && bytes.ends_with(b".internal")),
    b't' if !allow_loopback => bytes == b"localhost" || (len > 10 && bytes.ends_with(b".localhost")),
    _ => false,
  }
}

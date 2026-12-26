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
  let (mut t, mut i) = ([0u8; 256], 224usize);
  (t[0], t[10], t[127]) = (1, 2, 3);
  while i <= 254 {
    t[i] = if i <= 239 { 4 } else { 5 };
    i += 1;
  }
  (t[100], t[169], t[172], t[192], t[198], t[203], t[255]) = (6, 7, 8, 9, 10, 11, 12);
  t
};
#[inline]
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
    9 => match (o[1], o[2]) {
      (168, _) => IpClass::Private,
      (0, 0) => IpClass::Reserved,
      (0, 2) => IpClass::Documentation,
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
  bail_if!(s0 >= 0x2003 && s0 < 0xfc00, IpClass::Public);
  if s0 >= 0xfc00 {
    return if (s0 & 0xff00) == 0xff00 {
      IpClass::Multicast
    } else if (s0 & 0xffc0) == 0xfe80 {
      IpClass::LinkLocal
    } else if (s0 & 0xfe00) == 0xfc00 || (s0 & 0xffc0) == 0xfec0 {
      IpClass::Private
    } else {
      IpClass::Public
    };
  }
  let bits = ip.to_bits();
  match s0 {
    0 => {
      bail_if!((bits >> 64) != 0, IpClass::Public);
      let lo64 = bits as u64;
      bail_if!(lo64 == 0, IpClass::Unspecified);
      bail_if!(lo64 == 1, IpClass::Loopback);
      match (lo64 >> 32) as u32 {
        0xffff | 0 => classify_ipv4(Ipv4Addr::from_bits(lo64 as u32)),
        0xffff_0000 => IpClass::Reserved,
        _ => IpClass::Public,
      }
    }
    0x0100 => {
      if (bits >> 64) == 0x0100_0000_0000_0000 {
        IpClass::Discard
      } else {
        IpClass::Public
      }
    }
    0x0064 => {
      if ((bits >> 96) & 0xffff) == 0xff9b {
        let s2 = ((bits >> 80) & 0xffff) as u16;
        bail_if!(s2 == 0 && ((bits >> 32) & 0xffff_ffff_ffff) == 0, classify_embedded_ipv4(bits as u32));
        bail_if!(s2 == 1, IpClass::Private);
      }
      IpClass::Public
    }
    0x2001 => match ((bits >> 96) & 0xffff) as u16 {
      0x0db8 => IpClass::Documentation,
      0 => classify_embedded_ipv4(!(bits as u32)),
      _ => IpClass::Public,
    },
    0x2002 => classify_embedded_ipv4(((bits >> 80) & 0xffff_ffff) as u32),
    _ => IpClass::Public,
  }
}

#[inline]
const fn blocked_for_class(c: IpClass, allow_loopback: bool, block_private_ips: bool, embedded_loopback: bool) -> bool {
  match c {
    IpClass::Public => false,
    IpClass::Unspecified => true,
    IpClass::Loopback => !allow_loopback || (embedded_loopback && block_private_ips),
    _ => block_private_ips,
  }
}

#[inline]
pub const fn classify_ip(ip: IpAddr) -> IpClass {
  match ip {
    IpAddr::V4(v4) => classify_ipv4(v4),
    IpAddr::V6(v6) => classify_ipv6(v6),
  }
}

#[inline]
pub const fn is_private_ip(ip: IpAddr) -> bool {
  !classify_ip(ip).is_public()
}

#[inline]
pub const fn is_loopback_ip(ip: IpAddr) -> bool {
  normalize_ip(ip).is_loopback()
}

#[inline]
pub const fn is_blocked_ip(ip: IpAddr, allow_loopback: bool) -> bool {
  is_blocked_ip_for_policy(ip, allow_loopback, true)
}

#[inline]
pub const fn is_private_ipv4(ip: Ipv4Addr) -> bool {
  !classify_ipv4(ip).is_public()
}

#[inline]
pub const fn is_private_ipv6(ip: Ipv6Addr) -> bool {
  !classify_ipv6(ip).is_public()
}

pub fn normalize_hostname(host: &str) -> String {
  normalize_hostname_cow(host).into_owned()
}

#[inline]
pub fn is_blocked_hostname_for_policy(domain: &str, allow_loopback: bool, block_private_ips: bool) -> bool {
  let bytes = domain.as_bytes();
  bail_if!(bytes.is_empty(), true);
  let (b0, last) = (bytes[0], bytes[bytes.len() - 1]);
  if (0x21..0x7F).contains(&b0) && (0x21..0x7F).contains(&last) && !matches!(b0, b'[' | b']') && !matches!(last, b'[' | b']' | b'.') {
    return is_blocked_hostname_ascii_trimmed(domain, allow_loopback, block_private_ips);
  }
  is_blocked_hostname_norm(&normalize_hostname_cow(domain), allow_loopback, block_private_ips)
}

#[inline]
pub fn is_blocked_hostname(domain: &str) -> bool {
  is_blocked_hostname_for_policy(domain, false, true)
}

#[inline]
pub const fn is_blocked_ip_for_policy(ip: IpAddr, allow_loopback: bool, block_private_ips: bool) -> bool {
  match ip {
    IpAddr::V4(v4) => blocked_for_class(classify_ipv4(v4), allow_loopback, block_private_ips, false),
    IpAddr::V6(v6) => {
      let o = v6.octets();
      let s0 = u16::from_be_bytes([o[0], o[1]]);
      bail_if!(s0 >= 0x2003 && s0 < 0xfc00, false);
      if s0 >= 0xfc00 {
        return block_private_ips && ((s0 & 0xff00) == 0xff00 || (s0 & 0xffc0) == 0xfe80 || (s0 & 0xfe00) == 0xfc00 || (s0 & 0xffc0) == 0xfec0);
      }
      let bits = v6.to_bits();
      bail_if!(bits == 1, !allow_loopback);
      bail_if!((bits >> 32) == 0xffff, blocked_for_class(classify_ipv4(Ipv4Addr::from_bits(bits as u32)), allow_loopback, block_private_ips, false));
      blocked_for_class(classify_ipv6(v6), allow_loopback, block_private_ips, true)
    }
  }
}

#[inline]
fn parse_ipv4_fast(b: &[u8]) -> Option<Ipv4Addr> {
  bail_if!(b.len() < 7 || b.len() > 15, None);
  let (mut octs, mut idx, mut pos) = ([0u8; 4], 0usize, 0usize);
  while idx < 4 {
    let first = b.get(pos)?.wrapping_sub(b'0');
    bail_if!(first > 9, None);
    let mut val = u16::from(first);
    pos += 1;
    for _ in 0..2 {
      if pos >= b.len() || b[pos] == b'.' {
        break;
      }
      let d = b[pos].wrapping_sub(b'0');
      bail_if!(first == 0 || d > 9, None);
      val = val * 10 + u16::from(d);
      pos += 1;
    }
    bail_if!(val > 255, None);
    octs[idx] = val as u8;
    idx += 1;
    if idx < 4 {
      bail_if!(b.get(pos) != Some(&b'.'), None);
      pos += 1;
    }
  }
  (pos == b.len()).then_some(Ipv4Addr::from(octs))
}

#[inline]
fn is_blocked_hostname_ascii_trimmed(h: &str, allow_loopback: bool, block_private_ips: bool) -> bool {
  let (bytes, len) = (h.as_bytes(), h.len());
  let b0 = bytes[0];
  if b0.is_ascii_digit() {
    if let Some(ip) = parse_ipv4_fast(bytes) {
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
  match bytes[len - 1] | 0x20 {
    b'l' if block_private_ips => (len > 6 && bytes[len - 6..].eq_ignore_ascii_case(b".local")) || (len > 9 && bytes[len - 9..].eq_ignore_ascii_case(b".internal")),
    b't' if !allow_loopback => (len == 9 && bytes.eq_ignore_ascii_case(b"localhost")) || (len > 10 && bytes[len - 10..].eq_ignore_ascii_case(b".localhost")),
    _ => false,
  }
}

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

#[inline]
pub(super) fn is_blocked_hostname_norm(h: &str, allow_loopback: bool, block_private_ips: bool) -> bool {
  bail_if!(h.is_empty(), true);
  is_blocked_hostname_ascii_trimmed(h, allow_loopback, block_private_ips)
}

//! `#![no_std]`, O(1), `wasm32`-compatible IANA special-purpose IPv4/IPv6 classification
//! and SSRF IP policy evaluation.
//!
//! Single source of truth for IP address classification shared across HTTP and WASM
//! runtime policy enforcement.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Classification of an IPv4 or IPv6 address against IANA special-purpose registries.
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
  /// Returns `true` if the address is globally routable public space.
  #[inline]
  pub const fn is_public(self) -> bool {
    matches!(self, Self::Public)
  }

  /// Returns a static lowercase label describing the IP classification.
  #[inline]
  pub const fn reason(self) -> &'static str {
    const REASONS: [&str; 12] = ["public", "loopback", "private", "link-local", "unspecified", "multicast", "broadcast", "discard", "documentation", "cgnat", "benchmarking", "reserved"];
    REASONS[self as usize]
  }
}

/// Configurable SSRF IP blocking policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SsrfIpPolicy {
  pub allow_loopback: bool,
  pub block_private_ips: bool,
}

impl SsrfIpPolicy {
  /// Strict default policy: blocks loopback and all non-public/special-purpose IPs.
  pub const DEFAULT: Self = Self { allow_loopback: false, block_private_ips: true };
  /// Allows direct loopback (`127.0.0.0/8`, `::1`, `::ffff:127.0.0.0/104`) while blocking other private/special IPs.
  pub const ALLOW_LOOPBACK: Self = Self { allow_loopback: true, block_private_ips: true };
  /// Allows private and loopback IPs while still blocking unspecified (`0.0.0.0`, `::`).
  pub const ALLOW_ALL: Self = Self { allow_loopback: true, block_private_ips: false };

  #[inline]
  pub const fn new(allow_loopback: bool, block_private_ips: bool) -> Self {
    Self { allow_loopback, block_private_ips }
  }

  #[inline]
  pub const fn is_blocked(self, ip: IpAddr) -> bool {
    is_blocked_ip_for_policy(ip, self.allow_loopback, self.block_private_ips)
  }
}

impl Default for SsrfIpPolicy {
  #[inline]
  fn default() -> Self {
    Self::DEFAULT
  }
}

const IPV4_FIRST_OCTET: [u8; 256] = {
  let (mut t, mut i) = ([0u8; 256], 224usize);
  (t[0], t[10], t[127], t[100], t[169], t[172], t[192], t[198], t[203], t[255]) = (1, 2, 3, 6, 7, 8, 9, 10, 11, 12);
  while i <= 254 {
    t[i] = if i <= 239 { 4 } else { 5 };
    i += 1;
  }
  t
};

/// Unwraps IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to their canonical [`IpAddr::V4`].
#[inline]
pub const fn normalize_ip(ip: IpAddr) -> IpAddr {
  if let IpAddr::V6(v6) = ip
    && let Some(v4) = v6.to_ipv4_mapped()
  {
    IpAddr::V4(v4)
  } else {
    ip
  }
}

/// Classifies an IPv4 address in O(1) time against IANA special-purpose ranges.
#[inline]
pub const fn classify_ipv4(ip: Ipv4Addr) -> IpClass {
  let o = ip.octets();
  let tag = IPV4_FIRST_OCTET[o[0] as usize];
  if tag == 0 {
    return IpClass::Public;
  }
  match tag {
    1 => IpClass::Unspecified,
    2 => IpClass::Private,
    3 => IpClass::Loopback,
    4 => IpClass::Multicast,
    6 if (o[1] & 0xC0) == 64 => IpClass::CarrierGradeNat,
    7 if o[1] == 254 => IpClass::LinkLocal,
    8 if (o[1] & 0xF0) == 16 => IpClass::Private,
    9 => match (o[1], o[2]) {
      (168, _) => IpClass::Private,
      (0, 0) => IpClass::Reserved,
      (0, 2) => IpClass::Documentation,
      _ => IpClass::Public,
    },
    10 if (o[1] & 0xFE) == 18 => IpClass::Benchmarking,
    10 if o[1] == 51 && o[2] == 100 => IpClass::Documentation,
    11 if o[1] == 0 && o[2] == 113 => IpClass::Documentation,
    12 if o[1] == 255 && o[2] == 255 && o[3] == 255 => IpClass::Broadcast,
    5 | 12 => IpClass::Reserved,
    _ => IpClass::Public,
  }
}

#[inline]
const fn classify_embedded_ipv4(v4_bits: u32) -> IpClass {
  match classify_ipv4(Ipv4Addr::from_bits(v4_bits)) {
    IpClass::Public => IpClass::Reserved,
    other => other,
  }
}

/// Classifies an IPv6 address in O(1) time against IANA special-purpose ranges,
/// including `fe00::/9`, `3fff::/20`, `5f00::/16`, `2001:2::/48`, `2001:10::/28`,
/// `2001:20::/28`, `2001:30::/28`, NAT64, Teredo, 6to4, and IPv4-mapped/compatible prefixes.
#[inline]
pub const fn classify_ipv6(ip: Ipv6Addr) -> IpClass {
  let octets = ip.octets();
  let s0 = u16::from_be_bytes([octets[0], octets[1]]);
  if s0 >= 0x2003 && s0 < 0xfc00 && s0 != 0x3fff && s0 != 0x5f00 {
    return IpClass::Public;
  }
  if s0 >= 0xfc00 {
    return match s0 {
      s if (s & 0xff00) == 0xff00 => IpClass::Multicast,
      s if (s & 0xffc0) == 0xfe80 => IpClass::LinkLocal,
      s if (s & 0xfe00) == 0xfc00 || (s & 0xffc0) == 0xfec0 => IpClass::Private,
      _ => IpClass::Reserved,
    };
  }
  let bits = ip.to_bits();
  match s0 {
    0 => {
      if (bits >> 64) != 0 {
        return IpClass::Public;
      }
      let lo64 = bits as u64;
      if lo64 == 0 {
        return IpClass::Unspecified;
      }
      if lo64 == 1 {
        return IpClass::Loopback;
      }
      match (lo64 >> 32) as u32 {
        0xffff | 0 => classify_ipv4(Ipv4Addr::from_bits(lo64 as u32)),
        0xffff_0000 => IpClass::Reserved,
        _ => IpClass::Public,
      }
    }
    0x0100 if (bits >> 64) == 0x0100_0000_0000_0000 => IpClass::Discard,
    0x0064 if ((bits >> 96) & 0xffff) == 0xff9b => match ((bits >> 80) & 0xffff) as u16 {
      0 if ((bits >> 32) & 0xffff_ffff_ffff) == 0 => classify_embedded_ipv4(bits as u32),
      1 => IpClass::Private,
      _ => IpClass::Public,
    },
    0x2001 => match ((bits >> 96) & 0xffff) as u16 {
      0x0db8 => IpClass::Documentation,
      0 => classify_embedded_ipv4(!(bits as u32)),
      2 if ((bits >> 80) & 0xffff) == 0 => IpClass::Benchmarking,
      0x0010..=0x003f => IpClass::Reserved,
      _ => IpClass::Public,
    },
    0x2002 => classify_embedded_ipv4(((bits >> 80) & 0xffff_ffff) as u32),
    0x3fff if (octets[2] & 0xf0) == 0 => IpClass::Documentation,
    0x5f00 => IpClass::Reserved,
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

/// Classifies an [`IpAddr`] against IANA special-purpose registries.
#[inline]
pub const fn classify_ip(ip: IpAddr) -> IpClass {
  match ip {
    IpAddr::V4(v4) => classify_ipv4(v4),
    IpAddr::V6(v6) => classify_ipv6(v6),
  }
}

/// Returns `true` if `ip` is not globally routable public address space.
#[inline]
pub const fn is_private_ip(ip: IpAddr) -> bool {
  !classify_ip(ip).is_public()
}

/// Returns `true` if `ip` is not globally routable public IPv4 address space.
#[inline]
pub const fn is_private_ipv4(ip: Ipv4Addr) -> bool {
  !classify_ipv4(ip).is_public()
}

/// Returns `true` if `ip` is not globally routable public IPv6 address space.
#[inline]
pub const fn is_private_ipv6(ip: Ipv6Addr) -> bool {
  !classify_ipv6(ip).is_public()
}

/// Returns `true` if `ip` (after IPv4-mapped normalization) is a loopback address.
#[inline]
pub const fn is_loopback_ip(ip: IpAddr) -> bool {
  normalize_ip(ip).is_loopback()
}

/// Returns `true` if `domain` is `localhost` or a `.localhost` subdomain (ASCII case-insensitive).
#[inline]
pub fn is_loopback_domain(domain: &str) -> bool {
  domain.eq_ignore_ascii_case("localhost") || (domain.len() > 10 && domain.as_bytes()[domain.len() - 10..].eq_ignore_ascii_case(b".localhost"))
}

/// Returns `true` if `ip` is blocked under default private-IP blocking with configurable loopback allowance.
#[inline]
pub const fn is_blocked_ip(ip: IpAddr, allow_loopback: bool) -> bool {
  is_blocked_ip_for_policy(ip, allow_loopback, true)
}

/// Evaluates whether `ip` is blocked under the given `(allow_loopback, block_private_ips)` policy.
#[inline]
pub const fn is_blocked_ip_for_policy(ip: IpAddr, allow_loopback: bool, block_private_ips: bool) -> bool {
  match ip {
    IpAddr::V4(v4) => blocked_for_class(classify_ipv4(v4), allow_loopback, block_private_ips, false),
    IpAddr::V6(v6) => {
      let o = v6.octets();
      let s0 = u16::from_be_bytes([o[0], o[1]]);
      if s0 >= 0x2003 && s0 < 0xfc00 && s0 != 0x3fff && s0 != 0x5f00 {
        return false;
      }
      if s0 >= 0xfc00 {
        return block_private_ips;
      }
      let bits = v6.to_bits();
      if bits == 1 {
        return !allow_loopback;
      }
      if (bits >> 32) == 0xffff {
        return blocked_for_class(classify_ipv4(Ipv4Addr::from_bits(bits as u32)), allow_loopback, block_private_ips, false);
      }
      blocked_for_class(classify_ipv6(v6), allow_loopback, block_private_ips, true)
    }
  }
}

//! Fast, zero-regex IPv4/IPv6 parsing, IPv4-mapped IPv6 normalization, and CIDR matching.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

/// Error returned when parsing an IP address, CIDR range, or named subnet fails.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IpParseError {
    pub input: String,
    pub reason: &'static str,
}

impl fmt::Display for IpParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid IP/CIDR {:?}: {}", self.input, self.reason)
    }
}

impl std::error::Error for IpParseError {}

/// Normalize IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) into their IPv4 equivalent.
#[inline]
pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

/// Parse an IP address from a raw socket address, `X-Forwarded-For` token, or RFC 7239 `for=` value.
///
/// Accepts:
/// - Plain IPv4 (`192.0.2.1`) and IPv4 with port (`192.0.2.1:8080`)
/// - Plain IPv6 (`2001:db8::1`), bracketed IPv6 (`[2001:db8::1]`), and bracketed IPv6 with port (`[2001:db8::1]:4711`)
/// - IPv6 with zone ID (`fe80::1%eth0` -> `fe80::1`)
/// - IPv4-mapped IPv6 (`::ffff:127.0.0.1` -> `127.0.0.1`)
///
/// Rejects obfuscated identifiers (`_hidden`), `unknown`, empty strings, and malformed addresses.
#[inline]
pub fn parse_ip(raw: &str) -> Option<IpAddr> {
    let mut s = raw.trim();
    if s.is_empty() {
        return None;
    }

    // Strip surrounding quotes if present (e.g. raw RFC 7239 quoted token).
    if s.len() >= 2 && s.as_bytes()[0] == b'"' && s.as_bytes()[s.len() - 1] == b'"' {
        s = s[1..s.len() - 1].trim();
        if s.is_empty() {
            return None;
        }
    }

    // Bracketed IPv6: `[addr]` or `[addr]:port`
    if s.as_bytes()[0] == b'[' {
        let close = s.find(']')?;
        let inner = &s[1..close];
        let rest = &s[close + 1..];
        if !rest.is_empty() {
            let port_str = rest.strip_prefix(':')?;
            if !is_valid_port(port_str) {
                return None;
            }
        }
        let inner = strip_ipv6_zone(inner);
        let v6 = Ipv6Addr::from_str(inner).ok()?;
        return Some(normalize_ip(IpAddr::V6(v6)));
    }

    // Fast path: try direct IPv4 / IPv6 parse.
    if let Ok(ip) = IpAddr::from_str(s) {
        return Some(normalize_ip(ip));
    }

    // Check for IPv6 with zone ID (e.g. `fe80::1%eth0`).
    if let Some(pct) = s.find('%') {
        let addr_part = &s[..pct];
        let zone = &s[pct + 1..];
        if !zone.is_empty() && zone.bytes().all(|b| b.is_ascii_graphic() && b != b']') {
            if let Ok(v6) = Ipv6Addr::from_str(addr_part) {
                return Some(normalize_ip(IpAddr::V6(v6)));
            }
        }
        return None;
    }

    // Check for IPv4 with `:port` (single colon, valid decimal port).
    if let Some(colon) = s.rfind(':') {
        let host_part = &s[..colon];
        let port_part = &s[colon + 1..];
        if !host_part.contains(':') && is_valid_port(port_part) {
            if let Ok(v4) = Ipv4Addr::from_str(host_part) {
                return Some(IpAddr::V4(v4));
            }
        }
    }

    None
}

#[inline]
fn strip_ipv6_zone(s: &str) -> &str {
    match s.find('%') {
        Some(idx) => &s[..idx],
        None => s,
    }
}

#[inline]
pub(crate) fn is_valid_port(s: &str) -> bool {
    if s.is_empty() || s.len() > 5 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    s.parse::<u16>().is_ok()
}

/// Compiled CIDR range supporting O(1) bitwise membership checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cidr {
    V4 { network: u32, mask: u32 },
    V6 { network: u128, mask: u128 },
}

impl Cidr {
    /// Construct an IPv4 CIDR block.
    #[inline]
    pub const fn v4(addr: Ipv4Addr, prefix: u8) -> Self {
        let mask = if prefix == 0 {
            0
        } else {
            !0u32 << (32 - prefix)
        };
        let network = u32::from_be_bytes(addr.octets()) & mask;
        Self::V4 { network, mask }
    }

    /// Construct an IPv6 CIDR block.
    #[inline]
    pub const fn v6(addr: Ipv6Addr, prefix: u8) -> Self {
        let mask = if prefix == 0 {
            0
        } else {
            !0u128 << (128 - prefix)
        };
        let network = u128::from_be_bytes(addr.octets()) & mask;
        Self::V6 { network, mask }
    }

    /// Parse a single IP address or CIDR notation (`10.0.0.0/8`, `::1`, `fc00::/7`).
    pub fn parse(input: &str) -> Result<Self, IpParseError> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(IpParseError {
                input: input.to_string(),
                reason: "empty address",
            });
        }

        if let Some(slash) = trimmed.find('/') {
            let addr_str = trimmed[..slash].trim();
            let prefix_str = trimmed[slash + 1..].trim();
            if prefix_str.is_empty() || !prefix_str.bytes().all(|b| b.is_ascii_digit()) {
                return Err(IpParseError {
                    input: input.to_string(),
                    reason: "invalid CIDR prefix length",
                });
            }
            let prefix = prefix_str.parse::<u8>().map_err(|_| IpParseError {
                input: input.to_string(),
                reason: "CIDR prefix length out of range",
            })?;

            // Parse raw IP without normalizing first so we can map `::ffff:a.b.c.d/104` accurately.
            let raw_ip = IpAddr::from_str(addr_str).map_err(|_| IpParseError {
                input: input.to_string(),
                reason: "invalid IP address",
            })?;

            match raw_ip {
                IpAddr::V4(v4) => {
                    if prefix > 32 {
                        return Err(IpParseError {
                            input: input.to_string(),
                            reason: "IPv4 CIDR prefix must be <= 32",
                        });
                    }
                    Ok(Self::v4(v4, prefix))
                }
                IpAddr::V6(v6) => {
                    if prefix > 128 {
                        return Err(IpParseError {
                            input: input.to_string(),
                            reason: "IPv6 CIDR prefix must be <= 128",
                        });
                    }
                    if let Some(v4) = v6.to_ipv4_mapped() {
                        if prefix >= 96 {
                            return Ok(Self::v4(v4, prefix - 96));
                        }
                    }
                    Ok(Self::v6(v6, prefix))
                }
            }
        } else {
            let ip = parse_ip(trimmed).ok_or_else(|| IpParseError {
                input: input.to_string(),
                reason: "invalid IP address",
            })?;
            Ok(match ip {
                IpAddr::V4(v4) => Self::v4(v4, 32),
                IpAddr::V6(v6) => Self::v6(v6, 128),
            })
        }
    }

    /// Check whether a normalized IP address is contained within this CIDR range.
    #[inline]
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = normalize_ip(ip);
        match (self, ip) {
            (Self::V4 { network, mask }, IpAddr::V4(v4)) => (u32::from(v4) & *mask) == *network,
            (Self::V6 { network, mask }, IpAddr::V6(v6)) => (u128::from(v6) & *mask) == *network,
            _ => false,
        }
    }
}

/// Expand a named subnet preset (`loopback`, `linklocal`, `uniquelocal`) into compiled CIDRs.
pub fn expand_named_subnet(name: &str) -> Option<&'static [Cidr]> {
    const LOOPBACK: &[Cidr] = &[
        Cidr::v4(Ipv4Addr::new(127, 0, 0, 1), 8),
        Cidr::v6(Ipv6Addr::LOCALHOST, 128),
    ];
    const LINKLOCAL: &[Cidr] = &[
        Cidr::v4(Ipv4Addr::new(169, 254, 0, 0), 16),
        Cidr::v6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
    ];
    const UNIQUELOCAL: &[Cidr] = &[
        Cidr::v4(Ipv4Addr::new(10, 0, 0, 0), 8),
        Cidr::v4(Ipv4Addr::new(172, 16, 0, 0), 12),
        Cidr::v4(Ipv4Addr::new(192, 168, 0, 0), 16),
        Cidr::v6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7),
    ];

    if name.eq_ignore_ascii_case("loopback") {
        Some(LOOPBACK)
    } else if name.eq_ignore_ascii_case("linklocal") {
        Some(LINKLOCAL)
    } else if name.eq_ignore_ascii_case("uniquelocal") {
        Some(UNIQUELOCAL)
    } else {
        None
    }
}

//! Shared O(1) `const fn` SSRF IP/hostname blocklist and bounded O(1) TTL DNS cache
//! with single-flight miss coalescing.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Prefix used for sanitized fail-closed SSRF errors across direct and proxied transports.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) const SSRF_BLOCKED_PREFIX: &str = "SSRF blocked:";

/// Reason an SSRF check rejected a target host or resolved IP address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SsrfError {
    /// Hostname is `localhost` or `*.localhost`.
    BlockedHostname,
    /// Target or resolved IP address falls inside a blocked private, reserved, or transition range.
    BlockedIp(IpAddr),
    /// DNS resolution failed (fail-closed).
    LookupFailed,
    /// DNS resolution exceeded the configured timeout (fail-closed).
    LookupTimeout,
    /// DNS resolution returned zero addresses (fail-closed).
    EmptyAddresses,
    /// Target URL has no valid host or port.
    InvalidUrl,
}

impl SsrfError {
    /// Returns a sanitized human-readable reason that never leaks internal IP addresses.
    #[inline]
    pub const fn sanitized_reason(&self) -> &'static str {
        match self {
            Self::BlockedHostname => "blocked hostname",
            Self::BlockedIp(_) => "blocked IP address",
            Self::LookupFailed => "DNS lookup failed",
            Self::LookupTimeout => "DNS lookup timed out",
            Self::EmptyAddresses => "DNS lookup returned no addresses",
            Self::InvalidUrl => "invalid target URL",
        }
    }
}

impl fmt::Display for SsrfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BlockedHostname => f.write_str("blocked hostname"),
            Self::BlockedIp(ip) => write!(f, "blocked IP address {ip}"),
            Self::LookupFailed => f.write_str("DNS lookup failed"),
            Self::LookupTimeout => f.write_str("DNS lookup timed out"),
            Self::EmptyAddresses => f.write_str("DNS lookup returned no addresses"),
            Self::InvalidUrl => f.write_str("invalid target URL"),
        }
    }
}

impl std::error::Error for SsrfError {}

/// Returns `true` if `ip` belongs to a private, loopback, link-local/metadata, CGNAT,
/// reserved, unspecified, multicast, broadcast, or IPv6 transition/discard range
/// (O(1) `const fn` bitmask classification).
#[inline]
pub const fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_ipv4(v4),
        IpAddr::V6(v6) => is_private_ipv6(v6),
    }
}

/// Returns `true` if `ip` is a native loopback address (`127.0.0.0/8` or `::1`) only.
///
/// IPv6 transition and embedded representations (such as `::ffff:127.0.0.1`, `::127.0.0.1`,
/// NAT64, 6to4, and Teredo) intentionally return `false` so they remain blocked even when
/// `allow_loopback` is enabled.
#[inline]
pub const fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => v6.is_loopback(),
    }
}

/// Returns `true` if `ip` is blocked under SSRF filtering with optional native loopback opt-in.
#[inline]
pub const fn is_blocked_ip(ip: IpAddr, allow_loopback: bool) -> bool {
    is_private_ip(ip) && !(allow_loopback && is_loopback_ip(ip))
}

/// Returns `true` if `ip` is a blocked IPv4 SSRF target (O(1) `const fn` bitmask check):
/// - `0.0.0.0/8` (unspecified / "this network")
/// - `10.0.0.0/8` (RFC 1918)
/// - `100.64.0.0/10` (CGNAT, RFC 6598)
/// - `127.0.0.0/8` (loopback)
/// - `169.254.0.0/16` (link-local / cloud metadata)
/// - `172.16.0.0/12` (RFC 1918)
/// - `192.0.0.0/24` (IETF protocol assignments, RFC 6890)
/// - `192.168.0.0/16` (RFC 1918)
/// - `198.18.0.0/15` (benchmarking, RFC 2544)
/// - `224.0.0.0/4` (multicast)
/// - `240.0.0.0/4` (reserved for future use, including `255.255.255.255` broadcast)
#[inline]
pub const fn is_private_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _d] = ip.octets();
    // 0.0.0.0/8 (unspecified / "this network")
    a == 0
        // 10.0.0.0/8 (RFC 1918)
        || a == 10
        // 100.64.0.0/10 (CGNAT)
        || (a == 100 && (b & 0xc0) == 64)
        // 127.0.0.0/8 (loopback)
        || a == 127
        // 169.254.0.0/16 (link-local / cloud metadata)
        || (a == 169 && b == 254)
        // 172.16.0.0/12 (RFC 1918)
        || (a == 172 && (b & 0xf0) == 16)
        // 192.0.0.0/24 (IETF protocol assignments)
        || (a == 192 && b == 0 && c == 0)
        // 192.168.0.0/16 (RFC 1918)
        || (a == 192 && b == 168)
        // 198.18.0.0/15 (benchmarking)
        || (a == 198 && (b & 0xfe) == 18)
        // 224.0.0.0/4 (multicast) and 240.0.0.0/4 (reserved + broadcast 255.255.255.255)
        || a >= 224
}

/// Returns `true` if `ip` is a blocked IPv6 SSRF target (O(1) `const fn` bitmask check):
/// - `::` (unspecified) and `::1` (loopback)
/// - `::a.b.c.d` (IPv4-compatible IPv6, checking the embedded IPv4 against [`is_private_ipv4`])
/// - `::ffff:0:0/96` (IPv4-mapped IPv6, checking the embedded IPv4 against [`is_private_ipv4`])
/// - `::ffff:0:0:0/96` (IPv4-translated / SIIT, RFC 2765)
/// - `100::/64` (Discard-Only, RFC 6666)
/// - `64:ff9b::/96` (NAT64 well-known prefix, RFC 6052)
/// - `64:ff9b:1::/48` (NAT64 local-use prefix, RFC 8215)
/// - `2001::/32` (Teredo tunneling, RFC 4380)
/// - `2002::/16` (6to4 tunneling, RFC 3056)
/// - `fc00::/7` (Unique Local Addresses, RFC 4193)
/// - `fe80::/10` (link-local unicast)
/// - `fec0::/10` (deprecated site-local unicast, RFC 3879)
/// - `ff00::/8` (multicast)
#[inline]
pub const fn is_private_ipv6(ip: Ipv6Addr) -> bool {
    let segs = ip.segments();
    // :: (unspecified), ::1 (loopback), and ::a.b.c.d (IPv4-compatible IPv6)
    if segs[0] == 0 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 && segs[4] == 0 && segs[5] == 0
    {
        if segs[6] == 0 && segs[7] <= 1 {
            return true;
        }
        let v4 = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            segs[6] as u8,
            (segs[7] >> 8) as u8,
            segs[7] as u8,
        );
        return is_private_ipv4(v4);
    }
    // ::ffff:0:0/96 (IPv4-mapped IPv6)
    if segs[0] == 0
        && segs[1] == 0
        && segs[2] == 0
        && segs[3] == 0
        && segs[4] == 0
        && segs[5] == 0xffff
    {
        let v4 = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            segs[6] as u8,
            (segs[7] >> 8) as u8,
            segs[7] as u8,
        );
        return is_private_ipv4(v4);
    }
    // ::ffff:0:0:0/96 (IPv4-translated / SIIT, RFC 2765)
    if segs[0] == 0
        && segs[1] == 0
        && segs[2] == 0
        && segs[3] == 0
        && segs[4] == 0xffff
        && segs[5] == 0
    {
        return true;
    }
    // 100::/64 (Discard-Only, RFC 6666)
    if segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 {
        return true;
    }
    // 64:ff9b::/96 (NAT64 well-known, RFC 6052)
    if segs[0] == 0x0064
        && segs[1] == 0xff9b
        && segs[2] == 0
        && segs[3] == 0
        && segs[4] == 0
        && segs[5] == 0
    {
        return true;
    }
    // 64:ff9b:1::/48 (NAT64 local-use, RFC 8215)
    if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001 {
        return true;
    }
    // 2001::/32 (Teredo, RFC 4380)
    if segs[0] == 0x2001 && segs[1] == 0x0000 {
        return true;
    }
    // 2002::/16 (6to4, RFC 3056)
    if segs[0] == 0x2002 {
        return true;
    }
    // fc00::/7 (unique local)
    if (segs[0] & 0xfe00) == 0xfc00 {
        return true;
    }
    // fe80::/10 (link-local)
    if (segs[0] & 0xffc0) == 0xfe80 {
        return true;
    }
    // fec0::/10 (deprecated site-local, RFC 3879)
    if (segs[0] & 0xffc0) == 0xfec0 {
        return true;
    }
    // ff00::/8 (multicast)
    (segs[0] & 0xff00) == 0xff00
}

/// Returns `true` if `domain` is `localhost` or a `*.localhost` subdomain
/// (case-insensitive, ignoring trailing dots).
#[inline]
pub fn is_blocked_hostname(domain: &str) -> bool {
    let host = domain.trim_end_matches('.');
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    const SUFFIX: &str = ".localhost";
    host.len() > SUFFIX.len() && host[host.len() - SUFFIX.len()..].eq_ignore_ascii_case(SUFFIX)
}

/// Normalizes a hostname by stripping optional IPv6 brackets (`[...]`), stripping
/// trailing dots, and lowercasing ASCII characters.
#[inline]
pub fn normalize_hostname(host: &str) -> String {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

#[cfg(not(target_arch = "wasm32"))]
mod dns_cache;
#[cfg(test)]
mod tests;

#[cfg(not(target_arch = "wasm32"))]
pub use dns_cache::{
    DEFAULT_ALLOWED_TTL, DEFAULT_BLOCKED_TTL, DEFAULT_DNS_CACHE_CAPACITY, DEFAULT_LOOKUP_TIMEOUT,
    DnsCacheConfig, SsrfDnsCache,
};

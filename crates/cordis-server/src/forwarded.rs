//! Zero-regex forwarded-header parsing (`Forwarded`, `X-Forwarded-*`) and CIDR trust-proxy
//! evaluation for `cordis-server` (`wasm32-unknown-unknown` compatible, `postcard` serializable).

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use serde::{Deserialize, Serialize};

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
fn is_valid_port(s: &str) -> bool {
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

/// Serializable trust-proxy policy configuration (`serde` + `postcard`).
///
/// Defaults to [`TrustProxy::None`] (equivalent to `trustProxy: false`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum TrustProxy {
    /// Ignore all forwarded headers (secure default).
    #[default]
    None,
    /// Trust all reverse proxy hops.
    All,
    /// Trust up to `n` rightmost reverse proxy hops (`0` is equivalent to `None`).
    Hops(usize),
    /// Trust hops matching any IP, CIDR range, or named subnet (`loopback`, `linklocal`, `uniquelocal`).
    /// Entries may also contain comma-separated lists.
    Ranges(Vec<String>),
}

impl TrustProxy {
    /// Constructs a [`TrustProxy::Ranges`] policy from an iterator of IP/CIDR/preset strings.
    pub fn ranges<I, S>(entries: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self::Ranges(entries.into_iter().map(Into::into).collect())
    }

    /// Compiles this policy into a fast-matching [`CompiledTrustProxy`].
    pub fn compile(&self) -> Result<CompiledTrustProxy, IpParseError> {
        CompiledTrustProxy::compile(self)
    }

    /// Serializes this policy to binary `postcard` format.
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        postcard::to_allocvec(self)
    }

    /// Deserializes a [`TrustProxy`] policy from binary `postcard` bytes.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        postcard::from_bytes(bytes)
    }
}

impl From<bool> for TrustProxy {
    fn from(value: bool) -> Self {
        if value {
            Self::All
        } else {
            Self::None
        }
    }
}

impl From<usize> for TrustProxy {
    fn from(hops: usize) -> Self {
        if hops == 0 {
            Self::None
        } else {
            Self::Hops(hops)
        }
    }
}

/// Pre-compiled trust-proxy policy for fast per-request evaluation without re-parsing CIDRs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum CompiledTrustProxy {
    #[default]
    None,
    All,
    Hops(usize),
    Cidrs(Vec<Cidr>),
}

impl CompiledTrustProxy {
    /// Compile a [`TrustProxy`] configuration into an immutable, fast-matching policy.
    pub fn compile(config: &TrustProxy) -> Result<Self, IpParseError> {
        match config {
            TrustProxy::None => Ok(Self::None),
            TrustProxy::All => Ok(Self::All),
            TrustProxy::Hops(0) => Ok(Self::None),
            TrustProxy::Hops(n) => Ok(Self::Hops(*n)),
            TrustProxy::Ranges(entries) => {
                let mut cidrs = Vec::with_capacity(entries.len());
                for entry in entries {
                    for token in entry.split(',') {
                        let token = token.trim();
                        if token.is_empty() {
                            continue;
                        }
                        if let Some(preset) = expand_named_subnet(token) {
                            cidrs.extend_from_slice(preset);
                        } else {
                            cidrs.push(Cidr::parse(token)?);
                        }
                    }
                }
                if cidrs.is_empty() {
                    Ok(Self::None)
                } else {
                    Ok(Self::Cidrs(cidrs))
                }
            }
        }
    }

    /// Returns `true` if this policy disables forwarded-header trust completely.
    #[inline]
    pub fn is_none(&self) -> bool {
        matches!(self, Self::None)
    }

    /// Returns `true` if the hop at `hop_index` (0 = direct peer) with normalized `ip` is trusted.
    #[inline]
    pub fn is_trusted(&self, ip: IpAddr, hop_index: usize) -> bool {
        match self {
            Self::None => false,
            Self::All => true,
            Self::Hops(n) => hop_index < *n,
            Self::Cidrs(cidrs) => cidrs.iter().any(|cidr| cidr.contains(ip)),
        }
    }
}

/// Borrowed input for zero-overhead native Rust forwarded-header evaluation.
#[derive(Clone, Debug, Default)]
pub struct ForwardedInput<'a> {
    pub remote_addr: Option<&'a str>,
    pub encrypted: bool,
    pub host: Option<&'a str>,
    pub forwarded: Vec<&'a str>,
    pub x_forwarded_for: Vec<&'a str>,
    pub x_forwarded_host: Vec<&'a str>,
    pub x_forwarded_proto: Vec<&'a str>,
}

/// Resolved request client metadata and sanitized outbound proxy headers.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForwardedEvalResult {
    /// Resolved client IP address (normalized, or empty if no valid peer address was supplied).
    pub ip: String,
    /// Evaluated IP chain ordered from closest-to-server (`remote_addr`) to furthest trusted boundary (`ip`).
    /// Empty when `trust_proxy` is disabled (`CompiledTrustProxy::None`).
    pub ips: Vec<String>,
    /// Safe protocol string: strictly `"http"` or `"https"`.
    pub protocol: String,
    /// Safe lowercase hostname without port (brackets preserved for IPv6, e.g. `"[::1]"`).
    pub hostname: String,
    /// Sanitized outbound `X-Forwarded-For` header value (left-to-right client -> peer).
    pub outbound_x_forwarded_for: Option<String>,
    /// Sanitized outbound `X-Forwarded-Host` header value (preserves valid `:port` if present).
    pub outbound_x_forwarded_host: Option<String>,
    /// Sanitized outbound `X-Forwarded-Proto` header value (`"http"` or `"https"`).
    pub outbound_x_forwarded_proto: String,
}

#[derive(Default)]
struct ParsedForwardedElement {
    for_val: Option<String>,
    proto_val: Option<String>,
    host_val: Option<String>,
}

/// Parse RFC 7239 `Forwarded` header values without regexes.
///
/// Handles quoted strings (`"..."`), backslash escapes inside quotes, case-insensitive
/// parameter names (`for`, `proto`, `host`), and multiple comma-separated elements.
fn parse_rfc7239_forwarded(headers: &[&str]) -> Vec<ParsedForwardedElement> {
    let mut elements = Vec::new();
    for header in headers {
        let bytes = header.as_bytes();
        let len = bytes.len();
        let mut i = 0;

        while i < len {
            let mut elem = ParsedForwardedElement::default();
            let mut has_any = false;

            // Parse semicolon-separated parameters until `,` or end of header.
            while i < len {
                // Skip leading ASCII whitespace and empty semicolons.
                while i < len && (bytes[i] == b' ' || bytes[i] == b'\t' || bytes[i] == b';') {
                    i += 1;
                }
                if i >= len || bytes[i] == b',' {
                    break;
                }

                // Read parameter name up to `=`, `;`, or `,`.
                let name_start = i;
                while i < len && bytes[i] != b'=' && bytes[i] != b';' && bytes[i] != b',' {
                    i += 1;
                }
                let name = header[name_start..i].trim();

                if i >= len || bytes[i] != b'=' {
                    // Malformed parameter without `=`: skip to next `;` or `,`.
                    while i < len && bytes[i] != b';' && bytes[i] != b',' {
                        i += 1;
                    }
                    continue;
                }
                // Consume `=`.
                i += 1;

                // Skip whitespace before value.
                while i < len && (bytes[i] == b' ' || bytes[i] == b'\t') {
                    i += 1;
                }

                let value = if i < len && bytes[i] == b'"' {
                    // Quoted string: unescape `\"` and `\\` (RFC 7230 quoted-pair).
                    i += 1;
                    let mut out = String::new();
                    let mut closed = false;
                    while i < len {
                        let b = bytes[i];
                        if b == b'\\' && i + 1 < len {
                            i += 1;
                            out.push(bytes[i] as char);
                            i += 1;
                        } else if b == b'"' {
                            i += 1;
                            closed = true;
                            break;
                        } else {
                            let ch = header[i..].chars().next().unwrap();
                            out.push(ch);
                            i += ch.len_utf8();
                        }
                    }
                    // Advance past any trailing whitespace until `;` or `,`.
                    while i < len && bytes[i] != b';' && bytes[i] != b',' {
                        i += 1;
                    }
                    if closed {
                        Some(out)
                    } else {
                        None
                    }
                } else {
                    let val_start = i;
                    while i < len && bytes[i] != b';' && bytes[i] != b',' {
                        i += 1;
                    }
                    let v = header[val_start..i].trim();
                    if v.is_empty() {
                        None
                    } else {
                        Some(v.to_string())
                    }
                };

                if let Some(val) = value {
                    if name.eq_ignore_ascii_case("for") {
                        elem.for_val = Some(val);
                        has_any = true;
                    } else if name.eq_ignore_ascii_case("proto") {
                        elem.proto_val = Some(val);
                        has_any = true;
                    } else if name.eq_ignore_ascii_case("host") {
                        elem.host_val = Some(val);
                        has_any = true;
                    }
                }

                if i < len && bytes[i] == b';' {
                    i += 1;
                }
            }

            if has_any {
                elements.push(elem);
            }

            // Consume `,` separator between elements.
            if i < len && bytes[i] == b',' {
                i += 1;
            }
        }
    }
    elements
}

/// Split comma-separated header values across multiple header lines into trimmed tokens.
fn split_comma_headers<'a>(headers: &[&'a str]) -> Vec<&'a str> {
    let mut out = Vec::new();
    for header in headers {
        for part in header.split(',') {
            let trimmed = part.trim();
            if !trimmed.is_empty() {
                out.push(trimmed);
            }
        }
    }
    out
}

/// Sanitize a protocol string strictly to `"http"` or `"https"`.
#[inline]
pub fn sanitize_protocol(raw: &str) -> Option<&'static str> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("http") {
        Some("http")
    } else if trimmed.eq_ignore_ascii_case("https") {
        Some("https")
    } else {
        None
    }
}

/// Sanitize a `Host` or `X-Forwarded-Host` header value.
///
/// Returns `(hostname_without_port, full_host_with_optional_port)` in lowercase ASCII.
/// Rejects control characters, whitespace, path/authority delimiters, and invalid ports.
pub fn sanitize_host(raw: &str) -> Option<(String, String)> {
    let s = raw.trim();
    if s.is_empty() || s.len() > 255 {
        return None;
    }

    // Reject control chars, spaces, and URL authority/path delimiters.
    for b in s.bytes() {
        if b <= 0x20 || b >= 0x7f {
            return None;
        }
        if matches!(b, b'/' | b'\\' | b'@' | b'?' | b'#' | b',') {
            return None;
        }
    }

    // Bracketed IPv6 host: `[::1]` or `[::1]:8080`
    if s.as_bytes()[0] == b'[' {
        let close = s.find(']')?;
        let inner = &s[1..close];
        if inner.is_empty() || inner.parse::<Ipv6Addr>().is_err() {
            return None;
        }
        let rest = &s[close + 1..];
        let lower_hostname = format!("[{}]", inner.to_ascii_lowercase());
        if rest.is_empty() {
            return Some((lower_hostname.clone(), lower_hostname));
        }
        let port = rest.strip_prefix(':')?;
        if !is_valid_port(port) {
            return None;
        }
        let full = format!("{lower_hostname}:{port}");
        return Some((lower_hostname, full));
    }

    // Domain name or IPv4 with optional `:port`.
    let (host_part, port_part) = match s.find(':') {
        Some(idx) => {
            let p = &s[idx + 1..];
            if !is_valid_port(p) {
                return None;
            }
            (&s[..idx], Some(p))
        }
        None => (s, None),
    };

    if host_part.is_empty() {
        return None;
    }

    // Validate DNS label / IPv4 characters: ASCII alphanumeric, `.`, `-`, `_`.
    if !host_part
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_')
    {
        return None;
    }

    let hostname = host_part.to_ascii_lowercase();
    let full = match port_part {
        Some(port) => format!("{hostname}:{port}"),
        None => hostname.clone(),
    };
    Some((hostname, full))
}

/// Select the trusted value from a left-to-right list of forwarded header values
/// given `trusted_hops` (number of trusted hops including the direct peer).
#[inline]
fn select_hop_value<'a>(values: &'a [&'a str], trusted_hops: usize) -> Option<&'a str> {
    if values.is_empty() || trusted_hops == 0 {
        return None;
    }
    let idx = values.len().saturating_sub(trusted_hops);
    Some(values[idx])
}

/// Evaluate forwarded headers against a compiled trust-proxy policy from pre-split [`ForwardedInput`].
pub fn evaluate_forwarded_raw(
    policy: &CompiledTrustProxy,
    input: &ForwardedInput<'_>,
) -> ForwardedEvalResult {
    let base_proto = if input.encrypted { "https" } else { "http" };
    let base_host = input.host.and_then(sanitize_host);

    let peer_ip: Option<IpAddr> = input.remote_addr.and_then(parse_ip);
    let peer_str = peer_ip.map(|ip| ip.to_string());

    // Fast path: trust_proxy is disabled (`CompiledTrustProxy::None`).
    if policy.is_none() {
        let (hostname, outbound_host) = match base_host {
            Some((h, full)) => (h, Some(full)),
            None => (String::new(), None),
        };
        return ForwardedEvalResult {
            ip: peer_str.clone().unwrap_or_default(),
            ips: Vec::new(),
            protocol: base_proto.to_string(),
            hostname,
            outbound_x_forwarded_for: peer_str,
            outbound_x_forwarded_host: outbound_host,
            outbound_x_forwarded_proto: base_proto.to_string(),
        };
    }

    // Direct peer must be present and trusted before consulting any forwarded headers.
    let Some(peer) = peer_ip else {
        let (hostname, outbound_host) = match base_host {
            Some((h, full)) => (h, Some(full)),
            None => (String::new(), None),
        };
        return ForwardedEvalResult {
            ip: String::new(),
            ips: Vec::new(),
            protocol: base_proto.to_string(),
            hostname,
            outbound_x_forwarded_for: None,
            outbound_x_forwarded_host: outbound_host,
            outbound_x_forwarded_proto: base_proto.to_string(),
        };
    };

    let peer_string = peer.to_string();
    if !policy.is_trusted(peer, 0) {
        let (hostname, outbound_host) = match base_host {
            Some((h, full)) => (h, Some(full)),
            None => (String::new(), None),
        };
        return ForwardedEvalResult {
            ip: peer_string.clone(),
            ips: vec![peer_string.clone()],
            protocol: base_proto.to_string(),
            hostname,
            outbound_x_forwarded_for: Some(peer_string),
            outbound_x_forwarded_host: outbound_host,
            outbound_x_forwarded_proto: base_proto.to_string(),
        };
    }

    // Parse RFC 7239 `Forwarded` if present.
    let rfc7239 = if input.forwarded.is_empty() {
        Vec::new()
    } else {
        parse_rfc7239_forwarded(&input.forwarded)
    };

    // Collect candidate `for` chain (left-to-right).
    let rfc_fors: Vec<&str> = rfc7239
        .iter()
        .filter_map(|e| e.for_val.as_deref())
        .collect();

    let xff_tokens: Vec<&str> = if rfc_fors.is_empty() {
        split_comma_headers(&input.x_forwarded_for)
    } else {
        Vec::new()
    };
    let hop_tokens: &[&str] = if !rfc_fors.is_empty() {
        &rfc_fors
    } else {
        &xff_tokens
    };

    // Walk right-to-left starting from peer (hop_index = 0).
    let mut ips = Vec::with_capacity(hop_tokens.len() + 1);
    ips.push(peer_string);
    let mut trusted_hops: usize = 1; // peer itself is trusted

    for &token in hop_tokens.iter().rev() {
        let Some(hop_ip) = parse_ip(token) else {
            // Fail closed on malformed IP entry.
            break;
        };
        let hop_index = ips.len();
        ips.push(hop_ip.to_string());
        if policy.is_trusted(hop_ip, hop_index) {
            trusted_hops += 1;
        } else {
            break;
        }
    }

    let client_ip = ips.last().cloned().unwrap_or_default();

    // Resolve protocol from RFC 7239 `proto` or `X-Forwarded-Proto`.
    let rfc_protos: Vec<&str> = rfc7239
        .iter()
        .filter_map(|e| e.proto_val.as_deref())
        .collect();
    let xfp_tokens: Vec<&str> = if rfc_protos.is_empty() {
        split_comma_headers(&input.x_forwarded_proto)
    } else {
        Vec::new()
    };
    let proto_candidates: &[&str] = if !rfc_protos.is_empty() {
        &rfc_protos
    } else {
        &xfp_tokens
    };
    let protocol = select_hop_value(proto_candidates, trusted_hops)
        .and_then(sanitize_protocol)
        .unwrap_or(base_proto);

    // Resolve host from RFC 7239 `host` or `X-Forwarded-Host`, falling back to `Host`.
    let rfc_hosts: Vec<&str> = rfc7239
        .iter()
        .filter_map(|e| e.host_val.as_deref())
        .collect();
    let xfh_tokens: Vec<&str> = if rfc_hosts.is_empty() {
        split_comma_headers(&input.x_forwarded_host)
    } else {
        Vec::new()
    };
    let host_candidates: &[&str] = if !rfc_hosts.is_empty() {
        &rfc_hosts
    } else {
        &xfh_tokens
    };
    let resolved_host = select_hop_value(host_candidates, trusted_hops)
        .and_then(sanitize_host)
        .or(base_host);

    let (hostname, outbound_host) = match resolved_host {
        Some((h, full)) => (h, Some(full)),
        None => (String::new(), None),
    };

    // Outbound X-Forwarded-For is the trusted chain in left-to-right order (client, ..., peer).
    let outbound_xff = if ips.is_empty() {
        None
    } else {
        let mut out = String::new();
        for (idx, addr) in ips.iter().rev().enumerate() {
            if idx > 0 {
                out.push_str(", ");
            }
            out.push_str(addr);
        }
        Some(out)
    };

    ForwardedEvalResult {
        ip: client_ip,
        ips,
        protocol: protocol.to_string(),
        hostname,
        outbound_x_forwarded_for: outbound_xff,
        outbound_x_forwarded_host: outbound_host,
        outbound_x_forwarded_proto: protocol.to_string(),
    }
}

/// Evaluate forwarded headers directly from any `(header_name, header_value)` iterator.
pub fn evaluate_forwarded<'a, I>(
    policy: &CompiledTrustProxy,
    remote_addr: Option<&'a str>,
    encrypted: bool,
    headers: I,
) -> ForwardedEvalResult
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    let mut input = ForwardedInput {
        remote_addr,
        encrypted,
        ..ForwardedInput::default()
    };

    for (name, value) in headers {
        if name.eq_ignore_ascii_case("host") {
            if input.host.is_none() {
                input.host = Some(value);
            }
        } else if name.eq_ignore_ascii_case("forwarded") {
            input.forwarded.push(value);
        } else if name.eq_ignore_ascii_case("x-forwarded-for") {
            input.x_forwarded_for.push(value);
        } else if name.eq_ignore_ascii_case("x-forwarded-host") {
            input.x_forwarded_host.push(value);
        } else if name.eq_ignore_ascii_case("x-forwarded-proto") {
            input.x_forwarded_proto.push(value);
        }
    }

    evaluate_forwarded_raw(policy, &input)
}

/// Evaluate forwarded headers directly on an `ntex::web::HttpRequest` without intermediate copies.
#[cfg(not(target_arch = "wasm32"))]
pub fn evaluate_ntex(
    policy: &CompiledTrustProxy,
    req: &ntex::web::HttpRequest,
    encrypted: bool,
) -> ForwardedEvalResult {
    let remote_addr = req.peer_addr().map(|addr| addr.ip().to_string());
    let headers = req
        .headers()
        .iter()
        .filter_map(|(name, value)| value.to_str().ok().map(|val| (name.as_str(), val)));
    evaluate_forwarded(policy, remote_addr.as_deref(), encrypted, headers)
}

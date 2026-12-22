//! Zero-regex forwarded-header parser and CIDR trust-proxy evaluator.

use std::collections::HashSet;
use std::fmt;
use std::hash::Hash;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IpParseError {
    pub input: String,
    pub reason: &'static str,
}

impl IpParseError {
    fn new(input: &str, reason: &'static str) -> Self {
        Self {
            input: input.to_string(),
            reason,
        }
    }
}

impl fmt::Display for IpParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid IP/CIDR {:?}: {}", self.input, self.reason)
    }
}

impl std::error::Error for IpParseError {}

#[inline]
pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

#[inline]
pub(crate) fn is_valid_port(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 5
        && s.bytes().all(|b| b.is_ascii_digit())
        && s.parse::<u16>().is_ok()
}

#[inline]
pub fn parse_ip(raw: &str) -> Option<IpAddr> {
    let mut s = raw.trim();
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        s = s[1..s.len() - 1].trim();
    }
    if s.is_empty() {
        return None;
    }
    if s.starts_with('[') {
        let close = s.find(']')?;
        let rest = &s[close + 1..];
        if !rest.is_empty() && !rest.strip_prefix(':').is_some_and(is_valid_port) {
            return None;
        }
        let inner = s[1..close].split('%').next().unwrap_or("");
        return Ipv6Addr::from_str(inner)
            .ok()
            .map(|v6| normalize_ip(IpAddr::V6(v6)));
    }
    if let Ok(ip) = IpAddr::from_str(s) {
        return Some(normalize_ip(ip));
    }
    if let Some((addr, zone)) = s.split_once('%') {
        return (!zone.is_empty() && zone.bytes().all(|b| b.is_ascii_graphic() && b != b']'))
            .then(|| Ipv6Addr::from_str(addr).ok())
            .flatten()
            .map(|v6| normalize_ip(IpAddr::V6(v6)));
    }
    if let Some((host, port)) = s.rsplit_once(':')
        && !host.contains(':')
        && is_valid_port(port)
    {
        return Ipv4Addr::from_str(host).ok().map(IpAddr::V4);
    }
    None
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cidr {
    V4 { network: u32, mask: u32 },
    V6 { network: u128, mask: u128 },
}

impl Cidr {
    #[inline]
    pub const fn v4(addr: Ipv4Addr, prefix: u8) -> Self {
        let mask = if prefix == 0 {
            0
        } else {
            !0u32 << (32 - prefix)
        };
        Self::V4 {
            network: u32::from_be_bytes(addr.octets()) & mask,
            mask,
        }
    }

    #[inline]
    pub const fn v6(addr: Ipv6Addr, prefix: u8) -> Self {
        let mask = if prefix == 0 {
            0
        } else {
            !0u128 << (128 - prefix)
        };
        Self::V6 {
            network: u128::from_be_bytes(addr.octets()) & mask,
            mask,
        }
    }

    pub fn parse(input: &str) -> Result<Self, IpParseError> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(IpParseError::new(input, "empty address"));
        }
        let Some((addr_s, prefix_s)) = trimmed.split_once('/') else {
            let ip =
                parse_ip(trimmed).ok_or_else(|| IpParseError::new(input, "invalid IP address"))?;
            return Ok(match ip {
                IpAddr::V4(v4) => Self::v4(v4, 32),
                IpAddr::V6(v6) => Self::v6(v6, 128),
            });
        };
        let prefix_s = prefix_s.trim();
        if prefix_s.is_empty() || !prefix_s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(IpParseError::new(input, "invalid CIDR prefix length"));
        }
        let prefix = prefix_s
            .parse::<u8>()
            .map_err(|_| IpParseError::new(input, "CIDR prefix length out of range"))?;
        let raw_ip = IpAddr::from_str(addr_s.trim())
            .map_err(|_| IpParseError::new(input, "invalid IP address"))?;
        match raw_ip {
            IpAddr::V4(v4) if prefix <= 32 => Ok(Self::v4(v4, prefix)),
            IpAddr::V4(_) => Err(IpParseError::new(input, "IPv4 CIDR prefix must be <= 32")),
            IpAddr::V6(v6) if prefix <= 128 => Ok(match v6.to_ipv4_mapped() {
                Some(v4) if prefix >= 96 => Self::v4(v4, prefix - 96),
                _ => Self::v6(v6, prefix),
            }),
            IpAddr::V6(_) => Err(IpParseError::new(input, "IPv6 CIDR prefix must be <= 128")),
        }
    }

    #[inline]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self, normalize_ip(ip)) {
            (Self::V4 { network, mask }, IpAddr::V4(v4)) => (u32::from(v4) & *mask) == *network,
            (Self::V6 { network, mask }, IpAddr::V6(v6)) => (u128::from(v6) & *mask) == *network,
            _ => false,
        }
    }
}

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

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum TrustProxyConfig {
    #[default]
    None,
    All,
    Hops(usize),
    Ranges(Vec<String>),
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CidrTrie {
    v4_any: bool,
    v4_buckets: Vec<(u32, HashSet<u32>)>,
    v6_any: bool,
    v6_buckets: Vec<(u128, HashSet<u128>)>,
}

fn insert_bucket<T: Copy + Eq + Hash + Ord>(
    any: &mut bool,
    buckets: &mut Vec<(T, HashSet<T>)>,
    zero: T,
    network: T,
    mask: T,
) {
    if *any {
        return;
    }
    if mask == zero {
        *any = true;
        buckets.clear();
        return;
    }
    match buckets.binary_search_by(|(m, _)| mask.cmp(m)) {
        Ok(idx) => {
            buckets[idx].1.insert(network);
        }
        Err(idx) => buckets.insert(idx, (mask, HashSet::from([network]))),
    }
}

impl CidrTrie {
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        !self.v4_any && self.v4_buckets.is_empty() && !self.v6_any && self.v6_buckets.is_empty()
    }

    #[doc(hidden)]
    pub fn v4_bucket_count(&self) -> usize {
        self.v4_buckets.len()
    }

    #[doc(hidden)]
    pub fn is_v4_any(&self) -> bool {
        self.v4_any
    }

    pub fn insert(&mut self, cidr: Cidr) {
        match cidr {
            Cidr::V4 { network, mask } => insert_bucket(
                &mut self.v4_any,
                &mut self.v4_buckets,
                0,
                network & mask,
                mask,
            ),
            Cidr::V6 { network, mask } => insert_bucket(
                &mut self.v6_any,
                &mut self.v6_buckets,
                0,
                network & mask,
                mask,
            ),
        }
    }

    #[inline]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match normalize_ip(ip) {
            IpAddr::V4(v4) => {
                self.v4_any || {
                    let addr = u32::from(v4);
                    self.v4_buckets
                        .iter()
                        .any(|(m, s)| s.contains(&(addr & *m)))
                }
            }
            IpAddr::V6(v6) => {
                self.v6_any || {
                    let addr = u128::from(v6);
                    self.v6_buckets
                        .iter()
                        .any(|(m, s)| s.contains(&(addr & *m)))
                }
            }
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum CompiledTrustProxy {
    #[default]
    None,
    All,
    Hops(usize),
    Cidrs(CidrTrie),
}

impl CompiledTrustProxy {
    pub fn compile(config: &TrustProxyConfig) -> Result<Self, IpParseError> {
        match config {
            TrustProxyConfig::None | TrustProxyConfig::Hops(0) => Ok(Self::None),
            TrustProxyConfig::All => Ok(Self::All),
            TrustProxyConfig::Hops(n) => Ok(Self::Hops(*n)),
            TrustProxyConfig::Ranges(entries) => {
                let mut trie = CidrTrie::new();
                for token in entries
                    .iter()
                    .flat_map(|e| e.split(','))
                    .map(str::trim)
                    .filter(|t| !t.is_empty())
                {
                    if let Some(preset) = expand_named_subnet(token) {
                        preset.iter().copied().for_each(|c| trie.insert(c));
                    } else {
                        trie.insert(Cidr::parse(token)?);
                    }
                }
                Ok(if trie.is_empty() {
                    Self::None
                } else {
                    Self::Cidrs(trie)
                })
            }
        }
    }

    #[inline]
    pub fn is_none(&self) -> bool {
        matches!(self, Self::None)
    }

    #[inline]
    pub fn is_trusted(&self, ip: IpAddr, hop_index: usize) -> bool {
        match self {
            Self::None => false,
            Self::All => true,
            Self::Hops(n) => hop_index < *n,
            Self::Cidrs(trie) => trie.contains(ip),
        }
    }
}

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

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForwardedEvalResult {
    pub ip: String,
    pub ips: Vec<String>,
    pub protocol: String,
    pub hostname: String,
    pub outbound_x_forwarded_for: Option<String>,
    pub outbound_x_forwarded_host: Option<String>,
    pub outbound_x_forwarded_proto: String,
}

#[derive(Default)]
struct ForwardedElem {
    for_val: Option<String>,
    proto_val: Option<String>,
    host_val: Option<String>,
}

fn parse_rfc7239_forwarded(headers: &[&str]) -> Vec<ForwardedElem> {
    let mut elements = Vec::new();
    for header in headers {
        let bytes = header.as_bytes();
        let (len, mut i) = (bytes.len(), 0);
        while i < len {
            let (mut elem, mut has_any) = (ForwardedElem::default(), false);
            while i < len {
                while i < len && matches!(bytes[i], b' ' | b'\t' | b';') {
                    i += 1;
                }
                if i >= len || bytes[i] == b',' {
                    break;
                }
                let start = i;
                while i < len && !matches!(bytes[i], b'=' | b';' | b',') {
                    i += 1;
                }
                let name = header[start..i].trim();
                if i >= len || bytes[i] != b'=' {
                    while i < len && !matches!(bytes[i], b';' | b',') {
                        i += 1;
                    }
                    continue;
                }
                i += 1;
                while i < len && matches!(bytes[i], b' ' | b'\t') {
                    i += 1;
                }
                let value = if i < len && bytes[i] == b'"' {
                    i += 1;
                    let (mut out, mut closed) = (String::new(), false);
                    while i < len {
                        if bytes[i] == b'\\' && i + 1 < len {
                            let Some(ch) = header[i + 1..].chars().next() else {
                                break;
                            };
                            out.push(ch);
                            i += 1 + ch.len_utf8();
                        } else if bytes[i] == b'"' {
                            i += 1;
                            closed = true;
                            break;
                        } else {
                            let Some(ch) = header[i..].chars().next() else {
                                break;
                            };
                            out.push(ch);
                            i += ch.len_utf8();
                        }
                    }
                    while i < len && !matches!(bytes[i], b';' | b',') {
                        i += 1;
                    }
                    closed.then_some(out)
                } else {
                    let vs = i;
                    while i < len && !matches!(bytes[i], b';' | b',') {
                        i += 1;
                    }
                    let v = header[vs..i].trim();
                    (!v.is_empty()).then(|| v.to_string())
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
            if i < len && bytes[i] == b',' {
                i += 1;
            }
        }
    }
    elements
}

fn split_comma_headers<'a>(headers: &[&'a str]) -> Vec<&'a str> {
    headers
        .iter()
        .flat_map(|h| h.split(','))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect()
}

#[inline]
pub fn sanitize_protocol(raw: &str) -> Option<&'static str> {
    let t = raw.trim();
    if t.eq_ignore_ascii_case("http") {
        Some("http")
    } else if t.eq_ignore_ascii_case("https") {
        Some("https")
    } else {
        None
    }
}

pub fn sanitize_host(raw: &str) -> Option<(String, String)> {
    let s = raw.trim();
    if s.is_empty()
        || s.len() > 255
        || s.bytes().any(|b| {
            b <= 0x20 || b >= 0x7f || matches!(b, b'/' | b'\\' | b'@' | b'?' | b'#' | b',')
        })
    {
        return None;
    }
    if s.starts_with('[') {
        let close = s.find(']')?;
        let inner = &s[1..close];
        if inner.is_empty() || inner.parse::<Ipv6Addr>().is_err() {
            return None;
        }
        let lower = format!("[{}]", inner.to_ascii_lowercase());
        let rest = &s[close + 1..];
        if rest.is_empty() {
            return Some((lower.clone(), lower));
        }
        let port = rest.strip_prefix(':').filter(|p| is_valid_port(p))?;
        return Some((lower.clone(), format!("{lower}:{port}")));
    }
    let (host, port) = match s.split_once(':') {
        Some((h, p)) if is_valid_port(p) => (h, Some(p)),
        Some(_) => return None,
        None => (s, None),
    };
    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return None;
    }
    let lower = host.to_ascii_lowercase();
    let full = port.map_or_else(|| lower.clone(), |p| format!("{lower}:{p}"));
    Some((lower, full))
}

#[inline]
fn select_hop_value<'a>(values: &'a [&'a str], trusted_hops: usize) -> Option<&'a str> {
    (!values.is_empty() && trusted_hops > 0)
        .then(|| values[values.len().saturating_sub(trusted_hops)])
}

fn direct_result(
    ip: String,
    ips: Vec<String>,
    outbound_xff: Option<String>,
    base_proto: &str,
    base_host: Option<(String, String)>,
) -> ForwardedEvalResult {
    let (hostname, outbound_x_forwarded_host) =
        base_host.map_or_else(|| (String::new(), None), |(h, f)| (h, Some(f)));
    ForwardedEvalResult {
        ip,
        ips,
        protocol: base_proto.to_string(),
        hostname,
        outbound_x_forwarded_for: outbound_xff,
        outbound_x_forwarded_host,
        outbound_x_forwarded_proto: base_proto.to_string(),
    }
}

pub fn evaluate_raw(
    policy: &CompiledTrustProxy,
    input: &ForwardedInput<'_>,
) -> ForwardedEvalResult {
    let base_proto = if input.encrypted { "https" } else { "http" };
    let base_host = input.host.and_then(sanitize_host);
    let peer_ip = input.remote_addr.and_then(parse_ip);
    let peer_str = peer_ip.map(|ip| ip.to_string());

    if policy.is_none() {
        return direct_result(
            peer_str.clone().unwrap_or_default(),
            Vec::new(),
            peer_str,
            base_proto,
            base_host,
        );
    }
    let Some(peer) = peer_ip else {
        return direct_result(String::new(), Vec::new(), None, base_proto, base_host);
    };
    let peer_string = peer.to_string();
    if !policy.is_trusted(peer, 0) {
        return direct_result(
            peer_string.clone(),
            vec![peer_string.clone()],
            Some(peer_string),
            base_proto,
            base_host,
        );
    }

    let rfc7239 = if input.forwarded.is_empty() {
        Vec::new()
    } else {
        parse_rfc7239_forwarded(&input.forwarded)
    };
    fn pick<'a>(rfc: Vec<&'a str>, fallback: &[&'a str]) -> Vec<&'a str> {
        if !rfc.is_empty() {
            rfc
        } else {
            split_comma_headers(fallback)
        }
    }

    let hop_tokens = pick(
        rfc7239
            .iter()
            .filter_map(|e| e.for_val.as_deref())
            .collect(),
        &input.x_forwarded_for,
    );
    let mut ips = Vec::with_capacity(hop_tokens.len() + 1);
    ips.push(peer_string);
    let mut trusted_hops = 1usize;
    for &token in hop_tokens.iter().rev() {
        let Some(hop_ip) = parse_ip(token) else { break };
        let hop_index = ips.len();
        ips.push(hop_ip.to_string());
        if policy.is_trusted(hop_ip, hop_index) {
            trusted_hops += 1;
        } else {
            break;
        }
    }

    let proto_candidates = pick(
        rfc7239
            .iter()
            .filter_map(|e| e.proto_val.as_deref())
            .collect(),
        &input.x_forwarded_proto,
    );
    let protocol = select_hop_value(&proto_candidates, trusted_hops)
        .and_then(sanitize_protocol)
        .unwrap_or(base_proto);

    let host_candidates = pick(
        rfc7239
            .iter()
            .filter_map(|e| e.host_val.as_deref())
            .collect(),
        &input.x_forwarded_host,
    );
    let resolved_host = select_hop_value(&host_candidates, trusted_hops)
        .and_then(sanitize_host)
        .or(base_host);
    let outbound_xff =
        (!ips.is_empty()).then(|| ips.iter().rev().cloned().collect::<Vec<_>>().join(", "));
    let client_ip = ips.last().cloned().unwrap_or_default();
    direct_result(client_ip, ips, outbound_xff, protocol, resolved_host)
}

pub fn evaluate<'a, I>(
    policy: &CompiledTrustProxy,
    remote_addr: Option<&str>,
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
            input.host.get_or_insert(value);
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
    evaluate_raw(policy, &input)
}

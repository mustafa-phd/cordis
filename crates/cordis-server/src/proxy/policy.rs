//! Compiled proxy forwarding policy with target containment and encoded-separator escape guards.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};
use url::{Host, Url};

use super::config::{ProxyConfig, ProxyError, is_scheme_only};
use super::headers::RESERVED_REQUEST_HEADERS;

/// Compiled target matching mode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TargetKind {
    /// Empty target: any HTTP(S)/WS(S) URL is permitted.
    Any,
    /// Scheme-only target (e.g. `"http"` or `"https"`).
    Scheme(String),
    /// URL prefix target with both raw and encoded-separator-decoded containment prefixes.
    Prefix {
        base_href: String,
        decoded_base_href: String,
    },
}

/// Compiled forwarding policy derived from [`ProxyConfig`], serializable via `postcard`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    pub target: String,
    pub target_kind: TargetKind,
    pub isolate_origin: bool,
    pub allow_private_targets: bool,
    /// Lowercase `output_header -> input_source_header`.
    pub header_sources: BTreeMap<String, String>,
    /// Lowercase incoming headers excluded from direct passthrough.
    pub skip_passthrough: BTreeSet<String>,
}

impl Policy {
    /// Validates `config` and compiles a [`Policy`].
    pub fn new(config: &ProxyConfig) -> Result<Self, ProxyError> {
        config.validate()?;

        let target_kind = if config.target.is_empty() {
            TargetKind::Any
        } else if is_scheme_only(&config.target) {
            let scheme = config.target[..config.target.len() - 1].to_ascii_lowercase();
            TargetKind::Scheme(scheme)
        } else {
            let base = Url::parse(&config.target)
                .map_err(|_| ProxyError::InvalidTarget(config.target.clone()))?;
            let decoded_base_href = decode_separator_url(&base)
                .ok_or_else(|| ProxyError::InvalidTarget(config.target.clone()))?;
            TargetKind::Prefix {
                base_href: base.as_str().to_owned(),
                decoded_base_href,
            }
        };

        let mut header_sources = BTreeMap::new();
        for (name, source) in &config.request_headers {
            let output = name.to_ascii_lowercase();
            let input = source.to_ascii_lowercase();
            if RESERVED_REQUEST_HEADERS.contains(&output.as_str()) {
                return Err(ProxyError::ReservedHeaderMapping {
                    name: name.clone(),
                    source: source.clone(),
                    reserved: output,
                });
            }
            if RESERVED_REQUEST_HEADERS.contains(&input.as_str()) {
                return Err(ProxyError::ReservedHeaderMapping {
                    name: name.clone(),
                    source: source.clone(),
                    reserved: input,
                });
            }
            if input == "cookie" && config.isolate_origin {
                return Err(ProxyError::IsolatedCookieMapping {
                    name: name.clone(),
                    source: source.clone(),
                });
            }
            header_sources.insert(output, input);
        }

        let mut skip_passthrough = BTreeSet::new();
        for (k, v) in &header_sources {
            skip_passthrough.insert(k.clone());
            skip_passthrough.insert(v.clone());
        }
        if config.isolate_origin {
            skip_passthrough.insert("cookie".to_owned());
        }

        Ok(Self {
            target: config.target.clone(),
            target_kind,
            isolate_origin: config.isolate_origin,
            allow_private_targets: config.allow_private_targets,
            header_sources,
            skip_passthrough,
        })
    }

    /// Returns `true` if `url` lies under this policy's target, including after decoding
    /// percent-encoded path separators (`%2f`/`%5c`) and dot segments (`%2e` and nested `%25`
    /// encodings) to block traversal escapes, and enforcing the private-IP SSRF guard for
    /// [`TargetKind::Any`] and [`TargetKind::Scheme`] when `allow_private_targets` is `false`.
    pub fn contains(&self, url: &Url) -> bool {
        match &self.target_kind {
            TargetKind::Any => self.allow_private_targets || !is_blocked_url_host(url),
            TargetKind::Scheme(scheme) => {
                url.scheme() == scheme && (self.allow_private_targets || !is_blocked_url_host(url))
            }
            TargetKind::Prefix {
                base_href,
                decoded_base_href,
            } => {
                if !url.as_str().starts_with(base_href) {
                    return false;
                }
                match decode_separator_url(url) {
                    Some(decoded) => decoded.starts_with(decoded_base_href),
                    None => false,
                }
            }
        }
    }

    /// Resolves an incoming request's raw `req_path` and `req_url` under `prefix` against this
    /// policy, verifying containment and that the resolved scheme is in `allowed_schemes`.
    pub fn locate(
        &self,
        req_path: &str,
        req_url: &str,
        prefix: &str,
        allowed_schemes: &[&str],
    ) -> Option<Url> {
        let stripped = req_path
            .strip_prefix(prefix)
            .unwrap_or(req_path)
            .strip_prefix('/')
            .unwrap_or_else(|| req_path.strip_prefix(prefix).unwrap_or(req_path));
        let suffix = req_url.get(req_path.len()..).unwrap_or("");
        let candidate = format!("{}{}{}", self.target, stripped, suffix);
        let url = Url::parse(&candidate).ok()?;
        if self.contains(&url) && allowed_schemes.contains(&url.scheme()) {
            Some(url)
        } else {
            None
        }
    }

    /// Serializes this policy to binary `postcard` format.
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        cordis_core::encode_postcard(self)
    }

    /// Deserializes a [`Policy`] from binary `postcard` bytes.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        cordis_core::decode_postcard(bytes)
    }
}

/// Replaces percent-encoded path separators (`%2f`, `%5c`) and dot characters (`%2e`),
/// including iteratively `%25`-encoded sequences (e.g. `%252e`, `%252f`, `%255c`),
/// in a single bounded linear pass without regexes.
pub fn replace_encoded_separators(pathname: &str) -> String {
    let bytes = pathname.as_bytes();
    let mut out = String::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            // Advance past any chained `%25` (percent-encoded `%`) prefixes in one linear step.
            let mut j = i + 1;
            while j + 1 < bytes.len() && bytes[j] == b'2' && bytes[j + 1] == b'5' {
                j += 2;
            }
            if j + 1 < bytes.len() {
                let b1 = bytes[j];
                let b2 = bytes[j + 1];
                let is_2f = b1 == b'2' && (b2 == b'f' || b2 == b'F');
                let is_5c = b1 == b'5' && (b2 == b'c' || b2 == b'C');
                let is_2e = b1 == b'2' && (b2 == b'e' || b2 == b'E');
                if is_2f || is_5c {
                    out.push('/');
                    i = j + 2;
                    continue;
                }
                if is_2e {
                    out.push('.');
                    i = j + 2;
                    continue;
                }
            }
            // Not a target separator or dot encoding: copy the scanned prefix verbatim so
            // every byte is visited at most once (strict O(n)).
            out.push_str(&pathname[i..j]);
            i = j;
            continue;
        }
        let ch = pathname[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Returns `true` if `ip` belongs to a private, loopback, link-local/metadata, CGNAT,
/// unspecified, multicast, or broadcast range (O(1) bitmask classification).
#[inline]
pub fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_ipv4(v4),
        IpAddr::V6(v6) => is_private_ipv6(v6),
    }
}

/// Returns `true` if `ip` is a blocked IPv4 SSRF target (O(1) bitmask check):
/// loopback (`127.0.0.0/8`), RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`),
/// link-local / cloud metadata (`169.254.0.0/16`), CGNAT (`100.64.0.0/10`),
/// unspecified (`0.0.0.0/8`), multicast (`224.0.0.0/4`), or broadcast (`255.255.255.255`).
#[inline]
pub const fn is_private_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, d] = ip.octets();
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
        // 192.168.0.0/16 (RFC 1918)
        || (a == 192 && b == 168)
        // 224.0.0.0/4 (multicast)
        || (a & 0xf0) == 224
        // 255.255.255.255 (broadcast)
        || (a == 255 && b == 255 && c == 255 && d == 255)
}

/// Returns `true` if `ip` is a blocked IPv6 SSRF target (O(1) bitmask check):
/// loopback (`::1`), unspecified (`::`), unique local (`fc00::/7`), link-local (`fe80::/10`),
/// multicast (`ff00::/8`), or IPv4-mapped IPv6 (`::ffff:0:0/96`) wrapping a blocked IPv4 address.
#[inline]
pub const fn is_private_ipv6(ip: Ipv6Addr) -> bool {
    let segs = ip.segments();
    // :: (unspecified) or ::1 (loopback)
    if segs[0] == 0
        && segs[1] == 0
        && segs[2] == 0
        && segs[3] == 0
        && segs[4] == 0
        && segs[5] == 0
        && segs[6] == 0
        && segs[7] <= 1
    {
        return true;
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
    // fc00::/7 (unique local)
    if (segs[0] & 0xfe00) == 0xfc00 {
        return true;
    }
    // fe80::/10 (link-local)
    if (segs[0] & 0xffc0) == 0xfe80 {
        return true;
    }
    // ff00::/8 (multicast)
    (segs[0] & 0xff00) == 0xff00
}

/// Returns `true` if `domain` is `localhost` or a `*.localhost` subdomain (case-insensitive).
#[inline]
pub(crate) fn is_blocked_hostname(domain: &str) -> bool {
    let host = domain.trim_end_matches('.');
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    const SUFFIX: &str = ".localhost";
    host.len() > SUFFIX.len() && host[host.len() - SUFFIX.len()..].eq_ignore_ascii_case(SUFFIX)
}

fn is_blocked_url_host(url: &Url) -> bool {
    match url.host() {
        Some(Host::Ipv4(v4)) => is_private_ipv4(v4),
        Some(Host::Ipv6(v6)) => is_private_ipv6(v6),
        Some(Host::Domain(domain)) => is_blocked_hostname(domain),
        None => true,
    }
}

fn decode_separator_url(url: &Url) -> Option<String> {
    let origin = url.origin().ascii_serialization();
    if origin == "null" {
        return None;
    }
    let decoded_path = replace_encoded_separators(url.path());
    let reparsed = Url::parse(&format!("{origin}{decoded_path}")).ok()?;
    Some(reparsed.as_str().to_owned())
}

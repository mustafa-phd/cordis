//! Zero-regex RFC 7239 `Forwarded` and `X-Forwarded-*` parser and evaluator.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use super::ip::{is_valid_port, parse_ip};
use super::policy::CompiledTrustProxy;

/// Borrowed input for zero-overhead native Rust evaluation.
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

/// Serializable evaluation request sent over binary `postcard` across the WASM boundary.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForwardedEvalRequest {
    pub policy_handle: u32,
    pub remote_addr: Option<String>,
    pub encrypted: bool,
    pub host: Option<String>,
    pub forwarded: Vec<String>,
    pub x_forwarded_for: Vec<String>,
    pub x_forwarded_host: Vec<String>,
    pub x_forwarded_proto: Vec<String>,
}

/// Resolved request client metadata and sanitized outbound proxy headers.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForwardedEvalResult {
    /// Resolved client IP address (normalized, or empty if no valid peer address was supplied).
    pub ip: String,
    /// Evaluated IP chain ordered from closest-to-server (`remote_addr`) to furthest trusted boundary (`ip`).
    /// Empty when `trustProxy` is disabled (`CompiledTrustProxy::None`).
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
                            // Preserve valid UTF-8 characters.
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
        if inner.is_empty() || inner.parse::<std::net::Ipv6Addr>().is_err() {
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
///
/// Walking right-to-left prevents a client from spoofing leftmost entries when fewer
/// hops are trusted than values present.
#[inline]
fn select_hop_value<'a>(values: &'a [&'a str], trusted_hops: usize) -> Option<&'a str> {
    if values.is_empty() || trusted_hops == 0 {
        return None;
    }
    let idx = values.len().saturating_sub(trusted_hops);
    Some(values[idx])
}

/// Evaluate forwarded headers against a compiled trust-proxy policy.
pub fn evaluate_raw(
    policy: &CompiledTrustProxy,
    input: &ForwardedInput<'_>,
) -> ForwardedEvalResult {
    let base_proto = if input.encrypted { "https" } else { "http" };
    let base_host = input.host.and_then(sanitize_host);

    let peer_ip: Option<IpAddr> = input.remote_addr.and_then(parse_ip);
    let peer_str = peer_ip.map(|ip| ip.to_string());

    // Fast path: trustProxy is disabled (`CompiledTrustProxy::None`).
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

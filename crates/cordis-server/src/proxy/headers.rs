//! Hop-by-hop header filtering, `request_headers` remapping, `isolate_origin` response
//! hardening, and WebSocket close-code sanitization.

use std::borrow::Cow;
use std::collections::BTreeSet;

use cordis_http::{HeaderPatch, HttpHeaders};

use crate::Headers;

pub use crate::http_util::HOP_BY_HOP_HEADERS;

use super::policy::Policy;

/// Request headers reserved by the proxy (hop-by-hop + `host` + `expect`).
pub const RESERVED_REQUEST_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "host",
    "expect",
];

/// Request headers stripped when forwarding a WebSocket handshake upstream.
pub const WS_HANDSHAKE_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "host",
    "expect",
    "sec-websocket-key",
    "sec-websocket-version",
    "sec-websocket-extensions",
    "sec-websocket-accept",
    "content-length",
];

/// Upstream response headers stripped before forwarding to the downstream client.
pub const RESERVED_RESPONSE_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "content-encoding",
    "content-length",
];

const STACK_CONN_TOKENS: usize = 16;

#[derive(Clone, Copy)]
enum ReservedKind<'a> {
    Request,
    WsHandshake,
    Response,
    Custom(&'a [&'a str]),
}

impl<'a> ReservedKind<'a> {
    #[inline]
    fn from_slice(reserved: &'a [&'a str]) -> Self {
        if std::ptr::eq(reserved, RESERVED_REQUEST_HEADERS) {
            Self::Request
        } else if std::ptr::eq(reserved, WS_HANDSHAKE_HEADERS) {
            Self::WsHandshake
        } else if std::ptr::eq(reserved, RESERVED_RESPONSE_HEADERS) {
            Self::Response
        } else {
            Self::Custom(reserved)
        }
    }

    #[inline]
    fn contains_lower(self, lower_name: &str) -> bool {
        match self {
            Self::Request => matches!(
                lower_name,
                "connection"
                    | "keep-alive"
                    | "proxy-authenticate"
                    | "proxy-authorization"
                    | "proxy-connection"
                    | "te"
                    | "trailer"
                    | "transfer-encoding"
                    | "upgrade"
                    | "host"
                    | "expect"
            ),
            Self::WsHandshake => matches!(
                lower_name,
                "connection"
                    | "keep-alive"
                    | "proxy-authenticate"
                    | "proxy-authorization"
                    | "proxy-connection"
                    | "te"
                    | "trailer"
                    | "transfer-encoding"
                    | "upgrade"
                    | "host"
                    | "expect"
                    | "sec-websocket-key"
                    | "sec-websocket-version"
                    | "sec-websocket-extensions"
                    | "sec-websocket-accept"
                    | "content-length"
            ),
            Self::Response => matches!(
                lower_name,
                "connection"
                    | "keep-alive"
                    | "proxy-authenticate"
                    | "proxy-authorization"
                    | "proxy-connection"
                    | "te"
                    | "trailer"
                    | "transfer-encoding"
                    | "upgrade"
                    | "content-encoding"
                    | "content-length"
            ),
            Self::Custom(list) => list.iter().any(|r| r.eq_ignore_ascii_case(lower_name)),
        }
    }
}

struct BlockedHeaderFilter<'a> {
    reserved: ReservedKind<'a>,
    conn_stack: [&'a str; STACK_CONN_TOKENS],
    conn_stack_len: usize,
    conn_overflow: Vec<&'a str>,
}

impl<'a> BlockedHeaderFilter<'a> {
    fn new<I>(headers: I, reserved: &'a [&'a str]) -> Self
    where
        I: IntoIterator<Item = (&'a str, &'a str)>,
    {
        let mut filter = Self {
            reserved: ReservedKind::from_slice(reserved),
            conn_stack: [""; STACK_CONN_TOKENS],
            conn_stack_len: 0,
            conn_overflow: Vec::new(),
        };
        for (name, value) in headers {
            if name.eq_ignore_ascii_case("connection") {
                for token in value.split(',') {
                    let trimmed = token.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    if filter.conn_stack_len < STACK_CONN_TOKENS {
                        filter.conn_stack[filter.conn_stack_len] = trimmed;
                        filter.conn_stack_len += 1;
                    } else {
                        filter.conn_overflow.push(trimmed);
                    }
                }
            }
        }
        filter
    }

    #[inline]
    fn is_blocked_lower(&self, lower_name: &str) -> bool {
        if self.reserved.contains_lower(lower_name) {
            return true;
        }
        if self.conn_stack_len > 0
            && self.conn_stack[..self.conn_stack_len]
                .iter()
                .any(|t| t.eq_ignore_ascii_case(lower_name))
        {
            return true;
        }
        !self.conn_overflow.is_empty()
            && self
                .conn_overflow
                .iter()
                .any(|t| t.eq_ignore_ascii_case(lower_name))
    }
}

#[inline]
fn to_lower_cow(name: &str) -> Cow<'_, str> {
    if name.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(name.to_ascii_lowercase())
    } else {
        Cow::Borrowed(name)
    }
}

/// Computes the set of lowercase header names blocked from forwarding, combining `reserved`
/// with every non-empty token listed in any `Connection` header.
pub fn get_blocked_headers<'a, I>(headers: I, reserved: &[&str]) -> BTreeSet<String>
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    crate::http_util::collect_blocked_headers(headers, reserved)
}

/// Builds the outgoing upstream request headers as a [`HeaderPatch`] by stripping hop-by-hop
/// and reserved headers, respecting `policy.skip_passthrough`, and applying `policy.header_sources`.
pub fn forward_request_headers(
    incoming: &Headers,
    policy: &Policy,
    reserved: &[&str],
) -> HeaderPatch {
    let blocked = BlockedHeaderFilter::new(incoming.iter(), reserved);
    let mut patch = HeaderPatch::new();
    // `Headers::iter()` always yields lowercase header names.
    for (name, value) in incoming.iter() {
        if !blocked.is_blocked_lower(name) && !policy.skip_passthrough.contains(name) {
            patch = patch.append(name, value);
        }
    }
    // Read all mappings from the original request so their order has no effect.
    for (output, source) in &policy.header_sources {
        if blocked.is_blocked_lower(output) || blocked.is_blocked_lower(source) {
            continue;
        }
        if let Some(value) = incoming.get_cow(source) {
            patch = patch.set(output.clone(), value.into_owned());
        }
    }
    patch
}

/// Filters upstream response headers, stripping hop-by-hop/reserved headers and applying
/// `isolate_origin` hardening (`Cookie`/`Set-Cookie`/`Clear-Site-Data` removal, CSP sandbox,
/// and `x-content-type-options: nosniff`).
pub fn filter_response_headers(upstream: &HttpHeaders, isolate_origin: bool) -> Headers {
    let blocked = BlockedHeaderFilter::new(upstream.iter(), RESERVED_RESPONSE_HEADERS);
    let mut headers = Headers::new();
    for (name, value) in upstream.iter() {
        let lower = to_lower_cow(name);
        if !blocked.is_blocked_lower(&lower) {
            headers.append(lower.into_owned(), value);
        }
    }
    if isolate_origin {
        headers.delete("set-cookie");
        headers.delete("clear-site-data");
        headers.append("content-security-policy", "sandbox");
        headers.set("x-content-type-options", "nosniff");
    }
    headers
}

/// Sanitizes a WebSocket close status code so only `1000` or `3000..=4999` are sent to the peer
/// (RFC 6455 / WHATWG WebSocket `close()` rejects reserved codes like `1005`, `1006`, `1015`).
#[inline]
pub const fn sanitize_ws_close_code(code: u16) -> u16 {
    if code == 1000 || (code >= 3000 && code <= 4999) {
        code
    } else {
        1000
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::ProxyConfig;

    #[test]
    fn blocked_header_filter_handles_more_than_16_connection_tokens() {
        let mut tokens = Vec::new();
        let mut incoming = Headers::new();
        for i in 0..20 {
            let name = format!("X-Hop-{i}");
            tokens.push(name.clone());
            incoming.append(name, format!("v{i}"));
        }
        incoming.set("Connection", tokens.join(", "));
        incoming.set("X-Keep", "kept");

        let policy = Policy::new(&ProxyConfig::new("http://127.0.0.1:8080/")).unwrap();
        let patch = forward_request_headers(&incoming, &policy, RESERVED_REQUEST_HEADERS);
        let merged = cordis_http::merge_headers([&patch]);
        for i in 0..20 {
            assert!(
                merged.get(&format!("x-hop-{i}")).is_none(),
                "x-hop-{i} should be stripped via Connection header"
            );
        }
        assert_eq!(merged.get("x-keep"), Some("kept"));
    }
}

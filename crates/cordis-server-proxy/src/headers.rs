//! Hop-by-hop header filtering, `request_headers` remapping, `isolate_origin` response
//! hardening, and WebSocket close-code sanitization.

use std::collections::BTreeSet;

use cordis_http::{HeaderPatch, HttpHeaders};
use cordis_server::{ForwardedEvalResult, Headers};

use crate::policy::Policy;

/// Incoming forwarded headers that are never passed through verbatim and are instead
/// sanitized/recomputed from the server's `trust_proxy` evaluation.
pub const FORWARDED_HEADERS: &[&str] = &[
    "forwarded",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
];

/// RFC 9110 hop-by-hop headers stripped on proxy hops.
pub const HOP_BY_HOP_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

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

/// Computes the set of lowercase header names blocked from forwarding, combining `reserved`
/// with every non-empty token listed in any `Connection` header.
pub fn get_blocked_headers<'a, I>(headers: I, reserved: &[&str]) -> BTreeSet<String>
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    let mut blocked: BTreeSet<String> = reserved.iter().map(|s| (*s).to_owned()).collect();
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("connection") {
            for token in value.split(',') {
                let trimmed = token.trim().to_ascii_lowercase();
                if !trimmed.is_empty() {
                    blocked.insert(trimmed);
                }
            }
        }
    }
    blocked
}

/// Builds the outgoing upstream request headers as a [`HeaderPatch`] by stripping hop-by-hop,
/// reserved, and untrusted forwarded headers, respecting `policy.skip_passthrough`, and applying
/// `policy.header_sources`.
pub fn forward_request_headers(
    incoming: &Headers,
    policy: &Policy,
    reserved: &[&str],
) -> HeaderPatch {
    forward_request_headers_with_forwarded(incoming, policy, reserved, None)
}

/// Builds the outgoing upstream request headers as a [`HeaderPatch`], stripping untrusted incoming
/// `Forwarded` / `X-Forwarded-*` headers and writing sanitized `X-Forwarded-For`,
/// `X-Forwarded-Host`, and `X-Forwarded-Proto` from `forwarded` when provided.
pub fn forward_request_headers_with_forwarded(
    incoming: &Headers,
    policy: &Policy,
    reserved: &[&str],
    forwarded: Option<&ForwardedEvalResult>,
) -> HeaderPatch {
    let blocked = get_blocked_headers(incoming.iter(), reserved);
    let mut patch = HeaderPatch::new();
    for (name, value) in incoming.iter() {
        let lower = name.to_ascii_lowercase();
        if !blocked.contains(&lower)
            && !policy.skip_passthrough.contains(&lower)
            && !FORWARDED_HEADERS.contains(&lower.as_str())
        {
            patch = patch.set(lower, value);
        }
    }
    // Read all mappings from the original request so their order has no effect.
    for (output, source) in &policy.header_sources {
        if blocked.contains(output) || blocked.contains(source) {
            continue;
        }
        if let Some(value) = incoming.get(source) {
            patch = patch.set(output.clone(), value);
        }
    }
    if let Some(info) = forwarded {
        if let Some(ref xff) = info.outbound_x_forwarded_for {
            if !xff.is_empty() {
                patch = patch.set("x-forwarded-for", xff.clone());
            }
        }
        if let Some(ref xfh) = info.outbound_x_forwarded_host {
            if !xfh.is_empty() {
                patch = patch.set("x-forwarded-host", xfh.clone());
            }
        }
        if !info.outbound_x_forwarded_proto.is_empty() {
            patch = patch.set("x-forwarded-proto", info.outbound_x_forwarded_proto.clone());
        }
    }
    patch
}

/// Filters upstream response headers, stripping hop-by-hop/reserved headers and applying
/// `isolate_origin` hardening (`Cookie`/`Set-Cookie`/`Clear-Site-Data` removal, CSP sandbox,
/// and `x-content-type-options: nosniff`).
pub fn filter_response_headers(upstream: &HttpHeaders, isolate_origin: bool) -> Headers {
    let blocked = get_blocked_headers(upstream.iter(), RESERVED_RESPONSE_HEADERS);
    let mut headers = Headers::new();
    for (name, value) in upstream.iter() {
        let lower = name.to_ascii_lowercase();
        if !blocked.contains(&lower) {
            headers.append(lower, value);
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

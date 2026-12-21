use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hash, Hasher};
use std::io::Read as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use cordis_core::integrity::blake3_hash;
use cordis_wasm_host::manifest::constant_time_eq_32;
use ntex::web;

use crate::protocol::POSTCARD_CONTENT_TYPE;

use super::{HMR_EVENTS_ROUTE, HMR_SESSION_COOKIE_NAME};

/// Upper bounds for O(1) bounded-memory HTTP header validation.
const MAX_HOST_HEADER_BYTES: usize = 128;
const MAX_ORIGIN_HEADER_BYTES: usize = 128;
const MAX_REFERER_HEADER_BYTES: usize = 2048;
const MAX_SEC_FETCH_SITE_BYTES: usize = 32;
const MAX_AUTHORIZATION_HEADER_BYTES: usize = 4096;
const MAX_CONTENT_TYPE_HEADER_BYTES: usize = 256;
const MAX_COOKIE_HEADER_BYTES: usize = 4096;
const MAX_COOKIE_PAIRS: usize = 64;

static TOKEN_FALLBACK_SEQ: AtomicU64 = AtomicU64::new(1);

pub(super) fn generate_ephemeral_token() -> String {
    let mut bytes = [0u8; 32];
    if std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut bytes))
        .is_ok()
    {
        return encode_hex_32(&bytes);
    }

    // Fallback for platforms without `/dev/urandom`: combine 8 independent OS-seeded
    // `RandomState` hashers with timestamp, PID, and a monotonic counter, then whiten via BLAKE3.
    let mut entropy = [0u8; 64];
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id();
    let seq = TOKEN_FALLBACK_SEQ.fetch_add(1, Ordering::Relaxed);
    for (idx, chunk) in entropy.as_chunks_mut::<8>().0.iter_mut().enumerate() {
        let mut hasher = RandomState::new().build_hasher();
        idx.hash(&mut hasher);
        nanos.hash(&mut hasher);
        pid.hash(&mut hasher);
        seq.hash(&mut hasher);
        *chunk = hasher.finish().to_le_bytes();
    }
    let digest = blake3_hash(&entropy);
    encode_hex_32(digest.as_bytes())
}

fn encode_hex_32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum HmrCookieError {
    InvalidValue,
}

/// Returns `true` if `b` is an RFC 6265 `cookie-octet`.
#[inline]
const fn is_cookie_octet(b: u8) -> bool {
    matches!(b, 0x21 | 0x23..=0x2B | 0x2D..=0x3A | 0x3C..=0x5B | 0x5D..=0x7E)
}

/// Formats the `SameSite=Strict`, `HttpOnly`, `Path=/hmr/events` session cookie carrying
/// the ephemeral HMR token after single-pass RFC 6265 `cookie-octet` validation.
pub(super) fn format_hmr_session_cookie(token: &str) -> Result<String, HmrCookieError> {
    if !token.bytes().all(is_cookie_octet) {
        return Err(HmrCookieError::InvalidValue);
    }
    let mut out = String::with_capacity(
        HMR_SESSION_COOKIE_NAME.len() + token.len() + HMR_EVENTS_ROUTE.len() + 36,
    );
    out.push_str(HMR_SESSION_COOKIE_NAME);
    out.push('=');
    out.push_str(token);
    out.push_str("; Path=");
    out.push_str(HMR_EVENTS_ROUTE);
    out.push_str("; HttpOnly; SameSite=Strict");
    Ok(out)
}

/// Constant-time token verification using BLAKE3 digests.
pub(super) fn verify_token_constant_time(
    expected_token: &str,
    expected_digest: &[u8; 32],
    provided: &str,
) -> bool {
    if expected_token.is_empty() || provided.is_empty() {
        return false;
    }
    let provided_digest = blake3_hash(provided.as_bytes());
    constant_time_eq_32(expected_digest, provided_digest.as_bytes())
}

/// Validates `Authorization: Bearer <token>` in constant time.
pub(super) fn has_valid_bearer_token(
    req: &web::HttpRequest,
    expected_token: &str,
    expected_digest: &[u8; 32],
) -> bool {
    let Some(raw) = single_header_str(req, "authorization", MAX_AUTHORIZATION_HEADER_BYTES) else {
        return false;
    };
    let trimmed = raw.trim();
    let Some(provided) = strip_ascii_prefix_ignore_case(trimmed, "bearer ") else {
        return false;
    };
    verify_token_constant_time(expected_token, expected_digest, provided)
}

/// Validates the `SameSite=Strict` HMR session cookie from `Cookie` headers using bounded
/// zero-allocation, zero-regex scanning and constant-time BLAKE3 comparison.
pub(super) fn has_valid_session_cookie(
    req: &web::HttpRequest,
    expected_token: &str,
    expected_digest: &[u8; 32],
) -> bool {
    if expected_token.is_empty() {
        return false;
    }
    let Some(provided) = extract_session_cookie_from_headers(req) else {
        return false;
    };
    verify_token_constant_time(expected_token, expected_digest, provided)
}

fn extract_session_cookie_from_headers(req: &web::HttpRequest) -> Option<&str> {
    let mut total_bytes = 0usize;
    let mut total_pairs = 0usize;

    for value in req.headers().get_all("cookie") {
        let len = value.as_bytes().len();
        total_bytes = total_bytes.saturating_add(len);
        if total_bytes > MAX_COOKIE_HEADER_BYTES {
            return None;
        }
        let raw = value.to_str().ok()?;
        if let Some(found) =
            scan_cookie_header_for_name(raw, HMR_SESSION_COOKIE_NAME, &mut total_pairs)
        {
            return Some(found);
        }
        if total_pairs > MAX_COOKIE_PAIRS {
            return None;
        }
    }
    None
}

/// Scans a single `Cookie` header value in O(min(len, MAX_COOKIE_HEADER_BYTES)) time with zero
/// regular expressions and zero heap allocations, returning the first value matching `target_name`.
fn scan_cookie_header_for_name<'a>(
    header: &'a str,
    target_name: &str,
    pair_count: &mut usize,
) -> Option<&'a str> {
    if header.len() > MAX_COOKIE_HEADER_BYTES {
        return None;
    }
    for segment in header.split(';') {
        *pair_count = pair_count.saturating_add(1);
        if *pair_count > MAX_COOKIE_PAIRS {
            return None;
        }
        let Some((raw_name, raw_val)) = segment.split_once('=') else {
            continue;
        };
        let name = trim_ascii_ows(raw_name);
        if name == target_name {
            let mut val = trim_ascii_ows(raw_val);
            if val.len() >= 2 && val.starts_with('"') && val.ends_with('"') {
                val = &val[1..val.len() - 1];
            }
            return Some(val);
        }
    }
    None
}

#[inline]
fn trim_ascii_ows(s: &str) -> &str {
    s.trim_matches(|c: char| c == ' ' || c == '\t')
}

/// Extracts a single bounded-length UTF-8 header value; returns `None` if absent, duplicated,
/// oversized, or non-UTF-8.
fn single_header_str<'a>(
    req: &'a web::HttpRequest,
    name: &str,
    max_bytes: usize,
) -> Option<&'a str> {
    let mut iter = req.headers().get_all(name);
    let value = iter.next()?;
    if iter.next().is_some() {
        return None;
    }
    if value.as_bytes().len() > max_bytes {
        return None;
    }
    value.to_str().ok()
}

pub(super) fn has_valid_loopback_host(req: &web::HttpRequest) -> bool {
    let Some(raw) = single_header_str(req, "host", MAX_HOST_HEADER_BYTES) else {
        return false;
    };
    is_loopback_authority(raw.trim())
}

pub(super) fn has_valid_sec_fetch_site(req: &web::HttpRequest) -> bool {
    for value in req.headers().get_all("sec-fetch-site") {
        if value.as_bytes().len() > MAX_SEC_FETCH_SITE_BYTES {
            return false;
        }
        let Ok(raw) = value.to_str() else {
            return false;
        };
        if !is_allowed_sec_fetch_site(raw.trim()) {
            return false;
        }
    }
    true
}

/// Validates `Sec-Fetch-Site` for read-only HMR client/SSE endpoints (`GET /hmr/client.js`,
/// `GET /hmr/events`). Permits `same-origin` and `none` unconditionally, and permits `same-site`
/// only when at least one `Origin` or `Referer` header confirms a validated loopback origin.
pub(super) fn has_valid_read_sec_fetch_site(req: &web::HttpRequest) -> bool {
    let mut saw_same_site = false;
    for value in req.headers().get_all("sec-fetch-site") {
        if value.as_bytes().len() > MAX_SEC_FETCH_SITE_BYTES {
            return false;
        }
        let Ok(raw) = value.to_str() else {
            return false;
        };
        let trimmed = raw.trim();
        if is_allowed_sec_fetch_site(trimmed) {
            continue;
        }
        if trimmed.eq_ignore_ascii_case("same-site") {
            saw_same_site = true;
            continue;
        }
        return false;
    }
    if saw_same_site {
        has_confirmed_loopback_origin_or_referer(req)
    } else {
        true
    }
}

fn has_confirmed_loopback_origin_or_referer(req: &web::HttpRequest) -> bool {
    let has_origin = req.headers().contains_key("origin");
    let has_referer = req.headers().contains_key("referer");
    (has_origin || has_referer) && has_valid_origin(req) && has_valid_referer(req)
}

pub(super) fn has_valid_origin(req: &web::HttpRequest) -> bool {
    for value in req.headers().get_all("origin") {
        if value.as_bytes().len() > MAX_ORIGIN_HEADER_BYTES {
            return false;
        }
        let Ok(raw) = value.to_str() else {
            return false;
        };
        if !is_valid_loopback_origin(raw.trim()) {
            return false;
        }
    }
    true
}

pub(super) fn has_valid_referer(req: &web::HttpRequest) -> bool {
    for value in req.headers().get_all("referer") {
        if value.as_bytes().len() > MAX_REFERER_HEADER_BYTES {
            return false;
        }
        let Ok(raw) = value.to_str() else {
            return false;
        };
        if !is_valid_loopback_referer(raw.trim()) {
            return false;
        }
    }
    true
}

/// Returns the trimmed loopback `Origin` header value when a single valid loopback `Origin`
/// header is present (used to echo `Access-Control-Allow-Origin` on credentialed SSE responses).
pub(super) fn validated_loopback_origin(req: &web::HttpRequest) -> Option<&str> {
    let raw = single_header_str(req, "origin", MAX_ORIGIN_HEADER_BYTES)?;
    let trimmed = raw.trim();
    if is_valid_loopback_origin(trimmed) {
        Some(trimmed)
    } else {
        None
    }
}

pub(super) fn has_valid_postcard_content_type(req: &web::HttpRequest) -> bool {
    let Some(raw) = single_header_str(req, "content-type", MAX_CONTENT_TYPE_HEADER_BYTES) else {
        return false;
    };
    raw.split(';')
        .next()
        .unwrap_or("")
        .trim()
        .eq_ignore_ascii_case(POSTCARD_CONTENT_TYPE)
}

fn is_allowed_sec_fetch_site(value: &str) -> bool {
    value.eq_ignore_ascii_case("same-origin") || value.eq_ignore_ascii_case("none")
}

fn is_valid_loopback_origin(origin: &str) -> bool {
    let authority = if let Some(rest) = strip_ascii_prefix_ignore_case(origin, "http://") {
        rest
    } else if let Some(rest) = strip_ascii_prefix_ignore_case(origin, "https://") {
        rest
    } else {
        return false;
    };
    is_loopback_authority(authority)
}

fn is_valid_loopback_referer(referer: &str) -> bool {
    let rest = if let Some(rest) = strip_ascii_prefix_ignore_case(referer, "http://") {
        rest
    } else if let Some(rest) = strip_ascii_prefix_ignore_case(referer, "https://") {
        rest
    } else {
        return false;
    };
    let scan_limit = rest.len().min(MAX_HOST_HEADER_BYTES + 1);
    let authority_end = rest.as_bytes()[..scan_limit]
        .iter()
        .position(|&b| matches!(b, b'/' | b'?' | b'#'))
        .unwrap_or(rest.len());
    is_loopback_authority(&rest[..authority_end])
}

/// Validates a loopback `host[:port]` authority (`127.0.0.1`, `localhost`, or `[::1]`) in O(1)
/// time with zero regular expressions.
fn is_loopback_authority(authority: &str) -> bool {
    if authority.is_empty() || authority.len() > MAX_HOST_HEADER_BYTES {
        return false;
    }

    if authority.starts_with('[') {
        if authority == "[::1]" {
            return true;
        }
        if let Some(port) = authority.strip_prefix("[::1]:") {
            return is_valid_port(port);
        }
        return false;
    }

    let (host, port_opt) = match authority.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };

    let is_loopback_host = host == "127.0.0.1" || host.eq_ignore_ascii_case("localhost");
    if !is_loopback_host {
        return false;
    }

    match port_opt {
        Some(port) => is_valid_port(port),
        None => true,
    }
}

fn is_valid_port(port: &str) -> bool {
    !port.is_empty()
        && port.len() <= 5
        && port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u16>().is_ok_and(|p| p > 0)
}

fn strip_ascii_prefix_ignore_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() < prefix.len() || !s.is_char_boundary(prefix.len()) {
        return None;
    }
    let (head, tail) = s.split_at(prefix.len());
    if head.eq_ignore_ascii_case(prefix) {
        Some(tail)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ephemeral_tokens_are_64_hex_chars_and_unique() {
        let t1 = generate_ephemeral_token();
        let t2 = generate_ephemeral_token();
        assert_eq!(t1.len(), 64);
        assert_eq!(t2.len(), 64);
        assert!(t1.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        assert!(t2.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        assert_ne!(t1, t2);
    }

    #[test]
    fn loopback_authority_accepts_only_loopback_hosts_and_valid_ports() {
        for valid in [
            "127.0.0.1",
            "127.0.0.1:80",
            "127.0.0.1:65535",
            "localhost",
            "LOCALHOST",
            "localhost:3000",
            "[::1]",
            "[::1]:8080",
        ] {
            assert!(
                is_loopback_authority(valid),
                "expected loopback authority to be accepted: {valid}"
            );
        }

        for invalid in [
            "",
            "0.0.0.0",
            "127.0.0.2",
            "evil.example",
            "evil.example:8080",
            "localhost.evil.example",
            "127.0.0.1.evil.example",
            "127.0.0.1@evil.example",
            "user@127.0.0.1",
            "127.0.0.1:",
            "127.0.0.1:0",
            "127.0.0.1:65536",
            "127.0.0.1:abc",
            "127.0.0.1:80:80",
            "127.0.0.1:80/path",
            "::1",
            "[::1]:",
            "[::1]:0",
            "[::1]:99999",
            "[::2]",
        ] {
            assert!(
                !is_loopback_authority(invalid),
                "expected non-loopback or malformed authority to be rejected: {invalid}"
            );
        }
    }

    #[test]
    fn loopback_origin_validation_accepts_only_http_https_loopback() {
        for valid in [
            "http://127.0.0.1",
            "http://127.0.0.1:3000",
            "https://127.0.0.1:8443",
            "http://localhost",
            "HTTPS://LOCALHOST:5173",
            "http://[::1]",
            "https://[::1]:8080",
        ] {
            assert!(
                is_valid_loopback_origin(valid),
                "expected loopback origin to be accepted: {valid}"
            );
        }

        for invalid in [
            "",
            "null",
            "https://evil.example",
            "http://localhost.evil.example",
            "http://127.0.0.1:3000/path",
            "http://user@127.0.0.1:3000",
            "file://localhost",
            "ws://127.0.0.1:3000",
            "javascript://localhost",
        ] {
            assert!(
                !is_valid_loopback_origin(invalid),
                "expected untrusted origin to be rejected: {invalid}"
            );
        }
    }

    #[test]
    fn loopback_referer_validation_accepts_only_http_https_loopback_urls() {
        for valid in [
            "http://127.0.0.1",
            "http://127.0.0.1:3000/",
            "http://127.0.0.1:3000/app/index.html?dev=1#top",
            "https://localhost:5173/dashboard",
            "HTTP://LOCALHOST/page",
            "http://[::1]:3000/",
            "https://[::1]/app?foo=bar",
        ] {
            assert!(
                is_valid_loopback_referer(valid),
                "expected loopback referer to be accepted: {valid}"
            );
        }

        for invalid in [
            "",
            "https://evil.example/",
            "http://localhost.evil.example/app",
            "http://127.0.0.1.evil.example/",
            "http://user@127.0.0.1:3000/",
            "http://127.0.0.1:3000@evil.example/",
            "http://127.0.0.1:3000\\evil.example/",
            "file:///tmp/index.html",
            "javascript://localhost/x",
        ] {
            assert!(
                !is_valid_loopback_referer(invalid),
                "expected untrusted referer to be rejected: {invalid}"
            );
        }
    }

    #[test]
    fn sec_fetch_site_accepts_only_same_origin_and_none() {
        assert!(is_allowed_sec_fetch_site("same-origin"));
        assert!(is_allowed_sec_fetch_site("SAME-ORIGIN"));
        assert!(is_allowed_sec_fetch_site("none"));
        assert!(is_allowed_sec_fetch_site("NONE"));

        for invalid in ["", "cross-site", "same-site", "same-origin, cross-site"] {
            assert!(
                !is_allowed_sec_fetch_site(invalid),
                "expected Sec-Fetch-Site to be rejected: {invalid}"
            );
        }
    }

    #[test]
    fn session_cookie_formatting_sets_httponly_samesite_strict_and_events_path() {
        let header = format_hmr_session_cookie("abc123").expect("valid cookie");
        assert_eq!(
            header,
            "cordis_hmr_session=abc123; Path=/hmr/events; HttpOnly; SameSite=Strict"
        );

        let token = generate_ephemeral_token();
        let ephemeral_header = format_hmr_session_cookie(&token).expect("valid ephemeral token");
        assert_eq!(
            ephemeral_header,
            format!("cordis_hmr_session={token}; Path=/hmr/events; HttpOnly; SameSite=Strict")
        );

        for invalid in [
            "tok\r\nX-Injected: 1",
            "tok\nval",
            "tok\rval",
            "tok\0val",
            "tok\x1fval",
            "tok\x7fval",
            "tok with space",
            "tok\twith\ttab",
            "\"quoted\"",
            "tok\"quote",
            "tok; Evil=1",
            "tok,comma",
            "tok\\slash",
            "tok\u{00e9}",
        ] {
            assert_eq!(
                format_hmr_session_cookie(invalid),
                Err(HmrCookieError::InvalidValue),
                "expected invalid RFC 6265 token to be rejected: {invalid:?}"
            );
        }
    }

    #[test]
    fn bounded_cookie_scanner_extracts_first_match_and_enforces_limits() {
        let mut count = 0;
        assert_eq!(
            scan_cookie_header_for_name(
                "other=1; cordis_hmr_session=tok123; cordis_hmr_session=second",
                HMR_SESSION_COOKIE_NAME,
                &mut count
            ),
            Some("tok123")
        );

        let mut count = 0;
        assert_eq!(
            scan_cookie_header_for_name(
                " cordis_hmr_session = \"quoted-tok\" ; theme=dark",
                HMR_SESSION_COOKIE_NAME,
                &mut count
            ),
            Some("quoted-tok")
        );

        let mut count = 0;
        assert_eq!(
            scan_cookie_header_for_name("other=1; foo=bar", HMR_SESSION_COOKIE_NAME, &mut count),
            None
        );

        // Oversized Cookie header is rejected.
        let oversized = format!(
            "pad={}; {HMR_SESSION_COOKIE_NAME}=tok",
            "a".repeat(MAX_COOKIE_HEADER_BYTES)
        );
        let mut count = 0;
        assert_eq!(
            scan_cookie_header_for_name(&oversized, HMR_SESSION_COOKIE_NAME, &mut count),
            None
        );

        // Excessive cookie pairs before target are bounded and rejected.
        let mut many_pairs = String::new();
        for i in 0..=MAX_COOKIE_PAIRS {
            many_pairs.push_str(&format!("k{i}=v; "));
        }
        many_pairs.push_str(&format!("{HMR_SESSION_COOKIE_NAME}=tok"));
        let mut count = 0;
        assert_eq!(
            scan_cookie_header_for_name(&many_pairs, HMR_SESSION_COOKIE_NAME, &mut count),
            None
        );
    }
}

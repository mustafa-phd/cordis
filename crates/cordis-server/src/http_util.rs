//! Shared zero-regex HTTP utilities for `cordis-server`:
//! - RFC 9110 header token & strict control-byte header value validation
//! - Canonical hop-by-hop header list & `Connection` header token parsing
//! - Unified percent-decoding (strict URI component, lenient path, query `+` component)
//! - Direct typed JSON serialization (`sonic-rs` on native targets, `serde_json` on `wasm32`)

use std::borrow::Cow;
use std::collections::BTreeSet;

/// Canonical RFC 9110 hop-by-hop headers stripped across proxy and WebSocket upgrade boundaries.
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

/// Returns `true` if `s` is a valid non-empty RFC 9110 HTTP token (`tchar+`).
#[inline]
pub fn is_valid_http_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

/// Returns `true` if `value` is a valid RFC 9110 HTTP field value containing no
/// forbidden control bytes (`0x00..=0x08`, `0x0A..=0x1F` including CR/LF/NUL, or `0x7F` DEL).
///
/// Horizontal tab (`0x09`), space (`0x20`), printable ASCII (`0x21..=0x7E`), and
/// `obs-text` (`0x80..=0xFF`) are permitted.
#[inline]
pub fn is_valid_header_value(value: &str) -> bool {
    !value.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
}

/// Extracts normalized lowercase, non-empty header tokens from a `Connection` header value
/// (stripping any `\r`/`\n` characters) and inserts them into `out`.
pub fn collect_connection_tokens(value: &str, out: &mut impl Extend<String>) {
    for field in value.split(',') {
        let normalized = if field.as_bytes().iter().any(|&b| b == b'\r' || b == b'\n') {
            field
                .chars()
                .filter(|&c| c != '\r' && c != '\n')
                .collect::<String>()
                .trim()
                .to_ascii_lowercase()
        } else {
            field.trim().to_ascii_lowercase()
        };
        if !normalized.is_empty() {
            out.extend(std::iter::once(normalized));
        }
    }
}

/// Computes the set of lowercase header names blocked from forwarding, combining `reserved`
/// with every non-empty token listed in any `Connection` header.
pub fn collect_blocked_headers<'a, I>(headers: I, reserved: &[&str]) -> BTreeSet<String>
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    let mut blocked: BTreeSet<String> = reserved.iter().map(|s| (*s).to_owned()).collect();
    for (name, value) in headers {
        let is_connection = if name.as_bytes().iter().any(|&b| b == b'\r' || b == b'\n') {
            name.chars()
                .filter(|&c| c != '\r' && c != '\n')
                .collect::<String>()
                .trim()
                .eq_ignore_ascii_case("connection")
        } else {
            name.trim().eq_ignore_ascii_case("connection")
        };
        if is_connection {
            collect_connection_tokens(value, &mut blocked);
        }
    }
    blocked
}

/// Strictly decodes `%XX` percent-escapes into UTF-8 while preserving `+` literally,
/// matching JavaScript `decodeURIComponent`.
///
/// Returns `None` if a `%` escape is truncated, contains non-hex digits,
/// or produces invalid UTF-8 bytes.
pub fn decode_percent_strict(input: &str) -> Option<String> {
    if !input.as_bytes().contains(&b'%') {
        return Some(input.to_owned());
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = cordis_core::hex_nibble(bytes[i + 1])?;
            let lo = cordis_core::hex_nibble(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Leniently decodes `%XX` percent-escapes into bytes, optionally mapping `+` to ASCII space.
/// Malformed `%` escapes are preserved verbatim.
fn decode_percent_bytes_lenient(input: &str, plus_as_space: bool) -> Cow<'_, [u8]> {
    let bytes = input.as_bytes();
    let needs_decode = bytes
        .iter()
        .any(|&b| b == b'%' || (plus_as_space && b == b'+'));
    if !needs_decode {
        return Cow::Borrowed(bytes);
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if plus_as_space && bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (
                cordis_core::hex_nibble(bytes[i + 1]),
                cordis_core::hex_nibble(bytes[i + 2]),
            ) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
            out.push(bytes[i]);
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    Cow::Owned(out)
}

/// Leniently decodes `%XX` percent-escapes into UTF-8 while preserving `+` literally,
/// falling back to `input` verbatim if the decoded bytes are not valid UTF-8.
pub fn decode_percent_lenient(input: &str) -> String {
    match decode_percent_bytes_lenient(input, false) {
        Cow::Borrowed(_) => input.to_owned(),
        Cow::Owned(out) => String::from_utf8(out).unwrap_or_else(|_| input.to_owned()),
    }
}

/// Decodes a URL query component (`+` -> space, `%XX` -> byte, lossy UTF-8).
pub fn decode_query_component(input: &str) -> String {
    match decode_percent_bytes_lenient(input, true) {
        Cow::Borrowed(_) => input.to_owned(),
        Cow::Owned(out) => String::from_utf8_lossy(&out).into_owned(),
    }
}

/// Platform-selected dynamic JSON value (`sonic_rs::Value` on native targets,
/// `serde_json::Value` on `wasm32`).
#[cfg(not(target_arch = "wasm32"))]
pub type JsonValue = sonic_rs::Value;

/// Platform-selected dynamic JSON value (`sonic_rs::Value` on native targets,
/// `serde_json::Value` on `wasm32`).
#[cfg(target_arch = "wasm32")]
pub type JsonValue = serde_json::Value;

/// Serializes `value` directly to JSON bytes without intermediate DOM allocations.
///
/// Uses SIMD-accelerated `sonic-rs` on native targets and `serde_json` on `wasm32`.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn to_json_vec<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, String> {
    sonic_rs::to_vec(value).map_err(|err| err.to_string())
}

/// Serializes `value` directly to JSON bytes without intermediate DOM allocations.
#[cfg(target_arch = "wasm32")]
pub(crate) fn to_json_vec<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, String> {
    serde_json::to_vec(value).map_err(|err| err.to_string())
}

/// Deserializes `T` directly from JSON UTF-8 bytes without an intermediate `String` copy.
///
/// Uses SIMD-accelerated `sonic-rs` on native targets and `serde_json` on `wasm32`,
/// strictly rejecting invalid UTF-8 byte sequences.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn from_json_slice<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
    sonic_rs::from_slice(bytes).map_err(|err| err.to_string())
}

/// Deserializes `T` directly from JSON UTF-8 bytes without an intermediate `String` copy.
#[cfg(target_arch = "wasm32")]
pub(crate) fn from_json_slice<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
    serde_json::from_slice(bytes).map_err(|err| err.to_string())
}

/// Streams JSON UTF-8 bytes directly through a [`serde::de::DeserializeSeed`] without
/// allocating an intermediate JSON DOM tree.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn from_json_slice_seed<'de, S: serde::de::DeserializeSeed<'de>>(
    bytes: &'de [u8],
    seed: S,
) -> Result<S::Value, String> {
    let text = std::str::from_utf8(bytes).map_err(|err| err.to_string())?;
    let mut de = sonic_rs::Deserializer::from_str(text);
    let val = seed.deserialize(&mut de).map_err(|err| err.to_string())?;
    de.end().map_err(|err| err.to_string())?;
    Ok(val)
}

/// Streams JSON UTF-8 bytes directly through a [`serde::de::DeserializeSeed`] without
/// allocating an intermediate JSON DOM tree.
#[cfg(target_arch = "wasm32")]
pub(crate) fn from_json_slice_seed<'de, S: serde::de::DeserializeSeed<'de>>(
    bytes: &'de [u8],
    seed: S,
) -> Result<S::Value, String> {
    let mut de = serde_json::Deserializer::from_slice(bytes);
    let val = seed.deserialize(&mut de).map_err(|err| err.to_string())?;
    de.end().map_err(|err| err.to_string())?;
    Ok(val)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn validates_rfc9110_header_tokens() {
        assert!(is_valid_http_token("x-custom-header"));
        assert!(is_valid_http_token("Content-Type"));
        assert!(!is_valid_http_token(""));
        assert!(!is_valid_http_token("bad header"));
        assert!(!is_valid_http_token("bad:header"));
        assert!(!is_valid_http_token("bad\r\nheader"));
    }

    #[test]
    fn validates_rfc9110_header_values_strictly() {
        assert!(is_valid_header_value("application/json; charset=utf-8"));
        assert!(is_valid_header_value("tab\tallowed"));
        assert!(!is_valid_header_value("has\r\ncrlf"));
        assert!(!is_valid_header_value("has\0nul"));
        assert!(!is_valid_header_value("has\x01soh"));
        assert!(!is_valid_header_value("has\x1fus"));
        assert!(!is_valid_header_value("has\x7fdel"));
    }

    #[test]
    fn collects_connection_tokens_and_hop_by_hop_headers() {
        let mut tokens = BTreeSet::new();
        collect_connection_tokens("keep-alive, X-Custom-Hop, ", &mut tokens);
        collect_connection_tokens("x-second-hop", &mut tokens);
        assert!(tokens.contains("keep-alive"));
        assert!(tokens.contains("x-custom-hop"));
        assert!(tokens.contains("x-second-hop"));
        assert!(!tokens.contains("x-other"));

        let headers = [
            ("Connection", "keep-alive, X-Custom-Hop, "),
            ("connection", "x-second-hop"),
            ("X-Other", "value"),
        ];
        let blocked = collect_blocked_headers(headers.iter().copied(), HOP_BY_HOP_HEADERS);
        assert!(blocked.contains("transfer-encoding"));
        assert!(blocked.contains("x-custom-hop"));
        assert!(blocked.contains("x-second-hop"));
        assert!(!blocked.contains("x-other"));
    }

    #[test]
    fn percent_decoding_variants_preserve_semantics() {
        assert_eq!(
            decode_percent_strict("hello%20world").unwrap(),
            "hello world"
        );
        assert_eq!(decode_percent_strict("a+b").unwrap(), "a+b");
        assert!(decode_percent_strict("%ZZ").is_none());
        assert!(decode_percent_strict("%C3%28").is_none());

        assert_eq!(decode_percent_lenient("hello%20world"), "hello world");
        assert_eq!(decode_percent_lenient("a+b"), "a+b");
        assert_eq!(decode_percent_lenient("%C3%28"), "%C3%28");

        assert_eq!(decode_query_component("a+b%20c"), "a b c");
    }
}

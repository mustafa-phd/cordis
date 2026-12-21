//! Shared zero-regex HTTP and URL utilities for Cordis crates:
//! - RFC 9110 header token & strict control-byte header value validation
//! - Canonical hop-by-hop header list & `Connection` header token parsing
//! - Unified percent-decoding (strict URI component, lenient path, query `+` component)
//! - RFC 3986 scheme-only prefix validation (`[a-z][a-z0-9+.-]*:`)
//! - Shared ASCII hexadecimal encoding and strict decoding helpers

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::fmt;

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

/// Returns `true` if `s` is a valid RFC 3986 scheme with trailing colon (`[a-z][a-z0-9+.-]*:`).
#[inline]
pub fn is_scheme_only(s: &str) -> bool {
    let Some(stem) = s.strip_suffix(':') else {
        return false;
    };
    let bytes = stem.as_bytes();
    if bytes.is_empty() || !bytes[0].is_ascii_alphabetic() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'.' | b'-'))
}

/// Decodes a single ASCII hex digit into `0..=15`.
#[inline]
pub fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Error returned by strict ASCII hexadecimal decoding helpers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HexDecodeError {
    /// Input byte length did not match the expected fixed hex character count.
    InvalidLength { expected: usize, actual: usize },
    /// Input had an odd number of ASCII bytes.
    OddLength { actual: usize },
    /// Input contained a non-hex byte at the given 0-based byte offset.
    InvalidByte { offset: usize, byte: u8 },
}

impl fmt::Display for HexDecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(f, "expected {expected} hex chars, got {actual}")
            }
            Self::OddLength { actual } => {
                write!(f, "expected even number of hex chars, got {actual}")
            }
            Self::InvalidByte { offset, .. } => {
                write!(f, "invalid hex byte at offset {offset}")
            }
        }
    }
}

impl std::error::Error for HexDecodeError {}

/// Encodes a byte slice as a lowercase hexadecimal string.
pub fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Strictly decodes an ASCII hexadecimal string of exact length `N * 2` into `[u8; N]`.
///
/// Accepts both lowercase (`a`–`f`) and uppercase (`A`–`F`) hex digits.
pub fn decode_hex_array<const N: usize>(hex: &str) -> Result<[u8; N], HexDecodeError> {
    let bytes = hex.as_bytes();
    let expected = N * 2;
    if bytes.len() != expected {
        return Err(HexDecodeError::InvalidLength {
            expected,
            actual: bytes.len(),
        });
    }
    let mut out = [0u8; N];
    let (chunks, _) = bytes.as_chunks::<2>();
    for (i, &[hi_b, lo_b]) in chunks.iter().enumerate() {
        let hi = hex_nibble(hi_b).ok_or(HexDecodeError::InvalidByte {
            offset: i * 2,
            byte: hi_b,
        })?;
        let lo = hex_nibble(lo_b).ok_or(HexDecodeError::InvalidByte {
            offset: i * 2 + 1,
            byte: lo_b,
        })?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

/// Strictly decodes an even-length ASCII hexadecimal string into raw bytes.
///
/// Accepts both lowercase (`a`–`f`) and uppercase (`A`–`F`) hex digits.
pub fn decode_hex_bytes(hex: &str) -> Result<Vec<u8>, HexDecodeError> {
    let bytes = hex.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err(HexDecodeError::OddLength {
            actual: bytes.len(),
        });
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let (chunks, _) = bytes.as_chunks::<2>();
    for (i, &[hi_b, lo_b]) in chunks.iter().enumerate() {
        let hi = hex_nibble(hi_b).ok_or(HexDecodeError::InvalidByte {
            offset: i * 2,
            byte: hi_b,
        })?;
        let lo = hex_nibble(lo_b).ok_or(HexDecodeError::InvalidByte {
            offset: i * 2 + 1,
            byte: lo_b,
        })?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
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
            let hi = hex_nibble(bytes[i + 1])?;
            let lo = hex_nibble(bytes[i + 2])?;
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
            if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_rfc9110_header_tokens_and_values() {
        assert!(is_valid_http_token("x-custom-header"));
        assert!(!is_valid_http_token(""));
        assert!(!is_valid_http_token("bad header"));
        assert!(is_valid_header_value("application/json; charset=utf-8"));
        assert!(is_valid_header_value("tab\tallowed"));
        assert!(!is_valid_header_value("has\r\ncrlf"));
        assert!(!is_valid_header_value("has\0nul"));
        assert!(!is_valid_header_value("has\x7fdel"));
    }

    #[test]
    fn validates_scheme_only() {
        assert!(is_scheme_only("http:"));
        assert!(is_scheme_only("custom+v1.0-a:"));
        assert!(!is_scheme_only("http"));
        assert!(!is_scheme_only(":"));
        assert!(!is_scheme_only("1http:"));
        assert!(!is_scheme_only("http://example.com"));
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
        assert_eq!(decode_percent_lenient("%C3%28"), "%C3%28");
        assert_eq!(decode_query_component("a+b%20c"), "a b c");
    }

    #[test]
    fn hex_codecs_encode_and_decode_strictly() {
        assert_eq!(encode_hex_lower(&[]), "");
        assert_eq!(
            encode_hex_lower(&[0x00, 0x0a, 0xde, 0xad, 0xff]),
            "000adeadff"
        );

        assert_eq!(decode_hex_bytes("").unwrap(), Vec::<u8>::new());
        assert_eq!(
            decode_hex_bytes("000aDEadFF").unwrap(),
            vec![0x00, 0x0a, 0xde, 0xad, 0xff]
        );
        assert_eq!(
            decode_hex_bytes("abc"),
            Err(HexDecodeError::OddLength { actual: 3 })
        );
        assert_eq!(
            decode_hex_bytes("0aZZ"),
            Err(HexDecodeError::InvalidByte {
                offset: 2,
                byte: b'Z'
            })
        );

        let digest_bytes = [0xab; 32];
        let digest_hex = encode_hex_lower(&digest_bytes);
        assert_eq!(digest_hex.len(), 64);
        assert_eq!(decode_hex_array::<32>(&digest_hex).unwrap(), digest_bytes);
        assert_eq!(
            decode_hex_array::<32>(&digest_hex.to_uppercase()).unwrap(),
            digest_bytes
        );
        assert_eq!(
            decode_hex_array::<32>("deadbeef"),
            Err(HexDecodeError::InvalidLength {
                expected: 64,
                actual: 8
            })
        );
        let mut bad_hex = digest_hex;
        bad_hex.replace_range(5..6, "g");
        assert_eq!(
            decode_hex_array::<32>(&bad_hex),
            Err(HexDecodeError::InvalidByte {
                offset: 5,
                byte: b'g'
            })
        );
    }
}

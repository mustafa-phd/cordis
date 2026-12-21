//! Byte-level RFC 9110 HTTP/1.1 wire-format validators.
//!
//! All validators perform pure `O(n)` byte-slice scans with zero allocations,
//! zero `regex` dependencies, `#![forbid(unsafe_code)]`, and full `wasm32`
//! compatibility.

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

pub use cordis_fs::is_scheme_only;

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

/// Returns `true` if `b` is allowed in an HTTP `Host` header or `CONNECT`
/// destination host: ASCII graphic (`0x21..=0x7E`) excluding `/`, `?`, `#`,
/// `@`, and `\`.
#[inline]
const fn is_host_byte(b: u8) -> bool {
    b.is_ascii_graphic() && !matches!(b, b'/' | b'?' | b'#' | b'@' | b'\\')
}

/// Validates an RFC 9110 HTTP header field value (such as header values or
/// `Proxy-Authorization`).
///
/// Rejects `\r`, `\n`, `\0`, and all disallowed control bytes
/// (`0x00..=0x08`, `0x0A..=0x1F`, `0x7F`).
#[inline]
pub fn is_valid_http_field_value(value: &str) -> bool {
    !value.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
}

/// Validates a `CONNECT` destination host or forward-proxy `Host` header value.
///
/// Must be non-empty and must not contain whitespace, `\r`, `\n`, `\0`, `/`,
/// `?`, `#`, `@`, `\`, or control/non-ASCII characters.
#[inline]
pub fn is_valid_http_host(value: &str) -> bool {
    if value.is_empty() || value == "[]" {
        return false;
    }
    value.bytes().all(is_host_byte)
}

/// Validates a serialized HTTP/1.1 request-target (e.g. absolute-form URL).
///
/// Must be non-empty and contain only ASCII graphic bytes (`0x21..=0x7E`),
/// rejecting whitespace, `\r`, `\n`, `\0`, and control characters.
#[inline]
pub fn is_valid_request_target(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|b| b.is_ascii_graphic())
}

/// Maximum length in bytes of a single HTTP/1.1 status, header, chunk-size, or trailer line.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) const MAX_HTTP1_LINE_BYTES: usize = 8 * 1024;
/// Maximum number of HTTP/1.1 response header (or trailer) lines accepted from a proxy.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) const MAX_HTTP1_HEADERS: usize = 128;
/// Maximum total bytes across the HTTP/1.1 response header (or trailer) block.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) const MAX_HTTP1_HEADER_BYTES: usize = 64 * 1024;

/// Reads a single `\n`-terminated UTF-8 line from `reader` without exceeding `max_bytes`.
///
/// Returns `Ok(None)` on immediate EOF, `Err(InvalidData)` if the line exceeds `max_bytes`
/// or contains invalid UTF-8.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) async fn read_line_bounded<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> std::io::Result<Option<String>> {
    use tokio::io::AsyncBufReadExt;

    let mut bytes = Vec::new();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if bytes.is_empty() {
                return Ok(None);
            }
            break;
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take_len = pos + 1;
            if bytes.len().saturating_add(take_len) > max_bytes {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "HTTP/1.1 response line exceeds maximum length",
                ));
            }
            bytes.extend_from_slice(&available[..take_len]);
            reader.consume(take_len);
            break;
        }
        let avail_len = available.len();
        if bytes.len().saturating_add(avail_len) > max_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "HTTP/1.1 response line exceeds maximum length",
            ));
        }
        bytes.extend_from_slice(available);
        reader.consume(avail_len);
    }
    String::from_utf8(bytes).map(Some).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid UTF-8 in HTTP/1.1 line",
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_token_accepts_valid_rfc9110_tchars() {
        assert!(is_valid_http_token("GET"));
        assert!(is_valid_http_token("POST"));
        assert!(is_valid_http_token("X-Custom-Header"));
        assert!(is_valid_http_token("aZ09!#$%&'*+-.^_`|~"));
    }

    #[test]
    fn http_token_rejects_empty_whitespace_separators_and_controls() {
        assert!(!is_valid_http_token(""));
        assert!(!is_valid_http_token("GET "));
        assert!(!is_valid_http_token("X-Bad:Name"));
        assert!(!is_valid_http_token("X-Bad\r\nName"));
        assert!(!is_valid_http_token("X-Bad\nName"));
        assert!(!is_valid_http_token("X-Bad\0Name"));
        assert!(!is_valid_http_token("X-Bad\tName"));
        assert!(!is_valid_http_token("X-Bad\x7fName"));
        assert!(!is_valid_http_token("X-Bad/Name"));
        assert!(!is_valid_http_token("X-Ütf8"));
    }

    #[test]
    fn http_field_value_accepts_valid_bytes_and_rejects_controls() {
        assert!(is_valid_http_field_value(""));
        assert!(is_valid_http_field_value("application/json; charset=utf-8"));
        assert!(is_valid_http_field_value("Basic dGVzdA=="));
        assert!(is_valid_http_field_value("a\tb"));
        assert!(is_valid_http_field_value("obs-text-\u{00e9}"));

        assert!(!is_valid_http_field_value("ok\r\nX-Injected: 1"));
        assert!(!is_valid_http_field_value("ok\rX-Injected: 1"));
        assert!(!is_valid_http_field_value("ok\nX-Injected: 1"));
        assert!(!is_valid_http_field_value("ok\0nul"));
        assert!(!is_valid_http_field_value("ctrl\x01byte"));
        assert!(!is_valid_http_field_value("ctrl\x08byte"));
        assert!(!is_valid_http_field_value("ctrl\x0bbyte"));
        assert!(!is_valid_http_field_value("ctrl\x1fbyte"));
        assert!(!is_valid_http_field_value("del\x7fbyte"));
    }

    #[test]
    fn http_host_accepts_hosts_ipv4_ipv6_and_ports() {
        assert!(is_valid_http_host("example.com"));
        assert!(is_valid_http_host("example.com:8080"));
        assert!(is_valid_http_host("127.0.0.1"));
        assert!(is_valid_http_host("127.0.0.1:3128"));
        assert!(is_valid_http_host("::1"));
        assert!(is_valid_http_host("[::1]"));
        assert!(is_valid_http_host("[2001:db8::1]:9443"));
    }

    #[test]
    fn http_host_rejects_injection_and_delimiters() {
        assert!(!is_valid_http_host(""));
        assert!(!is_valid_http_host("[]"));
        assert!(!is_valid_http_host("example.com\r\nX-Injected: 1"));
        assert!(!is_valid_http_host("example.com\nX-Injected: 1"));
        assert!(!is_valid_http_host("example.com\0"));
        assert!(!is_valid_http_host("example.com extra"));
        assert!(!is_valid_http_host("example.com\textra"));
        assert!(!is_valid_http_host("example.com/path"));
        assert!(!is_valid_http_host("example.com?query=1"));
        assert!(!is_valid_http_host("example.com#frag"));
        assert!(!is_valid_http_host("user@example.com"));
        assert!(!is_valid_http_host("example.com\\path"));
        assert!(!is_valid_http_host("example.com\x7f"));
        assert!(!is_valid_http_host("exämple.com"));
    }

    #[test]
    fn request_target_rejects_empty_whitespace_and_controls() {
        assert!(is_valid_request_target("http://example.invalid/hello?x=1"));
        assert!(!is_valid_request_target(""));
        assert!(!is_valid_request_target("http://example.invalid/a b"));
        assert!(!is_valid_request_target("http://example.invalid/\r\n"));
        assert!(!is_valid_request_target("http://example.invalid/\0"));
    }
}

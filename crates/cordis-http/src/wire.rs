//! Byte-level RFC 9110 HTTP/1.1 wire-format validators.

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

#[inline]
pub fn is_valid_http_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

#[inline]
pub fn is_valid_http_field_value(value: &str) -> bool {
    !value.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
}

#[inline]
pub fn is_valid_http_host(value: &str) -> bool {
    !value.is_empty()
        && value != "[]"
        && value
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'/' | b'?' | b'#' | b'@' | b'\\'))
}

#[inline]
pub fn is_valid_request_target(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|b| b.is_ascii_graphic())
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) const MAX_HTTP1_LINE_BYTES: usize = 8 * 1024;
#[doc(hidden)]
#[cfg(not(target_arch = "wasm32"))]
pub const MAX_HTTP1_HEADERS: usize = 128;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) const MAX_HTTP1_HEADER_BYTES: usize = 64 * 1024;

#[cfg(not(target_arch = "wasm32"))]
pub(crate) async fn read_line_bounded<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> std::io::Result<Option<String>> {
    use tokio::io::AsyncBufReadExt;
    let mut bytes = Vec::new();
    loop {
        let avail = reader.fill_buf().await?;
        if avail.is_empty() {
            return if bytes.is_empty() {
                Ok(None)
            } else {
                break;
            };
        }
        let nl = memchr::memchr(b'\n', avail);
        let take = nl.map_or(avail.len(), |p| p + 1);
        if bytes.len().saturating_add(take) > max_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "HTTP/1.1 response line exceeds maximum length",
            ));
        }
        bytes.extend_from_slice(&avail[..take]);
        reader.consume(take);
        if nl.is_some() {
            break;
        }
    }
    String::from_utf8(bytes).map(Some).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid UTF-8 in HTTP/1.1 line",
        )
    })
}

//! Local `file:` (via `cordis-fs`) and `data:` URL handlers registered as prepended `http/fetch` listeners.

use std::sync::Arc;

use bytes::Bytes;
use cordis_fs::{Fs, FsError, FsErrorCode};
use futures_util::{StreamExt, stream};
use percent_encoding::percent_decode_str;
use url::Url;

use crate::body::HttpResponse;
use crate::config::HttpHeaders;
use crate::error::HttpError;
use crate::events::FetchInit;

/// Handles `data:[<media-type>][;base64],<data>` URLs.
///
/// Returns `405 Method Not Allowed` for non-GET requests, decodes base64 or strict UTF-8
/// percent-encoded data for GET requests, and returns an error on malformed percent-encoding.
pub fn handle_data_url(url: &Url, init: &FetchInit) -> Result<Option<HttpResponse>, HttpError> {
    let href = url.as_str();
    let Some(rest) = href.strip_prefix("data:") else {
        return Ok(None);
    };
    let Some((meta, data)) = rest.split_once(',') else {
        return Ok(None);
    };

    if init.method != "GET" {
        return Ok(Some(
            HttpResponse::empty(405, "Method Not Allowed").with_url(href),
        ));
    }

    let (content_type, body_bytes) = if let Some(media_type) = meta.strip_suffix(";base64") {
        // Strip ASCII whitespace before base64 decoding (per WHATWG Fetch data URL spec).
        let cleaned: String = data.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        let decoded = decode_base64(&cleaned).map_err(|e| {
            HttpError::network(
                &init.method,
                href,
                Some(std::sync::Arc::new(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("invalid base64 in data URL: {e}"),
                ))),
            )
        })?;
        (media_type.to_owned(), Bytes::from(decoded))
    } else {
        // Mirror JS `decodeURIComponent(data)` strict validation:
        // every `%` must be followed by 2 hex digits and the decoded bytes must be valid UTF-8.
        validate_percent_encoding(data, &init.method, href)?;
        let decoded_str = percent_decode_str(data).decode_utf8().map_err(|e| {
            HttpError::network(
                &init.method,
                href,
                Some(std::sync::Arc::new(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("URI malformed: {e}"),
                ))),
            )
        })?;
        (
            meta.to_owned(),
            Bytes::copy_from_slice(decoded_str.as_bytes()),
        )
    };

    let mut headers = HttpHeaders::new();
    headers.set("content-type", content_type);

    Ok(Some(
        HttpResponse::new(200, "OK", body_bytes)
            .with_url(href)
            .with_headers(headers),
    ))
}

fn validate_percent_encoding(data: &str, method: &str, href: &str) -> Result<(), HttpError> {
    let bytes = data.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len()
                || !bytes[i + 1].is_ascii_hexdigit()
                || !bytes[i + 2].is_ascii_hexdigit()
            {
                return Err(HttpError::network(
                    method,
                    href,
                    Some(std::sync::Arc::new(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "URI malformed",
                    ))),
                ));
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    Ok(())
}

/// Handles `file:` URLs through `cordis_fs::Fs`.
///
/// Returns `405 Method Not Allowed` for non-GET requests. For GET requests, streams the file
/// via `fs.read(...)` and maps `FsErrorCode` variants to appropriate HTTP status codes.
pub async fn handle_file_url(
    fs: &Fs,
    url: &Url,
    init: &FetchInit,
) -> Result<HttpResponse, HttpError> {
    let href = url.as_str();
    if init.method != "GET" {
        return Ok(HttpResponse::empty(405, "Method Not Allowed").with_url(href));
    }

    let file = match fs.file(href) {
        Ok(f) => f,
        Err(_err) => {
            return Ok(HttpResponse::empty(400, "Bad Request").with_url(href));
        }
    };

    let mut byte_stream = match file.stream(None) {
        Ok(s) => s,
        Err(err) => return map_fs_error(err, href),
    };

    // Poll the first chunk before returning 200 OK so lazy open errors (e.g. NotFound,
    // PermissionDenied, IsADirectory) still map to the appropriate HTTP status code
    // without buffering the whole file in memory.
    let first_chunk = match byte_stream.next().await {
        Some(Ok(chunk)) => Some(Bytes::from(chunk)),
        Some(Err(err)) => return map_fs_error(err, href),
        None => None,
    };

    let mut headers = HttpHeaders::new();
    headers.set("content-type", guess_mime_type(url.path()));

    let href_owned = href.to_owned();
    let tail = byte_stream.map(move |item| {
        item.map(Bytes::from)
            .map_err(|err| HttpError::network("GET", &href_owned, Some(Arc::new(err))))
    });

    let response = match first_chunk {
        Some(first) => {
            let combined = stream::once(async move { Ok(first) }).chain(tail);
            HttpResponse::streaming(200, "OK", headers, combined)
        }
        None => HttpResponse::streaming(200, "OK", headers, stream::empty()),
    };

    Ok(response.with_url(href))
}

fn map_fs_error(err: FsError, href: &str) -> Result<HttpResponse, HttpError> {
    match err.code {
        FsErrorCode::NotFound => Ok(HttpResponse::empty(404, "Not Found").with_url(href)),
        FsErrorCode::PermissionDenied | FsErrorCode::IsADirectory => {
            Ok(HttpResponse::empty(403, "Forbidden").with_url(href))
        }
        FsErrorCode::InvalidPath => Ok(HttpResponse::empty(400, "Bad Request").with_url(href)),
        _ => Err(HttpError::network("GET", href, Some(Arc::new(err)))),
    }
}

fn guess_mime_type(path: &str) -> &'static str {
    let ext = path.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    match ext.as_str() {
        "txt" | "log" | "md" => "text/plain; charset=utf-8",
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "json" => "application/json",
        "xml" => "application/xml",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "wasm" => "application/wasm",
        _ => "application/octet-stream",
    }
}

/// Encodes `bytes` using standard RFC 4648 base64 with `=` padding.
#[cfg(any(not(target_arch = "wasm32"), test))]
pub(crate) fn encode_base64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    if bytes.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    let (chunks, remainder) = bytes.as_chunks::<3>();
    for chunk in chunks {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8) | u32::from(chunk[2]);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        out.push(TABLE[(n & 0x3f) as usize] as char);
    }
    match remainder {
        [a] => {
            let n = u32::from(*a) << 16;
            out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
            out.push('=');
            out.push('=');
        }
        [a, b] => {
            let n = (u32::from(*a) << 16) | (u32::from(*b) << 8);
            out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
            out.push('=');
        }
        _ => {}
    }
    out
}

/// Decodes standard RFC 4648 padded base64, rejecting invalid lengths, non-alphabet
/// bytes, misplaced padding, and non-zero trailing bits.
pub(crate) fn decode_base64(input: &str) -> Result<Vec<u8>, &'static str> {
    #[inline]
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }

    let bytes = input.as_bytes();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if !bytes.len().is_multiple_of(4) {
        return Err("invalid base64 length");
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    let last_chunk_idx = bytes.len() / 4 - 1;
    for (idx, chunk) in bytes.as_chunks::<4>().0.iter().enumerate() {
        let a = val(chunk[0]).ok_or("invalid base64 character")?;
        let b = val(chunk[1]).ok_or("invalid base64 character")?;
        let pad_c = chunk[2] == b'=';
        let pad_d = chunk[3] == b'=';
        if (pad_c || pad_d) && idx != last_chunk_idx {
            return Err("unexpected base64 padding");
        }
        if pad_c && !pad_d {
            return Err("invalid base64 padding");
        }
        if pad_c {
            if (b & 0x0f) != 0 {
                return Err("non-zero trailing base64 bits");
            }
            out.push((a << 2) | (b >> 4));
        } else if pad_d {
            let c = val(chunk[2]).ok_or("invalid base64 character")?;
            if (c & 0x03) != 0 {
                return Err("non-zero trailing base64 bits");
            }
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
        } else {
            let c = val(chunk[2]).ok_or("invalid base64 character")?;
            let d = val(chunk[3]).ok_or("invalid base64 character")?;
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
            out.push((c << 6) | d);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::{decode_base64, encode_base64};

    #[test]
    fn base64_rfc4648_vectors() {
        let vectors = [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
            ("Hello World", "SGVsbG8gV29ybGQ="),
        ];
        for (plain, encoded) in vectors {
            assert_eq!(encode_base64(plain.as_bytes()), encoded);
            assert_eq!(decode_base64(encoded).unwrap(), plain.as_bytes());
        }
    }

    #[test]
    fn base64_rejects_malformed_and_non_canonical_inputs() {
        assert!(decode_base64("abc").is_err()); // invalid length
        assert!(decode_base64("ab=c").is_err()); // invalid padding
        assert!(decode_base64("Zg==Zg==").is_err()); // padding before final chunk
        assert!(decode_base64("ab!d").is_err()); // invalid character
        assert!(decode_base64("Zh==").is_err()); // non-zero trailing 4 bits ('h' = 33, 33 & 0xf != 0)
        assert!(decode_base64("Zm9=").is_err()); // non-zero trailing 2 bits ('9' = 61, 61 & 0x3 != 0)
    }
}

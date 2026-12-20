//! Local `file:` (via `cordis-fs`) and `data:` URL handlers registered as prepended `http/fetch` listeners.

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use bytes::Bytes;
use cordis_fs::{Fs, FsErrorCode};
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
        let decoded = BASE64_STANDARD.decode(cleaned.as_bytes()).map_err(|e| {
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

    match file.bytes(None).await {
        Ok(bytes) => {
            let mut headers = HttpHeaders::new();
            headers.set("content-type", guess_mime_type(url.path()));
            Ok(HttpResponse::new(200, "OK", bytes)
                .with_url(href)
                .with_headers(headers))
        }
        Err(err) => match err.code {
            FsErrorCode::NotFound => Ok(HttpResponse::empty(404, "Not Found").with_url(href)),
            FsErrorCode::PermissionDenied | FsErrorCode::IsADirectory => {
                Ok(HttpResponse::empty(403, "Forbidden").with_url(href))
            }
            FsErrorCode::InvalidPath => Ok(HttpResponse::empty(400, "Bad Request").with_url(href)),
            _ => Err(HttpError::network(
                "GET",
                href,
                Some(std::sync::Arc::new(err)),
            )),
        },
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

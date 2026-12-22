//! Local `file:` (via `cordis-fs`) and `data:` URL handlers, plus RFC 4648 base64 helpers.

use std::io;
use std::sync::Arc;

use bytes::Bytes;
use cordis_fs::{Fs, FsError, FsErrorCode};
use futures_util::{StreamExt, stream};
use url::Url;

use crate::body::HttpResponse;
use crate::config::HttpHeaders;
use crate::error::HttpError;
use crate::events::FetchInit;

pub fn handle_data_url(url: &Url, init: &FetchInit) -> Result<Option<HttpResponse>, HttpError> {
    let href = url.as_str();
    let Some((meta, data)) = href.strip_prefix("data:").and_then(|r| r.split_once(',')) else {
        return Ok(None);
    };
    if init.method != "GET" {
        return Ok(Some(
            HttpResponse::empty(405, "Method Not Allowed").with_url(href),
        ));
    }
    let (content_type, body_bytes) = if let Some(media) = meta.strip_suffix(";base64") {
        let cleaned: String = data.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        let decoded = decode_base64(&cleaned).map_err(|e| {
            HttpError::network(
                &init.method,
                href,
                Some(Arc::new(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid base64 in data URL: {e}"),
                ))),
            )
        })?;
        (media.to_owned(), Bytes::from(decoded))
    } else {
        let decoded = crate::http_util::decode_percent_strict(data).map_err(|e| {
            HttpError::network(
                &init.method,
                href,
                Some(Arc::new(io::Error::new(io::ErrorKind::InvalidData, e))),
            )
        })?;
        (meta.to_owned(), Bytes::from(decoded.into_bytes()))
    };
    let mut headers = HttpHeaders::new();
    headers.set("content-type", content_type);
    Ok(Some(
        HttpResponse::new(200, "OK", body_bytes)
            .with_url(href)
            .with_headers(headers),
    ))
}

pub async fn handle_file_url(
    fs: &Fs,
    url: &Url,
    init: &FetchInit,
) -> Result<HttpResponse, HttpError> {
    let href = url.as_str();
    if init.method != "GET" {
        return Ok(HttpResponse::empty(405, "Method Not Allowed").with_url(href));
    }
    let Ok(file) = fs.file(href) else {
        return Ok(HttpResponse::empty(400, "Bad Request").with_url(href));
    };
    let mut byte_stream = match file.stream(None) {
        Ok(s) => s,
        Err(err) => return map_fs_error(err, href),
    };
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
    let resp = match first_chunk {
        Some(first) => HttpResponse::streaming(
            200,
            "OK",
            headers,
            stream::once(async move { Ok(first) }).chain(tail),
        ),
        None => HttpResponse::streaming(200, "OK", headers, stream::empty()),
    };
    Ok(resp.with_url(href))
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

pub(crate) fn guess_mime_type(path: &str) -> &'static str {
    match path
        .rsplit('.')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
        .as_str()
    {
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
        "pdf" => "application/pdf",
        "wasm" => "application/wasm",
        _ => "application/octet-stream",
    }
}

#[doc(hidden)]
pub fn encode_base64(bytes: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    let (chunks, rem) = bytes.as_chunks::<3>();
    for &[a, b, c] in chunks {
        let n = (u32::from(a) << 16) | (u32::from(b) << 8) | u32::from(c);
        for shift in [18, 12, 6, 0] {
            out.push(T[((n >> shift) & 0x3f) as usize] as char);
        }
    }
    match *rem {
        [a] => {
            let n = u32::from(a) << 16;
            out.push(T[((n >> 18) & 0x3f) as usize] as char);
            out.push(T[((n >> 12) & 0x3f) as usize] as char);
            out.push_str("==");
        }
        [a, b] => {
            let n = (u32::from(a) << 16) | (u32::from(b) << 8);
            out.push(T[((n >> 18) & 0x3f) as usize] as char);
            out.push(T[((n >> 12) & 0x3f) as usize] as char);
            out.push(T[((n >> 6) & 0x3f) as usize] as char);
            out.push('=');
        }
        _ => {}
    }
    out
}

#[doc(hidden)]
pub fn decode_base64(input: &str) -> Result<Vec<u8>, &'static str> {
    let val = |b: u8| match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    };
    let bytes = input.as_bytes();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if !bytes.len().is_multiple_of(4) {
        return Err("invalid base64 length");
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    let last = bytes.len() / 4 - 1;
    for (idx, chunk) in bytes.as_chunks::<4>().0.iter().enumerate() {
        let a = val(chunk[0]).ok_or("invalid base64 character")?;
        let b = val(chunk[1]).ok_or("invalid base64 character")?;
        let (pad_c, pad_d) = (chunk[2] == b'=', chunk[3] == b'=');
        if (pad_c || pad_d) && idx != last {
            return Err("unexpected base64 padding");
        }
        if pad_c && !pad_d {
            return Err("invalid base64 padding");
        }
        out.push((a << 2) | (b >> 4));
        if pad_c {
            if (b & 0x0f) != 0 {
                return Err("non-zero trailing base64 bits");
            }
        } else {
            let c = val(chunk[2]).ok_or("invalid base64 character")?;
            out.push((b << 4) | (c >> 2));
            if pad_d {
                if (c & 0x03) != 0 {
                    return Err("non-zero trailing base64 bits");
                }
            } else {
                let d = val(chunk[3]).ok_or("invalid base64 character")?;
                out.push((c << 6) | d);
            }
        }
    }
    Ok(out)
}

//! Zero-regex HTTP helpers for `cordis-server-static`: path normalization, safe redirect
//! Location building, weak ETags, RFC 9110 conditional freshness, single byte-range parsing,
//! and SPA route eligibility.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use cordis_fs::{FsError, FsErrorCode, Stats};
use cordis_server::{Headers, Request};
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use url::Url;

use crate::mime::content_type;

/// Characters preserved unencoded by JavaScript `encodeURIComponent`.
const ENCODE_URI_COMPONENT_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'!')
    .remove(b'~')
    .remove(b'*')
    .remove(b'\'')
    .remove(b'(')
    .remove(b')');

/// Percent-encodes `input` matching JavaScript `encodeURIComponent`.
pub fn encode_uri_component(input: &str) -> String {
    utf8_percent_encode(input, ENCODE_URI_COMPONENT_SET).to_string()
}

/// Encodes each segment of a decoded path, keeping `.` and `..` as dot segments.
pub fn encode_path(path: &str) -> String {
    path.split('/')
        .map(encode_uri_component)
        .collect::<Vec<_>>()
        .join("/")
}

/// Decodes `%XX` percent-escapes into UTF-8 while preserving `+` literally.
pub fn decode_uri_component(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| input.to_owned())
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Collapses consecutive `/` characters into a single `/`.
pub fn collapse_slashes(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    let mut prev_slash = false;
    for ch in path.chars() {
        if ch == '/' {
            if !prev_slash {
                out.push('/');
            }
            prev_slash = true;
        } else {
            out.push(ch);
            prev_slash = false;
        }
    }
    out
}

/// Normalizes a mounted route prefix to `""` or a single-leading-slash path without trailing slashes.
pub fn normalize_route_prefix(prefix: &str) -> String {
    let collapsed = collapse_slashes(prefix);
    let trimmed = collapsed.trim_end_matches('/');
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.starts_with('/') {
        trimmed.to_owned()
    } else {
        format!("/{trimmed}")
    }
}

/// Builds a root-relative directory redirect `Location` from a route prefix and an already-encoded
/// relative path, guaranteeing it cannot be protocol-relative (`//` or `/\`).
pub fn build_redirect_location(prefix: &str, relative_pathname: &str) -> String {
    let normalized_prefix = normalize_route_prefix(prefix);
    let collapsed_rel = collapse_slashes(relative_pathname);
    let normalized_relative = collapsed_rel.trim_matches('/');
    let raw = if normalized_relative.is_empty() {
        format!("{normalized_prefix}/")
    } else {
        format!("{normalized_prefix}/{normalized_relative}/")
    };
    let escaped = raw.replace('\\', "%5C");
    let collapsed = collapse_slashes(&escaped);
    let location = format!("/{}", collapsed.trim_start_matches('/'));
    if !location.starts_with('/') || location.starts_with("//") || location.starts_with("/\\") {
        "/".to_owned()
    } else {
        location
    }
}

/// Maps an optional [`FsError`] to its HTTP `(status, status_text)`.
pub fn fs_error_status(error: Option<&FsError>) -> (u16, &'static str) {
    match error.map(|e| e.code) {
        None
        | Some(FsErrorCode::NotFound)
        | Some(FsErrorCode::NotADirectory)
        | Some(FsErrorCode::IsADirectory)
        | Some(FsErrorCode::InvalidPath) => (404, "Not Found"),
        Some(FsErrorCode::PermissionDenied) => (403, "Forbidden"),
        Some(_) => (500, "Internal Server Error"),
    }
}

/// Computes a weak `ETag` from `Stats.version` when available, or from `size` and `mtime_ms`.
pub fn compute_etag(stats: &Stats) -> String {
    compute_etag_with_encoding(stats, None)
}

/// Computes a weak `ETag`, optionally suffixed with a content encoding (e.g. `br`, `gzip`)
/// so precompressed representations carry encoding-distinct ETags per RFC 9110.
pub fn compute_etag_with_encoding(stats: &Stats, encoding: Option<&str>) -> String {
    let base = if let Some(version) = &stats.version {
        encode_uri_component(version)
    } else {
        let mtime_ms = stats.mtime_ms.max(0) as u64;
        format!("{:x}-{:x}", stats.size, mtime_ms)
    };
    match encoding {
        Some(enc) if !enc.is_empty() => format!("W/\"{base}-{enc}\""),
        _ => format!("W/\"{base}\""),
    }
}

/// Formats a `Cache-Control` header value from `max_age` (seconds) and `immutable`.
pub fn build_cache_control(max_age: u64, immutable: bool) -> String {
    if immutable {
        format!("public, max-age={max_age}, immutable")
    } else {
        format!("public, max-age={max_age}")
    }
}

/// Formats `mtime_ms` (milliseconds since Unix epoch) as an HTTP-date string.
pub fn format_http_date(mtime_ms: i64) -> Option<String> {
    if mtime_ms < 0 {
        return None;
    }
    let secs = (mtime_ms as u64) / 1000;
    let time = UNIX_EPOCH.checked_add(Duration::from_secs(secs))?;
    Some(httpdate::fmt_http_date(time))
}

/// Evaluates `If-None-Match` and `If-Modified-Since` per RFC 9110 Sections 13.1.2-13.1.3.
pub fn is_fresh(req_headers: &Headers, etag: Option<&str>, mtime_ms: Option<i64>) -> bool {
    if let Some(if_none_match) = req_headers.get_cow("if-none-match") {
        let Some(etag) = etag else {
            return false;
        };
        let trimmed = if_none_match.trim();
        if trimmed == "*" {
            return true;
        }
        let target_opaque = etag.strip_prefix("W/").unwrap_or(etag);
        return match_etag_list(trimmed, target_opaque);
    }

    if let (Some(if_modified_since), Some(mtime_ms)) =
        (req_headers.get_cow("if-modified-since"), mtime_ms)
    {
        if mtime_ms >= 0 {
            if let Ok(since_time) = httpdate::parse_http_date(if_modified_since.trim()) {
                let since_secs = since_time
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                return (mtime_ms / 1000) <= since_secs;
            }
        }
    }

    false
}

/// Hand-written scanner for `(?:W/)?"[^"]*"` tokens in an `If-None-Match` header.
fn match_etag_list(header: &str, target_opaque: &str) -> bool {
    let bytes = header.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            let start = i;
            i += 1;
            while i < bytes.len() && bytes[i] != b'"' {
                i += 1;
            }
            if i < bytes.len() {
                let token = &header[start..=i];
                if token == target_opaque {
                    return true;
                }
                i += 1;
            }
        } else {
            i += 1;
        }
    }
    false
}

/// Result of parsing an HTTP `Range` header against a representation of `size` bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParsedRange {
    /// Satisfiable inclusive byte range `[start, end]`.
    Range { start: u64, end: u64 },
    /// Syntactically or numerically unsatisfiable `bytes=` range -> respond `416`.
    Unsatisfiable,
    /// Multi-range or non-`bytes` range unit -> ignore and serve `200 OK`.
    Ignore,
}

/// Parses a single byte-range from a `Range` header against `size` per RFC 9110 Section 14.1.2.
pub fn parse_range(header: &str, size: u64) -> ParsedRange {
    let trimmed = header.trim();
    if trimmed.len() < 6 || !trimmed[..6].eq_ignore_ascii_case("bytes=") {
        return ParsedRange::Ignore;
    }
    let spec = trimmed[6..].trim();
    if spec.contains(',') {
        return ParsedRange::Ignore;
    }
    let Some((start_str, end_str)) = spec.split_once('-') else {
        return ParsedRange::Unsatisfiable;
    };
    if (start_str.is_empty() && end_str.is_empty())
        || !start_str.bytes().all(|b| b.is_ascii_digit())
        || !end_str.bytes().all(|b| b.is_ascii_digit())
    {
        return ParsedRange::Unsatisfiable;
    }
    if size == 0 {
        return ParsedRange::Unsatisfiable;
    }
    if start_str.is_empty() {
        let Ok(suffix) = end_str.parse::<u64>() else {
            return ParsedRange::Unsatisfiable;
        };
        if suffix == 0 {
            return ParsedRange::Unsatisfiable;
        }
        let start = size.saturating_sub(suffix);
        return ParsedRange::Range {
            start,
            end: size - 1,
        };
    }
    let Ok(start) = start_str.parse::<u64>() else {
        return ParsedRange::Unsatisfiable;
    };
    if start >= size {
        return ParsedRange::Unsatisfiable;
    }
    if end_str.is_empty() {
        return ParsedRange::Range {
            start,
            end: size - 1,
        };
    }
    let Ok(end) = end_str.parse::<u64>() else {
        return ParsedRange::Unsatisfiable;
    };
    if end < start {
        return ParsedRange::Unsatisfiable;
    }
    ParsedRange::Range {
        start,
        end: end.min(size - 1),
    }
}

/// Returns whether a missing request is an HTML navigation route eligible for `spa_fallback`.
pub fn is_spa_route(req: &Request, url: &Url) -> bool {
    if req.accepts(&["text/html"]).is_none() {
        return false;
    }
    let pathname = url.path();
    if pathname.ends_with('/') {
        return true;
    }
    let raw_last = pathname.rsplit('/').next().unwrap_or("");
    let last_segment = decode_uri_component(raw_last);
    match content_type(&last_segment) {
        None => true,
        Some(mime) => mime.starts_with("text/html"),
    }
}

/// Returns `true` if any `/`-delimited path segment starts with `.` (e.g. `.env`, `nested/.git/config`).
///
/// Runs in a single O(n) pass with zero allocations.
pub fn has_dotfile_segment(path: &str) -> bool {
    path.split('/').any(|segment| segment.starts_with('.'))
}

/// Supported precompressed sidecar encodings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrecompressedEncoding {
    /// Brotli (`.br`).
    Brotli,
    /// Gzip (`.gz`).
    Gzip,
}

impl PrecompressedEncoding {
    /// Returns the HTTP `Content-Encoding` token for this encoding.
    pub const fn content_encoding(self) -> &'static str {
        match self {
            Self::Brotli => "br",
            Self::Gzip => "gzip",
        }
    }

    /// Returns the sidecar filename extension for this encoding.
    pub const fn extension(self) -> &'static str {
        match self {
            Self::Brotli => ".br",
            Self::Gzip => ".gz",
        }
    }
}

/// Parses an RFC 9110 quality value (`0.0..=1.0`, at most 5 ASCII characters).
fn parse_qvalue(raw: &str) -> Option<f32> {
    if raw.is_empty() || raw.len() > 5 {
        return None;
    }
    let val: f32 = raw.parse().ok()?;
    if val.is_finite() && (0.0..=1.0).contains(&val) {
        Some(val)
    } else {
        None
    }
}

/// Parses an `Accept-Encoding` header without regex and returns acceptable precompressed
/// encodings (`br`, `gzip`) ordered by descending quality weight, ranking `br` ahead of `gzip`
/// on equal weights and rejecting `q=0`.
pub fn parse_accept_encoding(header: &str) -> Vec<PrecompressedEncoding> {
    let mut br_q: Option<f32> = None;
    let mut gzip_q: Option<f32> = None;
    let mut wildcard_q: Option<f32> = None;

    for raw_item in header.split(',') {
        let item = raw_item.trim();
        if item.is_empty() {
            continue;
        }
        let mut parts = item.split(';');
        let coding = parts.next().unwrap_or("").trim();
        if coding.is_empty() {
            continue;
        }

        let mut q: f32 = 1.0;
        let mut valid_q = true;
        for param in parts {
            let param = param.trim();
            if let Some((k, v)) = param.split_once('=') {
                if k.trim().eq_ignore_ascii_case("q") {
                    match parse_qvalue(v.trim()) {
                        Some(parsed) => q = parsed,
                        None => {
                            valid_q = false;
                            break;
                        }
                    }
                }
            }
        }
        if !valid_q {
            continue;
        }

        if coding == "*" {
            wildcard_q = Some(wildcard_q.map_or(q, |prev| prev.max(q)));
        } else if coding.eq_ignore_ascii_case("br") {
            br_q = Some(br_q.map_or(q, |prev| prev.max(q)));
        } else if coding.eq_ignore_ascii_case("gzip") || coding.eq_ignore_ascii_case("x-gzip") {
            gzip_q = Some(gzip_q.map_or(q, |prev| prev.max(q)));
        }
    }

    let effective_br = br_q.or(wildcard_q).unwrap_or(0.0);
    let effective_gzip = gzip_q.or(wildcard_q).unwrap_or(0.0);

    match (effective_br > 0.0, effective_gzip > 0.0) {
        (true, true) => {
            if effective_gzip > effective_br {
                vec![PrecompressedEncoding::Gzip, PrecompressedEncoding::Brotli]
            } else {
                vec![PrecompressedEncoding::Brotli, PrecompressedEncoding::Gzip]
            }
        }
        (true, false) => vec![PrecompressedEncoding::Brotli],
        (false, true) => vec![PrecompressedEncoding::Gzip],
        (false, false) => Vec::new(),
    }
}

/// Ensures `SystemTime` conversion helper is available for tests.
#[allow(dead_code)]
pub fn system_time_ms(t: SystemTime) -> i64 {
    t.duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

//! Zero-regex HTTP helpers for `cordis_server::static_files`: path normalization, safe redirect
//! Location building, strong/weak ETags, RFC 9110 conditional freshness and `If-Range` validation,
//! single byte-range parsing, and SPA route eligibility.

use std::time::{Duration, UNIX_EPOCH};

use cordis_fs::{FsError, FsErrorCode, Stats};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use url::Url;

use crate::{Headers, Request};

use super::mime::content_type;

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
    crate::http_util::decode_percent_lenient(input)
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
        Some(FsErrorCode::PermissionDenied) | Some(FsErrorCode::InterceptDenied) => {
            (403, "Forbidden")
        }
        Some(_) => (500, "Internal Server Error"),
    }
}

/// Computes a strong `ETag` from `Stats.version` when available, or from `size` and `mtime_ms`.
pub fn compute_etag(stats: &Stats) -> String {
    compute_etag_with_encoding(stats, None)
}

/// Computes a strong `ETag`, optionally suffixed with a content encoding (e.g. `br`, `gzip`)
/// so precompressed representations carry encoding-distinct ETags per RFC 9110.
pub fn compute_etag_with_encoding(stats: &Stats, encoding: Option<&str>) -> String {
    compute_etag_with_options(stats, encoding, true)
}

/// Computes an `ETag` with explicit strength (`strong = true` emits `"..."`; `strong = false`
/// emits weak `W/"..."`), optionally suffixed with a content encoding (e.g. `br`, `gzip`).
pub fn compute_etag_with_options(stats: &Stats, encoding: Option<&str>, strong: bool) -> String {
    let base = if let Some(version) = &stats.version {
        encode_uri_component(version)
    } else {
        let mtime_ms = stats.mtime_ms.max(0) as u64;
        format!("{:x}-{:x}", stats.size, mtime_ms)
    };
    let prefix = if strong { "" } else { "W/" };
    match encoding {
        Some(enc) if !enc.is_empty() => format!("{prefix}\"{base}-{enc}\""),
        _ => format!("{prefix}\"{base}\""),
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
        && mtime_ms >= 0
        && let Ok(since_time) = httpdate::parse_http_date(if_modified_since.trim())
    {
        let since_secs = since_time
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        return (mtime_ms / 1000) <= since_secs;
    }

    false
}

/// Evaluates `If-Range` per RFC 9110 Section 13.1.5.
///
/// Returns `true` if the request has no `If-Range` header or if the validator matches:
/// - Entity-tags require strong comparison: weak tags (`W/"..."`) are rejected and strong tags
///   must match the representation's strong `ETag` byte-for-byte.
/// - HTTP-dates are parsed via `httpdate::parse_http_date` and require exact one-second equality
///   with `mtime_ms`.
/// - Malformed or unparseable values return `false` so the caller ignores `Range` and serves
///   `200 OK`.
pub fn if_range_matches(req_headers: &Headers, etag: Option<&str>, mtime_ms: Option<i64>) -> bool {
    let Some(if_range) = req_headers.get_cow("if-range") else {
        return true;
    };
    let trimmed = if_range.trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.starts_with("W/") || trimmed.starts_with("w/") {
        return false;
    }
    if trimmed.starts_with('"') {
        let Some(etag) = etag else {
            return false;
        };
        let etag = etag.trim();
        return trimmed.len() >= 2
            && trimmed.ends_with('"')
            && etag.len() >= 2
            && etag.starts_with('"')
            && etag.ends_with('"')
            && trimmed == etag;
    }
    let Some(mtime_ms) = mtime_ms else {
        return false;
    };
    if mtime_ms < 0 {
        return false;
    }
    let Ok(if_range_time) = httpdate::parse_http_date(trimmed) else {
        return false;
    };
    let Ok(if_range_dur) = if_range_time.duration_since(UNIX_EPOCH) else {
        return false;
    };
    if_range_dur.as_secs() == (mtime_ms as u64) / 1000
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
    /// Syntactically valid but unsatisfiable `bytes=` range -> respond `416`.
    Unsatisfiable,
    /// Multi-range, non-`bytes` range unit, or syntactically malformed range -> ignore and serve `200 OK`.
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
        return ParsedRange::Ignore;
    };
    if (start_str.is_empty() && end_str.is_empty())
        || !start_str.bytes().all(|b| b.is_ascii_digit())
        || !end_str.bytes().all(|b| b.is_ascii_digit())
    {
        return ParsedRange::Ignore;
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

/// Parses an `Accept-Encoding` header without regex and returns acceptable precompressed
/// encodings (`br`, `gzip`) ordered by descending quality weight, ranking `br` ahead of `gzip`
/// on equal weights and rejecting `q=0`.
pub fn parse_accept_encoding(header: &str) -> Vec<PrecompressedEncoding> {
    let (explicit, wildcard_q) = crate::accept::parse_accept_encoding(header);
    let br_q = explicit.get("br").map(|&(q, _)| q);
    let gzip_q = explicit.get("gzip").map(|&(q, _)| q);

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fs_error_status_maps_intercept_denied_and_permission_denied_to_403() {
        let intercept_err = FsError::intercept_denied(None, "blocked by intercept");
        assert_eq!(fs_error_status(Some(&intercept_err)), (403, "Forbidden"));

        let perm_err = FsError::new(FsErrorCode::PermissionDenied, None, "denied");
        assert_eq!(fs_error_status(Some(&perm_err)), (403, "Forbidden"));

        let not_found = FsError::new(FsErrorCode::NotFound, None, "missing");
        assert_eq!(fs_error_status(Some(&not_found)), (404, "Not Found"));
        assert_eq!(fs_error_status(None), (404, "Not Found"));
    }

    #[test]
    fn compute_etag_supports_strong_default_and_weak_opt_in() {
        let stats = cordis_fs::Stats {
            entry_type: cordis_fs::EntryType::File,
            size: 128,
            mtime_ms: 1_700_000_000_000,
            mode: None,
            ino: None,
            dev: None,
            version: None,
        };
        let strong = compute_etag(&stats);
        assert!(strong.starts_with('"') && strong.ends_with('"'));
        assert!(!strong.starts_with("W/"));

        let strong_br = compute_etag_with_encoding(&stats, Some("br"));
        assert!(strong_br.starts_with('"') && strong_br.ends_with("-br\""));

        let weak = compute_etag_with_options(&stats, None, false);
        assert_eq!(weak, format!("W/{strong}"));

        let weak_gz = compute_etag_with_options(&stats, Some("gzip"), false);
        assert!(weak_gz.starts_with("W/\"") && weak_gz.ends_with("-gzip\""));
    }

    #[test]
    fn is_fresh_uses_weak_comparison_for_strong_and_weak_etags() {
        let mut h_weak = Headers::new();
        h_weak.set("if-none-match", "W/\"abc\"");
        assert!(is_fresh(&h_weak, Some("\"abc\""), None));
        assert!(is_fresh(&h_weak, Some("W/\"abc\""), None));

        let mut h_strong = Headers::new();
        h_strong.set("if-none-match", "\"abc\"");
        assert!(is_fresh(&h_strong, Some("\"abc\""), None));
        assert!(is_fresh(&h_strong, Some("W/\"abc\""), None));
    }

    #[test]
    fn if_range_matches_validates_strong_etags_and_exact_http_dates() {
        let mtime_ms = 1_700_000_000_456;
        let lm = format_http_date(mtime_ms).unwrap();
        let earlier = format_http_date(mtime_ms - 1_000).unwrap();
        let later = format_http_date(mtime_ms + 1_000).unwrap();

        // Absent If-Range always matches.
        let empty = Headers::new();
        assert!(if_range_matches(&empty, Some("\"v1\""), Some(mtime_ms)));
        assert!(if_range_matches(&empty, None, None));

        // Exact strong ETag match.
        let mut h = Headers::new();
        h.set("if-range", "\"v1\"");
        assert!(if_range_matches(&h, Some("\"v1\""), Some(mtime_ms)));
        assert!(!if_range_matches(&h, Some("\"v2\""), Some(mtime_ms)));
        assert!(!if_range_matches(&h, Some("W/\"v1\""), Some(mtime_ms)));
        assert!(!if_range_matches(&h, None, Some(mtime_ms)));

        // Weak If-Range is always rejected per RFC 9110 Section 13.1.5.
        for weak in ["W/\"v1\"", "w/\"v1\""] {
            let mut hw = Headers::new();
            hw.set("if-range", weak);
            assert!(!if_range_matches(&hw, Some("\"v1\""), Some(mtime_ms)));
            assert!(!if_range_matches(&hw, Some("W/\"v1\""), Some(mtime_ms)));
        }

        // Exact HTTP-date match (one-second precision).
        let mut hd = Headers::new();
        hd.set("if-range", &lm);
        assert!(if_range_matches(&hd, Some("\"v1\""), Some(mtime_ms)));
        assert!(if_range_matches(&hd, Some("W/\"v1\""), Some(mtime_ms)));
        assert!(!if_range_matches(&hd, Some("\"v1\""), None));
        assert!(!if_range_matches(&hd, Some("\"v1\""), Some(-1)));

        // Stale or future HTTP-dates do not match.
        for other_date in [earlier, later] {
            let mut h_other = Headers::new();
            h_other.set("if-range", &other_date);
            assert!(!if_range_matches(&h_other, Some("\"v1\""), Some(mtime_ms)));
        }

        // Malformed values return false.
        for bad in ["", "   ", "\"", "\"v1", "\"v1\", \"v2\"", "not-a-date"] {
            let mut hb = Headers::new();
            hb.set("if-range", bad);
            assert!(
                !if_range_matches(&hb, Some("\"v1\""), Some(mtime_ms)),
                "expected false for bad If-Range={bad:?}"
            );
        }
    }
}

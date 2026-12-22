//! Shared zero-regex HTTP utilities for `cordis-server`:
//! - RFC 9110 header token & strict control-byte header value validation
//! - Canonical hop-by-hop header list & `Connection` header token parsing
//! - Unified percent-decoding (strict URI component, lenient path, query `+` component)
//! - Direct typed JSON serialization (`sonic-rs` on native targets, `serde_json` on `wasm32`)

use std::borrow::Cow;
use std::collections::BTreeSet;

use crate::body::Headers;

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

/// Strips forbidden RFC 9110 ASCII control bytes (`0x00..=0x08`, `0x0A..=0x1F`, and `0x7F`)
/// from an HTTP field value or status text while preserving horizontal tab (`0x09`),
/// printable ASCII, and valid UTF-8 non-ASCII characters.
///
/// Fast-paths clean values via [`is_valid_header_value`] to avoid allocating.
#[inline]
pub fn sanitize_header_value(value: &str) -> Cow<'_, str> {
    if is_valid_header_value(value) {
        return Cow::Borrowed(value);
    }
    Cow::Owned(
        value
            .chars()
            .filter(|&c| !matches!(c, '\x00'..='\x08' | '\x0A'..='\x1F' | '\x7F'))
            .collect(),
    )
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
pub(crate) fn decode_percent_bytes_lenient(input: &str, plus_as_space: bool) -> Cow<'_, [u8]> {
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

/// 256-byte O(1) lookup table for characters preserved unencoded by JavaScript `encodeURIComponent`:
/// `A-Z`, `a-z`, `0-9`, `-`, `_`, `.`, `!`, `~`, `*`, `'`, `(`, `)`.
const URI_COMPONENT_SAFE: [bool; 256] = {
    let mut table = [false; 256];
    let mut i = 0usize;
    while i < 256 {
        let b = i as u8;
        table[i] = b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')'
            );
        i += 1;
    }
    table
};

const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

/// Percent-encodes `input` matching JavaScript `encodeURIComponent` using a 256-byte O(1) lookup
/// table.
pub fn encode_uri_component(input: &str) -> String {
    let bytes = input.as_bytes();
    if bytes.iter().all(|&b| URI_COMPONENT_SAFE[b as usize]) {
        return input.to_owned();
    }
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        if URI_COMPONENT_SAFE[b as usize] {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX_UPPER[(b >> 4) as usize] as char);
            out.push(HEX_UPPER[(b & 0x0f) as usize] as char);
        }
    }
    out
}

/// Parses an RFC 9110 HTTP-date (IMF-fixdate, RFC 850, or `asctime`) into Unix timestamp
/// seconds (which may be negative for dates before `1970-01-01T00:00:00Z`).
pub fn parse_http_date(input: &str) -> Option<i64> {
    let bytes = input.trim_ascii().as_bytes();
    if bytes.len() == 29 && &bytes[3..5] == b", " {
        parse_imf_fixdate(bytes)
    } else if bytes.len() == 24 && bytes[3] == b' ' && bytes[7] == b' ' {
        parse_asctime(bytes)
    } else {
        parse_rfc850(bytes)
    }
}

/// Formats `unix_secs` (seconds since `1970-01-01T00:00:00Z`) as an RFC 9110 IMF-fixdate string
/// (e.g. `Sun, 06 Nov 1994 08:49:37 GMT`).
///
/// Returns `None` if the resulting year cannot be represented as a 4-digit year (`0000..=9999`).
pub fn format_http_date(unix_secs: u64) -> Option<String> {
    const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];

    let days = i64::try_from(unix_secs / 86_400).ok()?;
    let rem = (unix_secs % 86_400) as u32;
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let sec = rem % 60;

    // Howard Hinnant's O(1) days-to-civil algorithm (epoch 1970-01-01 = 0).
    let z = days.checked_add(719_468)?;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u8;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as usize;
    let year = y + i64::from(month <= 2);
    if !(0..=9999).contains(&year) {
        return None;
    }
    let wday = WEEKDAYS[(days + 4).rem_euclid(7) as usize];
    let mon = MONTHS[month - 1];
    Some(format!(
        "{wday}, {day:02} {mon} {year:04} {hour:02}:{min:02}:{sec:02} GMT"
    ))
}

/// Computes an RFC 9110 `ETag` from raw payload bytes using BLAKE3.
///
/// When `strong` is `true`, emits a strong entity-tag (`"<hex>"`); when `false`,
/// emits a weak entity-tag (`W/"<hex>"`).
pub fn compute_etag_bytes(bytes: &[u8], strong: bool) -> String {
    let hex = blake3::hash(bytes).to_hex();
    if strong {
        format!("\"{hex}\"")
    } else {
        format!("W/\"{hex}\"")
    }
}

/// Evaluates `If-None-Match` and `If-Modified-Since` per RFC 9110 Sections 13.1.2-13.1.3.
///
/// `If-None-Match` takes precedence over `If-Modified-Since`. Entity-tag matching uses
/// weak comparison (ignoring the `W/` prefix) and supports comma-separated lists and `*`.
pub fn is_fresh(req_headers: &Headers, etag: Option<&str>, mtime_ms: Option<i64>) -> bool {
    if let Some(if_none_match) = req_headers.get_cow("if-none-match") {
        let trimmed = if_none_match.trim();
        if trimmed == "*" {
            return true;
        }
        let Some(etag) = etag else {
            return false;
        };
        let etag = etag.trim();
        let target_opaque = etag.strip_prefix("W/").unwrap_or(etag);
        return match_etag_list(trimmed, target_opaque);
    }

    if let (Some(if_modified_since), Some(mtime_ms)) =
        (req_headers.get_cow("if-modified-since"), mtime_ms)
        && mtime_ms >= 0
        && let Some(since_secs) = parse_http_date(if_modified_since.trim())
    {
        return (mtime_ms / 1000) <= since_secs;
    }

    false
}

/// Hand-written scanner for `(?:W/)?"[^"]*"` tokens in an `If-None-Match` header.
fn match_etag_list(header: &str, target_opaque: &str) -> bool {
    if target_opaque.len() < 2 || !target_opaque.starts_with('"') || !target_opaque.ends_with('"') {
        return false;
    }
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

fn parse_imf_fixdate(b: &[u8]) -> Option<i64> {
    if b.len() != 29
        || !is_short_weekday(&b[0..3])
        || &b[3..5] != b", "
        || b[7] != b' '
        || b[11] != b' '
        || b[16] != b' '
        || &b[25..29] != b" GMT"
    {
        return None;
    }
    let day = parse_u8_2(&b[5..7])?;
    let month = parse_month(&b[8..11])?;
    let year = parse_i64_4(&b[12..16])?;
    let (hour, min, sec) = parse_hms(&b[17..25])?;
    to_unix_secs(year, month, day, hour, min, sec)
}

fn parse_rfc850(b: &[u8]) -> Option<i64> {
    let comma = b.iter().position(|&c| c == b',')?;
    if !is_long_weekday(&b[..comma]) || b.get(comma + 1) != Some(&b' ') {
        return None;
    }
    let rest = &b[comma + 2..];
    if rest.len() != 22
        || rest[2] != b'-'
        || rest[6] != b'-'
        || rest[9] != b' '
        || &rest[18..22] != b" GMT"
    {
        return None;
    }
    let day = parse_u8_2(&rest[0..2])?;
    let month = parse_month(&rest[3..6])?;
    let yy = i64::from(parse_u8_2(&rest[7..9])?);
    let year = if yy < 70 { 2000 + yy } else { 1900 + yy };
    let (hour, min, sec) = parse_hms(&rest[10..18])?;
    to_unix_secs(year, month, day, hour, min, sec)
}

fn parse_asctime(b: &[u8]) -> Option<i64> {
    if b.len() != 24
        || !is_short_weekday(&b[0..3])
        || b[3] != b' '
        || b[7] != b' '
        || b[10] != b' '
        || b[19] != b' '
    {
        return None;
    }
    let month = parse_month(&b[4..7])?;
    let day = if b[8] == b' ' {
        parse_digit(b[9])?
    } else {
        parse_u8_2(&b[8..10])?
    };
    let (hour, min, sec) = parse_hms(&b[11..19])?;
    let year = parse_i64_4(&b[20..24])?;
    to_unix_secs(year, month, day, hour, min, sec)
}

#[inline]
fn is_short_weekday(b: &[u8]) -> bool {
    matches!(
        b,
        b"Mon" | b"Tue" | b"Wed" | b"Thu" | b"Fri" | b"Sat" | b"Sun"
    )
}

#[inline]
fn is_long_weekday(b: &[u8]) -> bool {
    matches!(
        b,
        b"Monday" | b"Tuesday" | b"Wednesday" | b"Thursday" | b"Friday" | b"Saturday" | b"Sunday"
    )
}

#[inline]
fn parse_month(b: &[u8]) -> Option<u8> {
    match b {
        b"Jan" => Some(1),
        b"Feb" => Some(2),
        b"Mar" => Some(3),
        b"Apr" => Some(4),
        b"May" => Some(5),
        b"Jun" => Some(6),
        b"Jul" => Some(7),
        b"Aug" => Some(8),
        b"Sep" => Some(9),
        b"Oct" => Some(10),
        b"Nov" => Some(11),
        b"Dec" => Some(12),
        _ => None,
    }
}

#[inline]
fn parse_digit(b: u8) -> Option<u8> {
    b.is_ascii_digit().then(|| b - b'0')
}

#[inline]
fn parse_u8_2(b: &[u8]) -> Option<u8> {
    let hi = parse_digit(b[0])?;
    let lo = parse_digit(b[1])?;
    Some(hi * 10 + lo)
}

#[inline]
fn parse_i64_4(b: &[u8]) -> Option<i64> {
    let d0 = i64::from(parse_digit(b[0])?);
    let d1 = i64::from(parse_digit(b[1])?);
    let d2 = i64::from(parse_digit(b[2])?);
    let d3 = i64::from(parse_digit(b[3])?);
    Some(d0 * 1000 + d1 * 100 + d2 * 10 + d3)
}

#[inline]
fn parse_hms(b: &[u8]) -> Option<(u8, u8, u8)> {
    if b[2] != b':' || b[5] != b':' {
        return None;
    }
    let hour = parse_u8_2(&b[0..2])?;
    let min = parse_u8_2(&b[3..5])?;
    let sec = parse_u8_2(&b[6..8])?;
    if hour > 23 || min > 59 || sec > 59 {
        return None;
    }
    Some((hour, min, sec))
}

#[inline]
const fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

#[inline]
const fn days_in_month(year: i64, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

#[inline]
fn to_unix_secs(year: i64, month: u8, day: u8, hour: u8, min: u8, sec: u8) -> Option<i64> {
    if day == 0 || day > days_in_month(year, month) {
        return None;
    }
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + u64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + (doe as i64) - 719_468;
    let secs = days
        .checked_mul(86_400)?
        .checked_add(i64::from(hour) * 3_600 + i64::from(min) * 60 + i64::from(sec))?;
    Some(secs)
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
#[doc(hidden)]
pub fn to_json_vec<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, String> {
    sonic_rs::to_vec(value).map_err(|err| err.to_string())
}

/// Serializes `value` directly to JSON bytes without intermediate DOM allocations.
#[cfg(target_arch = "wasm32")]
#[doc(hidden)]
pub fn to_json_vec<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, String> {
    serde_json::to_vec(value).map_err(|err| err.to_string())
}

/// Classification of a JSON parsing or deserialization error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsonErrorKind {
    /// Malformed JSON syntax, unexpected EOF, or invalid UTF-8 bytes.
    Syntax,
    /// Valid JSON syntax that failed to deserialize into the target Rust type.
    Data,
}

impl JsonErrorKind {
    /// Returns the stable machine-readable kind string (`"syntax"` or `"data"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Syntax => "syntax",
            Self::Data => "data",
        }
    }
}

/// Structured JSON parse error preserving classification, source position, and parser message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonParseError {
    pub kind: JsonErrorKind,
    pub reason: String,
    pub line: Option<usize>,
    pub column: Option<usize>,
}

#[cfg(not(target_arch = "wasm32"))]
#[cold]
fn classify_json_error(err: sonic_rs::Error) -> JsonParseError {
    let kind = if err.is_unmatched_type() || err.is_not_found() {
        JsonErrorKind::Data
    } else {
        JsonErrorKind::Syntax
    };
    let line = (err.line() > 0).then_some(err.line());
    let column = (err.column() > 0).then_some(err.column());
    JsonParseError {
        kind,
        reason: err.to_string(),
        line,
        column,
    }
}

#[cfg(target_arch = "wasm32")]
#[cold]
fn classify_json_error(err: serde_json::Error) -> JsonParseError {
    let kind = match err.classify() {
        serde_json::error::Category::Data => JsonErrorKind::Data,
        serde_json::error::Category::Syntax
        | serde_json::error::Category::Eof
        | serde_json::error::Category::Io => JsonErrorKind::Syntax,
    };
    let line = (err.line() > 0).then_some(err.line());
    let column = (err.column() > 0).then_some(err.column());
    JsonParseError {
        kind,
        reason: err.to_string(),
        line,
        column,
    }
}

/// Deserializes `T` directly from JSON UTF-8 bytes without an intermediate `String` copy.
///
/// Uses SIMD-accelerated `sonic-rs` on native targets and `serde_json` on `wasm32`,
/// strictly rejecting invalid UTF-8 byte sequences.
#[cfg(not(target_arch = "wasm32"))]
#[doc(hidden)]
pub fn from_json_slice<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
    sonic_rs::from_slice(bytes).map_err(|err| err.to_string())
}

/// Deserializes `T` directly from JSON UTF-8 bytes without an intermediate `String` copy.
#[cfg(target_arch = "wasm32")]
#[doc(hidden)]
pub fn from_json_slice<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
    serde_json::from_slice(bytes).map_err(|err| err.to_string())
}

/// Deserializes `T` directly from JSON UTF-8 bytes, classifying failures into syntax vs. data
/// errors and preserving parser diagnostics without allocating on the success path.
#[cfg(not(target_arch = "wasm32"))]
#[doc(hidden)]
pub fn from_json_slice_detailed<T: serde::de::DeserializeOwned>(
    bytes: &[u8],
) -> Result<T, JsonParseError> {
    sonic_rs::from_slice(bytes).map_err(classify_json_error)
}

/// Deserializes `T` directly from JSON UTF-8 bytes, classifying failures into syntax vs. data
/// errors and preserving parser diagnostics without allocating on the success path.
#[cfg(target_arch = "wasm32")]
#[doc(hidden)]
pub fn from_json_slice_detailed<T: serde::de::DeserializeOwned>(
    bytes: &[u8],
) -> Result<T, JsonParseError> {
    serde_json::from_slice(bytes).map_err(classify_json_error)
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

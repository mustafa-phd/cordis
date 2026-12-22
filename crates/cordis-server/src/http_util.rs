//! Shared zero-regex HTTP utilities for `cordis-server`.

use std::borrow::Cow;
use std::collections::BTreeSet;

use crate::body::Headers;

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

#[inline]
pub fn is_valid_header_value(value: &str) -> bool {
    !value.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
}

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

pub fn collect_connection_tokens(value: &str, out: &mut impl Extend<String>) {
    for field in value.split(',') {
        let normalized = if memchr::memchr2(b'\r', b'\n', field.as_bytes()).is_some() {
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

pub fn collect_blocked_headers<'a, I>(headers: I, reserved: &[&str]) -> BTreeSet<String>
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    let mut blocked: BTreeSet<String> = reserved.iter().map(|s| (*s).to_owned()).collect();
    for (name, value) in headers {
        let is_conn = if memchr::memchr2(b'\r', b'\n', name.as_bytes()).is_some() {
            name.chars()
                .filter(|&c| c != '\r' && c != '\n')
                .collect::<String>()
                .trim()
                .eq_ignore_ascii_case("connection")
        } else {
            name.trim().eq_ignore_ascii_case("connection")
        };
        if is_conn {
            collect_connection_tokens(value, &mut blocked);
        }
    }
    blocked
}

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

pub(crate) fn decode_percent_bytes_lenient(input: &str, plus_as_space: bool) -> Cow<'_, [u8]> {
    let bytes = input.as_bytes();
    if !bytes
        .iter()
        .any(|&b| b == b'%' || (plus_as_space && b == b'+'))
    {
        return Cow::Borrowed(bytes);
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if plus_as_space && bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (
                cordis_core::hex_nibble(bytes[i + 1]),
                cordis_core::hex_nibble(bytes[i + 2]),
            )
        {
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    Cow::Owned(out)
}

pub fn decode_percent_lenient(input: &str) -> String {
    match decode_percent_bytes_lenient(input, false) {
        Cow::Borrowed(_) => input.to_owned(),
        Cow::Owned(out) => String::from_utf8(out).unwrap_or_else(|_| input.to_owned()),
    }
}

pub fn decode_query_component(input: &str) -> String {
    match decode_percent_bytes_lenient(input, true) {
        Cow::Borrowed(_) => input.to_owned(),
        Cow::Owned(out) => String::from_utf8_lossy(&out).into_owned(),
    }
}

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

pub fn parse_http_date(input: &str) -> Option<i64> {
    let b = input.trim_ascii().as_bytes();
    if b.len() == 29 && &b[3..5] == b", " {
        parse_imf_fixdate(b)
    } else if b.len() == 24 && b[3] == b' ' && b[7] == b' ' {
        parse_asctime(b)
    } else {
        parse_rfc850(b)
    }
}

pub fn format_http_date(unix_secs: u64) -> Option<String> {
    const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let days = i64::try_from(unix_secs / 86_400).ok()?;
    let rem = (unix_secs % 86_400) as u32;
    let (hour, min, sec) = (rem / 3_600, (rem % 3_600) / 60, rem % 60);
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
    (0..=9999).contains(&year).then(|| {
        format!(
            "{}, {day:02} {} {year:04} {hour:02}:{min:02}:{sec:02} GMT",
            WEEKDAYS[(days + 4).rem_euclid(7) as usize],
            MONTHS[month - 1]
        )
    })
}

pub fn compute_etag_bytes(bytes: &[u8], strong: bool) -> String {
    let hex = blake3::hash(bytes).to_hex();
    if strong {
        format!("\"{hex}\"")
    } else {
        format!("W/\"{hex}\"")
    }
}

pub fn is_fresh(req_headers: &Headers, etag: Option<&str>, mtime_ms: Option<i64>) -> bool {
    if let Some(inm) = req_headers.get_cow("if-none-match") {
        let trimmed = inm.trim();
        if trimmed == "*" {
            return true;
        }
        let Some(etag) = etag else { return false };
        let etag = etag.trim();
        return match_etag_list(trimmed, etag.strip_prefix("W/").unwrap_or(etag));
    }
    if let (Some(ims), Some(mtime_ms)) = (req_headers.get_cow("if-modified-since"), mtime_ms)
        && mtime_ms >= 0
        && let Some(since_secs) = parse_http_date(ims.trim())
    {
        return (mtime_ms / 1000) <= since_secs;
    }
    false
}

fn match_etag_list(header: &str, target: &str) -> bool {
    if target.len() < 2 || !target.starts_with('"') || !target.ends_with('"') {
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
                if &header[start..=i] == target {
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
        || !matches!(
            &b[0..3],
            b"Mon" | b"Tue" | b"Wed" | b"Thu" | b"Fri" | b"Sat" | b"Sun"
        )
        || &b[3..5] != b", "
        || b[7] != b' '
        || b[11] != b' '
        || b[16] != b' '
        || &b[25..29] != b" GMT"
    {
        return None;
    }
    let (hour, min, sec) = parse_hms(&b[17..25])?;
    to_unix_secs(
        parse_i64_4(&b[12..16])?,
        parse_month(&b[8..11])?,
        parse_u8_2(&b[5..7])?,
        hour,
        min,
        sec,
    )
}

fn parse_rfc850(b: &[u8]) -> Option<i64> {
    let comma = b.iter().position(|&c| c == b',')?;
    if !matches!(
        &b[..comma],
        b"Monday" | b"Tuesday" | b"Wednesday" | b"Thursday" | b"Friday" | b"Saturday" | b"Sunday"
    ) || b.get(comma + 1) != Some(&b' ')
    {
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
    let yy = i64::from(parse_u8_2(&rest[7..9])?);
    let year = if yy < 70 { 2000 + yy } else { 1900 + yy };
    let (hour, min, sec) = parse_hms(&rest[10..18])?;
    to_unix_secs(
        year,
        parse_month(&rest[3..6])?,
        parse_u8_2(&rest[0..2])?,
        hour,
        min,
        sec,
    )
}

fn parse_asctime(b: &[u8]) -> Option<i64> {
    if b.len() != 24
        || !matches!(
            &b[0..3],
            b"Mon" | b"Tue" | b"Wed" | b"Thu" | b"Fri" | b"Sat" | b"Sun"
        )
        || b[3] != b' '
        || b[7] != b' '
        || b[10] != b' '
        || b[19] != b' '
    {
        return None;
    }
    let day = if b[8] == b' ' {
        parse_digit(b[9])?
    } else {
        parse_u8_2(&b[8..10])?
    };
    let (hour, min, sec) = parse_hms(&b[11..19])?;
    to_unix_secs(
        parse_i64_4(&b[20..24])?,
        parse_month(&b[4..7])?,
        day,
        hour,
        min,
        sec,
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
    Some(parse_digit(b[0])? * 10 + parse_digit(b[1])?)
}

#[inline]
fn parse_i64_4(b: &[u8]) -> Option<i64> {
    Some(
        i64::from(parse_digit(b[0])?) * 1000
            + i64::from(parse_digit(b[1])?) * 100
            + i64::from(parse_digit(b[2])?) * 10
            + i64::from(parse_digit(b[3])?),
    )
}

#[inline]
fn parse_hms(b: &[u8]) -> Option<(u8, u8, u8)> {
    if b[2] != b':' || b[5] != b':' {
        return None;
    }
    let (h, m, s) = (
        parse_u8_2(&b[0..2])?,
        parse_u8_2(&b[3..5])?,
        parse_u8_2(&b[6..8])?,
    );
    (h <= 23 && m <= 59 && s <= 59).then_some((h, m, s))
}

#[inline]
fn to_unix_secs(year: i64, month: u8, day: u8, hour: u8, min: u8, sec: u8) -> Option<i64> {
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 {
                29
            } else {
                28
            }
        }
        _ => 0,
    };
    if day == 0 || day > max_day {
        return None;
    }
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + u64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + (doe as i64) - 719_468;
    days.checked_mul(86_400)?
        .checked_add(i64::from(hour) * 3_600 + i64::from(min) * 60 + i64::from(sec))
}

#[cfg(not(target_arch = "wasm32"))]
pub type JsonValue = sonic_rs::Value;

#[cfg(target_arch = "wasm32")]
pub type JsonValue = serde_json::Value;

#[cfg(not(target_arch = "wasm32"))]
#[doc(hidden)]
pub fn to_json_vec<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, String> {
    sonic_rs::to_vec(value).map_err(|e| e.to_string())
}

#[cfg(target_arch = "wasm32")]
#[doc(hidden)]
pub fn to_json_vec<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, String> {
    serde_json::to_vec(value).map_err(|e| e.to_string())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsonErrorKind {
    Syntax,
    Data,
}

impl JsonErrorKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Syntax => "syntax",
            Self::Data => "data",
        }
    }
}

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
    JsonParseError {
        kind: if err.is_unmatched_type() || err.is_not_found() {
            JsonErrorKind::Data
        } else {
            JsonErrorKind::Syntax
        },
        reason: err.to_string(),
        line: (err.line() > 0).then_some(err.line()),
        column: (err.column() > 0).then_some(err.column()),
    }
}

#[cfg(target_arch = "wasm32")]
#[cold]
fn classify_json_error(err: serde_json::Error) -> JsonParseError {
    JsonParseError {
        kind: match err.classify() {
            serde_json::error::Category::Data => JsonErrorKind::Data,
            _ => JsonErrorKind::Syntax,
        },
        reason: err.to_string(),
        line: (err.line() > 0).then_some(err.line()),
        column: (err.column() > 0).then_some(err.column()),
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[doc(hidden)]
pub fn from_json_slice<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
    sonic_rs::from_slice(bytes).map_err(|e| e.to_string())
}

#[cfg(target_arch = "wasm32")]
#[doc(hidden)]
pub fn from_json_slice<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
    serde_json::from_slice(bytes).map_err(|e| e.to_string())
}

#[cfg(not(target_arch = "wasm32"))]
#[doc(hidden)]
pub fn from_json_slice_detailed<T: serde::de::DeserializeOwned>(
    bytes: &[u8],
) -> Result<T, JsonParseError> {
    sonic_rs::from_slice(bytes).map_err(classify_json_error)
}

#[cfg(target_arch = "wasm32")]
#[doc(hidden)]
pub fn from_json_slice_detailed<T: serde::de::DeserializeOwned>(
    bytes: &[u8],
) -> Result<T, JsonParseError> {
    serde_json::from_slice(bytes).map_err(classify_json_error)
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn from_json_slice_seed<'de, S: serde::de::DeserializeSeed<'de>>(
    bytes: &'de [u8],
    seed: S,
) -> Result<S::Value, String> {
    let text = std::str::from_utf8(bytes).map_err(|e| e.to_string())?;
    let mut de = sonic_rs::Deserializer::from_str(text);
    let val = seed.deserialize(&mut de).map_err(|e| e.to_string())?;
    de.end().map_err(|e| e.to_string())?;
    Ok(val)
}

#[cfg(target_arch = "wasm32")]
pub(crate) fn from_json_slice_seed<'de, S: serde::de::DeserializeSeed<'de>>(
    bytes: &'de [u8],
    seed: S,
) -> Result<S::Value, String> {
    let mut de = serde_json::Deserializer::from_slice(bytes);
    let val = seed.deserialize(&mut de).map_err(|e| e.to_string())?;
    de.end().map_err(|e| e.to_string())?;
    Ok(val)
}

//! Zero-regex, O(1) HTTP-date parsing and single-pass percent-decoding helpers for `cordis-http`.

use std::borrow::Cow;

/// Parses an RFC 9110 HTTP-date (IMF-fixdate, RFC 850, or `asctime`) into Unix timestamp
/// seconds (which may be negative for dates before `1970-01-01T00:00:00Z`).
///
/// Uses fixed-width ASCII byte checks and Howard Hinnant's O(1) civil-calendar conversion
/// with full leap-year and days-in-month validation.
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

fn parse_imf_fixdate(b: &[u8]) -> Option<i64> {
    // Sun, 06 Nov 1994 08:49:37 GMT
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
    // Sunday, 06-Nov-94 08:49:37 GMT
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
    // Sun Nov  6 08:49:37 1994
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
    // Howard Hinnant's O(1) civil-to-days algorithm (epoch 1970-01-01 = 0).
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

/// Strictly decodes `%XX` percent-escapes in a single pass into UTF-8 while preserving `+`
/// literally, matching JavaScript `decodeURIComponent`.
///
/// Returns `Err` if any `%` escape is truncated, contains non-hex digits, or produces
/// invalid UTF-8 bytes.
pub fn decode_percent_strict(input: &str) -> Result<String, &'static str> {
    let bytes = input.as_bytes();
    if !bytes.contains(&b'%') {
        return Ok(input.to_owned());
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err("URI malformed");
            }
            let Some(hi) = cordis_core::hex_nibble(bytes[i + 1]) else {
                return Err("URI malformed");
            };
            let Some(lo) = cordis_core::hex_nibble(bytes[i + 2]) else {
                return Err("URI malformed");
            };
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "URI malformed: invalid UTF-8")
}

/// Leniently decodes `%XX` percent-escapes in a single pass into UTF-8 (lossy on invalid UTF-8
/// byte sequences, preserving malformed `%` escapes and `+` verbatim).
pub fn decode_percent_lossy(input: &str) -> Cow<'_, str> {
    let bytes = input.as_bytes();
    if !bytes.contains(&b'%') {
        return Cow::Borrowed(input);
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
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
    Cow::Owned(String::from_utf8_lossy(&out).into_owned())
}

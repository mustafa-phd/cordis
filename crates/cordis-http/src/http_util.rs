//! Zero-regex, O(1) HTTP-date parsing and single-pass percent-decoding helpers.

use std::borrow::Cow;

pub fn parse_http_date(input: &str) -> Option<i64> {
    let b = input.trim_ascii().as_bytes();
    if b.len() == 29 && &b[3..5] == b", " {
        // IMF-fixdate: Sun, 06 Nov 1994 08:49:37 GMT
        if !matches!(
            &b[0..3],
            b"Mon" | b"Tue" | b"Wed" | b"Thu" | b"Fri" | b"Sat" | b"Sun"
        ) || b[7] != b' '
            || b[11] != b' '
            || b[16] != b' '
            || &b[25..29] != b" GMT"
        {
            return None;
        }
        to_unix_secs(
            parse_i64_4(&b[12..16])?,
            parse_month(&b[8..11])?,
            parse_u8_2(&b[5..7])?,
            parse_hms(&b[17..25])?,
        )
    } else if b.len() == 24 && b[3] == b' ' && b[7] == b' ' {
        // asctime: Sun Nov  6 08:49:37 1994
        if !matches!(
            &b[0..3],
            b"Mon" | b"Tue" | b"Wed" | b"Thu" | b"Fri" | b"Sat" | b"Sun"
        ) || b[10] != b' '
            || b[19] != b' '
        {
            return None;
        }
        let day = if b[8] == b' ' {
            parse_digit(b[9])?
        } else {
            parse_u8_2(&b[8..10])?
        };
        to_unix_secs(
            parse_i64_4(&b[20..24])?,
            parse_month(&b[4..7])?,
            day,
            parse_hms(&b[11..19])?,
        )
    } else {
        // RFC 850: Sunday, 06-Nov-94 08:49:37 GMT
        let comma = b.iter().position(|&c| c == b',')?;
        if !matches!(
            &b[..comma],
            b"Monday"
                | b"Tuesday"
                | b"Wednesday"
                | b"Thursday"
                | b"Friday"
                | b"Saturday"
                | b"Sunday"
        ) || b.get(comma + 1) != Some(&b' ')
        {
            return None;
        }
        let r = &b[comma + 2..];
        if r.len() != 22 || r[2] != b'-' || r[6] != b'-' || r[9] != b' ' || &r[18..22] != b" GMT" {
            return None;
        }
        let yy = i64::from(parse_u8_2(&r[7..9])?);
        to_unix_secs(
            if yy < 70 { 2000 + yy } else { 1900 + yy },
            parse_month(&r[3..6])?,
            parse_u8_2(&r[0..2])?,
            parse_hms(&r[10..18])?,
        )
    }
}

#[inline]
fn parse_month(b: &[u8]) -> Option<u8> {
    const MONTHS: [&[u8; 3]; 12] = [
        b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov",
        b"Dec",
    ];
    MONTHS
        .iter()
        .position(|m| m.as_slice() == b)
        .map(|i| (i + 1) as u8)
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
fn to_unix_secs(year: i64, month: u8, day: u8, (hour, min, sec): (u8, u8, u8)) -> Option<i64> {
    let leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if leap {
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
            let (Some(hi), Some(lo)) = (
                cordis_core::hex_nibble(bytes[i + 1]),
                cordis_core::hex_nibble(bytes[i + 2]),
            ) else {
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

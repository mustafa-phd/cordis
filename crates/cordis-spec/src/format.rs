use crate::schema::StringFormat;
use std::net::{Ipv4Addr, Ipv6Addr};

#[inline]
pub(super) fn check_format(format: StringFormat, s: &str) -> bool {
  let b = s.as_bytes();
  match format {
    StringFormat::Email => b.iter().position(|&c| c == b'@').is_some_and(|at| {
      let (l, d) = (&b[..at], &b[at + 1..]);
      let ok_l = (1..=64).contains(&l.len()) && l[0] != b'.' && l[l.len() - 1] != b'.' && !l.windows(2).any(|w| w == b"..");
      ok_l && l.iter().all(|&c| c.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~.".contains(&c)) && d.contains(&b'.') && is_hostname(d)
    }),
    StringFormat::Uri => b.iter().position(|&c| c == b':').is_some_and(|col| is_scheme(&b[..col]) && !b[col + 1..].is_empty() && is_uri_chars(&b[col + 1..])),
    StringFormat::Uuid => b.len() == 36 && b.iter().enumerate().all(|(i, &c)| if matches!(i, 8 | 13 | 18 | 23) { c == b'-' } else { c.is_ascii_hexdigit() }),
    StringFormat::DateTime => b.len() >= 20 && is_date_prefix(b) && matches!(b[10], b'T' | b't') && is_time(&b[11..]),
    StringFormat::Date => b.len() == 10 && is_date_prefix(b),
    StringFormat::Ipv4 => s.parse::<Ipv4Addr>().is_ok(),
    StringFormat::Ipv6 => s.parse::<Ipv6Addr>().is_ok(),
    StringFormat::Hostname => is_hostname(b),
    StringFormat::Time => is_time(b),
    StringFormat::Duration => is_duration(b),
    StringFormat::JsonPointer => is_json_pointer(b),
    StringFormat::UriReference => is_uri_reference(b),
  }
}
fn dec2(b: &[u8], i: usize) -> Option<u8> {
  let (x, y) = (*b.get(i)?, *b.get(i + 1)?);
  (x.is_ascii_digit() && y.is_ascii_digit()).then(|| (x - b'0') * 10 + (y - b'0'))
}
fn is_date_prefix(b: &[u8]) -> bool {
  let (true, Some(y1), Some(y2), Some(m), Some(d)) = (b.len() >= 10 && b[4] == b'-' && b[7] == b'-', dec2(b, 0), dec2(b, 2), dec2(b, 5), dec2(b, 8)) else { return false };
  let y = u16::from(y1) * 100 + u16::from(y2);
  let feb = 28 + u8::from((y.is_multiple_of(4) && !y.is_multiple_of(100)) || y.is_multiple_of(400));
  [0, 31, feb, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31].get(usize::from(m)).is_some_and(|&max_d| d >= 1 && d <= max_d)
}
fn is_time(b: &[u8]) -> bool {
  let hms = b.len() >= 9 && b[2] == b':' && b[5] == b':' && dec2(b, 0).is_some_and(|h| h <= 23) && dec2(b, 3).is_some_and(|m| m <= 59) && dec2(b, 6).is_some_and(|s| s <= 60);
  let i = if !hms || b[8] != b'.' { 8 } else { 9 + b[9..].iter().take_while(|c| c.is_ascii_digit()).count() };
  hms
    && i != 9
    && match b.get(i..) {
      Some([b'Z' | b'z']) => true,
      Some(tz @ [b'+' | b'-', _, _, b':', _, _]) => dec2(tz, 1).is_some_and(|x| x <= 23) && dec2(tz, 4).is_some_and(|x| x <= 59),
      _ => false,
    }
}
fn is_duration(b: &[u8]) -> bool {
  let Some((&b'P', rest)) = b.split_first() else { return false };
  if rest.is_empty() {
    return false;
  }
  if let Some((&b'W', digits)) = rest.split_last() {
    return !digits.is_empty() && digits.iter().all(u8::is_ascii_digit);
  }
  let mut i = 0;
  let mut date_idx = 0;
  let mut has_date = false;
  while i < rest.len() && rest[i] != b'T' {
    let digits = rest[i..].iter().take_while(|c| c.is_ascii_digit()).count();
    if digits == 0 {
      return false;
    }
    i += digits;
    let Some(&unit) = rest.get(i) else { return false };
    let Some(pos) = b"YMD"[date_idx..].iter().position(|&u| u == unit) else { return false };
    date_idx += pos + 1;
    has_date = true;
    i += 1;
  }
  if i < rest.len() {
    i += 1;
    let mut time_idx = 0;
    let mut has_time = false;
    while i < rest.len() {
      let digits = rest[i..].iter().take_while(|c| c.is_ascii_digit()).count();
      if digits == 0 {
        return false;
      }
      i += digits;
      let Some(&unit) = rest.get(i) else { return false };
      let Some(pos) = b"HMS"[time_idx..].iter().position(|&u| u == unit) else { return false };
      time_idx += pos + 1;
      has_time = true;
      i += 1;
    }
    return has_time;
  }
  has_date
}
fn is_json_pointer(b: &[u8]) -> bool {
  if b.is_empty() {
    return true;
  }
  if b[0] != b'/' {
    return false;
  }
  let mut i = 1;
  while i < b.len() {
    if b[i] == b'~' {
      if !matches!(b.get(i + 1), Some(b'0' | b'1')) {
        return false;
      }
      i += 2;
    } else {
      i += 1;
    }
  }
  true
}
fn is_scheme(b: &[u8]) -> bool {
  !b.is_empty() && b[0].is_ascii_alphabetic() && b[1..].iter().all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.'))
}
fn is_uri_chars(b: &[u8]) -> bool {
  b.iter().enumerate().all(|(i, &c)| {
    if c == b'%' { b.get(i + 1).is_some_and(u8::is_ascii_hexdigit) && b.get(i + 2).is_some_and(u8::is_ascii_hexdigit) } else { c.is_ascii_alphanumeric() || b"-._~:/?#[]@!$&'()*+,;=".contains(&c) }
  })
}
fn is_uri_reference(b: &[u8]) -> bool {
  if let Some(i) = b.iter().position(|&c| matches!(c, b':' | b'/' | b'?' | b'#'))
    && b[i] == b':'
    && !is_scheme(&b[..i])
  {
    return false;
  }
  is_uri_chars(b)
}
fn is_hostname(b: &[u8]) -> bool {
  let label = |l: &[u8]| (1..=63).contains(&l.len()) && l[0].is_ascii_alphanumeric() && l[l.len() - 1].is_ascii_alphanumeric() && l.iter().all(|&c| c.is_ascii_alphanumeric() || c == b'-');
  (1..=253).contains(&b.len()) && b.split(|&c| c == b'.').all(label)
}

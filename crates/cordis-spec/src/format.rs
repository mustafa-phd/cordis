use crate::schema::StringFormat;
use std::net::{Ipv4Addr, Ipv6Addr};

const F_ALPHA: u8 = 1 << 0;
const F_DIGIT: u8 = 1 << 1;
const F_ALNUM: u8 = F_ALPHA | F_DIGIT;
const F_HEX: u8 = 1 << 2;
const F_HOST: u8 = 1 << 3;
const F_SCHEME: u8 = 1 << 4;
const F_EMAIL: u8 = 1 << 5;
const F_URI_REG: u8 = 1 << 6;
const F_URI_DELIM: u8 = 1 << 7;

const LUT: [u8; 256] = {
  let mut t = [0u8; 256];
  let mut i = 0usize;
  while i < 128 {
    let c = i as u8;
    let mut f = 0u8;
    if c.is_ascii_alphabetic() {
      f |= F_ALPHA | F_HOST | F_SCHEME | F_EMAIL | F_URI_REG;
    }
    if c.is_ascii_digit() {
      f |= F_DIGIT | F_HEX | F_HOST | F_SCHEME | F_EMAIL | F_URI_REG;
    }
    if matches!(c, b'a'..=b'f' | b'A'..=b'F') {
      f |= F_HEX;
    }
    if c == b'-' {
      f |= F_HOST | F_SCHEME | F_EMAIL | F_URI_REG;
    }
    if matches!(c, b'+' | b'.') {
      f |= F_SCHEME | F_EMAIL | F_URI_REG;
    }
    if matches!(c, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'/' | b'=' | b'?' | b'^' | b'_' | b'`' | b'{' | b'|' | b'}' | b'~') {
      f |= F_EMAIL;
    }
    if matches!(c, b'_' | b'~' | b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b',' | b';' | b'=') {
      f |= F_URI_REG;
    }
    if matches!(c, b':' | b'/' | b'?' | b'#') {
      f |= F_URI_DELIM;
    }
    t[i] = f;
    i += 1;
  }
  t
};

#[inline]
pub(super) fn check_format(format: StringFormat, s: &str) -> bool {
  let b = s.as_bytes();
  match format {
    StringFormat::Email => is_email(b),
    StringFormat::Uri => is_uri(b),
    StringFormat::Uuid => is_uuid(b),
    StringFormat::DateTime => b.len() >= 20 && is_date_prefix(b) && matches!(b[10], b'T' | b't') && is_time(&b[11..]),
    StringFormat::Date => b.len() == 10 && is_date_prefix(b),
    StringFormat::Ipv4 => s.parse::<Ipv4Addr>().is_ok(),
    StringFormat::Ipv6 => s.parse::<Ipv6Addr>().is_ok(),
    StringFormat::Hostname => is_hostname_impl(b, false),
    StringFormat::Time => is_time(b),
    StringFormat::Duration => is_duration(b),
    StringFormat::JsonPointer => is_json_pointer(b),
    StringFormat::UriReference => is_uri_reference(b),
  }
}
fn is_email(b: &[u8]) -> bool {
  let Some(at) = b.iter().position(|&c| c == b'@') else { return false };
  let (l, d) = (&b[..at], &b[at + 1..]);
  if !(1..=64).contains(&l.len()) || l[0] == b'.' || l[l.len() - 1] == b'.' {
    return false;
  }
  let mut prev_dot = false;
  for &c in l {
    if (LUT[c as usize] & F_EMAIL) == 0 || (c == b'.' && prev_dot) {
      return false;
    }
    prev_dot = c == b'.';
  }
  is_hostname_impl(d, true)
}
fn is_uuid(b: &[u8]) -> bool {
  if b.len() != 36 || b[8] != b'-' || b[13] != b'-' || b[18] != b'-' || b[23] != b'-' {
    return false;
  }
  let mut acc = F_HEX;
  for seg in [&b[0..8], &b[9..13], &b[14..18], &b[19..23], &b[24..36]] {
    for &c in seg {
      acc &= LUT[c as usize];
    }
  }
  acc != 0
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
  let Some((&first, mut rest)) = b.split_first() else { return true };
  if first != b'/' {
    return false;
  }
  const TILDE: u64 = u64::from_ne_bytes([b'~'; 8]);
  loop {
    let (chunks, _) = rest.as_chunks::<8>();
    let mut skip = 0;
    for chunk in chunks {
      let x = u64::from_ne_bytes(*chunk) ^ TILDE;
      if (x.wrapping_sub(0x0101_0101_0101_0101) & !x & 0x8080_8080_8080_8080) != 0 {
        break;
      }
      skip += 8;
    }
    rest = &rest[skip..];
    let Some(pos) = rest.iter().position(|&c| c == b'~') else { return true };
    if !matches!(rest.get(pos + 1), Some(b'0' | b'1')) {
      return false;
    }
    rest = &rest[pos + 2..];
  }
}
fn is_scheme(b: &[u8]) -> bool {
  !b.is_empty() && (LUT[b[0] as usize] & F_ALPHA) != 0 && b[1..].iter().all(|&c| (LUT[c as usize] & F_SCHEME) != 0)
}
#[inline]
fn is_pct_encoded(b: &[u8], i: usize) -> bool {
  b[i] == b'%' && i + 2 < b.len() && (LUT[b[i + 1] as usize] & F_HEX) != 0 && (LUT[b[i + 2] as usize] & F_HEX) != 0
}
#[inline]
fn is_pct_chars(b: &[u8], allow_extra: impl Fn(u8) -> bool) -> bool {
  let mut i = 0;
  while i < b.len() {
    let c = b[i];
    if (LUT[c as usize] & F_URI_REG) != 0 || allow_extra(c) {
      i += 1;
    } else if is_pct_encoded(b, i) {
      i += 3;
    } else {
      return false;
    }
  }
  true
}
fn is_ip_literal(inner: &[u8]) -> bool {
  if let Some((b'v' | b'V', rest)) = inner.split_first() {
    let hex = rest.iter().take_while(|&&c| (LUT[c as usize] & F_HEX) != 0).count();
    return hex > 0 && rest.get(hex) == Some(&b'.') && !rest[hex + 1..].is_empty() && rest[hex + 1..].iter().all(|&c| (LUT[c as usize] & F_URI_REG) != 0 || c == b':');
  }
  std::str::from_utf8(inner).is_ok_and(|s| s.parse::<Ipv6Addr>().is_ok())
}
fn is_authority(auth: &[u8]) -> bool {
  let host_port = if let Some(at) = auth.iter().position(|&c| c == b'@') {
    if !is_pct_chars(&auth[..at], |c| c == b':') {
      return false;
    }
    &auth[at + 1..]
  } else {
    auth
  };
  if let Some(rest) = host_port.strip_prefix(b"[") {
    let Some(close) = rest.iter().position(|&c| c == b']') else { return false };
    let (inner, after) = (&rest[..close], &rest[close + 1..]);
    let port_ok = after.is_empty() || (after[0] == b':' && after[1..].iter().all(u8::is_ascii_digit));
    return port_ok && is_ip_literal(inner);
  }
  match host_port.iter().position(|&c| c == b':') {
    Some(col) => is_pct_chars(&host_port[..col], |_| false) && host_port[col + 1..].iter().all(u8::is_ascii_digit),
    None => is_pct_chars(host_port, |_| false),
  }
}
fn is_uri_after_scheme(mut b: &[u8]) -> bool {
  if let Some(rest) = b.strip_prefix(b"//") {
    let end = rest.iter().position(|&c| matches!(c, b'/' | b'?' | b'#')).unwrap_or(rest.len());
    if !is_authority(&rest[..end]) {
      return false;
    }
    b = &rest[end..];
  }
  let mut i = 0;
  while i < b.len() && !matches!(b[i], b'?' | b'#') {
    let c = b[i];
    if (LUT[c as usize] & F_URI_REG) != 0 || matches!(c, b':' | b'@' | b'/') {
      i += 1;
    } else if is_pct_encoded(b, i) {
      i += 3;
    } else {
      return false;
    }
  }
  if b.get(i) == Some(&b'?') {
    i += 1;
    while i < b.len() && b[i] != b'#' {
      let c = b[i];
      if (LUT[c as usize] & F_URI_REG) != 0 || matches!(c, b':' | b'@' | b'/' | b'?') {
        i += 1;
      } else if is_pct_encoded(b, i) {
        i += 3;
      } else {
        return false;
      }
    }
  }
  if b.get(i) == Some(&b'#') {
    return is_pct_chars(&b[i + 1..], |c| matches!(c, b':' | b'@' | b'/' | b'?'));
  }
  true
}
fn is_uri(b: &[u8]) -> bool {
  if b.is_empty() || (LUT[b[0] as usize] & F_ALPHA) == 0 {
    return false;
  }
  let col = 1 + b[1..].iter().take_while(|&&c| (LUT[c as usize] & F_SCHEME) != 0).count();
  b.get(col) == Some(&b':') && is_uri_after_scheme(&b[col + 1..])
}
fn is_uri_reference(b: &[u8]) -> bool {
  if let Some(i) = b.iter().position(|&c| (LUT[c as usize] & F_URI_DELIM) != 0)
    && b[i] == b':'
  {
    return is_scheme(&b[..i]) && is_uri_after_scheme(&b[i + 1..]);
  }
  is_uri_after_scheme(b)
}
fn is_hostname_impl(b: &[u8], require_dot: bool) -> bool {
  if !(1..=253).contains(&b.len()) {
    return false;
  }
  let (mut label_len, mut prev, mut has_dot) = (0usize, 0u8, false);
  for &c in b {
    if c == b'.' {
      if label_len == 0 || label_len > 63 || (LUT[prev as usize] & F_ALNUM) == 0 {
        return false;
      }
      label_len = 0;
      has_dot = true;
    } else {
      let req = if label_len == 0 { F_ALNUM } else { F_HOST };
      if (LUT[c as usize] & req) == 0 {
        return false;
      }
      label_len += 1;
      prev = c;
    }
  }
  label_len > 0 && label_len <= 63 && (LUT[prev as usize] & F_ALNUM) != 0 && (!require_dot || has_dot)
}

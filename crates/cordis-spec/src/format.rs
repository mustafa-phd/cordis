use crate::schema::StringFormat;
use std::net::Ipv6Addr;

#[inline]
pub(super) fn check_format(format: StringFormat, s: &str) -> bool {
  match format {
    StringFormat::Email => is_email(s.as_bytes()),
    StringFormat::Uri => is_uri(s.as_bytes()),
    StringFormat::Uuid => is_uuid(s.as_bytes()),
    StringFormat::DateTime => is_date_time(s.as_bytes()),
    StringFormat::Date => is_date(s.as_bytes()),
    StringFormat::Ipv4 => is_ipv4(s.as_bytes()),
    StringFormat::Ipv6 => is_ipv6(s),
    StringFormat::Hostname => is_hostname(s.as_bytes()),
  }
}

#[inline]
fn parse_u16_digits(b: &[u8]) -> Option<u16> {
  let mut v = 0u16;
  for &c in b {
    if !c.is_ascii_digit() {
      return None;
    }
    v = v * 10 + u16::from(c - b'0');
  }
  Some(v)
}

#[inline]
fn is_leap_year(y: u16) -> bool {
  (y.is_multiple_of(4) && !y.is_multiple_of(100)) || y.is_multiple_of(400)
}

fn is_date(b: &[u8]) -> bool {
  if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
    return false;
  }
  let (Some(y), Some(m), Some(d)) = (parse_u16_digits(&b[0..4]), parse_u16_digits(&b[5..7]), parse_u16_digits(&b[8..10])) else {
    return false;
  };
  let max_d = match m {
    1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
    4 | 6 | 9 | 11 => 30,
    2 => {
      if is_leap_year(y) {
        29
      } else {
        28
      }
    }
    _ => return false,
  };
  d >= 1 && d <= max_d
}

fn is_date_time(b: &[u8]) -> bool {
  if b.len() < 20 || !is_date(&b[..10]) || !matches!(b[10], b'T' | b't') || b[13] != b':' || b[16] != b':' {
    return false;
  }
  let (Some(hh), Some(mm), Some(ss)) = (parse_u16_digits(&b[11..13]), parse_u16_digits(&b[14..16]), parse_u16_digits(&b[17..19])) else {
    return false;
  };
  if hh > 23 || mm > 59 || ss > 60 || (ss == 60 && mm != 59) {
    return false;
  }
  let mut i = 19;
  if b.get(i) == Some(&b'.') {
    i += 1;
    let start = i;
    while b.get(i).is_some_and(u8::is_ascii_digit) {
      i += 1;
    }
    if i == start {
      return false;
    }
  }
  match b.get(i..) {
    Some([b'Z' | b'z']) => true,
    Some([b'+' | b'-', h0, h1, b':', m0, m1]) => {
      matches!((parse_u16_digits(&[*h0, *h1]), parse_u16_digits(&[*m0, *m1])), (Some(oh), Some(om)) if oh <= 23 && om <= 59)
    }
    _ => false,
  }
}

fn is_uuid(b: &[u8]) -> bool {
  if b.len() != 36 {
    return false;
  }
  for (i, &c) in b.iter().enumerate() {
    if matches!(i, 8 | 13 | 18 | 23) {
      if c != b'-' {
        return false;
      }
    } else if !c.is_ascii_hexdigit() {
      return false;
    }
  }
  true
}

fn is_ipv4(b: &[u8]) -> bool {
  if b.len() < 7 || b.len() > 15 {
    return false;
  }
  let mut parts = 0u8;
  let mut i = 0usize;
  while i < b.len() {
    if parts == 4 {
      return false;
    }
    let start = i;
    let mut val = 0u16;
    while i < b.len() && b[i] != b'.' {
      let c = b[i];
      if !c.is_ascii_digit() {
        return false;
      }
      val = val * 10 + u16::from(c - b'0');
      if val > 255 {
        return false;
      }
      i += 1;
    }
    let len = i - start;
    if len == 0 || (len > 1 && b[start] == b'0') {
      return false;
    }
    parts += 1;
    if i < b.len() {
      i += 1;
      if i == b.len() {
        return false;
      }
    }
  }
  parts == 4
}

#[inline]
fn is_ipv6(s: &str) -> bool {
  s.parse::<Ipv6Addr>().is_ok()
}

fn is_hostname(b: &[u8]) -> bool {
  if b.is_empty() || b.len() > 253 {
    return false;
  }
  let mut label_start = 0usize;
  for (i, &c) in b.iter().enumerate() {
    if c == b'.' {
      let label = &b[label_start..i];
      if label.is_empty() || label.len() > 63 || !label[0].is_ascii_alphanumeric() || !label[label.len() - 1].is_ascii_alphanumeric() {
        return false;
      }
      label_start = i + 1;
    } else if !(c.is_ascii_alphanumeric() || c == b'-') {
      return false;
    }
  }
  let last = &b[label_start..];
  !last.is_empty() && last.len() <= 63 && last[0].is_ascii_alphanumeric() && last[last.len() - 1].is_ascii_alphanumeric()
}

fn is_email(b: &[u8]) -> bool {
  if b.len() < 3 || b.len() > 320 {
    return false;
  }
  let Some(at) = b.iter().position(|&c| c == b'@') else {
    return false;
  };
  let (local, domain) = (&b[..at], &b[at + 1..]);
  if local.is_empty() || local.len() > 64 || local[0] == b'.' || local[local.len() - 1] == b'.' {
    return false;
  }
  let mut prev_dot = false;
  for &c in local {
    if c == b'.' {
      if prev_dot {
        return false;
      }
      prev_dot = true;
    } else {
      prev_dot = false;
      let ok = c.is_ascii_alphanumeric() || matches!(c, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'/' | b'=' | b'?' | b'^' | b'_' | b'`' | b'{' | b'|' | b'}' | b'~');
      if !ok {
        return false;
      }
    }
  }
  domain.contains(&b'.') && is_hostname(domain)
}

fn is_uri(b: &[u8]) -> bool {
  let Some(&first) = b.first() else {
    return false;
  };
  if !first.is_ascii_alphabetic() {
    return false;
  }
  let mut i = 1;
  while i < b.len() && b[i] != b':' {
    let c = b[i];
    if !(c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.')) {
      return false;
    }
    i += 1;
  }
  if i >= b.len() || b[i] != b':' {
    return false;
  }
  i += 1;
  while i < b.len() {
    let c = b[i];
    if c == b'%' {
      if i + 2 >= b.len() || !b[i + 1].is_ascii_hexdigit() || !b[i + 2].is_ascii_hexdigit() {
        return false;
      }
      i += 3;
      continue;
    }
    let ok = c.is_ascii_alphanumeric()
      || matches!(c, b'-' | b'.' | b'_' | b'~' | b':' | b'/' | b'?' | b'#' | b'[' | b']' | b'@' | b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'=');
    if !ok {
      return false;
    }
    i += 1;
  }
  true
}

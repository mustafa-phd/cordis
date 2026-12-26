use crate::schema::StringFormat;
use std::net::{Ipv4Addr, Ipv6Addr};

#[inline]
pub(super) fn check_format(format: StringFormat, s: &str) -> bool {
  let b = s.as_bytes();
  match format {
    StringFormat::Email => is_email(b),
    StringFormat::Uri => is_uri(b),
    StringFormat::Uuid => b.len() == 36 && b.iter().enumerate().all(|(i, &c)| if matches!(i, 8 | 13 | 18 | 23) { c == b'-' } else { c.is_ascii_hexdigit() }),
    StringFormat::DateTime => is_date_time(b),
    StringFormat::Date => b.len() == 10 && is_date_prefix(b),
    StringFormat::Ipv4 => s.parse::<Ipv4Addr>().is_ok(),
    StringFormat::Ipv6 => s.parse::<Ipv6Addr>().is_ok(),
    StringFormat::Hostname => is_hostname(b),
  }
}
fn dec2(a: u8, b: u8) -> Option<u8> {
  (a.is_ascii_digit() && b.is_ascii_digit()).then(|| (a - b'0') * 10 + (b - b'0'))
}
fn is_date_prefix(b: &[u8]) -> bool {
  if b.len() < 10 || b[4] != b'-' || b[7] != b'-' {
    return false;
  }
  let (Some(y1), Some(y2), Some(m), Some(d)) = (dec2(b[0], b[1]), dec2(b[2], b[3]), dec2(b[5], b[6]), dec2(b[8], b[9])) else { return false };
  let y = u16::from(y1) * 100 + u16::from(y2);
  let max_d = match m {
    1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
    4 | 6 | 9 | 11 => 30,
    2 => 28 + u8::from((y.is_multiple_of(4) && !y.is_multiple_of(100)) || y.is_multiple_of(400)),
    _ => return false,
  };
  (1..=max_d).contains(&d)
}
fn is_date_time(b: &[u8]) -> bool {
  if b.len() < 20 || !is_date_prefix(b) || !matches!(b[10], b'T' | b't') || b[13] != b':' || b[16] != b':' {
    return false;
  }
  let (Some(h), Some(min), Some(sec)) = (dec2(b[11], b[12]), dec2(b[14], b[15]), dec2(b[17], b[18])) else { return false };
  if h > 23 || min > 59 || sec > 60 {
    return false;
  }
  let mut i = 19;
  if b.get(i) == Some(&b'.') {
    let f = b[20..].iter().take_while(|c| c.is_ascii_digit()).count();
    if f == 0 {
      return false;
    }
    i += 1 + f;
  }
  match b.get(i..) {
    Some([b'Z' | b'z']) => true,
    Some([b'+' | b'-', oh1, oh2, b':', om1, om2]) => dec2(*oh1, *oh2).is_some_and(|x| x <= 23) && dec2(*om1, *om2).is_some_and(|x| x <= 59),
    _ => false,
  }
}
fn is_hostname(b: &[u8]) -> bool {
  (1..=253).contains(&b.len())
    && b
      .split(|&c| c == b'.')
      .all(|l| (1..=63).contains(&l.len()) && l[0].is_ascii_alphanumeric() && l[l.len() - 1].is_ascii_alphanumeric() && l.iter().all(|&c| c.is_ascii_alphanumeric() || c == b'-'))
}
fn is_email(b: &[u8]) -> bool {
  let Some(at) = b.iter().position(|&c| c == b'@') else { return false };
  let (local, domain) = (&b[..at], &b[at + 1..]);
  (1..=64).contains(&local.len())
    && local[0] != b'.'
    && local[local.len() - 1] != b'.'
    && !local.windows(2).any(|w| w == b"..")
    && local
      .iter()
      .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'/' | b'=' | b'?' | b'^' | b'_' | b'`' | b'{' | b'|' | b'}' | b'~' | b'.'))
    && domain.contains(&b'.')
    && is_hostname(domain)
}
fn is_uri(b: &[u8]) -> bool {
  let Some(colon) = b.iter().position(|&c| c == b':') else { return false };
  let (scheme, rest) = (&b[..colon], &b[colon + 1..]);
  !scheme.is_empty()
    && !rest.is_empty()
    && scheme[0].is_ascii_alphabetic()
    && scheme[1..].iter().all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.'))
    && rest.iter().enumerate().all(|(i, &c)| {
      if c == b'%' {
        rest.get(i + 1).is_some_and(u8::is_ascii_hexdigit) && rest.get(i + 2).is_some_and(u8::is_ascii_hexdigit)
      } else {
        c.is_ascii_alphanumeric()
          || matches!(c, b'-' | b'.' | b'_' | b'~' | b':' | b'/' | b'?' | b'#' | b'[' | b']' | b'@' | b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'=')
      }
    })
}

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
    StringFormat::Uri => b.iter().position(|&c| c == b':').is_some_and(|col| {
      let (sch, rest) = (&b[..col], &b[col + 1..]);
      !sch.is_empty()
        && !rest.is_empty()
        && sch[0].is_ascii_alphabetic()
        && sch[1..].iter().all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.'))
        && rest.iter().enumerate().all(|(i, &c)| {
          if c == b'%' {
            rest.get(i + 1).is_some_and(u8::is_ascii_hexdigit) && rest.get(i + 2).is_some_and(u8::is_ascii_hexdigit)
          } else {
            c.is_ascii_alphanumeric() || b"-._~:/?#[]@!$&'()*+,;=".contains(&c)
          }
        })
    }),
    StringFormat::Uuid => b.len() == 36 && b.iter().enumerate().all(|(i, &c)| if matches!(i, 8 | 13 | 18 | 23) { c == b'-' } else { c.is_ascii_hexdigit() }),
    StringFormat::DateTime => {
      let ok = b.len() >= 20 && is_date_prefix(b) && matches!(b[10], b'T' | b't') && b[13] == b':' && b[16] == b':';
      let hms = ok && dec2(b, 11).is_some_and(|h| h <= 23) && dec2(b, 14).is_some_and(|m| m <= 59) && dec2(b, 17).is_some_and(|s| s <= 60);
      let i = if !hms || b[19] != b'.' { 19 } else { 20 + b[20..].iter().take_while(|c| c.is_ascii_digit()).count() };
      hms
        && i != 20
        && match b.get(i..) {
          Some([b'Z' | b'z']) => true,
          Some(tz @ [b'+' | b'-', _, _, b':', _, _]) => dec2(tz, 1).is_some_and(|x| x <= 23) && dec2(tz, 4).is_some_and(|x| x <= 59),
          _ => false,
        }
    }
    StringFormat::Date => b.len() == 10 && is_date_prefix(b),
    StringFormat::Ipv4 => s.parse::<Ipv4Addr>().is_ok(),
    StringFormat::Ipv6 => s.parse::<Ipv6Addr>().is_ok(),
    StringFormat::Hostname => is_hostname(b),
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
fn is_hostname(b: &[u8]) -> bool {
  let label = |l: &[u8]| (1..=63).contains(&l.len()) && l[0].is_ascii_alphanumeric() && l[l.len() - 1].is_ascii_alphanumeric() && l.iter().all(|&c| c.is_ascii_alphanumeric() || c == b'-');
  (1..=253).contains(&b.len()) && b.split(|&c| c == b'.').all(label)
}

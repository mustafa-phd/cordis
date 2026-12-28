use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[inline(always)]
pub fn parse_port_bytes(b: &[u8]) -> Option<u16> {
  cordis_integrity::parse_ascii_u64(b).and_then(|v| u16::try_from(v).ok())
}

#[inline]
fn parse_ipv4_prefix(b: &[u8]) -> Option<(Ipv4Addr, &[u8])> {
  let (mut octets, mut i, len) = ([0u8; 4], 0usize, b.len());
  for (part, slot) in octets.iter_mut().enumerate() {
    let d0 = b.get(i)?.wrapping_sub(b'0');
    let mut val = (d0 <= 9).then_some(u16::from(d0))?;
    i += 1;
    if d0 == 0 {
      (i >= len || b[i].wrapping_sub(b'0') > 9).then_some(())?;
    } else {
      for _ in 0..2 {
        let Some(d) = b.get(i).map(|&c| c.wrapping_sub(b'0')).filter(|&d| d <= 9) else { break };
        (val, i) = (val * 10 + u16::from(d), i + 1);
      }
      (val <= 255).then_some(())?;
    }
    *slot = val as u8;
    if part < 3 {
      (b.get(i) == Some(&b'.')).then_some(())?;
      i += 1;
    }
  }
  Some((Ipv4Addr::from(octets), &b[i..]))
}

#[inline]
pub(crate) fn parse_ipv4(b: &[u8]) -> Option<Ipv4Addr> {
  bail_if!(b.len() < 7 || b.len() > 15, None);
  let (ip, rest) = parse_ipv4_prefix(b)?;
  rest.is_empty().then_some(ip)
}

#[inline]
fn parse_ipv4_opt_port(b: &[u8]) -> Option<Ipv4Addr> {
  let (ip, rest) = parse_ipv4_prefix(b)?;
  (rest.is_empty() || (rest[0] == b':' && parse_port_bytes(&rest[1..]).is_some())).then_some(ip)
}

#[inline]
pub(crate) fn parse_ipv6(s: &str) -> Option<Ipv6Addr> {
  let (b, blen) = (s.as_bytes(), s.len());
  (2..=45).contains(&blen).then_some(())?;
  let (mut groups, mut len, mut compress, mut i) = ([0u16; 8], 0usize, None::<usize>, 0usize);
  if b[0] == b':' {
    (b[1] == b':').then_some(())?;
    (compress, i) = (Some(0), 2);
  }
  while i < blen {
    (len < 8).then_some(())?;
    let (mut val, mut digits) = (0u16, 0u8);
    while i < blen {
      let d = cordis_integrity::HEX_NIBBLE_LUT[b[i] as usize];
      if d > 15 {
        if b[i] == b'.' {
          return s.parse::<Ipv6Addr>().ok();
        }
        break;
      }
      digits += 1;
      (digits <= 4).then_some(())?;
      (val, i) = ((val << 4) | u16::from(d), i + 1);
    }
    (digits > 0).then_some(())?;
    (groups[len], len) = (val, len + 1);
    if i == blen {
      break;
    }
    (b[i] == b':' && i + 1 < blen).then_some(())?;
    i += 1;
    if b[i] == b':' {
      compress.is_none().then_some(())?;
      (compress, i) = (Some(len), i + 1);
    }
  }
  match compress {
    None if len == 8 => Some(Ipv6Addr::from(groups)),
    Some(pos) if len < 8 => {
      let shift = 8 - len;
      groups.copy_within(pos..len, pos + shift);
      groups[pos..pos + shift].fill(0);
      Some(Ipv6Addr::from(groups))
    }
    _ => None,
  }
}

#[inline]
pub fn parse_bracketed_ipv6(s: &str) -> Option<(Ipv6Addr, Option<u16>)> {
  let rest = s.strip_prefix('[')?;
  let end = memchr::memchr(b']', rest.as_bytes())?;
  let (inner, after) = (&rest[..end], &rest[end + 1..]);
  let port = if after.is_empty() { None } else { Some(parse_port_bytes(after.strip_prefix(':')?.as_bytes())?) };
  Some((parse_ipv6(inner)?, port))
}

#[inline]
pub fn split_host_port(s: &str) -> Option<(&str, Option<u16>)> {
  match s.rsplit_once(':') {
    Some((h, p)) if !h.contains(':') => Some((h, Some(parse_port_bytes(p.as_bytes())?))),
    Some(_) => None,
    None => Some((s, None)),
  }
}

#[inline]
pub fn parse_ip(raw: &str) -> Option<IpAddr> {
  let s = raw.trim_matches(|c| c == ' ' || c == '\t');
  let b = s.as_bytes();
  let s = if b.first() == Some(&b'"') || b.last() == Some(&b'"') { s.trim_matches('"') } else { s };
  let b = s.as_bytes();
  (!b.is_empty()).then_some(())?;
  if b[0] == b'[' {
    return parse_bracketed_ipv6(s).map(|(v6, _)| v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4));
  }
  if b[0].is_ascii_digit()
    && let Some(v4) = parse_ipv4_opt_port(b)
  {
    return Some(IpAddr::V4(v4));
  }
  parse_ipv6(s).map(|v6| v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4))
}

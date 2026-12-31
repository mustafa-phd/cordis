use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[inline(always)]
pub fn parse_port_bytes(b: &[u8]) -> Option<u16> {
  cordis_integrity::parse_ascii_u64(b).and_then(|v| u16::try_from(v).ok())
}

#[inline]
pub(crate) fn parse_ipv4(b: &[u8]) -> Option<Ipv4Addr> {
  bail_if!(b.len() < 7 || b.len() > 15, None);
  std::str::from_utf8(b).ok()?.parse::<Ipv4Addr>().ok()
}

#[inline]
pub(crate) fn parse_ipv6(s: &str) -> Option<Ipv6Addr> {
  (2..=45).contains(&s.len()).then_some(())?;
  s.parse::<Ipv6Addr>().ok()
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
pub fn parse_ip_raw(raw: &str) -> Option<IpAddr> {
  let s = raw.trim_matches(|c| c == ' ' || c == '\t');
  let b = s.as_bytes();
  let s = if b.first() == Some(&b'"') || b.last() == Some(&b'"') { s.trim_matches('"') } else { s };
  let b = s.as_bytes();
  (!b.is_empty()).then_some(())?;
  if b[0] == b'[' {
    return parse_bracketed_ipv6(s).map(|(v6, _)| IpAddr::V6(v6));
  }
  if b[0].is_ascii_digit()
    && let Some((host, _)) = split_host_port(s)
    && let Ok(v4) = host.parse::<Ipv4Addr>()
  {
    return Some(IpAddr::V4(v4));
  }
  parse_ipv6(s).map(IpAddr::V6)
}

#[inline]
pub fn parse_ip(raw: &str) -> Option<IpAddr> {
  parse_ip_raw(raw).map(crate::normalize_ip)
}

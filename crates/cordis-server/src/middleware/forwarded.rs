pub use cordis_http::IpRange;
use cordis_http::{HostPatternSet, normalize_ip, parse_port_bytes};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const HEX_LUT: [u8; 256] = {
  let (mut t, mut i) = ([255u8; 256], 0);
  while i < 256 {
    t[i] = match i as u8 {
      b'0'..=b'9' => i as u8 - b'0',
      b'a'..=b'f' => i as u8 - b'a' + 10,
      b'A'..=b'F' => i as u8 - b'A' + 10,
      _ => 255,
    };
    i += 1;
  }
  t
};
fn parse_ipv4_opt_port(b: &[u8]) -> Option<Ipv4Addr> {
  let (mut octets, mut i, len) = ([0u8; 4], 0, b.len());
  for (part, slot) in octets.iter_mut().enumerate() {
    let d0 = b.get(i)?.wrapping_sub(b'0');
    if d0 > 9 {
      return None;
    }
    let mut val = u16::from(d0);
    i += 1;
    if d0 == 0 {
      if b.get(i).is_some_and(|c| c.wrapping_sub(b'0') <= 9) {
        return None;
      }
    } else {
      for _ in 0..2 {
        let Some(&c) = b.get(i) else { break };
        let d = c.wrapping_sub(b'0');
        if d > 9 {
          break;
        }
        val = val * 10 + u16::from(d);
        i += 1;
      }
      if val > 255 {
        return None;
      }
    }
    *slot = val as u8;
    if part < 3 {
      if b.get(i) != Some(&b'.') {
        return None;
      }
      i += 1;
    }
  }
  (i == len || (b[i] == b':' && parse_port_bytes(&b[i + 1..]).is_some())).then(|| Ipv4Addr::from(octets))
}
fn parse_ipv6_fast(s: &str) -> Option<Ipv6Addr> {
  let (b, blen) = (s.as_bytes(), s.len());
  if !(2..=39).contains(&blen) {
    return None;
  }
  if b.contains(&b'.') {
    return s.parse::<Ipv6Addr>().ok();
  }
  let (mut groups, mut len, mut compress, mut i) = ([0u16; 8], 0usize, None::<usize>, 0usize);
  if b[0] == b':' {
    if b[1] != b':' {
      return None;
    }
    (compress, i) = (Some(0), 2);
  }
  while i < blen {
    if len == 8 {
      return None;
    }
    let (mut val, mut digits) = (0u16, 0u8);
    while i < blen && HEX_LUT[b[i] as usize] <= 15 {
      digits += 1;
      if digits > 4 {
        return None;
      }
      val = (val << 4) | u16::from(HEX_LUT[b[i] as usize]);
      i += 1;
    }
    if digits == 0 {
      return None;
    }
    groups[len] = val;
    len += 1;
    if i == blen {
      break;
    }
    if b[i] != b':' || i + 1 == blen {
      return None;
    }
    i += 1;
    if b[i] == b':' {
      if compress.is_some() {
        return None;
      }
      compress = Some(len);
      i += 1;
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
pub fn parse_ip(raw: &str) -> Option<IpAddr> {
  let s = crate::http::trim_http_ows(raw).trim_matches('"');
  let b = s.as_bytes();
  if b.is_empty() {
    return None;
  }
  if b[0] == b'[' {
    let close = b[1..].iter().position(|&c| c == b']')? + 1;
    let after = &b[close + 1..];
    if !after.is_empty() && (after[0] != b':' || parse_port_bytes(&after[1..]).is_none()) {
      return None;
    }
    return parse_ipv6_fast(&s[1..close]).map(|v6| v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4));
  }
  if b[0].is_ascii_digit()
    && let Some(v4) = parse_ipv4_opt_port(b)
  {
    return Some(IpAddr::V4(v4));
  }
  parse_ipv6_fast(s).map(|v6| v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4))
}
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustProxyConfig {
  #[default]
  None,
  All(bool),
  Hops(usize),
  Ranges(Vec<String>),
}
#[derive(Debug, Clone, PartialEq, Eq)]
enum CompiledTrustProxy {
  None,
  Hops(usize),
  Ranges(Box<HostPatternSet>),
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustProxyMatcher(CompiledTrustProxy);
impl TrustProxyMatcher {
  pub fn new(cfg: &TrustProxyConfig) -> Self {
    let inner = match cfg {
      TrustProxyConfig::None | TrustProxyConfig::All(false) => CompiledTrustProxy::None,
      TrustProxyConfig::All(true) => CompiledTrustProxy::Hops(usize::MAX),
      TrustProxyConfig::Hops(n) => CompiledTrustProxy::Hops(*n),
      TrustProxyConfig::Ranges(list) => {
        let mut ranges = Vec::with_capacity(list.len() + 4);
        for e in list {
          match e.trim().to_ascii_lowercase().as_str() {
            "loopback" => ranges.extend([IpRange::new(Ipv4Addr::new(127, 0, 0, 0).into(), 8), IpRange::new(Ipv6Addr::LOCALHOST.into(), 128)]),
            "linklocal" => ranges.extend([IpRange::new(Ipv4Addr::new(169, 254, 0, 0).into(), 16), IpRange::new(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0).into(), 10)]),
            "uniquelocal" => {
              ranges.extend([(10, 0, 8), (172, 16, 12), (192, 168, 16)].map(|(a, b, p)| IpRange::new(Ipv4Addr::new(a, b, 0, 0).into(), p)));
              ranges.push(IpRange::new(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0).into(), 7));
            }
            other => ranges.extend(IpRange::parse(other)),
          }
        }
        CompiledTrustProxy::Ranges(Box::new(HostPatternSet::from_ip_ranges(ranges)))
      }
    };
    Self(inner)
  }
  #[cfg(all(not(target_arch = "wasm32"), feature = "rate-limit"))]
  pub(super) fn needs_xff(&self) -> bool {
    !matches!(self.0, CompiledTrustProxy::None)
  }
  #[inline]
  pub fn resolve_client_ip(&self, peer_ip: IpAddr, xff: Option<&str>) -> IpAddr {
    let mut client = if peer_ip.is_ipv6() { normalize_ip(peer_ip) } else { peer_ip };
    let Some(xff) = xff else { return client };
    match &self.0 {
      CompiledTrustProxy::None => {}
      CompiledTrustProxy::Hops(n) => {
        for part in xff.rsplit(',').take(*n) {
          let Some(ip) = parse_ip(part) else { break };
          client = ip;
        }
      }
      CompiledTrustProxy::Ranges(cidrs) if cidrs.matches_normalized_cidr_ip(client) => {
        for part in xff.rsplit(',') {
          let Some(ip) = parse_ip(part) else { break };
          client = ip;
          if !cidrs.matches_normalized_cidr_ip(ip) {
            break;
          }
        }
      }
      CompiledTrustProxy::Ranges(_) => {}
    }
    client
  }
}
impl TrustProxyConfig {
  pub fn compile(&self) -> TrustProxyMatcher {
    TrustProxyMatcher::new(self)
  }
  pub fn resolve_client_ip(&self, peer_ip: IpAddr, xff: Option<&str>) -> IpAddr {
    self.compile().resolve_client_ip(peer_ip, xff)
  }
}

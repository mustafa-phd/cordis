pub use cordis_http::IpRange;
use cordis_http::normalize_ip;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const HEX_LUT: [u8; 256] = {
  let mut t = [255u8; 256];
  let mut i = 0usize;
  while i < 256 {
    t[i] = match i as u8 {
      b'0'..=b'9' => (i as u8) - b'0',
      b'a'..=b'f' => (i as u8) - b'a' + 10,
      b'A'..=b'F' => (i as u8) - b'A' + 10,
      _ => 255,
    };
    i += 1;
  }
  t
};

#[inline]
fn trim_ip_token(raw: &str) -> &str {
  let b = raw.as_bytes();
  let mut s = 0usize;
  let mut e = b.len();
  while s < e && matches!(b[s], b' ' | b'\t') {
    s += 1;
  }
  while e > s && matches!(b[e - 1], b' ' | b'\t') {
    e -= 1;
  }
  while s < e && b[s] == b'"' {
    s += 1;
  }
  while e > s && b[e - 1] == b'"' {
    e -= 1;
  }
  &raw[s..e]
}

#[inline]
fn parse_port_u16(b: &[u8]) -> Option<u16> {
  if b.is_empty() || b.len() > 5 {
    return None;
  }
  let mut port = 0u32;
  for &c in b {
    let d = c.wrapping_sub(b'0');
    if d > 9 {
      return None;
    }
    port = port * 10 + u32::from(d);
  }
  u16::try_from(port).ok()
}

#[inline]
fn parse_ipv4_opt_port(b: &[u8]) -> Option<Ipv4Addr> {
  let len = b.len();
  let mut octets = [0u8; 4];
  let mut i = 0usize;
  let mut part = 0usize;
  while part < 4 {
    if i >= len {
      return None;
    }
    let d0 = b[i].wrapping_sub(b'0');
    if d0 > 9 {
      return None;
    }
    let mut val = u16::from(d0);
    i += 1;
    if d0 != 0 {
      if i < len {
        let d1 = b[i].wrapping_sub(b'0');
        if d1 <= 9 {
          val = val * 10 + u16::from(d1);
          i += 1;
          if i < len {
            let d2 = b[i].wrapping_sub(b'0');
            if d2 <= 9 {
              val = val * 10 + u16::from(d2);
              if val > 255 {
                return None;
              }
              i += 1;
            }
          }
        }
      }
    } else if i < len && b[i].wrapping_sub(b'0') <= 9 {
      return None;
    }
    octets[part] = val as u8;
    part += 1;
    if part < 4 {
      if i >= len || b[i] != b'.' {
        return None;
      }
      i += 1;
    }
  }
  if i == len {
    return Some(Ipv4Addr::from(octets));
  }
  if b[i] != b':' || i + 1 >= len || len - (i + 1) > 5 {
    return None;
  }
  let mut port = 0u32;
  for &c in &b[i + 1..] {
    let d = c.wrapping_sub(b'0');
    if d > 9 {
      return None;
    }
    port = port * 10 + u32::from(d);
  }
  (port <= u32::from(u16::MAX)).then(|| Ipv4Addr::from(octets))
}

#[inline]
fn parse_ipv6_fast(s: &str) -> Option<Ipv6Addr> {
  let b = s.as_bytes();
  let blen = s.len();
  if !(2..=39).contains(&blen) {
    return None;
  }
  if b.contains(&b'.') {
    return s.parse::<Ipv6Addr>().ok();
  }
  let mut groups = [0u16; 8];
  let mut len = 0usize;
  let mut compress = None::<usize>;
  let mut i = 0usize;
  if b[0] == b':' {
    if b[1] != b':' {
      return None;
    }
    compress = Some(0);
    i = 2;
  }
  while i < blen {
    if len == 8 {
      return None;
    }
    let mut val = 0u16;
    let mut digits = 0u8;
    while i < blen {
      let d = HEX_LUT[b[i] as usize];
      if d > 15 {
        break;
      }
      digits += 1;
      if digits > 4 {
        return None;
      }
      val = (val << 4) | u16::from(d);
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
    if b[i] != b':' {
      return None;
    }
    i += 1;
    if i == blen {
      return None;
    }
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
      let tail = len - pos;
      let shift = 8 - len;
      for j in (0..tail).rev() {
        groups[pos + shift + j] = groups[pos + j];
      }
      groups[pos..pos + shift].fill(0);
      Some(Ipv6Addr::from(groups))
    }
    _ => None,
  }
}

#[inline]
pub fn parse_ip(raw: &str) -> Option<IpAddr> {
  let s = trim_ip_token(raw);
  let b = s.as_bytes();
  if b.is_empty() {
    return None;
  }
  if b[0] == b'[' {
    let close = b[1..].iter().position(|&c| c == b']')? + 1;
    let after = &b[close + 1..];
    if !after.is_empty() && (after[0] != b':' || parse_port_u16(&after[1..]).is_none()) {
      return None;
    }
    let v6 = parse_ipv6_fast(&s[1..close])?;
    return Some(v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4));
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
struct FastCidrs {
  v4: Box<[(u32, u32)]>,
  v6: Box<[(u128, u128)]>,
}
impl FastCidrs {
  fn from_ranges(ranges: Vec<IpRange>) -> Self {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for r in ranges {
      match r.parts() {
        (IpAddr::V4(ip), pfx) => {
          let m = if pfx == 0 { 0 } else { !0u32 << (32 - pfx.min(32)) };
          v4.push((u32::from(ip) & m, m));
        }
        (IpAddr::V6(ip), pfx) => {
          let m = if pfx == 0 { 0 } else { !0u128 << (128 - pfx.min(128)) };
          v6.push((u128::from(ip) & m, m));
        }
      }
    }
    v4.sort_unstable();
    v4.dedup();
    v6.sort_unstable();
    v6.dedup();
    Self { v4: v4.into_boxed_slice(), v6: v6.into_boxed_slice() }
  }
  #[inline]
  fn matches(&self, ip: IpAddr) -> bool {
    match ip {
      IpAddr::V4(a) => {
        let bits = u32::from(a);
        self.v4.iter().any(|&(net, mask)| (bits & mask) == net)
      }
      IpAddr::V6(a) => {
        let bits = u128::from(a);
        self.v6.iter().any(|&(net, mask)| (bits & mask) == net)
      }
    }
  }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CompiledTrustProxy {
  None,
  Hops(usize),
  Ranges(FastCidrs),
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
            other => {
              if let Some(r) = IpRange::parse(other) {
                ranges.push(r);
              }
            }
          }
        }
        CompiledTrustProxy::Ranges(FastCidrs::from_ranges(ranges))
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
      CompiledTrustProxy::Ranges(cidrs) if cidrs.matches(client) => {
        for part in xff.rsplit(',') {
          let Some(ip) = parse_ip(part) else { break };
          client = ip;
          if !cidrs.matches(ip) {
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

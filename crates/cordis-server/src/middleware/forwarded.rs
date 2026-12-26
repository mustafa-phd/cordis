pub use cordis_http::IpRange;
use cordis_http::{HostPatternSet, normalize_ip, parse_bracketed_ipv6};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[inline]
fn trim_ip_token(raw: &str) -> &str {
  let b = raw.as_bytes();
  let (mut s, mut e) = (0usize, b.len());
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
fn parse_ipv4_opt_port(b: &[u8]) -> Option<Ipv4Addr> {
  let (mut octets, mut i, mut part) = ([0u8; 4], 0usize, 0usize);
  while part < 4 {
    if i >= b.len() {
      return None;
    }
    let d0 = b[i].wrapping_sub(b'0');
    if d0 > 9 {
      return None;
    }
    let mut val = u16::from(d0);
    i += 1;
    if d0 != 0 {
      while i < b.len() {
        let d = b[i].wrapping_sub(b'0');
        if d > 9 {
          break;
        }
        val = val * 10 + u16::from(d);
        if val > 255 {
          return None;
        }
        i += 1;
      }
    } else if i < b.len() && b[i].is_ascii_digit() {
      return None;
    }
    octets[part] = val as u8;
    part += 1;
    if part < 4 {
      if i >= b.len() || b[i] != b'.' {
        return None;
      }
      i += 1;
    }
  }
  if i == b.len() {
    return Some(Ipv4Addr::from(octets));
  }
  if b[i] != b':' || i + 1 >= b.len() {
    return None;
  }
  let mut port = 0u32;
  for &c in &b[i + 1..] {
    let d = c.wrapping_sub(b'0');
    if d > 9 {
      return None;
    }
    port = port * 10 + u32::from(d);
    if port > u32::from(u16::MAX) {
      return None;
    }
  }
  Some(Ipv4Addr::from(octets))
}

#[inline]
pub fn parse_ip(raw: &str) -> Option<IpAddr> {
  let s = trim_ip_token(raw);
  let b = s.as_bytes();
  if b.is_empty() {
    return None;
  }
  if b[0] == b'[' {
    return parse_bracketed_ipv6(s).map(|(v, _)| normalize_ip(IpAddr::V6(v)));
  }
  if b[0].is_ascii_digit()
    && let Some(v4) = parse_ipv4_opt_port(b)
  {
    return Some(IpAddr::V4(v4));
  }
  s.parse::<Ipv6Addr>().ok().map(|v| normalize_ip(IpAddr::V6(v)))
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
  All,
  Hops(usize),
  Ranges(Box<HostPatternSet>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustProxyMatcher(CompiledTrustProxy);
impl TrustProxyMatcher {
  pub fn new(cfg: &TrustProxyConfig) -> Self {
    let inner = match cfg {
      TrustProxyConfig::None | TrustProxyConfig::All(false) => CompiledTrustProxy::None,
      TrustProxyConfig::All(true) => CompiledTrustProxy::All,
      TrustProxyConfig::Hops(n) => CompiledTrustProxy::Hops(*n),
      TrustProxyConfig::Ranges(list) => {
        let mut ranges = Vec::with_capacity(list.len());
        for e in list {
          match e.trim().to_ascii_lowercase().as_str() {
            "loopback" => {
              ranges.push(IpRange::new(Ipv4Addr::new(127, 0, 0, 0).into(), 8));
              ranges.push(IpRange::new(Ipv6Addr::LOCALHOST.into(), 128));
            }
            "linklocal" => {
              ranges.push(IpRange::new(Ipv4Addr::new(169, 254, 0, 0).into(), 16));
              ranges.push(IpRange::new(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0).into(), 10));
            }
            "uniquelocal" => {
              for (a, b, p) in [(10, 0, 8), (172, 16, 12), (192, 168, 16)] {
                ranges.push(IpRange::new(Ipv4Addr::new(a, b, 0, 0).into(), p));
              }
              ranges.push(IpRange::new(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0).into(), 7));
            }
            other => {
              if let Some(r) = IpRange::parse(other) {
                ranges.push(r);
              }
            }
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
      CompiledTrustProxy::All => {
        for part in xff.rsplit(',') {
          let Some(ip) = parse_ip(part) else { break };
          client = ip;
        }
      }
      CompiledTrustProxy::Hops(n) => {
        for part in xff.rsplit(',').take(*n) {
          let Some(ip) = parse_ip(part) else { break };
          client = ip;
        }
      }
      CompiledTrustProxy::Ranges(set) => {
        if set.matches_normalized_cidr_ip(client) {
          for part in xff.rsplit(',') {
            let Some(ip) = parse_ip(part) else { break };
            client = ip;
            if !set.matches_normalized_cidr_ip(ip) {
              break;
            }
          }
        }
      }
    }
    client
  }
}
impl TrustProxyConfig {
  cordis_http::fwd_methods! {
    pub fn compile(&self) -> TrustProxyMatcher => TrustProxyMatcher::new(self);
    pub fn resolve_client_ip(&self, peer_ip: IpAddr, xff: Option<&str>) -> IpAddr => self.compile().resolve_client_ip(peer_ip, xff);
  }
}

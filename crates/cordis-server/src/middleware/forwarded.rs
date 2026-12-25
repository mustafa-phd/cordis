pub use cordis_http::IpRange;
use cordis_http::{normalize_ip, parse_bracketed_ipv6};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[inline]
fn parse_ipv4_opt_port(bytes: &[u8]) -> Option<Ipv4Addr> {
  let len = bytes.len();
  let mut i = 0usize;
  let mut octets = [0u8; 4];
  let mut part = 0usize;
  loop {
    if i >= len {
      return None;
    }
    let first = bytes[i].wrapping_sub(b'0');
    if first > 9 {
      return None;
    }
    let mut val = first as u32;
    i += 1;
    if i < len {
      let d = bytes[i].wrapping_sub(b'0');
      if d <= 9 {
        if val == 0 {
          return None;
        }
        val = val * 10 + d as u32;
        i += 1;
        if i < len {
          let d2 = bytes[i].wrapping_sub(b'0');
          if d2 <= 9 {
            val = val * 10 + d2 as u32;
            if val > 255 {
              return None;
            }
            i += 1;
          }
        }
      }
    }
    octets[part] = val as u8;
    if part == 3 {
      break;
    }
    if i >= len || bytes[i] != b'.' {
      return None;
    }
    i += 1;
    part += 1;
  }
  if i == len {
    return Some(Ipv4Addr::from(octets));
  }
  if bytes[i] != b':' {
    return None;
  }
  i += 1;
  if i == len || len - i > 5 {
    return None;
  }
  let mut port = 0u32;
  while i < len {
    let d = bytes[i].wrapping_sub(b'0');
    if d > 9 {
      return None;
    }
    port = port * 10 + d as u32;
    i += 1;
  }
  (port <= u16::MAX as u32).then(|| Ipv4Addr::from(octets))
}

#[inline]
pub fn parse_ip(raw: &str) -> Option<IpAddr> {
  let s = crate::http::trim_http_ows(raw).trim_matches('"');
  let bytes = s.as_bytes();
  if bytes.is_empty() {
    return None;
  }
  if bytes[0] == b'[' {
    return parse_bracketed_ipv6(s).map(|(v, _)| normalize_ip(IpAddr::V6(v)));
  }
  if let Some(v4) = parse_ipv4_opt_port(bytes) {
    return Some(IpAddr::V4(v4));
  }
  if let Some(first_colon) = bytes.iter().position(|&b| b == b':')
    && bytes[first_colon + 1..].contains(&b':')
  {
    return s.parse::<Ipv6Addr>().ok().map(|v| normalize_ip(IpAddr::V6(v)));
  }
  None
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
  Ranges { v4: Box<[(u32, u32)]>, v6: Box<[(u128, u128)]> },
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
        let (mut v4, mut v6) = (Vec::with_capacity(list.len()), Vec::new());
        let mut push_range = |r: IpRange| match r.parts() {
          (IpAddr::V4(ip), pfx) => {
            let mask = if pfx == 0 { 0u32 } else { !0u32 << (32 - pfx) };
            v4.push((u32::from(ip) & mask, mask));
          }
          (IpAddr::V6(ip), pfx) => {
            let mask = if pfx == 0 { 0u128 } else { !0u128 << (128 - pfx) };
            v6.push((u128::from(ip) & mask, mask));
          }
        };
        for e in list {
          match e.trim().to_ascii_lowercase().as_str() {
            "loopback" => {
              push_range(IpRange::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 0)), 8));
              push_range(IpRange::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 128));
            }
            "linklocal" => {
              push_range(IpRange::new(IpAddr::V4(Ipv4Addr::new(169, 254, 0, 0)), 16));
              push_range(IpRange::new(IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0)), 10));
            }
            "uniquelocal" => {
              push_range(IpRange::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 8));
              push_range(IpRange::new(IpAddr::V4(Ipv4Addr::new(172, 16, 0, 0)), 12));
              push_range(IpRange::new(IpAddr::V4(Ipv4Addr::new(192, 168, 0, 0)), 16));
              push_range(IpRange::new(IpAddr::V6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0)), 7));
            }
            other => {
              if let Some(r) = IpRange::parse(other) {
                push_range(r);
              }
            }
          }
        }
        CompiledTrustProxy::Ranges { v4: v4.into_boxed_slice(), v6: v6.into_boxed_slice() }
      }
    };
    Self(inner)
  }
  #[cfg(all(not(target_arch = "wasm32"), feature = "rate-limit"))]
  pub(super) fn needs_xff(&self) -> bool {
    !matches!(self.0, CompiledTrustProxy::None)
  }
  #[inline]
  fn is_trusted(&self, ip: IpAddr, hop: usize) -> bool {
    match &self.0 {
      CompiledTrustProxy::None => false,
      CompiledTrustProxy::All => true,
      CompiledTrustProxy::Hops(n) => hop < *n,
      CompiledTrustProxy::Ranges { v4, v6 } => match ip {
        IpAddr::V4(a) => {
          let bits = u32::from(a);
          v4.iter().any(|&(net, mask)| (bits & mask) == net)
        }
        IpAddr::V6(a) => {
          let bits = u128::from(a);
          v6.iter().any(|&(net, mask)| (bits & mask) == net)
        }
      },
    }
  }
  #[inline]
  pub fn resolve_client_ip(&self, peer_ip: IpAddr, xff: Option<&str>) -> IpAddr {
    let mut client = match peer_ip {
      IpAddr::V4(_) => peer_ip,
      IpAddr::V6(_) => normalize_ip(peer_ip),
    };
    if self.is_trusted(client, 0)
      && let Some(xff) = xff
    {
      for (i, token) in xff.rsplit(',').enumerate() {
        let Some(ip) = parse_ip(token) else { break };
        client = ip;
        if !self.is_trusted(ip, i + 1) {
          break;
        }
      }
    }
    client
  }
}
impl TrustProxyConfig {
  impl_delegators! {
    pub fn compile(&self) -> TrustProxyMatcher => TrustProxyMatcher::new(self);
    pub fn resolve_client_ip(&self, peer_ip: IpAddr, xff: Option<&str>) -> IpAddr => self.compile().resolve_client_ip(peer_ip, xff);
  }
}

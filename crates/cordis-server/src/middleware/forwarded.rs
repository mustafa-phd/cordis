use super::parse_port_bytes;
pub use cordis_http::IpRange;
use cordis_http::normalize_ip;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddrV4};

#[inline]
pub fn parse_ip(raw: &str) -> Option<IpAddr> {
  let s = raw.trim_matches([' ', '\t']).trim_matches('"');
  if s.is_empty() {
    return None;
  }
  if let Some(rest) = s.strip_prefix('[') {
    let (host, tail) = rest.split_once(']')?;
    if !tail.is_empty() {
      parse_port_bytes(tail.strip_prefix(':')?.as_bytes())?;
    }
    return host.parse::<Ipv6Addr>().ok().map(|v| normalize_ip(IpAddr::V6(v)));
  }
  if let Ok(ip) = s.parse::<IpAddr>() {
    return Some(normalize_ip(ip));
  }
  s.parse::<SocketAddrV4>().ok().map(|sa| IpAddr::V4(*sa.ip()))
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
      for (hop, part) in (1usize..).zip(xff.rsplit(',')) {
        let Some(ip) = parse_ip(part) else { break };
        client = ip;
        if !self.is_trusted(ip, hop) {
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

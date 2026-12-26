pub use cordis_http::IpRange;
use cordis_http::{HostPatternSet, normalize_ip, parse_bracketed_ipv6};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddrV4};

#[inline]
pub fn parse_ip(raw: &str) -> Option<IpAddr> {
  let s = raw.trim_matches([' ', '\t']).trim_matches('"');
  if s.is_empty() {
    return None;
  }
  if s.starts_with('[') {
    return parse_bracketed_ipv6(s).map(|(v, _)| normalize_ip(IpAddr::V6(v)));
  }
  s.parse::<IpAddr>().ok().map(normalize_ip).or_else(|| s.parse::<SocketAddrV4>().ok().map(|sa| IpAddr::V4(*sa.ip())))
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
  fn is_trusted(&self, ip: IpAddr, hop: usize) -> bool {
    match &self.0 {
      CompiledTrustProxy::None => false,
      CompiledTrustProxy::All => true,
      CompiledTrustProxy::Hops(n) => hop < *n,
      CompiledTrustProxy::Ranges(set) => set.matches_cidr_ip(ip),
    }
  }
  #[inline]
  pub fn resolve_client_ip(&self, peer_ip: IpAddr, xff: Option<&str>) -> IpAddr {
    let mut client = if peer_ip.is_ipv6() { normalize_ip(peer_ip) } else { peer_ip };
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
  cordis_http::fwd_methods! {
    pub fn compile(&self) -> TrustProxyMatcher => TrustProxyMatcher::new(self);
    pub fn resolve_client_ip(&self, peer_ip: IpAddr, xff: Option<&str>) -> IpAddr => self.compile().resolve_client_ip(peer_ip, xff);
  }
}

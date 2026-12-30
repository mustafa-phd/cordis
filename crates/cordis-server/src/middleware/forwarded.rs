use cordis_http::{HostPatternSet, normalize_ip};
pub use cordis_http::{IpRange, parse_ip};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustProxyConfig {
  #[default]
  #[serde(alias = "None")]
  None,
  #[serde(alias = "All")]
  All(bool),
  #[serde(alias = "Hops")]
  Hops(usize),
  #[serde(alias = "Ranges")]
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
      CompiledTrustProxy::None | CompiledTrustProxy::Ranges(_) => {}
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

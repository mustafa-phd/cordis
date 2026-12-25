pub use cordis_http::IpRange;
use cordis_http::{HostPatternSet, normalize_ip, parse_bracketed_ipv6, split_host_port};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub fn parse_ip(raw: &str) -> Option<IpAddr> {
  let s = crate::http::trim_http_ows(raw).trim_matches('"');
  let bytes = s.as_bytes();
  if bytes.is_empty() {
    return None;
  }
  if bytes[0] == b'[' {
    return parse_bracketed_ipv6(s).map(|(v, _)| normalize_ip(IpAddr::V6(v)));
  }
  match bytes.iter().position(|&b| b == b':') {
    None => s.parse::<Ipv4Addr>().ok().map(IpAddr::V4),
    Some(first_colon) => {
      if bytes[first_colon + 1..].contains(&b':') {
        s.parse::<Ipv6Addr>().ok().map(|v| normalize_ip(IpAddr::V6(v)))
      } else {
        split_host_port(s)?.0.parse::<Ipv4Addr>().ok().map(IpAddr::V4)
      }
    }
  }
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
  Ranges(HostPatternSet),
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
        let v4 = |a, b, c, d, p| IpRange::new(IpAddr::V4(Ipv4Addr::new(a, b, c, d)), p);
        let v6 = |ip, p| IpRange::new(IpAddr::V6(ip), p);
        let mut ranges = Vec::with_capacity(list.len());
        for e in list {
          match e.trim().to_ascii_lowercase().as_str() {
            "loopback" => ranges.extend([v4(127, 0, 0, 0, 8), v6(Ipv6Addr::LOCALHOST, 128)]),
            "linklocal" => ranges.extend([v4(169, 254, 0, 0, 16), v6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10)]),
            "uniquelocal" => ranges.extend([v4(10, 0, 0, 0, 8), v4(172, 16, 0, 0, 12), v4(192, 168, 0, 0, 16), v6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7)]),
            other => ranges.extend(IpRange::parse(other)),
          }
        }
        CompiledTrustProxy::Ranges(HostPatternSet::from_ip_ranges(ranges))
      }
    };
    Self(inner)
  }
  #[cfg(all(not(target_arch = "wasm32"), feature = "rate-limit"))]
  pub(super) fn needs_xff(&self) -> bool {
    !matches!(self.0, CompiledTrustProxy::None)
  }
  fn is_trusted(&self, ip: IpAddr, hop: usize) -> bool {
    match &self.0 {
      CompiledTrustProxy::None => false,
      CompiledTrustProxy::All => true,
      CompiledTrustProxy::Hops(n) => hop < *n,
      CompiledTrustProxy::Ranges(ranges) => ranges.matches_ip_addr(ip),
    }
  }
  pub fn resolve_client_ip(&self, peer_ip: IpAddr, xff: Option<&str>) -> IpAddr {
    let mut client = normalize_ip(peer_ip);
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

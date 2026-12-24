pub use cordis_http::IpRange;
use cordis_http::{normalize_ip, parse_bracketed_ipv6, split_host_port};
use serde::{Deserialize, Serialize};
use std::{
  collections::{BTreeMap, HashSet},
  net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

pub fn parse_ip(raw: &str) -> Option<IpAddr> {
  let s = raw.trim().trim_matches('"');
  if s.starts_with('[') {
    return parse_bracketed_ipv6(s).map(|(v, _)| normalize_ip(IpAddr::V6(v)));
  }
  if let Ok(ip) = s.parse::<IpAddr>() {
    return Some(normalize_ip(ip));
  }
  split_host_port(s)?.0.parse::<Ipv4Addr>().ok().map(IpAddr::V4)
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
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct CompiledRanges {
  any_v4: bool,
  any_v6: bool,
  v4: Vec<(u32, HashSet<u32>)>,
  v6: Vec<(u128, HashSet<u128>)>,
}
impl CompiledRanges {
  fn from_ranges(ranges: impl IntoIterator<Item = IpRange>) -> Self {
    let (mut any_v4, mut any_v6) = (false, false);
    let (mut m4, mut m6): (BTreeMap<u8, HashSet<u32>>, BTreeMap<u8, HashSet<u128>>) = Default::default();
    for range in ranges {
      match range.parts() {
        (IpAddr::V4(_), 0) => any_v4 = true,
        (IpAddr::V4(ip), p) if p <= 32 => {
          m4.entry(p).or_default().insert(u32::from(ip) & IpRange::mask_v4(p));
        }
        (IpAddr::V6(_), 0) => any_v6 = true,
        (IpAddr::V6(ip), p) if p <= 128 => {
          m6.entry(p).or_default().insert(u128::from(ip) & IpRange::mask_v6(p));
        }
        _ => {}
      }
    }
    let v4 = if any_v4 { Vec::new() } else { m4.into_iter().rev().map(|(p, s)| (IpRange::mask_v4(p), s)).collect() };
    let v6 = if any_v6 { Vec::new() } else { m6.into_iter().rev().map(|(p, s)| (IpRange::mask_v6(p), s)).collect() };
    Self { any_v4, any_v6, v4, v6 }
  }
  fn contains(&self, ip: IpAddr) -> bool {
    match normalize_ip(ip) {
      IpAddr::V4(a) => self.any_v4 || self.v4.iter().any(|(m, s)| s.contains(&(u32::from(a) & m))),
      IpAddr::V6(a) => self.any_v6 || self.v6.iter().any(|(m, s)| s.contains(&(u128::from(a) & m))),
    }
  }
}
#[derive(Debug, Clone, PartialEq, Eq)]
enum CompiledTrustProxy {
  None,
  All,
  Hops(usize),
  Ranges(CompiledRanges),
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
        CompiledTrustProxy::Ranges(CompiledRanges::from_ranges(ranges))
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
      CompiledTrustProxy::Ranges(ranges) => ranges.contains(ip),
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

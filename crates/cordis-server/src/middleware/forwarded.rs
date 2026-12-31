use cordis_http::{HostPatternSet, normalize_ip, parse_ip_raw};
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

  #[inline]
  pub(crate) fn needs_xff(&self) -> bool {
    !matches!(self.0, CompiledTrustProxy::None)
  }

  #[inline]
  pub fn is_trusted_peer(&self, peer_ip: IpAddr) -> bool {
    match &self.0 {
      CompiledTrustProxy::None => false,
      CompiledTrustProxy::Hops(n) => *n > 0,
      CompiledTrustProxy::Ranges(cidrs) => cidrs.matches_cidr_ip(peer_ip),
    }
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
      CompiledTrustProxy::Ranges(cidrs) if cidrs.matches_cidr_ip(peer_ip) => {
        for part in xff.rsplit(',') {
          let Some(raw) = parse_ip_raw(part) else { break };
          client = if raw.is_ipv6() { normalize_ip(raw) } else { raw };
          if !cidrs.matches_cidr_ip(raw) {
            break;
          }
        }
      }
      CompiledTrustProxy::None | CompiledTrustProxy::Ranges(_) => {}
    }
    client
  }

  pub fn resolve_ips(&self, peer_ip: IpAddr, xff: Option<&str>) -> Vec<IpAddr> {
    let Some(xff) = xff else { return Vec::new() };
    let mut out = Vec::new();
    match &self.0 {
      CompiledTrustProxy::Hops(n) if *n > 0 => {
        for part in xff.rsplit(',').take(*n) {
          let Some(ip) = parse_ip(part) else { break };
          out.push(ip);
        }
      }
      CompiledTrustProxy::Ranges(cidrs) if cidrs.matches_cidr_ip(peer_ip) => {
        for part in xff.rsplit(',') {
          let Some(raw) = parse_ip_raw(part) else { break };
          out.push(if raw.is_ipv6() { normalize_ip(raw) } else { raw });
          if !cidrs.matches_cidr_ip(raw) {
            break;
          }
        }
      }
      _ => return Vec::new(),
    }
    out.reverse();
    out
  }
}

pub(crate) fn extract_forwarded_param<'a>(header: &'a str, key: &str) -> Option<&'a str> {
  let first_elem = header.split(',').next()?.trim();
  for pair in first_elem.split(';') {
    let Some((k, v)) = pair.trim().split_once('=') else { continue };
    if k.trim().eq_ignore_ascii_case(key) {
      let v = v.trim();
      let v = v.strip_prefix('"').and_then(|s| s.strip_suffix('"')).unwrap_or(v);
      if !v.is_empty() {
        return Some(v);
      }
    }
  }
  None
}

pub(crate) fn extract_forwarded_for_list(header: &str) -> Option<String> {
  let mut out = String::new();
  for elem in header.split(',') {
    let mut found = None;
    for pair in elem.trim().split(';') {
      let Some((k, v)) = pair.trim().split_once('=') else { continue };
      if k.trim().eq_ignore_ascii_case("for") {
        let v = v.trim();
        let v = v.strip_prefix('"').and_then(|s| s.strip_suffix('"')).unwrap_or(v);
        if !v.is_empty() {
          found = Some(v);
          break;
        }
      }
    }
    let hop = found?;
    if !out.is_empty() {
      out.push(',');
    }
    out.push_str(hop);
  }
  (!out.is_empty()).then_some(out)
}

impl TrustProxyConfig {
  pub fn compile(&self) -> TrustProxyMatcher {
    TrustProxyMatcher::new(self)
  }
  pub fn resolve_client_ip(&self, peer_ip: IpAddr, xff: Option<&str>) -> IpAddr {
    self.compile().resolve_client_ip(peer_ip, xff)
  }
}

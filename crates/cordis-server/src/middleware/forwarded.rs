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
pub(crate) fn trust_proxy_schema() -> cordis_spec::SchemaType {
  use cordis_spec::SchemaType;
  let b = SchemaType::boolean;
  let u0 = || SchemaType::integer_range(Some(0), None);
  let sa = || SchemaType::array(SchemaType::string()).build();
  SchemaType::union([
    SchemaType::one_of(["none", "None"]),
    SchemaType::object().required_field("all", b()).build(),
    SchemaType::object().required_field("All", b()).build(),
    SchemaType::object().required_field("hops", u0()).build(),
    SchemaType::object().required_field("Hops", u0()).build(),
    SchemaType::object().required_field("ranges", sa()).build(),
    SchemaType::object().required_field("Ranges", sa()).build(),
  ])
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
  fn walk_right_to_left<'a>(&self, peer_ip: IpAddr, tokens: impl Iterator<Item = Option<&'a str>>, mut on_ip: impl FnMut(IpAddr)) -> usize {
    let mut hops = 0usize;
    match &self.0 {
      CompiledTrustProxy::Hops(n) if *n > 0 => {
        for tok in tokens.take(*n) {
          let Some(ip) = tok.and_then(parse_ip) else { break };
          on_ip(ip);
          hops += 1;
        }
      }
      CompiledTrustProxy::Ranges(cidrs) if cidrs.matches_cidr_ip(peer_ip) => {
        for tok in tokens {
          let Some(raw) = tok.and_then(parse_ip_raw) else { break };
          on_ip(if raw.is_ipv6() { normalize_ip(raw) } else { raw });
          hops += 1;
          if !cidrs.matches_cidr_ip(raw) {
            break;
          }
        }
      }
      _ => {}
    }
    hops
  }

  #[inline]
  pub fn resolve_client_ip(&self, peer_ip: IpAddr, xff: Option<&str>) -> IpAddr {
    let mut client = if peer_ip.is_ipv6() { normalize_ip(peer_ip) } else { peer_ip };
    let Some(xff) = xff else { return client };
    self.walk_right_to_left(peer_ip, xff.rsplit(',').map(Some), |ip| client = ip);
    client
  }

  pub fn resolve_ips(&self, peer_ip: IpAddr, xff: Option<&str>) -> Vec<IpAddr> {
    let Some(xff) = xff else { return Vec::new() };
    let mut out = Vec::new();
    self.walk_right_to_left(peer_ip, xff.rsplit(',').map(Some), |ip| out.push(ip));
    out.reverse();
    out
  }

  #[inline]
  fn walk_headers(&self, peer_ip: IpAddr, headers: &crate::Headers, forwarded_only: bool, on_ip: impl FnMut(IpAddr)) -> usize {
    if !forwarded_only {
      let xff = collect_header_lines(headers, "x-forwarded-for");
      if !xff.as_slice().is_empty() {
        return self.walk_right_to_left(peer_ip, xff.as_slice().iter().rev().flat_map(|line| line.rsplit(',')).map(Some), on_ip);
      }
    }
    let fwd = collect_header_lines(headers, "forwarded");
    if !fwd.as_slice().is_empty() {
      return self.walk_right_to_left(peer_ip, fwd.as_slice().iter().rev().flat_map(|line| line.rsplit(',')).map(|elem| extract_forwarded_param_from_elem(elem, "for")), on_ip);
    }
    0
  }

  #[inline]
  pub(crate) fn resolve_client_ip_from_headers(&self, peer_ip: IpAddr, headers: &crate::Headers) -> IpAddr {
    let mut client = if peer_ip.is_ipv6() { normalize_ip(peer_ip) } else { peer_ip };
    if self.is_trusted_peer(peer_ip) {
      self.walk_headers(peer_ip, headers, false, |ip| client = ip);
    }
    client
  }

  pub(crate) fn resolve_ips_from_headers(&self, peer_ip: IpAddr, headers: &crate::Headers) -> Vec<IpAddr> {
    if !self.is_trusted_peer(peer_ip) {
      return Vec::new();
    }
    let mut out = Vec::new();
    self.walk_headers(peer_ip, headers, false, |ip| out.push(ip));
    out.reverse();
    out
  }

  #[inline]
  pub(crate) fn trusted_hops_from_headers(&self, peer_ip: IpAddr, headers: &crate::Headers) -> usize {
    if !self.is_trusted_peer(peer_ip) {
      return 0;
    }
    self.walk_headers(peer_ip, headers, false, |_| {}).max(1)
  }

  #[inline]
  pub(crate) fn trusted_hops_from_forwarded(&self, peer_ip: IpAddr, headers: &crate::Headers) -> usize {
    if !self.is_trusted_peer(peer_ip) {
      return 0;
    }
    self.walk_headers(peer_ip, headers, true, |_| {}).max(1)
  }
}

#[inline]
fn collect_header_lines<'a>(headers: &'a crate::Headers, name: &str) -> crate::InlineBuf<&'a str, 8> {
  let mut lines = crate::InlineBuf::new("");
  for line in headers.get_all_iter(name) {
    lines.push(line);
  }
  lines
}

#[inline]
pub(crate) fn extract_header_hop<'a>(headers: &'a crate::Headers, name: &str, trusted_hops: usize) -> Option<&'a str> {
  let lines = collect_header_lines(headers, name);
  let mut selected = None;
  for seg in lines.as_slice().iter().rev().flat_map(|line| line.rsplit(',')).take(trusted_hops) {
    let v = seg.trim();
    if !v.is_empty() {
      selected = Some(v);
    }
  }
  selected
}

#[inline]
fn extract_forwarded_param_from_elem<'a>(elem: &'a str, key: &str) -> Option<&'a str> {
  for pair in elem.trim().split(';') {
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

#[inline]
pub(crate) fn extract_forwarded_param_headers<'a>(headers: &'a crate::Headers, key: &str, trusted_hops: usize) -> Option<&'a str> {
  let lines = collect_header_lines(headers, "forwarded");
  let mut selected = None;
  for elem in lines.as_slice().iter().rev().flat_map(|line| line.rsplit(',')).take(trusted_hops) {
    if let Some(v) = extract_forwarded_param_from_elem(elem, key) {
      selected = Some(v);
    }
  }
  selected
}

impl TrustProxyConfig {
  pub fn compile(&self) -> TrustProxyMatcher {
    TrustProxyMatcher::new(self)
  }
  pub fn resolve_client_ip(&self, peer_ip: IpAddr, xff: Option<&str>) -> IpAddr {
    self.compile().resolve_client_ip(peer_ip, xff)
  }
}

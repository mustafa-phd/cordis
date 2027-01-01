use cordis_http::{HostPatternSet, normalize_ip, parse_ip_raw};
pub use cordis_http::{IpRange, parse_ip};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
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
pub(super) fn trust_proxy_schema() -> cordis_spec::SchemaType {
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
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ForwardedHeaderPolicy {
  #[default]
  #[serde(alias = "ForwardedFirst")]
  ForwardedFirst,
  #[serde(alias = "XForwardedFirst")]
  XForwardedFirst,
  #[serde(alias = "ForwardedOnly")]
  ForwardedOnly,
  #[serde(alias = "XForwardedOnly")]
  XForwardedOnly,
}
pub(super) fn forwarded_header_policy_schema() -> cordis_spec::SchemaType {
  cordis_spec::SchemaType::one_of(["forwarded_first", "ForwardedFirst", "x_forwarded_first", "XForwardedFirst", "forwarded_only", "ForwardedOnly", "x_forwarded_only", "XForwardedOnly"])
}
#[derive(Debug, Clone, PartialEq, Eq)]
enum CompiledTrustProxy {
  None,
  Hops(usize),
  Ranges(Box<HostPatternSet>),
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustProxyMatcher {
  inner: CompiledTrustProxy,
  policy: ForwardedHeaderPolicy,
}
impl TrustProxyMatcher {
  pub fn new(cfg: &TrustProxyConfig) -> Self {
    Self::with_policy(cfg, ForwardedHeaderPolicy::default())
  }

  pub fn with_policy(cfg: &TrustProxyConfig, policy: ForwardedHeaderPolicy) -> Self {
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
    Self { inner, policy }
  }

  #[inline]
  pub fn header_policy(&self) -> ForwardedHeaderPolicy {
    self.policy
  }

  #[inline]
  pub(crate) fn needs_xff(&self) -> bool {
    !matches!(self.inner, CompiledTrustProxy::None)
  }

  #[inline]
  pub fn is_trusted_peer(&self, peer_ip: IpAddr) -> bool {
    match &self.inner {
      CompiledTrustProxy::None => false,
      CompiledTrustProxy::Hops(n) => *n > 0,
      CompiledTrustProxy::Ranges(cidrs) => cidrs.matches_cidr_ip(peer_ip),
    }
  }

  #[inline]
  fn walk_right_to_left<S: AsRef<str>>(&self, peer_ip: IpAddr, tokens: impl Iterator<Item = Option<S>>, mut on_ip: impl FnMut(IpAddr)) -> usize {
    let mut hops = 0usize;
    match &self.inner {
      CompiledTrustProxy::Hops(n) if *n > 0 => {
        for tok in tokens.take(*n) {
          let Some(ip) = tok.as_ref().and_then(|s| parse_ip(s.as_ref())) else { break };
          on_ip(ip);
          hops += 1;
        }
      }
      CompiledTrustProxy::Ranges(cidrs) if cidrs.matches_cidr_ip(peer_ip) => {
        for tok in tokens {
          let Some(raw) = tok.as_ref().and_then(|s| parse_ip_raw(s.as_ref())) else { break };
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
  fn walk_forwarded(&self, peer_ip: IpAddr, headers: &crate::Headers, on_ip: impl FnMut(IpAddr)) -> usize {
    let fwd = collect_header_lines(headers, "forwarded");
    if fwd.as_slice().is_empty() {
      return 0;
    }
    let elems = collect_forwarded_elements(fwd.as_slice());
    self.walk_right_to_left(peer_ip, elems.as_slice().iter().rev().map(|elem| extract_forwarded_param_from_elem(elem, "for")), on_ip)
  }

  #[inline]
  fn walk_xff(&self, peer_ip: IpAddr, headers: &crate::Headers, on_ip: impl FnMut(IpAddr)) -> usize {
    let xff = collect_header_lines(headers, "x-forwarded-for");
    if xff.as_slice().is_empty() {
      return 0;
    }
    self.walk_right_to_left(peer_ip, xff.as_slice().iter().rev().flat_map(|line| line.rsplit(',')).map(Some), on_ip)
  }

  #[inline]
  fn use_forwarded_for_headers(&self, headers: &crate::Headers, x_header: Option<&str>) -> Option<bool> {
    let has_fwd = headers.get_all_iter("forwarded").next().is_some();
    let has_x = headers.get_all_iter("x-forwarded-for").next().is_some() || x_header.is_some_and(|h| headers.get_all_iter(h).next().is_some());
    match self.policy {
      ForwardedHeaderPolicy::ForwardedOnly => has_fwd.then_some(true),
      ForwardedHeaderPolicy::XForwardedOnly => has_x.then_some(false),
      ForwardedHeaderPolicy::ForwardedFirst => {
        if has_fwd {
          Some(true)
        } else if has_x {
          Some(false)
        } else {
          None
        }
      }
      ForwardedHeaderPolicy::XForwardedFirst => {
        if has_x {
          Some(false)
        } else if has_fwd {
          Some(true)
        } else {
          None
        }
      }
    }
  }

  #[inline]
  fn walk_headers(&self, peer_ip: IpAddr, headers: &crate::Headers, mut on_ip: impl FnMut(IpAddr)) -> usize {
    match self.use_forwarded_for_headers(headers, None) {
      Some(true) => {
        let hops = self.walk_forwarded(peer_ip, headers, &mut on_ip);
        if hops == 0 && self.policy == ForwardedHeaderPolicy::ForwardedFirst { self.walk_xff(peer_ip, headers, on_ip) } else { hops }
      }
      Some(false) => {
        let hops = self.walk_xff(peer_ip, headers, &mut on_ip);
        if hops == 0 && self.policy == ForwardedHeaderPolicy::XForwardedFirst { self.walk_forwarded(peer_ip, headers, on_ip) } else { hops }
      }
      None => 0,
    }
  }

  #[inline]
  pub(crate) fn resolve_client_ip_from_headers(&self, peer_ip: IpAddr, headers: &crate::Headers) -> IpAddr {
    let mut client = if peer_ip.is_ipv6() { normalize_ip(peer_ip) } else { peer_ip };
    if self.is_trusted_peer(peer_ip) {
      self.walk_headers(peer_ip, headers, |ip| client = ip);
    }
    client
  }

  pub(crate) fn resolve_ips_from_headers(&self, peer_ip: IpAddr, headers: &crate::Headers) -> Vec<IpAddr> {
    if !self.is_trusted_peer(peer_ip) {
      return Vec::new();
    }
    let mut out = Vec::new();
    self.walk_headers(peer_ip, headers, |ip| out.push(ip));
    out.reverse();
    out
  }

  #[inline]
  fn trusted_hops_from_xff(&self, peer_ip: IpAddr, headers: &crate::Headers) -> usize {
    if !self.is_trusted_peer(peer_ip) {
      return 0;
    }
    self.walk_xff(peer_ip, headers, |_| {}).max(1)
  }

  #[inline]
  fn resolve_forwarded_param<'a>(&self, peer_ip: IpAddr, headers: &'a crate::Headers, key: &str) -> Option<Option<Cow<'a, str>>> {
    if !self.is_trusted_peer(peer_ip) {
      return None;
    }
    let lines = collect_header_lines(headers, "forwarded");
    if lines.as_slice().is_empty() {
      return None;
    }
    let elems = collect_forwarded_elements(lines.as_slice());
    let trusted_hops = self.walk_right_to_left(peer_ip, elems.as_slice().iter().rev().map(|elem| extract_forwarded_param_from_elem(elem, "for")), |_| {});
    if trusted_hops == 0 {
      return None;
    }
    let mut selected = None;
    for &elem in elems.as_slice().iter().rev().take(trusted_hops) {
      if let Some(v) = extract_forwarded_param_from_elem(elem, key) {
        selected = Some(v);
      }
    }
    Some(selected)
  }

  pub(crate) fn resolve_forwarded_proto<'a>(&self, peer_ip: IpAddr, headers: &'a crate::Headers) -> Option<Cow<'a, str>> {
    let x_proto = || extract_header_hop(headers, "x-forwarded-proto", self.trusted_hops_from_xff(peer_ip, headers)).map(Cow::Borrowed);
    match self.use_forwarded_for_headers(headers, Some("x-forwarded-proto"))? {
      true => match self.resolve_forwarded_param(peer_ip, headers, "proto") {
        Some(v) => v,
        None if self.policy == ForwardedHeaderPolicy::ForwardedFirst => x_proto(),
        None => None,
      },
      false => x_proto().or_else(|| (self.policy == ForwardedHeaderPolicy::XForwardedFirst).then(|| self.resolve_forwarded_param(peer_ip, headers, "proto").flatten()).flatten()),
    }
  }

  pub(crate) fn resolve_forwarded_host<'a>(
    &self, peer_ip: IpAddr, headers: &'a crate::Headers, cached_forwarded: impl FnOnce() -> Option<&'a str>, cache_owned: impl FnOnce(String) -> Option<&'a str>,
  ) -> Option<&'a str> {
    let x_host = || extract_header_hop(headers, "x-forwarded-host", self.trusted_hops_from_xff(peer_ip, headers));
    match self.use_forwarded_for_headers(headers, Some("x-forwarded-host"))? {
      true => match self.resolve_forwarded_param(peer_ip, headers, "host") {
        Some(Some(Cow::Borrowed(h))) => Some(h),
        Some(Some(Cow::Owned(h))) => cached_forwarded().or_else(|| cache_owned(h)),
        Some(None) => None,
        None if self.policy == ForwardedHeaderPolicy::ForwardedFirst => x_host(),
        None => None,
      },
      false => x_host().or_else(|| {
        if self.policy != ForwardedHeaderPolicy::XForwardedFirst {
          return None;
        }
        match self.resolve_forwarded_param(peer_ip, headers, "host") {
          Some(Some(Cow::Borrowed(h))) => Some(h),
          Some(Some(Cow::Owned(h))) => cached_forwarded().or_else(|| cache_owned(h)),
          _ => None,
        }
      }),
    }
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
fn extract_header_hop<'a>(headers: &'a crate::Headers, name: &str, trusted_hops: usize) -> Option<&'a str> {
  if trusted_hops == 0 {
    return None;
  }
  let lines = collect_header_lines(headers, name);
  let mut selected = None;
  for seg in lines.as_slice().iter().rev().flat_map(|line| line.rsplit(',')).take(trusted_hops) {
    let v = seg.trim();
    if v.is_empty() {
      break;
    }
    selected = Some(v);
  }
  selected
}

fn collect_forwarded_elements<'a>(lines: &[&'a str]) -> crate::InlineBuf<&'a str, 8> {
  let mut out = crate::InlineBuf::new("");
  for &line in lines {
    // Fail closed on unclosed quoted-string by emitting an invalid empty element at the tail.
    if !crate::http::split_quoted(line, b',', |part| out.push(part)) {
      out.push("");
    }
  }
  out
}

fn parse_forwarded_value(v: &str) -> Option<Cow<'_, str>> {
  let v = v.trim();
  if v.is_empty() {
    return None;
  }
  if v.starts_with('"') {
    return crate::http::unquote_http_string(v).filter(|s| !s.is_empty());
  }
  (!v.as_bytes().contains(&b'"')).then_some(Cow::Borrowed(v))
}

#[inline]
fn extract_forwarded_param_from_elem<'a>(elem: &'a str, key: &str) -> Option<Cow<'a, str>> {
  let elem = elem.trim();
  if elem.is_empty() {
    return None;
  }
  let (mut found, mut seen, mut dup) = (None::<Cow<'a, str>>, false, false);
  let balanced = crate::http::split_quoted(elem, b';', |part| {
    if let Some((k, v)) = part.trim().split_once('=')
      && k.trim().eq_ignore_ascii_case(key)
    {
      if seen {
        dup = true;
      } else {
        seen = true;
        found = parse_forwarded_value(v);
      }
    }
  });
  (balanced && !dup).then_some(found).flatten()
}

impl TrustProxyConfig {
  pub fn compile(&self) -> TrustProxyMatcher {
    TrustProxyMatcher::new(self)
  }
  pub fn compile_with_policy(&self, policy: ForwardedHeaderPolicy) -> TrustProxyMatcher {
    TrustProxyMatcher::with_policy(self, policy)
  }
  pub fn resolve_client_ip(&self, peer_ip: IpAddr, xff: Option<&str>) -> IpAddr {
    self.compile().resolve_client_ip(peer_ip, xff)
  }
}

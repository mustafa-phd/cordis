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
  fn walk_right_to_left<S: AsRef<str>>(&self, peer_ip: IpAddr, tokens: impl Iterator<Item = Option<S>>, mut on_ip: impl FnMut(IpAddr)) -> usize {
    let mut hops = 0usize;
    match &self.0 {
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
  fn walk_headers(&self, peer_ip: IpAddr, headers: &crate::Headers, forwarded_only: bool, on_ip: impl FnMut(IpAddr)) -> usize {
    let fwd = collect_header_lines(headers, "forwarded");
    if !fwd.as_slice().is_empty() {
      let elems = collect_forwarded_elements(fwd.as_slice());
      return self.walk_right_to_left(peer_ip, elems.as_slice().iter().rev().map(|elem| extract_forwarded_param_from_elem(elem, "for")), on_ip);
    }
    if !forwarded_only {
      let xff = collect_header_lines(headers, "x-forwarded-for");
      if !xff.as_slice().is_empty() {
        return self.walk_right_to_left(peer_ip, xff.as_slice().iter().rev().flat_map(|line| line.rsplit(',')).map(Some), on_ip);
      }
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
  fn trusted_hops_from_headers(&self, peer_ip: IpAddr, headers: &crate::Headers) -> usize {
    if !self.is_trusted_peer(peer_ip) {
      return 0;
    }
    self.walk_headers(peer_ip, headers, false, |_| {}).max(1)
  }

  #[inline]
  fn trusted_hops_from_forwarded(&self, peer_ip: IpAddr, headers: &crate::Headers) -> usize {
    if !self.is_trusted_peer(peer_ip) {
      return 0;
    }
    self.walk_headers(peer_ip, headers, true, |_| {}).max(1)
  }

  pub(crate) fn resolve_forwarded_proto<'a>(&self, peer_ip: IpAddr, headers: &'a crate::Headers) -> Option<Cow<'a, str>> {
    if headers.get_all_iter("forwarded").next().is_some() {
      let fwd_hops = self.trusted_hops_from_forwarded(peer_ip, headers);
      return extract_forwarded_param_headers(headers, "proto", fwd_hops);
    }
    let xff_hops = self.trusted_hops_from_headers(peer_ip, headers);
    extract_header_hop(headers, "x-forwarded-proto", xff_hops).map(Cow::Borrowed)
  }

  pub(crate) fn resolve_forwarded_host<'a>(
    &self, peer_ip: IpAddr, headers: &'a crate::Headers, cached_forwarded: impl FnOnce() -> Option<&'a str>, cache_owned: impl FnOnce(String) -> Option<&'a str>,
  ) -> Option<&'a str> {
    if headers.get_all_iter("forwarded").next().is_some() {
      if let Some(cached) = cached_forwarded() {
        return Some(cached);
      }
      let fwd_hops = self.trusted_hops_from_forwarded(peer_ip, headers);
      return match extract_forwarded_param_headers(headers, "host", fwd_hops)? {
        Cow::Borrowed(h) => Some(h),
        Cow::Owned(h) => cache_owned(h),
      };
    }
    let xff_hops = self.trusted_hops_from_headers(peer_ip, headers);
    extract_header_hop(headers, "x-forwarded-host", xff_hops)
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
fn split_quoted<'a>(s: &'a str, delim: u8, mut on_part: impl FnMut(&'a str)) -> bool {
  let (mut start, mut in_quotes, mut escaped) = (0usize, false, false);
  for (i, &b) in s.as_bytes().iter().enumerate() {
    if in_quotes {
      if escaped {
        escaped = false;
      } else if b == b'\\' {
        escaped = true;
      } else if b == b'"' {
        in_quotes = false;
      }
    } else if b == b'"' {
      in_quotes = true;
    } else if b == delim {
      on_part(&s[start..i]);
      start = i + 1;
    }
  }
  if in_quotes {
    return false;
  }
  on_part(&s[start..]);
  true
}

fn split_forwarded_elements(line: &str) -> crate::InlineBuf<&str, 8> {
  let mut out = crate::InlineBuf::new("");
  // Fail closed on unclosed quoted-string by emitting an invalid empty element at the tail.
  if !split_quoted(line, b',', |part| out.push(part)) {
    out.push("");
  }
  out
}

fn collect_forwarded_elements<'a>(lines: &[&'a str]) -> crate::InlineBuf<&'a str, 8> {
  let mut out = crate::InlineBuf::new("");
  for &line in lines {
    for &elem in split_forwarded_elements(line).as_slice() {
      out.push(elem);
    }
  }
  out
}

fn parse_forwarded_value(v: &str) -> Option<Cow<'_, str>> {
  let v = v.trim();
  if v.is_empty() {
    return None;
  }
  let bytes = v.as_bytes();
  if bytes[0] == b'"' {
    let mut escaped = false;
    let mut has_escape = false;
    let mut close_idx = None;
    for (i, &b) in bytes.iter().enumerate().skip(1) {
      if escaped {
        escaped = false;
      } else if b == b'\\' {
        escaped = true;
        has_escape = true;
      } else if b == b'"' {
        close_idx = Some(i);
        break;
      }
    }
    let end = close_idx?;
    // Reject trailing bytes after the closing quote.
    if end + 1 != bytes.len() {
      return None;
    }
    let inner = &v[1..end];
    if inner.is_empty() {
      return None;
    }
    if !has_escape {
      return Some(Cow::Borrowed(inner));
    }
    let mut unescaped = String::with_capacity(inner.len());
    let mut esc = false;
    for ch in inner.chars() {
      if esc {
        unescaped.push(ch);
        esc = false;
      } else if ch == '\\' {
        esc = true;
      } else {
        unescaped.push(ch);
      }
    }
    return (!unescaped.is_empty()).then_some(Cow::Owned(unescaped));
  }
  if bytes.contains(&b'"') {
    return None;
  }
  Some(Cow::Borrowed(v))
}

#[inline]
fn extract_forwarded_param_from_elem<'a>(elem: &'a str, key: &str) -> Option<Cow<'a, str>> {
  let elem = elem.trim();
  if elem.is_empty() {
    return None;
  }
  let mut found: Option<Cow<'a, str>> = None;
  let balanced = split_quoted(elem, b';', |part| {
    if found.is_none()
      && let Some((k, v)) = part.trim().split_once('=')
      && k.trim().eq_ignore_ascii_case(key)
    {
      found = parse_forwarded_value(v);
    }
  });
  balanced.then_some(found).flatten()
}

#[inline]
fn extract_forwarded_param_headers<'a>(headers: &'a crate::Headers, key: &str, trusted_hops: usize) -> Option<Cow<'a, str>> {
  let lines = collect_header_lines(headers, "forwarded");
  let elems = collect_forwarded_elements(lines.as_slice());
  let mut selected = None;
  for &elem in elems.as_slice().iter().rev().take(trusted_hops) {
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

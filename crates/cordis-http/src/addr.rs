use crate::security::{normalize_hostname_cow, normalize_ip};
use crate::url::LOWER_HOST_BYTE;
use std::borrow::{Borrow, Cow};
use std::hash::Hash;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use url::Url;

#[inline(always)]
pub fn parse_port_bytes(b: &[u8]) -> Option<u16> {
  cordis_integrity::parse_ascii_u64(b).and_then(|v| u16::try_from(v).ok())
}

#[inline]
pub(crate) fn parse_ipv4(b: &[u8]) -> Option<Ipv4Addr> {
  bail_if!(b.len() < 7 || b.len() > 15, None);
  std::str::from_utf8(b).ok()?.parse::<Ipv4Addr>().ok()
}

#[inline]
pub(crate) fn parse_ipv6(s: &str) -> Option<Ipv6Addr> {
  (2..=45).contains(&s.len()).then_some(())?;
  s.parse::<Ipv6Addr>().ok()
}

#[inline]
pub fn parse_bracketed_ipv6(s: &str) -> Option<(Ipv6Addr, Option<u16>)> {
  let rest = s.strip_prefix('[')?;
  let end = memchr::memchr(b']', rest.as_bytes())?;
  let (inner, after) = (&rest[..end], &rest[end + 1..]);
  let port = if after.is_empty() { None } else { Some(parse_port_bytes(after.strip_prefix(':')?.as_bytes())?) };
  Some((parse_ipv6(inner)?, port))
}

#[inline]
pub fn split_host_port(s: &str) -> Option<(&str, Option<u16>)> {
  match s.rsplit_once(':') {
    Some((h, p)) if !h.contains(':') => Some((h, Some(parse_port_bytes(p.as_bytes())?))),
    Some(_) => None,
    None => Some((s, None)),
  }
}

#[inline]
pub fn parse_ip_raw(raw: &str) -> Option<IpAddr> {
  let s = raw.trim_matches(|c| c == ' ' || c == '\t');
  let b = s.as_bytes();
  let s = if b.first() == Some(&b'"') || b.last() == Some(&b'"') { s.trim_matches('"') } else { s };
  let b = s.as_bytes();
  (!b.is_empty()).then_some(())?;
  if b[0] == b'[' {
    return parse_bracketed_ipv6(s).map(|(v6, _)| IpAddr::V6(v6));
  }
  if b[0].is_ascii_digit()
    && let Some((host, _)) = split_host_port(s)
    && let Ok(v4) = host.parse::<Ipv4Addr>()
  {
    return Some(IpAddr::V4(v4));
  }
  parse_ipv6(s).map(IpAddr::V6)
}

#[inline]
pub fn parse_ip(raw: &str) -> Option<IpAddr> {
  parse_ip_raw(raw).map(normalize_ip)
}

#[inline]
const fn v4_cidr_bounds(addr: Ipv4Addr, prefix: u8) -> (u32, u32) {
  let mask = if prefix == 0 { 0u32 } else { u32::MAX << (32 - prefix) };
  let lo = u32::from_be_bytes(addr.octets()) & mask;
  (lo, lo | !mask)
}

#[inline]
const fn v6_cidr_bounds(addr: Ipv6Addr, prefix: u8) -> (u128, u128) {
  let mask = if prefix == 0 { 0u128 } else { u128::MAX << (128 - prefix) };
  let lo = u128::from_be_bytes(addr.octets()) & mask;
  (lo, lo | !mask)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CidrNet {
  V4 { lo: u32, hi: u32, prefix: u8 },
  V6 { lo: u128, hi: u128, prefix: u8 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpRange(CidrNet);

impl IpRange {
  pub fn parts(self) -> (IpAddr, u8) {
    match self.0 {
      CidrNet::V4 { lo, prefix, .. } => (IpAddr::V4(Ipv4Addr::from(lo)), prefix),
      CidrNet::V6 { lo, prefix, .. } => (IpAddr::V6(Ipv6Addr::from(lo)), prefix),
    }
  }

  pub fn contains(self, ip: IpAddr) -> bool {
    match (self.0, ip) {
      (CidrNet::V4 { lo, hi, .. }, IpAddr::V4(v4)) => {
        let bits = u32::from(v4);
        bits >= lo && bits <= hi
      }
      (CidrNet::V4 { lo, hi, .. }, IpAddr::V6(v6)) => v6.to_ipv4_mapped().is_some_and(|v4| {
        let bits = u32::from(v4);
        bits >= lo && bits <= hi
      }),
      (CidrNet::V6 { lo, hi, .. }, IpAddr::V6(v6)) => {
        let bits = u128::from(v6);
        bits >= lo && bits <= hi
      }
      (CidrNet::V6 { .. }, IpAddr::V4(_)) => false,
    }
  }

  pub fn new(network: IpAddr, prefix: u8) -> Self {
    Self(match network {
      IpAddr::V4(v4) => {
        let prefix = prefix.min(32);
        let (lo, hi) = v4_cidr_bounds(v4, prefix);
        CidrNet::V4 { lo, hi, prefix }
      }
      IpAddr::V6(v6) => {
        let prefix = prefix.min(128);
        let (lo, hi) = v6_cidr_bounds(v6, prefix);
        if prefix >= 96
          && let Some(v4) = Ipv6Addr::from(lo).to_ipv4_mapped()
        {
          let prefix = prefix - 96;
          let (lo, hi) = v4_cidr_bounds(v4, prefix);
          CidrNet::V4 { lo, hi, prefix }
        } else {
          CidrNet::V6 { lo, hi, prefix }
        }
      }
    })
  }

  pub fn parse(cidr: &str) -> Option<Self> {
    let t = cidr.trim();
    let (ip, pfx) = t.split_once('/').map_or((t, None), |(a, b)| (a, Some(b)));
    let ip: IpAddr = ip.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(ip).parse().ok()?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let prefix = match pfx {
      Some(p) => p.parse::<u8>().ok().filter(|&n| n <= max)?,
      None => max,
    };
    Some(Self::new(ip, prefix))
  }
}

fn merge_cidr_ranges<T: Copy + Ord>(mut ranges: Vec<(T, T)>, sat_add_one: fn(T) -> T) -> Vec<(T, T)> {
  ranges.sort_unstable();
  ranges.into_iter().fold(Vec::new(), |mut m, (lo, hi)| {
    if let Some(last) = m.last_mut().filter(|l| lo <= sat_add_one(l.1)) {
      last.1 = last.1.max(hi);
    } else {
      m.push((lo, hi));
    }
    m
  })
}

#[inline(always)]
fn search_cidr_ranges<T: Copy + Ord>(any: bool, ranges: &[(T, T)], bits: T) -> bool {
  bail_if!(any, true);
  if ranges.len() <= 8 {
    ranges.iter().any(|&(lo, hi)| bits >= lo && bits <= hi)
  } else {
    let idx = ranges.partition_point(|&(lo, _)| lo <= bits);
    idx > 0 && bits <= ranges[idx - 1].1
  }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PortMatcher {
  Any,
  Single(u16),
  Many(Vec<u16>),
}

impl PortMatcher {
  #[inline(always)]
  fn matches(&self, port: Option<u16>) -> bool {
    match self {
      Self::Any => true,
      Self::Single(p) => port == Some(*p),
      Self::Many(ps) => port.is_some_and(|p| ps.contains(&p)),
    }
  }

  fn add(&mut self, port: Option<u16>) {
    match (&mut *self, port) {
      (_, None) => *self = Self::Any,
      (Self::Single(e), Some(p)) if *e != p => *self = Self::Many(vec![*e, p]),
      (Self::Many(ps), Some(p)) if !ps.contains(&p) => ps.push(p),
      _ => {}
    }
  }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PortTable<K: Eq + Hash> {
  Small(Vec<(K, PortMatcher)>),
  Large(cordis_core::FastMap<K, PortMatcher>),
}

impl<K: Eq + Hash> Default for PortTable<K> {
  fn default() -> Self {
    Self::Small(Vec::new())
  }
}

impl<K: Eq + Hash + Ord> PortTable<K> {
  #[inline]
  fn get<Q: Eq + Hash + ?Sized>(&self, key: &Q) -> Option<&PortMatcher>
  where
    K: Borrow<Q>,
  {
    match self {
      Self::Small(list) => list.iter().find_map(|(k, v)| (k.borrow() == key).then_some(v)),
      Self::Large(map) => map.get(key),
    }
  }

  #[inline(always)]
  fn is_empty(&self) -> bool {
    match self {
      Self::Small(v) => v.is_empty(),
      Self::Large(m) => m.is_empty(),
    }
  }

  fn insert_port(&mut self, key: K, port: Option<u16>) {
    let new_pm = || port.map_or(PortMatcher::Any, PortMatcher::Single);
    match self {
      Self::Small(list) => {
        if let Some((_, pm)) = list.iter_mut().find(|(k, _)| *k == key) {
          pm.add(port);
        } else if list.len() < 8 {
          let idx = list.partition_point(|(k, _)| *k < key);
          list.insert(idx, (key, new_pm()));
        } else {
          let mut map = cordis_core::FastMap::with_capacity_and_hasher(list.len() + 1, cordis_core::FastBuildHasher::new());
          map.extend(list.drain(..));
          map.insert(key, new_pm());
          *self = Self::Large(map);
        }
      }
      Self::Large(map) => drop(map.entry(key).and_modify(|pm| pm.add(port)).or_insert_with(new_pm)),
    }
  }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct DomainTable {
  table: PortTable<String>,
  min_len: usize,
  max_len: usize,
  len_mask: u64,
  last_mask: u128,
}

impl DomainTable {
  #[inline(always)]
  fn matches_len(&self, len: usize) -> bool {
    len >= self.min_len && len <= self.max_len && (self.len_mask & (1u64 << (len & 63))) != 0
  }

  fn insert(&mut self, domain: String, port: Option<u16>) {
    let len = domain.len();
    (self.min_len, self.max_len) = if self.table.is_empty() { (len, len) } else { (self.min_len.min(len), self.max_len.max(len)) };
    self.len_mask |= 1u64 << (len & 63);
    domain.as_bytes().last().into_iter().for_each(|&last| self.last_mask |= 1u128 << (last & 127));
    self.table.insert_port(domain, port);
  }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostPatternSet {
  wildcard: bool,
  ips: PortTable<IpAddr>,
  exact: DomainTable,
  suffixes: DomainTable,
  any_v4: bool,
  any_v6: bool,
  v4_cidrs: Vec<(u32, u32)>,
  v6_cidrs: Vec<(u128, u128)>,
}

enum ParsedHost<'a> {
  Ip(IpAddr, Option<u16>),
  Domain(Cow<'a, str>, Option<u16>),
}

impl HostPatternSet {
  fn parse_host_token(raw: &str) -> Option<ParsedHost<'_>> {
    let s = raw.trim();
    let bytes = s.as_bytes();
    bail_if!(bytes.is_empty() || bytes.iter().any(|&b| b == b',' || b <= 0x20 || b == 0x7F) || (bytes.iter().any(|&b| b >= 0x80) && s.chars().any(|c| c.is_whitespace() || c.is_control())), None);
    bail_if!(bytes[0] == b'[', parse_bracketed_ipv6(s).map(|(ip, port)| ParsedHost::Ip(IpAddr::V6(ip), port)));
    if memchr::memchr(b':', bytes).is_some()
      && let Ok(ip) = s.parse::<Ipv6Addr>()
    {
      return Some(ParsedHost::Ip(IpAddr::V6(ip), None));
    }
    let (h, port) = split_host_port(s)?;
    if h.as_bytes().first().is_some_and(u8::is_ascii_digit)
      && let Ok(ip) = h.parse::<Ipv4Addr>()
    {
      return Some(ParsedHost::Ip(IpAddr::V4(ip), port));
    }
    let norm = normalize_hostname_cow(h);
    (!norm.is_empty()).then_some(ParsedHost::Domain(norm, port))
  }

  fn compile_cidrs(&mut self, ranges: impl IntoIterator<Item = IpRange>) {
    let (mut v4, mut v6) = (Vec::new(), Vec::new());
    for range in ranges {
      match range.0 {
        CidrNet::V4 { prefix: 0, .. } => self.any_v4 = true,
        CidrNet::V4 { lo, hi, .. } => v4.push((lo, hi)),
        CidrNet::V6 { prefix: 0, .. } => self.any_v6 = true,
        CidrNet::V6 { lo, hi, .. } => v6.push((lo, hi)),
      }
    }
    (!self.any_v4 && !v4.is_empty()).then(|| self.v4_cidrs = merge_cidr_ranges(v4, |x| x.saturating_add(1)));
    (!self.any_v6 && !v6.is_empty()).then(|| self.v6_cidrs = merge_cidr_ranges(v6, |x| x.saturating_add(1)));
  }

  pub fn from_ip_ranges(ranges: impl IntoIterator<Item = IpRange>) -> Self {
    let mut out = Self::default();
    out.compile_cidrs(ranges);
    out
  }

  pub fn from_acl_patterns(patterns: &[String]) -> Self {
    let (mut out, mut cidrs) = (Self::default(), Vec::new());
    patterns.iter().for_each(|raw| drop(out.insert_entry(raw.trim(), false, &mut cidrs)));
    out
  }

  pub fn is_empty(&self) -> bool {
    !self.wildcard && self.ips.is_empty() && self.exact.table.is_empty() && self.suffixes.table.is_empty() && !self.any_v4 && !self.any_v6 && self.v4_cidrs.is_empty() && self.v6_cidrs.is_empty()
  }

  pub fn matches_cidr_ip(&self, ip: IpAddr) -> bool {
    match ip {
      IpAddr::V4(a) => search_cidr_ranges(self.any_v4, &self.v4_cidrs, u32::from(a)),
      IpAddr::V6(a) => search_cidr_ranges(self.any_v6, &self.v6_cidrs, u128::from(a)) || a.to_ipv4_mapped().is_some_and(|v4| search_cidr_ranges(self.any_v4, &self.v4_cidrs, u32::from(v4))),
    }
  }

  pub fn matches_ip_addr(&self, ip: IpAddr) -> bool {
    self.wildcard || self.matches_ip(ip, None)
  }

  fn matches_ip(&self, ip: IpAddr, port: Option<u16>) -> bool {
    let norm = if ip.is_ipv6() { normalize_ip(ip) } else { ip };
    (!self.ips.is_empty() && self.ips.get(&norm).is_some_and(|pm| pm.matches(port))) || self.matches_cidr_ip(ip)
  }

  #[inline]
  fn matches_domain(&self, norm: &str, port: Option<u16>) -> bool {
    let (bytes, len) = (norm.as_bytes(), norm.len());
    bail_if!(len == 0, false);
    let last_bit = 1u128 << (bytes[len - 1] & 127);
    bail_if!((self.exact.last_mask & last_bit) != 0 && self.exact.matches_len(len) && self.exact.table.get(norm).is_some_and(|pm| pm.matches(port)), true);
    bail_if!((self.suffixes.last_mask & last_bit) == 0 || len <= self.suffixes.min_len, false);
    let mut rest = norm;
    while let Some(dot) = memchr::memchr(b'.', rest.as_bytes()) {
      let suffix = &rest[dot + 1..];
      bail_if!(suffix.len() < self.suffixes.min_len, false);
      bail_if!(self.suffixes.matches_len(suffix.len()) && self.suffixes.table.get(suffix).is_some_and(|pm| pm.matches(port)), true);
      rest = suffix;
    }
    false
  }

  fn insert_entry(&mut self, entry: &str, no_proxy: bool, cidrs: &mut Vec<IpRange>) -> Result<(), String> {
    bail_if!(entry == "*", (self.wildcard = true, Ok(())).1);
    bail_if!(no_proxy && entry.contains('/'), (cidrs.push(IpRange::parse(entry).ok_or_else(|| format!("invalid CIDR in no_proxy entry '{entry}'"))?), Ok(())).1);
    let Some(tok) = Self::parse_host_token(entry) else { return if no_proxy { Err(format!("invalid host or port in no_proxy entry '{entry}'")) } else { Ok(()) } };
    match tok {
      ParsedHost::Ip(ip, port) => {
        ensure!(!(no_proxy && port == Some(0)), format!("invalid port in no_proxy entry '{entry}'"));
        self.ips.insert_port(normalize_ip(ip), no_proxy.then_some(port).flatten());
      }
      ParsedHost::Domain(host, port) if no_proxy => {
        ensure!(port != Some(0), format!("invalid port in no_proxy entry '{entry}'"));
        let domain = host.strip_prefix("*.").unwrap_or(host.as_ref()).trim_start_matches('.').trim_end_matches('.');
        ensure!(!domain.is_empty() && !domain.contains('*'), format!("invalid host in no_proxy entry '{entry}'"));
        self.exact.insert(domain.to_owned(), port);
        self.suffixes.insert(domain.to_owned(), port);
      }
      ParsedHost::Domain(host, _) => {
        if let Some(suf) = host.strip_prefix("*.") {
          if !suf.is_empty() && !suf.contains('*') {
            self.suffixes.insert(suf.to_owned(), None);
          }
        } else if let Some(dom) = host.strip_prefix('.') {
          if !dom.is_empty() && !dom.starts_with('.') && !dom.contains('*') {
            self.exact.insert(dom.to_owned(), None);
            self.suffixes.insert(dom.to_owned(), None);
          }
        } else if !host.contains('*') {
          self.exact.insert(host.into_owned(), None);
        }
      }
    }
    Ok(())
  }

  #[inline]
  fn is_simple_lower_hostname(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty() && b[0] != b'.' && b[b.len() - 1] != b'.' && b.iter().all(|&c| LOWER_HOST_BYTE[c as usize]) && b.iter().any(u8::is_ascii_lowercase)
  }

  #[inline]
  pub fn allows_host(allow: &Self, deny: Option<&Self>, raw: &str) -> bool {
    bail_if!(Self::is_simple_lower_hostname(raw), (allow.wildcard || allow.matches_domain(raw, None)) && deny.is_none_or(|d| !d.wildcard && !d.matches_domain(raw, None)));
    allow.matches_host(raw) && deny.is_none_or(|d| !d.matches_host(raw))
  }

  #[inline]
  pub fn matches_host(&self, raw: &str) -> bool {
    bail_if!(Self::is_simple_lower_hostname(raw), self.wildcard || self.matches_domain(raw, None));
    let Some(tok) = Self::parse_host_token(raw) else { return false };
    self.wildcard
      || match tok {
        ParsedHost::Ip(ip, _) => self.matches_ip(ip, None),
        ParsedHost::Domain(norm, _) => self.matches_domain(norm.as_ref(), None),
      }
  }

  pub fn matches_url(&self, url: &Url) -> bool {
    let Some(host) = url.host() else { return false };
    bail_if!(self.wildcard, true);
    let port = url.port_or_known_default();
    match host {
      url::Host::Ipv4(v4) => self.matches_ip(IpAddr::V4(v4), port),
      url::Host::Ipv6(v6) => self.matches_ip(IpAddr::V6(v6), port),
      url::Host::Domain(raw) => self.matches_domain(raw.strip_suffix('.').map_or(raw, |s| s.trim_end_matches('.')), port),
    }
  }
}

/// Minimal `#[doc(hidden)]` compatibility shim kept for sibling-crate CIDR parity tests.
#[doc(hidden)]
#[derive(Clone, Default)]
pub struct ProxyConfig {
  all_proxy: Option<String>,
  no_proxy: Option<String>,
}

impl ProxyConfig {
  pub fn all(url: impl Into<String>) -> Self {
    Self { all_proxy: Some(url.into()), no_proxy: None }
  }

  pub fn with_no_proxy(mut self, rules: impl Into<String>) -> Self {
    self.no_proxy = Some(rules.into());
    self
  }

  pub fn resolve_for(&self, url: &Url) -> Result<Option<String>, crate::HttpError> {
    if let Some(rules) = self.no_proxy.as_deref() {
      let (mut set, mut cidrs) = (HostPatternSet::default(), Vec::new());
      for entry in rules.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        set.insert_entry(entry, true, &mut cidrs).map_err(crate::HttpError::config_error)?;
      }
      set.compile_cidrs(cidrs);
      if set.matches_url(url) {
        return Ok(None);
      }
    }
    Ok(self.all_proxy.clone())
  }
}

use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, LazyLock, Mutex};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::error::HttpError;
use crate::security::{normalize_hostname, normalize_hostname_cow, normalize_ip};
use crate::url::{decode_percent_strict, sanitize_parsed_url, sanitize_url};

#[derive(Clone, PartialEq, Eq)]
pub struct ResolvedProxy {
  pub is_https: bool,
  pub host: String,
  pub port: u16,
  pub authorization: Option<String>,
  pub sanitized_url: String,
  auth_digest: Option<[u8; 32]>,
}
impl fmt::Debug for ResolvedProxy {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("ResolvedProxy")
      .field("is_https", &self.is_https)
      .field("host", &self.host)
      .field("port", &self.port)
      .field("authorization", &self.authorization.as_ref().map(|_| "[REDACTED]"))
      .field("sanitized_url", &self.sanitized_url)
      .finish()
  }
}
impl ResolvedProxy {
  pub fn from_url(raw: &str) -> Result<Self, HttpError> {
    let parsed = Url::parse(raw.trim()).map_err(|_| HttpError::config_error(format!("invalid proxy URL '{}'", sanitize_url(raw))))?;
    let is_https = if parsed.scheme().eq_ignore_ascii_case("http") {
      false
    } else if parsed.scheme().eq_ignore_ascii_case("https") {
      true
    } else {
      return Err(HttpError::config_error(format!("unsupported proxy scheme '{}' (only http and https are supported)", parsed.scheme())));
    };
    let raw_host = parsed.host_str().filter(|h| !h.is_empty()).ok_or_else(|| HttpError::config_error("proxy URL missing host"))?;
    let authorization = if !parsed.username().is_empty() || parsed.password().is_some() {
      let user = decode_percent_strict(parsed.username()).map_err(|e| HttpError::config_error(format!("invalid proxy username encoding: {e}")))?;
      let pass = parsed.password().map(decode_percent_strict).transpose().map_err(|e| HttpError::config_error(format!("invalid proxy password encoding: {e}")))?.unwrap_or_default();
      Some(format!("Basic {}", BASE64_STANDARD.encode(format!("{user}:{pass}").as_bytes())))
    } else {
      None
    };
    let auth_digest = authorization.as_deref().map(|a| *cordis_integrity::blake3_hash(a.as_bytes()).as_bytes());
    Ok(Self {
      is_https,
      host: normalize_hostname(raw_host),
      port: parsed.port_or_known_default().unwrap_or(if is_https { 443 } else { 80 }),
      authorization,
      sanitized_url: sanitize_parsed_url(&parsed),
      auth_digest,
    })
  }
  pub fn auth_digest(&self) -> Option<[u8; 32]> {
    self.auth_digest
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpRange(IpNet);
impl IpRange {
  crate::fwd_methods! {
    pub fn parts(self) -> (IpAddr, u8) { (self.0.network(), self.0.prefix_len()) }
    pub fn contains(self, ip: IpAddr) -> bool { self.0.contains(&normalize_ip(ip)) }
  }
  pub fn new(network: IpAddr, prefix: u8) -> Self {
    let net = match network {
      IpAddr::V4(v4) => IpNet::V4(Ipv4Net::new(v4, prefix.min(32)).unwrap_or_else(|_| Ipv4Net::new_assert(v4, 32)).trunc()),
      IpAddr::V6(v6) => IpNet::V6(Ipv6Net::new(v6, prefix.min(128)).unwrap_or_else(|_| Ipv6Net::new_assert(v6, 128)).trunc()),
    };
    Self(net)
  }
  pub fn parse(cidr: &str) -> Option<Self> {
    let t = cidr.trim();
    let net = if let Some((raw_ip, pfx)) = t.split_once('/') {
      let stripped = raw_ip.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(raw_ip);
      IpNet::new(stripped.parse().ok()?, pfx.parse().ok()?).ok()?.trunc()
    } else {
      let stripped = t.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(t);
      IpNet::from(stripped.parse::<IpAddr>().ok()?)
    };
    Some(Self(match net {
      IpNet::V6(v6) => match v6.network().to_ipv4_mapped() {
        Some(v4) if v6.prefix_len() >= 96 => IpNet::V4(Ipv4Net::new(v4, v6.prefix_len() - 96).ok()?.trunc()),
        _ => IpNet::V6(v6),
      },
      other => other,
    }))
  }
}

pub fn parse_bracketed_ipv6(s: &str) -> Option<(Ipv6Addr, Option<u16>)> {
  let (inner, after) = s.strip_prefix('[')?.split_once(']')?;
  let port = match after {
    "" => None,
    rest => Some(rest.strip_prefix(':').filter(|p| p.bytes().all(|b| b.is_ascii_digit()))?.parse::<u16>().ok()?),
  };
  Some((inner.parse().ok()?, port))
}

pub fn split_host_port(s: &str) -> Option<(&str, Option<u16>)> {
  match s.rsplit_once(':') {
    Some((h, p)) if !h.contains(':') && p.bytes().all(|b| b.is_ascii_digit()) => Some((h, Some(p.parse::<u16>().ok()?))),
    Some(_) => None,
    None => Some((s, None)),
  }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PortMatcher {
  Any,
  Single(u16),
  Many(Vec<u16>),
}
impl PortMatcher {
  #[inline]
  fn matches(&self, port: Option<u16>) -> bool {
    match self {
      Self::Any => true,
      Self::Single(p) => port == Some(*p),
      Self::Many(ps) => port.is_some_and(|p| ps.contains(&p)),
    }
  }
  fn add(&mut self, port: Option<u16>) {
    match (self, port) {
      (s, None) => *s = Self::Any,
      (Self::Any, Some(_)) => {}
      (Self::Single(existing), Some(p)) if *existing == p => {}
      (s @ Self::Single(_), Some(p)) => {
        if let Self::Single(existing) = *s {
          *s = Self::Many(vec![existing, p]);
        }
      }
      (Self::Many(ps), Some(p)) => {
        if !ps.contains(&p) {
          ps.push(p);
        }
      }
    }
  }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
enum IpTable {
  #[default]
  Empty,
  Small(Vec<(IpAddr, PortMatcher)>),
  Large(HashMap<IpAddr, PortMatcher>),
}
impl IpTable {
  #[inline]
  fn is_empty(&self) -> bool {
    matches!(self, Self::Empty)
  }
  #[inline]
  fn get(&self, ip: &IpAddr) -> Option<&PortMatcher> {
    match self {
      Self::Empty => None,
      Self::Small(list) => list.iter().find_map(|(k, v)| (k == ip).then_some(v)),
      Self::Large(map) => map.get(ip),
    }
  }
  fn insert_port(&mut self, ip: IpAddr, port: Option<u16>) {
    let new_pm = || match port {
      None => PortMatcher::Any,
      Some(p) => PortMatcher::Single(p),
    };
    match self {
      Self::Empty => *self = Self::Small(vec![(ip, new_pm())]),
      Self::Small(list) => {
        if let Some((_, pm)) = list.iter_mut().find(|(k, _)| *k == ip) {
          pm.add(port);
        } else if list.len() < 8 {
          let idx = list.partition_point(|(k, _)| *k < ip);
          list.insert(idx, (ip, new_pm()));
        } else {
          let mut map: HashMap<IpAddr, PortMatcher> = list.drain(..).collect();
          map.insert(ip, new_pm());
          *self = Self::Large(map);
        }
      }
      Self::Large(map) => HostPatternSet::insert_port(map, ip, port),
    }
  }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
enum DomainTable {
  #[default]
  Empty,
  Small(Vec<(String, PortMatcher)>),
  Large(HashMap<String, PortMatcher>),
}
impl DomainTable {
  #[inline]
  fn is_empty(&self) -> bool {
    matches!(self, Self::Empty)
  }
  #[inline]
  fn get(&self, key: &str) -> Option<&PortMatcher> {
    match self {
      Self::Empty => None,
      Self::Small(list) => {
        let kb = key.as_bytes();
        let klen = kb.len();
        list.iter().find_map(|(k, v)| (k.len() == klen && k.as_bytes() == kb).then_some(v))
      }
      Self::Large(map) => map.get(key),
    }
  }
  fn insert_port(&mut self, key: String, port: Option<u16>) {
    let new_pm = || match port {
      None => PortMatcher::Any,
      Some(p) => PortMatcher::Single(p),
    };
    match self {
      Self::Empty => *self = Self::Small(vec![(key, new_pm())]),
      Self::Small(list) => {
        if let Some((_, pm)) = list.iter_mut().find(|(k, _)| *k == key) {
          pm.add(port);
        } else if list.len() < 8 {
          let idx = list.partition_point(|(k, _)| *k < key);
          list.insert(idx, (key, new_pm()));
        } else {
          let mut map: HashMap<String, PortMatcher> = list.drain(..).collect();
          map.insert(key, new_pm());
          *self = Self::Large(map);
        }
      }
      Self::Large(map) => HostPatternSet::insert_port(map, key, port),
    }
  }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostPatternSet {
  wildcard: bool,
  ips: IpTable,
  exact: DomainTable,
  suffixes: DomainTable,
  min_suffix_len: usize,
  max_suffix_len: usize,
  suffix_len_mask: u64,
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
  fn insert_port<K: Eq + std::hash::Hash>(map: &mut HashMap<K, PortMatcher>, key: K, port: Option<u16>) {
    match map.entry(key) {
      std::collections::hash_map::Entry::Occupied(mut e) => e.get_mut().add(port),
      std::collections::hash_map::Entry::Vacant(e) => {
        e.insert(match port {
          None => PortMatcher::Any,
          Some(p) => PortMatcher::Single(p),
        });
      }
    }
  }
  fn insert_suffix(&mut self, domain: String, port: Option<u16>) {
    let len = domain.len();
    if self.suffixes.is_empty() {
      self.min_suffix_len = len;
      self.max_suffix_len = len;
    } else {
      self.min_suffix_len = self.min_suffix_len.min(len);
      self.max_suffix_len = self.max_suffix_len.max(len);
    }
    self.suffix_len_mask |= 1u64 << (len & 63);
    self.suffixes.insert_port(domain, port);
  }
  fn parse_host_token(raw: &str) -> Option<ParsedHost<'_>> {
    let s = raw.trim();
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.iter().any(|&b| b == b',' || b.is_ascii_whitespace() || b.is_ascii_control()) || (!s.is_ascii() && s.chars().any(|c| c.is_whitespace() || c.is_control())) {
      return None;
    }
    if bytes[0] == b'[' {
      return parse_bracketed_ipv6(s).map(|(ip, port)| ParsedHost::Ip(normalize_ip(IpAddr::V6(ip)), port));
    }
    if memchr::memchr(b':', bytes).is_some()
      && let Ok(ip) = s.parse::<Ipv6Addr>()
    {
      return Some(ParsedHost::Ip(normalize_ip(IpAddr::V6(ip)), None));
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
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for range in ranges {
      match range.0 {
        IpNet::V4(n) if n.prefix_len() == 0 => self.any_v4 = true,
        IpNet::V4(n) => v4.push((u32::from(n.network()), u32::from(n.broadcast()))),
        IpNet::V6(n) if n.prefix_len() == 0 => self.any_v6 = true,
        IpNet::V6(n) => v6.push((u128::from(n.network()), u128::from(n.broadcast()))),
      }
    }
    if !self.any_v4 && !v4.is_empty() {
      v4.sort_unstable();
      let mut merged: Vec<(u32, u32)> = Vec::with_capacity(v4.len());
      for (lo, hi) in v4 {
        if let Some(last) = merged.last_mut()
          && lo <= last.1.saturating_add(1)
        {
          last.1 = last.1.max(hi);
        } else {
          merged.push((lo, hi));
        }
      }
      self.v4_cidrs = merged;
    }
    if !self.any_v6 && !v6.is_empty() {
      v6.sort_unstable();
      let mut merged: Vec<(u128, u128)> = Vec::with_capacity(v6.len());
      for (lo, hi) in v6 {
        if let Some(last) = merged.last_mut()
          && lo <= last.1.saturating_add(1)
        {
          last.1 = last.1.max(hi);
        } else {
          merged.push((lo, hi));
        }
      }
      self.v6_cidrs = merged;
    }
  }
  crate::fwd_methods! {
    pub fn from_ip_ranges(ranges: impl IntoIterator<Item = IpRange>) -> Self { let mut out = Self::default(); out.compile_cidrs(ranges); out }
    pub fn is_empty(&self) -> bool { !self.wildcard && self.ips.is_empty() && self.exact.is_empty() && self.suffixes.is_empty() && !self.any_v4 && !self.any_v6 && self.v4_cidrs.is_empty() && self.v6_cidrs.is_empty() }
    #[inline]
    fn matches_cidr(&self, ip: IpAddr) -> bool {
      match ip {
        IpAddr::V4(a) => {
          if self.any_v4 {
            return true;
          }
          if self.v4_cidrs.is_empty() {
            return false;
          }
          let bits = u32::from(a);
          if self.v4_cidrs.len() <= 8 {
            self.v4_cidrs.iter().any(|&(lo, hi)| bits >= lo && bits <= hi)
          } else {
            let idx = self.v4_cidrs.partition_point(|&(lo, _)| lo <= bits);
            idx > 0 && bits <= self.v4_cidrs[idx - 1].1
          }
        }
        IpAddr::V6(a) => {
          if self.any_v6 {
            return true;
          }
          if self.v6_cidrs.is_empty() {
            return false;
          }
          let bits = u128::from(a);
          if self.v6_cidrs.len() <= 8 {
            self.v6_cidrs.iter().any(|&(lo, hi)| bits >= lo && bits <= hi)
          } else {
            let idx = self.v6_cidrs.partition_point(|&(lo, _)| lo <= bits);
            idx > 0 && bits <= self.v6_cidrs[idx - 1].1
          }
        }
      }
    }
    #[inline]
    fn matches_ip(&self, ip: IpAddr, port: Option<u16>) -> bool {
      let ip = normalize_ip(ip);
      (!self.ips.is_empty() && self.ips.get(&ip).is_some_and(|pm| pm.matches(port))) || self.matches_cidr(ip)
    }
    #[inline]
    pub fn matches_ip_addr(&self, ip: IpAddr) -> bool { self.wildcard || self.matches_ip(ip, None) }
    pub fn from_acl_patterns(patterns: &[String]) -> Self { let (mut out, mut cidrs) = (Self::default(), Vec::new()); for raw in patterns { let _ = out.insert_entry(raw.trim(), false, &mut cidrs); } out }
  }
  #[inline]
  fn matches_domain(&self, norm: &str, port: Option<u16>) -> bool {
    if !self.exact.is_empty() && self.exact.get(norm).is_some_and(|pm| pm.matches(port)) {
      return true;
    }
    if self.suffixes.is_empty() || norm.len() <= self.min_suffix_len {
      return false;
    }
    let mut rest = norm;
    while let Some(dot) = memchr::memchr(b'.', rest.as_bytes()) {
      let suffix = &rest[dot + 1..];
      let slen = suffix.len();
      if slen < self.min_suffix_len {
        break;
      }
      if slen <= self.max_suffix_len && (self.suffix_len_mask & (1u64 << (slen & 63))) != 0 && self.suffixes.get(suffix).is_some_and(|pm| pm.matches(port)) {
        return true;
      }
      rest = suffix;
    }
    false
  }
  fn insert_entry(&mut self, entry: &str, no_proxy: bool, cidrs: &mut Vec<IpRange>) -> Result<(), String> {
    if entry == "*" {
      self.wildcard = true;
      return Ok(());
    }
    if no_proxy && entry.contains('/') {
      cidrs.push(IpRange::parse(entry).ok_or_else(|| format!("invalid CIDR in no_proxy entry '{entry}'"))?);
      return Ok(());
    }
    let Some(tok) = Self::parse_host_token(entry) else {
      return if no_proxy { Err(format!("invalid host or port in no_proxy entry '{entry}'")) } else { Ok(()) };
    };
    match tok {
      ParsedHost::Ip(ip, port) => {
        if no_proxy && port == Some(0) {
          return Err(format!("invalid port in no_proxy entry '{entry}'"));
        }
        self.ips.insert_port(ip, if no_proxy { port } else { None });
      }
      ParsedHost::Domain(host, port) => {
        if no_proxy {
          if port == Some(0) {
            return Err(format!("invalid port in no_proxy entry '{entry}'"));
          }
          let domain = host.strip_prefix("*.").unwrap_or(host.as_ref()).trim_start_matches('.').trim_end_matches('.');
          if domain.is_empty() || domain.contains('*') {
            return Err(format!("invalid host in no_proxy entry '{entry}'"));
          }
          self.exact.insert_port(domain.to_owned(), port);
          self.insert_suffix(domain.to_owned(), port);
        } else if let Some(suf) = host.strip_prefix("*.") {
          if !suf.is_empty() && !suf.contains('*') {
            self.insert_suffix(suf.to_owned(), None);
          }
        } else if !host.contains('*') {
          self.exact.insert_port(host.into_owned(), None);
        }
      }
    }
    Ok(())
  }
  pub fn matches_host(&self, raw: &str) -> bool {
    let Some(tok) = Self::parse_host_token(raw) else { return false };
    if self.wildcard {
      return true;
    }
    match tok {
      ParsedHost::Ip(ip, _) => self.matches_ip(ip, None),
      ParsedHost::Domain(norm, _) => self.matches_domain(norm.as_ref(), None),
    }
  }
  pub fn matches_url(&self, url: &Url) -> bool {
    let Some(host) = url.host() else { return false };
    if self.wildcard {
      return true;
    }
    let port = url.port_or_known_default();
    match host {
      url::Host::Ipv4(v4) => self.matches_ip(IpAddr::V4(v4), port),
      url::Host::Ipv6(v6) => self.matches_ip(IpAddr::V6(v6), port),
      url::Host::Domain(raw) => self.matches_domain(normalize_hostname_cow(raw).as_ref(), port),
    }
  }
}

thread_local! {
  static NO_PROXY_TLS_CACHE: RefCell<Option<(String, Arc<HostPatternSet>)>> = const { RefCell::new(None) };
}
static NO_PROXY_GLOBAL_CACHE: LazyLock<Mutex<cordis_core::LruCache<String, Arc<HostPatternSet>>>> = LazyLock::new(|| Mutex::new(cordis_core::LruCache::with_capacity(64)));

fn compile_and_cache_no_proxy(trimmed: &str) -> Result<Option<Arc<HostPatternSet>>, String> {
  if let Ok(mut guard) = NO_PROXY_GLOBAL_CACHE.lock()
    && let Some(hit) = guard.get(trimmed)
  {
    let arc = Arc::clone(hit);
    NO_PROXY_TLS_CACHE.with(|c| *c.borrow_mut() = Some((trimmed.to_owned(), Arc::clone(&arc))));
    return Ok(Some(arc));
  }
  let (mut set, mut cidrs) = (HostPatternSet::default(), Vec::new());
  for entry in trimmed.split(',').map(str::trim).filter(|s| !s.is_empty()) {
    set.insert_entry(entry, true, &mut cidrs)?;
  }
  set.compile_cidrs(cidrs);
  if set.is_empty() {
    return Ok(None);
  }
  let arc = Arc::new(set);
  if let Ok(mut guard) = NO_PROXY_GLOBAL_CACHE.lock() {
    guard.insert(trimmed.to_owned(), Arc::clone(&arc));
  }
  NO_PROXY_TLS_CACHE.with(|c| *c.borrow_mut() = Some((trimmed.to_owned(), Arc::clone(&arc))));
  Ok(Some(arc))
}

pub(crate) fn parse_no_proxy_matcher(rules: &str) -> Result<Option<Arc<HostPatternSet>>, String> {
  let trimmed = rules.trim();
  if trimmed.is_empty() {
    return Ok(None);
  }
  if let Some(hit) = NO_PROXY_TLS_CACHE.with(|c| c.borrow().as_ref().filter(|(k, _)| k.as_str() == trimmed).map(|(_, v)| Arc::clone(v))) {
    return Ok(Some(hit));
  }
  compile_and_cache_no_proxy(trimmed)
}

#[inline]
fn matches_no_proxy_cached(rules: &str, url: &Url) -> Result<bool, String> {
  let trimmed = rules.trim();
  if trimmed.is_empty() {
    return Ok(false);
  }
  if let Some(matched) = NO_PROXY_TLS_CACHE.with(|c| c.borrow().as_ref().filter(|(k, _)| k.as_str() == trimmed).map(|(_, v)| v.matches_url(url))) {
    return Ok(matched);
  }
  Ok(compile_and_cache_no_proxy(trimmed)?.is_some_and(|m| m.matches_url(url)))
}

fn cached_resolved_proxy(raw: &str) -> Result<ResolvedProxy, HttpError> {
  thread_local! {
    static TLS_PROXY: RefCell<[(String, Option<ResolvedProxy>); 4]> = RefCell::new(std::array::from_fn(|_| (String::new(), None)));
    static TLS_PROXY_IDX: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
  }
  if let Some(hit) = TLS_PROXY.with(|c| {
    let slots = c.borrow();
    slots.iter().find_map(|(k, v)| (k.as_str() == raw).then(|| v.clone()).flatten())
  }) {
    return Ok(hit);
  }
  let resolved = ResolvedProxy::from_url(raw)?;
  TLS_PROXY.with(|c| {
    let idx = TLS_PROXY_IDX.with(|i| {
      let cur = i.get();
      i.set((cur + 1) & 3);
      cur
    });
    c.borrow_mut()[idx] = (raw.to_owned(), Some(resolved.clone()));
  });
  Ok(resolved)
}

pub(crate) struct CompiledProxy {
  pub(crate) http: Option<ResolvedProxy>,
  pub(crate) https: Option<ResolvedProxy>,
  pub(crate) no_proxy: Option<Arc<HostPatternSet>>,
}
impl CompiledProxy {
  pub(crate) fn resolve_for(&self, url: &Url) -> Option<ResolvedProxy> {
    if self.no_proxy.as_deref().is_some_and(|m| m.matches_url(url)) {
      return None;
    }
    match url.scheme() {
      "http" => self.http.clone(),
      "https" => self.https.clone(),
      _ => None,
    }
  }
}

#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyConfig {
  pub http_proxy: Option<String>,
  pub https_proxy: Option<String>,
  pub all_proxy: Option<String>,
  #[serde(default)]
  pub no_proxy: Option<String>,
}
impl fmt::Debug for ProxyConfig {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("ProxyConfig")
      .field("http_proxy", &self.http_proxy.as_deref().map(sanitize_url))
      .field("https_proxy", &self.https_proxy.as_deref().map(sanitize_url))
      .field("all_proxy", &self.all_proxy.as_deref().map(sanitize_url))
      .field("no_proxy", &self.no_proxy)
      .finish()
  }
}
macro_rules! proxy_builders {
  (ctor: [$($c:ident => $cf:ident),*]; with: [$($w:ident => $wf:ident),*]) => {
    $(pub fn $c(v: impl Into<String>) -> Self { Self { $cf: Some(v.into()), ..Self::default() } })*
    $(pub fn $w(mut self, v: impl Into<String>) -> Self { self.$wf = Some(v.into()); self })*
  };
}
impl ProxyConfig {
  proxy_builders!(ctor: [http => http_proxy, https => https_proxy, all => all_proxy]; with: [with_https_proxy => https_proxy, with_no_proxy => no_proxy]);
  crate::fwd_methods! {
    pub fn new() -> Self { Self::default() }
    pub fn from_env() -> Self { #[cfg(not(target_arch = "wasm32"))] return Self::from_env_with(|k| std::env::var(k).ok()); #[cfg(target_arch = "wasm32")] Self::default() }
    pub fn from_env_with<F: Fn(&str) -> Option<String>>(lookup: F) -> Self { let pick = |u: &str, l: &str| lookup(u).or_else(|| lookup(l)).map(|v| v.trim().to_owned()).filter(|v| !v.is_empty()); Self { http_proxy: pick("HTTP_PROXY", "http_proxy"), https_proxy: pick("HTTPS_PROXY", "https_proxy"), all_proxy: pick("ALL_PROXY", "all_proxy"), no_proxy: pick("NO_PROXY", "no_proxy") } }
  }
  pub fn resolve_for(&self, url: &Url) -> Result<Option<ResolvedProxy>, HttpError> {
    if let Some(np) = self.no_proxy.as_deref()
      && matches_no_proxy_cached(np, url).map_err(HttpError::config_error)?
    {
      return Ok(None);
    }
    let sel = match url.scheme() {
      "http" => self.http_proxy.as_deref().or(self.all_proxy.as_deref()),
      "https" => self.https_proxy.as_deref().or(self.all_proxy.as_deref()),
      _ => None,
    };
    sel.map(cached_resolved_proxy).transpose()
  }
}

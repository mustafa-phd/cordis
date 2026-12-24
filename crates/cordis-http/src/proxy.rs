use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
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

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostPatternSet {
  wildcard: bool,
  ips: HashMap<IpAddr, Option<Vec<u16>>>,
  exact: HashMap<String, Option<Vec<u16>>>,
  suffixes: HashMap<String, Option<Vec<u16>>>,
  any_v4: bool,
  any_v6: bool,
  v4_cidrs: Vec<(u32, HashSet<u32>)>,
  v6_cidrs: Vec<(u128, HashSet<u128>)>,
}
enum ParsedHost<'a> {
  Ip(IpAddr, Option<u16>),
  Domain(Cow<'a, str>, Option<u16>),
}
impl HostPatternSet {
  fn insert_port<K: Eq + std::hash::Hash>(map: &mut HashMap<K, Option<Vec<u16>>>, key: K, port: Option<u16>) {
    match (map.entry(key), port) {
      (std::collections::hash_map::Entry::Occupied(mut e), None) => *e.get_mut() = None,
      (std::collections::hash_map::Entry::Occupied(mut e), Some(p)) => {
        if let Some(ps) = e.get_mut()
          && !ps.contains(&p)
        {
          ps.push(p);
        }
      }
      (std::collections::hash_map::Entry::Vacant(e), port) => {
        e.insert(port.map(|p| vec![p]));
      }
    }
  }
  fn port_ok(pm: &Option<Vec<u16>>, port: Option<u16>) -> bool {
    pm.as_ref().is_none_or(|ps| port.is_some_and(|p| ps.contains(&p)))
  }
  fn parse_host_token(raw: &str) -> Option<ParsedHost<'_>> {
    let s = raw.trim();
    if s.is_empty() || s.bytes().any(|b| b == b',' || b.is_ascii_whitespace() || b.is_ascii_control()) {
      return None;
    }
    if s.starts_with('[') {
      return parse_bracketed_ipv6(s).map(|(ip, port)| ParsedHost::Ip(normalize_ip(IpAddr::V6(ip)), port));
    }
    if let Ok(ip) = s.parse::<Ipv6Addr>() {
      return Some(ParsedHost::Ip(normalize_ip(IpAddr::V6(ip)), None));
    }
    let (h, port) = split_host_port(s)?;
    if let Ok(ip) = h.parse::<Ipv4Addr>() {
      return Some(ParsedHost::Ip(IpAddr::V4(ip), port));
    }
    let norm = normalize_hostname_cow(h);
    (!norm.is_empty()).then_some(ParsedHost::Domain(norm, port))
  }
  fn compile_cidrs(&mut self, ranges: impl IntoIterator<Item = IpRange>) {
    let (mut m4, mut m6): (BTreeMap<u8, HashSet<u32>>, BTreeMap<u8, HashSet<u128>>) = Default::default();
    for range in ranges {
      match range.0 {
        IpNet::V4(n) if n.prefix_len() == 0 => self.any_v4 = true,
        IpNet::V4(n) => {
          m4.entry(n.prefix_len()).or_default().insert(u32::from(n.network()));
        }
        IpNet::V6(n) if n.prefix_len() == 0 => self.any_v6 = true,
        IpNet::V6(n) => {
          m6.entry(n.prefix_len()).or_default().insert(u128::from(n.network()));
        }
      }
    }
    if !self.any_v4 {
      self.v4_cidrs = m4.into_iter().rev().map(|(p, s)| (u32::from(Ipv4Net::new_assert(Ipv4Addr::UNSPECIFIED, p).netmask()), s)).collect();
    }
    if !self.any_v6 {
      self.v6_cidrs = m6.into_iter().rev().map(|(p, s)| (u128::from(Ipv6Net::new_assert(Ipv6Addr::UNSPECIFIED, p).netmask()), s)).collect();
    }
  }
  crate::fwd_methods! {
    pub fn from_ip_ranges(ranges: impl IntoIterator<Item = IpRange>) -> Self { let mut out = Self::default(); out.compile_cidrs(ranges); out }
    pub fn is_empty(&self) -> bool { !self.wildcard && self.ips.is_empty() && self.exact.is_empty() && self.suffixes.is_empty() && !self.any_v4 && !self.any_v6 && self.v4_cidrs.is_empty() && self.v6_cidrs.is_empty() }
    fn matches_cidr(&self, ip: IpAddr) -> bool { match normalize_ip(ip) { IpAddr::V4(a) => self.any_v4 || self.v4_cidrs.iter().any(|(m, s)| s.contains(&(u32::from(a) & m))), IpAddr::V6(a) => self.any_v6 || self.v6_cidrs.iter().any(|(m, s)| s.contains(&(u128::from(a) & m))) } }
    fn matches_ip(&self, ip: IpAddr, port: Option<u16>) -> bool { let ip = normalize_ip(ip); self.ips.get(&ip).is_some_and(|pm| Self::port_ok(pm, port)) || self.matches_cidr(ip) }
    pub fn matches_ip_addr(&self, ip: IpAddr) -> bool { self.wildcard || self.matches_ip(ip, None) }
    pub fn from_acl_patterns(patterns: &[String]) -> Self { let (mut out, mut cidrs) = (Self::default(), Vec::new()); for raw in patterns { let _ = out.insert_entry(raw.trim(), false, &mut cidrs); } out }
  }
  fn matches_domain(&self, norm: &str, port: Option<u16>) -> bool {
    if self.exact.get(norm).is_some_and(|pm| Self::port_ok(pm, port)) {
      return true;
    }
    let mut rest = norm;
    while !self.suffixes.is_empty()
      && let Some((_, suffix)) = rest.split_once('.')
    {
      if self.suffixes.get(suffix).is_some_and(|pm| Self::port_ok(pm, port)) {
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
        Self::insert_port(&mut self.ips, ip, if no_proxy { port } else { None });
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
          Self::insert_port(&mut self.exact, domain.to_owned(), port);
          Self::insert_port(&mut self.suffixes, domain.to_owned(), port);
        } else if let Some(suf) = host.strip_prefix("*.") {
          if !suf.is_empty() {
            Self::insert_port(&mut self.suffixes, suf.to_owned(), None);
          }
        } else {
          Self::insert_port(&mut self.exact, host.into_owned(), None);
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

pub(crate) fn parse_no_proxy_matcher(rules: &str) -> Result<Option<Arc<HostPatternSet>>, String> {
  static CACHE: LazyLock<Mutex<cordis_core::LruCache<String, Arc<HostPatternSet>>>> = LazyLock::new(|| Mutex::new(cordis_core::LruCache::with_capacity(64)));
  let trimmed = rules.trim();
  if trimmed.is_empty() {
    return Ok(None);
  }
  if let Ok(mut guard) = CACHE.lock()
    && let Some(hit) = guard.get(trimmed)
  {
    return Ok(Some(Arc::clone(hit)));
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
  if let Ok(mut guard) = CACHE.lock() {
    guard.insert(trimmed.to_owned(), Arc::clone(&arc));
  }
  Ok(Some(arc))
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
      && let Some(matcher) = parse_no_proxy_matcher(np).map_err(HttpError::config_error)?
      && matcher.matches_url(url)
    {
      return Ok(None);
    }
    let sel = match url.scheme() {
      "http" => self.http_proxy.as_deref().or(self.all_proxy.as_deref()),
      "https" => self.https_proxy.as_deref().or(self.all_proxy.as_deref()),
      _ => None,
    };
    sel.map(ResolvedProxy::from_url).transpose()
  }
}

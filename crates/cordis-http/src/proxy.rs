use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, LazyLock, Mutex};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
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
    Ok(Self {
      is_https,
      host: normalize_hostname(raw_host),
      port: parsed.port_or_known_default().unwrap_or(if is_https { 443 } else { 80 }),
      authorization,
      sanitized_url: sanitize_parsed_url(&parsed),
    })
  }
  pub fn auth_digest(&self) -> Option<[u8; 32]> {
    self.authorization.as_deref().map(|a| *cordis_integrity::blake3_hash(a.as_bytes()).as_bytes())
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpRange(IpAddr, u8);
impl IpRange {
  pub const fn new(network: IpAddr, prefix: u8) -> Self {
    Self(network, prefix)
  }
  pub const fn parts(self) -> (IpAddr, u8) {
    (self.0, self.1)
  }
  pub const fn mask_v4(prefix: u8) -> u32 {
    if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) }
  }
  pub const fn mask_v6(prefix: u8) -> u128 {
    if prefix == 0 { 0 } else { u128::MAX << (128 - prefix) }
  }
  pub fn parse(cidr: &str) -> Option<Self> {
    let t = cidr.trim();
    let (raw_ip, pfx) = t.split_once('/').map_or((t, None), |(i, p)| (i, Some(p)));
    let ip: IpAddr = raw_ip.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(raw_ip).parse().ok()?;
    let max = if ip.is_ipv4() { 32u8 } else { 128u8 };
    let p = pfx.map_or(Some(max), |v| v.parse::<u8>().ok()).filter(|&p| p <= max)?;
    Some(match ip {
      IpAddr::V4(v4) => Self(IpAddr::V4(Ipv4Addr::from(u32::from(v4) & Self::mask_v4(p))), p),
      IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
        Some(v4) if p >= 96 => Self(IpAddr::V4(Ipv4Addr::from(u32::from(v4) & Self::mask_v4(p - 96))), p - 96),
        _ => Self(IpAddr::V6(Ipv6Addr::from(u128::from(v6) & Self::mask_v6(p))), p),
      },
    })
  }
  pub fn contains(self, ip: IpAddr) -> bool {
    match (self.0, normalize_ip(ip)) {
      (IpAddr::V4(a), IpAddr::V4(b)) => (u32::from(a) & Self::mask_v4(self.1)) == (u32::from(b) & Self::mask_v4(self.1)),
      (IpAddr::V6(a), IpAddr::V6(b)) => (u128::from(a) & Self::mask_v6(self.1)) == (u128::from(b) & Self::mask_v6(self.1)),
      _ => false,
    }
  }
}

pub fn parse_bracketed_ipv6(s: &str) -> Option<(Ipv6Addr, Option<u16>)> {
  let (inner, after) = s.strip_prefix('[')?.split_once(']')?;
  let port = if after.is_empty() {
    None
  } else {
    let p = after.strip_prefix(':')?;
    Some(p.bytes().all(|b| b.is_ascii_digit()).then(|| p.parse::<u16>().ok()).flatten()?)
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

#[derive(Debug, Clone, Default)]
pub struct HostPatternSet {
  wildcard: bool,
  ips: HashMap<IpAddr, Option<Vec<u16>>>,
  exact: HashMap<String, Option<Vec<u16>>>,
  suffixes: HashMap<String, Option<Vec<u16>>>,
  cidrs: Box<[IpRange]>,
}
enum ParsedHost<'a> {
  Ip(IpAddr),
  Domain(Cow<'a, str>),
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
      return parse_bracketed_ipv6(s).map(|(ip, _)| ParsedHost::Ip(normalize_ip(IpAddr::V6(ip))));
    }
    if let Ok(ip) = s.parse::<Ipv6Addr>() {
      return Some(ParsedHost::Ip(normalize_ip(IpAddr::V6(ip))));
    }
    let (h, _) = split_host_port(s)?;
    if let Ok(ip) = h.parse::<Ipv4Addr>() {
      return Some(ParsedHost::Ip(IpAddr::V4(ip)));
    }
    let norm = normalize_hostname_cow(h);
    (!norm.is_empty()).then_some(ParsedHost::Domain(norm))
  }
  pub fn is_empty(&self) -> bool {
    !self.wildcard && self.ips.is_empty() && self.exact.is_empty() && self.suffixes.is_empty() && self.cidrs.is_empty()
  }
  fn matches_ip(&self, ip: IpAddr, port: Option<u16>) -> bool {
    self.ips.get(&ip).is_some_and(|pm| Self::port_ok(pm, port)) || self.cidrs.iter().any(|r| r.contains(ip))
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
  pub fn from_acl_patterns(patterns: &[String]) -> Self {
    let mut out = Self::default();
    for raw in patterns {
      if raw.trim() == "*" {
        out.wildcard = true;
      } else if let Some(tok) = Self::parse_host_token(raw) {
        match tok {
          ParsedHost::Ip(ip) => Self::insert_port(&mut out.ips, ip, None),
          ParsedHost::Domain(host) => {
            if let Some(suf) = host.strip_prefix("*.") {
              if !suf.is_empty() {
                Self::insert_port(&mut out.suffixes, suf.to_owned(), None);
              }
            } else {
              Self::insert_port(&mut out.exact, host.into_owned(), None);
            }
          }
        }
      }
    }
    out
  }
  pub fn matches_host(&self, raw: &str) -> bool {
    let Some(tok) = Self::parse_host_token(raw) else { return false };
    if self.wildcard {
      return true;
    }
    match tok {
      ParsedHost::Ip(ip) => self.matches_ip(ip, None),
      ParsedHost::Domain(norm) => self.matches_domain(norm.as_ref(), None),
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
      url::Host::Ipv6(v6) => self.matches_ip(normalize_ip(IpAddr::V6(v6)), port),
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
    if entry == "*" {
      set.wildcard = true;
    } else if entry.contains('/') {
      cidrs.push(IpRange::parse(entry).ok_or_else(|| format!("invalid CIDR in no_proxy entry '{entry}'"))?);
    } else if entry.starts_with('[') {
      let (ip, port) = parse_bracketed_ipv6(entry).filter(|(_, p)| p.is_none_or(|n| n > 0)).ok_or_else(|| format!("invalid IPv6 in no_proxy entry '{entry}'"))?;
      HostPatternSet::insert_port(&mut set.ips, normalize_ip(IpAddr::V6(ip)), port);
    } else if let Ok(ip) = entry.parse::<Ipv6Addr>() {
      HostPatternSet::insert_port(&mut set.ips, normalize_ip(IpAddr::V6(ip)), None);
    } else {
      let (host_part, port) = split_host_port(entry).filter(|(_, p)| p.is_none_or(|n| n > 0)).ok_or_else(|| format!("invalid host or port in no_proxy entry '{entry}'"))?;
      if let Ok(ip) = host_part.parse::<Ipv4Addr>() {
        HostPatternSet::insert_port(&mut set.ips, IpAddr::V4(ip), port);
      } else {
        let domain = host_part.strip_prefix("*.").unwrap_or(host_part).trim_start_matches('.').trim_end_matches('.');
        if domain.is_empty() || domain.contains('*') || domain.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control()) {
          return Err(format!("invalid host in no_proxy entry '{entry}'"));
        }
        let low = domain.to_ascii_lowercase();
        HostPatternSet::insert_port(&mut set.exact, low.clone(), port);
        HostPatternSet::insert_port(&mut set.suffixes, low, port);
      }
    }
  }
  set.cidrs = cidrs.into_boxed_slice();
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
  pub fn new() -> Self {
    Self::default()
  }
  proxy_builders!(ctor: [http => http_proxy, https => https_proxy, all => all_proxy]; with: [with_https_proxy => https_proxy, with_no_proxy => no_proxy]);
  pub fn from_env() -> Self {
    #[cfg(not(target_arch = "wasm32"))]
    return Self::from_env_with(|k| std::env::var(k).ok());
    #[cfg(target_arch = "wasm32")]
    Self::default()
  }
  pub fn from_env_with<F: Fn(&str) -> Option<String>>(lookup: F) -> Self {
    let pick = |u: &str, l: &str| lookup(u).or_else(|| lookup(l)).map(|v| v.trim().to_owned()).filter(|v| !v.is_empty());
    Self { http_proxy: pick("HTTP_PROXY", "http_proxy"), https_proxy: pick("HTTPS_PROXY", "https_proxy"), all_proxy: pick("ALL_PROXY", "all_proxy"), no_proxy: pick("NO_PROXY", "no_proxy") }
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

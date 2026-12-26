use std::borrow::{Borrow, Cow};
use std::collections::HashMap;
use std::fmt;
use std::hash::Hash;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, LazyLock, Mutex};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::error::HttpError;
use crate::security::{normalize_hostname, normalize_hostname_cow, normalize_ip};
use crate::url::{TlsSlotCache, decode_percent_strict_cow, sanitize_parsed_url, sanitize_url};

pub(crate) fn encode_basic_auth(user: &str, pass: &str) -> String {
  let raw_len = user.len() + 1 + pass.len();
  let mut out = String::with_capacity(6 + raw_len.div_ceil(3) * 4);
  out.push_str("Basic ");
  if raw_len <= 256 {
    let mut stack = [0u8; 256];
    stack[..user.len()].copy_from_slice(user.as_bytes());
    stack[user.len()] = b':';
    stack[user.len() + 1..raw_len].copy_from_slice(pass.as_bytes());
    BASE64_STANDARD.encode_string(&stack[..raw_len], &mut out);
  } else {
    BASE64_STANDARD.encode_string(format!("{user}:{pass}").as_bytes(), &mut out);
  }
  out
}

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
  #[inline]
  fn try_from_url_fast(raw: &str) -> Option<Result<Self, HttpError>> {
    let (is_https, prefix_len, default_port) = if raw.starts_with("http://") {
      (false, 7usize, 80u16)
    } else if raw.starts_with("https://") {
      (true, 8usize, 443u16)
    } else {
      return None;
    };
    let rest = raw[prefix_len..].strip_suffix('/').unwrap_or(&raw[prefix_len..]);
    let rb = rest.as_bytes();
    bail_if!(rb.is_empty() || memchr::memchr3(b'/', b'?', b'#', rb).is_some(), None);
    let (userinfo, hostport) = memchr::memrchr(b'@', rb).map_or((None, rest), |at| (Some(&rest[..at]), &rest[at + 1..]));
    let (host, port) = match memchr::memchr(b':', hostport.as_bytes()) {
      Some(c) => {
        let p = parse_port_bytes(&hostport.as_bytes()[c + 1..])?;
        bail_if!(p == 0, None);
        (&hostport[..c], Some(p))
      }
      None => (hostport, None),
    };
    let hb = host.as_bytes();
    bail_if!(hb.is_empty() || hb[0].is_ascii_digit() || hb[0] == b'.' || hb[hb.len() - 1] == b'.' || !hb.iter().all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.'), None);
    let authorization = match userinfo {
      Some(ui) if !ui.is_empty() => {
        let (raw_u, raw_p) = memchr::memchr(b':', ui.as_bytes()).map_or((ui, None), |c| (&ui[..c], Some(&ui[c + 1..])));
        let user = match decode_percent_strict_cow(raw_u) {
          Ok(u) => u,
          Err(e) => return Some(Err(HttpError::config_error(format!("invalid proxy username encoding: {e}")))),
        };
        let pass = match raw_p {
          Some(p) => match decode_percent_strict_cow(p) {
            Ok(v) => v,
            Err(e) => return Some(Err(HttpError::config_error(format!("invalid proxy password encoding: {e}")))),
          },
          None => Cow::Borrowed(""),
        };
        Some(encode_basic_auth(&user, &pass))
      }
      _ => None,
    };
    let eff_port = port.unwrap_or(default_port);
    let auth_digest = authorization.as_deref().map(|a| *cordis_integrity::blake3_hash(a.as_bytes()).as_bytes());
    let mut sanitized_url = String::with_capacity(prefix_len + hostport.len() + 1);
    sanitized_url.push_str(&raw[..prefix_len]);
    sanitized_url.push_str(if eff_port == default_port { host } else { hostport });
    sanitized_url.push('/');
    Some(Ok(Self { is_https, host: host.to_owned(), port: eff_port, authorization, sanitized_url, auth_digest }))
  }

  pub fn from_url(raw: &str) -> Result<Self, HttpError> {
    let trimmed = raw.trim();
    if let Some(res) = Self::try_from_url_fast(trimmed) {
      return res;
    }
    let parsed = Url::parse(trimmed).map_err(|_| HttpError::config_error(format!("invalid proxy URL '{}'", sanitize_url(raw))))?;
    let is_https = match parsed.scheme() {
      s if s.eq_ignore_ascii_case("http") => false,
      s if s.eq_ignore_ascii_case("https") => true,
      s => return Err(HttpError::config_error(format!("unsupported proxy scheme '{s}' (only http and https are supported)"))),
    };
    let raw_host = parsed.host_str().filter(|h| !h.is_empty()).ok_or_else(|| HttpError::config_error("proxy URL missing host"))?;
    let authorization = (!parsed.username().is_empty() || parsed.password().is_some())
      .then(|| -> Result<String, HttpError> {
        let user = decode_percent_strict_cow(parsed.username()).map_err(|e| HttpError::config_error(format!("invalid proxy username encoding: {e}")))?;
        let pass = parsed.password().map_or(Ok(Cow::Borrowed("")), |p| decode_percent_strict_cow(p).map_err(|e| HttpError::config_error(format!("invalid proxy password encoding: {e}"))))?;
        Ok(encode_basic_auth(&user, &pass))
      })
      .transpose()?;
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
  pub fn parts(self) -> (IpAddr, u8) {
    (self.0.network(), self.0.prefix_len())
  }

  pub fn contains(self, ip: IpAddr) -> bool {
    self.0.contains(&normalize_ip(ip))
  }

  pub fn new(network: IpAddr, prefix: u8) -> Self {
    Self(match network {
      IpAddr::V4(v4) => IpNet::V4(Ipv4Net::new(v4, prefix.min(32)).unwrap_or_else(|_| Ipv4Net::new_assert(v4, 32)).trunc()),
      IpAddr::V6(v6) => IpNet::V6(Ipv6Net::new(v6, prefix.min(128)).unwrap_or_else(|_| Ipv6Net::new_assert(v6, 128)).trunc()),
    })
  }

  pub fn parse(cidr: &str) -> Option<Self> {
    fn strip_br(s: &str) -> &str {
      s.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(s)
    }
    let t = cidr.trim();
    let net = match t.split_once('/') {
      Some((ip, pfx)) => IpNet::new(strip_br(ip).parse().ok()?, pfx.parse().ok()?).ok()?.trunc(),
      None => IpNet::from(strip_br(t).parse::<IpAddr>().ok()?),
    };
    Some(Self(match net {
      IpNet::V6(v6) if v6.prefix_len() >= 96 => match v6.network().to_ipv4_mapped() {
        Some(v4) => IpNet::V4(Ipv4Net::new(v4, v6.prefix_len() - 96).ok()?.trunc()),
        None => IpNet::V6(v6),
      },
      other => other,
    }))
  }
}
#[inline]
pub fn parse_port_bytes(b: &[u8]) -> Option<u16> {
  bail_if!(b.is_empty(), None);
  let mut val = 0u32;
  for &c in b {
    let d = c.wrapping_sub(b'0');
    bail_if!(d > 9, None);
    val = val * 10 + u32::from(d);
    bail_if!(val > u32::from(u16::MAX), None);
  }
  Some(val as u16)
}

#[inline]
pub fn parse_bracketed_ipv6(s: &str) -> Option<(Ipv6Addr, Option<u16>)> {
  let rest = s.strip_prefix('[')?;
  let end = memchr::memchr(b']', rest.as_bytes())?;
  let (inner, after) = (&rest[..end], &rest[end + 1..]);
  let port = if after.is_empty() { None } else { Some(parse_port_bytes(after.strip_prefix(':')?.as_bytes())?) };
  Some((inner.parse().ok()?, port))
}

#[inline]
pub fn split_host_port(s: &str) -> Option<(&str, Option<u16>)> {
  match s.rsplit_once(':') {
    Some((h, p)) if !h.contains(':') => Some((h, Some(parse_port_bytes(p.as_bytes())?))),
    Some(_) => None,
    None => Some((s, None)),
  }
}

fn merge_cidr_ranges<T: Copy + Ord>(mut ranges: Vec<(T, T)>, sat_add_one: fn(T) -> T) -> Vec<(T, T)> {
  ranges.sort_unstable();
  let mut merged: Vec<(T, T)> = Vec::with_capacity(ranges.len());
  for (lo, hi) in ranges {
    if let Some(last) = merged.last_mut()
      && lo <= sat_add_one(last.1)
    {
      last.1 = last.1.max(hi);
    } else {
      merged.push((lo, hi));
    }
  }
  merged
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
      (Self::Many(ps), Some(p)) if !ps.contains(&p) => ps.push(p),
      (Self::Many(_), Some(_)) => {}
    }
  }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
enum PortTable<K: Eq + Hash> {
  #[default]
  Empty,
  Small(Vec<(K, PortMatcher)>),
  Large(HashMap<K, PortMatcher>),
}
impl<K: Eq + Hash + Ord> PortTable<K> {
  #[inline]
  fn get<Q: Eq + Hash + ?Sized>(&self, key: &Q) -> Option<&PortMatcher>
  where
    K: Borrow<Q>,
  {
    match self {
      Self::Empty => None,
      Self::Small(list) => list.iter().find_map(|(k, v)| (k.borrow() == key).then_some(v)),
      Self::Large(map) => map.get(key),
    }
  }
  #[inline]
  fn is_empty(&self) -> bool {
    matches!(self, Self::Empty)
  }

  fn insert_port(&mut self, key: K, port: Option<u16>) {
    let new_pm = || port.map_or(PortMatcher::Any, PortMatcher::Single);
    match self {
      Self::Empty => *self = Self::Small(vec![(key, new_pm())]),
      Self::Small(list) => {
        if let Some((_, pm)) = list.iter_mut().find(|(k, _)| *k == key) {
          pm.add(port);
        } else if list.len() < 8 {
          let idx = list.partition_point(|(k, _)| *k < key);
          list.insert(idx, (key, new_pm()));
        } else {
          let mut map: HashMap<K, PortMatcher> = list.drain(..).collect();
          map.insert(key, new_pm());
          *self = Self::Large(map);
        }
      }
      Self::Large(map) => match map.entry(key) {
        std::collections::hash_map::Entry::Occupied(mut e) => e.get_mut().add(port),
        std::collections::hash_map::Entry::Vacant(e) => {
          e.insert(new_pm());
        }
      },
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
  #[inline]
  fn is_empty(&self) -> bool {
    self.table.is_empty()
  }

  #[inline]
  fn matches_len(&self, len: usize) -> bool {
    len >= self.min_len && len <= self.max_len && (self.len_mask & (1u64 << (len & 63))) != 0
  }

  #[inline]
  fn contains(&self, domain: &str, port: Option<u16>) -> bool {
    self.table.get(domain).is_some_and(|pm| pm.matches(port))
  }

  fn insert(&mut self, domain: String, port: Option<u16>) {
    let len = domain.len();
    (self.min_len, self.max_len) = if self.table.is_empty() { (len, len) } else { (self.min_len.min(len), self.max_len.max(len)) };
    self.len_mask |= 1u64 << (len & 63);
    if let Some(&last) = domain.as_bytes().last() {
      self.last_mask |= 1u128 << (last & 127);
    }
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
    bail_if!(bytes[0] == b'[', parse_bracketed_ipv6(s).map(|(ip, port)| ParsedHost::Ip(normalize_ip(IpAddr::V6(ip)), port)));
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
    let (mut v4, mut v6) = (Vec::new(), Vec::new());
    for range in ranges {
      match range.0 {
        IpNet::V4(n) if n.prefix_len() == 0 => self.any_v4 = true,
        IpNet::V4(n) => v4.push((u32::from(n.network()), u32::from(n.broadcast()))),
        IpNet::V6(n) if n.prefix_len() == 0 => self.any_v6 = true,
        IpNet::V6(n) => v6.push((u128::from(n.network()), u128::from(n.broadcast()))),
      }
    }
    if !self.any_v4 && !v4.is_empty() {
      self.v4_cidrs = merge_cidr_ranges(v4, |x| x.saturating_add(1));
    }
    if !self.any_v6 && !v6.is_empty() {
      self.v6_cidrs = merge_cidr_ranges(v6, |x| x.saturating_add(1));
    }
  }
  pub fn from_ip_ranges(ranges: impl IntoIterator<Item = IpRange>) -> Self {
    let mut out = Self::default();
    out.compile_cidrs(ranges);
    out
  }

  pub fn is_empty(&self) -> bool {
    !self.wildcard && self.ips.is_empty() && self.exact.is_empty() && self.suffixes.is_empty() && !self.any_v4 && !self.any_v6 && self.v4_cidrs.is_empty() && self.v6_cidrs.is_empty()
  }

  #[inline(always)]
  fn matches_cidr(&self, ip: IpAddr) -> bool {
    match ip {
      IpAddr::V4(a) => search_cidr_ranges(self.any_v4, &self.v4_cidrs, u32::from(a)),
      IpAddr::V6(a) => search_cidr_ranges(self.any_v6, &self.v6_cidrs, u128::from(a)),
    }
  }

  #[inline(always)]
  pub fn matches_cidr_ip(&self, ip: IpAddr) -> bool {
    self.matches_cidr(if ip.is_ipv6() { normalize_ip(ip) } else { ip })
  }

  #[inline(always)]
  pub fn matches_normalized_cidr_ip(&self, ip: IpAddr) -> bool {
    self.matches_cidr(ip)
  }

  #[inline]
  fn matches_ip(&self, ip: IpAddr, port: Option<u16>) -> bool {
    let ip = if ip.is_ipv6() { normalize_ip(ip) } else { ip };
    (!self.ips.is_empty() && self.ips.get(&ip).is_some_and(|pm| pm.matches(port))) || self.matches_cidr(ip)
  }

  #[inline]
  pub fn matches_ip_addr(&self, ip: IpAddr) -> bool {
    self.wildcard || self.matches_ip(ip, None)
  }

  pub fn from_acl_patterns(patterns: &[String]) -> Self {
    let (mut out, mut cidrs) = (Self::default(), Vec::new());
    for raw in patterns {
      let _ = out.insert_entry(raw.trim(), false, &mut cidrs);
    }
    out
  }
  #[inline]
  fn matches_domain(&self, norm: &str, port: Option<u16>) -> bool {
    let (bytes, len) = (norm.as_bytes(), norm.len());
    bail_if!(len == 0, false);
    let last_bit = 1u128 << (bytes[len - 1] & 127);
    bail_if!(!self.exact.is_empty() && self.exact.matches_len(len) && (self.exact.last_mask & last_bit) != 0 && self.exact.contains(norm, port), true);
    bail_if!(self.suffixes.is_empty() || len <= self.suffixes.min_len || (self.suffixes.last_mask & last_bit) == 0, false);
    let mut rest = norm;
    while let Some(dot) = memchr::memchr(b'.', rest.as_bytes()) {
      let suffix = &rest[dot + 1..];
      if suffix.len() < self.suffixes.min_len {
        break;
      }
      bail_if!(self.suffixes.matches_len(suffix.len()) && self.suffixes.contains(suffix, port), true);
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
        ensure!(!(no_proxy && port == Some(0)), format!("invalid port in no_proxy entry '{entry}'"));
        self.ips.insert_port(ip, if no_proxy { port } else { None });
      }
      ParsedHost::Domain(host, port) => {
        if no_proxy {
          ensure!(port != Some(0), format!("invalid port in no_proxy entry '{entry}'"));
          let domain = host.strip_prefix("*.").unwrap_or(host.as_ref()).trim_start_matches('.').trim_end_matches('.');
          ensure!(!domain.is_empty() && !domain.contains('*'), format!("invalid host in no_proxy entry '{entry}'"));
          self.exact.insert(domain.to_owned(), port);
          self.suffixes.insert(domain.to_owned(), port);
        } else if let Some(suf) = host.strip_prefix("*.") {
          if !suf.is_empty() && !suf.contains('*') {
            self.suffixes.insert(suf.to_owned(), None);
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
    bail_if!(b.is_empty() || b[0] == b'.' || b[b.len() - 1] == b'.', false);
    let mut has_alpha = false;
    for &c in b {
      if c.is_ascii_lowercase() {
        has_alpha = true;
      } else if !(c.is_ascii_digit() || c == b'.' || c == b'-') {
        return false;
      }
    }
    has_alpha
  }
  #[inline]
  pub fn allows_host(allow: &Self, deny: Option<&Self>, raw: &str) -> bool {
    if Self::is_simple_lower_hostname(raw) {
      return (allow.wildcard || allow.matches_domain(raw, None)) && deny.is_none_or(|d| !d.wildcard && !d.matches_domain(raw, None));
    }
    allow.matches_host(raw) && deny.is_none_or(|d| !d.matches_host(raw))
  }
  #[inline]
  pub fn matches_host(&self, raw: &str) -> bool {
    if Self::is_simple_lower_hostname(raw) {
      return self.wildcard || self.matches_domain(raw, None);
    }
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

thread_local! { static NO_PROXY_TLS_CACHE: TlsSlotCache<Arc<HostPatternSet>, 4> = TlsSlotCache::new(); }
static NO_PROXY_GLOBAL_CACHE: LazyLock<Mutex<cordis_core::LruCache<String, Arc<HostPatternSet>>>> = LazyLock::new(|| Mutex::new(cordis_core::LruCache::with_capacity(64)));
#[inline]
fn with_no_proxy_cached<R>(rules: &str, f: impl FnOnce(&Arc<HostPatternSet>) -> R) -> Result<Option<R>, String> {
  let rb = rules.as_bytes();
  let trimmed = if rb.first().is_some_and(|&b| b > 0x20 && b < 0x7F) && rb.last().is_some_and(|&b| b > 0x20 && b < 0x7F) { rules } else { rules.trim() };
  bail_if!(trimmed.is_empty(), Ok(None));
  let mut f = Some(f);
  if let Some(Some(res)) = NO_PROXY_TLS_CACHE.with(|c| c.get_with(trimmed, |a| f.take().map(|func| func(a)))) {
    return Ok(Some(res));
  }
  let arc = if let Ok(mut guard) = NO_PROXY_GLOBAL_CACHE.lock()
    && let Some(hit) = guard.get(trimmed)
  {
    Arc::clone(hit)
  } else {
    let (mut set, mut cidrs) = (HostPatternSet::default(), Vec::new());
    for entry in trimmed.split(',').map(str::trim).filter(|s| !s.is_empty()) {
      set.insert_entry(entry, true, &mut cidrs)?;
    }
    set.compile_cidrs(cidrs);
    bail_if!(set.is_empty(), Ok(None));
    let arc = Arc::new(set);
    if let Ok(mut guard) = NO_PROXY_GLOBAL_CACHE.lock() {
      guard.insert(trimmed.to_owned(), Arc::clone(&arc));
    }
    arc
  };
  NO_PROXY_TLS_CACHE.with(|c| c.insert(trimmed, Arc::clone(&arc)));
  Ok(f.take().map(|func| func(&arc)))
}

pub(crate) fn parse_no_proxy_matcher(rules: &str) -> Result<Option<Arc<HostPatternSet>>, String> {
  with_no_proxy_cached(rules, Arc::clone)
}

fn cached_resolved_proxy(raw: &str) -> Result<ResolvedProxy, HttpError> {
  thread_local! { static TLS_PROXY: TlsSlotCache<ResolvedProxy, 4> = TlsSlotCache::new(); }
  TLS_PROXY.with(|c| c.get_or_try_insert(raw, || ResolvedProxy::from_url(raw)))
}

pub(crate) struct CompiledProxy {
  pub(crate) http: Option<ResolvedProxy>,
  pub(crate) https: Option<ResolvedProxy>,
  pub(crate) no_proxy: Option<Arc<HostPatternSet>>,
}
impl CompiledProxy {
  pub(crate) fn resolve_for(&self, url: &Url) -> Option<ResolvedProxy> {
    if self.no_proxy.as_deref().is_some_and(|m| m.matches_url(url)) {
      None
    } else {
      match url.scheme() {
        "http" => self.http.clone(),
        "https" => self.https.clone(),
        _ => None,
      }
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
  pub fn new() -> Self {
    Self::default()
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub fn from_env() -> Self {
    Self::from_env_with(|k| std::env::var(k).ok())
  }

  #[cfg(target_arch = "wasm32")]
  pub fn from_env() -> Self {
    Self::default()
  }

  pub fn from_env_with<F: Fn(&str) -> Option<String>>(lookup: F) -> Self {
    let pick = |u: &str, l: &str| lookup(u).or_else(|| lookup(l)).map(|v| v.trim().to_owned()).filter(|v| !v.is_empty());
    Self { http_proxy: pick("HTTP_PROXY", "http_proxy"), https_proxy: pick("HTTPS_PROXY", "https_proxy"), all_proxy: pick("ALL_PROXY", "all_proxy"), no_proxy: pick("NO_PROXY", "no_proxy") }
  }
  pub fn resolve_for(&self, url: &Url) -> Result<Option<ResolvedProxy>, HttpError> {
    if let Some(np) = self.no_proxy.as_deref()
      && with_no_proxy_cached(np, |m| m.matches_url(url)).map_err(HttpError::config_error)? == Some(true)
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

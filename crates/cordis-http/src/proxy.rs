use crate::addr::{parse_bracketed_ipv6, parse_port_bytes, split_host_port};
use crate::url::{LOWER_HOST_BYTE, TlsSlotCache, sanitize_parsed_url, sanitize_url};
use crate::{error::ConfigValidationError, error::HttpError, security::normalize_hostname, security::normalize_hostname_cow, security::normalize_ip};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use cordis_integrity::http::{decode_percent_strict_cow, decode_percent_strict_into};
use serde::{Deserialize, Serialize};
use std::{borrow::Borrow, borrow::Cow, collections::HashMap, fmt, hash::Hash, net::IpAddr, net::Ipv4Addr, net::Ipv6Addr, sync::Arc, sync::LazyLock, sync::Mutex};
use url::Url;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};
#[inline]
fn encode_basic_auth_bytes(raw: &[u8]) -> String {
  let mut out = String::with_capacity(6 + raw.len().div_ceil(3) * 4);
  (out.push_str("Basic "), BASE64_STANDARD.encode_string(raw, &mut out), out).2
}
pub(crate) fn encode_basic_auth(user: &str, pass: &str) -> String {
  let mut raw = Zeroizing::new(Vec::with_capacity(user.len() + 1 + pass.len()));
  raw.extend_from_slice(user.as_bytes());
  raw.push(b':');
  raw.extend_from_slice(pass.as_bytes());
  encode_basic_auth_bytes(&raw)
}
#[inline]
fn decode_proxy_auth(raw_u: &str, raw_p: Option<&str>) -> Result<Zeroizing<String>, HttpError> {
  let err = |w, e| HttpError::config_error(format!("invalid proxy {w} encoding: {e}"));
  if raw_u.len() + 1 + raw_p.map_or(0, str::len) <= 256 {
    let mut stack = Zeroizing::new([0u8; 256]);
    let u_len = decode_percent_strict_into(raw_u, &mut *stack).map_err(|e| err("username", e))?;
    stack[u_len] = b':';
    let p_len = raw_p.filter(|p| !p.is_empty()).map_or(Ok(0), |p| decode_percent_strict_into(p, &mut stack[u_len + 1..]).map_err(|e| err("password", e)))?;
    return Ok(Zeroizing::new(encode_basic_auth_bytes(&stack[..u_len + 1 + p_len])));
  }
  let user = Zeroizing::new(decode_percent_strict_cow(raw_u).map_err(|e| err("username", e))?.into_owned());
  let pass = Zeroizing::new(raw_p.map_or(Ok(Cow::Borrowed("")), |p| decode_percent_strict_cow(p).map_err(|e| err("password", e)))?.into_owned());
  Ok(Zeroizing::new(encode_basic_auth(&user, &pass)))
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProxyScheme {
  Http,
  Https,
  Socks4,
  Socks4a,
  Socks5,
  Socks5h,
}
impl ProxyScheme {
  pub const fn default_port(self) -> u16 {
    match self {
      Self::Http => 80,
      Self::Https => 443,
      Self::Socks4 | Self::Socks4a | Self::Socks5 | Self::Socks5h => 1080,
    }
  }
  pub const fn is_https(self) -> bool {
    matches!(self, Self::Https)
  }
  pub const fn is_socks(self) -> bool {
    matches!(self, Self::Socks4 | Self::Socks4a | Self::Socks5 | Self::Socks5h)
  }
  pub const fn is_remote_dns(self) -> bool {
    matches!(self, Self::Socks4a | Self::Socks5h)
  }
  pub const fn as_str(self) -> &'static str {
    match self {
      Self::Http => "http",
      Self::Https => "https",
      Self::Socks4 => "socks4",
      Self::Socks4a => "socks4a",
      Self::Socks5 => "socks5",
      Self::Socks5h => "socks5h",
    }
  }
  fn parse(s: &str) -> Option<Self> {
    match s.as_bytes() {
      b if b.eq_ignore_ascii_case(b"http") => Some(Self::Http),
      b if b.eq_ignore_ascii_case(b"https") => Some(Self::Https),
      b if b.eq_ignore_ascii_case(b"socks4") => Some(Self::Socks4),
      b if b.eq_ignore_ascii_case(b"socks4a") => Some(Self::Socks4a),
      b if b.eq_ignore_ascii_case(b"socks5") => Some(Self::Socks5),
      b if b.eq_ignore_ascii_case(b"socks5h") || b.eq_ignore_ascii_case(b"socks") => Some(Self::Socks5h),
      _ => None,
    }
  }
}
fn decode_socks_auth(raw_u: &str, raw_p: Option<&str>) -> Result<(Zeroizing<String>, Zeroizing<String>), HttpError> {
  let err = |w, e| HttpError::config_error(format!("invalid proxy {w} encoding: {e}"));
  let user = Zeroizing::new(decode_percent_strict_cow(raw_u).map_err(|e| err("username", e))?.into_owned());
  let pass = Zeroizing::new(raw_p.map_or(Ok(String::new()), |p| decode_percent_strict_cow(p).map(Cow::into_owned).map_err(|e| err("password", e)))?);
  Ok((user, pass))
}
#[derive(Clone, PartialEq, Eq)]
pub struct ResolvedProxy {
  pub scheme: ProxyScheme,
  pub host: String,
  pub port: u16,
  pub authorization: Option<Zeroizing<String>>,
  pub sanitized_url: String,
  socks_auth: Option<(Zeroizing<String>, Zeroizing<String>)>,
}
impl Zeroize for ResolvedProxy {
  fn zeroize(&mut self) {
    self.authorization = None;
    self.socks_auth = None;
  }
}
impl ZeroizeOnDrop for ResolvedProxy {}
impl ResolvedProxy {
  pub fn zeroize(&mut self) {
    <Self as Zeroize>::zeroize(self);
  }
  pub const fn is_https(&self) -> bool {
    self.scheme.is_https()
  }
  pub const fn is_socks(&self) -> bool {
    self.scheme.is_socks()
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub(crate) fn socks_auth_zeroizing(&self) -> Option<(Zeroizing<String>, Zeroizing<String>)> {
    self.socks_auth.clone()
  }
}
impl Drop for ResolvedProxy {
  fn drop(&mut self) {
    <Self as Zeroize>::zeroize(self);
  }
}
impl fmt::Debug for ResolvedProxy {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let has_auth = self.authorization.is_some() || self.socks_auth.is_some();
    f.debug_struct("ResolvedProxy")
      .field("scheme", &self.scheme)
      .field("host", &self.host)
      .field("port", &self.port)
      .field("authorization", &has_auth.then_some("[REDACTED]"))
      .field("sanitized_url", &self.sanitized_url)
      .finish()
  }
}
impl ResolvedProxy {
  pub fn from_url(raw: &str) -> Result<Self, HttpError> {
    let trimmed = crate::trim_ascii_fast(raw);
    Self::from_url_fast(trimmed).unwrap_or_else(|| Self::from_url_slow(raw, trimmed))
  }
  #[inline]
  fn from_url_fast(trimmed: &str) -> Option<Result<Self, HttpError>> {
    let (scheme, prefix_len) = if trimmed.starts_with("http://") {
      (ProxyScheme::Http, 7usize)
    } else if trimmed.starts_with("https://") {
      (ProxyScheme::Https, 8)
    } else if trimmed.starts_with("socks5h://") {
      (ProxyScheme::Socks5h, 10)
    } else if trimmed.starts_with("socks5://") {
      (ProxyScheme::Socks5, 9)
    } else if trimmed.starts_with("socks4a://") {
      (ProxyScheme::Socks4a, 10)
    } else if trimmed.starts_with("socks4://") {
      (ProxyScheme::Socks4, 9)
    } else if trimmed.starts_with("socks://") {
      (ProxyScheme::Socks5h, 8)
    } else {
      return None;
    };
    let default_port = scheme.default_port();
    let rest = trimmed[prefix_len..].strip_suffix('/').unwrap_or(&trimmed[prefix_len..]);
    let rb = rest.as_bytes();
    bail_if!(rb.is_empty() || memchr::memchr3(b'/', b'?', b'#', rb).is_some() || memchr::memchr(b'\\', rb).is_some(), None);
    let (userinfo, hostport) = memchr::memrchr(b'@', rb).map_or((None, rest), |at| (Some(&rest[..at]), &rest[at + 1..]));
    let (host, port) = match memchr::memchr(b':', hostport.as_bytes()) {
      Some(c) => {
        let pb = &hostport.as_bytes()[c + 1..];
        bail_if!(pb.first() == Some(&b'0'), None);
        (&hostport[..c], Some(parse_port_bytes(pb).filter(|&p| p != 0)?))
      }
      None => (hostport, None),
    };
    let hb = host.as_bytes();
    let last_label = memchr::memrchr(b'.', hb).map_or(hb, |dot| &hb[dot + 1..]);
    bail_if!(
      hb.is_empty()
        || hb[0] == b'.'
        || hb[hb.len() - 1] == b'.'
        || last_label.first().is_none_or(u8::is_ascii_digit)
        || !hb.iter().all(|&b| LOWER_HOST_BYTE[b as usize])
        || hb.windows(2).any(|w| w == b"..")
        || host.contains("xn--"),
      None
    );
    let (mut authorization, mut socks_auth) = (None, None);
    if let Some(ui) = userinfo.filter(|ui| !ui.is_empty()) {
      bail_if!(!ui.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b':' | b'%')), None);
      let (u, p) = memchr::memchr(b':', ui.as_bytes()).map_or((ui, None), |c| (&ui[..c], Some(&ui[c + 1..])));
      if scheme.is_socks() {
        match decode_socks_auth(u, p) {
          Ok(sa) => socks_auth = Some(sa),
          Err(e) => return Some(Err(e)),
        }
      } else {
        match decode_proxy_auth(u, p) {
          Ok(a) => authorization = Some(a),
          Err(e) => return Some(Err(e)),
        }
      }
    }
    let eff_port = port.unwrap_or(default_port);
    let mut sanitized_url = String::with_capacity(prefix_len + hostport.len() + 1);
    sanitized_url.push_str(&trimmed[..prefix_len]);
    sanitized_url.push_str(if eff_port == default_port && !scheme.is_socks() { host } else { hostport });
    if !scheme.is_socks() {
      sanitized_url.push('/');
    }
    Some(Ok(Self { scheme, host: host.to_owned(), port: eff_port, authorization, sanitized_url, socks_auth }))
  }
  #[cold]
  fn from_url_slow(raw: &str, trimmed: &str) -> Result<Self, HttpError> {
    let parsed = Url::parse(trimmed).map_err(|_| HttpError::config_error(format!("invalid proxy URL '{}'", sanitize_url(raw))))?;
    let scheme = ProxyScheme::parse(parsed.scheme())
      .ok_or_else(|| HttpError::config_error(format!("unsupported proxy scheme '{}' (expected http, https, socks, socks4, socks4a, socks5, or socks5h)", parsed.scheme())))?;
    let raw_host = parsed.host_str().filter(|h| !h.is_empty()).ok_or_else(|| HttpError::config_error("proxy URL missing host"))?;
    let has_creds = !parsed.username().is_empty() || parsed.password().is_some();
    let (authorization, socks_auth) = if !has_creds {
      (None, None)
    } else if scheme.is_socks() {
      (None, Some(decode_socks_auth(parsed.username(), parsed.password())?))
    } else {
      (Some(decode_proxy_auth(parsed.username(), parsed.password())?), None)
    };
    let (host, port, sanitized_url) = (normalize_hostname(raw_host), parsed.port().unwrap_or_else(|| scheme.default_port()), sanitize_parsed_url(&parsed));
    Ok(Self { scheme, host, port, authorization, sanitized_url, socks_auth })
  }
  pub fn auth_digest(&self) -> Option<[u8; 32]> {
    if let Some((u, p)) = &self.socks_auth {
      let mut raw = Zeroizing::new(Vec::with_capacity(u.len() + 1 + p.len()));
      raw.extend_from_slice(u.as_bytes());
      raw.push(0);
      raw.extend_from_slice(p.as_bytes());
      return Some(*cordis_integrity::blake3_hash(&raw).as_bytes());
    }
    self.authorization.as_deref().map(|a| *cordis_integrity::blake3_hash(a.as_bytes()).as_bytes())
  }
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
    match (self.0, normalize_ip(ip)) {
      (CidrNet::V4 { lo, hi, .. }, IpAddr::V4(v4)) => {
        let bits = u32::from(v4);
        bits >= lo && bits <= hi
      }
      (CidrNet::V6 { lo, hi, .. }, IpAddr::V6(v6)) => {
        let bits = u128::from(v6);
        bits >= lo && bits <= hi
      }
      _ => false,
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
        CidrNet::V6 { lo, hi, prefix }
      }
    })
  }
  pub fn parse(cidr: &str) -> Option<Self> {
    let t = cidr.trim();
    let (ip, pfx) = t.split_once('/').map_or((t, None), |(a, b)| (a, Some(b)));
    let ip: IpAddr = ip.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(ip).parse().ok()?;
    let net = match ip {
      IpAddr::V4(v4) => {
        let prefix = match pfx {
          Some(p) => p.parse::<u8>().ok().filter(|&n| n <= 32)?,
          None => 32,
        };
        let (lo, hi) = v4_cidr_bounds(v4, prefix);
        CidrNet::V4 { lo, hi, prefix }
      }
      IpAddr::V6(v6) => {
        let prefix = match pfx {
          Some(p) => p.parse::<u8>().ok().filter(|&n| n <= 128)?,
          None => 128,
        };
        let (lo, hi) = v6_cidr_bounds(v6, prefix);
        if prefix >= 96
          && let Some(v4) = Ipv6Addr::from(lo).to_ipv4_mapped()
        {
          Self::new(IpAddr::V4(v4), prefix - 96).0
        } else {
          CidrNet::V6 { lo, hi, prefix }
        }
      }
    };
    Some(Self(net))
  }
}
fn merge_cidr_ranges<T: Copy + Ord>(mut ranges: Vec<(T, T)>, sat_add_one: fn(T) -> T) -> Vec<(T, T)> {
  ranges.sort_unstable();
  ranges.into_iter().fold(Vec::new(), |mut m, (lo, hi)| {
    if let Some(last) = m.last_mut().filter(|l| lo <= sat_add_one(l.1)) {
      last.1 = last.1.max(hi)
    } else {
      m.push((lo, hi))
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
  Large(HashMap<K, PortMatcher>),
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
          let mut map: HashMap<K, PortMatcher> = list.drain(..).collect();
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
    (out.compile_cidrs(ranges), out).1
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
    self.matches_normalized_cidr_ip(if ip.is_ipv6() { normalize_ip(ip) } else { ip })
  }
  pub fn matches_normalized_cidr_ip(&self, ip: IpAddr) -> bool {
    match ip {
      IpAddr::V4(a) => search_cidr_ranges(self.any_v4, &self.v4_cidrs, u32::from(a)),
      IpAddr::V6(a) => search_cidr_ranges(self.any_v6, &self.v6_cidrs, u128::from(a)),
    }
  }
  pub fn matches_ip_addr(&self, ip: IpAddr) -> bool {
    self.wildcard || self.matches_ip(ip, None)
  }
  fn matches_ip(&self, ip: IpAddr, port: Option<u16>) -> bool {
    let ip = if ip.is_ipv6() { normalize_ip(ip) } else { ip };
    (!self.ips.is_empty() && self.ips.get(&ip).is_some_and(|pm| pm.matches(port))) || self.matches_normalized_cidr_ip(ip)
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
        self.ips.insert_port(ip, no_proxy.then_some(port).flatten());
      }
      ParsedHost::Domain(host, port) if no_proxy => {
        ensure!(port != Some(0), format!("invalid port in no_proxy entry '{entry}'"));
        let domain = host.strip_prefix("*.").unwrap_or(host.as_ref()).trim_start_matches('.').trim_end_matches('.');
        ensure!(!domain.is_empty() && !domain.contains('*'), format!("invalid host in no_proxy entry '{entry}'"));
        self.exact.insert(domain.to_owned(), port);
        self.suffixes.insert(domain.to_owned(), port);
      }
      ParsedHost::Domain(host, _) => match host.strip_prefix("*.").filter(|s| !s.is_empty() && !s.contains('*')) {
        Some(suf) => self.suffixes.insert(suf.to_owned(), None),
        None if !host.contains('*') => self.exact.insert(host.into_owned(), None),
        None => {}
      },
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
thread_local! { static NO_PROXY_TLS_CACHE: TlsSlotCache<Arc<HostPatternSet>, 4> = TlsSlotCache::new(); }
static NO_PROXY_GLOBAL_CACHE: LazyLock<Mutex<cordis_core::LruCache<String, Arc<HostPatternSet>>>> = LazyLock::new(|| Mutex::new(cordis_core::LruCache::with_capacity(64)));
#[inline]
fn with_no_proxy_cached<R>(rules: &str, f: impl FnOnce(&Arc<HostPatternSet>) -> R) -> Result<Option<R>, String> {
  let trimmed = crate::trim_ascii_fast(rules);
  bail_if!(trimmed.is_empty(), Ok(None));
  let build = || {
    if let Some(hit) = NO_PROXY_GLOBAL_CACHE.lock().ok().and_then(|mut g| g.get(trimmed).cloned()) {
      return Ok(hit);
    }
    let (mut set, mut cidrs) = (HostPatternSet::default(), Vec::new());
    trimmed.split(',').map(str::trim).filter(|s| !s.is_empty()).try_for_each(|e| set.insert_entry(e, true, &mut cidrs))?;
    set.compile_cidrs(cidrs);
    let arc = Arc::new(set);
    (NO_PROXY_GLOBAL_CACHE.lock().ok().map(|mut g| g.insert(trimmed.to_owned(), Arc::clone(&arc))), Ok(arc)).1
  };
  NO_PROXY_TLS_CACHE.with(|c| c.with_or_try_insert(trimmed, build, |a| Ok((!a.is_empty()).then(|| f(a)))))
}
pub(crate) struct CompiledProxy {
  http: Option<ResolvedProxy>,
  https: Option<ResolvedProxy>,
  no_proxy: Option<Arc<HostPatternSet>>,
}
impl CompiledProxy {
  pub(crate) fn compile(p: &ProxyConfig) -> Result<Arc<Self>, ConfigValidationError> {
    let parse_p =
      |path: &str, raw: &Option<String>| raw.as_deref().map(|s| ResolvedProxy::from_url(s).map_err(|e| ConfigValidationError { path: path.into(), message: e.message().into() })).transpose();
    let (http_p, https_p, all_p) = (parse_p("proxy.http_proxy", &p.http_proxy)?, parse_p("proxy.https_proxy", &p.https_proxy)?, parse_p("proxy.all_proxy", &p.all_proxy)?);
    let no_proxy = p.no_proxy.as_deref().map(|np| with_no_proxy_cached(np, Arc::clone).map_err(|message| ConfigValidationError { path: "proxy.no_proxy".into(), message })).transpose()?.flatten();
    Ok(Arc::new(Self { http: http_p.or_else(|| all_p.clone()), https: https_p.or(all_p), no_proxy }))
  }
  pub(crate) fn resolve_for(&self, url: &Url) -> Option<ResolvedProxy> {
    bail_if!(self.no_proxy.as_deref().is_some_and(|m| m.matches_url(url)), None);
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
impl Zeroize for ProxyConfig {
  fn zeroize(&mut self) {
    for slot in [&mut self.http_proxy, &mut self.https_proxy, &mut self.all_proxy] {
      if let Some(mut s) = slot.take() {
        s.zeroize();
      }
    }
  }
}
impl ZeroizeOnDrop for ProxyConfig {}
impl Drop for ProxyConfig {
  fn drop(&mut self) {
    self.zeroize();
  }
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
    $(pub fn $c(v: impl Into<String>) -> Self { let mut cfg = Self::default(); cfg.$cf = Some(v.into()); cfg })*
    $(pub fn $w(mut self, v: impl Into<String>) -> Self { self.$wf = Some(v.into()); self })*
  };
}
impl ProxyConfig {
  default_new!();
  proxy_builders!(ctor: [http => http_proxy, https => https_proxy, all => all_proxy]; with: [with_https_proxy => https_proxy, with_no_proxy => no_proxy]);
  pub fn from_env_with(lookup: impl Fn(&str) -> Option<String>) -> Self {
    let pick = |u: &str, l: &str| lookup(u).or_else(|| lookup(l)).map(|v| v.trim().to_owned()).filter(|v| !v.is_empty());
    Self { http_proxy: pick("HTTP_PROXY", "http_proxy"), https_proxy: pick("HTTPS_PROXY", "https_proxy"), all_proxy: pick("ALL_PROXY", "all_proxy"), no_proxy: pick("NO_PROXY", "no_proxy") }
  }
  pub fn from_env() -> Self {
    #[cfg(not(target_arch = "wasm32"))]
    return Self::from_env_with(|k| std::env::var(k).ok());
    #[cfg(target_arch = "wasm32")]
    Self::default()
  }
  pub fn resolve_for(&self, url: &Url) -> Result<Option<ResolvedProxy>, HttpError> {
    bail_if!(self.no_proxy.as_deref().map(|np| with_no_proxy_cached(np, |m| m.matches_url(url)).map_err(HttpError::config_error)).transpose()?.flatten() == Some(true), Ok(None));
    thread_local! { static TLS_PROXY: TlsSlotCache<ResolvedProxy, 4> = TlsSlotCache::new(); }
    match url.scheme() {
      "http" => self.http_proxy.as_deref().or(self.all_proxy.as_deref()),
      "https" => self.https_proxy.as_deref().or(self.all_proxy.as_deref()),
      _ => None,
    }
    .map(
      |raw| {
        if memchr::memchr(b'@', raw.as_bytes()).is_some() { ResolvedProxy::from_url(raw) } else { TLS_PROXY.with(|c| c.with_or_try_insert(raw, || ResolvedProxy::from_url(raw), |v| Ok(v.clone()))) }
      },
    )
    .transpose()
  }
}

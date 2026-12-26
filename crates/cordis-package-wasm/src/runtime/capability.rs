use crate::{error::WasmHostError, manifest::WasmPluginManifest};
use std::{
  borrow::Cow,
  collections::{HashMap, HashSet},
  sync::Arc,
};
use url::Url;
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CapabilitySource {
  #[default]
  Loader,
  Manifest,
}
pub fn format_capability_denial(plugin: Option<&str>, kind: &str, target: &str, field: &str) -> String {
  format_capability_denial_with_source(plugin, kind, target, field, CapabilitySource::Manifest)
}
pub(super) const MAX_HOST_IDENT_BYTES: usize = 256;
pub fn format_capability_denial_with_source(plugin: Option<&str>, kind: &str, target: &str, field: &str, source: CapabilitySource) -> String {
  let target = if target.len() > MAX_HOST_IDENT_BYTES { &target[..target.floor_char_boundary(MAX_HOST_IDENT_BYTES)] } else { target };
  let hint = match source {
    CapabilitySource::Manifest => format!("add to manifest `{field}`"),
    CapabilitySource::Loader => match field {
      "allowed_inject" | "allowed_events" | "allowed_outbound_hosts" | "allowed_env" | "allowed_kv_stores" | "allowed_variables" | "allowed_provides" => {
        format!("grant via `WasmPluginLoader::with_{field}`")
      }
      "fs_root" => "configure via `WasmPluginLoader::with_fs_root`".into(),
      "inject" => "add to `Inject` passed to `WasmPluginLoader::into_component`".into(),
      other => format!("configure `{other}` on `WasmPluginLoader`"),
    },
  };
  match plugin.filter(|s| !s.trim().is_empty()) {
    Some(name) => format!("capability denied for plugin \"{name}\": {kind} \"{target}\" is not permitted ({hint})"),
    None => format!("capability denied: {kind} \"{target}\" is not permitted ({hint})"),
  }
}
consts! { const SCHEME_HTTP: u8 = 0b01; const SCHEME_HTTPS: u8 = 0b10; const SCHEME_ANY: u8 = SCHEME_HTTP | SCHEME_HTTPS; }
def_enum! { #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)] pub(super) enum SchemeFilter { Any, Http, Https, } }
impl SchemeFilter {
  #[inline]
  pub(super) fn from_str(s: &str) -> Option<Self> {
    match s {
      "http" => Some(Self::Http),
      "https" => Some(Self::Https),
      _ => None,
    }
  }
  #[inline]
  const fn mask(self) -> u8 {
    match self {
      Self::Any => SCHEME_ANY,
      Self::Http => SCHEME_HTTP,
      Self::Https => SCHEME_HTTPS,
    }
  }
}
const DEFAULT_PORT_HTTP: u8 = 0b01;
const DEFAULT_PORT_HTTPS: u8 = 0b10;
def_struct! {
  #[derive(Debug, Default, Clone)] pub(super) struct SchemePortRules {
    any_port_mask: u8, default_port_mask: u8, inline_mask: u8, inline_port: u16, #[allow(clippy::box_collection)] extra_ports: Option<Box<Vec<(u16, u8)>>>,
  }
}
impl SchemePortRules {
  #[inline]
  fn is_empty(&self) -> bool {
    self.any_port_mask == 0 && self.default_port_mask == 0 && self.inline_mask == 0 && self.extra_ports.as_ref().is_none_or(|v| v.is_empty())
  }
  #[inline]
  fn insert_port_bits(&mut self, port: u16, mut bits: u8) -> bool {
    let mut changed = false;
    if port == 80 && (bits & SCHEME_HTTP) != 0 {
      when!((self.default_port_mask & DEFAULT_PORT_HTTP) == 0 => { self.default_port_mask |= DEFAULT_PORT_HTTP; changed = true; });
      bits &= !SCHEME_HTTP;
    }
    if port == 443 && (bits & SCHEME_HTTPS) != 0 {
      when!((self.default_port_mask & DEFAULT_PORT_HTTPS) == 0 => { self.default_port_mask |= DEFAULT_PORT_HTTPS; changed = true; });
      bits &= !SCHEME_HTTPS;
    }
    bail_if!(bits == 0, changed);
    when!(self.inline_mask == 0 => { self.inline_port = port; self.inline_mask = bits; return true; });
    if self.inline_port == port {
      let prev = self.inline_mask;
      self.inline_mask |= bits;
      return changed || self.inline_mask != prev;
    }
    let extra = self.extra_ports.get_or_insert_with(|| Box::new(Vec::new()));
    if let Some((_, m)) = extra.iter_mut().find(|(rp, _)| *rp == port) {
      let prev = *m;
      *m |= bits;
      changed || *m != prev
    } else {
      extra.push((port, bits));
      true
    }
  }
  #[inline]
  fn insert(&mut self, scheme: SchemeFilter, port: Option<u16>) -> bool {
    let bits = scheme.mask();
    match port {
      None => {
        let prev = self.any_port_mask;
        self.any_port_mask |= bits;
        self.any_port_mask != prev
      }
      Some(p) => self.insert_port_bits(p, bits),
    }
  }
  #[inline]
  fn port_mask(&self, port: u16) -> u8 {
    let mut m = 0u8;
    when!(port == 80 && (self.default_port_mask & DEFAULT_PORT_HTTP) != 0 => m |= SCHEME_HTTP);
    when!(port == 443 && (self.default_port_mask & DEFAULT_PORT_HTTPS) != 0 => m |= SCHEME_HTTPS);
    when!(self.inline_mask != 0 && self.inline_port == port => m |= self.inline_mask);
    if let Some(extra) = &self.extra_ports {
      for &(rp, em) in extra.as_slice() {
        when!(rp == port => { m |= em; break; });
      }
    }
    m
  }
  #[inline]
  fn matches(&self, scheme_bit: u8, port: Option<u16>) -> bool {
    bail_if!((self.any_port_mask & scheme_bit) != 0, true);
    let_or!(Some(p) = port => return false);
    bail_if!((p == 443 && (self.default_port_mask & scheme_bit & DEFAULT_PORT_HTTPS) != 0) || (p == 80 && (self.default_port_mask & scheme_bit & DEFAULT_PORT_HTTP) != 0), true);
    bail_if!(self.inline_mask != 0 && self.inline_port == p && (self.inline_mask & scheme_bit) != 0, true);
    if let Some(extra) = &self.extra_ports {
      for &(rp, m) in extra.as_slice() {
        bail_if!(rp == p && (m & scheme_bit) != 0, true);
      }
    }
    false
  }
  fn for_each_port(&self, mut f: impl FnMut(u16, u8)) {
    when!((self.default_port_mask & DEFAULT_PORT_HTTP) != 0 => f(80, SCHEME_HTTP));
    when!((self.default_port_mask & DEFAULT_PORT_HTTPS) != 0 => f(443, SCHEME_HTTPS));
    when!(self.inline_mask != 0 => f(self.inline_port, self.inline_mask));
    if let Some(extra) = &self.extra_ports {
      for &(p, m) in extra.as_slice() {
        f(p, m);
      }
    }
  }
  fn merge_from(&mut self, other: &Self) -> usize {
    let mut added = 0;
    let new_any = other.any_port_mask & !self.any_port_mask;
    when!(new_any != 0 => { self.any_port_mask |= new_any; added += 1; });
    other.for_each_port(|p, bits| {
      when!(self.insert_port_bits(p, bits) => added += 1);
    });
    added
  }
  fn intersect(a: &Self, b: &Self) -> Self {
    let any_port_mask = a.any_port_mask & b.any_port_mask;
    let mut out = Self { any_port_mask, ..Self::default() };
    let mut add = |p, am, bm| {
      let extra = (a.any_port_mask | am) & (b.any_port_mask | bm) & !any_port_mask;
      if extra != 0 {
        let _ = out.insert_port_bits(p, extra);
      }
    };
    a.for_each_port(|p, am| add(p, am, b.port_mask(p)));
    b.for_each_port(|p, bm| add(p, a.port_mask(p), bm));
    out
  }
}
const SMALL_HOST_TABLE_CAP: usize = 16;
#[derive(Debug, Default, Clone)]
pub(super) struct SmallHostArena {
  buf: String,
  entries: Vec<(u32, u32, SchemePortRules)>,
}
impl SmallHostArena {
  #[inline]
  fn with_capacity(cap: usize) -> Self {
    Self { buf: String::with_capacity(cap.saturating_mul(24)), entries: Vec::with_capacity(cap) }
  }
  #[inline]
  fn slice(&self, start: u32, end: u32) -> &str {
    &self.buf[start as usize..end as usize]
  }
}
#[derive(Debug, Clone)]
pub(super) enum HostRuleTable {
  Small(SmallHostArena),
  Large(HashMap<String, SchemePortRules>),
}
impl_default!(HostRuleTable => Self::Small(SmallHostArena::default()));
impl HostRuleTable {
  #[inline]
  fn with_small_capacity(cap: usize) -> Self {
    if cap == 0 { Self::default() } else { Self::Small(SmallHostArena::with_capacity(cap.min(SMALL_HOST_TABLE_CAP))) }
  }
  #[inline]
  fn is_empty(&self) -> bool {
    match self {
      Self::Small(a) => a.entries.is_empty(),
      Self::Large(m) => m.is_empty(),
    }
  }
  #[inline]
  fn len(&self) -> usize {
    match self {
      Self::Small(a) => a.entries.len(),
      Self::Large(m) => m.len(),
    }
  }
  #[inline]
  fn get(&self, key: &str) -> Option<&SchemePortRules> {
    match self {
      Self::Small(a) => {
        let (key_len, buf, key_bytes) = (key.len(), a.buf.as_bytes(), key.as_bytes());
        for &(s, e, ref r) in &a.entries {
          let (s, e) = (s as usize, e as usize);
          bail_if!(e - s == key_len && &buf[s..e] == key_bytes, Some(r));
        }
        None
      }
      Self::Large(m) => m.get(key),
    }
  }
  fn get_or_insert_str_mut(&mut self, key: &str, lowercase: bool) -> &mut SchemePortRules {
    let key_len = key.len();
    let eq = |existing: &str| existing.len() == key_len && if lowercase { existing.eq_ignore_ascii_case(key) } else { existing == key };
    if let Self::Small(a) = self {
      if let Some(idx) = a.entries.iter().position(|&(s, e, _)| eq(a.slice(s, e))) {
        return match self {
          Self::Small(a) => &mut a.entries[idx].2,
          Self::Large(m) => m.entry(if lowercase { key.to_ascii_lowercase() } else { key.to_owned() }).or_default(),
        };
      }
      if a.entries.len() >= SMALL_HOST_TABLE_CAP || a.buf.len().saturating_add(key_len) > u32::MAX as usize {
        let arena = std::mem::take(a);
        let mut map = HashMap::with_capacity(arena.entries.len() + 1);
        for (s, e, r) in arena.entries {
          map.insert(arena.buf[s as usize..e as usize].to_owned(), r);
        }
        *self = Self::Large(map);
      }
    }
    match self {
      Self::Small(a) => {
        let start = a.buf.len() as u32;
        if lowercase {
          a.buf.extend(key.bytes().map(|b| b.to_ascii_lowercase() as char))
        } else {
          a.buf.push_str(key)
        };
        let idx = a.entries.len();
        a.entries.push((start, a.buf.len() as u32, SchemePortRules::default()));
        &mut a.entries[idx].2
      }
      Self::Large(m) => m.entry(if lowercase { key.to_ascii_lowercase() } else { key.to_owned() }).or_default(),
    }
  }
  fn for_each(&self, mut f: impl FnMut(&str, &SchemePortRules)) {
    match self {
      Self::Small(a) => {
        for &(s, e, ref r) in &a.entries {
          f(a.slice(s, e), r);
        }
      }
      Self::Large(m) => {
        for (k, r) in m {
          f(k, r);
        }
      }
    }
  }
  fn merge_into(self, dst: &mut Self, count: &mut usize) {
    match self {
      Self::Small(a) => {
        for (s, e, rules) in a.entries {
          *count += dst.get_or_insert_str_mut(&a.buf[s as usize..e as usize], false).merge_from(&rules);
        }
      }
      Self::Large(m) => {
        for (host, rules) in m {
          *count += dst.get_or_insert_str_mut(&host, false).merge_from(&rules);
        }
      }
    }
  }
}
pub(super) fn dot_suffixes(host: &str) -> impl Iterator<Item = &str> {
  host.match_indices('.').map(|(i, _)| &host[i + 1..]).filter(|s| !s.is_empty())
}
def_struct! { #[derive(Debug, Default, Clone)] pub struct OutboundHostMatcher { pub(super) exact: HostRuleTable, pub(super) wildcards: HostRuleTable, pub(super) rule_count: usize, } }
methods! { pub(super) fn bad_host_pattern(raw: &str, detail: &str) -> WasmHostError => WasmHostError::InvalidManifest(format!("invalid allowed_outbound_hosts pattern {raw:?}: {detail}")); }
enum FastPatternOutcome<'a> {
  Parsed { scheme: SchemeFilter, domain: &'a str, has_upper: bool, is_wildcard: bool, port: Option<u16> },
  Whitespace,
  Userinfo,
  Fallback,
}
#[inline]
fn try_fast_parse_pattern(trimmed: &str) -> FastPatternOutcome<'_> {
  let bytes = trimmed.as_bytes();
  let (scheme, rest, default_port) = if bytes.starts_with(b"https://") {
    (SchemeFilter::Https, &trimmed[8..], Some(443u16))
  } else if bytes.starts_with(b"http://") {
    (SchemeFilter::Http, &trimmed[7..], Some(80u16))
  } else {
    (SchemeFilter::Any, trimmed, None)
  };
  let rest = rest.strip_suffix('/').unwrap_or(rest);
  let rbytes = rest.as_bytes();
  bail_if!(rbytes.is_empty(), FastPatternOutcome::Fallback);
  let (is_wildcard, start_idx) = if rbytes.starts_with(b"*.") { (true, 2usize) } else { (false, 0usize) };
  let (mut has_upper, mut last_label_has_alpha, mut label_len, mut domain_end, mut port, mut i) = (false, false, 0usize, rbytes.len(), default_port, start_idx);
  while i < rbytes.len() {
    let b = rbytes[i];
    if b.is_ascii_alphabetic() {
      has_upper |= b.is_ascii_uppercase();
      bail_if!(label_len == 0 && rbytes.len() - i >= 4 && rbytes[i..i + 4].eq_ignore_ascii_case(b"xn--"), FastPatternOutcome::Fallback);
      label_len += 1;
      last_label_has_alpha = true;
    } else if b == b'.' {
      bail_if!(label_len == 0, FastPatternOutcome::Fallback);
      when!(i + 1 == rbytes.len() => { domain_end = i; break; });
      label_len = 0;
      last_label_has_alpha = false;
    } else if b.is_ascii_digit() || b == b'-' {
      label_len += 1;
    } else if b == b':' {
      bail_if!(rbytes.get(i + 1..i + 3) == Some(b"//"), FastPatternOutcome::Fallback);
      domain_end = i;
      let port_bytes = &rbytes[i + 1..];
      bail_if!(port_bytes.is_empty(), FastPatternOutcome::Fallback);
      let mut p_val = 0u32;
      for &pb in port_bytes {
        if !pb.is_ascii_digit() {
          bail_if!(pb.is_ascii_whitespace(), FastPatternOutcome::Whitespace);
          bail_if!(pb == b'@', FastPatternOutcome::Userinfo);
          return FastPatternOutcome::Fallback;
        }
        p_val = p_val * 10 + u32::from(pb - b'0');
        bail_if!(p_val > u32::from(u16::MAX), FastPatternOutcome::Fallback);
      }
      port = Some(p_val as u16);
      break;
    } else if b.is_ascii_whitespace() {
      return FastPatternOutcome::Whitespace;
    } else if b == b'@' {
      return FastPatternOutcome::Userinfo;
    } else {
      return FastPatternOutcome::Fallback;
    }
    i += 1;
  }
  while domain_end > start_idx && rbytes[domain_end - 1] == b'.' {
    domain_end -= 1;
  }
  bail_if!(domain_end <= start_idx || label_len == 0 || !last_label_has_alpha, FastPatternOutcome::Fallback);
  FastPatternOutcome::Parsed { scheme, domain: &rest[start_idx..domain_end], has_upper, is_wildcard, port }
}
impl OutboundHostMatcher {
  methods! { pub fn empty() -> Self => Self::default(); }
  pub fn compile<'a, I: IntoIterator<Item = &'a str>>(patterns: I) -> Result<Self, WasmHostError> {
    let iter = patterns.into_iter();
    let hint = iter.size_hint().0;
    let mut matcher = Self { exact: HostRuleTable::with_small_capacity(hint), wildcards: HostRuleTable::with_small_capacity(hint / 2 + 1), rule_count: 0 };
    for raw in iter {
      matcher.insert_pattern(raw)?;
    }
    Ok(matcher)
  }
  pub(super) fn insert_pattern(&mut self, raw: &str) -> Result<(), WasmHostError> {
    let trimmed = raw.trim();
    bail_if!(trimmed.is_empty(), Err(bad_host_pattern(raw, "must be non-empty without whitespace")));
    match try_fast_parse_pattern(trimmed) {
      FastPatternOutcome::Parsed { scheme, domain, has_upper, is_wildcard, port } => {
        let table = if is_wildcard { &mut self.wildcards } else { &mut self.exact };
        self.rule_count += usize::from(table.get_or_insert_str_mut(domain, has_upper).insert(scheme, port));
        return Ok(());
      }
      FastPatternOutcome::Whitespace => return Err(bad_host_pattern(raw, "must be non-empty without whitespace")),
      FastPatternOutcome::Userinfo => return Err(bad_host_pattern(raw, "userinfo is not allowed")),
      FastPatternOutcome::Fallback => {}
    }
    bail_if!(trimmed.bytes().any(|b| b.is_ascii_whitespace()), Err(bad_host_pattern(raw, "must be non-empty without whitespace")));
    bail_if!(trimmed.contains('@'), Err(bad_host_pattern(raw, "userinfo is not allowed")));
    let has_scheme = trimmed.contains("://");
    let (parsed, port) = if has_scheme {
      let url = Url::parse(trimmed).map_err(|e| bad_host_pattern(raw, &format!("invalid URL: {e}")))?;
      let port = url.port_or_known_default();
      (url, port)
    } else {
      let url = Url::parse(&format!("http://{trimmed}")).map_err(|e| bad_host_pattern(raw, &format!("invalid host/port: {e}")))?;
      let port = url.port().or_else(|| if trimmed.contains(":80") { Url::parse(&format!("https://{trimmed}")).ok().and_then(|u| u.port()).filter(|&p| p == 80) } else { None });
      (url, port)
    };
    let scheme = if has_scheme {
      let s = parsed.scheme();
      SchemeFilter::from_str(s).ok_or_else(|| bad_host_pattern(raw, &format!("unsupported scheme {s:?}")))?
    } else {
      SchemeFilter::Any
    };
    bail_if!(
      (!parsed.path().is_empty() && parsed.path() != "/") || parsed.query().is_some() || parsed.fragment().is_some(),
      Err(bad_host_pattern(raw, "must contain only scheme, host, and optional port"))
    );
    bail_if!(trimmed.strip_suffix('/').unwrap_or(trimmed).ends_with(':'), Err(bad_host_pattern(raw, "invalid empty port")));
    let host_lower = parsed.host_str().ok_or_else(|| bad_host_pattern(raw, "host cannot be empty"))?.trim_end_matches('.').to_ascii_lowercase();
    bail_if!(host_lower.is_empty(), Err(bad_host_pattern(raw, "host cannot be empty")));
    if let Some(suffix) = host_lower.strip_prefix("*.") {
      bail_if!(suffix.is_empty() || suffix.contains('*'), Err(WasmHostError::InvalidManifest(format!("invalid allowed_outbound_hosts wildcard pattern {raw:?}"))));
      bail_if!(suffix.split('.').any(str::is_empty), Err(WasmHostError::InvalidManifest(format!("invalid allowed_outbound_hosts wildcard pattern {raw:?}: empty DNS label"))));
      self.rule_count += usize::from(self.wildcards.get_or_insert_str_mut(suffix, false).insert(scheme, port));
    } else {
      bail_if!(host_lower.contains('*'), Err(bad_host_pattern(raw, "wildcard only allowed as leading '*.'")));
      self.rule_count += usize::from(self.exact.get_or_insert_str_mut(&host_lower, false).insert(scheme, port));
    }
    Ok(())
  }
  methods! { pub fn is_empty(&self) -> bool => self.rule_count == 0; }
  pub(super) fn insert_intersected(dst_map: &mut HostRuleTable, count: &mut usize, key: &str, a: &SchemePortRules, b: &SchemePortRules) {
    let matched = SchemePortRules::intersect(a, b);
    when!(!matched.is_empty() => *count += dst_map.get_or_insert_str_mut(key, false).merge_from(&matched));
  }
  pub(super) fn intersect_against_wildcards(src: &HostRuleTable, wild: &HostRuleTable, dst: &mut HostRuleTable, count: &mut usize, include_self: bool) {
    bail_if!(src.is_empty() || wild.is_empty());
    src.for_each(|host, rules| {
      when!(let Some(w_rules) = include_self.then(|| wild.get(host)).flatten() => Self::insert_intersected(dst, count, host, rules, w_rules));
      for suffix in dot_suffixes(host) {
        when!(let Some(w_rules) = wild.get(suffix) => Self::insert_intersected(dst, count, host, rules, w_rules));
      }
    });
  }
  pub fn clamp_to(&self, ceiling: &Self) -> Self {
    bail_if!(self.is_empty() || ceiling.is_empty(), Self::empty());
    let mut out = Self::empty();
    let (small, large) = if self.exact.len() <= ceiling.exact.len() { (&self.exact, &ceiling.exact) } else { (&ceiling.exact, &self.exact) };
    small.for_each(|host, s_rules| {
      when!(let Some(l_rules) = large.get(host) => Self::insert_intersected(&mut out.exact, &mut out.rule_count, host, s_rules, l_rules));
    });
    Self::intersect_against_wildcards(&self.exact, &ceiling.wildcards, &mut out.exact, &mut out.rule_count, false);
    Self::intersect_against_wildcards(&ceiling.exact, &self.wildcards, &mut out.exact, &mut out.rule_count, false);
    Self::intersect_against_wildcards(&self.wildcards, &ceiling.wildcards, &mut out.wildcards, &mut out.rule_count, true);
    Self::intersect_against_wildcards(&ceiling.wildcards, &self.wildcards, &mut out.wildcards, &mut out.rule_count, false);
    out
  }
  pub(super) fn merge(&mut self, other: Self) {
    bail_if!(other.rule_count == 0);
    other.exact.merge_into(&mut self.exact, &mut self.rule_count);
    other.wildcards.merge_into(&mut self.wildcards, &mut self.rule_count);
  }
  #[inline]
  fn matches_with_bit(&self, scheme_bit: u8, host: &str, port: Option<u16>) -> bool {
    bail_if!(self.exact.get(host).is_some_and(|r| r.matches(scheme_bit, port)), true);
    match &self.wildcards {
      HostRuleTable::Small(a) => {
        let host_bytes = host.as_bytes();
        let (host_len, buf) = (host_bytes.len(), a.buf.as_bytes());
        for &(s, e, ref r) in &a.entries {
          let (s, e) = (s as usize, e as usize);
          let slen = e - s;
          bail_if!(host_len > slen && host_bytes[host_len - slen - 1] == b'.' && host_bytes[host_len - slen..] == buf[s..e] && r.matches(scheme_bit, port), true);
        }
        false
      }
      HostRuleTable::Large(m) => !m.is_empty() && dot_suffixes(host).any(|suffix| m.get(suffix).is_some_and(|r| r.matches(scheme_bit, port))),
    }
  }
  #[inline]
  pub fn is_allowed(&self, url: &Url) -> bool {
    bail_if!(self.rule_count == 0, false);
    let scheme_bit = match url.scheme() {
      "https" => SCHEME_HTTPS,
      "http" => SCHEME_HTTP,
      _ => return false,
    };
    let port = url.port_or_known_default();
    match url.host() {
      Some(url::Host::Domain(domain)) => {
        let trimmed = domain.trim_end_matches('.');
        !trimmed.is_empty() && self.matches_with_bit(scheme_bit, trimmed, port)
      }
      Some(_) => {
        let_or!(Some(trimmed) = url.host_str().map(|h| h.trim_end_matches('.')).filter(|h| !h.is_empty()) => return false);
        let host_cow: Cow<'_, str> = if trimmed.bytes().any(|b| b.is_ascii_uppercase()) { Cow::Owned(trimmed.to_ascii_lowercase()) } else { Cow::Borrowed(trimmed) };
        self.matches_with_bit(scheme_bit, host_cow.as_ref(), port)
      }
      None => false,
    }
  }
}
const SMALL_CAP_SET_MAX: usize = 12;
#[derive(Debug, Clone, Default)]
pub(super) struct CapStringSet {
  set: Arc<HashSet<String>>,
  small: Option<Arc<[Box<str>]>>,
}
impl CapStringSet {
  fn build_small(set: &HashSet<String>) -> Option<Arc<[Box<str>]>> {
    bail_if!(set.is_empty() || set.len() > SMALL_CAP_SET_MAX, None);
    let items: Vec<Box<str>> = set.iter().map(|s| s.as_str().into()).collect();
    Some(Arc::from(items))
  }
  methods! { pub(super) fn from_hash_set(set: HashSet<String>) -> Self => { let small = Self::build_small(&set); Self { set: Arc::new(set), small } }; }
  methods! { pub(super) fn from_arc(set: Arc<HashSet<String>>) -> Self => { let small = Self::build_small(&set); Self { set, small } }; }
  methods! {
    #[inline] pub(super) fn as_hash_set(&self) -> &HashSet<String> => &self.set;
    #[inline] pub(super) fn is_empty(&self) -> bool => self.set.is_empty();
  }
  #[inline]
  pub(super) fn contains(&self, target: &str) -> bool {
    bail_if!(self.set.is_empty(), false);
    if let Some(small) = &self.small {
      let tlen = target.len();
      return small.iter().any(|s| s.len() == tlen && s.as_ref() == target);
    }
    self.set.contains(target)
  }
  fn extend<I: IntoIterator<Item = String>>(&mut self, items: I) {
    let set = Arc::make_mut(&mut self.set);
    set.extend(items);
    self.small = Self::build_small(set);
  }
  fn union(a: &Self, b: &Self) -> Self {
    bail_if!(a.is_empty(), b.clone());
    bail_if!(b.is_empty() || Arc::ptr_eq(&a.set, &b.set), a.clone());
    let mut out = (*a.set).clone();
    out.extend(b.set.iter().cloned());
    Self::from_hash_set(out)
  }
  fn intersect(a: &Self, b: &Self) -> Self {
    bail_if!(a.is_empty() || b.is_empty(), Self::default());
    bail_if!(Arc::ptr_eq(&a.set, &b.set), a.clone());
    let (small, large) = if a.set.len() <= b.set.len() { (&a.set, &b.set) } else { (&b.set, &a.set) };
    Self::from_hash_set(small.iter().filter(|k| large.contains(*k)).cloned().collect())
  }
}
def_struct! {
  #[derive(Debug, Clone, Default)] pub struct WasmCapabilitySet {
    pub(super) allowed_inject: CapStringSet, pub(super) allowed_events: CapStringSet, pub(super) allowed_outbound_hosts: Arc<OutboundHostMatcher>, pub(super) allowed_env: CapStringSet,
    pub(super) allowed_kv_stores: CapStringSet, pub(super) allowed_variables: CapStringSet, pub(super) allowed_provides: CapStringSet,
  }
}
macro_rules! cap_set_accessors {
  ($($with_fn:ident, $get_fn:ident => $field:ident);+ $(;)?) => {
    $(
      pub fn $with_fn<I: IntoIterator<Item = S>, S: Into<String>>(mut self, i: I) -> Self {
        self.$field.extend(i.into_iter().map(Into::into));
        self
      }
      pub fn $get_fn(&self) -> &HashSet<String> {
        self.$field.as_hash_set()
      }
    )+
  };
}
impl WasmCapabilitySet {
  methods! { pub fn deny_all() -> Self => Self::default(); }
  pub fn from_manifest(m: &WasmPluginManifest) -> Result<Self, WasmHostError> {
    Ok(Self {
      allowed_inject: CapStringSet::from_hash_set(m.inject.clone()),
      allowed_events: CapStringSet::from_hash_set(m.allowed_events.clone()),
      allowed_outbound_hosts: Arc::new(OutboundHostMatcher::compile(m.allowed_outbound_hosts.iter().map(String::as_str))?),
      allowed_env: CapStringSet::from_hash_set(m.allowed_env.clone()),
      allowed_kv_stores: CapStringSet::from_hash_set(m.allowed_kv_stores.clone()),
      allowed_variables: CapStringSet::from_hash_set(m.allowed_variables.clone()),
      allowed_provides: CapStringSet::from_hash_set(m.allowed_provides.clone()),
    })
  }
  cap_set_accessors! {
    with_allowed_inject, allowed_inject => allowed_inject;
    with_allowed_events, allowed_events => allowed_events;
    with_allowed_env, allowed_env => allowed_env;
    with_allowed_kv_stores, allowed_kv_stores => allowed_kv_stores;
    with_allowed_variables, allowed_variables => allowed_variables;
    with_allowed_provides, allowed_provides => allowed_provides;
  }
  pub fn with_allowed_outbound_hosts<I: IntoIterator<Item = S>, S: AsRef<str>>(mut self, hosts: I) -> Result<Self, WasmHostError> {
    let pats: Vec<S> = hosts.into_iter().collect();
    let compiled = OutboundHostMatcher::compile(pats.iter().map(AsRef::as_ref))?;
    if self.allowed_outbound_hosts.is_empty() {
      self.allowed_outbound_hosts = Arc::new(compiled)
    } else {
      Arc::make_mut(&mut self.allowed_outbound_hosts).merge(compiled)
    };
    Ok(self)
  }
  methods! { pub fn allowed_outbound_hosts(&self) -> &OutboundHostMatcher => &self.allowed_outbound_hosts; }
  pub fn is_empty(&self) -> bool {
    self.allowed_inject.is_empty()
      && self.allowed_events.is_empty()
      && self.allowed_outbound_hosts.is_empty()
      && self.allowed_env.is_empty()
      && self.allowed_kv_stores.is_empty()
      && self.allowed_variables.is_empty()
      && self.allowed_provides.is_empty()
  }
  pub fn merge(&self, other: &Self) -> Self {
    let allowed_outbound_hosts = if self.allowed_outbound_hosts.is_empty() {
      Arc::clone(&other.allowed_outbound_hosts)
    } else if other.allowed_outbound_hosts.is_empty() || Arc::ptr_eq(&self.allowed_outbound_hosts, &other.allowed_outbound_hosts) {
      Arc::clone(&self.allowed_outbound_hosts)
    } else {
      let mut merged = (*self.allowed_outbound_hosts).clone();
      merged.merge((*other.allowed_outbound_hosts).clone());
      Arc::new(merged)
    };
    Self {
      allowed_inject: CapStringSet::union(&self.allowed_inject, &other.allowed_inject),
      allowed_events: CapStringSet::union(&self.allowed_events, &other.allowed_events),
      allowed_outbound_hosts,
      allowed_env: CapStringSet::union(&self.allowed_env, &other.allowed_env),
      allowed_kv_stores: CapStringSet::union(&self.allowed_kv_stores, &other.allowed_kv_stores),
      allowed_variables: CapStringSet::union(&self.allowed_variables, &other.allowed_variables),
      allowed_provides: CapStringSet::union(&self.allowed_provides, &other.allowed_provides),
    }
  }
  pub fn clamp_to(&self, ceiling: &Self) -> Self {
    Self {
      allowed_inject: CapStringSet::intersect(&self.allowed_inject, &ceiling.allowed_inject),
      allowed_events: CapStringSet::intersect(&self.allowed_events, &ceiling.allowed_events),
      allowed_outbound_hosts: Arc::new(self.allowed_outbound_hosts.clamp_to(&ceiling.allowed_outbound_hosts)),
      allowed_env: CapStringSet::intersect(&self.allowed_env, &ceiling.allowed_env),
      allowed_kv_stores: CapStringSet::intersect(&self.allowed_kv_stores, &ceiling.allowed_kv_stores),
      allowed_variables: CapStringSet::intersect(&self.allowed_variables, &ceiling.allowed_variables),
      allowed_provides: CapStringSet::intersect(&self.allowed_provides, &ceiling.allowed_provides),
    }
  }
  methods! {
    pub fn clamp_to_policy(&self, policy: &WasmCapabilityCeilingPolicy, trust_verified: bool) -> Self => self.clamp_to_policy_for_plugin(policy, "", trust_verified);
    pub fn clamp_to_policy_for_plugin(&self, policy: &WasmCapabilityCeilingPolicy, plugin_name: &str, trust_verified: bool) -> Self => if matches!(policy, WasmCapabilityCeilingPolicy::TrustGatedPassthrough { .. }) && trust_verified { self.clone() } else { self.clamp_to(policy.ceiling_for_plugin(plugin_name)) };
  }
}
#[derive(Debug, Clone)]
pub enum WasmCapabilityCeilingPolicy {
  Allowlist(WasmCapabilitySet),
  PerPlugin { ceilings: Arc<HashMap<String, WasmCapabilitySet>>, default: WasmCapabilitySet },
  TrustGatedPassthrough { fallback: WasmCapabilitySet },
}
impl_default!(WasmCapabilityCeilingPolicy => Self::deny_all());
impl WasmCapabilityCeilingPolicy {
  methods! { pub fn deny_all() -> Self => Self::Allowlist(WasmCapabilitySet::deny_all()); }
  methods! { pub fn allowlist(capabilities: WasmCapabilitySet) -> Self => Self::Allowlist(capabilities); }
  pub fn per_plugin(ceilings: impl Into<Arc<HashMap<String, WasmCapabilitySet>>>) -> Self {
    Self::PerPlugin { ceilings: ceilings.into(), default: WasmCapabilitySet::deny_all() }
  }
  pub fn per_plugin_with_default(ceilings: impl Into<Arc<HashMap<String, WasmCapabilitySet>>>, default: WasmCapabilitySet) -> Self {
    Self::PerPlugin { ceilings: ceilings.into(), default }
  }
  methods! { pub fn trust_gated_passthrough() -> Self => Self::TrustGatedPassthrough { fallback: WasmCapabilitySet::deny_all() }; }
  methods! { pub fn trust_gated_passthrough_with_fallback(fallback: WasmCapabilitySet) -> Self => Self::TrustGatedPassthrough { fallback }; }
  pub fn as_allowlist(&self) -> &WasmCapabilitySet {
    match self {
      Self::Allowlist(caps) | Self::PerPlugin { default: caps, .. } | Self::TrustGatedPassthrough { fallback: caps } => caps,
    }
  }
  pub(super) fn as_allowlist_mut(&mut self) -> &mut WasmCapabilitySet {
    match self {
      Self::Allowlist(caps) | Self::PerPlugin { default: caps, .. } | Self::TrustGatedPassthrough { fallback: caps } => caps,
    }
  }
  pub fn ceiling_for_plugin(&self, plugin_name: &str) -> &WasmCapabilitySet {
    match self {
      Self::Allowlist(caps) => caps,
      Self::PerPlugin { ceilings, default } => {
        let key = plugin_name.trim();
        if key.is_empty() { default } else { ceilings.get(key).unwrap_or(default) }
      }
      Self::TrustGatedPassthrough { fallback } => fallback,
    }
  }
  methods! { pub fn is_per_plugin(&self) -> bool => matches!(self, Self::PerPlugin { .. }); }
  pub fn per_plugin_ceilings(&self) -> Option<&HashMap<String, WasmCapabilitySet>> {
    match self {
      Self::PerPlugin { ceilings, .. } => Some(ceilings.as_ref()),
      _ => None,
    }
  }
}

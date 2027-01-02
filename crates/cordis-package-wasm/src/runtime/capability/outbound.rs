use crate::error::WasmHostError;
use cordis_integrity::fxhash::FxHashMap;
use url::Url;

pub(in crate::runtime) type CanonicalHostRule = (String, u8, Vec<(u16, u8)>);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum SchemeFilter {
  Any,
  Http,
  Https,
}

#[derive(Debug, Clone)]
enum HostRuleTable {
  Small(SmallHostArena),
  Large(FxHashMap<String, SchemePortRules>),
}

enum FastPatternOutcome<'a> {
  Parsed { scheme: SchemeFilter, domain: &'a str, has_upper: bool, is_wildcard: bool, port: Option<u16> },
  Whitespace,
  Userinfo,
  Fallback,
}

const SCHEME_HTTP: u8 = 0b01;
const SCHEME_HTTPS: u8 = 0b10;
const SCHEME_ANY: u8 = SCHEME_HTTP | SCHEME_HTTPS;
const DEFAULT_PORT_HTTP: u8 = 0b01;
const DEFAULT_PORT_HTTPS: u8 = 0b10;
const SMALL_HOST_TABLE_CAP: usize = 16;

impl SchemeFilter {
  #[inline]
  fn from_str(s: &str) -> Option<Self> {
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

#[derive(Debug, Default, Clone)]
struct SchemePortRules {
  any_port_mask: u8,
  default_port_mask: u8,
  inline_mask: u8,
  inline_port: u16,
  #[allow(clippy::box_collection)]
  extra_ports: Option<Box<Vec<(u16, u8)>>>,
}

#[derive(Debug, Default, Clone)]
struct SmallHostArena {
  buf: String,
  entries: Vec<(u32, u32, SchemePortRules)>,
}

#[derive(Debug, Default, Clone)]
pub struct OutboundHostMatcher {
  exact: HostRuleTable,
  wildcards: HostRuleTable,
  rule_count: usize,
}

impl SchemePortRules {
  #[inline]
  fn is_empty(&self) -> bool {
    self.any_port_mask == 0 && self.default_port_mask == 0 && self.inline_mask == 0 && self.extra_ports.as_ref().is_none_or(|v| v.is_empty())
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
  #[inline(always)]
  fn port_mask(&self, port: u16) -> u8 {
    let mut m = 0u8;
    if port == 80 && (self.default_port_mask & DEFAULT_PORT_HTTP) != 0 {
      m |= SCHEME_HTTP;
    }
    if port == 443 && (self.default_port_mask & DEFAULT_PORT_HTTPS) != 0 {
      m |= SCHEME_HTTPS;
    }
    if self.inline_mask != 0 && self.inline_port == port {
      m |= self.inline_mask;
    }
    if let Some(extra) = &self.extra_ports {
      for &(rp, em) in extra.as_slice() {
        if rp == port {
          m |= em;
          break;
        }
      }
    }
    m
  }
  #[inline]
  fn matches(&self, scheme_bit: u8, port: Option<u16>) -> bool {
    (self.any_port_mask & scheme_bit) != 0 || port.is_some_and(|p| (self.port_mask(p) & scheme_bit) != 0)
  }
  fn merge_from(&mut self, other: &Self) -> usize {
    let mut added = 0;
    let new_any = other.any_port_mask & !self.any_port_mask;
    if new_any != 0 {
      self.any_port_mask |= new_any;
      added += 1;
    }
    other.for_each_port(|p, bits| {
      if self.insert_port_bits(p, bits) {
        added += 1;
      }
    });
    added
  }
  #[inline]
  fn insert_port_bits(&mut self, port: u16, bits: u8) -> bool {
    let (mut bits, mut changed) = (bits, false);
    if port == 80 && (bits & SCHEME_HTTP) != 0 {
      if (self.default_port_mask & DEFAULT_PORT_HTTP) == 0 {
        self.default_port_mask |= DEFAULT_PORT_HTTP;
        changed = true;
      }
      bits &= !SCHEME_HTTP;
    }
    if port == 443 && (bits & SCHEME_HTTPS) != 0 {
      if (self.default_port_mask & DEFAULT_PORT_HTTPS) == 0 {
        self.default_port_mask |= DEFAULT_PORT_HTTPS;
        changed = true;
      }
      bits &= !SCHEME_HTTPS;
    }
    if bits == 0 {
      return changed;
    }
    if self.inline_mask == 0 {
      self.inline_port = port;
      self.inline_mask = bits;
      return true;
    }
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
  fn for_each_port(&self, f: impl FnMut(u16, u8)) {
    let mut f = f;
    if (self.default_port_mask & DEFAULT_PORT_HTTP) != 0 {
      f(80, SCHEME_HTTP);
    }
    if (self.default_port_mask & DEFAULT_PORT_HTTPS) != 0 {
      f(443, SCHEME_HTTPS);
    }
    if self.inline_mask != 0 {
      f(self.inline_port, self.inline_mask);
    }
    if let Some(extra) = &self.extra_ports {
      for &(p, m) in extra.as_slice() {
        f(p, m);
      }
    }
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

impl Default for HostRuleTable {
  fn default() -> Self {
    Self::Small(SmallHostArena::default())
  }
}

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
          if e - s == key_len && &buf[s..e] == key_bytes {
            return Some(r);
          }
        }
        None
      }
      Self::Large(m) => m.get(key),
    }
  }
  fn get_or_insert_str_mut(&mut self, key: &str, lowercase: bool) -> &mut SchemePortRules {
    let (key_len, eq) = (key.len(), |existing: &str| existing.len() == key.len() && if lowercase { existing.eq_ignore_ascii_case(key) } else { existing == key });
    if let Self::Small(a) = self {
      if let Some(idx) = a.entries.iter().position(|&(s, e, _)| eq(a.slice(s, e))) {
        return match self {
          Self::Small(a) => &mut a.entries[idx].2,
          Self::Large(m) => m.entry(if lowercase { key.to_ascii_lowercase() } else { key.to_owned() }).or_default(),
        };
      }
      if a.entries.len() >= SMALL_HOST_TABLE_CAP || a.buf.len().saturating_add(key_len) > u32::MAX as usize {
        let arena = std::mem::take(a);
        let mut map = FxHashMap::with_capacity_and_hasher(arena.entries.len() + 1, Default::default());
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
          a.buf.extend(key.bytes().map(|b| b.to_ascii_lowercase() as char));
        } else {
          a.buf.push_str(key);
        }
        let idx = a.entries.len();
        a.entries.push((start, a.buf.len() as u32, SchemePortRules::default()));
        &mut a.entries[idx].2
      }
      Self::Large(m) => m.entry(if lowercase { key.to_ascii_lowercase() } else { key.to_owned() }).or_default(),
    }
  }
  fn for_each(&self, f: impl FnMut(&str, &SchemePortRules)) {
    let mut f = f;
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

use crate::dot_suffixes;

fn bad_host_pattern(raw: &str, detail: &str) -> WasmHostError {
  WasmHostError::InvalidManifest(format!("invalid allowed_outbound_hosts pattern {raw:?}: {detail}"))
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
  if rbytes.is_empty() {
    return FastPatternOutcome::Fallback;
  }
  let (is_wildcard, start_idx) = if rbytes.starts_with(b"*.") { (true, 2usize) } else { (false, 0usize) };
  let (mut has_upper, mut last_label_has_alpha, mut label_len, mut domain_end, mut port, mut i) = (false, false, 0usize, rbytes.len(), default_port, start_idx);
  while i < rbytes.len() {
    let b = rbytes[i];
    if b.is_ascii_alphabetic() {
      has_upper |= b.is_ascii_uppercase();
      if label_len == 0 && rbytes.len() - i >= 4 && rbytes[i..i + 4].eq_ignore_ascii_case(b"xn--") {
        return FastPatternOutcome::Fallback;
      }
      label_len += 1;
      last_label_has_alpha = true;
    } else if b == b'.' {
      if label_len == 0 {
        return FastPatternOutcome::Fallback;
      }
      if i + 1 == rbytes.len() {
        domain_end = i;
        break;
      }
      label_len = 0;
      last_label_has_alpha = false;
    } else if b.is_ascii_digit() || b == b'-' {
      label_len += 1;
    } else if b == b':' {
      if rbytes.get(i + 1..i + 3) == Some(b"//") {
        return FastPatternOutcome::Fallback;
      }
      domain_end = i;
      let port_bytes = &rbytes[i + 1..];
      if port_bytes.is_empty() {
        return FastPatternOutcome::Fallback;
      }
      let mut p_val = 0u32;
      for &pb in port_bytes {
        if !pb.is_ascii_digit() {
          if pb.is_ascii_whitespace() {
            return FastPatternOutcome::Whitespace;
          }
          if pb == b'@' {
            return FastPatternOutcome::Userinfo;
          }
          return FastPatternOutcome::Fallback;
        }
        p_val = p_val * 10 + u32::from(pb - b'0');
        if p_val > u32::from(u16::MAX) {
          return FastPatternOutcome::Fallback;
        }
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
  if domain_end <= start_idx || label_len == 0 || !last_label_has_alpha {
    return FastPatternOutcome::Fallback;
  }
  FastPatternOutcome::Parsed { scheme, domain: &rest[start_idx..domain_end], has_upper, is_wildcard, port }
}

impl OutboundHostMatcher {
  pub fn empty() -> Self {
    Self::default()
  }
  pub fn compile<'a, I: IntoIterator<Item = &'a str>>(patterns: I) -> Result<Self, WasmHostError> {
    let iter = patterns.into_iter();
    let hint = iter.size_hint().0;
    let mut matcher = Self { exact: HostRuleTable::with_small_capacity(hint), wildcards: HostRuleTable::with_small_capacity(hint.min(4)), rule_count: 0 };
    for raw in iter {
      matcher.insert_pattern(raw)?;
    }
    Ok(matcher)
  }
  fn insert_pattern(&mut self, raw: &str) -> Result<(), WasmHostError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
      return Err(bad_host_pattern(raw, "must be non-empty without whitespace"));
    }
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
    if trimmed.bytes().any(|b| b.is_ascii_whitespace()) {
      return Err(bad_host_pattern(raw, "must be non-empty without whitespace"));
    }
    if trimmed.contains('@') {
      return Err(bad_host_pattern(raw, "userinfo is not allowed"));
    }
    let has_scheme = trimmed.contains("://");
    let (parsed, port) = if has_scheme {
      let url = Url::parse(trimmed).map_err(|e| bad_host_pattern(raw, &format!("invalid URL: {e}")))?;
      let port = url.port_or_known_default();
      (url, port)
    } else {
      let url = Url::parse(&format!("http://{trimmed}")).map_err(|e| bad_host_pattern(raw, &format!("invalid host/port: {e}")))?;
      let port = url.port().or_else(|| {
        let authority = trimmed.strip_suffix(['/', '\\']).unwrap_or(trimmed);
        authority.rsplit_once(':').filter(|&(_, p)| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())).map(|_| 80)
      });
      (url, port)
    };
    let scheme = if has_scheme {
      let s = parsed.scheme();
      SchemeFilter::from_str(s).ok_or_else(|| bad_host_pattern(raw, &format!("unsupported scheme {s:?}")))?
    } else {
      SchemeFilter::Any
    };
    if (!parsed.path().is_empty() && parsed.path() != "/") || parsed.query().is_some() || parsed.fragment().is_some() {
      return Err(bad_host_pattern(raw, "must contain only scheme, host, and optional port"));
    }
    if trimmed.strip_suffix('/').unwrap_or(trimmed).ends_with(':') {
      return Err(bad_host_pattern(raw, "invalid empty port"));
    }
    let host_lower = parsed.host_str().ok_or_else(|| bad_host_pattern(raw, "host cannot be empty"))?.trim_end_matches('.').to_ascii_lowercase();
    if host_lower.is_empty() {
      return Err(bad_host_pattern(raw, "host cannot be empty"));
    }
    if let Some(suffix) = host_lower.strip_prefix("*.") {
      if suffix.is_empty() || suffix.contains('*') {
        return Err(WasmHostError::InvalidManifest(format!("invalid allowed_outbound_hosts wildcard pattern {raw:?}")));
      }
      if suffix.split('.').any(str::is_empty) {
        return Err(WasmHostError::InvalidManifest(format!("invalid allowed_outbound_hosts wildcard pattern {raw:?}: empty DNS label")));
      }
      self.rule_count += usize::from(self.wildcards.get_or_insert_str_mut(suffix, false).insert(scheme, port));
    } else {
      if host_lower.contains('*') {
        return Err(bad_host_pattern(raw, "wildcard only allowed as leading '*.'"));
      }
      self.rule_count += usize::from(self.exact.get_or_insert_str_mut(&host_lower, false).insert(scheme, port));
    }
    Ok(())
  }
  pub fn is_empty(&self) -> bool {
    self.rule_count == 0
  }
  pub(in crate::runtime) fn canonical_rules(&self) -> (Vec<CanonicalHostRule>, Vec<CanonicalHostRule>) {
    fn collect_table(table: &HostRuleTable) -> Vec<CanonicalHostRule> {
      let mut out = Vec::with_capacity(table.len());
      let mut push_entry = |host: &str, rules: &SchemePortRules| {
        let mut ports = Vec::new();
        rules.for_each_port(|p, m| ports.push((p, m)));
        ports.sort_unstable();
        out.push((host.to_owned(), rules.any_port_mask, ports));
      };
      match table {
        HostRuleTable::Small(a) => {
          for &(s, e, ref r) in &a.entries {
            push_entry(a.slice(s, e), r);
          }
        }
        HostRuleTable::Large(m) => {
          for (host, r) in m {
            push_entry(host, r);
          }
        }
      }
      out.sort_unstable();
      out
    }
    (collect_table(&self.exact), collect_table(&self.wildcards))
  }
  fn insert_intersected(dst_map: &mut HostRuleTable, count: &mut usize, key: &str, a: &SchemePortRules, b: &SchemePortRules) {
    let matched = SchemePortRules::intersect(a, b);
    if !matched.is_empty() {
      *count += dst_map.get_or_insert_str_mut(key, false).merge_from(&matched);
    }
  }
  fn intersect_against_wildcards(src: &HostRuleTable, wild: &HostRuleTable, dst: &mut HostRuleTable, count: &mut usize, include_self: bool) {
    if src.is_empty() || wild.is_empty() {
      return;
    }
    src.for_each(|host, rules| {
      if let Some(w_rules) = include_self.then(|| wild.get(host)).flatten() {
        Self::insert_intersected(dst, count, host, rules, w_rules);
      }
      for suffix in dot_suffixes(host) {
        if let Some(w_rules) = wild.get(suffix) {
          Self::insert_intersected(dst, count, host, rules, w_rules);
        }
      }
    });
  }
  pub(super) fn merge(&mut self, other: Self) {
    if other.rule_count == 0 {
      return;
    }
    other.exact.merge_into(&mut self.exact, &mut self.rule_count);
    other.wildcards.merge_into(&mut self.wildcards, &mut self.rule_count);
  }
  #[inline]
  pub fn is_allowed(&self, url: &Url) -> bool {
    if self.rule_count == 0 {
      return false;
    }
    let scheme_bit = match url.scheme() {
      "https" => SCHEME_HTTPS,
      "http" => SCHEME_HTTP,
      _ => return false,
    };
    let port = url.port_or_known_default();
    let Some(raw_host) = url.host_str() else {
      return false;
    };
    let trimmed = raw_host.trim_end_matches('.');
    if trimmed.is_empty() {
      return false;
    }
    self.matches_with_bit(scheme_bit, trimmed, port)
  }
  pub fn clamp_to(&self, ceiling: &Self) -> Self {
    if self.is_empty() || ceiling.is_empty() {
      return Self::empty();
    }
    let mut out = Self::empty();
    let (small, large) = if self.exact.len() <= ceiling.exact.len() { (&self.exact, &ceiling.exact) } else { (&ceiling.exact, &self.exact) };
    small.for_each(|host, s_rules| {
      if let Some(l_rules) = large.get(host) {
        Self::insert_intersected(&mut out.exact, &mut out.rule_count, host, s_rules, l_rules);
      }
    });
    Self::intersect_against_wildcards(&self.exact, &ceiling.wildcards, &mut out.exact, &mut out.rule_count, false);
    Self::intersect_against_wildcards(&ceiling.exact, &self.wildcards, &mut out.exact, &mut out.rule_count, false);
    Self::intersect_against_wildcards(&self.wildcards, &ceiling.wildcards, &mut out.wildcards, &mut out.rule_count, true);
    Self::intersect_against_wildcards(&ceiling.wildcards, &self.wildcards, &mut out.wildcards, &mut out.rule_count, false);
    out
  }
  #[inline]
  fn matches_with_bit(&self, scheme_bit: u8, host: &str, port: Option<u16>) -> bool {
    if self.exact.get(host).is_some_and(|r| r.matches(scheme_bit, port)) {
      return true;
    }
    match &self.wildcards {
      HostRuleTable::Small(a) => {
        let (hb, buf) = (host.as_bytes(), a.buf.as_bytes());
        for &(s, e, ref r) in &a.entries {
          let (s, e) = (s as usize, e as usize);
          let slen = e - s;
          if hb.len() > slen && hb[hb.len() - slen - 1] == b'.' && hb[hb.len() - slen..] == buf[s..e] && r.matches(scheme_bit, port) {
            return true;
          }
        }
        false
      }
      HostRuleTable::Large(m) => !m.is_empty() && dot_suffixes(host).any(|suffix| m.get(suffix).is_some_and(|r| r.matches(scheme_bit, port))),
    }
  }
}

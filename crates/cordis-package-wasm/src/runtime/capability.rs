use crate::error::WasmHostError;
use crate::manifest::WasmPluginManifest;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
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

const SCHEME_HTTP: u8 = 0b01;
const SCHEME_HTTPS: u8 = 0b10;
const SCHEME_ANY: u8 = SCHEME_HTTP | SCHEME_HTTPS;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum SchemeFilter {
  Any,
  Http,
  Https,
}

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

#[derive(Debug, Default, Clone)]
pub(super) struct SchemePortRules {
  any_port_mask: u8,
  ports: Vec<(u16, u8)>,
}

impl SchemePortRules {
  #[inline]
  fn is_empty(&self) -> bool {
    self.any_port_mask == 0 && self.ports.is_empty()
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
      Some(p) => {
        if let Some((_, m)) = self.ports.iter_mut().find(|(rp, _)| *rp == p) {
          let prev = *m;
          *m |= bits;
          *m != prev
        } else {
          self.ports.push((p, bits));
          true
        }
      }
    }
  }

  #[inline]
  fn port_mask(&self, port: u16) -> u8 {
    for &(rp, m) in &self.ports {
      if rp == port {
        return m;
      }
    }
    0
  }

  #[inline]
  fn matches(&self, scheme_bit: u8, port: Option<u16>) -> bool {
    if (self.any_port_mask & scheme_bit) != 0 {
      return true;
    }
    if let Some(p) = port {
      for &(rp, m) in &self.ports {
        if rp == p && (m & scheme_bit) != 0 {
          return true;
        }
      }
    }
    false
  }

  fn merge_from(&mut self, other: &Self) -> usize {
    let mut added = 0;
    let new_any = other.any_port_mask & !self.any_port_mask;
    if new_any != 0 {
      self.any_port_mask |= new_any;
      added += 1;
    }
    for &(p, bits) in &other.ports {
      if let Some((_, m)) = self.ports.iter_mut().find(|(rp, _)| *rp == p) {
        let prev = *m;
        *m |= bits;
        if *m != prev {
          added += 1;
        }
      } else {
        self.ports.push((p, bits));
        added += 1;
      }
    }
    added
  }

  fn intersect(a: &Self, b: &Self) -> Self {
    let any_port_mask = a.any_port_mask & b.any_port_mask;
    let mut ports = Vec::new();
    for &(p, am) in &a.ports {
      let eff = (a.any_port_mask | am) & (b.any_port_mask | b.port_mask(p));
      let extra = eff & !any_port_mask;
      if extra != 0 {
        ports.push((p, extra));
      }
    }
    for &(p, bm) in &b.ports {
      if ports.iter().any(|&(rp, _)| rp == p) {
        continue;
      }
      let eff = (a.any_port_mask | a.port_mask(p)) & (b.any_port_mask | bm);
      let extra = eff & !any_port_mask;
      if extra != 0 {
        ports.push((p, extra));
      }
    }
    Self { any_port_mask, ports }
  }
}

const SMALL_HOST_TABLE_CAP: usize = 16;

#[derive(Debug, Clone)]
pub(super) enum HostRuleTable {
  Small(Vec<(String, SchemePortRules)>),
  Large(HashMap<String, SchemePortRules>),
}

impl Default for HostRuleTable {
  fn default() -> Self {
    Self::Small(Vec::new())
  }
}

impl HostRuleTable {
  #[inline]
  fn is_empty(&self) -> bool {
    match self {
      Self::Small(v) => v.is_empty(),
      Self::Large(m) => m.is_empty(),
    }
  }

  #[inline]
  fn len(&self) -> usize {
    match self {
      Self::Small(v) => v.len(),
      Self::Large(m) => m.len(),
    }
  }

  #[inline]
  fn get(&self, key: &str) -> Option<&SchemePortRules> {
    match self {
      Self::Small(v) => v.iter().find(|(k, _)| k.len() == key.len() && k == key).map(|(_, r)| r),
      Self::Large(m) => m.get(key),
    }
  }

  fn get_or_insert_mut(&mut self, key: String) -> &mut SchemePortRules {
    let should_spill = match self {
      Self::Small(v) => v.len() >= SMALL_HOST_TABLE_CAP && !v.iter().any(|(k, _)| k.len() == key.len() && *k == key),
      Self::Large(_) => false,
    };
    if should_spill {
      let entries = match self {
        Self::Small(v) => std::mem::take(v),
        Self::Large(_) => Vec::new(),
      };
      let mut map = HashMap::with_capacity(entries.len() + 1);
      for (k, r) in entries {
        map.insert(k, r);
      }
      *self = Self::Large(map);
    }
    match self {
      Self::Small(v) => {
        if let Some(pos) = v.iter().position(|(k, _)| k.len() == key.len() && *k == key) {
          return &mut v[pos].1;
        }
        let idx = v.len();
        v.push((key, SchemePortRules::default()));
        &mut v[idx].1
      }
      Self::Large(m) => m.entry(key).or_default(),
    }
  }

  fn for_each(&self, mut f: impl FnMut(&str, &SchemePortRules)) {
    match self {
      Self::Small(v) => {
        for (k, r) in v {
          f(k, r);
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
      Self::Small(v) => {
        for (host, rules) in v {
          *count += dst.get_or_insert_mut(host).merge_from(&rules);
        }
      }
      Self::Large(m) => {
        for (host, rules) in m {
          *count += dst.get_or_insert_mut(host).merge_from(&rules);
        }
      }
    }
  }
}

pub(super) fn dot_suffixes(host: &str) -> impl Iterator<Item = &str> {
  host.match_indices('.').map(|(i, _)| &host[i + 1..]).filter(|s| !s.is_empty())
}

#[derive(Debug, Default, Clone)]
pub struct OutboundHostMatcher {
  pub(super) exact: HostRuleTable,
  pub(super) wildcards: HostRuleTable,
  pub(super) rule_count: usize,
}

pub(super) fn bad_host_pattern(raw: &str, detail: &str) -> WasmHostError {
  WasmHostError::InvalidManifest(format!("invalid allowed_outbound_hosts pattern {raw:?}: {detail}"))
}

fn try_fast_parse_pattern(trimmed: &str) -> Option<(SchemeFilter, &str, bool, Option<u16>)> {
  let (scheme, rest, default_port) = if let Some(r) = trimmed.strip_prefix("https://") {
    (SchemeFilter::Https, r, Some(443u16))
  } else if let Some(r) = trimmed.strip_prefix("http://") {
    (SchemeFilter::Http, r, Some(80u16))
  } else if trimmed.contains("://") {
    return None;
  } else {
    (SchemeFilter::Any, trimmed, None)
  };
  let rest = rest.strip_suffix('/').unwrap_or(rest);
  if rest.is_empty() {
    return None;
  }
  let (host_raw, port) = if let Some(colon) = rest.find(':') {
    let port_str = &rest[colon + 1..];
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
      return None;
    }
    let p = port_str.parse::<u16>().ok()?;
    (&rest[..colon], Some(p))
  } else {
    (rest, default_port)
  };
  let (is_wildcard, domain) = match host_raw.strip_prefix("*.") {
    Some(s) => (true, s),
    None => (false, host_raw),
  };
  let domain = domain.trim_end_matches('.');
  if domain.is_empty() {
    return None;
  }
  let mut last_label_has_alpha = false;
  let mut label_len = 0usize;
  let bytes = domain.as_bytes();
  let mut i = 0;
  while i < bytes.len() {
    let b = bytes[i];
    if b == b'.' {
      if label_len == 0 {
        return None;
      }
      label_len = 0;
      last_label_has_alpha = false;
    } else if b.is_ascii_alphabetic() {
      if label_len == 0 && bytes.len() - i >= 4 && bytes[i..i + 4].eq_ignore_ascii_case(b"xn--") {
        return None;
      }
      label_len += 1;
      last_label_has_alpha = true;
    } else if b.is_ascii_digit() || b == b'-' {
      label_len += 1;
    } else {
      return None;
    }
    i += 1;
  }
  if label_len == 0 || !last_label_has_alpha {
    return None;
  }
  Some((scheme, domain, is_wildcard, port))
}

impl OutboundHostMatcher {
  pub fn empty() -> Self {
    Self::default()
  }

  pub fn compile<'a, I: IntoIterator<Item = &'a str>>(patterns: I) -> Result<Self, WasmHostError> {
    let mut matcher = Self::default();
    for raw in patterns {
      matcher.insert_pattern(raw)?;
    }
    Ok(matcher)
  }

  pub(super) fn insert_pattern(&mut self, raw: &str) -> Result<(), WasmHostError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b.is_ascii_whitespace()) {
      return Err(bad_host_pattern(raw, "must be non-empty without whitespace"));
    }
    if trimmed.contains('@') {
      return Err(bad_host_pattern(raw, "userinfo is not allowed"));
    }
    if let Some((scheme, domain, is_wildcard, port)) = try_fast_parse_pattern(trimmed) {
      let key = if domain.bytes().any(|b| b.is_ascii_uppercase()) { domain.to_ascii_lowercase() } else { domain.to_owned() };
      let table = if is_wildcard { &mut self.wildcards } else { &mut self.exact };
      self.rule_count += usize::from(table.get_or_insert_mut(key).insert(scheme, port));
      return Ok(());
    }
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
      self.rule_count += usize::from(self.wildcards.get_or_insert_mut(suffix.to_owned()).insert(scheme, port));
    } else {
      if host_lower.contains('*') {
        return Err(bad_host_pattern(raw, "wildcard only allowed as leading '*.'"));
      }
      self.rule_count += usize::from(self.exact.get_or_insert_mut(host_lower).insert(scheme, port));
    }
    Ok(())
  }

  pub fn is_empty(&self) -> bool {
    self.rule_count == 0
  }

  pub(super) fn insert_intersected(dst_map: &mut HostRuleTable, count: &mut usize, key: &str, a: &SchemePortRules, b: &SchemePortRules) {
    let matched = SchemePortRules::intersect(a, b);
    if !matched.is_empty() {
      *count += dst_map.get_or_insert_mut(key.to_owned()).merge_from(&matched);
    }
  }

  pub(super) fn intersect_against_wildcards(src: &HostRuleTable, wild: &HostRuleTable, dst: &mut HostRuleTable, count: &mut usize, include_self: bool) {
    if src.is_empty() || wild.is_empty() {
      return;
    }
    src.for_each(|host, rules| {
      if include_self && let Some(w_rules) = wild.get(host) {
        Self::insert_intersected(dst, count, host, rules, w_rules);
      }
      for suffix in dot_suffixes(host) {
        if let Some(w_rules) = wild.get(suffix) {
          Self::insert_intersected(dst, count, host, rules, w_rules);
        }
      }
    });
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

  pub(super) fn merge(&mut self, other: Self) {
    if other.rule_count == 0 {
      return;
    }
    other.exact.merge_into(&mut self.exact, &mut self.rule_count);
    other.wildcards.merge_into(&mut self.wildcards, &mut self.rule_count);
  }

  #[inline]
  pub(super) fn matches_local(&self, scheme: &str, host: &str, port: Option<u16>) -> bool {
    let scheme_bit = match scheme {
      "http" => SCHEME_HTTP,
      "https" => SCHEME_HTTPS,
      _ => return false,
    };
    if self.exact.get(host).is_some_and(|r| r.matches(scheme_bit, port)) {
      return true;
    }
    match &self.wildcards {
      HostRuleTable::Small(v) => {
        v.iter().any(|(suffix, r)| host.len() > suffix.len() && host.as_bytes()[host.len() - suffix.len() - 1] == b'.' && host.ends_with(suffix.as_str()) && r.matches(scheme_bit, port))
      }
      HostRuleTable::Large(m) => !m.is_empty() && dot_suffixes(host).any(|suffix| m.get(suffix).is_some_and(|r| r.matches(scheme_bit, port))),
    }
  }

  #[inline]
  pub(super) fn is_allowed_parts(&self, scheme: &str, host: &str, port: Option<u16>) -> bool {
    self.rule_count > 0 && self.matches_local(scheme, host, port)
  }

  #[inline]
  pub fn is_allowed(&self, url: &Url) -> bool {
    if self.is_empty() {
      return false;
    }
    let scheme = url.scheme();
    if scheme != "http" && scheme != "https" {
      return false;
    }
    let Some(trimmed) = url.host_str().map(|h| h.trim_end_matches('.')).filter(|h| !h.is_empty()) else {
      return false;
    };
    let host_cow: Cow<'_, str> = if trimmed.bytes().any(|b| b.is_ascii_uppercase()) { Cow::Owned(trimmed.to_ascii_lowercase()) } else { Cow::Borrowed(trimmed) };
    self.is_allowed_parts(scheme, host_cow.as_ref(), url.port_or_known_default())
  }
}

#[derive(Debug, Clone, Default)]
pub struct WasmCapabilitySet {
  pub(super) allowed_inject: Arc<HashSet<String>>,
  pub(super) allowed_events: Arc<HashSet<String>>,
  pub(super) allowed_outbound_hosts: Arc<OutboundHostMatcher>,
  pub(super) allowed_env: Arc<HashSet<String>>,
  pub(super) allowed_kv_stores: Arc<HashSet<String>>,
  pub(super) allowed_variables: Arc<HashSet<String>>,
  pub(super) allowed_provides: Arc<HashSet<String>>,
}

macro_rules! cap_set_accessors {
  ($($with_fn:ident, $get_fn:ident => $field:ident);+ $(;)?) => {
    $(
      pub fn $with_fn<I: IntoIterator<Item = S>, S: Into<String>>(mut self, i: I) -> Self {
        Arc::make_mut(&mut self.$field).extend(i.into_iter().map(Into::into));
        self
      }
      pub fn $get_fn(&self) -> &HashSet<String> {
        &self.$field
      }
    )+
  };
}

impl WasmCapabilitySet {
  pub fn deny_all() -> Self {
    Self::default()
  }

  pub fn from_manifest(m: &WasmPluginManifest) -> Result<Self, WasmHostError> {
    Ok(Self {
      allowed_inject: Arc::new(m.inject.clone()),
      allowed_events: Arc::new(m.allowed_events.clone()),
      allowed_outbound_hosts: Arc::new(OutboundHostMatcher::compile(m.allowed_outbound_hosts.iter().map(String::as_str))?),
      allowed_env: Arc::new(m.allowed_env.clone()),
      allowed_kv_stores: Arc::new(m.allowed_kv_stores.clone()),
      allowed_variables: Arc::new(m.allowed_variables.clone()),
      allowed_provides: Arc::new(m.allowed_provides.clone()),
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
      self.allowed_outbound_hosts = Arc::new(compiled);
    } else {
      Arc::make_mut(&mut self.allowed_outbound_hosts).merge(compiled);
    }
    Ok(self)
  }
  pub fn allowed_outbound_hosts(&self) -> &OutboundHostMatcher {
    &self.allowed_outbound_hosts
  }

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
    fn union(a: &Arc<HashSet<String>>, b: &Arc<HashSet<String>>) -> Arc<HashSet<String>> {
      if a.is_empty() {
        return Arc::clone(b);
      }
      if b.is_empty() || Arc::ptr_eq(a, b) {
        return Arc::clone(a);
      }
      let mut out = (**a).clone();
      out.extend(b.iter().cloned());
      Arc::new(out)
    }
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
      allowed_inject: union(&self.allowed_inject, &other.allowed_inject),
      allowed_events: union(&self.allowed_events, &other.allowed_events),
      allowed_outbound_hosts,
      allowed_env: union(&self.allowed_env, &other.allowed_env),
      allowed_kv_stores: union(&self.allowed_kv_stores, &other.allowed_kv_stores),
      allowed_variables: union(&self.allowed_variables, &other.allowed_variables),
      allowed_provides: union(&self.allowed_provides, &other.allowed_provides),
    }
  }

  pub fn clamp_to(&self, ceiling: &Self) -> Self {
    fn intersect(a: &Arc<HashSet<String>>, b: &Arc<HashSet<String>>) -> Arc<HashSet<String>> {
      if a.is_empty() || b.is_empty() {
        return Arc::new(HashSet::new());
      }
      if Arc::ptr_eq(a, b) {
        return Arc::clone(a);
      }
      let (small, large) = if a.len() <= b.len() { (a, b) } else { (b, a) };
      Arc::new(small.iter().filter(|k| large.contains(*k)).cloned().collect())
    }
    Self {
      allowed_inject: intersect(&self.allowed_inject, &ceiling.allowed_inject),
      allowed_events: intersect(&self.allowed_events, &ceiling.allowed_events),
      allowed_outbound_hosts: Arc::new(self.allowed_outbound_hosts.clamp_to(&ceiling.allowed_outbound_hosts)),
      allowed_env: intersect(&self.allowed_env, &ceiling.allowed_env),
      allowed_kv_stores: intersect(&self.allowed_kv_stores, &ceiling.allowed_kv_stores),
      allowed_variables: intersect(&self.allowed_variables, &ceiling.allowed_variables),
      allowed_provides: intersect(&self.allowed_provides, &ceiling.allowed_provides),
    }
  }

  pub fn clamp_to_policy(&self, policy: &WasmCapabilityCeilingPolicy, trust_verified: bool) -> Self {
    self.clamp_to_policy_for_plugin(policy, "", trust_verified)
  }

  pub fn clamp_to_policy_for_plugin(&self, policy: &WasmCapabilityCeilingPolicy, plugin_name: &str, trust_verified: bool) -> Self {
    if matches!(policy, WasmCapabilityCeilingPolicy::TrustGatedPassthrough { .. }) && trust_verified { self.clone() } else { self.clamp_to(policy.ceiling_for_plugin(plugin_name)) }
  }
}

#[derive(Debug, Clone)]
pub enum WasmCapabilityCeilingPolicy {
  Allowlist(WasmCapabilitySet),
  PerPlugin { ceilings: Arc<HashMap<String, WasmCapabilitySet>>, default: WasmCapabilitySet },
  TrustGatedPassthrough { fallback: WasmCapabilitySet },
}

impl Default for WasmCapabilityCeilingPolicy {
  fn default() -> Self {
    Self::deny_all()
  }
}

impl WasmCapabilityCeilingPolicy {
  pub fn deny_all() -> Self {
    Self::Allowlist(WasmCapabilitySet::deny_all())
  }

  pub fn allowlist(capabilities: WasmCapabilitySet) -> Self {
    Self::Allowlist(capabilities)
  }

  pub fn per_plugin(ceilings: impl Into<Arc<HashMap<String, WasmCapabilitySet>>>) -> Self {
    Self::PerPlugin { ceilings: ceilings.into(), default: WasmCapabilitySet::deny_all() }
  }

  pub fn per_plugin_with_default(ceilings: impl Into<Arc<HashMap<String, WasmCapabilitySet>>>, default: WasmCapabilitySet) -> Self {
    Self::PerPlugin { ceilings: ceilings.into(), default }
  }

  pub fn trust_gated_passthrough() -> Self {
    Self::TrustGatedPassthrough { fallback: WasmCapabilitySet::deny_all() }
  }

  pub fn trust_gated_passthrough_with_fallback(fallback: WasmCapabilitySet) -> Self {
    Self::TrustGatedPassthrough { fallback }
  }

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

  pub fn is_per_plugin(&self) -> bool {
    matches!(self, Self::PerPlugin { .. })
  }

  pub fn per_plugin_ceilings(&self) -> Option<&HashMap<String, WasmCapabilitySet>> {
    match self {
      Self::PerPlugin { ceilings, .. } => Some(ceilings.as_ref()),
      _ => None,
    }
  }
}

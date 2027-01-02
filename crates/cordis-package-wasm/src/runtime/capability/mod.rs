mod messaging;
mod outbound;

pub(super) use crate::dot_suffixes;
pub use messaging::MessagingTopicMatcher;
pub use outbound::OutboundHostMatcher;

use crate::{error::WasmHostError, manifest::WasmPluginManifest};
use std::{
  collections::{HashMap, HashSet},
  sync::Arc,
};

pub(super) const MAX_HOST_IDENT_BYTES: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CapabilitySource {
  #[default]
  Loader,
  Manifest,
}

pub fn format_capability_denial(plugin: Option<&str>, kind: &str, target: &str, field: &str) -> String {
  format_capability_denial_with_source(plugin, kind, target, field, CapabilitySource::Manifest)
}

pub fn format_capability_denial_with_source(plugin: Option<&str>, kind: &str, target: &str, field: &str, source: CapabilitySource) -> String {
  let target = if target.len() > MAX_HOST_IDENT_BYTES { &target[..target.floor_char_boundary(MAX_HOST_IDENT_BYTES)] } else { target };
  let hint = match source {
    CapabilitySource::Manifest => format!("add to manifest `{field}`"),
    CapabilitySource::Loader => match field {
      "allowed_inject"
      | "allowed_events"
      | "allowed_outbound_hosts"
      | "allowed_env"
      | "allowed_kv_stores"
      | "allowed_variables"
      | "allowed_provides"
      | "allowed_blob_containers"
      | "allowed_messaging_topics"
      | "allowed_sql_databases"
      | "allowed_secrets"
      | "allowed_secret_reveals" => {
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

#[derive(Debug, Clone, Default)]
pub(super) struct CapStringSet(Arc<HashSet<String>>);

#[derive(Debug, Clone, Default)]
pub struct WasmCapabilitySet {
  pub(super) allowed_inject: CapStringSet,
  pub(super) allowed_events: CapStringSet,
  pub(super) allowed_outbound_hosts: Arc<OutboundHostMatcher>,
  pub(super) allowed_env: CapStringSet,
  pub(super) allowed_kv_stores: CapStringSet,
  pub(super) allowed_variables: CapStringSet,
  pub(super) allowed_provides: CapStringSet,
  pub(super) allowed_blob_containers: CapStringSet,
  pub(super) allowed_messaging_topics: Arc<MessagingTopicMatcher>,
  pub(super) allowed_sql_databases: CapStringSet,
  pub(super) allowed_secrets: CapStringSet,
  pub(super) allowed_secret_reveals: CapStringSet,
}

impl CapStringSet {
  fn from_hash_set(set: HashSet<String>) -> Self {
    Self(Arc::new(set))
  }
  pub(super) fn from_arc(set: Arc<HashSet<String>>) -> Self {
    Self(set)
  }
  #[inline]
  fn as_hash_set(&self) -> &HashSet<String> {
    &self.0
  }
  #[inline]
  pub(super) fn is_empty(&self) -> bool {
    self.0.is_empty()
  }
  #[inline]
  pub(super) fn contains(&self, target: &str) -> bool {
    !self.0.is_empty() && self.0.contains(target)
  }
  fn union(a: &Self, b: &Self) -> Self {
    if a.is_empty() {
      return b.clone();
    }
    if b.is_empty() || Arc::ptr_eq(&a.0, &b.0) {
      return a.clone();
    }
    let mut out = (*a.0).clone();
    out.extend(b.0.iter().cloned());
    Self::from_hash_set(out)
  }
  fn intersect(a: &Self, b: &Self) -> Self {
    if a.is_empty() || b.is_empty() {
      return Self::default();
    }
    if Arc::ptr_eq(&a.0, &b.0) {
      return a.clone();
    }
    let (small, large) = if a.0.len() <= b.0.len() { (&a.0, &b.0) } else { (&b.0, &a.0) };
    Self::from_hash_set(small.iter().filter(|k| large.contains(*k)).cloned().collect())
  }
  fn extend<I: IntoIterator<Item = String>>(&mut self, items: I) {
    Arc::make_mut(&mut self.0).extend(items);
  }
}

macro_rules! cap_set_accessors {
  ($($with_fn:ident, $get_fn:ident => $field:ident);+ $(;)?) => {
    $(
      pub fn $with_fn<I: IntoIterator<Item = S>, S: Into<String>>(mut self, i: I) -> Self { self.$field.extend(i.into_iter().map(Into::into)); self }
      pub fn $get_fn(&self) -> &HashSet<String> { self.$field.as_hash_set() }
    )+
  };
}

fn merge_arc_matcher<T: Clone>(a: &Arc<T>, b: &Arc<T>, is_empty: impl Fn(&T) -> bool, merge: impl FnOnce(&mut T, &T)) -> Arc<T> {
  if is_empty(a) {
    Arc::clone(b)
  } else if is_empty(b) || Arc::ptr_eq(a, b) {
    Arc::clone(a)
  } else {
    let mut m = (**a).clone();
    merge(&mut m, b);
    Arc::new(m)
  }
}

fn extend_arc_matcher<T: Clone>(dst: &mut Arc<T>, compiled: T, is_empty: impl Fn(&T) -> bool, merge: impl FnOnce(&mut T, T)) {
  if is_empty(dst) {
    *dst = Arc::new(compiled);
  } else {
    merge(Arc::make_mut(dst), compiled);
  }
}

impl WasmCapabilitySet {
  pub fn deny_all() -> Self {
    Self::default()
  }
  pub(in crate::runtime) fn hash_canonical_postcard(&self, h: &mut cordis_integrity::Blake3Hasher) {
    struct SortedCapSet<'a>(&'a CapStringSet);
    impl serde::Serialize for SortedCapSet<'_> {
      fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut items: Vec<&str> = self.0.as_hash_set().iter().map(String::as_str).collect();
        items.sort_unstable();
        serializer.collect_seq(items)
      }
    }
    let outbound = self.allowed_outbound_hosts.canonical_rules();
    let messaging = self.allowed_messaging_topics.canonical_patterns();
    let sets = [
      SortedCapSet(&self.allowed_inject),
      SortedCapSet(&self.allowed_events),
      SortedCapSet(&self.allowed_env),
      SortedCapSet(&self.allowed_kv_stores),
      SortedCapSet(&self.allowed_variables),
      SortedCapSet(&self.allowed_provides),
      SortedCapSet(&self.allowed_blob_containers),
      SortedCapSet(&self.allowed_sql_databases),
      SortedCapSet(&self.allowed_secrets),
      SortedCapSet(&self.allowed_secret_reveals),
    ];
    let _ = h.update_postcard(&(sets, outbound, messaging));
  }
  pub fn allowed_outbound_hosts(&self) -> &OutboundHostMatcher {
    &self.allowed_outbound_hosts
  }
  pub fn allowed_messaging_topics(&self) -> &MessagingTopicMatcher {
    &self.allowed_messaging_topics
  }
  pub fn is_empty(&self) -> bool {
    self.allowed_outbound_hosts.is_empty()
      && self.allowed_messaging_topics.is_empty()
      && [
        &self.allowed_inject, &self.allowed_events, &self.allowed_env, &self.allowed_kv_stores, &self.allowed_variables, &self.allowed_provides, &self.allowed_blob_containers,
        &self.allowed_sql_databases, &self.allowed_secrets, &self.allowed_secret_reveals,
      ]
      .iter()
      .all(|s| s.is_empty())
  }
  pub fn clamp_to_policy(&self, policy: &WasmCapabilityCeilingPolicy, trust_verified: bool) -> Self {
    self.clamp_to_policy_for_plugin(policy, "", trust_verified)
  }
  pub fn clamp_to_policy_for_plugin(&self, policy: &WasmCapabilityCeilingPolicy, plugin_name: &str, trust_verified: bool) -> Self {
    if matches!(policy, WasmCapabilityCeilingPolicy::TrustGatedPassthrough { .. }) && trust_verified { self.clone() } else { self.clamp_to(policy.ceiling_for_plugin(plugin_name)) }
  }
  fn combine(&self, other: &Self, hosts: Arc<OutboundHostMatcher>, topics: Arc<MessagingTopicMatcher>, f: fn(&CapStringSet, &CapStringSet) -> CapStringSet) -> Self {
    Self {
      allowed_inject: f(&self.allowed_inject, &other.allowed_inject),
      allowed_events: f(&self.allowed_events, &other.allowed_events),
      allowed_outbound_hosts: hosts,
      allowed_env: f(&self.allowed_env, &other.allowed_env),
      allowed_kv_stores: f(&self.allowed_kv_stores, &other.allowed_kv_stores),
      allowed_variables: f(&self.allowed_variables, &other.allowed_variables),
      allowed_provides: f(&self.allowed_provides, &other.allowed_provides),
      allowed_blob_containers: f(&self.allowed_blob_containers, &other.allowed_blob_containers),
      allowed_messaging_topics: topics,
      allowed_sql_databases: f(&self.allowed_sql_databases, &other.allowed_sql_databases),
      allowed_secrets: f(&self.allowed_secrets, &other.allowed_secrets),
      allowed_secret_reveals: f(&self.allowed_secret_reveals, &other.allowed_secret_reveals),
    }
  }
  pub fn from_manifest(m: &WasmPluginManifest) -> Result<Self, WasmHostError> {
    Ok(Self {
      allowed_inject: CapStringSet::from_hash_set(m.inject.clone()),
      allowed_events: CapStringSet::from_hash_set(m.allowed_events.clone()),
      allowed_outbound_hosts: Arc::new(OutboundHostMatcher::compile(m.allowed_outbound_hosts.iter().map(String::as_str))?),
      allowed_env: CapStringSet::from_hash_set(m.allowed_env.clone()),
      allowed_kv_stores: CapStringSet::from_hash_set(m.allowed_kv_stores.clone()),
      allowed_variables: CapStringSet::from_hash_set(m.allowed_variables.clone()),
      allowed_provides: CapStringSet::from_hash_set(m.allowed_provides.clone()),
      allowed_blob_containers: CapStringSet::from_hash_set(m.allowed_blob_containers.clone()),
      allowed_messaging_topics: Arc::new(MessagingTopicMatcher::compile(m.allowed_messaging_topics.iter().map(String::as_str))?),
      allowed_sql_databases: CapStringSet::from_hash_set(m.allowed_sql_databases.clone()),
      allowed_secrets: CapStringSet::from_hash_set(m.allowed_secrets.clone()),
      allowed_secret_reveals: CapStringSet::from_hash_set(m.allowed_secret_reveals.clone()),
    })
  }
  pub fn clamp_to(&self, ceiling: &Self) -> Self {
    self.combine(
      ceiling,
      Arc::new(self.allowed_outbound_hosts.clamp_to(&ceiling.allowed_outbound_hosts)),
      Arc::new(self.allowed_messaging_topics.clamp_to(&ceiling.allowed_messaging_topics)),
      CapStringSet::intersect,
    )
  }
  pub fn merge(&self, other: &Self) -> Self {
    let hosts = merge_arc_matcher(&self.allowed_outbound_hosts, &other.allowed_outbound_hosts, OutboundHostMatcher::is_empty, |a, b| a.merge(b.clone()));
    let topics = merge_arc_matcher(&self.allowed_messaging_topics, &other.allowed_messaging_topics, MessagingTopicMatcher::is_empty, MessagingTopicMatcher::merge);
    self.combine(other, hosts, topics, CapStringSet::union)
  }
  cap_set_accessors! {
    with_allowed_inject, allowed_inject => allowed_inject;
    with_allowed_events, allowed_events => allowed_events;
    with_allowed_env, allowed_env => allowed_env;
    with_allowed_kv_stores, allowed_kv_stores => allowed_kv_stores;
    with_allowed_variables, allowed_variables => allowed_variables;
    with_allowed_provides, allowed_provides => allowed_provides;
    with_allowed_blob_containers, allowed_blob_containers => allowed_blob_containers;
    with_allowed_sql_databases, allowed_sql_databases => allowed_sql_databases;
    with_allowed_secrets, allowed_secrets => allowed_secrets;
    with_allowed_secret_reveals, allowed_secret_reveals => allowed_secret_reveals;
  }
  pub fn with_allowed_outbound_hosts<I: IntoIterator<Item = S>, S: AsRef<str>>(mut self, hosts: I) -> Result<Self, WasmHostError> {
    let pats: Vec<S> = hosts.into_iter().collect();
    let compiled = OutboundHostMatcher::compile(pats.iter().map(AsRef::as_ref))?;
    extend_arc_matcher(&mut self.allowed_outbound_hosts, compiled, OutboundHostMatcher::is_empty, OutboundHostMatcher::merge);
    Ok(self)
  }
  pub fn with_allowed_messaging_topics<I: IntoIterator<Item = S>, S: AsRef<str>>(mut self, topics: I) -> Result<Self, WasmHostError> {
    let pats: Vec<S> = topics.into_iter().collect();
    let compiled = MessagingTopicMatcher::compile(pats.iter().map(AsRef::as_ref))?;
    if self.allowed_messaging_topics.is_empty() {
      self.allowed_messaging_topics = Arc::new(compiled);
    } else {
      Arc::make_mut(&mut self.allowed_messaging_topics).try_merge(&compiled)?;
    }
    Ok(self)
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
      Self::Allowlist(c) | Self::PerPlugin { default: c, .. } | Self::TrustGatedPassthrough { fallback: c } => c,
    }
  }
  pub(super) fn as_allowlist_mut(&mut self) -> &mut WasmCapabilitySet {
    match self {
      Self::Allowlist(c) | Self::PerPlugin { default: c, .. } | Self::TrustGatedPassthrough { fallback: c } => c,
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
  pub fn ceiling_for_plugin(&self, plugin_name: &str) -> &WasmCapabilitySet {
    match self {
      Self::Allowlist(caps) => caps,
      Self::PerPlugin { ceilings, default } => match plugin_name.trim() {
        "" => default,
        key => ceilings.get(key).unwrap_or(default),
      },
      Self::TrustGatedPassthrough { fallback } => fallback,
    }
  }
}

use super::{
  FsResult,
  path::{FastHashMap, normalize_prefix},
};
use serde::{Deserialize, Serialize};
use std::{
  collections::HashMap,
  ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign},
};
use url::Url;
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct FsPermissionSet(u8);
impl FsPermissionSet {
  pub const NONE: Self = Self(0);
  pub const READ: Self = Self(1);
  pub const WRITE: Self = Self(2);
  pub const WATCH: Self = Self(4);
  pub const READ_WATCH: Self = Self(5);
  pub const ALL: Self = Self(7);
  pub const fn empty() -> Self {
    Self::NONE
  }
  pub const fn all() -> Self {
    Self::ALL
  }
  pub const fn is_empty(self) -> bool {
    self.0 == 0
  }
  pub const fn bits(self) -> u8 {
    self.0
  }
  pub const fn contains(self, o: Self) -> bool {
    (self.0 & o.0) == o.0
  }
  pub const fn intersects(self, o: Self) -> bool {
    (self.0 & o.0) != 0
  }
  pub const fn union(self, o: Self) -> Self {
    Self(self.0 | o.0)
  }
  pub const fn intersection(self, o: Self) -> Self {
    Self(self.0 & o.0)
  }
  pub const fn from_bits_truncate(bits: u8) -> Self {
    Self(bits & 7)
  }
}
macro_rules! impl_bitop {
  ($tr:ident, $fn:ident, $op:tt, $tr_a:ident, $fn_a:ident, $op_a:tt) => {
    impl $tr for FsPermissionSet { type Output = Self; fn $fn(self, r: Self) -> Self { Self(self.0 $op r.0) } }
    impl $tr_a for FsPermissionSet { fn $fn_a(&mut self, r: Self) { self.0 $op_a r.0; } }
  };
}
impl_bitop!(BitOr, bitor, |, BitOrAssign, bitor_assign, |=);
impl_bitop!(BitAnd, bitand, &, BitAndAssign, bitand_assign, &=);
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsInterceptRule {
  pub prefix: String,
  pub permissions: FsPermissionSet,
}
impl FsInterceptRule {
  pub fn new(prefix: impl Into<String>, permissions: FsPermissionSet) -> Self {
    Self { prefix: prefix.into(), permissions }
  }
}
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsIntercept {
  rules: Option<Vec<FsInterceptRule>>,
  base_url: Option<Url>,
}
impl FsIntercept {
  pub fn unrestricted() -> Self {
    Self::default()
  }
  pub fn deny_all() -> Self {
    Self { rules: Some(Vec::new()), base_url: None }
  }
  pub fn allow(p: impl Into<String>, perms: FsPermissionSet) -> Self {
    Self { rules: Some(vec![FsInterceptRule::new(p, perms)]), base_url: None }
  }
  pub fn with_rule(mut self, p: impl Into<String>, perms: FsPermissionSet) -> Self {
    self.rules.get_or_insert_with(Vec::new).push(FsInterceptRule::new(p, perms));
    self
  }
  pub fn with_scheme(self, s: &str, perms: FsPermissionSet) -> Self {
    let s = s.to_ascii_lowercase();
    self.with_rule(if s.ends_with(':') { s } else { format!("{s}:") }, perms)
  }
  pub fn with_base_url(mut self, base_url: Url) -> Self {
    self.base_url = Some(base_url);
    self
  }
  pub fn is_unrestricted(&self) -> bool {
    self.rules.is_none()
  }
  pub fn rules(&self) -> Option<&[FsInterceptRule]> {
    self.rules.as_deref()
  }
  pub fn base_url(&self) -> Option<&Url> {
    self.base_url.as_ref()
  }
  pub fn intersect(&self, other: &Self) -> Self {
    let base_url = other.base_url.clone().or_else(|| self.base_url.clone());
    let rules = match (&self.rules, &other.rules) {
      (None, r) | (r, None) => r.clone(),
      (Some(lhs), Some(rhs)) => {
        let (la, rb) = (normalize_rules(lhs, true).unwrap_or_default(), normalize_rules(rhs, true).unwrap_or_default());
        let (idx_a, idx_b) = (PolicyIndex::from_rules(&la), PolicyIndex::from_rules(&rb));
        let (mut out, mut seen) = (Vec::new(), HashMap::new());
        for (rules, idx) in [(&rb, &idx_a), (&la, &idx_b)] {
          for r in rules {
            merge_rule(&mut out, &mut seen, r.prefix.clone(), r.permissions & idx.ancestors_perms(&r.prefix), true);
          }
        }
        Some(out)
      }
    };
    Self { rules, base_url }
  }
}
fn merge_rule(out: &mut Vec<FsInterceptRule>, seen: &mut HashMap<String, usize>, prefix: String, perms: FsPermissionSet, skip_empty: bool) {
  if skip_empty && perms.is_empty() {
    return;
  }
  if let Some(&idx) = seen.get(&prefix) {
    out[idx].permissions |= perms;
  } else {
    seen.insert(prefix.clone(), out.len());
    out.push(FsInterceptRule::new(prefix, perms));
  }
}
fn normalize_rules(raw: &[FsInterceptRule], skip_invalid: bool) -> FsResult<Vec<FsInterceptRule>> {
  let (mut norm, mut seen) = (Vec::with_capacity(raw.len()), HashMap::with_capacity(raw.len()));
  for r in raw {
    if skip_invalid && r.permissions.is_empty() {
      continue;
    }
    let p = match normalize_prefix(&r.prefix, true, "intercept") {
      Ok(p) => p,
      Err(_) if skip_invalid => continue,
      Err(e) => return Err(e),
    };
    merge_rule(&mut norm, &mut seen, p, r.permissions, false);
  }
  Ok(norm)
}
fn trim_prefix_key(s: &str) -> &str {
  let min_len = s.find(':').map_or(0, |c| match s[c + 1..].strip_prefix("//") {
    Some(after) => after.find('/').map_or(s.len(), |rel| c + 4 + rel),
    None => c + 1 + usize::from(s[c + 1..].starts_with('/')),
  });
  &s[..s.trim_end_matches('/').len().max(min_len)]
}
pub(super) fn url_segments(url: &str) -> Option<(&str, &str, &str)> {
  let (scheme, rest) = url.split_once(':')?;
  Some(if let Some(after) = rest.strip_prefix("//") {
    after.find('/').map_or((scheme, rest, ""), |s| (scheme, &rest[..2 + s], after[s + 1..].trim_end_matches('/')))
  } else if let Some(after) = rest.strip_prefix('/') {
    (scheme, "/", after.trim_end_matches('/'))
  } else {
    (scheme, "", rest.trim_end_matches('/'))
  })
}
pub(super) fn trie_segs<'a>(root_seg: &'a str, tail: &'a str) -> impl Iterator<Item = &'a str> {
  (!root_seg.is_empty()).then_some(root_seg).into_iter().chain((!tail.is_empty()).then(|| tail.split('/')).into_iter().flatten())
}
#[derive(Debug, Clone)]
struct TrieNode<T> {
  value: Option<T>,
  children: FastHashMap<String, TrieNode<T>>,
}
impl<T> Default for TrieNode<T> {
  fn default() -> Self {
    Self { value: None, children: FastHashMap::default() }
  }
}
impl<T> TrieNode<T> {
  fn remove_path(&mut self, segs: &[&str]) -> bool {
    match segs.split_first() {
      None => self.value = None,
      Some((&first, rest)) => {
        if let Some(child) = self.children.get_mut(first)
          && child.remove_path(rest)
        {
          self.children.remove(first);
        }
      }
    }
    self.value.is_none() && self.children.is_empty()
  }
}
#[derive(Debug, Clone)]
pub(crate) struct UrlPrefixTrie<T> {
  pub(crate) catch_all: Option<T>,
  pub(crate) schemes: FastHashMap<String, T>,
  prefixes: FastHashMap<String, TrieNode<T>>,
}
impl<T> Default for UrlPrefixTrie<T> {
  fn default() -> Self {
    Self { catch_all: None, schemes: FastHashMap::default(), prefixes: FastHashMap::default() }
  }
}
impl<T> UrlPrefixTrie<T> {
  pub(crate) fn get_or_insert_with(&mut self, prefix: &str, init: impl FnOnce() -> T) -> Option<&mut T> {
    if prefix.is_empty() {
      return Some(self.catch_all.get_or_insert_with(init));
    }
    if let Some(sc) = prefix.strip_suffix(':') {
      return Some(self.schemes.entry(sc.to_owned()).or_insert_with(init));
    }
    let (sc, root_seg, tail) = url_segments(prefix)?;
    Some(trie_segs(root_seg, tail).fold(self.prefixes.entry(sc.to_owned()).or_default(), |n, s| n.children.entry(s.to_owned()).or_default()).value.get_or_insert_with(init))
  }
  pub(crate) fn insert_unique(&mut self, prefix: &str, value: T) -> Result<(), Option<&T>> {
    let slot = if prefix.is_empty() {
      &mut self.catch_all
    } else if let Some(sc) = prefix.strip_suffix(':') {
      return match self.schemes.entry(sc.to_owned()) {
        std::collections::hash_map::Entry::Occupied(e) => Err(Some(e.into_mut())),
        std::collections::hash_map::Entry::Vacant(e) => {
          e.insert(value);
          Ok(())
        }
      };
    } else {
      let Some((sc, root_seg, tail)) = url_segments(prefix) else { return Err(None) };
      &mut trie_segs(root_seg, tail).fold(self.prefixes.entry(sc.to_owned()).or_default(), |n, s| n.children.entry(s.to_owned()).or_default()).value
    };
    if slot.is_some() {
      return Err(slot.as_ref());
    }
    *slot = Some(value);
    Ok(())
  }
  pub(crate) fn remove(&mut self, prefix: &str) {
    if prefix.is_empty() {
      self.catch_all = None;
    } else if let Some(sc) = prefix.strip_suffix(':') {
      self.schemes.remove(sc);
    } else if let Some((sc, root_seg, tail)) = url_segments(prefix)
      && self.prefixes.get_mut(sc).is_some_and(|r| r.remove_path(&trie_segs(root_seg, tail).collect::<Vec<_>>()))
    {
      self.prefixes.remove(sc);
    }
  }
  pub(crate) fn walk_prefixes<'a>(&'a self, sc: &str, url: &str, mut visit: impl FnMut(&'a T) -> bool) {
    let (Some(mut node), Some((_, root_seg, tail))) = (self.prefixes.get(sc), url_segments(url)) else { return };
    if node.value.as_ref().is_some_and(&mut visit) {
      return;
    }
    for seg in trie_segs(root_seg, tail) {
      let Some(next) = node.children.get(seg) else { break };
      node = next;
      if node.value.as_ref().is_some_and(&mut visit) {
        return;
      }
    }
  }
}

#[derive(Debug, Clone, Default)]
struct PolicyEntry {
  perms: FsPermissionSet,
  prefix_url: Option<Url>,
  #[cfg(not(target_arch = "wasm32"))]
  prefix_path: Option<std::sync::Arc<std::path::Path>>,
}
#[derive(Debug, Clone, Default)]
struct PolicyIndex(UrlPrefixTrie<PolicyEntry>);
impl PolicyIndex {
  fn insert(&mut self, prefix: &str, perms: FsPermissionSet, store_key: bool) {
    if perms.is_empty() {
      return;
    }
    let is_prefix = !prefix.is_empty() && !prefix.ends_with(':');
    if let Some(entry) = self.0.get_or_insert_with(prefix, PolicyEntry::default) {
      entry.perms |= perms;
      if is_prefix && store_key && entry.prefix_url.is_none() {
        entry.prefix_url = Url::parse(trim_prefix_key(prefix)).ok();
        #[cfg(not(target_arch = "wasm32"))]
        {
          entry.prefix_path = entry.prefix_url.as_ref().filter(|u| u.scheme() == "file").and_then(|u| u.to_file_path().ok()).map(|p| std::sync::Arc::from(p.into_boxed_path()));
        }
      }
    }
  }
  fn from_rules(rules: &[FsInterceptRule]) -> Self {
    let mut idx = Self::default();
    rules.iter().for_each(|r| idx.insert(&r.prefix, r.permissions, false));
    idx
  }
  fn base_perms(&self, sc: &str) -> FsPermissionSet {
    self.0.catch_all.as_ref().map_or(FsPermissionSet::NONE, |e| e.perms) | self.0.schemes.get(sc).map_or(FsPermissionSet::NONE, |e| e.perms)
  }
  fn ancestors_perms(&self, prefix: &str) -> FsPermissionSet {
    if prefix.is_empty() {
      return self.0.catch_all.as_ref().map_or(FsPermissionSet::NONE, |e| e.perms);
    }
    if let Some(sc) = prefix.strip_suffix(':') {
      return self.base_perms(sc);
    }
    let Some((sc, _, _)) = url_segments(prefix) else { return self.0.catch_all.as_ref().map_or(FsPermissionSet::NONE, |e| e.perms) };
    let mut g = self.base_perms(sc);
    self.0.walk_prefixes(sc, prefix, |e| {
      g |= e.perms;
      false
    });
    g
  }
  fn match_trie(&self, url: &Url, req: FsPermissionSet) -> Option<&PolicyEntry> {
    let (mut g, mut hit) = (self.base_perms(url.scheme()), None);
    self.0.walk_prefixes(url.scheme(), url.as_str(), |e| {
      if !e.perms.is_empty() && e.prefix_url.is_some() {
        g |= e.perms;
        if g.contains(req) {
          hit = Some(e);
          return true;
        }
      }
      false
    });
    hit
  }
}
#[derive(Debug, Clone)]
pub struct FsPolicy {
  intercept: FsIntercept,
  unrestricted: bool,
  index: PolicyIndex,
}
impl FsPolicy {
  pub fn compile(intercept: FsIntercept) -> FsResult<Self> {
    let (unrestricted, mut index) = (intercept.rules.is_none(), PolicyIndex::default());
    let norm = intercept.rules.as_deref().map(|raw| normalize_rules(raw, false)).transpose()?;
    if let Some(ref rules) = norm {
      rules.iter().for_each(|r| index.insert(&r.prefix, r.permissions, true));
    }
    Ok(Self { intercept: FsIntercept { rules: norm, base_url: intercept.base_url }, unrestricted, index })
  }
  pub fn intercept(&self) -> &FsIntercept {
    &self.intercept
  }
  pub fn permits(&self, url: &Url, req: FsPermissionSet) -> bool {
    self.unrestricted || req.is_empty() || self.index.base_perms(url.scheme()).contains(req) || self.index.match_trie(url, req).is_some()
  }
  pub(super) fn requires_local_confinement(&self, url: &Url, req: FsPermissionSet) -> bool {
    !self.unrestricted && !req.is_empty() && url.scheme() == "file" && !self.index.base_perms("file").contains(req)
  }
  pub fn confinement_root(&self, url: &Url, req: FsPermissionSet) -> Option<Url> {
    self.requires_local_confinement(url, req).then(|| self.index.match_trie(url, req)).flatten().and_then(|n| n.prefix_url.clone())
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub(super) fn check_and_confinement_path(&self, url: &Url, req: FsPermissionSet) -> Result<Option<std::sync::Arc<std::path::Path>>, ()> {
    if self.unrestricted || req.is_empty() || self.index.base_perms(url.scheme()).contains(req) {
      return Ok(None);
    }
    let node = self.index.match_trie(url, req).ok_or(())?;
    if url.scheme() == "file" { Ok(Some(node.prefix_path.clone().ok_or(())?)) } else { Ok(None) }
  }
}

use super::{
  FsResult,
  path::{FastHashMap, normalize_prefix},
};
use serde::{Deserialize, Serialize};
use std::ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign};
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
        if lhs.is_empty() || rhs.is_empty() {
          Some(Vec::new())
        } else {
          let (la, rb) = (normalize_rules(lhs, true).unwrap_or_default(), normalize_rules(rhs, true).unwrap_or_default());
          let (idx_a, idx_b) = (PolicyIndex::from_rules(&la), PolicyIndex::from_rules(&rb));
          let (mut out, mut seen) = (Vec::with_capacity(la.len() + rb.len()), FastHashMap::default());
          for (rules, idx) in [(&rb, &idx_a), (&la, &idx_b)] {
            for r in rules {
              merge_rule(&mut out, &mut seen, r.prefix.clone(), r.permissions & idx.ancestors_perms(&r.prefix), true);
            }
          }
          Some(out)
        }
      }
    };
    Self { rules, base_url }
  }
}
fn merge_rule(out: &mut Vec<FsInterceptRule>, seen: &mut FastHashMap<String, usize>, prefix: String, perms: FsPermissionSet, skip_empty: bool) {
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
  let (mut norm, mut seen) = (Vec::with_capacity(raw.len()), FastHashMap::default());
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
  children: Vec<(String, TrieNode<T>)>,
}
impl<T> Default for TrieNode<T> {
  fn default() -> Self {
    Self { value: None, children: Vec::new() }
  }
}
impl<T> TrieNode<T> {
  #[inline]
  fn get_child(&self, seg: &str) -> Option<&TrieNode<T>> {
    if self.children.len() <= 8 {
      self.children.iter().find(|(k, _)| k.as_str() == seg).map(|(_, v)| v)
    } else {
      self.children.binary_search_by(|(k, _)| k.as_str().cmp(seg)).ok().map(|i| &self.children[i].1)
    }
  }
  fn get_or_insert_child(&mut self, seg: &str) -> &mut TrieNode<T> {
    match self.children.binary_search_by(|(k, _)| k.as_str().cmp(seg)) {
      Ok(i) => &mut self.children[i].1,
      Err(i) => {
        self.children.insert(i, (seg.to_owned(), TrieNode::default()));
        &mut self.children[i].1
      }
    }
  }
  fn remove_path(&mut self, segs: &[&str]) -> bool {
    match segs.split_first() {
      None => self.value = None,
      Some((&first, rest)) => {
        if let Ok(i) = self.children.binary_search_by(|(k, _)| k.as_str().cmp(first))
          && self.children[i].1.remove_path(rest)
        {
          self.children.remove(i);
        }
      }
    }
    self.value.is_none() && self.children.is_empty()
  }
}
#[derive(Debug, Clone)]
pub(crate) struct UrlPrefixTrie<T> {
  pub(crate) catch_all: Option<T>,
  schemes: Vec<(String, T)>,
  prefixes: Vec<(String, TrieNode<T>)>,
}
impl<T> Default for UrlPrefixTrie<T> {
  fn default() -> Self {
    Self { catch_all: None, schemes: Vec::new(), prefixes: Vec::new() }
  }
}
impl<T> UrlPrefixTrie<T> {
  #[inline]
  pub(crate) fn get_scheme(&self, sc: &str) -> Option<&T> {
    self.schemes.iter().find(|(k, _)| k.as_str() == sc).map(|(_, v)| v)
  }
  fn get_or_insert_prefix_root(&mut self, sc: &str) -> &mut TrieNode<T> {
    if let Some(i) = self.prefixes.iter().position(|(k, _)| k.as_str() == sc) {
      &mut self.prefixes[i].1
    } else {
      self.prefixes.push((sc.to_owned(), TrieNode::default()));
      let last = self.prefixes.len() - 1;
      &mut self.prefixes[last].1
    }
  }
  pub(crate) fn get_or_insert_with(&mut self, prefix: &str, init: impl FnOnce() -> T) -> Option<&mut T> {
    if prefix.is_empty() {
      return Some(self.catch_all.get_or_insert_with(init));
    }
    if let Some(sc) = prefix.strip_suffix(':') {
      return if let Some(i) = self.schemes.iter().position(|(k, _)| k.as_str() == sc) {
        Some(&mut self.schemes[i].1)
      } else {
        self.schemes.push((sc.to_owned(), init()));
        let last = self.schemes.len() - 1;
        Some(&mut self.schemes[last].1)
      };
    }
    let (sc, root_seg, tail) = url_segments(prefix)?;
    Some(trie_segs(root_seg, tail).fold(self.get_or_insert_prefix_root(sc), |n, s| n.get_or_insert_child(s)).value.get_or_insert_with(init))
  }
  pub(crate) fn insert_unique(&mut self, prefix: &str, value: T) -> Result<(), Option<&T>> {
    let slot = if prefix.is_empty() {
      &mut self.catch_all
    } else if let Some(sc) = prefix.strip_suffix(':') {
      if let Some(i) = self.schemes.iter().position(|(k, _)| k.as_str() == sc) {
        return Err(Some(&self.schemes[i].1));
      }
      self.schemes.push((sc.to_owned(), value));
      return Ok(());
    } else {
      let Some((sc, root_seg, tail)) = url_segments(prefix) else { return Err(None) };
      &mut trie_segs(root_seg, tail).fold(self.get_or_insert_prefix_root(sc), |n, s| n.get_or_insert_child(s)).value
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
      if let Some(i) = self.schemes.iter().position(|(k, _)| k.as_str() == sc) {
        self.schemes.swap_remove(i);
      }
    } else if let Some((sc, root_seg, tail)) = url_segments(prefix)
      && let Some(i) = self.prefixes.iter().position(|(k, _)| k.as_str() == sc)
      && self.prefixes[i].1.remove_path(&trie_segs(root_seg, tail).collect::<Vec<_>>())
    {
      self.prefixes.swap_remove(i);
    }
  }
  pub(crate) fn has_descendant(&self, url: &Url) -> bool {
    let Some((_, first_node)) = self.prefixes.iter().find(|(k, _)| k.as_str() == url.scheme()) else { return false };
    let mut node = first_node;
    let Some((_, root_seg, tail)) = url_segments(url.as_str()) else { return false };
    for seg in trie_segs(root_seg, tail) {
      let Some(next) = node.get_child(seg) else { return false };
      node = next;
    }
    !node.children.is_empty()
  }
  #[inline]
  pub(crate) fn walk_prefixes<'a>(&'a self, sc: &str, url: &str, mut visit: impl FnMut(&'a T) -> bool) {
    let Some((_, first_node)) = self.prefixes.iter().find(|(k, _)| k.as_str() == sc) else { return };
    let mut node = first_node;
    let Some((_, root_seg, tail)) = url_segments(url) else { return };
    if node.value.as_ref().is_some_and(&mut visit) {
      return;
    }
    for seg in trie_segs(root_seg, tail) {
      let Some(next) = node.get_child(seg) else { break };
      node = next;
      if node.value.as_ref().is_some_and(&mut visit) {
        return;
      }
    }
  }
}

#[inline]
fn flat_prefix_matches(trimmed: &str, url: &str) -> bool {
  if trimmed.ends_with('/') {
    url.starts_with(trimmed) || (url.len() + 1 == trimmed.len() && trimmed.starts_with(url))
  } else {
    url.len() >= trimmed.len() && url.starts_with(trimmed) && (url.len() == trimmed.len() || url.as_bytes()[trimmed.len()] == b'/')
  }
}

#[inline]
fn cmp_prefix_with_url(slash_prefix: &str, url: &str) -> std::cmp::Ordering {
  let (pb, ub) = (slash_prefix.as_bytes(), url.as_bytes());
  let min_len = pb.len().min(ub.len());
  match pb[..min_len].cmp(&ub[..min_len]) {
    std::cmp::Ordering::Equal => {
      if pb.len() <= ub.len() {
        std::cmp::Ordering::Less
      } else if pb.len() == ub.len() + 1 && pb[ub.len()] == b'/' {
        std::cmp::Ordering::Equal
      } else {
        pb[ub.len()].cmp(&b'/')
      }
    }
    ord => ord,
  }
}

#[derive(Debug, Clone, Default)]
struct PolicyEntry {
  perms: FsPermissionSet,
  prefix_url: Option<Url>,
  #[cfg(not(target_arch = "wasm32"))]
  prefix_path: Option<std::sync::Arc<std::path::Path>>,
}
impl PolicyEntry {
  fn set_prefix_key(&mut self, trimmed: &str) {
    self.prefix_url = Url::parse(trimmed).ok();
    #[cfg(not(target_arch = "wasm32"))]
    {
      self.prefix_path = self.prefix_url.as_ref().filter(|u| u.scheme() == "file").and_then(|u| u.to_file_path().ok()).map(|p| std::sync::Arc::from(p.into_boxed_path()));
    }
  }
  fn from_prefix(trimmed: &str, perms: FsPermissionSet) -> Self {
    let mut entry = Self { perms, ..Self::default() };
    entry.set_prefix_key(trimmed);
    entry
  }
  #[inline]
  fn grants(&self, acc: &mut FsPermissionSet, req: FsPermissionSet) -> bool {
    if !self.perms.is_empty() && self.prefix_url.is_some() {
      *acc |= self.perms;
      return acc.contains(req);
    }
    false
  }
}
#[derive(Debug, Clone, Default)]
enum PolicyFastPath {
  #[default]
  None,
  Single(Box<(String, PolicyEntry)>),
  Flat {
    prefixes: Vec<String>,
    entries: Vec<PolicyEntry>,
  },
  DisjointFixedDepth {
    common: String,
    rem_slashes: usize,
    entries: FastHashMap<String, PolicyEntry>,
  },
  DisjointSorted {
    prefixes: Vec<String>,
    entries: Vec<PolicyEntry>,
  },
}
#[derive(Debug, Clone, Default)]
struct PolicyIndex {
  trie: UrlPrefixTrie<PolicyEntry>,
  fast: PolicyFastPath,
  has_base_perms: bool,
}
impl PolicyIndex {
  fn insert(&mut self, prefix: &str, perms: FsPermissionSet, store_key: bool) {
    if perms.is_empty() {
      return;
    }
    let is_prefix = !prefix.is_empty() && !prefix.ends_with(':');
    if !is_prefix {
      self.has_base_perms = true;
    }
    if let Some(entry) = self.trie.get_or_insert_with(prefix, PolicyEntry::default) {
      entry.perms |= perms;
      if is_prefix && store_key && entry.prefix_url.is_none() {
        entry.set_prefix_key(trim_prefix_key(prefix));
      }
    }
  }
  fn finalize_fast(&mut self, rules: &[FsInterceptRule]) {
    let mut entries = Vec::new();
    let mut all_slash = true;
    for r in rules {
      if r.permissions.is_empty() || r.prefix.is_empty() || r.prefix.ends_with(':') {
        continue;
      }
      all_slash &= r.prefix.ends_with('/');
      let trimmed = trim_prefix_key(&r.prefix);
      entries.push((r.prefix.clone(), trimmed.to_owned(), PolicyEntry::from_prefix(trimmed, r.permissions)));
    }
    if entries.len() == 1 {
      let (_, trimmed, e) = entries.remove(0);
      self.fast = PolicyFastPath::Single(Box::new((trimmed, e)));
      return;
    }
    if entries.len() <= 8 {
      entries.sort_by_key(|(_, trimmed, _)| trimmed.len());
      let (mut prefixes, mut vals) = (Vec::with_capacity(entries.len()), Vec::with_capacity(entries.len()));
      for (_, trimmed, e) in entries {
        prefixes.push(trimmed);
        vals.push(e);
      }
      self.fast = PolicyFastPath::Flat { prefixes, entries: vals };
      return;
    }
    if all_slash {
      entries.sort_unstable_by(|(a, _, _), (b, _, _)| a.cmp(b));
      let disjoint = entries.windows(2).all(|w| !w[1].0.starts_with(w[0].0.as_str()));
      if disjoint {
        let (first, last) = (entries[0].0.as_bytes(), entries[entries.len() - 1].0.as_bytes());
        let mut lcp = first.iter().zip(last.iter()).take_while(|(a, b)| a == b).count();
        while lcp > 0 && !entries[0].0.is_char_boundary(lcp) {
          lcp -= 1;
        }
        fn key_of(s: &str) -> &str {
          s.strip_suffix('/').unwrap_or(s)
        }
        let first_key = key_of(&entries[0].0);
        if first_key.len() >= lcp {
          let first_rem = first_key.as_bytes()[lcp..].iter().filter(|&&b| b == b'/').count();
          if entries.iter().all(|(s, _, _)| {
            let k = key_of(s);
            k.len() >= lcp && k.as_bytes()[lcp..].iter().filter(|&&b| b == b'/').count() == first_rem
          }) {
            let common = entries[0].0[..lcp].to_owned();
            let mut map = FastHashMap::with_capacity_and_hasher(entries.len(), Default::default());
            for (slash_pre, _, e) in entries {
              map.insert(key_of(&slash_pre)[lcp..].to_owned(), e);
            }
            self.fast = PolicyFastPath::DisjointFixedDepth { common, rem_slashes: first_rem, entries: map };
            return;
          }
        }
        let (mut prefixes, mut vals) = (Vec::with_capacity(entries.len()), Vec::with_capacity(entries.len()));
        for (slash_pre, _, e) in entries {
          prefixes.push(slash_pre);
          vals.push(e);
        }
        self.fast = PolicyFastPath::DisjointSorted { prefixes, entries: vals };
      }
    }
  }
  fn from_rules(rules: &[FsInterceptRule]) -> Self {
    let mut idx = Self::default();
    rules.iter().for_each(|r| idx.insert(&r.prefix, r.permissions, false));
    idx
  }
  #[inline]
  fn base_perms(&self, sc: &str) -> FsPermissionSet {
    if !self.has_base_perms {
      return FsPermissionSet::NONE;
    }
    self.trie.catch_all.as_ref().map_or(FsPermissionSet::NONE, |e| e.perms) | self.trie.get_scheme(sc).map_or(FsPermissionSet::NONE, |e| e.perms)
  }
  fn ancestors_perms(&self, prefix: &str) -> FsPermissionSet {
    if prefix.is_empty() {
      return self.trie.catch_all.as_ref().map_or(FsPermissionSet::NONE, |e| e.perms);
    }
    if let Some(sc) = prefix.strip_suffix(':') {
      return self.base_perms(sc);
    }
    let Some((sc, _, _)) = url_segments(prefix) else { return self.trie.catch_all.as_ref().map_or(FsPermissionSet::NONE, |e| e.perms) };
    let mut g = self.base_perms(sc);
    self.trie.walk_prefixes(sc, prefix, |e| {
      g |= e.perms;
      false
    });
    g
  }
  #[inline]
  fn match_trie_with_base(&self, url: &Url, req: FsPermissionSet, mut g: FsPermissionSet) -> Option<&PolicyEntry> {
    match &self.fast {
      PolicyFastPath::Single(pair) => {
        let (pre, e) = &**pair;
        if flat_prefix_matches(pre, url.as_str()) && e.grants(&mut g, req) {
          return Some(e);
        }
        return None;
      }
      PolicyFastPath::Flat { prefixes, entries } => {
        let s = url.as_str();
        for (i, pre) in prefixes.iter().enumerate() {
          if flat_prefix_matches(pre, s) && entries[i].grants(&mut g, req) {
            return Some(&entries[i]);
          }
        }
        return None;
      }
      PolicyFastPath::DisjointFixedDepth { common, rem_slashes, entries } => {
        let tail = url.as_str().strip_prefix(common.as_str())?;
        let tb = tail.as_bytes();
        let cand = if *rem_slashes == 0 {
          match tb.iter().position(|&b| b == b'/') {
            Some(p) => &tail[..p],
            None => tail,
          }
        } else {
          let mut seen = 0usize;
          let mut cut = None;
          for (i, &b) in tb.iter().enumerate() {
            if b == b'/' {
              if seen == *rem_slashes {
                cut = Some(i);
                break;
              }
              seen += 1;
            }
          }
          if let Some(p) = cut {
            &tail[..p]
          } else if seen == *rem_slashes {
            tail
          } else {
            return None;
          }
        };
        if let Some(e) = entries.get(cand)
          && e.grants(&mut g, req)
        {
          return Some(e);
        }
        return None;
      }
      PolicyFastPath::DisjointSorted { prefixes, entries } => {
        let s = url.as_str();
        let idx = prefixes.partition_point(|p| cmp_prefix_with_url(p, s) != std::cmp::Ordering::Greater);
        if idx > 0 {
          let pre = &prefixes[idx - 1];
          let e = &entries[idx - 1];
          if (s.starts_with(pre.as_str()) || (s.len() + 1 == pre.len() && pre.starts_with(s))) && e.grants(&mut g, req) {
            return Some(e);
          }
        }
        return None;
      }
      PolicyFastPath::None => {}
    }
    let mut hit = None;
    self.trie.walk_prefixes(url.scheme(), url.as_str(), |e| {
      if e.grants(&mut g, req) {
        hit = Some(e);
        return true;
      }
      false
    });
    hit
  }
  #[inline]
  fn match_trie(&self, url: &Url, req: FsPermissionSet) -> Option<&PolicyEntry> {
    let g = self.base_perms(url.scheme());
    self.match_trie_with_base(url, req, g)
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
      index.finalize_fast(rules);
    }
    Ok(Self { intercept: FsIntercept { rules: norm, base_url: intercept.base_url }, unrestricted, index })
  }
  pub fn intercept(&self) -> &FsIntercept {
    &self.intercept
  }
  #[inline]
  pub fn permits(&self, url: &Url, req: FsPermissionSet) -> bool {
    if self.unrestricted || req.is_empty() {
      return true;
    }
    let base = self.index.base_perms(url.scheme());
    base.contains(req) || self.index.match_trie_with_base(url, req, base).is_some()
  }
  pub(super) fn requires_local_confinement(&self, url: &Url, req: FsPermissionSet) -> bool {
    !self.unrestricted && !req.is_empty() && url.scheme() == "file" && !self.index.base_perms("file").contains(req)
  }
  pub fn confinement_root(&self, url: &Url, req: FsPermissionSet) -> Option<Url> {
    self.requires_local_confinement(url, req).then(|| self.index.match_trie(url, req)).flatten().and_then(|n| n.prefix_url.clone())
  }
  #[cfg(not(target_arch = "wasm32"))]
  #[inline]
  pub(super) fn check_and_confinement_path(&self, url: &Url, req: FsPermissionSet) -> Result<Option<std::sync::Arc<std::path::Path>>, ()> {
    if self.unrestricted || req.is_empty() {
      return Ok(None);
    }
    let base = self.index.base_perms(url.scheme());
    if base.contains(req) {
      return Ok(None);
    }
    let node = self.index.match_trie_with_base(url, req, base).ok_or(())?;
    if url.scheme() == "file" { Ok(Some(node.prefix_path.clone().ok_or(())?)) } else { Ok(None) }
  }
}

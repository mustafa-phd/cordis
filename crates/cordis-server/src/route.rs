//! O(1) radix-tree router and route parameters.

#[cfg(not(target_arch = "wasm32"))]
use crate::http::decode_percent_lenient;
#[cfg(not(target_arch = "wasm32"))]
use std::borrow::Cow;
use std::collections::BTreeMap;
#[cfg(not(target_arch = "wasm32"))]
use std::collections::{BTreeSet, HashMap};

#[cfg(not(target_arch = "wasm32"))]
type RawMatch<'a> = (u64, Vec<&'a str>, Option<Cow<'a, str>>);

#[cfg(not(target_arch = "wasm32"))]
fn next_seg(s: &str) -> Option<(&str, &str)> {
  let s = s.trim_start_matches('/');
  if s.is_empty() {
    return None;
  }
  match s.split_once('/') {
    Some((head, rest)) => Some((head, rest.trim_start_matches('/'))),
    None => Some((s, "")),
  }
}

#[cfg(not(target_arch = "wasm32"))]
fn decode_wildcard(remaining: &str) -> Cow<'_, str> {
  if !remaining.contains("//") {
    return decode_percent_lenient(remaining);
  }
  let mut joined = String::with_capacity(remaining.len());
  for seg in remaining.split('/').filter(|s| !s.is_empty()) {
    if !joined.is_empty() {
      joined.push('/');
    }
    joined.push_str(seg);
  }
  Cow::Owned(decode_percent_lenient(&joined).into_owned())
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RoutePath(String);
impl RoutePath {
  pub fn new(raw: impl AsRef<str>) -> Self {
    let t = raw.as_ref().trim().trim_matches('/');
    Self(if t.is_empty() { "/".into() } else { format!("/{t}") })
  }
  pub fn as_str(&self) -> &str {
    &self.0
  }
}
impl From<&str> for RoutePath {
  fn from(s: &str) -> Self {
    Self::new(s)
  }
}
impl From<String> for RoutePath {
  fn from(s: String) -> Self {
    Self::new(s)
  }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RouteParams {
  pub named: BTreeMap<String, String>,
  pub wildcard: Option<String>,
}
impl RouteParams {
  pub fn get(&self, key: &str) -> Option<&str> {
    self.named.get(key).map(String::as_str)
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Default)]
struct RadixNode {
  stat: HashMap<String, RadixNode>,
  param: Option<Box<RadixNode>>,
  wc: BTreeSet<u64>,
  ids: BTreeSet<u64>,
}
#[cfg(not(target_arch = "wasm32"))]
impl RadixNode {
  fn empty(&self) -> bool {
    self.stat.is_empty() && self.param.is_none() && self.wc.is_empty() && self.ids.is_empty()
  }
  fn insert(&mut self, segs: &[&str], id: u64) {
    let Some((&h, rest)) = segs.split_first() else {
      self.ids.insert(id);
      return;
    };
    if h.starts_with('*') {
      self.wc.insert(id);
    } else if h.starts_with(':') {
      self.param.get_or_insert_with(Box::default).insert(rest, id);
    } else {
      self.stat.entry(h.to_owned()).or_default().insert(rest, id);
    }
  }
  fn remove(&mut self, segs: &[&str], id: u64) -> bool {
    let Some((&h, rest)) = segs.split_first() else {
      self.ids.remove(&id);
      return self.empty();
    };
    if h.starts_with('*') {
      self.wc.remove(&id);
    } else if h.starts_with(':') {
      if self.param.as_mut().is_some_and(|c| c.remove(rest, id)) {
        self.param = None;
      }
    } else if self.stat.get_mut(h).is_some_and(|c| c.remove(rest, id)) {
      self.stat.remove(h);
    }
    self.empty()
  }
  fn match_into<'a>(&self, path: &'a str, cap: &mut Vec<&'a str>, out: &mut Vec<RawMatch<'a>>) {
    let Some((h, rest)) = next_seg(path) else {
      for &id in &self.ids {
        out.push((id, cap.clone(), None));
      }
      for &id in &self.wc {
        out.push((id, cap.clone(), Some(Cow::Borrowed(""))));
      }
      return;
    };
    if let Some(c) = self.stat.get(h) {
      c.match_into(rest, cap, out);
    }
    if let Some(ref c) = self.param {
      cap.push(h);
      c.match_into(rest, cap, out);
      cap.pop();
    }
    if !self.wc.is_empty() {
      let v = decode_wildcard(path);
      for &id in &self.wc {
        out.push((id, cap.clone(), Some(v.clone())));
      }
    }
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Default)]
pub(crate) struct RouteIndex {
  by_method: HashMap<String, RadixNode>,
  routes: HashMap<u64, (String, String, Vec<String>, Option<String>)>,
}
#[cfg(not(target_arch = "wasm32"))]
impl RouteIndex {
  fn segs(raw: &str) -> Vec<&str> {
    let t = raw.trim().trim_matches('/');
    if t.is_empty() { Vec::new() } else { t.split('/').filter(|s| !s.is_empty()).collect() }
  }
  pub fn insert(&mut self, id: u64, method: &str, pattern: &str) {
    let method = method.to_ascii_lowercase();
    let norm = RoutePath::new(pattern).0;
    let segs = Self::segs(&norm);
    let (mut params, mut wc) = (Vec::new(), None);
    for &s in &segs {
      if let Some(w) = s.strip_prefix('*') {
        wc = (!w.is_empty()).then(|| w.to_owned());
        break;
      }
      if let Some(p) = s.strip_prefix(':') {
        params.push(p.to_owned());
      }
    }
    self.by_method.entry(method.clone()).or_default().insert(&segs, id);
    self.routes.insert(id, (method, norm, params, wc));
  }
  pub fn remove(&mut self, id: u64) {
    if let Some((method, pat, _, _)) = self.routes.remove(&id)
      && let Some(node) = self.by_method.get_mut(&method)
      && node.remove(&Self::segs(&pat), id)
    {
      self.by_method.remove(&method);
    }
  }
  fn collect_matches(&self, mut raw: Vec<RawMatch<'_>>) -> Vec<(u64, RouteParams)> {
    if raw.len() > 1 && !raw.is_sorted_by_key(|x| x.0) {
      raw.sort_by_key(|x| x.0);
    }
    raw
      .into_iter()
      .filter_map(|(id, vals, wc)| {
        let (_, _, pnames, wname) = self.routes.get(&id)?;
        let wc = wc.map(Cow::into_owned);
        let params = if pnames.is_empty() && wname.is_none() {
          RouteParams { named: BTreeMap::new(), wildcard: wc }
        } else {
          let mut named: BTreeMap<_, _> = pnames.iter().zip(vals).map(|(k, v)| (k.clone(), decode_percent_lenient(v).into_owned())).collect();
          if let (Some(wn), Some(wv)) = (wname, &wc) {
            named.insert(wn.clone(), wv.clone());
          }
          RouteParams { named, wildcard: wc }
        };
        Some((id, params))
      })
      .collect()
  }
  pub fn match_for_method(&self, method: &str, path: &str) -> Vec<(u64, RouteParams)> {
    let trimmed = path.trim().trim_matches('/');
    let (mut raw, mut cap) = (Vec::new(), Vec::new());
    if let Some(node) = self.by_method.get(method) {
      node.match_into(trimmed, &mut cap, &mut raw);
    }
    if method != "all"
      && let Some(node) = self.by_method.get("all")
    {
      node.match_into(trimmed, &mut cap, &mut raw);
    }
    if method == "head"
      && let Some(node) = self.by_method.get("get")
    {
      node.match_into(trimmed, &mut cap, &mut raw);
    }
    self.collect_matches(raw)
  }
  pub fn match_other_methods(&self, method: &str, path: &str) -> Vec<(u64, RouteParams)> {
    let trimmed = path.trim().trim_matches('/');
    let (mut raw, mut cap) = (Vec::new(), Vec::new());
    for (m, node) in &self.by_method {
      if m == "all" || m == method || (method == "head" && m == "get") {
        continue;
      }
      node.match_into(trimmed, &mut cap, &mut raw);
    }
    self.collect_matches(raw)
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Default)]
struct PrefixNode {
  children: HashMap<String, PrefixNode>,
  ids: BTreeSet<u64>,
}
#[cfg(not(target_arch = "wasm32"))]
impl PrefixNode {
  fn empty(&self) -> bool {
    self.children.is_empty() && self.ids.is_empty()
  }
  fn insert(&mut self, segs: &[&str], id: u64) {
    match segs.split_first() {
      Some((&h, rest)) => self.children.entry(h.to_owned()).or_default().insert(rest, id),
      None => _ = self.ids.insert(id),
    }
  }
  fn remove(&mut self, segs: &[String], id: u64) -> bool {
    match segs.split_first() {
      Some((h, rest)) => {
        if self.children.get_mut(h).is_some_and(|c| c.remove(rest, id)) {
          self.children.remove(h);
        }
      }
      None => _ = self.ids.remove(&id),
    }
    self.empty()
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Default)]
pub(crate) struct PrefixIndex {
  root: PrefixNode,
  entries: HashMap<u64, Vec<String>>,
}
#[cfg(not(target_arch = "wasm32"))]
impl PrefixIndex {
  pub fn insert(&mut self, id: u64, prefix: &str) {
    let norm = RoutePath::new(prefix).0;
    let segs = RouteIndex::segs(&norm);
    self.root.insert(&segs, id);
    self.entries.insert(id, segs.into_iter().map(str::to_owned).collect());
  }
  pub fn remove(&mut self, id: u64) {
    if let Some(segs) = self.entries.remove(&id) {
      self.root.remove(&segs, id);
    }
  }
  pub fn match_longest_first(&self, path: &str) -> Vec<u64> {
    let mut chain = Vec::new();
    let mut node = &self.root;
    chain.push(&node.ids);
    let mut rest = path.trim().trim_matches('/');
    while let Some((seg, next_rest)) = next_seg(rest) {
      let Some(next) = node.children.get(seg) else {
        break;
      };
      node = next;
      chain.push(&node.ids);
      rest = next_rest;
    }
    let mut out = Vec::new();
    for ids in chain.into_iter().rev() {
      out.extend(ids.iter().rev().copied());
    }
    out
  }
}

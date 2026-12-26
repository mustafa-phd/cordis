use crate::request::{MatchedParams, MatchedVals, NO_WILDCARD, ParamSchema, ParamVal, RoutePath};
use crate::{Res, ServerError, http, protocol};
use cordis_core::FastBuildHasher;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, OnceLock};

type RouteMap<K, V> = HashMap<K, V, FastBuildHasher>;
type MatchedEntry<'a, E> = (u64, &'a E, Option<Arc<MatchedParams>>);

const MAX_OPTIONAL_PARAMS: usize = 4;
const SMALL_STAT_CAP: usize = 6;
const M_GET: u16 = 1 << 0;
const M_HEAD: u16 = 1 << 1;
const M_POST: u16 = 1 << 2;
const M_PUT: u16 = 1 << 3;
const M_PATCH: u16 = 1 << 4;
const M_DELETE: u16 = 1 << 5;
const M_OPTIONS: u16 = 1 << 6;
const M_TRACE: u16 = 1 << 7;
const M_CONNECT: u16 = 1 << 8;
const M_ALL: u16 = 1 << 9;
const M_CUSTOM: u16 = 1 << 10;

impl_delegators! {
  #[inline]
  fn skip_slashes(s: &str, mut i: usize) -> usize => { let b = s.as_bytes(); while i < b.len() && b[i] == b'/' { i += 1; } i };
  #[inline]
  fn trim_path_slashes(path: &str) -> &str => { let b = path.as_bytes(); if !b.is_empty() && b[0] == b'/' && b[b.len() - 1] > b' ' && b[b.len() - 1] != b'/' { &path[skip_slashes(path, 1)..] } else { path.trim().trim_matches('/') } };
  #[inline]
  fn next_seg(s: &str) -> Option<(&str, &str)> => {
    let start = skip_slashes(s, 0);
    if start == s.len() { return None; }
    let rest = &s[start..];
    Some(match rest.as_bytes().iter().position(|&c| c == b'/') { Some(i) => (&rest[..i], &rest[skip_slashes(rest, i + 1)..]), None => (rest, "") })
  };
  fn path_segs(raw: &str) -> Vec<&str> => raw.trim().trim_matches('/').split('/').filter(|s| !s.is_empty()).collect();
  #[inline]
  fn normalize_trimmed(t: &str) -> Cow<'_, str> => if t.contains("//") { Cow::Owned(path_segs(t).join("/")) } else { Cow::Borrowed(t) };
  #[inline]
  fn normalize_rel_path(path: &str) -> Cow<'_, str> => normalize_trimmed(trim_path_slashes(path));
  #[inline]
  fn decode_wildcard(remaining: &str) -> Cow<'_, str> => match normalize_trimmed(remaining) {
    Cow::Borrowed(s) => if s.as_bytes().contains(&b'%') { http::decode_percent_lenient(s) } else { Cow::Borrowed(s) },
    Cow::Owned(s) => if s.as_bytes().contains(&b'%') { Cow::Owned(http::decode_percent_lenient(&s).into_owned()) } else { Cow::Owned(s) },
  };
  #[inline]
  fn method_bit(m: &str) -> u16 => match m {
    "GET" | "get" => M_GET, "HEAD" | "head" => M_HEAD, "POST" | "post" => M_POST, "PUT" | "put" => M_PUT,
    "PATCH" | "patch" => M_PATCH, "DELETE" | "delete" => M_DELETE, "OPTIONS" | "options" => M_OPTIONS,
    "TRACE" | "trace" => M_TRACE, "CONNECT" | "connect" => M_CONNECT, "ALL" | "all" | "*" => M_ALL, _ => M_CUSTOM,
  };
  #[inline]
  fn request_match_mask(m: &str) -> u16 => match method_bit(m) { M_HEAD => M_HEAD | M_GET | M_ALL, b => b | M_ALL };
  #[inline]
  fn method_matches(em: u16, entry_m: &str, rm: u16, req_m: &str) -> bool => (em & rm) != 0 && (em != M_CUSTOM || entry_m.eq_ignore_ascii_case(req_m));
  fn format_allow_header_from_mask(mut mask: u16) -> String => {
    const ALLOW: [(&str, u16); 9] = [("CONNECT", M_CONNECT), ("DELETE", M_DELETE), ("GET", M_GET), ("HEAD", M_HEAD), ("OPTIONS", M_OPTIONS), ("PATCH", M_PATCH), ("POST", M_POST), ("PUT", M_PUT), ("TRACE", M_TRACE)];
    if mask != 0 { mask |= M_OPTIONS; if (mask & M_GET) != 0 { mask |= M_HEAD; } }
    ALLOW.iter().filter(|&&(_, bit)| (mask & bit) != 0).map(|&(name, _)| name).collect::<Vec<_>>().join(", ")
  };
  #[inline]
  fn sub_range(full_path: &str, sub: &str) -> Option<(u32, u32)> => {
    let (base, ptr) = (full_path.as_ptr() as usize, sub.as_ptr() as usize);
    let end = ptr.saturating_add(sub.len());
    (ptr >= base && end <= base.saturating_add(full_path.len())).then(|| Some((u32::try_from(ptr - base).ok()?, u32::try_from(end - base).ok()?))).flatten()
  };
  #[inline]
  fn cow_to_param_val(full_path: &str, s: Cow<'_, str>) -> ParamVal => match s {
    Cow::Borrowed("") => ParamVal::Empty,
    Cow::Borrowed(sub) => sub_range(full_path, sub).map_or_else(|| ParamVal::Owned(sub.to_owned()), |(st, en)| ParamVal::Slice(st, en)),
    Cow::Owned(owned) => ParamVal::Owned(owned),
  };
  #[inline]
  fn insert_sorted[E](vec: &mut Vec<CompiledRoute<E>>, route: CompiledRoute<E>) => match vec.binary_search_by_key(&route.id, |r| r.id) { Ok(i) => vec[i] = route, Err(i) => vec.insert(i, route) };
  #[inline]
  fn remove_sorted[E](vec: &mut Vec<CompiledRoute<E>>, id: u64) -> Option<CompiledRoute<E>> => vec.binary_search_by_key(&id, |r| r.id).ok().map(|i| vec.remove(i));
  #[inline]
  fn is_param_char(b: u8) -> bool => b.is_ascii_alphanumeric() || b == b'_';
  pub(crate) fn prefix_from_path(raw: impl AsRef<str>) -> String => { let rp = RoutePath::new(raw); if rp.as_str() == "/" { String::new() } else { rp.0 } };
}

#[inline]
fn build_route_params(full_path: &str, schema: Option<&Arc<ParamSchema>>, vals: &[&str], wc: Option<Cow<'_, str>>) -> Option<MatchedParams> {
  let schema = schema?;
  let count = schema.names.len().min(vals.len());
  if count <= 4 && !vals[..count].iter().any(|v| v.as_bytes().contains(&b'%')) {
    let wc_slice = match &wc {
      None => Some(NO_WILDCARD),
      Some(Cow::Borrowed("")) => Some((0, 0)),
      Some(Cow::Borrowed(sub)) => sub_range(full_path, sub),
      Some(Cow::Owned(_)) => None,
    };
    if let Some(wildcard) = wc_slice {
      let (mut arr, mut ok) = ([(0u32, 0u32); 4], true);
      for i in 0..count {
        if let Some(r) = sub_range(full_path, vals[i]) {
          arr[i] = r;
        } else {
          ok = false;
          break;
        }
      }
      if ok {
        return Some(MatchedParams { schema: Arc::clone(schema), vals: MatchedVals::Slices { vals: arr, len: count as u8, wildcard }, materialized: OnceLock::new() });
      }
    }
  }
  let wildcard = wc.map(|w| cow_to_param_val(full_path, w));
  let pvals: Box<[ParamVal]> = vals[..count].iter().map(|&v| cow_to_param_val(full_path, if v.as_bytes().contains(&b'%') { http::decode_percent_lenient(v) } else { Cow::Borrowed(v) })).collect();
  Some(MatchedParams { schema: Arc::clone(schema), vals: MatchedVals::General(Box::new((pvals, wildcard))), materialized: OnceLock::new() })
}

#[derive(Clone)]
struct CompiledRoute<E> {
  id: u64,
  method_mask: u16,
  method: String,
  schema: Option<Arc<ParamSchema>>,
  entry: E,
}
#[derive(Clone, Default)]
struct MaskCounts {
  mask: u16,
  counts: [u32; 11],
}
impl MaskCounts {
  fn update(&mut self, bit: u16, add: bool) {
    if let Some(c) = self.counts.get_mut(bit.trailing_zeros() as usize) {
      *c = if add { *c + 1 } else { c.saturating_sub(1) };
      if *c == 0 { self.mask &= !bit } else { self.mask |= bit }
    }
  }
}
#[derive(Clone)]
struct ExactPathEntry<E> {
  bits: MaskCounts,
  routes: Vec<CompiledRoute<E>>,
}

#[derive(Clone, Default)]
enum StatChildren<N> {
  #[default]
  Empty,
  Small(Vec<(Box<str>, N)>),
  Map(RouteMap<Box<str>, N>),
}
impl<N> StatChildren<N> {
  impl_delegators! {
    #[inline]
    fn is_empty(&self) -> bool => match self { Self::Empty => true, Self::Small(v) => v.is_empty(), Self::Map(m) => m.is_empty() };
    #[inline]
    fn get(&self, k: &str) -> Option<&N> => match self { Self::Empty => None, Self::Small(v) => v.iter().find_map(|(ek, n)| (ek.as_ref() == k).then_some(n)), Self::Map(m) => m.get(k) };
    fn get_mut(&mut self, k: &str) -> Option<&mut N> => match self { Self::Empty => None, Self::Small(v) => v.iter_mut().find_map(|(ek, n)| (ek.as_ref() == k).then_some(n)), Self::Map(m) => m.get_mut(k) };
  }
  fn map_children<M>(&self, f: &mut impl FnMut(&N) -> M) -> StatChildren<M> {
    match self {
      Self::Empty => StatChildren::Empty,
      Self::Small(v) => StatChildren::Small(v.iter().map(|(k, c)| (k.clone(), f(c))).collect()),
      Self::Map(m) => StatChildren::Map(m.iter().map(|(k, c)| (k.clone(), f(c))).collect()),
    }
  }
}
impl<N: Default> StatChildren<N> {
  fn get_or_insert(&mut self, k: &str) -> &mut N {
    if let Self::Small(v) = self
      && v.len() >= SMALL_STAT_CAP
      && !v.iter().any(|(ek, _)| ek.as_ref() == k)
    {
      *self = Self::Map(std::mem::take(v).into_iter().collect());
    }
    match self {
      Self::Empty => {
        *self = Self::Small(vec![(Box::from(k), N::default())]);
        let Self::Small(v) = self else { unreachable!() };
        &mut v[0].1
      }
      Self::Small(v) => {
        if let Some(pos) = v.iter().position(|(ek, _)| ek.as_ref() == k) {
          return &mut v[pos].1;
        }
        v.push((Box::from(k), N::default()));
        let last = v.len() - 1;
        &mut v[last].1
      }
      Self::Map(m) => m.entry(Box::from(k)).or_default(),
    }
  }
  fn remove(&mut self, k: &str) {
    match self {
      Self::Empty => {}
      Self::Small(v) => {
        if let Some(pos) = v.iter().position(|(ek, _)| ek.as_ref() == k) {
          v.swap_remove(pos);
          if v.is_empty() {
            *self = Self::Empty;
          }
        }
      }
      Self::Map(m) => {
        m.remove(k);
        if m.is_empty() {
          *self = Self::Empty;
        }
      }
    }
  }
}

#[derive(Clone, PartialEq, Eq)]
struct InlineMatcher {
  prefix: Box<str>,
  seps: Box<[Box<str>]>,
  suffix: Box<str>,
  min_len: usize,
}
impl InlineMatcher {
  fn new(prefix: Box<str>, seps: Box<[Box<str>]>, suffix: Box<str>) -> Self {
    let min_len = prefix.len() + suffix.len() + seps.iter().map(|s| s.len()).sum::<usize>() + seps.len() + 1;
    Self { prefix, seps, suffix, min_len }
  }
  #[inline]
  fn match_seg<'a>(&self, seg: &'a str, cap: &mut ParamCap<'a>) -> bool {
    if seg.len() < self.min_len {
      return false;
    }
    let Some(mut rest) = seg.strip_prefix(self.prefix.as_ref()).and_then(|r| r.strip_suffix(self.suffix.as_ref())) else { return false };
    let saved = cap.len();
    for sep in &self.seps {
      let first_len = match rest.as_bytes().first() {
        Some(&b) if b < 0x80 => 1,
        Some(_) => match rest.chars().next() {
          Some(ch) => ch.len_utf8(),
          None => {
            cap.truncate(saved);
            return false;
          }
        },
        None => {
          cap.truncate(saved);
          return false;
        }
      };
      let rel = match sep.as_bytes() {
        [b] => rest.as_bytes()[first_len..].iter().position(|&c| c == *b),
        _ => rest[first_len..].find(sep.as_ref()),
      };
      let Some(rel) = rel else {
        cap.truncate(saved);
        return false;
      };
      let pos = first_len + rel;
      cap.push(&rest[..pos]);
      rest = &rest[pos + sep.len()..];
    }
    if rest.is_empty() {
      cap.truncate(saved);
      return false;
    }
    cap.push(rest);
    true
  }
}

#[derive(Clone, PartialEq, Eq)]
enum CompiledSeg {
  Static(Box<str>),
  Param,
  Inline(InlineMatcher),
  Wildcard,
}
#[derive(Clone)]
enum ParsedSeg {
  Static(Box<str>),
  Param(Box<str>),
  OptParam(Box<str>),
  Inline(InlineMatcher, Box<[Box<str>]>),
  Wildcard(Option<Box<str>>),
}
impl ParsedSeg {
  fn to_compiled(&self) -> CompiledSeg {
    match self {
      Self::Static(s) => CompiledSeg::Static(s.clone()),
      Self::Param(_) | Self::OptParam(_) => CompiledSeg::Param,
      Self::Inline(m, _) => CompiledSeg::Inline(m.clone()),
      Self::Wildcard(_) => CompiledSeg::Wildcard,
    }
  }
}

fn parse_segment(seg: &str) -> ParsedSeg {
  if let Some(w) = seg.strip_prefix('*') {
    return ParsedSeg::Wildcard((!w.is_empty()).then(|| Box::from(w)));
  }
  if let Some(inner) = seg.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
    if let Some(w) = inner.strip_prefix('*')
      && (w.is_empty() || w.bytes().all(is_param_char))
    {
      return ParsedSeg::Wildcard((!w.is_empty()).then(|| Box::from(w)));
    }
    if let Some(name) = inner.strip_suffix('?')
      && !name.is_empty()
      && name.bytes().all(is_param_char)
    {
      return ParsedSeg::OptParam(Box::from(name));
    }
    if !inner.is_empty() && inner.bytes().all(is_param_char) {
      return ParsedSeg::Param(Box::from(inner));
    }
  }
  if !seg.as_bytes().contains(&b':') {
    return ParsedSeg::Static(Box::from(seg));
  }
  if let Some(rest) = seg.strip_prefix(':') {
    if let Some(name) = rest.strip_suffix('?')
      && !name.is_empty()
      && name.bytes().all(is_param_char)
    {
      return ParsedSeg::OptParam(Box::from(name));
    }
    if !rest.is_empty() && rest.bytes().all(is_param_char) {
      return ParsedSeg::Param(Box::from(rest));
    }
  }
  let (bytes, mut i, mut lit_start, mut prefix, mut seps, mut names) = (seg.as_bytes(), 0usize, 0usize, None::<Box<str>>, Vec::new(), Vec::new());
  while i < bytes.len() {
    if bytes[i] == b':' {
      let start = i + 1;
      let mut end = start;
      while end < bytes.len() && is_param_char(bytes[end]) {
        end += 1;
      }
      if end > start {
        let lit = &seg[lit_start..i];
        if prefix.is_none() {
          prefix = Some(Box::from(lit));
        } else if lit.is_empty() {
          return ParsedSeg::Static(Box::from(seg));
        } else {
          seps.push(Box::from(lit));
        }
        names.push(Box::from(&seg[start..end]));
        (i, lit_start) = (end, end);
        continue;
      }
    }
    i += 1;
  }
  prefix.map_or_else(|| ParsedSeg::Static(Box::from(seg)), |p| ParsedSeg::Inline(InlineMatcher::new(p, seps.into_boxed_slice(), Box::from(&seg[lit_start..])), names.into_boxed_slice()))
}

#[derive(Clone)]
struct CompiledMeta {
  mask: u16,
  prefix: Box<str>,
}
impl Default for CompiledMeta {
  fn default() -> Self {
    Self { mask: 0, prefix: Box::from("") }
  }
}

#[derive(Clone)]
struct RadixNode<E, M> {
  meta: M,
  stat: StatChildren<Self>,
  #[allow(clippy::box_collection)]
  inline: Option<Box<Vec<(InlineMatcher, Self)>>>,
  param: Option<Box<Self>>,
  wc: Vec<CompiledRoute<E>>,
  ids: Vec<CompiledRoute<E>>,
}
impl<E, M: Default> Default for RadixNode<E, M> {
  fn default() -> Self {
    Self { meta: M::default(), stat: StatChildren::Empty, inline: None, param: None, wc: Vec::new(), ids: Vec::new() }
  }
}

type DynamicRadixNode<E> = RadixNode<E, MaskCounts>;
type CompiledNode<E> = RadixNode<E, CompiledMeta>;

impl<E: Clone> DynamicRadixNode<E> {
  fn is_empty(&self) -> bool {
    self.ids.is_empty() && self.wc.is_empty() && self.param.is_none() && self.inline.is_none() && self.stat.is_empty()
  }
  fn insert(&mut self, segs: &[CompiledSeg], route: CompiledRoute<E>) {
    self.meta.update(route.method_mask, true);
    match segs.split_first() {
      None => insert_sorted(&mut self.ids, route),
      Some((CompiledSeg::Wildcard, _)) => insert_sorted(&mut self.wc, route),
      Some((CompiledSeg::Param, rest)) => self.param.get_or_insert_with(Box::default).insert(rest, route),
      Some((CompiledSeg::Inline(matcher), rest)) => {
        let edges = self.inline.get_or_insert_with(|| Box::new(Vec::new()));
        if let Some((_, child)) = edges.iter_mut().find(|(m, _)| m == matcher) {
          child.insert(rest, route);
        } else {
          let mut child = DynamicRadixNode::default();
          child.insert(rest, route);
          edges.push((matcher.clone(), child));
        }
      }
      Some((CompiledSeg::Static(h), rest)) => self.stat.get_or_insert(h).insert(rest, route),
    }
  }
  fn remove(&mut self, segs: &[CompiledSeg], id: u64) -> Option<u16> {
    let removed = match segs.split_first() {
      None => remove_sorted(&mut self.ids, id).map(|r| r.method_mask),
      Some((CompiledSeg::Wildcard, _)) => remove_sorted(&mut self.wc, id).map(|r| r.method_mask),
      Some((CompiledSeg::Param, rest)) => {
        let r = self.param.as_mut().and_then(|p| p.remove(rest, id));
        if r.is_some() && self.param.as_ref().is_some_and(|p| p.is_empty()) {
          self.param = None;
        }
        r
      }
      Some((CompiledSeg::Inline(matcher), rest)) => {
        let r = self.inline.as_mut().and_then(|edges| {
          let pos = edges.iter().position(|(m, _)| m == matcher)?;
          let r = edges[pos].1.remove(rest, id);
          if r.is_some() && edges[pos].1.is_empty() {
            edges.swap_remove(pos);
          }
          r
        });
        if self.inline.as_ref().is_some_and(|v| v.is_empty()) {
          self.inline = None;
        }
        r
      }
      Some((CompiledSeg::Static(h), rest)) => {
        let r = self.stat.get_mut(h).and_then(|c| c.remove(rest, id));
        if r.is_some() && self.stat.get(h).is_some_and(|c| c.is_empty()) {
          self.stat.remove(h);
        }
        r
      }
    };
    if let Some(bit) = removed {
      self.meta.update(bit, false);
    }
    removed
  }
  fn visit_exact_path<'a>(&self, mut path: &'a str, cap: &mut ParamCap<'a>) -> bool {
    let (saved_len, mut node, mut hit) = (cap.len(), self, false);
    loop {
      let Some((h, rest)) = next_seg(path) else {
        hit = !node.ids.is_empty() || !node.wc.is_empty();
        break;
      };
      if !node.wc.is_empty() || node.stat.get(h).is_some_and(|c| c.visit_exact_path(rest, cap)) {
        hit = true;
        break;
      }
      if let Some(ref edges) = node.inline
        && edges.iter().any(|(m, c)| {
          let b = cap.len();
          let ok = m.match_seg(h, cap) && c.visit_exact_path(rest, cap);
          cap.truncate(b);
          ok
        })
      {
        hit = true;
        break;
      }
      if let Some(ref c) = node.param {
        cap.push(h);
        (node, path) = (c, rest);
        continue;
      }
      break;
    }
    cap.truncate(saved_len);
    hit
  }
}

#[inline]
fn strip_prefix_seg<'a>(path: &'a str, prefix: &str) -> Option<&'a str> {
  if let Some(rest) = path.strip_prefix(prefix) {
    return if rest.is_empty() {
      Some("")
    } else if rest.as_bytes()[0] == b'/' {
      Some(&rest[skip_slashes(rest, 1)..])
    } else {
      None
    };
  }
  if !path.contains("//") {
    return None;
  }
  let mut cur = path;
  for seg in prefix.split('/') {
    let (h, rest) = next_seg(cur)?;
    if h != seg {
      return None;
    }
    cur = rest;
  }
  Some(cur)
}

impl<E: Clone> CompiledNode<E> {
  fn from_dynamic(mut node: &DynamicRadixNode<E>) -> Self {
    let mut prefix = String::new();
    while node.ids.is_empty()
      && node.wc.is_empty()
      && node.inline.is_none()
      && node.param.is_none()
      && let StatChildren::Small(ref v) = node.stat
      && v.len() == 1
    {
      if !prefix.is_empty() {
        prefix.push('/');
      }
      prefix.push_str(&v[0].0);
      node = &v[0].1;
    }
    Self {
      meta: CompiledMeta { mask: node.meta.mask, prefix: prefix.into_boxed_str() },
      stat: node.stat.map_children(&mut Self::from_dynamic),
      inline: node.inline.as_ref().map(|v| Box::new(v.iter().map(|(m, c)| (m.clone(), Self::from_dynamic(c))).collect())),
      param: node.param.as_ref().map(|c| Box::new(Self::from_dynamic(c))),
      wc: node.wc.clone(),
      ids: node.ids.clone(),
    }
  }
}
impl<E> CompiledNode<E> {
  fn visit<'a, 's>(&'s self, mut path: &'a str, mask: u16, cap: &mut ParamCap<'a>, on_route: &mut impl FnMut(&'s CompiledRoute<E>, &[&'a str], Option<&'a str>)) {
    let (saved_len, mut node) = (cap.len(), self);
    loop {
      if (node.meta.mask & mask) == 0 {
        break;
      }
      if !node.meta.prefix.is_empty() {
        let Some(rest) = strip_prefix_seg(path, &node.meta.prefix) else { break };
        path = rest;
      }
      let Some((h, rest)) = next_seg(path) else {
        let slice = cap.as_slice();
        node.ids.iter().for_each(|r| on_route(r, slice, None));
        node.wc.iter().for_each(|r| on_route(r, slice, Some("")));
        break;
      };
      let (has_stat, has_inline, has_param, has_wc) = (!node.stat.is_empty(), node.inline.is_some(), node.param.is_some(), !node.wc.is_empty());
      if has_stat && !has_inline && !has_param && !has_wc {
        let Some(c) = node.stat.get(h) else { break };
        (node, path) = (c, rest);
        continue;
      }
      if has_param && !has_stat && !has_inline && !has_wc {
        let Some(ref c) = node.param else { break };
        cap.push(h);
        (node, path) = (c, rest);
        continue;
      }
      if has_stat && let Some(c) = node.stat.get(h) {
        c.visit(rest, mask, cap, on_route);
      }
      if let Some(ref edges) = node.inline {
        for (matcher, c) in edges.iter().filter(|(_, c)| (c.meta.mask & mask) != 0) {
          let before = cap.len();
          if matcher.match_seg(h, cap) {
            c.visit(rest, mask, cap, on_route);
            cap.truncate(before);
          }
        }
      }
      if let Some(ref c) = node.param {
        cap.push(h);
        c.visit(rest, mask, cap, on_route);
        cap.pop();
      }
      if has_wc {
        let slice = cap.as_slice();
        node.wc.iter().for_each(|r| on_route(r, slice, Some(path)));
      }
      break;
    }
    cap.truncate(saved_len);
  }
}

enum ParamCap<'a> {
  Inline { buf: [&'a str; 8], len: usize },
  Heap(Vec<&'a str>),
}
impl<'a> ParamCap<'a> {
  impl_delegators! {
    #[inline] fn new() -> Self => Self::Inline { buf: [""; 8], len: 0 };
    #[inline] fn len(&self) -> usize => match self { Self::Inline { len, .. } => *len, Self::Heap(v) => v.len() };
    #[inline] fn truncate(&mut self, n: usize) => match self { Self::Inline { len, .. } => *len = (*len).min(n), Self::Heap(v) => v.truncate(n) };
    #[inline] fn clear(&mut self) => self.truncate(0);
    #[inline] fn pop(&mut self) => match self { Self::Inline { len, .. } => *len = len.saturating_sub(1), Self::Heap(v) => { let _ = v.pop(); } };
    #[inline] fn as_slice(&self) -> &[&'a str] => match self { Self::Inline { buf, len } => &buf[..*len], Self::Heap(v) => v.as_slice() };
  }
  #[inline]
  fn push(&mut self, seg: &'a str) {
    match self {
      Self::Inline { buf, len } if *len < buf.len() => {
        buf[*len] = seg;
        *len += 1;
      }
      Self::Inline { buf, len } => {
        let mut v = Vec::with_capacity(*len + 4);
        v.extend_from_slice(&buf[..*len]);
        v.push(seg);
        *self = Self::Heap(v);
      }
      Self::Heap(v) => v.push(seg),
    }
  }
}

/// Parameter key-value pair accepted by `Server::url_for` and `Request::url_for`.
pub trait UrlParam {
  fn as_pair(&self) -> (&str, &str);
}
impl<K: AsRef<str>, V: AsRef<str>> UrlParam for (K, V) {
  #[inline]
  fn as_pair(&self) -> (&str, &str) {
    (self.0.as_ref(), self.1.as_ref())
  }
}
impl<K: AsRef<str>, V: AsRef<str>> UrlParam for &(K, V) {
  #[inline]
  fn as_pair(&self) -> (&str, &str) {
    (self.0.as_ref(), self.1.as_ref())
  }
}

#[inline]
fn is_rfc3986_unreserved(b: u8) -> bool {
  b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

fn push_percent_encoded_with_extra(out: &mut String, val: &str, extra: Option<u8>) {
  const HEX: &[u8; 16] = b"0123456789ABCDEF";
  let bytes = val.as_bytes();
  let mut start = 0;
  for (i, &b) in bytes.iter().enumerate() {
    if !is_rfc3986_unreserved(b) || extra == Some(b) {
      if i > start {
        out.push_str(&val[start..i]);
      }
      out.push('%');
      out.push(HEX[(b >> 4) as usize] as char);
      out.push(HEX[(b & 0xf) as usize] as char);
      start = i + 1;
    }
  }
  if start < val.len() {
    out.push_str(&val[start..]);
  }
}

fn push_percent_encoded(out: &mut String, val: &str) {
  push_percent_encoded_with_extra(out, val, None);
}

fn push_segment_param(out: &mut String, val: &str) {
  match val {
    "." => out.push_str("%2E"),
    ".." => out.push_str("%2E%2E"),
    _ => push_percent_encoded(out, val),
  }
}

#[derive(Clone)]
struct NamedRouteTemplate {
  segs: Box<[ParsedSeg]>,
}
impl NamedRouteTemplate {
  fn render(&self, route_name: &str, pairs: &[(&str, &str)]) -> Res<String> {
    let find_param = |key: &str| pairs.iter().rev().find_map(|&(k, v)| (k == key).then_some(v));
    let missing = |p: &str| ServerError::bad_request(format!("missing route parameter '{p}' for route '{route_name}'")).with_code("MISSING_ROUTE_PARAM");
    let invalid = |p: &str| ServerError::bad_request(format!("invalid empty route parameter '{p}' for route '{route_name}'")).with_code("INVALID_ROUTE_PARAM");
    let invalid_reason = |p: &str, reason: &str| ServerError::bad_request(format!("invalid route parameter '{p}' for route '{route_name}': {reason}")).with_code("INVALID_ROUTE_PARAM");
    let mut out = String::with_capacity(self.segs.len().saturating_mul(16).max(1));
    let mut omitted_opt: Option<&str> = None;
    for seg in &self.segs {
      match seg {
        ParsedSeg::Static(s) => {
          out.push('/');
          out.push_str(s);
        }
        ParsedSeg::Param(name) => {
          let val = find_param(name).ok_or_else(|| missing(name))?;
          if val.is_empty() {
            return Err(invalid(name));
          }
          out.push('/');
          push_segment_param(&mut out, val);
        }
        ParsedSeg::OptParam(name) => {
          if let Some(val) = find_param(name).filter(|v| !v.is_empty()) {
            if let Some(earlier) = omitted_opt {
              return Err(invalid_reason(name, &format!("cannot provide optional parameter while earlier optional parameter '{earlier}' is omitted")));
            }
            out.push('/');
            push_segment_param(&mut out, val);
          } else {
            omitted_opt.get_or_insert(name.as_ref());
          }
        }
        ParsedSeg::Inline(matcher, names) => {
          out.push('/');
          out.push_str(&matcher.prefix);
          let single_dot_affix = names.len() == 1 && ((matcher.prefix.as_ref() == "." && matcher.suffix.is_empty()) || (matcher.prefix.is_empty() && matcher.suffix.as_ref() == "."));
          for (idx, name) in names.iter().enumerate() {
            let val = find_param(name).ok_or_else(|| missing(name))?;
            if val.is_empty() {
              return Err(invalid(name));
            }
            let sep = matcher.seps.get(idx);
            let extra = sep.and_then(|s| s.as_bytes().first().copied()).or_else(|| (single_dot_affix && val == ".").then_some(b'.'));
            push_percent_encoded_with_extra(&mut out, val, extra);
            if let Some(sep) = sep {
              out.push_str(sep);
            }
          }
          out.push_str(&matcher.suffix);
        }
        ParsedSeg::Wildcard(name) => {
          let key = name.as_deref().unwrap_or("*");
          let val = find_param(key).ok_or_else(|| missing(key))?;
          let trimmed = val.strip_prefix('/').unwrap_or(val);
          if !trimmed.is_empty() {
            out.push('/');
            for (idx, part) in trimmed.split('/').enumerate() {
              if part.is_empty() {
                return Err(invalid_reason(key, "wildcard value contains an empty path segment"));
              }
              if part == "." || part == ".." {
                return Err(invalid_reason(key, "wildcard value cannot contain '.' or '..' path segments"));
              }
              if idx > 0 {
                out.push('/');
              }
              push_percent_encoded(&mut out, part);
            }
          }
        }
      }
    }
    if out.is_empty() {
      out.push('/');
    }
    Ok(out)
  }
}

#[derive(Clone, Default)]
pub(crate) struct NamedRouteIndex {
  by_name: RouteMap<Box<str>, Arc<NamedRouteTemplate>>,
}
impl NamedRouteIndex {
  pub(crate) fn unknown_route_err(name: &str) -> ServerError {
    ServerError::not_found(format!("unknown route name: '{name}'")).with_code("UNKNOWN_ROUTE")
  }
  pub(crate) fn url_for<I, P>(&self, name: &str, params: I) -> Res<String>
  where
    I: IntoIterator<Item = P>,
    P: UrlParam,
  {
    let tmpl = self.by_name.get(name).ok_or_else(|| Self::unknown_route_err(name))?;
    let owned: Vec<P> = params.into_iter().collect();
    let pairs: Vec<(&str, &str)> = owned.iter().map(UrlParam::as_pair).collect();
    tmpl.render(name, &pairs)
  }
}

#[derive(Clone)]
enum RouteLocation {
  Exact(String),
  Dynamic(Vec<CompiledSeg>),
}
pub(crate) enum RouteLookup<'a, E> {
  Single(&'a E, Option<MatchedParams>),
  Matched(Vec<MatchedEntry<'a, E>>),
  MethodNotAllowed(String),
  OtherMethods(Vec<MatchedEntry<'a, E>>),
  NotFound,
}
#[derive(Clone)]
pub(crate) struct RouteTable<E> {
  exact: RouteMap<String, ExactPathEntry<E>>,
  dynamic_root: DynamicRadixNode<E>,
  dynamic_count: usize,
  all_methods: MaskCounts,
  index: RouteMap<u64, Vec<RouteLocation>>,
  descriptors: BTreeMap<u64, Arc<protocol::RouteDescriptor>>,
  named: RouteMap<Box<str>, Vec<(u64, Arc<NamedRouteTemplate>)>>,
}
impl<E> Default for RouteTable<E> {
  fn default() -> Self {
    Self {
      exact: RouteMap::with_hasher(FastBuildHasher::default()),
      dynamic_root: DynamicRadixNode::default(),
      dynamic_count: 0,
      all_methods: MaskCounts::default(),
      index: RouteMap::with_hasher(FastBuildHasher::default()),
      descriptors: BTreeMap::new(),
      named: RouteMap::with_hasher(FastBuildHasher::default()),
    }
  }
}
impl<E: Clone> RouteTable<E> {
  fn insert_variant(&mut self, id: u64, method_mask: u16, method: String, variant: &[ParsedSeg], entry: E) -> RouteLocation {
    let (mut compiled_segs, mut params, mut wildcard, mut has_wc, mut is_dynamic) = (Vec::with_capacity(variant.len()), Vec::new(), None, false, false);
    for seg in variant {
      compiled_segs.push(seg.to_compiled());
      match seg {
        ParsedSeg::Static(_) => {}
        ParsedSeg::Param(p) | ParsedSeg::OptParam(p) => {
          is_dynamic = true;
          params.push(p.clone());
        }
        ParsedSeg::Inline(_, names) => {
          is_dynamic = true;
          params.extend(names.iter().cloned());
        }
        ParsedSeg::Wildcard(w) => {
          is_dynamic = true;
          has_wc = true;
          wildcard = w.clone();
          break;
        }
      }
    }
    let schema = (is_dynamic && (!params.is_empty() || has_wc)).then(|| Arc::new(ParamSchema { names: params.into_boxed_slice(), wildcard_name: wildcard }));
    let compiled = CompiledRoute { id, method_mask, method, schema, entry };
    if is_dynamic {
      self.dynamic_root.insert(&compiled_segs, compiled);
      self.dynamic_count += 1;
      RouteLocation::Dynamic(compiled_segs)
    } else {
      let key = compiled_segs.iter().filter_map(|s| if let CompiledSeg::Static(st) = s { Some(st.as_ref()) } else { None }).collect::<Vec<_>>().join("/");
      let slot = self.exact.entry(key.clone()).or_insert_with(|| ExactPathEntry { bits: MaskCounts::default(), routes: Vec::new() });
      slot.bits.update(method_mask, true);
      insert_sorted(&mut slot.routes, compiled);
      RouteLocation::Exact(key)
    }
  }
  pub(crate) fn insert(&mut self, id: u64, method: String, pattern: &str, desc: Arc<protocol::RouteDescriptor>, entry: E) {
    let norm = RoutePath::new(pattern).0;
    let (raw_segs, method_mask) = (path_segs(&norm), method_bit(&method));
    let (mut parsed, mut opt_indices) = (Vec::with_capacity(raw_segs.len()), Vec::new());
    for &s in &raw_segs {
      let seg = parse_segment(s);
      let is_wc = matches!(seg, ParsedSeg::Wildcard(_));
      match seg {
        ParsedSeg::OptParam(name) if opt_indices.len() < MAX_OPTIONAL_PARAMS => {
          opt_indices.push(parsed.len());
          parsed.push(ParsedSeg::OptParam(name));
        }
        ParsedSeg::OptParam(name) => parsed.push(ParsedSeg::Param(name)),
        other => parsed.push(other),
      }
      if is_wc {
        break;
      }
    }
    let locs = if opt_indices.is_empty() {
      vec![self.insert_variant(id, method_mask, method, &parsed, entry)]
    } else {
      let (mut seen_shapes, mut locs) = (Vec::new(), Vec::new());
      for bits in (0..(1usize << opt_indices.len())).rev() {
        let (mut variant, mut shape, mut opt_pos) = (Vec::with_capacity(parsed.len()), Vec::with_capacity(parsed.len()), 0usize);
        for (idx, seg) in parsed.iter().enumerate() {
          if opt_pos < opt_indices.len() && opt_indices[opt_pos] == idx {
            let bit = opt_indices.len() - 1 - opt_pos;
            opt_pos += 1;
            if ((bits >> bit) & 1) == 0 {
              continue;
            }
          }
          shape.push(seg.to_compiled());
          variant.push(seg.clone());
        }
        if !seen_shapes.contains(&shape) {
          seen_shapes.push(shape);
          locs.push(self.insert_variant(id, method_mask, method.clone(), &variant, entry.clone()));
        }
      }
      locs
    };
    if let Some(name) = desc.options.name.as_deref().filter(|n| !n.is_empty()) {
      self.named.entry(Box::from(name)).or_default().push((id, Arc::new(NamedRouteTemplate { segs: parsed.into_boxed_slice() })));
    }
    self.all_methods.update(method_mask, true);
    self.index.insert(id, locs);
    self.descriptors.insert(id, desc);
  }
  pub(crate) fn remove(&mut self, id: u64) -> bool {
    let Some(locs) = self.index.remove(&id) else { return false };
    if let Some(desc) = self.descriptors.remove(&id) {
      let protocol::RouteKind::Http { ref method } = desc.kind;
      self.all_methods.update(method_bit(method), false);
      if let Some(name) = desc.options.name.as_deref().filter(|n| !n.is_empty())
        && let Some(entries) = self.named.get_mut(name)
      {
        entries.retain(|(rid, _)| *rid != id);
        if entries.is_empty() {
          self.named.remove(name);
        }
      }
    }
    for loc in locs {
      match loc {
        RouteLocation::Exact(key) => {
          if let Some(slot) = self.exact.get_mut(&key) {
            if let Some(removed) = remove_sorted(&mut slot.routes, id) {
              slot.bits.update(removed.method_mask, false);
            }
            if slot.routes.is_empty() {
              self.exact.remove(&key);
            }
          }
        }
        RouteLocation::Dynamic(segs) => {
          if self.dynamic_root.remove(&segs, id).is_some() {
            self.dynamic_count = self.dynamic_count.saturating_sub(1);
          }
        }
      }
    }
    true
  }
  pub(crate) fn descriptors(&self) -> Vec<protocol::RouteDescriptor> {
    self.descriptors.values().map(|d| (**d).clone()).collect()
  }
  pub(crate) fn compile_snapshot(&self) -> CompiledRouteTable<E> {
    let (mut exact, mut exact_len_mask, mut cap) = (RouteMap::with_capacity_and_hasher(self.exact.len(), FastBuildHasher::default()), 0u64, ParamCap::new());
    for (k, slot) in &self.exact {
      let full_key: Box<str> = if k.is_empty() { Box::from("/") } else { format!("/{k}").into_boxed_str() };
      exact_len_mask |= 1u64 << full_key.len().min(63);
      let has_dynamic_overlap = self.dynamic_count > 0 && {
        cap.clear();
        self.dynamic_root.visit_exact_path(k, &mut cap)
      };
      exact.insert(full_key, CompiledExactEntry { mask: slot.bits.mask, has_dynamic_overlap, routes: slot.routes.clone().into_boxed_slice() });
    }
    let named = (!self.named.is_empty()).then(|| {
      let mut by_name = RouteMap::with_capacity_and_hasher(self.named.len(), FastBuildHasher::default());
      for (name, entries) in &self.named {
        if let Some((_, tmpl)) = entries.last() {
          by_name.insert(name.clone(), Arc::clone(tmpl));
        }
      }
      Arc::new(NamedRouteIndex { by_name })
    });
    CompiledRouteTable {
      exact,
      exact_len_mask,
      dynamic_root: CompiledNode::from_dynamic(&self.dynamic_root),
      dynamic_count: self.dynamic_count,
      all_methods_mask: self.all_methods.mask,
      descriptors: self.descriptors.values().cloned().collect(),
      named,
    }
  }
}

#[derive(Clone)]
struct CompiledExactEntry<E> {
  mask: u16,
  has_dynamic_overlap: bool,
  routes: Box<[CompiledRoute<E>]>,
}

struct HitAcc<'s, E> {
  first: Option<(u64, &'s E, Option<MatchedParams>)>,
  multi: Vec<MatchedEntry<'s, E>>,
}
impl<'s, E> HitAcc<'s, E> {
  #[inline]
  fn new() -> Self {
    Self { first: None, multi: Vec::new() }
  }
  #[inline]
  fn push(&mut self, id: u64, e: &'s E, p: Option<MatchedParams>) {
    if !self.multi.is_empty() {
      self.multi.push((id, e, p.map(Arc::new)));
    } else if let Some((pid, pe, pp)) = self.first.take() {
      if pid == id {
        self.first = Some((pid, pe, pp));
      } else {
        self.multi.extend([(pid, pe, pp.map(Arc::new)), (id, e, p.map(Arc::new))]);
      }
    } else {
      self.first = Some((id, e, p));
    }
  }
  #[inline]
  fn into_lookup(mut self, sort_dedup: bool) -> Option<RouteLookup<'s, E>> {
    if !self.multi.is_empty() {
      if sort_dedup {
        if !self.multi.is_sorted_by_key(|x| x.0) {
          self.multi.sort_by_key(|x| x.0);
        }
        self.multi.dedup_by_key(|x| x.0);
      }
      Some(RouteLookup::Matched(self.multi))
    } else {
      self.first.map(|(_, e, p)| RouteLookup::Single(e, p))
    }
  }
}

#[derive(Clone)]
pub(crate) struct CompiledRouteTable<E> {
  exact: RouteMap<Box<str>, CompiledExactEntry<E>>,
  exact_len_mask: u64,
  dynamic_root: CompiledNode<E>,
  dynamic_count: usize,
  all_methods_mask: u16,
  descriptors: Box<[Arc<protocol::RouteDescriptor>]>,
  named: Option<Arc<NamedRouteIndex>>,
}
impl<E> Default for CompiledRouteTable<E> {
  fn default() -> Self {
    Self {
      exact: RouteMap::with_hasher(FastBuildHasher::default()),
      exact_len_mask: 0,
      dynamic_root: CompiledNode::default(),
      dynamic_count: 0,
      all_methods_mask: 0,
      descriptors: Box::new([]),
      named: None,
    }
  }
}
impl<E> CompiledRouteTable<E> {
  #[inline]
  pub(crate) fn named_index(&self) -> Option<&Arc<NamedRouteIndex>> {
    self.named.as_ref()
  }
  pub(crate) fn url_for<I, P>(&self, name: &str, params: I) -> Res<String>
  where
    I: IntoIterator<Item = P>,
    P: UrlParam,
  {
    match &self.named {
      Some(idx) => idx.url_for(name, params),
      None => Err(NamedRouteIndex::unknown_route_err(name)),
    }
  }
  pub(crate) fn descriptors(&self) -> Vec<protocol::RouteDescriptor> {
    self.descriptors.iter().map(|d| (**d).clone()).collect()
  }
  pub(crate) fn server_allow_header(&self) -> String {
    let mut mask = self.all_methods_mask | M_OPTIONS;
    if (mask & M_ALL) != 0 {
      mask |= M_GET | M_HEAD | M_POST | M_PUT | M_PATCH | M_DELETE | M_OPTIONS;
    }
    format_allow_header_from_mask(mask)
  }
  #[inline]
  fn lookup_exact<'s>(&'s self, path: &str) -> Option<&'s CompiledExactEntry<E>> {
    if self.exact_len_mask == 0 {
      return None;
    }
    if (self.exact_len_mask & (1u64 << path.len().min(63))) != 0
      && let Some(hit) = self.exact.get(path)
    {
      return Some(hit);
    }
    let b = path.as_bytes();
    if b.len() > 1 && b[0] == b'/' && b[b.len() - 1] > b' ' && b[b.len() - 1] != b'/' && !path.contains("//") {
      return None;
    }
    let norm = normalize_rel_path(path);
    if norm.is_empty() {
      return self.exact.get("/");
    }
    let key = format!("/{norm}");
    ((self.exact_len_mask & (1u64 << key.len().min(63))) != 0).then(|| self.exact.get(key.as_str())).flatten()
  }
  fn visit_matching<'a, 's>(
    &'s self, exact_hit: Option<&'s CompiledExactEntry<E>>, paths: (&'a str, &'a str), mask: u16, cap: &mut ParamCap<'a>, pred: impl Fn(&CompiledRoute<E>) -> bool,
    mut on_hit: impl FnMut(u64, &'s E, Option<MatchedParams>),
  ) {
    let (full_path, trimmed) = paths;
    if let Some(ex) = exact_hit
      && (ex.mask & mask) != 0
    {
      for r in ex.routes.iter().filter(|r| pred(r)) {
        on_hit(r.id, &r.entry, None);
      }
    }
    if self.dynamic_count > 0 && (self.dynamic_root.meta.mask & mask) != 0 {
      cap.clear();
      self.dynamic_root.visit(trimmed, mask, cap, &mut |r, cap, wc| {
        if pred(r) {
          on_hit(r.id, &r.entry, build_route_params(full_path, r.schema.as_ref(), cap, wc.map(decode_wildcard)));
        }
      });
    }
  }
  fn collect_other_methods<'a, 's>(
    &'s self, exact_hit: Option<&'s CompiledExactEntry<E>>, path: &'a str, trimmed: &'a str, req_mask: u16, method: &str, cap: &mut ParamCap<'a>,
  ) -> Vec<MatchedEntry<'s, E>> {
    let mut list = Vec::new();
    self.visit_matching(
      exact_hit,
      (path, trimmed),
      !M_ALL,
      cap,
      |r| r.method_mask != M_ALL && !method_matches(r.method_mask, &r.method, req_mask, method),
      |id, e, p| list.push((id, e, p.map(Arc::new))),
    );
    if list.len() > 1 {
      list.sort_by_key(|x| x.0);
      list.dedup_by_key(|x| x.0);
    }
    list
  }
  #[inline]
  fn lookup_other_methods<'s>(other_mask: u16, has_route_check: bool, collect: impl FnOnce() -> Vec<MatchedEntry<'s, E>>) -> RouteLookup<'s, E> {
    if other_mask == 0 {
      RouteLookup::NotFound
    } else if !has_route_check && (other_mask & M_CUSTOM) == 0 {
      RouteLookup::MethodNotAllowed(format_allow_header_from_mask(other_mask))
    } else {
      let list = collect();
      if list.is_empty() { RouteLookup::NotFound } else { RouteLookup::OtherMethods(list) }
    }
  }
  pub(crate) fn lookup<'s>(&'s self, method: &str, path: &str, has_route_check: bool) -> RouteLookup<'s, E> {
    let (req_mask, exact_hit) = (request_match_mask(method), self.lookup_exact(path));
    if let Some(ex) = exact_hit
      && !ex.has_dynamic_overlap
    {
      if (ex.mask & req_mask) != 0 {
        if ex.routes.len() == 1 {
          let r = &ex.routes[0];
          if method_matches(r.method_mask, &r.method, req_mask, method) {
            return RouteLookup::Single(&r.entry, None);
          }
        } else {
          let mut acc = HitAcc::new();
          for r in ex.routes.iter().filter(|r| method_matches(r.method_mask, &r.method, req_mask, method)) {
            acc.push(r.id, &r.entry, None);
          }
          if let Some(hit) = acc.into_lookup(false) {
            return hit;
          }
        }
      }
      return Self::lookup_other_methods(ex.mask & !M_ALL, has_route_check, || {
        ex.routes.iter().filter(|r| r.method_mask != M_ALL && !method_matches(r.method_mask, &r.method, req_mask, method)).map(|r| (r.id, &r.entry, None)).collect()
      });
    }
    let (trimmed, mut cap, mut acc) = (trim_path_slashes(path), ParamCap::new(), HitAcc::new());
    self.visit_matching(exact_hit, (path, trimmed), req_mask, &mut cap, |r| method_matches(r.method_mask, &r.method, req_mask, method), |id, e, p| acc.push(id, e, p));
    if let Some(hit) = acc.into_lookup(true) {
      return hit;
    }
    let mut other_mask = exact_hit.map_or(0, |ex| ex.mask & !M_ALL);
    if self.dynamic_count > 0 && (self.dynamic_root.meta.mask & !M_ALL) != 0 {
      cap.clear();
      self.dynamic_root.visit(trimmed, !M_ALL, &mut cap, &mut |r, _, _| other_mask |= r.method_mask & !M_ALL);
    }
    Self::lookup_other_methods(other_mask, has_route_check, || self.collect_other_methods(exact_hit, path, trimmed, req_mask, method, &mut cap))
  }
  pub(crate) fn other_methods_for_path<'s>(&'s self, method: &str, path: &str) -> Vec<MatchedEntry<'s, E>> {
    let (req_mask, exact_hit) = (request_match_mask(method), self.lookup_exact(path));
    if let Some(ex) = exact_hit
      && !ex.has_dynamic_overlap
    {
      return if (ex.mask & !M_ALL) == 0 {
        Vec::new()
      } else {
        ex.routes.iter().filter(|r| r.method_mask != M_ALL && !method_matches(r.method_mask, &r.method, req_mask, method)).map(|r| (r.id, &r.entry, None)).collect()
      };
    }
    self.collect_other_methods(exact_hit, path, trim_path_slashes(path), req_mask, method, &mut ParamCap::new())
  }
}

#[derive(Clone, Default)]
pub(crate) struct PrefixIndex {
  by_prefix: RouteMap<String, BTreeSet<u64>>,
  entries: RouteMap<u64, String>,
}
impl PrefixIndex {
  pub(crate) fn insert(&mut self, id: u64, prefix: &str) {
    let key = path_segs(&RoutePath::new(prefix).0).join("/");
    self.by_prefix.entry(key.clone()).or_default().insert(id);
    self.entries.insert(id, key);
  }
  pub(crate) fn remove(&mut self, id: u64) {
    if let Some(key) = self.entries.remove(&id)
      && let Some(ids) = self.by_prefix.get_mut(&key)
    {
      ids.remove(&id);
      if ids.is_empty() {
        self.by_prefix.remove(&key);
      }
    }
  }
  pub(crate) fn match_longest_first(&self, path: &str) -> Vec<u64> {
    let norm = normalize_rel_path(path);
    let (mut out, mut cur) = (Vec::new(), norm.as_ref());
    loop {
      if let Some(ids) = self.by_prefix.get(cur) {
        out.extend(ids.iter().rev().copied());
      }
      if cur.is_empty() {
        break;
      }
      cur = cur.rsplit_once('/').map_or("", |(parent, _)| parent);
    }
    out
  }
}

use crate::request::{MatchedParams, MatchedVals, NO_WILDCARD, ParamSchema, ParamVal, ParamVals, RoutePath};
use crate::{http, protocol};
use cordis_core::FastBuildHasher;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, OnceLock};

type RouteMap<K, V> = HashMap<K, V, FastBuildHasher>;

const MAX_OPTIONAL_PARAMS: usize = 4;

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

const SMALL_STAT_CAP: usize = 6;

#[inline]
fn trim_path_slashes(path: &str) -> &str {
  let b = path.as_bytes();
  if !b.is_empty() && b[0] == b'/' && b[b.len() - 1] > b' ' && b[b.len() - 1] != b'/' {
    let mut s = 1usize;
    while s < b.len() && b[s] == b'/' {
      s += 1;
    }
    return &path[s..];
  }
  path.trim().trim_matches('/')
}

impl_delegators! {
  #[inline]
  fn next_seg(s: &str) -> Option<(&str, &str)> => {
    let b = s.as_bytes();
    let mut start = 0usize;
    while start < b.len() && b[start] == b'/' {
      start += 1;
    }
    if start == b.len() {
      return None;
    }
    let rest = &s[start..];
    match rest.as_bytes().iter().position(|&c| c == b'/') {
      Some(i) => {
        let mut r = i + 1;
        let rb = rest.as_bytes();
        while r < rb.len() && rb[r] == b'/' {
          r += 1;
        }
        Some((&rest[..i], &rest[r..]))
      }
      None => Some((rest, "")),
    }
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
    "GET" | "get" => M_GET,
    "HEAD" | "head" => M_HEAD,
    "POST" | "post" => M_POST,
    "PUT" | "put" => M_PUT,
    "PATCH" | "patch" => M_PATCH,
    "DELETE" | "delete" => M_DELETE,
    "OPTIONS" | "options" => M_OPTIONS,
    "TRACE" | "trace" => M_TRACE,
    "CONNECT" | "connect" => M_CONNECT,
    "ALL" | "all" | "*" => M_ALL,
    _ => M_CUSTOM,
  };
  #[inline]
  fn request_match_mask(m: &str) -> u16 => match m {
    "GET" | "get" => M_GET | M_ALL,
    "POST" | "post" => M_POST | M_ALL,
    "HEAD" | "head" => M_HEAD | M_GET | M_ALL,
    "PUT" | "put" => M_PUT | M_ALL,
    "DELETE" | "delete" => M_DELETE | M_ALL,
    "OPTIONS" | "options" => M_OPTIONS | M_ALL,
    "PATCH" | "patch" => M_PATCH | M_ALL,
    "ALL" | "all" => M_ALL,
    _ => method_bit(m) | M_ALL,
  };
  #[inline]
  fn method_matches(em: u16, entry_m: &str, rm: u16, req_m: &str) -> bool => (em & rm) != 0 && (em != M_CUSTOM || entry_m.eq_ignore_ascii_case(req_m));
  fn format_allow_header_from_mask(mut mask: u16) -> String => {
    const ALLOW_METHODS: [(&str, u16); 9] = [("CONNECT", M_CONNECT), ("DELETE", M_DELETE), ("GET", M_GET), ("HEAD", M_HEAD), ("OPTIONS", M_OPTIONS), ("PATCH", M_PATCH), ("POST", M_POST), ("PUT", M_PUT), ("TRACE", M_TRACE)];
    if mask != 0 {
      mask |= M_OPTIONS;
      if (mask & M_GET) != 0 { mask |= M_HEAD; }
    }
    let mut out = String::with_capacity(48);
    for (name, bit) in ALLOW_METHODS {
      if (mask & bit) != 0 {
        if !out.is_empty() { out.push_str(", "); }
        out.push_str(name);
      }
    }
    out
  };
}

#[inline]
fn sub_range(full_path: &str, sub: &str) -> Option<(u32, u32)> {
  let base = full_path.as_ptr() as usize;
  let ptr = sub.as_ptr() as usize;
  let end = ptr.saturating_add(sub.len());
  if ptr >= base && end <= base.saturating_add(full_path.len()) {
    let st = u32::try_from(ptr - base).ok()?;
    let en = u32::try_from(end - base).ok()?;
    return Some((st, en));
  }
  None
}

#[inline]
fn cow_to_param_val(full_path: &str, s: Cow<'_, str>) -> ParamVal {
  match s {
    Cow::Borrowed("") => ParamVal::Empty,
    Cow::Borrowed(sub) => match sub_range(full_path, sub) {
      Some((st, en)) => ParamVal::Slice(st, en),
      None => ParamVal::Owned(sub.to_owned()),
    },
    Cow::Owned(owned) => ParamVal::Owned(owned),
  }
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
      let mut arr = [(0u32, 0u32); 4];
      let mut ok = true;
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
  let pvals = ParamVals::from_iter_exact(
    count,
    vals[..count].iter().map(|&v| {
      let c = if v.as_bytes().contains(&b'%') { http::decode_percent_lenient(v) } else { Cow::Borrowed(v) };
      cow_to_param_val(full_path, c)
    }),
  );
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

#[inline]
fn insert_sorted<E>(vec: &mut Vec<CompiledRoute<E>>, route: CompiledRoute<E>) {
  match vec.binary_search_by_key(&route.id, |r| r.id) {
    Ok(i) => vec[i] = route,
    Err(i) => vec.insert(i, route),
  }
}

#[inline]
fn remove_sorted<E>(vec: &mut Vec<CompiledRoute<E>>, id: u64) -> Option<CompiledRoute<E>> {
  vec.binary_search_by_key(&id, |r| r.id).ok().map(|i| vec.remove(i))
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
enum StatChildren<E> {
  #[default]
  Empty,
  One(Box<str>, Box<DynamicRadixNode<E>>),
  Small(Vec<(Box<str>, DynamicRadixNode<E>)>),
  Map(RouteMap<Box<str>, DynamicRadixNode<E>>),
}
impl<E: Clone> StatChildren<E> {
  #[inline]
  fn is_empty(&self) -> bool {
    match self {
      Self::Empty => true,
      Self::One(..) => false,
      Self::Small(v) => v.is_empty(),
      Self::Map(m) => m.is_empty(),
    }
  }
  #[inline]
  fn get(&self, k: &str) -> Option<&DynamicRadixNode<E>> {
    match self {
      Self::Empty => None,
      Self::One(ek, node) => (ek.as_ref() == k).then_some(node.as_ref()),
      Self::Small(v) => v.iter().find_map(|(ek, node)| (ek.as_ref() == k).then_some(node)),
      Self::Map(m) => m.get(k),
    }
  }
  fn get_mut(&mut self, k: &str) -> Option<&mut DynamicRadixNode<E>> {
    match self {
      Self::Empty => None,
      Self::One(ek, node) => (ek.as_ref() == k).then_some(node.as_mut()),
      Self::Small(v) => v.iter_mut().find_map(|(ek, node)| (ek.as_ref() == k).then_some(node)),
      Self::Map(m) => m.get_mut(k),
    }
  }
  fn get_or_insert(&mut self, k: &str) -> &mut DynamicRadixNode<E> {
    match self {
      Self::Empty => {
        *self = Self::One(Box::from(k), Box::default());
        return match self {
          Self::One(_, node) => node.as_mut(),
          _ => self.get_or_insert(k),
        };
      }
      Self::One(ek, _) if ek.as_ref() == k => {
        return match self {
          Self::One(_, node) => node.as_mut(),
          _ => self.get_or_insert(k),
        };
      }
      Self::One(..) => {
        let prev = std::mem::replace(self, Self::Empty);
        if let Self::One(ek, node) = prev {
          *self = Self::Small(vec![(ek, *node), (Box::from(k), DynamicRadixNode::default())]);
          return match self {
            Self::Small(v) => &mut v[1].1,
            _ => self.get_or_insert(k),
          };
        }
      }
      Self::Small(v) if !v.iter().any(|(ek, _)| ek.as_ref() == k) && v.len() >= SMALL_STAT_CAP => {
        let mut map = RouteMap::with_capacity_and_hasher(v.len() + 2, FastBuildHasher::default());
        for (ek, node) in std::mem::take(v) {
          map.insert(ek, node);
        }
        *self = Self::Map(map);
      }
      _ => {}
    }
    match self {
      Self::Small(v) => {
        if let Some(pos) = v.iter().position(|(ek, _)| ek.as_ref() == k) {
          return &mut v[pos].1;
        }
        v.push((Box::from(k), DynamicRadixNode::default()));
        let last = v.len() - 1;
        &mut v[last].1
      }
      Self::Map(m) => m.entry(Box::from(k)).or_default(),
      _ => self.get_or_insert(k),
    }
  }
  fn remove(&mut self, k: &str) {
    match self {
      Self::Empty => {}
      Self::One(ek, _) => {
        if ek.as_ref() == k {
          *self = Self::Empty;
        }
      }
      Self::Small(v) => {
        if let Some(pos) = v.iter().position(|(ek, _)| ek.as_ref() == k) {
          v.swap_remove(pos);
          if v.is_empty() {
            *self = Self::Empty;
          } else if v.len() == 1
            && let Some((ek, node)) = v.pop()
          {
            *self = Self::One(ek, Box::new(node));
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

#[inline]
fn is_param_char(b: u8) -> bool {
  b.is_ascii_alphanumeric() || b == b'_'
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
    let Some(mut rest) = seg.strip_prefix(self.prefix.as_ref()) else { return false };
    let Some(r) = rest.strip_suffix(self.suffix.as_ref()) else { return false };
    rest = r;
    let saved = cap.len();
    for sep in &self.seps {
      let Some(&first_byte) = rest.as_bytes().first() else {
        cap.truncate(saved);
        return false;
      };
      let first_char_len = if first_byte < 0x80 {
        1
      } else {
        let Some(first_char) = rest.chars().next() else {
          cap.truncate(saved);
          return false;
        };
        first_char.len_utf8()
      };
      let rel = match sep.as_bytes() {
        [sep_byte] => rest.as_bytes()[first_char_len..].iter().position(|&b| b == *sep_byte),
        _ => rest[first_char_len..].find(sep.as_ref()),
      };
      let Some(rel) = rel else {
        cap.truncate(saved);
        return false;
      };
      let pos = first_char_len + rel;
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

fn parse_segment(seg: &str) -> ParsedSeg {
  if let Some(w) = seg.strip_prefix('*') {
    return ParsedSeg::Wildcard((!w.is_empty()).then(|| Box::from(w)));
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
  let bytes = seg.as_bytes();
  let (mut i, mut lit_start) = (0usize, 0usize);
  let (mut prefix, mut seps, mut names) = (None::<Box<str>>, Vec::<Box<str>>::new(), Vec::<Box<str>>::new());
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
        i = end;
        lit_start = end;
        continue;
      }
    }
    i += 1;
  }
  if let Some(prefix) = prefix {
    ParsedSeg::Inline(InlineMatcher::new(prefix, seps.into_boxed_slice(), Box::from(&seg[lit_start..])), names.into_boxed_slice())
  } else {
    ParsedSeg::Static(Box::from(seg))
  }
}

type InlineEdges<E> = Vec<(InlineMatcher, DynamicRadixNode<E>)>;

#[derive(Clone)]
struct DynamicRadixNode<E> {
  bits: MaskCounts,
  stat: StatChildren<E>,
  inline: Option<Box<InlineEdges<E>>>,
  param: Option<Box<DynamicRadixNode<E>>>,
  wc: Vec<CompiledRoute<E>>,
  ids: Vec<CompiledRoute<E>>,
}
impl<E> Default for DynamicRadixNode<E> {
  fn default() -> Self {
    Self { bits: MaskCounts::default(), stat: StatChildren::Empty, inline: None, param: None, wc: Vec::new(), ids: Vec::new() }
  }
}
impl<E: Clone> DynamicRadixNode<E> {
  fn is_empty(&self) -> bool {
    self.ids.is_empty() && self.wc.is_empty() && self.param.is_none() && self.inline.is_none() && self.stat.is_empty()
  }
  fn insert(&mut self, segs: &[CompiledSeg], route: CompiledRoute<E>) {
    self.bits.update(route.method_mask, true);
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
        let mut r = None;
        if let Some(edges) = self.inline.as_mut()
          && let Some(pos) = edges.iter().position(|(m, _)| m == matcher)
        {
          r = edges[pos].1.remove(rest, id);
          if r.is_some() && edges[pos].1.is_empty() {
            edges.swap_remove(pos);
          }
          if edges.is_empty() {
            self.inline = None;
          }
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
      self.bits.update(bit, false);
    }
    removed
  }
  fn visit_exact_path<'a>(&self, mut path: &'a str, cap: &mut ParamCap<'a>) -> bool {
    let saved_len = cap.len();
    let mut node = self;
    let mut hit = false;
    loop {
      let Some((h, rest)) = next_seg(path) else {
        hit = !node.ids.is_empty() || !node.wc.is_empty();
        break;
      };
      if !node.wc.is_empty() {
        hit = true;
        break;
      }
      if let Some(c) = node.stat.get(h)
        && c.visit_exact_path(rest, cap)
      {
        hit = true;
        break;
      }
      if let Some(ref edges) = node.inline {
        for (matcher, c) in edges.iter() {
          let before = cap.len();
          if matcher.match_seg(h, cap) {
            let matched = c.visit_exact_path(rest, cap);
            cap.truncate(before);
            if matched {
              cap.truncate(saved_len);
              return true;
            }
          }
        }
      }
      if let Some(ref c) = node.param {
        cap.push(h);
        node = c;
        path = rest;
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
    if rest.is_empty() {
      return Some("");
    }
    let rb = rest.as_bytes();
    if rb[0] == b'/' {
      let mut i = 1usize;
      while i < rb.len() && rb[i] == b'/' {
        i += 1;
      }
      return Some(&rest[i..]);
    }
    return None;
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

#[derive(Clone, Default)]
enum CompiledStat<E> {
  #[default]
  Empty,
  One(Box<str>, Box<CompiledNode<E>>),
  Small(Box<[(Box<str>, CompiledNode<E>)]>),
  Map(RouteMap<Box<str>, CompiledNode<E>>),
}
impl<E> CompiledStat<E> {
  #[inline]
  fn is_empty(&self) -> bool {
    matches!(self, Self::Empty)
  }
  #[inline]
  fn get(&self, k: &str) -> Option<&CompiledNode<E>> {
    match self {
      Self::Empty => None,
      Self::One(ek, node) => (ek.as_ref() == k).then_some(node.as_ref()),
      Self::Small(v) => v.iter().find_map(|(ek, node)| (ek.as_ref() == k).then_some(node)),
      Self::Map(m) => m.get(k),
    }
  }
}

type CompiledInlineEdges<E> = Box<[(InlineMatcher, CompiledNode<E>)]>;
type MatchedEntry<'a, E> = (u64, &'a E, Option<Arc<MatchedParams>>);

#[derive(Clone)]
struct CompiledNode<E> {
  mask: u16,
  prefix: Box<str>,
  stat: CompiledStat<E>,
  inline: Option<CompiledInlineEdges<E>>,
  param: Option<Box<CompiledNode<E>>>,
  wc: Box<[CompiledRoute<E>]>,
  ids: Box<[CompiledRoute<E>]>,
}
impl<E> Default for CompiledNode<E> {
  fn default() -> Self {
    Self { mask: 0, prefix: Box::from(""), stat: CompiledStat::Empty, inline: None, param: None, wc: Box::new([]), ids: Box::new([]) }
  }
}
impl<E: Clone> CompiledNode<E> {
  fn from_dynamic(mut node: &DynamicRadixNode<E>) -> Self {
    let mut prefix = String::new();
    while node.ids.is_empty() && node.wc.is_empty() && node.inline.is_none() && node.param.is_none() {
      if let StatChildren::One(ref seg, ref child) = node.stat {
        if !prefix.is_empty() {
          prefix.push('/');
        }
        prefix.push_str(seg);
        node = child;
      } else {
        break;
      }
    }
    let stat = match &node.stat {
      StatChildren::Empty => CompiledStat::Empty,
      StatChildren::One(k, c) => CompiledStat::One(k.clone(), Box::new(Self::from_dynamic(c))),
      StatChildren::Small(v) => CompiledStat::Small(v.iter().map(|(k, c)| (k.clone(), Self::from_dynamic(c))).collect()),
      StatChildren::Map(m) => {
        let mut out = RouteMap::with_capacity_and_hasher(m.len(), FastBuildHasher::default());
        for (k, c) in m {
          out.insert(k.clone(), Self::from_dynamic(c));
        }
        CompiledStat::Map(out)
      }
    };
    Self {
      mask: node.bits.mask,
      prefix: prefix.into_boxed_str(),
      stat,
      inline: node.inline.as_ref().map(|v| v.iter().map(|(m, c)| (m.clone(), Self::from_dynamic(c))).collect()),
      param: node.param.as_ref().map(|c| Box::new(Self::from_dynamic(c))),
      wc: node.wc.clone().into_boxed_slice(),
      ids: node.ids.clone().into_boxed_slice(),
    }
  }
}
impl<E> CompiledNode<E> {
  fn visit<'a, 's>(&'s self, mut path: &'a str, mask: u16, cap: &mut ParamCap<'a>, on_route: &mut impl FnMut(&'s CompiledRoute<E>, &[&'a str], Option<&'a str>)) {
    let saved_len = cap.len();
    let mut node = self;
    loop {
      if (node.mask & mask) == 0 {
        break;
      }
      if !node.prefix.is_empty() {
        let Some(rest) = strip_prefix_seg(path, &node.prefix) else { break };
        path = rest;
      }
      let Some((h, rest)) = next_seg(path) else {
        let slice = cap.as_slice();
        for r in &node.ids {
          on_route(r, slice, None);
        }
        for r in &node.wc {
          on_route(r, slice, Some(""));
        }
        break;
      };
      let has_stat = !node.stat.is_empty();
      let has_inline = node.inline.is_some();
      let has_param = node.param.is_some();
      let has_wc = !node.wc.is_empty();
      if has_stat && !has_inline && !has_param && !has_wc {
        let Some(c) = node.stat.get(h) else { break };
        node = c;
        path = rest;
        continue;
      }
      if has_param && !has_stat && !has_inline && !has_wc {
        if let Some(ref c) = node.param {
          cap.push(h);
          node = c;
          path = rest;
          continue;
        }
        break;
      }
      if has_wc && !has_stat && !has_inline && !has_param {
        let slice = cap.as_slice();
        for r in &node.wc {
          on_route(r, slice, Some(path));
        }
        break;
      }
      if has_stat && let Some(c) = node.stat.get(h) {
        c.visit(rest, mask, cap, on_route);
      }
      if let Some(ref edges) = node.inline {
        for (matcher, c) in edges.iter() {
          if (c.mask & mask) == 0 {
            continue;
          }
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
        for r in &node.wc {
          on_route(r, slice, Some(path));
        }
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
  #[inline]
  const fn new() -> Self {
    Self::Inline { buf: [""; 8], len: 0 }
  }
  #[inline]
  fn len(&self) -> usize {
    match self {
      Self::Inline { len, .. } => *len,
      Self::Heap(v) => v.len(),
    }
  }
  #[inline]
  fn truncate(&mut self, new_len: usize) {
    match self {
      Self::Inline { len, .. } => *len = (*len).min(new_len),
      Self::Heap(v) => v.truncate(new_len),
    }
  }
  #[inline]
  fn clear(&mut self) {
    match self {
      Self::Inline { len, .. } => *len = 0,
      Self::Heap(v) => v.clear(),
    }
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
  #[inline]
  fn pop(&mut self) {
    match self {
      Self::Inline { len, .. } => *len = len.saturating_sub(1),
      Self::Heap(v) => {
        let _ = v.pop();
      }
    }
  }
  #[inline]
  fn as_slice(&self) -> &[&'a str] {
    match self {
      Self::Inline { buf, len } => &buf[..*len],
      Self::Heap(v) => v.as_slice(),
    }
  }
}

#[derive(Clone)]
enum RouteLocation {
  Exact(String),
  Dynamic(Vec<CompiledSeg>),
}
pub(crate) enum RouteLookup<'a, E> {
  Single(&'a E, Option<MatchedParams>),
  Matched(Vec<(u64, &'a E, Option<Arc<MatchedParams>>)>),
  MethodNotAllowed(String),
  OtherMethods(Vec<(u64, &'a E, Option<Arc<MatchedParams>>)>),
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
    }
  }
}
impl<E: Clone> RouteTable<E> {
  fn insert_variant(&mut self, id: u64, method_mask: u16, method: String, variant: &[ParsedSeg], entry: E) -> RouteLocation {
    let (mut compiled_segs, mut params, mut wildcard, mut has_wc, mut is_dynamic) = (Vec::with_capacity(variant.len()), Vec::<Box<str>>::new(), None::<Box<str>>, false, false);
    for seg in variant {
      match seg {
        ParsedSeg::Static(s) => compiled_segs.push(CompiledSeg::Static(s.clone())),
        ParsedSeg::Param(p) | ParsedSeg::OptParam(p) => {
          is_dynamic = true;
          params.push(p.clone());
          compiled_segs.push(CompiledSeg::Param);
        }
        ParsedSeg::Inline(matcher, names) => {
          is_dynamic = true;
          params.extend(names.iter().cloned());
          compiled_segs.push(CompiledSeg::Inline(matcher.clone()));
        }
        ParsedSeg::Wildcard(w) => {
          is_dynamic = true;
          has_wc = true;
          wildcard = w.clone();
          compiled_segs.push(CompiledSeg::Wildcard);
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
      let key = compiled_segs
        .iter()
        .filter_map(|s| match s {
          CompiledSeg::Static(st) => Some(st.as_ref()),
          _ => None,
        })
        .collect::<Vec<_>>()
        .join("/");
      let slot = self.exact.entry(key.clone()).or_insert_with(|| ExactPathEntry { bits: MaskCounts::default(), routes: Vec::new() });
      slot.bits.update(method_mask, true);
      insert_sorted(&mut slot.routes, compiled);
      RouteLocation::Exact(key)
    }
  }
  pub(crate) fn insert(&mut self, id: u64, method: String, pattern: &str, desc: Arc<protocol::RouteDescriptor>, entry: E) {
    let norm = RoutePath::new(pattern).0;
    let raw_segs = path_segs(&norm);
    let method_mask = method_bit(&method);
    let mut parsed = Vec::with_capacity(raw_segs.len());
    let mut opt_indices = Vec::new();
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
      let mut seen_shapes: Vec<Vec<CompiledSeg>> = Vec::new();
      let mut locs = Vec::new();
      let total = 1usize << opt_indices.len();
      // Include-first order so consecutive optional segments bind left-to-right.
      for bits in (0..total).rev() {
        let mut variant = Vec::with_capacity(parsed.len());
        let mut shape = Vec::with_capacity(parsed.len());
        let mut opt_pos = 0usize;
        for (idx, seg) in parsed.iter().enumerate() {
          if opt_pos < opt_indices.len() && opt_indices[opt_pos] == idx {
            let bit = opt_indices.len() - 1 - opt_pos;
            opt_pos += 1;
            if ((bits >> bit) & 1) == 0 {
              continue;
            }
          }
          let cs = match seg {
            ParsedSeg::Static(s) => CompiledSeg::Static(s.clone()),
            ParsedSeg::Param(_) | ParsedSeg::OptParam(_) => CompiledSeg::Param,
            ParsedSeg::Inline(m, _) => CompiledSeg::Inline(m.clone()),
            ParsedSeg::Wildcard(_) => CompiledSeg::Wildcard,
          };
          shape.push(cs);
          variant.push(seg.clone());
        }
        if seen_shapes.contains(&shape) {
          continue;
        }
        seen_shapes.push(shape);
        locs.push(self.insert_variant(id, method_mask, method.clone(), &variant, entry.clone()));
      }
      locs
    };
    self.all_methods.update(method_mask, true);
    self.index.insert(id, locs);
    self.descriptors.insert(id, desc);
  }
  pub(crate) fn remove(&mut self, id: u64) -> bool {
    let Some(locs) = self.index.remove(&id) else { return false };
    if let Some(desc) = self.descriptors.remove(&id) {
      let protocol::RouteKind::Http { ref method } = desc.kind;
      self.all_methods.update(method_bit(method), false);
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
    let mut exact = RouteMap::with_capacity_and_hasher(self.exact.len(), FastBuildHasher::default());
    let mut exact_len_mask = 0u64;
    let mut cap = ParamCap::new();
    for (k, slot) in &self.exact {
      let full_key: Box<str> = if k.is_empty() { Box::from("/") } else { format!("/{k}").into_boxed_str() };
      exact_len_mask |= 1u64 << full_key.len().min(63);
      let has_dynamic_overlap = self.dynamic_count > 0 && {
        cap.clear();
        self.dynamic_root.visit_exact_path(k, &mut cap)
      };
      exact.insert(full_key, CompiledExactEntry { mask: slot.bits.mask, has_dynamic_overlap, routes: slot.routes.clone().into_boxed_slice() });
    }
    CompiledRouteTable {
      exact,
      exact_len_mask,
      dynamic_root: CompiledNode::from_dynamic(&self.dynamic_root),
      dynamic_count: self.dynamic_count,
      all_methods_mask: self.all_methods.mask,
      descriptors: self.descriptors.values().cloned().collect(),
    }
  }
}

#[derive(Clone)]
struct CompiledExactEntry<E> {
  mask: u16,
  has_dynamic_overlap: bool,
  routes: Box<[CompiledRoute<E>]>,
}

#[derive(Clone)]
pub(crate) struct CompiledRouteTable<E> {
  exact: RouteMap<Box<str>, CompiledExactEntry<E>>,
  exact_len_mask: u64,
  dynamic_root: CompiledNode<E>,
  dynamic_count: usize,
  all_methods_mask: u16,
  descriptors: Box<[Arc<protocol::RouteDescriptor>]>,
}
impl<E> Default for CompiledRouteTable<E> {
  fn default() -> Self {
    Self { exact: RouteMap::with_hasher(FastBuildHasher::default()), exact_len_mask: 0, dynamic_root: CompiledNode::default(), dynamic_count: 0, all_methods_mask: 0, descriptors: Box::new([]) }
  }
}
impl<E> CompiledRouteTable<E> {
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
    if (self.exact_len_mask & (1u64 << key.len().min(63))) != 0 { self.exact.get(key.as_str()) } else { None }
  }
  fn visit_matching<'a, 's>(
    &'s self, exact_hit: Option<&'s CompiledExactEntry<E>>, paths: (&'a str, &'a str), mask: u16, cap: &mut ParamCap<'a>, pred: impl Fn(&CompiledRoute<E>) -> bool,
    mut on_hit: impl FnMut(u64, &'s E, Option<MatchedParams>),
  ) {
    let (full_path, trimmed) = paths;
    if let Some(ex) = exact_hit
      && (ex.mask & mask) != 0
    {
      for r in &ex.routes {
        if pred(r) {
          on_hit(r.id, &r.entry, None);
        }
      }
    }
    if self.dynamic_count > 0 && (self.dynamic_root.mask & mask) != 0 {
      cap.clear();
      self.dynamic_root.visit(trimmed, mask, cap, &mut |r, cap, wc| {
        if pred(r) {
          on_hit(r.id, &r.entry, build_route_params(full_path, r.schema.as_ref(), cap, wc.map(decode_wildcard)));
        }
      });
    }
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
    let req_mask = request_match_mask(method);
    let exact_hit = self.lookup_exact(path);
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
          let (mut first, mut multi): (Option<&'s E>, Vec<MatchedEntry<'s, E>>) = (None, Vec::new());
          let mut first_id = 0u64;
          for r in &ex.routes {
            if method_matches(r.method_mask, &r.method, req_mask, method) {
              if !multi.is_empty() {
                multi.push((r.id, &r.entry, None));
              } else if let Some(pe) = first.take() {
                multi.extend([(first_id, pe, None), (r.id, &r.entry, None)]);
              } else {
                first = Some(&r.entry);
                first_id = r.id;
              }
            }
          }
          if !multi.is_empty() {
            return RouteLookup::Matched(multi);
          }
          if let Some(e) = first {
            return RouteLookup::Single(e, None);
          }
        }
      }
      return Self::lookup_other_methods(ex.mask & !M_ALL, has_route_check, || {
        ex.routes.iter().filter(|r| r.method_mask != M_ALL && !method_matches(r.method_mask, &r.method, req_mask, method)).map(|r| (r.id, &r.entry, None)).collect()
      });
    }
    let trimmed = trim_path_slashes(path);
    let (mut cap, mut first, mut multi): (_, Option<(u64, &'s E, Option<MatchedParams>)>, _) = (ParamCap::new(), None, Vec::new());
    self.visit_matching(
      exact_hit,
      (path, trimmed),
      req_mask,
      &mut cap,
      |r| method_matches(r.method_mask, &r.method, req_mask, method),
      |id, e, p| {
        if !multi.is_empty() {
          multi.push((id, e, p.map(Arc::new)));
        } else if let Some((pid, pe, pp)) = first.take() {
          if pid == id {
            first = Some((pid, pe, pp));
          } else {
            multi.extend([(pid, pe, pp.map(Arc::new)), (id, e, p.map(Arc::new))]);
          }
        } else {
          first = Some((id, e, p));
        }
      },
    );
    if !multi.is_empty() {
      if !multi.is_sorted_by_key(|x| x.0) {
        multi.sort_by_key(|x| x.0);
      }
      multi.dedup_by_key(|x| x.0);
      return RouteLookup::Matched(multi);
    }
    if let Some((_, e, p)) = first {
      return RouteLookup::Single(e, p);
    }
    let mut other_mask = exact_hit.map_or(0, |ex| ex.mask & !M_ALL);
    if self.dynamic_count > 0 && (self.dynamic_root.mask & !M_ALL) != 0 {
      cap.clear();
      self.dynamic_root.visit(trimmed, !M_ALL, &mut cap, &mut |r, _, _| other_mask |= r.method_mask & !M_ALL);
    }
    Self::lookup_other_methods(other_mask, has_route_check, || {
      let mut list = Vec::new();
      self.visit_matching(
        exact_hit,
        (path, trimmed),
        !M_ALL,
        &mut cap,
        |r| r.method_mask != M_ALL && !method_matches(r.method_mask, &r.method, req_mask, method),
        |id, e, p| list.push((id, e, p.map(Arc::new))),
      );
      if list.len() > 1 {
        list.sort_by_key(|x| x.0);
        list.dedup_by_key(|x| x.0);
      }
      list
    })
  }
  pub(crate) fn other_methods_for_path<'s>(&'s self, method: &str, path: &str) -> Vec<MatchedEntry<'s, E>> {
    let req_mask = request_match_mask(method);
    let exact_hit = self.lookup_exact(path);
    if let Some(ex) = exact_hit
      && !ex.has_dynamic_overlap
    {
      if (ex.mask & !M_ALL) == 0 {
        return Vec::new();
      }
      return ex.routes.iter().filter(|r| r.method_mask != M_ALL && !method_matches(r.method_mask, &r.method, req_mask, method)).map(|r| (r.id, &r.entry, None)).collect();
    }
    let trimmed = trim_path_slashes(path);
    let mut cap = ParamCap::new();
    let mut list = Vec::new();
    self.visit_matching(
      exact_hit,
      (path, trimmed),
      !M_ALL,
      &mut cap,
      |r| r.method_mask != M_ALL && !method_matches(r.method_mask, &r.method, req_mask, method),
      |id, e, p| list.push((id, e, p.map(Arc::new))),
    );
    if list.len() > 1 {
      list.sort_by_key(|x| x.0);
      list.dedup_by_key(|x| x.0);
    }
    list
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

pub(crate) fn prefix_from_path(raw: impl AsRef<str>) -> String {
  let rp = RoutePath::new(raw);
  if rp.as_str() == "/" { String::new() } else { rp.0 }
}

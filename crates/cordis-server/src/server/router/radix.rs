use crate::runtime::request::{MatchedParams, ParamSchema, RoutePath};
use crate::{Res, ServerError, http};
use cordis_core::FastBuildHasher;
use cordis_integrity::find_byte_swar as find_byte;
use std::collections::HashMap;
use std::{borrow::Cow, sync::Arc};

pub(super) type RouteMap<K, V> = HashMap<K, V, FastBuildHasher>;
pub(super) type MatchedEntry<'a, E> = (u64, &'a E, Option<MatchedParams>);
pub(super) const MAX_OPTIONAL_PARAMS: usize = 4;

pub(super) struct CapBuf<'a>(crate::InlineBuf<&'a str, 8>);
impl<'a> CapBuf<'a> {
  #[inline]
  pub(super) const fn new() -> Self {
    Self(crate::InlineBuf::new(""))
  }
  #[inline]
  fn len(&self) -> usize {
    self.0.len()
  }
  #[inline]
  fn push(&mut self, s: &'a str) {
    self.0.push(s);
  }
  #[inline]
  fn truncate(&mut self, n: usize) {
    self.0.truncate(n);
  }
  #[inline]
  pub(super) fn clear(&mut self) {
    self.0.clear();
  }
  #[inline]
  fn as_slice(&self) -> &[&'a str] {
    self.0.as_slice()
  }
}
pub(super) const M_GET: u16 = 1 << 0;
pub(super) const M_HEAD: u16 = 1 << 1;
pub(super) const M_POST: u16 = 1 << 2;
pub(super) const M_PUT: u16 = 1 << 3;
pub(super) const M_PATCH: u16 = 1 << 4;
pub(super) const M_DELETE: u16 = 1 << 5;
pub(super) const M_OPTIONS: u16 = 1 << 6;
const M_TRACE: u16 = 1 << 7;
const M_CONNECT: u16 = 1 << 8;
pub(super) const M_ALL: u16 = 1 << 9;
pub(super) const M_CUSTOM: u16 = 1 << 10;

#[inline]
fn skip_slashes(s: &str, mut i: usize) -> usize {
  let b = s.as_bytes();
  while i < b.len() && b[i] == b'/' {
    i += 1;
  }
  i
}
#[inline]
pub(super) fn trim_path_slashes(path: &str) -> &str {
  let b = path.as_bytes();
  if !b.is_empty() && b[0] == b'/' && b[b.len() - 1] > b' ' && b[b.len() - 1] != b'/' {
    let r = &path[1..];
    if r.as_bytes().first() == Some(&b'/') { &r[skip_slashes(r, 1)..] } else { r }
  } else {
    path.trim().trim_matches('/')
  }
}
#[inline]
fn next_seg(s: &str) -> Option<(&str, &str)> {
  let rest = if s.as_bytes().first() == Some(&b'/') { &s[skip_slashes(s, 1)..] } else { s };
  (!rest.is_empty()).then(|| {
    find_byte(rest.as_bytes(), b'/').map_or((rest, ""), |i| {
      let tail = &rest[i + 1..];
      (&rest[..i], if tail.as_bytes().first() == Some(&b'/') { &tail[skip_slashes(tail, 1)..] } else { tail })
    })
  })
}
pub(super) fn path_segs(raw: &str) -> Vec<&str> {
  raw.trim().trim_matches('/').split('/').filter(|s| !s.is_empty()).collect()
}
pub(super) fn normalize_trimmed(t: &str) -> Cow<'_, str> {
  if t.contains("//") { Cow::Owned(path_segs(t).join("/")) } else { Cow::Borrowed(t) }
}
pub(super) fn decode_wildcard(remaining: &str) -> Cow<'_, str> {
  match normalize_trimmed(remaining) {
    n if !n.as_bytes().contains(&b'%') => n,
    Cow::Borrowed(s) => http::decode_percent_lenient(s),
    Cow::Owned(s) => Cow::Owned(http::decode_percent_lenient(&s).into_owned()),
  }
}
#[inline]
pub(super) fn request_match_mask(m: &str) -> u16 {
  match method_bit(m) {
    M_HEAD => M_HEAD | M_GET | M_ALL,
    b => b | M_ALL,
  }
}
#[inline]
pub(super) fn method_matches(em: u16, entry_m: &str, rm: u16, req_m: &str) -> bool {
  (em & rm) != 0 && (em != M_CUSTOM || entry_m.eq_ignore_ascii_case(req_m))
}
pub(super) fn insert_sorted<E>(vec: &mut Vec<CompiledRoute<E>>, route: CompiledRoute<E>) {
  match vec.binary_search_by_key(&route.id, |r| r.id) {
    Ok(i) => vec[i] = route,
    Err(i) => vec.insert(i, route),
  }
}
pub(super) fn remove_sorted<E>(vec: &mut Vec<CompiledRoute<E>>, id: u64) -> Option<CompiledRoute<E>> {
  vec.binary_search_by_key(&id, |r| r.id).ok().map(|i| vec.remove(i))
}
pub(crate) fn prefix_from_path(raw: impl AsRef<str>) -> String {
  let rp = RoutePath::new(raw);
  if rp.as_str() == "/" { String::new() } else { rp.0 }
}

#[inline]
pub(super) fn method_bit(m: &str) -> u16 {
  match m {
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
  }
}
pub(super) fn format_allow_header_from_mask(mut mask: u16) -> Cow<'static, str> {
  const ALLOW: [(&str, u16); 9] =
    [("CONNECT", M_CONNECT), ("DELETE", M_DELETE), ("GET", M_GET), ("HEAD", M_HEAD), ("OPTIONS", M_OPTIONS), ("PATCH", M_PATCH), ("POST", M_POST), ("PUT", M_PUT), ("TRACE", M_TRACE)];
  bail_if!(mask == 0, Cow::Borrowed(""));
  mask |= M_OPTIONS | if (mask & M_GET) != 0 { M_HEAD } else { 0 };
  match mask & 0x1ff {
    x if x == (M_GET | M_HEAD | M_OPTIONS) => Cow::Borrowed("GET, HEAD, OPTIONS"),
    x if x == (M_POST | M_OPTIONS) => Cow::Borrowed("OPTIONS, POST"),
    x if x == (M_GET | M_HEAD | M_POST | M_OPTIONS) => Cow::Borrowed("GET, HEAD, OPTIONS, POST"),
    x if x == M_OPTIONS => Cow::Borrowed("OPTIONS"),
    _ => Cow::Owned(ALLOW.iter().filter(|(_, b)| (mask & *b) != 0).map(|(n, _)| *n).collect::<Vec<_>>().join(", ")),
  }
}
#[derive(Clone)]
pub(super) struct CompiledRoute<E> {
  pub(super) id: u64,
  pub(super) method_mask: u16,
  pub(super) method: String,
  pub(super) schema: Option<Arc<ParamSchema>>,
  pub(super) entry: E,
}
#[derive(Clone, Default)]
pub(super) struct MaskCounts {
  pub(super) mask: u16,
  counts: [u32; 11],
}
impl MaskCounts {
  pub(super) fn update(&mut self, bit: u16, add: bool) {
    if let Some(c) = self.counts.get_mut(bit.trailing_zeros() as usize) {
      *c = if add { *c + 1 } else { c.saturating_sub(1) };
      if *c == 0 { self.mask &= !bit } else { self.mask |= bit }
    }
  }
}
#[derive(Clone)]
pub(super) struct ExactPathEntry<E> {
  pub(super) bits: MaskCounts,
  pub(super) routes: Vec<CompiledRoute<E>>,
}
trait CapSink<'a> {
  fn save(&self) -> usize;
  fn push(&mut self, s: &'a str);
  fn restore(&mut self, saved: usize);
}
impl<'a> CapSink<'a> for CapBuf<'a> {
  #[inline(always)]
  fn save(&self) -> usize {
    self.len()
  }
  #[inline(always)]
  fn push(&mut self, s: &'a str) {
    CapBuf::push(self, s);
  }
  #[inline(always)]
  fn restore(&mut self, saved: usize) {
    self.truncate(saved);
  }
}
struct NoCap;
impl<'a> CapSink<'a> for NoCap {
  #[inline(always)]
  fn save(&self) -> usize {
    0
  }
  #[inline(always)]
  fn push(&mut self, _s: &'a str) {}
  #[inline(always)]
  fn restore(&mut self, _saved: usize) {}
}

#[derive(Clone, PartialEq, Eq)]
pub(super) struct InlineMatcher {
  prefix: Box<str>,
  seps: Box<[Box<str>]>,
  suffix: Box<str>,
  min_len: usize,
}
impl InlineMatcher {
  fn new(prefix: Box<str>, seps: Box<[Box<str>]>, suffix: Box<str>) -> Self {
    Self { min_len: prefix.len() + suffix.len() + seps.iter().map(|s| s.len()).sum::<usize>() + seps.len() + 1, prefix, seps, suffix }
  }
  #[inline(always)]
  fn match_with<'a>(&self, seg: &'a str, cap: &mut impl CapSink<'a>) -> bool {
    let Some(mut rest) = (seg.len() >= self.min_len).then(|| seg.strip_prefix(self.prefix.as_ref()).and_then(|r| r.strip_suffix(self.suffix.as_ref()))).flatten() else { return false };
    let saved = cap.save();
    for sep in &self.seps {
      let fl = rest.as_bytes().first().map_or(0, |&b| if b < 0x80 { 1 } else { rest.chars().next().map_or(0, char::len_utf8) });
      let rel = (fl > 0)
        .then(|| match sep.as_bytes() {
          [b] => find_byte(&rest.as_bytes()[fl..], *b),
          _ => rest[fl..].find(sep.as_ref()),
        })
        .flatten();
      let Some(rel) = rel else {
        cap.restore(saved);
        return false;
      };
      cap.push(&rest[..fl + rel]);
      rest = &rest[fl + rel + sep.len()..];
    }
    bail_if!(rest.is_empty(), {
      cap.restore(saved);
      false
    });
    cap.push(rest);
    true
  }
  #[inline]
  fn match_seg<'a>(&self, seg: &'a str, cap: &mut CapBuf<'a>) -> bool {
    self.match_with(seg, cap)
  }
  #[inline]
  fn matches_no_cap(&self, seg: &str) -> bool {
    self.match_with(seg, &mut NoCap)
  }
}
#[derive(Clone, PartialEq, Eq)]
pub(super) enum CompiledSeg {
  Static(Box<str>),
  Param,
  Inline(InlineMatcher),
  Wildcard,
}
#[derive(Clone)]
pub(super) enum ParsedSeg {
  Static(Box<str>),
  Param(Box<str>),
  OptParam(Box<str>),
  Inline(InlineMatcher, Box<[Box<str>]>),
  Wildcard(Option<Box<str>>),
}
impl ParsedSeg {
  pub(super) fn to_compiled(&self) -> CompiledSeg {
    match self {
      Self::Static(s) => CompiledSeg::Static(s.clone()),
      Self::Param(_) | Self::OptParam(_) => CompiledSeg::Param,
      Self::Inline(m, _) => CompiledSeg::Inline(m.clone()),
      Self::Wildcard(_) => CompiledSeg::Wildcard,
    }
  }
}
pub(super) fn parse_segment(seg: &str) -> ParsedSeg {
  let is_pc = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
  let is_ident = |s: &str| !s.is_empty() && s.bytes().all(is_pc);
  let parse_param = |s: &str| s.strip_suffix('?').filter(|n| is_ident(n)).map(|n| ParsedSeg::OptParam(Box::from(n))).or_else(|| is_ident(s).then(|| ParsedSeg::Param(Box::from(s))));
  let direct = seg
    .strip_prefix('*')
    .map(|w| ParsedSeg::Wildcard((!w.is_empty()).then(|| Box::from(w))))
    .or_else(|| {
      let inner = seg.strip_prefix('{')?.strip_suffix('}')?;
      inner.strip_prefix('*').filter(|w| w.is_empty() || w.bytes().all(is_pc)).map(|w| ParsedSeg::Wildcard((!w.is_empty()).then(|| Box::from(w)))).or_else(|| parse_param(inner))
    })
    .or_else(|| seg.strip_prefix(':').and_then(parse_param));
  if let Some(p) = direct {
    return p;
  }
  let (bytes, mut i, mut lit_start, mut prefix, mut seps, mut names) = (seg.as_bytes(), 0, 0, None::<Box<str>>, Vec::new(), Vec::new());
  while i < bytes.len() {
    if bytes[i] == b':' {
      let end = bytes[i + 1..].iter().take_while(|&&b| is_pc(b)).count() + i + 1;
      if end > i + 1 {
        let lit = &seg[lit_start..i];
        if prefix.is_none() {
          prefix = Some(Box::from(lit));
        } else if lit.is_empty() {
          return ParsedSeg::Static(Box::from(seg));
        } else {
          seps.push(Box::from(lit));
        }
        names.push(Box::from(&seg[i + 1..end]));
        (i, lit_start) = (end, end);
        continue;
      }
    }
    i += 1;
  }
  prefix.map_or_else(|| ParsedSeg::Static(Box::from(seg)), |p| ParsedSeg::Inline(InlineMatcher::new(p, seps.into_boxed_slice(), Box::from(&seg[lit_start..])), names.into_boxed_slice()))
}
#[derive(Clone, Default)]
pub(super) struct CompiledMeta {
  pub(super) mask: u16,
  prefix: Box<str>,
}
#[derive(Clone)]
pub(super) struct RadixNode<E, M> {
  pub(super) meta: M,
  stat: RouteMap<Box<str>, Self>,
  inline: Vec<(InlineMatcher, Self)>,
  param: Option<Box<Self>>,
  wc: Vec<CompiledRoute<E>>,
  ids: Vec<CompiledRoute<E>>,
}
impl<E, M: Default> Default for RadixNode<E, M> {
  fn default() -> Self {
    Self { meta: M::default(), stat: RouteMap::default(), inline: Vec::new(), param: None, wc: Vec::new(), ids: Vec::new() }
  }
}
pub(super) type DynamicRadixNode<E> = RadixNode<E, MaskCounts>;
pub(super) type CompiledNode<E> = RadixNode<E, CompiledMeta>;
impl<E: Clone> DynamicRadixNode<E> {
  fn is_empty(&self) -> bool {
    self.ids.is_empty() && self.wc.is_empty() && self.param.is_none() && self.inline.is_empty() && self.stat.is_empty()
  }
  pub(super) fn insert(&mut self, segs: &[CompiledSeg], route: CompiledRoute<E>) {
    self.meta.update(route.method_mask, true);
    match segs.split_first() {
      None => insert_sorted(&mut self.ids, route),
      Some((CompiledSeg::Wildcard, _)) => insert_sorted(&mut self.wc, route),
      Some((CompiledSeg::Param, rest)) => self.param.get_or_insert_with(Box::default).insert(rest, route),
      Some((CompiledSeg::Inline(matcher), rest)) => {
        if let Some((_, c)) = self.inline.iter_mut().find(|(m, _)| m == matcher) {
          c.insert(rest, route);
        } else {
          let mut child = Self::default();
          child.insert(rest, route);
          self.inline.push((matcher.clone(), child));
        }
      }
      Some((CompiledSeg::Static(h), rest)) => self.stat.entry(h.clone()).or_default().insert(rest, route),
    }
  }
  pub(super) fn remove(&mut self, segs: &[CompiledSeg], id: u64) -> Option<u16> {
    let removed = match segs.split_first() {
      None => remove_sorted(&mut self.ids, id).map(|r| r.method_mask),
      Some((CompiledSeg::Wildcard, _)) => remove_sorted(&mut self.wc, id).map(|r| r.method_mask),
      Some((CompiledSeg::Param, rest)) => {
        let r = self.param.as_mut()?.remove(rest, id)?;
        self.param.as_deref().is_some_and(Self::is_empty).then(|| self.param = None);
        Some(r)
      }
      Some((CompiledSeg::Inline(matcher), rest)) => {
        let pos = self.inline.iter().position(|(m, _)| m == matcher)?;
        let r = self.inline[pos].1.remove(rest, id)?;
        self.inline[pos].1.is_empty().then(|| self.inline.swap_remove(pos));
        Some(r)
      }
      Some((CompiledSeg::Static(h), rest)) => {
        let r = self.stat.get_mut(h.as_ref())?.remove(rest, id)?;
        self.stat.get(h.as_ref()).is_some_and(Self::is_empty).then(|| self.stat.remove(h.as_ref()));
        Some(r)
      }
    };
    removed.inspect(|&bit| self.meta.update(bit, false))
  }
  pub(super) fn visit_exact_path<'a>(&self, path: &'a str, cap: &mut CapBuf<'a>) -> bool {
    let Some((h, rest)) = next_seg(path) else { return !self.ids.is_empty() || !self.wc.is_empty() };
    !self.wc.is_empty()
      || self.stat.get(h).is_some_and(|c| c.visit_exact_path(rest, cap))
      || self.inline.iter().any(|(m, c)| {
        let b = cap.len();
        let ok = m.match_seg(h, cap) && c.visit_exact_path(rest, cap);
        cap.truncate(b);
        ok
      })
      || self.param.as_ref().is_some_and(|c| c.visit_exact_path(rest, cap))
  }
}
fn strip_prefix_seg<'a>(path: &'a str, prefix: &str) -> Option<&'a str> {
  if let Some(rest) = path.strip_prefix(prefix) {
    return if rest.is_empty() { Some("") } else { rest.starts_with('/').then(|| &rest[skip_slashes(rest, 1)..]) };
  }
  path.contains("//").then_some(())?;
  prefix.split('/').try_fold(path, |cur, seg| next_seg(cur).and_then(|(h, rest)| (h == seg).then_some(rest)))
}
impl<E: Clone> CompiledNode<E> {
  pub(super) fn from_dynamic(mut node: &DynamicRadixNode<E>) -> Self {
    let mut prefix = String::new();
    while node.ids.is_empty() && node.wc.is_empty() && node.inline.is_empty() && node.param.is_none() && node.stat.len() == 1 {
      let Some((seg, child)) = node.stat.iter().next() else { break };
      if !prefix.is_empty() {
        prefix.push('/');
      }
      prefix.push_str(seg);
      node = child;
    }
    Self {
      meta: CompiledMeta { mask: node.meta.mask, prefix: prefix.into_boxed_str() },
      stat: node.stat.iter().map(|(k, c)| (k.clone(), Self::from_dynamic(c))).collect(),
      inline: node.inline.iter().map(|(m, c)| (m.clone(), Self::from_dynamic(c))).collect(),
      param: node.param.as_ref().map(|c| Box::new(Self::from_dynamic(c))),
      wc: node.wc.clone(),
      ids: node.ids.clone(),
    }
  }
}
trait RadixVisitor<'a, 's, E> {
  const CAPTURES: bool;
  fn enter(&mut self, node: &'s CompiledNode<E>, path: &'a str) -> bool;
  fn child_captures(&self, child: &CompiledNode<E>) -> bool;
  fn on_end(&mut self, node: &'s CompiledNode<E>, slice: &[&'a str]);
  fn on_wc(&mut self, node: &'s CompiledNode<E>, slice: &[&'a str], path: &'a str);
  fn on_non_cap_inline(&mut self, matcher: &InlineMatcher, h: &'a str, rest: &'a str, child: &'s CompiledNode<E>);
  fn on_non_cap_param(&mut self, rest: &'a str, child: &'s CompiledNode<E>);
}

struct MatchVisitor<'b, F> {
  mask: u16,
  on_route: &'b mut F,
}
impl<'a, 's, E, F: FnMut(&'s CompiledRoute<E>, &[&'a str], Option<&'a str>)> RadixVisitor<'a, 's, E> for MatchVisitor<'_, F> {
  const CAPTURES: bool = true;
  #[inline(always)]
  fn enter(&mut self, node: &'s CompiledNode<E>, _path: &'a str) -> bool {
    (node.meta.mask & self.mask) != 0
  }
  #[inline(always)]
  fn child_captures(&self, child: &CompiledNode<E>) -> bool {
    (child.meta.mask & self.mask) != 0
  }
  #[inline(always)]
  fn on_end(&mut self, node: &'s CompiledNode<E>, slice: &[&'a str]) {
    node.ids.iter().for_each(|r| (self.on_route)(r, slice, None));
    node.wc.iter().for_each(|r| (self.on_route)(r, slice, Some("")));
  }
  #[inline(always)]
  fn on_wc(&mut self, node: &'s CompiledNode<E>, slice: &[&'a str], path: &'a str) {
    node.wc.iter().for_each(|r| (self.on_route)(r, slice, Some(path)));
  }
  #[inline(always)]
  fn on_non_cap_inline(&mut self, _matcher: &InlineMatcher, _h: &'a str, _rest: &'a str, _child: &'s CompiledNode<E>) {}
  #[inline(always)]
  fn on_non_cap_param(&mut self, _rest: &'a str, _child: &'s CompiledNode<E>) {}
}

struct OtherVisitor<'b>(&'b mut u16);
impl<'a, 's, E> RadixVisitor<'a, 's, E> for OtherVisitor<'_> {
  const CAPTURES: bool = false;
  #[inline(always)]
  fn enter(&mut self, node: &'s CompiledNode<E>, _path: &'a str) -> bool {
    (node.meta.mask & !M_ALL) != 0
  }
  #[inline(always)]
  fn child_captures(&self, _child: &CompiledNode<E>) -> bool {
    false
  }
  #[inline(always)]
  fn on_end(&mut self, node: &'s CompiledNode<E>, _slice: &[&'a str]) {
    node.ids.iter().for_each(|r| *self.0 |= r.method_mask & !M_ALL);
    node.wc.iter().for_each(|r| *self.0 |= r.method_mask & !M_ALL);
  }
  #[inline(always)]
  fn on_wc(&mut self, node: &'s CompiledNode<E>, _slice: &[&'a str], _path: &'a str) {
    node.wc.iter().for_each(|r| *self.0 |= r.method_mask & !M_ALL);
  }
  #[inline(always)]
  fn on_non_cap_inline(&mut self, matcher: &InlineMatcher, h: &'a str, rest: &'a str, child: &'s CompiledNode<E>) {
    if (child.meta.mask & !M_ALL) != 0 && matcher.matches_no_cap(h) {
      child.visit_other_only(rest, self.0);
    }
  }
  #[inline(always)]
  fn on_non_cap_param(&mut self, rest: &'a str, child: &'s CompiledNode<E>) {
    child.visit_other_only(rest, self.0);
  }
}

struct LookupVisitor<'b, F> {
  req_mask: u16,
  other_mask: &'b mut u16,
  has_hit: &'b mut bool,
  on_route: &'b mut F,
}
impl<'a, 's, E, F: FnMut(&'s CompiledRoute<E>, &[&'a str], Option<&'a str>) -> bool> RadixVisitor<'a, 's, E> for LookupVisitor<'_, F> {
  const CAPTURES: bool = true;
  #[inline(always)]
  fn enter(&mut self, node: &'s CompiledNode<E>, path: &'a str) -> bool {
    if (node.meta.mask & self.req_mask) == 0 {
      if !*self.has_hit {
        node.visit_other_only(path, self.other_mask);
      }
      return false;
    }
    true
  }
  #[inline(always)]
  fn child_captures(&self, child: &CompiledNode<E>) -> bool {
    (child.meta.mask & self.req_mask) != 0
  }
  #[inline(always)]
  fn on_end(&mut self, node: &'s CompiledNode<E>, slice: &[&'a str]) {
    for r in &node.ids {
      if (self.on_route)(r, slice, None) {
        *self.has_hit = true;
      } else {
        *self.other_mask |= r.method_mask & !M_ALL;
      }
    }
    for r in &node.wc {
      if (self.on_route)(r, slice, Some("")) {
        *self.has_hit = true;
      } else {
        *self.other_mask |= r.method_mask & !M_ALL;
      }
    }
  }
  #[inline(always)]
  fn on_wc(&mut self, node: &'s CompiledNode<E>, slice: &[&'a str], path: &'a str) {
    for r in &node.wc {
      if (self.on_route)(r, slice, Some(path)) {
        *self.has_hit = true;
      } else {
        *self.other_mask |= r.method_mask & !M_ALL;
      }
    }
  }
  #[inline(always)]
  fn on_non_cap_inline(&mut self, matcher: &InlineMatcher, h: &'a str, rest: &'a str, child: &'s CompiledNode<E>) {
    if !*self.has_hit && (child.meta.mask & !M_ALL) != 0 && matcher.matches_no_cap(h) {
      child.visit_other_only(rest, self.other_mask);
    }
  }
  #[inline(always)]
  fn on_non_cap_param(&mut self, rest: &'a str, child: &'s CompiledNode<E>) {
    if !*self.has_hit {
      child.visit_other_only(rest, self.other_mask);
    }
  }
}

impl<E> CompiledNode<E> {
  #[inline]
  fn visit_inner<'a, 's, V: RadixVisitor<'a, 's, E>>(&'s self, mut path: &'a str, cap: &mut CapBuf<'a>, v: &mut V) {
    let saved_len = if V::CAPTURES { cap.len() } else { 0 };
    let mut node = self;
    loop {
      if !v.enter(node, path) {
        break;
      }
      if !node.meta.prefix.is_empty() {
        let Some(rest) = strip_prefix_seg(path, &node.meta.prefix) else { break };
        path = rest;
      }
      let Some((h, rest)) = next_seg(path) else {
        v.on_end(node, if V::CAPTURES { cap.as_slice() } else { &[] });
        break;
      };
      let (has_stat, has_inline, has_param, has_wc) = (!node.stat.is_empty(), !node.inline.is_empty(), node.param.is_some(), !node.wc.is_empty());
      if !has_inline && !has_wc && (has_stat ^ has_param) {
        let Some(c) = (if has_stat {
          node.stat.get(h)
        } else {
          let c = node.param.as_deref();
          if V::CAPTURES && c.is_some_and(|n| v.child_captures(n)) {
            cap.push(h);
          }
          c
        }) else {
          break;
        };
        (node, path) = (c, rest);
        continue;
      }
      if has_stat && let Some(c) = node.stat.get(h) {
        c.visit_inner(rest, cap, v);
      }
      for (matcher, c) in &node.inline {
        if V::CAPTURES && v.child_captures(c) {
          let before = cap.len();
          if matcher.match_seg(h, cap) {
            c.visit_inner(rest, cap, v);
            cap.truncate(before);
          }
        } else {
          v.on_non_cap_inline(matcher, h, rest, c);
        }
      }
      if let Some(ref c) = node.param {
        if V::CAPTURES && v.child_captures(c) {
          let before = cap.len();
          cap.push(h);
          c.visit_inner(rest, cap, v);
          cap.truncate(before);
        } else {
          v.on_non_cap_param(rest, c);
        }
      }
      if has_wc {
        v.on_wc(node, if V::CAPTURES { cap.as_slice() } else { &[] }, path);
      }
      break;
    }
    if V::CAPTURES {
      cap.truncate(saved_len);
    }
  }
  #[inline]
  pub(super) fn visit<'a, 's>(&'s self, path: &'a str, mask: u16, cap: &mut CapBuf<'a>, on_route: &mut impl FnMut(&'s CompiledRoute<E>, &[&'a str], Option<&'a str>)) {
    self.visit_inner(path, cap, &mut MatchVisitor { mask, on_route });
  }
  #[inline]
  fn visit_other_only(&self, path: &str, other_mask: &mut u16) {
    let mut cap = CapBuf::new();
    self.visit_inner(path, &mut cap, &mut OtherVisitor(other_mask));
  }
  #[inline]
  pub(super) fn visit_lookup<'a, 's>(
    &'s self, path: &'a str, req_mask: u16, cap: &mut CapBuf<'a>, other_mask: &mut u16, has_hit: &mut bool, on_route: &mut impl FnMut(&'s CompiledRoute<E>, &[&'a str], Option<&'a str>) -> bool,
  ) {
    self.visit_inner(path, cap, &mut LookupVisitor { req_mask, other_mask, has_hit, on_route });
  }
}
pub trait UrlParam {
  fn as_pair(&self) -> (&str, &str);
}
impl<K: AsRef<str>, V: AsRef<str>> UrlParam for (K, V) {
  fn as_pair(&self) -> (&str, &str) {
    (self.0.as_ref(), self.1.as_ref())
  }
}
impl<K: AsRef<str>, V: AsRef<str>> UrlParam for &(K, V) {
  fn as_pair(&self) -> (&str, &str) {
    (self.0.as_ref(), self.1.as_ref())
  }
}
const RFC3986_UNRESERVED: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC.remove(b'-').remove(b'.').remove(b'_').remove(b'~');
#[inline]
fn is_rfc3986_unreserved(b: u8) -> bool {
  b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}
fn push_encoded(out: &mut String, val: &str, extra: Option<u8>) {
  if extra.is_none() && val.bytes().all(is_rfc3986_unreserved) {
    out.push_str(val);
    return;
  }
  match extra.filter(u8::is_ascii) {
    Some(b) => val.split(b as char).enumerate().for_each(|(i, part)| {
      (i > 0).then(|| out.push_str(percent_encoding::percent_encode_byte(b)));
      out.extend(percent_encoding::utf8_percent_encode(part, RFC3986_UNRESERVED));
    }),
    None => out.extend(percent_encoding::utf8_percent_encode(val, RFC3986_UNRESERVED)),
  }
}
fn render_route_template<'a>(segs: &[ParsedSeg], route_name: &str, find: impl Fn(&str) -> Option<&'a str>) -> Res<String> {
  let missing = |p: &str| ServerError::bad_request(format!("missing route parameter '{p}' for route '{route_name}'")).with_code("MISSING_ROUTE_PARAM");
  let bad = |p: &str, r: &str| ServerError::bad_request(format!("invalid route parameter '{p}' for route '{route_name}': {r}")).with_code("INVALID_ROUTE_PARAM");
  let req_param = |p: &str| {
    find(p)
      .ok_or_else(|| missing(p))
      .and_then(|v| (!v.is_empty()).then_some(v).ok_or_else(|| ServerError::bad_request(format!("invalid empty route parameter '{p}' for route '{route_name}'")).with_code("INVALID_ROUTE_PARAM")))
  };
  let push_seg = |out: &mut String, val: &str| {
    out.push('/');
    match val {
      "." => out.push_str("%2E"),
      ".." => out.push_str("%2E%2E"),
      _ => push_encoded(out, val, None),
    }
  };
  let (mut out, mut omitted_opt) = (String::with_capacity(segs.len().saturating_mul(16).max(1)), None::<&str>);
  for seg in segs {
    match seg {
      ParsedSeg::Static(s) => {
        (omitted_opt, _) = (None, {
          out.push('/');
          out.push_str(s);
        })
      }
      ParsedSeg::Param(name) => push_seg(&mut out, req_param(name)?),
      ParsedSeg::OptParam(name) => match find(name).filter(|v| !v.is_empty()) {
        Some(_) if let Some(prev) = omitted_opt => return Err(bad(name, &format!("cannot provide optional parameter while earlier optional parameter '{prev}' is omitted"))),
        Some(val) => push_seg(&mut out, val),
        None => _ = omitted_opt.get_or_insert(name.as_ref()),
      },
      ParsedSeg::Inline(m, names) => {
        (omitted_opt, _) = (None, {
          out.push('/');
          out.push_str(&m.prefix);
        });
        let dot_affix = names.len() == 1 && ((m.prefix.as_ref() == "." && m.suffix.is_empty()) || (m.prefix.is_empty() && m.suffix.as_ref() == "."));
        for (idx, name) in names.iter().enumerate() {
          let (val, sep) = (req_param(name)?, m.seps.get(idx));
          push_encoded(&mut out, val, sep.and_then(|s| s.as_bytes().first().copied()).or_else(|| (dot_affix && val == ".").then_some(b'.')));
          if let Some(sep) = sep {
            out.push_str(sep);
          }
        }
        out.push_str(&m.suffix);
      }
      ParsedSeg::Wildcard(name) => {
        let key = name.as_deref().unwrap_or("*");
        let raw = find(key).ok_or_else(|| missing(key))?;
        let trimmed = raw.strip_prefix('/').unwrap_or(raw);
        if !trimmed.is_empty()
          && let Some(prev) = omitted_opt
        {
          return Err(bad(key, &format!("cannot provide non-empty wildcard parameter while earlier optional parameter '{prev}' is omitted")));
        }
        for part in trimmed.split('/').filter(|_| !trimmed.is_empty()) {
          ensure!(
            !(part.is_empty() || part == "." || part == ".."),
            bad(key, if part.is_empty() { "wildcard value contains an empty path segment" } else { "wildcard value cannot contain '.' or '..' path segments" })
          );
          out.push('/');
          push_encoded(&mut out, part, None);
        }
      }
    }
  }
  out.is_empty().then(|| out.push('/'));
  Ok(out)
}
pub(super) type NamedTemplate = Arc<[ParsedSeg]>;
#[derive(Clone, Default)]
pub(in crate::runtime) struct NamedRouteIndex {
  pub(super) by_name: RouteMap<Box<str>, NamedTemplate>,
}
impl NamedRouteIndex {
  pub(in crate::runtime) fn unknown_route_err(name: &str) -> ServerError {
    ServerError::not_found(format!("unknown route name: '{name}'")).with_code("UNKNOWN_ROUTE")
  }
  pub(in crate::runtime) fn url_for<I: IntoIterator<Item = P>, P: UrlParam>(&self, name: &str, params: I) -> Res<String> {
    let tmpl = self.by_name.get(name).ok_or_else(|| Self::unknown_route_err(name))?;
    let mut buf = crate::InlineBuf::<Option<P>, 8>::new_none();
    for p in params {
      buf.push(Some(p));
    }
    let slice = buf.as_slice();
    render_route_template(tmpl, name, |key| {
      slice.iter().rev().find_map(|slot| {
        let (k, v) = slot.as_ref()?.as_pair();
        (k == key).then_some(v)
      })
    })
  }
}

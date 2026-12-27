use crate::request::{MatchedParams, ParamSchema, RoutePath};
use crate::{Res, ServerError, http, protocol};
use cordis_core::FastBuildHasher;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::{borrow::Cow, sync::Arc};

type RouteMap<K, V> = HashMap<K, V, FastBuildHasher>;
type MatchedEntry<'a, E> = (u64, &'a E, Option<Arc<MatchedParams>>);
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

#[inline]
fn skip_slashes(s: &str, mut i: usize) -> usize {
  let b = s.as_bytes();
  while i < b.len() && b[i] == b'/' {
    i += 1;
  }
  i
}
#[inline]
fn trim_path_slashes(path: &str) -> &str {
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
    rest.as_bytes().iter().position(|&c| c == b'/').map_or((rest, ""), |i| {
      let tail = &rest[i + 1..];
      (&rest[..i], if tail.as_bytes().first() == Some(&b'/') { &tail[skip_slashes(tail, 1)..] } else { tail })
    })
  })
}
fn path_segs(raw: &str) -> Vec<&str> {
  raw.trim().trim_matches('/').split('/').filter(|s| !s.is_empty()).collect()
}
fn normalize_trimmed(t: &str) -> Cow<'_, str> {
  if t.contains("//") { Cow::Owned(path_segs(t).join("/")) } else { Cow::Borrowed(t) }
}
fn decode_wildcard(remaining: &str) -> Cow<'_, str> {
  match normalize_trimmed(remaining) {
    n if !n.as_bytes().contains(&b'%') => n,
    Cow::Borrowed(s) => http::decode_percent_lenient(s),
    Cow::Owned(s) => Cow::Owned(http::decode_percent_lenient(&s).into_owned()),
  }
}
#[inline]
fn request_match_mask(m: &str) -> u16 {
  match method_bit(m) {
    M_HEAD => M_HEAD | M_GET | M_ALL,
    b => b | M_ALL,
  }
}
#[inline]
fn method_matches(em: u16, entry_m: &str, rm: u16, req_m: &str) -> bool {
  (em & rm) != 0 && (em != M_CUSTOM || entry_m.eq_ignore_ascii_case(req_m))
}
fn insert_sorted<E>(vec: &mut Vec<CompiledRoute<E>>, route: CompiledRoute<E>) {
  match vec.binary_search_by_key(&route.id, |r| r.id) {
    Ok(i) => vec[i] = route,
    Err(i) => vec.insert(i, route),
  }
}
fn remove_sorted<E>(vec: &mut Vec<CompiledRoute<E>>, id: u64) -> Option<CompiledRoute<E>> {
  vec.binary_search_by_key(&id, |r| r.id).ok().map(|i| vec.remove(i))
}
pub(crate) fn prefix_from_path(raw: impl AsRef<str>) -> String {
  let rp = RoutePath::new(raw);
  if rp.as_str() == "/" { String::new() } else { rp.0 }
}

#[inline]
fn method_bit(m: &str) -> u16 {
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
fn format_allow_header_from_mask(mut mask: u16) -> Cow<'static, str> {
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
#[derive(Clone, PartialEq, Eq)]
struct InlineMatcher {
  prefix: Box<str>,
  seps: Box<[Box<str>]>,
  suffix: Box<str>,
  min_len: usize,
}
impl InlineMatcher {
  fn new(prefix: Box<str>, seps: Box<[Box<str>]>, suffix: Box<str>) -> Self {
    Self { min_len: prefix.len() + suffix.len() + seps.iter().map(|s| s.len()).sum::<usize>() + seps.len() + 1, prefix, seps, suffix }
  }
  #[inline]
  fn match_seg<'a>(&self, seg: &'a str, cap: &mut ParamCap<'a>) -> bool {
    let Some(mut rest) = (seg.len() >= self.min_len).then(|| seg.strip_prefix(self.prefix.as_ref()).and_then(|r| r.strip_suffix(self.suffix.as_ref()))).flatten() else { return false };
    let saved = cap.len();
    for sep in &self.seps {
      let fl = rest.as_bytes().first().map_or(0, |&b| if b < 0x80 { 1 } else { rest.chars().next().map_or(0, char::len_utf8) });
      let rel = (fl > 0)
        .then(|| match sep.as_bytes() {
          [b] => rest.as_bytes()[fl..].iter().position(|&c| c == *b),
          _ => rest[fl..].find(sep.as_ref()),
        })
        .flatten();
      let Some(rel) = rel else {
        cap.truncate(saved);
        return false;
      };
      cap.push(&rest[..fl + rel]);
      rest = &rest[fl + rel + sep.len()..];
    }
    bail_if!(rest.is_empty(), {
      cap.truncate(saved);
      false
    });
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
struct CompiledMeta {
  mask: u16,
  prefix: Box<str>,
}
#[derive(Clone)]
struct RadixNode<E, M> {
  meta: M,
  stat: RouteMap<Box<str>, Self>,
  #[allow(clippy::box_collection)]
  inline: Option<Box<Vec<(InlineMatcher, Self)>>>,
  param: Option<Box<Self>>,
  wc: Vec<CompiledRoute<E>>,
  ids: Vec<CompiledRoute<E>>,
}
impl<E, M: Default> Default for RadixNode<E, M> {
  fn default() -> Self {
    Self { meta: M::default(), stat: RouteMap::default(), inline: None, param: None, wc: Vec::new(), ids: Vec::new() }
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
        let edges = self.inline.get_or_insert_with(Default::default);
        if let Some((_, c)) = edges.iter_mut().find(|(m, _)| m == matcher) {
          c.insert(rest, route);
        } else {
          edges.push((matcher.clone(), Self::default()));
          edges.last_mut().unwrap().1.insert(rest, route);
        }
      }
      Some((CompiledSeg::Static(h), rest)) => self.stat.entry(h.clone()).or_default().insert(rest, route),
    }
  }
  fn remove(&mut self, segs: &[CompiledSeg], id: u64) -> Option<u16> {
    let removed = match segs.split_first() {
      None => remove_sorted(&mut self.ids, id).map(|r| r.method_mask),
      Some((CompiledSeg::Wildcard, _)) => remove_sorted(&mut self.wc, id).map(|r| r.method_mask),
      Some((CompiledSeg::Param, rest)) => {
        let r = self.param.as_mut()?.remove(rest, id)?;
        self.param.as_deref().is_some_and(Self::is_empty).then(|| self.param = None);
        Some(r)
      }
      Some((CompiledSeg::Inline(matcher), rest)) => {
        let edges = self.inline.as_mut()?;
        let pos = edges.iter().position(|(m, _)| m == matcher)?;
        let r = edges[pos].1.remove(rest, id)?;
        edges[pos].1.is_empty().then(|| edges.swap_remove(pos));
        edges.is_empty().then(|| self.inline = None);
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
  fn visit_exact_path<'a>(&self, path: &'a str, cap: &mut ParamCap<'a>) -> bool {
    let Some((h, rest)) = next_seg(path) else { return !self.ids.is_empty() || !self.wc.is_empty() };
    !self.wc.is_empty()
      || self.stat.get(h).is_some_and(|c| c.visit_exact_path(rest, cap))
      || self.inline.as_ref().is_some_and(|edges| {
        edges.iter().any(|(m, c)| {
          let b = cap.len();
          let ok = m.match_seg(h, cap) && c.visit_exact_path(rest, cap);
          cap.truncate(b);
          ok
        })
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
  fn from_dynamic(mut node: &DynamicRadixNode<E>) -> Self {
    let mut prefix = String::new();
    while node.ids.is_empty() && node.wc.is_empty() && node.inline.is_none() && node.param.is_none() && node.stat.len() == 1 {
      let (seg, child) = node.stat.iter().next().unwrap();
      (!prefix.is_empty()).then(|| prefix.push('/'));
      prefix.push_str(seg);
      node = child;
    }
    Self {
      meta: CompiledMeta { mask: node.meta.mask, prefix: prefix.into_boxed_str() },
      stat: node.stat.iter().map(|(k, c)| (k.clone(), Self::from_dynamic(c))).collect(),
      inline: node.inline.as_ref().map(|v| Box::new(v.iter().map(|(m, c)| (m.clone(), Self::from_dynamic(c))).collect())),
      param: node.param.as_ref().map(|c| Box::new(Self::from_dynamic(c))),
      wc: node.wc.clone(),
      ids: node.ids.clone(),
    }
  }
}
impl<E> CompiledNode<E> {
  #[inline]
  fn visit<'a, 's>(&'s self, mut path: &'a str, mask: u16, cap: &mut ParamCap<'a>, on_route: &mut impl FnMut(&'s CompiledRoute<E>, &[&'a str], Option<&'a str>)) {
    let saved_len = cap.len();
    let mut node = self;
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
      if !has_inline && !has_wc && (has_stat ^ has_param) {
        let Some(c) = (if has_stat {
          node.stat.get(h)
        } else {
          cap.push(h);
          node.param.as_deref()
        }) else {
          break;
        };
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
        let before = cap.len();
        cap.push(h);
        c.visit(rest, mask, cap, on_route);
        cap.truncate(before);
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
struct ParamCap<'a> {
  buf: [&'a str; 8],
  len: usize,
  heap: Vec<&'a str>,
}
impl<'a> ParamCap<'a> {
  #[inline]
  fn new() -> Self {
    Self { buf: [""; 8], len: 0, heap: Vec::new() }
  }
  #[inline]
  fn len(&self) -> usize {
    if self.heap.is_empty() { self.len } else { self.heap.len() }
  }
  #[inline]
  fn truncate(&mut self, n: usize) {
    if self.heap.is_empty() { self.len = self.len.min(n) } else { self.heap.truncate(n) }
  }
  #[inline]
  fn as_slice(&self) -> &[&'a str] {
    if self.heap.is_empty() { &self.buf[..self.len] } else { &self.heap }
  }
  #[inline]
  fn push(&mut self, seg: &'a str) {
    if self.heap.is_empty() && self.len < 8 {
      (self.buf[self.len], self.len) = (seg, self.len + 1);
    } else {
      if self.heap.is_empty() {
        self.heap.extend_from_slice(&self.buf[..self.len]);
        self.len = 0;
      }
      self.heap.push(seg);
    }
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
fn push_encoded(out: &mut String, val: &str, extra: Option<u8>) {
  match extra.filter(u8::is_ascii) {
    Some(b) => val.split(b as char).enumerate().for_each(|(i, part)| {
      (i > 0).then(|| out.push_str(percent_encoding::percent_encode_byte(b)));
      out.extend(percent_encoding::utf8_percent_encode(part, RFC3986_UNRESERVED));
    }),
    None => out.extend(percent_encoding::utf8_percent_encode(val, RFC3986_UNRESERVED)),
  }
}
fn render_route_template(segs: &[ParsedSeg], route_name: &str, pairs: &[(&str, &str)]) -> Res<String> {
  let find = |key: &str| pairs.iter().rev().find_map(|&(k, v)| (k == key).then_some(v));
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
        Some(_) if omitted_opt.is_some() => return Err(bad(name, &format!("cannot provide optional parameter while earlier optional parameter '{}' is omitted", omitted_opt.unwrap()))),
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
type NamedTemplate = Arc<[ParsedSeg]>;
#[derive(Clone, Default)]
pub(crate) struct NamedRouteIndex {
  by_name: RouteMap<Box<str>, NamedTemplate>,
}
impl NamedRouteIndex {
  pub(crate) fn unknown_route_err(name: &str) -> ServerError {
    ServerError::not_found(format!("unknown route name: '{name}'")).with_code("UNKNOWN_ROUTE")
  }
  pub(crate) fn url_for<I: IntoIterator<Item = P>, P: UrlParam>(&self, name: &str, params: I) -> Res<String> {
    let tmpl = self.by_name.get(name).ok_or_else(|| Self::unknown_route_err(name))?;
    let owned: Vec<P> = params.into_iter().collect();
    let pairs: Vec<(&str, &str)> = owned.iter().map(UrlParam::as_pair).collect();
    render_route_template(tmpl, name, &pairs)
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
  MethodNotAllowed(Cow<'static, str>),
  OtherMethods(Vec<MatchedEntry<'a, E>>),
  NotFound,
}
#[derive(Clone)]
pub(crate) struct RouteTable<E> {
  exact: RouteMap<String, ExactPathEntry<E>>,
  dyn_root: DynamicRadixNode<E>,
  dyn_count: usize,
  methods: MaskCounts,
  index: RouteMap<u64, Vec<RouteLocation>>,
  descriptors: BTreeMap<u64, Arc<protocol::RouteDescriptor>>,
  named: RouteMap<Box<str>, Vec<(u64, NamedTemplate)>>,
}
impl<E> Default for RouteTable<E> {
  fn default() -> Self {
    Self { exact: Default::default(), dyn_root: Default::default(), dyn_count: 0, methods: Default::default(), index: Default::default(), descriptors: Default::default(), named: Default::default() }
  }
}
impl<E: Clone> RouteTable<E> {
  fn insert_variant(&mut self, id: u64, method_mask: u16, method: String, variant: &[ParsedSeg], entry: E) -> RouteLocation {
    let (mut compiled_segs, mut params, mut wildcard, mut has_wc, mut is_dynamic) = (Vec::with_capacity(variant.len()), Vec::new(), None, false, false);
    for seg in variant {
      compiled_segs.push(seg.to_compiled());
      match seg {
        ParsedSeg::Static(_) => {}
        ParsedSeg::Param(p) | ParsedSeg::OptParam(p) => (is_dynamic, _) = (true, params.push(p.clone())),
        ParsedSeg::Inline(_, names) => (is_dynamic, _) = (true, params.extend(names.iter().cloned())),
        ParsedSeg::Wildcard(w) => {
          (is_dynamic, has_wc, wildcard) = (true, true, w.clone());
          break;
        }
      }
    }
    let schema = (is_dynamic && (!params.is_empty() || has_wc)).then(|| Arc::new(ParamSchema::new(params.into_boxed_slice(), wildcard)));
    let compiled = CompiledRoute { id, method_mask, method, schema, entry };
    if is_dynamic {
      self.dyn_root.insert(&compiled_segs, compiled);
      self.dyn_count += 1;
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
    let rp = RoutePath::new(pattern);
    let (raw_segs, method_mask) = (path_segs(rp.as_str()), method_bit(&method));
    let (mut parsed, mut opt_indices) = (Vec::with_capacity(raw_segs.len()), Vec::new());
    for seg in raw_segs.into_iter().map(parse_segment) {
      let is_wc = matches!(seg, ParsedSeg::Wildcard(_));
      parsed.push(match seg {
        ParsedSeg::OptParam(name) if opt_indices.len() < MAX_OPTIONAL_PARAMS => {
          opt_indices.push(parsed.len());
          ParsedSeg::OptParam(name)
        }
        ParsedSeg::OptParam(name) => ParsedSeg::Param(name),
        other => other,
      });
      if is_wc {
        break;
      }
    }
    let locs = if opt_indices.is_empty() {
      vec![self.insert_variant(id, method_mask, method, &parsed, entry)]
    } else {
      let (mut seen_shapes, mut locs) = (Vec::new(), Vec::new());
      for bits in (0..(1usize << opt_indices.len())).rev() {
        let variant: Vec<_> =
          parsed.iter().enumerate().filter(|(idx, _)| opt_indices.iter().position(|&oi| oi == *idx).is_none_or(|p| ((bits >> (opt_indices.len() - 1 - p)) & 1) != 0)).map(|(_, s)| s.clone()).collect();
        let shape: Vec<_> = variant.iter().map(ParsedSeg::to_compiled).collect();
        if !seen_shapes.contains(&shape) {
          seen_shapes.push(shape);
          locs.push(self.insert_variant(id, method_mask, method.clone(), &variant, entry.clone()));
        }
      }
      locs
    };
    if let Some(name) = desc.options.name.as_deref().filter(|n| !n.is_empty()) {
      self.named.entry(Box::from(name)).or_default().push((id, Arc::from(parsed)));
    }
    self.methods.update(method_mask, true);
    self.index.insert(id, locs);
    self.descriptors.insert(id, desc);
  }
  pub(crate) fn remove(&mut self, id: u64) -> bool {
    let Some(locs) = self.index.remove(&id) else { return false };
    if let Some(desc) = self.descriptors.remove(&id) {
      let protocol::RouteKind::Http { ref method } = desc.kind;
      self.methods.update(method_bit(method), false);
      if let Some(name) = desc.options.name.as_deref().filter(|n| !n.is_empty())
        && let Some(entries) = self.named.get_mut(name)
      {
        entries.retain(|(rid, _)| *rid != id);
        entries.is_empty().then(|| self.named.remove(name));
      }
    }
    for loc in locs {
      match loc {
        RouteLocation::Exact(key) => {
          if let Some(slot) = self.exact.get_mut(&key) {
            if let Some(r) = remove_sorted(&mut slot.routes, id) {
              slot.bits.update(r.method_mask, false);
            }
            slot.routes.is_empty().then(|| self.exact.remove(&key));
          }
        }
        RouteLocation::Dynamic(segs) => self.dyn_count -= usize::from(self.dyn_root.remove(&segs, id).is_some()),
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
      cap.truncate(0);
      let has_dynamic_overlap = self.dyn_count > 0 && self.dyn_root.visit_exact_path(k, &mut cap);
      exact.insert(full_key, CompiledExactEntry { mask: slot.bits.mask, has_dynamic_overlap, routes: slot.routes.clone().into_boxed_slice() });
    }
    let named = (!self.named.is_empty()).then(|| Arc::new(NamedRouteIndex { by_name: self.named.iter().filter_map(|(n, es)| es.last().map(|(_, t)| (n.clone(), Arc::clone(t)))).collect() }));
    let (dyn_root, descriptors) = (CompiledNode::from_dynamic(&self.dyn_root), self.descriptors.values().cloned().collect());
    CompiledRouteTable { exact, exact_len_mask, dyn_root, dyn_count: self.dyn_count, all_methods_mask: self.methods.mask, descriptors, named }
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
    bail_if!(self.multi.is_empty(), self.first.map(|(_, e, p)| RouteLookup::Single(e, p)));
    sort_dedup.then(|| {
      self.multi.sort_by_key(|x| x.0);
      self.multi.dedup_by_key(|x| x.0);
    });
    Some(RouteLookup::Matched(self.multi))
  }
}
#[derive(Clone)]
pub(crate) struct CompiledRouteTable<E> {
  exact: RouteMap<Box<str>, CompiledExactEntry<E>>,
  exact_len_mask: u64,
  dyn_root: CompiledNode<E>,
  dyn_count: usize,
  all_methods_mask: u16,
  descriptors: Box<[Arc<protocol::RouteDescriptor>]>,
  named: Option<Arc<NamedRouteIndex>>,
}
impl<E> Default for CompiledRouteTable<E> {
  fn default() -> Self {
    Self { exact: RouteMap::default(), exact_len_mask: 0, dyn_root: CompiledNode::default(), dyn_count: 0, all_methods_mask: 0, descriptors: Box::new([]), named: None }
  }
}
impl<E> CompiledRouteTable<E> {
  pub(crate) fn named_index(&self) -> Option<&Arc<NamedRouteIndex>> {
    self.named.as_ref()
  }
  pub(crate) fn url_for<I: IntoIterator<Item = P>, P: UrlParam>(&self, name: &str, params: I) -> Res<String> {
    self.named.as_ref().map_or_else(|| Err(NamedRouteIndex::unknown_route_err(name)), |idx| idx.url_for(name, params))
  }
  pub(crate) fn descriptors(&self) -> Vec<protocol::RouteDescriptor> {
    self.descriptors.iter().map(|d| (**d).clone()).collect()
  }
  pub(crate) fn server_allow_header(&self) -> Cow<'static, str> {
    format_allow_header_from_mask(self.all_methods_mask | M_OPTIONS | if (self.all_methods_mask & M_ALL) != 0 { M_GET | M_HEAD | M_POST | M_PUT | M_PATCH | M_DELETE } else { 0 })
  }
  fn lookup_other_methods<'s>(other_mask: u16, has_route_check: bool, collect: impl FnOnce() -> Vec<MatchedEntry<'s, E>>) -> RouteLookup<'s, E> {
    bail_if!(other_mask == 0, RouteLookup::NotFound);
    bail_if!(!has_route_check && (other_mask & M_CUSTOM) == 0, RouteLookup::MethodNotAllowed(format_allow_header_from_mask(other_mask)));
    let list = collect();
    if list.is_empty() { RouteLookup::NotFound } else { RouteLookup::OtherMethods(list) }
  }
  fn exact_other_methods<'s>(ex: &'s CompiledExactEntry<E>, req_mask: u16, method: &str) -> Vec<MatchedEntry<'s, E>> {
    bail_if!((ex.mask & !M_ALL) == 0, Vec::new());
    ex.routes.iter().filter(|r| r.method_mask != M_ALL && !method_matches(r.method_mask, &r.method, req_mask, method)).map(|r| (r.id, &r.entry, None)).collect()
  }
  pub(crate) fn other_methods_for_path<'s>(&'s self, method: &str, path: &str) -> Vec<MatchedEntry<'s, E>> {
    let (req_mask, exact_hit) = (request_match_mask(method), self.lookup_exact(path));
    match exact_hit {
      Some(ex) if !ex.has_dynamic_overlap => Self::exact_other_methods(ex, req_mask, method),
      _ => self.collect_other_methods(exact_hit, path, trim_path_slashes(path), req_mask, method, &mut ParamCap::new()),
    }
  }
  #[inline]
  fn lookup_exact<'s>(&'s self, path: &str) -> Option<&'s CompiledExactEntry<E>> {
    (self.exact_len_mask != 0).then_some(())?;
    if let Some(hit) = ((self.exact_len_mask & (1u64 << path.len().min(63))) != 0).then(|| self.exact.get(path)).flatten() {
      return Some(hit);
    }
    let b = path.as_bytes();
    bail_if!(b.len() > 1 && b[0] == b'/' && b[b.len() - 1] > b' ' && b[b.len() - 1] != b'/' && !path.contains("//"), None);
    let norm = normalize_trimmed(trim_path_slashes(path));
    bail_if!(norm.is_empty(), self.exact.get("/"));
    let key = format!("/{norm}");
    ((self.exact_len_mask & (1u64 << key.len().min(63))) != 0).then(|| self.exact.get(key.as_str())).flatten()
  }
  #[inline]
  fn visit_matching<'a, 's>(
    &'s self, exact_hit: Option<&'s CompiledExactEntry<E>>, paths: (&'a str, &'a str), mask: u16, cap: &mut ParamCap<'a>, pred: impl Fn(&CompiledRoute<E>) -> bool,
    mut on_hit: impl FnMut(u64, &'s E, Option<MatchedParams>),
  ) {
    if let Some(ex) = exact_hit.filter(|ex| (ex.mask & mask) != 0) {
      ex.routes.iter().filter(|r| pred(r)).for_each(|r| on_hit(r.id, &r.entry, None));
    }
    if self.dyn_count > 0 && (self.dyn_root.meta.mask & mask) != 0 {
      cap.truncate(0);
      self.dyn_root.visit(paths.1, mask, cap, &mut |r, cap, wc| {
        pred(r).then(|| on_hit(r.id, &r.entry, r.schema.as_ref().map(|s| MatchedParams::build(paths.0, s, cap, wc.map(decode_wildcard)))));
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
    (list.len() > 1).then(|| {
      list.sort_by_key(|x| x.0);
      list.dedup_by_key(|x| x.0);
    });
    list
  }
  #[inline]
  pub(crate) fn lookup<'s>(&'s self, method: &str, path: &str, has_route_check: bool) -> RouteLookup<'s, E> {
    let (req_mask, exact_hit) = (request_match_mask(method), self.lookup_exact(path));
    if let Some(ex) = exact_hit.filter(|ex| !ex.has_dynamic_overlap) {
      if (ex.mask & req_mask) != 0 {
        if let [r] = ex.routes.as_ref() {
          bail_if!(method_matches(r.method_mask, &r.method, req_mask, method), RouteLookup::Single(&r.entry, None));
        } else {
          let mut acc = HitAcc { first: None, multi: Vec::new() };
          ex.routes.iter().filter(|r| method_matches(r.method_mask, &r.method, req_mask, method)).for_each(|r| acc.push(r.id, &r.entry, None));
          if let Some(hit) = acc.into_lookup(false) {
            return hit;
          }
        }
      }
      return Self::lookup_other_methods(ex.mask & !M_ALL, has_route_check, || Self::exact_other_methods(ex, req_mask, method));
    }
    let (trimmed, mut cap, mut acc) = (trim_path_slashes(path), ParamCap::new(), HitAcc { first: None, multi: Vec::new() });
    self.visit_matching(exact_hit, (path, trimmed), req_mask, &mut cap, |r| method_matches(r.method_mask, &r.method, req_mask, method), |id, e, p| acc.push(id, e, p));
    if let Some(hit) = acc.into_lookup(true) {
      return hit;
    }
    let mut other_mask = exact_hit.map_or(0, |ex| ex.mask & !M_ALL);
    if self.dyn_count > 0 && (self.dyn_root.meta.mask & !M_ALL) != 0 {
      cap.truncate(0);
      self.dyn_root.visit(trimmed, !M_ALL, &mut cap, &mut |r, _, _| other_mask |= r.method_mask & !M_ALL);
    }
    Self::lookup_other_methods(other_mask, has_route_check, || self.collect_other_methods(exact_hit, path, trimmed, req_mask, method, &mut cap))
  }
}
#[derive(Clone, Default)]
pub(crate) struct PrefixIndex {
  by_prefix: RouteMap<String, BTreeSet<u64>>,
  entries: RouteMap<u64, String>,
}
impl PrefixIndex {
  pub(crate) fn insert(&mut self, id: u64, prefix: &str) {
    let key = path_segs(RoutePath::new(prefix).as_str()).join("/");
    self.by_prefix.entry(key.clone()).or_default().insert(id);
    self.entries.insert(id, key);
  }
  pub(crate) fn remove(&mut self, id: u64) {
    if let Some(key) = self.entries.remove(&id)
      && let Some(ids) = self.by_prefix.get_mut(&key)
    {
      ids.remove(&id);
      ids.is_empty().then(|| self.by_prefix.remove(&key));
    }
  }
  pub(crate) fn match_longest_first(&self, path: &str) -> Vec<u64> {
    let (norm, mut out) = (normalize_trimmed(trim_path_slashes(path)), Vec::new());
    let mut cur = Some(norm.as_ref());
    while let Some(k) = cur {
      if let Some(ids) = self.by_prefix.get(k) {
        out.extend(ids.iter().rev().copied());
      }
      cur = k.rsplit_once('/').map(|(p, _)| p).or_else(|| (!k.is_empty()).then_some(""));
    }
    out
  }
}

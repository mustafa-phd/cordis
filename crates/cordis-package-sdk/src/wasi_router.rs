//! Compact `#![no_std]` + `alloc` radix/segment-trie HTTP router for WASI HTTP (`wasi:http@0.2.0`).
use crate::wasi_http::{HttpError, Method, Request, Response, ResponseWriter, StreamingRequest};
use alloc::borrow::Cow;
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use core::str::FromStr;
const INLINE_PARAM_SLOTS: usize = 4;
const INLINE_PARAM_BYTES: usize = 64;
const INLINE_MATCH_SLOTS: usize = 8;
#[derive(Clone)]
enum ParamValues {
  Empty,
  Inline { buf: [u8; INLINE_PARAM_BYTES], ranges: [(u16, u16); INLINE_PARAM_SLOTS], len: u8 },
  Heap(Vec<String>),
}
impl ParamValues {
  #[inline]
  fn len(&self) -> usize {
    match self {
      Self::Empty => 0,
      Self::Inline { len, .. } => usize::from(*len),
      Self::Heap(v) => v.len(),
    }
  }
  #[inline]
  fn get(&self, idx: usize) -> Option<&str> {
    match self {
      Self::Empty => None,
      Self::Inline { buf, ranges, len } => {
        bail_if!(idx >= usize::from(*len), None);
        let (start, end) = ranges[idx];
        core::str::from_utf8(&buf[usize::from(start)..usize::from(end)]).ok()
      }
      Self::Heap(v) => v.get(idx).map(String::as_str),
    }
  }
}
/// Extracted path parameters from a matched route (e.g. `:id`, `{id}`, `*rest`).
#[derive(Clone)]
pub struct RouteParams {
  names: Option<Arc<[Box<str>]>>,
  values: ParamValues,
}
impl Default for RouteParams {
  #[inline]
  fn default() -> Self {
    Self { names: None, values: ParamValues::Empty }
  }
}
impl PartialEq for RouteParams {
  fn eq(&self, other: &Self) -> bool {
    self.len() == other.len() && self.iter().eq(other.iter())
  }
}
impl Eq for RouteParams {}
impl fmt::Debug for RouteParams {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let mut map = f.debug_map();
    for (k, v) in self.iter() {
      map.entry(&k, &v);
    }
    map.finish()
  }
}
impl RouteParams {
  /// Creates an empty parameter collection.
  #[inline]
  pub fn new() -> Self {
    Self::default()
  }
  /// Returns the raw parameter value for `name`, if present.
  #[inline]
  pub fn get(&self, name: &str) -> Option<&str> {
    let names = self.names.as_deref()?;
    let idx = names.iter().position(|k| &**k == name)?;
    self.values.get(idx)
  }
  /// Parses the parameter `name` into type `T` using [`FromStr`].
  pub fn parse<T: FromStr>(&self, name: &str) -> Result<T, String>
  where
    T::Err: core::fmt::Display,
  {
    let raw = self.get(name).ok_or_else(|| format!("missing route parameter `{name}`"))?;
    raw.parse::<T>().map_err(|e| format!("invalid route parameter `{name}` ({raw:?}): {e}"))
  }
  /// Returns the number of captured parameters.
  #[inline]
  pub fn len(&self) -> usize {
    let name_len = self.names.as_deref().map_or(0, |n| n.len());
    name_len.min(self.values.len())
  }
  /// Returns `true` if no parameters were captured.
  #[inline]
  pub fn is_empty(&self) -> bool {
    self.len() == 0
  }
  /// Iterates over `(name, value)` pairs in capture order.
  pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
    let len = self.len();
    let names = self.names.as_deref().unwrap_or(&[]);
    (0..len).filter_map(move |i| Some((&*names[i], self.values.get(i)?)))
  }
}
enum RouteMethod {
  Any,
  Exact(Method),
}
enum SegmentKind<'a> {
  Static(&'a str),
  Param(&'a str),
  Wildcard(&'a str),
}
fn parse_segment(seg: &str) -> SegmentKind<'_> {
  if let Some(name) = seg.strip_prefix(':')
    && !name.is_empty()
  {
    return SegmentKind::Param(name);
  }
  if let Some(inner) = seg.strip_prefix('{').and_then(|s| s.strip_suffix('}'))
    && !inner.is_empty()
  {
    if let Some(rest) = inner.strip_prefix('*') {
      return SegmentKind::Wildcard(if rest.is_empty() { "*" } else { rest });
    }
    return SegmentKind::Param(inner);
  }
  if let Some(rest) = seg.strip_prefix('*') {
    return SegmentKind::Wildcard(if rest.is_empty() { "*" } else { rest });
  }
  SegmentKind::Static(seg)
}
#[inline]
fn strip_query(path: &str) -> &str {
  path.split_once('?').map_or(path, |(p, _)| p)
}
#[inline]
fn next_segment(path: &str) -> Option<(&str, &str)> {
  let rem = path.trim_start_matches('/');
  bail_if!(rem.is_empty(), None);
  match rem.find('/') {
    Some(idx) => Some((&rem[..idx], &rem[idx + 1..])),
    None => Some((rem, "")),
  }
}
#[inline]
fn normalize_wildcard(rem: &str) -> Cow<'_, str> {
  let trimmed = rem.trim_matches('/');
  bail_if!(!trimmed.contains("//"), Cow::Borrowed(trimmed));
  let mut out = String::with_capacity(trimmed.len());
  for seg in trimmed.split('/').filter(|s| !s.is_empty()) {
    if !out.is_empty() {
      out.push('/');
    }
    out.push_str(seg);
  }
  Cow::Owned(out)
}
struct MatchValues<'p> {
  inline: [Cow<'p, str>; INLINE_MATCH_SLOTS],
  len: usize,
  overflow: Vec<Cow<'p, str>>,
}
impl<'p> MatchValues<'p> {
  #[inline]
  fn new() -> Self {
    Self { inline: [const { Cow::Borrowed("") }; INLINE_MATCH_SLOTS], len: 0, overflow: Vec::new() }
  }
  #[inline]
  fn len(&self) -> usize {
    self.len
  }
  #[inline]
  fn push(&mut self, val: Cow<'p, str>) {
    if self.len < INLINE_MATCH_SLOTS {
      self.inline[self.len] = val;
    } else {
      self.overflow.push(val);
    }
    self.len += 1;
  }
  #[inline]
  fn truncate(&mut self, mark: usize) {
    bail_if!(mark >= self.len);
    if self.len > INLINE_MATCH_SLOTS {
      self.overflow.truncate(mark.saturating_sub(INLINE_MATCH_SLOTS));
    }
    let clear_end = self.len.min(INLINE_MATCH_SLOTS);
    for slot in &mut self.inline[mark.min(INLINE_MATCH_SLOTS)..clear_end] {
      *slot = Cow::Borrowed("");
    }
    self.len = mark;
  }
  #[inline]
  fn get(&self, idx: usize) -> &str {
    if idx < INLINE_MATCH_SLOTS { self.inline[idx].as_ref() } else { self.overflow[idx - INLINE_MATCH_SLOTS].as_ref() }
  }
  fn into_param_values(mut self, count: usize) -> ParamValues {
    let n = count.min(self.len);
    bail_if!(n == 0, ParamValues::Empty);
    if n <= INLINE_PARAM_SLOTS {
      let mut total = 0usize;
      for i in 0..n {
        total = total.saturating_add(self.get(i).len());
      }
      if total <= INLINE_PARAM_BYTES {
        let mut buf = [0u8; INLINE_PARAM_BYTES];
        let mut ranges = [(0u16, 0u16); INLINE_PARAM_SLOTS];
        let mut pos = 0usize;
        for (i, range) in ranges.iter_mut().enumerate().take(n) {
          let bytes = self.get(i).as_bytes();
          let end = pos + bytes.len();
          buf[pos..end].copy_from_slice(bytes);
          *range = (pos as u16, end as u16);
          pos = end;
        }
        return ParamValues::Inline { buf, ranges, len: n as u8 };
      }
    }
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
      if i < INLINE_MATCH_SLOTS {
        out.push(core::mem::replace(&mut self.inline[i], Cow::Borrowed("")).into_owned());
      } else {
        out.push(self.overflow[i - INLINE_MATCH_SLOTS].as_ref().into());
      }
    }
    ParamValues::Heap(out)
  }
}
const STANDARD_METHOD_NAMES: [&str; 9] = ["CONNECT", "DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT", "TRACE"];
#[derive(Default)]
struct AllowedMethods<'a> {
  standard_mask: u16,
  custom: Vec<&'a str>,
}
impl<'a> AllowedMethods<'a> {
  #[inline]
  fn is_empty(&self) -> bool {
    self.standard_mask == 0 && self.custom.is_empty()
  }
  #[inline]
  fn add(&mut self, method: &'a Method) {
    match method {
      Method::Connect => self.standard_mask |= 1 << 0,
      Method::Delete => self.standard_mask |= 1 << 1,
      Method::Get => self.standard_mask |= 1 << 2,
      Method::Head => self.standard_mask |= 1 << 3,
      Method::Options => self.standard_mask |= 1 << 4,
      Method::Patch => self.standard_mask |= 1 << 5,
      Method::Post => self.standard_mask |= 1 << 6,
      Method::Put => self.standard_mask |= 1 << 7,
      Method::Trace => self.standard_mask |= 1 << 8,
      Method::Other(s) => self.custom.push(s.as_str()),
    }
  }
  #[inline]
  fn merge(&mut self, other: Self) {
    self.standard_mask |= other.standard_mask;
    if !other.custom.is_empty() {
      self.custom.extend(other.custom);
    }
  }
  fn to_allow_header(&self) -> String {
    let mut names: Vec<&str> = Vec::with_capacity(self.standard_mask.count_ones() as usize + self.custom.len());
    let mut mask = self.standard_mask;
    while mask != 0 {
      names.push(STANDARD_METHOD_NAMES[mask.trailing_zeros() as usize]);
      mask &= mask - 1;
    }
    if !self.custom.is_empty() {
      names.extend_from_slice(&self.custom);
      names.sort_unstable();
      names.dedup();
    }
    names.join(", ")
  }
}
struct RouteEntry<H> {
  handler: H,
  param_names: Option<Arc<[Box<str>]>>,
}
struct TrieNode<H> {
  static_children: BTreeMap<String, TrieNode<H>>,
  param_child: Option<Box<TrieNode<H>>>,
  wildcard_child: Option<Box<TrieNode<H>>>,
  exact_handlers: Vec<(Method, RouteEntry<H>)>,
  any_handler: Option<RouteEntry<H>>,
}
impl<H> Default for TrieNode<H> {
  fn default() -> Self {
    Self { static_children: BTreeMap::new(), param_child: None, wildcard_child: None, exact_handlers: Vec::new(), any_handler: None }
  }
}
enum MatchResult<'a, H> {
  Found(&'a RouteEntry<H>),
  MethodNotAllowed(AllowedMethods<'a>),
  NotFound,
}
impl<H> TrieNode<H> {
  fn insert(&mut self, path: &str, method: RouteMethod, handler: H, mut param_names: Vec<Box<str>>) {
    let Some((first, rest)) = next_segment(path) else {
      let entry = RouteEntry { handler, param_names: (!param_names.is_empty()).then(|| Arc::<[Box<str>]>::from(param_names)) };
      match method {
        RouteMethod::Any => self.any_handler = Some(entry),
        RouteMethod::Exact(m) => {
          if let Some((_, existing)) = self.exact_handlers.iter_mut().find(|(em, _)| *em == m) {
            *existing = entry;
          } else {
            self.exact_handlers.push((m, entry));
          }
        }
      }
      return;
    };
    match parse_segment(first) {
      SegmentKind::Static(lit) => self.static_children.entry(String::from(lit)).or_default().insert(rest, method, handler, param_names),
      SegmentKind::Param(name) => {
        param_names.push(Box::from(name));
        self.param_child.get_or_insert_with(Default::default).insert(rest, method, handler, param_names);
      }
      SegmentKind::Wildcard(name) => {
        param_names.push(Box::from(name));
        self.wildcard_child.get_or_insert_with(Default::default).insert("", method, handler, param_names);
      }
    }
  }
  #[inline]
  fn match_leaf<'a>(&'a self, method: &Method, allowed: &mut AllowedMethods<'a>) -> Option<&'a RouteEntry<H>> {
    if let Some((_, entry)) = self.exact_handlers.iter().find(|(m, _)| m == method) {
      return Some(entry);
    }
    if let Some(entry) = self.any_handler.as_ref() {
      return Some(entry);
    }
    for (m, _) in &self.exact_handlers {
      allowed.add(m);
    }
    None
  }
  fn probe_child<'a, 'p>(&'a self, rem: &'p str, method: &Method, values: &mut MatchValues<'p>, pushed: Option<&'p str>, allowed: &mut AllowedMethods<'a>) -> Option<&'a RouteEntry<H>> {
    let mark = values.len();
    if let Some(val) = pushed {
      values.push(Cow::Borrowed(val));
    }
    match self.resolve(rem, method, values) {
      MatchResult::Found(entry) => Some(entry),
      MatchResult::MethodNotAllowed(allow) => {
        values.truncate(mark);
        allowed.merge(allow);
        None
      }
      MatchResult::NotFound => {
        values.truncate(mark);
        None
      }
    }
  }
  fn resolve<'a, 'p>(&'a self, rem: &'p str, method: &Method, values: &mut MatchValues<'p>) -> MatchResult<'a, H> {
    let rem = rem.trim_start_matches('/');
    let mut allowed = AllowedMethods::default();
    let Some((head, tail)) = next_segment(rem) else {
      if let Some(entry) = self.match_leaf(method, &mut allowed) {
        return MatchResult::Found(entry);
      }
      if let Some(child) = &self.wildcard_child
        && let Some(entry) = child.match_leaf(method, &mut allowed)
      {
        values.push(Cow::Borrowed(""));
        return MatchResult::Found(entry);
      }
      return if allowed.is_empty() { MatchResult::NotFound } else { MatchResult::MethodNotAllowed(allowed) };
    };
    if let Some(child) = self.static_children.get(head)
      && let Some(entry) = child.probe_child(tail, method, values, None, &mut allowed)
    {
      return MatchResult::Found(entry);
    }
    if let Some(child) = &self.param_child
      && let Some(entry) = child.probe_child(tail, method, values, Some(head), &mut allowed)
    {
      return MatchResult::Found(entry);
    }
    if let Some(child) = &self.wildcard_child
      && let Some(entry) = child.match_leaf(method, &mut allowed)
    {
      values.push(normalize_wildcard(rem));
      return MatchResult::Found(entry);
    }
    if allowed.is_empty() { MatchResult::NotFound } else { MatchResult::MethodNotAllowed(allowed) }
  }
}
#[inline]
fn build_route_params(names: &Option<Arc<[Box<str>]>>, values: MatchValues<'_>) -> RouteParams {
  names.as_ref().map_or_else(RouteParams::default, |n| RouteParams { names: Some(Arc::clone(n)), values: values.into_param_values(n.len()) })
}
fn method_not_allowed_response(allowed: &AllowedMethods<'_>) -> Response {
  Response::method_not_allowed("Method Not Allowed").header("allow", allowed.to_allow_header())
}
pub type RouteHandler = Box<dyn Fn(Request, RouteParams) -> Response>;
pub type StreamingRouteHandler = Box<dyn Fn(StreamingRequest, RouteParams, ResponseWriter) -> Result<(), HttpError>>;
macro_rules! define_router {
  ($name:ident, $handler_ty:ty, $fn_ty:tt, $ret_ty:ty; handle($req:ident: $req_ty:ty $(, $w:ident: $w_ty:ty)?) -> $h_ret:ty { found($e:ident, $p:ident) => $found:expr, err($r:ident) => $err:expr }) => {
    #[derive(Default)]
    pub struct $name { root: TrieNode<$handler_ty> }
    impl $name {
      pub fn new() -> Self { Self::default() }
      pub fn route<F: Fn$fn_ty -> $ret_ty + 'static>(&mut self, method: Method, path: &str, handler: F) -> &mut Self {
        self.root.insert(strip_query(path), RouteMethod::Exact(method), Box::new(handler), Vec::new());
        self
      }
      pub fn any<F: Fn$fn_ty -> $ret_ty + 'static>(&mut self, path: &str, handler: F) -> &mut Self {
        self.root.insert(strip_query(path), RouteMethod::Any, Box::new(handler), Vec::new());
        self
      }
      define_router!(@verbs $fn_ty, $ret_ty; get => Get, post => Post, put => Put, patch => Patch, delete => Delete, head => Head, options => Options);
      pub fn handle(&self, $req: $req_ty $(, $w: $w_ty)?) -> $h_ret {
        let mut values = MatchValues::new();
        match self.root.resolve($req.path(), &$req.method, &mut values) {
          MatchResult::Found($e) => { let $p = build_route_params(&$e.param_names, values); $found }
          MatchResult::MethodNotAllowed(a) => { let $r = method_not_allowed_response(&a); $err }
          MatchResult::NotFound => { let $r = Response::not_found("Not Found"); $err }
        }
      }
    }
  };
  (@verbs $fn_ty:tt, $ret_ty:ty; $($verb_fn:ident => $verb_var:ident),+) => {
    $(pub fn $verb_fn<F: Fn$fn_ty -> $ret_ty + 'static>(&mut self, path: &str, handler: F) -> &mut Self { self.route(Method::$verb_var, path, handler) })+
  };
}
define_router!(Router, RouteHandler, (Request, RouteParams), Response;
  handle(request: Request) -> Response { found(e, params) => (e.handler)(request, params), err(resp) => resp });
define_router!(StreamingRouter, StreamingRouteHandler, (StreamingRequest, RouteParams, ResponseWriter), Result<(), HttpError>;
  handle(request: StreamingRequest, writer: ResponseWriter) -> Result<(), HttpError> { found(e, params) => (e.handler)(request, params, writer), err(resp) => writer.send(resp) });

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
  fallback: Option<H>,
}
impl<H> Default for TrieNode<H> {
  fn default() -> Self {
    Self { static_children: BTreeMap::new(), param_child: None, wildcard_child: None, exact_handlers: Vec::new(), any_handler: None, fallback: None }
  }
}
enum MatchResult<'a, H> {
  Found { entry: &'a RouteEntry<H>, strip_body: bool },
  MethodNotAllowed(AllowedMethods<'a>),
  Fallback(&'a H),
  NotFound,
}
fn combine_param_names(prefix: &[Box<str>], existing: Option<Arc<[Box<str>]>>) -> Option<Arc<[Box<str>]>> {
  bail_if!(prefix.is_empty(), existing);
  let mut names = Vec::with_capacity(prefix.len() + existing.as_deref().map_or(0, |e| e.len()));
  names.extend(prefix.iter().cloned());
  if let Some(ex) = existing {
    names.extend(ex.iter().cloned());
  }
  Some(Arc::from(names))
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
  fn map_handlers(self, wrap: &impl Fn(H) -> H) -> Self {
    Self {
      static_children: self.static_children.into_iter().map(|(k, v)| (k, v.map_handlers(wrap))).collect(),
      param_child: self.param_child.map(|c| Box::new(c.map_handlers(wrap))),
      wildcard_child: self.wildcard_child.map(|c| Box::new(c.map_handlers(wrap))),
      exact_handlers: self.exact_handlers.into_iter().map(|(m, e)| (m, RouteEntry { handler: wrap(e.handler), param_names: e.param_names })).collect(),
      any_handler: self.any_handler.map(|e| RouteEntry { handler: wrap(e.handler), param_names: e.param_names }),
      fallback: self.fallback.map(wrap),
    }
  }
  fn merge_from(&mut self, other: Self, prefix_params: &[Box<str>]) {
    for (m, mut entry) in other.exact_handlers {
      entry.param_names = combine_param_names(prefix_params, entry.param_names);
      if let Some((_, existing)) = self.exact_handlers.iter_mut().find(|(em, _)| *em == m) {
        *existing = entry;
      } else {
        self.exact_handlers.push((m, entry));
      }
    }
    if let Some(mut entry) = other.any_handler {
      entry.param_names = combine_param_names(prefix_params, entry.param_names);
      self.any_handler = Some(entry);
    }
    if let Some(fb) = other.fallback {
      self.fallback = Some(fb);
    }
    for (seg, child) in other.static_children {
      self.static_children.entry(seg).or_default().merge_from(child, prefix_params);
    }
    if let Some(child) = other.param_child {
      self.param_child.get_or_insert_with(Default::default).merge_from(*child, prefix_params);
    }
    if let Some(child) = other.wildcard_child {
      self.wildcard_child.get_or_insert_with(Default::default).merge_from(*child, prefix_params);
    }
  }
  fn merge_at(&mut self, prefix: &str, other: Self, mut prefix_params: Vec<Box<str>>) {
    let Some((first, rest)) = next_segment(prefix) else {
      self.merge_from(other, &prefix_params);
      return;
    };
    match parse_segment(first) {
      SegmentKind::Static(lit) => self.static_children.entry(String::from(lit)).or_default().merge_at(rest, other, prefix_params),
      SegmentKind::Param(name) => {
        prefix_params.push(Box::from(name));
        self.param_child.get_or_insert_with(Default::default).merge_at(rest, other, prefix_params);
      }
      SegmentKind::Wildcard(name) => {
        prefix_params.push(Box::from(name));
        self.wildcard_child.get_or_insert_with(Default::default).merge_from(other, &prefix_params);
      }
    }
  }
  #[inline]
  fn match_leaf<'a>(&'a self, method: &Method, allowed: &mut AllowedMethods<'a>) -> Option<(&'a RouteEntry<H>, bool)> {
    if let Some((_, entry)) = self.exact_handlers.iter().find(|(m, _)| m == method) {
      return Some((entry, false));
    }
    if *method == Method::Head
      && let Some((_, entry)) = self.exact_handlers.iter().find(|(m, _)| *m == Method::Get)
    {
      return Some((entry, true));
    }
    if let Some(entry) = self.any_handler.as_ref() {
      return Some((entry, false));
    }
    for (m, _) in &self.exact_handlers {
      allowed.add(m);
    }
    None
  }
  fn probe_child<'a, 'p>(
    &'a self, rem: &'p str, method: &Method, values: &mut MatchValues<'p>, pushed: Option<&'p str>, allowed: &mut AllowedMethods<'a>, fallback: &mut Option<&'a H>,
  ) -> Option<(&'a RouteEntry<H>, bool)> {
    let mark = values.len();
    if let Some(val) = pushed {
      values.push(Cow::Borrowed(val));
    }
    match self.resolve(rem, method, values) {
      MatchResult::Found { entry, strip_body } => Some((entry, strip_body)),
      MatchResult::MethodNotAllowed(allow) => {
        values.truncate(mark);
        allowed.merge(allow);
        None
      }
      MatchResult::Fallback(fb) => {
        values.truncate(mark);
        if fallback.is_none() {
          *fallback = Some(fb);
        }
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
    let mut fallback: Option<&'a H> = None;
    let Some((head, tail)) = next_segment(rem) else {
      if let Some((entry, strip_body)) = self.match_leaf(method, &mut allowed) {
        return MatchResult::Found { entry, strip_body };
      }
      if let Some(child) = &self.wildcard_child
        && let Some((entry, strip_body)) = child.match_leaf(method, &mut allowed)
      {
        values.push(Cow::Borrowed(""));
        return MatchResult::Found { entry, strip_body };
      }
      return if !allowed.is_empty() {
        MatchResult::MethodNotAllowed(allowed)
      } else if let Some(fb) = self.fallback.as_ref() {
        MatchResult::Fallback(fb)
      } else {
        MatchResult::NotFound
      };
    };
    if let Some(child) = self.static_children.get(head)
      && let Some((entry, strip_body)) = child.probe_child(tail, method, values, None, &mut allowed, &mut fallback)
    {
      return MatchResult::Found { entry, strip_body };
    }
    if let Some(child) = &self.param_child
      && let Some((entry, strip_body)) = child.probe_child(tail, method, values, Some(head), &mut allowed, &mut fallback)
    {
      return MatchResult::Found { entry, strip_body };
    }
    if let Some(child) = &self.wildcard_child
      && let Some((entry, strip_body)) = child.match_leaf(method, &mut allowed)
    {
      values.push(normalize_wildcard(rem));
      return MatchResult::Found { entry, strip_body };
    }
    if !allowed.is_empty() {
      MatchResult::MethodNotAllowed(allowed)
    } else if let Some(fb) = fallback.or(self.fallback.as_ref()) {
      MatchResult::Fallback(fb)
    } else {
      MatchResult::NotFound
    }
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
pub type RouteNext<'a> = &'a dyn Fn(Request, RouteParams) -> Response;
pub type RouteMiddleware = Arc<dyn Fn(Request, RouteParams, RouteNext<'_>) -> Response>;
pub type StreamingRouteHandler = Box<dyn Fn(StreamingRequest, RouteParams, ResponseWriter) -> Result<(), HttpError>>;
pub type StreamingRouteNext<'a> = &'a dyn Fn(StreamingRequest, RouteParams, ResponseWriter) -> Result<(), HttpError>;
pub type StreamingRouteMiddleware = Arc<dyn Fn(StreamingRequest, RouteParams, ResponseWriter, StreamingRouteNext<'_>) -> Result<(), HttpError>>;
fn dispatch_middlewares(mws: &[RouteMiddleware], req: Request, params: RouteParams, leaf: RouteNext<'_>) -> Response {
  match mws {
    [] => leaf(req, params),
    [first, rest @ ..] => first(req, params, &|r, p| dispatch_middlewares(rest, r, p, leaf)),
  }
}
fn dispatch_streaming_middlewares(mws: &[StreamingRouteMiddleware], req: StreamingRequest, params: RouteParams, writer: ResponseWriter, leaf: StreamingRouteNext<'_>) -> Result<(), HttpError> {
  match mws {
    [] => leaf(req, params, writer),
    [first, rest @ ..] => first(req, params, writer, &|r, p, w| dispatch_streaming_middlewares(rest, r, p, w, leaf)),
  }
}
macro_rules! define_router {
  (
    $name:ident, $handler_ty:ty, $mw_ty:ty, $next_ty:ty, $fn_ty:tt, $mw_fn_ty:tt, $ret_ty:ty, $dispatch:ident;
    wrap_handler($mws:ident, $h:ident) => $wrap_expr:expr;
    handle($self:ident, $req:ident: $req_ty:ty $(, $w:ident: $w_ty:ty)?) -> $h_ret:ty {
      found($e:ident, $p:ident, $strip:ident) => $found:expr,
      fallback($fb:ident) => $fb_expr:expr,
      err($r:ident) => $err:expr
    }
  ) => {
    #[derive(Default)]
    pub struct $name {
      root: TrieNode<$handler_ty>,
      middlewares: Vec<$mw_ty>,
    }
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
      /// Registers a fallback handler invoked when no route matches (instead of default 404).
      pub fn fallback<F: Fn$fn_ty -> $ret_ty + 'static>(&mut self, handler: F) -> &mut Self {
        self.root.fallback = Some(Box::new(handler));
        self
      }
      /// Registers a shared middleware wrapping all routes on this router in registration order.
      pub fn middleware<M: Fn$mw_fn_ty -> $ret_ty + 'static>(&mut self, mw: M) -> &mut Self {
        self.middlewares.push(Arc::new(mw));
        self
      }
      /// Alias for [`Self::middleware`] matching Axum/Tower `.layer(...)` ergonomics.
      pub fn layer<M: Fn$mw_fn_ty -> $ret_ty + 'static>(&mut self, mw: M) -> &mut Self {
        self.middleware(mw)
      }
      /// Mounts all routes (and any scoped middleware/fallback) of `sub` under `prefix`.
      pub fn nest(&mut self, prefix: &str, sub: Self) -> &mut Self {
        let sub_root = if sub.middlewares.is_empty() {
          sub.root
        } else {
          let $mws: Arc<[$mw_ty]> = Arc::from(sub.middlewares);
          sub.root.map_handlers(&|$h| $wrap_expr)
        };
        self.root.merge_at(strip_query(prefix), sub_root, Vec::new());
        self
      }
      /// Merges all routes (and any scoped middleware/fallback) of `other` at the root.
      pub fn merge(&mut self, other: Self) -> &mut Self {
        self.nest("", other)
      }
      define_router!(@verbs $fn_ty, $ret_ty; get => Get, post => Post, put => Put, patch => Patch, delete => Delete, head => Head, options => Options);
      pub fn handle(&$self, $req: $req_ty $(, $w: $w_ty)?) -> $h_ret {
        let mut values = MatchValues::new();
        match $self.root.resolve($req.path(), &$req.method, &mut values) {
          MatchResult::Found { entry: $e, strip_body: $strip } => {
            let $p = build_route_params(&$e.param_names, values);
            $found
          }
          MatchResult::MethodNotAllowed(a) => {
            let $r = method_not_allowed_response(&a);
            $err
          }
          MatchResult::Fallback($fb) => $fb_expr,
          MatchResult::NotFound => {
            let $r = Response::not_found("Not Found");
            $err
          }
        }
      }
    }
  };
  (@verbs $fn_ty:tt, $ret_ty:ty; $($verb_fn:ident => $verb_var:ident),+) => {
    $(pub fn $verb_fn<F: Fn$fn_ty -> $ret_ty + 'static>(&mut self, path: &str, handler: F) -> &mut Self { self.route(Method::$verb_var, path, handler) })+
  };
}
define_router!(
  Router, RouteHandler, RouteMiddleware, RouteNext<'_>, (Request, RouteParams), (Request, RouteParams, RouteNext<'_>), Response, dispatch_middlewares;
  wrap_handler(mws, h) => {
    let mws = Arc::clone(&mws);
    Box::new(move |req, params| dispatch_middlewares(&mws, req, params, &*h))
  };
  handle(self, request: Request) -> Response {
    found(e, params, strip) => if self.middlewares.is_empty() {
      let mut resp = (e.handler)(request, params);
      if strip {
        resp.body.clear();
      }
      resp
    } else {
      dispatch_middlewares(&self.middlewares, request, params, &|req, p| {
        let mut resp = (e.handler)(req, p);
        if strip {
          resp.body.clear();
        }
        resp
      })
    },
    fallback(fb) => if self.middlewares.is_empty() {
      fb(request, RouteParams::default())
    } else {
      dispatch_middlewares(&self.middlewares, request, RouteParams::default(), &|req, p| fb(req, p))
    },
    err(resp) => if self.middlewares.is_empty() {
      resp
    } else {
      dispatch_middlewares(&self.middlewares, request, RouteParams::default(), &|_, _| resp.clone())
    }
  }
);
define_router!(
  StreamingRouter, StreamingRouteHandler, StreamingRouteMiddleware, StreamingRouteNext<'_>, (StreamingRequest, RouteParams, ResponseWriter), (StreamingRequest, RouteParams, ResponseWriter, StreamingRouteNext<'_>), Result<(), HttpError>, dispatch_streaming_middlewares;
  wrap_handler(mws, h) => {
    let mws = Arc::clone(&mws);
    Box::new(move |req, params, writer| dispatch_streaming_middlewares(&mws, req, params, writer, &*h))
  };
  handle(self, request: StreamingRequest, writer: ResponseWriter) -> Result<(), HttpError> {
    found(e, params, strip) => {
      let writer = if strip { writer.suppress_body() } else { writer };
      if self.middlewares.is_empty() {
        (e.handler)(request, params, writer)
      } else {
        dispatch_streaming_middlewares(&self.middlewares, request, params, writer, &|req, p, w| (e.handler)(req, p, w))
      }
    },
    fallback(fb) => if self.middlewares.is_empty() {
      fb(request, RouteParams::default(), writer)
    } else {
      dispatch_streaming_middlewares(&self.middlewares, request, RouteParams::default(), writer, &|req, p, w| fb(req, p, w))
    },
    err(resp) => if self.middlewares.is_empty() {
      writer.send(resp)
    } else {
      dispatch_streaming_middlewares(&self.middlewares, request, RouteParams::default(), writer, &|_, _, w| w.send(resp.clone()))
    }
  }
);
#[cfg(not(all(target_arch = "wasm32", feature = "wasi-http")))]
impl StreamingRouter {
  /// Dispatches a buffered [`Request`] through this [`StreamingRouter`] on non-wasm32 targets
  /// for native unit/integration testing.
  pub fn handle_buffered(&self, request: Request) -> Result<Response, HttpError> {
    let (req, writer, slot) = crate::wasi_http::into_in_memory_streaming(request);
    self.handle(req, writer)?;
    slot.borrow_mut().take().ok_or_else(|| HttpError::Transport(String::from("streaming HTTP handler returned without starting a response")))
  }
}

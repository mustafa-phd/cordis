//! Compact `#![no_std]` + `alloc` radix/segment-trie HTTP router for WASI HTTP (`wasi:http@0.2.0`).

use alloc::borrow::Cow;
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use core::str::FromStr;

use crate::wasi_http::{HttpError, Method, Request, Response, ResponseWriter, StreamingRequest};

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
        if idx >= usize::from(*len) {
          return None;
        }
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
  if rem.is_empty() {
    return None;
  }
  match rem.find('/') {
    Some(idx) => Some((&rem[..idx], &rem[idx + 1..])),
    None => Some((rem, "")),
  }
}

#[inline]
fn normalize_wildcard(rem: &str) -> Cow<'_, str> {
  let trimmed = rem.trim_matches('/');
  if !trimmed.contains("//") {
    return Cow::Borrowed(trimmed);
  }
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
    if mark >= self.len {
      return;
    }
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
    if n == 0 {
      return ParamValues::Empty;
    }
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
    if self.custom.is_empty() {
      let mut out = String::new();
      let mut mask = self.standard_mask;
      while mask != 0 {
        let bit = mask.trailing_zeros() as usize;
        mask &= mask - 1;
        if !out.is_empty() {
          out.push_str(", ");
        }
        out.push_str(STANDARD_METHOD_NAMES[bit]);
      }
      return out;
    }
    let mut names: Vec<&str> = Vec::with_capacity(self.standard_mask.count_ones() as usize + self.custom.len());
    let mut mask = self.standard_mask;
    while mask != 0 {
      let bit = mask.trailing_zeros() as usize;
      mask &= mask - 1;
      names.push(STANDARD_METHOD_NAMES[bit]);
    }
    names.extend_from_slice(&self.custom);
    names.sort_unstable();
    names.dedup();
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
      let names = (!param_names.is_empty()).then(|| Arc::<[Box<str>]>::from(param_names));
      let entry = RouteEntry { handler, param_names: names };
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
      SegmentKind::Static(lit) => {
        let child = self.static_children.entry(String::from(lit)).or_default();
        child.insert(rest, method, handler, param_names);
      }
      SegmentKind::Param(name) => {
        param_names.push(Box::from(name));
        let child = self.param_child.get_or_insert_with(|| Box::new(TrieNode::default()));
        child.insert(rest, method, handler, param_names);
      }
      SegmentKind::Wildcard(name) => {
        param_names.push(Box::from(name));
        let child = self.wildcard_child.get_or_insert_with(|| Box::new(TrieNode::default()));
        child.insert("", method, handler, param_names);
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
    let Some((head, tail)) = next_segment(rem) else {
      let mut allowed = AllowedMethods::default();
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
    let mut allowed = AllowedMethods::default();

    // 1. Static match (highest priority).
    if let Some(child) = self.static_children.get(head)
      && let Some(entry) = child.probe_child(tail, method, values, None, &mut allowed)
    {
      return MatchResult::Found(entry);
    }

    // 2. Named parameter match (`:id` / `{id}`).
    if let Some(child) = &self.param_child
      && let Some(entry) = child.probe_child(tail, method, values, Some(head), &mut allowed)
    {
      return MatchResult::Found(entry);
    }

    // 3. Wildcard match (`*` / `*rest` / `{*rest}`) — check method before normalizing/allocating.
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
  let Some(names) = names else {
    return RouteParams::default();
  };
  let count = names.len();
  RouteParams { names: Some(Arc::clone(names)), values: values.into_param_values(count) }
}

fn method_not_allowed_response(allowed: &AllowedMethods<'_>) -> Response {
  Response::method_not_allowed("Method Not Allowed").header("allow", allowed.to_allow_header())
}

/// Buffered route handler closure/function type.
pub type RouteHandler = Box<dyn Fn(Request, RouteParams) -> Response>;

/// Compact O(segments) radix/segment-trie router for buffered WASI HTTP [`Request`]s.
#[derive(Default)]
pub struct Router {
  root: TrieNode<RouteHandler>,
}

macro_rules! impl_router_verb_methods {
  (($($handler_bound:tt)+); $(,)?) => {};
  (($($handler_bound:tt)+); $fn:ident => $variant:ident $(, $rest_fn:ident => $rest_variant:ident)* $(,)?) => {
    pub fn $fn<F>(&mut self, path: &str, handler: F) -> &mut Self
    where
      F: $($handler_bound)+ + 'static,
    {
      self.route(Method::$variant, path, handler)
    }
    impl_router_verb_methods!(($($handler_bound)+); $($rest_fn => $rest_variant),*);
  };
}

macro_rules! impl_router_methods {
  ($router:ty, $($handler_bound:tt)+) => {
    impl $router {
      pub fn new() -> Self {
        Self::default()
      }

      pub fn route<F>(&mut self, method: Method, path: &str, handler: F) -> &mut Self
      where
        F: $($handler_bound)+ + 'static,
      {
        self.root.insert(strip_query(path), RouteMethod::Exact(method), Box::new(handler), Vec::new());
        self
      }

      pub fn any<F>(&mut self, path: &str, handler: F) -> &mut Self
      where
        F: $($handler_bound)+ + 'static,
      {
        self.root.insert(strip_query(path), RouteMethod::Any, Box::new(handler), Vec::new());
        self
      }

      impl_router_verb_methods!(($($handler_bound)+); get => Get, post => Post, put => Put, patch => Patch, delete => Delete, head => Head, options => Options);
    }
  };
}

impl_router_methods!(Router, Fn(Request, RouteParams) -> Response);

impl Router {
  /// Dispatches `request` against registered routes, returning automatic `404 Not Found`
  /// or `405 Method Not Allowed` (with sorted `Allow` header) when unmatched.
  pub fn handle(&self, request: Request) -> Response {
    let mut values = MatchValues::new();
    match self.root.resolve(request.path(), &request.method, &mut values) {
      MatchResult::Found(entry) => {
        let params = build_route_params(&entry.param_names, values);
        (entry.handler)(request, params)
      }
      MatchResult::MethodNotAllowed(allowed) => method_not_allowed_response(&allowed),
      MatchResult::NotFound => Response::not_found("Not Found"),
    }
  }
}

/// Streaming route handler closure/function type.
pub type StreamingRouteHandler = Box<dyn Fn(StreamingRequest, RouteParams, ResponseWriter) -> Result<(), HttpError>>;

/// Compact O(segments) radix/segment-trie router for streaming WASI HTTP [`StreamingRequest`]s.
#[derive(Default)]
pub struct StreamingRouter {
  root: TrieNode<StreamingRouteHandler>,
}

impl_router_methods!(StreamingRouter, Fn(StreamingRequest, RouteParams, ResponseWriter) -> Result<(), HttpError>);

impl StreamingRouter {
  /// Dispatches a [`StreamingRequest`] against registered routes, automatically writing
  /// `404 Not Found` or `405 Method Not Allowed` (with `Allow` header) when unmatched.
  pub fn handle(&self, request: StreamingRequest, writer: ResponseWriter) -> Result<(), HttpError> {
    let mut values = MatchValues::new();
    match self.root.resolve(request.path(), &request.method, &mut values) {
      MatchResult::Found(entry) => {
        let params = build_route_params(&entry.param_names, values);
        (entry.handler)(request, params, writer)
      }
      MatchResult::MethodNotAllowed(allowed) => writer.send(method_not_allowed_response(&allowed)),
      MatchResult::NotFound => writer.send(Response::not_found("Not Found")),
    }
  }
}

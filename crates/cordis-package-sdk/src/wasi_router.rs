//! Compact `#![no_std]` + `alloc` radix/segment-trie HTTP router for WASI HTTP (`wasi:http@0.2.0`).

use alloc::borrow::Cow;
use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use core::str::FromStr;

use crate::wasi_http::{HttpError, Method, Request, Response, ResponseWriter, StreamingRequest};

const INLINE_PARAM_SLOTS: usize = 4;
const INLINE_VALUE_BYTES: usize = 24;

#[derive(Clone)]
enum ParamValue {
  Inline { buf: [u8; INLINE_VALUE_BYTES], len: u8 },
  Heap(String),
}

impl ParamValue {
  #[inline]
  fn from_str_slice(s: &str) -> Self {
    if s.len() <= INLINE_VALUE_BYTES {
      let mut buf = [0u8; INLINE_VALUE_BYTES];
      buf[..s.len()].copy_from_slice(s.as_bytes());
      Self::Inline { buf, len: s.len() as u8 }
    } else {
      Self::Heap(String::from(s))
    }
  }

  #[inline]
  fn from_cow(s: Cow<'_, str>) -> Self {
    match s {
      Cow::Borrowed(b) => Self::from_str_slice(b),
      Cow::Owned(o) => {
        if o.len() <= INLINE_VALUE_BYTES {
          Self::from_str_slice(&o)
        } else {
          Self::Heap(o)
        }
      }
    }
  }

  #[inline]
  fn as_str(&self) -> &str {
    match self {
      Self::Inline { buf, len } => core::str::from_utf8(&buf[..usize::from(*len)]).unwrap_or(""),
      Self::Heap(s) => s.as_str(),
    }
  }
}

impl fmt::Debug for ParamValue {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    fmt::Debug::fmt(self.as_str(), f)
  }
}

impl PartialEq for ParamValue {
  #[inline]
  fn eq(&self, other: &Self) -> bool {
    self.as_str() == other.as_str()
  }
}

impl Eq for ParamValue {}

#[derive(Clone)]
enum ParamStorage {
  Inline { entries: [Option<(Arc<str>, ParamValue)>; INLINE_PARAM_SLOTS], len: u8 },
  Heap(Vec<(Arc<str>, ParamValue)>),
}

impl Default for ParamStorage {
  #[inline]
  fn default() -> Self {
    Self::Inline { entries: [None, None, None, None], len: 0 }
  }
}

/// Extracted path parameters from a matched route (e.g. `:id`, `{id}`, `*rest`).
#[derive(Clone, Default)]
pub struct RouteParams {
  storage: ParamStorage,
}

impl fmt::Debug for RouteParams {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("RouteParams").field("entries", &self.iter().collect::<Vec<_>>()).finish()
  }
}

impl PartialEq for RouteParams {
  fn eq(&self, other: &Self) -> bool {
    self.len() == other.len() && self.iter().eq(other.iter())
  }
}

impl Eq for RouteParams {}

impl RouteParams {
  /// Creates an empty parameter collection.
  #[inline]
  pub fn new() -> Self {
    Self::default()
  }

  /// Returns the raw parameter value for `name`, if present.
  #[inline]
  pub fn get(&self, name: &str) -> Option<&str> {
    match &self.storage {
      ParamStorage::Inline { entries, len } => entries[..usize::from(*len)].iter().flatten().find(|(k, _)| k.as_ref() == name).map(|(_, v)| v.as_str()),
      ParamStorage::Heap(entries) => entries.iter().find(|(k, _)| k.as_ref() == name).map(|(_, v)| v.as_str()),
    }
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
    match &self.storage {
      ParamStorage::Inline { len, .. } => usize::from(*len),
      ParamStorage::Heap(entries) => entries.len(),
    }
  }

  /// Returns `true` if no parameters were captured.
  #[inline]
  pub fn is_empty(&self) -> bool {
    self.len() == 0
  }

  /// Iterates over `(name, value)` pairs in capture order.
  pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
    type ParamEntry = (Arc<str>, ParamValue);
    let (inline_slice, heap_slice): (&[Option<ParamEntry>], &[ParamEntry]) = match &self.storage {
      ParamStorage::Inline { entries, len } => (&entries[..usize::from(*len)], &[]),
      ParamStorage::Heap(entries) => (&[], entries.as_slice()),
    };
    inline_slice.iter().flatten().map(|(k, v)| (k.as_ref(), v.as_str())).chain(heap_slice.iter().map(|(k, v)| (k.as_ref(), v.as_str())))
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
  match path.as_bytes().iter().position(|&b| b == b'?') {
    Some(i) => &path[..i],
    None => path,
  }
}

#[inline]
fn next_segment(rest: &str) -> Option<(&str, &str)> {
  let trimmed = rest.trim_start_matches('/');
  if trimmed.is_empty() {
    return None;
  }
  match trimmed.as_bytes().iter().position(|&b| b == b'/') {
    Some(i) => Some((&trimmed[..i], &trimmed[i + 1..])),
    None => Some((trimmed, "")),
  }
}

#[inline]
fn normalize_wildcard(rest: &str) -> Cow<'_, str> {
  let trimmed = rest.trim_matches('/');
  if !trimmed.contains("//") {
    return Cow::Borrowed(trimmed);
  }
  let mut out = String::with_capacity(trimmed.len());
  let mut cur = trimmed;
  while let Some((seg, next)) = next_segment(cur) {
    if !out.is_empty() {
      out.push('/');
    }
    out.push_str(seg);
    cur = next;
  }
  Cow::Owned(out)
}

fn split_path(path: &str) -> Vec<&str> {
  strip_query(path).split('/').filter(|s| !s.is_empty()).collect()
}

struct ParamBuf<'p> {
  inline: [Option<Cow<'p, str>>; INLINE_PARAM_SLOTS],
  len: usize,
  overflow: Vec<Cow<'p, str>>,
}

impl<'p> ParamBuf<'p> {
  #[inline]
  fn new() -> Self {
    Self { inline: [None, None, None, None], len: 0, overflow: Vec::new() }
  }

  #[inline]
  fn len(&self) -> usize {
    self.len
  }

  #[inline]
  fn push(&mut self, val: Cow<'p, str>) {
    if self.len < INLINE_PARAM_SLOTS {
      self.inline[self.len] = Some(val);
    } else {
      self.overflow.push(val);
    }
    self.len += 1;
  }

  #[inline]
  fn truncate(&mut self, new_len: usize) {
    if new_len >= self.len {
      return;
    }
    if new_len < INLINE_PARAM_SLOTS {
      let end = self.len.min(INLINE_PARAM_SLOTS);
      for slot in &mut self.inline[new_len..end] {
        *slot = None;
      }
      self.overflow.clear();
    } else {
      self.overflow.truncate(new_len - INLINE_PARAM_SLOTS);
    }
    self.len = new_len;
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
  param_names: Vec<Arc<str>>,
}

struct TrieNode<H> {
  static_children: Vec<(Box<str>, TrieNode<H>)>,
  param_child: Option<Box<TrieNode<H>>>,
  wildcard_child: Option<Box<TrieNode<H>>>,
  exact_handlers: Vec<(Method, RouteEntry<H>)>,
  any_handler: Option<RouteEntry<H>>,
}

impl<H> Default for TrieNode<H> {
  fn default() -> Self {
    Self { static_children: Vec::new(), param_child: None, wildcard_child: None, exact_handlers: Vec::new(), any_handler: None }
  }
}

enum MatchResult<'a, H> {
  Found(&'a RouteEntry<H>),
  MethodNotAllowed(AllowedMethods<'a>),
  NotFound,
}

impl<H> TrieNode<H> {
  #[inline]
  fn get_static_child(&self, lit: &str) -> Option<&TrieNode<H>> {
    self.static_children.binary_search_by(|(k, _)| k.as_ref().cmp(lit)).ok().map(|idx| &self.static_children[idx].1)
  }

  fn get_or_insert_static_child(&mut self, lit: &str) -> &mut TrieNode<H> {
    match self.static_children.binary_search_by(|(k, _)| k.as_ref().cmp(lit)) {
      Ok(idx) => &mut self.static_children[idx].1,
      Err(idx) => {
        self.static_children.insert(idx, (Box::from(lit), TrieNode::default()));
        &mut self.static_children[idx].1
      }
    }
  }

  fn insert(&mut self, segments: &[&str], method: RouteMethod, handler: H, mut param_names: Vec<Arc<str>>) {
    let Some((&first, rest)) = segments.split_first() else {
      let entry = RouteEntry { handler, param_names };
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
        let child = self.get_or_insert_static_child(lit);
        child.insert(rest, method, handler, param_names);
      }
      SegmentKind::Param(name) => {
        param_names.push(Arc::from(name));
        let child = self.param_child.get_or_insert_with(|| Box::new(TrieNode::default()));
        child.insert(rest, method, handler, param_names);
      }
      SegmentKind::Wildcard(name) => {
        param_names.push(Arc::from(name));
        let child = self.wildcard_child.get_or_insert_with(|| Box::new(TrieNode::default()));
        child.insert(&[], method, handler, param_names);
      }
    }
  }

  #[inline]
  fn match_terminal<'a>(&'a self, method: &Method, allowed: &mut AllowedMethods<'a>) -> Option<&'a RouteEntry<H>> {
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

  #[inline]
  fn probe_child<'a, 'p>(&'a self, rest: &'p str, method: &Method, values: &mut ParamBuf<'p>, pushed: Option<Cow<'p, str>>, allowed: &mut AllowedMethods<'a>) -> Option<&'a RouteEntry<H>> {
    let mark = values.len();
    if let Some(val) = pushed {
      values.push(val);
    }
    match self.resolve(rest, method, values) {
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

  fn resolve<'a, 'p>(&'a self, rest: &'p str, method: &Method, values: &mut ParamBuf<'p>) -> MatchResult<'a, H> {
    let Some((head, tail)) = next_segment(rest) else {
      let mut allowed = AllowedMethods::default();
      if let Some(entry) = self.match_terminal(method, &mut allowed) {
        return MatchResult::Found(entry);
      }
      if let Some(child) = &self.wildcard_child
        && let Some(entry) = child.match_terminal(method, &mut allowed)
      {
        values.push(Cow::Borrowed(""));
        return MatchResult::Found(entry);
      }
      return if allowed.is_empty() { MatchResult::NotFound } else { MatchResult::MethodNotAllowed(allowed) };
    };
    let mut allowed = AllowedMethods::default();

    // 1. Static match (highest priority).
    if let Some(child) = self.get_static_child(head)
      && let Some(entry) = child.probe_child(tail, method, values, None, &mut allowed)
    {
      return MatchResult::Found(entry);
    }

    // 2. Named parameter match (`:id` / `{id}`).
    if let Some(child) = &self.param_child
      && let Some(entry) = child.probe_child(tail, method, values, Some(Cow::Borrowed(head)), &mut allowed)
    {
      return MatchResult::Found(entry);
    }

    // 3. Wildcard match (`*` / `*rest` / `{*rest}`) — check method before normalizing wildcard slice.
    if let Some(child) = &self.wildcard_child
      && let Some(entry) = child.match_terminal(method, &mut allowed)
    {
      values.push(normalize_wildcard(rest));
      return MatchResult::Found(entry);
    }

    if allowed.is_empty() { MatchResult::NotFound } else { MatchResult::MethodNotAllowed(allowed) }
  }
}

#[inline]
fn build_route_params(names: &[Arc<str>], mut values: ParamBuf<'_>) -> RouteParams {
  let count = names.len().min(values.len());
  if count == 0 {
    return RouteParams::new();
  }
  if count <= INLINE_PARAM_SLOTS {
    let mut entries: [Option<(Arc<str>, ParamValue)>; INLINE_PARAM_SLOTS] = [None, None, None, None];
    for i in 0..count {
      if let Some(val) = values.inline[i].take() {
        entries[i] = Some((Arc::clone(&names[i]), ParamValue::from_cow(val)));
      }
    }
    return RouteParams { storage: ParamStorage::Inline { entries, len: count as u8 } };
  }
  let mut entries = Vec::with_capacity(count);
  for i in 0..INLINE_PARAM_SLOTS {
    if let Some(val) = values.inline[i].take() {
      entries.push((Arc::clone(&names[i]), ParamValue::from_cow(val)));
    }
  }
  for (name, val) in names[INLINE_PARAM_SLOTS..count].iter().zip(values.overflow) {
    entries.push((Arc::clone(name), ParamValue::from_cow(val)));
  }
  RouteParams { storage: ParamStorage::Heap(entries) }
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
        let segs = split_path(path);
        self.root.insert(&segs, RouteMethod::Exact(method), Box::new(handler), Vec::new());
        self
      }

      pub fn any<F>(&mut self, path: &str, handler: F) -> &mut Self
      where
        F: $($handler_bound)+ + 'static,
      {
        let segs = split_path(path);
        self.root.insert(&segs, RouteMethod::Any, Box::new(handler), Vec::new());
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
    let clean = strip_query(request.path());
    let mut values = ParamBuf::new();
    match self.root.resolve(clean, &request.method, &mut values) {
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
    let clean = strip_query(request.path());
    let mut values = ParamBuf::new();
    match self.root.resolve(clean, &request.method, &mut values) {
      MatchResult::Found(entry) => {
        let params = build_route_params(&entry.param_names, values);
        (entry.handler)(request, params, writer)
      }
      MatchResult::MethodNotAllowed(allowed) => writer.send(method_not_allowed_response(&allowed)),
      MatchResult::NotFound => writer.send(Response::not_found("Not Found")),
    }
  }
}

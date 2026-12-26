//! Compact `#![no_std]` + `alloc` radix/segment-trie HTTP router for WASI HTTP (`wasi:http@0.2.0`).

use alloc::borrow::Cow;
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::str::FromStr;

use crate::wasi_http::{HttpError, Method, Request, Response, ResponseWriter, StreamingRequest};

/// Extracted path parameters from a matched route (e.g. `:id`, `{id}`, `*rest`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RouteParams {
  entries: Vec<(String, String)>,
}

impl RouteParams {
  /// Creates an empty parameter collection.
  pub fn new() -> Self {
    Self::default()
  }

  /// Returns the raw parameter value for `name`, if present.
  #[inline]
  pub fn get(&self, name: &str) -> Option<&str> {
    self.entries.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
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
    self.entries.len()
  }

  /// Returns `true` if no parameters were captured.
  #[inline]
  pub fn is_empty(&self) -> bool {
    self.entries.is_empty()
  }

  /// Iterates over `(name, value)` pairs in capture order.
  pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
    self.entries.iter().map(|(k, v)| (k.as_str(), v.as_str()))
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

fn split_path(path: &str) -> Vec<&str> {
  let clean = path.split('?').next().unwrap_or(path);
  clean.split('/').filter(|s| !s.is_empty()).collect()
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
  param_names: Vec<String>,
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
  fn insert(&mut self, segments: &[&str], method: RouteMethod, handler: H, mut param_names: Vec<String>) {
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
        let child = self.static_children.entry(String::from(lit)).or_default();
        child.insert(rest, method, handler, param_names);
      }
      SegmentKind::Param(name) => {
        param_names.push(String::from(name));
        let child = self.param_child.get_or_insert_with(|| Box::new(TrieNode::default()));
        child.insert(rest, method, handler, param_names);
      }
      SegmentKind::Wildcard(name) => {
        param_names.push(String::from(name));
        let child = self.wildcard_child.get_or_insert_with(|| Box::new(TrieNode::default()));
        child.insert(&[], method, handler, param_names);
      }
    }
  }

  fn resolve<'a, 'p>(&'a self, segments: &[&'p str], method: &Method, values: &mut Vec<Cow<'p, str>>) -> MatchResult<'a, H> {
    let Some((&head, tail)) = segments.split_first() else {
      if let Some((_, entry)) = self.exact_handlers.iter().find(|(m, _)| m == method) {
        return MatchResult::Found(entry);
      }
      if let Some(entry) = self.any_handler.as_ref() {
        return MatchResult::Found(entry);
      }
      let mut allowed = AllowedMethods::default();
      for (m, _) in &self.exact_handlers {
        allowed.add(m);
      }
      if let Some(child) = &self.wildcard_child {
        let mark = values.len();
        values.push(Cow::Borrowed(""));
        match child.resolve(&[], method, values) {
          found @ MatchResult::Found(_) => return found,
          MatchResult::MethodNotAllowed(w_allow) => {
            values.truncate(mark);
            allowed.merge(w_allow);
          }
          MatchResult::NotFound => values.truncate(mark),
        }
      }
      return if allowed.is_empty() { MatchResult::NotFound } else { MatchResult::MethodNotAllowed(allowed) };
    };
    let mut allowed = AllowedMethods::default();

    // 1. Static match (highest priority).
    if let Some(child) = self.static_children.get(head) {
      let mark = values.len();
      match child.resolve(tail, method, values) {
        found @ MatchResult::Found(_) => return found,
        MatchResult::MethodNotAllowed(allow) => {
          values.truncate(mark);
          allowed.merge(allow);
        }
        MatchResult::NotFound => values.truncate(mark),
      }
    }

    // 2. Named parameter match (`:id` / `{id}`).
    if let Some(child) = &self.param_child {
      let mark = values.len();
      values.push(Cow::Borrowed(head));
      match child.resolve(tail, method, values) {
        found @ MatchResult::Found(_) => return found,
        MatchResult::MethodNotAllowed(allow) => {
          values.truncate(mark);
          allowed.merge(allow);
        }
        MatchResult::NotFound => values.truncate(mark),
      }
    }

    // 3. Wildcard match (`*` / `*rest` / `{*rest}`).
    if let Some(child) = &self.wildcard_child {
      let mark = values.len();
      values.push(Cow::Owned(segments.join("/")));
      match child.resolve(&[], method, values) {
        found @ MatchResult::Found(_) => return found,
        MatchResult::MethodNotAllowed(allow) => {
          values.truncate(mark);
          allowed.merge(allow);
        }
        MatchResult::NotFound => values.truncate(mark),
      }
    }

    if allowed.is_empty() { MatchResult::NotFound } else { MatchResult::MethodNotAllowed(allowed) }
  }
}

fn build_route_params(names: &[String], values: Vec<Cow<'_, str>>) -> RouteParams {
  let entries = names.iter().zip(values).map(|(k, v)| (k.clone(), v.into_owned())).collect();
  RouteParams { entries }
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

      pub fn get<F>(&mut self, path: &str, handler: F) -> &mut Self
      where
        F: $($handler_bound)+ + 'static,
      {
        self.route(Method::Get, path, handler)
      }

      pub fn post<F>(&mut self, path: &str, handler: F) -> &mut Self
      where
        F: $($handler_bound)+ + 'static,
      {
        self.route(Method::Post, path, handler)
      }

      pub fn put<F>(&mut self, path: &str, handler: F) -> &mut Self
      where
        F: $($handler_bound)+ + 'static,
      {
        self.route(Method::Put, path, handler)
      }

      pub fn patch<F>(&mut self, path: &str, handler: F) -> &mut Self
      where
        F: $($handler_bound)+ + 'static,
      {
        self.route(Method::Patch, path, handler)
      }

      pub fn delete<F>(&mut self, path: &str, handler: F) -> &mut Self
      where
        F: $($handler_bound)+ + 'static,
      {
        self.route(Method::Delete, path, handler)
      }

      pub fn head<F>(&mut self, path: &str, handler: F) -> &mut Self
      where
        F: $($handler_bound)+ + 'static,
      {
        self.route(Method::Head, path, handler)
      }

      pub fn options<F>(&mut self, path: &str, handler: F) -> &mut Self
      where
        F: $($handler_bound)+ + 'static,
      {
        self.route(Method::Options, path, handler)
      }
    }
  };
}

impl_router_methods!(Router, Fn(Request, RouteParams) -> Response);

impl Router {
  /// Dispatches `request` against registered routes, returning automatic `404 Not Found`
  /// or `405 Method Not Allowed` (with sorted `Allow` header) when unmatched.
  pub fn handle(&self, request: Request) -> Response {
    let segs = split_path(request.path());
    let mut values = Vec::new();
    match self.root.resolve(&segs, &request.method, &mut values) {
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
    let segs = split_path(request.path());
    let mut values = Vec::new();
    match self.root.resolve(&segs, &request.method, &mut values) {
      MatchResult::Found(entry) => {
        let params = build_route_params(&entry.param_names, values);
        (entry.handler)(request, params, writer)
      }
      MatchResult::MethodNotAllowed(allowed) => writer.send(method_not_allowed_response(&allowed)),
      MatchResult::NotFound => writer.send(Response::not_found("Not Found")),
    }
  }
}

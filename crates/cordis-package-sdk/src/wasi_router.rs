//! Compact `#![no_std]` + `alloc` radix/segment-trie HTTP router for WASI HTTP (`wasi:http@0.2.0`).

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

#[derive(Debug, Clone, PartialEq, Eq)]
enum RouteMethod {
  Any,
  Exact(Method),
}

impl RouteMethod {
  fn matches(&self, method: &Method) -> bool {
    match self {
      Self::Any => true,
      Self::Exact(m) => m == method,
    }
  }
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

struct TrieNode<H> {
  static_children: BTreeMap<String, TrieNode<H>>,
  param_child: Option<(String, Box<TrieNode<H>>)>,
  wildcard_child: Option<(String, Box<TrieNode<H>>)>,
  handlers: Vec<(RouteMethod, H)>,
}

impl<H> Default for TrieNode<H> {
  fn default() -> Self {
    Self { static_children: BTreeMap::new(), param_child: None, wildcard_child: None, handlers: Vec::new() }
  }
}

enum MatchResult<'a, H> {
  Found(&'a H),
  MethodNotAllowed(Vec<&'a str>),
  NotFound,
}

impl<H> TrieNode<H> {
  fn insert(&mut self, segments: &[&str], method: RouteMethod, handler: H) {
    let Some((&first, rest)) = segments.split_first() else {
      if let Some((_, existing)) = self.handlers.iter_mut().find(|(m, _)| *m == method) {
        *existing = handler;
      } else {
        self.handlers.push((method, handler));
      }
      return;
    };
    match parse_segment(first) {
      SegmentKind::Static(lit) => {
        let child = self.static_children.entry(String::from(lit)).or_default();
        child.insert(rest, method, handler);
      }
      SegmentKind::Param(name) => {
        let (_, child) = self.param_child.get_or_insert_with(|| (String::from(name), Box::new(TrieNode::default())));
        child.insert(rest, method, handler);
      }
      SegmentKind::Wildcard(name) => {
        let (_, child) = self.wildcard_child.get_or_insert_with(|| (String::from(name), Box::new(TrieNode::default())));
        child.insert(&[], method, handler);
      }
    }
  }

  fn resolve<'a>(&'a self, segments: &[&str], method: &Method, params: &mut Vec<(String, String)>) -> MatchResult<'a, H> {
    if segments.is_empty() {
      if self.handlers.is_empty() {
        // Check if a wildcard child can match empty tail.
        if let Some((name, child)) = &self.wildcard_child {
          let mark = params.len();
          params.push((name.clone(), String::new()));
          let res = child.resolve(&[], method, params);
          if !matches!(res, MatchResult::NotFound) {
            return res;
          }
          params.truncate(mark);
        }
        return MatchResult::NotFound;
      }
      if let Some((_, h)) = self.handlers.iter().find(|(m, _)| m.matches(method)) {
        return MatchResult::Found(h);
      }
      let mut allowed: Vec<&'a str> = self
        .handlers
        .iter()
        .filter_map(|(m, _)| match m {
          RouteMethod::Exact(em) => Some(em.as_str()),
          RouteMethod::Any => None,
        })
        .collect();
      allowed.sort_unstable();
      allowed.dedup();
      return MatchResult::MethodNotAllowed(allowed);
    }

    let (&head, tail) = segments.split_first().unwrap();
    let mut best_405: Option<Vec<&'a str>> = None;

    // 1. Static match (highest priority).
    if let Some(child) = self.static_children.get(head) {
      let mark = params.len();
      match child.resolve(tail, method, params) {
        found @ MatchResult::Found(_) => return found,
        MatchResult::MethodNotAllowed(allow) => {
          params.truncate(mark);
          best_405 = Some(allow);
        }
        MatchResult::NotFound => params.truncate(mark),
      }
    }

    // 2. Named parameter match (`:id` / `{id}`).
    if let Some((name, child)) = &self.param_child {
      let mark = params.len();
      params.push((name.clone(), String::from(head)));
      match child.resolve(tail, method, params) {
        found @ MatchResult::Found(_) => return found,
        MatchResult::MethodNotAllowed(allow) => {
          params.truncate(mark);
          if best_405.is_none() {
            best_405 = Some(allow);
          }
        }
        MatchResult::NotFound => params.truncate(mark),
      }
    }

    // 3. Wildcard match (`*` / `*rest` / `{*rest}`).
    if let Some((name, child)) = &self.wildcard_child {
      let mark = params.len();
      params.push((name.clone(), segments.join("/")));
      match child.resolve(&[], method, params) {
        found @ MatchResult::Found(_) => return found,
        MatchResult::MethodNotAllowed(allow) => {
          params.truncate(mark);
          if best_405.is_none() {
            best_405 = Some(allow);
          }
        }
        MatchResult::NotFound => params.truncate(mark),
      }
    }

    match best_405 {
      Some(allow) => MatchResult::MethodNotAllowed(allow),
      None => MatchResult::NotFound,
    }
  }
}

fn method_not_allowed_response(allowed: &[&str]) -> Response {
  let allow_header = allowed.join(", ");
  Response::method_not_allowed("Method Not Allowed").header("allow", allow_header)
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
        self.root.insert(&segs, RouteMethod::Exact(method), Box::new(handler));
        self
      }

      pub fn any<F>(&mut self, path: &str, handler: F) -> &mut Self
      where
        F: $($handler_bound)+ + 'static,
      {
        let segs = split_path(path);
        self.root.insert(&segs, RouteMethod::Any, Box::new(handler));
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
    let mut entries = Vec::new();
    match self.root.resolve(&segs, &request.method, &mut entries) {
      MatchResult::Found(handler) => handler(request, RouteParams { entries }),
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
    let mut entries = Vec::new();
    match self.root.resolve(&segs, &request.method, &mut entries) {
      MatchResult::Found(handler) => handler(request, RouteParams { entries }, writer),
      MatchResult::MethodNotAllowed(allowed) => writer.send(method_not_allowed_response(&allowed)),
      MatchResult::NotFound => writer.send(Response::not_found("Not Found")),
    }
  }
}

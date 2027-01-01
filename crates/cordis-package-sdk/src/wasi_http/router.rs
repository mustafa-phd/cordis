use super::{FromRequest, IntoErrorResponse, IntoResponse, Method, Request, Response};
use alloc::{boxed::Box, collections::BTreeSet, string::String, vec::Vec};
use cordis_integrity::{HeapTable, fxhash::fx_hash_str};

type BoxedHandler = Box<dyn Fn(Request, Params) -> Response>;
type BoxedMiddleware = Box<dyn Fn(Request, Next<'_>) -> Response>;

/// Named path parameters captured by [`Router`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Params {
  entries: Vec<(String, String)>,
}

impl Params {
  /// Returns the captured value for `name`, if present.
  #[inline]
  pub fn get(&self, name: &str) -> Option<&str> {
    self.entries.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
  }
  /// Iterates over captured `(name, value)` pairs.
  #[inline]
  pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
    self.entries.iter().map(|(k, v)| (k.as_str(), v.as_str()))
  }
  #[inline]
  pub fn len(&self) -> usize {
    self.entries.len()
  }
  #[inline]
  pub fn is_empty(&self) -> bool {
    self.entries.is_empty()
  }
}

/// Continuation passed to [`Router`] middleware to invoke the next middleware or matched handler.
pub struct Next<'a> {
  router: &'a Router,
  index: usize,
}

impl Next<'_> {
  /// Runs the next middleware in the chain, or dispatches to the matched route handler.
  #[inline]
  pub fn run(self, req: Request) -> Response {
    self.router.run_middleware(self.index, req)
  }
}

struct RouteHandler {
  method: Option<Method>,
  param_names: Box<[Box<str>]>,
  handler: BoxedHandler,
}

struct RouteNode {
  static_children: HeapTable<Box<str>, RouteNode>,
  param_child: Option<Box<RouteNode>>,
  wildcard_child: Option<Box<RouteNode>>,
  handlers: Vec<RouteHandler>,
}

impl Default for RouteNode {
  fn default() -> Self {
    Self { static_children: HeapTable::with_seed(0), param_child: None, wildcard_child: None, handlers: Vec::new() }
  }
}

impl RouteNode {
  #[inline]
  fn has_children(&self) -> bool {
    !self.static_children.is_empty() || self.param_child.is_some() || self.wildcard_child.is_some()
  }
}

/// Zero-dependency, `#![no_std]` + `alloc` HTTP router with O(1) static dispatch,
/// per-route parameter names, method backtracking, trailing wildcard matching, and middleware.
pub struct Router {
  static_routes: HeapTable<Box<str>, Vec<RouteHandler>>,
  root: RouteNode,
  has_dynamic: bool,
  middlewares: Vec<BoxedMiddleware>,
}

impl Default for Router {
  fn default() -> Self {
    Self { static_routes: HeapTable::with_seed(0), root: RouteNode::default(), has_dynamic: false, middlewares: Vec::new() }
  }
}

#[derive(Clone, Copy)]
enum Capture<'a> {
  Segment(&'a str),
  Wildcard(&'a [&'a str]),
}

pub(super) fn percent_decode(input: &str, plus_as_space: bool) -> String {
  let bytes = input.as_bytes();
  if !bytes.iter().any(|&b| b == b'%' || (plus_as_space && b == b'+')) {
    return String::from(input);
  }
  let mut out = Vec::with_capacity(bytes.len());
  let mut i = 0;
  while i < bytes.len() {
    match bytes[i] {
      b'+' if plus_as_space => {
        out.push(b' ');
        i += 1;
      }
      b'%' if i + 2 < bytes.len() => {
        if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
          out.push((hi << 4) | lo);
          i += 3;
        } else {
          out.push(b'%');
          i += 1;
        }
      }
      b => {
        out.push(b);
        i += 1;
      }
    }
  }
  String::from_utf8_lossy(&out).into_owned()
}

#[inline]
fn hex_val(b: u8) -> Option<u8> {
  match b {
    b'0'..=b'9' => Some(b - b'0'),
    b'a'..=b'f' => Some(b - b'a' + 10),
    b'A'..=b'F' => Some(b - b'A' + 10),
    _ => None,
  }
}

fn canonical_static_path(segs: &[&str]) -> Box<str> {
  if segs.is_empty() {
    return Box::from("/");
  }
  let cap: usize = segs.iter().map(|s| s.len() + 1).sum();
  let mut out = String::with_capacity(cap);
  for seg in segs {
    out.push('/');
    out.push_str(seg);
  }
  out.into_boxed_str()
}

#[cold]
fn canonicalize_path_slow(path: &str) -> String {
  let mut out = String::with_capacity(path.len().max(1));
  for seg in path.split('/').filter(|s| !s.is_empty()) {
    out.push('/');
    out.push_str(seg);
  }
  if out.is_empty() {
    out.push('/');
  }
  out
}

fn insert_handler(handlers: &mut Vec<RouteHandler>, method: Option<Method>, param_names: Box<[Box<str>]>, handler: BoxedHandler) {
  if let Some(existing) = handlers.iter_mut().find(|h| h.method == method) {
    existing.param_names = param_names;
    existing.handler = handler;
  } else {
    handlers.push(RouteHandler { method, param_names, handler });
  }
}

#[inline]
fn find_handler<'a>(handlers: &'a [RouteHandler], method: &Method) -> Option<(&'a RouteHandler, bool)> {
  if let Some(h) = handlers.iter().find(|h| h.method.as_ref() == Some(method)) {
    return Some((h, false));
  }
  if *method == Method::Head
    && let Some(h) = handlers.iter().find(|h| h.method == Some(Method::Get))
  {
    return Some((h, true));
  }
  handlers.iter().find(|h| h.method.is_none()).map(|h| (h, false))
}

fn record_allowed<'a>(handlers: &'a [RouteHandler], allowed: &mut Option<BTreeSet<&'a str>>) {
  if handlers.is_empty() {
    return;
  }
  let set = allowed.get_or_insert_with(BTreeSet::new);
  for h in handlers {
    if let Some(method) = &h.method {
      set.insert(method.as_str());
      if *method == Method::Get {
        set.insert(Method::Head.as_str());
      }
    }
  }
}

fn format_allow_header(methods: BTreeSet<&str>) -> String {
  let mut out = String::new();
  for (idx, m) in methods.into_iter().enumerate() {
    if idx > 0 {
      out.push_str(", ");
    }
    out.push_str(m);
  }
  out
}

fn build_params(param_names: &[Box<str>], captures: &[Capture<'_>]) -> Params {
  if param_names.is_empty() {
    return Params::default();
  }
  let mut entries = Vec::with_capacity(param_names.len());
  for (name, cap) in param_names.iter().zip(captures.iter()) {
    if name.is_empty() {
      continue;
    }
    let val = match *cap {
      Capture::Segment(s) => percent_decode(s, false),
      Capture::Wildcard([]) => String::new(),
      Capture::Wildcard([only]) => percent_decode(only, false),
      Capture::Wildcard(parts) => percent_decode(&parts.join("/"), false),
    };
    entries.push((String::from(&**name), val));
  }
  Params { entries }
}

fn match_dynamic<'a, 'p>(node: &'a RouteNode, segs: &'p [&'p str], method: &Method, captures: &mut Vec<Capture<'p>>, allowed: &mut Option<BTreeSet<&'a str>>) -> Option<(&'a RouteHandler, bool)> {
  if let Some((&head, rest)) = segs.split_first() {
    if let Some(child) = node.static_children.get_by_hash(fx_hash_str(head), |k| &**k == head)
      && let Some(hit) = match_dynamic(child, rest, method, captures, allowed)
    {
      return Some(hit);
    }
    if let Some(child) = &node.param_child {
      let cp = captures.len();
      captures.push(Capture::Segment(head));
      if let Some(hit) = match_dynamic(child, rest, method, captures, allowed) {
        return Some(hit);
      }
      captures.truncate(cp);
    }
    if let Some(child) = &node.wildcard_child {
      let cp = captures.len();
      if child.has_children() {
        for k in (0..segs.len()).rev() {
          captures.push(Capture::Wildcard(&segs[..k]));
          if let Some(hit) = match_dynamic(child, &segs[k..], method, captures, allowed) {
            return Some(hit);
          }
          captures.truncate(cp);
        }
      }
      if !child.handlers.is_empty() {
        captures.push(Capture::Wildcard(segs));
        if let Some(hit) = find_handler(&child.handlers, method) {
          return Some(hit);
        }
        record_allowed(&child.handlers, allowed);
        captures.truncate(cp);
      }
    }
    None
  } else {
    if !node.handlers.is_empty() {
      if let Some(hit) = find_handler(&node.handlers, method) {
        return Some(hit);
      }
      record_allowed(&node.handlers, allowed);
    }
    if let Some(child) = &node.wildcard_child {
      let cp = captures.len();
      captures.push(Capture::Wildcard(&[]));
      if let Some(hit) = match_dynamic(child, &[], method, captures, allowed) {
        return Some(hit);
      }
      captures.truncate(cp);
    }
    None
  }
}

#[inline]
fn invoke_handler(handler: &RouteHandler, is_head_fallback: bool, req: Request, params: Params) -> Response {
  let mut resp = (handler.handler)(req, params);
  if is_head_fallback {
    resp.body.clear();
    resp.trailers = None;
  }
  resp
}

impl Router {
  pub fn new() -> Self {
    Self::default()
  }

  fn lookup_static(&self, path: &str) -> Option<&[RouteHandler]> {
    if path.is_empty() || path == "/" {
      return self.static_routes.get_by_hash(fx_hash_str("/"), |k| &**k == "/").map(Vec::as_slice);
    }
    if path.starts_with('/') {
      let trimmed = path.strip_suffix('/').unwrap_or(path);
      if !trimmed.ends_with('/') && !trimmed.as_bytes().windows(2).any(|w| w == b"//") {
        return self.static_routes.get_by_hash(fx_hash_str(trimmed), |k| &**k == trimmed).map(Vec::as_slice);
      }
    }
    let canonical = canonicalize_path_slow(path);
    self.static_routes.get_by_hash(fx_hash_str(&canonical), |k| &**k == canonical.as_str()).map(Vec::as_slice)
  }

  fn register<F, R>(&mut self, method: Option<Method>, pattern: &str, handler: F) -> &mut Self
  where
    F: Fn(Request, Params) -> R + 'static,
    R: IntoResponse,
  {
    let segs: Vec<&str> = pattern.split('/').filter(|s| !s.is_empty()).collect();
    let boxed: BoxedHandler = Box::new(move |req, params| handler(req, params).into_response());
    let is_dynamic = segs.iter().any(|s| s.starts_with(':') || s.starts_with('*'));
    if !is_dynamic {
      let key = canonical_static_path(&segs);
      let hash = fx_hash_str(&key);
      let handlers = self.static_routes.get_or_insert_by_hash(hash, |k| *k == key, || key.clone(), Vec::new);
      insert_handler(handlers, method, Box::new([]), boxed);
      return self;
    }

    self.has_dynamic = true;
    let mut node = &mut self.root;
    let mut param_names = Vec::new();
    for seg in segs {
      if let Some(wild) = seg.strip_prefix('*') {
        param_names.push(Box::from(wild));
        node = node.wildcard_child.get_or_insert_with(|| Box::new(RouteNode::default()));
      } else if let Some(param) = seg.strip_prefix(':') {
        param_names.push(Box::from(param));
        node = node.param_child.get_or_insert_with(|| Box::new(RouteNode::default()));
      } else {
        let hash = fx_hash_str(seg);
        node = node.static_children.get_or_insert_by_hash(hash, |k| &**k == seg, || Box::from(seg), RouteNode::default);
      }
    }
    insert_handler(node.handlers.as_mut(), method, param_names.into_boxed_slice(), boxed);
    self
  }

  /// Registers a handler for a specific HTTP [`Method`] and path pattern.
  pub fn route<F, R>(&mut self, method: Method, pattern: &str, handler: F) -> &mut Self
  where
    F: Fn(Request, Params) -> R + 'static,
    R: IntoResponse,
  {
    self.register(Some(method), pattern, handler)
  }

  /// Registers a typed handler that extracts `T: FromRequest` before invoking `handler`.
  pub fn route_typed<T, F, R>(&mut self, method: Method, pattern: &str, handler: F) -> &mut Self
  where
    T: FromRequest,
    F: Fn(T) -> R + 'static,
    R: IntoResponse,
  {
    self.route(method, pattern, move |req, params| match T::from_request(&req, &params) {
      Ok(extracted) => handler(extracted).into_response(),
      Err(err) => err.into_error_response(),
    })
  }

  /// Registers a fallback handler matching any HTTP method for `pattern`.
  pub fn any<F, R>(&mut self, pattern: &str, handler: F) -> &mut Self
  where
    F: Fn(Request, Params) -> R + 'static,
    R: IntoResponse,
  {
    self.register(None, pattern, handler)
  }

  /// Appends a middleware to the router's execution chain (first registered is outermost).
  pub fn middleware<F, R>(&mut self, mw: F) -> &mut Self
  where
    F: Fn(Request, Next<'_>) -> R + 'static,
    R: IntoResponse,
  {
    self.middlewares.push(Box::new(move |req, next| mw(req, next).into_response()));
    self
  }

  fn run_middleware(&self, index: usize, req: Request) -> Response {
    if let Some(mw) = self.middlewares.get(index) { mw(req, Next { router: self, index: index + 1 }) } else { self.dispatch(req) }
  }

  fn dispatch(&self, req: Request) -> Response {
    let mut allowed: Option<BTreeSet<&str>> = None;
    if let Some(static_handlers) = self.lookup_static(req.path()) {
      if let Some((handler, is_head_fallback)) = find_handler(static_handlers, &req.method) {
        return invoke_handler(handler, is_head_fallback, req, Params::default());
      }
      record_allowed(static_handlers, &mut allowed);
    }

    if self.has_dynamic {
      let mut stack_segs = [""; 16];
      let mut heap_segs: Option<Vec<&str>> = None;
      let mut seg_len = 0usize;
      for seg in req.path().split('/').filter(|s| !s.is_empty()) {
        if let Some(vec) = &mut heap_segs {
          vec.push(seg);
        } else if seg_len < stack_segs.len() {
          stack_segs[seg_len] = seg;
          seg_len += 1;
        } else {
          let mut vec = Vec::with_capacity(stack_segs.len() * 2);
          vec.extend_from_slice(&stack_segs);
          vec.push(seg);
          heap_segs = Some(vec);
        }
      }
      let segs: &[&str] = heap_segs.as_deref().unwrap_or(&stack_segs[..seg_len]);
      let mut captures = Vec::new();
      if let Some((handler, is_head_fallback)) = match_dynamic(&self.root, segs, &req.method, &mut captures, &mut allowed) {
        let params = build_params(&handler.param_names, &captures);
        return invoke_handler(handler, is_head_fallback, req, params);
      }
    }

    if let Some(methods) = allowed {
      let allow = format_allow_header(methods);
      return Response::method_not_allowed("Method Not Allowed").header("allow", allow);
    }
    Response::not_found("Not Found")
  }

  /// Dispatches an incoming [`Request`], running registered middlewares and returning
  /// automatic `404` or `405` (`Allow`) responses when no route matches.
  pub fn handle(&self, req: Request) -> Response {
    if self.middlewares.is_empty() { self.dispatch(req) } else { self.run_middleware(0, req) }
  }
}

macro_rules! impl_router_methods {
  ($($fn:ident => $variant:ident),+ $(,)?) => {
    impl Router {
      $(
        pub fn $fn<F, R>(&mut self, pattern: &str, handler: F) -> &mut Self
        where
          F: Fn(Request, Params) -> R + 'static,
          R: IntoResponse,
        {
          self.route(Method::$variant, pattern, handler)
        }
      )+
    }
  };
}

impl_router_methods!(get => Get, post => Post, put => Put, patch => Patch, delete => Delete, head => Head, options => Options);

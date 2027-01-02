mod normalize;
mod sse;
mod trie;

use super::{DEFAULT_MAX_HTTP_BODY_BYTES, Handler, HttpError, IncomingBodyStream, IntoResponse, Method, Request, Response, ResponseWriter, StreamingRequest};
use alloc::{boxed::Box, collections::BTreeSet, string::String, vec::Vec};
use cordis_integrity::{HeapTable, fxhash::fx_hash_str};
use core::cell::{Cell, RefCell};
pub(super) use normalize::percent_decode;
use normalize::{canonical_static_path, normalize_request_in_place};
pub use sse::{Body, EVENT_STREAM_CONTENT_TYPE, Event, Sse, SseWriter};
use trie::{
  CaptureBuf, HandlerKind, MatchState, PathPrefix, RouteHandler, RouteNode, build_params, combine_param_names, find_handler, format_allow_header, insert_handler, insert_static_child, match_dynamic,
  merge_route_node, record_allowed, walk_or_insert_trie,
};

const DEFERRED_STREAMING_SENTINEL: &str = "\0cordis-deferred-streaming";

struct DeferredStreaming<'a, S> {
  token: u64,
  req: Request,
  handler: &'a BoxedStreamingHandler<S>,
  params: Params,
}

struct StreamingContext<'a, S> {
  streaming_body: RefCell<Option<IncomingBodyStream>>,
  deferred: RefCell<Option<DeferredStreaming<'a, S>>>,
  next_token: Cell<u64>,
}

impl<'a, S> StreamingContext<'a, S> {
  fn new(body: IncomingBodyStream) -> Self {
    Self { streaming_body: RefCell::new(Some(body)), deferred: RefCell::new(None), next_token: Cell::new(0) }
  }

  fn clear_deferred(&self) {
    *self.deferred.borrow_mut() = None;
  }

  fn defer(&self, req: Request, handler: &'a BoxedStreamingHandler<S>, params: Params) -> Response {
    let token = self.next_token.get() + 1;
    self.next_token.set(token);
    *self.deferred.borrow_mut() = Some(DeferredStreaming { token, req, handler, params });
    Response::new(200, Vec::new()).header(DEFERRED_STREAMING_SENTINEL, alloc::format!("{token}"))
  }

  fn read_body_for_buffered(&self, req: &mut Request, limit: usize) -> Result<(), HttpError> {
    if req.body.is_empty()
      && let Some(mut body) = self.streaming_body.borrow_mut().take()
    {
      req.body = body.read_to_end(limit)?;
    }
    Ok(())
  }
}

pub(super) type BoxedHandler<S> = Box<dyn Fn(Request, Params, &S) -> Response>;
pub(super) type BoxedStreamingHandler<S> = Box<dyn Fn(StreamingRequest, Params, &S, ResponseWriter) -> Result<(), HttpError>>;
type BoxedMiddleware<S> = Box<dyn Fn(Request, Next<'_, S>) -> Response>;
type BoxedFallback<S> = Box<dyn Fn(Request, &S) -> Response>;

struct MiddlewareEntry<S> {
  prefix: Option<PathPrefix>,
  handler: BoxedMiddleware<S>,
}

/// Named path parameters captured by [`Router`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Params {
  entries: Vec<(String, String)>,
}

impl Params {
  pub(super) fn from_entries(entries: Vec<(String, String)>) -> Self {
    Self { entries }
  }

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
pub struct Next<'a, S = ()> {
  router: &'a Router<S>,
  index: usize,
  is_head: &'a Cell<bool>,
  streaming: Option<&'a StreamingContext<'a, S>>,
}

impl<S> Clone for Next<'_, S> {
  #[inline]
  fn clone(&self) -> Self {
    *self
  }
}

impl<S> Copy for Next<'_, S> {}

impl<S> Next<'_, S> {
  /// Runs the next middleware in the chain, or dispatches to the matched route handler.
  #[inline]
  pub fn run(self, req: Request) -> Response {
    self.router.run_middleware(self.index, req, self.is_head, self.streaming)
  }

  /// Returns a shared reference to the [`Router`]'s state.
  #[inline]
  pub fn state(&self) -> &S {
    &self.router.state
  }
}

/// Zero-dependency, `#![no_std]` + `alloc` HTTP router with O(1) static dispatch,
/// per-route parameter names, method backtracking, linear-time wildcard matching,
/// typed shared state, middleware, and first-class streaming/SSE support.
pub struct Router<S = ()> {
  state: S,
  static_routes: HeapTable<Box<str>, Vec<RouteHandler<S>>>,
  root: RouteNode<S>,
  node_count: usize,
  has_dynamic: bool,
  middlewares: Vec<MiddlewareEntry<S>>,
  fallbacks: Vec<(Option<PathPrefix>, BoxedFallback<S>)>,
  max_request_body_bytes: usize,
}

impl<S: Default> Default for Router<S> {
  fn default() -> Self {
    Self::with_state(S::default())
  }
}

enum RouteMatch<'a, S> {
  Hit(&'a RouteHandler<S>, Params),
  MethodNotAllowed(String),
  NotFound,
}

impl Router<()> {
  pub fn new() -> Self {
    Self::with_state(())
  }
}

impl<S> Router<S> {
  /// Creates a new [`Router`] carrying shared application `state`.
  pub fn with_state(state: S) -> Self {
    Self {
      state,
      static_routes: HeapTable::with_seed(0),
      root: RouteNode::new(0),
      node_count: 1,
      has_dynamic: false,
      middlewares: Vec::new(),
      fallbacks: Vec::new(),
      max_request_body_bytes: DEFAULT_MAX_HTTP_BODY_BYTES,
    }
  }

  /// Configures the maximum request body size read when [`Self::handle_streaming`]
  /// dispatches to a buffered handler or middleware (defaults to [`DEFAULT_MAX_HTTP_BODY_BYTES`]).
  #[inline]
  pub fn max_request_body_bytes(&mut self, limit: usize) -> &mut Self {
    self.max_request_body_bytes = limit;
    self
  }

  /// Returns a shared reference to the router's state.
  #[inline]
  pub fn state(&self) -> &S {
    &self.state
  }

  #[inline]
  fn lookup_static_canonical(&self, canonical_path: &str) -> Option<&[RouteHandler<S>]> {
    self.static_routes.get_by_hash(fx_hash_str(canonical_path), |k| &**k == canonical_path).map(Vec::as_slice)
  }

  fn register_kind(&mut self, method: Option<Method>, pattern: &str, kind: HandlerKind<S>) -> &mut Self {
    let segs: Vec<&str> = pattern.split('/').filter(|s| !s.is_empty()).collect();
    let is_dynamic = segs.iter().any(|s| s.starts_with(':') || s.starts_with('*'));
    if !is_dynamic {
      let key = canonical_static_path(&segs);
      let hash = fx_hash_str(&key);
      let handlers = self.static_routes.get_or_insert_by_hash(hash, |k| *k == key, || key.clone(), Vec::new);
      insert_handler(handlers, method, Box::new([]), kind);
      return self;
    }

    self.has_dynamic = true;
    let (node, param_names) = walk_or_insert_trie(&mut self.root, &segs, &mut self.node_count);
    insert_handler(node.handlers.as_mut(), method, param_names.into_boxed_slice(), kind);
    self
  }

  fn register_boxed(&mut self, method: Option<Method>, pattern: &str, boxed: BoxedHandler<S>) -> &mut Self {
    self.register_kind(method, pattern, HandlerKind::Buffered(boxed))
  }

  fn register<F, R>(&mut self, method: Option<Method>, pattern: &str, handler: F) -> &mut Self
  where
    F: Fn(Request, Params) -> R + 'static,
    R: IntoResponse,
  {
    self.register_boxed(method, pattern, Box::new(move |req, params, _state| handler(req, params).into_response()))
  }

  /// Registers a handler for a specific HTTP [`Method`] and path pattern.
  pub fn route<F, R>(&mut self, method: Method, pattern: &str, handler: F) -> &mut Self
  where
    F: Fn(Request, Params) -> R + 'static,
    R: IntoResponse,
  {
    self.register(Some(method), pattern, handler)
  }

  /// Registers a typed handler implementing [`Handler`] (zero or more [`FromRequest`](super::FromRequest) extractors).
  pub fn route_typed<T, H>(&mut self, method: Method, pattern: &str, handler: H) -> &mut Self
  where
    H: Handler<T, S>,
  {
    self.register_boxed(Some(method), pattern, Box::new(move |req, params, state| handler.call(req, params, state)))
  }

  /// Registers a streaming handler for `method` and `pattern` that writes directly to a [`ResponseWriter`].
  pub fn route_streaming<F>(&mut self, method: Method, pattern: &str, handler: F) -> &mut Self
  where
    F: Fn(StreamingRequest, Params, ResponseWriter) -> Result<(), HttpError> + 'static,
  {
    self.route_streaming_with_state(method, pattern, move |req, params, _state, writer| handler(req, params, writer))
  }

  /// Registers a streaming handler with shared router state `&S`.
  pub fn route_streaming_with_state<F>(&mut self, method: Method, pattern: &str, handler: F) -> &mut Self
  where
    F: Fn(StreamingRequest, Params, &S, ResponseWriter) -> Result<(), HttpError> + 'static,
  {
    self.register_kind(Some(method), pattern, HandlerKind::Streaming(Box::new(handler)))
  }

  /// Registers a streaming handler returning a [`Response<Body>`] (including [`Sse`] via `Into`).
  pub fn route_body<F, R>(&mut self, method: Method, pattern: &str, handler: F) -> &mut Self
  where
    F: Fn(StreamingRequest, Params) -> R + 'static,
    R: Into<Response<Body>>,
  {
    self.route_streaming(method, pattern, move |req, params, writer| handler(req, params).into().send_to(writer))
  }

  /// Registers a `GET` Server-Sent Events (SSE) streaming route.
  pub fn sse<F>(&mut self, pattern: &str, handler: F) -> &mut Self
  where
    F: Fn(StreamingRequest, Params, SseWriter<'static>) -> Result<(), HttpError> + 'static,
  {
    self.sse_with_state(pattern, move |req, params, _state, sse| handler(req, params, sse))
  }

  /// Registers a `GET` Server-Sent Events (SSE) streaming route with shared router state `&S`.
  pub fn sse_with_state<F>(&mut self, pattern: &str, handler: F) -> &mut Self
  where
    F: Fn(StreamingRequest, Params, &S, SseWriter<'static>) -> Result<(), HttpError> + 'static,
  {
    self.route_streaming_with_state(Method::Get, pattern, move |req, params, state, writer| {
      let sse = SseWriter::start(writer)?;
      handler(req, params, state, sse)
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

  /// Registers a typed fallback handler matching any HTTP method for `pattern`.
  pub fn any_typed<T, H>(&mut self, pattern: &str, handler: H) -> &mut Self
  where
    H: Handler<T, S>,
  {
    self.register_boxed(None, pattern, Box::new(move |req, params, state| handler.call(req, params, state)))
  }

  /// Registers a streaming fallback handler matching any HTTP method for `pattern`.
  pub fn any_streaming<F>(&mut self, pattern: &str, handler: F) -> &mut Self
  where
    F: Fn(StreamingRequest, Params, ResponseWriter) -> Result<(), HttpError> + 'static,
  {
    self.register_kind(None, pattern, HandlerKind::Streaming(Box::new(move |req, params, _state, writer| handler(req, params, writer))))
  }

  /// Appends a middleware to the router's execution chain (first registered is outermost).
  pub fn middleware<F, R>(&mut self, mw: F) -> &mut Self
  where
    F: Fn(Request, Next<'_, S>) -> R + 'static,
    R: IntoResponse,
  {
    self.middlewares.push(MiddlewareEntry { prefix: None, handler: Box::new(move |req, next| mw(req, next).into_response()) });
    self
  }

  /// Appends a middleware that runs only when the normalized request path matches `prefix` on a segment boundary.
  pub fn middleware_for<F, R>(&mut self, prefix: &str, mw: F) -> &mut Self
  where
    F: Fn(Request, Next<'_, S>) -> R + 'static,
    R: IntoResponse,
  {
    self.middlewares.push(MiddlewareEntry { prefix: PathPrefix::parse(prefix), handler: Box::new(move |req, next| mw(req, next).into_response()) });
    self
  }

  /// Registers a custom 404 fallback handler invoked when no route matches (never invoked for 405).
  pub fn fallback<F, R>(&mut self, handler: F) -> &mut Self
  where
    F: Fn(Request) -> R + 'static,
    R: IntoResponse,
  {
    self.fallback_with_state(move |req, _state| handler(req))
  }

  /// Registers a custom 404 fallback handler with access to router state.
  pub fn fallback_with_state<F, R>(&mut self, handler: F) -> &mut Self
  where
    F: Fn(Request, &S) -> R + 'static,
    R: IntoResponse,
  {
    self.insert_fallback(None, Box::new(move |req, state| handler(req, state).into_response()));
    self
  }

  fn insert_fallback(&mut self, prefix: Option<PathPrefix>, handler: BoxedFallback<S>) {
    if let Some(existing) = self.fallbacks.iter_mut().find(|(p, _)| *p == prefix) {
      existing.1 = handler;
    } else {
      self.fallbacks.push((prefix, handler));
    }
  }

  /// Mounts a sub-router under `prefix`, scoping its routes, middlewares, and fallbacks.
  pub fn nest(&mut self, prefix: &str, sub: Router<S>) -> &mut Self {
    let prefix_segs: Vec<&str> = prefix.split('/').filter(|s| !s.is_empty()).collect();
    let prefix_scope = PathPrefix::parse_segs(&prefix_segs);
    let prefix_is_dynamic = matches!(prefix_scope, Some(PathPrefix::Dynamic(_)));

    if prefix_is_dynamic {
      if !sub.static_routes.is_empty() || sub.has_dynamic {
        self.has_dynamic = true;
        let (node, prefix_params) = walk_or_insert_trie(&mut self.root, &prefix_segs, &mut self.node_count);
        let prefix_params_slice = prefix_params.as_slice();
        for (sub_path, handlers) in sub.static_routes {
          let mut target = &mut *node;
          for seg in sub_path.split('/').filter(|s| !s.is_empty()) {
            target = insert_static_child(target, seg, &mut self.node_count);
          }
          for h in handlers {
            let param_names = combine_param_names(prefix_params_slice, h.param_names);
            insert_handler(&mut target.handlers, h.method, param_names, h.handler);
          }
        }
        if sub.has_dynamic {
          merge_route_node(node, sub.root, &mut self.node_count, prefix_params_slice);
        }
      }
    } else {
      let prefix_static = match &prefix_scope {
        Some(PathPrefix::Static(pre)) => Some(pre),
        _ => None,
      };
      for (sub_path, handlers) in sub.static_routes {
        let key = match prefix_static {
          None => sub_path,
          Some(pre) if &*sub_path == "/" => pre.clone(),
          Some(pre) => {
            let mut full = String::with_capacity(pre.len() + sub_path.len());
            full.push_str(pre);
            full.push_str(&sub_path);
            full.into_boxed_str()
          }
        };
        let hash = fx_hash_str(&key);
        let dst = self.static_routes.get_or_insert_by_hash(hash, |k| *k == key, || key.clone(), Vec::new);
        for h in handlers {
          insert_handler(dst, h.method, h.param_names, h.handler);
        }
      }
      if sub.has_dynamic {
        self.has_dynamic = true;
        let (node, prefix_params) = walk_or_insert_trie(&mut self.root, &prefix_segs, &mut self.node_count);
        merge_route_node(node, sub.root, &mut self.node_count, &prefix_params);
      }
    }

    for entry in sub.middlewares {
      let scoped = PathPrefix::join(prefix_scope.as_ref(), entry.prefix);
      self.middlewares.push(MiddlewareEntry { prefix: scoped, handler: entry.handler });
    }

    for (fb_prefix, fb_handler) in sub.fallbacks {
      let scoped = PathPrefix::join(prefix_scope.as_ref(), fb_prefix);
      self.insert_fallback(scoped, fb_handler);
    }

    self
  }

  /// Merges all routes, middlewares, and fallbacks from `other` into `self` at the root.
  pub fn merge(&mut self, other: Router<S>) -> &mut Self {
    self.nest("/", other)
  }

  fn match_route<'a>(&'a self, normalized: &str, method: &Method) -> RouteMatch<'a, S> {
    let mut allowed: Option<BTreeSet<&str>> = None;
    if let Some(static_handlers) = self.lookup_static_canonical(normalized) {
      if let Some(handler) = find_handler(static_handlers, method) {
        return RouteMatch::Hit(handler, Params::default());
      }
      record_allowed(static_handlers, &mut allowed);
    }

    if self.has_dynamic {
      let mut stack_segs = [""; 16];
      let mut heap_segs: Option<Vec<&str>> = None;
      let mut seg_len = 0usize;
      for seg in normalized.split('/').filter(|s| !s.is_empty()) {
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
      let mut st = MatchState { segs, method, node_count: self.node_count, captures: CaptureBuf::new(), allowed: &mut allowed, cache: None };
      if let Some(handler) = match_dynamic(&self.root, 0, &mut st) {
        return RouteMatch::Hit(handler, build_params(&handler.param_names, st.captures.as_slice()));
      }
    }

    match allowed {
      Some(methods) => RouteMatch::MethodNotAllowed(format_allow_header(methods)),
      None => RouteMatch::NotFound,
    }
  }

  fn find_fallback(&self, normalized: &str) -> Option<&BoxedFallback<S>> {
    self.fallbacks.iter().filter(|(p, _)| p.as_ref().is_none_or(|pre| pre.matches(normalized))).max_by_key(|(p, _)| p.as_ref().map_or((0, 0, 0), PathPrefix::specificity)).map(|(_, fb)| fb)
  }

  fn run_middleware<'a>(&'a self, index: usize, mut req: Request, is_head: &'a Cell<bool>, streaming: Option<&'a StreamingContext<'a, S>>) -> Response {
    if index > 0 && normalize_request_in_place(&mut req).is_err() {
      if let Some(ctx) = streaming {
        ctx.clear_deferred();
      }
      return Response::bad_request("Bad Request");
    }
    let mut idx = index;
    while let Some(entry) = self.middlewares.get(idx) {
      let matches = entry.prefix.as_ref().is_none_or(|p| p.matches(req.path()));
      if matches {
        return (entry.handler)(req, Next { router: self, index: idx + 1, is_head, streaming });
      }
      idx += 1;
    }
    self.dispatch_normalized(req, is_head, streaming)
  }

  fn dispatch_normalized<'a>(&'a self, mut req: Request, is_head: &Cell<bool>, streaming: Option<&StreamingContext<'a, S>>) -> Response {
    if let Some(ctx) = streaming {
      ctx.clear_deferred();
    }
    if req.method == Method::Head {
      is_head.set(true);
    }
    match self.match_route(req.path(), &req.method) {
      RouteMatch::Hit(handler, params) => match &handler.handler {
        HandlerKind::Buffered(h) => {
          if let Some(ctx) = streaming
            && let Err(err) = ctx.read_body_for_buffered(&mut req, self.max_request_body_bytes)
          {
            return err.to_response();
          }
          h(req, params, &self.state)
        }
        HandlerKind::Streaming(h) => {
          if let Some(ctx) = streaming {
            return ctx.defer(req, h, params);
          }
          #[cfg(not(all(target_arch = "wasm32", feature = "wasi-http")))]
          {
            super::transport::run_in_memory_streaming(req, |sreq, writer| h(sreq, params, &self.state, writer)).unwrap_or_else(|e| e.to_response())
          }
          #[cfg(all(target_arch = "wasm32", feature = "wasi-http"))]
          {
            let _ = (h, params);
            Response::internal_error("streaming route requires Router::handle_streaming")
          }
        }
      },
      RouteMatch::MethodNotAllowed(allow) => Response::method_not_allowed("Method Not Allowed").header("allow", allow),
      RouteMatch::NotFound => {
        if let Some(fb) = self.find_fallback(req.path()) {
          if let Some(ctx) = streaming
            && let Err(err) = ctx.read_body_for_buffered(&mut req, self.max_request_body_bytes)
          {
            return err.to_response();
          }
          fb(req, &self.state)
        } else {
          Response::not_found("Not Found")
        }
      }
    }
  }

  /// Dispatches an incoming buffered [`Request`], normalizing the request path before running
  /// registered middlewares and returning automatic `404` or `405` (`Allow`) responses.
  pub fn handle(&self, mut req: Request) -> Response {
    let is_head = Cell::new(req.method == Method::Head);
    let mut resp = if normalize_request_in_place(&mut req).is_err() {
      Response::bad_request("Bad Request")
    } else if self.middlewares.is_empty() {
      self.dispatch_normalized(req, &is_head, None)
    } else {
      self.run_middleware(0, req, &is_head, None)
    };
    if is_head.get() {
      resp.body.clear();
      resp.trailers = None;
    }
    resp
  }

  /// Dispatches an incoming [`StreamingRequest`] directly to a [`ResponseWriter`].
  ///
  /// Streaming and SSE routes execute without buffering request or response bodies
  /// (even when middleware is registered); buffered routes lazily read the request body
  /// up to [`Self::max_request_body_bytes`] and send their response through `writer`.
  pub fn handle_streaming(&self, mut req: StreamingRequest, mut writer: ResponseWriter) -> Result<(), HttpError> {
    if req.method == Method::Head {
      writer.suppress_body();
    }
    if normalize_request_in_place(&mut req).is_err() {
      return writer.send(Response::bad_request("Bad Request"));
    }
    let has_matching_mw = !self.middlewares.is_empty() && {
      let path = req.path();
      self.middlewares.iter().any(|e| e.prefix.as_ref().is_none_or(|p| p.matches(path)))
    };
    if has_matching_mw {
      let is_head = Cell::new(req.method == Method::Head);
      let mut detached_body = None;
      let req = req.map_body(|b| {
        detached_body = Some(b);
        Vec::new()
      });
      let ctx = StreamingContext::new(detached_body.expect("request body detached"));
      let mut resp = self.run_middleware(0, req, &is_head, Some(&ctx));
      if is_head.get() {
        writer.suppress_body();
      }
      let sentinel_token = match resp.header_value(DEFERRED_STREAMING_SENTINEL) {
        Some(v) => {
          let parsed = v.parse::<u64>().ok();
          resp.headers.remove(DEFERRED_STREAMING_SENTINEL);
          parsed
        }
        None => None,
      };
      if let Some(token) = sentinel_token
        && resp.status == 200
        && resp.body.is_empty()
        && let Some(deferred) = ctx.deferred.borrow_mut().take()
        && deferred.token == token
      {
        let sreq = if deferred.req.body.is_empty() {
          let body = ctx.streaming_body.borrow_mut().take().unwrap_or_else(|| IncomingBodyStream::from_buffered_request(Vec::new(), None));
          deferred.req.map_body(|_| body)
        } else {
          deferred.req.map_body(|b| IncomingBodyStream::from_buffered_request(b, None))
        };
        writer.append_headers(resp.headers);
        return (deferred.handler)(sreq, deferred.params, &self.state, writer);
      }
      if is_head.get() {
        resp.body.clear();
        resp.trailers = None;
      }
      return writer.send(resp);
    }

    match self.match_route(req.path(), &req.method) {
      RouteMatch::Hit(handler, params) => match &handler.handler {
        HandlerKind::Streaming(h) => h(req, params, &self.state, writer),
        HandlerKind::Buffered(h) => {
          let body = match req.body.read_to_end(self.max_request_body_bytes) {
            Ok(b) => b,
            Err(err) => return writer.send(err.to_response()),
          };
          writer.send(h(req.map_body(|_| body), params, &self.state))
        }
      },
      RouteMatch::MethodNotAllowed(allow) => writer.send(Response::method_not_allowed("Method Not Allowed").header("allow", allow)),
      RouteMatch::NotFound => {
        if let Some(fb) = self.find_fallback(req.path()) {
          let body = match req.body.read_to_end(self.max_request_body_bytes) {
            Ok(b) => b,
            Err(err) => return writer.send(err.to_response()),
          };
          writer.send(fb(req.map_body(|_| body), &self.state))
        } else {
          writer.send(Response::not_found("Not Found"))
        }
      }
    }
  }

  /// Dispatches a buffered [`Request`] through [`Self::handle_streaming`] in memory on native targets.
  #[cfg(not(all(target_arch = "wasm32", feature = "wasi-http")))]
  pub fn dispatch_streaming(&self, req: Request) -> Result<Response, HttpError> {
    super::transport::run_in_memory_streaming(req, |sreq, writer| self.handle_streaming(sreq, writer))
  }
}

macro_rules! impl_router_methods {
  ($($fn:ident / $typed_fn:ident / $stream_fn:ident => $variant:ident),+ $(,)?) => {
    impl<S> Router<S> {
      $(
        pub fn $fn<F, R>(&mut self, pattern: &str, handler: F) -> &mut Self
        where
          F: Fn(Request, Params) -> R + 'static,
          R: IntoResponse,
        {
          self.route(Method::$variant, pattern, handler)
        }
        pub fn $typed_fn<T, H>(&mut self, pattern: &str, handler: H) -> &mut Self
        where
          H: Handler<T, S>,
        {
          self.route_typed(Method::$variant, pattern, handler)
        }
        pub fn $stream_fn<F>(&mut self, pattern: &str, handler: F) -> &mut Self
        where
          F: Fn(StreamingRequest, Params, ResponseWriter) -> Result<(), HttpError> + 'static,
        {
          self.route_streaming(Method::$variant, pattern, handler)
        }
      )+
    }
  };
}

impl_router_methods!(
  get / get_typed / get_streaming => Get,
  post / post_typed / post_streaming => Post,
  put / put_typed / put_streaming => Put,
  patch / patch_typed / patch_streaming => Patch,
  delete / delete_typed / delete_streaming => Delete,
  head / head_typed / head_streaming => Head,
  options / options_typed / options_streaming => Options
);

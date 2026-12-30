//! Compact `#![no_std]` + `alloc` segment-trie HTTP router for WASI HTTP (`wasi:http@0.2.0`).
mod trie;

use super::{HttpError, IntoResponse, Method, Request, Response, ResponseWriter, StreamingRequest};
use alloc::{boxed::Box, sync::Arc, vec::Vec};
pub use trie::RouteParams;
use trie::{AllowedMethods, MatchCtx, MatchValues, RouteEntry, TrieNode, build_route_params, method_not_allowed_response, strip_query};

pub type RouteHandler = Box<dyn Fn(Request, RouteParams) -> Response>;
pub type RouteNext<'a> = &'a dyn Fn(Request, RouteParams) -> Response;
pub type RouteMiddleware = Arc<dyn Fn(Request, RouteParams, RouteNext<'_>) -> Response>;
pub type StatefulRouteHandler<S> = Box<dyn Fn(Request, RouteParams, &S) -> Response>;
pub type StatefulRouteNext<'a, S> = &'a dyn Fn(Request, RouteParams, &S) -> Response;
pub type StatefulRouteMiddleware<S> = Arc<dyn Fn(Request, RouteParams, &S, StatefulRouteNext<'_, S>) -> Response>;
pub type StreamingRouteHandler = Box<dyn Fn(StreamingRequest, RouteParams, ResponseWriter) -> Result<(), HttpError>>;
pub type StreamingRouteNext<'a> = &'a dyn Fn(StreamingRequest, RouteParams, ResponseWriter) -> Result<(), HttpError>;
pub type StreamingRouteMiddleware = Arc<dyn Fn(StreamingRequest, RouteParams, ResponseWriter, StreamingRouteNext<'_>) -> Result<(), HttpError>>;
pub type StatefulStreamingRouteHandler<S> = Box<dyn Fn(StreamingRequest, RouteParams, ResponseWriter, &S) -> Result<(), HttpError>>;
pub type StatefulStreamingRouteNext<'a, S> = &'a dyn Fn(StreamingRequest, RouteParams, ResponseWriter, &S) -> Result<(), HttpError>;
pub type StatefulStreamingRouteMiddleware<S> = Arc<dyn Fn(StreamingRequest, RouteParams, ResponseWriter, &S, StatefulStreamingRouteNext<'_, S>) -> Result<(), HttpError>>;

macro_rules! define_router {
  ($name:ident, $handler_ty:ident, $mw_ty:ident, $next_ty:ident, $stateful_next:ident, ($($arg:ident : $aty:ty),+), [$($r_gen:ident : $r_bound:path),*], $ret_ty:ty, $h_ret:ty;
   box_handler($bh:ident) => $box_expr:expr;
   box_stateful($bs:ident) => $box_stateful_expr:expr;
   arc_mw($amw:ident) => $arc_expr:expr;
   arc_stateful_mw($asmw:ident) => $arc_stateful_expr:expr;
   handle($self:ident, $req:ident: $req_ty:ty $(, $w:ident: $w_ty:ty)?) {
     $(init => $init:stmt;)?
     found($e:ident, $p:ident) => $found:expr,
     fallback($fb:ident, $fb_p:ident) => $fb_expr:expr,
     err($r:ident) => $err:expr,
     finish($out:pat_param) => $finish:expr
   }) => {
    pub struct $name<S = ()> {
      root: TrieNode<$handler_ty<S>>,
      middlewares: Vec<$mw_ty<S>>,
      route_middlewares: Vec<$mw_ty<S>>,
      state: S,
    }
    impl Default for $name<()> {
      fn default() -> Self {
        Self::with_state(())
      }
    }
    impl $name<()> {
      pub fn new() -> Self {
        Self::default()
      }
    }
    impl<S: 'static> $name<S> {
      pub fn with_state(state: S) -> Self {
        Self { root: TrieNode::default(), middlewares: Vec::new(), route_middlewares: Vec::new(), state }
      }
      #[inline]
      pub fn state(&self) -> &S {
        &self.state
      }
      #[inline]
      pub fn state_mut(&mut self) -> &mut S {
        &mut self.state
      }
      fn dispatch_mw(mws: &[$mw_ty<S>], $($arg: $aty),+, state: &S, leaf: $stateful_next<'_, S>) -> $h_ret {
        match mws {
          [] => leaf($($arg),+, state),
          [first, rest @ ..] => first($($arg),+, state, &|$($arg),+, s| Self::dispatch_mw(rest, $($arg),+, s, leaf)),
        }
      }
      #[inline]
      fn run_mw(&self, $($arg: $aty),+, leaf: impl Fn($($aty),+, &S) -> $h_ret) -> $h_ret {
        if self.middlewares.is_empty() { leaf($($arg),+, &self.state) } else { Self::dispatch_mw(&self.middlewares, $($arg),+, &self.state, &leaf) }
      }
      #[inline]
      fn run_route_mw(&self, $($arg: $aty),+, leaf: impl Fn($($aty),+, &S) -> $h_ret) -> $h_ret {
        if self.route_middlewares.is_empty() {
          self.run_mw($($arg),+, leaf)
        } else {
          self.run_mw($($arg),+, |$($arg),+, s| Self::dispatch_mw(&self.route_middlewares, $($arg),+, s, &leaf))
        }
      }
      fn into_wrapped_root_parts(mut root: TrieNode<$handler_ty<S>>, middlewares: Vec<$mw_ty<S>>, route_middlewares: Vec<$mw_ty<S>>) -> TrieNode<$handler_ty<S>> {
        if !route_middlewares.is_empty() {
          let rmws: Arc<[$mw_ty<S>]> = Arc::from(route_middlewares);
          root = root.map_route_handlers(&|h| {
            let rmws = Arc::clone(&rmws);
            Box::new(move |$($arg),+, state: &S| Self::dispatch_mw(&rmws, $($arg),+, state, &*h)) as $handler_ty<S>
          });
        }
        if middlewares.is_empty() {
          root
        } else {
          let mws: Arc<[$mw_ty<S>]> = Arc::from(middlewares);
          root.map_handlers(&|h| {
            let mws = Arc::clone(&mws);
            Box::new(move |$($arg),+, state: &S| Self::dispatch_mw(&mws, $($arg),+, state, &*h)) as $handler_ty<S>
          })
        }
      }
      pub fn merge(&mut self, other: Self) -> &mut Self {
        self.nest("", other)
      }
      pub fn merge_with_state<S2: 'static>(&mut self, other: $name<S2>) -> &mut Self {
        self.nest_with_state("", other)
      }
      pub fn route<$($r_gen: $r_bound + 'static,)* F: Fn($($aty),+) -> $ret_ty + 'static>(&mut self, method: Method, path: &str, $bh: F) -> &mut Self {
        self.root.insert(strip_query(path), Some(method), $box_expr);
        self
      }
      pub fn route_with_state<$($r_gen: $r_bound + 'static,)* F: Fn($($aty),+, &S) -> $ret_ty + 'static>(&mut self, method: Method, path: &str, $bs: F) -> &mut Self {
        self.root.insert(strip_query(path), Some(method), $box_stateful_expr);
        self
      }
      pub fn any<$($r_gen: $r_bound + 'static,)* F: Fn($($aty),+) -> $ret_ty + 'static>(&mut self, path: &str, $bh: F) -> &mut Self {
        self.root.insert(strip_query(path), None, $box_expr);
        self
      }
      pub fn any_with_state<$($r_gen: $r_bound + 'static,)* F: Fn($($aty),+, &S) -> $ret_ty + 'static>(&mut self, path: &str, $bs: F) -> &mut Self {
        self.root.insert(strip_query(path), None, $box_stateful_expr);
        self
      }
      pub fn fallback<$($r_gen: $r_bound + 'static,)* F: Fn($($aty),+) -> $ret_ty + 'static>(&mut self, $bh: F) -> &mut Self {
        self.root.fallback = Some(Box::new(RouteEntry { handler: $box_expr, param_names: None }));
        self
      }
      pub fn fallback_with_state<$($r_gen: $r_bound + 'static,)* F: Fn($($aty),+, &S) -> $ret_ty + 'static>(&mut self, $bs: F) -> &mut Self {
        self.root.fallback = Some(Box::new(RouteEntry { handler: $box_stateful_expr, param_names: None }));
        self
      }
      pub fn middleware<$($r_gen: $r_bound + 'static,)* M: Fn($($aty),+, $next_ty<'_>) -> $ret_ty + 'static>(&mut self, $amw: M) -> &mut Self {
        self.middlewares.push($arc_expr);
        self
      }
      pub fn middleware_with_state<$($r_gen: $r_bound + 'static,)* M: Fn($($aty),+, &S, $stateful_next<'_, S>) -> $ret_ty + 'static>(&mut self, $asmw: M) -> &mut Self {
        self.middlewares.push($arc_stateful_expr);
        self
      }
      pub fn layer<$($r_gen: $r_bound + 'static,)* M: Fn($($aty),+, $next_ty<'_>) -> $ret_ty + 'static>(&mut self, mw: M) -> &mut Self {
        self.middleware(mw)
      }
      pub fn layer_with_state<$($r_gen: $r_bound + 'static,)* M: Fn($($aty),+, &S, $stateful_next<'_, S>) -> $ret_ty + 'static>(&mut self, mw: M) -> &mut Self {
        self.middleware_with_state(mw)
      }
      pub fn route_layer<$($r_gen: $r_bound + 'static,)* M: Fn($($aty),+, $next_ty<'_>) -> $ret_ty + 'static>(&mut self, $amw: M) -> &mut Self {
        self.route_middlewares.push($arc_expr);
        self
      }
      pub fn route_layer_with_state<$($r_gen: $r_bound + 'static,)* M: Fn($($aty),+, &S, $stateful_next<'_, S>) -> $ret_ty + 'static>(&mut self, $asmw: M) -> &mut Self {
        self.route_middlewares.push($arc_stateful_expr);
        self
      }
      pub fn nest(&mut self, prefix: &str, sub: Self) -> &mut Self {
        let sub_root = Self::into_wrapped_root_parts(sub.root, sub.middlewares, sub.route_middlewares);
        let mut params = Vec::new();
        self.root.walk_mut(strip_query(prefix), &mut params).merge_from(sub_root, &params);
        self
      }
      pub fn nest_with_state<S2: 'static>(&mut self, prefix: &str, sub: $name<S2>) -> &mut Self {
        let state = Arc::new(sub.state);
        let bound_root = $name::<S2>::into_wrapped_root_parts(sub.root, sub.middlewares, sub.route_middlewares).map_handlers(&|h| {
          let state = Arc::clone(&state);
          Box::new(move |$($arg),+, _: &S| h($($arg),+, &state)) as $handler_ty<S>
        });
        let mut params = Vec::new();
        self.root.walk_mut(strip_query(prefix), &mut params).merge_from(bound_root, &params);
        self
      }
      pub fn into_stateless(self) -> $name<()> {
        let state = Arc::new(self.state);
        let root = self.root.map_handlers(&|h| {
          let state = Arc::clone(&state);
          Box::new(move |$($arg),+, _: &()| h($($arg),+, &state)) as $handler_ty<()>
        });
        let wrap_mws = |mws: Vec<$mw_ty<S>>| -> Vec<$mw_ty<()>> {
          mws
            .into_iter()
            .map(|mw| {
              let state = Arc::clone(&state);
              Arc::new(move |$($arg),+, _: &(), next: $stateful_next<'_, ()>| mw($($arg),+, &state, &|$($arg),+, _| next($($arg),+, &()))) as $mw_ty<()>
            })
            .collect()
        };
        let middlewares = wrap_mws(self.middlewares);
        let route_middlewares = wrap_mws(self.route_middlewares);
        $name { root, middlewares, route_middlewares, state: () }
      }
      define_router!(@verbs ($($aty),+), [$($r_gen : $r_bound),*], $ret_ty;
        get/get_with_state => Get, post/post_with_state => Post, put/put_with_state => Put,
        patch/patch_with_state => Patch, delete/delete_with_state => Delete,
        head/head_with_state => Head, options/options_with_state => Options
      );
      #[inline]
      pub fn handle(&$self, $req: $req_ty $(, $w: $w_ty)?) -> $h_ret {
        $($init)?
        let mut ctx = MatchCtx { method: &$req.method, values: MatchValues::default(), allowed: AllowedMethods::default(), fallback: None, failed_probes: None };
        let $out = if let Some($e) = $self.root.resolve($req.path(), &mut ctx) {
          match build_route_params(&$e.param_names, ctx.values) {
            Ok($p) => $found,
            Err(_) => {
              let $r = Response::bad_request("invalid path parameters");
              $err
            }
          }
        } else if ctx.allowed.mask != 0 || !ctx.allowed.custom.is_empty() {
          let $r = method_not_allowed_response(&ctx.allowed);
          $err
        } else if let Some(fb_match) = ctx.fallback {
          match build_route_params(&fb_match.0.param_names, fb_match.1) {
            Ok($fb_p) => {
              let $fb = &fb_match.0.handler;
              $fb_expr
            }
            Err(_) => {
              let $r = Response::bad_request("invalid path parameters");
              $err
            }
          }
        } else {
          let $r = Response::not_found("Not Found");
          $err
        };
        $finish
      }
    }
  };
  (@verbs ($($aty:ty),+), [$($r_gen:ident : $r_bound:path),*], $ret_ty:ty;) => {};
  (@verbs ($($aty:ty),+), [$($r_gen:ident : $r_bound:path),*], $ret_ty:ty; $verb_fn:ident/$state_verb_fn:ident => $verb_var:ident $(, $rest_fn:ident/$rest_state_fn:ident => $rest_var:ident)*) => {
    pub fn $verb_fn<$($r_gen: $r_bound + 'static,)* F: Fn($($aty),+) -> $ret_ty + 'static>(&mut self, path: &str, handler: F) -> &mut Self {
      self.route(Method::$verb_var, path, handler)
    }
    pub fn $state_verb_fn<$($r_gen: $r_bound + 'static,)* F: Fn($($aty),+, &S) -> $ret_ty + 'static>(&mut self, path: &str, handler: F) -> &mut Self {
      self.route_with_state(Method::$verb_var, path, handler)
    }
    define_router!(@verbs ($($aty),+), [$($r_gen : $r_bound),*], $ret_ty; $($rest_fn/$rest_state_fn => $rest_var),*);
  };
}

define_router!(
  Router, StatefulRouteHandler, StatefulRouteMiddleware, RouteNext, StatefulRouteNext, (req: Request, params: RouteParams), [R: IntoResponse], R, Response;
  box_handler(handler) => Box::new(move |req, params, _: &S| handler(req, params).into_response());
  box_stateful(handler) => Box::new(move |req, params, state: &S| handler(req, params, state).into_response());
  arc_mw(mw) => Arc::new(move |req, params, state: &S, next: StatefulRouteNext<'_, S>| mw(req, params, &|r, p| next(r, p, state)).into_response());
  arc_stateful_mw(mw) => Arc::new(move |req, params, state: &S, next: StatefulRouteNext<'_, S>| mw(req, params, state, next).into_response());
  handle(self, request: Request) {
    init => let is_head = request.method == Method::Head;
    found(e, params) => self.run_route_mw(request, params, |req, p, s| (e.handler)(req, p, s)),
    fallback(fb, params) => self.run_mw(request, params, fb),
    err(resp) => self.run_mw(request, RouteParams::default(), |_, _, _| resp.clone()),
    finish(resp) => super::finalize_response(resp, is_head)
  }
);

macro_rules! impl_typed_verbs {
  ($trait_path:path; $($fn_name:ident => $method:ident),+ $(,)?) => {
    $(
      pub fn $fn_name<T, H: $trait_path>(&mut self, path: &str, handler: H) -> &mut Self {
        self.route_typed(Method::$method, path, handler)
      }
    )+
  };
}

impl<S: 'static> Router<S> {
  pub fn route_typed<T, H: super::Handler<T, S>>(&mut self, method: Method, path: &str, handler: H) -> &mut Self {
    self.root.insert(strip_query(path), Some(method), Box::new(move |req, params, state: &S| handler.call(req, params, state)));
    self
  }
  pub fn any_typed<T, H: super::Handler<T, S>>(&mut self, path: &str, handler: H) -> &mut Self {
    self.root.insert(strip_query(path), None, Box::new(move |req, params, state: &S| handler.call(req, params, state)));
    self
  }
  pub fn fallback_typed<T, H: super::Handler<T, S>>(&mut self, handler: H) -> &mut Self {
    self.root.fallback = Some(Box::new(RouteEntry { handler: Box::new(move |req, params, state: &S| handler.call(req, params, state)), param_names: None }));
    self
  }
  impl_typed_verbs!(
    super::Handler<T, S>;
    get_typed => Get,
    post_typed => Post,
    put_typed => Put,
    patch_typed => Patch,
    delete_typed => Delete,
    head_typed => Head,
    options_typed => Options,
  );
}

define_router!(
  StreamingRouter, StatefulStreamingRouteHandler, StatefulStreamingRouteMiddleware, StreamingRouteNext, StatefulStreamingRouteNext,
    (req: StreamingRequest, params: RouteParams, writer: ResponseWriter), [], Result<(), HttpError>, Result<(), HttpError>;
  box_handler(handler) => Box::new(move |req, params, writer, _: &S| handler(req, params, writer));
  box_stateful(handler) => Box::new(handler);
  arc_mw(mw) => Arc::new(move |req, params, writer, state: &S, next: StatefulStreamingRouteNext<'_, S>| mw(req, params, writer, &|r, p, w| next(r, p, w, state)));
  arc_stateful_mw(mw) => Arc::new(mw);
  handle(self, request: StreamingRequest, writer: ResponseWriter) {
    init => let writer = if request.method == Method::Head { writer.suppress_body() } else { writer };
    found(e, params) => self.run_route_mw(request, params, writer, |r, p, w, s| (e.handler)(r, p, w, s)),
    fallback(fb, params) => self.run_mw(request, params, writer, fb),
    err(resp) => self.run_mw(request, RouteParams::default(), writer, |_, _, w, _| w.send(resp.clone())),
    finish(res) => res
  }
);

impl<S: 'static> StreamingRouter<S> {
  pub fn route_typed<T, H: super::StreamingHandler<T, S>>(&mut self, method: Method, path: &str, handler: H) -> &mut Self {
    self.root.insert(strip_query(path), Some(method), Box::new(move |req, params, writer, state: &S| handler.call(req, params, writer, state)));
    self
  }
  pub fn any_typed<T, H: super::StreamingHandler<T, S>>(&mut self, path: &str, handler: H) -> &mut Self {
    self.root.insert(strip_query(path), None, Box::new(move |req, params, writer, state: &S| handler.call(req, params, writer, state)));
    self
  }
  pub fn fallback_typed<T, H: super::StreamingHandler<T, S>>(&mut self, handler: H) -> &mut Self {
    self.root.fallback = Some(Box::new(RouteEntry { handler: Box::new(move |req, params, writer, state: &S| handler.call(req, params, writer, state)), param_names: None }));
    self
  }
  impl_typed_verbs!(
    super::StreamingHandler<T, S>;
    get_typed => Get,
    post_typed => Post,
    put_typed => Put,
    patch_typed => Patch,
    delete_typed => Delete,
    head_typed => Head,
    options_typed => Options,
  );
}

#[cfg(not(all(target_arch = "wasm32", feature = "wasi-http")))]
impl<S: 'static> StreamingRouter<S> {
  pub fn handle_buffered(&self, request: Request) -> Result<Response, HttpError> {
    super::imp::run_in_memory_streaming(request, |req, writer| self.handle(req, writer))
  }
}

use super::{
  FallbackHandle, HttpMiddleware, OnSendHook, PreHook, Res, RouteNext, RouteNextState, RouteOut, RouteRes, Server, ServerHookHandle, async_handler, async_middleware, impl_hook_builders,
  impl_route_methods, typed_handler, typed_middleware,
};
use crate::extract::{Handler, MiddlewareHandler};
use crate::protocol::*;
use crate::runtime::request::{AppStateMap, Request, RoutePath};
use crate::runtime::response::{HttpResponseData, Response};
use crate::wasm::*;
use cordis_core::Context;
use std::any::TypeId;
use std::future::Future;
use std::sync::Arc;

pub(super) fn join_prefix(prefix: &str, path: &str) -> String {
  match (prefix.is_empty(), RoutePath::new(path).as_str()) {
    (true, s) => s.to_owned(),
    (false, "/") => prefix.to_owned(),
    (false, s) => format!("{prefix}{s}"),
  }
}

pub(super) async fn run_pre_handlers(pre_handlers: &[PreHook], req: &Request, res: &Response) -> Res {
  for h in pre_handlers {
    if let Some(data) = h(req.clone(), res.clone()).await? {
      res.apply_data(data);
    }
    bail_if!(res.is_finalized(), Ok(()));
  }
  Ok(())
}

pub(super) async fn run_on_send_hooks(on_send: &[OnSendHook], req: &Request, res: &Response) -> Res {
  for h in on_send {
    h(req.clone(), res.clone()).await?;
  }
  Ok(())
}

pub(super) fn typed_wasm_middleware(h: WasmHttpHandler) -> HttpMiddleware {
  Arc::new(move |req, _, _| {
    let h = Arc::clone(&h);
    Box::pin(async move {
      let env = HttpRequestEnvelope {
        method: req.method().to_owned(),
        url: req.url().to_owned(),
        path: req.path().to_owned(),
        query: req.query().to_vec(),
        headers: req.headers().iter().map(|(k, v)| (k.to_owned(), v.to_owned())).collect(),
        params: req.params().named.clone(),
        body: req.bytes().await?,
      };
      let out = h(env).await?;
      out.validate_headers().map_err(ServerError::internal)?;
      let mut res = HttpResponseData::new(out.status, out.body);
      res.status_text = crate::runtime::response::sanitize_status_text(out.status_text);
      out.headers.iter().for_each(|(k, v)| res.headers.append_sanitized(k, v));
      Ok(Some(res))
    })
  })
}

#[derive(Clone, Default)]
pub struct RouteHooks {
  pre_handlers: Vec<PreHook>,
  middlewares: Vec<HttpMiddleware>,
  on_send: Vec<OnSendHook>,
}

impl RouteHooks {
  pub fn new() -> Self {
    Self::default()
  }

  pub fn extend_from(&mut self, other: &Self) {
    self.pre_handlers.extend(other.pre_handlers.iter().cloned());
    self.middlewares.extend(other.middlewares.iter().cloned());
    self.on_send.extend(other.on_send.iter().cloned());
  }

  impl_hook_builders!();
}

struct HookChain {
  pre_handlers: Box<[PreHook]>,
  middlewares: Box<[HttpMiddleware]>,
  on_send: Box<[OnSendHook]>,
  cb: HttpMiddleware,
}

pub(super) struct HookMwChain {
  req: Request,
  res: Response,
  chain: Arc<HookChain>,
  outer_next: RouteNext,
}

#[inline]
pub(super) fn step_hook_mw(c: &Arc<HookMwChain>, idx: usize) -> RouteOut {
  if let Some(mw) = c.chain.middlewares.get(idx) {
    let next = RouteNext::new(RouteNextState::Hooks(Arc::clone(c)), idx + 1);
    mw(c.req.clone(), c.res.clone(), next)
  } else {
    (c.chain.cb)(c.req.clone(), c.res.clone(), c.outer_next.clone())
  }
}

pub(super) fn wrap_with_hooks(cb: HttpMiddleware, hooks: RouteHooks) -> HttpMiddleware {
  bail_if!(hooks.pre_handlers.is_empty() && hooks.middlewares.is_empty() && hooks.on_send.is_empty(), cb);
  let has_pre_or_send = !hooks.pre_handlers.is_empty() || !hooks.on_send.is_empty();
  let chain = Arc::new(HookChain { pre_handlers: hooks.pre_handlers.into_boxed_slice(), middlewares: hooks.middlewares.into_boxed_slice(), on_send: hooks.on_send.into_boxed_slice(), cb });
  if !has_pre_or_send {
    return Arc::new(move |req, res, outer_next| step_hook_mw(&Arc::new(HookMwChain { req, res, chain: Arc::clone(&chain), outer_next }), 0));
  }
  Arc::new(move |req, res, outer_next| {
    let chain = Arc::clone(&chain);
    Box::pin(async move {
      run_pre_handlers(&chain.pre_handlers, &req, &res).await?;
      if !res.is_finalized()
        && let Some(d) = if chain.middlewares.is_empty() {
          (chain.cb)(req.clone(), res.clone(), outer_next).await?
        } else {
          step_hook_mw(&Arc::new(HookMwChain { req: req.clone(), res: res.clone(), chain: Arc::clone(&chain), outer_next }), 0).await?
        }
      {
        res.apply_data(d);
      }
      run_on_send_hooks(&chain.on_send, &req, &res).await?;
      Ok(None)
    })
  })
}

#[derive(Clone)]
pub struct RouteGroup {
  pub(super) server: Server,
  pub(super) ctx: Context,
  pub(super) prefix: String,
  pub(super) options: RouteOptions,
  pub(super) hooks: RouteHooks,
  pub(super) state: Option<Arc<AppStateMap>>,
  #[cfg(all(not(target_arch = "wasm32"), feature = "cors"))]
  pub(super) preflight_cors: Option<HttpMiddleware>,
}

pub(super) fn derive_from_outer<Outer: Send + Sync + 'static, Inner: crate::extract::FromRef<Outer>>(outer: Option<Arc<Outer>>) -> Res<Inner> {
  outer.map(|o| Inner::from_ref(&o)).ok_or_else(|| ServerError::internal(format!("cannot derive state: missing outer state `{}`", std::any::type_name::<Outer>())))
}

impl RouteGroup {
  pub fn prefix(&self) -> &str {
    &self.prefix
  }

  pub fn group(&self, sub: impl Into<String>) -> Self {
    Self { prefix: join_prefix(&self.prefix, &sub.into()), ..self.clone() }
  }

  #[allow(clippy::needless_pass_by_value)]
  pub fn with_options(mut self, o: RouteOptions) -> Self {
    self.options.merge_overrides(&o);
    self.options.name = None;
    self
  }

  pub fn with_state<T: Send + Sync + 'static>(mut self, value: T) -> Self {
    let mut map = self.state.as_deref().cloned().unwrap_or_default();
    map.insert(TypeId::of::<T>(), Arc::new(value));
    self.state = Some(Arc::new(map));
    self
  }

  pub fn derive_state<Outer: Send + Sync + 'static, Inner: crate::extract::FromRef<Outer> + Send + Sync + 'static>(self) -> Res<Self> {
    let outer = self.state.as_deref().and_then(crate::runtime::downcast_arc::<Outer>).or_else(|| self.server.state::<Outer>());
    Ok(self.with_state(derive_from_outer::<Outer, Inner>(outer)?))
  }

  pub fn fallback(&self, h: HttpMiddleware) -> Res<Arc<FallbackHandle>> {
    self.server.prefix_fallback_with_state(&self.ctx, self.prefix.as_str(), wrap_with_hooks(h, self.hooks.clone()), self.options.clone(), self.state.clone())
  }

  pub fn on_error<F: Fn(ServerError, Request, Response) -> Fut + Send + Sync + 'static, Fut: Future<Output = Res> + Send + 'static>(&self, h: F) -> Res<Arc<ServerHookHandle>> {
    let state = self.state.clone();
    self.server.prefix_on_error(&self.ctx, self.prefix.as_str(), move |err, req, res| h(err, req.with_scoped_state(state.clone()), res))
  }

  #[cfg(all(not(target_arch = "wasm32"), feature = "cors"))]
  pub fn with_cors(mut self, cfg: crate::middleware::cors::CorsConfig) -> Res<Self> {
    let mw = crate::middleware::cors::middleware(cfg)?;
    self.preflight_cors = Some(Arc::clone(&mw));
    Ok(self.middleware(mw))
  }

  #[cfg(all(not(target_arch = "wasm32"), feature = "cors"))]
  pub fn with_cors_origin<F: Fn(&str, &Request) -> bool + Send + Sync + 'static>(mut self, cfg: crate::middleware::cors::CorsConfig, predicate: F) -> Res<Self> {
    let mw = crate::middleware::cors::middleware_with_origin(cfg, predicate)?;
    self.preflight_cors = Some(Arc::clone(&mw));
    Ok(self.middleware(mw))
  }

  #[cfg(all(not(target_arch = "wasm32"), feature = "rate-limit"))]
  pub fn with_rate_limit(self, cfg: crate::middleware::rate_limit::RateLimitConfig) -> Self {
    self.middleware(crate::middleware::rate_limit::middleware(cfg))
  }

  #[cfg(all(not(target_arch = "wasm32"), feature = "rate-limit"))]
  pub fn with_rate_limit_with<E: crate::middleware::rate_limit::KeyExtractor, S: Fn(&Request) -> bool + Send + Sync + 'static>(
    self, cfg: crate::middleware::rate_limit::RateLimitConfig, extractor: E, skip: S,
  ) -> Self {
    self.middleware(crate::middleware::rate_limit::middleware_with(cfg, extractor, skip))
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub fn with_etag(mut self, cfg: crate::middleware::etag::EtagConfig) -> Self {
    if cfg.enabled {
      let hook = crate::middleware::etag::on_send_with_compression(
        cfg,
        #[cfg(feature = "compression")]
        self.server.compression_config().clone(),
      );
      self.hooks.on_send.push(hook);
    }
    self
  }

  fn register_http(&self, m: &str, p: impl Into<RoutePath>, cb: HttpMiddleware, o: RouteOptions) -> RouteRes {
    self.register_http_with_hooks(m, p, cb, o, RouteHooks::new())
  }

  impl_hook_builders!(hooks);

  #[allow(clippy::needless_pass_by_value)]
  pub fn register_http_with_hooks(&self, m: &str, p: impl Into<RoutePath>, cb: HttpMiddleware, o: RouteOptions, rh: RouteHooks) -> RouteRes {
    let (mut opts, mut hooks) = (self.options.clone(), self.hooks.clone());
    opts.merge_overrides(&o);
    opts.name = o.name;
    hooks.extend_from(&rh);
    self.server.register_route_with_state(
      &self.ctx,
      m,
      join_prefix(&self.prefix, p.into().as_str()),
      wrap_with_hooks(cb, hooks),
      opts,
      super::RouteExtras {
        scoped_state: self.state.clone(),
        #[cfg(feature = "cors")]
        preflight_cors: self.preflight_cors.clone(),
      },
    )
  }

  impl_route_methods!(group);
}

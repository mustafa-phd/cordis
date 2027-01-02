#[cfg(feature = "ssr")]
mod actions;
pub(crate) mod dispatch;
mod group;
mod ntex;
pub(crate) mod router;
mod state;
#[cfg(unix)]
pub mod unix_socket;

#[cfg(feature = "ssr")]
pub use actions::{ServerActionOptions, server_action_handler, server_action_handler_with_options};
pub use group::{RouteGroup, RouteHooks};
pub(in crate::runtime) use ntex::{EarlyHintsSink, NtexPayloadHandle};
pub use state::{FallbackHandle, HttpRoute, ServerHookHandle};
#[cfg(unix)]
pub use unix_socket::{BoundUnixSocket, UnixSocketCleanup, bind_unix_listener, remove_unix_socket_if_owned};

use crate::runtime::request::{AppStateMap, Request, RoutePath};
use crate::runtime::response::{HttpResponseData, Response, ResponseInfo, ResponseRef};
#[cfg(feature = "tls")]
use crate::tls::build_ntex_tls_server_config;
use crate::{
  extract::{Handler, MiddlewareHandler},
  protocol::*,
  wasm::*,
};
use ::ntex::http::header::HeaderName;
use cordis_core::lock::{lock, read, write};
use cordis_core::{CachePadded, Context, EffectOutput, Service};
use futures_util::future::BoxFuture;
use group::{derive_from_outer, join_prefix, run_on_send_hooks, run_pre_handlers, typed_wasm_middleware, wrap_with_hooks};
use router::{UrlParam, prefix_from_path};
use state::{ActiveGuard, DispatchMutable, DispatchSnapshot, GlobalHooks, NEXT_SERVER_STATE_ID, OwnedActiveGuard, RouteEntry, ServerFlags, ServerIds, ServerState};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::{any::TypeId, future::Future, time::Duration};
use tokio::sync::{Notify, oneshot};

type Res<T = ()> = Result<T, ServerError>;
type RouteRes = Res<Arc<HttpRoute>>;
type RouteOut = BoxFuture<'static, Res<Option<HttpResponseData>>>;
type OnSendOut = BoxFuture<'static, Res>;
type OnResponseOut = BoxFuture<'static, ()>;
type PreHook = Arc<dyn Fn(Request, Response) -> RouteOut + Send + Sync + 'static>;
pub type OnSendHook = Arc<dyn Fn(Request, Response) -> OnSendOut + Send + Sync + 'static>;
type OnErrorHook = Arc<dyn Fn(ServerError, Request, Response) -> OnSendOut + Send + Sync + 'static>;
type OnResponseHook = Arc<dyn Fn(Request, ResponseInfo) -> OnResponseOut + Send + Sync + 'static>;
type OnResponseSyncHook = Arc<dyn Fn(&Request, &ResponseRef<'_>) + Send + Sync + 'static>;
#[derive(Clone)]
enum RouteNextState {
  Noop,
  Global(Arc<dispatch::GlobalMwChain>),
  Hooks(Arc<group::HookMwChain>),
  Routes(Arc<dispatch::RouteChainCtx>),
}

#[derive(Clone)]
pub struct RouteNext {
  state: RouteNextState,
  idx: usize,
}

impl RouteNext {
  #[inline]
  pub fn noop() -> Self {
    Self { state: RouteNextState::Noop, idx: 0 }
  }

  #[inline]
  fn new(state: RouteNextState, idx: usize) -> Self {
    Self { state, idx }
  }

  #[inline]
  pub fn run(&self) -> BoxFuture<'static, Res<Option<HttpResponseData>>> {
    match &self.state {
      RouteNextState::Noop => Box::pin(std::future::ready(Ok(None))),
      RouteNextState::Global(c) => dispatch::step_global_mw(Arc::clone(c), self.idx),
      RouteNextState::Hooks(c) => group::step_hook_mw(c, self.idx),
      RouteNextState::Routes(c) => dispatch::step_route_chain(Arc::clone(c), self.idx),
    }
  }
}

pub type HttpMiddleware = Arc<dyn Fn(Request, Response, RouteNext) -> RouteOut + Send + Sync + 'static>;

pub fn async_handler<F: Fn(Request, Response) -> Fut + Send + Sync + 'static, Fut: Future<Output = Res> + Send + 'static>(f: F) -> HttpMiddleware {
  Arc::new(move |req, res, _| {
    let fut = f(req, res);
    Box::pin(async move { fut.await.map(|()| None) })
  })
}

pub fn typed_handler<H: Handler<T>, T>(h: H) -> HttpMiddleware {
  let h = Arc::new(h);
  Arc::new(move |req, res, _| h.call(req, res))
}

pub fn typed_middleware<M: MiddlewareHandler<T>, T>(m: M) -> HttpMiddleware {
  let m = Arc::new(m);
  Arc::new(move |req, res, next| m.call(req, res, next))
}

pub fn async_middleware<F: Fn(Request, Response, RouteNext) -> Fut + Send + Sync + 'static, Fut: Future<Output = Res<Option<HttpResponseData>>> + Send + 'static>(f: F) -> HttpMiddleware {
  Arc::new(move |req, res, next| Box::pin(f(req, res, next)))
}

#[cfg(feature = "ssr")]
fn origin_matches_host(origin: &str, host: &str) -> bool {
  let origin = origin.trim();
  let host = host.trim();
  if host.is_empty() || host.bytes().any(|b| b <= 0x20 || matches!(b, b'/' | b'?' | b'#' | b'@' | b'\\')) {
    return false;
  }
  let (default_port, auth) = if origin.as_bytes().get(..8).is_some_and(|p| p.eq_ignore_ascii_case(b"https://")) {
    (":443", &origin[8..])
  } else if origin.as_bytes().get(..7).is_some_and(|p| p.eq_ignore_ascii_case(b"http://")) {
    (":80", &origin[7..])
  } else {
    return false;
  };
  if auth.is_empty() || auth.bytes().any(|b| b <= 0x20 || matches!(b, b'/' | b'?' | b'#' | b'@' | b'\\')) {
    return false;
  }
  auth.strip_suffix(default_port).unwrap_or(auth).eq_ignore_ascii_case(host.strip_suffix(default_port).unwrap_or(host))
}

#[cfg(feature = "ssr")]
fn validate_server_island_same_origin(req: &Request) -> Res {
  if let Some(sfs) = req.header("sec-fetch-site") {
    let sfs = sfs.trim();
    ensure!(sfs.eq_ignore_ascii_case("same-origin") || sfs.eq_ignore_ascii_case("none"), ServerError::forbidden("Forbidden"));
  }
  if let Some(origin) = req.header("origin") {
    let Some(host) = req.header("host") else {
      return Err(ServerError::forbidden("Forbidden"));
    };
    ensure!(origin_matches_host(&origin, &host), ServerError::forbidden("Forbidden"));
  }
  Ok(())
}

#[cfg(feature = "ssr")]
fn validate_server_island_post_csrf(req: &Request) -> Res {
  let ct_ok = req.header("content-type").is_some_and(|v| v.split(';').next().is_some_and(|m| m.trim().eq_ignore_ascii_case("application/x-cordis-island")));
  ensure!(ct_ok, ServerError::forbidden("Forbidden"));
  Ok(())
}

/// Builds an [`HttpMiddleware`] that dispatches deferred Server Island requests to `registry`.
///
/// Accepts same-origin `GET`/`HEAD` (with optional `x-cordis-island-props` header) and `POST`
/// (with `Content-Type: application/x-cordis-island` and encrypted props in the UTF-8 request
/// body, falling back to `x-cordis-island-props`).
#[cfg(feature = "ssr")]
pub fn server_island_handler(registry: cordis_ssr::ServerIslandRegistry) -> HttpMiddleware {
  let registry = Arc::new(registry);
  async_handler(move |req, res| {
    let registry = Arc::clone(&registry);
    async move {
      let method = req.method();
      if !matches!(method, "GET" | "HEAD" | "POST") {
        return Err(ServerError::method_not_allowed("Method Not Allowed").with_header("allow", "GET, HEAD, POST"));
      }
      let name = req.param("name").unwrap_or_default();
      if !cordis_ssr::is_valid_server_island_name(name) || !registry.contains(name) {
        return Err(ServerError::not_found("Not Found"));
      }
      validate_server_island_same_origin(&req)?;
      if method == "POST" {
        validate_server_island_post_csrf(&req)?;
      }
      let encrypted_props = match method {
        "GET" | "HEAD" => req.header(cordis_ssr::SERVER_ISLAND_PROPS_HEADER).map(|v| v.trim().to_owned()).filter(|s| !s.is_empty()),
        "POST" => {
          let body = req.text().await?;
          let trimmed = body.trim();
          if !trimmed.is_empty() { Some(trimmed.to_owned()) } else { req.header(cordis_ssr::SERVER_ISLAND_PROPS_HEADER).map(|v| v.trim().to_owned()).filter(|s| !s.is_empty()) }
        }
        _ => unreachable!(),
      };
      match registry.render(name, encrypted_props.as_deref()).await {
        Ok(island) => {
          let mut opts = cordis_ssr::RenderOptions::new().with_nonce_policy(island.nonce_policy).with_response_meta(island.meta);
          if let Some(nonce) = island.nonce {
            opts = opts.with_nonce(nonce);
          }
          if !res.has_header("cache-control") {
            res.set_header("cache-control", "private, no-store");
          }
          res.set_html_with_options(island.html, &opts);
          res.with_headers(|h| crate::http::merge_vary_token(h, cordis_ssr::SERVER_ISLAND_PROPS_HEADER));
          Ok(())
        }
        Err(cordis_ssr::SsrError::Codec(_)) => Err(ServerError::bad_request("Bad Request")),
        Err(cordis_ssr::SsrError::Limit(_)) => Err(ServerError::payload_too_large("Payload Too Large")),
        Err(cordis_ssr::SsrError::Timeout(_)) => Err(ServerError::gateway_timeout("Gateway Timeout")),
        Err(err) => Err(ServerError::internal(err.to_string())),
      }
    }
  })
}

macro_rules! impl_route_methods {
  (server) => { impl_route_methods!(@emit (ctx: &Context,) (ctx,) register_route register_route_with_hooks fallback); };
  (group) => { impl_route_methods!(@emit () () register_http register_http_with_hooks fallback); };
  (@emit ($($ca:ident: $ct:ty,)?) ($($cp:ident,)?) $reg:ident $regh:ident $fb:ident) => {
    pub fn on<F, Fut>(&self, $($ca: $ct,)? m: &str, p: impl Into<RoutePath>, h: F) -> RouteRes
    where F: Fn(Request, Response) -> Fut + Send + Sync + 'static, Fut: Future<Output = Res> + Send + 'static {
      self.on_with_options($($cp,)? m, p, RouteOptions::new(), h)
    }
    pub fn on_with_options<F, Fut>(&self, $($ca: $ct,)? m: &str, p: impl Into<RoutePath>, o: RouteOptions, h: F) -> RouteRes
    where F: Fn(Request, Response) -> Fut + Send + Sync + 'static, Fut: Future<Output = Res> + Send + 'static {
      self.$reg($($cp,)? m, p, async_handler(h), o)
    }
    pub fn on_with_hooks<F, Fut>(&self, $($ca: $ct,)? m: &str, p: impl Into<RoutePath>, o: RouteOptions, hooks: RouteHooks, h: F) -> RouteRes
    where F: Fn(Request, Response) -> Fut + Send + Sync + 'static, Fut: Future<Output = Res> + Send + 'static {
      self.$regh($($cp,)? m, p, async_handler(h), o, hooks)
    }
    pub fn handle<H, T: 'static>(&self, $($ca: $ct,)? m: &str, p: impl Into<RoutePath>, h: H) -> RouteRes where H: Handler<T> {
      self.handle_with_options($($cp,)? m, p, RouteOptions::new(), h)
    }
    pub fn handle_with_options<H, T: 'static>(&self, $($ca: $ct,)? m: &str, p: impl Into<RoutePath>, o: RouteOptions, h: H) -> RouteRes where H: Handler<T> {
      self.$reg($($cp,)? m, p, typed_handler(h), o)
    }
    pub fn handle_with_hooks<H, T: 'static>(&self, $($ca: $ct,)? m: &str, p: impl Into<RoutePath>, o: RouteOptions, hooks: RouteHooks, h: H) -> RouteRes where H: Handler<T> {
      self.$regh($($cp,)? m, p, typed_handler(h), o, hooks)
    }
    impl_route_methods!(
      @verbs ($($ca: $ct,)?) ($($cp,)?) $reg:
      get/get_async/get_handler=>"GET", post/post_async/post_handler=>"POST", put/put_async/put_handler=>"PUT", patch/patch_async/patch_handler=>"PATCH",
      delete/delete_async/delete_handler=>"DELETE", head/head_async/head_handler=>"HEAD", options/options_async/options_handler=>"OPTIONS", all/all_async/all_handler=>"ALL"
    );
    #[cfg(feature = "ssr")]
    pub fn mount_server_islands(&self, $($ca: $ct,)? registry: cordis_ssr::ServerIslandRegistry) -> RouteRes {
      self.mount_server_islands_at($($cp,)? cordis_ssr::DEFAULT_SERVER_ISLAND_BASE_PATH, registry)
    }
    #[cfg(feature = "ssr")]
    pub fn mount_server_islands_at(&self, $($ca: $ct,)? base_path: impl AsRef<str>, registry: cordis_ssr::ServerIslandRegistry) -> RouteRes {
      let norm = RoutePath::new(base_path.as_ref());
      let pattern = if norm.as_str() == "/" { "/:name".to_owned() } else { format!("{}/:name", norm.as_str()) };
      let opts = RouteOptions::new().with_body_limit(crate::BodyLimit::Bytes(registry.max_token_bytes()));
      self.$reg($($cp,)? "ALL", pattern, crate::server::server_island_handler(registry), opts)
    }
    #[cfg(feature = "ssr")]
    pub fn mount_server_actions(&self, $($ca: $ct,)? registry: cordis_ssr::ActionRegistry) -> RouteRes {
      self.mount_server_actions_at($($cp,)? cordis_ssr::DEFAULT_SERVER_ACTION_BASE_PATH, registry)
    }
    #[cfg(feature = "ssr")]
    pub fn mount_server_actions_at(&self, $($ca: $ct,)? base_path: impl AsRef<str>, registry: cordis_ssr::ActionRegistry) -> RouteRes {
      self.mount_server_actions_with_options($($cp,)? base_path, registry, crate::server::ServerActionOptions::default())
    }
    #[cfg(feature = "ssr")]
    pub fn mount_server_actions_with_options(&self, $($ca: $ct,)? base_path: impl AsRef<str>, registry: cordis_ssr::ActionRegistry, options: crate::server::ServerActionOptions) -> RouteRes {
      let norm = RoutePath::new(base_path.as_ref());
      let pattern = if norm.as_str() == "/" { "/:name".to_owned() } else { format!("{}/:name", norm.as_str()) };
      let opts = RouteOptions::new().with_body_limit(crate::BodyLimit::Bytes(registry.max_body_bytes()));
      self.$reg($($cp,)? "ALL", pattern, crate::server::server_action_handler_with_options(registry, options), opts)
    }
    pub fn register_wasm_route(&self, $($ca: $ct,)? m: &str, p: impl Into<RoutePath>, h: WasmPluginHandler, o: RouteOptions) -> RouteRes {
      self.register_typed_wasm_route($($cp,)? m, p, Arc::new(move |env| {
        let h = Arc::clone(&h);
        Box::pin(async move { Ok(HttpResponseEnvelope::from_postcard(&h(env.to_postcard()?).await?)?) })
      }), o)
    }
    pub fn register_typed_wasm_route(&self, $($ca: $ct,)? m: &str, p: impl Into<RoutePath>, h: WasmHttpHandler, o: RouteOptions) -> RouteRes {
      self.$reg($($cp,)? m, p, typed_wasm_middleware(h), o)
    }
    pub fn fallback_async<F, Fut>(&self, $($ca: $ct,)? h: F) -> Res<Arc<FallbackHandle>>
    where F: Fn(Request, Response) -> Fut + Send + Sync + 'static, Fut: Future<Output = Res> + Send + 'static {
      self.$fb($($cp,)? async_handler(h))
    }
    pub fn fallback_typed_wasm(&self, $($ca: $ct,)? h: WasmHttpHandler) -> Res<Arc<FallbackHandle>> {
      self.$fb($($cp,)? typed_wasm_middleware(h))
    }
  };
  (@verbs $ca:tt $cp:tt $reg:ident: $($f:ident/$fa:ident/$fh:ident=>$m:literal),*) => { $(impl_route_methods!(@v $ca $cp $reg $f/$fa/$fh=>$m);)* };
  (@v ($($ca:ident: $ct:ty,)?) ($($cp:ident,)?) $reg:ident $f:ident/$fa:ident/$fh:ident=>$m:literal) => {
    pub fn $f(&self, $($ca: $ct,)? p: impl Into<RoutePath>, h: HttpMiddleware, o: RouteOptions) -> RouteRes { self.$reg($($cp,)? $m, p, h, o) }
    pub fn $fa<F, Fut>(&self, $($ca: $ct,)? p: impl Into<RoutePath>, h: F) -> RouteRes
    where F: Fn(Request, Response) -> Fut + Send + Sync + 'static, Fut: Future<Output = Res> + Send + 'static {
      self.on($($cp,)? $m, p, h)
    }
    pub fn $fh<H, T: 'static>(&self, $($ca: $ct,)? p: impl Into<RoutePath>, h: H) -> RouteRes where H: Handler<T> {
      self.handle($($cp,)? $m, p, h)
    }
  };
}
pub(super) use impl_route_methods;

macro_rules! impl_hook_builders {
  (server) => {
    pub fn pre_handler<F, Fut>(&self, ctx: &Context, h: F) -> Res<Arc<ServerHookHandle>>
    where F: Fn(Request, Response) -> Fut + Send + Sync + 'static, Fut: Future<Output = Res<Option<HttpResponseData>>> + Send + 'static {
      self.register_global_hook(ctx, "server.pre_handler", |hooks, id| hooks.pre_handlers.push((id, Arc::new(move |req, res| Box::pin(h(req, res))))))
    }
    pub fn middleware(&self, ctx: &Context, mw: HttpMiddleware) -> Res<Arc<ServerHookHandle>> {
      self.register_global_hook(ctx, "server.middleware", |hooks, id| hooks.middlewares.push((id, mw)))
    }
    pub fn wrap<F, Fut>(&self, ctx: &Context, f: F) -> Res<Arc<ServerHookHandle>>
    where F: Fn(Request, Response, RouteNext) -> Fut + Send + Sync + 'static, Fut: Future<Output = Res<Option<HttpResponseData>>> + Send + 'static {
      self.middleware(ctx, async_middleware(f))
    }
    pub fn wrap_typed<M: MiddlewareHandler<T>, T: 'static>(&self, ctx: &Context, m: M) -> Res<Arc<ServerHookHandle>> {
      self.middleware(ctx, typed_middleware(m))
    }
    pub fn on_send<F, Fut>(&self, ctx: &Context, h: F) -> Res<Arc<ServerHookHandle>>
    where F: Fn(Request, Response) -> Fut + Send + Sync + 'static, Fut: Future<Output = Res> + Send + 'static {
      self.register_global_hook(ctx, "server.on_send", |hooks, id| hooks.on_send.push((id, Arc::new(move |req, res| Box::pin(h(req, res))))))
    }
  };
  ($($f:ident)?) => {
    pub fn pre_handler<F, Fut>(mut self, h: F) -> Self
    where F: Fn(Request, Response) -> Fut + Send + Sync + 'static, Fut: Future<Output = Res<Option<HttpResponseData>>> + Send + 'static {
      self$(.$f)?.pre_handlers.push(Arc::new(move |req, res| Box::pin(h(req, res)))); self
    }
    pub fn middleware(mut self, mw: HttpMiddleware) -> Self { self$(.$f)?.middlewares.push(mw); self }
    pub fn wrap<F, Fut>(mut self, f: F) -> Self
    where F: Fn(Request, Response, RouteNext) -> Fut + Send + Sync + 'static, Fut: Future<Output = Res<Option<HttpResponseData>>> + Send + 'static {
      self$(.$f)?.middlewares.push(async_middleware(f)); self
    }
    pub fn wrap_typed<M: MiddlewareHandler<T>, T: 'static>(mut self, m: M) -> Self {
      self$(.$f)?.middlewares.push(typed_middleware(m)); self
    }
    pub fn on_send<F, Fut>(mut self, h: F) -> Self
    where F: Fn(Request, Response) -> Fut + Send + Sync + 'static, Fut: Future<Output = Res<()>> + Send + 'static {
      self$(.$f)?.on_send.push(Arc::new(move |req, res| Box::pin(h(req, res)))); self
    }
  };
}
pub(super) use impl_hook_builders;

#[derive(Default)]
pub(super) struct RouteExtras {
  pub(super) scoped_state: Option<Arc<AppStateMap>>,
  #[cfg(feature = "cors")]
  pub(super) preflight_cors: Option<HttpMiddleware>,
}

#[derive(Clone)]
pub struct Server {
  state: Arc<ServerState>,
}

impl Service for Server {
  const NAME: &'static str = "std:server";
  type Metadata = ServerIntercept;

  fn merge_intercept(&self, v: &[Self::Metadata]) -> Self::Metadata {
    let mut acc = String::new();
    let mut routes = std::collections::BTreeMap::<String, RouteOptions>::new();
    for item in v {
      if let Some(p) = item.path.as_deref() {
        let norm = RoutePath::new(p);
        if norm.as_str() != "/" {
          acc = join_prefix(&acc, norm.as_str());
        }
      }
      for (k, opts) in &item.routes {
        routes
          .entry(k.clone())
          .and_modify(|existing| {
            existing.merge_overrides(opts);
            if opts.name.is_some() {
              existing.name = opts.name.clone();
            }
          })
          .or_insert_with(|| opts.clone());
      }
    }
    ServerIntercept { path: (!acc.is_empty()).then_some(acc), routes }
  }
}

impl Server {
  fn build_state(
    ctx: &Context, config: ServerConfig, bound_port: u16, bound_addr: Option<SocketAddr>, bound_unix_socket: Option<String>, #[cfg(unix)] unix_socket_cleanup: Option<UnixSocketCleanup>,
  ) -> Self {
    let request_id_header = config.request_id_header.as_deref().filter(|k| cordis_http::is_valid_http_token(k)).and_then(|k| HeaderName::from_bytes(k.as_bytes()).ok());
    let security_headers = if config.security_headers.enabled {
      let sh = &config.security_headers;
      [("x-content-type-options", &sh.x_content_type_options), ("x-frame-options", &sh.x_frame_options), ("referrer-policy", &sh.referrer_policy)]
        .into_iter()
        .filter_map(|(k, v)| v.as_deref().map(|v| (k, v)))
        .chain(sh.custom.iter().map(|(k, v)| (k.as_str(), v.as_str())))
        .filter_map(|(k, v)| cordis_http::is_valid_http_token(k).then(|| HeaderName::from_bytes(k.as_bytes()).ok().zip(crate::http::sanitized_header_value(v))).flatten())
        .collect()
    } else {
      Vec::new()
    };
    #[cfg(feature = "compression")]
    let request_decompression = (config.request_decompression != RequestDecompressionConfig::default()).then(|| Arc::new(config.request_decompression.clone()));
    #[cfg(feature = "forwarded")]
    let trust_proxy = {
      let m = config.trust_proxy.compile_with_policy(config.forwarded_headers);
      m.needs_xff().then(|| Arc::new(m))
    };
    let state = Arc::new(ServerState {
      state_id: NEXT_SERVER_STATE_ID.fetch_add(1, Ordering::Relaxed),
      ctx: ctx.clone(),
      config,
      #[cfg(feature = "compression")]
      request_decompression,
      #[cfg(feature = "forwarded")]
      trust_proxy,
      request_id_header,
      security_headers,
      bound_port,
      bound_addr,
      bound_unix_socket,
      #[cfg(unix)]
      unix_socket_cleanup: Mutex::new(unix_socket_cleanup),
      flags: ServerFlags::default(),
      ids: ServerIds::default(),
      drain: Notify::new(),
      dispatch_pub: RwLock::new(Arc::new(DispatchSnapshot::default())),
      dispatch_write: Mutex::new(DispatchMutable::default()),
      runtime: Mutex::new(None),
      active: CachePadded::new(AtomicUsize::new(0)),
      req_id: CachePadded::new(std::sync::atomic::AtomicU64::new(0)),
    });
    Self { state }
  }

  fn register_in_ctx(&self, ctx: &Context) -> Res<()> {
    ctx.provide_named("std:server", Arc::new(self.clone()))?;
    let srv = self.clone();
    ctx.effect(
      move || {
        Ok(EffectOutput::async_disposer(move || {
          Box::pin(async move {
            srv.close().await;
            Ok(())
          })
        }))
      },
      Some("server.close"),
    )?;
    Ok(())
  }

  async fn start_with_listener(
    ctx: &Context, cfg: ServerConfig, port: u16, bound_addr: Option<SocketAddr>, bound_unix_socket: Option<String>, #[cfg(unix)] unix_socket_cleanup: Option<UnixSocketCleanup>,
    listener: ntex::ServerListener,
  ) -> Res<Self> {
    #[cfg(feature = "tls")]
    let tls = cfg.tls.as_ref().map(build_ntex_tls_server_config).transpose()?;
    #[cfg(not(feature = "tls"))]
    ensure!(cfg.tls.is_none(), ServerError::internal("TLS support requires the `tls` feature"));
    let workers = cfg.workers.unwrap_or(1).max(1);
    let thread_name = if bound_unix_socket.is_some() { "cordis-server-unix".to_owned() } else { format!("cordis-server-{port}") };
    let server = Self::build_state(
      ctx, cfg, port, bound_addr, bound_unix_socket, #[cfg(unix)]
      unix_socket_cleanup,
    );
    let (st, (rtx, rrx)) = (Arc::clone(&server.state), oneshot::channel());
    let th = match std::thread::Builder::new().name(thread_name).spawn(move || {
      ntex::run_ntex(
        st, listener, #[cfg(feature = "tls")]
        tls, workers, rtx,
      )
    }) {
      Ok(th) => th,
      Err(e) => {
        #[cfg(unix)]
        let cleanup = lock(&server.state.unix_socket_cleanup).take();
        #[cfg(unix)]
        if let Some(cleanup) = cleanup {
          let _ = tokio::task::spawn_blocking(move || drop(cleanup)).await;
        }
        return Err(ServerError::internal(format!("spawn server thread: {e}")));
      }
    };
    let (srv, sys) = match rrx.await {
      Ok(Ok(pair)) => pair,
      other => {
        let msg = match other {
          Ok(Err(e)) => e,
          _ => "server thread stopped".to_owned(),
        };
        #[cfg(unix)]
        let cleanup = lock(&server.state.unix_socket_cleanup).take();
        let _ = tokio::task::spawn_blocking(move || {
          let _ = th.join();
          #[cfg(unix)]
          drop(cleanup);
        })
        .await;
        return Err(ServerError::internal(msg));
      }
    };
    *lock(&server.state.runtime) = Some((srv, sys, Some(th)));
    if let Err(e) = server.register_in_ctx(ctx) {
      server.close().await;
      return Err(e);
    }
    Ok(server)
  }

  pub async fn start_with_tcp_listener(ctx: &Context, cfg: ServerConfig, listener: std::net::TcpListener) -> Res<Self> {
    ensure!(cfg.unix_socket.is_none(), ServerError::internal("start_with_tcp_listener cannot be used with unix_socket config"));
    ensure!(cfg.unix_socket_mode.is_none(), ServerError::internal("unix_socket_mode requires unix_socket"));
    let addr = listener.local_addr().map_err(|e| ServerError::internal(format!("tcp listener local_addr: {e}")))?;
    Self::start_with_listener(
      ctx,
      cfg,
      addr.port(),
      Some(addr),
      None,
      #[cfg(unix)]
      None,
      ntex::ServerListener::Tcp(listener),
    )
    .await
  }

  #[cfg(unix)]
  pub async fn start_with_unix_listener(ctx: &Context, cfg: ServerConfig, listener: std::os::unix::net::UnixListener) -> Res<Self> {
    ensure!(cfg.tls.is_none(), ServerError::internal("unix_socket listener does not support TLS"));
    let bound_unix_socket = listener.local_addr().ok().and_then(|a| a.as_pathname().map(|p| p.to_string_lossy().into_owned())).or_else(|| cfg.unix_socket.clone());
    Self::start_with_listener(ctx, cfg, 0, None, bound_unix_socket, None, ntex::ServerListener::Unix(listener)).await
  }

  pub async fn start(ctx: &Context, cfg: ServerConfig) -> Res<Self> {
    #[cfg(unix)]
    let mut unix_socket_cleanup = None;
    let (port, bound_addr, bound_unix_socket, listener) = if let Some(ref raw_path) = cfg.unix_socket {
      ensure!(!raw_path.is_empty(), ServerError::internal("unix_socket path must not be empty"));
      ensure!(!raw_path.contains('\0'), ServerError::internal("unix_socket path must not contain NUL bytes"));
      ensure!(cfg.tls.is_none(), ServerError::internal("unix_socket listener does not support TLS"));
      if let Some(mode) = cfg.unix_socket_mode {
        ensure!(mode <= 0o777, ServerError::internal("unix_socket_mode must be <= 0o777"));
      }
      #[cfg(unix)]
      {
        let path = raw_path.clone();
        let mode = cfg.unix_socket_mode;
        let (tx, rx) = oneshot::channel();
        drop(tokio::task::spawn_blocking(move || {
          let res = bind_unix_listener(&path, mode);
          if let Err(Ok((listener, cleanup))) = tx.send(res) {
            drop(listener);
            drop(cleanup);
          }
        }));
        let (listener, cleanup) = rx.await.map_err(|_| ServerError::internal("bind unix socket task failed"))??;
        unix_socket_cleanup = Some(cleanup);
        (0, None, Some(raw_path.clone()), ntex::ServerListener::Unix(listener))
      }
      #[cfg(not(unix))]
      return Err(ServerError::internal("unix_socket listener is only supported on Unix targets"));
    } else {
      ensure!(cfg.unix_socket_mode.is_none(), ServerError::internal("unix_socket_mode requires unix_socket"));
      let (host, start_port, end_port) = (cfg.host.clone(), cfg.port, cfg.max_port.unwrap_or(cfg.port));
      let (port, addr, listener) = tokio::task::spawn_blocking(move || {
        (start_port..=end_port)
          .find_map(|p| {
            std::net::TcpListener::bind((host.as_str(), p)).ok().map(|l| {
              let addr = l.local_addr().ok();
              (addr.map_or(p, |a| a.port()), addr, l)
            })
          })
          .ok_or_else(|| ServerError::internal(format!("bind {host}:{start_port}-{end_port}: no port")))
      })
      .await
      .map_err(|e| ServerError::internal(format!("bind tcp listener task failed: {e}")))??;
      (port, addr, None, ntex::ServerListener::Tcp(listener))
    };
    Self::start_with_listener(
      ctx, cfg, port, bound_addr, bound_unix_socket, #[cfg(unix)]
      unix_socket_cleanup, listener,
    )
    .await
  }

  pub fn new_in_memory(ctx: &Context, cfg: ServerConfig) -> Res<Self> {
    let p = cfg.port;
    let server = Self::build_state(
      ctx, cfg, p, None, None, #[cfg(unix)]
      None,
    );
    server.register_in_ctx(ctx)?;
    Ok(server)
  }

  pub fn port(&self) -> u16 {
    self.state.bound_port
  }

  pub fn local_addr(&self) -> Option<SocketAddr> {
    self.state.bound_addr
  }

  pub fn unix_socket(&self) -> Option<&str> {
    self.state.bound_unix_socket.as_deref()
  }

  #[cfg(feature = "compression")]
  #[inline]
  pub(crate) fn compression_config(&self) -> &CompressionConfig {
    &self.state.config.compression
  }

  pub fn url_for<I: IntoIterator<Item = P>, P: UrlParam>(&self, name: &str, params: I) -> Res<String> {
    self.state.load_dispatch().routes.url_for(name, params)
  }

  pub fn routes(&self) -> Vec<RouteDescriptor> {
    if self.state.flags.dispatch_dirty.load(Ordering::Acquire) { lock(&self.state.dispatch_write).routes.descriptors() } else { read(&self.state.dispatch_pub).routes.descriptors() }
  }

  pub fn fallback(&self, ctx: &Context, h: HttpMiddleware) -> Res<Arc<FallbackHandle>> {
    self.prefix_fallback(ctx, "/", h, RouteOptions::new())
  }

  pub fn group(&self, ctx: &Context, prefix: impl Into<String>) -> RouteGroup {
    RouteGroup {
      server: self.clone(),
      ctx: ctx.clone(),
      prefix: prefix_from_path(prefix.into()),
      options: RouteOptions::new(),
      hooks: RouteHooks::new(),
      state: None,
      #[cfg(all(not(target_arch = "wasm32"), feature = "cors"))]
      preflight_cors: None,
    }
  }

  pub fn with_state<T: Send + Sync + 'static>(&self, value: T) -> &Self {
    let _ = self.set_state(value);
    self
  }

  pub fn derive_state<Outer: Send + Sync + 'static, Inner: crate::extract::FromRef<Outer> + Send + Sync + 'static>(&self) -> Res<&Self> {
    let _ = self.set_state(derive_from_outer::<Outer, Inner>(self.state::<Outer>())?);
    Ok(self)
  }

  pub fn state<T: Send + Sync + 'static>(&self) -> Option<Arc<T>> {
    self.state.flags.has_app_state.load(Ordering::Acquire).then(|| super::downcast_arc(&read(&self.state.dispatch_pub).app_state)).flatten()
  }

  pub fn has_state<T: 'static>(&self) -> bool {
    self.state.flags.has_app_state.load(Ordering::Acquire) && read(&self.state.dispatch_pub).app_state.contains_key(&TypeId::of::<T>())
  }

  impl_hook_builders!(server);

  pub fn on_error<F: Fn(ServerError, Request, Response) -> Fut + Send + Sync + 'static, Fut: Future<Output = Res> + Send + 'static>(&self, ctx: &Context, h: F) -> Res<Arc<ServerHookHandle>> {
    self.register_global_hook(ctx, "server.on_error", |hooks, id| hooks.on_error.push((id, Arc::new(move |err, req, res| Box::pin(h(err, req, res))))))
  }

  pub fn on_response<F: Fn(Request, ResponseInfo) -> Fut + Send + Sync + 'static, Fut: Future<Output = ()> + Send + 'static>(&self, ctx: &Context, h: F) -> Res<Arc<ServerHookHandle>> {
    self.register_global_hook(ctx, "server.on_response", |hooks, id| hooks.on_response.push((id, Arc::new(move |req, info| Box::pin(h(req, info))))))
  }

  pub fn on_response_sync<F: Fn(&Request, &ResponseRef<'_>) + Send + Sync + 'static>(&self, ctx: &Context, h: F) -> Res<Arc<ServerHookHandle>> {
    self.register_global_hook(ctx, "server.on_response_sync", |hooks, id| hooks.on_response_sync.push((id, Arc::new(h))))
  }

  pub(crate) fn noop_hook_handle(&self) -> Arc<ServerHookHandle> {
    Arc::new(ServerHookHandle { id: 0, state: Arc::clone(&self.state), disposed: AtomicBool::new(true) })
  }

  pub fn set_state<T: Send + Sync + 'static>(&self, value: T) -> Option<Arc<T>> {
    self.mutate_state(|m| m.insert(TypeId::of::<T>(), Arc::new(value)))
  }

  pub fn remove_state<T: Send + Sync + 'static>(&self) -> Option<Arc<T>> {
    self.state.flags.has_app_state.load(Ordering::Acquire).then(|| self.mutate_state(|m| m.remove(&TypeId::of::<T>()))).flatten()
  }

  pub fn register_route_with_hooks(&self, ctx: &Context, m: &str, p: impl Into<RoutePath>, h: HttpMiddleware, options: RouteOptions, hooks: RouteHooks) -> RouteRes {
    self.register_route(ctx, m, p, wrap_with_hooks(h, hooks), options)
  }

  fn write_dirty(&self, has_timeout: bool, f: impl FnOnce(&mut DispatchMutable)) {
    f(&mut lock(&self.state.dispatch_write));
    if has_timeout {
      self.state.flags.has_route_timeout_override.store(true, Ordering::Release);
    }
    self.state.flags.dispatch_dirty.store(true, Ordering::Release);
  }

  pub fn prefix_on_error<F: Fn(ServerError, Request, Response) -> Fut + Send + Sync + 'static, Fut: Future<Output = Res> + Send + 'static>(
    &self, ctx: &Context, prefix: impl Into<RoutePath>, h: F,
  ) -> Res<Arc<ServerHookHandle>> {
    let id = self.state.ids.hook.fetch_add(1, Ordering::Relaxed) + 1;
    let full_prefix = join_prefix(&self.resolve_intercept(ctx).path.map_or_default(prefix_from_path), prefix.into().as_str());
    let handle = ServerHookHandle::register(ctx, "server.prefix_on_error", id, &self.state)?;
    self.write_dirty(false, |dm| {
      dm.error_hooks.insert(id, &full_prefix, Arc::new(move |err, req, res| Box::pin(h(err, req, res))));
      dm.error_hooks_dirty = true;
      self.state.flags.has_error_hooks.store(true, Ordering::Release);
    });
    Ok(handle)
  }

  fn mutate_state<T: Send + Sync + 'static>(&self, f: impl FnOnce(&mut AppStateMap) -> Option<Arc<dyn std::any::Any + Send + Sync>>) -> Option<Arc<T>> {
    self
      .state
      .update_dispatch(|m, next| {
        let mut map = (*m.app_state).clone();
        let prev = f(&mut map);
        self.state.flags.has_app_state.store(!map.is_empty(), Ordering::Release);
        let a = Arc::new(map);
        (m.app_state, next.app_state) = (Arc::clone(&a), a);
        prev
      })
      .and_then(|p| p.downcast::<T>().ok())
  }

  fn register_global_hook(&self, ctx: &Context, name: &'static str, insert: impl FnOnce(&mut GlobalHooks, u64)) -> Res<Arc<ServerHookHandle>> {
    let id = self.state.ids.hook.fetch_add(1, Ordering::Relaxed) + 1;
    let handle = ServerHookHandle::register(ctx, name, id, &self.state)?;
    self.state.update_dispatch(|m, next| {
      insert(&mut m.global_hooks, id);
      self.state.sync_hook_flags(m, next);
    });
    Ok(handle)
  }

  pub fn public_url(&self) -> String {
    self.public_url_for(&self.state.ctx)
  }

  pub fn public_url_for(&self, ctx: &Context) -> String {
    let prefix = self.resolve_intercept(ctx).path.map_or_default(prefix_from_path);
    if let Some(ref u) = self.state.config.public_url {
      return format!("{}{prefix}", u.trim_end_matches('/'));
    }
    if let Some(ref sock) = self.state.bound_unix_socket {
      return format!("unix://{sock}{prefix}");
    }
    let port = self.state.bound_port;
    let host = if matches!(self.state.config.host.as_str(), "0.0.0.0" | "::") { "127.0.0.1" } else { &self.state.config.host };
    let is_v6 = host.contains(':') && !(host.starts_with('[') && host.ends_with(']'));
    let (sch, omit_port) = match (self.state.config.tls.is_some(), port) {
      (true, 443) => ("https", true),
      (false, 80) => ("http", true),
      (true, _) => ("https", false),
      (false, _) => ("http", false),
    };
    match (is_v6, omit_port) {
      (true, true) => format!("{sch}://[{host}]{prefix}"),
      (true, false) => format!("{sch}://[{host}]:{port}{prefix}"),
      (false, true) => format!("{sch}://{host}{prefix}"),
      (false, false) => format!("{sch}://{host}:{port}{prefix}"),
    }
  }

  fn make_descriptor(&self, ctx: &Context, id: u64, method: String, p: impl Into<RoutePath>, mut options: RouteOptions) -> (String, Arc<RouteDescriptor>) {
    let intercept = self.resolve_intercept(ctx);
    let (prefix, pattern) = (intercept.path.map_or_default(prefix_from_path), p.into().0);
    if !intercept.routes.is_empty() {
      let key = format!("{} {pattern}", method.to_ascii_uppercase());
      if let Some(over) = intercept.routes.get(&key) {
        options.merge_overrides(over);
        if over.name.is_some() {
          options.name = over.name.clone();
        }
      }
    }
    let full = join_prefix(&prefix, &pattern);
    #[cfg(feature = "acl")]
    if options.allowed_hosts.is_some() {
      self.state.flags.has_route_host_acl.store(true, Ordering::Release);
    }
    (full.clone(), Arc::new(RouteDescriptor::new(id, RouteKind::Http { method }, RoutePatternDescriptor::Pattern { prefix, pattern, full_pattern: full }, options)))
  }

  pub fn register_route(&self, ctx: &Context, m: &str, p: impl Into<RoutePath>, h: HttpMiddleware, options: RouteOptions) -> RouteRes {
    self.register_route_with_state(ctx, m, p, h, options, RouteExtras::default())
  }

  pub(super) fn register_route_with_state(&self, ctx: &Context, m: &str, p: impl Into<RoutePath>, h: HttpMiddleware, options: RouteOptions, extras: RouteExtras) -> RouteRes {
    let (id, method) = (self.state.ids.route.fetch_add(1, Ordering::Relaxed) + 1, m.to_ascii_lowercase());
    let (full, desc) = self.make_descriptor(ctx, id, method.clone(), p, options);
    let has_timeout = desc.options.timeout_ms.is_some();
    let handle = HttpRoute::register(ctx, "server.http_route", id, &self.state)?;
    #[cfg(feature = "cors")]
    if extras.preflight_cors.is_some() {
      self.state.flags.has_route_cors.store(true, Ordering::Release);
    }
    self.write_dirty(has_timeout, |dm| {
      let entry = RouteEntry::new(
        Arc::clone(&desc),
        h,
        extras.scoped_state,
        #[cfg(feature = "cors")]
        extras.preflight_cors,
      );
      dm.routes.insert(id, method, &full, desc, entry);
      dm.routes_dirty = true;
    });
    Ok(handle)
  }

  pub fn prefix_fallback(&self, ctx: &Context, prefix: impl Into<RoutePath>, h: HttpMiddleware, options: RouteOptions) -> Res<Arc<FallbackHandle>> {
    self.prefix_fallback_with_state(ctx, prefix, h, options, None)
  }

  pub(super) fn prefix_fallback_with_state(
    &self, ctx: &Context, prefix: impl Into<RoutePath>, h: HttpMiddleware, options: RouteOptions, scoped_state: Option<Arc<AppStateMap>>,
  ) -> Res<Arc<FallbackHandle>> {
    let id = self.state.ids.fallback.fetch_add(1, Ordering::Relaxed) + 1;
    let (full_prefix, desc) = self.make_descriptor(ctx, id, "all".into(), prefix, options);
    let has_timeout = desc.options.timeout_ms.is_some();
    let handle = FallbackHandle::register(ctx, "server.fallback", id, &self.state)?;
    self.write_dirty(has_timeout, |dm| {
      dm.fallbacks.insert(id, &full_prefix, Arc::new((desc, h, scoped_state)));
      dm.fallbacks_dirty = true;
      self.state.flags.has_fallbacks.store(true, Ordering::Release);
    });
    Ok(handle)
  }

  pub async fn inject(&self, req: Request) -> HttpResponseData {
    bail_if!(!req.has_valid_target(), dispatch::early_response(400, b"Bad Request", true));
    let hbytes = if self.state.config.max_header_bytes == 0 || req.headers().is_empty() { 0 } else { req.headers().iter().fold(0usize, |acc, (k, v)| acc.saturating_add(k.len() + v.len() + 4)) };
    dispatch::execute_http_pipeline(&self.state, req, hbytes).await
  }

  pub async fn close(&self) {
    bail_if!(self.state.flags.closing.swap(true, Ordering::AcqRel));
    let ms = self.state.config.close_timeout_ms.unwrap_or(10_000);
    if self.state.active.load(Ordering::Acquire) > 0 && ms > 0 {
      let _ = tokio::time::timeout(Duration::from_millis(ms), async {
        while self.state.active.load(Ordering::Acquire) > 0 {
          let mut n = std::pin::pin!(self.state.drain.notified());
          n.as_mut().enable();
          bail_if!(self.state.active.load(Ordering::Acquire) == 0);
          n.await;
        }
      })
      .await;
    }
    let rt = lock(&self.state.runtime).take();
    if let Some((srv, sys, th)) = rt {
      let _ = tokio::time::timeout(Duration::from_millis(ms.max(100)), srv.stop(self.state.config.force_close_connections != ForceCloseConnections::Force)).await;
      sys.stop();
      if let Some(h) = th {
        let _ = tokio::task::spawn_blocking(move || h.join()).await;
      }
    }
    #[cfg(unix)]
    let cleanup = lock(&self.state.unix_socket_cleanup).take();
    #[cfg(unix)]
    if let Some(cleanup) = cleanup {
      let _ = tokio::task::spawn_blocking(move || drop(cleanup)).await;
    }
    drop({
      let mut m = lock(&self.state.dispatch_write);
      let pair = (std::mem::take(&mut *m), std::mem::replace(&mut *write(&self.state.dispatch_pub), Arc::new(DispatchSnapshot::default())));
      let f = &self.state.flags;
      [&f.has_app_state, &f.has_global_hooks, &f.has_error_hooks, &f.has_on_response, &f.has_fallbacks, &f.dispatch_dirty].into_iter().for_each(|fl| fl.store(false, Ordering::Release));
      #[cfg(feature = "acl")]
      f.has_route_host_acl.store(false, Ordering::Release);
      #[cfg(feature = "cors")]
      f.has_route_cors.store(false, Ordering::Release);
      self.state.ids.dispatch_ver.fetch_add(1, Ordering::Release);
      pair
    });
  }

  impl_route_methods!(server);
}

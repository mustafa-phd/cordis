mod dispatch;
mod ntex;

use crate::extract::Handler;
use crate::protocol::*;
use crate::request::{AppStateMap, Request, RoutePath};
use crate::response::{HttpResponseData, Response};
use crate::router::{CompiledRouteTable, PrefixIndex, RouteTable, UrlParam, prefix_from_path};
#[cfg(feature = "tls")]
use crate::tls::build_ntex_tls_server_config;
use crate::wasm::*;
use cordis_core::lock::{lock, read, write};
use cordis_core::{Context, EffectOutput, FastBuildHasher, Service};
use futures_util::future::BoxFuture;
use std::any::TypeId;
use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::sync::{Notify, oneshot};

type Res<T = ()> = Result<T, ServerError>;
type RouteRes = Res<Arc<HttpRoute>>;
type RouteOut = BoxFuture<'static, Res<Option<HttpResponseData>>>;
type OnSendOut = BoxFuture<'static, Res>;
type RouteEntry = (Arc<RouteDescriptor>, HttpMiddleware);
type FallbackEntry = (Arc<RouteDescriptor>, HttpMiddleware);
type NtexRuntime = (::ntex::server::Server, ::ntex::rt::System, Option<std::thread::JoinHandle<()>>);
type PreHook = Arc<dyn Fn(Request, Response) -> RouteOut + Send + Sync + 'static>;
type OnSendHook = Arc<dyn Fn(Request, Response) -> OnSendOut + Send + Sync + 'static>;
type OnErrorHook = Arc<dyn Fn(ServerError, Request, Response) -> OnSendOut + Send + Sync + 'static>;
pub type RouteNext = Arc<dyn Fn() -> RouteOut + Send + Sync + 'static>;
pub type HttpMiddleware = Arc<dyn Fn(Request, Response, RouteNext) -> RouteOut + Send + Sync + 'static>;

/// Wraps a plain async `(Request, Response) -> Result<(), ServerError>` function or closure into an `HttpMiddleware`.
pub fn async_handler<F, Fut>(f: F) -> HttpMiddleware
where
  F: Fn(Request, Response) -> Fut + Send + Sync + 'static,
  Fut: Future<Output = Res> + Send + 'static,
{
  Arc::new(move |req, res, _| {
    let fut = f(req, res);
    Box::pin(async move { fut.await.map(|()| None) })
  })
}

/// Wraps a typed async handler implementing [`Handler`] into an `HttpMiddleware`.
pub fn typed_handler<H, T>(h: H) -> HttpMiddleware
where
  H: Handler<T>,
{
  let h = Arc::new(h);
  Arc::new(move |req, res, _| Arc::clone(&h).call(req, res))
}

/// Wraps an async `(Request, Response, RouteNext) -> Result<Option<HttpResponseData>, ServerError>` function or closure into an `HttpMiddleware`.
pub fn async_middleware<F, Fut>(f: F) -> HttpMiddleware
where
  F: Fn(Request, Response, RouteNext) -> Fut + Send + Sync + 'static,
  Fut: Future<Output = Res<Option<HttpResponseData>>> + Send + 'static,
{
  Arc::new(move |req, res, next| Box::pin(f(req, res, next)))
}

pub(super) trait MwChainCtx: Send + Sync + 'static {
  fn middlewares(&self) -> &[HttpMiddleware];
  fn req(&self) -> &Request;
  fn res(&self) -> &Response;
  fn finish(self: Arc<Self>) -> RouteOut;
}

#[inline]
pub(super) fn run_mw_step<C: MwChainCtx>(ctx: Arc<C>, idx: usize) -> RouteOut {
  if let Some(mw) = ctx.middlewares().get(idx) {
    let next_ctx = Arc::clone(&ctx);
    mw(ctx.req().clone(), ctx.res().clone(), Arc::new(move || run_mw_step(Arc::clone(&next_ctx), idx + 1)))
  } else {
    ctx.finish()
  }
}

#[derive(Clone, Default)]
struct FallbackTable {
  index: PrefixIndex,
  fallbacks: HashMap<u64, Arc<FallbackEntry>>,
}
#[derive(Clone, Default)]
struct ErrorHookTable {
  index: PrefixIndex,
  hooks: HashMap<u64, OnErrorHook, FastBuildHasher>,
}
#[derive(Default)]
struct GlobalHookSnapshot {
  pre_handlers: Arc<[PreHook]>,
  middlewares: Arc<[HttpMiddleware]>,
  on_send: Arc<[OnSendHook]>,
  on_error: Arc<[OnErrorHook]>,
}
#[derive(Default)]
struct GlobalHooks {
  pre_handlers: Vec<(u64, PreHook)>,
  middlewares: Vec<(u64, HttpMiddleware)>,
  on_send: Vec<(u64, OnSendHook)>,
  on_error: Vec<(u64, OnErrorHook)>,
}
impl GlobalHooks {
  fn build_snapshot(&self) -> Arc<GlobalHookSnapshot> {
    Arc::new(GlobalHookSnapshot {
      pre_handlers: self.pre_handlers.iter().map(|(_, h)| Arc::clone(h)).collect(),
      middlewares: self.middlewares.iter().map(|(_, h)| Arc::clone(h)).collect(),
      on_send: self.on_send.iter().map(|(_, h)| Arc::clone(h)).collect(),
      on_error: self.on_error.iter().map(|(_, h)| Arc::clone(h)).collect(),
    })
  }
}

#[derive(Clone, Default)]
struct DispatchSnapshot {
  routes: Arc<CompiledRouteTable<Arc<RouteEntry>>>,
  global_hooks: Arc<GlobalHookSnapshot>,
  app_state: Arc<AppStateMap>,
  fallbacks: Arc<FallbackTable>,
  error_hooks: Arc<ErrorHookTable>,
}
#[derive(Default)]
struct DispatchMutable {
  routes: RouteTable<Arc<RouteEntry>>,
  routes_dirty: bool,
  global_hooks: GlobalHooks,
  app_state: Arc<AppStateMap>,
  fallbacks: FallbackTable,
  fallbacks_dirty: bool,
  error_hooks: ErrorHookTable,
  error_hooks_dirty: bool,
}

static NEXT_SERVER_STATE_ID: AtomicU64 = AtomicU64::new(1);
thread_local! { static DISPATCH_CACHE: std::cell::RefCell<(u64, u64, std::sync::Weak<DispatchSnapshot>)> = const { std::cell::RefCell::new((0, 0, std::sync::Weak::new())) }; }

#[derive(Default)]
struct ServerFlags {
  closing: AtomicBool,
  has_app_state: AtomicBool,
  has_global_hooks: AtomicBool,
  has_error_hooks: AtomicBool,
  has_fallbacks: AtomicBool,
  has_route_timeout_override: AtomicBool,
  dispatch_dirty: AtomicBool,
}
struct ServerIds {
  route: AtomicU64,
  fallback: AtomicU64,
  hook: AtomicU64,
  req: AtomicU64,
  dispatch_ver: AtomicU64,
}
impl Default for ServerIds {
  fn default() -> Self {
    Self { route: AtomicU64::new(1), fallback: AtomicU64::new(1), hook: AtomicU64::new(1), req: AtomicU64::new(1), dispatch_ver: AtomicU64::new(1) }
  }
}

struct ServerState {
  state_id: u64,
  ctx: Context,
  config: ServerConfig,
  #[cfg(feature = "compression")]
  request_decompression: Option<Arc<RequestDecompressionConfig>>,
  request_id_header: Option<::ntex::http::header::HeaderName>,
  security_headers: Vec<(::ntex::http::header::HeaderName, ::ntex::http::header::HeaderValue)>,
  bound_port: u16,
  active: AtomicUsize,
  drain: Notify,
  flags: ServerFlags,
  ids: ServerIds,
  dispatch_pub: RwLock<Arc<DispatchSnapshot>>,
  dispatch_write: Mutex<DispatchMutable>,
  runtime: Mutex<Option<NtexRuntime>>,
}
impl ServerState {
  fn flush_dirty_locked(m: &mut DispatchMutable, next: &mut DispatchSnapshot) {
    if m.routes_dirty {
      next.routes = Arc::new(m.routes.compile_snapshot());
      m.routes_dirty = false;
    }
    if m.fallbacks_dirty {
      next.fallbacks = Arc::new(m.fallbacks.clone());
      m.fallbacks_dirty = false;
    }
    if m.error_hooks_dirty {
      next.error_hooks = Arc::new(m.error_hooks.clone());
      m.error_hooks_dirty = false;
    }
  }

  fn sync_hook_flags(&self, m: &DispatchMutable, next: &mut DispatchSnapshot) {
    next.global_hooks = m.global_hooks.build_snapshot();
    self.flags.has_global_hooks.store(!m.global_hooks.pre_handlers.is_empty() || !m.global_hooks.middlewares.is_empty() || !m.global_hooks.on_send.is_empty(), Ordering::Release);
    self.flags.has_error_hooks.store(!m.global_hooks.on_error.is_empty() || !m.error_hooks.hooks.is_empty(), Ordering::Release);
  }

  fn remove_global_hook(&self, id: u64) {
    self.update_dispatch(|m, next| {
      m.global_hooks.pre_handlers.retain(|(hid, _)| *hid != id);
      m.global_hooks.middlewares.retain(|(hid, _)| *hid != id);
      m.global_hooks.on_send.retain(|(hid, _)| *hid != id);
      m.global_hooks.on_error.retain(|(hid, _)| *hid != id);
      if m.error_hooks.hooks.remove(&id).is_some() {
        m.error_hooks.index.remove(id);
        m.error_hooks_dirty = true;
      }
      self.sync_hook_flags(m, next);
    })
  }

  fn load_dispatch(&self) -> Arc<DispatchSnapshot> {
    if self.flags.dispatch_dirty.load(Ordering::Acquire) {
      let mut m = lock(&self.dispatch_write);
      if m.routes_dirty || m.fallbacks_dirty || m.error_hooks_dirty {
        let mut next = (**read(&self.dispatch_pub)).clone();
        Self::flush_dirty_locked(&mut m, &mut next);
        let snap = Arc::new(next);
        *write(&self.dispatch_pub) = Arc::clone(&snap);
        let ver = self.ids.dispatch_ver.fetch_add(1, Ordering::Release) + 1;
        self.flags.dispatch_dirty.store(false, Ordering::Release);
        DISPATCH_CACHE.with(|c| *c.borrow_mut() = (self.state_id, ver, Arc::downgrade(&snap)));
        return snap;
      }
      self.flags.dispatch_dirty.store(false, Ordering::Release);
    }
    let ver = self.ids.dispatch_ver.load(Ordering::Acquire);
    if let Some(snap) = DISPATCH_CACHE.with(|c| {
      let b = c.borrow();
      (b.0 == self.state_id && b.1 == ver).then(|| b.2.upgrade()).flatten()
    }) {
      return snap;
    }
    let snap = Arc::clone(&read(&self.dispatch_pub));
    DISPATCH_CACHE.with(|c| *c.borrow_mut() = (self.state_id, ver, Arc::downgrade(&snap)));
    snap
  }

  fn update_dispatch<R>(&self, f: impl FnOnce(&mut DispatchMutable, &mut DispatchSnapshot) -> R) -> R {
    let (out, old_pub) = {
      let mut m = lock(&self.dispatch_write);
      let mut next = (**read(&self.dispatch_pub)).clone();
      let out = f(&mut m, &mut next);
      Self::flush_dirty_locked(&mut m, &mut next);
      let old_pub = std::mem::replace(&mut *write(&self.dispatch_pub), Arc::new(next));
      self.ids.dispatch_ver.fetch_add(1, Ordering::Release);
      self.flags.dispatch_dirty.store(false, Ordering::Release);
      (out, old_pub)
    };
    drop(old_pub);
    out
  }
}

struct ActiveGuard<'a>(&'a ServerState);
impl Drop for ActiveGuard<'_> {
  fn drop(&mut self) {
    if self.0.active.fetch_sub(1, Ordering::AcqRel) == 1 {
      self.0.drain.notify_waiters();
    }
  }
}

macro_rules! dispose_handle {
  ($name:ident, |$st:ident, $id:ident| $body:block) => {
    pub struct $name {
      id: u64,
      state: Arc<ServerState>,
      disposed: AtomicBool,
    }
    impl $name {
      fn register(ctx: &Context, name: &'static str, id: u64, state: &Arc<ServerState>) -> Res<Arc<Self>> {
        let handle = Arc::new(Self { id, state: Arc::clone(state), disposed: AtomicBool::new(false) });
        let hd = Arc::clone(&handle);
        let f = Arc::new(move || hd.dispose());
        ctx.effect(
          move || {
            let f = Arc::clone(&f);
            Ok(EffectOutput::sync(move || {
              f();
              Ok(())
            }))
          },
          Some(name),
        )?;
        Ok(handle)
      }
      pub fn dispose(&self) {
        if !self.disposed.swap(true, Ordering::AcqRel) {
          let ($st, $id) = (&self.state, self.id);
          $body
        }
      }
    }
  };
}
dispose_handle!(HttpRoute, |st, id| {
  st.update_dispatch(|m, _| {
    if m.routes.remove(id) {
      m.routes_dirty = true;
    }
  });
});
dispose_handle!(FallbackHandle, |st, id| {
  st.update_dispatch(|m, _| {
    if m.fallbacks.fallbacks.remove(&id).is_some() {
      m.fallbacks.index.remove(id);
      m.fallbacks_dirty = true;
      st.flags.has_fallbacks.store(!m.fallbacks.fallbacks.is_empty(), Ordering::Release);
    }
  });
});
dispose_handle!(ServerHookHandle, |st, id| {
  st.remove_global_hook(id);
});

macro_rules! impl_route_methods {
  (server) => { impl_route_methods!(@emit (ctx: &Context,) (ctx,) register_route register_route_with_hooks fallback); };
  (group) => { impl_route_methods!(@emit () () register_http register_http_with_hooks fallback); };
  (@emit ($($ca:ident: $ct:ty,)?) ($($cp:ident,)?) $reg:ident $regh:ident $fb:ident) => {
    pub fn on<F, Fut>(&self, $($ca: $ct,)? m: &str, p: impl Into<RoutePath>, h: F) -> RouteRes where F: Fn(Request, Response) -> Fut + Send + Sync + 'static, Fut: Future<Output = Res> + Send + 'static { self.on_with_options($($cp,)? m, p, RouteOptions::new(), h) }
    pub fn on_with_options<F, Fut>(&self, $($ca: $ct,)? m: &str, p: impl Into<RoutePath>, o: RouteOptions, h: F) -> RouteRes where F: Fn(Request, Response) -> Fut + Send + Sync + 'static, Fut: Future<Output = Res> + Send + 'static { self.$reg($($cp,)? m, p, async_handler(h), o) }
    pub fn on_with_hooks<F, Fut>(&self, $($ca: $ct,)? m: &str, p: impl Into<RoutePath>, o: RouteOptions, hooks: RouteHooks, h: F) -> RouteRes where F: Fn(Request, Response) -> Fut + Send + Sync + 'static, Fut: Future<Output = Res> + Send + 'static { self.$regh($($cp,)? m, p, async_handler(h), o, hooks) }
    pub fn handle<H, T: 'static>(&self, $($ca: $ct,)? m: &str, p: impl Into<RoutePath>, h: H) -> RouteRes where H: Handler<T> { self.handle_with_options($($cp,)? m, p, RouteOptions::new(), h) }
    pub fn handle_with_options<H, T: 'static>(&self, $($ca: $ct,)? m: &str, p: impl Into<RoutePath>, o: RouteOptions, h: H) -> RouteRes where H: Handler<T> { self.$reg($($cp,)? m, p, typed_handler(h), o) }
    impl_route_methods!(@verbs ($($ca: $ct,)?) ($($cp,)?) $reg: get/get_async=>"GET", post/post_async=>"POST", put/put_async=>"PUT", patch/patch_async=>"PATCH", delete/delete_async=>"DELETE", head/head_async=>"HEAD", options/options_async=>"OPTIONS", all/all_async=>"ALL");
    pub fn register_wasm_route(&self, $($ca: $ct,)? m: &str, p: impl Into<RoutePath>, h: WasmPluginHandler, o: RouteOptions) -> RouteRes { self.register_typed_wasm_route($($cp,)? m, p, wasm_plugin_to_http(h), o) }
    pub fn register_typed_wasm_route(&self, $($ca: $ct,)? m: &str, p: impl Into<RoutePath>, h: WasmHttpHandler, o: RouteOptions) -> RouteRes { self.$reg($($cp,)? m, p, typed_wasm_middleware(h), o) }
    pub fn fallback_async<F, Fut>(&self, $($ca: $ct,)? h: F) -> Res<Arc<FallbackHandle>> where F: Fn(Request, Response) -> Fut + Send + Sync + 'static, Fut: Future<Output = Res> + Send + 'static { self.$fb($($cp,)? async_handler(h)) }
    pub fn fallback_typed_wasm(&self, $($ca: $ct,)? h: WasmHttpHandler) -> Res<Arc<FallbackHandle>> { self.$fb($($cp,)? typed_wasm_middleware(h)) }
  };
  (@verbs $ca:tt $cp:tt $reg:ident: $($f:ident/$fa:ident=>$m:literal),*) => { $(impl_route_methods!(@v $ca $cp $reg $f/$fa=>$m);)* };
  (@v ($($ca:ident: $ct:ty,)?) ($($cp:ident,)?) $reg:ident $f:ident/$fa:ident=>$m:literal) => {
    pub fn $f(&self, $($ca: $ct,)? p: impl Into<RoutePath>, h: HttpMiddleware, o: RouteOptions) -> RouteRes { self.$reg($($cp,)? $m, p, h, o) }
    pub fn $fa<F, Fut>(&self, $($ca: $ct,)? p: impl Into<RoutePath>, h: F) -> RouteRes where F: Fn(Request, Response) -> Fut + Send + Sync + 'static, Fut: Future<Output = Res> + Send + 'static { self.on($($cp,)? $m, p, h) }
  };
}

#[derive(Clone)]
pub struct Server {
  state: Arc<ServerState>,
}
impl Service for Server {
  const NAME: &'static str = "std:server";
  type Metadata = ServerIntercept;
  fn merge_intercept(&self, v: &[Self::Metadata]) -> Self::Metadata {
    let acc = v.iter().filter_map(|item| item.path.as_deref()).fold(String::new(), |acc, p| {
      let norm = RoutePath::new(p);
      if norm.as_str() == "/" { acc } else { join_prefix(&acc, norm.as_str()) }
    });
    ServerIntercept { path: (!acc.is_empty()).then_some(acc) }
  }
}

impl Server {
  fn create(ctx: &Context, config: ServerConfig, bound_port: u16) -> Res<Self> {
    let request_id_header = config.request_id_header.as_deref().filter(|k| cordis_http::is_valid_http_token(k)).and_then(|k| ::ntex::http::header::HeaderName::from_bytes(k.as_bytes()).ok());
    let security_headers = if config.security_headers.enabled {
      let sh = &config.security_headers;
      [("x-content-type-options", sh.x_content_type_options.as_deref()), ("x-frame-options", sh.x_frame_options.as_deref()), ("referrer-policy", sh.referrer_policy.as_deref())]
        .into_iter()
        .filter_map(|(k, v)| v.map(|v| (k, v)))
        .chain(sh.custom.iter().map(|(k, v)| (k.as_str(), v.as_str())))
        .filter_map(|(k, v)| cordis_http::is_valid_http_token(k).then(|| ::ntex::http::header::HeaderName::from_bytes(k.as_bytes()).ok().zip(crate::http::sanitized_header_value(v))).flatten())
        .collect()
    } else {
      Vec::new()
    };
    #[cfg(feature = "compression")]
    let request_decompression = (config.request_decompression != RequestDecompressionConfig::default()).then(|| Arc::new(config.request_decompression.clone()));
    let state = Arc::new(ServerState {
      state_id: NEXT_SERVER_STATE_ID.fetch_add(1, Ordering::Relaxed),
      ctx: ctx.clone(),
      config,
      #[cfg(feature = "compression")]
      request_decompression,
      request_id_header,
      security_headers,
      bound_port,
      active: AtomicUsize::new(0),
      drain: Notify::new(),
      flags: ServerFlags::default(),
      ids: ServerIds::default(),
      dispatch_pub: RwLock::new(Arc::new(DispatchSnapshot::default())),
      dispatch_write: Mutex::new(DispatchMutable::default()),
      runtime: Mutex::new(None),
    });
    let server = Self { state };
    ctx.provide_named("std:server", Arc::new(server.clone()))?;
    let srv = server.clone();
    ctx.effect(
      move || {
        let srv = srv.clone();
        Ok(EffectOutput::async_disposer(move || {
          let srv = srv.clone();
          Box::pin(async move {
            srv.close().await;
            Ok(())
          })
        }))
      },
      Some("server.close"),
    )?;
    Ok(server)
  }

  pub async fn start(ctx: &Context, cfg: ServerConfig) -> Res<Self> {
    #[cfg(feature = "tls")]
    let tls = cfg.tls.as_ref().map(build_ntex_tls_server_config).transpose()?;
    #[cfg(not(feature = "tls"))]
    if cfg.tls.is_some() {
      return Err(ServerError::internal("TLS support requires the `tls` feature"));
    }
    let end = cfg.max_port.unwrap_or(cfg.port);
    let (port, listener) = (cfg.port..=end)
      .find_map(|p| std::net::TcpListener::bind((cfg.host.as_str(), p)).ok().map(|l| (l.local_addr().map_or(p, |a| a.port()), l)))
      .ok_or_else(|| ServerError::internal(format!("bind {}:{}-{end}: no port", cfg.host, cfg.port)))?;
    let workers = cfg.workers.unwrap_or(1).max(1);
    let server = Self::create(ctx, cfg, port)?;
    let st = Arc::clone(&server.state);
    let (rtx, rrx) = oneshot::channel();
    let th = std::thread::Builder::new()
      .name(format!("cordis-server-{port}"))
      .spawn(move || {
        #[cfg(feature = "tls")]
        ntex::run_ntex(st, listener, tls, workers, rtx);
        #[cfg(not(feature = "tls"))]
        ntex::run_ntex(st, listener, workers, rtx);
      })
      .map_err(|e| ServerError::internal(format!("spawn server thread: {e}")))?;
    let (srv, sys) = rrx.await.map_err(|_| ServerError::internal("server thread stopped"))?.map_err(ServerError::internal)?;
    *lock(&server.state.runtime) = Some((srv, sys, Some(th)));
    Ok(server)
  }

  pub fn new_in_memory(ctx: &Context, cfg: ServerConfig) -> Res<Self> {
    let p = cfg.port;
    Self::create(ctx, cfg, p)
  }

  pub fn port(&self) -> u16 {
    self.state.bound_port
  }

  pub fn url_for<I, P>(&self, name: &str, params: I) -> Res<String>
  where
    I: IntoIterator<Item = P>,
    P: UrlParam,
  {
    self.state.load_dispatch().routes.url_for(name, params)
  }

  pub fn routes(&self) -> Vec<RouteDescriptor> {
    if self.state.flags.dispatch_dirty.load(Ordering::Acquire) { lock(&self.state.dispatch_write).routes.descriptors() } else { read(&self.state.dispatch_pub).routes.descriptors() }
  }

  pub fn fallback(&self, ctx: &Context, h: HttpMiddleware) -> Res<Arc<FallbackHandle>> {
    self.prefix_fallback(ctx, "/", h, RouteOptions::new())
  }

  pub fn group(&self, ctx: &Context, prefix: impl Into<String>) -> RouteGroup {
    RouteGroup { server: self.clone(), ctx: ctx.clone(), prefix: prefix_from_path(prefix.into()), options: RouteOptions::new(), hooks: RouteHooks::new() }
  }

  pub fn with_state<T: Send + Sync + 'static>(&self, value: T) -> &Self {
    let _ = self.set_state(value);
    self
  }

  pub fn state<T: Send + Sync + 'static>(&self) -> Option<Arc<T>> {
    self.state.flags.has_app_state.load(Ordering::Acquire).then(|| super::downcast_arc(&read(&self.state.dispatch_pub).app_state)).flatten()
  }

  pub fn has_state<T: 'static>(&self) -> bool {
    self.state.flags.has_app_state.load(Ordering::Acquire) && read(&self.state.dispatch_pub).app_state.contains_key(&TypeId::of::<T>())
  }

  pub fn pre_handler<F, Fut>(&self, ctx: &Context, h: F) -> Res<Arc<ServerHookHandle>>
  where
    F: Fn(Request, Response) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Res<Option<HttpResponseData>>> + Send + 'static,
  {
    self.register_global_hook(ctx, "server.pre_handler", |hooks, id| hooks.pre_handlers.push((id, Arc::new(move |req, res| Box::pin(h(req, res))))))
  }

  pub fn middleware(&self, ctx: &Context, mw: HttpMiddleware) -> Res<Arc<ServerHookHandle>> {
    self.register_global_hook(ctx, "server.middleware", |hooks, id| hooks.middlewares.push((id, mw)))
  }

  pub fn wrap<F, Fut>(&self, ctx: &Context, f: F) -> Res<Arc<ServerHookHandle>>
  where
    F: Fn(Request, Response, RouteNext) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Res<Option<HttpResponseData>>> + Send + 'static,
  {
    self.middleware(ctx, async_middleware(f))
  }

  pub fn on_send<F, Fut>(&self, ctx: &Context, h: F) -> Res<Arc<ServerHookHandle>>
  where
    F: Fn(Request, Response) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Res> + Send + 'static,
  {
    self.register_global_hook(ctx, "server.on_send", |hooks, id| hooks.on_send.push((id, Arc::new(move |req, res| Box::pin(h(req, res))))))
  }

  pub fn on_error<F, Fut>(&self, ctx: &Context, h: F) -> Res<Arc<ServerHookHandle>>
  where
    F: Fn(ServerError, Request, Response) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Res> + Send + 'static,
  {
    self.register_global_hook(ctx, "server.on_error", |hooks, id| hooks.on_error.push((id, Arc::new(move |err, req, res| Box::pin(h(err, req, res))))))
  }

  pub fn prefix_on_error<F, Fut>(&self, ctx: &Context, prefix: impl Into<RoutePath>, h: F) -> Res<Arc<ServerHookHandle>>
  where
    F: Fn(ServerError, Request, Response) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Res> + Send + 'static,
  {
    let id = self.state.ids.hook.fetch_add(1, Ordering::Relaxed);
    let intercept_prefix = self.resolve_intercept(ctx).path.map(prefix_from_path).unwrap_or_default();
    let full_prefix = join_prefix(&intercept_prefix, &prefix.into().0);
    let handle = ServerHookHandle::register(ctx, "server.prefix_on_error", id, &self.state)?;
    let mut dm = lock(&self.state.dispatch_write);
    dm.error_hooks.hooks.insert(id, Arc::new(move |err, req, res| Box::pin(h(err, req, res))));
    dm.error_hooks.index.insert(id, &full_prefix);
    dm.error_hooks_dirty = true;
    self.state.flags.has_error_hooks.store(true, Ordering::Release);
    self.mark_dispatch_dirty(false);
    Ok(handle)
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

  fn mutate_state<T: Send + Sync + 'static>(&self, f: impl FnOnce(&mut AppStateMap) -> Option<Arc<dyn std::any::Any + Send + Sync>>) -> Option<Arc<T>> {
    self
      .state
      .update_dispatch(|m, next| {
        let mut map = (*m.app_state).clone();
        let prev = f(&mut map);
        self.state.flags.has_app_state.store(!map.is_empty(), Ordering::Release);
        m.app_state = Arc::new(map);
        next.app_state = Arc::clone(&m.app_state);
        prev
      })
      .and_then(|p| p.downcast::<T>().ok())
  }

  fn register_global_hook(&self, ctx: &Context, name: &'static str, insert: impl FnOnce(&mut GlobalHooks, u64)) -> Res<Arc<ServerHookHandle>> {
    let id = self.state.ids.hook.fetch_add(1, Ordering::Relaxed);
    let handle = ServerHookHandle::register(ctx, name, id, &self.state)?;
    self.state.update_dispatch(|m, next| {
      insert(&mut m.global_hooks, id);
      self.state.sync_hook_flags(m, next);
    });
    Ok(handle)
  }

  pub fn public_url(&self) -> String {
    if let Some(ref u) = self.state.config.public_url {
      return u.trim_end_matches('/').to_owned();
    }
    let sch = if self.state.config.tls.is_some() { "https" } else { "http" };
    let host = match self.state.config.host.as_str() {
      "0.0.0.0" | "::" => "127.0.0.1",
      h => h,
    };
    if host.contains(':') && !(host.starts_with('[') && host.ends_with(']')) { format!("{sch}://[{host}]:{}", self.state.bound_port) } else { format!("{sch}://{host}:{}", self.state.bound_port) }
  }

  fn make_descriptor(&self, ctx: &Context, id: u64, method: String, p: impl Into<RoutePath>, options: RouteOptions) -> (String, Arc<RouteDescriptor>) {
    let prefix = self.resolve_intercept(ctx).path.map(prefix_from_path).unwrap_or_default();
    let pattern = p.into().0;
    let full = join_prefix(&prefix, &pattern);
    (full.clone(), Arc::new(RouteDescriptor { id, kind: RouteKind::Http { method }, options, pattern: RoutePatternDescriptor::Pattern { prefix, pattern, full_pattern: full } }))
  }

  fn mark_dispatch_dirty(&self, has_timeout: bool) {
    if has_timeout {
      self.state.flags.has_route_timeout_override.store(true, Ordering::Release);
    }
    self.state.flags.dispatch_dirty.store(true, Ordering::Release);
  }

  pub fn register_route(&self, ctx: &Context, m: &str, p: impl Into<RoutePath>, h: HttpMiddleware, options: RouteOptions) -> RouteRes {
    let has_timeout = options.timeout_ms.is_some();
    let id = self.state.ids.route.fetch_add(1, Ordering::Relaxed);
    let method = m.to_ascii_lowercase();
    let (full, desc) = self.make_descriptor(ctx, id, method.clone(), p, options);
    let handle = HttpRoute::register(ctx, "server.http_route", id, &self.state)?;
    let mut dm = lock(&self.state.dispatch_write);
    dm.routes.insert(id, method, &full, Arc::clone(&desc), Arc::new((desc, h)));
    dm.routes_dirty = true;
    self.mark_dispatch_dirty(has_timeout);
    Ok(handle)
  }

  pub fn prefix_fallback(&self, ctx: &Context, prefix: impl Into<RoutePath>, h: HttpMiddleware, options: RouteOptions) -> Res<Arc<FallbackHandle>> {
    let has_timeout = options.timeout_ms.is_some();
    let id = self.state.ids.fallback.fetch_add(1, Ordering::Relaxed);
    let (full_prefix, desc) = self.make_descriptor(ctx, id, "all".into(), prefix, options);
    let handle = FallbackHandle::register(ctx, "server.fallback", id, &self.state)?;
    let mut dm = lock(&self.state.dispatch_write);
    dm.fallbacks.fallbacks.insert(id, Arc::new((desc, h)));
    dm.fallbacks.index.insert(id, &full_prefix);
    dm.fallbacks_dirty = true;
    self.state.flags.has_fallbacks.store(true, Ordering::Release);
    self.mark_dispatch_dirty(has_timeout);
    Ok(handle)
  }

  pub async fn inject(&self, req: Request) -> HttpResponseData {
    if !req.has_valid_target() {
      return dispatch::early_response(400, b"Bad Request", true);
    }
    let hbytes = if self.state.config.max_header_bytes == 0 || req.headers().is_empty() { 0 } else { req.headers().iter().fold(0usize, |acc, (k, v)| acc.saturating_add(k.len() + v.len() + 4)) };
    dispatch::execute_http_pipeline(&self.state, req, hbytes).await
  }

  pub async fn close(&self) {
    if self.state.flags.closing.swap(true, Ordering::AcqRel) {
      return;
    }
    let ms = self.state.config.close_timeout_ms.unwrap_or(10_000);
    if self.state.active.load(Ordering::Acquire) > 0 && ms > 0 {
      let _ = tokio::time::timeout(Duration::from_millis(ms), async {
        loop {
          let mut notified = std::pin::pin!(self.state.drain.notified());
          notified.as_mut().enable();
          if self.state.active.load(Ordering::Acquire) == 0 {
            break;
          }
          notified.await;
        }
      })
      .await;
    }
    let runtime = lock(&self.state.runtime).take();
    if let Some((srv, sys, th)) = runtime {
      let _ = tokio::time::timeout(Duration::from_millis(ms.max(100)), srv.stop(self.state.config.force_close_connections != ForceCloseConnections::Force)).await;
      sys.stop();
      if let Some(h) = th {
        let _ = tokio::task::spawn_blocking(move || h.join()).await;
      }
    }
    let (old_write, old_pub) = {
      let mut m = lock(&self.state.dispatch_write);
      let pair = (std::mem::take(&mut *m), std::mem::replace(&mut *write(&self.state.dispatch_pub), Arc::new(DispatchSnapshot::default())));
      for flag in [&self.state.flags.has_app_state, &self.state.flags.has_global_hooks, &self.state.flags.has_error_hooks, &self.state.flags.has_fallbacks, &self.state.flags.dispatch_dirty] {
        flag.store(false, Ordering::Release);
      }
      self.state.ids.dispatch_ver.fetch_add(1, Ordering::Release);
      pair
    };
    drop((old_write, old_pub));
  }

  impl_route_methods!(server);
}

fn wasm_plugin_to_http(h: WasmPluginHandler) -> WasmHttpHandler {
  Arc::new(move |env| {
    let h = Arc::clone(&h);
    Box::pin(async move { Ok(HttpResponseEnvelope::from_postcard(&h(env.to_postcard()?).await?)?) })
  })
}

fn join_prefix(prefix: &str, path: &str) -> String {
  match (prefix.is_empty(), RoutePath::new(path).as_str()) {
    (true, s) => s.to_owned(),
    (false, "/") => prefix.to_owned(),
    (false, s) => format!("{prefix}{s}"),
  }
}

async fn run_pre_handlers(pre_handlers: &[PreHook], req: &Request, res: &Response) -> Res {
  for h in pre_handlers {
    if let Some(data) = h(req.clone(), res.clone()).await? {
      res.apply_data(data);
      break;
    }
    if res.is_finalized() {
      break;
    }
  }
  Ok(())
}

async fn run_on_send_hooks(on_send: &[OnSendHook], req: &Request, res: &Response) -> Res {
  for h in on_send {
    h(req.clone(), res.clone()).await?;
  }
  Ok(())
}

fn typed_wasm_middleware(h: WasmHttpHandler) -> HttpMiddleware {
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
      res.status_text = crate::response::sanitize_status_text(out.status_text);
      for (k, v) in out.headers {
        res.headers.append_sanitized(&k, &v);
      }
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

  pub fn pre_handler<F, Fut>(mut self, h: F) -> Self
  where
    F: Fn(Request, Response) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Res<Option<HttpResponseData>>> + Send + 'static,
  {
    self.pre_handlers.push(Arc::new(move |req, res| Box::pin(h(req, res))));
    self
  }

  pub fn middleware(mut self, mw: HttpMiddleware) -> Self {
    self.middlewares.push(mw);
    self
  }

  pub fn wrap<F, Fut>(mut self, f: F) -> Self
  where
    F: Fn(Request, Response, RouteNext) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Res<Option<HttpResponseData>>> + Send + 'static,
  {
    self.middlewares.push(async_middleware(f));
    self
  }

  pub fn on_send<F, Fut>(mut self, h: F) -> Self
  where
    F: Fn(Request, Response) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Res<()>> + Send + 'static,
  {
    self.on_send.push(Arc::new(move |req, res| Box::pin(h(req, res))));
    self
  }

  pub fn extend_from(&mut self, other: &Self) {
    self.pre_handlers.extend(other.pre_handlers.iter().cloned());
    self.middlewares.extend(other.middlewares.iter().cloned());
    self.on_send.extend(other.on_send.iter().cloned());
  }
}

struct RouteChain {
  pre_handlers: Arc<[PreHook]>,
  middlewares: Arc<[HttpMiddleware]>,
  on_send: Arc<[OnSendHook]>,
  handler: HttpMiddleware,
}
struct RouteMwCtx {
  chain: Arc<RouteChain>,
  req: Request,
  res: Response,
  outer_next: RouteNext,
}
impl MwChainCtx for RouteMwCtx {
  #[inline]
  fn middlewares(&self) -> &[HttpMiddleware] {
    &self.chain.middlewares
  }

  #[inline]
  fn req(&self) -> &Request {
    &self.req
  }

  #[inline]
  fn res(&self) -> &Response {
    &self.res
  }

  #[inline]
  fn finish(self: Arc<Self>) -> RouteOut {
    (self.chain.handler)(self.req.clone(), self.res.clone(), Arc::clone(&self.outer_next))
  }
}

fn wrap_with_hooks(cb: HttpMiddleware, hooks: RouteHooks) -> HttpMiddleware {
  if hooks.pre_handlers.is_empty() && hooks.middlewares.is_empty() && hooks.on_send.is_empty() {
    return cb;
  }
  let chain = Arc::new(RouteChain { pre_handlers: hooks.pre_handlers.into(), middlewares: hooks.middlewares.into(), on_send: hooks.on_send.into(), handler: cb });
  Arc::new(move |req, res, outer_next| {
    let chain = Arc::clone(&chain);
    Box::pin(async move {
      run_pre_handlers(&chain.pre_handlers, &req, &res).await?;
      if !res.is_finalized() {
        let out = if chain.middlewares.is_empty() {
          (chain.handler)(req.clone(), res.clone(), outer_next).await?
        } else {
          run_mw_step(Arc::new(RouteMwCtx { chain: Arc::clone(&chain), req: req.clone(), res: res.clone(), outer_next }), 0).await?
        };
        if let Some(d) = out {
          res.apply_data(d);
        }
      }
      run_on_send_hooks(&chain.on_send, &req, &res).await?;
      Ok(None)
    })
  })
}

#[derive(Clone)]
pub struct RouteGroup {
  server: Server,
  ctx: Context,
  prefix: String,
  options: RouteOptions,
  hooks: RouteHooks,
}
impl RouteGroup {
  pub fn prefix(&self) -> &str {
    &self.prefix
  }

  pub fn group(&self, sub: impl Into<String>) -> Self {
    Self { prefix: join_prefix(&self.prefix, &sub.into()), ..self.clone() }
  }

  pub fn with_options(mut self, o: RouteOptions) -> Self {
    self.options.merge_overrides(&o);
    self.options.name = None;
    self
  }

  pub fn pre_handler<F, Fut>(mut self, h: F) -> Self
  where
    F: Fn(Request, Response) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Res<Option<HttpResponseData>>> + Send + 'static,
  {
    self.hooks = self.hooks.pre_handler(h);
    self
  }

  pub fn middleware(mut self, mw: HttpMiddleware) -> Self {
    self.hooks = self.hooks.middleware(mw);
    self
  }

  pub fn wrap<F, Fut>(mut self, f: F) -> Self
  where
    F: Fn(Request, Response, RouteNext) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Res<Option<HttpResponseData>>> + Send + 'static,
  {
    self.hooks = self.hooks.wrap(f);
    self
  }

  pub fn on_send<F, Fut>(mut self, h: F) -> Self
  where
    F: Fn(Request, Response) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Res<()>> + Send + 'static,
  {
    self.hooks = self.hooks.on_send(h);
    self
  }

  pub fn fallback(&self, h: HttpMiddleware) -> Res<Arc<FallbackHandle>> {
    self.server.prefix_fallback(&self.ctx, self.prefix.as_str(), wrap_with_hooks(h, self.hooks.clone()), self.options.clone())
  }

  pub fn on_error<F, Fut>(&self, h: F) -> Res<Arc<ServerHookHandle>>
  where
    F: Fn(ServerError, Request, Response) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Res> + Send + 'static,
  {
    self.server.prefix_on_error(&self.ctx, self.prefix.as_str(), h)
  }

  fn register_http(&self, m: &str, p: impl Into<RoutePath>, cb: HttpMiddleware, o: RouteOptions) -> RouteRes {
    self.register_http_with_hooks(m, p, cb, o, RouteHooks::new())
  }
  pub fn register_http_with_hooks(&self, m: &str, p: impl Into<RoutePath>, cb: HttpMiddleware, o: RouteOptions, rh: RouteHooks) -> RouteRes {
    let mut opts = self.options.clone();
    let mut hooks = self.hooks.clone();
    opts.merge_overrides(&o);
    opts.name = o.name;
    hooks.extend_from(&rh);
    self.server.register_route(&self.ctx, m, join_prefix(&self.prefix, p.into().as_str()), wrap_with_hooks(cb, hooks), opts)
  }
  impl_route_methods!(group);
}

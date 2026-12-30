mod dispatch;
mod ntex;
pub(crate) mod router;
use crate::request::{AppStateMap, Request, RoutePath};
use crate::response::{HttpResponseData, Response, ResponseInfo, ResponseRef};
#[cfg(feature = "tls")]
use crate::tls::build_ntex_tls_server_config;
use crate::{extract::Handler, protocol::*, wasm::*};
use ::ntex::http::header::{HeaderName, HeaderValue};
use cordis_core::lock::{lock, read, write};
use cordis_core::{Context, EffectOutput, FastBuildHasher, Service};
use futures_util::future::BoxFuture;
pub(crate) use ntex::NtexPayloadHandle;
use router::{CompiledRouteTable, PrefixIndex, RouteTable, UrlParam, prefix_from_path};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::{any::TypeId, collections::HashMap, future::Future, time::Duration};
use tokio::sync::{Notify, oneshot};

type Res<T = ()> = Result<T, ServerError>;
type RouteRes = Res<Arc<HttpRoute>>;
type RouteOut = BoxFuture<'static, Res<Option<HttpResponseData>>>;
type OnSendOut = BoxFuture<'static, Res>;
type OnResponseOut = BoxFuture<'static, ()>;
type RouteEntry = (Arc<RouteDescriptor>, HttpMiddleware, Option<Arc<AppStateMap>>);
type FallbackEntry = (Arc<RouteDescriptor>, HttpMiddleware, Option<Arc<AppStateMap>>);
type NtexRuntime = (::ntex::server::Server, ::ntex::rt::System, Option<std::thread::JoinHandle<()>>);
type PreHook = Arc<dyn Fn(Request, Response) -> RouteOut + Send + Sync + 'static>;
type OnSendHook = Arc<dyn Fn(Request, Response) -> OnSendOut + Send + Sync + 'static>;
type OnErrorHook = Arc<dyn Fn(ServerError, Request, Response) -> OnSendOut + Send + Sync + 'static>;
type OnResponseHook = Arc<dyn Fn(Request, ResponseInfo) -> OnResponseOut + Send + Sync + 'static>;
type OnResponseSyncHook = Arc<dyn Fn(&Request, &ResponseRef<'_>) + Send + Sync + 'static>;
pub type RouteNext = Arc<dyn Fn() -> RouteOut + Send + Sync + 'static>;
pub type HttpMiddleware = Arc<dyn Fn(Request, Response, RouteNext) -> RouteOut + Send + Sync + 'static>;

pub fn async_handler<F: Fn(Request, Response) -> Fut + Send + Sync + 'static, Fut: Future<Output = Res> + Send + 'static>(f: F) -> HttpMiddleware {
  Arc::new(move |req, res, _| {
    let fut = f(req, res);
    Box::pin(async move { fut.await.map(|()| None) })
  })
}
pub fn typed_handler<H: Handler<T>, T>(h: H) -> HttpMiddleware {
  let h = Arc::new(h);
  Arc::new(move |req, res, _| Arc::clone(&h).call(req, res))
}
pub fn async_middleware<F: Fn(Request, Response, RouteNext) -> Fut + Send + Sync + 'static, Fut: Future<Output = Res<Option<HttpResponseData>>> + Send + 'static>(f: F) -> HttpMiddleware {
  Arc::new(move |req, res, next| Box::pin(f(req, res, next)))
}

pub(super) struct MwInner<C> {
  pub(super) req: Request,
  pub(super) res: Response,
  pub(super) extra: C,
}
#[inline]
pub(super) fn run_mw_chain<C: Send + Sync + 'static, G: Fn(&C) -> &[HttpMiddleware] + Copy + Send + Sync + 'static, F: Fn(Arc<MwInner<C>>) -> RouteOut + Copy + Send + Sync + 'static>(
  req: Request, res: Response, extra: C, get_mws: G, finish: F,
) -> RouteOut {
  #[inline]
  fn step<C: Send + Sync + 'static, G: Fn(&C) -> &[HttpMiddleware] + Copy + Send + Sync + 'static, F: Fn(Arc<MwInner<C>>) -> RouteOut + Copy + Send + Sync + 'static>(
    ctx: Arc<MwInner<C>>, idx: usize, get_mws: G, finish: F,
  ) -> RouteOut {
    if let Some(mw) = get_mws(&ctx.extra).get(idx) {
      let next_ctx = Arc::clone(&ctx);
      mw(ctx.req.clone(), ctx.res.clone(), Arc::new(move || step(Arc::clone(&next_ctx), idx + 1, get_mws, finish)))
    } else {
      finish(ctx)
    }
  }
  step(Arc::new(MwInner { req, res, extra }), 0, get_mws, finish)
}
#[derive(Clone)]
struct PrefixTable<T> {
  index: PrefixIndex,
  items: HashMap<u64, T, FastBuildHasher>,
}
impl<T> Default for PrefixTable<T> {
  fn default() -> Self {
    Self { index: PrefixIndex::default(), items: HashMap::default() }
  }
}
impl<T> PrefixTable<T> {
  fn insert(&mut self, id: u64, prefix: &str, val: T) {
    self.items.insert(id, val);
    self.index.insert(id, prefix);
  }
  fn remove(&mut self, id: u64) -> bool {
    self.items.remove(&id).map(|_| self.index.remove(id)).is_some()
  }
}
#[derive(Default)]
struct GlobalHookSnapshot {
  pre_handlers: Arc<[PreHook]>,
  middlewares: Arc<[HttpMiddleware]>,
  on_send: Arc<[OnSendHook]>,
  on_error: Arc<[OnErrorHook]>,
  on_response: Arc<[OnResponseHook]>,
  on_response_sync: Arc<[OnResponseSyncHook]>,
}
#[derive(Default)]
struct GlobalHooks {
  pre_handlers: Vec<(u64, PreHook)>,
  middlewares: Vec<(u64, HttpMiddleware)>,
  on_send: Vec<(u64, OnSendHook)>,
  on_error: Vec<(u64, OnErrorHook)>,
  on_response: Vec<(u64, OnResponseHook)>,
  on_response_sync: Vec<(u64, OnResponseSyncHook)>,
}
#[derive(Clone, Default)]
struct DispatchSnapshot {
  routes: Arc<CompiledRouteTable<Arc<RouteEntry>>>,
  global_hooks: Arc<GlobalHookSnapshot>,
  app_state: Arc<AppStateMap>,
  fallbacks: Arc<PrefixTable<Arc<FallbackEntry>>>,
  error_hooks: Arc<PrefixTable<OnErrorHook>>,
}
#[derive(Default)]
struct DispatchMutable {
  routes: RouteTable<Arc<RouteEntry>>,
  routes_dirty: bool,
  global_hooks: GlobalHooks,
  app_state: Arc<AppStateMap>,
  fallbacks: PrefixTable<Arc<FallbackEntry>>,
  fallbacks_dirty: bool,
  error_hooks: PrefixTable<OnErrorHook>,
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
  has_on_response: AtomicBool,
  has_fallbacks: AtomicBool,
  has_route_timeout_override: AtomicBool,
  dispatch_dirty: AtomicBool,
}
#[derive(Default)]
struct ServerIds {
  route: AtomicU64,
  fallback: AtomicU64,
  hook: AtomicU64,
  req: AtomicU64,
  dispatch_ver: AtomicU64,
}
struct ServerState {
  state_id: u64,
  ctx: Context,
  config: ServerConfig,
  #[cfg(feature = "compression")]
  request_decompression: Option<Arc<RequestDecompressionConfig>>,
  request_id_header: Option<HeaderName>,
  security_headers: Vec<(HeaderName, HeaderValue)>,
  bound_port: u16,
  bound_unix_socket: Option<String>,
  #[cfg(unix)]
  bound_unix_socket_id: Option<(u64, u64)>,
  active: AtomicUsize,
  drain: Notify,
  flags: ServerFlags,
  ids: ServerIds,
  dispatch_pub: RwLock<Arc<DispatchSnapshot>>,
  dispatch_write: Mutex<DispatchMutable>,
  runtime: Mutex<Option<NtexRuntime>>,
}
impl ServerState {
  fn sync_hook_flags(&self, m: &DispatchMutable, next: &mut DispatchSnapshot) {
    let g = &m.global_hooks;
    fn to_arc<T: Clone>(v: &[(u64, T)]) -> Arc<[T]> {
      v.iter().map(|(_, h)| h.clone()).collect()
    }
    next.global_hooks = Arc::new(GlobalHookSnapshot {
      pre_handlers: to_arc(&g.pre_handlers),
      middlewares: to_arc(&g.middlewares),
      on_send: to_arc(&g.on_send),
      on_error: to_arc(&g.on_error),
      on_response: to_arc(&g.on_response),
      on_response_sync: to_arc(&g.on_response_sync),
    });
    self.flags.has_global_hooks.store(!g.pre_handlers.is_empty() || !g.middlewares.is_empty() || !g.on_send.is_empty(), Ordering::Release);
    self.flags.has_error_hooks.store(!g.on_error.is_empty() || !m.error_hooks.items.is_empty(), Ordering::Release);
    self.flags.has_on_response.store(!g.on_response.is_empty() || !g.on_response_sync.is_empty(), Ordering::Release);
  }
  fn remove_global_hook(&self, id: u64) {
    self.update_dispatch(|m, next| {
      m.global_hooks.pre_handlers.retain(|(hid, _)| *hid != id);
      m.global_hooks.middlewares.retain(|(hid, _)| *hid != id);
      m.global_hooks.on_send.retain(|(hid, _)| *hid != id);
      m.global_hooks.on_error.retain(|(hid, _)| *hid != id);
      m.global_hooks.on_response.retain(|(hid, _)| *hid != id);
      m.global_hooks.on_response_sync.retain(|(hid, _)| *hid != id);
      m.error_hooks_dirty |= m.error_hooks.remove(id);
      self.sync_hook_flags(m, next);
    })
  }
  fn commit_dispatch_locked(&self, m: &mut DispatchMutable, mut next: DispatchSnapshot) -> (Arc<DispatchSnapshot>, Arc<DispatchSnapshot>, u64) {
    std::mem::take(&mut m.routes_dirty).then(|| next.routes = Arc::new(m.routes.compile_snapshot()));
    std::mem::take(&mut m.fallbacks_dirty).then(|| next.fallbacks = Arc::new(m.fallbacks.clone()));
    std::mem::take(&mut m.error_hooks_dirty).then(|| next.error_hooks = Arc::new(m.error_hooks.clone()));
    let snap = Arc::new(next);
    let old = std::mem::replace(&mut *write(&self.dispatch_pub), Arc::clone(&snap));
    let ver = self.ids.dispatch_ver.fetch_add(1, Ordering::Release) + 1;
    self.flags.dispatch_dirty.store(false, Ordering::Release);
    (snap, old, ver)
  }
  fn load_dispatch(&self) -> Arc<DispatchSnapshot> {
    let cache_set = |ver, snap: &Arc<DispatchSnapshot>| DISPATCH_CACHE.with(|c| *c.borrow_mut() = (self.state_id, ver, Arc::downgrade(snap)));
    if self.flags.dispatch_dirty.load(Ordering::Acquire) {
      let mut m = lock(&self.dispatch_write);
      if m.routes_dirty || m.fallbacks_dirty || m.error_hooks_dirty {
        let next = (**read(&self.dispatch_pub)).clone();
        let (snap, old, ver) = self.commit_dispatch_locked(&mut m, next);
        drop((m, old));
        cache_set(ver, &snap);
        return snap;
      }
      self.flags.dispatch_dirty.store(false, Ordering::Release);
    }
    let ver = self.ids.dispatch_ver.load(Ordering::Acquire);
    DISPATCH_CACHE
      .with(|c| {
        let b = c.borrow();
        (b.0 == self.state_id && b.1 == ver).then(|| b.2.upgrade()).flatten()
      })
      .unwrap_or_else(|| {
        let snap = Arc::clone(&read(&self.dispatch_pub));
        cache_set(ver, &snap);
        snap
      })
  }
  fn update_dispatch<R>(&self, f: impl FnOnce(&mut DispatchMutable, &mut DispatchSnapshot) -> R) -> R {
    let (out, old_pub) = {
      let mut m = lock(&self.dispatch_write);
      let mut next = (**read(&self.dispatch_pub)).clone();
      let out = f(&mut m, &mut next);
      let (_, old_pub, _) = self.commit_dispatch_locked(&mut m, next);
      (out, old_pub)
    };
    drop(old_pub);
    out
  }
}
struct ActiveGuard<'a>(&'a ServerState);
impl Drop for ActiveGuard<'_> {
  fn drop(&mut self) {
    (self.0.active.fetch_sub(1, Ordering::AcqRel) == 1).then(|| self.0.drain.notify_waiters());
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
        ctx.effect(
          move || {
            let hd = Arc::clone(&hd);
            Ok(EffectOutput::sync(move || Ok(hd.dispose())))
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
  st.update_dispatch(|m, _| m.routes_dirty |= m.routes.remove(id));
});
dispose_handle!(FallbackHandle, |st, id| {
  st.update_dispatch(|m, _| {
    if m.fallbacks.remove(id) {
      m.fallbacks_dirty = true;
      st.flags.has_fallbacks.store(!m.fallbacks.items.is_empty(), Ordering::Release);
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
    impl_route_methods!(
      @verbs ($($ca: $ct,)?) ($($cp,)?) $reg:
      get/get_async=>"GET", post/post_async=>"POST", put/put_async=>"PUT", patch/patch_async=>"PATCH",
      delete/delete_async=>"DELETE", head/head_async=>"HEAD", options/options_async=>"OPTIONS", all/all_async=>"ALL"
    );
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
  (@verbs $ca:tt $cp:tt $reg:ident: $($f:ident/$fa:ident=>$m:literal),*) => { $(impl_route_methods!(@v $ca $cp $reg $f/$fa=>$m);)* };
  (@v ($($ca:ident: $ct:ty,)?) ($($cp:ident,)?) $reg:ident $f:ident/$fa:ident=>$m:literal) => {
    pub fn $f(&self, $($ca: $ct,)? p: impl Into<RoutePath>, h: HttpMiddleware, o: RouteOptions) -> RouteRes { self.$reg($($cp,)? $m, p, h, o) }
    pub fn $fa<F, Fut>(&self, $($ca: $ct,)? p: impl Into<RoutePath>, h: F) -> RouteRes
    where F: Fn(Request, Response) -> Fut + Send + Sync + 'static, Fut: Future<Output = Res> + Send + 'static {
      self.on($($cp,)? $m, p, h)
    }
  };
}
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
    pub fn on_send<F, Fut>(mut self, h: F) -> Self
    where F: Fn(Request, Response) -> Fut + Send + Sync + 'static, Fut: Future<Output = Res<()>> + Send + 'static {
      self$(.$f)?.on_send.push(Arc::new(move |req, res| Box::pin(h(req, res)))); self
    }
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
  fn create(ctx: &Context, config: ServerConfig, bound_port: u16, bound_unix_socket: Option<String>, #[cfg(unix)] bound_unix_socket_id: Option<(u64, u64)>) -> Res<Self> {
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
    let state = Arc::new(ServerState {
      state_id: NEXT_SERVER_STATE_ID.fetch_add(1, Ordering::Relaxed),
      ctx: ctx.clone(),
      config,
      #[cfg(feature = "compression")]
      request_decompression,
      request_id_header,
      security_headers,
      bound_port,
      bound_unix_socket,
      #[cfg(unix)]
      bound_unix_socket_id,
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
        Ok(EffectOutput::async_disposer(move || {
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
    #[cfg(unix)]
    let mut sock_cleanup = UnixSocketCleanup(None);
    #[cfg(unix)]
    let mut bound_unix_socket_id = None;
    let (port, bound_unix_socket, listener) = if let Some(ref raw_path) = cfg.unix_socket {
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
        let (listener, cleanup) = tokio::task::spawn_blocking(move || bind_unix_listener(&path, mode)).await.map_err(|e| ServerError::internal(format!("bind unix socket task failed: {e}")))??;
        bound_unix_socket_id = cleanup.id();
        sock_cleanup = cleanup;
        (0, Some(raw_path.clone()), ntex::ServerListener::Unix(listener))
      }
      #[cfg(not(unix))]
      return Err(ServerError::internal("unix_socket listener is only supported on Unix targets"));
    } else {
      ensure!(cfg.unix_socket_mode.is_none(), ServerError::internal("unix_socket_mode requires unix_socket"));
      let (port, listener) = (cfg.port..=cfg.max_port.unwrap_or(cfg.port))
        .find_map(|p| std::net::TcpListener::bind((cfg.host.as_str(), p)).ok().map(|l| (l.local_addr().map_or(p, |a| a.port()), l)))
        .ok_or_else(|| ServerError::internal(format!("bind {}:{}-{}: no port", cfg.host, cfg.port, cfg.max_port.unwrap_or(cfg.port))))?;
      (port, None, ntex::ServerListener::Tcp(listener))
    };
    #[cfg(feature = "tls")]
    let tls = cfg.tls.as_ref().map(build_ntex_tls_server_config).transpose()?;
    #[cfg(not(feature = "tls"))]
    ensure!(cfg.tls.is_none(), ServerError::internal("TLS support requires the `tls` feature"));
    let workers = cfg.workers.unwrap_or(1).max(1);
    let thread_name = if bound_unix_socket.is_some() { "cordis-server-unix".to_owned() } else { format!("cordis-server-{port}") };
    let server = Self::create(
      ctx, cfg, port, bound_unix_socket, #[cfg(unix)]
      bound_unix_socket_id,
    )?;
    let (st, (rtx, rrx)) = (Arc::clone(&server.state), oneshot::channel());
    let th = std::thread::Builder::new()
      .name(thread_name)
      .spawn(move || {
        ntex::run_ntex(
          st, listener, #[cfg(feature = "tls")]
          tls, workers, rtx,
        )
      })
      .map_err(|e| ServerError::internal(format!("spawn server thread: {e}")))?;
    let (srv, sys) = rrx.await.map_err(|_| ServerError::internal("server thread stopped"))?.map_err(ServerError::internal)?;
    *lock(&server.state.runtime) = Some((srv, sys, Some(th)));
    #[cfg(unix)]
    sock_cleanup.disarm();
    Ok(server)
  }

  pub fn new_in_memory(ctx: &Context, cfg: ServerConfig) -> Res<Self> {
    let p = cfg.port;
    Self::create(
      ctx, cfg, p, None, #[cfg(unix)]
      None,
    )
  }
  pub fn port(&self) -> u16 {
    self.state.bound_port
  }
  pub fn unix_socket(&self) -> Option<&str> {
    self.state.bound_unix_socket.as_deref()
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
    RouteGroup { server: self.clone(), ctx: ctx.clone(), prefix: prefix_from_path(prefix.into()), options: RouteOptions::new(), hooks: RouteHooks::new(), state: None }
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
    has_timeout.then(|| self.state.flags.has_route_timeout_override.store(true, Ordering::Release));
    self.state.flags.dispatch_dirty.store(true, Ordering::Release);
  }
  pub fn prefix_on_error<F: Fn(ServerError, Request, Response) -> Fut + Send + Sync + 'static, Fut: Future<Output = Res> + Send + 'static>(
    &self, ctx: &Context, prefix: impl Into<RoutePath>, h: F,
  ) -> Res<Arc<ServerHookHandle>> {
    let id = self.state.ids.hook.fetch_add(1, Ordering::Relaxed) + 1;
    let full_prefix = join_prefix(&self.resolve_intercept(ctx).path.map(prefix_from_path).unwrap_or_default(), prefix.into().as_str());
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
    if let Some(ref u) = self.state.config.public_url {
      return u.trim_end_matches('/').to_owned();
    }
    if let Some(ref sock) = self.state.bound_unix_socket {
      return format!("unix://{sock}");
    }
    let sch = if self.state.config.tls.is_some() { "https" } else { "http" };
    let host = if matches!(self.state.config.host.as_str(), "0.0.0.0" | "::") { "127.0.0.1" } else { &self.state.config.host };
    if host.contains(':') && !(host.starts_with('[') && host.ends_with(']')) { format!("{sch}://[{host}]:{}", self.state.bound_port) } else { format!("{sch}://{host}:{}", self.state.bound_port) }
  }
  fn make_descriptor(&self, ctx: &Context, id: u64, method: String, p: impl Into<RoutePath>, options: RouteOptions) -> (String, Arc<RouteDescriptor>) {
    let (prefix, pattern) = (self.resolve_intercept(ctx).path.map(prefix_from_path).unwrap_or_default(), p.into().0);
    let full = join_prefix(&prefix, &pattern);
    (full.clone(), Arc::new(RouteDescriptor { id, kind: RouteKind::Http { method }, options, pattern: RoutePatternDescriptor::Pattern { prefix, pattern, full_pattern: full } }))
  }
  pub fn register_route(&self, ctx: &Context, m: &str, p: impl Into<RoutePath>, h: HttpMiddleware, options: RouteOptions) -> RouteRes {
    self.register_route_with_state(ctx, m, p, h, options, None)
  }
  fn register_route_with_state(&self, ctx: &Context, m: &str, p: impl Into<RoutePath>, h: HttpMiddleware, options: RouteOptions, scoped_state: Option<Arc<AppStateMap>>) -> RouteRes {
    let (has_timeout, id, method) = (options.timeout_ms.is_some(), self.state.ids.route.fetch_add(1, Ordering::Relaxed) + 1, m.to_ascii_lowercase());
    let (full, desc) = self.make_descriptor(ctx, id, method.clone(), p, options);
    let handle = HttpRoute::register(ctx, "server.http_route", id, &self.state)?;
    self.write_dirty(has_timeout, |dm| {
      dm.routes.insert(id, method, &full, Arc::clone(&desc), Arc::new((desc, h, scoped_state)));
      dm.routes_dirty = true;
    });
    Ok(handle)
  }
  pub fn prefix_fallback(&self, ctx: &Context, prefix: impl Into<RoutePath>, h: HttpMiddleware, options: RouteOptions) -> Res<Arc<FallbackHandle>> {
    self.prefix_fallback_with_state(ctx, prefix, h, options, None)
  }
  fn prefix_fallback_with_state(&self, ctx: &Context, prefix: impl Into<RoutePath>, h: HttpMiddleware, options: RouteOptions, scoped_state: Option<Arc<AppStateMap>>) -> Res<Arc<FallbackHandle>> {
    let (has_timeout, id) = (options.timeout_ms.is_some(), self.state.ids.fallback.fetch_add(1, Ordering::Relaxed) + 1);
    let (full_prefix, desc) = self.make_descriptor(ctx, id, "all".into(), prefix, options);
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
    if let (Some(path), Some((dev, ino))) = (self.state.bound_unix_socket.clone(), self.state.bound_unix_socket_id) {
      let sock = BoundUnixSocket { path, dev, ino };
      let _ = tokio::task::spawn_blocking(move || remove_unix_socket_if_owned(&sock)).await;
    }
    drop({
      let mut m = lock(&self.state.dispatch_write);
      let pair = (std::mem::take(&mut *m), std::mem::replace(&mut *write(&self.state.dispatch_pub), Arc::new(DispatchSnapshot::default())));
      let f = &self.state.flags;
      [&f.has_app_state, &f.has_global_hooks, &f.has_error_hooks, &f.has_on_response, &f.has_fallbacks, &f.dispatch_dirty].into_iter().for_each(|fl| fl.store(false, Ordering::Release));
      self.state.ids.dispatch_ver.fetch_add(1, Ordering::Release);
      pair
    });
  }
  impl_route_methods!(server);
}
#[cfg(unix)]
struct BoundUnixSocket {
  path: String,
  dev: u64,
  ino: u64,
}
#[cfg(unix)]
fn remove_unix_socket_if_owned(sock: &BoundUnixSocket) {
  use std::os::unix::fs::MetadataExt;
  if let Ok(meta) = std::fs::symlink_metadata(&sock.path)
    && meta.dev() == sock.dev
    && meta.ino() == sock.ino
  {
    let _ = std::fs::remove_file(&sock.path);
  }
}
#[cfg(unix)]
struct UnixSocketCleanup(Option<BoundUnixSocket>);
#[cfg(unix)]
impl UnixSocketCleanup {
  fn id(&self) -> Option<(u64, u64)> {
    self.0.as_ref().map(|s| (s.dev, s.ino))
  }
  fn disarm(&mut self) {
    self.0 = None;
  }
}
#[cfg(unix)]
impl Drop for UnixSocketCleanup {
  fn drop(&mut self) {
    if let Some(sock) = self.0.take() {
      if let Ok(handle) = tokio::runtime::Handle::try_current() {
        drop(handle.spawn_blocking(move || remove_unix_socket_if_owned(&sock)));
      } else {
        remove_unix_socket_if_owned(&sock);
      }
    }
  }
}
#[cfg(unix)]
struct UnixSocketStageGuard {
  dir: std::path::PathBuf,
  sock: Option<std::path::PathBuf>,
}
#[cfg(unix)]
impl Drop for UnixSocketStageGuard {
  fn drop(&mut self) {
    if let Some(sock) = self.sock.take() {
      let _ = std::fs::remove_file(sock);
    }
    let _ = std::fs::remove_dir(&self.dir);
  }
}
#[cfg(unix)]
fn verify_unix_socket_target(path: &str) -> Res {
  use std::io::ErrorKind;
  use std::os::unix::fs::FileTypeExt;
  use std::os::unix::net::UnixStream;
  match std::fs::symlink_metadata(path) {
    Ok(meta) => {
      ensure!(meta.file_type().is_socket(), ServerError::internal(format!("bind unix socket {path}: path already exists and is not a socket")));
      match UnixStream::connect(path) {
        Ok(_) => Err(ServerError::internal(format!("bind unix socket {path}: socket is already in use"))),
        Err(e) if matches!(e.kind(), ErrorKind::ConnectionRefused | ErrorKind::NotFound) => Ok(()),
        Err(e) => Err(ServerError::internal(format!("probe unix socket {path}: {e}"))),
      }
    }
    Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
    Err(e) => Err(ServerError::internal(format!("stat unix socket {path}: {e}"))),
  }
}
#[cfg(unix)]
fn create_unix_stage_dir(parent: Option<&std::path::Path>, path: &str) -> Res<std::path::PathBuf> {
  use std::io::ErrorKind;
  use std::os::unix::fs::DirBuilderExt;
  static NEXT_UNIX_STAGE_ID: AtomicU64 = AtomicU64::new(0);
  let pid = std::process::id();
  for _ in 0..64 {
    let seq = NEXT_UNIX_STAGE_ID.fetch_add(1, Ordering::Relaxed);
    let name = format!(".c{pid:x}-{seq:x}");
    let dir = match parent {
      Some(p) => p.join(&name),
      None => std::path::PathBuf::from(&name),
    };
    match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
      Ok(()) => return Ok(dir),
      Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
      Err(e) => return Err(ServerError::internal(format!("create unix socket staging directory for {path}: {e}"))),
    }
  }
  Err(ServerError::internal(format!("create unix socket staging directory for {path}: too many name collisions")))
}
#[cfg(unix)]
fn bind_unix_listener(path: &str, mode: Option<u32>) -> Res<(std::os::unix::net::UnixListener, UnixSocketCleanup)> {
  use std::io::ErrorKind;
  use std::os::unix::fs::{MetadataExt, PermissionsExt};
  use std::os::unix::net::UnixListener;
  let target = std::path::Path::new(path);
  ensure!(target.file_name().is_some(), ServerError::internal(format!("bind unix socket {path}: invalid socket path")));
  verify_unix_socket_target(path)?;
  let parent = target.parent().filter(|p| !p.as_os_str().is_empty());
  let stage_dir = create_unix_stage_dir(parent, path)?;
  let staged_sock = stage_dir.join("s");
  let mut stage_guard = UnixSocketStageGuard { dir: stage_dir, sock: Some(staged_sock.clone()) };
  let listener = UnixListener::bind(&staged_sock).map_err(|e| {
    if e.kind() == ErrorKind::InvalidInput {
      ServerError::internal(format!("bind unix socket {path}: staged socket path {} exceeds OS sun_path limit ({e})", staged_sock.display()))
    } else {
      ServerError::internal(format!("bind unix socket {path}: {e}"))
    }
  })?;
  let meta = std::fs::symlink_metadata(&staged_sock).map_err(|e| ServerError::internal(format!("stat staged unix socket {path}: {e}")))?;
  let (dev, ino) = (meta.dev(), meta.ino());
  if let Some(mode) = mode {
    std::fs::set_permissions(&staged_sock, std::fs::Permissions::from_mode(mode)).map_err(|e| ServerError::internal(format!("set unix socket permissions {path}: {e}")))?;
  }
  verify_unix_socket_target(path)?;
  std::fs::rename(&staged_sock, target).map_err(|e| ServerError::internal(format!("publish unix socket {path}: {e}")))?;
  stage_guard.sock = None;
  drop(stage_guard);
  Ok((listener, UnixSocketCleanup(Some(BoundUnixSocket { path: path.to_owned(), dev, ino }))))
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
    }
    bail_if!(res.is_finalized(), Ok(()));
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
fn wrap_with_hooks(cb: HttpMiddleware, hooks: RouteHooks) -> HttpMiddleware {
  bail_if!(hooks.pre_handlers.is_empty() && hooks.middlewares.is_empty() && hooks.on_send.is_empty(), cb);
  let chain = Arc::new((hooks.pre_handlers.into_boxed_slice(), hooks.middlewares.into_boxed_slice(), hooks.on_send.into_boxed_slice(), cb));
  Arc::new(move |req, res, outer_next| {
    let chain = Arc::clone(&chain);
    Box::pin(async move {
      run_pre_handlers(&chain.0, &req, &res).await?;
      if !res.is_finalized()
        && let Some(d) = if chain.1.is_empty() {
          (chain.3)(req.clone(), res.clone(), outer_next).await?
        } else {
          run_mw_chain(req.clone(), res.clone(), (Arc::clone(&chain), outer_next), |e| &e.0.1, |c| (c.extra.0.3)(c.req.clone(), c.res.clone(), Arc::clone(&c.extra.1))).await?
        }
      {
        res.apply_data(d);
      }
      run_on_send_hooks(&chain.2, &req, &res).await?;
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
  state: Option<Arc<AppStateMap>>,
}
fn derive_from_outer<Outer: Send + Sync + 'static, Inner: crate::extract::FromRef<Outer>>(outer: Option<Arc<Outer>>) -> Res<Inner> {
  outer.map(|o| Inner::from_ref(&o)).ok_or_else(|| ServerError::internal(format!("cannot derive state: missing outer state `{}`", std::any::type_name::<Outer>())))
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
  pub fn with_state<T: Send + Sync + 'static>(mut self, value: T) -> Self {
    let mut map = self.state.as_deref().cloned().unwrap_or_default();
    map.insert(TypeId::of::<T>(), Arc::new(value));
    self.state = Some(Arc::new(map));
    self
  }
  pub fn derive_state<Outer: Send + Sync + 'static, Inner: crate::extract::FromRef<Outer> + Send + Sync + 'static>(self) -> Res<Self> {
    let outer = self.state.as_deref().and_then(super::downcast_arc::<Outer>).or_else(|| self.server.state::<Outer>());
    Ok(self.with_state(derive_from_outer::<Outer, Inner>(outer)?))
  }
  pub fn fallback(&self, h: HttpMiddleware) -> Res<Arc<FallbackHandle>> {
    self.server.prefix_fallback_with_state(&self.ctx, self.prefix.as_str(), wrap_with_hooks(h, self.hooks.clone()), self.options.clone(), self.state.clone())
  }
  pub fn on_error<F: Fn(ServerError, Request, Response) -> Fut + Send + Sync + 'static, Fut: Future<Output = Res> + Send + 'static>(&self, h: F) -> Res<Arc<ServerHookHandle>> {
    let state = self.state.clone();
    self.server.prefix_on_error(&self.ctx, self.prefix.as_str(), move |err, req, res| h(err, req.with_scoped_state(state.clone()), res))
  }
  fn register_http(&self, m: &str, p: impl Into<RoutePath>, cb: HttpMiddleware, o: RouteOptions) -> RouteRes {
    self.register_http_with_hooks(m, p, cb, o, RouteHooks::new())
  }
  impl_hook_builders!(hooks);
  pub fn register_http_with_hooks(&self, m: &str, p: impl Into<RoutePath>, cb: HttpMiddleware, o: RouteOptions, rh: RouteHooks) -> RouteRes {
    let (mut opts, mut hooks) = (self.options.clone(), self.hooks.clone());
    opts.merge_overrides(&o);
    opts.name = o.name;
    hooks.extend_from(&rh);
    self.server.register_route_with_state(&self.ctx, m, join_prefix(&self.prefix, p.into().as_str()), wrap_with_hooks(cb, hooks), opts, self.state.clone())
  }
  impl_route_methods!(group);
}

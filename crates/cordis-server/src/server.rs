//! `Server` runtime, route registration, HTTP pipeline, and `ntex` HTTP/1.1+HTTP/2 adapter.

use crate::body::{FinalizedBody, Headers, HttpResponseData, IncomingBody, Request, Response};
use crate::events::*;
#[cfg(feature = "compression")]
use crate::http::compression::{apply_compression_headers, compress_bytes_native_async, compress_stream_to_native, select_compression};
use crate::http::to_json_vec;
use crate::protocol::*;
use crate::route::{PrefixIndex, RouteIndex, RouteParams, RoutePath};
#[cfg(feature = "tls")]
use crate::tls::build_ntex_tls_server_config;
use crate::wasm::*;
use bytes::Bytes;
use cordis_core::lock::{into_inner, lock, read, write};
use cordis_core::{Context, EffectOutput, Service};
use futures_util::{FutureExt, Stream, StreamExt, future::BoxFuture};
use ntex::http::header::{CONNECTION, CONTENT_LENGTH};
use ntex::http::{ConnectionType, HttpServiceConfig, KeepAlive, StatusCode};
use ntex::web::{self, App, HttpRequest, HttpResponse, types::Payload};
use ntex::{SharedCfg, time::Seconds};
use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap};
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::sync::{Notify, mpsc, oneshot};

type Res<T = ()> = Result<T, ServerError>;
type RouteRes = Res<Arc<HttpRoute>>;
type RouteOut = BoxFuture<'static, Res<Option<HttpResponseData>>>;
type OnSendOut = BoxFuture<'static, Res>;
type RouteEntry = (Arc<RouteDescriptor>, HttpMiddleware);
type FallbackEntry = (Arc<RouteDescriptor>, HttpMiddleware);
type NtexRuntime = (ntex::server::Server, ntex::rt::System, Option<std::thread::JoinHandle<()>>);
type PreHook = Arc<dyn Fn(Request, Response) -> RouteOut + Send + Sync + 'static>;
type OnSendHook = Arc<dyn Fn(Request, Response) -> OnSendOut + Send + Sync + 'static>;
type ChainCtx = Arc<(Arc<ServerState>, Request, Response, Vec<(Arc<RouteEntry>, RouteParams)>)>;
pub type RouteNext = Arc<dyn Fn() -> RouteOut + Send + Sync + 'static>;
pub type HttpMiddleware = Arc<dyn Fn(Request, Response, RouteNext) -> RouteOut + Send + Sync + 'static>;

/// Wraps a plain async `(Request, Response) -> Result<(), ServerError>` function or closure into an `HttpMiddleware`.
pub fn async_handler<F, Fut>(f: F) -> HttpMiddleware
where
  F: Fn(Request, Response) -> Fut + Send + Sync + 'static,
  Fut: std::future::Future<Output = Res> + Send + 'static,
{
  let f = Arc::new(f);
  Arc::new(move |req, res, _next| {
    let f = Arc::clone(&f);
    Box::pin(async move {
      f(req, res).await?;
      Ok(None)
    })
  })
}

/// Wraps an async `(Request, Response, RouteNext) -> Result<Option<HttpResponseData>, ServerError>` function or closure into an `HttpMiddleware`.
pub fn async_middleware<F, Fut>(f: F) -> HttpMiddleware
where
  F: Fn(Request, Response, RouteNext) -> Fut + Send + Sync + 'static,
  Fut: std::future::Future<Output = Res<Option<HttpResponseData>>> + Send + 'static,
{
  let f = Arc::new(f);
  Arc::new(move |req, res, next| {
    let f = Arc::clone(&f);
    Box::pin(async move { f(req, res, next).await })
  })
}

#[derive(Default)]
struct RouteTable {
  index: RouteIndex,
  routes: HashMap<u64, Arc<RouteEntry>>,
}

#[derive(Default)]
struct FallbackTable {
  index: PrefixIndex,
  fallbacks: HashMap<u64, Arc<FallbackEntry>>,
}

struct ServerState {
  ctx: Context,
  config: ServerConfig,
  bound_port: u16,
  closing: AtomicBool,
  active: AtomicUsize,
  drain: Notify,
  next_route_id: AtomicU64,
  next_fallback_id: AtomicU64,
  next_req_id: AtomicU64,
  routes: RwLock<RouteTable>,
  fallbacks: RwLock<FallbackTable>,
  runtime: Mutex<Option<NtexRuntime>>,
}

struct ActiveGuard(Arc<ServerState>);
impl Drop for ActiveGuard {
  fn drop(&mut self) {
    if self.0.active.fetch_sub(1, Ordering::AcqRel) == 1 {
      self.0.drain.notify_waiters();
    }
  }
}

pub struct RouteHandle {
  id: u64,
  state: Arc<ServerState>,
  disposed: AtomicBool,
}
impl RouteHandle {
  pub fn dispose(&self) {
    if !self.disposed.swap(true, Ordering::AcqRel) {
      let mut table = write(&self.state.routes);
      table.routes.remove(&self.id);
      table.index.remove(self.id);
    }
  }
}
pub type HttpRoute = RouteHandle;

pub struct FallbackHandle {
  id: u64,
  state: Arc<ServerState>,
  disposed: AtomicBool,
}
impl FallbackHandle {
  pub fn dispose(&self) {
    if !self.disposed.swap(true, Ordering::AcqRel) {
      let mut table = write(&self.state.fallbacks);
      table.fallbacks.remove(&self.id);
      table.index.remove(self.id);
    }
  }
}

macro_rules! impl_http_verbs {
    ($mode:ident) => {
        impl_http_verbs!(@emit $mode: get / get_async => "GET", post / post_async => "POST", put / put_async => "PUT", patch / patch_async => "PATCH", delete / delete_async => "DELETE", head / head_async => "HEAD", options / options_async => "OPTIONS", all / all_async => "ALL");
    };
    (@emit server: $($f:ident / $fa:ident => $m:literal),*) => {
        $(
            pub fn $f(&self, ctx: &Context, p: impl Into<RoutePath>, h: HttpMiddleware, o: RouteOptions) -> RouteRes {
                self.register_route(ctx, $m, p, h, o)
            }
            pub fn $fa<F, Fut>(&self, ctx: &Context, p: impl Into<RoutePath>, h: F) -> RouteRes
            where
                F: Fn(Request, Response) -> Fut + Send + Sync + 'static,
                Fut: std::future::Future<Output = Res> + Send + 'static,
            {
                self.on(ctx, $m, p, h)
            }
        )*
    };
    (@emit group: $($f:ident / $fa:ident => $m:literal),*) => {
        $(
            pub fn $f(&self, p: impl Into<RoutePath>, h: HttpMiddleware, o: RouteOptions) -> RouteRes {
                self.register_http($m, p, h, o)
            }
            pub fn $fa<F, Fut>(&self, p: impl Into<RoutePath>, h: F) -> RouteRes
            where
                F: Fn(Request, Response) -> Fut + Send + Sync + 'static,
                Fut: std::future::Future<Output = Res> + Send + 'static,
            {
                self.on($m, p, h)
            }
        )*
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
    let mut acc = String::new();
    for item in v {
      if let Some(ref p) = item.path {
        let norm = RoutePath::new(p);
        if norm.as_str() != "/" {
          acc = join_prefix(&acc, norm.as_str());
        }
      }
    }
    ServerIntercept { path: (!acc.is_empty()).then_some(acc) }
  }
}

fn on_dispose(ctx: &Context, name: &'static str, f: impl Fn() + Send + Sync + 'static) -> Res {
  let f = Arc::new(f);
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
  Ok(())
}

fn run_ntex(
  st: Arc<ServerState>, listener: std::net::TcpListener, #[cfg(feature = "tls")] tls: Option<ntex::tls::server::TlsServerConfig>, workers: usize,
  rtx: oneshot::Sender<Result<(ntex::server::Server, ntex::rt::System), String>>,
) {
  ntex::rt::System::new("cordis-server", ntex::rt::DefaultRuntime).block_on(async move {
    let secs = |ms: u64| Seconds(ms.div_ceil(1000).min(u16::MAX as u64) as u16);
    let ka = match st.config.keep_alive_ms {
      0 => KeepAlive::Disabled,
      ms => KeepAlive::Timeout(secs(ms)),
    };
    let mut hcfg = HttpServiceConfig::new().set_request_target_validation(true).set_request_target_normalization(false).set_keepalive(ka).set_client_timeout(secs(st.config.client_request_timeout_ms));
    if st.config.max_header_bytes > 65_535 {
      hcfg = hcfg.set_max_buf_size(st.config.max_header_bytes.saturating_add(4096));
    }
    let (scfg, sf) = (SharedCfg::new("cordis-server").add(hcfg), Arc::clone(&st));
    let mut b = web::HttpServer::new(async move |_| {
      let s = Arc::clone(&sf);
      App::new().default_service(web::to(move |r, p| handle_ntex_request(Arc::clone(&s), r, p)))
    })
    .workers(workers)
    .disable_signals();
    if st.config.max_connections > 0 {
      b = b.max_connections(st.config.max_connections);
    }
    #[cfg(feature = "tls")]
    let res = match tls.as_ref() {
      Some(t) => b.listen_tls(listener, t, ntex::tls::Rustls, scfg),
      None => b.listen(listener, scfg),
    };
    #[cfg(not(feature = "tls"))]
    let res = b.listen(listener, scfg);
    match res {
      Ok(b) => {
        let srv = b.run();
        let _ = rtx.send(Ok((srv.clone(), ntex::rt::System::current())));
        let _ = srv.await;
      }
      Err(e) => {
        let _ = rtx.send(Err(e.to_string()));
      }
    }
  });
}

impl Server {
  fn create(ctx: &Context, config: ServerConfig, bound_port: u16) -> Res<Self> {
    let state = Arc::new(ServerState {
      ctx: ctx.clone(),
      config,
      bound_port,
      closing: AtomicBool::new(false),
      active: AtomicUsize::new(0),
      drain: Notify::new(),
      next_route_id: AtomicU64::new(1),
      next_fallback_id: AtomicU64::new(1),
      next_req_id: AtomicU64::new(1),
      routes: RwLock::default(),
      fallbacks: RwLock::default(),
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
  pub fn new_in_memory(ctx: &Context, cfg: ServerConfig) -> Res<Self> {
    let p = cfg.port;
    Self::create(ctx, cfg, p)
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
      .find_map(|p| {
        let l = std::net::TcpListener::bind((cfg.host.as_str(), p)).ok()?;
        Some((l.local_addr().map_or(p, |a| a.port()), l))
      })
      .ok_or_else(|| ServerError::internal(format!("bind {}:{}-{end}: no port", cfg.host, cfg.port)))?;
    let workers = cfg.workers.unwrap_or(1).max(1);
    let server = Self::create(ctx, cfg, port)?;
    let (st, (rtx, rrx)) = (Arc::clone(&server.state), oneshot::channel());
    let th = std::thread::Builder::new()
      .name(format!("cordis-server-{port}"))
      .spawn(move || {
        #[cfg(feature = "tls")]
        run_ntex(st, listener, tls, workers, rtx);
        #[cfg(not(feature = "tls"))]
        run_ntex(st, listener, workers, rtx);
      })
      .map_err(|e| ServerError::internal(format!("spawn server thread: {e}")))?;
    let (srv, sys) = rrx.await.map_err(|_| ServerError::internal("server thread stopped"))?.map_err(ServerError::internal)?;
    *lock(&server.state.runtime) = Some((srv, sys, Some(th)));
    Ok(server)
  }
  pub fn port(&self) -> u16 {
    self.state.bound_port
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
    format!("{sch}://{host}:{}", self.state.bound_port)
  }
  pub fn http_routes(&self) -> Vec<RouteDescriptor> {
    self.routes()
  }
  pub fn routes(&self) -> Vec<RouteDescriptor> {
    let mut v: Vec<_> = read(&self.state.routes).routes.values().map(|e| (*e.0).clone()).collect();
    v.sort_by_key(|d| d.id);
    v
  }
  fn resolve_prefix(&self, ctx: &Context) -> String {
    self
      .resolve_intercept(ctx)
      .path
      .map(|raw| {
        let rp = RoutePath::new(raw);
        if rp.as_str() == "/" { String::new() } else { rp.as_str().to_owned() }
      })
      .unwrap_or_default()
  }
  pub fn register_route(&self, ctx: &Context, m: &str, p: impl Into<RoutePath>, h: HttpMiddleware, options: RouteOptions) -> RouteRes {
    let pattern = p.into().as_str().to_owned();
    let prefix = self.resolve_prefix(ctx);
    let full = join_prefix(&prefix, &pattern);
    let id = self.state.next_route_id.fetch_add(1, Ordering::Relaxed);
    let method = m.to_ascii_lowercase();
    let desc = Arc::new(RouteDescriptor { id, kind: RouteKind::Http { method: method.clone() }, options, pattern: RoutePatternDescriptor::Pattern { prefix, pattern, full_pattern: full.clone() } });
    let handle = Arc::new(RouteHandle { id, state: Arc::clone(&self.state), disposed: AtomicBool::new(false) });
    let rd = Arc::clone(&handle);
    on_dispose(ctx, "server.http_route", move || rd.dispose())?;
    let mut table = write(&self.state.routes);
    table.routes.insert(id, Arc::new((desc, h)));
    table.index.insert(id, &method, &full);
    Ok(handle)
  }
  pub fn on<F, Fut>(&self, ctx: &Context, m: &str, p: impl Into<RoutePath>, h: F) -> RouteRes
  where
    F: Fn(Request, Response) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Res> + Send + 'static,
  {
    self.on_with_options(ctx, m, p, RouteOptions::new(), h)
  }
  pub fn on_with_options<F, Fut>(&self, ctx: &Context, m: &str, p: impl Into<RoutePath>, o: RouteOptions, h: F) -> RouteRes
  where
    F: Fn(Request, Response) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Res> + Send + 'static,
  {
    self.register_route(ctx, m, p, async_handler(h), o)
  }
  impl_http_verbs!(server);
  pub fn fallback(&self, ctx: &Context, h: HttpMiddleware) -> Res<Arc<FallbackHandle>> {
    self.prefix_fallback(ctx, "/", h, RouteOptions::new())
  }
  pub fn fallback_async<F, Fut>(&self, ctx: &Context, h: F) -> Res<Arc<FallbackHandle>>
  where
    F: Fn(Request, Response) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Res> + Send + 'static,
  {
    self.fallback(ctx, async_handler(h))
  }
  pub fn prefix_fallback(&self, ctx: &Context, prefix: impl Into<RoutePath>, h: HttpMiddleware, options: RouteOptions) -> Res<Arc<FallbackHandle>> {
    let base = self.resolve_prefix(ctx);
    let pattern = prefix.into().as_str().to_owned();
    let full_prefix = join_prefix(&base, &pattern);
    let id = self.state.next_fallback_id.fetch_add(1, Ordering::Relaxed);
    let desc =
      Arc::new(RouteDescriptor { id, kind: RouteKind::Http { method: "all".into() }, options, pattern: RoutePatternDescriptor::Pattern { prefix: base, pattern, full_pattern: full_prefix.clone() } });
    let handle = Arc::new(FallbackHandle { id, state: Arc::clone(&self.state), disposed: AtomicBool::new(false) });
    let fd = Arc::clone(&handle);
    on_dispose(ctx, "server.fallback", move || fd.dispose())?;
    let mut table = write(&self.state.fallbacks);
    table.fallbacks.insert(id, Arc::new((desc, h)));
    table.index.insert(id, &full_prefix);
    Ok(handle)
  }
  pub fn fallback_typed_wasm(&self, ctx: &Context, h: WasmHttpHandler) -> Res<Arc<FallbackHandle>> {
    self.fallback(ctx, typed_wasm_middleware(h))
  }
  pub fn fallback_wasm(&self, ctx: &Context, h: WasmPluginHandler) -> Res<Arc<FallbackHandle>> {
    self.fallback_typed_wasm(ctx, wasm_plugin_to_http(h))
  }
  pub fn register_wasm_route(&self, ctx: &Context, m: &str, p: impl Into<RoutePath>, h: WasmPluginHandler, o: RouteOptions) -> RouteRes {
    self.register_typed_wasm_route(ctx, m, p, wasm_plugin_to_http(h), o)
  }
  pub fn register_typed_wasm_route(&self, ctx: &Context, m: &str, p: impl Into<RoutePath>, h: WasmHttpHandler, o: RouteOptions) -> RouteRes {
    self.register_route(ctx, m, p, typed_wasm_middleware(h), o)
  }
  pub fn group(&self, ctx: &Context, prefix: impl Into<String>) -> RouteGroup {
    let p = RoutePath::new(prefix.into());
    let prefix = if p.as_str() == "/" { String::new() } else { p.as_str().to_owned() };
    RouteGroup { server: self.clone(), ctx: ctx.clone(), prefix, options: RouteOptions::new(), hooks: RouteHooks::new() }
  }
  pub async fn inject(&self, req: Request) -> HttpResponseData {
    let hbytes = req.headers().iter().fold(0usize, |acc, (k, v)| acc.saturating_add(k.len() + v.len() + 4));
    let mut data = execute_http_pipeline(Arc::clone(&self.state), req, hbytes).await;
    data.body = match data.body {
      FinalizedBody::NativeBytes(nb) => FinalizedBody::Bytes(Bytes::from_owner(nb)),
      FinalizedBody::NativeStream { stream, content_length } => FinalizedBody::Stream { stream: Mutex::new(Box::pin(into_inner(stream).map(|r| r.map(Bytes::from_owner)))), content_length },
      other => other,
    };
    data
  }
  pub async fn close(&self) {
    if self.state.closing.swap(true, Ordering::AcqRel) {
      return;
    }
    let ms = self.state.config.close_timeout_ms.unwrap_or(10_000);
    if self.state.active.load(Ordering::Acquire) > 0 && ms > 0 {
      let _ = tokio::time::timeout(Duration::from_millis(ms), async {
        while self.state.active.load(Ordering::Acquire) > 0 {
          self.state.drain.notified().await;
        }
      })
      .await;
    }
    let rt = lock(&self.state.runtime).take();
    if let Some((srv, sys, th)) = rt {
      let graceful = self.state.config.force_close_connections != ForceCloseConnections::Force;
      let _ = tokio::time::timeout(Duration::from_millis(ms.max(100)), srv.stop(graceful)).await;
      sys.stop();
      if let Some(h) = th {
        let _ = tokio::task::spawn_blocking(move || h.join()).await;
      }
    }
  }
}

fn wasm_plugin_to_http(h: WasmPluginHandler) -> WasmHttpHandler {
  Arc::new(move |env| {
    let h = Arc::clone(&h);
    Box::pin(async move { Ok(HttpResponseEnvelope::from_postcard(&h(env.to_postcard()?).await?)?) })
  })
}

fn typed_wasm_middleware(h: WasmHttpHandler) -> HttpMiddleware {
  Arc::new(move |req, _, _| {
    let h = Arc::clone(&h);
    Box::pin(async move {
      let headers = req.headers().iter().map(|(k, v)| (k.to_owned(), v.to_owned())).collect();
      let env = HttpRequestEnvelope {
        method: req.method().to_owned(),
        url: req.url().to_owned(),
        path: req.path().to_owned(),
        query: req.query().to_vec(),
        headers,
        params: req.params().named.clone(),
        body: req.bytes().await?,
      };
      let out = h(env).await?;
      let mut res = HttpResponseData::from_native_bytes(out.status, ntex::util::Bytes::from(out.body));
      res.status_text = (!out.status_text.is_empty()).then_some(out.status_text);
      out.headers.into_iter().for_each(|(k, v)| res.headers.append(k, v));
      Ok(Some(res))
    })
  })
}

fn join_prefix(prefix: &str, path: &str) -> String {
  match (prefix.is_empty(), RoutePath::new(path).as_str()) {
    (true, s) => s.to_owned(),
    (false, "/") => prefix.to_owned(),
    (false, s) => format!("{prefix}{s}"),
  }
}

#[derive(Clone, Default)]
pub struct RouteHooks {
  pre_handlers: Vec<PreHook>,
  on_send: Vec<OnSendHook>,
}
impl RouteHooks {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn pre_handler<F: Fn(Request, Response) -> RouteOut + Send + Sync + 'static>(mut self, h: F) -> Self {
    self.pre_handlers.push(Arc::new(h));
    self
  }
  pub fn on_send<F: Fn(Request, Response) -> OnSendOut + Send + Sync + 'static>(mut self, h: F) -> Self {
    self.on_send.push(Arc::new(h));
    self
  }
  pub fn extend_from(&mut self, other: &Self) {
    self.pre_handlers.extend(other.pre_handlers.iter().cloned());
    self.on_send.extend(other.on_send.iter().cloned());
  }
}

fn wrap_with_hooks(cb: HttpMiddleware, hooks: RouteHooks) -> HttpMiddleware {
  if hooks.pre_handlers.is_empty() && hooks.on_send.is_empty() {
    return cb;
  }
  Arc::new(move |req, res, next| {
    let (cb, hooks) = (Arc::clone(&cb), hooks.clone());
    Box::pin(async move {
      for h in &hooks.pre_handlers {
        if let Some(r) = h(req.clone(), res.clone()).await? {
          res.apply_data(r);
          break;
        }
        if res.is_finalized() {
          break;
        }
      }
      if !res.is_finalized()
        && let Some(d) = cb(req.clone(), res.clone(), next).await?
      {
        res.apply_data(d);
      }
      for h in &hooks.on_send {
        h(req.clone(), res.clone()).await?;
      }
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
    self
  }
  pub fn pre_handler<F: Fn(Request, Response) -> RouteOut + Send + Sync + 'static>(mut self, h: F) -> Self {
    self.hooks = self.hooks.pre_handler(h);
    self
  }
  pub fn on_send<F: Fn(Request, Response) -> OnSendOut + Send + Sync + 'static>(mut self, h: F) -> Self {
    self.hooks = self.hooks.on_send(h);
    self
  }
  pub fn register_http(&self, m: &str, p: impl Into<RoutePath>, cb: HttpMiddleware, o: RouteOptions) -> RouteRes {
    self.register_http_with_hooks(m, p, cb, o, RouteHooks::new())
  }
  pub fn register_http_with_hooks(&self, m: &str, p: impl Into<RoutePath>, cb: HttpMiddleware, o: RouteOptions, rh: RouteHooks) -> RouteRes {
    let (mut opts, mut hooks) = (self.options.clone(), self.hooks.clone());
    opts.merge_overrides(&o);
    hooks.extend_from(&rh);
    let full = join_prefix(&self.prefix, p.into().as_str());
    self.server.register_route(&self.ctx, m, full, wrap_with_hooks(cb, hooks), opts)
  }
  pub fn on<F, Fut>(&self, m: &str, p: impl Into<RoutePath>, h: F) -> RouteRes
  where
    F: Fn(Request, Response) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Res> + Send + 'static,
  {
    self.on_with_options(m, p, RouteOptions::new(), h)
  }
  pub fn on_with_options<F, Fut>(&self, m: &str, p: impl Into<RoutePath>, o: RouteOptions, h: F) -> RouteRes
  where
    F: Fn(Request, Response) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Res> + Send + 'static,
  {
    self.register_http(m, p, async_handler(h), o)
  }
  impl_http_verbs!(group);
  pub fn register_wasm_route(&self, m: &str, p: impl Into<RoutePath>, h: WasmPluginHandler, o: RouteOptions) -> RouteRes {
    self.register_typed_wasm_route(m, p, wasm_plugin_to_http(h), o)
  }
  pub fn register_typed_wasm_route(&self, m: &str, p: impl Into<RoutePath>, h: WasmHttpHandler, o: RouteOptions) -> RouteRes {
    self.register_http(m, p, typed_wasm_middleware(h), o)
  }
  pub fn fallback(&self, h: HttpMiddleware) -> Res<Arc<FallbackHandle>> {
    let wrapped = wrap_with_hooks(h, self.hooks.clone());
    self.server.prefix_fallback(&self.ctx, self.prefix.as_str(), wrapped, self.options.clone())
  }
  pub fn fallback_async<F, Fut>(&self, h: F) -> Res<Arc<FallbackHandle>>
  where
    F: Fn(Request, Response) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Res> + Send + 'static,
  {
    self.fallback(async_handler(h))
  }
  pub fn fallback_typed_wasm(&self, h: WasmHttpHandler) -> Res<Arc<FallbackHandle>> {
    self.fallback(typed_wasm_middleware(h))
  }
  pub fn fallback_wasm(&self, h: WasmPluginHandler) -> Res<Arc<FallbackHandle>> {
    self.fallback_typed_wasm(wasm_plugin_to_http(h))
  }
}

async fn execute_http_pipeline(state: Arc<ServerState>, req: Request, hbytes: usize) -> HttpResponseData {
  state.active.fetch_add(1, Ordering::AcqRel);
  let _guard = ActiveGuard(Arc::clone(&state));
  let early = |s, body: &'static [u8], close_hdr: bool| {
    let mut r = HttpResponseData::from_native_bytes(s, ntex::util::Bytes::from_static(body));
    if close_hdr {
      r.headers.set("connection", "close");
    }
    r.force_close = true;
    r
  };
  if state.closing.load(Ordering::Acquire) && state.config.return_503_on_closing {
    return early(503, b"Service Unavailable", true);
  }
  if !req.has_valid_target() {
    return early(400, b"Bad Request", true);
  }
  if state.config.max_header_bytes > 0 && hbytes > state.config.max_header_bytes {
    return early(431, b"Request Header Fields Too Large", false);
  }
  let req_id = state.config.request_id_header.as_ref().map(|h| req.header(h).unwrap_or_else(|| format!("req-{:016x}", state.next_req_id.fetch_add(1, Ordering::Relaxed))));
  #[cfg(feature = "compression")]
  let ae = req.header("accept-encoding");
  let (is_head, res) = (req.method().eq_ignore_ascii_case("HEAD"), Response::new());
  let err = match AssertUnwindSafe(dispatch_http_request(&state, &req, &res)).catch_unwind().await {
    Ok(Ok(())) => None,
    Ok(Err(e)) => Some(e),
    Err(_) => Some(ServerError::internal("handler panicked")),
  };
  if let Some(e) = err {
    handle_error(&state, &req, &res, e).await;
  }
  let mut data = res.finalize();
  if let (Some(h), Some(id)) = (&state.config.request_id_header, &req_id)
    && !data.headers.has(h)
  {
    data.headers.set(h, id.clone());
  }
  if state.config.security_headers.enabled {
    let sh = &state.config.security_headers;
    let defs = [("x-content-type-options", sh.x_content_type_options.as_deref()), ("x-frame-options", sh.x_frame_options.as_deref()), ("referrer-policy", sh.referrer_policy.as_deref())];
    for (k, v) in defs.into_iter().filter_map(|(k, v)| v.map(|v| (k, v))).chain(sh.custom.iter().map(|(k, v)| (k.as_str(), v.as_str()))) {
      if !data.headers.has(k) {
        data.headers.set(k, v);
      }
    }
  }
  let hdr_cl = data.headers.inner.get(CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|s| s.parse().ok());
  if is_head {
    let content_length = match &data.body {
      FinalizedBody::Bytes(b) => Some(b.len() as u64),
      FinalizedBody::NativeBytes(b) => Some(b.len() as u64),
      FinalizedBody::Stream { content_length, .. } | FinalizedBody::NativeStream { content_length, .. } | FinalizedBody::Head { content_length } => content_length.or(hdr_cl),
      FinalizedBody::Empty => hdr_cl,
    };
    data.body = FinalizedBody::Head { content_length };
  } else {
    #[cfg(feature = "compression")]
    {
      let comp = &state.config.compression;
      data.body = match data.body {
        FinalizedBody::Bytes(b) => maybe_compress_bytes(comp, data.status, ae.as_deref(), &mut data.headers, b, FinalizedBody::Bytes).await,
        FinalizedBody::NativeBytes(b) => maybe_compress_bytes(comp, data.status, ae.as_deref(), &mut data.headers, b, FinalizedBody::NativeBytes).await,
        FinalizedBody::Stream { stream, content_length } => {
          maybe_compress_stream(comp, data.status, ae.as_deref(), &mut data.headers, stream, content_length, hdr_cl, |stream, content_length| FinalizedBody::Stream { stream, content_length })
        }
        FinalizedBody::NativeStream { stream, content_length } => {
          maybe_compress_stream(comp, data.status, ae.as_deref(), &mut data.headers, stream, content_length, hdr_cl, |stream, content_length| FinalizedBody::NativeStream { stream, content_length })
        }
        other => other,
      };
    }
    #[cfg(not(feature = "compression"))]
    {
      data.body = match data.body {
        FinalizedBody::Stream { stream, content_length } => FinalizedBody::Stream { stream, content_length: content_length.or(hdr_cl) },
        FinalizedBody::NativeStream { stream, content_length } => FinalizedBody::NativeStream { stream, content_length: content_length.or(hdr_cl) },
        other => other,
      };
    }
  }
  data
}

#[cfg(feature = "compression")]
async fn maybe_compress_bytes<B: AsRef<[u8]> + Clone + Send + 'static>(
  comp: &CompressionConfig, status: u16, ae: Option<&str>, headers: &mut Headers, body: B, wrap: fn(B) -> FinalizedBody,
) -> FinalizedBody {
  if let Some(e) = select_compression(comp, status, ae, headers, Some(body.as_ref().len() as u64))
    && let Ok(c) = compress_bytes_native_async(e, body.clone()).await
  {
    apply_compression_headers(headers, e);
    FinalizedBody::NativeBytes(c)
  } else {
    wrap(body)
  }
}

#[cfg(feature = "compression")]
#[allow(clippy::too_many_arguments)]
fn maybe_compress_stream<B, S>(
  comp: &CompressionConfig, status: u16, ae: Option<&str>, headers: &mut Headers, stream: Mutex<S>, content_length: Option<u64>, hdr_cl: Option<u64>, wrap: fn(Mutex<S>, Option<u64>) -> FinalizedBody,
) -> FinalizedBody
where
  B: AsRef<[u8]> + Send + 'static,
  S: futures_util::Stream<Item = Res<B>> + Unpin + Send + 'static,
{
  match select_compression(comp, status, ae, headers, None) {
    Some(e) => {
      apply_compression_headers(headers, e);
      FinalizedBody::NativeStream { stream: Mutex::new(compress_stream_to_native(e, into_inner(stream))), content_length: None }
    }
    None => wrap(stream, content_length.or(hdr_cl)),
  }
}

async fn with_timeout<T>(ms: u64, fut: impl std::future::Future<Output = Res<T>>) -> Res<T> {
  if ms == 0 { fut.await } else { tokio::time::timeout(Duration::from_millis(ms), fut).await.unwrap_or_else(|_| Err(HttpError::new(408, Some("Request Timeout")).into())) }
}

async fn run_fallbacks(state: &Arc<ServerState>, req: &Request, res: &Response) -> Res<bool> {
  let candidates: Vec<_> = {
    let table = read(&state.fallbacks);
    table.index.match_longest_first(req.path()).into_iter().filter_map(|id| table.fallbacks.get(&id).cloned()).collect()
  };
  for entry in candidates {
    let check = ServerRouteCheckPayload { req: req.clone(), route: Arc::clone(&entry.0) };
    if state.ctx.events().bail::<ServerRouteCheckEvent, bool>(&check).ok() == Some(Some(true)) {
      continue;
    }
    req.set_body_limit(entry.0.options.body_limit.unwrap_or(state.config.body_limit));
    res.status(404);
    let timeout_ms = entry.0.options.timeout_ms.unwrap_or(state.config.request_timeout_ms);
    let noop: RouteNext = Arc::new(|| Box::pin(async { Ok(None) }));
    let out = with_timeout(timeout_ms, (entry.1)(req.clone(), res.clone(), noop)).await?;
    if let Some(data) = out {
      res.apply_data(data);
      return Ok(true);
    }
    if res.is_finalized() {
      return Ok(true);
    }
  }
  Ok(false)
}

fn lowercase_method(m: &str) -> Cow<'static, str> {
  match m {
    "GET" | "get" => Cow::Borrowed("get"),
    "POST" | "post" => Cow::Borrowed("post"),
    "PUT" | "put" => Cow::Borrowed("put"),
    "PATCH" | "patch" => Cow::Borrowed("patch"),
    "DELETE" | "delete" => Cow::Borrowed("delete"),
    "HEAD" | "head" => Cow::Borrowed("head"),
    "OPTIONS" | "options" => Cow::Borrowed("options"),
    _ => Cow::Owned(m.to_ascii_lowercase()),
  }
}

async fn dispatch_http_request(state: &Arc<ServerState>, req: &Request, res: &Response) -> Res {
  let payload = Arc::new(ServerRequestPayload { req: req.clone(), res: res.clone() });
  with_timeout(state.config.request_timeout_ms, async { state.ctx.events().cascade_async::<ServerRequestEvent, _>(payload, || Box::pin(async { Ok(Ok(())) })).await.map_err(ServerError::from)? })
    .await?;
  if res.is_finalized() {
    return Ok(());
  }
  let method = lowercase_method(req.method());
  let (matched, other_methods) = {
    let table = read(&state.routes);
    let matched: Vec<_> = table.index.match_for_method(&method, req.path()).into_iter().filter_map(|(id, params)| table.routes.get(&id).map(|e| (Arc::clone(e), params))).collect();
    let other = if matched.is_empty() {
      table.index.match_other_methods(&method, req.path()).into_iter().filter_map(|(id, params)| table.routes.get(&id).map(|e| (Arc::clone(&e.0), params))).collect()
    } else {
      Vec::new()
    };
    (matched, other)
  };
  if matched.is_empty() {
    if !other_methods.is_empty() {
      let mut allowed = BTreeSet::new();
      for (desc, params) in other_methods {
        let check = ServerRouteCheckPayload { req: req.with_params(params), route: Arc::clone(&desc) };
        if state.ctx.events().bail::<ServerRouteCheckEvent, bool>(&check).ok() == Some(Some(true)) {
          continue;
        }
        let RouteKind::Http { method: ref rm } = desc.kind;
        let up = rm.to_ascii_uppercase();
        if up == "GET" {
          allowed.insert("HEAD".to_owned());
        }
        allowed.insert(up);
      }
      if !allowed.is_empty() {
        let allow_hdr = allowed.into_iter().collect::<Vec<_>>().join(", ");
        return Err(HttpError::new(405, Some("Method Not Allowed")).with_header("allow", allow_hdr).into());
      }
    }
    if !run_fallbacks(state, req, res).await? {
      return Err(HttpError::new(404, Some("Not Found")).into());
    }
    return Ok(());
  }
  let ctx = Arc::new((Arc::clone(state), req.clone(), res.clone(), matched));
  if let Some(data) = run_chain(ctx, 0).await? {
    res.apply_data(data);
  } else if !res.is_finalized() && !run_fallbacks(state, req, res).await? {
    return Err(HttpError::new(404, Some("Not Found")).into());
  }
  Ok(())
}

fn run_chain(ctx: ChainCtx, idx: usize) -> RouteOut {
  Box::pin(async move {
    let Some((entry, params)) = ctx.3.get(idx) else {
      return Ok(None);
    };
    let (state, res) = (&ctx.0, &ctx.2);
    let req = if params.named.is_empty() && params.wildcard.is_none() { ctx.1.clone() } else { ctx.1.with_params(params.clone()) };
    req.set_body_limit(entry.0.options.body_limit.unwrap_or(state.config.body_limit));
    let check = ServerRouteCheckPayload { req: req.clone(), route: Arc::clone(&entry.0) };
    if state.ctx.events().bail::<ServerRouteCheckEvent, bool>(&check).ok() == Some(Some(true)) {
      return run_chain(ctx, idx + 1).await;
    }
    let timeout_ms = entry.0.options.timeout_ms.unwrap_or(state.config.request_timeout_ms);
    with_timeout(timeout_ms, async {
      let next_ctx = Arc::clone(&ctx);
      let next: RouteNext = Arc::new(move || run_chain(Arc::clone(&next_ctx), idx + 1));
      let (h, rc, rsc) = (Arc::clone(&entry.1), req.clone(), res.clone());
      let p = Arc::new(ServerRouteRequestPayload { req: req.clone(), res: res.clone(), route: Arc::clone(&entry.0) });
      let cb = move || Box::pin(async move { Ok(h(rc, rsc, next).await) }) as BoxFuture<'static, _>;
      state.ctx.events().cascade_async::<ServerRouteRequestEvent, _>(p, cb).await.map_err(ServerError::from)?
    })
    .await
  })
}

async fn handle_error(state: &Arc<ServerState>, req: &Request, res: &Response, err: ServerError) {
  let p = Arc::new(ServerErrorPayload { error: err.clone(), req: req.clone(), res: res.clone() });
  let _ = state.ctx.events().cascade_async::<ServerErrorEvent, _>(p, || Box::pin(async { Ok(Ok(())) })).await;
  if res.is_finalized() {
    return;
  }
  let (status, msg, code, extra, issues) = match err {
    ServerError::Http(e) => (e.status, e.message, e.code, e.headers, None),
    ServerError::Validation(e) => (400, "Validation failed".into(), Some("VALIDATION_ERROR".into()), vec![], Some(e.issues)),
    o => (500, o.to_string(), Some("INTERNAL_ERROR".into()), vec![], None),
  };
  res.status(status);
  for (k, v) in extra {
    res.append_header(k, v);
  }
  let (ct, mut obj) = match state.config.error_format {
    ErrorFormat::ProblemDetails => {
      let t = default_status_message(status);
      ("application/problem+json", serde_json::json!({ "type": "about:blank", "title": t, "status": status, "detail": msg }))
    }
    ErrorFormat::Legacy => ("application/json", serde_json::json!({ "status": status, "message": msg })),
  };
  if let Some(map) = obj.as_object_mut() {
    if let Some(c) = code {
      map.insert("code".into(), serde_json::json!(c));
    }
    if let Some(iss) = issues {
      map.insert("issues".into(), serde_json::json!(iss));
    }
  }
  res.set_header("content-type", ct).native_bytes(ntex::util::Bytes::from(to_json_vec(&obj).unwrap_or_default()));
}

fn extract_ntex_body(mut payload: Payload) -> IncomingBody {
  if matches!(payload.0, ntex::http::Payload::None) {
    return IncomingBody::Empty;
  }
  let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
  let first = match std::pin::Pin::new(&mut payload).poll_next(&mut cx) {
    std::task::Poll::Ready(None) => return IncomingBody::Empty,
    std::task::Poll::Ready(Some(Err(e))) => {
      let err = ServerError::internal(format!("payload read: {e}"));
      return IncomingBody::NativeStream(Box::pin(futures_util::stream::once(async move { Err(err) })));
    }
    std::task::Poll::Ready(Some(Ok(chunk))) => match std::pin::Pin::new(&mut payload).poll_next(&mut cx) {
      std::task::Poll::Ready(None) => {
        return if chunk.is_empty() { IncomingBody::Empty } else { IncomingBody::Buffered(Bytes::from_owner(chunk)) };
      }
      std::task::Poll::Ready(Some(second)) => Some((chunk, Some(second))),
      std::task::Poll::Pending => Some((chunk, None)),
    },
    std::task::Poll::Pending => None,
  };
  let (tx, mut rx) = mpsc::channel::<Res<ntex::util::Bytes>>(4);
  ntex::rt::spawn(async move {
    if let Some((c1, maybe_c2)) = first {
      if tx.send(Ok(c1)).await.is_err() {
        return;
      }
      if let Some(c2) = maybe_c2
        && tx.send(c2.map_err(|e| ServerError::internal(format!("payload read: {e}")))).await.is_err()
      {
        return;
      }
    }
    while let Some(c) = payload.next().await {
      if tx.send(c.map_err(|e| ServerError::internal(format!("payload read: {e}")))).await.is_err() {
        break;
      }
    }
  });
  IncomingBody::NativeStream(Box::pin(futures_util::stream::poll_fn(move |cx| rx.poll_recv(cx))))
}

async fn handle_ntex_request(state: Arc<ServerState>, nreq: HttpRequest, payload: Payload) -> HttpResponse {
  let hbytes = if state.config.max_header_bytes > 0 { nreq.headers().iter().fold(0usize, |acc, (k, v)| acc.saturating_add(k.as_str().len() + v.as_bytes().len() + 4)) } else { 0 };
  let headers = Headers { inner: nreq.headers().clone() };
  let inc = extract_ntex_body(payload);
  let uri = nreq.uri().path_and_query().as_str().to_owned();
  let mut req = Request::from_incoming(nreq.method().as_str(), uri, headers, inc, state.config.body_limit);
  if let Some(a) = nreq.peer_addr() {
    req = req.with_remote_addr(a.ip().to_string());
  }
  encode_ntex_response(execute_http_pipeline(state, req, hbytes).await)
}

fn encode_ntex_response(resp: HttpResponseData) -> HttpResponse {
  use ntex::{
    http::body::{Body, SizedStream},
    util::Bytes as NB,
  };
  type BoxErr = std::rc::Rc<dyn std::error::Error>;
  fn finish_stream<S>(mut b: ntex::http::ResponseBuilder, s: S, content_length: Option<u64>) -> HttpResponse
  where
    S: futures_util::Stream<Item = Result<NB, std::io::Error>> + Unpin + 'static,
  {
    match content_length {
      Some(len) => b.body(Body::from_message(SizedStream::new(len, s.map(|x| x.map_err(|e| std::rc::Rc::new(e) as BoxErr))))),
      None => b.streaming(s),
    }
  }
  let code = StatusCode::from_u16(resp.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
  let mut b = HttpResponse::builder(code);
  let close = resp.force_close || resp.headers.inner.get_all(CONNECTION).any(|v| v.as_bytes().eq_ignore_ascii_case(b"close"));
  let mut r = match resp.body {
    FinalizedBody::Empty => b.build(),
    FinalizedBody::Head { content_length: Some(len) } => b.body(Body::from_message(SizedStream::new(len, futures_util::stream::empty::<Result<NB, BoxErr>>()))),
    FinalizedBody::Head { content_length: None } => b.body(Body::None),
    FinalizedBody::NativeBytes(d) => b.body(d),
    FinalizedBody::Bytes(d) => b.body(NB::copy_from_slice(&d)),
    FinalizedBody::NativeStream { stream, content_length } => finish_stream(b, into_inner(stream).map(|x| x.map_err(|e| std::io::Error::other(e.to_string()))), content_length),
    FinalizedBody::Stream { stream, content_length } => {
      finish_stream(b, into_inner(stream).map(|x| x.map(|d| NB::copy_from_slice(&d)).map_err(|e| std::io::Error::other(e.to_string()))), content_length)
    }
  };
  *r.headers_mut() = resp.headers.inner;
  if close {
    r.head_mut().set_connection_type(ConnectionType::Close);
  }
  r
}

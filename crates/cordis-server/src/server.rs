//! `Server` runtime, route registration, HTTP pipeline, and `ntex` HTTP/1.1+HTTP/2 adapter.

use crate::body::{FinalizedBody, Headers, HttpResponseData, IncomingBody, Request, Response};
use crate::events::*;
use crate::health::{
    HealthIndicatorFn, HealthRegistry, HealthReport, HealthStatus, encode_health_report,
};
use crate::http::compression::{
    apply_compression_headers, compress_bytes, compress_stream, select_compression,
};
use crate::http::{sanitize_header_value, to_json_vec};
use crate::inject::{InjectRequest, InjectResponse};
use crate::protocol::*;
use crate::route::{
    OpenApiInfo, PrefixIndex, RouteIndex, RouteParams, RoutePath, build_openapi_document_bytes,
};
use crate::tls::build_ntex_tls_server_config;
use crate::wasm::*;
use bytes::Bytes;
use cordis_core::lock::{lock, read, write};
use cordis_core::{Context, EffectOutput, Service};
use futures_util::{FutureExt, StreamExt, future::BoxFuture};
use ntex::http::header::{HeaderName, HeaderValue};
use ntex::http::{ConnectionType, HttpServiceConfig, KeepAlive, StatusCode};
use ntex::web::{self, App, HttpRequest, HttpResponse, types::Payload};
use ntex::{SharedCfg, time::Seconds};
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
type FallbackEntry = (RouteOptions, HttpMiddleware);
type NtexRuntime = (
    ntex::server::Server,
    ntex::rt::System,
    Option<std::thread::JoinHandle<()>>,
);
type PreHook = Arc<dyn Fn(Request, Response) -> RouteOut + Send + Sync + 'static>;
type OnSendHook = Arc<dyn Fn(Request, Response) -> OnSendOut + Send + Sync + 'static>;
type ChainCtx = Arc<(
    Arc<ServerState>,
    Request,
    Response,
    Vec<(Arc<RouteEntry>, RouteParams)>,
)>;
pub type RouteNext = Arc<dyn Fn() -> RouteOut + Send + Sync + 'static>;
pub type HttpMiddleware =
    Arc<dyn Fn(Request, Response, RouteNext) -> RouteOut + Send + Sync + 'static>;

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
    index: RwLock<RouteIndex>,
    routes: RwLock<HashMap<u64, Arc<RouteEntry>>>,
    fallback_index: RwLock<PrefixIndex>,
    fallbacks: RwLock<HashMap<u64, Arc<FallbackEntry>>>,
    health: HealthRegistry,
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
            write(&self.state.routes).remove(&self.id);
            write(&self.state.index).remove(self.id);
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
            write(&self.state.fallbacks).remove(&self.id);
            write(&self.state.fallback_index).remove(self.id);
        }
    }
}

macro_rules! http_verbs {
    (server: $($f:ident => $m:literal),*) => {
        $(pub fn $f(&self, ctx: &Context, p: impl Into<RoutePath>, h: HttpMiddleware, o: RouteOptions) -> RouteRes {
            self.register_route(ctx, $m, p, h, o)
        })*
    };
    (group: $($f:ident => $m:literal),*) => {
        $(pub fn $f(&self, p: impl Into<RoutePath>, h: HttpMiddleware, o: RouteOptions) -> RouteRes {
            self.register_http($m, p, h, o)
        })*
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
        ServerIntercept {
            path: (!acc.is_empty()).then_some(acc),
        }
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
    st: Arc<ServerState>,
    listener: std::net::TcpListener,
    tls: Option<ntex::tls::server::TlsServerConfig>,
    workers: usize,
    rtx: oneshot::Sender<Result<(ntex::server::Server, ntex::rt::System), String>>,
) {
    ntex::rt::System::new("cordis-server", ntex::rt::DefaultRuntime).block_on(async move {
        let secs = |ms: u64| Seconds(ms.div_ceil(1000).min(u16::MAX as u64) as u16);
        let ka = match st.config.keep_alive_ms {
            0 => KeepAlive::Disabled,
            ms => KeepAlive::Timeout(secs(ms)),
        };
        let mut hcfg = HttpServiceConfig::new()
            .set_request_target_validation(false)
            .set_request_target_normalization(false)
            .set_keepalive(ka)
            .set_client_timeout(secs(st.config.client_request_timeout_ms));
        if st.config.max_header_bytes > 65_535 {
            hcfg = hcfg.set_max_buf_size(st.config.max_header_bytes.saturating_add(4096));
        }
        let (scfg, sf) = (SharedCfg::new("cordis-server").add(hcfg), Arc::clone(&st));
        let mut b = web::HttpServer::new(async move |_| {
            let s = Arc::clone(&sf);
            App::new().default_service(web::to(move |r, p| {
                handle_ntex_request(Arc::clone(&s), r, p)
            }))
        })
        .workers(workers)
        .disable_signals();
        if st.config.max_connections > 0 {
            b = b.max_connections(st.config.max_connections);
        }
        let res = match tls.as_ref() {
            Some(t) => b.listen_tls(listener, t, ntex::tls::Rustls, scfg),
            None => b.listen(listener, scfg),
        };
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
            index: RwLock::default(),
            routes: RwLock::default(),
            fallback_index: RwLock::default(),
            fallbacks: RwLock::default(),
            health: HealthRegistry::default(),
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
        let tls = cfg
            .tls
            .as_ref()
            .map(build_ntex_tls_server_config)
            .transpose()?;
        let end = cfg.max_port.unwrap_or(cfg.port);
        let (port, listener) = (cfg.port..=end)
            .find_map(|p| {
                let l = std::net::TcpListener::bind((cfg.host.as_str(), p)).ok()?;
                Some((l.local_addr().map_or(p, |a| a.port()), l))
            })
            .ok_or_else(|| {
                ServerError::internal(format!("bind {}:{}-{end}: no port", cfg.host, cfg.port))
            })?;
        let workers = cfg.workers.unwrap_or(1).max(1);
        let server = Self::create(ctx, cfg, port)?;
        let (st, (rtx, rrx)) = (Arc::clone(&server.state), oneshot::channel());
        let th = std::thread::Builder::new()
            .name(format!("cordis-server-{port}"))
            .spawn(move || run_ntex(st, listener, tls, workers, rtx))
            .map_err(|e| ServerError::internal(format!("spawn server thread: {e}")))?;
        let (srv, sys) = rrx
            .await
            .map_err(|_| ServerError::internal("server thread stopped"))?
            .map_err(ServerError::internal)?;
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
        let sch = if self.state.config.tls.is_some() {
            "https"
        } else {
            "http"
        };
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
        let mut v: Vec<_> = read(&self.state.routes)
            .values()
            .map(|e| (*e.0).clone())
            .collect();
        v.sort_by_key(|d| d.id);
        v
    }
    pub fn openapi_document_bytes(&self, info: &OpenApiInfo) -> Res<Vec<u8>> {
        build_openapi_document_bytes(info, &self.routes()).map_err(ServerError::internal)
    }
    pub fn register_health_indicator(
        &self,
        ctx: &Context,
        name: impl Into<String>,
        c: HealthIndicatorFn,
    ) -> Res<u64> {
        let id = self.state.health.register(name, c);
        let st = Arc::clone(&self.state);
        on_dispose(ctx, "server.health_indicator", move || {
            st.health.unregister(id);
        })?;
        Ok(id)
    }
    fn resolve_prefix(&self, ctx: &Context) -> String {
        self.resolve_intercept(ctx)
            .path
            .map(|raw| {
                let rp = RoutePath::new(raw);
                if rp.as_str() == "/" {
                    String::new()
                } else {
                    rp.as_str().to_owned()
                }
            })
            .unwrap_or_default()
    }
    pub fn register_route(
        &self,
        ctx: &Context,
        m: &str,
        p: impl Into<RoutePath>,
        h: HttpMiddleware,
        options: RouteOptions,
    ) -> RouteRes {
        let pattern = p.into().as_str().to_owned();
        let prefix = self.resolve_prefix(ctx);
        let full = join_prefix(&prefix, &pattern);
        let id = self.state.next_route_id.fetch_add(1, Ordering::Relaxed);
        let desc = Arc::new(RouteDescriptor {
            id,
            kind: RouteKind::Http {
                method: m.to_ascii_lowercase(),
            },
            options,
            pattern: RoutePatternDescriptor::Pattern {
                prefix,
                pattern,
                full_pattern: full.clone(),
            },
        });
        let handle = Arc::new(RouteHandle {
            id,
            state: Arc::clone(&self.state),
            disposed: AtomicBool::new(false),
        });
        let rd = Arc::clone(&handle);
        on_dispose(ctx, "server.http_route", move || rd.dispose())?;
        write(&self.state.routes).insert(id, Arc::new((desc, h)));
        write(&self.state.index).insert(id, &full);
        Ok(handle)
    }
    http_verbs!(server: get => "GET", post => "POST", put => "PUT", patch => "PATCH", delete => "DELETE", head => "HEAD", options => "OPTIONS", all => "ALL");
    pub fn fallback(&self, ctx: &Context, h: HttpMiddleware) -> Res<Arc<FallbackHandle>> {
        self.prefix_fallback(ctx, "/", h, RouteOptions::new())
    }
    pub fn prefix_fallback(
        &self,
        ctx: &Context,
        prefix: impl Into<RoutePath>,
        h: HttpMiddleware,
        options: RouteOptions,
    ) -> Res<Arc<FallbackHandle>> {
        let base = self.resolve_prefix(ctx);
        let full_prefix = join_prefix(&base, prefix.into().as_str());
        let id = self.state.next_fallback_id.fetch_add(1, Ordering::Relaxed);
        let handle = Arc::new(FallbackHandle {
            id,
            state: Arc::clone(&self.state),
            disposed: AtomicBool::new(false),
        });
        let fd = Arc::clone(&handle);
        on_dispose(ctx, "server.fallback", move || fd.dispose())?;
        write(&self.state.fallbacks).insert(id, Arc::new((options, h)));
        write(&self.state.fallback_index).insert(id, &full_prefix);
        Ok(handle)
    }
    pub fn fallback_typed_wasm(
        &self,
        ctx: &Context,
        h: WasmHttpHandler,
    ) -> Res<Arc<FallbackHandle>> {
        self.fallback(ctx, typed_wasm_middleware(h))
    }
    pub fn fallback_wasm(&self, ctx: &Context, h: WasmPluginHandler) -> Res<Arc<FallbackHandle>> {
        self.fallback_typed_wasm(ctx, wasm_plugin_to_http(h))
    }
    pub fn register_wasm_route(
        &self,
        ctx: &Context,
        m: &str,
        p: impl Into<RoutePath>,
        h: WasmPluginHandler,
        o: RouteOptions,
    ) -> RouteRes {
        self.register_typed_wasm_route(ctx, m, p, wasm_plugin_to_http(h), o)
    }
    pub fn register_typed_wasm_route(
        &self,
        ctx: &Context,
        m: &str,
        p: impl Into<RoutePath>,
        h: WasmHttpHandler,
        o: RouteOptions,
    ) -> RouteRes {
        self.register_route(ctx, m, p, typed_wasm_middleware(h), o)
    }
    pub fn group(&self, ctx: &Context, prefix: impl Into<String>) -> RouteGroup {
        let p = RoutePath::new(prefix.into());
        let prefix = if p.as_str() == "/" {
            String::new()
        } else {
            p.as_str().to_owned()
        };
        RouteGroup {
            server: self.clone(),
            ctx: ctx.clone(),
            prefix,
            options: RouteOptions::new(),
            hooks: RouteHooks::new(),
        }
    }
    pub async fn inject(&self, req: InjectRequest) -> InjectResponse {
        let hb = req
            .headers
            .iter()
            .fold(0usize, |a, (k, v)| a.saturating_add(k.len() + v.len() + 4));
        let r = Request::new(
            req.method,
            req.url,
            req.headers,
            req.body,
            self.state.config.body_limit,
        );
        let resp = execute_http_pipeline(Arc::clone(&self.state), r, hb).await;
        let body = match resp.body {
            FinalizedBody::Empty | FinalizedBody::Head { .. } => Vec::new(),
            FinalizedBody::Bytes(b) => b.to_vec(),
            FinalizedBody::Stream { stream, .. } => {
                let (mut s, mut out) = (
                    stream.into_inner().unwrap_or_else(|e| e.into_inner()),
                    Vec::new(),
                );
                while let Some(c) = s.next().await {
                    if let Ok(b) = c {
                        out.extend_from_slice(&b);
                    }
                }
                out
            }
        };
        let status_text = resp
            .status_text
            .unwrap_or_else(|| default_status_message(resp.status).to_owned());
        InjectResponse {
            status: resp.status,
            status_text,
            headers: resp.headers,
            body,
        }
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
            let graceful =
                self.state.config.force_close_connections != ForceCloseConnections::Force;
            let _ =
                tokio::time::timeout(Duration::from_millis(ms.max(100)), srv.stop(graceful)).await;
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
        Box::pin(async move {
            Ok(HttpResponseEnvelope::from_postcard(
                &h(env.to_postcard()?).await?,
            )?)
        })
    })
}

fn typed_wasm_middleware(h: WasmHttpHandler) -> HttpMiddleware {
    Arc::new(move |req, _, _| {
        let h = Arc::clone(&h);
        Box::pin(async move {
            let headers = req
                .headers()
                .iter()
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect();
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
            let mut res = HttpResponseData::new(out.status, out.body);
            res.status_text = (!out.status_text.is_empty()).then_some(out.status_text);
            out.headers
                .into_iter()
                .for_each(|(k, v)| res.headers.append(k, v));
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
    pub fn pre_handler<F: Fn(Request, Response) -> RouteOut + Send + Sync + 'static>(
        mut self,
        h: F,
    ) -> Self {
        self.pre_handlers.push(Arc::new(h));
        self
    }
    pub fn on_send<F: Fn(Request, Response) -> OnSendOut + Send + Sync + 'static>(
        mut self,
        h: F,
    ) -> Self {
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
        Self {
            prefix: join_prefix(&self.prefix, &sub.into()),
            ..self.clone()
        }
    }
    pub fn with_options(mut self, o: RouteOptions) -> Self {
        self.options.merge_overrides(&o);
        self
    }
    pub fn pre_handler<F: Fn(Request, Response) -> RouteOut + Send + Sync + 'static>(
        mut self,
        h: F,
    ) -> Self {
        self.hooks = self.hooks.pre_handler(h);
        self
    }
    pub fn on_send<F: Fn(Request, Response) -> OnSendOut + Send + Sync + 'static>(
        mut self,
        h: F,
    ) -> Self {
        self.hooks = self.hooks.on_send(h);
        self
    }
    pub fn register_http(
        &self,
        m: &str,
        p: impl Into<RoutePath>,
        cb: HttpMiddleware,
        o: RouteOptions,
    ) -> RouteRes {
        self.register_http_with_hooks(m, p, cb, o, RouteHooks::new())
    }
    pub fn register_http_with_hooks(
        &self,
        m: &str,
        p: impl Into<RoutePath>,
        cb: HttpMiddleware,
        o: RouteOptions,
        rh: RouteHooks,
    ) -> RouteRes {
        let (mut opts, mut hooks) = (self.options.clone(), self.hooks.clone());
        opts.merge_overrides(&o);
        hooks.extend_from(&rh);
        let full = join_prefix(&self.prefix, p.into().as_str());
        self.server
            .register_route(&self.ctx, m, full, wrap_with_hooks(cb, hooks), opts)
    }
    http_verbs!(group: get => "GET", post => "POST", put => "PUT", patch => "PATCH", delete => "DELETE", head => "HEAD", options => "OPTIONS", all => "ALL");
    pub fn register_wasm_route(
        &self,
        m: &str,
        p: impl Into<RoutePath>,
        h: WasmPluginHandler,
        o: RouteOptions,
    ) -> RouteRes {
        self.register_typed_wasm_route(m, p, wasm_plugin_to_http(h), o)
    }
    pub fn register_typed_wasm_route(
        &self,
        m: &str,
        p: impl Into<RoutePath>,
        h: WasmHttpHandler,
        o: RouteOptions,
    ) -> RouteRes {
        self.register_http(m, p, typed_wasm_middleware(h), o)
    }
    pub fn fallback(&self, h: HttpMiddleware) -> Res<Arc<FallbackHandle>> {
        let wrapped = wrap_with_hooks(h, self.hooks.clone());
        self.server.prefix_fallback(
            &self.ctx,
            self.prefix.as_str(),
            wrapped,
            self.options.clone(),
        )
    }
    pub fn fallback_typed_wasm(&self, h: WasmHttpHandler) -> Res<Arc<FallbackHandle>> {
        self.fallback(typed_wasm_middleware(h))
    }
    pub fn fallback_wasm(&self, h: WasmPluginHandler) -> Res<Arc<FallbackHandle>> {
        self.fallback_typed_wasm(wasm_plugin_to_http(h))
    }
}

async fn evaluate_health_probe(st: &ServerState, req: &Request) -> Option<HttpResponseData> {
    let hc = &st.config.health;
    if !hc.enabled || !matches!(req.method(), "GET" | "HEAD") {
        return None;
    }
    let empty = |status| HealthReport {
        status,
        indicators: Vec::new(),
    };
    let (live, ready) = (hc.liveness_path.trim(), hc.readiness_path.trim());
    let rep = match req.path() {
        p if !live.is_empty() && p == live => empty(HealthStatus::Ok),
        p if !ready.is_empty() && p == ready && st.closing.load(Ordering::Acquire) => {
            empty(HealthStatus::Draining)
        }
        p if !ready.is_empty() && p == ready => {
            st.health.evaluate_all(hc.indicator_timeout_ms).await
        }
        _ => return None,
    };
    let (ct, bytes) = encode_health_report(&rep, req.header("accept").as_deref());
    let mut r = HttpResponseData::new(
        if rep.status == HealthStatus::Ok {
            200
        } else {
            503
        },
        Bytes::new(),
    )
    .with_header("content-type", ct)
    .with_header("cache-control", "no-store");
    r.body = if req.method() == "HEAD" {
        FinalizedBody::Head {
            content_length: Some(bytes.len() as u64),
        }
    } else {
        FinalizedBody::Bytes(Bytes::from(bytes))
    };
    Some(r)
}

async fn execute_http_pipeline(
    state: Arc<ServerState>,
    req: Request,
    hbytes: usize,
) -> HttpResponseData {
    if let Some(resp) = evaluate_health_probe(&state, &req).await {
        return resp;
    }
    state.active.fetch_add(1, Ordering::AcqRel);
    let _guard = ActiveGuard(Arc::clone(&state));
    let early = |s, body: &'static [u8], close_hdr: bool| {
        let mut r = HttpResponseData::new(s, Bytes::from_static(body));
        if close_hdr {
            r.headers.set("connection", "close");
        }
        r.force_close = true;
        r
    };
    if state.closing.load(Ordering::Acquire) && state.config.return_503_on_closing {
        return early(503, b"Service Unavailable", true);
    }
    if state.config.max_header_bytes > 0 && hbytes > state.config.max_header_bytes {
        return early(431, b"Request Header Fields Too Large", false);
    }
    let req_id = state.config.request_id_header.as_ref().map(|h| {
        req.header(h).unwrap_or_else(|| {
            format!(
                "req-{:016x}",
                state.next_req_id.fetch_add(1, Ordering::Relaxed)
            )
        })
    });
    let (ae, is_head, res) = (
        req.header("accept-encoding"),
        req.method().eq_ignore_ascii_case("HEAD"),
        Response::new(),
    );
    let err = match AssertUnwindSafe(dispatch_http_request(&state, &req, &res))
        .catch_unwind()
        .await
    {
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
        let defs = [
            (
                "x-content-type-options",
                sh.x_content_type_options.as_deref(),
            ),
            ("x-frame-options", sh.x_frame_options.as_deref()),
            ("referrer-policy", sh.referrer_policy.as_deref()),
        ];
        for (k, v) in defs
            .into_iter()
            .filter_map(|(k, v)| v.map(|v| (k, v)))
            .chain(sh.custom.iter().map(|(k, v)| (k.as_str(), v.as_str())))
        {
            if !data.headers.has(k) {
                data.headers.set(k, v);
            }
        }
    }
    let hdr_cl = data
        .headers
        .get("content-length")
        .and_then(|s| s.parse().ok());
    if is_head {
        let content_length = match &data.body {
            FinalizedBody::Bytes(b) => Some(b.len() as u64),
            FinalizedBody::Stream { content_length, .. }
            | FinalizedBody::Head { content_length } => content_length.or(hdr_cl),
            FinalizedBody::Empty => hdr_cl,
        };
        data.body = FinalizedBody::Head { content_length };
    } else {
        let comp = &state.config.compression;
        data.body = match data.body {
            FinalizedBody::Bytes(b) => {
                match select_compression(
                    comp,
                    data.status,
                    ae.as_deref(),
                    &data.headers,
                    Some(b.len() as u64),
                )
                .and_then(|e| compress_bytes(e, &b).ok().map(|c| (e, c)))
                {
                    Some((e, c)) => {
                        apply_compression_headers(&mut data.headers, e);
                        FinalizedBody::Bytes(Bytes::from(c))
                    }
                    None => FinalizedBody::Bytes(b),
                }
            }
            FinalizedBody::Stream {
                stream,
                content_length,
            } => match select_compression(comp, data.status, ae.as_deref(), &data.headers, None) {
                Some(e) => {
                    apply_compression_headers(&mut data.headers, e);
                    let inner = stream.into_inner().unwrap_or_else(|e| e.into_inner());
                    FinalizedBody::Stream {
                        stream: Mutex::new(compress_stream(e, inner)),
                        content_length: None,
                    }
                }
                None => FinalizedBody::Stream {
                    stream,
                    content_length: content_length.or(hdr_cl),
                },
            },
            other => other,
        };
    }
    data
}

async fn with_timeout<T>(ms: u64, fut: impl std::future::Future<Output = Res<T>>) -> Res<T> {
    if ms == 0 {
        fut.await
    } else {
        tokio::time::timeout(Duration::from_millis(ms), fut)
            .await
            .unwrap_or_else(|_| Err(HttpError::new(408, Some("Request Timeout")).into()))
    }
}

async fn run_fallbacks(state: &Arc<ServerState>, req: &Request, res: &Response) -> Res<bool> {
    let candidates: Vec<_> = {
        let fbs = read(&state.fallbacks);
        read(&state.fallback_index)
            .match_longest_first(req.path())
            .into_iter()
            .filter_map(|id| fbs.get(&id).cloned())
            .collect()
    };
    for entry in candidates {
        req.set_body_limit(entry.0.body_limit.unwrap_or(state.config.body_limit));
        res.status(404);
        let timeout_ms = entry
            .0
            .timeout_ms
            .unwrap_or(state.config.request_timeout_ms);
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

async fn dispatch_http_request(state: &Arc<ServerState>, req: &Request, res: &Response) -> Res {
    let payload = Arc::new(ServerRequestPayload {
        req: req.clone(),
        res: res.clone(),
    });
    with_timeout(state.config.request_timeout_ms, async {
        state
            .ctx
            .events()
            .cascade_async::<ServerRequestEvent, _>(payload, || Box::pin(async { Ok(Ok(())) }))
            .await
            .map_err(ServerError::from)?
    })
    .await?;
    if res.is_finalized() {
        return Ok(());
    }
    let method = req.method().to_ascii_lowercase();
    let (matched, other_methods) = {
        let routes = read(&state.routes);
        let mut matched = Vec::new();
        let mut other = Vec::new();
        for (id, params) in read(&state.index).match_all(req.path()) {
            let Some(e) = routes.get(&id) else {
                continue;
            };
            let RouteKind::Http { method: ref rm } = e.0.kind;
            if rm == "all" || rm == &method || (method == "head" && rm == "get") {
                matched.push((Arc::clone(e), params));
            } else {
                other.push((Arc::clone(&e.0), params));
            }
        }
        (matched, other)
    };
    if matched.is_empty() {
        if !other_methods.is_empty() {
            let mut allowed = BTreeSet::new();
            for (desc, params) in other_methods {
                let check = ServerRouteCheckPayload {
                    req: req.with_params(params),
                    route: Arc::clone(&desc),
                };
                if state
                    .ctx
                    .events()
                    .bail::<ServerRouteCheckEvent, bool>(&check)
                    .ok()
                    == Some(Some(true))
                {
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
                return Err(HttpError::new(405, Some("Method Not Allowed"))
                    .with_header("allow", allow_hdr)
                    .into());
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
        let req = ctx.1.with_params(params.clone());
        req.set_body_limit(
            entry
                .0
                .options
                .body_limit
                .unwrap_or(state.config.body_limit),
        );
        let check = ServerRouteCheckPayload {
            req: req.clone(),
            route: Arc::clone(&entry.0),
        };
        if state
            .ctx
            .events()
            .bail::<ServerRouteCheckEvent, bool>(&check)
            .ok()
            == Some(Some(true))
        {
            return run_chain(ctx, idx + 1).await;
        }
        let timeout_ms = entry
            .0
            .options
            .timeout_ms
            .unwrap_or(state.config.request_timeout_ms);
        with_timeout(timeout_ms, async {
            if let Some(ref s) = entry.0.options.schema
                && s.body.is_some()
            {
                s.validate_body(&req.bytes().await?)?;
            }
            let next_ctx = Arc::clone(&ctx);
            let next: RouteNext = Arc::new(move || run_chain(Arc::clone(&next_ctx), idx + 1));
            let (h, rc, rsc) = (Arc::clone(&entry.1), req.clone(), res.clone());
            let p = Arc::new(ServerRouteRequestPayload {
                req: req.clone(),
                res: res.clone(),
                route: Arc::clone(&entry.0),
            });
            let cb = move || {
                Box::pin(async move { Ok(h(rc, rsc, next).await) }) as BoxFuture<'static, _>
            };
            state
                .ctx
                .events()
                .cascade_async::<ServerRouteRequestEvent, _>(p, cb)
                .await
                .map_err(ServerError::from)?
        })
        .await
    })
}

async fn handle_error(state: &Arc<ServerState>, req: &Request, res: &Response, err: ServerError) {
    let p = Arc::new(ServerErrorPayload {
        error: err.clone(),
        req: req.clone(),
        res: res.clone(),
    });
    let _ = state
        .ctx
        .events()
        .cascade_async::<ServerErrorEvent, _>(p, || Box::pin(async { Ok(Ok(())) }))
        .await;
    if res.is_finalized() {
        return;
    }
    let (status, msg, code, extra, issues) = match err {
        ServerError::Http(e) => (e.status, e.message, e.code, e.headers, None),
        ServerError::Validation(e) => (
            400,
            "Validation failed".into(),
            Some("VALIDATION_ERROR".into()),
            vec![],
            Some(e.issues),
        ),
        o => (
            500,
            o.to_string(),
            Some("INTERNAL_ERROR".into()),
            vec![],
            None,
        ),
    };
    res.status(status);
    for (k, v) in extra {
        res.append_header(k, v);
    }
    let (ct, mut obj) = match state.config.error_format {
        ErrorFormat::ProblemDetails => {
            let t = default_status_message(status);
            (
                "application/problem+json",
                serde_json::json!({ "type": "about:blank", "title": t, "status": status, "detail": msg }),
            )
        }
        ErrorFormat::Legacy => (
            "application/json",
            serde_json::json!({ "status": status, "message": msg }),
        ),
    };
    if let Some(map) = obj.as_object_mut() {
        if let Some(c) = code {
            map.insert("code".into(), serde_json::json!(c));
        }
        if let Some(iss) = issues {
            map.insert("issues".into(), serde_json::json!(iss));
        }
    }
    res.set_header("content-type", ct)
        .bytes(to_json_vec(&obj).unwrap_or_default());
}

async fn handle_ntex_request(
    state: Arc<ServerState>,
    nreq: HttpRequest,
    mut payload: Payload,
) -> HttpResponse {
    let (mut headers, mut hbytes) = (Headers::new(), 0usize);
    for (k, v) in nreq.headers() {
        hbytes = hbytes.saturating_add(k.as_str().len() + v.as_bytes().len() + 4);
        if let Ok(val) = v.to_str() {
            headers.append(k.as_str(), val);
        }
    }
    let inc = if matches!(payload.0, ntex::http::Payload::None) {
        IncomingBody::Empty
    } else {
        let (dtx, drx) = oneshot::channel::<mpsc::Sender<Res<Bytes>>>();
        ntex::rt::spawn(async move {
            let Ok(tx) = drx.await else { return };
            while let Some(c) = payload.next().await {
                let it = c
                    .map(|b| Bytes::copy_from_slice(&b))
                    .map_err(|e| ServerError::internal(format!("payload read: {e}")));
                if tx.send(it).await.is_err() {
                    break;
                }
            }
        });
        IncomingBody::Lazy(Box::new(move || {
            let (tx, mut rx) = mpsc::channel(4);
            let _ = dtx.send(tx);
            Box::pin(futures_util::stream::poll_fn(move |cx| rx.poll_recv(cx)))
        }))
    };
    let uri = nreq.uri().path_and_query().as_str().to_owned();
    let mut req = Request::from_incoming(
        nreq.method().as_str(),
        uri,
        headers,
        inc,
        state.config.body_limit,
    );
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
    let code = StatusCode::from_u16(resp.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let (mut b, mut close) = (HttpResponse::builder(code), resp.force_close);
    for (k, v) in resp.headers.iter() {
        close |= k.eq_ignore_ascii_case("connection") && v.eq_ignore_ascii_case("close");
        if let (Ok(n), Ok(val)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(&sanitize_header_value(v)),
        ) {
            b.header(n, val);
        }
    }
    let mut r = match resp.body {
        FinalizedBody::Empty => b.build(),
        FinalizedBody::Head {
            content_length: Some(len),
        } => b.body(Body::from_message(SizedStream::new(
            len,
            futures_util::stream::empty::<Result<NB, BoxErr>>(),
        ))),
        FinalizedBody::Head {
            content_length: None,
        } => b.body(Body::None),
        FinalizedBody::Bytes(d) => b.body(NB::from(d.to_vec())),
        FinalizedBody::Stream {
            stream,
            content_length,
        } => {
            let s = stream
                .into_inner()
                .unwrap_or_else(|e| e.into_inner())
                .map(|x| {
                    x.map(|d| NB::from(d.to_vec()))
                        .map_err(|e| std::io::Error::other(e.to_string()))
                });
            match content_length {
                Some(len) => b.body(Body::from_message(SizedStream::new(
                    len,
                    s.map(|x| x.map_err(|e| std::rc::Rc::new(e) as BoxErr)),
                ))),
                None => b.streaming(s),
            }
        }
    };
    if close {
        r.head_mut().set_connection_type(ConnectionType::Close);
    }
    r
}

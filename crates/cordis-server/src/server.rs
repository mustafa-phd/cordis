//! `Server` runtime, route registration, HTTP/WebSocket pipeline, and `ntex` HTTP/1.1+HTTP/2 adapter.

use std::collections::HashMap;
use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use bytes::Bytes;
use cordis_core::lock::{lock, read, write};
use cordis_core::{Context, EffectOutput, Service};
use futures_util::future::BoxFuture;
use futures_util::{FutureExt, StreamExt};
use ntex::SharedCfg;
use ntex::http::header::{HeaderName, HeaderValue};
use ntex::http::{ConnectionType, HttpServiceConfig, KeepAlive, StatusCode};
use ntex::time::Seconds;
use ntex::web::{self, App, HttpRequest, HttpResponse, types::Payload};
use tokio::sync::{Notify, mpsc, oneshot};

use crate::body::{FinalizedBody, Headers, HttpResponseData, Request, Response};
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
use crate::route::{OpenApiInfo, RouteIndex, RouteParams, RoutePath, build_openapi_document_bytes};
use crate::tls::build_ntex_tls_server_config;
use crate::wasm::*;
use crate::websocket::{ServerWebSocket, accept_ntex_upgrade};

type RouteOut = BoxFuture<'static, Result<Option<HttpResponseData>, ServerError>>;
type WsOut = BoxFuture<'static, Result<ServerWebSocket, ServerError>>;
type LazyPayload = (
    Payload,
    oneshot::Receiver<mpsc::Sender<Result<Bytes, ServerError>>>,
);

pub type RouteNext = Arc<dyn Fn() -> RouteOut + Send + Sync + 'static>;
pub type HttpMiddleware =
    Arc<dyn Fn(Request, Response, RouteNext) -> RouteOut + Send + Sync + 'static>;
pub type WsOptionsAcceptFn = Arc<dyn Fn(WsAcceptOptions) -> WsOut + Send + Sync + 'static>;
pub type WsOptionsHandler =
    Arc<dyn Fn(Request, WsOptionsAcceptFn) -> RouteOut + Send + Sync + 'static>;

enum RouteHandler {
    Http(HttpMiddleware),
    Ws(Option<WsOptionsHandler>),
}
type RouteEntry = (Arc<RouteDescriptor>, RouteHandler);
type NtexRuntime = (
    ntex::server::Server,
    ntex::rt::System,
    Option<std::thread::JoinHandle<()>>,
);
struct ServerState {
    ctx: Context,
    config: ServerConfig,
    bound_port: u16,
    closing: AtomicBool,
    active_requests: AtomicUsize,
    drain_notify: Notify,
    next_route_id: AtomicU64,
    next_req_id: AtomicU64,
    index: RwLock<RouteIndex>,
    routes: RwLock<HashMap<u64, Arc<RouteEntry>>>,
    health: HealthRegistry,
    runtime: Mutex<Option<NtexRuntime>>,
}

struct ActiveGuard(Arc<ServerState>);
impl Drop for ActiveGuard {
    fn drop(&mut self) {
        if self.0.active_requests.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.0.drain_notify.notify_waiters();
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
pub type WsRoute = RouteHandle;

macro_rules! route_methods {
    ($($f:ident => $m:literal),*) => {
        $(pub fn $f(&self, ctx: &Context, p: impl Into<RoutePath>, h: HttpMiddleware, o: RouteOptions) -> Result<Arc<HttpRoute>, ServerError> {
            self.register_route(ctx, $m, p, h, o)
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
    fn merge_intercept(&self, values: &[Self::Metadata]) -> Self::Metadata {
        ServerIntercept {
            path: values.iter().rev().find_map(|v| v.path.clone()),
        }
    }
}

fn on_dispose(
    ctx: &Context,
    name: &'static str,
    f: impl Fn() + Send + Sync + 'static,
) -> Result<(), ServerError> {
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

impl Server {
    fn create(ctx: &Context, config: ServerConfig, bound_port: u16) -> Result<Self, ServerError> {
        let state = Arc::new(ServerState {
            ctx: ctx.clone(),
            config,
            bound_port,
            closing: AtomicBool::new(false),
            active_requests: AtomicUsize::new(0),
            drain_notify: Notify::new(),
            next_route_id: AtomicU64::new(1),
            next_req_id: AtomicU64::new(1),
            index: RwLock::new(RouteIndex::default()),
            routes: RwLock::new(HashMap::new()),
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

    pub fn new_in_memory(ctx: &Context, config: ServerConfig) -> Result<Self, ServerError> {
        let port = config.port;
        Self::create(ctx, config, port)
    }

    pub async fn start(ctx: &Context, config: ServerConfig) -> Result<Self, ServerError> {
        let tls_cfg = config
            .tls
            .as_ref()
            .map(build_ntex_tls_server_config)
            .transpose()?;
        let end = config.max_port.unwrap_or(config.port);
        let (bound_port, listener) = (config.port..=end)
            .find_map(|p| {
                std::net::TcpListener::bind((config.host.as_str(), p))
                    .ok()
                    .map(|l| (l.local_addr().map(|a| a.port()).unwrap_or(p), l))
            })
            .ok_or_else(|| {
                ServerError::internal(format!(
                    "bind {}:{}-{end}: no available port",
                    config.host, config.port
                ))
            })?;
        let workers = config.workers.unwrap_or(1).max(1);
        let server = Self::create(ctx, config, bound_port)?;
        let state = Arc::clone(&server.state);
        let (ready_tx, ready_rx) = oneshot::channel();
        let thread = std::thread::Builder::new()
            .name(format!("cordis-server-{bound_port}"))
            .spawn(move || {
                ntex::rt::System::new("cordis-server", ntex::rt::DefaultRuntime).block_on(
                    async move {
                        let secs = |ms: u64| Seconds(ms.div_ceil(1000).min(u16::MAX as u64) as u16);
                        let ka = if state.config.keep_alive_ms == 0 {
                            KeepAlive::Disabled
                        } else {
                            KeepAlive::Timeout(secs(state.config.keep_alive_ms))
                        };
                        let mut hcfg = HttpServiceConfig::new()
                            .set_request_target_validation(false)
                            .set_request_target_normalization(false)
                            .set_keepalive(ka)
                            .set_client_timeout(secs(state.config.client_request_timeout_ms));
                        if state.config.max_header_bytes > 65_535 {
                            hcfg = hcfg.set_max_buf_size(
                                state.config.max_header_bytes.saturating_add(4096),
                            );
                        }
                        let scfg = SharedCfg::new("cordis-server").add(hcfg);
                        let sf = Arc::clone(&state);
                        let mut b = web::HttpServer::new(async move |_| {
                            let s = Arc::clone(&sf);
                            App::new().default_service(web::to(move |r, p| {
                                handle_ntex_request(Arc::clone(&s), r, p)
                            }))
                        })
                        .workers(workers)
                        .disable_signals();
                        if state.config.max_connections > 0 {
                            b = b.max_connections(state.config.max_connections);
                        }
                        let res = match tls_cfg.as_ref() {
                            Some(tls) => b.listen_tls(listener, tls, ntex::tls::Rustls, scfg),
                            None => b.listen(listener, scfg),
                        };
                        if let Ok(b) = res {
                            let srv = b.run();
                            let _ = ready_tx.send(Ok((srv.clone(), ntex::rt::System::current())));
                            let _ = srv.await;
                        } else if let Err(e) = res {
                            let _ = ready_tx.send(Err(e.to_string()));
                        }
                    },
                );
            })
            .map_err(|e| ServerError::internal(format!("failed to spawn server thread: {e}")))?;
        let (ntex_srv, system) = ready_rx
            .await
            .map_err(|_| ServerError::internal("server thread terminated"))?
            .map_err(ServerError::internal)?;
        *lock(&server.state.runtime) = Some((ntex_srv, system, Some(thread)));
        Ok(server)
    }

    pub fn port(&self) -> u16 {
        self.state.bound_port
    }
    pub fn public_url(&self) -> String {
        if let Some(ref u) = self.state.config.public_url {
            return u.trim_end_matches('/').to_owned();
        }
        let scheme = if self.state.config.tls.is_some() {
            "https"
        } else {
            "http"
        };
        let host = match self.state.config.host.as_str() {
            "0.0.0.0" | "::" => "127.0.0.1",
            h => h,
        };
        format!("{scheme}://{host}:{}", self.state.bound_port)
    }
    fn collect_routes(&self, http_only: bool) -> Vec<RouteDescriptor> {
        let mut list: Vec<_> = read(&self.state.routes)
            .values()
            .filter(|e| !http_only || matches!(e.0.kind, RouteKind::Http { .. }))
            .map(|e| (*e.0).clone())
            .collect();
        list.sort_by_key(|d| d.id);
        list
    }
    pub fn http_routes(&self) -> Vec<RouteDescriptor> {
        self.collect_routes(true)
    }
    pub fn routes(&self) -> Vec<RouteDescriptor> {
        self.collect_routes(false)
    }
    pub fn openapi_document_bytes(&self, info: &OpenApiInfo) -> Result<Vec<u8>, ServerError> {
        build_openapi_document_bytes(info, &self.routes()).map_err(ServerError::internal)
    }
    pub fn register_health_indicator(
        &self,
        ctx: &Context,
        name: impl Into<String>,
        check: HealthIndicatorFn,
    ) -> Result<u64, ServerError> {
        let id = self.state.health.register(name, check);
        let st = Arc::clone(&self.state);
        on_dispose(ctx, "server.health_indicator", move || {
            st.health.unregister(id);
        })?;
        Ok(id)
    }

    fn insert_route(
        &self,
        ctx: &Context,
        kind: RouteKind,
        path: impl Into<RoutePath>,
        handler: RouteHandler,
        options: RouteOptions,
    ) -> Result<Arc<RouteHandle>, ServerError> {
        let full = path.into().as_str().to_owned();
        let id = self.state.next_route_id.fetch_add(1, Ordering::Relaxed);
        let name = if matches!(kind, RouteKind::Ws) {
            "server.ws_route"
        } else {
            "server.http_route"
        };
        let pattern = RoutePatternDescriptor::Pattern {
            prefix: String::new(),
            pattern: full.clone(),
            full_pattern: full.clone(),
        };
        let descriptor = Arc::new(RouteDescriptor {
            id,
            kind,
            options,
            pattern,
        });
        let handle = Arc::new(RouteHandle {
            id,
            state: Arc::clone(&self.state),
            disposed: AtomicBool::new(false),
        });
        let rd = Arc::clone(&handle);
        on_dispose(ctx, name, move || rd.dispose())?;
        write(&self.state.routes).insert(id, Arc::new((descriptor, handler)));
        write(&self.state.index).insert(id, &full);
        Ok(handle)
    }

    pub fn register_route(
        &self,
        ctx: &Context,
        method: &str,
        path: impl Into<RoutePath>,
        handler: HttpMiddleware,
        options: RouteOptions,
    ) -> Result<Arc<HttpRoute>, ServerError> {
        let kind = RouteKind::Http {
            method: method.to_ascii_lowercase(),
        };
        self.insert_route(ctx, kind, path, RouteHandler::Http(handler), options)
    }
    route_methods!(get => "GET", post => "POST", put => "PUT", patch => "PATCH", delete => "DELETE", head => "HEAD", options => "OPTIONS", all => "ALL");

    pub fn register_wasm_route(
        &self,
        ctx: &Context,
        method: &str,
        path: impl Into<RoutePath>,
        handler: WasmPluginHandler,
        options: RouteOptions,
    ) -> Result<Arc<HttpRoute>, ServerError> {
        let typed: WasmHttpHandler = Arc::new(move |env| {
            let h = Arc::clone(&handler);
            Box::pin(async move {
                Ok(HttpResponseEnvelope::from_postcard(
                    &h(env.to_postcard()?).await?,
                )?)
            })
        });
        self.register_typed_wasm_route(ctx, method, path, typed, options)
    }
    pub fn register_typed_wasm_route(
        &self,
        ctx: &Context,
        method: &str,
        path: impl Into<RoutePath>,
        handler: WasmHttpHandler,
        options: RouteOptions,
    ) -> Result<Arc<HttpRoute>, ServerError> {
        self.register_route(ctx, method, path, typed_wasm_middleware(handler), options)
    }
    pub fn group(&self, ctx: &Context, prefix: impl Into<String>) -> RouteGroup {
        RouteGroup {
            server: self.clone(),
            ctx: ctx.clone(),
            prefix: normalize_group_prefix(&prefix.into()),
            options: RouteOptions::new(),
            hooks: RouteHooks::new(),
        }
    }
    pub fn ws_with_options(
        &self,
        ctx: &Context,
        path: impl Into<RoutePath>,
        handler: Option<WsOptionsHandler>,
        options: RouteOptions,
    ) -> Result<Arc<WsRoute>, ServerError> {
        self.insert_route(ctx, RouteKind::Ws, path, RouteHandler::Ws(handler), options)
    }

    pub async fn inject(&self, req: InjectRequest) -> InjectResponse {
        let hbytes = req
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
        let resp = execute_http_pipeline(Arc::clone(&self.state), r, hbytes, None).await;
        let body = match resp.body {
            FinalizedBody::Empty | FinalizedBody::Head { .. } => Vec::new(),
            FinalizedBody::Bytes(b) => b.to_vec(),
            FinalizedBody::Stream { stream, .. } => {
                stream
                    .into_inner()
                    .unwrap_or_else(|e| e.into_inner())
                    .filter_map(|r| async move { r.ok() })
                    .fold(Vec::new(), |mut out, c| async move {
                        out.extend_from_slice(&c);
                        out
                    })
                    .await
            }
        };
        InjectResponse {
            status: resp.status,
            status_text: resp
                .status_text
                .unwrap_or_else(|| default_status_message(resp.status).to_owned()),
            headers: resp.headers,
            body,
        }
    }

    pub async fn close(&self) {
        if self.state.closing.swap(true, Ordering::AcqRel) {
            return;
        }
        let ms = self.state.config.close_timeout_ms.unwrap_or(10_000);
        if self.state.active_requests.load(Ordering::Acquire) > 0 && ms > 0 {
            let _ = tokio::time::timeout(Duration::from_millis(ms), async {
                while self.state.active_requests.load(Ordering::Acquire) > 0 {
                    self.state.drain_notify.notified().await;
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

fn typed_wasm_middleware(handler: WasmHttpHandler) -> HttpMiddleware {
    Arc::new(move |req, _, _| {
        let h = Arc::clone(&handler);
        Box::pin(async move {
            let env = HttpRequestEnvelope {
                method: req.method().to_owned(),
                url: req.url().to_owned(),
                path: req.path().to_owned(),
                query: req.query().to_vec(),
                headers: req
                    .headers()
                    .iter()
                    .map(|(k, v)| (k.to_owned(), v.to_owned()))
                    .collect(),
                params: req.params().named,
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

fn normalize_group_prefix(raw: &str) -> String {
    let norm = RoutePath::new(raw);
    if norm.as_str() == "/" {
        String::new()
    } else {
        norm.as_str().to_owned()
    }
}

fn join_route_prefix(prefix: &str, path: &str) -> String {
    let norm = RoutePath::new(path);
    if prefix.is_empty() {
        norm.as_str().to_owned()
    } else if norm.as_str() == "/" {
        prefix.to_owned()
    } else {
        format!("{prefix}{}", norm.as_str())
    }
}

type PreHandlerHook = Arc<dyn Fn(Request, Response) -> RouteOut + Send + Sync + 'static>;
type OnSendHook = Arc<
    dyn Fn(Request, Response) -> BoxFuture<'static, Result<(), ServerError>>
        + Send
        + Sync
        + 'static,
>;

#[derive(Clone, Default)]
pub struct RouteHooks {
    pre_handlers: Vec<PreHandlerHook>,
    on_send: Vec<OnSendHook>,
}

impl RouteHooks {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn pre_handler<F>(mut self, hook: F) -> Self
    where
        F: Fn(Request, Response) -> RouteOut + Send + Sync + 'static,
    {
        self.pre_handlers.push(Arc::new(hook));
        self
    }
    pub fn on_send<F>(mut self, hook: F) -> Self
    where
        F: Fn(Request, Response) -> BoxFuture<'static, Result<(), ServerError>>
            + Send
            + Sync
            + 'static,
    {
        self.on_send.push(Arc::new(hook));
        self
    }
    pub fn extend_from(&mut self, other: &Self) {
        self.pre_handlers.extend(other.pre_handlers.iter().cloned());
        self.on_send.extend(other.on_send.iter().cloned());
    }
    fn is_empty(&self) -> bool {
        self.pre_handlers.is_empty() && self.on_send.is_empty()
    }
}

fn wrap_with_hooks(callback: HttpMiddleware, hooks: RouteHooks) -> HttpMiddleware {
    if hooks.is_empty() {
        return callback;
    }
    Arc::new(move |req, res, next| {
        let callback = Arc::clone(&callback);
        let hooks = hooks.clone();
        Box::pin(async move {
            for hook in &hooks.pre_handlers {
                if let Some(resp) = hook(req.clone(), res.clone()).await? {
                    res.apply_data(resp);
                    break;
                }
                if res.is_finalized() {
                    break;
                }
            }
            let out = if res.is_finalized() {
                None
            } else {
                callback(req.clone(), res.clone(), next).await?
            };
            if let Some(data) = out {
                res.apply_data(data);
            }
            for hook in &hooks.on_send {
                hook(req.clone(), res.clone()).await?;
            }
            Ok(None)
        })
    })
}

macro_rules! group_route_methods {
    ($($f:ident => $m:literal),*) => {
        $(pub fn $f(&self, p: impl Into<RoutePath>, h: HttpMiddleware, o: RouteOptions) -> Result<Arc<HttpRoute>, ServerError> {
            self.register_http($m, p, h, o)
        })*
    };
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
    pub fn group(&self, sub_prefix: impl Into<String>) -> Self {
        Self {
            server: self.server.clone(),
            ctx: self.ctx.clone(),
            prefix: join_route_prefix(&self.prefix, &sub_prefix.into()),
            options: self.options.clone(),
            hooks: self.hooks.clone(),
        }
    }
    pub fn with_options(mut self, options: RouteOptions) -> Self {
        self.options.merge_overrides(&options);
        self
    }
    pub fn pre_handler<F>(mut self, hook: F) -> Self
    where
        F: Fn(Request, Response) -> RouteOut + Send + Sync + 'static,
    {
        self.hooks = self.hooks.pre_handler(hook);
        self
    }
    pub fn on_send<F>(mut self, hook: F) -> Self
    where
        F: Fn(Request, Response) -> BoxFuture<'static, Result<(), ServerError>>
            + Send
            + Sync
            + 'static,
    {
        self.hooks = self.hooks.on_send(hook);
        self
    }
    pub fn with_hooks(mut self, hooks: RouteHooks) -> Self {
        self.hooks.extend_from(&hooks);
        self
    }
    pub fn register_http(
        &self,
        method: &str,
        path: impl Into<RoutePath>,
        callback: HttpMiddleware,
        options: RouteOptions,
    ) -> Result<Arc<HttpRoute>, ServerError> {
        self.register_http_with_hooks(method, path, callback, options, RouteHooks::new())
    }
    pub fn register_http_with_hooks(
        &self,
        method: &str,
        path: impl Into<RoutePath>,
        callback: HttpMiddleware,
        options: RouteOptions,
        route_hooks: RouteHooks,
    ) -> Result<Arc<HttpRoute>, ServerError> {
        let full_path = join_route_prefix(&self.prefix, path.into().as_str());
        let mut merged_options = self.options.clone();
        merged_options.merge_overrides(&options);
        let mut merged_hooks = self.hooks.clone();
        merged_hooks.extend_from(&route_hooks);
        self.server.register_route(
            &self.ctx,
            method,
            full_path,
            wrap_with_hooks(callback, merged_hooks),
            merged_options,
        )
    }
    group_route_methods!(get => "GET", post => "POST", put => "PUT", patch => "PATCH", delete => "DELETE", head => "HEAD", options => "OPTIONS", all => "ALL");

    pub fn register_wasm_route(
        &self,
        method: &str,
        path: impl Into<RoutePath>,
        handler: WasmPluginHandler,
        options: RouteOptions,
    ) -> Result<Arc<HttpRoute>, ServerError> {
        let typed: WasmHttpHandler = Arc::new(move |env| {
            let h = Arc::clone(&handler);
            Box::pin(async move {
                Ok(HttpResponseEnvelope::from_postcard(
                    &h(env.to_postcard()?).await?,
                )?)
            })
        });
        self.register_typed_wasm_route(method, path, typed, options)
    }
    pub fn register_typed_wasm_route(
        &self,
        method: &str,
        path: impl Into<RoutePath>,
        handler: WasmHttpHandler,
        options: RouteOptions,
    ) -> Result<Arc<HttpRoute>, ServerError> {
        self.register_http(method, path, typed_wasm_middleware(handler), options)
    }
    pub fn ws_with_options(
        &self,
        path: impl Into<RoutePath>,
        handler: Option<WsOptionsHandler>,
        options: RouteOptions,
    ) -> Result<Arc<WsRoute>, ServerError> {
        let full_path = join_route_prefix(&self.prefix, path.into().as_str());
        let mut merged = self.options.clone();
        merged.merge_overrides(&options);
        self.server
            .ws_with_options(&self.ctx, full_path, handler, merged)
    }
}

async fn evaluate_health_probe(state: &ServerState, req: &Request) -> Option<HttpResponseData> {
    let hc = &state.config.health;
    if !hc.enabled || !matches!(req.method(), "GET" | "HEAD") {
        return None;
    }
    let empty_report = |status| HealthReport {
        status,
        indicators: Vec::new(),
    };
    let report = match req.path() {
        p if !hc.liveness_path.trim().is_empty() && p == hc.liveness_path.trim() => {
            empty_report(HealthStatus::Ok)
        }
        p if !hc.readiness_path.trim().is_empty() && p == hc.readiness_path.trim() => {
            if state.closing.load(Ordering::Acquire) {
                empty_report(HealthStatus::Draining)
            } else {
                state.health.evaluate_all(hc.indicator_timeout_ms).await
            }
        }
        _ => return None,
    };
    let (ct, bytes) = encode_health_report(&report, req.header("accept").as_deref());
    let status = if report.status == HealthStatus::Ok {
        200
    } else {
        503
    };
    let mut r = HttpResponseData::new(status, Bytes::new())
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
    header_bytes: usize,
    lazy: Option<LazyPayload>,
) -> HttpResponseData {
    if let Some(resp) = evaluate_health_probe(&state, &req).await {
        return resp;
    }
    state.active_requests.fetch_add(1, Ordering::AcqRel);
    let _guard = ActiveGuard(Arc::clone(&state));
    if state.closing.load(Ordering::Acquire) && state.config.return_503_on_closing {
        let mut r = HttpResponseData::new(503, Bytes::from_static(b"Service Unavailable"))
            .with_header("connection", "close");
        r.force_close = true;
        return r;
    }
    if state.config.max_header_bytes > 0 && header_bytes > state.config.max_header_bytes {
        let mut r =
            HttpResponseData::new(431, Bytes::from_static(b"Request Header Fields Too Large"));
        r.force_close = true;
        return r;
    }
    let req_id = state.config.request_id_header.as_ref().map(|hdr| {
        req.header(hdr).unwrap_or_else(|| {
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
    let run = async {
        let out = AssertUnwindSafe(async {
            match lazy {
                None => dispatch_http_request(&state, &req, &res).await,
                Some((p, rx)) => {
                    drive_with_lazy_payload(p, rx, dispatch_http_request(&state, &req, &res)).await
                }
            }
        })
        .catch_unwind()
        .await;
        if let Some(err) = match out {
            Ok(Ok(())) => None,
            Ok(Err(e)) => Some(e),
            Err(_) => Some(ServerError::internal("handler panicked")),
        } {
            handle_error(&state, &req, &res, err).await;
        }
    };
    let timeout_ms = state.config.request_timeout_ms;
    if timeout_ms == 0 {
        run.await;
    } else if tokio::time::timeout(Duration::from_millis(timeout_ms), run)
        .await
        .is_err()
    {
        handle_error(
            &state,
            &req,
            &res,
            HttpError::new(408, Some("Request Timeout")).into(),
        )
        .await;
    }
    let mut data = res.finalize();
    if let (Some(h), Some(id)) = (&state.config.request_id_header, &req_id)
        && data.headers.get(h).is_none()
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
            if data.headers.get(k).is_none() {
                data.headers.set(k, v);
            }
        }
    }
    let comp = &state.config.compression;
    let hdr_cl = data
        .headers
        .get("content-length")
        .and_then(|s| s.parse().ok());
    data.body = if is_head {
        FinalizedBody::Head {
            content_length: match data.body {
                FinalizedBody::Empty => hdr_cl,
                FinalizedBody::Bytes(b) => Some(b.len() as u64),
                FinalizedBody::Stream { content_length, .. }
                | FinalizedBody::Head { content_length } => content_length.or(hdr_cl),
            },
        }
    } else {
        match data.body {
            FinalizedBody::Bytes(b) => {
                let len = Some(b.len() as u64);
                let enc = select_compression(comp, data.status, ae.as_deref(), &data.headers, len);
                match enc.and_then(|e| compress_bytes(e, &b).ok().map(|c| (e, c))) {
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
                Some(enc) => {
                    apply_compression_headers(&mut data.headers, enc);
                    let inner = stream.into_inner().unwrap_or_else(|e| e.into_inner());
                    FinalizedBody::Stream {
                        stream: Mutex::new(compress_stream(enc, inner)),
                        content_length: None,
                    }
                }
                None => FinalizedBody::Stream {
                    stream,
                    content_length: content_length.or(hdr_cl),
                },
            },
            other => other,
        }
    };
    data
}

async fn dispatch_http_request(
    state: &Arc<ServerState>,
    req: &Request,
    res: &Response,
) -> Result<(), ServerError> {
    state
        .ctx
        .events()
        .cascade_async::<ServerRequestEvent, _>(
            Arc::new(ServerRequestPayload {
                req: req.clone(),
                res: res.clone(),
            }),
            || Box::pin(async { Ok(Ok(())) }),
        )
        .await
        .map_err(ServerError::from)??;
    if res.is_finalized() {
        return Ok(());
    }
    let method = req.method().to_ascii_lowercase();
    let matched: Vec<_> = {
        let routes = read(&state.routes);
        read(&state.index)
            .match_all(req.path())
            .into_iter()
            .filter_map(|(id, params)| {
                let e = routes.get(&id)?;
                let RouteKind::Http { method: ref rm } = e.0.kind else {
                    return None;
                };
                (rm == "all" || rm == &method || (method == "head" && rm == "get"))
                    .then(|| (Arc::clone(e), params))
            })
            .collect()
    };
    if matched.is_empty() {
        return Err(HttpError::new(404, Some("Not Found")).into());
    }
    let out = run_chain(
        Arc::new((Arc::clone(state), req.clone(), res.clone(), matched)),
        0,
    )
    .await?;
    if let Some(data) = out {
        res.apply_data(data);
    } else if !res.is_finalized() {
        return Err(HttpError::new(404, Some("Not Found")).into());
    }
    Ok(())
}

type ChainCtx = Arc<(
    Arc<ServerState>,
    Request,
    Response,
    Vec<(Arc<RouteEntry>, RouteParams)>,
)>;

fn run_chain(ctx: ChainCtx, idx: usize) -> RouteOut {
    Box::pin(async move {
        let Some((entry, params)) = ctx.3.get(idx) else {
            return Ok(None);
        };
        let RouteHandler::Http(ref handler) = entry.1 else {
            return Ok(None);
        };
        let (state, req, res) = (&ctx.0, &ctx.1, &ctx.2);
        req.set_params(params.clone());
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
        if let Some(ref schema) = entry.0.options.schema
            && schema.body.is_some()
        {
            schema.validate_body(&req.bytes().await?)?;
        }
        let next_ctx = Arc::clone(&ctx);
        let next_fn: RouteNext = Arc::new(move || run_chain(Arc::clone(&next_ctx), idx + 1));
        let (h, rc, rsc) = (Arc::clone(handler), req.clone(), res.clone());
        let payload = Arc::new(ServerRouteRequestPayload {
            req: req.clone(),
            res: res.clone(),
            route: Arc::clone(&entry.0),
        });
        state
            .ctx
            .events()
            .cascade_async::<ServerRouteRequestEvent, _>(payload, move || {
                Box::pin(async move { Ok(h(rc, rsc, next_fn).await) })
            })
            .await
            .map_err(ServerError::from)?
    })
}

async fn handle_error(state: &Arc<ServerState>, req: &Request, res: &Response, err: ServerError) {
    let payload = Arc::new(ServerErrorPayload {
        error: err.clone(),
        req: req.clone(),
        res: res.clone(),
    });
    let _ = state
        .ctx
        .events()
        .cascade_async::<ServerErrorEvent, _>(payload, || Box::pin(async { Ok(Ok(())) }))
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
    extra.into_iter().for_each(|(k, v)| {
        res.append_header(k, v);
    });
    let (ct, mut obj) = match state.config.error_format {
        ErrorFormat::ProblemDetails => (
            "application/problem+json",
            serde_json::json!({ "type": "about:blank", "title": default_status_message(status), "status": status, "detail": msg }),
        ),
        ErrorFormat::Legacy => (
            "application/json",
            serde_json::json!({ "status": status, "message": msg }),
        ),
    };
    if let Some(map) = obj.as_object_mut() {
        code.map(|c| map.insert("code".into(), serde_json::json!(c)));
        issues.map(|iss| map.insert("issues".into(), serde_json::json!(iss)));
    }
    res.set_header("content-type", ct)
        .bytes(to_json_vec(&obj).unwrap_or_default());
}

async fn handle_upgrade(
    state: Arc<ServerState>,
    ntex_req: HttpRequest,
) -> Option<HttpResponseData> {
    let mut req = Request::new(
        "GET",
        ntex_req.uri().path_and_query().as_str().to_owned(),
        ntex_headers(&ntex_req),
        None,
        state.config.body_limit,
    );
    if let Some(addr) = ntex_req.peer_addr() {
        req = req.with_remote_addr(addr.ip().to_string());
    }
    if let Ok(Ok(Some(resp))) = state
        .ctx
        .events()
        .cascade_async::<ServerUpgradeEvent, _>(
            Arc::new(ServerUpgradePayload { req: req.clone() }),
            || Box::pin(async { Ok(Ok(None)) }),
        )
        .await
    {
        return Some(resp);
    }
    let Some((entry, params)) = ({
        let routes = read(&state.routes);
        read(&state.index)
            .match_all(req.path())
            .into_iter()
            .find_map(|(id, p)| {
                let e = routes.get(&id)?;
                matches!(e.0.kind, RouteKind::Ws).then(|| (Arc::clone(e), p))
            })
    }) else {
        return Some(HttpResponseData::new(404, Bytes::new()));
    };
    req.set_params(params);
    let RouteHandler::Ws(Some(ref handler)) = entry.1 else {
        let _ = accept_ntex_upgrade(ntex_req, WsAcceptOptions::default(), &state.config).await;
        return None;
    };
    let (accept_tx, mut accept_rx) = oneshot::channel::<(
        WsAcceptOptions,
        oneshot::Sender<Result<ServerWebSocket, ServerError>>,
    )>();
    let slot = Arc::new(Mutex::new(Some(accept_tx)));
    let accept_fn: WsOptionsAcceptFn = Arc::new(move |opts| {
        let slot = Arc::clone(&slot);
        Box::pin(async move {
            let tx = lock(&slot)
                .take()
                .ok_or_else(|| ServerError::internal("upgrade already accepted"))?;
            let (rtx, rrx) = oneshot::channel();
            tx.send((opts, rtx))
                .map_err(|_| ServerError::internal("upgrade closed"))?;
            rrx.await
                .map_err(|_| ServerError::internal("upgrade aborted"))?
        })
    });
    let mut fut = Box::pin(AssertUnwindSafe((handler)(req, accept_fn)).catch_unwind());
    let (mut accepted, mut nr_opt) = (false, Some(ntex_req));
    let outcome = loop {
        tokio::select! {
            res = &mut fut => break res,
            req_accept = &mut accept_rx, if !accepted => {
                accepted = true;
                if let Ok((opts, reply)) = req_accept && let Some(nr) = nr_opt.take() {
                    let _ = reply.send(accept_ntex_upgrade(nr, opts, &state.config).await);
                }
            }
        }
    };
    nr_opt.map(|_| match outcome {
        Ok(Ok(Some(r))) => r,
        Ok(Ok(None)) => HttpResponseData::new(400, Bytes::new()),
        Ok(Err(ServerError::Http(e))) => HttpResponseData::text(e.status, e.message),
        _ => HttpResponseData::new(500, Bytes::new()),
    })
}

fn ntex_headers(req: &HttpRequest) -> Headers {
    let mut h = Headers::new();
    for (k, v) in req.headers() {
        if let Ok(val) = v.to_str() {
            h.append(k.as_str(), val);
        }
    }
    h
}

// Preserves the HTTP/2 streamed request body fix from 01a888b:
// check ntex's payload variant directly rather than guessing from Content-Length/Transfer-Encoding.
#[inline]
fn is_bodyless_request(payload: &Payload) -> bool {
    matches!(payload.0, ntex::http::Payload::None)
}

async fn drive_with_lazy_payload<F: Future<Output = T>, T>(
    mut payload: Payload,
    demand_rx: oneshot::Receiver<mpsc::Sender<Result<Bytes, ServerError>>>,
    fut: F,
) -> T {
    let mut fut = std::pin::pin!(fut);
    let mut demand_rx = Some(demand_rx);
    std::future::poll_fn(|cx| {
        if let Some(rx) = demand_rx.as_mut()
            && let std::task::Poll::Ready(res) = std::pin::Pin::new(rx).poll(cx)
        {
            demand_rx = None;
            if let Ok(tx) = res {
                let mut moved = std::mem::replace(&mut payload, Payload(ntex::http::Payload::None));
                ntex::rt::spawn(async move {
                    while let Some(c) = moved.next().await {
                        let item = c
                            .map(|b| Bytes::copy_from_slice(&b))
                            .map_err(|e| ServerError::internal(format!("payload read error: {e}")));
                        if tx.send(item).await.is_err() {
                            break;
                        }
                    }
                });
            }
        }
        fut.as_mut().poll(cx)
    })
    .await
}

async fn handle_ntex_request(
    state: Arc<ServerState>,
    ntex_req: HttpRequest,
    payload: Payload,
) -> HttpResponse {
    if ntex_req.head().upgrade() {
        state.active_requests.fetch_add(1, Ordering::AcqRel);
        let _guard = ActiveGuard(Arc::clone(&state));
        return match handle_upgrade(state, ntex_req).await {
            Some(resp) => encode_ntex_response(resp),
            None => HttpResponse::Ok().build(),
        };
    }
    let url = ntex_req.uri().path_and_query().as_str().to_owned();
    let method = ntex_req.method().as_str().to_owned();
    let headers = ntex_headers(&ntex_req);
    let limit = state.config.body_limit;
    let hbytes = ntex_req.headers().iter().fold(0usize, |a, (k, v)| {
        a.saturating_add(k.as_str().len() + v.as_bytes().len() + 4)
    });
    let (inc, lazy) = if is_bodyless_request(&payload) {
        (crate::body::IncomingBody::Empty, None)
    } else {
        let (dtx, drx) = oneshot::channel();
        let f = Box::new(move || {
            let (tx, mut rx) = mpsc::channel(4);
            let _ = dtx.send(tx);
            Box::pin(futures_util::stream::poll_fn(move |cx| rx.poll_recv(cx)))
                as crate::body::BoxByteStream
        });
        (crate::body::IncomingBody::Lazy(f), Some((payload, drx)))
    };
    let mut req = Request::from_incoming(method, url, headers, inc, limit);
    if let Some(a) = ntex_req.peer_addr() {
        req = req.with_remote_addr(a.ip().to_string());
    }
    encode_ntex_response(execute_http_pipeline(state, req, hbytes, lazy).await)
}

fn encode_ntex_response(resp: HttpResponseData) -> HttpResponse {
    use ntex::http::body::{Body, SizedStream};
    use ntex::util::Bytes as NB;
    type BoxErr = std::rc::Rc<dyn std::error::Error>;
    let code = StatusCode::from_u16(resp.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let (mut b, mut wants_close) = (HttpResponse::builder(code), resp.force_close);
    for (k, v) in resp.headers.iter() {
        wants_close |= k.eq_ignore_ascii_case("connection") && v.eq_ignore_ascii_case("close");
        if let (Ok(n), Ok(val)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(&sanitize_header_value(v)),
        ) {
            b.header(n, val);
        }
    }
    let mut http_resp = match resp.body {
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
        FinalizedBody::Bytes(data) => b.body(NB::from(data.to_vec())),
        FinalizedBody::Stream {
            stream,
            content_length,
        } => {
            let mapped = stream
                .into_inner()
                .unwrap_or_else(|e| e.into_inner())
                .map(|r| {
                    r.map(|d| NB::from(d.to_vec()))
                        .map_err(|e| std::io::Error::other(e.to_string()))
                });
            match content_length {
                Some(len) => b.body(Body::from_message(SizedStream::new(
                    len,
                    mapped.map(|r| r.map_err(|e| std::rc::Rc::new(e) as BoxErr)),
                ))),
                None => b.streaming(mapped),
            }
        }
    };
    if wants_close {
        http_resp
            .head_mut()
            .set_connection_type(ConnectionType::Close);
    }
    http_resp
}

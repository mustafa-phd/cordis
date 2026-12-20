//! Native `ntex::web::HttpServer` implementation of the Cordis `std:server` service.
//!
//! Dispatches all HTTP requests and WebSocket upgrades through a single catch-all
//! `ntex` service into dynamic `Arc<RwLock<...>>` route tables scoped to `cordis-core` fibers.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use futures_util::future::BoxFuture;
use futures_util::stream::StreamExt;
use ntex::http::header::{HeaderName, HeaderValue};
use ntex::http::{ConnectionType, HttpServiceConfig, StatusCode};
use ntex::web::types::Payload;
use ntex::web::{self, App, HttpRequest, HttpResponse};
use ntex::SharedCfg;
use tokio::sync::{mpsc, oneshot, Notify};

use cordis_core::{Context, CoreError, Disposable, EffectOutput, EventOptions, Service};

use crate::body::{BoxByteStream, Headers, HttpResponseData, Request, Response};
use crate::error::ServerError;
use crate::events::{
    ServerErrorEvent, ServerErrorPayload, ServerRequestEvent, ServerRequestPayload,
    ServerRouteCheckEvent, ServerRouteCheckPayload, ServerRouteRequestEvent,
    ServerRouteRequestPayload, ServerUpgradeEvent, ServerUpgradePayload,
};
use crate::forwarded::CompiledTrustProxy;
use crate::listen::{bind_port_range, BindError};
use crate::protocol::{
    ForceCloseConnections, RouteDescriptor, RouteKind, RouteOptions, RoutePatternDescriptor,
    ServerConfig, ServerIntercept,
};
use crate::route::{is_encoded, CompiledRoute, RouteParams, RoutePath};
use crate::wasm::{decode_response_envelope, encode_request_envelope, WasmPluginHandler};
use crate::websocket::{accept_ntex_websocket, write_upgrade_rejection, ServerWebSocket};

static NEXT_ROUTE_ID: AtomicU64 = AtomicU64::new(1);

/// Optional logger service registered under `"std:logger"` for observing server errors.
#[derive(Clone)]
pub struct ServerLogger {
    on_error: Arc<dyn Fn(&str) + Send + Sync + 'static>,
}

impl ServerLogger {
    /// Creates a new [`ServerLogger`] invoking `on_error` for 5xx and unexpected errors.
    pub fn new<F>(on_error: F) -> Self
    where
        F: Fn(&str) + Send + Sync + 'static,
    {
        Self {
            on_error: Arc::new(on_error),
        }
    }

    /// Emits an error log entry.
    pub fn error(&self, message: &str) {
        (self.on_error)(message);
    }
}

/// Callback type for calling the next listener in the `server/request` cascade.
pub type RequestCascadeNext = Arc<
    dyn Fn() -> BoxFuture<'static, Result<Result<(), ServerError>, CoreError>>
        + Send
        + Sync
        + 'static,
>;

/// Callback type for calling the next matching HTTP route in the chain.
pub type RouteNext = Arc<
    dyn Fn() -> BoxFuture<'static, Result<Option<HttpResponseData>, ServerError>>
        + Send
        + Sync
        + 'static,
>;

/// HTTP route middleware callback.
pub type HttpMiddleware = Arc<
    dyn Fn(
            Request,
            Response,
            RouteNext,
        ) -> BoxFuture<'static, Result<Option<HttpResponseData>, ServerError>>
        + Send
        + Sync
        + 'static,
>;

/// Callback invoked by a WebSocket route handler to accept the upgrade handshake.
pub type WsAcceptFn = Arc<
    dyn Fn() -> BoxFuture<'static, Result<ServerWebSocket, ServerError>> + Send + Sync + 'static,
>;

/// WebSocket route handler callback.
pub type WsHandler = Arc<
    dyn Fn(Request, WsAcceptFn) -> BoxFuture<'static, Result<Option<HttpResponseData>, ServerError>>
        + Send
        + Sync
        + 'static,
>;

/// Registered HTTP route bound to a lowercase method (or `"all"`) and fiber-scoped disposable.
pub struct HttpRoute {
    descriptor: Arc<RouteDescriptor>,
    compiled: CompiledRoute,
    callback: HttpMiddleware,
    disposable: Mutex<Option<Disposable>>,
}

impl HttpRoute {
    /// Returns the serializable [`RouteDescriptor`] for this route.
    pub fn descriptor(&self) -> &RouteDescriptor {
        &self.descriptor
    }

    /// Returns the portable [`RoutePatternDescriptor`] for this route.
    pub fn pattern(&self) -> &RoutePatternDescriptor {
        self.compiled.pattern()
    }

    /// Returns the lowercase HTTP method (or `"all"`).
    pub fn method(&self) -> &str {
        match &self.descriptor.kind {
            RouteKind::Http { method } => method.as_str(),
            RouteKind::Ws => "ws",
        }
    }

    /// Returns the merged [`RouteOptions`].
    pub fn options(&self) -> &RouteOptions {
        &self.descriptor.options
    }

    /// Unregisters this route from the server (idempotent).
    pub fn dispose(&self) {
        if let Some(d) = self.disposable.lock().unwrap().take() {
            let _ = d.dispose_sync();
        }
    }
}

/// Registered WebSocket route tracking its active connected clients and fiber-scoped disposable.
pub struct WsRoute {
    descriptor: Arc<RouteDescriptor>,
    compiled: CompiledRoute,
    handler: Option<WsHandler>,
    clients: Mutex<Vec<ServerWebSocket>>,
    disposable: Mutex<Option<Disposable>>,
}

impl WsRoute {
    /// Returns the serializable [`RouteDescriptor`] for this WebSocket route.
    pub fn descriptor(&self) -> &RouteDescriptor {
        &self.descriptor
    }

    /// Returns the [`RoutePatternDescriptor`].
    pub fn pattern(&self) -> &RoutePatternDescriptor {
        self.compiled.pattern()
    }

    /// Returns the number of currently connected WebSocket clients.
    pub fn client_count(&self) -> usize {
        self.clients.lock().unwrap().len()
    }

    /// Returns a snapshot of currently connected [`ServerWebSocket`] clients.
    pub fn clients(&self) -> Vec<ServerWebSocket> {
        self.clients.lock().unwrap().clone()
    }

    fn add_client(&self, ws: ServerWebSocket) {
        self.clients.lock().unwrap().push(ws);
    }

    fn remove_client(&self, id: u64) {
        self.clients.lock().unwrap().retain(|c| c.id() != id);
    }

    fn close_all_clients(&self) {
        let clients = {
            let mut guard = self.clients.lock().unwrap();
            std::mem::take(&mut *guard)
        };
        for ws in clients {
            ws.close(None, None);
        }
    }

    /// Unregisters this WebSocket route and closes all connected clients (idempotent).
    pub fn dispose(&self) {
        if let Some(d) = self.disposable.lock().unwrap().take() {
            let _ = d.dispose_sync();
        }
    }
}

struct NtexRuntime {
    server: ntex::server::Server,
    system: ntex::rt::System,
    thread: Option<std::thread::JoinHandle<()>>,
}

struct ServerState {
    ctx: Context,
    config: Mutex<ServerConfig>,
    trust_proxy: Arc<CompiledTrustProxy>,
    host: Mutex<String>,
    port: AtomicU16,
    closing: AtomicBool,
    http_routes: RwLock<Vec<Arc<HttpRoute>>>,
    ws_routes: RwLock<Vec<Arc<WsRoute>>>,
    runtime: Mutex<Option<NtexRuntime>>,
    active_requests: AtomicUsize,
    drain_notify: Notify,
}

impl ServerState {
    fn log_error(&self, message: &str) {
        if let Some(logger) = self.ctx.get_named::<ServerLogger>("std:logger") {
            logger.error(message);
        }
    }

    fn check_route(
        &self,
        req: &Request,
        compiled: &CompiledRoute,
        descriptor: &Arc<RouteDescriptor>,
    ) -> Option<RouteParams> {
        let params = compiled.match_path(req.path())?;
        let matched = req.with_match(params.clone(), None);
        let payload = ServerRouteCheckPayload {
            req: matched,
            route: Arc::clone(descriptor),
        };
        if let Ok(Some(true)) = self
            .ctx
            .events()
            .bail::<ServerRouteCheckEvent, bool>(&payload)
        {
            return None;
        }
        Some(params)
    }

    fn handle_error(&self, error: &ServerError, res: &Response) {
        match error {
            ServerError::Validation(err) => {
                if !res.claimed() {
                    res.set_status(422);
                    let _ = res.json(&serde_json::json!({ "issues": err.issues }));
                }
            }
            ServerError::Http(err) => {
                if err.status >= 500 {
                    self.log_error(&err.to_string());
                }
                if !res.claimed() {
                    res.set_status(err.status);
                    for (k, v) in &err.headers {
                        res.append_header(k.clone(), v.clone());
                    }
                    let _ = res.json(&err.to_json());
                }
            }
            other => {
                self.log_error(&other.to_string());
                if !res.claimed() {
                    res.set_status(500);
                    let _ = res.json(&serde_json::json!({
                        "status": 500,
                        "message": "Internal Server Error",
                    }));
                }
            }
        }
    }
}

/// Native Rust HTTP and WebSocket server service backed by `ntex::web::HttpServer`.
#[derive(Clone)]
pub struct Server {
    state: Arc<ServerState>,
}

impl Service for Server {
    const NAME: &'static str = "std:server";
    type Metadata = ServerIntercept;

    fn merge_intercept(&self, values: &[Self::Metadata]) -> Self::Metadata {
        let mut merged = ServerIntercept::default();
        for layer in values {
            if let Some(path) = &layer.path {
                match &mut merged.path {
                    Some(existing) => existing.push_str(path),
                    None => merged.path = Some(path.clone()),
                }
            }
            for (k, v) in &layer.routes {
                merged
                    .routes
                    .entry(k.clone())
                    .and_modify(|e| e.merge_overrides(v))
                    .or_insert_with(|| v.clone());
            }
        }
        merged
    }
}

impl Server {
    /// Creates a new [`Server`], registers it as `"std:server"` on `ctx`,
    /// binds the TCP listener across `config.port..=config.max_port`,
    /// starts `ntex::web::HttpServer`, and hooks graceful shutdown to `ctx.fiber()`.
    pub async fn start(ctx: &Context, mut config: ServerConfig) -> Result<Self, ServerError> {
        if let Some(ref mut public_url) = config.public_url {
            *public_url = trim_trailing_slashes(public_url);
        }

        let trust_proxy = Arc::new(
            CompiledTrustProxy::compile(&config.trust_proxy).map_err(|err| {
                ServerError::internal(format!("invalid trust_proxy config: {err}"))
            })?,
        );

        let (listener, bound_port) = bind_port_range(&config.host, config.port, config.max_port)
            .map_err(bind_to_server_err)?;

        let state = Arc::new(ServerState {
            ctx: ctx.use_site(),
            config: Mutex::new(config.clone()),
            trust_proxy,
            host: Mutex::new(config.host.clone()),
            port: AtomicU16::new(bound_port),
            closing: AtomicBool::new(false),
            http_routes: RwLock::new(Vec::new()),
            ws_routes: RwLock::new(Vec::new()),
            runtime: Mutex::new(None),
            active_requests: AtomicUsize::new(0),
            drain_notify: Notify::new(),
        });

        let server = Self {
            state: Arc::clone(&state),
        };

        // Register default route dispatcher on `server/request`.
        let dispatch_state = Arc::clone(&state);
        ctx.events().on_cascade_async::<ServerRequestEvent, _>(
            move |payload, next| {
                let state = Arc::clone(&dispatch_state);
                Box::pin(async move {
                    let routes = state.http_routes.read().unwrap().clone();
                    let response = match run_http_routes(
                        Arc::clone(&state),
                        Arc::new(routes),
                        0,
                        payload.req.clone(),
                        payload.res.clone(),
                        next,
                    )
                    .await
                    {
                        Ok(r) => r,
                        Err(err) => return Ok(Err(err)),
                    };

                    if let Some(resp_data) = response {
                        payload.res.apply(resp_data);
                    }

                    if payload.res.claimed() {
                        return Ok(Ok(()));
                    }

                    // Compute 404 / 405 Allow / OPTIONS 204.
                    let all_routes = state.http_routes.read().unwrap().clone();
                    let mut methods = Vec::<String>::new();
                    let mut seen = BTreeSet::<String>::new();
                    let mut asterisk = false;
                    for route in &all_routes {
                        if state
                            .check_route(&payload.req, &route.compiled, &route.descriptor)
                            .is_none()
                        {
                            continue;
                        }
                        let m = route.method();
                        if m == "all" {
                            asterisk = true;
                            break;
                        }
                        let upper = m.to_ascii_uppercase();
                        if seen.insert(upper.clone()) {
                            methods.push(upper);
                        }
                    }

                    if methods.is_empty() && !asterisk {
                        payload.res.set_status(404);
                    } else {
                        let allow = if asterisk {
                            "*".to_owned()
                        } else {
                            methods.join(", ")
                        };
                        if payload.req.method() == "OPTIONS" {
                            payload.res.set_status(204);
                        } else {
                            payload.res.set_status(405);
                        }
                        payload.res.set_header("allow", allow);
                    }

                    Ok(Ok(()))
                })
            },
            EventOptions::default(),
        )?;

        // Launch ntex::web::HttpServer on a dedicated ntex System thread.
        let (ready_tx, ready_rx) =
            oneshot::channel::<Result<(ntex::server::Server, ntex::rt::System), String>>();
        let ntex_state = Arc::clone(&state);
        let thread = std::thread::Builder::new()
            .name(format!("cordis-server-{bound_port}"))
            .spawn(move || {
                let runner = ntex::rt::System::new("cordis-server", ntex::rt::DefaultRuntime);
                runner.block_on(async move {
                    let sys = ntex::rt::System::current();
                    let http_cfg = HttpServiceConfig::new()
                        .set_request_target_validation(false)
                        .set_request_target_normalization(false);
                    let shared_cfg = SharedCfg::new("cordis-server").add(http_cfg);

                    let state_for_factory = Arc::clone(&ntex_state);
                    let srv = match web::HttpServer::new(async move |_| {
                        let state = Arc::clone(&state_for_factory);
                        App::new().default_service(web::to(
                            move |req: HttpRequest, payload: Payload| {
                                let state = Arc::clone(&state);
                                async move { handle_ntex_request(state, req, payload).await }
                            },
                        ))
                    })
                    .workers(1)
                    .disable_signals()
                    .listen(listener, shared_cfg)
                    {
                        Ok(builder) => builder.run(),
                        Err(err) => {
                            let _ = ready_tx.send(Err(err.to_string()));
                            return;
                        }
                    };

                    let _ = ready_tx.send(Ok((srv.clone(), sys)));
                    let _ = srv.await;
                });
            })
            .map_err(|err| {
                ServerError::internal(format!("failed to spawn server thread: {err}"))
            })?;

        let (ntex_server, ntex_sys) = ready_rx
            .await
            .map_err(|_| ServerError::internal("server thread terminated during startup"))?
            .map_err(ServerError::internal)?;

        *state.runtime.lock().unwrap() = Some(NtexRuntime {
            server: ntex_server,
            system: ntex_sys,
            thread: Some(thread),
        });

        // Provide `std:server` service on `ctx` and attach async shutdown disposer to `ctx.fiber()`.
        ctx.provide::<Server>(Arc::new(server.clone()))?;

        let close_server = server.clone();
        ctx.effect(
            move || {
                Ok(EffectOutput::async_disposer(move || {
                    let srv = close_server.clone();
                    Box::pin(async move {
                        srv.close().await;
                        Ok(())
                    })
                }))
            },
            Some("std:server"),
        )?;

        Ok(server)
    }

    /// Returns the bound host address.
    pub fn host(&self) -> String {
        self.state.host.lock().unwrap().clone()
    }

    /// Updates the host (used for testing `public_url` formatting such as IPv6 bracketing).
    pub fn set_host(&self, host: impl Into<String>) {
        *self.state.host.lock().unwrap() = host.into();
    }

    /// Returns the bound TCP port.
    pub fn port(&self) -> u16 {
        self.state.port.load(Ordering::SeqCst)
    }

    /// Updates the port (used for testing `public_url` formatting such as port 80/443).
    pub fn set_port(&self, port: u16) {
        self.state.port.store(port, Ordering::SeqCst);
    }

    /// Returns whether the server is currently shutting down.
    pub fn closing(&self) -> bool {
        self.state.closing.load(Ordering::SeqCst)
    }

    /// Computes the public URL for `ctx` (including any `std:server` intercept path prefix).
    pub fn public_url_for(&self, ctx: &Context) -> String {
        let intercept = self.resolve_intercept(ctx);
        let path_prefix = intercept.path.as_deref().unwrap_or("");
        let config = self.state.config.lock().unwrap();
        if let Some(ref public_url) = config.public_url {
            return format!("{public_url}{path_prefix}");
        }
        drop(config);

        let raw_host = self.host();
        let host = if raw_host == "0.0.0.0" || raw_host == "::" {
            "127.0.0.1".to_owned()
        } else {
            raw_host
        };
        let authority = format_host(&host);
        let port = self.port();
        let root = match port {
            80 => format!("http://{authority}"),
            443 => format!("https://{authority}"),
            _ => format!("http://{authority}:{port}"),
        };
        format!("{root}{path_prefix}")
    }

    /// Computes the public URL for the server's owning context.
    pub fn public_url(&self) -> String {
        self.public_url_for(&self.state.ctx)
    }

    /// Prepends a top-level HTTP middleware listener on `server/request`, scoped to `ctx`.
    pub fn use_middleware<F>(&self, ctx: &Context, middleware: F) -> Result<Disposable, CoreError>
    where
        F: Fn(Request, Response, RequestCascadeNext) -> BoxFuture<'static, Result<(), ServerError>>
            + Send
            + Sync
            + 'static,
    {
        let mw = Arc::new(middleware);
        ctx.events().on_cascade_async::<ServerRequestEvent, _>(
            move |payload, next| {
                let mw = Arc::clone(&mw);
                Box::pin(async move {
                    let res = mw(payload.req.clone(), payload.res.clone(), next).await;
                    Ok(res)
                })
            },
            EventOptions::prepend(),
        )
    }

    /// Registers an HTTP route for `method` (`"all"`, `"get"`, `"post"`, etc.) scoped to `ctx`.
    pub fn register_http(
        &self,
        ctx: &Context,
        method: &str,
        path: impl Into<RoutePath>,
        callback: HttpMiddleware,
        mut options: RouteOptions,
    ) -> Result<Arc<HttpRoute>, ServerError> {
        let method_lower = method.to_ascii_lowercase();
        let path = path.into();
        let intercept = self.resolve_intercept(ctx);
        let prefix = intercept.path.as_deref().unwrap_or("");
        let key = format!("{} {}", method_lower.to_ascii_uppercase(), path.as_str());
        if let Some(overrides) = intercept.routes.get(&key) {
            options.merge_overrides(overrides);
        }
        let compiled = CompiledRoute::compile(&path, prefix)?;
        let id = NEXT_ROUTE_ID.fetch_add(1, Ordering::Relaxed);
        let descriptor = Arc::new(RouteDescriptor {
            id,
            kind: RouteKind::Http {
                method: method_lower.clone(),
            },
            pattern: compiled.pattern().clone(),
            options,
        });
        let route = Arc::new(HttpRoute {
            descriptor,
            compiled,
            callback,
            disposable: Mutex::new(None),
        });

        let state_add = Arc::clone(&self.state);
        let route_add = Arc::clone(&route);
        let label = format!("ctx.std.server.{method_lower}");
        let disposable = ctx.effect(
            move || {
                state_add
                    .http_routes
                    .write()
                    .unwrap()
                    .push(Arc::clone(&route_add));
                let state_rm = Arc::clone(&state_add);
                let rm_id = route_add.descriptor.id;
                Ok(EffectOutput::sync(move || {
                    state_rm
                        .http_routes
                        .write()
                        .unwrap()
                        .retain(|r| r.descriptor.id != rm_id);
                    Ok(())
                }))
            },
            Some(&label),
        )?;

        *route.disposable.lock().unwrap() = Some(disposable);
        Ok(route)
    }

    /// Registers an HTTP route matching any method (`"all"`).
    pub fn all(
        &self,
        ctx: &Context,
        path: impl Into<RoutePath>,
        callback: HttpMiddleware,
        options: RouteOptions,
    ) -> Result<Arc<HttpRoute>, ServerError> {
        self.register_http(ctx, "all", path, callback, options)
    }

    /// Registers a `GET` HTTP route.
    pub fn get(
        &self,
        ctx: &Context,
        path: impl Into<RoutePath>,
        callback: HttpMiddleware,
        options: RouteOptions,
    ) -> Result<Arc<HttpRoute>, ServerError> {
        self.register_http(ctx, "get", path, callback, options)
    }

    /// Registers a `POST` HTTP route.
    pub fn post(
        &self,
        ctx: &Context,
        path: impl Into<RoutePath>,
        callback: HttpMiddleware,
        options: RouteOptions,
    ) -> Result<Arc<HttpRoute>, ServerError> {
        self.register_http(ctx, "post", path, callback, options)
    }

    /// Registers a `PUT` HTTP route.
    pub fn put(
        &self,
        ctx: &Context,
        path: impl Into<RoutePath>,
        callback: HttpMiddleware,
        options: RouteOptions,
    ) -> Result<Arc<HttpRoute>, ServerError> {
        self.register_http(ctx, "put", path, callback, options)
    }

    /// Registers a `PATCH` HTTP route.
    pub fn patch(
        &self,
        ctx: &Context,
        path: impl Into<RoutePath>,
        callback: HttpMiddleware,
        options: RouteOptions,
    ) -> Result<Arc<HttpRoute>, ServerError> {
        self.register_http(ctx, "patch", path, callback, options)
    }

    /// Registers a `DELETE` HTTP route.
    pub fn delete(
        &self,
        ctx: &Context,
        path: impl Into<RoutePath>,
        callback: HttpMiddleware,
        options: RouteOptions,
    ) -> Result<Arc<HttpRoute>, ServerError> {
        self.register_http(ctx, "delete", path, callback, options)
    }

    /// Registers a `HEAD` HTTP route.
    pub fn head(
        &self,
        ctx: &Context,
        path: impl Into<RoutePath>,
        callback: HttpMiddleware,
        options: RouteOptions,
    ) -> Result<Arc<HttpRoute>, ServerError> {
        self.register_http(ctx, "head", path, callback, options)
    }

    /// Registers an `OPTIONS` HTTP route.
    pub fn options(
        &self,
        ctx: &Context,
        path: impl Into<RoutePath>,
        callback: HttpMiddleware,
        options: RouteOptions,
    ) -> Result<Arc<HttpRoute>, ServerError> {
        self.register_http(ctx, "options", path, callback, options)
    }

    /// Finds the first registered HTTP route matching `method` (or `"all"`) and `req`,
    /// returning its merged [`RouteOptions`] if matched.
    pub fn match_http_route_options(&self, req: &Request, method: &str) -> Option<RouteOptions> {
        let routes = self.state.http_routes.read().unwrap().clone();
        for route in &routes {
            let route_method = route.method();
            if route_method != "all" && !method.eq_ignore_ascii_case(route_method) {
                continue;
            }
            if self
                .state
                .check_route(req, &route.compiled, &route.descriptor)
                .is_some()
            {
                return Some(route.options().clone());
            }
        }
        None
    }

    /// Registers a WASM-only plugin route communicating exclusively via `postcard`-encoded
    /// [`crate::protocol::WasmRequestEnvelope`] and [`crate::protocol::WasmResponseEnvelope`].
    pub fn register_wasm_route(
        &self,
        ctx: &Context,
        method: &str,
        path: impl Into<RoutePath>,
        handler: WasmPluginHandler,
        options: RouteOptions,
    ) -> Result<Arc<HttpRoute>, ServerError> {
        let cb: HttpMiddleware = Arc::new(move |req, _res, _next| {
            let handler = Arc::clone(&handler);
            Box::pin(async move {
                let req_bytes = encode_request_envelope(&req).await?;
                let res_bytes = handler(req_bytes)?;
                let resp = decode_response_envelope(&res_bytes)?;
                Ok(Some(resp))
            })
        });
        self.register_http(ctx, method, path, cb, options)
    }

    /// Registers a WebSocket route scoped to `ctx`, closing connected clients on disposal.
    pub fn ws(
        &self,
        ctx: &Context,
        path: impl Into<RoutePath>,
        handler: Option<WsHandler>,
        options: RouteOptions,
    ) -> Result<Arc<WsRoute>, ServerError> {
        let path = path.into();
        let intercept = self.resolve_intercept(ctx);
        let prefix = intercept.path.as_deref().unwrap_or("");
        let compiled = CompiledRoute::compile(&path, prefix)?;
        let id = NEXT_ROUTE_ID.fetch_add(1, Ordering::Relaxed);
        let descriptor = Arc::new(RouteDescriptor {
            id,
            kind: RouteKind::Ws,
            pattern: compiled.pattern().clone(),
            options,
        });
        let route = Arc::new(WsRoute {
            descriptor,
            compiled,
            handler,
            clients: Mutex::new(Vec::new()),
            disposable: Mutex::new(None),
        });

        let state_add = Arc::clone(&self.state);
        let route_add = Arc::clone(&route);
        let disposable = ctx.effect(
            move || {
                state_add
                    .ws_routes
                    .write()
                    .unwrap()
                    .push(Arc::clone(&route_add));
                let state_rm = Arc::clone(&state_add);
                let route_rm = Arc::clone(&route_add);
                Ok(EffectOutput::sync(move || {
                    state_rm
                        .ws_routes
                        .write()
                        .unwrap()
                        .retain(|r| r.descriptor.id != route_rm.descriptor.id);
                    route_rm.close_all_clients();
                    Ok(())
                }))
            },
            Some("ctx.std.server.ws"),
        )?;

        *route.disposable.lock().unwrap() = Some(disposable);
        Ok(route)
    }

    /// Gracefully shuts down the server respecting `force_close_connections` and `close_timeout_ms`.
    pub async fn close(&self) {
        self.state.closing.store(true, Ordering::SeqCst);

        // Close all active WebSocket clients registered on routes.
        let ws_routes = self.state.ws_routes.read().unwrap().clone();
        for route in ws_routes {
            route.close_all_clients();
        }

        let runtime = self.state.runtime.lock().unwrap().take();
        let Some(mut rt) = runtime else {
            return;
        };

        let (force_mode, close_timeout_ms) = {
            let cfg = self.state.config.lock().unwrap();
            (cfg.force_close_connections, cfg.close_timeout_ms)
        };

        match force_mode {
            ForceCloseConnections::Force => {
                rt.server.stop(false).await;
            }
            ForceCloseConnections::Idle | ForceCloseConnections::Wait => {
                // Stop accepting new connections while allowing active keep-alive
                // connections to finish in-flight requests (and respond 503 + Connection: close
                // to any pipelined follow-up request arriving during shutdown).
                let _ = rt.server.pause().await;

                let drain_fut = async {
                    while self.state.active_requests.load(Ordering::SeqCst) > 0 {
                        self.state.drain_notify.notified().await;
                    }
                };

                let timed_out = match close_timeout_ms {
                    Some(ms) if ms > 0 => {
                        tokio::time::timeout(Duration::from_millis(ms), drain_fut)
                            .await
                            .is_err()
                    }
                    _ => {
                        drain_fut.await;
                        false
                    }
                };

                if timed_out {
                    rt.server.stop(false).await;
                } else {
                    // Brief yield so any pipelined follow-up request on a keep-alive
                    // connection can be processed with 503 + Connection: close before teardown.
                    if self.state.active_requests.load(Ordering::SeqCst) > 0 {
                        let _ = tokio::time::timeout(Duration::from_millis(50), async {
                            while self.state.active_requests.load(Ordering::SeqCst) > 0 {
                                self.state.drain_notify.notified().await;
                            }
                        })
                        .await;
                    }
                    let _ = tokio::time::timeout(Duration::from_millis(200), rt.server.stop(true))
                        .await;
                    rt.server.stop(false).await;
                }
            }
        }

        rt.system.stop();
        if let Some(handle) = rt.thread.take() {
            let _ = tokio::task::spawn_blocking(move || {
                let _ = handle.join();
            })
            .await;
        }
    }
}

fn format_host(host: &str) -> String {
    if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    }
}

fn trim_trailing_slashes(s: &str) -> String {
    s.trim_end_matches('/').to_owned()
}

fn bind_to_server_err(err: BindError) -> ServerError {
    ServerError::Bind {
        host: err.host,
        range: err.range,
        code: err.code,
        message: err.message,
    }
}

fn run_http_routes(
    state: Arc<ServerState>,
    routes: Arc<Vec<Arc<HttpRoute>>>,
    index: usize,
    req: Request,
    res: Response,
    outer_next: RequestCascadeNext,
) -> BoxFuture<'static, Result<Option<HttpResponseData>, ServerError>> {
    Box::pin(async move {
        for i in index..routes.len() {
            let route = Arc::clone(&routes[i]);
            let method = route.method();
            if method != "all" && !req.method().eq_ignore_ascii_case(method) {
                continue;
            }
            let Some(params) = state.check_route(&req, &route.compiled, &route.descriptor) else {
                continue;
            };
            let matched = req.with_match(params, route.options().body_limit);
            let next_state = Arc::clone(&state);
            let next_routes = Arc::clone(&routes);
            let next_req = req.clone();
            let next_res = res.clone();
            let next_outer = Arc::clone(&outer_next);
            let route_next: RouteNext = Arc::new(move || {
                run_http_routes(
                    Arc::clone(&next_state),
                    Arc::clone(&next_routes),
                    i + 1,
                    next_req.clone(),
                    next_res.clone(),
                    Arc::clone(&next_outer),
                )
            });

            let rr_payload = Arc::new(ServerRouteRequestPayload {
                req: matched.clone(),
                res: res.clone(),
                route: Arc::clone(&route.descriptor),
            });
            let callback = Arc::clone(&route.callback);
            let res_for_cb = res.clone();
            let result = state
                .ctx
                .events()
                .cascade_async::<ServerRouteRequestEvent, _>(rr_payload, move || {
                    Box::pin(async move {
                        let out = callback(matched, res_for_cb, route_next).await;
                        Ok(out)
                    })
                })
                .await
                .map_err(ServerError::from)?;
            return result;
        }

        let inner_res = outer_next().await.map_err(ServerError::from)?;
        inner_res?;
        Ok(None)
    })
}

fn ntex_headers_to_headers(req: &HttpRequest) -> Headers {
    let mut headers = Headers::new();
    for (name, value) in req.headers() {
        if let Ok(val_str) = value.to_str() {
            headers.append(name.as_str(), val_str);
        }
    }
    headers
}

fn payload_to_stream(mut payload: Payload) -> BoxByteStream {
    let (tx, mut rx) = mpsc::channel::<Result<Vec<u8>, ServerError>>(4);
    ntex::rt::spawn(async move {
        while let Some(chunk_res) = payload.next().await {
            let item = match chunk_res {
                Ok(bytes) => Ok(bytes.to_vec()),
                Err(err) => Err(ServerError::internal(format!("payload read error: {err}"))),
            };
            if tx.send(item).await.is_err() {
                // Consumer dropped the stream (e.g. bodyLimit exceeded); abort remaining reads.
                break;
            }
        }
    });

    Box::pin(futures_util::stream::poll_fn(move |cx| rx.poll_recv(cx)))
}

struct ActiveRequestGuard {
    state: Arc<ServerState>,
}

impl ActiveRequestGuard {
    fn new(state: Arc<ServerState>) -> Self {
        state.active_requests.fetch_add(1, Ordering::SeqCst);
        Self { state }
    }
}

impl Drop for ActiveRequestGuard {
    fn drop(&mut self) {
        if self.state.active_requests.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.state.drain_notify.notify_waiters();
        }
    }
}

async fn handle_ntex_request(
    state: Arc<ServerState>,
    ntex_req: HttpRequest,
    payload: Payload,
) -> HttpResponse {
    let _guard = ActiveRequestGuard::new(Arc::clone(&state));

    if ntex_req.head().upgrade() {
        handle_upgrade(state, ntex_req).await;
        return HttpResponse::Ok().build();
    }

    let url = ntex_req.uri().path_and_query().as_str().to_owned();
    let method = ntex_req.method().as_str().to_owned();
    let is_head = method == "HEAD";
    let headers = ntex_headers_to_headers(&ntex_req);
    let remote_addr = ntex_req.peer_addr().map(|addr| addr.ip().to_string());
    let encrypted = ntex_req
        .uri()
        .scheme_str()
        .is_some_and(|s| s.eq_ignore_ascii_case("https"));
    let body_limit = state.config.lock().unwrap().body_limit;
    let stream = payload_to_stream(payload);
    let req = Request::from_stream(method, url, headers, stream, body_limit).with_connection_info(
        remote_addr,
        encrypted,
        Arc::clone(&state.trust_proxy),
    );
    let res = Response::new();

    let return_503 = state.config.lock().unwrap().return_503_on_closing;
    if state.closing.load(Ordering::SeqCst) && return_503 {
        res.set_status(503);
        res.set_status_text("Service Unavailable");
        res.set_header("connection", "close");
        return build_ntex_response(&res, true, is_head).await;
    }

    let request_result: Result<(), ServerError> = if is_encoded(req.path()) {
        let payload = Arc::new(ServerRequestPayload {
            req: req.clone(),
            res: res.clone(),
        });
        match state
            .ctx
            .events()
            .cascade_async::<ServerRequestEvent, _>(payload, || Box::pin(async { Ok(Ok(())) }))
            .await
        {
            Ok(inner) => inner,
            Err(core_err) => Err(ServerError::from(core_err)),
        }
    } else {
        res.set_status(400);
        Ok(())
    };

    if let Err(err) = request_result {
        let err_state = Arc::clone(&state);
        let err_clone = err.clone();
        let res_clone = res.clone();
        let err_payload = Arc::new(ServerErrorPayload {
            error: err,
            req: req.clone(),
            res: res.clone(),
        });
        let cascade_res = state
            .ctx
            .events()
            .cascade_async::<ServerErrorEvent, _>(err_payload, move || {
                Box::pin(async move {
                    err_state.handle_error(&err_clone, &res_clone);
                    Ok(Ok(()))
                })
            })
            .await;

        match cascade_res {
            Ok(Ok(())) => {}
            Ok(Err(handler_err)) => state.handle_error(&handler_err, &res),
            Err(core_err) => state.handle_error(&ServerError::from(core_err), &res),
        }
    }

    build_ntex_response(&res, false, is_head).await
}

async fn build_ntex_response(res: &Response, force_close: bool, is_head: bool) -> HttpResponse {
    let (status, _status_text, headers, body) = match res.into_parts().await {
        Ok(parts) => parts,
        Err(_) => (
            500,
            String::new(),
            Headers::new(),
            b"Internal Server Error".to_vec(),
        ),
    };

    let status_code = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut builder = HttpResponse::builder(status_code);
    let mut wants_close = force_close;

    for (k, v) in headers.iter() {
        if k.eq_ignore_ascii_case("connection") && v.eq_ignore_ascii_case("close") {
            wants_close = true;
        }
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            builder.header(name, val);
        }
    }

    let mut resp = if body.is_empty() {
        if is_head {
            if let Some(len) = headers
                .get("content-length")
                .and_then(|v| v.parse::<u64>().ok())
            {
                builder.body(ntex::http::body::Body::from_message(
                    ntex::http::body::SizedStream::new(
                        len,
                        futures_util::stream::empty::<
                            Result<ntex::util::Bytes, std::rc::Rc<dyn std::error::Error>>,
                        >(),
                    ),
                ))
            } else {
                builder.body(ntex::http::body::Body::None)
            }
        } else {
            builder.build()
        }
    } else {
        builder.body(body)
    };
    if wants_close {
        resp.head_mut().set_connection_type(ConnectionType::Close);
    }
    resp
}

enum UpgradeAction {
    Accept(oneshot::Sender<Result<ServerWebSocket, ServerError>>),
    Respond(HttpResponseData, oneshot::Sender<()>),
}

async fn handle_upgrade(state: Arc<ServerState>, ntex_req: HttpRequest) {
    let url = ntex_req.uri().path_and_query().as_str().to_owned();
    let method = ntex_req.method().as_str().to_owned();
    let headers = ntex_headers_to_headers(&ntex_req);
    let remote_addr = ntex_req.peer_addr().map(|addr| addr.ip().to_string());
    let encrypted = ntex_req
        .uri()
        .scheme_str()
        .is_some_and(|s| s.eq_ignore_ascii_case("https"));
    let body_limit = state.config.lock().unwrap().body_limit;
    let req = Request::new(method, url, headers, None, body_limit).with_connection_info(
        remote_addr,
        encrypted,
        Arc::clone(&state.trust_proxy),
    );

    let return_503 = state.config.lock().unwrap().return_503_on_closing;
    if state.closing.load(Ordering::SeqCst) && return_503 {
        if let Some((io, _codec)) = ntex_req.head().take_io() {
            let mut resp = HttpResponseData::empty(503).with_status_text("Service Unavailable");
            resp.headers.set("connection", "close");
            write_upgrade_rejection(io, &resp).await;
        }
        return;
    }

    if !is_encoded(req.path()) {
        if let Some((io, _codec)) = ntex_req.head().take_io() {
            write_upgrade_rejection(io, &HttpResponseData::empty(400)).await;
        }
        return;
    }

    // Drive upgrade ownership locally on the ntex worker thread so `accept()` can be `Send + Sync`.
    let (action_tx, mut action_rx) = mpsc::unbounded_channel::<UpgradeAction>();
    let ntex_req_clone = ntex_req.clone();
    ntex::rt::spawn(async move {
        let mut consumed = false;
        while let Some(action) = action_rx.recv().await {
            match action {
                UpgradeAction::Accept(reply) => {
                    if !consumed {
                        consumed = true;
                        let res = accept_ntex_websocket(ntex_req_clone.clone()).await;
                        let _ = reply.send(res);
                    } else {
                        let _ = reply.send(Err(ServerError::internal("upgrade already consumed")));
                    }
                }
                UpgradeAction::Respond(resp, reply) => {
                    if !consumed {
                        if let Some((io, _codec)) = ntex_req_clone.head().take_io() {
                            write_upgrade_rejection(io, &resp).await;
                        }
                    }
                    let _ = reply.send(());
                    break;
                }
            }
        }
    });

    let connection: Arc<Mutex<Option<ServerWebSocket>>> = Arc::new(Mutex::new(None));
    let fallback_response: Arc<Mutex<Option<HttpResponseData>>> = Arc::new(Mutex::new(None));

    let inner_state = Arc::clone(&state);
    let inner_req = req.clone();
    let inner_conn = Arc::clone(&connection);
    let inner_fallback = Arc::clone(&fallback_response);
    let inner_action_tx = action_tx.clone();

    let upgrade_payload = Arc::new(ServerUpgradePayload { req: req.clone() });
    let cascade_result = state
        .ctx
        .events()
        .cascade_async::<ServerUpgradeEvent, _>(upgrade_payload, move || {
            Box::pin(async move {
                let routes = inner_state.ws_routes.read().unwrap().clone();
                for route in routes {
                    let Some(params) =
                        inner_state.check_route(&inner_req, &route.compiled, &route.descriptor)
                    else {
                        continue;
                    };
                    let matched = inner_req.with_match(params, route.descriptor.options.body_limit);
                    let route_for_accept = Arc::clone(&route);
                    let conn_for_accept = Arc::clone(&inner_conn);
                    let tx_for_accept = inner_action_tx.clone();
                    let accept: WsAcceptFn = Arc::new(move || {
                        let route_ref = Arc::clone(&route_for_accept);
                        let conn_ref = Arc::clone(&conn_for_accept);
                        let tx = tx_for_accept.clone();
                        Box::pin(async move {
                            let (reply_tx, reply_rx) = oneshot::channel();
                            tx.send(UpgradeAction::Accept(reply_tx))
                                .map_err(|_| ServerError::internal("upgrade channel closed"))?;
                            let ws = reply_rx
                                .await
                                .map_err(|_| ServerError::internal("upgrade accept cancelled"))??;
                            *conn_ref.lock().unwrap() = Some(ws.clone());
                            route_ref.add_client(ws.clone());
                            let ws_id = ws.id();
                            let route_on_close = Arc::clone(&route_ref);
                            ws.on_close(move |_, _| {
                                route_on_close.remove_client(ws_id);
                            });
                            Ok(ws)
                        })
                    });

                    let Some(ref handler) = route.handler else {
                        if let Err(err) = accept().await {
                            return Ok(Err(err));
                        }
                        return Ok(Ok(None));
                    };

                    match handler(matched, accept).await {
                        Ok(Some(resp)) => {
                            *inner_fallback.lock().unwrap() = Some(resp.clone());
                            return Ok(Ok(Some(resp)));
                        }
                        Ok(None) => {
                            if inner_conn.lock().unwrap().is_none() {
                                let resp = HttpResponseData::empty(500);
                                *inner_fallback.lock().unwrap() = Some(resp.clone());
                                return Ok(Ok(Some(resp)));
                            }
                            return Ok(Ok(None));
                        }
                        Err(err) => return Ok(Err(err)),
                    }
                }

                let resp = HttpResponseData::empty(404);
                *inner_fallback.lock().unwrap() = Some(resp.clone());
                Ok(Ok(Some(resp)))
            })
        })
        .await;

    let outcome: Result<Option<HttpResponseData>, ServerError> = match cascade_result {
        Ok(inner) => inner,
        Err(core_err) => Err(ServerError::from(core_err)),
    };

    let accepted_ws = connection.lock().unwrap().clone();
    match outcome {
        Ok(response) => {
            if accepted_ws.is_none() {
                let final_resp = response
                    .or_else(|| fallback_response.lock().unwrap().take())
                    .unwrap_or_else(|| HttpResponseData::empty(500));
                let (done_tx, done_rx) = oneshot::channel();
                if action_tx
                    .send(UpgradeAction::Respond(final_resp, done_tx))
                    .is_ok()
                {
                    let _ = done_rx.await;
                }
            }
        }
        Err(ServerError::Validation(err)) => {
            if let Some(ws) = accepted_ws {
                ws.close(None, None);
            } else {
                let resp =
                    HttpResponseData::json(422, &serde_json::json!({ "issues": err.issues }))
                        .unwrap_or_else(|_| HttpResponseData::empty(422));
                let (done_tx, done_rx) = oneshot::channel();
                if action_tx
                    .send(UpgradeAction::Respond(resp, done_tx))
                    .is_ok()
                {
                    let _ = done_rx.await;
                }
            }
        }
        Err(err) => {
            state.log_error(&err.to_string());
            if let Some(ws) = accepted_ws {
                ws.close(None, None);
            } else {
                let resp = HttpResponseData::empty(500);
                let (done_tx, done_rx) = oneshot::channel();
                if action_tx
                    .send(UpgradeAction::Respond(resp, done_tx))
                    .is_ok()
                {
                    let _ = done_rx.await;
                }
            }
        }
    }
}

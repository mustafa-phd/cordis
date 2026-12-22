//! Native `ntex::web::HttpServer` implementation of the Cordis `std:server` service.
//!
//! Dispatches all HTTP requests and WebSocket upgrades through a single catch-all
//! `ntex` service into copy-on-write `Arc<RouteIndex<...>>` snapshots scoped to `cordis-core` fibers.

mod dispatch;
mod group;
mod hooks;
mod inject;
mod logging;
mod ntex_adapter;
mod pipeline;
mod routes;
mod routing;
mod state;
mod upgrade;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use cordis_core::lock::lock;
use cordis_core::{Context, CoreError, Disposable, EffectOutput, Service};
use futures_util::future::BoxFuture;
use tokio::sync::Notify;

use crate::error::ServerError;
use crate::health::{HealthIndicatorFn, HealthRegistry};
use crate::inject::{InjectRequest, InjectResponse};
use crate::listen::{BindError, bind_port_range};
use crate::protocol::{ForceCloseConnections, ServerConfig, ServerIntercept};
use crate::route::RouteIndex;
use crate::tls::build_ntex_tls_server_config;
use crate::websocket::WsConfig;

use dispatch::register_default_dispatcher;
use inject::handle_inject_request;
use ntex_adapter::spawn_ntex_server;
use state::{NEXT_SERVER_ID, ServerState};

#[doc(hidden)]
pub use state::CheckedCandidates;
pub(crate) use state::HttpDispatchCandidates;

pub use group::RouteGroup;
pub use hooks::{
    CompiledHooks, ErrorHandler, HttpMiddleware, MethodNotAllowedHandler, NotFoundHandler,
    OnErrorHook, OnResponseHook, OnSendHook, PreHandlerHook, RequestCascadeNext, ResponseHookInfo,
    RouteHooks, RouteNext,
};
pub use logging::{ErrorLogEntry, RequestLogEntry, ServerLogger};
pub use routes::{
    HttpRoute, WsAcceptFn, WsAcceptWithOptionsFn, WsHandler, WsOptionsHandler, WsRoute,
};
pub use state::resolve_worker_count;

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
    fn init_state_and_dispatcher(
        ctx: &Context,
        mut config: ServerConfig,
        bound_port: u16,
    ) -> Result<(Arc<ServerState>, Self), ServerError> {
        if let Some(ref mut public_url) = config.public_url {
            *public_url = trim_trailing_slashes(public_url);
        }

        let worker_count = resolve_worker_count(config.workers);
        let initial_host = config.host.clone();
        let request_id_header = config
            .request_id_header
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);

        let state = Arc::new(ServerState {
            id: NEXT_SERVER_ID.fetch_add(1, Ordering::Relaxed),
            ctx: ctx.use_site(),
            config,
            request_id_header,
            worker_count,
            host: Mutex::new(initial_host),
            port: AtomicU16::new(bound_port),
            closing: AtomicBool::new(false),
            http_routes: Mutex::new(BTreeMap::new()),
            http_index: RwLock::new(Arc::new(RouteIndex::new())),
            http_index_version: AtomicU64::new(1),
            ws_routes: Mutex::new(BTreeMap::new()),
            ws_index: RwLock::new(Arc::new(RouteIndex::new())),
            ws_index_version: AtomicU64::new(1),
            runtime: Mutex::new(None),
            active_requests: AtomicUsize::new(0),
            drain_notify: Notify::new(),
            ws_shutdown: Arc::new(Notify::new()),
            active_heartbeats: Arc::new(AtomicUsize::new(0)),
            health_registry: Arc::new(HealthRegistry::new()),
            not_found_handlers: RwLock::new(Vec::new()),
            method_not_allowed_handlers: RwLock::new(Vec::new()),
            openapi_cache: RwLock::new(None),
        });

        let server = Self {
            state: Arc::clone(&state),
        };

        // Register default route dispatcher on `server/request`.
        register_default_dispatcher(ctx, Arc::clone(&state))?;

        Ok((state, server))
    }

    fn provide_and_attach_shutdown(ctx: &Context, server: &Self) -> Result<(), ServerError> {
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
        Ok(())
    }

    /// Creates a socketless in-memory [`Server`] registered as `"std:server"` on `ctx` without
    /// binding any TCP port or spawning `ntex` worker threads.
    ///
    /// Use [`Server::inject`] to dispatch HTTP requests directly through the full middleware,
    /// routing, compression, error, and hook pipeline in unit and integration tests.
    pub fn new_in_memory(ctx: &Context, config: ServerConfig) -> Result<Self, ServerError> {
        let port = config.port;
        let (_state, server) = Self::init_state_and_dispatcher(ctx, config, port)?;
        Self::provide_and_attach_shutdown(ctx, &server)?;
        Ok(server)
    }

    /// Dispatches an in-memory [`InjectRequest`] directly through the server's HTTP pipeline
    /// without opening a TCP socket or traversing the network stack.
    pub async fn inject(&self, req: InjectRequest) -> InjectResponse {
        handle_inject_request(Arc::clone(&self.state), req).await
    }

    /// Creates a new [`Server`], registers it as `"std:server"` on `ctx`,
    /// binds the TCP listener across `config.port..=config.max_port`,
    /// starts `ntex::web::HttpServer`, and hooks graceful shutdown to `ctx.fiber()`.
    pub async fn start(ctx: &Context, config: ServerConfig) -> Result<Self, ServerError> {
        let ntex_tls_cfg = config
            .tls
            .as_ref()
            .map(build_ntex_tls_server_config)
            .transpose()?;

        let (listener, bound_port) = bind_port_range(&config.host, config.port, config.max_port)
            .map_err(bind_to_server_err)?;
        let worker_count = resolve_worker_count(config.workers);
        let (state, server) = Self::init_state_and_dispatcher(ctx, config, bound_port)?;

        let runtime = spawn_ntex_server(
            Arc::clone(&state),
            listener,
            bound_port,
            worker_count,
            ntex_tls_cfg,
        )
        .await?;

        *lock(&state.runtime) = Some(runtime);

        Self::provide_and_attach_shutdown(ctx, &server)?;

        Ok(server)
    }

    /// Returns the bound host address.
    pub fn host(&self) -> String {
        lock(&self.state.host).clone()
    }

    /// Updates the host (used for testing `public_url` formatting such as IPv6 bracketing).
    pub fn set_host(&self, host: impl Into<String>) {
        *lock(&self.state.host) = host.into();
    }

    /// Returns the bound TCP port.
    pub fn port(&self) -> u16 {
        self.state.port.load(Ordering::SeqCst)
    }

    /// Updates the port (used for testing `public_url` formatting such as port 80/443).
    pub fn set_port(&self, port: u16) {
        self.state.port.store(port, Ordering::SeqCst);
    }

    /// Returns the resolved number of `ntex` worker threads running for this server.
    pub fn workers(&self) -> usize {
        self.state.worker_count
    }

    /// Returns whether the server is currently shutting down.
    pub fn closing(&self) -> bool {
        self.state.closing.load(Ordering::SeqCst)
    }

    /// Returns the active WebSocket runtime configuration (`max_payload` and heartbeat settings).
    pub fn ws_config(&self) -> WsConfig {
        self.state.ws_config()
    }

    /// Returns the number of currently running WebSocket heartbeat tasks.
    pub fn active_heartbeat_tasks(&self) -> usize {
        self.state.active_heartbeats.load(Ordering::SeqCst)
    }

    /// Returns the number of currently active in-flight HTTP requests.
    pub fn active_requests(&self) -> usize {
        self.state.active_requests.load(Ordering::SeqCst)
    }

    /// Registers a fiber-scoped async readiness health indicator for `/readyz`.
    ///
    /// The indicator is automatically unregistered when the owning `ctx` fiber disposes
    /// or when the returned [`Disposable`] is disposed.
    pub fn register_health_indicator<F>(
        &self,
        ctx: &Context,
        name: impl Into<String>,
        check: F,
    ) -> Result<Disposable, CoreError>
    where
        F: Fn() -> BoxFuture<'static, Result<(), String>> + Send + Sync + 'static,
    {
        let indicator_name = name.into();
        let check_fn: HealthIndicatorFn = Arc::new(check);
        let registry = Arc::clone(&self.state.health_registry);
        let label = format!("ctx.std.server.health.{indicator_name}");
        ctx.effect(
            move || {
                let id = registry.register(indicator_name.clone(), Arc::clone(&check_fn));
                let reg_rm = Arc::clone(&registry);
                Ok(EffectOutput::sync(move || {
                    reg_rm.unregister(id);
                    Ok(())
                }))
            },
            Some(&label),
        )
    }

    /// Returns the number of currently registered readiness health indicators.
    pub fn health_indicator_count(&self) -> usize {
        self.state.health_registry.len()
    }

    /// Computes the public URL for `ctx` (including any `std:server` intercept path prefix).
    pub fn public_url_for(&self, ctx: &Context) -> String {
        let intercept = self.resolve_intercept(ctx);
        let path_prefix = intercept.path.as_deref().unwrap_or("");
        if let Some(ref public_url) = self.state.config.public_url {
            return format!("{public_url}{path_prefix}");
        }

        let raw_host = self.host();
        let host = if raw_host == "0.0.0.0" || raw_host == "::" {
            "127.0.0.1".to_owned()
        } else {
            raw_host
        };
        let authority = format_host(&host);
        let port = self.port();
        let root = if self.state.config.tls.is_some() {
            match port {
                443 => format!("https://{authority}"),
                _ => format!("https://{authority}:{port}"),
            }
        } else {
            match port {
                80 => format!("http://{authority}"),
                443 => format!("https://{authority}"),
                _ => format!("http://{authority}:{port}"),
            }
        };
        format!("{root}{path_prefix}")
    }

    /// Computes the public URL for the server's owning context.
    pub fn public_url(&self) -> String {
        self.public_url_for(&self.state.ctx)
    }

    /// Gracefully shuts down the server respecting `force_close_connections` and `close_timeout_ms`.
    pub async fn close(&self) {
        self.state.closing.store(true, Ordering::SeqCst);

        // Close all active WebSocket clients registered on routes and stop heartbeat tasks.
        self.state.ws_shutdown.notify_waiters();
        let ws_routes: Vec<Arc<WsRoute>> = lock(&self.state.ws_routes).values().cloned().collect();
        for route in ws_routes {
            route.close_all_clients();
        }

        let runtime = lock(&self.state.runtime).take();
        let Some(mut rt) = runtime else {
            return;
        };

        let force_mode = self.state.config.force_close_connections;
        let close_timeout_ms = self.state.config.close_timeout_ms;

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

impl Server {
    #[doc(hidden)]
    pub fn request_id_header(&self) -> Option<&str> {
        self.state.request_id_header.as_deref()
    }

    #[doc(hidden)]
    pub fn resolve_request_id(&self, headers: &crate::body::Headers) -> (String, Option<&str>) {
        self.state.resolve_request_id(headers)
    }

    #[doc(hidden)]
    pub fn log_request_lazy(&self, make_entry: impl FnOnce() -> RequestLogEntry) {
        self.state.log_request_lazy(make_entry);
    }

    #[doc(hidden)]
    pub fn set_closing(&self, closing: bool) {
        self.state.closing.store(closing, Ordering::SeqCst);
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

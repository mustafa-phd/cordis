//! Native `ntex::web::HttpServer` implementation of the Cordis `std:server` service.
//!
//! Dispatches all HTTP requests and WebSocket upgrades through a single catch-all
//! `ntex` service into copy-on-write `Arc<RouteIndex<...>>` snapshots scoped to `cordis-core` fibers.

use cordis_core::lock::{lock, read, write};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures_util::future::BoxFuture;
use futures_util::stream::StreamExt;
use ntex::SharedCfg;
use ntex::http::header::{HeaderName, HeaderValue};
use ntex::http::{ConnectionType, HttpServiceConfig, KeepAlive, Method, StatusCode};
use ntex::time::Seconds;
use ntex::web::types::Payload;
use ntex::web::{self, App, HttpRequest, HttpResponse};
use tokio::sync::{Notify, mpsc, oneshot};

use cordis_core::{
    Context, CoreError, Disposable, EffectOutput, EventKey, EventOptions, Service, ValidationError,
};

use crate::body::{
    BodyChunk, BoxByteStream, BoxChunkStream, FinalizedBody, Headers, HttpResponseData,
    NativeFinalizedBody, Request, Response, ResponseBody, generate_request_id,
};
use crate::compression::{
    apply_compression_headers, compress_bytes_async, compress_stream, select_compression,
};
use crate::error::{HttpError, ServerError, default_status_message};
use crate::events::{
    ServerErrorEvent, ServerErrorPayload, ServerRequestEvent, ServerRequestPayload,
    ServerRouteCheckEvent, ServerRouteCheckPayload, ServerRouteRequestEvent,
    ServerRouteRequestPayload, ServerUpgradeEvent, ServerUpgradePayload,
};
use crate::health::{HealthIndicatorFn, HealthRegistry, encode_health_report};
use crate::inject::{InjectRequest, InjectResponse};
use crate::listen::{BindError, bind_port_range};
use crate::openapi::{OpenApiInfo, build_openapi_document_bytes};
use crate::protocol::{
    ErrorFormat, ForceCloseConnections, HealthReport, HealthStatus, ProblemDetails,
    RouteDescriptor, RouteKind, RouteOptions, RoutePatternDescriptor, SecurityHeadersConfig,
    ServerConfig, ServerIntercept, WsAcceptOptions,
};
use crate::route::{CompiledRoute, RouteIndex, RouteParams, RoutePath, is_encoded};
use crate::schema::{CompiledRouteSchema, RouteSchema};
use crate::tls::build_ntex_tls_server_config;
use crate::wasm::{WasmPluginHandler, decode_response_envelope, encode_request_envelope};
use crate::websocket::{
    ServerWebSocket, WsConfig, accept_ntex_websocket_with_shutdown, write_upgrade_rejection,
};

static NEXT_ROUTE_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_SERVER_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_FALLBACK_HANDLER_ID: AtomicU64 = AtomicU64::new(1);

const WS_CLIENT_SHARDS: usize = 16;

type HttpSnapshotCacheSlot = Option<(u64, u64, Arc<RouteIndex<Arc<HttpRoute>>>)>;
type WsSnapshotCacheSlot = Option<(u64, u64, Arc<RouteIndex<Arc<WsRoute>>>)>;

thread_local! {
    static HTTP_INDEX_CACHE: RefCell<HttpSnapshotCacheSlot> = const { RefCell::new(None) };
    static WS_INDEX_CACHE: RefCell<WsSnapshotCacheSlot> = const { RefCell::new(None) };
}

struct CheckedCandidates {
    checked_mask: AtomicU64,
    accepted_mask: AtomicU64,
    overflow: OnceLock<Mutex<Vec<(usize, bool)>>>,
}

impl CheckedCandidates {
    fn new() -> Self {
        Self {
            checked_mask: AtomicU64::new(0),
            accepted_mask: AtomicU64::new(0),
            overflow: OnceLock::new(),
        }
    }

    #[inline]
    fn record(&self, idx: usize, accepted: bool) {
        if idx < 64 {
            let bit = 1u64 << idx;
            if accepted {
                self.accepted_mask.fetch_or(bit, Ordering::Relaxed);
            } else {
                self.accepted_mask.fetch_and(!bit, Ordering::Relaxed);
            }
            self.checked_mask.fetch_or(bit, Ordering::Release);
        } else {
            let mut guard = lock(self.overflow.get_or_init(|| Mutex::new(Vec::new())));
            if let Some((_, existing)) = guard.iter_mut().find(|(i, _)| *i == idx) {
                *existing = accepted;
            } else {
                guard.push((idx, accepted));
            }
        }
    }

    #[inline]
    fn get(&self, idx: usize) -> Option<bool> {
        if idx < 64 {
            let bit = 1u64 << idx;
            if (self.checked_mask.load(Ordering::Acquire) & bit) != 0 {
                Some((self.accepted_mask.load(Ordering::Relaxed) & bit) != 0)
            } else {
                None
            }
        } else {
            self.overflow.get().and_then(|m| {
                lock(m)
                    .iter()
                    .find_map(|&(checked_idx, ok)| (checked_idx == idx).then_some(ok))
            })
        }
    }
}

pub(crate) struct HttpDispatchCandidate {
    route: Arc<HttpRoute>,
    params: Mutex<Option<RouteParams>>,
}

pub(crate) struct HttpDispatchCandidates {
    candidates: Vec<HttpDispatchCandidate>,
    checked: CheckedCandidates,
}

/// Structured metadata emitted upon HTTP request completion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestLogEntry {
    pub req_id: String,
    pub method: String,
    pub path: String,
    pub status: u16,
    pub latency: Duration,
}

/// Structured metadata emitted on 5xx and unexpected server errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorLogEntry {
    pub req_id: String,
    pub method: String,
    pub path: String,
    pub status: u16,
    pub message: String,
}

type RequestLogFn = Arc<dyn Fn(&RequestLogEntry) + Send + Sync + 'static>;
type ErrorLogFn = Arc<dyn Fn(&ErrorLogEntry) + Send + Sync + 'static>;

/// Optional logger service registered under `"std:logger"` for observing server requests and errors.
#[derive(Clone)]
pub struct ServerLogger {
    on_error: Arc<dyn Fn(&str) + Send + Sync + 'static>,
    on_request: Option<RequestLogFn>,
    on_structured_error: Option<ErrorLogFn>,
}

impl ServerLogger {
    /// Creates a new [`ServerLogger`] invoking `on_error` for 5xx and unexpected errors.
    pub fn new<F>(on_error: F) -> Self
    where
        F: Fn(&str) + Send + Sync + 'static,
    {
        Self {
            on_error: Arc::new(on_error),
            on_request: None,
            on_structured_error: None,
        }
    }

    /// Attaches a structured request completion callback receiving `req_id`, `method`, `path`,
    /// `status`, and elapsed `latency`.
    pub fn with_request_logger<F>(mut self, on_request: F) -> Self
    where
        F: Fn(&RequestLogEntry) + Send + Sync + 'static,
    {
        self.on_request = Some(Arc::new(on_request));
        self
    }

    /// Attaches a structured error callback receiving `req_id`, `method`, `path`, `status`,
    /// and `message` on 5xx and unexpected errors.
    pub fn with_error_logger<F>(mut self, on_structured_error: F) -> Self
    where
        F: Fn(&ErrorLogEntry) + Send + Sync + 'static,
    {
        self.on_structured_error = Some(Arc::new(on_structured_error));
        self
    }

    /// Emits a plain error log entry.
    pub fn error(&self, message: &str) {
        (self.on_error)(message);
    }

    /// Emits a structured request completion log entry with elapsed latency.
    pub fn log_request(&self, entry: &RequestLogEntry) {
        if let Some(ref cb) = self.on_request {
            cb(entry);
        }
    }

    /// Emits a structured error log entry and forwards a formatted summary to `on_error`.
    pub fn log_structured_error(&self, entry: &ErrorLogEntry) {
        if let Some(ref cb) = self.on_structured_error {
            cb(entry);
        }
        let formatted = format!(
            "[req_id={}] {} {} ({}): {}",
            entry.req_id, entry.method, entry.path, entry.status, entry.message
        );
        (self.on_error)(&formatted);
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

/// Custom `404 Not Found` fallback handler callback.
pub type NotFoundHandler = Arc<
    dyn Fn(Request, Response) -> BoxFuture<'static, Result<Option<HttpResponseData>, ServerError>>
        + Send
        + Sync
        + 'static,
>;

/// Custom `405 Method Not Allowed` fallback handler callback receiving the allowed HTTP methods.
pub type MethodNotAllowedHandler = Arc<
    dyn Fn(
            Request,
            Response,
            Vec<String>,
        ) -> BoxFuture<'static, Result<Option<HttpResponseData>, ServerError>>
        + Send
        + Sync
        + 'static,
>;

/// Custom error handler callback registered via [`Server::set_error_handler`].
pub type ErrorHandler = Arc<
    dyn Fn(ServerError, Request, Response) -> BoxFuture<'static, Result<(), ServerError>>
        + Send
        + Sync
        + 'static,
>;

/// Scoped `pre_handler` lifecycle hook invoked outer-to-inner after route matching and
/// `server/route-check`, and before schema validation and the route handler.
///
/// Returning `Ok(Some(resp))` or claiming `res` short-circuits the remaining hooks and handler.
pub type PreHandlerHook = Arc<
    dyn Fn(Request, Response) -> BoxFuture<'static, Result<Option<HttpResponseData>, ServerError>>
        + Send
        + Sync
        + 'static,
>;

/// Scoped `on_send` lifecycle hook invoked after the handler produces a response and
/// before `build_ntex_response` compression and wire finalization.
pub type OnSendHook = Arc<
    dyn Fn(Request, Response) -> BoxFuture<'static, Result<(), ServerError>>
        + Send
        + Sync
        + 'static,
>;

/// Metadata passed to scoped `on_response` lifecycle hooks after response finalization.
#[derive(Debug, Clone)]
pub struct ResponseHookInfo {
    pub req_id: String,
    pub method: String,
    pub path: String,
    pub status: u16,
    pub latency: Duration,
    pub route: Option<Arc<RouteDescriptor>>,
}

/// Scoped `on_response` lifecycle hook invoked after response finalization with status and latency.
pub type OnResponseHook =
    Arc<dyn Fn(ResponseHookInfo) -> BoxFuture<'static, ()> + Send + Sync + 'static>;

/// Scoped `on_error` lifecycle hook invoked when a route fails with [`ServerError`].
///
/// If the hook leaves `res` unclaimed, execution falls through to remaining `on_error` hooks
/// and then to `ServerErrorEvent`.
pub type OnErrorHook = Arc<
    dyn Fn(ServerError, Request, Response) -> BoxFuture<'static, Result<(), ServerError>>
        + Send
        + Sync
        + 'static,
>;

/// Builder collecting scoped lifecycle hooks (`pre_handler`, `on_send`, `on_response`, `on_error`)
/// for a [`RouteGroup`] or individual route.
#[derive(Clone, Default)]
pub struct RouteHooks {
    pre_handler: Vec<PreHandlerHook>,
    on_send: Vec<OnSendHook>,
    on_response: Vec<OnResponseHook>,
    on_error: Vec<OnErrorHook>,
}

impl RouteHooks {
    /// Creates an empty [`RouteHooks`] collection.
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends a `pre_handler` hook (runs outer-to-inner; can short-circuit).
    pub fn pre_handler<F>(mut self, hook: F) -> Self
    where
        F: Fn(
                Request,
                Response,
            ) -> BoxFuture<'static, Result<Option<HttpResponseData>, ServerError>>
            + Send
            + Sync
            + 'static,
    {
        self.pre_handler.push(Arc::new(hook));
        self
    }

    /// Appends an `on_send` hook (runs before compression/finalization).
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

    /// Appends an `on_response` hook (runs after response finalization).
    pub fn on_response<F>(mut self, hook: F) -> Self
    where
        F: Fn(ResponseHookInfo) -> BoxFuture<'static, ()> + Send + Sync + 'static,
    {
        self.on_response.push(Arc::new(hook));
        self
    }

    /// Appends an `on_error` hook (runs on route [`ServerError`] before `ServerErrorEvent`).
    pub fn on_error<F>(mut self, hook: F) -> Self
    where
        F: Fn(ServerError, Request, Response) -> BoxFuture<'static, Result<(), ServerError>>
            + Send
            + Sync
            + 'static,
    {
        self.on_error.push(Arc::new(hook));
        self
    }

    /// Appends all hooks from `inner` after `self` (preserving outer-to-inner order).
    pub fn extend_from(&mut self, inner: &RouteHooks) {
        self.pre_handler.extend(inner.pre_handler.iter().cloned());
        self.on_send.extend(inner.on_send.iter().cloned());
        self.on_response.extend(inner.on_response.iter().cloned());
        self.on_error.extend(inner.on_error.iter().cloned());
    }

    /// Returns `true` if no lifecycle hooks are registered.
    pub fn is_empty(&self) -> bool {
        self.pre_handler.is_empty()
            && self.on_send.is_empty()
            && self.on_response.is_empty()
            && self.on_error.is_empty()
    }

    /// Precompiles into `Option<Arc<CompiledHooks>>` (`None` when empty for zero runtime overhead).
    pub fn compile(self) -> Option<Arc<CompiledHooks>> {
        if self.is_empty() {
            None
        } else {
            Some(Arc::new(CompiledHooks {
                pre_handler: self.pre_handler,
                on_send: self.on_send,
                on_response: self.on_response,
                on_error: self.on_error,
            }))
        }
    }
}

/// Immutable precompiled lifecycle hooks stored on [`HttpRoute`] (`O(1)` lookup, zero overhead when `None`).
pub struct CompiledHooks {
    pub(crate) pre_handler: Vec<PreHandlerHook>,
    pub(crate) on_send: Vec<OnSendHook>,
    pub(crate) on_response: Vec<OnResponseHook>,
    pub(crate) on_error: Vec<OnErrorHook>,
}

/// Callback invoked by a WebSocket route handler to accept the upgrade handshake.
pub type WsAcceptFn = Arc<
    dyn Fn() -> BoxFuture<'static, Result<ServerWebSocket, ServerError>> + Send + Sync + 'static,
>;

/// Callback invoked by a WebSocket route handler to accept the upgrade handshake with [`WsAcceptOptions`].
pub type WsAcceptWithOptionsFn = Arc<
    dyn Fn(WsAcceptOptions) -> BoxFuture<'static, Result<ServerWebSocket, ServerError>>
        + Send
        + Sync
        + 'static,
>;

/// WebSocket route handler callback.
pub type WsHandler = Arc<
    dyn Fn(Request, WsAcceptFn) -> BoxFuture<'static, Result<Option<HttpResponseData>, ServerError>>
        + Send
        + Sync
        + 'static,
>;

/// WebSocket route handler callback accepting [`WsAcceptOptions`].
pub type WsOptionsHandler = Arc<
    dyn Fn(
            Request,
            WsAcceptWithOptionsFn,
        ) -> BoxFuture<'static, Result<Option<HttpResponseData>, ServerError>>
        + Send
        + Sync
        + 'static,
>;

/// Registered HTTP route bound to a lowercase method (or `"all"`) and fiber-scoped disposable.
pub struct HttpRoute {
    descriptor: Arc<RouteDescriptor>,
    compiled: CompiledRoute,
    callback: HttpMiddleware,
    hooks: Option<Arc<CompiledHooks>>,
    compiled_schema: Option<Arc<CompiledRouteSchema>>,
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
        if let Some(d) = lock(&self.disposable).take() {
            let _ = d.dispose_sync();
        }
    }
}

enum WsRouteHandler {
    Simple(WsHandler),
    WithOptions(WsOptionsHandler),
}

/// Registered WebSocket route tracking its active connected clients and fiber-scoped disposable.
pub struct WsRoute {
    descriptor: Arc<RouteDescriptor>,
    compiled: CompiledRoute,
    handler: Option<WsRouteHandler>,
    clients: [RwLock<HashMap<u64, ServerWebSocket>>; WS_CLIENT_SHARDS],
    client_count: AtomicUsize,
    disposable: Mutex<Option<Disposable>>,
}

impl WsRoute {
    #[inline]
    fn shard_index(id: u64) -> usize {
        (id as usize) & (WS_CLIENT_SHARDS - 1)
    }

    /// Returns the serializable [`RouteDescriptor`] for this WebSocket route.
    pub fn descriptor(&self) -> &RouteDescriptor {
        &self.descriptor
    }

    /// Returns the [`RoutePatternDescriptor`].
    pub fn pattern(&self) -> &RoutePatternDescriptor {
        self.compiled.pattern()
    }

    /// Returns the number of currently connected WebSocket clients (lock-free).
    pub fn client_count(&self) -> usize {
        self.client_count.load(Ordering::Relaxed)
    }

    /// Returns a snapshot of currently connected [`ServerWebSocket`] clients.
    pub fn clients(&self) -> Vec<ServerWebSocket> {
        let mut out = Vec::with_capacity(self.client_count());
        for shard in &self.clients {
            let guard = read(shard);
            out.extend(guard.values().cloned());
        }
        out
    }

    fn add_client(&self, ws: ServerWebSocket) {
        let id = ws.id();
        let mut guard = write(&self.clients[Self::shard_index(id)]);
        if guard.insert(id, ws).is_none() {
            self.client_count.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn remove_client(&self, id: u64) {
        let mut guard = write(&self.clients[Self::shard_index(id)]);
        if guard.remove(&id).is_some() {
            self.client_count.fetch_sub(1, Ordering::Relaxed);
        }
    }

    fn close_all_clients(&self) {
        let mut clients = Vec::with_capacity(self.client_count());
        for shard in &self.clients {
            let drained = {
                let mut guard = write(shard);
                let map = std::mem::take(&mut *guard);
                let count = map.len();
                if count > 0 {
                    self.client_count.fetch_sub(count, Ordering::Relaxed);
                }
                map
            };
            clients.extend(drained.into_values());
        }
        for ws in clients {
            ws.close(Some(1001), Some("Going Away".to_owned()));
        }
    }

    /// Unregisters this WebSocket route and closes all connected clients (idempotent).
    pub fn dispose(&self) {
        if let Some(d) = lock(&self.disposable).take() {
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
    id: u64,
    ctx: Context,
    config: ServerConfig,
    worker_count: usize,
    host: Mutex<String>,
    port: AtomicU16,
    closing: AtomicBool,
    http_routes: Mutex<BTreeMap<u64, Arc<HttpRoute>>>,
    http_index: RwLock<Arc<RouteIndex<Arc<HttpRoute>>>>,
    http_index_version: AtomicU64,
    ws_routes: Mutex<BTreeMap<u64, Arc<WsRoute>>>,
    ws_index: RwLock<Arc<RouteIndex<Arc<WsRoute>>>>,
    ws_index_version: AtomicU64,
    runtime: Mutex<Option<NtexRuntime>>,
    active_requests: AtomicUsize,
    drain_notify: Notify,
    ws_shutdown: Arc<Notify>,
    active_heartbeats: Arc<AtomicUsize>,
    health_registry: Arc<HealthRegistry>,
    not_found_handlers: RwLock<Vec<(u64, NotFoundHandler)>>,
    method_not_allowed_handlers: RwLock<Vec<(u64, MethodNotAllowedHandler)>>,
    openapi_cache: RwLock<Option<(u64, OpenApiInfo, Vec<u8>)>>,
}

/// Resolves the `ntex` worker count from [`ServerConfig::workers`]:
/// `None` -> `std::thread::available_parallelism()` (fallback `1`), `Some(0)` -> `1`, `Some(n)` -> `n`.
pub fn resolve_worker_count(workers: Option<usize>) -> usize {
    match workers {
        None => std::thread::available_parallelism()
            .map(std::num::NonZeroUsize::get)
            .unwrap_or(1),
        Some(0) => 1,
        Some(n) => n,
    }
}

impl ServerState {
    fn log_request(&self, entry: &RequestLogEntry) {
        if let Some(logger) = self.ctx.get_named::<ServerLogger>("std:logger") {
            logger.log_request(entry);
        }
    }

    fn log_structured_error(&self, entry: &ErrorLogEntry) {
        if let Some(logger) = self.ctx.get_named::<ServerLogger>("std:logger") {
            logger.log_structured_error(entry);
        }
    }

    fn ws_config(&self) -> WsConfig {
        WsConfig {
            max_payload: self.config.max_payload,
            heartbeat_interval_ms: self.config.heartbeat_interval_ms,
            heartbeat_timeout_ms: self.config.heartbeat_timeout_ms,
            ..WsConfig::default()
        }
    }

    fn resolve_request_id(&self, headers: &Headers) -> (String, Option<String>) {
        let header_name = self
            .config
            .request_id_header
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let id = header_name
            .as_deref()
            .and_then(|name| headers.get(name))
            .map(|v| {
                v.chars()
                    .filter(|&c| c != '\r' && c != '\n')
                    .collect::<String>()
            })
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(generate_request_id);
        (id, header_name)
    }

    fn http_snapshot_with_version(&self) -> (u64, Arc<RouteIndex<Arc<HttpRoute>>>) {
        let ver = self.http_index_version.load(Ordering::Acquire);
        if let Some(cached) = HTTP_INDEX_CACHE.with(|cell| {
            let borrow = cell.borrow();
            match borrow.as_ref() {
                Some((sid, cached_ver, idx)) if *sid == self.id && *cached_ver == ver => {
                    Some(Arc::clone(idx))
                }
                _ => None,
            }
        }) {
            return (ver, cached);
        }
        let (actual_ver, idx) = {
            let guard = read(&self.http_index);
            let actual_ver = self.http_index_version.load(Ordering::Acquire);
            (actual_ver, Arc::clone(&guard))
        };
        HTTP_INDEX_CACHE.with(|cell| {
            *cell.borrow_mut() = Some((self.id, actual_ver, Arc::clone(&idx)));
        });
        (actual_ver, idx)
    }

    fn http_snapshot(&self) -> Arc<RouteIndex<Arc<HttpRoute>>> {
        self.http_snapshot_with_version().1
    }

    fn http_dispatch_candidates(&self, req: &Request) -> (u64, Arc<HttpDispatchCandidates>) {
        let ver = self.http_index_version.load(Ordering::Acquire);
        let cache = req.http_dispatch_cache();
        if let Some((cached_server_id, cached_ver, cached_dispatch)) = cache.get()
            && *cached_server_id == self.id
            && *cached_ver == ver
        {
            return (*cached_ver, Arc::clone(cached_dispatch));
        }
        let (actual_ver, snapshot) = self.http_snapshot_with_version();
        let candidates = snapshot
            .match_path(req.path())
            .into_iter()
            .map(|m| HttpDispatchCandidate {
                route: m.route,
                params: Mutex::new(Some(m.params)),
            })
            .collect();
        let dispatch = Arc::new(HttpDispatchCandidates {
            candidates,
            checked: CheckedCandidates::new(),
        });
        let _ = cache.set((self.id, actual_ver, Arc::clone(&dispatch)));
        (actual_ver, dispatch)
    }

    fn ws_snapshot(&self) -> Arc<RouteIndex<Arc<WsRoute>>> {
        let ver = self.ws_index_version.load(Ordering::Acquire);
        if let Some(cached) = WS_INDEX_CACHE.with(|cell| {
            let borrow = cell.borrow();
            match borrow.as_ref() {
                Some((sid, cached_ver, idx)) if *sid == self.id && *cached_ver == ver => {
                    Some(Arc::clone(idx))
                }
                _ => None,
            }
        }) {
            return cached;
        }
        let (actual_ver, idx) = {
            let guard = read(&self.ws_index);
            let actual_ver = self.ws_index_version.load(Ordering::Acquire);
            (actual_ver, Arc::clone(&guard))
        };
        WS_INDEX_CACHE.with(|cell| {
            *cell.borrow_mut() = Some((self.id, actual_ver, Arc::clone(&idx)));
        });
        idx
    }

    fn add_http_route_locked(
        route: &Arc<HttpRoute>,
        index_lock: &RwLock<Arc<RouteIndex<Arc<HttpRoute>>>>,
        version: &AtomicU64,
    ) {
        let mut guard = write(index_lock);
        Arc::make_mut(&mut *guard).add(
            Arc::clone(route),
            &route.compiled,
            route.descriptor.id as usize,
        );
        version.fetch_add(1, Ordering::Release);
    }

    fn remove_http_route_locked(
        route_id: u64,
        index_lock: &RwLock<Arc<RouteIndex<Arc<HttpRoute>>>>,
        version: &AtomicU64,
    ) {
        let mut guard = write(index_lock);
        Arc::make_mut(&mut *guard).remove(route_id as usize);
        version.fetch_add(1, Ordering::Release);
    }

    fn add_ws_route_locked(
        route: &Arc<WsRoute>,
        index_lock: &RwLock<Arc<RouteIndex<Arc<WsRoute>>>>,
        version: &AtomicU64,
    ) {
        let mut guard = write(index_lock);
        Arc::make_mut(&mut *guard).add(
            Arc::clone(route),
            &route.compiled,
            route.descriptor.id as usize,
        );
        version.fetch_add(1, Ordering::Release);
    }

    fn remove_ws_route_locked(
        route_id: u64,
        index_lock: &RwLock<Arc<RouteIndex<Arc<WsRoute>>>>,
        version: &AtomicU64,
    ) {
        let mut guard = write(index_lock);
        Arc::make_mut(&mut *guard).remove(route_id as usize);
        version.fetch_add(1, Ordering::Release);
    }

    fn check_route_params_owned(
        &self,
        req: &Request,
        params: RouteParams,
        descriptor: &Arc<RouteDescriptor>,
    ) -> bool {
        let matched = req.with_match(params, None);
        let payload = ServerRouteCheckPayload {
            req: matched,
            route: Arc::clone(descriptor),
        };
        !matches!(
            self.ctx
                .events()
                .bail::<ServerRouteCheckEvent, bool>(&payload),
            Ok(Some(true))
        )
    }

    fn check_route_params(
        &self,
        req: &Request,
        params: &RouteParams,
        descriptor: &Arc<RouteDescriptor>,
    ) -> bool {
        if !self.ctx.events().has_hooks(ServerRouteCheckEvent::NAME) {
            return true;
        }
        self.check_route_params_owned(req, params.clone(), descriptor)
    }

    fn check_dispatch_candidate(&self, req: &Request, candidate: &HttpDispatchCandidate) -> bool {
        if !self.ctx.events().has_hooks(ServerRouteCheckEvent::NAME) {
            return true;
        }
        let params = lock(&candidate.params)
            .as_ref()
            .cloned()
            .unwrap_or_default();
        self.check_route_params_owned(req, params, &candidate.route.descriptor)
    }

    fn active_not_found_handler(&self) -> Option<NotFoundHandler> {
        read(&self.not_found_handlers)
            .last()
            .map(|(_, h)| Arc::clone(h))
    }

    fn active_method_not_allowed_handler(&self) -> Option<MethodNotAllowedHandler> {
        read(&self.method_not_allowed_handlers)
            .last()
            .map(|(_, h)| Arc::clone(h))
    }

    fn map_error(&self, req: &Request, error: &ServerError) -> (HttpResponseData, u16, String) {
        if self.config.error_format == ErrorFormat::ProblemDetails {
            return self.map_error_problem_details(req, error);
        }

        #[derive(serde::Serialize)]
        struct ValidationErrorBody<'a> {
            issues: &'a [cordis_core::ValidationIssue],
        }

        #[derive(serde::Serialize)]
        struct InternalErrorBody {
            status: u16,
            message: &'static str,
        }

        match error {
            ServerError::Validation(err) => {
                let resp = HttpResponseData::json(
                    422,
                    &ValidationErrorBody {
                        issues: &err.issues,
                    },
                )
                .unwrap_or_else(|_| HttpResponseData::empty(422));
                (resp, 1008, "Policy Violation".to_owned())
            }
            ServerError::Http(err) => {
                if err.status >= 500 {
                    self.log_structured_error(&ErrorLogEntry {
                        req_id: req.id().to_owned(),
                        method: req.method().to_owned(),
                        path: req.path().to_owned(),
                        status: err.status,
                        message: err.to_string(),
                    });
                }
                let mut resp = match err.to_json_bytes() {
                    Ok(body) => {
                        let mut data = HttpResponseData::new(err.status, body);
                        data.headers.set("content-type", "application/json");
                        data
                    }
                    Err(_) => HttpResponseData::empty(err.status),
                };
                if err
                    .headers
                    .iter()
                    .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                {
                    resp.headers.delete("content-type");
                }
                for (k, v) in &err.headers {
                    resp.headers.append(k.clone(), v.clone());
                }
                let ws_code = if err.status >= 500 { 1011 } else { 1008 };
                (resp, ws_code, err.to_string())
            }
            other => {
                self.log_structured_error(&ErrorLogEntry {
                    req_id: req.id().to_owned(),
                    method: req.method().to_owned(),
                    path: req.path().to_owned(),
                    status: 500,
                    message: other.to_string(),
                });
                let resp = HttpResponseData::json(
                    500,
                    &InternalErrorBody {
                        status: 500,
                        message: "Internal Server Error",
                    },
                )
                .unwrap_or_else(|_| HttpResponseData::empty(500));
                (resp, 1011, "Internal Error".to_owned())
            }
        }
    }

    fn map_error_problem_details(
        &self,
        req: &Request,
        error: &ServerError,
    ) -> (HttpResponseData, u16, String) {
        match error {
            ServerError::Validation(err) => {
                let problem = ProblemDetails::new(422, default_status_message(422))
                    .with_detail("Request validation failed")
                    .with_instance(req.path())
                    .with_code("VALIDATION_ERROR")
                    .with_issues(err.issues.clone());
                let resp = HttpResponseData::problem_json(&problem)
                    .unwrap_or_else(|_| HttpResponseData::empty(422));
                (resp, 1008, "Policy Violation".to_owned())
            }
            ServerError::Http(err) => {
                if err.status >= 500 {
                    self.log_structured_error(&ErrorLogEntry {
                        req_id: req.id().to_owned(),
                        method: req.method().to_owned(),
                        path: req.path().to_owned(),
                        status: err.status,
                        message: err.to_string(),
                    });
                }
                let mut problem =
                    ProblemDetails::new(err.status, default_status_message(err.status))
                        .with_instance(req.path());
                // Never leak internal error details on 500 ProblemDetails.
                if err.status != 500 {
                    problem = problem.with_detail(err.message.clone());
                    if let Some(ref code) = err.code {
                        problem = problem.with_code(code.clone());
                    }
                }
                let mut resp = HttpResponseData::problem_json(&problem)
                    .unwrap_or_else(|_| HttpResponseData::empty(err.status));
                if err
                    .headers
                    .iter()
                    .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                {
                    resp.headers.delete("content-type");
                }
                for (k, v) in &err.headers {
                    resp.headers.append(k.clone(), v.clone());
                }
                let ws_code = if err.status >= 500 { 1011 } else { 1008 };
                let ws_reason = if err.status == 500 {
                    "Internal Error".to_owned()
                } else {
                    err.to_string()
                };
                (resp, ws_code, ws_reason)
            }
            other => {
                self.log_structured_error(&ErrorLogEntry {
                    req_id: req.id().to_owned(),
                    method: req.method().to_owned(),
                    path: req.path().to_owned(),
                    status: 500,
                    message: other.to_string(),
                });
                // Never leak internal error details on 500 ProblemDetails.
                let problem =
                    ProblemDetails::new(500, "Internal Server Error").with_instance(req.path());
                let resp = HttpResponseData::problem_json(&problem)
                    .unwrap_or_else(|_| HttpResponseData::empty(500));
                (resp, 1011, "Internal Error".to_owned())
            }
        }
    }

    fn handle_error(&self, req: &Request, error: &ServerError, res: &Response) {
        let (resp, _, _) = self.map_error(req, error);
        if !res.claimed() {
            res.apply(resp);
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

        let state = Arc::new(ServerState {
            id: NEXT_SERVER_ID.fetch_add(1, Ordering::Relaxed),
            ctx: ctx.use_site(),
            config,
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
        let dispatch_state = Arc::clone(&state);
        ctx.events().on_cascade_async::<ServerRequestEvent, _>(
            move |payload, next| {
                let state = Arc::clone(&dispatch_state);
                Box::pin(async move {
                    let (snapshot_version, dispatch) = state.http_dispatch_candidates(&payload.req);
                    let response = match run_http_routes(
                        Arc::clone(&state),
                        Arc::clone(&dispatch),
                        0,
                        false,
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

                    // Compute 404 / 405 Allow / OPTIONS 204 from the single candidate pass
                    // (or fresh snapshot only if routes were mutated mid-request).
                    let mut methods = Vec::<String>::new();
                    let mut seen = BTreeSet::<String>::new();
                    let mut asterisk = false;

                    if state.http_index_version.load(Ordering::Acquire) == snapshot_version {
                        for (idx, candidate) in dispatch.candidates.iter().enumerate() {
                            let accepted = dispatch.checked.get(idx).unwrap_or_else(|| {
                                state.check_dispatch_candidate(&payload.req, candidate)
                            });
                            if !accepted {
                                continue;
                            }
                            let m = candidate.route.method();
                            if m == "all" {
                                asterisk = true;
                                break;
                            }
                            let upper = m.to_ascii_uppercase();
                            let is_get = upper == "GET";
                            if seen.insert(upper.clone()) {
                                methods.push(upper);
                            }
                            if is_get && seen.insert("HEAD".to_owned()) {
                                methods.push("HEAD".to_owned());
                            }
                        }
                    } else {
                        let current_snapshot = state.http_snapshot();
                        let fresh_candidates = current_snapshot.match_path(payload.req.path());
                        for candidate in &fresh_candidates {
                            if !state.check_route_params(
                                &payload.req,
                                &candidate.params,
                                &candidate.route.descriptor,
                            ) {
                                continue;
                            }
                            let m = candidate.route.method();
                            if m == "all" {
                                asterisk = true;
                                break;
                            }
                            let upper = m.to_ascii_uppercase();
                            let is_get = upper == "GET";
                            if seen.insert(upper.clone()) {
                                methods.push(upper);
                            }
                            if is_get && seen.insert("HEAD".to_owned()) {
                                methods.push("HEAD".to_owned());
                            }
                        }
                    }

                    if methods.is_empty() && !asterisk {
                        if let Some(handler) = state.active_not_found_handler() {
                            match handler(payload.req.clone(), payload.res.clone()).await {
                                Ok(Some(resp_data)) => payload.res.apply(resp_data),
                                Ok(None) => {}
                                Err(err) => return Ok(Err(err)),
                            }
                        }
                        if !payload.res.claimed() {
                            if state.config.error_format == ErrorFormat::ProblemDetails {
                                let problem = ProblemDetails::new(404, default_status_message(404))
                                    .with_instance(payload.req.path());
                                if payload.res.problem_json(&problem).is_err() {
                                    payload.res.set_status(404);
                                }
                            } else {
                                payload.res.set_status(404);
                            }
                        }
                    } else {
                        let allow = if asterisk {
                            "*".to_owned()
                        } else {
                            methods.join(", ")
                        };
                        if payload.req.method() == "OPTIONS" {
                            payload.res.set_status(204);
                            payload.res.set_header("allow", allow);
                        } else {
                            payload.res.set_header("allow", allow.clone());
                            if let Some(handler) = state.active_method_not_allowed_handler() {
                                let allowed_list = if asterisk {
                                    vec!["*".to_owned()]
                                } else {
                                    methods
                                };
                                match handler(
                                    payload.req.clone(),
                                    payload.res.clone(),
                                    allowed_list,
                                )
                                .await
                                {
                                    Ok(Some(resp_data)) => payload.res.apply(resp_data),
                                    Ok(None) => {}
                                    Err(err) => return Ok(Err(err)),
                                }
                            }
                            if !payload.res.with_headers(|h| h.has("allow")) {
                                payload.res.set_header("allow", allow);
                            }
                            if !payload.res.claimed() {
                                if state.config.error_format == ErrorFormat::ProblemDetails {
                                    let problem =
                                        ProblemDetails::new(405, default_status_message(405))
                                            .with_instance(payload.req.path());
                                    if payload.res.problem_json(&problem).is_err() {
                                        payload.res.set_status(405);
                                    }
                                } else {
                                    payload.res.set_status(405);
                                }
                            }
                        }
                    }

                    Ok(Ok(()))
                })
            },
            EventOptions::default(),
        )?;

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
                    let keep_alive = if ntex_state.config.keep_alive_ms == 0 {
                        KeepAlive::Disabled
                    } else {
                        KeepAlive::Timeout(ms_to_ntex_seconds(ntex_state.config.keep_alive_ms))
                    };
                    let client_timeout =
                        ms_to_ntex_seconds(ntex_state.config.client_request_timeout_ms);
                    let mut http_cfg = HttpServiceConfig::new()
                        .set_request_target_validation(false)
                        .set_request_target_normalization(false)
                        .set_keepalive(keep_alive)
                        .set_client_timeout(client_timeout);
                    if ntex_state.config.max_header_bytes > 65_535 {
                        http_cfg = http_cfg.set_max_buf_size(
                            ntex_state.config.max_header_bytes.saturating_add(4096),
                        );
                    }
                    let shared_cfg = SharedCfg::new("cordis-server").add(http_cfg);
                    let max_connections = ntex_state.config.max_connections;

                    let state_for_factory = Arc::clone(&ntex_state);
                    let mut server_builder =
                        web::HttpServer::new(async move |_| {
                            let state = Arc::clone(&state_for_factory);
                            let cfg_state = Arc::clone(&state);
                            App::new()
                            .configure(move |cfg| {
                                if cfg_state.config.health.enabled {
                                    let liveness_path =
                                        cfg_state.config.health.liveness_path.trim().to_owned();
                                    let readiness_path =
                                        cfg_state.config.health.readiness_path.trim().to_owned();
                                    if !liveness_path.is_empty() {
                                        let liveness_state = Arc::clone(&cfg_state);
                                        cfg.service(web::resource(liveness_path.clone()).to(
                                            move |req: HttpRequest| {
                                                let state = Arc::clone(&liveness_state);
                                                async move {
                                                    handle_liveness_probe(state, req).await
                                                }
                                            },
                                        ));
                                    }
                                    if !readiness_path.is_empty()
                                        && readiness_path != liveness_path
                                    {
                                        let readiness_state = Arc::clone(&cfg_state);
                                        cfg.service(web::resource(readiness_path).to(
                                            move |req: HttpRequest| {
                                                let state = Arc::clone(&readiness_state);
                                                async move {
                                                    handle_readiness_probe(state, req).await
                                                }
                                            },
                                        ));
                                    }
                                }
                            })
                            .default_service(web::to(move |req: HttpRequest, payload: Payload| {
                                let state = Arc::clone(&state);
                                async move { handle_ntex_request(state, req, payload).await }
                            }))
                        })
                        .workers(worker_count)
                        .disable_signals();
                    if max_connections > 0 {
                        server_builder = server_builder.max_connections(max_connections);
                    }
                    let listen_result = match ntex_tls_cfg.as_ref() {
                        Some(tls_cfg) => server_builder.listen_tls(
                            listener,
                            tls_cfg,
                            ntex::tls::Rustls,
                            shared_cfg,
                        ),
                        None => server_builder.listen(listener, shared_cfg),
                    };
                    let srv = match listen_result {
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

        *lock(&state.runtime) = Some(NtexRuntime {
            server: ntex_server,
            system: ntex_sys,
            thread: Some(thread),
        });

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

    fn apply_intercept(
        &self,
        ctx: &Context,
        method_key: &str,
        path: &RoutePath,
        options: &mut RouteOptions,
    ) -> String {
        let intercept = self.resolve_intercept(ctx);
        let key = format!("{} {}", method_key.to_ascii_uppercase(), path.as_str());
        if let Some(overrides) = intercept.routes.get(&key) {
            options.merge_overrides(overrides);
        }
        intercept.path.unwrap_or_default()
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

    /// Registers an O(1) fiber-scoped custom `404 Not Found` fallback handler.
    ///
    /// If the handler leaves `res` unclaimed, the server falls back to the default `404` response.
    /// Any [`ServerError`] returned by the handler is forwarded to `ServerErrorEvent`.
    pub fn set_not_found_handler<F>(
        &self,
        ctx: &Context,
        handler: F,
    ) -> Result<Disposable, CoreError>
    where
        F: Fn(
                Request,
                Response,
            ) -> BoxFuture<'static, Result<Option<HttpResponseData>, ServerError>>
            + Send
            + Sync
            + 'static,
    {
        let cb: NotFoundHandler = Arc::new(handler);
        let state_add = Arc::clone(&self.state);
        ctx.effect(
            move || {
                let id = NEXT_FALLBACK_HANDLER_ID.fetch_add(1, Ordering::Relaxed);
                write(&state_add.not_found_handlers).push((id, Arc::clone(&cb)));
                let state_rm = Arc::clone(&state_add);
                Ok(EffectOutput::sync(move || {
                    write(&state_rm.not_found_handlers).retain(|(entry_id, _)| *entry_id != id);
                    Ok(())
                }))
            },
            Some("ctx.std.server.not_found"),
        )
    }

    /// Registers an O(1) fiber-scoped custom `405 Method Not Allowed` fallback handler
    /// receiving `(req, res, allowed_methods)`.
    ///
    /// `OPTIONS` requests continue to return `204` with `Allow`. If the handler leaves `res`
    /// unclaimed, the server falls back to the default `405` response (preserving `Allow`).
    /// Any [`ServerError`] returned by the handler is forwarded to `ServerErrorEvent`.
    pub fn set_method_not_allowed_handler<F>(
        &self,
        ctx: &Context,
        handler: F,
    ) -> Result<Disposable, CoreError>
    where
        F: Fn(
                Request,
                Response,
                Vec<String>,
            ) -> BoxFuture<'static, Result<Option<HttpResponseData>, ServerError>>
            + Send
            + Sync
            + 'static,
    {
        let cb: MethodNotAllowedHandler = Arc::new(handler);
        let state_add = Arc::clone(&self.state);
        ctx.effect(
            move || {
                let id = NEXT_FALLBACK_HANDLER_ID.fetch_add(1, Ordering::Relaxed);
                write(&state_add.method_not_allowed_handlers).push((id, Arc::clone(&cb)));
                let state_rm = Arc::clone(&state_add);
                Ok(EffectOutput::sync(move || {
                    write(&state_rm.method_not_allowed_handlers)
                        .retain(|(entry_id, _)| *entry_id != id);
                    Ok(())
                }))
            },
            Some("ctx.std.server.method_not_allowed"),
        )
    }

    /// Registers a fiber-scoped custom error handler wrapping [`ServerErrorEvent`] with
    /// [`EventOptions::prepend`].
    ///
    /// If the handler claims `res`, error handling completes; otherwise execution delegates
    /// to the next error listener / default error mapper.
    pub fn set_error_handler<F>(&self, ctx: &Context, handler: F) -> Result<Disposable, CoreError>
    where
        F: Fn(ServerError, Request, Response) -> BoxFuture<'static, Result<(), ServerError>>
            + Send
            + Sync
            + 'static,
    {
        let cb: ErrorHandler = Arc::new(handler);
        ctx.events().on_cascade_async::<ServerErrorEvent, _>(
            move |payload, next| {
                let cb = Arc::clone(&cb);
                Box::pin(async move {
                    match cb(
                        payload.error.clone(),
                        payload.req.clone(),
                        payload.res.clone(),
                    )
                    .await
                    {
                        Ok(()) => {
                            if payload.res.claimed() {
                                Ok(Ok(()))
                            } else {
                                next().await
                            }
                        }
                        Err(err) => Ok(Err(err)),
                    }
                })
            },
            EventOptions::prepend(),
        )
    }

    /// Creates a context-bound [`RouteGroup`] rooted at `prefix`.
    ///
    /// Routes registered on the group (or any nested sub-group) inherit the group's prefix,
    /// [`RouteOptions`], and scoped lifecycle hooks, and automatically dispose with `ctx`.
    pub fn group(&self, ctx: &Context, prefix: impl Into<String>) -> RouteGroup {
        RouteGroup {
            server: self.clone(),
            ctx: ctx.clone(),
            prefix: normalize_group_prefix(&prefix.into()),
            options: RouteOptions::new(),
            hooks: RouteHooks::new(),
        }
    }

    /// Registers an HTTP route for `method` (`"all"`, `"get"`, `"post"`, etc.) scoped to `ctx`.
    pub fn register_http(
        &self,
        ctx: &Context,
        method: &str,
        path: impl Into<RoutePath>,
        callback: HttpMiddleware,
        options: RouteOptions,
    ) -> Result<Arc<HttpRoute>, ServerError> {
        self.register_http_with_hooks(ctx, method, path, callback, options, RouteHooks::new())
    }

    /// Registers an HTTP route with scoped lifecycle hooks (`pre_handler`, `on_send`,
    /// `on_response`, `on_error`) precompiled onto [`HttpRoute`].
    pub fn register_http_with_hooks(
        &self,
        ctx: &Context,
        method: &str,
        path: impl Into<RoutePath>,
        callback: HttpMiddleware,
        mut options: RouteOptions,
        hooks: RouteHooks,
    ) -> Result<Arc<HttpRoute>, ServerError> {
        let method_lower = method.to_ascii_lowercase();
        let path = path.into();
        let prefix = self.apply_intercept(ctx, &method_lower, &path, &mut options);
        let compiled = CompiledRoute::compile(&path, &prefix)?;
        let compiled_schema = options
            .schema
            .as_ref()
            .map(CompiledRouteSchema::compile)
            .filter(|s| !s.is_empty())
            .map(Arc::new);
        let compiled_hooks = hooks.compile();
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
            hooks: compiled_hooks,
            compiled_schema,
            disposable: Mutex::new(None),
        });

        let state_add = Arc::clone(&self.state);
        let route_add = Arc::clone(&route);
        let label = format!("ctx.std.server.{method_lower}");
        let disposable = ctx.effect(
            move || {
                {
                    let mut routes = lock(&state_add.http_routes);
                    routes.insert(route_add.descriptor.id, Arc::clone(&route_add));
                    ServerState::add_http_route_locked(
                        &route_add,
                        &state_add.http_index,
                        &state_add.http_index_version,
                    );
                }
                let state_rm = Arc::clone(&state_add);
                let rm_id = route_add.descriptor.id;
                Ok(EffectOutput::sync(move || {
                    let mut routes = lock(&state_rm.http_routes);
                    if routes.remove(&rm_id).is_some() {
                        ServerState::remove_http_route_locked(
                            rm_id,
                            &state_rm.http_index,
                            &state_rm.http_index_version,
                        );
                    }
                    Ok(())
                }))
            },
            Some(&label),
        )?;

        *lock(&route.disposable) = Some(disposable);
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
    /// returning its [`RouteDescriptor`] without cloning [`RouteOptions`].
    ///
    /// For `HEAD` requests, explicit `HEAD` and `ALL` routes take precedence over `GET` routes;
    /// if no explicit `HEAD`/`ALL` route matches, falls back to matching `GET` routes.
    pub fn match_http_route(&self, req: &Request, method: &str) -> Option<Arc<RouteDescriptor>> {
        let (_, dispatch) = self.state.http_dispatch_candidates(req);
        for (idx, candidate) in dispatch.candidates.iter().enumerate() {
            let route_method = candidate.route.method();
            if route_method != "all" && !method.eq_ignore_ascii_case(route_method) {
                continue;
            }
            let accepted = match dispatch.checked.get(idx) {
                Some(cached) => cached,
                None => {
                    let ok = self.state.check_dispatch_candidate(req, candidate);
                    dispatch.checked.record(idx, ok);
                    ok
                }
            };
            if accepted {
                return Some(Arc::clone(&candidate.route.descriptor));
            }
        }
        if method.eq_ignore_ascii_case("HEAD") {
            for (idx, candidate) in dispatch.candidates.iter().enumerate() {
                if candidate.route.method() != "get" {
                    continue;
                }
                let accepted = match dispatch.checked.get(idx) {
                    Some(cached) => cached,
                    None => {
                        let ok = self.state.check_dispatch_candidate(req, candidate);
                        dispatch.checked.record(idx, ok);
                        ok
                    }
                };
                if accepted {
                    return Some(Arc::clone(&candidate.route.descriptor));
                }
            }
        }
        None
    }

    /// Finds the first registered HTTP route matching `method` (or `"all"`) and `req`,
    /// returning its merged [`RouteOptions`] if matched.
    pub fn match_http_route_options(&self, req: &Request, method: &str) -> Option<RouteOptions> {
        self.match_http_route(req, method)
            .map(|descriptor| descriptor.options.clone())
    }

    /// Returns snapshots of all active HTTP [`RouteDescriptor`]s in registration order.
    pub fn http_routes(&self) -> Vec<RouteDescriptor> {
        lock(&self.state.http_routes)
            .values()
            .map(|r| (*r.descriptor).clone())
            .collect()
    }

    /// Returns snapshots of all active WebSocket [`RouteDescriptor`]s in registration order.
    pub fn ws_routes(&self) -> Vec<RouteDescriptor> {
        lock(&self.state.ws_routes)
            .values()
            .map(|r| (*r.descriptor).clone())
            .collect()
    }

    /// Returns snapshots of all active HTTP and WebSocket [`RouteDescriptor`]s sorted by
    /// registration `id` for global deterministic order.
    pub fn routes(&self) -> Vec<RouteDescriptor> {
        let mut all = self.http_routes();
        all.extend(self.ws_routes());
        all.sort_by_key(|d| d.id);
        all
    }

    /// Returns `true` if any active HTTP route matches `method` (case-insensitively, or `"all"`;
    /// `HEAD` also falls back to `"get"`) and `path` (stripping any `?query` or `#fragment`),
    /// using O(1)/O(segments) `RouteIndex` lookups without triggering `server/route-check` events.
    pub fn has_route(&self, method: &str, path: &str) -> bool {
        let pathname = strip_query_and_fragment(path);
        let is_head = method.eq_ignore_ascii_case("HEAD");
        let snapshot = self.state.http_snapshot();
        for candidate in snapshot.match_path(pathname) {
            let route_method = candidate.route.method();
            if route_method == "all"
                || method.eq_ignore_ascii_case(route_method)
                || (is_head && route_method == "get")
            {
                return true;
            }
        }
        false
    }

    /// Returns `true` if any active WebSocket route matches `path` (stripping any `?query` or
    /// `#fragment`), using O(1)/O(segments) `RouteIndex` lookups without triggering
    /// `server/route-check` events.
    pub fn has_ws_route(&self, path: &str) -> bool {
        let pathname = strip_query_and_fragment(path);
        let snapshot = self.state.ws_snapshot();
        !snapshot.match_path(pathname).is_empty()
    }

    /// Formats all active HTTP and WebSocket routes in deterministic registration order,
    /// including each route's uppercase method (or `WS`), `full_pattern`, and scoped `prefix`.
    pub fn print_routes(&self) -> String {
        let routes = self.routes();
        if routes.is_empty() {
            return String::new();
        }
        let mut lines = Vec::with_capacity(routes.len());
        for desc in routes {
            let method = match &desc.kind {
                RouteKind::Http { method } => method.to_ascii_uppercase(),
                RouteKind::Ws => "WS".to_owned(),
            };
            let RoutePatternDescriptor::Pattern {
                prefix,
                full_pattern,
                ..
            } = &desc.pattern;
            if prefix.is_empty() {
                lines.push(format!("{method} {full_pattern}"));
            } else {
                lines.push(format!("{method} {full_pattern} (prefix: {prefix})"));
            }
        }
        lines.join("\n")
    }

    /// Generates (or returns cached) OpenAPI 3.1.0 JSON bytes for all active non-hidden HTTP routes.
    ///
    /// The serialized document is cached behind `http_index_version` and automatically
    /// invalidated whenever routes are added or disposed.
    pub fn openapi_document(&self, info: &OpenApiInfo) -> Result<Vec<u8>, ServerError> {
        let ver = self.state.http_index_version.load(Ordering::Acquire);
        {
            let guard = read(&self.state.openapi_cache);
            if let Some((cached_ver, cached_info, cached_bytes)) = guard.as_ref()
                && *cached_ver == ver
                && cached_info == info
            {
                return Ok(cached_bytes.clone());
            }
        }
        let routes = self.http_routes();
        let actual_ver = self.state.http_index_version.load(Ordering::Acquire);
        let bytes = build_openapi_document_bytes(info, &routes)
            .map_err(|err| ServerError::internal(format!("openapi encode failed: {err}")))?;
        {
            let mut guard = write(&self.state.openapi_cache);
            *guard = Some((actual_ver, info.clone(), bytes.clone()));
        }
        Ok(bytes)
    }

    /// Mounts a hidden `GET` endpoint at `path` serving the cached OpenAPI 3.1.0 JSON document
    /// with `content-type: application/json`.
    pub fn mount_openapi(
        &self,
        ctx: &Context,
        path: impl Into<RoutePath>,
        info: OpenApiInfo,
    ) -> Result<Arc<HttpRoute>, ServerError> {
        let server = self.clone();
        let cb: HttpMiddleware = Arc::new(move |_req, _res, _next| {
            let server = server.clone();
            let info = info.clone();
            Box::pin(async move {
                let bytes = server.openapi_document(&info)?;
                let mut resp = HttpResponseData::new(200, bytes);
                resp.headers.set("content-type", "application/json");
                Ok(Some(resp))
            })
        });
        let options = RouteOptions::new().with_schema(RouteSchema::new().hidden(true));
        self.get(ctx, path, cb, options)
    }

    /// Registers a WASM-only plugin route communicating exclusively via `postcard`-encoded
    /// [`crate::protocol::HttpRequestEnvelope`] and [`crate::protocol::HttpResponseEnvelope`].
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
                let res_bytes = handler(req_bytes).await?;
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
        self.register_ws_inner(ctx, path, handler.map(WsRouteHandler::Simple), options)
    }

    /// Registers a WebSocket route scoped to `ctx` whose handler can pass [`WsAcceptOptions`]
    /// (`protocol` negotiation and sanitized custom response headers) when accepting upgrades.
    pub fn ws_with_options(
        &self,
        ctx: &Context,
        path: impl Into<RoutePath>,
        handler: WsOptionsHandler,
        options: RouteOptions,
    ) -> Result<Arc<WsRoute>, ServerError> {
        self.register_ws_inner(
            ctx,
            path,
            Some(WsRouteHandler::WithOptions(handler)),
            options,
        )
    }

    fn register_ws_inner(
        &self,
        ctx: &Context,
        path: impl Into<RoutePath>,
        handler: Option<WsRouteHandler>,
        mut options: RouteOptions,
    ) -> Result<Arc<WsRoute>, ServerError> {
        let path = path.into();
        let prefix = self.apply_intercept(ctx, "ws", &path, &mut options);
        let compiled = CompiledRoute::compile(&path, &prefix)?;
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
            clients: std::array::from_fn(|_| RwLock::new(HashMap::new())),
            client_count: AtomicUsize::new(0),
            disposable: Mutex::new(None),
        });

        let state_add = Arc::clone(&self.state);
        let route_add = Arc::clone(&route);
        let disposable = ctx.effect(
            move || {
                {
                    let mut routes = lock(&state_add.ws_routes);
                    routes.insert(route_add.descriptor.id, Arc::clone(&route_add));
                    ServerState::add_ws_route_locked(
                        &route_add,
                        &state_add.ws_index,
                        &state_add.ws_index_version,
                    );
                }
                let state_rm = Arc::clone(&state_add);
                let route_rm = Arc::clone(&route_add);
                Ok(EffectOutput::sync(move || {
                    {
                        let mut routes = lock(&state_rm.ws_routes);
                        if routes.remove(&route_rm.descriptor.id).is_some() {
                            ServerState::remove_ws_route_locked(
                                route_rm.descriptor.id,
                                &state_rm.ws_index,
                                &state_rm.ws_index_version,
                            );
                        }
                    }
                    route_rm.close_all_clients();
                    Ok(())
                }))
            },
            Some("ctx.std.server.ws"),
        )?;

        *lock(&route.disposable) = Some(disposable);
        Ok(route)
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

/// Context-bound scoped route group supporting nested sub-groups, inherited [`RouteOptions`],
/// and scoped lifecycle hooks (`pre_handler`, `on_send`, `on_response`, `on_error`).
#[derive(Clone)]
pub struct RouteGroup {
    server: Server,
    ctx: Context,
    prefix: String,
    options: RouteOptions,
    hooks: RouteHooks,
}

impl RouteGroup {
    /// Returns the accumulated path prefix for this group.
    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    /// Creates a nested child [`RouteGroup`] inheriting this group's prefix, options, and hooks.
    pub fn group(&self, sub_prefix: impl Into<String>) -> RouteGroup {
        RouteGroup {
            server: self.server.clone(),
            ctx: self.ctx.clone(),
            prefix: join_route_prefix(&self.prefix, &sub_prefix.into()),
            options: self.options.clone(),
            hooks: self.hooks.clone(),
        }
    }

    /// Merges inherited [`RouteOptions`] onto this group.
    pub fn with_options(mut self, options: RouteOptions) -> Self {
        self.options.merge_overrides(&options);
        self
    }

    /// Appends a scoped `pre_handler` hook to this group (runs outer-to-inner; can short-circuit).
    pub fn pre_handler<F>(mut self, hook: F) -> Self
    where
        F: Fn(
                Request,
                Response,
            ) -> BoxFuture<'static, Result<Option<HttpResponseData>, ServerError>>
            + Send
            + Sync
            + 'static,
    {
        self.hooks = self.hooks.pre_handler(hook);
        self
    }

    /// Appends a scoped `on_send` hook to this group (runs before compression/finalization).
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

    /// Appends a scoped `on_response` hook to this group (runs after response finalization).
    pub fn on_response<F>(mut self, hook: F) -> Self
    where
        F: Fn(ResponseHookInfo) -> BoxFuture<'static, ()> + Send + Sync + 'static,
    {
        self.hooks = self.hooks.on_response(hook);
        self
    }

    /// Appends a scoped `on_error` hook to this group (runs on [`ServerError`] before `ServerErrorEvent`).
    pub fn on_error<F>(mut self, hook: F) -> Self
    where
        F: Fn(ServerError, Request, Response) -> BoxFuture<'static, Result<(), ServerError>>
            + Send
            + Sync
            + 'static,
    {
        self.hooks = self.hooks.on_error(hook);
        self
    }

    /// Appends a [`RouteHooks`] bundle onto this group.
    pub fn with_hooks(mut self, hooks: RouteHooks) -> Self {
        self.hooks.extend_from(&hooks);
        self
    }

    /// Registers an HTTP route under this group's prefix, inherited options, and lifecycle hooks.
    pub fn register_http(
        &self,
        method: &str,
        path: impl Into<RoutePath>,
        callback: HttpMiddleware,
        options: RouteOptions,
    ) -> Result<Arc<HttpRoute>, ServerError> {
        self.register_http_with_hooks(method, path, callback, options, RouteHooks::new())
    }

    /// Registers an HTTP route under this group with additional per-route [`RouteHooks`].
    pub fn register_http_with_hooks(
        &self,
        method: &str,
        path: impl Into<RoutePath>,
        callback: HttpMiddleware,
        options: RouteOptions,
        route_hooks: RouteHooks,
    ) -> Result<Arc<HttpRoute>, ServerError> {
        let path = path.into();
        let full_path = join_route_prefix(&self.prefix, path.as_str());
        let mut merged_options = self.options.clone();
        merged_options.merge_overrides(&options);
        let mut merged_hooks = self.hooks.clone();
        merged_hooks.extend_from(&route_hooks);
        self.server.register_http_with_hooks(
            &self.ctx,
            method,
            full_path,
            callback,
            merged_options,
            merged_hooks,
        )
    }

    /// Registers an `"all"` HTTP route in this group.
    pub fn all(
        &self,
        path: impl Into<RoutePath>,
        callback: HttpMiddleware,
        options: RouteOptions,
    ) -> Result<Arc<HttpRoute>, ServerError> {
        self.register_http("all", path, callback, options)
    }

    /// Registers a `GET` HTTP route in this group.
    pub fn get(
        &self,
        path: impl Into<RoutePath>,
        callback: HttpMiddleware,
        options: RouteOptions,
    ) -> Result<Arc<HttpRoute>, ServerError> {
        self.register_http("get", path, callback, options)
    }

    /// Registers a `POST` HTTP route in this group.
    pub fn post(
        &self,
        path: impl Into<RoutePath>,
        callback: HttpMiddleware,
        options: RouteOptions,
    ) -> Result<Arc<HttpRoute>, ServerError> {
        self.register_http("post", path, callback, options)
    }

    /// Registers a `PUT` HTTP route in this group.
    pub fn put(
        &self,
        path: impl Into<RoutePath>,
        callback: HttpMiddleware,
        options: RouteOptions,
    ) -> Result<Arc<HttpRoute>, ServerError> {
        self.register_http("put", path, callback, options)
    }

    /// Registers a `PATCH` HTTP route in this group.
    pub fn patch(
        &self,
        path: impl Into<RoutePath>,
        callback: HttpMiddleware,
        options: RouteOptions,
    ) -> Result<Arc<HttpRoute>, ServerError> {
        self.register_http("patch", path, callback, options)
    }

    /// Registers a `DELETE` HTTP route in this group.
    pub fn delete(
        &self,
        path: impl Into<RoutePath>,
        callback: HttpMiddleware,
        options: RouteOptions,
    ) -> Result<Arc<HttpRoute>, ServerError> {
        self.register_http("delete", path, callback, options)
    }

    /// Registers a `HEAD` HTTP route in this group.
    pub fn head(
        &self,
        path: impl Into<RoutePath>,
        callback: HttpMiddleware,
        options: RouteOptions,
    ) -> Result<Arc<HttpRoute>, ServerError> {
        self.register_http("head", path, callback, options)
    }

    /// Registers an `OPTIONS` HTTP route in this group.
    pub fn options(
        &self,
        path: impl Into<RoutePath>,
        callback: HttpMiddleware,
        options: RouteOptions,
    ) -> Result<Arc<HttpRoute>, ServerError> {
        self.register_http("options", path, callback, options)
    }

    /// Registers a WASM-only plugin route under this group's prefix, inherited options, and hooks.
    pub fn register_wasm_route(
        &self,
        method: &str,
        path: impl Into<RoutePath>,
        handler: WasmPluginHandler,
        options: RouteOptions,
    ) -> Result<Arc<HttpRoute>, ServerError> {
        let cb: HttpMiddleware = Arc::new(move |req, _res, _next| {
            let handler = Arc::clone(&handler);
            Box::pin(async move {
                let req_bytes = encode_request_envelope(&req).await?;
                let res_bytes = handler(req_bytes).await?;
                let resp = decode_response_envelope(&res_bytes)?;
                Ok(Some(resp))
            })
        });
        self.register_http(method, path, cb, options)
    }

    /// Registers a WebSocket route under this group's prefix and inherited options.
    pub fn ws(
        &self,
        path: impl Into<RoutePath>,
        handler: Option<WsHandler>,
        options: RouteOptions,
    ) -> Result<Arc<WsRoute>, ServerError> {
        let path = path.into();
        let full_path = join_route_prefix(&self.prefix, path.as_str());
        let mut merged_options = self.options.clone();
        merged_options.merge_overrides(&options);
        self.server
            .ws(&self.ctx, full_path, handler, merged_options)
    }

    /// Registers a WebSocket route with [`WsAcceptOptions`] under this group's prefix and inherited options.
    pub fn ws_with_options(
        &self,
        path: impl Into<RoutePath>,
        handler: WsOptionsHandler,
        options: RouteOptions,
    ) -> Result<Arc<WsRoute>, ServerError> {
        let path = path.into();
        let full_path = join_route_prefix(&self.prefix, path.as_str());
        let mut merged_options = self.options.clone();
        merged_options.merge_overrides(&options);
        self.server
            .ws_with_options(&self.ctx, full_path, handler, merged_options)
    }
}

fn normalize_group_prefix(prefix: &str) -> String {
    let trimmed = prefix.trim();
    if trimmed.is_empty() || trimmed == "/" {
        return String::new();
    }
    let without_trailing = trimmed.trim_end_matches('/');
    if without_trailing.starts_with('/') {
        without_trailing.to_owned()
    } else {
        format!("/{without_trailing}")
    }
}

fn join_route_prefix(prefix: &str, path: &str) -> String {
    let base = normalize_group_prefix(prefix);
    let trimmed_path = path.trim();
    if base.is_empty() {
        return if trimmed_path.is_empty() {
            "/".to_owned()
        } else if trimmed_path.starts_with('/') {
            trimmed_path.to_owned()
        } else {
            format!("/{trimmed_path}")
        };
    }
    if trimmed_path.is_empty() || trimmed_path == "/" {
        return base;
    }
    if trimmed_path.starts_with('/') {
        format!("{base}{trimmed_path}")
    } else {
        format!("{base}/{trimmed_path}")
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

fn strip_query_and_fragment(path: &str) -> &str {
    path.split(['?', '#']).next().unwrap_or(path)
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
    dispatch: Arc<HttpDispatchCandidates>,
    index: usize,
    head_fallback: bool,
    req: Request,
    res: Response,
    outer_next: RequestCascadeNext,
) -> BoxFuture<'static, Result<Option<HttpResponseData>, ServerError>> {
    Box::pin(async move {
        for i in index..dispatch.candidates.len() {
            let candidate = &dispatch.candidates[i];
            let route = Arc::clone(&candidate.route);
            let method = route.method();
            let method_matches = if head_fallback {
                method == "get"
            } else {
                method == "all" || req.method().eq_ignore_ascii_case(method)
            };
            if !method_matches {
                continue;
            }
            let accepted = match dispatch.checked.get(i) {
                Some(cached) => cached,
                None => {
                    let ok = state.check_dispatch_candidate(&req, candidate);
                    dispatch.checked.record(i, ok);
                    ok
                }
            };
            if !accepted {
                continue;
            }
            let params = lock(&candidate.params).take().unwrap_or_default();
            let matched = req.with_match(params, route.options().body_limit);
            if let Some(ref comp) = route.options().compression {
                res.apply_compression_override(comp);
            }
            res.set_matched_route(Arc::clone(&route.descriptor));
            res.set_matched_hooks(route.hooks.clone());

            // 1. Scoped `pre_handler` lifecycle hooks (outer-to-inner; can short-circuit).
            if let Some(ref hooks) = route.hooks {
                for hook in &hooks.pre_handler {
                    if let Some(resp_data) = hook(matched.clone(), res.clone()).await? {
                        return Ok(Some(resp_data));
                    }
                    if res.claimed() {
                        return Ok(None);
                    }
                }
            }

            // 2. Enforce `Content-Length` body limit before schema JSON parsing or handler invocation.
            matched.check_content_length()?;

            // 3. Pre-handler declarative route schema validation & scalar coercion (zero-regex).
            if let Some(ref schema) = route.compiled_schema {
                let mut issues = Vec::new();
                schema.validate_non_body_into(&matched, &mut issues);
                if schema.has_body_schema() {
                    let body_bytes = matched.read_and_cache_bytes().await?;
                    schema
                        .validate_body_bytes_into(&body_bytes, &mut issues)
                        .map_err(|_| HttpError::invalid_json())?;
                }
                if !issues.is_empty() {
                    return Err(ServerError::Validation(ValidationError::with_prefix(
                        issues,
                        "request validation failed",
                    )));
                }
            }

            let next_state = Arc::clone(&state);
            let next_dispatch = Arc::clone(&dispatch);
            let next_req = req.clone();
            let next_res = res.clone();
            let next_outer = Arc::clone(&outer_next);
            let route_next: RouteNext = Arc::new(move || {
                run_http_routes(
                    Arc::clone(&next_state),
                    Arc::clone(&next_dispatch),
                    i + 1,
                    head_fallback,
                    next_req.clone(),
                    next_res.clone(),
                    Arc::clone(&next_outer),
                )
            });

            if !state.ctx.events().has_hooks(ServerRouteRequestEvent::NAME) {
                return (route.callback)(matched, res, route_next).await;
            }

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

        if !head_fallback && req.method().eq_ignore_ascii_case("HEAD") {
            return run_http_routes(state, dispatch, 0, true, req, res, outer_next).await;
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

fn spawn_payload_pump(mut payload: Payload, tx: mpsc::Sender<Result<BodyChunk, ServerError>>) {
    ntex::rt::spawn(async move {
        while let Some(chunk_res) = payload.next().await {
            let item = match chunk_res {
                Ok(bytes) => Ok(BodyChunk::Ntex(bytes)),
                Err(err) => Err(ServerError::internal(format!("payload read error: {err}"))),
            };
            if tx.send(item).await.is_err() {
                // Consumer dropped the stream (e.g. bodyLimit exceeded); abort remaining reads.
                break;
            }
        }
    });
}

async fn drive_with_lazy_payload<F, T>(
    payload: Payload,
    demand_rx: oneshot::Receiver<mpsc::Sender<Result<BodyChunk, ServerError>>>,
    fut: F,
) -> T
where
    F: std::future::Future<Output = T>,
{
    let mut fut = std::pin::pin!(fut);
    let mut demand_rx = Some(demand_rx);
    let mut payload = Some(payload);

    std::future::poll_fn(|cx| {
        if let Some(rx) = demand_rx.as_mut()
            && let std::task::Poll::Ready(res) = std::pin::Pin::new(rx).poll(cx)
        {
            demand_rx = None;
            if let (Ok(tx), Some(p)) = (res, payload.take()) {
                spawn_payload_pump(p, tx);
            }
        }
        let poll = fut.as_mut().poll(cx);
        if poll.is_ready() {
            return poll;
        }
        if let Some(rx) = demand_rx.as_mut()
            && let std::task::Poll::Ready(res) = std::pin::Pin::new(rx).poll(cx)
        {
            demand_rx = None;
            if let (Ok(tx), Some(p)) = (res, payload.take()) {
                spawn_payload_pump(p, tx);
            }
        }
        std::task::Poll::Pending
    })
    .await
}

fn is_bodyless_request(payload: &Payload, headers: &Headers) -> bool {
    if matches!(payload.0, ntex::http::Payload::None) {
        return true;
    }
    if headers.has("transfer-encoding") {
        return false;
    }
    match headers.get("content-length") {
        None => true,
        Some(v) => v.trim() == "0",
    }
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

async fn handle_request_error(
    state: &Arc<ServerState>,
    req: &Request,
    res: &Response,
    err: ServerError,
) {
    let err_state = Arc::clone(state);
    let err_clone = err.clone();
    let req_clone = req.clone();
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
                err_state.handle_error(&req_clone, &err_clone, &res_clone);
                Ok(Ok(()))
            })
        })
        .await;

    match cascade_res {
        Ok(Ok(())) => {}
        Ok(Err(handler_err)) => state.handle_error(req, &handler_err, res),
        Err(core_err) => state.handle_error(req, &ServerError::from(core_err), res),
    }
}

async fn dispatch_http_request(state: &Arc<ServerState>, req: &Request, res: &Response) {
    let mut request_result: Result<(), ServerError> = if is_encoded(req.path()) {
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

    // Run scoped `on_send` hooks before `build_ntex_response` compression/finalization.
    if request_result.is_ok()
        && let Some(hooks) = res.matched_hooks()
    {
        for hook in &hooks.on_send {
            if let Err(err) = hook(req.clone(), res.clone()).await {
                res.reset();
                request_result = Err(err);
                break;
            }
        }
    }

    if let Err(mut err) = request_result {
        if let Some(hooks) = res.matched_hooks() {
            for hook in &hooks.on_error {
                match hook(err.clone(), req.clone(), res.clone()).await {
                    Ok(()) => {
                        if res.claimed() {
                            return;
                        }
                    }
                    Err(hook_err) => {
                        err = hook_err;
                        break;
                    }
                }
            }
        }
        handle_request_error(state, req, res, err).await;
    }
}

#[inline]
fn ms_to_ntex_seconds(ms: u64) -> Seconds {
    if ms == 0 {
        Seconds::ZERO
    } else {
        let secs = ms.div_ceil(1000).min(u16::MAX as u64) as u16;
        Seconds(secs)
    }
}

#[inline]
fn request_header_bytes(req: &HttpRequest) -> usize {
    req.headers().iter().fold(0usize, |acc, (name, value)| {
        // Account for "name: value\r\n" wire framing (+4 bytes per header).
        acc.saturating_add(name.as_str().len())
            .saturating_add(value.as_bytes().len())
            .saturating_add(4)
    })
}

fn apply_security_headers(cfg: &SecurityHeadersConfig, headers: &mut Headers) {
    if !cfg.enabled {
        return;
    }
    if let Some(ref val) = cfg.x_content_type_options
        && !val.trim().is_empty()
        && !headers.has("x-content-type-options")
    {
        headers.set("x-content-type-options", val.as_str());
    }
    if let Some(ref val) = cfg.x_frame_options
        && !val.trim().is_empty()
        && !headers.has("x-frame-options")
    {
        headers.set("x-frame-options", val.as_str());
    }
    if let Some(ref val) = cfg.referrer_policy
        && !val.trim().is_empty()
        && !headers.has("referrer-policy")
    {
        headers.set("referrer-policy", val.as_str());
    }
    for (name, val) in &cfg.custom {
        if !name.trim().is_empty() && !val.trim().is_empty() && !headers.has(name) {
            headers.set(name.as_str(), val.as_str());
        }
    }
}

fn build_probe_response(
    state: &ServerState,
    ntex_req: &HttpRequest,
    status: StatusCode,
    report: &HealthReport,
    force_close: bool,
) -> HttpResponse {
    let accept = ntex_req
        .headers()
        .get("accept")
        .and_then(|v| v.to_str().ok());
    let (content_type, body) = encode_health_report(report, accept);

    let mut headers = Headers::new();
    headers.set("content-type", content_type);
    headers.set("cache-control", "no-store");
    if force_close {
        headers.set("connection", "close");
    }
    apply_security_headers(&state.config.security_headers, &mut headers);

    let mut builder = HttpResponse::builder(status);
    let mut wants_close = force_close;
    apply_headers_to_builder(&headers, &mut builder, &mut wants_close);

    let mut resp = if ntex_req.method() == Method::HEAD {
        builder.body(ntex::http::body::Body::from_message(
            ntex::http::body::SizedStream::new(
                body.len() as u64,
                futures_util::stream::empty::<
                    Result<ntex::util::Bytes, std::rc::Rc<dyn std::error::Error>>,
                >(),
            ),
        ))
    } else {
        builder.body(ntex::util::Bytes::from(body))
    };
    if wants_close {
        resp.head_mut().set_connection_type(ConnectionType::Close);
    }
    resp
}

fn build_probe_method_not_allowed(state: &ServerState) -> HttpResponse {
    let mut headers = Headers::new();
    headers.set("allow", "GET, HEAD");
    apply_security_headers(&state.config.security_headers, &mut headers);
    let mut builder = HttpResponse::builder(StatusCode::METHOD_NOT_ALLOWED);
    let mut wants_close = false;
    apply_headers_to_builder(&headers, &mut builder, &mut wants_close);
    builder.build()
}

async fn handle_liveness_probe(state: Arc<ServerState>, ntex_req: HttpRequest) -> HttpResponse {
    if ntex_req.method() != Method::GET && ntex_req.method() != Method::HEAD {
        return build_probe_method_not_allowed(&state);
    }
    let report = HealthReport {
        status: HealthStatus::Ok,
        indicators: Vec::new(),
    };
    build_probe_response(&state, &ntex_req, StatusCode::OK, &report, false)
}

async fn handle_readiness_probe(state: Arc<ServerState>, ntex_req: HttpRequest) -> HttpResponse {
    if ntex_req.method() != Method::GET && ntex_req.method() != Method::HEAD {
        return build_probe_method_not_allowed(&state);
    }
    if state.closing.load(Ordering::SeqCst) {
        let report = HealthReport {
            status: HealthStatus::Draining,
            indicators: Vec::new(),
        };
        return build_probe_response(
            &state,
            &ntex_req,
            StatusCode::SERVICE_UNAVAILABLE,
            &report,
            true,
        );
    }
    let report = state
        .health_registry
        .evaluate_all(state.config.health.indicator_timeout_ms)
        .await;
    if report.status == HealthStatus::Ok {
        build_probe_response(&state, &ntex_req, StatusCode::OK, &report, false)
    } else {
        build_probe_response(
            &state,
            &ntex_req,
            StatusCode::SERVICE_UNAVAILABLE,
            &report,
            true,
        )
    }
}

fn headers_byte_len(headers: &Headers) -> usize {
    let mut total = 0usize;
    for (k, v) in headers.iter() {
        total = total.saturating_add(k.len() + v.len() + 4);
    }
    total
}

fn build_inject_probe_response(
    state: &ServerState,
    method: &str,
    accept: Option<&str>,
    status: u16,
    report: &HealthReport,
    force_close: bool,
) -> InjectResponse {
    let (content_type, body) = encode_health_report(report, accept);
    let mut headers = Headers::new();
    headers.set("content-type", content_type);
    headers.set("cache-control", "no-store");
    if force_close {
        headers.set("connection", "close");
    }
    apply_security_headers(&state.config.security_headers, &mut headers);
    let final_body = if method == "HEAD" {
        headers.set("content-length", body.len().to_string());
        Vec::new()
    } else {
        body
    };
    InjectResponse::new(
        status,
        default_status_message(status).to_owned(),
        headers,
        final_body,
    )
}

async fn handle_inject_request(
    state: Arc<ServerState>,
    inject_req: InjectRequest,
) -> InjectResponse {
    let _guard = ActiveRequestGuard::new(Arc::clone(&state));
    let started = Instant::now();

    let (method, url, headers, body) = inject_req.into_parts();
    let path = url
        .split_once('?')
        .map_or(url.as_str(), |(p, _)| p)
        .to_owned();
    let is_head = method == "HEAD";
    let header_bytes = headers_byte_len(&headers);
    let accept_encoding = headers.get("accept-encoding");
    let (req_id, req_id_header) = state.resolve_request_id(&headers);
    let body_limit = state.config.body_limit;

    if state.config.health.enabled {
        let liveness_path = state.config.health.liveness_path.trim();
        let readiness_path = state.config.health.readiness_path.trim();
        if !liveness_path.is_empty() && path == liveness_path {
            let resp = if method != "GET" && method != "HEAD" {
                let mut h = Headers::new();
                h.set("allow", "GET, HEAD");
                apply_security_headers(&state.config.security_headers, &mut h);
                InjectResponse::new(405, default_status_message(405).to_owned(), h, Vec::new())
            } else {
                let report = HealthReport {
                    status: HealthStatus::Ok,
                    indicators: Vec::new(),
                };
                build_inject_probe_response(
                    &state,
                    &method,
                    headers.get("accept").as_deref(),
                    200,
                    &report,
                    false,
                )
            };
            return resp;
        }
        if !readiness_path.is_empty() && readiness_path != liveness_path && path == readiness_path {
            let resp = if method != "GET" && method != "HEAD" {
                let mut h = Headers::new();
                h.set("allow", "GET, HEAD");
                apply_security_headers(&state.config.security_headers, &mut h);
                InjectResponse::new(405, default_status_message(405).to_owned(), h, Vec::new())
            } else if state.closing.load(Ordering::SeqCst) {
                let report = HealthReport {
                    status: HealthStatus::Draining,
                    indicators: Vec::new(),
                };
                build_inject_probe_response(
                    &state,
                    &method,
                    headers.get("accept").as_deref(),
                    503,
                    &report,
                    true,
                )
            } else {
                let report = state
                    .health_registry
                    .evaluate_all(state.config.health.indicator_timeout_ms)
                    .await;
                let (status, force_close) = if report.status == HealthStatus::Ok {
                    (200, false)
                } else {
                    (503, true)
                };
                build_inject_probe_response(
                    &state,
                    &method,
                    headers.get("accept").as_deref(),
                    status,
                    &report,
                    force_close,
                )
            };
            return resp;
        }
    }

    let res = Response::new();

    if state.config.max_header_bytes > 0 && header_bytes > state.config.max_header_bytes {
        let err = ServerError::from(
            HttpError::new(431, Some("Request Header Fields Too Large"))
                .with_code("REQUEST_HEADER_FIELDS_TOO_LARGE"),
        );
        let req =
            Request::new(method.clone(), url, headers, None, body_limit).with_id(req_id.clone());
        state.handle_error(&req, &err, &res);
        let resp = build_inject_response(
            &state,
            &res,
            is_head,
            accept_encoding.as_deref(),
            req_id_header.as_deref().map(|h| (h, req_id.as_str())),
        )
        .await;
        state.log_request(&RequestLogEntry {
            req_id,
            method,
            path,
            status: resp.status(),
            latency: started.elapsed(),
        });
        return resp;
    }

    if state.closing.load(Ordering::SeqCst) && state.config.return_503_on_closing {
        res.set_status(503);
        res.set_status_text("Service Unavailable");
        res.set_header("connection", "close");
        let resp = build_inject_response(
            &state,
            &res,
            is_head,
            accept_encoding.as_deref(),
            req_id_header.as_deref().map(|h| (h, req_id.as_str())),
        )
        .await;
        state.log_request(&RequestLogEntry {
            req_id,
            method,
            path,
            status: resp.status(),
            latency: started.elapsed(),
        });
        return resp;
    }

    let req = Request::new(method.clone(), url, headers, body, body_limit).with_id(req_id.clone());
    let request_timeout_ms = state.config.request_timeout_ms;
    if request_timeout_ms > 0 {
        if tokio::time::timeout(
            Duration::from_millis(request_timeout_ms),
            dispatch_http_request(&state, &req, &res),
        )
        .await
        .is_err()
        {
            res.reset();
            let err = ServerError::from(
                HttpError::new(504, Some("Gateway Timeout")).with_code("GATEWAY_TIMEOUT"),
            );
            handle_request_error(&state, &req, &res, err).await;
        }
    } else {
        dispatch_http_request(&state, &req, &res).await;
    }

    let resp = build_inject_response(
        &state,
        &res,
        is_head,
        accept_encoding.as_deref(),
        req_id_header.as_deref().map(|h| (h, req_id.as_str())),
    )
    .await;
    let status = resp.status();
    let latency = started.elapsed();
    state.log_request(&RequestLogEntry {
        req_id: req_id.clone(),
        method: method.clone(),
        path: path.clone(),
        status,
        latency,
    });
    if let Some(hooks) = res.matched_hooks()
        && !hooks.on_response.is_empty()
    {
        let info = ResponseHookInfo {
            req_id,
            method,
            path,
            status,
            latency,
            route: res.matched_route(),
        };
        for hook in &hooks.on_response {
            hook(info.clone()).await;
        }
    }
    resp
}

async fn build_inject_response(
    state: &ServerState,
    res: &Response,
    is_head: bool,
    accept_encoding: Option<&str>,
    request_id_header: Option<(&str, &str)>,
) -> InjectResponse {
    let (status, status_text, mut headers, raw_body, compression_override) = res.take_raw_parts();
    if let Some((header_name, req_id)) = request_id_header
        && !headers.has(header_name)
    {
        headers.set(header_name, req_id);
    }
    apply_security_headers(&state.config.security_headers, &mut headers);

    if is_head {
        let explicit_len = headers
            .get("content-length")
            .and_then(|v| v.trim().parse::<u64>().ok());
        if explicit_len.is_none()
            && let ResponseBody::Bytes(ref b) = raw_body
            && !b.is_empty()
            && status >= 200
            && !matches!(status, 204 | 304)
        {
            headers.set("content-length", b.len().to_string());
        }
        drop(raw_body);
        return InjectResponse::new(status, status_text, headers, Vec::new());
    }

    let body = match raw_body {
        ResponseBody::Empty => FinalizedBody::Empty,
        ResponseBody::Bytes(b) if b.is_empty() => FinalizedBody::Empty,
        ResponseBody::Bytes(b) => FinalizedBody::Bytes(b),
        ResponseBody::Stream(tee) => tee.into_body().await,
    };

    let known_len = match &body {
        FinalizedBody::Empty => Some(0),
        FinalizedBody::Bytes(b) => Some(b.len() as u64),
        FinalizedBody::Stream(_) => headers
            .get("content-length")
            .and_then(|v| v.trim().parse::<u64>().ok()),
    };

    let comp_cfg = state
        .config
        .compression
        .resolve(compression_override.as_ref());
    let chosen_encoding = if matches!(body, FinalizedBody::Empty) {
        None
    } else {
        select_compression(
            &comp_cfg,
            false,
            status,
            accept_encoding,
            &headers,
            known_len,
        )
    };

    let final_body = match (body, chosen_encoding) {
        (FinalizedBody::Bytes(raw), Some(encoding)) => {
            let raw_bytes = Bytes::from(raw);
            match compress_bytes_async(encoding, raw_bytes.clone()).await {
                Ok(compressed) => {
                    apply_compression_headers(&mut headers, encoding);
                    FinalizedBody::Bytes(compressed)
                }
                Err(_) => FinalizedBody::Bytes(raw_bytes.to_vec()),
            }
        }
        (FinalizedBody::Stream(stream), Some(encoding)) => {
            apply_compression_headers(&mut headers, encoding);
            FinalizedBody::Stream(compress_stream(encoding, stream))
        }
        (other, _) => other,
    };

    let bytes = match final_body {
        FinalizedBody::Empty => Vec::new(),
        FinalizedBody::Bytes(b) => b,
        FinalizedBody::Stream(mut stream) => {
            let mut out = Vec::new();
            while let Some(item) = stream.next().await {
                match item {
                    Ok(chunk) => out.extend_from_slice(&chunk),
                    Err(_) => break,
                }
            }
            out
        }
    };

    InjectResponse::new(status, status_text, headers, bytes)
}

async fn handle_ntex_request(
    state: Arc<ServerState>,
    ntex_req: HttpRequest,
    payload: Payload,
) -> HttpResponse {
    let _guard = ActiveRequestGuard::new(Arc::clone(&state));
    let started = Instant::now();

    if ntex_req.head().upgrade() {
        handle_upgrade(state, ntex_req).await;
        return HttpResponse::Ok().build();
    }

    let url = ntex_req.uri().path_and_query().as_str().to_owned();
    let path = url
        .split_once('?')
        .map_or(url.as_str(), |(p, _)| p)
        .to_owned();
    let method = ntex_req.method().as_str().to_owned();
    let is_head = method == "HEAD";
    let header_bytes = request_header_bytes(&ntex_req);
    let headers = ntex_headers_to_headers(&ntex_req);
    let accept_encoding = headers.get("accept-encoding");
    let (req_id, req_id_header) = state.resolve_request_id(&headers);
    let body_limit = state.config.body_limit;
    let res = Response::new();

    if state.config.max_header_bytes > 0 && header_bytes > state.config.max_header_bytes {
        let err = ServerError::from(
            HttpError::new(431, Some("Request Header Fields Too Large"))
                .with_code("REQUEST_HEADER_FIELDS_TOO_LARGE"),
        );
        let req =
            Request::new(method.clone(), url, headers, None, body_limit).with_id(req_id.clone());
        state.handle_error(&req, &err, &res);
        let resp = build_ntex_response(
            &state,
            &res,
            true,
            is_head,
            accept_encoding.as_deref(),
            req_id_header.as_deref().map(|h| (h, req_id.as_str())),
        )
        .await;
        state.log_request(&RequestLogEntry {
            req_id,
            method,
            path,
            status: resp.status().as_u16(),
            latency: started.elapsed(),
        });
        return resp;
    }

    if state.closing.load(Ordering::SeqCst) && state.config.return_503_on_closing {
        res.set_status(503);
        res.set_status_text("Service Unavailable");
        res.set_header("connection", "close");
        let resp = build_ntex_response(
            &state,
            &res,
            true,
            is_head,
            accept_encoding.as_deref(),
            req_id_header.as_deref().map(|h| (h, req_id.as_str())),
        )
        .await;
        state.log_request(&RequestLogEntry {
            req_id,
            method,
            path,
            status: resp.status().as_u16(),
            latency: started.elapsed(),
        });
        return resp;
    }

    let peer_ip = ntex_req.peer_addr().map(|addr| addr.ip().to_string());
    let request_timeout_ms = state.config.request_timeout_ms;
    if is_bodyless_request(&payload, &headers) {
        let mut req =
            Request::new(method.clone(), url, headers, None, body_limit).with_id(req_id.clone());
        if let Some(ip) = peer_ip {
            req = req.with_remote_addr(ip);
        }
        if request_timeout_ms > 0 {
            if tokio::time::timeout(
                Duration::from_millis(request_timeout_ms),
                dispatch_http_request(&state, &req, &res),
            )
            .await
            .is_err()
            {
                res.reset();
                let err = ServerError::from(
                    HttpError::new(504, Some("Gateway Timeout")).with_code("GATEWAY_TIMEOUT"),
                );
                handle_request_error(&state, &req, &res, err).await;
            }
        } else {
            dispatch_http_request(&state, &req, &res).await;
        }
    } else {
        let (demand_tx, demand_rx) =
            oneshot::channel::<mpsc::Sender<Result<BodyChunk, ServerError>>>();
        let mut req = Request::from_lazy_chunk_stream(
            method.clone(),
            url,
            headers,
            move || {
                let (tx, mut rx) = mpsc::channel::<Result<BodyChunk, ServerError>>(4);
                let _ = demand_tx.send(tx);
                Box::pin(futures_util::stream::poll_fn(move |cx| rx.poll_recv(cx)))
            },
            body_limit,
        )
        .with_id(req_id.clone());
        if let Some(ip) = peer_ip {
            req = req.with_remote_addr(ip);
        }
        let dispatch_fut = drive_with_lazy_payload(
            payload,
            demand_rx,
            dispatch_http_request(&state, &req, &res),
        );
        if request_timeout_ms > 0 {
            if tokio::time::timeout(Duration::from_millis(request_timeout_ms), dispatch_fut)
                .await
                .is_err()
            {
                res.reset();
                let err = ServerError::from(
                    HttpError::new(504, Some("Gateway Timeout")).with_code("GATEWAY_TIMEOUT"),
                );
                handle_request_error(&state, &req, &res, err).await;
            }
        } else {
            dispatch_fut.await;
        }
    }

    let resp = build_ntex_response(
        &state,
        &res,
        false,
        is_head,
        accept_encoding.as_deref(),
        req_id_header.as_deref().map(|h| (h, req_id.as_str())),
    )
    .await;
    let status = resp.status().as_u16();
    let latency = started.elapsed();
    state.log_request(&RequestLogEntry {
        req_id: req_id.clone(),
        method: method.clone(),
        path: path.clone(),
        status,
        latency,
    });
    if let Some(hooks) = res.matched_hooks()
        && !hooks.on_response.is_empty()
    {
        let info = ResponseHookInfo {
            req_id,
            method,
            path,
            status,
            latency,
            route: res.matched_route(),
        };
        for hook in &hooks.on_response {
            hook(info.clone()).await;
        }
    }
    resp
}

fn box_stream_to_ntex(
    stream: BoxChunkStream,
) -> impl futures_util::Stream<Item = Result<ntex::util::Bytes, std::io::Error>> {
    stream.map(|item| match item {
        Ok(chunk) => Ok(chunk.into_ntex()),
        Err(err) => Err(std::io::Error::other(err.to_string())),
    })
}

async fn build_ntex_response(
    state: &ServerState,
    res: &Response,
    force_close: bool,
    is_head: bool,
    accept_encoding: Option<&str>,
    request_id_header: Option<(&str, &str)>,
) -> HttpResponse {
    let (status, _status_text, mut headers, raw_body, compression_override) = res.take_raw_parts();
    if let Some((header_name, req_id)) = request_id_header
        && !headers.has(header_name)
    {
        headers.set(header_name, req_id);
    }
    apply_security_headers(&state.config.security_headers, &mut headers);
    let status_code = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);

    // RFC-compliant HEAD handling: inspect before reading/draining any body stream.
    if is_head {
        let explicit_len = headers
            .get("content-length")
            .and_then(|v| v.trim().parse::<u64>().ok());
        let head_len = explicit_len.or(match &raw_body {
            ResponseBody::Bytes(b)
                if !b.is_empty() && status >= 200 && !matches!(status, 204 | 304) =>
            {
                Some(b.len() as u64)
            }
            _ => None,
        });
        // Drop any unread body or stream immediately without polling.
        drop(raw_body);

        let mut builder = HttpResponse::builder(status_code);
        let mut wants_close = force_close;
        apply_headers_to_builder(&headers, &mut builder, &mut wants_close);

        let mut resp = if let Some(len) = head_len {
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
        };
        if wants_close {
            resp.head_mut().set_connection_type(ConnectionType::Close);
        }
        return resp;
    }

    let body = match raw_body {
        ResponseBody::Empty => NativeFinalizedBody::Empty,
        ResponseBody::Bytes(b) if b.is_empty() => NativeFinalizedBody::Empty,
        ResponseBody::Bytes(b) => NativeFinalizedBody::Bytes(b),
        ResponseBody::Stream(tee) => tee.into_native_body().await,
    };

    let known_len = match &body {
        NativeFinalizedBody::Empty => Some(0),
        NativeFinalizedBody::Bytes(b) => Some(b.len() as u64),
        NativeFinalizedBody::Stream(_) => headers
            .get("content-length")
            .and_then(|v| v.trim().parse::<u64>().ok()),
    };

    let comp_cfg = state
        .config
        .compression
        .resolve(compression_override.as_ref());
    let chosen_encoding = if matches!(body, NativeFinalizedBody::Empty) {
        None
    } else {
        select_compression(
            &comp_cfg,
            false,
            status,
            accept_encoding,
            &headers,
            known_len,
        )
    };

    let (final_body, is_compressed) = match (body, chosen_encoding) {
        (NativeFinalizedBody::Bytes(raw), Some(encoding)) => {
            let raw_bytes = Bytes::from(raw);
            match compress_bytes_async(encoding, raw_bytes.clone()).await {
                Ok(compressed) => {
                    apply_compression_headers(&mut headers, encoding);
                    (NativeFinalizedBody::Bytes(compressed), true)
                }
                Err(_) => (NativeFinalizedBody::Bytes(raw_bytes.to_vec()), false),
            }
        }
        (NativeFinalizedBody::Stream(stream), Some(encoding)) => {
            apply_compression_headers(&mut headers, encoding);
            let byte_stream: BoxByteStream =
                Box::pin(stream.map(|item| item.map(BodyChunk::into_bytes)));
            let compressed: BoxChunkStream = Box::pin(
                compress_stream(encoding, byte_stream).map(|item| item.map(BodyChunk::Bytes)),
            );
            (NativeFinalizedBody::Stream(compressed), true)
        }
        (other, _) => (other, false),
    };

    let mut builder = HttpResponse::builder(status_code);
    let mut wants_close = force_close;
    apply_headers_to_builder(&headers, &mut builder, &mut wants_close);

    let mut resp = match final_body {
        NativeFinalizedBody::Empty => builder.build(),
        NativeFinalizedBody::Bytes(bytes) => builder.body(ntex::util::Bytes::from(bytes)),
        NativeFinalizedBody::Stream(mut stream) => {
            if !is_compressed
                && let Some(len) = headers
                    .get("content-length")
                    .and_then(|v| v.trim().parse::<u64>().ok())
            {
                if len == 0 {
                    // Poll once so lazy 0-byte streams (e.g. cordis-fs) open and close cleanly.
                    if let Some(Err(_)) = stream.next().await {
                        let mut resp =
                            HttpResponse::InternalServerError().body("Internal Server Error");
                        if wants_close {
                            resp.head_mut().set_connection_type(ConnectionType::Close);
                        }
                        return resp;
                    }
                    let mut resp = builder.build();
                    if wants_close {
                        resp.head_mut().set_connection_type(ConnectionType::Close);
                    }
                    return resp;
                }
                let ntex_stream = box_stream_to_ntex(stream);
                let sized_stream = ntex_stream.map(|item| {
                    item.map_err(|e| std::rc::Rc::new(e) as std::rc::Rc<dyn std::error::Error>)
                });
                let mut resp = builder.body(ntex::http::body::Body::from_message(
                    ntex::http::body::SizedStream::new(len, sized_stream),
                ));
                if wants_close {
                    resp.head_mut().set_connection_type(ConnectionType::Close);
                }
                return resp;
            }
            builder.streaming(box_stream_to_ntex(stream))
        }
    };
    if wants_close {
        resp.head_mut().set_connection_type(ConnectionType::Close);
    }
    resp
}

fn apply_headers_to_builder(
    headers: &Headers,
    builder: &mut ntex::http::ResponseBuilder,
    wants_close: &mut bool,
) {
    for (k, v) in headers.iter() {
        if k.eq_ignore_ascii_case("connection") && v.eq_ignore_ascii_case("close") {
            *wants_close = true;
        }
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            builder.header(name, val);
        }
    }
}

enum UpgradeAction {
    Accept(
        WsAcceptOptions,
        oneshot::Sender<Result<ServerWebSocket, ServerError>>,
    ),
    Respond(HttpResponseData, oneshot::Sender<()>),
}

async fn handle_upgrade(state: Arc<ServerState>, ntex_req: HttpRequest) {
    let url = ntex_req.uri().path_and_query().as_str().to_owned();
    let method = ntex_req.method().as_str().to_owned();
    let body_limit = state.config.body_limit;

    if state.config.max_header_bytes > 0
        && request_header_bytes(&ntex_req) > state.config.max_header_bytes
    {
        if let Some((io, _codec)) = ntex_req.head().take_io() {
            let err = ServerError::from(
                HttpError::new(431, Some("Request Header Fields Too Large"))
                    .with_code("REQUEST_HEADER_FIELDS_TOO_LARGE"),
            );
            let req = Request::new(method, url, Headers::new(), None, body_limit);
            let (resp, _, _) = state.map_error(&req, &err);
            let mut resp = resp.with_status_text("Request Header Fields Too Large");
            resp.headers.set("connection", "close");
            write_upgrade_rejection(io, &resp).await;
        }
        return;
    }

    let headers = ntex_headers_to_headers(&ntex_req);
    let (req_id, _) = state.resolve_request_id(&headers);
    let req = Request::new(method, url, headers, None, body_limit).with_id(req_id);
    let ws_config = state.ws_config();

    if state.closing.load(Ordering::SeqCst) && state.config.return_503_on_closing {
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
    let ws_shutdown = Arc::clone(&state.ws_shutdown);
    let active_heartbeats = Arc::clone(&state.active_heartbeats);
    ntex::rt::spawn(async move {
        let mut consumed = false;
        while let Some(action) = action_rx.recv().await {
            match action {
                UpgradeAction::Accept(options, reply) => {
                    if !consumed {
                        consumed = true;
                        let res = accept_ntex_websocket_with_shutdown(
                            ntex_req_clone.clone(),
                            options,
                            ws_config,
                            Some(Arc::clone(&ws_shutdown)),
                            Some(Arc::clone(&active_heartbeats)),
                        )
                        .await;
                        let _ = reply.send(res);
                    } else {
                        let _ = reply.send(Err(ServerError::internal("upgrade already consumed")));
                    }
                }
                UpgradeAction::Respond(resp, reply) => {
                    if !consumed && let Some((io, _codec)) = ntex_req_clone.head().take_io() {
                        write_upgrade_rejection(io, &resp).await;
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
                let snapshot = inner_state.ws_snapshot();
                for candidate in snapshot.match_path(inner_req.path()) {
                    let route = candidate.route;
                    if !inner_state.check_route_params(
                        &inner_req,
                        &candidate.params,
                        &route.descriptor,
                    ) {
                        continue;
                    }
                    let matched =
                        inner_req.with_match(candidate.params, route.descriptor.options.body_limit);
                    let route_for_accept = Arc::clone(&route);
                    let conn_for_accept = Arc::clone(&inner_conn);
                    let tx_for_accept = inner_action_tx.clone();
                    let accept_with_options: WsAcceptWithOptionsFn = Arc::new(move |options| {
                        let route_ref = Arc::clone(&route_for_accept);
                        let conn_ref = Arc::clone(&conn_for_accept);
                        let tx = tx_for_accept.clone();
                        Box::pin(async move {
                            let (reply_tx, reply_rx) = oneshot::channel();
                            tx.send(UpgradeAction::Accept(options, reply_tx))
                                .map_err(|_| ServerError::internal("upgrade channel closed"))?;
                            let ws = reply_rx
                                .await
                                .map_err(|_| ServerError::internal("upgrade accept cancelled"))??;
                            *lock(&conn_ref) = Some(ws.clone());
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
                        if let Err(err) = accept_with_options(WsAcceptOptions::default()).await {
                            return Ok(Err(err));
                        }
                        return Ok(Ok(None));
                    };

                    let handler_result = match handler {
                        WsRouteHandler::Simple(h) => {
                            let accept_simple = Arc::clone(&accept_with_options);
                            let accept: WsAcceptFn =
                                Arc::new(move || accept_simple(WsAcceptOptions::default()));
                            h(matched, accept).await
                        }
                        WsRouteHandler::WithOptions(h) => h(matched, accept_with_options).await,
                    };

                    match handler_result {
                        Ok(Some(resp)) => {
                            *lock(&inner_fallback) = Some(resp.clone());
                            return Ok(Ok(Some(resp)));
                        }
                        Ok(None) => {
                            if lock(&inner_conn).is_none() {
                                let resp = HttpResponseData::empty(500);
                                *lock(&inner_fallback) = Some(resp.clone());
                                return Ok(Ok(Some(resp)));
                            }
                            return Ok(Ok(None));
                        }
                        Err(err) => return Ok(Err(err)),
                    }
                }

                let resp = HttpResponseData::empty(404);
                *lock(&inner_fallback) = Some(resp.clone());
                Ok(Ok(Some(resp)))
            })
        })
        .await;

    let outcome: Result<Option<HttpResponseData>, ServerError> = match cascade_result {
        Ok(inner) => inner,
        Err(core_err) => Err(ServerError::from(core_err)),
    };

    let accepted_ws = lock(&connection).clone();
    match outcome {
        Ok(response) => {
            if accepted_ws.is_none() {
                let final_resp = response
                    .or_else(|| lock(&fallback_response).take())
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
        Err(err) => {
            let (resp, ws_code, ws_reason) = state.map_error(&req, &err);
            if let Some(ws) = accepted_ws {
                ws.close(Some(ws_code), Some(ws_reason));
            } else {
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

#[cfg(test)]
mod batch1_tests {
    use super::*;

    #[test]
    fn checked_candidates_handles_inline_bitmask_and_overflow_over_64() {
        let checked = CheckedCandidates::new();
        for idx in 0..80 {
            assert_eq!(checked.get(idx), None);
        }
        for idx in 0..80 {
            checked.record(idx, idx % 2 == 0);
        }
        for idx in 0..80 {
            assert_eq!(checked.get(idx), Some(idx % 2 == 0), "mismatch at {idx}");
        }
        // Verify updating an existing overflow entry works cleanly.
        checked.record(70, false);
        assert_eq!(checked.get(70), Some(false));
    }

    #[test]
    fn ws_route_sharded_clients_add_remove_and_close_all() {
        let compiled = CompiledRoute::compile(&RoutePath::from("/ws"), "").unwrap();
        let descriptor = Arc::new(RouteDescriptor {
            id: 1,
            kind: RouteKind::Ws,
            pattern: compiled.pattern().clone(),
            options: RouteOptions::new(),
        });
        let route = Arc::new(WsRoute {
            descriptor,
            compiled,
            handler: None,
            clients: std::array::from_fn(|_| RwLock::new(HashMap::new())),
            client_count: AtomicUsize::new(0),
            disposable: Mutex::new(None),
        });

        let mut sockets = Vec::new();
        for _ in 0..200 {
            let ws = ServerWebSocket::new_for_test();
            route.add_client(ws.clone());
            sockets.push(ws);
        }
        assert_eq!(route.client_count(), 200);

        // Remove half the clients across shards and confirm O(1) removal + accurate count.
        for ws in sockets.iter().step_by(2) {
            route.remove_client(ws.id());
        }
        assert_eq!(route.client_count(), 100);
        // Removing an already-removed client is a no-op.
        route.remove_client(sockets[0].id());
        assert_eq!(route.client_count(), 100);

        // Close remaining clients outside locks.
        route.close_all_clients();
        assert_eq!(route.client_count(), 0);
    }

    #[tokio::test]
    async fn hookless_dispatch_moves_params_and_handles_head_405_options_fallbacks() {
        let ctx = Context::new();
        let server = Server::start(&ctx, ServerConfig::new(0)).await.unwrap();

        server
            .get(
                &ctx,
                "/items/:category/:id",
                Arc::new(|req, _res, _next| {
                    Box::pin(async move {
                        let cat = req.params().get("category").unwrap_or("").to_owned();
                        let id = req.params().get("id").unwrap_or("").to_owned();
                        Ok(Some(HttpResponseData::text(200, format!("{cat}:{id}"))))
                    })
                }),
                RouteOptions::new(),
            )
            .unwrap();

        assert!(!ctx.events().has_hooks(ServerRouteCheckEvent::NAME));
        assert!(!ctx.events().has_hooks(ServerRouteRequestEvent::NAME));

        // Direct hookless GET dispatch with path parameters.
        let get_resp = server.inject(InjectRequest::get("/items/books/42")).await;
        assert_eq!(get_resp.status(), 200);
        assert_eq!(get_resp.text(), "books:42");

        // HEAD falls back to GET and still receives moved RouteParams.
        let head_resp = server.inject(InjectRequest::head("/items/books/42")).await;
        assert_eq!(head_resp.status(), 200);
        assert!(head_resp.body().is_empty());

        // POST on GET-only route returns 405 with Allow: GET, HEAD.
        let post_resp = server.inject(InjectRequest::post("/items/books/42")).await;
        assert_eq!(post_resp.status(), 405);
        let allow = post_resp.header("allow").unwrap_or_default();
        assert!(allow.contains("GET"), "expected GET in Allow: {allow}");
        assert!(allow.contains("HEAD"), "expected HEAD in Allow: {allow}");

        // OPTIONS returns 204 with Allow header.
        let opt_resp = server
            .inject(InjectRequest::options("/items/books/42"))
            .await;
        assert_eq!(opt_resp.status(), 204);
        let opt_allow = opt_resp.header("allow").unwrap_or_default();
        assert!(
            opt_allow.contains("GET"),
            "expected GET in OPTIONS Allow: {opt_allow}"
        );

        ctx.fiber().dispose().await.unwrap();
    }

    #[tokio::test]
    async fn route_check_and_route_request_hooks_toggle_fast_path_on_register_and_dispose() {
        let ctx = Context::new();
        let server = Server::start(&ctx, ServerConfig::new(0)).await.unwrap();

        server
            .get(
                &ctx,
                "/secret/:name",
                Arc::new(|req, _res, _next| {
                    Box::pin(async move {
                        let name = req.params().get("name").unwrap_or("").to_owned();
                        Ok(Some(HttpResponseData::text(200, format!("hello:{name}"))))
                    })
                }),
                RouteOptions::new(),
            )
            .unwrap();

        // 1. Hookless fast path works initially.
        let resp = server.inject(InjectRequest::get("/secret/alice")).await;
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.text(), "hello:alice");

        // 2. Registering `server/route-check` immediately engages rejection; disposing restores fast path.
        let check_disposable = ctx
            .events()
            .on::<ServerRouteCheckEvent, _>(
                |payload| {
                    let blocked = payload.req.params().get("name") == Some("blocked");
                    Ok(if blocked { Some(true) } else { None })
                },
                EventOptions::default(),
            )
            .unwrap();
        assert!(ctx.events().has_hooks(ServerRouteCheckEvent::NAME));

        let blocked_resp = server.inject(InjectRequest::get("/secret/blocked")).await;
        assert_eq!(blocked_resp.status(), 404);
        let allowed_resp = server.inject(InjectRequest::get("/secret/bob")).await;
        assert_eq!(allowed_resp.status(), 200);
        assert_eq!(allowed_resp.text(), "hello:bob");

        check_disposable.dispose_sync().unwrap();
        assert!(!ctx.events().has_hooks(ServerRouteCheckEvent::NAME));
        let restored_resp = server.inject(InjectRequest::get("/secret/blocked")).await;
        assert_eq!(restored_resp.status(), 200);
        assert_eq!(restored_resp.text(), "hello:blocked");

        // 3. Registering `server/route-request` engages cascade interception; disposing restores fast path.
        let rr_disposable = ctx
            .events()
            .on_cascade_async::<ServerRouteRequestEvent, _>(
                |payload, next| {
                    Box::pin(async move {
                        if payload.req.params().get("name") == Some("intercept") {
                            return Ok(Ok(Some(HttpResponseData::text(403, "intercepted"))));
                        }
                        let mut out = next().await?;
                        if let Ok(Some(ref mut data)) = out {
                            data.headers.set("x-route-hook", "active");
                        }
                        Ok(out)
                    })
                },
                EventOptions::default(),
            )
            .unwrap();
        assert!(ctx.events().has_hooks(ServerRouteRequestEvent::NAME));

        let intercepted = server.inject(InjectRequest::get("/secret/intercept")).await;
        assert_eq!(intercepted.status(), 403);
        assert_eq!(intercepted.text(), "intercepted");

        let decorated = server.inject(InjectRequest::get("/secret/carol")).await;
        assert_eq!(decorated.status(), 200);
        assert_eq!(decorated.text(), "hello:carol");
        assert_eq!(decorated.header("x-route-hook").as_deref(), Some("active"));

        rr_disposable.dispose_sync().unwrap();
        assert!(!ctx.events().has_hooks(ServerRouteRequestEvent::NAME));

        let after_dispose = server.inject(InjectRequest::get("/secret/intercept")).await;
        assert_eq!(after_dispose.status(), 200);
        assert_eq!(after_dispose.text(), "hello:intercept");
        assert_eq!(after_dispose.header("x-route-hook"), None);

        ctx.fiber().dispose().await.unwrap();
    }
}

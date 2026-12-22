//! Native `ntex::web::HttpServer` implementation of the Cordis `std:server` service.

mod ntex_adapter;

use std::any::Any;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

use bytes::Bytes;
use cordis_core::lock::{lock, read, write};
use cordis_core::{
    Context, CoreError, Disposable, EffectOutput, EventKey, EventOptions, Service, ValidationError,
};
use futures_util::FutureExt;
use futures_util::future::BoxFuture;
use futures_util::stream::StreamExt;
use ntex::web::HttpRequest;
use tokio::sync::{Notify, mpsc, oneshot};

use crate::body::{
    BodyChunk, BoxByteStream, BoxChunkStream, Headers, HttpResponseData, NativeFinalizedBody,
    Request, Response, ResponseBody, generate_request_id,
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
    BodyLimit, ErrorFormat, ForceCloseConnections, HealthReport, HealthStatus, ProblemDetails,
    RouteDescriptor, RouteKind, RouteOptions, RoutePatternDescriptor, SecurityHeadersConfig,
    ServerConfig, ServerIntercept, WsAcceptOptions,
};
use crate::route::{CompiledRoute, RouteIndex, RouteParams, RoutePath, is_encoded};
use crate::schema::{CompiledRouteSchema, RouteSchema};
use crate::tls::build_ntex_tls_server_config;
use crate::wasm::{
    WasmHttpHandler, WasmPluginHandler, build_request_envelope, decode_response_envelope,
    encode_request_envelope, response_from_envelope,
};
use crate::websocket::{
    ServerWebSocket, WsConfig, accept_ntex_websocket_with_shutdown, write_upgrade_rejection,
};

use ntex_adapter::{ntex_headers_to_headers, request_header_bytes, spawn_ntex_server};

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

pub type RequestCascadeNext = Arc<
    dyn Fn() -> BoxFuture<'static, Result<Result<(), ServerError>, CoreError>>
        + Send
        + Sync
        + 'static,
>;
pub type RouteNext = Arc<
    dyn Fn() -> BoxFuture<'static, Result<Option<HttpResponseData>, ServerError>>
        + Send
        + Sync
        + 'static,
>;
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
pub type NotFoundHandler = Arc<
    dyn Fn(Request, Response) -> BoxFuture<'static, Result<Option<HttpResponseData>, ServerError>>
        + Send
        + Sync
        + 'static,
>;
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
pub type ErrorHandler = Arc<
    dyn Fn(ServerError, Request, Response) -> BoxFuture<'static, Result<(), ServerError>>
        + Send
        + Sync
        + 'static,
>;
pub type PreHandlerHook = Arc<
    dyn Fn(Request, Response) -> BoxFuture<'static, Result<Option<HttpResponseData>, ServerError>>
        + Send
        + Sync
        + 'static,
>;
pub type OnSendHook = Arc<
    dyn Fn(Request, Response) -> BoxFuture<'static, Result<(), ServerError>>
        + Send
        + Sync
        + 'static,
>;
pub type OnResponseHook =
    Arc<dyn Fn(ResponseHookInfo) -> BoxFuture<'static, ()> + Send + Sync + 'static>;
pub type OnErrorHook = Arc<
    dyn Fn(ServerError, Request, Response) -> BoxFuture<'static, Result<(), ServerError>>
        + Send
        + Sync
        + 'static,
>;

#[derive(Debug, Clone)]
pub struct ResponseHookInfo {
    pub req_id: String,
    pub method: String,
    pub path: String,
    pub status: u16,
    pub latency: Duration,
    pub route: Option<Arc<RouteDescriptor>>,
}

#[derive(Clone, Default)]
pub struct RouteHooks {
    pre_handler: Vec<PreHandlerHook>,
    on_send: Vec<OnSendHook>,
    on_response: Vec<OnResponseHook>,
    on_error: Vec<OnErrorHook>,
}

impl RouteHooks {
    pub fn new() -> Self {
        Self::default()
    }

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

    pub fn on_response<F>(mut self, hook: F) -> Self
    where
        F: Fn(ResponseHookInfo) -> BoxFuture<'static, ()> + Send + Sync + 'static,
    {
        self.on_response.push(Arc::new(hook));
        self
    }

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

    pub fn extend_from(&mut self, inner: &RouteHooks) {
        self.pre_handler.extend(inner.pre_handler.iter().cloned());
        self.on_send.extend(inner.on_send.iter().cloned());
        self.on_response.extend(inner.on_response.iter().cloned());
        self.on_error.extend(inner.on_error.iter().cloned());
    }

    pub fn is_empty(&self) -> bool {
        self.pre_handler.is_empty()
            && self.on_send.is_empty()
            && self.on_response.is_empty()
            && self.on_error.is_empty()
    }

    pub fn compile(self) -> Option<Arc<CompiledHooks>> {
        (!self.is_empty()).then(|| {
            Arc::new(CompiledHooks {
                pre_handler: self.pre_handler,
                on_send: self.on_send,
                on_response: self.on_response,
                on_error: self.on_error,
            })
        })
    }
}

pub struct CompiledHooks {
    pub(crate) pre_handler: Vec<PreHandlerHook>,
    pub(crate) on_send: Vec<OnSendHook>,
    pub(crate) on_response: Vec<OnResponseHook>,
    pub(crate) on_error: Vec<OnErrorHook>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestLogEntry {
    pub req_id: String,
    pub method: String,
    pub path: String,
    pub status: u16,
    pub latency: Duration,
}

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

#[derive(Clone)]
pub struct ServerLogger {
    on_error: Arc<dyn Fn(&str) + Send + Sync + 'static>,
    on_request: Option<RequestLogFn>,
    on_structured_error: Option<ErrorLogFn>,
}

impl ServerLogger {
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

    pub fn with_request_logger<F>(mut self, on_request: F) -> Self
    where
        F: Fn(&RequestLogEntry) + Send + Sync + 'static,
    {
        self.on_request = Some(Arc::new(on_request));
        self
    }

    pub fn with_error_logger<F>(mut self, on_structured_error: F) -> Self
    where
        F: Fn(&ErrorLogEntry) + Send + Sync + 'static,
    {
        self.on_structured_error = Some(Arc::new(on_structured_error));
        self
    }

    pub fn has_request_logger(&self) -> bool {
        self.on_request.is_some()
    }

    pub fn error(&self, message: &str) {
        (self.on_error)(message);
    }

    pub fn log_request(&self, entry: &RequestLogEntry) {
        if let Some(ref cb) = self.on_request {
            cb(entry);
        }
    }

    pub fn log_structured_error(&self, entry: &ErrorLogEntry) {
        if let Some(ref cb) = self.on_structured_error {
            cb(entry);
        }
        (self.on_error)(&format!(
            "[req_id={}] {} {} ({}): {}",
            entry.req_id, entry.method, entry.path, entry.status, entry.message
        ));
    }
}

pub type WsAcceptFn = Arc<
    dyn Fn() -> BoxFuture<'static, Result<ServerWebSocket, ServerError>> + Send + Sync + 'static,
>;
pub type WsAcceptWithOptionsFn = Arc<
    dyn Fn(WsAcceptOptions) -> BoxFuture<'static, Result<ServerWebSocket, ServerError>>
        + Send
        + Sync
        + 'static,
>;
pub type WsHandler = Arc<
    dyn Fn(Request, WsAcceptFn) -> BoxFuture<'static, Result<Option<HttpResponseData>, ServerError>>
        + Send
        + Sync
        + 'static,
>;
pub type WsOptionsHandler = Arc<
    dyn Fn(
            Request,
            WsAcceptWithOptionsFn,
        ) -> BoxFuture<'static, Result<Option<HttpResponseData>, ServerError>>
        + Send
        + Sync
        + 'static,
>;

pub struct HttpRoute {
    descriptor: Arc<RouteDescriptor>,
    compiled: CompiledRoute,
    callback: HttpMiddleware,
    hooks: Option<Arc<CompiledHooks>>,
    compiled_schema: Option<Arc<CompiledRouteSchema>>,
    disposable: Mutex<Option<Disposable>>,
}

impl HttpRoute {
    pub fn descriptor(&self) -> &RouteDescriptor {
        &self.descriptor
    }

    pub fn pattern(&self) -> &RoutePatternDescriptor {
        self.compiled.pattern()
    }

    pub fn method(&self) -> &str {
        match &self.descriptor.kind {
            RouteKind::Http { method } => method.as_str(),
            RouteKind::Ws => "ws",
        }
    }

    pub fn options(&self) -> &RouteOptions {
        &self.descriptor.options
    }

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

pub struct WsRoute {
    descriptor: Arc<RouteDescriptor>,
    compiled: CompiledRoute,
    handler: Option<WsRouteHandler>,
    clients: [RwLock<HashMap<u64, ServerWebSocket>>; WS_CLIENT_SHARDS],
    client_count: AtomicUsize,
    disposable: Mutex<Option<Disposable>>,
}

impl WsRoute {
    #[doc(hidden)]
    pub fn new_detached(descriptor: Arc<RouteDescriptor>, compiled: CompiledRoute) -> Self {
        Self {
            descriptor,
            compiled,
            handler: None,
            clients: std::array::from_fn(|_| RwLock::new(HashMap::new())),
            client_count: AtomicUsize::new(0),
            disposable: Mutex::new(None),
        }
    }

    #[inline]
    fn shard_index(id: u64) -> usize {
        (id as usize) & (WS_CLIENT_SHARDS - 1)
    }

    pub fn descriptor(&self) -> &RouteDescriptor {
        &self.descriptor
    }

    pub fn pattern(&self) -> &RoutePatternDescriptor {
        self.compiled.pattern()
    }

    pub fn client_count(&self) -> usize {
        self.client_count.load(Ordering::Relaxed)
    }

    pub fn clients(&self) -> Vec<ServerWebSocket> {
        let mut out = Vec::with_capacity(self.client_count());
        for shard in &self.clients {
            out.extend(read(shard).values().cloned());
        }
        out
    }

    #[doc(hidden)]
    pub fn add_client(&self, ws: ServerWebSocket) {
        let id = ws.id();
        if write(&self.clients[Self::shard_index(id)])
            .insert(id, ws)
            .is_none()
        {
            self.client_count.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[doc(hidden)]
    pub fn remove_client(&self, id: u64) {
        if write(&self.clients[Self::shard_index(id)])
            .remove(&id)
            .is_some()
        {
            self.client_count.fetch_sub(1, Ordering::Relaxed);
        }
    }

    #[doc(hidden)]
    pub fn close_all_clients(&self) {
        let mut clients = Vec::with_capacity(self.client_count());
        for shard in &self.clients {
            let drained = {
                let mut guard = write(shard);
                let map = std::mem::take(&mut *guard);
                if !map.is_empty() {
                    self.client_count.fetch_sub(map.len(), Ordering::Relaxed);
                }
                map
            };
            clients.extend(drained.into_values());
        }
        for ws in clients {
            ws.close(Some(1001), Some("Going Away".to_owned()));
        }
    }

    pub fn dispose(&self) {
        if let Some(d) = lock(&self.disposable).take() {
            let _ = d.dispose_sync();
        }
    }
}

#[doc(hidden)]
pub struct CheckedCandidates {
    checked_mask: AtomicU64,
    accepted_mask: AtomicU64,
    overflow: OnceLock<Mutex<Vec<(usize, bool)>>>,
}

impl CheckedCandidates {
    #[doc(hidden)]
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        Self {
            checked_mask: AtomicU64::new(0),
            accepted_mask: AtomicU64::new(0),
            overflow: OnceLock::new(),
        }
    }

    #[inline]
    #[doc(hidden)]
    pub fn record(&self, idx: usize, accepted: bool) {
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
    #[doc(hidden)]
    pub fn get(&self, idx: usize) -> Option<bool> {
        if idx < 64 {
            let bit = 1u64 << idx;
            ((self.checked_mask.load(Ordering::Acquire) & bit) != 0)
                .then(|| (self.accepted_mask.load(Ordering::Relaxed) & bit) != 0)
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

struct NtexRuntime {
    server: ntex::server::Server,
    system: ntex::rt::System,
    thread: Option<std::thread::JoinHandle<()>>,
}

struct ServerState {
    id: u64,
    ctx: Context,
    config: ServerConfig,
    request_id_header: Option<String>,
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

pub fn resolve_worker_count(workers: Option<usize>) -> usize {
    match workers {
        None => std::thread::available_parallelism()
            .map(std::num::NonZeroUsize::get)
            .unwrap_or(1),
        Some(0) => 1,
        Some(n) => n,
    }
}

fn add_route_locked<T: Clone>(
    route: T,
    compiled: &CompiledRoute,
    id: u64,
    index_lock: &RwLock<Arc<RouteIndex<T>>>,
    version: &AtomicU64,
) {
    let mut guard = write(index_lock);
    Arc::make_mut(&mut *guard).add(route, compiled, id as usize);
    version.fetch_add(1, Ordering::Release);
}

fn remove_route_locked<T: Clone>(
    route_id: u64,
    index_lock: &RwLock<Arc<RouteIndex<T>>>,
    version: &AtomicU64,
) {
    let mut guard = write(index_lock);
    Arc::make_mut(&mut *guard).remove(route_id as usize);
    version.fetch_add(1, Ordering::Release);
}

fn apply_err_headers(resp: &mut HttpResponseData, err_headers: &[(String, String)]) {
    if err_headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
    {
        resp.headers.delete("content-type");
    }
    for (k, v) in err_headers {
        resp.headers.append(k.clone(), v.clone());
    }
}

impl ServerState {
    fn log_request_lazy(&self, build: impl FnOnce() -> RequestLogEntry) {
        if let Some(logger) = self.ctx.get_named::<ServerLogger>("std:logger")
            && logger.has_request_logger()
        {
            logger.log_request(&build());
        }
    }

    fn log_structured_error(&self, entry: &ErrorLogEntry) {
        if let Some(logger) = self.ctx.get_named::<ServerLogger>("std:logger") {
            logger.log_structured_error(entry);
        }
    }

    fn log_5xx_error(&self, req: &Request, status: u16, message: String) {
        self.log_structured_error(&ErrorLogEntry {
            req_id: req.id().to_owned(),
            method: req.method().to_owned(),
            path: req.path().to_owned(),
            status,
            message,
        });
    }

    fn ws_config(&self) -> WsConfig {
        WsConfig {
            max_payload: self.config.max_payload,
            heartbeat_interval_ms: self.config.heartbeat_interval_ms,
            heartbeat_timeout_ms: self.config.heartbeat_timeout_ms,
            ..WsConfig::default()
        }
    }

    fn resolve_request_id(&self, headers: &Headers) -> (String, Option<&str>) {
        let header_name = self.request_id_header.as_deref();
        let id = header_name
            .and_then(|name| headers.get_cow(name))
            .and_then(|v| {
                let s = if memchr::memchr2(b'\r', b'\n', v.as_bytes()).is_some() {
                    std::borrow::Cow::Owned(v.chars().filter(|&c| c != '\r' && c != '\n').collect())
                } else {
                    v
                };
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    None
                } else if trimmed.len() == s.len() {
                    Some(s.into_owned())
                } else {
                    Some(trimmed.to_owned())
                }
            })
            .unwrap_or_else(generate_request_id);
        (id, header_name)
    }

    fn http_snapshot_with_version(&self) -> (u64, Arc<RouteIndex<Arc<HttpRoute>>>) {
        let ver = self.http_index_version.load(Ordering::Acquire);
        if let Some(cached) = HTTP_INDEX_CACHE.with(|cell| {
            cell.borrow()
                .as_ref()
                .and_then(|(sid, cv, idx)| (*sid == self.id && *cv == ver).then(|| Arc::clone(idx)))
        }) {
            return (ver, cached);
        }
        let (actual_ver, idx) = {
            let guard = read(&self.http_index);
            (
                self.http_index_version.load(Ordering::Acquire),
                Arc::clone(&guard),
            )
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
        if let Some((sid, cv, dispatch)) = cache.get()
            && *sid == self.id
            && *cv == ver
        {
            return (*cv, Arc::clone(dispatch));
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
            cell.borrow()
                .as_ref()
                .and_then(|(sid, cv, idx)| (*sid == self.id && *cv == ver).then(|| Arc::clone(idx)))
        }) {
            return cached;
        }
        let (actual_ver, idx) = {
            let guard = read(&self.ws_index);
            (
                self.ws_index_version.load(Ordering::Acquire),
                Arc::clone(&guard),
            )
        };
        WS_INDEX_CACHE.with(|cell| {
            *cell.borrow_mut() = Some((self.id, actual_ver, Arc::clone(&idx)));
        });
        idx
    }

    fn check_route_params_owned(
        &self,
        req: &Request,
        params: RouteParams,
        descriptor: &Arc<RouteDescriptor>,
    ) -> bool {
        let payload = ServerRouteCheckPayload {
            req: req.with_match(params, None),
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
        !self.ctx.events().has_hooks(ServerRouteCheckEvent::NAME)
            || self.check_route_params_owned(req, params.clone(), descriptor)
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
            ServerError::Validation(err) => (
                HttpResponseData::json(
                    422,
                    &ValidationErrorBody {
                        issues: &err.issues,
                    },
                )
                .unwrap_or_else(|_| HttpResponseData::empty(422)),
                1008,
                "Policy Violation".to_owned(),
            ),
            ServerError::Http(err) => {
                if err.status >= 500 {
                    self.log_5xx_error(req, err.status, err.to_string());
                }
                let mut resp = match err.to_json_bytes() {
                    Ok(body) => {
                        let mut data = HttpResponseData::new(err.status, body);
                        data.headers.set("content-type", "application/json");
                        data
                    }
                    Err(_) => HttpResponseData::empty(err.status),
                };
                apply_err_headers(&mut resp, &err.headers);
                (
                    resp,
                    if err.status >= 500 { 1011 } else { 1008 },
                    err.to_string(),
                )
            }
            other => {
                self.log_5xx_error(req, 500, other.to_string());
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
                (
                    HttpResponseData::problem_json(&problem)
                        .unwrap_or_else(|_| HttpResponseData::empty(422)),
                    1008,
                    "Policy Violation".to_owned(),
                )
            }
            ServerError::Http(err) => {
                if err.status >= 500 {
                    self.log_5xx_error(req, err.status, err.to_string());
                }
                let mut problem =
                    ProblemDetails::new(err.status, default_status_message(err.status))
                        .with_instance(req.path());
                if err.status != 500 {
                    problem = problem.with_detail(err.message.clone());
                    if let Some(ref code) = err.code {
                        problem = problem.with_code(code.clone());
                    }
                }
                let mut resp = HttpResponseData::problem_json(&problem)
                    .unwrap_or_else(|_| HttpResponseData::empty(err.status));
                apply_err_headers(&mut resp, &err.headers);
                let ws_code = if err.status >= 500 { 1011 } else { 1008 };
                let ws_reason = if err.status == 500 {
                    "Internal Error".to_owned()
                } else {
                    err.to_string()
                };
                (resp, ws_code, ws_reason)
            }
            other => {
                self.log_5xx_error(req, 500, other.to_string());
                let problem =
                    ProblemDetails::new(500, "Internal Server Error").with_instance(req.path());
                (
                    HttpResponseData::problem_json(&problem)
                        .unwrap_or_else(|_| HttpResponseData::empty(500)),
                    1011,
                    "Internal Error".to_owned(),
                )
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

fn apply_security_headers(cfg: &SecurityHeadersConfig, headers: &mut Headers) {
    if !cfg.enabled {
        return;
    }
    for (name, val) in [
        (
            "x-content-type-options",
            cfg.x_content_type_options.as_deref(),
        ),
        ("x-frame-options", cfg.x_frame_options.as_deref()),
        ("referrer-policy", cfg.referrer_policy.as_deref()),
    ] {
        if let Some(v) = val
            && !v.trim().is_empty()
            && !headers.has(name)
        {
            headers.set(name, v);
        }
    }
    for (name, val) in &cfg.custom {
        if !name.trim().is_empty() && !val.trim().is_empty() && !headers.has(name) {
            headers.set(name.as_str(), val.as_str());
        }
    }
}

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

macro_rules! server_http_methods {
    ($($fn_name:ident => $method:literal),* $(,)?) => {
        $(
            pub fn $fn_name(
                &self,
                ctx: &Context,
                path: impl Into<RoutePath>,
                callback: HttpMiddleware,
                options: RouteOptions,
            ) -> Result<Arc<HttpRoute>, ServerError> {
                self.register_http(ctx, $method, path, callback, options)
            }
        )*
    };
}

macro_rules! group_http_methods {
    ($($fn_name:ident => $method:literal),* $(,)?) => {
        $(
            pub fn $fn_name(
                &self,
                path: impl Into<RoutePath>,
                callback: HttpMiddleware,
                options: RouteOptions,
            ) -> Result<Arc<HttpRoute>, ServerError> {
                self.register_http($method, path, callback, options)
            }
        )*
    };
}

impl Server {
    fn init_state_and_dispatcher(
        ctx: &Context,
        mut config: ServerConfig,
        bound_port: u16,
    ) -> Result<(Arc<ServerState>, Self), ServerError> {
        if let Some(ref mut public_url) = config.public_url {
            *public_url = public_url.trim_end_matches('/').to_owned();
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

    pub fn new_in_memory(ctx: &Context, config: ServerConfig) -> Result<Self, ServerError> {
        let port = config.port;
        let (_state, server) = Self::init_state_and_dispatcher(ctx, config, port)?;
        Self::provide_and_attach_shutdown(ctx, &server)?;
        Ok(server)
    }

    pub async fn inject(&self, req: InjectRequest) -> InjectResponse {
        handle_inject_request(Arc::clone(&self.state), req).await
    }

    pub async fn start(ctx: &Context, config: ServerConfig) -> Result<Self, ServerError> {
        let ntex_tls_cfg = config
            .tls
            .as_ref()
            .map(build_ntex_tls_server_config)
            .transpose()?;
        let (listener, bound_port) = bind_port_range(&config.host, config.port, config.max_port)
            .map_err(|err: BindError| ServerError::Bind {
                host: err.host,
                range: err.range,
                code: err.code,
                message: err.message,
            })?;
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

    pub fn host(&self) -> String {
        lock(&self.state.host).clone()
    }

    pub fn set_host(&self, host: impl Into<String>) {
        *lock(&self.state.host) = host.into();
    }

    pub fn port(&self) -> u16 {
        self.state.port.load(Ordering::SeqCst)
    }

    pub fn set_port(&self, port: u16) {
        self.state.port.store(port, Ordering::SeqCst);
    }

    pub fn workers(&self) -> usize {
        self.state.worker_count
    }

    pub fn closing(&self) -> bool {
        self.state.closing.load(Ordering::SeqCst)
    }

    pub fn ws_config(&self) -> WsConfig {
        self.state.ws_config()
    }

    pub fn active_heartbeat_tasks(&self) -> usize {
        self.state.active_heartbeats.load(Ordering::SeqCst)
    }

    pub fn active_requests(&self) -> usize {
        self.state.active_requests.load(Ordering::SeqCst)
    }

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

    pub fn health_indicator_count(&self) -> usize {
        self.state.health_registry.len()
    }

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
        let authority = if host.contains(':') {
            format!("[{host}]")
        } else {
            host
        };
        let port = self.port();
        let root = if self.state.config.tls.is_some() {
            if port == 443 {
                format!("https://{authority}")
            } else {
                format!("https://{authority}:{port}")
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

    pub fn public_url(&self) -> String {
        self.public_url_for(&self.state.ctx)
    }

    pub async fn close(&self) {
        self.state.closing.store(true, Ordering::SeqCst);
        self.state.ws_shutdown.notify_waiters();
        let ws_routes: Vec<Arc<WsRoute>> = lock(&self.state.ws_routes).values().cloned().collect();
        for route in ws_routes {
            route.close_all_clients();
        }
        let Some(mut rt) = lock(&self.state.runtime).take() else {
            return;
        };
        match self.state.config.force_close_connections {
            ForceCloseConnections::Force => rt.server.stop(false).await,
            ForceCloseConnections::Idle | ForceCloseConnections::Wait => {
                let _ = rt.server.pause().await;
                let drain = async {
                    while self.state.active_requests.load(Ordering::SeqCst) > 0 {
                        self.state.drain_notify.notified().await;
                    }
                };
                let timed_out = match self.state.config.close_timeout_ms {
                    Some(ms) if ms > 0 => tokio::time::timeout(Duration::from_millis(ms), drain)
                        .await
                        .is_err(),
                    _ => {
                        drain.await;
                        false
                    }
                };
                if timed_out {
                    rt.server.stop(false).await;
                } else {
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
                Box::pin(
                    async move { Ok(mw(payload.req.clone(), payload.res.clone(), next).await) },
                )
            },
            EventOptions::prepend(),
        )
    }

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
                        Ok(()) if payload.res.claimed() => Ok(Ok(())),
                        Ok(()) => next().await,
                        Err(err) => Ok(Err(err)),
                    }
                })
            },
            EventOptions::prepend(),
        )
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
            hooks: hooks.compile(),
            compiled_schema,
            disposable: Mutex::new(None),
        });
        let state_add = Arc::clone(&self.state);
        let route_add = Arc::clone(&route);
        let label = format!("ctx.std.server.{method_lower}");
        let disposable = ctx.effect(
            move || {
                {
                    lock(&state_add.http_routes)
                        .insert(route_add.descriptor.id, Arc::clone(&route_add));
                    add_route_locked(
                        Arc::clone(&route_add),
                        &route_add.compiled,
                        route_add.descriptor.id,
                        &state_add.http_index,
                        &state_add.http_index_version,
                    );
                }
                let state_rm = Arc::clone(&state_add);
                let rm_id = route_add.descriptor.id;
                Ok(EffectOutput::sync(move || {
                    if lock(&state_rm.http_routes).remove(&rm_id).is_some() {
                        remove_route_locked(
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

    server_http_methods!(
        all => "all",
        get => "get",
        post => "post",
        put => "put",
        patch => "patch",
        delete => "delete",
        head => "head",
        options => "options",
    );

    pub fn match_http_route(&self, req: &Request, method: &str) -> Option<Arc<RouteDescriptor>> {
        let (_, dispatch) = self.state.http_dispatch_candidates(req);
        let find_pass = |head_fallback: bool| {
            for (idx, candidate) in dispatch.candidates.iter().enumerate() {
                let rm = candidate.route.method();
                let matches = if head_fallback {
                    rm == "get"
                } else {
                    rm == "all" || method.eq_ignore_ascii_case(rm)
                };
                if !matches {
                    continue;
                }
                let accepted = dispatch.checked.get(idx).unwrap_or_else(|| {
                    let ok = self.state.check_dispatch_candidate(req, candidate);
                    dispatch.checked.record(idx, ok);
                    ok
                });
                if accepted {
                    return Some(Arc::clone(&candidate.route.descriptor));
                }
            }
            None
        };
        find_pass(false).or_else(|| {
            method
                .eq_ignore_ascii_case("HEAD")
                .then(|| find_pass(true))
                .flatten()
        })
    }

    pub fn match_http_route_options(&self, req: &Request, method: &str) -> Option<RouteOptions> {
        self.match_http_route(req, method)
            .map(|d| d.options.clone())
    }

    pub fn http_routes(&self) -> Vec<RouteDescriptor> {
        lock(&self.state.http_routes)
            .values()
            .map(|r| (*r.descriptor).clone())
            .collect()
    }

    pub fn ws_routes(&self) -> Vec<RouteDescriptor> {
        lock(&self.state.ws_routes)
            .values()
            .map(|r| (*r.descriptor).clone())
            .collect()
    }

    pub fn routes(&self) -> Vec<RouteDescriptor> {
        let mut all = self.http_routes();
        all.extend(self.ws_routes());
        all.sort_by_key(|d| d.id);
        all
    }

    pub fn has_route(&self, method: &str, path: &str) -> bool {
        let pathname = strip_query_and_fragment(path);
        let is_head = method.eq_ignore_ascii_case("HEAD");
        self.state
            .http_snapshot()
            .match_path(pathname)
            .iter()
            .any(|c| {
                let rm = c.route.method();
                rm == "all" || method.eq_ignore_ascii_case(rm) || (is_head && rm == "get")
            })
    }

    pub fn has_ws_route(&self, path: &str) -> bool {
        !self
            .state
            .ws_snapshot()
            .match_path(strip_query_and_fragment(path))
            .is_empty()
    }

    pub fn print_routes(&self) -> String {
        self.routes()
            .into_iter()
            .map(|desc| {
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
                    format!("{method} {full_pattern}")
                } else {
                    format!("{method} {full_pattern} (prefix: {prefix})")
                }
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    pub fn openapi_document(&self, info: &OpenApiInfo) -> Result<Vec<u8>, ServerError> {
        let ver = self.state.http_index_version.load(Ordering::Acquire);
        if let Some((cv, ci, cb)) = read(&self.state.openapi_cache).as_ref()
            && *cv == ver
            && ci == info
        {
            return Ok(cb.clone());
        }
        let routes = self.http_routes();
        let actual_ver = self.state.http_index_version.load(Ordering::Acquire);
        let bytes = build_openapi_document_bytes(info, &routes)
            .map_err(|err| ServerError::internal(format!("openapi encode failed: {err}")))?;
        *write(&self.state.openapi_cache) = Some((actual_ver, info.clone(), bytes.clone()));
        Ok(bytes)
    }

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
                let mut resp = HttpResponseData::new(200, server.openapi_document(&info)?);
                resp.headers.set("content-type", "application/json");
                Ok(Some(resp))
            })
        });
        self.get(
            ctx,
            path,
            cb,
            RouteOptions::new().with_schema(RouteSchema::new().hidden(true)),
        )
    }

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
                Ok(Some(decode_response_envelope(&handler(req_bytes).await?)?))
            })
        });
        self.register_http(ctx, method, path, cb, options)
    }

    pub fn register_typed_wasm_route(
        &self,
        ctx: &Context,
        method: &str,
        path: impl Into<RoutePath>,
        handler: WasmHttpHandler,
        options: RouteOptions,
    ) -> Result<Arc<HttpRoute>, ServerError> {
        let cb: HttpMiddleware = Arc::new(move |req, _res, _next| {
            let handler = Arc::clone(&handler);
            Box::pin(async move {
                let envelope = build_request_envelope(&req).await?;
                Ok(Some(response_from_envelope(handler(envelope).await?)))
            })
        });
        self.register_http(ctx, method, path, cb, options)
    }

    pub fn ws(
        &self,
        ctx: &Context,
        path: impl Into<RoutePath>,
        handler: Option<WsHandler>,
        options: RouteOptions,
    ) -> Result<Arc<WsRoute>, ServerError> {
        self.register_ws_inner(ctx, path, handler.map(WsRouteHandler::Simple), options)
    }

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
                    lock(&state_add.ws_routes)
                        .insert(route_add.descriptor.id, Arc::clone(&route_add));
                    add_route_locked(
                        Arc::clone(&route_add),
                        &route_add.compiled,
                        route_add.descriptor.id,
                        &state_add.ws_index,
                        &state_add.ws_index_version,
                    );
                }
                let state_rm = Arc::clone(&state_add);
                let route_rm = Arc::clone(&route_add);
                Ok(EffectOutput::sync(move || {
                    if lock(&state_rm.ws_routes)
                        .remove(&route_rm.descriptor.id)
                        .is_some()
                    {
                        remove_route_locked(
                            route_rm.descriptor.id,
                            &state_rm.ws_index,
                            &state_rm.ws_index_version,
                        );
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

    #[doc(hidden)]
    pub fn request_id_header(&self) -> Option<&str> {
        self.state.request_id_header.as_deref()
    }

    #[doc(hidden)]
    pub fn resolve_request_id(&self, headers: &Headers) -> (String, Option<&str>) {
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

    pub fn group(&self, sub_prefix: impl Into<String>) -> RouteGroup {
        RouteGroup {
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

    pub fn on_response<F>(mut self, hook: F) -> Self
    where
        F: Fn(ResponseHookInfo) -> BoxFuture<'static, ()> + Send + Sync + 'static,
    {
        self.hooks = self.hooks.on_response(hook);
        self
    }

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
        self.server.register_http_with_hooks(
            &self.ctx,
            method,
            full_path,
            callback,
            merged_options,
            merged_hooks,
        )
    }

    group_http_methods!(
        all => "all",
        get => "get",
        post => "post",
        put => "put",
        patch => "patch",
        delete => "delete",
        head => "head",
        options => "options",
    );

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
                Ok(Some(decode_response_envelope(&handler(req_bytes).await?)?))
            })
        });
        self.register_http(method, path, cb, options)
    }

    pub fn ws(
        &self,
        path: impl Into<RoutePath>,
        handler: Option<WsHandler>,
        options: RouteOptions,
    ) -> Result<Arc<WsRoute>, ServerError> {
        let full_path = join_route_prefix(&self.prefix, path.into().as_str());
        let mut merged = self.options.clone();
        merged.merge_overrides(&options);
        self.server.ws(&self.ctx, full_path, handler, merged)
    }

    pub fn ws_with_options(
        &self,
        path: impl Into<RoutePath>,
        handler: WsOptionsHandler,
        options: RouteOptions,
    ) -> Result<Arc<WsRoute>, ServerError> {
        let full_path = join_route_prefix(&self.prefix, path.into().as_str());
        let mut merged = self.options.clone();
        merged.merge_overrides(&options);
        self.server
            .ws_with_options(&self.ctx, full_path, handler, merged)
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
    let trimmed = path.trim();
    if base.is_empty() {
        return if trimmed.is_empty() {
            "/".to_owned()
        } else if trimmed.starts_with('/') {
            trimmed.to_owned()
        } else {
            format!("/{trimmed}")
        };
    }
    if trimmed.is_empty() || trimmed == "/" {
        return base;
    }
    if trimmed.starts_with('/') {
        format!("{base}{trimmed}")
    } else {
        format!("{base}/{trimmed}")
    }
}

fn strip_query_and_fragment(path: &str) -> &str {
    path.split(['?', '#']).next().unwrap_or(path)
}

fn collect_allowed_method(
    m: &str,
    is_options: bool,
    methods: &mut Vec<String>,
    seen: &mut BTreeSet<String>,
    asterisk: &mut bool,
) -> bool {
    if m == "all" {
        if is_options {
            *asterisk = true;
            return true;
        }
        return false;
    }
    let upper = m.to_ascii_uppercase();
    let is_get = upper == "GET";
    if seen.insert(upper.clone()) {
        methods.push(upper);
    }
    if is_get && seen.insert("HEAD".to_owned()) {
        methods.push("HEAD".to_owned());
    }
    false
}

fn apply_fallback_status(state: &ServerState, req: &Request, res: &Response, status: u16) {
    if state.config.error_format == ErrorFormat::ProblemDetails {
        let problem =
            ProblemDetails::new(status, default_status_message(status)).with_instance(req.path());
        if res.problem_json(&problem).is_err() {
            res.set_status(status);
        }
    } else {
        res.set_status(status);
    }
}

fn register_default_dispatcher(ctx: &Context, state: Arc<ServerState>) -> Result<(), ServerError> {
    ctx.events().on_cascade_async::<ServerRequestEvent, _>(
        move |payload, next| {
            let state = Arc::clone(&state);
            Box::pin(async move {
                let (snapshot_version, dispatch) = state.http_dispatch_candidates(&payload.req);
                let dispatch_ctx = Arc::new(RouteDispatchCtx {
                    state: Arc::clone(&state),
                    dispatch: Arc::clone(&dispatch),
                    req: payload.req.clone(),
                    res: payload.res.clone(),
                    outer_next: next,
                    terminal_next: OnceLock::new(),
                });
                let response = match run_http_routes_inner(dispatch_ctx, 0, false).await {
                    Ok(r) => r,
                    Err(err) => return Ok(Err(err)),
                };
                if let Some(resp_data) = response {
                    payload.res.apply(resp_data);
                }
                if payload.res.claimed() {
                    return Ok(Ok(()));
                }

                let is_options = payload.req.method().eq_ignore_ascii_case("OPTIONS");
                let mut methods = Vec::<String>::new();
                let mut seen = BTreeSet::<String>::new();
                let mut asterisk = false;

                if state.http_index_version.load(Ordering::Acquire) == snapshot_version {
                    for (idx, candidate) in dispatch.candidates.iter().enumerate() {
                        let accepted = dispatch.checked.get(idx).unwrap_or_else(|| {
                            state.check_dispatch_candidate(&payload.req, candidate)
                        });
                        if accepted
                            && collect_allowed_method(
                                candidate.route.method(),
                                is_options,
                                &mut methods,
                                &mut seen,
                                &mut asterisk,
                            )
                        {
                            break;
                        }
                    }
                } else {
                    for candidate in state.http_snapshot().match_path(payload.req.path()) {
                        if state.check_route_params(
                            &payload.req,
                            &candidate.params,
                            &candidate.route.descriptor,
                        ) && collect_allowed_method(
                            candidate.route.method(),
                            is_options,
                            &mut methods,
                            &mut seen,
                            &mut asterisk,
                        ) {
                            break;
                        }
                    }
                }

                if is_options && (asterisk || !methods.is_empty()) {
                    payload.res.set_status(204);
                    payload.res.set_header(
                        "allow",
                        if asterisk {
                            "*".to_owned()
                        } else {
                            methods.join(", ")
                        },
                    );
                } else if methods.is_empty() {
                    if let Some(handler) = state.active_not_found_handler() {
                        match handler(payload.req.clone(), payload.res.clone()).await {
                            Ok(Some(resp_data)) => payload.res.apply(resp_data),
                            Ok(None) => {}
                            Err(err) => return Ok(Err(err)),
                        }
                    }
                    if !payload.res.claimed() {
                        apply_fallback_status(&state, &payload.req, &payload.res, 404);
                    }
                } else {
                    let allow = methods.join(", ");
                    payload.res.set_header("allow", allow.clone());
                    if let Some(handler) = state.active_method_not_allowed_handler() {
                        match handler(payload.req.clone(), payload.res.clone(), methods).await {
                            Ok(Some(resp_data)) => payload.res.apply(resp_data),
                            Ok(None) => {}
                            Err(err) => return Ok(Err(err)),
                        }
                    }
                    if !payload.res.with_headers(|h| h.has("allow")) {
                        payload.res.set_header("allow", allow);
                    }
                    if !payload.res.claimed() {
                        apply_fallback_status(&state, &payload.req, &payload.res, 405);
                    }
                }
                Ok(Ok(()))
            })
        },
        EventOptions::default(),
    )?;
    Ok(())
}

struct RouteDispatchCtx {
    state: Arc<ServerState>,
    dispatch: Arc<HttpDispatchCandidates>,
    req: Request,
    res: Response,
    outer_next: RequestCascadeNext,
    terminal_next: OnceLock<RouteNext>,
}

impl RouteDispatchCtx {
    fn terminal_next(&self) -> RouteNext {
        Arc::clone(self.terminal_next.get_or_init(|| {
            let outer = Arc::clone(&self.outer_next);
            Arc::new(move || {
                let outer = Arc::clone(&outer);
                Box::pin(async move {
                    outer().await.map_err(ServerError::from)??;
                    Ok(None)
                })
            })
        }))
    }
}

fn has_remaining_route_candidate(
    dispatch: &HttpDispatchCandidates,
    req_method: &str,
    start_index: usize,
    head_fallback: bool,
    is_head: bool,
) -> bool {
    let matches = |m: &str, hf: bool| {
        if hf {
            m == "get"
        } else {
            m == "all" || req_method.eq_ignore_ascii_case(m)
        }
    };
    dispatch.candidates[start_index..]
        .iter()
        .any(|c| matches(c.route.method(), head_fallback))
        || (!head_fallback
            && is_head
            && dispatch
                .candidates
                .iter()
                .any(|c| c.route.method() == "get"))
}

fn run_http_routes(
    ctx: Arc<RouteDispatchCtx>,
    index: usize,
    head_fallback: bool,
) -> BoxFuture<'static, Result<Option<HttpResponseData>, ServerError>> {
    Box::pin(run_http_routes_inner(ctx, index, head_fallback))
}

async fn run_http_routes_inner(
    ctx: Arc<RouteDispatchCtx>,
    mut index: usize,
    mut head_fallback: bool,
) -> Result<Option<HttpResponseData>, ServerError> {
    let is_head = ctx.req.method().eq_ignore_ascii_case("HEAD");
    loop {
        for i in index..ctx.dispatch.candidates.len() {
            let candidate = &ctx.dispatch.candidates[i];
            let route = &candidate.route;
            let method = route.method();
            let method_matches = if head_fallback {
                method == "get"
            } else {
                method == "all" || ctx.req.method().eq_ignore_ascii_case(method)
            };
            if !method_matches {
                continue;
            }
            let accepted = ctx.dispatch.checked.get(i).unwrap_or_else(|| {
                let ok = ctx.state.check_dispatch_candidate(&ctx.req, candidate);
                ctx.dispatch.checked.record(i, ok);
                ok
            });
            if !accepted {
                continue;
            }
            let params = lock(&candidate.params).take().unwrap_or_default();
            let matched = ctx.req.with_match(params, route.options().body_limit);
            if let Some(ref comp) = route.options().compression {
                ctx.res.apply_compression_override(comp);
            }
            ctx.res.set_matched_route(Arc::clone(&route.descriptor));
            ctx.res.set_matched_hooks(route.hooks.clone());
            ctx.res.set_matched_request(matched.clone());

            if let Some(ref hooks) = route.hooks {
                for hook in &hooks.pre_handler {
                    if let Some(resp_data) = hook(matched.clone(), ctx.res.clone()).await? {
                        return Ok(Some(resp_data));
                    }
                    if ctx.res.claimed() {
                        return Ok(None);
                    }
                }
            }

            matched.check_content_length()?;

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

            let route_next: RouteNext = if has_remaining_route_candidate(
                &ctx.dispatch,
                ctx.req.method(),
                i + 1,
                head_fallback,
                is_head,
            ) {
                let next_ctx = Arc::clone(&ctx);
                Arc::new(move || run_http_routes(Arc::clone(&next_ctx), i + 1, head_fallback))
            } else {
                ctx.terminal_next()
            };

            if !ctx
                .state
                .ctx
                .events()
                .has_hooks(ServerRouteRequestEvent::NAME)
            {
                return (route.callback)(matched, ctx.res.clone(), route_next).await;
            }

            let rr_payload = Arc::new(ServerRouteRequestPayload {
                req: matched.clone(),
                res: ctx.res.clone(),
                route: Arc::clone(&route.descriptor),
            });
            let callback = Arc::clone(&route.callback);
            let res_for_cb = ctx.res.clone();
            return ctx
                .state
                .ctx
                .events()
                .cascade_async::<ServerRouteRequestEvent, _>(rr_payload, move || {
                    Box::pin(async move { Ok(callback(matched, res_for_cb, route_next).await) })
                })
                .await
                .map_err(ServerError::from)?;
        }

        if !head_fallback && is_head {
            index = 0;
            head_fallback = true;
            continue;
        }
        (ctx.outer_next)().await.map_err(ServerError::from)??;
        return Ok(None);
    }
}

fn panic_payload_message(payload: Box<dyn Any + Send>) -> String {
    match payload.downcast::<&'static str>() {
        Ok(msg) => (*msg).to_owned(),
        Err(p) => p
            .downcast::<String>()
            .map(|m| *m)
            .unwrap_or_else(|_| "non-string panic payload".to_owned()),
    }
}

fn panic_to_server_error(context: &str, payload: Box<dyn Any + Send>) -> ServerError {
    ServerError::Internal(format!("{context}: {}", panic_payload_message(payload)))
}

async fn handle_request_error(
    state: &Arc<ServerState>,
    req: &Request,
    res: &Response,
    err: ServerError,
) {
    let matched_req = res.take_matched_request();
    let effective_req = matched_req.as_ref().unwrap_or(req);
    let err_state = Arc::clone(state);
    let err_clone = err.clone();
    let req_clone = effective_req.clone();
    let res_clone = res.clone();
    let err_payload = Arc::new(ServerErrorPayload {
        error: err,
        req: effective_req.clone(),
        res: res.clone(),
    });
    match AssertUnwindSafe(state.ctx.events().cascade_async::<ServerErrorEvent, _>(
        err_payload,
        move || {
            Box::pin(async move {
                err_state.handle_error(&req_clone, &err_clone, &res_clone);
                Ok(Ok(()))
            })
        },
    ))
    .catch_unwind()
    .await
    {
        Ok(Ok(Ok(()))) => {}
        Ok(Ok(Err(handler_err))) => state.handle_error(effective_req, &handler_err, res),
        Ok(Err(core_err)) => match core_err.into_kind() {
            cordis_core::CoreErrorKind::Panic(msg) => {
                res.reset();
                state.handle_error(effective_req, &ServerError::Internal(msg), res);
            }
            other => state.handle_error(
                effective_req,
                &ServerError::from(CoreError::from(other)),
                res,
            ),
        },
        Err(panic_payload) => {
            res.reset();
            let panic_err = panic_to_server_error("server/error handler panicked", panic_payload);
            state.handle_error(effective_req, &panic_err, res);
        }
    }
}

async fn dispatch_http_request(state: &Arc<ServerState>, req: &Request, res: &Response) {
    let mut request_result: Result<(), ServerError> = if is_encoded(req.path()) {
        let payload = Arc::new(ServerRequestPayload {
            req: req.clone(),
            res: res.clone(),
        });
        match AssertUnwindSafe(
            state
                .ctx
                .events()
                .cascade_async::<ServerRequestEvent, _>(payload, || Box::pin(async { Ok(Ok(())) })),
        )
        .catch_unwind()
        .await
        {
            Ok(Ok(Err(ServerError::Core(core_err)))) | Ok(Err(core_err)) => {
                match core_err.into_kind() {
                    cordis_core::CoreErrorKind::Panic(msg) => {
                        res.reset();
                        Err(ServerError::Internal(msg))
                    }
                    other => Err(ServerError::from(CoreError::from(other))),
                }
            }
            Ok(Ok(inner)) => inner,
            Err(panic_payload) => {
                res.reset();
                Err(panic_to_server_error(
                    "request handler panicked",
                    panic_payload,
                ))
            }
        }
    } else {
        res.set_status(400);
        Ok(())
    };

    let matched_req = res.take_matched_request();
    let effective_req = matched_req.as_ref().unwrap_or(req);

    if request_result.is_ok()
        && let Some(hooks) = res.matched_hooks()
    {
        for hook in &hooks.on_send {
            match AssertUnwindSafe(hook(effective_req.clone(), res.clone()))
                .catch_unwind()
                .await
            {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    res.reset();
                    request_result = Err(err);
                    break;
                }
                Err(panic_payload) => {
                    res.reset();
                    request_result = Err(panic_to_server_error(
                        "on_send hook panicked",
                        panic_payload,
                    ));
                    break;
                }
            }
        }
    }

    if let Err(mut err) = request_result {
        if let Some(hooks) = res.matched_hooks() {
            for hook in &hooks.on_error {
                match AssertUnwindSafe(hook(err.clone(), effective_req.clone(), res.clone()))
                    .catch_unwind()
                    .await
                {
                    Ok(Ok(())) if res.claimed() => return,
                    Ok(Ok(())) => {}
                    Ok(Err(hook_err)) => {
                        err = hook_err;
                        break;
                    }
                    Err(panic_payload) => {
                        res.reset();
                        let panic_err =
                            panic_to_server_error("on_error hook panicked", panic_payload);
                        state.handle_error(effective_req, &panic_err, res);
                        return;
                    }
                }
            }
        }
        handle_request_error(state, effective_req, res, err).await;
    }
}

struct PipelineRequestMeta {
    method: String,
    url: String,
    headers: Headers,
    header_bytes: usize,
}

enum PipelineBody {
    Empty,
    Head {
        content_length: Option<u64>,
    },
    Bytes(Vec<u8>),
    Stream {
        stream: BoxChunkStream,
        content_length: Option<u64>,
    },
}

struct PipelineResponse {
    status: u16,
    status_text: String,
    headers: Headers,
    body: PipelineBody,
    force_close: bool,
}

fn build_probe_method_not_allowed(state: &ServerState) -> PipelineResponse {
    let mut headers = Headers::new();
    headers.set("allow", "GET, HEAD");
    apply_security_headers(&state.config.security_headers, &mut headers);
    PipelineResponse {
        status: 405,
        status_text: default_status_message(405).to_owned(),
        headers,
        body: PipelineBody::Empty,
        force_close: false,
    }
}

fn build_probe_response(
    state: &ServerState,
    method: &str,
    accept: Option<&str>,
    status: u16,
    report: &HealthReport,
    force_close: bool,
) -> PipelineResponse {
    let (content_type, body) = encode_health_report(report, accept);
    let mut headers = Headers::new();
    headers.set("content-type", content_type);
    headers.set("cache-control", "no-store");
    if force_close {
        headers.set("connection", "close");
    }
    apply_security_headers(&state.config.security_headers, &mut headers);
    let pipeline_body = if method == "HEAD" {
        PipelineBody::Head {
            content_length: Some(body.len() as u64),
        }
    } else {
        PipelineBody::Bytes(body)
    };
    PipelineResponse {
        status,
        status_text: default_status_message(status).to_owned(),
        headers,
        body: pipeline_body,
        force_close,
    }
}

async fn evaluate_health_probe(
    state: &ServerState,
    path: &str,
    method: &str,
    accept: Option<&str>,
) -> Option<PipelineResponse> {
    if !state.config.health.enabled {
        return None;
    }
    let liveness = state.config.health.liveness_path.trim();
    let readiness = state.config.health.readiness_path.trim();

    if !liveness.is_empty() && path == liveness {
        if method != "GET" && method != "HEAD" {
            return Some(build_probe_method_not_allowed(state));
        }
        let report = HealthReport {
            status: HealthStatus::Ok,
            indicators: Vec::new(),
        };
        return Some(build_probe_response(
            state, method, accept, 200, &report, false,
        ));
    }

    if !readiness.is_empty() && readiness != liveness && path == readiness {
        if method != "GET" && method != "HEAD" {
            return Some(build_probe_method_not_allowed(state));
        }
        if state.closing.load(Ordering::SeqCst) {
            let report = HealthReport {
                status: HealthStatus::Draining,
                indicators: Vec::new(),
            };
            return Some(build_probe_response(
                state, method, accept, 503, &report, true,
            ));
        }
        let report = state
            .health_registry
            .evaluate_all(state.config.health.indicator_timeout_ms)
            .await;
        let (status, force_close) = if report.status == HealthStatus::Ok {
            (200, false)
        } else {
            (503, true)
        };
        return Some(build_probe_response(
            state,
            method,
            accept,
            status,
            &report,
            force_close,
        ));
    }
    None
}

async fn execute_http_pipeline<Ctx, B, D, Fut>(
    state: Arc<ServerState>,
    meta: PipelineRequestMeta,
    build_request: B,
    dispatch: D,
) -> PipelineResponse
where
    B: FnOnce(String, String, Headers, BodyLimit, String) -> (Request, Ctx),
    D: FnOnce(Arc<ServerState>, Request, Response, Ctx) -> Fut,
    Fut: Future<Output = ()>,
{
    let _guard = ActiveRequestGuard::new(Arc::clone(&state));
    let started = Instant::now();
    let is_head = meta.method == "HEAD";
    let accept_encoding = meta.headers.get("accept-encoding");
    let (req_id, req_id_header) = state.resolve_request_id(&meta.headers);
    let body_limit = state.config.body_limit;
    let res = Response::new();

    if state.config.max_header_bytes > 0 && meta.header_bytes > state.config.max_header_bytes {
        let err = ServerError::from(
            HttpError::new(431, Some("Request Header Fields Too Large"))
                .with_code("REQUEST_HEADER_FIELDS_TOO_LARGE"),
        );
        let req =
            Request::new(meta.method, meta.url, meta.headers, None, body_limit).with_id(req_id);
        state.handle_error(&req, &err, &res);
        res.set_header("connection", "close");
        let resp = finalize_response(
            &state,
            &res,
            true,
            is_head,
            accept_encoding.as_deref(),
            req_id_header.map(|h| (h, req.id())),
        )
        .await;
        log_request(
            &state,
            req.id(),
            req.method(),
            req.path(),
            resp.status,
            started.elapsed(),
        );
        return resp;
    }

    if state.closing.load(Ordering::SeqCst) && state.config.return_503_on_closing {
        res.set_status(503);
        res.set_status_text("Service Unavailable");
        res.set_header("connection", "close");
        let resp = finalize_response(
            &state,
            &res,
            true,
            is_head,
            accept_encoding.as_deref(),
            req_id_header.map(|h| (h, req_id.as_str())),
        )
        .await;
        let path = meta
            .url
            .split_once('?')
            .map_or(meta.url.as_str(), |(p, _)| p);
        log_request(
            &state,
            &req_id,
            &meta.method,
            path,
            resp.status,
            started.elapsed(),
        );
        return resp;
    }

    let (req, dispatch_ctx) =
        build_request(meta.method, meta.url, meta.headers, body_limit, req_id);
    let dispatch_fut = dispatch(Arc::clone(&state), req.clone(), res.clone(), dispatch_ctx);
    let timeout_ms = state.config.request_timeout_ms;
    if timeout_ms > 0 {
        if tokio::time::timeout(Duration::from_millis(timeout_ms), dispatch_fut)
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

    let resp = finalize_response(
        &state,
        &res,
        false,
        is_head,
        accept_encoding.as_deref(),
        req_id_header.map(|h| (h, req.id())),
    )
    .await;
    run_post_response(&state, &req, &res, resp.status, started).await;
    resp
}

async fn finalize_response(
    state: &ServerState,
    res: &Response,
    force_close: bool,
    is_head: bool,
    accept_encoding: Option<&str>,
    request_id_header: Option<(&str, &str)>,
) -> PipelineResponse {
    let (status, status_text, mut headers, raw_body, compression_override) = res.take_raw_parts();
    if let Some((header_name, req_id)) = request_id_header
        && !headers.has(header_name)
    {
        headers.set(header_name, req_id);
    }
    apply_security_headers(&state.config.security_headers, &mut headers);

    if is_head {
        let head_len = headers
            .get("content-length")
            .and_then(|v| v.trim().parse::<u64>().ok())
            .or(match &raw_body {
                ResponseBody::Bytes(b)
                    if !b.is_empty() && status >= 200 && !matches!(status, 204 | 304) =>
                {
                    Some(b.len() as u64)
                }
                _ => None,
            });
        drop(raw_body);
        return PipelineResponse {
            status,
            status_text,
            headers,
            body: PipelineBody::Head {
                content_length: head_len,
            },
            force_close,
        };
    }

    let body = match raw_body {
        ResponseBody::Empty => NativeFinalizedBody::Empty,
        ResponseBody::Bytes(b) if b.is_empty() => NativeFinalizedBody::Empty,
        ResponseBody::Bytes(b) => NativeFinalizedBody::Bytes(b),
        ResponseBody::Stream(tee) => tee.into_native_body().await,
    };

    let chosen_encoding = if matches!(body, NativeFinalizedBody::Empty) {
        None
    } else {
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
            .resolve_cow(compression_override.as_ref());
        select_compression(
            comp_cfg.as_ref(),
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
                Err(_) => (NativeFinalizedBody::Bytes(Vec::from(raw_bytes)), false),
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

    let pipeline_body = match final_body {
        NativeFinalizedBody::Empty => PipelineBody::Empty,
        NativeFinalizedBody::Bytes(bytes) => PipelineBody::Bytes(bytes),
        NativeFinalizedBody::Stream(mut stream) => {
            let content_length = (!is_compressed)
                .then(|| {
                    headers
                        .get("content-length")
                        .and_then(|v| v.trim().parse::<u64>().ok())
                })
                .flatten();
            if content_length == Some(0) {
                if let Some(Err(_)) = stream.next().await {
                    let wants_close = force_close
                        || headers
                            .get_cow("connection")
                            .is_some_and(|v| v.eq_ignore_ascii_case("close"));
                    let mut err_headers = Headers::new();
                    if wants_close {
                        err_headers.set("connection", "close");
                    }
                    return PipelineResponse {
                        status: 500,
                        status_text: default_status_message(500).to_owned(),
                        headers: err_headers,
                        body: PipelineBody::Bytes(b"Internal Server Error".to_vec()),
                        force_close: wants_close,
                    };
                }
                PipelineBody::Empty
            } else {
                PipelineBody::Stream {
                    stream,
                    content_length,
                }
            }
        }
    };

    PipelineResponse {
        status,
        status_text,
        headers,
        body: pipeline_body,
        force_close,
    }
}

fn log_request(
    state: &ServerState,
    req_id: &str,
    method: &str,
    path: &str,
    status: u16,
    latency: Duration,
) {
    state.log_request_lazy(|| RequestLogEntry {
        req_id: req_id.to_owned(),
        method: method.to_owned(),
        path: path.to_owned(),
        status,
        latency,
    });
}

async fn run_post_response(
    state: &ServerState,
    req: &Request,
    res: &Response,
    status: u16,
    started: Instant,
) {
    let latency = started.elapsed();
    log_request(state, req.id(), req.method(), req.path(), status, latency);
    if let Some(hooks) = res.matched_hooks()
        && !hooks.on_response.is_empty()
    {
        let info = ResponseHookInfo {
            req_id: req.id().to_owned(),
            method: req.method().to_owned(),
            path: req.path().to_owned(),
            status,
            latency,
            route: res.matched_route(),
        };
        for hook in &hooks.on_response {
            if let Err(panic_payload) = AssertUnwindSafe(hook(info.clone())).catch_unwind().await {
                state.log_structured_error(&ErrorLogEntry {
                    req_id: info.req_id.clone(),
                    method: info.method.clone(),
                    path: info.path.clone(),
                    status,
                    message: format!(
                        "on_response hook panicked: {}",
                        panic_payload_message(panic_payload)
                    ),
                });
            }
        }
    }
}

async fn handle_inject_request(
    state: Arc<ServerState>,
    inject_req: InjectRequest,
) -> InjectResponse {
    let (method, url, headers, body) = inject_req.into_parts();
    let path = url.split_once('?').map_or(url.as_str(), |(p, _)| p);
    if let Some(probe_resp) =
        evaluate_health_probe(&state, path, &method, headers.get_cow("accept").as_deref()).await
    {
        return encode_inject_response(probe_resp).await;
    }
    let header_bytes = headers.iter().fold(0usize, |acc, (k, v)| {
        acc.saturating_add(k.len() + v.len() + 4)
    });
    let resp = execute_http_pipeline(
        state,
        PipelineRequestMeta {
            method,
            url,
            headers,
            header_bytes,
        },
        move |method, url, headers, body_limit, req_id| {
            (
                Request::new(method, url, headers, body, body_limit).with_id(req_id),
                (),
            )
        },
        |state, req, res, ()| async move { dispatch_http_request(&state, &req, &res).await },
    )
    .await;
    encode_inject_response(resp).await
}

async fn encode_inject_response(mut resp: PipelineResponse) -> InjectResponse {
    let bytes = match resp.body {
        PipelineBody::Empty => Vec::new(),
        PipelineBody::Head { content_length } => {
            if let Some(len) = content_length
                && !resp.headers.has("content-length")
            {
                resp.headers.set("content-length", len.to_string());
            }
            Vec::new()
        }
        PipelineBody::Bytes(bytes) => bytes,
        PipelineBody::Stream { mut stream, .. } => {
            let mut out = Vec::new();
            while let Some(Ok(chunk)) = stream.next().await {
                out.extend_from_slice(chunk.as_slice());
            }
            out
        }
    };
    InjectResponse::new(resp.status, resp.status_text, resp.headers, bytes)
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
        if let Some((io, _)) = ntex_req.head().take_io() {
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
        if let Some((io, _)) = ntex_req.head().take_io() {
            let mut resp = HttpResponseData::empty(503).with_status_text("Service Unavailable");
            resp.headers.set("connection", "close");
            write_upgrade_rejection(io, &resp).await;
        }
        return;
    }

    if !is_encoded(req.path()) {
        if let Some((io, _)) = ntex_req.head().take_io() {
            write_upgrade_rejection(io, &HttpResponseData::empty(400)).await;
        }
        return;
    }

    let (action_tx, mut action_rx) = mpsc::unbounded_channel::<UpgradeAction>();
    let ntex_req_clone = ntex_req.clone();
    let ws_shutdown = Arc::clone(&state.ws_shutdown);
    let active_heartbeats = Arc::clone(&state.active_heartbeats);
    ntex::rt::spawn(async move {
        let mut consumed = false;
        while let Some(action) = action_rx.recv().await {
            match action {
                UpgradeAction::Accept(options, reply) => {
                    let res = if !consumed {
                        consumed = true;
                        accept_ntex_websocket_with_shutdown(
                            ntex_req_clone.clone(),
                            options,
                            ws_config,
                            Some(Arc::clone(&ws_shutdown)),
                            Some(Arc::clone(&active_heartbeats)),
                        )
                        .await
                    } else {
                        Err(ServerError::internal("upgrade already consumed"))
                    };
                    let _ = reply.send(res);
                }
                UpgradeAction::Respond(resp, reply) => {
                    if !consumed && let Some((io, _)) = ntex_req_clone.head().take_io() {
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
    let (inner_state, inner_req, inner_conn, inner_fallback, inner_action_tx) = (
        Arc::clone(&state),
        req.clone(),
        Arc::clone(&connection),
        Arc::clone(&fallback_response),
        action_tx.clone(),
    );

    let upgrade_payload = Arc::new(ServerUpgradePayload { req: req.clone() });
    let cascade_result =
        AssertUnwindSafe(state.ctx.events().cascade_async::<ServerUpgradeEvent, _>(
            upgrade_payload,
            move || {
                Box::pin(async move {
                    for candidate in inner_state.ws_snapshot().match_path(inner_req.path()) {
                        let route = candidate.route;
                        if !inner_state.check_route_params(
                            &inner_req,
                            &candidate.params,
                            &route.descriptor,
                        ) {
                            continue;
                        }
                        let matched = inner_req
                            .with_match(candidate.params, route.descriptor.options.body_limit);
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
                                let ws = reply_rx.await.map_err(|_| {
                                    ServerError::internal("upgrade accept cancelled")
                                })??;
                                *lock(&conn_ref) = Some(ws.clone());
                                route_ref.add_client(ws.clone());
                                let ws_id = ws.id();
                                let route_on_close = Arc::clone(&route_ref);
                                ws.on_close(move |_, _| route_on_close.remove_client(ws_id));
                                Ok(ws)
                            })
                        });

                        let Some(ref handler) = route.handler else {
                            return Ok(accept_with_options(WsAcceptOptions::default())
                                .await
                                .map(|_| None));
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
            },
        ))
        .catch_unwind()
        .await;

    let outcome: Result<Option<HttpResponseData>, ServerError> = match cascade_result {
        Ok(Ok(Err(ServerError::Core(core_err)))) | Ok(Err(core_err)) => {
            match core_err.into_kind() {
                cordis_core::CoreErrorKind::Panic(msg) => Err(ServerError::Internal(msg)),
                other => Err(ServerError::from(CoreError::from(other))),
            }
        }
        Ok(Ok(inner)) => inner,
        Err(panic_payload) => Err(panic_to_server_error(
            "upgrade handler panicked",
            panic_payload,
        )),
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
